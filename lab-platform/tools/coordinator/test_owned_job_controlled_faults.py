"""Fifteen source-level controlled-fault tests; no native process or production DB.

The harness may select candidate modules with a test-only finder. All process,
pipe and Job calls are explicit fakes. The complete reader fixture uses actual
small files and an in-memory SQLite events table. No test grants E3 credit.
"""
from __future__ import annotations
import ast
import copy
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
from contextlib import nullcontext

import owned_job_fault_contract as f
import owned_job_production_protocol as p
import owned_job_production_backend as b
import owned_job_cold_custody as cold
import owned_job_evidence as evidence
import owned_native_records as records
import owned_native_inputs as profiles
import build_resources as resources
import build_runner as runner
import build_dispatch as dispatch
import scoped_native_runtime as runtime
from test_owned_job_production_protocol import sample


def at(second):
    return "2026-11-28T10:00:%02d+00:00" % second


def ticks(second):
    delta = datetime.fromisoformat(at(second)) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10000000


def specimen(case=f.MAIN_LOSS):
    job, authority, _, _, _ = sample()
    target = "work/session/UNIT/native-guard/" + f.BASENAME
    job.update(build_id="B-UNIT-FAULT", build_kind="LEAN_FILE", validated_target=target,
        command=["lake", "env", "lean", target], **{"class": "B1"},
        source_fingerprint=f.SOURCE_SHA, provenance_status="LEASE_AND_SCOPE_VALIDATED")
    owner = authority["owner"]
    authority["build"].update({k: v for k, v in job.items()
        if k not in {"schema", "command", "content_fingerprint_sha256"}})
    authority["build"].update(pid=222, cmd=json.dumps(job["command"]))
    lock = authority["original_lock"]
    lock["holder"] = "BUILD:" + job["build_id"] + ":B1"
    lock["identity"]["size"] = len(lock["holder"])
    authority["lease"]["host_slot"] = {"outbox_id": "OUT-UNIT", "slot_id": "SLOT-UNIT",
        "attempt_id": owner["attempt_id"], "host_actor_id": job["worker_id"],
        "outbox_state": "ACKED", "task_id": job["task_id"], "holder": job["run_id"],
        "slot_state": "HELD"}
    value = {"schema": f.SCHEMA, "case": case, "job": job, "owner": owner,
        "nonce": "a" * 32, "resource_limit": f.RESOURCE_LIMIT if case == f.RESOURCE else None,
        "proof_kind": "NONE", "mathematical_pass": False}
    return job, authority, value


class OriginalFixture:
    """Small synthetic raw chain, never copied from a live database."""
    def __init__(self, root, *, go_identity_updates=None):
        self.root = root
        self.job, self.authority, self.spec = specimen()
        self.row = dict(self.authority["build"])
        self.inputs = []
        self.paths = records._owned_lean_paths(root, self.job["build_id"])
        self.sidecars = records.owned_runner_sidecars(self.paths["rc"])
        self.coldpaths = cold.paths(root, self.job)
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY, ts TEXT, event_type TEXT,"
                        "task_id TEXT, run_id TEXT, build_id TEXT, agent TEXT, payload TEXT)")
        policy = Path(resources.__file__).resolve().parents[2] / "config/coordinator.toml"
        if not policy.exists():
            policy = Path(os.environ["FPG_FAULT_TEST_PROJECT"]) / "config/coordinator.toml"
        self.policy_raw = policy.read_bytes()
        self.budget = resources.tomllib.loads(self.policy_raw.decode())[resources.SECTION]
        spec_ref = self.write(f.spec_path(self.job), self.spec)
        self.selection = {"value": self.spec, "reference": spec_ref}
        for rel in profiles._owned_lean_inputs("LEAN_FILE", self.job["validated_target"],
                                               input_profile="OWNED_LEAN_PRODUCER_INPUTS_V9"):
            if rel == spec_ref["path"]:
                ref = spec_ref
            else:
                raw = (f.SOURCE if rel == self.job["validated_target"] else self.policy_raw
                       if rel == "config/coordinator.toml" else b"{}\n" if rel.endswith(".json")
                       else b"# isolated source fixture\n")
                ref = self.write(rel, raw=raw)
            self.inputs.append(ref)
        self.authority["inputs"] = self.inputs
        self.authority["policy"] = next(x for x in self.inputs if x["path"] == "config/coordinator.toml")
        payload = {"ordinary_execution_protocol": p.SCHEMA, "ordinary_runner_mode": records.OWNED_LEAN_MODE,
            "class": "B1", "tokens": 1, "drain": True,
            "resource_lock_receipt": self.authority["original_lock"]}
        self.event(1, "BUILD_GRANTED", payload, 0)
        grant = dict(self.db.execute("SELECT * FROM events WHERE event_id=1").fetchone())
        original = copy.deepcopy(self.authority); original["build"]["pid"] = None
        before = {"schema": "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1", "job": self.job,
            "authority": original, "grant": grant, "resource_budget": self.budget, "observed_at_utc": at(1)}
        self.before_ref = self.save("prelaunch_authority", before)
        self.nonce = "c" * 32
        self.jobname = "Local\\FPG.production." + p.digest(self.job)[:16] + "." + self.nonce
        self.main = self.identity(111, 2, "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE")
        descriptor = {"schema": "OWNED_JOB_MAIN_PROCESS_WITNESS_V1", "basis": self.main["basis"],
            "access": b.ProcessWitness.ACCESS, "identity": self.main, "wait_before_launch": 258,
            "inherited_to_runner": True, "runner_sets_noninheritable": True}
        supervisor_command = [str(Path(sys.executable).resolve()), "-B", "-X", "utf8",
            str(root / "tools/coordinator/build_runner.py"), str(self.paths["rc"]),
            json.dumps(self.job["command"], ensure_ascii=True), "MAIN_CANONICAL_BUILDER",
            records.OWNED_LEAN_MODE, json.dumps(self.job, ensure_ascii=True, sort_keys=True)]
        self.context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": self.job,
            "cwd": str(root), "supervisor_command": supervisor_command, "controller_pid": 111,
            "wait_sync": True, "observation_grant_sha256": None, "inputs_before": self.inputs,
            "owner": self.authority["owner"], "original_lock": self.authority["original_lock"],
            "prelaunch_authority": self.before_ref, "nonce": self.nonce, "job_name": self.jobname,
            "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
            "input_profile": "OWNED_LEAN_PRODUCER_INPUTS_V9",
            "engineering_fault": self.selection, "main_process_witness": descriptor}
        self.context_ref = self.save("context", self.context)
        self.supervisor = dict(self.identity(222, 4, "ORIGINAL_POPEN_HANDLE"),
            schema="WINDOWS_PROCESS_HANDLE_IDENTITY_V1", status="OBSERVED", observed_at_utc=at(5))
        launch = {"schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3", "context_sha256": self.context_ref["sha256"],
            "supervisor_pid": 222, "native_identity": self.supervisor, "popen_before_utc": at(3),
            "popen_after_utc": at(5)}
        self.launch_ref = self.save("supervisor_launch", launch)
        self.ready = {"schema": "OWNED_JOB_COLD_OBSERVER_CUSTODY_V1", "job": self.job,
            "specification": spec_ref, "context": self.context_ref, "launch": self.launch_ref,
            "main": dict(self.main, basis="ORIGINAL_POPEN_MAIN_HANDLE"),
            "runner": dict(self.supervisor, basis="DUPLICATE_OF_ORIGINAL_POPEN_SUPERVISOR_HANDLE"),
            "original_runner_handle_in_main": 420, "access": b.ProcessWitness.ACCESS,
            "runner_wait_before_leaf": 258, "inheritable": False, "observer_in_job": False,
            "job_handles_acquired": 0, "main_command": [supervisor_command[0], "-B", "-X", "utf8",
                str(root / "tools/coordinator/coord.py"), "--root", str(root),
                "--db", str(root / ".coord/state.sqlite"), "build-drain", "--actor", "main",
                "--wait", "--limit", "1", "--owned-job-fault-spec", spec_ref["path"],
                "--owned-job-fault-sha256", spec_ref["sha256"]],
            "popen_before_utc": at(1), "custody_ready_at_utc": at(6), **cold.NO_CREDIT}
        ready_ref = self.csave("observer_custody", self.ready)
        self.cold_ack = {"schema": "OWNED_JOB_COLD_MAIN_CUSTODY_ACK_V1",
            "specification": spec_ref, "context": self.context_ref, "launch": self.launch_ref,
            "observer_custody": ready_ref, "before_job_held": True, "observed_at_utc": at(7), **cold.NO_CREDIT}
        cold_ack_ref = self.csave("main_custody", self.cold_ack)
        native_owner = {"production_ack_required": True, "kill_on_close": True, "breakaway_allowed": False,
            "controller_in_own_job": False, "handle_inherited": False, "job_name": self.jobname,
            "active_limit": self.budget["MAX_PROCESSES"], "limit_flags": 0x2308,
            "process_memory_limit": self.budget["MAX_PROCESS_PRIVATE_BYTES"],
            "job_memory_limit": self.budget["MAX_JOB_PRIVATE_BYTES"]}
        job_offer = {"schema": p.JOB_OFFER_SCHEMA, "nonce": self.nonce, "job": self.job,
            "owner": native_owner, "original_job_handle": 212}
        job_offer_ref = self.save("main_job_offer", job_offer)
        self.empty = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1",
            "basis": "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR",
            "supervisor": dict(self.supervisor, basis="ORIGINAL_POPEN_SUPERVISOR_HANDLE"),
            "job_name": self.jobname, "original_job_handle_in_supervisor": 212,
            "main_job_handle": 312, "same_named_job_object": True, "main_in_workload_job": False,
            "supervisor_in_workload_job": False, "duplicated_handles_inheritable": False,
            "initial_state": self.state(312, True, 8)}
        empty_ref = self.save("main_empty_custody", self.empty)
        held = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1", "nonce": self.nonce,
            "job_name": self.jobname, "job_offer_sha256": p.digest(job_offer),
            "empty_custody_sha256": p.digest(self.empty), "main_job_handle": 312, "go_authorized": False}
        subject = {"schema": records.OWNED_LEAN_SUBJECT_SCHEMA, "mode": records.OWNED_LEAN_MODE,
            "metadata_schema": records.OWNED_LEAN_METADATA_SCHEMA_V4,
            "input_profile": "OWNED_LEAN_PRODUCER_INPUTS_V9", "job": self.job,
            "canonical_command": self.job["command"], "actual_command": [
                str(root / "isolated-lake.exe"), *self.job["command"][1:]], "cwd": str(root),
            "supervisor_pid": 222, "lean_num_threads": "1", "exit_path": self.rel(self.paths["rc"]),
            "paths": {k: self.rel(self.paths[k]) for k in ("stdout", "stderr", "metadata", "launch", "wait")},
            "inputs_before": self.inputs}
        subject_sha = p.digest(subject)
        leaf = {"basis": "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE", "pid": 333, "process_handle": 216,
            "thread_id": 334, "creation_filetime_100ns": ticks(9), "image_path": subject["actual_command"][0],
            "observed_at_utc": at(9), "is_process_in_this_job": True, "job_handle": 212}
        child_launch = {"schema": records.OWNED_LEAN_LAUNCH_SCHEMA, "subject_sha256": subject_sha,
            "supervisor_pid": 222, "child_pid": 333, "child_creation_identity": leaf,
            "createprocess_before_utc": at(9), "createprocess_after_utc": at(10)}
        child_launch_ref = self.save("launch", child_launch)
        offer = {"schema": p.OFFER_SCHEMA, "nonce": self.nonce, "job": self.job,
            "owner": native_owner, "identity": leaf, "original_job_handle": 212, "original_process_handle": 216,
            "inputs": self.inputs, "subject_sha256": subject_sha, "launch_reference": child_launch_ref}
        custody = dict(self.empty, schema="OWNED_JOB_MAIN_CUSTODY_V1", empty_custody=self.empty,
            initial_state=self.state(312, True, 10, active=True), original_process_handle_in_supervisor=216,
            leaf=dict(leaf, basis="DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE"))
        custody_ref = self.save("main_custody", custody)
        ack_payload = {"kind": "OWNED_JOB_MAIN_ACK_V1", "schema": "ORDINARY_LEAN_MAIN_ACK_EVENT_V3",
            "job_sha256": p.digest(self.job), "offer_sha256": p.digest(offer),
            "custody_sha256": p.digest(custody), "authority_sha256": p.digest(self.authority),
            "original_lock": self.authority["original_lock"], "owner": self.authority["owner"]}
        self.event(2, "PROGRESS", ack_payload, 10)
        ack = p.make_ack(offer, custody, self.authority, event_id=2, committed_at_utc=at(11))
        ack_ref = self.save("main_ack", ack)
        go_identity = dict(leaf)
        if go_identity_updates is not None:
            go_identity.update(go_identity_updates)
        go_intent = {"schema": "OWNED_JOB_GO_INTENT_V1", "ack": ack_ref, "ack_sha256": p.digest(ack),
            "offer_sha256": p.digest(offer), "identity": go_identity}
        go_intent_ref = self.ssave("go_intent", go_intent)
        go = {"schema": "OWNED_JOB_GO_RETURN_V1", "nonce": self.nonce, "ack_sha256": ack_ref["sha256"],
            "offer_sha256": p.digest(offer), "resume_previous_suspend_count": 1,
            "go_intent_reference": go_intent_ref}
        go_ref = self.ssave("go_return", go)
        actual = p.STOP_CODE
        waited = {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
            "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "pid": 333,
            "creation_filetime_100ns": ticks(9), "actual_child_exit_code": actual,
            "returncode_kind": "ACTUAL_CHILD_EXIT"}
        waited_ref = self.ssave("native_wait", waited)
        observations = [{"role": role, "handle": handle, "entered": True, "returned": True}
                        for role, handle in (("hThread", 220), ("hProcess", 216))]
        head_ref = self.ssave("head_close", {"schema": "OWNED_JOB_RUNNER_HEAD_CLOSE_V1",
            "native_wait": waited_ref, "observations": observations})
        wait_ref = self.save("wait", {"schema": records.OWNED_LEAN_WAIT_SCHEMA,
            "subject_sha256": subject_sha, "supervisor_pid": 222, "child_pid": 333,
            "creation_filetime_100ns": ticks(9), "actual_child_exit_code": actual,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
            "native_wait": waited_ref})
        after_ref = self.save("inputs_after", {"schema": records.OWNED_LEAN_INPUTS_AFTER_SCHEMA,
            "build_id": self.job["build_id"], "subject_sha256": subject_sha,
            "original_wait": wait_ref, "inputs_after": self.inputs})
        ownership = {"schema": "ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1", "job_name": self.jobname,
            "job_handle_inherited": False, "scope": "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES",
            "supervisor_pid": 222, "controller_in_own_job": False, "limit_flags": 0x2308,
            "kill_on_close": True, "breakaway_allowed": False,
            "process_memory_limit_bytes": self.budget["MAX_PROCESS_PRIVATE_BYTES"],
            "job_memory_limit_bytes": self.budget["MAX_JOB_PRIVATE_BYTES"],
            "active_process_limit": self.budget["MAX_PROCESSES"]}
        resource_ref = self.resource(subject_sha, actual, ownership)
        chain = {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1",
            "job_offer": self.ssave("job_offer", job_offer), "main_job_held": self.ssave("main_job_held", held),
            "launch_offer": self.ssave("launch_offer", offer), "main_ack": ack_ref,
            "go_intent": go_intent_ref, "go_return": go_ref, "native_wait": waited_ref,
            "head_close": head_ref, "main_head_closed": None, "resources": resource_ref}
        stdout, stderr = (self.write(self.rel(self.paths[k]), raw=b"") for k in ("stdout", "stderr"))
        terminal = {"schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": self.job, "subject_sha256": subject_sha,
            "owner": native_owner, "resource_ownership": ownership, "chain": chain,
            "actual_child_exit_code": actual, "original_wait": wait_ref, "head_handles_closed": observations,
            "final_job_state": self.state(212, False, 15), "outputs": {"stdout": stdout, "stderr": stderr},
            "errors": [{"stage": "MAIN_EOF"}], "verified_empty": False, "finished_at_utc": at(15)}
        terminal_ref = self.save("runner_terminal", terminal)
        parent_ref = self.csave("parent_observation", {"schema": "OWNED_JOB_RUNNER_PARENT_OBSERVATION_V1",
            "job": self.job, "specification": spec_ref,
            "main_death": {"basis": "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE_WAIT", "identity": self.main,
                "wait_result": 0, "actual_exit_code": f.MAIN_EXIT, "observed_at_utc": at(13)},
            "transport_eof": None, "observed_at_utc": at(13), **cold.NO_CREDIT})
        fault_ref = self.csave("main_intent", {"schema": "OWNED_JOB_MAIN_CONTROLLED_FAULT_INTENT_V1",
            "job": self.job, "specification": spec_ref, "context": self.context_ref, "main_ack": ack_ref,
            "go": go, "main_witness": descriptor, "cold_custody": cold_ack_ref, "case": f.MAIN_LOSS,
            "pre_fault_job_state": self.state(312, True, 12, active=True),
            "original_runner_wait_pending": True, "observed_at_utc": at(12), **cold.NO_CREDIT})
        self.preclose = {"schema": "OWNED_JOB_ORPHAN_PRECLOSE_V1", "job": self.job, "specification": spec_ref,
            "origin": {"context": self.context_ref, "supervisor_launch": self.launch_ref,
                "prelaunch_authority": self.before_ref, "main_job_offer": job_offer_ref,
                "main_empty_custody": empty_ref, "main_custody": custody_ref, "main_ack": ack_ref},
            "cold_custody": cold_ack_ref, "parent_observation": parent_ref, "normal_terminal": terminal_ref,
            "fault_intent": fault_ref, "subject_sha256": subject_sha, "actual_child_exit_code": actual,
            "inputs_after": after_ref, "original_job_handle": 212, "final_job_state": self.state(212, False, 15),
            "original_job_and_input_guards_held": True, "normal_terminal_verified_empty": False,
            "observed_at_utc": at(16), **cold.NO_CREDIT}
        pre_ref = self.csave("orphan_preclose", self.preclose)
        self.metadata = {"schema": records.OWNED_LEAN_METADATA_SCHEMA_V4, "state": "FINISHED",
            "subject": subject, "subject_sha256": subject_sha, "child_pid": 333,
            "child_creation_identity": leaf, "child_returncode": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
            "returncode": actual, "original_wait": wait_ref, "launch": child_launch_ref,
            "stdout": stdout, "stderr": stderr, "inputs_after_ref": after_ref,
            "child_start_observed_before_utc": at(9), "child_start_observed_after_utc": at(10),
            "child_exit_observed_after_utc": at(14), "finished_at_utc": at(17), "wait_timeout_count": 1,
            "errors": [{"stage": "MAIN_EOF"}], "build_observation": None,
            "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
            "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False,
            "owned_job": dict(chain, terminal=terminal_ref)}
        metadata_ref = self.save("metadata", self.metadata)
        rc_ref = self.write(self.rel(self.paths["rc"]), raw=str(actual).encode())
        self.teardown = {"schema": "OWNED_JOB_ORPHAN_TEARDOWN_V1", "job": self.job, "specification": spec_ref,
            "preclose": pre_ref, "original_job_handle_closed": True, "main_witness_closed": True,
            "private_channel_closed": True, "input_guards_closed": True, "postclose_job_query": None,
            "complete": True, "final_files": {"metadata": metadata_ref, "rc": rc_ref},
            "finished_at_utc": at(18), **cold.NO_CREDIT}
        teardown_ref = self.csave("orphan_teardown", self.teardown)
        self.main_wait = {"schema": "OWNED_JOB_COLD_MAIN_WAIT_V1", "custody": ready_ref,
            "basis": "ORIGINAL_POPEN_MAIN_WAIT", "identity": self.ready["main"],
            "actual_exit_code": f.MAIN_EXIT, "wait_result": 0, "observed_at_utc": at(14)}
        self.runner_wait = {"schema": "OWNED_JOB_COLD_RUNNER_WAIT_V1", "custody": ready_ref,
            "basis": "DUPLICATE_OF_ORIGINAL_POPEN_SUPERVISOR_HANDLE_WAIT", "identity": self.ready["runner"],
            "actual_exit_code": actual, "wait_result": 0, "observed_at_utc": at(19)}
        refs = {"custody": ready_ref, "main_wait": self.csave("observer_main_wait", self.main_wait),
            "runner_wait": self.csave("observer_runner_wait", self.runner_wait),
            "preclose": pre_ref, "teardown": teardown_ref}
        self.complete = {"schema": "OWNED_JOB_COLD_OBSERVER_COMPLETE_V1", "job": self.job,
            "specification": spec_ref, "references": refs, "actual_main_exit_code": f.MAIN_EXIT,
            "actual_supervisor_exit_code": actual, "observer_job_handles": 0, "process_termination_calls": 0,
            "observer_handle_closes": [{"role": k, "entered": True, "returned": True}
                for k in ("channel", "runner_witness", "main_popen")],
            "pinned_originals": cold.pin_originals(root, [self.preclose, self.teardown, refs]),
            "finished_at_utc": at(20), **cold.NO_CREDIT}
        self.csave("observer_complete", self.complete)

    def rel(self, path):
        return path.relative_to(self.root).as_posix()

    def write(self, rel, value=None, *, raw=None):
        path = self.root / rel; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(p.payload(value) if raw is None else raw)
        return resources.file_ref(self.root, path)

    def save(self, name, value):
        return self.write(self.rel(self.paths[name]), value)

    def ssave(self, name, value):
        return self.write(self.rel(self.sidecars[name]), value)

    def csave(self, name, value):
        return self.write(self.rel(self.coldpaths[name]), value)

    def event(self, eid, kind, value, second):
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",
            (eid, at(second), kind, self.job["task_id"], self.job["run_id"],
             self.job["build_id"], "main", json.dumps(value)))

    def identity(self, pid, second, basis):
        return {"basis": basis, "pid": pid, "creation_filetime_100ns": ticks(second),
            "image_path": str(Path(sys.executable).resolve()), "observed_at_utc": at(second)}

    def state(self, handle, duplicated, second, *, active=False):
        a = (0, 0, 0, 0, 0, 1 if active or second >= 15 else 0, int(active), 0)
        l = (0, 0, 0x2308, 0, 0, self.budget["MAX_PROCESSES"], 0, 0, 0)
        return {"raw_query": {"schema": "OWNED_NAMED_JOB_QUERY_V1" if duplicated else records.native.QUERY_SCHEMA,
            "basis": "DUPLICATE_OF_ORIGINAL_CREATEJOB_HANDLE" if duplicated else "ORIGINAL_CREATEJOB_HANDLE",
            "job_handle": handle, "pointer_bytes": 8, "accounting_class": 1, "accounting_returned_bytes": 48,
            "accounting_hex": struct.pack("<qqqqIIII", *a).hex(), "limits_class": 2,
            "limits_returned_bytes": 64, "limits_hex": struct.pack("<qqI4xQQI4xQII", *l).hex(),
            "observed_before_utc": at(second), "observed_after_utc": at(second)},
            "accounting": dict(zip(records.native.ACCOUNTING_FIELDS, a)),
            "limits": dict(zip(records.native.LIMIT_FIELDS, l)),
            "member_pids": [333] if active else [], "empty": not active}

    def resource(self, subject_sha, actual, owner):
        s = {k: 0 for k in ("committed_bytes", "system_commit_historical_peak_bytes",
            "pagefile_allocated_bytes", "pagefile_in_use_bytes", "pagefile_historical_peak_bytes",
            "job_member_count", "job_private_bytes", "job_working_set_bytes", "largest_process_peak_commit_bytes",
            "job_peak_commit_bytes", "job_peak_process_commit_bytes", "output_bytes")}
        s.update(physical_total_bytes=32 << 30, physical_available_bytes=16 << 30,
            commit_limit_bytes=64 << 30, disk_free_bytes=128 << 30, sample_index=1,
            at_utc=at(14), job_member_pids=[], elapsed_seconds=0.1)
        expected = {ref["path"]: ref for ref in self.inputs}
        value = {"schema": resources.OWNED_SCHEMA, "build_id": self.job["build_id"],
            "source_fingerprint": self.job["source_fingerprint"], "subject_sha256": subject_sha,
            "supervisor_pid": 222, "started_at_utc": at(10), "finished_at_utc": at(14),
            "budget": self.budget, "policy": expected[resources.INPUTS[1]],
            "policy_raw_utf8": self.policy_raw.decode(), "implementation": expected[resources.INPUTS[0]],
            "ownership": owner, "actual_child_exit_code": actual, "reason": None, "failure_class": None,
            "sample_count": 1, "first_sample": s, "trigger_sample": None, "recent_samples": [s],
            "observed_peaks": {k: s[k] for k in ("committed_bytes", "pagefile_in_use_bytes", "job_private_bytes",
                "job_working_set_bytes", "job_peak_commit_bytes", "output_bytes")},
            "terminated_member_pids": [], "remaining_descendant_pids": [],
            "owned_descendants_quiescent": True, "errors": [], "scope_limit": "SYNTHETIC_TEST_ONLY"}
        return self.write(self.rel(self.paths["resources"]), raw=resources.encode_receipt(value))

    def consume(self):
        with patch.object(records, "check_source_origin"):
            return evidence.read_resource_interval(self.root, self.row, conn=self.db)


class ControlledFaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fault-pure-", dir=os.environ["R11_TEST_TMP_ROOT"])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def fixture(self, *, go_identity_updates=None):
        value = OriginalFixture(self.root, go_identity_updates=go_identity_updates)
        self.addCleanup(value.db.close)
        return value

    def test_exact_cases_source_owner_and_fixed_budget(self):
        job, _, value = specimen()
        self.assertEqual(hashlib.sha256(f.SOURCE).hexdigest(), f.SOURCE_SHA)
        for case in f.CASES:
            selected = dict(value, case=case, resource_limit=f.RESOURCE_LIMIT if case == f.RESOURCE else None)
            self.assertIs(f.validate(selected, job=job), selected)
            self.assertEqual(f.case_from_route(f.ROUTE + case + ":" + f.SOURCE_SHA), case)
        bad = copy.deepcopy(value); bad["job"]["source_fingerprint"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SOURCE_IDENTITY"): f.validate(bad)
        bad = dict(value, case=f.RESOURCE, resource_limit=dict(f.RESOURCE_LIMIT, ceiling_bytes=1))
        with self.assertRaisesRegex(ValueError, "SIGNED_FIXED_PRIVATE_BUDGET"): f.validate(bad)
        self.assertEqual(f.input_paths("LEAN_FILE", "old/native_engineering_leaf.lean"), ())

    def test_new_target_only_extends_current_inputs(self):
        job, _, _ = specimen()
        base = Path(os.environ["FPG_FAULT_TEST_PREIMAGES"]) / "owned_native_inputs.py"
        tree = ast.parse(base.read_bytes())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_owned_lean_inputs")
        env = dict(vars(profiles))
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(base), "exec"), env)
        historical = env["_owned_lean_inputs"]
        for profile in (None, "OWNED_LEAN_PRODUCER_INPUTS_V2", "OWNED_LEAN_PRODUCER_INPUTS_V3",
                        "OWNED_LEAN_PRODUCER_INPUTS_V4", "OWNED_LEAN_PRODUCER_INPUTS_V5",
                        "OWNED_LEAN_PRODUCER_INPUTS_V6", "OWNED_LEAN_PRODUCER_INPUTS_V7",
                        "OWNED_LEAN_PRODUCER_INPUTS_V8"):
            for target in ("work/ordinary.lean", job["validated_target"]):
                old = historical("LEAN_FILE", target, input_profile=profile)
                with patch.object(f, "input_paths", side_effect=AssertionError("historical vector must not execute V9")):
                    self.assertEqual(profiles._owned_lean_inputs("LEAN_FILE", target, input_profile=profile), old)
        shared = {"tools/coordinator/owned_job_fault_contract.py",
                  "tools/coordinator/owned_job_cold_custody.py", "tools/coordinator/scoped_native_runtime.py",
                  "tools/coordinator/science_registration_inputs.py",
                  "tools/coordinator/history/science_native_registration_r131.source",
                  "tools/coordinator/science_native_registration_r131.py"}
        for target in ("work/ordinary.lean", job["validated_target"]):
            old = historical("LEAN_FILE", target, input_profile="OWNED_LEAN_PRODUCER_INPUTS_V8")
            current = profiles._owned_lean_inputs("LEAN_FILE", target)
            self.assertEqual(set(current) - set(old), shared | set(f.input_paths("LEAN_FILE", target)))
            self.assertEqual(current[-1], target)
        self.assertEqual(profiles.OWNED_LEAN_INPUT_PROFILE, "OWNED_LEAN_PRODUCER_INPUTS_V9")
        self.assertEqual(runner.OWNED_LEAN_INPUT_PROFILE, profiles.OWNED_LEAN_INPUT_PROFILE)
        self.assertTrue(profiles.data_contracts.input_profile_allows(None, "OWNED_LEAN_PRODUCER_INPUTS_V8"))
        self.assertTrue(profiles.data_contracts.input_profile_allows(None, "OWNED_LEAN_PRODUCER_INPUTS_V9"))

    def native(self):
        class W:
            HANDLE = ctypes.c_void_p
            DWORD = ctypes.c_ulong
            BOOL = ctypes.c_int
        native = types.SimpleNamespace(c=ctypes, w=W, _signature=Mock(), _ok=lambda ok, why: (
            None if ok else (_ for _ in ()).throw(OSError(why))), win=Mock(), k=Mock())
        native.k.SetHandleInformation.return_value = 1
        def flags(handle, out):
            out._obj.value = 0
            return 1
        native.k.GetHandleInformation.side_effect = flags
        native.handle_identity = lambda handle, basis: {"basis": basis, "pid": 111,
            "creation_filetime_100ns": 1000, "image_path": "unit.exe", "observed_at_utc": at(2)}
        native.win.WaitForSingleObject.return_value = 258
        return native

    def test_original_wait_distinguishes_alive_and_actual_259(self):
        native = self.native()
        witness = b.ProcessWitness(440, "UNIT_ORIGINAL", _native=native)
        self.assertIsNone(witness.wait(0))
        native.win.WaitForSingleObject.return_value = 0
        native.win.GetExitCodeProcess.return_value = 259
        self.assertEqual(witness.wait(0)["actual_exit_code"], 259)
        native.win.WaitForSingleObject.return_value = 258
        with self.assertRaisesRegex(Exception, "SIGNALED_PROCESS_BECAME_ALIVE"): witness.wait(0)
        witness.close(); witness.close()
        native.win.CloseHandle.assert_called_once_with(440)
        with self.assertRaisesRegex(Exception, "PROCESS_WITNESS_HANDLE"):
            b.ProcessWitness(True, "INVALID", _native=native)
        native.win.CloseHandle.assert_called_once_with(440)

    def test_duplicate_is_query_sync_and_failed_adoption_closes_once(self):
        native = self.native()
        native.k.GetCurrentProcess.return_value = -1
        def duplicate(source, original, target, out, access, inherit, options):
            self.assertEqual((source, original, access, inherit, options), (700, 420, 0x101000, False, 0))
            out._obj.value = 440
            return 1
        native.k.DuplicateHandle.side_effect = duplicate
        with patch.object(b, "NamedJob", return_value=native):
            with self.assertRaisesRegex(Exception, "PROCESS_WITNESS_IDENTITY"):
                b.ProcessWitness.duplicate(700, 420, "UNIT_ORIGINAL",
                    expected={"pid": 999, "creation_filetime_100ns": 1000, "image_path": "unit.exe"})
        native.win.CloseHandle.assert_called_once_with(440)
        self.assertFalse(hasattr(native, "OpenProcess"))

    def test_bootstrap_rejects_alias_and_cleans_owned_handles(self):
        job, _, spec = specimen()
        value = {"schema": p.SCHEMA, "nonce": "c" * 32, "job_sha256": p.digest(job),
            "job_name": "Local\\FPG.production." + p.digest(job)[:16] + "." + "c" * 32,
            "read_handle": 10, "write_handle": 11, "engineering": {"value": spec, "reference": {}},
            "main_process_handle": 10, "main_witness": {}}
        native = types.SimpleNamespace(noninheritable=Mock(), close=Mock())
        with patch.object(p, "_PipeNative", return_value=native), patch.object(b, "ProcessWitness") as witness:
            with self.assertRaisesRegex(p.Refused, "DISTINCT_INHERITED_MAIN_HANDLE"):
                p.RunnerChannel.from_environment(job, {p.ENVIRONMENT_KEY: json.dumps(value)})
        witness.assert_not_called()
        self.assertEqual([c.args[0] for c in native.close.call_args_list], [10, 11])

    def test_pipe_eof_with_alive_original_main_is_not_death(self):
        channel = object.__new__(p.RunnerChannel)
        channel.main_witness = types.SimpleNamespace(wait=Mock(return_value=None), identity={"pid": 111})
        channel.main_death = channel.parent_transport_failure = None
        channel.channel = types.SimpleNamespace(poll=Mock(side_effect=p.PeerClosed("actual private EOF")))
        backend = types.SimpleNamespace(stop_only_this_job=Mock())
        with self.assertRaises(p.PeerClosed): channel.check_parent(backend)
        self.assertIsNone(channel.main_death)
        self.assertEqual(channel.parent_transport_failure["main_wait_result"], 258)
        backend.stop_only_this_job.assert_called_once_with(p.STOP_CODE)

    def test_signaled_original_main_stops_only_original_job(self):
        channel = object.__new__(p.RunnerChannel)
        waited = {"basis": "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE_WAIT", "identity": {"pid": 111},
            "wait_result": 0, "actual_exit_code": f.MAIN_EXIT, "observed_at_utc": at(13)}
        channel.main_witness = types.SimpleNamespace(wait=Mock(return_value=waited), identity={"pid": 111})
        channel.main_death = channel.parent_transport_failure = None
        channel.channel = types.SimpleNamespace(poll=Mock())
        backend = types.SimpleNamespace(stop_only_this_job=Mock())
        with self.assertRaisesRegex(p.Refused, "ORIGINAL_MAIN_HANDLE_SIGNALED"): channel.check_parent(backend)
        self.assertEqual(channel.main_death, waited)
        self.assertIsNone(channel.parent_transport_failure)
        channel.channel.poll.assert_not_called()
        backend.stop_only_this_job.assert_called_once_with(p.STOP_CODE)

    def test_observer_closes_original_popen_even_after_peer_close_error(self):
        pipe = types.SimpleNamespace(close=Mock(side_effect=OSError("private close failed")))
        witness = types.SimpleNamespace(close=Mock())
        main = types.SimpleNamespace(_handle=types.SimpleNamespace(Close=Mock()), terminate=Mock())
        owned = {"channel": pipe, "runner_witness": witness, "main_popen": main}
        results = cold.close_observer_handles(owned)
        self.assertEqual([v["returned"] for v in results], [False, True, True])
        self.assertEqual(owned, {})
        self.assertEqual(cold.close_observer_handles(owned), [])
        witness.close.assert_called_once(); main._handle.Close.assert_called_once()
        main.terminate.assert_not_called()

    def test_private_budget_requires_go_and_actual_crossing_without_lowering_reserves(self):
        job, _, spec = specimen(f.RESOURCE)
        def write(rel, value):
            path = self.root / rel; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(p.payload(value)); return resources.file_ref(self.root, path)
        selection = {"value": spec, "reference": write(f.spec_path(job), spec)}
        go = {"schema": "OWNED_JOB_GO_RETURN_V1", "resume_previous_suspend_count": 1}
        write(".coord/build_exit/" + job["build_id"] + ".owned.go.return.json", go)
        mon = object.__new__(resources.ResourceMonitor)
        mon.root, mon.path = self.root, self.root / (".coord/build_exit/" + job["build_id"] + ".resources.json")
        mon.record = {"build_id": job["build_id"]}
        mon.owned_job = types.SimpleNamespace(production_go=False)
        mon.controlled_fault = None; mon.sample_interval_ms = 1000
        with self.assertRaisesRegex(resources.ResourceError, "REAL_GO_REQUIRED"):
            mon.activate_controlled_fault(selection, go, [selection["reference"]])
        mon.owned_job.production_go = True
        mon.activate_controlled_fault(selection, go, [selection["reference"]])
        self.assertEqual(mon.sample_interval_ms, 50)
        mon.budget = resources.load_budget(Path(os.environ["FPG_FAULT_TEST_PROJECT"]))
        unchanged = dict(mon.budget)
        mon.started = resources.time.monotonic(); mon.count = 0; mon.samples = resources.deque(maxlen=64)
        mon.peaks = {}; mon.reason = mon.trigger_sample = mon.first = None; mon.terminated = []
        host = {"physical_total_bytes": 32 << 30, "physical_available_bytes": 16 << 30,
            "committed_bytes": 1 << 30, "commit_limit_bytes": 64 << 30, "disk_free_bytes": 128 << 30,
            "pagefile_in_use_bytes": 0}
        job_sample = {"job_private_bytes": 16 << 20, "job_working_set_bytes": 0,
            "job_peak_commit_bytes": 0, "largest_process_peak_commit_bytes": 0,
            "job_member_count": 1, "job_member_pids": [333]}
        mon.native = types.SimpleNamespace(host=lambda root: dict(host),
            job_sample=lambda cap: dict(job_sample), stop_descendants=Mock(return_value=[333]))
        mon.output_size = lambda: 0
        mon.observe(); self.assertIsNone(mon.reason)
        job_sample["job_private_bytes"] += 1
        mon.observe(); self.assertEqual(mon.reason, "CONTROLLED_JOB_MEMORY")
        self.assertEqual(mon.trigger_sample["job_private_bytes"], (16 << 20) + 1)
        mon.reason = None; host["physical_available_bytes"] = 0
        mon.observe(); self.assertEqual(mon.reason, "PHYSICAL_RESERVE")
        self.assertEqual(mon.budget, unchanged)
        self.assertGreaterEqual(mon.budget["RESERVE_PHYSICAL_BYTES"], 3 << 30)

    def test_runner_self_exit_requires_real_go_and_live_job(self):
        job, _, spec = specimen(f.RUNNER_LOSS)
        path = self.root / f.spec_path(job); path.parent.mkdir(parents=True); path.write_bytes(p.payload(spec))
        selection = {"value": spec, "reference": resources.file_ref(self.root, path)}
        go_value = {"schema": "OWNED_JOB_GO_RETURN_V1", "ack_sha256": "a" * 64,
                    "resume_previous_suspend_count": 1}
        go_path = records.owned_runner_sidecars(records._owned_lean_paths(self.root, job["build_id"])["rc"])["go_return"]
        go_path.parent.mkdir(parents=True); go_path.write_bytes(p.payload(go_value))
        go = {"value": go_value, "reference": resources.file_ref(self.root, go_path)}
        channel = types.SimpleNamespace(engineering=selection, phase="ACK_CHECKED",
            ack={"reference": {"sha256": "a" * 64}}, observe_parent=lambda: None,
            main_witness=types.SimpleNamespace(identity={"pid": 111}))
        native = types.SimpleNamespace(production_go=True, state=lambda: {"empty": False})
        with patch.object(cold.os, "_exit", side_effect=SystemExit) as exit_call:
            with self.assertRaisesRegex(p.Refused, "REAL_DURABLE_GO"):
                cold.runner_post_go(self.root, job, channel, native, None, [selection["reference"]], go)
            exit_call.assert_not_called()
            channel.phase = "RUNNING"
            with self.assertRaises(SystemExit):
                cold.runner_post_go(self.root, job, channel, native, None, [selection["reference"]], go)
        exit_call.assert_called_once_with(f.RUNNER_EXIT - 0x100000000)
        value, _ = cold.read_named(self.root, job, "runner_intent")
        self.assertFalse(value["mathematical_pass"])

    def test_main_pipe_action_closes_exact_endpoint_after_live_go_once(self):
        job, _, spec = specimen(f.TRANSPORT_EOF)
        path = self.root / f.spec_path(job); path.parent.mkdir(parents=True); path.write_bytes(p.payload(spec))
        selection = {"value": spec, "reference": resources.file_ref(self.root, path)}
        out = cold.paths(self.root, job); out["main_intent"].parent.mkdir(parents=True)
        channel = types.SimpleNamespace(engineering=selection, go={"schema": "OWNED_JOB_GO_RETURN_V1"},
            phase="RUNNING", ack={}, main_witness=types.SimpleNamespace(wait=lambda n: None),
            keeper=types.SimpleNamespace(state=lambda: {"empty": False, "accounting": {"ActiveProcesses": 1}}),
            proc=types.SimpleNamespace(poll=lambda: None), main_witness_descriptor={},
            channel=types.SimpleNamespace(close_write=Mock()))
        state = {"context": {"inputs_before": [selection["reference"]]}, "context_ref": {},
                 "main_ack_ref": {}}
        with patch.object(cold.os, "_exit") as exit_call:
            cold.main_post_go(self.root, job, state, channel)
            cold.main_post_go(self.root, job, state, channel)
        channel.channel.close_write.assert_called_once(); exit_call.assert_not_called()
        value, _ = cold.read_named(self.root, job, "main_intent")
        self.assertTrue(value["original_runner_wait_pending"])
        self.assertFalse(value["runtime_qualified"])

    def test_teardown_only_after_returned_body_guards_and_canonical_rc(self):
        job, _, _ = specimen()
        rc = records._owned_lean_paths(self.root, job["build_id"])["rc"]
        def failed_body(*args, orphan_sink):
            orphan_sink.append({"preclose": {}})
            raise RuntimeError("actual guard exit refused")
        with patch.object(runner, "_owned_lean_with_logs_body", side_effect=failed_body), \
                patch.object(cold, "finish_orphan") as finish:
            self.assertEqual(runner._owned_lean_main(job["command"], {}, self.root, rc, job), 2)
        finish.assert_not_called()
        self.assertEqual(rc.read_bytes(), b"2")
        second = self.root / "second"; second.mkdir()
        rc2 = records._owned_lean_paths(second, job["build_id"])["rc"]
        returned = []
        def finished_body(*args, orphan_sink):
            orphan_sink.append({"preclose": {}}); returned.append(True); return 2
        def finish_check(root, original_job, pending, code):
            self.assertEqual(returned, [True]); self.assertEqual(rc2.read_bytes(), b"2")
        with patch.object(runner, "_owned_lean_with_logs_body", side_effect=finished_body), \
                patch.object(cold, "finish_orphan", side_effect=finish_check) as finish:
            self.assertEqual(runner._owned_lean_main(job["command"], {}, second, rc2, job), 2)
        finish.assert_called_once()
        # Execute the actual Main cleanup stage with explicit, non-native resources.
        import builds
        trace, retained, saved = [], [], []
        class Guard:
            def __init__(self, name, fail=False):
                self.name, self.fail = name, fail
            def __exit__(self, *args):
                trace.append(self.name)
                if self.fail:
                    raise OSError("synthetic workspace close failure")
        def duplicate():
            trace.append("duplicate")
            return "synthetic retained guard"
        def close_channel():
            trace.append("channel-close")
        channel = types.SimpleNamespace(
            nonce="synthetic", job_name="synthetic", job_offer=None, offer=None, job_held=None,
            go=None, main_leaf_wait=None, terminal=None, phase="UNQUALIFIED", peer_closed=True,
            close=close_channel)
        state = {"context": None, "popen_entered": False, "streams": [],
                 "header_workspace_guard": Guard("workspace-close", fail=True),
                 "input_guard": Guard("input-close"),
                 "input_retention": types.SimpleNamespace(duplicate=duplicate)}
        record = builds._ordinary_lean_controller_record(job)
        reference = {"path": "synthetic-controller", "bytes": 1, "sha256": "c" * 64}
        def persist(api, root, path, value):
            trace.append("final-write")
            saved.append(copy.deepcopy(value))
            return reference
        with patch.object(builds, "_ordinary_lean_write", side_effect=persist):
            got = builds._ordinary_lean_finish_controller(runner, p, self.root, job,
                {"controller": self.root / "controller.json"}, state, record, None, channel,
                None, None, None, None, retained)
        self.assertIs(got, reference)
        self.assertEqual(trace, ["channel-close", "workspace-close", "duplicate", "input-close", "final-write"])
        self.assertEqual(retained, ["synthetic retained guard"])
        self.assertTrue(record["teardown"]["job_handles_closed"])
        self.assertFalse(record["teardown"]["input_guard_closed"])
        self.assertIn("HEADER_WORKSPACE_GUARD_CLOSE", [item["stage"] for item in saved[0]["errors"]])
        self.assertFalse(saved[0]["runtime_qualified"])
        self.assertFalse(saved[0]["baseline_qualified"])

    def test_orphan_go_reobservation_uses_complete_original_reader(self):
        for observed in (at(11), at(12), "2026-11-28T18:00:11+08:00"):
            with self.subTest(observed=observed):
                fixture = self.fixture(go_identity_updates={"observed_at_utc": observed})
                recorded = json.loads(fixture.sidecars["go_intent"].read_bytes())["identity"]
                self.assertNotEqual(recorded["observed_at_utc"],
                                    fixture.metadata["child_creation_identity"]["observed_at_utc"])
                result = fixture.consume()
                self.assertTrue(result["resource_terminal"], result)
                self.assertEqual(result["basis"], "ORIGINAL_COLD_MAIN_AND_RUNNER_WAITS")
                self.assertFalse(result["mathematical_pass"])
                self.assertEqual(result["proof_kind"], "NONE")
                self.assertFalse(fixture.metadata["runtime_qualified"])
                self.assertFalse(fixture.metadata["resource_quiescence_qualified"])

    def test_orphan_go_stable_identity_changes_fail_complete_reader(self):
        changes = (("basis", "PID_LOOKUP"), ("pid", 334), ("process_handle", 217),
            ("thread_id", 335), ("creation_filetime_100ns", ticks(10)),
            ("image_path", str(self.root / "another-lake.exe")), ("job_handle", 213),
            ("is_process_in_this_job", False), ("pid", 333.0),
            ("is_process_in_this_job", 1), ("extra_identity_field", True))
        for key, value in changes:
            with self.subTest(key=key, value=value):
                fixture = self.fixture(go_identity_updates={"observed_at_utc": at(11), key: value})
                result = fixture.consume()
                self.assertFalse(result["resource_terminal"], result)
                self.assertIn("ORPHAN_REAL_GO", result["reason"])

    def test_orphan_go_unordered_or_unzoned_observation_fails_complete_reader(self):
        changes = ((at(8), "ORPHAN_GO_OBSERVATION_ORDER"),
            (at(13), "ORPHAN_GO_OBSERVATION_ORDER"),
            ("2026-11-28T10:00:11+08:00", "ORPHAN_GO_OBSERVATION_ORDER"),
            ("2026-11-28T10:00:11", "TIME_ZONE"), (None, "TIME_STRING"))
        for observed, expected in changes:
            with self.subTest(observed=observed):
                fixture = self.fixture(go_identity_updates={"observed_at_utc": observed})
                result = fixture.consume()
                self.assertFalse(result["resource_terminal"], result)
                self.assertIn(expected, result["reason"])

    def test_complete_orphan_reader_requires_real_sql_and_preserves_resource_only_credit(self):
        fixture = self.fixture()
        value = fixture.consume()
        self.assertTrue(value["resource_terminal"], value)
        self.assertEqual(value["basis"], "ORIGINAL_COLD_MAIN_AND_RUNNER_WAITS")
        self.assertFalse(value["mathematical_pass"])
        self.assertNotIn("main_closure", value)
        self.assertFalse(fixture.metadata["resource_quiescence_qualified"])
        self.assertLess(max(path.stat().st_size for path in self.root.glob(".coord/build_exit/*.json")), 30000)
        fixture.db.execute("DELETE FROM events WHERE event_id=2")
        held = fixture.consume()
        self.assertFalse(held["resource_terminal"])
        self.assertIn("COMMITTED_MAIN_ACK_EVENT_REQUIRED", held["reason"])

    def test_missing_wait_changed_raw_or_unclosed_guard_and_old_terminal_hold(self):
        fixture = self.fixture()
        self.assertTrue(fixture.consume()["resource_terminal"])
        missing = fixture.coldpaths["observer_runner_wait"]; raw = missing.read_bytes(); missing.unlink()
        self.assertFalse(fixture.consume()["resource_terminal"])
        missing.write_bytes(raw)
        old = copy.deepcopy(fixture.preclose)
        fixture.preclose["final_job_state"]["accounting"]["ActiveProcesses"] = 1
        def repin():
            refs = fixture.complete["references"]
            refs["preclose"] = fixture.csave("orphan_preclose", fixture.preclose)
            fixture.teardown["preclose"] = refs["preclose"]
            refs["teardown"] = fixture.csave("orphan_teardown", fixture.teardown)
            fixture.complete["pinned_originals"] = cold.pin_originals(self.root,
                [fixture.preclose, fixture.teardown, refs])
            fixture.csave("observer_complete", fixture.complete)
        repin(); rejected = fixture.consume()
        self.assertFalse(rejected["resource_terminal"]); self.assertIn("QUERY_DECODE", rejected["reason"])
        fixture.preclose = old; fixture.teardown["input_guards_closed"] = False
        repin(); rejected = fixture.consume()
        self.assertFalse(rejected["resource_terminal"]); self.assertIn("AFTER_GUARDS", rejected["reason"])
        fixture.save("main_resource_terminal", {"schema": "MALFORMED_OLD_TERMINAL"})
        with patch.object(evidence, "_read_orphan_interval", side_effect=AssertionError("must not fall back")):
            self.assertFalse(fixture.consume()["resource_terminal"])

    def test_cold_recovery_uses_existing_failed_prep_done_and_wrong_basis_holds(self):
        fixture = self.fixture()
        db = self.root / "private.sqlite"
        fixture.row["finished_at"] = None
        columns = ",".join('"' + k + '" ' + ("INTEGER" if type(v) is int else "TEXT")
                           for k, v in fixture.row.items())
        fixture.db.execute("CREATE TABLE builds(" + columns + ")")
        fixture.db.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in fixture.row) + ")",
                           list(fixture.row.values()))
        fixture.db.commit()
        out = sqlite3.connect(db); fixture.db.backup(out); out.close()
        def connect(*args):
            conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row; return conn
        observation = fixture.consume()
        self.assertTrue(observation["resource_terminal"], observation)
        broker = dispatch.broker
        def prepare(conn, root, row, actual, reason):
            self.assertTrue(conn.in_transaction); self.assertEqual(actual, p.STOP_CODE)
            conn.execute("UPDATE builds SET state='FAILED',tokens=0 WHERE build_id=?", (row["build_id"],))
            return True
        complete = Mock(return_value={"phase": "COMPLETED", "proof_kind": "NONE"})
        args = types.SimpleNamespace(root=self.root, db=db)
        with patch.object(broker, "connect_read_only", side_effect=connect), \
                patch.object(broker, "connect", side_effect=connect), \
                patch.object(broker, "_owned_lean_resource_observation", return_value=observation) as observed, \
                patch.object(broker, "_owned_lean_prepare_resource_failure", side_effect=prepare) as prep, \
                patch.object(broker, "_owned_lean_complete_resource_failure", complete), \
                patch.object(broker.lean_lock, "native_slot_transition", return_value=nullcontext()), \
                patch.object(broker, "emit"):
            observed.return_value = dict(observation, basis="PID_ABSENCE_IS_NOT_PROOF")
            with self.assertRaisesRegex(ValueError, "COLD_RECOVERY_HOLD"):
                dispatch._recover_owned_fault(args, fixture.selection)
            prep.assert_not_called(); complete.assert_not_called()
            observed.return_value = observation
            self.assertEqual(dispatch._recover_owned_fault(args, fixture.selection), 0)
        prep.assert_called_once(); complete.assert_called_once_with(self.root, db, fixture.job["build_id"])
        conn = connect()
        try:
            row = conn.execute("SELECT state,tokens FROM builds").fetchone()
            self.assertEqual(tuple(row), ("FAILED", 0))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
