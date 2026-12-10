"""Explicit synthetic V4 wire and original-interval regression tests.

Every file/database here is newly created under TemporaryDirectory. No native
process or Lean compilation is simulated as scientific evidence. The interval
fixture executes the real original-chain reader, real protocol/ACK validation,
real tiny SQLite joins, raw-file hashes and final rereads. Only the installed
source locator and the independent Windows resource reader/validator are test
seams; those unchanged Windows layers require Main's actual run.
"""
from __future__ import annotations

import ast
from contextlib import ExitStack, closing
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch

import build_evidence_io as io
import build_input_manifest as inputs
import build_runner as runner
import builds
import build_terminal
import build_reuse as reuse
import ancestor_kernel as ancestor
import research_continuity as continuity
import owned_native_evidence as evidence
import owned_native_inputs as vectors
import owned_native_records as records
import owned_job_production_protocol as protocol

HERE = Path(__file__).resolve().parent


def compact(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def ticks(value):
    delta = protocol.instant(value) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10


def state(handle, *, duplicated, members=(), total=1):
    accounting = (0, 0, 0, 0, 0, total, len(members), total - len(members))
    limits = (0, 0, 0x2308, 0, 0, 8, 0, 0, 0)
    raw = {"schema": "OWNED_NAMED_JOB_QUERY_V1" if duplicated else records.native.QUERY_SCHEMA,
        "basis": "DUPLICATE_OF_ORIGINAL_CREATEJOB_HANDLE" if duplicated else "ORIGINAL_CREATEJOB_HANDLE",
        "job_handle": handle, "pointer_bytes": 8, "accounting_class": 1,
        "accounting_returned_bytes": 48, "accounting_hex": struct.pack("<qqqqIIII", *accounting).hex(),
        "limits_class": 2, "limits_returned_bytes": 64,
        "limits_hex": struct.pack("<qqI4xQQI4xQII", *limits).hex(),
        "observed_before_utc": "2026-11-28T00:00:04+00:00",
        "observed_after_utc": "2026-11-28T00:00:04+00:00"}
    return {"raw_query": raw, "accounting": dict(zip(records.native.ACCOUNTING_FIELDS, accounting)),
        "limits": dict(zip(records.native.LIMIT_FIELDS, limits)),
        "member_pids": list(members), "empty": not members}


class SyntheticInterval:
    """Private original-chain documents, not an assertion of Windows execution."""
    def __init__(self, root, *, version=4):
        self.root = root
        self.bid = "B-PRIVATE-SYNTHETIC-WIRE"
        self.target = "work/session/private-wire/observer.lean"
        self.paths = records._owned_lean_paths(root, self.bid)
        self.sidecars = runner._owned_lean_sidecars(self.paths["rc"])
        self.row = {"build_id": self.bid, "build_kind": "LEAN_FILE", "validated_target": self.target,
            "class": "B1", "command_origin": "MAIN_CANONICAL_BUILDER",
            "cmd": json.dumps(["lake", "env", "lean", self.target]), "content_key": "private-content",
            "source_fingerprint": "0" * 64, "task_id": "TASK-PRIVATE", "run_id": "RUN-PRIVATE",
            "worker_id": "WORKER-PRIVATE", "lease_id": "LEASE-PRIVATE",
            "source_request_id": "BR-PRIVATE", "source_request_sha256": "b" * 64,
            "provenance_status": "LEASE_AND_SCOPE_VALIDATED", "content_fingerprint": '{"private":true}',
            "pid": 102, "state": "DONE", "tokens": 0, "exit_code": 0}
        self.before = [self.write(root / name, raw=("private synthetic " + name + "\n").encode())
            for name in vectors._owned_lean_inputs("LEAN_FILE", self.target, input_profile=None)]
        self.row["source_fingerprint"] = self.before[-1]["sha256"]
        self.job = records.job_context(self.row)
        subject = {"schema": records.OWNED_LEAN_SUBJECT_SCHEMA, "mode": records.OWNED_LEAN_MODE,
            "job": self.job, "canonical_command": self.job["command"],
            "actual_command": [str(root / "lake.exe"), *self.job["command"][1:]],
            "cwd": str(root), "supervisor_pid": 102, "lean_num_threads": "1",
            "exit_path": self.paths["rc"].relative_to(root).as_posix(),
            "paths": {k: self.paths[k].relative_to(root).as_posix()
                      for k in ("stdout", "stderr", "metadata", "launch", "wait")},
            "inputs_before": self.before}
        schema = records.OWNED_LEAN_METADATA_SCHEMA
        if version == 4:
            schema = records.OWNED_LEAN_METADATA_SCHEMA_V4
            subject["metadata_schema"] = schema
        subject_sha = protocol.digest(subject)
        self.metadata = {"schema": schema, "state": "FINISHED", "subject": subject,
            "subject_sha256": subject_sha, "child_pid": 101, "child_returncode": 0,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "returncode": 0,
            "child_start_observed_before_utc": "2026-11-28T00:00:02+00:00",
            "child_start_observed_after_utc": "2026-11-28T00:00:03+00:00",
            "child_exit_observed_after_utc": "2026-11-28T00:00:04+00:00",
            "finished_at_utc": "2026-11-28T00:00:05+00:00", "wait_timeout_count": 0,
            "errors": [], "build_observation": None,
            "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
            "resource_quiescence_qualified": True, "runtime_qualified": False, "baseline_qualified": False}
        identity = {"basis": "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE", "pid": 101,
            "process_handle": 11, "thread_id": 12, "creation_filetime_100ns": ticks("2026-11-28T00:00:02.5+00:00"),
            "image_path": str(root / "lake.exe"), "observed_at_utc": "2026-11-28T00:00:02.5+00:00",
            "is_process_in_this_job": True, "job_handle": 13}
        self.metadata["child_creation_identity"] = identity
        launch = {"schema": records.OWNED_LEAN_LAUNCH_SCHEMA, "subject_sha256": subject_sha,
            "supervisor_pid": 102, "child_pid": 101, "child_creation_identity": identity,
            "createprocess_before_utc": self.metadata["child_start_observed_before_utc"],
            "createprocess_after_utc": self.metadata["child_start_observed_after_utc"]}
        self.metadata["launch"] = self.write(self.paths["launch"], launch)
        nonce = "e" * 32
        job_name = "Local\\FPG.production." + protocol.digest(self.job)[:16] + "." + nonce
        production_owner = {"job_name": job_name, "production_ack_required": True,
            "kill_on_close": True, "breakaway_allowed": False, "controller_in_own_job": False,
            "handle_inherited": False, "process_memory_limit": 1000000,
            "job_memory_limit": 2000000, "active_limit": 8}
        job_offer = {"schema": protocol.JOB_OFFER_SCHEMA, "nonce": nonce, "job": self.job,
            "owner": production_owner, "original_job_handle": 13}
        offer = {"schema": protocol.OFFER_SCHEMA, "nonce": nonce, "job": self.job,
            "owner": production_owner, "identity": identity, "original_job_handle": 13,
            "original_process_handle": 11, "inputs": self.before,
            "subject_sha256": subject_sha, "launch_reference": self.metadata["launch"]}
        owner = {"task_id": self.job["task_id"], "run_id": self.job["run_id"],
            "worker_id": self.job["worker_id"], "lease_id": self.job["lease_id"],
            "fencing_generation": 0, "attempt_id": "ATTEMPT-PRIVATE", "task_contract_sha256": "d" * 64,
            "admission_transaction_id": "TX-PRIVATE", "owner_role": "CHILD_WORKER"}
        holder = "BUILD:" + self.bid + ":B1"
        lock = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
            "holder": holder, "identity": {"dev": 1, "ino": 2, "size": len(holder.encode()),
                                            "mtime_ns": 1, "ctime_ns": 1}}
        authority = {"owner": owner, "fence_record": None,
            "lease": {**owner, "state": "ACTIVE", "invalidated_at": None,
                "issued_at": "2026-11-28T00:00:00+00:00", "expires_at": "2026-11-28T01:00:00+00:00"},
            "build": {**self.row, "state": "RUNNING", "tokens": 1, "exit_code": None},
            "original_lock": lock, "inputs": self.before,
            "policy": next(ref for ref in self.before if ref["path"] == "config/coordinator.toml")}
        command = [str(root / "python.exe"), "-B", "-X", "utf8", str(root / "tools/coordinator/build_runner.py"),
            str(self.paths["rc"]), json.dumps(self.job["command"], ensure_ascii=True),
            "MAIN_CANONICAL_BUILDER", records.OWNED_LEAN_MODE,
            json.dumps(self.job, ensure_ascii=True, sort_keys=True)]
        context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": self.job,
            "cwd": str(root), "supervisor_command": command, "controller_pid": 103,
            "wait_sync": True, "observation_grant_sha256": None, "inputs_before": self.before,
            "owner": owner, "original_lock": lock, "prelaunch_authority": None, "nonce": nonce,
            "job_name": job_name,
            "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB"}
        context_ref = self.write(self.paths["context"], context)
        supervisor_identity = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
            "pid": 102, "creation_filetime_100ns": ticks("2026-11-28T00:00:00.5+00:00"),
            "image_path": command[0], "observed_at_utc": "2026-11-28T00:00:01+00:00",
            "basis": "ORIGINAL_POPEN_HANDLE"}
        supervisor_launch = {"schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3",
            "context_sha256": context_ref["sha256"], "supervisor_pid": 102,
            "native_identity": supervisor_identity, "popen_before_utc": "2026-11-28T00:00:00+00:00",
            "popen_after_utc": "2026-11-28T00:00:01+00:00"}
        supervisor_ref = self.write(self.paths["supervisor_launch"], supervisor_launch)
        empty_custody = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1", "main_job_handle": 23,
            "same_named_job_object": True, "initial_state": state(23, duplicated=True, total=0)}
        custody = {"schema": "OWNED_JOB_MAIN_CUSTODY_V1",
            "basis": "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR",
            "same_named_job_object": True, "main_in_workload_job": False, "supervisor_in_workload_job": False,
            "duplicated_handles_inheritable": False, "job_name": job_name,
            "original_job_handle_in_supervisor": 13, "original_process_handle_in_supervisor": 11,
            "main_job_handle": 23, "leaf": identity, "supervisor": supervisor_identity,
            "empty_custody": empty_custody, "initial_state": state(23, duplicated=True, members=(101,))}
        custody_ref = self.write(self.paths["main_custody"], custody)
        held = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1", "nonce": nonce, "job_name": job_name,
            "job_offer_sha256": protocol.digest(job_offer), "empty_custody_sha256": protocol.digest(empty_custody),
            "main_job_handle": 23, "go_authorized": False}
        ack = protocol.make_ack(offer, custody, authority, event_id=2,
                               committed_at_utc="2026-11-28T00:00:03+00:00")
        ack_ref = self.write(self.paths["main_ack"], ack, pretty=True)
        chain = {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1",
            "job_offer": self.write(self.sidecars["job_offer"], job_offer),
            "main_job_held": self.write(self.sidecars["main_job_held"], held),
            "launch_offer": self.write(self.sidecars["launch_offer"], offer), "main_ack": ack_ref}
        intent = {"schema": "OWNED_JOB_GO_INTENT_V1", "nonce": nonce, "ack": ack_ref,
            "ack_sha256": protocol.digest(ack), "offer_sha256": protocol.digest(offer),
            "identity": {k: v for k, v in identity.items() if k != "observed_at_utc"}}
        chain["go_intent"] = self.write(self.sidecars["go_intent"], intent)
        go = {"schema": "OWNED_JOB_GO_RETURN_V1", "nonce": nonce, "ack_sha256": ack_ref["sha256"],
            "offer_sha256": protocol.digest(offer), "resume_previous_suspend_count": 1,
            "go_intent_reference": chain["go_intent"]}
        chain["go_return"] = self.write(self.sidecars["go_return"], go)
        native_wait = {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1", "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
            "pid": 101, "creation_filetime_100ns": identity["creation_filetime_100ns"],
            "actual_child_exit_code": 0, "returncode_kind": "ACTUAL_CHILD_EXIT"}
        chain["native_wait"] = self.write(self.sidecars["native_wait"], native_wait)
        wait = {"schema": records.OWNED_LEAN_WAIT_SCHEMA, "subject_sha256": subject_sha,
            "supervisor_pid": 102, "child_pid": 101, "creation_filetime_100ns": identity["creation_filetime_100ns"],
            "actual_child_exit_code": 0, "returncode_kind": "ACTUAL_CHILD_EXIT",
            "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "native_wait": chain["native_wait"]}
        self.metadata["original_wait"] = self.write(self.paths["wait"], wait)
        closes = [{"role": "hProcess", "handle": 11, "entered": True, "returned": True},
                  {"role": "hThread", "handle": 12, "entered": True, "returned": True}]
        chain["head_close"] = self.write(self.sidecars["head_close"], {
            "schema": "OWNED_JOB_RUNNER_HEAD_CLOSE_V1", "native_wait": chain["native_wait"], "observations": closes})
        main_wait = {"schema": "OWNED_JOB_MAIN_LEAF_WAIT_V1",
            "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "custody_sha256": protocol.digest(custody),
            "pid": 101, "creation_filetime_100ns": identity["creation_filetime_100ns"], "actual_child_exit_code": 0}
        main_wait_ref = self.write(self.paths["main_leaf_wait"], main_wait)
        chain["main_head_closed"] = self.write(self.sidecars["main_head_closed"], {
            "schema": "OWNED_JOB_MAIN_HEAD_CLOSED_V1", "runner_wait_sha256": chain["native_wait"]["sha256"],
            "main_wait": main_wait_ref, "actual_child_exit_code": 0, "original_job_still_held": True})
        chain["resources"] = self.write(self.paths["resources"], {"schema": "EXPLICIT_RESOURCE_VALIDATOR_TEST_SEAM"})
        resource_ownership = {"schema": "ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1",
            "job_name": job_name, "job_handle_inherited": False,
            "scope": "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES", "supervisor_pid": 102,
            "controller_in_own_job": False, "limit_flags": 0x2308, "kill_on_close": True,
            "breakaway_allowed": False, "process_memory_limit_bytes": 1000000,
            "job_memory_limit_bytes": 2000000, "active_process_limit": 8}
        for name in ("stdout", "stderr"):
            self.metadata[name] = self.write(self.paths[name], raw=("private " + name + "\n").encode())
        terminal = {"schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": self.job, "subject_sha256": subject_sha,
            "owner": production_owner, "resource_ownership": resource_ownership, "chain": dict(chain),
            "actual_child_exit_code": 0, "original_wait": self.metadata["original_wait"],
            "head_handles_closed": closes, "final_job_state": state(13, duplicated=False),
            "outputs": {k: self.metadata[k] for k in ("stdout", "stderr")}, "errors": [],
            "verified_empty": True, "finished_at_utc": self.metadata["finished_at_utc"]}
        chain["terminal"] = self.write(self.sidecars["terminal"], terminal)
        self.metadata["owned_job"] = chain
        closure = {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "custody_sha256": protocol.digest(custody),
            "actual_supervisor_exit_code": 0, "actual_child_exit_code": 0, "main_leaf_wait": main_wait_ref,
            "runner_terminal": chain["terminal"], "verified_empty": True, "verified_job_empty": True,
            "head_never_offered": False, "final": state(23, duplicated=True)}
        closure_ref = self.write(self.paths["main_closure"], closure)
        controller_wait = {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "context_sha256": context_ref["sha256"],
            "supervisor_pid": 102, "creation_filetime_100ns": supervisor_identity["creation_filetime_100ns"],
            "actual_supervisor_exit_code": 0, "basis": "ORIGINAL_POPEN_WAIT", "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}
        controller_wait_ref = self.write(self.paths["controller_wait"], controller_wait)
        main_chain = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1", "protocol_schema": protocol.SCHEMA,
            "nonce": nonce, "job_name": job_name, "job_offer_sha256": protocol.digest(job_offer),
            "launch_offer_sha256": protocol.digest(offer), "main_job_held": held, "main_custody": custody_ref,
            "main_ack": ack_ref, "go": go, "main_leaf_wait": main_wait_ref, "main_closure": closure_ref,
            "runner_terminal": chain["terminal"], "phase": "TERMINAL_REPORTED", "peer_closed": True,
            "main_job_offer": chain["job_offer"], "main_empty_custody": None}
        resource_terminal = self.write(self.paths["main_resource_terminal"], {
            "schema": "EXPLICIT_MAIN_RESOURCE_TEST_SEAM"})
        self.controller = {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": self.job, "state": "WAITED",
            "context": context_ref, "launch": supervisor_ref, "handoff": None, "original_wait": controller_wait_ref,
            "supervisor_pid": 102, "supervisor_creation_identity": supervisor_identity,
            "popen_after_utc": supervisor_launch["popen_after_utc"], "finished_at_utc": "2026-11-28T00:00:06+00:00",
            "actual_supervisor_exit_code": 0, "popen_entered": True, "pid_committed": True, "errors": [],
            "wait_timeout_count": 0, "build_observation": None, "inputs_after": self.before,
            "owned_job": main_chain, "native_identity_scope": context["native_identity_scope"],
            "resource_quiescence_qualified": True, "runtime_qualified": False, "baseline_qualified": False,
            "resource_terminal": resource_terminal, "teardown": {"job_handles_closed": True, "input_guard_closed": True}}
        self.controller_ref = self.write(self.paths["controller"], self.controller)
        if version == 4:
            self.metadata["inputs_after_ref"] = runner._owned_lean_save_inputs_after(
                root, self.paths["inputs_after"], self.metadata, self.before)
        else:
            self.metadata["inputs_after"] = deepcopy(self.before)
        self.metadata_ref = self.write(self.paths["metadata"], self.metadata)
        self.write(self.paths["pending_rc"], raw=b"0")
        os.link(self.paths["pending_rc"], self.paths["rc"])
        self.resource_safety = {"resource_terminal": True, "reason": "", "terminal_reference": resource_terminal}
        self.resource_observation = {"binding": chain["resources"], "reason": ""}
        self.db = root / ".coord/state.sqlite"
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts,event_type,agent,task_id,run_id,build_id,payload)")
            grant = {"class": "B1", "drain": True, "resource_lock_receipt": lock,
                "ordinary_runner_mode": records.OWNED_LEAN_MODE, "ordinary_execution_protocol": protocol.SCHEMA}
            ack_event = {"kind": "OWNED_JOB_MAIN_ACK_V1", "schema": "ORDINARY_LEAN_MAIN_ACK_EVENT_V3",
                "job_sha256": protocol.digest(self.job), "offer_sha256": protocol.digest(offer),
                "custody_sha256": ack["custody_sha256"], "authority_sha256": protocol.digest(authority),
                "original_lock": lock, "owner": owner}
            for number, kind, body in ((1, "BUILD_GRANTED", grant), (2, "PROGRESS", ack_event)):
                conn.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", (number, ack["committed_at_utc"],
                    kind, "main", self.job["task_id"], self.job["run_id"], self.bid, json.dumps(body)))
            columns = ",".join('"' + key + '" ' + ("INTEGER" if type(value) is int else "TEXT")
                               for key, value in self.row.items())
            conn.execute("CREATE TABLE builds(" + columns + ")")
            conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")", tuple(self.row.values()))
            conn.commit()
        if self.db.stat().st_size >= 1 << 20:
            raise AssertionError("private database must stay below 1 MiB")

    def write(self, path, value=None, *, raw=None, pretty=False):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw if raw is not None else protocol.payload(value) if pretty else compact(value))
        return io._ordinary_lean_read(self.root, path)[1]

    def seams(self):
        stack = ExitStack()
        stack.enter_context(patch.object(records, "check_source_origin", return_value=None))
        stack.enter_context(patch.object(evidence, "read_resource_interval", return_value=self.resource_safety))
        stack.enter_context(patch.object(evidence.resources, "validate_receipt", return_value=self.resource_observation))
        return stack

    def consume(self):
        with self.seams():
            return evidence.read_original_interval(self.root, self.row, 0)

    def save_metadata(self):
        self.metadata_ref = self.write(self.paths["metadata"], self.metadata)

    def save_after(self, value=None, *, raw=None):
        if value is None and raw is None:
            value = json.loads(self.paths["inputs_after"].read_bytes())
        ref = self.write(self.paths["inputs_after"], value, raw=raw)
        self.metadata["inputs_after_ref"] = ref
        self.save_metadata()
        return ref

    def add_main_pass(self):
        observed = self.consume()
        payload = {"kind": "BUILD_RESULT", "class": "B1", "stale_input": False,
            "actual_process_kind": "LAKE_CHILD", "child_termination_reason": "",
            **{k: True for k in ("strict_inputs_current", "resource_quiescence_qualified", "execution_observed",
                "supervisor_exit_observed", "process_started", "resource_lock_receipt_present", "resource_lock_released")},
            **{k: 0 for k in ("exit_code", "actual_process_exit_code", "supervisor_exit_code")},
            **{k: self.row["content_key"] for k in ("content_key", "admission_content_key", "recomputed_content_key")},
            **{k: self.row["content_fingerprint"] for k in ("content_fingerprint", "recomputed_content_fingerprint")},
            "verified_metadata": self.metadata_ref, "verified_stdout": self.metadata["stdout"],
            "resource_observation": self.resource_observation, "ordinary_lean_original_wait": observed["wait_ref"],
            "ordinary_lean_controller": observed["controller_ref"], "owned_job_main_ack": observed["ack_ref"],
            "owned_job_main_closure": observed["closure_ref"]}
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO events VALUES(3,?,'BUILD_PASS','main',?,?,?,?)",
                         ("2026-11-28T00:00:07+00:00", self.row["task_id"], self.row["run_id"], self.bid, json.dumps(payload)))
            conn.commit()


class OriginalIntervalWireTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="owned-wire-private-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.f = SyntheticInterval(self.root)

    def test_real_file_full_chain_and_private_ack_db_preserve_v4_raw(self):
        observed = self.f.consume()
        self.assertEqual(observed["metadata"], self.f.metadata)
        self.assertEqual(observed["metadata"]["schema"], records.OWNED_LEAN_METADATA_SCHEMA_V4)
        self.assertNotIn("inputs_after", observed["metadata"])
        self.assertIn(self.f.metadata["inputs_after_ref"], observed["checked"])
        self.assertEqual(observed["inputs"], self.f.before)
        self.assertNotIn("mathematical_acceptance", observed)

    def test_historical_v3_still_uses_exact_inline_wire(self):
        with tempfile.TemporaryDirectory(prefix="owned-wire-v3-") as temp:
            f = SyntheticInterval(Path(temp).resolve(), version=3)
            before = f.paths["metadata"].read_bytes()
            self.assertEqual(f.consume()["metadata"], f.metadata)
            self.assertEqual(f.paths["metadata"].read_bytes(), before)
            self.assertFalse(f.paths["inputs_after"].exists())
            self.assertEqual(runner._owned_lean_metadata_bytes(f.metadata), before)

    def test_missing_after_never_falls_back_to_before(self):
        self.f.paths["inputs_after"].unlink()
        with self.assertRaises(FileNotFoundError): self.f.consume()

    def test_same_size_mtime_sidecar_replacement_is_rejected(self):
        path = self.f.paths["inputs_after"]
        st, raw = path.stat(), path.read_bytes()
        changed = raw.replace(self.f.before[0]["sha256"].encode(), b"0" * 64, 1)
        self.assertEqual(len(changed), len(raw))
        path.write_bytes(changed)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "V4_INPUTS_AFTER_REFERENCE"): self.f.consume()

    def test_truncated_sidecar_and_false_reference_lengths_are_rejected(self):
        ref = deepcopy(self.f.metadata["inputs_after_ref"])
        for bad in (False, float(ref["bytes"]), ref["bytes"] - 1, 30000):
            self.f.metadata["inputs_after_ref"] = {**ref, "bytes": bad}
            self.f.save_metadata()
            with self.subTest(bad=bad), self.assertRaises((ValueError, protocol.Refused)):
                self.f.consume()
        self.f.metadata["inputs_after_ref"] = ref
        self.f.save_metadata()
        self.f.paths["inputs_after"].write_bytes(b"{")
        with self.assertRaises(ValueError): self.f.consume()

    def test_other_build_and_same_build_wrong_suffix_are_rejected(self):
        original = deepcopy(self.f.metadata["inputs_after_ref"])
        for path in (original["path"].replace(self.f.bid, "B-OTHER"),
                     original["path"].replace(".owned.inputs.after.json", ".other.json")):
            new = self.f.write(self.root / path, raw=self.f.paths["inputs_after"].read_bytes())
            self.f.metadata["inputs_after_ref"] = new
            self.f.save_metadata()
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "REFERENCE_SCOPE"):
                self.f.consume()

    def test_sidecar_exact_fields_and_interval_identity_are_required(self):
        original = json.loads(self.f.paths["inputs_after"].read_bytes())
        for mutate in (
            lambda v: v.update(extra=True), lambda v: v.pop("original_wait"),
            lambda v: v.update(build_id="B-OTHER"), lambda v: v.update(subject_sha256="0" * 64),
            lambda v: v.update(schema="OWNED_LEAN_INPUTS_AFTER_V999")):
            value = deepcopy(original); mutate(value); self.f.save_after(value)
            with self.subTest(value=value.keys()), self.assertRaisesRegex(ValueError, "AFTER_INTERVAL"):
                self.f.consume()

    def test_original_wait_reference_cannot_be_transplanted(self):
        original = json.loads(self.f.paths["inputs_after"].read_bytes())
        for key, bad in (("path", ".coord/build_exit/B-OTHER.ordinary.wait.json"),
                         ("sha256", "0" * 64), ("bytes", original["original_wait"]["bytes"] + 1)):
            value = deepcopy(original); value["original_wait"][key] = bad; self.f.save_after(value)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "AFTER_ORIGINAL_WAIT"):
                self.f.consume()

    def test_complete_after_vector_order_duplicates_and_scalar_types_are_enforced(self):
        original = json.loads(self.f.paths["inputs_after"].read_bytes())
        vectors_bad = [[], original["inputs_after"][:-1], list(reversed(original["inputs_after"])),
                       original["inputs_after"] + [original["inputs_after"][0]]]
        bad_scalar = deepcopy(original["inputs_after"]); bad_scalar[0]["bytes"] = float(bad_scalar[0]["bytes"])
        vectors_bad.append(bad_scalar)
        changed = deepcopy(original["inputs_after"]); changed[-1]["sha256"] = "0" * 64; vectors_bad.append(changed)
        for value in vectors_bad:
            self.f.save_after({**original, "inputs_after": value})
            with self.subTest(length=len(value)), self.assertRaises((ValueError, protocol.Refused)):
                self.f.consume()

    def test_duplicate_keys_and_nonfinite_numbers_cannot_be_hidden_in_sidecar(self):
        raw = self.f.paths["inputs_after"].read_bytes()
        duplicated = raw.replace(b'"schema":', b'"schema":"duplicate","schema":', 1)
        self.f.save_after(raw=duplicated)
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"): self.f.consume()
        value = json.loads(raw); value["inputs_after"][0]["bytes"] = float("nan")
        self.f.save_after(raw=(json.dumps(value) + "\n").encode())
        with self.assertRaises(protocol.Refused): self.f.consume()

    def test_versions_are_mutually_exclusive_and_subject_bound(self):
        original = deepcopy(self.f.metadata)
        changes = ({"inputs_after": self.f.before}, {"schema": records.OWNED_LEAN_METADATA_SCHEMA},
                   {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V999"})
        for update in changes:
            self.f.metadata = {**deepcopy(original), **update}; self.f.save_metadata()
            with self.subTest(update=update.keys()), self.assertRaises(ValueError): self.f.consume()
        self.f.metadata = deepcopy(original); self.f.metadata["subject"].pop("metadata_schema")
        self.f.save_metadata()
        with self.assertRaisesRegex(ValueError, "WIRE_BINDING"): self.f.consume()

    def test_original_subject_and_wait_prevent_downgrade_even_after_reencoding(self):
        self.f.metadata["schema"] = records.OWNED_LEAN_METADATA_SCHEMA
        self.f.metadata["subject"].pop("metadata_schema")
        self.f.metadata["subject_sha256"] = protocol.digest(self.f.metadata["subject"])
        self.f.metadata["inputs_after"] = self.f.before
        self.f.metadata.pop("inputs_after_ref")
        self.f.save_metadata()
        with self.assertRaisesRegex(ValueError, "V3_NATIVE_LAUNCH"): self.f.consume()

    def test_metadata_and_wait_exit_codes_require_exact_int_not_bool_or_float(self):
        original = deepcopy(self.f.metadata)
        for key in ("child_returncode", "returncode"):
            for bad in (False, 0.0):
                self.f.metadata = deepcopy(original); self.f.metadata[key] = bad; self.f.save_metadata()
                with self.subTest(key=key, bad=bad), self.assertRaisesRegex(ValueError, "NATIVE_OUTCOME"):
                    self.f.consume()
        self.f.metadata = original
        wait = json.loads(self.f.paths["wait"].read_bytes())
        for bad in (False, 0.0):
            current = {**wait, "actual_child_exit_code": bad}
            ref = self.f.write(self.f.paths["wait"], current)
            self.f.metadata["original_wait"] = ref
            after = json.loads(self.f.paths["inputs_after"].read_bytes()); after["original_wait"] = ref
            self.f.save_after(after)
            with self.subTest(wait_exit=bad), self.assertRaisesRegex(ValueError, "BOUND_NATIVE_WAIT"):
                self.f.consume()

        # The remaining bound exit-bearing documents must not exploit Python's
        # False == 0 or 0.0 == 0 equality. Fresh private fixtures isolate each join.
        for name, key, reason in (
            ("main_head_closed", "actual_child_exit_code", "MAIN_HEAD_CLOSED_ACK"),
            ("terminal", "actual_child_exit_code", "DURABLE_RUNNER_TERMINAL"),
            ("main_closure", "actual_child_exit_code", "INDEPENDENT_MAIN_JOB_CLOSURE"),
            ("main_closure", "actual_supervisor_exit_code", "INDEPENDENT_MAIN_JOB_CLOSURE")):
            for bad in (False, 0.0):
                with tempfile.TemporaryDirectory(prefix="owned-exit-type-") as tmp:
                    f = SyntheticInterval(Path(tmp).resolve())
                    path = f.paths[name] if name == "main_closure" else f.sidecars[name]
                    value = json.loads(path.read_bytes()); value[key] = bad
                    ref = f.write(path, value)
                    if name == "main_closure":
                        f.controller["owned_job"][name] = ref
                        f.write(f.paths["controller"], f.controller)
                    else:
                        f.metadata["owned_job"][name] = ref
                        f.save_metadata()
                    with self.subTest(document=name, key=key, value=bad), self.assertRaisesRegex(ValueError, reason):
                        f.consume()

    def test_metadata_unknown_fields_or_duplicate_keys_are_rejected(self):
        self.f.metadata["invented_paid"] = True; self.f.save_metadata()
        with self.assertRaisesRegex(ValueError, "STRICT_V3_METADATA_REQUIRED"): self.f.consume()
        self.f.metadata.pop("invented_paid"); self.f.save_metadata()
        raw = self.f.paths["metadata"].read_bytes()
        self.f.paths["metadata"].write_bytes(raw.replace(b'"schema":', b'"schema":"duplicate","schema":', 1))
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"): self.f.consume()

    def test_both_v4_receipts_have_a_strict_actual_byte_limit(self):
        for path in (self.f.paths["metadata"], self.f.paths["inputs_after"]):
            raw = path.read_bytes()
            path.write_bytes(raw.rstrip() + b" " * (30000 - len(raw.rstrip())))
            if path == self.f.paths["inputs_after"]:
                self.f.metadata["inputs_after_ref"] = io._ordinary_lean_read(self.root, path)[1]
                self.f.save_metadata()
            with self.subTest(path=path.name), self.assertRaises(ValueError): self.f.consume()
            path.write_bytes(raw)

    def test_final_raw_reread_detects_sidecar_change_after_initial_verification(self):
        original = io._ordinary_lean_read
        touched = False
        def read(root, path, limit=None):
            nonlocal touched
            result = original(root, path, limit)
            if Path(path) == self.f.paths["pending_rc"] and not touched:
                touched = True
                self.f.paths["inputs_after"].write_bytes(b"{}\n")
            return result
        with patch.object(io, "_ordinary_lean_read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "EVIDENCE_CHANGED_BEFORE_RETURN"): self.f.consume()
        self.assertTrue(touched)

    def test_original_ack_db_and_atomic_rc_are_still_required(self):
        with closing(sqlite3.connect(self.f.db)) as conn:
            conn.execute("UPDATE events SET agent='foreign' WHERE event_id=2"); conn.commit()
        with self.assertRaisesRegex(records.PolicyError, "COMMITTED_MAIN_ACK_EVENT_REQUIRED"): self.f.consume()
        with closing(sqlite3.connect(self.f.db)) as conn:
            conn.execute("UPDATE events SET agent='main' WHERE event_id=2"); conn.commit()
        self.f.paths["rc"].unlink(); self.f.paths["rc"].write_bytes(b"0")
        with self.assertRaisesRegex(ValueError, "ATOMIC_CANONICAL_RUNNER_RC"): self.f.consume()

    def test_main_join_keeps_v4_and_remains_historical_without_math_credit(self):
        self.f.add_main_pass()
        with self.f.seams(), closing(sqlite3.connect(self.f.db)) as conn:
            conn.row_factory = sqlite3.Row
            _, observed, _, raw = evidence.read_main_interval(self.root, conn, self.f.bid, "B1", "LEAN_FILE")
        self.assertEqual(raw, self.f.metadata)
        self.assertEqual(raw["schema"], records.OWNED_LEAN_METADATA_SCHEMA_V4)
        self.assertFalse(observed["inputs_current"])
        self.assertFalse(observed["mathematical_acceptance"])
        self.assertNotIn("mathematical_sources_current", observed)

    def test_main_join_final_metadata_read_cannot_hide_changed_sidecar(self):
        self.f.add_main_pass()
        original = inputs.read_bound
        def read(root, reference, *args, **kwargs):
            result = original(root, reference, *args, **kwargs)
            if reference == self.f.metadata_ref:
                self.f.paths["inputs_after"].write_bytes(b"{}\n")
            return result
        with self.f.seams(), patch.object(inputs, "read_bound", side_effect=read), closing(sqlite3.connect(self.f.db)) as conn:
            conn.row_factory = sqlite3.Row
            with self.assertRaisesRegex(ValueError, "INPUTS_AFTER_REFERENCE"):
                evidence.read_main_interval(self.root, conn, self.f.bid, "B1", "LEAN_FILE")

    def test_main_retention_collects_sidecar_and_its_original_wait(self):
        raw, refs = builds._terminal_evidence_references(self.root, self.f.row, io)
        self.assertEqual(raw, self.f.metadata)
        self.assertIn(self.f.metadata["inputs_after_ref"], refs)
        self.assertIn(self.f.metadata["original_wait"], refs)
        self.assertEqual(len(refs), len({ref["path"] for ref in refs}))


    def test_main_version_dispatch_preserves_v3_v4_and_never_falls_back_to_v2(self):
        for version in (3, 4):
            with self.subTest(version=version), tempfile.TemporaryDirectory(prefix="owned-dispatch-") as tmp:
                f = SyntheticInterval(Path(tmp).resolve(), version=version)
                expected = {"terminal": True, "explicit_dispatch_test_seam": True}
                with patch.object(build_terminal, "ordinary_runtime", return_value=runner), \
                     patch.object(build_terminal, "_owned_lean_terminal_observation", return_value=expected) as owned, \
                     patch.object(build_terminal, "_ordinary_lean_terminal_observation_v2") as old:
                    self.assertEqual(builds._ordinary_lean_terminal_observation(f.root, f.row, 0), expected)
                    owned.assert_called_once(); old.assert_not_called()
                    with closing(sqlite3.connect(f.db)) as conn:
                        conn.execute("UPDATE events SET payload='{}' WHERE event_id=1"); conn.commit()
                    self.assertFalse(builds._ordinary_lean_terminal_observation(f.root, f.row, 0)["terminal"])
                    self.assertEqual(owned.call_count, 1); old.assert_not_called()

    def test_ancestor_uses_same_v4_main_chain_and_still_rejects_source_or_lock_drift(self):
        self.f.add_main_pass()
        target = self.f.before[-1]
        with self.f.seams(), closing(sqlite3.connect(self.f.db)) as conn:
            conn.row_factory = sqlite3.Row
            result = ancestor._recorded_owned_native_build(self.root, conn, self.f.row, target)
            self.assertEqual(result["metadata"]["schema"], records.OWNED_LEAN_METADATA_SCHEMA_V4)
            self.assertFalse(result["terminal"]["mathematical_acceptance"])
            consumer = self.root / "tools/coordinator/build_runner.py"
            consumer.write_bytes(b"new current controller text\n")
            again = ancestor._recorded_owned_native_build(self.root, conn, self.f.row, target)
            self.assertIn("tools/coordinator/build_runner.py", again["controller_drift"])
            for ref in (target, next(ref for ref in self.f.before if ref["path"] == "lean-toolchain")):
                path = self.root / ref["path"]; raw, st = path.read_bytes(), path.stat()
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
                with self.subTest(path=ref["path"]), self.assertRaises((ValueError, ancestor.AncestorKernelError)):
                    ancestor._recorded_owned_native_build(self.root, conn, self.f.row, target)
                path.write_bytes(raw)

    def test_reuse_callback_keeps_real_wire_and_requires_original_qualified_observation(self):
        # This exercises the reuse adapter's callback contract, not a currentness
        # assertion: the real original-chain observation above is historical.
        observed = {"terminal": True, "child_returncode": 0, "child_pid": 101, "reason": "",
            "resource_quiescence_qualified": True, "inputs_current": True,
            "controller_wait_observed": True, "canonical_runner_returncode": 0,
            "supervisor_returncode_basis": "ORIGINAL_CONTROLLER_POPEN_WAIT",
            "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
            "metadata_path": self.f.metadata_ref["path"], "original_wait": self.f.metadata["original_wait"],
            "controller": self.f.controller_ref, "main_ack": self.f.metadata["owned_job"]["main_ack"],
            "main_job_closure": io._ordinary_lean_read(self.root, self.f.paths["main_closure"])[1]}
        payload = {"child_pid": 101, "strict_inputs_current": True, "resource_quiescence_qualified": True,
            "native_identity_scope": observed["native_identity_scope"], "canonical_runner_returncode": 0,
            "supervisor_returncode_basis": observed["supervisor_returncode_basis"],
            "ordinary_lean_original_wait": observed["original_wait"], "ordinary_lean_controller": observed["controller"],
            "owned_job_main_ack": observed["main_ack"], "owned_job_main_closure": observed["main_job_closure"]}
        grant = {"ordinary_execution_protocol": protocol.SCHEMA, "ordinary_runner_mode": records.OWNED_LEAN_MODE}
        for schema in records.OWNED_LEAN_METADATA_SCHEMAS:
            meta = {**self.f.metadata, "schema": schema}
            actual = reuse._qualified_owned_observation(self.root, self.f.row, payload, grant, meta,
                                                        lambda *args: deepcopy(observed))
            self.assertEqual(actual["schema"], schema)
            self.assertIsNone(reuse._qualified_owned_observation(self.root, self.f.row, payload, grant, meta, None))
            for key, bad in (("inputs_current", False), ("child_returncode", False), ("controller_wait_observed", False)):
                self.assertIsNone(reuse._qualified_owned_observation(self.root, self.f.row, payload, grant, meta,
                    lambda *args: {**observed, key: bad}))

    def test_governance_counts_actual_v4_child_fact_without_mathematical_credit(self):
        self.f.add_main_pass()
        with closing(sqlite3.connect(self.f.db)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("ALTER TABLE builds ADD COLUMN started_at TEXT")
            conn.execute("UPDATE builds SET started_at='2026-11-28T00:00:00+00:00'")
            conn.execute("INSERT INTO events VALUES(0,?,'PROGRESS','main',?,?,?,?)", (
                "2026-11-27T23:59:59+00:00", self.f.row["task_id"], self.f.row["run_id"], self.f.bid,
                json.dumps({"kind": continuity.GOVERNANCE_KIND, "action": "ATTEMPT"})))
            terminal = {"event_id": 4, "task_id": self.f.row["task_id"], "run_id": self.f.row["run_id"]}
            result = continuity._governance_native_execution(conn, self.root, terminal, -1, strict=True)
            self.assertEqual(result, {"event_id": 3, "status": "VERIFIED", "reason": ""})
            self.assertNotIn("mathematical_acceptance", result)
            self.f.metadata["child_returncode"] = False; self.f.save_metadata()
            payload = json.loads(conn.execute("SELECT payload FROM events WHERE event_id=3").fetchone()[0])
            payload["verified_metadata"] = self.f.metadata_ref
            conn.execute("UPDATE events SET payload=? WHERE event_id=3", (json.dumps(payload),))
            with self.assertRaisesRegex(continuity.ContinuityError, "GOVERNANCE_CHILD_METADATA_INVALID"):
                continuity._governance_native_execution(conn, self.root, terminal, -1, strict=True)


# Actual input references copied from the failed run's EXISTING context only.
# Context SHA256 a86367be2632b6034d9ad2a5c2be16e09aa75d98ac62e6f67d721be8ac66d52a.
# These are sizing data, never a synthetic replacement for missing metadata.
ACTUAL_INPUT_REFERENCES = json.loads('[{"bytes":122589,"path":"tools/coordinator/build_runner.py","sha256":"338e42371f627275ddc63b61f80c2b5ce8e2e6da437b9132143e5483b57fa905"},{"bytes":243782,"path":"tools/coordinator/builds.py","sha256":"07c7c441ceb0e4f0dff5eea0e66339711645baace06df037f1a2877c843fe8b1"},{"bytes":36058,"path":"tools/coordinator/build_resources.py","sha256":"0f7d3728f2e311706fd581f0181f30f870aa48266a5acd58411db152560ef3ab"},{"bytes":5630,"path":"config/coordinator.toml","sha256":"4de4b95a9a3930381b4594f97d54dcea5032ca50c8e9651ce053b08bef412ae3"},{"bytes":29651,"path":"tools/coordinator/full_build_guard_r12.py","sha256":"9b090b7e7fd688807550ffd2c80165562a0f95bb499767fad5605d4fbdf8ddde"},{"bytes":31406,"path":"tools/coordinator/basis_inventory.py","sha256":"626337e7dbf90233937a3fb17b4c329269181e559e1699cd3b764c4b78c86667"},{"bytes":8288,"path":"tools/coordinator/interrupted_generation_recovery.py","sha256":"8414168ab58ced12320ff34f184a8e6e4c04ee228a4cf3d9e335c48a8653e7cb"},{"bytes":24315,"path":"tools/coordinator/build_request_queue.py","sha256":"fc302de303af56b81097f787bee11ecc28b47ee7b29d46527d815b9351a4a3dc"},{"bytes":15111,"path":"tools/coordinator/build_resource_native.py","sha256":"238a1b5b45566915be265d2814afc4fcbdcc0e603e322f243127ba8d24d6f606"},{"bytes":33297,"path":"tools/coordinator/build_input_manifest.py","sha256":"5c19fd39b781a07b17250ceab3d2645d7f217afad15b89622998b7cffd570c4e"},{"bytes":17308,"path":"tools/coordinator/leaf_command_profile.py","sha256":"e97aa9a2b275877a5476170715081b28ae61b2fed30c7574732404754e67f2b8"},{"bytes":15202,"path":"tools/coordinator/leaf_compilation_evidence.py","sha256":"5b25e0ca8c3d0a778fc4aa7b9dd7a99bae6e57c94af539de375f5ff146617dfe"},{"bytes":41543,"path":"tools/coordinator/owned_job_production_protocol.py","sha256":"8c6bf93a55128765a5eaf631c40a71ce1fb50e0262816ec1ad025a75f98436d2"},{"bytes":21270,"path":"tools/coordinator/owned_job_production_backend.py","sha256":"75362119494000923601bf32bf8c5c8d8ea8f4933b5b1f5a34d585de940da214"},{"bytes":34088,"path":"tools/coordinator/owned_job_controller.py","sha256":"4d7a23e1ccd0fb213e89d1f5a5e859396cdf332c036b709b48a6100a9ac655fb"},{"bytes":42860,"path":"tools/coordinator/arch2_job_members.py","sha256":"3c1b7a1b8c2a8713710c8fd8e37bc3c27c19e230f186da8cb8df7067908c53f2"},{"bytes":17914,"path":"tools/coordinator/lean_resource_lock.py","sha256":"c3655f919a8da85a7e1ff9f8d813c7d9f1f4449a801a76a530afc25ce8be4916"},{"bytes":17527,"path":"tools/coordinator/frontier_authority.py","sha256":"b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb"},{"bytes":18622,"path":"tools/coordinator/frontier_continuation.py","sha256":"84cb828377f040440f018c00925c38102ba20ffd5dfd33e7ceaa5a536cdc36f6"},{"bytes":35298,"path":"tools/coordinator/worker_protocol.py","sha256":"f0ee6f4a2f293a0517bb160a1561488c5f905efa1c21ed0b785920efc5d50b50"},{"bytes":39353,"path":"tools/coordinator/scoped_paid_windows_change_bindings_r12.py","sha256":"b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033"},{"bytes":26693,"path":"tools/coordinator/policy.py","sha256":"bcccf3db8e08e5c93985d7ceda62edca7a359f720f00c73490c9b36ffa59212e"},{"bytes":34671,"path":"tools/coordinator/store.py","sha256":"172cfcdfd52f9d8ad2d2d00bbee3b3cb126852565e0be6941de9a19795b5f4fc"},{"bytes":57848,"path":"tools/coordinator/core.py","sha256":"9b2a97fa040c78fc130da570b0ca02a10560378ac39975a86a536ce3fefc3b36"},{"bytes":36074,"path":"tools/coordinator/stage_policy.py","sha256":"3d477935036f28a493f553a2f2b7f4fa0f1a9698f57f76ead263489029690004"},{"bytes":29,"path":"lean-toolchain","sha256":"cdbc6c372a2b37ad94430a6cec69cedfa4d36f255bfd968773fd91bf7a1746bf"},{"bytes":3155,"path":"lake-manifest.json","sha256":"a1b01d8d7172f3d28c9bf46750a9f0e1df611b36d4b91e552b468aa445e42702"},{"bytes":507,"path":"lakefile.toml","sha256":"c501d8834e47eeccbf2a2ab9c5e079d35f44042b90598748670c4289c88b48a7"},{"bytes":23484,"path":"tools/coordinator/artifact_header_inputs.py","sha256":"e5cd152a04e8324ba7911e63e15a071c0f62fe517f9358f53f79dbf3c71d42f4"},{"bytes":26559,"path":"tools/coordinator/artifact_import_graph.py","sha256":"9fa5c2558bf36b6f6f19d8489d9a3ef6460cbcec5a176306e3205d2b14d3cf1b"},{"bytes":28930,"path":"tools/coordinator/arch7_history.py","sha256":"7778e2f173f62ee104cd91b79762e1f6d4989b12c6eec904a5b64f37d048c5df"},{"bytes":17275,"path":"tools/coordinator/certification_task_contract.py","sha256":"2d159b3a6949232ce1c4cc95380f40f3ee4fef9e94b629e31abf27ef30663878"},{"bytes":51122,"path":"tools/coordinator/literature.py","sha256":"a92f969057efe30cd8b6585e6ef7bbba45698bc135c13a97f6be27f71182e95e"},{"bytes":4849,"path":"tools/coordinator/certification_scope.py","sha256":"4dbc935fea6a34542165117fc9295d529c6d54459d67d589131d0b1eefc026b4"},{"bytes":35823,"path":"tools/coordinator/build_dispatch.py","sha256":"8ad7db5227f95790ae2adff047c86ea07f94a4e12a259f9910c6eb97fa655350"},{"bytes":50220,"path":"tools/coordinator/metadata_observer_inputs.py","sha256":"d77248a2f76b3bff956502c6de0e001811a0d95a0950e6fdfcfd9b661cb58ea4"},{"bytes":43874,"path":"tools/coordinator/bounded_metadata.py","sha256":"efe0bb68a89208a1002425216d9a7437952235c80a84df75b510818cf18f4ed4"},{"bytes":12999,"path":"tools/coordinator/bounded_inspector.lean","sha256":"185daf99ab690d666bf5ed66d63d025e6c2ab45b14ded5bd3310070266017582"},{"bytes":27915,"path":"tools/coordinator/theorem_tree.py","sha256":"4b44392306d9ec1ba732535ca19f56167fff2cb145649d9c823cde2af58b3cbe"},{"bytes":24904,"path":"tools/coordinator/certification_negative_inputs.py","sha256":"48fe277ebce4087df44071228ff2e1de1bd6476baf86c027ceb4dfd4e2e18806"},{"bytes":5703,"path":"tools/coordinator/build_request_protocol.py","sha256":"853082e4e41fe6fe33e024a801edd90a2302b4278bd9e0c3edc9cc60f007d0d3"},{"bytes":24199,"path":"tools/coordinator/build_records.py","sha256":"9aa64f8e1603a688e0abf419f06b6c30e99764459a87d3eae4ad78d5658b6414"},{"bytes":4636,"path":"tools/coordinator/build_evidence_io.py","sha256":"737cb6c6712cc01df2b6fd52059d78f82c89ce448e4524545d0ef5b61228d69c"},{"bytes":27289,"path":"tools/coordinator/build_input_guards.py","sha256":"c1bf9762e9a690407e3f53532902b4205320494606205cf4889bd03a4b67a249"},{"bytes":6517,"path":"tools/coordinator/windows_file_identity.py","sha256":"2a5fd5da79259475a878db7889361ecbbcff443e19630cdfcf7299a3eb67809b"},{"bytes":8661,"path":"tools/coordinator/maintenance_journal.py","sha256":"eabeed9f84d16932a81ec1437a16b8cd21ddb8129a3faf40e90afc6423779eee"},{"bytes":8201,"path":"tools/coordinator/owned_native_inputs.py","sha256":"8ce3c3f79e3f1cb5047f292bf0068b510da3a1795467532602255721f45735bf"},{"bytes":12130,"path":"tools/coordinator/owned_native_records.py","sha256":"7a48956f5c0d59c855ad9ed9d6ce249065c249fd485bc2b9160ba75878b55cdf"},{"bytes":9266,"path":"tools/coordinator/planning_input_paths.py","sha256":"ae3f58b2720ba0bbac62d6aaa776cab6fcae552360a0b07963334e4607ba792f"},{"bytes":8726,"path":"tools/coordinator/frontier_admission_io.py","sha256":"9d20468b2e15e896c197461200b9d351c105d39c19b0bd2d8778d1fb9bd08884"},{"bytes":3571,"path":"tools/coordinator/task_admission_identity.py","sha256":"6ac9483eb8bfbbc2422a0bf19b57508f6d2b691119cec11ec0c6a2427f334b5d"},{"bytes":8882,"path":"tools/coordinator/owned_build_authority.py","sha256":"ee8d497e15b9512bf271e5853c8b3c9605f6bf2853797b2d2e5e803007ccf9c8"},{"bytes":9842,"path":"tools/coordinator/build_task_scope.py","sha256":"940f2ae47df33a3eea1e560004c9885e7d4751ed53e279254fdea156b9cea37e"},{"bytes":1902,"path":"tools/coordinator/self0_execution_contract.py","sha256":"cda7e90bbe9f2191316297e5040244e1bf4b4dc12007285d656d00e8d5e4701c"},{"bytes":8442,"path":"tools/coordinator/build_intent_policy.py","sha256":"e938e012ba68bf9bf958a21eb1eb52f2bf801623cd5fcf90a8339cd2d95e6e5b"},{"bytes":17573,"path":"tools/coordinator/build_neg_cache.py","sha256":"ec3ba4555b9884c59d663653496cf615fc9e90ff4c830f5571d4054f05571b40"},{"bytes":10597,"path":"tools/coordinator/ancestor_query_contract.py","sha256":"a227b2014d759f1c47e634b79e45432a7e081e64b3c5d14f787dd2db3c085f28"},{"bytes":7523543,"path":"work/session/R14-20261128/observe-if-loaded-paths-v6/basis.json","sha256":"fe3979d3fa8f46b1c53d32cd4977e0c8d2c3b095c9b227ac097965831372b988"},{"bytes":2405,"path":"work/session/R14-20261128/observe-if-loaded-paths-v6/query.json","sha256":"238196750fc657fa9694adc4c2a5a809cdb24b211d6ac03a672acc18c821ede8"},{"bytes":2762927,"path":"work/session/R14-20261127/certification-broker/if-reader.json","sha256":"0d2fc70abbc4bca06a7deeb4b364052e56b9e3baaff4f48b4c2e56b323ed2132"},{"bytes":3745905,"path":"work/session/R14-20261128/observe-if-loaded-paths-v6/reader_setup.json","sha256":"238074cd38f05e245c82fa46b2631fe1bb7eb8e029994cd30f8a2e2ddd9a6f77"},{"bytes":24723,"path":"work/session/R14-20261128/observe-if-loaded-paths-v6/producer.json","sha256":"703d1725c6173b038137a5efbef271f59cc7470010e249a5001a7c8ea109fdff"},{"bytes":210884,"path":"work/session/R14-20261128/observe-if-loaded-paths-v6/bounded_inspector.lean","sha256":"62fbf677c1ae1094c9fc0f198a5e6aa0686fbb2be14734216f51f73aa09af1ce"}]')


class WriterWireTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="owned-wire-writer-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_each_writer_enforces_29999_and_rejects_30000_before_open(self):
        for schema, flag in ((records.OWNED_LEAN_METADATA_SCHEMA_V4, "metadata"),
                             (records.OWNED_LEAN_INPUTS_AFTER_SCHEMA, "inputs_after")):
            base = {"schema": schema, "synthetic_padding": ""}
            base["synthetic_padding"] = "x" * (29999 - len(compact(base)))
            ok = self.root / (flag + "-ok.json")
            ref = runner._owned_lean_save(self.root, ok, base, **{flag: True})
            self.assertEqual(ref["bytes"], 29999)
            base["synthetic_padding"] += "x"
            refused = self.root / (flag + "-refused.json")
            with self.assertRaisesRegex(ValueError, "RECEIPT_TOO_LARGE"):
                runner._owned_lean_save(self.root, refused, base, **{flag: True})
            self.assertFalse(refused.exists())

    def test_encoding_counts_utf8_bytes_and_refuses_nonfinite_values(self):
        for schema, flag in ((records.OWNED_LEAN_METADATA_SCHEMA_V4, "metadata"),
                             (records.OWNED_LEAN_INPUTS_AFTER_SCHEMA, "inputs_after")):
            for bad in ("群" * 10000, float("nan"), float("inf")):
                path = self.root / "refused.json"
                with self.subTest(flag=flag, kind=type(bad)), self.assertRaises(ValueError):
                    runner._owned_lean_save(self.root, path, {"schema": schema, "value": bad}, **{flag: True})
                self.assertFalse(path.exists())

    def test_exclusive_writes_never_overwrite_any_original_or_retry_file(self):
        for flag, schema in (("metadata", records.OWNED_LEAN_METADATA_SCHEMA_V4),
                             ("inputs_after", records.OWNED_LEAN_INPUTS_AFTER_SCHEMA)):
            path = self.root / (flag + ".json")
            value = {"schema": schema}
            runner._owned_lean_save(self.root, path, value, **{flag: True})
            original = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "FOREIGN_FILE"):
                runner._owned_lean_save(self.root, path, value, **{flag: True})
            self.assertEqual(path.read_bytes(), original)

    def test_fsync_failure_and_readback_corruption_never_return_a_reference(self):
        path = self.root / "sync-failed.json"
        with patch.object(io.os, "fsync", side_effect=OSError("private fault injection")):
            with self.assertRaises(OSError):
                runner._owned_lean_save(self.root, path, {"schema": records.OWNED_LEAN_INPUTS_AFTER_SCHEMA}, inputs_after=True)
        self.assertTrue(path.exists())
        other = self.root / "readback-failed.json"
        original = runner._ordinary_lean_read
        def wrong(root, target, limit=None):
            raw, ref = original(root, target, limit)
            return (raw + b"x", ref)
        with patch.object(runner, "_ordinary_lean_read", side_effect=wrong):
            with self.assertRaisesRegex(ValueError, "DURABLE_RECEIPT_READBACK"):
                runner._owned_lean_save(self.root, other, {"schema": records.OWNED_LEAN_METADATA_SCHEMA_V4}, metadata=True)
        self.assertTrue(other.exists())
        # Pure stage fixtures: no process, Job or native qualification is created.
        from types import SimpleNamespace
        marker = {"path": "synthetic", "bytes": 1, "sha256": "a" * 64}
        paths = {"wait": self.root / "original.wait.json"}
        sidecars = {name: self.root / (name + ".json") for name in
                    ("native_wait", "head_close", "resources")}
        closed = {"value": False}
        observations = [{"synthetic": "closed-original-heads"}]
        def close_heads():
            closed["value"] = True
            return observations
        backend = SimpleNamespace(
            production_identity={"pid": 7, "creation_filetime_100ns": 11},
            process_handle=lambda: 0 if closed["value"] else 1,
            wait_receipt=lambda: {"pid": 7, "creation_filetime_100ns": 11},
            close_heads=close_heads)
        def save(_root, target, value, ownership=None):
            if target == sidecars["head_close"]:
                raise OSError("synthetic head-close persistence failure")
            return dict(marker, path=target.name)
        record = {"subject_sha256": "b" * 64, "errors": [], "child_creation_identity": None}
        chain = {"native_wait": None, "head_close": None, "main_head_closed": None}
        with patch.object(runner, "_owned_lean_save", side_effect=save), \
             patch.object(runner, "_owned_lean_heads_closed", return_value=True):
            actual, heads, confirmed = runner._owned_lean_collect_original_wait(
                self.root, paths, sidecars, 3, record, chain, backend, None, None,
                9, 1, runner._static_owned_job_production_backend, protocol, [], False)
        self.assertEqual(actual, 9)
        self.assertIs(heads, observations)
        self.assertTrue(confirmed)  # Assigned before the failed durable head-close write.
        self.assertIsNone(chain["head_close"])
        self.assertEqual(record["child_returncode"], 9)
        self.assertIn("ORIGINAL_HEAD_CLOSE", [item["stage"] for item in record["errors"]])
        closed["value"] = False
        bad_record = {"subject_sha256": "b" * 64, "errors": [], "child_creation_identity": None}
        actual, _, confirmed = runner._owned_lean_collect_original_wait(
            self.root, paths, sidecars, 3, bad_record, {}, backend, None, None,
            False, 1, runner._static_owned_job_production_backend, protocol, [], False)
        self.assertIs(actual, False)
        self.assertFalse(confirmed)
        self.assertEqual(bad_record["state"], "EXIT_UNCONFIRMED")
        self.assertEqual(bad_record["returncode_kind"], "UNKNOWN")
        monitor = SimpleNamespace(
            finish=lambda actual: marker, reason="SYNTHETIC_RESOURCE_LIMIT", record={}, errors=[])
        resource_record, resource_chain = {"errors": []}, {}
        with patch.object(runner, "_ordinary_lean_read",
                          side_effect=OSError("synthetic resource readback failure")):
            reason, verified = runner._owned_lean_finish_resources(
                self.root, sidecars, 9, monitor, resource_record, resource_chain)
        self.assertEqual(reason, "SYNTHETIC_RESOURCE_LIMIT")
        self.assertFalse(verified)
        self.assertIs(resource_chain["resources"], marker)
        self.assertIn("RESOURCE_RECEIPT", [item["stage"] for item in resource_record["errors"]])

    def test_changed_after_observation_is_preserved_and_never_replaced_with_before(self):
        bid = "B-PRIVATE-AFTER-CHANGED"
        paths = records._owned_lean_paths(self.root, bid); paths["inputs_after"].parent.mkdir(parents=True)
        before = [{"path": "private/source.lean", "bytes": 1, "sha256": "1" * 64}]
        after = [{"path": "private/source.lean", "bytes": 1, "sha256": "2" * 64}]
        subject = {"job": {"build_id": bid}, "metadata_schema": records.OWNED_LEAN_METADATA_SCHEMA_V4,
                   "inputs_before": before}
        record = {"schema": records.OWNED_LEAN_METADATA_SCHEMA_V4, "subject": subject,
            "subject_sha256": protocol.digest(subject), "original_wait": {"path": paths["wait"].relative_to(self.root).as_posix(),
                                                                          "bytes": 1, "sha256": "3" * 64}}
        record["inputs_after_ref"] = runner._owned_lean_save_inputs_after(self.root, paths["inputs_after"], record, after)
        self.assertEqual(json.loads(paths["inputs_after"].read_bytes())["inputs_after"], after)
        with self.assertRaisesRegex(ValueError, "OWNED_METADATA_INPUT_CHANGED"):
            records.read_metadata_inputs_after(self.root, record, subject["job"])
        self.assertEqual(before[0]["sha256"], "1" * 64)

    def test_wrong_build_sidecar_destination_refuses_before_write(self):
        subject = {"job": {"build_id": "B-private"}, "metadata_schema": records.OWNED_LEAN_METADATA_SCHEMA_V4}
        record = {"schema": records.OWNED_LEAN_METADATA_SCHEMA_V4, "subject": subject,
                  "subject_sha256": protocol.digest(subject), "original_wait": None}
        path = self.root / "foreign.json"
        with self.assertRaisesRegex(ValueError, "V4_AFTER_PRODUCER_PATH"):
            runner._owned_lean_save_inputs_after(self.root, path, record,
                [{"path": "private/source.lean", "bytes": 1, "sha256": "1" * 64}])
        self.assertFalse(path.exists())

    def test_actual_runner_capture_stays_inside_original_guard_and_precedes_equality(self):
        tree = ast.parse((HERE / "build_runner.py").read_text())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        entry = functions["_owned_lean_with_logs_body"]
        held_call = next(node for node in ast.walk(entry) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Name) and node.func.id == "_owned_lean_held_logs")
        owners = [node for node in ast.walk(entry) if isinstance(node, ast.With)
                  and node.lineno <= held_call.lineno <= node.end_lineno]
        self.assertTrue(any(any(isinstance(item.context_expr, ast.Call)
            and isinstance(item.context_expr.func, ast.Name) and item.context_expr.func.id == "ExitStack"
            for item in node.items) for node in owners))
        held = functions["_owned_lean_held_logs"]
        control = next(node for node in held.body if isinstance(node, ast.Try))
        phases = [node.func.id for statement in control.finalbody for node in ast.walk(statement)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in {"_owned_lean_collect_original_wait", "_owned_lean_finish_resources",
                      "_owned_lean_finish_outputs", "_owned_lean_finish_inputs", "_owned_lean_finish_terminal"}]
        self.assertEqual(phases, ["_owned_lean_collect_original_wait", "_owned_lean_finish_resources",
                                 "_owned_lean_finish_outputs", "_owned_lean_finish_inputs",
                                 "_owned_lean_finish_terminal"])
        loop = next(node for node in control.body if isinstance(node, ast.While))
        assignment = loop.body[0]
        self.assertIsInstance(assignment, ast.Assign)
        self.assertEqual(ast.unparse(assignment.targets[0]), "actual")
        self.assertEqual(ast.unparse(assignment.value.func), "backend.wait")
        self.assertTrue(any(isinstance(node, ast.Constant) and node.value == "ORIGINAL_WAIT_NOT_DWORD"
                            and node.lineno > assignment.lineno for node in ast.walk(loop)))
        body = functions["_owned_lean_finish_inputs"]
        call = next(node for node in ast.walk(body) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name) and node.func.id == "_owned_lean_save_inputs_after")
        checks = [node for node in ast.walk(body) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name) and node.func.id == "_owned_lean_need"
            and any(isinstance(arg, ast.Constant) and arg.value == "INPUT_CHANGED" for arg in node.args)]
        self.assertTrue(checks and all(node.lineno > call.lineno for node in checks))
        self.assertTrue(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "_ordinary_lean_read" and node.lineno < call.lineno
            for node in ast.walk(body)))


    def test_actual_context_drives_explicit_synthetic_31618_byte_sizing_fixture(self):
        self.assertEqual(len(ACTUAL_INPUT_REFERENCES), 63)
        self.assertEqual(len(compact(ACTUAL_INPUT_REFERENCES)) - 1, 8986)
        bid = "B-PRIVATE-SYNTHETIC-SIZE"
        paths = records._owned_lean_paths(self.root, bid); paths["inputs_after"].parent.mkdir(parents=True)
        subject = {"job": {"build_id": bid}, "inputs_before": deepcopy(ACTUAL_INPUT_REFERENCES)}
        old = {"schema": records.OWNED_LEAN_METADATA_SCHEMA, "subject": subject,
            "subject_sha256": protocol.digest(subject), "inputs_after": deepcopy(ACTUAL_INPUT_REFERENCES),
            "original_wait": {"path": paths["wait"].relative_to(self.root).as_posix(), "bytes": 1, "sha256": "4" * 64},
            "synthetic_unqualified_padding": ""}
        old["synthetic_unqualified_padding"] = "x" * (31618 - len(compact(old)))
        self.assertEqual(len(compact(old)), 31618)
        with self.assertRaisesRegex(ValueError, "METADATA_RECEIPT_TOO_LARGE"):
            runner._owned_lean_metadata_bytes(old)
        new = deepcopy(old); new["schema"] = records.OWNED_LEAN_METADATA_SCHEMA_V4
        new["subject"]["metadata_schema"] = records.OWNED_LEAN_METADATA_SCHEMA_V4
        new["subject_sha256"] = protocol.digest(new["subject"])
        after = new.pop("inputs_after")
        new["inputs_after_ref"] = runner._owned_lean_save_inputs_after(self.root, paths["inputs_after"], new, after)
        ref = runner._owned_lean_save(self.root, paths["metadata"], new, metadata=True)
        self.assertTrue(22800 < ref["bytes"] < 23100, ref)
        self.assertTrue(9000 < new["inputs_after_ref"]["bytes"] < 9500, new["inputs_after_ref"])
        side = json.loads(paths["inputs_after"].read_bytes())
        self.assertEqual(side["inputs_after"], after)
        self.assertEqual(side["original_wait"], old["original_wait"])
        self.assertEqual(side["build_id"], bid)
        # Explicitly incomplete subject and the synthetic padding make this a
        # serializer regression fixture; no original-chain reader is invoked.
        self.assertIn("synthetic_unqualified_padding", new)


if __name__ == "__main__":
    unittest.main()
