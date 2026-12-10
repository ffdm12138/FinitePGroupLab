"""Private Main transaction/actual Windows file-guard tests; no native/Lean proof claim.

Only the native terminal verifier is a synthetic boundary fixture. SQLite,
lease/HMAC renewal, retained input/sidecar handles and original-lock deletion
are real. No process or Job is launched, killed, or inferred from a PID.
"""
from __future__ import annotations
import build_terminal
import owned_native_records as native_records
import owned_job_evidence as resource_evidence
import owned_native_inputs as native_inputs
import native_data_contracts as data_contracts

import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_header_inputs as header
import build_input_manifest as inputs
import build_runner
import builds
import build_input_guards as input_guards
import core
import leases
import owned_job_production_protocol as protocol
import store
import tasks
import worker_protocol as worker
import test_artifact_header_inputs as header_tests
from test_unit_v5 import capture_call, output_fields


@unittest.skipUnless(os.name == "nt", "actual Windows share/identity/delete handles required")
class TerminalSettlementTransactionTests(unittest.TestCase):
    def setUp(self):
        self.files = header_tests.HeaderDataTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        config = self.root / "config/coordinator.toml"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(core.PROBE_MINIMAL_CONFIG.format(workers=3).replace(
            "EXECUTION_MODE='SINGLE'", "EXECUTION_MODE='THUNDER'"), encoding="utf-8")
        self.db = self.root / ".coord/state.sqlite"
        conn = store.connect(self.db, self.root)
        try:
            conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,owner_role,write_set,jsonl_raw) "
                         "VALUES('TASK-TERMINAL','RUNNING','RUN-TERMINAL','CHILD_WORKER',?,'{}')",
                         (json.dumps([self.files.source_ref["path"]]),))
            self.lease = leases.issue_worker_lease(conn, self.root, task_id="TASK-TERMINAL",
                run_id="RUN-TERMINAL", worker_id="WORKER-TERMINAL", attempt_id="ATTEMPT-TERMINAL")
            command = ["lake", "env", "lean", self.files.source_ref["path"]]
            conn.execute("INSERT INTO builds(build_id,class,cost,state,target_key,cmd,run_id,task_id,"
                "tokens,created_at,started_at,pid,content_key,content_fingerprint,build_kind,validated_target,"
                "source_fingerprint,worker_id,lease_id,provenance_status,command_origin,command_template_version) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("B-terminal-fixture", "B1", 1, "RUNNING", "fixture", json.dumps(command), "RUN-TERMINAL",
                 "TASK-TERMINAL", 1, core.now_iso(), core.now_iso(), 1001, "fixture-key", "fixture-fingerprint",
                 "LEAN_FILE", self.files.source_ref["path"], self.files.source_ref["sha256"],
                 "WORKER-TERMINAL", self.lease["lease_id"], "MAIN_STRUCTURED_VALIDATED",
                 "MAIN_CANONICAL_BUILDER", "BUILD_INTENT_V1"))
        finally:
            conn.close()
        lock = builds.lean_resource_lock_path(self.root)
        lock.parent.mkdir(parents=True, exist_ok=True)
        self.receipt = builds.lean_lock.acquire(lock, "BUILD:B-terminal-fixture:B1")
        self.assertIsNotNone(self.receipt)
        with contextlib.closing(self.connection()) as conn:
            self.grant = store.emit_event(conn, "BUILD_GRANTED", task_id="TASK-TERMINAL", run_id="RUN-TERMINAL",
                build_id="B-terminal-fixture", agent="main", payload={"class": "B1", "drain": True,
                "resource_lock_receipt": self.receipt, "test_scope": "SYNTHETIC_TERMINAL_NOT_NATIVE_PROOF"})
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(build_terminal, 'ordinary_runtime', return_value=build_runner))
        self.stack.enter_context(patch.object(build_terminal, 'owned_runtime', return_value=(build_runner, protocol)))
        self.stack.enter_context(patch.object(input_guards, "_guard_protocol", return_value=(build_runner, protocol)))
        self.stack.enter_context(patch.object(build_terminal, 'fingerprint_is_bound', return_value=True))
        self.stack.enter_context(patch.object(build_terminal, 'bnc', None))
        self.fingerprint = self.stack.enter_context(patch.object(build_terminal, 'observe_job_fingerprint',
            side_effect=self.observe_fingerprint))
        self.terminal = self.stack.enter_context(patch.object(build_terminal, 'terminal_observation',
            side_effect=self.observe_terminal))
        self.resource = self.stack.enter_context(patch.object(build_terminal, '_owned_lean_resource_observation',
            return_value={"resource_terminal": False, "reason": "synthetic native boundary unqualified"}))
        self.job = native_records.ordinary_job_context(self.row())
        selected = self.files.plan()
        recipe = header.execution_recipe(self.root, selected, build_id=self.job["build_id"])
        with builds._owned_lean_header_workspace(self.root, self.job, self.files.binding, recipe, create=True) as workspace:
            self.workspace = workspace
        refs = [*(self.files.binding[key] for key in header.REFERENCE_FIELDS), self.files.source_ref]
        metadata = {"schema": build_runner.OWNED_LEAN_METADATA_SCHEMA,
            "subject": {"inputs_before": refs, "input_profile": header.INPUT_PROFILE,
                        "artifact_header_inputs": self.files.binding, "header_recipe": recipe,
                        "header_workspace": workspace}, "test_scope": "SYNTHETIC_TERMINAL_NOT_NATIVE_PROOF"}
        self.paths = builds._owned_lean_paths(self.root, self.job["build_id"])
        self.paths["metadata"].parent.mkdir(parents=True, exist_ok=True)
        self.paths["metadata"].write_bytes(json.dumps(metadata).encode())
        self.paths["rc"].write_bytes(b"0")
        self.paths["stdout"].write_bytes(b"bounded synthetic output")
        self.paths["stderr"].write_bytes(b"")
        self.on_observe = None

    def connection(self):
        conn = sqlite3.connect(str(self.db), isolation_level=None, timeout=0.2)
        conn.row_factory = sqlite3.Row
        return conn

    def row(self):
        with contextlib.closing(self.connection()) as conn:
            return dict(conn.execute("SELECT * FROM builds WHERE build_id='B-terminal-fixture'").fetchone())

    def writer_available(self):
        with contextlib.closing(self.connection()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")

    def observe_fingerprint(self, root, row):
        self.writer_available()
        return "fixture-key", "fixture-fingerprint", ""

    def observe_terminal(self, root, row, rc):
        self.writer_available()
        if self.on_observe:
            self.on_observe()
        prepared = build_terminal._active_terminal_preparation(root, row)
        return {"terminal": True, "child_pid": 1002, "child_returncode": rc, "reason": "",
                "inputs_current": prepared.guard_current, "controller_wait_observed": True,
                "canonical_runner_returncode": rc, "resource_quiescence_qualified": True}

    def prepare(self, rc=0):
        return build_terminal.prepare_executed_build(self.root, self.db, self.job["build_id"], rc)

    def settle(self, prepared):
        with contextlib.closing(self.connection()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            build_terminal.finalize_executed_build(conn, self.root, self.row(), prepared.rc,
                *prepared.fingerprint[:2], fingerprint_error=prepared.fingerprint[2])
            conn.execute("COMMIT")

    def assert_held(self):
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("RUNNING", 1))
        self.assertTrue(builds.lean_resource_lock_path(self.root).exists())
        with contextlib.closing(self.connection()) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM events WHERE event_type='BUILD_PASS'").fetchone()[0], 0)

    def assert_files_held(self):
        for path in (self.files.source, self.paths["metadata"], self.paths["stdout"],
                     Path(self.files.fixture.groups("Mathlib.Basic", package=True)[0][0])):
            with self.subTest(path=path), self.assertRaises(OSError):
                path.write_bytes(path.read_bytes())

    def make_explicit_b2(self):
        """Real file/SQLite protocol shapes, with no claim of native evidence."""
        fixture = self.files.fixture
        _basis, _manifest, arguments = fixture.prepare()
        with contextlib.closing(self.connection()) as conn:
            event_id = store.emit_event(conn, "PROGRESS", agent="main", payload=arguments["authority"]["payload"])
            event = dict(conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
            authority = inputs.authority_event(event, {"event_id": event_id,
                "event_sha256": inputs.authority_event_digest(event)})
            source = inputs.root_reference(self.root, fixture.source)
            conn.execute("UPDATE builds SET class='B2',build_kind='LAKE_MODULE',validated_target=?,"
                         "source_fingerprint=?,cmd=?", (fixture.target, source["sha256"],
                         json.dumps(["lake", "build", fixture.target])))
        manifest = inputs.expected_manifest(self.root, build_kind="LAKE_MODULE", target=fixture.target,
            basis_reference=arguments["basis_reference"], setup_reference=arguments["setup_reference"],
            authority=authority)
        manifest_path = self.root / arguments["manifest_reference"]["path"]
        manifest_path.write_bytes(inputs.canonical(manifest))
        binding = {"schema": inputs.TASK_SCHEMA, "manifest": inputs.root_reference(self.root, manifest_path),
                   "basis": arguments["basis_reference"], "setup": arguments["setup_reference"],
                   "basis_authority": authority["binding"]}
        self.job = native_records.ordinary_job_context(self.row())
        self.assertTrue(builds.lean_lock.release(builds.lean_resource_lock_path(self.root), self.receipt))
        self.receipt = builds.lean_lock.acquire(builds.lean_resource_lock_path(self.root),
                                              "BUILD:B-terminal-fixture:B2")
        with contextlib.closing(self.connection()) as conn:
            conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps({"class": "B2",
                "drain": True, "resource_lock_receipt": self.receipt,
                "test_scope": "SYNTHETIC_TERMINAL_NOT_NATIVE_PROOF"}), self.grant))
        profile = builds.leaf_commands.canonical_leaf_command(self.root, build_id=self.job["build_id"],
            build_kind="LAKE_MODULE", target=fixture.target, source=source,
            setup=binding["setup"], is_module=False)
        for relative in profile["output_paths"].values():
            (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
        before = builds.explicit_leaf.prepare(self.root, self.job, profile)
        for relative in profile["output_paths"].values():
            (self.root / relative).write_bytes(b"not-a-Lean-artifact-fixture")
        def record(suffix):
            path = self.root / ".coord/build_exit" / (self.job["build_id"] + suffix)
            path.write_bytes(inputs.canonical({"fixture": "not native authority"}))
            return inputs.root_reference(self.root, path)
        wait = record(".ordinary.wait.json")
        authority_refs = {key: record(suffix) for key, suffix in (
            ("main_ack", ".owned.main.ack.json"), ("main_closure", ".owned.main.closure.json"),
            ("controller_wait", ".ordinary.controller.wait.json"))}
        output = builds.explicit_leaf.finish(self.root, self.job, before, "a" * 64, wait, 0)
        publication = builds.explicit_leaf.publish(self.root, self.job, before["reference"], output,
                                                   "a" * 64, wait, authority_refs)
        subject = {"inputs_before": [binding["manifest"], binding["basis"], binding["setup"], source],
                   "certification_inputs": binding, "command_profile": profile,
                   "module_before": before["reference"]}
        metadata = {"schema": build_runner.OWNED_LEAN_METADATA_SCHEMA, "subject": subject,
                    "subject_sha256": "a" * 64, "module_artifacts": output,
                    "publication_fixture": publication, "test_scope": "SYNTHETIC_TERMINAL_NOT_NATIVE_PROOF"}
        self.paths["metadata"].write_bytes(inputs.canonical(metadata))
        return profile, metadata

    def test_explicit_b2_own_outputs_and_publication_are_held_through_commit(self):
        profile, metadata = self.make_explicit_b2()
        paths = [self.root / value for value in (*profile["output_paths"].values(),
                                                *profile["published_paths"].values())]
        paths.append(self.root / metadata["publication_fixture"]["path"])
        with self.prepare() as prepared:
            self.assertEqual(prepared.guard_error, "")
            self.assertTrue(prepared.guard_current)
            self.settle(prepared)
            self.assertEqual(self.row()["state"], "DONE")
            for path in paths:
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(path.read_bytes())
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.unlink()
        for path in paths:
            path.write_bytes(path.read_bytes())

    def test_explicit_b2_output_same_size_sha_drift_cannot_publish_pass(self):
        profile, _metadata = self.make_explicit_b2()
        path = self.root / profile["published_paths"]["olean"]
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.prepare() as prepared:
            self.assertIn("V3_GUARDED_INPUT_CHANGED", prepared.guard_error)
            self.assertTrue(prepared.evidence_current)
            self.settle(prepared)
        self.assert_held()

    def test_unretained_legacy_module_success_is_not_a_new_mathematical_settlement(self):
        _profile, metadata = self.make_explicit_b2()
        for key in ("certification_inputs", "command_profile"):
            metadata["subject"].pop(key)
        self.paths["metadata"].write_bytes(inputs.canonical(metadata))
        with self.prepare() as prepared:
            self.assertIn("LEGACY_MODULE_OUTPUT_RETENTION_UNSUPPORTED", prepared.guard_error)
            self.assertTrue(prepared.evidence_current)
            self.settle(prepared)
        self.assert_held()

    def test_original_file_handles_survive_commit_while_original_lock_can_release(self):
        with self.prepare() as prepared:
            self.assertEqual(prepared.guard_error, "")
            self.assertTrue(prepared.evidence_current and prepared.guard_current)
            self.assert_files_held()
            self.settle(prepared)
            self.assertEqual((self.row()["state"], self.row()["tokens"]), ("DONE", 0))
            self.assertFalse(builds.lean_resource_lock_path(self.root).exists())
            self.assert_files_held()
        self.files.source.write_bytes(self.files.source.read_bytes())
        self.assertEqual(self.fingerprint.call_count, 1)
        self.assertEqual(self.terminal.call_count, 1)
        self.assertEqual(self.resource.call_count, 1)

    def test_main_heartbeat_can_commit_during_slow_terminal_observation_and_does_not_break_cas(self):
        def renew():
            args = argparse.Namespace(root=str(self.root), db=str(self.db), task_id="TASK-TERMINAL",
                run_id="RUN-TERMINAL", worker_id="WORKER-TERMINAL", lease_id=self.lease["lease_id"],
                lease_token=self.lease["lease_token"], submission_id="HB-during-observation", progress_watermark="read-progress")
            rc, output = capture_call(worker.cmd_heartbeat, args)
            self.assertEqual(rc, 0, output)
            submission = output_fields(output)["HEARTBEAT_SUBMISSION"]
            rc, output = capture_call(tasks.cmd_heartbeat_ingest, argparse.Namespace(root=str(self.root), db=str(self.db),
                _control_plane="main", actor="main", submission=submission, lease_token=self.lease["lease_token"]))
            self.assertEqual(rc, 0, output)
        self.on_observe = renew
        with self.prepare() as prepared:
            self.assertEqual(prepared.compare(self.connection_for_cleanup(), self.row()), "")
            self.settle(prepared)
        self.assertEqual(self.row()["state"], "DONE")

    def connection_for_cleanup(self):
        conn = self.connection()
        self.addCleanup(conn.close)
        return conn

    def test_changed_build_row_refuses_without_resource_or_accounting_changes(self):
        with self.prepare() as prepared:
            with contextlib.closing(self.connection()) as conn:
                conn.execute("UPDATE builds SET source_request_sha256='changed'")
            self.settle(prepared)
        self.assert_held()

    def test_changed_original_grant_refuses_without_using_global_last_event(self):
        with self.prepare() as prepared:
            with contextlib.closing(self.connection()) as conn:
                conn.execute("UPDATE events SET payload='{}' WHERE event_id=?", (self.grant,))
            self.settle(prepared)
        self.assert_held()

    def test_changed_attempt_with_unknown_resource_keeps_running_and_token(self):
        with self.prepare() as prepared:
            with contextlib.closing(self.connection()) as conn:
                conn.execute("UPDATE worker_leases SET attempt_id='ATTEMPT-OTHER'")
            self.settle(prepared)
        self.assert_held()

    def test_expired_lease_with_independent_resource_terminal_uses_failure_only_prep(self):
        self.resource.return_value = {"resource_terminal": True, "reason": "synthetic resource boundary only",
            "original_lock": self.receipt, "child_returncode": 0, "actual_supervisor_exit_code": 0,
            "test_scope": "SYNTHETIC_TERMINAL_NOT_NATIVE_PROOF"}
        with self.prepare() as prepared:
            with contextlib.closing(self.connection()) as conn:
                conn.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z'")
            self.settle(prepared)
            self.assertEqual((self.row()["state"], self.row()["tokens"]), ("FAILED", 0))
            self.assertTrue(builds.lean_resource_lock_path(self.root).exists())
            self.assert_files_held()
        with contextlib.closing(self.connection()) as conn:
            event = conn.execute("SELECT payload FROM events WHERE event_type='PROGRESS' AND build_id=?",
                                 (self.job["build_id"],)).fetchone()
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM events WHERE event_type='BUILD_PASS'").fetchone()[0], 0)
        payload = json.loads(event["payload"])
        self.assertEqual(payload["kind"], build_terminal._OWNED_RESOURCE_PREP)
        self.assertIs(payload["mathematical_pass"], False)
        self.assertEqual(payload["proof_kind"], "NONE")

    def test_evidence_cannot_change_during_preparation_or_cas(self):
        with self.prepare() as prepared:
            with self.assertRaises(OSError):
                self.paths["metadata"].unlink()
            with self.assertRaises(OSError):
                self.paths["rc"].write_bytes(b"1")
            self.settle(prepared)
        self.assertEqual(self.row()["state"], "DONE")

    def test_replaced_canonical_lock_is_not_deleted_or_settled(self):
        with self.prepare() as prepared:
            lock = builds.lean_resource_lock_path(self.root)
            lock.unlink()
            lock.write_bytes(b"BUILD:foreign-owner:B1")
            self.settle(prepared)
            self.assertEqual(lock.read_bytes(), b"BUILD:foreign-owner:B1")
        self.assert_held()

    def test_unknown_terminal_and_resource_leave_accounting_unchanged(self):
        self.terminal.side_effect = None
        self.terminal.return_value = {"terminal": False, "child_pid": None, "child_returncode": None,
                                      "reason": "SYNTHETIC_UNKNOWN_NO_NATIVE_CLAIM"}
        with self.prepare() as prepared:
            self.settle(prepared)
        self.assert_held()

    def test_source_sha_drift_with_same_size_and_mtime_does_not_invent_terminal_success(self):
        path = Path(self.files.fixture.groups("Mathlib.Basic", package=True)[0][0])
        stat = path.stat()
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        with self.prepare() as prepared:
            self.assertIn("V3_GUARDED_INPUT_CHANGED", prepared.guard_error)
            self.assertTrue(prepared.evidence_current)
            self.assertFalse(prepared.guard_current)
            self.settle(prepared)
        self.assert_held()

    def test_finalizer_rejects_unprepared_or_forged_dict_without_expensive_reader(self):
        with contextlib.closing(self.connection()) as conn, patch.object(build_terminal, 'terminal_observation',
                side_effect=AssertionError("reader under writer lock")):
            conn.execute("BEGIN IMMEDIATE")
            token = build_terminal._TERMINAL_PREPARATIONS.set({self.job["build_id"]: {"terminal": True, "validated": True}})
            try:
                build_terminal.finalize_executed_build(conn, self.root, self.row(), 0, "fixture-key", "fixture-fingerprint")
            finally:
                build_terminal._TERMINAL_PREPARATIONS.reset(token)
            conn.execute("COMMIT")
        self.assert_held()


@unittest.skipUnless(os.name == "nt", "private Header fixture uses Windows paths")
class PreJobRefusalEvidenceTests(unittest.TestCase):
    """Synthetic original records; the public verifier itself is not mocked."""

    CAUSAL = (
        "build_runner.py", "owned_job_production_backend.py",
        "owned_job_production_protocol.py", "owned_job_controller.py",
        "arch2_job_members.py", "build_resource_native.py",
    )

    def setUp(self):
        self.files = header_tests.HeaderDataTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts TEXT,event_type TEXT,"
                          "task_id TEXT,run_id TEXT,build_id TEXT,agent TEXT,payload TEXT)")
        self.row = {
            "build_id": "B-20261124T180000Z-01234567", "build_kind": "LEAN_FILE", "class": "B1",
            "validated_target": self.files.source_ref["path"], "command_origin": "MAIN_CANONICAL_BUILDER",
            "content_key": "synthetic-prejob-key", "content_fingerprint": '{"synthetic":"prejob"}',
            "source_fingerprint": self.files.source_ref["sha256"], "task_id": "TASK-PREJOB-PRIVATE",
            "run_id": "RUN-PREJOB-PRIVATE", "worker_id": "WORKER-PREJOB-PRIVATE",
            "lease_id": "LEASE-PREJOB-PRIVATE", "source_request_id": "BR-PREJOB-PRIVATE",
            "source_request_sha256": "a" * 64, "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
            "state": "RUNNING", "tokens": 1, "exit_code": None, "pid": 1001,
            "cmd": json.dumps(["lake", "env", "lean", self.files.source_ref["path"]]),
        }
        self.job = native_records.job_context(self.row)
        self.paths = native_records._owned_lean_paths(self.root, self.job["build_id"])
        self.paths["metadata"].parent.mkdir(parents=True)
        selection = self.files.plan()
        recipe = header.execution_recipe(self.root, selection, build_id=self.job["build_id"])
        marker = self.root / recipe["workspace"] / ".owner.json"
        self.files.fixture.write(marker, inputs.canonical(data_contracts.workspace_marker(self.files.binding, recipe)))
        workspace = inputs.root_reference(self.root, marker)
        config = self.root / "config/coordinator.toml"
        self.files.fixture.write(config, core.PROBE_MINIMAL_CONFIG.format(workers=1).encode("utf-8"))
        relatives = native_inputs._owned_lean_inputs(
            "LEAN_FILE", self.row["validated_target"], header_data=self.files.binding,
            input_profile=header.INPUT_PROFILE)
        for relative in relatives:
            path = self.root / relative
            if relative.startswith("tools/coordinator/") and Path(relative).name in self.CAUSAL:
                self.files.fixture.write(path, (Path(__file__).parent / path.name).read_bytes())
            elif not path.exists():
                self.files.fixture.write(path, ("synthetic input: " + relative + "\n").encode("utf-8"))
        refs = [inputs.root_reference(self.root, self.root / relative) for relative in relatives]
        owner = {key: self.job[key] for key in ("task_id", "run_id", "worker_id", "lease_id")}
        owner.update(fencing_generation=0, attempt_id="ATTEMPT-PREJOB-PRIVATE", owner_role="CHILD_WORKER",
                     admission_transaction_id="TX-PREJOB-PRIVATE", task_contract_sha256="d" * 64)
        holder = "BUILD:" + self.job["build_id"] + ":B1"
        lock = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                "holder": holder, "identity": {"dev": 1, "ino": 2, "size": len(holder),
                                               "mtime_ns": 3, "ctime_ns": 4}}
        lease = {key: owner[key] for key in
                 ("task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation")}
        lease.update(state="ACTIVE", invalidated_at=None, issued_at="2026-11-24T18:00:00+00:00",
                     expires_at="2026-11-24T19:00:00+00:00",
                     host_slot={"outbox_id": "OUT-PRIVATE", "slot_id": "SLOT-PRIVATE",
                                "attempt_id": owner["attempt_id"], "host_actor_id": self.job["worker_id"],
                                "outbox_state": "ACKED", "task_id": self.job["task_id"],
                                "holder": self.job["run_id"], "slot_state": "HELD"})
        authority = {"owner": owner, "fence_record": None, "lease": lease,
                     "build": dict(self.row, pid=None), "original_lock": lock, "inputs": refs,
                     "policy": next(ref for ref in refs if ref["path"] == "config/coordinator.toml")}
        payload = {"ordinary_execution_protocol": protocol.SCHEMA,
                   "ordinary_runner_mode": native_records.OWNED_LEAN_MODE,
                   "class": "B1", "tokens": 1, "drain": True, "resource_lock_receipt": lock}
        self.conn.execute("INSERT INTO events VALUES(1,?,'BUILD_GRANTED',?,?,?,'main',?)",
                          ("2026-11-24T18:00:00+00:00", self.job["task_id"], self.job["run_id"],
                           self.job["build_id"], json.dumps(payload)))
        grant = dict(self.conn.execute("SELECT * FROM events").fetchone())
        self.grant_payload = grant["payload"]
        budget = {"SCHEMA": "BOUNDED_BUILD_RESOURCES_V1", "ENABLED": True,
                  "RESERVE_PHYSICAL_BYTES": 3 << 30, "RESERVE_COMMIT_BYTES": 4 << 30,
                  "RESERVE_DISK_BYTES": 2 << 30, "MAX_JOB_PRIVATE_BYTES": 11274289152,
                  "MAX_PROCESS_PRIVATE_BYTES": 10200547328, "MAX_OUTPUT_BYTES": 16777216,
                  "MAX_PROCESSES": 32, "MAX_DURATION_SECONDS": 0, "MAX_EVIDENCE_RETRIES": 3,
                  "MAX_SAMPLES": 64, "MAX_TERMINATE_PASSES": 4, "SAMPLE_INTERVAL_MS": 1000}
        before = {"schema": "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1", "job": self.job,
                  "authority": authority, "grant": grant, "resource_budget": budget,
                  "observed_at_utc": "2026-11-24T18:00:01+00:00"}
        executable = str(Path(sys.executable).resolve())
        command = [executable, "-B", "-X", "utf8", str(self.root / "tools/coordinator/build_runner.py"),
                   str(self.paths["rc"]), json.dumps(self.job["command"], ensure_ascii=True),
                   "MAIN_CANONICAL_BUILDER", native_records.OWNED_LEAN_MODE,
                   json.dumps(self.job, ensure_ascii=True, sort_keys=True)]
        nonce = "c" * 32
        context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": self.job,
                   "cwd": str(self.root), "supervisor_command": command, "controller_pid": 1000,
                   "wait_sync": True, "observation_grant_sha256": None, "inputs_before": refs,
                   "owner": owner, "original_lock": lock, "prelaunch_authority": None,
                   "nonce": nonce, "job_name": "Local\\FPG.production." + protocol.digest(self.job)[:16] + "." + nonce,
                   "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
                   "input_profile": header.INPUT_PROFILE,
                   **data_contracts.subject_fields(self.files.binding, recipe, workspace)}
        created = core.datetime(2026, 11, 24, 18, 0, 2, 500000, tzinfo=core.timezone.utc)
        delta = created - core.datetime(1601, 1, 1, tzinfo=core.timezone.utc)
        ticks = ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10
        identity = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
                    "pid": 1001, "creation_filetime_100ns": ticks, "image_path": executable,
                    "observed_at_utc": "2026-11-24T18:00:03+00:00", "basis": "ORIGINAL_POPEN_HANDLE"}
        launch = {"schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3", "context_sha256": None,
                  "supervisor_pid": 1001, "native_identity": identity,
                  "popen_before_utc": "2026-11-24T18:00:02+00:00",
                  "popen_after_utc": "2026-11-24T18:00:03+00:00"}
        subject = {"schema": native_records.OWNED_LEAN_SUBJECT_SCHEMA, "mode": native_records.OWNED_LEAN_MODE,
                   "metadata_schema": native_records.OWNED_LEAN_METADATA_SCHEMA_V4, "job": self.job,
                   "canonical_command": self.job["command"], "actual_command": recipe["actual_command"],
                   "cwd": str(self.root), "supervisor_pid": 1001, "lean_num_threads": "1",
                   "exit_path": self.paths["rc"].relative_to(self.root).as_posix(),
                   "paths": {key: self.paths[key].relative_to(self.root).as_posix()
                             for key in ("stdout", "stderr", "metadata", "launch", "wait")},
                   "inputs_before": refs, "input_profile": header.INPUT_PROFILE,
                   **data_contracts.subject_fields(self.files.binding, recipe, workspace)}
        error = [{"exception": "Refused", "message": "PRODUCTION_RESOURCE_PRECHECK",
                  "stage": "OWNED_START_ACK_GO_OR_WAIT"}]
        chain = {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1",
                 **{key: None for key in ("job_offer", "launch_offer", "main_job_held", "main_ack",
                                         "go_intent", "go_return", "native_wait", "head_close",
                                         "main_head_closed", "resources")}}
        terminal = {"schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": self.job, "subject_sha256": None,
                    "actual_child_exit_code": None, "original_wait": None, "owner": None,
                    "resource_ownership": None, "final_job_state": None, "head_handles_closed": [],
                    "verified_empty": False, "chain": chain, "errors": error,
                    "finished_at_utc": "2026-11-24T18:00:04+00:00", "outputs": {}}
        observation = header._observation_fields(selection, recipe=recipe)
        metadata = {"schema": native_records.OWNED_LEAN_METADATA_SCHEMA_V4, "state": "NOT_STARTED",
                    "subject": None, "subject_sha256": None,
                    **{key: None for key in ("child_pid", "child_creation_identity", "child_returncode",
                                            "original_wait", "launch", "child_start_observed_before_utc",
                                            "child_start_observed_after_utc", "child_exit_observed_after_utc",
                                            "build_observation")},
                    "returncode_kind": "UNKNOWN", "returncode": 2, "stdout": None, "stderr": None,
                    "inputs_after_ref": None, "finished_at_utc": "2026-11-24T18:00:04+00:00",
                    "wait_timeout_count": 0, "errors": error,
                    "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
                    "resource_quiescence_qualified": False, "runtime_qualified": False,
                    "baseline_qualified": False, "owned_job": dict(chain, terminal=None),
                    "header_data_observation": observation}
        main_chain = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1", "protocol_schema": protocol.SCHEMA,
                      "nonce": nonce, "job_name": context["job_name"], "phase": "WAITING_JOB",
                      "peer_closed": True, "main_closure": None,
                      **{key: None for key in ("job_offer_sha256", "launch_offer_sha256", "main_job_held",
                                              "main_custody", "main_ack", "go", "main_leaf_wait",
                                              "runner_terminal", "main_job_offer", "main_empty_custody")}}
        controller = {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": self.job, "state": "WAITED",
                      "context": None, "launch": None, "handoff": None, "original_wait": None,
                      "supervisor_pid": 1001, "supervisor_creation_identity": identity,
                      "popen_after_utc": launch["popen_after_utc"], "finished_at_utc": "2026-11-24T18:00:05+00:00",
                      "actual_supervisor_exit_code": 2, "popen_entered": True, "pid_committed": True,
                      "errors": [{"exception": "ValueError",
                                  "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
                                  "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}],
                      "wait_timeout_count": 0, "build_observation": None, "inputs_after": refs,
                      "owned_job": main_chain, "native_identity_scope": context["native_identity_scope"],
                      "resource_quiescence_qualified": False, "runtime_qualified": False,
                      "baseline_qualified": False, "resource_terminal": None,
                      "teardown": {"job_handles_closed": True, "input_guard_closed": True},
                      "header_data_observation": observation}
        self.docs = {key: copy.deepcopy(value) for key, value in {
            "prelaunch_authority": before, "context": context, "supervisor_launch": launch,
            "subject": subject, "metadata": metadata, "runner_terminal": terminal, "controller": controller,
            "inputs_after": {"schema": native_records.OWNED_LEAN_INPUTS_AFTER_SCHEMA,
                             "build_id": self.job["build_id"], "subject_sha256": None,
                             "original_wait": None, "inputs_after": refs},
            "controller_wait": {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "context_sha256": None,
                                "supervisor_pid": 1001, "creation_filetime_100ns": ticks,
                                "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT",
                                "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"},
            "main_closure": {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "actual_supervisor_exit_code": 2,
                             "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "verified_empty": False},
        }.items()}
        for key in ("stdout", "stderr", "supervisor_stdout", "supervisor_stderr"):
            self.paths[key].write_bytes(b"")
        for key in ("rc", "pending_rc"):
            self.paths[key].write_bytes(b"2")
        self._seal()
        self.baseline = copy.deepcopy(self.docs)
        origin = patch.object(native_records, "check_source_origin",
                              side_effect=lambda root: self.assertEqual(Path(root), self.root))
        origin.start()
        self.addCleanup(origin.stop)

    def _write(self, key):
        path = self.paths[key]
        path.write_bytes(inputs.canonical(self.docs[key]))
        return inputs.root_reference(self.root, path)

    def _seal(self):
        docs = self.docs
        docs["context"]["prelaunch_authority"] = self._write("prelaunch_authority")
        context = self._write("context")
        docs["supervisor_launch"]["context_sha256"] = context["sha256"]
        launch = self._write("supervisor_launch")
        docs["controller_wait"]["context_sha256"] = context["sha256"]
        wait = self._write("controller_wait")
        closure = self._write("main_closure")
        subject_hash = protocol.digest(docs["subject"])
        docs["inputs_after"]["subject_sha256"] = subject_hash
        after = self._write("inputs_after")
        docs["runner_terminal"]["subject_sha256"] = subject_hash
        docs["runner_terminal"]["outputs"] = {
            key: inputs.root_reference(self.root, self.paths[key]) for key in ("stdout", "stderr")}
        terminal = self._write("runner_terminal")
        docs["metadata"].update(subject=copy.deepcopy(docs["subject"]), subject_sha256=subject_hash,
                                inputs_after_ref=after, **docs["runner_terminal"]["outputs"])
        docs["metadata"]["owned_job"]["terminal"] = terminal
        self._write("metadata")
        docs["controller"].update(context=context, launch=launch, original_wait=wait)
        docs["controller"]["owned_job"]["main_closure"] = closure
        self._write("controller")

    def _read(self, *, row=None, supervisor_rc=2):
        return resource_evidence.read_resource_interval(
            self.root, self.row if row is None else row, supervisor_rc, conn=self.conn)

    def _refused(self):
        result = self._read()
        self.assertFalse(result["resource_terminal"], result)
        self.assertIsNone(result["child_pid"])
        self.assertIsNone(result["child_returncode"])

    def _mutations(self, cases):
        for record, keys, value in cases:
            with self.subTest(record=record, keys=keys):
                self.docs = copy.deepcopy(self.baseline)
                node = self.docs[record]
                for key in keys[:-1]:
                    node = node[key]
                node[keys[-1]] = value
                self._seal()
                self._refused()
        self.docs = copy.deepcopy(self.baseline)
        self._seal()

    def test_complete_public_reader_is_failure_only_and_read_only(self):
        before = {path: path.read_bytes() for path in self.paths["metadata"].parent.iterdir()}
        changes = self.conn.total_changes
        result = self._read()
        self.assertTrue(result["resource_terminal"], result)
        self.assertEqual(result["actual_supervisor_exit_code"], 2)
        self.assertIsNone(result["child_pid"])
        self.assertIsNone(result["child_returncode"])
        self.assertEqual(result["proof_kind"], "NONE")
        for key in ("mathematical_pass", "runtime_qualified", "baseline_qualified"):
            self.assertIs(result[key], False)
        self.assertEqual(result["terminal_reference"], inputs.root_reference(self.root, self.paths["runner_terminal"]))
        self.assertEqual(before, {path: path.read_bytes() for path in self.paths["metadata"].parent.iterdir()})
        self.assertEqual(self.conn.total_changes, changes)
        self.assertFalse(self.paths["main_resource_terminal"].exists())

    def test_wrong_failure_state_error_and_supervisor_result_are_rejected(self):
        self._mutations([
            ("metadata", ("state",), "FINISHED"), ("metadata", ("returncode",), 0),
            ("metadata", ("errors", 0, "message"), "PRODUCTION_CURRENT_RESOURCE_POLICY"),
            ("metadata", ("errors", 0, "stage"), "AFTER_CREATEPROCESS"),
            ("controller", ("errors",), []),
        ])
        for rc in (0, 1, True, -9):
            with self.subTest(supervisor_rc=rc):
                self.assertFalse(self._read(supervisor_rc=rc)["resource_terminal"])

    def test_original_native_identity_wait_and_command_are_bound(self):
        self._mutations([
            ("supervisor_launch", ("native_identity", "pid"), 1002),
            ("supervisor_launch", ("native_identity", "creation_filetime_100ns"), 1),
            ("controller_wait", ("supervisor_pid",), 1002),
            ("controller_wait", ("creation_filetime_100ns",), 1),
            ("controller_wait", ("basis",), "CURRENT_PID_POLL"),
            ("subject", ("actual_command",), ["lake", "env", "lean", "unrelated.lean"]),
        ])

    def test_subject_query_and_complete_after_vector_are_bound(self):
        self._mutations([
            ("subject", ("job", "source_fingerprint"), "0" * 64),
            ("subject", ("artifact_header_inputs", "query", "sha256"), "0" * 64),
            ("inputs_after", ("inputs_after", -1, "sha256"), "0" * 64),
            ("inputs_after", ("original_wait",), self.docs["controller"]["original_wait"]),
            ("subject", ("lean_num_threads",), "2"),
        ])

    def test_any_recorded_job_or_child_stage_is_rejected(self):
        self._mutations([
            ("metadata", ("child_pid",), 1002), ("metadata", ("child_returncode",), 0),
            ("runner_terminal", ("owner",), {"created": True}),
            ("runner_terminal", ("chain", "go_return"), {"resumed": True}),
            ("controller", ("owned_job", "main_ack"), {"authorized": True}),
            ("controller", ("owned_job", "phase"), "RUNNING"),
            ("controller", ("teardown", "job_handles_closed"), False),
        ])

    def test_conflicting_native_sidecars_are_rejected_even_when_empty(self):
        for key in ("launch", "wait", "resources", "handoff", "main_job_offer", "main_empty_custody",
                    "main_custody", "main_ack", "main_leaf_wait", "main_resource_terminal"):
            with self.subTest(key=key):
                self.paths[key].write_bytes(b"")
                try:
                    self._refused()
                finally:
                    self.paths[key].unlink()

    def test_original_grant_owner_slot_and_lock_binding_are_required(self):
        self._mutations([
            ("prelaunch_authority", ("authority", "owner", "worker_id"), "FOREIGN-WORKER"),
            ("prelaunch_authority", ("authority", "lease", "host_slot", "holder"), "FOREIGN-RUN"),
            ("context", ("original_lock", "identity", "ino"), 999),
            ("prelaunch_authority", ("authority", "build", "pid"), 1001),
        ])
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=1")
        try:
            self._refused()
        finally:
            self.conn.execute("UPDATE events SET agent='main' WHERE event_id=1")

    def test_each_original_causal_source_hash_is_rechecked(self):
        for name in self.CAUSAL:
            with self.subTest(source=name):
                path = self.root / "tools/coordinator" / name
                raw, stamp = path.read_bytes(), path.stat()
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                try:
                    self._refused()
                finally:
                    path.write_bytes(raw)
                    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))

    def test_failed_accounting_replay_is_deterministic_without_live_lease(self):
        first = self._read()
        self.assertTrue(first["resource_terminal"], first)
        failed = dict(self.row, state="FAILED", tokens=0, exit_code=None, finished_at="2026-11-24T18:01:00+00:00")
        self.assertEqual(self._read(row=failed), first)
        self.assertEqual(self._read(), first)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(self.row["state"], "RUNNING")
        self.assertEqual(self.row["tokens"], 1)


if __name__ == "__main__":
    unittest.main()
