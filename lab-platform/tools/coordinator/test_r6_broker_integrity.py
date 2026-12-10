"""Broker integrity under current V3 admission and terminal contracts.

Synthetic V1 logs cannot settle an ordinary Lean job. Retired producer routes
remain refused at the current entrypoint before any process launch. Main
dispatch COMMIT ordering is additionally covered by test_build_dispatch.
"""
from __future__ import annotations

from argparse import Namespace
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import builds
import build_records
import build_fingerprint
import build_dispatch
import build_runner

MODULE = "FinitePGroups.Test"
COMMAND = ["lake", "build", MODULE]


class NonClosingConnection:
    def __init__(self, raw):
        self.raw = raw

    def __getattr__(self, key):
        return getattr(self.raw, key)

    def close(self):
        pass


class BrokerIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="r6_broker_integrity_",
                                                dir=os.environ.get("R11_TEST_TMP_ROOT", ROOT / "work"))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root / "FinitePGroups/Test.lean"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"-- synthetic engineering source\n")
        registry = self.root / "docs/registry"
        registry.mkdir(parents=True)
        (registry / "base_contracts.json").write_text('{"assets":[]}\n', encoding="utf-8")
        (registry / "base_certificates.jsonl").write_text("# empty fixture registry\n", encoding="utf-8")
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.isolation_level = None
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.conn.execute(
            "INSERT INTO tasks(task_id,owner_run_id,state,lane) VALUES(?,?,?,?)",
            ("TASK-INTEGRITY-FIXTURE", "RUN-INTEGRITY-FIXTURE", "RUNNING", "source"))
        self.key, self.fingerprint = builds.content_fingerprint_for_build(
            self.root, "B2", COMMAND, MODULE)
        self.bid = "B-integrity-fixture"
        self.row_data = {
            "build_id": self.bid, "class": "B2", "cost": 1, "state": "RUNNING",
            "target_key": "synthetic-target", "cmd": json.dumps(COMMAND),
            "task_id": "TASK-INTEGRITY-FIXTURE", "run_id": "RUN-INTEGRITY-FIXTURE",
            "tokens": 1, "exclusive": 0,
            "created_at": builds.now_iso(), "started_at": builds.now_iso(),
            "content_key": self.key, "content_fingerprint": self.fingerprint,
            "plane": "BUILD", "command_origin": "MAIN_CANONICAL_BUILDER",
            "build_kind": "LAKE_MODULE", "validated_target": MODULE,
            "command_template_version": builds.BUILD_COMMAND_TEMPLATE_VERSION,
            "source_fingerprint": builds.main_source_fingerprint(self.root, "LAKE_MODULE", MODULE),
            "provenance_status": "MAIN_STRUCTURED_VALIDATED",
            "resource_class": "B2", "admission_status": "ACCEPTED", "pid": 600100,
        }

    def seed(self, **changes):
        row = dict(self.row_data, **changes)
        self.conn.execute("INSERT INTO builds(" + ",".join(row) + ") VALUES(" +
                          ",".join("?" for _ in row) + ")", list(row.values()))
        return self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()

    def runner_metadata(self, rc=0):
        stamp = datetime.now(timezone.utc).isoformat()
        path = self.root / ".coord/build_exit" / (self.bid + ".metadata.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": "BUILD_RUNNER_LOG_V1", "state": "FINISHED",
            "command": COMMAND, "command_origin": "MAIN_CANONICAL_BUILDER",
            "cwd": str(self.root), "runner_pid": 600100, "supervisor_pid": 600100,
            "child_pid": 600200, "child_returncode": rc, "returncode": rc,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "runner_error": None,
            "child_start_observed_before_utc": stamp,
            "child_start_observed_after_utc": stamp,
            "child_exit_observed_after_utc": stamp,
            "finished_at_utc": stamp,
            "fixture_scope": "SYNTHETIC_PROCESS_RECEIPT_NOT_REAL_EXECUTION",
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path, payload

    def event_payloads(self):
        return [(r["event_type"], json.loads(r["payload"])) for r in
                self.conn.execute("SELECT * FROM events ORDER BY event_id")]

    def request_args(self):
        return Namespace(root=str(self.root), db=str(self.root / ".coord/state.sqlite"),
                         actor="main", _control_plane="main",
                         task="TASK-INTEGRITY-FIXTURE", run_id="RUN-INTEGRITY-FIXTURE",
                         build_kind="LAKE_MODULE", target=MODULE,
                         request_id="BR-INTEGRITY-FIXTURE", force_revalidate=False,
                         trigger="", checkpoint_ref="")

    def request_context(self):
        stack = ExitStack()
        stack.enter_context(patch.object(builds, "require_main_actor", return_value=True))
        stack.enter_context(patch.object(builds, "connect", return_value=NonClosingConnection(self.conn)))
        stack.enter_context(patch.object(builds, "main_build_target", return_value=(True, "", MODULE, self.source)))
        stack.enter_context(patch.object(builds, "main_task_scope", return_value=True))
        stack.enter_context(patch.object(builds, "apply_memory_tick"))
        stack.enter_context(patch.object(builds, "make_target_key", return_value="synthetic-no-git"))
        return stack

    def test_missing_fingerprint_producer_refuses_without_command_fallback(self):
        with patch.object(builds, "bnc", None):
            with self.assertRaises(builds.BuildFingerprintError):
                builds.content_fingerprint_for_build(self.root, "B2", COMMAND, MODULE)

    def test_throwing_fingerprint_producer_preserves_original_cause(self):
        failure = OSError("synthetic fingerprint observation failure")
        with patch.object(builds.bnc, "content_key", side_effect=failure):
            with self.assertRaises(builds.BuildFingerprintError) as observed:
                builds.content_fingerprint_for_build(self.root, "B2", COMMAND, MODULE)
        self.assertIs(observed.exception.__cause__, failure)

    def test_empty_or_malformed_fingerprint_producer_is_refused(self):
        for result in [("", {}), ("abc", None), ("abc", {}), (None, {})]:
            with self.subTest(result=result), patch.object(builds.bnc, "content_key", return_value=result):
                with self.assertRaises(builds.BuildFingerprintError):
                    builds.content_fingerprint_for_build(self.root, "B2", COMMAND, MODULE)

    def test_main_request_fingerprint_failure_creates_no_build(self):
        output, errors = io.StringIO(), io.StringIO()
        with self.request_context(), patch.object(build_fingerprint, "bnc", None), \
                redirect_stdout(output), redirect_stderr(errors):
            result = builds.cmd_build_request(self.request_args())
        self.assertEqual(result, builds.CLAIM_FAIL)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 0)
        self.assertNotIn("BUILD_STATE=QUEUED", output.getvalue())
        self.assertIn("producer_missing", errors.getvalue())

    def test_legacy_command_only_admission_cannot_start(self):
        row = self.seed(content_fingerprint=json.dumps({"class": "B2", "target": MODULE, "argv": COMMAND}))
        with patch.object(builds, "popen_drain_job", side_effect=AssertionError("No child permitted")), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(builds.revalidate_build_job(self.conn, self.root, row), "STALE_INPUT")

    def test_citation_rejects_fingerprint_observation_failure(self):
        self.seed(state="DONE", exit_code=0)
        payload = {
            "stale_input": False, "execution_observed": True, "exit_code": 0,
            "content_key": self.key, "admission_content_key": self.key,
            "recomputed_content_key": self.key, "content_fingerprint": self.fingerprint,
            "recomputed_content_fingerprint": self.fingerprint,
        }
        self.conn.execute("INSERT INTO events(ts,event_type,build_id,payload) VALUES(?,?,?,?)",
                          (builds.now_iso(), "BUILD_PASS", self.bid, json.dumps(payload)))
        with patch.object(builds, "current_job_fingerprint", side_effect=OSError("unreadable")), \
                redirect_stderr(io.StringIO()):
            valid, reason = builds.cited_build_pass_matches(self.conn, self.root, self.bid)
        self.assertFalse(valid)
        self.assertIn("fingerprint_unavailable", reason)

    def test_queued_and_deferred_are_not_reported_as_executed(self):
        for state in ("QUEUED", "DEFERRED"):
            with self.subTest(state=state):
                output = io.StringIO()
                job = {"build_id": "B-only-intent", "state": state,
                       "content_key": self.key, "memory_state": "GREEN"}
                with self.request_context(), patch.object(builds, "enqueue_build_job", return_value=job), \
                        redirect_stdout(output):
                    self.assertEqual(builds.cmd_build_request(self.request_args()), 0)
                self.assertIn("BUILD_EVIDENCE_MODE=NOT_EXECUTED", output.getvalue())
                self.assertIn("BUILD_EXECUTED_THIS_RUN=FALSE", output.getvalue())
                self.assertNotIn("BUILD_EVIDENCE_MODE=EXECUTED_THIS_RUN", output.getvalue())

    def worker_request(self, *, permitted=True, missing_producer=False):
        task, run, worker, lease = "TASK-INTEGRITY-FIXTURE", "RUN-INTEGRITY-FIXTURE", "worker-fixture", "LEASE-fixture"
        from datetime import timedelta
        now = datetime.now(timezone.utc)
        self.conn.execute(
            "INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,state,issued_at,expires_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (lease, task, run, worker, "synthetic-lease-sha", "ACTIVE", now.isoformat(),
             (now + timedelta(hours=1)).isoformat()))
        payload = {"request_sha256": "0" * 64, "task_id": task, "run_id": run,
                   "worker_id": worker, "lease_id": lease, "build_kind": "LAKE_MODULE",
                   "target": MODULE, "source_fingerprint": self.row_data["source_fingerprint"]}
        receipt = {**{k: payload[k] for k in ("task_id", "run_id", "worker_id", "lease_id", "request_sha256")},
                   "lease_token_sha256": "synthetic-lease-sha"}
        path = self.root / "work/inbox/BR-INTEGRITY-WORKER.json"
        path.parent.mkdir(parents=True)
        with ExitStack() as stack:
            for name, value in [
                ("read_build_request_file", (payload, "BR-INTEGRITY-WORKER", [])),
                ("_read_json_object", receipt),
                ("validate_worker_request_target", (True, "", MODULE, self.source)),
                ("task_scope_allows_build", True), ("load_policy", {"MATH_ADVANCE": "true"}),
                ("memory_state", "GREEN"), ("can_admit_new_compile", permitted),
                ("get_capacity", 1), ("class_cost", 1), ("make_target_key", "synthetic-no-git"),
            ]:
                owner = build_records if name in {"read_build_request_file", "_read_json_object"} else builds
                stack.enter_context(patch.object(owner, name, return_value=value))
            if missing_producer:
                stack.enter_context(patch.object(builds, "bnc", None))
            return builds.ingest_build_request_file(self.conn, self.root, path)

    def test_worker_queued_intent_is_not_execution(self):
        receipt = self.worker_request()
        self.assertEqual(receipt["status"], "INGESTED")
        self.assertEqual(receipt["evidence_mode"], "NOT_EXECUTED")
        self.assertEqual(self.conn.execute("SELECT state FROM builds").fetchone()[0], "QUEUED")

    def test_worker_deferred_intent_is_not_execution(self):
        receipt = self.worker_request(permitted=False)
        self.assertEqual(receipt["status"], "INGESTED")
        self.assertEqual(receipt["evidence_mode"], "NOT_EXECUTED")
        self.assertEqual(self.conn.execute("SELECT state FROM builds").fetchone()[0], "DEFERRED")

    def test_worker_fingerprint_failure_returns_refusal_without_job(self):
        receipt = self.worker_request(missing_producer=True)
        self.assertEqual(receipt["status"], "REFUSED")
        self.assertEqual(receipt["reason"], "BUILD_FINGERPRINT_UNAVAILABLE")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM build_request_ingestions").fetchone()[0], 0)

    def finalize_unknown(self, row, *, rc=0, key=None, fingerprint=None, error=""):
        # A writer transaction alone cannot replace Main's private retained
        # preparation. This legacy V1 fixture must be refused before any write.
        events_before = self.event_payloads()
        lock = builds.lean_resource_lock_path(self.root)
        lock_before = lock.read_bytes() if lock.exists() else None
        changes_before = self.conn.total_changes
        errors = io.StringIO()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            with redirect_stderr(errors):
                builds.finalize_executed_build(
                    self.conn, self.root, row, rc,
                    self.key if key is None else key,
                    self.fingerprint if fingerprint is None else fingerprint,
                    fingerprint_error=error)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        stored = self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()
        self.assertEqual((stored["state"], stored["tokens"], stored["exit_code"]), ("RUNNING", 1, None))
        self.assertEqual(stored["content_key"], row["content_key"])
        self.assertEqual(stored["content_fingerprint"], row["content_fingerprint"])
        self.assertFalse(any(kind == "BUILD_PASS" for kind, _ in self.event_payloads()))
        self.assertEqual(self.event_payloads(), events_before)
        self.assertEqual(self.conn.total_changes, changes_before)
        self.assertEqual(lock.read_bytes() if lock.exists() else None, lock_before)
        self.assertEqual(errors.getvalue().strip(), "MAIN_TERMINAL_PREPARATION_REQUIRED=" + self.bid)

    def test_changed_source_is_stale_and_v1_log_cannot_settle_it(self):
        row = self.seed()
        self.assertIsNone(builds.revalidate_build_job(self.conn, self.root, row))
        self.source.write_bytes(b"-- changed after the admitted fingerprint\n")
        current, fingerprint = builds.current_job_fingerprint(self.root, row)
        self.assertNotEqual(current, self.key)
        with patch.object(build_runner.subprocess, "Popen") as spawn:
            self.assertEqual(builds.revalidate_build_job(self.conn, self.root, row), "STALE_INPUT")
            self.runner_metadata(0)
            self.finalize_unknown(row, key=current, fingerprint=fingerprint)
        spawn.assert_not_called()

    def test_end_fingerprint_failure_never_backfills_admission_or_settles_v1(self):
        row = self.seed()
        self.runner_metadata(0)
        with patch.object(builds, "current_job_fingerprint",
                          side_effect=OSError("synthetic end observation failure")), \
                redirect_stderr(io.StringIO()), patch.object(build_runner.subprocess, "Popen") as spawn:
            key, fingerprint, error = builds._observe_current_job_fingerprint(self.root, row)
            self.assertEqual((key, fingerprint), ("", ""))
            self.assertIn("synthetic end observation failure", error)
            self.assertEqual(builds.revalidate_build_job(self.conn, self.root, row), "STALE_INPUT")
            self.finalize_unknown(row, key=key, fingerprint=fingerprint, error=error)
        spawn.assert_not_called()

    def test_finalization_cannot_backfill_missing_admission_fingerprint(self):
        row = self.seed(content_key="", content_fingerprint="")
        self.runner_metadata(0)
        with patch.object(builds, "release_lean_resource_lock") as release:
            self.finalize_unknown(row)
        release.assert_not_called()

    def test_finalization_requires_private_preparation_before_writer_transaction(self):
        row = self.seed()
        self.runner_metadata(0)
        errors = io.StringIO()
        with redirect_stderr(errors):
            builds.finalize_executed_build(self.conn, self.root, row, 0, self.key, self.fingerprint)
        self.assertEqual(errors.getvalue().strip(), "MAIN_TERMINAL_PREPARATION_REQUIRED=" + self.bid)
        stored = self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()
        self.assertEqual((stored["state"], stored["tokens"], stored["exit_code"]), ("RUNNING", 1, None))
        self.assertEqual(self.event_payloads(), [])

    def acquire_and_record_grant(self):
        holder = "BUILD:" + self.bid + ":B2"
        self.assertTrue(builds.acquire_lean_resource_lock(self.root, holder))
        receipt = builds._acquired_lean_resource_receipt(self.root, holder)
        self.assertIsNotNone(receipt)
        builds.emit_event(self.conn, "BUILD_GRANTED", task_id=self.row_data["task_id"],
                          run_id=self.row_data["run_id"], build_id=self.bid, root=self.root,
                          payload={"class": "B2", "tokens": 1, "drain": True,
                                   "resource_lock_receipt": receipt})
        return receipt

    def test_broker_acquire_occupied_or_io_failure_never_grants(self):
        with patch.object(builds.lean_lock, "acquire", return_value=None):
            self.assertFalse(builds.acquire_lean_resource_lock(self.root, "BUILD:B-test:B2"))
        for exc in (PermissionError("mkdir denied"), OSError("open/write/close failed")):
            with self.subTest(error=str(exc)), patch.object(builds.lean_lock, "acquire", side_effect=exc), \
                    redirect_stderr(io.StringIO()):
                self.assertFalse(builds.acquire_lean_resource_lock(self.root, "BUILD:B-test:B2"))

    def test_bare_release_cannot_delete_an_existing_holder(self):
        lock = builds.lean_resource_lock_path(self.root)
        lock.parent.mkdir(parents=True)
        lock.write_bytes(b"VERIFY:other-owner")
        self.assertFalse(builds.release_lean_resource_lock(self.root))
        self.assertEqual(lock.read_bytes(), b"VERIFY:other-owner")

    def test_original_acquisition_receipt_rejects_replacement_same_holder(self):
        self.seed()
        receipt = self.acquire_and_record_grant()
        lock = builds.lean_resource_lock_path(self.root)
        old = lock.read_bytes()
        replacement = self.root / "replacement.lock"
        replacement.write_bytes(old)
        os.replace(replacement, lock)
        self.assertFalse(builds.release_lean_resource_lock(self.root, receipt))
        self.assertEqual(lock.read_bytes(), old)

    def test_finalization_without_original_grant_retains_lock_and_refuses_pass(self):
        row = self.seed()
        self.runner_metadata(0)
        lock = builds.lean_resource_lock_path(self.root)
        lock.parent.mkdir(parents=True)
        lock.write_bytes(("BUILD:" + self.bid + ":B2").encode())
        before = lock.read_bytes()
        with redirect_stderr(io.StringIO()):
            self.finalize_unknown(row)
        self.assertEqual(lock.read_bytes(), before)
        self.assertIsNone(builds._original_build_lock_receipt(self.conn, row))

    def test_unobserved_child_exit_retains_original_owned_lock(self):
        row = self.seed()
        self.acquire_and_record_grant()
        path, metadata = self.runner_metadata(1)
        metadata.update(state="RUNNER_EXCEPTION", child_returncode=None,
                        child_exit_observed_after_utc=None, runner_error="wait failed",
                        returncode_kind="RUNNER_ERROR_CHILD_EXIT_UNOBSERVED")
        path.write_text(json.dumps(metadata))
        lock = builds.lean_resource_lock_path(self.root)
        before = lock.read_bytes()
        with redirect_stderr(io.StringIO()):
            self.finalize_unknown(row, rc=1)
        self.assertEqual(lock.read_bytes(), before)
        self.assertIsNotNone(builds._original_build_lock_receipt(self.conn, row))

    def grant_current_row(self):
        row = self.seed(state="QUEUED", tokens=0, pid=None)
        options = SimpleNamespace(root=self.root, observation_requested=False, owner=None)
        stats = build_dispatch._DrainStats()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            return build_dispatch._commit_grant(
                self.conn, options, stats, row, self.bid, ("B2", COMMAND, 1))
        except Exception:
            self.conn.rollback()
            raise

    def test_committed_grant_records_original_lock_without_claiming_execution(self):
        # Directly exercise the grant writer with an actual private lock and SQL
        # transaction. No admission/native observer is mocked into a PASS.
        with patch.object(build_runner.subprocess, "Popen") as spawn:
            grant, refusal = self.grant_current_row()
        spawn.assert_not_called()
        self.assertIsNone(refusal)
        self.assertFalse(self.conn.in_transaction)
        grants = [p for kind, p in self.event_payloads() if kind == "BUILD_GRANTED"]
        self.assertEqual(len(grants), 1)
        receipt = grants[0]["resource_lock_receipt"]
        self.assertEqual(grant.receipt, receipt)
        self.assertEqual(receipt["evidence_kind"], "ACQUIRED_HANDLE")
        self.assertEqual(receipt["holder"], "BUILD:" + self.bid + ":B2")
        self.assertEqual(grants[0]["ordinary_execution_protocol"], "OWNED_JOB_PRODUCTION_PROTOCOL_V1")
        self.assertEqual(grants[0]["ordinary_runner_mode"], "BUILD_RUNNER_ORDINARY_LEAN_V3")
        self.assertTrue(builds.lean_resource_lock_path(self.root).is_file())
        row = self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()
        self.assertEqual((row["state"], row["tokens"], row["exit_code"]), ("RUNNING", 1, None))
        self.assertFalse(any(kind == "BUILD_PASS" for kind, _ in self.event_payloads()))

    def test_failed_grant_transaction_releases_owned_lock_without_launch(self):
        original = builds.emit_event
        def fail_grant(conn, event_type, **kwargs):
            if event_type == "BUILD_GRANTED":
                raise OSError("synthetic grant persistence failure")
            return original(conn, event_type, **kwargs)
        with patch.object(builds, "emit_event", side_effect=fail_grant), \
                patch.object(build_runner.subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(OSError, "grant persistence"):
                self.grant_current_row()
        spawn.assert_not_called()
        self.assertFalse(self.conn.in_transaction)
        self.assertFalse(builds.lean_resource_lock_path(self.root).exists())
        self.assertEqual(tuple(self.conn.execute("SELECT state,tokens FROM builds").fetchone()), ("QUEUED", 0))
        self.assertEqual(self.event_payloads(), [])

    def test_runner_requires_strict_context_before_any_launch(self):
        path = self.root / ".coord/build_exit/B-contextless.rc"
        for command in (COMMAND, ["lake", "env", "lean", "FinitePGroups/Test.lean"]):
            with self.subTest(command=command), patch.object(build_runner.subprocess, "Popen") as spawn:
                self.assertEqual(build_runner.main([str(path), json.dumps(command),
                    "MAIN_CANONICAL_BUILDER"]), 2)
                spawn.assert_not_called()
                self.assertFalse(path.parent.exists())


    def test_existing_artifact_cannot_authorize_contextless_runner(self):
        artifact = self.root / ".lake/build/lib/lean/FinitePGroups/Test.olean"
        artifact.parent.mkdir(parents=True)
        original = b"synthetic target bytes, never a Lean artifact"
        artifact.write_bytes(original)
        path = self.root / ".coord/build_exit/B-contextless-artifact.rc"
        with patch.object(build_runner.subprocess, "Popen") as spawn:
            self.assertEqual(build_runner.main([str(path), json.dumps(COMMAND),
                "MAIN_CANONICAL_BUILDER"]), 2)
        spawn.assert_not_called()
        self.assertEqual(artifact.read_bytes(), original)
        self.assertFalse(path.parent.exists())








if __name__ == "__main__":
    unittest.main()
