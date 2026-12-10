"""Terminal GC lock recovery regressions: isolated fixtures, never Lean/Lake/live state."""
from __future__ import annotations
import build_recovery

from contextlib import ExitStack
import hashlib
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
from worker_protocol import build_request_digest
import build_fingerprint
import build_resource_native
import build_resources

class TerminalBuildLockRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fpg_terminal_lock_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.assertNotEqual(self.root, ROOT.resolve())
        self.db = self.root / ".coord/state.sqlite"
        self.db.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db)
        self.conn.row_factory = sqlite3.Row
        self.conn.isolation_level = None
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.assertLess(self.db.stat().st_size, 1 << 20, "Synthetic database must stay below 1 MiB")
        (self.root / "tools/coordinator").mkdir(parents=True)
        (self.root / "tools/coordinator/build_request_schema.json").write_bytes(
            (ROOT / "tools/coordinator/build_request_schema.json").read_bytes())
        self.target = "work/session/Fixture/Inspector.lean"
        self.source = self.root / self.target
        self.source.parent.mkdir(parents=True)
        self.source.write_text("#check True\n", encoding="utf-8")
        self.source_sha = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.bid = "B-20261108T000100Z-fixture"
        self.holder = "BUILD:" + self.bid + ":B1"
        self.rid = "BR-" + "a" * 32
        self.request = {
            "schema_version": "BUILD_REQUEST_V1", "request_id": self.rid,
            "task_id": "TASK-TERMINAL-FIXTURE", "run_id": "RUN-TERMINAL-FIXTURE",
            "worker_id": "fixture-worker", "lease_id": "LEASE-fixture",
            "build_kind": "LEAN_FILE", "target": self.target,
            "reason": "Isolated resource recovery fixture; no compiler invocation.",
            "priority": 5, "source_fingerprint": self.source_sha,
            "expected_artifact": "work/session/Fixture/graph.jsonl",
            "created_at": "2026-11-08T00:00:00Z",
        }
        self.request["request_sha256"] = build_request_digest(self.request)
        self.request_path = self.root / "work/build_requests/inbox" / (self.rid + ".json")
        self.request_path.parent.mkdir(parents=True)
        self.write_json(self.request_path, self.request)
        self.command = ["lake", "env", "lean", self.target]
        self.row = {
            "build_id": self.bid, "class": "B1", "cost": 1, "state": "FAILED",
            "target_key": "fixture-target", "cmd": json.dumps(self.command),
            "run_id": self.request["run_id"], "task_id": self.request["task_id"],
            "tokens": 0, "created_at": "2026-11-08T00:00:00Z",
            "started_at": "2026-11-08T00:01:00Z", "finished_at": "2026-11-08T00:10:00Z",
            "pid": 424242, "exit_code": -9, "plane": "BUILD",
            "command_origin": "MAIN_CANONICAL_BUILDER",
            "build_kind": "LEAN_FILE", "validated_target": self.target,
            "source_request_id": self.rid, "source_request_sha256": self.request["request_sha256"],
            "source_fingerprint": self.source_sha,
            "request_path": self.request_path.relative_to(self.root).as_posix(),
            "worker_id": self.request["worker_id"], "lease_id": self.request["lease_id"],
            "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
            "content_key": "immutable-original-input", "content_fingerprint": "{}",
        }
        self.insert_row(self.row)
        self.exit_path = builds.build_exit_path(self.db, self.bid)
        self.exit_path.parent.mkdir(parents=True)
        self.exit_path.write_text("1", encoding="utf-8")
        self.metadata_path = self.exit_path.with_suffix(".metadata.json")
        self.metadata = {
            "schema": "BUILD_RUNNER_LOG_V1", "state": "FINISHED", "command": self.command,
            "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(self.root),
            "runner_pid": self.row["pid"], "started_at_utc": "2026-11-08T00:01:00.100000+00:00",
            "finished_at_utc": "2026-11-08T00:02:00+00:00", "returncode": 1,
            "stdout_path": self.exit_path.with_suffix(".stdout").relative_to(self.root).as_posix(),
            "stderr_path": self.exit_path.with_suffix(".stderr").relative_to(self.root).as_posix(),
            "lean_num_threads": "1", "runner_error": None,
        }
        self.write_json(self.metadata_path, self.metadata)
        self.lock = builds.lean_resource_lock_path(self.root)
        self.lock.write_text(self.holder, encoding="utf-8")

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def insert_row(self, row):
        self.conn.execute("INSERT INTO builds (" + ",".join(row) + ") VALUES (" +
                          ",".join("?" for _ in row) + ")", list(row.values()))

    def rows(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM builds ORDER BY build_id")]

    def events(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM events ORDER BY event_id")]

    def invoke(self, pid_state="not_running"):
        before = self.rows()
        with ExitStack() as stack:
            stack.enter_context(patch.object(build_resources, '_terminal_lock_pid_state',
                side_effect=pid_state if callable(pid_state) else None,
                return_value=pid_state if not callable(pid_state) else None, create=True))
            stack.enter_context(patch.object(build_resource_native, 'poll_pid_exit', return_value=("running", None)))
            stack.enter_context(patch.object(build_recovery, 'running_build_past_ttl', return_value=False))
            stack.enter_context(patch.object(build_fingerprint, 'current_job_fingerprint',
                side_effect=lambda root, row: (str(row["content_key"]), str(row["content_fingerprint"]))))
            stack.enter_context(patch.object(builds, "popen_drain_job",
                side_effect=AssertionError("Regression must never start a compiler or child")))
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                result = build_recovery.reap_finished_and_sweep_ghosts(self.conn, self.root, self.db, timeout_s=3600)
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
        self.assertEqual(self.rows(), before, "Resource recovery must not rewrite any historical build row")
        return result

    def assert_refused(self, pid_state="not_running", expected=None):
        before = self.lock.read_bytes()
        events = self.events()
        self.invoke(pid_state)
        self.assertTrue(self.lock.is_file())
        self.assertEqual(self.lock.read_bytes(), before if expected is None else expected)
        self.assertEqual(self.events(), events, "Refusal must not manufacture a recovery event")

    def test_gc_failed_terminal_lock_recovers_once_without_resettlement(self):
        self.assertEqual(self.invoke(), (0, 0, 0))
        self.assertFalse(self.lock.exists(), "Old Broker leaves the exact FAILED/-9 terminal lock orphaned")
        self.assertEqual(self.exit_path.read_text(encoding="utf-8"), "1", "Actual child rc stays preserved")
        events = self.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "PROGRESS")
        payload = json.loads(events[0]["payload"])
        self.assertEqual(payload["kind"], "TERMINAL_BUILD_RESOURCE_RECOVERY")
        self.assertEqual(payload["historical_exit_code"], -9)
        self.assertEqual(payload["runner_returncode"], 1)
        self.assertTrue(payload["build_row_unchanged"])
        self.assertEqual(self.invoke(), (0, 0, 0))
        self.assertEqual(self.events(), events, "Repeat reap is resource-idempotent")
        self.assertTrue(builds.acquire_lean_resource_lock(self.root, "BUILD:B-next:B1"))
        self.assertFalse(builds.acquire_lean_resource_lock(self.root, "BUILD:B-second:B1"))
        self.assertEqual(self.lock.read_text(), "BUILD:B-next:B1")
        self.invoke()
        self.assertEqual(self.lock.read_text(), "BUILD:B-next:B1")

    def test_live_and_unknown_pid_are_refused(self):
        for state in ("running", "unknown", "query_failed"):
            with self.subTest(state=state):
                self.assert_refused(pid_state=state)

    def test_any_actual_running_build_keeps_the_channel_closed(self):
        row = dict(self.row, build_id="B-live-other", state="RUNNING", exit_code=None, pid=424243)
        self.insert_row(row)
        self.assert_refused()

    def test_running_owner_is_not_a_terminal_gc_candidate(self):
        self.conn.execute("UPDATE builds SET state='RUNNING',exit_code=NULL WHERE build_id=?", (self.bid,))
        self.exit_path.unlink()
        self.assert_refused(pid_state="running")

    def test_unknown_verify_different_and_malformed_holders_are_refused(self):
        for holder in ("999:VERIFY", "VERIFY", "BUILD:B-other:B1", "BUILD:" + self.bid + ":B2",
                       "BUILD:" + self.bid + ":B1\n", "unrecognised-holder"):
            with self.subTest(holder=holder):
                self.lock.write_text(holder, encoding="utf-8")
                self.assert_refused()

    def test_only_gc_failed_minus9_rows_are_repaired(self):
        for state, rc in (("DONE", 0), ("FAILED", 1), ("FAILED", None), ("QUEUED", None)):
            with self.subTest(state=state, rc=rc):
                self.conn.execute("UPDATE builds SET state=?,exit_code=? WHERE build_id=?", (state, rc, self.bid))
                self.assert_refused()

    def test_missing_bound_inputs_are_refused(self):
        for path in (self.metadata_path, self.exit_path, self.request_path, self.source):
            with self.subTest(path=path.name):
                old = path.read_bytes()
                path.unlink()
                try:
                    self.assert_refused()
                finally:
                    path.write_bytes(old)

    def test_malformed_or_conflicting_metadata_are_refused(self):
        changes = {
            "schema": "UNKNOWN", "state": "RUNNING", "command": ["python", "-c", "pass"],
            "command_origin": "WORKER", "cwd": str(self.root / "different"),
            "runner_pid": 424243, "returncode": 0,
            "finished_at_utc": "2026-11-07T23:59:00Z",
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                self.write_json(self.metadata_path, dict(self.metadata, **{field: value}))
                self.assert_refused()
        self.metadata_path.write_text("{", encoding="utf-8")
        self.assert_refused()
        for field in ("runner_pid", "returncode"):
            with self.subTest(boolean_integer=field):
                self.write_json(self.metadata_path, dict(self.metadata, **{field: True}))
                self.assert_refused()

    def test_invalid_or_conflicting_exit_marker_is_refused(self):
        for raw in ("", "nan", "0", "1x"):
            with self.subTest(raw=raw):
                self.exit_path.write_text(raw, encoding="utf-8")
                self.assert_refused()

    def test_changed_source_is_refused(self):
        self.source.write_text("#check False\n", encoding="utf-8")
        self.assert_refused()

    def test_mutated_request_digest_is_refused(self):
        self.write_json(self.request_path, dict(self.request, reason="changed after authentication"))
        self.assert_refused()

    def test_rehashed_request_cannot_change_bound_owner_or_target(self):
        for field, value in (("task_id", "TASK-other"), ("run_id", "RUN-other"),
                             ("worker_id", "other"), ("lease_id", "LEASE-other"),
                             ("source_fingerprint", "0" * 64), ("target", "work/session/Other.lean")):
            with self.subTest(field=field):
                req = dict(self.request, **{field: value})
                req["request_sha256"] = build_request_digest(req)
                self.write_json(self.request_path, req)
                self.conn.execute("UPDATE builds SET source_request_sha256=? WHERE build_id=?",
                                  (req["request_sha256"], self.bid))
                self.assert_refused()

    def test_wrong_row_identity_is_refused(self):
        for field, value in (("source_fingerprint", "0" * 64), ("source_request_id", "BR-" + "b" * 32),
                             ("source_request_sha256", "f" * 64), ("command_origin", "WORKER"),
                             ("plane", "VERIFY"), ("provenance_status", "UNVERIFIED"),
                             ("cmd", json.dumps(["lake", "build"])), ("pid", None)):
            with self.subTest(field=field):
                self.conn.execute("UPDATE builds SET " + field + "=? WHERE build_id=?", (value, self.bid))
                try:
                    self.assert_refused()
                finally:
                    self.conn.execute("UPDATE builds SET " + field + "=? WHERE build_id=?",
                                      (self.row[field], self.bid))

    def test_changed_lock_is_checked_again_before_release(self):
        def change(_pid):
            self.lock.write_text("123:VERIFY", encoding="utf-8")
            return "not_running"
        self.assert_refused(pid_state=change, expected=b"123:VERIFY")

    def test_changed_evidence_after_pid_check_is_refused(self):
        def change(_pid):
            self.write_json(self.metadata_path, dict(self.metadata, returncode=2))
            return "not_running"
        self.assert_refused(pid_state=change)

class StrictTerminalPidProbeTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows API fixture")
    def test_windows_access_denial_and_wait_failure_are_not_absence(self):
        for error, expected in ((87, "not_running"), (5, "unknown")):
            exc = OSError("fixture OpenProcess")
            exc.winerror = error
            api = SimpleNamespace(OpenProcess=Mock(side_effect=exc), WaitForSingleObject=Mock(),
                                  CloseHandle=Mock())
            with self.subTest(error=error), patch.dict(sys.modules, {"_winapi": api}):
                self.assertEqual(build_resources._terminal_lock_pid_state(424242), expected)
        for wait, expected in ((0, "not_running"), (258, "running"), (0xFFFFFFFF, "unknown")):
            api = SimpleNamespace(OpenProcess=Mock(return_value=42),
                                  WaitForSingleObject=Mock(return_value=wait), CloseHandle=Mock())
            with self.subTest(wait=wait), patch.dict(sys.modules, {"_winapi": api}):
                self.assertEqual(build_resources._terminal_lock_pid_state(424242), expected)
                api.CloseHandle.assert_called_once_with(42)

if __name__ == "__main__":
    unittest.main(verbosity=2)
