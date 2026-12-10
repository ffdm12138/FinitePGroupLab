"""Task reclamation may cancel queued work but cannot settle an ordinary grant."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import builds
import test_timeout_resource_recovery as timeout_cases
import build_fingerprint


class StaleTaskOrdinaryGrantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8-sig"))

    def add_build(self, bid, kind, state, *, pid=None, run="old-run", exit_code=None):
        self.conn.execute(
            "INSERT INTO builds(build_id,class,cost,state,target_key,cmd,run_id,task_id,"
            "tokens,created_at,pid,exit_code,build_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (bid, "B1" if kind == "LEAN_FILE" else "B2", 1, state, "key", "[]", run, "task",
             int(state == "RUNNING"), "2000-01-01T00:00:00Z", pid, exit_code, kind),
        )

    def row(self, bid):
        return dict(self.conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone())

    def test_real_sweep_invalidates_worker_and_preserves_ordinary_grant(self):
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,heartbeat) "
                          "VALUES('task','RUNNING','old-run','2000-01-01T00:00:00Z')")
        self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                          "lease_token_sha256,issued_at,expires_at) "
                          "VALUES('lease','task','old-run','worker','hash','2000','2099')")
        self.conn.execute("INSERT INTO leases(path,task_id,run_id,acquired_at) "
                          "VALUES('work','task','old-run','2000')")
        self.add_build("module", "LAKE_MODULE", "RUNNING", pid=4321)
        original = self.row("module")
        with patch.object(builds, 'kill_pid') as kill:
            self.assertEqual(builds.sweep_stale(self.conn, self.root, requeue_marked=True),
                             (1, 1, ["task"]))
            self.assertEqual(builds.sweep_stale(self.conn, self.root, requeue_marked=True),
                             (0, 0, []))
            kill.assert_not_called()
        self.assertEqual(self.row("module"), original)
        self.assertEqual(self.conn.execute("SELECT state FROM worker_leases").fetchone()[0],
                         "INVALIDATED")
        self.assertEqual(self.conn.execute("SELECT state FROM tasks").fetchone()[0], "READY")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0], 0)

    def test_pre_pid_grant_queue_legacy_and_historical_rows(self):
        self.add_build("no-pid", "LAKE_MODULE", "RUNNING")
        self.add_build("file", "LEAN_FILE", "RUNNING", pid=111)
        self.add_build("pending", "LAKE_MODULE", "QUEUED")
        self.add_build("queue-with-pid", "LEAN_FILE", "QUEUED", pid=222)
        self.add_build("legacy", "", "RUNNING", pid=333)
        self.add_build("paid", "LAKE_MODULE", "DONE", pid=444, exit_code=0)
        self.add_build("old-fail", "LAKE_MODULE", "FAILED", pid=555, exit_code=-9)
        self.add_build("other-run", "LAKE_MODULE", "RUNNING", pid=666, run="other")
        retained = {bid: self.row(bid) for bid in
                    ("no-pid", "file", "paid", "old-fail", "other-run")}
        with patch.object(builds, 'kill_pid') as kill:
            builds.fail_builds_for_run(self.conn, "old-run")
            kill.assert_called_once_with(333)
        for bid, original in retained.items():
            self.assertEqual(self.row(bid), original, bid)
        for bid in ("pending", "queue-with-pid", "legacy"):
            row = self.row(bid)
            self.assertEqual((row["state"], row["tokens"], row["exit_code"]), ("FAILED", 0, -9))
            self.assertTrue(row["finished_at"])


class HistoricalFailureIntentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        with patch.object(timeout_cases, "FIXTURE_PARENT", Path(directory.name)):
            self.fixture = timeout_cases.Fixture()
        self.addCleanup(self.fixture.close)
        self.task = self.fixture.conn.execute("SELECT * FROM tasks").fetchone()

    def test_missing_live_registry_refuses_admission_but_preserves_recorded_intent(self):
        root, row = self.fixture.root, self.fixture.row()
        command, why = builds._execution_guard_intent_policy(root, row, self.task)
        self.assertIsNone(command)
        self.assertIn("CERTIFICATE_EVIDENCE_UNKNOWN_NO_LAKE", why)
        self.assertEqual(build_fingerprint.recorded_failed_lean_file_policy(root, row, self.task),
                         (self.fixture.command, ""))

    def test_recorded_reader_denies_live_full_and_mutated_rows(self):
        row = dict(self.fixture.row())
        for change in ({"state": "RUNNING"}, {"tokens": 1}, {"class": "B3"},
                       {"build_kind": "LAKE_PROJECT_CHECK"}, {"exit_code": 0},
                       {"source_fingerprint": "a" * 64}, {"cmd": '["lake", "build"]'},
                       {"intent_key": "changed"}, {"resource_class": "B2"}):
            with self.subTest(change=change):
                actual, reason = build_fingerprint.recorded_failed_lean_file_policy(
                    self.fixture.root, {**row, **change}, self.task)
                self.assertIsNone(actual)
                self.assertTrue(reason)


if __name__ == "__main__":
    unittest.main()
