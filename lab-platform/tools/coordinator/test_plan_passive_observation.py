"""Full Main CLI passive-plan regression on isolated synthetic state.

The plan handler, Main wrapper, transaction recovery and stale quarantine are
real code. No production SQLite/locks or Lean processes are used.
"""
from __future__ import annotations

from contextlib import closing, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core
import main_cli
import stage_policy
import store


class PassivePlanObservationTests(unittest.TestCase):
    def setUp(self):
        fixture_parent = os.environ.get("FPG_PASSIVE_PLAN_FIXTURE_ROOT")
        self.tmp = tempfile.TemporaryDirectory(prefix="passive-plan-", dir=fixture_parent)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.task = "TASK-ARCHITECTURE-PASSIVE-STALE"
        self.lease = "LEASE-PASSIVE-EXPIRED"
        self.old = "2000-01-01T00:00:00Z"
        config = core.PROBE_MINIMAL_CONFIG.format(workers=1)
        config = config.replace("LAKE_MAX_CAPACITY=2", "LAKE_MAX_CAPACITY=1")
        config = config.replace("LAKE_DEFAULT_CAPACITY=2", "LAKE_DEFAULT_CAPACITY=1")
        self.write("config/coordinator.toml", config)
        self.write(stage_policy.CONTRACT, "REQ-FPG-034 strict Stage A then B then C")
        self.write(stage_policy.REQUIREMENTS, "REQ-FPG-034")
        self.write("docs/dispatch/tasks.jsonl", "")
        self.write("docs/registry/findings.jsonl", "")
        with closing(store.connect(self.db, self.root)) as conn:
            conn.execute(
                "INSERT INTO tasks(task_id,state,lane,owner_run_id,claimed_at,heartbeat) "
                "VALUES(?,?,?,?,?,?)",
                (self.task, "RUNNING", "architecture", "RUN-PASSIVE-STALE", self.old, self.old))
            conn.execute(
                "INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                "lease_token_sha256,state,issued_at,expires_at,last_heartbeat) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (self.lease, self.task, "RUN-PASSIVE-STALE", "WORKER-PASSIVE-STALE",
                 "0" * 64, "ACTIVE", self.old, self.old, self.old))
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("PRAGMA journal_mode=DELETE")

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def snapshot(self):
        # Byte hashes detect projection/event/DB writes, while the SQL dump
        # additionally makes any runtime-record difference inspectable.
        files = {
            path.relative_to(self.root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.root.rglob("*") if path.is_file()
        }
        with closing(sqlite3.connect(f"file:{self.db.as_posix()}?mode=ro", uri=True)) as conn:
            dump = "\n".join(conn.iterdump())
            task = conn.execute("SELECT state,heartbeat,claimed_at FROM tasks WHERE task_id=?",
                                (self.task,)).fetchone()
            lease = conn.execute(
                "SELECT state,expires_at,last_heartbeat,invalidated_at,invalidation_reason "
                "FROM worker_leases WHERE lease_id=?", (self.lease,)).fetchone()
        return {"files": files, "sql": dump, "task": task, "lease": lease}

    def command(self, *tail):
        output = io.StringIO()
        argv = ["--root", str(self.root), "--db", str(self.db),
                "--jsonl", str(self.root / "docs/dispatch/tasks.jsonl"), *tail]
        with redirect_stdout(output), redirect_stderr(output):
            result = main_cli.main(argv)
        return result, output.getvalue()

    def test_full_plan_preserves_stale_task_expired_lease_and_all_fixture_bytes(self):
        before = self.snapshot()
        self.assertEqual(before["task"], ("RUNNING", self.old, self.old))
        self.assertEqual(before["lease"][:3], ("ACTIVE", self.old, self.old))
        for _ in range(2):
            result, output = self.command("plan")
            self.assertEqual(result, 0, output)
            self.assertIn("ACTIVE_STAGE=" + stage_policy.STAGE_A, output)
            self.assertEqual(self.snapshot(), before, output)

    def test_explicit_recover_still_quarantines_stale_state(self):
        before = self.snapshot()
        result, output = self.command("recover", "--actor", "main")
        self.assertEqual(result, 0, output)
        after = self.snapshot()
        self.assertNotEqual(after["sql"], before["sql"])
        self.assertEqual(after["task"][0], "RECOVERY_PENDING")
        self.assertEqual(after["lease"][0], "INVALIDATED")
        self.assertTrue(after["lease"][3])
        self.assertEqual(after["lease"][4], "QUARANTINED_RECOVERY_STALE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
