"""Exercise targeted release through the public Main CLI on isolated SQLite fixtures."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import sys
import unittest

import main_cli
import tasks
from test_stage_policy import StageFixture


class SlotReleaseTests(StageFixture):
    def setUp(self):
        super().setUp()
        self.thunder()
        self.a = self.make_worker("A")
        self.b = self.make_worker("B")

    def make_worker(self, suffix):
        task = self.add(self.card("TASK-ARCHITECTURE-" + suffix))
        run, actor = self.claim_child(task, "run-" + suffix, "worker-" + suffix)
        code, out = self.command(["start", "--actor", "main", "--run-id", run, task])
        self.assertEqual(code, 0, out)
        code, out = self.command(["spawn-alloc", "--actor", "main", "--task", task,
                                  "--holder", actor, "--slot-id", "slot-" + suffix])
        self.assertEqual(code, 0, out)
        return task

    def release(self, *selection):
        # tasks.py and coord.py are colocated in either a normal installation
        # or a staged installation. Every production truth path is overridden.
        argv = [sys.executable, "-B", "-X", "utf8", str(Path(tasks.__file__).with_name("coord.py")),
                "--root", str(self.root), "--db", str(self.db),
                "--jsonl", str(self.root / "docs/dispatch/tasks.jsonl"),
                "spawn-release", "--actor", "main", *selection]
        env = {k: v for k, v in os.environ.items() if not k.startswith("COORD_")}
        coordinator_dir = Path(main_cli.__file__).parent
        env["PYTHONPATH"] = os.pathsep.join([str(coordinator_dir), str(coordinator_dir.parent)])
        return subprocess.run(argv, cwd=self.root, env=env, timeout=20, text=True,
                              encoding="utf8", capture_output=True,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def check_release(self, *selection):
        result = self.release(*selection)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def slot(self, name):
        return self.conn.execute("SELECT state FROM agent_slots WHERE slot_id=?", (name,)).fetchone()[0]

    def box(self, name):
        return self.conn.execute("SELECT state FROM spawn_outbox WHERE slot_id=?", (name,)).fetchone()[0]

    def observed_h(self):
        row = self.conn.execute("SELECT value FROM meta WHERE key='harness_live_count'").fetchone()
        return row[0] if row else None

    def watermarks(self):
        return tuple(self.conn.execute("SELECT max(event_id),count(*) FROM events").fetchone()), self.observed_h()

    def test_duplicate_after_block_keeps_another_live_slot(self):
        rc, out = self.command(["block", "--actor", "main", "--reason", "external", self.a])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.slot("slot-A"), "RELEASED")
        before = self.watermarks()
        text = self.check_release("--slot-id", "slot-A", "--holder", "worker-A")
        self.assertIn("SLOT_RELEASE_ALREADY_APPLIED=TRUE", text)
        self.assertEqual(self.slot("slot-B"), "HELD")
        self.assertEqual(self.box("slot-A"), "CANCELLED")
        self.assertEqual(self.box("slot-B"), "PENDING")
        self.assertEqual(before, self.watermarks())

    def test_mismatched_owner_and_unknown_slot_are_refused(self):
        before = self.watermarks()
        for selection in (("--slot-id", "slot-A", "--holder", "worker-B"),
                          ("--slot-id", "unknown")):
            result = self.release(*selection)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(self.slot("slot-A"), "HELD")
            self.assertEqual(self.box("slot-A"), "PENDING")
        self.assertEqual(self.watermarks(), before)

    def test_first_release_by_holder_preserves_sibling_with_low_previous_h(self):
        tasks.meta_set(self.conn, "harness_live_count", "0")
        tasks.meta_set(self.conn, "harness_live_count_ts", tasks.now_iso())
        self.check_release("--holder", "worker-A")
        self.assertEqual(self.slot("slot-A"), "RELEASED")
        self.assertEqual(self.box("slot-A"), "CANCELLED")
        self.assertEqual(self.slot("slot-B"), "HELD")
        self.assertEqual(self.box("slot-B"), "PENDING")
        self.assertEqual(self.observed_h(), "1")
        before = self.watermarks()
        self.check_release("--holder", "worker-A")
        self.assertEqual(self.watermarks(), before)

    def test_explicit_count_reconciles_fillers_and_preserves_identity(self):
        self.check_release("--slot-id", "slot-A", "--count", "2")
        self.assertEqual(self.slot("slot-B"), "HELD")
        self.assertEqual(tasks.slots_held_count(self.conn), 2)
        self.assertEqual(self.observed_h(), "2")

    def test_low_explicit_observation_does_not_release_unrelated_slot(self):
        self.check_release("--slot-id", "slot-A", "--count", "0")
        self.assertEqual(self.slot("slot-B"), "HELD")
        self.assertEqual(self.observed_h(), "0")

    def test_retry_by_reused_holder_requires_slot_id(self):
        self.check_release("--slot-id", "slot-A")
        rc, out = self.command(["spawn-alloc", "--actor", "main", "--task", self.a,
                                "--holder", "worker-A", "--slot-id", "replacement"])
        self.assertEqual(rc, 0, out)
        self.assertNotEqual(self.release("--holder", "worker-A").returncode, 0)
        self.assertEqual(self.slot("replacement"), "HELD")
        self.check_release("--slot-id", "slot-A")
        self.assertEqual(self.slot("replacement"), "HELD")
        self.check_release("--slot-id", "replacement", "--holder", "worker-A")
        self.assertEqual(self.slot("replacement"), "RELEASED")

    def test_concurrent_retries_make_one_release(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.release("--slot-id", "slot-A"), range(2)))
        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(sum("SLOT_RELEASE_ALREADY_APPLIED" in r.stdout for r in results), 1)
        self.assertEqual(self.slot("slot-B"), "HELD")
        events = self.conn.execute("SELECT count(*) FROM events WHERE event_type='SLOT_RELEASE' AND run_id='worker-A'").fetchone()[0]
        self.assertEqual(events, 1)


if __name__ == "__main__":
    unittest.main()
