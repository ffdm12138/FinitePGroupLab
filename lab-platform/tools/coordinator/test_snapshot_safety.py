#!/usr/bin/env python3
"""Snapshot lifecycle safety: synthetic databases only, all process kills mocked."""

from __future__ import annotations

import io
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
COORDINATOR = ROOT / "tools" / "coordinator"
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

import builds  # noqa: E402
import core  # noqa: E402
import projections  # noqa: E402
import snapshot as snapshot_mod  # noqa: E402
import store  # noqa: E402
import tasks  # noqa: E402

EXPIRED = "2000-01-01T00:00:00Z"
TASK = "TASK-SNAPSHOT-SYNTHETIC"
RUN = "RUN-SNAPSHOT-SYNTHETIC"
FAKE_PID = 2147483647
LIFECYCLE_TABLES = (
    "tasks", "builds", "leases", "worker_leases", "agent_slots",
    "task_fencing", "events",
)


@contextmanager
def snapshot_fixture():
    """Fresh fake runtime; no live DB/task/registry data or processes are used."""
    with tempfile.TemporaryDirectory(prefix="snapshot-safety-") as name:
        root = Path(name)
        for relative in ("docs/registry", "docs/dispatch", "config", ".coord"):
            (root / relative).mkdir(parents=True, exist_ok=True)
        (root / "config/coordinator.toml").write_text(
            core.PROBE_MINIMAL_CONFIG.format(workers=1), encoding="utf-8"
        )
        for relative in (
            "docs/registry/objects.jsonl", "docs/registry/theorems.jsonl",
            "docs/dispatch/tasks.jsonl",
        ):
            (root / relative).write_text("", encoding="utf-8")

        # Copy renderer code only. Its ROOT and any optional registry reads now
        # point at this empty temporary tree, never the production registry.
        generator = root / "docs/registry/generate_coverage.py"
        shutil.copyfile(ROOT / "docs/registry/generate_coverage.py", generator)
        db = root / ".coord/state.sqlite"
        conn = store.connect(db, root)
        try:
            conn.execute(
                "INSERT INTO tasks(task_id, state, owner_run_id, claimed_at, heartbeat) "
                "VALUES(?,?,?,?,?)", (TASK, "RUNNING", RUN, EXPIRED, EXPIRED)
            )
            conn.execute(
                "INSERT INTO tasks(task_id, state, owner_run_id, claimed_at, heartbeat) "
                "VALUES(?,?,?,?,?)",
                ("TASK-HISTORICAL-STALE", "STALE", "RUN-HISTORICAL", EXPIRED, EXPIRED),
            )
            conn.execute(
                "INSERT INTO leases(path, task_id, run_id, acquired_at) VALUES(?,?,?,?)",
                ("work/synthetic-owned.txt", TASK, RUN, EXPIRED),
            )
            conn.execute(
                "INSERT INTO worker_leases(lease_id, task_id, run_id, worker_id, "
                "lease_token_sha256, issued_at, expires_at, last_heartbeat) "
                "VALUES(?,?,?,?,?,?,?,?)",
                ("LEASE-SYNTHETIC", TASK, RUN, "WORKER-SYNTHETIC",
                 "0" * 64, EXPIRED, EXPIRED, EXPIRED),
            )
            conn.execute(
                "INSERT INTO agent_slots(slot_id, holder, task_id, state, claimed_at, heartbeat) "
                "VALUES(?,?,?,?,?,?)",
                ("SLOT-SYNTHETIC", RUN, TASK, "HELD", EXPIRED, EXPIRED),
            )
            for index in range(5):
                running = index == 0
                conn.execute(
                    "INSERT INTO builds(build_id, class, cost, state, target_key, cmd, "
                    "run_id, task_id, tokens, created_at, started_at, pid, build_kind, "
                    "validated_target, command_template_version, source_fingerprint, provenance_status) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (f"B-SYNTHETIC-{index}", "B2", 1,
                     "RUNNING" if running else "QUEUED", f"synthetic-{index}",
                     '["TEST_ONLY_NEVER_EXECUTE"]', RUN, TASK, int(running),
                     EXPIRED, EXPIRED if running else "", FAKE_PID if running else None,
                     "BASIS_REPLAY", f"SYNTHETIC-TARGET-{index}", "BUILD_INTENT_V1",
                     "synthetic-fixture-fingerprint", "MAIN_STRUCTURED_VALIDATED"),
                )
            store.meta_set(conn, "projection_dirty", "1")
            store.meta_set(conn, "projection_force_immediate", "1")
            store.meta_set(conn, "projection_dirty_since", EXPIRED)
        finally:
            conn.close()
        # Even the pre-fix regression is incapable of terminating a real PID.
        with patch.object(builds, "kill_pid") as kill, patch.dict(sys.modules), patch.object(
            sys, "path", [str(generator.parent), *sys.path]
        ):
            sys.modules.pop("generate_coverage", None)
            import generate_coverage as coverage

            assert Path(coverage.__file__).resolve() == generator.resolve()
            yield SimpleNamespace(
                root=root, db=db, jsonl=root / "docs/dispatch/tasks.jsonl", kill=kill
            )


def lifecycle_rows(fixture):
    conn = sqlite3.connect(fixture.db)
    try:
        return {
            table: conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
            for table in LIFECYCLE_TABLES
        }
    finally:
        conn.close()


def runtime_state(fixture):
    conn = sqlite3.connect(fixture.db)
    conn.row_factory = sqlite3.Row
    try:
        return {
            "tasks": {row["task_id"]: row["state"] for row in conn.execute("SELECT * FROM tasks")},
            "builds": [dict(row) for row in conn.execute("SELECT * FROM builds ORDER BY build_id")],
            "leases": conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0],
            "worker_lease": conn.execute("SELECT state FROM worker_leases").fetchone()[0],
            "slot": conn.execute("SELECT state FROM agent_slots").fetchone()[0],
            "dirty": store.meta_get(conn, "projection_dirty"),
        }
    finally:
        conn.close()


def command_args(fixture, **overrides):
    return SimpleNamespace(
        root=fixture.root, db=fixture.db, jsonl=fixture.jsonl,
        _control_plane="main", **overrides,
    )


class SnapshotSafetyTests(unittest.TestCase):
    def assert_lifecycle_preserved(self, fixture, before):
        # Check actual rows as well as process calls, so a no-op kill mock cannot
        # hide stale requeue, lease invalidation, token loss or synthetic -9.
        self.assertEqual(lifecycle_rows(fixture), before)
        fixture.kill.assert_not_called()

    def assert_explicit_sweep(self, fixture, task_state, historical_state):
        state = runtime_state(fixture)
        self.assertEqual(state["tasks"][TASK], task_state)
        self.assertEqual(state["tasks"]["TASK-HISTORICAL-STALE"], historical_state)
        self.assertEqual(len(state["builds"]), 5)
        for row in state["builds"]:
            self.assertEqual((row["state"], row["tokens"], row["exit_code"]), ("FAILED", 0, -9))
            self.assertTrue(row["finished_at"])
        self.assertEqual(state["leases"], 0)
        self.assertEqual(state["worker_lease"], "INVALIDATED")
        self.assertEqual(state["slot"], "RELEASED")
        fixture.kill.assert_called_once_with(FAKE_PID)

    def test_stdout_snapshot_preserves_expired_task_and_owned_builds(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            logs = []
            with redirect_stdout(io.StringIO()):
                rc = snapshot_mod.run_snapshot(
                    root=fixture.root, db=fixture.db, stdout_only=True, emit=logs.append
                )
            self.assertEqual(rc, 0)
            self.assertIn("RUNNING=1", logs)
            self.assert_lifecycle_preserved(fixture, before)
            self.assertEqual(runtime_state(fixture)["dirty"], "1")
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())

    def test_written_snapshot_preserves_expired_task_and_owned_builds(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            logs = []
            rc = snapshot_mod.run_snapshot(root=fixture.root, db=fixture.db, emit=logs.append)
            self.assertEqual(rc, 0, logs)
            self.assertIn("RUNNING=1", logs)
            self.assert_lifecycle_preserved(fixture, before)
            self.assertEqual(runtime_state(fixture)["dirty"], "0")
            self.assertTrue((fixture.root / "docs/STATUS.md").is_file())
            self.assertTrue(any(line.startswith("WROTE_PROGRESS_SNAPSHOT=") for line in logs))

    def test_auto_projection_preserves_expired_task_and_owned_builds(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            with patch.dict(os.environ, {"COORD_AUTO_SNAPSHOT": "1"}), patch.object(
                projections, "spawn_projection_waiter"
            ) as spawn, redirect_stdout(io.StringIO()) as output:
                projections.finalize_projection(fixture.root, fixture.db, fixture.jsonl)
            self.assertIn("PROJECTION_REFRESH=auto", output.getvalue())
            spawn.assert_not_called()
            self.assert_lifecycle_preserved(fixture, before)
            self.assertEqual(runtime_state(fixture)["dirty"], "0")

    def test_passive_status_preserves_expired_task_and_owned_builds(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            with redirect_stdout(io.StringIO()), patch.object(tasks, "apply_memory_tick") as tick:
                rc = tasks.cmd_status(command_args(fixture, sweep_stale=False))
            self.assertEqual(rc, 0)
            tick.assert_not_called()
            self.assert_lifecycle_preserved(fixture, before)

    def test_explicit_recover_still_marks_stale_and_terminates_owned_builds(self):
        with snapshot_fixture() as fixture, redirect_stdout(io.StringIO()):
            rc = builds.cmd_recover(command_args(fixture, requeue=False))
            self.assertEqual(rc, 0)
            self.assert_explicit_sweep(fixture, "STALE", "STALE")

    def test_explicit_recover_requeue_still_recovers_historical_stale(self):
        with snapshot_fixture() as fixture, redirect_stdout(io.StringIO()):
            rc = builds.cmd_recover(command_args(fixture, requeue=True))
            self.assertEqual(rc, 0)
            self.assert_explicit_sweep(fixture, "READY", "READY")

    def test_status_explicit_sweep_still_requeues_only_newly_stale(self):
        with snapshot_fixture() as fixture, redirect_stdout(io.StringIO()):
            with patch.object(tasks, "apply_memory_tick") as tick:
                rc = tasks.cmd_status(command_args(fixture, sweep_stale=True))
            self.assertEqual(rc, 0)
            tick.assert_called_once()
            self.assert_explicit_sweep(fixture, "READY", "STALE")


if __name__ == "__main__":
    unittest.main()
