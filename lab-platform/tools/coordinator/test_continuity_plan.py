"""Read-only continuity routing regression tests.

A scoped historical LIT program must not hide current Main-claimable READY
architecture/frontier work. No real project SQLite/leases/builds are touched.
"""
from __future__ import annotations

import contextlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import operations
from test_stage_policy import StageFixture


def scoped_plan(actionable: bool = False) -> dict:
    return {
        "mode": "EXPLICIT",
        "selected_frontier": "LIT-ONLY" if actionable else "",
        "score": None,
        "why": "ACTIVE_VERSIONED_PROGRAM",
        "frontier_actionable": actionable,
        "residual_obligation": "",
        "actionability_reason": "READY" if actionable else "NO_PROGRAM_FRONTIER",
        "alternatives": [],
        "channels": ["source"],
        "saturated_clusters": [],
        "forbid_further_mint": [],
        "next_representation": "exact_program_task_packet",
        "ask_user": "",
        "forbidden": [],
        "ladder": [],
        "program_scope": "LIT-FOLLOWUP-v1",
        "program_error": "",
    }


class ContinuityPlanRegression(StageFixture):
    def _run_plan(self, scoped: dict, global_ready: list[str]) -> tuple[int, list[str]]:
        # StageFixture supplies only this test's real small SQLite and contract.
        # Reversed insertion matches the actual rowid-descending frontier order.
        for tid in reversed(global_ready):
            self.add(self.card(tid))
        args = SimpleNamespace(root=str(self.root), db=str(self.db),
            jsonl=str(self.root / "docs/dispatch/tasks.jsonl"), findings=None)
        before = [tuple(row) for row in self.conn.execute("SELECT task_id,state FROM tasks ORDER BY task_id")]
        events_before = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        lines: list[str] = []
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(operations, "active_program", return_value=True))
            stack.enter_context(mock.patch.object(operations.architecture_policy, "load_direction", return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy, "findings_cluster_counts", return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy, "plan_from_direction", return_value=scoped_plan()))
            projection = stack.enter_context(mock.patch.object(operations.program_controller, "planner_projection", return_value=scoped))
            stack.enter_context(mock.patch.object(operations, "planner_guidance", return_value={}))
            stack.enter_context(mock.patch.object(operations, "emit", side_effect=lines.append))
            result = operations.cmd_plan(args)
            projection.assert_called_with(self.root)
        self.assertEqual([tuple(row) for row in self.conn.execute("SELECT task_id,state FROM tasks ORDER BY task_id")], before)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], events_before)
        self.assertIn("ACTIVE_STAGE=" + operations.stage_policy.STAGE_A, lines)
        return result, lines

    def test_global_claimable_ready_overrides_blocked_legacy_scope(self) -> None:
        first = "TASK-ARCHITECTURE-ARCH2-RUNTIME"
        second = "TASK-ARCHITECTURE-ARCH3-RETIREMENT"
        code, lines = self._run_plan(scoped_plan(False), [first, second])
        self.assertEqual(code, 0)
        self.assertIn("FRONTIER_ACTIONABLE=TRUE", lines)
        self.assertIn(f"SELECTED_FRONTIER={first}", lines)
        self.assertIn("WHY=STRICT_STAGE_A", lines)
        self.assertIn("NEXT_REPRESENTATION=main_task_claim_start", lines)
        self.assertIn("SCOPED_PROGRAM_BLOCKED_BUT_GLOBAL_WORK_AVAILABLE=TRUE", lines)
        self.assertIn(f"ALTERNATIVES={second}", lines)
        self.assertIn("PROGRAM_SCOPE=LIT-FOLLOWUP-v1", lines)

    def test_current_stage_overrides_actionable_legacy_program(self) -> None:
        # Supersedes the retired un-staged LIT-retention premise; old failures remain.
        code, lines = self._run_plan(scoped_plan(True), ["TASK-ARCHITECTURE-ARCH2"])
        self.assertEqual(code, 0)
        self.assertIn("SELECTED_FRONTIER=TASK-ARCHITECTURE-ARCH2", lines)
        self.assertNotIn("SELECTED_FRONTIER=LIT-ONLY", lines)
        self.assertIn("FRONTIER_ACTIONABLE=TRUE", lines)
        self.assertIn("WHY=STRICT_STAGE_A", lines)
        self.assertIn("SCOPED_PROGRAM_BLOCKED_BUT_GLOBAL_WORK_AVAILABLE=TRUE", lines)

    def test_no_globally_claimable_task_does_not_invent_work(self) -> None:
        code, lines = self._run_plan(scoped_plan(False), [])
        self.assertEqual(code, 0)
        self.assertIn("FRONTIER_ACTIONABLE=FALSE", lines)
        self.assertIn("SELECTED_FRONTIER=", lines)

    def test_real_read_only_preflight_respects_rejected_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "minimal.sqlite"
            with contextlib.closing(sqlite3.connect(db)) as conn:
                conn.execute(
                    "CREATE TABLE tasks (task_id TEXT, state TEXT, lane TEXT)"
                )
                conn.executemany(
                    "INSERT INTO tasks(task_id,state,lane) VALUES(?,?,?)",
                    [
                        ("MATH-UNCLAIMABLE", "READY", "lemma"),
                        ("ARCH-CURRENT", "READY", "architecture"),
                        ("ARCH-REJECTED", "READY", "architecture"),
                        ("OLD-DONE", "DONE", "architecture"),
                    ],
                )
                conn.commit()
            def fake_preflight(_conn, row, _root):
                return SimpleNamespace(ok=row["task_id"] != "ARCH-REJECTED")
            with mock.patch("tasks.claim_preflight", side_effect=fake_preflight):
                ids = operations._claimable_ready_frontier(Path(tmpdir), db)
            self.assertEqual(ids, ["ARCH-CURRENT", "MATH-UNCLAIMABLE"])
            with contextlib.closing(sqlite3.connect(db)) as conn:
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 4
                )


if __name__ == "__main__":
    unittest.main()
