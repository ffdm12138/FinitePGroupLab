#!/usr/bin/env python3
"""V6 policy and execution-mode compatibility after R14's no-build handoff.

Temporary roots use the canonical TOML and real SQLite/Stage/full-build guards.
Host resource observations and mutexes are explicit unit seams; every Popen is
forbidden. Scheduling mode grants no task admission, native execution or math
acceptance. Fresh exact cards/ACKs have their dedicated integration tests.
The only production-root access is a read-only policy freshness assertion.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import shutil
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))

import builds  # noqa: E402
import full_build_guard_r12 as scope_guard  # noqa: E402
import core  # noqa: E402
import execution_mode  # noqa: E402
import operations  # noqa: E402
import policy as policy_mod  # noqa: E402
import store  # noqa: E402
import tasks  # noqa: E402
import check_canonical_consistency as ccc  # noqa: E402




@contextlib.contextmanager
def capture():
    """Silence and capture the coordinator emitters for one call."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class V6ExecutionModeTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="v6-execmode-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        content = (ROOT / "config" / "coordinator.toml").read_text(encoding="utf-8")
        import re
        content = re.sub(r"EXECUTION_MODE\s*=\s*['\"]THUNDER['\"]", "EXECUTION_MODE='SINGLE'", content)
        (self.root / "config" / "coordinator.toml").write_text(content, encoding="utf-8")

        (self.root / "docs" / "registry").mkdir(parents=True, exist_ok=True)
        (self.root / "docs" / "registry" / "findings.jsonl").write_text(
            "", encoding="utf-8"
        )
        (self.root / "docs" / "dispatch").mkdir(parents=True, exist_ok=True)
        (self.root / "docs" / "dispatch" / "tasks.jsonl").write_text(
            "", encoding="utf-8"
        )
        self.db = self.root / ".coord" / "state.sqlite"
        self.conn = store.connect(self.db, self.root)
        self.addCleanup(self.conn.close)
        (self.root / "tools/coordinator").mkdir(parents=True, exist_ok=True)
        for name, body in (("base_contracts.json", '{"assets":[]}'), ("base_certificates.jsonl", "")):
            (self.root / "docs/registry" / name).write_text(body, encoding="utf-8")
        # Unit host seams, not a simulated successful Lean execution.
        for boundary in (
            patch.object(execution_mode.lean_resource_lock, "native_slot_transition", lambda *_a, **_k: contextlib.nullcontext()),
            patch.object(execution_mode.build_resources, "preflight", return_value={"allowed": True, "qualified": True}),
            patch.dict(os.environ, {"COORD_RUNTIME_WORKER_CAP": "10"}),
        ):
            boundary.start()
            self.addCleanup(boundary.stop)
        no_process = patch.object(subprocess, "Popen", side_effect=AssertionError("NO_CHILD_PROCESS"))
        self.popen = no_process.start()
        self.addCleanup(no_process.stop)

    def tearDown(self) -> None:
        self.popen.assert_not_called()

    # -- helpers ---------------------------------------------------------


    def args(self, **kw) -> SimpleNamespace:
        base: dict[str, object] = {
            "_control_plane": "main",
            "actor": "main",
            "root": str(self.root),
            "db": str(self.db),
        }
        base.update(kw)
        return SimpleNamespace(**base)

    def _seed_task(self, task_id: str, lane: str = "process") -> None:
        tasks.insert_task_row(
            self.conn,
            {
                "task_id": task_id,
                "lane": lane,
                "target": "FinitePGroups/V6Probe.lean",
                "state": "READY",
                "priority": 1,
                "route_key": f"rk-{task_id.lower()}",
                "dispatch_value": "HIGH",
            },
        )

    # -- B. SINGLE smoke -------------------------------------------------

    def test_01_single_mode_smoke(self) -> None:
        with capture() as (out, _err):
            rc = execution_mode.cmd_execution_mode(self.args(mode="single"))
        self.assertEqual(rc, 0)
        self.assertIn("EXECUTION_MODE_TRANSITION=NOOP", out.getvalue())
        with capture() as (out, _err):
            rc = tasks.cmd_spawn_alloc(self.args(holder="RUN-SPAWN", task="", use_reserve=True))
        self.assertNotEqual(rc, 0)
        self.assertIn("SPAWN_REFUSED=SINGLE_CHILD_SPAWN_DISABLED", out.getvalue())
        self._seed_task("TASK-V6-A")
        with capture() as (out, _err):
            rc = tasks.cmd_claim(self.args(task="TASK-V6-A", lane="", owner_role="CHILD_WORKER", agent="v6-test"))
        self.assertNotEqual(rc, 0)
        self.assertIn("CLAIM_REFUSED=SINGLE_CHILD_CLAIM_REFUSED", out.getvalue())
        self.assertEqual(tasks.claim_owner_role(self.root), ("MAIN_INLINE", ""))
        # A mode is scheduling authority, not an admission signature. The old
        # unsigned V6 fixture must remain READY and fail the real Stage gate.
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id='TASK-V6-A'").fetchone()
        self.assertEqual(tasks.claim_preflight(self.conn, row, self.root).code, "STAGE_POLICY")
        self.assertEqual(row["state"], "READY")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM worker_leases").fetchone()[0], 0)
        values = execution_mode.mode_status(self.root, self.conn)
        self.assertEqual(values["EXECUTION_MODE"], "SINGLE")
        self.assertEqual(values["CHILD_WORKERS"], 0)
        self.assertEqual(values["TRANSITION_STATE"], "STABLE")
        self.assertTrue(values["ROOT_INLINE_EXECUTION"])
        self.assertFalse(values["PARALLELISM_EXPECTED"])
        self.assertFalse(execution_mode.main_inline_active(self.conn))
        with capture() as (out, _err):
            execution_mode.emit_mode_status(self.root, self.conn)
        for marker in ("H=0", "PARALLELISM_EXPECTED=FALSE", "CHILD_WORKERS=0"):
            self.assertIn(marker, out.getvalue())
        self.assertEqual(policy_mod.effective_lake_capacity(self.root, self.conn), 1)
        matrix = policy_mod.execution_matrix(policy_mod.load_policy(self.root))
        self.assertTrue(matrix["LAKE_SERIAL"])
        self.assertEqual(matrix["LAKE_GREEN_CAPACITY"], 1)

    # -- C. THUNDER smoke ------------------------------------------------

    def test_02_thunder_mode_smoke(self) -> None:
        with capture() as (out, _err):
            rc = execution_mode.cmd_execution_mode(self.args(mode="thunder"))
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("EXECUTION_MODE_TRANSITION=COMMITTED", out.getvalue())
        matrix = policy_mod.execution_matrix(policy_mod.load_policy(self.root))
        self.assertEqual(matrix["EXECUTION_MODE"], "THUNDER")
        self.assertEqual(matrix["MAX_ACTIVE_WORKERS"], 10)
        self.assertEqual(matrix["TARGET_ACTIVE_WORKERS"], 10)
        self.assertFalse(matrix["ROOT_INLINE_EXECUTION"])
        self.assertTrue(matrix["CHILD_SPAWN_ENABLED"])
        self.assertTrue(matrix["LAKE_SERIAL"])
        self.assertEqual(matrix["LAKE_GREEN_CAPACITY"], 1)
        self.assertEqual(store.meta_get(self.conn, core.EXECUTION_MODE_META, ""), "THUNDER")
        self._seed_task("TASK-V6-B")
        with capture() as (out, _err):
            rc = tasks.cmd_claim(self.args(task="TASK-V6-B", lane="", owner_role="MAIN_INLINE",
                                           agent="v6-test", run_id=""))
        self.assertNotEqual(rc, 0)
        self.assertIn("CLAIM_REFUSED=THUNDER_MAIN_INLINE_CLAIM_REFUSED", out.getvalue())
        with capture() as (out, _err):
            rc = tasks.cmd_spawn_alloc(self.args(holder="unsigned", task="", use_reserve=True))
        self.assertNotEqual(rc, 0)
        self.assertIn("SPAWN_REFUSED=STAGE_POLICY:STAGE_TASK_REQUIRED", out.getvalue())
        # Capacity rows are explicitly synthetic occupancy, not issued worker
        # leases/ACKs. A mode switch cannot authorize anonymous taskless actors.
        self.conn.executemany("INSERT INTO agent_slots(slot_id,holder,role,state) VALUES(?,?,?,'HELD')",
                              [(f"fixture-{i}", f"RUN-{i}", "root_child") for i in range(10)])
        with capture() as (out, _err):
            rc = tasks.cmd_spawn_alloc(self.args(holder="overflow", task="", use_reserve=True))
        self.assertNotEqual(rc, 0)
        self.assertIn("SLOT_FULL", out.getvalue())
        self.assertEqual(execution_mode.mode_status(self.root, self.conn)["CHILD_SLOTS"], 10)
        self.conn.execute("DELETE FROM agent_slots WHERE slot_id LIKE 'fixture-%'")
        self.assertEqual(execution_mode.mode_status(self.root, self.conn)["CHILD_SLOTS"], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    # -- D. mode round trip ----------------------------------------------

    def test_03_round_trip_leaves_no_residue(self) -> None:
        for mode in ("thunder", "single"):
            with capture() as (out, _err):
                rc = execution_mode.cmd_execution_mode(
                    self.args(mode=mode)
                )
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn(
                "EXECUTION_MODE_TRANSITION=COMMITTED", out.getvalue()
            )

        self.assertEqual(
            policy_mod.execution_mode(policy_mod.load_policy(self.root)),
            "SINGLE",
        )
        self.assertEqual(
            store.meta_get(
                self.conn, core.EXECUTION_TRANSITION_STATE_META, ""
            ),
            core.EXECUTION_TRANSITION_STABLE,
        )
        self.assertEqual(
            store.meta_get(self.conn, core.EXECUTION_MODE_META, ""), "SINGLE"
        )
        self.assertFalse(
            execution_mode.journal_path(self.root).exists(),
            "transition journal must be removed after commit",
        )
        self.assertTrue(execution_mode.child_quiescent(self.conn))
        residue = (
            (
                "SELECT COUNT(*) AS n FROM worker_leases WHERE state='ACTIVE'",
                "dangling child lease",
            ),
            (
                "SELECT COUNT(*) AS n FROM tasks "
                "WHERE state IN ('CLAIMED','RUNNING')",
                "RUNNING/CLAIMED task",
            ),
            (
                "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD'",
                "held spawn slot",
            ),
            (
                "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING'",
                "running build token",
            ),
        )
        for sql, label in residue:
            self.assertEqual(
                self.conn.execute(sql).fetchone()["n"], 0, label
            )

    # -- E. build policy --------------------------------------------------

    def test_04_build_policy_gates(self) -> None:
        # REQ-FPG-063/064 permanently forbid root/project builds. A historical
        # natural-unit/checkpoint trigger cannot restore the retired permission.
        before = self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0]
        health = store.meta_get(self.conn, core.TREE_HEALTH_META, "")
        for trigger, checkpoint in (("EVERY_TIME", "v6-test"), ("UNIT_BATCH", ""),
                                    ("MERGE_BATCH", "v6-test"), ("MODE_CHECKPOINT", "mode"),
                                    ("REGRESSION_SUSPECT", "old-tree-red")):
            with self.subTest(trigger=trigger), capture() as (out, _err):
                rc = builds.cmd_build_request(self.args(build_kind="LAKE_PROJECT_CHECK", task="",
                    run_id="", target="", request_id="BR-V6-" + uuid.uuid4().hex[:10],
                    trigger=trigger, checkpoint_ref=checkpoint))
            self.assertNotEqual(rc, 0)
            self.assertIn(scope_guard.ERROR, out.getvalue())
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], before)
        self.assertEqual(store.meta_get(self.conn, core.TREE_HEALTH_META, ""), health)
        self.popen.assert_not_called()

    # -- F. documentation freshness ---------------------------------------

    def test_05_documentation_freshness(self) -> None:
        with capture():
            self.assertEqual(
                execution_mode.cmd_execution_mode(self.args(mode="thunder")),
                0,
            )
        doc = self.root / "docs" / "EFFECTIVE_POLICY.md"
        self.assertTrue(doc.is_file())
        ok, fails = ccc._policy_freshness(self.root)
        self.assertTrue(ok, fails)

        # Perturbing the TOML must make the generated policy stale.
        toml_path = self.root / "config" / "coordinator.toml"
        toml_path.write_text(
            toml_path.read_text(encoding="utf-8") + "\n# perturbation\n",
            encoding="utf-8",
        )
        ok, fails = ccc._policy_freshness(self.root)
        self.assertFalse(ok)
        self.assertTrue(
            any("STALE_POLICY_SHA256" in item for item in fails), fails
        )

        # The official regenerator restores freshness.
        with capture():
            self.assertEqual(
                operations.cmd_policy_regenerate(self.args()), 0
            )
        ok, fails = ccc._policy_freshness(self.root)
        self.assertTrue(ok, fails)

        # Hand-editing the generated hash annotation is detected as stale.
        broken = doc.read_text(encoding="utf-8").replace(
            "<!-- POLICY_SHA256: ",
            "<!-- POLICY_SHA256: deadbeef",
        )
        self.assertNotEqual(broken, doc.read_text(encoding="utf-8"))
        doc.write_text(broken, encoding="utf-8")
        ok, fails = ccc._policy_freshness(self.root)
        self.assertFalse(ok)
        self.assertTrue(
            any("STALE_POLICY_SHA256" in item for item in fails), fails
        )

    # -- A. policy consistency --------------------------------------------

    def test_06_policy_consistency(self) -> None:
        pol = policy_mod.load_policy(self.root)
        for key in (
            "ROOT_INLINE_EXECUTION",
            "CHILD_SPAWN_ENABLED",
            "AGGRESSIVE_PARALLELISM",
            "PARALLELISM_EXPECTED",
        ):
            self.assertNotIn(
                key, pol, f"{key} must be derived, never stored"
            )
        self.assertIn(policy_mod.execution_mode(pol), {"SINGLE", "THUNDER"})
        # The generated projection exists and binds the live TOML hashes.
        with capture():
            self.assertEqual(
                operations.cmd_policy_regenerate(self.args()), 0
            )
        ok, fails = ccc._policy_freshness(self.root)
        self.assertTrue(ok, fails)
        ok, fails = ccc._retired_policy_prose(self.root)
        self.assertTrue(ok, fails)
        # Read-only live-root cross-check: the production tree stays fresh.
        ok, fails = ccc._policy_freshness(ROOT)
        self.assertTrue(ok, fails)


if __name__ == "__main__":
    unittest.main(verbosity=2)
