"""Focused automatic-wake tests, real coordinator APIs inside own fixtures only."""
from __future__ import annotations

import contextlib
import io
import json
from argparse import Namespace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import stage_policy as sp
import tasks
from store import connect

CONFIG = """[scheduler]
EXECUTION_MODE='SINGLE'
CAMPAIGN_MODE='NORMAL'
MATH_ADVANCE=true
NEW_THEOREM_EXPLORATION=true
NEW_RESEARCH_FRONTIER_ADVANCE=true
MAX_ACTIVE_WORKERS=10
REPO_WORKER_CAP=10
LOW_NEVER_FILL=true
[lake]
LAKE_MAX_CAPACITY=1
"""


class StageDependencyWakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="r9-stage-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.write(sp.CONTRACT, "REQ-FPG-034 strict A then B then C")
        self.write(sp.REQUIREMENTS, "REQ-FPG-034")
        self.write("config/coordinator.toml", CONFIG)
        self.write("docs/dispatch/tasks.jsonl", "")
        self.write("docs/registry/findings.jsonl", "")
        self.db = self.root / ".coord/state.sqlite"
        self.conn = connect(self.db, self.root)
        self.addCleanup(self.conn.close)

    def write(self, rel, value):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
        return p

    def card(self, tid="TASK-ARCHITECTURE-TEST", *, lane="architecture", cls="ARCHITECTURE_IMPLEMENTATION", **changes):
        result = {
            "task_id":tid, "lane":lane, "task_class":cls,
            "state":"READY", "priority":1, "target":"Stage A engineering",
            "route_key":tid, "novelty_key":tid, "dispatch_value":"HIGH",
            "read_set":[], "write_set":["tools/coordinator/" + tid + ".py"],
            "depends_on":[], "build_depends_on":[], "blocker":"",
            "requires_proof_route":False, "independent_verification":False,
            "promotion_candidate":"NO", "build_class":"NONE",
            "deliverable":"Isolated engineering evidence", "acceptance":"Main review",
            "expected_artifact":"work/test/" + tid + ".json",
        }
        result.update(changes)
        return result

    def add(self, card):
        path = self.root / "docs/dispatch/tasks.jsonl"
        path.write_text(path.read_text(encoding="utf-8")+json.dumps(card)+"\n",encoding="utf-8")
        tasks.sync_jsonl(self.conn, path)
        return card["task_id"]

    def row(self, tid):
        return self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()

    def claim(self, tid, run):
        # Exact defaults from main_cli.register_task_commands; no CLI/closeout import.
        args = Namespace(root=str(self.root), db=str(self.db),
                         jsonl=str(self.root / "docs/dispatch/tasks.jsonl"),
                         actor="main", lane=None, task=tid, run_id=run, agent=None,
                         owner_role="", _control_plane="main", func=tasks.cmd_claim)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = tasks.cmd_claim(args)
        return rc, out.getvalue()

    def automatic(self, suffix, **changes):
        return self.add(self.card("TASK-ARCHITECTURE-WAKE-" + suffix,
                                  state="BLOCKED", blocker="DEPS_UNSATISFIED", **changes))

    def preflight(self, candidate):
        return tasks.claim_preflight(self.conn, candidate, self.root)

    def wake_events(self):
        return [json.loads(row["payload"]) for row in self.conn.execute(
            "SELECT payload FROM events WHERE event_type='PROGRESS'")
            if json.loads(row["payload"]).get("kind") == "PROGRAM_DEPENDENCIES_SATISFIED"]

    def test_new_stage_a_task_outside_old_pool_wakes_after_real_preflight(self):
        dependency = self.add(self.card("TASK-ARCHITECTURE-WAKE-DONE", state="DONE"))
        tid = self.automatic("NEW-R9", depends_on=[dependency])
        calls = []
        def checked(candidate):
            calls.append(dict(candidate))
            self.assertEqual((candidate["state"], candidate["blocker"]), ("READY", ""))
            return self.preflight(candidate)
        with mock.patch.object(tasks, "active_program", return_value=True) as old_active, \
             mock.patch.object(tasks, "active_auto_dispatch_ids",
                               return_value=frozenset({"TASK-OLD-LIT-POOL"})) as old_pool:
            changed = tasks.wake_program_dependencies(self.conn, self.root, checked)
        self.assertEqual(changed, [tid])
        self.assertEqual([row["task_id"] for row in calls], [tid])
        old_active.assert_not_called()
        old_pool.assert_not_called()
        self.assertEqual((self.row(tid)["state"], self.row(tid)["blocker"]), ("READY", ""))
        self.assertEqual(len(self.wake_events()), 1)
        self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [])
        self.assertEqual(len(self.wake_events()), 1)
        self.assertEqual(len(calls), 1)

    def test_nonautomatic_frozen_parked_and_foreign_stage_rows_are_untouched(self):
        ids = []
        for suffix, state, blocker in (
            ("EXPLICIT", "BLOCKED", "MATHEMATICAL_GAP"),
            ("PREFIX", "BLOCKED", "DEPS_UNSATISFIED:EXPLICIT"),
            ("FROZEN", "FROZEN", "DEPS_UNSATISFIED"),
            ("PARKED", "PARKED", "DEPS_UNSATISFIED"),
            ("STALE", "STALE", "DEPS_UNSATISFIED"),
            ("DONE", "DONE", "DEPS_UNSATISFIED"),
            ("RUNNING", "RUNNING", "DEPS_UNSATISFIED"),
            ("CLAIMED", "CLAIMED", "DEPS_UNSATISFIED"),
            ("READY", "READY", "DEPS_UNSATISFIED"),
        ):
            ids.append(self.add(self.card("TASK-ARCHITECTURE-WAKE-" + suffix,
                                          state=state, blocker=blocker)))
        ids.append(self.add(self.card("TASK-FRONTIER-P05-WAKE", lane="frontier", cls="PROOF",
                                      state="BLOCKED", blocker="DEPS_UNSATISFIED")))
        ids.append(self.add(self.card("TASK-ARCHITECTURE-WAKE-DISGUISED", cls="PROOF",
                                      state="BLOCKED", blocker="DEPS_UNSATISFIED")))
        before = {tid: dict(self.row(tid)) for tid in ids}
        checked = mock.Mock(side_effect=self.preflight)
        self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [])
        checked.assert_not_called()
        self.assertEqual({tid: dict(self.row(tid)) for tid in ids}, before)
        self.assertEqual(self.wake_events(), [])

    def test_real_supplied_preflight_retains_dependency_build_value_novelty_and_lock_gates(self):
        holder = self.add(self.card("TASK-ARCHITECTURE-WAKE-LOCK-HOLDER",
                                    write_set=["tools/coordinator/shared_wake.py"]))
        rc, out = self.claim(holder, "RUN-WAKE-HOLDER")
        self.assertEqual(rc, 0, out)
        self.add(self.card("TASK-ARCHITECTURE-WAKE-NOVELTY-HOLDER",
                           state="RUNNING", novelty_key="SYNTHETIC-WAKE-NOVELTY"))
        expected = {
            self.automatic("UNSAT", depends_on=["TASK-ARCHITECTURE-NOT-DONE"]): "DEPS",
            self.automatic("BUILD", build_depends_on=["B-STAGE-NOT-DONE"]): "BUILD_DEP",
            self.automatic("LOW", dispatch_value="LOW"): "LOW",
            self.automatic("NOVELTY", novelty_key="SYNTHETIC-WAKE-NOVELTY"): "NOVELTY",
            self.automatic("CONFLICT", write_set=["tools/coordinator/shared_wake.py"]): "CONFLICT",
        }
        observed = {}
        def checked(candidate):
            result = self.preflight(candidate)
            observed[candidate["task_id"]] = result.code
            self.assertFalse(result.ok)
            return result
        self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [])
        self.assertEqual(observed, expected)
        self.assertTrue(all(self.row(tid)["state"] == "BLOCKED" for tid in expected))
        self.assertEqual(self.wake_events(), [])

    def test_existing_reconcile_wakes_ready_without_claiming_a_conflicting_lease(self):
        holder = self.add(self.card("TASK-ARCHITECTURE-WAKE-HELD",
                                    write_set=["tools/coordinator/shared_wake.py"]))
        rc, out = self.claim(holder, "RUN-WAKE-HELD")
        self.assertEqual(rc, 0, out)
        dependency = self.add(self.card("TASK-ARCHITECTURE-WAKE-PARENT", state="DONE"))
        tid = self.automatic("AFTER-PARENT", depends_on=[dependency],
                             write_set=["tools/coordinator/shared_wake.py"])
        candidate = dict(self.row(tid)); candidate.update(state="READY", blocker="")
        self.assertEqual(self.preflight(candidate).code, "CONFLICT")
        self.assertEqual(tasks.reconcile_program_dependencies(self.conn, self.root), [tid])
        self.assertEqual((self.row(tid)["state"], self.row(tid)["blocker"]), ("READY", ""))
        self.assertEqual(tasks.claim_preflight(self.conn, self.row(tid), self.root).code, "CONFLICT")
        self.assertEqual(self.row(tid)["owner_run_id"], "")
        self.assertEqual(self.row(holder)["state"], "CLAIMED")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM leases WHERE task_id=?", (tid,)).fetchone()[0], 0)

    def test_missing_invalid_and_unreadable_authority_or_event_schema_fail_closed(self):
        tid = self.automatic("AUTHORITY")
        checked = mock.Mock(side_effect=self.preflight)
        for rel in (sp.CONTRACT, sp.REQUIREMENTS):
            path = self.root / rel
            original = path.read_bytes()
            for bad in (None, b"unrelated document", b"\xff\xfe"):
                with self.subTest(path=rel, content=bad):
                    if bad is None:
                        path.unlink()
                    else:
                        path.write_bytes(bad)
                    self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [])
                    self.assertEqual(self.row(tid)["state"], "BLOCKED")
                    checked.assert_not_called()
                    path.write_bytes(original)
        self.conn.execute("DROP TABLE events")
        self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [])
        checked.assert_not_called()
        self.assertEqual(self.row(tid)["state"], "BLOCKED")

    def test_forged_phase_acceptance_never_wakes_foreign_stage_work(self):
        arch = self.automatic("STILL-A")
        p02 = self.add(self.card("TASK-FRONTIER-P02-WAKE", lane="frontier", cls="PROOF",
                                 state="BLOCKED", blocker="DEPS_UNSATISFIED"))
        self.write(sp.CONTRACT, "REQ-FPG-034 ARCH7_FINAL_ACCEPTED P02_FULLY_CERTIFIED")
        for gate in (sp.GATE_A, sp.GATE_B):
            self.conn.execute("INSERT INTO events(ts,event_type,payload) VALUES(?,?,?)",
                ("2026-11-15T00:00:00Z", "STAGE_GATE_ACCEPTED",
                 json.dumps({"gate": gate, "decision": "ACCEPTED", "actor": "MAIN",
                             "evidence_ref": "fixture-existing.json"})))
        self.write("fixture-existing.json", {"status": "PASS"})
        snapshot = sp.current_stage(self.conn, self.root)
        self.assertEqual(snapshot.stage, sp.STAGE_A)
        # Producer implementation exists; forged event labels still cannot pay its authority.
        self.assertTrue(snapshot.acceptance_producer_implemented)
        observed = []
        def checked(candidate):
            observed.append(candidate["task_id"])
            return self.preflight(candidate)
        self.assertEqual(tasks.wake_program_dependencies(self.conn, self.root, checked), [arch])
        self.assertEqual(observed, [arch])
        self.assertEqual(self.row(p02)["state"], "BLOCKED")
        self.assertEqual(self.row(arch)["state"], "READY")
