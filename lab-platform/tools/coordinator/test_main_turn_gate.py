#!/usr/bin/env python3
"""Hermetic tests: Main READY must not be confused with completion.

No production Main database, native Lean, Lake, cloud hooks, or mutation.
"""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "tools" / "coordinator") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools" / "coordinator"))

import main_turn_gate as gate


def report(**changes):
    value = {
        "main_last_event": {"id": 62162, "ts": "2026-11-22T06:03:38Z"},
        "active_stage": "STAGE_B_P02_EXCLUSIVE",
        "performance_gate": "REQ_FPG_041_PERF_UNPAID",
        "ready_in_stage_preview_only": 1,
        "ready_preview_not_claimability": ["TASK-R123-IMMUTABLE-PILOT"],
        "task_counts": {"READY": 1, "DONE": 4398, "RUNNING": 0},
        "valid_lease_count_not_cloud_agents": 0,
        "stale_running_task_ids": [],
        "expired_active_lease_task_ids": [],
        "authority_snapshot_complete": True,
        "authority_schema_missing": {},
        "authority_conflicts": [],
        "outstanding_build_scan_complete": True,
        "outstanding_builds": [],
        "active_lease_audit": [],
        "inflight_tasks": [],
        "resource_lock": {"present": False},
    }
    value.update(changes)
    if value.get("valid_lease_count_not_cloud_agents") and "inflight_tasks" not in changes:
        value["inflight_tasks"] = [{
            "task_id": "TASK-LIVE", "state": "RUNNING", "owner_run_id": "run-current",
            "classification": "OWNER_LEASE_CURRENT", "current_owner_lease_ids": ["LEASE-CURRENT"],
        }]
    return value


def plan(**changes):
    value = {
        "ACTIVE_STAGE": "STAGE_B_P02_EXCLUSIVE",
        "PERFORMANCE_GATE": "REQ_FPG_041_PERF_UNPAID",
        "GLOBAL_CLAIMABLE_READY_SHOWN": "1",
        "FRONTIER_ACTIONABLE": "TRUE",
        "ACTIONABILITY_REASON": "CLAIM_PREFLIGHT_OK",
        "SELECTED_FRONTIER": "TASK-R123-IMMUTABLE-PILOT",
        "NEXT_REPRESENTATION": "main_task_claim_start",
    }
    value.update(changes)
    return value


class MainTurnGateTests(unittest.TestCase):
    def test_original_r123_ready_must_continue(self):
        value = gate.assess(report(), plan())
        self.assertEqual(value["decision"], "CONTINUE_REQUIRED")
        self.assertTrue(value["voluntary_main_exit_forbidden"])
        self.assertEqual(value["claimable_ready"], 1)
        self.assertIn("claim/start", value["next_action"])
        self.assertFalse(value["cloud_background_restart_supported"])

    def test_ready_is_preview_not_claim(self):
        value = gate.assess(
            report(), plan(GLOBAL_CLAIMABLE_READY_SHOWN="0",
                           FRONTIER_ACTIONABLE="FALSE", SELECTED_FRONTIER="",
                           ACTIONABILITY_REASON="NO_LEGAL_TASK"))
        self.assertEqual(value["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertTrue(value["voluntary_main_exit_forbidden"])

    def test_no_ready_but_perf_unpaid_needs_successor_or_real_blocker(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0,
                   ready_preview_not_claimability=[], task_counts={"DONE": 4398}),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0",
                 FRONTIER_ACTIONABLE="FALSE", SELECTED_FRONTIER="",
                 ACTIONABILITY_REASON="NOTHING_READY"))
        self.assertEqual(value["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertTrue(value["voluntary_main_exit_forbidden"])

    def test_active_valid_lease_never_double_claim(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0,
                   ready_preview_not_claimability=[],
                   task_counts={"RUNNING": 1}, valid_lease_count_not_cloud_agents=1),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0",
                 FRONTIER_ACTIONABLE="FALSE", SELECTED_FRONTIER="",
                 ACTIONABILITY_REASON="LIVE_TASK"))
        self.assertEqual(value["decision"], "MONITOR_OR_RECOVER")
        self.assertIn("Never double-claim", value["next_action"])

    def test_mismatched_plan_fails_closed(self):
        value = gate.assess(report(), plan(PERFORMANCE_GATE="PERF_ACCEPTED"))
        self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")

    def test_current_main_inline_without_worker_lease_requires_observation(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0, ready_preview_not_claimability=[],
                   task_counts={"RUNNING": 1}, inflight_tasks=[{
                       "task_id": "TASK-MAIN", "classification": "MAIN_INLINE_OWNER_CURRENT",
                       "owner_role": "MAIN_INLINE", "owner_run_id": "run-main",
                       "current_owner_lease_ids": [],
                   }]),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0", FRONTIER_ACTIONABLE="FALSE",
                 SELECTED_FRONTIER="", ACTIONABILITY_REASON="MAIN_TASK_ACTIVE"))
        self.assertEqual(value["decision"], "MONITOR_OR_RECOVER")
        self.assertTrue(value["native_or_owner_monitor_required"])
        self.assertFalse(value["recovery_required"])
        self.assertFalse(value["native_liveness_verified_by_this_gate"])
        self.assertTrue(value["gate_does_not_authorize_claim_or_native_launch"])
        self.assertTrue(value["voluntary_main_exit_forbidden"])

    def test_stale_main_inline_is_recovery_not_current_owner_monitor(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0, ready_preview_not_claimability=[],
                   task_counts={"RUNNING": 1}, inflight_tasks=[{
                       "task_id": "TASK-MAIN", "classification": "STALE_OR_UNLEASED_TASK",
                       "owner_role": "MAIN_INLINE", "owner_run_id": "run-main",
                   }]),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0", FRONTIER_ACTIONABLE="FALSE",
                 SELECTED_FRONTIER="", ACTIONABILITY_REASON="NO_CLAIMABLE_TASK"))
        self.assertEqual(value["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertTrue(value["recovery_required"])
        self.assertFalse(value["native_or_owner_monitor_required"])
        self.assertEqual(value["unleased_inflight_task_ids"], ["TASK-MAIN"])
        self.assertTrue(value["voluntary_main_exit_forbidden"])

    def test_main_inline_worker_lease_conflict_remains_fail_closed(self):
        value = gate.assess(
            report(authority_conflicts=["TASK-MAIN:MAIN_INLINE_HAS_ACTIVE_WORKER_LEASE"]), plan())
        self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")
        self.assertTrue(value["voluntary_main_exit_forbidden"])

    def test_claimable_without_authorized_task_fails_closed(self):
        value = gate.assess(report(), plan(SELECTED_FRONTIER=""))
        self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")

    def test_unverified_external_wait_cannot_allow_exit(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0,
                   ready_preview_not_claimability=[],
                   task_counts={"DONE": 4398},
                   performance_gate="PERF_ACCEPTED"),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0",
                 FRONTIER_ACTIONABLE="FALSE", SELECTED_FRONTIER="",
                 ACTIONABILITY_REASON="EXTERNAL_BLOCK",
                 PERFORMANCE_GATE="PERF_ACCEPTED"))
        self.assertEqual(value["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertTrue(value["voluntary_main_exit_forbidden"])
        self.assertIn("No verified", value["reason"])

    def test_parse_plan_rejects_ambiguous_keys(self):
        output = "\n".join(f"{k}={v}" for k, v in plan().items())
        self.assertEqual(gate.parse_plan(output), plan())
        with self.assertRaises(gate.TurnGateError):
            gate.parse_plan(output + "\nSELECTED_FRONTIER=other")

    def test_main_snapshot_changes_during_plan(self):
        first = report()
        second = report(main_last_event={"id": 62163, "ts": "2026-11-22T06:03:39Z"})
        with patch.object(gate, "inspect", side_effect=[first, second]), \
             patch.object(gate, "read_main_plan", return_value=plan()):
            result = gate.audit(ROOT)
        self.assertEqual(result["decision"], "FAIL_CLOSED_STATE_CONFLICT")
        self.assertTrue(result["voluntary_main_exit_forbidden"])

    def test_final_gate_exit_code_is_nonzero_when_ready(self):
        with patch.object(gate, "audit", return_value=gate.assess(report(), plan())):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--gate-final"]), 10)
                self.assertEqual(gate.main([]), 0)

    def test_undecidable_gate_has_fail_closed_exit(self):
        with patch.object(gate, "audit", side_effect=gate.TurnGateError("SIMULATED")):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--gate-final"]), 30)

    def test_zero_ready_has_an_executable_main_admission_contract(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0, ready_preview_not_claimability=[],
                   task_counts={"DONE": 4400}),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0", FRONTIER_ACTIONABLE="FALSE",
                 SELECTED_FRONTIER="", ACTIONABILITY_REASON="NO_CLAIMABLE_PERFORMANCE_MAINTENANCE",
                 NEXT_REPRESENTATION="continue_or_admit_performance_maintenance"))
        self.assertEqual(value["continuation_path"], "ADMIT_EVIDENCE_BACKED_PERF_TASK")
        self.assertIn("transaction --actor main create", " ".join(value["official_main_successor_protocol"]))
        self.assertIn("coord.py sync --actor main", " ".join(value["official_main_successor_protocol"]))
        self.assertEqual(value["production_writes"], 0)
        self.assertFalse(value["cloud_background_restart_supported"])
        with patch.object(gate, "audit", return_value=value):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--gate-final"]), 10)

    def test_preclose_handoff_blocks_unprepared_next_performance_task(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0, ready_preview_not_claimability=[],
                   task_counts={"RUNNING": 1}, valid_lease_count_not_cloud_agents=1),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0", FRONTIER_ACTIONABLE="FALSE",
                 SELECTED_FRONTIER="", ACTIONABILITY_REASON="LIVE_TASK"))
        self.assertEqual(value["decision"], "MONITOR_OR_RECOVER")
        with patch.object(gate, "audit", return_value=value):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(gate.main(["--gate-handoff"]), 10)
            self.assertIn("HANDOFF_GAP_BEFORE_CLOSEOUT", output.getvalue())
            self.assertIn("CREATE_FOLLOWUP_TASK", output.getvalue())

    def test_preclose_existing_ready_is_claimable_not_readiness_invention(self):
        value = gate.assess(report(), plan())
        with patch.object(gate, "audit", return_value=value):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--gate-handoff"]), 10)
        self.assertEqual(value["selected_task_id"], "TASK-R123-IMMUTABLE-PILOT")

    def test_preclose_perf_accepted_does_not_prove_all_tracks_blocked(self):
        value = gate.assess(
            report(ready_in_stage_preview_only=0, ready_preview_not_claimability=[],
                   task_counts={"DONE": 4400}, performance_gate="PERF_ACCEPTED"),
            plan(GLOBAL_CLAIMABLE_READY_SHOWN="0", FRONTIER_ACTIONABLE="FALSE",
                 SELECTED_FRONTIER="", PERFORMANCE_GATE="PERF_ACCEPTED"))
        with patch.object(gate, "audit", return_value=value):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--gate-handoff"]), 10)
        self.assertFalse(value["proof_or_performance_accepted_by_this_gate"])


if __name__ == "__main__":
    unittest.main()
