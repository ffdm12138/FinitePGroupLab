"""Focused isolated ARC-CONT decision tests; no production access or native launch.

These tests do NOT constitute real T1-T10 acceptance. Real Main commits,
host launch/ACK/GO, independent proofs and terminal verifiers remain separate.
"""
from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import main_turn_gate as gate
import resume_readiness as resume
import stage_policy
from test_main_turn_gate import report, plan

NOW = datetime(2026, 11, 24, 4, 0, tzinfo=timezone.utc)
PAST = "2026-11-24T03:00:00+00:00"
FUTURE = "2026-11-24T05:00:00+00:00"
OLD = "TASK-FRONTIER-P02-OLD"
READY = "TASK-FRONTIER-P02-INDEPENDENT"


class ArcDecisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / ".coord/state.sqlite"
        self.db.parent.mkdir()
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
          CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, lane TEXT DEFAULT 'proof',
                             owner_run_id TEXT DEFAULT '', heartbeat TEXT DEFAULT '');
          CREATE TABLE worker_leases(lease_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT,
              worker_id TEXT, state TEXT, expires_at TEXT, invalidated_at TEXT DEFAULT '',
              attempt_id TEXT, fencing_generation INTEGER, last_heartbeat TEXT DEFAULT '');
          CREATE TABLE task_fencing(task_id TEXT PRIMARY KEY, fencing_generation INTEGER,
                                    current_attempt_id TEXT);
          CREATE TABLE builds(build_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT, lease_id TEXT,
              worker_id TEXT, state TEXT, tokens INTEGER DEFAULT 0, pid INTEGER,
              exit_code INTEGER, started_at TEXT DEFAULT '', finished_at TEXT DEFAULT '',
              created_at TEXT, validated_target TEXT DEFAULT '');
          CREATE TABLE events(event_id INTEGER PRIMARY KEY, ts TEXT, event_type TEXT, task_id TEXT, agent TEXT DEFAULT '', run_id TEXT DEFAULT '', build_id TEXT DEFAULT '', object_id TEXT DEFAULT '', payload TEXT DEFAULT '{}');
        """)
        self.conn.execute("INSERT INTO events(event_id,ts,event_type,task_id) VALUES(1,?,'FIXTURE','')", (PAST,))
        self.conn.commit()
        for relative in (stage_policy.CONTRACT, stage_policy.REQUIREMENTS):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("REQ-FPG-034", encoding="utf-8")

    def task(self, tid=OLD, state="RUNNING", owner="run-old"):
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id) VALUES(?,?,?)",
                          (tid, state, owner))
        self.conn.commit()

    def lease(self, expiry=PAST, *, owner="run-old", invalidated="", generation=1, fence=1):
        self.conn.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?)",
                          ("LEASE-OLD", OLD, owner, "worker-old", "ACTIVE", expiry,
                           invalidated, "ATTEMPT-OLD", generation, PAST))
        self.conn.execute("INSERT INTO task_fencing VALUES(?,?,?)",
                          (OLD, fence, "ATTEMPT-OLD"))
        self.conn.commit()

    def build(self, bid="B-OLD", *, state="QUEUED", pid=None, started="", tokens=0,
              created=PAST, exit_code=None, finished=""):
        self.conn.execute(
            "INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (bid, OLD, "run-old", "LEASE-OLD", "worker-old", state, tokens,
             pid, exit_code, started, finished, created, "Leaf"),
        )
        self.conn.commit()

    def snapshot(self, *, ready=False):
        lifecycle = resume.inspect_inflight(self.conn, NOW)
        value = report(
            p02_research_first=True,
            task_counts={"RUNNING": sum(x["state"] == "RUNNING" for x in lifecycle["inflight_tasks"])},
            ready_in_stage_preview_only=1 if ready else 0,
            ready_preview_not_claimability=[READY] if ready else [],
            ready_task_metadata=[{"task_id": READY, "lane": "proof"}] if ready else [],
        )
        value.update(lifecycle)
        return value

    def official_plan(self, *, ready=False):
        return plan(
            DIRECTION_MODE=resume.P02_DIRECTION,
            GLOBAL_CLAIMABLE_READY_SHOWN="1" if ready else "0",
            FRONTIER_ACTIONABLE="TRUE" if ready else "FALSE",
            ACTIONABILITY_REASON="CLAIM_PREFLIGHT_OK" if ready else "NO_CLAIMABLE_P02",
            SELECTED_FRONTIER=READY if ready else "",
            NEXT_REPRESENTATION="main_task_claim_start" if ready else "admit_science",
        )

    def cli(self, value, *flags):
        with patch.object(gate, "audit", return_value=value), redirect_stdout(io.StringIO()) as out:
            rc = gate.main([*flags, "--json"])
        return rc, json.loads(out.getvalue())

    def test_stale_running_queued_build_does_not_block_independent_ready(self):
        self.task()
        self.lease()
        self.build()
        value = gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))
        self.assertEqual(value["decision"], "CONTINUE_ISOLATED_SCIENCE_REQUIRED")
        self.assertTrue(value["recovery_required"])
        self.assertFalse(value["native_or_owner_monitor_required"])
        self.assertEqual(self.cli(value, "--gate-final")[0], 10)
        self.assertEqual(value["legacy_decision"], "CONTINUE_REQUIRED")

    def test_stale_only_empty_queue_requires_legal_successor_not_false_monitor(self):
        self.task()
        self.lease()
        self.build()
        value = gate.assess(self.snapshot(), self.official_plan())
        self.assertEqual(value["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertEqual(value["unleased_inflight_task_ids"], [OLD])
        self.assertEqual(self.cli(value, "--gate-final")[0], 10)

    def test_all_outstanding_builds_include_older_than_last_four(self):
        self.task()
        self.lease(FUTURE)
        self.build(state="RUNNING", pid=123, started=PAST, tokens=1)
        for number in range(5):
            self.build("B-DONE-" + str(number), state="DONE",
                       created="2026-11-24T03:5" + str(number) + ":00+00:00",
                       exit_code=0, finished=PAST)
        stage = stage_policy.StageSnapshot(resume.STAGE_B, "ISOLATED_TEST", False,
                                           "REQ_FPG_041_PERF_UNPAID")
        with patch.object(stage_policy, "current_stage", return_value=stage), \
             patch.object(stage_policy, "dispatch_allowed", return_value=True):
            value = resume.inspect(self.root, now=NOW)
        self.assertNotIn("B-OLD", [b["build_id"] for b in value["last_builds"]])
        self.assertEqual([b["build_id"] for b in value["outstanding_builds"]], ["B-OLD"])
        self.assertFalse(value["outstanding_builds"][0]["pid_liveness_verified"])
        self.assertFalse(value["outstanding_builds"][0]["process_creation_identity_verified"])
        decision = gate.assess(value, self.official_plan())
        self.assertEqual(decision["decision"], "MONITOR_OR_RECOVER")
        self.assertEqual(self.cli(decision, "--gate-final")[0], 20)

    def test_unexpired_invalidated_lease_not_current(self):
        self.task()
        self.lease(FUTURE, invalidated=PAST)
        value = self.snapshot()
        self.assertEqual(value["valid_lease_count_not_cloud_agents"], 0)
        self.assertEqual(value["active_lease_audit"][0]["classification"], "INVALIDATED")

    def test_unexpired_wrong_owner_lease_not_current(self):
        self.task(owner="run-new")
        self.lease(FUTURE)
        value = self.snapshot()
        self.assertEqual(value["valid_lease_count_not_cloud_agents"], 0)
        self.assertEqual(value["active_lease_audit"][0]["classification"], "TASK_OWNER_MISMATCH")

    def test_fenced_lease_not_current(self):
        self.task()
        self.lease(FUTURE, generation=1, fence=2)
        value = self.snapshot()
        self.assertEqual(value["valid_lease_count_not_cloud_agents"], 0)
        self.assertEqual(value["active_lease_audit"][0]["classification"], "FENCED_STALE_LEASE")

    def test_lease_ahead_of_fence_blocks_even_ready_dispatch(self):
        self.task()
        self.lease(FUTURE, generation=2, fence=1)
        value = gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))
        self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")
        self.assertEqual(self.cli(value, "--gate-final")[0], 30)

    def test_stale_claimed_and_wait_build_are_classified(self):
        self.task(state="CLAIMED")
        self.task("TASK-WAIT", state="WAIT_BUILD")
        value = self.snapshot()
        self.assertEqual(value["unleased_inflight_task_ids"], [OLD, "TASK-WAIT"])
        self.assertEqual(gate.assess(value, self.official_plan())["decision"],
                         "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")

    def test_multiple_unexpired_owner_matched_leases_are_a_conflict(self):
        self.task()
        self.lease(FUTURE)
        self.conn.execute("INSERT INTO worker_leases SELECT 'LEASE-DUPLICATE',task_id,run_id,"
                          "worker_id,state,expires_at,invalidated_at,attempt_id,fencing_generation,"
                          "last_heartbeat FROM worker_leases WHERE lease_id='LEASE-OLD'")
        self.conn.commit()
        value = gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))
        self.assertEqual(value["gate_final_exit_code"], 30)

    def test_missing_zero_fence_record_is_explicit_legacy_not_verified_current(self):
        self.task()
        self.lease(FUTURE, generation=0, fence=0)
        self.conn.execute("DELETE FROM task_fencing")
        self.conn.commit()
        report = self.snapshot()
        self.assertEqual(report["active_lease_audit"][0]["classification"],
                         "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED")
        self.assertEqual(report["valid_lease_count_not_cloud_agents"], 1)
        self.assertEqual(report["current_fenced_owner_lease_count"], 0)
        self.assertEqual(report["legacy_zero_fence_owner_lease_count_not_verified"], 1)
        self.assertEqual(report["stale_running_task_ids"], [])
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 20)
        self.assertFalse(report["active_lease_audit"][0]["execution_authorized"])
        self.assertTrue(report["active_lease_audit"][0]["owner_metadata_consistent"])
        self.assertEqual(gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))[
            "gate_final_exit_code"], 10)

    def test_missing_positive_fence_record_is_a_conflict(self):
        self.task()
        self.lease(FUTURE, generation=1, fence=1)
        self.conn.execute("DELETE FROM task_fencing")
        self.conn.commit()
        value = gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))
        self.assertEqual(value["gate_final_exit_code"], 30)

    def test_lock_requires_monitor_without_inventing_live_pid(self):
        value = self.snapshot()
        value["resource_lock"] = {"present": True, "holder": "BUILD:B-OLD:B2"}
        decision = gate.assess(value, self.official_plan())
        self.assertEqual(decision["gate_final_exit_code"], 20)
        self.assertFalse(decision["native_liveness_verified_by_this_gate"])

    def test_schema_missing_fails_closed_without_database_migration(self):
        self.conn.execute("DROP TABLE task_fencing")
        self.conn.commit()
        value = self.snapshot(ready=True)
        self.assertFalse(value["authority_snapshot_complete"])
        decision = gate.assess(value, self.official_plan(ready=True))
        self.assertEqual(decision["gate_final_exit_code"], 30)
        self.assertIsNone(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE name='task_fencing'").fetchone())

    def test_unknown_build_state_fails_closed(self):
        self.build(state="MYSTERY")
        value = gate.assess(self.snapshot(ready=True), self.official_plan(ready=True))
        self.assertEqual(value["gate_final_exit_code"], 30)

    def test_known_inactive_admission_states_are_not_unknown_or_success(self):
        for state in ("PARKED", "REFUSED", "STALE_INPUT", "SUPERSEDED"):
            self.build("B-" + state, state=state, finished=PAST,
                       exit_code=-1 if state in {"PARKED", "REFUSED"} else None)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(report["outstanding_builds"], [])
        self.assertEqual(len(report["inactive_admission_builds"]), 4)
        self.assertTrue(all(row["requires_official_readmission"] and
                            not row["successful_computation_inferred"]
                            for row in report["inactive_admission_builds"]))
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 10)

    def test_inactive_admission_states_cannot_hide_tokens(self):
        for state in ("PARKED", "REFUSED", "STALE_INPUT", "SUPERSEDED"):
            self.build("B-" + state, state=state, tokens=1, finished=PAST, exit_code=-1)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(len(report["outstanding_builds"]), 4)
        self.assertTrue(all(row["native_activity_recorded"] for row in report["outstanding_builds"]))
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 20)

    def test_inactive_admission_states_cannot_hide_native_identity(self):
        for state in ("PARKED", "REFUSED", "STALE_INPUT", "SUPERSEDED"):
            self.build("B-" + state, state=state, pid=123, started=PAST,
                       finished=PAST, exit_code=-1)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(len(report["outstanding_builds"]), 4)
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 20)

    def test_known_terminal_states_without_resources_do_not_block(self):
        for state in ("DONE", "FAILED", "CANCELLED"):
            native = state != "CANCELLED"
            self.build("B-" + state, state=state, pid=123 if native else None,
                       started=PAST if native else "", finished=PAST,
                       exit_code=0 if state == "DONE" else -1 if state == "FAILED" else None)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(report["outstanding_builds"], [])
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 10)

    def test_terminal_states_cannot_hide_tokens_or_unsettled_native(self):
        for state in ("DONE", "FAILED", "CANCELLED"):
            self.build("B-TOKEN-" + state, state=state, tokens=1, finished=PAST, exit_code=0)
            self.build("B-NATIVE-" + state, state=state, pid=123, started=PAST)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(len(report["outstanding_builds"]), 6)
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 20)

    def test_all_known_queue_states_remain_outstanding(self):
        for state in ("QUEUED", "DEFERRED", "RUNNING"):
            self.build("B-" + state, state=state)
        report = self.snapshot()
        self.assertEqual(report["authority_conflicts"], [])
        self.assertEqual(len(report["outstanding_builds"]), 3)
        self.assertEqual(gate.assess(report, self.official_plan())["gate_final_exit_code"], 20)

    def test_lease_change_without_new_event_invalidates_double_snapshot(self):
        self.task()
        self.lease(FUTURE)
        first = self.snapshot()
        self.conn.execute("UPDATE worker_leases SET expires_at=?", (PAST,))
        self.conn.commit()
        second = self.snapshot()
        self.assertEqual(first["main_last_event"], second["main_last_event"])
        self.assertEqual(first["task_counts"], second["task_counts"])
        with patch.object(gate, "inspect", side_effect=[first, second]), \
             patch.object(gate, "read_main_plan", return_value=self.official_plan()):
            value = gate.audit(self.root)
        self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")
        self.assertEqual(value["gate_final_exit_code"], 30)
        self.assertEqual(value["legacy_decision"], "FAIL_CLOSED_RECHECK")

    def test_unknown_and_unverified_terminal_decisions_never_rc_zero(self):
        for decision in ("UNEXPECTED", "ALLOW_EXIT_GLOBAL_COMPLETE", "ALLOW_EXIT_WAIT_EXTERNAL"):
            with self.subTest(decision=decision):
                rc, value = self.cli({
                    "decision": decision, "voluntary_main_exit_forbidden": False,
                    "p02_full_domain_certified": True, "all_tracks_blocked": True,
                }, "--gate-final")
                self.assertEqual(rc, 30)
                self.assertEqual(value["decision"], "FAIL_CLOSED_STATE_CONFLICT")
                self.assertFalse(value["exit_acceptance_producers_implemented"])

    def test_legacy_decisions_have_explicit_conservative_mapping(self):
        cases = {
            "FAIL_CLOSED_RECHECK": ("FAIL_CLOSED_STATE_CONFLICT", 30),
            "RECONCILE_REQUIRED": ("MONITOR_OR_RECOVER", 20),
            "HANDOFF_GAP_BEFORE_CLOSEOUT": ("CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER", 10),
            "WAIT_EXTERNAL_NOT_COMPLETE": ("CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER", 10),
        }
        for old, (new, expected_rc) in cases.items():
            with self.subTest(old=old):
                rc, value = self.cli({"decision": old}, "--gate-final")
                self.assertEqual((value["decision"], rc), (new, expected_rc))
                self.assertEqual(value["legacy_decision"], old)

    def test_diagnostic_success_is_explicitly_not_turn_exit_permission(self):
        value = gate.assess(self.snapshot(), self.official_plan())
        rc, output = self.cli(value)
        self.assertEqual(rc, 0)
        self.assertEqual(output["gate_final_exit_code"], 10)
        self.assertTrue(output["voluntary_main_exit_forbidden"])
        self.assertTrue(output["gate_does_not_authorize_claim_or_native_launch"])

    def test_ledger_and_lock_remain_byte_identical(self):
        self.task()
        self.lease()
        self.build()
        lock = self.root / resume.LOCK_REL
        lock.parent.mkdir(parents=True)
        lock.write_text("BUILD:B-OLD:B2", encoding="utf-8")
        before = hashlib.sha256(self.db.read_bytes()).hexdigest(), lock.read_bytes()
        stage = stage_policy.StageSnapshot(resume.STAGE_B, "ISOLATED_TEST", False,
                                           "REQ_FPG_041_PERF_UNPAID")
        with patch.object(stage_policy, "current_stage", return_value=stage), \
             patch.object(stage_policy, "dispatch_allowed", return_value=True):
            resume.inspect(self.root, now=NOW)
        self.assertEqual(before, (hashlib.sha256(self.db.read_bytes()).hexdigest(), lock.read_bytes()))


if __name__ == "__main__":
    unittest.main()
