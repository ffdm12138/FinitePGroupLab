"""REQ066 consumer tests using the existing tiny in-memory SQLite fixture.

Injected verifier results below test binding and accounting only. They are not
Windows measurements, independent mathematical reviews, or live certificates.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import main_turn_gate as gate
import research_continuity as policy
import test_arc_governance_v43 as prior_governance
from test_main_turn_gate import plan, report


class Req066Tests(unittest.TestCase):
    task = prior_governance.GovernanceTests.task
    append = prior_governance.GovernanceTests.append
    complete = prior_governance.GovernanceTests.complete
    state = prior_governance.GovernanceTests.state
    two_acts = prior_governance.GovernanceTests.two_acts

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="req066-governance-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        source = self.root / "docs/requirements/USER_REQUIREMENTS.md"
        source.parent.mkdir(parents=True)
        source.write_text("| REQ-FPG-066 | Latest explicit authority |\n"
                          "AUTHORIZATION_ID=USER-20261128-REQ-FPG-066\n"
                          "AUTHORIZED_ROUTE=" + policy.REQ066_ROUTE + "\n", encoding="utf-8")
        prior_governance.GovernanceTests.setUp(self)

    def request(self, action, tid="G5", *, verified_architecture=None,
                verified_wait=None, **fields):
        return policy.prepare_governance_event(
            self.conn, {"kind": policy.GOVERNANCE_KIND, "action": action, **fields},
            tid, "run-" + tid, root=self.root,
            verified_architecture=verified_architecture, verified_wait=verified_wait)

    def record(self, action, tid="G5", **fields):
        result = self.request(action, tid, **fields)
        self.append(result, tid)
        return result

    def event(self, payload, *, agent="main", event_type="PROGRESS", tid="G5", run_id=None):
        return self.conn.execute(
            "INSERT INTO events(event_type,agent,payload,object_id,task_id,run_id) VALUES(?,?,?,?,?,?)",
            (event_type, agent, json.dumps(payload), "", tid,
             "run-" + tid if run_id is None else run_id)).lastrowid

    def authorization(self, *, agent="main", **changes):
        value = {"kind": "EXPLICIT_USER_AUTHORIZATION", "requirement_id": "REQ-FPG-066",
                 "prior_governance_event_id": policy.governance_last(self.conn)[0],
                 "mode": "CONTINUOUS_EXECUTION", "route": policy.REQ066_ROUTE,
                 "source": "user_message_2026-11-28"}
        value.update(changes)
        return self.event(value, agent=agent)

    def authorize(self):
        return self.record("USER_DIRECTION", authorization_event_id=self.authorization(),
                           requirements_sha256=policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md"))

    def acceptance(self, *, wait=False, agent="main", event_type="PROGRESS",
                   tid="G5", run_id=None, **fields):
        value = {"kind": "ARC_OBJECTIVE_WAIT_ACCEPTANCE_V1" if wait else "ARC_ARCHITECTURE_ACCEPTANCE_V1",
                 "evidence_sha256": hashlib.sha256(b"synthetic consumer fixture only").hexdigest(),
                 **fields}
        eid = self.event(value, agent=agent, event_type=event_type, tid=tid, run_id=run_id)
        return eid, {"event_id": eid, **{k: v for k, v in value.items() if k != "kind"}}

    def consumed_architecture(self, tid, milestone="P2_BOUNDARY_REDUCTION", *, run_id=None):
        run_id = "run-" + tid if run_id is None else run_id
        eid, verified = self.acceptance(tid=tid, run_id=run_id, milestone=milestone)
        value = policy.prepare_governance_event(self.conn,
            {"kind": policy.GOVERNANCE_KIND, "action": "VERIFIED_ARCHITECTURE",
             "acceptance_event_id": eid}, tid, run_id, root=self.root, verified_architecture=verified)
        return eid, self.event(value, tid=tid, run_id=run_id)

    def finish_act(self, tid, *, run_id=None, account=True):
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
        run_id = row["owner_run_id"] if run_id is None else run_id
        eid = self.event({}, event_type="TASK_DONE", tid=tid, run_id=run_id)
        self.conn.execute("UPDATE tasks SET state='DONE' WHERE task_id=?", (tid,))
        if not account:
            return row, eid
        value = policy.governance_completed_act(self.conn, row, eid)
        self.event(value, tid=tid, run_id=run_id)
        return value

    def test_latest_user_direction_unlocks_old_wait_without_erasing_science(self):
        self.two_acts()
        self.record("REORIENT", reason="old first route", next_route="old-b")
        self.two_acts("2")
        self.record("REORIENT", reason="old second route", next_route="old-c")
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "WAIT_USER_DECISION")
        old = list(self.conn.execute("SELECT event_id,payload FROM events ORDER BY event_id"))
        result = self.authorize()
        self.assertEqual(result["state"]["consecutive_zero_science_acts"], 4)
        self.assertEqual(result["state"]["consecutive_reorient_triggers"], 0)
        self.assertEqual(result["state"]["maintenance_exemptions_used"], 1)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.assertEqual(old, list(self.conn.execute(
            "SELECT event_id,payload FROM events WHERE event_id<=? ORDER BY event_id", (old[-1][0],))))
        self.assertFalse(policy.governance_observation(self.conn)["mathematical_acceptance"])

    def test_user_direction_requires_main_event_exact_authority_and_source(self):
        digest = policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md")
        for parameters, expected in (({"agent": "worker"}, "MAIN_EVENT_REQUIRED"),
                                     ({"prior_governance_event_id": 0}, "BINDING_INVALID"),
                                     ({"route": "P02_ONLY"}, "BINDING_INVALID")):
            with self.subTest(parameters=parameters), self.assertRaisesRegex(ValueError, expected):
                self.request("USER_DIRECTION", authorization_event_id=self.authorization(**parameters),
                             requirements_sha256=digest)
        eid = self.authorization()
        with self.assertRaisesRegex(ValueError, "SOURCE_CHANGED"):
            self.request("USER_DIRECTION", authorization_event_id=eid, requirements_sha256="0" * 64)
        source = self.root / "docs/requirements/USER_REQUIREMENTS.md"
        source.write_text("| REQ-FPG-066 | Missing explicit direction |\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "REQUIREMENT_MISSING"):
            self.request("USER_DIRECTION", authorization_event_id=eid,
                         requirements_sha256=policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md"))

    def test_authorization_is_consumed_once_and_caller_cannot_supply_internal_verdict(self):
        self.authorize()
        with self.assertRaisesRegex(ValueError, "ALREADY_CONSUMED"):
            self.authorize()
        with self.assertRaisesRegex(ValueError, "FIELDS_INVALID"):
            policy.prepare_governance_event(self.conn,
                {"kind": policy.GOVERNANCE_KIND, "action": "EVIDENCED_WAIT",
                 "acceptance_event_id": 999, "verified_wait": True}, "G5", "run-G5", root=self.root)

    def test_six_autonomous_reorientations_never_create_a_count_based_wait(self):
        self.authorize()
        for index in range(6):
            self.two_acts(str(index))
            self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "STOP_LOSS_REORIENT")
            self.record("REORIENT", reason="evidenced route change", next_route="independent-" + str(index))
            self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.assertEqual(self.state()["consecutive_reorient_triggers"], 6)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 12)

    def test_self_reported_windows_pass_and_raw_task_done_cannot_clear_counters(self):
        self.authorize()
        self.two_acts()
        eid, accepted = self.acceptance(milestone="P2_BOUNDARY_REDUCTION", event_type="TASK_DONE")
        for candidate in (None, True, {"platform": "win32", "tests_run": 20, "output": "\nOK"}):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, "REAL_ACCEPTANCE_REQUIRED"):
                self.request("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=candidate)
        with self.assertRaisesRegex(ValueError, "MAIN_ACCEPTANCE_REQUIRED"):
            self.request("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)

    def test_architecture_acceptance_requires_main_hash_kind_and_real_producer(self):
        self.authorize()
        for agent, change, expected in (("worker", {}, "MAIN_ACCEPTANCE_REQUIRED"),
                                       ("main", {"evidence_sha256": "0" * 64}, "BINDING_INVALID"),
                                       ("main", {"milestone": "MAIN_BOTTLENECK_ACCELERATION"}, "BINDING_INVALID")):
            eid, accepted = self.acceptance(agent=agent, milestone="P2_BOUNDARY_REDUCTION")
            accepted.update(change)
            with self.subTest(agent=agent, change=change), self.assertRaisesRegex(ValueError, expected):
                self.request("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)
        eid, accepted = self.acceptance(milestone="P1_CERTIFIED")
        with self.assertRaisesRegex(ValueError, "REQUIRES_REAL_ACCEPTANCE_PRODUCER"):
            self.request("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)

    def test_verified_p2_progress_preserves_science_and_cannot_be_replayed(self):
        self.authorize()
        self.two_acts()
        self.record("REORIENT", reason="switch module boundary", next_route="boundary-b")
        eid, accepted = self.acceptance(milestone="P2_BOUNDARY_REDUCTION")
        self.record("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)
        self.assertEqual(self.state()["maintenance_exemptions_used"], 1)
        self.assertEqual(self.state()["consecutive_reorient_triggers"], 0)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.assertFalse(policy.governance_observation(self.conn)["mathematical_acceptance"])
        with self.assertRaisesRegex(ValueError, "OLD_OR_REPLAYED"):
            self.request("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)

    def test_verified_representative_speedup_can_reset_totals_without_math_credit(self):
        self.authorize()
        self.two_acts()
        eid, accepted = self.acceptance(milestone="MAIN_BOTTLENECK_ACCELERATION")
        self.record("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=accepted)
        self.assertTrue(all(self.state()[key] == 0 for key in policy.GOVERNANCE_COUNTERS))
        self.assertEqual(self.state()["last_progress_event_id"], eid)
        self.assertFalse(policy.governance_observation(self.conn)["mathematical_acceptance"])

    def test_p2_done_counts_science_without_spending_a_new_stagnation_slot(self):
        self.authorize()
        self.two_acts()
        self.two_acts("2")
        self.task("FIFTH", "tools/coordinator/fifth.py")
        self.complete("FIFTH")
        self.task("ARCH", "tools/coordinator/tasks.py")
        eid, gid = self.consumed_architecture("ARCH")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 5)
        result = self.finish_act("ARCH")
        self.assertEqual(result["architecture_acceptance_event_id"], eid)
        self.assertEqual(result["architecture_governance_event_id"], gid)
        self.assertFalse(result["scientific_progress_verified"])
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 6)
        self.assertEqual(self.state()["zero_at_reorient"], 6)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)
        self.assertEqual(self.state()["consecutive_reorient_triggers"], 0)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.task("NEXT", "tools/coordinator/next.py")
        self.finish_act("NEXT")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 7)
        self.assertEqual(self.state()["zero_at_reorient"], 6)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")

    def test_same_act_real_speedup_is_not_immediately_counted_as_zero_science(self):
        self.authorize()
        self.two_acts()
        self.task("ARCH", "tools/coordinator/tasks.py")
        eid, _ = self.consumed_architecture("ARCH", "MAIN_BOTTLENECK_ACCELERATION")
        # A later P2 milestone in the same act must not erase its speedup credit.
        self.consumed_architecture("ARCH")
        result = self.finish_act("ARCH")
        self.assertEqual(result["architecture_acceptance_event_id"], eid)
        self.assertEqual(result["architecture_milestone"], "MAIN_BOTTLENECK_ACCELERATION")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 0)
        self.assertEqual(self.state()["zero_at_reorient"], 0)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)
        self.assertFalse(result["scientific_progress_verified"])

    def test_same_named_acceptance_without_main_consumption_counts_normally(self):
        self.authorize()
        self.task("ARCH", "tools/coordinator/tasks.py")
        self.acceptance(tid="ARCH", milestone="P2_BOUNDARY_REDUCTION")
        result = self.finish_act("ARCH")
        self.assertNotIn("architecture_acceptance_event_id", result)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 1)
        self.assertEqual(self.state()["zero_at_reorient"], 0)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)

    def test_other_task_or_run_on_either_acceptance_or_consumption_cannot_exempt_done(self):
        self.authorize()
        for index, (which, column, wrong) in enumerate((
                (0, "task_id", "OTHER"), (0, "run_id", "old-run"),
                (1, "task_id", "OTHER"), (1, "run_id", "old-run"))):
            tid = "ARCH" + str(index)
            self.task(tid, "tools/coordinator/tasks.py")
            pair = self.consumed_architecture(tid)
            before = self.state()["consecutive_zero_science_acts"]
            self.conn.execute("UPDATE events SET " + column + "=? WHERE event_id=?", (wrong, pair[which]))
            with self.subTest(which=which, column=column):
                result = self.finish_act(tid)
                self.assertNotIn("architecture_acceptance_event_id", result)
                self.assertEqual(self.state()["consecutive_zero_science_acts"], before + 1)
                self.assertEqual(self.state()["zero_at_reorient"], before)
                self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)

    def test_acceptance_or_its_consumption_after_done_cannot_backdate_progress(self):
        self.authorize()
        for after_done in (False, True):
            tid = "ARCH" + str(after_done)
            self.task(tid, "tools/coordinator/tasks.py")
            if not after_done:
                eid, verified = self.acceptance(tid=tid, milestone="P2_BOUNDARY_REDUCTION")
            row, done = self.finish_act(tid, account=False)
            if after_done:
                eid, verified = self.acceptance(tid=tid, milestone="P2_BOUNDARY_REDUCTION")
            consumed = self.request("VERIFIED_ARCHITECTURE", tid,
                                    acceptance_event_id=eid, verified_architecture=verified)
            self.append(consumed, tid)
            before = self.state()["consecutive_zero_science_acts"]
            with self.subTest(acceptance_after_done=after_done):
                result = policy.governance_completed_act(self.conn, row, done)
                self.append(result, tid)
                self.assertNotIn("architecture_acceptance_event_id", result)
                self.assertEqual(self.state()["consecutive_zero_science_acts"], before + 1)
                self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)

    def test_previously_completed_same_run_cannot_spend_its_acceptance_twice(self):
        self.authorize()
        self.task("ARCH", "tools/coordinator/tasks.py")
        self.consumed_architecture("ARCH")
        first = self.finish_act("ARCH")
        self.assertEqual(self.state()["zero_at_reorient"], 1)
        second = self.finish_act("ARCH")
        self.assertNotIn("architecture_acceptance_event_id", second)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)
        self.assertEqual(self.state()["zero_at_reorient"], 1)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id='ARCH'").fetchone()
        with self.assertRaisesRegex(ValueError, "GOVERNANCE_ACT_REPLAY"):
            policy.governance_completed_act(self.conn, row, first["task_done_event_id"])
        # Reusing a task ID with a new owned run and newly consumed evidence is a new act.
        self.conn.execute("UPDATE tasks SET state='RUNNING',owner_run_id='new-run' WHERE task_id='ARCH'")
        fresh, _ = self.consumed_architecture("ARCH", run_id="new-run")
        result = self.finish_act("ARCH")
        self.assertEqual(result["architecture_acceptance_event_id"], fresh)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 3)
        self.assertEqual(self.state()["zero_at_reorient"], 3)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)

    def test_invalid_historical_consumer_or_acceptance_binding_counts_normally(self):
        self.authorize()
        for index, change in enumerate(("validator", "state_digest", "acceptance_kind", "acceptance_milestone")):
            tid = "ARCH" + str(index)
            self.task(tid, "tools/coordinator/tasks.py")
            eid, gid = self.consumed_architecture(tid)
            # Keep a valid latest governance record, then corrupt only the historical join under test.
            self.record("ATTEMPT", tid)
            target = eid if change.startswith("acceptance_") else gid
            value = json.loads(self.conn.execute("SELECT payload FROM events WHERE event_id=?", (target,)).fetchone()[0])
            if change == "validator":
                value["validated_by"] = "CALLER_LABEL"
            elif change == "state_digest":
                value["state_sha256"] = "0" * 64
            elif change == "acceptance_kind":
                value["kind"] = "ARC_ARCHITECTURE_ACCEPTANCE_V1_FAKE"
            else:
                value["milestone"] = "P1_CERTIFIED"
            self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(value), target))
            before = self.state()["consecutive_zero_science_acts"]
            with self.subTest(change=change):
                result = self.finish_act(tid)
                self.assertNotIn("architecture_acceptance_event_id", result)
                self.assertEqual(self.state()["consecutive_zero_science_acts"], before + 1)
                self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)

    def test_architecture_done_keeps_unrelated_intervening_act_counters(self):
        self.authorize()
        self.task("ARCH", "tools/coordinator/tasks.py")
        self.consumed_architecture("ARCH")
        self.task("OTHER", "tools/coordinator/other.py")
        self.finish_act("OTHER")
        result = self.finish_act("ARCH")
        self.assertEqual(result["architecture_milestone"], "P2_BOUNDARY_REDUCTION")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)
        self.assertEqual(self.state()["zero_at_reorient"], 1)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 1)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")

    def test_another_tasks_newer_acceptance_does_not_hide_this_acts_consumed_progress(self):
        self.authorize()
        for tid in ("ARCH", "OTHER"):
            self.task(tid, "tools/coordinator/tasks.py")
            self.consumed_architecture(tid)
        for tid in ("ARCH", "OTHER"):
            result = self.finish_act(tid)
            self.assertEqual(result["architecture_milestone"], "P2_BOUNDARY_REDUCTION")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)
        self.assertEqual(self.state()["zero_at_reorient"], 2)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)

    def test_wait_rejects_missing_verifier_wrong_main_and_mismatched_evidence(self):
        self.authorize()
        eid, accepted = self.acceptance(wait=True, reason="PHYSICAL_INFEASIBILITY", objective_id="P02")
        for candidate in (None, True, {"independent_routes": list(range(5))}):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, "REAL_ACCEPTANCE_REQUIRED"):
                self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=candidate)
        with self.assertRaisesRegex(ValueError, "BINDING_INVALID"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid,
                         verified_wait={**accepted, "objective_id": "UNRELATED"})
        worker, candidate = self.acceptance(wait=True, agent="worker",
                                            reason="PHYSICAL_INFEASIBILITY", objective_id="P02")
        with self.assertRaisesRegex(ValueError, "MAIN_ACCEPTANCE_REQUIRED"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=worker, verified_wait=candidate)
        self.assertNotIn("objective_wait", self.state())

    def test_only_verified_legal_objective_wait_reaches_the_gate(self):
        self.authorize()
        eid, accepted = self.acceptance(wait=True, reason="FIVE_INDEPENDENT_ROUTES_DEADLOCKED", objective_id="P02")
        self.record("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=accepted)
        result = gate.assess(report(governance=policy.governance_observation(self.conn)), plan())
        self.assertEqual(result["decision"], "WAIT_USER_DECISION")
        self.assertEqual(result["verified_wait_reason"], accepted["reason"])
        self.assertFalse(result["proof_or_performance_accepted_by_this_gate"])
        with self.assertRaisesRegex(ValueError, "OLD_OR_REPLAYED"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=accepted)

    def test_publication_approval_is_external_only_and_stage_c_keeps_running(self):
        self.authorize()
        eid, accepted = self.acceptance(wait=True, reason="PUBLICATION_APPROVAL_REQUIRED", objective_id="P02")
        with self.assertRaisesRegex(ValueError, "WAIT_REASON_NOT_AUTHORIZED"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=accepted)
        result = gate.assess(report(governance=policy.governance_observation(self.conn),
                                   active_stage="STAGE_C_OPEN_FRONTIERS", performance_gate="P02_FULLY_CERTIFIED"),
                             plan(ACTIVE_STAGE="STAGE_C_OPEN_FRONTIERS", PERFORMANCE_GATE="P02_FULLY_CERTIFIED"))
        self.assertEqual(result["decision"], "CONTINUE_REQUIRED")
        self.assertEqual(result["execution_policy"]["publication_approval_scope"], "EXTERNAL_PUSH_AND_ARXIV_ONLY")
        self.assertEqual(result["execution_policy"]["publication_wait_internal_action"],
                         "CONTINUE_STAGE_C_AFTER_P02_FULLY_CERTIFIED")
        self.assertTrue(result["voluntary_main_exit_forbidden"])

    def test_gate_reorientation_explicitly_requires_autonomous_engineering(self):
        self.authorize()
        self.two_acts()
        result = gate.assess(report(governance=policy.governance_observation(self.conn)), plan())
        self.assertEqual(result["decision"], "STOP_LOSS_REORIENT")
        self.assertTrue(result["voluntary_main_exit_forbidden"])
        self.assertFalse(result["execution_policy"]["count_threshold_user_wait"])
        self.assertTrue(result["execution_policy"]["autonomous_engineering_decisions"])
        self.assertIn("autonomously", result["next_action"])
        self.assertIn("Do not request user approval", result["next_action"])
        self.assertNotIn("concrete options", result["next_action"])


if __name__ == "__main__":
    unittest.main()
