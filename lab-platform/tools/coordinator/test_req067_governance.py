"""REQ067 consumer tests: tiny synthetic DBs, never real certificates or builds.

Mocked L4 returns exercise counter consumption only. They do not certify science.
"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_canonical_consistency as canonical
import main_turn_gate as gate
import research_continuity as policy
import test_req066_governance as prior_tests
from test_main_turn_gate import report, plan


class Req067Tests(unittest.TestCase):
    task = prior_tests.Req066Tests.task
    append = prior_tests.Req066Tests.append
    complete = prior_tests.Req066Tests.complete
    state = prior_tests.Req066Tests.state
    two_acts = prior_tests.Req066Tests.two_acts
    request = prior_tests.Req066Tests.request
    record = prior_tests.Req066Tests.record
    event = prior_tests.Req066Tests.event
    acceptance = prior_tests.Req066Tests.acceptance
    authorize = prior_tests.Req066Tests.authorize

    def setUp(self):
        prior_tests.Req066Tests.setUp(self)
        source = self.root / "docs/requirements/USER_REQUIREMENTS.md"
        source.write_text(source.read_text(encoding="utf-8") +
            "\nREQ-FPG-067\nAUTHORIZATION_ID=USER-20261201-REQ-FPG-067\n"
            "AUTHORIZED_ROUTE=" + policy.REQ067_ROUTE + "\n", encoding="utf-8")

    def authorization(self, *, agent="main", **changes):
        value = {"kind": "EXPLICIT_USER_AUTHORIZATION", "requirement_id": "REQ-FPG-067",
                 "prior_governance_event_id": policy.governance_last(self.conn)[0],
                 "mode": "CONTINUOUS_EXECUTION", "route": policy.REQ067_ROUTE,
                 "source": "user_message_2026-12-01"}
        value.update(changes)
        return self.event(value, agent=agent)

    def wait_receipt(self, reason="PHYSICAL_INFEASIBILITY", **changes):
        return self.acceptance(wait=True, reason=reason, objective_id="P02",
            **{"all_reversible_alternatives_exhausted": True,
               "recommended_default_reversible": False,
               "independent_science_tracks_exhausted": True, **changes})

    def three_reorientations(self):
        for i in range(3):
            self.two_acts(str(i))
            self.record("REORIENT", reason="synthetic distinct route", next_route="route-" + str(i))

    def science_terminal(self, claimed=None):
        tid = "MATH"
        self.task(tid, "FinitePGroups/SyntheticOnly.lean")
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
        if claimed is None:
            claimed = {"schema": "CURRENT_MATH_REVIEW_COMMITTED_L4_V1",
                       "reviewer_task_id": tid, "reviewer_run_id": "run-" + tid,
                       "snapshot_sha256": "b" * 64,
                       "asset_id": "SYNTHETIC-CONSUMER-ONLY"}
        eid = self.event({"math_review_committed_l4": claimed},
                         event_type="TASK_DONE", tid=tid)
        return row, eid, claimed

    def test_contract_and_exit_codes_separate_internal_reorientation(self):
        self.assertEqual(gate.ARC_CONTRACT, "ARC-HARNESS-SPEC V4.4")
        self.assertEqual(gate.FINAL_EXIT_CODES["STOP_LOSS_REORIENT"], 10)
        self.assertEqual(gate.FINAL_EXIT_CODES["WAIT_USER_DECISION"], 15)

    def test_migration_preserves_scientific_and_engineering_totals(self):
        self.two_acts()
        self.record("REORIENT", reason="prior route", next_route="older")
        before = dict(self.state())
        self.authorize()
        self.assertEqual([self.state()[k] for k in policy.GOVERNANCE_COUNTERS],
                         [before[k] for k in policy.GOVERNANCE_COUNTERS])
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")

    def test_migration_leaves_old_events_byte_identical(self):
        self.two_acts()
        before = list(self.conn.execute("SELECT event_id,payload FROM events ORDER BY event_id"))
        self.authorize()
        self.assertEqual(before, list(self.conn.execute(
            "SELECT event_id,payload FROM events WHERE event_id<=? ORDER BY event_id", (before[-1][0],))))

    def test_repeated_authorization_is_refused(self):
        self.authorize()
        with self.assertRaisesRegex(ValueError, "ALREADY_CONSUMED"):
            self.authorize()

    def test_wrong_route_is_refused(self):
        with self.assertRaisesRegex(ValueError, "BINDING_INVALID"):
            self.request("USER_DIRECTION", authorization_event_id=self.authorization(route="SILENT_RELAXATION"),
                         requirements_sha256=policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md"))

    def test_wrong_authorization_origin_is_refused(self):
        with self.assertRaisesRegex(ValueError, "BINDING_INVALID"):
            self.request("USER_DIRECTION", authorization_event_id=self.authorization(source="invented"),
                         requirements_sha256=policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md"))

    def test_source_hash_drift_is_refused(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_CHANGED"):
            self.request("USER_DIRECTION", authorization_event_id=self.authorization(), requirements_sha256="0" * 64)

    def test_downgrade_to_old_authority_is_refused(self):
        self.authorize()
        eid = prior_tests.Req066Tests.authorization(self)
        with self.assertRaisesRegex(ValueError, "DOWNGRADE_REFUSED"):
            self.request("USER_DIRECTION", authorization_event_id=eid,
                         requirements_sha256=policy._sha(self.root, "docs/requirements/USER_REQUIREMENTS.md"))

    def test_six_reorientations_do_not_create_count_only_wait(self):
        self.authorize()
        for i in range(6):
            self.two_acts(str(i))
            obs = policy.governance_observation(self.conn)
            self.assertEqual(policy.governance_decision(obs), "STOP_LOSS_REORIENT")
            decision = gate.assess(report(governance=obs), plan())
            self.assertEqual(decision["gate_final_exit_code"], 10)
            self.assertTrue(decision["voluntary_main_exit_forbidden"])
            self.record("REORIENT", reason="synthetic distinct route", next_route="route-" + str(i))
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 12)
        self.assertEqual(self.state()["consecutive_reorient_triggers"], 6)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")

    def test_gate_exposes_current_requirement(self):
        self.authorize()
        result = gate.assess(report(governance=policy.governance_observation(self.conn)), plan())
        self.assertEqual(result["execution_policy"]["requirement_id"], "REQ-FPG-067")
        self.assertEqual(result["execution_policy"]["authorized_route"], policy.REQ067_ROUTE)

    def test_unverified_governance_does_not_grant_reorientation(self):
        result = gate.normalize_decision({"decision": "STOP_LOSS_REORIENT", "governance": {}})
        self.assertEqual(result["decision"], "FAIL_CLOSED_STATE_CONFLICT")

    def test_only_four_wait_reasons_are_available(self):
        self.assertEqual(policy.REQ067_WAIT_REASONS, {
            "PROTECTED_SCIENCE_CHANGE_REQUIRED", "UNAUTHORIZED_IRREVERSIBLE_ACTION_REQUIRED",
            "PHYSICAL_INFEASIBILITY", "ALL_REVERSIBLE_ROUTES_EXHAUSTED"})

    def test_wait_requires_real_verifier_argument(self):
        self.authorize()
        eid, verified = self.wait_receipt()
        with self.assertRaisesRegex(ValueError, "REAL_ACCEPTANCE_REQUIRED"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid)

    def test_wait_rejects_reversible_default(self):
        self.authorize()
        eid, verified = self.wait_receipt(recommended_default_reversible=True)
        with self.assertRaisesRegex(ValueError, "REVERSIBLE_ALTERNATIVE_REMAINS"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=verified)

    def test_wait_rejects_unexhausted_alternatives(self):
        self.authorize()
        eid, verified = self.wait_receipt(all_reversible_alternatives_exhausted=False)
        with self.assertRaisesRegex(ValueError, "REVERSIBLE_ALTERNATIVE_REMAINS"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=verified)

    def test_exhaustion_wait_needs_three_reorientations(self):
        self.authorize()
        eid, verified = self.wait_receipt("ALL_REVERSIBLE_ROUTES_EXHAUSTED")
        with self.assertRaisesRegex(ValueError, "REORIENT_THRESHOLD"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=verified)

    def test_exhaustion_wait_requires_independent_science_exhaustion(self):
        self.authorize()
        self.three_reorientations()
        eid, verified = self.wait_receipt("ALL_REVERSIBLE_ROUTES_EXHAUSTED", independent_science_tracks_exhausted=False)
        with self.assertRaisesRegex(ValueError, "REVERSIBLE_ALTERNATIVE_REMAINS"):
            self.request("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=verified)

    def test_verified_exhaustion_wait_has_separate_exit_code(self):
        self.authorize()
        self.three_reorientations()
        eid, verified = self.wait_receipt("ALL_REVERSIBLE_ROUTES_EXHAUSTED")
        self.record("EVIDENCED_WAIT", acceptance_event_id=eid, verified_wait=verified)
        result = gate.assess(report(governance=policy.governance_observation(self.conn)), plan())
        self.assertEqual(result["decision"], "WAIT_USER_DECISION")
        self.assertEqual(result["gate_final_exit_code"], 15)

    def test_raw_task_done_does_not_reset_science(self):
        self.authorize()
        self.two_acts()
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)

    def test_real_performance_acceptance_preserves_science_counters(self):
        self.authorize()
        self.two_acts()
        before = [self.state()[k] for k in policy.GOVERNANCE_COUNTERS]
        digest = "a" * 64
        eid = self.event({"evidence_sha256": digest}, event_type="PERF_ACCEPTED")
        value = policy.prepare_governance_event(self.conn,
            {"kind": policy.GOVERNANCE_KIND, "action": "VERIFIED_PERFORMANCE", "acceptance_event_id": eid},
            "G5", "run-G5", root=self.root, verified_performance={"event_id": eid, "evidence_sha256": digest})
        self.append(value)
        self.assertEqual([self.state()[k] for k in policy.GOVERNANCE_COUNTERS], before)

    def test_real_architecture_acceptance_preserves_science_counters(self):
        self.authorize()
        self.two_acts()
        before = [self.state()[k] for k in policy.GOVERNANCE_COUNTERS]
        eid, verified = self.acceptance(milestone="MAIN_BOTTLENECK_ACCELERATION")
        self.record("VERIFIED_ARCHITECTURE", acceptance_event_id=eid, verified_architecture=verified)
        self.assertEqual([self.state()[k] for k in policy.GOVERNANCE_COUNTERS], before)

    def test_counter_reset_rejects_forged_done_link(self):
        self.authorize()
        self.two_acts()
        row, eid, claimed = self.science_terminal()
        with patch("math_review_intake.validate_finish", return_value=None), self.assertRaisesRegex(ValueError, "REAL_L4_BINDING_INVALID"):
            policy.governance_completed_act(self.conn, row, eid, root=self.root)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)

    def test_counter_reset_rejects_different_l4_result(self):
        self.authorize()
        self.two_acts()
        row, eid, claimed = self.science_terminal()
        with patch("math_review_intake.validate_finish", return_value={**claimed, "asset_id": "OTHER"}), self.assertRaisesRegex(ValueError, "REAL_L4_BINDING_INVALID"):
            policy.governance_completed_act(self.conn, row, eid, root=self.root)

    def test_verified_l4_consumer_resets_once_without_new_proof_claim(self):
        self.authorize()
        self.two_acts()
        row, eid, claimed = self.science_terminal()
        with patch("math_review_intake.validate_finish", return_value=claimed):
            value = policy.governance_completed_act(self.conn, row, eid, root=self.root)
        self.append(value, "MATH")
        self.assertTrue(value["scientific_progress_verified"])
        self.assertEqual(value["scientific_evidence_status"], "VERIFIED")
        self.assertTrue(all(self.state()[k] == 0 for k in policy.GOVERNANCE_COUNTERS))
        with self.assertRaisesRegex(ValueError, "BEFORE_BASELINE_OR_PROGRESS|REPLAY"):
            policy.governance_completed_act(self.conn, row, eid, root=self.root)

    def test_thin_claude_pointer_is_accepted(self):
        (self.root / "AGENTS.md").write_text("Main authority\n", encoding="utf-8")
        (self.root / "CLAUDE.md").write_text("Read [AGENTS.md](AGENTS.md).\n", encoding="utf-8")
        self.assertTrue(canonical._agents_claude_pointer_contract(self.root))

    def test_same_science_snapshot_cannot_reset_through_a_new_done_event(self):
        self.authorize()
        self.two_acts()
        row, eid, claimed = self.science_terminal()
        with patch("math_review_intake.validate_finish", return_value=claimed):
            value = policy.governance_completed_act(self.conn, row, eid, root=self.root)
        self.append(value, "MATH")
        later = self.event({"math_review_committed_l4": claimed}, event_type="TASK_DONE", tid="MATH")
        with patch("math_review_intake.validate_finish", return_value=claimed), self.assertRaisesRegex(ValueError, "SCIENCE_ACCEPTANCE_REPLAY"):
            policy.governance_completed_act(self.conn, row, later, root=self.root)

    def test_copied_claude_contract_is_rejected(self):
        text = "[AGENTS.md](AGENTS.md)\n"
        (self.root / "AGENTS.md").write_text(text, encoding="utf-8")
        (self.root / "CLAUDE.md").write_text(text, encoding="utf-8")
        self.assertFalse(canonical._agents_claude_pointer_contract(self.root))

    def test_duplicate_claude_authority_pointer_is_rejected(self):
        (self.root / "AGENTS.md").write_text("Main authority\n", encoding="utf-8")
        (self.root / "CLAUDE.md").write_text("[A](AGENTS.md) and [A](AGENTS.md)\n", encoding="utf-8")
        self.assertFalse(canonical._agents_claude_pointer_contract(self.root))


if __name__ == "__main__":
    unittest.main()
