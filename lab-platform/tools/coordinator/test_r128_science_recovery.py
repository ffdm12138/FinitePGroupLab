"""Read-only R128 planning and recovery through real signed fixture transactions."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

import main_turn_gate as gate
import resume_readiness as resume
import stage_policy
import test_p02_science_r128 as science_fixture


class ScienceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fx = science_fixture.ScienceAdmissionTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.science = self.fx.tid

    def plan(self):
        rc, output = self.fx.command(["plan"])
        self.assertEqual(rc, 0, output)
        return gate.parse_plan(output)

    def maintenance(self, number):
        fx = self.fx
        slug = f"recovery-{number}"
        fx.tid = "TASK-FRONTIER-20261123-R122-P02-" + slug.upper()
        fx.txid = "TX-R122-P02-" + slug.upper() + "-01"
        directory = "work/session/R122/" + slug + "/"
        fx.write(stage_policy.PERF_PLAN, "REQ-FPG-041")
        fx.card_data = fx.card(fx.tid, lane="verification", cls="INTEGRATION",
            value_ref=stage_policy.PERF_PLAN, target="Inspect one bounded maintenance result",
            write_set=[directory], expected_artifact=directory+"result.json")
        fx.commit()
        return fx.tid

    def test_signed_science_precedes_newer_maintenance_before_limit(self):
        self.fx.commit()
        maintenance = [self.maintenance(i) for i in range(6)]
        plan = self.plan()
        self.assertEqual(plan["DIRECTION_MODE"], resume.P02_DIRECTION)
        self.assertEqual(plan["PERFORMANCE_GATE"], stage_policy.PERF_UNPAID)
        self.assertEqual(plan["GLOBAL_CLAIMABLE_READY_SHOWN"], "5")
        self.assertEqual(plan["SELECTED_FRONTIER"], self.science)
        self.assertEqual(plan["ALTERNATIVES"].split(","), maintenance[::-1][:4])
        report = resume.inspect(self.fx.root, self.fx.db)
        self.assertEqual(report["ready_preview_not_claimability"][0], self.science)
        self.assertEqual(gate.assess(report, plan)["decision"], "CONTINUE_REQUIRED")
        # Rehash of the signed proof source still applies, even to the first SQL row.
        self.fx.source.write_text("changed route source", encoding="utf-8")
        self.assertEqual(self.plan()["SELECTED_FRONTIER"], maintenance[-1])
        self.assertNotIn(self.science, resume.inspect(self.fx.root, self.fx.db)["ready_preview_not_claimability"])

    def test_interleaved_signed_cards_keep_both_proofs_before_maintenance(self):
        original = dict(self.fx.card_data)
        self.fx.commit()
        older = self.maintenance(1)
        second = self.science.replace("-ADMISSION", "-NEXT-LEMMA")
        directory = "work/session/R12-20261119/r128-next-lemma/"
        self.fx.tid, self.fx.txid = second, "TX-R122-P02-R128-RESEARCH-NEXT-LEMMA-01"
        self.fx.card_data = dict(original, task_id=second, route_key=second, novelty_key=second,
                                 expected_artifact=directory + "result.json",
                                 write_set=[directory, "work/resume/" + second + ".md"])
        self.fx.commit()
        newer = self.maintenance(2)
        plan = self.plan()
        self.assertEqual(plan["SELECTED_FRONTIER"], second)
        self.assertEqual(plan["ALTERNATIVES"].split(","), [self.science, newer, older])

    def test_empty_science_queue_and_snapshot_mismatch(self):
        report = resume.inspect(self.fx.root, self.fx.db)
        plan = self.plan()
        decision = gate.assess(report, plan)
        self.assertEqual(decision["continuation_path"], "ADMIT_EVIDENCE_BACKED_P02_TASK")
        instructions = " ".join(decision["official_main_successor_protocol"])
        self.assertIn("registered proof route", instructions)
        self.assertIn("CREATE_FOLLOWUP_TASK", instructions)
        self.assertFalse(decision["proof_or_performance_accepted_by_this_gate"])
        self.assertIn("Track unpaid performance independently", " ".join(report["ordered_next_actions"]))
        self.assertEqual(gate.assess(report, dict(plan, DIRECTION_MODE="PERFORMANCE_FIRST"))["decision"],
                         "FAIL_CLOSED_STATE_CONFLICT")

    def test_science_handoff_uses_scientific_successor_text(self):
        report = resume.inspect(self.fx.root, self.fx.db)
        report["task_counts"] = {"RUNNING": 1}
        # Explicit current-owner classification is needed; raw RUNNING alone
        # is no longer evidence of an active owner or native computation.
        report["inflight_tasks"] = [{
            "task_id": self.science, "state": "RUNNING", "owner_run_id": "run-current",
            "classification": "OWNER_LEASE_CURRENT", "current_owner_lease_ids": ["LEASE-CURRENT"],
        }]
        decision = gate.assess(report, self.plan())
        self.assertEqual(decision["decision"], "MONITOR_OR_RECOVER")
        with patch.object(gate, "audit", return_value=decision), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main(["--gate-handoff", "--json"]), 10)
        result = json.loads(out.getvalue())
        self.assertEqual(result["decision"], "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER")
        self.assertEqual(result["legacy_decision"], "HANDOFF_GAP_BEFORE_CLOSEOUT")
        self.assertIn("original P02 proof obligation", " ".join(result["official_main_successor_protocol"]))


if __name__ == "__main__":
    unittest.main()
