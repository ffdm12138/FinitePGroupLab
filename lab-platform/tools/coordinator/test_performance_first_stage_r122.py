"""REQ-FPG-041 production entry points with an isolated Main ledger and journal."""
import transaction_validation
import copy
import json
from unittest import mock

import resume_readiness
import stage_policy
import tasks
import transactions
from test_stage_policy import StageFixture


class PerformanceFirstTests(StageFixture):
    def setUp(self):
        super().setUp()
        # Only the prior, independent ARCH7 gate is supplied by the fixture.
        patch = mock.patch.object(stage_policy, "validated_stage_authority",
                                  return_value={"event_id": 57611})
        patch.start()
        self.addCleanup(patch.stop)
        self.write(stage_policy.PERF_PLAN, "REQ-FPG-041")
        self.tid = "TASK-FRONTIER-20261122-R122-P02-FIXTURE-MAINTENANCE"
        self.txid = "TX-R122-P02-FIXTURE-MAINTENANCE-01"
        self.card_data = self.card(
            self.tid, lane="verification", cls="INTEGRATION", build_class="NONE",
            value_ref=stage_policy.PERF_PLAN,
            target="Confirm the scoped maintenance planner",
            write_set=["tools/coordinator/stage_policy.py", "work/session/R122/fixture/"],
            expected_artifact="work/session/R122/fixture/result.json",
        )

    def commit(self):
        ops = self.tx(self.card_data)["operations"]
        base = ["transaction", "--actor", "main"]
        args = ["--transaction-id", self.txid]
        rc, out = self.command(base + ["create", *args, "--task-id", self.tid,
            "--operations", json.dumps(ops),
            "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"])])
        self.assertEqual(rc, 0, out)
        for action in ("validate", "apply"):
            rc, out = self.command(base + [action, *args])
            self.assertEqual(rc, 0, out)
        tasks.sync_jsonl(self.conn, self.root / "docs/dispatch/tasks.jsonl")
        return self.row(self.tid)

    def test_committed_maintenance_selectable_while_proof_refused_by_claim_and_start(self):
        row = self.commit()
        self.assertEqual(stage_policy.preflight_error(self.conn, self.root, row), "")
        self.assertIn(self.tid, stage_policy.dispatch_task_ids(self.conn, self.root))
        math = self.add(self.card("TASK-FRONTIER-R122-P02-FORMALIZE", lane="verification",
                                  cls="INTEGRATION", write_set=["FinitePGroups/New.lean"]))
        rc, out = self.command(["claim", "--actor", "main", "--task", math])
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(self.row(math)["state"], "READY")
        check = tasks.claim_preflight(self.conn, self.row(math), self.root)
        self.assertEqual(check.code, "STAGE_POLICY")
        self.assertIn(stage_policy.PERF_UNPAID, check.reason)
        self.conn.execute("UPDATE tasks SET state='CLAIMED',owner_run_id='RUN-OLD',heartbeat=? WHERE task_id=?",
                          (tasks.now_iso(), math))
        rc, out = self.command(["start", math, "--actor", "main", "--run-id", "RUN-OLD"])
        self.assertNotEqual(rc, 0, out)
        self.assertIn(stage_policy.PERF_UNPAID, out)

    def test_forged_marks_missing_plan_and_stale_context_never_grant_dispatch(self):
        tid = self.add(self.card_data)
        row = self.row(tid)
        self.assertIn(stage_policy.PERF_UNPAID, stage_policy.preflight_error(self.conn,self.root,row))
        self.assertNotIn(tid, stage_policy.dispatch_task_ids(self.conn,self.root))
        math = self.add(self.card("TASK-FRONTIER-R122-P02-MATH", lane="frontier", cls="PROOF"))
        self.conn.execute("INSERT INTO events(ts,event_type,payload) VALUES(?,?,?)",
                          (tasks.now_iso(), "PERF-ACCEPTED", '{"accepted":true}'))
        (self.root / stage_policy.PERF_PLAN).unlink()
        self.assertIn(stage_policy.PERF_UNPAID,
                      stage_policy.preflight_error(self.conn,self.root,self.row(math)))
        rc, out = self.command(["plan"])
        self.assertEqual(rc, 0, out)
        self.assertIn("FRONTIER_ACTIONABLE=FALSE", out)
        self.assertNotIn("SELECTED_FRONTIER=" + math, out)
        report = resume_readiness.inspect(self.root, self.db)
        self.assertEqual(report["performance_gate"], stage_policy.PERF_UNPAID)
        self.assertEqual(report["ready_in_stage_preview_only"], 0)
        self.assertFalse(report["p02_full_domain_certified"])

    def test_verified_producer_must_bind_the_same_main_event_before_math_dispatch(self):
        math = self.add(self.card("TASK-FRONTIER-R122-P02-ALL", lane="frontier", cls="PROOF"))
        digest = "4" * 64
        event = self.conn.execute("INSERT INTO events(ts,event_type,payload) VALUES(?,?,?)",
            (tasks.now_iso(), "PERF_ACCEPTED", json.dumps({"evidence_sha256": digest}))).lastrowid
        self.assertIn(stage_policy.PERF_UNPAID,
                      stage_policy.preflight_error(self.conn,self.root,self.row(math)))
        for candidate, expected in (({"event_id": event + 1, "evidence_sha256": digest}, False),
                                    ({"event_id": event, "evidence_sha256": "3" * 64}, False),
                                    ({"event_id": event, "evidence_sha256": digest}, True)):
            with self.subTest(candidate=candidate), mock.patch.object(
                    stage_policy, "_verified_performance_candidate", return_value=candidate):
                self.assertEqual(stage_policy.preflight_error(self.conn,self.root,self.row(math)) == "", expected)
                self.assertEqual(stage_policy.current_stage(self.conn,self.root).stage, stage_policy.STAGE_B)

    def test_new_math_scope_and_scoped_certificate_tamper_refused(self):
        for bad in ("FinitePGroups/X.lean", ".lake/build/X.olean", "work/session/R122/main/",
                    "tools/coordinator/", "tools/coordinator/../outside.py"):
            altered = copy.deepcopy(self.card_data)
            altered["write_set"].append(bad)
            self.assertTrue(transaction_validation.followup_task_stage_errors(
                self.conn, self.root, self.tx(altered)["operations"]), bad)
        row = self.commit()
        mutated = dict(row)
        mutated["target"] = "new target on an old signed card"
        self.assertIn(stage_policy.PERF_UNPAID, stage_policy.preflight_error(self.conn,self.root,mutated))
        path = self.root / "work/transactions" / (self.txid + ".json")
        tx = json.loads(path.read_text("utf-8"))
        tx["operations"][0]["record"]["target"] = mutated["target"]
        self.write(str(path.relative_to(self.root)),tx)
        self.assertIn(stage_policy.PERF_UNPAID, stage_policy.preflight_error(self.conn,self.root,mutated))


if __name__ == "__main__":
    import unittest
    unittest.main()
