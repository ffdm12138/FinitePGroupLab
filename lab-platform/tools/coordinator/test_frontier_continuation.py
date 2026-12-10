"""Negative-result to real Main admission/dispatch and scoped stop regressions."""
import json
from pathlib import Path
from unittest import mock
import unittest

import frontier_continuation as fc
import frontier_planning as planning
import agent_bridge as bridge
import antigravity_stop_gate as stop_gate
import tasks
import test_open_frontier as fixtures


class FrontierContinuationTests(fixtures.FrontierFixture):
    def setUp(self):
        super().setUp()
        self.uri_root = Path(self.tmp.name)
        self.assertTrue(self.uri_root.samefile(self.root))
    def negative_source(self):
        source=self.admit(self.card())
        self.set_state("TASK-SOURCE","DONE")
        self.findings(self.finding())
        return source

    def test_negative_finding_exact_successor_admitted_once_then_dispatchable(self):
        self.negative_source()
        first=planning.continuation_snapshot(self.uri_root)
        self.assertTrue(first["actionable"],first)
        self.assertEqual(first["eligible_task_ids"],[])
        self.assertEqual(len(first["successors"]),1)
        plan=first["successors"][0]
        self.assertFalse(plan["usable_proof"])
        self.assertEqual(plan["source_verdict"],"CE")
        self.assertEqual(plan,planning.continuation_snapshot(self.uri_root)["successors"][0])
        before=self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        self.assertEqual(before,1)  # generation has not fabricated READY
        for argv in plan["main_steps"]:
            self.command(argv[1:])
        after=planning.continuation_snapshot(self.uri_root)
        self.assertEqual(after["successors"],[],after)
        self.assertIn(plan["task_id"],after["eligible_task_ids"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0],2)
        self.assertEqual(self.row("TASK-SOURCE")["state"],"DONE")
        self.assertEqual(self.row(plan["task_id"])["state"],"READY")

    def test_policy_hash_precondition_rejects_stale_plan(self):
        self.negative_source()
        plan=planning.continuation_snapshot(self.uri_root)["successors"][0]
        self.command(plan["main_steps"][0][1:])
        self.command(plan["main_steps"][1][1:])
        self.write("config/coordinator.toml",fixtures.CONFIG+"# changed policy identity\n")
        from main_cli import build_parser
        args=build_parser().parse_args(plan["main_steps"][2][1:])
        args.root,args.db=str(self.root),str(self.db);args._control_plane="main"
        import contextlib,io
        capture=io.StringIO()
        with contextlib.redirect_stdout(capture),contextlib.redirect_stderr(capture):
            rc=args.func(args)
        self.assertNotEqual(rc,0)
        self.assertIn("PRECONDITION",capture.getvalue())
        self.assertIsNone(self.row(plan["task_id"]))

    def test_successor_has_bounded_source_reads_without_credentials(self):
        card=self.card()
        card["read_set"] += ["FinitePGroups", "article", ".", "work",
                              "work/session/FRONTIER-20261106-R2/evidence",
                              ".coord","../outside",".git",
                              ".lake/packages/mathlib/Mathlib/GroupTheory",
                              "Research/Handoffs/exact-source.md"]
        self.admit(card);self.set_state("TASK-SOURCE","DONE");self.findings(self.finding())
        plan=planning.continuation_snapshot(self.uri_root)["successors"][0]
        reads=plan["operations"][0]["record"]["read_set"]
        self.assertIn("FinitePGroups/Source.lean",reads)
        self.assertIn("FinitePGroups",reads)
        self.assertIn("article",reads)
        self.assertNotIn(".",reads)
        self.assertNotIn("work",reads)
        self.assertIn(".lake/packages/mathlib/Mathlib/GroupTheory",reads)
        self.assertIn("Research/Handoffs/exact-source.md",reads)
        self.assertFalse(any("evidence" in p or p.startswith(".coord") or p.startswith(".git")
                             or ".." in p for p in reads))

    def test_invalidated_route_without_question_has_bounded_review_successor(self):
        self.admit(self.card());self.set_state("TASK-SOURCE","DONE")
        self.findings(self.finding(questions=[]))
        plan=planning.continuation_snapshot(self.uri_root)["successors"][0]
        self.assertEqual(plan["question"]["kind"],"INVALIDATED_ROUTE_REVIEW")
        self.assertFalse(plan["usable_proof"])

    def test_unrelated_historical_findings_are_not_resurrected(self):
        self.admit(self.card());self.set_state("TASK-SOURCE","DONE")
        self.findings(self.finding(task="UNRELATED-OLD-TASK"))
        snap=planning.continuation_snapshot(self.uri_root)
        self.assertEqual(snap["successors"],[])
        self.assertFalse(snap["actionable"])

    def test_scoped_blocked_bridge_continues_with_exact_main_transaction(self):
        self.negative_source()
        result=bridge.evaluate_event(
            "generic",{"event":"Stop","session_id":"research"},root=self.uri_root,
            state_file=self.root/".coord/test-bridge.json",
            completion={"status":"BLOCKED_ONLY","completion_scope":"LIT-FOLLOWUP-v1",
                        "current_executable_frontier":[],"stall_signature":"same"},
            runtime={"ready_tasks":0,"live_tasks":0,"queued_builds":0})
        self.assertEqual(result["decision"],"CONTINUE",result)
        self.assertIn("main_steps",result["snapshot"]["research_continuation"]["successors"][0])
        self.assertIn("policy/hash-bound",result["reason"])

    def test_scoped_complete_does_not_stop_open_authorized_research(self):
        self.negative_source()
        with mock.patch.object(stop_gate,"run_completion_check",return_value={
            "status":"COMPLETE","completion_scope":"LIT-FOLLOWUP-v1"}):
            result=stop_gate.evaluate_stop({"terminationReason":"model_stop"},root=self.uri_root,
                                          state_file=self.root/".coord/stop-test.json")
        self.assertEqual(result["decision"],"continue")
        self.assertEqual(result["continuation_state"],"CONTINUE")
        self.assertTrue(result["main_continuation"]["successors"])

    def test_empty_ready_with_explicit_unresolved_blocker_is_not_global_done(self):
        self.admit(self.card());self.set_state("TASK-SOURCE","BLOCKED","MATHEMATICAL_GAP")
        result=bridge.evaluate_event(
            "generic",{"event":"Stop"},root=self.uri_root,state_file=self.root/".coord/test-bridge.json",
            completion={"status":"BLOCKED_ONLY","current_executable_frontier":[]},
            runtime={"ready_tasks":0,"live_tasks":0,"queued_builds":0})
        self.assertEqual(result["decision"],"WAIT_EXTERNAL",result)
        self.assertIn("does not establish",result["reason"])

    def test_findings_changed_invalidate_exact_successor_reference(self):
        self.negative_source()
        plan=planning.continuation_snapshot(self.uri_root)["successors"][0]
        for argv in plan["main_steps"]:
            self.command(argv[1:])
        altered=self.finding();altered["assumptions"].append("additional premise")
        self.findings(altered)
        pf=tasks.claim_preflight(self.conn,self.row(plan["task_id"]),self.root)
        self.assertFalse(pf.ok)
        self.assertIn("FINDING_SOURCE_CHANGED",pf.reason)

    def test_stale_source_marker_does_not_block_independent_admitted_task(self):
        self.negative_source()
        plan=planning.continuation_snapshot(self.uri_root)["successors"][0]
        for argv in plan["main_steps"]:
            self.command(argv[1:])
        self.admit(self.card("INDEPENDENT"))
        changed=self.finding();changed["assumptions"].append("new condition")
        self.findings(changed)
        snap=planning.continuation_snapshot(self.uri_root)
        self.assertFalse(snap["errors"],snap)
        self.assertIn("TASK-INDEPENDENT",snap["eligible_task_ids"])
        self.assertNotIn(plan["task_id"],snap["eligible_task_ids"])
        self.assertTrue(any(x["task_id"]==plan["task_id"] for x in snap["quarantined"]))

    def test_formal_policy_journal_activates_existing_r2_findings_without_dummy_card(self):
        import argparse,contextlib,io
        import policy_update as pu
        from core import now_iso
        source=self.card()
        source.pop("open_frontier")
        prefix=["transaction","--actor","main"]
        self.command(prefix+["create","--transaction-id","TX-UNMARKED-SOURCE",
            "--task-id","MAIN-TEST","--expected-writes",json.dumps([fc.TASKS_REL]),
            "--operations",json.dumps([{"op":"CREATE_FOLLOWUP_TASK","record":source}])])
        self.command(prefix+["validate","--transaction-id","TX-UNMARKED-SOURCE"])
        self.command(prefix+["apply","--transaction-id","TX-UNMARKED-SOURCE"])
        self.sync();self.set_state("TASK-SOURCE","DONE");self.findings(self.finding())
        self.assertEqual(planning.continuation_snapshot(self.uri_root)["successors"],[])
        self.write("config/coordinator.toml",fixtures.CONFIG.replace(
            "NEW_THEOREM_EXPLORATION=true","NEW_THEOREM_EXPLORATION=false").replace(
            "NEW_RESEARCH_FRONTIER_ADVANCE=true","NEW_RESEARCH_FRONTIER_ADVANCE=false"))
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,task_class,write_set,"
            "read_set,owner_role,target,jsonl_raw) VALUES('OWNER','RUNNING','RUN-OWNER',"
            "'ARCHITECTURE_POLICY',?,'[]','MAIN_INLINE','policy',?)",
            (json.dumps([pu.POLICY_REL]), json.dumps({"target":"policy"})))
        self.conn.execute("INSERT INTO leases VALUES(?,?,?,?,?)",
                          (pu.POLICY_REL,"OWNER","RUN-OWNER",1,now_iso()))
        request={"schema":pu.REQUEST_SCHEMA,"transaction_id":"POLICY-ACTIVATE",
                 "task_id":"OWNER","run_id":"RUN-OWNER","reason":"Synthetic explicit R2 activation",
                 "expected_policy_sha256":pu.policy_sha256(self.root),
                 "expected_values":{k:False for k in pu.ALLOWLIST},
                 "updates":{k:True for k in pu.ALLOWLIST},
                 "authority":{"path":"THUNDER_GOAL_6PRO_R2_20261106.md",
                    "sha256":fc._file_hash(self.root/"THUNDER_GOAL_6PRO_R2_20261106.md")}}
        file=self.write("work/policy-request.json",request)
        args=argparse.Namespace(root=str(self.uri_root),db=str(self.uri_root/".coord/state.sqlite"),actor="main",
            _control_plane="main",policy_action="prepare",request_file="work/policy-request.json",
            request_sha256=fc._file_hash(file))
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pu.cmd_policy_update(args),0)
            args.policy_action="apply";args.transaction_id="POLICY-ACTIVATE"
            args.expected_sha256=pu.policy_sha256(self.root)
            with mock.patch.object(pu,"_regenerate",return_value="synthetic projection"):
                self.assertEqual(pu.cmd_policy_update(args),0)
        active=planning.continuation_snapshot(self.uri_root)
        self.assertTrue(active["scope_activations"],active)
        self.assertEqual(len(active["successors"]),1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM tasks WHERE task_id LIKE 'TASK-OF-%'").fetchone()[0],0)
        pending=self.write(str(pu.PENDING_REL),{"schema":pu.SCHEMA,"transaction_id":"POLICY-ACTIVATE"})
        self.assertEqual(fc.policy_scope_authorities(self.root),{})
        pending.unlink()
        self.assertTrue(fc.policy_scope_authorities(self.root))
        args.policy_action="rollback";args.expected_sha256=pu.policy_sha256(self.root)
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pu.cmd_policy_update(args),0)
        self.assertEqual(fc.policy_scope_authorities(self.root),{})

    def test_generated_json_expected_writes_survives_actual_cli_argument_transport(self):
        import subprocess,sys
        from pathlib import Path
        self.negative_source()
        step=planning.continuation_snapshot(self.uri_root)["successors"][0]["main_steps"][0]
        code=("import sys,json;sys.path.insert(0,sys.argv.pop(1));"
              "from main_cli import build_parser;"
              "a=build_parser().parse_args(sys.argv[1:]);"
              "print(json.dumps(json.loads(a.expected_writes)))")
        proc=subprocess.run([sys.executable,"-c",code,str(Path(tasks.__file__).parent),*step[1:]],
                            cwd=self.root,capture_output=True,text=True,encoding="utf-8",check=False)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(json.loads(proc.stdout),[fc.TASKS_REL])

    def test_stale_ledger_plan_replans_without_duplicate_task_or_transaction_collision(self):
        from main_cli import build_parser
        import contextlib,io
        self.negative_source()
        old=planning.continuation_snapshot(self.uri_root)["successors"][0]
        self.command(old["main_steps"][0][1:])
        self.command(old["main_steps"][1][1:])
        self.admit(self.card("UNRELATED"))
        args=build_parser().parse_args(old["main_steps"][2][1:])
        args.root,args.db=str(self.root),str(self.db);args._control_plane="main"
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(args.func(args),0)
        new=planning.continuation_snapshot(self.uri_root)["successors"][0]
        self.assertEqual(new["task_id"],old["task_id"])
        self.assertNotEqual(new["transaction_id"],old["transaction_id"])
        for argv in new["main_steps"]:
            self.command(argv[1:])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM tasks WHERE task_id=?",
                                          (new["task_id"],)).fetchone()[0],1)
        self.assertEqual(planning.continuation_snapshot(self.uri_root)["successors"],[])

    def test_explicit_user_stop_still_wins(self):
        self.negative_source()
        self.write("campaign/STOP","stop")
        result=bridge.evaluate_event("generic",{"event":"Stop"},root=self.uri_root,
            state_file=self.root/".coord/test-bridge.json",
            completion={"status":"BLOCKED_ONLY","current_executable_frontier":[]})
        self.assertEqual(result["decision"],"STOP")


if __name__=="__main__":
    unittest.main()
