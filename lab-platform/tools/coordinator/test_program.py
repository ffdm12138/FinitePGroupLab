"""Synthetic tests for literature-program scope and fail-closed integration.

All writes use temporary roots. Fake base evidence is used only in pure
composition tests, never installed in the real repository or represented as a
mathematical verification. No Lean/model/server process is launched.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import program as pg
import program_completion as pc
import tasks as taskplane
import stage_policy


def manifest_fixture() -> dict:
    targets = []
    for tid in ("LF00", "LF01", "LF02", "LF03"):
        targets.append(dict(target_id=tid, claim_id="LIT-" + tid, title=tid, statement="Exact fixture statement " + tid,
            parameter_domain="finite p-group; explicit prime and finite hypotheses", source_url="https://example.org/"+tid,
            source_version="fixture-v1", theorem_locator="Theorem 1", statement_track="SOURCE_LITERAL",
            first_unpaid_obligation="actual proof", tier="ACTIVE", source_stage="STATEMENT_VERIFIED",
            publication_status="PUBLISHED", dependencies=[], acceptance_asset="BASE-"+tid))
    task = dict(task_id="TASK-LF-ENV-CHECK", target_id="INFRA", kind="ENVIRONMENT", phase="P0",
        work_package="environment", objective="Inspect exact dependency tree", deliverable="bounded diagnostic",
        acceptance_condition="Real diagnostic evidence", negative_check="Reject missing dependency",
        on_failure="Record precise blocker", next_action="source intake", worker_profile="BOUNDED_ENGINEERING",
        scope_id="LIT-FOLLOWUP-v1", read_set=["lean-toolchain"], write_set=["work/program-results/TASK-LF-ENV-CHECK.json"],
        depends_on=[], validation_steps=["Compare locked and actual dependency identity"], priority=1, admission="ENABLED")
    return dict(schema=pg.SCHEMA, program_id=pg.PROGRAM_ID, active_scope="LIT-FOLLOWUP-v1",
        scopes={"LIT-FOLLOWUP-v1":["LF00","LF01","LF02","LF03"]}, targets=targets, tasks=[task])


def claims_fixture(m: dict) -> dict:
    return {t["claim_id"]: dict(claim_id=t["claim_id"], literature_status="EXACT_KNOWN", novelty_status="KNOWN_NO_NOVELTY",
        normalized_claim=t["statement"], equivalent_forms=[t["statement"]], standard_keywords=["p-group"],
        parameter_domain=t["parameter_domain"], project_targets=[t["target_id"]], parameter_map="Explicit fixture map",
        difference_statement="No novelty claim", next_action="FORMALIZE", last_checked_at="2026-10-29T00:00:00Z",
        proof_route="source-statement-proof-kernel-semantic-export", evidence_grade="PRIMARY_STATEMENT",
        closest_sources=[{"url":t["source_url"],"title":t["title"]}], theorem_locator=t["theorem_locator"],
        provenance_stage="STATEMENT_VERIFIED", program_contract_sha256=pg.digest(pg.target_contract(t))) for t in m["targets"]}


def fake_accepted_report(m: dict) -> dict:
    return {"assets":{t["acceptance_asset"]:{"contract":{"program_binding":{"target_id":t["target_id"],
        "target_contract_sha256":pg.digest(pg.target_contract(t))},"statement_track":t["statement_track"]},
        "current_evidence":{"status":"EVIDENCE_VALID","reasons":[]},"export_ready":True,
        "snapshot":{"snapshot_sha256":"a"*64}} for t in m["targets"]}}


class ProgramTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="finite-p-program-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.m = manifest_fixture()
        self.write(pg.PROGRAM_PATH, self.m)
        self.write("campaign/CURRENT_GOAL.md", "Goal: **LITERATURE_REPRODUCTION**\nScope version: **LIT-FOLLOWUP-v1**\n")
        self.write("docs/dispatch/tasks.jsonl", "")

    def write(self, name, value):
        p = self.root/name; p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value if isinstance(value,str) else json.dumps(value), encoding="utf-8")
        return p

    def rejected(self, mutate, code):
        m=copy.deepcopy(self.m); mutate(m)
        with self.assertRaisesRegex(pg.ProgramError, code): pg.validate_manifest(m,self.root)

    def test_dynamic_batch_respects_read_write_conflicts_without_lane_quotas(self):
        rows = [
            dict(task_id="a", read_set="[]", write_set='["FinitePGroups/A.lean"]'),
            dict(task_id="b", read_set='["FinitePGroups/A.lean"]', write_set='["work/B"]'),
            dict(task_id="c", read_set="[]", write_set='["FinitePGroups/C.lean"]'),
            dict(task_id="d", read_set="[]", write_set='["FinitePGroups/C.lean"]'),
            dict(task_id="e", read_set="[]", write_set='["work/E"]'),
        ]
        self.assertEqual([r["task_id"] for r in taskplane.choose_scope_disjoint_rows(rows, 10)], ["a", "c", "e"])
        self.assertEqual([r["task_id"] for r in taskplane.choose_scope_disjoint_rows(rows, 2)], ["a", "c"])
        self.assertEqual(taskplane.choose_scope_disjoint_rows(rows, 0), [])

    def test_valid_manifest(self): self.assertEqual(pg.load_manifest(self.root)["active_scope"],"LIT-FOLLOWUP-v1")
    def test_empty_targets(self): self.rejected(lambda m:m.update(targets=[]),"EMPTY_TARGETS")
    def test_empty_scope(self): self.rejected(lambda m:m["scopes"].update({"LIT-FOLLOWUP-v1":[]}),"EMPTY")
    def test_scope_cannot_shrink(self): self.rejected(lambda m:m["scopes"]["LIT-FOLLOWUP-v1"].pop(),"FROZEN_SCOPE_CHANGED")
    def test_scope_unknown_version(self): self.rejected(lambda m:m["scopes"].update({"FAKE":["LF00"]}),"UNAUTHORIZED_SCOPE_VERSION")
    def test_required_watch_refused(self): self.rejected(lambda m:m["targets"][0].update(tier="WATCH"),"UNQUALIFIED_REQUIRED")
    def test_required_abstract_refused(self): self.rejected(lambda m:m["targets"][0].update(source_stage="SOURCE_FOUND"),"UNQUALIFIED_REQUIRED")
    def test_duplicate_target(self): self.rejected(lambda m:m["targets"].append(m["targets"][0]),"BAD_OR_DUPLICATE_TARGET")
    def test_duplicate_task(self): self.rejected(lambda m:m["tasks"].append(m["tasks"][0]),"BAD_OR_DUPLICATE_TASK")
    def test_cycle(self): self.rejected(lambda m:m["tasks"][0].update(depends_on=[m["tasks"][0]["task_id"]]),"TASK_CYCLE")
    def test_missing_dependency(self): self.rejected(lambda m:m["tasks"][0].update(depends_on=["TASK-LF-ABSENT"]),"UNKNOWN_TASK_DEPENDENCY")
    def test_path_escape(self): self.rejected(lambda m:m["tasks"][0].update(read_set=["../secrets"]),"PATH_ESCAPE")
    def test_absolute_path(self): self.rejected(lambda m:m["tasks"][0].update(read_set=["C:/secret"]),"BAD_PATH")
    def test_worker_shared_write_refused(self): self.rejected(lambda m:m["tasks"][0].update(write_set=["docs/registry/theorems.jsonl"]),"WORKER_SHARED_WRITE")
    def test_proof_requires_spec(self): self.rejected(lambda m:m["tasks"][0].update(kind="PROOF"),"PROOF_SPEC_REQUIRED")
    def test_no_db_created_by_read(self): self.assertEqual(pg.runtime_tasks(self.root),{}); self.assertFalse((self.root/'.coord').exists())
    def test_active_goal(self): self.assertTrue(pg.active_program(self.root))
    def test_legacy_goal(self): self.write('campaign/CURRENT_GOAL.md','Goal: FULL_LEANIZATION'); self.assertFalse(pg.active_program(self.root))
    def test_not_admitted_actionable_not_dispatchable(self):
        top=pg.program_plan(self.root)['selected']; self.assertTrue(top['actionable']); self.assertFalse(top['dispatchable']); self.assertEqual(top['status'],'NOT_ADMITTED')
    def test_planned_not_actionable(self):
        self.m['tasks'][0]['admission']='PLANNED';self.write(pg.PROGRAM_PATH,self.m)
        self.assertIsNone(pg.program_plan(self.root)['selected'])
    def test_invalid_program_never_thesis_fallback(self):
        self.write(pg.PROGRAM_PATH,'{bad');p=pg.planner_projection(self.root)
        self.assertFalse(p['frontier_actionable']);self.assertEqual(p['selected_frontier'],'');self.assertTrue(p['program_error'])
    def test_program_task_metadata_valid(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);self.assertEqual(pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)}),'')
    def test_program_task_stale(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);r['program_task_sha256']='b'*64
        self.assertIn('SPEC_STALE',pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)}))
    def test_program_marker_removal_refused(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);r.pop('program_id')
        self.assertIn('PROGRAM_ID_REQUIRED',pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)}))
    def test_task_write_scope_drift(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);r['write_set']=['work/elsewhere']
        self.assertIn('TASK_DRIFT',pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)}))
    def test_admission_proposal(self): self.assertEqual(len(pg.admission_operations(self.root)[0]),1)
    def test_admission_idempotent_done(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);r['state']='DONE'
        self.write('docs/dispatch/tasks.jsonl',json.dumps(r)+'\n')
        ops,skip=pg.admission_operations(self.root);self.assertEqual(ops,[]);self.assertEqual(skip,[r['task_id']])
    def test_admission_spec_conflict(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);r['program_task_sha256']='x';self.write('docs/dispatch/tasks.jsonl',json.dumps(r)+'\n')
        with self.assertRaisesRegex(pg.ProgramError,'CONFLICT'):pg.admission_operations(self.root)
    def test_packet_not_a_lease(self):self.assertIn('No lease granted',pg.task_packet(self.root,'TASK-LF-ENV-CHECK')['rules'][0])
    def done_export_fixture(self):
        for tid in self.m["scopes"][self.m["active_scope"]]:
            card = copy.deepcopy(self.m["tasks"][0])
            card.update(task_id=f"TASK-LF-{tid}-EXPORT", target_id=tid,
                        kind="EXPORT", phase="P4", work_package=tid + "-ACCEPTANCE")
            self.m["tasks"].append(card)
        self.write(pg.PROGRAM_PATH, self.m)
        return {t["task_id"]: {"state": "DONE"} for t in self.m["tasks"]}

    def test_export_done_empty_queue_keeps_exact_certification_obligations(self):
        runtime = self.done_export_fixture()
        before = copy.deepcopy(runtime)
        basis = fake_accepted_report(self.m)
        for asset in basis["assets"].values():
            asset.update(export_ready=False, current_evidence={
                "status": "NOT_REVALIDATED", "reasons": ["CURRENT_ASSET_CERTIFICATE_MISSING"]})
        basis["semantic_review_capability"] = {
            "status": "CONTROLLED_REVIEW_INTEGRATION_REQUIRED",
            "reason": "SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED"}
        with patch("program.runtime_tasks", return_value=runtime), \
             patch("program_completion.runtime_tasks", return_value=runtime), \
             patch("program_completion.report", return_value=basis), \
             patch("program_completion.load_literature_ledger",
                   return_value=(claims_fixture(self.m), [])):
            plan = pc.program_plan(self.root)
            result = pc.run_program_completion(self.root)
            projection = pg.planner_projection(self.root, plan=plan)
        self.assertIsNone(plan["selected"])
        self.assertEqual(plan["current_executable_frontier"], [])
        self.assertEqual(plan["non_executable_frontier"], [])
        recovery = plan["certification_recovery"]
        self.assertEqual(recovery["status"], "CERTIFICATION_PENDING")
        self.assertEqual(recovery["obligation_count"], 4)
        self.assertEqual({r["target_id"] for r in recovery["obligations"]},
                         {"LF00", "LF01", "LF02", "LF03"})
        for row in recovery["obligations"]:
            self.assertEqual(row["export_package_state"], "EXPORT_PACKAGE_DONE")
            self.assertIn("CURRENT_ASSET_CERTIFICATE_MISSING", row["reasons"])
            self.assertFalse(row["dispatchable"])
            self.assertFalse(row["claim_checked"])
            self.assertTrue(row["requires_main_ownership"])
        self.assertEqual(result["status"], "BLOCKED_ONLY")
        self.assertFalse(result["scope_claim_allowed"])
        self.assertFalse(result["full_claim_allowed"])
        self.assertEqual(result["certified_count"], 0)
        self.assertEqual(result["certification_pending_count"], 4)
        self.assertIn("CERTIFICATION_PENDING", result["reason"])
        self.assertEqual(projection["actionability_reason"], "CERTIFICATION_PENDING")
        self.assertFalse(projection["frontier_actionable"])
        self.assertEqual(projection["selected_frontier"], "")
        self.assertEqual(runtime, before)
        self.assertFalse((self.root / ".coord").exists())

    def test_current_acceptances_clear_recovery_without_changing_export_history(self):
        runtime = self.done_export_fixture()
        with patch("program.runtime_tasks", return_value=runtime), \
             patch("program_completion.runtime_tasks", return_value=runtime), \
             patch("program_completion.report", return_value=fake_accepted_report(self.m)), \
             patch("program_completion.load_literature_ledger",
                   return_value=(claims_fixture(self.m), [])):
            plan = pc.program_plan(self.root)
            result = pc.run_program_completion(self.root)
        recovery = plan["certification_recovery"]
        self.assertEqual(recovery["status"], "CERTIFIED_CURRENT")
        self.assertEqual(recovery["obligations"], [])
        self.assertTrue(result["scope_claim_allowed"])
        self.assertFalse(result["full_claim_allowed"])
        self.assertTrue(all(row["state"] == "DONE" for row in runtime.values()))

    def test_recovery_evidence_error_is_unverified_not_empty_success(self):
        runtime = self.done_export_fixture()
        with patch("program.runtime_tasks", return_value=runtime), \
             patch("program_completion.runtime_tasks", return_value=runtime), \
             patch("program_completion.report", side_effect=ValueError("BROKEN_CURRENT_EVIDENCE")), \
             patch("program_completion.load_literature_ledger",
                   return_value=(claims_fixture(self.m), [])):
            plan = pc.program_plan(self.root)
            result = pc.run_program_completion(self.root)
        recovery = plan["certification_recovery"]
        self.assertEqual(recovery["status"], "EVIDENCE_UNAVAILABLE")
        self.assertFalse(recovery["scope_claim_allowed"])
        self.assertEqual(recovery["obligation_count"], 4)
        self.assertTrue(all(r["status"] == "UNVERIFIED" for r in recovery["obligations"]))
        self.assertEqual(result["status"], "ERROR")
        self.assertFalse(result["scope_claim_allowed"])
        self.assertEqual(plan["current_executable_frontier"], [])

    def test_zero_assets_never_complete(self):
        r=pc._compose(self.m,{'assets':{}},claims_fixture(self.m));self.assertFalse(r['scope_claim_allowed']);self.assertEqual(r['certified_count'],0)
    def test_all_exact_acceptances_compose_scope_only(self):
        r=pc._compose(self.m,fake_accepted_report(self.m),claims_fixture(self.m));self.assertTrue(r['scope_claim_allowed']);self.assertFalse(r['full_claim_allowed'])
    def test_wrong_asset_binding_refused(self):
        b=fake_accepted_report(self.m);b['assets']['BASE-LF00']['contract']['program_binding']['target_id']='LF01'
        self.assertFalse(pc._compose(self.m,b,claims_fixture(self.m))['scope_claim_allowed'])
    def test_stale_asset_refused(self):
        b=fake_accepted_report(self.m);b['assets']['BASE-LF01']['current_evidence']['status']='INVALID_OR_STALE'
        self.assertFalse(pc._compose(self.m,b,claims_fixture(self.m))['scope_claim_allowed'])
    def test_undischarged_asset_dependency_refused(self):
        b=fake_accepted_report(self.m);b['assets']['BASE-LF01']['export_ready']=False
        self.assertFalse(pc._compose(self.m,b,claims_fixture(self.m))['scope_claim_allowed'])
    def test_conditional_asset_not_literal(self):
        b=fake_accepted_report(self.m);b['assets']['BASE-LF01']['contract']['statement_track']='CONDITIONAL'
        self.assertFalse(pc._compose(self.m,b,claims_fixture(self.m))['scope_claim_allowed'])
    def test_stale_source_binding_refused(self):
        c=claims_fixture(self.m);c['LIT-LF02']['program_contract_sha256']='b'*64
        self.assertFalse(pc._compose(self.m,fake_accepted_report(self.m),c)['scope_claim_allowed'])
    def test_task_counts_cannot_change_mathematical_signature(self):
        a=pc._compose(self.m,{'assets':{}},claims_fixture(self.m));self.m['tasks'][0]['admission']='PLANNED'
        b=pc._compose(self.m,{'assets':{}},claims_fixture(self.m));self.assertEqual(a['evidence_signature'],b['evidence_signature'])
    def test_source_change_invalidates_exact_asset(self):
        b=fake_accepted_report(self.m);c=claims_fixture(self.m);self.m['targets'][0]['statement']='Changed meaning'
        self.assertFalse(pc._compose(self.m,b,c)['scope_claim_allowed'])
    def test_program_fix_refused(self):
        with patch.object(pc, "read_completion_evidence") as writer:
            result = pc.run_scoped_completion(self.root, fix=True)
        self.assertEqual(result["reason"], "PROGRAM_COMPLETION_IS_READ_ONLY; use Main transactions for explicit repairs")
        writer.assert_not_called()
    def test_unknown_scope_refused(self): self.assertEqual(pc.run_scoped_completion(self.root,scope='ALL') ['status'],'ERROR')
    def test_explicit_thesis_routes_legacy(self):
        with patch('program_completion.read_completion_evidence',return_value={'status':'CONTINUE','full_claim_allowed':False}) as f:
            r=pc.run_scoped_completion(self.root,scope='thesis');f.assert_called_once_with(root=self.root);self.assertEqual(r['completion_scope'],'THESIS_FULL_LEANIZATION')
    def test_active_routes_program(self):
        with patch('program_completion.run_program_completion',return_value={'status':'CONTINUE'}) as f:
            pc.run_scoped_completion(self.root);f.assert_called_once()
    def test_thesis_fix_refused_by_readonly_composer(self):
        with patch.object(pc, "read_completion_evidence") as writer:
            result = pc.run_scoped_completion(self.root, scope="thesis", fix=True)
        self.assertEqual(result["status"], "ERROR")
        self.assertEqual(result["completion_scope"], "THESIS_FULL_LEANIZATION")
        self.assertFalse(result["scope_claim_allowed"])
        self.assertIn("SCOPED_COMPLETION_IS_READ_ONLY", result["reason"])
        writer.assert_not_called()

    def test_main_active_thesis_fix_uses_repair_owner(self):
        import completion_check
        import main_cli
        args = argparse.Namespace(root=str(self.root), scope="active", fix=True, human=False)
        reply = {"status": "CONTINUE", "reason": "fixture", "full_claim_allowed": False}
        output = io.StringIO()
        with patch.object(pc, "active_program", return_value=False) as select, \
             patch.object(completion_check, "run_completion_check", return_value=reply) as writer, \
             patch.object(main_cli, "run_scoped_completion", side_effect=AssertionError("reader must not repair")), \
             contextlib.redirect_stdout(output):
            code = main_cli.cmd_completion_check(args)
        self.assertEqual(code, 0)
        select.assert_called_once_with(self.root)
        writer.assert_called_once_with(root=self.root, fix=True)
        result = json.loads(output.getvalue())
        self.assertEqual(result["completion_scope"], "THESIS_FULL_LEANIZATION")
        self.assertFalse(result["scope_claim_allowed"])

    def test_main_active_program_fix_remains_refused(self):
        import completion_check
        import main_cli
        args = argparse.Namespace(root=str(self.root), scope="active", fix=True, human=False)
        output = io.StringIO()
        with patch.object(pc, "active_program", wraps=pc.active_program) as select, \
             patch.object(completion_check, "run_completion_check") as writer, \
             contextlib.redirect_stdout(output):
            code = main_cli.cmd_completion_check(args)
        self.assertEqual(code, 1)
        select.assert_called_once_with(self.root)
        writer.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["reason"],
                         "PROGRAM_COMPLETION_IS_READ_ONLY; use Main transactions for explicit repairs")

    def test_static_sync_binding_is_resolved_at_call_time(self):
        import completion_check
        import main_cli
        with patch.object(completion_check, "sync_docs", return_value=(True, "fixture-sync")) as sync, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            code = main_cli.cmd_sync_docs(argparse.Namespace(root=str(self.root)))
        sync.assert_called_once_with(self.root)
        self.assertEqual((code, output.getvalue().strip()), (0, "fixture-sync"))

    def test_l4_legacy_budget_none_uses_actual_reader(self):
        import transactions
        import build_resource_native
        self.write("config/coordinator.toml", "fixture = true\n")
        marker = object()
        with patch.object(build_resource_native, "load_budget", wraps=build_resource_native.load_budget) as budget, \
             patch.object(transactions.leaf, "paid_l4_scope", return_value=contextlib.nullcontext(marker)) as paid, \
             contextlib.ExitStack() as resources:
            guard = lambda: None
            inputs = transactions._L4PaidInputs(self.root, "TX-fixture", guard, resources)
            self.assertIs(inputs.session, marker)
        budget.assert_called_once_with(self.root)
        paid.assert_called_once_with(self.root, "TX-fixture", guard)

    def test_l4_commit_verifies_before_failed_projection(self):
        import transactions
        from types import SimpleNamespace
        calls = []
        window = SimpleNamespace(_r11_recovery_projection={"failed": True, "hits": 0},
            verify_for_commit=lambda binding: calls.append(binding))
        with self.assertRaisesRegex(ValueError, "RECOVERY_PROJECTION_WITNESS_LOST"):
            transactions._l4_verify_window(window, "bound-request")
        self.assertEqual(calls, ["bound-request"])

    def test_l4_commit_keeps_reader_currentness_refusal(self):
        import transactions
        import lineage_evidence
        from types import SimpleNamespace
        calls = []
        window = SimpleNamespace(_r11_recovery_projection={"failed": False, "hits": 1},
            verify_for_commit=lambda binding: calls.append(binding))
        with patch.object(lineage_evidence, "_recovery_projection_readers_current", return_value=False) as current, \
             self.assertRaisesRegex(ValueError, "RECOVERY_PROJECTION_READER_CHANGED"):
            transactions._l4_verify_window(window, "bound-request")
        self.assertEqual(calls, ["bound-request"])
        current.assert_called_once_with()

    def test_worker_project_refusal_uses_policy_owner(self):
        import worker_protocol
        import build_intent_policy
        result = worker_protocol.validate_worker_request_target(self.root, " lake_project_check ", "ignored")
        self.assertEqual(result, (False, build_intent_policy.refused("LAKE_PROJECT_CHECK"), "", None))
        self.assertEqual(worker_protocol.WORKER_COMMANDS,
                         frozenset({"heartbeat-submit", "handoff-submit", "build-intent-submit"}))

    def test_missing_finish_evidence(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);row={'task_id':r['task_id'],'owner_run_id':'run','state':'RUNNING','jsonl_raw':json.dumps(r)}
        self.assertIn('MISSING_FILE',pg.validate_task_finish(self.root,None,row))
    def test_finish_real_local_artifact_not_math_certificate(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);row={'task_id':r['task_id'],'owner_run_id':'run','state':'RUNNING','jsonl_raw':json.dumps(r)}
        artifact=self.write('work/result.txt','actual fixture diagnostic')
        import hashlib
        result={'schema':'PROGRAM_TASK_RESULT_V1','task_id':r['task_id'],'run_id':'run','task_sha256':r['program_task_sha256'],'outcome':'PASS','limitations':['fixture only'],'evidence':[{'path':'work/result.txt','sha256':hashlib.sha256(artifact.read_bytes()).hexdigest()}]}
        self.write(pg.result_path(r['task_id']),result)
        self.assertEqual(pg.validate_task_finish(self.root,None,row),'')
        artifact.write_text('modified')
        self.assertIn('STALE',pg.validate_task_finish(self.root,None,row))
    def test_missing_signature_contract_refused(self):
        task=copy.deepcopy(self.m['tasks'][0]);task.update(task_id='TASK-LF-SPEC',target_id='LF00',kind='STATEMENT')
        self.m['tasks'].append(task)
        proof=copy.deepcopy(task);proof.update(task_id='TASK-LF-PROOF',kind='PROOF',depends_on=['TASK-LF-SPEC'],specification_task='TASK-LF-SPEC')
        self.m['tasks'].append(proof);self.write(pg.PROGRAM_PATH,self.m)
        r=pg.task_record(self.m,proof)
        self.assertEqual(pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)},check_specification=False),'')
        self.assertIn('MISSING_FILE',pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(r)}))
    def test_cli_scope_parses(self):
        from main_cli import build_parser
        args=build_parser().parse_args(['completion-check','--scope','thesis']);self.assertEqual(args.scope,'thesis')
    def test_cli_file_operations_parses(self):
        from main_cli import build_parser
        args=build_parser().parse_args(['transaction','create','--task-id','T','--operations-file','work/ops.json']);self.assertEqual(args.operations_file,'work/ops.json')
    def test_cli_operations_mutex(self):
        from main_cli import build_parser
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(['transaction','create','--task-id','T','--operations','[]','--operations-file','work/ops.json'])
    def test_bridge_scoped_false_claim(self):
        import agent_bridge
        c={'status':'CONTINUE','project_state':'NOT_COMPLETE','completion_scope':'LIT-FOLLOWUP-v1','scope_claim_allowed':False,'full_claim_allowed':False}
        self.assertEqual(agent_bridge.evaluate_completion_claim_guard(c,'LIT-FOLLOWUP-v1全部完成')['decision'],'deny')
    def test_bridge_program_success_does_not_allow_thesis(self):
        import agent_bridge
        c={'status':'COMPLETE','project_state':'COMPLETE','completion_scope':'LIT-FOLLOWUP-v1','scope_claim_allowed':True,'full_claim_allowed':False,'scope_contract_sha256':'a'*64,'completion_certificate':{'status':'COMPOSED_CURRENT_ACCEPTANCES'}}
        self.assertEqual(agent_bridge.evaluate_completion_claim_guard(c,'全文形式化完成')['decision'],'deny')
    def test_bridge_program_success_allows_only_program(self):
        import agent_bridge
        c={'status':'COMPLETE','project_state':'COMPLETE','completion_scope':'LIT-FOLLOWUP-v1','scope_claim_allowed':True,'full_claim_allowed':False,'scope_contract_sha256':'a'*64,'completion_certificate':{'status':'COMPOSED_CURRENT_ACCEPTANCES'}}
        r=agent_bridge.evaluate_completion_claim_guard(c,'LIT-FOLLOWUP-v1全部完成')
        self.assertTrue(r is None or r['decision']!='deny')
    def test_read_session_not_stale_after_byte_change(self):
        @pg.program_snapshot_read
        def check():
            pg.load_manifest(self.root)
            self.m['scopes']['LIT-FOLLOWUP-v1'].pop()
            self.write(pg.PROGRAM_PATH,self.m)
            with self.assertRaisesRegex(pg.ProgramError,'FROZEN_SCOPE_CHANGED'):
                pg.load_manifest(self.root)
        check()
    def test_goal_scope_mismatch(self):
        self.write('campaign/CURRENT_GOAL.md','Goal: LITERATURE_REPRODUCTION\nScope version: other\n')
        with self.assertRaisesRegex(pg.ProgramError,'GOAL_SCOPE_MISMATCH'):pg.load_manifest(self.root)
    def test_malformed_goal_fails_closed(self):
        self.write('campaign/CURRENT_GOAL.md','Goal: LITERATURE_REPRODUCTION_BOGUS\nScope version: LIT-FOLLOWUP-v1\n')
        self.assertTrue(pg.active_program(self.root))
        self.assertTrue(pg.planner_projection(self.root)['program_error'])
    def test_scoped_claim_with_honest_thesis_limit_allowed(self):
        from completion_claim_guard import contains_only_scoped_claim
        self.assertTrue(contains_only_scoped_claim('LIT-FOLLOWUP-v1全部完成；原论文尚未完成。','LIT-FOLLOWUP-v1'))
        self.assertFalse(contains_only_scoped_claim('LIT-FOLLOWUP-v1全部完成；所有定理已证明。','LIT-FOLLOWUP-v1'))
        self.assertFalse(contains_only_scoped_claim('LIT-FOLLOWUP-v2全部完成','LIT-FOLLOWUP-v1'))
    def test_formal_packet_does_not_include_source_statement(self):
        t=copy.deepcopy(self.m['tasks'][0]);t.update(task_id='TASK-LF-FORMAL',target_id='LF00',kind='SEMANTIC',review_role='FORMAL_AUDITOR')
        self.m['tasks'].append(t);self.write(pg.PROGRAM_PATH,self.m)
        self.assertIsNone(pg.task_packet(self.root,t['task_id'])['target'])

    def test_scope_v10_not_v1(self):
        from completion_claim_guard import contains_only_scoped_claim
        self.assertFalse(contains_only_scoped_claim('LIT-FOLLOWUP-v10全部完成','LIT-FOLLOWUP-v1'))
    def test_source_packet_has_no_normalized_statement(self):
        t=copy.deepcopy(self.m['tasks'][0]);t.update(task_id='TASK-LF-SOURCE-REVIEW',target_id='LF00',kind='SEMANTIC',review_role='SOURCE_AUDITOR')
        self.m['tasks'].append(t);self.write(pg.PROGRAM_PATH,self.m)
        packet=pg.task_packet(self.root,t['task_id'])
        self.assertNotIn('statement',packet['target']);self.assertNotIn('parameter_domain',packet['target'])
    def test_ready_task_cannot_finish_without_real_run(self):
        r=pg.task_record(self.m,self.m['tasks'][0]);row={'task_id':r['task_id'],'owner_run_id':'','state':'READY','jsonl_raw':json.dumps(r)}
        self.assertIn('REAL_ACTIVE_RUN_REQUIRED',pg.validate_task_finish(self.root,None,row))

    def test_legacy_stop_hook_routes_active_scope_and_denies_thesis(self):
        import antigravity_stop_gate as gate
        self.assertIs(gate.run_completion_check,pc.run_scoped_completion)
        fixture={'status':'COMPLETE','project_state':'COMPLETE','completion_scope':'LIT-FOLLOWUP-v1','scope_claim_allowed':True,'full_claim_allowed':False,'scope_contract_sha256':'a'*64,'completion_certificate':{'status':'COMPOSED_CURRENT_ACCEPTANCES'}}
        with patch('antigravity_stop_gate.run_completion_check',return_value=fixture):
            decision=gate.evaluate_stop({'terminationReason':'model_stop','response':'全文形式化完成'},root=self.root,state_file=self.root/'work/hook-state.json')
        self.assertEqual(decision['decision'],'deny')
    def test_legacy_stop_hook_allows_only_exact_program_success(self):
        import antigravity_stop_gate as gate
        fixture={'status':'COMPLETE','project_state':'COMPLETE','completion_scope':'LIT-FOLLOWUP-v1','scope_claim_allowed':True,'full_claim_allowed':False,'scope_contract_sha256':'a'*64,'completion_certificate':{'status':'COMPOSED_CURRENT_ACCEPTANCES'}}
        with patch('antigravity_stop_gate.run_completion_check',return_value=fixture):
            decision=gate.evaluate_stop({'terminationReason':'model_stop','response':'LIT-FOLLOWUP-v1全部完成；原论文尚未完成。'},root=self.root,state_file=self.root/'work/hook-state.json')
        self.assertEqual(decision['decision'],'stop');self.assertIn('LIT-FOLLOWUP-v1',decision['reason'])

    def test_literature_targets_admitted_without_fake_thesis(self):
        from literature import load_literature_ledger
        self.write('docs/LITERATURE_LEDGER.jsonl',''.join(json.dumps(r)+'\n' for r in claims_fixture(self.m).values()))
        _,errors=load_literature_ledger(self.root);self.assertEqual(errors,[])




class ProgramTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='finite-p-program-tx-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.db=self.root/'.coord/state.sqlite'
        import core,store
        self.put('config/coordinator.toml',core.PROBE_MINIMAL_CONFIG.format(workers=3))
        self.put('docs/dispatch/tasks.jsonl','')
        self.put('docs/registry/theorems.jsonl','')
        self.put('docs/registry/objects.jsonl','')
        self.put('docs/registry/conjectures.jsonl','')
        self.put('docs/LITERATURE_LEDGER.jsonl','')
        self.put('campaign/CURRENT_GOAL.md','Goal: LITERATURE_REPRODUCTION\nScope version: LIT-FOLLOWUP-v1\n')
        # Real Stage A fixture: these markers satisfy the contract read, but
        # confer no ARCH7/P02 acceptance and never unlock the old LF program.
        for path in (stage_policy.CONTRACT, stage_policy.REQUIREMENTS):
            self.put(path, 'REQ-FPG-034 synthetic contract marker; no stage acceptance\n')
        self.conn=store.connect(self.db,self.root);self.addCleanup(self.conn.close)
        self.m=manifest_fixture();self.claims=claims_fixture(self.m)

    def put(self,path,value):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(value if isinstance(value,str) else json.dumps(value),encoding='utf-8');return p

    def args(self,**kw):
        d=dict(_control_plane='main',actor='main',root=str(self.root),db=str(self.db),jsonl=str(self.root/'docs/dispatch/tasks.jsonl'),
               transaction_id='TX-PROGRAM-TEST',task_id='TASK-PROGRAM-ENGINEERING',expected_writes='[]',operations='[]',operations_file='',
               preconditions='[]',postconditions='[]',handoff='',note='synthetic test only')
        d.update(kw);return argparse.Namespace(**d)

    def call(self,stage,**kw):
        from transactions import cmd_transaction
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            return cmd_transaction(self.args(transaction_action=stage,**kw))

    def source_ops(self):
        return [{'op':'SET_REPRODUCTION_PROGRAM','record':self.m}]+[{'op':'UPSERT_LITERATURE_CLAIM','record':c} for c in self.claims.values()]

    def create_sources(self,**kw):
        d=dict(expected_writes=json.dumps([pg.PROGRAM_PATH,'docs/LITERATURE_LEDGER.jsonl']),operations=json.dumps(self.source_ops()))
        d.update(kw);return self.call('create',**d)

    def install(self):
        self.assertEqual(self.create_sources(),0);self.assertEqual(self.call('validate'),0);self.assertEqual(self.call('apply'),0)

    def architecture_record(self, task_id='TASK-ARCHITECTURE-PROGRAM-FIXTURE', **changes):
        record = pg.task_record(self.m, self.m['tasks'][0])
        for key in list(record):
            if key == 'program_id' or key.startswith('program_'):
                record.pop(key)
        artifact = 'work/' + task_id.lower() + '.txt'
        record.update(task_id=task_id, lane='architecture', task_class='ARCHITECTURE',
                      target='Bounded synthetic engineering validation',
                      route_key='fixture:' + task_id, novelty_key='fixture:' + task_id,
                      priority=5, write_set=[artifact], expected_artifact=artifact)
        record.update(changes)
        return record

    def test_01_atomic_sources_without_mirror(self):
        from literature import load_literature_ledger
        self.install()
        claims, errors = load_literature_ledger(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(len(claims), 4)
        self.assertFalse((self.root/'docs/registry/literature_ledger.jsonl').exists())
        self.assertEqual((self.root/'docs/registry/theorems.jsonl').read_text(), '')

    def test_02_committed_transaction_idempotent(self):
        self.install()
        paths = [self.root/pg.PROGRAM_PATH, self.root/'docs/LITERATURE_LEDGER.jsonl']
        before = {path: path.read_bytes() for path in paths}
        self.assertEqual(self.call('apply'), 0)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertFalse((self.root/'docs/registry/literature_ledger.jsonl').exists())

    def test_03_missing_canonical_footprint_refused(self):
        self.assertNotEqual(
            self.create_sources(expected_writes=json.dumps([pg.PROGRAM_PATH])), 0)
        self.assertEqual((self.root/'docs/LITERATURE_LEDGER.jsonl').read_bytes(), b'')
        self.assertFalse((self.root/'docs/registry/literature_ledger.jsonl').exists())

    def test_04_cross_reference_failure_rolls_back_canonical_sources(self):
        self.claims['LIT-LF00']['project_targets'] = ['NOT-A-TARGET']
        self.assertEqual(self.create_sources(), 0)
        self.assertEqual(self.call('validate'), 0)
        self.assertNotEqual(self.call('apply'), 0)
        self.assertFalse((self.root/pg.PROGRAM_PATH).exists())
        self.assertEqual((self.root/'docs/LITERATURE_LEDGER.jsonl').read_bytes(), b'')
        self.assertFalse((self.root/'docs/registry/literature_ledger.jsonl').exists())

    def test_05_payload_file_supported(self):
        self.put('work/ops.json',self.source_ops())
        self.assertEqual(self.create_sources(operations='[]',operations_file='work/ops.json'),0)
        self.assertEqual(self.call('validate'),0)
        self.assertEqual(self.call('apply'),0)

    def test_06_payload_file_outside_work_refused(self):
        self.put('ops.json',self.source_ops());self.assertNotEqual(self.create_sources(operations='[]',operations_file='ops.json'),0)

    def test_07_worker_cannot_apply(self):
        self.assertNotEqual(self.create_sources(actor='worker',_control_plane='worker'),0)

    def test_08_direct_done_import_refused(self):
        self.install();rec=pg.task_record(self.m,self.m['tasks'][0]);rec['state']='DONE'
        self.assertNotEqual(self.call('create',transaction_id='TX-FAKE-DONE',expected_writes=json.dumps(['docs/dispatch/tasks.jsonl']),operations=json.dumps([{'op':'CREATE_FOLLOWUP_TASK','record':rec}])),0)

    def test_09_direct_marker_removal_refused(self):
        self.install();rec=pg.task_record(self.m,self.m['tasks'][0]);rec.pop('program_id')
        self.assertNotEqual(self.call('create',transaction_id='TX-MARKER',expected_writes=json.dumps(['docs/dispatch/tasks.jsonl']),operations=json.dumps([{'op':'CREATE_FOLLOWUP_TASK','record':rec}])),0)

    def test_10_program_admission_does_not_override_stage(self):
        self.install();rec=pg.task_record(self.m,self.m['tasks'][0])
        self.assertEqual(stage_policy.current_stage(self.conn,self.root).stage,stage_policy.STAGE_A)
        self.assertIn('TASK_OUTSIDE_ACTIVE_STAGE',stage_policy.preflight_error(self.conn,self.root,rec))
        before=(self.root/'docs/dispatch/tasks.jsonl').read_bytes()
        self.assertNotEqual(self.call('create',transaction_id='TX-TASK',expected_writes=json.dumps(['docs/dispatch/tasks.jsonl']),operations=json.dumps([{'op':'CREATE_FOLLOWUP_TASK','record':rec}])),0)
        self.assertEqual((self.root/'docs/dispatch/tasks.jsonl').read_bytes(),before)

    def test_10b_stage_a_architecture_admission_passes(self):
        self.install();rec=self.architecture_record()
        self.assertEqual(self.call('create',transaction_id='TX-TASK',expected_writes=json.dumps(['docs/dispatch/tasks.jsonl']),operations=json.dumps([{'op':'CREATE_FOLLOWUP_TASK','record':rec}])),0)
        self.assertEqual(self.call('validate',transaction_id='TX-TASK'),0)
        self.assertEqual(self.call('apply',transaction_id='TX-TASK'),0)
        rows=[json.loads(x) for x in (self.root/'docs/dispatch/tasks.jsonl').read_text().splitlines()]
        self.assertEqual(rows[0]['task_id'],rec['task_id'])
        self.assertNotIn('program_id',rows[0])

    def test_12_only_automatic_in_stage_dependencies_wake(self):
        import tasks
        self.install()
        parent=self.m['tasks'][0]
        child=copy.deepcopy(parent);child.update(task_id='TASK-LF-CHILD',depends_on=[parent['task_id']])
        parked=copy.deepcopy(child);parked['task_id']='TASK-LF-EXPLICIT-BLOCK'
        self.m['tasks'] += [child,parked]
        self.put(pg.PROGRAM_PATH,self.m)
        for spec,state,reason in [(parent,'DONE',''),(child,'BLOCKED','DEPS_UNSATISFIED'),(parked,'BLOCKED','MATHEMATICAL_GAP')]:
            row=pg.task_record(self.m,spec);row.update(state=state,blocker=reason);tasks.insert_task_row(self.conn, {**row, 'jsonl_raw': json.dumps(row), **{k: json.dumps(row.get(k, [])) for k in ('depends_on', 'read_set', 'write_set', 'build_depends_on', 'literature_route_ids')}})
        engineering=self.architecture_record(state='BLOCKED',blocker='DEPS_UNSATISFIED',depends_on=[parent['task_id']])
        explicit=self.architecture_record('TASK-ARCHITECTURE-EXPLICIT-BLOCK',state='BLOCKED',blocker='MATHEMATICAL_GAP',depends_on=[parent['task_id']])
        for record in (engineering,explicit):
            tasks.insert_task_row(self.conn,tasks.rec_to_row(record))
        woken=tasks.reconcile_program_dependencies(self.conn,self.root)
        self.assertEqual(woken,[engineering['task_id']])
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',(engineering['task_id'],)).fetchone()['state'],'READY')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',(child['task_id'],)).fetchone()['state'],'BLOCKED')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',(parked['task_id'],)).fetchone()['state'],'BLOCKED')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',(explicit['task_id'],)).fetchone()['state'],'BLOCKED')
    def test_13_unsatisfied_dependency_stays_blocked(self):
        import tasks
        self.install();parent=self.m['tasks'][0]
        child=copy.deepcopy(parent);child.update(task_id='TASK-LF-CHILD',depends_on=[parent['task_id']])
        self.m['tasks'].append(child);self.put(pg.PROGRAM_PATH,self.m)
        for spec,state in [(parent,'RUNNING'),(child,'BLOCKED')]:
            row=pg.task_record(self.m,spec);row.update(state=state,blocker='DEPS_UNSATISFIED' if state=='BLOCKED' else '');tasks.insert_task_row(self.conn, {**row, 'jsonl_raw': json.dumps(row), **{k: json.dumps(row.get(k, [])) for k in ('depends_on', 'read_set', 'write_set', 'build_depends_on', 'literature_route_ids')}})
        self.assertEqual(tasks.reconcile_program_dependencies(self.conn,self.root),[])
    def test_14_batch_preserves_unrelated_lines(self):
        from transactions import transaction_upsert_jsonl_many
        path=self.put('work/batch.jsonl','# source comment\n{ "task_id": "OLD", "note": "unchanged" }\n')
        transaction_upsert_jsonl_many(path,'task_id',[{'task_id':'NEW-1'},{'task_id':'NEW-2'}])
        text=path.read_text();self.assertTrue(text.startswith('# source comment\n{ "task_id": "OLD", "note": "unchanged" }\n'))
        self.assertFalse(transaction_upsert_jsonl_many(path,'task_id',[{'task_id':'NEW-1'},{'task_id':'NEW-2'}]))
    def test_15_batch_duplicate_rejected_without_write(self):
        from transactions import transaction_upsert_jsonl_many
        path=self.put('work/batch.jsonl','');before=path.read_bytes()
        with self.assertRaisesRegex(ValueError,'DUPLICATE'):transaction_upsert_jsonl_many(path,'task_id',[{'task_id':'T'},{'task_id':'T'}])
        self.assertEqual(path.read_bytes(),before)

    def replan_case(self,state='READY',blocker='',wrong_hash=False):
        import tasks
        self.install();old=pg.task_record(self.m,self.m['tasks'][0]);old.update(state=state,blocker=blocker)
        self.put('docs/dispatch/tasks.jsonl',json.dumps(old)+'\n')
        runtime={**old,'jsonl_raw':json.dumps(old),**{k:json.dumps(old.get(k,[])) for k in ('depends_on','read_set','write_set','build_depends_on','literature_route_ids')}}
        if state=='RUNNING':runtime['owner_run_id']='live-run'
        tasks.insert_task_row(self.conn,runtime);self.conn.commit()
        revised=copy.deepcopy(self.m);revised['tasks'][0]['objective']='More precise bounded diagnostic'
        record=pg.task_record(revised,revised['tasks'][0]);record.update(state=state,blocker=blocker,previous_spec_sha256='wrong' if wrong_hash else old['program_task_sha256'])
        ops=[{'op':'SET_REPRODUCTION_PROGRAM','record':revised},{'op':'REVISE_PROGRAM_TASK','record':record}]
        args=dict(transaction_id='TX-REPLAN',expected_writes=json.dumps([pg.PROGRAM_PATH,'docs/dispatch/tasks.jsonl']),operations=json.dumps(ops))
        return self.call('create',**args)
    def test_16_pending_spec_replan(self):
        self.assertEqual(self.replan_case(),0);self.assertEqual(self.call('validate',transaction_id='TX-REPLAN'),0);self.assertEqual(self.call('apply',transaction_id='TX-REPLAN'),0)
        record=json.loads((self.root/'docs/dispatch/tasks.jsonl').read_text().strip());self.assertEqual(record['state'],'READY');self.assertIn('More precise',record['target'])
    def test_17_live_replan_refused(self):self.assertNotEqual(self.replan_case(state='RUNNING'),0)
    def test_18_done_replan_refused(self):self.assertNotEqual(self.replan_case(state='DONE'),0)
    def test_19_stale_replan_hash_refused(self):self.assertNotEqual(self.replan_case(wrong_hash=True),0)
    def test_20_explicit_math_block_not_replanned(self):self.assertNotEqual(self.replan_case(state='BLOCKED',blocker='MATHEMATICAL_GAP'),0)
    def test_21_existing_meaning_frozen(self):
        self.install();self.m['targets'][0]['statement']='Weakened conclusion'
        self.assertNotEqual(self.call('create',transaction_id='TX-WEAKEN',expected_writes=json.dumps([pg.PROGRAM_PATH]),operations=json.dumps([{'op':'SET_REPRODUCTION_PROGRAM','record':self.m}])),0)
    def test_22_projection_waiter_does_not_inherit_tool_pipes(self):
        import projections
        with patch('projections.subprocess.Popen') as pop:
            pop.return_value.pid=987654
            projections.spawn_projection_waiter(self.root, self.db, self.root/'docs/dispatch/tasks.jsonl')
            pop.assert_called_once()
            self.assertIs(pop.call_args.kwargs.get('close_fds', True), True)

    def test_23_program_sync_preserves_runtime_blocker(self):
        import tasks
        self.install()
        record=pg.task_record(self.m,self.m['tasks'][0]);record.update(state='BLOCKED',blocker='DEPS_UNSATISFIED')
        row=tasks.rec_to_row(record);tasks.insert_task_row(self.conn,row)
        mirrored=dict(record,state='BLOCKED',blocker='')
        self.put('docs/dispatch/tasks.jsonl',json.dumps(mirrored)+'\n')
        tasks.sync_jsonl(self.conn,self.root/'docs/dispatch/tasks.jsonl')
        current=self.conn.execute('SELECT blocker FROM tasks WHERE task_id=?',(record['task_id'],)).fetchone()
        self.assertEqual(current['blocker'],'DEPS_UNSATISFIED')

    def test_24_ready_reason_and_live_role_not_overwritten(self):
        import tasks
        self.install()
        record=pg.task_record(self.m,self.m['tasks'][0]);record.update(state='READY',blocker='',owner_role='MAIN_INLINE')
        tasks.insert_task_row(self.conn,tasks.rec_to_row(record))
        mirrored=dict(record,state='BLOCKED',blocker='DEPS_UNSATISFIED',owner_role='')
        self.put('docs/dispatch/tasks.jsonl',json.dumps(mirrored)+'\n')
        tasks.sync_jsonl(self.conn,self.root/'docs/dispatch/tasks.jsonl')
        row=self.conn.execute('SELECT state,blocker,owner_role FROM tasks WHERE task_id=?',(record['task_id'],)).fetchone()
        self.assertEqual((row['state'],row['blocker'],row['owner_role']),('READY','','MAIN_INLINE'))
    def test_25_parked_scout_warning_not_live_failure(self):
        import tasks,literature
        record=pg.task_record(self.m,self.m['tasks'][0]);record.update(task_id='TASK-TEST-SCOUT',lane='scout',state='PARKED',literature_claim_id='C',literature_action='LITERATURE_SCOUT')
        tasks.insert_task_row(self.conn,tasks.rec_to_row(record))
        with patch('literature.load_literature_ledger',return_value=({'C':{'literature_status':'UNKNOWN'}},[])),patch('literature.literature_scout_admission_ids',return_value=set()):
            self.assertEqual(literature.literature_scout_unadmitted(self.conn,self.root),[])
            self.assertEqual(literature.literature_scout_unadmitted(self.conn,self.root,parked_only=True),[('C','TASK-TEST-SCOUT')])
            self.conn.execute("UPDATE tasks SET state='READY' WHERE task_id='TASK-TEST-SCOUT'")
            self.assertEqual(literature.literature_scout_unadmitted(self.conn,self.root),[('C','TASK-TEST-SCOUT')])

    def seeded_auto_dispatch(self, *, with_architecture=False):
        """All changes are confined to an isolated test root and SQLite DB."""
        import tasks
        self.install()
        config = self.root / 'config/coordinator.toml'
        config.write_text(config.read_text(encoding='utf-8').replace(
            "EXECUTION_MODE='SINGLE'", "EXECUTION_MODE='THUNDER'"), encoding='utf-8')
        # Synthetic-only runtime projection. Real work uses the official
        # execution-mode transaction; this test never changes the live DB.
        from core import EXECUTION_MODE_META
        from store import meta_set
        meta_set(self.conn, EXECUTION_MODE_META, 'THUNDER')
        self.conn.commit()
        active = pg.task_record(self.m, self.m['tasks'][0])
        active['priority'] = 4
        legacy = copy.deepcopy(active)
        legacy.update(task_id='TASK-THESIS-LEGACY-PRIORITY-ONE',
                      target='Old thesis unrelated task',
                      route_key='legacy:thesis:unrelated',
                      novelty_key='legacy:thesis:unrelated',
                      priority=1, lane='process')
        for key in list(legacy):
            if key == 'program_id' or key.startswith('program_'):
                legacy.pop(key)
        for record in (active, legacy):
            tasks.insert_task_row(self.conn, tasks.rec_to_row(record))
        if with_architecture:
            self.architecture=self.architecture_record()
            tasks.insert_task_row(self.conn,tasks.rec_to_row(self.architecture))
        self.conn.commit()
        return tasks, active, legacy

    def test_26_refill_only_current_stage_despite_legacy_priority_one(self):
        tasks, active, legacy = self.seeded_auto_dispatch(with_architecture=True)
        rows = tasks.dispatchable_hm_rows(self.conn, self.root)
        self.assertEqual([r['task_id'] for r in rows], [self.architecture['task_id']])
        plan = tasks.build_refill_plan(self.conn, self.root, 0, held=0)
        self.assertEqual(plan['spawn_tasks'], [self.architecture['task_id']])
        self.assertEqual(plan['auto_dispatch_scope'], 'STRICT_STAGE_POLICY')
        self.assertEqual(plan['generator_n'], 0)
        self.assertFalse(plan['generation_need'])
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                          (active['task_id'],)).fetchone()['state'], 'READY')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                          (legacy['task_id'],)).fetchone()['state'], 'READY')

    def test_27_legacy_goal_cannot_override_current_stage(self):
        tasks, active, legacy = self.seeded_auto_dispatch(with_architecture=True)
        self.put('campaign/CURRENT_GOAL.md', 'Goal: FULL_LEANIZATION\n')
        rows = tasks.dispatchable_hm_rows(self.conn, self.root)
        self.assertEqual([r['task_id'] for r in rows], [self.architecture['task_id']])
        plan = tasks.build_refill_plan(self.conn, self.root, 0, held=0)
        self.assertEqual(plan['spawn_tasks'], [self.architecture['task_id']])
        self.assertEqual(plan['auto_dispatch_scope'], 'STRICT_STAGE_POLICY')

    def test_28_lottery_claims_only_current_stage(self):
        tasks, active, legacy = self.seeded_auto_dispatch(with_architecture=True)
        arg = self.args(task='', lane='architecture', run_id='RUN-ARCHITECTURE-LOTTERY',
                        owner_role='CHILD_WORKER', agent='fixture-worker')
        with contextlib.redirect_stdout(io.StringIO()):
            code = tasks.cmd_claim(arg)
        self.assertEqual(code, 0)
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (self.architecture['task_id'],)).fetchone()['state'], 'CLAIMED')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (active['task_id'],)).fetchone()['state'], 'READY')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (legacy['task_id'],)).fetchone()['state'], 'READY')

    def test_29_explicit_legacy_claim_cannot_override_current_stage(self):
        tasks, active, legacy = self.seeded_auto_dispatch()
        arg = self.args(task=legacy['task_id'], lane='process',
                        run_id='RUN-LEGACY-EXPLICIT', owner_role='CHILD_WORKER',
                        agent='fixture-worker')
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            code = tasks.cmd_claim(arg)
        self.assertNotEqual(code, 0)
        row=self.conn.execute('SELECT * FROM tasks WHERE task_id=?',(legacy['task_id'],)).fetchone()
        preflight=tasks.claim_preflight(self.conn,row,self.root)
        self.assertEqual(preflight.code,'STAGE_POLICY')
        self.assertIn('TASK_OUTSIDE_ACTIVE_STAGE',preflight.reason)
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (legacy['task_id'],)).fetchone()['state'], 'READY')
        self.assertEqual(self.conn.execute('SELECT COUNT(*) FROM worker_leases').fetchone()[0],0)

    def test_30_program_exhausted_no_legacy_or_unscoped_scout(self):
        tasks, active, legacy = self.seeded_auto_dispatch()
        self.conn.execute('UPDATE tasks SET state=? WHERE task_id=?',
                          ('DONE', active['task_id']))
        self.conn.commit()
        plan = tasks.build_refill_plan(self.conn, self.root, 0, held=0)
        self.assertEqual(plan['spawn_tasks'], [])
        self.assertEqual(plan['hm'], 0)
        self.assertEqual(plan['generator_n'], 0)
        self.assertFalse(plan['generation_need'])
        self.assertEqual(plan['total_planned_spawn'], 0)
        arg = self.args(task='', lane='process', run_id='RUN-NO-READY',
                        owner_role='CHILD_WORKER', agent='fixture-worker')
        with contextlib.redirect_stdout(io.StringIO()):
            code = tasks.cmd_claim(arg)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (legacy['task_id'],)).fetchone()['state'], 'READY')

    def test_31_invalid_program_stays_invalid_without_overriding_stage(self):
        tasks, active, legacy = self.seeded_auto_dispatch(with_architecture=True)
        self.put(pg.PROGRAM_PATH, '{malformed')
        with self.assertRaises(pg.ProgramError):
            pg.program_plan(self.root)
        rows=tasks.dispatchable_hm_rows(self.conn,self.root)
        self.assertEqual([row['task_id'] for row in rows],[self.architecture['task_id']])
        plan=tasks.build_refill_plan(self.conn,self.root,0,held=0)
        self.assertEqual(plan['spawn_tasks'],[self.architecture['task_id']])
        self.assertEqual(plan['auto_dispatch_scope'],'STRICT_STAGE_POLICY')
        arg = self.args(task='', lane='architecture', run_id='RUN-BAD-MANIFEST',
                        owner_role='CHILD_WORKER', agent='fixture-worker')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tasks.cmd_claim(arg),0)
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (self.architecture['task_id'],)).fetchone()['state'],'CLAIMED')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (active['task_id'],)).fetchone()['state'],'READY')
        self.assertEqual(self.conn.execute('SELECT state FROM tasks WHERE task_id=?',
                         (legacy['task_id'],)).fetchone()['state'], 'READY')

    def test_32_single_mode_never_spawns_despite_ready(self):
        tasks, active, legacy = self.seeded_auto_dispatch()
        config = self.root / 'config/coordinator.toml'
        config.write_text(config.read_text(encoding='utf-8').replace(
            "EXECUTION_MODE='THUNDER'", "EXECUTION_MODE='SINGLE'"), encoding='utf-8')
        plan = tasks.build_refill_plan(self.conn, self.root, 0, held=0)
        self.assertEqual(plan['spawn_tasks'], [])
        self.assertEqual(plan['action'], 'SINGLE_NO_REFILL')
        self.assertEqual(plan['auto_dispatch_scope'], 'ACTIVE_PROGRAM')

    def test_33_incorrect_program_marker_never_joins_auto_dispatch(self):
        tasks, active, legacy = self.seeded_auto_dispatch(with_architecture=True)
        impostor = copy.deepcopy(active)
        impostor['task_id'] = 'TASK-LF-IMPOSTOR'
        impostor['route_key'] = 'impostor:unapproved'
        impostor['novelty_key'] = 'impostor:unapproved'
        tasks.insert_task_row(self.conn, tasks.rec_to_row(impostor))
        self.conn.commit()
        self.assertIn('TASK_REMOVED_FROM_PROGRAM',pg.preflight_program_task(self.root,{'jsonl_raw':json.dumps(impostor)}))
        rows = tasks.dispatchable_hm_rows(self.conn, self.root)
        self.assertEqual([r['task_id'] for r in rows], [self.architecture['task_id']])

    def test_11_base_contract_validation(self):
        portfolio={'schema':'TRUSTED_BASE_PORTFOLIO_V1','assets':[]}
        self.put('docs/registry/base_contracts.json',portfolio)
        bad={'asset_id':'A'}
        self.assertNotEqual(self.call('create',transaction_id='TX-BAD-BASE',expected_writes=json.dumps(['docs/registry/base_contracts.json']),operations=json.dumps([{'op':'UPSERT_BASE_CONTRACT','record':bad}])),0)



class NativeSupervisorInitializationTests(unittest.TestCase):
    def test_broker_identity_check_stays_at_recovery_consumption(self):
        import importlib.util
        import sys
        import build_runner
        import main_cli
        name = "native_supervisor_failure_recovery_r131"
        path = Path(main_cli.__file__).resolve().with_name(name + ".py")
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        with patch.object(build_runner, "_science_native_grant_api",
                          side_effect=ValueError("SYNTHETIC_BROKER_SOURCE_CHANGED")) as gate:
            with patch.dict(sys.modules, {name: module}):
                spec.loader.exec_module(module)
                self.assertEqual(Path(module.__file__).resolve(), path)
                self.assertEqual(Path(module.__spec__.origin).resolve(), path)
                gate.assert_not_called()
                args = argparse.Namespace(_control_plane="main", root=str(path.parents[2]),
                                          db="not-opened", phase="inspect")
                with patch.object(module, "canonical_database",
                                  side_effect=AssertionError("DATABASE_BEFORE_IDENTITY_GATE")) as database:
                    with self.assertRaisesRegex(ValueError, "SYNTHETIC_BROKER_SOURCE_CHANGED"):
                        module.cmd_recover_native_supervisor(args)
                database.assert_not_called()
                for entry, count in (("validate_original_payload", 5),
                                     ("current_repair_owner", 2),
                                     ("original_authority", 6),
                                     ("authorization", 3), ("history", 2)):
                    with self.subTest(entry=entry):
                        with self.assertRaisesRegex(ValueError, "SYNTHETIC_BROKER_SOURCE_CHANGED"):
                            getattr(module, entry)(*([None] * count))
                self.assertEqual(gate.call_count, 6)



class CompletionControlReaderTests(unittest.TestCase):
    """Tiny owner-boundary fixtures; no native or mathematical certification."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "docs" / "registry").mkdir(parents=True)
        (self.root / "campaign").mkdir()
        original_path = list(sys.path)
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), original_path))

    def _registry(self, status="OPEN", semantic=""):
        row = {"theorem_id": "SYNTHETIC-CONTROL", "proof_terminal_status": status,
               "semantic_verdict": semantic, "source_type": "MONOGRAPH"}
        path = self.root / "docs" / "registry" / "theorems.jsonl"
        path.write_text(json.dumps(row) + "\n", encoding="utf-8")
        return path

    @contextlib.contextmanager
    def _gates(self):
        import importlib.util
        source = Path(__file__).resolve().parents[2] / "docs" / "registry" / "completion_gates.py"
        path = self.root / "docs" / "registry" / "completion_gates.py"
        path.write_bytes(source.read_bytes())
        spec = importlib.util.spec_from_file_location("completion_gates", path)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"completion_gates": module}):
            spec.loader.exec_module(module)
            self.assertEqual(Path(module.__spec__.origin).resolve(), path.resolve())
            yield module

    @contextlib.contextmanager
    def _owner_failure(self, owner, dependency, attribute, error_type=ImportError):
        """Inject a call-time owner lookup failure after real static initialization.

        Static dependency initialization may now fail before this API is usable.
        This fixture covers its public call boundary, not the retired lazy-import
        initialization contract.
        """
        import ast
        import importlib.util
        import marshal
        import types
        path = Path(__file__).with_name(owner + ".py").resolve()
        name = "_completion_control_fault_" + owner
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        attempts = []
        with patch.dict(sys.modules, {name: module}):
            spec.loader.exec_module(module)
            self.assertEqual(Path(module.__file__).resolve(), path)
            self.assertEqual(Path(module.__spec__.origin).resolve(), path)
            self.assertIs(module.__loader__, spec.loader)
            raw = path.read_bytes()
            compiled = compile(raw, str(path), "exec", dont_inherit=True, optimize=0)
            expected = {c.co_name: c for c in compiled.co_consts if isinstance(c, types.CodeType)}
            functions = [n.name for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef)]
            self.assertTrue(functions)
            for function in functions:
                code = getattr(module, function).__code__
                self.assertEqual(code.co_filename, str(path))
                self.assertEqual(marshal.dumps(code, 2), marshal.dumps(expected[function], 2))
            actual = getattr(module, "_static_" + dependency)
            self.assertIs(actual, sys.modules[dependency])
            dependency_path = path.with_name(dependency + ".py")
            self.assertEqual(Path(actual.__file__).resolve(), dependency_path)
            self.assertEqual(Path(actual.__spec__.origin).resolve(), dependency_path)
            namespace = actual.__dict__
            original = namespace[attribute]
            self.assertTrue(callable(original))
            missing = object()
            original_getattr = namespace.get("__getattr__", missing)

            def fail_attribute(name):
                if name == attribute:
                    attempts.append((dependency, name))
                    raise error_type("SYNTHETIC_OWNER_FAILURE:" + dependency)
                if original_getattr is not missing:
                    return original_getattr(name)
                raise AttributeError(name)

            try:
                del namespace[attribute]
                namespace["__getattr__"] = fail_attribute
                yield module, attempts, namespace
            finally:
                namespace[attribute] = original
                if original_getattr is missing:
                    namespace.pop("__getattr__", None)
                else:
                    namespace["__getattr__"] = original_getattr

    def test_projection_fix_stays_between_registry_and_current_evidence(self):
        import completion_check as writer
        import completion_evidence as reader
        import receipt_reconstruction as receipts
        registry = self._registry()
        coverage = self.root / "docs" / "COVERAGE.md"
        coverage.write_text("stale projection\n", encoding="utf-8")
        events = []
        real_certificate = reader.validate_full_completion_certificate

        def audit(row):
            events.append("registry")
            return [], []

        def certificate(**kwargs):
            events.append("certificate")
            self.assertEqual(kwargs["registry_bytes"], registry.read_bytes())
            return real_certificate(**kwargs)

        def reconstruct(**kwargs):
            events.append("receipts")
            self.assertTrue(kwargs["check_cert_build"])
            self.assertEqual(kwargs["root"], self.root)
            return {"verdict": "PASS", "counts": {"total": 1}, "issues": [], "issue_count": 0}

        def sync(root):
            self.assertEqual(root, self.root)
            events.append("fix")
            coverage.write_text("SOURCE_AUDIT_FULL:              1 / 1\n"
                                "OPEN / MAIN CLASSIFICATION:     1\n", encoding="utf-8")
            return True, "synthetic projection repair"

        with self._gates() as gates, \
             patch.object(gates, "audit_gates_for", side_effect=audit), \
             patch.object(reader, "validate_full_completion_certificate", side_effect=certificate), \
             patch.object(receipts, "reconstruct", side_effect=reconstruct), \
             patch.object(receipts.check_declaration_in_cert_build, "_idx_cache", None, create=True), \
             patch.object(writer, "sync_docs", side_effect=sync) as repair:
            observed = reader.read_completion_evidence(self.root)
            self.assertEqual(observed["status"], "INCONSISTENT")
            self.assertFalse(observed["full_claim_allowed"])
            self.assertEqual(events, ["registry", "certificate", "receipts"])
            repair.assert_not_called()
            events.clear()
            fixed = writer.run_completion_check(self.root, fix=True)
            self.assertEqual(events, ["registry", "fix", "certificate", "receipts"])
            repair.assert_called_once_with(self.root)
            self.assertEqual(fixed["status"], "CONTINUE")
            self.assertEqual(fixed["completion_certificate"]["status"], "MISSING")
            self.assertFalse(fixed["full_claim_allowed"])

    def test_terminal_claim_still_needs_proof_and_semantic_gates(self):
        import completion_evidence as reader
        import receipt_reconstruction as receipts
        self._registry("SOURCE_PROOF_FULL", "UNVERIFIED")
        (self.root / "docs" / "COVERAGE.md").write_text(
            "SOURCE_AUDIT_FULL:              1 / 1\n"
            "OPEN / MAIN CLASSIFICATION:     0\n", encoding="utf-8")
        with self._gates() as gates, \
             patch.object(gates, "audit_gates_for", return_value=([], [])), \
             patch.object(gates, "proof_gates_for", return_value=([], ["SYNTHETIC_UNPAID_PROOF"])) as proof, \
             patch.object(receipts, "reconstruct",
                          return_value={"verdict": "PASS", "counts": {"total": 1}, "issues": [], "issue_count": 0}), \
             patch.object(receipts.check_declaration_in_cert_build, "_idx_cache", None, create=True):
            result = reader.read_completion_evidence(self.root)
        self.assertEqual(proof.call_count, 1)
        self.assertEqual(result["status"], "INCONSISTENT")
        self.assertEqual(result["proof_gate_failure_count"], 1)
        self.assertEqual(result["semantic_gate_failure_count"], 1)
        self.assertIn("SYNTHETIC_UNPAID_PROOF", result["reason"])
        self.assertFalse(result["full_claim_allowed"])

    def test_actual_import_failures_preserve_bridge_error_boundary(self):
        # Keep this method identity while replacing its retired import-time fault.
        for error_type in (ImportError, RuntimeError):
            with self.subTest(error_type=error_type.__name__), \
                 self._owner_failure("agent_bridge", "program_completion",
                                     "run_scoped_completion", error_type) as (module, attempts, namespace):
                self.assertEqual(attempts, [])
                result = module._completion_check(self.root)
                self.assertEqual(result, {"status": "ERROR",
                    "reason": "completion_check failed: SYNTHETIC_OWNER_FAILURE:program_completion"})
                self.assertEqual(attempts, [("program_completion", "run_scoped_completion")])
                calls = []
                for marker in ("FIRST_RECOVERY", "FRESH_OWNER_LOOKUP"):
                    expected = {"status": "CONTINUE", "reason": marker}

                    def recovered(_expected=expected, **kwargs):
                        calls.append(kwargs)
                        return _expected

                    namespace["run_scoped_completion"] = recovered
                    self.assertIs(module._completion_check(self.root), expected)
                self.assertEqual(calls, [{"root": self.root, "scope": "active", "fix": False}] * 2)
                self.assertEqual(len(attempts), 1)

    def test_supplied_truth_snapshot_bypasses_actual_failed_import(self):
        for error_type in (ImportError, RuntimeError):
            with self.subTest(error_type=error_type.__name__), \
                 self._owner_failure("truth_snapshot", "program_completion",
                                     "run_scoped_completion", error_type) as (module, attempts, namespace):
                result = module.build_snapshot_markdown(
                    self.root, {"project_state": "NOT_COMPLETE", "full_claim_allowed": False})
                self.assertIn("FULL_LEAN_CLAIM_ALLOWED=false", result)
                self.assertEqual(attempts, [])
                with self.assertRaisesRegex(error_type, "SYNTHETIC_OWNER_FAILURE:program_completion"):
                    module.build_snapshot_markdown(self.root)
                self.assertEqual(attempts, [("program_completion", "run_scoped_completion")])
                calls = []
                for marker in ("FIRST_RECOVERY", "FRESH_OWNER_LOOKUP"):
                    def recovered(_marker=marker, **kwargs):
                        calls.append(kwargs)
                        return {"project_state": _marker, "full_claim_allowed": False}

                    namespace["run_scoped_completion"] = recovered
                    result = module.build_snapshot_markdown(self.root)
                    self.assertIn("PROJECT_STATE=" + marker, result)
                    self.assertIn("FULL_LEAN_CLAIM_ALLOWED=false", result)
                self.assertEqual(calls, [{"root": self.root, "scope": "active", "fix": False}] * 2)
                self.assertEqual(len(attempts), 1)

    def test_manual_stop_precedes_actual_guard_import_failure(self):
        stop = self.root / "campaign" / "STOP"
        payload = {"terminationReason": "model_stop", "final_response": "All proofs are complete"}
        for error_type in (ImportError, RuntimeError):
            stop.write_text("synthetic manual stop\n", encoding="utf-8")
            with self.subTest(error_type=error_type.__name__), \
                 self._owner_failure("antigravity_stop_gate", "agent_bridge",
                                     "evaluate_completion_claim_guard", error_type) as (module, attempts, namespace), \
                 patch.object(module, "run_completion_check",
                              side_effect=AssertionError("reader called before failed guard lookup")) as reader:
                manual = module.evaluate_stop(payload, root=self.root)
                self.assertEqual(manual["decision"], "stop")
                self.assertIn("manually stopped", manual["reason"])
                self.assertEqual(attempts, [])
                reader.assert_not_called()
                stop.unlink()
                rejected = module.evaluate_stop(payload, root=self.root)
                self.assertEqual(rejected["decision"], "deny")
                self.assertTrue(rejected["false_completion_claim_detected"])
                self.assertIn("Guard error: SYNTHETIC_OWNER_FAILURE:agent_bridge", rejected["reason"])
                self.assertEqual(attempts, [("agent_bridge", "evaluate_completion_claim_guard")])
                reader.assert_not_called()
                reader.side_effect = None
                reader.return_value = {"status": "CONTINUE"}
                calls = []
                for marker in ("FIRST_RECOVERY", "FRESH_OWNER_LOOKUP"):
                    def recovered(check, response, _marker=marker):
                        calls.append((check, response))
                        return {"decision": "deny", "feedback": _marker}

                    namespace["evaluate_completion_claim_guard"] = recovered
                    decision = module.evaluate_stop(payload, root=self.root)
                    self.assertEqual(decision["decision"], "deny")
                    self.assertEqual(decision["reason"], marker)
                self.assertEqual(reader.call_count, 2)
                reader.assert_called_with(root=self.root, fix=False)
                self.assertEqual(calls, [(reader.return_value, payload["final_response"])] * 2)
                self.assertEqual(len(attempts), 1)

if __name__ == '__main__': unittest.main(verbosity=2)
