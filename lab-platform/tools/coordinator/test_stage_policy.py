"""Isolated production-path regressions for strict stage admission.

Every database and task mutation is confined to TemporaryDirectory fixtures.
No Lean/Lake, production credentials, or production database is used.
"""
from __future__ import annotations

import transaction_validation
import ast
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import stage_policy as sp
import tasks
import operations
import transactions
import test_certification_task_contract as certification_fixtures
from main_cli import build_parser
from store import connect, rec_to_row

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


class StageFixture(unittest.TestCase):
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

    def command(self, argv):
        args = build_parser().parse_args(argv)
        args.root, args.db = str(self.root), str(self.db)
        args.jsonl = str(self.root / "docs/dispatch/tasks.jsonl")
        args._control_plane = "main"
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = args.func(args)
        return rc, out.getvalue()

    def thunder(self):
        self.write("config/coordinator.toml", CONFIG.replace("'SINGLE'","'THUNDER'"))
        # This is fixture initialization, not a production mode transition.
        tasks.meta_set(self.conn, tasks.EXECUTION_MODE_META, "THUNDER")

    def claim_child(self, tid, run="RUN-STAGE-TEST", worker="/root/stage-test"):
        self.thunder()
        rc,out=self.command(["claim","--actor","main","--task",tid,
                             "--run-id",run,"--agent",worker,"--owner-role","CHILD_WORKER"])
        self.assertEqual(rc,0,out)
        return run,worker

    def tx(self, card):
        return {
            "task_id":"MAIN-TEST", "expected_writes":["docs/dispatch/tasks.jsonl"],
            "operations":[{"op":"CREATE_FOLLOWUP_TASK","record":card}],
            "preconditions":[], "postconditions":[],
        }


class StagePolicyTests(StageFixture):
    def test_live_stage_cannot_be_unlocked_by_event_or_prose(self):
        self.write(sp.CONTRACT,"REQ-FPG-034 ARCH7_FINAL_ACCEPTED P02_FULLY_CERTIFIED")
        for gate in (sp.GATE_A,sp.GATE_B):
            self.conn.execute(
                "INSERT INTO events(ts,event_type,payload) VALUES(?,?,?)",
                ("2026-11-15T00:00:00Z","STAGE_GATE_ACCEPTED",json.dumps({
                    "kind":"STAGE_GATE_ACCEPTED","gate":gate,"decision":"ACCEPTED",
                    "actor":"MAIN","validated_by":"MAIN_STAGE_GATE_V1",
                    "evidence_ref":"actually-present.json"})))
        self.write("actually-present.json",{"status":"PASS"})
        snap=sp.current_stage(self.conn,self.root)
        self.assertEqual(snap.stage,sp.STAGE_A)
        self.assertEqual(snap.basis,"ARCH7_GATE_UNSATISFIED_OR_NOT_VERIFIED")
        # The verifier is implemented; unverified prose/events still do not
        # satisfy its authority gate or move the project out of Stage A.
        self.assertTrue(snap.acceptance_producer_implemented)
        self.conn.executemany("INSERT INTO events(ts,event_type,payload) VALUES(?,?,?)",
            [("2026-11-15T01:00:00Z","PROGRESS","{}")]*4010)
        self.assertEqual(sp.current_stage(self.conn,self.root),snap)

    def test_missing_or_invalid_authority_and_event_schema_fail_closed(self):
        tid=self.add(self.card())
        for rel in (sp.CONTRACT,sp.REQUIREMENTS):
            p=self.root/rel
            original=p.read_text(encoding="utf-8")
            p.unlink()
            self.assertIn("MISSING_CURRENT",sp.preflight_error(self.conn,self.root,self.row(tid)))
            self.assertFalse(tasks.dispatchable_hm_rows(self.conn,self.root))
            self.write(rel,"unrelated")
            self.assertIn("NOT_BOUND",sp.preflight_error(self.conn,self.root,self.row(tid)))
            self.write(rel,original)
        with contextlib.closing(sqlite3.connect(":memory:")) as bare:
            self.assertEqual(sp.preflight_error(bare,self.root,self.row(tid)),
                             "ARCH7_AUTHORITY_INVALID:no such table: events")

    def test_pure_future_selectors_do_not_change_live_gate(self):
        p02=self.card("TASK-FRONTIER-P02-TEST",lane="frontier",cls="PROOF")
        p05=self.card("TASK-FRONTIER-P05-TEST",lane="frontier",cls="PROOF")
        self.assertTrue(sp.task_allowed(sp.STAGE_B,p02))
        self.assertFalse(sp.task_allowed(sp.STAGE_B,p05))
        self.assertTrue(sp.task_allowed(sp.STAGE_C,p05))
        self.assertFalse(sp.task_allowed("UNKNOWN",p02))
        self.assertEqual(sp.current_stage(self.conn,self.root).stage,sp.STAGE_A)
        disguised=self.card(cls="PROOF")
        self.assertFalse(sp.task_allowed(sp.STAGE_A,disguised))

    def test_actual_preflight_and_explicit_claim_reject_cross_stage(self):
        for problem in ("P02","P05"):
            tid=self.add(self.card("TASK-FRONTIER-"+problem+"-TEST",lane="frontier",cls="PROOF"))
            pf=tasks.claim_preflight(self.conn,self.row(tid),self.root)
            self.assertFalse(pf.ok)
            self.assertEqual(pf.code,"STAGE_POLICY")
            rc,out=self.command(["claim","--actor","main","--task",tid,"--run-id","RUN-BAD"])
            self.assertNotEqual(rc,0,out)
            self.assertEqual(self.row(tid)["state"],"READY")
            self.assertEqual(self.row(tid)["owner_run_id"],"")

    def test_arch_claim_and_start_are_real_and_legacy_claimed_is_refused(self):
        arch=self.add(self.card())
        rc,out=self.command(["claim","--actor","main","--task",arch,"--run-id","RUN-ARCH"])
        self.assertEqual(rc,0,out)
        rc,out=self.command(["start",arch,"--actor","main","--run-id","RUN-ARCH"])
        self.assertEqual(rc,0,out)
        p05=self.add(self.card("TASK-FRONTIER-P05-OLD",lane="frontier",cls="PROOF"))
        self.conn.execute("UPDATE tasks SET state='CLAIMED',owner_run_id='RUN-OLD',owner_role='MAIN_INLINE',heartbeat=? WHERE task_id=?",
                          (tasks.now_iso(),p05))
        rc,out=self.command(["start",p05,"--actor","main","--run-id","RUN-OLD"])
        self.assertNotEqual(rc,0,out)
        self.assertIn("STAGE_POLICY",out)
        self.conn.execute("UPDATE tasks SET state='RUNNING' WHERE task_id=?",(p05,))
        rc,out=self.command(["start",p05,"--actor","main","--run-id","RUN-OLD"])
        self.assertEqual(rc,0,out)
        rc,_=self.command(["start",p05,"--actor","main","--run-id","WRONG"])
        self.assertNotEqual(rc,0)

    def test_auto_pool_ignores_old_program_but_retains_dependency_value_and_lock_gates(self):
        arch=self.add(self.card())
        p05=self.add(self.card("TASK-FRONTIER-P05-TEST",lane="frontier",cls="PROOF"))
        dep=self.add(self.card("TASK-ARCHITECTURE-DEP",depends_on=["MISSING"]))
        low=self.add(self.card("TASK-ARCHITECTURE-LOW",dispatch_value="LOW"))
        with mock.patch.object(tasks,"active_auto_dispatch_ids",return_value=frozenset({p05})):
            self.assertEqual([r["task_id"] for r in tasks.dispatchable_hm_rows(self.conn,self.root)],[arch])
            rc,out=self.command(["claim","--actor","main","--run-id","RUN-AUTO"])
            self.assertEqual(rc,0,out)
            self.assertIn("TASK_ID="+arch,out)
        self.assertEqual(tasks.claim_preflight(self.conn,self.row(dep),self.root).code,"DEPS")
        self.assertEqual(tasks.claim_preflight(self.conn,self.row(low),self.root).code,"LOW")
        conflict=self.add(self.card("TASK-ARCHITECTURE-CONFLICT",
                         write_set=["tools/coordinator/"+arch+".py"]))
        self.assertEqual(tasks.claim_preflight(self.conn,self.row(conflict),self.root).code,"CONFLICT")

    def test_refill_is_stage_scoped_without_generic_scout_generation(self):
        self.thunder()
        arch=self.add(self.card())
        self.add(self.card("TASK-FRONTIER-P05-TEST",lane="frontier",cls="PROOF"))
        plan=tasks.build_refill_plan(self.conn,self.root,0,held=0)
        self.assertEqual(plan["auto_dispatch_scope"],"STRICT_STAGE_POLICY")
        self.assertEqual(plan["spawn_tasks"],[arch])
        self.assertFalse(plan["generation_need"])
        self.assertEqual(plan["generator_n"],0)

    def test_transaction_validation_and_apply_recheck_stage_and_authority(self):
        p05=self.card("TASK-FRONTIER-P05-NEW",lane="frontier",cls="PROOF")
        record=self.tx(p05)
        errors,_=transaction_validation.transaction_validate_record(self.root,self.conn,record)
        self.assertTrue(any("STAGE_POLICY" in e for e in errors),errors)
        with self.assertRaisesRegex(ValueError,"FOLLOWUP_TASK_STAGE_POLICY"):
            transactions.apply_transaction_operations(self.conn,self.root,record)
        arch=self.tx(self.card("TASK-ARCHITECTURE-NEW"))
        errors,_=transaction_validation.transaction_validate_record(self.root,self.conn,arch)
        self.assertFalse(errors,errors)
        before=(self.root/"docs/dispatch/tasks.jsonl").read_bytes()
        (self.root/sp.REQUIREMENTS).unlink()
        with self.assertRaisesRegex(ValueError,"MISSING_CURRENT"):
            transactions.apply_transaction_operations(self.conn,self.root,arch)
        self.assertEqual((self.root/"docs/dispatch/tasks.jsonl").read_bytes(),before)

    def test_historical_replay_is_allowed_but_changed_nonstage_record_is_not(self):
        old=self.card("TASK-FRONTIER-P05-HISTORY",lane="frontier",cls="PROOF",state="DONE")
        self.add(old)
        self.assertEqual(transaction_validation.followup_task_stage_errors(
            self.conn,self.root,self.tx(old)["operations"]),[])
        for field,value in (("target","new science"),("write_set",["FinitePGroups/New.lean"]),("state","READY")):
            changed=copy.deepcopy(old);changed[field]=value
            self.assertTrue(transaction_validation.followup_task_stage_errors(
                self.conn,self.root,self.tx(changed)["operations"]))
        self.assertEqual(self.row(old["task_id"])["state"],"DONE")

    def test_spawn_requires_stage_task_live_owner_and_correct_actual_ack_actor(self):
        arch=self.add(self.card())
        run,worker=self.claim_child(arch)
        for argv in (
            ["spawn-alloc","--actor","main","--holder",run],
            ["spawn-alloc","--actor","main","--task",arch,"--holder","WRONG"],
        ):
            rc,out=self.command(argv)
            self.assertNotEqual(rc,0,out)
        rc,out=self.command(["spawn-alloc","--actor","main","--task",arch,"--holder",run])
        self.assertEqual(rc,0,out)
        fields=dict(line.split("=",1) for line in out.splitlines() if "=" in line)
        oid=fields["OUTBOX_ID"]
        for actor in ("/root/other",run,""):
            rc,out=self.command(["spawn-ack","--actor","main","--outbox-id",oid,"--host-actor-id",actor])
            self.assertNotEqual(rc,0,out)
            self.assertEqual(self.conn.execute("SELECT state FROM spawn_outbox WHERE outbox_id=?",(oid,)).fetchone()[0],"PENDING")
        rc,out=self.command(["spawn-ack","--actor","main","--outbox-id",oid,"--host-actor-id",worker])
        self.assertEqual(rc,0,out)

    def test_spawn_refuses_expired_fenced_and_out_of_stage_current_children(self):
        arch=self.add(self.card())
        run,worker=self.claim_child(arch)
        self.conn.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z'")
        self.assertIn("LEASE_MISMATCH",tasks._stage_spawn_owner_error(self.conn,self.row(arch),run))
        self.conn.execute("UPDATE worker_leases SET expires_at='2099-01-01T00:00:00Z',fencing_generation=99")
        self.assertIn("LEASE_MISMATCH",tasks._stage_spawn_owner_error(self.conn,self.row(arch),run))
        p05=self.add(self.card("TASK-FRONTIER-P05-CLAIMED",lane="frontier",cls="PROOF"))
        self.conn.execute("UPDATE tasks SET state='CLAIMED',owner_run_id=?,owner_role='CHILD_WORKER' WHERE task_id=?",(run,p05))
        rc,out=self.command(["spawn-alloc","--actor","main","--task",p05,"--holder",run])
        self.assertNotEqual(rc,0,out)
        self.assertIn("OUTSIDE_ACTIVE_STAGE",out)

    def test_snapshot_wrapper_is_preserved(self):
        source=Path(tasks.__file__).read_text(encoding="utf-8")
        node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)
                  and n.name=="dispatchable_hm_rows")
        self.assertIn("frontier_snapshot_read",[ast.unparse(x) for x in node.decorator_list])

    def test_plan_qualification_error_is_not_a_legal_empty_queue(self):
        old={"mode":"EXPLICIT","selected_frontier":"P05-OLD","score":"OLD",
             "why":"OLD_PROGRAM","frontier_actionable":True,"residual_obligation":"",
             "actionability_reason":"READY","alternatives":[],"channels":["math"],
             "saturated_clusters":[],"forbid_further_mint":[],"next_representation":"",
             "ask_user":"","forbidden":[],"ladder":[]}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(operations,"active_program",return_value=False))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"load_direction",return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"findings_cluster_counts",return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"plan_from_direction",return_value=old))
            stack.enter_context(mock.patch.object(operations,"planner_guidance",return_value={}))
            stack.enter_context(mock.patch.object(operations,"_claimable_ready_frontier",
                                                    side_effect=sqlite3.OperationalError("read failed")))
            rc,out=self.command(["plan"])
        self.assertNotEqual(rc,0,out)
        self.assertIn("GLOBAL_READY_PREFLIGHT_ERROR",out)
        self.assertIn("FRONTIER_ACTIONABLE=FALSE",out)
        self.assertNotIn("NO_STAGE_A_CLAIMABLE_TASK",out)
        self.assertNotIn("SELECTED_FRONTIER=P05-OLD",out)

    def test_plan_current_stage_overrides_old_actionable_program_and_status_is_readonly(self):
        arch=self.add(self.card())
        p05=self.add(self.card("TASK-FRONTIER-P05-TEST",lane="frontier",cls="PROOF"))
        old={"mode":"EXPLICIT","selected_frontier":p05,"score":"OLD",
             "why":"OLD_PROGRAM","frontier_actionable":True,"residual_obligation":"",
             "actionability_reason":"READY","alternatives":[],"channels":["math"],
             "saturated_clusters":[],"forbid_further_mint":[],"next_representation":"",
             "ask_user":"","forbidden":[],"ladder":[]}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(operations,"active_program",return_value=False))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"load_direction",return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"findings_cluster_counts",return_value={}))
            stack.enter_context(mock.patch.object(operations.architecture_policy,"plan_from_direction",return_value=old))
            stack.enter_context(mock.patch.object(operations,"planner_guidance",return_value={}))
            rc,out=self.command(["plan"])
        self.assertEqual(rc,0,out)
        self.assertIn("SELECTED_FRONTIER="+arch,out)
        self.assertIn("WHY=STRICT_STAGE_A",out)
        self.assertNotIn("SELECTED_FRONTIER="+p05,out)
        before=self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        rc,out=self.command(["status","--actor","main"])
        self.assertEqual(rc,0,out)
        self.assertIn("ACTIVE_STAGE="+sp.STAGE_A,out)
        self.assertIn("AUTO_DISPATCH_SCOPE=STRICT_STAGE_POLICY",out)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],before)


class R14MaintenancePolicyTests(StageFixture):
    """Exact Main-committed R14 file edits; no execution or mathematical authority."""

    def setUp(self):
        super().setUp()
        markers = "CURRENT_CANONICAL_ENTRY=R15\nUSER_REQUIREMENT=REQ-FPG-067\n"
        self.write(sp.R14_ENTRY, markers)
        self.write(sp.CURRENT_PLAN, markers)
        self.write(sp.REQUIREMENTS, "REQ-FPG-034\nREQ-FPG-064\nREQ-FPG-067\n")
        self.state = sp.StageSnapshot(sp.STAGE_B, "fixture-verified-arch7", True, sp.PERF_UNPAID)

    def r14_card(self, **changes):
        tid = "TASK-FRONTIER-20261127-R122-P02-R140-MAINTENANCE-CHECKER-DOCS"
        evidence = "work/session/R14-20261127/checker-docs/"
        card = self.card(tid, lane="verification", cls="INTEGRATION",
            owner_role="MAIN_INLINE", target="tools/check_coordinator_boundaries.py",
            route_key="R140_MAINTENANCE:REQ-FPG-064:CHECKER-DOCS",
            authorization_ref=sp.R14_PLAN, value_ref=sp.R14_PLAN,
            requirement_ids=["REQ-FPG-064"],
            read_set=[sp.R14_ENTRY, sp.R14_PLAN, sp.REQUIREMENTS],
            write_set=["tools/check_coordinator_boundaries.py",
                "tools/test_check_coordinator_boundaries.py",
                "tools/normalize_generated_docs.py", "tools/coordinator/stage_policy.py",
                *sorted(sp.R14_MAINTENANCE_DOCS), evidence, "work/resume/" + tid + ".md"],
            expected_artifact=evidence + "result.json")
        card.update(changes)
        return card

    def committed(self, card):
        """Private fixture with the exact transaction/receipt hash convention."""
        tid = self.add(card)
        txid = "TX-" + tid.split("-", 3)[3] + "-01"
        receipt_path = "work/receipts/" + txid + ".receipt.json"
        tx = {"actor": "main", "state": "COMMITTED", "transaction_id": txid,
            "task_id": tid, "receipt": receipt_path,
            "operations": [{"op": "CREATE_FOLLOWUP_TASK", "record": card}],
            "expected_writes": ["docs/dispatch/tasks.jsonl"],
            "files_changed": ["docs/dispatch/tasks.jsonl"],
            "operations_applied": ["CREATE_FOLLOWUP_TASK"]}
        signed = {k: v for k, v in tx.items() if k != "receipt"}
        signed.update(state="APPLYING", files_changed=[], operations_applied=[])
        digest = hashlib.sha256(json.dumps(signed, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        tx["record_sha256"] = digest
        receipt = {key: tx[key] for key in ("state", "transaction_id", "task_id",
            "files_changed", "operations_applied", "record_sha256")}
        self.write("work/transactions/" + txid + ".json", tx)
        self.write(receipt_path, receipt)
        return self.row(tid), txid, receipt_path

    def test_current_proposal_needs_exact_main_commit_before_dispatch(self):
        card = self.r14_card()
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card))
        row, _, _ = self.committed(card)
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, row))
        paid = sp.StageSnapshot(sp.STAGE_B, "fixture-verified-arch7", True, "PERF_ACCEPTED")
        self.assertFalse(sp.dispatch_allowed(paid, self.root, card))
        self.assertTrue(sp.dispatch_allowed(paid, self.root, row))

    def test_current_markers_do_not_replace_main_receipt_or_actor(self):
        row, txid, receipt = self.committed(self.r14_card())
        p = self.root / receipt
        original = p.read_bytes()
        p.unlink()
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, row))
        p.write_bytes(original)
        txpath = self.root / "work/transactions" / (txid + ".json")
        tx = json.loads(txpath.read_text(encoding="utf-8"))
        tx["actor"] = "worker"
        self.write(txpath.relative_to(self.root), tx)
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, row))

    def test_exact_python_launcher_scope_still_needs_main_commit(self):
        expected = {"tools/campaign/supervisor.py", "tools/coordinator/agent_bridge.cmd",
                    "tools/coordinator/agent_bridge.ps1"}
        self.assertEqual(sp.R14_MAINTENANCE_PYTHON_LAUNCHERS, expected)
        card = self.r14_card(target="tools/campaign/supervisor.py")
        card["write_set"].extend(sorted(expected))
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card))
        row, _, _ = self.committed(card)
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, row))
        for changes in ({"owner_role": "CHILD_WORKER"}, {"build_class": "B1"}, {"build_class": "B2"}):
            altered = dict(card, **changes)
            with self.subTest(changes=changes):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, altered, proposing=True))

    def test_python_launcher_exception_never_opens_similar_paths_or_directories(self):
        for path in ("tools/campaign/other.py", "tools/campaign/", "tools/campaign/supervisor.py/",
                "tools/campaign/../campaign/supervisor.py", "tools/coordinator/agent_bridge.CMD",
                "tools/coordinator/agent_bridge.cmd.bak", "tools/coordinator/other.cmd",
                "tools/coordinator/other.ps1", "tools/coordinator/agent_bridge.ps1/",
                "tools\\coordinator\\agent_bridge.cmd", "tools/coordinator/agent_bridge.cmd/../other.py"):
            card = self.r14_card()
            card["write_set"].append(path)
            with self.subTest(path=path):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))

    def test_new_launcher_paths_do_not_expand_an_already_committed_write_set(self):
        row, _, _ = self.committed(self.r14_card())
        changed = dict(row)
        changed["write_set"] = json.dumps(json.loads(changed["write_set"]) +
                                         ["tools/coordinator/agent_bridge.cmd"])
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))

    def test_runtime_write_scope_and_signed_contract_drift_are_refused(self):
        row, _, _ = self.committed(self.r14_card())
        changed = dict(row)
        changed["write_set"] = json.dumps(json.loads(changed["write_set"]) + ["tools/coordinator/new_file.py"])
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))
        changed = dict(row)
        card = json.loads(changed["jsonl_raw"])
        card["acceptance"] = "changed after Main committed the card"
        changed["jsonl_raw"] = json.dumps(card)
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))

    def test_no_lean_registry_database_source_binding_or_wide_write_authority(self):
        forbidden = ("FinitePGroups/Example.lean", ".coord/state.sqlite", "docs/registry/theorems.jsonl",
            "docs/dispatch/tasks.jsonl", "docs/requirements/USER_REQUIREMENTS.md", "tools/",
            "tools/coordinator/", "docs/", "work/session/", "tools/../outside.py",
            "tools/check_scope.py/", "tools/arbitrary.py", "tools/checks/nested.py",
            "work/resume/another-task.md", "work/session/R14-20261127/another-slice/")
        for path in forbidden:
            card = self.r14_card()
            card["write_set"].append(path)
            with self.subTest(path=path):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        for changes in ({"build_class": "B1"}, {"build_class": "B2"}, {"owner_role": "CHILD_WORKER"},
                {"requires_proof_route": True}, {"independent_verification": True},
                {"promotion_candidate": "YES"}, {"semantic_override_reason": "override"},
                {"source_bindings": [{"path": "FinitePGroups/Example.lean", "sha256": "a" * 64}]}):
            with self.subTest(changes=changes):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, self.r14_card(**changes), proposing=True))

    def test_exact_r14_refs_and_owned_evidence_are_required(self):
        for changes in ({"authorization_ref": sp.PERF_PLAN}, {"value_ref": sp.PERF_PLAN},
                {"route_key": "R140_MAINTENANCE:REQ-FPG-063:CHECKER-DOCS"},
                {"expected_artifact": "work/session/R14-20261127/another-slice/result.json"},
                {"target": "tools/check_unlisted.py"}, {"read_set": [sp.R14_PLAN]}):
            with self.subTest(changes=changes):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, self.r14_card(**changes), proposing=True))
        for relative in (sp.R14_ENTRY, sp.CURRENT_PLAN, sp.REQUIREMENTS):
            path = self.root / relative
            original = path.read_bytes()
            path.unlink()
            self.assertFalse(sp.dispatch_allowed(self.state, self.root, self.r14_card(), proposing=True))
            path.write_text("CURRENT_CANONICAL_ENTRY=R13.5\nREQ-FPG-063\n", encoding="utf-8")
            self.assertFalse(sp.dispatch_allowed(self.state, self.root, self.r14_card(), proposing=True))
            path.write_bytes(original)

    def test_explicit_typed_requirement_linkage_is_required(self):
        card = self.r14_card()
        card.pop("requirement_ids")
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        for ids in (None, "REQ-FPG-064", [], ["REQ-FPG-063"], ["REQ-FPG-064", True],
                    ["REQ-FPG-064", "REQ-FPG-064"], ["REQ-FPG-064", "unrelated"],
                    ["REQ-FPG-064", ["REQ-FPG-038"]]):
            with self.subTest(requirement_ids=ids):
                self.assertFalse(sp.dispatch_allowed(self.state, self.root,
                    self.r14_card(requirement_ids=ids), proposing=True))
        self.assertTrue(sp.dispatch_allowed(self.state, self.root,
            self.r14_card(requirement_ids=["REQ-FPG-038", "REQ-FPG-064"]), proposing=True))

    def test_r14_never_opens_other_stages(self):
        row, _, _ = self.committed(self.r14_card())
        for stage in (sp.STAGE_A, sp.STAGE_C):
            state = sp.StageSnapshot(stage, "fixture", True, "PERF_ACCEPTED")
            self.assertFalse(sp.dispatch_allowed(state, self.root, row))

    def test_legacy_coordinator_only_perf_shape_is_unchanged(self):
        tid = "TASK-FRONTIER-20261127-R122-P02-R140-INBOX-LINEAGE"
        evidence = "work/session/R14-20261127/inbox-lineage/"
        card = self.card(tid, lane="verification", cls="INTEGRATION", owner_role="MAIN_INLINE",
            target="tools/coordinator/theorem_tree_leaf.py", value_ref=sp.PERF_PLAN,
            authorization_ref=sp.R14_PLAN, expected_artifact=evidence + "result.json",
            write_set=["tools/coordinator/theorem_tree_leaf.py", evidence, "work/resume/" + tid + ".md"])
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        card["write_set"].append("tools/check_coordinator_boundaries.py")
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))


class R14CertificationPolicyTests(StageFixture):
    """Private card/ledger fixtures exercise production admission, never Lean."""

    committed = R14MaintenancePolicyTests.committed

    def setUp(self):
        super().setUp()
        markers = "CURRENT_CANONICAL_ENTRY=R15\nUSER_REQUIREMENT=REQ-FPG-067\n"
        self.write(sp.R14_ENTRY, markers)
        self.write(sp.CURRENT_PLAN, markers)
        self.write(sp.REQUIREMENTS, "REQ-FPG-034\nREQ-FPG-063\nREQ-FPG-064\nREQ-FPG-067\n")
        self.state = sp.StageSnapshot(sp.STAGE_B, "fixture-verified-arch7", True, sp.PERF_UNPAID)

    def certification_card(self, kind="HEADER"):
        helper = certification_fixtures.CertificationTaskTests()
        card = helper.card(kind)
        for ref in card["source_bindings"]:
            self.write(ref["path"], "private contract fixture:" + ref["path"])
        if kind == "LEAF":
            route = next(iter(helper.registry(card).values()))
            route.update(scope="Private admission fixture", hypotheses=["fixture"], conclusion="fixture",
                proof_ingredients=["fixture"], parameter_map={"G": "G"}, covered_nodes=["fixture"],
                not_covered=["full P02"], status="CURRENT", source_locator="fixture:1",
                topics=["LINEAR_ALGEBRA_CHARP"], excluded_domains=[], excluded_topics=[],
                conclusion_strength="INTERNAL_ELEMENTARY", source_version="fixture-v1")
            self.write("docs/LITERATURE_LEDGER.jsonl", "")
            self.write("docs/registry/LITERATURE_STOP.jsonl", "")
            self.write(sp.certification.REGISTRY, json.dumps(route) + "\n")
        return card

    def test_header_leaf_and_observer_need_actual_exact_main_commit(self):
        for kind in ("HEADER", "LEAF", "OBSERVE"):
            with self.subTest(kind=kind):
                card = self.certification_card(kind)
                self.assertTrue(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, card))
                row, _txid, receipt = self.committed(card)
                self.assertTrue(sp.dispatch_allowed(self.state, self.root, row))
                (self.root / receipt).unlink()
                self.assertFalse(sp.dispatch_allowed(self.state, self.root, row))

    def test_current_source_sha_and_projected_input_scope_are_required(self):
        row, _, _ = self.committed(self.certification_card())
        changed = dict(row)
        changed["read_set"] = "[]"
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))
        changed = dict(row)
        changed["owner_role"] = "MAIN_INLINE"
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))
        source = self.root / row["target"]
        original = source.read_bytes()
        source.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        self.assertEqual(source.stat().st_size, len(original))
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, row))

    def test_main_signed_subject_and_review_grade_cannot_drift(self):
        row, _, _ = self.committed(self.certification_card("LEAF"))
        raw = json.loads(row["jsonl_raw"])
        raw["certification_subject"]["source_grade"] = "TECHNICAL_HELPER"
        raw["independent_verification"] = False
        changed = rec_to_row(raw)
        self.assertTrue(sp._r14_certification_current(self.root, changed))
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, changed))

    def test_real_registry_invalid_domain_and_current_source_are_refused(self):
        card = self.certification_card("LEAF")
        self.assertTrue(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        path = self.root / sp.certification.REGISTRY
        route = json.loads(path.read_text(encoding="utf-8"))
        route["supported_domains"] = ["MATRIX_RINGS"]
        self.write(sp.certification.REGISTRY, json.dumps(route) + "\n")
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))
        card = self.certification_card("LEAF")
        self.write("article/P02/route-source.md", "changed source")
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))

    def test_malformed_observer_and_other_stages_remain_closed(self):
        card = self.certification_card()
        for stage in (sp.STAGE_A, sp.STAGE_C):
            state = sp.StageSnapshot(stage, "fixture", True, "PERF_ACCEPTED")
            self.assertFalse(sp.dispatch_allowed(state, self.root, card, proposing=True))
        card["task_id"] = card["task_id"].replace("-HEADER-", "-OBSERVE-")
        self.assertFalse(sp.dispatch_allowed(self.state, self.root, card, proposing=True))

    def test_paid_perf_does_not_bypass_r14_commit_preflight(self):
        row, _, receipt = self.committed(self.certification_card())
        (self.root / receipt).unlink()
        state = sp.StageSnapshot(sp.STAGE_B, "fixture", True, "PERF_ACCEPTED")
        with mock.patch.object(sp, "current_stage", return_value=state):
            self.assertEqual(sp.preflight_error(self.conn, self.root, row),
                "R14_CERTIFICATION_AUTHORITY_OR_INPUTS_INVALID:" + row["task_id"])


if __name__=="__main__":
    unittest.main()
