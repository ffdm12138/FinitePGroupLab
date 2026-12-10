"""Research admission tests: all transactions/state writes use temporary roots."""
from __future__ import annotations
import contextlib
import copy
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import frontier_continuation as fc
import frontier_planning as planning
import tasks
import stage_policy
from main_cli import build_parser
from store import connect
from transactions import cmd_transaction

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


class FrontierFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ft-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        if os.name == "nt":
            # Preserve a private long-path spelling through production Path.resolve.
            self.root = Path("\\\\?\\" + str(self.root))
        # This pre-R9 suite isolates frontier semantics in an explicitly
        # synthetic Stage C. Production has no phase-unlock bypass.
        self.stage_fixture = mock.patch.object(
            stage_policy, "current_stage",
            return_value=stage_policy.StageSnapshot(
                stage_policy.STAGE_C, "SYNTHETIC_LEGACY_FRONTIER_FIXTURE"))
        self.stage_fixture.start()
        self.addCleanup(self.stage_fixture.stop)
        self.write("config/coordinator.toml", CONFIG)
        self.write("THUNDER_GOAL_6PRO_R2_20261106.md", "Synthetic current R2 authority.")
        self.write(fc.TASKS_REL, "")
        self.write(fc.FINDINGS_REL, "")
        self.write("FinitePGroups/Source.lean", "-- fixture; no Lean execution")
        self.db = self.root / ".coord/state.sqlite"
        self.conn = connect(self.db, self.root)
        self.addCleanup(self.conn.close)
        self.scope = "FRONTIER-20261106-R2"

    def write(self, rel, value):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False),
                     encoding="utf-8")
        return p

    def card(self, name="SOURCE", *, track="RESEARCH_PROOF", depends=None, state="READY"):
        tid = "TASK-" + name
        return {
            "task_id": tid, "lane": "xcheck", "state": state, "priority": 2,
            "target": "Exact finite p-group question " + name,
            "task_class": "AUDIT", "dispatch_value": "HIGH",
            "route_key": "route:" + name, "route_id": "route:" + name,
            "novelty_key": "novelty:" + name, "depends_on": depends or [],
            "build_depends_on": [], "blocker": "", "reopen_token": "",
            "read_set": ["FinitePGroups/Source.lean", "docs/registry/findings.jsonl"],
            "write_set": ["work/session/" + self.scope + "/" + name],
            "deliverable": "Exact semantic and Lean evidence",
            "acceptance_condition": "Actual kernel and independent semantic gates",
            "expected_artifact": "work/session/" + self.scope + "/" + name + "/evidence.json",
            "hypothesis_slice": "Finite G, Group G, prime p, IsPGroup p G",
            "downstream_bearing": "Resolve exact research question", "independent_verification": True,
            "requires_proof_route": False, "session_label": self.scope, "build_class": "B1",
            "open_frontier": {
                "schema": fc.SCHEMA, "scope_id": self.scope,
                "admission_transaction_id": "TX-TEST-" + name,
                "authority": {"path": "THUNDER_GOAL_6PRO_R2_20261106.md",
                              "sha256": fc._file_hash(self.root / "THUNDER_GOAL_6PRO_R2_20261106.md")},
                "statement_track": track,
            },
        }

    def command(self, argv):
        args = build_parser().parse_args(argv)
        args.root, args.db = str(self.root), str(self.db)
        args.jsonl = str(self.root / fc.TASKS_REL)
        args._control_plane = "main"
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            rc = args.func(args)
        self.assertEqual(rc, 0, output.getvalue())
        return output.getvalue()

    def sync(self):
        tasks.sync_jsonl(self.conn, self.root / fc.TASKS_REL)

    def admit(self, card):
        txid = card["open_frontier"]["admission_transaction_id"]
        prefix = ["transaction", "--actor", "main"]
        self.command(prefix + ["create", "--transaction-id", txid, "--task-id", "MAIN-TEST",
                              "--expected-writes", json.dumps([fc.TASKS_REL]),
                              "--operations", json.dumps([{"op":"CREATE_FOLLOWUP_TASK", "record":card}])])
        self.command(prefix + ["validate", "--transaction-id", txid])
        self.command(prefix + ["apply", "--transaction-id", txid])
        self.sync()
        return card

    def row(self, tid):
        return self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()

    def findings(self, *records):
        self.write(fc.FINDINGS_REL, "\n".join(json.dumps(x) for x in records) + "\n")

    def finding(self, *, task="TASK-SOURCE", invalid=None, questions=None, verdict="CE"):
        return {"finding_id":"FIND-NEGATIVE", "task_id":task, "theorem_id":"THESIS-FIXTURE",
                "verdict":verdict, "assumptions":["Finite G","prime p","actual Lean antecedent"],
                "counterexample":"FinitePGroups/Source.lean", "reusable_lemma":"",
                "duplicate_of":"", "invalidated_routes":invalid or ["route:SOURCE"],
                "next_questions":questions if questions is not None else ["Prove the corrected finite subgroup statement with its actual extra assumption."],
                "novelty_key":"negative-fixture", "updated_at":"2026-11-06T00:00:00Z"}

    def set_state(self, tid, state, blocker=""):
        self.conn.execute("UPDATE tasks SET state=?,blocker=? WHERE task_id=?", (state, blocker, tid))
        records=fc._rows(self.root,fc.TASKS_REL,"task_id")
        records[tid]["state"]=state
        records[tid]["blocker"]=blocker
        self.write(fc.TASKS_REL,"\n".join(json.dumps(x) for x in records.values())+"\n")


class OpenFrontierAdmissionTests(FrontierFixture):
    def test_real_transaction_digest_and_eligible_task(self):
        self.admit(self.card())
        self.assertEqual(fc.admitted_ids(self.root), frozenset({"TASK-SOURCE"}))
        self.assertTrue(tasks.claim_preflight(self.conn,self.row("TASK-SOURCE"),self.root).ok)

    def test_each_policy_flag_blocks_marked_task(self):
        self.admit(self.card())
        for key in ("NEW_THEOREM_EXPLORATION","NEW_RESEARCH_FRONTIER_ADVANCE"):
            self.write("config/coordinator.toml",CONFIG.replace(key+"=true",key+"=false"))
            pf=tasks.claim_preflight(self.conn,self.row("TASK-SOURCE"),self.root)
            self.assertFalse(pf.ok)
            self.assertIn("RESEARCH_POLICY_DISABLED:"+key,pf.reason)
            self.assertEqual(fc.admitted_ids(self.root),frozenset())

    def test_unadmitted_task_is_not_eligible(self):
        card=self.card()
        self.write(fc.TASKS_REL,json.dumps(card)+"\n")
        self.sync()
        pf=tasks.claim_preflight(self.conn,self.row("TASK-SOURCE"),self.root)
        self.assertFalse(pf.ok)
        self.assertIn("transaction not found",pf.reason)

    def test_manifest_completion_and_signed_capture_are_distinct(self):
        from projections import write_shared_projection_manifest
        write_shared_projection_manifest(self.root)
        self.admit(self.card())
        tid = "TX-TEST-SOURCE"
        rel = "work/transactions/" + tid + ".json"
        tx = fc._committed_admission(self.root, tid)
        self.assertEqual(tx["projection_journal_result"]["status"], "EXACT_WRITES_RECONCILED")
        for key, value in (("capture_sha256", "0"*64),
                           ("paths", ["unrelated"]), ("changed_entries", ["unrelated"]),
                           ("outcome", "ROLLED_BACK")):
            changed = copy.deepcopy(tx)
            changed["projection_journal_result"][key] = value
            self.write(rel, changed)
            with self.assertRaisesRegex(fc.FrontierError, "PROJECTION_RESULT_MISMATCH"):
                fc._committed_admission(self.root, tid)
        changed = copy.deepcopy(tx)
        capture = changed["projection_journal_before"]
        capture["before"][fc.TASKS_REL]["size"] += 1
        changed["projection_journal_result"]["capture_sha256"] = hashlib.sha256(
            json.dumps(capture, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.write(rel, changed)
        with self.assertRaisesRegex(fc.FrontierError, "RECORD_DIGEST_MISMATCH"):
            fc._committed_admission(self.root, tid)

    def test_new_completion_cannot_hide_missing_or_unknown_metadata(self):
        self.admit(self.card())
        tid = "TX-TEST-SOURCE"
        rel = "work/transactions/" + tid + ".json"
        tx = fc._committed_admission(self.root, tid)
        self.assertEqual(tx["projection_journal_result"]["status"], "LEGACY_MANIFEST_ABSENT")
        for key in ("projection_journal_completed", "projection_journal_result"):
            changed = copy.deepcopy(tx)
            del changed[key]
            self.write(rel, changed)
            with self.assertRaisesRegex(fc.FrontierError, "PROJECTION_COMPLETION_INVALID"):
                fc._committed_admission(self.root, tid)
        changed = dict(tx, other_terminal_field=True)
        self.write(rel, changed)
        with self.assertRaisesRegex(fc.FrontierError, "RECORD_DIGEST_MISMATCH"):
            fc._committed_admission(self.root, tid)

    def test_receipt_cannot_redirect_projected_changes(self):
        self.admit(self.card())
        tid = "TX-TEST-SOURCE"
        tx = fc._committed_admission(self.root, tid)
        rel = tx["receipt"]
        receipt = json.loads((self.root / rel).read_text("utf-8"))
        receipt["files_changed"] = ["docs/registry/findings.jsonl"]
        self.write(rel, receipt)
        with self.assertRaisesRegex(fc.FrontierError, "ADMISSION_RECEIPT_MISMATCH"):
            fc._committed_admission(self.root, tid)

    def test_tampered_payload_and_task_cannot_keep_old_claimed_digest(self):
        card=self.admit(self.card())
        path=self.root/"work/transactions/TX-TEST-SOURCE.json"
        tx=json.loads(path.read_text())
        tx["operations"][0]["record"]["target"]="changed target"
        self.write(str(path.relative_to(self.root)),tx)
        card["target"]="changed target"
        self.write(fc.TASKS_REL,json.dumps(card)+"\n")
        self.sync()
        self.assertIn("ADMISSION_RECORD_DIGEST_MISMATCH",
                      fc.preflight_error(self.root,self.row("TASK-SOURCE")))

    def test_task_contract_or_authority_drift_refused(self):
        card=self.admit(self.card())
        card["write_set"]=["FinitePGroups"]
        self.write(fc.TASKS_REL,json.dumps(card)+"\n");self.sync()
        self.assertIn("ADMISSION_CONTRACT_MISMATCH",
                      fc.preflight_error(self.root,self.row("TASK-SOURCE")))
        self.write("THUNDER_GOAL_6PRO_R2_20261106.md","Changed authority")
        self.assertIn("AUTHORITY_SHA_MISMATCH",
                      fc.preflight_error(self.root,self.row("TASK-SOURCE")))

    def test_union_with_valid_literature_scope(self):
        from test_program import manifest_fixture
        self.admit(self.card())
        self.write("docs/registry/reproduction_program.json",manifest_fixture())
        self.write("campaign/CURRENT_GOAL.md",
                   "Goal: **LITERATURE_REPRODUCTION**\nScope version: **LIT-FOLLOWUP-v1**\n")
        self.assertEqual(tasks.active_auto_dispatch_ids(self.root),
                         frozenset({"TASK-SOURCE","TASK-LF-ENV-CHECK"}))

    def test_invalid_old_manifest_remains_fail_closed(self):
        self.admit(self.card())
        self.write("docs/registry/reproduction_program.json","{broken")
        self.write("campaign/CURRENT_GOAL.md",
                   "Goal: **LITERATURE_REPRODUCTION**\nScope version: **LIT-FOLLOWUP-v1**\n")
        with self.assertRaises(ValueError):
            tasks.active_auto_dispatch_ids(self.root)

    def test_invalidated_dependency_quarantined_independent_task_selected(self):
        self.admit(self.card())
        self.admit(self.card("CONSUMER",depends=["TASK-SOURCE"]))
        self.admit(self.card("INDEPENDENT"))
        self.set_state("TASK-SOURCE","DONE")
        self.findings(self.finding())
        pf=tasks.claim_preflight(self.conn,self.row("TASK-CONSUMER"),self.root)
        self.assertFalse(pf.ok)
        self.assertIn("NEGATIVE_FINDING_IS_NOT_PROOF",pf.reason)
        ids=[r["task_id"] for r in tasks.dispatchable_hm_rows(self.conn,self.root)]
        self.assertIn("TASK-INDEPENDENT",ids)
        self.assertNotIn("TASK-CONSUMER",ids)

    def test_negative_dependency_does_not_auto_wake(self):
        self.admit(self.card())
        self.admit(self.card("CONSUMER",depends=["TASK-SOURCE"]))
        self.set_state("TASK-SOURCE","DONE")
        self.set_state("TASK-CONSUMER","BLOCKED","DEPS_UNSATISFIED")
        self.findings(self.finding())
        awakened=tasks.wake_program_dependencies(
            self.conn,self.root,lambda r:tasks.claim_preflight(self.conn,r,self.root))
        self.assertEqual(awakened,[])
        self.assertEqual(self.row("TASK-CONSUMER")["state"],"BLOCKED")

    def test_valid_dependency_wakes_only_scoped_automatic_block(self):
        self.admit(self.card())
        self.admit(self.card("CONSUMER",depends=["TASK-SOURCE"]))
        self.set_state("TASK-SOURCE","DONE")
        self.set_state("TASK-CONSUMER","BLOCKED","DEPS_UNSATISFIED")
        awakened=tasks.wake_program_dependencies(
            self.conn,self.root,lambda r:tasks.claim_preflight(self.conn,r,self.root))
        self.assertEqual(awakened,["TASK-CONSUMER"])

    def test_generated_marker_removal_cannot_bypass_policy(self):
        raw=self.card("OF-1234567890")
        raw.pop("open_frontier")
        self.write(fc.TASKS_REL,json.dumps(raw)+"\n");self.sync()
        self.assertIn("OPEN_FRONTIER_MARKER_REQUIRED",
                      fc.preflight_error(self.root,self.row(raw["task_id"])))

    def test_historical_ambiguous_finding_is_quarantined_without_global_freeze(self):
        self.admit(self.card("INDEPENDENT"))
        old=self.finding(task="OLD-TASK");old["finding_id"]="FIND-OLD"
        altered=copy.deepcopy(old);altered["next_questions"]=["incompatible version"]
        self.findings(old,altered)
        # The SQLite URI reader takes the ordinary spelling of the same private root.
        self.assertTrue(self.root.samefile(Path(self.tmp.name)))
        snap=planning.continuation_snapshot(Path(self.tmp.name))
        self.assertFalse(snap["errors"],snap)
        self.assertIn("TASK-INDEPENDENT",snap["eligible_task_ids"])
        self.assertEqual(snap["successors"],[])
        self.assertEqual(snap["finding_diagnostics"][0]["finding_id"],"FIND-OLD")

    def test_free_text_or_bare_wildcard_does_not_quarantine_independent_routes(self):
        self.admit(self.card("INDEPENDENT"))
        self.findings(self.finding(task="OLD",invalid=["*","arbitrary * expression"]))
        pf=tasks.claim_preflight(self.conn,self.row("TASK-INDEPENDENT"),self.root)
        self.assertTrue(pf.ok,pf)
        self.findings(self.finding(task="OLD",invalid=["TASK-INDEP*"]))
        pf=tasks.claim_preflight(self.conn,self.row("TASK-INDEPENDENT"),self.root)
        self.assertFalse(pf.ok)
        self.assertIn("INVALIDATED_ROUTE_OR_PREMISE",pf.reason)

    def test_ambiguous_finding_dependency_requires_review_not_terminal_reuse(self):
        self.admit(self.card())
        self.admit(self.card("CONSUMER",depends=["TASK-SOURCE"]))
        self.admit(self.card("INDEPENDENT"))
        self.set_state("TASK-SOURCE","DONE")
        one=self.finding(invalid=[]);one["invalidated_routes"]=[]
        two=copy.deepcopy(one);two["verdict"]="OPEN"
        self.findings(one,two)
        self.assertIn("AMBIGUOUS_FINDING_REQUIRES_REVIEW",
                      fc.preflight_error(self.root,self.row("TASK-CONSUMER")))
        self.assertTrue(tasks.claim_preflight(self.conn,self.row("TASK-INDEPENDENT"),self.root).ok)

    def test_proof_route_selection_and_requirement_are_admission_bound(self):
        original=self.admit(self.card())
        for key,value in [("requires_proof_route",True),
                          ("literature_route_ids",["PROOF-OTHER"]),
                          ("proof_route_ids",["PROOF-OTHER"])]:
            altered=copy.deepcopy(original);altered[key]=value
            self.write(fc.TASKS_REL,json.dumps(altered)+"\n");self.sync()
            self.assertIn("ADMISSION_CONTRACT_MISMATCH",
                          fc.preflight_error(self.root,self.row("TASK-SOURCE")))

    def test_frozen_and_legacy_contracts_remain(self):
        self.admit(self.card())
        self.set_state("TASK-SOURCE","FROZEN")
        self.assertEqual(tasks.claim_preflight(self.conn,self.row("TASK-SOURCE"),self.root).code,"FROZEN")
        legacy=self.card("LEGACY");legacy.pop("open_frontier")
        self.write(fc.TASKS_REL,self.root.joinpath(fc.TASKS_REL).read_text()+json.dumps(legacy)+"\n")
        self.sync()
        self.write("config/coordinator.toml",CONFIG.replace("EXPLORATION=true","EXPLORATION=false"))
        self.assertTrue(tasks.claim_preflight(self.conn,self.row("TASK-LEGACY"),self.root).ok)


if __name__=="__main__":
    unittest.main()
