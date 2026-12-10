"""R128 production entry points on an isolated ledger, route registry and signed source."""
import copy
import hashlib
import json
import os
import shutil
from pathlib import Path
from unittest.mock import patch

import arch7_acceptance
import performance_resource_scheduling_r122 as resource
import stage_policy as stage
import tasks
from test_stage_policy import StageFixture
import test_performance_first_stage_r122 as perf_fixture


class ScienceAdmissionTests(StageFixture):
    def setUp(self):
        super().setUp()
        if os.name == "nt":
            ordinary_root, ordinary_db = self.root.resolve(), self.db.resolve()
            self.assertFalse(str(ordinary_root).startswith("\\\\?\\"))
            extended_root = Path("\\\\?\\" + str(ordinary_root))
            extended_db = extended_root / ordinary_db.relative_to(ordinary_root)
            self.assertTrue(extended_root.samefile(ordinary_root))
            self.assertTrue(extended_db.samefile(ordinary_db))
            main_file = next(row[2] for row in self.conn.execute("PRAGMA database_list") if row[1] == "main")
            self.assertTrue(Path(main_file).samefile(ordinary_db))
            self.root, self.db = extended_root, extended_db
            self.addCleanup(self._cleanup_long_path_fixture)
        arch = patch.object(stage, "validated_stage_authority", return_value={"event_id":57611})
        arch.start()
        self.addCleanup(arch.stop)
        self.write(stage.SCIENCE_PLAN_SOURCE, "REQ-FPG-048")
        markers = "CURRENT_CANONICAL_ENTRY=R15\nUSER_REQUIREMENT=REQ-FPG-067\n"
        self.write(stage.R14_ENTRY, markers)
        self.write(stage.CURRENT_PLAN, markers)
        self.write(stage.REQUIREMENTS, "REQ-FPG-034\nREQ-FPG-067\n")
        self.ref = "work/session/fixture/proof.md"
        self.source = self.write(self.ref, "Conditional finite p-group lemma")
        rid = "PROOF-R128-P02-FIXTURE"
        route = {"route_id":rid, "literature_claim_id":"", "stop_id":"",
                 "scope":"finite p-group fixture", "hypotheses":["finite p-group"],
                 "conclusion":"conditional derivation", "proof_ingredients":["center"],
                 "parameter_map":{"p":"prime"}, "applicable_task_classes":["PROOF_RECONSTRUCTION"],
                 "covered_nodes":["P02"], "not_covered":["full claim"],
                 "status":"INTERNAL_ELEMENTARY_GUIDANCE", "source_locator":self.ref,
                 "topics":["FINITE_PGROUP_STRUCTURE"], "supported_domains":["FINITE_P_GROUPS"],
                 "excluded_domains":[], "excluded_topics":[], "conclusion_strength":"INTERNAL_ELEMENTARY",
                 "source_version":"fixture", "source_artifacts":[{"path":self.ref,
                         "sha256":hashlib.sha256(self.source.read_bytes()).hexdigest()}]}
        for name in ("docs/LITERATURE_LEDGER.jsonl","docs/registry/literature_ledger.jsonl",
                     "docs/registry/LITERATURE_STOP.jsonl"):
            self.write(name,"")
        self.write("docs/registry/PROOF_ROUTE_REGISTRY.jsonl",json.dumps(route)+"\n")
        self.write("docs/registry/PROOF_ROUTE_SEEDS.json",[route])
        self.tid = "TASK-FRONTIER-20261123-R122-P02-R128-RESEARCH-ADMISSION"
        self.txid = "TX-R122-P02-R128-RESEARCH-ADMISSION-01"
        self.dir = "work/session/R12-20261119/r128-admission/"
        self.card_data = self.card(self.tid, lane="proof", cls="PROOF_RECONSTRUCTION",
            target="Count restricted inner derivations", value_ref=stage.SCIENCE_PLAN,
            literature_route_ids=[rid], requires_proof_route=True, owner_role="CHILD_WORKER",
            expected_artifact=self.dir+"result.json", read_set=[stage.SCIENCE_PLAN,self.ref],
            write_set=[self.dir,"work/resume/"+self.tid+".md"])

    def _cleanup_long_path_fixture(self):
        # The parent's ordinary TemporaryDirectory cleanup follows this LIFO
        # cleanup, after the original connection and extended tree are closed.
        self.conn.close()
        shutil.rmtree(self.root)

    def commit(self):
        return perf_fixture.PerformanceFirstTests.commit(self)

    def test_true_main_commit_sync_and_no_certificate_or_native_authority(self):
        row = self.commit()
        self.assertEqual(stage.preflight_error(self.conn,self.root,row),"")
        self.assertIn(self.tid, stage.dispatch_task_ids(self.conn,self.root))
        self.assertEqual(resource.build_refusal(self.conn,self.root,self.tid),"R128_RESEARCH_HAS_NO_NATIVE_SCOPE")
        self.assertEqual(stage.current_stage(self.conn,self.root).performance_gate,stage.PERF_UNPAID)
        self.assertFalse((self.root / stage.SCIENCE_PLAN).exists())
        self.assertEqual(row["value_ref"], stage.SCIENCE_PLAN)
        for relative in (stage.SCIENCE_PLAN_SOURCE, stage.CURRENT_PLAN):
            path = self.root / relative
            original = path.read_bytes()
            path.unlink()
            with self.subTest(required_source=relative):
                self.assertTrue(stage.preflight_error(self.conn,self.root,row))
            path.write_bytes(original)

    def test_unsigned_ready_and_tampered_projection(self):
        self.add(self.card_data)
        self.assertTrue(stage.preflight_error(self.conn,self.root,self.row(self.tid)))
        self.assertNotIn(self.tid, stage.dispatch_task_ids(self.conn,self.root))

    def test_route_source_rehashed_and_live_raw_contract_bound(self):
        self.commit()
        row = dict(self.row(self.tid))
        import copy
        altered = copy.deepcopy(row)
        altered["read_set"] = "[]"
        self.assertTrue(stage.preflight_error(self.conn,self.root,altered))
        raw = json.loads(row["jsonl_raw"])
        raw["invented_claim"] = "full-domain-certified"
        altered = dict(row,jsonl_raw=json.dumps(raw))
        self.assertTrue(stage.preflight_error(self.conn,self.root,altered))
        self.source.write_text("drift",encoding="utf-8")
        self.assertTrue(stage.preflight_error(self.conn,self.root,row))

    def test_no_route_no_full_build_no_certification_write_no_other_problem(self):
        for overrides in [dict(literature_route_ids=[]), dict(requires_proof_route=False),
                          dict(build_class="B3"), dict(write_set=[self.dir,"docs/registry/base_certificates.jsonl"]),
                          dict(task_id=self.tid.replace("-P02-","-P03-")),
                          dict(literature_route_ids=["PROOF-R128-P02-UNKNOWN"])]:
            with self.subTest(overrides=overrides):
                self.assertTrue(stage.preflight_error(self.conn,self.root,dict(self.card_data,**overrides)))

    def test_exact_native_leaf_kinds_and_other_inputs_are_not_native_targets(self):
        leaf = "FinitePGroups/FrontierR4/Fixture.lean"
        self.tid = self.tid.replace("RESEARCH","LEAN-LEAF")
        self.txid = self.txid.replace("RESEARCH","LEAN-LEAF")
        self.card_data.update(task_id=self.tid, build_class="B1", target=leaf,
            write_set=[self.dir,"work/resume/"+self.tid+".md",leaf,leaf[:-5]+".proof.md"])
        row = self.commit()
        self.assertTrue(stage.science_build_scope(row,leaf,"LEAN_FILE"))
        self.assertFalse(stage.science_build_scope(row,self.ref,"LEAN_FILE"))
        self.assertFalse(stage.science_build_scope(row,leaf,"LAKE_PROJECT_CHECK"))
        self.assertFalse(stage.science_build_scope(row,leaf.replace("Fixture","Another"),"LEAN_FILE"))
        self.assertFalse(stage.science_build_scope(row,leaf,"BASIS_REPLAY"))
        b2 = dict(self.card_data,build_class="B2")
        self.assertTrue(stage.science_build_scope(b2,"FinitePGroups.FrontierR4.Fixture","LAKE_MODULE"))
        self.assertFalse(stage.science_build_scope(b2,leaf,"LEAN_FILE"))
        self.assertTrue(stage.science_build_scope(b2,leaf,"LEAN_FRESH_ARTIFACT"))
        self.assertFalse(stage.science_build_scope(row,leaf,"LEAN_FRESH_ARTIFACT"))

    def parked_leaf(self):
        self.tid = self.tid.replace("RESEARCH", "LEAN-LEAF")
        self.txid = self.txid.replace("RESEARCH", "LEAN-LEAF")
        leaf = "FinitePGroups/FrontierR4/Fixture.lean"
        parent = "FinitePGroups/FrontierR4/FixtureParent.lean"
        self.recovery_parent = self.write(parent, "-- synthetic parent source\n")
        self.card_data.update(task_id=self.tid, build_class="B1", target=leaf,
            read_set=[stage.SCIENCE_PLAN, self.ref, parent],
            write_set=[self.dir, "work/resume/" + self.tid + ".md", leaf, leaf[:-5] + ".proof.md"],
            source_bindings=[{"path": parent, "sha256": hashlib.sha256(self.recovery_parent.read_bytes()).hexdigest()}])
        parked = copy.deepcopy(self.card_data)
        parked["state"] = "PARKED"
        self.add(parked)

    def create_readmission(self, *, actor="main", txid=None):
        return self.command(["transaction", "--actor", actor, "create",
            "--transaction-id", txid or self.txid, "--task-id", self.tid,
            "--operations", json.dumps([{"op": "CREATE_FOLLOWUP_TASK", "record": self.card_data}]),
            "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"])])

    def test_parked_same_contract_gets_real_canonical_commit_before_dispatch(self):
        self.parked_leaf()
        self.assertTrue(stage.preflight_error(self.conn, self.root, self.row(self.tid)))
        row = self.commit()
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(stage.preflight_error(self.conn, self.root, row), "")
        status_tx = "TX-R128-FIXTURE-READY"
        operation = {"op": "TASK_STATUS_UPDATE", "task_id": self.tid,
                     "expected_state": "PARKED", "new_state": "READY", "new_blocker": ""}
        rc, out = self.command(["transaction", "--actor", "main", "create",
            "--transaction-id", status_tx, "--task-id", self.tid,
            "--operations", json.dumps([operation]),
            "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"])])
        self.assertEqual(rc, 0, out)
        for action in ("validate", "apply"):
            rc, out = self.command(["transaction", "--actor", "main", action,
                                    "--transaction-id", status_tx])
            self.assertEqual(rc, 0, out)
        tasks.sync_jsonl(self.conn, self.root / "docs/dispatch/tasks.jsonl")
        row = self.row(self.tid)
        self.assertEqual(row["state"], "READY")
        self.assertEqual(stage.preflight_error(self.conn, self.root, row), "")
        receipt = json.loads((self.root / "work/receipts" / (self.txid + ".receipt.json")).read_text())
        self.assertEqual(receipt["files_changed"], ["docs/dispatch/tasks.jsonl"])
        self.assertEqual(receipt["operations_applied"], ["CREATE_FOLLOWUP_TASK"])
        self.assertTrue(stage._committed_maintenance(self.root, row, exact_card=True))
        self.assertLess(self.db.stat().st_size, 1 << 20)

    def test_parked_readmission_refuses_nonruntime_contract_change(self):
        self.parked_leaf()
        self.card_data["deliverable"] = "A different mathematical deliverable"
        rc, out = self.create_readmission()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(self.row(self.tid)["state"], "PARKED")

    def test_parked_readmission_refuses_parent_source_drift(self):
        self.parked_leaf()
        self.recovery_parent.write_text("changed source", encoding="utf-8")
        rc, out = self.create_readmission()
        self.assertNotEqual(rc, 0, out)
        self.assertFalse((self.root / "work/transactions" / (self.txid + ".json")).exists())

    def test_parked_readmission_refuses_registered_route_drift(self):
        self.parked_leaf()
        self.source.write_text("changed registered route", encoding="utf-8")
        rc, out = self.create_readmission()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(self.row(self.tid)["state"], "PARKED")

    def test_parked_readmission_refuses_an_active_lease_without_owner_projection(self):
        self.parked_leaf()
        self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
            "lease_token_sha256,state,issued_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
            ("fixture-lease", self.tid, "FIXTURE-RUN", "fixture-worker", "0" * 64,
             "ACTIVE", "2026-11-01T00:00:00Z", "2099-11-01T00:00:00Z"))
        rc, out = self.create_readmission()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(self.row(self.tid)["state"], "PARKED")

    def test_science_producer_refuses_noncanonical_transaction(self):
        self.parked_leaf()
        rc, out = self.create_readmission(txid="TX-ARBITRARY-SCIENCE")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("R128_ADMISSION_TRANSACTION_ID_REQUIRED:" + self.txid, out)
        self.assertFalse((self.root / "work/transactions/TX-ARBITRARY-SCIENCE.json").exists())

    def test_science_producer_requires_actual_main_actor(self):
        self.parked_leaf()
        rc, out = self.create_readmission(actor="unknown")
        self.assertNotEqual(rc, 0, out)
        self.assertFalse((self.root / "work/transactions" / (self.txid + ".json")).exists())

    def test_parked_no_write_replay_cannot_occupy_canonical_identity(self):
        self.parked_leaf()
        self.card_data["state"] = "PARKED"
        rc, out = self.create_readmission()
        self.assertNotEqual(rc, 0, out)
        self.assertIn("R128_ADMISSION_REQUIRES_READY", out)
        self.assertFalse((self.root / "work/transactions" / (self.txid + ".json")).exists())

    def test_parked_readmission_rechecks_source_before_apply(self):
        self.parked_leaf()
        rc, out = self.create_readmission()
        self.assertEqual(rc, 0, out)
        rc, out = self.command(["transaction", "--actor", "main", "validate", "--transaction-id", self.txid])
        self.assertEqual(rc, 0, out)
        self.recovery_parent.write_text("changed after validation", encoding="utf-8")
        rc, out = self.command(["transaction", "--actor", "main", "apply", "--transaction-id", self.txid])
        self.assertNotEqual(rc, 0, out)
        self.assertFalse((self.root / "work/receipts" / (self.txid + ".receipt.json")).exists())
        self.assertEqual(self.row(self.tid)["state"], "PARKED")
