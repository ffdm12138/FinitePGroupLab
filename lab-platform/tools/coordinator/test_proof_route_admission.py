"""Actual Main transaction regressions for append-only local proof guidance."""
import argparse
import contextlib
import copy
import hashlib
import io
import json
import unittest
from unittest import mock

import literature
from core import PROOF_ROUTE_REGISTRY_REL, PROOF_ROUTE_SEEDS_REL
from transactions import cmd_transaction
import test_open_frontier as fixtures


class ProofRouteAdmissionTests(fixtures.FrontierFixture):
    def setUp(self):
        super().setUp()
        self.write("docs/LITERATURE_LEDGER.jsonl","")
        self.write("docs/registry/literature_ledger.jsonl","")
        self.write("docs/registry/LITERATURE_STOP.jsonl","")
        self.source=self.write("work/session/R1/manual-proof.md",
                               "Synthetic elementary proof with all explicit hypotheses.")
        self.route=self.make_route("PROOF-R2-NEW")
        self.old=[self.make_route("PROOF-OLD-"+str(i)) for i in range(25)]
        for row in self.old:
            row["status"]="KNOWN_GUIDANCE"
        self.write(PROOF_ROUTE_SEEDS_REL,json.dumps(self.old,ensure_ascii=False,indent=2)+"\n")
        self.write(PROOF_ROUTE_REGISTRY_REL,
                   "# preserved old registry comment\n"+"\n".join(json.dumps(x) for x in self.old)+"\n")
        self.before={str(p):self.root.joinpath(p).read_bytes()
                     for p in (PROOF_ROUTE_SEEDS_REL,PROOF_ROUTE_REGISTRY_REL)}

    def make_route(self,rid):
        return {
            "route_id":rid,"literature_claim_id":"","stop_id":"",
            "scope":"Exact elementary centralizer/cardinality slice",
            "hypotheses":["finite group","explicit subgroup hypotheses"],
            "conclusion":"Precisely scoped inequality or construction; no source theorem claim",
            "proof_ingredients":["R1 explicit argument","locked Mathlib cardinality homomorphism facts"],
            "parameter_map":{"G":"finite group","p":"prime when required"},
            "applicable_task_classes":["PROOF","PROOF_RECONSTRUCTION"],
            "covered_nodes":["P01-exact-slice"],"not_covered":["general open conjecture"],
            "status":"INTERNAL_ELEMENTARY_GUIDANCE",
            "source_locator":"work/session/R1/manual-proof.md",
            "topics":["FINITE_PGROUP_STRUCTURE"],"supported_domains":["FINITE_P_GROUPS"],
            "excluded_domains":[],"excluded_topics":[],
            "conclusion_strength":"INTERNAL_ELEMENTARY","source_version":"R1-locked-fixture",
            "source_artifacts":[{"path":"work/session/R1/manual-proof.md",
                "sha256":hashlib.sha256(self.source.read_bytes()).hexdigest()}],
        }

    def call(self,action,**kw):
        d=dict(root=str(self.root),db=str(self.db),jsonl=str(self.root/fixtures.fc.TASKS_REL),
               actor="main",_control_plane="main",transaction_action=action,
               transaction_id="TX-ROUTE-TEST",task_id="MAIN-TEST",handoff="",operations_file="",
               expected_writes=json.dumps([PROOF_ROUTE_SEEDS_REL.as_posix(),
                                           PROOF_ROUTE_REGISTRY_REL.as_posix()]),
               operations=json.dumps([{"op":"ADD_PROOF_ROUTE","record":self.route}]),
               preconditions="[]",postconditions="[]",note="Synthetic append-only test",
               reason="test cancellation")
        d.update(kw);out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(out):
            rc=cmd_transaction(argparse.Namespace(**d))
        self.output=out.getvalue()
        return rc

    def install(self):
        for action in ("create","validate","apply"):
            self.assertEqual(self.call(action),0,self.output)

    def unchanged(self):
        for path,data in self.before.items():
            self.assertEqual(self.root.joinpath(path).read_bytes(),data)

    def test_actual_main_append_preserves_25_and_records_both_paths(self):
        self.install()
        seeds=literature.proof_route_seed_records(self.root)
        self.assertEqual(seeds[:25],self.old)
        self.assertEqual(seeds[25:],[self.route])
        registry,errors=literature.load_proof_route_registry(self.root)
        self.assertEqual(errors,[])
        self.assertEqual(len(registry),26)
        self.assertTrue(self.root.joinpath(PROOF_ROUTE_REGISTRY_REL).read_bytes().startswith(
            self.before[str(PROOF_ROUTE_REGISTRY_REL)]))
        journal=json.loads((self.root/"work/transactions/TX-ROUTE-TEST.json").read_text())
        self.assertEqual(set(journal["files_changed"]),{
            PROOF_ROUTE_SEEDS_REL.as_posix(),PROOF_ROUTE_REGISTRY_REL.as_posix()})
        self.assertEqual(len(journal["backup_manifest"]),2)
        events=self.conn.execute("SELECT payload FROM events WHERE event_type='ARCHITECTURE_TRANSACTION'").fetchall()
        self.assertTrue(any("ADD_PROOF_ROUTE" in r[0] for r in events))

    def test_worker_control_plane_refused(self):
        self.assertNotEqual(self.call("create",_control_plane="worker"),0)
        self.unchanged()

    def test_missing_companion_write_refused(self):
        self.assertNotEqual(self.call("create",
            expected_writes=json.dumps([PROOF_ROUTE_SEEDS_REL.as_posix()])),0)
        self.assertIn("registry_write_not_declared",self.output);self.unchanged()

    def test_existing_route_cannot_be_rewritten(self):
        self.install()
        self.route["conclusion"]="changed meaning"
        self.assertNotEqual(self.call("create",transaction_id="TX-ROUTE-CHANGE"),0)
        self.assertIn("EXISTING_PROOF_ROUTE_IMMUTABLE",self.output)
        self.assertNotEqual(literature.proof_route_seed_records(self.root)[-1]["conclusion"],
                            "changed meaning")

    def test_identical_new_transaction_and_apply_replay_are_idempotent(self):
        self.install()
        current={str(p):self.root.joinpath(p).read_bytes()
                 for p in (PROOF_ROUTE_SEEDS_REL,PROOF_ROUTE_REGISTRY_REL)}
        self.assertEqual(self.call("apply"),0,self.output)
        for action in ("create","validate","apply"):
            self.assertEqual(self.call(action,transaction_id="TX-ROUTE-REPLAY"),0,self.output)
        for path,data in current.items():
            self.assertEqual(self.root.joinpath(path).read_bytes(),data)

    def test_source_drift_after_validate_refuses_before_write(self):
        self.assertEqual(self.call("create"),0,self.output)
        self.assertEqual(self.call("validate"),0,self.output)
        self.source.write_text("Changed source")
        self.assertNotEqual(self.call("apply"),0)
        self.assertIn("SOURCE_ARTIFACT_SHA_MISMATCH",self.output);self.unchanged()

    def test_unknown_topic_and_false_attribution_refused(self):
        self.route["topics"]=["UNKNOWN_TOPIC"]
        self.assertNotEqual(self.call("create"),0)
        self.assertIn("UNKNOWN_TOPIC",self.output)
        self.route["topics"]=["FINITE_PGROUP_STRUCTURE"]
        self.route["literature_claim_id"]="PRETEND-PUBLISHED"
        self.assertNotEqual(self.call("create"),0)
        self.assertIn("CANNOT_INVENT_PUBLISHED_ATTRIBUTION",self.output);self.unchanged()

    def test_source_escape_and_bad_hash_refused(self):
        self.route["source_artifacts"][0]["path"]="../secret"
        self.assertNotEqual(self.call("create"),0);self.unchanged()
        self.route["source_artifacts"][0]["path"]="work/session/R1/manual-proof.md"
        self.route["source_artifacts"][0]["sha256"]="0"*64
        self.assertNotEqual(self.call("create"),0);self.unchanged()

    def test_postcondition_failure_restores_both_exact_before_images(self):
        self.assertEqual(self.call("create",postconditions=json.dumps(["PATH_EXISTS:absent.file"])),0,self.output)
        self.assertEqual(self.call("validate"),0,self.output)
        self.assertNotEqual(self.call("apply"),0)
        self.assertIn("POSTCONDITION",self.output);self.unchanged()
        journal=json.loads((self.root/"work/transactions/TX-ROUTE-TEST.json").read_text())
        self.assertEqual(journal["state"],"ROLLED_BACK")

    def test_second_file_failure_rolls_back_first_write(self):
        self.assertEqual(self.call("create"),0,self.output)
        self.assertEqual(self.call("validate"),0,self.output)
        actual=literature.atomic_write_bytes
        def fail_registry(path,data):
            if path==self.root/PROOF_ROUTE_REGISTRY_REL:
                raise ValueError("injected second write failure")
            return actual(path,data)
        with mock.patch.object(literature,"atomic_write_bytes",fail_registry):
            self.assertNotEqual(self.call("apply"),0)
        self.unchanged()

    def test_seed_registry_drift_and_duplicate_operations_refused(self):
        self.write(PROOF_ROUTE_REGISTRY_REL,"\n".join(json.dumps(x) for x in self.old[:-1])+"\n")
        self.assertNotEqual(self.call("create"),0)
        self.assertIn("SEED_REGISTRY_SEMANTIC_DRIFT",self.output)
        self.root.joinpath(PROOF_ROUTE_REGISTRY_REL).write_bytes(
            self.before[str(PROOF_ROUTE_REGISTRY_REL)])
        duplicate=[{"op":"ADD_PROOF_ROUTE","record":self.route}]*2
        self.assertNotEqual(self.call("create",operations=json.dumps(duplicate)),0)
        self.assertIn("DUPLICATE_PROOF_ROUTE_OPERATION",self.output);self.unchanged()

    def test_rebuild_uses_selected_temp_root_and_keeps_new_route(self):
        self.install()
        args=argparse.Namespace(root=str(self.root),actor="main",_control_plane="main",
                                registry_action="write")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(literature.cmd_proof_route_registry(args),0)
        routes,errors=literature.load_proof_route_registry(self.root)
        self.assertEqual(errors,[]);self.assertIn(self.route["route_id"],routes)


if __name__=="__main__":
    unittest.main()
