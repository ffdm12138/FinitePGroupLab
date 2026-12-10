"""Finite synthetic regression for the existing current-leaf L4 helper route.

No Lean execution, production database, actual native evidence or mathematical
qualification is performed. Only the native-context reader is substituted;
the installed contract, full semantic, consumer, read-ledger and Main checks run.
"""
import copy
import gc
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_support import install_test_guard
install_test_guard()

import asset_semantics_v2 as sem
import basis_evidence as legacy
import theorem_tree_lineage as lineage
import test_current_semantic_case_contract as current
import test_paid_review_reuse as paid
from bounded_inspection_contract import LIMIT_KEYS


class HelperFixture(current.CurrentFixture):
    """Extend the existing tiny real SQLite author/reviewer/Main fixture."""
    name = "F.Consumer.theorem"
    module = "FinitePGroups.Consumer"
    parent_name = "F.Parent.theorem"

    def __init__(self, label):
        super().__init__(label)
        self.consumer_ref = self.put("FinitePGroups/Consumer.lean",
            "-- Synthetic source only; never compiled.\n"
            "-- apply F.Parent.theorem to the supplied fixture premise\n")
        self.contract.update(modules=[self.module], declarations=[self.name],
            asset_declarations=[self.name], critical_declarations=[])
        self.contract["bounded_inspection"] = {
            "schema": sem.generation.BOUNDED_POLICY_SCHEMA,
            "limits": {key: 1024 for key in LIMIT_KEYS}}
        statement = dict(self.source_ref,
                         bytes=(self.root / self.source_ref["path"]).stat().st_size)
        self.contract["certification_subject"] = {
            "schema": "LEAN_CERTIFICATION_SUBJECT_V1",
            "asset_id": self.contract["asset_id"], "fqns": [self.name],
            "source_grade": "TECHNICAL_HELPER", "frozen_statement": statement}
        origins = {self.name: self.module}
        self.contract["artifact_generation"] = {
            "schema": sem.generation.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA,
            "historical_anchor": {"path": sem.generation.CURRENT_LEAF_HISTORICAL_MAIN +
                "synthetic.json", "bytes": 1, "sha256": "0" * 64},
            "producer_modules": {self.module: {"build_id": "B-SYNTHETIC",
                "producer_snapshot": {"path": "synthetic-producer.json",
                                     "bytes": 1, "sha256": "0" * 64}}},
            "declaration_origins": origins,
            "query_sha256": sem.canonical_hash({"modules": [self.module],
                "declarations": [self.name], "declaration_origins": origins})}
        parent = {"asset_id": "FIXTURE-REGISTERED-PARENT",
            "assurance_profile": sem.PROFILE,
            "accepted_scope": "Only the reviewed synthetic parent export.",
            "declarations": [self.parent_name], "critical_declarations": ["F.Parent.map"]}
        parent_hash = sem.canonical_hash(parent)
        self.contract.update(dependency_asset_ids=[parent["asset_id"]],
            dependency_requirements=[{"asset_id": parent["asset_id"],
                "profile": sem.PROFILE, "contract_sha256": parent_hash,
                "accepted_scope": parent["accepted_scope"]}])
        self.authority = {
            "producer_subjects": {self.module: copy.deepcopy(self.contract["certification_subject"])},
            "parent_contract": parent,
            "parent_acceptance": {"asset_id": parent["asset_id"], "profile": sem.PROFILE,
                "contract_sha256": parent_hash, "accepted_scope": parent["accepted_scope"],
                "snapshot_sha256": "1" * 64, "main_event_id": 99},
            "parent_transaction_id": "TX-SYNTHETIC-PARENT"}
        self.snapshot.update(lexical_risks=[],
            local_module_closure=["FinitePGroups.Consumer", "F.Parent"])
        self.snapshot["files"][self.consumer_ref["path"]] = self.consumer_ref["sha256"]
        source = dict(self.consumer_ref, bytes=(self.root / "FinitePGroups/Consumer.lean").stat().st_size)
        local = {self.module: dict(source, module=self.module)}
        self.environment.update(current_local_sources=local,
            generation_inputs={"current_local_sources": local},
            lineage={"current_local_producers": {self.module: {
                "kind": "MAIN_PUBLISHED_EXPLICIT_SETUP_LEAF", "source": source}},
                "mathematical_inputs_sha256": "2" * 64},
            dependency_tree={"synthetic_context_only": True,
                             "complete_required_ancestor_acceptance": True},
            axioms_by_declaration={self.name: sorted(sem.STANDARD_AXIOMS)})
        for name, record in self.environment["declarations"].items():
            deps = [self.parent_name] if name == self.name else []
            record.update(declaring_module=self.module if name == self.name else name.rsplit(".", 1)[0],
                          dependencies=deps, type_dependencies=[], body_dependencies=deps)
        self.dossier["formal_interpretation"] = {
            self.name: self.dossier["formal_interpretation"][self.name]}
        self.dossier["source_reconstruction"].update(
            citations=[dict(self.source_ref, locator="Complete synthetic sentence",
                exact_quote="Synthetic natural-source bytes for review-gate regression only.")],
            quantifiers=["The exact synthetic fixture domain is quantified."],
            conclusion="The single synthetic helper has its precise conditional conclusion.",
            definitions=[{"symbol": "fixture", "meaning": "A finite protocol fixture, not mathematical evidence."}])
        decision = self.dossier["mathematical_adjudication"]
        for retained in decision["premise_origin"]["retained"]:
            retained["formal_hypotheses"] = {self.name: retained["formal_hypotheses"][self.name]}
        for case in decision["adversarial_cases"]:
            case["declarations"] = [self.name]
        actual = self.environment["declarations"][self.name]
        use = self.contract["consumer_uses"][0]
        self.dossier["consumers"] = [dict(use,
            mathematical_application="The same helper applies the reviewed parent to its exact premise.",
            premise_discharge="The source retains the exact premise supplied to the reviewed parent.",
            scope_boundary="This single helper makes no original universal problem claim.",
            body_use_evidence={self.parent_name: {
                "schema": "MATH_ASSET_BOUNDED_BODY_USE_V1",
                "consumer_body_artifact_identity_sha256": actual["body_artifact_identity"]["sha256"],
                "consumer_type_expr_sha256": actual["type_expr_sha256"],
                "actual_body_dependency_path": [self.name, self.parent_name],
                "source_application": dict(self.consumer_ref,
                    excerpt="apply F.Parent.theorem to the supplied fixture premise"),
                "mathematical_argument": "The existing exact parent result is applied to the retained source premise."}})]
        registry = self.root / "docs/registry/theorems.jsonl"
        registry.parent.mkdir(parents=True)
        registry.write_text(json.dumps({"theorem_id": use["theorem_id"],
                                       "lean_decl": self.name}) + "\n", encoding="utf-8")
        self.seal()

    def seal(self):
        self.scope["contract_sha256"] = sem.canonical_hash(self.contract)
        self.environment["contract_sha256"] = self.scope["contract_sha256"]
        self.dossier.update(self.scope)
        self.environment_ref = self.put("environment.json", self.environment)
        self.entries = [
            self.entry(self.source_ref, "SOURCE", "FULL_TEXT", "2026-11-17T10:15:00Z"),
            self.entry(self.environment_ref, "FORMAL", "FULL_TYPE", "2026-11-17T10:16:00Z"),
            self.entry(self.consumer_ref, "CONSUMER", "FULL_TEXT", "2026-11-17T10:18:00Z")]
        for case in self.dossier["mathematical_adjudication"]["adversarial_cases"]:
            case["resolution"].update(environment_evidence=self.environment_ref,
                reviewed_source_bindings={p: self.snapshot["files"][p] for p in
                    ["source.md", "FinitePGroups/Consumer.lean"]})
        self.dependency_ref = self.put("dependency.json", dict(self.scope,
            schema="MATH_ASSET_DEPENDENCY_EVIDENCE_V2",
            environment_evidence=self.environment_ref,
            local_module_closure=self.snapshot["local_module_closure"],
            open_proof_debts=[],
            external_scope_and_qualification="Synthetic already checked context; this fixture grants no native authority.",
            raw_evidence=[self.parent_ref]))
        self.finalize()

    def finalize(self):
        self.refresh()
        self.acceptance["schema"] = lineage.CERTIFICATE_SCHEMA
        self.envelope = {"schema": sem.ACCEPTANCE_SCHEMA, "profile": sem.PROFILE,
            "asset_id": self.contract["asset_id"],
            "acceptance": self.put("acceptance.json", self.acceptance)}

    def context(self):
        return {"snapshot": self.snapshot, "environment": self.environment,
                "helper_authority": self.authority}

    def evaluate(self, *, actual=None, caller=None, failure=None):
        options = {"return_value": self.context() if actual is None else actual}
        if failure is not None:
            options = {"side_effect": failure}
        with patch.object(lineage, "load_asset_context", **options) as reader:
            _, result = lineage._certificate_evaluation(self.root, self.contract,
                self.snapshot, self.envelope, caller, for_report=False)
        return result, reader.call_count


class HelperSettlementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parent = Path(os.environ["FPG_HELPER_SETTLEMENT_TEST_DIR"]).resolve()
        parent.mkdir(parents=True, exist_ok=True)
        cls.temporary = tempfile.TemporaryDirectory(dir=parent, prefix="helper-fixtures-")
        cls.previous = paid.OUT, paid.sem
        paid.OUT, paid.sem = Path(cls.temporary.name), sem

    @classmethod
    def tearDownClass(cls):
        paid.OUT, paid.sem = cls.previous
        gc.collect()
        cls.temporary.cleanup()

    def tearDown(self):
        gc.collect()
        for db in Path(self.temporary.name).glob("fx/*/.coord/state.sqlite"):
            self.assertLess(db.stat().st_size, 1 << 20)

    def fixture(self):
        return HelperFixture(self._testMethodName)

    def invalid(self, fx, reason, **kwargs):
        result, count = fx.evaluate(**kwargs)
        self.assertEqual(result["status"], "INVALID_OR_STALE_V2", result)
        self.assertTrue(any(reason in item for item in result["reasons"]), result)
        return count

    def test_01_same_helper_full_existing_l4_chain(self):
        fx = self.fixture()
        result, count = fx.evaluate()
        self.assertEqual(result["status"], sem.VALID, result)
        self.assertEqual(count, 1)
        self.assertEqual(fx.contract["asset_declarations"], [fx.name])
        self.assertEqual(fx.contract["consumer_uses"][0]["declaration"], fx.name)
        self.assertEqual(result["actual_consumer_dependencies"][0]["parent"], fx.parent_name)
        self.assertEqual(result["main_event_id"], 100)

    def test_02_real_main_high_risk_grade_cannot_be_downgraded(self):
        fx = self.fixture()
        fx.authority["producer_subjects"][fx.module]["source_grade"] = "HIGH_RISK_STRUCTURE"
        self.invalid(fx, "HELPER_REAL_MAIN_SUBJECT_MISMATCH")

    def test_03_real_main_final_universal_grade_cannot_be_downgraded(self):
        fx = self.fixture()
        fx.authority["producer_subjects"][fx.module]["source_grade"] = "FINAL_UNIVERSAL"
        self.invalid(fx, "HELPER_REAL_MAIN_SUBJECT_MISMATCH")

    def test_04_caller_authority_cannot_replace_missing_real_subject(self):
        fx = self.fixture()
        actual, caller = fx.context(), copy.deepcopy(fx.context())
        del actual["helper_authority"]
        self.assertEqual(self.invalid(fx, "HELPER_CURRENT_LEAF_AUTHORITY",
                                      actual=actual, caller=caller), 1)

    def test_05_real_main_frozen_statement_is_exact(self):
        fx = self.fixture()
        fx.authority["producer_subjects"][fx.module]["frozen_statement"]["sha256"] = "a" * 64
        self.invalid(fx, "HELPER_REAL_MAIN_SUBJECT_MISMATCH")

    def test_06_real_main_fqns_are_exact(self):
        fx = self.fixture()
        fx.authority["producer_subjects"][fx.module]["fqns"] = ["F.Other.theorem"]
        self.invalid(fx, "HELPER_REAL_MAIN_SUBJECT_MISMATCH")

    def test_07_actual_source_must_match_published_source(self):
        fx = self.fixture()
        fx.environment["current_local_sources"][fx.module]["sha256"] = "b" * 64
        self.invalid(fx, "HELPER_ACTUAL_SOURCE_BINDING")

    def test_08_parent_contract_must_match_exact_dependency(self):
        fx = self.fixture()
        fx.authority["parent_contract"]["accepted_scope"] = "Changed parent scope not registered here."
        self.invalid(fx, "HELPER_REGISTERED_PARENT_SCOPE")

    def test_09_parent_acceptance_must_match_registered_contract(self):
        fx = self.fixture()
        fx.authority["parent_acceptance"]["contract_sha256"] = "c" * 64
        self.invalid(fx, "HELPER_REGISTERED_PARENT_SCOPE")

    def test_10_parent_requires_actual_transaction_binding(self):
        fx = self.fixture()
        fx.authority["parent_transaction_id"] = "UNREGISTERED"
        self.invalid(fx, "HELPER_REGISTERED_PARENT_SCOPE")

    def test_11_transitive_inventory_is_not_reviewed_parent_export(self):
        fx = self.fixture()
        internal = "F.Parent.unreviewedInternal"
        fx.contract["consumer_uses"][0]["uses"] = [internal]
        fx.dossier["consumers"][0]["uses"] = [internal]
        actual = fx.environment["declarations"][fx.name]
        actual.update(body_dependencies=[internal], dependencies=[internal])
        fx.seal()
        self.invalid(fx, "HELPER_UNREVIEWED_PARENT_DECLARATION")

    def test_12_type_dependency_cannot_replace_proof_use(self):
        fx = self.fixture()
        actual = fx.environment["declarations"][fx.name]
        actual.update(type_dependencies=[fx.parent_name], body_dependencies=[])
        self.invalid(fx, "CONSUMER_USE_UNPAID:ACTUAL_PROOF_DEPENDENCY")

    def test_13_actual_source_application_excerpt_is_required(self):
        fx = self.fixture()
        fx.dossier["consumers"][0]["body_use_evidence"][fx.parent_name]["source_application"]["excerpt"] = "invented source application"
        fx.finalize()
        self.invalid(fx, "CONSUMER_USE_UNPAID:SOURCE_APPLICATION_EXCERPT")

    def test_14_semantic_type_must_equal_actual_elaborated_type(self):
        fx = self.fixture()
        fx.dossier["formal_interpretation"][fx.name]["elaborated_type"] += " changed scope"
        fx.finalize()
        self.invalid(fx, "SOURCE_OR_L2_STALE:BOUNDED_FORMAL_BINDING")

    def test_15_missing_actual_proof_body_remains_rejected(self):
        fx = self.fixture()
        fx.environment["declarations"][fx.name].update(body_status="ABSENT", body_artifact_identity=None)
        self.invalid(fx, "SOURCE_OR_L2_STALE:BOUNDED_FORMAL_BINDING")

    def test_16_nonstandard_axiom_remains_rejected(self):
        fx = self.fixture()
        fx.environment["axioms_by_declaration"][fx.name] = ["sorryAx"]
        self.invalid(fx, "NONSTANDARD_AXIOM")

    def test_17_missing_native_context_has_no_helper_fallback(self):
        fx = self.fixture()
        self.assertEqual(self.invalid(fx, "SYNTHETIC_NATIVE_UNPAID",
                         failure=sem.BasisError("SYNTHETIC_NATIVE_UNPAID")), 1)

    def test_18_incomplete_current_type_read_still_rejects(self):
        fx = self.fixture()
        fx.entries[1]["returned_complete"] = False
        fx.finalize()
        self.invalid(fx, "SEMANTIC_DEBT:READ_COVERAGE_INCOMPLETE")

    def test_19_forged_official_main_event_still_rejects(self):
        fx = self.fixture()
        fx.bad_main_event = True
        fx.finalize()
        self.invalid(fx, "OFFICIAL_MAIN_EVENT")

    def test_20_reviewer_cannot_be_actual_proof_author(self):
        fx = self.fixture()
        fx.dossier["identities"]["reviewer"] = copy.deepcopy(fx.author1)
        for case in fx.dossier["mathematical_adjudication"]["adversarial_cases"]:
            case["resolution"]["reviewer"] = copy.deepcopy(fx.author1)
        fx.finalize()
        self.invalid(fx, "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:CURRENT_CASE")

    def test_21_generic_v2_cannot_accept_helper_without_current_authority(self):
        fx = self.fixture()
        result = sem.validate_current_asset_certificate(fx.root, fx.contract, fx.snapshot, fx.envelope)
        self.assertIn("HELPER_REQUIRES_CURRENT_LEAF_L4", result["reasons"])

    def test_22_legacy_v1_cannot_accept_helper_without_current_authority(self):
        fx = self.fixture()
        result = legacy.validate_asset_certificate(fx.root, fx.contract, fx.snapshot, {})
        self.assertTrue(any("HELPER_REQUIRES_CURRENT_LEAF_L4" in x for x in result["reasons"]))

    def test_23_old_deep_contract_keeps_nonempty_critical_requirement(self):
        fx = paid.Fixture(self._testMethodName)
        sem.validate_profile_contract(fx.contract)
        fx.contract["critical_declarations"] = []
        with self.assertRaisesRegex(sem.BasisError, "V2_CONTRACT_REQUIRED:critical_declarations"):
            sem.validate_profile_contract(fx.contract)

    def test_24_old_deep_contract_keeps_distinct_consumer_requirement(self):
        fx = paid.Fixture(self._testMethodName)
        sem.validate_profile_contract(fx.contract)
        fx.contract["consumer_uses"][0]["declaration"] = fx.contract["asset_declarations"][0]
        with self.assertRaisesRegex(sem.BasisError, "CONSUMER_DECLARATION_SCOPE"):
            sem.validate_profile_contract(fx.contract)


if __name__ == "__main__":
    unittest.main(verbosity=2)
