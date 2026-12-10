"""Focused bounded integration tests; all artifacts are synthetic fixtures."""
from __future__ import annotations
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
COORDINATOR = next(base / "tools/coordinator" for base in (HERE, *HERE.parents)
                   if (base / "tools/coordinator/basis_inventory.py").is_file())
sys.path.append(str(COORDINATOR))
import theorem_tree as bounded
import basis_generation as generation
import basis_replay as replay
import basis_environment as environment
import asset_semantics_v2 as semantics
import arch2_collector as collector
from basis_inventory import BasisError
from test_theorem_tree import LIMITS, CHILD, PARENT, MODULES, wire, raw, parse

POLICY = {"schema": generation.BOUNDED_POLICY_SCHEMA, "limits": LIMITS}

class VersionedAdapters(unittest.TestCase):
    def test_producer_consumer_and_collector_read_new_wire_without_legacy_hashes(self):
        source = raw(wire())
        kwargs = dict(expected_exports=[CHILD], expected_scope=MODULES, limits=LIMITS)
        a = replay.parse_bounded_inspection(source, **kwargs)
        b = environment.parse_bounded_environment_output(source, **kwargs)
        self.assertEqual(a, b)
        self.assertNotIn("definition_sha256", a["declarations"][CHILD])
        self.assertIsNone(a["declarations"][CHILD]["definition_expr_sha256"])
        observation = collector.decode_bounded_local_observation(
            source, exports=[CHILD], scope_modules=MODULES, limits=LIMITS)
        self.assertFalse(observation["fresh_empty_kernel_replay"])
        self.assertFalse(observation["external_parent_closure_paid"])
        self.assertFalse(observation["l4_current_acceptance_paid"])
        for reader in (lambda: replay.parse_generation_inspection(source, [CHILD]),
                       lambda: environment.parse_generation_environment_output(source)):
            with self.assertRaises((BasisError, ValueError)):
                reader()

    def test_bounded_command_plan_is_one_inspection_legacy_keeps_fresh(self):
        contract = {"modules": [MODULES[1]], "declarations": [CHILD], "artifact_generation": {},
                    "bounded_inspection": POLICY}
        context = {"contract": contract, "snapshot": {"local_module_closure": MODULES}}
        tools = {"tools": {name: {"path": name} for name in ("lake", "lean", "leanchecker")}}
        with mock.patch.object(generation, "descriptor", return_value={
                "schema": generation.DESCRIPTOR_SCHEMA, "producer_build_id": "B-example"}), \
             mock.patch.object(generation.tree, "tree_generation", return_value=HERE / "synthetic-generation"):
            commands = generation.expected_commands(HERE, context, HERE, tools)
            self.assertEqual([x["role"] for x in commands], ["inspection"])
            self.assertNotIn("--fresh", commands[0]["argv"])
            legacy = copy.deepcopy(context)
            legacy["contract"].pop("bounded_inspection")
            commands = generation.expected_commands(HERE, legacy, HERE, tools)
            self.assertEqual([x["role"] for x in commands], ["inspection", "replay:" + MODULES[1]])
            self.assertIn("--fresh", commands[1]["argv"])

    def test_malformed_bounded_policy_does_not_fall_back_to_legacy(self):
        contract = {"artifact_generation": {}, "bounded_inspection": {}}
        self.assertTrue(generation.has_bounded_inspection(contract))
        with self.assertRaises(BasisError):
            generation.bounded_policy(contract)
        contract["bounded_inspection"] = POLICY
        generation.bounded_policy(contract)
        contract.pop("artifact_generation")
        with self.assertRaises(BasisError):
            generation.bounded_policy(contract)

    def test_stale_existing_producer_is_not_bypassed(self):
        context = {"asset_id": "synthetic", "contract": {"bounded_inspection": POLICY},
                   "snapshot": {"local_module_closure": sorted(MODULES)}}
        with mock.patch.object(replay, "load_asset", return_value=context), \
             mock.patch.object(generation, "descriptor", return_value={"schema": "CURRENT_CONTROLLER_ARTIFACT_GENERATION_V1"}), \
             mock.patch.object(generation, "accepted_producer",
                               side_effect=BasisError("CURRENT_CONTROLLER_BYTES_CHANGED")):
            with self.assertRaisesRegex(BasisError, "CURRENT_CONTROLLER_BYTES_CHANGED"):
                replay.generation_inputs(HERE, context)

class BoundArtifactAndSemanticConsumers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="synthetic-")
        self.root = Path(self.tmp.name)
        self.observation = parse(wire())
        self.paths, groups = {}, {}
        for module in MODULES:
            base = self.root / (module + ".olean")
            base.write_bytes(("SYNTHETIC NOT A LEAN ARTIFACT:" + module).encode())
            paths = {"olean": base, "olean.server": Path(str(base)+".server"),
                     "olean.private": Path(str(base)+".private")}
            self.paths[module] = paths
            self.observation["modules"][module]["olean_path"] = str(base)
            binding = generation.fresh._binding(self.root, base, nonempty=True)
            groups[module] = {"status": "OBSERVED_BOUND_OUTPUT_GROUP", "outputs": {
                "olean": {"status": "OBSERVED", "binding": binding},
                "olean.server": {"status": "ABSENT", "binding": None},
                "olean.private": {"status": "ABSENT", "binding": None}}}
        self.source = self.root / "FPG.Child.lean"
        self.source.write_text("theorem consumer := FPG.Parent.theorem\n", encoding="utf-8")
        source_binding = {"module": MODULES[1], "path": self.source.name,
                          "sha256": hashlib.sha256(self.source.read_bytes()).hexdigest(),
                          "bytes": self.source.stat().st_size}
        self.inputs = {"schema": generation.BOUNDED_INPUT_SCHEMA,
                       "generation_schema": generation.INPUT_SCHEMA, "producer": {"build_id": "B-test"},
                       "local_module_closure": MODULES, "local_output_groups": groups,
                       "query": {"declarations": [CHILD], "declaration_origins": {CHILD: MODULES[1]}},
                       "current_local_sources": {MODULES[1]: source_binding}}

    def tearDown(self):
        self.tmp.cleanup()

    def derived(self):
        with mock.patch.object(generation.tree, "module_output_paths",
                               side_effect=lambda root, bid, module: self.paths[module]):
            return generation.bind_bounded_observation(self.root, self.inputs, self.observation)

    def test_resolved_artifacts_bind_fqn_and_cannot_accept_changed_bytes(self):
        value = self.derived()
        self.assertEqual(value["producer_evidence_reuse"], "CACHED_REUSED_NOT_FRESH_REPLAY")
        self.assertFalse(value["dependency_tree"]["complete_ancestor_acceptance"])
        self.assertIn("True", value["dependency_tree"]["unpaid_external_declarations"])
        self.assertFalse(value["declarations"][CHILD]["body_artifact_identity"]["proof_expression_hash"])
        self.paths[MODULES[1]]["olean"].write_bytes(b"changed synthetic bytes")
        with self.assertRaisesRegex(BasisError, "BOUNDED_ARTIFACT_CHANGED"):
            self.derived()

    def test_wrong_resolver_generation_and_new_private_artifact_rejected(self):
        self.observation["modules"][MODULES[1]]["olean_path"] = str(self.root / "wrong.olean")
        with self.assertRaisesRegex(BasisError, "BOUNDED_RESOLVER_WRONG_GENERATION"):
            self.derived()
        self.observation["modules"][MODULES[1]]["olean_path"] = str(self.paths[MODULES[1]]["olean"])
        self.paths[MODULES[1]]["olean.private"].write_bytes(b"unexpected")
        with self.assertRaisesRegex(BasisError, "BOUNDED_ARTIFACT_PRESENCE_CHANGED"):
            self.derived()

    def semantic_fixture(self):
        env = {"schema": generation.BOUNDED_ENV_SCHEMA, **self.derived(),
               "generation_inputs": self.inputs}
        contract = {"bounded_inspection": POLICY, "declarations": [PARENT, CHILD],
                    "critical_declarations": [], "consumer_uses": [
                        {"theorem_id": "THM-CONSUMER", "declaration": CHILD, "uses": [PARENT]}]}
        actual = env["declarations"][CHILD]
        witness = {"schema": "MATH_ASSET_BOUNDED_BODY_USE_V1",
                   "consumer_body_artifact_identity_sha256": actual["body_artifact_identity"]["sha256"],
                   "consumer_type_expr_sha256": actual["type_expr_sha256"],
                   "actual_body_dependency_path": [CHILD, PARENT],
                   "source_application": {"path": self.source.name,
                       "sha256": self.inputs["current_local_sources"][MODULES[1]]["sha256"],
                       "excerpt": "FPG.Parent.theorem"},
                   "mathematical_argument": "Synthetic test confirms the required reviewed proof dependency and premise application."}
        dossier = {"schema": semantics.BOUNDED_DOSSIER_SCHEMA, "consumers": [
            {"theorem_id": "THM-CONSUMER", "declaration": CHILD, "uses": [PARENT],
             "mathematical_application": "Synthetic explicit mathematical application is reviewed.",
             "premise_discharge": "Synthetic explicit premise discharge is reviewed.",
             "scope_boundary": "Synthetic scope boundary remains conditional and bounded.",
             "body_use_evidence": {PARENT: witness}}]}
        return env, contract, dossier

    def test_real_body_path_and_source_application_positive(self):
        env, contract, dossier = self.semantic_fixture()
        with mock.patch.object(semantics, "read_rows_strict", return_value={
                "THM-CONSUMER": {"lean_decl": CHILD}}):
            result = semantics._consumers(self.root, dossier, contract, env)
        self.assertEqual(result[0]["actual_body_dependency_path"], [CHILD, PARENT])
        self.assertFalse(result[0]["proof_body_binding"]["proof_expression_hash"])

    def test_type_only_edge_stale_artifact_and_unbound_source_fail(self):
        for change, error in (("type_only", "ACTUAL_PROOF_DEPENDENCY"),
                              ("artifact", "BOUNDED_BODY_STALE"),
                              ("source", "SOURCE_APPLICATION_STALE"),
                              ("old_hash", "BOUNDED_CONSUMER_BODY_REVIEW")):
            env, contract, dossier = self.semantic_fixture()
            witness = dossier["consumers"][0]["body_use_evidence"][PARENT]
            if change == "type_only":
                env["declarations"][CHILD]["body_dependencies"] = []
                env["declarations"][CHILD]["type_dependencies"] = sorted([PARENT, "True"])
            elif change == "artifact":
                witness["consumer_body_artifact_identity_sha256"] = "0" * 64
            elif change == "source":
                witness["source_application"]["sha256"] = "0" * 64
            else:
                witness["definition_sha256"] = "0" * 64
            with mock.patch.object(semantics, "read_rows_strict", return_value={
                    "THM-CONSUMER": {"lean_decl": CHILD}}), self.subTest(change=change):
                with self.assertRaisesRegex(BasisError, error):
                    semantics._consumers(self.root, dossier, contract, env)

    def test_legacy_dependency_receipt_cannot_certify_unpaid_bounded_frontier(self):
        env, contract, dossier = self.semantic_fixture()
        contract.update(assurance_profile=semantics.PROFILE, asset_id="SYNTHETIC",
                        statement_track="CONDITIONAL", accepted_scope="Synthetic conditional scope")
        snapshot = {"snapshot_sha256": "1"*64, "local_module_closure": MODULES}
        ref = {"path": "synthetic-environment.json", "sha256": "2"*64}
        receipt = {"schema": "MATH_ASSET_DEPENDENCY_EVIDENCE_V2", "profile": semantics.PROFILE,
                   "asset_id": contract["asset_id"], "contract_sha256": semantics.canonical_hash(contract),
                   "snapshot_sha256": snapshot["snapshot_sha256"],
                   "statement_track": contract["statement_track"], "accepted_scope": contract["accepted_scope"],
                   "environment_evidence": ref, "local_module_closure": MODULES,
                   "open_proof_debts": [],
                   "external_scope_and_qualification": "Synthetic historical prose and raw bytes satisfy only the legacy helper obligations.",
                   "raw_evidence": [{"path": "synthetic.log", "sha256": "3"*64}]}
        with mock.patch.object(semantics, "bound_json", return_value=receipt), \
             mock.patch.object(semantics, "bound_bytes", return_value=b"synthetic fixture raw log"):
            semantics._dependencies(self.root, {}, {"environment_evidence": ref}, contract, snapshot)
        with self.assertRaisesRegex(BasisError, "BOUNDED_ANCESTOR_CLOSURE_UNPAID"):
            semantics._bounded_ancestor_acceptance_gate(contract, env)
        # Legacy contracts do not acquire this new observation-specific gate.
        legacy = dict(contract)
        legacy.pop("bounded_inspection")
        semantics._bounded_ancestor_acceptance_gate(legacy, {})

    def test_bounded_formal_binding_rejects_fabricated_legacy_hash_fields(self):
        env, contract, dossier = self.semantic_fixture()
        dossier["critical_definitions"] = {}
        dossier["formal_interpretation"] = {}
        for name in contract["declarations"]:
            actual = env["declarations"][name]
            dossier["formal_interpretation"][name] = {
                "schema": "MATH_ASSET_BOUNDED_FORMAL_BINDING_V1",
                **semantics._bounded_actual_binding(actual),
                **{k: actual[k] for k in ("elaborated_type", "declaration_kind", "body_status")},
                "quantifiers": [], "hypotheses": [], "typeclass_instances": [],
                "conclusion": "Synthetic conclusion for bounded schema validation.",
                "source_correspondence": "Synthetic correspondence reviewed against current source.",
                "body_read_scope": "Full type, source application and artifact identity; no full proof text."}
        semantics._formal(dossier, contract, env)
        dossier["formal_interpretation"][CHILD]["definition_sha256"] = "0" * 64
        with self.assertRaisesRegex(BasisError, "BOUNDED_FORMAL_RECORD"):
            semantics._formal(dossier, contract, env)

class DirtyDependencyState(unittest.TestCase):
    def test_dirty_mathlib_bytes_change_fingerprint_without_inferred_rebuild_or_proof(self):
        with tempfile.TemporaryDirectory(prefix="dirty-fixture-") as tmp:
            root = Path(tmp)
            repo = root / ".lake/packages/mathlib"
            repo.mkdir(parents=True)
            (repo / "Changed.lean").write_text("synthetic dirty source one", encoding="utf-8")
            (root / "lake-manifest.json").write_text(json.dumps({
                "packagesDir": ".lake/packages", "packages": [{"name": "mathlib", "rev": "a"*40}]}))
            selections = [{"binding": {"path": ".lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Test.olean",
                                        "bytes": 1, "sha256": "0"*64}}]
            def git(argv, **kwargs):
                output = b"a"*40 + b"\n" if argv[3] == "rev-parse" else b" M Changed.lean\0"
                return subprocess.CompletedProcess(argv, 0, output, b"")
            with mock.patch.object(generation.subprocess, "run", side_effect=git):
                first = generation.current_dependency_state(root, selections, LIMITS)
                (repo / "Changed.lean").write_text("synthetic dirty source two", encoding="utf-8")
                second = generation.current_dependency_state(root, selections, LIMITS)
            self.assertNotEqual(bounded.digest(first), bounded.digest(second))
            self.assertEqual(first["historical_source_artifact_match"],
                             "UNPAID_NOT_INFERRED_FROM_CURRENT_STATE")
            self.assertEqual(first["packages"]["mathlib"]["head"], "a"*40)

if __name__ == "__main__":
    unittest.main()
