"""Focused V6 registry/graph tests — SOURCE ONLY, never run by preparation.

A later explicit component grant must provide an isolated candidate import closure
and FPG_V6_PROFILE_METADATA_DIR containing the four exact JSON files listed below.
No producer build, Lean, native child, real database or source census is used here.
Synthetic plan projection tests _load_approved_graph; it does not validate a full
recovery manifest, a current controller13 vector or an accepted runtime producer.
"""
from dataclasses import FrozenInstanceError, replace
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

import generation_recovery as gr
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch
import generation_recovery_policy as recovery_policy
import fresh_full_tree as tree
import fresh_artifact
import lineage_evidence as evidence

class CurrentControllerProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.metadata_root = Path(os.environ["FPG_V6_PROFILE_METADATA_DIR"]).resolve(strict=True)
        cls.raw = {name: (cls.metadata_root / (name + ".json")).read_bytes()
                   for name in ("paid_graph", "source_vector", "graph_evidence", "main_graph_approval")}
        cls.data = {name: json.loads(raw) for name, raw in cls.raw.items()}

    def profile(self):
        return gr.get_recovery_profile("R9_CURRENT_CONTROLLER_TREE_2094DA65_RECOVERY_V6")

    def test_registered_identity_and_recipe_are_exact(self):
        profile = self.profile()
        self.assertEqual(profile.request_id, "BR-R9-CURRENT-CONTROLLER-TREE-RECOVERY-06")
        self.assertEqual(profile.manifest_path, "work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_MANIFEST_06.json")
        self.assertEqual(profile.acceptance_path, "work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_IMPLEMENTATION_ACCEPTANCE_06.json")
        self.assertIs(profile.native_identity_required, True)
        self.assertIs(profile.input_paths, gr.R9_CURRENT_INPUT_PATHS)
        self.assertEqual(len(profile.input_paths), 13)
        self.assertEqual(gr._graph_profile_subject(profile), self.data["graph_evidence"]["profile_subject"])

    def test_source_policy_reuse_has_distinct_graph_authority(self):
        new = self.profile()
        old = gr.get_recovery_profile(gr.R9_L219_RECOVERY_TARGET)
        self.assertEqual(new.source_policy.graph_source_binding(), old.source_policy.graph_source_binding())
        self.assertIs(new.source_policy.source_deltas, old.source_policy.source_deltas)
        self.assertEqual(len(new.source_policy.source_deltas), 90)
        self.assertIs(new.source_policy.expected_ref, old.source_policy.expected_ref)
        self.assertIs(new.source_policy.source_approval_ref, old.source_policy.source_approval_ref)
        self.assertIs(new.source_policy.recipe_ref, old.source_policy.recipe_ref)
        self.assertIs(new.source_policy.approved_graph.recovered_graph_ref, old.source_policy.approved_graph.recovered_graph_ref)
        self.assertNotEqual(new.source_policy.approved_graph.graph_evidence_ref, old.source_policy.approved_graph.graph_evidence_ref)
        self.assertNotEqual(new.source_policy.approved_graph.approval_ref, old.source_policy.approved_graph.approval_ref)
        self.assertEqual(new.source_policy.approved_graph.approval_ref.path,
                         "work/session/FRONTIER-20261115-R9/main/CURRENT_CONTROLLER_IMPORT_GRAPH_APPROVAL_06.json")

    def test_existing_registry_order_and_immutability_remain(self):
        expected = (gr.RECOVERY_TARGET, gr.R9_RECOVERY_TARGET, gr.R9_REPAIRED_RECOVERY_TARGET,
                    gr.R9_NATIVE_ERROR_RECOVERY_TARGET, gr.R9_NATIVE_RESIDUAL_RECOVERY_TARGET,
                    gr.R9_L219_RECOVERY_TARGET, gr.R9_CURRENT_CONTROLLER_RECOVERY_TARGET)
        self.assertEqual(gr.RECOVERY_TARGETS, expected)
        self.assertEqual(tuple(gr._RECOVERY_PROFILES), expected)
        with self.assertRaises(TypeError):
            gr._RECOVERY_PROFILES["UNREGISTERED_TEST_TARGET"] = self.profile()
        with self.assertRaises(FrozenInstanceError):
            self.profile().target = "MUTATED"
        with self.assertRaises(ValueError):
            gr.get_recovery_profile("R9_CURRENT_CONTROLLER_TREE_2094DA65_RECOVERY_V6_NOT_REGISTERED")

    def test_old_subject_and_qualification_rejected_after_digest_rebinding(self):
        profile = self.profile()
        graph = profile.source_policy.approved_graph
        evidence = self.data["graph_evidence"]
        paid = self.data["paid_graph"]
        plan = {
            "binding": evidence["original_plan"],
            "import_graph_sha256": paid["canonical_sha256"],
            "sources": self.data["source_vector"]["sources"],
            "root_modules": paid["root_modules"],
            "targets": paid["selected_targets"],
        }
        # Only the three exact metadata artifacts opened by _load_approved_graph.
        roles = (("paid_graph", graph.recovered_graph_ref),
                 ("graph_evidence", graph.graph_evidence_ref),
                 ("main_graph_approval", graph.approval_ref))
        with tempfile.TemporaryDirectory(prefix="v6-graph-metadata-") as temporary:
            root = Path(temporary)
            for name, binding in roles:
                raw = self.raw[name]
                self.assertEqual(len(raw), binding.bytes)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), binding.sha256)
                path = root / binding.path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            original_approval = copy.deepcopy(self.data["main_graph_approval"])
            self.assertEqual(
                gr._load_approved_graph(root, profile, {"approved_import_graph": graph.binding()}, plan),
                gr.recovery_graph_binding(profile),
            )
            mutations = ("old_subject", "runtime_credit", "extra_key")
            for label in mutations:
                with self.subTest(label=label):
                    bad = copy.deepcopy(original_approval)
                    if label == "old_subject":
                        bad["profile_subject"] = gr._graph_profile_subject(gr.get_recovery_profile(gr.R9_L219_RECOVERY_TARGET))
                    elif label == "runtime_credit":
                        bad["scope"]["runtime_qualified"] = True
                    else:
                        bad["unapproved_extra"] = True
                    payload = (json.dumps(bad, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
                    (root / graph.approval_ref.path).write_bytes(payload)
                    rebound_ref = gr.SourceBinding(graph.approval_ref.path, len(payload), hashlib.sha256(payload).hexdigest())
                    rebound_graph = replace(graph, approval_ref=rebound_ref)
                    rebound_policy = replace(profile.source_policy, approved_graph=rebound_graph)
                    rebound_profile = replace(profile, source_policy=rebound_policy)
                    # File hash is honestly rebound, so this reaches exact semantic
                    # Main-approval equality instead of stopping at stale-byte hash.
                    with self.assertRaisesRegex(ValueError, "MAIN_GRAPH_APPROVAL_CHANGED"):
                        gr._load_approved_graph(root, rebound_profile,
                                                {"approved_import_graph": rebound_graph.binding()}, plan)



class RecoveryPolicyOwnerTests(unittest.TestCase):
    """Tiny source-owner checks; no paid metadata or native qualification."""

    EXPECTED = (('R7_FAILED_TREE_2094DA65_RECOVERY_V1',
      'BR-R7-INCREMENTAL-RECOVERY-01',
      'work/session/FRONTIER-20261114-R7/main/FULL_TREE_INCREMENTAL_RECOVERY_MANIFEST_01.json',
      'work/session/FRONTIER-20261114-R7/main/FULL_TREE_INCREMENTAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_01.json',
      '75651e78b8a6cbfc3a327701f6321e97a32fc7e30b35446854b991b2079d15f3',
      'bbf108f0cef83a9c5ffc102c8510a9c0cbf1a8ed89782cbfe8b40f5a7cc3e620'),
     ('R9_FAILED_TREE_2094DA65_RECOVERY_V1',
      'BR-R9-INCREMENTAL-RECOVERY-01',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_INCREMENTAL_RECOVERY_MANIFEST_01.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_INCREMENTAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_01.json',
      '75651e78b8a6cbfc3a327701f6321e97a32fc7e30b35446854b991b2079d15f3',
      'bbf108f0cef83a9c5ffc102c8510a9c0cbf1a8ed89782cbfe8b40f5a7cc3e620'),
     ('R9_REPAIRED_TREE_2094DA65_RECOVERY_V2',
      'BR-R9-REPAIRED-TREE-RECOVERY-02',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_REPAIRED_RECOVERY_MANIFEST_02.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_REPAIRED_RECOVERY_IMPLEMENTATION_ACCEPTANCE_02.json',
      '5a2723fe76859b26a2bcc51bd9dd9c875f29d11aaaae49497fab4907d7b41133',
      'bfd33bd5c868b2a9f80681759717664b86b57475a080f2208543467d679d6a1c'),
     ('R9_NATIVE_ERROR_TREE_2094DA65_RECOVERY_V3',
      'BR-R9-NATIVE-ERROR-TREE-RECOVERY-03',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_ERROR_RECOVERY_MANIFEST_03.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_ERROR_RECOVERY_IMPLEMENTATION_ACCEPTANCE_03.json',
      'a26c29db68caf8f26aa2c38f6a55bcac4ad0f826fda3340daef1327ced521426',
      'def5b225820a2bb40e47f71c461ef53d95a0c26bdca339fdeb294347560cbe35'),
     ('R9_NATIVE_RESIDUAL_TREE_2094DA65_RECOVERY_V4',
      'BR-R9-NATIVE-RESIDUAL-TREE-RECOVERY-04',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_MANIFEST_04.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_04.json',
      'ad74a6bc9b41a51b787987190c8b69bc4f3433b9332b29e5846752b633ad6f3e',
      'b6c3b1316ef79c9d6f640023c1d6f82d33f4dda049378a1ffb04b2401c2e73f8'),
     ('R9_NATIVE_RESIDUAL_TREE_2094DA65_RECOVERY_V5',
      'BR-R9-NATIVE-RESIDUAL-TREE-RECOVERY-05',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_MANIFEST_05.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_05.json',
      'c0fb38adeb377cb9c607134a588db7d9e71096e13c0a5e6357dd73981d7227c2',
      'b6c3b1316ef79c9d6f640023c1d6f82d33f4dda049378a1ffb04b2401c2e73f8'),
     ('R9_CURRENT_CONTROLLER_TREE_2094DA65_RECOVERY_V6',
      'BR-R9-CURRENT-CONTROLLER-TREE-RECOVERY-06',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_MANIFEST_06.json',
      'work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_IMPLEMENTATION_ACCEPTANCE_06.json',
      'c0fb38adeb377cb9c607134a588db7d9e71096e13c0a5e6357dd73981d7227c2',
      'b6c3b1316ef79c9d6f640023c1d6f82d33f4dda049378a1ffb04b2401c2e73f8'))

    def test_registered_policy_bindings_keep_all_frozen_profiles(self):
        self.assertEqual(gr.RECOVERY_TARGETS, tuple(row[0] for row in self.EXPECTED))
        for target, request, manifest, acceptance, source_hash, graph_hash in self.EXPECTED:
            with self.subTest(target=target):
                value = gr.get_recovery_profile(target)
                self.assertIs(value, recovery_policy.get_recovery_profile(target))
                self.assertEqual((value.request_id, value.manifest_path, value.acceptance_path,
                                  value.source_policy.expected_source_sha256,
                                  value.source_policy.import_graph_sha256),
                                 (request, manifest, acceptance, source_hash, graph_hash))
        for name in ("SourceBinding", "ApprovedSourceDelta",
                     "RecoverySourcePolicy", "RecoveryProfile"):
            self.assertIs(getattr(gr, name), getattr(recovery_policy, name))
        graph = gr.get_recovery_profile(gr.R9_CURRENT_CONTROLLER_RECOVERY_TARGET).source_policy.approved_graph
        self.assertIs(type(graph), recovery_policy.RecoveryGraphPolicy)
        self.assertIs(tree.INPUT_PATHS, recovery_policy.FULL_TREE_INPUT_PATHS)
        self.assertEqual(gr.CURRENT_INPUT_PATHS, tree.INPUT_PATHS + (
            "tools/coordinator/generation_recovery.py", "tools/coordinator/lean_resource_lock.py"))
        self.assertEqual(gr.R9_CURRENT_INPUT_PATHS, gr.CURRENT_INPUT_PATHS + (
            "tools/coordinator/interrupted_generation_recovery.py",))
        self.assertEqual((gr.R9_REQUEST_ID, gr.R9_MANIFEST_PATH),
                         (self.EXPECTED[1][1], self.EXPECTED[1][2]))
        with self.assertRaises(ValueError):
            gr.get_recovery_profile("UNREGISTERED_SYNTHETIC_TARGET")

    def test_immutable_graph_models_reject_shape_substitution(self):
        value = gr.get_recovery_profile(gr.R9_CURRENT_CONTROLLER_RECOVERY_TARGET)
        policy = value.source_policy
        with self.assertRaises(FrozenInstanceError):
            value.target = "MUTATED"
        with self.assertRaises(TypeError):
            recovery_policy._RECOVERY_PROFILES["MUTATED"] = value
        with self.assertRaisesRegex(ValueError, "IMMUTABLE_GRAPH_REF"):
            replace(policy.approved_graph, approval_ref={})
        with self.assertRaisesRegex(ValueError, "IMMUTABLE_GRAPH_SOURCE_POLICY"):
            replace(policy, source_deltas=list(policy.source_deltas))
        invalid = replace(policy.source_deltas[0], imports_before=("import A", 1))
        with self.assertRaisesRegex(ValueError, "IMMUTABLE_GRAPH_SOURCE_DELTA"):
            replace(policy, source_deltas=(invalid, *policy.source_deltas[1:]))
        detached = policy.graph_source_binding()
        original = policy.source_deltas[0].after.sha256
        detached["source_deltas"][0]["after"]["sha256"] = "0" * 64
        self.assertEqual(policy.source_deltas[0].after.sha256, original)

    def test_current_controller_drift_does_not_relabel_historical_fingerprint(self):
        profile = gr.get_recovery_profile(gr.RECOVERY_TARGET)
        with tempfile.TemporaryDirectory(prefix="recovery-current-owner-") as temporary:
            root = Path(temporary)
            for rel in profile.input_paths:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"small")
            refs = [gr._binding(root, root / rel, nonempty=True) for rel in profile.input_paths]
            # R7 shape recognition alone is never current or native qualification.
            inputs = {
                "recipe": gr.RECOVERY_TAG, "manifest": refs[0],
                "origin_generation_build_id": gr.ORIGIN_BUILD_ID,
                "origin_generation": gr.ORIGIN_GENERATION,
                "source_vector_sha256": profile.source_policy.expected_source_sha256,
                "import_graph_sha256": profile.source_policy.import_graph_sha256,
                "sources": [None] * 653, "root_modules": [None] * 354,
                "targets": [None] * 164, "files": refs,
                "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE",
            }
            payload = {"class": "B3", "target": profile.target,
                       "argv": [gr.RECOVERY_TAG, profile.target], "recovery_inputs": inputs}
            with patch.object(gr, "load_recovery_manifest", side_effect=AssertionError("historical loader")):
                self.assertTrue(gr.recovery_fingerprint_is_bound(payload))
            (root / profile.input_paths[0]).write_bytes(b"changed")
            manifest = {"manifest": {"current_implementation_inputs": refs}}
            with patch.object(gr, "load_recovery_manifest", return_value=manifest):
                with self.assertRaisesRegex(ValueError, "CURRENT_CONTROLLER_BYTES_CHANGED"):
                    gr.recovery_input_snapshot(root, profile.target)

    def test_current_projection_authenticates_new_owner_and_rejects_warm_drift(self):
        modules = (gr, fresh_artifact, recovery_policy, tree)
        self.assertEqual(set(evidence._RECOVERY_PROJECTION_READERS),
                         {Path(module.__file__).name for module in modules})
        with tempfile.TemporaryDirectory(prefix="recovery-reader-pin-") as temporary:
            root = Path(temporary)
            originals = {module: Path(module.__file__).read_bytes() for module in modules}
            with ExitStack() as patches:
                patches.enter_context(patch.object(evidence, "__file__", str(root / "lineage_evidence.py")))
                for module, raw in originals.items():
                    name = Path(module.__file__).name
                    self.assertEqual(hashlib.sha256(raw).hexdigest(),
                                     evidence._RECOVERY_PROJECTION_READERS[name])
                    path = root / name
                    path.write_bytes(raw)
                    # Only file metadata is substituted; the actual canonical code stays loaded.
                    patches.enter_context(patch.object(module, "__file__", str(path)))
                self.assertTrue(evidence._recovery_projection_readers_current())
                policy_path = Path(recovery_policy.__file__)
                policy_path.write_bytes(originals[recovery_policy] + b"\n# changed source\n")
                self.assertFalse(evidence._recovery_projection_readers_current())
                window = SimpleNamespace(_r11_recovery_projection={"failed": False, "hits": 0})
                evidence.verify_recovery_projection(window)
                window._r11_recovery_projection["hits"] = 1
                with self.assertRaisesRegex(evidence.BasisError, "RECOVERY_PROJECTION_READER_CHANGED"):
                    evidence.verify_recovery_projection(window)
                policy_path.write_bytes(originals[recovery_policy])
                self.assertTrue(evidence._recovery_projection_readers_current())



    def test_current_snapshot_entries_reject_changed_or_relocated_policy(self):
        raw = Path(recovery_policy.__file__).read_bytes()
        with tempfile.TemporaryDirectory(prefix="recovery-current-source-") as temporary:
            directory = Path(temporary) / "tools/coordinator"
            directory.mkdir(parents=True)
            path = directory / "generation_recovery_policy.py"
            path.write_bytes(raw)
            with patch.object(tree, "__file__", str(directory / "fresh_full_tree.py")):
                with patch.object(recovery_policy, "__file__", str(path)):
                    tree.verify_current_policy_source()
                    with patch.object(tree, "load_tree_plan", side_effect=AssertionError("no plan read")):
                        with patch.object(gr, "load_recovery_manifest",
                                          side_effect=AssertionError("no recovery manifest read")):
                            path.write_bytes(raw + b"\n# changed current source\n")
                            for entry, target in ((tree.tree_input_snapshot, tree.TREE_TARGET),
                                                  (gr.recovery_input_snapshot, gr.RECOVERY_TARGET)):
                                with self.subTest(entry=entry.__name__, change="bytes"):
                                    with self.assertRaisesRegex(ValueError, "FRESH_TREE_POLICY_SOURCE_CHANGED"):
                                        entry(Path(temporary), target)
                            path.write_bytes(raw)
                            outside = Path(temporary) / path.name
                            outside.write_bytes(raw)
                            with patch.object(recovery_policy, "__file__", str(outside)):
                                for entry, target in ((tree.tree_input_snapshot, tree.TREE_TARGET),
                                                      (gr.recovery_input_snapshot, gr.RECOVERY_TARGET)):
                                    with self.subTest(entry=entry.__name__, change="parent"):
                                        with self.assertRaisesRegex(ValueError, "FRESH_TREE_POLICY_SOURCE_PATH"):
                                            entry(Path(temporary), target)
                    tree.verify_current_policy_source()


if __name__ == "__main__":
    unittest.main()
