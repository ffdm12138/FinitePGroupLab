"""Private fixture regressions for parent input composition; never native evidence."""
from __future__ import annotations

from contextlib import ExitStack
import copy
from pathlib import Path
import unittest
from unittest.mock import patch

import certification_parent_inputs as parent
import certification_service as service
import test_certification_service as existing


class CertifiedParentInputTests(unittest.TestCase):
    def setUp(self):
        self.base = existing.CertificationServiceTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.root, self.conn, self.fixture = self.base.root, self.base.conn, self.base.fixture
        self.arguments, self.registry = self.base.leaf_proposal_inputs()
        self.parent = self.fixture.target
        self.target = "FinitePGroups.Consumer"
        self.fixture.module(self.parent, self.fixture.source.read_text())
        self.fixture.write(self.root / "FinitePGroups/Consumer.lean",
                           b"import FinitePGroups.Leaf\n-- synthetic consumer\n")
        self.authority = service._authority(self.conn, self.arguments["basis_authority"])
        self.old_basis_ref = self.authority["payload"]["basis"]
        self.old_basis = service.inputs.strict_json(service.inputs.read_bound(self.root, self.old_basis_ref))
        self.old_graph = service.inputs.strict_json(service.inputs.read_bound(
            self.root, self.authority["payload"]["actual_import_graph_ref"]))
        self.conn.execute("ALTER TABLE builds ADD COLUMN exit_code INTEGER")
        self.conn.execute("ALTER TABLE builds ADD COLUMN tokens INTEGER")
        self.row, self.passed = self.native("B-PARENT", "LAKE_MODULE", self.parent)
        self.observer, observed = self.native("B-OBSERVE", "LEAN_FILE", "work/observer.lean")
        self.kernel, replayed = self.native("B-REPLAY", "LEAN_FILE", "work/replay.lean")
        self.source_ref = service.inputs.root_reference(self.root, self.fixture.source)
        self.published = self.publication()
        self.environment = self.environment_value(observed, replayed)
        self.certificate = {"asset_id": "PARENT", "acceptance": self.doc("work/parent-acceptance.json", {})}
        self.acceptance = {"environment_evidence": self.doc("work/parent-environment.json", {}),
            "main_event_id": 21, "snapshot_sha256": "a" * 64, "contract_sha256": "b" * 64}
        self.receipt = {"fixture_only": "committed acceptance seam, not production authority"}
        self.doc("work/receipts/TX-PARENT.receipt.json", self.receipt)
        self.guard = {"asset_id": "PARENT", "transaction_id": "TX-PARENT",
                      "certificate": self.certificate, "receipt": self.receipt}
        self.contract = {"asset_id": "PARENT", "modules": [self.parent]}
        self.value = {"schema": "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1",
            "snapshot": {"files": {self.source_ref["path"]: self.source_ref["sha256"]}},
            "environment": self.environment}
        self.producer = {"build": self.row, "main_pass": self.passed,
            "basis_authority_event": dict(self.conn.execute("SELECT * FROM events WHERE event_id=?",
                (self.arguments["basis_authority"]["event_id"],)).fetchone()),
            "certification_inputs": {"basis": self.old_basis_ref,
                "basis_authority": self.arguments["basis_authority"]},
            "observation": {"module_artifact_observation": self.published},
            "evidence_refs": [self.old_basis_ref, self.authority["payload"]["actual_import_graph_ref"]]}
        self.producer_ref = self.doc("work/producer.json", {"fixture_only": "authenticated upstream seam"})
        self.environment["lineage"]["current_local_producers"][self.parent]["producer_snapshot"] = self.producer_ref

    def doc(self, relative, value):
        return self.base.document(relative, value)

    def native(self, build_id, kind, target):
        self.conn.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (build_id, self.base.header_id, "RUN-FIXTURE", kind, "B2" if kind == "LAKE_MODULE" else "B1",
             target, "fixture-key", "{}", "DONE", 0, 0))
        row = dict(self.conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone())
        return row, self.base.event("BUILD_PASS", {"fixture_only": build_id}, build_id=build_id)

    def publication(self):
        setup = service.inputs.execution_setup(self.root, build_kind="LAKE_MODULE",
            target=self.parent, basis_reference=self.old_basis_ref)
        artifact = self.root / (".lake/build/lib/lean/" + self.parent.replace(".", "/") + ".olean")
        return {"source": self.source_ref, "binding": self.doc("work/output.json", {}),
            "publication": self.doc("work/publication.json", {}),
            "setup_snapshot": self.doc("work/parent-setup.json", setup),
            "outputs": {"olean": {"state": "PRESENT", "binding":
                service.inputs.root_reference(self.root, artifact)}}}

    def environment_value(self, observed, replayed):
        names = ["Init", "FinitePGroups.Parent", "Init"]
        imports = [{"module": name, "exported": True, "import_all": False, "meta": i == 2}
                   for i, name in enumerate(names)]
        current = {"build_id": self.row["build_id"], "source": self.source_ref,
                   "output": self.published["binding"], "publication": self.published["publication"]}
        return {"lineage": {"current_local_producers": {self.parent: current},
            "kernel_build": {"build_id": self.kernel["build_id"], "build_pass_event": {
                "event_id": replayed["event_id"], "payload": service.inputs.strict_json(replayed["payload"].encode()),
                "payload_sha256": parent.kernel_digest(service.inputs.strict_json(replayed["payload"].encode()))}}},
            "modules": {self.parent: {"module": self.parent, "has_data": True, "imports": imports,
                "olean_path": str(self.root / self.published["outputs"]["olean"]["binding"]["path"])}},
            "inspection": {"build_id": self.observer["build_id"],
                "event": {"event_id": observed["event_id"], "row_sha256": parent.row_digest(observed)},
                "source": self.doc("work/observer.lean", {"fixture_only": "source"}),
                "stdout": self.doc("work/observer.stdout", {"fixture_only": "observation"})}}

    def authenticated_seams(self):
        stack = ExitStack()
        stack.enter_context(patch.object(parent, "_current_parent",
            return_value=(self.contract, self.acceptance, self.value, self.guard)))
        stack.enter_context(patch.object(parent.metadata, "read_producer_snapshot",
            return_value=(self.producer, self.producer_ref)))
        return stack

    def compose(self):
        with self.authenticated_seams():
            return parent.compose_parent(self.root, self.conn, parent_asset_id="PARENT",
                parent_module=self.parent, parent_transaction_id="TX-PARENT", target=self.target)

    def prepare(self):
        with self.authenticated_seams(), \
             patch.object(parent.review, "_committed_acceptance", return_value=(self.certificate, self.receipt)), \
             patch.object(service, "load_proof_route_registry", return_value=(self.registry, [])), \
             patch.object(service, "emit_event", side_effect=self.base.emit_fixture_event):
            return service.prepare_parent_leaf(self.root, self.conn, task_id=self.base.leaf_id,
                module=self.target, parent_asset_id="PARENT", parent_module=self.parent,
                parent_transaction_id="TX-PARENT", asset_id="CHILD",
                fqns=["FinitePGroups.Consumer.fixture"], statement_path=self.arguments["statement_path"],
                source_grade="TECHNICAL_HELPER", route_ids=self.arguments["route_ids"])

    def current_parent_seams(self, verdict):
        tree = {"complete_required_ancestor_acceptance": True, "whole_environment_qualified": False}
        self.value["environment"]["dependency_tree"] = tree
        self.acceptance.update(snapshot_sha256="a" * 64)
        stack = ExitStack()
        stack.enter_context(patch.object(parent.review, "_committed_acceptance",
            return_value=(self.certificate, self.receipt)))
        stack.enter_context(patch.object(parent.public, "read_json_strict", return_value={"assets": [self.contract]}))
        stack.enter_context(patch.object(parent.lineage, "protected_json",
            side_effect=[self.acceptance, self.value]))
        reader = stack.enter_context(patch.object(parent.lineage, "validate_certificate", return_value={
            "status": verdict, "snapshot_sha256": "a" * 64,
            "environment_evidence": self.acceptance["environment_evidence"],
            "main_event_id": 21, "required_ancestor_closure": tree}))
        return stack, reader

    def test_current_parent_calls_real_public_reader_without_supplied_context(self):
        stack, reader = self.current_parent_seams(parent.VALID)
        with stack:
            result = parent._current_parent(self.root, self.conn, "PARENT", "TX-PARENT")
        reader.assert_called_once_with(self.root, self.contract, self.value["snapshot"], self.certificate)
        self.assertEqual(result[2], self.value)

    def test_uncommitted_or_stale_parent_cannot_reach_composition(self):
        with patch.object(parent.review, "_committed_acceptance", side_effect=ValueError("not committed")), \
             patch.object(parent.lineage, "validate_certificate") as reader, self.assertRaisesRegex(ValueError, "not committed"):
            parent._current_parent(self.root, self.conn, "PARENT", "TX-PARENT")
        reader.assert_not_called()
        stack, reader = self.current_parent_seams("INVALID_OR_STALE_V2")
        reader.return_value["reasons"] = ["INCREMENTAL_LINEAGE:COMPANION_CURRENT_NATIVE_ONLY"]
        with stack, self.assertRaisesRegex(ValueError, "PARENT_CURRENT_ACCEPTANCE:.*COMPANION_CURRENT_NATIVE_ONLY"):
            parent._current_parent(self.root, self.conn, "PARENT", "TX-PARENT")

    def test_actual_imports_and_all_published_parts_are_bound(self):
        node, observed = parent._module_node(self.root, self.parent, self.producer, self.environment)
        self.assertEqual(node["imports"], ["FinitePGroups.Parent", "Init"])
        self.assertEqual(observed["artifacts"], node["artifacts"])
        self.assertFalse(observed["is_module"])
        self.assertEqual(len(self.environment["modules"][self.parent]["imports"]), 3)

    def test_changed_source_import_or_artifact_identity_is_rejected(self):
        original = self.fixture.source.read_bytes()
        self.fixture.source.write_bytes(original + b"-- changed\n")
        with self.assertRaises(ValueError):
            parent._module_node(self.root, self.parent, self.producer, self.environment)
        self.fixture.source.write_bytes(original)
        changed = copy.deepcopy(self.environment)
        changed["modules"][self.parent]["imports"] = []
        with self.assertRaisesRegex(ValueError, "ACTUAL_SOURCE_IMPORT_DRIFT"):
            parent._module_node(self.root, self.parent, self.producer, changed)
        changed = copy.deepcopy(self.producer)
        changed["observation"]["module_artifact_observation"]["outputs"]["ir"] = {}
        with self.assertRaisesRegex(ValueError, "PUBLISHED_MODULE_PARTS"):
            parent._module_node(self.root, self.parent, changed, self.environment)

    def test_composition_preserves_old_graph_and_only_adds_actual_parent(self):
        before = copy.deepcopy(self.old_basis)
        composed = self.compose()
        self.assertEqual(len(composed["basis"]["modules"]), len(self.old_basis["modules"]) + 1)
        self.assertEqual(self.old_basis, before)
        for name in self.old_basis["modules"]:
            self.assertEqual(composed["basis"]["modules"][name], self.old_basis["modules"][name])
        self.assertEqual(composed["summary"]["added_module"], self.parent)
        self.assertFalse(composed["summary"]["new_native_execution"])
        self.assertFalse(composed["summary"]["mathematical_acceptance"])

    def test_unpaid_import_duplicate_parent_and_cycle_are_rejected(self):
        node, observed = parent._module_node(self.root, self.parent, self.producer, self.environment)
        wrong = copy.deepcopy(node)
        wrong["imports"].append("FinitePGroups.Unpaid")
        with self.assertRaisesRegex(ValueError, "UNPAID_PARENT_MODULE_IMPORT"):
            parent._compose_graph(self.old_basis, self.old_graph, self.parent, wrong, observed)
        with self.assertRaisesRegex(ValueError, "EXACT_OLD_GRAPH_AND_NEW_MODULE"):
            parent._compose_graph(self.old_basis, self.old_graph, "Init", node, observed)
        cyclic = copy.deepcopy(self.old_graph)
        cyclic["modules"]["Init"]["imports"].append(self.parent)
        with self.assertRaisesRegex(ValueError, "ACTUAL_IMPORT_CYCLE"):
            parent._compose_graph(self.old_basis, cyclic, self.parent, node, observed)

    def test_new_module_requires_real_parent_setup_coverage(self):
        composed = self.compose()
        bad = {**composed["basis"], "setup_snapshots": self.old_basis["setup_snapshots"]}
        ref = self.doc("work/missing-parent-setup.json", bad)
        with self.assertRaisesRegex(ValueError, "SETUP_IMPORT_COVERAGE_MISSING"):
            service.inputs._expected_inputs(self.root, build_kind="LAKE_MODULE",
                target=self.target, basis_reference=ref)
        ref = self.doc("work/complete-parent-setup.json", composed["basis"])
        derived, setup = service.inputs._expected_inputs(self.root, build_kind="LAKE_MODULE",
            target=self.target, basis_reference=ref)
        self.assertEqual(set(derived["module_closure"]), set(composed["modules"]))
        self.assertIn(self.parent, setup["importArts"])

    def test_old_target_authority_cannot_be_transferred(self):
        with self.assertRaisesRegex(ValueError, "AUTHORITY_TARGET_BASIS"):
            service.inputs.validate_authority(self.root, self.authority, build_kind="LAKE_MODULE",
                target=self.target, basis_reference=self.old_basis_ref)

    def test_normal_leaf_preparation_issues_new_authority_once_and_keeps_math_unpaid(self):
        old_rows = [dict(row) for row in self.conn.execute("SELECT * FROM builds ORDER BY build_id")]
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        first = self.prepare()
        second = self.prepare()
        self.assertEqual(first, second)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], count + 1)
        self.assertEqual([dict(row) for row in self.conn.execute("SELECT * FROM builds ORDER BY build_id")], old_rows)
        card = service.inputs.strict_json(service.inputs.read_bound(self.root, first["admission"]))[0]["record"]
        parsed = service.contracts.parse_task(card)
        self.assertEqual(parsed["build_kind"], "LAKE_MODULE")
        self.assertEqual(card["build_class"], "B2")
        self.assertFalse(card["independent_verification"])
        self.assertFalse(first["native_execution"])
        self.assertFalse(first["mathematical_acceptance"])
        new = service._authority(self.conn, card["certification_inputs"]["basis_authority"])
        self.assertEqual(new["payload"]["target"], self.target)
        self.assertNotEqual(new["binding"], self.arguments["basis_authority"])

    def test_parent_acceptance_change_rolls_back_existing_authority_transaction(self):
        composed = self.compose()
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "fixture_only": True}
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        with patch.object(parent.review, "_committed_acceptance", return_value=({"changed": True}, self.receipt)), \
             patch.object(service, "emit_event") as emitter, \
             self.assertRaisesRegex(ValueError, "PARENT_ACCEPTANCE_CHANGED_BEFORE_QUALIFICATION"):
            service._basis_event(self.conn, payload, self.row, self.root, self.passed, composition=composed)
        emitter.assert_not_called()
        self.assertFalse(self.conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], count)

    def test_later_observer_failure_blocks_new_authority(self):
        composed = self.compose()
        self.base.event("BUILD_FAIL", {"fixture_only": True}, build_id=self.observer["build_id"])
        with patch.object(service, "emit_event") as emitter, \
             self.assertRaisesRegex(ValueError, "MAIN_PASS_CHANGED_BEFORE_QUALIFICATION"):
            service._basis_event(self.conn, {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1"},
                                self.row, self.root, self.passed, composition=composed)
        emitter.assert_not_called()
        self.assertFalse(self.conn.in_transaction)

    def test_new_manifest_keeps_existing_real_content_guard_rejection(self):
        result = self.prepare()
        card = service.inputs.strict_json(service.inputs.read_bound(self.root, result["admission"]))[0]["record"]
        binding = card["certification_inputs"]
        selection = service.inputs.plan(self.root, build_kind="LAKE_MODULE", target=self.target,
            manifest_reference=binding["manifest"], basis_reference=binding["basis"],
            setup_reference=binding["setup"], authority=service._authority(self.conn, binding["basis_authority"]))
        service.inputs.verify_files(selection)
        artifact = self.root / self.published["outputs"]["olean"]["binding"]["path"]
        artifact.write_bytes(artifact.read_bytes() + b"stale")
        with self.assertRaises(ValueError):
            service.inputs.verify_files(selection)


if __name__ == "__main__":
    unittest.main()
