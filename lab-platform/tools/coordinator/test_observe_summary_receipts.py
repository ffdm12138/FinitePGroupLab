"""Bounded receipt formatting tests; fixture authority is never native proof."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bounded_metadata as metadata
import certification_observe as observe
import test_bounded_metadata as fixture
import test_bounded_metadata_imports as companion_fixture


class ObserveSummaryReceiptTests(unittest.TestCase):
    def setUp(self):
        self.source = fixture.BoundedMetadataTests()
        self.source.setUp()
        self.observation = self.source.parse()
        manifest, basis = fixture.frozen_inputs()
        self.joined = self.source.join(manifest, basis)
        self.reference = self.raw_ref(fixture.wire(self.source.rows))

    @staticmethod
    def raw_ref(raw):
        value = raw.encode("utf-8")
        return {"path": ".coord/build_exit/B-fixture.stdout", "bytes": len(value),
                "sha256": hashlib.sha256(value).hexdigest()}

    def summary(self, observation=None, reference=None, joined=None, **kwargs):
        return metadata.compact_summary(self.observation if observation is None else observation,
            stdout_reference=self.reference if reference is None else reference,
            input_binding=self.joined if joined is None else joined,
            summary_schema=metadata.SUMMARY_SCHEMA_V2, **kwargs)

    def test_default_v1_preserves_exact_plain_and_companion_receipt_bytes(self):
        old = metadata.compact_summary(self.observation, stdout_reference=self.reference, input_binding=self.joined)
        raw = metadata.inputs.canonical(old)
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()),
            (3333, "bf381eb0e08e114c4e9848e3704a17bbda5a7b7612ac89ce700a186979054da8"))
        companion = companion_fixture.BoundSemanticCompanionTests()
        companion.setUp()
        parsed = companion.parse()
        full = fixture.wire(companion.rows) + companion.old_raw()
        reference = self.raw_ref(full)
        reference["path"] = ".coord/build_exit/fixture.stdout"
        joined = {"schema": "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1", "current_files_verified": False,
                  "native_execution_qualified": False, "mathematical_acceptance": False}
        raw = metadata.inputs.canonical(metadata.compact_summary(parsed, stdout_reference=reference, input_binding=joined))
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()),
            (3404, "becc449f0fb70d2ce3cf436ad18657512767dca0a072a9cacfe349f690eff322"))

    def test_v2_preserves_exact_type_binders_axioms_and_complete_raw_reference(self):
        summary = self.summary()
        source = self.observation["targets"][fixture.FQN]
        row = summary["targets"][fixture.FQN]
        self.assertEqual(summary["schema"], "LEAN_BOUNDED_METADATA_SUMMARY_V2")
        self.assertEqual(summary["stdout"], self.reference)
        self.assertEqual(summary["inputs"], self.joined)
        for key in ("type_expr_sha256", "type_binder_inventory", "level_parameters", "axioms",
                    "closure_axioms", "structural_extra_axioms", "declaring_module", "name"):
            self.assertEqual(row[key], source[key])
        self.assertNotIn("type_expr", row)
        self.assertNotIn("type_display", row)
        self.assertEqual(row["complete_record_location"], "BOUND_STDOUT_TARGET_RECORD_BY_NAME")
        self.assertEqual(row["transitive_declarations_sha256"], metadata.codec.digest(source["transitive_declarations"]))
        self.assertEqual(row["transitive_declaration_count"], len(source["transitive_declarations"]))
        self.assertIs(row["type_display_authoritative"], False)
        self.assertIs(summary["native_execution_qualified"], False)
        self.assertIs(summary["mathematical_acceptance"], False)

    def test_formatter_does_not_mutate_actual_parsed_records(self):
        before = copy.deepcopy(self.observation)
        self.summary()
        self.assertEqual(self.observation, before)
        self.assertIn("type_expr", self.observation["targets"][fixture.FQN])
        self.assertIn("type_display", self.observation["targets"][fixture.FQN])

    def test_large_unicode_display_stays_complete_in_original_raw(self):
        rows = copy.deepcopy(self.source.rows)
        # This is a synthetic wire stress case, not the recorded IF declaration.
        display = "原群 G / N\n" * 8000
        fixture.target(rows)["type_display"] = display
        raw = fixture.wire(rows)
        parsed = self.source.parse(rows)
        summary = self.summary(observation=parsed, reference=self.raw_ref(raw))
        row = summary["targets"][fixture.FQN]
        self.assertEqual(row["type_display_bytes"], len(display.encode("utf-8")))
        self.assertEqual(row["type_display_sha256"], hashlib.sha256(display.encode("utf-8")).hexdigest())
        self.assertEqual(parsed["targets"][fixture.FQN]["type_display"], display)
        self.assertLess(len(metadata.inputs.canonical(summary)), 30000)
        legacy = metadata.compact_summary(parsed, stdout_reference=self.raw_ref(raw), input_binding=self.joined)
        self.assertGreater(len(metadata.inputs.canonical(legacy)), 30000)

    def test_actual_type_or_digest_change_is_rejected_before_omission(self):
        for field in ("type_expr", "type_expr_sha256", "level_parameters"):
            changed = copy.deepcopy(self.observation)
            target = changed["targets"][fixture.FQN]
            if field == "type_expr":
                target[field] = fixture.expression("False")
            elif field == "level_parameters":
                target[field] = [[["s", "extra"]]]
            else:
                target[field] = "a" * 64
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "SUMMARY_TARGET_TYPE_CHANGED"):
                self.summary(observation=changed)

    def test_binder_inventory_drift_is_rejected(self):
        changed = copy.deepcopy(self.observation)
        changed["targets"][fixture.FQN]["type_binder_inventory"]["invented"] = True
        with self.assertRaisesRegex(ValueError, "SUMMARY_TARGET_BINDERS_CHANGED"):
            self.summary(observation=changed)

    def test_target_name_and_original_module_identity_cannot_drift(self):
        for key, value in (("name", "FinitePGroups.other"), ("declaring_module", "FinitePGroups.Other")):
            changed = copy.deepcopy(self.observation)
            changed["targets"][fixture.FQN][key] = value
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "SUMMARY_TARGET_IDENTITY"):
                self.summary(observation=changed)

    def test_complete_requested_target_set_is_required(self):
        for mode in ("missing", "extra"):
            changed = copy.deepcopy(self.observation)
            if mode == "missing":
                changed["targets"].clear()
            else:
                changed["targets"]["FinitePGroups.extra"] = copy.deepcopy(changed["targets"][fixture.FQN])
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "SUMMARY_TARGET_SCOPE"):
                self.summary(observation=changed)

    def test_complete_dependency_graph_digest_is_still_checked(self):
        changed = copy.deepcopy(self.observation)
        changed["declarations"][fixture.FQN]["body_dependencies"] = []
        with self.assertRaisesRegex(ValueError, "DECLARATION_GRAPH_CHANGED"):
            self.summary(observation=changed)

    def test_wrong_original_stdout_sha_or_size_is_rejected(self):
        for key, value in (("sha256", "b" * 64), ("bytes", self.reference["bytes"] + 1)):
            changed = {**self.reference, key: value}
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "RAW_OBSERVATION_REFERENCE"):
                self.summary(reference=changed)

    def test_summary_input_join_cannot_grant_native_or_mathematical_qualification(self):
        for key in ("current_files_verified", "native_execution_qualified", "mathematical_acceptance"):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "INPUT_JOIN_NOT_AUTHORITY"):
                self.summary(joined={**self.joined, key: True})
        changed = copy.deepcopy(self.observation)
        changed["targets"][fixture.FQN]["type_display_authoritative"] = True
        with self.assertRaisesRegex(ValueError, "NONAUTHORITATIVE_TYPE_DISPLAY"):
            self.summary(observation=changed)

    def test_companion_definition_records_and_both_segment_bindings_remain_in_raw(self):
        companion = companion_fixture.BoundSemanticCompanionTests()
        companion.setUp()
        parsed = companion.parse()
        full = fixture.wire(companion.rows) + companion.old_raw()
        reference = self.raw_ref(full)
        summary = self.summary(observation=parsed, reference=reference)
        actual = parsed["semantic_inspection"]
        piece = summary["semantic_inspection"]
        self.assertEqual(piece["segment_sha256"], hashlib.sha256(companion.old_raw().encode()).hexdigest())
        self.assertEqual(piece["declarations_sha256"], metadata.codec.digest(actual["declarations"]))
        self.assertEqual(piece["query"], parsed["query"]["semantic_inspection"])
        self.assertEqual(piece["complete_records_location"], "BOUND_STDOUT_SECOND_SEGMENT")
        self.assertFalse(piece["fresh_kernel_replay"])
        self.assertFalse(piece["mathematical_acceptance"])
        self.assertEqual(summary["stdout"], reference)

    def test_unknown_summary_version_is_rejected(self):
        for value in ("LEAN_BOUNDED_METADATA_SUMMARY_V0", "LEAN_BOUNDED_METADATA_SUMMARY_V3", None, True):
            with self.subTest(version=value), self.assertRaisesRegex(ValueError, "SUMMARY_SCHEMA"):
                metadata.compact_summary(self.observation, stdout_reference=self.reference,
                    input_binding=self.joined, summary_schema=value)

    def test_receipt_writer_explicitly_selects_v2_and_does_not_pay_parent_l2_or_l3(self):
        directory = "work/session/fixture/observe/"
        package = {"subject": {"source_grade": "CORE_RESEARCH"}, "binding": {"producer": self.reference},
                   "producer_build_id": "B-PRODUCER"}
        context = {"package_ref": self.reference, "package": package, "directory": directory,
            "row": {}, "observed": {"verified_stdout": self.reference,
                "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
                "inputs_current": False, "mathematical_sources_current": False},
            "passed": {"agent": "main", "event_id": 1}, "metadata": self.observation,
            "input_binding": self.joined, "engineering_unpaid": []}
        # Mocking the authority seam tests serialization only; no real native or
        # mathematical acceptance is asserted by this fixture.
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(observe, "_native_pass", return_value={}), \
             patch.object(observe.lineage, "_observe_context_from_native", return_value=context), \
             patch.object(observe, "qualified_observe_context", return_value=context), \
             patch.object(observe.lineage, "recorded_observe_context", return_value=context, create=True):
            (Path(tmp) / directory).mkdir(parents=True)
            result = observe.qualify_observe(Path(tmp).resolve(), None, package_path="fixture", build_id="B-UNIT")
            data = (Path(tmp) / result["receipt"]["path"]).read_bytes()
            value = json.loads(data)
            self.assertEqual((len(data), hashlib.sha256(data).hexdigest()),
                (4606, "445cbeb9ac0b1acb723664d63d4c11a18e495ac6db0fd13e2f3b0a44d1360077"))
            self.assertLess(len(data), 30000)
            self.assertEqual(value["schema"], "LEAN_SINGLE_LEAF_METADATA_RECEIPT_V2")
            self.assertEqual(value["metadata"]["schema"], metadata.SUMMARY_SCHEMA_V2)
            self.assertEqual(value["native_evidence_scope"], "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL")
            self.assertIs(value["current_mathematical_inputs_rechecked"], False)
            self.assertIs(value["current_build_reuse_qualified"], False)
            self.assertFalse(value["parent_l2_qualified"])
            self.assertFalse(value["mathematical_acceptance"])
            self.assertEqual(value["l3"], "PENDING_INDEPENDENT_REVIEW")
            self.assertEqual(value["l4"], "NOT_SETTLED")

    def data_join(self, parsed):
        basis_raw, data = self.source.data_join_fixture()
        raw = metadata.inputs.canonical(parsed["query"])
        data["binding"]["query"] = {k: v for k, v in
            fixture.ref("work/session/fixture/query.json", raw).items() if k != "location"}
        data["query_sha256"] = metadata.codec.digest(parsed["query"])
        return metadata.bind_data_fingerprints(parsed, basis_raw=basis_raw, data_observation=data)

    def test_multi_root_receipt_uses_complete_original_record_references(self):
        names = [fixture.MODULE + ".syntheticLongRootNameForReceipt" + str(i) for i in range(11)]
        query = metadata.query(fixture.MODULE, names)
        rows = [(kind, row) for kind, row in fixture.base_records(query)
                if kind != "target" and not (kind == "declaration" and row["name"] == fixture.FQN)]
        for name in names:
            rows.append(("declaration", fixture.declaration(name, "theorem", fixture.MODULE,
                type_deps=["True"], body_deps=["True.intro"])))
            rows.append(("target", {"name": name, "declaring_module": fixture.MODULE,
                "level_parameters": [], "type_expr": fixture.expression(), "type_display": "True",
                "type_display_authoritative": False, "axioms": []}))
        raw = fixture.wire(rows)
        parsed = metadata.parse_output(raw, query_value=query, expected_imports=fixture.IMPORTS)
        original = copy.deepcopy(parsed)
        reference, joined = self.raw_ref(raw), self.data_join(parsed)
        summary = self.summary(observation=parsed, reference=reference, joined=joined)
        self.assertGreater(len(metadata.inputs.canonical(summary)), 10000)
        directory = "work/session/fixture/multiple/"
        context = {"package_ref": reference,
            "package": {"subject": {"source_grade": "CORE_RESEARCH"},
                "binding": {"producer": reference}, "producer_build_id": "B-PRODUCER"},
            "directory": directory, "row": {},
            "observed": {"verified_stdout": reference,
                "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
                "inputs_current": False, "mathematical_sources_current": False},
            "passed": {"agent": "main", "event_id": 1}, "metadata": parsed,
            "input_binding": joined, "engineering_unpaid": []}
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                observe.lineage, "recorded_observe_context", return_value=context):
            (Path(tmp) / directory).mkdir(parents=True)
            result = observe.qualify_observe(Path(tmp).resolve(), None,
                package_path="fixture", build_id="B-UNIT")
            data = (Path(tmp) / result["receipt"]["path"]).read_bytes()
            value = json.loads(data)
        self.assertLess(len(data), 10000)
        compact = value["metadata"]
        self.assertEqual(compact["schema"], observe.METADATA_REFERENCE_SCHEMA)
        self.assertEqual(compact["stdout"], reference)
        self.assertEqual(compact["query"], joined["data_binding"]["query"])
        self.assertEqual(compact["declaration_graph_sha256"], parsed["declaration_graph_sha256"])
        self.assertEqual(compact["inputs"]["complete_binding_sha256"], metadata.codec.digest(joined))
        self.assertNotIn("root_inputs", compact["inputs"])
        self.assertNotIn("target_inputs", compact["inputs"])
        self.assertEqual(set(compact["targets"]), set(names))
        for name, row in compact["targets"].items():
            self.assertEqual(row["parsed_target_sha256"], metadata.codec.digest(parsed["targets"][name]))
            for key in ("axioms", "closure_axioms", "structural_extra_axioms"):
                self.assertEqual(row[key], parsed["targets"][name][key])
        self.assertEqual(parsed, original)
        self.assertFalse(value["current_mathematical_inputs_rechecked"])
        self.assertFalse(value["current_build_reuse_qualified"])
        self.assertFalse(value["parent_l2_qualified"])
        self.assertFalse(value["mathematical_acceptance"])
        self.assertEqual(value["l3"], "PENDING_INDEPENDENT_REVIEW")
        self.assertEqual(value["l4"], "NOT_SETTLED")

    def test_reference_summary_requires_exact_bound_query_bytes(self):
        joined = self.data_join(self.observation)
        for field, value in (("sha256", "a" * 64), ("bytes", 1)):
            summary = self.summary(joined=copy.deepcopy(joined))
            summary["inputs"]["data_binding"]["query"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(
                    ValueError, "REFERENCE_SUMMARY_QUERY_BINDING"):
                observe._reference_summary(self.observation, summary)

    def test_reference_summary_retains_both_original_companion_segments(self):
        companion = companion_fixture.BoundSemanticCompanionTests()
        companion.setUp()
        parsed = companion.parse()
        reference = self.raw_ref(fixture.wire(companion.rows) + companion.old_raw())
        joined = self.data_join(parsed)
        summary = self.summary(observation=parsed, reference=reference, joined=joined)
        compact = observe._reference_summary(parsed, summary)
        old, new = summary["semantic_inspection"], compact["semantic_inspection"]
        self.assertNotIn("query", new)
        self.assertEqual(new["query_sha256"], metadata.codec.digest(old["query"]))
        self.assertEqual(new["complete_query_location"], "BOUND_QUERY_SEMANTIC_INSPECTION")
        for key in ("segment_sha256", "segment_bytes", "declarations_sha256",
                    "declaration_count", "complete_records_location",
                    "fresh_kernel_replay", "mathematical_acceptance"):
            self.assertEqual(new[key], old[key])
        self.assertEqual(compact["stdout"], reference)
        self.assertEqual(summary["semantic_inspection"]["query"], old["query"])
        self.assertFalse(compact["native_execution_qualified"])
        self.assertFalse(compact["mathematical_acceptance"])

    def test_receipt_limit_remains_strict_and_does_not_replace_an_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            overhead = len(metadata.inputs.canonical({"data": ""}))
            accepted = {"data": "x" * (29999 - overhead)}
            refused = {"data": "y" * (30000 - overhead)}
            reference = observe._write_receipt(root, "receipt.json", accepted)
            original = (root / "receipt.json").read_bytes()
            self.assertEqual(reference["bytes"], 29999)
            with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT"):
                observe._write_receipt(root, "receipt.json", refused)
            self.assertEqual((root / "receipt.json").read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
