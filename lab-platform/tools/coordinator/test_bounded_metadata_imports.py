"""Real Lean import multiplicity shape; fixtures grant no native/math credit."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import bounded_metadata as metadata
import test_bounded_metadata as existing


class RepeatedNativeImportTests(unittest.TestCase):
    def setUp(self):
        self.q = metadata.query(existing.MODULE, [existing.FQN])
        self.rows = existing.base_records(self.q)
        self.target = next(row for kind, row in self.rows
                           if kind == "module" and row["module"] == existing.MODULE)
        self.target["imports"].append(copy.deepcopy(self.target["imports"][0]))

    def parse(self):
        return metadata.parse_output(existing.wire(self.rows), query_value=self.q,
                                     expected_imports=existing.IMPORTS)

    def test_repeated_identical_native_imports_preserve_raw_rows_and_exact_graph(self):
        raw_imports = copy.deepcopy(self.target["imports"])
        result = self.parse()
        self.assertEqual(result["modules"][existing.MODULE]["imports"], raw_imports)
        self.assertEqual(len(result["modules"][existing.MODULE]["imports"]), 2)
        self.assertFalse(result["native_execution_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(set(result["declarations"]), {existing.FQN, "True", "True.intro"})

    def test_different_valid_import_flags_remain_present(self):
        self.target["imports"][1]["meta"] = True
        result = self.parse()
        self.assertEqual(result["modules"][existing.MODULE]["imports"], self.target["imports"])

    def test_duplicate_import_does_not_hide_a_missing_required_dependency(self):
        self.target["imports"] = [copy.deepcopy(self.target["imports"][0])] * 2
        expected = copy.deepcopy(existing.IMPORTS)
        expected[existing.MODULE].append("Lean")
        with self.assertRaisesRegex(ValueError, "ACTUAL_MODULE_IMPORT_DRIFT"):
            metadata.parse_output(existing.wire(self.rows), query_value=self.q, expected_imports=expected)

    def test_duplicate_import_does_not_hide_an_extra_selected_dependency(self):
        self.target["imports"].append({"module": "Lean", "import_all": False, "exported": True, "meta": False})
        with self.assertRaisesRegex(ValueError, "ACTUAL_MODULE_IMPORT_DRIFT"):
            self.parse()

    def test_every_repeated_import_still_needs_exact_fields_and_boolean_flags(self):
        for key, bad in (("meta", 1), ("exported", "true"), ("import_all", None)):
            with self.subTest(key=key):
                self.target["imports"][1][key] = bad
                with self.assertRaisesRegex(ValueError, "IMPORT_BINDING"):
                    self.parse()
                self.target["imports"][1] = copy.deepcopy(self.target["imports"][0])
        self.target["imports"][1]["unapproved"] = True
        with self.assertRaisesRegex(ValueError, "IMPORT_FIELDS"):
            self.parse()

    def test_unknown_module_in_a_repeated_header_still_refuses(self):
        self.target["imports"][1]["module"] = "Unknown"
        with self.assertRaisesRegex(ValueError, "IMPORT_BINDING"):
            self.parse()

    def test_duplicate_module_records_still_refuse(self):
        index = next(i for i, (kind, row) in enumerate(self.rows)
                     if kind == "module" and row["module"] == existing.MODULE)
        self.rows.insert(index, ("module", copy.deepcopy(self.target)))
        with self.assertRaisesRegex(ValueError, "DUPLICATE_MODULE"):
            self.parse()


class BoundSemanticCompanionTests(unittest.TestCase):
    """Two real wire contracts on synthetic bytes; no native/math authority."""

    def setUp(self):
        self.base = metadata.query(existing.MODULE, [existing.FQN])
        self.q = metadata.query_with_companion(self.base, exports=[existing.FQN],
                                                scope_modules=[existing.MODULE])
        self.rows = existing.base_records(self.q)
        existing.root_decl(self.rows)["declaration_kind"] = "definition"
        self.legacy = self.legacy_rows()

    def legacy_rows(self):
        tree = metadata.codec
        limits = self.q["semantic_inspection"]["limits"]
        header = {"schema": tree.SCHEMA, "exports": [existing.FQN], "scope_modules": [existing.MODULE],
            "limits": limits, "type_codec": tree.TYPE_CODEC, "body_identity_codec": tree.BODY_CODEC,
            "type_display_mode": "NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN",
            "assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"}
        module = {"module": existing.MODULE, "olean_path": "/bound/Example.olean", "has_data": True,
            "imports": [{"module": "Init", "import_all": False, "exported": True, "meta": False}]}
        row = {"name": existing.FQN, "name_components": [["s", n] for n in existing.FQN.split(".")],
            "level_parameters": [], "declaration_kind": "definition", "declaring_module": existing.MODULE,
            "elaborated_type": "True", "type_expr": existing.expression(), "type_display_authoritative": False,
            "definition_expr": existing.expression("True.intro"), "body_status": "PRESENT",
            "body_representation": tree.BODY_CODEC, "type_dependencies": ["True"],
            "body_dependencies": ["True.intro"], "dependencies": ["True", "True.intro"],
            "dependency_origins": [["True", "Init.Prelude"], ["True.intro", "Init.Prelude"]],
            "axioms": [], "type_scan_nodes": 1, "body_scan_nodes": 1}
        footer = {"schema": "FPG_BOUNDED_INSPECTION_COMPLETE_V2", "declarations": [existing.FQN],
                  "count": 1, "complete": True}
        return [("header", header), ("module", module), ("declaration", row), ("footer", footer)]

    def old_raw(self):
        return "".join(metadata.codec.PREFIXES[k] + json.dumps(v, separators=(",", ":")) + "\n"
                       for k, v in self.legacy)

    def parse(self, raw=None, expected_imports=None):
        return metadata.parse_output(raw if raw is not None else existing.wire(self.rows) + self.old_raw(),
            query_value=self.q, expected_imports=existing.IMPORTS if expected_imports is None else expected_imports)

    def test_v1_renderer_bytes_remain_exact(self):
        shared = Path(metadata.__file__).with_name("bounded_inspector.lean").read_text(encoding="utf-8")
        source = metadata._render_source(query_value=self.base, scope_modules=sorted(existing.IMPORTS),
            shared_template=shared.replace("\r\n", "\n"), driver_template=metadata.DRIVER_TEMPLATE)
        self.assertEqual(hashlib.sha256(source.encode()).hexdigest(), "562ff2268358c4d81f1b62f1f9aa345dcce89ccdcdee4e3a3ba02549774c7b28")
        self.assertNotIn("FPGCompanion", source)

    def test_explicit_query_preserves_original_targets_and_fixed_limits(self):
        self.assertEqual(self.q["fqns"], self.base["fqns"])
        self.assertEqual(self.q["limits"], self.base["limits"])
        self.assertEqual(metadata.checked_query(self.q), self.q)
        self.assertEqual(self.base["schema"], metadata.QUERY_SCHEMA)
        self.q["semantic_inspection"]["limits"]["max_type_nodes"] += 1
        with self.assertRaisesRegex(ValueError, "COMPANION_FIXED_LIMITS"):
            metadata.checked_query(self.q)

    def test_companion_cannot_omit_original_targets_or_repeat_names(self):
        for names in ([], ["FinitePGroups.other"], [existing.FQN, existing.FQN]):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, "COMPANION_EXACT_EXPORTS"):
                metadata.query_with_companion(self.base, exports=names, scope_modules=[existing.MODULE])

    def test_query_rejects_unscoped_or_injected_modules(self):
        for scope in ([existing.MODULE, "Lean"], [existing.MODULE + "\nimport Evil"], [existing.MODULE] * 2):
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "COMPANION_EXACT_LOCAL_SCOPE"):
                metadata.query_with_companion(self.base, exports=[existing.FQN], scope_modules=scope)

    def test_renderer_shares_one_codec_and_uses_bounded_string_names(self):
        source = metadata.render_source(query_value=self.q, scope_modules=sorted(existing.IMPORTS))
        self.assertEqual(source.count("namespace FPG.BoundedInspection\n"), 1)
        self.assertEqual(source.count("run_cmd liftTermElabM do"), 2)
        self.assertIn('(FPGCompanionscopeData.splitOn "\\n").toArray.map String.toName', source)
        self.assertIn('(FPGCompanionexportsData.splitOn "\\n").toArray.map String.toName', source)
        self.assertIn('("definition_expr", defExpr)', source)
        self.assertNotIn("__EXPORTS__", source)
        self.assertIn('set_option pp.explicit false', source)

    def test_real_legacy_parser_supplies_actual_definition_without_authority(self):
        second = self.old_raw()
        with patch.object(metadata.codec, "parse_output", wraps=metadata.codec.parse_output) as old:
            result = self.parse()
        old.assert_called_once_with(second, expected_exports=[existing.FQN], expected_scope=[existing.MODULE],
                                   limits=self.q["semantic_inspection"]["limits"])
        row = result["semantic_inspection"]["declarations"][existing.FQN]
        self.assertEqual(row["definition_expr"], existing.expression("True.intro"))
        self.assertIsNotNone(row["definition_expr_sha256"])
        self.assertFalse(result["native_execution_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(result["main_settlement"], "NOT_SETTLED")

    def test_missing_companion_segment_refuses(self):
        with self.assertRaisesRegex(ValueError, "COMPANION_SEGMENT_MISSING"):
            self.parse(existing.wire(self.rows))

    def test_reversed_or_duplicate_legacy_segments_refuse(self):
        for raw in (self.old_raw() + existing.wire(self.rows), existing.wire(self.rows) + self.old_raw() * 2):
            with self.subTest(raw=raw[:50]), self.assertRaisesRegex(ValueError, "COMPANION_SEGMENT_ORDER"):
                self.parse(raw)

    def test_metadata_cannot_resume_after_legacy_segment(self):
        with self.assertRaisesRegex(ValueError, "COMPANION_MIXED_WIRE"):
            self.parse(existing.wire(self.rows) + self.old_raw() + existing.wire(self.rows))

    def test_legacy_requires_complete_metadata_footer(self):
        with self.assertRaisesRegex(ValueError, "COMPANION_SEGMENT_ORDER"):
            self.parse(existing.wire(self.rows, footer=False) + self.old_raw())

    def test_companion_requires_exact_project_import_closure(self):
        graph = copy.deepcopy(existing.IMPORTS)
        graph[existing.MODULE].append("FinitePGroups.Parent")
        graph["FinitePGroups.Parent"] = ["Init"]
        with self.assertRaisesRegex(ValueError, "COMPANION_LOCAL_IMPORT_CLOSURE"):
            self.parse(expected_imports=graph)

    def test_legacy_definition_expression_cannot_be_invented_or_omitted(self):
        row = self.legacy[2][1]
        for value, reason in ((None, "DEFINITION_EXPRESSION_MISSING"),
                              (existing.expression("False"), "DEFINITION_EXPRESSION_DEPENDENCIES")):
            row["definition_expr"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, reason):
                self.parse()

    def test_companion_graph_must_match_actual_metadata_edges(self):
        self.legacy[2][1]["body_scan_nodes"] += 1
        with self.assertRaisesRegex(ValueError, "COMPANION_DECLARATION_GRAPH_DRIFT"):
            self.parse()

    def test_equal_display_cannot_hide_actual_type_binder_drift(self):
        typ = existing.expression()
        typ["nodes"].append(["forall", [["s", "extra"]], "explicit", 0, 0])
        typ["root"] = 1
        self.legacy[2][1]["type_expr"] = typ
        with self.assertRaisesRegex(ValueError, "COMPANION_TARGET_TYPE_DRIFT"):
            self.parse()

    def test_companion_unapproved_axiom_is_not_hidden_by_clean_main_targets(self):
        self.legacy[2][1]["axioms"] = ["sorryAx"]
        with self.assertRaisesRegex(ValueError, "COMPANION_UNAPPROVED_AXIOM"):
            self.parse()

    def test_companion_import_flags_must_equal_same_run_metadata(self):
        self.legacy[1][1]["imports"][0]["meta"] = True
        with self.assertRaisesRegex(ValueError, "COMPANION_ACTUAL_IMPORT_DRIFT"):
            self.parse()

    def test_compact_receipt_binds_both_segments_without_copying_definitions(self):
        raw = existing.wire(self.rows) + self.old_raw()
        observed = self.parse(raw)
        joined = {"schema": "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1", "current_files_verified": False,
                  "native_execution_qualified": False, "mathematical_acceptance": False}
        ref = {"path": ".coord/build_exit/fixture.stdout", "bytes": len(raw.encode()),
               "sha256": hashlib.sha256(raw.encode()).hexdigest()}
        summary = metadata.compact_summary(observed, stdout_reference=ref, input_binding=joined)
        item = summary["semantic_inspection"]
        self.assertEqual(item["segment_sha256"], hashlib.sha256(self.old_raw().encode()).hexdigest())
        self.assertNotIn("declarations", item)
        self.assertNotIn("definition_expr", json.dumps(item))
        self.assertFalse(item["fresh_kernel_replay"])
        self.assertLess(len(metadata.inputs.canonical(summary)), 30000)


class LoadedRegionCompanionTests(unittest.TestCase):
    """Version/source/wire checks; native resolution still needs the Main run."""
    def setUp(self):
        self.fixture = BoundSemanticCompanionTests()
        self.fixture.setUp()
        self.base, self.old = self.fixture.base, self.fixture.q
        self.new = metadata.query_with_companion(self.base, exports=[existing.FQN],
            scope_modules=[existing.MODULE], loaded_regions=True)

    def render(self, query):
        return metadata.render_source(query_value=query, scope_modules=sorted(existing.IMPORTS))

    def test_v2_keeps_historical_source_and_v3_is_explicit(self):
        self.assertEqual(self.old["schema"], metadata.COMPANION_QUERY_SCHEMA)
        self.assertEqual(self.new["schema"], metadata.REGION_COMPANION_QUERY_SCHEMA)
        self.assertEqual({**self.new, "schema": self.old["schema"]}, self.old)
        self.assertEqual(self.base["schema"], metadata.QUERY_SCHEMA)
        old_source = self.render(self.old)
        self.assertIn("let path ← findOLean moduleName", old_source)
        self.assertNotIn("FPG.CompanionRegions", old_source)
        self.assertEqual(hashlib.sha256(old_source.encode()).hexdigest(), "a5207d28dab1419eb2346b2a3c0e4754395465e07473bfb819b8f4d7e6029029")

    def test_v3_only_changes_query_digest_and_actual_loaded_path_resolution(self):
        old_source = self.render(self.old)
        expected = old_source.replace(metadata.codec.digest(self.old), metadata.codec.digest(self.new), 1)
        marker = "\nrun_cmd liftTermElabM do\n"
        before, command = expected.rsplit(marker, 1)
        expected = before + metadata.REGION_COMPANION_HELPER + marker + command
        expected = expected.replace("      let path ← findOLean moduleName\n",
            "      let path ← FPG.CompanionRegions.loadedOLean env moduleName\n", 1)
        source = self.render(self.new)
        self.assertEqual(source, expected)
        self.assertIn("for region in env.header.regions do", source)
        self.assertIn("let path := region.filePath", source)
        self.assertIn("unless loadedPaths.size == 1 do", source)
        self.assertIn("let normalized ← realPathNormalized path", source)
        self.assertNotIn("findOLean", source)
        self.assertNotIn("searchPathRef", source)
        self.assertNotIn("importModules", source)


    def test_actual_if_failed_query_has_only_the_keyword_safe_helper_change(self):
        # Exact query from B-20261128T033910Z-df33bacd. The source-only fixture
        # uses the 19 local modules plus Init/Lean, not the native full scope.
        # It reproduces the actual failing line 335 without claiming Lean
        # elaboration, current import closure, or mathematical acceptance.
        query_raw = "{\"fqns\":[\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.implementerFunctional\",\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.implementerFunctional_apply\"],\"limits\":{\"max_batch_bytes\":67108864,\"max_declarations\":100000,\"max_dependencies\":10000,\"max_expression_nodes\":500000,\"max_record_bytes\":4194304,\"max_total_dependencies\":2000000,\"max_total_expression_nodes\":16000000,\"max_type_depth\":512,\"max_type_nodes\":200000,\"pp_steps\":100000,\"recursion_depth\":2048},\"schema\":\"LEAN_BOUNDED_METADATA_QUERY_V3\",\"semantic_inspection\":{\"encoding\":\"SPLIT_STRING_NAMES_V1\",\"exports\":[\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.CharacterSpace\",\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.Implements\",\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.implementerFunctional\",\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.implementerFunctional_apply\"],\"limits\":{\"max_batch_bytes\":8388608,\"max_declarations\":4096,\"max_dependencies\":10000,\"max_expression_nodes\":500000,\"max_record_bytes\":4194304,\"max_type_depth\":512,\"max_type_nodes\":200000,\"pp_steps\":100000,\"recursion_depth\":2048},\"schema\":\"LEAN_BOUND_SEMANTIC_INSPECTION_V1\",\"scope_modules\":[\"FinitePGroups.FrontierR4.DerivationInnerH1\",\"FinitePGroups.FrontierR4.NonselfCentralizerImageNoncentral\",\"FinitePGroups.FrontierR4.NonselfCyclicAxisMarks\",\"FinitePGroups.FrontierR4.NonselfCyclicAxisUniversalLift\",\"FinitePGroups.FrontierR4.NonselfFaithfulOrderFourObstruction\",\"FinitePGroups.FrontierR4.NonselfFaithfulRotationLength\",\"FinitePGroups.FrontierR4.NonselfFourthRootAutomorphismCorrection\",\"FinitePGroups.FrontierR4.NonselfMarkedPrimaryRotationBound\",\"FinitePGroups.FrontierR4.NonselfMarkedRotationPrimaryData\",\"FinitePGroups.FrontierR4.NonselfOriginalCenterRotationBound\",\"FinitePGroups.FrontierR4.NonselfOriginalRotationProvenance\",\"FinitePGroups.FrontierR4.NonselfPrimaryFixedLine\",\"FinitePGroups.FrontierR4.NonselfPrimaryRotationCarry\",\"FinitePGroups.FrontierR4.NonselfResidualCentralRoot\",\"FinitePGroups.FrontierR4.NonselfResidualFourthRootTwist\",\"FinitePGroups.FrontierR4.NonselfResidualSquareImplementer\",\"FinitePGroups.FrontierR4.NonselfRotationKernelQuotient\",\"FinitePGroups.FrontierR4.NonselfWholeCenterPowerExclusion\",\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional\"]},\"target_module\":\"FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional\"}\n"
        self.assertEqual(hashlib.sha256(query_raw.encode()).hexdigest(),
                         "238196750fc657fa9694adc4c2a5a809cdb24b211d6ac03a672acc18c821ede8")
        query = json.loads(query_raw)
        scope = sorted({"Init", "Lean", *query["semantic_inspection"]["scope_modules"]})
        source = metadata.render_source(query_value=query, scope_modules=scope)
        self.assertNotRegex(source, r"\blet\s+mut\s+matches\b")
        self.assertEqual(source.splitlines()[334],
                         "  let mut loadedPaths : Array System.FilePath := #[]")
        self.assertEqual(source.count("loadedPaths"), 6)
        old_source = source.replace("loadedPaths", "matches")
        self.assertEqual(hashlib.sha256(old_source.encode()).hexdigest(),
                         "aa7a2f2ac03a2c8e97f15d6378c2d1c0c2d53c07312cf8cdc2f94d1009194a39")
        self.assertEqual(metadata.codec.digest(query),
                         "69c51a3dda2faa6f4dec3bc3feb371dc87fbc17172f58f7d17cd8ebd2bebd9b8")

    def test_actual_parser_failure_after_metadata_footer_cannot_pay_companion(self):
        self.fixture.q = self.new
        self.fixture.rows = existing.base_records(self.new)
        diagnostic = (
            "bounded_inspector.lean:335:9: error: unexpected token 'matches'; "
            "expected '(', ':=', '|', identifier or term\n"
            "bounded_inspector.lean:346:0: error: Aborting evaluation since "
            "the expression depends on the 'sorry' axiom.\n")
        raw = existing.wire(self.fixture.rows) + diagnostic
        with self.assertRaisesRegex(ValueError, "COMPANION_SEGMENT_MISSING"):
            self.fixture.parse(raw)

    def test_v3_does_not_accept_caller_artifact_paths_or_boolean_aliases(self):
        for value in (1, "yes", None):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "COMPANION_RESOLVER_VERSION"):
                metadata.query_with_companion(self.base, exports=[existing.FQN],
                    scope_modules=[existing.MODULE], loaded_regions=value)
        self.new["semantic_inspection"]["olean_path"] = "/caller/invented.olean"
        with self.assertRaisesRegex(ValueError, "COMPANION_INSPECTION_FIELDS"):
            metadata.checked_query(self.new)

    def test_v3_still_uses_actual_old_parser_and_rejects_missing_definitions(self):
        self.fixture.q = self.new
        self.fixture.rows = existing.base_records(self.new)
        existing.root_decl(self.fixture.rows)["declaration_kind"] = "definition"
        self.fixture.legacy = self.fixture.legacy_rows()
        with patch.object(metadata.codec, "parse_output", wraps=metadata.codec.parse_output) as parser:
            result = self.fixture.parse()
        self.assertEqual(parser.call_count, 1)
        self.assertEqual(result["query"]["schema"], metadata.REGION_COMPANION_QUERY_SCHEMA)
        self.assertFalse(result["native_execution_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        self.fixture.legacy[2][1]["definition_expr"] = None
        with self.assertRaisesRegex(ValueError, "DEFINITION_EXPRESSION_MISSING"):
            self.fixture.parse()

    def test_v3_refuses_an_unrecognized_old_extractor_path_lookup(self):
        shared = Path(metadata.__file__).with_name("bounded_inspector.lean").read_text(encoding="utf-8")
        shared = shared.replace("let path ← findOLean moduleName", "let path ← differentLookup moduleName")
        with self.assertRaisesRegex(ValueError, "COMPANION_ORIGINAL_PATH_LOOKUP"):
            metadata._render_source(query_value=self.new, scope_modules=sorted(existing.IMPORTS),
                shared_template=shared, driver_template=metadata.DRIVER_TEMPLATE)


if __name__ == "__main__":
    unittest.main()
