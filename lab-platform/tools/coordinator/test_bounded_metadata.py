"""Pure wire/file-binding regression tests, not real Lean or native evidence."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bounded_metadata as metadata


MODULE = "FinitePGroups.FrontierR4.Example"
FQN = "FinitePGroups.example"
IMPORTS = {"Init.Prelude": [], "Init": ["Init.Prelude"], "Lean": ["Init"], MODULE: ["Init"]}


def declaration(name, kind, module, *, type_deps=(), body_deps=(), structural=()):
    present = kind in {"definition", "theorem", "opaque"}
    return {"name": name, "name_components": [["s", x] for x in name.split(".")],
        "declaration_kind": kind, "declaring_module": module, "unsafe": False, "partial": False,
        "body_status": "PRESENT" if present else "NO_BODY", "type_dependencies": sorted(type_deps),
        "body_dependencies": sorted(body_deps), "structural_dependencies": sorted(structural),
        "dependencies": sorted(set(type_deps) | set(body_deps) | set(structural)),
        "type_scan_nodes": 1, "body_scan_nodes": int(present), "rule_scan_nodes": 0}


def expression(name="True"):
    return {"codec": metadata.codec.TYPE_CODEC, "root": 0, "nodes": [
        ["const", [["s", x] for x in name.split(".")], []]], "levels": []}


def base_records(q=None):
    q = q or metadata.query(MODULE, [FQN])
    rows = [("header", {"schema": metadata.WIRE_SCHEMA,
        "query_sha256": metadata.codec.digest(q), "limits": q["limits"], "exports": q["fqns"],
        "target_module": MODULE, "type_codec": metadata.codec.TYPE_CODEC,
        "name_codec": metadata.NAME_CODEC, "dependency_mode": metadata.MODE,
        "assurance": metadata.ASSURANCE})]
    rows += [("module", {"module": module, "has_data": True, "is_module": True,
        "imports": [{"module": dep, "import_all": False, "exported": True, "meta": False}
                    for dep in imports]}) for module, imports in sorted(IMPORTS.items())]
    rows += [("declaration", declaration(FQN, "theorem", MODULE,
                                         type_deps=["True"], body_deps=["True.intro"])),
             ("target", {"name": FQN, "declaring_module": MODULE, "level_parameters": [],
                "type_expr": expression(), "type_display": "True", "type_display_authoritative": False,
                "axioms": []}),
             ("declaration", declaration("True", "inductive", "Init.Prelude", structural=["True", "True.intro"])),
             ("declaration", declaration("True.intro", "constructor", "Init.Prelude",
                                          type_deps=["True"], structural=["True"]))]
    return rows


def wire(rows, *, footer=True):
    rows = copy.deepcopy(rows)
    if footer:
        declarations = [r for k, r in rows if k == "declaration"]
        rows.append(("footer", {"schema": "LEAN_BOUNDED_METADATA_COMPLETE_V1", "complete": True,
            "count": len(declarations), "declarations": sorted(r["name"] for r in declarations),
            "expression_nodes": sum(sum(r[k] for k in metadata.COUNTS) for r in declarations),
            "dependency_edges": sum(len(r["dependencies"]) for r in declarations)}))
    return "".join(metadata.PREFIXES[k] + json.dumps(r, separators=(",", ":")) + "\n" for k, r in rows)


def target(rows):
    return next(row for kind, row in rows if kind == "target")


def root_decl(rows):
    return next(row for kind, row in rows if kind == "declaration" and row["name"] == FQN)


def ref(path, payload=b"fixture", location="repository"):
    return {"location": location, "path": path, "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest()}


def frozen_inputs():
    modules = {}
    for module, imports in IMPORTS.items():
        modules[module] = {"source": ref(module.replace(".", "/") + ".lean"),
            "imports": imports, "artifacts": [ref(".lake/build/lib/lean/" + module.replace(".", "/") + ".olean")]}
    basis = {"schema": metadata.inputs.BASIS_SCHEMA, "scope": metadata.inputs.BASIS_SCOPE,
        "toolchain": "leanprover/lean4:v4.34.0-rc1", "root_inputs": [ref("lean-toolchain")],
        "toolchain_files": [ref("bin/lean.exe", location="toolchain")], "setup_snapshots": [], "modules": modules}
    raw = metadata.inputs.canonical(basis)
    basis_ref = ref("work/session/fixture/basis.json", raw)
    source = ref("work/session/fixture/bounded_inspector.lean")
    files = [source, basis_ref, *basis["root_inputs"], *basis["toolchain_files"]]
    files += [r for m in modules.values() for r in [m["source"], *m["artifacts"]]]
    manifest = {"schema": metadata.inputs.SCHEMA, "build_kind": "LEAN_FILE", "source": source,
        "basis": {k: v for k, v in basis_ref.items() if k != "location"},
        "toolchain": basis["toolchain"], "module_closure": sorted(modules), "files": files}
    return manifest, raw


class BoundedMetadataTests(unittest.TestCase):
    def setUp(self):
        self.q = metadata.query(MODULE, [FQN])
        self.rows = base_records(self.q)

    def join(self, manifest, raw):
        encoded = metadata.inputs.canonical(manifest)
        reference = {k: v for k, v in ref("work/session/fixture/input_manifest.json", encoded).items() if k != "location"}
        return metadata.bind_input_fingerprints(self.parse(), manifest_reference=reference,
            manifest_raw=encoded, basis_raw=raw)

    def parse(self, rows=None, **kwargs):
        return metadata.parse_output(wire(self.rows if rows is None else rows, **kwargs),
            query_value=self.q, expected_imports=IMPORTS)

    def data_join_fixture(self):
        manifest, raw = frozen_inputs()
        binding = {"schema": "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1", "basis": manifest["basis"]}
        for key in ("query", "reader_toolchain", "reader_setup", "producer"):
            binding[key] = {k: v for k, v in ref("work/session/fixture/" + key + ".json").items() if k != "location"}
        data = {"schema": metadata.DATA_OBSERVATION_SCHEMA, "binding": binding,
            "toolchain": manifest["toolchain"], "query_sha256": metadata.codec.digest(self.q),
            "selection_sha256": "a" * 64, "file_count": len(manifest["files"]),
            "bytes": sum(item["bytes"] for item in manifest["files"]),
            "compilation_closure_qualified": False, "parent_l2_qualified": False,
            "mathematical_acceptance": False}
        return raw, data

    def test_data_capsule_join_is_compact_and_never_self_qualifies_native_or_parent_l2(self):
        raw, data = self.data_join_fixture()
        parsed = self.parse()
        joined = metadata.bind_data_fingerprints(parsed, basis_raw=raw, data_observation=data)
        self.assertEqual(joined["schema"], "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1")
        for field in ("current_files_verified", "native_execution_qualified", "mathematical_acceptance"):
            self.assertIs(joined[field], False)
        stdout = {"path": "work/session/fixture/stdout", "bytes": parsed["raw_bytes"], "sha256": parsed["raw_sha256"]}
        summary = metadata.compact_summary(parsed, stdout_reference=stdout, input_binding=joined)
        self.assertEqual(summary["targets"][FQN]["type_expr"], expression())
        self.assertNotIn("transitive_declarations", summary["targets"][FQN])
        self.assertEqual(summary["complete_graph_location"], "BOUND_STDOUT_ROWS")

    def test_data_capsule_join_rejects_wrong_basis_bytes_and_query(self):
        raw, data = self.data_join_fixture()
        with self.assertRaisesRegex(ValueError, "BASIS_RAW_BINDING"):
            metadata.bind_data_fingerprints(self.parse(), basis_raw=raw + b" ", data_observation=data)
        data["query_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "DATA_BASIS_QUERY_BINDING"):
            metadata.bind_data_fingerprints(self.parse(), basis_raw=raw, data_observation=data)

    def test_data_capsule_join_rejects_header_schema_or_mathematical_qualification_flags(self):
        raw, data = self.data_join_fixture()
        for changed in ({**data, "schema": "LEAN_ARTIFACT_HEADER_DATA_OBSERVATION_V1"},
                        {**data, "mathematical_acceptance": True}, {**data, "parent_l2_qualified": True}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "TYPED_DATA_OBSERVATION"):
                metadata.bind_data_fingerprints(self.parse(), basis_raw=raw, data_observation=changed)

    def test_data_capsule_actual_import_drift_is_rejected_after_exact_hash_rebinding(self):
        raw, data = self.data_join_fixture()
        basis = metadata.inputs.strict_json(raw)
        basis["modules"][MODULE]["imports"] = []
        raw = metadata.inputs.canonical(basis)
        data["binding"]["basis"] = {k: v for k, v in ref("work/session/fixture/basis.json", raw).items() if k != "location"}
        with self.assertRaisesRegex(ValueError, "BASIS_ACTUAL_IMPORT_JOIN"):
            metadata.bind_data_fingerprints(self.parse(), basis_raw=raw, data_observation=data)

    def test_complete_dag_and_recursive_inductive_edges_are_observed_not_certified(self):
        result = self.parse()
        self.assertEqual(set(result["declarations"]), {FQN, "True", "True.intro"})
        self.assertEqual(result["targets"][FQN]["closure_axioms"], [])
        self.assertFalse(result["native_execution_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(result["semantic_review"], "PENDING_INDEPENDENT_REVIEW")
        self.assertEqual(result["main_settlement"], "NOT_SETTLED")

    def test_target_declaration_origin_not_fqn_prefix(self):
        root_decl(self.rows)["declaring_module"] = "Lean"
        with self.assertRaisesRegex(ValueError, "TARGET_DECLARING_MODULE"):
            self.parse()

    def test_omitted_transitive_parent_is_refused(self):
        self.rows = [(k, r) for k, r in self.rows if not (k == "declaration" and r["name"] == "True.intro")]
        with self.assertRaisesRegex(ValueError, "MISSING_TRANSITIVE_DECLARATION"):
            self.parse()

    def test_unrelated_declaration_is_not_a_valid_closure(self):
        self.rows.append(("declaration", declaration("unrelated", "definition", "Lean")))
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_OR_UNRELATED_DECLARATIONS"):
            self.parse()

    def test_sorry_axiom_is_refused_in_transitive_body(self):
        row = root_decl(self.rows)
        row["body_dependencies"].append("sorryAx")
        row["dependencies"].append("sorryAx")
        self.rows.append(("declaration", declaration("sorryAx", "axiom", "Init.Prelude")))
        with self.assertRaisesRegex(ValueError, "UNAPPROVED_AXIOM:sorryAx"):
            self.parse()

    def test_custom_axiom_is_refused(self):
        row = root_decl(self.rows)
        row["body_dependencies"].append("userAxiom")
        row["dependencies"].append("userAxiom")
        self.rows.append(("declaration", declaration("userAxiom", "axiom", MODULE)))
        with self.assertRaisesRegex(ValueError, "UNAPPROVED_AXIOM:userAxiom"):
            self.parse()

    def test_standard_axiom_is_traced_and_does_not_pay_parent_provenance(self):
        row = root_decl(self.rows)
        row["body_dependencies"].append("propext")
        row["dependencies"].append("propext")
        self.rows.append(("declaration", declaration("propext", "axiom", "Init.Prelude")))
        target(self.rows)["axioms"] = ["propext"]
        result = self.parse()
        self.assertEqual(result["targets"][FQN]["closure_axioms"], ["propext"])
        self.assertFalse(result["mathematical_acceptance"])

    def test_precomputed_axiom_not_present_in_actual_graph_refuses(self):
        target(self.rows)["axioms"] = ["propext"]
        with self.assertRaisesRegex(ValueError, "AXIOM_GRAPH_MISMATCH"):
            self.parse()

    def test_unapproved_collect_axioms_refuses_even_if_parent_rows_omit_it(self):
        target(self.rows)["axioms"] = ["sorryAx"]
        with self.assertRaisesRegex(ValueError, "UNAPPROVED_COLLECT_AXIOMS"):
            self.parse()

    def test_missing_proof_body_is_not_accepted_for_target(self):
        root_decl(self.rows)["body_status"] = "NO_BODY"
        with self.assertRaisesRegex(ValueError, "BODY_PRESENCE"):
            self.parse()

    def test_unsafe_and_partial_are_refused(self):
        for flag in ("unsafe", "partial"):
            with self.subTest(flag=flag):
                rows = copy.deepcopy(self.rows)
                root_decl(rows)[flag] = True
                with self.assertRaisesRegex(ValueError, "UNSAFE_OR_PARTIAL_DECLARATION"):
                    self.parse(rows)

    def test_structural_edges_not_allowed_on_ordinary_definition(self):
        row = root_decl(self.rows)
        row["structural_dependencies"] = ["True"]
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_STRUCTURAL_EDGE"):
            self.parse()

    def test_sealed_module_phase_rejects_late_modules_and_trailing_wire(self):
        module = next(row for row in self.rows if row[0] == "module")
        for phase in ("declaration", "target"):
            rows = copy.deepcopy(self.rows)
            position = next(i for i, row in enumerate(rows) if row[0] == phase)
            rows.insert(position + 1, copy.deepcopy(module))
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "MODULE_ORDER"):
                self.parse(rows)
        raw = wire(self.rows) + metadata.PREFIXES["module"] + json.dumps(module[1]) + "\n"
        with self.assertRaisesRegex(ValueError, "TRAILING_WIRE_AFTER_FOOTER"):
            metadata.parse_output(raw, query_value=self.q, expected_imports=IMPORTS)

    def test_missing_module_and_actual_import_drift_refuse(self):
        rows = [(k, r) for k, r in self.rows if not (k == "module" and r["module"] == "Lean")]
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_MODULES"):
            self.parse(rows)
        next(r for k, r in self.rows if k == "module" and r["module"] == MODULE)["imports"] = []
        with self.assertRaisesRegex(ValueError, "ACTUAL_MODULE_IMPORT_DRIFT"):
            self.parse()

    def test_missing_footer_refuses(self):
        with self.assertRaisesRegex(ValueError, "FOOTER_FIELDS"):
            self.parse(footer=False)

    def test_duplicate_target_and_unknown_wire_refuse(self):
        self.rows.append(("target", copy.deepcopy(target(self.rows))))
        with self.assertRaisesRegex(ValueError, "DUPLICATE_TARGET"):
            self.parse()
        raw = wire(base_records()) + "FPG_METADATA_UNKNOWN_V1 {}\n"
        with self.assertRaisesRegex(ValueError, "MIXED_OR_UNKNOWN_WIRE"):
            metadata.parse_output(raw, query_value=self.q, expected_imports=IMPORTS)

    def test_type_dependency_drift_refuses(self):
        target(self.rows)["type_expr"] = expression("False")
        with self.assertRaisesRegex(ValueError, "TYPE_DEPENDENCY_DRIFT"):
            self.parse()

    def test_unresolved_type_metavariable_refuses(self):
        target(self.rows)["type_expr"]["nodes"] = [["mvar", "x"]]
        with self.assertRaisesRegex(ValueError, "UNKNOWN_OR_UNRESOLVED_EXPR"):
            self.parse()

    def test_raw_name_display_preserves_exact_quoted_component(self):
        name = "quoted.component"
        row = declaration(name, "definition", "Init.Prelude")
        row["name_components"] = [["s", name]]
        self.rows.append(("declaration", row))
        root_decl(self.rows)["body_dependencies"].append(name)
        root_decl(self.rows)["dependencies"].append(name)
        result = self.parse()
        self.assertEqual(result["declarations"][name]["name_components"], [["s", name]])

    def test_different_name_components_with_colliding_display_are_refused(self):
        self.rows.append(("declaration", declaration("True.intro", "constructor", "Init.Prelude")))
        self.rows[-1][1]["name_components"] = [["s", "True.intro"]]
        with self.assertRaisesRegex(ValueError, "DECLARATION_DUPLICATE_OR_BUDGET"):
            self.parse()

    def test_exact_implicit_binder_changes_fingerprint_not_semantic_authority(self):
        old = self.parse()["targets"][FQN]["type_expr_sha256"]
        typ = target(self.rows)["type_expr"]
        typ["nodes"].append(["forall", [["s", "premise"]], "implicit", 0, 0])
        typ["root"] = 1
        result = self.parse()
        self.assertNotEqual(old, result["targets"][FQN]["type_expr_sha256"])
        self.assertEqual(result["targets"][FQN]["type_binder_inventory"]["binders"][0]["binder_info"], "implicit")
        self.assertEqual(result["semantic_review"], "PENDING_INDEPENDENT_REVIEW")

    def test_pretty_display_is_never_the_complete_type_authority(self):
        target(self.rows)["type_display"] = "…"
        result = self.parse()
        self.assertEqual(result["targets"][FQN]["type_expr"], expression())
        target(self.rows)["type_display_authoritative"] = True
        with self.assertRaisesRegex(ValueError, "NONAUTHORITATIVE_TYPE_DISPLAY"):
            self.parse()

    def test_query_and_scan_limits_fail_closed(self):
        limits = dict(metadata.CAPS, max_type_nodes=metadata.CAPS["max_type_nodes"] + 1)
        with self.assertRaisesRegex(ValueError, "FIXED_LIMIT_CAPS"):
            metadata.query(MODULE, [FQN], limits=limits)
        root_decl(self.rows)["type_scan_nodes"] = metadata.CAPS["max_expression_nodes"] + 1
        with self.assertRaisesRegex(ValueError, "SCAN_NODE_BUDGET"):
            self.parse()

    def test_duplicate_json_keys_refuse(self):
        raw = wire(self.rows).replace('"unsafe":false', '"unsafe":false,"unsafe":false', 1)
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            metadata.parse_output(raw, query_value=self.q, expected_imports=IMPORTS)

    def test_renderer_uses_shared_codec_and_never_renders_a_proof(self):
        source = metadata._render_source(query_value=self.q, scope_modules=sorted(IMPORTS),
            shared_template=Path(metadata.codec.__file__).with_name("bounded_inspector.lean").read_text(),
            driver_template=metadata.DRIVER_TEMPLATE)
        self.assertIn("set_option pp.all false", source)
        self.assertIn("set_option pp.explicit true", source)
        self.assertIn("let typ ← FPG.BoundedInspection.encodedExpr ci.type", source)
        self.assertNotIn("encodedExpr value.value", source)
        self.assertNotIn("ppExpr value", source)
        self.assertNotIn("__QUERY_SHA__", source)
        self.assertEqual(source.count("run_cmd liftTermElabM do"), 1)
        self.assertTrue(source.startswith("import " + MODULE + "\nimport Lean\n"))

    def test_public_renderer_reads_only_installed_codec_and_embedded_versioned_driver(self):
        shared = Path(metadata.codec.__file__).with_name("bounded_inspector.lean").read_text()
        driver = metadata.DRIVER_TEMPLATE
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "bounded_inspector.lean").write_text(shared, encoding="utf-8")
            (directory / "bounded_metadata_driver.lean").write_text("untrusted external driver ignored", encoding="utf-8")
            with patch.object(metadata, "__file__", str(directory / "bounded_metadata.py")):
                source = metadata.render_source(query_value=self.q, scope_modules=sorted(IMPORTS))
                self.assertEqual(source, metadata._render_source(query_value=self.q,
                    scope_modules=sorted(IMPORTS), shared_template=shared, driver_template=driver))
                with self.assertRaises(TypeError):
                    metadata.render_source(query_value=self.q, scope_modules=sorted(IMPORTS),
                                           driver_template="arbitrary caller program")

    def test_renderer_rejects_noncanonical_scope_and_query_injection(self):
        with self.assertRaisesRegex(ValueError, "EXACT_TARGET_FQNS"):
            metadata.query(MODULE, [FQN + '\"; #eval IO.println \\\"x'])
        with self.assertRaisesRegex(ValueError, "EXACT_MODULE_SCOPE"):
            metadata._scope(["Lean", "Init"])

    def test_join_includes_all_sources_artifacts_and_toolchain_but_no_authority(self):
        manifest, raw = frozen_inputs()
        joined = self.join(manifest, raw)
        self.assertEqual(joined["module_count"], len(IMPORTS))
        self.assertNotIn("module_fingerprints", joined)
        self.assertEqual(joined["target_inputs"]["imports"], IMPORTS[MODULE])
        self.assertEqual(joined["file_count"], len(manifest["files"]))
        self.assertFalse(joined["current_files_verified"])
        self.assertFalse(joined["native_execution_qualified"])
        self.assertFalse(joined["mathematical_acceptance"])

    def test_omitted_parent_artifact_and_changed_sha_refuse(self):
        manifest, raw = frozen_inputs()
        manifest["files"].pop()
        with self.assertRaisesRegex(ValueError, "DEPENDENCY_FILE_OMITTED_OR_CHANGED"):
            self.join(manifest, raw)
        manifest, raw = frozen_inputs()
        manifest["files"][-1]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "DEPENDENCY_FILE_OMITTED_OR_CHANGED"):
            self.join(manifest, raw)

    def test_basis_raw_changed_same_size_refuses(self):
        manifest, raw = frozen_inputs()
        changed = raw.replace(b"leanprover", b"Leanprover", 1)
        self.assertEqual(len(changed), len(raw))
        with self.assertRaisesRegex(ValueError, "BASIS_RAW_BINDING"):
            self.join(manifest, changed)

    def test_conflicting_file_alias_refuses(self):
        manifest, raw = frozen_inputs()
        manifest["files"].append(dict(manifest["files"][0]))
        with self.assertRaisesRegex(ValueError, "FILE_REFERENCE_ALIAS"):
            self.join(manifest, raw)

    def test_compact_summary_references_complete_graph_and_basis_without_copying_them(self):
        observation = self.parse()
        manifest, raw = frozen_inputs()
        reference = {k: v for k, v in ref(".coord/build_exit/B-fixture.stdout", wire(self.rows).encode()).items()
                     if k != "location"}
        summary = metadata.compact_summary(observation, stdout_reference=reference,
                                           input_binding=self.join(manifest, raw))
        self.assertEqual(summary["declaration_count"], 3)
        self.assertEqual(summary["targets"][FQN]["type_expr"], expression())
        self.assertNotIn("declarations", summary)
        self.assertNotIn("transitive_declarations", summary["targets"][FQN])
        self.assertNotIn("module_fingerprints", summary["inputs"])
        self.assertFalse(summary["mathematical_acceptance"])
        reference["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "RAW_OBSERVATION_REFERENCE"):
            metadata.compact_summary(observation, stdout_reference=reference,
                                       input_binding=self.join(manifest, raw))

    def test_changed_manifest_raw_with_old_reference_refuses(self):
        manifest, raw = frozen_inputs()
        encoded = metadata.inputs.canonical(manifest)
        reference = {k: v for k, v in ref("work/session/fixture/manifest.json", encoded).items() if k != "location"}
        with self.assertRaisesRegex(ValueError, "MANIFEST_RAW_BINDING"):
            metadata.bind_input_fingerprints(self.parse(), manifest_reference=reference,
                manifest_raw=encoded.replace(b"leanprover", b"Leanprover", 1), basis_raw=raw)


if __name__ == "__main__":
    unittest.main()
