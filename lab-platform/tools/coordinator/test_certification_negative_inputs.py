"""Private files and explicitly synthetic wire; never Lean/native regression evidence."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import unittest
from unittest.mock import patch

import artifact_header_inputs as headers
import bounded_metadata as metadata
import build_input_manifest as inputs
import certification_negative_inputs as negative
import full_build_guard_r12 as scope_guard
import test_bounded_metadata as wires
import test_build_input_manifest as fixtures

if os.name == "nt":
    import builds
    import build_input_guards as input_guards
    import build_runner
    import owned_job_production_protocol as protocol


IMPORTS = {"Init.Prelude": [], "Init": ["Init.Prelude"], "Lean": ["Init"], "Main": ["Init", "Lean"]}


def prop_sort():
    return {"codec": metadata.codec.TYPE_CODEC, "root": 0, "nodes": [["sort", 1]],
            "levels": [["zero"], ["succ", 0]]}


def premise_type():
    return {"codec": metadata.codec.TYPE_CODEC, "root": 1, "nodes": [
        ["const", [["s", "False"]], []], ["forall", [["s", "impossible"]], "explicit", 0, 0]], "levels": []}


def case_records(case, q):
    """A wire parser fixture, deliberately not an asserted Lean elaboration."""
    fields = negative.CASES[case]
    rows = [("header", {"schema": metadata.WIRE_SCHEMA, "query_sha256": metadata.codec.digest(q),
        "limits": q["limits"], "exports": q["fqns"], "target_module": "Main",
        "type_codec": metadata.codec.TYPE_CODEC, "name_codec": metadata.NAME_CODEC,
        "dependency_mode": metadata.MODE, "assurance": metadata.ASSURANCE})]
    rows += [("module", {"module": module, "has_data": True, "is_module": module != "Main", "imports": [
        {"module": dep, "import_all": False, "exported": True, "meta": False} for dep in parents]})
        for module, parents in sorted(IMPORTS.items())]
    definitions = {}
    for fqn in q["fqns"]:
        expression = prop_sort() if fqn == fields.get("statement") else (
            premise_type() if fqn == fields["actual"] and case == "EXTRA_PREMISE" else wires.expression("False"))
        kind = "definition" if fqn == fields.get("statement") else "theorem"
        deps = metadata.codec.validate_expr(expression, q["limits"])["constants"]
        body = [fields["axiom"]] if "axiom" in fields else ["False"]
        rows.append(("declaration", wires.declaration(fqn, kind, "Main", type_deps=deps, body_deps=body)))
        rows.append(("target", {"name": fqn, "declaring_module": "Main", "level_parameters": [],
            "type_expr": expression, "type_display": "synthetic parser fixture; not Lean output",
            "type_display_authoritative": False, "axioms": [fields["axiom"]] if "axiom" in fields else []}))
        for name in deps + body:
            definitions[name] = ("axiom" if name == fields.get("axiom") else "inductive")
    for name, kind in sorted(definitions.items()):
        rows.append(("declaration", wires.declaration(name, kind,
            "Main" if name.startswith(negative.NAMESPACE) else "Init.Prelude")))
    return rows


def batch(q=None, *, rows=None):
    q = q or negative.query()
    result = ""
    for case in ("EXTRA_PREMISE", "EXACT_ORDER"):
        row = {"schema": "LEAN_FIXED_NEGATIVE_STATEMENT_EXPR_V1",
               "name": negative.CASES[case]["statement"], "type_expr": prop_sort(),
               "statement_expr": wires.expression("False")}
        result += negative.STATEMENT_PREFIX + json.dumps(row) + "\n"
    for case in negative.CASE_ORDER:
        result += wires.wire((rows or {}).get(case, case_records(case, q["cases"][case])))
    return result


class NegativeWireTests(unittest.TestCase):
    def test_public_production_apis_still_refuse_main_queries_and_rendering(self):
        q = negative.query()["cases"]["SORRY"]
        for call in (lambda: metadata.query("Main", q["fqns"]), lambda: metadata.checked_query(q),
                     lambda: metadata.render_source(query_value=q, scope_modules=sorted(IMPORTS)),
                     lambda: metadata.parse_output("", query_value=q, expected_imports=IMPORTS)):
            with self.subTest(call=call), self.assertRaisesRegex(ValueError, "SINGLE_PRODUCTION_MODULE"):
                call()

    def test_fixed_query_has_no_arbitrary_module_target_limit_or_native_switch(self):
        q = negative.query()
        for change in ({**q, "native": True}, {**q, "purpose": "OBSERVE"},
                       {**q, "scope": "MATHEMATICS"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                negative.checked_query(change)
        changed = copy.deepcopy(q)
        changed["cases"]["SORRY"]["target_module"] = "FinitePGroups.Production"
        with self.assertRaisesRegex(ValueError, "EXACT_FIXED_QUERY"):
            negative.checked_query(changed)

    def test_one_fixed_source_uses_actual_local_module_data_without_self_import_or_export(self):
        source = negative.render_source(query_value=negative.query(), scope_modules=sorted(IMPORTS))
        self.assertEqual(source.count("import Lean\n"), 1)
        self.assertNotIn("import Main", source)
        self.assertIn("let localData ← _root_.liftM (m := IO) (n := Lean.Elab.Term.TermElabM) (Lean.mkModuleData env)", source)
        self.assertIn("unless localNames.contains name", source)
        self.assertEqual(source.count("axiom fixtureAxiom : False"), 1)
        self.assertEqual(source.count("theorem bySorry : False := by sorry"), 1)
        self.assertEqual(source.count("run_cmd liftTermElabM do"), 5)
        for forbidden in ("writeModule", "pp.all true", "IO.Process", "exportModules"):
            self.assertFalse(forbidden in source, forbidden)
        self.assertEqual(scope_guard.local_imports(source), ["Lean"])

    def test_shared_axiom_contract_refuses_specific_actual_lists_semantics_remain_unpaid(self):
        observed = negative.inspect_output(batch(), query_value=negative.query(), expected_imports=IMPORTS)
        for case in ("SORRY", "CUSTOM_AXIOM"):
            row = observed["cases"][case]
            self.assertEqual(row["reason"], "UNAPPROVED_COLLECT_AXIOMS:" + negative.CASES[case]["actual"])
            self.assertEqual(row["forbidden_axiom"], negative.CASES[case]["axiom"])
            self.assertFalse(row["complete_metadata_accepted"])
        for case in ("EXTRA_PREMISE", "EXACT_ORDER"):
            self.assertEqual(observed["cases"][case]["status"], "PENDING_INDEPENDENT_S_L")
        for key in ("native_execution_qualified", "independent_semantics_paid", "hash_mismatch_paid",
                    "all_four_classes_paid", "mathematical_acceptance"):
            self.assertFalse(observed[key])

    def test_shared_declaration_axiom_refusal_is_also_specific_not_wrong_scope(self):
        q = negative.query()
        rows = case_records("SORRY", q["cases"]["SORRY"])
        offending = next((k, r) for k, r in rows if k == "declaration" and r["name"] == "sorryAx")
        rows.remove(offending)
        rows.insert(next(i for i, (k, _) in enumerate(rows) if k == "declaration"), offending)
        value = negative.inspect_output(batch(q, rows={"SORRY": rows}), query_value=q, expected_imports=IMPORTS)
        self.assertEqual(value["cases"]["SORRY"]["reason"], "UNAPPROVED_AXIOM:sorryAx")

    def test_module_scope_and_missing_footer_are_never_counted_as_axiom_negative_success(self):
        q = negative.query()
        rows = case_records("SORRY", q["cases"]["SORRY"])
        rows = [(k, r) for k, r in rows if not (k == "module" and r["module"] == "Lean")]
        with self.assertRaisesRegex(ValueError, "WRONG_REFUSAL:SORRY:.*INCOMPLETE_MODULES"):
            negative.inspect_output(batch(q, rows={"SORRY": rows}), query_value=q, expected_imports=IMPORTS)
        raw = batch()
        raw = "\n".join(line for line in raw.splitlines() if not line.startswith(metadata.PREFIXES["footer"]))
        with self.assertRaises(ValueError):
            negative.inspect_output(raw, query_value=q, expected_imports=IMPORTS)

    def test_other_axiom_cannot_replace_the_fixed_case(self):
        raw = batch().replace("sorryAx", "differentAxiom")
        with self.assertRaisesRegex(ValueError, "EXACT_FORBIDDEN_AXIOM_OBSERVED"):
            negative.inspect_output(raw, query_value=negative.query(), expected_imports=IMPORTS)

    def test_statement_expression_must_be_closed_and_exactly_join_its_target_type(self):
        raw = batch().replace('"statement_expr": {"codec"', '"statement_expr": {"unexpected": 1, "codec"', 1)
        with self.assertRaisesRegex(ValueError, "EXPR_DAG_SCHEMA"):
            negative.inspect_output(raw, query_value=negative.query(), expected_imports=IMPORTS)


class NegativeFixture(unittest.TestCase):
    def setUp(self):
        self.files = fixtures.ManifestTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        self.files.module("Lean", "module\npublic import Init\n", core=True)
        for name in ("lean", "lake"):
            if os.name != "nt":
                self.files.write(self.files.pinned / "bin" / name, name.encode())
        self.folder = self.root / "work/session/R14-20261127/negative-fixed"
        self.folder.mkdir(parents=True)
        self.reader = headers.capture_reader_toolchain(self.root)
        self.reader_ref = self.document("reader-toolchain.json", self.reader)
        self.setup = headers.reader_setup(self.root, reader_toolchain_reference=self.reader_ref)
        self.setup_ref = self.document("reader-setup.json", self.setup)
        self.q = negative.query()
        self.query_ref = self.document("query.json", self.q)
        self.statement_ref = self.document("statement.json", negative.FROZEN_SPEC)
        self.imports = negative.reader_scope(self.root, self.reader_ref)
        source = negative.render_source(query_value=self.q, scope_modules=sorted(self.imports)).encode()
        self.source_ref = self.document("bounded_inspector.lean", source)
        self.binding = {"schema": negative.TASK_SCHEMA, "query": self.query_ref, "statement": self.statement_ref,
                        "reader_toolchain": self.reader_ref, "reader_setup": self.setup_ref}
        refs = [self.source_ref, *(self.binding[k] for k in negative.REFERENCE_FIELDS)]
        self.card = {"artifact_negative_inputs": self.binding, "read_set": [r["path"] for r in refs],
                     "source_bindings": [{k: r[k] for k in ("path", "sha256")} for r in refs]}
        self.arguments = {"build_kind": "LEAN_FILE", "target": self.source_ref["path"],
                          "source_fingerprint": self.source_ref["sha256"]}

    def document(self, name, value):
        path = self.folder / name
        path.write_bytes(value if type(value) is bytes else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def plan(self):
        selected = negative.task_binding(self.card, **self.arguments)
        return negative.plan(self.root, binding_value=selected, **self.arguments, environment={})


class NegativeInputTests(NegativeFixture):
    def test_one_plan_checks_reader_layout_once_without_changing_selection(self):
        expected = self.plan()
        with patch.object(headers, "_reader_plan", wraps=headers._reader_plan) as reader:
            selected = self.plan()
        self.assertEqual(reader.call_count, 1)
        self.assertEqual(selected, expected)
        self.assertFalse(selected["mathematical_acceptance"])
        self.assertFalse(selected["compilation_closure_qualified"])

    def test_later_plan_rechecks_reader_layout_instead_of_reusing_context(self):
        self.plan()
        self.files.module("Lean.AddedAfterPlan", "module\npublic import Init\n", core=True)
        with self.assertRaisesRegex(ValueError, "READER_INPUT_SET_INCOMPLETE_OR_CHANGED"):
            self.plan()

    def test_public_plan_rejects_caller_supplied_reader_context(self):
        for key in ("context", "reader_context", "already_validated"):
            with self.subTest(key=key), self.assertRaises(TypeError):
                negative.plan(self.root, binding_value=self.binding, **self.arguments,
                              **{key: object()})

    def test_hash_fixture_is_a_pre_ingestion_test_and_has_no_native_recipe(self):
        q = negative.query("HASH_MISMATCH")
        self.query_ref = self.document("query.json", q)
        self.binding["query"] = self.query_ref
        self.source_ref = self.document("bounded_inspector.lean", negative.render_source(
            query_value=q, scope_modules=sorted(self.imports)).encode())
        selected = negative.plan(self.root, binding_value=self.binding, build_kind="LEAN_FILE",
            target=self.source_ref["path"], source_fingerprint=self.source_ref["sha256"], environment={})
        self.assertFalse(selected["mathematical_acceptance"])
        with self.assertRaisesRegex(ValueError, "HASH_FIXTURE_HAS_NO_NATIVE_EXECUTION"):
            negative.execution_recipe(self.root, selected, build_id="B-must-not-run")

    def test_native_formatter_does_not_replace_public_full_content_verification(self):
        selected = self.plan()
        recipe = negative.execution_recipe(self.root, selected, build_id="B-negative-fixture")
        result = negative._observation_summary(self.root, selected, recipe=recipe)
        self.assertFalse(result["native_input_interval_qualified"])
        self.assertFalse(result["reader_tcb_observation"]["native_input_interval_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        path = self.files.pinned / "lib/lean/Init.olean"
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with self.assertRaisesRegex(ValueError, "NEGATIVE_INPUT_SHA_CHANGED"):
            negative.verify_files(self.root, selected, recipe=recipe)

    def test_exact_fixed_inputs_include_all_reader_handles_but_no_mathematical_authority(self):
        selected = self.plan()
        recipe = negative.execution_recipe(self.root, selected, build_id="B-negative-fixture")
        observed = negative.verify_files(self.root, selected, recipe=recipe)
        self.assertEqual(observed["scope"], negative.SCOPE)
        self.assertEqual(recipe["workspace"], ".coord/negative_bootstrap/B-negative-fixture")
        self.assertEqual(selected["module_imports"], IMPORTS)
        for key in ("compilation_closure_qualified", "mathematical_acceptance", "asset_settlement_allowed",
                    "native_input_interval_qualified"):
            self.assertFalse(observed[key])
        self.assertFalse(observed["reader_tcb_observation"]["native_input_interval_qualified"])
        self.assertNotIn("dependency_manifest", observed)
        self.assertEqual(negative.guard_entries(self.root, selected), list(zip(selected["paths"], selected["files"])))

    def test_changed_source_same_size_restored_mtime_refuses_before_native(self):
        path = self.root / self.source_ref["path"]
        before = path.stat()
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b"Intentionally", b"intentionally", 1) if b"Intentionally" in raw
                         else b" " + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "FIXTURE_SOURCE_SHA_CHANGED"):
            self.plan()

    def test_repinning_arbitrary_fixture_code_still_refuses_fixed_renderer(self):
        self.source_ref = self.document("bounded_inspector.lean", (self.root / self.source_ref["path"]).read_bytes() + b"\n#check True\n")
        self.arguments["source_fingerprint"] = self.source_ref["sha256"]
        self.card["source_bindings"][0]["sha256"] = self.source_ref["sha256"]
        with self.assertRaisesRegex(ValueError, "FIXED_NEGATIVE_SOURCE"):
            self.plan()

    def test_fixture_cannot_use_a_production_source_or_share_another_typed_binding(self):
        args = {**self.arguments, "target": "FinitePGroups/Leaf.lean"}
        with self.assertRaisesRegex(ValueError, "FIXED_B1_OBSERVER_TARGET"):
            negative.task_binding(self.card, **args)
        for key in ("artifact_header_inputs", "artifact_metadata_inputs", "certification_inputs", "certification_subject"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "EXCLUSIVE_FIXED_NEGATIVE_CONTRACT"):
                negative.task_binding({**self.card, key: {}}, **self.arguments)

    def test_each_bound_reference_requires_signed_read_and_hash(self):
        for key in ("read_set", "source_bindings"):
            for index in range(5):
                changed = copy.deepcopy(self.card)
                changed[key].pop(index)
                with self.subTest(key=key, index=index), self.assertRaisesRegex(ValueError, "EXACT_SIGNED_FIXED_INPUTS"):
                    negative.task_binding(changed, **self.arguments)

    def test_artifact_changed_with_same_size_and_mtime_is_refused_by_content(self):
        selected = self.plan()
        path = self.files.pinned / "lib/lean/Init.olean"
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "NEGATIVE_INPUT_SHA_CHANGED"):
            negative.verify_files(self.root, selected)


@unittest.skipUnless(os.name == "nt", "actual retained file handles require Windows")
class OwnedNegativeTests(NegativeFixture):
    def setUp(self):
        super().setUp()
        self.job = {"build_id": "B-negative-private-fixture", "build_kind": "LEAN_FILE",
            "validated_target": self.source_ref["path"], "source_fingerprint": self.source_ref["sha256"],
            "task_id": "TASK-FRONTIER-20261127-R122-P02-R140-NEGATIVE-FIXED"}
        api = patch.object(builds, "_owned_lean_api", return_value=(build_runner, protocol))
        api.start()
        self.addCleanup(api.stop)
        guard_api = patch.object(input_guards, "_guard_protocol", return_value=(build_runner, protocol))
        guard_api.start()
        self.addCleanup(guard_api.stop)

    def guard(self, refs=None):
        refs = refs if refs is not None else [self.source_ref, *(self.binding[key] for key in negative.REFERENCE_FIELDS)]
        return builds._owned_lean_input_guard(self.root, refs, header_data=self.binding, environment={}, job=self.job)

    def test_real_guards_hold_fixed_fixture_and_reader_all_parts_and_release(self):
        paths = [self.root / self.source_ref["path"], self.files.pinned / "lib/lean/Init.olean.private",
                 self.root / self.query_ref["path"]]
        with self.guard() as selected:
            self.assertEqual(selected["scope"], negative.SCOPE)
            for path in paths:
                self.assertIn(path, selected["paths"])
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden")
        for path in paths:
            path.write_bytes(path.read_bytes())

    def test_missing_statement_or_changed_reader_fails_before_guard_yields(self):
        refs = [self.source_ref, *(self.binding[key] for key in negative.REFERENCE_FIELDS if key != "statement")]
        with self.assertRaisesRegex(ValueError, "V3_HEADER_REFERENCE_REQUIRED"):
            with self.guard(refs):
                self.fail("missing fixed statement reached guarded interval")
        path = self.files.pinned / "lib/lean/Init.olean"
        path.write_bytes(path.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "V3_GUARDED_INPUT_CHANGED"):
            with self.guard():
                self.fail("changed reader artifact reached guarded interval")

    def test_negative_current_profile_adds_exact_sources_and_keeps_old_vectors(self):
        kind, target = "LEAN_FILE", self.source_ref["path"]
        header = build_runner._owned_lean_inputs(kind, target, input_profile=headers.INPUT_PROFILE)
        prior = build_runner._owned_lean_inputs(kind, target, input_profile=build_runner.LEGACY_METADATA_INPUT_PROFILE)
        current = build_runner._owned_lean_inputs(kind, target, input_profile=negative.INPUT_PROFILE)
        metadata_paths = ("metadata_observer_inputs.py", "bounded_metadata.py", "bounded_inspector.lean",
                          "theorem_tree.py", "certification_observe.py", "certification_service.py")
        self.assertEqual(prior, (*header[:-1], *("tools/coordinator/" + name for name in metadata_paths), target))
        self.assertEqual(current, (*prior[:-1], "tools/coordinator/certification_negative_inputs.py",
                                   "tools/coordinator/certification_negative.py", target))
        for profile in (None, headers.INPUT_PROFILE, build_runner.LEGACY_METADATA_INPUT_PROFILE):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                build_runner._owned_lean_inputs(kind, target, input_profile=profile, header_data=self.binding)

    def test_record_profile_adds_only_two_new_dependencies_after_unchanged_negative_vector(self):
        kind, target = "LEAN_FILE", self.source_ref["path"]
        profiles = (None, headers.INPUT_PROFILE, build_runner.LEGACY_METADATA_INPUT_PROFILE,
                    build_runner.LEGACY_NEGATIVE_INPUT_PROFILE)
        added = ("tools/coordinator/build_request_protocol.py", "tools/coordinator/build_records.py")
        for profile in profiles:
            with self.subTest(profile=profile):
                prior = build_runner._owned_lean_inputs(kind, target, input_profile=profile)
                self.assertFalse(set(added).intersection(prior))
        previous = build_runner._owned_lean_inputs(kind, target, input_profile=negative.INPUT_PROFILE)
        current = build_runner._owned_lean_inputs(kind, target,
                                               input_profile=build_runner.LEGACY_RECORD_INPUT_PROFILE)
        self.assertEqual(build_runner.LEGACY_RECORD_INPUT_PROFILE, "OWNED_LEAN_BUILD_RECORD_INPUTS_V1")
        self.assertEqual(current, (*previous[:-1], *added, target))
        self.assertEqual(len(current), len(set(current)))
        for profile in ("OWNED_LEAN_BUILD_RECORD_INPUTS_V2", "", True):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                build_runner._owned_lean_inputs(kind, target, input_profile=profile)


if __name__ == "__main__":
    unittest.main()
