"""Private bytes/selection regressions; no native process, Lean or authority event."""
from __future__ import annotations

import copy
import json
import sqlite3
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import artifact_header_inputs as header
import artifact_import_graph as graph
import build_input_manifest as inputs
import owned_native_inputs as native_inputs
import test_build_input_manifest as fixtures

if os.name == "nt":
    import builds
    import build_input_guards as input_guards
    import build_runner
    import owned_job_production_protocol as protocol


class HeaderDataTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "requires real retained Windows objects")
    def test_toolchain_observation_reuses_full_hash_and_returns_detached_values(self):
        packages = inputs._packages(self.root)
        with inputs.planning_paths._planning_scope():
            context = header._reader_context(self.root, self.reader_ref)
            with patch.object(inputs, "_module_source_observation", wraps=inputs._module_source_observation) as actual:
                first = header._context_module_observation(
                    self.root, self.fixture.pinned, packages, "Lean", context=context)
                expected = (first[0], list(first[1]), dict(first[2]), list(first[3]))
                first[1].clear()
                first[2]["sha256"] = "0" * 64
                first[3].clear()
                second = header._context_module_observation(
                    self.root, self.fixture.pinned, packages, "Lean", context=context)
            self.assertEqual(second, expected)
            self.assertEqual(actual.call_count, 1)
            self.assertEqual(second[2], inputs.read_file(second[0])[1])

    @unittest.skipUnless(os.name == "nt", "requires real retained Windows objects")
    def test_toolchain_observation_refuses_lost_digest_and_new_scope(self):
        packages = inputs._packages(self.root)
        with inputs.planning_paths._planning_scope():
            context = header._reader_context(self.root, self.reader_ref)
            header._context_module_observation(
                self.root, self.fixture.pinned, packages, "Lean", context=context)
            with patch.object(inputs.planning_paths, "_content_reference", return_value=None):
                with self.assertRaisesRegex(ValueError, "READER_MODULE_OBSERVATION_CHANGED"):
                    header._context_module_observation(
                        self.root, self.fixture.pinned, packages, "Lean", context=context)
            with inputs.planning_paths._planning_scope():
                with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
                    header._context_module_observation(
                        self.root, self.fixture.pinned, packages, "Lean", context=context)
        with inputs.planning_paths._planning_scope():
            with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
                header._context_module_observation(
                    self.root, self.fixture.pinned, packages, "Lean", context=context)

    def test_context_module_observation_still_rechecks_package_ambiguity(self):
        packages = inputs._packages(self.root)
        packages["second"] = {}
        alternate = self.root / ".lake/packages/second/Mathlib/Basic.lean"
        with inputs.planning_paths._planning_scope():
            context = header._reader_context(self.root, self.reader_ref)
            header._context_module_observation(
                self.root, self.fixture.pinned, packages, "Mathlib.Basic", context=context)
            self.fixture.write(alternate, b"module\npublic import Init\n")
            with self.assertRaisesRegex(ValueError, "UNMAPPED_OR_AMBIGUOUS_MODULE"):
                header._context_module_observation(
                    self.root, self.fixture.pinned, packages, "Mathlib.Basic", context=context)

    def test_canonical_module_paths_recheck_package_ambiguity_inside_one_scope(self):
        packages = inputs._packages(self.root)
        packages["second"] = {}
        alternate = self.root / ".lake/packages/second/Mathlib/Basic.lean"
        with inputs.planning_paths._planning_scope():
            source, parts = inputs._module_paths(self.root, self.fixture.pinned, packages, "Mathlib.Basic")
            self.assertEqual(source, self.fixture.package / "Mathlib/Basic.lean")
            self.assertEqual([path.name for path in parts], ["Basic." + part for part in inputs.PARTS])
            self.fixture.write(alternate, b"module\npublic import Init\n")
            with self.assertRaisesRegex(ValueError, "UNMAPPED_OR_AMBIGUOUS_MODULE"):
                inputs._module_paths(self.root, self.fixture.pinned, packages, "Mathlib.Basic")

    def test_reader_setup_returns_fresh_groups_and_keeps_part_order(self):
        first = header._reader_setup(self.reader, self.fixture.pinned)
        second = header._reader_setup(self.reader, self.fixture.pinned)
        self.assertEqual(first, second)
        self.assertEqual(first["importArts"]["Lean"], self.fixture.groups("Lean", core=True))
        first["importArts"]["Lean"][0].clear()
        self.assertEqual(header._reader_setup(self.reader, self.fixture.pinned), second)
        self.assertEqual(self.reader["modules"]["Lean"], list(inputs.PARTS))

    def test_private_reader_context_is_bound_to_its_root_and_manifest_reference(self):
        context = header._reader_context(self.root, self.binding["reader_toolchain"])
        changed = dict(self.binding["reader_toolchain"], sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
            header._reader_context_values(self.root, changed, context)
        with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
            header._reader_context_values(self.root / "different", context.reference, context)
        with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
            header._reader_context_values(self.root, context.reference, dict(value=context.value))

    def setUp(self):
        self.fixture = fixtures.ManifestTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.folder = self.root / "work/session/header-data-fixture"
        self.folder.mkdir()
        self.fixture.module("Lean", "module\npublic import Init\n", core=True)
        self.fixture.module("Lean.Unrelated", "module\npublic import Init\n", core=True)
        if os.name != "nt":
            for name in ("lean", "lake"):
                self.fixture.write(self.fixture.pinned / "bin" / name, ("fixture:" + name).encode())
        self.basis = inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.fixture.target,
                                          setup_references=[self.fixture.setup_ref])
        self.basis_ref = self.document("basis.json", self.basis)
        self.query = graph.render_query(self.root, basis_reference=self.basis_ref,
                                        roots=sorted(self.basis["modules"]))
        self.query_ref = self.document("query.json", self.query)
        self.source = self.folder / "bounded_inspector.lean"
        self.source.write_bytes(graph.render_source(self.query).encode("utf-8"))
        self.source_ref = inputs.root_reference(self.root, self.source)
        self.reader = header.capture_reader_toolchain(self.root)
        self.reader_ref = self.document("reader-toolchain.json", self.reader)
        self.reader_setup = header.reader_setup(self.root, reader_toolchain_reference=self.reader_ref)
        self.reader_setup_ref = self.document("reader-setup.json", self.reader_setup)
        self.binding = {"schema": header.TASK_SCHEMA, "basis": self.basis_ref, "query": self.query_ref,
                        "reader_toolchain": self.reader_ref, "reader_setup": self.reader_setup_ref}
        self.card = self.card_for(self.binding, self.source_ref)
        self.arguments = {"build_kind": "LEAN_FILE", "target": self.source_ref["path"],
                          "source_fingerprint": self.source_ref["sha256"]}

    def document(self, name, value):
        path = self.folder / name
        path.write_bytes(inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    @staticmethod
    def card_for(binding, source):
        refs = [*(binding[key] for key in header.REFERENCE_FIELDS), source]
        return {"artifact_header_inputs": copy.deepcopy(binding),
                "read_set": [ref["path"] for ref in refs],
                "source_bindings": [{"path": ref["path"], "sha256": ref["sha256"]} for ref in refs]}

    def plan(self):
        value = header.task_binding(self.card, **self.arguments)
        return header.plan(self.root, binding_value=value, **self.arguments, environment={})

    def test_fixed_reader_without_basis_authority_is_data_only(self):
        selected = self.plan()
        observed = header.verify_files(self.root, selected)
        self.assertEqual(selected["scope"], "HEADER_DATA_ONLY_NOT_COMPILATION_CLOSURE")
        self.assertEqual(observed["schema"], header.OBSERVATION_SCHEMA)
        self.assertTrue(observed["current"])
        for flag in ("compilation_closure_qualified", "mathematical_acceptance", "native_input_interval_qualified"):
            self.assertIs(observed[flag], False)
        self.assertNotIn("basis_authority", self.binding)
        self.assertNotIn("closure_sha256", selected)
        self.assertNotIn("dependency_manifest", observed)
        self.assertLess(len(inputs.canonical(observed)), 4096)

    def test_all_queried_parts_sources_controls_and_runtime_have_exact_guard_entries(self):
        selected = self.plan()
        entries = header.guard_entries(self.root, selected)
        self.assertEqual(entries, list(zip(selected["paths"], selected["files"], strict=True)))
        self.assertEqual(len(entries), len(set(path for path, _ref in entries)))
        paths = set(selected["paths"])
        for name, row in self.basis["modules"].items():
            for ref in [row["source"], *row["artifacts"]]:
                self.assertIn(inputs.resolve_file(self.root, self.fixture.pinned, ref), paths, name)
        self.assertIn(self.root / "lake-manifest.json", paths)
        self.assertIn(self.fixture.pinned / "bin/lean.exe", paths)
        self.assertIn(self.source, paths)
        self.assertIn(self.fixture.setup, paths)
        self.assertEqual(self.query["roots"], sorted(self.basis["modules"]))

    def test_native_selection_rederives_exact_set_once_without_preliminary_artifact_sha(self):
        strict = self.plan()
        with patch.object(graph, "render_query", side_effect=AssertionError("duplicate bulk artifact SHA")), \
             patch.object(header, "_reader_refs", wraps=header._reader_refs) as reader, \
             patch.object(header, "_data_refs", wraps=header._data_refs) as data:
            selected, entries = header.guard_selection(self.root, binding_value=self.binding,
                **self.arguments, environment={})
        self.assertEqual(selected, strict)
        self.assertEqual(entries, list(zip(strict["paths"], strict["files"], strict=True)))
        self.assertEqual((reader.call_count, data.call_count), (1, 1))
        self.assertIs(selected["mathematical_acceptance"], False)

    def test_native_selection_is_not_a_content_certificate(self):
        path = Path(self.fixture.groups("Mathlib.Basic", package=True)[0][0])
        stamp, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        selected, entries = header.guard_selection(self.root, binding_value=self.binding,
            **self.arguments, environment={})
        self.assertIn(path, [p for p, _ in entries])
        with self.assertRaisesRegex(header.HeaderInputError, "DATA_CONTENT_CHANGED"):
            header.verify_files(self.root, selected)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            self.plan()

    def test_every_task_input_requires_an_exact_signed_read_and_source_pin(self):
        for location in ("read_set", "source_bindings"):
            for index in range(5):
                card = copy.deepcopy(self.card)
                card[location].pop(index)
                with self.subTest(location=location, index=index), self.assertRaisesRegex(header.HeaderInputError, "SIGNED_INPUT_PIN_MISSING"):
                    header.task_binding(card, **self.arguments)

    def test_header_contract_cannot_coexist_with_certification_contract(self):
        card = {**self.card, "certification_inputs": None}
        with self.assertRaisesRegex(header.HeaderInputError, "EXCLUSIVE_HEADER_TASK_CONTRACT"):
            header.task_binding(card, **self.arguments)

    def test_duplicate_or_extra_pin_fields_are_refused(self):
        variations = []
        duplicate = copy.deepcopy(self.card)
        duplicate["source_bindings"].append(copy.deepcopy(duplicate["source_bindings"][0]))
        variations.append(duplicate)
        extra = copy.deepcopy(self.card)
        extra["source_bindings"][0]["qualified"] = True
        variations.append(extra)
        reads = copy.deepcopy(self.card)
        reads["read_set"].append(reads["read_set"][0])
        variations.append(reads)
        for card in variations:
            with self.subTest(card=card), self.assertRaisesRegex(header.HeaderInputError, "SIGNED_"):
                header.task_binding(card, **self.arguments)

    def test_binding_cannot_supply_argv_options_native_qualification_or_alias_refs(self):
        for field in ("argv", "options", "qualified", "basis_authority"):
            value = {**self.binding, field: []}
            with self.subTest(field=field), self.assertRaisesRegex(header.HeaderInputError, "TASK_BINDING_FIELDS"):
                header.binding(value)
        with self.assertRaisesRegex(header.HeaderInputError, "TASK_REFERENCE_ALIAS"):
            header.binding({**self.binding, "query": self.binding["basis"]})

    def test_only_task_scoped_b1_fixed_observer_path_is_supported(self):
        for kind, target in (("LAKE_MODULE", "FinitePGroups.Leaf"),
                             ("LEAN_FILE", "FinitePGroups/Leaf.lean"),
                             ("LEAN_FILE", "work/session/x/another.lean"),
                             ("LEAN_FILE", "work/session/../bounded_inspector.lean")):
            with self.subTest(kind=kind, target=target), self.assertRaises(ValueError):
                header.task_binding(self.card, **{**self.arguments, "build_kind": kind, "target": target})

    def test_appended_lean_code_refuses_even_after_job_sha_and_pins_are_resealed(self):
        self.source.write_bytes(self.source.read_bytes() + b"\n#eval IO.println \"injected\"\n")
        source = inputs.root_reference(self.root, self.source)
        self.arguments["source_fingerprint"] = source["sha256"]
        self.card = self.card_for(self.binding, source)
        with self.assertRaisesRegex(header.HeaderInputError, "OBSERVER_NOT_FIXED_RENDER"):
            self.plan()

    def test_different_or_reordered_query_roots_cannot_select_a_subset(self):
        for roots in (["Init"], list(reversed(self.query["roots"]))):
            changed = {**self.query, "roots": roots}
            value = {**self.binding, "query": self.document("query.json", changed)}
            with self.subTest(roots=roots), self.assertRaisesRegex(header.HeaderInputError, "QUERY_NOT_FIXED_CANONICAL_RENDER"):
                header.plan(self.root, binding_value=value, **self.arguments, environment={})

    def test_noncanonical_query_whitespace_and_crlf_source_are_refused(self):
        path = self.root / self.query_ref["path"]
        path.write_bytes(inputs.canonical(self.query) + b"\n")
        changed = {**self.binding, "query": inputs.root_reference(self.root, path)}
        with self.assertRaisesRegex(header.HeaderInputError, "QUERY_NOT_FIXED_CANONICAL_RENDER"):
            header.plan(self.root, binding_value=changed, **self.arguments, environment={})
        path.write_bytes(inputs.canonical(self.query))
        self.source.write_bytes(self.source.read_bytes().replace(b"\n", b"\r\n"))
        source = inputs.root_reference(self.root, self.source)
        with self.assertRaisesRegex(header.HeaderInputError, "OBSERVER_NOT_FIXED_RENDER"):
            header.plan(self.root, binding_value=self.binding,
                        **{**self.arguments, "source_fingerprint": source["sha256"]}, environment={})

    def test_changed_module_bytes_with_restored_mtime_refuse_before_guard(self):
        path = Path(self.fixture.groups("Mathlib.Basic", package=True)[0][0])
        stamp, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            self.plan()

    def test_omitted_control_or_runtime_ref_is_refused_before_guard(self):
        for field in ("root_inputs", "toolchain_files"):
            basis = copy.deepcopy(self.basis)
            basis[field].pop()
            basis_ref = self.document("basis.json", basis)
            query = graph.render_query(self.root, basis_reference=basis_ref, roots=sorted(basis["modules"]))
            query_ref = self.document("query.json", query)
            self.source.write_bytes(graph.render_source(query).encode())
            source = inputs.root_reference(self.root, self.source)
            value = {**self.binding, "basis": basis_ref, "query": query_ref}
            with self.subTest(field=field), self.assertRaisesRegex(header.HeaderInputError, "FROZEN_FIXED_INPUT_SET"):
                header.plan(self.root, binding_value=value,
                            **{**self.arguments, "source_fingerprint": source["sha256"]}, environment={})

    def test_postselection_runtime_mutation_is_rejected_by_current_content_check(self):
        selection = self.plan()
        path = self.fixture.pinned / "bin/lean.exe"
        stamp, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(header.HeaderInputError, "DATA_CONTENT_CHANGED"):
            header.verify_files(self.root, selection)

    def test_mtime_change_and_identical_copy_are_content_preserving(self):
        selection = self.plan()
        path = Path(self.fixture.groups("Mathlib.Basic", package=True)[0][0])
        stamp, raw = path.stat(), path.read_bytes()
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1000000000))
        header.verify_files(self.root, selection)
        path.unlink()
        path.write_bytes(raw)
        self.assertTrue(header.verify_files(self.root, selection)["current"])

    def test_guard_entry_set_cannot_omit_a_file_even_with_resealed_local_digest(self):
        selection = self.plan()
        selection["files"].pop()
        selection["paths"].pop()
        selection["file_count"] = len(selection["files"])
        selection["bytes"] = sum(ref["bytes"] for ref in selection["files"])
        body = {key: value for key, value in selection.items() if key not in {"paths", "selection_sha256"}}
        selection["selection_sha256"] = header._digest(body)
        with self.assertRaisesRegex(header.HeaderInputError, "DERIVED_DATA_SELECTION_CHANGED"):
            header.guard_entries(self.root, selection)

    def test_native_paths_cannot_redirect_one_bound_ref(self):
        selection = self.plan()
        selection["paths"][0] = self.fixture.base / "unapproved-file"
        with self.assertRaisesRegex(header.HeaderInputError, "DERIVED_NATIVE_PATHS_CHANGED"):
            header.guard_entries(self.root, selection)

    def test_data_observation_cannot_be_upgraded_by_boolean_or_scope_change(self):
        original = self.plan()
        for field, value in (("compilation_closure_qualified", True), ("mathematical_acceptance", True),
                             ("scope", "COMPLETE"), ("native_input_interval_qualified", True)):
            selected = {**original, field: value}
            with self.subTest(field=field), self.assertRaisesRegex(header.HeaderInputError, "SELECTION_FIELDS|DERIVED_DATA_SELECTION_CHANGED"):
                header.verify_files(self.root, selected)

    def test_changed_query_or_source_after_plan_is_not_hidden_by_selection_digest(self):
        original = self.plan()
        for path in (self.source, self.root / self.query_ref["path"]):
            raw = path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            try:
                with self.subTest(path=path), self.assertRaises(inputs.ManifestError):
                    header.guard_entries(self.root, original)
            finally:
                path.write_bytes(raw)

    def test_pinned_toolchain_or_import_environment_override_is_refused(self):
        for environment in ({"ELAN_TOOLCHAIN": "leanprover/lean4:v0"}, {"LEAN_PATH": "untrusted"}):
            with self.subTest(environment=environment), self.assertRaisesRegex(inputs.ManifestError, "ENVIRONMENT_"):
                header.plan(self.root, binding_value=self.binding, **self.arguments, environment=environment)
        (self.root / "lean-toolchain").write_bytes(b"leanprover/lean4:v0\n")
        with self.assertRaises((OSError, ValueError)):
            self.plan()

    def test_real_symlinked_data_part_is_refused(self):
        path = Path(self.fixture.groups("Mathlib.Basic", package=True)[0][0])
        raw = path.read_bytes()
        path.unlink()
        other = self.fixture.base / "external-original.olean"
        other.write_bytes(raw)
        try:
            path.symlink_to(other)
        except OSError:
            self.skipTest("creating symlinks is unavailable")
        with self.assertRaisesRegex(ValueError, "NONCANONICAL_PATH|REPARSE_PATH"):
            self.plan()

    def test_reader_tcb_includes_core_outside_candidate_graph_and_exact_setup(self):
        selected = self.plan()
        self.assertNotIn("Lean.Unrelated", self.basis["modules"])
        self.assertIn("Lean.Unrelated", self.reader["modules"])
        self.assertEqual(set(self.reader_setup["importArts"]), set(self.reader["modules"]))
        self.assertNotIn("imports", self.reader_setup)
        self.assertNotIn("FinitePGroups.Parent", self.reader_setup["importArts"])
        for parts in self.reader_setup["importArts"].values():
            for group in parts:
                for value in group:
                    self.assertTrue(Path(value).is_relative_to(self.fixture.pinned))
        self.assertTrue(set(inputs.resolve_file(self.root, self.fixture.pinned, ref)
                            for ref in self.reader["files"]) <= set(selected["paths"]))

    def test_reader_input_omission_fails_even_when_snapshot_and_ref_are_resealed(self):
        reader = copy.deepcopy(self.reader)
        reader["files"].pop()
        value = {**self.binding, "reader_toolchain": self.document("reader-toolchain.json", reader)}
        with self.assertRaisesRegex(header.HeaderInputError, "READER_INPUT_SET_INCOMPLETE_OR_CHANGED"):
            header.plan(self.root, binding_value=value, **self.arguments, environment={})

    def test_added_toolchain_artifact_and_missing_part_change_selected_set(self):
        self.fixture.module("Lean.AddedAfterFreeze", "module\npublic import Init\n", core=True)
        with self.assertRaisesRegex(header.HeaderInputError, "READER_INPUT_SET_INCOMPLETE_OR_CHANGED"):
            self.plan()
        private = self.fixture.pinned / "lib/lean/Lean/AddedAfterFreeze.olean.private"
        private.unlink()
        with self.assertRaisesRegex(header.HeaderInputError, "READER_INCOMPLETE_MODULE_PARTS"):
            header.capture_reader_toolchain(self.root)

    def test_reader_setup_rejects_omission_workspace_path_or_semantic_options(self):
        changes = []
        removed = copy.deepcopy(self.reader_setup)
        del removed["importArts"]["Init"]
        changes.append(removed)
        for field, value in (("imports", []), ("options", {"debug.skipKernelTC": True}),
                             ("plugins", ["outside.dll"]), ("name", "Drift")):
            changes.append({**self.reader_setup, field: value})
        workspace = copy.deepcopy(self.reader_setup)
        workspace["importArts"]["Lean"][0][0] = str(self.root / ".lake/build/lib/lean/Lean.olean")
        changes.append(workspace)
        for changed in changes:
            value = {**self.binding, "reader_setup": self.document("reader-setup.json", changed)}
            with self.subTest(changed=changed), self.assertRaisesRegex(header.HeaderInputError, "READER_SETUP_NOT_DERIVED"):
                header.plan(self.root, binding_value=value, **self.arguments, environment={})

    def test_reader_only_artifact_changed_bytes_with_restored_mtime_is_rejected(self):
        selected = self.plan()
        path = self.fixture.pinned / "lib/lean/Lean/Unrelated.olean"
        stamp, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(header.HeaderInputError, "DATA_CONTENT_CHANGED"):
            header.verify_files(self.root, selected)

    def test_fixed_recipe_is_isolated_pinned_lake_single_reader_and_no_compilation_output(self):
        selected = self.plan()
        recipe = header.execution_recipe(self.root, selected, build_id="B-reader-fixture")
        argv = recipe["actual_command"]
        self.assertEqual(argv[1:4], ["--dir", str(self.root / ".coord/header_bootstrap/B-reader-fixture"), "env"])
        self.assertEqual(argv[5:], [str(self.source), "--setup", str(self.root / self.reader_setup_ref["path"])])
        self.assertTrue(Path(argv[0]).is_relative_to(self.fixture.pinned))
        self.assertTrue(Path(argv[4]).is_relative_to(self.fixture.pinned))
        self.assertNotIn("build", argv)
        self.assertNotIn("-o", argv)
        observed = header.verify_files(self.root, selected, recipe=recipe)["reader_tcb_observation"]
        self.assertEqual(observed["scope"], header.READER_SCOPE)
        self.assertEqual(observed["recipe"], recipe)
        self.assertIs(observed["native_input_interval_qualified"], False)
        self.assertIs(observed["mathematical_acceptance"], False)

    def test_historical_recipe_reads_no_current_source_and_rejects_argv_drift(self):
        selected = self.plan()
        recipe = header.execution_recipe(self.root, selected, build_id="B-reader-fixture")
        job = {"build_id": recipe["build_id"], "build_kind": "LEAN_FILE", "validated_target": self.arguments["target"],
               "source_fingerprint": self.arguments["source_fingerprint"]}
        with patch.object(inputs, "read_bound", side_effect=AssertionError("no historical current read")), \
             patch.object(header.commands, "_current_toolchain", side_effect=AssertionError("no current toolchain")):
            self.assertEqual(header.recorded_recipe(self.root, job, self.binding, recipe), recipe)
        changed = copy.deepcopy(recipe)
        changed["actual_command"].append("--run")
        with self.assertRaisesRegex(header.HeaderInputError, "RECORDED_READER_RECIPE"):
            header.recorded_recipe(self.root, job, self.binding, changed)

    def test_reader_lake_and_dynamic_library_environment_overrides_are_refused(self):
        for key in ("LAKE_HOME", "LAKE", "LEAN_CC", "LD_PRELOAD", "DYLD_LIBRARY_PATH"):
            with self.subTest(key=key), self.assertRaisesRegex(header.HeaderInputError, "READER_ENVIRONMENT_OVERRIDE"):
                header.plan(self.root, binding_value=self.binding, **self.arguments, environment={key: "unapproved"})



    def test_required_domain_reads_hashes_and_returns_detached_data(self):
        required = {"FinitePGroups.Parent", "Mathlib.Basic"}
        actual = header._required_module_data(self.root, self.fixture.pinned, self.basis, required)
        self.assertEqual(set(actual), required)
        original = copy.deepcopy(actual)
        for record in actual.values():
            self.assertTrue(record["artifacts"])
            for ref in [record["source"], *record["artifacts"]]:
                self.assertEqual(inputs.read_file(self.root / ref["path"])[1],
                                 {key: ref[key] for key in ("bytes", "sha256")})
        actual["FinitePGroups.Parent"]["source"]["sha256"] = "0" * 64
        actual["Mathlib.Basic"]["artifacts"].clear()
        self.assertEqual(header._required_module_data(
            self.root, self.fixture.pinned, self.basis, required), original)
        for bad in (set(), {"Missing.Required"}, ["FinitePGroups.Parent"]):
            with self.assertRaisesRegex(ValueError, "REQUIRED_MODULE_DOMAIN"):
                header._required_module_data(self.root, self.fixture.pinned, self.basis, bad)

    def test_required_source_and_olean_reject_stale_bytes_then_accept_restored_a(self):
        module = "FinitePGroups.Parent"
        first = header._required_module_data(self.root, self.fixture.pinned, self.basis, {module})
        refs = [self.basis["modules"][module]["source"],
                self.basis["modules"][module]["artifacts"][0]]
        for index, ref in enumerate(refs):
            path = inputs.resolve_file(self.root, self.fixture.pinned, ref)
            raw, info = path.read_bytes(), path.stat()
            changed = raw.replace(b"Basic", b"BasiC") if index == 0 else raw[:-1] + bytes([raw[-1] ^ 1])
            self.assertEqual(len(changed), len(raw))
            self.assertNotEqual(changed, raw)
            path.write_bytes(changed)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            try:
                with self.assertRaisesRegex(ValueError, "REQUIRED_SOURCE_OR_OLEAN_CHANGED"):
                    header._required_module_data(self.root, self.fixture.pinned, self.basis, {module})
            finally:
                path.write_bytes(raw)
                os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            self.assertEqual(header._required_module_data(
                self.root, self.fixture.pinned, self.basis, {module}), first)

    def test_required_optional_membership_and_package_ambiguity_are_current(self):
        module = "FinitePGroups.Parent"
        ref = self.basis["modules"][module]["artifacts"][0]
        primary = inputs.resolve_file(self.root, self.fixture.pinned, ref)
        optional = Path(str(primary) + ".server")
        optional.write_bytes(b"new unrecorded optional member")
        try:
            with self.assertRaisesRegex(ValueError, "REQUIRED_OPTIONAL_PART_CHANGED"):
                header._required_module_data(self.root, self.fixture.pinned, self.basis, {module})
        finally:
            optional.unlink()
        manifest = self.root / "lake-manifest.json"
        old = manifest.read_bytes()
        lock = inputs.strict_json(old)
        lock["packages"].append({**lock["packages"][0], "name": "shadow"})
        shadow = self.root / ".lake/packages/shadow/Mathlib/Basic.lean"
        self.fixture.write(shadow, b"module\npublic import Init\n")
        manifest.write_bytes(inputs.canonical(lock))
        try:
            with self.assertRaisesRegex(ValueError, "UNMAPPED_OR_AMBIGUOUS_MODULE"):
                header._required_module_data(self.root, self.fixture.pinned, self.basis, {"Mathlib.Basic"})
        finally:
            manifest.write_bytes(old)
            shadow.unlink()

    def test_required_missing_part_is_not_paid_by_original_manifest(self):
        ref = self.basis["modules"]["Mathlib.Basic"]["artifacts"][1]
        path = inputs.resolve_file(self.root, self.fixture.pinned, ref)
        raw = path.read_bytes()
        path.unlink()
        try:
            with self.assertRaises((ValueError, OSError)):
                header._required_module_data(self.root, self.fixture.pinned, self.basis, {"Mathlib.Basic"})
        finally:
            path.write_bytes(raw)
        self.assertIn("Mathlib.Basic", header._required_module_data(
            self.root, self.fixture.pinned, self.basis, {"Mathlib.Basic"}))

@unittest.skipUnless(os.name == "nt", "actual Windows file sharing and directory semantics required")
class OwnedHeaderInputTests(unittest.TestCase):
    def setUp(self):
        self.files = HeaderDataTests()
        self.addCleanup(self.files.doCleanups)
        self.files.setUp()
        self.root, self.binding = self.files.root, self.files.binding
        self.job = {"build_id": "B-header-private-fixture", "build_kind": "LEAN_FILE",
                    "validated_target": self.files.source_ref["path"],
                    "source_fingerprint": self.files.source_ref["sha256"], "task_id": "private-fixture"}
        self.selected = self.files.plan()
        self.recipe = header.execution_recipe(self.root, self.selected, build_id=self.job["build_id"])
        self.api = patch.object(builds, "_owned_lean_api", return_value=(build_runner, protocol))
        self.api.start()
        self.addCleanup(self.api.stop)
        guard_api = patch.object(input_guards, "_guard_protocol", return_value=(build_runner, protocol))
        guard_api.start()
        self.addCleanup(guard_api.stop)

    def references(self):
        return [*(self.binding[key] for key in header.REFERENCE_FIELDS), self.files.source_ref]

    def guard(self, references=None):
        return builds._owned_lean_input_guard(self.root, self.references() if references is None else references,
            header_data=self.binding, environment={}, job=self.job)

    def workspace(self, *, create=False):
        return builds._owned_lean_header_workspace(self.root, self.job, self.binding, self.recipe, create=create)

    def test_both_candidate_data_and_reader_only_core_bytes_are_retained(self):
        paths = [Path(self.files.fixture.groups("Mathlib.Basic", package=True)[0][0]),
                 self.files.fixture.pinned / "lib/lean/Lean/Unrelated.olean.private",
                 self.root / self.binding["reader_setup"]["path"], self.files.source]
        with self.guard() as selected:
            self.assertEqual(selected["scope"], header.SCOPE)
            self.assertTrue(set(paths) <= set(selected["paths"]))
            for path in paths:
                with self.subTest(write=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden mutation")
                with self.subTest(delete=path), self.assertRaises(OSError):
                    path.unlink()
            observed = header.verify_files(self.root, selected, recipe=self.recipe)
            self.assertIs(observed["native_input_interval_qualified"], False)
            self.assertIs(observed["reader_tcb_observation"]["native_input_interval_qualified"], False)
        for path in paths:
            path.write_bytes(path.read_bytes())

    def test_native_guard_hashes_every_retained_file_once_and_skips_duplicate_planning(self):
        seen = []
        original = input_guards.native_files.full_hash

        def counted(stream, size):
            info = os.fstat(stream.fileno())
            seen.append((info.st_dev, info.st_ino))
            return original(stream, size)

        with patch.object(header, "plan", side_effect=AssertionError("strict preliminary bulk read")), \
             patch.object(header, "guard_entries", side_effect=AssertionError("second selection derivation")), \
             patch.object(input_guards.native_files, "full_hash", side_effect=counted):
            with self.guard() as selected:
                self.assertEqual(len(seen), selected["file_count"])
                self.assertEqual(len(seen), len(set(seen)))
                for path in selected["paths"]:
                    info = path.stat()
                    self.assertIn((info.st_dev, info.st_ino), seen)

    def test_changed_candidate_artifact_is_rejected_by_original_handle_sha(self):
        path = Path(self.files.fixture.groups("Mathlib.Basic", package=True)[0][0])
        stamp, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "V3_GUARDED_INPUT_CHANGED"):
            with self.guard():
                self.fail("changed candidate bytes entered the native interval")

    def test_each_of_four_small_signed_refs_is_required_before_any_guard(self):
        for key in header.REFERENCE_FIELDS:
            refs = [ref for ref in self.references() if ref != self.binding[key]]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "V3_HEADER_REFERENCE_REQUIRED"):
                with self.guard(refs):
                    self.fail("missing signed input reference was accepted")

    def test_reader_only_same_size_changed_bytes_with_restored_mtime_refuse(self):
        path = self.files.fixture.pinned / "lib/lean/Lean/Unrelated.olean.private"
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "V3_GUARDED_INPUT_CHANGED"):
            with self.guard():
                self.fail("modified reader TCB entered the execution interval")
        self.files.source.write_bytes(self.files.source.read_bytes())

    def test_main_and_runner_retain_the_same_isolated_directory_and_marker(self):
        folder = self.root / self.recipe["workspace"]
        moved = folder.with_name(folder.name + "-moved")
        with self.workspace(create=True) as main_marker:
            self.assertEqual(set(folder.iterdir()), {folder / ".owner.json"})
            self.assertLessEqual(main_marker["bytes"], 4096)
            with self.workspace() as runner_marker:
                self.assertEqual(main_marker, runner_marker)
                with self.assertRaises(OSError):
                    folder.rename(moved)
                with self.assertRaises(OSError):
                    (folder / ".owner.json").write_bytes(b"changed")
            with self.assertRaises(OSError):
                folder.rename(moved)
        folder.rename(moved)
        self.assertTrue(moved.is_dir())

    def test_preexisting_build_workspace_is_never_reused_by_main(self):
        with self.workspace(create=True):
            pass
        with self.assertRaises(FileExistsError):
            with self.workspace(create=True):
                self.fail("Main overwrote an existing build workspace")

    def test_project_configuration_in_reader_workspace_fails_closed(self):
        with self.workspace(create=True):
            pass
        configuration = self.root / self.recipe["workspace"] / "lakefile.toml"
        configuration.write_bytes(b'name = "untrusted"\n')
        with self.assertRaisesRegex(builds.PolicyError, "HEADER_WORKSPACE_CONFIGURATION_PRESENT"):
            with self.workspace():
                self.fail("reader would run with a project configuration")

    def test_configuration_added_during_interval_is_recorded_as_guard_failure(self):
        configuration = self.root / self.recipe["workspace"] / "lakefile.toml"
        with self.assertRaisesRegex(builds.PolicyError, "HEADER_WORKSPACE_CONFIGURATION_CHANGED"):
            with self.workspace(create=True):
                configuration.write_bytes(b'name = "untrusted"\n')
        configuration.unlink()  # The failing guard also releases its own handles.

    def test_original_signed_task_reader_requires_all_current_exact_pins(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE tasks(task_id TEXT,jsonl_raw TEXT)")
        card = copy.deepcopy(self.files.card)
        conn.execute("INSERT INTO tasks VALUES(?,?)", (self.job["task_id"], json.dumps(card)))
        self.assertEqual(builds._owned_lean_header_binding(self.root, self.job, conn), self.binding)
        card["source_bindings"].pop()
        conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(card),))
        with self.assertRaisesRegex(ValueError, "SIGNED_INPUT_PIN_MISSING"):
            builds._owned_lean_header_binding(self.root, self.job, conn)

    def test_historical_header_shape_never_reads_current_source_or_lowers_profile(self):
        with self.workspace(create=True) as marker:
            record = {"input_profile": header.INPUT_PROFILE, "artifact_header_inputs": self.binding,
                      "header_recipe": self.recipe, "header_workspace": marker}
        self.files.source.write_bytes(b"changed after actual historical interval")
        self.assertEqual(native_inputs._owned_lean_recorded_header(self.root, self.job, record), self.binding)
        for altered in ({key: value for key, value in record.items() if key != "input_profile"},
                        {**record, "input_profile": None}, {**record, "input_profile": "unknown"}):
            with self.subTest(altered=altered), self.assertRaises((ValueError, builds.PolicyError)):
                native_inputs._owned_lean_recorded_header(self.root, self.job, altered)

    def test_new_vector_preserves_exact_historical_vector_and_all_four_refs(self):
        kind, target = self.job["build_kind"], self.job["validated_target"]
        legacy = build_runner._owned_lean_inputs(kind, target, input_profile=None)
        current = build_runner._owned_lean_inputs(kind, target, input_profile=header.INPUT_PROFILE)
        additions = tuple("tools/coordinator/" + name for name in
            ("artifact_header_inputs.py", "artifact_import_graph.py", "arch7_history.py",
             "certification_task_contract.py", "literature.py", "certification_scope.py",
             "build_dispatch.py"))
        self.assertEqual(current, (*legacy[:-1], *additions, legacy[-1]))
        selected = build_runner._owned_lean_inputs(kind, target, header_data=self.binding, input_profile=header.INPUT_PROFILE)
        self.assertEqual(selected[-1], self.files.source_ref["path"])
        self.assertEqual(len(selected), len(set(selected)))
        self.assertEqual(selected, (*current[:-1], *(self.binding[k]["path"] for k in header.REFERENCE_FIELDS), current[-1]))
        with self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
            build_runner._owned_lean_inputs(kind, target, input_profile=None, header_data=self.binding)
        with self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
            build_runner._owned_lean_inputs(kind, target, certification={}, header_data=self.binding)


if __name__ == "__main__":
    unittest.main()
