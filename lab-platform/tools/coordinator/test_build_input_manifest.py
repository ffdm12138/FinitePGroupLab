"""Private-file completeness and content regressions; no Lean or native launch."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_input_manifest as inputs


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lean-input-manifest-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "repo"
        self.root.mkdir()
        self.elan = self.base / "elan"
        self.pin = "leanprover/lean4:v4.34.0-rc1"
        self.pinned = self.elan / "toolchains/leanprover--lean4---v4.34.0-rc1"
        self.env = patch.dict(os.environ, {"ELAN_HOME": str(self.elan)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.write(self.root / "lean-toolchain", (self.pin + "\n").encode())
        self.write(self.root / "lakefile.toml", b'name = "FinitePGroups"\n')
        lock = {"packagesDir": ".lake/packages", "packages": [{
            "name": "mathlib", "type": "git", "subDir": None,
            "configFile": "lakefile.toml", "manifestFile": "lake-manifest.json"}]}
        self.write(self.root / "lake-manifest.json", inputs.canonical(lock))
        self.package = self.root / ".lake/packages/mathlib"
        self.write(self.package / "lakefile.toml", b'name = "mathlib"\n')
        for name in ("lean.exe", "lake.exe", "leanchecker.exe", "runtime.dll"):
            self.write(self.pinned / "bin" / name, ("fixture:" + name).encode())
        self.module("Init.Prelude", "module\nprelude\n", core=True)
        self.module("Init", "module\nprelude\npublic import Init.Prelude\n", core=True)
        self.module("Mathlib.Basic", "module\npublic import Init\n", package=True)
        self.module("FinitePGroups.Parent", "import Mathlib.Basic\n")
        self.target = "FinitePGroups.Leaf"
        self.source = self.root / "FinitePGroups/Leaf.lean"
        self.write(self.source, b"import FinitePGroups.Parent\n-- source bytes\n")
        self.evidence = self.root / "work/session/fixture"
        self.setup = self.evidence / "parent.setup.json"
        self.setup_value = {"name": "FinitePGroups.Parent", "package": "FinitePGroups", "isModule": False,
                            "plugins": [], "dynlibs": [], "options": {},
                            "importArts": {"Mathlib.Basic": self.groups("Mathlib.Basic", package=True)}}
        self.write(self.setup, inputs.canonical(self.setup_value))
        self.setup_ref = inputs.root_reference(self.root, self.setup)

    @staticmethod
    def write(path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def module(self, module, text, *, core=False, package=False):
        folder = self.pinned / "src/lean" if core else self.package if package else self.root
        if core and module.split(".")[0] == "Lake":
            folder = folder / "lake"
        self.write(folder / (module.replace(".", "/") + ".lean"), text.encode())
        library = self.pinned / "lib/lean" if core else folder / ".lake/build/lib/lean"
        for part in (inputs.PARTS if inputs._header(text)[0] else ("olean",)):
            self.write(library / (module.replace(".", "/") + "." + part),
                       (module + ":" + part).encode())

    def groups(self, module, *, core=False, package=False):
        folder = self.pinned / "lib/lean" if core else (self.package if package else self.root) / ".lake/build/lib/lean"
        base = folder / module.replace(".", "/")
        return [[str(Path(str(base) + "." + part)) for part in group if Path(str(base) + "." + part).exists()]
                for group in (("olean", "olean.server", "olean.private"), ("ir.sig", "ir"))]

    def prepare(self, *, kind="LAKE_MODULE", target=None):
        target = target or self.target
        basis = inputs.capture_basis(self.root, build_kind=kind, target=target,
                                     setup_references=[self.setup_ref])
        basis_path = self.evidence / "basis.json"
        self.write(basis_path, inputs.canonical(basis))
        basis_ref = inputs.root_reference(self.root, basis_path)
        setup = inputs.execution_setup(self.root, build_kind=kind, target=target, basis_reference=basis_ref)
        setup_path = self.evidence / "explicit.setup.json"
        self.write(setup_path, inputs.canonical(setup))
        setup_ref = inputs.root_reference(self.root, setup_path)
        graph = {"schema": inputs.GRAPH_SCHEMA, "toolchain": self.pin, "basis": basis_ref,
                 "modules": {name: {"imports": item["imports"], "artifacts": item["artifacts"],
                                     "is_module": len(item["artifacts"]) == len(inputs.PARTS)}
                             for name, item in basis["modules"].items()}}
        graph_path = self.evidence / "actual-graph-fixture.json"
        self.write(graph_path, inputs.canonical(graph))
        graph_ref = inputs.root_reference(self.root, graph_path)
        raw_path = self.evidence / "native-evidence-fixture.json"
        self.write(raw_path, inputs.canonical({"fixture": "not native authority or a Lean certificate"}))
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "schema": inputs.AUTHORITY_SCHEMA,
                   "build_kind": kind, "target": target, "basis": basis_ref, "toolchain": self.pin,
                   "actual_import_graph_ref": graph_ref,
                   "actual_import_graph_sha256": inputs.hashlib.sha256(inputs.canonical(graph)).hexdigest(),
                   "qualified_evidence_refs": [inputs.root_reference(self.root, raw_path)]}
        event = {"event_id": 1, "event_type": "PROGRESS", "agent": "main", "build_id": "",
                 "payload": inputs.canonical(payload).decode()}
        authority = inputs.authority_event(event, {"event_id": 1,
                                                  "event_sha256": inputs.authority_event_digest(event)})
        manifest = inputs.expected_manifest(self.root, build_kind=kind, target=target,
                                             basis_reference=basis_ref, setup_reference=setup_ref, authority=authority)
        manifest_path = self.evidence / "inputs.json"
        self.write(manifest_path, inputs.canonical(manifest))
        manifest_ref = inputs.root_reference(self.root, manifest_path)
        return basis, manifest, dict(build_kind=kind, target=target,
                                    basis_reference=basis_ref, manifest_reference=manifest_ref,
                                    setup_reference=setup_ref, authority=authority)

    def replace_document(self, arguments, key, value):
        path = self.root / arguments[key]["path"]
        self.write(path, inputs.canonical(value))
        arguments[key] = inputs.root_reference(self.root, path)

    def test_complete_plan_contains_implicit_core_and_preserves_target_output_writes(self):
        _basis, manifest, arguments = self.prepare()
        selection = inputs.plan(self.root, **arguments)
        summary = inputs.verify_files(selection)
        self.assertEqual(manifest["module_closure"],
                         ["FinitePGroups.Parent", "Init", "Init.Prelude", "Mathlib.Basic"])
        self.assertIn(self.source, selection["paths"])
        target_outputs = [self.root / (".lake/build/lib/lean/FinitePGroups/Leaf." + p) for p in inputs.PARTS]
        self.assertTrue(set(target_outputs).isdisjoint(selection["paths"]))
        self.assertEqual(summary["file_count"], len(selection["files"]))
        self.assertLess(len(inputs.canonical(summary)), 4096)

    def test_multiline_modifiers_cannot_omit_real_parent_from_complete_plan(self):
        self.write(self.source, b"module\npublic /- nested /- comment -/ -/ meta\nimport\nFinitePGroups.Parent\n")
        _basis, manifest, arguments = self.prepare()
        selection = inputs.plan(self.root, **arguments)
        inputs.verify_files(selection)
        self.assertIn("FinitePGroups.Parent", manifest["module_closure"])
        self.assertIn(Path(self.groups("FinitePGroups.Parent")[0][0]), selection["paths"])

    def test_import_all_and_implicit_init_are_parsed_only_in_header(self):
        self.assertEqual(inputs._imports("module\nmeta\nimport\nall\nFinitePGroups.Parent\n"),
                         ["FinitePGroups.Parent", "Init"])
        self.assertEqual(inputs._imports("module\nprelude\npublic import Init.Prelude\n"),
                         ["Init.Prelude"])
        self.assertEqual(inputs._imports("def prelude := 1\nprelude\nimport Hidden.Parent\n"), ["Init"])
        self.assertEqual(inputs._imports('prelude\n-- import Fake\nnamespace X\ndef x := "import Hidden.Parent"\n'), [])

    def test_lake_root_and_submodule_use_exact_pinned_lake_source_layout(self):
        self.module("Lake.Util.Casing", "module\npublic import Init\n", core=True)
        self.module("Lake", "module\npublic import Lake.Util.Casing\n", core=True)
        self.source.write_bytes(b"import Lake\n")
        basis = inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target)
        self.assertEqual(basis["modules"]["Lake"]["source"]["path"], "src/lean/lake/Lake.lean")
        row = basis["modules"]["Lake.Util.Casing"]
        self.assertEqual(row["source"]["location"], "toolchain")
        self.assertEqual(row["source"]["path"], "src/lean/lake/Lake/Util/Casing.lean")
        self.assertEqual([ref["path"] for ref in row["artifacts"]],
                         ["lib/lean/Lake/Util/Casing." + suffix for suffix in inputs.PARTS])
        # Lake is part of the pinned toolchain; package setup coverage is not
        # invented for it. The existing current-basis consumer must agree.
        _basis, _manifest, arguments = self.prepare()
        inputs.verify_files(inputs.plan(self.root, **arguments))

    def test_package_lake_shadow_cannot_replace_missing_pinned_toolchain_source(self):
        self.module("Lake.Util.Casing", "module\npublic import Init\n", package=True)
        self.source.write_bytes(b"import Lake.Util.Casing\n")
        with self.assertRaises(FileNotFoundError):
            inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target)

    def test_similar_lake_prefix_remains_noncore_and_requires_real_setup_coverage(self):
        self.module("LakeExtras", "module\npublic import Init\n", package=True)
        self.source.write_bytes(b"import LakeExtras\n")
        with self.assertRaisesRegex(inputs.ManifestError, "SETUP_IMPORT_COVERAGE_MISSING:LakeExtras"):
            inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target)

    def test_lake_source_change_with_restored_mtime_is_not_a_reusable_basis(self):
        self.module("Lake.Util.Casing", "module\npublic import Init\ndef fixture := 0\n", core=True)
        self.source.write_bytes(b"import Lake.Util.Casing\n")
        _basis, _manifest, arguments = self.prepare()
        source = self.pinned / "src/lean/lake/Lake/Util/Casing.lean"
        before = source.stat()
        source.write_bytes(source.read_bytes().replace(b"fixture := 0", b"fixture := 1"))
        os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(inputs.ManifestError, "BASIS_SOURCE_CHANGED:Lake.Util.Casing"):
            inputs.plan(self.root, **arguments)

    def assert_no_artifact_reads(self, reader):
        reads = [str(call.args[0]) for call in reader.call_args_list
                 if any(str(call.args[0]).endswith("." + suffix) for suffix in inputs.PARTS)]
        self.assertEqual(reads, [])

    def test_late_unmapped_import_fails_before_any_artifact_hashing(self):
        self.source.write_bytes(b"import AUnknown.Missing\nimport FinitePGroups.Parent\n")
        with patch.object(inputs, "read_file", wraps=inputs.read_file) as reader, \
             self.assertRaisesRegex(inputs.ManifestError, "UNMAPPED_OR_AMBIGUOUS_MODULE:AUnknown.Missing"):
            inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target,
                                 setup_references=[self.setup_ref])
        self.assertGreater(reader.call_count, 4)  # Earlier source traversal really happened.
        self.assert_no_artifact_reads(reader)

    def test_late_missing_or_nonfile_part_fails_before_any_artifact_hashing(self):
        path = self.package / ".lake/build/lib/lean/Mathlib/Basic.ir"
        raw = path.read_bytes()
        path.unlink()
        for directory in (False, True):
            if directory:
                path.mkdir()
            with self.subTest(directory=directory), \
                 patch.object(inputs, "read_file", wraps=inputs.read_file) as reader, \
                 self.assertRaises((FileNotFoundError, inputs.ManifestError)):
                inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target,
                                     setup_references=[self.setup_ref])
            self.assert_no_artifact_reads(reader)
            if directory:
                path.rmdir()
        path.write_bytes(raw)

    def test_setup_native_or_missing_coverage_refusal_precedes_artifact_hashing(self):
        for native in (False, True):
            setup = copy.deepcopy(self.setup_value)
            if native:
                setup["plugins"] = [str(self.pinned / "bin/runtime.dll")]
            self.write(self.setup, inputs.canonical(setup))
            refs = [inputs.root_reference(self.root, self.setup)] if native else []
            reason = "UNSUPPORTED_SETUP_OR_NATIVE_LIBRARY_INPUTS" if native else "SETUP_IMPORT_COVERAGE_MISSING"
            with self.subTest(native=native), patch.object(inputs, "read_file", wraps=inputs.read_file) as reader, \
                 self.assertRaisesRegex(inputs.ManifestError, reason):
                inputs.capture_basis(self.root, build_kind="LAKE_MODULE", target=self.target, setup_references=refs)
            self.assert_no_artifact_reads(reader)

    def test_unsupported_import_identifiers_or_invalid_modifiers_fail_closed(self):
        for text in ("import «Odd Module»\n", "import Foo.\n", "module\npublic import all Foo\n",
                     "meta import Foo\n", "module\nimport\n"):
            with self.subTest(text=text), self.assertRaises(inputs.ManifestError):
                inputs._imports(text)

    def test_init_meta_defs_header_ignores_its_valid_body_character_literals(self):
        # Actual pinned Init/Meta/Defs.lean header, followed by its body boundary.
        text = ("/- Copyright /- nested comment -/ -/\nmodule\nprelude\n"
                "import all Init.Prelude -- for unfolding Name.beq\n"
                "public import Init.Data.Array.Basic\npublic import Init.MetaTypes\n"
                "import Init.Data.Array.GetLit\nimport Init.Data.Char.Basic\n"
                "meta import Init.MetaTypes\nimport Init.WFTactics\npublic section\n"
                "private def quote : Char := '\\\"'\n")
        self.assertEqual(inputs._imports(text), ["Init.Data.Array.Basic", "Init.Data.Array.GetLit",
            "Init.Data.Char.Basic", "Init.MetaTypes", "Init.Prelude", "Init.WFTactics"])
        self.assertIs(inputs._header(text)[0], True)

    def test_streaming_header_stops_before_body_strings_and_comment_like_characters(self):
        for body in ("def quoted : Char := '\\\"'\n", 'def raw := r###"raw body',
                     "private def x := '/-'\n", 'public section\ndef text := "unfinished',
                     'meta def x := "unterminated /- body text', 'namespace X\n/- body only'):
            with self.subTest(body=body):
                self.assertEqual(inputs._imports("import FinitePGroups.Parent\n" + body),
                                 ["FinitePGroups.Parent", "Init"])

    def test_streaming_header_keeps_adjacent_nested_comments_and_multiline_modifiers(self):
        text = ("/- a /- nested -/ b -/module/- split -/prelude\r\n"
                "public/- split -/meta\nimport\nInit.Prelude-- end\r"
                "meta\nimport\nall\nInit.MetaTypes\npublic section\n")
        self.assertEqual(inputs._header(text), (True, ["Init.Prelude", "Init.MetaTypes"]))

    def test_malformed_header_prefixes_remain_fail_closed(self):
        for text in ("/- unclosed", "module\n/- outer /- inner -/", "import Foo/- unclosed",
                     "module\npublic", "module\npublic meta", "module\nmeta public import Foo",
                     'import "Foo"', "import Foo..Bar", "module\nimport all", "module module",
                     "prelude module", "import Foo\nprelude", "-/ import Foo"):
            with self.subTest(text=text), self.assertRaises(inputs.ManifestError):
                inputs._imports(text)

    def test_omitted_dependency_from_manifest_is_refused_even_with_new_manifest_hash(self):
        _basis, manifest, arguments = self.prepare()
        manifest["files"] = [r for r in manifest["files"] if not r["path"].endswith("Mathlib/Basic.olean")]
        self.replace_document(arguments, "manifest_reference", manifest)
        with self.assertRaisesRegex(inputs.ManifestError, "MANIFEST_INCOMPLETE_OR_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_omitted_dependency_from_newly_frozen_basis_is_refused(self):
        basis, _manifest, arguments = self.prepare()
        del basis["modules"]["Init.Prelude"]
        self.replace_document(arguments, "basis_reference", basis)
        with self.assertRaisesRegex(inputs.ManifestError, "BASIS_IMPORT_OMITTED:Init.Prelude"):
            inputs.expected_manifest(self.root, build_kind=arguments["build_kind"], target=arguments["target"],
                                     basis_reference=arguments["basis_reference"], setup_reference=arguments["setup_reference"],
                                     authority=arguments["authority"])

    def test_unrelated_basis_module_is_not_accepted_as_the_derived_closure(self):
        basis, _manifest, arguments = self.prepare()
        basis["modules"]["Unused.Module"] = copy.deepcopy(basis["modules"]["Init.Prelude"])
        self.replace_document(arguments, "basis_reference", basis)
        with self.assertRaisesRegex(inputs.ManifestError, "BASIS_MODULE_SET_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_omitted_selected_ir_artifact_is_refused(self):
        basis, _manifest, arguments = self.prepare()
        basis["modules"]["Mathlib.Basic"]["artifacts"].pop()
        self.replace_document(arguments, "basis_reference", basis)
        with self.assertRaisesRegex(inputs.ManifestError, "BASIS_ARTIFACT_SELECTION_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_changed_same_size_artifact_and_restored_mtime_fail_content_check(self):
        _basis, _manifest, arguments = self.prepare()
        artifact = Path(self.groups("Mathlib.Basic", package=True)[0][0])
        before, raw = artifact.stat(), artifact.read_bytes()
        artifact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(artifact, ns=(before.st_atime_ns, before.st_mtime_ns))
        selection = inputs.plan(self.root, **arguments)
        with self.assertRaisesRegex(inputs.ManifestError, "INPUT_CONTENT_CHANGED"):
            inputs.verify_files(selection)

    def test_current_source_graph_change_cannot_hide_behind_old_basis(self):
        _basis, _manifest, arguments = self.prepare()
        parent = self.root / "FinitePGroups/Parent.lean"
        parent.write_bytes(b"import Init\n")
        with self.assertRaisesRegex(inputs.ManifestError, "BASIS_SOURCE_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_wrong_toolchain_relative_path_is_not_an_external_escape(self):
        basis, _manifest, arguments = self.prepare()
        basis["toolchain_files"][0]["path"] = "../another-installation/bin/lean.exe"
        self.replace_document(arguments, "basis_reference", basis)
        with self.assertRaisesRegex(inputs.ManifestError, "RELATIVE_PATH"):
            inputs.plan(self.root, **arguments)

    def test_unlisted_native_libraries_fail_closed(self):
        for field in ("plugins", "dynlibs"):
            with self.subTest(field=field):
                setup = copy.deepcopy(self.setup_value)
                setup[field] = [str(self.pinned / "bin/runtime.dll")]
                self.write(self.setup, inputs.canonical(setup))
                self.setup_ref = inputs.root_reference(self.root, self.setup)
                with self.assertRaisesRegex(inputs.ManifestError, "UNSUPPORTED_SETUP_OR_NATIVE_LIBRARY_INPUTS"):
                    self.prepare()


    def test_b1_observer_locks_the_imported_target_outputs(self):
        self.module(self.target, self.source.read_text())
        setup = {"name": self.target, "package": "FinitePGroups", "isModule": False, "options": {},
                 "plugins": [], "dynlibs": [], "importArts": {
            "Mathlib.Basic": self.groups("Mathlib.Basic", package=True),
            "FinitePGroups.Parent": self.groups("FinitePGroups.Parent")}}
        self.write(self.setup, inputs.canonical(setup))
        self.setup_ref = inputs.root_reference(self.root, self.setup)
        observer = self.evidence / "bounded_inspector.lean"
        self.write(observer, b"import FinitePGroups.Leaf\n")
        _basis, _manifest, arguments = self.prepare(kind="LEAN_FILE", target=observer.relative_to(self.root).as_posix())
        selection = inputs.plan(self.root, **arguments)
        self.assertTrue({Path(p) for group in self.groups(self.target) for p in group} <= set(selection["paths"]))
        inputs.verify_files(selection)

    def test_symlinked_import_artifact_is_refused(self):
        _basis, _manifest, arguments = self.prepare()
        artifact = Path(self.groups("Mathlib.Basic", package=True)[0][0])
        raw = artifact.read_bytes()
        artifact.unlink()
        original = self.base / "original.olean"
        original.write_bytes(raw)
        try:
            artifact.symlink_to(original)
        except OSError:
            self.skipTest("creating symlinks is unavailable")
        with self.assertRaisesRegex(inputs.ManifestError, "NONCANONICAL_PATH|REPARSE_PATH"):
            inputs.plan(self.root, **arguments)

    def test_import_environment_overrides_are_refused(self):
        inputs.verify_environment({}, self.pin)
        for field, value in (("LEAN_PATH", "untrusted"), ("LEAN_SYSROOT", "untrusted"),
                             ("ELAN_TOOLCHAIN", "leanprover/lean4:v0")):
            with self.subTest(field=field), self.assertRaises(inputs.ManifestError):
                inputs.verify_environment({field: value}, self.pin)

    def test_explicit_setup_contains_every_core_and_noncore_import_without_override(self):
        _basis, manifest, arguments = self.prepare()
        setup = inputs.strict_json(inputs.read_bound(self.root, arguments["setup_reference"]))
        self.assertEqual(set(setup["importArts"]), set(manifest["module_closure"]))
        self.assertNotIn("imports", setup)
        self.assertEqual(setup["options"], {})
        self.assertEqual(setup["importArts"]["FinitePGroups.Parent"], self.groups("FinitePGroups.Parent"))
        self.assertEqual(len(setup["importArts"]["Init"][0]), 3)

    def test_setup_omission_or_semantic_override_fails_even_when_ref_is_resealed(self):
        _basis, _manifest, original = self.prepare()
        setup = inputs.strict_json(inputs.read_bound(self.root, original["setup_reference"]))
        variations = []
        omitted = copy.deepcopy(setup)
        del omitted["importArts"]["Init.Prelude"]
        variations.append(omitted)
        for field, value in (("imports", []), ("isModule", True), ("name", "Wrong"),
                             ("options", {"debug.skipKernelTC": True}), ("plugins", ["outside.dll"])):
            changed = copy.deepcopy(setup)
            changed[field] = value
            variations.append(changed)
        for changed in variations:
            with self.subTest(changed=changed), self.assertRaisesRegex(inputs.ManifestError, "EXPLICIT_SETUP_NOT_DERIVED"):
                arguments = dict(original)
                self.replace_document(arguments, "setup_reference", changed)
                inputs.plan(self.root, **arguments)

    def test_unselected_old_module_sidecar_cannot_change_explicit_selection(self):
        _basis, manifest, arguments = self.prepare()
        unexpected = self.root / ".lake/build/lib/lean/FinitePGroups/Parent.ir.sig"
        self.write(unexpected, b"unselected input")
        selection = inputs.plan(self.root, **arguments)
        self.assertNotIn(unexpected, selection["paths"])
        setup = inputs.strict_json(inputs.read_bound(self.root, arguments["setup_reference"]))
        self.assertEqual(setup["importArts"]["FinitePGroups.Parent"][1], [])
        inputs.verify_files(selection)

    def test_main_authority_rejects_worker_build_result_or_changed_ledger_event(self):
        _basis, _manifest, arguments = self.prepare()
        payload = arguments["authority"]["payload"]
        original = {"event_id": 1, "event_type": "PROGRESS", "agent": "main", "build_id": "",
                    "payload": inputs.canonical(payload).decode()}
        for field, value in (("agent", "worker"), ("event_type", "BUILD_PASS"), ("build_id", "B-not-an-authority")):
            event = {**original, field: value}
            binding = {"event_id": 1, "event_sha256": inputs.authority_event_digest(event)}
            with self.subTest(field=field), self.assertRaisesRegex(inputs.ManifestError, "MAIN_BASIS_AUTHORITY_EVENT"):
                inputs.authority_event(event, binding)
        changed = {**original, "payload": inputs.canonical({**payload, "target": "Wrong.Target"}).decode()}
        with self.assertRaisesRegex(inputs.ManifestError, "MAIN_BASIS_AUTHORITY_EVENT"):
            inputs.authority_event(changed, arguments["authority"]["binding"])

    def test_payload_preissuance_validation_returns_only_the_existing_content_refs(self):
        _basis, _manifest, arguments = self.prepare()
        payload = copy.deepcopy(arguments["authority"]["payload"])
        keywords = {key: arguments[key] for key in ("build_kind", "target", "basis_reference")}
        expected = [payload["actual_import_graph_ref"], *payload["qualified_evidence_refs"]]
        self.assertEqual(inputs.validate_basis_payload(self.root, payload, **keywords), expected)
        self.assertEqual(inputs.validate_authority(self.root, arguments["authority"], **keywords), expected)
        self.assertNotIn("binding", payload)
        self.assertNotIn("event_id", payload)
        for changed in ({**payload, "qualified": True}, {**payload, "qualified_evidence_refs": []},
                        {**payload, "actual_import_graph_sha256": "0" * 64}):
            with self.subTest(changed=changed), self.assertRaises(inputs.ManifestError):
                inputs.validate_basis_payload(self.root, changed, **keywords)

    def test_payload_success_never_replaces_the_consumer_binding_or_real_event_join(self):
        _basis, _manifest, arguments = self.prepare()
        payload = arguments["authority"]["payload"]
        keywords = {key: arguments[key] for key in ("build_kind", "target", "basis_reference")}
        inputs.validate_basis_payload(self.root, payload, **keywords)
        for value in ({"payload": payload}, {"binding": None, "payload": payload},
                      {"binding": {"event_id": 0, "event_sha256": "0" * 64}, "payload": payload}):
            with self.subTest(value=value), self.assertRaises(inputs.ManifestError):
                inputs.validate_authority(self.root, value, **keywords)
        event = {"event_id": 1, "event_type": "PROGRESS", "agent": "main", "build_id": "",
                 "payload": inputs.canonical(payload).decode()}
        # A structurally valid made-up reference cannot join the actual record.
        with self.assertRaisesRegex(inputs.ManifestError, "MAIN_BASIS_AUTHORITY_EVENT"):
            inputs.authority_event(event, {"event_id": 1, "event_sha256": "0" * 64})

    def test_actual_artifact_graph_cannot_omit_imports_or_substitute_a_parent_sha(self):
        _basis, _manifest, original = self.prepare()
        payload = original["authority"]["payload"]
        graph = inputs.strict_json(inputs.read_bound(self.root, payload["actual_import_graph_ref"]))
        changes = []
        missing_module = copy.deepcopy(graph)
        del missing_module["modules"]["Init.Prelude"]
        changes.append(missing_module)
        missing_import = copy.deepcopy(graph)
        missing_import["modules"]["Mathlib.Basic"]["imports"] = []
        changes.append(missing_import)
        wrong_sha = copy.deepcopy(graph)
        wrong_sha["modules"]["FinitePGroups.Parent"]["artifacts"][0]["sha256"] = "f" * 64
        changes.append(wrong_sha)
        extra_import = copy.deepcopy(graph)
        extra_import["modules"]["FinitePGroups.Parent"]["imports"].append("Unlisted.ActualImport")
        changes.append(extra_import)
        for changed in changes:
            with self.subTest(changed=changed), self.assertRaisesRegex(inputs.ManifestError, "ACTUAL_IMPORT_GRAPH"):
                arguments = copy.deepcopy(original)
                supplied = arguments["authority"]["payload"]
                path = self.root / supplied["actual_import_graph_ref"]["path"]
                self.write(path, inputs.canonical(changed))
                supplied["actual_import_graph_ref"] = inputs.root_reference(self.root, path)
                supplied["actual_import_graph_sha256"] = inputs.hashlib.sha256(inputs.canonical(changed)).hexdigest()
                inputs.plan(self.root, **arguments)

    def test_qualification_boolean_cannot_replace_native_evidence_references(self):
        _basis, _manifest, arguments = self.prepare()
        arguments["authority"]["payload"]["qualified"] = True
        with self.assertRaisesRegex(inputs.ManifestError, "AUTHORITY_TARGET_BASIS"):
            inputs.plan(self.root, **arguments)
        del arguments["authority"]["payload"]["qualified"]
        arguments["authority"]["payload"]["qualified_evidence_refs"] = []
        with self.assertRaisesRegex(inputs.ManifestError, "QUALIFIED_EVIDENCE_REFERENCE_LIST"):
            inputs.plan(self.root, **arguments)

    def test_basis_or_setup_cannot_alias_qualified_native_evidence(self):
        _basis, _manifest, original = self.prepare()
        for field in ("basis_reference", "setup_reference"):
            arguments = copy.deepcopy(original)
            arguments["authority"]["payload"]["qualified_evidence_refs"] = [arguments[field]]
            with self.subTest(field=field), self.assertRaisesRegex(inputs.ManifestError, "QUALIFIED_EVIDENCE"):
                inputs.plan(self.root, **arguments)

    def test_original_evidence_changed_bytes_with_same_mtime_refuse_before_execution(self):
        _basis, _manifest, arguments = self.prepare()
        ref = arguments["authority"]["payload"]["qualified_evidence_refs"][0]
        path = self.root / ref["path"]
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(inputs.ManifestError, "QUALIFIED_EVIDENCE_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_execution_setup_reuses_only_this_calls_checked_paths_with_identical_bytes(self):
        for is_module in (False, True):
            with self.subTest(is_module=is_module):
                self.source.write_bytes((b"module\n" if is_module else b"") + b"import FinitePGroups.Parent\n")
                basis, _manifest, arguments = self.prepare()
                expected = {"name": self.target, "package": "FinitePGroups", "isModule": is_module,
                            "importArts": {"FinitePGroups.Parent": self.groups("FinitePGroups.Parent"),
                                           "Init": self.groups("Init", core=True),
                                           "Init.Prelude": self.groups("Init.Prelude", core=True),
                                           "Mathlib.Basic": self.groups("Mathlib.Basic", package=True)},
                            "dynlibs": [], "plugins": [], "options": {}}
                artifacts = {(ref["location"], ref["path"]) for item in basis["modules"].values()
                             for ref in item["artifacts"]}
                # A second public call must independently resolve the same files.
                # The local reuse removes only the old third per-artifact pass.
                for _repeat in range(2):
                    with patch.object(inputs, "resolve_file", wraps=inputs.resolve_file) as resolver:
                        actual = inputs.execution_setup(self.root, build_kind="LAKE_MODULE", target=self.target,
                                                        basis_reference=arguments["basis_reference"])
                    self.assertEqual(inputs.canonical(actual), inputs.canonical(expected))
                    self.assertEqual(inputs.canonical(actual), inputs.read_bound(self.root, arguments["setup_reference"]))
                    selected = [(call.args[2]["location"], call.args[2]["path"])
                                for call in resolver.call_args_list
                                if (call.args[2]["location"], call.args[2]["path"]) in artifacts]
                    self.assertEqual(len(selected), 2 * len(artifacts))
                    self.assertEqual({ref: selected.count(ref) for ref in artifacts},
                                     {ref: 2 for ref in artifacts})

    def test_full_plan_keeps_complete_paths_and_all_content_verification(self):
        basis, manifest, arguments = self.prepare()
        artifacts = {(ref["location"], ref["path"]) for item in basis["modules"].values()
                     for ref in item["artifacts"]}
        with patch.object(inputs, "resolve_file", wraps=inputs.resolve_file) as resolver:
            selection = inputs.plan(self.root, **arguments)
        calls = [(call.args[2]["location"], call.args[2]["path"]) for call in resolver.call_args_list]
        self.assertEqual({ref: calls.count(ref) for ref in artifacts}, {ref: 3 for ref in artifacts})
        self.assertEqual(selection["files"], inputs._ordered([
            *manifest["files"], {"location": "repository", **arguments["manifest_reference"]}]))
        self.assertEqual(len(selection["paths"]), len(selection["files"]))
        with patch.object(inputs, "read_file", wraps=inputs.read_file) as reader:
            summary = inputs.verify_files(selection)
        self.assertEqual([call.args[0] for call in reader.call_args_list], selection["paths"])
        self.assertEqual(summary["file_count"], len(selection["files"]))
        self.assertEqual(summary["bytes"], sum(ref["bytes"] for ref in selection["files"]))

    def test_basis_payload_hashes_graph_once_per_call_and_every_other_evidence(self):
        _basis, _manifest, arguments = self.prepare()
        payload = arguments["authority"]["payload"]
        keywords = {key: arguments[key] for key in ("build_kind", "target", "basis_reference")}
        expected = [payload["actual_import_graph_ref"], *payload["qualified_evidence_refs"]]
        paths = [self.root / ref["path"] for ref in [arguments["basis_reference"], *expected]]
        for _repeat in range(2):
            with patch.object(inputs, "read_file", wraps=inputs.read_file) as reader:
                observed = inputs.validate_basis_payload(self.root, payload, **keywords)
            self.assertEqual(observed, expected)
            self.assertEqual([call.args[0] for call in reader.call_args_list], paths)
            self.assertTrue(reader.call_args_list[1].kwargs["retain"])
            self.assertEqual(reader.call_args_list[1].kwargs["limit"], inputs.MAX_MANIFEST_BYTES)

    def test_same_size_graph_with_original_mtime_still_fails_the_first_full_sha(self):
        _basis, _manifest, arguments = self.prepare()
        ref = arguments["authority"]["payload"]["actual_import_graph_ref"]
        path = self.root / ref["path"]
        before, raw = path.stat(), path.read_bytes()
        changed = raw.replace(b"LEAN_ACTUAL_IMPORT_GRAPH_V1", b"LEAN_ACTUAL_IMPORT_GRAPH_V0")
        self.assertNotEqual(raw, changed)
        self.assertEqual(len(raw), len(changed))
        path.write_bytes(changed)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)
        with self.assertRaisesRegex(inputs.ManifestError, "BOUND_INPUT_CHANGED"):
            inputs.plan(self.root, **arguments)

    def test_postplan_same_size_graph_and_artifact_changes_fail_fresh_full_sha(self):
        _basis, _manifest, arguments = self.prepare()
        selection = inputs.plan(self.root, **arguments)
        graph = self.root / arguments["authority"]["payload"]["actual_import_graph_ref"]["path"]
        artifact = Path(self.groups("FinitePGroups.Parent")[0][0])
        for path in (graph, artifact):
            with self.subTest(path=path):
                before, raw = path.stat(), path.read_bytes()
                try:
                    path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                    self.assertEqual(path.stat().st_size, before.st_size)
                    self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)
                    with self.assertRaisesRegex(inputs.ManifestError, "INPUT_CONTENT_CHANGED:"):
                        inputs.verify_files(selection)
                finally:
                    path.write_bytes(raw)
                    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        inputs.verify_files(selection)

    def test_graph_dedup_keeps_alias_and_relative_path_refusals(self):
        _basis, _manifest, arguments = self.prepare()
        original = arguments["authority"]["payload"]
        keywords = {key: arguments[key] for key in ("build_kind", "target", "basis_reference")}
        for ref in (original["actual_import_graph_ref"], original["qualified_evidence_refs"][0]):
            payload = copy.deepcopy(original)
            payload["qualified_evidence_refs"].append(copy.deepcopy(ref))
            with self.subTest(path=ref["path"]), self.assertRaisesRegex(
                    inputs.ManifestError, "QUALIFIED_EVIDENCE_REFERENCE_BOUNDS"):
                inputs.validate_basis_payload(self.root, payload, **keywords)
        for field in ("actual_import_graph_ref", "qualified_evidence_refs"):
            payload = copy.deepcopy(original)
            ref = payload[field][0] if field == "qualified_evidence_refs" else payload[field]
            ref["path"] = "../" + ref["path"]
            with self.subTest(field=field), self.assertRaisesRegex(inputs.ManifestError, "RELATIVE_PATH"):
                inputs.validate_basis_payload(self.root, payload, **keywords)

    def test_local_reuse_keeps_missing_graph_evidence_and_artifact_refusals(self):
        _basis, _manifest, arguments = self.prepare()
        payload = arguments["authority"]["payload"]
        paths = [self.root / payload["actual_import_graph_ref"]["path"],
                 self.root / payload["qualified_evidence_refs"][0]["path"],
                 Path(self.groups("FinitePGroups.Parent")[0][0])]
        for path in paths:
            with self.subTest(path=path):
                raw = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaises(FileNotFoundError):
                        inputs.plan(self.root, **arguments)
                finally:
                    path.write_bytes(raw)


class SourceObservationTests(unittest.TestCase):
    """Actual private source reads, not native execution or a paid input cache."""
    def setUp(self):
        self.fixture = ManifestTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.pinned = self.fixture.root, self.fixture.pinned
        self.packages = inputs._packages(self.root)

    def test_complete_closure_reuses_each_actual_source_read_and_header_once(self):
        basis, _manifest, _arguments = self.fixture.prepare()
        with patch.object(inputs, "read_file", wraps=inputs.read_file) as read, \
                patch.object(inputs, "_header", wraps=inputs._header) as header:
            actual = inputs._closure(self.root, self.pinned, self.packages,
                                     self.fixture.source, basis)
        self.assertEqual(actual, basis["modules"])
        expected = {self.fixture.source, *(inputs.resolve_file(self.root, self.pinned, row["source"])
                    for row in basis["modules"].values())}
        self.assertEqual(len(read.call_args_list), len(expected))
        self.assertEqual({call.args[0] for call in read.call_args_list}, expected)
        self.assertEqual(header.call_count, len(expected))

    def test_existing_module_path_interface_keeps_exact_artifact_selection(self):
        for module in ("FinitePGroups.Parent", "Mathlib.Basic", "Init", "Init.Prelude"):
            with self.subTest(module=module):
                source, artifacts, observed, imports = inputs._module_source_observation(
                    self.root, self.pinned, self.packages, module)
                self.assertEqual(inputs._module_paths(self.root, self.pinned, self.packages, module),
                                 (source, artifacts))
                raw, real = inputs.read_file(source, retain=True)
                self.assertEqual(observed, real)
                self.assertEqual(imports, inputs._header(raw.decode("utf-8-sig"))[1])

    def test_new_observation_rehashes_same_size_mtime_source_body(self):
        self.fixture.module("FinitePGroups.Parent", "import Mathlib.Basic\n-- alpha\n")
        source, artifacts, before, imports = inputs._module_source_observation(
            self.root, self.pinned, self.packages, "FinitePGroups.Parent")
        stat_before = source.stat()
        source.write_bytes(source.read_bytes().replace(b"alpha", b"bravo"))
        os.utime(source, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
        changed_source, changed_artifacts, after, changed_imports = inputs._module_source_observation(
            self.root, self.pinned, self.packages, "FinitePGroups.Parent")
        self.assertEqual((source, artifacts, imports), (changed_source, changed_artifacts, changed_imports))
        self.assertEqual(before["bytes"], after["bytes"])
        self.assertNotEqual(before["sha256"], after["sha256"])

    def test_second_closure_cannot_reuse_an_old_source_observation(self):
        basis, _manifest, _arguments = self.fixture.prepare()
        inputs._closure(self.root, self.pinned, self.packages, self.fixture.source, basis)
        parent = self.root / "FinitePGroups/Parent.lean"
        stat_before = parent.stat()
        parent.write_bytes(parent.read_bytes().replace(b"Basic", b"Basix"))
        os.utime(parent, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "BASIS_SOURCE_CHANGED"):
            inputs._closure(self.root, self.pinned, self.packages, self.fixture.source, basis)

    def test_checked_import_edges_still_refuse_lab_and_incomplete_frozen_parent(self):
        basis, _manifest, _arguments = self.fixture.prepare()
        omitted = copy.deepcopy(basis)
        omitted["modules"].pop("Init.Prelude")
        with self.assertRaisesRegex(ValueError, "BASIS_IMPORT_OMITTED"):
            inputs._closure(self.root, self.pinned, self.packages, self.fixture.source, omitted)
        self.fixture.source.write_bytes(b"import work.Hidden\n")
        with self.assertRaisesRegex(ValueError, "LAB_IMPORT"):
            inputs._closure(self.root, self.pinned, self.packages, self.fixture.source, basis)


class BufferedReadSizingTests(unittest.TestCase):
    """Tiny real-stream checks for allocation bounds and unchanged read guards."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="manifest-buffer-")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "input.lean"
        self.path.write_bytes(b"first")

    def observed_stream(self, *, partial=None, mutate=None):
        original = inputs.planning_paths._read_stream
        observations = []

        @contextmanager
        def observed(path):
            with original(path) as stream:
                def read(size):
                    if mutate is not None and not observations:
                        mutate()
                    data = stream.read(min(size, partial) if partial else size)
                    observations.append((size, len(data)))
                    return data
                yield SimpleNamespace(fileno=stream.fileno, read=read)
        return observed, observations

    def test_empty_file_still_performs_positive_size_eof_read(self):
        self.path.write_bytes(b"")
        observed, requests = self.observed_stream()
        with inputs.planning_paths._planning_scope():
            with patch.object(inputs.planning_paths, "_read_stream", observed):
                raw, reference = inputs.read_file(self.path, limit=0, retain=True)
        self.assertEqual(raw, b"")
        self.assertEqual(reference, {"bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()})
        self.assertTrue(requests)
        self.assertTrue(all(0 < size <= 1 for size, _count in requests))
        self.assertEqual(requests[-1][1], 0)

    def test_small_real_partial_reads_reach_eof_and_keep_sha(self):
        content = b"0123456789abcdef"
        self.path.write_bytes(content)
        observed, requests = self.observed_stream(partial=3)
        with inputs.planning_paths._planning_scope() as scope:
            with patch.object(inputs.planning_paths, "_read_stream", observed):
                raw, reference = inputs.read_file(self.path, retain=True)
            self.assertEqual(scope.content_bytes[self.path], content)
        self.assertEqual(raw, content)
        self.assertEqual(reference, {"bytes": len(content),
                                    "sha256": hashlib.sha256(content).hexdigest()})
        self.assertGreater(len(requests), 2)
        self.assertTrue(all(0 < size <= len(content) for size, _count in requests))
        self.assertEqual(sum(count for _size, count in requests), len(content))
        self.assertEqual(requests[-1][1], 0)

    def test_real_truncation_during_read_rejects_after_eof(self):
        observed, requests = self.observed_stream(mutate=lambda: self.path.write_bytes(b""))
        with patch.object(inputs.planning_paths, "_record_content_reference") as recorded:
            with patch.object(inputs.planning_paths, "_read_stream", observed):
                with self.assertRaisesRegex(inputs.ManifestError,
                                            "^LEAN_INPUT_MANIFEST:FILE_CHANGED_DURING_READ$"):
                    inputs.read_file(self.path, retain=True)
            recorded.assert_not_called()
        self.assertEqual(requests[-1][1], 0)

    def test_real_growth_past_limit_precedes_completed_reference(self):
        def append():
            with self.path.open("ab") as stream:
                stream.write(b"!")
        observed, requests = self.observed_stream(mutate=append)
        with patch.object(inputs.planning_paths, "_record_content_reference") as recorded:
            with patch.object(inputs.planning_paths, "_read_stream", observed):
                with self.assertRaisesRegex(inputs.ManifestError,
                                            "^LEAN_INPUT_MANIFEST:FILE_SIZE$"):
                    inputs.read_file(self.path, limit=5, retain=True)
            recorded.assert_not_called()
        self.assertGreater(sum(count for _size, count in requests), 5)


if __name__ == "__main__":
    unittest.main()
