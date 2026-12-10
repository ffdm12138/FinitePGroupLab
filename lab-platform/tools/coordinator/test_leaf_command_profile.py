"""Command/profile regressions using inert temporary files; no Lean or processes."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import tempfile
import unittest
from unittest import mock

import leaf_command_profile as leaf


class LeafCommandProfiles(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="leaf-command-profile-")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.root = self.home / "repository"
        self.root.mkdir()
        self.elan = self.home / "elan"
        self.pin = "leanprover/lean4:v4.28.0-rc1"
        (self.root / "lean-toolchain").write_text(self.pin + "\n", encoding="utf-8")
        self.bindir = self.elan / "toolchains" / "leanprover--lean4---v4.28.0-rc1" / "bin"
        self.bindir.mkdir(parents=True)
        self.suffix = ".exe" if os.name == "nt" else ""
        for name in ("lake", "lean"):
            (self.bindir / (name + self.suffix)).write_bytes(b"inert pinned binary fixture: " + name.encode())
        environment = mock.patch.dict(os.environ, {"ELAN_HOME": str(self.elan)})
        environment.start()
        self.addCleanup(environment.stop)
        self.target = "FinitePGroups.ProfileFixture.Leaf"
        self.source_path = "FinitePGroups/ProfileFixture/Leaf.lean"
        self.setup_path = ".coord/build_exit/B-PROFILE.module.setup.json"

    def write(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def inputs(self, *, module=False, observer=False, setup_mutation=None):
        target = "work/session/PROFILE-SESSION/bounded_inspector.lean" if observer else self.target
        source_path = target if observer else self.source_path
        source = self.write(source_path, ("module\n" if module else "").encode()
                            + b"import Init\n#check Nat\n")
        base = str(self.root / ".lake/build/lib/lean/Init/Prelude")
        setup_value = {
            "name": "Main" if observer else self.target,
            "package": None if observer else "FinitePGroups", "isModule": module,
            "importArts": {"Init.Prelude": [[base + ".olean"], []]},
            "dynlibs": [], "plugins": [], "options": {},
        }
        if setup_mutation:
            setup_mutation(setup_value)
        setup = self.write(self.setup_path, json.dumps(setup_value, ensure_ascii=False).encode("utf-8"))
        return {"build_id": "B-PROFILE", "build_kind": "LEAN_FILE" if observer else "LAKE_MODULE",
                "target": target, "source": source, "setup": setup, "is_module": module}

    def profile(self, **kwargs):
        return leaf.canonical_leaf_command(self.root, **self.inputs(**kwargs))

    def test_nonmodule_b2_has_one_exact_staged_output_and_pinned_command(self):
        profile = self.profile()
        self.assertEqual(profile["schema"], "LEAN_EXPLICIT_SETUP_COMMAND_V1")
        self.assertEqual(profile["actual_command"], [
            str(self.bindir / ("lake" + self.suffix)), "env",
            str(self.bindir / ("lean" + self.suffix)), self.source_path,
            "--setup", self.setup_path, "-o",
            ".coord/leaf_artifacts/B-PROFILE/FinitePGroups/ProfileFixture/Leaf.olean",
        ])
        self.assertEqual(profile["output_paths"], {
            "olean": ".coord/leaf_artifacts/B-PROFILE/FinitePGroups/ProfileFixture/Leaf.olean"})
        self.assertEqual(profile["published_paths"], {
            "olean": ".lake/build/lib/lean/FinitePGroups/ProfileFixture/Leaf.olean"})
        self.assertEqual(leaf.validate_leaf_command_profile(self.root, profile), profile)
        self.assertIsNone(leaf.require_fresh_leaf_outputs(self.root, profile))

    def test_module_b2_has_exact_five_part_staging_and_publication_maps(self):
        profile = self.profile(module=True)
        expected = {"olean", "olean.server", "olean.private", "ir.sig", "ir"}
        self.assertEqual(set(profile["output_paths"]), expected)
        self.assertEqual(set(profile["published_paths"]), expected)
        self.assertEqual(profile["actual_command"].count("-o"), 1)
        self.assertNotIn("-i", profile["actual_command"])
        self.assertNotIn("-c", profile["actual_command"])
        for suffix in expected:
            self.assertTrue(profile["output_paths"][suffix].endswith("Leaf." + suffix))
            self.assertTrue(profile["published_paths"][suffix].endswith("Leaf." + suffix))

    def test_b1_is_only_nonmodule_bounded_observer_without_output_flags(self):
        profile = self.profile(observer=True)
        self.assertEqual(profile["actual_command"][-3:], [
            "work/session/PROFILE-SESSION/bounded_inspector.lean", "--setup", self.setup_path])
        self.assertEqual(profile["output_paths"], {})
        self.assertEqual(profile["published_paths"], {})
        with self.assertRaisesRegex(leaf.LeafCommandError, "BOUNDED_OBSERVER_MODULE_MODE"):
            self.profile(observer=True, module=True)

    def test_b1_cannot_rename_production_or_unbounded_sources_to_main(self):
        for target in (self.source_path, "work/session/bounded_inspector.lean",
                       "work/session/A/capture.lean", "work/session/A/../B/bounded_inspector.lean"):
            args = self.inputs(observer=True)
            args["target"] = target
            args["source"]["path"] = target
            with self.subTest(target=target), self.assertRaises(leaf.LeafCommandError):
                leaf.canonical_leaf_command(self.root, **args)

    def test_root_aggregate_multitarget_and_option_targets_are_rejected(self):
        for target in ("FinitePGroups", "FinitePGroups.Audit.FullCertification", "Audit.FullCertification",
                       "FinitePGroups.ProfileFixture.Leaf Other", "--run", "FinitePGroups..Leaf",
                       "FinitePGroups.ProfileFixture.Leaf:olean", "Mathlib.Data.Nat.Basic"):
            args = self.inputs()
            args["target"] = target
            with self.subTest(target=target), self.assertRaises(leaf.LeafCommandError):
                leaf.canonical_leaf_command(self.root, **args)

    def test_build_and_source_bindings_are_exact(self):
        for change in ({"build_id": "B-../outside"}, {"build_id": "B-"},
                       {"build_kind": "LAKE_PROJECT_CHECK"}, {"is_module": 0},
                       {"source": {"path": "FinitePGroups/Other.lean", "bytes": 1, "sha256": "a" * 64}}):
            args = self.inputs()
            args.update(change)
            with self.subTest(change=change), self.assertRaises(leaf.LeafCommandError):
                leaf.canonical_leaf_command(self.root, **args)

    def test_recorded_argv_cannot_add_flags_sources_or_select_lake_build(self):
        original = self.profile()
        bad_commands = [
            original["actual_command"] + extra for extra in (
                ["--run"], ["--plugin", "untrusted.dll"], ["--load-dynlib", "x.dll"],
                ["-Dpp.all=true"], ["other.lean"], ["--setup", "other.json"],
                ["-o", ".lake/build/lib/lean/FinitePGroups/ProfileFixture/Leaf.olean"],
            )
        ] + [["lake", "build"], ["lake", "build", self.target], ["lean", self.source_path]]
        for command in bad_commands:
            profile = copy.deepcopy(original)
            profile["actual_command"] = command
            with self.subTest(command=command), self.assertRaises(leaf.LeafCommandError):
                leaf.validate_leaf_command_profile(self.root, profile, current=False)

    def test_recorded_output_redirection_and_extra_profile_fields_are_rejected(self):
        original = self.profile()
        for key in ("output_paths", "published_paths"):
            changed = copy.deepcopy(original)
            changed[key]["olean"] = "work/overwrite.olean"
            with self.subTest(key=key), self.assertRaises(leaf.LeafCommandError):
                leaf.validate_leaf_command_profile(self.root, changed, current=False)
        changed = copy.deepcopy(original)
        changed["worker_argv"] = ["--run"]
        with self.assertRaisesRegex(leaf.LeafCommandError, "PROFILE_FIELDS"):
            leaf.validate_leaf_command_profile(self.root, changed)
        changed = copy.deepcopy(original)
        changed["actual_command"] = tuple(changed["actual_command"])
        with self.assertRaisesRegex(leaf.LeafCommandError, "PROFILE_COMMAND_TYPE"):
            leaf.validate_leaf_command_profile(self.root, changed, current=False)

    def test_setup_cannot_override_imports_options_plugins_or_source_identity(self):
        changes = (
            {"imports": ["Other"]}, {"options": {"pp.all": True}}, {"plugins": ["untrusted.dll"]},
            {"dynlibs": ["untrusted.dll"]}, {"plugins": {}}, {"options": []},
            {"name": "Main"}, {"package": None}, {"isModule": 0},
        )
        for fields in changes:
            with self.subTest(fields=fields), self.assertRaises(leaf.LeafCommandError):
                self.profile(setup_mutation=lambda setup: setup.update(fields))

    def test_import_artifact_full_parts_and_order_are_checked(self):
        base = str(self.root / "imports/Parent")
        groups = [[base + ".olean", base + ".olean.server", base + ".olean.private"],
                  [base + ".ir.sig", base + ".ir"]]
        self.profile(setup_mutation=lambda setup: setup.update(importArts={"Package.Parent": groups}))
        invalid = (
            [[base + ".olean", base + ".olean.server"], []],
            [groups[0], []], [groups[0], list(reversed(groups[1]))],
            [[base + ".olean", base + ".olean.private", base + ".olean.server"], groups[1]],
            [["relative/Parent.olean"], []], [[base + "/../Parent.olean"], []],
        )
        for arts in invalid:
            with self.subTest(arts=arts), self.assertRaises(leaf.LeafCommandError):
                self.profile(setup_mutation=lambda setup: setup.update(importArts={"Package.Parent": arts}))
        with self.assertRaisesRegex(leaf.LeafCommandError, "AGGREGATE_FORBIDDEN"):
            self.profile(setup_mutation=lambda setup: setup.update(importArts={"FinitePGroups": [[base + ".olean"], []]}))

    def test_duplicate_setup_keys_and_nonfinite_json_are_rejected(self):
        for raw in (b'{"name":"First","name":"Second"}', b'{"options":{"x":NaN}}'):
            args = self.inputs()
            args["setup"] = self.write(self.setup_path, raw)
            with self.subTest(raw=raw), self.assertRaises(leaf.LeafCommandError):
                leaf.canonical_leaf_command(self.root, **args)

    def test_input_drift_refuses_current_validation_but_keeps_recorded_structure(self):
        for what in ("source", "setup", "lean", "lake", "pin"):
            profile = self.profile()
            paths = {"source": self.root / self.source_path, "setup": self.root / self.setup_path,
                     "lean": self.bindir / ("lean" + self.suffix), "lake": self.bindir / ("lake" + self.suffix),
                     "pin": self.root / "lean-toolchain"}
            path = paths[what]
            original = path.read_bytes()
            path.write_bytes(b"changed after original execution")
            try:
                with self.subTest(input=what), self.assertRaises(leaf.LeafCommandError):
                    leaf.validate_leaf_command_profile(self.root, profile, current=True)
                with mock.patch.object(leaf, "_read_file", side_effect=AssertionError("historical mode must not read")):
                    self.assertEqual(leaf.validate_leaf_command_profile(self.root, profile, current=False), profile)
            finally:
                path.write_bytes(original)

    def test_recorded_windows_toolchain_paths_validate_without_current_windows_files(self):
        profile = self.profile()
        home = PureWindowsPath("C:\\Users\\fixture\\.elan")
        profile["toolchain"]["elan_home"] = str(home)
        profile["toolchain"]["exe_suffix"] = ".exe"
        directory = home / "toolchains/leanprover--lean4---v4.28.0-rc1/bin"
        for name, index in (("lake", 0), ("lean", 2)):
            path = str(directory / (name + ".exe"))
            profile["toolchain"]["tools"][name]["path"] = path
            profile["actual_command"][index] = path
        self.assertEqual(leaf.validate_leaf_command_profile(self.root, profile, current=False), profile)
        bad = copy.deepcopy(profile)
        bad["toolchain"]["tools"]["lean"]["path"] = "C:\\unrelated\\lean.exe"
        bad["actual_command"][2] = "C:\\unrelated\\lean.exe"
        with self.assertRaisesRegex(leaf.LeafCommandError, "PINNED_EXECUTABLE_PATH"):
            leaf.validate_leaf_command_profile(self.root, bad, current=False)

    def test_preexisting_stage_or_public_output_is_preserved_and_refused(self):
        profile = self.profile()
        for relative in (profile["output_paths"]["olean"], profile["published_paths"]["olean"]):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"existing evidence must not change")
            try:
                with self.subTest(path=relative), self.assertRaisesRegex(leaf.LeafCommandError, "PREEXISTING_LEAF_OUTPUT"):
                    leaf.require_fresh_leaf_outputs(self.root, profile)
                self.assertEqual(path.read_bytes(), b"existing evidence must not change")
            finally:
                path.unlink()

    def test_symlink_source_and_output_ancestors_fail_closed(self):
        args = self.inputs()
        source = self.root / self.source_path
        other = self.root / "original.lean"
        source.rename(other)
        try:
            source.symlink_to(other)
        except OSError as exc:
            self.skipTest("symlink creation unavailable: " + str(exc))
        with self.assertRaises(leaf.LeafCommandError):
            leaf.canonical_leaf_command(self.root, **args)
        source.unlink()
        other.rename(source)
        link = self.root / ".coord/leaf_artifacts"
        destination = self.root / "elsewhere"
        destination.mkdir()
        link.symlink_to(destination, target_is_directory=True)
        with self.assertRaises(leaf.LeafCommandError):
            leaf.canonical_leaf_command(self.root, **args)

    def test_reference_types_and_historical_schema_are_not_silently_coerced(self):
        args = self.inputs()
        args["source"]["bytes"] = True
        with self.assertRaisesRegex(leaf.LeafCommandError, "REFERENCE_SIZE"):
            leaf.canonical_leaf_command(self.root, **args)
        profile = self.profile()
        profile["schema"] = "FRESH_SOURCE_ARTIFACT_RESULT_V1"
        with self.assertRaisesRegex(leaf.LeafCommandError, "PROFILE_SCHEMA"):
            leaf.validate_leaf_command_profile(self.root, profile, current=False)
        with self.assertRaisesRegex(leaf.LeafCommandError, "CURRENT_MODE_TYPE"):
            leaf.validate_leaf_command_profile(self.root, self.profile(), current="false")



class PathPrintabilityTests(unittest.TestCase):
    def test_recorded_path_printability_keeps_empty_type_and_unicode_rules(self):
        class Text(str):
            pass
        for rejected in ("", None, 0, False, Text("visible"), "a\n", "a\t",
                         "a\x00", "a\u00a0", "a\u200d", "a\ud800"):
            with self.subTest(value=repr(rejected)):
                with self.assertRaisesRegex(leaf.LeafCommandError,
                                            "^LEAF_COMMAND_PROFILE:RELATIVE_PATH$"):
                    leaf._relative_path(rejected)
                with self.assertRaisesRegex(leaf.LeafCommandError,
                                            "^LEAF_COMMAND_PROFILE:ABSOLUTE_PATH$"):
                    leaf._absolute_literal(rejected)
        for relative in ("visible", "two words/file", "群/字符", "e\u0301/leaf", "emoji/😀"):
            with self.subTest(relative=relative):
                self.assertEqual(leaf._relative_path(relative), relative)
        for absolute in ("/repo/leaf.olean", "/repo/群.olean", "/repo/e\u0301.olean",
                         "C:\\repo\\leaf.olean", "C:\\repo\\😀.olean"):
            with self.subTest(absolute=absolute):
                self.assertEqual(str(leaf._absolute_literal(absolute)), absolute)


if __name__ == "__main__":
    unittest.main()
