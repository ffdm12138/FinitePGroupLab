"""Explicit leaf admission against real old guards; inert temporary fixtures only."""
from __future__ import annotations

import copy
import json
import sqlite3
import unittest
from unittest import mock

import certification_scope as scope
import certification_task_contract as contract
import full_build_guard_r12 as guard
import leaf_command_profile as commands
import test_certification_task_contract as task_tests
import test_leaf_command_profile as command_tests


class CertificationScopeTests(unittest.TestCase):
    def setUp(self):
        self.files = command_tests.LeafCommandProfiles(methodName="runTest")
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        self.files.write("docs/registry/base_contracts.json", b'{"assets":[]}')
        self.files.write("docs/registry/base_certificates.jsonl", b"# empty private fixture\n")

    def subject(self, source=None):
        args = self.files.inputs()
        if source is not None:
            args["source"] = self.files.write(self.files.source_path, source.encode("utf-8"))
        card = task_tests.CertificationTaskTests().card("LEAF")
        old_source, old_setup = card["target"], card["certification_inputs"]["setup"]["path"]
        replacements = {old_source: args["source"]["path"],
                        old_source[:-5] + ".proof.md": args["source"]["path"][:-5] + ".proof.md",
                        old_setup: args["setup"]["path"]}
        for key in ("read_set", "write_set"):
            card[key] = [replacements.get(value, value) for value in card[key]]
        for pin in card["source_bindings"]:
            if pin["path"] in (old_source, old_setup):
                reference = args["source"] if pin["path"] == old_source else args["setup"]
                pin.update({key: reference[key] for key in ("path", "sha256")})
        card["target"] = args["source"]["path"]
        card["certification_inputs"]["setup"] = args["setup"]
        profile = commands.canonical_leaf_command(self.root, **args)
        contract.parse_task(card)
        return card, profile

    def native_parent(self):
        parent = sorted(guard.NATIVE_DERIVED)[0]
        self.files.write(parent, b"import Init\n-- inert private native-parent fixture\n")
        return self.subject("import " + parent[:-5].replace("/", ".") + "\n#check Nat\n")

    def intent(self, card, profile, *, recipe=scope.RECIPE):
        return scope.intent_reason(self.root, profile["build_kind"], profile["target"],
                                   card=card, recipe=recipe)

    def execution(self, card, profile, command=None, build_id=None):
        return scope.command_reason(self.root,
            profile["actual_command"] if command is None else command,
            card=card, profile=profile, build_id=profile["build_id"] if build_id is None else build_id)

    def test_native_parent_scheduler_ban_survives_but_exact_frontend_is_allowed(self):
        card, profile = self.native_parent()
        old = guard.intent_reason(self.root, profile["build_kind"], profile["target"])
        self.assertIn("DIRECT_LEAF_NATIVE_RECIPE_REQUIRED", old)
        self.assertEqual(scope.intent_reason(self.root, profile["build_kind"], profile["target"]), old)
        before = copy.deepcopy(card)
        self.assertEqual(scope.selected_recipe(card), scope.RECIPE)
        self.assertEqual(self.intent(card, profile), "")
        self.assertEqual(self.execution(card, profile), "")
        self.assertEqual(card, before)
        self.assertFalse(contract.parse_task(card)["native_authority"])

    def test_prebuilt_parent_scheduler_ban_is_not_a_direct_frontend_ban(self):
        parent = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"
        self.files.write(parent, b"import Init\n-- inert paid-parent fixture\n")
        self.files.write(".lake/build/lib/lean/" + parent[:-5] + ".olean", b"inert fixture")
        (self.root / ".coord").mkdir(exist_ok=True)
        with sqlite3.connect(self.root / ".coord/state.sqlite") as conn:
            conn.execute("CREATE TABLE builds (build_id, build_kind, validated_target, state, source_fingerprint, exit_code)")
        card, profile = self.subject("import " + parent[:-5].replace("/", ".") + "\n#check Nat\n")
        self.assertIn("DIRECT_LEAF_PREBUILT_NO_LAKE_SCHEDULER", guard.intent_reason(
            self.root, profile["build_kind"], profile["target"]))
        self.assertEqual(self.intent(card, profile), "")
        self.assertEqual(self.execution(card, profile), "")

    def test_only_canonical_internal_intent_can_select_the_fixed_recipe(self):
        card, profile = self.native_parent()
        command = ["lake", "build", profile["target"]]
        self.assertEqual(scope.intent_command_reason(self.root, command, card=card, recipe=scope.RECIPE), "")
        for bad in (command + ["Other"], ["lake", "build"], profile["actual_command"],
                    ["lake", "build", "FinitePGroups"], tuple(command)):
            with self.subTest(command=bad):
                self.assertTrue(scope.intent_command_reason(self.root, bad, card=card, recipe=scope.RECIPE))
        self.assertIn("ACTUAL_COMMAND", self.execution(card, profile, command))

    def test_recipe_is_required_and_is_not_a_worker_argv_escape(self):
        card, profile = self.native_parent()
        for recipe in (None, "lake build", "", True, [scope.RECIPE]):
            with self.subTest(recipe=recipe):
                self.assertIn("EXPLICIT_RECIPE_REQUIRED", self.intent(card, profile, recipe=recipe))
        for field in ("argv", "command", "actual_command", "options"):
            changed = copy.deepcopy(card)
            changed[field] = []
            with self.subTest(field=field):
                self.assertTrue(self.intent(changed, profile))

    def test_legacy_header_missing_and_malformed_cards_gain_no_exception(self):
        card, profile = self.native_parent()
        legacy = copy.deepcopy(card)
        legacy["task_id"] = "TASK-FRONTIER-20261126-R122-P02-R128-LEAN-LEAF-IF"
        header = task_tests.CertificationTaskTests().card("HEADER")
        for other in (legacy, header):
            self.assertIsNone(scope.selected_recipe(other))
            self.assertIn("DIRECT_LEAF_NATIVE_RECIPE_REQUIRED", scope.intent_reason(
                self.root, profile["build_kind"], profile["target"], card=other))
        bad = copy.deepcopy(card)
        bad["task_id"] = bad["task_id"].replace("LEAF-", "OBSERVE-")
        for other in (None, {}, legacy, header, bad):
            with self.subTest(task=other):
                self.assertTrue(self.intent(other, profile))

    def test_kind_and_target_cannot_expand_the_real_card_scope(self):
        card, profile = self.native_parent()
        for kind, target in (("LEAN_FILE", card["target"]), ("LAKE_PROJECT_CHECK", ""),
                             ("LAKE_MODULE", "FinitePGroups"), ("LAKE_MODULE", profile["target"] + "Other")):
            with self.subTest(kind=kind, target=target):
                self.assertTrue(scope.intent_reason(self.root, kind, target, card=card, recipe=scope.RECIPE))

    def test_task_context_binds_row_identity_without_claiming_authentication(self):
        card, _profile = self.native_parent()
        row = {"task_id": card["task_id"], "jsonl_raw": json.dumps(card)}
        context = scope.task_context(row)
        self.assertEqual(context, {"card": card, "recipe": scope.RECIPE})
        self.assertFalse(contract.parse_task(context["card"])["main_commit_verified"])
        row["task_id"] += "-OTHER"
        with self.assertRaisesRegex(ValueError, "TASK_ROW_BINDING"):
            scope.task_context(row)

    def test_legacy_task_context_does_not_parse_historical_card_formats(self):
        self.assertEqual(scope.task_context(None), {})
        self.assertEqual(scope.task_context({"task_id": "LEGACY-TASK", "jsonl_raw": "historical format"}), {})
        card = task_tests.CertificationTaskTests().card("HEADER")
        self.assertEqual(scope.task_context({"task_id": card["task_id"], "jsonl_raw": json.dumps(card)}), {})

    def test_source_pin_drift_refuses_both_intent_and_current_execution(self):
        card, profile = self.native_parent()
        self.files.write(card["target"], b"import Init\n-- changed source\n")
        self.assertIn("TASK_SOURCE_PIN_CHANGED", self.intent(card, profile))
        self.assertTrue(self.execution(card, profile))

    def test_exact_actual_argv_has_no_lake_scheduler_extra_flags_or_output_override(self):
        card, profile = self.native_parent()
        bad = [["lake", "build", profile["target"]], ["lake", "build"],
               tuple(profile["actual_command"])]
        bad += [profile["actual_command"] + extra for extra in (
            ["--run"], ["--plugin", "other.dll"], ["--load-dynlib", "other.dll"],
            ["other.lean"], ["--setup", "other.json"], ["-o", "other.olean"])]
        for command in bad:
            with self.subTest(command=command):
                self.assertIn("ACTUAL_COMMAND", self.execution(card, profile, command))

    def test_build_id_and_recorded_profile_cannot_be_substituted(self):
        card, profile = self.native_parent()
        self.assertIn("EXACT_BUILD_ID", self.execution(card, profile, build_id="B-OTHER"))
        changed = copy.deepcopy(profile)
        changed["actual_command"] = ["lake", "build", profile["target"]]
        self.assertTrue(self.execution(card, changed))

    def test_current_profile_must_match_the_task_source_and_setup_pins(self):
        card, profile = self.native_parent()
        source = copy.deepcopy(card)
        next(pin for pin in source["source_bindings"] if pin["path"] == source["target"])["sha256"] = "a" * 64
        self.assertIn("SOURCE_TASK_BINDING", self.execution(source, profile))
        setup = copy.deepcopy(card)
        ref = setup["certification_inputs"]["setup"]
        ref["sha256"] = "b" * 64
        next(pin for pin in setup["source_bindings"] if pin["path"] == ref["path"])["sha256"] = ref["sha256"]
        self.assertIn("SETUP_TASK_BINDING", self.execution(setup, profile))

    def test_stale_setup_and_toolchain_cannot_use_historical_profile_validation(self):
        for key in ("setup", "lean"):
            card, profile = self.native_parent()
            path = (self.root / profile["setup"]["path"] if key == "setup" else
                    self.files.bindir / ("lean" + self.files.suffix))
            raw = path.read_bytes()
            path.write_bytes(b"changed private fixture")
            try:
                with self.subTest(key=key):
                    self.assertEqual(commands.validate_leaf_command_profile(self.root, profile, current=False), profile)
                    self.assertTrue(self.execution(card, profile))
            finally:
                path.write_bytes(raw)

    def test_transitive_aggregate_import_is_still_refused(self):
        self.files.write("FinitePGroups/Indirect.lean", b"import FinitePGroups\n")
        card, profile = self.subject("import FinitePGroups.Indirect\n")
        self.assertIn("AGGREGATE_IMPORT", self.intent(card, profile))
        self.assertIn("AGGREGATE_IMPORT", self.execution(card, profile))

    def test_equivalent_aggregate_source_alias_is_still_refused(self):
        self.files.write("FinitePGroups/Left.lean", b"import Init\n")
        self.files.write("FinitePGroups/Right.lean", b"import Init\n")
        self.files.write("FinitePGroups.lean", b"import FinitePGroups.Left FinitePGroups.Right\n")
        card, profile = self.subject("import FinitePGroups.Left FinitePGroups.Right\n#check Nat\n")
        self.assertIn("EQUIVALENT_AGGREGATE", self.intent(card, profile))
        self.assertIn("EQUIVALENT_AGGREGATE", self.execution(card, profile))

    def test_unresolved_source_and_unknown_certificate_registry_are_not_erased(self):
        card, profile = self.subject("import FinitePGroups.Missing\n")
        self.assertTrue(self.intent(card, profile))
        self.assertTrue(self.execution(card, profile))
        card, profile = self.native_parent()
        self.files.write("docs/registry/base_contracts.json", b"not JSON")
        self.assertIn(guard.UNKNOWN, self.intent(card, profile))
        self.assertIn(guard.UNKNOWN, self.execution(card, profile))

    def test_certification_disposition_is_propagated_after_the_source_guard(self):
        card, profile = self.native_parent()
        # A routing regression only: no fixture certificate is asserted to be real.
        for disposition in (guard.REUSE + ":fixture", guard.UNKNOWN + ":fixture"):
            with self.subTest(disposition=disposition), mock.patch.object(
                    guard, "certified_disposition", return_value=disposition) as check:
                self.assertEqual(self.intent(card, profile), disposition)
                self.assertEqual(self.execution(card, profile), disposition)
                self.assertEqual(check.call_args.args[1:3], ("LEAN_FILE", card["target"]))


if __name__ == "__main__":
    unittest.main()
