"""Private fixture logic only; synthetic test bytes never pay a real negative.

The real regression is the Main CLI phase using a ledger-authenticated producer
snapshot and its original Lean-produced .olean bytes. These tests start no Lean,
copy no database, and call the existing source/artifact validator unchanged.
"""
from __future__ import annotations

import ast
import copy
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import build_input_manifest as inputs
import certification_stale_olean as stale
import leaf_compilation_evidence as evidence
import test_leaf_compilation_evidence as fixtures
import test_recompile_publication as recompile_fixtures


class StaleOleanFixtureTests(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.ExplicitEvidenceTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.root = self.case.root
        self.prepared, self.output = self.case.produced()
        self.case.publish(self.prepared, self.output)
        self.module = self.case.validate(self.prepared, self.output)
        self.controller_path = self.root / ".coord/build_exit/stale-controller.json"
        self.controller_path.write_bytes(inputs.canonical({
            "original_wait": self.case.authority["controller_wait"]}))
        self.producer = {"build": {**self.case.job, "class": "B2", "state": "DONE", "exit_code": 0},
            "observation": {"module_artifact_observation": self.module,
                "original_wait": self.case.wait, "main_ack": self.case.authority["main_ack"],
                "main_job_closure": self.case.authority["main_closure"],
                "controller": inputs.root_reference(self.root, self.controller_path)}}
        self.relative = "work/session/stale-test/source-revision-fixture"
        (self.root / self.relative).parent.mkdir(parents=True)
        self.original_source = self.case.files.source.read_bytes()

    def run_fixture(self, producer=None, relative=None):
        return stale.exercise(self.root, fixture_relative=relative or self.relative,
                              producer=self.producer if producer is None else producer)

    def test_unchanged_validator_observes_a_b_a_and_keeps_real_byte_bindings(self):
        original = evidence.validate_recorded
        with patch.object(evidence, "validate_recorded", wraps=original) as called:
            result = self.run_fixture()
        self.assertEqual(called.call_count, 3)
        self.assertEqual([result[k] for k in ("source_a_current", "source_b_current",
            "restored_source_a_current")], [True, False, True])
        self.assertEqual(self.case.files.source.read_bytes(), self.original_source)
        self.assertFalse(result["mathematical_acceptance"])
        self.assertFalse(result["fresh_kernel_replay"])
        self.assertTrue(result["no_native_process_started"])
        self.assertNotIn("stale_olean_paid", result)
        raw = inputs.read_bound(self.root, result["source_b"])
        self.assertIn(b"theorem sourceRevisionB_", raw)
        self.assertIn(b" : True := True.intro", raw)
        self.assertEqual(raw[:len(self.original_source)], self.original_source)
        for key, ref in result["fixture_outputs"].items():
            self.assertEqual(ref["sha256"], result["original_published_outputs"][key]["sha256"])
        self.assertLess(len(inputs.canonical(result)), 30000)

    def test_private_artifacts_are_copies_and_never_production_hardlinks(self):
        result = self.run_fixture()
        for key, ref in result["fixture_outputs"].items():
            original = self.root / result["original_published_outputs"][key]["path"]
            private = self.root / ref["path"]
            self.assertFalse(os.path.samefile(original, private))
            raw = original.read_bytes()
            private.write_bytes(b"private corruption")
            self.assertEqual(original.read_bytes(), raw)

    def test_refuses_non_private_scope_before_creating_anything(self):
        with self.assertRaisesRegex(ValueError, "PRIVATE_FIXTURE_SCOPE"):
            self.run_fixture(relative="FinitePGroups/source-revision-fixture")
        self.assertFalse((self.root / "FinitePGroups/source-revision-fixture").exists())

    def test_existing_fixture_is_left_intact(self):
        fixture = self.root / self.relative
        fixture.mkdir()
        (fixture / "valuable.txt").write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "PRIVATE_FIXTURE_ALREADY_EXISTS"):
            self.run_fixture()
        self.assertEqual((fixture / "valuable.txt").read_bytes(), b"keep")

    def test_changed_source_a_snapshot_is_rejected(self):
        evidence.paths(self.root, self.case.build_id)["source"].write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.run_fixture()
        self.assertFalse((self.root / self.relative).exists())

    def test_changed_olean_bytes_cannot_be_credited_as_original(self):
        (self.root / self.case.profile["output_paths"]["olean"]).write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.run_fixture()

    def test_changed_wait_or_publication_authority_is_rejected(self):
        changed = copy.deepcopy(self.producer)
        changed["observation"]["main_ack"]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "ORIGINAL_PUBLICATION_AUTHORITY"):
            self.run_fixture(changed)

    def test_bound_controller_json_mutation_is_rejected(self):
        self.controller_path.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.run_fixture()
        self.assertFalse((self.root / self.relative).exists())

    def test_controller_wait_must_be_the_original_publication_wait(self):
        changed = copy.deepcopy(self.producer)
        wrong = {**self.case.authority["controller_wait"], "sha256": "b" * 64}
        self.controller_path.write_bytes(inputs.canonical({"original_wait": wrong}))
        changed["observation"]["controller"] = inputs.root_reference(self.root, self.controller_path)
        with self.assertRaisesRegex(ValueError, "ORIGINAL_PUBLICATION_AUTHORITY"):
            self.run_fixture(changed)
        self.assertFalse((self.root / self.relative).exists())

    def test_wrong_producer_job_is_rejected(self):
        changed = copy.deepcopy(self.producer)
        changed["build"]["source_fingerprint"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "ORIGINAL_JOB_JOIN"):
            self.run_fixture(changed)

    def test_false_is_not_a_successful_integer_exit_code(self):
        changed = copy.deepcopy(self.producer)
        changed["build"]["exit_code"] = False
        with self.assertRaisesRegex(ValueError, "ORIGINAL_PUBLISHED_NATIVE_LEAF_REQUIRED"):
            self.run_fixture(changed)

    def test_source_a_positive_control_is_mandatory(self):
        with patch.object(evidence, "validate_recorded", return_value={"current": False}):
            with self.assertRaisesRegex(ValueError, "SOURCE_A_POSITIVE_CONTROL"):
                self.run_fixture()

    def test_source_b_must_be_rejected_by_existing_validator(self):
        with patch.object(evidence, "validate_recorded", return_value={"current": True}):
            with self.assertRaisesRegex(ValueError, "SOURCE_B_MUST_REJECT_OLD_OLEAN"):
                self.run_fixture()

    def test_restoring_source_a_rules_out_unrelated_failure(self):
        with patch.object(evidence, "validate_recorded", side_effect=[
                {"current": True}, {"current": False}, {"current": False}]):
            with self.assertRaisesRegex(ValueError, "RESTORED_SOURCE_A_POSITIVE_CONTROL"):
                self.run_fixture()


class StaleOleanRecompileTests(unittest.TestCase):
    """The existing V2 validator sees real private files, never simulated Lean credit."""

    def setUp(self):
        self.case = recompile_fixtures.FreshFiles()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.root = self.case.root
        prepared, output = self.case.produce()
        self.case.publish(prepared, output)
        module = self.case.validate(prepared, output)
        controller = self.root / ".coord/build_exit/stale-recompile-controller.json"
        controller.write_bytes(inputs.canonical({"original_wait": self.case.authority["controller_wait"]}))
        self.producer = {"build": {**self.case.job, "class": "B2", "state": "DONE", "exit_code": 0},
            "observation": {"module_artifact_observation": module,
                "original_wait": self.case.wait, "main_ack": self.case.authority["main_ack"],
                "main_job_closure": self.case.authority["main_closure"],
                "controller": inputs.root_reference(self.root, controller)}}
        self.relative = "work/session/stale-recompile/source-revision-fixture"
        (self.root / self.relative).parent.mkdir(parents=True)

    def test_exact_recompile_recipe_runs_a_b_a_and_recorded_independent_recheck(self):
        result = stale.exercise(self.root, fixture_relative=self.relative, producer=self.producer)
        self.assertEqual([result[k] for k in ("source_a_current", "source_b_current",
            "restored_source_a_current")], [True, False, True])
        checked = stale.verify_recorded_experiment(self.root, producer=self.producer, experiment=result)
        self.assertTrue(checked["source_a_current"])
        self.assertFalse(checked["source_b_current"])
        self.assertFalse(checked["historical_a_b_a_reexecuted"])
        self.assertFalse(checked["native_execution"])
        self.assertFalse(checked["mathematical_acceptance"])
        self.case.assert_original_bytes()

    def test_unknown_and_cross_paired_recipes_cannot_start_experiment(self):
        pairs = [("UNKNOWN", "NEW_TARGET_OUTPUT"),
            (evidence.RECIPE, "FRESH_RECOMPILATION_MATCHING_EXISTING_CANONICAL"),
            (evidence.RECOMPILE_RECIPE, "NEW_TARGET_OUTPUT")]
        for recipe, origin in pairs:
            changed = copy.deepcopy(self.producer)
            changed["observation"]["module_artifact_observation"].update(
                recipe=recipe, origin_observation=origin)
            with self.subTest(recipe=recipe), self.assertRaisesRegex(
                    ValueError, "ORIGINAL_PUBLISHED_NATIVE_LEAF_REQUIRED"):
                stale.exercise(self.root, fixture_relative=self.relative, producer=changed)
            self.assertFalse((self.root / self.relative).exists())

    def test_recorded_recheck_rejects_unknown_and_cross_paired_recipes(self):
        result = stale.exercise(self.root, fixture_relative=self.relative, producer=self.producer)
        for recipe, origin in [("UNKNOWN", "NEW_TARGET_OUTPUT"),
                (evidence.RECIPE, "FRESH_RECOMPILATION_MATCHING_EXISTING_CANONICAL"),
                (evidence.RECOMPILE_RECIPE, "NEW_TARGET_OUTPUT")]:
            changed = copy.deepcopy(self.producer)
            changed["observation"]["module_artifact_observation"].update(
                recipe=recipe, origin_observation=origin)
            with self.subTest(recipe=recipe), self.assertRaisesRegex(
                    ValueError, "ORIGINAL_PUBLISHED_NATIVE_LEAF_REQUIRED"):
                stale.verify_recorded_experiment(self.root, producer=changed, experiment=result)


class StaleOleanMainJoinTests(unittest.TestCase):
    def setUp(self):
        # Extract only this new orchestration function; all preexisting ledger
        # authentication remains behind the original observed service boundary.
        source = Path(__file__).with_name("certification_negative.py").read_text(encoding="utf-8")
        fn = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
                  and n.name == "qualify_negative_stale_olean")
        self.producer = {"main_pass": {"event_id": 7}}
        self.observe = SimpleNamespace(
            _producer_snapshot=Mock(return_value=(self.producer, {"path": "producer.json"})),
            _producer_engineering_unpaid=Mock(return_value=[{"status": "UNPAID"}]),
            _write_receipt=Mock(return_value={"path": "receipt.json"}))
        self.service = SimpleNamespace(_directory=Mock(return_value="work/session/test/"), _folder=Mock())
        self.stale = SimpleNamespace(exercise=Mock(return_value={"mathematical_acceptance": False}))
        ns = {"inputs": SimpleNamespace(plain=lambda p: p), "observe": self.observe,
              "service": self.service, "stale_olean": self.stale}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), "<Main stale wrapper>", "exec"), ns)
        self.call = lambda: ns[fn.name]("root", "read-only-conn", task_id="TASK",
                                       producer_snapshot="producer.json", build_id="B-real")

    def test_main_authenticates_original_before_creating_private_fixture(self):
        self.observe._producer_snapshot.side_effect = ValueError("REAL_MAIN_PRODUCER_PASS")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.call()
        self.service._folder.assert_not_called()
        self.stale.exercise.assert_not_called()
        self.observe._write_receipt.assert_not_called()

    def test_experiment_failure_cannot_publish_success(self):
        self.stale.exercise.side_effect = ValueError("SOURCE_B_MUST_REJECT_OLD_OLEAN")
        with self.assertRaisesRegex(ValueError, "SOURCE_B_MUST_REJECT_OLD_OLEAN"):
            self.call()
        self.observe._write_receipt.assert_not_called()

    def test_strict_receipt_retains_unpaid_producer_defects_and_no_math_credit(self):
        result = self.call()
        self.observe._producer_snapshot.assert_called_once_with("root", "read-only-conn", "producer.json", "B-real")
        receipt = self.observe._write_receipt.call_args.args[2]
        self.assertEqual(receipt["engineering_unpaid"], [{"status": "UNPAID"}])
        self.assertEqual(receipt["original_main_pass_event_id"], 7)
        self.assertTrue(result["stale_olean_paid"])
        self.assertFalse(result["all_four_classes_paid"])
        self.assertFalse(receipt["mathematical_acceptance"])


if __name__ == "__main__":
    unittest.main()
