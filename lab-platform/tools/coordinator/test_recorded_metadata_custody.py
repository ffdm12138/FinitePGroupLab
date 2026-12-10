"""Current mathematical input checks within one actual private path lifetime.

The public fixture contains real private files and an in-memory ledger. Native
authentication has deliberately not happened: the tested consumer grants no
native interval or mathematical acceptance. Windows tests exercise actual file
sharing protection; other hosts do not claim that custody guarantee.
"""
from __future__ import annotations

import copy
import os
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import scoped_paid_windows_change_bindings_r12 as paid
import theorem_tree_lineage as lineage
from test_recorded_observe_issuance import RecordedObserveIssuanceTests


class RecordedMetadataCustodyTests(unittest.TestCase):
    def setUp(self):
        self.fixture = RecordedObserveIssuanceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.row = {**self.fixture.native_row, "class": "B1", "build_kind": "LEAN_FILE",
                    "state": "DONE", "exit_code": 0}
        self.evidence = copy.deepcopy(self.fixture.evidence)

    def consume(self):
        return capsule.verify_recorded_metadata_inputs(self.root, self.row, self.evidence)

    def test_original_full_selection_and_summary_are_checked_in_one_closed_lifetime(self):
        real = capsule._observation_summary
        observed = []
        selected = capsule.plan(self.root, binding_value=self.fixture.binding,
            build_kind="LEAN_FILE", target=self.row["validated_target"],
            source_fingerprint=self.row["source_fingerprint"])
        recipe = capsule.field(self.evidence["metadata"]["subject"], self.fixture.binding, "recipe")
        # Independently repeat full validation before installing the observer;
        # no caller-supplied selection is accepted by the consumer under test.
        expected = capsule.verify_files(self.root, selected, recipe=recipe)
        def inspect(root, selection, *, recipe=None):
            scope = inputs.planning_paths._current()
            self.assertIsNotNone(scope)
            self.assertFalse(scope.closed)
            self.assertGreater(len(selection["files"]), 10)
            self.assertEqual(len(selection["files"]), len(selection["paths"]))
            self.assertEqual(selection, selected)
            result = real(root, selection, recipe=recipe)
            self.assertEqual(result, expected)
            observed.append(scope)
            return result
        with patch.object(capsule, "_observation_summary", side_effect=inspect):
            answer = self.consume()
        self.assertEqual(answer, self.fixture.data)
        self.assertEqual(len(observed), 1)
        self.assertTrue(observed[0].closed)
        self.assertIsNone(inputs.planning_paths._current())
        for key in ("mathematical_acceptance", "parent_l2_qualified", "compilation_closure_qualified",
                    "native_input_interval_qualified"):
            self.assertIs(answer[key], False)

    def test_current_content_original_summary_and_unknown_native_class_still_fail(self):
        wrong = copy.deepcopy(self.evidence)
        wrong["controller"]["metadata_data_observation"]["parent_l2_qualified"] = True
        with self.assertRaisesRegex(ValueError, "HISTORICAL_METADATA_ORIGINAL_INPUT_INTERVAL"):
            capsule.verify_recorded_metadata_inputs(self.root, self.row, wrong)
        with self.assertRaisesRegex(ValueError, "HISTORICAL_METADATA_B1_ONLY"):
            capsule.verify_recorded_metadata_inputs(self.root, {**self.row, "class": "B2"}, self.evidence)
        selection = capsule.plan(self.root, binding_value=self.fixture.binding,
            build_kind="LEAN_FILE", target=self.row["validated_target"],
            source_fingerprint=self.row["source_fingerprint"])
        path = next(path for path in selection["paths"] if path.suffix == ".olean")
        old, stat = path.read_bytes(), path.stat()
        self.assertTrue(old)
        changed = bytes([old[0] ^ 1]) + old[1:]
        path.write_bytes(changed)
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        try:
            with self.assertRaises(ValueError):
                self.consume()
        finally:
            path.write_bytes(old)
        self.assertIsNone(inputs.planning_paths._current())

    def test_final_original_evidence_reread_refuses_change_and_releases_scope(self):
        real = capsule._observation_summary
        scopes = []
        sidecar = self.root / self.fixture.sidecar["path"]
        original = sidecar.read_bytes()
        def alter(root, selection, *, recipe=None):
            scopes.append(inputs.planning_paths._current())
            result = real(root, selection, recipe=recipe)
            sidecar.write_bytes(b'{"changed":true}\n')
            return result
        try:
            with patch.object(capsule, "_observation_summary", side_effect=alter):
                with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                    self.consume()
        finally:
            sidecar.write_bytes(original)
        self.assertEqual(len(scopes), 1)
        self.assertIsNotNone(scopes[0])
        self.assertTrue(scopes[0].closed)
        self.assertIsNone(inputs.planning_paths._current())

    @unittest.skipUnless(os.name == "nt", "actual Windows no-share-write custody")
    def test_windows_original_objects_block_writes_until_all_checks_finish(self):
        real = capsule._observation_summary
        observed = []
        def inspect(root, selection, *, recipe=None):
            scope = inputs.planning_paths._current()
            self.assertIsNotNone(scope)
            self.assertIsNotNone(scope.native)
            path = next(path for path in selection["paths"] if path.suffix == ".olean")
            self.assertIn(path, scope.held)
            original = path.read_bytes()
            with self.assertRaises(PermissionError):
                path.write_bytes(original)
            observed.append((scope, path, original))
            return real(root, selection, recipe=recipe)
        with patch.object(capsule, "_observation_summary", side_effect=inspect):
            self.assertEqual(self.consume(), self.fixture.data)
        self.assertEqual(len(observed), 1)
        scope, path, original = observed[0]
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})
        path.write_bytes(original)
        self.assertIsNone(inputs.planning_paths._current())

    @unittest.skipUnless(os.name == "nt", "actual shared Windows input objects")
    def test_paid_local_and_full_observation_share_actual_object_and_sha(self):
        selected = capsule.plan(self.root, binding_value=self.fixture.binding,
            build_kind="LEAN_FILE", target=self.row["validated_target"],
            source_fingerprint=self.row["source_fingerprint"])
        path = next(path for path in selected["paths"] if path.suffix == ".olean")
        real = capsule._observation_summary
        with inputs.planning_paths._planning_scope() as scope:
            paid_ref = paid.Reader(self.root).read(path)
            original = scope.held[path]
            def inspect(root, selection, *, recipe=None):
                self.assertIs(inputs.planning_paths._current(), scope)
                self.assertEqual(scope.held[path], original)
                self.assertEqual(selection, selected)
                return real(root, selection, recipe=recipe)
            with patch.object(scope, "_read_stream", wraps=scope._read_stream) as streams:
                with patch.object(capsule, "_observation_summary", side_effect=inspect):
                    observed = self.consume()
            self.assertNotIn(path, [call.args[0] for call in streams.call_args_list])
            self.assertEqual(observed, self.fixture.data)
            self.assertEqual(inputs.read_file(path)[1],
                {key:paid_ref[key] for key in ("bytes", "sha256")})
            self.assertFalse(scope.closed)
            with self.assertRaises(OSError):
                path.write_bytes(b"changed")
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})
        self.assertIsNone(inputs.planning_paths._current())

    @unittest.skipUnless(os.name == "nt", "actual current reconstruction lifetime")
    def test_context_boundary_retains_through_final_check_and_closes_on_error(self):
        selected = capsule.plan(self.root, binding_value=self.fixture.binding,
            build_kind="LEAN_FILE", target=self.row["validated_target"],
            source_fingerprint=self.row["source_fingerprint"])
        path = next(path for path in selected["paths"] if path.suffix == ".olean")
        scopes = []
        failure = [False]
        def reconstruct(*args, **kwargs):
            scope = inputs.planning_paths._current()
            scopes.append(scope)
            self.assertIsNotNone(scope)
            paid.Reader(self.root).read(path)
            observed = self.consume()
            self.assertIs(inputs.planning_paths._current(), scope)
            self.assertIn(path, scope.held)
            with self.assertRaises(OSError):
                path.unlink()
            if failure[0]:
                raise ValueError("fixture final validation failure")
            return observed
        with patch.object(lineage, "_reconstruct_in_scope", side_effect=reconstruct):
            self.assertEqual(lineage.reconstruct_context(self.root, {}, {}), self.fixture.data)
            self.assertTrue(scopes[-1].closed)
            failure[0] = True
            with self.assertRaisesRegex(ValueError, "fixture final validation failure"):
                lineage.reconstruct_context(self.root, {}, {})
        self.assertEqual(len(scopes), 2)
        self.assertIsNot(scopes[0], scopes[1])
        self.assertTrue(all(scope.closed and not scope.held for scope in scopes))
        self.assertIsNone(inputs.planning_paths._current())
        path.write_bytes(path.read_bytes())

    @unittest.skipUnless(os.name == "nt", "actual independent public and native plans")
    def test_public_plan_and_native_selection_stay_fresh_inside_current_context(self):
        original = capsule._plan
        observed = []
        def inspect(*args, **kwargs):
            scope = inputs.planning_paths._current()
            observed.append(scope)
            self.assertFalse(scope.content_references)
            return original(*args, **kwargs)
        with inputs.planning_paths._planning_scope() as outer:
            inputs.read_file(self.root / self.row["validated_target"])
            with patch.object(capsule, "_plan", side_effect=inspect):
                capsule.plan(self.root, binding_value=self.fixture.binding,
                    build_kind="LEAN_FILE", target=self.row["validated_target"],
                    source_fingerprint=self.row["source_fingerprint"])
                with capsule._native_plan(self.root, binding_value=self.fixture.binding,
                    build_kind="LEAN_FILE", target=self.row["validated_target"],
                    source_fingerprint=self.row["source_fingerprint"]) as (_, native):
                    self.assertIsNot(native, outer)
                    self.assertIs(native, observed[-1])
            self.assertIs(inputs.planning_paths._current(), outer)
            self.assertFalse(outer.closed)
        self.assertEqual(len(observed), 2)
        self.assertTrue(all(scope is not outer and scope.closed for scope in observed))
        self.assertIsNot(observed[0], observed[1])
