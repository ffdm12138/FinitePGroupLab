"""Static reader identity and original-fact/current-qualification boundaries.

These tests use private source fixtures and small dictionaries. They start no
native process, operate no shared ledger, and grant no mathematical authority.
"""
from copy import deepcopy
import hashlib
from importlib.machinery import ModuleSpec
from pathlib import Path
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

import build_runner
import failed_native_artifact_receipt_r12 as refused
import legacy_native_evidence as legacy
import native_parent_catalog as catalog
import native_task_evidence as task_evidence
import prior_native_input_qualification_r123 as prior_policy
import scoped_leaf_producer_r12 as native
import scoped_native_runtime as runtime


FIXTURE_SOURCE = b"""from contextlib import contextmanager
LIMIT = 16

class Reader:
    def read(self, *, limit=LIMIT):
        return limit

    @contextmanager
    def held(self):
        yield self.read()

def parse(value, enabled=True):
    return value if enabled else None
"""


class StaticOwnerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="static-reader-")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name).resolve() / "private_reader.py"
        self.path.write_bytes(FIXTURE_SOURCE)
        self.module = ModuleType("private_reader")
        self.module.__file__ = str(self.path)
        self.module.__spec__ = ModuleSpec("private_reader", None, origin=str(self.path))
        exec(compile(FIXTURE_SOURCE, str(self.path), "exec"), vars(self.module))
        self.digest = hashlib.sha256(FIXTURE_SOURCE).hexdigest()

    def verify(self):
        runtime.require_reader_implementation(
            self.module, self.path, FIXTURE_SOURCE, self.digest)

    def test_actual_static_providers_share_one_state_without_a_loader_flag(self):
        binding = build_runner._r126_broker_binding()
        producer = binding.producer()
        self.assertIs(producer._paid_batch_provider(), binding.base)
        self.assertIs(producer._recorded_native_publication, native._recorded_native_publication)
        self.assertIs(task_evidence._prior_native_policy(), prior_policy)
        root = Path(build_runner.__file__).resolve().parents[2]
        self.assertIs(catalog.refused_reader(root), refused)
        self.assertEqual(catalog.late_reader(root).__name__, "late_native_publication_r12")
        self.assertIs(build_runner.self0_provider._self0_api(root),
                      build_runner.self0_provider)
        with patch.object(binding.base, "_broker_loaded_sha256", "forged", create=True):
            self.assertIs(build_runner._r126_broker_binding(), binding)

    def test_real_methods_defaults_and_standard_context_wrapper_are_accepted(self):
        self.verify()
        with self.module.Reader().held() as value:
            self.assertEqual(value, 16)
        self.assertEqual(self.module.parse("original"), "original")

    def test_changed_loaded_method_is_rejected_with_unchanged_source(self):
        with patch.object(self.module.Reader, "read", lambda self, **kw: 99):
            with self.assertRaisesRegex(ValueError, "LOADED_CODE"):
                self.verify()

    def test_context_wrapper_cannot_claim_a_different_wrapped_function(self):
        with patch.object(self.module.Reader.held, "__wrapped__", self.module.parse):
            with self.assertRaisesRegex(ValueError, "DECORATOR"):
                self.verify()

    def test_changed_default_is_rejected_with_identical_function_code(self):
        with patch.object(self.module.parse, "__defaults__", (False,)):
            with self.assertRaisesRegex(ValueError, "DEFAULTS"):
                self.verify()

    def test_source_and_module_origin_are_independent_required_bindings(self):
        with self.assertRaisesRegex(ValueError, "SOURCE"):
            runtime.require_reader_implementation(
                self.module, self.path, FIXTURE_SOURCE + b"\n", self.digest)
        self.module.__spec__.origin = str(self.path.with_name("other_reader.py"))
        with self.assertRaisesRegex(ValueError, "ORIGIN"):
            self.verify()


class RefusedReceiptCurrentConsumption(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.row = {"state": "FAILED", "build_id": refused.BID,
                    "validated_target": refused.TARGET}
        self.expected = {"build_id": refused.BID,
                         "output": {"path": ".lake/build/lib/lean/Fixture.olean",
                                    "sha256": "a" * 64, "bytes": 13}}
        observation = {"current": True, "binding": self.expected["output"],
                       "before": {"path": ".coord/build_exit/original.before.json",
                                  "sha256": "b" * 64, "bytes": 20}}
        self.recorded = {
            "module_artifact_observation": observation,
            "original_wait": {"path": ".coord/build_exit/original.wait.json",
                              "sha256": "c" * 64, "bytes": 17},
            "resource_observation": {"binding": {"sha256": "d" * 64}},
            "controller": {"sha256": "e" * 64},
            "metadata_path": ".coord/build_exit/original.metadata.json",
        }
        self.facts = {
            "summary": {"build_id": refused.BID, "mathematical_acceptance": False},
            "artifacts": [self.expected["output"]],
            "before": {"source_snapshot": {"sha256": "f" * 64}},
            "controller_inputs_current": False,
            "original_interval": {"job": {"build_id": refused.BID}},
            "recorded_terminal": deepcopy(self.recorded),
        }
        self.current = deepcopy(self.recorded)
        self.current.update(terminal=True, child_returncode=0,
                            resource_quiescence_qualified=True, inputs_current=False)
        self.reader = ModuleType("private_refused_receipt")
        self.reader.read = lambda *args: deepcopy(self.facts)
        owner_patch = patch.object(native, "_received_original_reader", return_value=self.reader)
        qualifier_patch = patch.object(native, "_qualify_native_interval", return_value=self.current)
        self.owner = owner_patch.start()
        self.qualifier = qualifier_patch.start()
        self.addCleanup(owner_patch.stop)
        self.addCleanup(qualifier_patch.stop)

    def consume(self):
        return native._recorded_native_publication(
            self.root, object(), self.row, refused.MODULE, self.expected)

    def test_exact_original_data_is_consumed_only_after_current_domain_check(self):
        with patch.object(self.reader, "read", side_effect=[
                deepcopy(self.facts), deepcopy(self.facts)]) as read:
            result = self.consume()
        self.assertEqual(read.call_count, 2)
        self.qualifier.assert_called_once_with(
            self.root, self.row, self.facts["original_interval"])
        self.assertEqual(set(result), {"summary", "artifacts", "before",
                                       "controller_inputs_current"})
        self.assertIs(result["controller_inputs_current"], False)
        self.assertIs(result["summary"]["mathematical_acceptance"], False)

    def test_paid_original_receipt_cannot_accept_stale_current_math(self):
        self.current["module_artifact_observation"]["current"] = False
        with self.assertRaisesRegex(ValueError, "REFUSED_ORIGINAL_CURRENT_BINDING"):
            self.consume()

    def test_positive_current_flag_cannot_substitute_a_different_original_wait(self):
        self.current["original_wait"] = {"path": "different.wait.json",
                                         "sha256": "c" * 64, "bytes": 17}
        with self.assertRaisesRegex(ValueError, "REFUSED_ORIGINAL_CURRENT_BINDING"):
            self.consume()

    def test_receipt_change_during_domain_read_is_rejected(self):
        changed = deepcopy(self.facts)
        changed["summary"]["build_id"] = "another-original-build"
        with patch.object(self.reader, "read", side_effect=[self.facts, changed]):
            with self.assertRaisesRegex(ValueError, "RECEIPT_CHANGED_DURING_DOMAIN_READ"):
                self.consume()

    def test_a_receipt_flag_never_bypasses_the_real_current_entry(self):
        self.facts["controller_inputs_current"] = True
        self.qualifier.side_effect = ValueError("DOMAIN_REFUSED")
        with self.assertRaisesRegex(ValueError, "DOMAIN_REFUSED"):
            self.consume()
        self.qualifier.assert_called_once()


class OriginalObservationIsNotCurrentAuthority(unittest.TestCase):
    def test_original_phase_never_upgrades_recorded_current_flag(self):
        original = {
            "root": Path(__file__).resolve().parents[2],
            "metadata": {"errors": []},
            "metadata_ref": {"path": ".coord/build_exit/original.metadata.json"},
            "inputs": [], "is_module": True, "pid": 137, "actual": 0,
            "wait_ref": {"sha256": "a" * 64},
            "controller": {"errors": [], "state": "WAITED"},
            "controller_ref": {"sha256": "b" * 64},
            "resource_observation": {"binding": {"sha256": "c" * 64}},
            "canonical_runner_rc": 0, "checked_refs": [],
        }
        recorded = {"current": True, "binding": {"sha256": "d" * 64}}
        result = legacy.original_observation(original, module_observation=recorded)
        self.assertIs(result["terminal"], True)
        self.assertEqual(result["module_artifact_observation"], recorded)
        self.assertIs(result["inputs_current"], False)
        self.assertEqual(result["current_input_observations"], [])


if __name__ == "__main__":
    unittest.main()
