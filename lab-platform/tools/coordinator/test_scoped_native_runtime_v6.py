"""Synthetic V6 catalogue tests: no database, native launch, or mathematical credit."""
import copy
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import scoped_native_runtime as runtime


FROZEN = {
    "V2_PINS": "a988f79bde2c6d52402d2097e880e80f4fbf8831d3fe25f8f275f8c83944d943",
    "V3_PINS": "975d32fe2e5dc549aafde360a5a700920bf700a84bde03fd2538f60be2dc759e",
    "V4_PINS": "2fdfd3c0bba11876f8375a4512c7254f9f2e88c439d06d39ab70c45b6b389588",
    "V5_PINS": "00764934421536b562fb7ac73757d8a068fd67b671b507c0d4184e156910d0c4",
    "HISTORICAL_RECEIPT_PINS": "ffc95a93ffd9272187b156ed0f42acb1cc03a0e42fcf87d2c9f85a8f2da9163c",
    "V2_INPUTS": "d2b12a1d1a6762fe6a167fb95a590fc68ae56cf6b6dbc086a51f85f7db1c4890",
    "V3_INPUTS": "8bcac1e502922da9df9a6647dd70301ab697bc0cd3285c4e63954e9e99afc4de",
    "V4_INPUTS": "be5a9f25c46e571b2f56acffc205ec4c4d9e5e90149a60b16c46b1efba47b4c9",
    "V5_INPUTS": "9fc30143a5739e57226b15c2b7a3952dcd01cbaba2fc0c76c532182b6e36101a",
    "GROUPS": "dd4df81a37288f796f8fa0024449f32441153cbbf82e1e3cf5685ad1d47f7271",
}
OWNER_PATHS = tuple(path for path in runtime.V5_INPUTS if path not in runtime.V4_INPUTS)
BROKER_PATHS = tuple("tools/coordinator/" + name for name in (
    "scoped_leaf_producer_r126.py", "paid_batch_binding_r126.py",
    "bounded_paid_input_batch_r126.py", "science_native_grant_r131.py"))
EXECUTION_PATH = "tools/coordinator/scoped_native_execution.py"


def refs(paths, generation):
    rows = []
    for path in paths:
        try:
            digest = runtime.pin(Path(path).name, generation=generation)
        except KeyError:
            digest = "0" * 64  # The selector grants no authority for other inputs.
        rows.append({"path": path, "bytes": 17, "sha256": digest})
    return rows


def vector(generation, *, broker=False):
    paths = {
        runtime.HISTORICAL_GENERATION: runtime.V2_INPUTS,
        runtime.V3_GENERATION: runtime.V3_INPUTS,
        runtime.V4_GENERATION: runtime.V4_INPUTS,
        runtime.V5_GENERATION: runtime.V5_INPUTS,
        runtime.GENERATION: runtime.CURRENT_INPUTS,
    }[generation]
    result = refs(paths, generation)
    if broker:
        result.extend(refs(BROKER_PATHS, generation))
    return result


class RuntimeV6GenerationTests(unittest.TestCase):
    def reject(self, rows):
        with self.assertRaises(ValueError):
            runtime.recorded_generation(rows)

    def test_frozen_generations_keep_every_original_literal(self):
        for name, digest in FROZEN.items():
            with self.subTest(name=name):
                raw = json.dumps(getattr(runtime, name), sort_keys=True,
                                 separators=(",", ":")).encode()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_v6_is_distinct_and_does_not_alias_mutable_v5_pins(self):
        self.assertEqual(runtime.GENERATION, "SCOPED_NATIVE_RUNTIME_V6")
        self.assertEqual(runtime.V5_GENERATION, "SCOPED_NATIVE_RUNTIME_V5")
        self.assertIsNot(runtime.CURRENT_PINS, runtime.V5_PINS)
        self.assertEqual(set(runtime.CURRENT_PINS), set(runtime.V5_PINS))
        self.assertEqual(sum(runtime.CURRENT_PINS[k] != runtime.V5_PINS[k]
                             for k in runtime.CURRENT_PINS), 19)
        old = runtime.pin("native_paid_map", generation=runtime.V5_GENERATION)
        with patch.dict(runtime.CURRENT_PINS, {"native_paid_map.py": "f" * 64}):
            self.assertEqual(runtime.pin("native_paid_map", generation=runtime.V5_GENERATION), old)

    def test_old_generation_selection_and_no_runtime_stay_unchanged(self):
        self.assertIsNone(runtime.recorded_generation([{"path": "unrelated"}]))
        for generation in (runtime.HISTORICAL_GENERATION, runtime.V3_GENERATION,
                           runtime.V4_GENERATION):
            with self.subTest(generation=generation):
                self.assertEqual(runtime.recorded_generation(vector(generation)), generation)
        self.assertEqual(runtime.recorded_generation(vector(runtime.V4_GENERATION, broker=True)),
                         runtime.V4_GENERATION)

    def test_exact_old_v5_tuple_remains_v5_with_or_without_broker(self):
        for broker in (False, True):
            with self.subTest(broker=broker):
                rows = vector(runtime.V5_GENERATION, broker=broker)
                self.assertEqual(runtime.recorded_generation(rows), runtime.V5_GENERATION)
                self.assertIs(runtime._current_owner_sources(rows), True)

    def test_exact_v6_tuple_with_or_without_broker(self):
        for broker in (False, True):
            with self.subTest(broker=broker):
                rows = vector(runtime.GENERATION, broker=broker)
                self.assertEqual(runtime.recorded_generation(rows), runtime.GENERATION)
                self.assertIs(runtime._current_owner_sources(rows), True)
        self.assertIs(runtime._current_owner_sources(vector(runtime.V4_GENERATION)), False)

    def test_historical_input_vectors_and_helper_position_remain_exact(self):
        for generation, expected in (
                (runtime.HISTORICAL_GENERATION, runtime.V2_INPUTS),
                (runtime.V3_GENERATION, runtime.V3_INPUTS),
                (runtime.V4_GENERATION, runtime.V4_INPUTS),
                (runtime.V5_GENERATION, runtime.V5_INPUTS),
                (runtime.GENERATION, runtime.CURRENT_INPUTS)):
            with self.subTest(generation=generation):
                self.assertEqual(runtime.current_inputs(("subject.py", "helper.py"),
                                 generation=generation), ("subject.py", *expected, "helper.py"))
                once = runtime.current_inputs(("subject.py", "helper.py"), generation=generation)
                self.assertEqual(runtime.current_inputs(once, generation=generation), once)

    def test_real_legacy_vector_branch_keeps_v5_between_v4_and_v6(self):
        # Exercise the actual small vector-selection block, without a native job
        # or permission to turn a synthetic receipt into production evidence.
        source = Path(runtime.__file__).with_name("legacy_native_evidence.py").read_text(encoding="utf-8")
        start = source.index("        generation = runtime_sources.recorded_generation(inputs)\n")
        end = source.index("    if not is_module:", start)
        block = compile(textwrap.dedent(source[start:end]), "<legacy-vector-branch>", "exec")
        for generation in (runtime.V4_GENERATION, runtime.V5_GENERATION, runtime.GENERATION):
            expected = [ref["path"] for ref in vector(generation)]
            wire = SimpleNamespace(recorded_current_inputs=lambda *args, **kw:
                                   [ref["path"] for ref in vector(kw["generation"])])
            namespace = {"runtime_sources": runtime, "wire": wire,
                         "inputs": vector(generation), "vectors": [],
                         "job": {"build_kind": "SYNTHETIC", "validated_target": "Synthetic.Leaf"},
                         "named_r126": False, "modern_self0": False,
                         "source_relative": "tests/synthetic_source.py"}
            with self.subTest(generation=generation):
                exec(block, namespace)
                self.assertEqual(namespace["vectors"], [[*expected, "tests/synthetic_source.py"]])

    def test_unknown_generation_and_invalid_recorded_vector_rejected(self):
        for call in (lambda: runtime.pin("native_paid_map", generation="V-NOT-APPROVED"),
                     lambda: runtime.group("R126", generation="V-NOT-APPROVED"),
                     lambda: runtime.broker_modules(generation="V-NOT-APPROVED"),
                     lambda: runtime.current_inputs(("helper.py",), generation="V-NOT-APPROVED"),
                     lambda: runtime.current_inputs([]), lambda: runtime.current_inputs(())):
            with self.subTest(call=call), self.assertRaises(ValueError):
                call()

    def test_every_proper_v5_v6_owner_splice_is_rejected(self):
        for mask in range(1, 15):
            rows = vector(runtime.GENERATION)
            for index, path in enumerate(OWNER_PATHS):
                if mask & (1 << index):
                    next(row for row in rows if row["path"] == path)["sha256"] = \
                        runtime.pin(Path(path).name, generation=runtime.V5_GENERATION)
            with self.subTest(mask=mask):
                self.reject(rows)

    def test_missing_duplicate_and_reordered_owner_tuple_rejected(self):
        original = vector(runtime.GENERATION)
        for path in OWNER_PATHS:
            with self.subTest(missing=path):
                self.reject([row for row in original if row["path"] != path])
            with self.subTest(duplicate=path):
                self.reject(original + [next(row for row in original if row["path"] == path)])
        prefix = [row for row in original if row["path"] not in OWNER_PATHS]
        for permutation in itertools.permutations(OWNER_PATHS):
            if permutation != OWNER_PATHS:
                with self.subTest(permutation=permutation):
                    self.reject(prefix + refs(permutation, runtime.GENERATION))

    def test_malformed_owner_refs_rejected(self):
        for mutation in ({"bytes": 0}, {"bytes": -1}, {"bytes": True},
                         {"sha256": "x" * 64}, {"sha256": None}, {"extra": "field"}):
            rows = vector(runtime.GENERATION)
            next(row for row in rows if row["path"] == OWNER_PATHS[0]).update(mutation)
            with self.subTest(mutation=mutation):
                self.reject(rows)

    def test_owner_tuple_requires_complete_legacy_generation_prefix(self):
        for missing in (runtime.V3_INPUTS[0], runtime.V3_INPUTS[-1], runtime.V4_INPUTS[-1]):
            with self.subTest(missing=missing):
                self.reject([row for row in vector(runtime.GENERATION) if row["path"] != missing])

    def test_mixed_owner_broker_execution_generations_rejected(self):
        for owner_generation, broker_generation in (
                (runtime.GENERATION, runtime.V4_GENERATION),
                (runtime.V5_GENERATION, runtime.V4_GENERATION),
                (runtime.V4_GENERATION, runtime.GENERATION)):
            rows = vector(owner_generation)
            next(row for row in rows if row["path"] == EXECUTION_PATH)["sha256"] = \
                runtime.pin("scoped_native_execution", generation=broker_generation)
            rows.extend(refs(BROKER_PATHS, broker_generation))
            with self.subTest(owner=owner_generation, broker=broker_generation):
                self.reject(rows)
        rows = vector(runtime.GENERATION, broker=True)
        next(row for row in rows if row["path"] == EXECUTION_PATH)["sha256"] = \
            runtime.pin("scoped_native_execution", generation=runtime.V4_GENERATION)
        self.reject(rows)

    def test_partial_duplicate_reordered_broker_tuple_rejected(self):
        original = vector(runtime.GENERATION, broker=True)
        for path in BROKER_PATHS:
            with self.subTest(missing=path):
                self.reject([row for row in original if row["path"] != path])
            with self.subTest(duplicate=path):
                self.reject(original + [next(row for row in original if row["path"] == path)])
        self.reject(vector(runtime.GENERATION) + refs(tuple(reversed(BROKER_PATHS)), runtime.GENERATION))

    def test_execution_shape_duplicate_and_mutated_digest_rejected(self):
        original = vector(runtime.GENERATION, broker=True)
        self.reject(original + [next(row for row in original if row["path"] == EXECUTION_PATH)])
        for mutation in ({"bytes": True}, {"sha256": "f" * 64}, {"extra": "field"}):
            rows = copy.deepcopy(original)
            next(row for row in rows if row["path"] == EXECUTION_PATH).update(mutation)
            with self.subTest(mutation=mutation):
                self.reject(rows)


class RuntimeV6ReaderBindingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "synthetic_reader.py"
        self.raw = b'''from contextlib import contextmanager
LIMIT = 3
def check(value=LIMIT, *, mode=True):
    return value, mode
class Reader:
    @staticmethod
    def identity(value):
        return value
    @classmethod
    def label(cls):
        return cls.__name__
    @property
    def okay(self):
        return True
@contextmanager
def hold(value):
    yield value
'''
        self.path.write_bytes(self.raw)
        spec = importlib.util.spec_from_file_location("synthetic_runtime_reader", self.path)
        self.module = importlib.util.module_from_spec(spec)
        exec(compile(self.raw, str(self.path), "exec", dont_inherit=True), vars(self.module))
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def verify(self):
        runtime.require_reader_implementation(self.module, self.path, self.raw, self.digest)

    def test_matching_loaded_reader_and_current_pin_are_accepted(self):
        self.verify()
        with patch.dict(runtime.CURRENT_PINS, {self.path.name: self.digest}):
            runtime.require_current_reader(self.module, self.path, self.raw)

    def test_source_bytes_and_origin_must_match(self):
        with self.assertRaisesRegex(ValueError, "SOURCE"):
            runtime.require_reader_implementation(self.module, self.path, self.raw + b"\n", self.digest)
        self.module.__spec__.origin = str(self.path.with_name("other_reader.py"))
        with self.assertRaisesRegex(ValueError, "ORIGIN"):
            self.verify()

    def test_loaded_function_code_cannot_be_substituted(self):
        self.module.check.__code__ = (lambda value=3, *, mode=True: ("forged", mode)).__code__
        with self.assertRaisesRegex(ValueError, "LOADED_CODE"):
            self.verify()

    def test_loaded_defaults_cannot_be_substituted(self):
        self.module.check.__defaults__ = (4,)
        with self.assertRaisesRegex(ValueError, "DEFAULTS"):
            self.verify()

    def test_loaded_constants_cannot_be_substituted(self):
        self.module.LIMIT = 4
        with self.assertRaisesRegex(ValueError, "CONSTANT"):
            self.verify()

    def test_loaded_class_bases_cannot_be_substituted(self):
        self.module.Reader = type("Reader", (dict,), {"__module__": self.module.__name__})
        with self.assertRaisesRegex(ValueError, "CLASS"):
            self.verify()

    def test_contextmanager_wrapper_cannot_be_substituted(self):
        self.module.hold.__wrapped__ = lambda value: value
        with self.assertRaisesRegex(ValueError, "DECORATOR"):
            self.verify()

    def test_current_reader_never_falls_back_to_historical_pin(self):
        with patch.dict(runtime.V5_PINS, {self.path.name: self.digest}), \
                patch.dict(runtime.CURRENT_PINS, {self.path.name: "f" * 64}):
            with self.assertRaisesRegex(ValueError, "SOURCE"):
                runtime.require_current_reader(self.module, self.path, self.raw)
            runtime.require_reader_implementation(self.module, self.path, self.raw,
                runtime.pin(self.path.name, generation=runtime.V5_GENERATION))


if __name__ == "__main__":
    unittest.main()
