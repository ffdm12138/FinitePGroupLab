"""Wire-owner compatibility and isolation tests; no native or math authority."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import lineage_evidence as lineage
import bounded_inspection_source as source

import bounded_inspection_contract as contract
import theorem_tree as reader


LIMITS = dict(max_declarations=64, max_expression_nodes=2000000,
              max_type_nodes=100000, max_type_depth=256,
              max_record_bytes=1048576, max_batch_bytes=8388608,
              max_dependencies=20000, pp_steps=200000, recursion_depth=1024)


class BoundedInspectionContractTests(unittest.TestCase):
    def test_import_has_no_observation_parser_or_execution_dependency(self):
        code = (
            "import sys,json; before=set(sys.modules); "
            "import bounded_inspection_contract as c; "
            "print(json.dumps(sorted(set(sys.modules)-before)))"
        )
        environment = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent))
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code],
                                    cwd=directory, env=environment,
                                    capture_output=True, text=True, check=True)
        loaded = set(json.loads(result.stdout))
        self.assertIn("bounded_inspection_contract", loaded)
        self.assertFalse(loaded.intersection({
            "theorem_tree", "bounded_metadata", "certification_negative_inputs",
            "build_input_manifest", "metadata_observer_inputs", "builds",
            "build_runner", "owned_native_evidence", "store", "sqlite3",
        }))

    def test_old_public_names_are_the_same_objects_and_exception_type(self):
        for name in ("InspectionError", "LIMIT_KEYS", "need", "canonical", "digest", "limits_checked"):
            with self.subTest(name=name):
                self.assertIs(getattr(reader, name), getattr(contract, name))
        with self.assertRaisesRegex(reader.InspectionError, "EXACT_OLD_REASON"):
            contract.need(False, "EXACT_OLD_REASON")

    def test_canonical_bytes_and_digest_match_the_original_wire(self):
        value = {"β": ["π", True, None, 3], "a": {"z": 0}}
        self.assertEqual(contract.canonical(value).hex(),
                         "7b2261223a7b227a223a307d2c22ceb2223a5b22cf80222c747275652c6e756c6c2c335d7d")
        self.assertEqual(contract.digest(value),
                         "fbed3329f12586e1be8bb3e9736f7ee2f96b2e8d103eec83154ad8d399c1eca8")
        for value in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(nonfinite=str(value)), self.assertRaises(ValueError):
                contract.canonical({"x": value})

    def test_limit_shape_type_and_byte_budget_refusals_are_preserved(self):
        invalid = [
            ([], "EXPLICIT_LIMITS_REQUIRED"),
            ({k: v for k, v in LIMITS.items() if k != "max_type_depth"}, "EXPLICIT_LIMITS_REQUIRED"),
            ({**LIMITS, "unexpected": 1}, "EXPLICIT_LIMITS_REQUIRED"),
            ({**LIMITS, "max_type_depth": True}, "POSITIVE_INTEGER_LIMITS"),
            ({**LIMITS, "max_type_depth": 0}, "POSITIVE_INTEGER_LIMITS"),
            ({**LIMITS, "max_type_depth": -1}, "POSITIVE_INTEGER_LIMITS"),
            ({**LIMITS, "max_type_depth": 1.0}, "POSITIVE_INTEGER_LIMITS"),
            ({**LIMITS, "max_record_bytes": LIMITS["max_batch_bytes"] + 1}, "RECORD_EXCEEDS_BATCH"),
        ]
        for value, reason in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(reader.InspectionError, reason):
                contract.limits_checked(value)

    def test_valid_limits_return_a_copy_without_changing_signed_input_order(self):
        original = dict(LIMITS)
        checked = contract.limits_checked(original)
        self.assertEqual(list(checked.items()), list(original.items()))
        self.assertIsNot(checked, original)
        checked["max_type_depth"] = 1
        self.assertEqual(original, LIMITS)

    def test_existing_consumer_refusals_raise_the_shared_contract_error(self):
        for raw, reason in (("{\"a\":1,\"a\":2}", "DUPLICATE_JSON_KEY:a"),
                            ("{\"a\":NaN}", "NONFINITE_JSON")):
            with self.subTest(raw=raw), self.assertRaisesRegex(contract.InspectionError, reason):
                reader.strict_json(raw)
        with self.assertRaisesRegex(contract.InspectionError, "EXPR_DAG_SCHEMA"):
            reader.validate_expr({"codec": "pretend"}, LIMITS)

    def test_existing_inspector_renderer_bytes_match_the_original_template(self):
        template = Path(reader.__file__).with_name("bounded_inspector.lean").read_text(encoding="utf-8")
        rendered = reader.render_inspector(template, exports=["FPG.Target.π"],
                                           scope=["FinitePGroups.IF"], limits=LIMITS).encode("utf-8")
        self.assertEqual(len(rendered), 13035)
        self.assertEqual(hashlib.sha256(rendered).hexdigest(),
                         "2836ed0b77c07005a1d2adf123bb0d7607f92930558f543026dd4d1428a7c8f7")




class StaticSignedInspectionTests(unittest.TestCase):
    """Signed-selection preconditions are mocked; real static owners are checked."""

    TEMPLATE = "__IMPORTS__\n__EXPORTS__\n__SCOPE__\n__MAX_DECLARATIONS__\n"
    ASCII = 'import A\n#["A.foo".toName]\n#["A".toName]\n64\n'

    def specification(self):
        return {
            "renderer": {"path": "tools/coordinator/theorem_tree.py", "bytes": 27645,
                         "sha256": "41fc01006862ab51a35ee7ffd3ab271be1b07679b52c69accfbb3b6bea794edb"},
            "limits": dict(LIMITS), "rendering_limit_order": list(LIMITS),
        }

    def render(self, specification=None, *, registered=True, exports=None):
        return lineage._render_inspection_source(
            Path(__file__).resolve().parents[2], {}, specification or self.specification(),
            {"signed_fixture": True} if registered else None,
            self.TEMPLATE, ["A.foo"] if exports is None else exports, ["A"])

    def test_static_signed_ascii_and_current_unicode_contracts(self):
        with patch.object(lineage, "_registered_inspection") as signed:
            self.assertEqual(self.render(), self.ASCII)
            signed.assert_called_once()
            with self.assertRaisesRegex(contract.InspectionError, "SOURCE_NAME_NOT_PLAIN_FQN"):
                self.render(exports=["A.\u03c0"])
        current = self.specification()
        raw = Path(reader.__file__).read_bytes()
        current["renderer"] = {
            "path": "tools/coordinator/theorem_tree.py", "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        self.assertEqual(self.render(current, registered=False, exports=["A.\u03c0"]),
                         'import A\n#["A.\u03c0".toName]\n#["A".toName]\n64\n')

    def test_signed_authority_and_archive_failure_precede_current_owner_use(self):
        with patch.object(lineage, "_registered_inspection",
                          side_effect=lineage.BasisError("SIGNED_SELECTION_REFUSED")):
            with patch.object(lineage.io, "read_ref",
                              side_effect=AssertionError("read before signature")):
                with self.assertRaisesRegex(lineage.BasisError, "SIGNED_SELECTION_REFUSED"):
                    self.render()
        with patch.object(lineage, "_registered_inspection"):
            with patch.object(lineage.io, "read_ref",
                              side_effect=lineage.BasisError("ARCHIVE_SOURCE_CHANGED")) as read:
                with patch.object(lineage, "_checked_inspection_implementations",
                                  side_effect=AssertionError("current owner before archive")):
                    with self.assertRaisesRegex(lineage.BasisError, "ARCHIVE_SOURCE_CHANGED"):
                        self.render()
                ref = read.call_args.args[1]
                self.assertEqual(ref, {
                    "path": lineage.MAIN + "p02_replay_compat_support01/unicode_install01/before01/theorem_tree.py",
                    "bytes": 27645,
                    "sha256": "41fc01006862ab51a35ee7ffd3ab271be1b07679b52c69accfbb3b6bea794edb",
                })

    def test_signed_parser_requires_real_loaded_implementation(self):
        def substituted(*args, **kwargs):
            return {}
        with patch.object(lineage, "_registered_inspection"):
            with patch.object(reader, "parse_output", substituted):
                with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_LOADED_CODE"):
                    self.render()

    def test_signed_parser_and_renderer_keep_actual_contract_aliases(self):
        def substituted(*args, **kwargs):
            return None
        for module, name, reason in (
            (reader, "need", "INSPECTION_PARSER_CONTRACT_BINDING"),
            (source, "limits_checked", "INSPECTION_RENDER_CONTRACT_BINDING"),
        ):
            with self.subTest(owner=module.__name__, name=name):
                with patch.object(lineage, "_registered_inspection"):
                    with patch.object(module, name, substituted):
                        with self.assertRaisesRegex(lineage.BasisError, reason):
                            self.render()


if __name__ == "__main__":
    unittest.main()
