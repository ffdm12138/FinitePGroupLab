"""V3 metadata bytes and durable failure paths; no native build or database.

Use the current production writer and complete metadata finalizer. The
unchanged protocol serializer is imported normally; persistence substitutions
patch the actual runner binding and never replace validation or encoding.
All destinations and records are small disposable synthetic fixtures.
"""
from __future__ import annotations

from contextlib import redirect_stderr
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import owned_job_production_protocol as protocol


import build_runner as runner

NS = vars(runner)


class CompactOwnedMetadataTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="owned-metadata-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "build.metadata.json"
        self.limit = NS["OWNED_LEAN_METADATA_MAX_BYTES"]
        self.encode = NS["_owned_lean_metadata_bytes"]

    def value(self):
        references = [{"path": "tools/coordinator/fixture_" + str(i) + ".py",
                       "bytes": i + 1, "sha256": format(i, "064x")}
                      for i in range(51)]
        return {"schema": NS["OWNED_LEAN_METADATA_SCHEMA"],
            "state": "FINISHED", "returncode": 1, "child_returncode": 1,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "errors": [],
            "subject": {"command": ["lean", "群论样例.lean"],
                        "input_files": copy.deepcopy(references)},
            "subject_sha256": "a" * 64, "inputs_after": references,
            "original_wait": {"kind": "ORIGINAL_PROCESS_HANDLE",
                              "exit_code": 1, "returned": True},
            "owned_job": {"resources": {"path": "build.resources.json",
                          "bytes": 22740, "sha256": "b" * 64}},
            "resource_quiescence_qualified": True,
            "metadata_data_observation": {"qualified": False,
                                          "duration_seconds": 0.125},
            "stdout": {"path": "build.stdout", "bytes": 7, "sha256": "c" * 64},
            "stderr": {"path": "build.stderr", "bytes": 0, "sha256": "d" * 64}}

    def save(self, value, path=None):
        return NS["_owned_lean_save"](self.root, path or self.path, value, metadata=True)

    def test_failed_child_full_record_roundtrips_and_cannot_overwrite(self):
        value = self.value()
        before = copy.deepcopy(value)
        reference = self.save(value)
        raw = self.path.read_bytes()
        self.assertEqual(value, before)
        self.assertEqual(json.loads(raw), before)
        self.assertEqual(len(json.loads(raw)["inputs_after"]), 51)
        self.assertEqual(reference, {"path": self.path.name, "bytes": len(raw),
                                    "sha256": hashlib.sha256(raw).hexdigest()})
        self.assertTrue(raw.endswith(b"\n"))
        self.assertLess(len(raw), self.limit)
        with self.assertRaisesRegex(ValueError, "FOREIGN_FILE"):
            self.save({**value, "returncode": 0})
        self.assertEqual(self.path.read_bytes(), raw)

    def test_exact_utf8_plus_lf_limit_is_exclusive_before_persist(self):
        value = {"schema": NS["OWNED_LEAN_METADATA_SCHEMA"], "padding": ""}
        value["padding"] = "x" * (self.limit - 1 - len(self.encode(value)))
        self.save(value)
        self.assertEqual(self.path.stat().st_size, self.limit - 1)
        value["padding"] += "x"
        destination = self.root / "oversized.metadata.json"
        persist = Mock(side_effect=AssertionError("oversize reached persistence"))
        with patch.object(runner, "_ordinary_lean_persist", persist):
            with self.assertRaisesRegex(ValueError,
                    "ENGINEERING_ERROR:METADATA_RECEIPT_TOO_LARGE:30000>=30000"):
                self.save(value, destination)
        persist.assert_not_called()
        self.assertFalse(destination.exists())

    def test_unicode_limit_counts_encoded_bytes_including_final_lf(self):
        value = {"schema": NS["OWNED_LEAN_METADATA_SCHEMA"], "padding": ""}
        remaining = self.limit - len(self.encode(value))
        value["padding"] = "群" * (remaining // 3) + "x" * (remaining % 3)
        text = json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")) + "\n"
        self.assertLess(len(text), self.limit)
        self.assertEqual(len(text.encode("utf-8")), self.limit)
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:METADATA_RECEIPT_TOO_LARGE"):
            self.save(value)
        self.assertFalse(self.path.exists())
        value["padding"] = value["padding"][1:]
        self.save(value)
        self.assertEqual(self.path.stat().st_size, self.limit - 3)
        self.assertEqual(json.loads(self.path.read_bytes()), value)

    def test_bad_schema_and_non_json_values_refuse_before_persist(self):
        values = [[], {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2"}]
        values += [{**self.value(), "bad": bad} for bad in
                   (float("nan"), float("inf"), object(), "\ud800")]
        persist = Mock(side_effect=AssertionError("bad value reached persistence"))
        with patch.object(runner, "_ordinary_lean_persist", persist):
            for value in values:
                with self.subTest(value_type=type(value).__name__):
                    with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:"):
                        self.save(value)
        persist.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_other_protocol_bytes_and_subject_digest_remain_identical(self):
        value = {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2", "x": ["群", 1, False]}
        expected = (json.dumps(value, ensure_ascii=False, sort_keys=True,
                               indent=2, allow_nan=False) + "\n").encode("utf-8")
        reference = NS["_owned_lean_save"](self.root, self.path, value)
        self.assertEqual(protocol.payload(value), expected)
        self.assertEqual(self.path.read_bytes(), expected)
        self.assertEqual(reference["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(NS["_ordinary_lean_digest"](value),
                         hashlib.sha256(expected).hexdigest())

    def test_production_save_branch_reports_engineering_error_and_keeps_child_failure(self):
        value = {**self.value(), "padding": "x" * self.limit}
        for actual, expected in ((0, 2), (1, 1), (None, 2)):
            with self.subTest(actual=actual), redirect_stderr(io.StringIO()) as stderr:
                result = runner._owned_lean_store_metadata(self.root, {"metadata": self.path},
                    value, actual, "", None, None)
                self.assertEqual(result, expected)
                line = stderr.getvalue()
                self.assertLess(len(line.encode("utf-8")), self.limit)
                prefix, raw = line.split("=", 1)
                self.assertEqual(prefix, "OWNED_LEAN_METADATA_EXCEPTION")
                note = json.loads(raw)
                self.assertEqual(note["failure_class"], "ENGINEERING_ERROR")
                self.assertIn("METADATA_RECEIPT_TOO_LARGE", note["message"])
                self.assertNotIn("padding", note["message"])
                self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
