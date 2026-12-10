"""Six sequential-file-hint tests; real tiny Windows handles, no Lean or authority."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

parser = argparse.ArgumentParser()
parser.add_argument("--implementation-directory", required=True)
parser.add_argument("--test-root", required=True)
parser.add_argument("--report", required=True)
args = parser.parse_args()
implementation = Path(args.implementation_directory).resolve()
test_root = Path(args.test_root).resolve()
report_path = Path(args.report).resolve()
if os.name != "nt" or sys.version_info[:2] != (3, 11):
    raise SystemExit("Requires the approved Windows Python 3.11; no skip-to-PASS.")
expected = {
    "build_input_guards.py": "fb0c2f3c18d60438fc7b6650fa9502adc9057081fea02c262874d41e052d5a13",
    "planning_input_paths.py": "a4821849b88209e49e8bf283b2ea1ca648ba75983b34197d2602d3fabc2d3a35",
}
loaded = {}
for filename, wanted in expected.items():
    path = implementation / filename
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != wanted:
        raise SystemExit("Implementation SHA mismatch: " + filename)
    loaded[filename] = {"path": str(path), "bytes": len(raw), "sha256": digest}
if report_path.exists():
    raise SystemExit("Report already exists; preserve the previous result.")
test_root.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(implementation))
import build_input_guards as guards
import planning_input_paths as planning
from test_native_planning_handle_adoption import WindowsNativePlanningAdoptionTests as Existing
for module in (guards, planning):
    if Path(module.__file__).resolve() != implementation / (module.__name__ + ".py"):
        raise SystemExit("Wrong loaded module origin: " + module.__name__)


class SequentialFileHintTests(Existing):
    def setUp(self):
        env = patch.dict(os.environ, {"R11_TEST_TMP_ROOT": str(test_root)})
        env.start()
        self.addCleanup(env.stop)
        temporary = patch.object(tempfile, "tempdir", str(test_root))
        temporary.start()
        self.addCleanup(temporary.stop)
        super().setUp()
        self.assertTrue(self.root.resolve().is_relative_to(test_root))
        self.hint_observations = []
        self.direct_path = self.folder / "sequential-hint-direct-control.bin"
        data = b"Private direct input; not a native proof receipt.\n"
        self.direct_path.write_bytes(data)
        self.direct_ref = {
            "path": self.direct_path.relative_to(self.root).as_posix(),
            "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        }
        self.references.append(self.direct_ref)

    @contextmanager
    def actual_native_calls(self):
        # Extend the existing real recorder; do not replace open/hash/identity rules.
        with super().actual_native_calls() as actual:
            actual["flags"] = []
            actual["borrowed"] = []
            initialize = guards.native_files.WindowsFile.__init__
            native_file = planning._PathScope._native_file

            def initialized(native):
                initialize(native)
                original = native.open

                def opened(name, access, sharing, security, creation, flags, template):
                    handle = original(name, access, sharing, security, creation, flags, template)
                    actual["flags"].append((handle, Path(name), access, sharing, creation, flags))
                    return handle
                native.open = opened

            def borrowed(scope, path):
                handle = native_file(scope, path)
                actual["borrowed"].append((Path(path), handle))
                return handle

            with patch.object(guards.native_files.WindowsFile, "__init__", initialized), \
                    patch.object(planning._PathScope, "_native_file", borrowed):
                try:
                    yield actual
                finally:
                    self.hint_observations.append(actual)

    def assert_flags(self, actual):
        files = [row for row in actual["flags"] if row[2] == 0x80000000]
        directories = [row for row in actual["flags"] if row[2] == 0x81]
        self.assertTrue(files)
        self.assertTrue(directories)
        self.assertEqual(len(files) + len(directories), len(actual["flags"]))
        for _handle, _path, access, sharing, creation, flags in files:
            self.assertEqual((access, sharing, creation, flags), (0x80000000, 1, 3, 0x08200000))
        for _handle, _path, access, sharing, creation, flags in directories:
            self.assertEqual((access, sharing, creation, flags), (0x81, 3, 3, 0x02200000))

    def test_direct_file_hint_and_complete_hash(self):
        with self.actual_native_calls() as actual:
            with self.guard():
                opened = [row for row in actual["flags"] if row[1] == self.direct_path]
                self.assertEqual(len(opened), 1)
                self.assertIn((self.direct_path, None), actual["borrowed"])
                self.assertEqual(actual["hashes"].count(
                    (self.direct_ref["bytes"], self.direct_ref["sha256"])), 1)
                self.assertEqual(actual["closes"][opened[0][0]], 0)
            self.assertEqual(actual["closes"][opened[0][0]], 1)
            self.assert_flags(actual)

    def test_borrowed_files_keep_the_original_sequential_handle(self):
        retained = []
        with self.actual_native_calls() as actual:
            with self.guard(retained):
                borrowed = [(path, handle) for path, handle in actual["borrowed"] if handle is not None]
                self.assertTrue(borrowed)
                held = {path: handle for handle, path, directory in retained[0].handles if not directory}
                for path, handle in borrowed:
                    opens = [row for row in actual["flags"] if row[1] == path and row[2] == 0x80000000]
                    self.assertEqual(len(opens), 1)
                    self.assertEqual(opens[0][0], handle)
                    self.assertEqual(held[path], handle)
                    self.assertEqual(actual["closes"][handle], 0)
            self.assertTrue(all(actual["closes"][handle] == 1 for _, handle in borrowed))
            self.assert_flags(actual)

    def test_directory_flags_and_file_sharing_remain_exact(self):
        with self.actual_native_calls() as actual:
            with self.guard():
                self.assert_flags(actual)
                self.assertTrue(any(handle is not None for _, handle in actual["borrowed"]))
                self.assertIn((self.direct_path, None), actual["borrowed"])

    def test_wrong_complete_sha_still_refuses_and_closes(self):
        super().test_changed_same_size_bytes_cannot_be_authorized_by_the_planning_cache()
        self.assert_flags(self.hint_observations[-1])

    def test_final_identity_failure_still_refuses_and_closes(self):
        super().test_final_identity_error_releases_every_owned_original_without_double_close()
        self.assert_flags(self.hint_observations[-1])

    def test_duplicate_keeps_direct_and_borrowed_write_delete_denied(self):
        retained, continuation = [], None
        source = self.root / self.source_ref["path"]
        with self.actual_native_calls() as actual:
            try:
                with self.guard(retained):
                    continuation = retained[0].duplicate()
                    original = {h for h, _, _ in retained[0].handles}
                    copied = {h for h, _, _ in continuation.handles}
                    self.assertTrue(original.isdisjoint(copied))
                self.assertTrue(all(actual["closes"][h] == 1 for h in original))
                for path in (source, self.direct_path):
                    with self.assertRaises(OSError):
                        path.write_bytes(b"must be denied")
                    with self.assertRaises(OSError):
                        path.unlink()
                self.assertTrue(all(actual["closes"][h] == 0 for h in copied))
                continuation.close()
                self.assertTrue(all(actual["closes"][h] == 1 for h in copied))
                for path in (source, self.direct_path):
                    path.write_bytes(path.read_bytes())
            finally:
                if continuation is not None:
                    continuation.close()
            self.assert_flags(actual)


names = [
    "test_direct_file_hint_and_complete_hash",
    "test_borrowed_files_keep_the_original_sequential_handle",
    "test_directory_flags_and_file_sharing_remain_exact",
    "test_wrong_complete_sha_still_refuses_and_closes",
    "test_final_identity_failure_still_refuses_and_closes",
    "test_duplicate_keeps_direct_and_borrowed_write_delete_denied",
]
before_environment = os.environ.get("R11_TEST_TMP_ROOT")
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2).run(
    unittest.TestSuite(SequentialFileHintTests(name) for name in names))
restored = os.environ.get("R11_TEST_TMP_ROOT") == before_environment
report = {
    "kind": "sequential_file_hint_unit_test_report", "python": sys.version,
    "tests": names, "tests_run": result.testsRun,
    "failures": [str(test) for test, _ in result.failures],
    "errors": [str(test) for test, _ in result.errors],
    "skipped": [str(test) for test, _ in result.skipped],
    "environment_restored": restored, "loaded_implementation": loaded,
    "elapsed_seconds": time.monotonic() - started,
    "native_lean_run": False, "mathematical_credit": False,
    "physical_memory_effect": "UNKNOWN_NOT_TESTED",
}
passed = result.wasSuccessful() and result.testsRun == 6 and not result.skipped and restored
report["status"] = "PASS" if passed else "FAIL"
raw_report = (json.dumps(report, indent=2) + "\n").encode("utf-8")
with report_path.open("xb") as stream:
    stream.write(raw_report)
print(json.dumps({"status": report["status"], "tests_run": result.testsRun,
    "report_path": str(report_path), "report_sha256": hashlib.sha256(raw_report).hexdigest(),
    "loaded_implementation": loaded, "environment_restored": restored}, sort_keys=True))
raise SystemExit(0 if passed else 1)
