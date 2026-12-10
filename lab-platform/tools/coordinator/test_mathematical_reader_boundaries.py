"""Actual byte, scope-owner and compatibility checks for the reader extraction.

Only private temporary files and a small private SQLite file are used. No Lean,
Main certificate, production database or authentic asset is created or consumed.
"""
from __future__ import annotations

import ast
from contextvars import copy_context
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import arch2_replay_settlement as route
import asset_cumulative_context_r12 as cumulative
import asset_original_frontier_r12 as frontier
import asset_section9_history_r12 as history
import asset_section9_owners_r12 as owners
import asset_semantics_v2 as semantics
from basis_inventory import BasisError
import protected_math_records as records
import public_evidence_io as public
import scoped_l4_read_snapshot_r122 as windows
import strict_evidence_io as strict
import theorem_tree_lineage as lineage
import verified_read_window_context as current_window


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def write(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class ReaderOwnershipTests(PrivateFiles):
    def test_old_interfaces_are_exact_aliases_to_the_actual_lower_owners(self):
        for name in ("RouteError", "require", "exact_keys", "exact_json", "canonical", "digest",
                     "instant", "relative_path", "_plain", "_stat_key", "read_bytes", "reference",
                     "read_ref", "_bound", "_open_db"):
            self.assertIs(getattr(route, name), getattr(strict, name), name)
        for name in ("need", "object_value", "text", "names", "is_sha", "timestamp", "_unique",
                     "strict_json", "public_file", "read_json_strict", "read_rows_strict",
                     "bound_bytes", "bound_json", "ref_key"):
            self.assertIs(getattr(semantics, name), getattr(public, name), name)
        for name in ("stream_ref", "check_ref", "protected_json"):
            self.assertIs(getattr(lineage, name), getattr(records, name), name)
        for name in ("project_evidence_reference", "valid_path", "valid_sha", "_read_project_record",
                     "read_project_evidence", "read_project_acceptance"):
            self.assertIs(getattr(cumulative, name), getattr(records, name), name)
        self.assertIs(lineage.io, strict)
        self.assertIs(frontier.need, records.original_need)
        self.assertIs(history.need, records.original_need)
        self.assertIs(owners.need, records.original_need)
        self.assertIs(cumulative.BasisError, BasisError)
        self.assertIs(windows._ACTIVE, current_window._ACTIVE)
        self.assertIs(windows.current, current_window.current)

    def test_lower_owners_have_no_hidden_return_import_to_services(self):
        project = {path.stem for path in Path(__file__).parent.glob("*.py")}
        expected = {
            strict: set(), current_window: set(), public: {"basis_inventory"},
            records: {"basis_inventory", "cumulative_kernel_r12", "fresh_artifact", "public_evidence_io",
                      "strict_evidence_io", "verified_read_window_context"},
            history: {"basis_inventory", "cumulative_kernel_r12", "protected_math_records"},
            owners: {"asset_section9_history_r12", "protected_math_records", "strict_evidence_io"},
        }
        for module, allowed in expected.items():
            tree = ast.parse(Path(module.__file__).read_bytes())
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            self.assertEqual(imports & project, allowed, module.__name__)

    def test_exception_classes_and_original_error_vocabulary_are_preserved(self):
        for function, prefix in ((records.lineage_need, "INCREMENTAL_LINEAGE:"),
                                 (records.cumulative_need, "CUMULATIVE_KERNEL:"),
                                 (records.original_need, "ORIGINAL_FRONTIER:"),
                                 (public.need, "")):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(BasisError, "^" + prefix + "sentinel$"):
                function(False, "sentinel")
        with self.assertRaisesRegex(route.RouteError, "^ARCH2_FULL_ROUTE_sentinel$"):
            strict.require(False, "sentinel")


class StrictReferenceTests(PrivateFiles):
    def test_actual_reference_bytes_and_same_size_replacement_cannot_alias(self):
        reference = self.write("receipts/value.json", b'{"original":1}')
        self.assertEqual(strict.read_ref(self.root, reference), b'{"original":1}')
        path = self.root / reference["path"]
        before = path.stat()
        path.write_bytes(b'{"original":2}')
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(strict.RouteError, "REFERENCE_CHANGED"):
            strict.read_ref(self.root, reference)
        with self.assertRaisesRegex(strict.RouteError, "REFERENCE_VALUE"):
            strict.read_ref(self.root, {**reference, "bytes": True})
        with self.assertRaisesRegex(strict.RouteError, "REFERENCE_FIELDS"):
            strict.read_ref(self.root, {**reference, "paid": True})

    def test_duplicate_nonfinite_and_noncanonical_references_fail_closed(self):
        for raw, reason in ((b'{"x":1,"x":2}', "DUPLICATE_JSON_KEY"),
                            (b'{"x":NaN}', "NONFINITE_JSON"), (b'{"x":Infinity}', "NONFINITE_JSON")):
            with self.subTest(raw=raw), self.assertRaisesRegex(strict.RouteError, reason):
                strict.exact_json(raw)
        for name in ("../value", "a//b", "a/./b", "C:/value", "a\\b", "/absolute", "a\0b"):
            with self.subTest(name=name), self.assertRaisesRegex(strict.RouteError, "RELATIVE_PATH"):
                strict.relative_path(name)

    def test_existing_database_opener_is_read_only_and_never_creates_a_missing_database(self):
        path = self.root / ".coord/state.sqlite"
        with self.assertRaises(FileNotFoundError):
            strict._open_db(self.root)
        self.assertFalse(path.exists())
        path.parent.mkdir()
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE private_fixture(value)")
            connection.execute("INSERT INTO private_fixture VALUES (7)")
        self.assertLess(path.stat().st_size, 1 << 20)
        connection = strict._open_db(self.root)
        try:
            self.assertEqual(connection.execute("SELECT value FROM private_fixture").fetchone()["value"], 7)
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("INSERT INTO private_fixture VALUES (8)")
        finally:
            connection.close()

    def test_real_mutation_during_read_is_rejected_after_original_descriptor_read(self):
        self.write("changing.bin", b"original")
        target = self.root / "changing.bin"
        original_open = Path.open

        class MutatingReader:
            def __init__(self, stream):
                self.stream = stream
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return self.stream.__exit__(*args)
            def fileno(self):
                return self.stream.fileno()
            def read(self, *args):
                raw = self.stream.read(*args)
                with original_open(target, "ab") as writer:
                    writer.write(b" changed")
                return raw

        def opened(path, *args, **kwargs):
            stream = original_open(path, *args, **kwargs)
            return MutatingReader(stream) if path == target and args == ("rb",) else stream

        with patch.object(Path, "open", opened), self.assertRaisesRegex(strict.RouteError, "FILE_CHANGED_DURING_READ"):
            strict.read_bytes(self.root, "changing.bin")


class PublicReferenceTests(PrivateFiles):
    def test_public_path_hash_and_exact_two_field_contract_remain_strict(self):
        original = self.write("public/value.json", b'{"x":1}')
        reference = {key: original[key] for key in ("path", "sha256")}
        self.assertEqual(public.bound_json(self.root, reference), {"x": 1})
        with self.assertRaisesRegex(BasisError, "EVIDENCE_REFERENCE:FIELDS"):
            public.bound_bytes(self.root, original)
        for relative in ("PRIVATE/value.json", "notes/_PRIVATE_X/value.json", "../public/value.json"):
            with self.subTest(relative=relative), self.assertRaisesRegex(BasisError, "EVIDENCE_PATH_ESCAPE_OR_PRIVATE"):
                public.bound_bytes(self.root, {**reference, "path": relative})
        (self.root / original["path"]).write_bytes(b'{"x":2}')
        with self.assertRaisesRegex(BasisError, "SOURCE_OR_L2_STALE:EVIDENCE_BINDING"):
            public.bound_bytes(self.root, reference)

    def test_protected_main_generic_and_cumulative_record_routes_keep_their_separate_grammars(self):
        reference = self.write(lineage.MAIN + "strict.json", b'{"sample":true}')
        self.assertEqual(records.protected_json(self.root, reference), {"sample": True})
        short = {key: reference[key] for key in ("path", "sha256")}
        self.assertEqual(records.protected_json(self.root, short), {"sample": True})
        reference = self.write(records.PROTECTED_MAIN + "unrelated.json", b'{"sample":true}')
        with self.assertRaisesRegex(BasisError, "EXACT_INCREMENTAL_ACCEPTANCE_REQUIRED"):
            records.protected_json(self.root, reference)
        reference = self.write("unprotected.json", b'{"sample":true}')
        with self.assertRaisesRegex(BasisError, "PROTECTED_MAIN_EVIDENCE_REQUIRED"):
            records.protected_json(self.root, reference)


class RealWindowContextTests(PrivateFiles):
    def test_current_uses_the_same_actual_window_and_rejects_foreign_thread_pid_or_closed_owner(self):
        observed = []
        with windows.evaluation(self.root) as window:
            self.assertIs(current_window.current(self.root), window)
            self.assertIsNone(current_window.current(self.root.parent))
            inherited = copy_context()
            thread = threading.Thread(target=lambda: inherited.run(
                lambda: observed.append(current_window.current(self.root))))
            thread.start()
            thread.join()
            self.assertEqual(observed, [None])
            pid = os.getpid()
            with patch.object(current_window.os, "getpid", return_value=pid + 1):
                self.assertIsNone(current_window.current(self.root))
            self.assertIs(current_window.current(self.root), window)
        self.assertTrue(window.closed)
        self.assertIsNone(current_window.current(self.root))
        token = current_window._ACTIVE.set(window)
        try:
            self.assertIsNone(current_window.current(self.root))
        finally:
            current_window._ACTIVE.reset(token)

    def test_nested_transaction_exception_restores_original_scope_and_releases_each_once(self):
        closed = []
        with windows.evaluation(self.root) as outer:
            outer.stack.callback(closed.append, "outer")
            with self.assertRaisesRegex(RuntimeError, "actual body failure"):
                with windows.transaction_evaluation(self.root, "inner") as inner:
                    inner.stack.callback(closed.append, "inner")
                    self.assertIs(current_window.current(self.root), inner)
                    self.assertIsNot(inner, outer)
                    raise RuntimeError("actual body failure")
            self.assertTrue(inner.closed)
            self.assertIs(current_window.current(self.root), outer)
            self.assertEqual(closed, ["inner"])
        self.assertEqual(closed, ["inner", "outer"])
        self.assertIsNone(current_window.current(self.root))

    def test_stream_reference_consumes_real_window_method_and_unheld_bytes_remain_current(self):
        ref = self.write("source.lean", b"actual private mutable source\n")
        path = self.root / ref["path"]
        with windows.evaluation(self.root) as window, patch.object(window, "digest", wraps=window.digest) as digest:
            self.assertEqual(records.stream_ref(self.root, path), ref)
            self.assertEqual(digest.call_count, 1)
            path.write_bytes(b"actual private changed source\n")
            self.assertNotEqual(records.stream_ref(self.root, path), ref)
            self.assertEqual(digest.call_count, 2)
            self.assertEqual(window.stats["pinned_files"], 0)
        self.assertTrue(window.closed)


class CollectorImplementationClosureTests(unittest.TestCase):
    def test_fresh_approval_must_bind_the_actual_new_shared_producer_implementation(self):
        import test_arch2_collection_scope as fixtures
        with fixtures.Fixture(full=True) as fixture:
            context = fixture.collector._load_current(fixture.root, fixture.policy_ref)
            self.assertTrue(context)
            approval_ref = fixture.policy["collector_approval"]
            approval = json.loads((fixture.root / approval_ref["path"]).read_bytes())
            approval["implementation_refs"] = [ref for ref in approval["implementation_refs"]
                                                if ref["path"] != "tools/coordinator/strict_evidence_io.py"]
            fixture.policy["collector_approval"] = fixture.write(approval_ref["path"], approval)
            fixture.policy_ref = fixture.write(fixture.policy_ref["path"], fixture.policy)
            index = json.loads((fixture.root / fixtures.coverage.INDEX_PATH).read_bytes())
            index["policies"][0]["policy"] = fixture.policy_ref
            index["policies"][0]["collector_approval"] = fixture.policy["collector_approval"]
            fixture.write(fixtures.coverage.INDEX_PATH, index)
            with self.assertRaisesRegex(ValueError, "EXACT_PROGRAM_AND_ADAPTER"):
                fixture.collector._load_current(fixture.root, fixture.policy_ref)

    def test_bound_file_cannot_substitute_for_an_import_from_another_actual_directory(self):
        import test_arch2_collection_scope as fixtures
        with fixtures.Fixture(full=True) as fixture:
            self.assertTrue(fixture.collector._load_current(fixture.root, fixture.policy_ref))
            self.assertNotEqual(Path(strict.__file__).resolve(),
                                fixture.root / "tools/coordinator/strict_evidence_io.py")
            # Both are actual modules; neither __file__ is modified. The validator
            # must reject the imported owner even while the approved disk hash fits.
            fixture.collector.strict_evidence_io = strict
            with self.assertRaisesRegex(ValueError, "ACTUAL_EVIDENCE_IO_IMPORT_PATH"):
                fixture.collector._load_current(fixture.root, fixture.policy_ref)


if __name__ == "__main__":
    unittest.main()
