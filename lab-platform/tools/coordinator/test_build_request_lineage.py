"""Logical request references survive physical archive without new authority.

Only temporary files are used. These checks neither run Lean/native processes
nor claim mathematical certification or current validity of historical records.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_request_queue as queue
import theorem_tree_leaf as leaf


class RequestLineageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="request-lineage-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.request_id = "BR-LINEAGE0001"
        self.path = self.root / queue.INBOX_REL / (self.request_id + ".json")
        self.path.parent.mkdir(parents=True)
        self.payload = {"request_id": self.request_id, "request_sha256": "a" * 64,
                        "task_id": "TASK-LINEAGE", "worker_id": "WORKER-LINEAGE",
                        "lease_id": "LEASE-LINEAGE", "build_kind": "LEAN_FILE",
                        "target": "FinitePGroups/P02/Example.lean"}
        self.raw = (json.dumps(self.payload, indent=2) + "\n").encode("utf-8")
        self.path.write_bytes(self.raw)
        self.reference = {"path": self.path.relative_to(self.root).as_posix(),
                          "bytes": len(self.raw),
                          "sha256": hashlib.sha256(self.raw).hexdigest()}
        self.result = {"request_id": self.request_id, "request_sha256": "a" * 64,
                       "status": "INGESTED", "build_id": "B-LINEAGE", "reason": ""}
        self.receipt_path = self.root / queue.RECEIPTS_REL / (
            "BUILD_REQUEST-" + self.request_id + ".ingest.json")
        queue.immutable_write_json(self.receipt_path, {
            "schema_version": "BUILD_REQUEST_INGESTION_V1", **self.result,
            "request_path": self.reference["path"],
            "ingested_at": "2026-11-27T04:00:00Z"})

    def archive(self):
        index = queue.archive_request(self.root, self.path, self.result,
                                      self.reference["sha256"])
        return self.root / index["archive_path"]

    def test_archived_signed_reference_preserves_exact_source_identity(self):
        # Freeze exactly the pre-archive path/bytes/SHA used by signed bindings.
        before = leaf.file_bytes(self.root, self.path, retain=True, limit=1 << 20)
        self.assertEqual(before, (self.raw, self.reference))
        receipt_before = self.receipt_path.read_bytes()
        archived = self.archive()
        self.assertFalse(self.path.exists())
        self.assertEqual(archived.read_bytes(), self.raw)
        self.assertEqual(leaf.file_bytes(self.root, self.path, retain=True, limit=1 << 20),
                         before)
        self.assertEqual(leaf.file_bytes(self.root, self.path), (None, self.reference))
        self.assertEqual(leaf.bound(self.root, self.reference, retain=True, limit=1 << 20),
                         self.raw)
        self.assertEqual(leaf.strict_json(leaf.bound(self.root, self.reference, retain=True)),
                         self.payload)
        self.assertEqual(self.receipt_path.read_bytes(), receipt_before)
        self.assertEqual(queue.read_json(self.receipt_path)["request_path"],
                         self.reference["path"])

    def test_same_size_archive_tamper_with_restored_mtime_is_refused(self):
        archived = self.archive()
        before = archived.stat()
        changed = self.raw.replace(b"TASK-LINEAGE", b"TASK-FORGEDX")
        self.assertNotEqual(changed, self.raw)
        self.assertEqual(len(changed), len(self.raw))
        archived.write_bytes(changed)
        os.utime(archived, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError,
                                    "^ORDINARY_MODULE_V1:REQUEST_ARCHIVE:REQUEST_ARCHIVE_BYTES_CHANGED$"):
            leaf.bound(self.root, self.reference, retain=True)

    def test_changed_ingestion_receipt_is_refused(self):
        self.archive()
        self.receipt_path.write_bytes(self.receipt_path.read_bytes().replace(
            b"B-LINEAGE", b"B-FORGEDX"))
        with self.assertRaisesRegex(ValueError,
                                    "^ORDINARY_MODULE_V1:REQUEST_ARCHIVE:REQUEST_ARCHIVE_RECEIPT_CHANGED$"):
            leaf.bound(self.root, self.reference, retain=True)

    def test_conflicting_recreated_inbox_does_not_override_archive(self):
        self.archive()
        self.path.write_bytes(self.raw.replace(b"TASK-LINEAGE", b"TASK-FORGEDX"))
        with self.assertRaisesRegex(ValueError,
                                    "^ORDINARY_MODULE_V1:REQUEST_ARCHIVE:REQUEST_RECREATED_WITH_DIFFERENT_BYTES$"):
            leaf.file_bytes(self.root, self.path, retain=True)

    def test_signed_hash_drift_still_fails_reference_check(self):
        self.archive()
        with self.assertRaisesRegex(ValueError, "^ORDINARY_MODULE_V1:REFERENCE_CHANGED$"):
            leaf.bound(self.root, dict(self.reference, sha256="0" * 64), retain=True)

    def test_original_byte_limit_rejects_live_and_archived_payload_before_open(self):
        original_open = Path.open
        for archived in (False, True):
            physical = self.archive() if archived else self.path
            def guarded_open(path, *args, **kwargs):
                if path == physical:
                    raise AssertionError("oversized request payload was opened")
                return original_open(path, *args, **kwargs)
            with self.subTest(archived=archived), patch.object(Path, "open", guarded_open):
                with self.assertRaisesRegex(ValueError,
                                            "^ORDINARY_MODULE_V1:REQUEST_ARCHIVE:REQUEST_RECORD_TOO_LARGE$"):
                    leaf.file_bytes(self.root, self.path, retain=True, limit=len(self.raw) - 1)
            self.assertEqual(leaf.bound(self.root, self.reference, retain=True,
                                       limit=len(self.raw)), self.raw)

    def test_nonrequest_files_keep_original_reader_and_limit(self):
        source = self.root / "FinitePGroups" / "Example.lean"
        source.parent.mkdir()
        source.write_bytes(b"-- source bytes\n")
        with patch.object(leaf, "read_request_bytes", side_effect=AssertionError("not an inbox request")):
            raw, reference = leaf.file_bytes(self.root, source, retain=True)
            self.assertEqual(raw, b"-- source bytes\n")
            self.assertEqual(reference["path"], "FinitePGroups/Example.lean")
            with self.assertRaisesRegex(ValueError, "^ORDINARY_MODULE_V1:FILE_SIZE$"):
                leaf.file_bytes(self.root, source, retain=True, limit=1)


class RequestSourceVectorTests(unittest.TestCase):
    def test_current_v3_binds_archive_reader_and_keeps_actual_target_last(self):
        import build_runner as runner
        dependency = "tools/coordinator/build_request_queue.py"
        for kind, target in (("LEAN_FILE", "FinitePGroups/P02/Example.lean"),
                             ("LAKE_MODULE", "FinitePGroups.P02.Example")):
            with self.subTest(kind=kind):
                vector = runner._owned_lean_inputs(kind, target)
                self.assertEqual(vector.count(dependency), 1)
                self.assertEqual(len(vector), len(set(vector)))
                self.assertEqual(vector[-1], "FinitePGroups/P02/Example.lean")
                self.assertTrue(set(runner._active_ordinary_lean_inputs(kind, target)) <= set(vector))

    def test_paid_v2_source_vector_membership_and_order_are_unchanged(self):
        import build_runner as runner
        # Captured from the pre-change Windows runner, not recalculated from V3.
        expected = {
            "LEAN_FILE": "a4eec8dabb6dae14d81fc940c770fbfec33bd6a3b4aeb1bd7a78c524f4d49aaf",
            "LAKE_MODULE": "47b9e8614c398492bf393cbcfc43d80837d8f08cfce21d83e5156e46afc7bef4",
        }
        for kind, digest in expected.items():
            with self.subTest(kind=kind):
                vector = runner._ordinary_lean_inputs(kind)
                raw = json.dumps(vector, separators=(",", ":")).encode("utf-8")
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                self.assertNotIn("tools/coordinator/build_request_queue.py", vector)


if __name__ == "__main__":
    unittest.main()
