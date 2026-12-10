"""Isolated queue and private SQLite regressions; no process or Lean use."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_request_queue as queue


class QueueTests(unittest.TestCase):
    def setUp(self):
        from test_support import short_fixture_parent
        self.temp = tempfile.TemporaryDirectory(prefix="rq-", dir=short_fixture_parent(tempfile.gettempdir()))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.request_id = "BR-FIXTURE0001"
        self.path = self.root / queue.INBOX_REL / (self.request_id + ".json")
        self.path.parent.mkdir(parents=True)
        self.payload = {"request_id": self.request_id, "request_sha256": "a" * 64,
                        "created_at": "2026-11-20T10:00:00Z"}
        self.raw = (json.dumps(self.payload, indent=2) + "\n").encode()
        self.path.write_bytes(self.raw)
        self.raw_sha = hashlib.sha256(self.raw).hexdigest()
        self.result = {"request_id": self.request_id, "request_sha256": "a" * 64,
                       "status": "INGESTED", "build_id": "B-0001", "reason": ""}
        self.receipt_path = self.root / queue.RECEIPTS_REL / (
            "BUILD_REQUEST-" + self.request_id + ".ingest.json")
        self.receipt = {"schema_version": "BUILD_REQUEST_INGESTION_V1", **self.result,
                        "ingested_at": "2026-11-27T04:00:00Z"}
        queue.immutable_write_json(self.receipt_path, self.receipt)

    def archive(self, result=None, raw_sha=None):
        return queue.archive_request(self.root, self.path, result or self.result,
                                     raw_sha or self.raw_sha)

    def test_bounded_discovery_does_not_consume_tail_or_scan_archive(self):
        class Entry:
            def __init__(self, path):
                self.path, self.name = str(path), path.name

        class Entries:
            yielded = 0
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                pass
            def __iter__(self):
                yield Entry(self_path)
                self.yielded += 1
                raise AssertionError("iterator consumed beyond requested limit")

        self_path = self.path
        entries = Entries()
        with patch.object(queue.os, "scandir", return_value=entries) as scan:
            self.assertEqual(queue.pending_paths(self.root, 1), [self.path])
        scan.assert_called_once_with(self.path.parent)
        self.assertEqual(entries.yielded, 0)
        with patch.object(queue.os, "scandir", side_effect=AssertionError("zero limit scanned")):
            self.assertEqual(queue.pending_paths(self.root, 0), [])

    def test_discovery_rejects_invalid_limits(self):
        for value in (-1, True, None, 1.5):
            with self.assertRaises(queue.QueueError):
                queue.pending_paths(self.root, value)

    def test_archive_preserves_original_bytes_and_resolves_old_logical_path(self):
        before_receipt = self.receipt_path.read_bytes()
        index = self.archive()
        target = self.root / index["archive_path"]
        self.assertEqual(target, self.root / queue.ARCHIVE_REL / "202611" / self.path.name)
        self.assertEqual(target.read_bytes(), self.raw)
        self.assertFalse(self.path.exists())
        self.assertEqual(queue.resolve_request_path(self.root, self.path), target)
        self.assertEqual(self.receipt_path.read_bytes(), before_receipt)
        self.assertEqual(queue.pending_paths(self.root, 1), [])

    def test_already_ingested_replay_is_idempotent(self):
        first = self.archive()
        index_path = queue.archive_index_path(self.root, self.request_id)
        before = index_path.read_bytes()
        again = self.archive(result={**self.result, "status": "ALREADY_INGESTED"})
        self.assertEqual(first, again)
        self.assertEqual(index_path.read_bytes(), before)
        self.assertFalse(self.path.exists())

    def test_identical_recreated_inbox_is_retired_without_changing_history(self):
        first = self.archive()
        self.path.write_bytes(self.raw)
        self.assertEqual(self.archive(), first)
        self.assertFalse(self.path.exists())

    def test_mutated_same_id_is_neither_resolved_nor_overwritten(self):
        first = self.archive()
        archive_path = self.root / first["archive_path"]
        mutated = b'{"request_id":"BR-FIXTURE0001","changed":true}\n'
        self.path.write_bytes(mutated)
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)
        with self.assertRaises(queue.QueueError):
            self.archive(raw_sha=hashlib.sha256(mutated).hexdigest())
        self.assertEqual(self.path.read_bytes(), mutated)
        self.assertEqual(archive_path.read_bytes(), self.raw)

    def test_no_receipt_means_no_archive_or_input_removal(self):
        self.receipt_path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.archive()
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertFalse((self.root / queue.ARCHIVE_REL).exists())

    def test_index_publication_failure_leaves_retryable_source_and_archive(self):
        original = queue.immutable_write_json
        def fail_index(path, payload):
            if str(path).endswith(".archive.json"):
                raise OSError("injected index write failure")
            return original(path, payload)
        with patch.object(queue, "immutable_write_json", side_effect=fail_index):
            with self.assertRaises(OSError):
                self.archive()
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertEqual((self.root / queue.ARCHIVE_REL / "202611" / self.path.name).read_bytes(), self.raw)
        self.archive()
        self.assertFalse(self.path.exists())

    def test_missing_source_deterministic_archive_can_be_reindexed_by_main(self):
        target = self.root / queue.ARCHIVE_REL / "202611" / self.path.name
        target.parent.mkdir(parents=True)
        target.write_bytes(self.raw)
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            queue.resolve_request_path(self.root, self.path)
        index = self.archive()
        self.assertEqual(queue.resolve_request_path(self.root, self.path), target)
        self.assertEqual(index["raw_sha256"], self.raw_sha)

    def test_different_existing_archive_is_never_replaced(self):
        target = self.root / queue.ARCHIVE_REL / "202611" / self.path.name
        target.parent.mkdir(parents=True)
        target.write_bytes(b"conflicting historical evidence")
        with self.assertRaises(queue.QueueError):
            self.archive()
        self.assertEqual(target.read_bytes(), b"conflicting historical evidence")
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertFalse(queue.archive_index_path(self.root, self.request_id).exists())

    def test_changed_archive_and_receipt_fail_resolution(self):
        index = self.archive()
        target = self.root / index["archive_path"]
        target.write_bytes(b"tampered")
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)
        target.write_bytes(self.raw)
        self.receipt_path.write_text(json.dumps({**self.receipt, "build_id": "B-other"}))
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)

    def test_traversal_arbitrary_archive_and_forged_locator_are_rejected(self):
        index = self.archive()
        for path in (self.root / index["archive_path"], self.path.parent / ".." / self.path.name,
                     self.path.parent / "BR-../outside.json"):
            with self.assertRaises(queue.QueueError):
                queue.resolve_request_path(self.root, path)
        index["archive_path"] = "work/build_requests/archive/../../outside.json"
        queue.archive_index_path(self.root, self.request_id).write_text(json.dumps(index))
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)

    def test_rejected_invalid_json_is_archived_only_with_exact_raw_receipt(self):
        raw = b"not-json\x00\n"
        raw_sha = hashlib.sha256(raw).hexdigest()
        self.path.write_bytes(raw)
        self.result = {"request_id": self.request_id, "request_sha256": "", "build_id": "",
                       "status": "REFUSED", "reason": "BUILD_REQUEST_SCHEMA_INVALID"}
        self.receipt_path.unlink()
        receipt = {"schema_version": "BUILD_REQUEST_INGESTION_V1", **self.result,
                   "ingested_at": "2026-11-27T04:00:00Z"}
        queue.immutable_write_json(self.receipt_path, receipt)
        with self.assertRaises(queue.QueueError):
            self.archive(raw_sha=raw_sha)
        self.assertEqual(self.path.read_bytes(), raw)
        self.receipt_path.unlink()
        queue.immutable_write_json(self.receipt_path, {**receipt, "raw_sha256": raw_sha})
        index = self.archive(raw_sha=raw_sha)
        self.assertEqual((self.root / index["archive_path"]).read_bytes(), raw)
        self.assertEqual(index["status"], "REFUSED")

    def test_rejected_mutation_never_replaces_accepted_receipt_or_index(self):
        index = self.archive()
        before_index = queue.archive_index_path(self.root, self.request_id).read_bytes()
        self.path.write_bytes(b"mutated")
        result = {**self.result, "status": "REFUSED", "reason": "MUTATED"}
        with self.assertRaises(queue.QueueError):
            self.archive(result=result, raw_sha=hashlib.sha256(b"mutated").hexdigest())
        self.assertEqual(queue.archive_index_path(self.root, self.request_id).read_bytes(), before_index)
        self.assertEqual((self.root / index["archive_path"]).read_bytes(), self.raw)
        self.assertEqual(self.path.read_bytes(), b"mutated")

    def test_inbox_symlink_is_never_followed(self):
        other = self.root / "other.json"
        other.write_bytes(self.raw)
        self.path.unlink()
        try:
            self.path.symlink_to(other)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable on this host")
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)
        with self.assertRaises(queue.QueueError):
            self.archive()
        self.assertEqual(other.read_bytes(), self.raw)

    def test_archive_parent_symlink_is_never_followed(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        archive = self.root / queue.ARCHIVE_REL
        try:
            archive.symlink_to(elsewhere, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable on this host")
        with self.assertRaises(queue.QueueError):
            self.archive()
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_immutable_json_retains_format_and_rejects_conflict(self):
        path = self.root / "immutable.json"
        path.write_text('{\n  "value": 1\n}\n')
        before = path.read_bytes()
        self.assertFalse(queue.immutable_write_json(path, {"value": 1}))
        self.assertEqual(path.read_bytes(), before)
        with self.assertRaises(queue.QueueError):
            queue.immutable_write_json(path, {"value": 2})
        self.assertEqual(path.read_bytes(), before)

    def test_immutable_json_keeps_bool_int_and_float_distinct(self):
        path = self.root / "typed.json"
        self.assertTrue(queue.immutable_write_json(path, {"value": 1}))
        for changed in (True, 1.0):
            with self.assertRaises(queue.QueueError):
                queue.immutable_write_json(path, {"value": changed})
        self.assertEqual(json.loads(path.read_text()), {"value": 1})

    def test_concurrent_different_publishers_have_one_winner(self):
        path = self.root / "concurrent.json"
        def publish(value):
            try:
                return queue.immutable_write_json(path, {"value": value})
            except queue.QueueError:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(publish, [1, 2]))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count("conflict"), 1)
        self.assertIn(json.loads(path.read_text())["value"], [1, 2])

    def test_raced_source_replacement_is_preserved_during_retirement(self):
        original_replace = queue.os.replace
        def race(source, target):
            if Path(source) == self.path:
                self.path.write_bytes(b"raced replacement")
            return original_replace(source, target)
        with patch.object(queue.os, "replace", side_effect=race):
            with self.assertRaises(queue.QueueError):
                self.archive()
        self.assertEqual(self.path.read_bytes(), b"raced replacement")
        index_path = queue.archive_index_path(self.root, self.request_id)
        index = json.loads(index_path.read_text())
        self.assertEqual((self.root / index["archive_path"]).read_bytes(), self.raw)
        self.assertTrue(list(self.path.parent.glob(".request-retiring-*")))


class HeldQueueTests(unittest.TestCase):
    setUp = QueueTests.setUp
    archive = QueueTests.archive

    def hold(self, path=None, raw=None, reason="fixture immutable receipt conflict"):
        target = path or self.path
        current = raw if raw is not None else target.read_bytes()
        return queue.hold_request(self.root, target, reason, hashlib.sha256(current).hexdigest())

    def test_hold_removes_front_request_and_limit_one_can_reach_next(self):
        next_path = self.path.parent / "BR-Z-NEXT0001.json"
        next_path.write_bytes(b"next request")
        class Entry:
            def __init__(self, path):
                self.path, self.name = str(path), path.name
        class Entries:
            def __enter__(inner):
                return iter(Entry(p) for p in (self.path, next_path) if p.exists())
            def __exit__(inner, *_args):
                pass
        with patch.object(queue.os, "scandir", side_effect=lambda _path: Entries()):
            self.assertEqual(queue.pending_paths(self.root, 1), [self.path])
            record = self.hold()
            self.assertEqual(queue.pending_paths(self.root, 1), [next_path])
        self.assertEqual((self.root / record["archive_path"]).read_bytes(), self.raw)
        self.assertFalse(record["build_accepted"])

    def test_first_hold_locator_is_immutable_and_all_raw_variants_survive(self):
        first = self.hold()
        locator = queue.hold_index_path(self.root, self.request_id)
        original_locator = locator.read_bytes()
        changed = b"second distinct refused input"
        self.path.write_bytes(changed)
        second = self.hold(reason="second failure")
        self.assertEqual(locator.read_bytes(), original_locator)
        self.assertEqual(queue.held_request(self.root, self.request_id), first)
        self.assertEqual((self.root / first["archive_path"]).read_bytes(), self.raw)
        self.assertEqual((self.root / second["archive_path"]).read_bytes(), changed)
        self.assertNotEqual(first["archive_path"], second["archive_path"])

    def test_hold_retry_preserves_first_timestamp_reason_and_receipt(self):
        first = self.hold()
        again = queue.hold_request(self.root, self.path, "later diagnostic", self.raw_sha)
        self.assertEqual(first, again)
        self.assertFalse(self.path.exists())
        with self.assertRaisesRegex(queue.QueueError, "REQUEST_ID_HELD"):
            queue.resolve_request_path(self.root, self.path)

    def test_accepted_archive_remains_authoritative_after_later_duplicate_hold(self):
        accepted = self.archive()
        index_path = queue.archive_index_path(self.root, self.request_id)
        index_before, receipt_before = index_path.read_bytes(), self.receipt_path.read_bytes()
        self.path.write_bytes(b"malicious later duplicate")
        with self.assertRaises(queue.QueueError):
            queue.read_request_bytes(self.root, self.path)
        self.assertEqual(queue.read_pending_bytes(self.root, self.path), b"malicious later duplicate")
        held = self.hold()
        self.assertEqual(index_path.read_bytes(), index_before)
        self.assertEqual(self.receipt_path.read_bytes(), receipt_before)
        self.assertEqual(queue.read_request_bytes(self.root, self.path), self.raw)
        self.assertEqual(queue.resolve_request_path(self.root, self.path), self.root / accepted["archive_path"])
        self.assertEqual((self.root / held["archive_path"]).read_bytes(), b"malicious later duplicate")

    def test_invalid_filenames_are_retained_by_name_hash_without_request_identity(self):
        records = []
        for name in ("BR-.json", "BR-..json"):
            path = self.path.parent / name
            path.write_bytes(b"malformed filename input")
            self.assertEqual(queue.read_pending_bytes(self.root, path), path.read_bytes())
            record = self.hold(path=path)
            self.assertEqual(record["request_id"], "")
            self.assertEqual(record["subject"], "invalid-" + hashlib.sha256(name.encode()).hexdigest())
            self.assertFalse(path.exists())
            self.assertEqual((self.root / record["archive_path"]).read_bytes(), b"malformed filename input")
            records.append(record)
        self.assertNotEqual(records[0]["archive_path"], records[1]["archive_path"])
        with self.assertRaises(queue.QueueError):
            queue.hold_index_path(self.root, "BR-")

    def test_hold_index_publication_failure_retains_input_and_retry_recovers(self):
        write = queue.immutable_write_json
        def interrupt(path, payload):
            if str(path).endswith(".hold.json"):
                raise OSError("injected locator publication failure")
            return write(path, payload)
        with patch.object(queue, "immutable_write_json", side_effect=interrupt):
            with self.assertRaises(OSError):
                self.hold()
        self.assertEqual(self.path.read_bytes(), self.raw)
        record = self.hold()
        self.assertEqual(queue.held_request(self.root, self.request_id), record)
        self.assertFalse(self.path.exists())

    def test_mutation_before_hold_keeps_source_and_publishes_no_false_evidence(self):
        self.path.write_bytes(b"changed after Main captured raw hash")
        with self.assertRaisesRegex(queue.QueueError, "CHANGED_BEFORE_HOLD"):
            queue.hold_request(self.root, self.path, "changed", self.raw_sha)
        self.assertTrue(self.path.exists())
        self.assertFalse(queue.hold_index_path(self.root, self.request_id).exists())

    def test_tampered_held_evidence_never_allows_new_publication(self):
        record = self.hold()
        (self.root / record["archive_path"]).write_bytes(b"tampered")
        with self.assertRaises(queue.QueueError):
            queue.held_request(self.root, self.request_id)
        with self.assertRaises(queue.QueueError):
            queue.resolve_request_path(self.root, self.path)

    def test_pending_reader_rejects_external_archive_and_symlink(self):
        external = self.root / "outside.json"
        external.write_bytes(self.raw)
        with self.assertRaises(queue.QueueError):
            queue.read_pending_bytes(self.root, external)
        self.path.unlink()
        try:
            self.path.symlink_to(external)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable on this host")
        with self.assertRaises(queue.QueueError):
            queue.read_pending_bytes(self.root, self.path)
        with self.assertRaises(queue.QueueError):
            queue.hold_request(self.root, self.path, "symlink", self.raw_sha)
        self.assertEqual(external.read_bytes(), self.raw)


class BrokerWorkerIntegrationTests(unittest.TestCase):
    """Actual shared handlers, private SQLite, and no process execution."""

    def setUp(self):
        import sqlite3
        import worker_protocol
        import builds
        self.worker = worker_protocol
        self.builds = builds
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = self.root / "private.sqlite"
        self.conn = sqlite3.connect(self.db)
        self.conn.execute("CREATE TABLE build_request_ingestions (request_id TEXT PRIMARY KEY, request_sha256 TEXT, request_path TEXT, build_id TEXT, status TEXT)")
        self.conn.commit()
        self.addCleanup(self.conn.close)

    def payload(self, request_id="BR-integration-0001", created="2026-11-27T03:00:00Z"):
        return {"schema_version": self.worker.BUILD_REQUEST_SCHEMA_VERSION,
            "request_id": request_id, "task_id": "TASK-fixture", "run_id": "RUN-fixture",
            "worker_id": "WORKER-fixture", "lease_id": "LEASE-fixture", "build_kind": "LEAN_FILE",
            "target": "FinitePGroups/Leaf.lean", "reason": "fixture", "priority": 5,
            "source_fingerprint": "a" * 64, "expected_artifact": "", "created_at": created}

    def publish(self, payload):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            return self.worker._persist_build_intent(self.root, self.conn, payload, "fixture-only-token")

    def consume(self, limit=1):
        import sqlite3
        def connect(_db, _root):
            connection = sqlite3.connect(self.db, isolation_level=None)
            connection.row_factory = sqlite3.Row
            return connection
        def ingest(connection, root, path):
            self.assertTrue(connection.in_transaction)
            data, rid, errors = self.worker.read_build_request_file(root, path)
            self.assertEqual(errors, [])
            connection.execute("INSERT INTO build_request_ingestions VALUES(?,?,?,?,?)",
                (rid, data["request_sha256"], str(path), "B-fixture", "INGESTED"))
            return {"request_id": rid, "request_sha256": data["request_sha256"],
                "build_id": "B-fixture", "status": "INGESTED", "path": str(path)}
        with patch.object(self.builds, "connect", side_effect=connect), \
             patch.object(self.builds, "ingest_build_request_file", side_effect=ingest):
            return self.builds.ingest_pending_build_requests(self.root, self.db, limit)

    def test_worker_reservation_is_visible_before_inbox_and_retry_after_archive(self):
        write = queue.immutable_write_json
        seen = []
        payload = self.payload()
        receipt = self.worker.build_request_receipt_path(self.root, payload["request_id"], "submit")
        def observe(path, value):
            seen.append(Path(path))
            if Path(path).parent.name == "inbox":
                self.assertTrue(receipt.is_file())
            return write(path, value)
        with patch.object(queue, "immutable_write_json", side_effect=observe):
            self.assertEqual(self.publish(payload), 0)
        self.assertEqual(seen[0], receipt)
        original_receipt = receipt.read_bytes()
        result, = self.consume()
        self.assertEqual(result["archive_status"], "ARCHIVED")
        self.assertEqual(self.publish(self.payload(created="2026-11-28T04:00:00Z")), 0)
        self.assertEqual(receipt.read_bytes(), original_receipt)
        logical = self.worker.build_request_inbox(self.root) / (payload["request_id"] + ".json")
        self.assertFalse(logical.exists())
        data, rid, errors = self.worker.read_build_request_file(self.root, logical)
        self.assertEqual(errors, [])
        self.assertEqual(data["created_at"], "2026-11-27T03:00:00Z")
        self.assertEqual(rid, payload["request_id"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM build_request_ingestions").fetchone()[0], 1)

    def test_retry_recovers_interruption_after_submit_reservation(self):
        write = queue.immutable_write_json
        def interrupt(path, value):
            if Path(path).parent.name == "inbox":
                raise OSError("fixture interruption")
            return write(path, value)
        with patch.object(queue, "immutable_write_json", side_effect=interrupt):
            self.assertNotEqual(self.publish(self.payload()), 0)
        self.assertEqual(self.publish(self.payload(created="2026-11-28T00:00:00Z")), 0)
        logical = self.worker.build_request_inbox(self.root) / "BR-integration-0001.json"
        self.assertEqual(json.loads(logical.read_text())["created_at"], "2026-11-27T03:00:00Z")

    def test_consumed_identity_without_archive_cannot_be_recreated(self):
        self.conn.execute("INSERT INTO build_request_ingestions VALUES(?,?,?,?,?)",
            ("BR-integration-0001", "b" * 64, "original", "B-fixture", "INGESTED"))
        self.conn.commit()
        self.assertNotEqual(self.publish(self.payload()), 0)
        self.assertFalse((self.root / queue.INBOX_REL).exists())

    def test_changed_retry_preserves_original_submission_and_request(self):
        self.assertEqual(self.publish(self.payload()), 0)
        path = self.root / queue.INBOX_REL / "BR-integration-0001.json"
        before = path.read_bytes()
        changed = self.payload()
        changed["reason"] = "changed intent"
        self.assertNotEqual(self.publish(changed), 0)
        self.assertEqual(path.read_bytes(), before)

    def test_broker_limit_one_archives_only_one_and_never_reads_history(self):
        for n in range(3):
            self.assertEqual(self.publish(self.payload("BR-integration-" + str(1000 + n))), 0)
        with patch.object(Path, "glob", side_effect=AssertionError("history glob forbidden")):
            results = self.consume(1)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["archive_status"], "ARCHIVED")
        self.assertEqual(len(queue.pending_paths(self.root, 10)), 2)

    def test_unbound_legacy_refusal_is_not_rewritten(self):
        payload = self.payload()
        self.assertEqual(self.publish(payload), 0)
        path = self.root / queue.INBOX_REL / (payload["request_id"] + ".json")
        receipt = self.worker.build_request_receipt_path(self.root, payload["request_id"], "ingest")
        old = {"schema_version": "BUILD_REQUEST_INGESTION_V1", "request_id": payload["request_id"],
            "request_sha256": "", "build_id": "", "status": "REFUSED", "reason": "legacy",
            "ingested_at": "2026-11-26T00:00:00Z"}
        queue.immutable_write_json(receipt, old)
        before = receipt.read_bytes()
        result = {"request_id": payload["request_id"], "request_sha256": "", "build_id": "",
            "status": "REFUSED", "reason": "legacy", "path": str(path),
            "raw_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.builds._finish_build_request(self.root, result)
        self.assertEqual(result["archive_status"], "HELD")
        self.assertEqual(receipt.read_bytes(), before)
        self.assertFalse(path.exists())
        self.assertIsNotNone(queue.held_request(self.root, payload["request_id"]))

    def test_bounded_reader_rejects_oversized_file_before_read(self):
        path = self.root / queue.INBOX_REL / "BR-integration-0001.json"
        path.parent.mkdir(parents=True)
        with path.open("wb") as stream:
            stream.truncate(queue.MAX_RECORD_BYTES + 1)
        with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded read forbidden")):
            with self.assertRaisesRegex(queue.QueueError, "TOO_LARGE"):
                self.builds.ingest_pending_build_requests(self.root, self.db, 1)

    def test_inbox_read_only_modes_skip_shared_state_finalizers(self):
        import argparse
        import main_cli
        self.assertTrue(main_cli.passive_main_observation(argparse.Namespace(
            cmd="build-inbox", dry_run=True, archive_consumed=False)))
        self.assertTrue(main_cli.passive_main_observation(argparse.Namespace(
            cmd="build-inbox", dry_run=False, archive_consumed=True)))
        self.assertFalse(main_cli.passive_main_observation(argparse.Namespace(
            cmd="build-inbox", dry_run=False, archive_consumed=False)))

    def test_worker_cannot_recreate_held_id_without_ingestion_row(self):
        payload = self.payload()
        self.assertEqual(self.publish(payload), 0)
        logical = self.root / queue.INBOX_REL / (payload["request_id"] + ".json")
        receipt = self.worker.build_request_receipt_path(self.root, payload["request_id"], "submit")
        receipt_before = receipt.read_bytes()
        raw_sha = hashlib.sha256(queue.read_pending_bytes(self.root, logical)).hexdigest()
        queue.hold_request(self.root, logical, "unbound legacy receipt", raw_sha)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM build_request_ingestions").fetchone()[0], 0)
        self.assertNotEqual(self.publish(self.payload()), 0)
        self.assertFalse(logical.exists())
        self.assertEqual(receipt.read_bytes(), receipt_before)


if __name__ == "__main__":
    unittest.main()
