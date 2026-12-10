"""Real private request/ledger boundaries after the Build record extraction.

Only temporary JSON and SQLite are used. These tests never launch a compiler,
native Job, subprocess or Main production command, and grant no math credit.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest

import build_records as records
import build_request_protocol as protocol


class BuildRecordTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="records-", dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.db.parent.mkdir()
        self.conn = sqlite3.connect(self.db, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        source = Path(__file__).resolve().parent
        self.conn.executescript((source / "schema.sql").read_text(encoding="utf-8"))
        schema = self.root / "tools/coordinator/build_request_schema.json"
        schema.parent.mkdir(parents=True)
        shutil.copyfile(source / "build_request_schema.json", schema)
        self.task, self.run = "TASK-RECORD-FIXTURE", "RUN-RECORD-FIXTURE"
        self.worker, self.lease = "worker-record-fixture", "LEASE-record-fixture"
        self.token_hash = hashlib.sha256(b"private synthetic lease token").hexdigest()
        now = datetime.now(timezone.utc)
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,lane) VALUES(?,?,?,?)",
                          (self.task, "RUNNING", self.run, "source"))
        self.conn.execute(
            "INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
            "state,issued_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (self.lease, self.task, self.run, self.worker, self.token_hash, "ACTIVE",
             now.isoformat(), (now + timedelta(hours=1)).isoformat()))
        self.payload = {
            "schema_version": "BUILD_REQUEST_V1", "request_id": "BR-record-fixture",
            "task_id": self.task, "run_id": self.run, "worker_id": self.worker,
            "lease_id": self.lease, "build_kind": "LEAN_FILE",
            "target": "FinitePGroups/Test.lean", "reason": "private record fixture",
            "priority": 1, "source_fingerprint": "a" * 64,
            "expected_artifact": "", "created_at": now.isoformat(),
        }
        self.path = protocol.build_request_inbox(self.root) / (self.payload["request_id"] + ".json")
        self.path.parent.mkdir(parents=True)
        self.receipt = protocol.build_request_receipt_path(self.root, self.payload["request_id"])
        self.receipt.parent.mkdir(parents=True)
        self.publish()

    def publish(self):
        self.payload["request_sha256"] = protocol.build_request_digest(self.payload)
        self.path.write_text(json.dumps(self.payload), encoding="utf-8")
        self.receipt.write_text(json.dumps({
            **{k: self.payload[k] for k in ("request_sha256", "task_id", "run_id", "worker_id", "lease_id")},
            "lease_token_sha256": self.token_hash,
        }), encoding="utf-8")

    def inspect(self, conn=None):
        return records.inspect_build_request_record(conn or self.conn, self.root, self.path)

    def assert_refused(self, reason):
        before = self.conn.total_changes
        payload, request_id, request_hash, task, result = self.inspect()
        self.assertEqual((payload, request_id, request_hash, task), (None, "", "", None))
        self.assertEqual(result["status"], "REFUSED")
        self.assertEqual(result["reason"], reason)
        self.assertEqual(self.conn.total_changes, before)
        return result

    def seed_ingestion(self, *, status="INGESTED", request_hash=None, build_id="B-original-fixture"):
        self.conn.execute(
            "INSERT INTO build_request_ingestions(request_id,request_sha256,request_path,"
            "build_id,ingested_at,status) VALUES(?,?,?,?,?,?)",
            (self.payload["request_id"], request_hash or self.payload["request_sha256"],
             self.path.relative_to(self.root).as_posix(), build_id, "2026-01-01T00:00:00Z", status))

    def test_real_request_and_live_lease_inspection_is_strictly_read_only(self):
        readonly = sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)
        readonly.row_factory = sqlite3.Row
        self.addCleanup(readonly.close)
        writes = []
        write_actions = {
            sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE,
            sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_INDEX,
            sqlite3.SQLITE_ALTER_TABLE, sqlite3.SQLITE_DROP_TABLE,
        }
        def authorize(action, arg1, arg2, database, origin):
            if action in write_actions:
                writes.append((action, arg1, arg2))
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        readonly.set_authorizer(authorize)
        payload, request_id, request_hash, task, result = self.inspect(readonly)
        self.assertEqual(payload, self.payload)
        self.assertEqual((request_id, request_hash),
                         (self.payload["request_id"], self.payload["request_sha256"]))
        self.assertEqual((task["task_id"], task["owner_run_id"]), (self.task, self.run))
        self.assertIsNone(result)
        self.assertEqual(writes, [])
        self.assertEqual(readonly.total_changes, 0)

    def test_argv_and_resource_self_selection_are_rejected_before_ownership(self):
        for key, value, reason in (
                ("argv", ["lake", "build"], "WORKER_BUILD_COMMAND_FORBIDDEN"),
                ("resource_class", "B0", "WORKER_RESOURCE_CLASS_FORBIDDEN")):
            with self.subTest(field=key):
                self.payload[key] = value
                self.publish()
                self.assert_refused(reason)
                del self.payload[key]
        self.publish()

    def test_current_bytes_change_even_with_same_mtime_refuses(self):
        before = self.path.stat()
        mutated = dict(self.payload, reason="mutated")
        self.path.write_text(json.dumps(mutated), encoding="utf-8")
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assert_refused("BUILD_REQUEST_MUTATED_AFTER_VALIDATION")

    def test_filename_id_mismatch_and_outside_inbox_refuse(self):
        original = self.path
        self.path = original.with_name("BR-other-fixture.json")
        self.path.write_bytes(original.read_bytes())
        result = self.assert_refused("BUILD_REQUEST_SCHEMA_INVALID")
        self.assertIn("REQUEST_FILENAME_ID_MISMATCH", result["errors"])
        self.path = self.root / original.name
        self.path.write_bytes(original.read_bytes())
        result = self.assert_refused("BUILD_REQUEST_SCHEMA_INVALID")
        self.assertIn("REQUEST_PATH_OUTSIDE_INBOX", result["errors"])

    def test_missing_submission_evidence_is_not_reconstructed(self):
        self.receipt.unlink()
        self.assert_refused("BUILD_REQUEST_OWNERSHIP_INVALID:SUBMISSION_RECEIPT_MISSING")
        self.assertFalse(self.receipt.exists())

    def test_changed_receipt_identity_and_token_hash_refuse(self):
        original = self.receipt.read_bytes()
        for field, value, reason in (
                ("request_sha256", "b" * 64, "BUILD_REQUEST_MUTATED_AFTER_VALIDATION"),
                ("worker_id", "other-worker", "BUILD_REQUEST_OWNERSHIP_INVALID:SUBMISSION_RECEIPT_BINDING_MISMATCH"),
                ("lease_token_sha256", "c" * 64, "BUILD_REQUEST_OWNERSHIP_INVALID:LEASE_PROOF_MISMATCH")):
            with self.subTest(field=field):
                receipt = json.loads(original)
                receipt[field] = value
                self.receipt.write_text(json.dumps(receipt), encoding="utf-8")
                self.assert_refused(reason)
        self.receipt.write_bytes(original)

    def test_lease_expiry_and_task_run_drift_refuse(self):
        self.conn.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z'")
        self.assert_refused("BUILD_REQUEST_OWNERSHIP_INVALID:STALE_LEASE_REFUSED")
        self.conn.execute("UPDATE tasks SET owner_run_id='OTHER-RUN'")
        result = self.assert_refused("BUILD_REQUEST_OWNERSHIP_INVALID")
        self.assertEqual(result["errors"], ["TASK_RUN_OWNER_MISMATCH"])

    def test_idempotent_ingestion_returns_original_identity_without_new_writes(self):
        self.seed_ingestion()
        self.conn.execute("UPDATE worker_leases SET state='EXPIRED'")
        before = self.conn.total_changes
        result = self.inspect()[-1]
        self.assertEqual((result["status"], result["build_id"]),
                         ("ALREADY_INGESTED", "B-original-fixture"))
        self.assertEqual(self.conn.total_changes, before)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_existing_id_different_request_hash_is_never_idempotent(self):
        self.seed_ingestion(request_hash="f" * 64)
        self.assert_refused("BUILD_REQUEST_MUTATED_AFTER_VALIDATION")

    def test_request_only_result_stays_request_only(self):
        self.conn.execute("BEGIN IMMEDIATE")
        result = records.record_project_validation_request(
            self.conn, self.root, self.path, self.payload["request_id"], self.payload["request_sha256"])
        self.assertTrue(self.conn.in_transaction)
        self.assertEqual((result["status"], result["build_id"]), ("REQUEST_ONLY", ""))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)
        self.conn.execute("COMMIT")
        self.assertEqual(self.inspect()[-1]["status"], "REQUEST_ONLY")

    def test_recording_and_coalescing_obey_the_callers_rollback(self):
        self.conn.execute("INSERT INTO builds(build_id,class,cost,state,intent_key,created_at,target_key,cmd) "
                          "VALUES('B-coalesced-fixture','B1',1,'QUEUED','intent-fixture','2026-01-01','target-fixture','[]')")
        self.conn.execute("BEGIN IMMEDIATE")
        result = records.coalesced_build_request(self.conn, self.root, self.path,
            self.payload["request_id"], self.payload["request_sha256"], "intent-fixture")
        self.assertEqual((result["status"], result["build_id"]), ("COALESCED", "B-coalesced-fixture"))
        self.assertTrue(self.conn.in_transaction)
        self.conn.execute("ROLLBACK")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM build_request_ingestions").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_coalescing_does_not_select_finished_build(self):
        self.conn.execute("INSERT INTO builds(build_id,class,cost,state,intent_key,created_at,target_key,cmd) "
                          "VALUES('B-done-fixture','B1',1,'DONE','intent-fixture','2026-01-01','target-fixture','[]')")
        before = self.conn.total_changes
        self.assertIsNone(records.coalesced_build_request(self.conn, self.root, self.path,
            self.payload["request_id"], self.payload["request_sha256"], "intent-fixture"))
        self.assertEqual(self.conn.total_changes, before)

    def test_new_and_reused_records_do_not_create_execution_or_build_pass(self):
        for state, status, stored_status, mode in (
                ("QUEUED", "INGESTED", "INGESTED", "NOT_EXECUTED"),
                ("REUSED_CURRENT", "REUSED", "REUSED_BUILD_EVIDENCE", "REUSED_CURRENT")):
            with self.subTest(state=state):
                self.conn.execute("BEGIN IMMEDIATE")
                result = records.record_ingested_build_request(self.conn, self.root, self.path,
                    self.payload["request_id"], self.payload["request_sha256"],
                    {"build_id": "B-record-result", "state": state})
                self.assertEqual((result["status"], result["evidence_mode"]), (status, mode))
                self.assertEqual(self.conn.execute("SELECT status FROM build_request_ingestions").fetchone()[0], stored_status)
                self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)
                self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
                self.assertTrue(self.conn.in_transaction)
                self.conn.execute("ROLLBACK")

    def test_execution_provenance_requires_real_ingestion_join(self):
        row = dict(provenance_status="LEASE_AND_SCOPE_VALIDATED", task_id=self.task,
            run_id=self.run, worker_id=self.worker, lease_id=self.lease, build_kind="LEAN_FILE",
            validated_target=self.payload["target"], source_fingerprint=self.payload["source_fingerprint"],
            source_request_id=self.payload["request_id"], source_request_sha256=self.payload["request_sha256"],
            request_path=self.path.relative_to(self.root).as_posix(), build_id="B-original-fixture")
        self.assertEqual(records._execution_guard_request_provenance(self.conn, self.root, row),
                         "BUILD_EXECUTION_POLICY_REFUSED:INGESTION_PROVENANCE_MISSING")
        self.seed_ingestion()
        self.assertEqual(records._execution_guard_request_provenance(self.conn, self.root, row), "")
        row["build_id"] = "B-unrelated-fixture"
        self.assertEqual(records._execution_guard_request_provenance(self.conn, self.root, row),
                         "BUILD_EXECUTION_POLICY_REFUSED:INGESTION_PROVENANCE_MISSING")



class CurrentBuildOwnerTests(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = BuildRecordTests("runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = fixture.root / "config"
        config.mkdir()
        (config / "coordinator.toml").write_text("[scheduler]\nEXECUTION_MODE='THUNDER'\n", encoding="utf-8")
        fixture.conn.execute("UPDATE tasks SET owner_role='CHILD_WORKER',jsonl_raw=?",
                             (json.dumps({"task_id": fixture.task, "target": "FinitePGroups/Test.lean"}),))
        fixture.conn.execute("UPDATE worker_leases SET attempt_id='ATTEMPT-1'")

    def owner(self, provenance="LEASE_AND_SCOPE_VALIDATED", worker=None, lease=None):
        f = self.fixture
        return records._r128_current_owner(f.root, f.conn, f.task, f.run, provenance,
            f.worker if worker is None else worker, f.lease if lease is None else lease)

    def test_current_lease_identity_is_exact_and_read_only(self):
        f = self.fixture
        before = f.conn.total_changes
        self.assertEqual(self.owner(), {"run_id": f.run, "fencing_generation": 0,
            "attempt_id": "ATTEMPT-1", "worker_id": f.worker, "lease_id": f.lease})
        with self.assertRaisesRegex(ValueError, "R128_WORKER_LEASE_CHANGED"):
            self.owner(worker="other-worker")
        with self.assertRaisesRegex(ValueError, "R128_WORKER_LEASE_CHANGED"):
            self.owner(lease="other-lease")
        self.assertEqual(f.conn.total_changes, before)

    def test_current_fence_cannot_reuse_previous_lease_attempt(self):
        f = self.fixture
        f.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,1,'ATTEMPT-2')",
                       (f.task,))
        before = f.conn.total_changes
        with self.assertRaisesRegex(ValueError, "CURRENT_WORKER_LEASE_REQUIRED"):
            self.owner()
        f.conn.execute("UPDATE worker_leases SET fencing_generation=1")
        with self.assertRaisesRegex(ValueError, "CURRENT_WORKER_ATTEMPT_REQUIRED"):
            self.owner()
        self.assertEqual(f.conn.total_changes, before + 1)
        f.conn.execute("UPDATE worker_leases SET attempt_id='ATTEMPT-2'")
        self.assertEqual(self.owner()["attempt_id"], "ATTEMPT-2")
        f.conn.execute("UPDATE tasks SET state='DONE'")
        with self.assertRaisesRegex(ValueError, "CURRENT_OWNER_RUNNING_REQUIRED"):
            self.owner()

    def test_main_origin_requires_empty_worker_identity(self):
        f = self.fixture
        (f.root / "config/coordinator.toml").write_text("[scheduler]\nEXECUTION_MODE='SINGLE'\n", encoding="utf-8")
        f.conn.execute("UPDATE tasks SET owner_role='MAIN_INLINE'")
        before = f.conn.total_changes
        for origin in ("MAIN_STRUCTURED_VALIDATED", "MAIN_REVALIDATION_VALIDATED"):
            result = self.owner(origin, worker="", lease="")
            self.assertEqual((result["worker_id"], result["lease_id"], result["attempt_id"]), ("", "", ""))
        for origin, worker, lease in (("OTHER", "", ""), ("MAIN_STRUCTURED_VALIDATED", "worker", ""),
                                      ("MAIN_STRUCTURED_VALIDATED", "", "lease")):
            with self.subTest(origin=origin, worker=worker, lease=lease), self.assertRaisesRegex(ValueError, "R128_STRUCTURED_ORIGIN_REQUIRED"):
                self.owner(origin, worker=worker, lease=lease)
        self.assertEqual(f.conn.total_changes, before)

if __name__ == "__main__":
    unittest.main(verbosity=2)
