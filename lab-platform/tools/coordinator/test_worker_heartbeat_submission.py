#!/usr/bin/env python3
"""Real private SQLite/message tests; no production root, Lake, or process launch."""
from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core
import leases
import main_cli
import tasks
import worker_protocol as worker
from test_unit_v5 import claimed_probe_root, capture_call, output_fields, parser_commands


class HeartbeatSubmissionTests(unittest.TestCase):
    def setUp(self):
        self.context = claimed_probe_root()
        self.probe = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        self.root = self.probe["root_path"]
        self.db = self.probe["db_path"]
        self.sequence = 0

    def connect(self):
        conn = sqlite3.connect(str(self.db))
        conn.row_factory = sqlite3.Row
        return conn

    def snapshot(self):
        with contextlib.closing(self.connect()) as conn:
            return {table: [tuple(r) for r in conn.execute("SELECT * FROM " + table)]
                    for table in ("tasks", "worker_leases", "task_fencing", "builds", "events", "meta")}

    def argv(self, command):
        return ["--root", str(self.root), "--db", str(self.db), command] + [item
                for name in ("task_id", "run_id", "worker_id", "lease_id", "lease_token")
                for item in ("--" + name.replace("_", "-"), self.probe[name])]

    def submit(self, progress="", identifier=None):
        self.sequence += 1
        argv = self.argv("heartbeat-submit") + ["--submission-id", identifier or f"HB-test-{self.sequence}"]
        if progress:
            argv += ["--progress-watermark", progress]
        rc, output = capture_call(worker.main, argv)
        self.assertEqual(rc, 0, output)
        self.assertNotIn(self.probe["lease_token"], output)
        return output_fields(output)["HEARTBEAT_SUBMISSION"]

    def ingest(self, submission, **extra):
        args = {key: self.probe[key] for key in ("root", "db", "jsonl", "_control_plane", "actor")}
        args.update(submission=submission, lease_token=self.probe["lease_token"])
        args.update(extra)
        rc, output = capture_call(tasks.cmd_heartbeat_ingest, argparse.Namespace(**args))
        self.assertNotIn(self.probe["lease_token"], output)
        return rc, output

    def rewrite(self, submission, edit, *, sign=False):
        path = self.root / submission
        value = json.loads(path.read_text(encoding="utf-8"))
        edit(value)
        if sign:
            value["payload_hmac_sha256"] = worker.heartbeat_authentication(value, self.probe["lease_token"])
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_worker_submits_without_sql_mutation_then_main_consumes_once(self):
        before = self.snapshot()
        submission = self.submit("leaf-ready")
        self.assertEqual(before, self.snapshot())
        rc, out = self.ingest(submission)
        self.assertEqual(rc, 0, out)
        self.assertIn("HEARTBEAT_INGEST=APPLIED", out)
        consumed = self.snapshot()
        rc, out = self.ingest(submission)
        self.assertEqual(rc, 0, out)
        self.assertIn("ALREADY_CONSUMED", out)
        self.assertEqual(consumed, self.snapshot())
        self.assertNotIn(self.probe["lease_token"], json.dumps(consumed))
        for path in (self.root / "work" / "receipts").glob("*.json"):
            self.assertNotIn(self.probe["lease_token"], path.read_text(encoding="utf-8"))

    def test_submission_retry_is_immutable_and_conflicting_progress_refuses(self):
        submission = self.submit("one", "HB-retry")
        original = (self.root / submission).read_bytes()
        self.assertEqual(submission, self.submit("one", "HB-retry"))
        rc, out = capture_call(worker.main, self.argv("heartbeat-submit") +
                               ["--submission-id", "HB-retry", "--progress-watermark", "two"])
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(original, (self.root / submission).read_bytes())

    def test_accepted_replay_after_expiry_returns_original_event_without_renewal(self):
        submission = self.submit()
        self.assertEqual(self.ingest(submission)[0], 0)
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z',state='INVALIDATED'")
            conn.execute("UPDATE tasks SET state='DONE',owner_run_id=''")
        before = self.snapshot()
        rc, out = self.ingest(submission)
        self.assertEqual(rc, 0, out)
        self.assertIn("ALREADY_CONSUMED", out)
        self.assertEqual(before, self.snapshot())

    def test_every_payload_field_is_authenticated_or_exactly_rejected(self):
        submission = self.submit()
        path = self.root / submission
        original = path.read_bytes()
        for key in worker.HEARTBEAT_FIELDS:
            with self.subTest(key=key):
                path.write_bytes(original)
                self.rewrite(submission, lambda v: v.__setitem__(key, v[key] + 1 if type(v[key]) is int else v[key] + "x"))
                before = self.snapshot()
                self.assertNotEqual(self.ingest(submission)[0], 0)
                self.assertEqual(before, self.snapshot())

    def test_token_hash_cannot_authenticate_a_message(self):
        submission = self.submit()
        self.rewrite(submission, lambda v: v.__setitem__("payload_hmac_sha256",
            worker.heartbeat_authentication(v, core.text_sha256(self.probe["lease_token"]))))
        before = self.snapshot()
        self.assertNotEqual(self.ingest(submission)[0], 0)
        self.assertEqual(before, self.snapshot())

    def test_unconsumed_expired_message_and_old_attempt_are_refused(self):
        for field, value in (("valid_until", "2000-01-01T00:00:00Z"), ("attempt_id", "ATTEMPT-OLD")):
            with self.subTest(field=field):
                submission = self.submit()
                self.rewrite(submission, lambda v: v.__setitem__(field, value), sign=True)
                before = self.snapshot()
                self.assertNotEqual(self.ingest(submission)[0], 0)
                self.assertEqual(before, self.snapshot())

    def test_consumed_identity_cannot_be_reused_for_other_progress(self):
        submission = self.submit("one")
        self.assertEqual(self.ingest(submission)[0], 0)
        self.rewrite(submission, lambda v: v.__setitem__("progress_watermark", "two"), sign=True)
        before = self.snapshot()
        rc, out = self.ingest(submission)
        self.assertNotEqual(rc, 0)
        self.assertIn("REPLAY_CONFLICT", out)
        self.assertEqual(before, self.snapshot())

    def test_m03_budget_is_enforced_only_by_main_and_real_progress_resets_it(self):
        for _ in range(3):
            submission = self.submit()
            self.assertEqual(self.ingest(submission)[0], 0)
        submission = self.submit()
        before = self.snapshot()
        rc, out = self.ingest(submission)
        self.assertNotEqual(rc, 0)
        self.assertIn("INDEPENDENT_RENEWAL_BUDGET_EXCEEDED", out)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.ingest(self.submit("new-real-worker-progress"))[0], 0)
        with contextlib.closing(self.connect()) as conn:
            row = conn.execute("SELECT independent_renewals,progress_watermark FROM worker_leases").fetchone()
            self.assertEqual(tuple(row), (0, "new-real-worker-progress"))

    def test_actual_lease_expiry_and_wrong_main_token_refuse(self):
        submission = self.submit()
        self.assertNotEqual(self.ingest(submission, lease_token="wrong-private-token")[0], 0)
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z'")
        before = self.snapshot()
        self.assertNotEqual(self.ingest(submission)[0], 0)
        self.assertEqual(before, self.snapshot())

    def test_writer_transaction_revalidates_lease_fence_and_message(self):
        original_begin = tasks.begin_immediate
        for change in ("attempt", "fence", "message"):
            with self.subTest(change=change), claimed_probe_root() as fresh:
                saved = (self.probe, self.root, self.db)
                self.probe, self.root, self.db = fresh, fresh["root_path"], fresh["db_path"]
                try:
                    submission = self.submit()
                    def race(conn):
                        if change == "message":
                            self.rewrite(submission, lambda v: v.__setitem__("progress_watermark", "replaced"), sign=True)
                        else:
                            with contextlib.closing(self.connect()) as other, other:
                                if change == "attempt":
                                    other.execute("UPDATE worker_leases SET attempt_id='ATTEMPT-REPLACED'")
                                else:
                                    other.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,1,'new')", (fresh["task_id"],))
                        return original_begin(conn)
                    with mock.patch.object(tasks, "begin_immediate", side_effect=race):
                        self.assertNotEqual(self.ingest(submission)[0], 0)
                    with contextlib.closing(self.connect()) as conn:
                        self.assertEqual(conn.execute("SELECT independent_renewals FROM worker_leases").fetchone()[0], 0)
                        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events WHERE object_id LIKE 'HB-%'").fetchone()[0], 0)
                finally:
                    self.probe, self.root, self.db = saved

    def test_event_insert_failure_rolls_back_both_updates(self):
        submission = self.submit("progress")
        before = self.snapshot()
        with mock.patch.object(tasks, "emit_event", side_effect=sqlite3.OperationalError("synthetic event failure")):
            self.assertNotEqual(self.ingest(submission)[0], 0)
        self.assertEqual(before, self.snapshot())

    def test_mode_role_scope_and_main_plane_are_not_inferred_from_labels(self):
        submission = self.submit()
        self.assertNotEqual(self.ingest(submission, _control_plane="worker", actor="main")[0], 0)
        self.rewrite(submission, lambda v: v.__setitem__("scope", "BUILD_AUTHORIZATION"), sign=True)
        self.assertNotEqual(self.ingest(submission)[0], 0)
        submission = self.submit()
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("UPDATE tasks SET owner_role='MAIN_INLINE'")
        self.assertNotEqual(self.ingest(submission)[0], 0)

    def test_main_cli_consumption_skips_unrelated_recovery_but_keeps_stop_policy_gates(self):
        submission = self.submit()
        argv = ["--root", str(self.root), "--db", str(self.db), "heartbeat-ingest",
                "--submission", submission, "--lease-token", self.probe["lease_token"]]
        with mock.patch.object(main_cli, "reconcile_transaction_recovery", side_effect=AssertionError("unrelated recovery")), \
             mock.patch.object(main_cli, "recover_transition", side_effect=AssertionError("unrelated recovery")), \
             mock.patch.object(main_cli, "maybe_finalize_transition", side_effect=AssertionError("unrelated finalize")), \
             mock.patch.object(main_cli, "finalize_projection", side_effect=AssertionError("unrelated projection")):
            self.assertEqual(capture_call(main_cli.main, argv)[0], 0)
        with mock.patch.object(main_cli, "pending_stop_gate", return_value="pending"):
            self.assertNotEqual(capture_call(main_cli.main, argv)[0], 0)
        with mock.patch.object(main_cli, "pending_policy_update", return_value="pending"):
            self.assertNotEqual(capture_call(main_cli.main, argv)[0], 0)
        self.assertEqual(parser_commands(worker.build_parser()), set(worker.WORKER_COMMANDS))
        self.assertIn("heartbeat-ingest", parser_commands(main_cli.build_parser()))
        self.assertFalse(hasattr(worker, "connect_worker_heartbeat"))
        self.assertFalse(hasattr(tasks, "cmd_heartbeat"))

    def test_all_three_worker_apis_use_real_readonly_sql_without_write_attempts(self):
        handoff = self.root / "work/handoffs/characterization.json"
        handoff.parent.mkdir(parents=True, exist_ok=True)
        handoff.write_text(json.dumps({"task_id": self.probe["task_id"], "worker_id": self.probe["worker_id"],
            "started_at": core.now_iso(), "finished_at": core.now_iso(), "result_status": "PASS",
            "files_changed": ["work/handoffs/characterization.json"],
            "lean": {"declarations": [], "build_requests": [], "build_results": []},
            "findings": [], "blockers": [], "suggested_followups": [], "source_impact": "none",
            "literature_impact": "none", "novelty_impact": "none", "notes": "private fixture"}), encoding="utf-8")
        commands = [self.argv("heartbeat-submit"), self.argv("handoff-submit") + ["--handoff", "work/handoffs/characterization.json"],
                    self.argv("build-intent-submit") + ["--request-id", "BR-HEARTBEAT-AUTH", "--build-kind", "LEAN_FILE",
                                                        "--target", "FinitePGroups/Characterization.lean"]]
        forbidden = {getattr(sqlite3, name) for name in (
            "SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE", "SQLITE_CREATE_TABLE", "SQLITE_ALTER_TABLE",
            "SQLITE_DROP_TABLE", "SQLITE_CREATE_INDEX", "SQLITE_DROP_INDEX", "SQLITE_CREATE_TRIGGER", "SQLITE_DROP_TRIGGER")}
        original = sqlite3.connect
        attempts, reads, uris = [], [], []
        def guarded_open(*args, **kwargs):
            uris.append(str(args[0]))
            conn = original(*args, **kwargs)
            def authorizer(action, arg1, arg2, db, trigger):
                if action in forbidden:
                    attempts.append((action, arg1, arg2))
                    return sqlite3.SQLITE_DENY
                if action == sqlite3.SQLITE_READ:
                    reads.append((arg1, arg2))
                return sqlite3.SQLITE_OK
            conn.set_authorizer(authorizer)
            return conn
        for command in commands:
            before = self.snapshot()
            with mock.patch.object(sqlite3, "connect", side_effect=guarded_open):
                rc, out = capture_call(worker.main, command)
            self.assertEqual(rc, 0, out)
            self.assertEqual(before, self.snapshot())
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("DROP TABLE task_fencing")
        for command in commands:
            with mock.patch.object(sqlite3, "connect", side_effect=guarded_open):
                rc, out = capture_call(worker.main, command)
            self.assertNotEqual(rc, 0, out)
            self.assertIn("WORKER_FENCING_SCHEMA_INVALID", out)
        self.assertEqual(attempts, [])
        self.assertTrue(reads)
        self.assertTrue(uris and all("?mode=ro" in value for value in uris))

    def test_missing_fence_schema_or_attempt_mismatch_never_repairs_or_allows(self):
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,0,'wrong')", (self.probe["task_id"],))
        rc, out = capture_call(worker.main, self.argv("heartbeat-submit"))
        self.assertNotEqual(rc, 0)
        self.assertIn("FENCING_ATTEMPT_MISMATCH", out)
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("DROP TABLE task_fencing")
        rc, out = capture_call(worker.main, self.argv("heartbeat-submit"))
        self.assertNotEqual(rc, 0)
        self.assertIn("WORKER_FENCING_SCHEMA_INVALID", out)
        with contextlib.closing(self.connect()) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='task_fencing'").fetchone())

    def test_fractional_fence_and_missing_mode_metadata_are_not_normalized_to_authority(self):
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("UPDATE worker_leases SET fencing_generation=0.5")
        rc, out = capture_call(worker.main, self.argv("heartbeat-submit"))
        self.assertNotEqual(rc, 0)
        self.assertIn("WORKER_LEASE_IDENTITY_INVALID", out)
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("UPDATE worker_leases SET fencing_generation=0")
        submission = self.submit()
        with contextlib.closing(self.connect()) as conn, conn:
            conn.execute("DELETE FROM meta WHERE key=?", (core.EXECUTION_MODE_META,))
        self.assertNotEqual(self.ingest(submission)[0], 0)


if __name__ == "__main__":
    unittest.main()
