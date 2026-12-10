"""Focused contract tests for the R2 Main policy transaction; temporary roots only."""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import policy_update as pu
from core import now_iso
from store import connect, meta_get

CONFIG = b"""[scheduler]
EXECUTION_MODE='SINGLE'
CAMPAIGN_MODE='NORMAL'
MATH_ADVANCE=true
NEW_THEOREM_EXPLORATION=false
NEW_SOURCE_FRONTIER_ADVANCE=true
NEW_RESEARCH_FRONTIER_ADVANCE=false
MAX_ACTIVE_WORKERS=10
REPO_WORKER_CAP=10
MAX_AGENT_DEPTH=1
CHILD_MAY_SPAWN=false
FROZEN_PAIRWISE_311=true
[lake]
LAKE_MAX_CAPACITY=1
"""
TARGET = {"NEW_THEOREM_EXPLORATION": True, "NEW_RESEARCH_FRONTIER_ADVANCE": True}


class ResearchPolicyTransactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fpg-policy-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "config").mkdir()
        self.policy = self.root / pu.POLICY_REL
        self.policy.write_bytes(CONFIG)
        (self.root / "work").mkdir()
        authority = self.root / "THUNDER_GOAL_6PRO_R2_20261106.md"
        authority.write_text("Synthetic R2 authorization for exactly two research flags.", encoding="utf-8")
        self.db = self.root / ".coord/state.sqlite"
        conn = connect(self.db, self.root)
        conn.execute(
            "INSERT INTO tasks(task_id,state,owner_run_id,task_class,write_set,read_set,"
            "owner_role,jsonl_raw) VALUES(?,?,?,?,?,?,?,?)",
            ("TASK-MIGRATE", "RUNNING", "RUN-MIGRATE", "ARCHITECTURE_POLICY",
             json.dumps([pu.POLICY_REL]), "[]", "MAIN_INLINE", '{"target":"migrate"}'))
        conn.execute("INSERT INTO leases VALUES(?,?,?,?,?)",
                     (pu.POLICY_REL, "TASK-MIGRATE", "RUN-MIGRATE", 1, now_iso()))
        conn.close()
        self.request = {
            "schema": pu.REQUEST_SCHEMA, "transaction_id": "POLICY-TEST",
            "task_id": "TASK-MIGRATE", "run_id": "RUN-MIGRATE",
            "expected_policy_sha256": pu.policy_sha256(self.root),
            "expected_values": {k: False for k in TARGET},
            "updates": dict(TARGET),
            "reason": "Synthetic user-authorized R2 proof admission migration",
            "authority": {"path": authority.name,
                          "sha256": hashlib.sha256(authority.read_bytes()).hexdigest()},
        }

    def sql(self, query, params=()):
        conn = sqlite3.connect(self.db)
        try:
            value = conn.execute(query, params).fetchall()
            conn.commit()
            return value
        finally:
            conn.close()

    def call(self, action, *, main=True, actor="main", **overrides):
        args = argparse.Namespace(root=str(self.root), db=str(self.db),
                                  actor=actor, _control_plane="main" if main else "worker",
                                  policy_action=action)
        if action == "prepare":
            request_file = self.root / "work/request.json"
            request_file.write_text(json.dumps(self.request), encoding="utf-8")
            args.request_file = "work/request.json"
            args.request_sha256 = hashlib.sha256(request_file.read_bytes()).hexdigest()
        else:
            args.transaction_id = self.request["transaction_id"]
            args.expected_sha256 = pu.policy_sha256(self.root)
        for key, value in overrides.items():
            setattr(args, key, value)
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            rc = pu.cmd_policy_update(args)
        self.output = stream.getvalue()
        return rc

    def prepare(self):
        self.assertEqual(self.call("prepare"), 0, self.output)
        self.assertEqual(self.policy.read_bytes(), CONFIG)

    def journal(self):
        return json.loads(pu._journal_path(self.root, self.request["transaction_id"]).read_text())

    def assert_refused(self, action="prepare", contains="", **kwargs):
        before = self.policy.read_bytes()
        self.assertNotEqual(self.call(action, **kwargs), 0, self.output)
        self.assertIn(contains, self.output)
        self.assertEqual(self.policy.read_bytes(), before)

    def test_main_marker_and_explicit_actor_required(self):
        self.assert_refused(main=False, contains="MAIN_CONTROL_PLANE_ONLY")
        self.assert_refused(actor="worker", contains="EXPLICIT_MAIN_ACTOR_REQUIRED")

    def test_only_allowlisted_bool_keys(self):
        self.request["updates"]["LAKE_MAX_CAPACITY"] = 2
        self.assert_refused(contains="POLICY_KEY_NOT_ALLOWLISTED")
        self.request["updates"] = {k: "true" for k in TARGET}
        self.assert_refused(contains="POLICY_VALUES_MUST_BE_BOOLEANS")

    def test_expected_sha_and_values(self):
        self.request["expected_policy_sha256"] = "0" * 64
        self.assert_refused(contains="POLICY_SHA_MISMATCH")
        self.request["expected_policy_sha256"] = pu.policy_sha256(self.root)
        self.request["expected_values"]["NEW_THEOREM_EXPLORATION"] = True
        self.assert_refused(contains="EXPECTED_POLICY_VALUE_MISMATCH")

    def test_missing_or_changed_authority_refused(self):
        self.request["authority"]["sha256"] = "0" * 64
        self.assert_refused(contains="AUTHORITY_SHA_MISMATCH")
        self.request["authority"]["path"] = "../outside.md"
        self.assert_refused(contains="AUTHORITY_OUTSIDE_CONTRACT_READ_SCOPE")

    def test_owner_state_class_and_write_lease_required(self):
        for column, value, error in [
            ("owner_run_id", "RUN-OTHER", "TASK_RUN_NOT_CURRENT_RUNNING_OWNER"),
            ("state", "DONE", "TASK_RUN_NOT_CURRENT_RUNNING_OWNER"),
            ("task_class", "PROOF", "ARCHITECTURE_TASK_REQUIRED"),
            ("write_set", "[]", "POLICY_WRITE_SCOPE_REQUIRED"),
        ]:
            old = self.sql("SELECT " + column + " FROM tasks")[0][0]
            self.sql("UPDATE tasks SET " + column + "=?", (value,))
            self.assert_refused(contains=error)
            self.sql("UPDATE tasks SET " + column + "=?", (old,))
        self.sql("DELETE FROM leases")
        self.assert_refused(contains="CURRENT_POLICY_WRITE_LEASE_REQUIRED")

    def test_conflicting_projection_lease(self):
        self.sql("INSERT INTO leases VALUES(?,?,?,?,?)",
                 ("human_check/generated", "OTHER", "OTHER-RUN", 1, now_iso()))
        self.assert_refused(contains="CONFLICTING_POLICY_OR_PROJECTION_LEASE")

    def test_builds_or_tokens_busy(self):
        self.sql("INSERT INTO builds(build_id,class,cost,state,target_key,cmd,created_at,tokens,"
                 "command_origin,build_kind,command_template_version,source_fingerprint,"
                 "provenance_status,validated_target) VALUES('B1','B1',1,'RUNNING',"
                 "'target','[]',?,1,'MAIN_CANONICAL_BUILDER','LEAN_FILE','BUILD_INTENT_V1',"
                 "'fixture-source','MAIN_STRUCTURED_VALIDATED','FinitePGroups/Test.lean')",
                 (now_iso(),))
        self.assert_refused(contains="BUILD_QUEUE_OR_TOKEN_BUSY")
        self.sql("UPDATE builds SET state='QUEUED',tokens=0")
        self.assert_refused(contains="BUILD_QUEUE_OR_TOKEN_BUSY")

    def test_active_production_write_blocks_migration(self):
        self.sql("INSERT INTO tasks(task_id,state,write_set) VALUES('PROOF','RUNNING',?)",
                 (json.dumps(["FinitePGroups/New.lean"]),))
        self.assert_refused(contains="PRODUCTION_PROOF_LEASE_BUSY")

    def test_child_lease_must_be_live_and_current_fence(self):
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        self.assert_refused(contains="CURRENT_WORKER_LEASE_REQUIRED")
        self.sql("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                 "lease_token_sha256,state,issued_at,expires_at,fencing_generation,attempt_id) "
                 "VALUES('L','TASK-MIGRATE','RUN-MIGRATE','w','not-a-secret','ACTIVE',?,?,0,'ATTEMPT-RUN-MIGRATE')",
                 (now_iso(), "2099-01-01T00:00:00Z"))
        self.prepare()
        self.sql("INSERT INTO task_fencing VALUES('TASK-MIGRATE',1,'new',?,'test')", (now_iso(),))
        self.assert_refused("apply", contains="CURRENT_WORKER_LEASE_REQUIRED")

    def test_atomic_update_journal_projections_audit_and_idempotency(self):
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        expected = CONFIG
        for key in TARGET:
            expected = expected.replace((key + "=false").encode(), (key + "=true").encode())
        self.assertEqual(self.policy.read_bytes(), expected)
        self.assertEqual(self.journal()["state"], "COMMITTED")
        self.assertIn(pu.policy_sha256(self.root), (self.root / "docs/EFFECTIVE_POLICY.md").read_text())
        self.assertFalse(pu.pending_policy_update(self.root))
        self.assertTrue((self.root / "work/receipts/POLICY-TEST.receipt.json").is_file())
        count = self.sql("SELECT COUNT(*) FROM events")[0][0]
        self.assertEqual(self.call("apply"), 0, self.output)
        self.assertIn("IDEMPOTENT=TRUE", self.output)
        self.assertEqual(count, self.sql("SELECT COUNT(*) FROM events")[0][0])
        self.assertEqual(self.sql("SELECT state FROM tasks")[0][0], "RUNNING")

    def test_rollback_restores_original_and_retains_commit_history(self):
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertEqual(self.journal()["state"], "ROLLED_BACK")
        self.assertTrue((self.root / "work/receipts/POLICY-TEST.receipt.json").exists())
        self.assertFalse((self.root / "docs/EFFECTIVE_POLICY.md").exists())

    def test_rollback_will_not_erase_intervening_user_edit(self):
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        self.policy.write_bytes(self.policy.read_bytes() + b"# unrelated new edit\n")
        self.assert_refused("rollback", contains="ROLLBACK_POLICY_DRIFT_REFUSED")

    def test_projection_failure_restores_all_touched_files_and_hashes(self):
        target = self.root / "docs/EFFECTIVE_POLICY.md"
        target.parent.mkdir()
        target.write_text("old projection")
        self.prepare()
        def fail(root, db):
            target.write_text("partial new projection")
            (root / "human_check/generated").mkdir(parents=True)
            (root / "human_check/generated/new.tex").write_text("partial")
            raise RuntimeError("injected projection failure")
        with mock.patch.object(pu, "_regenerate", fail):
            self.assertNotEqual(self.call("apply"), 0)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertEqual(target.read_text(), "old projection")
        self.assertFalse((self.root / "human_check/generated/new.tex").exists())
        self.assertEqual(self.journal()["state"], "ROLLED_BACK")
        self.assertFalse(pu.pending_policy_update(self.root))
        self.assertEqual(self.sql("SELECT value FROM meta WHERE key='policy_sha256'")[0][0],
                         hashlib.sha256(CONFIG).hexdigest())

    def test_task_and_snapshot_changes_after_prepare_are_refused(self):
        self.prepare()
        self.sql("UPDATE tasks SET write_set=?", (json.dumps(["config"]),))
        self.assert_refused("apply", contains="TASK_AUTHORITY_CHANGED")

    def test_projection_changed_after_prepare_is_refused(self):
        self.prepare()
        p = self.root / "docs/EFFECTIVE_POLICY.md"
        p.parent.mkdir()
        p.write_text("concurrent Main generation")
        self.assert_refused("apply", contains="PROJECTION_CHANGED_AFTER_PREPARE")

    def test_tampered_journal_and_wrong_request_hash_are_refused(self):
        self.assert_refused(request_sha256="0" * 64, contains="REQUEST_SHA_MISMATCH")
        self.prepare()
        p = pu._journal_path(self.root, "POLICY-TEST")
        obj = self.journal()
        obj["request"]["updates"]["NEW_THEOREM_EXPLORATION"] = False
        p.write_text(json.dumps(obj))
        self.assert_refused("apply", contains="JOURNAL_BINDING_MISMATCH")

    def test_interrupted_apply_has_explicit_recovery(self):
        self.prepare()
        with mock.patch.object(pu, "_regenerate", side_effect=SystemExit("simulated process exit")):
            with self.assertRaises(SystemExit):
                self.call("apply")
        self.assertEqual(pu.pending_policy_update(self.root), "POLICY-TEST")
        self.assertEqual(self.journal()["state"], "APPLYING")
        self.assertEqual(self.call("recover"), 0, self.output)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertFalse(pu.pending_policy_update(self.root))

    def test_transition_lock_and_corrupt_pending_fail_closed(self):
        lock = self.root / ".coord/execution_mode_transition.lock"
        lock.write_text('{"pid":123}')
        original = lock.read_bytes()
        self.assert_refused(contains="LEGACY_TRANSITION_LOCK_PRESENT")
        self.assertEqual(lock.read_bytes(), original)
        lock.unlink()
        pending = self.root / pu.PENDING_REL
        pending.write_text("broken")
        self.assertEqual(pu.pending_policy_update(self.root), "CORRUPT_PENDING_MARKER")
        self.assert_refused(contains="PENDING_POLICY_TRANSACTION")

    def test_prepare_is_idempotent_after_apply(self):
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        count = self.sql("SELECT COUNT(*) FROM events")[0][0]
        self.assertEqual(self.call("prepare"), 0, self.output)
        self.assertIn("IDEMPOTENT=TRUE", self.output)
        self.assertEqual(count, self.sql("SELECT COUNT(*) FROM events")[0][0])

    def test_runtime_bookkeeping_sync_does_not_change_semantic_binding(self):
        self.prepare()
        self.sql("UPDATE tasks SET jsonl_raw=?",
                 (json.dumps({"target": "migrate", "state": "RUNNING",
                              "heartbeat_at": now_iso()}),))
        self.assertEqual(self.call("apply"), 0, self.output)

    def test_changed_semantic_target_refused(self):
        self.prepare()
        self.sql("UPDATE tasks SET jsonl_raw=?", ('{"target":"different authority"}',))
        self.assert_refused("apply", contains="TASK_AUTHORITY_CHANGED")

    def test_recover_after_expired_worker_lease_is_main_journal_recovery(self):
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        self.sql("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                 "lease_token_sha256,state,issued_at,expires_at,fencing_generation,attempt_id) "
                 "VALUES('L','TASK-MIGRATE','RUN-MIGRATE','w','not-a-secret','ACTIVE',?,?,0,'ATTEMPT-RUN-MIGRATE')",
                 (now_iso(), "2099-01-01T00:00:00Z"))
        self.prepare()
        with mock.patch.object(pu, "_regenerate", side_effect=SystemExit("process exit")):
            with self.assertRaises(SystemExit):
                self.call("apply")
        self.sql("UPDATE tasks SET state='BLOCKED',owner_run_id=''")
        self.sql("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00Z',state='EXPIRED'")
        self.sql("DELETE FROM leases")
        self.assertEqual(self.call("recover"), 0, self.output)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        record = self.journal()
        self.assertEqual(record["recovery_authority"]["kind"], "MAIN_JOURNAL_RECOVERY")
        self.assertEqual(record["recovery_authority"]["original_task_state"], "BLOCKED")
        receipt = json.loads((self.root /
            "work/receipts/POLICY-TEST.rollback.receipt.json").read_text())
        self.assertEqual(receipt["state"], "ROLLED_BACK")
        self.assertEqual(receipt["recovery_authority"]["kind"], "MAIN_JOURNAL_RECOVERY")

    def test_recovery_refuses_drift_or_new_conflicting_owner(self):
        self.prepare()
        with mock.patch.object(pu, "_regenerate", side_effect=SystemExit("process exit")):
            with self.assertRaises(SystemExit):
                self.call("apply")
        self.sql("UPDATE leases SET run_id='NEW-RUN'")
        self.assert_refused("recover", contains="CONFLICTING_POLICY_OR_PROJECTION_LEASE")
        self.sql("DELETE FROM leases")
        self.policy.write_bytes(self.policy.read_bytes() + b"# new edit\\n")
        self.assert_refused("recover", contains="ROLLBACK_POLICY_DRIFT_REFUSED")

    def test_committed_rollback_protects_later_projection_change(self):
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        target = self.root / "docs/EFFECTIVE_POLICY.md"
        target.write_text("later independent projection")
        self.assert_refused("rollback", contains="ROLLBACK_PROJECTION_DRIFT_REFUSED")
        self.assertEqual(target.read_text(), "later independent projection")
        self.assertEqual(self.journal()["state"], "COMMITTED")

    def test_atomic_replace_failure_rolls_back_and_emits_distinct_receipt(self):
        self.prepare()
        actual = pu.atomic_write_bytes
        failed = False
        def fail_once(path, data):
            nonlocal failed
            if Path(path) == self.policy and not failed:
                failed = True
                raise OSError("injected replace failure")
            return actual(path, data)
        with mock.patch.object(pu, "atomic_write_bytes", fail_once):
            self.assertNotEqual(self.call("apply"), 0)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertEqual(self.journal()["state"], "ROLLED_BACK")
        self.assertFalse(pu.pending_policy_update(self.root))
        self.assertTrue((self.root /
                         "work/receipts/POLICY-TEST.rollback.receipt.json").is_file())

    def test_explicit_orphan_lock_recovery_preserves_evidence_and_checks_liveness(self):
        self.prepare()
        with mock.patch.object(pu, "_regenerate", side_effect=SystemExit("process exit")):
            with self.assertRaises(SystemExit):
                self.call("apply")
        lock = self.root / ".coord/execution_mode_transition.lock"
        lock.write_text('{"pid":12345,"created_at":"crashed"}')
        sha = hashlib.sha256(lock.read_bytes()).hexdigest()
        with mock.patch.object(pu, "_pid_dead", return_value=False):
            self.assert_refused("recover", orphan_lock_sha256=sha,
                                contains="ORPHAN_LOCK_CAS_OR_LIVENESS_REFUSED")
        with mock.patch.object(pu, "_pid_dead", return_value=True):
            self.assertEqual(self.call("recover", orphan_lock_sha256=sha), 0, self.output)
        self.assertFalse(lock.exists())
        self.assertTrue((self.root / self.journal()["orphan_lock_evidence"]).is_file())

    def test_prepared_cancel_does_not_restore_unwritten_projections(self):
        self.prepare()
        target = self.root / "docs/EFFECTIVE_POLICY.md"
        target.parent.mkdir()
        target.write_text("legitimate generation after prepare")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(target.read_text(), "legitimate generation after prepare")
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertFalse(self.journal()["rollback_restore_required"])

    def test_crash_after_commit_journal_before_receipt_is_recoverable(self):
        self.prepare()
        actual = pu.atomic_write_json
        def crash(path, value):
            if Path(path).name == "POLICY-TEST.receipt.json":
                raise SystemExit("process lost before commit receipt")
            return actual(path, value)
        with mock.patch.object(pu, "atomic_write_json", crash):
            with self.assertRaises(SystemExit):
                self.call("apply")
        self.assertEqual(self.journal()["state"], "COMMITTED")
        self.assertEqual(pu.pending_policy_update(self.root), "POLICY-TEST")
        self.sql("UPDATE tasks SET state='BLOCKED',owner_run_id=''")
        self.assertEqual(self.call("recover"), 0, self.output)
        self.assertEqual(self.policy.read_bytes(), CONFIG)
        self.assertFalse(pu.pending_policy_update(self.root))

    def test_real_initial_worker_lease_without_fencing_row_binds_actual_attempt(self):
        from leases import issue_worker_lease
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        conn = connect(self.db, self.root)
        try:
            lease = issue_worker_lease(conn, self.root, task_id="TASK-MIGRATE",
                                       run_id="RUN-MIGRATE", worker_id="real-fixture-worker")
        finally:
            conn.close()
        self.assertEqual(self.sql("SELECT COUNT(*) FROM task_fencing")[0][0], 0)
        self.assertEqual(lease["attempt_id"], "ATTEMPT-RUN-MIGRATE")
        self.prepare()
        self.assertEqual(self.journal()["owner_binding"]["attempt_id"], lease["attempt_id"])
        self.assertEqual(self.call("apply"), 0, self.output)

    def test_ambiguous_initial_lease_attempts_are_refused(self):
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        for i in (1, 2):
            self.sql("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                     "lease_token_sha256,state,issued_at,expires_at,fencing_generation,attempt_id) "
                     "VALUES(?,'TASK-MIGRATE','RUN-MIGRATE',?,'not-a-secret','ACTIVE',?,?,0,?)",
                     ("L"+str(i),"W"+str(i),now_iso(),"2099-01-01T00:00:00Z","A"+str(i)))
        self.assert_refused(contains="CURRENT_WORKER_LEASE_REQUIRED")

    def test_cli_registers_only_main_endpoint(self):
        from main_cli import build_parser
        args = build_parser().parse_args(
            ["policy-update", "--actor", "main", "apply", "--transaction-id",
             "POLICY-TEST", "--expected-sha256", "a" * 64])
        self.assertEqual(args.func, pu.cmd_policy_update)
        self.assertEqual(args.policy_action, "apply")



class PolicyProjectionOwnerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = ResearchPolicyTransactionTest("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_regeneration_keeps_main_gate_cli_identity_and_real_policy_hash(self):
        import projections
        import operations
        f = self.fixture
        self.assertIs(pu.cmd_policy_regenerate, projections.cmd_policy_regenerate)
        self.assertIs(operations.cmd_policy_regenerate, projections.cmd_policy_regenerate)
        path = f.root / "docs/EFFECTIVE_POLICY.md"
        for actor, plane, reason in (("main", "worker", "MAIN_CONTROL_PLANE_ONLY"),
                                      ("main", "", "MAIN_CONTROL_PLANE_ONLY")):
            args = argparse.Namespace(root=str(f.root), actor=actor, _control_plane=plane)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertNotEqual(projections.cmd_policy_regenerate(args), 0)
            self.assertIn(reason, out.getvalue())
            self.assertFalse(path.exists())
        # The process marker is authority; actor remains descriptive, as in
        # the original command. Keep this distinction explicit after relocation.
        args = argparse.Namespace(root=str(f.root), actor="worker", _control_plane="main")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(projections.cmd_policy_regenerate(args), 0)
        before = f.policy.read_bytes()
        output = pu._regenerate(f.root, f.db)
        self.assertIn("POLICY_REGENERATE=PASS", output)
        self.assertIn(pu.policy_sha256(f.root), path.read_text(encoding="utf-8"))
        self.assertEqual(f.policy.read_bytes(), before)

    def test_regeneration_propagates_actual_human_check_failure(self):
        import projections
        f = self.fixture
        update = f.root / "human_check/update.py"
        update.parent.mkdir()
        update.write_text("# inert synthetic update; subprocess is a boundary mock", encoding="utf-8")
        completed = argparse.Namespace(returncode=7, stdout="synthetic projection failure")
        before = f.policy.read_bytes()
        with mock.patch.object(projections.subprocess, "run", return_value=completed) as run:
            with self.assertRaisesRegex(pu.PolicyUpdateError, "PROJECTION_REGENERATION_FAILED:.*POLICY_REGENERATE_HUMAN_CHECK_FAILED"):
                pu._regenerate(f.root, f.db)
        command = run.call_args.args[0]
        self.assertEqual(command[1:], [str(update), "--architecture-only"])
        self.assertEqual(run.call_args.kwargs["cwd"], str(f.root))
        self.assertEqual(run.call_args.kwargs["timeout"], 120)
        self.assertEqual(f.policy.read_bytes(), before)
        self.assertTrue((f.root / "docs/EFFECTIVE_POLICY.md").is_file())

if __name__ == "__main__":
    unittest.main()
