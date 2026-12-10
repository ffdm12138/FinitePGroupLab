"""Focused synthetic tests for the read-only Stage A resume gate.

Never reads or changes the production project database or Build Broker lock.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from resume_readiness import CONTRACT, inspect, inspect_inflight, ResumeAuditError, render_text, STAGE_A, STAGE_B, STAGE_C

NOW = datetime(2026, 11, 15, 4, 0, tzinfo=timezone.utc)


class ResumeReadinessTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name)
        contract = self.root / CONTRACT
        contract.parent.mkdir(parents=True)
        contract.write_text("REQ-FPG-034 strict Phase A B C", encoding="utf8")
        requirements = self.root / "docs/requirements/USER_REQUIREMENTS.md"
        requirements.parent.mkdir(parents=True)
        requirements.write_text("REQ-FPG-034", encoding="utf8")
        self.db = self.root / ".coord/state.sqlite"
        self.db.parent.mkdir()
        with closing(sqlite3.connect(self.db)) as c:
            c.executescript("""
                CREATE TABLE tasks(
                    task_id TEXT PRIMARY KEY, state TEXT, lane TEXT,
                    task_class TEXT, priority INTEGER, blocker TEXT,
                    owner_run_id TEXT, heartbeat TEXT
                );
                CREATE TABLE worker_leases(
                    task_id TEXT, run_id TEXT, state TEXT,
                    last_heartbeat TEXT, expires_at TEXT
                );
                CREATE TABLE builds(
                    build_id TEXT PRIMARY KEY, state TEXT, exit_code INTEGER,
                    validated_target TEXT, pid INTEGER, started_at TEXT,
                    finished_at TEXT, created_at TEXT
                );
                CREATE TABLE events(
                    event_id INTEGER PRIMARY KEY, ts TEXT,
                    event_type TEXT, task_id TEXT, payload TEXT,\n                    agent TEXT NOT NULL DEFAULT '', run_id TEXT NOT NULL DEFAULT '',\n                    build_id TEXT NOT NULL DEFAULT ''
                );
            """)
            c.executemany(
                "INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?)", [
                    ("TASK-FRONTIER-P05-READY", "READY", "frontier", "PROOF", 9, "", "", ""),
                    ("TASK-ARCHITECTURE-A1", "READY", "architecture", "ARCHITECTURE", 1, "", "", ""),
                    ("TASK-ARCHITECTURE-A2", "RUNNING", "architecture", "ARCHITECTURE", 1, "", "run-old", "2026-11-14T20:00:00Z"),
                    ("TASK-FRONTIER-P02-READY", "READY", "frontier", "PROOF", 8, "", "", ""),
                    ("TASK-COMPLETE", "DONE", "architecture", "ARCHITECTURE", 1, "", "", ""),
                ])
            c.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?)",
                      ("TASK-ARCHITECTURE-A2", "run-old", "ACTIVE",
                       "2026-11-14T20:00:00Z", "2026-11-14T20:30:00Z"))
            c.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?)",
                      ("B-FAILED", "FAILED", 1, "FailedTree", 17440,
                       "2026-11-14T18:00:00Z", "2026-11-14T19:59:00Z",
                       "2026-11-14T18:00:00Z"))
            c.execute("INSERT INTO events(event_id,ts,event_type,task_id,payload) VALUES(?,?,?,?,?)",
                      (11, "2026-11-14T21:00:00Z", "PROGRESS",
                       "MAIN-R7", json.dumps({"kind":"DOCUMENT_POLICY_ACK_V1",
                           "decision":"ADOPTED", "impact":"ARCH7_FINAL_ACCEPTED mention only"})))
            c.commit()
        lock = self.root / "tools/coordinator/.lean_resource.lock"
        lock.parent.mkdir(parents=True)
        lock.write_text("BUILD:B-FAILED:B3", encoding="utf8")

    def _add_gate(self, event_id: int, gate: str, **changes):
        record = {"kind":"STAGE_GATE_ACCEPTED","gate":gate,"decision":"ACCEPTED",
                  "actor":"MAIN","validated_by":"MAIN_STAGE_GATE_V1",
                  "evidence_ref":"work/session/really-accepted.json"}
        record.update(changes)
        with closing(sqlite3.connect(self.db)) as c:
            c.execute("INSERT INTO events(event_id,ts,event_type,task_id,payload) VALUES(?,?,?,?,?)",
                      (event_id, "2026-11-15T01:00:00Z", "STAGE_GATE_ACCEPTED",
                       "MAIN-CERT", json.dumps(record)))
            c.commit()

    def test_stage_a_excludes_ready_p05_and_p02_even_if_old_scope_mentions_gate(self):
        report = inspect(self.root, now=NOW)
        self.assertEqual(report["active_stage"], STAGE_A)
        self.assertEqual(report["ready_total"], 3)
        self.assertEqual(report["ready_in_stage_preview_only"], 1)
        self.assertEqual(report["ready_excluded_by_stage"], 2)
        self.assertEqual(report["ready_preview_not_claimability"],
                         ["TASK-ARCHITECTURE-A1"])
        self.assertIn("NON_ARCH_READY_EXCLUDED_BY_STRICT_STAGE_A", report["alerts"])
        self.assertNotIn("TASK-FRONTIER-P05-READY", render_text(report))

    def test_stale_task_and_failed_build_lock_are_reported_but_unchanged(self):
        old_db = hashlib.sha256(self.db.read_bytes()).digest()
        lock = self.root / "tools/coordinator/.lean_resource.lock"
        old_lock = lock.read_bytes()
        report = inspect(self.root, now=NOW)
        self.assertEqual(report["stale_running_task_ids"], ["TASK-ARCHITECTURE-A2"])
        self.assertEqual(report["expired_active_lease_task_ids"], ["TASK-ARCHITECTURE-A2"])
        self.assertEqual(report["resource_lock"]["recorded_build_state"], "FAILED")
        self.assertFalse(report["resource_lock"]["safe_to_remove_automatically"])
        self.assertFalse(report["cloud_background_restart_supported"])
        self.assertFalse(report["last_builds"][0]["pid_liveness_verified"])
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), old_db)
        self.assertEqual(lock.read_bytes(), old_lock)

    def test_unvalidated_gate_events_never_unlock_live_stage(self):
        self._add_gate(12, "ARCH7_FINAL_ACCEPTED", evidence_ref="")
        self.assertEqual(inspect(self.root, now=NOW)["active_stage"], STAGE_A)
        self._add_gate(13, "ARCH7_FINAL_ACCEPTED")
        self._add_gate(14, "P02_FULLY_CERTIFIED")
        # A text path, actor label, or validated_by string is not an actual
        # supported Main acceptance producer.
        report = inspect(self.root, now=NOW)
        self.assertEqual(report["active_stage"], STAGE_A)
        # Current ARCH7 verifier is installed, but these synthetic event rows
        # do not satisfy its signed official authority; remain in Stage A.
        self.assertEqual(report["stage_basis"], "ARCH7_GATE_UNSATISFIED_OR_NOT_VERIFIED")
        self.assertTrue(report["stage_acceptance_producer_implemented"])
        self.assertEqual(report["ready_preview_not_claimability"], ["TASK-ARCHITECTURE-A1"])

    def test_legacy_schema_is_diagnostic_not_execution_authority(self):
        report = inspect(self.root, now=NOW)
        self.assertEqual(report["schema"], "FINITE_P_GROUP_SAFE_RESUME_GATE_V1")
        self.assertEqual(report["inflight_snapshot_schema"], "FPG_CURRENT_OWNER_NATIVE_AUDIT_V2")
        self.assertFalse(report["authority_snapshot_complete"])
        self.assertIn("task_fencing", report["authority_schema_missing"])
        self.assertTrue(report["outstanding_build_scan_complete"])
        self.assertFalse(report["lease_classification_authorizes_execution"])
        self.assertTrue(all(not producer["implemented"] and not producer["verified"]
                            for producer in report["exit_acceptance_producers"].values()))

    def test_contract_or_db_absent_fails_closed(self):
        (self.root / "docs/requirements/USER_REQUIREMENTS.md").unlink()
        with self.assertRaisesRegex(ResumeAuditError, "MISSING_CURRENT_STAGE"):
            inspect(self.root, now=NOW)
        (self.root / "docs/requirements/USER_REQUIREMENTS.md").write_text("REQ-FPG-034",encoding="utf8")
        self.db.unlink()
        with self.assertRaisesRegex(ResumeAuditError,"MISSING_CANONICAL_MAIN_DATABASE"):
            inspect(self.root, now=NOW)


class MainInlineOwnerTests(unittest.TestCase):
    """Real read-only inspector over isolated owner/lease/policy fixtures."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "fixture.sqlite"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, owner_run_id TEXT,
                owner_role TEXT, heartbeat TEXT, claimed_at TEXT);
            CREATE TABLE worker_leases(lease_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT,
                worker_id TEXT, state TEXT, expires_at TEXT, invalidated_at TEXT,
                attempt_id TEXT, fencing_generation INTEGER);
            CREATE TABLE task_fencing(task_id TEXT PRIMARY KEY, fencing_generation INTEGER,
                current_attempt_id TEXT);
            CREATE TABLE builds(build_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT,
                lease_id TEXT, worker_id TEXT, state TEXT, tokens INTEGER, pid INTEGER,
                exit_code INTEGER, started_at TEXT, finished_at TEXT);
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        """)
        self.fresh = (NOW - timedelta(seconds=60)).isoformat()
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?)",
                          ("TASK-MAIN", "RUNNING", "run-main", "MAIN_INLINE", self.fresh, self.fresh))
        self.conn.execute("INSERT INTO meta VALUES(?,?)", ("run:run-main:owner_role", "MAIN_INLINE"))
        self.conn.commit()
        self.policy()
        clean_env = patch.dict(os.environ, {"COORD_STALE_SECONDS": ""})
        clean_env.start()
        self.addCleanup(clean_env.stop)

    def policy(self, mode="SINGLE", stale=900):
        target = self.root / "config/coordinator.toml"
        target.parent.mkdir(exist_ok=True)
        target.write_text(f'[scheduler]\nEXECUTION_MODE = "{mode}"\n[stale]\nSTALE_SECONDS = {stale}\n',
                          encoding="utf-8")

    def task(self, **changes):
        self.conn.execute("UPDATE tasks SET " + ",".join(key + "=?" for key in changes),
                          tuple(changes.values()))
        self.conn.commit()

    def lease(self, *, run="run-main", expired=False):
        expiry = NOW + timedelta(seconds=-1 if expired else 60)
        self.conn.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?)",
                          ("LEASE-FIXTURE", "TASK-MAIN", run, "worker-fixture", "ACTIVE",
                           expiry.isoformat(), "", "ATTEMPT-FIXTURE", 1))
        self.conn.execute("INSERT INTO task_fencing VALUES(?,?,?)",
                          ("TASK-MAIN", 1, "ATTEMPT-FIXTURE"))
        self.conn.commit()

    def snapshot(self):
        return inspect_inflight(self.conn, NOW, root=self.root)

    def assert_stale(self, result=None):
        result = self.snapshot() if result is None else result
        self.assertEqual(result["inflight_tasks"][0]["classification"], "STALE_OR_UNLEASED_TASK")
        self.assertEqual(result["main_inline_owner_task_ids_not_cloud_agents"], [])

    def test_current_single_main_without_worker_lease_is_observed_read_only(self):
        before = hashlib.sha256(self.db.read_bytes()).hexdigest()
        changes = self.conn.total_changes
        self.conn.execute("PRAGMA query_only=ON")
        result = self.snapshot()
        self.assertEqual(result["inflight_tasks"][0]["classification"], "MAIN_INLINE_OWNER_CURRENT")
        self.assertEqual(result["main_inline_owner_task_ids_not_cloud_agents"], ["TASK-MAIN"])
        self.assertEqual(result["stale_running_task_ids"], [])
        self.assertEqual(result["unleased_inflight_task_ids"], [])
        self.assertEqual(result["valid_lease_count_not_cloud_agents"], 0)
        self.assertEqual(result["current_fenced_owner_lease_count"], 0)
        self.assertFalse(result["main_inline_classification_authorizes_execution"])
        self.assertFalse(result["lease_classification_authorizes_execution"])
        self.assertEqual(result["active_lease_audit"], [])
        self.assertEqual(result["outstanding_builds"], [])
        self.assertEqual(self.conn.total_changes, changes)
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).hexdigest(), before)

    def test_claimed_main_uses_existing_claimed_at_fallback(self):
        self.task(state="CLAIMED", heartbeat="")
        self.assertEqual(self.snapshot()["inflight_tasks"][0]["classification"], "MAIN_INLINE_OWNER_CURRENT")

    def test_toml_execution_mode_is_authoritative_over_metadata(self):
        self.conn.execute("INSERT INTO meta VALUES('execution_mode','THUNDER')")
        self.conn.commit()
        self.assertEqual(self.snapshot()["observed_execution_mode"], "SINGLE")
        self.assertEqual(self.snapshot()["main_inline_owner_task_ids_not_cloud_agents"], ["TASK-MAIN"])
        self.policy(mode="THUNDER")
        self.assert_stale()

    def test_child_role_never_inherits_main_run_marker_or_unleased_currentness(self):
        self.task(owner_role="CHILD_WORKER")
        self.assert_stale()

    def test_current_and_expired_child_lease_rules_are_unchanged(self):
        self.task(owner_role="CHILD_WORKER")
        self.lease()
        self.assertEqual(self.snapshot()["inflight_tasks"][0]["classification"], "OWNER_LEASE_CURRENT")
        self.conn.execute("UPDATE worker_leases SET expires_at=?", ((NOW - timedelta(seconds=1)).isoformat(),))
        self.conn.commit()
        result = self.snapshot()
        self.assert_stale(result)
        self.assertEqual(result["expired_active_lease_task_ids"], ["TASK-MAIN"])

    def test_missing_or_wrong_main_run_identity_is_not_promoted(self):
        for run in ("", " ", "run-other"):
            with self.subTest(run=run):
                self.task(owner_run_id=run)
                self.assert_stale()
        self.task(owner_run_id="run-main")
        self.conn.execute("UPDATE meta SET value='CHILD_WORKER'")
        self.conn.commit()
        self.assert_stale()

    def test_stale_invalid_naive_and_future_heartbeat_fail_closed(self):
        for heartbeat in ((NOW - timedelta(seconds=900)).isoformat(), "not-a-time",
                          NOW.replace(tzinfo=None).isoformat(), (NOW + timedelta(seconds=1)).isoformat()):
            with self.subTest(heartbeat=heartbeat):
                self.task(heartbeat=heartbeat)
                self.assert_stale()

    def test_staleness_uses_existing_policy_meta_and_environment_priority(self):
        self.policy(stale=30)
        self.assert_stale()
        self.conn.execute("INSERT INTO meta VALUES('stale_seconds','120')")
        self.conn.commit()
        self.assertEqual(self.snapshot()["main_inline_owner_task_ids_not_cloud_agents"], ["TASK-MAIN"])
        with patch.dict(os.environ, {"COORD_STALE_SECONDS": "30"}):
            self.assert_stale()

    def test_missing_role_or_meta_schema_never_invents_main_authority(self):
        self.conn.execute("ALTER TABLE tasks DROP COLUMN owner_role")
        self.conn.commit()
        self.assert_stale()
        self.conn.execute("DROP TABLE meta")
        self.conn.commit()
        self.assert_stale()

    def test_missing_observed_policy_or_root_is_not_promoted(self):
        self.assert_stale(inspect_inflight(self.conn, NOW))
        (self.root / "config/coordinator.toml").unlink()
        self.assert_stale()

    def test_invalid_execution_policy_is_explicit_audit_failure(self):
        self.policy(mode="INVALID")
        with self.assertRaisesRegex(ResumeAuditError, "MAIN_EXECUTION_POLICY_UNREADABLE"):
            self.snapshot()

    def test_same_run_worker_lease_conflicts_even_if_expired(self):
        self.lease(expired=True)
        result = self.snapshot()
        self.assert_stale(result)
        self.assertIn("TASK-MAIN:MAIN_INLINE_HAS_ACTIVE_WORKER_LEASE", result["authority_conflicts"])
        self.assertEqual(result["expired_active_lease_task_ids"], ["TASK-MAIN"])

    def test_old_run_expiry_stays_separate_from_current_main_observation(self):
        self.lease(run="run-old", expired=True)
        result = self.snapshot()
        self.assertEqual(result["main_inline_owner_task_ids_not_cloud_agents"], ["TASK-MAIN"])
        self.assertEqual(result["expired_active_lease_task_ids"], ["TASK-MAIN"])
        self.assertEqual(result["active_lease_audit"][0]["classification"], "EXPIRED_OR_INVALID_EXPIRY")

    def test_wait_build_is_not_promoted_from_heartbeat_alone(self):
        self.task(state="WAIT_BUILD")
        self.assert_stale()


if __name__ == "__main__":
    unittest.main()
