"""Isolated R126 Broker regressions. No live SQLite, Lean, or Lake."""
import build_recovery
import build_terminal
from contextlib import ExitStack
from pathlib import Path
import os
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import builds
import build_dispatch
import build_resources as resources
from test_build_resources import PROPOSED_BUDGET, policy_bytes
import build_fingerprint
import build_resource_native
import build_records


class ResourceOnlyBroker(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("RESOURCE_TEST_ROOT"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "config").mkdir()
        self.policy(0)
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE builds (build_id, state, build_kind, validated_target, "
                          "pid, started_at, created_at, tokens, exit_code)")
        self.conn.execute("INSERT INTO builds VALUES ('B-test','RUNNING','LEGACY','x',"
                          "77,'1970-01-01','1970-01-01',1,NULL)")
        self.db = self.root / "state.sqlite"

    def policy(self, seconds):
        (self.root / "config/coordinator.toml").write_bytes(
            policy_bytes(dict(PROPOSED_BUDGET, MAX_DURATION_SECONDS=seconds)))

    def guard_reaper(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        for name in ("recover_terminal_resource_lock", "recover_main_killed_resource_lock"):
            stack.enter_context(patch.object(build_recovery, name, return_value=False))
        for owner, name in ((build_resource_native, "kill_pid"),
                            (build_resource_native, "poll_pid_exit"),
                            (build_records, "mark_ghost_running_build")):
            stack.enter_context(patch.object(owner, name, side_effect=AssertionError(name)))

    def reap(self):
        return build_recovery.reap_finished_and_sweep_ghosts(self.conn, self.root, self.db, timeout_s=1)

    def test_zero_policy_wins_over_cli_and_preserves_positive_policy(self):
        self.assertIsNone(build_recovery.broker_wall_budget(self.root, 1))
        self.assertIsNone(build_recovery.broker_wall_budget(self.root, 720))
        self.policy(900)
        self.assertEqual(build_recovery.broker_wall_budget(self.root, 720), builds.resolve_build_timeout_s(720))

    def test_unobserved_legacy_preserves_state_pid_token(self):
        self.guard_reaper()
        with patch.object(build_fingerprint, 'observe_job_fingerprint', side_effect=AssertionError):
            self.assertEqual(self.reap(), (0, 0, 0))
        self.assertEqual(tuple(self.conn.execute("SELECT state,pid,tokens,exit_code FROM builds").fetchone()),
                         ("RUNNING", 77, 1, None))

    def test_legacy_cannot_time_out_through_direct_entry(self):
        self.guard_reaper()
        result = build_recovery.timeout_running_build(self.conn, self.root, self.db,
                                              self.conn.execute("SELECT * FROM builds").fetchone(), "", "")
        self.assertIs(result, False)
        self.assertEqual(self.conn.execute("SELECT state FROM builds").fetchone()[0], "RUNNING")

    def test_v2_without_original_wait_remains_unsettled(self):
        self.guard_reaper()
        self.conn.execute("UPDATE builds SET build_kind='LEAN_FILE'")
        self.assertEqual(self.reap(), (0, 0, 0))
        self.assertEqual(self.conn.execute("SELECT tokens FROM builds").fetchone()[0], 1)

    def test_v2_nonzero_terminal_reaches_original_finalizer(self):
        self.guard_reaper()
        self.conn.execute("UPDATE builds SET build_kind='LEAN_FILE'")
        out = builds.build_exit_path(self.db, "B-test")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("7", encoding="ascii")
        # Given prepared terminal tests dispatch; it is not native qualification.
        prepared = SimpleNamespace(rc=7, fingerprint=("k", "fp", ""))
        def prepare(root, row):
            self.assertEqual(root, self.root)
            self.assertEqual(row["build_id"], "B-test")
            self.assertEqual(row["state"], "RUNNING")
            return prepared
        def settle(conn, root, row, rc, key, fp, **kwargs):
            self.assertIs(conn, self.conn)
            self.assertEqual(root, self.root)
            self.assertEqual(row["build_id"], "B-test")
            self.assertEqual((rc, key, fp, kwargs), (7, "k", "fp", {"fingerprint_error": ""}))
            conn.execute("UPDATE builds SET state='FAILED',tokens=0,exit_code=?", (rc,))
        with patch.object(build_terminal, "_active_terminal_preparation", side_effect=prepare) as preparation, \
             patch.object(build_fingerprint, "observe_job_fingerprint", side_effect=AssertionError("writer repeated observation")), \
             patch.object(build_terminal, "finalize_executed_build", side_effect=settle) as finalizer:
            self.assertEqual(self.reap(), (1, 0, 0))
            preparation.assert_called_once()
            finalizer.assert_called_once()
        self.assertEqual(tuple(self.conn.execute("SELECT state,tokens,exit_code FROM builds").fetchone()),
                         ("FAILED", 0, 7))
        self.assertEqual(out.read_text(), "7")

    def test_missing_resource_authority_does_not_authorize_expiry(self):
        (self.root / "config/coordinator.toml").unlink()
        self.guard_reaper()
        self.assertEqual(self.reap(), (0, 0, 0))

    def test_unmanaged_preflight_cannot_launch(self):
        row = self.conn.execute("SELECT * FROM builds").fetchone()
        with patch.object(resources, "WindowsNative", side_effect=AssertionError("unexpected launch")):
            result = builds._resource_preflight(self.root, row)
        self.assertFalse(result["allowed"])

    def test_paid_legacy_rejected_before_creating_timed_owner(self):
        args=SimpleNamespace(root=self.root, paid_batch_build_id=["old"], timeout=900)
        with patch.object(builds, "require_main_actor", return_value=True), \
             patch.object(builds, "_direct_leaf_api", side_effect=AssertionError("legacy owner selected")):
            self.assertEqual(build_dispatch.cmd_build_drain(args), builds.CLAIM_FAIL)

    def test_cas_changes_only_duration(self):
        import tomllib
        raw=(self.root / "config/coordinator.toml").read_bytes()
        before=tomllib.loads(raw.decode())
        request=dict(schema=resources.POLICY_REQUEST_SCHEMA, reason="fixture",
                     expected_policy_sha256=resources.digest(raw),
                     expected_resource_policy=before["build_resources"],
                     resource_policy=dict(before["build_resources"],MAX_DURATION_SECONDS=123))
        after=tomllib.loads(resources.replace_budget_policy(raw,request).decode())
        after["build_resources"]["MAX_DURATION_SECONDS"]=0
        self.assertEqual(after,before)
        request["expected_policy_sha256"]="0"*64
        with self.assertRaises(resources.ResourceError):
            resources.replace_budget_policy(raw,request)


if __name__ == "__main__":
    unittest.main()
