"""Main dispatch transaction regressions over private SQLite and fake processes.

These tests exercise the moved dispatcher, its real SQL transaction boundaries,
and the existing Main actor guard. The lower provenance/resource observations
are bounded test seams; no Lean, native Job, production state or process kill
is used. They are engineering evidence, never mathematical certification.
"""
from __future__ import annotations
import build_recovery
import build_fingerprint
import build_resources
import build_terminal

from argparse import Namespace
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import builds
import build_records
import build_dispatch as dispatch


class TrackedConnection:
    def __init__(self, raw, trace):
        self.raw, self.trace = raw, trace

    def execute(self, sql, parameters=()):
        self.trace.append(("sql", sql, parameters))
        return self.raw.execute(sql, parameters)

    def executemany(self, sql, parameters):
        return self.raw.executemany(sql, parameters)

    def rollback(self):
        self.trace.append(("rollback",))
        self.raw.rollback()

    def close(self):
        self.trace.append(("close",))
        self.raw.close()


class DispatchTransactionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="dispatch-sqlite-", dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "state.sqlite"
        self.trace, self.output = [], []
        self.receipt = {"schema": "SYNTHETIC_LOCK", "identity": {"ino": 41}}
        self.args = Namespace(root=self.root, db=self.db, actor="main", _control_plane="main",
                              dry_run=False, reap_only=False, wait=True, limit=1, timeout=None)
        self.raw = sqlite3.connect(self.db, isolation_level=None)
        self.addCleanup(self.raw.close)
        self.raw.row_factory = sqlite3.Row
        self.raw.executescript("""
CREATE TABLE builds(build_id TEXT PRIMARY KEY, state, class, build_kind, task_id, run_id,
validated_target, command_origin, content_key, content_fingerprint, trigger_type,
checkpoint_ref, created_at, started_at, finished_at, tokens, exclusive, pid, exit_code,
admission_status, refusal_reason);
CREATE TABLE events(event_type, build_id, payload);
""")
        self.seed("B-first")
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.mocks = {}
        values = {
            "_owned_engineering_selection": None, "_paid_batch_owner": None,
            "_owned_lean_resume_resource_failures": [],
            "ingest_pending_build_requests": [], "apply_memory_tick": None,
            "memory_state": "GREEN", "reap_finished_and_sweep_ghosts": (0, 0, 0),
            "can_admit_new_compile": True, "_resource_preflight": {"allowed": True},
            "b3_runtime_block_reason": "", "revalidate_build_job": "",
            "get_capacity": 1, "class_cost": 1,
            "acquire_lean_resource_lock": True, "_acquired_lean_resource_receipt": self.receipt,
            "release_lean_resource_lock": True,
            "build_job_execution_command": (["lake", "env", "lean", "FinitePGroups/Test.lean"], ""),
            "_observe_current_job_fingerprint": ("key", "fingerprint", ""),
            "_ordinary_lean_emit_result": None,
        }
        owners = {
            "reap_finished_and_sweep_ghosts": (build_recovery, "reap_finished_and_sweep_ghosts"),
            "_owned_lean_resume_resource_failures": (build_terminal, "resume_resource_failures"),
            "revalidate_build_job": (build_fingerprint, "revalidate_build_job"),
            "_observe_current_job_fingerprint": (build_fingerprint, "observe_job_fingerprint"),
            "acquire_lean_resource_lock": (build_resources, "acquire_lean_resource_lock"),
            "_acquired_lean_resource_receipt": (build_resources, "acquired_lean_resource_receipt"),
            "release_lean_resource_lock": (build_resources, "release_lean_resource_lock"),
        }
        for name, value in values.items():
            owner, attribute = owners.get(name, (builds, name))
            self.mocks[name] = stack.enter_context(patch.object(owner, attribute, return_value=value))
        for name, callback in {
            "connect": self.connect, "begin_immediate": lambda c: c.execute("BEGIN IMMEDIATE"),
            "rollback": lambda c: c.rollback(), "emit": self.output.append,
            "emit_err": self.output.append, "emit_event": self.event,
            "can_grant_build": self.capacity, "_ordinary_lean_run_admitted": self.execute,
        }.items():
            self.mocks[name] = stack.enter_context(patch.object(builds, name, side_effect=callback))
        stack.enter_context(patch.object(build_records, "emit_event", side_effect=self.event))
        stack.enter_context(patch.object(builds, "bnc", None))
        self.mocks["popen_drain_job"] = stack.enter_context(patch.object(
            builds, "popen_drain_job", side_effect=AssertionError("unexpected legacy launch")))

    def seed(self, bid):
        values = (bid, "QUEUED", "B1", "LEAN_FILE", "T", "R", "FinitePGroups/Test.lean",
                  "MAIN_CANONICAL_BUILDER", "key", "fingerprint", "", "", bid,
                  None, None, 0, 0, None, None, "ACCEPTED", "")
        self.raw.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in values) + ")", values)

    def connect(self, db, root):
        self.assertEqual((db, root), (self.db, self.root))
        raw = sqlite3.connect(db, isolation_level=None)
        raw.row_factory = sqlite3.Row
        return TrackedConnection(raw, self.trace)

    def event(self, conn, kind, **kwargs):
        self.trace.append(("event", kind))
        conn.execute("INSERT INTO events VALUES(?,?,?)",
                     (kind, kwargs.get("build_id"), json.dumps(kwargs.get("payload"))))

    def capacity(self, conn, cls, cap):
        self.assertEqual(cap, 1)
        return conn.execute("SELECT COALESCE(SUM(tokens),0) FROM builds").fetchone()[0] < 1

    def execute(self, root, db, row, command, key, fingerprint, error, **kwargs):
        # A separate SQLite reader sees the grant only after the writer COMMIT.
        self.assertEqual(self.row(row["build_id"])["state"], "RUNNING")
        self.assertEqual(self.raw.execute("SELECT COUNT(*) FROM events WHERE event_type='BUILD_GRANTED'").fetchone()[0], 1)
        self.assertEqual(self.trace[-1], ("close",))
        self.assertEqual(kwargs["acquisition_receipt"], self.receipt)
        self.assertEqual(command, ["lake", "env", "lean", "FinitePGroups/Test.lean"])
        self.trace.append(("execute", row["build_id"]))
        return {"handoff": True, "actual_supervisor_exit_code": None}

    def row(self, bid="B-first"):
        return self.raw.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()

    def drain(self, **changes):
        args = Namespace(**(vars(self.args) | changes))
        return dispatch.cmd_build_drain(args)

    def no_launch(self):
        self.mocks["_ordinary_lean_run_admitted"].assert_not_called()
        self.mocks["popen_drain_job"].assert_not_called()

    def test_main_guard_refuses_spoof_before_any_queue_or_database_work(self):
        self.assertEqual(self.drain(_control_plane="worker"), builds.CLAIM_FAIL)
        self.mocks["connect"].assert_not_called()
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.no_launch()

    def test_launch_observes_committed_grant_from_independent_connection(self):
        self.assertEqual(self.drain(), 0)
        self.mocks["_ordinary_lean_run_admitted"].assert_called_once()
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("RUNNING", 1))
        self.assertIn("ADMITTED_N=1", self.output)

    def test_second_candidate_cannot_bypass_single_lane_after_handoff(self):
        self.seed("B-second")
        self.assertEqual(self.drain(limit=2), 0)
        self.mocks["_ordinary_lean_run_admitted"].assert_called_once()
        self.assertEqual(self.row("B-second")["state"], "QUEUED")
        self.mocks["acquire_lean_resource_lock"].assert_called_once()

    def test_grant_failure_rolls_back_and_releases_only_own_receipt(self):
        self.mocks["emit_event"].side_effect = RuntimeError("grant event failed")
        with self.assertRaisesRegex(RuntimeError, "grant event failed"):
            self.drain()
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("QUEUED", 0))
        self.mocks["release_lean_resource_lock"].assert_called_once_with(self.root, self.receipt)
        self.assertIn(("rollback",), self.trace)
        self.no_launch()

    def test_busy_foreign_lock_is_never_released_or_launched(self):
        self.mocks["acquire_lean_resource_lock"].return_value = False
        self.assertEqual(self.drain(), 0)
        self.mocks["_acquired_lean_resource_receipt"].assert_not_called()
        self.mocks["release_lean_resource_lock"].assert_not_called()
        self.assertEqual(self.row()["tokens"], 0)
        self.no_launch()

    def test_missing_acquired_receipt_cannot_authorize_launch(self):
        self.mocks["_acquired_lean_resource_receipt"].return_value = None
        self.assertEqual(self.drain(), 0)
        self.mocks["release_lean_resource_lock"].assert_not_called()
        self.assertEqual(self.row()["state"], "QUEUED")
        self.no_launch()

    def test_resource_refusal_commits_defer_without_token_or_lock(self):
        self.mocks["_resource_preflight"].return_value = {"allowed": False, "reason": "PHYSICAL_RESERVE"}
        self.assertEqual(self.drain(), 0)
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("DEFERRED", 0))
        self.assertEqual(self.row()["refusal_reason"], "ENV_RESOURCE_FAILURE:PHYSICAL_RESERVE")
        self.mocks["acquire_lean_resource_lock"].assert_not_called()
        self.no_launch()

    def test_stale_source_commits_refusal_without_grant(self):
        self.mocks["revalidate_build_job"].return_value = "STALE"
        self.assertEqual(self.drain(), 0)
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("STALE", 0))
        self.assertIn("STALE_N=1", self.output)
        self.no_launch()

    def test_execution_policy_refusal_is_parked_not_silently_skipped(self):
        self.mocks["build_job_execution_command"].return_value = (None, "EXACT_SOURCE_REQUIRED")
        self.assertEqual(self.drain(), 0)
        self.assertEqual((self.row()["state"], self.row()["exit_code"]), ("PARKED", builds.CLAIM_FAIL))
        self.no_launch()

    def test_dry_plan_never_consumes_inbox_grants_or_runs(self):
        self.assertEqual(self.drain(dry_run=True), 0)
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.mocks["acquire_lean_resource_lock"].assert_not_called()
        self.assertEqual(self.row()["state"], "QUEUED")
        self.assertIn("PLAN_N=1", self.output)
        self.no_launch()

    def test_reap_only_preserves_queued_jobs_and_never_consumes_inbox(self):
        self.assertEqual(self.drain(reap_only=True), 0)
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.mocks["acquire_lean_resource_lock"].assert_not_called()
        self.assertEqual(self.row()["state"], "QUEUED")
        self.assertIn("DRAIN_MODE=REAP_ONLY", self.output)
        self.no_launch()

    def test_missing_selected_engineering_row_refuses_without_fallback(self):
        self.mocks["_owned_engineering_selection"].return_value = {"value": {"job": {"build_id": "B-absent"}}}
        self.assertEqual(self.drain(), builds.CLAIM_FAIL)
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.assertEqual(self.row()["state"], "QUEUED")
        self.no_launch()

    def test_resource_retirement_hold_stops_before_new_ingestion(self):
        self.mocks["_owned_lean_resume_resource_failures"].side_effect = ValueError("held")
        self.assertEqual(self.drain(), builds.CLAIM_FAIL)
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.mocks["connect"].assert_not_called()
        self.no_launch()

    def test_native_wait_outcome_is_forwarded_without_a_synthetic_timeout(self):
        self.mocks["_ordinary_lean_run_admitted"].return_value = {"handoff": False, "actual_supervisor_exit_code": 7}
        self.mocks["_ordinary_lean_run_admitted"].side_effect = None
        self.assertEqual(self.drain(timeout=720), 0)
        self.assertIn("BUILD_TIMEOUT_S=NONE", self.output)
        self.assertIn("EXECUTED_N=1", self.output)
        self.mocks["_ordinary_lean_emit_result"].assert_called_once_with(
            "B-first", "key", {"handoff": False, "actual_supervisor_exit_code": 7})
        self.mocks["popen_drain_job"].assert_not_called()


    def test_async_execution_refused_before_inbox_database_or_resource(self):
        self.assertEqual(self.drain(wait=False), builds.CLAIM_FAIL)
        self.mocks["connect"].assert_not_called()
        self.mocks["ingest_pending_build_requests"].assert_not_called()
        self.mocks["acquire_lean_resource_lock"].assert_not_called()
        self.assertIn("BUILD_DRAIN_REFUSED=OWNED_SYNCHRONOUS_EXECUTION_REQUIRED", self.output)
        self.no_launch()


class ExecutionModeContractTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.conn = object()
        self.command = ["lake", "env", "lean", "FinitePGroups/Test.lean"]
        self.trace = []
        self.values = {"origin": ({"task_id": "T"}, ""), "stage": "",
                       "intent": (self.command, ""), "provenance": ""}
        stack = ExitStack()
        self.addCleanup(stack.close)
        for owner, attribute, key in (
            (builds, "_execution_guard_origin_and_task", "origin"),
            (builds.perf_resources, "build_refusal", "stage"),
            (builds, "_execution_guard_intent_policy", "intent"),
            (builds, "_execution_guard_request_provenance", "provenance"),
        ):
            def observe(*args, _key=key, **kwargs):
                self.trace.append(_key)
                return self.values[_key]
            stack.enter_context(patch.object(owner, attribute, side_effect=observe))
        self.row = {"state": "QUEUED", "task_id": "T", "class": "B1",
                    "build_kind": "LEAN_FILE"}

    def test_owned_profiles_preserve_authority_stage_intent_provenance_order(self):
        # The typed input planners are unchanged. This tests the common Main
        # mode guard shared by their actual B1/B2 request kinds.
        for profile, cls, kind in (
            ("R140_LEAF", "B2", "LAKE_MODULE"),
            ("OBSERVE", "B1", "LEAN_FILE"),
            ("ANCESTOR", "B1", "LEAN_FILE"),
            ("PARENT_DELTA", "B1", "LEAN_FILE"),
            ("FIXED_NEGATIVE", "B1", "LEAN_FILE"),
            ("OWNED_ENGINEERING", "B1", "LEAN_FILE"),
        ):
            with self.subTest(profile=profile):
                self.trace.clear()
                row = dict(self.row, **{"class": cls, "build_kind": kind})
                expected = (["lake", "build", "FinitePGroups.Test"] if cls == "B2"
                            else self.command)
                self.values["intent"] = (expected, "")
                self.assertEqual(builds.build_job_execution_command(self.conn, self.root, row),
                                 (expected, ""))
                self.assertEqual(self.trace, ["origin", "stage", "intent", "provenance"])

    def test_other_kinds_cannot_reach_native_even_if_prior_guards_accept(self):
        modes = [("B2", kind) for kind in (
            "LEAN_FRESH_ARTIFACT", "BASIS_REPLAY", "LAKE_PROJECT_CHECK",
            "LAKE_FRESH_BASELINE", "LAKE_GENERATION_RECOVERY", "REQUEST_PROJECT_VALIDATION")]
        modes += [("B2", "LEAN_FILE"), ("B1", "LAKE_MODULE"), ("B3", "LAKE_MODULE")]
        for cls, kind in modes:
            with self.subTest(cls=cls, kind=kind):
                self.trace.clear()
                row = dict(self.row, **{"class": cls, "build_kind": kind})
                self.assertEqual(builds.build_job_execution_command(self.conn, self.root, row),
                    (None, "BUILD_EXECUTION_POLICY_REFUSED:OWNED_STANDALONE_B1_FILE_OR_B2_MODULE_REQUIRED"))
                self.assertEqual(self.trace, ["origin", "stage", "intent", "provenance"])

    def test_original_guard_failure_precedes_new_mode_refusal(self):
        original = dict(self.values)
        for key, failure, expected, reached in (
            ("origin", (None, "ORIGINAL_OWNER_REQUIRED"), "ORIGINAL_OWNER_REQUIRED", ["origin"]),
            ("stage", "STAGE_GATED", "BUILD_EXECUTION_POLICY_REFUSED:STAGE_GATED", ["origin", "stage"]),
            ("intent", (None, "ORIGINAL_TARGET_REQUIRED"), "ORIGINAL_TARGET_REQUIRED", ["origin", "stage", "intent"]),
            ("provenance", "REQUEST_BYTES_CHANGED", "REQUEST_BYTES_CHANGED", ["origin", "stage", "intent", "provenance"]),
        ):
            with self.subTest(key=key):
                self.trace.clear()
                self.values = dict(original)
                self.values[key] = failure
                row = dict(self.row, build_kind="LEAN_FRESH_ARTIFACT")
                self.assertEqual(builds.build_job_execution_command(self.conn, self.root, row),
                                 (None, expected))
                self.assertEqual(self.trace, reached)

    def test_raw_commands_never_fall_through_to_popen_or_legacy_supervisor(self):
        with patch.object(builds, "_scoped_command_reason", return_value=""), \
             patch.object(builds, "_r14_task_scope_context", return_value={}), \
             patch.object(builds, "_self0_command", return_value=False), \
             patch.object(builds.scope_guard, "native_command", return_value=False), \
             patch.object(builds, "_ordinary_lean_popen") as owned, \
             patch.object(builds.subprocess, "Popen") as child:
            for argv in ([], ["python", "-c", "pass"], ["LEGACY_RECIPE", "target"]):
                for exit_path in (None, self.root / "unused.rc"):
                    with self.subTest(argv=argv, exit_path=exit_path):
                        with self.assertRaisesRegex(builds.PolicyError, "ONLY_CANONICAL_OWNED_B1_FILE_OR_B2_MODULE"):
                            builds.popen_drain_job(argv, cwd=str(self.root), wait_sync=True,
                                command_origin="MAIN_CANONICAL_BUILDER", exit_path=exit_path)
        owned.assert_not_called()
        child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
