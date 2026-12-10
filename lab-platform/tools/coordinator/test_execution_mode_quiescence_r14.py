"""Real file/SQLite transition tests, with explicit host-observation seams.

The portable cases model the native mutex and physical-resource observation;
they are not Windows process, Lean, L2, L3, or L4 evidence. Windows-only cases
exercise the existing native resource mutex without starting any child process.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import core
import execution_mode as mode
import policy
import store


POLICY = """[scheduler]
EXECUTION_MODE='SINGLE'
CAMPAIGN_MODE='NORMAL'
MATH_ADVANCE=true
NEW_THEOREM_EXPLORATION=true
NEW_SOURCE_FRONTIER_ADVANCE=true
NEW_RESEARCH_FRONTIER_ADVANCE=true
MAX_ACTIVE_WORKERS=10
REPO_WORKER_CAP=10
ROOT_RESERVE_SLOTS=0
[lake]
LAKE_MAX_CAPACITY=1
CAPACITY=1
LAKE_ADAPTIVE_BACKOFF=false
[build_resources]
SCHEMA='BOUNDED_BUILD_RESOURCES_V1'
ENABLED=true
RESERVE_PHYSICAL_BYTES=3221225472
RESERVE_COMMIT_BYTES=4294967296
RESERVE_DISK_BYTES=2147483648
MAX_PROCESS_PRIVATE_BYTES=10200547328
MAX_JOB_PRIVATE_BYTES=11274289152
MAX_OUTPUT_BYTES=16777216
MAX_DURATION_SECONDS=0
SAMPLE_INTERVAL_MS=1000
MAX_SAMPLES=64
MAX_PROCESSES=32
MAX_EVIDENCE_RETRIES=3
MAX_TERMINATE_PASSES=4
"""


class ModeQuiescenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="mode-r14-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "config").mkdir()
        (self.root / "tools/coordinator").mkdir(parents=True)
        (self.root / "config/coordinator.toml").write_text(POLICY, encoding="utf-8")
        self.db = self.root / ".coord/state.sqlite"
        self.conn = store.connect(self.db, self.root)
        self.addCleanup(self.conn.close)
        self.native_depth = 0
        self.original_native = mode.lean_resource_lock.native_slot_transition
        self.native_patch = patch.object(mode.lean_resource_lock, "native_slot_transition", self.mutex)
        self.native_patch.start()
        self.addCleanup(self.native_patch.stop)
        self.resource_patch = patch.object(mode.build_resources, "preflight",
            return_value={"allowed": True, "qualified": True, "reason": None,
                          "sample": {"physical_available_bytes": 4 * 1024**3}})
        self.resource = self.resource_patch.start()
        self.addCleanup(self.resource_patch.stop)
        projection = patch.object(mode, "_regenerate_policy_projections", self.project)
        projection.start()
        self.addCleanup(projection.stop)
        self.original_popen = subprocess.Popen
        no_process = patch.object(subprocess, "Popen", side_effect=AssertionError("NO_CHILD_PROCESS"))
        self.popen = no_process.start()
        self.addCleanup(no_process.stop)

    def tearDown(self):
        self.popen.assert_not_called()

    @contextlib.contextmanager
    def mutex(self, path, **_options):
        self.assertIn(Path(path), {self.root / mode.RESOURCE_LOCK_REL, mode.mode_mutex_path(self.root)})
        resource = int(Path(path) == self.root / mode.RESOURCE_LOCK_REL)
        self.native_depth += resource
        try:
            yield
        finally:
            self.native_depth -= resource

    def project(self, root, _db):
        self.assertEqual(self.native_depth, 1)
        destination = root / "docs/EFFECTIVE_POLICY.md"
        destination.parent.mkdir(exist_ok=True)
        destination.write_text("fixture projection " + policy.policy_sha256(root), encoding="utf-8")

    def call(self, target="thunder", **extra):
        args = SimpleNamespace(root=str(self.root), db=str(self.db), actor="main",
                               _control_plane="main", mode=target)
        for key, value in extra.items():
            setattr(args, key, value)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = mode.cmd_execution_mode(args)
        return rc, out.getvalue() + err.getvalue()

    def pending(self, state=core.EXECUTION_TRANSITION_QUIESCE_PENDING, target="THUNDER"):
        journal = mode._journal_payload("SINGLE", target, state, self.root)
        mode._write_journal(self.root, journal)
        store.meta_set(self.conn, core.EXECUTION_TRANSITION_STATE_META, state)
        store.meta_set(self.conn, core.EXECUTION_TRANSITION_TARGET_META, target)
        return journal

    def task(self, role="CHILD_WORKER", state="RUNNING"):
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_role,owner_run_id) VALUES('T',?,?, 'R')",
                          (state, role))

    def build(self, state="RUNNING", tokens=0, cls="B1", key="B"):
        # Keep the real V5 DB guard enabled. These are occupancy/history rows,
        # never a claim that a fixture command actually ran or earned PASS.
        kind, target = ("LAKE_PROJECT_CHECK", "") if cls == "B3" else ("LEAN_FILE", "fixture.lean")
        self.conn.execute("INSERT INTO builds(build_id,class,cost,state,target_key,cmd,created_at,tokens,exit_code,"
            "build_kind,validated_target,command_template_version,source_fingerprint,provenance_status) "
            "VALUES(?,?,1,?,'fixture','[]','2020-01-01T00:00:00Z',?,0,?,?,'BUILD_INTENT_V1',?,'MAIN_STRUCTURED_VALIDATED')",
            (key, cls, state, tokens, kind, target, "0" * 64))

    def occupancy(self, kind):
        if kind.startswith("task:"):
            self.task(kind.split(":", 1)[1])
        elif kind == "lease":
            self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
                "issued_at,expires_at) VALUES('L','T','R','W','digest','2000-01-01','2000-01-02')")
        elif kind.startswith("slot:"):
            self.conn.execute("INSERT INTO agent_slots(slot_id,role) VALUES('S',?)", (kind.split(":", 1)[1],))
        elif kind == "path_lease":
            self.conn.execute("INSERT INTO leases VALUES('FinitePGroups/X.lean','T','R',1,'2000-01-01')")
        elif kind == "spawn":
            self.conn.execute("INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,created_at) "
                              "VALUES('O','T','A','S','2000-01-01')")
        elif kind == "native_lock":
            (self.root / mode.RESOURCE_LOCK_REL).write_bytes(b"unsettled original owner")
        elif kind == "running_build":
            self.build()
        elif kind == "orphan_token":
            self.build(state="DONE", tokens=1)
        else:
            raise AssertionError(kind)

    def clear_occupancy(self):
        for table in ("tasks", "worker_leases", "agent_slots", "leases", "spawn_outbox", "builds"):
            self.conn.execute("DELETE FROM " + table)
        (self.root / mode.RESOURCE_LOCK_REL).unlink(missing_ok=True)

    def test_empty_history_switches_without_any_build_or_math_acceptance(self):
        old = tomllib.loads((self.root / "config/coordinator.toml").read_text())
        rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertIn("EXECUTION_MODE_TRANSITION=COMMITTED", output)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE event_type LIKE 'BUILD_%'").fetchone()[0], 0)
        payload = json.loads(self.conn.execute("SELECT payload FROM events ORDER BY event_id DESC LIMIT 1").fetchone()[0])
        self.assertFalse(payload["mathematical_acceptance"])
        self.assertEqual(payload["transition_basis"], "LIVE_DISPATCH_QUIESCENCE")
        self.assertTrue(payload["observation"]["ready"])
        current = tomllib.loads((self.root / "config/coordinator.toml").read_text())
        old["scheduler"]["EXECUTION_MODE"] = "THUNDER"
        self.assertEqual(old, current)
        self.popen.assert_not_called()

    def test_tree_red_remains_red_and_does_not_require_a_root_rebuild(self):
        store.meta_set(self.conn, core.TREE_HEALTH_META, "TREE_RED")
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(store.meta_get(self.conn, core.TREE_HEALTH_META), "TREE_RED")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_worker_cannot_request_mode_change(self):
        before = (self.root / "config/coordinator.toml").read_bytes()
        rc, _ = self.call(actor="worker", _control_plane="worker")
        self.assertNotEqual(rc, 0)
        self.assertEqual(before, (self.root / "config/coordinator.toml").read_bytes())
        self.assertFalse(mode.journal_path(self.root).exists())

    def test_each_live_occupancy_blocks_even_with_historical_tree_green(self):
        for kind in ("task:CHILD_WORKER", "task:MAIN_INLINE", "task:UNKNOWN", "lease",
                     "slot:root_child", "slot:verifier", "slot:harness_reconcile", "path_lease",
                     "spawn", "native_lock", "running_build", "orphan_token"):
            with self.subTest(kind=kind):
                self.clear_occupancy()
                self.pending()
                store.meta_set(self.conn, core.TREE_HEALTH_META, "TREE_GREEN")
                self.build(state="DONE", cls="B3", key="OLD-B3")
                self.occupancy(kind)
                before = (self.root / "config/coordinator.toml").read_bytes()
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(mode.maybe_finalize_transition(self.root, self.db), 0)
                self.assertIn("DISPATCH_NOT_QUIESCENT", output.getvalue())
                self.assertEqual(before, (self.root / "config/coordinator.toml").read_bytes())
                self.assertNotEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_STABLE)

    def test_main_inline_refusal_preserves_task_and_does_not_begin_transition(self):
        self.task("MAIN_INLINE")
        rc, output = self.call()
        self.assertNotEqual(rc, 0)
        self.assertIn("MAIN_INLINE_TASK_ACTIVE", output)
        self.assertEqual(self.conn.execute("SELECT state FROM tasks").fetchone()[0], "RUNNING")
        self.assertFalse(mode.journal_path(self.root).exists())

    def test_pending_transition_does_not_release_any_lease_or_lock(self):
        self.occupancy("lease")
        self.occupancy("native_lock")
        rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertIn("PENDING", output)
        self.assertEqual(self.conn.execute("SELECT state FROM worker_leases").fetchone()[0], "ACTIVE")
        self.assertEqual((self.root / mode.RESOURCE_LOCK_REL).read_bytes(), b"unsettled original owner")

    def test_resource_failure_and_unknown_are_fail_closed(self):
        for observed in ({"allowed": False, "qualified": True, "reason": "PHYSICAL_RESERVE"},
                         {"allowed": False, "qualified": False}, {"allowed": True}):
            with self.subTest(observed=observed):
                self.resource.return_value = observed
                self.pending()
                rc, output = self.call()
                self.assertEqual(rc, 0, output)
                self.assertIn("RESOURCE_PREFLIGHT", output)
                self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_disabled_or_lowered_resource_budget_and_fixed_stop_are_refused(self):
        for old, new in (("RESERVE_PHYSICAL_BYTES=3221225472", "RESERVE_PHYSICAL_BYTES=1"),
                         ("MAX_DURATION_SECONDS=0", "MAX_DURATION_SECONDS=900")):
            with self.subTest(new=new):
                (self.root / "config/coordinator.toml").write_text(POLICY.replace(old, new), encoding="utf-8")
                self.pending()
                rc, output = self.call()
                self.assertEqual(rc, 0, output)
                self.assertIn("R14_RESOURCE_POLICY_REQUIRED", output)
                self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_native_mutex_failure_cannot_mutate_mode(self):
        with patch.object(mode.lean_resource_lock, "native_slot_transition", side_effect=OSError("native denied")):
            with self.assertRaisesRegex(OSError, "native denied"):
                self.call()
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_legacy_pid_lock_is_preserved_without_guessing_ownership(self):
        path = mode.lock_path(self.root)
        path.write_bytes(b'{"pid":12345,"created_at":"historical"}')
        with self.assertRaisesRegex(mode.ExecutionModeLockBusy, "LEGACY_TRANSITION_LOCK_PRESENT"):
            self.call()
        self.assertEqual(path.read_bytes(), b'{"pid":12345,"created_at":"historical"}')
        self.assertFalse(mode.journal_path(self.root).exists())

    def test_checkpoint_pending_is_legacy_syntax_only(self):
        self.pending(core.EXECUTION_TRANSITION_CHECKPOINT_PENDING)
        rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertIn("COMMITTED", output)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_committing_recovery_rechecks_occupancy(self):
        for kind in ("task:MAIN_INLINE", "lease", "slot:verifier", "running_build", "orphan_token", "native_lock"):
            with self.subTest(kind=kind):
                self.clear_occupancy()
                self.pending(core.EXECUTION_TRANSITION_COMMITTING)
                self.occupancy(kind)
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(mode.recover_transition(self.root, self.db), 0)
                self.assertIn("PENDING", output.getvalue())
                self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_partial_toml_publication_recovery_waits_then_commits_once(self):
        with patch.object(mode, "_regenerate_policy_projections", side_effect=OSError("projection fail")):
            rc, output = self.call()
        self.assertNotEqual(rc, 0)
        self.assertIn("projection fail", output)
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "THUNDER")
        self.assertEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_QUIESCE_PENDING)
        self.assertEqual(mode.read_journal(self.root)["state"], core.EXECUTION_TRANSITION_COMMITTING)
        self.occupancy("native_lock")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mode.recover_transition(self.root, self.db), 0)
        self.assertNotEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_STABLE)
        self.clear_occupancy()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mode.recover_transition(self.root, self.db), 0)
        committed = [json.loads(r[0]) for r in self.conn.execute("SELECT payload FROM events")]
        self.assertEqual(sum(r.get("phase") == "COMMITTED" for r in committed), 1)
        self.assertEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_STABLE)

    def test_committed_journal_unlink_retry_needs_real_event_and_idle_state(self):
        original_unlink = Path.unlink
        def fail_journal(path, *args, **kwargs):
            if path == mode.journal_path(self.root):
                raise OSError("journal removal fault")
            return original_unlink(path, *args, **kwargs)
        with patch.object(Path, "unlink", fail_journal):
            rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertTrue(mode.journal_path(self.root).is_file())
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        self.occupancy("slot:verifier")
        with contextlib.redirect_stdout(io.StringIO()) as pending:
            self.assertEqual(mode.recover_transition(self.root, self.db), 0)
        self.assertIn("PENDING", pending.getvalue())
        self.assertTrue(mode.journal_path(self.root).is_file())
        self.clear_occupancy()
        with contextlib.redirect_stdout(io.StringIO()) as done:
            self.assertEqual(mode.recover_transition(self.root, self.db), 0)
        self.assertIn("ALREADY_COMMITTED", done.getvalue())
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], count)
        self.assertFalse(mode.journal_path(self.root).exists())

    def test_stable_projection_without_commit_event_cannot_retire_journal(self):
        journal = self.pending(core.EXECUTION_TRANSITION_COMMITTING)
        mode.replace_policy_mode(self.root, "THUNDER")
        store.meta_set(self.conn, core.EXECUTION_MODE_META, "THUNDER")
        store.meta_set(self.conn, core.EXECUTION_TRANSITION_STATE_META, core.EXECUTION_TRANSITION_STABLE)
        store.meta_set(self.conn, core.EXECUTION_TRANSITION_TARGET_META, "")
        with contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertNotEqual(mode.recover_transition(self.root, self.db), 0)
        self.assertIn("TRANSITION_JOURNAL_OR_STATE_MISMATCH", output.getvalue())
        self.assertEqual(mode.read_journal(self.root), journal)

    def test_reverse_transition_waits_without_cancelling_existing_workers(self):
        self.assertEqual(self.call()[0], 0)
        self.occupancy("lease")
        rc, output = self.call("single")
        self.assertEqual(rc, 0, output)
        self.assertIn("PENDING", output)
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "THUNDER")
        self.assertEqual(self.conn.execute("SELECT state FROM worker_leases").fetchone()[0], "ACTIVE")
        self.clear_occupancy()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mode.maybe_finalize_transition(self.root, self.db), 0)
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_dangling_native_lock_path_is_not_treated_as_absent(self):
        lock = self.root / mode.RESOURCE_LOCK_REL
        try:
            lock.symlink_to(lock.with_name("absent-owner"))
        except OSError as exc:
            self.skipTest("symlink privilege unavailable: " + str(exc))
        rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertIn("DISPATCH_NOT_QUIESCENT", output)
        self.assertTrue(lock.is_symlink())
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_pending_without_target_or_stable_with_target_is_refused(self):
        for state, target, reason in ((core.EXECUTION_TRANSITION_QUIESCE_PENDING, "", "BAD_TRANSITION_TARGET"),
                                     (core.EXECUTION_TRANSITION_STABLE, "THUNDER", "STABLE_WITH_PENDING_TARGET")):
            with self.subTest(state=state):
                store.meta_set(self.conn, core.EXECUTION_TRANSITION_STATE_META, state)
                store.meta_set(self.conn, core.EXECUTION_TRANSITION_TARGET_META, target)
                with contextlib.redirect_stderr(io.StringIO()) as output:
                    self.assertNotEqual(mode.maybe_finalize_transition(self.root, self.db), 0)
                self.assertIn(reason, output.getvalue())
                self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    def test_math_policy_drift_during_pending_or_publication_refuses(self):
        self.pending()
        path = self.root / "config/coordinator.toml"
        path.write_text(POLICY.replace("MATH_ADVANCE=true", "MATH_ADVANCE=false"), encoding="utf-8")
        rc, output = self.call()
        self.assertNotEqual(rc, 0)
        self.assertIn("TRANSITION_MATH_POLICY_CHANGED", output)
        path.write_text(POLICY, encoding="utf-8")
        def change(root, db):
            self.project(root, db)
            path.write_text(path.read_text().replace("MATH_ADVANCE=true", "MATH_ADVANCE=false"), encoding="utf-8")
        with patch.object(mode, "_regenerate_policy_projections", change):
            rc, output = self.call()
        self.assertNotEqual(rc, 0)
        self.assertIn("TRANSITION_POLICY_CHANGED_DURING_COMMIT", output)
        self.assertNotEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_STABLE)

    def test_commit_rechecks_occupancy_under_transaction_and_mutex(self):
        self.pending()
        original = mode._transition_readiness
        def observe(conn, root):
            self.assertTrue(conn.in_transaction)
            self.assertEqual(self.native_depth, 1)
            conn.execute("INSERT INTO agent_slots(slot_id,role) VALUES('late','verifier')")
            return original(conn, root)
        with patch.object(mode, "_transition_readiness", observe), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mode.maybe_finalize_transition(self.root, self.db), 0)
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")
        self.assertNotEqual(mode.transition_state(self.conn), core.EXECUTION_TRANSITION_STABLE)

    def test_other_writer_is_excluded_through_toml_and_projection_publication(self):
        def projection(root, db):
            with contextlib.closing(sqlite3.connect(db, timeout=0)) as other:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    other.execute("INSERT INTO agent_slots(slot_id) VALUES('concurrent')")
            self.project(root, db)
        with patch.object(mode, "_regenerate_policy_projections", projection):
            rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM agent_slots").fetchone()[0], 0)

    def test_mode_status_is_read_only_and_cannot_finalize_pending(self):
        self.pending()
        before = self.conn.total_changes
        result = mode.mode_status(self.root, self.conn)
        self.assertEqual(result["TRANSITION_STATE"], core.EXECUTION_TRANSITION_QUIESCE_PENDING)
        self.assertEqual(self.conn.total_changes, before)
        self.resource.assert_not_called()
        self.assertEqual(self.native_depth, 0)

    def test_round_trip_and_same_mode_retry_do_not_multiply_events(self):
        before = copy.deepcopy(tomllib.loads(POLICY))
        for target in ("thunder", "single"):
            rc, output = self.call(target)
            self.assertEqual(rc, 0, output)
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        self.assertIn("NOOP", self.call("single")[1])
        self.assertEqual(count, self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        self.assertEqual(tomllib.loads((self.root / "config/coordinator.toml").read_text()), before)
        self.assertFalse(mode.journal_path(self.root).exists())

    def test_bogus_journal_cannot_commit_or_use_an_old_b3(self):
        self.pending()
        journal = mode.read_journal(self.root)
        journal["target_mode"] = "SINGLE"
        mode._write_journal(self.root, journal)
        rc, output = self.call()
        self.assertNotEqual(rc, 0)
        self.assertIn("TRANSITION_JOURNAL_OR_STATE_MISMATCH", output)
        self.assertEqual(policy.execution_mode(policy.load_policy(self.root)), "SINGLE")

    @unittest.skipUnless(os.name == "nt", "real Windows resource mutex")
    def test_native_mutex_excludes_acquisition_through_commit(self):
        def projection(root, _db):
            result = []
            thread = threading.Thread(target=lambda: result.append(
                mode.lean_resource_lock.acquire(root / mode.RESOURCE_LOCK_REL, "INSPECT:fixture")))
            thread.start()
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result, [None])
        with patch.object(mode.lean_resource_lock, "native_slot_transition", self.original_native), \
                patch.object(mode, "_regenerate_policy_projections", projection):
            rc, output = self.call()
        self.assertEqual(rc, 0, output)
        self.assertFalse((self.root / mode.RESOURCE_LOCK_REL).exists())

    @unittest.skipUnless(os.name == "nt", "Main-authorized private Python owner-exit probe")
    def test_private_process_exit_abandons_mode_mutex_without_a_pid_file(self):
        # This one explicitly authorized helper is neither Lean nor a production
        # Main/Worker. It exits itself without running the mutex's finally block.
        # Keep a second handle so Windows reports WAIT_ABANDONED, not a new object.
        import ctypes
        from ctypes import wintypes
        lock = mode.mode_mutex_path(self.root)
        code = ("import os,sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                "import lean_resource_lock as lock;"
                "guard=lock.native_slot_transition(Path(sys.argv[2]));guard.__enter__();"
                "print('HELD',flush=True);sys.stdin.read(1);os._exit(0)")
        command = [sys.executable, "-B", "-X", "utf8", "-c", code,
                   str(Path(mode.lean_resource_lock.__file__).parent), str(lock)]
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel.CreateMutexW.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        kernel.GetProcessTimes.restype = wintypes.BOOL
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetExitCodeProcess.restype = wintypes.BOOL
        name = "Global\\FPG.NativeResourceTransition." + hashlib.sha256(
            os.path.normcase(str(lock.parent.resolve() / lock.name)).encode("utf-8")).hexdigest()
        child, retained = None, None
        observed = []
        class ObservedKernel:
            def __getattr__(self, key):
                return getattr(kernel, key)
        proxy = ObservedKernel()
        def wait(handle, timeout):
            status = kernel.WaitForSingleObject(handle, timeout)
            observed.append(status)
            return status
        proxy.WaitForSingleObject = wait
        try:
            # Save/restore the default no-Popen guard for this single private probe.
            with patch.object(subprocess, "Popen", self.original_popen):
                child = subprocess.Popen(command, cwd=self.root, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
            ready = child.stdout.readline()
            self.assertEqual(ready, "HELD\n", child.stderr.read() if not ready else "")
            times = [wintypes.FILETIME() for _ in range(4)]
            self.assertTrue(kernel.GetProcessTimes(int(child._handle), *(ctypes.byref(item) for item in times)))
            creation = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
            retained = kernel.CreateMutexW(None, False, name)
            self.assertTrue(retained)
            child.stdin.write("x")
            child.stdin.flush()
            self.assertEqual(child.wait(timeout=10), 0)
            with patch.object(mode.lean_resource_lock, "native_slot_transition", self.original_native), \
                    patch.object(mode.lean_resource_lock, "_windows_api", return_value=(ctypes, proxy)):
                with mode.execution_mode_lock(self.root):
                    self.assertFalse(lock.exists())
            self.assertEqual(observed, [0x80])
            self.assertFalse(lock.exists())
            self.assertFalse(mode.lock_path(self.root).exists())
            exit_code = wintypes.DWORD()
            self.assertTrue(kernel.GetExitCodeProcess(int(child._handle), ctypes.byref(exit_code)))
            self.assertEqual(exit_code.value, 0)
            print("MODE_OWNER_EXIT_TEST=" + json.dumps({
                "schema": "EXECUTION_MODE_PRIVATE_MUTEX_OWNER_EXIT_TEST_V1",
                "child_pid": child.pid, "child_creation_filetime_100ns": creation,
                "child_exit_code": exit_code.value, "mutex_wait_result": observed[0],
                "original_process_handle_observed": True, "mutex_path_created": lock.exists(),
                "mode_pid_file_created": mode.lock_path(self.root).exists(),
                "mathematical_acceptance": False}, sort_keys=True))
        finally:
            if child is not None:
                child.stdin.close()  # EOF also lets the owned helper exit normally.
                child.wait(timeout=10)
                child.stdout.close()
                child.stderr.close()
            if retained:
                kernel.CloseHandle(retained)


if __name__ == "__main__":
    unittest.main()
