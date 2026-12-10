#!/usr/bin/env python3
"""Narrow post-command finalization regression tests using isolated real locks.

The primary success/failure paths execute main_cli.main and its actual event
command against synthetic SQLite roots. No live state, Lake or AI process is
used. Automatic projection refresh is suppressed. The actual installation check uses
its actual source root while business state stays private. Mutex contention is
held by a separate real thread; there is no native child or PID-lock fixture.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))

import core  # noqa: E402
import execution_mode  # noqa: E402
import main_cli  # noqa: E402
import store  # noqa: E402


class PostCommandFinalizeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="post-command-finalize-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "config").mkdir()
        (self.root / "docs/dispatch").mkdir(parents=True)
        (self.root / "docs/registry").mkdir()
        text = (ROOT / "config/coordinator.toml").read_text(encoding="utf-8")
        text = re.sub(
            r"(?m)^EXECUTION_MODE\s*=\s*['\"](?:SINGLE|THUNDER)['\"]\s*$",
            "EXECUTION_MODE='THUNDER'",
            text,
        )
        self.policy = self.root / "config/coordinator.toml"
        self.policy.write_text(text, encoding="utf-8")
        (self.root / "docs/dispatch/tasks.jsonl").write_text("", encoding="utf-8")
        (self.root / "docs/registry/findings.jsonl").write_text("", encoding="utf-8")
        self.db = self.root / ".coord/state.sqlite"
        conn = store.connect(self.db, self.root)
        conn.close()
        self.policy_before = self.policy.read_bytes()
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        projection = patch.object(main_cli, "finalize_projection", return_value=None)
        self.projection = projection.start()
        self.addCleanup(projection.stop)

        # Check actual installed code identities at their actual source root.
        # Business commands still receive only this fixture's private root/db.
        actual_composition = main_cli._require_native_composition
        def private_state_composition(private_root):
            self.assertEqual(Path(private_root).resolve(), self.root.resolve())
            return actual_composition(ROOT)
        composition = patch.object(main_cli, "_require_native_composition",
                                   side_effect=private_state_composition)
        self.composition = composition.start()
        self.addCleanup(composition.stop)

    def _assert_mode_busy(self):
        self.assertFalse(os.path.lexists(execution_mode.lock_path(self.root)))
        with self.assertRaises(execution_mode.ExecutionModeLockBusy) as caught:
            with execution_mode.execution_mode_lock(self.root):
                self.fail("The other thread still owns this exact private mutex.")
        self.assertEqual(str(caught.exception), "EXECUTION_MODE_REFUSED=TRANSITION_LOCK_BUSY")
        self.assertIsInstance(caught.exception.__cause__,
                              execution_mode.lean_resource_lock.TransitionBusy)

    @contextlib.contextmanager
    def _busy_mode_owner(self):
        # Win32 mutexes are recursive for their owning thread. Real contention
        # therefore needs an independent owner; no native child or PID file.
        acquired, release = threading.Event(), threading.Event()
        errors = []
        def hold():
            try:
                with execution_mode.execution_mode_lock(self.root):
                    acquired.set()
                    release.wait()
            except BaseException as exc:
                errors.append(exc)
                acquired.set()
        owner = threading.Thread(target=hold, name="private-mode-mutex-owner")
        owner.start()
        try:
            acquired.wait()
            if errors:
                raise errors[0]
            self._assert_mode_busy()
            yield
            self._assert_mode_busy()
        finally:
            release.set()
            owner.join()
        if errors:
            raise errors[0]
        with execution_mode.execution_mode_lock(self.root):
            pass
        self.assertFalse(os.path.lexists(execution_mode.lock_path(self.root)))

    def _run(self, *args: str) -> int:
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr):
            return main_cli.main(["--root", str(self.root), "--db", str(self.db), *args])

    def _event(self, payload: str = "{}") -> int:
        return self._run(
            "event", "--actor", "main", "--type", "PROGRESS",
            "--agent", "post-finalize-test", "--payload", payload,
        )

    def _durable_events(self) -> list[sqlite3.Row]:
        # A separate read-only connection observes actual committed command data.
        conn = sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(
                "SELECT event_type,payload FROM events WHERE agent='post-finalize-test'"
            ).fetchall()
        finally:
            conn.close()

    def _pending(self, state: str = core.EXECUTION_TRANSITION_QUIESCE_PENDING) -> bytes:
        execution_mode._begin_transition(self.root, self.db, "THUNDER", "SINGLE", state)
        return execution_mode.journal_path(self.root).read_bytes()

    def _assert_retained(self, journal: bytes) -> None:
        self.assertEqual(self.policy.read_bytes(), self.policy_before)
        self.assertEqual(execution_mode.journal_path(self.root).read_bytes(), journal)
        self._assert_mode_busy()
        self.assertNotIn("EXECUTION_MODE_TRANSITION=COMMITTED", self.stdout.getvalue())

    def test_successful_real_command_busy_finalizer_preserves_durable_success(self) -> None:
        journal = self._pending()
        with self._busy_mode_owner():
            self._assert_mode_busy()
            rc = self._event(json.dumps({"one_time": "success"}))
            self.assertEqual(rc, 0)
            self.assertEqual(len(self._durable_events()), 1)
            self.assertIn("EVENT_OK TYPE=PROGRESS", self.stdout.getvalue())
            self.assertIn("EXECUTION_MODE_FINALIZE=DEFERRED", self.stderr.getvalue())
            self.assertIn("REASON=TRANSITION_LOCK_BUSY COMMAND_RC=0", self.stderr.getvalue())
            self._assert_retained(journal)
        self.assertFalse(execution_mode.lock_path(self.root).exists())
        self.assertTrue(execution_mode.journal_path(self.root).is_file())
        self.projection.assert_called_once()

    def test_failed_real_command_busy_finalizer_preserves_failure(self) -> None:
        journal = self._pending()
        with self._busy_mode_owner():
            self._assert_mode_busy()
            rc = self._event("[]")  # Actual command rejects a non-object payload.
            self.assertEqual(rc, 1)
            self.assertEqual(len(self._durable_events()), 0)
            self.assertIn("--payload must be a JSON object", self.stderr.getvalue())
            self.assertIn("REASON=TRANSITION_LOCK_BUSY COMMAND_RC=1", self.stderr.getvalue())
            self._assert_retained(journal)

    def test_no_collision_real_command_and_stable_finalizer(self) -> None:
        self.assertEqual(self._event(), 0)
        self.assertEqual(len(self._durable_events()), 1)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())
        self.assertFalse(execution_mode.lock_path(self.root).exists())
        self.assertFalse(execution_mode.journal_path(self.root).exists())
        self.assertEqual(self.policy.read_bytes(), self.policy_before)

    def test_mandatory_committing_recovery_busy_still_refuses_before_command(self) -> None:
        journal = self._pending(core.EXECUTION_TRANSITION_COMMITTING)
        with self._busy_mode_owner():
            self._assert_mode_busy()
            with self.assertRaises(execution_mode.ExecutionModeLockBusy):
                self._event()
            self.assertEqual(len(self._durable_events()), 0)
            self.assertNotIn("DEFERRED", self.stderr.getvalue())
            self._assert_retained(journal)
        self.projection.assert_not_called()

    def test_explicit_mode_command_busy_still_refuses(self) -> None:
        with self._busy_mode_owner():
            self._assert_mode_busy()
            with self.assertRaises(execution_mode.ExecutionModeLockBusy):
                self._run("execution-mode", "single", "--actor", "main")
            self._assert_mode_busy()
            self.assertEqual(self.policy.read_bytes(), self.policy_before)
            self.assertFalse(execution_mode.journal_path(self.root).exists())
            self.assertNotIn("DEFERRED", self.stderr.getvalue())
        self.projection.assert_not_called()

    def test_lock_busy_from_command_body_is_not_caught(self) -> None:
        def command(_args) -> int:
            with execution_mode.execution_mode_lock(self.root):
                self.fail("The held lock must refuse command entry.")
            return 0

        with self._busy_mode_owner():
            self._assert_mode_busy()
            with patch.object(main_cli, "cmd_event", side_effect=command):
                with self.assertRaises(execution_mode.ExecutionModeLockBusy):
                    self._event()
            self._assert_mode_busy()
        self.assertEqual(len(self._durable_events()), 0)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())
        self.projection.assert_not_called()

    def test_untyped_finalizer_error_with_busy_text_is_not_swallowed(self) -> None:
        with patch.object(
            main_cli, "maybe_finalize_transition",
            side_effect=RuntimeError("EXECUTION_MODE_REFUSED=TRANSITION_LOCK_BUSY"),
        ):
            with self.assertRaisesRegex(RuntimeError, "TRANSITION_LOCK_BUSY") as caught:
                self._event()
        self.assertIs(type(caught.exception), RuntimeError)
        self.assertEqual(len(self._durable_events()), 1)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())

    def test_real_finalizer_non_collision_io_error_is_not_swallowed(self) -> None:
        actual_transition = execution_mode.lean_resource_lock.native_slot_transition
        exact_path = execution_mode.mode_mutex_path(self.root).resolve()
        def permission_failure(path, *args, **kwargs):
            if Path(path).resolve() == exact_path:
                raise PermissionError("synthetic transition provider permission failure")
            return actual_transition(path, *args, **kwargs)
        with patch.object(execution_mode.lean_resource_lock, "native_slot_transition",
                          side_effect=permission_failure):
            with self.assertRaisesRegex(PermissionError, "permission failure"):
                self._event()
        self.assertEqual(len(self._durable_events()), 1)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())

    def test_unrelated_mandatory_recovery_error_is_not_swallowed(self) -> None:
        with patch.object(
            main_cli, "recover_transition", side_effect=RuntimeError("mandatory recovery failed")
        ):
            with self.assertRaisesRegex(RuntimeError, "mandatory recovery failed"):
                self._event()
        self.assertEqual(len(self._durable_events()), 0)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())

    def test_existing_nonzero_finalizer_result_remains_failure(self) -> None:
        with patch.object(main_cli, "maybe_finalize_transition", return_value=core.CLAIM_FAIL):
            self.assertEqual(self._event(), core.CLAIM_FAIL)
        self.assertEqual(len(self._durable_events()), 1)
        self.assertNotIn("DEFERRED", self.stderr.getvalue())

    def test_failed_command_status_is_not_replaced_by_other_finalizer_failure(self) -> None:
        with patch.object(main_cli, "maybe_finalize_transition",
                          return_value=core.CLAIM_FAIL) as finalizer:
            self.assertEqual(self._event("[]"), 1)
        finalizer.assert_called_once_with(self.root, self.db)
        self.assertIn("--payload must be a JSON object", self.stderr.getvalue())
        self.assertEqual(len(self._durable_events()), 0)

    def test_typed_refusal_is_runtime_error_and_cannot_release_other_owner(self) -> None:
        with self._busy_mode_owner():
            self._assert_mode_busy()
            with self.assertRaises(execution_mode.ExecutionModeLockBusy) as caught:
                with execution_mode.execution_mode_lock(self.root):
                    self.fail("Lock was acquired twice.")
            self.assertIsInstance(caught.exception, RuntimeError)
            self.assertEqual(str(caught.exception), "EXECUTION_MODE_REFUSED=TRANSITION_LOCK_BUSY")
            self.assertIsInstance(caught.exception.__cause__, execution_mode.lean_resource_lock.TransitionBusy)
            self._assert_mode_busy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
