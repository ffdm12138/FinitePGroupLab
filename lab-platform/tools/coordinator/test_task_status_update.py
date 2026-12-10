#!/usr/bin/env python3
"""TASK_STATUS_UPDATE blocker regressions using a fresh temporary database."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

COORDINATOR = Path(__file__).resolve().parent
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

import core  # noqa: E402
import store  # noqa: E402
import transactions  # noqa: E402

TASK = "TASK-BLOCKER-UPDATE-SYNTHETIC"
OLD_REASON = "ACTUAL_TYPES_PENDING;REPLAY_PENDING"
NEW_REASON = "REPLAY_PENDING"


@contextmanager
def task_fixture(*, state="BLOCKED", program=False):
    with tempfile.TemporaryDirectory(prefix="task-status-update-") as name:
        root = Path(name)
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_text(
            core.PROBE_MINIMAL_CONFIG.format(workers=1), encoding="utf-8"
        )
        conn = store.connect(root / ".coord/state.sqlite", root)
        try:
            raw = {"program_id": "FINITE_P_GROUP_LITERATURE"} if program else {}
            canonical = {**raw, "task_id": TASK, "state": state, "blocker": OLD_REASON}
            ledger = root / "docs/dispatch/tasks.jsonl"
            ledger.parent.mkdir(parents=True)
            ledger.write_text(json.dumps(canonical) + "\n", encoding="utf-8")
            conn.execute(
                "INSERT INTO tasks(task_id, state, blocker, jsonl_raw) VALUES(?,?,?,?)",
                (TASK, state, OLD_REASON, json.dumps(raw)),
            )
            store.begin_immediate(conn)
            yield root, conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()


def apply_update(root, conn, *, expected="BLOCKED", state="BLOCKED", **fields):
    record = {
        "task_id": TASK,
        "operations": [{
            "op": "TASK_STATUS_UPDATE", "task_id": TASK,
            "expected_state": expected, "new_state": state, **fields,
        }],
    }
    return transactions.apply_transaction_operations(conn, root, record)


def state_and_events(conn):
    row = conn.execute("SELECT state, blocker FROM tasks WHERE task_id=?", (TASK,)).fetchone()
    events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return row["state"], row["blocker"], events


class TaskStatusUpdateTests(unittest.TestCase):
    def test_explicit_blocked_reason_updates_without_changing_state(self):
        with task_fixture() as (root, conn):
            changed, applied = apply_update(root, conn, new_blocker=NEW_REASON)
            self.assertEqual(changed, ["docs/dispatch/tasks.jsonl"])
            self.assertEqual(applied, ["TASK_STATUS_UPDATE"])
            self.assertEqual(state_and_events(conn), ("BLOCKED", NEW_REASON, 1))

    def test_absent_blocked_reason_preserves_existing_reason(self):
        with task_fixture() as (root, conn):
            apply_update(root, conn)
            self.assertEqual(state_and_events(conn), ("BLOCKED", OLD_REASON, 1))

    def test_ready_transition_clears_absent_reason(self):
        with task_fixture() as (root, conn):
            apply_update(root, conn, state="READY")
            self.assertEqual(state_and_events(conn), ("READY", "", 1))

    def test_expected_state_mismatch_refuses_before_any_update(self):
        with task_fixture() as (root, conn):
            before = state_and_events(conn)
            with self.assertRaisesRegex(ValueError, "task_state_precondition:"):
                apply_update(root, conn, expected="RUNNING", new_blocker=NEW_REASON)
            self.assertEqual(state_and_events(conn), before)

    def test_frozen_task_cannot_be_reopened_or_finished(self):
        for target in ("READY", "BLOCKED", "DONE"):
            with self.subTest(target=target), task_fixture(state="FROZEN") as (root, conn):
                before = state_and_events(conn)
                with self.assertRaisesRegex(ValueError, "FROZEN_TASK_STATE_IMMUTABLE"):
                    apply_update(root, conn, expected="FROZEN", state=target, new_blocker=NEW_REASON)
                self.assertEqual(state_and_events(conn), before)

    def test_program_finish_still_requires_real_active_run(self):
        with task_fixture(program=True) as (root, conn):
            before = state_and_events(conn)
            with self.assertRaisesRegex(
                ValueError, "PROGRAM_FINISH_EVIDENCE:REAL_ACTIVE_RUN_REQUIRED"
            ):
                apply_update(root, conn, state="DONE", new_blocker="")
            self.assertEqual(state_and_events(conn), before)




import task_state
import leases
import projection_journal
import transactions
import core
import store
from test_task_status_persistence import state_owner_fixture, state_owner_row


class TaskBeforeimageTests(unittest.TestCase):
    def test_status_apply_precondition_and_restoration(self):
        with state_owner_fixture() as (root, conn):
            tid = 'TASK-SYNTH-STATUS'
            value = dict(task_id=tid, state='READY', lane='verification', task_class='INTEGRATION')
            task_state.insert_task_row(conn, store.rec_to_row(value))
            path = root / 'docs/dispatch/tasks.jsonl'
            path.parent.mkdir(parents=True)
            before = (json.dumps(value) + '\n').encode()
            path.write_bytes(before)
            operation = {'op': 'TASK_STATUS_UPDATE', 'task_id': tid, 'expected_state': 'READY', 'new_state': 'BLOCKED', 'new_blocker': 'synthetic'}
            record = {'task_id': tid, 'transaction_id': 'TX-SYNTH-STATUS', 'operations': [operation]}
            saved = task_state.capture_transaction_task_states(conn, record)
            assert saved[0]['state'] == 'READY'
            conn.execute('BEGIN IMMEDIATE')
            transactions.apply_transaction_operations(conn, root, record)
            assert task_state.get_task(conn, tid)['state'] == 'BLOCKED'
            try:
                transactions.apply_transaction_operations(conn, root, record)
            except ValueError as exc:
                assert str(exc) == 'task_state_precondition:' + tid
            else:
                raise AssertionError('stale expected state accepted')
            conn.execute('ROLLBACK')
            projection_journal.restore_projection_bytes(root, {'docs/dispatch/tasks.jsonl': before})
            assert task_state.get_task(conn, tid)['state'] == 'READY' and path.read_bytes() == before


if __name__ == "__main__":
    unittest.main()
