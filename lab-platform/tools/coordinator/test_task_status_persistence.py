#!/usr/bin/env python3
"""Official transaction -> sync persistence and rollback, in fresh roots only."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from unittest.mock import patch

COORDINATOR = Path(__file__).resolve().parent
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

import core  # noqa: E402
import store  # noqa: E402
import tasks  # noqa: E402
import transactions  # noqa: E402
import stage_policy as stage  # noqa: E402

TASK = "TASK-ARCHITECTURE-RECOVERY-FORMAL-SYNTHETIC"
OTHER = "TASK-UNRELATED-SYNTHETIC"
LEDGER = "docs/dispatch/tasks.jsonl"
OLD = "ACTUAL_TYPES_PENDING;REPLAY_PENDING"
NEW = "REPLAY_PENDING;HOST_REVIEW_UNAVAILABLE"
TX = "TX-BLOCKER-PERSISTENCE-SYNTHETIC"


@contextmanager
def fixture(*, state="BLOCKED", program=False):
    with tempfile.TemporaryDirectory(prefix="task-status-persistence-") as name, ExitStack() as cleanup:
        ordinary_root = Path(name).resolve()
        root = ordinary_root
        if os.name == "nt":
            root = Path("\\\\?\\" + str(ordinary_root))
            assert root.samefile(ordinary_root)
            cleanup.callback(shutil.rmtree, root)
        # READY persistence is tested for an actually dispatchable Stage A
        # engineering card; current stage reconciliation remains unpatched.
        for relative in (stage.CONTRACT, stage.REQUIREMENTS):
            contract = root / relative
            contract.parent.mkdir(parents=True, exist_ok=True)
            contract.write_text("REQ-FPG-034 private Stage A fixture\n", encoding="utf-8")
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_text(
            core.PROBE_MINIMAL_CONFIG.format(workers=3), encoding="utf-8"
        )
        target = {
            "task_id": TASK, "state": state, "blocker": "", "lane": "architecture",
            "task_class": "ARCHITECTURE_VALIDATION", "dispatch_value": "HIGH",
            "priority": 2, "route_key": "synthetic-status-persistence",
            "target": "synthetic persistence validation", "depends_on": [],
            "build_depends_on": [], "read_set": [], "write_set": ["work/synthetic/result.txt"],
            "acceptance": "state and blocker survive sync", "deliverable": "synthetic only",
            "promotion_candidate": "NO", "requires_proof_route": False,
            "custom_metadata": {"keep": ["all", "unrelated", "fields"]},
        }
        if program:
            target["program_id"] = "FINITE_P_GROUP_LITERATURE"
        other = {
            **target, "task_id": OTHER, "state": "BLOCKED",
            "blocker": "UNRELATED_REASON", "route_key": "unrelated-route",
            "custom_metadata": {"untouched": True},
        }
        other.pop("program_id", None)
        ledger = root / LEDGER
        ledger.parent.mkdir(parents=True)
        other_line = json.dumps(other, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\r\n"
        original = b"# preserve this ledger comment\n" + json.dumps(target).encode("utf-8") + b"\n" + other_line
        ledger.write_bytes(original)
        db = root / ".coord/state.sqlite"
        conn = store.connect(db, root)
        try:
            for record in (target, other):
                tasks.insert_task_row(conn, store.rec_to_row(record))
            conn.execute("UPDATE tasks SET blocker=? WHERE task_id=?", (OLD, TASK))
        finally:
            conn.close()
        yield {
            "root": root, "db": db, "jsonl": ledger, "original": original,
            "target": target, "other_line": other_line, "trace": [],
        }


def base_args(f):
    return {
        "_control_plane": "main", "actor": "main", "root": str(f["root"]),
        "db": str(f["db"]), "jsonl": str(f["jsonl"]),
    }


def transaction(f, action, *, expected_writes=None, expected_state="BLOCKED",
                new_state="BLOCKED", blocker=NEW, omit_blocker=False, postconditions=None):
    fields = {
        **base_args(f), "transaction_action": action, "transaction_id": TX, "task_id": TASK,
    }
    if action == "create":
        operation = {
            "op": "TASK_STATUS_UPDATE", "task_id": TASK,
            "expected_state": expected_state, "new_state": new_state,
        }
        if not omit_blocker:
            operation["new_blocker"] = blocker
        fields.update({
            "handoff": "", "expected_writes": json.dumps(
                [LEDGER] if expected_writes is None else expected_writes
            ),
            "preconditions": "[]", "postconditions": json.dumps(postconditions or []),
            "operations": json.dumps([operation]), "note": "synthetic integration only",
        })
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        rc = transactions.cmd_transaction(argparse.Namespace(**fields))
    f["trace"].append({"action": action, "returncode": rc, "output": output.getvalue()})
    return rc, output.getvalue()


def sync(f):
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        rc = tasks.cmd_sync(argparse.Namespace(**base_args(f)))
    f["trace"].append({"action": "sync", "returncode": rc, "output": output.getvalue()})
    return rc, output.getvalue()


def db_row(f):
    conn = sqlite3.connect(f["db"])
    conn.row_factory = sqlite3.Row
    try:
        return dict(conn.execute("SELECT * FROM tasks WHERE task_id=?", (TASK,)).fetchone())
    finally:
        conn.close()


def ledger_row(f):
    return next(row for row in store.read_jsonl_records(f["jsonl"]) if row["task_id"] == TASK)


def tx_record(f):
    return json.loads((f["root"] / "work/transactions" / (TX + ".json")).read_text(encoding="utf-8"))


class TaskStatusPersistenceTests(unittest.TestCase):
    def prepare(self, f, **kwargs):
        for action in ("create", "validate"):
            rc, output = transaction(f, action, **kwargs)
            self.assertEqual(rc, 0, output)

    def assert_original_restored(self, f):
        self.assertEqual((db_row(f)["state"], db_row(f)["blocker"]), (f["target"]["state"], OLD))
        self.assertEqual(f["jsonl"].read_bytes(), f["original"])

    def test_official_create_validate_apply_sync_preserves_blocker(self):
        with fixture() as f:
            self.prepare(f)
            rc, output = transaction(f, "apply")
            self.assertEqual(rc, 0, output)
            immediate = {"state": db_row(f)["state"], "blocker": db_row(f)["blocker"]}
            rc, output = sync(f)
            self.assertEqual(rc, 0, output)
            current, canonical = db_row(f), ledger_row(f)
            print("TASK_STATUS_PERSISTENCE_TRACE=" + json.dumps({
                "steps": [{"action": s["action"], "returncode": s["returncode"]} for s in f["trace"]],
                "db_immediately_after_apply": immediate,
                "db_after_sync": {"state": current["state"], "blocker": current["blocker"]},
                "jsonl_after_sync": {"state": canonical["state"], "blocker": canonical["blocker"]},
            }, sort_keys=True))
            self.assertEqual((current["state"], current["blocker"]), ("BLOCKED", NEW))
            self.assertEqual((canonical["state"], canonical["blocker"]), ("BLOCKED", NEW))
            self.assertEqual(
                {k: v for k, v in canonical.items() if k not in {"state", "blocker"}},
                {k: v for k, v in f["target"].items() if k not in {"state", "blocker"}},
            )
            self.assertTrue(f["jsonl"].read_bytes().startswith(b"# preserve this ledger comment\n"))
            self.assertIn(f["other_line"], f["jsonl"].read_bytes())
            record = tx_record(f)
            self.assertEqual(record["state"], "COMMITTED")
            self.assertEqual(record["files_changed"], [LEDGER])
            self.assertEqual(record["ledger_hash_before"][LEDGER], hashlib.sha256(f["original"]).hexdigest())
            self.assertEqual(record["ledger_hash_after"][LEDGER], hashlib.sha256(f["jsonl"].read_bytes()).hexdigest())
            self.assertEqual(record["task_states_before"], [{"task_id": TASK, "state": "BLOCKED", "blocker": OLD}])
            self.assertEqual([item["path"] for item in record["backup_manifest"]], [LEDGER])

    def test_absent_reason_and_ready_reset_are_durable(self):
        for new_state, expected_reason in (("BLOCKED", OLD), ("READY", "")):
            with self.subTest(state=new_state), fixture() as f:
                self.prepare(f, new_state=new_state, omit_blocker=True)
                rc, output = transaction(f, "apply")
                self.assertEqual(rc, 0, output)
                self.assertEqual((ledger_row(f)["state"], ledger_row(f)["blocker"]), (new_state, expected_reason))
                rc, output = sync(f)
                self.assertEqual(rc, 0, output)
                self.assertEqual((db_row(f)["state"], db_row(f)["blocker"]), (new_state, expected_reason))

    def test_task_ledger_write_must_be_declared(self):
        for declared in ([], ["docs/registry/findings.jsonl"]):
            with self.subTest(declared=declared), fixture() as f:
                rc, output = transaction(f, "create", expected_writes=declared)
                self.assertNotEqual(rc, 0)
                self.assertIn("operation_0_not_expected:" + LEDGER, output)
                self.assert_original_restored(f)

    def test_missing_or_duplicate_target_refuses_without_rewriting_ledger(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate), fixture() as f:
                data = f["original"] if duplicate else f["other_line"]
                if duplicate:
                    data += json.dumps(f["target"]).encode("utf-8") + b"\n"
                f["jsonl"].write_bytes(data)
                rc, output = transaction(f, "create")
                self.assertNotEqual(rc, 0)
                self.assertIn("TASK_STATUS_JSONL_IDENTITY_COUNT", output)
                self.assertEqual(f["jsonl"].read_bytes(), data)
                self.assertEqual(db_row(f)["blocker"], OLD)

    def test_postcondition_failure_rolls_back_db_and_exact_ledger_bytes(self):
        with fixture() as f:
            self.prepare(f, new_state="READY", postconditions=["PATH_EXISTS:work/never-created"])
            rc, output = transaction(f, "apply")
            self.assertNotEqual(rc, 0)
            self.assertIn("POSTCONDITION:", output)
            self.assert_original_restored(f)
            self.assertEqual(tx_record(f)["state"], "ROLLED_BACK")
            self.assertFalse((f["root"] / "work/receipts" / (TX + ".receipt.json")).exists())

    def test_crash_after_sql_commit_recovers_state_blocker_and_ledger(self):
        with fixture() as f:
            self.prepare(f, new_state="READY")
            original_write = transactions.atomic_write_json

            def fail_receipt(path, value):
                if Path(path).name == TX + ".receipt.json":
                    raise OSError("synthetic interruption after SQL commit")
                return original_write(path, value)

            with patch.object(transactions, "atomic_write_json", side_effect=fail_receipt):
                with self.assertRaisesRegex(OSError, "synthetic interruption after SQL commit"):
                    transaction(f, "apply")
            self.assertEqual(db_row(f)["state"], "READY")
            self.assertEqual(tx_record(f)["state"], "APPLYING")
            conn = store.connect(f["db"], f["root"])
            try:
                store.begin_immediate(conn)
                recovered = transactions.recover_transactions(conn, f["root"])
                conn.execute("COMMIT")
            finally:
                conn.close()
            self.assertEqual(recovered["rolled_back"], 1)
            self.assertEqual(recovered["mismatches"], [])
            self.assert_original_restored(f)
            self.assertEqual(tx_record(f)["state"], "ROLLED_BACK")

    def test_existing_state_frozen_finish_and_fencing_gates_remain(self):
        cases = (
            ("expected", "BLOCKED", False, "RUNNING", "BLOCKED", "task_state_precondition:"),
            ("frozen", "FROZEN", False, "FROZEN", "READY", "FROZEN_TASK_STATE_IMMUTABLE"),
            ("finish", "BLOCKED", True, "BLOCKED", "DONE", "PROGRAM_FINISH_EVIDENCE:REAL_ACTIVE_RUN_REQUIRED"),
            ("fence", "BLOCKED", False, "BLOCKED", "BLOCKED", "FENCED_STALE_TRANSACTION"),
        )
        for name, state, program, expected, target, error in cases:
            with self.subTest(gate=name), fixture(state=state, program=program) as f:
                self.prepare(f, expected_state=expected, new_state=target)
                if name == "fence":
                    conn = sqlite3.connect(f["db"])
                    try:
                        conn.execute(
                            "INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                            (TASK, 1, "ATTEMPT-NEW"),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                rc, output = transaction(f, "apply")
                self.assertNotEqual(rc, 0)
                self.assertIn(error, output)
                self.assert_original_restored(f)

    def test_ordinary_legacy_sync_still_honors_jsonl_blocker_authority(self):
        with fixture() as f:
            planned = dict(f["target"], blocker="PLANNED_LEGACY_REASON")
            f["jsonl"].write_bytes(json.dumps(planned).encode("utf-8") + b"\n" + f["other_line"])
            rc, output = sync(f)
            self.assertEqual(rc, 0, output)
            self.assertEqual(db_row(f)["blocker"], "PLANNED_LEGACY_REASON")




# Real state-owner fixtures shared by the claim, spawn and journal regressions.
import leases
import resume
import task_state
from test_support import (install_test_guard, synthetic_database,
                          test_io_guard_error, short_fixture_parent)


@contextmanager
def state_owner_fixture():
    production_root = Path(__file__).resolve().parents[2]
    install_test_guard(production_root)
    error = test_io_guard_error(
        "sqlite3.connect", (str(production_root / ".coord/state.sqlite"),), production_root)
    if error != "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN":
        raise AssertionError("production SQLite guard contract mismatch: " + repr(error))
    with tempfile.TemporaryDirectory(
            prefix="task-owner-state-", dir=short_fixture_parent(tempfile.gettempdir())
    ) as name, synthetic_database() as conn:
        conn.isolation_level = None
        store.apply_schema(conn)
        yield Path(name), conn


def state_owner_row(tid, state="READY", **kw):
    return store.rec_to_row(dict(task_id=tid, state=state, lane="verification",
                                 target="synthetic", build_class="NONE", **kw))


def seal_resume_checkpoint(root, tid):
    value = dict(schema_version=resume.CHECKPOINT_SCHEMA, task_id=tid,
                 generation=0, candidate_lemmas=["UNVERIFIED"],
                 residual_goal={"goal": "remaining"})
    value["content_hash"] = hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    directory = resume.checkpoint_dir(root, tid)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sealed.json").write_text(json.dumps(value), encoding="utf-8")



class TaskOwnerStateTests(unittest.TestCase):
    def test_plan_preserves_live(self):
        with state_owner_fixture() as (root, conn):
            before = state_owner_row('TASK-SYNTH-PLAN', 'RUNNING', owner_run_id='RUN-OLD', owner_role='CHILD_WORKER', claimed_at='before', heartbeat='before', blocker='live')
            task_state.insert_task_row(conn, before)
            replacement = state_owner_row('TASK-SYNTH-PLAN', 'READY', owner_role='MAIN_INLINE', requires_proof_route=False)
            task_state.update_task_keep_runtime_state(conn, replacement, 'live', 'READY')
            after = task_state.get_task(conn, before['task_id'])
            assert (after['state'], after['owner_run_id'], after['owner_role'], after['blocker']) == ('RUNNING', 'RUN-OLD', 'CHILD_WORKER', 'live')
            assert after['requires_proof_route'] == 0 and after['heartbeat'] == 'before'

    def test_plan_refresh_releases(self):
        with state_owner_fixture() as (root, conn):
            old = state_owner_row('TASK-SYNTH-REFRESH', 'BLOCKED', owner_run_id='RUN-OLD', owner_role='CHILD_WORKER', claimed_at='old', heartbeat='old')
            task_state.insert_task_row(conn, old)
            task_state.update_task_plan_fields(conn, state_owner_row(old['task_id'], 'READY'), True)
            after = task_state.get_task(conn, old['task_id'])
            assert (after['state'], after['owner_run_id'], after['claimed_at'], after['heartbeat']) == ('READY', '', '', '')

    def test_child_claim_atomic_identity(self):
        with state_owner_fixture() as (root, conn):
            value = state_owner_row('TASK-SYNTH-CLAIM', write_set=['FinitePGroups/SyntheticControlPlane.lean'])
            task_state.insert_task_row(conn, value)
            conn.execute('BEGIN IMMEDIATE')
            issued = task_state.claim_row(conn, task_state.get_task(conn, value['task_id']), 'RUN-CHILD', 'ACTOR', 'CHILD_WORKER', root)
            actual = conn.execute('SELECT * FROM worker_leases').fetchone()
            assert actual['lease_token_sha256'] == core.text_sha256(issued['lease_token'])
            assert actual['worker_id'] == 'ACTOR' and actual['run_id'] == 'RUN-CHILD'
            assert conn.execute('SELECT COUNT(*) FROM leases').fetchone()[0] == 1
            conn.execute('ROLLBACK')
            assert task_state.get_task(conn, value['task_id'])['state'] == 'READY'

    def test_inline_checkpoint_metadata(self):
        with state_owner_fixture() as (root, conn):
            value = state_owner_row('TASK-SYNTH-INLINE')
            task_state.insert_task_row(conn, value)
            seal_resume_checkpoint(root, value['task_id'])
            task_state.claim_row(conn, task_state.get_task(conn, value['task_id']), 'RUN-INLINE', 'MAIN', 'MAIN_INLINE', root)
            data = json.loads(store.meta_get(conn, 'checkpoint_adopt:' + value['task_id'], ''))
            assert data['adopted'] and data['attempt_id'] == 'MAIN-RUN-INLINE'
            assert data['candidate_lemmas'] == ['UNVERIFIED'] and 'not certified' in data['note']
            assert conn.execute('SELECT COUNT(*) FROM worker_leases').fetchone()[0] == 0

    def test_takeover_checkpoint_metadata(self):
        with state_owner_fixture() as (root, conn):
            tid = 'TASK-SYNTH-TAKEOVER'
            task_state.insert_task_row(conn, state_owner_row(tid))
            seal_resume_checkpoint(root, tid)
            first = leases.issue_worker_lease(conn, root, task_id=tid, run_id='RUN-OLD', worker_id='OLD')
            second = leases.issue_worker_lease(conn, root, task_id=tid, run_id='RUN-NEW', worker_id='NEW', takeover=True)
            saved = json.loads(store.meta_get(conn, 'checkpoint_adopt:' + tid, ''))
            assert saved['adopted'] and saved['generation'] == 1 and (saved['attempt_id'] == 'ATTEMPT-RUN-NEW')
            assert conn.execute('SELECT state FROM worker_leases WHERE lease_id=?', (first['lease_id'],)).fetchone()[0] == 'INVALIDATED'
            assert second['fencing_generation'] == '1'


if __name__ == "__main__":
    unittest.main()
