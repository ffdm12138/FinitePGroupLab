#!/usr/bin/env python3
"""Lease-bound handoff identity regressions; synthetic temporary databases only."""

from __future__ import annotations

import argparse
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
COORDINATOR = ROOT / "tools/coordinator"
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

import core  # noqa: E402
import handoff_validate  # noqa: E402
import leases  # noqa: E402
import store  # noqa: E402
import worker_protocol  # noqa: E402

TASK = "TASK-HANDOFF-IDENTITY-SYNTHETIC"
RUN = "RUN-HANDOFF-IDENTITY-SYNTHETIC"
WORKER = "ChatGPT-source-fixture"
ATTEMPT = "ATTEMPT-ISSUED-SYNTHETIC"
REL = "work/handoffs/synthetic.json"
EXPIRED = "2000-01-01T00:00:00Z"


@contextmanager
def handoff_fixture(*, worker=WORKER, issue=True):
    with tempfile.TemporaryDirectory(prefix="handoff-identity-") as name:
        root = Path(name)
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_text(
            core.PROBE_MINIMAL_CONFIG.format(workers=3).replace(
                "EXECUTION_MODE='SINGLE'", "EXECUTION_MODE='THUNDER'"
            ), encoding="utf-8",
        )
        schema_dir = root / "tools/coordinator"
        schema_dir.mkdir(parents=True)
        shutil.copyfile(COORDINATOR / "handoff_schema.json", schema_dir / "handoff_schema.json")
        db = root / ".coord/state.sqlite"
        conn = store.connect(db, root)
        try:
            conn.execute(
                "INSERT INTO tasks(task_id, state, owner_run_id, claimed_at, heartbeat, write_set) "
                "VALUES(?,?,?,?,?,?)",
                (TASK, "RUNNING", RUN, core.now_iso(), core.now_iso(), json.dumps(["work/synthetic/"])),
            )
            issued = leases.issue_worker_lease(
                conn, root, task_id=TASK, run_id=RUN, worker_id=worker,
                attempt_id=ATTEMPT,
            ) if issue else {}
        finally:
            conn.close()
        payload = {
            "task_id": TASK, "worker_id": worker,
            "started_at": core.now_iso(), "finished_at": core.now_iso(),
            "result_status": "PASS", "files_changed": [],
            "lean": {"declarations": [], "build_requests": [], "build_results": []},
            "findings": [], "blockers": [], "suggested_followups": [],
            "source_impact": "none", "literature_impact": "none",
            "novelty_impact": "none", "notes": "synthetic engineering fixture",
            "proof_kind": "INFRASTRUCTURE",
        }
        fixture = {
            "root": root, "db": db, "payload": payload, "lease": issued,
            "worker_id": worker,
        }
        write_handoff(fixture)
        yield fixture


def write_handoff(fixture):
    path = fixture["root"] / REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fixture["payload"]) + "\n", encoding="utf-8")


def mutate_fixture(fixture, sql, parameters=()):
    conn = sqlite3.connect(fixture["db"])
    try:
        conn.execute(sql, parameters)
        conn.commit()
    finally:
        conn.close()


def validate_record(fixture):
    conn = store.connect_read_only(fixture["db"])
    try:
        return handoff_validate.validate_handoff_record(fixture["root"], conn, TASK, REL)
    finally:
        conn.close()


def submit(fixture, **overrides):
    issued = fixture["lease"]
    fields = {
        "root": fixture["root"], "db": fixture["db"], "task_id": TASK,
        "run_id": RUN, "worker_id": fixture["worker_id"],
        "lease_id": issued["lease_id"], "lease_token": issued["lease_token"],
        "handoff": REL, "attempt_id": "", "submission_id": "",
    }
    fields.update(overrides)
    output = io.StringIO()
    with redirect_stdout(output):
        rc = worker_protocol.cmd_handoff_submit(argparse.Namespace(**fields))
    return rc, output.getvalue()


def database_rows(fixture):
    conn = sqlite3.connect(fixture["db"])
    try:
        return {
            table: conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
            for table in ("tasks", "worker_leases", "task_fencing", "events")
        }
    finally:
        conn.close()


class HandoffIdentityTests(unittest.TestCase):
    def assert_refused(self, fixture, **overrides):
        rc, output = submit(fixture, **overrides)
        self.assertNotEqual(rc, 0, output)
        self.assertIn("HANDOFF_SUBMIT=REFUSED", output)
        self.assertFalse((fixture["root"] / "work/receipts").exists())
        return output

    def test_actual_issued_worker_identity_is_accepted_without_substitution(self):
        with handoff_fixture() as fixture:
            before = database_rows(fixture)
            data, digest, errors = validate_record(fixture)
            self.assertEqual(errors, [])
            self.assertEqual(data["worker_id"], WORKER)
            self.assertFalse(data["can_advance_theorem"])
            rc, output = submit(fixture)
            self.assertEqual(rc, 0, output)
            self.assertIn("HANDOFF_SUBMIT=PASS", output)
            receipts = [
                json.loads(path.read_text(encoding="utf-8"))
                for path in (fixture["root"] / "work/receipts").glob("*.submit.json")
            ]
            receipt = next(row for row in receipts if row["schema_version"] == "HANDOFF_SUBMISSION_V2")
            self.assertEqual(receipt["worker_id"], WORKER)
            self.assertEqual(receipt["run_id"], RUN)
            self.assertEqual(receipt["lease_id"], fixture["lease"]["lease_id"])
            self.assertEqual(receipt["attempt_id"], ATTEMPT)
            self.assertEqual(receipt["fencing_generation"], int(fixture["lease"]["fencing_generation"]))
            self.assertEqual(receipt["handoff_sha256"], digest)
            self.assertEqual(database_rows(fixture), before)

    def test_replaced_lease_cannot_borrow_the_same_workers_new_lease(self):
        with handoff_fixture() as fixture:
            original = handoff_validate.validate_handoff_record

            def replace_then_validate(*args, **kwargs):
                mutate_fixture(fixture, "UPDATE worker_leases SET state='INVALIDATED'")
                conn = store.connect(fixture["db"], fixture["root"])
                try:
                    leases.issue_worker_lease(
                        conn, fixture["root"], task_id=TASK, run_id=RUN,
                        worker_id=WORKER, attempt_id=ATTEMPT,
                    )
                finally:
                    conn.close()
                return original(*args, **kwargs)

            with patch.object(worker_protocol, "validate_handoff_record", side_effect=replace_then_validate):
                output = self.assert_refused(fixture)
            self.assertIn("handoff_worker_not_task_owner", output)

    def test_forged_token_and_wrong_cli_binding_are_refused(self):
        cases = (
            {"lease_token": "FORGED-NOT-A-CREDENTIAL"},
            {"worker_id": "ChatGPT-another-worker"},
            {"run_id": "RUN-STALE"},
            {"lease_id": "LEASE-UNKNOWN"},
        )
        for overrides in cases:
            with self.subTest(field=next(iter(overrides))), handoff_fixture() as fixture:
                before = database_rows(fixture)
                self.assert_refused(fixture, **overrides)
                self.assertEqual(database_rows(fixture), before)

    def test_record_cannot_claim_another_worker_or_run_alias(self):
        for worker in ("ChatGPT-another-worker", RUN, RUN + "/worker", "worker:" + RUN):
            with self.subTest(worker=worker), handoff_fixture() as fixture:
                fixture["payload"]["worker_id"] = worker
                write_handoff(fixture)
                self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
                output = self.assert_refused(fixture)
                self.assertIn("handoff_worker_id_lease_mismatch", output)

    def test_expired_or_revoked_lease_never_falls_back_to_legacy_alias(self):
        cases = (
            ("expires_at", EXPIRED),
            ("state", "INVALIDATED"),
        )
        for worker in (WORKER, RUN + "/worker"):
            for field, value in cases:
                with self.subTest(worker=worker, field=field), handoff_fixture(worker=worker) as fixture:
                    mutate_fixture(fixture, f"UPDATE worker_leases SET {field}=?", (value,))
                    before = database_rows(fixture)
                    self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
                    self.assert_refused(fixture)
                    self.assertEqual(database_rows(fixture), before)

    def test_stale_task_owner_run_is_refused(self):
        with handoff_fixture() as fixture:
            mutate_fixture(fixture, "UPDATE tasks SET owner_run_id=?", ("RUN-RECLAIMED",))
            self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
            self.assertIn("WORKER_LEASE_TASK_OWNER_MISMATCH", self.assert_refused(fixture))

    def test_stale_fence_or_wrong_current_attempt_is_refused(self):
        for generation, attempt in ((1, ATTEMPT), (0, "ATTEMPT-OTHER")):
            with self.subTest(generation=generation, attempt=attempt), handoff_fixture() as fixture:
                mutate_fixture(
                    fixture,
                    "INSERT INTO task_fencing(task_id, fencing_generation, current_attempt_id) VALUES(?,?,?)",
                    (TASK, generation, attempt),
                )
                before = database_rows(fixture)
                self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
                self.assert_refused(fixture)
                self.assertEqual(database_rows(fixture), before)

    def test_record_or_cli_attempt_must_match_issued_lease(self):
        with handoff_fixture() as fixture:
            fixture["payload"]["attempt_id"] = "ATTEMPT-OTHER"
            write_handoff(fixture)
            self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
            self.assert_refused(fixture)
        with handoff_fixture() as fixture:
            output = self.assert_refused(fixture, attempt_id="ATTEMPT-OTHER")
            self.assertIn("handoff_attempt_id_lease_mismatch", output)

    def test_inactive_task_cannot_authorize_a_current_handoff(self):
        for state in ("READY", "DONE", "STALE"):
            with self.subTest(state=state), handoff_fixture() as fixture:
                mutate_fixture(fixture, "UPDATE tasks SET state=?", (state,))
                self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
                self.assert_refused(fixture)

    def test_legacy_run_aliases_remain_only_for_active_unleased_tasks(self):
        aliases = (RUN, "run:" + RUN, "agent:" + RUN, "worker:" + RUN, RUN + "/worker")
        with handoff_fixture(issue=False) as fixture:
            before = database_rows(fixture)
            for worker in aliases:
                with self.subTest(worker=worker):
                    fixture["payload"]["worker_id"] = worker
                    write_handoff(fixture)
                    self.assertEqual(validate_record(fixture)[2], [])
            self.assertEqual(database_rows(fixture), before)

    def test_legacy_arbitrary_worker_ownerless_or_fenced_task_is_refused(self):
        for scenario in ("arbitrary", "ownerless", "fenced"):
            with self.subTest(scenario=scenario), handoff_fixture(worker=RUN, issue=False) as fixture:
                if scenario == "arbitrary":
                    fixture["payload"]["worker_id"] = "arbitrary-worker"
                    write_handoff(fixture)
                elif scenario == "ownerless":
                    mutate_fixture(fixture, "UPDATE tasks SET owner_run_id=''")
                else:
                    mutate_fixture(
                        fixture,
                        "INSERT INTO task_fencing(task_id, fencing_generation, current_attempt_id) VALUES(?,?,?)",
                        (TASK, 1, ATTEMPT),
                    )
                self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])

    def test_lease_history_with_missing_fence_schema_fails_closed_read_only(self):
        with handoff_fixture(worker=RUN + "/worker") as fixture:
            mutate_fixture(fixture, "DROP TABLE task_fencing")
            self.assertIn("handoff_worker_not_task_owner", validate_record(fixture)[2])
            self.assert_refused(fixture)
            conn = sqlite3.connect(fixture["db"])
            try:
                self.assertIsNone(conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_fencing'"
                ).fetchone())
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
