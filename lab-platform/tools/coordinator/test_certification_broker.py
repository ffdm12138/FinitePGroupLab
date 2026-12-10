"""R14 scope consumer regressions; temporary rows/files, no native or Lean run."""
from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import io
import json
import sqlite3
import unittest
from unittest import mock

import build_runner as runner
import builds
import certification_scope as scope
import full_build_guard_r12 as guard
import test_certification_scope as scope_tests
import worker_protocol as worker


class CertificationBrokerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = scope_tests.CertificationScopeTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.card, self.profile = self.fixture.native_parent()
        self.kind, self.target = self.profile["build_kind"], self.profile["target"]
        self.command = ["lake", "build", self.target]
        self.row = {"task_id": self.card["task_id"], "owner_run_id": "fixture-run",
                    "jsonl_raw": json.dumps(self.card)}
        self.context = scope.task_context(self.row)

    def database(self):
        db = self.root / ".coord/state.sqlite"
        db.parent.mkdir(exist_ok=True)
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE tasks (task_id TEXT PRIMARY KEY, owner_run_id, jsonl_raw)")
        conn.execute("INSERT INTO tasks VALUES (:task_id, :owner_run_id, :jsonl_raw)", self.row)
        conn.commit()
        return conn, db

    def job(self):
        return {"schema": runner.ORDINARY_LEAN_JOB_SCHEMA, "build_id": self.profile["build_id"],
                "build_kind": self.kind, "validated_target": self.target,
                "command_origin": "MAIN_CANONICAL_BUILDER", "class": "B2", "content_key": "private-fixture",
                "content_fingerprint_sha256": "a" * 64, "source_fingerprint": self.profile["source"]["sha256"],
                "task_id": self.card["task_id"], "run_id": "fixture-run", "worker_id": "fixture-worker",
                "lease_id": "fixture-lease", "source_request_id": "BR-SCOPE-FIXTURE",
                "source_request_sha256": "b" * 64, "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
                "command": self.command}

    def runner_args(self, job):
        return [str(self.root / ".coord/build_exit" / (job["build_id"] + ".rc")),
                json.dumps(self.command), "MAIN_CANONICAL_BUILDER", runner.OWNED_LEAN_MODE, json.dumps(job)]

    def test_main_worker_and_stored_command_consumers_accept_only_bound_context(self):
        for validate in (builds.main_build_target, worker.validate_worker_request_target):
            with self.subTest(consumer=validate.__name__):
                self.assertIn("DIRECT_LEAF_NATIVE_RECIPE_REQUIRED", validate(self.root, self.kind, self.target)[1])
                good = validate(self.root, self.kind, self.target, **self.context)
                self.assertEqual(good[:3], (True, "", self.target))
                self.assertEqual(good[3], self.root / self.card["target"])
        self.assertEqual(builds._scoped_command_reason(self.root, self.command, **self.context), "")
        self.assertIn("DIRECT_LEAF_NATIVE_RECIPE_REQUIRED", builds._scoped_command_reason(self.root, self.command))

    def test_main_and_worker_keep_root_wrong_target_and_pin_drift_refusals(self):
        for validate in (builds.main_build_target, worker.validate_worker_request_target):
            for kind, target in (("LAKE_PROJECT_CHECK", ""), ("LAKE_MODULE", "FinitePGroups"),
                                 ("LAKE_MODULE", self.target + "Other")):
                with self.subTest(consumer=validate.__name__, kind=kind, target=target):
                    self.assertFalse(validate(self.root, kind, target, **self.context)[0])
        self.fixture.files.write(self.card["target"], b"import Init\n-- changed\n")
        for validate in (builds.main_build_target, worker.validate_worker_request_target):
            self.assertIn("TASK_SOURCE_PIN_CHANGED", validate(self.root, self.kind, self.target, **self.context)[1])

    def test_task_scope_is_exact_for_r14_instead_of_broad_read_set_inheritance(self):
        self.assertTrue(worker.task_scope_allows_build(self.row, self.target, self.kind))
        for kind, target in (("LAKE_PROJECT_CHECK", ""), ("LEAN_FILE", self.card["target"]),
                             ("LAKE_MODULE", "FinitePGroups.Other")):
            with self.subTest(kind=kind, target=target):
                self.assertFalse(worker.task_scope_allows_build(self.row, target, kind))

    def test_task_context_reader_uses_actual_row_and_fails_closed_on_absence(self):
        conn, _db = self.database()
        self.assertEqual(builds._r14_task_scope_context(self.root, self.card["task_id"]), self.context)
        conn.execute("DELETE FROM tasks")
        conn.commit()
        with self.assertRaisesRegex(ValueError, "TASK_MISSING"):
            builds._r14_task_scope_context(self.root, self.card["task_id"])
        self.assertEqual(builds._r14_task_scope_context(self.root, "LEGACY-TASK"), {})

    def test_runner_scope_routing_reaches_only_the_existing_native_authority_boundary(self):
        self.database()
        # This returns at the existing native authority entry, never inside it.
        # Passing this test is command routing, not an authorization or native receipt.
        with contextlib.chdir(self.root), mock.patch.object(runner, "_owned_lean_main", return_value=171) as enter:
            self.assertEqual(runner.main(self.runner_args(self.job())), 171)
            enter.assert_called_once()
            self.assertEqual(enter.call_args.args[0], self.command)

    def test_runner_cannot_use_missing_legacy_or_changed_source_to_cross_scope_gate(self):
        conn, _db = self.database()
        for case in ("legacy", "missing", "source"):
            job = self.job()
            if case == "legacy":
                job["task_id"] = "LEGACY-TASK"
            elif case == "missing":
                conn.execute("DELETE FROM tasks")
                conn.commit()
            else:
                conn.execute("INSERT INTO tasks VALUES (:task_id, :owner_run_id, :jsonl_raw)", self.row)
                conn.commit()
                self.fixture.files.write(self.card["target"], b"import Init\n-- changed source\n")
            with self.subTest(case=case), contextlib.chdir(self.root), contextlib.redirect_stderr(io.StringIO()), \
                 mock.patch.object(runner, "_owned_lean_main", side_effect=AssertionError("native entry forbidden")) as enter:
                self.assertEqual(runner.main(self.runner_args(job)), 2)
                enter.assert_not_called()

    def test_worker_stale_lease_stops_before_context_or_any_persistence(self):
        _conn, db = self.database()
        args = argparse.Namespace(root=self.root, db=db, task_id=self.card["task_id"],
            run_id="fixture-run", worker_id="fixture-worker", lease_id="fixture-lease",
            lease_token="inert-token", build_kind=self.kind, target=self.target)
        with mock.patch.object(worker, "load_policy", return_value={"EXECUTION_MODE": "THUNDER"}), \
             mock.patch.object(worker, "validate_worker_lease", return_value=(False, "STALE_LEASE_REFUSED", None)), \
             mock.patch.object(scope, "task_context", side_effect=AssertionError("lease must precede context")), \
             mock.patch.object(worker, "_persist_build_intent", side_effect=AssertionError("request forbidden")) as persist, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertNotEqual(worker.cmd_build_request_submit(args), 0)
            self.assertIn("STALE_LEASE_REFUSED", output.getvalue())
            persist.assert_not_called()
        self.assertFalse((self.root / "work/build_requests/inbox").exists())

    def test_malformed_task_is_a_durable_ingestion_refusal_not_an_exception(self):
        conn, _db = self.database()
        malformed = copy.deepcopy(self.card)
        del malformed["source_bindings"]
        conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(malformed),))
        conn.execute("CREATE TABLE build_request_ingestions (request_id, request_sha256, request_path, build_id, ingested_at, status)")
        conn.execute("CREATE TABLE worker_leases (lease_id, task_id, run_id, worker_id, state, expires_at, lease_token_sha256)")
        token = "inert-private-fixture-token"
        conn.execute("INSERT INTO worker_leases VALUES (?,?,?,?,?,?,?)", ("fixture-lease", self.card["task_id"],
            "fixture-run", "fixture-worker", "ACTIVE", "2099-01-01T00:00:00+00:00", worker.text_sha256(token)))
        payload = {"schema_version": worker.BUILD_REQUEST_SCHEMA_VERSION, "request_id": "BR-SCOPE-FIXTURE",
            "task_id": self.card["task_id"], "run_id": "fixture-run", "worker_id": "fixture-worker",
            "lease_id": "fixture-lease", "build_kind": self.kind, "target": self.target,
            "reason": "private no-native fixture", "priority": 5, "source_fingerprint": self.profile["source"]["sha256"],
            "expected_artifact": self.card["expected_artifact"], "created_at": worker.now_iso()}
        # Construct an immutable fixture request through the real persistence format.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(worker._persist_build_intent(self.root, conn, payload, token), 0)
        path = worker.build_request_inbox(self.root) / (payload["request_id"] + ".json")
        raw = path.read_bytes()
        with mock.patch.object(builds, "enqueue_build_job", side_effect=AssertionError("malformed task must not enqueue")) as enqueue:
            result = builds.ingest_build_request_file(conn, self.root, path)
            self.assertEqual(result["status"], "REFUSED")
            self.assertIn("SOURCE_PIN_COLLECTION", result["reason"])
            enqueue.assert_not_called()
        conn.commit()
        result["raw_sha256"] = hashlib.sha256(raw).hexdigest()
        builds._finish_build_request(self.root, result)
        self.assertEqual(result["archive_status"], "ARCHIVED")
        receipt = json.loads(worker.build_request_receipt_path(self.root, payload["request_id"], "ingest").read_text())
        self.assertEqual(receipt["status"], "REFUSED")
        self.assertEqual(receipt["raw_sha256"], result["raw_sha256"])
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
