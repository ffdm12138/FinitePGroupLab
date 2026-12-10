"""Real private Worker/ingestion/archive paths; no Lean, native or paid proof.

The exact typed task, lease, immutable request, SHA refusal and archive use
production readers and the real SQLite schema. The StageSnapshot and committed
transaction are explicitly synthetic private fixtures. An unchanged request is
stopped at the enqueue boundary; no test issues a native result or Main PASS.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import builds
import certification_negative as service
import certification_negative_inputs as negative
import certification_task_contract as contracts
import core
import leases
import stage_policy as stage
import store
import test_certification_negative_inputs as fixtures
import test_stage_policy as stage_tests
import test_terminal_settlement_transaction as terminal_tests
import worker_protocol as worker


class EnqueueBoundaryReached(RuntimeError):
    """A private routing sentinel, never an executed build result."""


class NegativeBrokerTests(fixtures.NegativeFixture):
    committed = stage_tests.R14MaintenancePolicyTests.committed

    def setUp(self):
        super().setUp()
        self.write("config/coordinator.toml", core.PROBE_MINIMAL_CONFIG.format(workers=3).replace(
            "EXECUTION_MODE='SINGLE'", "EXECUTION_MODE='THUNDER'"))
        markers = "CURRENT_CANONICAL_ENTRY=R15\nUSER_REQUIREMENT=REQ-FPG-067\n"
        for path in (stage.R14_ENTRY, stage.CURRENT_PLAN):
            self.write(path, markers)
        self.write(stage.REQUIREMENTS, "REQ-FPG-034\nREQ-FPG-063\nREQ-FPG-064\nREQ-FPG-067\n")
        self.write("docs/dispatch/tasks.jsonl", "")
        self.write("docs/registry/base_contracts.json", {"assets": []})
        self.write("docs/registry/base_certificates.jsonl", "# empty private certificates\n")
        self.write("tools/coordinator/build_request_schema.json",
            Path(worker.__file__).with_name("build_request_schema.json").read_bytes())
        self.db = self.root / ".coord/state.sqlite"
        self.conn = store.connect(self.db, self.root)
        self.addCleanup(self.conn.close)
        self.prepared = service.prepare_negative(self.root,
            task_id="TASK-FRONTIER-20261127-R122-P02-R140-NEGATIVE-BROKER",
            reader_toolchain_snapshot=self.reader_ref["path"], purpose="HASH_MISMATCH")
        self.package = service.inputs.strict_json(service.inputs.read_bound(self.root, self.prepared["package"]))
        self.card = service.inputs.strict_json(service.inputs.read_bound(self.root, self.prepared["admission"]))[0]["record"]
        self.task_id = self.card["task_id"]
        self._row, self.txid, self.commit_receipt = self.committed(self.card)
        self.conn.execute("UPDATE tasks SET state='RUNNING',owner_run_id='RUN-NEGATIVE' WHERE task_id=?", (self.task_id,))
        self.lease = leases.issue_worker_lease(self.conn, self.root, task_id=self.task_id,
            run_id="RUN-NEGATIVE", worker_id="WORKER-NEGATIVE", attempt_id="ATTEMPT-NEGATIVE")
        self.stage = stage.StageSnapshot(stage.STAGE_B, "private-synthetic-stage", True, stage.PERF_UNPAID)
        self.stage_patch = patch.object(stage, "current_stage", return_value=self.stage)
        self.stage_patch.start()
        self.addCleanup(self.stage_patch.stop)
        self.request_id = "BR-NEGATIVE-PRIVATE"
        self.path = worker.build_request_inbox(self.root) / (self.request_id + ".json")

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value if type(value) is bytes else (value if type(value) is str else json.dumps(value)).encode()
        path.write_bytes(raw)
        return path

    def add(self, card):
        row = store.rec_to_row(card)
        names = ",".join(row)
        self.conn.execute("INSERT INTO tasks(" + names + ") VALUES(" + ",".join("?" for _ in row) + ")", tuple(row.values()))
        self.write("docs/dispatch/tasks.jsonl", json.dumps(card) + "\n")
        return card["task_id"]

    def row(self, task_id):
        return self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()

    def snapshot(self):
        return {table: [tuple(row) for row in self.conn.execute("SELECT * FROM " + table)]
                for table in ("tasks", "worker_leases", "task_fencing", "builds", "build_request_ingestions", "events")}

    def worker_args(self):
        return ["--root", str(self.root), "--db", str(self.db), "build-intent-submit",
            "--task-id", self.task_id, "--run-id", "RUN-NEGATIVE", "--worker-id", "WORKER-NEGATIVE",
            "--lease-id", self.lease["lease_id"], "--lease-token", self.lease["lease_token"],
            "--request-id", self.request_id, "--build-kind", "LEAN_FILE", "--target", self.card["target"],
            "--reason", "private fixed regression request", "--expected-artifact", self.card["expected_artifact"]]

    def submit(self):
        before = self.snapshot()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            rc = worker.main(self.worker_args())
        self.assertEqual(rc, 0, output.getvalue())
        self.assertEqual(self.snapshot(), before)
        payload, actual_id, errors = worker.read_build_request_file(self.root, self.path)
        self.assertEqual(errors, [])
        self.assertEqual(actual_id, self.request_id)
        self.assertNotIn(self.lease["lease_token"], self.path.read_text())
        return payload

    def mutate(self):
        return service.mutate_negative_source(self.root, self.conn,
            package_path=self.prepared["package"]["path"], request_id=self.request_id)

    def test_exact_contract_still_requires_private_commit_and_current_source(self):
        row = self.row(self.task_id)
        self.assertTrue(stage.dispatch_allowed(self.stage, self.root, row))
        self.assertEqual(contracts.parse_task(self.card)["semantic_review"], "FIXED_NEGATIVE_NEVER_MATHEMATICAL_ACCEPTANCE")
        saved = (self.root / self.commit_receipt).read_bytes()
        (self.root / self.commit_receipt).unlink()
        self.assertFalse(stage.dispatch_allowed(self.stage, self.root, row))
        (self.root / self.commit_receipt).write_bytes(saved)
        changed = copy.deepcopy(self.card)
        changed["target"] = "FinitePGroups/Leaf.lean"
        self.assertFalse(contracts.build_scope(changed, changed["target"], "LEAN_FILE"))
        self.submit()
        self.mutate()
        self.assertFalse(stage.dispatch_allowed(self.stage, self.root, row))

    def test_real_worker_then_main_sha_refusal_archives_original_bytes_without_build(self):
        payload = self.submit()
        original = self.path.read_bytes()
        self.mutate()
        with patch.object(builds.perf_resources, "build_refusal", wraps=builds.perf_resources.build_refusal) as perf, \
             patch.object(builds, "enqueue_build_job", side_effect=AssertionError("no Build or GO on SHA drift")) as enqueue:
            results = builds.ingest_pending_build_requests(self.root, self.db, limit=1)
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual((result["status"], result["reason"], result["archive_status"]),
                         ("REFUSED", service.HASH_REASON, "ARCHIVED"))
        perf.assert_not_called()
        enqueue.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertEqual(service.queue.read_request_bytes(self.root, self.path), original)
        archived, actual_id, errors = worker.read_build_request_file(self.root, self.path)
        self.assertEqual((archived, actual_id, errors), (payload, self.request_id, []))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM build_request_ingestions").fetchone()[0], 0)
        receipt = service.qualify_negative_hash(self.root, self.conn,
            package_path=self.prepared["package"]["path"], request_id=self.request_id)
        self.assertTrue(receipt["hash_mismatch_paid"])
        self.assertFalse(receipt["all_four_classes_paid"])
        self.assertFalse(receipt["mathematical_acceptance"])
        self.assertEqual(service.inputs.root_reference(self.root, self.root / self.card["target"]), self.package["source"])
        self.assertEqual(service.qualify_negative_hash(self.root, self.conn,
            package_path=self.prepared["package"]["path"], request_id=self.request_id), receipt)

    def test_unchanged_source_reaches_original_stage_then_canonical_enqueue_boundary(self):
        self.submit()
        with patch.object(builds.perf_resources, "build_refusal", wraps=builds.perf_resources.build_refusal) as perf, \
             patch.object(builds, "enqueue_build_job", side_effect=EnqueueBoundaryReached("private stop before enqueue")) as enqueue:
            with self.assertRaisesRegex(EnqueueBoundaryReached, "private stop before enqueue"):
                builds.ingest_build_request_file(self.conn, self.root, self.path)
        perf.assert_called_once()
        enqueue.assert_called_once()
        kwargs = enqueue.call_args.kwargs
        self.assertEqual(kwargs["argv"], ["lake", "env", "lean", self.card["target"]])
        self.assertEqual(kwargs["source_fingerprint"], self.package["source"]["sha256"])
        self.assertEqual(kwargs["command_origin"], "MAIN_CANONICAL_BUILDER")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_unchanged_source_still_fails_real_stage_without_exact_commit(self):
        self.submit()
        (self.root / self.commit_receipt).unlink()
        with patch.object(builds, "enqueue_build_job", side_effect=AssertionError("stage must stay enforced")) as enqueue:
            result = builds.ingest_build_request_file(self.conn, self.root, self.path)
        self.assertEqual((result["status"], result["reason"]),
                         ("REFUSED", stage.PERF_UNPAID + ":MATHEMATICAL_BUILD_GATED"))
        enqueue.assert_not_called()

    def test_stale_lease_refuses_before_source_sha_even_after_owned_mutation(self):
        self.submit()
        self.mutate()
        self.conn.execute("UPDATE worker_leases SET state='INVALIDATED' WHERE lease_id=?", (self.lease["lease_id"],))
        with patch.object(builds, "source_fingerprint_for_intent", side_effect=AssertionError("lease must precede source")) as source:
            results = builds.ingest_pending_build_requests(self.root, self.db, limit=1)
        self.assertEqual((results[0]["status"], results[0]["reason"]),
                         ("REFUSED", "BUILD_REQUEST_OWNERSHIP_INVALID:STALE_LEASE_REFUSED"))
        source.assert_not_called()
        with self.assertRaisesRegex(ValueError, "REAL_SPECIFIC_BROKER_SHA_REFUSAL"):
            service.qualify_negative_hash(self.root, self.conn,
                package_path=self.prepared["package"]["path"], request_id=self.request_id)

    def test_only_three_worker_commands_and_no_supplied_command_persistence(self):
        choices = next(action.choices for action in worker.build_parser()._actions
                       if isinstance(action, argparse._SubParsersAction))
        self.assertEqual(set(choices), {"heartbeat-submit", "handoff-submit", "build-intent-submit"})
        args = worker.build_parser().parse_args(self.worker_args())
        args.forbidden_command = "lake build"
        before = self.snapshot()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(worker.cmd_build_request_submit(args), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.path.exists())


@unittest.skipUnless(os.name == "nt", "actual retained Windows file handles required")
class MainResultAttributionTests(unittest.TestCase):
    def test_actual_finalizer_records_main_and_preserves_legacy_empty_agent_event(self):
        fixture = terminal_tests.TerminalSettlementTransactionTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with contextlib.closing(fixture.connection()) as conn:
            old_id = store.emit_event(conn, "PROGRESS", build_id=fixture.job["build_id"],
                payload={"kind": "PRIVATE_LEGACY_EMPTY_AGENT_FIXTURE", "native_execution": False})
            old = dict(conn.execute("SELECT * FROM events WHERE event_id=?", (old_id,)).fetchone())
        self.assertEqual(old["agent"], "")
        with fixture.prepare() as prepared:
            self.assertTrue(prepared.evidence_current and prepared.guard_current)
            fixture.settle(prepared)
        with contextlib.closing(fixture.connection()) as conn:
            passed = dict(conn.execute("SELECT * FROM events WHERE event_type='BUILD_PASS' AND build_id=?",
                (fixture.job["build_id"],)).fetchone())
            retained = dict(conn.execute("SELECT * FROM events WHERE event_id=?", (old_id,)).fetchone())
        self.assertEqual(passed["agent"], "main")
        self.assertEqual((passed["task_id"], passed["run_id"]), ("TASK-TERMINAL", "RUN-TERMINAL"))
        self.assertEqual(json.loads(passed["payload"])["kind"], "BUILD_RESULT")
        self.assertEqual(retained, old)
        self.assertEqual((fixture.row()["state"], fixture.row()["tokens"]), ("DONE", 0))


if __name__ == "__main__":
    unittest.main()
