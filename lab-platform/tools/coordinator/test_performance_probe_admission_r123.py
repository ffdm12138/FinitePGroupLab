"""Bounded import observation admission. Fixtures run Python only and launch no builds."""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import mmap
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import build_runner
import builds
import build_records
import performance_resource_scheduling_r122 as schedule
import stage_policy as sp
import tasks
import worker_protocol as worker
from test_performance_resource_scheduling_r122 import seed_native
from test_stage_policy import StageFixture


HERE = Path(__file__).resolve().parent
SAMPLES = HERE.parent if (HERE.parent / "small/observe_import_regions.lean").is_file() else (
    HERE.parents[1] / "work/session/R12-20261119/r123-bounded-import-witness")
TARGET = "work/session/r123/isolated/small/observe_import_regions.lean"
TID = "TASK-FRONTIER-20261122-R122-P02-R123-B1-IMPORT-LOCAL"
RUN = "RUN-PROBE-FIXTURE"


def ref(relative, data):
    return {"path": relative, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class ProbeAdmissionTests(StageFixture):
    def setUp(self):
        super().setUp()
        prior = patch.object(sp, "validated_stage_authority", return_value={"event_id": 57611})
        prior.start()
        self.addCleanup(prior.stop)
        self.program = (SAMPLES / "small/observe_import_regions.lean").read_bytes()
        match = sp.PROBE_WORDS.search(self.program)
        self.bid, self.subject = (match[i].decode("ascii") for i in (1, 2))
        self.prefix = ".coord/build_exit/" + self.bid + ".module."
        self.target = self.bytes(TARGET, self.program)
        self.subject_bytes = b"import Init\n"
        self.bytes(self.subject, self.subject_bytes)
        self.setup_bytes = b'{"external_fixture":true}'
        self.bytes(self.prefix + "setup.json", self.setup_bytes)
        self.before = {
            "source": ref(self.subject, self.subject_bytes),
            "setup_snapshot": ref(self.prefix + "setup.json", self.setup_bytes),
            "artifact_map": {"files": 12, "bytes": 1000},
        }
        seed_native(self.conn, self.bid, "DONE", "TASK-ORIGINAL-TEST")
        self.conn.execute("UPDATE builds SET build_kind='LEAN_FRESH_ARTIFACT', validated_target=?, exit_code=0 "
                          "WHERE build_id=?", (self.subject, self.bid))
        self.save_before()
        self.write("docs/registry/base_certificates.jsonl", "")
        self.write("docs/registry/base_contracts.json", {"assets": []})
        parent = TARGET.rsplit("/", 1)[0] + "/"
        self.record = self.card(
            TID, lane="verification", cls="INTEGRATION", build_class="B1", target=TARGET,
            value_ref=sp.PERF_PLAN, route_key=sp.PROBE_ROUTE + hashlib.sha256(self.program).hexdigest(),
            expected_artifact=parent + "result.json", read_set=["FinitePGroups/"],
            write_set=[parent, "work/resume/" + TID + ".md"])

    def bytes(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def save_before(self):
        raw = json.dumps(self.before).encode("utf-8")
        relative = self.prefix + "before.json"
        self.bytes(relative, raw)
        payload = {"actual_process_kind": "ORIGINAL_NATIVE_LEAN_HEAD", "actual_process_exit_code": 0,
                   "resource_lock_released": True, "strict_inputs_current": True,
                   "ordinary_module_artifact_observation": {"current": True,
                       "origin_observation": "NEW_NATIVE_LEAF_OUTPUT", "before": ref(relative, raw)}}
        self.conn.execute("DELETE FROM events WHERE build_id=?", (self.bid,))
        self.conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,payload) "
                          "VALUES('2026-11-22T00:00:00Z','BUILD_PASS','TASK-ORIGINAL-TEST','RUN-OLD',?,?)",
                          (self.bid, json.dumps(payload)))
        self.conn.commit()

    def commit_card(self):
        txid = "TX-" + TID.split("-", 3)[3] + "-01"
        base = ["transaction", "--actor", "main"]
        rc, out = self.command(base + ["create", "--transaction-id", txid, "--task-id", TID,
                                      "--operations", json.dumps(self.tx(self.record)["operations"]),
                                      "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"])])
        self.assertEqual(rc, 0, out)
        for action in ("validate", "apply"):
            rc, out = self.command(base + [action, "--transaction-id", txid])
            self.assertEqual(rc, 0, out)
        tasks.sync_jsonl(self.conn, self.root / "docs/dispatch/tasks.jsonl")
        self.assertTrue(sp._committed_maintenance(self.root, self.row(TID)))

    def test_proposal_signed_transaction_and_mathematical_scope(self):
        state = sp.current_stage(self.conn, self.root)
        self.assertTrue(sp.dispatch_allowed(state, self.root, self.record, proposing=True))
        self.assertFalse(sp.dispatch_allowed(state, self.root, self.record))
        self.commit_card()
        current = self.row(TID)
        self.assertEqual(schedule.build_refusal(self.conn, self.root, TID), "")
        self.assertTrue(builds.main_task_scope(self.root, current, TARGET, "LEAN_FILE"))
        for target, kind in ((self.subject, "LEAN_FILE"), (TARGET, "LEAN_FRESH_ARTIFACT"),
                             (TARGET, "LAKE_MODULE"), ("", "LAKE_PROJECT_CHECK"),
                             (TARGET.replace("/small/", "/consumer/"), "LEAN_FILE")):
            with self.subTest(target=target, kind=kind):
                self.assertFalse(worker.task_scope_allows_build(current, target, kind))
        self.assertFalse(worker.task_scope_allows_build(dict(current, task_id="TASK-OTHER"), TARGET, "LEAN_FILE"))
        self.conn.execute("UPDATE tasks SET route_key=? WHERE task_id=?", (sp.PROBE_ROUTE + "0"*64, TID))
        self.assertTrue(schedule.build_refusal(self.conn, self.root, TID))

    def test_main_request_and_drain_use_signed_task_scope(self):
        self.commit_card()
        self.claim_child(TID, run=RUN, worker="/root/probe-fixture")
        rc, out = self.command(["start", TID, "--actor", "main", "--run-id", RUN])
        self.assertEqual(rc, 0, out)
        base = ["build-request", "--actor", "main", "--task", TID, "--run-id", RUN, "--build-kind", "LEAN_FILE"]
        rc, out = self.command(base + ["--target", self.subject])
        self.assertNotEqual(rc, 0, out)
        self.assertIn("TASK_SCOPE_FORBIDDEN", out)
        rc, out = self.command(base + ["--target", TARGET])
        self.assertEqual(rc, 0, out)
        job = self.conn.execute("SELECT * FROM builds WHERE task_id=?", (TID,)).fetchone()
        self.assertIsNotNone(job)
        self.assertEqual(job["state"], "QUEUED")
        expected = ["lake", "env", "lean", TARGET]
        self.assertEqual(builds.build_job_execution_command(self.conn, self.root, job), (expected, ""))
        self.assertEqual(json.loads(job["cmd"]), expected)
        self.target.write_bytes(self.program + b" ")
        command, reason = builds.build_job_execution_command(self.conn, self.root, job)
        self.assertIsNone(command)
        self.assertIn("GATED", reason)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE event_type='BUILD_GRANTED'").fetchone()[0], 0)

    def test_worker_ingestion_rechecks_actual_scope(self):
        self.commit_card()
        self.claim_child(TID, run=RUN, worker="/root/probe-fixture")
        lease = self.conn.execute("SELECT * FROM worker_leases WHERE run_id=?", (RUN,)).fetchone()
        payload = {"request_sha256": "0"*64, "task_id": TID, "run_id": RUN, "worker_id": lease["worker_id"],
                   "lease_id": lease["lease_id"], "build_kind": "LEAN_FILE", "target": self.subject,
                   "source_fingerprint": hashlib.sha256(self.program).hexdigest()}
        receipt = {**payload, "lease_token_sha256": lease["lease_token_sha256"]}
        path = self.root/"work/inbox/BR-IMPORT-TEST.json"
        # The R6 schema and receipt reader are independently tested. This boundary exercises
        # the production ownership, scope, stage, enqueue and canonical-command functions.
        with patch.object(build_records, "read_build_request_file", return_value=(payload, "BR-IMPORT-TEST", [])), \
             patch.object(build_records, "_read_json_object", return_value=receipt):
            refused = builds.ingest_build_request_file(self.conn, self.root, path)
            self.assertEqual(refused["reason"], "BUILD_REQUEST_OWNERSHIP_INVALID:TASK_SCOPE_FORBIDDEN")
            payload["target"] = TARGET
            accepted = builds.ingest_build_request_file(self.conn, self.root, path)
            self.assertIn(accepted["status"], {"ENQUEUED", "ACCEPTED", "INGESTED"}, accepted)
            row = self.conn.execute("SELECT * FROM builds WHERE task_id=?", (TID,)).fetchone()
            self.assertEqual(row["validated_target"], TARGET)
            self.assertEqual(row["provenance_status"], "LEASE_AND_SCOPE_VALIDATED")

    def test_signed_arbitrary_program_and_scope_expansion_refused(self):
        for case, value in (
            ("build_class", "B2"), ("target", TARGET.replace("/isolated/", "/main/")),
            ("expected_artifact", "FinitePGroups/Observation.lean"),
            ("write_set", self.record["write_set"] + ["FinitePGroups/"])):
            with self.subTest(case=case):
                self.assertFalse(sp.import_probe_card(dict(self.record, **{case: value})))
        mutated = self.program + b"\n-- signed change outside reviewed template\n"
        self.target.write_bytes(mutated)
        with self.assertRaisesRegex(sp.StagePolicyError, "SIGNED_CONTENT_MISMATCH"):
            sp.probe_inputs(self.root, self.record, self.conn)
        changed = dict(self.record, route_key=sp.PROBE_ROUTE + hashlib.sha256(mutated).hexdigest())
        with self.assertRaisesRegex(sp.StagePolicyError, "UNREVIEWED_PROGRAM"):
            sp.probe_inputs(self.root, changed, self.conn)

    def test_signed_original_and_size_bounds(self):
        expected = sp.probe_inputs(self.root, self.record, self.conn)
        self.assertEqual([r["path"] for r in expected],
                         [TARGET, self.prefix+"before.json", self.subject, self.prefix+"setup.json"])
        for path, original in ((self.subject, self.subject_bytes), (self.prefix+"setup.json", self.setup_bytes)):
            with self.subTest(path=path):
                self.bytes(path, b"x" * len(original))
                self.assertFalse(sp._probe_current(self.root, self.record))
                self.bytes(path, original)
        self.before["artifact_map"]["files"] = 20001
        self.save_before()
        with self.assertRaisesRegex(sp.StagePolicyError, "MAP_BUDGET"):
            sp.probe_inputs(self.root, self.record, self.conn)
        self.before["artifact_map"] = {"files": 3, "bytes": (4 << 30) + 1}
        self.save_before()
        with self.assertRaisesRegex(sp.StagePolicyError, "MAP_BUDGET"):
            sp.probe_inputs(self.root, self.record, self.conn)
        self.conn.execute("UPDATE builds SET exit_code=1 WHERE build_id=?", (self.bid,))
        with self.assertRaisesRegex(sp.StagePolicyError, "ORIGINAL_BUILD_MISMATCH"):
            sp.probe_inputs(self.root, self.record, self.conn)

    @unittest.skipUnless(os.name == "nt", "original Windows NTFS guards")
    def test_runner_holds_real_windows_handles_checks_lease_and_fences(self):
        self.commit_card()
        self.claim_child(TID, run=RUN, worker="/root/probe-fixture")
        lease = self.conn.execute("SELECT lease_id FROM worker_leases WHERE run_id=?", (RUN,)).fetchone()[0]
        job = {"task_id": TID, "run_id": RUN, "validated_target": TARGET, "build_kind": "LEAN_FILE",
               "class": "B1", "source_fingerprint": hashlib.sha256(self.program).hexdigest(),
               "provenance_status": "MAIN_STRUCTURED_VALIDATED", "worker_id": "", "lease_id": ""}
        with build_runner._guard_import_probe(self.root, job):
            for path in (self.target, self.root / self.subject, self.root / (self.prefix+"setup.json")):
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.open("r+b").close()
        with ExitStack() as resources:
            stream = resources.enter_context(self.target.open("r+b"))
            resources.enter_context(mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE))
            stream.close()
            with self.assertRaises(OSError), build_runner._guard_import_probe(self.root, job):
                self.fail("native runner entered with a writable mapping")
        with self.assertRaisesRegex(ValueError, "FINGERPRINT"), build_runner._guard_import_probe(
                self.root, dict(job, source_fingerprint="0"*64)):
            pass
        with self.assertRaisesRegex(ValueError, "LEASE_AND_FENCE"), build_runner._guard_import_probe(
                self.root, dict(job, provenance_status="LEASE_AND_SCOPE_VALIDATED", lease_id="other")):
            pass
        with build_runner._guard_import_probe(self.root, dict(job, provenance_status="LEASE_AND_SCOPE_VALIDATED",
                                                              lease_id=lease, worker_id="/root/probe-fixture")):
            pass
        self.conn.execute("UPDATE worker_leases SET fencing_generation=1 WHERE lease_id=?", (lease,))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LEASE_AND_FENCE"), build_runner._guard_import_probe(self.root, job):
            pass
        self.conn.execute("UPDATE worker_leases SET fencing_generation=0, expires_at='2000-01-01T00:00:00Z' "
                          "WHERE lease_id=?", (lease,))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LEASE_AND_FENCE"), build_runner._guard_import_probe(self.root, job):
            pass


if __name__ == "__main__":
    unittest.main()
