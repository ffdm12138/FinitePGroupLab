"""Isolated Main/worker phase checks and real Windows process contention. No Lean is started."""
import transaction_validation
from contextlib import closing, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import arch7_acceptance
import build_resources
import builds
import lean_resource_lock as lock
import performance_resource_scheduling_r122 as schedule
import stage_policy
from store import connect
from test_stage_policy import StageFixture
import transactions


def seed_native(conn, bid, state, tid, tokens=0):
    conn.execute("INSERT INTO builds(build_id,class,state,task_id,run_id,tokens,command_origin,provenance_status,"
                 "build_kind,validated_target,source_fingerprint,command_template_version,cost,target_key,cmd,created_at) "
                 "VALUES(?,'B1',?,?,'RUN-OLD',?,'MAIN_CANONICAL_BUILDER','MAIN_STRUCTURED_VALIDATED',"
                 "'LEAN_FILE','FinitePGroups/Small.lean','fixture-source','BUILD_INTENT_V1',1,'small',?,?)",
                 (bid,state,tid,tokens,json.dumps(["lake","env","lean","FinitePGroups/Small.lean"]),builds.now_iso()))


class BuildAdmissionTests(StageFixture):
    def setUp(self):
        super().setUp()
        prior = patch.object(arch7_acceptance, "validated_stage_authority", return_value={"event_id": 57611})
        prior.start()
        self.addCleanup(prior.stop)
        self.tid = self.add(self.card("TASK-FRONTIER-R122-P02-OLD-MATH", lane="verification",
                                     cls="INTEGRATION", build_class="B1",
                                     write_set=["FinitePGroups/Small.lean"]))
        self.conn.execute("UPDATE tasks SET state='RUNNING', owner_run_id='RUN-OLD' WHERE task_id=?", (self.tid,))
        self.write("FinitePGroups/Small.lean", "-- isolated request target\n")
        self.write("docs/registry/base_certificates.jsonl", "")
        self.write("docs/registry/base_contracts.json", {"assets": []})

    def test_main_request_queue_and_executable_drain_refuse_old_live_mathematics(self):
        with patch.object(builds, "main_source_fingerprint", side_effect=AssertionError("unexpected hash")):
            rc, out = self.command(["build-request", "--actor", "main", "--task", self.tid,
                                     "--run-id", "RUN-OLD", "--build-kind", "LEAN_FILE",
                                     "--target", "FinitePGroups/Small.lean"])
        self.assertNotEqual(rc, 0, out)
        self.assertIn("MATHEMATICAL_BUILD_GATED", out)
        with self.assertRaisesRegex(ValueError, "MATHEMATICAL_BUILD_GATED"):
            builds.enqueue_build_job(self.conn, root=self.root, cls="B1", task_id=self.tid,
                                     argv=["lake", "env", "lean", "FinitePGroups/Small.lean"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)
        seed_native(self.conn,"B-OLD","QUEUED",self.tid)
        row = self.conn.execute("SELECT * FROM builds WHERE build_id='B-OLD'").fetchone()
        self.assertIn("MATHEMATICAL_BUILD_GATED", builds.build_job_execution_command(self.conn,self.root,row)[1])
        with patch.object(builds, "popen_drain_job", side_effect=AssertionError("no native work")):
            rc, out = self.command(["build-drain", "--actor", "main", "--dry-run"])
        self.assertEqual(rc, 0, out)
        self.assertIn("MATHEMATICAL_BUILD_GATED", out)
        self.assertEqual(self.conn.execute("SELECT SUM(tokens) FROM builds").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE event_type='BUILD_GRANTED'").fetchone()[0],0)

    def test_worker_ingestion_after_valid_lease_and_scope_still_refuses(self):
        from test_r6_broker_integrity import BrokerIntegrityTests
        holder = BrokerIntegrityTests("runTest")
        holder.setUp()
        self.addCleanup(holder.doCleanups)
        for rel in (stage_policy.CONTRACT, stage_policy.REQUIREMENTS):
            path = holder.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("REQ-FPG-034", encoding="utf-8")
        receipt = holder.worker_request()
        self.assertEqual(receipt["status"], "REFUSED", receipt)
        self.assertIn("MATHEMATICAL_BUILD_GATED", receipt["reason"])
        self.assertEqual(holder.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_verified_maintenance_keeps_its_native_scope_only(self):
        import tasks
        tid = sorted(stage_policy.LEGACY_PERF)[0]
        txid = "TX-" + tid.split("-", 3)[3] + "-01"
        card = self.card(tid, lane="verification", cls="INTEGRATION", build_class="B1",
                         write_set=["FinitePGroups/Small.lean"])
        base = ["transaction", "--actor","main"]
        # Reproduce the historical authorization before the performance subgate existed.
        with patch.object(stage_policy, "_performance_gate", return_value="PERF_ACCEPTED"):
            argv = ["create", "--transaction-id",txid,"--task-id",tid,
                    "--operations",json.dumps(self.tx(card)["operations"]),
                    "--expected-writes",json.dumps(["docs/dispatch/tasks.jsonl"])]
            rc, out = self.command(base + argv)
            self.assertEqual(rc,0,out)
            for action in ("validate","apply"):
                rc, out = self.command(base + [action,"--transaction-id",txid])
                self.assertEqual(rc,0,out)
        tasks.sync_jsonl(self.conn,self.root/"docs/dispatch/tasks.jsonl")
        self.assertEqual(schedule.build_refusal(self.conn,self.root,tid),"")
        current = self.row(tid)
        self.assertTrue(builds.main_task_scope(self.root,current,"FinitePGroups/Small.lean","LEAN_FILE"))
        self.assertFalse(builds.main_task_scope(self.root,current,"FinitePGroups/Unrelated.lean","LEAN_FILE"))
        self.conn.execute("UPDATE tasks SET target='changed signed subject' WHERE task_id=?", (tid,))
        self.assertIn("MATHEMATICAL_BUILD_GATED", schedule.build_refusal(self.conn,self.root,tid))

    def test_existing_running_job_retains_original_reaper_qualification(self):
        # The actual integrity and reaper suites cover original native receipts.
        # The new scheduling veto is for requests and prospective grants only.
        seed_native(self.conn,"B-RUN","RUNNING",self.tid,tokens=1)
        row = self.conn.execute("SELECT * FROM builds WHERE build_id='B-RUN'").fetchone()
        with patch.object(schedule, "build_refusal", side_effect=AssertionError("no retroactive veto")), \
             patch.object(builds, "_execution_guard_intent_policy", return_value=(None,"existing qualification")):
            self.assertEqual(builds.build_job_execution_command(self.conn,self.root,row), (None,"existing qualification"))


def hold_l4(root):
    with closing(sqlite3.connect((root / ".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)) as conn:
        with schedule.heavy_l4(root, conn) as check:
            check()
            marker = root / "owned.tmp"
            marker.write_text(str(os.getpid()), encoding="ascii")
            marker.replace(root / "owned.pid")
            if sys.stdin.readline().strip() == "crash":
                os._exit(73)


@unittest.skipUnless(os.name == "nt", "native Windows host mutex")
class HostSchedulingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.conn = connect(self.db, self.root)
        self.addCleanup(self.conn.close)
        self.path = self.root / "tools/coordinator/.lean_resource.lock"
        self.path.parent.mkdir(parents=True)

    def holder(self):
        p = subprocess.Popen([sys.executable,"-B","-X","utf8",str(Path(__file__).resolve()),"--hold-l4",str(self.root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            **build_resources.hidden_process_options())
        def cleanup():
            if p.poll() is None:
                p.communicate(input="release\n", timeout=8)
        self.addCleanup(cleanup)
        ready = self.root / "owned.pid"
        deadline = time.monotonic()+8
        while not ready.exists() and p.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if not ready.exists():
            self.fail(str(p.communicate(input="release\n", timeout=5)))
        self.assertEqual(int(ready.read_text("ascii")), p.pid)
        return p

    def test_actual_other_process_declines_build_l4_and_releases_on_abnormal_exit(self):
        p = self.holder()
        tick = time.monotonic()
        self.assertIsNone(lock.acquire(self.path, "BUILD:fixture:B2"))
        with self.assertRaisesRegex(schedule.ResourceDeferred, "HOST_BUSY"), schedule.heavy_l4(self.root, self.conn):
            self.fail("contender acquired L4")
        self.assertLess(time.monotonic()-tick, 1.5)
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("ROLLBACK")
        self.assertFalse(self.path.exists())
        p.communicate(input="crash\n", timeout=8)
        self.assertEqual(p.returncode, 73)
        receipt = lock.acquire(self.path, "BUILD:fixture:B2")
        self.assertIsNotNone(receipt)
        self.addCleanup(lock.release, self.path, receipt)
        with self.assertRaisesRegex(schedule.ResourceDeferred, "EXISTING_LEAN_LOCK"), schedule.heavy_l4(self.root,self.conn):
            self.fail("L4 overlapped native work")
        self.assertEqual(self.path.read_bytes(), b"BUILD:fixture:B2")
        self.assertTrue(lock.release(self.path, receipt))
        with schedule.heavy_l4(self.root,self.conn) as check:
            check()

    def test_paid_scan_refuses_nested_grants_until_provider_releases(self):
        with schedule.heavy_verification(self.root, self.conn, operation="PAID_SCAN") as check:
            check()
            self.assertIsNone(lock.acquire(self.path, "BUILD:fixture:B1"))
            self.assertEqual(schedule.build_refusal(self.conn,self.root,"fixture"),
                             "HEAVY_VERIFICATION_RELEASE_REQUIRED_BEFORE_BUILD")
            for kind in ("L4", "PAID_SCAN"):
                with self.assertRaisesRegex(schedule.ResourceDeferred,"NESTED_HEAVY_VERIFICATION"):
                    with schedule.heavy_verification(self.root, self.conn, operation=kind):
                        self.fail("nested borrower")
            self.assertFalse(self.path.exists())
        grant = lock.acquire(self.path,"BUILD:fixture:B1")
        self.assertIsNotNone(grant)
        try:
            with self.assertRaisesRegex(schedule.ResourceDeferred, "PAID_SCAN_RESOURCE_DEFERRED:EXISTING_LEAN_LOCK"):
                with schedule.heavy_verification(self.root, self.conn, operation="PAID_SCAN"):
                    self.fail("borrowed an existing build's private slot")
        finally:
            self.assertTrue(lock.release(self.path,grant))
        with schedule.heavy_verification(self.root,self.conn,operation="PAID_SCAN") as check:
            check()

    def test_unsettled_build_without_path_and_low_memory_are_preserved(self):
        seed_native(self.conn,"B-PROTECTED","RUNNING","TASK-NATIVE",tokens=1)
        with self.assertRaisesRegex(schedule.ResourceDeferred, "UNSETTLED_BUILD"), schedule.heavy_l4(self.root,self.conn):
            self.fail("lost native owner")
        self.assertEqual(tuple(self.conn.execute("SELECT state,tokens FROM builds").fetchone()), ("RUNNING",1))
        watch = schedule._MemoryWatch(self.root)
        healthy = watch.native.host(self.root)
        low = dict(healthy, physical_available_bytes=watch.budget["RESERVE_PHYSICAL_BYTES"]-1)
        with patch.object(watch.native, "host", side_effect=[low,healthy]) as probe:
            for _ in range(2):
                with self.assertRaisesRegex(schedule.ResourceDeferred,"PHYSICAL_RESERVE"):
                    watch.check()
            self.assertEqual(probe.call_count,1)

    def test_all_heavy_transaction_entries_defer_but_receipt_and_cheap_stale_rejection_work(self):
        p = self.holder()
        txid = "TX-CONTENTION-FIXTURE"
        path = self.root / "work/transactions" / (txid + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        ops = [{"op":"ACCEPT_BASE_ASSET","record":{"asset_id":"fixture"}}]
        payload = {"transaction_id":txid,"task_id":"fixture","actor":"main","state":"VALIDATED",
                   "operations":ops,"preconditions":[],"postconditions":[],"expected_writes":["docs/registry/base_certificates.jsonl"]}
        path.write_text(json.dumps(payload),encoding="utf-8")
        before = path.read_bytes()
        def run(action):
            args = SimpleNamespace(root=str(self.root), db=str(self.db),transaction_action=action,actor="main",
                _control_plane="main",transaction_id=txid,task_id="fixture",handoff="",
                operations=json.dumps(ops),operations_file="",expected_writes=json.dumps(payload["expected_writes"]),
                preconditions="[]",postconditions="[]",note="fixture")
            out=io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                rc=transactions.cmd_transaction(args)
            return rc,out.getvalue()
        with patch.object(transaction_validation,"transaction_validate_record",side_effect=AssertionError("unexpected heavy scan")):
            for action in ("create","validate","apply"):
                rc,out=run(action)
                self.assertNotEqual(rc,0,out)
                self.assertIn("HOST_BUSY",out)
                self.assertEqual(path.read_bytes(),before)
            self.assertEqual(run("receipt")[0],0)
            payload["preconditions"]=["PATH_EXISTS:work/missing"]
            path.write_text(json.dumps(payload),encoding="utf-8")
            rc,out=run("apply")
            self.assertNotEqual(rc,0)
            self.assertIn("PRECONDITION",out)
            self.assertNotIn("HOST_BUSY",out)
        p.communicate(input="release\n",timeout=8)
        self.assertEqual(p.returncode,0)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    if sys.argv[1:2] == ["--hold-l4"]:
        hold_l4(Path(sys.argv[2]))
    else:
        unittest.main()
