"""Bounded real Main/Worker/validator exercises in an isolated SQLite root. No native drain."""
from argparse import Namespace
from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

import builds
import build_records
import fresh_full_tree
import generation_recovery
import stage_policy
import worker_protocol
import test_p02_science_r128 as science_fixture


class ExactBrokerTests(unittest.TestCase):
    def setUp(self):
        # Synthetic Git identity only; keep the actual target-key and broker path.
        head = patch.object(build_records, "git_head_or_fingerprint", return_value="f" * 40)
        head.start()
        self.addCleanup(head.stop)
        f = self.f = science_fixture.ScienceAdmissionTests("runTest")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.tid = f.tid.replace("RESEARCH","LEAN-LEAF")
        f.txid = f.txid.replace("RESEARCH","LEAN-LEAF")
        leaf = self.leaf = "FinitePGroups/FrontierR4/Fixture.lean"
        self.other = "FinitePGroups/FrontierR4/ReadOnlyParent.lean"
        f.card_data.update(task_id=f.tid,target=leaf,build_class="B1",
            write_set=[f.dir,"work/resume/"+f.tid+".md",leaf,leaf[:-5]+".proof.md"],
            read_set=[*f.card_data["read_set"],self.other])
        f.write(leaf,"theorem fixture_true : True := True.intro\n")
        f.write(self.other,"theorem parent_true : True := True.intro\n")
        f.write("docs/registry/base_contracts.json",{"assets":[]})
        f.write("docs/registry/base_certificates.jsonl","")
        self.row = f.commit()
        f.thunder()
        self.run, self.worker = "RUN-SCOPE", "fixture-child"
        rc,out = f.command(["claim","--actor","main","--task",f.tid,"--run-id",self.run,
                            "--agent",self.worker,"--owner-role","CHILD_WORKER"])
        self.assertEqual(rc,0)
        issued = dict(line.split("=",1) for line in out.splitlines() if "=" in line)
        self.lease,self.token = issued["LEASE_ID"],issued["LEASE_TOKEN"]
        rc,out = f.command(["start","--actor","main",f.tid,"--run-id",self.run])
        self.assertEqual(rc,0,out)
        self.row = f.row(f.tid)

    def main_request(self):
        rc,out = self.f.command(["build-request","--actor","main","--task",self.f.tid,
                  "--run-id", self.run, "--build-kind","LEAN_FILE","--target",self.leaf])
        self.assertEqual(rc,0,out)
        row = self.f.conn.execute("select * from builds where task_id=?",(self.f.tid,)).fetchone()
        self.assertIsNotNone(row,out)
        return row

    def test_real_main_request_returned_command_at_pregrant_no_lake_started(self):
        row = self.main_request()
        command,reason = builds.build_job_execution_command(self.f.conn,self.f.root,row)
        self.assertEqual(reason,"")
        self.assertEqual(command, builds.build_policy("LEAN_FILE",self.leaf)["command"])
        self.assertEqual(row["tokens"],0)
        owner = self.f.conn.execute("select payload from events where build_id=? and event_type='BUILD_REQUEST'",
                                    (row["build_id"],)).fetchone()
        self.assertEqual(json.loads(owner[0])["r128_owner"]["run_id"],self.run)

    def test_worker_main_and_compound_read_scope_cannot_expand_authority(self):
        for kind,target in [("LEAN_FILE",self.other),("LEAN_FILE",self.f.dir+"Generated.lean"),
                            (builds.REPLAY_KIND,self.leaf),(fresh_full_tree.TREE_KIND,fresh_full_tree.TREE_TARGET),
                            (generation_recovery.RECOVERY_KIND,self.leaf),("LAKE_PROJECT_CHECK",""),
                            ("LEAN_FRESH_ARTIFACT",self.leaf)]:
            with self.subTest(kind=kind,target=target):
                self.assertFalse(worker_protocol.task_scope_allows_build(self.row,target,kind))
                self.assertFalse(builds.main_task_scope(self.f.root,self.row,target,kind))
        self.assertTrue(worker_protocol.task_scope_allows_build(self.row,self.leaf,"LEAN_FILE"))
        rc,out = self.f.command(["build-request","--actor","main","--task",self.f.tid,
            "--run-id",self.run,"--build-kind","LEAN_FILE","--target",self.other])
        self.assertNotEqual(rc,0,out)
        self.assertIn("SCOPE",out)
        self.assertEqual(self.f.conn.execute("select count(*) from builds").fetchone()[0],0)

    def test_real_leased_worker_submission_ingestion_and_pregrant(self):
        f = self.f
        args = Namespace(root=str(f.root),db=str(f.db),task_id=f.tid,run_id=self.run,
                         worker_id=self.worker,lease_id=self.lease,lease_token=self.token,
                         request_id="BR-R128-WORKER-SCOPE",build_kind="LEAN_FILE",target=self.other)
        with redirect_stdout(io.StringIO()) as out:
            self.assertNotEqual(worker_protocol.cmd_build_request_submit(args),0)
        self.assertIn("TASK_SCOPE_FORBIDDEN",out.getvalue())
        args.target = self.leaf
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(worker_protocol.cmd_build_request_submit(args),0,out.getvalue())
        path = worker_protocol.build_request_inbox(f.root)/(args.request_id+".json")
        receipt = builds.ingest_build_request_file(f.conn,f.root,path)
        self.assertEqual(receipt["status"],"INGESTED",receipt)
        row = f.conn.execute("SELECT * FROM builds WHERE build_id=?",(receipt["build_id"],)).fetchone()
        cmd,reason = builds.build_job_execution_command(f.conn,f.root,row)
        self.assertEqual(reason,"")
        self.assertEqual(cmd,builds.build_policy("LEAN_FILE",self.leaf)["command"])
        self.assertEqual(row["tokens"],0)

    def test_enqueue_rejects_altered_arguments_before_fingerprint_or_reuse(self):
        base = dict(root=self.f.root,task_id=self.f.tid,run_id=self.run,cls="B1",resource_class="B1",
            build_kind="LEAN_FILE",target=self.leaf,validated_target=self.leaf,
            argv=builds.build_policy("LEAN_FILE",self.leaf)["command"],
            command_template_version=builds.BUILD_COMMAND_TEMPLATE_VERSION,provenance_status="MAIN_STRUCTURED_VALIDATED")
        with patch.object(builds,"content_fingerprint_for_build",side_effect=AssertionError("reached reuse boundary")):
            for changes in [dict(target=self.other),dict(validated_target=self.other),
                            dict(argv=["lake","build"]),dict(cls="B2"),dict(resource_class="B3"),
                            dict(command_template_version=""),dict(run_id="stale"),dict(worker_id="unbound")]:
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    builds.enqueue_build_job(self.f.conn,**dict(base,**changes))

    def test_queued_row_bound_to_original_lease_attempt_after_rollover(self):
        row = self.main_request()
        db = self.f.conn
        db.execute("UPDATE worker_leases SET attempt_id='ATTEMPT-NEXT',fencing_generation=1 WHERE task_id=?",
                   (self.f.tid,))
        db.execute("INSERT OR REPLACE INTO task_fencing(task_id,current_attempt_id,fencing_generation,updated_at) "
                   "VALUES(?,?,?,?)",(self.f.tid,"ATTEMPT-NEXT",1,builds.now_iso()))
        command,reason = builds.build_job_execution_command(db,self.f.root,row)
        self.assertIsNone(command)
        self.assertIn("R128_ORIGINAL_BUILD_OWNER_CHANGED",reason)

    def test_after_queue_route_source_drift_fails_at_drain(self):
        row = self.main_request()
        self.f.source.write_text("changed",encoding="utf8")
        command,reason = builds.build_job_execution_command(self.f.conn,self.f.root,row)
        self.assertIsNone(command)
        self.assertIn("MATHEMATICAL_BUILD_GATED",reason)
