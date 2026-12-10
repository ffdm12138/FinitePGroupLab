"""Exercise the native grant boundary with an isolated transaction and real bound files."""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import native_grant_evidence as grant_owner
import native_subject_registry as subject_registry
import native_task_evidence as task_evidence
import builds
import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as native


class OriginalAtomicClaim(unittest.TestCase):
    def setUp(self):
        self.ctx = ExitStack()
        self.addCleanup(self.ctx.close)
        self.root = Path(self.ctx.enter_context(tempfile.TemporaryDirectory())).resolve()
        db = self.db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
          CREATE TABLE events(event_id INTEGER PRIMARY KEY, event_type,task_id,run_id,agent,ts,build_id,payload);
          CREATE TABLE worker_leases(task_id,run_id,worker_id,attempt_id,fencing_generation,issued_at,
                                    last_heartbeat,expires_at,state,invalidated_at,lease_id);
          CREATE TABLE tasks(task_id,state,owner_run_id,owner_role,claimed_at,lane,target);
          CREATE TABLE meta(key PRIMARY KEY,value);
          CREATE TABLE spawn_outbox(task_id,outbox_id,role,state,attempt_id,host_actor_id,
                                   slot_id,created_at,acked_at,ack_error);
          CREATE TABLE agent_slots(slot_id,state,holder,role,task_id,claimed_at);
          CREATE TABLE task_fencing(task_id,fencing_generation,current_attempt_id,updated_at);
          CREATE TABLE builds(build_id,task_id,run_id,build_kind,validated_target,state,exit_code);
        """)
        self.base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
        self.task = task = "TASK-FRONTIER-20261119-R12-P02-TEST"
        self.run = run = "RUN-R12-P02-TEST-01"
        self.actor = "fixture-worker"
        self.bid = "B-20261121T041231Z-2e7bb906"
        self.module = "FinitePGroups.FrontierR4.PGroupOriginalBinaryIntegratedSquare"
        target = self.module.replace(".", "/") + ".lean"
        self.row = dict(task_id=task, run_id=run, build_id=self.bid, build_kind=native.KIND,
                        validated_target=target, started_at=self.ts(12), finished_at=self.ts(19),
                        state="DONE", tokens=0, exit_code=0, resource_class="B2",
                        command_origin="MAIN_CANONICAL_BUILDER", content_key="key", content_fingerprint="fp")
        self.row["class"] = "B2"
        db.execute("insert into builds values(?,?,?,?,?,?,?)", ("B1","source-task","source-run","LEAN_FILE",target,"DONE",0))
        db.execute("insert into worker_leases values(?,?,?,?,?,?,?,?,?,?,?)",
                   (task,run,self.actor,"ATTEMPT-"+run,0,self.ts(2),self.ts(8),self.ts(3000),"ACTIVE","","lease-id"))
        db.execute("insert into tasks values(?,?,?,?,?,?,?)",(task,"RUNNING",run,"CHILD_WORKER",self.ts(1),"math","claim target"))
        db.executemany("insert into meta values(?,?)", [(f"run:{run}:agent", self.actor),(f"run:{run}:lease_id","lease-id")])
        db.execute("insert into agent_slots values(?,?,?,?,?,?)",("slot","HELD",self.actor,"root_child",task,self.ts(5)))
        db.execute("insert into spawn_outbox values(?,?,?,?,?,?,?,?,?,?)",
                   (task,"out","root_child","ACKED","ATTEMPT-"+run,self.actor,"slot",self.ts(5),self.ts(7),""))
        self.event(1, "CLAIM", run, self.actor, 3, "", dict(owner_role="CHILD_WORKER",lane="math",target="claim target"))
        self.event(2,"PROGRESS",run,"",4,"",dict(state="RUNNING"))
        self.event(3,"SLOT_CLAIM",self.actor,"",5,"",dict(slot_id="slot",identity_bound=True,role="root_child"))
        self.reg = dict(task_id=task,run_id=run,event_id=4,ts=self.ts(9),data=dict(kind=guard.NATIVE_REGISTRATION_KIND))
        self.event(4,"PROGRESS",run,"main",9,"",self.reg["data"])
        self.event(5,"BUILD_REQUEST",run,"",10,self.bid,dict(state="QUEUED",content_key="key",
                   validated_target=target,command_origin=self.row["command_origin"],build_kind=native.KIND))
        self.event(6,"BUILD_GRANTED",run,"",12,self.bid,{})
        self.spec = SimpleNamespace(b1="B1",target=target,registration=4)
        # Given subject/admission premises only; lease/fence/grant logic stays real.
        self.assertIs(native.grant_owner, grant_owner.grant_owner)
        def metadata(root, selected_target, conn):
            self.assertEqual(root, self.root)
            self.assertEqual(selected_target, target)
            self.assertIs(conn, self.db)
            return self.spec, None, None, [self.reg]
        self.mock(subject_registry, "resolve_metadata", side_effect=metadata)
        self.mock(grant_owner, "_native_task_admission", return_value=None)
        self.mock(task_evidence, "_worker_scope")
        db.commit()

    def mock(self, obj, name, **kwargs):
        return self.ctx.enter_context(patch.object(obj,name,**kwargs))

    def ts(self, sec):
        return (self.base + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def event(self, eid, typ, run, actor, sec, bid, obj):
        self.db.execute("insert into events values(?,?,?,?,?,?,?,?)",
                        (eid,typ,self.task,run,actor,self.ts(sec),bid,json.dumps(obj)))

    def owner(self, prospective=False):
        return native.grant_owner(self.root,self.db,self.row,direct_output=True,module=self.module,
                                  prospective=prospective,through=None if prospective else self.row["finished_at"])

    def retire(self):
        self.db.execute("update tasks set state='DONE',owner_run_id='',claimed_at='',owner_role=''")
        self.db.execute("update worker_leases set state='INVALIDATED',invalidated_at=?",(self.ts(25),))
        self.db.execute("update agent_slots set state='RELEASED',holder='',task_id=''")

    def test_registered_live_request_grant_publication_and_retired_subject(self):
        for kind in (guard.NATIVE_REGISTRATION_KIND,*guard.NATIVE_PARENT_SET_KINDS):
            with self.subTest(kind=kind):
                self.reg["data"]["kind"]=kind
                q=self.owner(True); g=self.owner()
                self.assertEqual(dict(q,grant_event=6),g)
                self.assertEqual(g["atomic_claim"]["issued_at"],self.ts(2))
                self.assertEqual(g["atomic_claim"]["claimed_at"],self.ts(1))
        self.retire()
        with self.assertRaises(ValueError):self.owner()
        with self.assertRaises(ValueError):self.owner(True)

    def test_live_refusals(self):
        changes = [
            "update meta set value='other' where key like '%:lease_id'",
            "update meta set value='other' where key like '%:agent'",
            "update tasks set claimed_at='"+self.ts(3)+"'",
            "update tasks set owner_run_id='other'", "update tasks set claimed_at=''",
            "update tasks set owner_role='MAIN_INLINE'", "update tasks set task_id='other'",
            "update tasks set state='READY'", "update worker_leases set attempt_id='wrong'",
            "update worker_leases set run_id='wrong'", "update worker_leases set fencing_generation=1",
            "insert into worker_leases select * from worker_leases",
            "update worker_leases set expires_at='"+self.ts(10)+"'",
            "update agent_slots set holder='other'", "update agent_slots set state='RELEASED'",
            "update spawn_outbox set acked_at='"+self.ts(11)+"'", "update spawn_outbox set state='PENDING'",
            "update events set agent='other' where event_id=1", "update events set payload='{}' where event_id=1",
            "update events set payload='{}' where event_id=5", "update events set run_id='wrong' where event_id=5",
            "update events set event_id=8 where event_id=3",
        ]
        for sql in changes:
            with self.subTest(sql=sql):
                self.db.execute("savepoint one")
                try:
                    self.db.execute(sql)
                    with self.assertRaises(ValueError):self.owner()
                finally:
                    self.db.execute("rollback to one");self.db.execute("release one")
        self.db.execute("delete from events where event_id=6")
        self.assertIn("atomic_claim",self.owner(True))
        with self.assertRaises(ValueError):self.owner()

    def test_later_attempt_needs_current_fence(self):
        self.db.execute("update worker_leases set fencing_generation=1")
        self.db.execute("insert into worker_leases values(?,?,?,?,?,?,?,?,?,?,?)",
                        (self.task,"prev","prior","ATTEMPT-prev",0,self.ts(-20),self.ts(-19),
                         self.ts(1000),"INVALIDATED",self.ts(-18),"prior-lease"))
        self.db.execute("insert into task_fencing values(?,?,?,?)",(self.task,1,"ATTEMPT-"+self.run,self.ts(2)))
        self.assertEqual(self.owner()["generation"],1)
        self.db.execute("update task_fencing set current_attempt_id='other'")
        with self.assertRaises(ValueError):self.owner()

    def test_ordinary_order_preserves_legacy_shape(self):
        self.db.execute("update worker_leases set issued_at=?",(self.ts(3),))
        self.db.execute("delete from meta")
        self.assertNotIn("atomic_claim",self.owner())
        self.retire()
        self.assertNotIn("atomic_claim",self.owner())

    def make_publication(self, owner):
        def emit(name, obj):
            f=self.root/name
            f.write_bytes(native.leaf.canonical(obj))
            return native.leaf.file_bytes(self.root,f)[1]
        stage=self.root/"staged.olean";stage.write_bytes(b"fixture compiled output")
        dst=self.root/"public.olean";os.link(stage,dst)
        stage_ref=native.leaf.file_bytes(self.root,stage)[1]
        dst_ref=native.leaf.file_bytes(self.root,dst)[1]
        self.mock(native,"selected",return_value=True)
        self.mock(native,"_stage",return_value=stage)
        self.mock(native,"_output",return_value=dst)
        self.mock(native.fresh,"fresh_output_dir",return_value=self.root)
        self.mock(builds,"_execution_guard_request_provenance",return_value=None)
        self.mock(builds,"_original_build_lock_receipt",return_value={"lock":1})
        old=dict(grant=owner,source={"source":1},source_snapshot={"snap":1})
        before=emit("before.json",old)
        output=emit("output.json",dict(grant=owner,output=dst_ref,stage=stage_ref,setup_snapshot={}))
        obs=dict(current=True,origin_observation="NEW_NATIVE_LEAF_OUTPUT",binding=output,
                 before=before,source_artifact_assurance="scoped")
        term=dict(terminal=True,child_returncode=0,resource_quiescence_qualified=True,inputs_current=False,
                  module_artifact_observation=obs,original_wait={"rc":0},resource_observation={"processes":0})
        self.mock(builds,"_ordinary_lean_terminal_observation",return_value=term)
        pub=emit("publication.json",dict(schema="SCOPED_NATIVE_LEAF_PUBLICATION_V1",build_id=self.bid,
                 original_wait=term["original_wait"],resource_observation=term["resource_observation"],
                 lock={"lock":1},output=output,stage=stage_ref,destination=dst_ref))
        self.event(7,"BUILD_PASS",self.run,"",19,self.bid,dict(kind="BUILD_RESULT",actual_process_exit_code=0,
                   exit_code=0,resource_lock_released=True,resource_quiescence_qualified=True,stale_input=False,
                   strict_inputs_current=True,content_key="key",content_fingerprint="fp",
                   ordinary_module_artifact_observation=obs,resource_observation=term["resource_observation"],
                   ordinary_lean_original_wait=term["original_wait"],actual_process_kind="ORIGINAL_NATIVE_LEAN_HEAD",
                   scoped_native_publication=pub))
        return dict(build_id=self.bid,output=output)

    def reread(self, expected):
        return native.recorded_native_publication(self.root,self.db,self.row,self.module,expected)

    def test_archived_public_read_rechecks_original_bytes_and_identities(self):
        self.reg["data"]["kind"]=guard.NATIVE_MULTIPLE_REGISTRATION_KIND
        grant=self.owner()
        expected=self.make_publication(grant)
        self.retire()
        self.assertEqual(self.reread(expected)["summary"]["source_owner"],grant)
        for sql in ("delete from events where event_type='BUILD_PASS'",
                    "update events set ts='"+self.ts(6)+"' where event_id=3",
                    "update events set ts='"+self.ts(5)+"' where event_id=2",
                    "update events set ts='"+self.ts(2)+"' where event_id=1",
                    "update spawn_outbox set acked_at='"+self.ts(6)+"'",
                    "update worker_leases set issued_at='"+self.ts(1)+"'",
                    "update worker_leases set invalidated_at='"+self.ts(16)+"'",
                    "update meta set value='other' where key like '%:lease_id'",
                    "update events set ts='"+self.ts(6)+"' where event_id=5"):
            with self.subTest(sql=sql):
                self.db.execute("savepoint original")
                try:
                    self.db.execute(sql)
                    with self.assertRaises(ValueError):self.reread(expected)
                finally:
                    self.db.execute("rollback to original");self.db.execute("release original")
        f=self.root/"before.json";original=f.read_bytes()
        for change in ("claimed_at","lease_id","start_sha256","slot_claim_sha256","acked_at"):
            old=json.loads(original);old["grant"]["atomic_claim"][change]="invented"
            f.write_bytes(native.leaf.canonical(old))
            with self.subTest(change=change),self.assertRaises(ValueError):self.reread(expected)
        f.write_bytes(original)
        self.assertEqual(self.reread(expected)["summary"]["source_owner"],grant)

    def test_archived_absence_of_original_evidence_cannot_create_permission(self):
        g=self.owner(); del g["atomic_claim"]
        e=self.make_publication(g)
        self.retire()
        with self.assertRaises(ValueError):self.reread(e)


if __name__ == "__main__":
    unittest.main()
