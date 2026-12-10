"""Isolated SQLite/file fixtures only. No production database or compiler.
Run from the candidate directory with the live tools/coordinator on PYTHONPATH.
Real Main current-card inspection is separately required before acceptance.
"""
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
from types import SimpleNamespace
import copy, hashlib, json, sqlite3, sys, tempfile, unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4] if HERE.name == "candidate" else HERE.parents[1]
# In candidate layout ROOT is corrected from the known project sentinel.
for parent in HERE.parents:
    if (parent/"tools/coordinator/stage_policy.py").is_file():
        ROOT=parent
        break
sys.path.insert(0,str(ROOT/"tools/coordinator"))
sys.path.insert(0,str(HERE))
import science_native_registration_r131 as reg
import full_build_guard_r12 as guard
import native_subject_registry as subjects
import stage_policy as stage
import builds
import build_records as requests


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.db=sqlite3.connect(":memory:")
        self.db.row_factory=sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.executescript("""
CREATE TABLE tasks(task_id TEXT PRIMARY KEY,state TEXT,owner_run_id TEXT,owner_role TEXT,build_class TEXT,target TEXT,write_set TEXT,jsonl_raw TEXT);
CREATE TABLE worker_leases(lease_id TEXT PRIMARY KEY,task_id TEXT,run_id TEXT,worker_id TEXT,state TEXT,issued_at TEXT,expires_at TEXT,invalidated_at TEXT,attempt_id TEXT,fencing_generation INTEGER);
CREATE TABLE task_fencing(task_id TEXT,current_attempt_id TEXT,fencing_generation INTEGER);
CREATE TABLE agent_slots(slot_id TEXT,holder TEXT,task_id TEXT,state TEXT);
CREATE TABLE spawn_outbox(outbox_id TEXT,slot_id TEXT,task_id TEXT,host_actor_id TEXT,state TEXT,attempt_id TEXT,created_at TEXT,acked_at TEXT,ack_error TEXT);
CREATE TABLE leases(path TEXT,task_id TEXT,run_id TEXT,exclusive INTEGER);
CREATE TABLE builds(build_id TEXT PRIMARY KEY,build_kind TEXT,validated_target TEXT,class TEXT,state TEXT,exit_code INTEGER,tokens INTEGER,command_origin TEXT,source_fingerprint TEXT,task_id TEXT,run_id TEXT,started_at TEXT,finished_at TEXT);
CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,event_type TEXT,task_id TEXT,run_id TEXT,build_id TEXT,agent TEXT,object_id TEXT,payload TEXT);
""")
        self.now=datetime.now(timezone.utc).replace(microsecond=0)
        self.at=lambda seconds:(self.now+timedelta(seconds=seconds)).isoformat()
        self.task="TASK-FRONTIER-20261124-R122-P02-R128-LEAN-LEAF-NORM-FIXTURE"
        self.run="R131-NORM-FIXTURE-01"
        self.worker="fixture-worker"
        self.target="FinitePGroups/FrontierR4/NormFixture.lean"
        self.parents=["B-20261120T073931Z-cf663b97","B-20261120T080311Z-e41e507a"]
        self.parent_modules=["FinitePGroups.FrontierR4.ParentOne","FinitePGroups.FrontierR4.ParentTwo"]
        self.b1="B-20261123T213314Z-b22c39a1"
        self.pins=[]
        for module,bid in zip(self.parent_modules,self.parents):
            src=self.put(module.replace(".","/")+".lean",b"import Mathlib.GroupTheory.PGroup\n")
            art=self.put(".lake/build/lib/lean/"+module.replace(".","/")+".olean",("fixture "+module).encode())
            self.pins.extend([src,art])
            self.paid(bid,"LEAN_FRESH_ARTIFACT",src,art,module)
        src=self.put(self.target,("\n".join("import "+m for m in self.parent_modules)+"\n").encode())
        self.pins.append(src)
        self.paid(self.b1,"LEAN_FILE",src,None,None)
        for name in ("lean-toolchain","lakefile.toml","lake-manifest.json"):
            self.pins.append(self.put(name,b"fixture-pinned"))
        self.card={
          "task_id":self.task,"owner_role":"CHILD_WORKER","lane":"proof","task_class":"PROOF_RECONSTRUCTION",
          "build_class":"B2","target":self.target,"requires_proof_route":True,
          "read_set":[r["path"] for r in self.pins],
          "source_bindings":[{"path":r["path"],"sha256":r["sha256"]} for r in self.pins],
          "write_set":[self.target,"work/session/Test/norm-fixture/"],
          "expected_artifact":"work/session/Test/norm-fixture/result.json",
          "value_ref":stage.SCIENCE_PLAN,"state":"READY"}
        self.install_card()
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?)",
           ("LEASE-fixture",self.task,self.run,self.worker,"ACTIVE",self.at(-60),self.at(900),"","ATTEMPT-fixture",0))
        self.db.execute("INSERT INTO agent_slots VALUES(?,?,?,?)",("SLOT-fixture",self.run,self.task,"HELD"))
        self.db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?)",
           ("OUT-fixture","SLOT-fixture",self.task,self.worker,"ACKED","ATTEMPT-fixture",self.at(-50),self.at(-40),""))
        self.append_slot_event("SLOT_CLAIM",self.task,self.run,-50)
        for p in self.card["write_set"]:
            self.db.execute("INSERT INTO leases VALUES(?,?,?,1)",(p,self.task,self.run))
        self.db.commit()
        for obj,name,new in (
          (stage,"current_stage",lambda *a:SimpleNamespace(stage=stage.STAGE_B)),
          (stage,"dispatch_allowed",lambda *a:True),
          (requests,"_execution_guard_request_provenance",lambda *a:"")):
            patcher=patch.object(obj,name,new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def put(self,path,raw):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        return {"path":path,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

    def putj(self,path,value):
        return self.put(path,json.dumps(value,ensure_ascii=False,sort_keys=True).encode())

    def paid(self,bid,kind,source,olean,module):
        prefix=".coord/build_exit/"+bid
        wait=self.putj(prefix+".ordinary.wait.json",dict(basis="ORIGINAL_POPEN_WAIT",actual_child_exit_code=0,child_pid=42,creation_filetime_100ns=134000000000000001))
        resource=self.putj(prefix+".resources.json",{"fixture":True})
        payload=dict(actual_process_exit_code=0,strict_inputs_current=True,resource_quiescence_qualified=True,
                     resource_lock_released=True,ordinary_lean_original_wait=wait,
                     resource_observation={"binding":resource,"owned_descendants_quiescent":True,"reason":None})
        if kind!="LEAN_FILE":
            snapshot=self.put(prefix+".module.source.lean",(self.root/source["path"]).read_bytes())
            stage_ref=self.put(".coord/fresh_artifacts/"+bid+"/"+module.replace(".","/")+".olean",(self.root/olean["path"]).read_bytes())
            output=self.putj(prefix+".module.outputs.json",dict(build_id=bid,module=module,source=source,original_wait=wait,output=olean,source_snapshot=snapshot))
            self.putj(".coord/fresh_artifacts/"+bid+"/publication.json",dict(build_id=bid,destination=olean,original_wait=wait,output=output,stage=stage_ref))
            payload["ordinary_module_artifact_observation"]={"current":True,"binding":output}
        target=source["path"]
        owner_task="PAID-"+bid;owner_run="PAID-RUN"
        self.db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (bid,kind,target,"B1" if kind=="LEAN_FILE" else "B2","DONE",0,0,"MAIN_CANONICAL_BUILDER",source["sha256"],
           owner_task,owner_run,self.at(-20) if kind=="LEAN_FILE" else self.at(-300),self.at(-10) if kind=="LEAN_FILE" else self.at(-100)))
        self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
          (self.at(-10) if kind=="LEAN_FILE" else self.at(-100),"BUILD_PASS",owner_task,owner_run,bid,"","",json.dumps(payload)))

    def install_card(self):
        txid="TX-"+self.task.split("-",3)[3]+"-01"
        receipt_path="work/receipts/"+txid+".receipt.json"
        tx=dict(actor="main",state="COMMITTED",transaction_id=txid,task_id=self.task,
                operations=[{"op":"CREATE_FOLLOWUP_TASK","record":self.card}],
                receipt=receipt_path,expected_writes=["docs/dispatch/tasks.jsonl"],
                files_changed=["docs/dispatch/tasks.jsonl"],operations_applied=["CREATE_FOLLOWUP_TASK"])
        signed={k:v for k,v in tx.items() if k!="receipt"}
        signed.update(state="APPLYING",files_changed=[],operations_applied=[])
        tx["record_sha256"]=reg.digest(signed)
        self.putj("work/transactions/"+txid+".json",tx)
        self.putj(receipt_path,dict(state="COMMITTED",transaction_id=txid,task_id=self.task,
              operations_applied=["CREATE_FOLLOWUP_TASK"],files_changed=["docs/dispatch/tasks.jsonl"],record_sha256=tx["record_sha256"]))
        self.db.execute("INSERT OR REPLACE INTO tasks VALUES(?,?,?,?,?,?,?,?)",
          (self.task,"RUNNING",self.run,"CHILD_WORKER","B2",self.target,json.dumps(self.card["write_set"]),json.dumps(self.card)))
        return txid

    def prepared(self,**kwargs):
        return reg.prepare(self.root,self.db,self.task,self.run,self.b1,self.parents,**kwargs)

    def append_registration(self,payload):
        cur=self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
         (self.at(0),"PROGRESS",self.task,self.run,"","main","",json.dumps(payload)))
        return dict(self.db.execute("SELECT * FROM events WHERE event_id=?",(cur.lastrowid,)).fetchone())

    def append_slot_event(self,kind,task,run,offset):
        payload={"slot_id":"SLOT-fixture"}
        if kind=="SLOT_CLAIM":
            payload.update(role="root_child",held=1,identity_bound=True)
        else:
            payload["holder"]=run
        cur=self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
            (self.at(offset),kind,task,run,"","","",json.dumps(payload)))
        return cur.lastrowid

    def replace_fixture_target(self,text):
        # Model an exact already-paid source to exercise the parser, without Lean.
        source=self.put(self.target,text.encode())
        for pin in self.card["source_bindings"]:
            if pin["path"]==self.target:
                pin["sha256"]=source["sha256"]
        self.db.execute("UPDATE builds SET source_fingerprint=? WHERE build_id=?",(source["sha256"],self.b1))
        self.install_card()

    def test_two_parent_current_owner_and_real_committed_receipt(self):
        result=self.prepared()
        self.assertEqual(result["status"],"REGISTRATION_PREPARED")
        self.assertEqual(result["payload"]["parent_builds"],self.parents)
        self.assertEqual(result["payload"]["authority"]["owner"]["attempt_id"],"ATTEMPT-fixture")
        self.assertTrue(stage._committed_maintenance(self.root,self.db.execute("SELECT * FROM tasks").fetchone(),exact_card=True))

    def actual_three_file_leases(self):
        directory="work/session/Test/norm-fixture/"
        required=["work/resume/"+self.task+".md",self.target,
                  self.target.removesuffix(".lean")+".proof.md"]
        self.card["write_set"]=[directory,*required]
        self.install_card()
        self.db.execute("DELETE FROM leases WHERE task_id=? AND run_id=?",(self.task,self.run))
        self.db.executemany("INSERT INTO leases VALUES(?,?,?,1)",
                            [(path,self.task,self.run) for path in required])
        return directory,required

    def test_actual_three_file_leases_without_private_directory(self):
        directory,required=self.actual_three_file_leases()
        result=self.prepared()
        self.assertEqual(result["status"],"REGISTRATION_PREPARED")
        owner=result["payload"]["authority"]["owner"]
        self.assertEqual(owner["write_paths"],sorted([directory.rstrip("/"),*required]))
        held={row[0] for row in self.db.execute("SELECT path FROM leases")}
        self.assertEqual(held,set(required))
        self.assertNotIn(directory,held)
        payload=result["payload"];event=self.append_registration(payload)
        self.assertEqual(reg.read_registration(self.root,self.db,event,payload)["b1"],self.b1)

    def test_each_required_concrete_lease_is_still_required(self):
        _,required=self.actual_three_file_leases()
        for path in required:
            with self.subTest(missing=path):
                self.db.execute("SAVEPOINT missingfile")
                self.db.execute("DELETE FROM leases WHERE path=? AND task_id=? AND run_id=?",
                                (path,self.task,self.run))
                with self.assertRaisesRegex(reg.Refused,"LIVE_WRITE_SET_LEASES"):
                    self.prepared()
                self.db.execute("ROLLBACK TO missingfile")
                self.db.execute("RELEASE missingfile")

    def test_inputs_only_is_not_permission_and_works_for_blocked_task(self):
        self.db.execute("UPDATE tasks SET state='BLOCKED'")
        result=self.prepared(inputs_only=True)
        self.assertFalse(result["registration_authorized"])
        with self.assertRaisesRegex(reg.Refused,"CURRENT_RUNNING_OWNER"):self.prepared()

    def test_wrong_owner_expired_lease_invalidated_fence_and_write_scope(self):
        cases=[
          ("UPDATE tasks SET owner_run_id='wrong'","CURRENT_RUNNING_OWNER"),
          ("UPDATE worker_leases SET expires_at='"+self.at(-1)+"'","LIVE_LEASE_WINDOW"),
          ("UPDATE worker_leases SET invalidated_at='"+self.at(-1)+"'","LIVE_LEASE_WINDOW"),
          ("INSERT INTO task_fencing VALUES('"+self.task+"','wrong',2)","CURRENT_ATTEMPT_FENCE"),
          ("DELETE FROM leases","LIVE_WRITE_SET_LEASES"),
          ("UPDATE agent_slots SET holder=\'"+self.worker+"\'","UNIQUE_HELD_ACKED_SLOT"),
          ("UPDATE spawn_outbox SET state='PENDING'","UNIQUE_HELD_ACKED_SLOT"),
          ("UPDATE spawn_outbox SET attempt_id='wrong'","ACKED_ATTEMPT"),
          ("UPDATE spawn_outbox SET host_actor_id='wrong'","UNIQUE_HELD_ACKED_SLOT")]
        for sql,reason in cases:
            with self.subTest(reason=reason):
                self.db.execute("SAVEPOINT neg")
                self.db.execute(sql)
                with self.assertRaisesRegex(reg.Refused,reason):self.prepared()
                self.db.execute("ROLLBACK TO neg");self.db.execute("RELEASE neg")

    def test_positive_nonzero_fence_and_no_silent_zero_fallback(self):
        self.db.execute("UPDATE worker_leases SET fencing_generation=2")
        self.db.execute("INSERT INTO task_fencing VALUES(?,?,?)",(self.task,"ATTEMPT-fixture",2))
        self.assertEqual(self.prepared()["payload"]["authority"]["owner"]["fencing_generation"],2)
        self.db.execute("UPDATE task_fencing SET fencing_generation=3")
        with self.assertRaisesRegex(reg.Refused,"CURRENT_ATTEMPT_FENCE"):self.prepared()

    def test_source_change_parent_output_change_and_unpaid_parent(self):
        path=self.root/self.target;original=path.read_bytes();path.write_bytes(original+b"--changed")
        with self.assertRaisesRegex(reg.Refused,"SIGNED_INPUT_CHANGED"):self.prepared()
        path.write_bytes(original)
        parentpath=self.root/self.pins[1]["path"];old=parentpath.read_bytes();parentpath.write_bytes(b"wrong")
        with self.assertRaisesRegex(reg.Refused,"SIGNED_INPUT_CHANGED"):self.prepared()
        parentpath.write_bytes(old)
        self.db.execute("UPDATE builds SET state='FAILED' WHERE build_id=?",(self.parents[0],))
        with self.assertRaisesRegex(reg.Refused,"PAID_BUILD"):self.prepared()

    def test_parent_order_count_and_chronology(self):
        with self.assertRaisesRegex(reg.Refused,"EXACT_ORDERED_DIRECT_IMPORTS"):
            reg.prepare(self.root,self.db,self.task,self.run,self.b1,list(reversed(self.parents)))
        with self.assertRaisesRegex(reg.Refused,"TWO_OR_THREE_PAID_PARENTS"):
            reg.prepare(self.root,self.db,self.task,self.run,self.b1,[self.parents[0]])
        self.db.execute("UPDATE builds SET finished_at=? WHERE build_id=?",(self.at(30),self.parents[0]))
        with self.assertRaisesRegex(reg.Refused,"PARENT_PRECEDES_B1"):self.prepared()

    def test_real_pass_and_resource_bindings_fail_closed(self):
        event=self.db.execute("SELECT * FROM events WHERE build_id=?",(self.parents[0],)).fetchone()
        payload=json.loads(event["payload"]);payload["resource_quiescence_qualified"]=False
        self.db.execute("UPDATE events SET payload=? WHERE event_id=?",(json.dumps(payload),event["event_id"]))
        with self.assertRaisesRegex(reg.Refused,"BUILD_PASS_QUALIFICATION"):self.prepared()

    def test_three_parents_still_exact_original_source(self):
        bid="B-20261120T090311Z-e41e507a";module="FinitePGroups.FrontierR4.ParentThree"
        source=self.put(module.replace(".","/")+".lean",b"import Mathlib.GroupTheory.PGroup\n")
        art=self.put(".lake/build/lib/lean/"+module.replace(".","/")+".olean",b"third")
        self.paid(bid,"LEAN_FRESH_ARTIFACT",source,art,module)
        self.parents.append(bid);self.parent_modules.append(module)
        target=self.put(self.target,("\n".join("import "+m for m in self.parent_modules)+"\n").encode())
        self.card["source_bindings"]=[r for r in self.card["source_bindings"] if r["path"]!=self.target]
        self.card["source_bindings"] += [{"path":r["path"],"sha256":r["sha256"]} for r in (source,art,target)]
        self.card["read_set"] += [source["path"],art["path"]]
        self.db.execute("UPDATE builds SET source_fingerprint=? WHERE build_id=?",(target["sha256"],self.b1))
        self.install_card()
        self.assertEqual(len(self.prepared()["payload"]["parent_builds"]),3)

    def test_registration_read_idempotency_and_completed_owner(self):
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        self.assertEqual(reg.read_registration(self.root,self.db,event,payload)["module"],"FinitePGroups.FrontierR4.NormFixture")
        self.assertEqual(self.prepared()["status"],"ALREADY_REGISTERED")
        self.db.execute("UPDATE tasks SET state='DONE'")
        self.db.execute("UPDATE agent_slots SET state='RELEASED'")
        self.db.execute("UPDATE worker_leases SET state='INVALIDATED',invalidated_at=?",(self.at(1),))
        self.assertEqual(reg.read_registration(self.root,self.db,event,payload)["b1"],self.b1)
        self.assertEqual(self.prepared()["status"],"ALREADY_REGISTERED")

    def test_historical_registration_survives_release_and_slot_reuse(self):
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        claim_id=payload["authority"]["owner"]["slot_claim"]["event_id"]
        self.append_slot_event("SLOT_RELEASE","",self.run,1)
        self.db.execute("UPDATE tasks SET state='DONE'")
        self.db.execute("UPDATE worker_leases SET state='INVALIDATED',invalidated_at=?",(self.at(1),))
        self.db.execute("UPDATE agent_slots SET holder='REUSED-RUN',task_id='REUSED-TASK',state='HELD'")
        self.append_slot_event("SLOT_CLAIM","REUSED-TASK","REUSED-RUN",2)
        self.db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?)",
            ("OUT-reused","SLOT-fixture","REUSED-TASK","reused-worker","ACKED","ATTEMPT-reused",self.at(2),self.at(3),""))
        self.assertEqual(reg.read_registration(self.root,self.db,event,payload)["b1"],self.b1)
        self.assertEqual(self.prepared()["status"],"ALREADY_REGISTERED")
        self.assertEqual(guard.native_registrations(self.root,self.db,targets={self.target})[self.target][0]["data"]["b1"],self.b1)
        # Even a later claim sharing the old task/run cannot replace the sealed event.
        self.append_slot_event("SLOT_CLAIM",self.task,self.run,4)
        self.assertEqual(reg.read_registration(self.root,self.db,event,payload)["b1"],self.b1)
        self.assertEqual(payload["authority"]["owner"]["slot_claim"]["event_id"],claim_id)

    def test_original_slot_identity_and_historical_seal_are_required(self):
        claim=self.db.execute("SELECT * FROM events WHERE event_type='SLOT_CLAIM'").fetchone()
        cases=[
          ("UPDATE events SET run_id='wrong' WHERE event_id=?",claim["event_id"],"UNIQUE_ORIGINAL_SLOT_CLAIM"),
          ("UPDATE events SET agent='worker' WHERE event_id=?",claim["event_id"],"ORIGINAL_SLOT_CLAIM"),
          ("UPDATE events SET payload='{}' WHERE event_id=?",claim["event_id"],"UNIQUE_ORIGINAL_SLOT_CLAIM")]
        for sql,eid,reason in cases:
            with self.subTest(reason=reason):
                self.db.execute("SAVEPOINT wrongslot")
                self.db.execute(sql,(eid,))
                with self.assertRaisesRegex(reg.Refused,reason):self.prepared()
                self.db.execute("ROLLBACK TO wrongslot");self.db.execute("RELEASE wrongslot")
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        bad=copy.deepcopy(payload);bad["authority"]["owner"]["slot_claim"]["sha256"]="0"*64
        with self.assertRaisesRegex(reg.Refused,"SEALED_SLOT_CLAIM"):
            reg.read_registration(self.root,self.db,event,bad)
        self.db.execute("UPDATE spawn_outbox SET host_actor_id='wrong' WHERE outbox_id='OUT-fixture'")
        with self.assertRaisesRegex(reg.Refused,"HISTORICAL_OUTBOX_ACK"):
            reg.read_registration(self.root,self.db,event,payload)

    def test_slot_release_before_registration_is_rejected(self):
        payload=self.prepared()["payload"]
        self.append_slot_event("SLOT_RELEASE","",self.run,-1)
        event=self.append_registration(payload)
        with self.assertRaisesRegex(reg.Refused,"SLOT_RELEASED_OR_REUSED_BEFORE_REGISTRATION"):
            reg.read_registration(self.root,self.db,event,payload)

    def test_import_lexer_and_canonical_prefix_reject_hidden_extra_imports(self):
        one,two=self.parent_modules
        canonical="import "+one+"\nimport "+two+"\n"
        cases=[
          canonical+"  import FinitePGroups.FrontierR4.Extra\n",
          canonical+"\timport FinitePGroups.FrontierR4.Extra\n",
          "  import "+one+"\nimport "+two+"\n",
          "import "+one+" "+two+"\n",
          "import "+one+" /- inline comment -/\nimport "+two+"\n",
          "/- preceding comment -/\n"+canonical,
          canonical+"/- outer /- nested -/ -/\n\timport FinitePGroups.FrontierR4.Extra\n"]
        for text in cases:
            with self.subTest(text=text):
                self.replace_fixture_target(text)
                with self.assertRaisesRegex(reg.Refused,"EXACT_ORDERED_DIRECT_IMPORTS"):
                    self.prepared()
        self.replace_fixture_target(canonical+"-- ordinary post-header comment\nnamespace Fixture\nend Fixture\n")
        self.assertEqual(self.prepared()["status"],"REGISTRATION_PREPARED")

    def test_json_top_level_and_owner_shapes_are_classified(self):
        for raw in ("null","[]",'"string"',"0","true"):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(reg.Refused,"JSON_OBJECT_REQUIRED"):reg.strict_json(raw)
        with self.assertRaisesRegex(reg.Refused,"DUPLICATE_JSON_KEY"):reg.strict_json('{"x":1,"x":2}')
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        for value in (None,[],False,"invalid"):
            with self.subTest(value=value):
                bad=copy.deepcopy(payload);bad["authority"]=value
                with self.assertRaisesRegex(ValueError,"SEALED_AUTHORITY_INPUTS"):
                    reg.read_registration(self.root,self.db,event,bad)
                bad=copy.deepcopy(payload);bad["authority"]["owner"]=value
                with self.assertRaisesRegex(ValueError,"SEALED_OWNER"):
                    reg.read_registration(self.root,self.db,event,bad)
                bad=copy.deepcopy(payload);bad["authority"]["owner"]["lease_id"]=value
                reason="HISTORICAL_LEASE_IDENTITY" if type(value) is str else "SEALED_OWNER_FIELDS"
                with self.assertRaisesRegex(ValueError,reason):
                    reg.read_registration(self.root,self.db,event,bad)

    def test_public_registry_classifies_malformed_paid_json_objects(self):
        self.append_registration(self.prepared()["payload"])
        event=self.db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(self.parents[0],)).fetchone()
        original=json.loads(event["payload"])
        for key,reason in (("resource_observation","RESOURCE_OBJECT"),
                           ("ordinary_module_artifact_observation","MODULE_OBSERVATION_OBJECT")):
            for value in (None,[],False,"invalid"):
                with self.subTest(key=key,value=value):
                    bad=copy.deepcopy(original);bad[key]=value
                    self.db.execute("UPDATE events SET payload=? WHERE event_id=?",(json.dumps(bad),event["event_id"]))
                    with self.assertRaisesRegex(ValueError,reason):
                        guard.native_registrations(self.root,self.db,targets={self.target})
        self.db.execute("UPDATE events SET payload=? WHERE event_id=?",(event["payload"],event["event_id"]))
        for value in (None,[]):
            with self.subTest(card=value):
                self.db.execute("UPDATE tasks SET jsonl_raw=?",(json.dumps(value),))
                with self.assertRaisesRegex(ValueError,"JSON_OBJECT_REQUIRED"):
                    guard.native_registrations(self.root,self.db,targets={self.target})
        self.db.execute("UPDATE tasks SET jsonl_raw=?",(json.dumps(self.card),))

    def test_bound_json_and_admission_objects_reject_bad_shapes(self):
        parent_event=self.db.execute("SELECT * FROM events WHERE build_id=?",(self.parents[0],)).fetchone()
        payload=json.loads(parent_event["payload"])
        resource=payload["resource_observation"]["binding"]
        for value in (None,[]):
            with self.subTest(resource=value):
                bad=copy.deepcopy(payload)
                bad["resource_observation"]["binding"]=self.putj(resource["path"],value)
                self.db.execute("UPDATE events SET payload=? WHERE event_id=?",(json.dumps(bad),parent_event["event_id"]))
                with self.assertRaisesRegex(reg.Refused,"JSON_OBJECT_REQUIRED"):self.prepared()
        self.putj(resource["path"],{"fixture":True})
        self.db.execute("UPDATE events SET payload=? WHERE event_id=?",(parent_event["payload"],parent_event["event_id"]))
        txid="TX-"+self.task.split("-",3)[3]+"-01"
        path=self.root/("work/transactions/"+txid+".json")
        original=path.read_bytes();tx=json.loads(original)
        for value,reason in ((None,"JSON_OBJECT_REQUIRED"),([],"JSON_OBJECT_REQUIRED"),
                            (dict(tx,operations=[None]),"ADMISSION_OPERATION_OBJECT"),
                            (dict(tx,operations=[{"record":None}]),"ADMISSION_CARD_OBJECT")):
            with self.subTest(admission=value):
                path.write_text(json.dumps(value))
                with self.assertRaisesRegex(reg.Refused,reason):self.prepared()
        path.write_bytes(original)

    def test_altered_registration_scope_owner_and_implementation(self):
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        for key,value in (("implementation_sha256","0"*64),("schema","wrong")):
            bad=copy.deepcopy(payload);bad["authority"][key]=value
            with self.assertRaisesRegex(reg.Refused,"SEALED_AUTHORITY_INPUTS"):reg.read_registration(self.root,self.db,event,bad)
        bad=copy.deepcopy(payload);bad["authority"]["owner"]["attempt_id"]="wrong"
        with self.assertRaisesRegex(reg.Refused,"HISTORICAL_LEASE_IDENTITY"):reg.read_registration(self.root,self.db,event,bad)
        bad=copy.deepcopy(payload);bad["authority"]["owner"]["write_paths"]=["anything"]
        with self.assertRaisesRegex(reg.Refused,"SEALED_FENCE_AND_SCOPE"):reg.read_registration(self.root,self.db,event,bad)

    def test_receipt_or_current_policy_denial(self):
        txid=self.install_card()
        path=self.root/("work/receipts/"+txid+".receipt.json")
        old=path.read_bytes();d=json.loads(old);d["record_sha256"]="0"*64;path.write_text(json.dumps(d))
        with self.assertRaisesRegex(reg.Refused,"COMMITTED_SCIENCE_B2_CARD"):self.prepared()
        path.write_bytes(old)
        with patch.object(stage,"dispatch_allowed",return_value=False):
            with self.assertRaisesRegex(reg.Refused,"CURRENT_STAGE_OR_SCIENCE_POLICY"):self.prepared()

    def test_legacy_registry_interpretation_is_unchanged(self):
        payload={"kind":guard.NATIVE_MULTIPLE_REGISTRATION_KIND,
            "module":"FinitePGroups.FrontierR4.LegacyFixture","source_sha256":"a"*64,
            "b1":self.b1,"parent_builds":self.parents}
        self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
          (self.at(0),"PROGRESS","TASK-FRONTIER-20261119-R12-P02-LEGACY-FIXTURE",
           "RUN-R12-P02-LEGACY-FIXTURE-01","","main","",json.dumps(payload)))
        result=guard._native_registrations(self.db,root=self.root)
        self.assertEqual(result["FinitePGroups/FrontierR4/LegacyFixture.lean"][0]["data"],payload)
        # The exact old kind still rejects a modern identity.
        self.db.execute("UPDATE events SET task_id=? WHERE event_type='PROGRESS'",(self.task,))
        with self.assertRaisesRegex(ValueError,"INVALID_MAIN_NATIVE_SUBJECT"):
            guard._native_registrations(self.db,root=self.root)

    def test_new_guard_uses_checked_reader_and_normalizes_authority(self):
        payload=self.prepared()["payload"];self.append_registration(payload)
        result=guard.native_registrations(self.root,self.db,targets={self.target})
        data=result[self.target][0]["data"]
        self.assertEqual(set(data),reg.SUBJECT_FIELDS)
        self.assertIn(data["kind"],guard.NATIVE_PARENT_SET_KINDS)
        with patch.object(subjects,"_SCIENCE_REGISTRATION_READER",{"bytes":1,"sha256":"0"*64}):
            with self.assertRaisesRegex(ValueError,"READER_CHANGED"):
                guard.native_registrations(self.root,self.db,targets={self.target})

    def test_generic_main_event_cannot_supply_fake_unbound_subject(self):
        payload=self.prepared()["payload"]
        payload["authority"]["inputs"]["admission"]["contract_sha256"]="0"*64
        self.append_registration(payload)
        with self.assertRaisesRegex(ValueError,"SEALED_AUTHORITY_INPUTS"):
            guard.native_registrations(self.root,self.db,targets={self.target})

    def test_registered_subject_reuses_existing_multiple_parent_resolver(self):
        payload=self.prepared()["payload"];self.append_registration(payload)
        import scoped_parent_setup_r12 as setup
        spec=setup.resolve(self.root,self.target,self.db)
        self.assertIsInstance(spec,setup.MultipleSubject)
        self.assertEqual(spec.digest,payload["source_sha256"])
        self.assertEqual([p.parent_build for p in spec.parents],self.parents)

    def test_duplicate_same_owner_registration_is_not_silently_accepted(self):
        payload=self.prepared()["payload"]
        self.append_registration(payload);self.append_registration(payload)
        with self.assertRaisesRegex(reg.Refused,"DUPLICATE_SUBJECT_REGISTRATION"):
            self.prepared()
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_MAIN_NATIVE_SUBJECT"):
            guard.native_registrations(self.root,self.db,targets={self.target})

    def test_public_registry_opens_a_usable_readonly_connection(self):
        self.append_registration(self.prepared()["payload"])
        self.db.commit()
        path=self.root/".coord/state.sqlite";path.parent.mkdir(exist_ok=True)
        disk=sqlite3.connect(path)
        self.db.backup(disk);disk.close()
        self.assertTrue(guard.native_source(self.target,self.root))
        registrations=guard.native_registrations(self.root,targets={self.target})
        self.assertEqual(registrations[self.target][0]["data"]["b1"],self.b1)

    def test_default_tuple_connection_is_supported_without_mutation(self):
        payload=self.prepared()["payload"];event=self.append_registration(payload)
        self.db.row_factory=None
        self.assertEqual(reg.prepare(self.root,self.db,self.task,self.run,self.b1,self.parents)["status"],"ALREADY_REGISTERED")
        self.assertIsNone(self.db.row_factory)
        self.assertEqual(guard.native_registrations(self.root,self.db,targets={self.target})[self.target][0]["data"]["b1"],self.b1)
        self.assertIsNone(self.db.row_factory)

    def test_apply_entry_requires_main_and_dryrun_is_passive(self):
        from core import CLAIM_FAIL
        args=SimpleNamespace(_control_plane="worker")
        self.assertEqual(reg.cmd_register(args),CLAIM_FAIL)
        import importlib.util
        spec=importlib.util.spec_from_file_location("isolated_candidate_main_cli", ROOT/"tools/coordinator/main_cli.py")
        main_cli=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(main_cli)
        self.assertTrue(main_cli.passive_main_observation(SimpleNamespace(cmd="science-native-register",apply=False)))
        self.assertFalse(main_cli.passive_main_observation(SimpleNamespace(cmd="science-native-register",apply=True)))
        parser=main_cli.build_parser()
        arg=parser.parse_args(["science-native-register","--task",self.task,"--b1",self.b1,
                              "--parent-build",self.parents[0],"--parent-build",self.parents[1],"--inputs-only"])
        self.assertFalse(arg.apply)
        self.assertTrue(arg.inputs_only)

if __name__=="__main__":
    unittest.main(verbosity=2)
