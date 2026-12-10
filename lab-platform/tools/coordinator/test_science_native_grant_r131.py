"""Isolated grant fixtures; real registered-subject preflight is a separate Main-only check.

Paid parent records and stage are synthetic fixtures. The new request provenance,
transaction journal/receipt and frozen worker scope are actually evaluated.
No production database, compiler, grant or publication is touched.
"""
from datetime import datetime, timezone
from pathlib import Path
import ast, copy, hashlib, json, sqlite3, sys, tempfile, unittest
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=next(p for p in HERE.parents if (p/"tools/coordinator/stage_policy.py").is_file())
sys.path.insert(0,str(ROOT/"tools/coordinator"))
sys.path.insert(0,str(HERE))
import build_runner
batch=build_runner._r126_broker_binding()
science=build_runner._science_native_grant_api()
import builds
import build_records as requests
import stage_policy as stage
import science_native_registration_r131 as reg


class _RegistrationFixture(unittest.TestCase):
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
          (stage,"dispatch_allowed",lambda *a:True)):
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



class GrantTests(unittest.TestCase):
    def setUp(self):
        original=requests._execution_guard_request_provenance
        self.f=_RegistrationFixture()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        p=patch.object(requests,"_execution_guard_request_provenance",original)
        p.start();self.addCleanup(p.stop)
        f=self.f;db=f.db
        db.execute("ALTER TABLE worker_leases ADD COLUMN last_heartbeat TEXT")
        db.execute("ALTER TABLE task_fencing ADD COLUMN updated_at TEXT")
        db.execute("UPDATE worker_leases SET attempt_id=?,last_heartbeat=?",("ATTEMPT-"+f.run,f.at(-1)))
        db.execute("UPDATE spawn_outbox SET attempt_id=?",("ATTEMPT-"+f.run,))
        for key in ("resource_class","cmd","content_key","content_fingerprint","source_request_id",
                    "source_request_sha256","provenance_status","request_path","worker_id","lease_id",
                    "intent_key","historical_predecessor_id","revalidation_reason"):
            db.execute("ALTER TABLE builds ADD COLUMN "+key+" TEXT DEFAULT ''")
        db.execute("ALTER TABLE builds ADD COLUMN cost INTEGER DEFAULT 1")
        for paid in list(db.execute("SELECT * FROM builds")):
            request_id="BR-fixture-"+paid["build_id"]
            request=dict(schema_version="MAIN_STRUCTURED_BUILD_REQUEST_V1",request_id=request_id,
                         **{k:paid[k] for k in ("task_id","run_id","build_kind","validated_target","source_fingerprint")})
            db.execute("UPDATE builds SET source_request_id=?,source_request_sha256=?,provenance_status='MAIN_STRUCTURED_VALIDATED' WHERE build_id=?",
                       (request_id,reg.digest(request),paid["build_id"]))
        db.execute("DELETE FROM events WHERE event_type='SLOT_CLAIM'")
        self.claim=self.event("CLAIM",-60,dict(lane="proof",target=f.target,owner_role="CHILD_WORKER"),agent=f.worker)
        f.append_slot_event("SLOT_CLAIM",f.task,f.run,-50)
        self.start=self.event("PROGRESS",-30,{"state":"RUNNING"})
        self.txid="TX-"+f.task.split("-",3)[3]+"-01"
        tx=json.loads((f.root/("work/transactions/"+self.txid+".json")).read_text())
        tx.update(applied_at=f.at(-70),updated_at=f.at(-70),handoff_sha256="a"*64,
                  ledger_hash_before="b"*64,ledger_hash_after="c"*64)
        self.seal_tx(tx)
        self.subject=f.prepared()["payload"]
        self.registration=self.event("PROGRESS",-5,self.subject,agent="main")
        target=f.target;sha=next(p["sha256"] for p in f.pins if p["path"]==target)
        self.bid="B-20261124T063001Z-aabbccdd"
        command=["SCOPED_NATIVE_LEAF_V1",target]
        fp=dict(argv=command,class_="B2",target=target,
                direct_inputs=dict(schema="DERIVED_NATIVE_MULTIPLE_INPUTS_V2",source_sha256=sha,
                                   b1={"build_id":f.b1},parents=[{"build_id":p} for p in f.parents]))
        fp["class"]=fp.pop("class_")
        row=dict(build_id=self.bid,build_kind="LEAN_FRESH_ARTIFACT",validated_target=target,
                 class_="B2",state="QUEUED",exit_code=None,tokens=0,command_origin="MAIN_CANONICAL_BUILDER",
                 source_fingerprint=sha,task_id=f.task,run_id=f.run,started_at="",finished_at="",
                 resource_class="B2",cmd=json.dumps(command),content_key=reg.digest(fp),
                 content_fingerprint=json.dumps(fp),source_request_id="BR-R131-NORM-FIXTURE-01",
                 provenance_status="MAIN_STRUCTURED_VALIDATED",request_path="",worker_id="",lease_id="",
                 intent_key="fixture-exact-intent",cost=1)
        row["class"]=row.pop("class_")
        request=dict(schema_version="MAIN_STRUCTURED_BUILD_REQUEST_V1",
                     **{k:row[k] for k in ("task_id","run_id","build_kind","validated_target","source_fingerprint")},
                     request_id=row["source_request_id"])
        row["source_request_sha256"]=reg.digest(request)
        db.execute("INSERT INTO builds("+",".join(row)+") VALUES("+",".join("?" for _ in row)+")",tuple(row.values()))
        owner=self.subject["authority"]["owner"]
        payload=dict(class_="B2",state="QUEUED",content_key=row["content_key"],target=target,
                     command_origin=row["command_origin"],build_kind=row["build_kind"],validated_target=target,
                     intent_key=row["intent_key"],historical_predecessor_id="",trigger_type="",checkpoint_ref="",
                     r128_owner={k:owner[k] for k in ("run_id","fencing_generation","attempt_id","worker_id","lease_id")})
        payload["class"]=payload.pop("class_")
        self.request=self.event("BUILD_REQUEST",-3,payload,build=self.bid)
        db.commit()

    def seal_tx(self,tx,*,wrong_journal=False):
        after={"record_sha256","updated_at","applied_at","ledger_hash_before","ledger_hash_after","receipt",
               "projection_journal_completed","projection_journal_result"}
        sealed={k:v for k,v in tx.items() if k not in after and k!="journal_sha256"}
        sealed.update(state="APPLYING",files_changed=[],operations_applied=[])
        tx["journal_sha256"]="0"*64 if wrong_journal else reg.digest(sealed)
        sealed["journal_sha256"]=tx["journal_sha256"]
        tx["record_sha256"]=reg.digest(sealed)
        f=self.f
        f.putj("work/transactions/"+self.txid+".json",tx)
        fields=("transaction_id","task_id","state","applied_at","record_sha256","expected_writes",
                "files_changed","operations_applied","handoff_sha256","ledger_hash_before","ledger_hash_after")
        f.putj(tx["receipt"],{k:tx[k] for k in fields})

    def event(self,kind,seconds,payload,*,agent="",build=""):
        f=self.f
        cur=f.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
          (f.at(seconds),kind,f.task,f.run,build,agent,"",json.dumps(payload)))
        return cur.lastrowid

    def row(self):
        return self.f.db.execute("SELECT * FROM builds WHERE build_id=?",(self.bid,)).fetchone()

    def check(self,**kw):
        return science.grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                     module=self.f.target.removesuffix(".lean").replace("/","."),prospective=True,**kw)

    def change_payload(self,event,edit):
        r=self.f.db.execute("SELECT payload FROM events WHERE event_id=?",(event,)).fetchone()
        payload=json.loads(r[0]);edit(payload)
        self.f.db.execute("UPDATE events SET payload=? WHERE event_id=?",(json.dumps(payload),event))

    def test_actual_frozen_worker_scope_source_only_and_full_request(self):
        result=self.check(through=self.f.at(-1))
        self.assertEqual(result["science_native_grant"]["schema"],science.SCHEMA)
        self.assertEqual(result["science_native_grant"]["worker_source"],self.f.target)
        self.assertNotIn(result["science_native_grant"]["broker_output"],self.f.card["write_set"])
        self.assertEqual(batch.live_owner(self.f.db,self.f.task,self.f.run)["slot_id"],"SLOT-fixture")
        self.assertEqual(batch.request_witness(self.f.db,self.f.root,self.row())["request_event"],self.request)

    def test_tuple_connection_is_supported(self):
        self.f.db.row_factory=None
        row=dict(zip([d[0] for d in self.f.db.execute("SELECT * FROM builds").description],
                     self.f.db.execute("SELECT * FROM builds WHERE build_id=?",(self.bid,)).fetchone()))
        result=science.grant_owner(self.f.root,self.f.db,row,direct_output=True,
                     module="FinitePGroups.FrontierR4.NormFixture",prospective=True)
        self.assertEqual(result["actor"],self.f.worker)
        self.assertIsNone(self.f.db.row_factory)

    def test_unregistered_foreign_task_run_and_module_fail(self):
        row=dict(self.row())
        for key,value in (("task_id","TASK-FRONTIER-20261124-R122-P02-R128-LEAN-LEAF-FOREIGN"),
                          ("run_id","R131-FOREIGN-01"),("source_fingerprint","0"*64)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                science.grant_owner(self.f.root,self.f.db,dict(row,**{key:value}),direct_output=True,
                   module="FinitePGroups.FrontierR4.NormFixture",prospective=True)
        with self.assertRaisesRegex(ValueError,"REGISTERED_MODULE"):
            science.grant_owner(self.f.root,self.f.db,row,direct_output=True,module="Foreign",prospective=True)
        self.f.db.execute("DELETE FROM events WHERE event_id=?",(self.registration,))
        with self.assertRaisesRegex(ValueError,"UNIQUE_REGISTERED_OWNER"):self.check()

    def test_source_parent_and_admission_mutations_fail(self):
        paths=[self.f.target,self.f.pins[1]["path"],"work/transactions/"+self.txid+".json"]
        for name in paths:
            with self.subTest(path=name):
                p=self.f.root/name;raw=p.read_bytes();p.write_bytes(raw+b" changed")
                with self.assertRaises((ValueError,UnicodeError)):self.check()
                p.write_bytes(raw)

    def test_request_hash_and_exact_event_and_fingerprint_fail(self):
        cases=[
          ("UPDATE builds SET source_request_sha256=? WHERE build_id=?",("0"*64,self.bid)),
          ("UPDATE events SET agent='worker' WHERE event_id=?",(self.request,)),
          ("UPDATE builds SET content_key=? WHERE build_id=?",("0"*64,self.bid)),
          ("UPDATE events SET ts=? WHERE event_id=?",(self.f.at(-6),self.request)),
          ("UPDATE builds SET command_origin='WORKER' WHERE build_id=?",(self.bid,))]
        for sql,args in cases:
            with self.subTest(sql=sql):
                self.f.db.execute("SAVEPOINT neg");self.f.db.execute(sql,args)
                with self.assertRaises(ValueError):self.check()
                self.f.db.execute("ROLLBACK TO neg");self.f.db.execute("RELEASE neg")

    def test_sealed_request_owner_and_duplicate_request_fail(self):
        self.change_payload(self.request,lambda p:p["r128_owner"].update(worker_id="foreign"))
        with self.assertRaisesRegex(ValueError,"ORIGINAL_REQUEST_EVENT"):self.check()
        self.change_payload(self.request,lambda p:p["r128_owner"].update(worker_id=self.f.worker))
        r=self.f.db.execute("SELECT payload FROM events WHERE event_id=?",(self.request,)).fetchone()[0]
        self.event("BUILD_REQUEST",-2,json.loads(r),build=self.bid)
        with self.assertRaisesRegex(ValueError,"UNIQUE_CLAIM_START_REQUEST_GRANT"):self.check()

    def test_rehashed_wrong_b1_or_parent_order_fails(self):
        for change in (lambda p:p["direct_inputs"]["b1"].update(build_id="B-wrong"),
                       lambda p:p["direct_inputs"]["parents"].reverse()):
            self.f.db.execute("SAVEPOINT neg")
            fp=json.loads(self.row()["content_fingerprint"]);change(fp);key=reg.digest(fp)
            self.f.db.execute("UPDATE builds SET content_key=?,content_fingerprint=? WHERE build_id=?",(key,json.dumps(fp),self.bid))
            self.change_payload(self.request,lambda p:p.update(content_key=key))
            with self.assertRaisesRegex(ValueError,"REGISTERED_B1_AND_ORDERED_PARENTS"):self.check()
            self.f.db.execute("ROLLBACK TO neg");self.f.db.execute("RELEASE neg")

    def test_live_lease_fence_ack_slot_and_required_scope_fail(self):
        cases=[
          ("UPDATE worker_leases SET expires_at=?",(self.f.at(-1),)),
          ("UPDATE worker_leases SET invalidated_at=?,state='INVALIDATED'",(self.f.at(-4),)),
          ("INSERT INTO task_fencing VALUES(?,?,?,?)",(self.f.task,"foreign",1,self.f.at(-2))),
          ("UPDATE agent_slots SET holder=?",(self.f.worker,)),
          ("UPDATE spawn_outbox SET host_actor_id='foreign'",()),
          ("UPDATE spawn_outbox SET attempt_id='foreign'",()),
          ("UPDATE spawn_outbox SET ack_error='bad'",()),
          ("DELETE FROM leases WHERE path=?",(self.f.target,))]
        for sql,args in cases:
            with self.subTest(sql=sql):
                self.f.db.execute("SAVEPOINT neg");self.f.db.execute(sql,args)
                with self.assertRaises(ValueError):self.check()
                self.f.db.execute("ROLLBACK TO neg");self.f.db.execute("RELEASE neg")

    def test_release_between_registration_and_request_fails(self):
        self.f.append_slot_event("SLOT_RELEASE","",self.f.run,-4)
        with self.assertRaisesRegex(ValueError,"OWNER_ENDED_BEFORE_PUBLICATION"):self.check()

    def test_start_before_ack_or_claim_identity_fails(self):
        for eid,field,value in ((self.start,"ts",self.f.at(-45)),(self.claim,"agent","foreign")):
            self.f.db.execute("SAVEPOINT neg")
            self.f.db.execute("UPDATE events SET "+field+"=? WHERE event_id=?",(value,eid))
            with self.assertRaises(ValueError):self.check()
            self.f.db.execute("ROLLBACK TO neg");self.f.db.execute("RELEASE neg")

    def test_full_journal_check_is_not_replaced_by_card_registration(self):
        p=self.f.root/("work/transactions/"+self.txid+".json")
        tx=json.loads(p.read_text());self.seal_tx(tx,wrong_journal=True)
        # Recompute the fixture's registration authority from the changed signed card;
        # the frozen grant worker-scope reader must still reject the journal digest.
        self.f.db.execute("DELETE FROM events WHERE event_id=?",(self.registration,))
        prepared=self.f.prepared()["payload"]
        self.f.db.execute("INSERT INTO events(event_id,ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?,?)",
           (self.registration,self.f.at(-5),"PROGRESS",self.f.task,self.f.run,"","main","",json.dumps(prepared)))
        with self.assertRaisesRegex(ValueError,"TASK_ADMISSION_JOURNAL_DIGEST"):self.check()

    def granted(self):
        eid=self.event("BUILD_GRANTED",-2,dict(class_="B2",tokens=1,drain=True,
                   resource_lock_receipt={"fixture":True},paid_input_batch={"fixture":True}),build=self.bid)
        self.change_payload(eid,lambda p:p.update({"class":p.pop("class_")}))
        self.f.db.execute("UPDATE builds SET state='RUNNING',started_at=?,tokens=1 WHERE build_id=?",(self.f.at(-2),self.bid))
        return eid

    def test_actual_grant_owner_matches_request_and_r126_dispatch(self):
        req=self.check();eid=self.granted()
        result=batch.producer().grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                      module="FinitePGroups.FrontierR4.NormFixture",through=self.f.at(-1))
        self.assertEqual(result,dict(req,grant_event=eid))
        self.assertEqual(result["science_native_grant"]["request"]["event"]["event_id"],self.request)
        self.change_payload(eid,lambda p:p.update(tokens=2))
        with self.assertRaisesRegex(ValueError,"ORIGINAL_NATIVE_BROKER_GRANT"):
            science.grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                        module="FinitePGroups.FrontierR4.NormFixture")

    def test_historical_grant_survives_later_release_and_slot_reuse(self):
        self.granted()
        result=science.grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                         module="FinitePGroups.FrontierR4.NormFixture",through=self.f.at(-1))
        self.f.db.execute("UPDATE builds SET state='DONE',tokens=0,finished_at=? WHERE build_id=?",(self.f.at(-1),self.bid))
        self.f.db.execute("UPDATE tasks SET state='DONE'")
        self.f.db.execute("UPDATE worker_leases SET state='INVALIDATED',invalidated_at=?",(self.f.at(0),))
        self.f.db.execute("UPDATE agent_slots SET holder='reused',task_id='reused'")
        self.f.append_slot_event("SLOT_RELEASE","",self.f.run,0)
        again=science.grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                     module="FinitePGroups.FrontierR4.NormFixture",through=self.f.at(-1),original_grant=result)
        self.assertEqual(result,again)
        with self.assertRaises(ValueError):batch.live_owner(self.f.db,self.f.task,self.f.run)

    def test_candidate_paid_parent_dispatch_reaches_versioned_reader(self):
        # Dispatch-only fixture: deliberately stop at the selected reader.
        # This does not assert a modern published artifact already exists.
        from importlib.util import spec_from_file_location,module_from_spec
        import asset_math_io as io
        import scoped_leaf_producer_r12 as legacy
        import theorem_tree_leaf as leaf
        spec=spec_from_file_location("candidate_paid_parent_dispatch_fixture",HERE/"scoped_parent_setup_r12.py")
        parent=module_from_spec(spec);sys.modules[spec.name]=parent;spec.loader.exec_module(parent)
        output=leaf.paths(self.f.root,self.bid,"FinitePGroups.FrontierR4.NormFixture")[0]["output"]
        output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(b"{}")
        subject=SimpleNamespace(parent_build=self.bid,parent_module="FinitePGroups.FrontierR4.NormFixture")
        class SelectedVersionedReader(Exception):pass
        with patch.object(io.prior_native,"require_build"), \
             patch.object(batch.producer(),"recorded_native_publication",side_effect=SelectedVersionedReader) as selected, \
             patch.object(legacy,"recorded_native_publication",side_effect=AssertionError("legacy selected")):
            with self.assertRaises(SelectedVersionedReader):parent.paid_parent(self.f.root,self.f.db,subject)
        self.assertEqual(selected.call_count,1)
        self.assertEqual(selected.call_args.args[2]["build_id"],self.bid)
        self.assertEqual(Path(parent.paid_parent.__code__.co_filename).resolve(),HERE/"scoped_parent_setup_r12.py")

    def test_no_legacy_authority_widening(self):
        self.assertFalse(science.applies(dict(build_kind="LEAN_FRESH_ARTIFACT",
                task_id="TASK-FRONTIER-20261119-R12-P02-LEGACY")))
        self.assertFalse(science.applies(dict(build_kind="LEAN_FILE",task_id=self.f.task)))
        # The legacy function body remains byte-for-byte after the new dispatch prelude.
        base=(ROOT/"work/session/R12-20261119/r131-native-grant-compatibility/baseline/scoped_leaf_producer_r126.py").read_text()
        new=(HERE/"scoped_leaf_producer_r126.py").read_text()
        def body(source):
            start=source.index("    import asset_math_io as io",source.index("def _grant_owner("))
            end=source.index("\n\ndef supervisor_identity",start)
            return source[start:end]
        self.assertEqual(body(base),body(new))
        import scoped_leaf_producer_r12 as old
        with self.assertRaisesRegex(ValueError,"REGISTERED_P02_SUCCESSOR_REQUIRED"):
            old.grant_owner(self.f.root,self.f.db,self.row(),direct_output=True,
                            module="FinitePGroups.FrontierR4.NormFixture",prospective=True)

if __name__=="__main__":
    unittest.main(verbosity=2)
