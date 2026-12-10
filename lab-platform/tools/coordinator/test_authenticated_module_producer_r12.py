"""Historical worker authority fixtures. All writes are isolated and no compiler is launched."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import ordinary_module_evidence as asset
import builds
from worker_protocol import build_request_digest


def stamp(seconds):
    return f"2026-01-01T00:00:{seconds:02d}Z"


def write(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record), encoding="utf-8")


class AuthenticatedModuleProducerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts,event_type,task_id,run_id,build_id,agent,payload);
        CREATE TABLE worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,state,issued_at,
            expires_at,last_heartbeat,invalidated_at,fencing_generation INTEGER,attempt_id);
        CREATE TABLE task_fencing(task_id,fencing_generation INTEGER,current_attempt_id,updated_at);
        CREATE TABLE agent_slots(slot_id,task_id,role,holder,claimed_at);
        CREATE TABLE spawn_outbox(slot_id,task_id,role,host_actor_id,created_at,acked_at,ack_error,
            state,attempt_id);
        CREATE TABLE build_request_ingestions(request_id,request_sha256,request_path,build_id,ingested_at,status);
        """)
        self.module = "FinitePGroups.Example"
        self.task, self.run, self.worker = "TASK-FIXTURE", "RUN-FIXTURE-01", "/root/example"
        reqid, bid, lid = "BR-FIXTURE", "B-FIXTURE", "LEASE-FIXTURE"
        self.req = {"schema_version":"BUILD_REQUEST_V1","request_id":reqid,"task_id":self.task,
            "run_id":self.run,"worker_id":self.worker,"lease_id":lid,"build_kind":"LAKE_MODULE",
            "target":self.module,"reason":"isolated fixture","priority":1,"expected_artifact":"",
            "source_fingerprint":"a"*64,"created_at":stamp(6)}
        self.req["request_sha256"] = build_request_digest(self.req)
        self.reqfile = self.root / "work/build_requests/inbox" / (reqid + ".json")
        write(self.reqfile, self.req)
        self.submit = {k:self.req[k] for k in ("request_id","request_sha256","task_id","run_id","worker_id","lease_id")}
        self.submit.update(schema_version="BUILD_REQUEST_SUBMISSION_V1",status="SUBMITTED",
                           main_ingestion_required=True,submitted_at=stamp(7),lease_token_sha256="b"*64)
        self.submitfile = builds.build_request_receipt_path(self.root,reqid,"submit")
        write(self.submitfile, self.submit)
        self.row = {k:self.req[k] for k in ("task_id","run_id","worker_id","lease_id","build_kind","source_fingerprint")}
        self.row.update(build_id=bid,source_request_id=reqid,source_request_sha256=self.req["request_sha256"],
            request_path=self.reqfile.relative_to(self.root).as_posix(),admission_status="ACCEPTED",
            validated_target=self.module,command_origin="MAIN_CANONICAL_BUILDER",provenance_status="LEASE_AND_SCOPE_VALIDATED",
            join_of="",refusal_reason="",historical_predecessor_id="",revalidation_reason="",trigger_type="",
            checkpoint_ref="",content_key="fixture-content",created_at=stamp(8),started_at=stamp(10),finished_at=stamp(15))
        self.row["class"]="B2"
        self.row["intent_key"]=builds.canonical_build_intent_key(self.task,"LAKE_MODULE",self.module,"a"*64)
        self.txid="TX-FIXTURE-01"
        task={"task_id":self.task,"owner_role":"CHILD_WORKER","write_set":["FinitePGroups/Example.lean"],
              "read_set":["FinitePGroups/"],"lane":"verification","target":"isolated module"}
        self.tx={"transaction_id":self.txid,"task_id":self.task,"actor":"main","state":"APPLYING",
            "operations":[{"op":"CREATE_FOLLOWUP_TASK","record":task}],"expected_writes":["docs/dispatch/tasks.jsonl"],
            "handoff_sha256":"","projection_journal_before":{"fixture":"sealed"},"files_changed":[],"operations_applied":[]}
        self.txfile=self.root/"work/transactions"/(self.txid+".json")
        self.receiptfile=self.root/"work/receipts"/(self.txid+".receipt.json")
        self.seal_transaction()
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (lid,self.task,self.run,self.worker,"b"*64,"INVALIDATED",stamp(2),stamp(29),stamp(11),stamp(18),
             0,"ATTEMPT-"+self.run))
        self.db.execute("INSERT INTO agent_slots VALUES(?,?,?,?,?)",("SLOT",self.task,"root_child",self.worker,stamp(4)))
        self.db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?)",
            ("SLOT",self.task,"root_child",self.worker,stamp(4),stamp(5),"","ACKED",""))
        self.db.execute("INSERT INTO build_request_ingestions VALUES(?,?,?,?,?,?)",
            (reqid,self.req["request_sha256"],self.row["request_path"],bid,stamp(8),"INGESTED"))
        self.event(10,2,"CLAIM",self.task,self.run,"",self.worker,
                   {k:task[k] for k in ("lane","target","owner_role")})
        self.event(20,3,"PROGRESS",self.task,self.run,"","",{"state":"RUNNING"})
        self.event(30,4,"SLOT_CLAIM",self.task,self.worker,"","",
                   {"role":"root_child","slot_id":"SLOT","identity_bound":True})
        request={k:self.row[k] for k in ("class","content_key","command_origin","build_kind","validated_target","intent_key")}
        request.update(state="QUEUED",target=self.module)
        self.event(40,8,"BUILD_REQUEST",self.task,self.run,bid,"",request)
        self.event(50,8,"BUILD_ADMISSION","","",bid,"",{"admission_status":"ACCEPTED",
                   "content_key":self.row["content_key"],"refusal_reason":""})
        holder="BUILD:"+bid+":B2"
        self.grant={"class":"B2","drain":True,"tokens":1,"resource_lock_receipt":{
            "schema":builds.lean_lock.SCHEMA,"evidence_kind":"ACQUIRED_HANDLE","holder":holder,
            "identity":{"dev":1,"ino":2,"size":len(holder.encode()),"mtime_ns":3,"ctime_ns":4}}}
        self.event(60,10,"BUILD_GRANTED",self.task,self.run,bid,"",self.grant)
        self.event(70,15,"BUILD_PASS",self.task,self.run,bid,"",{})

    def event(self, number, second, kind, task, run, build, agent, payload):
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",
                        (number,stamp(second),kind,task,run,build,agent,json.dumps(payload)))

    def seal_transaction(self):
        tx=self.tx
        for key in ("updated_at","applied_at","record_sha256","journal_sha256","projection_journal_result",
                    "projection_journal_completed","ledger_hash_before","ledger_hash_after","receipt"):
            tx.pop(key,None)
        tx.update(state="APPLYING",files_changed=[],operations_applied=[])
        tx["journal_sha256"]=asset.evidence_io.digest(tx)
        tx["record_sha256"]=asset.evidence_io.digest(tx)
        tx.update(state="COMMITTED",applied_at=stamp(1),files_changed=tx["expected_writes"],
                  operations_applied=["CREATE_FOLLOWUP_TASK"],ledger_hash_before={},ledger_hash_after={},
                  receipt=self.receiptfile.relative_to(self.root).as_posix(),
                  projection_journal_completed=True,projection_journal_result={"fixture":"postcommit"})
        write(self.txfile,tx)
        write(self.receiptfile,{k:tx[k] for k in ("transaction_id","task_id","state","applied_at","record_sha256",
            "expected_writes","files_changed","operations_applied","handoff_sha256","ledger_hash_before","ledger_hash_after")})

    def check(self, **locator):
        event=self.db.execute("SELECT * FROM events WHERE event_id=70").fetchone()
        asset._authenticated_worker_module(self.root,self.db,self.row,self.module,locator,event)

    def test_original_pass_precedes_revoke_and_new_fence(self):
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            ("NEW",self.task,"RUN-FIXTURE-02",self.worker,"c"*64,"ACTIVE",stamp(20),stamp(50),
             stamp(20),"",1,"ATTEMPT-RUN-FIXTURE-02"))
        self.db.execute("INSERT INTO task_fencing VALUES(?,?,?,?)",
            (self.task,1,"ATTEMPT-RUN-FIXTURE-02",stamp(20)))
        self.check()
        self.check(task_admission_transaction=self.txid)

    def test_current_origin_with_original_fence(self):
        self.db.execute("UPDATE worker_leases SET state='ACTIVE',invalidated_at=''")
        self.check()

    def test_request_mutation_rejected(self):
        self.req["target"]="FinitePGroups.Another"
        write(self.reqfile,self.req)
        with self.assertRaisesRegex(ValueError,"WORKER_REQUEST"): self.check()

    def test_token_from_another_attempt_rejected(self):
        self.submit["lease_token_sha256"]="c"*64
        write(self.submitfile,self.submit)
        with self.assertRaisesRegex(ValueError,"ORIGINAL_WORKER_LEASE_WINDOW"): self.check()

    def test_lease_revoked_during_build(self):
        self.db.execute("UPDATE worker_leases SET invalidated_at=?",(stamp(14),))
        with self.assertRaisesRegex(ValueError,"ORIGINAL_WORKER_LEASE_WINDOW"): self.check()

    def test_lease_expiry_during_build(self):
        self.db.execute("UPDATE worker_leases SET expires_at=?",(stamp(15),))
        with self.assertRaisesRegex(ValueError,"ORIGINAL_WORKER_LEASE_WINDOW"): self.check()

    def test_second_attempt_overlaps_original_pass(self):
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            ("NEW",self.task,"RUN-FIXTURE-02",self.worker,"c"*64,"ACTIVE",stamp(13),stamp(50),
             stamp(14),"",1,"ATTEMPT-RUN-FIXTURE-02"))
        with self.assertRaisesRegex(ValueError,"CONFLICTING_WORKER_ATTEMPT"): self.check()

    def test_same_run_second_lease_rejected(self):
        self.db.execute("INSERT INTO worker_leases SELECT * FROM worker_leases")
        with self.assertRaisesRegex(ValueError,"UNIQUE_WORKER_ATTEMPT_LEASE"): self.check()

    def test_wrong_historical_fence_rejected(self):
        self.db.execute("UPDATE worker_leases SET fencing_generation=5")
        with self.assertRaisesRegex(ValueError,"FENCE_HISTORY"): self.check()

    def test_coalesced_or_later_ingestion_rejected(self):
        self.db.execute("UPDATE build_request_ingestions SET ingested_at=?",(stamp(16),))
        with self.assertRaisesRegex(ValueError,"GRANT_CHRONOLOGY"): self.check()
        self.db.execute("UPDATE build_request_ingestions SET status='ALREADY_INGESTED'")
        with self.assertRaisesRegex(ValueError,"UNIQUE_ORIGINAL_INGESTION"): self.check()

    def test_duplicate_grant_rejected(self):
        self.event(62,11,"BUILD_GRANTED",self.task,self.run,self.row["build_id"],"",self.grant)
        with self.assertRaisesRegex(ValueError,"UNIQUE_ORIGINAL_MODULE_GRANT"): self.check()

    def test_unbound_acquisition_rejected(self):
        self.grant["resource_lock_receipt"]["identity"]["ino"]=0
        self.db.execute("UPDATE events SET payload=? WHERE event_id=60",(json.dumps(self.grant),))
        with self.assertRaisesRegex(ValueError,"LOCK_RECEIPT_IDENTITY"): self.check()

    def test_alien_or_unacknowledged_slot_rejected(self):
        self.db.execute("UPDATE spawn_outbox SET host_actor_id='/root/other'")
        with self.assertRaisesRegex(ValueError,"ACKNOWLEDGED_SLOT"): self.check()
        self.db.execute("UPDATE spawn_outbox SET host_actor_id=?,state='PENDING'",(self.worker,))
        with self.assertRaisesRegex(ValueError,"ACKNOWLEDGED_SLOT"): self.check()

    def test_early_ambiguous_reconciliation_rejected(self):
        self.event(35,5,"SLOT_RELEASE","","","","",{"reconcile":True,"released":1})
        with self.assertRaisesRegex(ValueError,"SLOT_RELEASED_OR_AMBIGUOUS"): self.check()

    def test_unauthorized_read_set_and_wrong_claim_rejected(self):
        self.tx["operations"][0]["record"]["write_set"]=["tools/coordinator/"]
        self.seal_transaction()
        with self.assertRaisesRegex(ValueError,"ORIGINAL_EXACT_SOURCE_SCOPE"): self.check()

    def test_journal_tamper_rejected(self):
        self.tx["projection_journal_before"]={"unsealed":"substitution"}
        write(self.txfile,self.tx)
        with self.assertRaisesRegex(ValueError,"JOURNAL_DIGEST"): self.check()

    def test_receipt_tamper_rejected(self):
        receipt=json.loads(self.receiptfile.read_text(encoding="utf-8"))
        receipt["record_sha256"]="0"*64
        write(self.receiptfile,receipt)
        with self.assertRaisesRegex(ValueError,"ADMISSION_WINDOW"): self.check()

    def test_other_actor_claim_during_build_rejected(self):
        self.event(65,12,"CLAIM",self.task,"RUN-COMPETITOR","","/root/other",{})
        with self.assertRaisesRegex(ValueError,"OWNERSHIP_ENDED_BEFORE_PASS"): self.check()
