"""R126 transaction/ownership regressions. All altered state is in the temporary fixture."""
import transaction_validation
import argparse
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "work/session/R12-20261119/r126-typed-resource-admission"
if "--staged" in sys.argv:
    sys.argv.remove("--staged")
    sys.path.insert(0,str(SCOPE / "staged"))
if "--recovery-staged" in sys.argv:
    sys.argv.remove("--recovery-staged")
    sys.path.insert(0,str(SCOPE / "recovery-staged"))
import stage_policy as sp
import policy_update as pu
import transactions
from store import connect, rec_to_row

FOLDER = "work/session/R12-20261119/r126-no-clock-native-runtime/"
PROPOSAL = FOLDER + "apply-admission.json"
REQUEST = "work/session/R12-20261119/r126-resource-broker-policy/typed-zero-duration-request.json"
STAGE = sp.StageSnapshot(sp.STAGE_B,"fixture",True,sp.PERF_UNPAID)
TID = sp.R126_RESOURCE_TASK
RUN = "UNIT-R126"
STAMP = datetime.now(timezone.utc).isoformat()

class ResourceAdmission(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="resource-admission-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ops = json.loads((ROOT/PROPOSAL).read_bytes())
        self.card = self.ops[0]["record"]
        self.request = json.loads((ROOT/REQUEST).read_bytes())
        self.request["run_id"] = RUN
        self.raw = (ROOT/pu.POLICY_REL).read_bytes()
        if tomllib.loads(self.raw.decode())["build_resources"]["MAX_DURATION_SECONDS"] == 0:
            reset = dict(self.request,expected_policy_sha256=pu._digest(self.raw),
                         expected_resource_policy=self.request["resource_policy"],
                         resource_policy=self.request["expected_resource_policy"])
            self.raw = pu.resources.replace_budget_policy(self.raw,reset)
        self.request["expected_policy_sha256"] = pu._digest(self.raw)
        self.policy = self.root/pu.POLICY_REL
        self.policy.parent.mkdir()
        self.policy.write_bytes(self.raw)
        self.db = self.root/".coord/state.sqlite"
        self.cx = connect(self.db,self.root)
        self.addCleanup(self.cx.close)
        authority = self.request["authority"]["path"]
        (self.root/authority).parent.mkdir(parents=True)
        shutil.copyfile(ROOT/authority,self.root/authority)
        self.request["authority"]["sha256"] = pu._digest((self.root/authority).read_bytes())
        self.ledger = self.root / "docs/dispatch/tasks.jsonl"
        self.ledger.parent.mkdir(parents=True,exist_ok=True)
        self.ledger.write_text("")
        patcher = patch.object(sp,"current_stage",return_value=STAGE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_json(self, rel, value):
        p = self.root / rel
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(json.dumps(value),encoding="utf8")

    def persist(self):
        # The transaction envelope is a fixture. The record, normal projection
        # and original Main APPLYING hash verification follow production code.
        txid = "TX-" + TID.split("-",3)[3] + "-01"
        receipt = "work/receipts/" + txid + ".receipt.json"
        initial = json.loads((ROOT/"work/transactions/TX-R122-P02-R126-TYPED-RESOURCE-ADMISSION-01.json").read_bytes())
        tx = dict(initial,task_id=TID,transaction_id=txid,operations=self.ops,receipt=receipt)
        after = {"record_sha256","updated_at","applied_at","ledger_hash_before","ledger_hash_after",
                 "receipt","projection_journal_result","projection_journal_completed"}
        body = {k:v for k,v in tx.items() if k not in after}
        body.update(state="APPLYING",files_changed=[],operations_applied=[])
        digest = hashlib.sha256(json.dumps(body,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
        tx["record_sha256"] = digest
        self.txrel = "work/transactions/" + txid + ".json"
        self.receiptrel = receipt
        self.write_json(self.txrel,tx)
        self.write_json(receipt,dict(state="COMMITTED",task_id=TID,transaction_id=txid,
                      operations_applied=["CREATE_FOLLOWUP_TASK"],files_changed=["docs/dispatch/tasks.jsonl"],
                      record_sha256=digest))
        row = rec_to_row(self.card)
        columns = ",".join(row)
        placeholders = ",".join("?" for k in row)
        self.cx.execute(f"INSERT INTO tasks({columns}) VALUES({placeholders})",tuple(row.values()))
        self.ledger.write_text(json.dumps(self.card)+"\n")
        return self.row()

    def row(self):
        return self.cx.execute("SELECT * FROM tasks WHERE task_id=?",(TID,)).fetchone()

    def book(self):
        self.persist()
        self.cx.execute("UPDATE tasks SET state='RUNNING',owner_run_id=? WHERE task_id=?",(RUN,TID))
        for dep in self.card["depends_on"]:
            self.cx.execute("INSERT INTO tasks(task_id,state) VALUES(?,'DONE')",(dep,))
        self.cx.execute("INSERT INTO leases VALUES(?,?,?,?,?)",(pu.POLICY_REL,TID,RUN,1,STAMP))
        self.cx.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
                        "state,issued_at,expires_at,last_heartbeat,fencing_generation,attempt_id) "
                        "VALUES('L',?,?,'W','fixture','ACTIVE',?,?,?,0,'A')",
                        (TID,RUN,STAMP,(datetime.now(timezone.utc)+timedelta(minutes=20)).isoformat(),STAMP))
        self.cx.execute("INSERT INTO agent_slots(slot_id,holder,role,task_id,state,claimed_at,heartbeat) "
                        "VALUES('S','W','root_child',?,'HELD',?,?)",(TID,STAMP,STAMP))
        self.cx.execute("INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,host_actor_id,"
                        "role,state,created_at,acked_at) VALUES('O',?,'','S','W','root_child','ACKED',?,?)",
                        (TID,STAMP,STAMP))
        self.cx.commit()

    def invoke(self, action):
        cmd = argparse.Namespace(root=str(self.root),db=str(self.db),actor="main",_control_plane="main",
                  policy_action=action,transaction_id=self.request["transaction_id"],
                  expected_sha256=pu.policy_sha256(self.root))
        if action=="prepare":
            self.write_json("work/request.json",self.request)
            cmd.request_file="work/request.json"
            cmd.request_sha256=pu._digest((self.root/cmd.request_file).read_bytes())
        buf=io.StringIO()
        with redirect_stdout(buf),redirect_stderr(buf):
            rc=pu.cmd_policy_update(cmd)
        return rc,buf.getvalue()

    def test_original_transaction_create_validate_apply_sync(self):
        import ctypes
        import tasks
        from test_stage_policy import StageFixture
        short=ctypes.create_unicode_buffer(4096)
        self.assertTrue(ctypes.windll.kernel32.GetShortPathNameW(str(self.root),short,len(short)))
        with patch.object(tempfile,"tempdir",short.value):
            fixture=StageFixture()
            self.addCleanup(fixture.doCleanups)
            fixture.setUp()
            try:
                txid = "TX-" + TID.split("-",3)[3] + "-01"
                base = ["transaction","--actor","main"]
                args = ["--transaction-id",txid]
                rc,msg=fixture.command(base+["create",*args,"--task-id",TID,
                            "--operations",json.dumps(self.ops),"--expected-writes",
                            json.dumps(["docs/dispatch/tasks.jsonl"])])
                self.assertEqual(rc,0,msg)
                for op in ("validate","apply"):
                    rc,msg=fixture.command(base+[op,*args])
                    self.assertEqual(rc,0,msg)
                tasks.sync_jsonl(fixture.conn, fixture.root/"docs/dispatch/tasks.jsonl")
                row=fixture.row(TID)
                self.assertTrue(sp.dispatch_allowed(STAGE,fixture.root,row))
                self.assertTrue(sp._committed_maintenance(fixture.root,row))
            finally:
                fixture.doCleanups()

    def test_frozen_proposal_receipt_and_persisted_shape(self):
        self.assertTrue(sp._r126_signed_card(self.card))
        self.assertEqual(transaction_validation.followup_task_stage_errors(self.cx,self.root,self.ops),[])
        self.assertFalse(sp.dispatch_allowed(STAGE,self.root,self.card))
        row=self.persist()
        self.assertTrue(sp.dispatch_allowed(STAGE,self.root,row))
        self.assertEqual(row["value_basis"],self.card["value_basis"].upper())
        self.assertEqual(sp.preflight_error(self.cx,self.root,row),"")
        self.assertFalse(sp.dispatch_allowed(sp.StageSnapshot(sp.STAGE_C,"x",True),self.root,row))
        for key,value in (("task_class","INTEGRATION"),("read_set",[]),("write_set",["config"]),
                          ("task_id",TID+"-OTHER"),("parent_id","OTHER"),("requires_proof_route",True),
                          ("owner_role","MAIN_INLINE"),("acceptance_condition","shorter")):
            bad=dict(self.card,**{key:value})
            with self.subTest(key=key):
                self.assertFalse(sp.dispatch_allowed(STAGE,self.root,bad,proposing=True))
        self.cx.execute("UPDATE tasks SET read_set='[]' WHERE task_id=?",(TID,))
        self.assertFalse(sp.dispatch_allowed(STAGE,self.root,self.row()))

    def test_uncommitted_or_changed_main_receipt_refused(self):
        self.persist()
        receipt=json.loads((self.root/self.receiptrel).read_bytes())
        receipt["record_sha256"]="0"*64
        self.write_json(self.receiptrel,receipt)
        self.assertFalse(sp.dispatch_allowed(STAGE,self.root,self.row()))

    def test_other_math_and_config_card_remain_rejected(self):
        other=dict(self.card,task_id=TID+"-DIFFERENT",task_class="INTEGRATION")
        self.assertFalse(sp.dispatch_allowed(STAGE,self.root,other,proposing=True))
        math=dict(self.card,task_id=TID+"-MATH",task_class="PROOF",build_class="B2")
        self.assertFalse(sp.dispatch_allowed(STAGE,self.root,math,proposing=True))

    def test_only_signed_numeric_difference(self):
        for update in (dict(schema=pu.REQUEST_SCHEMA),dict(schema="WRONG"),
                       dict(resource_policy=dict(self.request["resource_policy"],MAX_DURATION_SECONDS=False)),
                       dict(resource_policy=dict(self.request["resource_policy"],RESERVE_DISK_BYTES=0)),
                       dict(resource_policy=dict(self.request["resource_policy"],MAX_OUTPUT_BYTES=1)),
                       dict(expected_policy_sha256="0"*64)):
            with self.subTest(update=tuple(update)),self.assertRaises(pu.PolicyUpdateError):
                pu._replacement(self.raw,dict(self.request,**update))
        after=tomllib.loads(pu._replacement(self.raw,self.request).decode())
        wanted=tomllib.loads(self.raw.decode())
        wanted["build_resources"]["MAX_DURATION_SECONDS"]=0
        self.assertEqual(after,wanted)

    def test_actual_prepare_apply_and_rollback(self):
        self.book()
        rc,msg=self.invoke("prepare")
        self.assertEqual(rc,0,msg)
        self.assertEqual(self.policy.read_bytes(),self.raw)
        self.assertEqual(self.invoke("apply")[0],0)
        self.assertEqual(self.policy.read_bytes(),pu._replacement(self.raw,self.request))
        journal=json.loads(pu._journal_path(self.root,self.request["transaction_id"]).read_bytes())
        self.assertEqual(journal["state"],"COMMITTED")
        self.assertEqual(journal["owner_binding"]["slot_id"],"S")
        self.assertEqual(self.invoke("rollback")[0],0)
        self.assertEqual(self.policy.read_bytes(),self.raw)

    def test_rechecks_slot_lease_authority_and_dependency(self):
        self.book()
        owner=lambda:pu._owner(self.cx,self.root,self.request)
        original=owner()
        for first,undo,match in (
            ("UPDATE spawn_outbox SET state='PENDING'", "UPDATE spawn_outbox SET state='ACKED'","ACKED_SLOT"),
            ("UPDATE worker_leases SET state='RELEASED'", "UPDATE worker_leases SET state='ACTIVE'","WORKER_LEASE"),
            ("UPDATE tasks SET state='BLOCKED' WHERE state='DONE'","UPDATE tasks SET state='DONE' WHERE state='BLOCKED'","UNPAID"),
            ("UPDATE leases SET path='config'","UPDATE leases SET path='config/coordinator.toml'","EXACT_WORKER"),
            ("UPDATE agent_slots SET holder='foreign'","UPDATE agent_slots SET holder='W'","ACKED_SLOT")):
            self.cx.execute(first)
            with self.subTest(match=match),self.assertRaisesRegex(pu.PolicyUpdateError,match):
                owner()
            self.cx.execute(undo)
        self.cx.execute("UPDATE spawn_outbox SET outbox_id='NEW'")
        with self.assertRaisesRegex(pu.PolicyUpdateError,"AUTHORITY_CHANGED"):
            pu._owner(self.cx,self.root,self.request,previous_binding=original)
        other=dict(self.request,authority={"path":"THUNDER_GOAL_6PRO_R2_20261106.md","sha256":"a"*64})
        with self.assertRaisesRegex(pu.PolicyUpdateError,"EXACT_REQUIREMENT"):
            pu._owner(self.cx,self.root,other)

    def test_missing_commit_receipt_rolls_back_only_verified_event_and_projection(self):
        from projections import write_shared_projection_manifest, shared_projection_manifest_path
        self.book()
        write_shared_projection_manifest(self.root)
        self.assertEqual(self.invoke("prepare")[0],0)
        actual = pu.atomic_write_json
        receipt = self.root / "work/receipts" / (self.request["transaction_id"] + ".receipt.json")
        def interrupt(path,value):
            if Path(path) == receipt:
                raise SystemExit("test crash after official COMMITTED event")
            return actual(path,value)
        with patch.object(pu,"atomic_write_json",interrupt), self.assertRaises(SystemExit):
            self.invoke("apply")
        self.assertFalse(receipt.exists())
        journal_path = pu._journal_path(self.root,self.request["transaction_id"])
        journal = json.loads(journal_path.read_bytes())
        self.assertEqual(journal["state"],"COMMITTED")
        eid = journal["event_id"]
        event = self.cx.execute("SELECT payload FROM events WHERE event_id=?",(eid,)).fetchone()[0]
        self.cx.execute("UPDATE events SET payload='{}' WHERE event_id=?",(eid,))
        self.cx.commit()
        self.assertIn("EVENT_MISMATCH",self.invoke("recover")[1])
        self.cx.execute("UPDATE events SET payload=? WHERE event_id=?",(event,eid))
        self.cx.commit()
        ledger = shared_projection_manifest_path(self.root)
        original_ledger = ledger.read_bytes()
        data = json.loads(original_ledger)
        selected = next(entry for entry in data["files"] if entry["path"]==pu.POLICY_REL)
        selected["sha256"] = "b"*64
        ledger.write_text(json.dumps(data),encoding="utf8")
        self.assertIn("PROJECTION_DRIFT",self.invoke("recover")[1])
        ledger.write_bytes(original_ledger)
        receipt.parent.mkdir(exist_ok=True,parents=True)
        receipt.write_text('{"state":"OTHER"}',encoding="utf8")
        self.assertIn("RECEIPT_MISMATCH",self.invoke("recover")[1])
        self.assertEqual(self.policy.read_bytes(),pu._replacement(self.raw,self.request))
        receipt.unlink()
        rc,msg=self.invoke("recover")
        self.assertEqual(rc,0,msg)
        self.assertEqual(self.policy.read_bytes(),self.raw)
        self.assertFalse(receipt.exists())
        recovered=json.loads(journal_path.read_bytes())
        self.assertEqual(recovered["unreceipted_commit_event_id"],eid)
        self.assertEqual(recovered["state"],"ROLLED_BACK")

    def test_actual_apply_refuses_slot_replacement(self):
        self.book()
        self.assertEqual(self.invoke("prepare")[0],0)
        self.cx.execute("UPDATE spawn_outbox SET outbox_id='NEW'")
        self.cx.commit()
        rc,msg=self.invoke("apply")
        self.assertNotEqual(rc,0)
        self.assertIn("AUTHORITY_CHANGED",msg)
        self.assertEqual(self.policy.read_bytes(),self.raw)

if __name__=="__main__":
    unittest.main()
