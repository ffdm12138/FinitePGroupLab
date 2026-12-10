"""Recovered native task creation is authenticated without changing historical scope rules."""
from pathlib import Path
from tempfile import TemporaryDirectory
import copy
import hashlib
import json
import unittest
from unittest.mock import patch

import asset_math_io as io
import scoped_leaf_producer_r12 as native
import transactions


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True), encoding="utf-8")


class RecoveredTaskAdmission(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.module = "FinitePGroups.FrontierR4.X"
        self.task = "TASK-FRONTIER-20261119-R12-P02-RECOVERED-X"
        self.row = {"task_id":self.task, "run_id":"RUN-R12-P02-RECOVERED-X-01"}
        self.rel = "docs/dispatch/tasks.jsonl"
        self.ledger = self.root / self.rel
        self.ledger.parent.mkdir(parents=True)
        self.prior = b'{"task_id":"OLD"}\r\n'
        self.ledger.write_bytes(self.prior)
        self.card = {"task_id":self.task, "target":"one original", "lane":"verification",
                     "owner_role":"CHILD_WORKER", "write_set":[
                         "FinitePGroups/FrontierR4/X.lean", ".lake/build/lib/lean/FinitePGroups/FrontierR4/X.olean"]}
        self.claim = {"ts":"2026-11-20T01:00:00Z", "payload":json.dumps({
            "target":"one original","lane":"verification","owner_role":"CHILD_WORKER"})}
        self.directory = self.root / "work/transactions"

    def make(self, n, rollback, *, old=None, card=None):
        txid = "TX-R12-P02-RECOVERED-X-" + str(n).zfill(2)
        raw = self.prior if old is None else old
        self.ledger.write_bytes(raw)
        h = hashlib.sha256(raw).hexdigest()
        capture = {"schema":"SHARED_PROJECTION_WRITE_CAPTURE_V1","operation":"TRANSACTION:"+txid,
                   "manifest_present":True,"before":{self.rel:{"size":len(raw),"sha256":h}}}
        def tick(s):return "2026-11-20T00:"+str(n).zfill(2)+":"+str(s).zfill(2)+"Z"
        tx = {"transaction_id":txid,"task_id":self.task,"actor":"main","state":"VALIDATED",
              "created_at":tick(0),"validated_at":tick(1),"expected_writes":[self.rel],"files_changed":[],
              "operations_applied":[],"operations":[{"op":"CREATE_FOLLOWUP_TASK","record":card or self.card}],
              "projection_journal_before":capture,"handoff_sha256":""}
        path = self.directory/(txid+".json")
        with patch.object(transactions,"now_iso",return_value=tick(2)):
            transactions.transaction_prepare_journal(path,self.root,tx,{self.rel:raw},[])
        tx = json.loads(path.read_bytes())
        if rollback:
            tx.update(state="ROLLED_BACK",recovery="STALE_APPLYING_ROLLED_BACK",recovered_at=tick(4),updated_at=tick(4))
        else:
            transactions.transaction_upsert_jsonl(self.ledger,"task_id",tx["operations"][0]["record"])
            tx.update(state="COMMITTED",applied_at=tick(4),updated_at=tick(4),files_changed=[self.rel],
                      operations_applied=["CREATE_FOLLOWUP_TASK"],ledger_hash_before={self.rel:h},
                      ledger_hash_after={self.rel:hashlib.sha256(self.ledger.read_bytes()).hexdigest()},
                      receipt="work/receipts/"+txid+".receipt.json")
            dump(self.root/tx["receipt"],{k:tx[k] for k in ("transaction_id","task_id","state","applied_at",
                 "record_sha256","expected_writes","files_changed","operations_applied","handoff_sha256",
                 "ledger_hash_before","ledger_hash_after")})
        sig = hashlib.sha256(json.dumps(capture,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        tx.update(projection_journal_completed=True,projection_journal_result={"status":"EXACT_WRITES_RECONCILED",
                  "paths":[self.rel],"changed_entries":[] if rollback else [self.rel],"outcome":tx["state"],
                  "capture_sha256":sig})
        dump(path,tx)
        return path,tx

    def check(self, *, output=True, module=None):
        explicit = native._native_task_admission(self.root,self.row,self.claim,io)
        io._worker_scope(self.root,self.row,module or self.module,explicit,self.claim,direct_output=output)
        return explicit

    def test_untouched_single_create_keeps_implicit_default(self):
        self.make(1,False)
        with patch.object(native,"_other_task_creator",side_effect=AssertionError("unrelated scan")):
            self.assertEqual(self.check(),{})

    def test_genuine_rollback_then_commit_uses_the_existing_explicit_worker_scope(self):
        self.make(1,True)
        path,_ = self.make(2,False)
        with self.assertRaisesRegex(ValueError,"MAIN_COMMITTED_TASK_ADMISSION"):
            io._worker_scope(self.root,self.row,self.module,{},self.claim,direct_output=True)
        result = self.check()
        self.assertEqual(result["task_admission_transaction"],path.stem)
        self.assertEqual(self.check(output=False),result)
        evidence = result["original_task_admission"]
        self.assertEqual([x["state"] for x in evidence["records"]],["ROLLED_BACK","COMMITTED"])
        for item in [r["record"] for r in evidence["records"]]+[evidence["committed_receipt"]]:
            self.assertEqual(hashlib.sha256((self.root/item["path"]).read_bytes()).hexdigest(),item["sha256"])
        with self.assertRaisesRegex(ValueError,"WORKER_ORIGINAL_EXACT_SOURCE_SCOPE"):
            self.check(module="FinitePGroups.FrontierR4.Other")
        claim=self.claim["payload"];self.claim["payload"]=claim.replace("one original","other owner")
        with self.assertRaisesRegex(ValueError,"WORKER_ORIGINAL_EXACT_SOURCE_SCOPE"):
            self.check()

    def test_every_predecessor_and_its_reconciled_backup_is_mandatory(self):
        one,_=self.make(1,True)
        self.make(2,True)
        last,_=self.make(3,False)
        self.assertEqual(self.check()["task_admission_transaction"],last.stem)
        one.unlink()
        with self.assertRaises((ValueError,OSError)):self.check()

    def test_missing_whole_predecessor_transaction_and_backup_or_ordinal_gap(self):
        self.make(2,False)
        with self.assertRaisesRegex(ValueError,'MISSING_NUMBERED_PREDECESSOR'):
            self.check()
        self.make(1,True)
        self.check()
        self.make(4,False)
        with self.assertRaisesRegex(ValueError,'MISSING_NUMBERED_PREDECESSOR'):
            self.check()

    def test_unknown_states_tampering_forged_recovery_and_rollbacks_after_commit(self):
        old,initial=self.make(1,True);new,committed=self.make(2,False)
        cuts=[('state','APPLYING'),('state','COMMITTED'),('actor','child'),('recovery','OTHER'),
              ('updated_at','2026-11-20T00:02:00Z'),('record_sha256','0'*64),('journal_sha256','0'*64),
              ('files_changed',[self.rel]),('operations_applied',['CREATE_FOLLOWUP_TASK']),
              ('projection_journal_completed',False),('projection_journal_result',dict(initial['projection_journal_result'],changed_entries=[self.rel])),
              ('projection_journal_before',dict(initial['projection_journal_before'],operation='OTHER')),
              ('backup_manifest',[dict(initial['backup_manifest'][0],backup='work/foreign.bin')]),
              ('task_id','OTHER'),('operations',[{"op":"CREATE_FOLLOWUP_TASK","record":dict(self.card,lane="wrong")}])]
        for key,value in cuts:
            with self.subTest(key=key,value=value):
                dump(old,dict(initial,**{key:value}))
                with self.assertRaises((ValueError,KeyError)):self.check()
        dump(old,initial)
        for key,value in [('state','VALIDATED'),('operations_applied',[]),('record_sha256','9'*64),('ledger_hash_after',{self.rel:'0'*64})]:
            with self.subTest(new=key):
                dump(new,dict(committed,**{key:value}))
                with self.assertRaises((ValueError,KeyError)):self.check()

    def test_conflicting_or_missing_receipts_and_changed_real_backup_fail(self):
        old,first=self.make(1,True);_,last=self.make(2,False)
        bak=self.root/first['backup_manifest'][0]['backup'];bak.write_bytes(b'x'*len(self.prior))
        with self.assertRaises(ValueError):self.check()
        bak.write_bytes(self.prior)
        wrong=self.root/'work/receipts'/(old.stem+'.receipt.json');dump(wrong,{'state':'COMMITTED'})
        with self.assertRaises(ValueError):self.check()
        wrong.unlink()
        wrong=self.root/'work/receipts'/(old.stem+'.rollback.receipt.json');dump(wrong,{})
        with self.assertRaises(ValueError):self.check()
        wrong.unlink()
        (self.root/last['receipt']).unlink()
        with self.assertRaises((OSError,ValueError)):self.check()

    def test_off_family_create_same_task_and_numbered_duplicate_refused(self):
        self.make(1,True);_,last=self.make(2,False)
        phantom=self.directory/'TX-NONSTANDARD.json'
        dump(phantom,dict(last,transaction_id=phantom.stem))
        with self.assertRaisesRegex(ValueError,'OTHER_CREATOR'):self.check()
        phantom.write_text(phantom.read_text().replace("RECOVERED-X","RECOVERED-"+chr(92)+"u0058"))
        with self.assertRaisesRegex(ValueError,'OTHER_CREATOR'):self.check()
        phantom.unlink()
        self.make(3,False)
        with self.assertRaisesRegex(ValueError,'ADMISSION_CHAIN'):self.check()

    def test_off_family_creator_with_official_operation_alias_refused(self):
        self.make(1,True);_,last=self.make(2,False)
        phantom=self.directory/'TX-OTHER-ALIAS.json'
        creation=last['operations'][0]
        for op in ({'operation':'create_followup_task','record':creation['record']},
                   {'op':'create_followup_task','record':creation['record']}):
            with self.subTest(operation=op):
                dump(phantom,dict(last,transaction_id=phantom.stem,operations=[op]))
                with self.assertRaisesRegex(ValueError,'OTHER_CREATOR'):
                    self.check()

    def test_freshly_sealed_but_preexisting_task_or_different_operation_refused(self):
        previous=(json.dumps(self.card)+'\n').encode()
        self.make(1,True,old=previous);self.make(2,False)
        with self.assertRaisesRegex(ValueError,'NOT_NEW'):self.check()
        self.make(1,True,card=dict(self.card,target="different earlier authority"))
        with self.assertRaisesRegex(ValueError,'ADMISSION_CHAIN'):self.check()

    def test_claim_must_follow_both_durable_terminal_windows(self):
        self.make(1,True);self.make(2,False)
        self.claim['ts']='2026-11-20T00:02:03Z'
        with self.assertRaisesRegex(ValueError,'RECOVERED_ADMISSION_WINDOW'):self.check()
