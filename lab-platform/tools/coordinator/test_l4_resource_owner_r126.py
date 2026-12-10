"""R126 Main L4 transaction-resource path on a short real NTFS fixture, without kernel builds."""
import basis_portfolio
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT/"work/session/R12-20261119/r126-l4-resource-owned-maps"
if "--staged" in sys.argv:
    sys.argv.remove("--staged")
    sys.path.insert(0,str(SCOPE/"staged"))
import transactions
import build_resources
import lean_resource_lock
import performance_resource_scheduling_r122 as schedule
import scoped_leaf_producer_r12 as leaf
import scoped_l4_read_snapshot_r122 as snapshot
import theorem_tree_leaf as tree

@unittest.skipUnless(os.name=="nt","real Windows handles and mutex required")
class L4Maps(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="l4-resource-")
        self.addCleanup(td.cleanup)
        self.root=Path(td.name).resolve()
        for path in ("tools/coordinator","config",".coord/build_exit"):
            (self.root/path).mkdir(parents=True)
        shutil.copyfile(ROOT/"config/coordinator.toml",self.root/"config/coordinator.toml")
        self.pinned=self.root/"pinned"
        self.a=self.root/".lake/build/A.olean"
        self.b=self.root/".lake/build/B.olean"
        for path in (self.a,self.b,self.pinned/"lib/lean/Init.olean",self.pinned/"bin/test.dll"):
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(path.name.encode())
        self.db=sqlite3.connect(self.root/".coord/state.sqlite")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE builds(build_id,state,tokens)")
        self.db.commit()
        self.old1=self.original("B-A",[self.a])
        self.old2=self.original("B-B",[self.a,self.b])
        self.req={"transaction_id":"TX-L4-RESOURCE-FIXTURE","actor":"main",
                  "task_id":"FIXTURE","operations":[{"op":"FIXTURE_ONLY"}]}
        self.tid=self.req["transaction_id"]

    def original(self,bid,files):
        path=self.root/".coord/build_exit"/(bid+".module.setup.json")
        path.write_text(json.dumps({"importArts":{f.stem:[[str(f)]] for f in files}}),encoding="utf8")
        setup=tree.file_bytes(self.root,path)[1]
        parent={"module":"Example","historical_complete_map":None}
        inputs={"schema":"fixture","derived_setup":dict(setup),"toolchain":{"pinned":"fixture"},"parent":parent}
        actual=leaf.artifact_map_digest(self.root,path,self.pinned,reference=setup,parent=parent)
        return {"job":{"build_id":bid},"source":{"path":"Example.lean","sha256":"a"*64},
                "inputs":inputs,"setup_snapshot":setup,"artifact_map":actual}

    def open(self,stack):
        return transactions._l4_resources(self.root,self.db,self.tid,stack)

    def test_original_warm_and_cold_beyond_old_three_hours(self):
        binding=transactions._l4_transaction_binding(self.req)
        with ExitStack() as stack:
            check,held=self.open(stack)
            session=held.session
            window=stack.enter_context(snapshot.transaction_evaluation(self.root,binding,check_budget=check))
            self.assertTrue(window.transaction_assets.exact_owner())
            for old in (self.old1,self.old2,self.old1):
                # The old branches used started + three hours to reject work.
                with patch.object(leaf.time,"monotonic",return_value=session.started+10**7):
                    self.assertEqual(session.consume("Example",old,self.pinned),old["artifact_map"])
            window.verify_for_commit(binding)
            data=held.verify_for_commit(self.req)
            self.assertEqual(data["resource_owner"]["transaction"],self.tid)
            self.assertEqual(data["resource_owner"]["pid"],os.getpid())
            self.assertEqual(data["resource_owner"]["creation_filetime"],leaf._paid_batch_provider().process_created())
            self.assertEqual([r["counts"]["artifact_opens"] for r in session.rows],[3,1,0])
            self.assertEqual([r["counts"]["whole_map_hits"] for r in session.rows],[0,0,1])
            self.assertEqual(data["cold_full_hash"]["unlisted_files_hashed"],4)
            self.assertEqual(data["retained_setups"],2)
            self.assertEqual(data["fallbacks"],[])
            with self.assertRaises(OSError):
                self.a.open("rb+").close()
            with self.assertRaises(OSError):
                (self.root/"config/coordinator.toml").open("rb+").close()
        self.assertIsNone(session.maps.guard)
        with self.a.open("rb+") as stream:
            self.assertTrue(stream.writable())
        with self.assertRaisesRegex(ValueError,"SLOT_OR_OWNER_LOST|PAID_CONTEXT_CHANGED"):
            session.consume("Example",self.old1,self.pinned)

    def test_fabricated_slot_fails_without_native_ownership(self):
        with ExitStack() as stack:
            check=lambda:None
            with patch.object(schedule._ACTIVE_LOCAL,"current",((self.root,"L4",self.tid),check),create=True):
                with self.assertRaisesRegex(ValueError,"RESOURCE_OWNER_REQUIRED"):
                    transactions._L4PaidInputs(self.root,self.tid,check,stack)

    def test_real_slot_lost_fails_and_latches_until_exit(self):
        with ExitStack() as stack:
            check,held=self.open(stack)
            sess=held.session
            sess.consume("Example",self.old1,self.pinned)
            with patch.object(lean_resource_lock._HEAVY_SLOTS,"owned",frozenset()):
                with self.assertRaisesRegex(ValueError,"SLOT_OR_OWNER_LOST"):
                    held.verify_for_commit(self.req)
            with self.assertRaisesRegex(ValueError,"SLOT_OR_OWNER_LOST"):
                held.verify_for_commit(self.req)

    def test_actual_mutex_rejects_competing_thread(self):
        with ExitStack() as stack:
            check,held=self.open(stack)
            observations=[]
            def competing():
                try:
                    with lean_resource_lock.heavy_verification_slot(self.root/"tools/coordinator/.lean_resource.lock"):
                        observations.append("unexpected")
                except lean_resource_lock.TransitionBusy:
                    observations.append("busy")
            thread=Thread(target=competing)
            thread.start()
            thread.join()
            self.assertEqual(observations,["busy"])
            self.assertTrue(held.session.check_slot())

    def test_wrong_signed_setup_does_not_fall_back(self):
        with ExitStack() as stack:
            _,held=self.open(stack)
            bad=dict(self.old1,inputs=dict(self.old1["inputs"],derived_setup=None))
            with self.assertRaisesRegex(ValueError,"ORIGINAL_MAP_UNAVAILABLE"):
                held.session.consume("Example",bad,self.pinned)
            with self.assertRaisesRegex(ValueError,"SLOT_OR_OWNER_LOST"):
                held.verify_for_commit(self.req)
            with self.assertRaisesRegex(ValueError,"NO_UNAUTHENTICATED_FALLBACK"):
                held.session.legacy({},bad,self.pinned,lambda *args:self.fail("cold fallback invoked"))

    def test_old_map_digest_drift_propagates_to_writer(self):
        with ExitStack() as stack:
            _,held=self.open(stack)
            bad=dict(self.old1,artifact_map=dict(self.old1["artifact_map"],sha256="0"*64))
            with self.assertRaisesRegex(ValueError,"ORIGINAL_MAP_UNAVAILABLE"):
                held.session.consume("Example",bad,self.pinned)
            with self.assertRaisesRegex(ValueError,"PAID_CONTEXT_CHANGED|SLOT_OR_OWNER_LOST"):
                held.verify_for_commit(self.req)

    def test_creation_or_watcher_loss_rejects_precommit(self):
        with ExitStack() as stack:
            _,held=self.open(stack)
            owner=held.session.resource_owner_r126
            with patch.object(owner.batch,"process_created",return_value=owner.created+1):
                with self.assertRaisesRegex(ValueError,"CREATION_CHANGED"):
                    held.verify_for_commit(self.req)
        with ExitStack() as stack:
            _,held=self.open(stack)
            owner=held.session.resource_owner_r126
            owner.watcher.reason="L4_RESOURCE_DEFERRED:PHYSICAL_RESERVE"
            with self.assertRaisesRegex(schedule.ResourceDeferred,"PHYSICAL_RESERVE"):
                held.verify_for_commit(self.req)

    def test_different_transaction_at_writer_is_refused_and_latched(self):
        with ExitStack() as stack:
            _,held=self.open(stack)
            with self.assertRaisesRegex(ValueError,"TRANSACTION_CHANGED"):
                held.verify_for_commit(dict(self.req,transaction_id="TX-OTHER"))
            with self.assertRaisesRegex(ValueError,"SLOT_OR_OWNER_LOST"):
                held.verify_for_commit(self.req)

    def test_original_deadline_control_is_still_reproducible(self):
        batch=leaf._paid_batch_provider()
        start=leaf.time.monotonic()
        original=batch.SharedMaps(self.root,start+3*3600)
        with patch.object(leaf.time,"monotonic",return_value=start+10**7):
            with self.assertRaisesRegex(ValueError,"BATCH_DEADLINE"):
                original.check()

    def test_normal_writer_rolls_back_both_projections_on_creation_loss(self):
        import basis_portfolio as portfolio
        import projections
        from store import connect
        from test_scoped_same_snapshot_l4_r12 import L4WriterBoundaryTests
        self.db.close()
        db_path=self.root/".coord/state.sqlite"
        db_path.unlink()
        connect(db_path,self.root).close()
        harness=L4WriterBoundaryTests()
        harness.root,harness.db,harness.tx=self.root,db_path,transactions
        findings=self.root/"docs/registry/findings.jsonl"
        certs=self.root/portfolio.CERTIFICATES
        findings.parent.mkdir(parents=True,exist_ok=True)
        findings.write_bytes(b'{"finding_id":"base"}\n')
        certs.write_bytes(b'{"asset_id":"prior"}\n')
        projections.write_shared_projection_manifest(self.root)
        args=harness.prepare("TX-L4-OWNER-ROLLBACK")
        before=findings.read_bytes(),certs.read_bytes()
        sessions=[]
        def consume(root,row):
            session=leaf._paid_l4_context.get()
            self.assertIsNotNone(session.resource_owner_r126)
            session.consume("Example",self.old1,self.pinned)
            sessions.append(session)
            return []
        verify=snapshot.ReadWindow.verify_for_commit
        def final_check(window,binding):
            verify(window,binding)
            self.assertEqual(harness.journal(args)["state"],"APPLYING")
            self.assertIn(args.transaction_id.encode(),certs.read_bytes())
            with closing(sqlite3.connect(db_path,timeout=0)) as rival:
                with self.assertRaisesRegex(sqlite3.OperationalError,"locked"):
                    rival.execute("BEGIN IMMEDIATE")
            sessions[-1].resource_owner_r126.created += 1
        with patch.object(basis_portfolio,"validate_acceptance_proposal",side_effect=consume), patch.object(
                snapshot.ReadWindow,"verify_for_commit",new=final_check):
            code,output=harness.run_tx(args)
        self.assertEqual(code,1,output)
        self.assertIn("PROCESS_CREATION_CHANGED",output)
        self.assertEqual(len(sessions),2)
        self.assertIs(sessions[0],sessions[1])
        self.assertEqual(harness.journal(args)["state"],"ROLLED_BACK")
        self.assertEqual((findings.read_bytes(),certs.read_bytes()),before)
        self.assertFalse((self.root/"work/receipts"/(args.transaction_id+".receipt.json")).exists())
        self.assertTrue(projections.verify_shared_projection_manifest(self.root)[0])

    def test_slot_and_policy_bytes_must_agree_before_issuance(self):
        policy=self.root/"config/coordinator.toml"
        with ExitStack() as stack:
            check=stack.enter_context(schedule.heavy_l4(self.root,self.db,self.tid))
            raw=policy.read_bytes()
            import re
            changed,n=re.subn(rb"(MAX_DURATION_SECONDS\s*=\s*)0\b",rb"\g<1>900",raw)
            self.assertEqual(n,1)
            policy.write_bytes(changed)
            with self.assertRaisesRegex(ValueError,"POLICY_CHANGED"):
                transactions._L4PaidInputs(self.root,self.tid,check,stack)

    def test_source_drift_aborts_before_map_issuance(self):
        original_pin = transactions.runtime_sources.pin
        def changed_owner(name):
            return "0" * 64 if name == "scoped_l4_resource_owner_r126.py" else original_pin(name)
        with ExitStack() as stack, patch.object(transactions.runtime_sources, "pin", side_effect=changed_owner):
            with self.assertRaisesRegex(ValueError,"OWNER_SOURCE_CHANGED"):
                self.open(stack)

if __name__=="__main__":
    unittest.main()
