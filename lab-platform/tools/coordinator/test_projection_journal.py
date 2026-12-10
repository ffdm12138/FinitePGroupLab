"""Exact Main projection write seams in disposable roots; no live credentials."""
import transaction_validation
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import argparse, contextlib, hashlib, io, json, sqlite3, tempfile, unittest
import projections as pj
import projection_journal as journal
import transactions as tx
import tasks
import policy_update as pu
from store import connect
from test_support import short_fixture_parent


class ProjectionJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(
            prefix='projection-journal-', dir=short_fixture_parent(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.a = self.root/'docs/registry/findings.jsonl'
        self.b = self.root/'docs/registry/unrelated.json'
        self.a.parent.mkdir(parents=True)
        self.a.write_text('{"finding_id":"F0"}\n',encoding='utf-8')
        self.b.write_text('unrelated-original',encoding='utf-8')
        pj.write_shared_projection_manifest(self.root)

    def capture(self):
        return journal.capture_shared_projection(self.root, [str(self.a)], operation='SYNTHETIC_MAIN_WRITE')

    def test_exact_success_keeps_unrelated_drift_visible(self):
        before=self.capture()
        self.b.write_text('unexplained',encoding='utf-8')
        self.a.write_text('authorized-after',encoding='utf-8')
        report=pj.commit_shared_projection(self.root,before,[str(self.a)])
        self.assertEqual(report['changed_entries'],['docs/registry/findings.jsonl'])
        self.assertEqual(pj.verify_shared_projection_manifest(self.root),(False,['MODIFIED:docs/registry/unrelated.json']))
        pj.commit_shared_projection(self.root,before,[str(self.a)])

    def test_same_file_stale_before_refuses_without_baseline_mutation(self):
        manifest=pj.shared_projection_manifest_path(self.root).read_bytes()
        self.a.write_text('unknown-earlier-change',encoding='utf-8')
        with self.assertRaisesRegex(pj.ProjectionJournalError,'BEFORE_IMAGE_DRIFT'):
            self.capture()
        self.assertEqual(manifest,pj.shared_projection_manifest_path(self.root).read_bytes())

    def test_wrong_after_uncaptured_and_uncommitted_writes_refuse(self):
        before=self.capture()
        self.a.write_text('actual-after',encoding='utf-8')
        with self.assertRaisesRegex(pj.ProjectionJournalError,'AFTER_IMAGE_MISMATCH'):
            pj.commit_shared_projection(self.root,before,[str(self.a)],expected_after={'docs/registry/findings.jsonl':'0'*64})
        with self.assertRaisesRegex(pj.ProjectionJournalError,'UNCAPTURED_WRITE'):
            pj.commit_shared_projection(self.root,before,[str(self.b)])
        self.assertFalse(pj.verify_shared_projection_manifest(self.root)[0])

    def test_missing_manifest_is_not_created_and_restore_is_not_commit(self):
        original=self.a.read_bytes();before=self.capture()
        self.a.write_text('interrupted',encoding='utf-8')
        self.a.write_bytes(original)
        result=pj.commit_shared_projection(self.root,before,[str(self.a)],outcome='ROLLED_BACK',
            expected_after={'docs/registry/findings.jsonl':hashlib.sha256(original).hexdigest()})
        self.assertEqual(result['outcome'],'ROLLED_BACK');self.assertEqual(result['changed_entries'],[])
        pj.shared_projection_manifest_path(self.root).unlink()
        before=self.capture();self.a.write_text('new',encoding='utf-8')
        self.assertEqual(pj.commit_shared_projection(self.root,before,[str(self.a)])['status'],'LEGACY_MANIFEST_ABSENT')
        self.assertFalse(pj.shared_projection_manifest_path(self.root).exists())

    def test_failed_low_level_journal_write_keeps_before_image(self):
        before=self.capture()
        manifest=journal.shared_projection_manifest_path(self.root)
        original=manifest.read_bytes()
        self.a.write_text('authorized-after',encoding='utf-8')
        with mock.patch.object(journal,'atomic_write_json',side_effect=OSError('injected storage failure')):
            with self.assertRaises(OSError):
                journal.commit_shared_projection(self.root,before,[str(self.a)])
        self.assertEqual(manifest.read_bytes(),original)
        self.assertEqual(journal.verify_shared_projection_manifest(self.root)[1],
                         ['MODIFIED:docs/registry/findings.jsonl'])
        journal.commit_shared_projection(self.root,before,[str(self.a)])
        self.assertTrue(journal.verify_shared_projection_manifest(self.root)[0])

    def transaction(self,fail=False):
        db=self.root/'.coord/state.sqlite';connect(db,self.root).close()
        record={'transaction_id':'TX-TEST','state':'VALIDATED','actor':'main','task_id':'',
                'handoff':'','expected_writes':['docs/registry/findings.jsonl'],
                'operations':[{'op':'APPEND_FINDING','record':{'finding_id':'F1','value':'actual fixture'}}],
                'preconditions':[],'postconditions':[]}
        path=tx.transaction_path(self.root,'TX-TEST');path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(record),encoding='utf-8')
        args=argparse.Namespace(root=str(self.root),db=str(db),transaction_action='apply',transaction_id='TX-TEST',actor='main',_control_plane='main')
        out=io.StringIO()
        original=tx.apply_transaction_operations
        def failing(*a,**kw):
            original(*a,**kw)
            raise ValueError('SYNTHETIC_AFTER_WRITE_FAILURE')
        with mock.patch.object(transaction_validation,'transaction_validate_record',return_value=([],'')), \
             mock.patch.object(tx,'apply_transaction_operations',side_effect=failing if fail else original), \
             contextlib.redirect_stdout(out),contextlib.redirect_stderr(out):
            rc=tx.cmd_transaction(args)
        return rc,json.loads(path.read_text()),args,out.getvalue()

    def test_explicit_rollback_keeps_files_and_terminal_reason_is_lazy(self):
        db = self.root / ".coord/state.sqlite"
        connect(db, self.root).close()
        record = {"transaction_id": "TX-WITHDRAW", "state": "VALIDATED", "operations": []}
        path = tx.transaction_path(self.root, record["transaction_id"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")
        before = self.a.read_bytes(), self.b.read_bytes()
        args = argparse.Namespace(root=str(self.root), db=str(db), transaction_action="rollback",
            transaction_id=record["transaction_id"], actor="main", _control_plane="main", reason="fixture")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(tx.cmd_transaction(args), 0)
            self.assertEqual(json.loads(path.read_bytes())["rollback_reason"], "fixture")
            del args.reason
            self.assertEqual(tx.cmd_transaction(args), 0)
            record["state"] = "COMMITTED"
            path.write_text(json.dumps(record), encoding="utf-8")
            self.assertEqual(tx.cmd_transaction(args), 1)
        self.assertIn("APPLIED_REQUIRES_EXPLICIT_INVERSE", output.getvalue())
        self.assertEqual((self.a.read_bytes(), self.b.read_bytes()), before)

    def test_actual_transaction_commit_and_idempotent_boundary(self):
        self.b.write_text('unexplained',encoding='utf-8')
        rc,record,args,out=self.transaction()
        self.assertEqual(rc,0,out);self.assertEqual(record['state'],'COMMITTED')
        self.assertTrue(record['projection_journal_completed'])
        self.assertEqual(pj.verify_shared_projection_manifest(self.root)[1],['MODIFIED:docs/registry/unrelated.json'])
        with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(tx.cmd_transaction(args),0)

    def test_actual_transaction_failure_restores_without_clean_commit(self):
        original=self.a.read_bytes();rc,record,_,out=self.transaction(fail=True)
        self.assertEqual(rc,1,out);self.assertEqual(record['state'],'ROLLED_BACK')
        self.assertEqual(self.a.read_bytes(),original)
        self.assertEqual(record['projection_journal_result']['outcome'],'ROLLED_BACK')
        self.assertTrue(pj.verify_shared_projection_manifest(self.root)[0])
        self.assertFalse((self.root/'work/receipts/TX-TEST.receipt.json').exists())

    def test_receipt_recovery_binds_actual_after_and_rejects_tamper(self):
        rc,record,_,out=self.transaction();self.assertEqual(rc,0,out)
        path=tx.transaction_path(self.root,'TX-TEST')
        # Replay only the final reconciliation step against its durable capture.
        record.pop('projection_journal_completed')
        self.a.write_text('tampered-after-commit',encoding='utf-8')
        with self.assertRaisesRegex(pj.ProjectionJournalError,'AFTER_IMAGE_MISMATCH'):
            tx._finish_projection_journal(self.root,path,record)
        self.assertFalse(pj.verify_shared_projection_manifest(self.root)[0])

    def test_actual_receipt_confirmed_crash_recovery(self):
        manifest=pj.shared_projection_manifest_path(self.root)
        baseline=manifest.read_bytes()
        rc,record,args,out=self.transaction();self.assertEqual(rc,0,out)
        record['state']='APPLYING';record.pop('projection_journal_completed')
        record.pop('projection_journal_result')
        path=tx.transaction_path(self.root,'TX-TEST');path.write_text(json.dumps(record),encoding='utf-8')
        manifest.write_bytes(baseline)  # Simulated crash after receipt, before reconciliation.
        result=tx.reconcile_transaction_recovery(self.root,Path(args.db))
        self.assertEqual(result['committed'],1);self.assertEqual(result['mismatches'],[])
        recovered=json.loads(path.read_text())
        self.assertEqual(recovered['state'],'COMMITTED')
        self.assertTrue(recovered['projection_journal_completed'])
        self.assertTrue(pj.verify_shared_projection_manifest(self.root)[0])

    def test_actual_committed_record_pending_journal_recovers(self):
        with mock.patch.object(tx,'_finish_projection_journal',side_effect=KeyboardInterrupt('after committed record')):
            with self.assertRaises(KeyboardInterrupt):self.transaction()
        path=tx.transaction_path(self.root,'TX-TEST')
        self.assertEqual(json.loads(path.read_text())['state'],'COMMITTED')
        self.assertFalse(pj.verify_shared_projection_manifest(self.root)[0])
        result=tx.reconcile_transaction_recovery(self.root,self.root/'.coord/state.sqlite')
        self.assertEqual(result['mismatches'],[])
        self.assertTrue(json.loads(path.read_text())['projection_journal_completed'])
        self.assertTrue(pj.verify_shared_projection_manifest(self.root)[0])

    def test_terminal_pending_journal_tamper_keeps_recovery_failed(self):
        with mock.patch.object(tx,'_finish_projection_journal',side_effect=KeyboardInterrupt('after committed record')):
            with self.assertRaises(KeyboardInterrupt):self.transaction()
        self.a.write_text('unknown-after-receipt',encoding='utf-8')
        result=tx.reconcile_transaction_recovery(self.root,self.root/'.coord/state.sqlite')
        self.assertTrue(result['mismatches'])
        conn=sqlite3.connect(self.root/'.coord/state.sqlite')
        try:self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='transaction_recovery_status'").fetchone()[0],'FAIL')
        finally:conn.close()
        self.assertFalse(pj.verify_shared_projection_manifest(self.root)[0])

    def test_snapshot_wrappers_do_not_adopt_unrelated_mutation(self):
        status=self.root/'docs/STATUS.md';status.write_text('before',encoding='utf-8')
        pj.write_shared_projection_manifest(self.root)
        self.b.write_text('unexplained',encoding='utf-8')
        def run(**kw):
            observer=kw['write_observer'];observer(status,'before')
            status.write_text('actual-snapshot-output',encoding='utf-8');observer(status,'after')
            return 0
        args=argparse.Namespace(root=str(self.root),db=str(self.root/'.coord/state.sqlite'),jsonl=str(self.root/'docs/dispatch/tasks.jsonl'),
            actor='main',_control_plane='main',stdout=False,**{k:None for k in ('status','core_generated','objects','theorems','coverage','theorem_registry','dependency_graph','dispatch_board','frontier')})
        with mock.patch.object(pj.snap,'run_snapshot',side_effect=run),mock.patch.object(pj,'maybe_refresh_human_check'),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pj.cmd_snapshot(args),0)
            self.assertEqual(pj.run_auto_snapshot(self.root,Path(args.db),Path(args.jsonl)),0)
        self.assertEqual(pj.verify_shared_projection_manifest(self.root)[1],['MODIFIED:docs/registry/unrelated.json'])

    def test_stamp_only_actual_changed_protected_output(self):
        status=self.root/'docs/STATUS.md';status.write_text('before',encoding='utf-8')
        pj.write_shared_projection_manifest(self.root)
        self.b.write_text('unexplained',encoding='utf-8')
        connect(self.root/'.coord/state.sqlite',self.root).close()
        def stamp(path,*args):
            if path!=status:return False
            path.write_text('actual-stamp',encoding='utf-8');return True
        with mock.patch.object(pj.snap,'projection_fields_from_conn',return_value={}),mock.patch.object(pj.snap,'stamp_projection_meta',side_effect=stamp):
            pj.stamp_projection_headers(self.root,self.root/'.coord/state.sqlite')
        self.assertEqual(pj.verify_shared_projection_manifest(self.root)[1],['MODIFIED:docs/registry/unrelated.json'])

    def test_actual_task_sync_runtime_writeback(self):
        jsonl=self.root/'docs/dispatch/tasks.jsonl';jsonl.parent.mkdir(parents=True)
        jsonl.write_text(json.dumps({'task_id':'TASK-TEST','state':'READY','lane':'architecture','owner_role':'CHILD_WORKER'})+'\n',encoding='utf-8')
        db=self.root/'.coord/state.sqlite';conn=connect(db,self.root)
        conn.execute("INSERT INTO tasks(task_id,state,lane,owner_role,jsonl_raw) VALUES(?,?,?,?,?)",('TASK-TEST','DONE','architecture','CHILD_WORKER','{}'));conn.close()
        pj.write_shared_projection_manifest(self.root);self.b.write_text('unexplained',encoding='utf-8')
        args=argparse.Namespace(root=str(self.root),db=str(db),jsonl=str(jsonl),actor='main',_control_plane='main')
        with contextlib.ExitStack() as stack:
            for name,value in {'sync_jsonl':(1,0),'applied_thaw_task_ids':[],'reconcile_applied_thaw':[],
                    'sweep_stale':(0,0,[]),'apply_memory_tick':None,'ensure_literature_scout_admissions':[],
                    'redirect_known_literature_tasks':[],'park_unready':[]}.items():
                stack.enter_context(mock.patch.object(tasks,name,return_value=value))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(tasks.cmd_sync(args),0)
        self.assertEqual(json.loads(jsonl.read_text())['state'],'DONE')
        self.assertEqual(pj.verify_shared_projection_manifest(self.root)[1],['MODIFIED:docs/registry/unrelated.json'])

    def test_actual_policy_prepare_commit_and_explicit_rollback(self):
        import test_policy_update as old
        fixture=old.ResearchPolicyTransactionTest();fixture.setUp();self.addCleanup(fixture.doCleanups)
        pj.write_shared_projection_manifest(fixture.root)
        before=fixture.policy.read_bytes()
        with mock.patch.object(pu,'_regenerate',return_value='synthetic generated outputs outside protected scope'):
            fixture.prepare();self.assertEqual(fixture.call('apply'),0,fixture.output)
            self.assertTrue(pj.verify_shared_projection_manifest(fixture.root)[0])
            self.assertNotEqual(fixture.policy.read_bytes(),before)
            self.assertEqual(fixture.call('rollback'),0,fixture.output)
        self.assertEqual(fixture.policy.read_bytes(),before)
        self.assertTrue(pj.verify_shared_projection_manifest(fixture.root)[0])
        self.assertEqual(fixture.journal()['projection_journal_result']['outcome'],'ROLLED_BACK')

    def test_actual_policy_committed_pending_journal_recovery(self):
        import test_policy_update as old
        fixture=old.ResearchPolicyTransactionTest();fixture.setUp();self.addCleanup(fixture.doCleanups)
        pj.write_shared_projection_manifest(fixture.root);before=fixture.policy.read_bytes();fixture.prepare()
        with mock.patch.object(pu,'_regenerate',return_value='synthetic generated outputs'), \
             mock.patch.object(pu,'_finish_policy_projection',side_effect=KeyboardInterrupt('after committed receipt')):
            with self.assertRaises(KeyboardInterrupt):fixture.call('apply')
        self.assertEqual(fixture.journal()['state'],'COMMITTED')
        self.assertFalse(pj.verify_shared_projection_manifest(fixture.root)[0])
        self.assertEqual(fixture.call('recover'),0,fixture.output)
        self.assertEqual(fixture.policy.read_bytes(),before)
        self.assertTrue(pj.verify_shared_projection_manifest(fixture.root)[0])
        self.assertEqual(fixture.journal()['state'],'ROLLED_BACK')

    def test_actual_policy_interruption_recovers_original_baseline(self):
        import test_policy_update as old
        fixture=old.ResearchPolicyTransactionTest();fixture.setUp();self.addCleanup(fixture.doCleanups)
        pj.write_shared_projection_manifest(fixture.root);before=fixture.policy.read_bytes();fixture.prepare()
        with mock.patch.object(pu,'_regenerate',side_effect=KeyboardInterrupt('synthetic interruption')):
            with self.assertRaises(KeyboardInterrupt):fixture.call('apply')
        self.assertNotEqual(fixture.policy.read_bytes(),before)
        self.assertFalse(pj.verify_shared_projection_manifest(fixture.root)[0])
        self.assertEqual(fixture.call('recover'),0,fixture.output)
        self.assertEqual(fixture.policy.read_bytes(),before)
        self.assertTrue(pj.verify_shared_projection_manifest(fixture.root)[0])




import task_state
import leases
import projection_journal
import transactions
import core
import store
from test_task_status_persistence import state_owner_fixture, state_owner_row


class TransactionOwnerJournalTests(unittest.TestCase):
    def test_legacy_task_journal_preserves_blocker(self):
        with state_owner_fixture() as (root, conn):
            tid = 'TASK-SYNTH-RESTORE'
            task_state.insert_task_row(conn, state_owner_row(tid, 'DONE', blocker='retained-reason'))
            transactions.transaction_restore_journal(conn, root, {'task_states_before': [{'task_id': tid, 'state': 'BLOCKED'}]})
            restored = task_state.get_task(conn, tid)
            assert restored['state'] == 'BLOCKED' and restored['blocker'] == 'retained-reason'

    def test_journal_restores_exact_file_bytes(self):
        with state_owner_fixture() as (root, conn):
            source = root / 'docs/LITERATURE_LEDGER.jsonl'
            source.parent.mkdir(parents=True)
            original = b'{"claim_id":"original"}\r\n'
            source.write_bytes(original)
            mirror = root / 'docs/registry/literature_ledger.jsonl'
            mirror.parent.mkdir()
            mirror.write_bytes(b'untouched historical bytes')
            record = {'transaction_id': 'TX-SYNTH-FILES', 'task_id': 'TASK-SYNTH-FILES', 'operations': [{'op': 'UPSERT_LITERATURE_CLAIM', 'record': {}}]}
            touched, before = projection_journal.capture_transaction_files(root, record)
            assert touched == {'docs/LITERATURE_LEDGER.jsonl'}
            assert set(before) == touched
            path = root / 'work/transactions/TX-SYNTH-FILES.json'
            projection_journal.transaction_prepare_journal(path, root, record, before, [])
            source.write_bytes(b'changed')
            transactions.transaction_restore_journal(conn, root, record)
            assert source.read_bytes() == original
            assert mirror.read_bytes() == b'untouched historical bytes'
            assert record['state'] == 'APPLYING' and len(record['record_sha256']) == 64



class ProjectionWaiterOwnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="projection-waiter-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / ".coord/state.sqlite"
        connect(self.db, self.root).close()
        self.jsonl = self.root / "tasks.jsonl"

    def test_waiter_uses_native_owner_options_and_commits_pid(self):
        import build_resource_native as native
        self.assertIs(pj.hidden_process_options, native.hidden_process_options)
        with mock.patch.object(pj, "pid_alive", return_value=False), \
             mock.patch.object(pj, "hidden_process_options", wraps=native.hidden_process_options) as options, \
             mock.patch.object(pj.subprocess, "Popen", return_value=SimpleNamespace(pid=12345)) as popen:
            pj.spawn_projection_waiter(self.root, self.db, self.jsonl)
        kwargs = popen.call_args.kwargs
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["cwd"], str(self.root))
        self.assertIn("projection-refresh", popen.call_args.args[0])
        if pj.os.name == "nt":
            options.assert_called_once_with(new_group=True)
            self.assertTrue(kwargs["close_fds"])
            self.assertEqual(kwargs["creationflags"], native.hidden_process_options(new_group=True)["creationflags"])
        else:
            options.assert_not_called()
            self.assertTrue(kwargs["start_new_session"])
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='projection_waiter_pid'").fetchone()[0], "12345")

    def test_failed_waiter_spawn_rolls_back_existing_pid(self):
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('projection_waiter_pid','9876')")
        with mock.patch.object(pj, "pid_alive", return_value=False), \
             mock.patch.object(pj.subprocess, "Popen", side_effect=OSError("synthetic no child")):
            with self.assertRaisesRegex(OSError, "synthetic no child"):
                pj.spawn_projection_waiter(self.root, self.db, self.jsonl)
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='projection_waiter_pid'").fetchone()[0], "9876")

if __name__=='__main__':unittest.main()
