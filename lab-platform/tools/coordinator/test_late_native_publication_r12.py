"""Isolated SQLite/FS transaction tests. The prior native execution/full rehash are supplied fixtures."""
from datetime import datetime, timezone, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
from types import ModuleType, SimpleNamespace as S
import unittest
from unittest.mock import patch


def _load(name,p):
    spec=importlib.util.spec_from_file_location(name,p); mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod;spec.loader.exec_module(mod);return mod


def raw(x):return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
def ref(root,p):
    b=p.read_bytes();return {'path':p.relative_to(root).as_posix(),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def connect(p,*_):
    conn=sqlite3.connect(p,isolation_level=None);conn.row_factory=sqlite3.Row;return conn


class IsolatedMainTransaction(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix='r12-tx-');self.addCleanup(self.t.cleanup)
        import gc
        self.addCleanup(gc.collect)
        self.root=Path(self.t.name).resolve();td=self.root/'tools/coordinator';td.mkdir(parents=True)
        origin=Path(__file__).resolve().parent/'candidate'
        if not origin.exists():origin=Path(__file__).resolve().parent
        saved={n:sys.modules.get(n) for n in ('scoped_leaf_producer_r12','late_native_execution_r12','late_native_publication_r12',
                                               'core','store','builds','lean_resource_lock','native_recovery_commands')}
        def restore():
            for n,v in saved.items():
                if v is None:sys.modules.pop(n,None)
                else:sys.modules[n]=v
        self.addCleanup(restore)
        for n in ('late_native_execution_r12','late_native_publication_r12','lean_resource_lock','main_cli',
                  'native_grant_evidence','native_subject_registry','native_recovery_commands'):
            shutil.copyfile(origin/(n+'.py'),td/(n+'.py'))
        exe=_load('late_native_execution_r12',td/'late_native_execution_r12.py')
        lk=_load('lean_resource_lock',td/'lean_resource_lock.py')
        self.impl=_load('late_native_publication_r12',td/'late_native_publication_r12.py')
        self.db=self.root/'.coord/state.sqlite';self.bid='B-20261119T185312Z-9360da59';self.target='M.lean';self.dst=self.root/'.lake/build/lib/lean/M.olean'
        self.stage=self.root/'.coord/fresh_artifacts'/self.bid/'M.olean';self.stage.parent.mkdir(parents=True);self.stage.write_bytes(b'new original artifact')
        self.dst.parent.mkdir(parents=True);self.lock=td/'.lean_resource.lock'
        archived=self.stage.parent/'retired-resource.receipt'
        if os.name=='nt':
            # Create the canonical ledger before acquiring the original fixture holder.
            from contextlib import closing
            with closing(sqlite3.connect(self.db)) as seed:
                seed.executescript("create table builds(build_id,state,tokens,build_kind); create table events(build_id,event_type,agent,payload);")
            receipt=lk.acquire(self.lock,'BUILD:'+self.bid+':B2')
        else:
            from contextlib import nullcontext
            lk._native_slot_transition=lambda *args:nullcontext()
            self.lock.write_bytes(b'original-fixture');ino=self.lock.stat().st_ino
            receipt={'holder':'BUILD:'+self.bid+':B2','evidence_kind':'ACQUIRED_HANDLE','identity':{'ino':ino}}
            def verify(root,b,rec):
                if not archived.exists() or archived.stat().st_ino!=ino:raise ValueError('FOREIGN_ARCHIVED')
                return archived
            def retire(root,b,rec):
                if archived.exists():
                    if self.lock.exists():raise ValueError('BOTH')
                    return verify(root,b,rec)
                if self.lock.stat().st_ino!=ino:raise ValueError('WRONG')
                self.lock.rename(archived)
                return verify(root,b,rec)
            lk.verify_retired_build_receipt=verify;lk.retire_build_for_main_adoption=retire
        self.receipt=receipt
        def clock():
            return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        c=connect(self.db)
        c.executescript("drop table if exists builds; drop table if exists events;")
        c.executescript("""
        CREATE TABLE builds(build_id,state,tokens,exit_code,finished_at,build_kind,content_key,content_fingerprint,validated_target,task_id,run_id);
        CREATE TABLE tasks(task_id,state,owner_run_id,write_set);
        CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,ts,task_id,run_id,build_id,agent,payload);
        CREATE TABLE worker_leases(task_id,run_id,worker_id,state,issued_at,expires_at,invalidated_at,fencing_generation,attempt_id);
        CREATE TABLE spawn_outbox(outbox_id,slot_id,role,state,task_id,attempt_id,host_actor_id,created_at,acked_at,ack_error);
        CREATE TABLE task_fencing(task_id,current_attempt_id,fencing_generation);
        CREATE TABLE agent_slots(slot_id,task_id,state);
        """)
        c.execute("insert into builds values(?, 'RUNNING',1,NULL,'','LEAN_FRESH_ARTIFACT','admit','fp',?,'old','old-run')",(self.bid,self.target))
        paths=[self.dst.relative_to(self.root).as_posix(),(self.stage.parent/'publication.json').relative_to(self.root).as_posix(),
               archived.relative_to(self.root).as_posix(),'tools/coordinator/.lean_resource.lock','work/session/R12-test/new/']
        (self.root/paths[-1]).mkdir(parents=True)
        c.execute("insert into tasks values('new','RUNNING','new-run',?)",(json.dumps(paths),))
        start=(datetime.now(timezone.utc)-timedelta(minutes=6)).isoformat()
        finish=(datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat()
        until=(datetime.now(timezone.utc)+timedelta(minutes=20)).isoformat()
        def add_event(conn,kind,*,task_id='',run_id='',build_id='',agent='',payload=None,root=None):
            return conn.execute('insert into events(event_type,ts,task_id,run_id,build_id,agent,payload) values(?,?,?,?,?,?,?)',
                                (kind,clock(),task_id,run_id,build_id,agent,json.dumps(payload))).lastrowid
        self.record=add_event
        for kind,task,run,actor,pay in [('BUILD_GRANTED','old','old-run','',{}),('CLAIM','new','new-run','worker',{}),
                                      ('PROGRESS','new','new-run','',{'state':'RUNNING'}),
                                      ('SLOT_CLAIM','new','worker','',{'slot_id':'s','identity_bound':True})]:
            add_event(c,kind,task_id=task,run_id=run,agent=actor,payload=pay)
        c.execute('update events set ts=?',(start,))
        c.execute("insert into worker_leases values('new','new-run','worker','ACTIVE',?,?,'',0,'ATTEMPT-new-run')",(start,until));c.execute("insert into agent_slots values('s','new','HELD')")
        c.execute("insert into spawn_outbox values('O','s','root_child','ACKED','new','','worker',?,?,'')",(start,start))
        c.execute("insert into task_fencing values('new','ATTEMPT-new-run',0)")
        stage=ref(self.root,self.stage);expected=dict(stage,path=paths[0])
        self.ex={'build_id':self.bid,'producer':{'actor':'old-worker'},'grant_event':1,'native_finished_at':finish,
                 'destination':expected,'stage':stage,'map':{'files':4,'sha256':'a'*64},'original_wait':{'sha256':'b'*64},
                 'output_record':{'path':'fixture-output'},'metadata':{'path':'fixture-meta'}}
        self.term=dict(resource_observation={'source':'resource'},child_pid=17,reason='',resource_quiescence_qualified=True,
                       original_wait=self.ex['original_wait'],module_artifact_observation={'current':True})
        native=ModuleType('scoped_leaf_producer_r12');native.KIND='LEAN_FRESH_ARTIFACT';native._module=lambda target:'M'
        native._stage=lambda root,b,t:self.stage
        def bytes_file(root,p,retain=False,limit=None):
            d=p.read_bytes();return (d if retain else None,ref(root,p))
        names=['olean']+['aux'+str(i) for i in range(21)]
        pmap={n:(self.dst if n=='olean' else self.dst.with_suffix('.'+n)) for n in names}
        native.leaf=S(strict_json=json.loads,file_bytes=bytes_file,
                      paths=lambda *a:({},pmap),canonical=raw,
                      persist=lambda root,p,data:p.open('xb').close() if not data else p.write_bytes(data),
                      bound=lambda root,binding,retain=False,limit=None:(root/binding['path']).read_bytes())
        native.fresh=S(_plain_path=lambda x:None,fresh_output_dir=lambda root,b:self.stage.parent)
        def check_lock(root,b,rec):
            if not self.lock.is_file() or self.lock.stat().st_ino!=rec['identity']['ino']:raise ValueError('ORIGINAL_LOCK')
        native.check_lock=check_lock
        sys.modules['scoped_leaf_producer_r12']=native
        def read_only_store(path):
            conn=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,isolation_level=None)
            conn.row_factory=sqlite3.Row
            return conn
        stores=ModuleType('store');stores.connect=connect;stores.connect_read_only=read_only_store
        stores.begin_immediate=lambda cx:cx.execute('BEGIN IMMEDIATE');stores.emit_event=add_event;stores.rollback=lambda cx:cx.rollback()
        self.errors=[];core=ModuleType('core');core.emit=lambda s:None;core.emit_err=self.errors.append;core.now_iso=clock;core.require_main_actor=lambda a,k:a._control_plane=='main'
        builds=ModuleType('builds');builds._original_build_lock_receipt=lambda c,row:receipt;builds._ordinary_lean_terminal_observation=lambda root,row,rc:self.term
        sys.modules.update(core=core,store=stores,builds=builds)
        self.full_ok=True;self.hashes=0
        def original(root,c,row,full_map):
            if full_map:
                self.hashes+=1
                if not self.full_ok:raise ValueError('CURRENT_FULL_BYTE_MAP')
            return self.ex,self.term
        self.impl.native=native
        self.impl.leaf=native.leaf
        self.impl.fresh=native.fresh
        self.impl.check_lock=check_lock
        self.impl.native_records=S(_original_build_lock_receipt=lambda c,row:receipt)
        self.impl.seal=lambda *a:self.ex
        self.commands=_load('native_recovery_commands',td/'native_recovery_commands.py')
        self.commands._late_original=original
        self.enterContext(patch.object(self.commands.grant_evidence, 'seal_original_execution',
                                       side_effect=lambda *a:self.ex))
        self.row_sha=exe.digest(dict(c.execute('select * from builds').fetchone()))
        auth={'kind':self.impl.AUTH,'seal_sha256':exe.digest(self.ex),'original_row_sha256':self.row_sha,
              'destination':expected,'review':self.impl.REVIEW,'attempt':'ATTEMPT-new-run','generation':0,
              'implementation_sha256':self.impl.implementation_hash()}
        self.auth=add_event(c,'PROGRESS',agent='main',build_id=self.bid,task_id='new',run_id='new-run',payload=auth);c.close()

    def cmd(self,mode,actor='main'):
        return self.commands.cmd_adopt_completed_native(S(root=self.root,db=self.db,build=self.bid,
                                                authorization_event=self.auth,phase=mode,_control_plane=actor))
    def row(self):
        with connect(self.db) as c:return tuple(c.execute('select state,tokens,exit_code from builds').fetchone())

    def test_authorized_prepare_settle_replay(self):
        self.assertEqual(self.cmd('prepare'),0,self.errors);self.assertEqual(self.cmd('prepare'),0,self.errors)
        self.assertEqual(self.cmd('settle'),0,self.errors);self.assertEqual(self.row(),('DONE',0,0))
        self.assertTrue(os.path.samefile(self.stage,self.dst));self.assertFalse(self.lock.exists())
        self.assertEqual(self.hashes,1);self.assertEqual(self.cmd('settle'),0,self.errors)
        with connect(self.db) as c:self.assertEqual(c.execute("select count(*) from events where event_type='BUILD_PASS'").fetchone()[0],1)

    def test_no_prepare_no_second_token_or_link(self):
        self.assertEqual(self.cmd('settle'),1);self.assertEqual(self.hashes,0)
        self.assertEqual(self.row(),('RUNNING',1,None));self.assertFalse(self.dst.exists());self.assertTrue(self.lock.exists())

    def test_bad_full_map_preserves_original(self):
        self.assertEqual(self.cmd('prepare'),0);self.full_ok=False;self.assertEqual(self.cmd('settle'),1)
        self.assertTrue(self.lock.exists());self.assertFalse(self.dst.exists());self.assertEqual(self.row(),('RUNNING',1,None))

    def test_worker_refused_and_wrong_outbox_refused(self):
        self.assertEqual(self.cmd('prepare',actor='worker'),1)
        with connect(self.db) as c:c.execute("update spawn_outbox set host_actor_id='stranger'")
        self.assertEqual(self.cmd('prepare'),1);self.assertTrue(self.lock.exists())

    def test_expired_recovery_and_missing_fence_scope(self):
        with connect(self.db) as c:c.execute("update worker_leases set expires_at='2000-01-01T00:00:00Z'")
        self.assertEqual(self.cmd('prepare'),1);self.assertFalse(self.dst.exists())

    def test_foreign_destination_preserved(self):
        self.assertEqual(self.cmd('prepare'),0);self.dst.write_bytes(self.stage.read_bytes())
        self.assertEqual(self.cmd('settle'),1);self.assertEqual(self.row(),('RUNNING',1,None));self.assertTrue(self.lock.exists())

    def test_resume_after_link_before_retirement(self):
        self.assertEqual(self.cmd('prepare'),0)
        import lean_resource_lock
        with patch.object(lean_resource_lock,'retire_build_for_main_adoption',side_effect=OSError('interrupted')):
            self.assertEqual(self.cmd('settle'),1)
        self.assertTrue(self.lock.exists());self.assertTrue(os.path.samefile(self.stage,self.dst))
        self.assertEqual(self.row(),('RUNNING',1,None));self.assertEqual(self.cmd('settle'),0,self.errors)

    def test_resume_after_retirement_before_db_commit(self):
        self.assertEqual(self.cmd('prepare'),0)
        import lean_resource_lock
        orig=lean_resource_lock.retire_build_for_main_adoption
        def fail_after_move(*aa):
            orig(*aa);raise OSError('process died before SQL commit')
        with patch.object(lean_resource_lock,'retire_build_for_main_adoption',side_effect=fail_after_move):
            self.assertEqual(self.cmd('settle'),1)
        self.assertFalse(self.lock.exists());self.assertTrue(os.path.samefile(self.stage,self.dst))
        self.assertEqual(self.row(),('RUNNING',1,None));self.assertEqual(self.cmd('settle'),0,self.errors)

    def successor(self,expired=True,*,explicit=True):
        now=datetime.now(timezone.utc)
        fmt=lambda delta:(now+timedelta(seconds=delta)).strftime('%Y-%m-%dT%H:%M:%SZ')
        with connect(self.db) as c:
            prep=self.impl.unique_preparation(c,self.bid)[0]['event_id']
            first=self.auth;auth=json.loads(c.execute('select payload from events where event_id=?',(first,)).fetchone()[0])
            c.execute("update events set ts=? where event_id in (?,?)",(fmt(-180),first,prep))
            if expired:c.execute("update worker_leases set state='INVALIDATED', invalidated_at=?",(fmt(-120),))
            c.execute("update tasks set owner_run_id='new-run2'")
            c.execute("update task_fencing set fencing_generation=1,current_attempt_id='ATTEMPT-new-run2'")
            c.execute("insert into worker_leases values('new','new-run2','worker','ACTIVE',?,?,'',1,'ATTEMPT-new-run2')",(fmt(-60),fmt(600)))
            for kind,r,agent,payload in [('CLAIM','new-run2','worker',{}),('PROGRESS','new-run2','',{'state':'RUNNING'}),
                                      ('SLOT_CLAIM','worker','',{'slot_id':'s','identity_bound':True})]:
                ev=self.record(c,kind,task_id='new',run_id=r,agent=agent,payload=payload)
                c.execute('update events set ts=? where event_id=?',(fmt(-60),ev))
            c.execute("insert into spawn_outbox values('O2','s','root_child','ACKED','new','ATTEMPT-new-run2','worker',?,?,'')",(fmt(-60),fmt(-60)))
            auth.update(attempt='ATTEMPT-new-run2',generation=1)
            if explicit:auth['supersedes']={'authorization_event':first,'prepared_event':prep}
            self.auth=self.record(c,'PROGRESS',agent='main',build_id=self.bid,task_id='new',run_id='new-run2',payload=auth)
        return first

    def exercise_transfer(self,cut):
        self.assertEqual(self.cmd('prepare'),0,self.errors)
        if cut:
            import lean_resource_lock as lock
            native=lock.retire_build_for_main_adoption
            def stop(*args):
                if cut=='after_retirement':native(*args)
                raise OSError('interrupt')
            with patch.object(lock,'retire_build_for_main_adoption',side_effect=stop):
                self.assertEqual(self.cmd('settle'),1)
        old=self.successor()
        self.assertEqual(self.cmd('settle'),1,self.errors)
        self.assertEqual(self.cmd('prepare'),0,self.errors)
        self.assertEqual(self.cmd('prepare'),0,self.errors)
        self.assertEqual(self.cmd('settle'),0,self.errors)
        self.assertEqual(self.cmd('settle'),0,self.errors)
        with connect(self.db) as c:
            row=json.loads(c.execute("select payload from events where event_type='BUILD_PASS'").fetchone()[0])
            self.assertEqual(row['late_native_started_authorization_event'],old if cut else self.auth)
            self.assertEqual(row['late_native_authorization_event'],self.auth)
            self.assertGreater(row['late_native_transfer_event'],self.auth)
            self.assertEqual(c.execute("select count(*) from events where event_type='BUILD_PASS'").fetchone()[0],1)
            row['late_native_transfer_event']=old
            c.execute("update events set payload=? where event_type='BUILD_PASS'",(json.dumps(row),))
        self.assertEqual(self.cmd('settle'),1,self.errors)
        self.assertEqual(self.row(),('DONE',0,0))

    def test_successor_before_files(self):self.exercise_transfer(None)
    def test_successor_after_link(self):self.exercise_transfer('after_link')
    def test_successor_after_retirement(self):self.exercise_transfer('after_retirement')

    def test_successor_requires_proven_original_expiry(self):
        self.assertEqual(self.cmd('prepare'),0);self.successor(expired=False)
        self.assertEqual(self.cmd('prepare'),1);self.assertIn('STILL_LIVE',self.errors[-1])
        self.assertEqual(self.row(),('RUNNING',1,None));self.assertTrue(self.lock.exists())

    def test_successor_requires_explicit_reference_and_intact_staging(self):
        self.assertEqual(self.cmd('prepare'),0);self.successor(explicit=False)
        self.assertEqual(self.cmd('prepare'),1);self.assertIn('EXPLICIT_SUCCESSOR',self.errors[-1])
        with connect(self.db) as c:
            ev,data=self.impl.unique_preparation(c,self.bid)
            auth=json.loads(c.execute('select payload from events where event_id=?',(self.auth,)).fetchone()[0])
            auth['supersedes']={'authorization_event':data['authorization_event'],'prepared_event':ev['event_id']}
            c.execute('update events set payload=? where event_id=?',(json.dumps(auth),self.auth))
        self.stage.write_bytes(b'foreign')
        self.assertEqual(self.cmd('prepare'),1);self.assertIn('STAGED_BYTES',self.errors[-1])

    def test_same_second_later_completion_by_event_order(self):
        self.assertEqual(self.cmd('prepare'),0);self.assertEqual(self.cmd('settle'),0,self.errors)
        with connect(self.db) as cx:
            paid=cx.execute('select finished_at from builds').fetchone()[0]
            cx.execute("update worker_leases set invalidated_at=?,state='INVALIDATED'",(paid,))
        self.assertEqual(self.cmd('settle'),1)
        with connect(self.db) as cx:
            end=self.record(cx,'TASK_DONE',task_id='new',run_id='new-run',payload={})
            cx.execute('update events set ts=? where event_id=?',(paid,end))
        self.assertEqual(self.cmd('settle'),0,self.errors)

    def test_immutable_intent_partial_write_never_occupies_shared_destination(self):
        self.assertEqual(self.cmd('prepare'),0)
        with patch.object(self.impl.os,'fsync',side_effect=OSError('interrupted private temporary file')):
            self.assertEqual(self.cmd('settle'),1)
        self.assertFalse((self.stage.parent/'publication.json').exists())
        self.assertTrue(self.lock.exists());self.assertEqual(self.cmd('settle'),0,self.errors)

    def test_explicit_db_and_opened_db_must_be_original(self):
        alt=self.root/'different.sqlite';shutil.copyfile(self.db,alt)
        self.assertEqual(self.commands.cmd_adopt_completed_native(S(root=self.root,db=alt,build=self.bid,
                     authorization_event=self.auth,phase='prepare',_control_plane='main')),1)
        self.assertIn('CANONICAL_DATABASE_PATH',self.errors[-1])
        with patch('store.connect',side_effect=lambda *args:connect(alt)):
            self.assertEqual(self.cmd('prepare'),1)
        self.assertIn('OPENED_MAIN_DATABASE_IDENTITY',self.errors[-1])
        self.assertEqual(self.row(),('RUNNING',1,None));self.assertFalse(self.dst.exists())
