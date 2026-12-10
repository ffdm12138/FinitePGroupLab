import native_publication_state as publication_inputs
import os
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as direct
import scoped_parent_setup_r12 as parent
import theorem_tree_leaf as leaf


class RegistrationSnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / '.coord').mkdir()
        self.path = self.root / '.coord/state.sqlite'
        self.writer = sqlite3.connect(self.path)
        self.addCleanup(self.writer.close)
        self.writer.execute('PRAGMA journal_mode=WAL')
        self.writer.execute('CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts,task_id,run_id,build_id,payload,event_type,agent)')
        self.module='FinitePGroups.FrontierR4.PGroupSampleLedger'
        self.target=self.module.replace('.', '/')+'.lean'
        self.raw=json.dumps(dict(kind=guard.NATIVE_REGISTRATION_KIND,module=self.module,source_sha256='0'*64,
                                 b1='B-20261120T060000Z-11111111',parent_build='B-20261120T060001Z-22222222'))
        self.insert(self.raw)

    def insert(self, raw, *, commit=True):
        self.writer.execute("INSERT INTO events(ts,task_id,run_id,build_id,payload,event_type,agent) VALUES('2026-11-20T06:01:00Z','TASK-FRONTIER-20261119-R12-P02-TEST','RUN-R12-P02-TEST-01',NULL,?,'PROGRESS','main')", (raw,))
        if commit:
            self.writer.commit()

    def lookup(self, db):
        return parent.registrations(self.root, db, self.target)

    def test_exact_ordered_raw_rows_replayed_by_original_target_parser_and_closed(self):
        # A different target's duplicate fields are ignored exactly as in the original reader.
        self.insert(self.raw.replace(self.module,'FinitePGroups.FrontierR4.PGroupSampleOther').replace('"kind":', '"kind":"invalid","kind":'))
        with parent.publication_read(self.root) as view, parent._parent_database(self.root) as db:
            expected=guard.native_registrations(self.root,db,targets={self.target})
            self.assertEqual(self.lookup(db),expected)
            self.assertEqual(self.lookup(db),expected)
            self.assertEqual(view.hits,1)
            self.assertEqual(len(view.rows),2)
        self.assertEqual(view.validations,1)
        with self.assertRaises(sqlite3.ProgrammingError):
            view.db.execute('SELECT 1')

    def test_matching_ambiguity_and_matching_duplicate_field_fail(self):
        for raw,reason in ((self.raw,'AMBIGUOUS'),(self.raw.replace('"kind":', '"kind":"invalid","kind":'),'DUPLICATE_SUBJECT_FIELD')):
            self.insert(raw)
            with self.assertRaisesRegex(ValueError,reason), parent.publication_read(self.root), parent._parent_database(self.root) as db:
                self.lookup(db)
            self.writer.execute('DELETE FROM events WHERE event_id=2');self.writer.commit()

    def test_old_row_update_delete_and_new_duplicate_rejected_on_scope_exit(self):
        for command in ('UPDATE events SET ts=ts||\'x\' WHERE event_id=1','DELETE FROM events WHERE event_id=1','INSERT INTO events SELECT NULL,ts,task_id,run_id,build_id,payload,event_type,agent FROM events'):
            with self.subTest(command=command):
                with self.assertRaisesRegex(ValueError,'REGISTRATION_ROWS_CHANGED'), parent.publication_read(self.root) as view, parent._parent_database(self.root) as db:
                    saved=self.lookup(db)
                    self.writer.execute(command);self.writer.commit()
                    self.assertEqual(self.lookup(db),saved)
                self.writer.execute('DELETE FROM events');self.writer.commit();self.insert(self.raw)

    def test_external_writer_and_external_old_tx_and_owned_explicit_tx(self):
        with parent.publication_read(self.root) as view, parent._parent_database(self.root) as db:
            current=self.lookup(db)
            self.writer.execute('BEGIN');self.writer.execute('DELETE FROM events')
            self.assertEqual(self.lookup(self.writer),{})
            self.writer.rollback()
            db.execute('BEGIN');self.assertEqual(self.lookup(db),current)
            self.assertEqual(view.hits,0)
        self.assertEqual(view.validations,1)

    def test_bound_overflow_falls_back_to_original_parser_without_issuing(self):
        with patch.object(parent.PublicationRead,'read',side_effect=parent._RegistrationLimit), parent.publication_read(self.root) as view, parent._parent_database(self.root) as db:
            self.assertIn(self.target,self.lookup(db))
            self.assertTrue(view.declined)
            self.assertIsNone(view.key)
        self.assertEqual(view.validations,0)

    def test_normal_original_route_nested_and_l4_last_check(self):
        l4=direct._PaidL4Maps(self.root,'sample',lambda: None,None)
        def original(root, conn, row, module, expected):
            with parent._parent_database(root) as inner:
                self.lookup(inner)
            if expected:
                return direct.recorded_native_publication(root,conn,row,module,None)
            return 'original-result'
        with patch.object(direct,'_recorded_native_publication',side_effect=original):
            token=direct._paid_l4_context.set(l4)
            try:
                self.assertEqual(direct.recorded_native_publication(self.root,self.writer,{},self.module,True),'original-result')
            finally:
                direct._paid_l4_context.reset(token)
        self.assertEqual(l4.registrations.hits,1)
        self.writer.execute('DELETE FROM events');self.writer.commit()
        with self.assertRaisesRegex(ValueError,'REGISTRATION_ROWS_CHANGED'):
            l4.verify_for_commit()
        l4.close()

    @unittest.skipUnless(os.name=="nt","Windows resource and input guard")
    def test_l4_ordinary_owner_stays_for_writer_and_each_registration_phase_closes(self):
        import performance_resource_scheduling_r122 as scheduling
        import scoped_ordinary_record_inputs_r122 as ordinary
        check=lambda:None
        with patch.object(scheduling._ACTIVE_LOCAL,"current",((self.root,"L4","persistent"),check),create=True):
            with direct.paid_l4_scope(self.root,"persistent",check) as l4:
                view=l4.publication_view
                witness=l4.ordinary_inputs
                self.assertIs(witness.publication,view)
                self.assertIs(view.ordinary_record_owner,witness)
                for i in range(2):
                    self.assertIsNone(parent._publication.get())
                    with direct._publication_evidence(self.root,{"build_id":"B-X"}):
                        self.assertIs(parent._publication.get(),view)
                        self.assertIs(ordinary.selected(self.root,leaf.validate_recorded).__self__,witness)
                        self.assertIsNone(view.key)
                        self.assertFalse(view.assemblies)
                        with parent._parent_database(self.root) as conn:self.lookup(conn)
                        active_db=view.db
                    self.assertIsNone(parent._publication.get())
                    self.assertFalse(witness.closed)
                    self.assertIsNot(l4.registrations,view)
                    with self.assertRaises(sqlite3.ProgrammingError):active_db.execute("SELECT 1")
                summary=l4.verify_for_commit()
                self.assertEqual(summary["ordinary_record_reads"]["calls"],0)
                self.writer.execute("DELETE FROM events")
                self.writer.commit()
                with self.assertRaisesRegex(ValueError,"REGISTRATION_ROWS_CHANGED"):l4.verify_for_commit()
            self.assertTrue(witness.closed)
            self.assertIsNone(getattr(view,"ordinary_record_owner",None))

    def test_legacy_caller_keeps_short_setup_witness_before_leaf_cutover(self):
        with patch.object(parent,"_ordinary_reader",side_effect=AssertionError("ordinary started before activation")):
            with parent.publication_read(self.root) as old:
                self.assertFalse(old.integrated_inputs)
                with parent._parent_database(self.root) as db:self.lookup(db)
        self.assertEqual(old.validations,1)
        self.assertIsNone(getattr(old,"ordinary_record_owner",None))


class UnionProjectionTests(unittest.TestCase):
    @staticmethod
    def setup_bytes(module):
        return ('{"name": '+json.dumps(module)+', "package":"FinitePGroups", "isModule":false, "plugins":[], "options":'
                +json.dumps(direct.OPTIONS)+', "importArts":\n {"A":\n  [["fixture-A"]]},\n "dynlibs":[]}').encode()

    def make(self,root,module):
        setup=root/(module+'.setup.json');setup.write_bytes(self.setup_bytes(module))
        artifact=direct._output(root,module);artifact.parent.mkdir(parents=True,exist_ok=True);artifact.write_bytes(module.encode())
        return {'module':module,'setup':leaf.file_bytes(root,setup)[1],'olean':leaf.file_bytes(root,artifact)[1]}

    def test_assembly_reauthenticates_each_direct_parent_and_closes_at_original_return(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();records=[self.make(root,n) for n in ('Parent.One','Parent.Two')]
            expected=parent.checked_union().assemble(root,'Child',records)
            with parent.publication_read(root) as view:
                parent.checked_union();reader=publication_inputs;self.assertEqual(reader.assemble(root,'Child',records),expected)
                self.assertEqual(reader.assemble(root,'Child',records),expected)
                self.assertEqual((view.assembly_hits,view.assembly_rechecked),(1,2))
                f=root/records[0]['setup']['path'];old=f.read_bytes();f.write_bytes(old+b' ')
                with self.assertRaises(ValueError):reader.assemble(root,'Child',records)
                f.write_bytes(old);f=root/records[0]['olean']['path'];f.write_bytes(b'changed olean')
                with self.assertRaises(ValueError):reader.assemble(root,'Child',records)
            self.assertFalse(view.assemblies)
            self.assertEqual(view.assembly_bytes,0)

    def test_fresh_scope_and_parent_order_do_not_share_calculations(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();records=[self.make(root,n) for n in ('Parent.One','Parent.Two')]
            with parent.publication_read(root) as first:
                parent.checked_union();reader=publication_inputs;reader.assemble(root,'Child',records);reader.assemble(root,'Child',list(reversed(records)))
                self.assertEqual(first.assembly_hits,0)
            reader.assemble(root,'Child',records)
            self.assertFalse(first.assemblies)
            with parent.publication_read(root) as second:
                parent.checked_union();reader=publication_inputs;reader.assemble(root,'Child',records)
                self.assertEqual(second.assembly_hits,0)

@unittest.skipUnless(os.name == "nt", "Windows native file guards")
class BorrowedMapFiles(unittest.TestCase):
    def setUp(self):
        import test_bounded_paid_input_batch_r122 as fixtures
        self.f = fixtures.SharedInputs(methodName="test_distinct_setups_and_exact_delta")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.batch = self.f.maps.__class__.__module__
        self.producer = fixtures.producer
        self.owner = fixtures.batch.Owner(self.f.root, ("B-A", "B-B"), 50)
        self.owner.maps.close()
        self.owner.maps = self.f.maps
        self.enterContext(self.owner.activate())
        self.owner.submit(self.f.compute,self.f.first,"prepare").result()
        self.owner.submit(self.f.compute,self.f.first,"finish").result()
        import performance_resource_scheduling_r122 as resources
        self.enterContext(patch.object(resources._ACTIVE_LOCAL,"current",
                              ((self.f.root,"PAID_SCAN","controlled-test"),lambda:None),create=True))
        self.row={"build_id":"B-A"}
        self.borrow=self.producer._BorrowedPaidInputs.select(self.f.root,self.row)

    def test_existing_exact_handle_and_side_effect_free_miss(self):
        self.assertIsNotNone(self.borrow)
        expected=leaf.file_bytes(self.f.root,self.f.a)[1]
        before=self.f.maps.cold.open_count, tuple(self.f.maps.added), len(self.f.maps.guard.handles)
        self.assertEqual(self.borrow.read(self.f.a,None),expected)
        self.assertIsNone(self.borrow.read(self.f.b,None))
        self.assertIsNone(self.borrow.read(self.f.core,None))
        self.assertIsNone(self.producer._BorrowedPaidInputs.select(self.f.root,{"build_id":"B-OTHER"}))
        self.borrow.verify()
        self.assertEqual(before,(self.f.maps.cold.open_count,tuple(self.f.maps.added),len(self.f.maps.guard.handles)))
        self.assertEqual((self.borrow.hits,self.borrow.bytes,self.borrow.misses),(1,expected["bytes"],1))

    def test_issued_file_loses_namespace(self):
        self.assertIsNotNone(self.borrow.read(self.f.a,None))
        self.f.a.with_name("New.olean").write_bytes(b"add")
        with self.assertRaisesRegex(ValueError,"NAMESPACE"):
            self.borrow.verify()

    def test_creation_identity_and_slot_loss(self):
        self.borrow.created += 1
        self.assertIsNone(self.borrow.read(self.f.a,None))
        next_borrow=self.producer._BorrowedPaidInputs.select(self.f.root,self.row)
        self.assertIsNotNone(next_borrow.read(self.f.a,None))
        import performance_resource_scheduling_r122 as resources
        with patch.object(resources._ACTIVE_LOCAL,"current",None):
            with self.assertRaisesRegex(ValueError,"SLOT_CHANGED"):next_borrow.verify()
        self.owner.submit(self.f.maps.close).result()
        with self.assertRaisesRegex(ValueError,"FINAL_WINDOW_CHANGED"):next_borrow.verify()



@unittest.skipUnless(os.name == "nt", "native Windows handles, notifications and USN required")
class CompletedCallbackPublication(unittest.TestCase):
    """A dynamic setup can lend exact held files only after its authenticated finish."""
    def setUp(self):
        import test_bounded_paid_input_batch_r122 as fixture
        self.f = fixture.SharedInputs(methodName="test_consumer_replays_stream_and_selected_callback")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.bid = "B-20261121T080000Z-a1b2c3d4"
        self.root = self.f.root
        self.setup = self.f.setup_ref(self.bid, [self.f.a])
        self.agent = fixture.batch.Owner(self.root,(self.bid,"B-next"),60)
        self.agent.maps.close()
        self.agent.maps = self.f.maps
        self.enterContext(self.agent.activate())
        self.events = []
        this = self
        class Callback:
            def update(self, module, row, size):
                this.events.append(module)
            def verify(self, n, k):
                this.assertEqual((n,k),(1,1))
                if this.fail:
                    raise ValueError("ORIGINAL_CALLBACK_REFUSED")
                this.events.append("verified")
        self.fail = False
        def route(root,target,inputs,snapshot,pinned,**kw):
            return direct.artifact_map_digest(root, root/snapshot["path"], pinned,
                        reference=snapshot, library_stream=Callback())
        self.enterContext(patch.object(direct,"_current_map",side_effect=route))
        self.target = direct.TARGET
        self.row = dict(build_id=self.bid,task_id="T",run_id="R",lease_id="",worker_id="",
                        content_key="content",build_kind=direct.KIND,validated_target=self.target)
        self.db = sqlite3.connect(self.root/".coord/state.sqlite")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE builds(build_id,task_id,run_id,lease_id,worker_id,content_key,build_kind,validated_target,state,exit_code,tokens,finished_at)")
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,task_id,run_id,build_id,payload)")
        self.db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(*self.row.values(),"DONE",0,0,"2026-11-21T00:00:00Z"))
        self.db.execute("INSERT INTO events VALUES(1,'BUILD_GRANTED','T','R',?,'{}')",(self.bid,))
        self.db.commit()
        self.original_grant = dict(grant_event=1,task_id="T",run_id="R",actor="W",attempt="ATTEMPT-R",generation=0)
        # The grant-owner reader has independent tests against recorded leases.
        # Treat it as the boundary for this small synthetic artifact-map fixture.
        self.original_owner = self.enterContext(patch.object(direct,"grant_owner",return_value=dict(self.original_grant)))
        self.output = self.file(".coord/build_exit/"+self.bid+".module.outputs.json",{"original":"controlled","grant":self.original_grant})
        self.expected = dict(build_id=self.bid,output=self.output)
        self.source = self.file(self.target,{"original":"source"})
        self.wait = self.file(".coord/build_exit/"+self.bid+".ordinary.wait.json",dict(actual_child_exit_code=0,
                    basis="ORIGINAL_POPEN_WAIT",schema="ORDINARY_LEAN_ORIGINAL_WAIT_V2",returncode_kind="ACTUAL_CHILD_EXIT",
                    child_pid=4312,creation_filetime_100ns=123456789000111))
        self.published = self.file(".coord/fresh_artifacts/"+self.bid+"/publication.json",
                    dict(build_id=self.bid,schema="SCOPED_NATIVE_LEAF_PUBLICATION_V1",output=self.output,original_wait=self.wait))
        import performance_resource_scheduling_r122 as resources
        self.enterContext(patch.object(resources._ACTIVE_LOCAL,"current",
                          ((self.root,"PAID_SCAN","equivalent fixture"),lambda:None),create=True))

    def file(self,name,obj):
        path=self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(leaf.canonical(obj))
        return leaf.file_bytes(self.root,path)[1]

    def compute(self,phase):
        return self.agent.submit(self.f.maps.compute,direct,self.target,self.f.inputs,self.setup,self.f.pinned,phase).result()

    def publish(self,summary):
        before=self.file(".coord/build_exit/"+self.bid+".module.before.json",dict(schema="SCOPED_LEAF_BEFORE_V1",job=self.row,
             artifact_map=summary,setup_snapshot=self.setup, inputs=self.f.inputs,toolchain=self.f.inputs["toolchain"],source=self.source,
             grant=self.original_grant))
        payload=dict(ordinary_module_artifact_observation=dict(before=before,binding=self.output),
             actual_process_exit_code=0,resource_quiescence_qualified=True,resource_lock_released=True,strict_inputs_current=True,
             child_pid=4312,ordinary_lean_original_wait=self.wait,scoped_native_publication=self.published)
        self.db.execute("INSERT INTO events VALUES(2,'BUILD_PASS','T','R',?,?)",(self.bid,json.dumps(payload)))
        self.db.commit()

    def select(self,expected=None):
        return direct._BorrowedPaidInputs.select(self.root,self.row,self.expected if expected is None else expected)

    def test_original_callbacks_remain_mandatory_and_only_exact_held_file_is_lent(self):
        summary,first=self.compute("prepare")
        self.publish(summary)
        self.assertIsNone(self.select())
        self.assertEqual(self.compute("finish")[1]["whole_map_hits"],0)
        self.assertFalse(self.f.maps.completed)
        self.assertIsNone(self.f.maps.memo)
        self.assertEqual(self.events.count("verified"),2)
        self.assertIsNone(self.select(dict(self.expected, output=self.source)))
        issued=self.select()
        self.assertIsNotNone(issued)
        count=self.f.maps.cold.open_count
        self.assertEqual(issued.read(self.f.a,None),leaf.file_bytes(self.root,self.f.a)[1])
        self.assertIsNone(issued.read(self.f.b,None))
        self.assertEqual(self.f.maps.cold.open_count,count)
        # Exact callback replay on the already-bound group is still independent.
        self.compute("prepare")
        self.assertEqual(self.events.count("verified"),3)
        issued.verify()
        self.db.execute("UPDATE events SET payload=? WHERE event_id=1",('{"changed":"grant"}',))
        self.db.commit()
        with self.assertRaisesRegex(ValueError,"PROVENANCE_CHANGED"):
            issued.verify()

    def test_failed_callback_invalidates_and_failed_new_phase_cannot_restore_old_proof(self):
        summary,_=self.compute("prepare")
        self.publish(summary)
        self.compute("finish")
        issued=self.select()
        self.assertIsNotNone(issued.read(self.f.a,None))
        self.fail=True
        with self.assertRaisesRegex(ValueError,"ORIGINAL_CALLBACK_REFUSED"):
            self.compute("prepare")
        self.assertIsNone(self.select())
        with self.assertRaisesRegex(ValueError,"CHANGED|LOST"):
            issued.verify()
        self.fail=False
        self.compute("finish")
        self.assertIsNone(self.select())

    def test_changed_original_task_owner_cannot_lend_and_fails_revalidation(self):
        summary,_=self.compute("prepare")
        self.publish(summary)
        self.compute("finish")
        issued=self.select()
        self.assertIsNotNone(issued.read(self.f.a,None))
        self.original_owner.return_value=dict(self.original_grant,actor="unregistered")
        self.assertIsNone(self.select())
        with self.assertRaisesRegex(ValueError,"ORIGINAL_OWNER_AT_GRANT"):
            issued.verify()

    def test_wrong_original_map_and_closed_snapshot_never_issue(self):
        summary,_=self.compute("prepare")
        self.compute("finish")
        self.publish(dict(summary,sha256="0"*64))
        self.assertIsNone(self.select())
        self.agent.submit(self.f.maps.close).result()
        self.assertIsNone(self.select())

class L4CallbackQualification(unittest.TestCase):
    def test_prepare_only_callback_and_other_grant_cannot_lend(self):
        from types import SimpleNamespace
        scope=direct._PaidL4Maps(Path.cwd(),"fixture",lambda:None,None)
        row={"build_id":"old","validated_target":"T"}
        scope.maps=SimpleNamespace(simple=False)
        scope.issued=1
        scope.rows=[dict(original_build_id="old",target="T",callback_free_map=False)]
        with patch.object(scope,"check_slot",return_value=True):
            self.assertFalse(scope.has_simple_publication(row))
            scope.maps.simple=True
            self.assertFalse(scope.has_simple_publication(row))
            scope.rows.append(dict(original_build_id="other",target="T",callback_free_map=True))
            self.assertFalse(scope.has_simple_publication(row))
            scope.rows.append(dict(original_build_id="old",target="T",callback_free_map=True))
            self.assertTrue(scope.has_simple_publication(row))
            scope.poisoned="test refusal"
            self.assertFalse(scope.has_simple_publication(row))

class ExplicitUnionRefusals(unittest.TestCase):
    def test_reference_mismatch_envelope_duplicate_self_and_inconsistent_collision(self):
        f=UnionProjectionTests(methodName="test_fresh_scope_and_parent_order_do_not_share_calculations")
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            records=[f.make(root,n) for n in ("Parent.One","Parent.Two")]
            sealed=parent.checked_union()
            def assert_refuses(records,why,child="Child"):
                with self.assertRaises(ValueError) as cold:
                    sealed.assemble(root,child,records)
                with parent.publication_read(root,integrated_inputs=True):
                    with self.assertRaises(ValueError) as protected:
                        publication_inputs.assemble(root,child,records)
                self.assertEqual(str(cold.exception),str(protected.exception))
                self.assertIn(why,str(protected.exception))
            assert_refuses([records[0],records[0]],"PARENT_COUNT")
            assert_refuses(records,"SELF","Parent.One")
            broken=dict(records[1],olean=dict(records[1]["olean"],sha256="0"*64))
            assert_refuses([records[0],broken],"DIRECT_BINARY")
            path=root/records[1]["setup"]["path"]
            path.write_bytes(path.read_bytes().replace(b"fixture-A",b"fixture-B"))
            records[1]["setup"]=leaf.file_bytes(root,path)[1]
            assert_refuses(records,"OVERLAP")

@unittest.skipUnless(os.name == "nt", "original Windows file object and sharing semantics")
class DistinctObjectGuards(unittest.TestCase):
    def setUp(self):
        import test_bounded_paid_input_batch_r122 as fixtures
        self.batch=fixtures.batch
        self.f=fixtures.SharedInputs(methodName="test_distinct_setups_and_exact_delta")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_real_distinct_kernel_objects_hash_handle_released_and_delta_count(self):
        import ctypes
        from ctypes import wintypes as w
        compare=ctypes.WinDLL("kernelbase",use_last_error=True).CompareObjectHandles
        compare.argtypes=[w.HANDLE,w.HANDLE]
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        k.GetHandleInformation.argtypes=[w.HANDLE,ctypes.POINTER(w.DWORD)]
        original=self.batch.SeparateFileObject.retain
        witnesses=[]
        def retain(instance,path,data,ref):
            original(instance,path,data,ref)
            held=instance.guard.handles[str(path)][0]
            self.assertEqual(compare(w.HANDLE(data),w.HANDLE(held)),0)
            self.assertEqual(instance.guard.window.ident(data),instance.guard.window.ident(held))
            witnesses.append((data,held))
        with patch.object(self.batch.SeparateFileObject,"retain",retain):
            _,first=self.f.compute(self.f.first,"prepare")
            self.assertEqual((first["artifact_opens"],first["file_guard_open_attempts"],first["file_guard_opens"],first["content_and_file_guard_opens"]),(3,3,3,6))
            self.assertEqual(first["physical_new_paths"],first["file_guard_open_paths"])
            self.assertEqual(first["file_guard_open_paths_sha256"],first["physical_new_paths_sha256"])
            handle,retained=witnesses[-1];flags=w.DWORD()
            self.assertFalse(k.GetHandleInformation(handle,ctypes.byref(flags)))
            self.assertEqual(ctypes.get_last_error(),6)
            self.assertTrue(k.GetHandleInformation(retained,ctypes.byref(flags)))
            _,finish=self.f.compute(self.f.first,"finish")
            self.assertEqual((finish["file_guard_opens"],finish["content_and_file_guard_opens"]),(0,0))
            _,second=self.f.compute(self.f.second,"prepare")
            self.assertEqual((second["artifact_opens"],second["file_guard_opens"],second["content_and_file_guard_opens"]),(1,1,2))
        with self.assertRaises(OSError): self.f.a.write_bytes(b"changed")
        with self.assertRaises(OSError): self.f.a.rename(self.f.a.with_suffix(".renamed"))
        self.f.maps.close()
        self.f.a.write_bytes(b"released")
        self.f.a.rename(self.f.a.with_suffix(".renamed"))

    def test_hard_link_alias_and_directory_name_change_are_refused(self):
        alias=self.f.a.with_name("pre-existing-link.olean")
        os.link(self.f.a,alias)
        self.f.compute(self.f.first,"prepare")
        with self.assertRaises(OSError): alias.write_bytes(b"would break hash")
        os.link(self.f.a,self.f.a.with_name("new-alias.olean"))
        with self.assertRaisesRegex(ValueError,"NAMESPACE|JOURNAL"):
            self.f.compute(self.f.first,"finish")

    def test_wrong_second_handle_and_open_failure_poison_whole_window(self):
        from contextlib import contextmanager
        for fault in ("different_file","cannot_open"):
            import test_bounded_paid_input_batch_r122 as fixtures
            f=fixtures.SharedInputs(methodName="test_distinct_setups_and_exact_delta")
            f.setUp()
            try:
                f.compute(f.first,"prepare")
                guard=f.maps.guard
                guarded=guard.api.guarded
                @contextmanager
                def wrong(path):
                    if path==f.b:
                        if fault=="cannot_open": raise PermissionError("injected guard open refusal")
                        with guarded(f.a) as other:yield other
                    else:
                        with guarded(path) as ordinary:yield ordinary
                with patch.object(guard.api,"guarded",wrong):
                    with self.assertRaises((ValueError,PermissionError)):
                        f.compute(f.second,"prepare")
                self.assertTrue(guard.closed)
                self.assertFalse(guard.handles)
                with self.assertRaises(ValueError): f.compute(f.first,"finish")
            finally:f.doCleanups()
