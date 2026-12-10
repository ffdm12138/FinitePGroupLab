import owned_native_records as native_records
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import ctypes
import json
import mmap
import os
import subprocess
import sys
import time
import unittest

if __name__=="__main__" and len(sys.argv)>1 and sys.argv[1]=="channel-child":
    sys.path[:0]=sys.argv[2:4]
import scoped_leaf_producer_r12 as producer
import theorem_tree_leaf as leaf
batch=producer._paid_batch_provider()

@unittest.skipUnless(os.name=="nt","native Windows file handles and NTFS required")
class SharedInputs(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name).resolve()
        self.pinned=self.root/"pinned"
        self.a=self.root/".lake/build/A.olean"
        self.b=self.root/".lake/build/B.olean"
        self.core=self.pinned/"lib/lean/Init.olean"
        self.dll=self.pinned/"bin/rt.dll"
        for p in (self.a,self.b,self.core,self.dll):
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(p.name.encode())
        self.inputs={"toolchain":{"pinned":"test"},"parent":{"module":"Example","historical_complete_map":None}}
        (self.root/".coord/build_exit").mkdir(parents=True)
        self.first=self.setup_ref("B-A", [self.a])
        self.second=self.setup_ref("B-B", [self.a,self.b])
        self.maps=batch.SharedMaps(self.root,time.monotonic()+60)
        self.addCleanup(self.maps.close)
        p=patch("build_resource_native.load_budget",return_value={"RESERVE_PHYSICAL_BYTES":3<<30})
        p.start()
        self.addCleanup(p.stop)

    def setup_ref(self,bid,entries):
        p=self.root/".coord/build_exit"/(bid+".module.setup.json")
        p.write_text(json.dumps({"importArts":{x.stem:[[str(x)]] for x in entries}}))
        return leaf.file_bytes(self.root,p)[1]

    def compute(self,ref,phase):
        return self.maps.compute("Example",self.inputs,ref,self.pinned,phase)

    def test_distinct_setups_and_exact_delta(self):
        a,one=self.compute(self.first,"prepare")
        self.assertEqual(one["artifact_opens"],3)
        self.assertEqual(self.compute(self.first,"finish")[1]["whole_map_hits"],1)
        b,two=self.compute(self.second,"prepare")
        self.assertNotEqual(a["sha256"],b["sha256"])
        self.assertEqual((two["artifact_opens"],two["held_row_hits"],two["physical_new_paths"]),(1,3,[".lake/build/B.olean"]))
        self.assertEqual(self.compute(self.second,"finish")[0],b)
        self.maps.close()
        self.a.write_bytes(b"after close")
        with self.assertRaisesRegex(ValueError,"COLD_START_PHASE"):
            self.compute(self.second,"finish")

    def test_consumer_replays_stream_and_selected_callback(self):
        self.compute(self.first, "prepare")
        self.compute(self.first, "finish")
        expected = self.compute(self.second, "prepare")[0]
        self.compute(self.second, "finish")
        class Stream:
            def __init__(self): self.rows = []
            def update(self, module, row, count): self.rows.append(module)
            def verify(self, core, runtime): self.asserted = (core, runtime)
        streams = []
        before = self.maps.cold.open_count
        token = batch.READER.set(self.maps)
        try:
            for _ in range(2):
                stream = Stream()
                streams.append(stream)
                result = producer.artifact_map_digest(self.root, self.root/self.second["path"],
                    self.pinned, reference=self.second, library_stream=stream)
                self.assertEqual(result, expected)
        finally:
            batch.READER.reset(token)
        self.assertEqual([len(stream.rows) for stream in streams], [4, 4])
        self.assertEqual([stream.asserted for stream in streams], [(1, 1), (1, 1)])
        self.assertFalse(self.maps.simple)
        self.assertEqual(self.maps.cold.open_count, before)

    def test_changed_pinned_namespace_and_altered_setup_refused(self):
        self.compute(self.first,"prepare")
        self.compute(self.first,"finish")
        (self.dll.parent/"new.dll").write_bytes(b"new")
        with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED"):
            self.compute(self.second,"prepare")

    def test_lake_publication_or_conservative_journal_refusal(self):
        self.compute(self.first,"prepare")
        self.compute(self.first,"finish")
        new=self.a.with_name("Later.olean")
        new.write_bytes(b"later")
        try:
            result,metrics=self.compute(self.second,"prepare")
        except ValueError as exc:
            self.assertRegex(str(exc),"JOURNAL|UNEXPECTED_LAKE_NAMESPACE")
        else:
            self.assertEqual((result["files"],metrics["artifact_opens"],metrics["namespace_rebound_file_handles"]),(4,1,3))

    def test_exact_settled_new_link_does_not_revisit_old_files(self):
        target=self.root/".lake/build/lib/lean/Example.olean"
        target.parent.mkdir(parents=True)
        stage=self.root/".coord/build_exit/Example.stage"
        stage.write_bytes(b"genuinely new native leaf")
        next_setup=self.setup_ref("B-C",[self.a,target])
        self.compute(self.first,"prepare")
        self.compute(self.first,"finish")
        os.link(stage,target)
        self.assertTrue(os.path.samefile(stage,target))
        owner=batch.Owner(self.root,("first","second"),45)
        self.addCleanup(owner.maps.close)
        owner.maps=self.maps
        owner.used.add("first")
        binding=leaf.file_bytes(self.root,stage)[1]
        owner.note_publication("first",binding,target)
        import sqlite3
        with sqlite3.connect(self.root/".coord/state.sqlite") as db:
            db.execute("CREATE TABLE events(build_id,event_type,payload)")
            passed={"scoped_native_publication":binding,"actual_process_exit_code":0,
                    "resource_quiescence_qualified":True,"resource_lock_released":True,"strict_inputs_current":True}
            db.execute("INSERT INTO events VALUES (?,?,?)",("first","BUILD_PASS",json.dumps(passed)))
        db.close()
        owner.confirm_publication("first",{"state":"DONE","actual_supervisor_exit_code":0})
        result,metrics=self.compute(next_setup,"prepare")
        self.assertEqual((result["files"],metrics["artifact_opens"],metrics["held_row_hits"],
                          metrics["namespace_rebound_file_handles"],metrics["proved_expected_appends"]),(4,1,3,0,1))

    def test_writable_mapping_and_missing_intermediate_file(self):
        with self.a.open("rb+") as f:
            view=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_WRITE)
        try:
            with self.assertRaises(OSError):
                self.compute(self.first,"prepare")
        finally:
            view.close()

    def test_altered_signed_setup(self):
        with self.assertRaisesRegex(ValueError,"SETUP_DIGEST|JOURNAL_UNPROVED"):
            self.compute(dict(self.first,sha256="0"*64),"prepare")

    def test_expired_and_changed_toolchain(self):
        self.compute(self.first,"prepare")
        self.inputs["toolchain"]["pinned"]="other"
        with self.assertRaisesRegex(ValueError,"TOOLCHAIN_CHANGED"):
            self.compute(self.second,"prepare")
        self.inputs["toolchain"]["pinned"]="test"
        self.maps.deadline = time.monotonic()-1
        with self.assertRaisesRegex(ValueError,"DEADLINE"):
            self.compute(self.second,"prepare")

    def test_selection_and_finite_original_process_identity(self):
        ids=["B-20261121T071513Z-5324f162","B-20261121T095730Z-2ea86a71"]
        self.assertEqual(batch.selection(ids,wait=True,other=False,limit=2),tuple(ids))
        for names,w,other in ((ids,False,False),(ids,True,True),(ids[:1],True,False),(ids[:1]*2,True,False)):
            with self.assertRaises(batch.Refused):
                batch.selection(names,wait=w,other=other,limit=2)
        import build_resources
        from multiprocessing.connection import PipeConnection
        opts=build_resources.hidden_process_options()
        opts["env"] = os.environ.copy()
        owner=batch.Owner(self.root,ids,10)
        lane=batch.GrantChannel(owner,{},opts)
        self.addCleanup(lane.close)
        code=("import os; from multiprocessing.connection import PipeConnection;"
              "p=PipeConnection(int(os.environ.pop('FPG_PAID_INPUT_CHANNEL_R122')));"
              "p.send_bytes(str(os.getpid()).encode());p.close()")
        with subprocess.Popen([sys.executable,"-B","-c",code],**opts) as proc:
            creation=batch.process_created(int(proc._handle))
            lane.child.close()
            self.assertTrue(lane.parent.poll(5))
            self.assertEqual(int(lane.parent.recv_bytes()),proc.pid)
            self.assertEqual(proc.wait(timeout=10),0)
            self.assertEqual(creation,batch.process_created(int(proc._handle)))

    def test_original_grants_over_two_real_supervisors(self):
        import builds, build_resources, sqlite3
        from datetime import datetime,timedelta,timezone
        from contextlib import closing
        ids=["B-20261121T073758Z-f1380961","B-20261121T095730Z-2ea86a71"]
        actual=Path.cwd().resolve()/".coord/state.sqlite"
        # Reproduce the original recorded job shapes only. Fixture grants/locks
        # and all mutable state stay inside the test's isolated directory.
        with closing(sqlite3.connect(actual.as_uri()+"?mode=ro",uri=True)) as src:
            src.row_factory=sqlite3.Row
            rows=[dict(src.execute("SELECT * FROM builds WHERE build_id=?",(b,)).fetchone()) for b in ids]
        (self.root/"tools/coordinator").mkdir(parents=True)
        database=self.root/".coord/state.sqlite"
        cx=sqlite3.connect(database)
        self.addCleanup(cx.close)
        cx.row_factory=sqlite3.Row
        cx.execute("CREATE TABLE builds ("+",".join('['+k+']' for k in rows[0])+")")
        cx.execute("CREATE TABLE events (event_id INTEGER PRIMARY KEY,task_id,run_id,payload,build_id,event_type)")
        cx.execute("CREATE TABLE worker_leases (task_id,run_id,worker_id,lease_id,attempt_id,fencing_generation,state,expires_at,invalidated_at)")
        cx.execute("CREATE TABLE task_fencing (task_id,current_attempt_id,fencing_generation)")
        apis=Path(builds.__file__).resolve().parent
        live=Path(build_resources.__file__).resolve().parent
        helper=Path(__file__).resolve()
        fixture_files=[self.setup_ref(ids[0],[self.a]),self.setup_ref(ids[1],[self.a,self.b])]
        owner=batch.Owner(self.root,tuple(ids),50)
        self.addCleanup(owner.close)
        receipts=[]
        for row,ref in zip(rows,fixture_files):
            bid=row['build_id']
            row.update(state="RUNNING",tokens=1,pid=None)
            inputs=dict(self.inputs,toolchain={"pinned":"fixture","tools":{"lean":{"path":str(self.pinned/"bin/lean.exe")}}})
            inputs["derived_setup"]={"bytes":ref["bytes"],"sha256":ref["sha256"]}
            fingerprint=json.dumps({"class":"B2","target":row["validated_target"],"argv":[producer.TAG,row["validated_target"]],
                                    "direct_inputs":inputs},sort_keys=True)
            row['content_fingerprint']=fingerprint
            row['content_key']=batch.digest(json.loads(fingerprint))
            cx.execute("INSERT INTO builds VALUES ("+",".join('?' for k in row)+")",tuple(row.values()))
            attempt="ATTEMPT-"+row['run_id']
            expr=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat()
            cx.execute("INSERT INTO worker_leases VALUES (?,?,?,?,?,?,?,?,?)",(row['task_id'],row['run_id'],
                       row['worker_id'],row['lease_id'],attempt,0,"ACTIVE",expr,""))
            descriptor=owner.grant(row,cx)
            holder="BUILD:"+bid+":B2"
            self.assertTrue(builds.acquire_lean_resource_lock(self.root,holder))
            lock=builds._acquired_lean_resource_receipt(self.root,holder)
            try:
                cx.execute("INSERT INTO events(task_id,run_id,payload,build_id,event_type) VALUES (?,?,?,?,?)",
                           (row["task_id"],row["run_id"],json.dumps({"class":"B2","tokens":1,"drain":True,
                           "resource_lock_receipt":lock,"paid_input_batch":descriptor}),bid,"BUILD_GRANTED"))
                cx.commit()
                job=native_records.ordinary_job_context(row)
                jobfile=self.root/".coord"/(bid+".request.json")
                jobfile.write_text(json.dumps({"root":str(self.root),"job":job,"inputs":inputs,"snapshot":ref}))
                options=build_resources.hidden_process_options()
                options["env"]=os.environ.copy()
                lane=batch.GrantChannel(owner,job,options)
                try:
                    cmd=[sys.executable,"-B",str(helper),"channel-child",str(apis),str(live),str(jobfile)]
                    with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**options) as proc:
                        identity={"creation_filetime_100ns":batch.process_created(int(proc._handle))}
                        cx.execute("UPDATE builds SET pid=? WHERE build_id=?",(proc.pid,bid))
                        cx.commit()
                        lane.start(proc,identity)
                        stdout,stderr=proc.communicate(timeout=20)
                        self.assertEqual(proc.wait(),0,stderr)
                        maps=json.loads(stdout)
                        self.assertEqual(maps[0],maps[1])
                    lane.close()
                    self.assertEqual([p["phase"] for p in lane.phases],["prepare","finish"])
                    self.assertIsNotNone(maps[0],lane.phases)
                    self.assertEqual(lane.phases[0]["complete_map"],maps[0])
                    receipts.append(lane.phases)
                finally:
                    lane.close()
                cx.execute("UPDATE builds SET state='DONE',tokens=0 WHERE build_id=?",(bid,))
                cx.commit()
            finally:self.assertTrue(builds.release_lean_resource_lock(self.root,lock))
        self.assertEqual([v[0]["artifact_opens"] for v in receipts],[3,1])
        self.assertEqual([v[1]["whole_map_hits"] for v in receipts],[1,1])

    def test_l4_repeat_different_setup_and_slot_loss(self):
        import performance_resource_scheduling_r122 as scheduling
        check=lambda:None
        tx="fixture-l4"
        slot=((self.root,"L4",tx),check)
        def old(ref,bid):
            inputs=dict(self.inputs,derived_setup={"bytes":ref["bytes"],"sha256":ref["sha256"]},schema="FIXTURE")
            digest=producer.artifact_map_digest(self.root,self.root/ref["path"],self.pinned,reference=ref,parent=inputs["parent"])
            return dict(job={"build_id":bid},source={"path":"Example.lean"},setup_snapshot=ref,inputs=inputs,artifact_map=digest)
        a,b=old(self.first,"B-A"),old(self.second,"B-B")
        with patch.object(scheduling._ACTIVE_LOCAL,"current",slot,create=True):
            with producer.paid_l4_scope(self.root,tx,check) as l4:
                with producer.paid_l4_scope(self.root,tx,check) as nested:
                    self.assertIs(nested,l4)
                for record in (a,b,a):
                    self.assertEqual(l4.consume("Example",record,self.pinned),record["artifact_map"])
                data=l4.verify_for_commit()
                self.assertEqual((data["issued"],data["retained_inputs"],data["retained_setups"]),(3,4,2))
                self.assertEqual([row["counts"]["artifact_opens"] for row in data["observations"]],[3,1,0])
                self.assertEqual(data["precommit_namespace_checks"],1)
                self.assertGreater(data["resource_check_calls"],3)
                self.assertEqual(len(data["production_sources"]),6)
                unsupported=dict(a,inputs=dict(a["inputs"],derived_setup=None))
                self.assertIsNone(l4.consume("Example",unsupported,self.pinned))
                self.assertEqual(l4.legacy({"build_id":"B-A","validated_target":"Example"},unsupported,self.pinned),a["artifact_map"])
                data=l4.verify_for_commit()
                self.assertEqual(data["verified_independent_fallbacks"],1)
                self.assertEqual(data["fallbacks"][0]["reason"],"NO_DERIVED_ORIGINAL_SETUP_BINDING")
                self.assertEqual([row["counts"]["whole_map_hits"] for row in data["observations"]],[0,0,1])
                with patch.object(scheduling._ACTIVE_LOCAL,"current",None):
                    with self.assertRaisesRegex(ValueError,"PRECOMMIT_PROOF"):l4.verify_for_commit()
                new=self.core.with_name("late.olean")
                new.write_bytes(b"late")
                with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED"):l4.verify_for_commit()
            self.assertTrue(l4.closed)
            self.assertIsNone(l4.maps.guard)

    def test_group_asset_uses_lower_map_without_upper_mapper_callback(self):
        import performance_resource_scheduling_r122 as scheduling
        check = lambda: None
        inputs = dict(self.inputs, derived_setup={"bytes":self.first["bytes"], "sha256":self.first["sha256"]})
        expected = self.compute(self.first, "prepare")[0]
        self.compute(self.first, "finish")
        owner = batch.Owner(self.root, ("B-A", "B-B"), 45)
        owner.maps = self.maps
        self.addCleanup(owner.close)
        old = {"inputs":inputs, "setup_snapshot":self.first, "artifact_map":expected}
        row = {"build_id":"B-A", "validated_target":"Example"}
        with patch.object(scheduling._ACTIVE_LOCAL, "current", ((self.root,"PAID_SCAN","demo"),check), create=True), \
             patch.object(producer, "_current_map", side_effect=AssertionError("upper map callback")) as upper:
            before = self.maps.cold.open_count
            self.assertEqual(producer._group_asset_map(owner, self.root, row, old, self.pinned), expected)
            upper.assert_not_called()
            self.assertEqual(self.maps.cold.open_count, before)

    def test_inactive_fixture_or_no_native_assets_has_no_effect(self):
        with producer.paid_l4_scope(self.root,"empty",lambda:None) as ctx:
            self.assertEqual(ctx.verify_for_commit()["issued"],0)

    def test_fence_revoked_and_missing_generation(self):
        import sqlite3
        from datetime import datetime,timedelta,timezone
        with sqlite3.connect(":memory:") as c:
            row={"task_id":"T","run_id":"R","lease_id":"L","worker_id":"W"}
            c.execute("CREATE TABLE worker_leases (task_id,run_id,lease_id,worker_id,attempt_id,fencing_generation,state,expires_at,invalidated_at)")
            c.execute("CREATE TABLE task_fencing (task_id,current_attempt_id,fencing_generation)")
            c.execute("INSERT INTO worker_leases VALUES ('T','R','L','W','A',0,'ACTIVE',?,'')",((datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),))
            self.assertEqual(batch.fence(c,row)["generation"],0)
            c.execute("INSERT INTO task_fencing VALUES ('T','B',1)")
            with self.assertRaisesRegex(batch.Refused,"FENCE_CHANGED"):batch.fence(c,row)
            c.execute("UPDATE task_fencing SET current_attempt_id='A',fencing_generation=0")
            c.execute("UPDATE worker_leases SET invalidated_at='now'")
            with self.assertRaisesRegex(batch.Refused,"FENCE_CHANGED"):batch.fence(c,row)

    def test_cold_map_keeps_profile_context_for_both_generations(self):
        import native_artifact_map as maps
        import scoped_native_execution as execution
        results = []
        for scope, entry in ((maps.R12, producer._current_map),
                             (maps.R126, execution.r126__current_map)):
            with self.subTest(scope="R12" if scope is maps.R12 else "R126"):
                before = (scope.reader.get(), scope.phase.get(), scope.l4.get())
                self.assertIsNone(before[0])
                result = entry(self.root, "Example", self.inputs, self.first, self.pinned)
                results.append(result)
                self.assertEqual((scope.reader.get(), scope.phase.get(), scope.l4.get()), before)
                with patch.object(maps, "parent_bound", new=lambda *args, **kwargs: b"forged"):
                    with self.assertRaisesRegex(ValueError, "BATCH_MAP_OWNER_ALIAS"):
                        entry(self.root, "Example", self.inputs, self.first, self.pinned)
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0]["files"], 3)

    def test_loaded_map_identity_is_checked_before_memo_hit(self):
        import native_artifact_map as maps
        expected, _ = self.compute(self.first, "prepare")
        self.assertIsNotNone(self.maps.memo)
        original = maps.current_map.__code__
        try:
            maps.current_map.__code__ = (lambda *args, **kwargs: None).__code__
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_"):
                self.compute(self.first, "finish")
        finally:
            maps.current_map.__code__ = original
        self.assertIs(maps.current_map.__code__, original)
        self.assertEqual(self.compute(self.first, "finish")[0], expected)


if __name__=="__main__" and len(sys.argv)>1 and sys.argv[1]=="channel-child":
    data=json.loads(Path(sys.argv[4]).read_bytes())
    child=batch.ChildChannel(Path(data['root']),data['job'],os.environ)
    try:
        result=[child.request(phase,data['job']['validated_target'],data['inputs'],data['snapshot']) for phase in ("prepare","finish")]
        print(json.dumps(result))
    finally:child.pipe.close()
elif __name__=="__main__":
    unittest.main()
