import build_intent_policy as intent
"""Bounded input and supervisor-selection fixtures. No compiler is launched."""
from pathlib import Path
from unittest.mock import patch

import copy
import json
import sqlite3
import sys
import tempfile
import unittest

import build_runner as runner
import builds
import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as direct
import scoped_parent_setup_r12 as setup
import theorem_tree_leaf as leaf


class DerivedSetups(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.spec=setup.SUBJECTS[0]

    def put(self,p,data):
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        return leaf.file_bytes(self.root,p)[1]

    def test_exact_finite_dispatch_and_independent_ordinary_inputs(self):
        self.assertEqual({s.target for s in setup.SUBJECTS},guard.NATIVE_DERIVED)
        for s in setup.SUBJECTS:
            expected=[direct.TAG,s.target]
            self.assertTrue(guard.native_command(expected))
            self.assertEqual(builds.build_policy(direct.KIND,s.target)["command"],expected)
            self.assertTrue(intent.ordinary_monitored({"build_kind":direct.KIND,"validated_target":s.target}))
            vec=runner._active_ordinary_lean_inputs(direct.KIND,s.target)
            self.assertEqual(vec.count("tools/coordinator/scoped_parent_setup_r12.py"),1)
            self.assertEqual(vec[-1],runner.ORDINARY_LEAN_INPUTS[-1])
            self.assertTrue(guard._direct_native_scheduler_reason(self.root,{self.root/s.target}))
            for bad in ([direct.TAG,s.target,"more"],[direct.TAG,s.target.lower()],[direct.TAG,"FinitePGroups"]):
                self.assertFalse(guard.native_command(bad))
                self.assertTrue(guard.command_reason(self.root,bad))
        with patch.dict(sys.modules,{"scoped_parent_setup_r12":None,"scoped_leaf_producer_r12":None}):
            for kind,target in (("LEAN_FILE",self.spec.target),("LAKE_MODULE",self.spec.module)):
                self.assertTrue(intent.ordinary_monitored({"build_kind":kind}))
                self.assertNotIn("tools/coordinator/scoped_parent_setup_r12.py",runner._active_ordinary_lean_inputs(kind,target))
            self.assertNotIn("tools/coordinator/scoped_parent_setup_r12.py",runner._active_ordinary_lean_inputs(direct.KIND,direct.TARGET))

    def test_generated_bytes_have_exact_parent_art_and_identity(self):
        s=self.spec;root=self.root
        op=direct._output(root,s.parent_module)
        parent_olean=self.put(op,b"original-parent-artifact")
        parent_setup=root/"orig.setup.json"
        table={"plugins":[],"package":"FinitePGroups","options":direct.OPTIONS,"name":s.parent_module,"isModule":False,
               "importArts":{"Mathlib.X":[["X"]],"A.Y":[["Y"]]},"dynlibs":[]}
        def wire(table):
            raw=json.dumps(table).encode()
            for n in ("Mathlib.X","A.Y"):
                raw=raw.replace(json.dumps(n).encode()+b': ',b'\n  '+json.dumps(n).encode()+b':\n  ')
            return raw
        parent={"module":s.parent_module,"setup":self.put(parent_setup,wire(table)),"olean":parent_olean}
        computed=setup.derive(root,s,parent)
        expected=dict(table,name=s.module,importArts={**table["importArts"],s.parent_module:[[str(op)]]})
        self.assertEqual(leaf.strict_json(computed),expected)
        for mutate in (lambda t:t.update(name="Other"),lambda t:t.update(isModule=True),
                       lambda t:t.update(plugins=["unpaid"]),lambda t:t["options"].update(maxSynthPendingDepth=True),
                       lambda t:t["importArts"].update({s.module:[]}),lambda t:t["importArts"].update({s.parent_module:[]})):
            forged=copy.deepcopy(table);mutate(forged);bad=dict(parent,setup=self.put(parent_setup,wire(forged)))
            with self.assertRaises(ValueError):
                setup.derive(root,s,bad)
        parent["setup"]=self.put(parent_setup,wire(table))
        op.write_bytes(b"substitution")
        with self.assertRaisesRegex(ValueError,"PARENT_CURRENT_BYTES"):setup.derive(root,s,parent)

    def test_derived_recipe_refuses_orphan_setup_and_existing_output(self):
        for s in setup.SUBJECTS:
            self.assertTrue(direct.outputs_absent(self.root,s.target))
            for p in (direct._setup_path(self.root,s.module), direct._output(self.root,s.module)):
                self.put(p,b"existing")
                with self.assertRaisesRegex(ValueError,"ALREADY_PRODUCED"):direct.outputs_absent(self.root,s.target)
                p.unlink()
            self.put(self.root/s.target,b"import Foreign\n")
            self.assertFalse(direct.target_check(self.root,s.target)[0])

    def test_native_parent_material_map_is_verified_during_single_scan(self):
        s=self.spec;r=self.root;core=r/"tool/lib/lean/Init.olean";self.put(core,b"core")
        self.put(r/"tool/bin/fixture.dll",b"runtime")
        ext=r/".lake/external/X.olean";self.put(ext,b"x")
        par=direct._output(r,s.parent_module);self.put(par,b"parent")
        def measured(mapping, historical=None):
            sp=r/"input.json";ref=self.put(sp,leaf.canonical({"importArts":mapping}))
            return direct.artifact_map_digest(r,sp,r/"tool",reference=ref,parent=historical)
        old={"Mathlib.X":[[str(ext)]]};receipt=measured(old)
        new={**old,s.parent_module:[[str(par)]]}
        parent={"module":s.parent_module,"historical_complete_map":receipt}
        once=measured(new,parent)
        self.assertEqual(once["files"],receipt["files"]+1)
        for path in (core,ext,r/"tool/bin/fixture.dll"):
            original=path.read_bytes();path.write_bytes(original+b"drift")
            with self.assertRaisesRegex(ValueError,"NATIVE_PARENT_INPUTS_CHANGED"):measured(new,parent)
            path.write_bytes(original)

    def test_new_fingerprint_binds_paid_b1_and_reference_derivation(self):
        s=self.spec
        d={"schema":"DERIVED_NATIVE_LEAF_INPUTS_V1","source_sha256":s.digest,"b1":{"build_id":s.b1},
           "parent":{"build_id":s.parent_build,"module":s.parent_module,"olean":{"path":
                ".lake/build/lib/lean/"+s.parent_module.replace(".","/")+".olean"}},
           "derived_setup":setup.setup_ref(b"computed")}
        d["b1"].update(event=1,original_wait={"path":".coord/build_exit/"+s.b1+".ordinary.wait.json"},
                       source_owner={"actor":"fixture","outbox":"fixture"})
        d["parent"].update(event={"event_id":2},original_wait={},output={},before={},source={},
                           setup={"path":".coord/build_exit/"+s.parent_build+".module.setup.json"},historical_complete_map=None)
        d.update(configs={k:{} for k in ("lean-toolchain","lake-manifest.json","lakefile.toml")},
                 package_revisions={"fixture":"1"*40},toolchain={"tools":{k:{} for k in ("lake","lean","leanchecker")}},
                 historical_external_bytes_qualified=False)
        v={"class":"B2","target":s.target,"argv":[direct.TAG,s.target],"direct_inputs":d}
        self.assertTrue(direct.fingerprint_bound(v))
        for k,field,value in (("b1","build_id","wrong"),("parent","build_id","other"),
                              ("derived_setup","derivation","OLD_LAKE"),("derived_setup","bytes",True)):
            x=copy.deepcopy(v);x["direct_inputs"][k][field]=value
            self.assertFalse(direct.fingerprint_bound(x))
        x=copy.deepcopy(v);x["argv"].append("-o");self.assertFalse(direct.fingerprint_bound(x))

    def test_only_future_p02_output_owner_may_grant(self):
        r={"task_id":"OTHER","run_id":"RUN-FOREIGN","build_id":"B-X"}
        con=sqlite3.connect(":memory:");self.addCleanup(con.close)
        with self.assertRaisesRegex(ValueError,"REGISTERED_P02_SUCCESSOR_REQUIRED"):
            direct.grant_owner(self.root,con,r,direct_output=True,module=self.spec.module)
        con.row_factory=sqlite3.Row
        con.execute("create table builds(build_id,task_id,run_id,build_kind,validated_target,state,exit_code)")
        old_task="TASK-FRONTIER-20261119-R12-P02-OLD";old_run="RUN-R12-P02-OLD-01"
        con.execute("insert into builds values(?,?,?,?,?,?,?)",(self.spec.b1,old_task,old_run,"LEAN_FILE",self.spec.target,"DONE",0))
        with self.assertRaisesRegex(ValueError,"DISTINCT_AUTHENTICATED_SUCCESSOR"):
            direct.grant_owner(self.root,con,dict(r,task_id=old_task,run_id=old_run),direct_output=True,module=self.spec.module)



    def test_computed_setup_runs_the_original_prepare_finish_and_publication_protocol(self):
        from contextlib import ExitStack
        from unittest.mock import Mock
        import os
        import lean_resource_lock
        s=self.spec;r=self.root
        bid="B-FIXTURE-DERIVED"
        e,_=leaf.paths(r,bid,s.module)
        e["before"].parent.mkdir(parents=True)
        src=self.put(r/s.target,("import "+s.parent_module+"\n").encode())
        op=direct._output(r,s.parent_module)
        art=self.put(op,b"already-paid-parent")
        ext=r/".lake/build/lib/lean/A/Y.olean";self.put(ext,b"actual-fixture-input")
        table={"plugins":[],"package":"FinitePGroups","options":direct.OPTIONS,"name":s.parent_module,
               "isModule":False,"importArts":{"A.Y":[[str(ext)]]},"dynlibs":[]}
        raw=json.dumps(table).replace('"A.Y": ','\n  "A.Y":\n  ').encode()
        parent={"module":s.parent_module,"olean":art,"historical_complete_map":None,"setup":self.put(r/"paid/setup.json",raw)}
        calculated=setup.derive(r,s,parent)
        pin=r/"pinned"
        self.put(pin/"lib/lean/Init.olean",b"core")
        self.put(pin/"bin/fixture.dll",b"runtime")
        tool={"pinned":"leanprover/lean4:v4.34.0-rc1","tools":{"lean":{"path":str(pin/"bin/lean.exe")}}}
        for n in ("lean-toolchain","lake-manifest.json","lakefile.toml"):
            self.put(r/n,n.encode())
        inputs={"toolchain":tool,"source_sha256":src["sha256"],"parent":parent,"derived_setup":setup.setup_ref(calculated)}
        job={"build_id":bid,"validated_target":s.target,"content_key":direct.fresh.canonical_hash(
               {"class":"B2","target":s.target,"argv":[direct.TAG,s.target],"direct_inputs":inputs})}
        owner={"actor":"scoped-fixture","outbox":"test"}
        limit={"schema":"DIRECT_LEAF_SINGLE_HEAD_JOB_V1","limit":2,"flags":0x2308,"initial_members":[os.getpid()],
               "owner":{"supervisor_pid":os.getpid(),"active_process_limit":2,"limit_flags":0x2308,"kill_on_close":True,
                        "breakaway_allowed":False,"job_handle_inherited":False,"job_name":None}}
        cap=Mock();cap.members.return_value=[os.getpid()]
        with ExitStack() as context:
            for name,value in (("_sealed_job",owner),("trusted_inputs",inputs),("single_head_owner",(cap,limit)),
                               ("source_digest",src["sha256"]),("grant_owner",owner)):
                context.enter_context(patch.object(direct,name,return_value=value))
            context.enter_context(patch.object(direct,"admission",return_value=None))
            prep=direct.prepare(r,job,{})
            self.assertEqual(leaf.bound(r,prep["value"]["setup_snapshot"],retain=True),calculated)
            self.assertEqual(prep["value"]["actual_command"],[str(pin/"bin/lean.exe"),s.target,"-o",
                str(direct._stage(r,bid,s.target)),"--setup",str(e["setup"]),"--json"])
            self.assertFalse(direct._setup_path(r,s.module).exists())
            self.assertFalse(direct._output(r,s.module).exists())
            wait=self.put(e["before"].with_name(bid+".ordinary.wait.json"),leaf.canonical({"subject_sha256":"subject",
                 "supervisor_pid":os.getpid(),"actual_child_exit_code":0,"basis":"ORIGINAL_POPEN_WAIT"}))
            self.put(e["before"].with_name(bid+".resources.json"),leaf.canonical({"subject_sha256":"subject",
                     "actual_child_exit_code":0,"owned_descendants_quiescent":True,"remaining_descendant_pids":[],"errors":[],"reason":None}))
            self.put(direct._stage(r,bid,s.target),b"fixture-produced-native-olean")
            ext.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"ARTIFACT_INPUT_CHANGED"):
                direct.finish(r,job,prep,"subject",wait,0)
            ext.write_bytes(b"actual-fixture-input")
            out=direct.finish(r,job,prep,"subject",wait,0)
            obs=direct.validate_recorded(r,job,prep["reference"],out,"subject",wait,0,require_output=True)
            self.assertTrue(obs["current"])
            self.assertFalse(direct._output(r,s.module).exists())
            sqlite3.connect(r/".coord/state.sqlite").close()
            lock=r/"tools/coordinator/.lean_resource.lock";self.put(lock,("BUILD:"+bid+":B2").encode())
            st=lock.stat();rec=lean_resource_lock.receipt_from_snapshot(lock.read_bytes(),(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
            rec["evidence_kind"]="ACQUIRED_HANDLE"
            row={"build_id":bid,"validated_target":s.target,"build_kind":direct.KIND,"state":"RUNNING","tokens":1}
            terminal={"terminal":True,"inputs_current":True,"resource_quiescence_qualified":True,"child_returncode":0,
                      "original_wait":wait,"resource_observation":{"fixture":True},"module_artifact_observation":obs}
            proof=direct.publish(r,row,terminal,rec)
            self.assertEqual(direct.publish(r,row,terminal,rec),proof)
            self.assertTrue(os.path.samefile(direct._stage(r,bid,s.target),direct._output(r,s.module)))


class RegisteredSubjects(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        p=self.root/".coord/state.sqlite";p.parent.mkdir()
        self.db=sqlite3.connect(p);self.addCleanup(self.db.close);self.db.row_factory=sqlite3.Row
        self.db.executescript("""
          create table events(event_id integer primary key,event_type,agent,ts,task_id,run_id,build_id,payload);
          create table builds(build_id,task_id,run_id,build_kind,validated_target,state,exit_code,tokens,class,
                              started_at,finished_at,source_fingerprint);
        """)
        self.module="FinitePGroups.FrontierR4.PGroupExampleNewConsumer"
        self.parent="FinitePGroups.FrontierR4.PGroupSelfPositiveRealizer"
        self.target=self.module.replace(".","/")+".lean"
        self.b1="B-20261119T081111Z-00000011";self.b2="B-20261119T080011Z-00000022"
        p=self.root/self.target;p.parent.mkdir(parents=True)
        p.write_text("import "+self.parent+"\n",encoding="utf8");self.sha=leaf.file_bytes(self.root,p)[1]["sha256"]
        self.payload={"kind":guard.NATIVE_REGISTRATION_KIND,"module":self.module,"source_sha256":self.sha,"b1":self.b1,"parent_build":self.b2}
        self.task="TASK-FRONTIER-20261119-R12-P02-DERIVED-EXAMPLE";self.run="RUN-R12-P02-DERIVED-EXAMPLE-01"
        def add(bid,kind,target,cls,started,done,digest):
            self.db.execute("insert into builds values(?,?,?,?,?,?,?,?,?,?,?,?)",(bid,"task-old","run-old",kind,target,"DONE",0,0,cls,
                "2026-11-19T08:"+started+"Z","2026-11-19T08:"+done+"Z",digest))
        add(self.b2,"LEAN_FRESH_ARTIFACT",self.parent.replace(".","/")+".lean","B2","00:11","05:00","p"*64)
        add(self.b1,"LEAN_FILE",self.target,"B1","11:11","12:00",self.sha)
        self.db.commit()

    def register(self,data=None,actor="main",run=None,ts="2026-11-19T08:21:00Z"):
        if data is None:data=self.payload
        self.db.execute("insert into events(event_type,agent,ts,task_id,run_id,build_id,payload) values(?,?,?,?,?,?,?)",
                        ("PROGRESS",actor,ts,self.task,run or self.run,"",json.dumps(data)))
        self.db.commit()

    def test_dynamic_fourth_is_data_bound_with_no_new_production_code(self):
        self.assertFalse(guard.native_command([direct.TAG,self.target],self.root))
        self.assertFalse(direct.target_check(self.root,self.target)[0])
        self.register(actor="child")
        self.assertFalse(guard.native_source(self.target,self.root))
        self.register()
        self.assertTrue(guard.native_command([direct.TAG,self.target],self.root))
        spec=setup.resolve(self.root,self.target)
        self.assertEqual((spec.b1,spec.parent_build,spec.parent_module,spec.digest),(self.b1,self.b2,self.parent,self.sha))
        self.assertTrue(direct.target_check(self.root,self.target)[0])
        self.assertTrue(guard._direct_native_scheduler_reason(self.root,{self.root/self.target}))
        self.assertIn("tools/coordinator/scoped_parent_setup_r12.py",runner._active_ordinary_lean_inputs(direct.KIND,self.target))
        self.register(run="RUN-R12-P02-DERIVED-EXAMPLE-02")
        self.assertEqual(setup.resolve(self.root,self.target),spec)
        (self.root/self.target).write_text("import Other\n",encoding="utf8")
        self.assertFalse(direct.target_check(self.root,self.target)[0])

    def test_duplicate_conflict_and_command_fields_never_authorize(self):
        self.register()
        for payload,run in ((self.payload,self.run),(dict(self.payload,source_sha256="a"*64),"RUN-R12-P02-OTHER-01"),
                            (dict(self.payload,command=["lean","-o","foreign"]),"RUN-R12-P02-OTHER-01")):
            with self.subTest(payload=payload,run=run):
                self.register(payload,run=run)
                with self.assertRaises(ValueError):setup.resolve(self.root,self.target)
                self.db.execute("delete from events where event_id=(select max(event_id) from events)");self.db.commit()
        for bad in ("Other.Root","FinitePGroups.FrontierR4.KernelProjectionRank"):
            self.register(dict(self.payload,module=bad),run="RUN-R12-P02-OTHER-01")
            self.assertTrue(guard.native_source(self.target,self.root))
            self.assertFalse(guard.native_source(bad.replace(".","/")+".lean",self.root))
        self.db.execute("update builds set source_fingerprint='other' where build_id=?",(self.b1,));self.db.commit()
        with self.assertRaisesRegex(ValueError,"REGISTERED_PAID_SUBJECTS"):setup.resolve(self.root,self.target)

    def test_refuses_retroactive_parent_or_unpaid_or_foreign_import(self):
        self.register(ts="2026-11-19T08:11:00Z")
        with self.assertRaisesRegex(ValueError,"REGISTRATION_AFTER_PAID_INPUTS"):setup.resolve(self.root,self.target)
        self.db.execute("delete from events");self.db.commit();self.register()
        self.db.execute("update builds set state='FAILED' where build_id=?",(self.b2,));self.db.commit()
        with self.assertRaisesRegex(ValueError,"REGISTERED_PAID_SUBJECTS"):setup.resolve(self.root,self.target)
        self.db.execute("update builds set state='DONE',validated_target='FinitePGroups/FrontierR4/PGroupDifferent.lean' where build_id=?",
                        (self.b2,));self.db.commit()
        self.assertFalse(direct.target_check(self.root,self.target)[0])


    def test_registration_is_bound_to_this_successor_before_request(self):
        from unittest.mock import patch
        import asset_math_io
        db=self.db;actor="fixture-math";bid="B-20261119T082201Z-00000033";attempt="ATTEMPT-"+self.run
        db.executescript("""
            create table worker_leases(task_id,run_id,worker_id,attempt_id,fencing_generation,issued_at,
                                      last_heartbeat,expires_at,state,invalidated_at);
            create table spawn_outbox(outbox_id,task_id,attempt_id,host_actor_id,slot_id,role,state,acked_at,
                                     ack_error,created_at);
            create table task_fencing(task_id,fencing_generation,current_attempt_id,updated_at);
        """)
        def ts(t):return "2026-11-19T08:"+t+"Z"
        def event(typ,agent,t,run,build,payload):
            db.execute("insert into events(event_type,agent,ts,task_id,run_id,build_id,payload) values(?,?,?,?,?,?,?)",
                       (typ,agent,ts(t),self.task,run,build,json.dumps(payload)))
        event("CLAIM",actor,"20:01",self.run,"",{})
        event("PROGRESS","","20:04",self.run,"",{"state":"RUNNING"})
        event("SLOT_CLAIM","","20:05",actor,"",{"slot_id":"slot","identity_bound":True})
        db.execute("insert into worker_leases values(?,?,?,?,?,?,?,?,?,?)",
                   (self.task,self.run,actor,attempt,0,ts("20:02"),ts("21:50"),ts("50:00"),"ACTIVE",""))
        db.execute("insert into spawn_outbox values(?,?,?,?,?,?,?,?,?,?)",
                   ("out",self.task,attempt,actor,"slot","root_child","ACKED",ts("20:06"),"",ts("20:05")))
        db.execute("insert into task_fencing values(?,?,?,?)",(self.task,0,attempt,ts("20:02")));db.commit()
        self.register()
        event("BUILD_REQUEST","","22:01",self.run,bid,{})
        event("BUILD_GRANTED","","22:02",self.run,bid,{});db.commit()
        row={"task_id":self.task,"run_id":self.run,"build_id":bid,"started_at":ts("22:02")}
        with patch.object(asset_math_io,"_worker_scope") as verify:
            old=direct.grant_owner(self.root,db,row,direct_output=True,through=ts("23:00"),module=self.module)
            self.assertEqual(old["actor"],actor)
            self.assertEqual(old["subject_registration"]["event_id"],4)
            self.assertEqual(verify.call_args.args[2],self.module)
            self.assertTrue(verify.call_args.kwargs["direct_output"])
            for qry in (
                "update events set run_id='RUN-R12-P02-OTHER-01' where event_id=4",
                "update events set ts='2026-11-19T08:22:03Z' where event_id=4",
                "update events set event_id=7 where event_id=4",
                "update worker_leases set expires_at='2026-11-19T08:22:01Z'",
            ):
                db.execute("savepoint mutation");db.execute(qry)
                with self.assertRaises(ValueError):direct.grant_owner(self.root,db,row,direct_output=True,through=ts("23:00"),module=self.module)
                db.execute("rollback to mutation");db.execute("release mutation")


class OrdinaryRunnerTransitions(unittest.TestCase):
    def setUp(self):
        import test_ordinary_resource_input_vector_r12 as prior
        import ordinary_incomplete_resource_recovery as recovery
        self.r=recovery
        self.previous=prior.ScopedNativeInstallTests()
        self.previous.setUp()
        self.addCleanup(self.previous.doCleanups)
        self.previous.event()
        self.f=self.previous.fixture
        raw=b"new parent-setup ordinary runner"
        self.new=self.f.persist(recovery.RUNNER_PATH,raw)
        after=self.f.persist(recovery.PARENT_DRAFT_SOURCE,raw)
        changed=patch.object(recovery,"PARENT_RUNNER_SHA256",self.new["sha256"]);changed.start();self.addCleanup(changed.stop)
        self.inst={"schema":"PARENT_SETUP_NATIVE_LEAF_RUNNER_TRANSITION_V1","path":recovery.RUNNER_PATH,
                   "installed_at":"2026-11-19T08:00:00.1Z","before":self.previous.inst["after"],"after":after,
                   "task_id":"TASK-PARENT","run_id":"RUN-PARENT"}
        self.record=self.f.persist(recovery.PARENT_TRANSITION_PATH,json.dumps(self.inst).encode())

    def marker(self,actor="main"):
        self.previous.db.execute("insert into events values(?,?,?,?,?,?)",("PROGRESS",actor,"2026-11-19T08:00:01Z",
            "TASK-PARENT","RUN-PARENT",json.dumps({"kind":self.r.PARENT_TRANSITION_KIND,"installation":self.record})))
        self.previous.db.commit()

    def fourth(self):
        v=self.f.inputs(True);v[0]=self.new
        self.f.check(v,dates={"created_at":"2026-11-19T08:01:00Z","started_at":"2026-11-19T08:02:00Z"},
                     metadata={"child_start_observed_before_utc":"2026-11-19T08:02:00.1Z","finished_at_utc":"2026-11-19T08:03:00Z"})

    def test_authenticated_fourth_and_three_historical_windows(self):
        self.marker()
        self.f.check(self.f.inputs(False),new=False)
        self.f.check(self.f.inputs(True))
        self.previous.latest()
        self.fourth()
        old=self.f.inputs(True);old[0]=self.previous.third
        with self.assertRaisesRegex(ValueError,"RUNNER_REVISION_WINDOW"):
            self.f.check(old,dates={"created_at":"2026-11-19T08:01:00Z","started_at":"2026-11-19T08:02:00Z"},
                         metadata={"child_start_observed_before_utc":"2026-11-19T08:02:00.1Z","finished_at_utc":"2026-11-19T08:03:00Z"})

    def test_no_replay_or_foreign_marker_and_bound_frozen_source(self):
        with self.assertRaisesRegex(ValueError,"UNKNOWN_RUNNER_REVISION"):self.fourth()
        self.marker(actor="foreign")
        with self.assertRaisesRegex(ValueError,"UNKNOWN_RUNNER_REVISION"):self.fourth()
        self.marker()
        self.f.persist(self.r.PARENT_DRAFT_SOURCE,b"tampered")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):self.fourth()


if __name__ == "__main__":
    unittest.main()
