import build_intent_policy as intent
"""Strict generation tests without starting a compiler or issuing a native build."""
from contextlib import ExitStack, closing
from copy import deepcopy
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import build_runner as runner
import builds
import fresh_artifact as fresh
import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as direct
import theorem_tree_leaf as leaf


class DirectScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.shared = {"Mathlib.A":[[str(self.root/"A.olean")]]}

    def setup_value(self, name, items):
        return {"plugins":[],"package":"FinitePGroups","options":deepcopy(direct.OPTIONS),"name":name,
                "isModule":False,"importArts":deepcopy(items),"dynlibs":[]}

    def test_exact_setup_union_and_substituted_inputs(self):
        parents = {n:self.setup_value(n,self.shared) for n in direct.PARENTS}
        out = self.setup_value(direct.MODULE, self.shared)
        for n in direct.PARENTS:
            out["importArts"][n]=[[str(direct._output(self.root,n))]]
        direct.verify_setup(self.root,out,parents)
        for mutate in (
            lambda s:s["importArts"].pop(direct.PARENTS[0]),
            lambda s:s["importArts"].update({"Bad.Facet":[["foreign"]]}),
            lambda s:s["importArts"].update({direct.PARENTS[1]:[["other.olean"]]}),
            lambda s:s.update(isModule=True),lambda s:s.update(plugins=["p"]),lambda s:s.update(dynlibs=["x"]),
            lambda s:s.update(name="Different.Leaf"),lambda s:s["options"].update(maxSynthPendingDepth=True),
            lambda s:s.update(extra=False),
        ):
            change=deepcopy(out);mutate(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                direct.verify_setup(self.root,change,parents)
        bad=deepcopy(parents);bad[direct.PARENTS[0]]["importArts"]["Mathlib.A"]=[["forged.olean"]]
        with self.assertRaisesRegex(ValueError,"PARENT_CONFLICT"):
            direct.verify_setup(self.root,out,bad)

    def test_broker_selects_one_heavy_recipe(self):
        policy=builds.build_policy(direct.KIND,direct.TARGET)
        self.assertEqual((policy["command"],policy["resource_class"],policy["verification_scope"]),
                         ([direct.TAG,direct.TARGET],"B2","MODULE"))
        self.assertEqual(builds.build_policy(fresh.FRESH_KIND,fresh.FRESH_TARGET)["command"],
                         [fresh.FRESH_TAG,fresh.FRESH_TARGET])
        self.assertEqual(builds.build_policy("LAKE_MODULE",direct.MODULE)["command"],["lake","build",direct.MODULE])
        for cmd in ([direct.TAG,"FinitePGroups"],[direct.TAG,direct.TARGET,"-o","other"],
                    ["lean","-o","dest",direct.TARGET],["lake","env","lean",direct.TARGET,"-o","other"]):
            self.assertTrue(guard.command_reason(self.root,cmd))
        self.assertTrue(guard.static_intent_reason("LAKE_PROJECT_CHECK",""))
        self.assertTrue(guard.static_intent_reason("LAKE_MODULE","FinitePGroups.Audit.FullCertification"))
        self.assertTrue(intent.ordinary_monitored({"build_kind":direct.KIND,"validated_target":direct.TARGET}))
        self.assertFalse(intent.ordinary_monitored({"build_kind":fresh.FRESH_KIND,"validated_target":fresh.FRESH_TARGET}))
        self.assertIn("tools/coordinator/scoped_leaf_producer_r12.py",runner._active_ordinary_lean_inputs(direct.KIND))
        self.assertNotIn("tools/coordinator/scoped_leaf_producer_r12.py",runner._active_ordinary_lean_inputs("LAKE_MODULE"))

    def test_ordinary_routes_and_invalid_direct_tag_never_use_new_helper(self):
        class RejectAccess:
            def __getattr__(self, name):
                raise AssertionError("ordinary route consulted new producer: " + name)
        kinds=(("LEAN_FILE", "FinitePGroups/Example.lean"),("LAKE_MODULE", "FinitePGroups.Example"))
        with patch.dict(sys.modules, {"scoped_leaf_producer_r12": RejectAccess()}), \
             patch.object(builds.resources, "preflight", return_value=("sentinel",)) as original:
            for kind, target in kinds:
                with self.subTest(kind=kind):
                    row={"build_kind":kind,"validated_target":target}
                    self.assertTrue(intent.ordinary_monitored({"build_kind":kind}))
                    self.assertEqual(builds._resource_preflight(self.root,row),("sentinel",))
                    original.assert_called_with(self.root,kind,target)
                    expected=["lake","build",target] if kind=="LAKE_MODULE" else ["lake","env","lean",target]
                    self.assertEqual(builds.build_policy(kind,target)["command"], expected)
                    self.assertTrue(runner._recorded_lake_command(expected))
                    self.assertFalse(any("scoped_leaf" in v for v in runner._active_ordinary_lean_inputs(kind)))
            for cmd in ([direct.TAG,"FinitePGroups/Other.lean"],[direct.TAG,direct.TARGET,"extra"]):
                self.assertFalse(runner._allowed_command(cmd,"MAIN_CANONICAL_BUILDER"))
                self.assertTrue(guard.command_reason(self.root,cmd))
            self.assertIn("tools/coordinator/scoped_leaf_producer_r12.py", runner._active_ordinary_lean_inputs(direct.KIND))

    def test_pinned_search_fallback_has_no_empty_current_directory_entry(self):
        pinned="leanprover/lean4:v4.34.0-rc1"
        for incoming in ({},{"LEAN_PATH":"","LEAN_SRC_PATH":"","LEAN_SYSROOT":""}):
            env={"LEAN_NUM_THREADS":"1","ELAN_TOOLCHAIN":pinned,**incoming}
            direct._native_environment(env,pinned)
            self.assertEqual(env,{"LEAN_NUM_THREADS":"1","ELAN_TOOLCHAIN":pinned})
        for key in ("LEAN_PATH","LEAN_SRC_PATH","LEAN_SYSROOT","LEAN_PLUGIN_PATH","LEAN_CC",
                    "LEAN_OPTS","LEAN_OPTS_JSON","ELAN_TOOLCHAIN"):
            for value in (".",";","foreign"):
                with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                    direct._native_environment({key:value},pinned)

    def test_only_nonce_stage_and_fixed_lean_argv(self):
        tool=self.root/"pin/bin/lean.exe"
        tools={"tools":{"lean":{"path":str(tool)}}}
        argv=direct.command(self.root,"B-TEST",tools)
        self.assertEqual(argv, [str(tool),direct.TARGET,"-o",str(direct._stage(self.root,"B-TEST")),"--setup",
                                str(leaf.paths(self.root,"B-TEST",direct.MODULE)[0]["setup"]),"--json"])
        for bid in ("../../other","B-/bad","B-TEST/alias"):
            with self.assertRaises(ValueError):
                direct.command(self.root,bid,tools)
        with self.assertRaises(ValueError):
            direct.command(self.root,"B-X",{"tools":{"lean":{"path":str(tool.with_name("lake.exe"))}}})
        self.assertFalse(direct.target_check(self.root,"../"+direct.TARGET)[0])

    def test_any_existing_native_or_scheduler_output_stops(self):
        _,paths=leaf.paths(self.root,"B-TEST",direct.MODULE)
        self.assertTrue(direct.outputs_absent(self.root))
        for key,p in paths.items():
            if key=="setup.json":
                continue
            with self.subTest(key=key):
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(b"paid")
                with self.assertRaisesRegex(ValueError,"ALREADY_PRODUCED"):
                    direct.outputs_absent(self.root)
                p.unlink()

    def test_received_wrong_source_and_prior_output(self):
        p=self.root/direct.TARGET;p.parent.mkdir(parents=True);p.write_text("import Bad\n")
        self.assertFalse(direct.target_check(self.root,direct.TARGET)[0])
        with self.assertRaisesRegex(ValueError,"ACTUAL_NATIVE_ZERO"):
            direct.finish(self.root,{},{},"","",True)

    def test_scheduler_refuses_only_untraced_native_parent(self):
        db=self.root/".coord/state.sqlite";db.parent.mkdir()
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("create table builds(build_id,build_kind,validated_target,state,source_fingerprint,exit_code)")
            conn.execute("insert into builds values(?,?,?,?,?,?)",(direct.B2,"LAKE_MODULE",direct.MODULE,"FAILED",direct.SOURCE,2))
        files={self.root/direct.TARGET}
        self.assertTrue(guard._direct_native_scheduler_reason(self.root,files))
        self.assertEqual(guard._direct_native_scheduler_reason(self.root,set()),"")
        self.assertTrue(guard._direct_native_scheduler_reason(self.root,files))
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("insert into builds values(?,?,?,?,?,?)",("B-DIRECT",direct.KIND,direct.TARGET,"DONE",direct.SOURCE,0))
        self.assertTrue(guard._direct_native_scheduler_reason(self.root,files))
        self.assertEqual(guard._direct_native_scheduler_reason(self.root,set()),"")

    def test_new_owner_exact_task_fence_window_and_conflicts(self):
        import asset_math_io
        con=sqlite3.connect(":memory:")
        self.addCleanup(con.close)
        con.row_factory=sqlite3.Row
        con.executescript("""
            create table events(event_id integer,event_type,agent,ts,task_id,run_id,build_id,payload);
            create table worker_leases(task_id,run_id,worker_id,attempt_id,fencing_generation,issued_at,
                                       last_heartbeat,expires_at,state,invalidated_at);
            create table spawn_outbox(outbox_id,task_id,attempt_id,host_actor_id,slot_id,role,state,acked_at,
                                      ack_error,created_at);
            create table task_fencing(task_id,fencing_generation,current_attempt_id,updated_at);
        """)
        def ts(n):return f"2026-11-19T01:00:{n:02d}Z"
        ev=[(1,"CLAIM","successor",ts(1),"task","run","",'{}'),
            (2,"PROGRESS","",ts(3),"task","run","",'{"state":"RUNNING"}'),
            (3,"SLOT_CLAIM","",ts(4),"task","successor","",'{"slot_id":"slot","identity_bound":true}'),
            (4,"BUILD_REQUEST","",ts(6),"task","run","B-X",'{}'),
            (5,"BUILD_GRANTED","",ts(8),"task","run","B-X",'{}')]
        con.executemany("insert into events values(?,?,?,?,?,?,?,?)",ev)
        con.execute("insert into worker_leases values(?,?,?,?,?,?,?,?,?,?)",
                    ("task","run","successor","ATTEMPT-run",0,ts(2),ts(7),ts(40),"ACTIVE",""))
        con.execute("insert into spawn_outbox values(?,?,?,?,?,?,?,?,?,?)",
                    ("out","task","","successor","slot","root_child","ACKED",ts(5),"",ts(4)))
        con.execute("insert into task_fencing values(?,?,?,?)",("task",0,"ATTEMPT-run",ts(2)))
        row={"task_id":"task","run_id":"run","build_id":"B-X","started_at":ts(8)}
        with patch.object(asset_math_io,"_worker_scope") as scoped:
            read=lambda:direct.grant_owner(self.root,con,row,direct_output=True,through=ts(20))
            self.assertEqual(read()["actor"],"successor")
            self.assertTrue(scoped.call_args.kwargs["direct_output"])
            self.assertEqual(direct.grant_owner(self.root,con,row,direct_output=True,through=ts(7),prospective=True)
                             ["grant_event"],4)
            for sql in (
                "update worker_leases set worker_id='other'",
                "update worker_leases set state='INVALIDATED',invalidated_at='2026-11-19T01:00:18Z'",
                "update worker_leases set expires_at='2026-11-19T01:00:20Z'",
                "update spawn_outbox set host_actor_id='other'",
                "update task_fencing set current_attempt_id='stale'",
                "update events set agent='other' where event_type='CLAIM'",
                "insert into events values(6,'SLOT_RELEASE','','2026-11-19T01:00:17Z','task','run','','{}')",
                "insert into spawn_outbox values('xx','task','','other','foreign','root_child','ACKED',"
                "'2026-11-19T01:00:09Z','','2026-11-19T01:00:02Z')",
            ):
                with self.subTest(sql=sql):
                    con.execute("savepoint negative");con.execute(sql)
                    with self.assertRaises(ValueError):read()
                    con.execute("rollback to negative");con.execute("release negative")

    def test_fake_native_publishes_one_product_only_after_actual_receipt(self):
        bid="B-FIXTURE"
        e, _=leaf.paths(self.root,bid,direct.MODULE)
        e["before"].parent.mkdir(parents=True)
        src=self.root/direct.TARGET;src.parent.mkdir(parents=True);src.write_bytes(b"import Fixture\n")
        sourceref=leaf.file_bytes(self.root,src)[1]
        source_copy=leaf.persist(self.root,e["source"],src.read_bytes())
        sp=direct._setup_path(self.root,direct.MODULE);sp.parent.mkdir(parents=True);sp.write_bytes(b"{}")
        setup_copy=leaf.persist(self.root,e["setup"],sp.read_bytes())
        tools={"tools":{"lean":{"path":str(self.root/"pin/bin/lean.exe")}}}
        inputs={"toolchain":tools,"setup":leaf.file_bytes(self.root,sp)[1]}
        owner={"actor":"fake","run":"fixture"}
        job={"build_id":bid}; mm={"sha256":"0"*64,"files":1,"bytes":1,"pinned_core_files":1}
        cap=Mock();cap.members.return_value=[os.getpid()]
        head={"schema":"DIRECT_LEAF_SINGLE_HEAD_JOB_V1","limit":2,"flags":0x2308,"initial_members":[os.getpid()],
              "owner":{"supervisor_pid":os.getpid(),"active_process_limit":2,"limit_flags":0x2308,"kill_on_close":True,
                       "breakaway_allowed":False,"job_handle_inherited":False,"job_name":None}}
        before={"schema":"SCOPED_LEAF_BEFORE_V1","toolchain":tools,"actual_command":direct.command(self.root,bid,tools),
                "single_native_head":head,"job":job,"inputs":inputs,"artifact_map":mm,"grant":owner,"source":sourceref,
                "source_snapshot":source_copy,"setup_snapshot":setup_copy}
        before_ref=leaf.persist(self.root,e["before"],leaf.canonical(before))
        wait=leaf.persist(self.root,e["before"].with_name(bid+".ordinary.wait.json"),
                          leaf.canonical({"subject_sha256":"sub","supervisor_pid":os.getpid(),"actual_child_exit_code":0,"basis":"ORIGINAL_POPEN_WAIT"}))
        stage=direct._stage(self.root,bid);stage.parent.mkdir(parents=True);stage.write_bytes(b"fixture-product")
        out=direct._output(self.root,direct.MODULE);out.parent.mkdir(parents=True)
        resource_path=e["before"].with_name(bid+".resources.json")
        rr={"reason":None,"subject_sha256":"sub","actual_child_exit_code":0,"owned_descendants_quiescent":True,
            "remaining_descendant_pids":[],"errors":[]}
        with ExitStack() as stack:
            for name,value in (("_sealed_job",owner),("trusted_inputs",inputs),("artifact_map_digest",mm),("admission",None)):
                stack.enter_context(patch.object(direct,name,return_value=value))
            call=lambda:direct.finish(self.root,job,{"reference":before_ref,"value":before,"cap":cap},"sub",wait,0)
            for failure in ({"reason":"PHYSICAL_RESERVE"},{"owned_descendants_quiescent":False},
                            {"remaining_descendant_pids":[17]},{"errors":["UNKNOWN"]}):
                resource_path.write_bytes(leaf.canonical(dict(rr,**failure)))
                with self.assertRaisesRegex(ValueError,"NATIVE_RESOURCE_RELEASE"):call()
                self.assertFalse(out.exists())
            resource_path.write_bytes(leaf.canonical(rr))
            ret=call()
            self.assertEqual(ret["path"],e["output"].relative_to(self.root).as_posix())
            self.assertFalse(out.exists())
            with self.assertRaises(FileExistsError):call()
            stack.enter_context(patch.object(direct,"SOURCE",sourceref["sha256"]))
            stack.enter_context(patch.object(direct,"SETUP",setup_copy["sha256"]))
            verify=lambda:direct.validate_recorded(self.root,job,before_ref,ret,"sub",wait,0,require_output=True)
            self.assertTrue(verify()["current"])
            with patch.object(direct,"trusted_inputs",side_effect=ValueError("changed-current-input")):
                changed=verify()
                self.assertFalse(changed["current"])
                self.assertEqual(changed["binding"],ret)
            with self.assertRaises(ValueError):
                direct.validate_recorded(self.root,job,before_ref,ret,"forged",wait,0,require_output=True)
            ledger=self.root/".coord/state.sqlite"
            sqlite3.connect(ledger).close()
            lock=self.root/"tools/coordinator/.lean_resource.lock"
            lock.parent.mkdir(parents=True)
            import lean_resource_lock
            lock.write_text("BUILD:"+bid+":B2",encoding="utf8")
            stat=lock.stat()
            receipt=lean_resource_lock.receipt_from_snapshot(lock.read_bytes(),(stat.st_dev,stat.st_ino,stat.st_size,
                                                                                stat.st_mtime_ns,stat.st_ctime_ns))
            receipt["evidence_kind"]="ACQUIRED_HANDLE"
            row={"build_kind":direct.KIND,"validated_target":direct.TARGET,"build_id":bid,"state":"RUNNING","tokens":1}
            terminal={"terminal":True,"inputs_current":True,"resource_quiescence_qualified":True,"child_returncode":0,
                      "module_artifact_observation":{"current":True,"binding":ret}, "resource_observation":{"binding":"test"},
                      "original_wait":wait}
            stack.enter_context(patch.object(direct,"grant_owner",return_value=owner))
            pub=lambda:direct.publish(self.root,row,terminal,receipt)
            for name in ("terminal","inputs_current","resource_quiescence_qualified"):
                terminal[name]=False
                with self.assertRaisesRegex(ValueError,"QUALIFIED_BROKER_SETTLEMENT"):pub()
                terminal[name]=True
            bad=deepcopy(receipt);bad["identity"]["ino"]+=1
            with self.assertRaisesRegex(ValueError,"ORIGINAL_LOCK_IDENTITY"):direct.publish(self.root,row,terminal,bad)
            self.assertFalse(out.exists())
            out.write_bytes(b"unrelated")
            with self.assertRaisesRegex(ValueError,"ALREADY_PRODUCED"):pub()
            self.assertEqual(out.read_bytes(),b"unrelated")
            out.unlink()
            first=pub()
            self.assertEqual(first,pub())
            self.assertEqual(out.read_bytes(),b"fixture-product")
            self.assertTrue(os.path.samefile(out,stage))
            self.assertFalse(out.with_suffix(".trace").exists())


if __name__=="__main__":
    unittest.main()
