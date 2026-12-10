"""Hermetic build-reuse policy tests. Synthetic oleans are NOT Lean evidence."""
from __future__ import annotations
import json,sqlite3,sys,tempfile,unittest,os,hashlib
from pathlib import Path
from datetime import datetime,timedelta,timezone
from unittest.mock import Mock, patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tools/coordinator"))
import build_reuse as reuse
import builds
import build_records
MOD="FinitePGroups.Test"
CMD=["lake","build",MOD]
OLD="B-TEST-OLD"
COLS=["build_id","class","cost","state","target_key","cmd","run_id","task_id",
"tokens","exclusive","created_at","content_key","content_fingerprint","plane",
"command_origin","build_kind","validated_target","command_template_version",
"source_request_id","source_request_sha256","source_fingerprint","request_path",
"worker_id","lease_id","expected_artifact","provenance_status","resource_class",
"policy_version","scheduling_policy","intent_key","historical_predecessor_id",
"revalidation_reason","trigger_type","checkpoint_ref","admission_status",
"refusal_reason","started_at","finished_at","exit_code","pid"]

class TestBuildReuse(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="fpg-reuse-")
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        # A legitimately empty certificate registry is different from a missing
        # authority file: keep the production full-build/reuse guard active.
        self.put("docs/registry/base_contracts.json", b'{"assets":[]}\n')
        self.put("docs/registry/base_certificates.jsonl", b"# empty fixture registry\n")
        self.src=self.put("FinitePGroups/Test.lean",b"import Mathlib\n-- synthetic\n")
        self.parent_source=self.put(".lake/packages/mathlib/Mathlib.lean",b"prelude\n")
        self.import_olean=self.put(".lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean",b"synthetic Mathlib")
        self.olean=self.put(".lake/build/lib/lean/FinitePGroups/Test.olean",b"synthetic olean fixture")
        self.db=sqlite3.connect(":memory:")
        self.db.row_factory=sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE builds ("+",".join('"'+c+'" INTEGER' if c in {"exit_code","pid"} else '"'+c+'" TEXT' for c in COLS)+",PRIMARY KEY(build_id))")
        self.db.execute("CREATE TABLE historical_builds(build_id TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,build_id TEXT,event_type TEXT,payload TEXT,task_id TEXT,run_id TEXT)")
        self.db.execute("CREATE TABLE build_request_ingestions(request_id TEXT PRIMARY KEY,request_sha256 TEXT,request_path TEXT,build_id TEXT,ingested_at TEXT,status TEXT)")
        self.db.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,owner_run_id TEXT,state TEXT,lane TEXT)")
        self.db.execute("CREATE TABLE worker_leases(lease_id TEXT,task_id TEXT,run_id TEXT,worker_id TEXT,state TEXT,expires_at TEXT,lease_token_sha256 TEXT)")
        self.ckey,self.fp=builds.content_fingerprint_for_build(self.root,"B2",CMD,MOD)
        self.source_fp=builds.main_source_fingerprint(self.root,"LAKE_MODULE",MOD)
        self.old=self.seed()

    def put(self,rel,content):
        p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(content);return p

    def seed(self):
        finished=datetime.now(timezone.utc).isoformat()
        row=dict(build_id=OLD,**{"class":"B2"},state="DONE",exit_code=0,
                 build_kind="LAKE_MODULE",validated_target=MOD,content_key=self.ckey,
                 content_fingerprint=self.fp,source_fingerprint=self.source_fp,
                 cmd=json.dumps(CMD),command_origin="MAIN_CANONICAL_BUILDER",
                 provenance_status="MAIN_STRUCTURED_VALIDATED",admission_status="ACCEPTED",
                 command_template_version="BUILD_INTENT_V1",
                 task_id="TASK-ORIGINAL",run_id="RUN-ORIGINAL",
                 created_at=finished,finished_at=finished,pid=200)
        fields=list(row)
        self.db.execute("INSERT INTO builds ("+",".join('"'+c+'"' for c in fields)+
                        ") VALUES ("+",".join("?" for _ in fields)+")",[row[k] for k in fields])
        self.put(".coord/build_exit/"+OLD+".stdout",b"Build completed successfully (8712 jobs).\n")
        artifact={"schema":"BUILD_RUNNER_ARTIFACT_V1","build_id":OLD,"target":MOD,
            "command":CMD,"artifact":".lake/build/lib/lean/FinitePGroups/Test.olean",
            "artifact_sha256":hashlib.sha256(self.olean.read_bytes()).hexdigest(),
            "artifact_bytes":self.olean.stat().st_size,"child_pid":201,
            "captured_after_child_exit":True,"observed_at_utc":finished,
            "scope":"SYNTHETIC_TARGET_FIXTURE_NOT_LEAN_EVIDENCE"}
        self.meta=self.put(".coord/build_exit/"+OLD+".metadata.json",json.dumps({
           "schema":"BUILD_RUNNER_LOG_V1","state":"FINISHED","returncode":0,
           "command":CMD,"command_origin":"MAIN_CANONICAL_BUILDER","cwd":str(self.root),
           "runner_pid":200,"supervisor_pid":200,"child_pid":201,"child_returncode":0,
           "returncode_kind":"ACTUAL_CHILD_EXIT","child_start_observed_before_utc":finished,
           "child_start_observed_after_utc":finished,"child_exit_observed_after_utc":finished,
           "finished_at_utc":finished,"artifact_receipt":artifact}).encode())
        holder="BUILD:"+OLD+":B2"
        grant={"class":"B2","drain":True,"resource_lock_receipt":{
            "schema":"LEAN_RESOURCE_LOCK_RECEIPT_V1","evidence_kind":"ACQUIRED_HANDLE",
            "holder":holder,"identity":{"dev":1,"ino":2,"size":len(holder.encode()),
                                         "mtime_ns":3,"ctime_ns":3}}}
        self.db.execute("INSERT INTO events(build_id,event_type,payload,task_id,run_id) VALUES(?,?,?,?,?)",
                        (OLD,"BUILD_GRANTED",json.dumps(grant),"TASK-ORIGINAL","RUN-ORIGINAL"))
        payload={"kind":"BUILD_RESULT","exit_code":0,"class":"B2","stale_input":False,
            "execution_observed":True,"fingerprint_error":"","process_started":True,
            "supervisor_exit_observed":True,"supervisor_exit_code":0,
            "actual_process_exit_code":0,"actual_process_kind":"LAKE_CHILD","child_pid":201,
            "child_termination_reason":"","resource_lock_receipt_present":True,
            "resource_lock_released":True,
            "content_key":self.ckey,"admission_content_key":self.ckey,
            "recomputed_content_key":self.ckey,"content_fingerprint":self.fp,
            "recomputed_content_fingerprint":self.fp}
        self.db.execute("INSERT INTO events(build_id,event_type,payload,task_id,run_id) VALUES(?,?,?,?,?)",
                        (OLD,"BUILD_PASS",json.dumps(payload),"TASK-ORIGINAL","RUN-ORIGINAL"))
        return row

    def strict(self,**extra):
        kw=dict(cls="B2",kind="LAKE_MODULE",argv=CMD,target=MOD,content_key=self.ckey,
                content_fingerprint=self.fp,source_fingerprint=self.source_fp)
        kw.update(extra)
        return reuse.strict_reusable_module_build(self.db,self.root,**kw)

    def modify(self,col,val):
        self.db.execute('UPDATE builds SET "'+col+'"=? WHERE build_id=?',(val,OLD))

    def owned_fixture(self):
        """Synthetic consumer-boundary data, never a native/Lean certificate."""
        def reference(suffix):
            path=self.put(".coord/build_exit/"+OLD+suffix,
                json.dumps({"synthetic_consumer_fixture":suffix}).encode())
            return {"path":path.relative_to(self.root).as_posix(),"bytes":path.stat().st_size,
                    "sha256":hashlib.sha256(path.read_bytes()).hexdigest()}
        artifact={"path":self.olean.relative_to(self.root).as_posix(),
                  "bytes":self.olean.stat().st_size,"sha256":hashlib.sha256(self.olean.read_bytes()).hexdigest()}
        module={"recipe":"LEAN_EXPLICIT_SETUP_COMMAND_V1","current":True,"origin_observation":"NEW_TARGET_OUTPUT",
            "source_artifact_assurance":"NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
            "fresh_kernel_replay":False,"mathematical_acceptance":False,
            "binding":reference(".explicit.outputs.json"),"before":reference(".explicit.before.json"),
            "publication":reference(".explicit.publication.json"),
            "source":{"path":self.src.relative_to(self.root).as_posix(),
                      "bytes":self.src.stat().st_size,"sha256":self.source_fp},
            "outputs":{"olean":{"state":"PRESENT","binding":artifact}}}
        observed={"terminal":True,"child_pid":201,"child_returncode":0,"reason":"",
            "resource_quiescence_qualified":True,"inputs_current":True,
            "controller_wait_observed":True,"canonical_runner_returncode":0,
            "supervisor_returncode_basis":"ORIGINAL_CONTROLLER_POPEN_WAIT",
            "native_identity_scope":"ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
            "metadata_path":self.meta.relative_to(self.root).as_posix(),
            "original_wait":reference(".ordinary.wait.json"),
            "controller":reference(".ordinary.controller.json"),
            "main_ack":reference(".owned.main.ack.json"),
            "main_job_closure":reference(".owned.main.closure.json"),
            "module_artifact_observation":module,
            "dependency_manifest":{"schema":"LEAN_LEAF_DEPENDENCY_OBSERVATION_V1",
                "authority":"MAIN_REDERIVED_COMPLETE_FROZEN_IMPORT_AND_ARTIFACT_CLOSURE","current":True,
                "manifest":reference(".dependency.manifest.json"),"basis":reference(".dependency.basis.json"),
                "toolchain":"leanprover/lean4:v4.34.0-rc1","closure_sha256":"a"*64,
                "file_count":8,"bytes":4096}}
        self.meta.write_text(json.dumps({"schema":"BUILD_RUNNER_ORDINARY_LEAN_LOG_V3","child_pid":201}))
        grant=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_GRANTED'").fetchone()[0])
        grant.update(ordinary_execution_protocol="OWNED_JOB_PRODUCTION_PROTOCOL_V1",
                     ordinary_runner_mode="BUILD_RUNNER_ORDINARY_LEAN_V3")
        self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_GRANTED'",(json.dumps(grant),))
        event=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_PASS'").fetchone()[0])
        event.update(strict_inputs_current=True,resource_quiescence_qualified=True,
            canonical_runner_returncode=0,supervisor_returncode_basis=observed["supervisor_returncode_basis"],
            native_identity_scope=observed["native_identity_scope"],
            ordinary_lean_original_wait=observed["original_wait"],ordinary_lean_controller=observed["controller"],
            owned_job_main_ack=observed["main_ack"],owned_job_main_closure=observed["main_job_closure"],
            ordinary_module_artifact_observation=module,dependency_manifest=observed["dependency_manifest"])
        self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_PASS'",(json.dumps(event),))
        return observed,Mock(return_value=observed)

    def sync_owned_module_event(self, observed):
        event=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_PASS'").fetchone()[0])
        event["ordinary_module_artifact_observation"]=observed["module_artifact_observation"]
        self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_PASS'",(json.dumps(event),))

    def test_owned_v3_new_output_reuses_once_without_legacy_success_text(self):
        observed,verify=self.owned_fixture()
        (self.root/".coord/build_exit"/(OLD+".stdout")).write_text("")
        before=self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0]
        result=self.strict(terminal_observer=verify)
        self.assertEqual(result["build_id"],OLD)
        self.assertEqual(result["artifact_sha256"],observed["module_artifact_observation"]["outputs"]["olean"]["binding"]["sha256"])
        verify.assert_called_once()
        self.assertEqual(verify.call_args.args[0],self.root)
        self.assertEqual(verify.call_args.args[1]["build_id"],OLD)
        self.assertEqual(verify.call_args.args[2],0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0],before)
        self.assertNotIn("mathematical_acceptance",result)

    def test_owned_v3_requires_native_observer_and_original_protocol_grant(self):
        _,verify=self.owned_fixture()
        self.assertIsNone(self.strict())
        grant=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_GRANTED'").fetchone()[0])
        for key in ("ordinary_execution_protocol","ordinary_runner_mode"):
            for value in (None,"legacy"):
                with self.subTest(key=key,value=value):
                    changed=dict(grant)
                    if value is None:changed.pop(key)
                    else:changed[key]=value
                    self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_GRANTED'",(json.dumps(changed),))
                    self.assertIsNone(self.strict(terminal_observer=verify))
        verify.assert_not_called()

    def test_owned_v3_cannot_downgrade_to_legacy_or_missing_schema(self):
        legacy=json.loads(self.meta.read_text())
        _,verify=self.owned_fixture()
        for schema in (None,"BUILD_RUNNER_LOG_V1","BUILD_RUNNER_ORDINARY_LEAN_LOG_V2"):
            with self.subTest(schema=schema):
                metadata=dict(legacy)
                if schema is None:metadata.pop("schema")
                else:metadata["schema"]=schema
                self.meta.write_text(json.dumps(metadata))
                self.assertIsNone(self.strict(terminal_observer=verify))
        verify.assert_not_called()

    def test_owned_v3_nonterminal_or_unqualified_current_state_is_refused(self):
        observed,verify=self.owned_fixture()
        for key,value in (("terminal",False),("child_returncode",1),("child_returncode",False),
                ("child_pid",True),("reason","unqualified"),("inputs_current",False),
                ("resource_quiescence_qualified",False),("controller_wait_observed",False),
                ("canonical_runner_returncode",False),("native_identity_scope","PID_ONLY")):
            with self.subTest(key=key,value=value):
                verify.return_value={**observed,key:value}
                self.assertIsNone(self.strict(terminal_observer=verify))
        for value in (None,True,{"terminal":True}):
            verify.return_value=value
            self.assertIsNone(self.strict(terminal_observer=verify))
        verify.side_effect=RuntimeError("fixture verifier unavailable")
        self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_main_receipt_join_mismatch_is_refused(self):
        observed,verify=self.owned_fixture()
        for key in ("original_wait","controller","main_ack","main_job_closure"):
            with self.subTest(key=key):
                verify.return_value={**observed,key:{**observed[key],"sha256":"0"*64}}
                self.assertIsNone(self.strict(terminal_observer=verify))
        verify.return_value=observed
        event=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_PASS'").fetchone()[0])
        event["ordinary_module_artifact_observation"]["binding"]["sha256"]="0"*64
        self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_PASS'",(json.dumps(event),))
        self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_requires_verified_complete_parent_manifest(self):
        observed,verify=self.owned_fixture()
        original=json.loads(json.dumps(observed["dependency_manifest"]))
        for value in (None,{}, {**original,"current":False},
                {**original,"authority":"TARGET_ONLY"},{**original,"file_count":True},
                {**original,"closure_sha256":"bad"},{**original,"bytes":False}):
            with self.subTest(value=value):
                event=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_PASS'").fetchone()[0])
                if value is None:
                    observed.pop("dependency_manifest",None);event.pop("dependency_manifest",None)
                else:
                    observed["dependency_manifest"]=value;event["dependency_manifest"]=value
                self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_PASS'",(json.dumps(event),))
                self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_complete_manifest_must_match_main_pass(self):
        observed,verify=self.owned_fixture()
        observed["dependency_manifest"]["closure_sha256"]="b"*64
        self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_parent_mtime_only_change_uses_complete_content_authority(self):
        original=self.parent_source.read_bytes()
        _observed,verify=self.owned_fixture()
        stamp=self.import_olean.stat().st_mtime+7200
        os.utime(self.parent_source,(stamp,stamp))
        self.assertEqual(reuse.file_imports_oleans_ready(self.root,MOD),(False,["STALE_OLEAN:Mathlib"]))
        self.assertIsNotNone(self.strict(terminal_observer=verify))
        self.assertEqual(self.parent_source.read_bytes(),original)

    def test_owned_v3_unchanged_bytes_reuse_despite_later_source_or_artifact_mtime(self):
        _,verify=self.owned_fixture()
        original_source,original_output=self.src.read_bytes(),self.olean.read_bytes()
        stamp=max(self.src.stat().st_mtime,self.olean.stat().st_mtime)+7200
        os.utime(self.src,(stamp,stamp))
        self.assertIsNotNone(self.strict(terminal_observer=verify))
        os.utime(self.olean,(stamp+7200,stamp+7200))
        self.assertIsNotNone(self.strict(terminal_observer=verify))
        self.assertEqual(self.src.read_bytes(),original_source)
        self.assertEqual(self.olean.read_bytes(),original_output)

    def test_owned_v3_content_mutation_with_preserved_mtime_is_refused(self):
        _,verify=self.owned_fixture()
        for path in (self.src,self.olean):
            with self.subTest(path=path):
                original=path.read_bytes();stat=path.stat()
                path.write_bytes(b"X"*len(original))
                os.utime(path,ns=(stat.st_atime_ns,stat.st_mtime_ns))
                self.assertIsNone(self.strict(terminal_observer=verify))
                path.write_bytes(original)
                os.utime(path,ns=(stat.st_atime_ns,stat.st_mtime_ns))
        self.assertIsNotNone(self.strict(terminal_observer=verify))

    def test_owned_v3_output_and_source_bindings_are_exact(self):
        observed,verify=self.owned_fixture()
        original=json.loads(json.dumps(observed["module_artifact_observation"]))
        for field in ("artifact_sha","artifact_target","source_sha","source_target","receipt_target","bad_outputs"):
            with self.subTest(field=field):
                module=json.loads(json.dumps(original))
                if field=="artifact_sha":module["outputs"]["olean"]["binding"]["sha256"]="0"*64
                elif field=="artifact_target":module["outputs"]["olean"]["binding"]["path"]=".lake/build/lib/lean/FinitePGroups/Other.olean"
                elif field=="source_sha":module["source"]["sha256"]="0"*64
                elif field=="source_target":module["source"]["path"]="FinitePGroups/Other.lean"
                elif field=="receipt_target":module["binding"]["path"]=".coord/build_exit/B-OTHER.explicit.outputs.json"
                else:module["outputs"]=[]
                observed["module_artifact_observation"]=module
                self.sync_owned_module_event(observed)
                self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_cannot_relabel_old_module_output_receipts(self):
        observed,verify=self.owned_fixture()
        original=json.loads(json.dumps(observed["module_artifact_observation"]))
        for change in ("missing_recipe","unknown_recipe","legacy_output_path","legacy_before_path",
                       "missing_publication","wrong_publication"):
            with self.subTest(change=change):
                module=json.loads(json.dumps(original))
                if change=="missing_recipe":module.pop("recipe")
                elif change=="unknown_recipe":module["recipe"]="ORDINARY_MODULE_OUTPUT_V1"
                elif change=="legacy_output_path":module["binding"]["path"]=".coord/build_exit/"+OLD+".module.outputs.json"
                elif change=="legacy_before_path":module["before"]["path"]=".coord/build_exit/"+OLD+".module.before.json"
                elif change=="missing_publication":module.pop("publication")
                else:module["publication"]["path"]=".coord/build_exit/B-OTHER.explicit.publication.json"
                observed["module_artifact_observation"]=module
                self.sync_owned_module_event(observed)
                self.assertIsNone(self.strict(terminal_observer=verify))

    def test_owned_v3_preexisting_output_needs_an_original_producer_bridge(self):
        observed,verify=self.owned_fixture()
        for origin in ("PREEXISTING_OUTPUT_UNCHANGED","PREEXISTING_OUTPUT_CHANGED"):
            with self.subTest(origin=origin):
                observed["module_artifact_observation"].update(origin_observation=origin,
                    source_artifact_assurance="PREEXISTING_OUTPUT_REQUIRES_PRIOR_PRODUCER_BRIDGE")
                self.sync_owned_module_event(observed)
                row=self.db.execute("SELECT * FROM builds WHERE build_id=?",(OLD,)).fetchone()
                self.assertTrue(reuse.qualified_build_pass(self.db,self.root,row,self.ckey,self.fp,
                    terminal_observer=verify))
                self.assertIsNone(self.strict(terminal_observer=verify))

    def test_valid_success(self):
        r=self.strict()
        self.assertEqual(r["build_id"],OLD)
        self.assertEqual(r["task_id"],"TASK-ORIGINAL")
        self.assertEqual(len(r["artifact_sha256"]),64)

    def test_only_module_not_b1_b3_replay(self):
        for kind,cls in [("LEAN_FILE","B1"),("LAKE_PROJECT_CHECK","B3"),("BASIS_REPLAY","B2")]:
            with self.subTest(kind=kind):
                self.assertIsNone(self.strict(kind=kind,cls=cls))

    def test_forced_fresh(self):self.assertIsNone(self.strict(force_revalidate=True))
    def test_wrong_target_key_or_full_fingerprint(self):
        self.assertIsNone(self.strict(content_key="x"))
        self.assertIsNone(self.strict(content_fingerprint="x"))
        self.assertIsNone(self.strict(source_fingerprint="x"))
        self.assertIsNone(self.strict(required_build_id="B-NOT-ORIGINAL"))

    def test_missing_or_corrupt_artifact(self):
        self.olean.write_bytes(b"");self.assertIsNone(self.strict())
        self.olean.unlink();self.assertIsNone(self.strict())

    def test_stale_source_or_artifact(self):
        mtime=self.olean.stat().st_mtime
        os.utime(self.src,(mtime+3600,mtime+3600))
        self.assertIsNone(self.strict())
        os.utime(self.src,(mtime-3600,mtime-3600))
        os.utime(self.olean,(mtime+3600,mtime+3600))
        self.assertIsNone(self.strict())

    def test_metadata_required_and_correct(self):
        self.meta.unlink();self.assertIsNone(self.strict())

    def test_metadata_falsification_refused(self):
        originals=json.loads(self.meta.read_text())
        for key,value in [("returncode",1),("state","RUNNING"),
                          ("command",["lake","build"]),("cwd",str(self.root.parent))]:
            with self.subTest(key=key):
                altered=dict(originals,**{key:value})
                self.meta.write_text(json.dumps(altered))
                self.assertIsNone(self.strict())
        self.meta.write_text(json.dumps(originals))

    def test_missing_success_log(self):
        (self.root/".coord/build_exit"/(OLD+".stdout")).write_text("warnings only")
        self.assertIsNone(self.strict())

    def test_old_failure_not_accepted(self):
        self.modify("state","FAILED");self.assertIsNone(self.strict())
        self.modify("state","DONE");self.modify("exit_code",2);self.assertIsNone(self.strict())

    def test_bad_builder_provenance(self):
        for k,v in [("command_origin","WORKER"),("provenance_status","UNVALIDATED"),
                    ("admission_status","REFUSED"),("command_template_version","RAW")]:
            with self.subTest(key=k):
                self.modify(k,v);self.assertIsNone(self.strict());self.modify(k,self.old[k])

    def test_mutated_source_new_content_key(self):
        self.src.write_bytes(b"import Mathlib\n--changed\n")
        key,fp=builds.content_fingerprint_for_build(self.root,"B2",CMD,MOD)
        self.assertNotEqual(key,self.ckey)
        self.assertIsNone(self.strict(content_key=key,content_fingerprint=fp,
                         source_fingerprint=builds.main_source_fingerprint(self.root,"LAKE_MODULE",MOD)))

    def test_missing_direct_import_cache_blocks_b2_reuse(self):
        self.import_olean.unlink()
        self.assertIsNone(self.strict())

    def test_b1_import_olean_readiness(self):
        self.assertEqual(reuse.file_imports_oleans_ready(self.root,MOD),(True,[]))
        self.import_olean.unlink()
        ready,miss=reuse.file_imports_oleans_ready(self.root,MOD)
        self.assertFalse(ready);self.assertIn("MISSING_OLEAN:Mathlib",miss)

    def broker(self,**kwargs):
        params=dict(root=self.root,cls="B2",argv=CMD,task_id="TASK-SECOND",
                    run_id="RUN-SECOND",target=MOD,build_kind="LAKE_MODULE",
                    validated_target=MOD,command_template_version="BUILD_INTENT_V1",
                    source_fingerprint=self.source_fp)
        params.update(kwargs)
        with patch.object(builds,"memory_state",return_value="GREEN"),\
             patch.object(builds,"can_admit_new_compile",return_value=True),\
             patch.object(builds,"get_capacity",return_value=1),\
             patch.object(builds,"class_cost",return_value=1),\
             patch.object(builds,"make_target_key",return_value="TK"),\
             patch.object(builds,"emit_event") as event,\
             patch.object(builds,"record_build_admission"):
            result=builds.enqueue_build_job(self.db,**params)
        return result,event

    def test_shared_broker_skips_new_db_job(self):
        before=self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0]
        result,event=self.broker()
        self.assertEqual(result["state"],"REUSED_CURRENT")
        self.assertEqual(result["build_id"],OLD)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0],before)
        self.assertEqual(event.call_args.kwargs["payload"]["original_task"],"TASK-ORIGINAL")
        self.assertFalse(event.call_args.kwargs["payload"]["executed_this_run"])

    def test_forced_build_actually_enqueues(self):
        result,_=self.broker(revalidation_reason="MAIN_EXPLICIT_FRESH")
        self.assertIn(result["state"],("QUEUED","DEFERRED"))
        self.assertNotEqual(result["build_id"],OLD)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0],2)

    def test_missing_artifact_enqueues(self):
        self.olean.unlink()
        result,_=self.broker()
        self.assertEqual(result["state"],"QUEUED")
        self.assertNotEqual(result["build_id"],OLD)

    def test_program_packet_proof_b1_and_kernel_b2(self):
        import program
        tasks=[dict(task_id="TASK-LF-TEST-PROOF",kind="PROOF",target_id="LF00"),
               dict(task_id="TASK-LF-TEST-KERNEL",kind="KERNEL",target_id="LF00")]
        manifest={"tasks":tasks,"targets":[dict(target_id="LF00",statement="fixture")]}
        signature={"modules":[MOD],"declarations":["FinitePGroups.test"],
                   "types":{"FinitePGroups.test":"True"},"source_map":"fixture"}
        with patch.object(program,"load_manifest",return_value=manifest),\
             patch.object(program,"runtime_tasks",return_value={}),\
             patch.object(program,"statement_specification",return_value=signature):
            proof=program.task_packet(self.root,tasks[0]["task_id"])
            kernel=program.task_packet(self.root,tasks[1]["task_id"])
        self.assertEqual(proof["broker_targets"][0]["build_kind"],"LEAN_FILE")
        self.assertEqual(proof["broker_targets"][0]["class"],"B1")
        self.assertEqual(kernel["broker_targets"][0]["build_kind"],"LAKE_MODULE")
        self.assertEqual(kernel["broker_targets"][0]["class"],"B2")

    def test_program_proof_packet_fallback_when_olean_missing(self):
        import program
        tasks=[dict(task_id="TASK-LF-TEST-PROOF",kind="PROOF",target_id="LF00")]
        signature={"modules":[MOD],"declarations":["FinitePGroups.test"],
                   "types":{"FinitePGroups.test":"True"},"source_map":"fixture"}
        self.import_olean.unlink()
        with patch.object(program,"load_manifest",return_value={
                 "tasks":tasks,"targets":[dict(target_id="LF00",statement="fixture")]}),\
             patch.object(program,"runtime_tasks",return_value={}),\
             patch.object(program,"statement_specification",return_value=signature):
            proof=program.task_packet(self.root,tasks[0]["task_id"])
        self.assertEqual(proof["broker_targets"][0]["build_kind"],"LAKE_MODULE")
        self.assertIn("MISSING_OLEAN:Mathlib",
                      proof["broker_targets"][0]["blocked_fast_path"])

    def test_program_finish_requires_reused_artifact_not_just_old_done(self):
        import hashlib,program
        tid="TASK-LF-TEST-PROOF"
        raw={"program_id":program.PROGRAM_ID,"program_kind":"PROOF",
             "program_task_sha256":"exact-spec-hash"}
        row={"task_id":tid,"owner_run_id":"RUN-SECOND","state":"RUNNING",
             "jsonl_raw":json.dumps(raw)}
        witness=self.put("work/witness.json",b"synthetic engineering fixture")
        result={"schema":"PROGRAM_TASK_RESULT_V1","task_id":tid,
                "run_id":"RUN-SECOND","task_sha256":"exact-spec-hash",
                "outcome":"PASS","limitations":["synthetic, not a Lean proof"],
                "evidence":[{"path":"work/witness.json",
                             "sha256":hashlib.sha256(witness.read_bytes()).hexdigest()}],
                "build_evidence_mode":"REUSED_CURRENT","build_ids":[OLD],
                "lean_declarations":["FinitePGroups.test"]}
        self.put(program.result_path(tid),json.dumps(result).encode("utf-8"))
        signature={"modules":[MOD],"declarations":["FinitePGroups.test"],
                   "types":{"FinitePGroups.test":"True"},"source_map":"fixture"}
        with patch.object(program,"preflight_program_task",return_value=""),\
             patch.object(program,"load_manifest",return_value={"tasks":[{"task_id":tid}]}),\
             patch.object(program,"statement_specification",return_value=signature):
            self.assertEqual(program.validate_task_finish(
                self.root,self.db,row,fingerprint=lambda r,b:(self.ckey,self.fp)),"")
            self.olean.unlink()
            self.assertIn("RESULT_REUSED_OUTPUT_NOT_CURRENT",
                program.validate_task_finish(
                    self.root,self.db,row,fingerprint=lambda r,b:(self.ckey,self.fp)))

    def test_force_revalidate_cli_option_is_real(self):
        from main_cli import build_parser
        arg=build_parser().parse_args([
            "build-request","--build-kind","LAKE_MODULE",
            "--target",MOD,"--force-revalidate"])
        self.assertTrue(arg.force_revalidate)

    def test_main_build_request_returns_reuse_without_new_job(self):
        from contextlib import redirect_stdout
        from argparse import Namespace
        from io import StringIO
        task,run="TASK-SECOND","RUN-SECOND"
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)",(task,run,"RUNNING","source"))
        self.db.commit()

        class NonClosingConnection:
            def __init__(self, raw):self.raw=raw
            def __getattr__(self, key):return getattr(self.raw,key)
            def close(self):pass

        args=Namespace(root=str(self.root),db=str(self.root/".coord/state.sqlite"),
            actor="main",_control_plane="main",task=task,run_id=run,
            build_kind="LAKE_MODULE",target=MOD,request_id="BR-TEST-MAIN-001",
            force_revalidate=False,trigger="",checkpoint_ref="")
        out=StringIO()
        with patch.object(builds,"require_main_actor",return_value=True),\
             patch.object(builds,"main_build_target",return_value=(True,"",MOD,self.src)),\
             patch.object(builds,"main_task_scope",return_value=True),\
             patch.object(builds,"connect",return_value=NonClosingConnection(self.db)),\
             patch.object(builds,"apply_memory_tick"),\
             patch.object(builds,"memory_state",return_value="GREEN"),\
             patch.object(builds,"can_admit_new_compile",return_value=True),\
             patch.object(builds,"get_capacity",return_value=1),\
             patch.object(builds,"class_cost",return_value=1),\
             patch.object(builds,"make_target_key",return_value="TK"),\
             patch.object(builds,"emit_event"),redirect_stdout(out):
            result=builds.cmd_build_request(args)
        self.assertEqual(result,0)
        self.assertIn("BUILD_STATE=REUSED_CURRENT",out.getvalue())
        self.assertIn("BUILD_REUSED_FROM="+OLD,out.getvalue())
        self.assertIn("BUILD_EXECUTED_THIS_RUN=FALSE",out.getvalue())
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0],1)

    def test_stale_pass_event_refused(self):
        self.db.execute("UPDATE events SET payload=json_set(payload,'$.stale_input',json('true'))")
        self.assertIsNone(self.strict())

    def test_missing_pass_event_refused(self):
        self.db.execute("DELETE FROM events")
        self.assertIsNone(self.strict())

    def test_legacy_missing_original_artifact_receipt_is_not_backfilled(self):
        metadata=json.loads(self.meta.read_text())
        metadata.pop("artifact_receipt")
        self.meta.write_text(json.dumps(metadata))
        before=self.meta.read_bytes()
        self.assertIsNone(self.strict())
        self.assertEqual(self.meta.read_bytes(),before)

    def test_changed_target_bytes_preserving_mtime_refused(self):
        old=self.olean.stat()
        self.olean.write_bytes(b"mutated synthetic artifact")
        os.utime(self.olean,ns=(old.st_atime_ns,old.st_mtime_ns))
        self.assertIsNone(self.strict())

    def test_original_receipt_job_or_digest_mismatch_refused(self):
        original=json.loads(self.meta.read_text())
        for field,value in (("build_id","B-OTHER"),("artifact_sha256","0"*64),
                            ("artifact_bytes",True),("child_pid",True)):
            with self.subTest(field=field):
                changed=json.loads(json.dumps(original))
                changed["artifact_receipt"][field]=value
                self.meta.write_text(json.dumps(changed))
                self.assertIsNone(self.strict())
        self.meta.write_text(json.dumps(original))

    def test_command_only_fingerprint_is_never_reusable(self):
        self.fp=json.dumps({"class":"B2","target":MOD,"argv":CMD})
        self.modify("content_fingerprint",self.fp)
        event=json.loads(self.db.execute("SELECT payload FROM events WHERE event_type='BUILD_PASS'").fetchone()[0])
        event["content_fingerprint"]=self.fp
        event["recomputed_content_fingerprint"]=self.fp
        self.db.execute("UPDATE events SET payload=? WHERE event_type='BUILD_PASS'",(json.dumps(event),))
        self.assertIsNone(self.strict())

    def test_worker_ingestion_uses_same_shared_guard(self):
        task,run,worker,lease="TASK-SECOND","RUN-SECOND","worker-fixture","LEASE-FIX"
        expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)",(task,run,"RUNNING","source"))
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?)",
                        (lease,task,run,worker,"ACTIVE",expires,"lease-sha"))
        payload={"request_sha256":"0"*64,"task_id":task,"run_id":run,"worker_id":worker,
                 "lease_id":lease,"build_kind":"LAKE_MODULE","target":MOD,
                 "source_fingerprint":self.source_fp}
        receipt={**{k:payload[k] for k in ("task_id","run_id","worker_id","lease_id","request_sha256")},
                 "lease_token_sha256":"lease-sha"}
        path=self.root/"work/inbox/BR-FIXTURE.json";path.parent.mkdir(parents=True,exist_ok=True)
        with patch.object(build_records,"read_build_request_file",return_value=(payload,"BR-FIXTURE",[])),\
             patch.object(build_records,"_read_json_object",return_value=receipt),\
             patch.object(builds,"validate_worker_request_target",return_value=(True,"",MOD,self.src)),\
             patch.object(builds,"task_scope_allows_build",return_value=True),\
             patch.object(builds,"load_policy",return_value={"MATH_ADVANCE":"true"}),\
             patch.object(builds,"memory_state",return_value="GREEN"),\
             patch.object(builds,"can_admit_new_compile",return_value=True),\
             patch.object(builds,"get_capacity",return_value=1),\
             patch.object(builds,"class_cost",return_value=1),\
             patch.object(builds,"make_target_key",return_value="TK"),\
             patch.object(builds,"emit_event"):
            result=builds.ingest_build_request_file(self.db,self.root,path)
        self.assertEqual(result["status"],"REUSED")
        self.assertEqual(result["build_id"],OLD)
        self.assertEqual(result["evidence_mode"],"REUSED_CURRENT")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM builds").fetchone()[0],1)
        entry=self.db.execute("SELECT status,build_id FROM build_request_ingestions").fetchone()
        self.assertEqual(tuple(entry),("REUSED_BUILD_EVIDENCE",OLD))

if __name__=="__main__":unittest.main(verbosity=2)
