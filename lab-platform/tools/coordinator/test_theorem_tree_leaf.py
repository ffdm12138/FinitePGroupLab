"""Isolated file/producer contract fixtures. No Lean/Lake/native acceptance."""
from pathlib import Path
import copy, hashlib, json, os, tempfile, unittest
from unittest.mock import patch
import theorem_tree_leaf as leaf
import build_resources as resources

class LeafFixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=os.environ.get("FPG_LEAF_TEST_ROOT"))
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.module="FinitePGroups.FrontierR4.LeafFixture"
        self.bid="B-LEAF-ISOLATED-01"
        self.source=self.root/resources.module_source_relative(self.module)
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"-- ISOLATED NON-NATIVE FIXTURE\ntheorem fixture : True := True.intro\n")
        (self.root/".coord/build_exit").mkdir(parents=True)
        (self.root/"lean-toolchain").write_bytes(b"leanprover/lean4:v4.28.0\n")
        (self.root/"lakefile.toml").write_bytes(b'name = "fixture"\n')
        (self.root/"lake-manifest.json").write_bytes(b'{"packages":[]}\n')
        self.elan=self.root/"inert-toolchain-fixture"
        binary=self.elan/"toolchains/leanprover--lean4---v4.28.0/bin"
        binary.mkdir(parents=True)
        for n in ("lake","lean","leanchecker"):
            (binary/(n+(".exe" if os.name=="nt" else ""))).write_bytes(b"INERT FIXTURE: NEVER EXECUTED "+n.encode())
        self.environment=patch.dict(os.environ,{"ELAN_HOME":str(self.elan)},clear=False)
        self.environment.start();self.addCleanup(self.environment.stop)
        self.job={"schema":"ORDINARY_LEAN_JOB_CONTEXT_V2","build_id":self.bid,
            "build_kind":"LAKE_MODULE","validated_target":self.module,
            "command_origin":"MAIN_CANONICAL_BUILDER","class":"B2","content_key":"fixture-key",
            "source_fingerprint":hashlib.sha256(self.source.read_bytes()).hexdigest(),
            "task_id":"FIXTURE-NOT-OFFICIAL","run_id":"FIXTURE-NOT-OFFICIAL",
            "worker_id":"FIXTURE-NOT-OFFICIAL","lease_id":"FIXTURE-NOT-OFFICIAL",
            "source_request_id":"FIXTURE-NOT-OFFICIAL","source_request_sha256":"1"*64,
            "provenance_status":"FIXTURE_ONLY_NOT_MAIN_AUTHORITY",
            "command":["lake","build",self.module],"content_fingerprint_sha256":"2"*64}
        self.subject="3"*64
        self.wait={"path":".coord/build_exit/fixture.wait","bytes":1,"sha256":"4"*64}
        self.env={"LEAN_NUM_THREADS":"1","ELAN_HOME":str(self.elan)}
        self.evidence,self.outputs=leaf.paths(self.root,self.bid,self.module)

    def prepare(self):
        self.prepared=leaf.prepare(self.root,self.job,leaf.actual_command(self.root,self.job["command"]),self.env)
        return self.prepared

    def outputs_write(self,*,module_system=True,tag=b"a"):
        required=leaf.tree.REQUIRED+(leaf.tree.MODULE_REQUIRED if module_system else ())
        for key in required:
            p=self.outputs[key];p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(b"INERT "+key.encode()+tag)
        setup={"name":self.module,"isModule":module_system,"package":"fixture",
            "imports":["Init"],"importArts":{"Init":[["EXPLICIT-INERT-Init.olean"]]},
            "dynlibs":[],"plugins":[],"options":{}}
        self.outputs["setup.json"].write_bytes(leaf.canonical(setup))

    def finish(self):
        self.ref=leaf.finish(self.root,self.job,self.prepared,self.subject,self.wait,0)
        return self.ref

    def validate(self,ref=None,**kw):
        return leaf.validate_recorded(self.root,self.job,self.prepared["reference"],
            self.ref if ref is None else ref,self.subject,self.wait,0,**kw)

    def mutate_output(self,callback):
        value=json.loads(self.evidence["output"].read_bytes());callback(value)
        self.evidence["output"].write_bytes(leaf.canonical(value))
        return leaf.file_bytes(self.root,self.evidence["output"])[1]

class LeafTests(LeafFixture):
    def test_actual_absence_snapshot_and_complete_outputs(self):
        self.prepare();self.outputs_write();self.finish();r=self.validate()
        self.assertTrue(r["current"]);self.assertEqual(r["origin_observation"],"NEW_TARGET_OUTPUT")
        self.assertFalse(r["fresh_kernel_replay"]);self.assertFalse(r["mathematical_acceptance"])
        self.assertEqual(self.evidence["source"].read_bytes(),self.source.read_bytes())
        self.assertEqual(self.evidence["setup"].read_bytes(),self.outputs["setup.json"].read_bytes())
        self.assertEqual(set(r["outputs"]),set(self.outputs))

    def test_cached_unchanged_is_not_new_source_producer(self):
        self.outputs_write();self.prepare();self.finish();r=self.validate()
        self.assertEqual(r["origin_observation"],"PREEXISTING_OUTPUT_UNCHANGED")
        self.assertEqual(r["source_artifact_assurance"],"PREEXISTING_OUTPUT_REQUIRES_PRIOR_PRODUCER_BRIDGE")

    def test_preexisting_changed_is_still_not_absence(self):
        self.outputs_write();self.prepare();self.outputs_write(tag=b"changed");self.finish()
        self.assertEqual(self.validate()["origin_observation"],"PREEXISTING_OUTPUT_CHANGED")

    def test_forged_origin_rejected(self):
        self.outputs_write();self.prepare();self.finish()
        ref=self.mutate_output(lambda v:v.update(origin_observation="NEW_TARGET_OUTPUT",
            source_artifact_assurance="NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"))
        with self.assertRaisesRegex(ValueError,"DERIVED_ORIGIN"):self.validate(ref)

    def test_source_change_during_build_rejected(self):
        self.prepare();self.outputs_write();self.source.write_bytes(b"different source")
        with self.assertRaisesRegex(ValueError,"SOURCE_CHANGED"):self.finish()

    def test_current_source_or_artifact_drift_preserves_history(self):
        self.prepare();self.outputs_write();self.finish();self.source.write_bytes(b"changed current")
        self.assertFalse(self.validate()["current"])
        self.source.write_bytes(self.evidence["source"].read_bytes())
        self.outputs["olean.private"].write_bytes(b"changed current artifact")
        self.assertFalse(self.validate()["current"])

    def test_missing_required_private_part_rejected(self):
        self.prepare();self.outputs_write();self.outputs["olean.private"].unlink()
        with self.assertRaisesRegex(ValueError,"REQUIRED_OUTPUT_MISSING"):self.finish()

    def test_nonmodule_setup_uses_its_real_selection(self):
        self.prepare();self.outputs_write(module_system=False);self.finish()
        self.assertTrue(self.validate()["current"])

    def test_setup_wrong_module_and_duplicate_key_rejected(self):
        self.prepare();self.outputs_write()
        self.outputs["setup.json"].write_bytes(b'{"name":"wrong","isModule":true}')
        with self.assertRaises(ValueError):self.finish()
        with self.assertRaisesRegex(ValueError,"DUPLICATE_JSON_KEY"):
            leaf.strict_json(b'{"name":1,"name":2}')

    def test_snapshot_tamper_and_selection_digest_rejected(self):
        self.prepare();self.outputs_write();self.finish()
        ref=self.mutate_output(lambda v:v["setup_selection"].update(selection_sha256="f"*64))
        with self.assertRaisesRegex(ValueError,"EXACT_SETUP_SELECTION"):self.validate(ref)
        self.evidence["source"].write_bytes(b"different snapshot")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):self.validate(ref)

    def test_failed_actual_wait_cannot_qualify_outputs(self):
        self.prepare()
        r=leaf.validate_recorded(self.root,self.job,self.prepared["reference"],None,self.subject,self.wait,7)
        self.assertIsNone(r["binding"])
        with self.assertRaisesRegex(ValueError,"SUCCESSFUL_ORIGINAL_WAIT_REQUIRED"):
            leaf.finish(self.root,self.job,self.prepared,self.subject,self.wait,7)
        self.assertIsNone(leaf.validate_recorded(self.root,self.job,self.prepared["reference"],
            None,self.subject,self.wait,0,require_output=False)["binding"])

    def test_preexisting_evidence_and_wrong_source_fingerprint_rejected(self):
        bad=dict(self.job,source_fingerprint="f"*64)
        with self.assertRaisesRegex(ValueError,"SOURCE_FINGERPRINT"):
            leaf.prepare(self.root,bad,leaf.actual_command(self.root,bad["command"]),self.env)
        self.prepare()
        with self.assertRaisesRegex(ValueError,"PREEXISTING_MODULE_EVIDENCE"):self.prepare()

    def test_actual_toolchain_override_and_drift_rejected(self):
        self.env["LEAN_SYSROOT"]="alternative"
        with self.assertRaisesRegex(ValueError,"ENVIRONMENT_OVERRIDE"):self.prepare()
        self.env.pop("LEAN_SYSROOT");self.prepare();self.outputs_write()
        p=Path(self.prepared["value"]["toolchain"]["tools"]["lean"]["path"]);p.write_bytes(b"changed tool")
        with self.assertRaisesRegex(ValueError,"CONFIG_OR_TOOLCHAIN_CHANGED"):self.finish()

    def test_refs_reject_bool_size_and_escape(self):
        r=leaf.file_bytes(self.root,self.source)[1]
        with self.assertRaisesRegex(ValueError,"REFERENCE"):leaf.bound(self.root,dict(r,bytes=True))
        with self.assertRaises(ValueError):leaf.bound(self.root,dict(r,path="../"+r["path"]))

    def test_wrong_original_wait_or_job_cannot_rebind_outputs(self):
        self.prepare();self.outputs_write();self.finish()
        with self.assertRaisesRegex(ValueError,"OUTPUT_FIELDS"):
            leaf.validate_recorded(self.root,self.job,self.prepared["reference"],self.ref,
                self.subject,dict(self.wait,sha256="f"*64),0)
        with self.assertRaisesRegex(ValueError,"BEFORE_FIELDS"):
            leaf.validate_recorded(self.root,dict(self.job,run_id="other"),self.prepared["reference"],
                self.ref,self.subject,self.wait,0)

    def test_nonmodule_optional_load_parts_presence_and_bytes(self):
        self.prepare();self.outputs_write(module_system=False)
        self.outputs["olean.server"].write_bytes(b"optional server original")
        self.finish();self.assertTrue(self.validate()["current"])
        self.outputs["olean.server"].write_bytes(b"optional server drift")
        self.assertFalse(self.validate()["current"])
        self.outputs["olean.server"].write_bytes(b"optional server original")
        self.outputs["olean.private"].write_bytes(b"previously absent private")
        self.assertFalse(self.validate()["current"])
        self.outputs["olean.private"].unlink()
        self.outputs["trace"].write_bytes(b"informational trace drift")
        self.outputs["c"].write_bytes(b"informational C output drift")
        self.assertTrue(self.validate()["current"])

class CurrentLeafContextTests(LeafFixture):
    """New adapter contracts with explicitly substituted authority providers only."""
    def setUp(self):
        super().setUp()
        import asset_math_io as adapter
        self.adapter=adapter

    def contract(self):
        import basis_generation as generation
        import theorem_tree as bounded
        limits={key:1024 for key in bounded.LIMIT_KEYS}
        limits.update(max_batch_bytes=12<<20,max_record_bytes=1<<20)
        name=self.module+".fixture"
        c={"modules":[self.module],"declarations":[name],"critical_declarations":[],
           "assurance_profile":"CURRENT_MATH_ASSET_V2",
           "bounded_inspection":{"schema":generation.BOUNDED_POLICY_SCHEMA,"limits":limits}}
        d={"schema":self.adapter.DESCRIPTOR_SCHEMA,
           "historical_anchor":{"path":"work/session/R11-20261117/main/fixture-anchor.json",
                                "bytes":100,"sha256":"a"*64},
           "producer_modules":{self.module:{"build_id":self.bid,"output":{
               "path":self.evidence["output"].relative_to(self.root).as_posix(),"bytes":100,"sha256":"b"*64}}},
           "declaration_origins":{name:self.module}}
        d["query_sha256"]=leaf.tree.canonical_hash({"modules":c["modules"],
            "declarations":[name],"declaration_origins":d["declaration_origins"]})
        c["artifact_generation"]=d
        return c

    def test_explicit_descriptor_no_history_or_caller_absence_fallback(self):
        c=self.contract()
        self.assertEqual(self.adapter.descriptor(c),c["artifact_generation"])
        for mutation in ({"beforeAbsent":True},{"schema":"HISTORICAL_FAKE"}):
            bad=copy.deepcopy(c);bad["artifact_generation"].update(mutation)
            with self.assertRaises(ValueError):self.adapter.descriptor(bad)
        bad=copy.deepcopy(c);bad["artifact_generation"]["query_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"QUERY_DIGEST"):self.adapter.descriptor(bad)

    def test_new_descriptor_dispatch_and_exact_named_source_closure(self):
        import basis_generation as generation
        import basis_inventory
        c=self.contract()
        old="FinitePGroups.Foundations.OldFixture"
        oldpath=self.root/resources.module_source_relative(old);oldpath.parent.mkdir(parents=True,exist_ok=True)
        oldpath.write_bytes(b"-- isolated old source\n")
        self.source.write_text("import "+old+"\n-- isolated new source\n",encoding="utf-8")
        with patch.object(basis_inventory,"inventory",side_effect=AssertionError("global scan forbidden")):
            self.assertEqual(set(generation.current_generation_inventory(self.root,c)["modules"]),{self.module,old})
        self.source.write_bytes(b"import work.Private\n")
        with self.assertRaisesRegex(ValueError,"LAB_IMPORT_IN_PRODUCTION"):
            self.adapter.source_inventory(self.root,c)

    def test_unrelated_producer_and_critical_origin_are_rejected(self):
        c=self.contract();d=c["artifact_generation"]
        d["producer_modules"]["FinitePGroups.Absent"]=copy.deepcopy(d["producer_modules"][self.module])
        with self.assertRaisesRegex(ValueError,"OUTSIDE_LOCAL_SCOPE"):
            self.adapter.source_inventory(self.root,c)

    def producer_fixture(self):
        self.prepare();self.outputs_write();self.finish()
        observation=self.validate()
        terminal={"terminal":True,"child_returncode":0,"resource_quiescence_qualified":True,
            "module_artifact_observation":observation,"original_wait":self.wait,
            "resource_observation":{"binding":{"path":"fixture-resource","bytes":10,"sha256":"5"*64}},
            "inputs_current":True}
        row={"build_id":self.bid,"build_kind":"LAKE_MODULE","validated_target":self.module,
            "state":"DONE","exit_code":0,"tokens":0,"class":"B2","resource_class":"B2",
            "command_origin":"MAIN_CANONICAL_BUILDER","provenance_status":"MAIN_STRUCTURED_VALIDATED",
            "task_id":"ISOLATED-SUBSTITUTED-AUTHORITY","run_id":"ISOLATED-SUBSTITUTED-AUTHORITY",
            "started_at":"2026-11-17T00:00:00Z","finished_at":"2026-11-17T00:00:01Z",
            "cmd":json.dumps(self.job["command"]),"content_key":"fixture","content_fingerprint":"fixture"}
        payload={"kind":"BUILD_RESULT","actual_process_exit_code":0,"exit_code":0,
            "content_key":"fixture","content_fingerprint":"fixture","stale_input":False,
            "strict_inputs_current":True,"resource_lock_released":True,"resource_quiescence_qualified":True,
            "ordinary_lean_original_wait":self.wait,"resource_observation":terminal["resource_observation"],
            "ordinary_module_artifact_observation":observation}
        event={"event_id":1,"agent":"","task_id":row["task_id"],"run_id":row["run_id"],
               "payload":json.dumps(payload)}
        state={"row":row,"events":[event],"payload":payload,"terminal":terminal}
        class Cursor:
            def __init__(self,rows):self.rows=rows
            def fetchone(self):return self.rows[0] if self.rows else None
            def fetchall(self):return self.rows
        class DB:
            def execute(self,query,args):
                return Cursor([state["row"]] if "FROM builds" in query else state["events"])
            def close(self):pass
        self.provider1=patch.object(self.adapter.lineage.io,"_open_db",return_value=DB())
        self.provider2=patch.object(self.adapter.legacy_evidence,"observe_standard_terminal",side_effect=lambda *a:state["terminal"])
        self.provider1.start();self.provider2.start()
        self.addCleanup(self.provider1.stop);self.addCleanup(self.provider2.stop)
        return state,{"build_id":self.bid,"output":self.ref}

    def test_module_producer_requires_exact_official_binding(self):
        state,expected=self.producer_fixture()
        good=self.adapter.module_producer(self.root,self.module,expected)
        self.assertEqual(good["summary"]["origin_observation"],"NEW_TARGET_OUTPUT")
        self.assertFalse(good["summary"]["fresh_kernel_replay"])
        state["terminal"]["inputs_current"]=False
        self.assertFalse(self.adapter.module_producer(self.root,self.module,expected)["controller_inputs_current"])
        state["events"][0]["run_id"]="OTHER"
        with self.assertRaisesRegex(ValueError,"OFFICIAL_PASS_BINDING"):
            self.adapter.module_producer(self.root,self.module,expected)

    def test_cached_zero_missing_resources_and_bool_exit_rejected(self):
        state,expected=self.producer_fixture()
        state["row"]["exit_code"]=False
        with self.assertRaisesRegex(ValueError,"OFFICIAL_SINGLE_MODULE"):
            self.adapter.module_producer(self.root,self.module,expected)
        state["row"]["exit_code"]=0;state["terminal"]["resource_quiescence_qualified"]=False
        with self.assertRaisesRegex(ValueError,"ORIGINAL_WAIT_AND_OWNED_RESOURCES"):
            self.adapter.module_producer(self.root,self.module,expected)
        state["terminal"]["resource_quiescence_qualified"]=True
        state["terminal"]["module_artifact_observation"]["origin_observation"]="PREEXISTING_OUTPUT_UNCHANGED"
        with self.assertRaisesRegex(ValueError,"NOT_CACHED_ZERO"):
            self.adapter.module_producer(self.root,self.module,expected)

    def test_duplicate_pass_wrong_output_and_unqualified_event_rejected(self):
        state,expected=self.producer_fixture()
        state["events"].append(dict(state["events"][0]))
        with self.assertRaisesRegex(ValueError,"UNIQUE_OFFICIAL_MODULE_PASS"):
            self.adapter.module_producer(self.root,self.module,expected)
        state["events"].pop()
        with self.assertRaisesRegex(ValueError,"NOT_CACHED_ZERO"):
            self.adapter.module_producer(self.root,self.module,dict(expected,output=dict(self.ref,sha256="f"*64)))
        state["payload"]["strict_inputs_current"]=False
        state["events"][0]["payload"]=json.dumps(state["payload"])
        with self.assertRaisesRegex(ValueError,"OFFICIAL_PASS_BINDING"):
            self.adapter.module_producer(self.root,self.module,expected)

    def test_historical_parent_uses_full_output_selection_not_kpr_group_hash(self):
        import fresh_full_tree as tree
        record={"path":self.source.relative_to(self.root).as_posix(),"sha256":self.job["source_fingerprint"]}
        historical=self.root/"historical-parent.olean";historical.write_bytes(b"exact original parent")
        oldref=leaf.file_bytes(self.root,historical)[1]
        current=self.root/".lake/build/lib/lean"/(self.module.replace(".","/")+".olean")
        current.parent.mkdir(parents=True,exist_ok=True);current.write_bytes(historical.read_bytes())
        group={"outputs":{"olean":{"status":"OBSERVED","binding":oldref},
                         "olean.server":{"status":"ABSENT","binding":None},
                         "olean.private":{"status":"ABSENT","binding":None}}}
        source={"module":self.module,**leaf.file_bytes(self.root,self.source)[1]}
        history={"inputs":{"sources":[source]},"output":{"modules":{self.module:group}},
                 "locator":{"isolated":True},"descriptor":{"local_output_groups_sha256":"UNRELATED_KPR_TWO_MODULE_HASH"}}
        with patch.object(tree,"observe_tree_outputs",return_value={"errors":[],"modules":{self.module:group}}) as observe:
            a,r=self.adapter.historical_parents(self.root,history,{self.module:record},[self.module])
            self.assertEqual(a[self.module][0]["sha256"],oldref["sha256"])
            observe.assert_called_once_with(self.root,history["locator"],[self.module])
            current.write_bytes(b"changed current parent")
            with self.assertRaisesRegex(ValueError,"OLD_PARENT_ARTIFACT_BYTES_CHANGED"):
                self.adapter.historical_parents(self.root,history,{self.module:record},[self.module])

    def test_historical_parent_source_and_optional_presence_must_match(self):
        import fresh_full_tree as tree
        record={"path":self.source.relative_to(self.root).as_posix(),"sha256":self.job["source_fingerprint"]}
        history={"inputs":{"sources":[{"module":self.module,"path":record["path"],"bytes":1,"sha256":"f"*64}]}}
        with self.assertRaisesRegex(ValueError,"OLD_PARENT_SOURCE_CHANGED"):
            self.adapter.historical_parents(self.root,history,{self.module:record},[self.module])

    def test_new_context_refuses_missing_actual_inputs(self):
        c=self.contract()
        with self.assertRaises(ValueError):
            self.adapter.prepare_context(self.root,c,{"inspection":{},"ancestor_kernel":{},
                "dependency_applicability":{},"producer_descriptor_sha256":"f"*64})

    def test_environment_schema_dispatch_cannot_cross_old_and_new_profiles(self):
        c=self.contract()
        value={"schema":self.adapter.lineage.EVIDENCE_SCHEMA,"asset_id":"fixture",
               "contract_sha256":leaf.tree.canonical_hash(c),"specification":{},
               "snapshot":{},"environment":{}}
        c["asset_id"]="fixture";value["contract_sha256"]=leaf.tree.canonical_hash(c)
        with patch.object(self.adapter.lineage,"protected_json",return_value=value):
            with self.assertRaisesRegex(ValueError,"LINEAGE_EVIDENCE_SCOPE"):
                self.adapter.lineage.load_asset_context(self.root,c,{"path":"fixture","sha256":"f"*64})
