"""Read-only integration cases against the retained original Frattini native failure."""
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest import TestCase,skipUnless,main
from unittest.mock import patch
import json,sqlite3
import ordinary_incomplete_resource_recovery as recovery
import scoped_resource_failure_recovery_r12 as scoped
import builds
import build_resources

BID="B-20261119T175327Z-fbd437dd"
BASE=Path.cwd().resolve()
ORIGINAL=BASE/"work/session/R12-20261119/main/frattini_root_scoped_resource_failure_original01.json"
def conn(root):
    db=sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)
    db.row_factory=sqlite3.Row
    return db
@skipUnless(ORIGINAL.is_file(),"original case unavailable")
class ActualFailure(TestCase):
    @classmethod
    def setUpClass(cls):
        before=json.loads(ORIGINAL.read_bytes())
        refs=[dict(path=".coord/build_exit/"+name,**r) for name,r in before["original"].items()]
        cls.data,cls.refs,cls.raw=recovery.load_originals(BASE,BID,refs,scoped=True)
        with closing(conn(BASE)) as db:
            cls.row=dict(db.execute("SELECT * FROM builds WHERE build_id=?",(BID,)).fetchone())
            cls.events=[dict(r) for r in db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",(BID,))]
        cls.active=cls.row["state"]=="RUNNING"
        if not cls.active:
            cls.row.update(state=before["held"]["state"],tokens=before["held"]["tokens"],exit_code=before["held"]["exit_code"])
        cls.grant=next(x for x in cls.events if x["event_type"]=="BUILD_GRANTED")
    def original(self,data=None,row=None,raw=None):
        return recovery.validate_original_payload(BASE,self.row if row is None else row,self.data if data is None else data,
                                                  self.refs,self.raw if raw is None else raw,scoped=scoped)
    def altered(self,part,key,value):
        return {**self.data,part:{**self.data[part],key:value}}
    def test_exact_wait_and_physical_resource(self):
        if not self.active:self.skipTest("original is now settled; output may be paid independently")
        r=self.original()
        self.assertEqual(r["actual_child_exit_code"],3758096385)
        self.assertEqual(r["recorded_member_pids_not_complete_lifecycle"],[4728,10772,12660])
        self.assertFalse(builds._ordinary_lean_terminal_observation(BASE,self.row,3758096385)["terminal"])
    def test_wait_bookkeeping_success_or_foreign_pid(self):
        for k,v in (("basis","DATABASE_ONLY"),("actual_child_exit_code",0),("child_pid",1),("creation_filetime_100ns",0)):
            with self.subTest(k=k),self.assertRaises(ValueError):self.original(self.altered(".ordinary.wait.json",k,v))
    def test_missing_or_partial_atomic_exit(self):
        b={**self.raw,".ordinary.pending-rc":b"0"}
        with self.assertRaises(ValueError):self.original(raw=b)
        with self.assertRaises(ValueError):recovery.load_originals(BASE,BID,list(self.refs.values())[:-1],scoped=True)
    def test_refuse_legacy_job_under_scoped_branch(self):
        with self.assertRaises(ValueError):self.original(row=dict(self.row,build_kind="LAKE_MODULE"))
        with self.assertRaises(ValueError):recovery.validate_original_payload(BASE,self.row,self.data,self.refs,self.raw)
    def test_real_legacy_ref_vector_excludes_setup(self):
        with self.assertRaises(ValueError):recovery.load_originals(BASE,BID,list(self.refs.values()))
    def test_recorded_state_and_replay(self):
        for k,v in (("state","FAILED"),("exit_code",3758096385),("tokens",0),("provenance_status","OTHER")):
            with self.subTest(k=k),self.assertRaises(ValueError):self.original(row=dict(self.row,**{k:v}))
    def test_mismatched_quiescence_and_errors(self):
        for k,v in (("errors",["RESOURCE_OBSERVATION_INCOMPLETE"]),("owned_descendants_quiescent",False),
                    ("remaining_descendant_pids",[4728]),("terminated_member_pids",[4728])):
            with self.subTest(k=k),self.assertRaises(ValueError):self.original(self.altered(".resources.json",k,v))
    def test_require_exact_controller_anomaly(self):
        for errors in ([],recovery.META_ERRORS,[{"stage":"late file error"}]):
            with self.subTest(errors=errors),self.assertRaises(ValueError):self.original(self.altered(".metadata.json","errors",errors))
    def test_source_immutable_and_before_command(self):
        for k,v in (("actual_command",["lean","--version"]),("setup_snapshot",{}),("source_snapshot",{}),("toolchain",{})):
            with self.subTest(k=k),self.assertRaises((ValueError,KeyError)):self.original(self.altered(".module.before.json",k,v))
    def test_changed_sealed_parent(self):
        inp=deepcopy(self.data[".module.before.json"]["inputs"])
        inp["parents"][0]["olean"]["sha256"]="0"*64
        with self.assertRaises(ValueError):self.original(self.altered(".module.before.json","inputs",inp))
    def test_mismatched_metadata_qualifications(self):
        for k,v in (("module_artifacts",{}),("resource_quiescence_qualified",True),("runtime_qualified",True),("child_returncode",0)):
            with self.subTest(k=k),self.assertRaises(ValueError):self.original(self.altered(".metadata.json",k,v))
    def test_only_real_original_grant(self):
        with closing(conn(BASE)) as db:
            for branch,grant in (([e for e in self.events if e["event_type"]!="BUILD_GRANTED"],self.grant),(self.events,self.events[1]),
                                 (self.events+[self.grant],self.grant)):
                with self.subTest(grant=grant["event_id"]),self.assertRaises(ValueError):
                    scoped.authority(BASE,db,self.row,self.data,grant,branch)
    def test_foreign_fence(self):
        with closing(conn(BASE)) as db,self.assertRaises(ValueError):
            b=self.data[".module.before.json"];scoped.authority(BASE,db,self.row,self.altered(".module.before.json","grant",dict(b["grant"],generation=5)),self.grant,self.events)
    def test_published_target_or_partial_staging(self):
        before=self.data[".module.before.json"]
        if not self.active:self.skipTest("published independently since recovery")
        canonical=BASE/before["absent"]["olean"]
        staged=scoped.native._stage(BASE,BID,self.row["validated_target"])
        output=scoped.native.leaf.paths(BASE,BID,scoped.native._module(self.row["validated_target"]))[0]["output"]
        for target in (canonical,staged,output):
            original=scoped.os.path.lexists
            def exists(path):return Path(path)==target or original(path)
            with self.subTest(target=target),patch.object(scoped.os.path,"lexists",side_effect=exists),self.assertRaises(ValueError):scoped.check_unpublished(BASE,self.row,before)
    def test_absence_rejects_live_or_unidentifiable_identity(self):
        for values in ([None],[{"descendant_roots":[99]}],[{"descendant_roots":[4728,10772,12660]},None]):
            with self.subTest(values=values),patch.object(build_resources,"_main_killed_workload_absence",side_effect=values),self.assertRaises(ValueError):
                recovery.observe_absence_twice(BASE,self.row,[4728,10772,12660])
    def test_original_lock_identity_and_holder_not_reconstructible_from_text(self):
        if not self.active:self.skipTest("original lock has been released")
        with closing(conn(BASE)) as db:
            r=builds._original_build_lock_receipt(db,self.row)
        scoped.native.check_lock(BASE,BID,r)
        for bad in (dict(r,holder="BUILD:foreign:B2"),dict(r,identity={}),dict(r,evidence_kind="TEXT_ONLY")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):scoped.native.check_lock(BASE,BID,bad)
    def test_wrong_current_source_lease_is_rejected(self):
        if not self.active:self.skipTest("original source lease may have ended")
        with closing(conn(BASE)) as db:
            class ChangedLease:
                def execute(self,sql,params=()):
                    if sql.startswith("SELECT * FROM worker_leases WHERE task_id=? AND run_id=?"):
                        rows=[dict(r,state="INVALIDATED") for r in db.execute(sql,params)]
                        return type("Result",(),{"fetchall":lambda self:rows})()
                    return db.execute(sql,params)
            with self.assertRaisesRegex(ValueError,"CURRENT_SOURCE_LEASE"):
                scoped.authority(BASE,ChangedLease(),self.row,self.data,self.grant,self.events)
    def test_source_lease_and_control_fence(self):
        if not self.active:self.skipTest("source lease no longer required")
        with closing(conn(BASE)) as db:
            val=scoped.authority(BASE,db,self.row,self.data,self.grant,self.events)
            self.assertEqual((val["request_event"],val["admission_event"],val["grant_event"]),(59274,59275,59276))
            self.assertEqual(val["all_canonical_outputs_absent"],22)

SINGLE_BID="B-20261120T213740Z-3d8a5c2d"
SINGLE_SPEC=BASE/"work/session/R12-20261119/main/original_single_parent_physical_stop01/actual_original_failure_and_single_parent_scope01.json"

@skipUnless(SINGLE_SPEC.is_file(), "single-parent original unavailable")
class RegisteredSingleFailure(TestCase):
    @classmethod
    def setUpClass(cls):
        import hashlib
        raw=SINGLE_SPEC.read_bytes()
        assert hashlib.sha256(raw).hexdigest()=="749fbd817fd973f25a7c4337d18214999afc4c85fe2d68146578e2031b5685d9"
        cls.spec=json.loads(raw)
        cls.data,cls.refs,cls.raw=recovery.load_originals(BASE,SINGLE_BID,cls.spec["original_sidecars"],scoped=True)
        cls.before=cls.data[".module.before.json"]
        with closing(conn(BASE)) as db:
            cls.row=dict(db.execute("SELECT * FROM builds WHERE build_id=?",(SINGLE_BID,)).fetchone())
            cls.events=list(map(dict,db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",(SINGLE_BID,))))
        cls.grant=next(e for e in cls.events if e["event_type"]=="BUILD_GRANTED")

    def changed_before(self,**changes):
        return {**self.data,".module.before.json":{**self.before,**changes}}

    def check_before(self,**changes):
        scoped.check_before(BASE,self.row,self.before["job"],self.changed_before(**changes),self.refs,self.before["actual_command"])

    def test_receipt_vector_and_failed_wait(self):
        self.assertEqual(len(self.refs),17)
        wait=self.data[".ordinary.wait.json"]
        self.assertEqual(wait["actual_child_exit_code"],3758096385)
        self.assertEqual((wait["child_pid"],self.row["pid"]),(13096,1796))
        self.assertEqual(self.raw[".ordinary.pending-rc"],self.raw[".rc"])
        self.assertEqual(self.data[".metadata.json"]["errors"],recovery.META_ERRORS[:1])
        for binding in self.spec["original_sidecars"]:
            self.assertEqual(self.refs[binding["path"].split(SINGLE_BID)[1]],binding)
        with self.assertRaises(ValueError):
            recovery.load_originals(BASE,SINGLE_BID,list(self.refs.values())[1:],scoped=True)

    def test_single_current_unpublished_public_payload(self):
        if self.row["state"]!="RUNNING": self.skipTest("original live CAS window closed")
        paid=recovery.validate_original_payload(BASE,self.row,self.data,self.refs,self.raw,scoped=scoped)
        self.assertEqual(paid["actual_child_exit_code"],3758096385)
        self.assertEqual(paid["recorded_member_pids_not_complete_lifecycle"],[1796,9264,13096])
        self.assertEqual(len(paid["inputs"]),17)
        self.assertFalse(builds._ordinary_lean_terminal_observation(BASE,self.row,3758096385)["terminal"])

    def test_only_authentic_single_parent(self):
        inputs=self.before["inputs"]
        self.assertEqual(scoped.failure_parents(inputs),[self.spec["original_parent"]])
        self.assertEqual(inputs["b1"],self.spec["original_b1"])
        older=json.loads((BASE/".coord/build_exit"/(BID+".module.before.json")).read_bytes())["inputs"]
        self.assertEqual(scoped.failure_parents(older),older["parents"])
        for bad in (dict(inputs,parents=[inputs["parent"]]),dict(inputs,parent=[inputs["parent"]]),
                    dict(inputs,historical_external_bytes_qualified=False),dict(inputs,mathlib_import={}),
                    dict(inputs,parent=dict(inputs["parent"],historical_complete_map=None)),
                    dict(inputs,schema=older["schema"]),dict(older,schema=inputs["schema"]),
                    dict(older,parent=inputs["parent"]),dict(older,parents=[]),dict(older,parents=[inputs["parent"]]),
                    dict(inputs,schema="DERIVED_NATIVE_FOUR_INPUTS_V3")):
            with self.subTest(schema=bad["schema"]),self.assertRaisesRegex(ValueError,"SEALED_SCOPED_BEFORE"):
                scoped.failure_parents(bad)

    def test_sealed_single_parent_and_b1_substitutions_fail(self):
        for path in (("b1","event"),("parent","module"),("parent","build_id"),("parent","event","event_id"),
                     ("parent","olean","sha256"),("parent","setup","bytes"),("parent","historical_complete_map","sha256"),
                     ("b1","original_wait","sha256"),("derived_setup","sha256"),("b1","source_owner","generation")):
            changed=deepcopy(self.before["inputs"])
            part=changed
            for key in path[:-1]: part=part[key]
            part[path[-1]]="forged"
            with self.subTest(path=path),self.assertRaisesRegex(ValueError,"EXACT_REQUEST_INPUTS"):
                self.check_before(inputs=changed)

    def test_single_owner_and_registered_parent_readback(self):
        if self.row["state"]!="RUNNING": self.skipTest("original source lease is historical")
        with closing(conn(BASE)) as db:
            val=scoped.authority(BASE,db,self.row,self.data,self.grant,self.events)
        self.assertEqual([val[k] for k in ("request_event","admission_event","grant_event")],[60901,60902,60903])
        self.assertEqual(val["original_owner"],self.before["grant"])
        self.assertEqual(val["original_owner"]["subject_registration"]["event_id"],60844)
        self.assertEqual(val["all_canonical_outputs_absent"],22)
        parent=self.spec["original_parent"]
        self.assertEqual(val["parents"],[{key:parent[key] for key in ("module","build_id","output","event","olean")}])

    def test_requires_registration_before_original_request(self):
        for reg in (None,{},{"event_id":True},{"event_id":60901},{"event_id":60902}):
            owner={**self.before["grant"],"subject_registration":reg}
            with self.subTest(reg=reg),closing(conn(BASE)) as db,patch.object(scoped.native,"grant_owner",return_value=owner),self.assertRaisesRegex(ValueError,"ORIGINAL_SINGLE_REGISTRATION"):
                scoped.authority(BASE,db,self.row,self.changed_before(grant=owner),self.grant,self.events)

    def test_refuses_rederived_parent_drift(self):
        if self.row["state"]!="RUNNING": self.skipTest("original source lease is historical")
        current=deepcopy(self.before["inputs"])
        current["parent"]["event"]["row_sha256"]="0"*64
        with closing(conn(BASE)) as db,patch.object(scoped.native,"trusted_inputs",return_value=current),self.assertRaisesRegex(ValueError,"CURRENT_REGISTERED_SOURCE_CONFIG_PARENT_SETUP"):
            scoped.authority(BASE,db,self.row,self.data,self.grant,self.events)


    def test_single_all_absent_and_partial_staging_refused(self):
        if self.row["state"]!="RUNNING": self.skipTest("source may be published independently")
        target=self.row["validated_target"]
        staged=scoped.native._stage(BASE,SINGLE_BID,target)
        output=scoped.native.leaf.paths(BASE,SINGLE_BID,scoped.native._module(target))[0]["output"]
        self.assertEqual(len(self.before["absent"]),22)
        real_exists=scoped.os.path.lexists
        for p in [*(BASE/n for n in self.before["absent"].values()),staged,output]:
            with self.subTest(path=p),patch.object(scoped.os.path,"lexists",side_effect=lambda name:Path(name)==p or real_exists(name)),self.assertRaises(ValueError):
                scoped.check_unpublished(BASE,self.row,self.before)

    def test_single_real_lock_receipt_and_forgery(self):
        if self.row["state"]!="RUNNING": self.skipTest("original lock no longer held")
        with closing(conn(BASE)) as db:
            receipt=builds._original_build_lock_receipt(db,self.row)
        self.assertEqual(receipt,json.loads(self.grant["payload"])["resource_lock_receipt"])
        scoped.native.check_lock(BASE,SINGLE_BID,receipt)
        for altered in (dict(receipt,holder="BUILD:foreign:B2"),dict(receipt,identity={}),dict(receipt,evidence_kind="TEXT_ONLY")):
            with self.subTest(change=altered),self.assertRaises(ValueError):
                scoped.native.check_lock(BASE,SINGLE_BID,altered)

    def test_single_absence_both_observations_required(self):
        roots=[1796,9264,13096]
        for samples in ([None],[{"descendant_roots":roots},None],
                        [{"descendant_roots":roots},{"descendant_roots":roots[:-1]}]):
            with self.subTest(samples=samples),patch.object(build_resources,"_main_killed_workload_absence",side_effect=samples),self.assertRaisesRegex(ValueError,"CURRENT_WORKLOAD_ABSENCE_UNAVAILABLE"):
                recovery.observe_absence_twice(BASE,self.row,roots)

    def test_single_reentry_or_foreign_fence_refused(self):
        with self.assertRaisesRegex(ValueError,"LIVE_MAIN_B2_ROW"):
            recovery.validate_original_payload(BASE,dict(self.row,state="FAILED",tokens=0,exit_code=3758096385),self.data,self.refs,self.raw,scoped=scoped)
        if self.row["state"]!="RUNNING":self.skipTest("current owner is historical")
        with closing(conn(BASE)) as db,self.assertRaisesRegex(ValueError,"ORIGINAL_SCOPE_FENCE"):
            scoped.authority(BASE,db,self.row,self.changed_before(grant=dict(self.before["grant"],generation=1)),self.grant,self.events)

if __name__=="__main__":main()
