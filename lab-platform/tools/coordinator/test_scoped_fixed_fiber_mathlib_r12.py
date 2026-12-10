"""Parent-free two-import route. Ledger overlays are isolated; all artifact records are originals."""
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib
import json
import sqlite3
import unittest

import builds
import full_build_guard_r12 as guard
import scoped_fixed_fiber_mathlib_r12 as reader
import scoped_leaf_producer_r12 as native
import scoped_parent_setup_r12 as parent

CONNECT = sqlite3.connect
ROOT = Path.cwd().resolve()
URI = (ROOT / ".coord/state.sqlite").as_uri() + "?mode=ro"
TOKEN = "MAIN_REGISTER_FIXED_FIBER_LOCKED_MATHLIB_V1"


@contextmanager
def isolated(data=None, *, agent="main", stamp="2026-11-21T00:00:00Z", repeats=1):
    # Only the candidate's prospective registration is overlaid in memory.
    # The production URI refers to a read-only connection, with the real WAL visible.
    def open_db(name, *args, **kwargs):
        if name != URI:
            return CONNECT(name, *args, **kwargs)
        db = CONNECT(":memory:", uri=True)
        db.execute("ATTACH DATABASE ? AS production", (URI,))
        tables = db.execute("SELECT name FROM production.sqlite_master WHERE type IN ('table','view')").fetchall()
        for tab, in tables:
            if tab.startswith("sqlite_") or tab == "events":
                continue
            assert tab.replace("_","").isalnum()
            db.execute('CREATE TEMP VIEW "' + tab + '" AS SELECT * FROM production."' + tab + '"')
        db.execute("CREATE TEMP TABLE added AS SELECT * FROM production.events WHERE 0")
        db.execute("CREATE TEMP VIEW events AS SELECT * FROM production.events WHERE NOT "
                   "(event_type='PROGRESS' AND instr(payload,'MAIN_REGISTER_FIXED_FIBER_LOCKED_MATHLIB_V1')>0) "
                   "UNION ALL SELECT * FROM added")
        if data is not None:
            for i in range(repeats):
                payload = data if isinstance(data,str) else json.dumps(data)
                db.execute("INSERT INTO added(event_id,ts,event_type,task_id,run_id,build_id,agent,object_id,payload) "
                           "VALUES(?,?,'PROGRESS','TASK-FRONTIER-20261119-R12-P02-ISOLATED-TEST',"
                           "'RUN-R12-P02-ISOLATED-TEST-01','',?,'',?)",
                           (900000001+i,stamp,agent,payload))
        return db
    with patch.object(sqlite3,"connect",side_effect=open_db):
        yield


class FixedFiberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sealed = reader.obj(ROOT, reader.EVIDENCE)
        with isolated(guard.FIXED_LIBRARY_REGISTRATION):
            cls.spec = parent.resolve(ROOT, reader.TARGET)
            cls.inputs = parent.trusted_inputs(ROOT, cls.spec)
            cls.raw = native._material_setup(ROOT, reader.TARGET, cls.inputs)
        cls.graph = reader.graph(ROOT,cls.inputs)
        cls.wire = {"class":"B2","target":reader.TARGET,"argv":[native.TAG,reader.TARGET],"direct_inputs":cls.inputs}

    def test_public_registration_scope_before_after_owner_and_original_date(self):
        exact = guard.FIXED_LIBRARY_REGISTRATION
        for data,kw,reason in [(None,{},"UNREGISTERED"), (exact,{"agent":"worker"},"UNREGISTERED"),
                               (exact,{"stamp":"2020-04-04T00:00:00Z"},"AFTER_PAID"),
                               (exact,{"repeats":2},"AMBIGUOUS"),
                               (dict(exact,library_imports=list(reversed(reader.ROOTS))),{},"INVALID_LOCKED"),
                               (dict(exact,b1=reader.WITNESS),{},"INVALID_LOCKED"),
                               (dict(exact,source_sha256="0"*64),{},"INVALID_LOCKED"),
                               (dict(exact,parent_build=reader.WITNESS),{},"INVALID_LOCKED"),
                               (json.dumps(exact)[:-1]+',"b1":"doubled"}',{},"DUPLICATE")]:
            with self.subTest(kw=kw,reason=reason),isolated(data,**kw),self.assertRaisesRegex(ValueError,reason):
                parent.resolve(ROOT,reader.TARGET)
        fake=dict(exact,kind=guard.NATIVE_REGISTRATION_KIND,parent_build=reader.WITNESS)
        fake.pop("library_imports")
        with isolated(fake),self.assertRaisesRegex(ValueError,"NO_PROJECT_PARENT"):
            parent.resolve(ROOT,reader.TARGET)
        with isolated(exact):
            self.assertEqual(parent.resolve(ROOT,reader.TARGET),self.spec)
            self.assertTrue(guard.native_command(self.wire["argv"],ROOT))

    def test_authentic_originals_and_consumer(self):
        self.assertEqual(self.inputs["b1"]["event"],61040)
        self.assertEqual(self.spec.library_imports,reader.ROOTS)
        self.assertFalse({"parent","parents"}.intersection(self.inputs))
        self.assertEqual(reader.digest(self.inputs["b1"]),reader.B1_DIGEST)
        with isolated(guard.FIXED_LIBRARY_REGISTRATION),closing(sqlite3.connect(URI,uri=True)) as db:
            db.row_factory=sqlite3.Row
            self.assertEqual(reader.historical(ROOT,db,self.sealed)["event_id"],59769)
            old=db.execute("SELECT * FROM builds WHERE build_id=?",(reader.B1,)).fetchone()
            with self.assertRaisesRegex(ValueError,"DISTINCT_AUTHENTICATED_SUCCESSOR"):
                native.grant_owner(ROOT,db,old,direct_output=True,prospective=True,module=reader.MODULE)
        original=reader.obj(ROOT,self.sealed["spec"])
        self.assertEqual(original["original_B1"]["build"],reader.B1)
        self.assertEqual(original["consumer"],self.sealed["consumer"])
        checkpoint=reader.obj(ROOT,self.sealed["source_checkpoint"])
        self.assertIn(self.sealed["consumer"]["sha256"],json.dumps(checkpoint))
        # Future consumer repairs do not rewrite the fixed parent certificate.
        src=ROOT/self.sealed["consumer"]["path"]
        if hashlib.sha256(src.read_bytes()).hexdigest()==self.sealed["consumer"]["sha256"]:
            lines=src.read_text(encoding="utf-8-sig").splitlines()
            self.assertIn(".liftCocycle",lines[31])
            self.assertIn(".class_zero_iff_fixed_lift",lines[35])

    def test_current_graph_git_sources_and_exact_materialized_imports(self):
        graph=self.graph
        self.assertEqual((len(graph["modules"]),len(graph["core"]),len(graph["packages"])),(2373,185,9))
        self.assertEqual(len({row["package"] for row in graph["modules"].values()}),8)
        self.assertEqual(reader.PREPARED["sha256"],hashlib.sha256(self.raw).hexdigest())
        table=json.loads(self.raw)["importArts"]
        self.assertEqual(set(table), set(graph["modules"]))
        self.assertEqual(sum(len(group) for groups in table.values() for group in groups),11865)
        self.assertFalse(any(n.startswith("FinitePGroups.") for n in table))
        pinned=Path(self.inputs["toolchain"]["tools"]["lean"]["path"]).parent.parent
        reader.check_files(ROOT,graph,pinned)

    def test_graph_drop_swap_and_wrong_current_pins(self):
        for op in ("lost","extra","wrong-source-lock","missing-core","project-import","swapped"):
            obj=deepcopy(self.graph)
            if op=="lost":obj["modules"].pop(reader.ROOTS[0])
            if op=="extra":obj["modules"]["FinitePGroups.Forged"]=obj["modules"].pop(reader.ROOTS[0])
            if op=="wrong-source-lock":obj["header_differences"]=["forged"]
            if op=="missing-core":obj["core"].pop()
            if op=="project-import":obj["modules"][reader.ROOTS[0]]["imports"].append(["FinitePGroups.Forged"])
            if op=="swapped":obj["roots"].reverse()
            with self.subTest(op=op),patch.object(reader,"obj",return_value=obj),self.assertRaises(ValueError):
                reader.graph(ROOT,self.inputs)
        r=deepcopy(self.inputs);r["package_revisions"]["mathlib"]="0"*40
        with self.assertRaisesRegex(ValueError,"LOCKED_RUNTIME"):reader.bound(ROOT,self.spec,r)
        graph=deepcopy(self.graph)
        first=next(iter(graph["modules"].values()));first["source"]["sha256"]="0"*64
        with self.assertRaises(ValueError):reader.check_files(ROOT,graph,ROOT)

    def test_alternate_library_shadow_missing_binary_and_fingerprint(self):
        orig=reader.leaf.bound
        target=self.sealed["direct_roots"][1]["native"]
        def changed(root,ref,**kw):
            if ref==target:raise ValueError("changed direct binary")
            return orig(root,ref,**kw)
        with patch.object(reader.leaf,"bound",side_effect=changed),self.assertRaisesRegex(ValueError,"changed direct"):
            reader.direct_files(ROOT,self.inputs,self.sealed)
        with TemporaryDirectory() as t,patch.object(reader.leaf,"bound",return_value=None):
            q=Path(t);shadow=q/(reader.ROOTS[0].replace(".","/")+".lean")
            shadow.parent.mkdir(parents=True);shadow.write_bytes(b"shadow")
            with self.assertRaisesRegex(ValueError,"SHADOW"):reader.direct_files(q,self.inputs,self.sealed)
        with isolated(guard.FIXED_LIBRARY_REGISTRATION):
            self.assertTrue(native.fingerprint_bound(self.wire,ROOT))
            for key,field in [("library_reader","sha256"),("b1","original_wait"),("locked_libraries","historical_membership"),
                              ("derived_setup","bytes"),("configs","lean-toolchain")]:
                wire=deepcopy(self.wire);wire["direct_inputs"][key][field]="different"
                with self.subTest(key=key):self.assertFalse(native.fingerprint_bound(wire,ROOT))
            for k in ("parent","parents"):
                wire=deepcopy(self.wire);wire["direct_inputs"][k]=reader.WITNESS
                self.assertFalse(native.fingerprint_bound(wire,ROOT))
            other=deepcopy(self.wire);other["argv"][0]="lake"
            self.assertFalse(native.fingerprint_bound(other,ROOT))

    def test_stale_history_zero_wait_or_forged_map_refused(self):
        original=reader.obj
        for role,field,value in [("original_wait","actual_child_exit_code",1),("output","subject_sha256","wrong"),
                                 ("before","artifact_map",{}),("output","setup_snapshot",{})]:
            def corrupt(root,ref):
                data=original(root,ref)
                if ref==self.sealed["history"][role]:data[field]=value
                return data
            with self.subTest(role=role,field=field),closing(CONNECT(URI,uri=True)) as db:
                db.row_factory=sqlite3.Row
                with patch.object(reader,"obj",side_effect=corrupt),self.assertRaisesRegex(ValueError,"WITNESS_NATIVE_BYTES"):
                    reader.historical(ROOT,db,self.sealed)
        bad=replace(self.spec,registration=61040)
        with self.assertRaisesRegex(ValueError,"EXACT_REGISTERED"):reader.claim(bad)

    def test_projection_full_carrier_and_filtered_finish_independently(self):
        import native_artifact_map as maps
        # Model the original record ordering with distinct payloads, all true names
        # and exact mandatory cardinalities. The real build streams physical bytes.
        names=set(self.graph["modules"]);view=reader.Projection(names);gold=hashlib.sha256();size=0
        def row(name,r,include):
            nonlocal size
            view.update(name,r,len(r))
            if include:gold.update(r);size+=len(r)
        for n in sorted(names | {"FinitePGroups.Unrelated","Mathlib.Unselected.InFixture"}):
            for j in range(5):row(n,(n+str(j)).encode(),n in names)
        for kind,count in (("PINNED_SYSROOT",12592),("PINNED_LEAN_RUNTIME_LIBRARY",9)):
            for idx in range(count):row(kind,(kind+str(idx)).encode(),True)
        view.verify(12592,9)
        self.assertEqual(view.result,dict(sha256=gold.hexdigest(),files=24466,bytes=size,pinned_core_files=12592,pinned_runtime_libraries=9))
        for counts in [(12591,9),(12592,8)]:
            with self.assertRaisesRegex(ValueError,"COVERAGE"):view.verify(*counts)
        view.update(reader.ROOTS[0],b"extra",5)
        with self.assertRaisesRegex(ValueError,"COVERAGE"):view.verify(12592,9)
        snap={"path":"isolated/derived.json","sha256":reader.PREPARED["sha256"],"bytes":len(self.raw)}
        hist=self.sealed["history"]
        def stream(scope,root,path,pinned,**kw):
            if "library_stream" in kw:
                self.assertEqual(kw["reference"],hist["setup"])
                kw["library_stream"].result={"valid":"projection"}
                return hist["map"]
            self.assertEqual(kw["reference"],snap)
            return {"valid":"projection"}
        with patch.object(reader,"check_files"), patch.object(reader.leaf,"bound",return_value=self.raw), \
                patch.object(reader,"graph",return_value=self.graph), patch.object(reader,"bound",return_value=self.sealed), \
                patch.object(maps.parent_setup,"fixed_reader",return_value=reader), \
                patch.object(maps,"_derived",return_value=self.spec), \
                patch.object(maps,"artifact_map_digest",side_effect=stream) as mapped:
            first=maps._current_map_in_scope(maps.R12,ROOT,self.spec.target,self.inputs,snap,ROOT,initial=True)
            second=maps._current_map_in_scope(maps.R12,ROOT,self.spec.target,self.inputs,snap,ROOT)
            self.assertEqual(first,second)
            self.assertEqual(mapped.call_count,2)
            mapped.side_effect=lambda *a,**kw:dict(hist["map"],sha256="forged")
            with self.assertRaisesRegex(ValueError,"HISTORICAL_FULL_MAP"):
                maps._current_map_in_scope(maps.R12,ROOT,self.spec.target,self.inputs,snap,ROOT,initial=True)
            with self.assertRaisesRegex(ValueError,"SETUP_SNAPSHOT"):
                maps._current_map_in_scope(maps.R12,ROOT,self.spec.target,self.inputs,dict(snap,sha256="different"),ROOT)

    def test_real_factory_revalidate_and_isolated_queue_no_token_on_mutation(self):
        with isolated(guard.FIXED_LIBRARY_REGISTRATION):
            if native._output(ROOT,reader.MODULE).exists():
                with self.assertRaisesRegex(ValueError,"TARGET_ALREADY_PRODUCED"):native.admission(ROOT,reader.TARGET)
                return
            self.assertEqual(len(native.outputs_absent(ROOT,reader.TARGET)),22)
            good,reason,_,_=native.target_check(ROOT,reader.TARGET)
            self.assertTrue(good,reason)
            argv=self.wire["argv"]
            key,raw=builds.content_fingerprint_for_build(ROOT,"B2",argv,reader.TARGET)
            self.assertEqual(json.loads(raw),self.wire)
            job={"class":"B2","cmd":json.dumps(argv),"content_key":key,"content_fingerprint":raw}
            with closing(CONNECT(":memory:")) as queue,patch.object(builds,"memory_state",return_value="GREEN"),patch.object(builds,"_acquired_lean_resource_receipt",side_effect=AssertionError("no token")) as token:
                self.assertIsNone(builds.revalidate_build_job(queue,ROOT,job))
                orig=reader.leaf.bound
                rejected=self.sealed["history"]["original_wait"]
                called=[]
                def change(root,ref,**kw):
                    if ref==rejected:
                        called.append(1);raise ValueError("changed wait")
                    return orig(root,ref,**kw)
                with patch.object(reader.leaf,"bound",side_effect=change):
                    before=queue.total_changes
                    with self.assertRaises(builds.BuildFingerprintError):
                        builds.enqueue_build_job(queue,root=ROOT,cls="B2",argv=argv,target=reader.TARGET)
                    count=len(called);self.assertGreater(count,0)
                    self.assertEqual(builds.revalidate_build_job(queue,ROOT,job),"STALE_INPUT")
                    self.assertGreater(len(called),count);self.assertEqual(queue.total_changes,before)
                token.assert_not_called()

    def test_preexisting_fingerprints_no_fixed_reader(self):
        with closing(CONNECT(URI,uri=True)) as db:
            for tag in (59769,60953,60988):
                raw=db.execute("SELECT b.content_fingerprint FROM events e JOIN builds b USING(build_id) WHERE e.event_id=? AND e.event_type='BUILD_PASS'",(tag,)).fetchone()
                self.assertIsNotNone(raw)
                with self.subTest(event=tag),patch.object(parent,"fixed_reader",side_effect=AssertionError("old route")):
                    self.assertTrue(native.fingerprint_bound(json.loads(raw[0]),ROOT))

if __name__=="__main__":
    unittest.main()
