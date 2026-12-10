"""Tests of the exact 60984/60953 subject and the five archived Functoriality bytes."""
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
import scoped_marked_factor_library_r12 as reader
import scoped_leaf_producer_r12 as native
import scoped_parent_setup_r12 as parent

ROOT=Path.cwd().resolve()
URI=(ROOT/".coord/state.sqlite").as_uri()+"?mode=ro"
CONNECT=sqlite3.connect
TARGET=reader.MODULE.replace(".","/")+".lean"
REG=dict(kind=guard.NATIVE_REGISTRATION_KIND,module=reader.MODULE,source_sha256=reader.SOURCE,
         b1=reader.B1,parent_build=reader.PARENT_BUILD)


@contextmanager
def isolated(data, stamp="2026-11-21T00:00:00Z", agent="main"):
    # Isolate only the proposed registration. All historical lineage and authority
    # lookups retain the original production database, schema, indexes and rows.
    registered = guard.native_registrations
    def read(root,conn=None,targets=None):
        official = registered(root,conn,targets=targets)
        if targets is not None and TARGET not in targets:
            return official
        current = dict(official)
        current.pop(TARGET,None)
        with closing(CONNECT(":memory:")) as local:
            local.execute("CREATE TABLE events(event_id INTEGER,ts TEXT,event_type TEXT,task_id TEXT,"
                          "run_id TEXT,build_id TEXT,agent TEXT,payload TEXT)")
            if data is not None:
                local.execute("INSERT INTO events VALUES(990000001,?,'PROGRESS',"
                              "'TASK-FRONTIER-20261119-R12-P02-PRIVATE-MARKED',"
                              "'RUN-R12-P02-PRIVATE-MARKED-01','',?,?)",(stamp,agent,json.dumps(data)))
            current.update(registered(root,local,targets={TARGET}))
        return current
    with patch.object(guard,"native_registrations",side_effect=read):
        yield


class MarkedFactorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with isolated(REG):
            cls.spec=parent.resolve(ROOT,TARGET)
            cls.inputs=native.trusted_inputs(ROOT,TARGET)
            cls.raw=native._material_setup(ROOT,TARGET,cls.inputs)
        cls.s=reader.original(ROOT,reader.SCOPE)
        cls.a=reader.original(ROOT,reader.MEMBERSHIP)
        cls.old=parent.degree_reader()
        cls.witness=reader.original(ROOT,cls.s["library_witness"]["setup"])["importArts"]
        cls.replay=cls.old.original(ROOT,"replay")
        cls.wire={"class":"B2","target":TARGET,"argv":[native.TAG,TARGET],"direct_inputs":cls.inputs}

    def test_original_60984_60953_and_exact_3235(self):
        inputs=self.inputs
        self.assertEqual(inputs["b1"]["event"],60984)
        self.assertEqual(inputs["parent"]["event"]["event_id"],60953)
        self.assertEqual(inputs["parent"]["build_id"],reader.PARENT_BUILD)
        self.assertNotIn("parents",inputs)
        self.assertEqual(inputs["marked_library"]["paid_narrow_event"]["event_id"],60988)
        self.assertEqual(inputs["marked_library"]["paid_five_facet_event"],60736)
        self.assertEqual((len(self.raw),hashlib.sha256(self.raw).hexdigest()),(2184336,reader.SETUP["sha256"]))
        final=json.loads(self.raw)["importArts"]
        inherited=reader.original(ROOT,self.s["base"]["setup"])["importArts"]
        self.assertEqual(len(final),3235)
        self.assertEqual(set(final)-set(inherited),{reader.PARENT,reader.LIBRARY})
        self.assertTrue(all(final[k]==v for k,v in inherited.items()))
        self.assertEqual(final[reader.LIBRARY],self.witness[reader.LIBRARY])
        self.assertTrue(all(final[n]==self.witness[n] for n in reader.FRONTIER))

    def test_changed_origin_changed_branch_stale_wait_and_fingerprint(self):
        with isolated(REG):
            self.assertTrue(native.fingerprint_bound(self.wire,ROOT))
            for key,field,value in [("parent","build_id",reader.WITNESS),("b1","event",60988),
                                    ("marked_library","paid_five_facet_event",60988),("marked_reader","sha256","0"*64),
                                    ("derived_setup","sha256","0"*64),("package_revisions","mathlib","0"*40)]:
                x=deepcopy(self.wire);x["direct_inputs"][key][field]=value
                with self.subTest(field=field),self.assertRaises(ValueError):
                    native._material_setup(ROOT,TARGET,x["direct_inputs"])
                self.assertFalse(native.fingerprint_bound(x,ROOT))
            wire=deepcopy(self.wire);wire["direct_inputs"]["schema"]=parent.DEGREE_SCHEMA
            self.assertFalse(native.fingerprint_bound(wire,ROOT))
            wire=deepcopy(self.wire);wire["direct_inputs"]["extra_parent"]=self.s["library_witness"]
            self.assertFalse(native.fingerprint_bound(wire,ROOT))
        with self.assertRaisesRegex(ValueError,"EXACT_REGISTERED"):
            reader.bound(replace(self.spec,registration=None),self.inputs["b1"],self.inputs["parent"],reader.SETUP,self.inputs)

    def test_missing_late_registration_and_foreign_b1_or_parent(self):
        for data,stamp,agent in [(None,"2026-11-21T00:00:00Z","main"),(REG,"2026-11-21T00:00:00Z","worker"),
                                  (REG,"2001-01-01T00:00:00Z","main"),(dict(REG,b1=reader.WITNESS),"2026-11-21T00:00:00Z","main"),
                                  (dict(REG,parent_build=reader.WITNESS),"2026-11-21T00:00:00Z","main")]:
            with self.subTest(stamp=stamp,agent=agent,data=data),isolated(data,stamp,agent),self.assertRaises(ValueError):
                native.trusted_inputs(ROOT,TARGET)
        with isolated(REG),closing(sqlite3.connect(URI,uri=True)) as db:
            db.row_factory=sqlite3.Row
            row=db.execute("SELECT * FROM builds WHERE build_id=?",(reader.B1,)).fetchone()
            with self.assertRaisesRegex(ValueError,"DISTINCT_AUTHENTICATED_SUCCESSOR"):
                native.grant_owner(ROOT,db,row,direct_output=True,prospective=True,module=reader.MODULE)

    def test_five_archived_positions_current_source_and_ilean(self):
        args=(ROOT,self.inputs["package_revisions"])
        selected=reader.order_and_sources(*args,self.a,self.replay,self.witness)
        self.assertEqual(sum(r["bytes"] for r in selected),3092144)
        for mode in ("module","source","direct","swap","offset","binary","wrong-group"):
            a=deepcopy(self.a);replay=deepcopy(self.replay);witness=dict(self.witness);i=a["single_extra_library"]
            if mode=="module":i["module"]=reader.PARENT
            if mode=="source":i["source"]["sha256"]="0"*64
            if mode=="direct":i["direct_imports"].pop()
            if mode=="swap":i["current_five_facets"].reverse()
            if mode=="offset":next(x for x in replay["ordered_members"] if x["module"]==reader.LIBRARY)["zero_based_offset"]+=1
            if mode=="binary":i["current_five_facets"][3]["file"]["sha256"]="0"*64
            if mode=="wrong-group":witness[reader.LIBRARY]=witness[reader.FRONTIER[0]]
            with self.subTest(mode=mode),self.assertRaises(ValueError):
                reader.order_and_sources(*args,a,replay,witness)

    def test_real_parent_projection_and_five_runtime_records(self):
        table=json.loads(self.raw)["importArts"]
        component=parent.checked_union().ParentMap(ROOT,self.inputs["parent"],table)
        self.assertEqual(len(component.keys),3233)
        self.assertNotIn(reader.PARENT,component.keys)
        self.assertNotIn(reader.LIBRARY,component.keys)
        self.assertTrue(set(reader.FRONTIER).issubset(component.keys))
        rows=[i for i in self.replay["ordered_members"] if i["module"]==reader.LIBRARY]
        def stream(order,core=12592,runtime=9):
            check=reader.FacetStream(ROOT)
            check.update(reader.PARENT,b"foreign",1)
            for row in order:check.update(row["module"],bytes.fromhex(row["canonical_record_hex"]),row["file"]["bytes"])
            check.verify(core,runtime)
        stream(rows)
        bad=deepcopy(rows);bad[1]["canonical_record_hex"]="00"
        for order in (rows[1:],rows+rows[:1],list(reversed(rows)),bad):
            with self.subTest(case=len(order)),self.assertRaisesRegex(ValueError,"COVERAGE|FACET"):stream(order)
        with self.assertRaisesRegex(ValueError,"COVERAGE"):stream(rows,12591)
        with self.assertRaisesRegex(ValueError,"COVERAGE"):stream(rows,runtime=8)
        with isolated(REG),patch.object(native,"artifact_map_digest",return_value="pass") as fn:
            snap=dict(path="isolated/path")
            for initial in (True,False):
                self.assertEqual(native._current_map(ROOT,TARGET,self.inputs,snap,ROOT,initial=initial),"pass")
                self.assertEqual(fn.call_args.kwargs["parents"],[self.inputs["parent"]])
                self.assertEqual(len(fn.call_args.kwargs["library_stream"].files),5)

    def test_unchanged_private_and_published_other_input_wires(self):
        with closing(CONNECT(URI,uri=True)) as db,patch.object(parent,"marked_reader",side_effect=AssertionError("cross-route load")):
            for event in (59769,60953,60988):
                val=db.execute("SELECT b.content_fingerprint FROM builds b JOIN events e USING(build_id) WHERE e.event_id=? AND e.event_type='BUILD_PASS'",(event,)).fetchone()
                self.assertIsNotNone(val)
                self.assertTrue(native.fingerprint_bound(json.loads(val[0]),ROOT))
            from scoped_fixed_fiber_mathlib_r12 import TARGET as fixed
            value=db.execute("SELECT content_fingerprint FROM builds WHERE validated_target=? AND class='B2' ORDER BY build_id DESC LIMIT 1",(fixed,)).fetchone()
            self.assertIsNotNone(value)
            self.assertTrue(native.fingerprint_bound(json.loads(value[0]),ROOT))

    def test_actual_factory_request_and_grant_reject_before_any_token(self):
        with isolated(REG):
            if native._output(ROOT,reader.MODULE).exists():
                with self.assertRaisesRegex(ValueError,"TARGET_ALREADY_PRODUCED"):native.admission(ROOT,TARGET)
                return
            self.assertEqual(len(native.outputs_absent(ROOT,TARGET)),22)
            okay,reason,_,_=native.target_check(ROOT,TARGET);self.assertTrue(okay,reason)
            argv=self.wire["argv"];key,raw=builds.content_fingerprint_for_build(ROOT,"B2",argv,TARGET)
            self.assertEqual(json.loads(raw),self.wire)
            row={"class":"B2","cmd":json.dumps(argv),"content_key":key,"content_fingerprint":raw}
            with closing(CONNECT(":memory:")) as queue,patch.object(builds,"memory_state",return_value="GREEN"),patch.object(builds,"_acquired_lean_resource_receipt",side_effect=AssertionError("token")) as token:
                self.assertIsNone(builds.revalidate_build_job(queue,ROOT,row))
                for ref in [self.a["single_extra_library"]["source"],self.old.REFS["wait"],self.a["single_extra_library"]["current_five_facets"][4]["file"]]:
                    calls=[];real=reader.leaf.bound
                    def reject(root,binding,**kw):
                        if binding==ref:calls.append(1);raise ValueError("changed:"+binding["path"])
                        return real(root,binding,**kw)
                    with self.subTest(path=ref["path"]),patch.object(reader.leaf,"bound",side_effect=reject):
                        n=queue.total_changes
                        with self.assertRaises(builds.BuildFingerprintError):
                            builds.enqueue_build_job(queue,root=ROOT,cls="B2",argv=argv,target=TARGET)
                        count=len(calls);self.assertGreater(count,0)
                        self.assertEqual(builds.revalidate_build_job(queue,ROOT,row),"STALE_INPUT")
                        self.assertGreater(len(calls),count);self.assertEqual(queue.total_changes,n)
                token.assert_not_called()

    def test_irrelevant_four_libraries_and_five_projects_can_drift(self):
        inherited=reader.original(ROOT,self.inputs["parent"]["setup"])["importArts"]
        missing=set(self.witness)-set(inherited)-{reader.LIBRARY}
        self.assertEqual(sum(x.startswith("FinitePGroups.") for x in missing),5)
        self.assertEqual(sum(x.startswith("Mathlib.") for x in missing),4)
        forbidden=set()
        for module in missing:
            forbidden.update(Path(s).resolve() for group in self.witness[module] for s in group)
            origin=ROOT if module.startswith("FinitePGroups.") else ROOT/".lake/packages/mathlib"
            forbidden.add((origin/(module.replace(".","/")+".lean")).resolve())
            forbidden.add((origin/".lake/build/lib/lean"/(module.replace(".","/")+".ilean")).resolve())
        # The carrier itself is an immutable publication. Its mutable present
        # mathematical source/output must not become a second project parent.
        forbidden.add((ROOT/self.s["library_witness"]["source"]["path"]).resolve())
        forbidden.add((ROOT/self.s["library_witness"]["public"]["path"]).resolve())
        read=reader.leaf.file_bytes
        touched=[]
        def changed(root,path,*args,**kw):
            if Path(path).resolve() in forbidden:
                touched.append(str(path))
                raise ValueError("unrelated current original changed")
            return read(root,path,*args,**kw)
        with isolated(REG),patch.object(reader.leaf,"file_bytes",side_effect=changed):
            v=native.trusted_inputs(ROOT,TARGET)
            self.assertEqual(v,self.inputs)
            self.assertEqual(native._material_setup(ROOT,TARGET,v),self.raw)
        self.assertEqual(touched,[])

    def test_genuine_narrow_history_refuses_forged_event_and_sidecars(self):
        narrow=self.s["library_witness"]
        with closing(CONNECT(URI,uri=True)) as db:
            db.row_factory=sqlite3.Row
            pin=parent.DEGREE_READER
            reader.narrow_publication(ROOT,db,narrow,pin)
            original_event=db.execute("SELECT * FROM events WHERE event_id=60988").fetchone()
            altered=dict(original_event,payload=original_event["payload"]+" ")
            class Row:
                def fetchone(self):return altered
            class FakeEvent:
                def execute(self,sql,args=()):
                    if args==(60988,) and "FROM events WHERE event_id=" in sql:return Row()
                    return db.execute(sql,args)
            with self.assertRaisesRegex(ValueError,"NARROW_PASS_EVENT"):
                reader.narrow_publication(ROOT,FakeEvent(),narrow,pin)
            ev=json.loads(original_event["payload"]);m=reader.original(ROOT,narrow["manifest"])
            variants=[(ev["ordinary_module_artifact_observation"]["before"],"artifact_map",{"sha256":"false"},"NARROW_ORIGINAL_MAP"),
                      (narrow["manifest"],"setup_snapshot",{},"NARROW_ORIGINAL_MAP"),
                      (narrow["wait"],"actual_child_exit_code",2,"NARROW_WAIT_GRANT_RESOURCE"),
                      (ev["resource_observation"]["binding"],"owned_descendants_quiescent",False,"NARROW_WAIT_GRANT_RESOURCE"),
                      (ev["scoped_native_publication"],"lock",{},"NARROW_HISTORICAL_PUBLICATION")]
            original=reader.original
            for victim,key,value,reason in variants:
                def corrupt(root,binding):
                    obj=original(root,binding)
                    if binding==victim:obj[key]=value
                    return obj
                with self.subTest(key=key),patch.object(reader,"original",side_effect=corrupt),self.assertRaisesRegex(ValueError,reason):
                    reader.narrow_publication(ROOT,db,narrow,pin)

    def test_foreign_shadow_without_changing_real_checkout(self):
        with TemporaryDirectory() as temp:
            root=Path(temp);path=root/(reader.LIBRARY.replace(".","/")+".lean");path.parent.mkdir(parents=True);path.write_bytes(b"shadow")
            with self.assertRaisesRegex(ValueError,"SHADOW"):self.old.no_shadows(root,self.inputs["package_revisions"],(reader.LIBRARY,))

if __name__=="__main__":
    unittest.main()
