"""Verify the one registered degree-two leaf and its exact five-library-module extension."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sqlite3
import unittest

import scoped_degree_two_library_parent_r12 as reader
import scoped_leaf_producer_r12 as native
import scoped_parent_setup_r12 as parent


class DegreeTwoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path.cwd().resolve()
        cls.target = reader.MODULE.replace(".", "/") + ".lean"
        with closing(sqlite3.connect((cls.root/".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            cls.spec = parent.resolve(cls.root, cls.target, db)
            cls.b1 = parent.original_b1(cls.root, db, cls.spec)
            cls.paid = parent.paid_parent(cls.root, db, cls.spec)
        cls.replay = reader.original(cls.root, "replay")
        cls.inventory = reader.original(cls.root, "inventory")
        cls.src = cls.inventory["five_modules"]
        cls.inputs = parent.trusted_inputs(cls.root, cls.spec)
        cls.witness = reader.original(cls.root, "witness_setup")["importArts"]

    def test_real_parent_factory_and_materialized_setup(self):
        self.assertEqual(self.spec.registration, 60952)
        self.assertEqual((self.b1["event"], self.paid["event"]["event_id"]), (60884, 59769))
        self.assertEqual(self.inputs["degree_two_library"]["event"], 60736)
        self.assertEqual(self.inputs["parent"]["build_id"], reader.PARENT_BUILD)
        self.assertNotIn("parents", self.inputs)
        setup = native._material_setup(self.root, self.target, self.inputs)
        self.assertEqual((len(setup), native.hashlib.sha256(setup).hexdigest()),
                         (reader.SETUP["bytes"], reader.SETUP["sha256"]))
        table = json.loads(setup)["importArts"]
        self.assertEqual(len(table), 2397)
        self.assertEqual(list(table), sorted(table, reverse=True))
        for name in reader.FRONTIER | set(reader.ADDED):
            self.assertEqual(table[name], self.witness[name])

    def test_registration_required_and_unchanged_old_dispatch(self):
        import full_build_guard_r12 as guard
        with patch.object(guard, "native_registrations", return_value={}):
            with self.assertRaisesRegex(ValueError, "UNREGISTERED_TARGET"):
                parent.resolve(self.root,self.target)
        with patch.object(parent, "degree_reader", side_effect=AssertionError("cross-subject")):
            old = parent.SUBJECTS[0]
            self.assertEqual(parent.source(self.root, old)["sha256"], old.digest)
        with self.assertRaisesRegex(ValueError, "EXACT_REGISTERED_SUBJECT"):
            reader.bound(replace(self.spec, registration=None), self.b1, self.paid, reader.SETUP, self.inputs)

    def test_wrong_b1_actor_witness_parent_and_runtime(self):
        for variant, reason in [("actor","B1_AUTHORITY"),("witness","PAID_PROJECT_PARENT"),("map","PAID_PROJECT_PARENT"),
                                ("pin","LOCKED_RUNTIME"),("current_setup","DERIVED_SETUP")]:
            inputs = deepcopy(self.inputs)
            if variant=="actor": inputs["b1"]["source_owner"]["actor"]="/wrong"
            if variant=="witness": inputs["parent"]["build_id"]=reader.WITNESS
            if variant=="map": inputs["parent"]["historical_complete_map"]["sha256"]="0"*64
            if variant=="pin": inputs["package_revisions"]["mathlib"]="0"*40
            if variant=="current_setup": inputs["derived_setup"]["sha256"]="0"*64
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError,reason):
                reader.bound(self.spec,inputs["b1"],inputs["parent"],inputs["derived_setup"],inputs)

    def test_invented_missing_swapped_historical_members(self):
        for variant in ("drop", "extra", "swap", "offset", "value", "module"):
            altered=deepcopy(self.replay); rows=altered["ordered_members"]
            if variant=="drop": rows.pop()
            if variant=="extra": rows.append(rows[0])
            if variant=="swap": rows[0],rows[1]=rows[1],rows[0]
            if variant=="offset": rows[0]["zero_based_offset"]+=1
            if variant=="value": rows[0]["canonical_record_hex"]="00"
            if variant=="module": rows[0]["module"]=reader.PARENT
            with self.subTest(variant=variant),self.assertRaisesRegex(ValueError,"ORDERED_ORIGINAL_POSITIONS"):
                reader.check_positions(self.root,self.witness,self.src,altered)

    def test_25_current_records_and_epoch_boundary(self):
        rows=self.replay["ordered_members"]
        for variant in ("ok","drop","swap","extra","digest","runtime","core"):
            v=reader.FacetStream(self.root)
            data=deepcopy(rows)
            if variant=="drop": data.pop()
            if variant=="swap": data[1],data[0]=data[0],data[1]
            if variant=="extra": data.append(data[0])
            if variant=="digest": data[0]["canonical_record_hex"]="00"
            def check():
                v.update(reader.PARENT,b"other component",1)
                for x in data:
                    v.update(x["module"],bytes.fromhex(x["canonical_record_hex"]),x["file"]["bytes"])
                v.verify(12591 if variant=="core" else 12592,8 if variant=="runtime" else 9)
            with self.subTest(variant=variant):
                if variant=="ok": check()
                else:
                    with self.assertRaisesRegex(ValueError,"RUNTIME|FACET"): check()

    def test_changed_source_facet_shadow_and_locked_revision(self):
        amendments=self.inputs["package_revisions"]
        with self.assertRaisesRegex(ValueError,"MATHLIB_REVISION"):
            reader.selected_sources(self.root,dict(amendments,mathlib="wrong"),self.witness)
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/(reader.LIBRARY.replace(".","/")+".lean")).parent.mkdir(parents=True)
            (root/(reader.LIBRARY.replace(".","/")+".lean")).write_bytes(b"shadow")
            with self.assertRaisesRegex(ValueError,"SHADOW"):
                reader.no_shadows(root,amendments,reader.ADDED)
        read=reader.leaf.bound
        entry=self.src[reader.LIBRARY]
        for item in [entry["source"],entry["current_hashes_for_the_five_selected_binary_paths"][3]]:
            def changed(root,binding,**kw):
                if binding==item:raise ValueError("targeted original changed: "+binding["path"])
                return read(root,binding,**kw)
            with self.subTest(path=item["path"]),patch.object(reader.leaf,"bound",side_effect=changed),self.assertRaisesRegex(ValueError,"targeted original changed"):
                reader.selected_sources(self.root,amendments,self.witness)

    def test_corrupt_membership_wait_full_parent_and_origin(self):
        real=reader.original
        changes=[("wait","original_exit_code",2,"REPLAY_WAIT"),("replay","before_after_map",{},"WITNESS_MAPS"),
                 ("replay","original_parent",{},"WITNESS_MAPS"),("replay","event",59769,"WITNESS_EVENT"),
                 ("replay","producer","0"*64,"WITNESS_EXECUTABLE")]
        with closing(sqlite3.connect((self.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
            db.row_factory=sqlite3.Row
            for key,field,value,why in changes:
                def changed(root,name):
                    item=real(root,name)
                    if key==name:item[field]=value
                    return item
                with self.subTest(why=why),patch.object(reader,"original",side_effect=changed),self.assertRaisesRegex(ValueError,why):
                    reader.check_replay(self.root,db)

    def test_fingerprint_mutation_and_actual_map_dispatch(self):
        wire={"class":"B2","target":self.target,"argv":[native.TAG,self.target],"direct_inputs":self.inputs}
        self.assertTrue(native.fingerprint_bound(wire,self.root))
        for field,sub in [("degree_two_reader","sha256"),("degree_two_library","witness_build"),
                          ("derived_setup","sha256"),("parent","historical_complete_map"),("b1","source_owner")]:
            bad=deepcopy(wire);bad["direct_inputs"][field][sub]="altered"
            with self.subTest(field=field):
                self.assertFalse(native.fingerprint_bound(bad,self.root))
        with patch.object(native,"artifact_map_digest",return_value={"checked_dispatch":True}) as fn:
            snap={"path":"unused-test"}
            native._current_map(self.root,self.target,self.inputs,snap,self.root)
            args,kw=fn.call_args
            self.assertEqual(kw["parents"],[self.paid])
            self.assertIsNone(kw.get("parent"))
            self.assertEqual(kw["library_stream"].rows,self.replay["ordered_members"])

    def test_real_registration_fingerprint_and_pre_token_refusal(self):
        import builds
        argv = [native.TAG, self.target]
        if native._output(self.root, reader.MODULE).exists():
            with self.assertRaisesRegex(ValueError, "TARGET_ALREADY_PRODUCED"):
                native.fingerprint(self.root, self.target)
            return
        key, wire = builds.content_fingerprint_for_build(self.root,"B2",argv,self.target)
        self.assertTrue(native.fingerprint_bound(json.loads(wire),self.root))
        job={"class":"B2","cmd":json.dumps(argv),"content_key":key,"content_fingerprint":wire}
        real=reader.leaf.bound
        variants=[self.src[reader.LIBRARY]["source"],reader.REFS["wait"]]
        with closing(sqlite3.connect(":memory:")) as queue,patch.object(builds,"memory_state",return_value="GREEN"),patch.object(builds,"_acquired_lean_resource_receipt",side_effect=AssertionError("TOKEN")) as acquire:
            self.assertIsNone(builds.revalidate_build_job(queue,self.root,job))
            for item in variants:
                calls=[]
                def altered(root,binding,**kw):
                    if binding==item:
                        calls.append(binding)
                        raise ValueError("changed:"+binding["path"])
                    return real(root,binding,**kw)
                with self.subTest(path=item["path"]),patch.object(reader.leaf,"bound",side_effect=altered):
                    n=queue.total_changes
                    with self.assertRaises(builds.BuildFingerprintError):
                        builds.enqueue_build_job(queue,root=self.root,cls="B2",argv=argv,target=self.target)
                    first=len(calls)
                    self.assertGreater(first,0)
                    self.assertEqual(builds.revalidate_build_job(queue,self.root,job),"STALE_INPUT")
                    self.assertGreater(len(calls),first)
                    self.assertEqual(queue.total_changes,n)
            acquire.assert_not_called()

    def test_existing_three_actual_registered_fingerprints_and_wrong_owner(self):
        with closing(sqlite3.connect((self.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
            db.row_factory=sqlite3.Row
            for old in ("B-20261119T173300Z-d42191e2","B-20261120T014730Z-ab62e2a2","B-20261120T225135Z-0e740f73"):
                value=db.execute("SELECT content_fingerprint FROM builds WHERE build_id=? AND state='DONE'",(old,)).fetchone()
                with self.subTest(old=old),patch.object(parent,"degree_reader",side_effect=AssertionError("other dispatch")):
                    self.assertTrue(native.fingerprint_bound(json.loads(value[0]),self.root))
            row=db.execute("SELECT * FROM builds WHERE build_id=?",(reader.B1,)).fetchone()
            with self.assertRaisesRegex(ValueError,"DISTINCT_AUTHENTICATED_SUCCESSOR"):
                native.grant_owner(self.root,db,row,direct_output=True,prospective=True,module=reader.MODULE)

    def test_real_singular_projection_and_wrong_new_map_schema(self):
        actual=json.loads(native._material_setup(self.root,self.target,self.inputs))["importArts"]
        part=parent.checked_union().ParentMap(self.root,self.paid,actual)
        self.assertEqual(len(part.keys),2391)
        self.assertTrue(reader.FRONTIER.issubset(part.keys))
        self.assertTrue(set(reader.ADDED).isdisjoint(part.keys))
        self.assertNotIn(reader.PARENT,part.keys)
        with self.assertRaisesRegex(ValueError,"NATIVE_PARENT_BYTES_CHANGED"):
            part.verify(12592,9)
        bad=deepcopy(self.inputs);bad["schema"]=parent.UNION_SCHEMA
        with patch.object(native,"artifact_map_digest",side_effect=AssertionError("wrong schema")):
            with self.assertRaisesRegex(ValueError,"DEGREE_TWO_INPUT_SCOPE"):
                native._current_map(self.root,self.target,bad,{"path":"unchecked"},self.root)
        bad=deepcopy(self.inputs);bad["parent"]["historical_complete_map"]["sha256"]="0"*64
        with patch.object(native,"artifact_map_digest",side_effect=AssertionError("wrong parent")):
            with self.assertRaisesRegex(ValueError,"PAID_PROJECT_PARENT"):
                native._current_map(self.root,self.target,bad,{"path":"unchecked"},self.root)

if __name__=="__main__":
    unittest.main()
