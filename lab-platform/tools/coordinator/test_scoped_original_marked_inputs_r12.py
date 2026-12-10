"""Exercise the two bounded native inputs and their original evidence on the current project."""
from contextlib import closing
import copy
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import scoped_parent_setup_r12 as router
import scoped_leaf_producer_r12 as native
import theorem_tree_leaf as leaf

ROOT = next(p for p in (Path.cwd().resolve(), *Path(__file__).resolve().parents)
            if (p / ".coord/state.sqlite").is_file() and (p / "tools/coordinator").is_dir())


def connection():
    db = sqlite3.connect((ROOT / ".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


class OriginalMarkedInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = router.original_marked_reader()
        rd = cls.reader
        cls.cal = rd.obj(ROOT, rd.CALIBRATION)
        cls.scope = rd.obj(ROOT, rd.SCOPE)
        cls.graph = rd.obj(ROOT, rd.GRAPH)
        cls.specs = {}
        cls.inputs = {}
        for name, src in ((rd.POWER,cls.scope["evidence"][0]),(rd.LOWER,cls.scope["evidence"][5])):
            spec=router.resolve(ROOT,src["path"])
            expected_event=61677 if name==rd.POWER else 61678
            if spec.registration!=expected_event:
                raise AssertionError("unexpected original registration")
            inputs=router.trusted_inputs(ROOT,spec)
            cls.specs[name]=spec
            cls.inputs[name]=inputs

    def bound(self,name,inputs):
        spec=self.specs[name]
        payload={"class":"B2","target":spec.target,"argv":[native.TAG,spec.target],"direct_inputs":inputs}
        return router.fingerprint_bound(payload,spec,ROOT)

    def test_actual_setup_bytes_and_inputs(self):
        rd=self.reader
        for name in (rd.POWER,rd.LOWER):
            spec=self.specs[name]; inputs=self.inputs[name]
            self.assertTrue(self.bound(name,inputs))
            with patch.object(native,"_derived",return_value=spec):
                raw=native._material_setup(ROOT,spec.target,inputs)
            actual=leaf.strict_json(raw)["importArts"]
            self.assertEqual(len(actual),self.cal[name]["map_keys"])
            self.assertEqual(list(actual),sorted(actual,reverse=True))
            self.assertEqual(inputs["derived_setup"],rd.prepared(name,self.cal))
        l=self.inputs[rd.LOWER]["parents"][2]
        self.assertEqual(l["pass_event"],54503)
        self.assertNotIn("original_wait",l)
        self.assertNotIn("setup",l)
        self.assertEqual(l["later_paid_selection"],self.scope["old_ordinary_parent"]["later_selection"])

    def test_current_map_uses_both_modern_histories_and_named_facets(self):
        import native_artifact_map as maps
        rd=self.reader
        for name in (rd.POWER,rd.LOWER):
            spec=self.specs[name]; inputs=self.inputs[name]
            def spy(scope,root,path,pinned,*,reference,parents,library_stream):
                self.assertEqual(parents,self.cal[name]["modern_parents"])
                expected=({k:v["facets"] for k,v in self.graph["rows"].items()} if name==rd.POWER
                          else {rd.OLD:[self.scope["old_ordinary_parent"]["current_product"]]})
                self.assertEqual(library_stream.rows,expected)
                return "actual-dispatch"
            with patch.object(maps,"_derived",return_value=spec),patch.object(maps,"artifact_map_digest",side_effect=spy):
                self.assertEqual(maps.current_map(maps.R12,ROOT,spec.target,inputs,{"path":"unused"},None),"actual-dispatch")

    def test_no_extra_imports_and_exact_import_order(self):
        for name,spec in self.specs.items():
            actual=(ROOT/spec.target).read_text(encoding="utf-8-sig")
            lines=actual.splitlines(keepends=True)
            swapped="".join([lines[1],lines[0],*lines[2:]])
            reader=leaf.file_bytes
            for mutation in ("import Mathlib\n"+actual,swapped):
                def only_target(root,path,**options):
                    if Path(path)==ROOT/spec.target:
                        return mutation.encode(),{"bytes":len(mutation.encode()),"sha256":spec.digest}
                    return reader(root,path,**options)
                with self.subTest(name=name),patch.object(leaf,"file_bytes",side_effect=only_target):
                    with self.assertRaises(ValueError):
                        router._source_header(ROOT,spec)

    def test_fingerprint_rejects_changed_provenance(self):
        rd=self.reader
        paths=[("schema",),("source_sha256",),("b1","event"),("b1","original_wait","sha256"),
               ("derived_setup","sha256"),("admitted_evidence","authority","sha256"),
               ("original_marked_reader","sha256"),("configs","lean-toolchain","sha256")]
        for name,original in self.inputs.items():
            local=paths+([("parent","event","event_id"),("parent","olean","sha256")]
                         if name==rd.POWER else [("parents",0,"event","event_id"),("parents",1,"historical_complete_map","sha256"),
                                              ("parents",2,"pass_event"),("parents",2,"historical_complete_map"),
                                              ("parents",2,"later_paid_selection","sha256"),("parents",2,"signed_acceptance","asset_id")])
            for keys in local:
                with self.subTest(name=name,keys=keys):
                    changed=copy.deepcopy(original); cursor=changed
                    for key in keys[:-1]:cursor=cursor[key]
                    cursor[keys[-1]]="altered"
                    self.assertFalse(self.bound(name,changed))
            extra=copy.deepcopy(original);extra["unregistered_parent"]={}
            self.assertFalse(self.bound(name,extra))

    def test_old_packet_not_interchangeable_with_modern_wait(self):
        rd=self.reader; altered=copy.deepcopy(self.inputs[rd.LOWER])
        altered["parents"][2]["original_wait"]={"path":".coord/build_exit/"+rd.OLD_BUILD+".ordinary.wait.json"}
        self.assertFalse(self.bound(rd.LOWER,altered))
        with closing(connection()) as db:
            actual=rd.checked_legacy(ROOT,db,self.cal,self.scope)
            self.assertEqual(actual,self.inputs[rd.LOWER]["parents"][2])
            import os
            original=os.path.lexists
            def fake(path):
                return True if str(path).endswith(rd.OLD_BUILD+".ordinary.wait.json") else original(path)
            with patch("os.path.lexists",side_effect=fake),self.assertRaisesRegex(ValueError,"UNRECORDED_MODERN"):
                rd.checked_legacy(ROOT,db,self.cal,self.scope)

    def test_revocation_and_changed_runner_timeline_denied(self):
        rd=self.reader; original=leaf.file_bytes
        with closing(connection()) as db:
            def without_certificate(root,path,**options):
                raw,ref=original(root,path,**options)
                if Path(path).name=="base_certificates.jsonl":
                    raw=b"\n".join(l for l in raw.splitlines() if b"R12-P02-SELF-UPPER-RESTRICTION" not in l)
                return raw,ref
            with patch.object(leaf,"file_bytes",side_effect=without_certificate),self.assertRaisesRegex(ValueError,"ACTIVE_SIGNED"):
                rd.checked_legacy(ROOT,db,self.cal,self.scope)
            altered=copy.deepcopy(self.cal);altered["old"]["row_fields"]["started_at"]="2040-01-01T00:00:00Z"
            with self.assertRaisesRegex(ValueError,"HISTORICAL_REQUEST"):
                rd.checked_legacy(ROOT,db,altered,self.scope)

    def test_selected_bytes_verified_during_the_map(self):
        rd=self.reader
        row=self.graph["rows"][rd.LIBRARY]["facets"][0]
        s=rd.SelectedStream({rd.LIBRARY:[row]})
        record=leaf.canonical([rd.LIBRARY,row])
        with self.assertRaisesRegex(ValueError,"INCOMPLETE"):s.verify(12592,9)
        with self.assertRaisesRegex(ValueError,"MAP_FACET"):s.update(rd.LIBRARY,record+b"x",row["bytes"])
        s.update(rd.LIBRARY,record,row["bytes"]);s.verify(12592,9)
        with self.assertRaisesRegex(ValueError,"EXTRA_FACET"):s.update(rd.LIBRARY,record,row["bytes"])
        with self.assertRaisesRegex(ValueError,"INCOMPLETE"):s.verify(12591,9)

    def test_wrong_subject_and_legacy_mapping_are_denied(self):
        rd=self.reader
        for name,spec in self.specs.items():
            altered=replace(spec,digest="0"*64)
            with self.assertRaisesRegex(ValueError,"SOURCE_AND_B1"):
                rd.subject(altered,self.cal,self.scope)
        spec=self.specs[rd.LOWER];ins=copy.deepcopy(self.inputs[rd.LOWER])
        ins["parents"][0],ins["parents"][1]=ins["parents"][1],ins["parents"][0]
        self.assertFalse(self.bound(rd.LOWER,ins))
        old_obj=rd.obj
        def wrong_selection(root,ref):
            actual=old_obj(root,ref)
            if ref==self.scope["old_ordinary_parent"]["later_selection"]:
                actual["importArts"].pop(rd.OLD)
            return actual
        with patch.object(rd,"obj",side_effect=wrong_selection),self.assertRaisesRegex(ValueError,"TWO_PAID_SELECTIONS"):
            rd.setup(ROOT,spec,self.inputs[rd.LOWER])

if __name__=="__main__":
    unittest.main()
