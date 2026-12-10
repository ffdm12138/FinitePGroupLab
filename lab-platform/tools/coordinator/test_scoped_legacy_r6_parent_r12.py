"""Read-only tests for the signed R6 direct-parent profile and actual selections."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import scoped_legacy_r6_parent_r12 as r6
import scoped_parent_setup_r12 as parent
import scoped_leaf_producer_r12 as native


class OriginalR6Tests(unittest.TestCase):
    @classmethod
    def database(cls):
        db=sqlite3.connect((cls.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)
        db.row_factory=sqlite3.Row
        return closing(db)

    @classmethod
    def setUpClass(cls):
        cls.root=Path.cwd().resolve()
        cls.specs=[parent.Subject(k,v[0],v[1],"DerivationInnerH1",r6.PARENT_BUILD) for k,v in r6.CHILDREN.items()]
        cls.tool=parent.leaf.toolchain(cls.root)
        cls.configs={n:parent.leaf.file_bytes(cls.root,cls.root/n)[1] for n in ("lean-toolchain","lake-manifest.json","lakefile.toml")}
        cls.runtime={"toolchain":cls.tool,"configs":cls.configs,"package_revisions":{p["name"]:p["rev"] for p in json.loads((cls.root/"lake-manifest.json").read_bytes())["packages"]}}
        with cls.database() as db:
            cls.b1s=[parent.original_b1(cls.root,db,s) for s in cls.specs]
            cls.entry=r6.parent_input(cls.root,db,cls.specs[0],cls.b1s[0],cls.configs,cls.tool)
        cls.old=r6.bound_json(cls.root,cls.entry["setup"])
        cls.witness=cls.entry["historical_setup_witnesses"][0]
        cls.table=r6.bound_json(cls.root,cls.witness["setup"])

    def test_signed_originals_and_real_three_derived_setups(self):
        self.assertEqual(r6.digest(self.entry),r6.PARENT_DIGEST)
        self.assertEqual(r6.digest(self.runtime),r6.RUNTIME_DIGEST)
        self.assertEqual([b["event"] for b in self.b1s],[60109,60489,60896])
        self.assertEqual(self.entry["old_native"]["pass_event"],54427)
        self.assertFalse(self.entry["old_native"]["original_wait_bound"])
        self.assertIsNone(self.entry["historical_complete_map"])
        self.assertEqual([x["pass_event"] for x in self.entry["historical_setup_witnesses"]],[57981,58022,58096])
        self.assertEqual(self.entry["signed_reuse"]["main_event"],58353)
        for spec,b1 in zip(self.specs,self.b1s):
            item=r6.subject(spec,b1);raw=parent.derive(self.root,spec,self.entry)
            self.assertEqual(parent._source_header(self.root,spec)["sha256"],spec.digest)
            self.assertEqual((len(raw),parent.setup_ref(raw)["sha256"]),item[3:])
            self.assertEqual(len(parent.leaf.strict_json(raw)["importArts"]),3233)

    def test_registry_replaced_revoked_duplicate_or_appended(self):
        raw=(self.root/"docs/registry/base_certificates.jsonl").read_bytes()
        line=next(l for l in raw.splitlines() if r6.ASSET.encode() in l)
        r6.signed_rows(raw+b'\n{"asset_id":"unrelated"}\n')
        for bad in (raw.replace(line,b""),raw+b"\n"+line,raw.replace(r6.ACCEPT_SHA.encode(),b"0"*64),raw+b"\nnull"):
            with self.assertRaises(ValueError):r6.signed_rows(bad)

    def test_selected_table_order_owner_context_path(self):
        keys=list(self.old["importArts"])
        for edit in ("remove","rewrite","own","order","package","owner"):
            t=dict(self.table);t["importArts"]=dict(t["importArts"]);a=t["importArts"]
            if edit=="remove":del a[keys[0]]
            if edit=="rewrite":a[keys[0]]=[["other"]]
            if edit=="own":a[r6.PARENT]=a[keys[0]]
            if edit=="order":a[keys[0]]=a.pop(keys[0])
            if edit=="package":t["package"]="other"
            if edit=="owner":t["name"]=r6.PARENT
            with self.subTest(edit=edit),self.assertRaises(ValueError):
                r6.check_table(self.root,self.old,t,self.witness["module"])

    def test_wrong_child_source_owner_and_parent(self):
        a,b=self.specs[:2]
        for spec,b1 in ((replace(a,name="Other"),self.b1s[0]),(replace(a,digest=b.digest),self.b1s[0]),
                        (replace(a,parent_build=self.witness["build_id"]),self.b1s[0]),(a,self.b1s[1]),
                        (a,dict(self.b1s[0],event=1)),(a,dict(self.b1s[0],original_wait=self.b1s[1]["original_wait"]))):
            with self.assertRaisesRegex(ValueError,"SUBJECT"):r6.subject(spec,b1)
        prepared=parent.setup_ref(parent.derive(self.root,a,self.entry))
        with self.assertRaisesRegex(ValueError,"REGISTERED_SUCCESSOR"):
            r6.bound_result(a,self.b1s[0],self.entry,prepared,self.runtime)

    def test_witness_actor_role_build_runtime(self):
        number,bid,name,h=r6.WITNESSES[0]
        with self.database() as db:
            for i,k,b,actor in [(number,"BUILD_PASS",bid,"MAIN"),(number,"PROGRESS",bid,""),(number,"BUILD_PASS",r6.PARENT_BUILD,""),(58353,"BUILD_PASS",bid,"")]:
                with self.assertRaisesRegex(ValueError,"EVENT_IDENTITY"):r6.event_payload(db,i,k,b,h,actor)
            with self.assertRaisesRegex(ValueError,"WITNESS_ORIGINAL_OUTPUT"):
                r6.historical_witness(self.root,db,self.old,name,bid,number,h,{},self.tool)

    def test_fabricated_old_wait_or_output_refused(self):
        old=os.path.lexists
        for suffix in (".ordinary.wait.json",".module.outputs.json"):
            fake=self.root/(".coord/build_exit/"+r6.PARENT_BUILD+suffix)
            with self.database() as db,patch.object(r6.os.path,"lexists",side_effect=lambda p:Path(p)==fake or old(p)),self.assertRaisesRegex(ValueError,"UNRECORDED_MODERN_RECEIPT"):
                r6.original_run(self.root,db)

    def test_real_signed_parent_file_tamper(self):
        original=r6.leaf.file_bytes
        for name in (r6.ACCEPT,*(self.entry[k]["path"] for k in ("source","olean","archive_olean","setup","archive_setup"))):
            def changed(root,p,*args,**kwargs):
                raw,ref=original(root,p,*args,**kwargs)
                return (raw,dict(ref,sha256="0"*64)) if Path(p)==self.root/name else (raw,ref)
            with self.subTest(name=name),self.database() as db,patch.object(r6.leaf,"file_bytes",side_effect=changed),self.assertRaisesRegex(ValueError,"ORIGINAL_BYTES"):
                r6.parent_input(self.root,db,self.specs[0],self.b1s[0],self.configs,self.tool)

    def test_genuine_request_factory_or_authentic_unregistered_refusal(self):
        import full_build_guard_r12 as guard
        for spec in self.specs:
            with self.database() as db:
                rows=guard.native_registrations(self.root,db,targets={spec.target}).get(spec.target,[])
            if not rows:
                self.assertFalse(native.target_check(self.root,spec.target)[0])
                with self.assertRaisesRegex(ValueError,"UNREGISTERED_TARGET"):parent.resolve(self.root,spec.target)
                continue
            live=parent.resolve(self.root,spec.target)
            self.assertEqual(live,replace(spec,registration=rows[0]["event_id"]))
            self.assertTrue(native.target_check(self.root,live.target)[0])
            key,wire=native.fingerprint(self.root,live.target);payload=json.loads(wire)
            self.assertEqual(key,native.fresh.canonical_hash(payload))
            self.assertTrue(native.fingerprint_bound(payload,self.root))
            inputs=payload["direct_inputs"];self.assertEqual(inputs["parent"],self.entry)
            self.assertFalse(inputs["historical_external_bytes_qualified"])
            self.assertEqual(parent.setup_ref(native._material_setup(self.root,spec.target,inputs)),inputs["derived_setup"])
            for field,key in [("parent","module"),("parent","historical_complete_map"),("derived_setup","sha256"),("b1","original_wait"),("r6_reader","sha256"),("configs","lean-toolchain")]:
                bad=deepcopy(payload);bad["direct_inputs"][field][key]="wrong"
                self.assertFalse(native.fingerprint_bound(bad,self.root))
            bad=deepcopy(payload);bad["direct_inputs"]["historical_external_bytes_qualified"]=True
            self.assertFalse(native.fingerprint_bound(bad,self.root))

    def test_reader_pin_and_scope(self):
        self.assertEqual(parent._r6_parent_reader().PARENT_DIGEST,r6.PARENT_DIGEST)
        with patch.dict(parent.R6_PARENT_READER,{"sha256":"0"*64}),self.assertRaisesRegex(ValueError,"R6_PARENT_READER_BYTES"):
            parent._r6_parent_reader()
        with patch.object(parent,"_r6_parent_reader",side_effect=AssertionError("unrelated dispatch")):
            self.assertFalse(parent._r6_parent_subject(parent.SUBJECTS[0]))
            self.assertEqual(parent.source(self.root,parent.SUBJECTS[0])["sha256"],parent.SUBJECTS[0].digest)
        with patch.object(parent,"trusted_inputs",side_effect=ValueError("withdrawn")),self.assertRaisesRegex(ValueError,"withdrawn"):
            parent.source(self.root,self.specs[0])

    def test_competing_resource_receipt_refused(self):
        import lean_resource_lock
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();p=base/"tools/coordinator/.lean_resource.lock";p.parent.mkdir(parents=True)
            p.write_bytes(b"BUILD:other:B2");s=p.stat()
            receipt=lean_resource_lock.receipt_from_snapshot(p.read_bytes(),(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
            with self.assertRaisesRegex(ValueError,"ORIGINAL_LOCK_IDENTITY"):native.check_lock(base,"new-R6-child",receipt)

if __name__=="__main__":
    unittest.main()
