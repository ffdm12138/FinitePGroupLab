"""Real signed M1 evidence and adversarial controls for its two exact consumers."""
import copy
import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import scoped_parent_setup_r12 as parent
import scoped_legacy_m1_parent_r12 as legacy
import scoped_leaf_producer_r12 as native
import theorem_tree_leaf as leaf

class LegacyParentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path.cwd().resolve()
        if not (cls.root/legacy.CERTIFICATE["path"]).is_file():
            raise unittest.SkipTest("requires the signed M1 evidence directory")
        cls.configs={n:leaf.file_bytes(cls.root,cls.root/n)[1] for n in ("lean-toolchain","lake-manifest.json","lakefile.toml")}
        cls.tool=leaf.toolchain(cls.root)
        cls.revs={p["name"]:p["rev"] for p in json.loads((cls.root/"lake-manifest.json").read_bytes())["packages"]}
        cls.signed_paths={(cls.root/".coord/build_exit"/(legacy.OLD_BUILD+ext)):False for ext in
                          (".module.before.json",".module.source.lean",".module.setup.json",".module.outputs.json")}
        cls.rows={}
        uri=(cls.root/".coord/state.sqlite").as_uri()+"?mode=ro"
        with closing(sqlite3.connect(uri,uri=True)) as db:
            db.row_factory=sqlite3.Row
            for module,(digest,bid,_) in legacy.ELIGIBLE.items():
                spec=parent.Subject(module.rsplit(".",1)[-1],digest,bid,"PGroupM1Subgroup",legacy.OLD_BUILD)
                b1=parent.original_b1(cls.root,db,spec)
                entry=native._legacy_m1_parent_input(cls.root,db,spec,b1,cls.configs,cls.tool)
                setup=parent.setup_ref(parent.derive(cls.root,spec,entry))
                cls.rows[module]=(spec,b1,entry,setup)

    def test_two_original_b1s_and_separate_real_outputs(self):
        seen=set()
        for spec,b1,entry,prepared in self.rows.values():
            legacy.bound_result(spec,b1,entry,prepared)
            legacy.bound_runtime({"configs":self.configs,"toolchain":self.tool,"package_revisions":self.revs})
            self.assertEqual(entry["signed_reuse"]["parent_import_module_count"],2390)
            self.assertIsNone(entry["historical_complete_map"])
            self.assertFalse(entry["old_native"]["fresh_original_wait_bound"])
            self.assertNotIn("original_wait",entry)
            self.assertNotIn("output",entry)
            self.assertEqual(len(json.loads(parent.derive(self.root,spec,entry))["importArts"]),2391)
            seen.add(prepared["sha256"])
        self.assertEqual(len(seen),2)

    def test_unchanged_legacy_sidecars(self):
        self.assertEqual({p:p.exists() for p in self.signed_paths},self.signed_paths)

    def test_no_registration_cannot_get_authority(self):
        for spec,_,_,_ in self.rows.values():
            with self.assertRaisesRegex(ValueError,"LEGACY_M1_REGISTRATION"):
                parent.trusted_inputs(self.root,spec)

    def test_reject_b1_replacement(self):
        spec,b1,entry,setup=next(iter(self.rows.values()))
        for field,value in {"build_id":legacy.CHILD_BUILD,"event":59576,"original_wait":{},"source_owner":{}}.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                legacy.bound_result(spec,{**b1,field:value},entry,setup)
        for field in ("actor","generation","outbox","grant_event","attempt","task_id","run_id"):
            b=copy.deepcopy(b1);b["source_owner"][field]="changed"
            with self.subTest(owner=field), self.assertRaises(ValueError):
                legacy.bound_result(spec,b,entry,setup)

    def test_exact_subject_no_unrelated_module_or_retry(self):
        spec,b1,entry,setup=next(iter(self.rows.values()))
        for k,v in {"name":"PGroupM1KernelCyclic","digest":"0"*64,"b1":"B-20261119T230223Z-a231ed01",
                    "parent":"PGroupH1Cokernel","parent_build":legacy.CHILD_BUILD}.items():
            bad=replace(spec,**{k:v})
            with self.subTest(field=k), self.assertRaises(ValueError):
                legacy.bound_result(bad,b1,entry,setup)
            self.assertFalse(parent._qualified_legacy_m1(bad))

    def test_legacy_role_and_signed_rows_reject_mutation(self):
        spec,b1,entry,setup=next(iter(self.rows.values()))
        for k in entry:
            with self.subTest(field=k), self.assertRaises(ValueError):
                legacy.bound_result(spec,b1,{**entry,k:None if entry[k] is not None else {}},setup)
        for k in entry["signed_reuse"]:
            bad=copy.deepcopy(entry);bad["signed_reuse"][k]=None
            with self.subTest(signed=k), self.assertRaises(ValueError):
                legacy.bound_parent(bad)
        for k in ("events_sha256","files","original_request_sha256","fresh_original_wait_bound"):
            bad=copy.deepcopy(entry);bad["old_native"][k]=None
            with self.subTest(original=k), self.assertRaises(ValueError):
                legacy.bound_parent(bad)
        for extra in ("original_wait","output","before"):
            with self.subTest(forged=extra), self.assertRaises(ValueError):
                legacy.bound_parent({**entry,extra:entry["signed_reuse"]["consumer_wait"]})

    def test_reject_each_wrong_derived_subject(self):
        rows=list(self.rows.values())
        for n,(spec,b1,entry,setup) in enumerate(rows):
            for bad in [rows[1-n][3],{**setup,"bytes":0},{**setup,"sha256":"f"*64},
                        {**setup,"derivation":"DETACHED_ARCHIVE_CURRENT"}]:
                with self.subTest(module=spec.module,bad=bad), self.assertRaises(ValueError):
                    legacy.bound_result(spec,b1,entry,bad)

    def test_retains_live_runtime_and_package_vector(self):
        raw={"configs":self.configs,"toolchain":self.tool,"package_revisions":self.revs}
        for name in raw:
            val=copy.deepcopy(raw);val[name].pop(next(iter(val[name])))
            with self.subTest(name=name), self.assertRaises(ValueError):
                legacy.bound_runtime(val)

    def test_registry_omission_duplicate_or_replaced_certificate(self):
        real=(self.root/"docs/registry/base_certificates.jsonl").read_bytes()
        row=legacy.selected_row(real); body=json.dumps(row).encode()
        for data in (b"",body+b"\n"+body,body.replace(legacy.CERTIFICATE["sha256"].encode(),b"0"*64)):
            with self.subTest(case=len(data)), self.assertRaises(ValueError):
                legacy.selected_row(data)

    def test_original_tables_reject_loss_swap_extra_and_relocation(self):
        cur=json.loads((self.root/legacy.CURRENT_SETUP).read_bytes())
        arch=json.loads((self.root/legacy.ARCHIVE_SETUP).read_bytes())
        spec,b1,entry,setup=next(iter(self.rows.values()))
        env=json.loads((self.root/entry["signed_reuse"]["signed_environment"]["path"]).read_bytes())
        loc={r["module"]:r for r in env["environment"]["lineage"]["local_artifact_reuse"] if r["part"]=="olean"}
        kid=json.loads((self.root/entry["signed_reuse"]["consumer_setup"]["path"]).read_bytes())
        key=next(iter(cur["importArts"]));outer=next(iter(legacy.RELOCATIONS))
        def copied(t):return {**t,"importArts":t["importArts"].copy()}
        def wrong(candidate,original,child,local=loc):
            with self.assertRaises((ValueError,KeyError)):
                legacy.check_tables(self.root,candidate,original,child,local)
        c=copied(cur);del c["importArts"][key];wrong(c,arch,kid)
        c=copied(cur);c["importArts"]["extra"]=[["other"]];wrong(c,arch,kid)
        c=copied(cur);c["importArts"]=dict(reversed(list(c["importArts"].items())));wrong(c,arch,kid)
        c=copied(arch);c["importArts"][outer]=cur["importArts"][outer];wrong(cur,c,kid)
        c=copied(kid);c["importArts"][key]=[["other"]];wrong(cur,arch,c)
        c=copied(kid);c["importArts"].pop(legacy.PARENT);wrong(cur,arch,c)
        c=copied(kid);v=c["importArts"].pop(key);c["importArts"][key]=v;wrong(cur,arch,c)
        c=copied(kid);c["name"]=legacy.PARENT;wrong(cur,arch,c)
        f=copy.deepcopy(loc);f[outer]["historical"]["sha256"]="0"*64;wrong(cur,arch,kid,f)

    def test_public_fingerprint_and_full_reader_after_isolated_registration_gate(self):
        # The real authorization is not installed by this test. Model only that
        # narrow gate and keep both B1 rights, the parent and every file read real.
        for spec,b1,entry,setup in self.rows.values():
            qualified=replace(spec,registration=1)
            with patch.object(parent,"resolve",return_value=qualified) as gate:
                data=parent.trusted_inputs(self.root,qualified)
            gate.assert_called_once()
            self.assertEqual(data["parent"],entry)
            self.assertEqual(data["b1"],b1)
            payload={"class":"B2","target":spec.target,"argv":["SCOPED_NATIVE_LEAF_V1",spec.target],
                     "direct_inputs":data}
            self.assertTrue(parent.fingerprint_bound(payload,qualified))
            variants=[("schema","DERIVED_NATIVE_LEAF_INPUTS_V1"),("legacy_reader",{}),
                      ("historical_external_bytes_qualified", True),("derived_setup",{}),
                      ("parent",{"module":legacy.CHILD}),("source_sha256","0"*64),
                      ("configs",{}),("toolchain",{}),("package_revisions",{"f":"0"*40})]
            for k,v in variants:
                with self.subTest(module=spec.module,field=k):
                    bad={**payload,"direct_inputs":{**data,k:v}}
                    self.assertFalse(parent.fingerprint_bound(bad,qualified))
            self.assertFalse(parent.fingerprint_bound(payload,spec))
            with patch.object(parent,"resolve",return_value=spec), self.assertRaisesRegex(ValueError,"LEGACY_M1_REGISTRATION"):
                parent.trusted_inputs(self.root,qualified)

    def test_factory_denies_invalid_evidence_before_enqueue_and_before_token(self):
        # Placeholder Main admission is private test data. No database row, lock,
        # build process or production registration is created by this exercise.
        import builds
        import full_build_guard_r12 as guard
        import scoped_leaf_producer_r12 as native
        spec,b1,entry,_=next(iter(self.rows.values()))
        spec=replace(spec,registration=1)
        fake={"event_id":1,"ts":"2026-11-19T23:17:44Z","data":{
            "kind":guard.NATIVE_REGISTRATION_KIND,"module":spec.module,"source_sha256":spec.digest,
            "b1":spec.b1,"parent_build":legacy.OLD_BUILD}}
        original_picker=guard.native_registrations
        def select(root,conn=None,targets=None):
            if targets=={spec.target}:return {spec.target:[fake]}
            return original_picker(root,conn,targets)
        realfile=leaf.file_bytes
        raw_paths=entry["signed_reuse"]
        alterations={
            "certificate withdrawn":("docs/registry/base_certificates.jsonl","withdraw"),
            "certificate replaced":("docs/registry/base_certificates.jsonl","replace"),
            "R11 signed environment":(raw_paths["signed_environment"]["path"],"hash"),
            "paid child original setup":(raw_paths["consumer_setup"]["path"],"hash"),
            "original B2 stdout":(entry["old_native"]["files"]["stdout"]["path"],"hash"),
            "current legacy setup":(entry["setup"]["path"],"hash"),
            "old relocated dependency":(legacy.ARCHIVE_ROOT+"/lib/lean/FinitePGroups/FrontierR4/PGroupH1Cokernel.olean","hash"),
            "B1 real source owner":(None,"owner")}
        # This test was first run before these outputs existed. On a live
        # published project first check the occupied target, then use its
        # authenticated original before-receipt for this admission fixture.
        bid = dict(parent._M1_SIBLINGS)[spec.module]
        with closing(sqlite3.connect((self.root/".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)) as live:
            live.row_factory = sqlite3.Row
            row = live.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
            original = native.recorded_native_publication(
                self.root, live, row, spec.module,
                {"build_id":bid, "output":leaf.file_bytes(self.root,self.root/".coord/build_exit"/(bid+".module.outputs.json"))[1]})
        observed = original["before"]["absent"]
        expected = {key:path.relative_to(self.root).as_posix() for key,path in
                    leaf.paths(self.root,"CHECK",spec.module)[1].items()}
        self.assertEqual(observed,expected)
        self.assertEqual(len(observed),22)
        self.assertTrue((self.root/observed["olean"]).is_file())
        with self.assertRaisesRegex(ValueError,"TARGET_ALREADY_PRODUCED:olean"):
            native.admission(self.root,spec.target)
        def original_admission(base,target):
            self.assertEqual((base,target),(self.root,spec.target))
            self.assertEqual(guard.intent_reason(base,native.KIND,target),"")
        real_b1=parent.original_b1
        reg_raw=(self.root/"docs/registry/base_certificates.jsonl").read_bytes()
        with (closing(sqlite3.connect(":memory:")) as scratch,
              patch.object(guard,"native_registrations",side_effect=select),
              patch.object(native,"admission",side_effect=original_admission),
              patch.object(builds,"memory_state",return_value="GREEN"),
              patch.object(builds,"_acquired_lean_resource_receipt",side_effect=AssertionError("TOKEN_ACQUIRED")) as acquire):
            argv=[native.TAG,spec.target]
            key,fp=builds.content_fingerprint_for_build(self.root,"B2",argv,spec.target)
            job={"class":"B2","cmd":json.dumps(argv),"content_fingerprint":fp,"content_key":key}
            self.assertIsNone(builds.revalidate_build_job(scratch,self.root,job))
            for label,(relative,mode) in alterations.items():
                hits=[]
                def files(base,path,*args,**kwargs):
                    raw,ref=realfile(base,path,*args,**kwargs)
                    if relative is None or path.resolve()!=self.root/relative:return raw,ref
                    hits.append(label)
                    if mode=="withdraw":new=b"\n".join(x for x in reg_raw.splitlines() if legacy.ASSET.encode() not in x)
                    elif mode=="replace":new=reg_raw.replace(legacy.CERTIFICATE["sha256"].encode(),b"0"*64)
                    else:new=b"test mutation"
                    return (new if raw is not None else raw),dict(ref,bytes=len(new),sha256=hashlib.sha256(new).hexdigest())
                def modified(*args):
                    v=real_b1(*args)
                    if mode=="owner":
                        hits.append(label);v=copy.deepcopy(v);v["source_owner"]["outbox"]="test mutation"
                    return v
                with (self.subTest(reason=label),patch.object(leaf,"file_bytes",side_effect=files),
                      patch.object(parent,"original_b1",side_effect=modified)):
                    changes=scratch.total_changes
                    with self.assertRaises(builds.BuildFingerprintError):
                        builds.enqueue_build_job(scratch,root=self.root,cls="B2",argv=argv,target=spec.target)
                    self.assertEqual(builds.revalidate_build_job(scratch,self.root,job),"STALE_INPUT")
                    self.assertTrue(hits)
                    self.assertEqual(scratch.total_changes,changes)
            acquire.assert_not_called()

    def test_old_fingerprint_dispatch_never_loads_new_adapter(self):
        spec=parent.SUBJECTS[0]
        with patch.object(parent,"_legacy_m1_reader",side_effect=AssertionError("unexpected legacy import")):
            self.assertFalse(parent._qualified_legacy_m1(spec))
            self.assertFalse(parent.fingerprint_bound({"direct_inputs":{}},spec))
            if spec.target in parent.BY_TARGET:
                self.assertEqual(parent.resolve(self.root,spec.target),spec)



class TwoPaidSiblingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import full_build_guard_r12 as guard
        cls.root = Path.cwd().resolve()
        if not (cls.root / legacy.CERTIFICATE["path"]).is_file():
            raise unittest.SkipTest("requires the signed M1 evidence directory")
        cls.specs = []
        cls.inputs = []
        for name, values in parent._M1_SIBLING_SUBJECTS.items():
            digest, bid = values[:2]
            spec = parent.Subject(name, digest, bid, "PGroupM1Subgroup", legacy.OLD_BUILD)
            cls.specs.append(replace(spec, registration=990000 + len(cls.specs)))
        actual = guard.native_registrations

        def registrations(root, conn=None, targets=None):
            for spec in cls.specs:
                if targets == {spec.target}:
                    return {spec.target: [{
                        "event_id": spec.registration, "ts": "2026-11-20T01:15:00Z",
                        "data": {"kind": guard.NATIVE_REGISTRATION_KIND, "module": spec.module,
                                 "source_sha256": spec.digest, "b1": spec.b1, "parent_build": spec.parent_build}
                    }]}
            return actual(root, conn, targets)
        cls.register = staticmethod(lambda: patch.object(guard, "native_registrations", side_effect=registrations))
        # Only the not-yet-issued successor registration is modelled. All old
        # and new B1s, both sibling native publications and signed inputs are real.
        with cls.register():
            for spec in cls.specs:
                cls.inputs.append(parent.trusted_inputs(cls.root, spec))

    @staticmethod
    def payload(spec, data):
        return {"class": "B2", "target": spec.target, "argv": ["SCOPED_NATIVE_LEAF_V1", spec.target],
                "direct_inputs": data}

    def test_both_paid_sources_share_two_real_sibling_observations(self):
        self.assertNotEqual(self.inputs[0]["b1"], self.inputs[1]["b1"])
        self.assertNotEqual(self.inputs[0]["derived_setup"], self.inputs[1]["derived_setup"])
        for spec, data in zip(self.specs, self.inputs):
            self.assertTrue(parent.fingerprint_bound(self.payload(spec, data), spec))
            self.assertIsNone(data["parent"]["historical_complete_map"])
            self.assertFalse(data["historical_external_bytes_qualified"])
            self.assertEqual(data["parent"]["sibling_complete_map"]["files"], 24540)
            self.assertEqual(data["parent"]["sibling_complete_map"]["bytes"], 4397586344)
            self.assertEqual([p["event"]["event_id"] for p in data["siblings"]], [59658, 59666])
            self.assertEqual(data["derived_setup"], parent.setup_ref(parent.derive(self.root, spec, data["parent"])))

    def test_unregistered_or_different_source_cannot_select_siblings(self):
        for spec in self.specs:
            with self.assertRaisesRegex(ValueError, "M1_SIBLING_REGISTRATION"):
                parent.trusted_inputs(self.root, replace(spec, registration=None))
            for altered in [replace(spec, name="PGroupM1KernelCyclic"), replace(spec, digest="0"*64),
                            replace(spec, b1=self.specs[0 if spec == self.specs[1] else 1].b1),
                            replace(spec, parent="PGroupRegularEmbedding"),
                            replace(spec, parent_build=legacy.CHILD_BUILD)]:
                self.assertFalse(parent._qualified_m1_sibling_subject(altered))

    def test_fingerprint_rejects_replacement_owners_setups_and_siblings(self):
        spec, data = self.specs[0], self.inputs[0]
        for which in ("schema", "siblings", "ordering", "duplicate", "witness_wait", "witness_map",
                      "old_history", "signed_parent", "complete_map", "runtime", "b1_owner",
                      "b1_event", "setup", "source", "reader", "external", "absent_map"):
            changed = copy.deepcopy(data)
            if which == "schema": changed["schema"] = "DERIVED_NATIVE_LEAF_INPUTS_V1"
            if which == "siblings": changed["siblings"].pop()
            if which == "ordering": changed["siblings"].reverse()
            if which == "duplicate": changed["siblings"][1] = changed["siblings"][0]
            if which == "witness_wait": changed["siblings"][0]["original_wait"]["sha256"] = "a"*64
            if which == "witness_map": changed["siblings"][0]["historical_complete_map"]["files"] += 1
            if which == "old_history": changed["parent"]["historical_complete_map"] = changed["parent"]["sibling_complete_map"]
            if which == "signed_parent": changed["parent"]["old_native"] = {}
            if which == "complete_map": changed["parent"]["sibling_complete_map"]["sha256"] = "0"*64
            if which == "runtime": changed["package_revisions"].pop(next(iter(changed["package_revisions"])))
            if which == "b1_owner": changed["b1"]["source_owner"]["outbox"] = "wrong"
            if which == "b1_event": changed["b1"]["event"] = self.inputs[1]["b1"]["event"]
            if which == "setup": changed["derived_setup"] = self.inputs[1]["derived_setup"]
            if which == "source": changed["source_sha256"] = self.specs[1].digest
            if which == "reader": changed["legacy_reader"]["sha256"] = "f"*64
            if which == "external": changed["historical_external_bytes_qualified"] = True
            if which == "absent_map": del changed["parent"]["sibling_complete_map"]
            with self.subTest(mutation=which):
                self.assertFalse(parent.fingerprint_bound(self.payload(spec, changed), spec))

    def test_old_M1_public_inputs_remain_byte_identical(self):
        with patch.object(parent, "_m1_sibling_inputs", side_effect=AssertionError("old route used siblings")):
            for name, bid in parent._M1_SIBLINGS:
                old = json.loads((self.root/".coord/build_exit"/(bid+".module.before.json")).read_bytes())["inputs"]
                spec = parent.resolve(self.root, name.replace(".", "/")+".lean")
                restored = parent.trusted_inputs(self.root, spec)
                self.assertEqual(leaf.canonical(restored), leaf.canonical(old))
                self.assertTrue(parent.fingerprint_bound(self.payload(spec, old), spec))

    def test_mandatory_digest_includes_M1_itself_and_each_pinned_component(self):
        from tempfile import TemporaryDirectory
        import scoped_leaf_producer_r12 as native
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            files = [root/".lake/lib/M1.olean", root/".lake/lib/other.olean",
                     root/"pinned/lib/lean/Init.olean", root/"pinned/bin/lean.dll"]
            for i, p in enumerate(files):
                p.parent.mkdir(exist_ok=True, parents=True)
                p.write_bytes(bytes([i+1])*8)
            source = root/"setup.json"
            source.write_text(json.dumps({"importArts": {legacy.PARENT: [[str(files[0])]], "Other": [[str(files[1])]]}}))
            ref = leaf.file_bytes(root, source)[1]
            base = {"module": legacy.PARENT, "historical_complete_map": None}

            def digest(record):
                return native.artifact_map_digest(root, source, root/"pinned", reference=ref, parent=record)

            original = digest(base)
            record = dict(base, sibling_complete_map=original)
            with patch.object(leaf, "file_bytes", wraps=leaf.file_bytes) as reads:
                self.assertEqual(digest(record), original)
            for f in files:
                self.assertEqual(sum(1 for call in reads.call_args_list if call.args[1] == f), 1)
            for f in files:
                prior = f.read_bytes()
                f.write_bytes(b"changed!")
                with self.subTest(path=f.name), self.assertRaisesRegex(ValueError, "SIGNED_M1_SIBLING_COMPONENTS_CHANGED"):
                    digest(record)
                self.assertNotEqual(digest(base), original)
                f.write_bytes(prior)

    def test_real_factory_rejects_changed_receipts_before_enqueue_and_grant(self):
        import builds
        import scoped_leaf_producer_r12 as native
        spec = self.specs[0]
        real_b1 = parent.original_b1
        read_file = leaf.file_bytes
        data = self.inputs[0]
        variants = {
            "withdrawal": "docs/registry/base_certificates.jsonl",
            "old source": data["parent"]["source"]["path"],
            "old producer stdout": data["parent"]["old_native"]["files"]["stdout"]["path"],
            "sibling one before": data["siblings"][0]["before"]["path"],
            "sibling two setup": data["siblings"][1]["setup"]["path"],
            "sibling wait": data["siblings"][0]["original_wait"]["path"],
            "sibling output": data["siblings"][1]["olean"]["path"],
            "new B1 authority": None,
        }
        with (self.register(), closing(sqlite3.connect(":memory:")) as conn,
              patch.object(builds, "memory_state", return_value="GREEN"),
              patch.object(builds, "_acquired_lean_resource_receipt", side_effect=AssertionError("TOKEN")) as acquire):
            argv = [native.TAG, spec.target]
            key, saved = builds.content_fingerprint_for_build(self.root, "B2", argv, spec.target)
            job = {"class": "B2", "cmd": json.dumps(argv), "content_fingerprint": saved, "content_key": key}
            self.assertIsNone(builds.revalidate_build_job(conn, self.root, job))
            for why, rel in variants.items():
                hit = []
                def files(base, path, *args, **kwargs):
                    raw, ref = read_file(base, path, *args, **kwargs)
                    if rel is not None and path.resolve() == self.root/rel:
                        hit.append(why)
                        if why == "withdrawal":
                            raw = b"\n".join(line for line in raw.splitlines() if legacy.ASSET.encode() not in line)
                        else:
                            raw = b"altered observation"
                        return (raw if kwargs.get("retain") else None), dict(ref, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                    return raw, ref
                def wrong_b1(*args):
                    actual = real_b1(*args)
                    if rel is None and args[-1].module == spec.module:
                        hit.append(why)
                        actual = copy.deepcopy(actual)
                        actual["source_owner"]["generation"] += 1
                    return actual
                with (self.subTest(why=why), patch.object(leaf, "file_bytes", side_effect=files),
                      patch.object(parent, "original_b1", side_effect=wrong_b1)):
                    changes = conn.total_changes
                    with self.assertRaises(builds.BuildFingerprintError):
                        builds.enqueue_build_job(conn, root=self.root, cls="B2", argv=argv, target=spec.target)
                    self.assertEqual(builds.revalidate_build_job(conn, self.root, job), "STALE_INPUT")
                    self.assertEqual(conn.total_changes, changes)
                    self.assertTrue(hit)
            acquire.assert_not_called()

if __name__=="__main__":
    unittest.main()
