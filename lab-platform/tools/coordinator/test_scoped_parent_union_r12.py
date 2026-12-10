"""Exercise exact multi-parent setup and original authority. None of these tests launches Lean."""
import copy
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as direct
import scoped_parent_setup_r12 as setup
import theorem_tree_leaf as leaf
import test_scoped_parent_setup_r12 as prior


def wire(module, entries):
    header = {"plugins": [], "package": "FinitePGroups", "options": direct.OPTIONS, "name": module, "isModule": False}
    prefix = json.dumps(header, ensure_ascii=False).encode()[:-1] + b', "importArts":\n {'
    entries = [json.dumps(key).encode() + b':\n  ' + json.dumps(val).encode() for key,val in entries.items()]
    return prefix + b',\n  '.join(entries) + b'},\n "dynlibs": []}'


class ParentMaps(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pinned = self.root / "tool"
        self.core = self.pinned / "lib/lean/Init.olean"
        self.runtime = self.pinned / "bin/runtime.dll"
        self.put(self.core, b"pinned core")
        self.put(self.runtime, b"pinned runtime")
        self.bin = self.root / ".lake/binaries"
        self.shared = self.bin / "Common.olean"
        self.alias = self.bin / "SharedAlias.olean"
        self.put(self.shared, b"shared")
        os.link(self.shared, self.alias)
        self.modules = ["FinitePGroups.FrontierR4." + x for x in ("ParentA", "ParentB", "ParentC")]
        self.target = "FinitePGroups.FrontierR4.Combined"
        self.records, self.entries = [], []
        for i, name in enumerate(self.modules):
            dep = "Only" + str(i)
            path = self.bin / (dep + ".olean")
            self.put(path, dep.encode())
            paths = {dep: [[str(path)]], "Common": [[str(self.shared)]]}
            if i:
                paths["Alias"] = [[str(self.alias)]]
            if i == 2:
                paths[self.modules[0]] = [[str(direct._output(self.root, self.modules[0]))]]
            paths = dict(sorted(paths.items(), reverse=True))
            self.entries.append(paths)
            setup_file = self.root / (str(i) + ".json")
            ref = self.put(setup_file, wire(name, paths))
            olean = self.put(direct._output(self.root, name), name.encode())
            history = direct.artifact_map_digest(self.root, setup_file, self.pinned, reference=ref)
            self.records.append({"module":name, "setup":ref, "olean":olean, "historical_complete_map":history})
        self.impl = setup.checked_union()

    def put(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return leaf.file_bytes(self.root, path)[1]

    def combined(self, records):
        return self.impl.assemble(self.root, self.target, records)

    def scan(self, records, raw):
        path = self.root / "combined.json"
        ref = self.put(path, raw)
        return direct.artifact_map_digest(self.root, path, self.pinned, reference=ref, parents=records)

    def test_byte_exact_two_and_three_including_one_transitive_parent(self):
        for count in (2, 3):
            records = self.records[:count]
            expected = {}
            for i,r in enumerate(records):
                expected.update(self.entries[i])
                expected[r["module"]] = [[str(direct._output(self.root,r["module"]))]]
            self.assertEqual(self.combined(records),wire(self.target,dict(sorted(expected.items(),reverse=True))))

    def test_independent_parent_hashes_and_one_read_per_physical_file_in_each_pass(self):
        records = self.records
        raw = self.combined(records)
        old = leaf.file_bytes
        for _ in range(2):
            with patch.object(leaf, "file_bytes", wraps=old) as reads:
                result = self.scan(records, raw)
            seen = []
            for c in reads.call_args_list:
                path = Path(c.args[1])
                if path.name.endswith((".olean", ".dll")):
                    st = path.stat()
                    seen.append((st.st_dev, st.st_ino))
            self.assertEqual(len(set(seen)), len(seen))
            self.assertEqual(len(seen), 9)  # three parents, three unique, one shared inode, pinned core and runtime
            self.assertEqual(result["files"], 10)  # the original logical stream also includes the named hard-link alias
        mixed = copy.deepcopy(records)
        mixed[0]["historical_complete_map"] = None
        self.assertEqual(self.scan(mixed, raw),result)
        for i,j in ((0,1),(1,2),(2,0)):
            bad = copy.deepcopy(records)
            bad[i]["historical_complete_map"] = bad[j]["historical_complete_map"]
            with self.assertRaisesRegex(ValueError,"NATIVE_PARENT_BYTES_CHANGED"):
                self.scan(bad,raw)

    def test_protect_each_unique_shared_core_and_runtime_input(self):
        raw = self.combined(self.records)
        for path in (self.bin/"Only0.olean",self.bin/"Only1.olean",self.bin/"Only2.olean",self.shared,self.core,self.runtime):
            data=path.read_bytes()
            try:
                path.write_bytes(data + b"x")
                with self.assertRaisesRegex(ValueError,"NATIVE_PARENT_BYTES_CHANGED"):
                    self.scan(self.records,raw)
            finally:
                path.write_bytes(data)

    def test_reject_envelopes_collisions_cycles_wrong_binary_and_crossed_setup(self):
        records = copy.deepcopy(self.records)
        bad = copy.deepcopy(records)
        bad[1]["setup"] = records[0]["setup"]
        with self.assertRaises(ValueError):self.combined(bad)
        bad = copy.deepcopy(records)
        bad[1]["olean"] = records[0]["olean"]
        with self.assertRaisesRegex(ValueError,"DIRECT_BINARY"):self.combined(bad)
        for label, values in [
            ("OVERLAP", {"Common":[[str(self.alias)]]}),
            ("SETUP_CYCLE",{self.target:[[str(self.shared)]]}),
            ("CYCLIC_DIRECT_PARENTS",{self.modules[2]:[[str(direct._output(self.root,self.modules[2]))]]}),
            ("RESERVED_IMPORT_NAME",{"PINNED_SYSROOT":[[str(self.shared)]]}),
        ]:
            bad=copy.deepcopy(records)
            entries=dict(self.entries[0],**values)
            bad[0]["setup"]=self.put(self.root/"substitute",wire(self.modules[0],dict(sorted(entries.items(),reverse=True))))
            with self.assertRaisesRegex(ValueError,label):self.combined(bad)
        bad=copy.deepcopy(records)
        bad[0]["setup"]=self.put(self.root/"substitute",wire(self.modules[0],self.entries[0]).replace(b', "package"',b',  "package"'))
        with self.assertRaisesRegex(ValueError,"ENVELOPE"):self.combined(bad)
        bad=copy.deepcopy(records)
        bad[0]["setup"]=self.put(self.root/"substitute",wire(self.modules[0],dict(reversed(list(self.entries[0].items())))))
        with self.assertRaisesRegex(ValueError,"ORDER"):self.combined(bad)

    def test_poisoned_union_reader_has_no_legacy_dispatch_and_changed_reader_cannot_execute(self):
        with patch.object(setup, "checked_union", side_effect=AssertionError("legacy touched V2")):
            ref=self.records[0]["setup"]
            digest=direct.artifact_map_digest(self.root,self.root/ref["path"],self.pinned,reference=ref)
            self.assertEqual(digest,self.records[0]["historical_complete_map"])
            self.assertEqual(direct.fingerprint_bound({"target":"invalid"}),False)
            self.assertEqual(guard.static_intent_reason("LEAN_FILE","FinitePGroups/FrontierR4/SomeLeaf.lean"),"")
        with patch.object(leaf,"file_bytes",return_value=(b"raise AssertionError('executed')",
                                                       {"sha256":"0"*64,"bytes":26})):
            with self.assertRaisesRegex(ValueError,"UNION_READER_BYTES"):setup.checked_union()


class RegisteredUnion(unittest.TestCase):
    def setUp(self):
        self.fx=prior.RegisteredSubjects()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        f=self.fx
        self.names=[f.parent,"FinitePGroups.FrontierR4.OldLakeParent","FinitePGroups.FrontierR4.ThirdNativeParent"]
        self.bids=[f.b2,"B-20261119T080011Z-00000023","B-20261119T080011Z-00000024"]
        for i in (1,2):
            kind="LAKE_MODULE" if i==1 else direct.KIND
            target=self.names[i] if i==1 else self.names[i].replace(".","/")+".lean"
            f.db.execute("insert into builds values(?,?,?,?,?,?,?,?,?,?,?,?)",
                         (self.bids[i],"old","run",kind,target,"DONE",0,0,"B2",
                          "2026-11-19T08:00:00Z","2026-11-19T08:04:30Z","a"*64))
        f.db.commit()

    def registration(self,count=2,register=True):
        f=self.fx;path=f.root/f.target
        path.write_text("".join("import "+s+"\n" for s in self.names[:count]),encoding="utf8")
        digest=leaf.file_bytes(f.root,path)[1]["sha256"]
        f.db.execute("update builds set source_fingerprint=? where build_id=?",(digest,f.b1));f.db.commit()
        data={"kind":guard.NATIVE_MULTIPLE_REGISTRATION_KIND,"b1":f.b1,"module":f.module,
              "parent_builds":self.bids[:count],"source_sha256":digest}
        if register:f.register(data)
        return data

    def test_original_b1_source_order_prior_completion_and_no_extra_or_duplicate_parent(self):
        f=self.fx;d=self.registration(3)
        spec=setup.resolve(f.root,f.target)
        self.assertEqual(tuple(p.kind for p in spec.parents),(direct.KIND,"LAKE_MODULE",direct.KIND))
        self.assertEqual(setup.source(f.root,spec)["sha256"],d["source_sha256"])
        self.assertTrue(guard.native_command([direct.TAG,f.target],f.root))
        for bad in (dict(d,parent_builds=self.bids[::-1]),dict(d,parent_builds=self.bids[:1]),
                    dict(d,parent_builds=self.bids+[f.b1]),dict(d,parent_builds=[f.b2,f.b2]),
                    dict(d,parent_builds=[f.b2,f.b1]),dict(d,command=["lean"])):
            with self.subTest(bad=bad):
                f.db.execute("savepoint mutation")
                f.db.execute("update events set payload=?",(json.dumps(bad),))
                with self.assertRaises(ValueError):
                    x=setup.resolve(f.root,f.target,f.db)
                    setup.source(f.root,x)
                f.db.execute("rollback to mutation");f.db.execute("release mutation")
        for sql,value in (("update builds set finished_at=? where build_id=?","2026-11-19T08:11:12Z"),
                          ("update builds set state=? where build_id=?","RUNNING"),
                          ("update builds set validated_target=? where build_id=?",f.module)):
            f.db.execute("savepoint mutation");f.db.execute(sql,(value,self.bids[1]))
            with self.assertRaises(ValueError):setup.resolve(f.root,f.target,f.db)
            f.db.execute("rollback to mutation");f.db.execute("release mutation")
        self.assertFalse(direct._output(f.root,f.module).exists())
        self.assertFalse((f.root/".coord/build_exit").exists())

    def test_exact_v2_fingerprint_rejects_parent_substitution_legacy_history_and_fake_reader(self):
        f=self.fx;d=self.registration(3);spec=setup.resolve(f.root,f.target)
        def rec(s):
            bid=s.parent_build
            pref=".coord/build_exit/"+bid
            base=s.parent_module.replace(".","/")
            rb=lambda path: {"path":path,"sha256":"1"*64,"bytes":10}
            history={"files":2,"bytes":4,"pinned_core_files":1,"pinned_runtime_libraries":1,"sha256":"8"*64}
            return {"module":s.parent_module,"build_id":bid,"event":{"event_id":3},
                    "original_wait":rb(pref+".ordinary.wait.json"),"output":rb(pref+".module.outputs.json"),
                    "setup":rb(pref+".module.setup.json"),"before":rb(pref+".module.before.json"),
                    "source":rb(base+".lean"),"olean":rb(".lake/build/lib/lean/"+base+".olean"),
                    "historical_complete_map":None if s.kind=="LAKE_MODULE" else history}
        values={"schema":setup.UNION_SCHEMA,"union_reader":dict(setup.UNION_READER),"source_sha256":d["source_sha256"],
                "b1":{"build_id":f.b1,"event":2,"original_wait":{"path":".coord/build_exit/"+f.b1+".ordinary.wait.json"},
                      "source_owner":{"actor":"an actor","outbox":"original ACK"}},
                "derived_setup":setup.union_setup_ref(b"fixture"),"parents":[rec(p)for p in spec.parents],
                "configs":{k:{} for k in ("lean-toolchain","lake-manifest.json","lakefile.toml")},
                "toolchain":{"tools":{k:{} for k in ("lake","lean","leanchecker")}},"package_revisions":{"p":"1"*40}}
        payload={"class":"B2","target":spec.target,"argv":[direct.TAG,spec.target],"direct_inputs":values}
        self.assertTrue(direct.fingerprint_bound(payload,f.root))
        for mutation in (
            lambda v:v["parents"].reverse(),lambda v:v["parents"].pop(),
            lambda v:v["parents"][0].update(historical_complete_map=None),
            lambda v:v["parents"][1].update(historical_complete_map=v["parents"][0]["historical_complete_map"]),
            lambda v:v["parents"][1].update(output=v["parents"][0]["output"]),
            lambda v:v["parents"][0].update(olean=v["parents"][1]["olean"]),
            lambda v:v["union_reader"].update(sha256="e"*64),
            lambda v:v["derived_setup"].update(derivation="AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1"),
            lambda v:v.update(schema="DERIVED_NATIVE_LEAF_INPUTS_V1"),
        ):
            cloned=copy.deepcopy(payload);mutation(cloned["direct_inputs"])
            self.assertFalse(direct.fingerprint_bound(cloned,f.root),mutation)

    def test_request_grant_owner_fence_and_not_between_request_and_grant(self):
        f=self.fx;data=self.registration(register=False);db=f.db;actor="verified-source";bid="B-20261119T082201Z-00000033"
        attempt="ATTEMPT-"+f.run
        db.executescript("""
          create table worker_leases(task_id,run_id,worker_id,attempt_id,fencing_generation,issued_at,last_heartbeat,expires_at,state,invalidated_at);
          create table spawn_outbox(outbox_id,task_id,attempt_id,host_actor_id,slot_id,role,state,acked_at,ack_error,created_at);
          create table task_fencing(task_id,fencing_generation,current_attempt_id,updated_at);
        """)
        def ts(t):return "2026-11-19T08:"+t+"Z"
        def event(kind,a,t,run,build,details):
            db.execute("insert into events(event_type,agent,ts,task_id,run_id,build_id,payload) values(?,?,?,?,?,?,?)",
                       (kind,a,ts(t),f.task,run,build,json.dumps(details)))
        event("CLAIM",actor,"20:01",f.run,"",{})
        event("PROGRESS","","20:04",f.run,"",{"state":"RUNNING"})
        event("SLOT_CLAIM","","20:05",actor,"",{"slot_id":"slot","identity_bound":True})
        db.execute("insert into worker_leases values(?,?,?,?,?,?,?,?,?,?)",
                   (f.task,f.run,actor,attempt,0,ts("20:02"),ts("21:50"),ts("50:00"),"ACTIVE",""))
        db.execute("insert into spawn_outbox values(?,?,?,?,?,?,?,?,?,?)",
                   ("out",f.task,attempt,actor,"slot","root_child","ACKED",ts("20:06"),"",ts("20:05")))
        db.execute("insert into task_fencing values(?,?,?,?)",(f.task,0,attempt,ts("20:02")))
        f.register(data);event("BUILD_REQUEST","","22:01",f.run,bid,{})
        event("BUILD_GRANTED","","22:02",f.run,bid,{});db.commit()
        row={"task_id":f.task,"run_id":f.run,"build_id":bid,"started_at":ts("22:02")}
        def owner(prospective):
            return direct.grant_owner(f.root,db,row,direct_output=True,through=ts("23:00"),
                                      prospective=prospective,module=f.module)
        with patch("asset_math_io._worker_scope") as scope:
            self.assertEqual(owner(True)["grant_event"],5)
            self.assertEqual(owner(False)["subject_registration"]["event_id"],4)
            self.assertTrue(scope.call_args.kwargs["direct_output"])
            for stmt in (
                "update events set ts='2026-11-19T08:22:01.900Z' where event_id=4",
                "update events set agent='child' where event_id=5",
                "update events set run_id='RUN-R12-P02-FOREIGN-01' where event_id=4",
                "update task_fencing set current_attempt_id='foreign'",
                "update worker_leases set expires_at='2026-11-19T08:22:01Z'",
                "update spawn_outbox set host_actor_id='other'",
                "update events set ts='2026-11-19T08:22:03Z' where event_id=5",
            ):
                db.execute("savepoint mutation");db.execute(stmt)
                with self.assertRaises(ValueError):owner(False)
                db.execute("rollback to mutation");db.execute("release mutation")
            original = direct.grant_owner
            for key,value in (("actor","other"), ("generation",2), ("attempt","old"), ("outbox","other"),
                              ("run_id","other"), ("task_id","other"), ("grant_event",6),
                              ("subject_registration",{"event_id":33,"sha256":"8"*64})):
                def substitute(*args, **kwargs):
                    actual = original(*args, **kwargs)
                    return dict(actual, **{key:value}) if kwargs.get("prospective") else actual
                with patch.object(direct,"grant_owner",side_effect=substitute):
                    with self.assertRaisesRegex(ValueError,"ORIGINAL_MULTIPLE_REQUEST_OWNER"):owner(False)
            # An ACK between request and grant fits the grant window, but never
            # authorized the request. Both prospective and historical checks must fail.
            db.execute("savepoint late_ack")
            db.execute("update spawn_outbox set acked_at='2026-11-19T08:22:01.500Z'")
            for prospective in (True, False):
                expected = "CONFLICTING_SLOT_OWNER" if prospective else "UNIQUE_SLOT"
                with self.assertRaisesRegex(ValueError,expected):owner(prospective)
            db.execute("rollback to late_ack");db.execute("release late_ack")
            db.execute("savepoint after_request")
            db.execute("update events set ts='2026-11-19T08:22:01.900Z' where event_id=4")
            with self.assertRaises(ValueError):owner(True)
            db.execute("rollback to after_request");db.execute("release after_request")
        self.assertFalse(direct._output(f.root,f.module).exists())
