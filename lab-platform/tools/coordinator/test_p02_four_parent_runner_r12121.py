"""Atomicity, chronology, immutable identity and consumer tests for the exact modern registration."""
import argparse
from contextlib import contextmanager, ExitStack
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import p02_four_parent_runner_r12121 as r


class Registration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        (self.root / ".coord").mkdir()
        self.path = self.root / ".coord/state.sqlite"
        self.db = sqlite3.connect(self.path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts TEXT,event_type TEXT,task_id TEXT,run_id TEXT,"
                        "build_id TEXT,agent TEXT,object_id TEXT,payload TEXT)")
        self.task, self.run = r.pub.PUBLISH_TASK, "RUN-UNIT"
        self.owner = {"task_id": self.task, "run_id": self.run, "slot_event": 0, "acked_at":"2020-01-01T00:00:00Z"}
        self.recipe = {"kind":r.pub.REGISTRATION_KIND, "module":r.pub.MODULE, "source":{"sha256":r.pub.SOURCE},
                       "publisher":self.owner, "publication_admission":{"transaction_id":"TX-UNIT"},
                       "inputs":{"derived_setup":{"sha256":"derived"}, "parents":[]}}
        self.pins = {"source":{"sha256":"pinned"}}
        self.args = argparse.Namespace(_control_plane="main")
        self.active = False
        self.injections = {}
        self.calls = []
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        def substitute(target, name, fn):
            return self.stack.enter_context(patch.object(target, name, side_effect=fn))
        def sources(_root):
            return self.injections.get("pins", self.pins) if self.db.in_transaction else self.pins
        substitute(r, "implementation", sources)
        substitute(r, "_live_inputs", lambda *_: self.injections.get("verification", lambda: "spec")())
        substitute(r.pub, "_live_slot", lambda *_: self.injections.get("owner", self.owner))
        substitute(r.parent, "multiple_setup", lambda *_: (b"setup", {"sha256":"derived"}))
        @contextmanager
        def guard(*args):
            self.active = True
            try:
                def check():
                    self.assertTrue(self.active)
                    self.calls.append("check")
                    if len(self.calls)==2 and self.injections.get("pressure"):
                        raise ValueError("resource pressure")
                yield self.recipe, check
            finally:
                self.active = False
        substitute(r.pub, "guarded_recipe", guard)
        self.stack.enter_context(patch("store.fanout_inbox"))
        self.stack.enter_context(patch("store.mark_projection_dirty"))

    def register(self):
        return r.register(self.args, self.root, self.db, self.task, self.run)

    def count(self):
        return self.db.execute("SELECT count(*) FROM events").fetchone()[0]

    def test_consumer_exact_bytes_and_registration_idempotence(self):
        ref = self.register()
        self.assertEqual(ref, self.register())
        event, recipe, setup = r.input_material(self.root, self.db, self.task, self.run)
        self.assertEqual((event, recipe, setup), (ref, self.recipe, b"setup"))
        self.assertEqual(self.count(), 1)
        self.assertFalse(self.active)

    def test_spawn_role_is_not_main_authority(self):
        self.args = argparse.Namespace(actor="main")
        with self.assertRaisesRegex(ValueError, "MAIN_PROCESS_PLANE"):
            self.register()
        self.assertEqual(self.count(), 0)

    def test_request_before_registration_is_refused(self):
        self.db.execute("INSERT INTO events(event_type,task_id,run_id) VALUES('BUILD_REQUEST',?,?)",(self.task,self.run))
        with self.assertRaisesRegex(ValueError, "PRECEDE_REQUEST"):
            self.register()
        self.assertEqual(self.count(), 1)

    def test_registration_before_later_request_can_be_rechecked(self):
        ref = self.register()
        self.db.execute("INSERT INTO events(event_type,task_id,run_id) VALUES('BUILD_REQUEST',?,?)",(self.task,self.run))
        self.assertEqual(ref, self.register())
        self.assertEqual(self.count(), 2)

    def test_source_drift_during_scan_refused(self):
        self.injections["pins"] = {"changed":"digest"}
        with self.assertRaisesRegex(ValueError, "IMPLEMENTATION_CHANGED"):
            self.register()
        self.assertEqual(self.count(), 0)

    def test_post_append_scope_loss_rolls_back(self):
        self.injections["owner"] = dict(self.owner, attempt_id="replacement")
        with self.assertRaisesRegex(ValueError, "FINAL_OWNER_FENCE"):
            self.register()
        self.assertEqual(self.count(), 0)
        self.assertFalse(self.db.in_transaction)

    def test_memory_loss_at_append_rolls_back(self):
        self.injections["pressure"] = True
        with self.assertRaisesRegex(ValueError, "resource pressure"):
            self.register()
        self.assertEqual(self.count(), 0)

    def test_wrong_ledger_refused_before_guard(self):
        with self.assertRaisesRegex(ValueError, "WRONG_LEDGER"):
            r.register(self.args, self.root.parent, self.db, self.task, self.run)
        self.assertFalse(self.calls)

    def test_writer_race_has_no_side_effect_and_preserves_timeout(self):
        other = sqlite3.connect(self.path, isolation_level=None)
        try:
            other.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                self.register()
            self.assertEqual(self.count(), 0)
            self.assertEqual(self.db.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
        finally:
            other.close()

    def test_duplicate_or_mutated_registration_refused(self):
        self.register()
        self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) "
                        "SELECT ts,event_type,task_id,run_id,build_id,agent,object_id,payload FROM events")
        with self.assertRaisesRegex(ValueError, "UNIQUE_REGISTRATION"):
            self.register()
        self.db.execute("DELETE FROM events WHERE event_id=2")
        self.db.execute("UPDATE events SET agent='worker'")
        with self.assertRaisesRegex(ValueError, "REGISTRATION_EVENT"):
            r.input_material(self.root,self.db,self.task,self.run)

    def test_consumer_rejects_changed_native_setup(self):
        self.register()
        with patch.object(r.parent, "multiple_setup", return_value=(b"other", {"sha256":"wrong"})):
            with self.assertRaisesRegex(ValueError,"CONSUMER_SETUP"):
                r.input_material(self.root,self.db,self.task,self.run)


class NativeIntegration(unittest.TestCase):
    def test_exact_command_routes_current_subject_and_preserves_old_vectors(self):
        import builds,build_runner
        root=Path(builds.__file__).resolve().parents[2]
        cmd=[r.TAG,r.pub.TARGET]
        self.assertEqual(builds.build_policy(r.KIND,r.pub.TARGET)["command"],cmd)
        self.assertTrue(builds._self0_command(cmd))
        self.assertFalse(builds._self0_command([r.TAG, r.pub.TARGET.upper()]))
        legacy="FinitePGroups/FrontierR4/PGroupOriginalFactorAutomorphism.lean"
        self.assertEqual(builds.build_policy(r.KIND,legacy)["command"],["SCOPED_NATIVE_LEAF_V1",legacy])
        modern=build_runner._active_ordinary_lean_inputs(r.KIND,r.pub.TARGET,modern_self0=True)
        old=build_runner._active_ordinary_lean_inputs(r.KIND,legacy)
        self.assertIn("tools/coordinator/p02_four_parent_runner_r12121.py",modern)
        self.assertNotIn("tools/coordinator/p02_four_parent_runner_r12121.py",old)
        with self.assertRaises(ValueError):
            build_runner._active_ordinary_lean_inputs(r.KIND,r.pub.TARGET,named_r126=True,modern_self0=True)
        provider=builds._self0_api(root)
        self.assertEqual(provider.implementation(root)["p02_four_parent_runner_r12121"]["sha256"],builds._SELF0_R12121_RUNNER_SHA256)
        self.assertEqual(builds._self0_api(root),provider)

    def test_fail_closed_without_reviewed_version_or_exact_owner(self):
        import builds
        root=Path(builds.__file__).resolve().parents[2]
        with patch.object(builds,"_SELF0_R12121_RUNNER_SHA256","0"*64):
            with self.assertRaisesRegex(ValueError,"RUNNER_DIGEST"):
                builds._self0_api(root)
        args=argparse.Namespace(root=root, _control_plane="main", build_kind=r.KIND,
             target=r.pub.TARGET, task="OTHER", run_id="RUN-UNIT")
        self.assertEqual(builds.cmd_build_request(args),builds.CLAIM_FAIL)

    def test_native_staging_receipt_and_atomic_hardlink(self):
        import os,hashlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as s:
            root=Path(tmp).resolve()
            bid="B-20000101T000000Z-00000000"
            job={"build_id":bid,"task_id":r.pub.PUBLISH_TASK,"run_id":"RUN-UNIT","validated_target":r.pub.TARGET,
                 "command":[r.TAG,r.pub.TARGET]}
            raw=b"theorem private_unit : True := by trivial"; setup=b"{}"
            src=root/r.pub.TARGET
            src.parent.mkdir(parents=True); src.write_bytes(raw)
            source=r.leaf.file_bytes(root,src)[1]
            paths,_=r.leaf.paths(root,bid,r.pub.MODULE)
            paths["before"].parent.mkdir(parents=True)
            tool={"pinned":"unit","tools":{"lean":{"path":str(root/"lean.exe")}}}
            inputs={"toolchain":tool,"configs":{},"derived_setup":{"sha256":hashlib.sha256(setup).hexdigest()}}
            recipe={"source":source,"inputs":inputs}
            grant={"lock":{"holder":"BUILD:unit:B2"}}
            cap=SimpleNamespace(members=lambda _: [os.getpid()])
            s.enter_context(patch.object(r,"_sealed",return_value=(grant,recipe,setup)))
            s.enter_context(patch.object(r,"_map",return_value={"sha256":"current-map"}))
            s.enter_context(patch.object(r.pub.direct,"single_head_owner",return_value=(cap,{"owner":"isolated"})))
            s.enter_context(patch.object(r.pub.direct,"verify_single_head"))
            prepared=r.prepare(root,job,{})
            self.assertEqual(prepared["value"]["source"]["sha256"],source["sha256"])
            stage=r.pub.direct._stage(root,bid,r.pub.TARGET)
            stage.write_bytes(b"unit native output")
            refwait=r.leaf.persist(root,paths["before"].parent/"wait.json",r.leaf.canonical({
                "subject_sha256":"unit-subject","actual_child_exit_code":0,"basis":"ORIGINAL_POPEN_WAIT","supervisor_pid":os.getpid()}))
            resource={"subject_sha256":"unit-subject","actual_child_exit_code":0,"owned_descendants_quiescent":True,
                      "remaining_descendant_pids":[],"errors":[],"reason":None}
            (paths["before"].parent/(bid+".resources.json")).write_bytes(r.leaf.canonical(resource))
            with self.assertRaisesRegex(ValueError,"ORIGINAL_NATIVE_ZERO"):
                r.finish(root,job,prepared,"unit-subject",refwait,1)
            with patch.object(r,"_map",return_value={"sha256":"changed"}):
                with self.assertRaisesRegex(ValueError,"NATIVE_MAP_CHANGED"):
                    r.finish(root,job,prepared,"unit-subject",refwait,0)
            output=r.finish(root,job,prepared,"unit-subject",refwait,0)
            self.assertEqual(output["path"],paths["output"].relative_to(root).as_posix())
            terminal={"terminal":True,"inputs_current":True,"resource_quiescence_qualified":True,"child_returncode":0,
                      "module_artifact_observation":{"current":True,"binding":output},"original_wait":refwait,"resource_observation":resource}
            row={"build_id":bid,"state":"RUNNING","tokens":1}
            s.enter_context(patch.object(r.pub.direct,"check_lock"))
            s.enter_context(patch.object(r,"_granted",return_value=grant))
            from contextlib import nullcontext
            s.enter_context(patch.object(r,"_ro",return_value=nullcontext(None)))
            dst=r.pub.direct._output(root,r.pub.MODULE)
            dst.parent.mkdir(parents=True,exist_ok=True)
            with self.assertRaisesRegex(ValueError,"QUALIFIED_SETTLEMENT"):
                r.publish(root,row,dict(terminal,inputs_current=False),grant["lock"])
            receipt=r.publish(root,row,terminal,grant["lock"])
            self.assertTrue(dst.samefile(stage))
            self.assertEqual(r.publish(root,row,terminal,grant["lock"]),receipt)
            dst.unlink()
            dst.write_bytes(b"foreign")
            with self.assertRaisesRegex(ValueError,"PUBLISHED_HARDLINK"):
                r.publish(root,row,terminal,grant["lock"])

    def test_normal_main_request_registers_before_enqueue_and_reports_both_ids(self):
        import builds
        from types import SimpleNamespace
        from unittest.mock import Mock
        root=Path(builds.__file__).resolve().parents[2]
        run="RUN-UNIT"
        sequence=[]
        class DB:
            def execute(self, sql, params=()):
                if sql == "COMMIT":
                    sequence.append("commit")
                return self
            def fetchone(self):
                return {"state":"RUNNING","owner_run_id":run}
            def close(self):
                sequence.append("close")
        def registered(args, registered_root, conn, task, owner):
            self.assertEqual((registered_root,task,owner),(root,r.pub.PUBLISH_TASK,run))
            sequence.append("registration")
            return {"event_id":100,"row_sha256":"registered"}
        def enqueue(db, **kw):
            self.assertEqual(kw["argv"],[r.TAG,r.pub.TARGET])
            self.assertEqual(kw["command_origin"],"MAIN_CANONICAL_BUILDER")
            self.assertEqual(kw["resource_class"],"B2")
            self.assertEqual(kw["source_fingerprint"],r.pub.SOURCE)
            sequence.append("enqueue")
            return {"build_id":"B-UNIT","state":"QUEUED","content_key":"key","memory_state":"GREEN"}
        with ExitStack() as stack:
            for name, value in {
                "_self0_api":Mock(return_value=SimpleNamespace(pub=r.pub,register=registered)),
                "connect":Mock(side_effect=lambda *_:DB()), "main_build_target":Mock(return_value=(True,"",r.pub.TARGET,root/r.pub.TARGET)),
                "main_source_fingerprint":Mock(return_value=r.pub.SOURCE),"begin_immediate":Mock(),"apply_memory_tick":Mock(),
                "content_fingerprint_for_build":Mock(return_value=("key","{}")),"main_task_scope":Mock(return_value=True),
                "enqueue_build_job":Mock(side_effect=enqueue),"emit":Mock(side_effect=lambda s: sequence.append(s))
            }.items():
                stack.enter_context(patch.object(builds,name,value))
            stack.enter_context(patch.object(builds.perf_resources,"build_refusal",return_value=""))
            args=argparse.Namespace(root=root, db=root/".coord/state.sqlite", _control_plane="main", build_kind=r.KIND,
                 task=r.pub.PUBLISH_TASK, run_id=run, target=r.pub.TARGET,request_id="BR-Native-Unit")
            self.assertEqual(builds.cmd_build_request(args),0)
        self.assertLess(sequence.index("registration"),sequence.index("enqueue"))
        self.assertLess(sequence.index("enqueue"),sequence.index("commit"))
        self.assertIn("SELF0_V4_REGISTRATION_EVENT=100",sequence)
        self.assertIn("BUILD_ID=B-UNIT",sequence)

    def test_closed_consumer_needs_original_complete_b2_and_current_root(self):
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp).resolve()
            (root/".coord").mkdir()
            db=sqlite3.connect(root/".coord/state.sqlite")
            cleanup.callback(db.close)
            db.row_factory=sqlite3.Row
            db.execute("CREATE TABLE builds(build_id TEXT, task_id TEXT,validated_target TEXT,build_kind TEXT,state TEXT,exit_code INTEGER,tokens INTEGER)")
            db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?)",
                       ("unused",r.pub.PUBLISH_TASK,r.pub.TARGET,r.KIND,"RUNNING",None,1))
            db.commit()
            with patch.object(r.pub.scheduling,"heavy_verification",return_value=nullcontext(lambda:None)):
                for bid in ("unused","foreign"):
                    with self.assertRaisesRegex(ValueError,"EXACT_PUBLISHED_V4_BUILD"):
                        r.recorded_native_publication(root,db,bid)
