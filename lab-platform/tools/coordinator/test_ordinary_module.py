import build_fingerprint
import build_terminal
import owned_native_records as native_records
"""Isolated strict-route fixtures; Popen/native identities/resource monitor are substitutes.
No actual Lean, Lake, compiler, production database writes or official producer claims.
Unstarted-build cancellation tests use real SQLite only inside isolated fixtures.
"""
from pathlib import Path
import copy, hashlib, json, os, subprocess
from datetime import datetime, timezone
from unittest.mock import patch, Mock
import build_runner as runner
import builds
import legacy_native_evidence
import sqlite3
import build_records
import build_resources as resources
import theorem_tree_leaf as leaf
from test_theorem_tree_leaf import LeafFixture
import build_recovery
import build_resource_native

class OrdinaryModuleTests(LeafFixture):
    def setUp(self):
        super().setUp()
        self.exit=self.root/".coord/build_exit"/(self.bid+".rc")
        self.real_tools=Path(builds.__file__).parent
        for relative in runner._active_ordinary_lean_inputs("LAKE_MODULE"):
            target=self.root/relative
            if target.exists():continue
            target.parent.mkdir(parents=True,exist_ok=True)
            if relative.startswith("tools/coordinator/"):
                name=Path(relative).name
                source=self.real_tools/name
                if not source.is_file():
                    source=next(Path(x)/name for x in __import__('sys').path if (Path(x)/name).is_file())
                target.write_bytes(source.read_bytes())
            else:target.write_bytes(b"ISOLATED INPUT FIXTURE\n")

    def test_module_input_uses_real_source_and_b2(self):
        self.assertEqual(runner._ordinary_lean_job_input(self.root,self.exit,self.job["command"],self.job),self.job)
        self.assertEqual(runner._ordinary_lean_source_relative("LAKE_MODULE",self.module),self.source.relative_to(self.root).as_posix())
        for key,val in (("class","B1"),("validated_target","FinitePGroups"),("build_kind","LAKE_PROJECT")):
            with self.subTest(key=key),self.assertRaises(ValueError):
                runner._ordinary_lean_job_input(self.root,self.exit,self.job["command"],dict(self.job,**{key:val}))
        for cmd in (["lake","build",self.module,"--extra"],["lake","env","lean",self.module]):
            with self.assertRaises(ValueError):runner._ordinary_lean_job_input(self.root,self.exit,cmd,self.job)

    def test_root_wide_and_path_escape_targets_refused(self):
        for target in ("FinitePGroups","FinitePGroups.Audit.FullCertification","Audit.FullCertification",
                       "Mathlib.GroupTheory", "FinitePGroups.X/../../escape", "FinitePGroups.X:olean", "FinitePGroups.X Y"):
            with self.subTest(target=target),self.assertRaises(ValueError):resources.module_source_relative(target)

    def test_preflight_wide_defers_before_sampler(self):
        with patch.object(resources,"WindowsNative",side_effect=AssertionError("must not sample")):
            for kind in ("LAKE_PROJECT","LAKE_ROOT","LAKE_FRESH_BASELINE","BASIS_REPLAY","UNKNOWN"):
                result=resources.preflight(self.root,kind,self.module)
                self.assertFalse(result["allowed"]);self.assertEqual(result["reason"],"RESOURCE_MONITOR_UNSUPPORTED_BUILD_KIND")
            self.assertFalse(resources.preflight(self.root,"LAKE_MODULE","FinitePGroups")["allowed"])
            self.assertFalse(resources.preflight(self.root,"LAKE_MODULE","FinitePGroups.Absent")["allowed"])

    def test_preflight_valid_module_retains_policy_and_sampler(self):
        (self.root/"config").mkdir(exist_ok=True);(self.root/"config/coordinator.toml").write_bytes(b"fixture policy")
        host=Mock();host.host.return_value={"fixture":True}
        with patch.object(resources,"load_budget",return_value={"fixture":True}), \
             patch.object(resources,"WindowsNative",return_value=host), \
             patch.object(resources,"budget_reason",return_value=None):
            self.assertTrue(resources.preflight(self.root,"LAKE_MODULE",self.module)["allowed"])
            host.host.assert_called_once_with(self.root)
        with patch.object(resources,"load_budget",return_value=None):
            self.assertEqual(resources.preflight(self.root,"LAKE_MODULE",self.module)["reason"],"RESOURCE_POLICY_REQUIRED")

    def test_legacy_lean_file_job_and_input_vector_unchanged(self):
        target=self.source.relative_to(self.root).as_posix()
        job=dict(self.job,build_kind="LEAN_FILE",validated_target=target,command=["lake","env","lean",target],**{"class":"B1"})
        self.assertEqual(runner._ordinary_lean_inputs("LEAN_FILE"),resources.RUNNER_INPUTS)
        self.assertEqual(runner._ordinary_lean_job_input(self.root,self.exit,job["command"],job),job)
        self.assertEqual(runner.ORDINARY_LEAN_MODE,"BUILD_RUNNER_ORDINARY_LEAN_V2")
        self.assertNotIn("module_before",job)

    def test_main_dispatch_uses_strict_controller(self):
        marker=object()
        with patch.object(builds,"_ordinary_lean_popen",return_value=marker) as strict:
            result=builds.popen_drain_job(self.job["command"],cwd=str(self.root),wait_sync=False,
                command_origin="MAIN_CANONICAL_BUILDER",exit_path=self.exit,
                ordinary_lean_job=self.job,ordinary_launch_state={})
            self.assertIs(result,marker);self.assertEqual(strict.call_args.kwargs["job"],self.job)
        with patch.object(build_terminal,'terminal_observation',return_value={"terminal":False}) as strict:
            self.assertFalse(build_terminal.runner_terminal_observation(self.root,self.job,0)["terminal"])
            strict.assert_called_once()

    def test_timeout_never_kills_or_releases_module_from_pid(self):
        with patch.object(build_resource_native,'kill_pid',side_effect=AssertionError("PID killing forbidden")), \
             patch.object(builds,"emit_err"):
            build_recovery.timeout_running_build(None,self.root,None,self.job,"fixture", "fixture")

    def test_runner_legacy_mode_rejects_new_module_before_launch(self):
        with patch.object(runner.subprocess,"Popen",side_effect=AssertionError("must not launch")):
            self.assertEqual(runner.main([str(self.exit),json.dumps(self.job["command"]),
                "MAIN_CANONICAL_BUILDER","BUILD_RUNNER_V1"]),2)






    def synthetic_module_metadata(self, actual):
        """Explicit V2 reader data: no Popen, wait, monitor or process authority."""
        from datetime import timedelta
        self.exit.parent.mkdir(parents=True, exist_ok=True)
        read = lambda p: runner._ordinary_lean_read(self.root, p)[1]
        def save(path, value):
            path.write_bytes(runner._ordinary_lean_bytes(value))
            return read(path)
        inputs = [read(self.root / rel) for rel in
            runner._active_ordinary_lean_inputs(self.job["build_kind"], self.job["validated_target"])]
        inputs.append(read(self.root / runner._ordinary_lean_source_relative(
            self.job["build_kind"], self.job["validated_target"])))
        command = leaf.actual_command(self.root, self.job["command"])
        prepared = leaf.prepare(self.root, self.job, command, self.env)
        t = datetime.now(timezone.utc)
        before, after = t - timedelta(microseconds=1), t + timedelta(microseconds=1)
        delta = t - datetime(1601, 1, 1, tzinfo=timezone.utc)
        ticks = (delta.days * 86400 + delta.seconds) * 10000000 + delta.microseconds * 10
        pid = os.getpid() + 100001
        identity = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
            "pid": pid, "creation_filetime_100ns": ticks, "image_path": command[0],
            "observed_at_utc": after.isoformat(), "basis": "ORIGINAL_POPEN_HANDLE"}
        wire_paths = {name: self.exit.with_suffix(suffix) for name, suffix in (
            ("stdout", ".stdout"), ("stderr", ".stderr"), ("metadata", ".metadata.json"),
            ("launch", ".ordinary.launch.json"), ("wait", ".ordinary.wait.json"))}
        subject = {"schema": runner.ORDINARY_LEAN_SUBJECT_SCHEMA, "mode": runner.ORDINARY_LEAN_MODE,
            "job": self.job, "canonical_command": self.job["command"], "actual_command": command,
            "cwd": str(self.root), "supervisor_pid": os.getpid(), "lean_num_threads": "1",
            "exit_path": self.exit.relative_to(self.root).as_posix(),
            "paths": {name: p.relative_to(self.root).as_posix() for name, p in wire_paths.items()},
            "inputs_before": inputs, "module_before": prepared["reference"]}
        digest = runner._ordinary_lean_digest(subject)
        launch = save(wire_paths["launch"], {"schema": runner.ORDINARY_LEAN_LAUNCH_SCHEMA,
            "subject_sha256": digest, "supervisor_pid": os.getpid(), "child_pid": pid,
            "child_creation_identity": identity, "popen_before_utc": before.isoformat(),
            "popen_after_utc": after.isoformat()})
        for name in ("stdout", "stderr"):
            wire_paths[name].write_bytes(b"SYNTHETIC V2 READER FIXTURE: NO NATIVE EXECUTION\n")
        if actual == 0:
            self.outputs_write()
        exited = datetime.now(timezone.utc).isoformat()
        wait = save(wire_paths["wait"], {"schema": runner.ORDINARY_LEAN_WAIT_SCHEMA,
            "subject_sha256": digest, "supervisor_pid": os.getpid(), "child_pid": pid,
            "creation_filetime_100ns": ticks, "actual_child_exit_code": actual,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "basis": "ORIGINAL_POPEN_WAIT"})
        artifact = leaf.finish(self.root, self.job, prepared, digest, wait, actual) if actual == 0 else None
        metadata = {"schema": runner.ORDINARY_LEAN_METADATA_SCHEMA, "state": "FINISHED",
            "subject": subject, "subject_sha256": digest, "child_pid": pid,
            "child_creation_identity": identity, "child_returncode": actual,
            "returncode_kind": "ACTUAL_CHILD_EXIT", "returncode": actual,
            "original_wait": wait, "launch": launch, "stdout": read(wire_paths["stdout"]),
            "stderr": read(wire_paths["stderr"]), "inputs_after": inputs,
            "child_start_observed_before_utc": before.isoformat(),
            "child_start_observed_after_utc": after.isoformat(),
            "child_exit_observed_after_utc": exited,
            "finished_at_utc": datetime.now(timezone.utc).isoformat(),
            "wait_timeout_count": 0, "errors": [], "build_observation": None,
            "native_identity_scope": "ORIGINAL_POPEN_HEAD_ONLY",
            "resource_quiescence_qualified": False, "runtime_qualified": False,
            "baseline_qualified": False, "module_artifacts": artifact}
        save(wire_paths["metadata"], metadata)
        return actual, metadata

    def terminal_fixture(self,actual):
        # Isolated structured dictionaries, never DB rows, events or credentials.
        # Only the origin loader and unchanged resource reader are substituted here.
        row=dict(self.job,cmd=json.dumps(self.job["command"]),content_fingerprint="ISOLATED FIXTURE",pid=os.getpid())
        self.job=native_records.ordinary_job_context(row)
        code,m=self.synthetic_module_metadata(actual)
        p=builds._ordinary_lean_paths(self.root,self.bid)
        def save(name,value):
            raw=runner._ordinary_lean_bytes(value);p[name].write_bytes(raw)
            return runner._ordinary_lean_read(self.root,p[name])[1]
        from datetime import timedelta
        now=datetime.fromisoformat(m["child_start_observed_before_utc"])
        a=now-timedelta(seconds=2);b=now-timedelta(seconds=1)
        delta=(a+timedelta(microseconds=1))-datetime(1601,1,1,tzinfo=timezone.utc)
        tick=((delta.days*86400+delta.seconds)*1000000+delta.microseconds)*10
        ident={"schema":"WINDOWS_PROCESS_HANDLE_IDENTITY_V1","status":"OBSERVED","pid":row["pid"],
            "creation_filetime_100ns":tick,"image_path":str(Path(__import__('sys').executable).resolve()),
            "observed_at_utc":b.isoformat(),"basis":"ORIGINAL_POPEN_HANDLE"}
        argv=[ident["image_path"],str(self.root/"tools/coordinator/build_runner.py"),str(self.exit),
              json.dumps(self.job["command"],ensure_ascii=True),"MAIN_CANONICAL_BUILDER",
              runner.ORDINARY_LEAN_MODE,json.dumps(self.job,ensure_ascii=True,sort_keys=True)]
        context={"schema":"ORDINARY_LEAN_CONTROLLER_CONTEXT_V2","job":self.job,"cwd":str(self.root),
            "supervisor_command":argv,"controller_pid":row["pid"]+901,"wait_sync":True,
            "observation_grant_sha256":None,"inputs_before":m["subject"]["inputs_before"][:-1],
            "native_identity_scope":"ORIGINAL_POPEN_HEAD_ONLY"}
        cref=save("context",context)
        launch={"schema":"ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2","context_sha256":cref["sha256"],
            "supervisor_pid":row["pid"],"native_identity":ident,
            "popen_before_utc":a.isoformat(),"popen_after_utc":b.isoformat()}
        lref=save("supervisor_launch",launch)
        wref=save("controller_wait",{"schema":"ORDINARY_LEAN_CONTROLLER_WAIT_V2",
            "context_sha256":cref["sha256"],"supervisor_pid":row["pid"],
            "creation_filetime_100ns":tick,"actual_supervisor_exit_code":code,
            "basis":"ORIGINAL_POPEN_WAIT","returncode_kind":"ACTUAL_SUPERVISOR_EXIT"})
        controller={"schema":"ORDINARY_LEAN_CONTROLLER_RESULT_V2","job":self.job,"state":"WAITED",
            "context":cref,"launch":lref,"handoff":None,"original_wait":wref,
            "supervisor_pid":row["pid"],"supervisor_creation_identity":ident,
            "popen_after_utc":b.isoformat(),"finished_at_utc":datetime.now(timezone.utc).isoformat(),
            "actual_supervisor_exit_code":code,"popen_entered":True,"pid_committed":True,
            "errors":[],"wait_timeout_count":0,"build_observation":None,
            "inputs_after":context["inputs_before"],"native_identity_scope":"ORIGINAL_POPEN_HEAD_ONLY",
            "resource_quiescence_qualified":False,"runtime_qualified":False,"baseline_qualified":False}
        save("controller",controller)
        receipt=self.exit.with_suffix(".fixture-resource.json");receipt.write_bytes(b"EXPLICIT ISOLATED RESOURCE READER SUBSTITUTE")
        resource={"binding":runner._ordinary_lean_read(self.root,receipt)[1],"reason":None,
            "peaks":{},"owned_descendants_quiescent":True}
        self.addCleanup(patch.stopall)
        # This suite explicitly substitutes original process/resource observation.
        # The version selector still reads an actual tiny private SQLite ledger.
        from contextlib import closing
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as fixture_db:
            fixture_db.execute("CREATE TABLE IF NOT EXISTS events(event_id INTEGER,event_type TEXT,build_id TEXT,payload TEXT)")
        patch.object(legacy_native_evidence,"check_source_origin",return_value=None).start()
        patch.object(build_terminal,'ordinary_runtime',return_value=runner).start()
        patch.object(resources,"validate_receipt",return_value=resource).start()
        return row,code,m

    def test_terminal_module_success_and_current_drift(self):
        row,code,m=self.terminal_fixture(0)
        r=build_terminal.terminal_observation(self.root,row,code)
        self.assertTrue(r["terminal"],r);self.assertEqual(r["child_returncode"],0)
        self.assertTrue(r["inputs_current"]);self.assertIsNotNone(r["module_artifact_observation"]["binding"])
        self.outputs["olean.private"].write_bytes(b"later changed artifact")
        r=build_terminal.terminal_observation(self.root,row,code)
        self.assertTrue(r["terminal"],r);self.assertFalse(r["inputs_current"])

    def test_terminal_module_nonzero_and_raw_tamper(self):
        row,code,m=self.terminal_fixture(7)
        r=build_terminal.terminal_observation(self.root,row,code)
        self.assertTrue(r["terminal"],r);self.assertEqual(r["child_returncode"],7)
        self.assertIsNone(r["module_artifact_observation"]["binding"])
        self.exit.with_suffix(".stderr").write_bytes(b"changed raw")
        self.assertFalse(build_terminal.terminal_observation(self.root,row,code)["terminal"])

    def test_terminal_module_snapshot_tamper_is_unknown(self):
        row,code,m=self.terminal_fixture(0)
        self.evidence["source"].write_bytes(b"tampered retained source")
        self.assertFalse(build_terminal.terminal_observation(self.root,row,code)["terminal"])

    def test_uninstalled_runner_origin_remains_rejected(self):
        with self.assertRaisesRegex(Exception,"RUNNER_HELPER_ORIGIN"):
            build_fingerprint.ordinary_runtime(self.root)


class UnstartedBuildControlTests(LeafFixture):
    """Real isolated SQLite only; no production row, native process or policy write."""
    def setUp(self):
        super().setUp()
        import store
        self.db=self.root/".coord/state.sqlite"
        self.request=self.root/"work/original-request.json"
        self.request.parent.mkdir(); self.request.write_bytes(b'{"fixture":"UNEXECUTED REQUEST"}\n')
        self.request_bytes=self.request.read_bytes()
        conn=store.connect(self.db)
        values={"build_id":self.bid,"class":"B1","cost":1,"state":"QUEUED",
            "target_key":"ISOLATED:NEVER_EXECUTED","cmd":json.dumps(["lake","env","lean","work/fixture.lean"]),
            "run_id":"ISOLATED-RUN","task_id":"ISOLATED-TASK","created_at":"2026-01-01T00:00:00Z",
            "content_key":"a"*64,"command_origin":"MAIN_CANONICAL_BUILDER",
            "build_kind":"LEAN_FILE","validated_target":"work/fixture.lean",
            "command_template_version":"BUILD_INTENT_V1","source_request_id":"BR-ISOLATED-REQUEST",
            "source_request_sha256":hashlib.sha256(self.request_bytes).hexdigest(),
            "source_fingerprint":"b"*64,"request_path":"work/original-request.json",
            "provenance_status":"MAIN_STRUCTURED_VALIDATED"}
        conn.execute("INSERT INTO builds("+",".join(values)+") VALUES("+",".join("?" for _ in values)+")",tuple(values.values()))
        conn.close()

    def row(self):
        import sqlite3
        with __import__("contextlib").closing(sqlite3.connect(self.db)) as c, c:
            c.row_factory=sqlite3.Row
            return dict(c.execute("SELECT * FROM builds WHERE build_id=?",(self.bid,)).fetchone())

    def events(self):
        import sqlite3
        with __import__("contextlib").closing(sqlite3.connect(self.db)) as c, c:
            c.row_factory=sqlite3.Row
            return [dict(r) for r in c.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",(self.bid,))]

    def update(self,**values):
        import sqlite3
        with __import__("contextlib").closing(sqlite3.connect(self.db)) as c, c:
            c.execute("UPDATE builds SET "+",".join(k+"=?" for k in values)+" WHERE build_id=?",(*values.values(),self.bid))

    def args(self,**changes):
        from argparse import Namespace
        return Namespace(**dict({"root":str(self.root),"db":str(self.db),"_control_plane":"main",
            "actor":"main","cancel_unstarted":self.bid,"expected_build_sha256":builds.build_cancel_binding(self.row()),
            "cancel_reason":"Actual resource-policy experiment is pending; request never started."},**changes))

    def reject(self,args,reason):
        before=self.row(); events=self.events()
        with patch.object(build_records,"emit") as out,patch.object(build_records,"emit_err") as error:
            self.assertNotEqual(builds.cmd_build_queue(args),0)
        messages="\n".join(str(x.args[0]) for x in [*out.call_args_list,*error.call_args_list])
        self.assertIn(reason,messages)
        self.assertEqual(self.row(),before);self.assertEqual(self.events(),events)
        self.assertEqual(self.request.read_bytes(),self.request_bytes)

    def test_cancel_queued_has_real_event_but_no_native_exit(self):
        before=self.row(); args=self.args()
        lock=self.root/".coord/unrelated-resource.lock";lock.write_bytes(b"DO NOT TOUCH")
        with patch.object(build_resource_native,'kill_pid',side_effect=AssertionError("no PID kill")), \
             patch.object(builds.subprocess,"Popen",side_effect=AssertionError("no native launch")), \
             patch.object(build_records,"emit"):
            self.assertEqual(builds.cmd_build_queue(args),0)
        after=self.row();self.assertEqual(after["state"],"CANCELLED")
        self.assertIsNone(after["exit_code"]);self.assertIsNone(after["pid"])
        self.assertEqual(after,dict(before,state="CANCELLED",finished_at=after["finished_at"]))
        self.assertEqual(self.request.read_bytes(),self.request_bytes);self.assertEqual(lock.read_bytes(),b"DO NOT TOUCH")
        self.assertEqual(list((self.root/".coord/build_exit").iterdir()),[])
        events=self.events();self.assertEqual(len(events),1)
        event=events[0];self.assertEqual(event["event_type"],"PROGRESS");self.assertEqual(event["agent"],"main")
        payload=json.loads(event["payload"])
        self.assertEqual(payload["kind"],"BUILD_UNSTARTED_CANCELLED")
        self.assertEqual(payload["evidence_mode"],"NOT_EXECUTED")
        self.assertIsNone(payload["actual_process_exit_code"])
        self.assertFalse(payload["execution_observed"]);self.assertFalse(payload["native_exit_record_created"])
        self.assertEqual(payload["before_build_sha256"],builds.build_cancel_binding(before))
        self.assertEqual(payload["after_build_sha256"],builds.build_cancel_binding(after))
        self.assertEqual(payload["source_request_sha256"],before["source_request_sha256"])

    def test_cancel_deferred_preserves_original_request_and_null_exit(self):
        self.update(state="DEFERRED")
        with patch.object(build_records,"emit"):
            self.assertEqual(builds.cmd_build_queue(self.args()),0)
        self.assertIsNone(self.row()["exit_code"])
        self.assertEqual(json.loads(self.events()[0]["payload"])["previous_state"],"DEFERRED")
        self.assertEqual(self.request.read_bytes(),self.request_bytes)

    def test_real_main_plane_and_explicit_actor_required_before_database(self):
        for changes in ({"_control_plane":"worker"},{"_control_plane":""},{"actor":"worker"},{"actor":None}):
            args=self.args(**changes)
            with self.subTest(changes=changes),patch.object(builds.sqlite3,"connect",side_effect=AssertionError("no database access")), \
                 patch.object(build_records,"emit"),patch.object(build_records,"emit_err"):
                self.assertNotEqual(builds.cmd_build_queue(args),0)

    def test_exact_row_binding_detects_content_or_request_drift(self):
        for field,value in (("content_key","c"*64),("source_request_sha256","d"*64)):
            args=self.args();old=self.row()[field];self.update(**{field:value})
            self.reject(args,"EXPECTED_BUILD_BINDING_CHANGED");self.update(**{field:old})

    def test_executing_and_terminal_states_are_never_cancelled(self):
        for state in ("RUNNING","DONE","FAILED","CANCELLED","PARKED"):
            self.update(state=state)
            self.reject(self.args(),"BUILD_NOT_UNSTARTED_QUEUE_STATE")
        self.update(state="QUEUED")

    def test_token_or_start_identity_refused(self):
        for field,value,reason in (("tokens",1,"BUILD_HAS_TOKENS"),("pid",12345,"BUILD_HAS_NATIVE_START_IDENTITY"),
                                  ("pid",0,"BUILD_HAS_NATIVE_START_IDENTITY"),("started_at","2026-01-01T00:01:00Z","BUILD_HAS_NATIVE_START_IDENTITY")):
            old=self.row()[field];self.update(**{field:value});self.reject(self.args(),reason);self.update(**{field:old})

    def test_existing_zero_nonzero_exit_or_finish_refused(self):
        for field,value in (("exit_code",0),("exit_code",7),("finished_at","2026-01-01T00:01:00Z")):
            old=self.row()[field];self.update(**{field:value});self.reject(self.args(),"BUILD_HAS_TERMINAL_EVIDENCE");self.update(**{field:old})

    def test_any_native_sidecar_including_empty_stdout_refused(self):
        for suffix in (".stdout",".ordinary.wait.json",".resources.json",".module.before.json",".unknown-future-evidence"):
            path=self.root/".coord/build_exit"/(self.bid+suffix);path.write_bytes(b"")
            self.reject(self.args(),"BUILD_HAS_NATIVE_SIDECAR");self.assertTrue(path.is_file());path.unlink()

    def test_granted_event_blocks_even_if_row_looks_unstarted(self):
        import sqlite3
        with __import__("contextlib").closing(sqlite3.connect(self.db)) as c, c:
            c.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
                      ("2026-01-01T00:01:00Z","BUILD_GRANTED","ISOLATED-TASK","ISOLATED-RUN",self.bid,"",'{}'))
        self.reject(self.args(),"BUILD_HAS_EXECUTION_EVENT")

    def test_invalid_or_partial_cancel_arguments_refused(self):
        for changes,reason in (({"cancel_unstarted":"../escape"},"EXACT_BUILD_ID_REQUIRED"),
            ({"cancel_unstarted":""},"EXACT_BUILD_ID_REQUIRED"),
            ({"expected_build_sha256":""},"EXACT_BINDING_AND_REASON_REQUIRED"),
            ({"cancel_reason":""},"EXACT_BINDING_AND_REASON_REQUIRED")):
            self.reject(self.args(**changes),reason)

    def test_event_failure_rolls_back_the_row(self):
        import sqlite3
        args=self.args()
        with patch.object(build_records,"emit_event",side_effect=sqlite3.OperationalError("fixture event failure")):
            self.reject(args,"fixture event failure")

    def test_listing_remains_read_only_and_exposes_exact_binding(self):
        before=self.row()
        with patch.object(build_records,"emit") as out,patch.object(builds,"connect",side_effect=AssertionError("no writable connect")):
            self.assertEqual(builds.cmd_build_queue(self.args(cancel_unstarted="",expected_build_sha256="",cancel_reason="")),0)
        text="\n".join(str(x.args[0]) for x in out.call_args_list)
        self.assertIn("CANCEL_BINDING_SHA256="+builds.build_cancel_binding(before),text)
        self.assertEqual(self.row(),before);self.assertEqual(self.events(),[])

    def test_exact_libcxx_bad_alloc_is_resource_failure_with_original_nonzero(self):
        raw=b"warning: observed package has local changes\nlibc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc\n"
        for code in (3221226505,1):
            self.assertEqual(resources.failure_kind(code,raw),"ENV_RESOURCE_FAILURE")
        self.assertIsNone(resources.failure_kind(0,raw));self.assertIsNone(resources.failure_kind(True,raw))
        self.assertEqual(resources.failure_kind(1,b"INTERNAL PANIC: out of memory\n"),"ENV_RESOURCE_FAILURE")

    def test_ordinary_lean_error_and_quoted_bad_alloc_stay_proof_failure(self):
        for raw in (b"error: unsolved goals\nG : Type\n", b"error: expected std::bad_alloc token\n",
                    b"example.lean:4:2: libc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc\n",
                    b'"libc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc"\n'):
            self.assertEqual(resources.failure_kind(1,raw),"LEAN_PROOF")
