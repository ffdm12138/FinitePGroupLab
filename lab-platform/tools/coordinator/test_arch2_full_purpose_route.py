"""Focused future tests for the explicit route and resource-only settlement.

Synthetic current Main grants/events and fake lock actuator only. No child,
Lean, Lake, real coordinator DB or lock is used. Paid native identity *validation*
is called on synthetic records; this is not native identity observation.
"""
from __future__ import annotations

from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import basis_generation as generation
import build_intent_policy as intent_policy
import basis_replay as replay
import arch2_replay_settlement as source_route

_IMPLEMENTATIONS = (
    source_route.MODULE_PATH, "tools/coordinator/basis_replay.py",
    "tools/coordinator/arch2_collector.py", "tools/coordinator/arch2_collector.lean",
    "tools/coordinator/basis_generation.py", "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/lean_resource_lock.py", "tools/coordinator/core.py",
    "tools/coordinator/store.py", "tools/coordinator/policy_update.py",
    "tools/coordinator/maintenance_journal.py",
    "tools/coordinator/stop_gate_control.py", "tools/coordinator/stop_gate_state.py", "tools/coordinator/execution_mode.py",
)


class Fixture:
    """Explicit synthetic authority/terminal fixture, never an A qualified context."""
    def __init__(self, actual=9, *, record_error=False, collector_error=False):
        permitted = Path(os.environ["FPG_ARCH2_ROUTE_FIXTURE_ROOT"]).resolve()
        if not permitted.is_dir():
            raise AssertionError("The future authorized fixture directory must already exist")
        self.stack = ExitStack()
        self.temp = tempfile.TemporaryDirectory(prefix="route-", dir=permitted)
        self.stack.callback(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        path = self.root / source_route.MODULE_PATH
        path.parent.mkdir(parents=True)
        source = Path(source_route.__file__).read_bytes()
        path.write_bytes(source)
        # Real copied __file__; never rewrite a module's origin to fool a guard.
        spec = importlib.util.spec_from_file_location("isolated_" + self.root.name.replace("-", "_"), path)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.m = self.module
        self.now = datetime.now(timezone.utc)
        self.iso = lambda seconds: (self.now + timedelta(seconds=seconds)).isoformat()
        for rel in _IMPLEMENTATIONS:
            candidate = self.root / rel
            if not candidate.exists():
                candidate.parent.mkdir(parents=True, exist_ok=True)
                candidate.write_bytes(("synthetic nonexecuted implementation marker " + rel).encode())
        # Independent fingerprint-only marker; not an implementation reference.
        (self.root / "tools/coordinator/build_runner.py").write_bytes(
            b"synthetic nonexecuted fingerprint runner marker")
        self.implementation_refs = [self.m.reference(self.root, p) for p in _IMPLEMENTATIONS]
        self.bid = "B-20261116T000000Z-00000001"
        self.directory = ".coord/arch2_direct/" + self.bid + "/"
        self.policy = self.write_json(self.m.MAIN + "SYNTHETIC_POLICY.json", {"unit_fixture": True})
        self.approval = self.write_json(self.m.MAIN + "SYNTHETIC_APPROVAL.json", {"unit_fixture": True})
        self.route = self.write_json(self.m.ROUTE_INDEX, {
            "schema": "ARCH2_FULL_PURPOSE_ROUTE_INDEX_V1", "target": self.m.TARGET,
            "purpose": self.m.PURPOSE, "policy": self.policy})
        tools = {}
        for name in ("lake", "lean", "leanchecker"):
            tool = self.root / "nonexecuted-bin" / (name + ".exe")
            tool.parent.mkdir(exist_ok=True)
            tool.write_bytes(("never executed " + name).encode())
            tools[name] = {"path": str(tool), "sha256": hashlib.sha256(tool.read_bytes()).hexdigest()}
        derived = self.write_json(".coord/derived.json", {"unit_fixture": True})
        self.static = {"schema": "ARCH2_DIRECT_STATIC_INPUTS_V1", "target": self.m.TARGET,
            "purpose": self.m.PURPOSE, "mode": self.m.MODE, "policy": self.policy,
            "collector_approval": self.approval, "implementation_refs": self.implementation_refs,
            "toolchain": {"pinned": "synthetic-unexecuted", "tools": tools}, "derived_config": derived}
        self.modules = ["Synthetic.Module" + str(i) for i in range(164)]
        self.snapshot = {"schema": "ARCH2_DIRECT_REQUEST_SNAPSHOT_V1", "target": self.m.TARGET,
            "purpose": self.m.PURPOSE, "mode": self.m.MODE, "policy": self.policy,
            "static_inputs": self.static, "snapshot_sha256": self.m.digest(self.static),
            "fingerprint_payload": {"schema": "ARCH2_DIRECT_FINGERPRINT_V1", "target": self.m.TARGET,
                "purpose": self.m.PURPOSE, "mode": self.m.MODE, "policy": self.policy,
                "static_inputs_sha256": self.m.digest(self.static)},
            "modules": self.modules, **self.m.LIMITS}
        self.fingerprint = {"class": "B2", "target": self.m.TARGET,
            "argv": ["BASIS_REPLAY_V1", self.m.TARGET], "basis_snapshot": self.snapshot,
            "toolchain_identity": self.static["toolchain"], "adapter_sha256": "a" * 64,
            "runner_sha256": "b" * 64, "arch2_collector": self.snapshot["fingerprint_payload"],
            "arch2_route_index": self.route}
        self.row = {"build_id": self.bid, "task_id": "ORIGINAL_TASK", "run_id": "ORIGINAL_RUN",
            "state": "FAILED", "tokens": 0, "exit_code": actual if actual else 2,
            "build_kind": "BASIS_REPLAY", "validated_target": self.m.TARGET,
            "class": "B2", "resource_class": "B2", "resource_tier": "HEAVY", "exclusive": 0,
            "weight": "LIGHT", "policy_version": intent_policy.BUILD_POLICY_VERSION,
            "scheduling_policy": "MAIN_BASIS_REPLAY_HEAVY", "verification_scope": "MODULE",
            "worker_id": "", "lease_id": "", "command_origin": "MAIN_CANONICAL_BUILDER",
            "provenance_status": "MAIN_STRUCTURED_VALIDATED",
            "cmd": json.dumps(["BASIS_REPLAY_V1", self.m.TARGET]), "pid": 2002,
            "source_request_sha256": "c" * 64, "source_fingerprint": self.m.digest(self.static),
            "content_key": self.m.digest(self.fingerprint),
            "content_fingerprint": json.dumps(self.fingerprint, ensure_ascii=False, sort_keys=True)}
        self.admission_value = {"schema": "ARCH2_DIRECT_COLLECTOR_ADMISSION_V1",
            "purpose": self.m.PURPOSE, "mode": self.m.MODE, "policy": self.policy,
            "collector_approval": self.approval, **{k: self.row[k] for k in
                ("build_id", "task_id", "run_id", "validated_target", "source_request_sha256", "content_key")},
            "static_inputs_sha256": self.m.digest(self.static),
            "command": ["BASIS_REPLAY_V1", self.m.TARGET]}
        self.admission = self.write_json(self.m.MAIN + "ADMISSION.json", self.admission_value)
        self.write_json(self.m.ADMISSION_INDEX, {"schema": "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX_V1",
                                               "admissions": [self.admission]})
        self.subject = {"schema": "ARCH2_DIRECT_INPUT_SUBJECT_V1", "static_inputs": self.static,
                        "admission": self.admission, "broker_build_id": self.bid}
        self.input = self.write_json(self.directory + "input.json", {
            "schema": "ARCH2_DIRECT_UNION_WIRE_V1", "mode": self.m.MODE,
            "subject_sha256": self.m.digest(self.subject)})
        self.argv = [tools["lake"]["path"], "-d", str(self.root), "-f",
            str(self.root / derived["path"]), "env", tools["lean"]["path"], "--run",
            str(self.root / "tools/coordinator/arch2_collector.lean"),
            self.m.MODE, str(self.root / self.input["path"])]
        log = self.root / (self.directory + "collector.log")
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_bytes((generation.LOG_HEADER + json.dumps({"role": self.m.ROLE, "argv": self.argv,
            "execution_status": "START_ATTEMPT"}) + "\n" + generation.LOG_FOOTER + str(actual) + "\n").encode())
        self.raw_ref = self.m.reference(self.root, self.directory + "collector.log")
        helper = self.m.reference(self.root, generation.COMMAND_IDENTITY_HELPER)
        command_digest = self.m.digest({"subject": self.subject, "input": self.input})
        spec = {"role": self.m.ROLE, "argv": self.argv, "path": log}
        subject = generation._command_subject(self.root, spec, command_digest, 2002, helper)
        identity = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED", "pid": 1001,
            "creation_filetime_100ns": generation._command_filetime(self.now + timedelta(seconds=-5.95)),
            "image_path": tools["lake"]["path"], "observed_at_utc": self.iso(-5.8),
            "basis": "ORIGINAL_POPEN_HANDLE"}
        self.meta = {"schema": generation.COMMAND_SCHEMA, "role": self.m.ROLE, "argv": self.argv,
            "cwd": str(self.root), "lean_num_threads": "1", "supervisor_pid": 2002, "child_pid": 1001,
            "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
            "execution_status": "EXECUTED", "child_start_observed_before_utc": self.iso(-6),
            "child_start_observed_after_utc": self.iso(-5.9),
            "child_exit_observed_after_utc": self.iso(-5), "finished_at_utc": self.iso(-4),
            "inputs_before_sha256": command_digest, "inputs_after_sha256": command_digest,
            "log_binding": self.raw_ref, "errors": ([{"stage": "INPUT_AFTER", "exception": "ValueError",
                "message": "synthetic diagnostic"}] if record_error else []),
            "combined_stdout_stderr": True, "effective_input_qualification": generation.LIMIT,
            "command_subject": subject, "command_sha256": self.m.digest(subject),
            "child_creation_identity": identity, "native_identity_helper": helper, "original_wait": None,
            "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS", "wait_timeout_count": 0}
        self.wait = {"schema": generation.COMMAND_WAIT_SCHEMA, "command_sha256": self.m.digest(subject),
            "child_pid": 1001, "creation_filetime_100ns": identity["creation_filetime_100ns"],
            "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
            "basis": "ORIGINAL_POPEN_WAIT"}
        self.record_code = generation.command_exit(self.meta)
        self.adapter_code = 2 if collector_error and self.record_code == 0 else self.record_code
        self.result = {"schema": "ARCH2_DIRECT_EXECUTION_RESULT_V1", "purpose": self.m.PURPOSE,
            "backend": "PINNED_EMPTY_KERNEL_DIRECT_UNION_REPLAY", "policy": self.policy,
            "admission": self.admission, "subject": self.subject, "input": self.input,
            "command": None, "command_record": self.meta, "actual_process_exit_code": actual,
            "actual_process_kind": "ACTUAL_CHILD_EXIT", "adapter_exit_code": self.adapter_code,
            "command_attempts": [], "no_further_children": True, "terminal_evidence_qualified": False,
            "finished_at_utc": self.meta["finished_at_utc"],
            "observed_environment_inventory_qualified": self.adapter_code == 0,
            "inventory": {"synthetic_not_qualified": True} if self.adapter_code == 0 else None,
            "validation_error": "synthetic recorder or collector refusal" if self.adapter_code != 0 else None,
            "external_source_artifact_bridge": False,
            "external_causal_evidence_requires_coverage_consumer": [], **self.m.LIMITS}
        self.rebind_record()
        self.failure = {"kind": "BUILD_RESULT_UNQUALIFIED", "exit_code": self.row["exit_code"],
            "supervisor_exit_observed": True, "supervisor_exit_code": self.adapter_code,
            "process_started": True, "execution_observed": False,
            "resource_lock_receipt_present": True, "resource_lock_released": False,
            "class": "B2", "content_key": self.row["content_key"],
            "content_fingerprint": self.row["content_fingerprint"]}
        holder = "BUILD:" + self.bid + ":B2"
        self.receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
            "holder": holder, "identity": {"dev": 1, "ino": 2, "size": len(holder.encode()),
                                        "mtime_ns": 3, "ctime_ns": 4}}
        self.context = {"task_id": "CURRENT_ACTION", "run_id": "CURRENT_RUN", "worker_id": "/fixture/worker",
                        "lease_id": "FIXTURE_LEASE", "fencing_generation": 7}
        self.make_db()
        self.grant = {"schema": self.m.GRANT_SCHEMA, "action": self.m.ACTION, "action_id": "RS-unit",
            "root": str(self.root), "target": self.m.TARGET, "purpose": self.m.PURPOSE,
            "mode": self.m.MODE, "issued_at": self.iso(-1), "expires_at": self.iso(299),
            "execution_context": self.context,
            "expected_build": {"build_id": self.bid, "row_sha256": self.m.digest(self.row)},
            "route_index": self.route, "policy": self.policy, "admission": self.admission,
            "input": self.input, "result": self.result_ref,
            "original_grant_event": self.event_ref(1), "failed_result_event": self.event_ref(2),
            "resource_lock_receipt": self.receipt, "implementation_refs": self.implementation_refs,
            "quiescence_confirmed": True, **self.m.LIMITS}
        self.grant_ref = self.write_json(self.m.MAIN + "GRANT.json", self.grant)
        self.authorize()
        self.before_row = self.db_row()
        self.old_events = self.events()
        self.release = mock.Mock(return_value=True)
        self.gates = {"policy": "", "stop": "", "mode": "STABLE", "target": ""}
        def meta_get(conn, key, default=None):
            row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return default if row is None else row[0]
        def emit_event(conn, kind, **kwargs):
            assert kind == "PROGRESS"
            return self.insert_event(conn, kind, kwargs["payload"], self.iso(0),
                kwargs["task_id"], kwargs["run_id"], kwargs["build_id"], kwargs.get("agent",""))
        self.emit_event = mock.Mock(side_effect=emit_event)
        services = {
            "store": SimpleNamespace(begin_immediate=lambda c: c.execute("BEGIN IMMEDIATE"),
                emit_event=self.emit_event, meta_get=meta_get,
                connect=mock.Mock(side_effect=AssertionError("store.connect is forbidden"))),
            "core": SimpleNamespace(EXECUTION_TRANSITION_STATE_META="fixture.state",
                                    EXECUTION_TRANSITION_TARGET_META="fixture.target"),
            "execution_mode": SimpleNamespace(transition_state=lambda c:self.gates["mode"],
                transition_target=lambda c:self.gates["target"], JOURNAL_REL=Path(".coord/mode.json"),
                LOCK_REL=Path(".coord/mode.lock")),
            "policy_update": SimpleNamespace(pending_policy_update=lambda r:self.gates["policy"]),
            "stop_gate_control": SimpleNamespace(pending_stop_gate=lambda r:self.gates["stop"]),
            "lean_resource_lock": SimpleNamespace(release=self.release),
        }
        self.services = services
        owners = {"policy_update": "maintenance_journal", "stop_gate_control": "stop_gate_state",
                  "build_resources": "broker"}
        for name, value in services.items():
            self.stack.enter_context(mock.patch.object(self.m, owners.get(name, name), value))

    def __enter__(self): return self
    def __exit__(self, *args): self.stack.close()

    def write_json(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.m.canonical(value) + b"\n")
        return self.m.reference(self.root, relative)

    def connection(self):
        conn = sqlite3.connect(self.root / ".coord/state.sqlite")
        conn.row_factory = sqlite3.Row
        return conn

    def make_db(self):
        (self.root / ".coord").mkdir(exist_ok=True)
        with closing(self.connection()) as conn:
            columns = ",".join('"' + k + '" ' + ("INTEGER" if type(v) is int else "TEXT")
                               for k,v in self.row.items())
            conn.execute("CREATE TABLE builds(" + columns + ")")
            conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")",
                         list(self.row.values()))
            conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,event_type TEXT,"
                         "task_id TEXT,run_id TEXT,build_id TEXT,agent TEXT,object_id TEXT,payload TEXT)")
            conn.execute("CREATE TABLE tasks(task_id TEXT,state TEXT,owner_run_id TEXT,heartbeat TEXT)")
            conn.execute("INSERT INTO tasks VALUES(?,?,?,?)",
                         (self.context["task_id"],"RUNNING",self.context["run_id"],self.iso(-0.5)))
            conn.execute("CREATE TABLE worker_leases(lease_id TEXT,task_id TEXT,run_id TEXT,worker_id TEXT,"
                         "state TEXT,issued_at TEXT,expires_at TEXT,last_heartbeat TEXT,fencing_generation INTEGER)")
            conn.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?)",
                (self.context["lease_id"],self.context["task_id"],self.context["run_id"],self.context["worker_id"],
                 "ACTIVE",self.iso(-100),self.iso(600),self.iso(-0.5),7))
            conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
            conn.executemany("INSERT INTO meta VALUES(?,?)",[("fixture.state","STABLE"),("fixture.target","")])
            self.insert_event(conn,"BUILD_GRANTED",{"drain":True,"class":"B2",
                "resource_lock_receipt":self.receipt},self.iso(-7),"ORIGINAL_TASK","ORIGINAL_RUN",self.bid,"")
            self.insert_event(conn,"PROGRESS",self.failure,self.iso(-3),"ORIGINAL_TASK","ORIGINAL_RUN",self.bid,"")
            conn.commit()

    def insert_event(self, conn, kind, payload, at, task, run, build, agent):
        return conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload)"
            " VALUES(?,?,?,?,?,?,?,?)",(at,kind,task,run,build,agent,"",json.dumps(payload))).lastrowid

    def event_ref(self, event_id):
        with closing(self.connection()) as conn:
            row=dict(conn.execute("SELECT * FROM events WHERE event_id=?",(event_id,)).fetchone())
        return {"event_id":event_id,"row_sha256":self.m.digest(row)}

    def authorize(self):
        payload={"kind":self.m.AUTHORIZATION_KIND,"grant":self.grant_ref,"action":self.m.ACTION,
            "action_id":self.grant["action_id"],"target":self.m.TARGET,"purpose":self.m.PURPOSE,
            "build_id":self.bid,"execution_context":self.context,**self.m.LIMITS}
        with closing(self.connection()) as conn:
            self.authorization_id=self.insert_event(conn,"PROGRESS",payload,self.iso(-0.5),
                self.context["task_id"],self.context["run_id"],self.bid,"main")
            conn.commit()

    def rebind_record(self):
        self.meta["original_wait"]=self.write_json(self.directory+"collector.wait.json",self.wait)
        meta_ref=self.write_json(self.directory+"collector.process.json",self.meta)
        command={"role":self.m.ROLE,"argv":self.argv,**self.raw_ref,"metadata":meta_ref,
                 "exit_code":self.meta["actual_child_exit_code"],"execution_status":"EXECUTED"}
        self.result["command"]=command
        self.result["command_record"]=self.meta
        self.result["command_attempts"]=[{"record":self.meta,"reference":command,
                                         "adapter_exit_code":self.record_code}]
        self.result_ref=self.write_json(self.directory+"result.json",self.result)
        if hasattr(self,"grant"): self.grant["result"]=self.result_ref

    def db_row(self):
        with closing(self.connection()) as conn:
            return dict(conn.execute("SELECT * FROM builds WHERE build_id=?",(self.bid,)).fetchone())

    def events(self):
        with closing(self.connection()) as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY event_id")]

    def terminal(self):
        self.grant["result"]=self.result_ref
        return self.m.terminal_evidence(self.root,self.grant,self.row,self.failure)

    def validate(self):
        with closing(self.m._open_db(self.root)) as conn:
            return self.m._validated_context(self.root,conn,self.grant_ref,self.authorization_id,self.now)


class FullPurposeRouteTests(unittest.TestCase):
    def test_full_route_index_and_legacy_dispatch(self):
        with Fixture() as f:
            contract = {"purpose":f.m.PURPOSE,"mode":f.m.MODE,"modules":f.modules}
            context = {"asset_id":f.m.TARGET,"contract":contract,"snapshot":f.snapshot}
            collector = SimpleNamespace(broker_context=mock.Mock(return_value=context))
            with mock.patch.object(f.m, "collector", collector), \
                 mock.patch.object(replay, "full_route", f.m), \
                 mock.patch.object(replay, "_static_arch2_replay_settlement", f.m):
                self.assertEqual(replay.load_asset(f.root,f.m.TARGET),context)
                valid = replay.validate_replay_target(f.root,f.m.TARGET)
                self.assertEqual(valid[:3],(True,"",f.m.TARGET))
                self.assertEqual(valid[3],f.root/f.m.ROUTE_INDEX)
                collector.broker_context.assert_called_with(f.root,f.policy)
                # The old branch still reads its actual isolated registry.
                old = {"asset_id":"LEGACY","modules":["Synthetic.Legacy"],"declarations":["Legacy.theorem"]}
                f.write_json(replay.PORTFOLIO,{"assets":[old]})
                for name in ("objects","object_gates"):
                    p=f.root/"docs/registry"/(name+".jsonl")
                    p.write_bytes(b"")
                with mock.patch.object(replay,"inventory",return_value={"modules":{"Synthetic.Legacy":{}}}), \
                     mock.patch.object(replay,"asset_snapshot",return_value={"snapshot_sha256":"legacy"}):
                    self.assertEqual(replay.load_asset(f.root,"LEGACY"),
                                     {"asset_id":"LEGACY","contract":old,
                                      "snapshot":{"snapshot_sha256":"legacy"}})
                f.write_json(f.m.ROUTE_INDEX,{"schema":"wrong","target":f.m.TARGET,
                    "purpose":f.m.PURPOSE,"policy":f.policy})
                with self.assertRaisesRegex(ValueError,"ROUTE_INDEX"):
                    replay.load_asset(f.root,f.m.TARGET)

    def test_fingerprint_and_running_validation_have_no_future_event_dependency(self):
        with Fixture() as f:
            context={"asset_id":f.m.TARGET,
                "contract":{"purpose":f.m.PURPOSE,"mode":f.m.MODE,"modules":f.modules},
                "snapshot":f.snapshot}
            expected={"schema":"ARCH2_DIRECT_RUNNING_ZERO_EVIDENCE_V1",
                      "result":f.result_ref,"input":f.input,"actual_process_exit_code":0}
            collector=SimpleNamespace(broker_context=mock.Mock(return_value=context),
                                      validate_running_result=mock.Mock(return_value=expected))
            with mock.patch.object(f.m, "collector", collector), \
                 mock.patch.object(replay, "full_route", f.m), \
                 mock.patch.object(f.m.replay,"toolchain_identity",return_value=f.static["toolchain"]):
                key,raw=replay.replay_fingerprint(f.root,f.m.TARGET)
                payload=json.loads(raw)
                self.assertEqual(key,f.m.digest(payload))
                self.assertEqual(payload["arch2_collector"],f.snapshot["fingerprint_payload"])
                self.assertEqual(payload["arch2_route_index"],f.route)
                self.assertNotIn("admission",payload)
                self.assertNotIn("build_id",payload)
                row={**f.row,"state":"RUNNING"}
                evidence=replay.validate_replay_result(f.root,row)
                self.assertEqual(evidence,{k:f.result_ref[k] for k in ("path","sha256")})
                collector.validate_running_result.assert_called_once_with(
                    f.root,f.policy,f.admission,f.input,f.result_ref)
                with self.assertRaisesRegex(ValueError,"RUNNING_BROKER_ROW"):
                    f.m.validate_running_broker_result(f.root,{**row,"state":"DONE"})

    def test_broker_preserves_child_recorder_and_collector_exit_layers(self):
        with Fixture() as f:
            prepared={"subject":f.subject,"input":f.input,"request":{}}
            collector=SimpleNamespace(prepare_input=mock.Mock(return_value=prepared),execute=mock.Mock())
            with mock.patch.object(f.m, "collector", collector), \
                 mock.patch.object(f.m.replay, "read_running_replay_job", return_value=f.row) as checked, \
                 mock.patch.object(f.m.replay, "bind_running_replay_inputs") as bound, \
                 mock.patch.object(f.m, "load_broker_context", return_value={"snapshot": f.snapshot}), \
                 mock.patch.object(f.m, "full_replay_fingerprint", return_value=(f.row["content_key"], f.row["content_fingerprint"])):
                for actual,adapter,expected in ((9,9,9),(0,2,2),(0,0,0)):
                    with self.subTest(actual=actual,adapter=adapter):
                        collector.execute.return_value={"result":{},"result_reference":f.result_ref,
                            "actual_process_exit_code":actual,"adapter_exit_code":adapter}
                        self.assertEqual(f.m.execute_broker(f.root,f.m.TARGET,f.bid),expected)
                for actual,adapter,reason in ((None,0,"UNKNOWN_CANNOT_RETURN_ZERO"),
                                             (9,2,"NONZERO_REWRITTEN"),(True,0,"EXECUTION_INTEGER")):
                    with self.subTest(refusal=reason):
                        collector.execute.return_value={"result":{},"result_reference":f.result_ref,
                            "actual_process_exit_code":actual,"adapter_exit_code":adapter}
                        with self.assertRaisesRegex(ValueError,reason):
                            f.m.execute_broker(f.root,f.m.TARGET,f.bid)
                checked.assert_called_with(f.root,f.m.TARGET,f.bid)
                bound.assert_called_with(f.root, f.row, source_fingerprint=f.snapshot["snapshot_sha256"],
                    content_key=f.row["content_key"], content_fingerprint=f.row["content_fingerprint"])

    def test_terminal_accepts_real_integer_shapes_without_zero_qualification(self):
        for actual,recorder_error,collector_error,record_code,outer_code in (
            (9,False,False,9,9),(0,True,False,2,2),(0,False,True,0,2),(0,False,False,0,0)):
            with self.subTest(actual=actual,record=record_code,outer=outer_code), \
                 Fixture(actual,record_error=recorder_error,collector_error=collector_error) as f, \
                 mock.patch.object(generation,"validate_command",
                                   side_effect=AssertionError("zero validator must not qualify termination")):
                proof=f.terminal()
                self.assertEqual(proof["actual_child_exit_code"],actual)
                self.assertEqual(proof["record_adapter_exit_code"],record_code)
                self.assertEqual(proof["actual_supervisor_exit_code"],outer_code)
                self.assertEqual(proof["original_failed_exit_code"],f.row["exit_code"])
                self.assertTrue(proof["original_popen_termination_observed"])
                self.assertFalse(proof["resource_domain_termination_observed"])
                self.assertFalse(proof["ARCH2"])
                self.assertFalse(proof["runtime_qualified"])
                self.assertEqual(proof["proof_kind"],"NONE")

    def test_rebound_terminal_attacks_hit_semantic_guards(self):
        def wrong_wait(f):
            f.wait["actual_child_exit_code"]=8
            f.rebind_record()
        def wrong_birth(f):
            ticks=generation._command_filetime(f.now+timedelta(seconds=-5.5))
            f.meta["child_creation_identity"]["creation_filetime_100ns"]=ticks
            f.wait["creation_filetime_100ns"]=ticks
            f.rebind_record()
        def wrong_image(f):
            f.meta["child_creation_identity"]["image_path"]=str(f.root/"nonexecuted-bin/lean.exe")
            f.rebind_record()
        def unknown_native(f):
            f.meta["child_creation_identity"]["status"]="UNAVAILABLE"
            f.rebind_record()
        def unknown_wait(f):
            f.meta["actual_child_exit_code"]=None
            f.meta["returncode_kind"]="UNKNOWN"
            f.result["actual_process_exit_code"]=None
            f.result["actual_process_kind"]="UNKNOWN"
            f.record_code=generation.command_exit(f.meta)
            f.rebind_record()
        for mutate,reason in ((wrong_wait,"ORIGINAL_INTEGER_WAIT"),
            (wrong_birth,"COMMAND_NATIVE_TIME_ORDER"),(wrong_image,"COMMAND_NATIVE_IMAGE"),
            (unknown_native,"COMMAND_NATIVE_IDENTITY"),(unknown_wait,"CURRENT_COMMAND_TERMINAL")):
            with self.subTest(mutation=mutate.__name__),Fixture() as f:
                mutate(f)
                # All affected raw metadata/result references really rebound.
                self.assertEqual(f.m.reference(f.root,f.result_ref["path"]),f.result_ref)
                with self.assertRaisesRegex(ValueError,reason): f.terminal()
        for key,value,reason in (("command",None,"COMPLETE_COMMAND_REFERENCE_REQUIRED"),
                                 ("no_further_children",False,"CLOSED_TERMINAL_RESULT")):
            with self.subTest(field=key),Fixture() as f:
                f.result[key]=value
                if key=="command": f.result["command_attempts"][0]["reference"]=None
                f.result_ref=f.write_json(f.directory+"result.json",f.result)
                with self.assertRaisesRegex(ValueError,reason): f.terminal()
        with Fixture() as f:
            f.result["command_attempts"].append(copy.deepcopy(f.result["command_attempts"][0]))
            f.result_ref=f.write_json(f.directory+"result.json",f.result)
            with self.assertRaisesRegex(ValueError,"SINGLE_CLOSED_ATTEMPT"): f.terminal()

    def test_current_full_route_refusal_preserves_authority_and_mode_gates(self):
        with Fixture() as f:
            with self.assertRaisesRegex(ValueError, "FULL_BUILD_FORBIDDEN_R12:FULL_REPLAY"):
                intent_policy.build_policy("BASIS_REPLAY", f.m.TARGET)
            predicate = f.m.collector.canonical_replay_row_policy
            with mock.patch.object(f.m.collector, "canonical_replay_row_policy", wraps=predicate) as checked:
                with self.assertRaisesRegex(ValueError, "FAILED_BUILD_CONTRACT"):
                    f.validate()
            checked.assert_called_once_with(f.row, f.m.TARGET)
        mutations=(
            ("UPDATE worker_leases SET fencing_generation=8","CURRENT_EXECUTION_IDENTITY"),
            ("UPDATE worker_leases SET state='EXPIRED'","CURRENT_EXECUTION_IDENTITY"),
            ("UPDATE tasks SET owner_run_id='FOREIGN_RUN'","CURRENT_EXECUTION_IDENTITY"),
            ("UPDATE events SET agent='worker' WHERE event_id=3","MAIN_AUTHORIZATION_EVENT"),
            ("DELETE FROM events WHERE event_id=3","AUTHORIZATION_EVENT_ABSENT"),
            ("UPDATE builds SET tokens=1","ACTIVE_BUILD_OR_TOKENS"),
            ("DELETE FROM meta WHERE key='fixture.state'","MODE_METADATA_EXPLICIT"))
        for sql,reason in mutations:
            with self.subTest(sql=sql),Fixture() as f:
                with closing(f.connection()) as conn:
                    conn.execute(sql); conn.commit()
                with self.assertRaisesRegex(ValueError,reason): f.validate()
        for gate,value,reason in (("policy","CORRUPT_PENDING_MARKER","POLICY_PENDING"),
            ("stop","STOP-PENDING","STOP_PENDING"),("mode","QUIESCE_PENDING","MODE_TRANSITION"),
            ("target","OTHER","MODE_TRANSITION")):
            with self.subTest(gate=gate),Fixture() as f:
                f.gates[gate]=value
                with self.assertRaisesRegex(ValueError,reason): f.validate()
        # The acquired-receipt refusal is exercised on the current generation
        # path by GenerationResourceSettlementTests.test_original_acquired_receipt_required.
        # The forbidden full-route path cannot reach that deeper old branch.
        with Fixture() as f:
            with closing(f.connection()) as conn:
                conn.execute("UPDATE worker_leases SET expires_at=?",(f.iso(-1),));conn.commit()
            with self.assertRaisesRegex(ValueError,"STALE_EXECUTION_IDENTITY"): f.validate()

    def test_retained_head_terminal_cannot_reopen_full_route_settlement(self):
        for actual in (0, 9):
            with self.subTest(actual=actual), Fixture(actual) as f:
                head = f.terminal()
                self.assertTrue(head["original_popen_termination_observed"])
                self.assertEqual(head["native_identity_scope"], "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS")
                self.assertFalse(head["resource_domain_termination_observed"])
                with self.assertRaisesRegex(ValueError, "FAILED_BUILD_CONTRACT"):
                    f.validate()
                opened = []
                original_open_db = f.m._open_db
                def open_db(root, *, writable=False):
                    opened.append(writable)
                    if writable:
                        raise AssertionError("No writable DB for the forbidden full route")
                    return original_open_db(root, writable=False)
                with mock.patch.object(f.m, "_open_db", side_effect=open_db), \
                     mock.patch.object(f.m, "_write_new", side_effect=AssertionError("No receipt writes")) as write, \
                     mock.patch.object(Path, "mkdir", side_effect=AssertionError("No action directory")):
                    with self.assertRaisesRegex(ValueError, "FAILED_BUILD_CONTRACT"):
                        f.m.settle_resources(f.root, f.grant_ref, f.authorization_id, apply=True)
                self.assertTrue(opened)
                self.assertFalse(any(opened))
                write.assert_not_called()
                f.release.assert_not_called()
                f.emit_event.assert_not_called()
                f.services["store"].connect.assert_not_called()
                self.assertEqual(f.db_row(), f.before_row)
                self.assertEqual(f.events(), f.old_events)
                self.assertFalse((f.root / (f.m.MAIN + "resource_settlement_" + f.grant["action_id"])).exists())

    def test_shape_only_receipt_event_or_bool_cannot_reopen_full_route(self):
        for mode in ("extra_receipt", "receipt_as_bool", "valid_bool"):
            with self.subTest(mode=mode), Fixture() as f:
                fake = f.write_json(f.m.MAIN + "SHAPE_ONLY_QUIESCENCE.json", {
                    "schema": "ARBITRARY_RESOURCE_DOMAIN_TERMINAL", "complete": True,
                    "build_id": f.bid, "actor": "main", "processes": []})
                if mode == "extra_receipt":
                    f.grant["resource_domain_receipt"] = fake
                elif mode == "receipt_as_bool":
                    f.grant["quiescence_confirmed"] = fake
                f.grant_ref = f.write_json(f.m.MAIN + "GRANT.json", f.grant)
                # Even a new actual synthetic Main event pinning these bytes
                # cannot reopen the forbidden full-route settlement path.
                f.authorize()
                original = f.db_row()
                events = f.events()
                reason = ("SETTLEMENT_GRANT_FIELDS" if mode == "extra_receipt" else
                          "SETTLEMENT_GRANT" if mode == "receipt_as_bool" else
                          "FAILED_BUILD_CONTRACT")
                with mock.patch.object(Path, "mkdir", side_effect=AssertionError("No mutation")):
                    with self.assertRaisesRegex(ValueError, reason):
                        f.m.settle_resources(f.root, f.grant_ref, f.authorization_id, apply=True)
                f.release.assert_not_called()
                f.emit_event.assert_not_called()
                self.assertEqual(f.db_row(), original)
                self.assertEqual(f.events(), events)


if __name__ == "__main__":
    unittest.main()
