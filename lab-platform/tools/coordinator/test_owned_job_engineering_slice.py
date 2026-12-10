r"""Narrow pure tests for the engineering pre-ACK release gate.

Only TemporaryDirectory files and a private real SQLite database are written.
No process is spawned and no Win32 API is called. Production functions are
AST-loaded; the installed-path locator, stage authority, row projection, event
sink, and process observations are explicit test seams. cmd_release,
clear_runtime and the lease/slot mutation functions are actual source bodies.
The current-owner checker is also its actual source body. These are synthetic
authority/OS fixtures, not production ACKs or official ledger acceptance.

Run: python -B test_owned_job_engineering_slice.py
Installed source: add --coordinator-dir C:\work\project\tools\coordinator
"""
from __future__ import annotations
import build_task_scope
import owned_native_records

import argparse
import ast
import copy
from contextlib import closing, nullcontext
from datetime import datetime, timezone
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import types
from typing import Any, Optional
import unittest
from unittest.mock import patch



PARSER = argparse.ArgumentParser(add_help=False)
PARSER.add_argument("--coordinator-dir", type=Path)
OPTIONS, REST = PARSER.parse_known_args()
HERE = Path(__file__).resolve().parent
COORD = (OPTIONS.coordinator_dir or HERE).resolve()
RELATED = HERE.parent
RUNNER = (COORD / "build_runner.py" if (COORD / "build_runner.py").is_file()
          else RELATED / "production_wiring_candidate/build_runner.py")
PROTOCOL = (COORD / "owned_job_production_protocol.py" if (COORD / "owned_job_production_protocol.py").is_file()
            else RELATED / "owned_job_integration_candidate/owned_job_production_protocol.py")
AUTHORITY = (COORD / "frontier_authority.py" if (COORD / "frontier_authority.py").is_file()
             else RELATED / "owned_job_integration_candidate/reference_frontier_authority.py")
RELEASE_SOURCE = COORD if (COORD / "tasks.py").is_file() else HERE / "baseline"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sp = load("stage_policy", COORD / "stage_policy.py")
certification_tasks = load("certification_task_contract", COORD / "certification_task_contract.py")
p = load("owned_job_production_protocol", PROTOCOL)


def extract(path, names, env):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if
             isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names
             or isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), env)


def connect(database, *_args):
    conn = sqlite3.connect(database, timeout=0.05)
    conn.row_factory = sqlite3.Row
    return conn


def connect_ro(database):
    conn = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=0.05)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def compact_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


class Fixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="owned-engineering-pure-",
                                                dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.root = Path(self.temp.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        for rel in (".coord/build_exit", "tools/coordinator", "work/transactions", "work/receipts"):
            (self.root / rel).mkdir(parents=True)
        self.tid = "TASK-FRONTIER-20261125-R122-P02-R133-NATIVE-ENGINEERING-PURE-01"
        self.run = "PURE-RUN"
        self.directory = "work/session/PURE/native-engineering-release01/"
        self.target = self.directory + "native_engineering_leaf.lean"
        (self.root / self.directory).mkdir(parents=True)
        (self.root / self.target).write_bytes(sp.NATIVE_ENGINEERING_SOURCE)
        self.card = {
            "task_id": self.tid, "lane": "verification", "task_class": "INTEGRATION",
            "target": self.target, "build_class": "B1", "value_ref": sp.PERF_PLAN,
            "route_key": sp.NATIVE_ENGINEERING_ROUTE + sp.NATIVE_ENGINEERING_SOURCE_SHA,
            "owner_role": "CHILD_WORKER", "requires_proof_route": False, "promotion_candidate": "NO",
            "read_set": [sp.PERF_PLAN], "write_set": [self.directory, "work/resume/" + self.tid + ".md"],
            "expected_artifact": self.directory + "result.json", "state": "READY",
            "blocker": "", "claimed_at": "", "heartbeat": "", "owner_run_id": "",
            "deliverable": "Engineering-only official pre-ACK release; no mathematical proof."
        }
        self.ns = env = dict(Path=Path, os=os, re=re, stat=stat, json=json, hashlib=hashlib,
            sqlite3=sqlite3, datetime=datetime, timezone=timezone, argparse=argparse, subprocess=subprocess,
            time=time, PolicyError=ValueError, CLAIM_FAIL=2, Optional=Optional, Any=Any)
        runner = dict(env)
        extract(COORD / "build_evidence_io.py", {"_ordinary_lean_need", "_ordinary_lean_json", "_ordinary_lean_bytes",
                        "_ordinary_lean_read", "_ordinary_lean_persist"}, runner)
        self.image = str((self.root / "fake-lake.exe").resolve())
        self.api = types.SimpleNamespace(
            **{k: v for k, v in runner.items() if k.startswith("_ordinary_lean_")},
            shutil=types.SimpleNamespace(which=lambda *_a, **_k: self.image))
        names = {"_owned_engineering_build", "_owned_engineering_paths", "_owned_engineering_selection",
            "_owned_engineering_validate_selection", "_owned_engineering_release_observation",
            "_owned_engineering_preack_barrier", "_owned_lean_authorize_launch",
            "_ordinary_lean_paths", "_owned_lean_paths", "_ordinary_lean_absent", "_ordinary_lean_write",
            "_recorded_intent_command", "parse_build_argv",
            "_main_killed_json_object", "_OWNED_ENGINEERING_SPEC_SCHEMA", "_OWNED_ENGINEERING_HANDSHAKE_SECONDS"}
        extract(COORD / "builds.py", names, env)
        extract(COORD / "owned_native_records.py", {"_ordinary_lean_paths", "_owned_lean_paths", "parse_build_argv"}, env)
        extract(COORD / "build_intent_policy.py", {"_recorded_intent_command"}, env)
        extract(COORD / "build_evidence_io.py", {"_main_killed_json_object"}, env)
        env["native_records"] = owned_native_records
        import build_intent_policy
        env["intent"] = build_intent_policy
        env.update(_owned_lean_api=lambda root: (self.api, p),
            _recorded_build_policy=lambda *_a: {"resource_class": "B1"}, resources=types.SimpleNamespace(),
            connect=connect, connect_read_only=connect_ro, begin_immediate=lambda c: c.execute("BEGIN IMMEDIATE"),
            rollback=lambda c: c.rollback(), emit=lambda *_a: None, emit_err=lambda *_a: None,
            require_main_actor=lambda args, action: args.actor == "main", _paid_batch_owner=lambda: None,
            _broker_wall_budget=lambda *_a: None, _owned_lean_resume_resource_failures=lambda *_a: [],
            ingest_pending_build_requests=lambda *_a: [], apply_memory_tick=lambda *_a: None,
            memory_state=lambda *_a: "GREEN", reap_finished_and_sweep_ghosts=lambda *_a, **_k: (0, 0, 0),
            _prepare_finished_builds=lambda *_a, **_k: nullcontext())
        bridge = types.ModuleType("builds")
        bridge.__dict__.update(env)
        bridge.__file__ = str(self.root / "tools/coordinator/builds.py")
        self.bridge = bridge
        authority = types.ModuleType("frontier_authority")
        authority.__dict__.update(copy=copy, datetime=datetime, timezone=timezone,
            load_policy=lambda root: {"EXECUTION_MODE": "THUNDER"}, parse_iso=lambda s: datetime.fromisoformat(s),
            fc=types.SimpleNamespace(FrontierError=ValueError, digest=compact_hash,
                                     _raw=lambda row: json.loads(row["jsonl_raw"])))
        extract(AUTHORITY, {"_require", "current_owner_binding"}, authority.__dict__)
        extract(COORD / "task_admission_identity.py", {"RUNTIME_FIELDS", "task_contract"}, authority.__dict__)
        self.authority = authority
        store = types.ModuleType("store")
        store.rec_to_row = lambda card: self.project_card(card)
        self.modules = patch.dict(sys.modules, {"builds": bridge, "frontier_authority": authority, "store": store})
        self.modules.start()
        self.dispatch = types.ModuleType("owned_engineering_dispatch_fixture")
        self.dispatch.__dict__.update(broker=bridge,
                                      build_recovery=types.SimpleNamespace(reap_finished_and_sweep_ghosts=lambda *_a, **_k: (0, 0, 0)),
                                      Path=Path, Any=Any, nullcontext=nullcontext,
                                      dataclass=dataclass, field=field)
        self.dispatch_module = patch.dict(sys.modules, {self.dispatch.__name__: self.dispatch})
        self.dispatch_module.start()
        extract(COORD / "build_dispatch.py", {
            "_DrainOptions", "_DrainStats", "_GrantedBuild", "_drain_options",
            "_prepare_requests", "_select_candidates", "_admission_policy", "_commit_grant",
            "_admit_candidate", "_execute_granted", "_retired_drain_mode",
            "_finish_drain", "_build_drain"}, self.dispatch.__dict__)
        self.stage = patch.object(sp, "current_stage", lambda *_a: sp.StageSnapshot(sp.STAGE_B, "PURE", True, sp.PERF_UNPAID))
        self.stage.start()
        self.commit_card()
        self.job = {"schema": "ORDINARY_LEAN_JOB_CONTEXT_V2", "build_id": "B-20261125T000000Z-1234abcd",
            "build_kind": "LEAN_FILE", "validated_target": self.target, "class": "B1",
            "command_origin": "MAIN_CANONICAL_BUILDER", "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
            "content_key": "PURE-CONTENT", "source_fingerprint": sp.NATIVE_ENGINEERING_SOURCE_SHA,
            "task_id": self.tid, "run_id": self.run, "worker_id": "PURE-WORKER", "lease_id": "PURE-LEASE",
            "source_request_id": "PURE-REQUEST", "source_request_sha256": "a" * 64,
            "command": ["lake", "env", "lean", self.target],
            "content_fingerprint_sha256": hashlib.sha256(b'{"pure":true}').hexdigest()}
        self.row = {k: v for k, v in self.job.items()
                    if k not in {"schema", "command", "content_fingerprint_sha256"}}
        self.row.update(cmd=json.dumps(self.job["command"]), content_fingerprint='{"pure":true}',
                        state="QUEUED", tokens=0, pid=None, exit_code=None, started_at=None, created_at=p.utc())
        cx = connect(self.db)
        try:
            task = dict(self.project_card(self.card), state="RUNNING", owner_run_id=self.run,
                    heartbeat=p.utc(), claimed_at=p.utc(), jsonl_raw=json.dumps(self.card))
            self.create_row(cx, "tasks", task)
            self.create_row(cx, "builds", self.row)
            self.create_row(cx, "task_fencing", {"task_id": self.tid, "fencing_generation": 1,
                                             "current_attempt_id": "PURE-ATTEMPT"})
            self.lease = dict(task_id=self.tid, run_id=self.run, worker_id="PURE-WORKER", lease_id="PURE-LEASE",
            attempt_id="PURE-ATTEMPT", fencing_generation=1, state="ACTIVE", invalidated_at=None,
            invalidation_reason=None, issued_at="2020-01-01T00:00:00+00:00", expires_at="2099-01-01T00:00:00+00:00")
            self.create_row(cx, "worker_leases", self.lease)
            self.create_row(cx, "agent_slots", {"slot_id": "PURE-SLOT", "task_id": self.tid,
                                            "holder": self.run, "state": "HELD"})
            self.create_row(cx, "spawn_outbox", {"outbox_id": "PURE-OUT", "slot_id": "PURE-SLOT",
            "task_id": self.tid, "attempt_id": "PURE-ATTEMPT", "host_actor_id": "PURE-WORKER", "state": "ACKED"})
            self.create_row(cx, "leases", {"path": self.directory, "task_id": self.tid,
                                       "run_id": self.run, "exclusive": 1})
            cx.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,event_type TEXT,"
                   "task_id TEXT,run_id TEXT,build_id TEXT,agent TEXT,payload TEXT)")
            cx.commit()
            self.owner = authority.current_owner_binding(self.root, cx, self.tid, self.run, "")
        finally:
            cx.close()
        self.spec = {"schema": env["_OWNED_ENGINEERING_SPEC_SCHEMA"], "case": sp.NATIVE_ENGINEERING_CASE,
            "job": self.job, "owner": self.owner, "nonce": "b" * 32, "proof_kind": "NONE", "mathematical_pass": False}
        self.spec_path = self.directory + "preack-revocation.spec.json"
        self.save_spec()
        release_env = dict(env, get_task=lambda c, t: c.execute("SELECT * FROM tasks WHERE task_id=?", (t,)).fetchone(),
            architecture_mode_enabled=lambda *_a: False, is_architecture_task=lambda *_a: False,
            now_iso=p.utc, emit_event=self.emit_event)
        extract(RELEASE_SOURCE / "leases.py",
                {"invalidate_worker_leases_for_task", "drop_leases_for_task", "release_held_slots"}, release_env)
        extract(RELEASE_SOURCE / "task_state.py", {"clear_runtime"}, release_env)
        extract(RELEASE_SOURCE / "tasks.py", {"cmd_release"}, release_env)
        self.release = release_env["cmd_release"]

    @staticmethod
    def project_card(card):
        return {k: json.dumps(v) if isinstance(v, (list, dict)) else int(v) if type(v) is bool else v
                for k, v in card.items()}

    @staticmethod
    def create_row(cx, table, row):
        cx.execute("CREATE TABLE " + table + "(" + ",".join(
            k + (" INTEGER" if type(v) is int or k in {"pid", "exit_code"} else " TEXT") for k, v in row.items()) + ")")
        cx.execute("INSERT INTO " + table + " VALUES(" + ",".join("?" for _ in row) + ")", tuple(row.values()))

    def commit_card(self):
        txid = "TX-" + self.tid.split("-", 3)[3] + "-01"
        receipt = "work/receipts/" + txid + ".receipt.json"
        tx = dict(actor="main", state="COMMITTED", transaction_id=txid, task_id=self.tid,
            receipt=receipt, operations=[{"op": "CREATE_FOLLOWUP_TASK", "record": self.card}],
            expected_writes=["docs/dispatch/tasks.jsonl"], files_changed=["docs/dispatch/tasks.jsonl"],
            operations_applied=["CREATE_FOLLOWUP_TASK"])
        signed = {k: v for k, v in tx.items() if k != "receipt"}
        signed.update(state="APPLYING", files_changed=[], operations_applied=[])
        tx["record_sha256"] = compact_hash(signed)
        rc = {k: tx[k] for k in ("state", "transaction_id", "task_id", "record_sha256",
                                "files_changed", "operations_applied")}
        (self.root / "work/transactions" / (txid + ".json")).write_text(json.dumps(tx), encoding="utf-8")
        (self.root / receipt).write_text(json.dumps(rc), encoding="utf-8")
        self.receipt_path = self.root / receipt

    def save_spec(self):
        path = self.root / self.spec_path
        path.write_bytes(p.payload(self.spec))
        self.selection = {"value": copy.deepcopy(self.spec), "reference": self.api._ordinary_lean_read(self.root, path)[1]}
        self.args = argparse.Namespace(root=self.root, db=self.db, actor="main", wait=True, limit=1,
            dry_run=False, reap_only=False, paid_batch_build_id=[], observation_build_id=None,
            observation_spec_sha256=None, owned_preack_revocation_spec=self.spec_path,
            owned_preack_revocation_sha256=self.selection["reference"]["sha256"])

    def query(self, sql, values=()):
        with closing(connect(self.db)) as cx:
            return cx.execute(sql, values).fetchall()

    def execute(self, sql, values=()):
        with closing(connect(self.db)) as cx, cx:
            cx.execute(sql, values)

    def emit_event(self, cx, kind, *, task_id="", run_id="", build_id="", agent="", payload=None, root=None):
        return cx.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
            (p.utc(), kind, task_id, run_id, build_id, agent, json.dumps(payload))).lastrowid

    def setup_suspended(self):
        self.execute("UPDATE builds SET state='RUNNING',tokens=1,pid=12345,started_at=?", (p.utc(),))
        row = dict(self.query("SELECT * FROM builds")[0])
        slot = dict(outbox_id="PURE-OUT", slot_id="PURE-SLOT", attempt_id="PURE-ATTEMPT",
            host_actor_id="PURE-WORKER", outbox_state="ACKED", task_id=self.tid, holder=self.run, slot_state="HELD")
        self.before = dict(owner=self.owner, fence_record={"fencing_generation": 1,
            "current_attempt_id": "PURE-ATTEMPT"}, lease=dict(self.lease, host_slot=slot), build=row)
        class OriginalProcess:
            def wait(self, timeout):
                raise subprocess.TimeoutExpired("synthetic retained process", timeout)
        channel = types.SimpleNamespace(proc=OriginalProcess(),
                                        channel=types.SimpleNamespace(poll=lambda: None))
        self.state = dict(supervisor_pid=12345, resolver_path="", context={"inputs_before": [], "owner": self.owner},
                          header_data_selection=None, context_ref=None, main_empty_custody_ref=None,
                          owned_channel=channel, main_custody_ref=None)
        self.offer = dict(job=self.job, inputs=[])
        self.custody = dict(schema="SYNTHETIC_CUSTODY_NO_NATIVE", supervisor={"pid": 12345},
                            leaf={"image_path": self.image})
        def actual_owner_gate(root, cx, job, inputs, **kwargs):
            self.authority.current_owner_binding(root, cx, job["task_id"], job["run_id"], "")
            return copy.deepcopy(self.before)
        self.ns["_owned_lean_authority_snapshot"] = actual_owner_gate
        self.ns["emit_event"] = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("ACK emitter reached"))
        self.original_write = self.ns["_ordinary_lean_write"]

    def release_on_arm(self, after=None):
        def write(api, root, path, value):
            ref = self.original_write(api, root, path, value)
            if value["schema"] == "OWNED_JOB_PREACK_REVOCATION_ARMED_V1":
                self.release_rc = self.release(argparse.Namespace(root=self.root, db=self.db, actor="main",
                                                                  task_id=self.tid, run_id=self.run))
                if after:
                    after()
            return ref
        self.ns["_ordinary_lean_write"] = write

    def authorize(self):
        return self.ns["_owned_lean_authorize_launch"](self.root, self.db, self.job, self.state,
            self.offer, self.custody, engineering_selection=self.selection)

    def close(self):
        self.stage.stop()
        self.dispatch_module.stop()
        self.modules.stop()
        self.temp.cleanup()


class EngineeringSliceTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)

    def test_exact_policy_requires_committed_card_and_enabled_bridge(self):
        f = self.f
        row = f.query("SELECT * FROM tasks")[0]
        stage = sp.StageSnapshot(sp.STAGE_B, "PURE", True, sp.PERF_UNPAID)
        self.assertTrue(sp.dispatch_allowed(stage, f.root, row))
        self.assertFalse(sp.dispatch_allowed(sp.StageSnapshot(sp.STAGE_A, "PURE"), f.root, row))
        f.receipt_path.unlink()
        self.assertFalse(sp.dispatch_allowed(stage, f.root, row))
        self.assertTrue(sp.dispatch_allowed(stage, f.root, f.card, proposing=True))
        f.bridge._OWNED_ENGINEERING_SPEC_SCHEMA = "MISSING"
        self.assertFalse(sp.dispatch_allowed(stage, f.root, f.card, proposing=True))

    def test_card_and_source_cannot_widen_native_scope(self):
        f = self.f
        for update in ({"build_class": "B2"}, {"task_class": "PROOF"}, {"owner_role": "MAIN_INLINE"},
                       {"requires_proof_route": True}, {"promotion_candidate": "YES"},
                       {"route_key": "SCIENCE"}, {"write_set": [f.directory, "tools/coordinator/builds.py"]},
                       {"expected_artifact": "work/session/OTHER/result.json"}):
            with self.subTest(update=update):
                self.assertFalse(sp.native_engineering_card(dict(f.card, **update)))
        path = f.root / f.target
        path.write_bytes(sp.NATIVE_ENGINEERING_SOURCE + b"import Mathlib\n")
        self.assertFalse(sp._native_engineering_current(f.root, f.card))

    def test_worker_scope_has_no_reserved_target_fallback(self):
        f = self.f
        scope = build_task_scope.task_scope_allows_build
        self.assertTrue(scope(f.card, f.target, "LEAN_FILE"))
        self.assertFalse(scope(f.card, f.target, "LAKE_MODULE"))
        self.assertFalse(scope(f.card, f.directory + "neighbour.lean", "LEAN_FILE"))
        generic = dict(f.card, task_id="TASK-FRONTIER-20261125-R122-P02-MAINTENANCE", build_class="NONE")
        self.assertFalse(scope(generic, f.target, "LEAN_FILE"))
        science = dict(task_id="TASK-FRONTIER-20261125-R122-P02-R128-LEAN-LEAF-EXAMPLE",
                       target="FinitePGroups/FrontierR4/Example.lean", build_class="B1")
        self.assertTrue(scope(science, science["target"], "LEAN_FILE"))
        self.assertFalse(scope(science, f.target, "LEAN_FILE"))

    def test_selector_binds_real_private_row_owner_and_refuses_modes(self):
        f = self.f
        select = f.ns["_owned_engineering_selection"]
        self.assertEqual(select(f.root, f.db, f.args), f.selection)
        for changes in ({"wait": False}, {"limit": 2}, {"reap_only": True},
                        {"paid_batch_build_id": ["OTHER"]}, {"owned_preack_revocation_sha256": None},
                        {"owned_preack_revocation_sha256": "0" * 64}):
            with self.subTest(changes=changes):
                args = copy.copy(f.args)
                vars(args).update(changes)
                with self.assertRaises((ValueError, p.Refused)):
                    select(f.root, f.db, args)
        f.execute("UPDATE task_fencing SET fencing_generation=2")
        with self.assertRaises(ValueError):
            select(f.root, f.db, f.args)
        self.assertEqual(tuple(f.query("SELECT state,tokens,pid FROM builds")[0]), ("QUEUED", 0, None))

    def test_missing_spec_stops_before_grant_or_process(self):
        f = self.f
        args = copy.copy(f.args)
        args.owned_preack_revocation_spec = args.owned_preack_revocation_sha256 = None
        reached = []
        for name in ("acquire_lean_resource_lock", "_ordinary_lean_run_admitted", "build_job_execution_command"):
            f.ns[name] = lambda *_a, _name=name, **_k: reached.append(_name)
        f.bridge.__dict__.update(f.ns)
        self.assertEqual(f.dispatch._build_drain(args), 0)
        self.assertEqual(reached, [])
        self.assertEqual(tuple(f.query("SELECT state,tokens,pid FROM builds")[0]), ("QUEUED", 0, None))
        self.assertEqual(f.query("SELECT * FROM events"), [])

    def test_actual_release_commits_outside_ack_transaction_then_current_owner_rejects(self):
        f = self.f
        f.setup_suspended()
        original_build = dict(f.query("SELECT * FROM builds")[0])
        f.release_on_arm()
        with self.assertRaisesRegex(ValueError, "CURRENT_OWNER_RUNNING_REQUIRED"):
            f.authorize()
        self.assertEqual(f.release_rc, 0)
        self.assertEqual(dict(f.query("SELECT * FROM builds")[0]), original_build)
        self.assertEqual(f.query("SELECT state FROM worker_leases")[0][0], "INVALIDATED")
        self.assertEqual(f.query("SELECT state FROM agent_slots")[0][0], "RELEASED")
        self.assertEqual(f.query("SELECT * FROM leases"), [])
        paths = f.ns["_owned_engineering_paths"](f.root, f.selection)
        armed, observed, refused = [json.loads(paths[k].read_bytes()) for k in ("armed", "released", "refused")]
        self.assertFalse(armed["writer_transaction_held"])
        self.assertTrue(refused["writer_rolled_back"])
        self.assertFalse(refused["ack_committed"])
        self.assertFalse(refused["go_authorized"])
        self.assertEqual(armed["authority_before"]["lease"]["state"], "ACTIVE")
        self.assertEqual(observed["observed"]["lease"]["state"], "INVALIDATED")
        self.assertEqual(observed["observed"]["ready_event"]["agent"], "")
        self.assertEqual([x["event_type"] for x in f.query("SELECT * FROM events ORDER BY event_id")],
                         ["SLOT_RELEASE", "PROGRESS"])
        self.assertFalse(f.ns["_owned_lean_paths"](f.root, f.job["build_id"])["main_ack"].exists())

    def test_release_event_alone_cannot_substitute_for_lease_and_slot_changes(self):
        f = self.f
        f.setup_suspended()
        def write(api, root, path, value):
            ref = f.original_write(api, root, path, value)
            if value["schema"] == "OWNED_JOB_PREACK_REVOCATION_ARMED_V1":
                with closing(connect(f.db)) as cx, cx:
                    f.emit_event(cx, "SLOT_RELEASE", task_id=f.tid, run_id=f.run,
                                 payload={"reason": "task_left_live", "n": 1})
                    f.emit_event(cx, "PROGRESS", task_id=f.tid, run_id=f.run, payload={"state": "READY"})
            return ref
        f.ns["_ordinary_lean_write"] = write
        with self.assertRaisesRegex(ValueError, "ENGINEERING_RELEASED_TASK_STATE"):
            f.authorize()
        self.assertEqual(f.query("SELECT state FROM worker_leases")[0][0], "ACTIVE")

    def test_new_fence_after_release_is_refused(self):
        f = self.f
        f.setup_suspended()
        f.release_on_arm(lambda: f.execute("UPDATE task_fencing SET fencing_generation=2"))
        with self.assertRaisesRegex(ValueError, "ENGINEERING_NO_REPLACEMENT_OWNER"):
            f.authorize()
        self.assertFalse(f.ns["_owned_engineering_paths"](f.root, f.selection)["refused"].exists())

    def test_release_cannot_also_settle_or_replace_the_build(self):
        f = self.f
        f.setup_suspended()
        f.release_on_arm(lambda: f.execute("UPDATE builds SET tokens=0"))
        with self.assertRaisesRegex(ValueError, "ENGINEERING_RELEASE_MUST_NOT_SETTLE_BUILD"):
            f.authorize()

    def test_handshake_timeout_never_enters_ack_writer(self):
        f = self.f
        f.setup_suspended()
        f.ns["_OWNED_ENGINEERING_HANDSHAKE_SECONDS"] = 0
        with self.assertRaisesRegex(ValueError, "HANDSHAKE_EXPIRED_NO_GO"):
            f.authorize()
        self.assertEqual(f.query("SELECT * FROM events"), [])
        self.assertEqual(f.query("SELECT state FROM worker_leases")[0][0], "ACTIVE")

    def test_engineering_never_gets_ack_even_if_current_check_unexpectedly_accepts(self):
        f = self.f
        f.setup_suspended()
        f.release_on_arm()
        f.ns["_owned_lean_authority_snapshot"] = lambda *_a, **_k: copy.deepcopy(f.before)
        with self.assertRaisesRegex(ValueError, "EXPECTED_CURRENT_AUTHORITY_REJECTION_MISSING_NO_GO"):
            f.authorize()
        self.assertFalse(f.ns["_owned_lean_paths"](f.root, f.job["build_id"])["main_ack"].exists())


if __name__ == "__main__":
    print(json.dumps({"native_executed": False, "production_ACK": False, "official_ledger_written": False,
                      "fixture_scope": "PRIVATE_SQLITE_AND_FILES_WITH_EXPLICIT_OS_AND_LOCATOR_TEST_SEAMS"}))
    unittest.main(argv=[sys.argv[0], *REST])
