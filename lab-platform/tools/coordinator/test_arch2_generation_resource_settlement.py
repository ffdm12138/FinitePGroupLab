"""Finite resource-only unit vectors; no child, Lean, native probe or real lock.

The Main harness supplies a copied coordinator directory (including schema.sql)
and an existing FPG_ARCH2_GENERATION_RESOURCE_FIXTURE_ROOT inside its run.
Every DB/file here is synthetic and confined to a TemporaryDirectory. Native
PID/workload observations and the release actuator are explicit unit stubs.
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

import arch2_replay_settlement as source_route
import basis_generation as generation
import basis_replay as replay
import builds as actual_broker

HERE = Path(__file__).resolve().parent
IMPLEMENTATIONS = (
    source_route.MODULE_PATH, "tools/coordinator/basis_replay.py",
    "tools/coordinator/arch2_collector.py", "tools/coordinator/arch2_collector.lean",
    "tools/coordinator/basis_generation.py", "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/lean_resource_lock.py", "tools/coordinator/core.py",
    "tools/coordinator/store.py", "tools/coordinator/policy_update.py",
    "tools/coordinator/maintenance_journal.py",
    "tools/coordinator/stop_gate_control.py", "tools/coordinator/stop_gate_state.py", "tools/coordinator/execution_mode.py",
    "tools/coordinator/builds.py", "tools/coordinator/build_runner.py",
    "tools/coordinator/basis_environment.py", "tools/coordinator/basis_inventory.py",
    "tools/coordinator/generation_recovery.py",
)


class Fixture:
    def __init__(self, actual=1):
        permitted = Path(os.environ["FPG_ARCH2_GENERATION_RESOURCE_FIXTURE_ROOT"]).resolve()
        if not permitted.is_dir():
            raise AssertionError("Explicit existing fixture root required")
        if Path(source_route.__file__).resolve() != HERE / "arch2_replay_settlement.py":
            raise AssertionError("The tested module must be the exact copied coordinator module")
        self.stack = ExitStack()
        temp = tempfile.TemporaryDirectory(prefix="gr-", dir=permitted)
        self.stack.callback(temp.cleanup)
        self.root = Path(temp.name).resolve()
        copied = self.root / source_route.MODULE_PATH
        copied.parent.mkdir(parents=True)
        copied.write_bytes(Path(source_route.__file__).read_bytes())
        spec = importlib.util.spec_from_file_location("gr_" + self.root.name.replace("-", "_"), copied)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.now = datetime.now(timezone.utc)
        self.iso = lambda n: (self.now + timedelta(seconds=n)).isoformat()
        for relative in IMPLEMENTATIONS:
            p = self.root / relative
            if not p.exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(("SYNTHETIC NONEXECUTED IMPLEMENTATION " + relative).encode())
        self.impl = {p: self.m.reference(self.root, p) for p in IMPLEMENTATIONS}
        self.bid = "B-20261117T000000Z-00000001"
        self.target = "UNIT-GENERATION-ASSET"
        self.directory = ".coord/basis_replay/" + self.bid + "/"
        (self.root / self.directory).mkdir(parents=True)
        (self.root / ".coord/build_exit").mkdir()
        self.prefix = ".coord/build_exit/" + self.bid + ".generation-resource."
        self.lock = self.root / "tools/coordinator/.lean_resource.lock"
        self.lock.write_bytes(("BUILD:" + self.bid + ":B2").encode())
        self.receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
            "holder": self.lock.read_text(), "identity": dict(zip(
                ("dev", "ino", "size", "mtime_ns", "ctime_ns"), self.m._stat_key(self.lock.stat())))}
        source = self.root / "Synthetic/A.lean"
        source.parent.mkdir()
        source.write_bytes(b"import Lean\n-- synthetic source, never compiled\n")
        config = self.write(".coord/config.toml", b"name = 'synthetic'\n")
        self.toolchain = {"pinned": "synthetic-not-executed", "tools": {}}
        for name in ("lake", "lean", "leanchecker"):
            p = self.root / "bin" / (name + ".exe")
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(("NOT EXECUTABLE " + name).encode())
            self.toolchain["tools"][name] = {"path": str(p), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        self.query = {"modules": ["Synthetic.A"], "declarations": ["Synthetic.A.term"],
                      "declaration_origins": {"Synthetic.A.term": "Synthetic.A"}}
        self.inputs = {"schema": generation.RECOVERY_INPUT_SCHEMA, "descriptor_sha256": "d" * 64,
            "producer": {"unit_fixture": True}, "local_module_closure": ["Synthetic.A"],
            "query": self.query, "replay_toolchain_identity": self.toolchain, "derived_config": config,
            "implementation_bindings": {p: self.impl[p]["sha256"] for p in {
                *generation.IMPLEMENTATIONS, "tools/coordinator/generation_recovery.py",
                "tools/coordinator/lean_resource_lock.py"}},
            "selected_external_artifacts": [], "selected_local_artifacts": [],
            "selected_libraries": [], "local_output_groups": {},
            "external_source_artifact_bridge": False, "historical_file_access_attestation": False,
            "effective_input_qualification": generation.LIMIT, **generation.FLAGS}
        snapshot = {"schema": "BASIS_SNAPSHOT_V1", "contract_sha256": "c" * 64,
            "files": {"Synthetic/A.lean": hashlib.sha256(source.read_bytes()).hexdigest()},
            "local_module_closure": ["Synthetic.A"], "lexical_risks": [], "registry_rows_sha256": "e" * 64,
            "external_integrity": "REQUIRES_DEPENDENCY_RECEIPT_NOT_INFERRED_FROM_LOCKFILE"}
        snapshot["snapshot_sha256"] = self.m.digest(snapshot)
        self.fingerprint = {"class": "B2", "target": self.target,
            "argv": ["BASIS_REPLAY_V1", self.target], "basis_snapshot": snapshot,
            "toolchain_identity": self.toolchain, "adapter_sha256": self.impl["tools/coordinator/basis_replay.py"]["sha256"],
            "runner_sha256": self.impl["tools/coordinator/build_runner.py"]["sha256"], "generation_inputs": self.inputs}
        names_literal = lambda xs: "#[" + ", ".join(json.dumps(n) + ".toName" for n in xs) + "]"
        inspection = ("import Synthetic.A\n" + replay._GENERATION_INSPECT_TEMPLATE
            .replace("__EXPORTS__", names_literal(self.query["declarations"]))
            .replace("__SCOPE__", names_literal(["Synthetic.A"]))).encode()
        self.inspection = self.write(self.directory + "inspect.lean", inspection)
        self.argv = [self.toolchain["tools"]["lake"]["path"], "-d", str(self.root), "-f",
            str(self.root / config["path"]), "env", self.toolchain["tools"]["lean"]["path"],
            str(self.root / (self.directory + "inspect.lean"))]
        raw = (generation.LOG_HEADER + json.dumps({"role": "inspection", "argv": self.argv,
            "execution_status": "START_ATTEMPT"}) + "\nSYNTHETIC INSPECTION FAILURE\n"
            + generation.LOG_FOOTER + str(actual) + "\n").encode()
        self.raw = self.write(self.directory + "inspection.log", raw)
        helper = self.impl[generation.COMMAND_IDENTITY_HELPER]
        spec = {"role": "inspection", "argv": self.argv, "path": self.root / self.raw["path"]}
        subject = generation._command_subject(self.root, spec, self.m.digest(self.inputs), 2002, helper)
        ticks = generation._command_filetime(self.now + timedelta(seconds=-19.8))
        self.meta = {"schema": generation.COMMAND_SCHEMA, "role": "inspection", "argv": self.argv,
            "cwd": str(self.root), "lean_num_threads": "1", "supervisor_pid": 2002, "child_pid": 3003,
            "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT", "execution_status": "EXECUTED",
            "child_start_observed_before_utc": self.iso(-19.9), "child_start_observed_after_utc": self.iso(-19.7),
            "child_exit_observed_after_utc": self.iso(-18), "finished_at_utc": self.iso(-17),
            "inputs_before_sha256": self.m.digest(self.inputs), "inputs_after_sha256": self.m.digest(self.inputs),
            "log_binding": self.raw, "errors": [], "combined_stdout_stderr": True,
            "effective_input_qualification": generation.LIMIT, "command_subject": subject,
            "command_sha256": self.m.digest(subject), "native_identity_helper": helper,
            "child_creation_identity": {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1",
                "status": "OBSERVED", "pid": 3003, "creation_filetime_100ns": ticks,
                "image_path": self.argv[0], "observed_at_utc": self.iso(-19.6), "basis": "ORIGINAL_POPEN_HANDLE"},
            "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS", "wait_timeout_count": 6}
        self.wait = {"schema": generation.COMMAND_WAIT_SCHEMA, "basis": "ORIGINAL_POPEN_WAIT",
            "command_sha256": self.meta["command_sha256"], "child_pid": 3003,
            "creation_filetime_100ns": ticks, "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT"}
        self.refresh_evidence()
        self.context = {"task_id": "ACTION_TASK", "run_id": "ACTION_RUN", "worker_id": "unit-worker",
                        "lease_id": "unit-lease", "fencing_generation": 0}
        self.make_db(actual)
        self.grant = {"schema": self.m.GRANT_SCHEMA, "action": self.m.GENERATION_ACTION,
            "action_id": "RS-unit", "root": str(self.root), "target": self.target,
            "purpose": self.m.GENERATION_PURPOSE, "mode": self.m.GENERATION_MODE,
            "issued_at": self.iso(-5), "expires_at": self.iso(295), "execution_context": self.context,
            "generation_failure": self.failure_ref, "inspection_source": self.inspection,
            "resource_lock_receipt": self.receipt, "implementation_refs": list(self.impl.values()),
            "quiescence_confirmed": True, **self.m.LIMITS}
        self.authorization_id = None
        self.resign()
        self.before_row = self.db_row()
        self.before_events = self.events()
        self.pid_probe = mock.Mock(return_value="not_running")
        self.workload_probe = mock.Mock(side_effect=[
            {"unit_stub": True, "inventory_sha256": "a" * 64},
            {"unit_stub": True, "inventory_sha256": "b" * 64}])
        def fake_release(path, receipt):
            assert path == self.lock and receipt == self.receipt
            self.lock.unlink()
            return True
        self.release = mock.Mock(side_effect=fake_release)
        def meta_get(conn, key, default=None):
            r = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return default if r is None else r[0]
        def emit_event(conn, kind, **kw):
            return self.event(conn, kind, kw["payload"], self.iso(0),
                kw["task_id"], kw["run_id"], kw["build_id"], kw["agent"])
        self.services = {
            "build_resources": SimpleNamespace(build_policy=actual_broker.build_policy,
                _terminal_lock_pid_state=self.pid_probe, _main_killed_workload_absence=self.workload_probe),
            "lean_resource_lock": SimpleNamespace(release=self.release),
            "store": SimpleNamespace(meta_get=meta_get, emit_event=emit_event),
            "core": SimpleNamespace(EXECUTION_TRANSITION_STATE_META="unit.state", EXECUTION_TRANSITION_TARGET_META="unit.target"),
            "execution_mode": SimpleNamespace(transition_state=lambda c:"STABLE", transition_target=lambda c:"",
                JOURNAL_REL=Path(".coord/mode.json"), LOCK_REL=Path(".coord/mode.lock")),
            "policy_update": SimpleNamespace(pending_policy_update=lambda r:""),
            "stop_gate_control": SimpleNamespace(pending_stop_gate=lambda r:""),
        }
        owners = {"policy_update": "maintenance_journal", "stop_gate_control": "stop_gate_state",
                  "build_resources": "broker"}
        for name, value in self.services.items():
            self.stack.enter_context(mock.patch.object(self.m, owners.get(name, name), value))

    def __enter__(self): return self
    def __exit__(self, *args): self.stack.close()
    def write(self, relative, raw):
        p = self.root / relative
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        return self.m.reference(self.root, relative)
    def write_json(self, relative, value):
        return self.write(relative, self.m.canonical(value) + b"\n")
    def connection(self):
        conn = sqlite3.connect(self.root / ".coord/state.sqlite")
        conn.row_factory = sqlite3.Row
        return conn
    def event(self, conn, kind, payload, at, task="", run="", build="", agent=""):
        return conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
            (at, kind, task, run, build, agent, json.dumps(payload))).lastrowid
    def make_db(self, actual):
        row = {"build_id": self.bid, "class": "B2", "cost": 1, "state": "FAILED", "target_key": "unit-target",
            "cmd": json.dumps(["BASIS_REPLAY_V1", self.target]), "run_id": "ORIGINAL_RUN", "task_id": "ORIGINAL_TASK",
            "tokens": 0, "exclusive": 0, "created_at": self.iso(-30), "started_at": self.iso(-20),
            "finished_at": self.iso(-16), "pid": 2002, "exit_code": actual,
            "content_key": self.m.digest(self.fingerprint), "content_fingerprint": json.dumps(self.fingerprint, sort_keys=True),
            "build_kind": "BASIS_REPLAY", "validated_target": self.target, "command_template_version": "BUILD_INTENT_V1",
            "source_request_id": "BR-UNIT", "source_request_sha256": "f" * 64,
            "source_fingerprint": self.fingerprint["basis_snapshot"]["snapshot_sha256"],
            "provenance_status": "MAIN_STRUCTURED_VALIDATED", "resource_class": "B2", "policy_version": "BUILD_POLICY_V1",
            "scheduling_policy": "MAIN_BASIS_REPLAY_HEAVY", "intent_key": "unit-intent"}
        with closing(self.connection()) as conn:
            conn.executescript((HERE / "schema.sql").read_text(encoding="utf-8"))
            conn.execute("INSERT INTO builds(" + ",".join('"' + k + '"' for k in row) + ") VALUES("
                + ",".join("?" for _ in row) + ")", list(row.values()))
            conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,heartbeat) VALUES(?,?,?,?)",
                (self.context["task_id"], "RUNNING", self.context["run_id"], self.iso(-1)))
            conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
                "state,issued_at,expires_at,last_heartbeat,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (self.context["lease_id"], self.context["task_id"], self.context["run_id"], self.context["worker_id"],
                 "0" * 64, "ACTIVE", self.iso(-100), self.iso(600), self.iso(-1), "unit-attempt"))
            conn.executemany("INSERT INTO meta(key,value) VALUES(?,?)", [("unit.state", "STABLE"), ("unit.target", "")])
            self.event(conn, "BUILD_REQUEST", {"build_kind": "BASIS_REPLAY", "class": "B2",
                "command_origin": "MAIN_CANONICAL_BUILDER", "content_key": row["content_key"], "intent_key": row["intent_key"],
                "target": self.target, "validated_target": self.target, "state": "QUEUED"}, self.iso(-30),
                "ORIGINAL_TASK", "ORIGINAL_RUN", self.bid)
            self.event(conn, "BUILD_ADMISSION", {"admission_status": "ACCEPTED", "refusal_reason": "",
                "content_key": row["content_key"]}, self.iso(-30), build=self.bid)
            self.event(conn, "BUILD_GRANTED", {"drain": True, "class": "B2", "tokens": 1,
                "resource_lock_receipt": self.receipt}, self.iso(-20), "ORIGINAL_TASK", "ORIGINAL_RUN", self.bid)
            self.failure_event = {"kind": "BUILD_RESULT_UNQUALIFIED", "exit_code": actual,
                "supervisor_exit_observed": True, "supervisor_exit_code": actual, "process_started": True,
                "execution_observed": False, "resource_lock_receipt_present": True, "resource_lock_released": False,
                "class": "B2", "content_key": row["content_key"], "content_fingerprint": row["content_fingerprint"],
                "stale_input": False, "fingerprint_error": "", "tree_health": "TREE_UNCHANGED",
                "recomputed_content_key": row["content_key"], "recomputed_content_fingerprint": row["content_fingerprint"],
                "actual_process_kind": "VALIDATED_REPLAY_SUPERVISOR", "actual_process_exit_code": None, "child_pid": None,
                "child_termination_reason": "BASIS_REPLAY_TERMINATION_UNVERIFIED"}
            self.event(conn, "PROGRESS", self.failure_event, self.iso(-16), "ORIGINAL_TASK", "ORIGINAL_RUN", self.bid)
            conn.commit()
    def db_row(self):
        with closing(self.connection()) as conn:
            return dict(conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone())
    def events(self):
        with closing(self.connection()) as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY event_id")]
    def refresh_evidence(self):
        self.meta["original_wait"] = self.write_json(self.directory + "inspection.wait.json", self.wait)
        metadata = self.write_json(self.directory + "inspection.process.json", self.meta)
        actual = self.meta["actual_child_exit_code"]
        command = {"role": "inspection", "argv": self.meta["argv"], **self.raw,
                   "metadata": metadata, "exit_code": actual, "execution_status": "EXECUTED"}
        failed = {"schema": "BASIS_GENERATION_FAILURE_V1",
            "failure": {"stage": "COMMAND", "role": "inspection", "adapter_exit_code": actual},
            "commands": [{"record": copy.deepcopy(self.meta), "reference": command, "adapter_exit_code": actual}],
            "actual_nonzero_child_exit_code": actual, "adapter_exit_code": actual,
            "outcome_not_inferred_from_outputs": True, **generation.FLAGS}
        self.failure_ref = self.write_json(self.directory + "failure.json", failed)
        if hasattr(self, "grant"):
            self.grant["generation_failure"] = self.failure_ref
            self.grant["inspection_source"] = self.m.reference(self.root, self.directory + "inspect.lean")
            self.resign()
    def resign(self):
        self.grant["expected_build"] = {"build_id": self.bid, "row_sha256": self.m.digest(self.db_row())}
        events = self.events()[:4]
        refs = [{"event_id": e["event_id"], "row_sha256": self.m.digest(e)} for e in events]
        self.grant.update(original_events=refs, original_grant_event=refs[2], failed_result_event=refs[3])
        self.grant_ref = self.write_json(self.m.GENERATION_MAIN + "grant.json", self.grant)
        payload = {"kind": self.m.AUTHORIZATION_KIND, "grant": self.grant_ref, "action": self.grant["action"],
            "action_id": self.grant["action_id"], "target": self.grant["target"], "purpose": self.grant["purpose"],
            "build_id": self.bid, "execution_context": self.grant["execution_context"], **self.m.LIMITS}
        with closing(self.connection()) as conn:
            if self.authorization_id is None:
                self.authorization_id = self.event(conn, "PROGRESS", payload, self.iso(-4),
                    self.context["task_id"], self.context["run_id"], self.bid, "main")
            else:
                conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), self.authorization_id))
            conn.commit()
    def sql(self, query, params=()):
        with closing(self.connection()) as conn:
            conn.execute(query, params)
            conn.commit()
    def settle(self):
        return self.m.settle_resources(self.root, self.grant_ref, self.authorization_id, apply=True)
    def outcome(self, name):
        return json.loads((self.root / (self.prefix + name + ".json")).read_text(encoding="utf-8"))


class GenerationResourceSettlementTests(unittest.TestCase):
    def refused(self, f, pattern):
        with self.assertRaisesRegex(Exception, pattern):
            f.settle()
        self.assertEqual(f.release.call_count, 0)
        self.assertTrue(f.lock.exists())
        self.assertFalse((f.root / (f.prefix + "commit.json")).exists())

    def test_real_schema_default_light_and_known_nonzero_commit(self):
        for actual in (1, 7):
            with self.subTest(actual=actual), Fixture(actual) as f:
                self.assertEqual(f.db_row()["weight"], "LIGHT")
                self.assertNotIn("resource_tier", f.db_row())
                self.assertNotIn("verification_scope", f.db_row())
                result = f.settle()
                self.assertTrue(result["resource_released"])
                self.assertTrue(result["sqlite_commit_observed"])
                self.assertEqual(f.db_row(), f.before_row)
                self.assertEqual(f.events()[:5], f.before_events)
                self.assertEqual(f.events()[-1]["agent"], "main")
                self.assertEqual(f.release.call_count, 1)
                self.assertEqual(f.workload_probe.call_count, 2)
                self.assertEqual(f.pid_probe.call_count, 6)
                self.assertFalse(f.outcome("release")["sqlite_commit_observed"])
                self.assertTrue(f.outcome("commit")["sqlite_commit_observed"])
                self.assertEqual(f.outcome("release")["actual_child_exit_code"], actual)
                self.assertFalse(result["runtime_qualified"])
                self.assertFalse(result["baseline_qualified"])
                self.assertFalse(result["ARCH2"])
                self.assertFalse((f.root / (".coord/build_exit/" + f.bid + ".rc")).exists())

    def test_unknown_zero_bool_error_and_input_drift_refused(self):
        changes = [
            ("actual_child_exit_code", None), ("actual_child_exit_code", 0),
            ("actual_child_exit_code", True), ("errors", ["recording failed"]),
            ("inputs_after_sha256", "0" * 64)]
        for key, value in changes:
            with self.subTest(key=key, value=value), Fixture() as f:
                f.meta[key] = value
                f.refresh_evidence()
                self.refused(f, "GENERATION_KNOWN_NONZERO_OUTCOME")

    def test_original_wait_image_filetime_command_and_source_bindings(self):
        for attack in ("wait", "image", "filetime", "command", "source"):
            with self.subTest(attack=attack), Fixture() as f:
                if attack == "wait":
                    f.wait["actual_child_exit_code"] = True
                    pattern = "GENERATION_ORIGINAL_INTEGER_WAIT"
                elif attack == "image":
                    f.meta["child_creation_identity"]["image_path"] = str(f.root / "bin/other.exe")
                    pattern = "COMMAND_NATIVE_IMAGE"
                elif attack == "filetime":
                    f.meta["child_creation_identity"]["creation_filetime_100ns"] = 1
                    pattern = "COMMAND_NATIVE_TIME_ORDER"
                elif attack == "command":
                    f.meta["argv"] = [*f.argv[:-1], str(f.root / "wrong.lean")]
                    pattern = "GENERATION_KNOWN_NONZERO_OUTCOME"
                else:
                    with (f.root / f.inspection["path"]).open("ab") as out:
                        out.write(b"\n-- changed source\n")
                    pattern = "GENERATION_INSPECTION_SOURCE"
                f.refresh_evidence()
                self.refused(f, pattern)

    def test_main_identity_fence_window_and_event_authority(self):
        for attack in ("actor", "worker", "fence", "expiry", "stale"):
            with self.subTest(attack=attack), Fixture() as f:
                if attack == "actor":
                    f.sql("UPDATE events SET agent='MAIN' WHERE event_id=?", (f.authorization_id,))
                    pattern = "MAIN_AUTHORIZATION_EVENT"
                elif attack == "worker":
                    f.grant["execution_context"]["worker_id"] = "other-worker"
                    f.resign()
                    pattern = "CURRENT_EXECUTION_IDENTITY"
                elif attack == "fence":
                    f.sql("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                          (f.context["task_id"], 1, "new-attempt"))
                    pattern = "GENERATION_CURRENT_FENCE"
                elif attack == "expiry":
                    f.grant["issued_at"], f.grant["expires_at"] = f.iso(-301), f.iso(-1)
                    f.resign()
                    pattern = "EXPIRED_OR_INVALID_GRANT_WINDOW"
                else:
                    f.sql("UPDATE worker_leases SET issued_at=?,last_heartbeat=?", (f.iso(-1000), f.iso(-301)))
                    pattern = "STALE_EXECUTION_IDENTITY"
                self.refused(f, pattern)

    def test_original_job_identity_optional_axes_and_stale_failure_refused(self):
        for attack in ("worker", "target", "weight", "optional-axis", "stale"):
            with self.subTest(attack=attack), Fixture() as f:
                if attack in {"worker", "target", "weight"}:
                    key, value = {"worker": ("worker_id", "worker"),
                                  "target": ("validated_target", "OTHER-ASSET"),
                                  "weight": ("weight", "HEAVY")}[attack]
                    f.sql("UPDATE builds SET " + key + "=?", (value,))
                    pattern = "FAILED_BUILD_CONTRACT"
                elif attack == "optional-axis":
                    f.sql("ALTER TABLE builds ADD COLUMN resource_tier TEXT")
                    f.sql("UPDATE builds SET resource_tier='LIGHT'")
                    pattern = "FAILED_BUILD_CONTRACT"
                else:
                    f.failure_event["stale_input"] = True
                    f.sql("UPDATE events SET payload=? WHERE event_id=4", (json.dumps(f.failure_event),))
                    pattern = "GENERATION_MAIN_NONSTALE_FAILURE"
                f.resign()
                self.refused(f, pattern)

    def test_original_acquired_receipt_required(self):
        with Fixture() as f:
            f.receipt["evidence_kind"] = "RECOVERY_SNAPSHOT"
            payload = json.loads(f.events()[2]["payload"])
            payload["resource_lock_receipt"] = f.receipt
            f.sql("UPDATE events SET payload=? WHERE event_id=3", (json.dumps(payload),))
            f.resign()
            self.refused(f, "ORIGINAL_ACQUIRED_RECEIPT")

    def test_native_pid_and_complete_workload_fail_closed(self):
        for attack in ("running", "unknown", "first-workload", "second-workload"):
            with self.subTest(attack=attack), Fixture() as f:
                if attack in {"running", "unknown"}:
                    f.pid_probe.return_value = attack
                    pattern = "GENERATION_NATIVE_PID_PRESENT_OR_UNKNOWN"
                else:
                    f.workload_probe.side_effect = [None] if attack == "first-workload" else [{"unit_stub": True}, None]
                    pattern = "GENERATION_NATIVE_WORKLOAD_NOT_ABSENT"
                self.refused(f, pattern)

    def test_second_observation_detects_file_lock_and_row_drift(self):
        for attack in ("file", "lock", "row"):
            with self.subTest(attack=attack), Fixture() as f:
                calls = 0
                def observe(root, row, *, additional_roots):
                    nonlocal calls
                    calls += 1
                    if calls == 2:
                        if attack == "file":
                            with (f.root / (f.directory + "inspection.log")).open("ab") as out:
                                out.write(b"drift")
                        elif attack == "lock":
                            f.lock.unlink()
                            f.lock.write_bytes(("BUILD:" + f.bid + ":B2").encode())
                        else:
                            # Same transaction injection models an observed control mutation.
                            f.active_conn.execute("UPDATE builds SET exit_code=9")
                    return {"unit_stub": True, "round": calls}
                real_open = f.m._open_db
                def open_db(root, *, writable=False):
                    conn = real_open(root, writable=writable)
                    if writable: f.active_conn = conn
                    return conn
                f.workload_probe.side_effect = observe
                with mock.patch.object(f.m, "_open_db", side_effect=open_db):
                    self.refused(f, {"file": "GENERATION_EVIDENCE_CHANGED",
                        "lock": "GENERATION_LOCK_CHANGED", "row": "ORIGINAL_BUILD_MUTATED"}[attack])

    def test_later_outputs_consumed_exit_and_prior_action_refused(self):
        for relative in ("environment.json", "replay-0.wait.json", "EXIT", "PRIOR"):
            with self.subTest(relative=relative), Fixture() as f:
                path = (f.directory + relative if relative not in {"EXIT", "PRIOR"} else
                        ".coord/build_exit/" + f.bid + ".rc" if relative == "EXIT"
                        else f.prefix + "intent.json")
                f.write(path, b"not admissible")
                self.refused(f, "GENERATION_(LATER_OR_UNKNOWN_ATTEMPT|REAP_CONSUMED_EXIT_OR_PRIOR_ACTION_CHANGED|PRIOR_ACTION)")

    def test_release_false_and_exception_preserve_unconfirmed_truth(self):
        for attack in ("false", "exception-after-delete"):
            with self.subTest(attack=attack), Fixture() as f:
                if attack == "false":
                    f.release.side_effect = None
                    f.release.return_value = False
                else:
                    def interrupted_release(path, receipt):
                        path.unlink()
                        raise OSError("synthetic release exception")
                    f.release.side_effect = interrupted_release
                with self.assertRaisesRegex(Exception, "GENERATION_PINNED_RELEASE_NOT_CONFIRMED"):
                    f.settle()
                outcome = f.outcome("release")
                self.assertIsNone(outcome["resource_released"])
                self.assertFalse(outcome["sqlite_commit_observed"])
                self.assertEqual(outcome["lock_absence_observed"], attack != "false")
                self.assertEqual(f.events(), f.before_events)
                self.assertEqual(f.db_row(), f.before_row)
                self.assertFalse((f.root / (f.prefix + "commit.json")).exists())

    def test_commit_failure_does_not_undo_observed_release(self):
        with Fixture() as f:
            real_open = f.m._open_db
            class CommitFailure:
                def __init__(self, conn): self.conn = conn
                def __getattr__(self, key): return getattr(self.conn, key)
                def execute(self, sql, params=()):
                    if sql == "COMMIT": raise sqlite3.OperationalError("synthetic commit failure")
                    return self.conn.execute(sql, params)
            def open_db(root, *, writable=False):
                conn = real_open(root, writable=writable)
                return CommitFailure(conn) if writable else conn
            with mock.patch.object(f.m, "_open_db", side_effect=open_db):
                with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic commit failure"):
                    f.settle()
            self.assertFalse(f.lock.exists())
            self.assertTrue(f.outcome("release")["resource_released"])
            self.assertFalse(f.outcome("release")["sqlite_commit_observed"])
            self.assertEqual(f.events(), f.before_events)
            self.assertEqual(f.db_row(), f.before_row)
            self.assertFalse((f.root / (f.prefix + "commit.json")).exists())

    def test_post_commit_receipt_failure_keeps_actual_event_and_release(self):
        with Fixture() as f:
            real_write = f.m._write_new
            def write(root, relative, value):
                if relative.endswith(".commit.json"):
                    raise OSError("synthetic post-commit receipt failure")
                return real_write(root, relative, value)
            with mock.patch.object(f.m, "_write_new", side_effect=write):
                with self.assertRaisesRegex(OSError, "synthetic post-commit receipt failure"):
                    f.settle()
            self.assertFalse(f.lock.exists())
            self.assertTrue(f.outcome("release")["resource_released"])
            self.assertFalse(f.outcome("release")["sqlite_commit_observed"])
            self.assertEqual(len(f.events()), len(f.before_events) + 1)
            self.assertEqual(f.events()[:5], f.before_events)
            self.assertEqual(f.db_row(), f.before_row)

    def test_no_automatic_replay_and_old_full_route_remains_closed(self):
        with Fixture() as f:
            f.settle()
            with self.assertRaises(Exception):
                f.settle()
            self.assertEqual(f.release.call_count, 1)
        with Fixture() as f:
            old = {"action": f.m.ACTION}
            read_only = mock.Mock()
            read_only.close = mock.Mock()
            # Isolate only the legacy dispatch boundary; no synthetic success is
            # substituted for the new generation validator or resource branch.
            with mock.patch.object(f.m, "_grant", return_value=old), \
                 mock.patch.object(f.m, "_validated_context", return_value={}), \
                 mock.patch.object(f.m, "_open_db", return_value=read_only) as opened:
                with self.assertRaisesRegex(f.m.RouteError, "RESOURCE_DOMAIN_TERMINAL_VERIFIER_UNIMPLEMENTED"):
                    f.settle()
                opened.assert_called_once_with(f.root)
                self.assertEqual(f.release.call_count, 0)


if __name__ == "__main__":
    unittest.main()
