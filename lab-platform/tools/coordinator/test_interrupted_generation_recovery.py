"""Isolated interrupted B3 recovery tests. Never run a compiler or production recovery.

Native absence and pinned release are explicit boundary mocks. A passing suite
does not certify the real Windows owner, a Lean result, or production acceptance.
"""
from dataclasses import replace
from types import MappingProxyType
import generation_recovery_policy as recipe_policy
import build_recovery
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(os.environ.get("FPG_COORDINATOR_SOURCE_ROOT", Path(__file__).resolve().parents[2]))
sys.path.append(str(ROOT / "tools/coordinator"))
import builds
import fresh_full_tree
import build_runner
import generation_recovery as recipe
import interrupted_generation_recovery as interrupted
import build_records
import build_resources

TEST_PARENT = Path(os.environ.get("FPG_RECOVERY_TEST_DIR", ROOT / "work/test_interrupted_generation_recovery"))
BID = "B-20261115T000100Z-fixture"
TASK, RUN = "TASK-ARCHITECTURE-B3-FIXTURE", "RUN-B3-FIXTURE"
SUPERVISOR, CHILD = 40102, 40103


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Fixture:
    def __init__(self):
        TEST_PARENT.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="b3-recovery-", dir=TEST_PARENT)
        self.root = Path(self.tmp.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.sources = [{"module": "FinitePGroups.Fixture" + str(i),
                         "path": "FinitePGroups/Fixture" + str(i) + ".lean",
                         "bytes": 1, "sha256": "a" * 64} for i in range(653)]
        self.source_sha = recipe.canonical_hash(self.sources)
        self.stack.enter_context(patch.object(recipe, "EXPECTED_SOURCE_SHA256", self.source_sha))
        profile = recipe.get_recovery_profile(recipe.RECOVERY_TARGET)
        profile = replace(profile, source_policy=replace(profile.source_policy,
            expected_source_sha256=self.source_sha))
        self.stack.enter_context(patch.object(recipe_policy, "_RECOVERY_PROFILES",
            MappingProxyType({**recipe_policy._RECOVERY_PROFILES, recipe.RECOVERY_TARGET: profile})))
        assert recipe.get_recovery_profile(recipe.RECOVERY_TARGET) is profile
        anchor = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0)
        self.times = [(anchor + timedelta(seconds=i)).isoformat() for i in range(10)]
        self.prefix = ".coord/build_exit/" + BID
        self.directory = recipe.recovery_receipt_dir(self.root, BID).relative_to(self.root).as_posix()
        command = [recipe.RECOVERY_TAG, recipe.RECOVERY_TARGET]
        self.actual_commands = [[str(self.root / "synthetic/lake.exe"), "build", "FinitePGroups"],
                                [str(self.root / "synthetic/lake.exe"), "build", "FinitePGroups.Fixture"]]
        inputs = {"recipe": recipe.RECOVERY_TAG,
            "manifest": self.ref("evidence/manifest.json", b'{"fixture":"no native build"}\n'),
            "implementation_acceptance": self.ref("evidence/acceptance.json", b'{"synthetic":true}\n'),
            "plan": self.ref("evidence/plan.json", b'{"synthetic":true}\n'),
            "historical_references": {"original_failure": self.ref("evidence/failure.json", b'{"failed":true}\n')},
            "origin_generation_build_id": recipe.ORIGIN_BUILD_ID,
            "origin_generation": recipe.ORIGIN_GENERATION,
            "source_vector_sha256": self.source_sha,
            "import_graph_sha256": profile.source_policy.import_graph_sha256,
            "sources": self.sources,
            "root_modules": ["FinitePGroups.Fixture" + str(i) for i in range(354)],
            "targets": ["FinitePGroups.Fixture" + str(i) for i in range(164)],
            "files": [{"path": relative, "bytes": 0, "sha256": "a" * 64}
                      for relative in recipe.CURRENT_INPUT_PATHS],
            "actual_commands": self.actual_commands,
            "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE"}
        fp = {"class": "B3", "target": recipe.RECOVERY_TARGET,
              "argv": command, "recovery_inputs": inputs}
        request_id = "BR-B3-INTERRUPTED-FIXTURE"
        main_request = {"schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
            "request_id": request_id, "task_id": TASK, "run_id": RUN,
            "build_kind": recipe.RECOVERY_KIND, "validated_target": recipe.RECOVERY_TARGET,
            "source_fingerprint": self.source_sha}
        row = {"build_id": BID, "class": "B3", "cost": 1, "state": "FAILED",
            "target_key": "synthetic-target", "cmd": json.dumps(command), "run_id": RUN, "task_id": TASK,
            "tokens": 0, "exclusive": 1, "created_at": self.times[0], "started_at": self.times[1],
            "finished_at": self.times[7], "pid": SUPERVISOR, "exit_code": 1, "plane": "BUILD",
            "content_key": recipe.canonical_hash(fp),
            "content_fingerprint": json.dumps(fp, ensure_ascii=False, sort_keys=True),
            "command_origin": "MAIN_CANONICAL_BUILDER", "build_kind": recipe.RECOVERY_KIND,
            "validated_target": recipe.RECOVERY_TARGET, "command_template_version": "BUILD_INTENT_V1",
            "source_request_id": request_id, "source_request_sha256": digest(canonical(main_request)),
            "source_fingerprint": self.source_sha, "request_path": "", "worker_id": "", "lease_id": "",
            "expected_artifact": "", "provenance_status": "MAIN_STRUCTURED_VALIDATED",
            "resource_class": "B3", "policy_version": "BUILD_POLICY_V1",
            "scheduling_policy": "MAIN_EXCLUSIVE_GENERATION_RECOVERY", "intent_key": "fixture-intent",
            "historical_predecessor_id": "", "revalidation_reason": "MAIN_EXPLICIT_FRESH",
            "trigger_type": "REGRESSION_SUSPECT", "checkpoint_ref": "evidence/acceptance.json",
            "admission_status": "ACCEPTED", "refusal_reason": ""}
        self.conn.execute("INSERT INTO builds (" + ",".join('"' + k + '"' for k in row)
                          + ") VALUES (" + ",".join("?" for _ in row) + ")", list(row.values()))
        self.conn.execute("INSERT INTO tasks (task_id,state,lane,target,read_set,write_set) VALUES(?,?,?,?,?,?)",
                          (TASK, "READY", "architecture", "synthetic", "[]", "[]"))
        self.row = self.conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
        self.lock = self.put("tools/coordinator/.lean_resource.lock", ("BUILD:" + BID + ":B3").encode())
        st = self.lock.stat()
        self.receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
            "holder": "BUILD:" + BID + ":B3",
            "identity": dict(zip(interrupted.IDENTITY_FIELDS, interrupted._identity(st)))}
        self.event("BUILD_REQUEST", {"class": "B3", "state": "QUEUED", "content_key": row["content_key"],
            "target": row["validated_target"], "command_origin": row["command_origin"],
            "build_kind": row["build_kind"], "validated_target": row["validated_target"],
            "intent_key": row["intent_key"], "historical_predecessor_id": "",
            "trigger_type": row["trigger_type"], "checkpoint_ref": row["checkpoint_ref"]}, self.times[0])
        self.event("BUILD_ADMISSION", {"trigger_type": row["trigger_type"],
            "checkpoint_ref": row["checkpoint_ref"], "admission_status": "ACCEPTED",
            "refusal_reason": "", "content_key": row["content_key"]}, self.times[0], task_id="", run_id="")
        self.event("BUILD_GRANTED", {"class": "B3", "tokens": 1, "drain": True,
                                    "resource_lock_receipt": self.receipt}, self.times[1])
        self.terminal = {"kind": "BUILD_RESULT_UNQUALIFIED", "exit_code": 1,
            "actual_process_exit_code": None, "actual_process_kind": "LAST_PHASE_LAKE_CHILD",
            "supervisor_exit_code": 1, "supervisor_exit_observed": True, "process_started": True,
            "execution_observed": False, "child_pid": None,
            "child_termination_reason": "GENERATION_RECOVERY_PHASE_TERMINATION_UNVERIFIED",
            "resource_lock_receipt_present": True, "resource_lock_released": False,
            "class": "B3", "content_key": row["content_key"],
            "content_fingerprint": row["content_fingerprint"], "stale_input": False,
            "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE"}
        self.event("PROGRESS", self.terminal, self.times[7])
        self.prepared = {"schema": "LOCAL_TREE_INCREMENTAL_RECOVERY_PREPARED_V1",
            "broker_job": fresh_full_tree.tree_job(self.row), "receipt_directory": self.directory,
            "generation": recipe.ORIGIN_GENERATION, "origin_generation_build_id": recipe.ORIGIN_BUILD_ID,
            "inputs_before": inputs, "actual_commands": self.actual_commands,
            "prepared_at_utc": self.times[2],
            "derived_config": self.ref(recipe.ORIGIN_GENERATION + "/lakefile.toml", b"# synthetic\n")}
        self.outer = {"schema": "BUILD_RUNNER_GENERATION_RECOVERY_V1", "state": "STARTING",
            "command": command, "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(self.root),
            "runner_pid": SUPERVISOR, "supervisor_pid": SUPERVISOR, "prepared": self.prepared,
            "phases": [{"phase": 1, "status": "STARTING", "gate_passed": False,
                "actual_child_pid": None, "actual_child_exit_code": None,
                "metadata": None, "result": None, "validation_error": None, "observed_child_outcome": {}},
                {"phase": 2, "status": "NOT_STARTED_BY_PARENT", "reason": "PHASE1_GATE_NOT_PAID"}],
            "returncode": None, "returncode_kind": None, "runner_error": None, "artifact_receipt": None,
            "artifact_observation_error": None, "finished_at_utc": None, "logging_errors": [],
            "started_at_utc": self.times[3]}
        self.phase = {"schema": "BUILD_RUNNER_LOG_V1", "state": "RUNNING", "command": self.actual_commands[0],
            "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(self.root),
            "runner_pid": SUPERVISOR, "supervisor_pid": SUPERVISOR, "child_pid": CHILD,
            "stdout_path": self.directory + "/p1.stdout", "stderr_path": self.directory + "/p1.stderr",
            "lean_num_threads": "1", "logging_errors": [], "started_at_utc": self.times[4],
            "child_start_observed_before_utc": self.times[5], "child_start_observed_after_utc": self.times[6],
            **dict.fromkeys(interrupted.NULL_TERMINAL_FIELDS)}
        self.flush()
        for relative in (self.prefix + ".stdout", self.prefix + ".stderr",
                         self.directory + "/p1.stdout", self.directory + "/p1.stderr"):
            self.put(relative, b"original diagnostic bytes\n")
        self.original_files = {p.relative_to(self.root).as_posix(): p.read_bytes()
                               for p in self.root.rglob("*") if p.is_file()}
        self.original_row = dict(self.row)
        self.original_events = build_records.build_event_rows(self.conn, BID)
        self.release_calls = 0

    def put(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def ref(self, relative, raw):
        self.put(relative, raw)
        return {"path": relative, "bytes": len(raw), "sha256": digest(raw)}

    def flush(self):
        for relative, value in [(self.directory + "/prepared.json", self.prepared),
                                (self.prefix + ".metadata.json", self.outer),
                                (self.directory + "/p1.metadata.json", self.phase)]:
            self.put(relative, canonical(value))

    def event(self, kind, payload, ts, task_id=TASK, run_id=RUN):
        self.conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) "
                          "VALUES(?,?,?,?,?,?,?)", (ts, kind, task_id, run_id, BID, "", json.dumps(payload)))

    def update_event(self, index, payload):
        eid = self.original_events[index]["event_id"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), eid))

    def emit(self, conn, kind, *, payload, task_id, run_id, build_id, agent, root):
        assert root == self.root and build_id == BID and agent == "main"
        self.event(kind, payload, interrupted._utc(), task_id=task_id, run_id=run_id)

    def release(self, root, receipt):
        assert root == self.root and root.is_relative_to(TEST_PARENT.resolve())
        assert receipt == self.receipt
        self.release_calls += 1
        self.lock.unlink()  # Synthetic temp fixture only; production uses pinned-handle release.
        return True

    def invoke(self, *, pid_state="not_running", inventory=None, release=None, emit=None):
        observation = {"scope": "MOCK_NATIVE_BOUNDARY_NOT_OS_EVIDENCE", "observed_process_count": 1,
                       "inventory_sha256": "f" * 64, "descendant_roots": [SUPERVISOR, CHILD]}
        with ExitStack() as stack, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            stack.enter_context(patch.object(build_resources, '_terminal_lock_pid_state',
                side_effect=pid_state if callable(pid_state) else None,
                return_value=pid_state if not callable(pid_state) else None))
            stack.enter_context(patch.object(build_resources, '_main_killed_workload_absence',
                side_effect=inventory if callable(inventory) else None,
                return_value=observation if inventory is None else inventory))
            stack.enter_context(patch.object(build_resources, 'release_lean_resource_lock',
                                            side_effect=release or self.release))
            stack.enter_context(patch.object(build_recovery, 'emit_event', side_effect=emit or self.emit))
            stack.enter_context(patch.object(builds, "popen_drain_job",
                side_effect=AssertionError("test must not start a compiler or child")))
            if not self.conn.in_transaction:
                self.conn.execute("BEGIN IMMEDIATE")
            return build_recovery.recover_interrupted_generation(self.conn, self.root, self.db)

    def close(self):
        self.stack.close()
        self.conn.close()
        self.tmp.cleanup()


class InterruptedGenerationRecoveryTests(unittest.TestCase):
    def fixture(self):
        f = Fixture()
        self.addCleanup(f.close)
        return f

    def test_exact_b3_recovers_once_preserving_unknown_exit_and_history(self):
        f = self.fixture()
        self.assertTrue(f.invoke())
        f.conn.execute("COMMIT")
        self.assertFalse(f.lock.exists())
        self.assertEqual(f.release_calls, 1)
        self.assertEqual(dict(f.conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()), f.original_row)
        for relative, raw in f.original_files.items():
            if relative != "tools/coordinator/.lean_resource.lock":
                self.assertEqual((f.root / relative).read_bytes(), raw)
        events = build_records.build_event_rows(f.conn, BID)
        self.assertEqual(events[:-1], f.original_events)
        result = json.loads(events[-1]["payload"])
        self.assertIsNone(result["actual_child_exit"])
        self.assertTrue(result["resource_only"])
        self.assertTrue(result["child_exit_unknown"])
        self.assertFalse(f.invoke())
        self.assertEqual(f.release_calls, 1)
        self.assertFalse((f.root / (f.prefix + ".rc")).exists())

    def test_requires_existing_main_transaction(self):
        f = self.fixture()
        self.assertFalse(build_recovery.recover_interrupted_generation(f.conn, f.root, f.db))
        self.assertTrue(f.lock.exists())

    def test_live_unknown_or_reused_pid_refused(self):
        for pid in (SUPERVISOR, CHILD):
            for state in ("running", "unknown"):
                with self.subTest(pid=pid, state=state):
                    f = self.fixture()
                    self.assertFalse(f.invoke(pid_state=lambda value: state if value == pid else "not_running"))
                    self.assertTrue(f.lock.exists())
                    self.assertEqual(f.release_calls, 0)

    def test_incomplete_or_active_native_inventory_refused(self):
        f = self.fixture()
        self.assertFalse(f.invoke(inventory=lambda *_args, **_kwargs: None))
        self.assertTrue(f.lock.exists())

    def test_second_inventory_failure_refused_after_intent(self):
        f = self.fixture()
        count = 0
        def observe(*_args, **_kwargs):
            nonlocal count
            count += 1
            return {"mock": True} if count == 1 else None
        self.assertFalse(f.invoke(inventory=observe))
        self.assertTrue(f.lock.exists())
        self.assertEqual(count, 2)
        intents = list((f.root / ".coord/build_exit").glob(BID + ".resource-recovery.*.intent.json"))
        self.assertEqual(len(intents), 1)
        old_bytes = intents[0].read_bytes()
        self.assertTrue(f.invoke())
        self.assertEqual(intents[0].read_bytes(), old_bytes)
        self.assertEqual(len(list((f.root / ".coord/build_exit").glob(BID + ".resource-recovery.*.intent.json"))), 2)

    def test_complete_original_lock_identity_required_not_holder_alone(self):
        f = self.fixture()
        receipt = copy.deepcopy(f.receipt)
        receipt["identity"]["ino"] += 1
        f.update_event(2, {"class": "B3", "tokens": 1, "drain": True, "resource_lock_receipt": receipt})
        self.assertFalse(f.invoke())
        self.assertTrue(f.lock.exists())

    def test_bound_prepared_phase_and_main_provenance_required(self):
        for fault in ("phase_command", "prepared_command", "request_sha", "child_exit", "false_success"):
            with self.subTest(fault=fault):
                f = self.fixture()
                if fault == "phase_command":
                    f.phase["command"] = ["untrusted-command"]
                    f.flush()
                elif fault == "prepared_command":
                    f.outer["prepared"] = copy.deepcopy(f.prepared)
                    f.outer["prepared"]["broker_job"]["command"] = ["untrusted-command"]
                    f.put(f.prefix + ".metadata.json", canonical(f.outer))
                elif fault == "request_sha":
                    f.conn.execute("UPDATE builds SET source_request_sha256=? WHERE build_id=?", ("0" * 64, BID))
                elif fault == "child_exit":
                    f.phase["child_returncode"] = 0
                    f.flush()
                else:
                    term = copy.deepcopy(f.terminal)
                    term["execution_observed"] = True
                    f.update_event(3, term)
                self.assertFalse(f.invoke())
                self.assertTrue(f.lock.exists())

    def test_later_terminal_or_phase2_evidence_refused(self):
        for relative in (".rc", ".pending-rc", "/p1.rc", "/p1.result.json", "/p2.stdout", "/result.json"):
            with self.subTest(relative=relative):
                f = self.fixture()
                name = (f.prefix if relative.startswith(".") else f.directory) + relative
                f.put(name, b"new evidence")
                self.assertFalse(f.invoke())
                self.assertTrue(f.lock.exists())

    def test_final_recheck_detects_late_terminal_evidence(self):
        f = self.fixture()
        count = 0
        def observe(*_args, **_kwargs):
            nonlocal count
            count += 1
            if count == 2:
                f.put(f.directory + "/p2.rc", b"0")
            return {"mock": True}
        self.assertFalse(f.invoke(inventory=observe))
        self.assertTrue(f.lock.exists())

    def test_final_recheck_detects_log_or_control_change(self):
        for fault in ("log", "row", "event", "lock"):
            with self.subTest(fault=fault):
                f = self.fixture()
                count = 0
                def observe(*_args, **_kwargs):
                    nonlocal count
                    count += 1
                    if count == 2:
                        if fault == "log":
                            f.put(f.directory + "/p1.stdout", b"changed")
                        elif fault == "row":
                            f.conn.execute("UPDATE builds SET pid=50000 WHERE build_id=?", (BID,))
                        elif fault == "event":
                            f.event("PROGRESS", {"external_change": True}, interrupted._utc())
                        else:
                            f.put("tools/coordinator/.lean_resource.lock", b"BUILD:NEW:B3")
                    return {"mock": True}
                self.assertFalse(f.invoke(inventory=observe))
                self.assertTrue(f.lock.exists())

    def test_reparse_lock_or_ancestor_refused_without_native_symlink_privilege(self):
        from types import SimpleNamespace
        actual_lstat = Path.lstat
        for ancestor in (False, True):
            with self.subTest(ancestor=ancestor):
                f = self.fixture()
                suspect = f.lock.parent if ancestor else f.lock
                def inspect(path, *args, **kwargs):
                    original = actual_lstat(path, *args, **kwargs)
                    if path == suspect:
                        return SimpleNamespace(st_mode=original.st_mode, st_file_attributes=0x400)
                    return original
                with patch.object(Path, "lstat", new=inspect):
                    self.assertFalse(f.invoke())
                self.assertTrue(f.lock.exists())
                self.assertEqual(f.release_calls, 0)

    def test_prior_intent_never_substitutes_for_fresh_revalidation(self):
        f = self.fixture()
        old = f.put(f.prefix + ".resource-recovery.older.intent.json", b"prior audit artifact")
        self.assertFalse(f.invoke(pid_state="running"))
        self.assertTrue(f.lock.exists())
        self.assertTrue(f.invoke())
        self.assertEqual(old.read_bytes(), b"prior audit artifact")

    def test_pinned_release_failure_is_not_success(self):
        f = self.fixture()
        self.assertFalse(f.invoke(release=lambda *_args: False))
        self.assertTrue(f.lock.exists())
        self.assertEqual(build_records.build_event_rows(f.conn, BID), f.original_events)
        self.assertTrue(f.invoke())
        self.assertEqual(len(list((f.root / ".coord/build_exit").glob(BID + ".resource-recovery.*.intent.json"))), 2)

    def test_event_failure_after_release_keeps_durable_intent_and_outcome(self):
        f = self.fixture()
        with self.assertRaisesRegex(RuntimeError, "audit failure"):
            f.invoke(emit=lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("audit failure")))
        f.conn.execute("ROLLBACK")
        self.assertFalse(f.lock.exists())
        self.assertEqual(dict(f.conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()), f.original_row)
        self.assertEqual(build_records.build_event_rows(f.conn, BID), f.original_events)
        outcomes = list((f.root / ".coord/build_exit").glob(BID + ".resource-recovery.*.outcome.json"))
        self.assertEqual(len(outcomes), 1)
        outcome = json.loads(outcomes[0].read_text())
        self.assertTrue(outcome["pinned_release_returned"])
        self.assertFalse(outcome["sqlite_commit_observed"])
        self.assertIsNone(outcome["actual_child_exit"])

    def test_existing_reap_gate_controls_new_recovery(self):
        # No production root is passed; all other reap branches are boundary mocks.
        f = self.fixture()
        with ExitStack() as stack:
            for name in ('recover_terminal_resource_lock', 'recover_main_killed_resource_lock', 'recover_timeout_resource_lock'):
                stack.enter_context(patch.object(build_recovery, name, return_value=False))
            stack.enter_context(patch.object(builds, "resolve_build_timeout_s", return_value=300))
            recover = stack.enter_context(patch.object(build_recovery, "recover_interrupted_generation", return_value=False))
            build_recovery.reap_finished_and_sweep_ghosts(f.conn, f.root, f.db, recover_timeout_locks=False)
            recover.assert_not_called()
            build_recovery.reap_finished_and_sweep_ghosts(f.conn, f.root, f.db, recover_timeout_locks=True)
            recover.assert_called_once_with(f.conn, f.root, f.db)


class FutureRunnerDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        TEST_PARENT.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="b3-supervisor-", dir=TEST_PARENT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.exit_path = self.root / ".coord/build_exit/B-future.rc"
        self.exit_path.parent.mkdir(parents=True)
        self.command = [recipe.RECOVERY_TAG, recipe.RECOVERY_TARGET]

    def test_default_and_wait_supervisors_capture_separate_raw_files(self):
        for wait in (False, True):
            with self.subTest(wait=wait):
                exit_path = self.exit_path.with_name("B-" + str(wait) + ".rc")
                class Process:
                    pid = 50101
                proc = Process()
                def launch(argv, **kwargs):
                    self.assertFalse(kwargs["shell"])
                    self.assertEqual(kwargs["cwd"], str(self.root))
                    kwargs["stdout"].write(b"supervisor raw stdout\n")
                    kwargs["stderr"].write(b"supervisor crash traceback\n")
                    self.assertNotEqual(kwargs["stdout"].name, str(exit_path.with_suffix(".stdout")))
                    return proc
                with patch.object(builds.subprocess, "Popen", side_effect=launch), \
                     patch.object(interrupted, "native_process_identity", return_value={"status": "TEST_FIXTURE"}):
                    self.assertIs(builds.popen_drain_job(self.command, cwd=str(self.root),
                        wait_sync=wait, command_origin="MAIN_CANONICAL_BUILDER", exit_path=exit_path), proc)
                self.assertIn(b"traceback", exit_path.with_suffix(".supervisor.stderr").read_bytes())
                meta = json.loads(exit_path.with_suffix(".supervisor.launch.json").read_text())
                self.assertEqual(meta["supervisor_pid"], proc.pid)
                self.assertFalse(meta["child_exit_observed"])
                self.assertFalse(exit_path.with_suffix(".stdout").exists())

    @unittest.skipUnless(os.name == "nt", "Windows creation identity requires Windows")
    def test_native_identity_from_owned_benign_python_handle(self):
        import subprocess
        # Real short-lived Python only; no compiler, production state, or recovery.
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "pass"],
            cwd=str(self.root), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, shell=False)
        try:
            identity = interrupted.native_process_identity(child)
            self.assertEqual(child.wait(timeout=10), 0)
            self.assertEqual(identity["status"], "OBSERVED")
            self.assertEqual(identity["pid"], child.pid)
            self.assertGreater(identity["creation_filetime_100ns"], 0)
            self.assertEqual(identity["basis"], "ORIGINAL_POPEN_HANDLE")
        finally:
            if child.poll() is None:
                child.wait(timeout=10)

    def test_existing_supervisor_raw_file_refuses_before_popen(self):
        self.exit_path.with_suffix(".supervisor.stderr").write_bytes(b"previous")
        with patch.object(builds.subprocess, "Popen") as call:
            with self.assertRaises(ValueError):
                builds.popen_drain_job(self.command, cwd=str(self.root), wait_sync=False,
                    command_origin="MAIN_CANONICAL_BUILDER", exit_path=self.exit_path)
        call.assert_not_called()
        self.assertEqual(self.exit_path.with_suffix(".supervisor.stderr").read_bytes(), b"previous")

    def test_post_popen_diagnostic_failure_preserves_process_ownership(self):
        class Process:
            pid = 50102
        proc = Process()
        with patch.object(builds.subprocess, "Popen", return_value=proc), \
             patch.object(build_recovery, "_write_exclusive", side_effect=OSError("diagnostic write failed")), \
             redirect_stderr(io.StringIO()):
            self.assertIs(builds.popen_drain_job(self.command, cwd=str(self.root), wait_sync=False,
                command_origin="MAIN_CANONICAL_BUILDER", exit_path=self.exit_path), proc)






if __name__ == "__main__":
    unittest.main()
