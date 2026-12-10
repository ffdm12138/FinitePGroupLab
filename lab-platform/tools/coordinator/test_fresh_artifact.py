"""Whole-module synthetic tests. Main alone may admit execution in a short snapshot.

No Lean/Lake or native process is executed. SQLite is in-memory; adapter mode=ro
connections are explicitly mapped to that exact fixture connection. Every fake
output is labelled synthetic and is never mathematical or production evidence.
"""
from __future__ import annotations
import build_recovery
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if os.environ.get("FPG_FA_SYNTHETIC") != "MAIN_GRANTED_SYNTHETIC_ONLY":
    raise RuntimeError("Main synthetic execution grant and isolated snapshot are required")
SNAPSHOT = Path(os.environ["FPG_FA_SNAPSHOT_ROOT"]).resolve()
FIXTURES = Path(os.environ["FPG_FA_FIXTURE_ROOT"]).resolve()
COORD = SNAPSHOT / "tools/coordinator"
canonical_fixture = (
    SNAPSHOT == Path(__file__).resolve().parents[2]
    and bool(os.environ.get("FPG_STRUCTURAL_FIXTURE_ROOT"))
    and FIXTURES == Path(os.environ["FPG_STRUCTURAL_FIXTURE_ROOT"]).resolve()
    and FIXTURES.is_relative_to(SNAPSHOT / "work/session")
    and FIXTURES != SNAPSHOT / "work/session"
)
private_fixture = (FIXTURES.is_relative_to(SNAPSHOT.parent)
                   and not FIXTURES.is_relative_to(SNAPSHOT))
if Path(__file__).resolve().parent != COORD or not (canonical_fixture or private_fixture):
    raise RuntimeError("Invalid synthetic snapshot/fixture separation")
sys.path.insert(0, str(COORD))
import core
import fresh_artifact as fresh
import build_runner as runner
import builds
import build_reuse as reuse
import worker_protocol
import program
import build_neg_cache as neg_cache
import build_fingerprint
import build_resource_native
import build_resources
for imported in (core, fresh, runner, builds, reuse, worker_protocol, program, neg_cache):
    if Path(imported.__file__).resolve().parent != COORD:
        raise RuntimeError("Whole module escaped admitted snapshot: " + imported.__name__)

BUILD_COLUMNS = (
    "build_id", "class", "cost", "state", "target_key", "cmd", "run_id", "task_id",
    "tokens", "exclusive", "created_at", "content_key", "content_fingerprint", "plane",
    "command_origin", "build_kind", "validated_target", "command_template_version",
    "source_request_id", "source_request_sha256", "source_fingerprint", "request_path",
    "worker_id", "lease_id", "expected_artifact", "provenance_status", "resource_class",
    "policy_version", "scheduling_policy", "intent_key", "historical_predecessor_id",
    "revalidation_reason", "trigger_type", "checkpoint_ref", "admission_status",
    "refusal_reason", "started_at", "finished_at", "exit_code", "pid",
)
INTEGER_COLUMNS = {"cost", "tokens", "exclusive", "exit_code", "pid"}
NEXT_FIXTURE = 0


class Fixture:
    def __init__(self, test):
        global NEXT_FIXTURE
        NEXT_FIXTURE += 1
        self.test = test
        self.root = FIXTURES / ("%03d" % NEXT_FIXTURE)
        self.root.mkdir(exist_ok=False)
        self.bid = "B-FA-%03d" % NEXT_FIXTURE
        self.pid = 800000 + NEXT_FIXTURE
        self.output = self.root / fresh.FRESH_ROOT / self.bid
        self.exit = self.root / ".coord/build_exit" / (self.bid + ".rc")
        self.put(fresh.FRESH_TARGET, b"import Mathlib\n-- SYNTHETIC SOURCE FIXTURE ONLY\n")
        self.put("lean-toolchain", b"leanprover/lean4:v4.34.0-rc1\n")
        self.put("lakefile.toml", b'name = "SyntheticFixture"\n')
        self.put("lake-manifest.json", b'{"synthetic":true}\n')
        for name in fresh.INPUT_PATHS[4:]:
            self.put(name, ("# SYNTHETIC BINDING FOR " + name + "\n").encode())
        self.elan = self.root / "elan"
        for name in ("lake", "lean"):
            rel = "elan/toolchains/leanprover--lean4---v4.34.0-rc1/bin/" + name + (".exe" if os.name == "nt" else "")
            self.put(rel, b"SYNTHETIC NONEXECUTABLE TOOL IDENTITY\n" + name.encode())
        self.env = patch.dict(os.environ, {"ELAN_HOME": str(self.elan)})
        self.env.start(); test.addCleanup(self.env.stop)
        self.ckey, self.fp = fresh.fresh_fingerprint(self.root, fresh.FRESH_TARGET)
        policy = builds.build_policy(fresh.FRESH_KIND, fresh.FRESH_TARGET)
        self.source_sha = fresh.fresh_source_fingerprint(self.root, fresh.FRESH_TARGET)
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        test.addCleanup(self.conn.close)
        columns = ",".join('"' + name + '" ' + ("INTEGER" if name in INTEGER_COLUMNS else "TEXT")
                           for name in BUILD_COLUMNS)
        self.conn.execute("CREATE TABLE builds (" + columns + ",PRIMARY KEY(build_id))")
        self.conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,state TEXT,owner_run_id TEXT,lane TEXT,read_set TEXT,write_set TEXT,target TEXT)")
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,build_id TEXT,task_id TEXT,run_id TEXT,payload TEXT)")
        self.conn.execute("CREATE TABLE worker_leases(lease_id TEXT,task_id TEXT,run_id TEXT,worker_id TEXT,state TEXT,expires_at TEXT)")
        self.conn.execute("CREATE TABLE historical_builds(build_id TEXT PRIMARY KEY)")
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)", (
            "TASK-FA", "RUNNING", "RUN-FA", "engineering", json.dumps([fresh.FRESH_TARGET]), "[]", fresh.FRESH_TARGET))
        values = {name: "" for name in BUILD_COLUMNS}
        values.update(build_id=self.bid, **{"class": "B1"}, cost=1, state="RUNNING",
            target_key="SYNTHETIC", cmd=json.dumps([fresh.FRESH_TAG, fresh.FRESH_TARGET]),
            run_id="RUN-FA", task_id="TASK-FA", tokens=1, exclusive=0,
            created_at=datetime.now(timezone.utc).isoformat(), content_key=self.ckey,
            content_fingerprint=self.fp, plane="BUILD", command_origin="MAIN_CANONICAL_BUILDER",
            build_kind=fresh.FRESH_KIND, validated_target=fresh.FRESH_TARGET,
            command_template_version=core.BUILD_COMMAND_TEMPLATE_VERSION,
            source_request_id="BR-SYNTHETIC-FA", source_fingerprint=self.source_sha,
            provenance_status="MAIN_STRUCTURED_VALIDATED", resource_class="B1",
            policy_version=policy["policy_version"], scheduling_policy=policy["scheduling_policy"],
            intent_key=builds.canonical_build_intent_key("TASK-FA", fresh.FRESH_KIND, fresh.FRESH_TARGET, self.source_sha),
            admission_status="ACCEPTED", pid=os.getpid(), exit_code=None)
        request = {"schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
                   "request_id": values["source_request_id"], "task_id": "TASK-FA",
                   "run_id": "RUN-FA", "build_kind": fresh.FRESH_KIND,
                   "validated_target": fresh.FRESH_TARGET, "source_fingerprint": self.source_sha}
        values["source_request_sha256"] = hashlib.sha256(json.dumps(
            request, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.conn.execute("INSERT INTO builds (" + ",".join('"' + k + '"' for k in BUILD_COLUMNS)
                          + ") VALUES(" + ",".join("?" for _ in BUILD_COLUMNS) + ")",
                          [values[k] for k in BUILD_COLUMNS])
        holder = "BUILD:" + self.bid + ":B1"
        self.put("tools/coordinator/.lean_resource.lock", holder.encode())
        self.lock_receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                             "holder": holder, "identity": {"dev": 1, "ino": NEXT_FIXTURE,
                             "size": len(holder), "mtime_ns": 10, "ctime_ns": 10}}
        self.emit(self.conn, "BUILD_GRANTED", task_id="TASK-FA", run_id="RUN-FA", build_id=self.bid,
                  payload={"class": "B1", "drain": True, "resource_lock_receipt": self.lock_receipt})
        self.old_cache = self.put(".lake/build/lib/lean/FinitePGroups/FrontierR4/KernelProjectionRank.olean",
                                  b"OLD SYNTHETIC CACHE MUST NOT BE REUSED OR CHANGED\n")
        self.native_count = 0

    def put(self, rel, raw):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def row(self):
        return self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()

    def emit(self, conn, kind, *, task_id="", run_id="", build_id="", payload=None, root=None):
        if conn is not self.conn:
            raise AssertionError("event escaped exact in-memory fixture")
        conn.execute("INSERT INTO events(event_type,build_id,task_id,run_id,payload) VALUES(?,?,?,?,?)",
                     (kind, build_id, task_id, run_id, json.dumps(payload or {})))

    def ro_connection(self, database, *, uri=False):
        expected = (self.root / ".coord/state.sqlite").as_uri() + "?mode=ro"
        if database != expected or uri is not True:
            raise AssertionError("adapter attempted database IO outside exact synthetic connection")
        fixture = self
        class ReadOnlyView:
            @property
            def row_factory(inner):
                return fixture.conn.row_factory
            @row_factory.setter
            def row_factory(inner, value):
                if value is not sqlite3.Row:
                    raise AssertionError("unexpected row factory")
            def execute(inner, sql, parameters=()):
                if not sql.startswith("SELECT * FROM builds WHERE build_id="):
                    raise AssertionError("non-readonly adapter SQL")
                return fixture.conn.execute(sql, parameters)
            def close(inner):
                pass
        return ReadOnlyView()

    def run(self, rc=0, missing=(), optional=(), on_wait=None, popen_error=None, wait_error=None):
        fixture = self
        inputs = json.loads(self.fp)["fresh_inputs"]
        expected = fresh.actual_command(self.root, self.bid, inputs)
        def popen(command, **kwargs):
            self.native_count += 1
            self.test.assertEqual(command, expected)
            self.test.assertTrue(Path(command[0]).is_absolute())
            self.test.assertTrue(Path(command[2]).is_absolute())
            self.test.assertFalse(kwargs["shell"])
            self.test.assertEqual(kwargs["cwd"], str(self.root))
            self.test.assertEqual(kwargs["env"]["LEAN_NUM_THREADS"], "1")
            self.test.assertEqual(kwargs["stdin"], runner.subprocess.DEVNULL)
            if popen_error is not None:
                raise popen_error
            kwargs["stdout"].write(b"SYNTHETIC COMPILER STDOUT\n")
            kwargs["stderr"].write(b"SYNTHETIC COMPILER STDERR\n")
            class Child:
                pid = fixture.pid
                def wait(inner):
                    metadata = fixture.metadata()
                    fixture.test.assertEqual(metadata["state"], "RUNNING")
                    fixture.test.assertEqual(metadata["child_pid"], fixture.pid)
                    for suffix, path in fresh.output_paths(fixture.root, fixture.bid).items():
                        if (suffix in fresh.REQUIRED_SUFFIXES and suffix not in missing) or suffix in optional:
                            path.write_bytes(b"SYNTHETIC ARTIFACT NOT LEAN EVIDENCE:" + suffix.encode())
                    if on_wait:
                        on_wait()
                    if wait_error is not None:
                        raise wait_error
                    return rc
            return Child()
        with patch.object(fresh.sqlite3, "connect", side_effect=self.ro_connection), \
             patch.object(runner.Path, "cwd", return_value=self.root), \
             patch.object(runner.subprocess, "Popen", side_effect=popen), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return runner.main([str(self.exit), json.dumps([fresh.FRESH_TAG, fresh.FRESH_TARGET]),
                                "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"])

    def metadata(self):
        return json.loads(self.exit.with_suffix(".metadata.json").read_bytes())

    def result(self):
        return json.loads((self.output / "result.json").read_bytes())

    def finalize(self, release=True, cache=False):
        current_key, current_fp = fresh.fresh_fingerprint(self.root, fresh.FRESH_TARGET)
        with patch.object(build_recovery, 'emit_event', side_effect=self.emit), \
             patch.object(build_resources, 'release_lean_resource_lock', return_value=release), \
             patch.object(builds, "bnc", neg_cache if cache else None), redirect_stderr(io.StringIO()):
            builds.finalize_executed_build(self.conn, self.root, self.row(),
                                          int(self.exit.read_text()), current_key, current_fp)
        event = self.conn.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
        return self.row(), event["event_type"], json.loads(event["payload"])


    def reap(self, poll_branch=False, cache=False):
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch.object(build_recovery, 'emit_event', side_effect=self.emit))
            stack.enter_context(patch.object(build_resources, 'release_lean_resource_lock', return_value=True))
            stack.enter_context(patch.object(builds, "bnc", neg_cache if cache else None))
            stack.enter_context(patch.object(builds, "resolve_build_timeout_s", return_value=600))
            stack.enter_context(patch.object(build_recovery, 'recover_terminal_resource_lock', return_value=0))
            stack.enter_context(patch.object(build_recovery, 'recover_main_killed_resource_lock', return_value=0))
            poll = stack.enter_context(patch.object(build_resource_native, 'poll_pid_exit', return_value=("exited", 0)))
            if poll_branch:
                # The first rc sample misses a concurrently persisted receipt;
                # original PID observation supplies rc while the file now exists.
                stack.enter_context(patch.object(builds, "read_build_exit_file", return_value=None))
            stack.enter_context(redirect_stdout(io.StringIO()))
            stack.enter_context(redirect_stderr(io.StringIO()))
            counts = build_recovery.reap_finished_and_sweep_ghosts(
                self.conn, self.root, self.root / ".coord/state.sqlite", timeout_s=600)
            self.test.assertEqual(poll.call_count, 1 if poll_branch else 0)
        event = self.conn.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
        return counts, self.row(), event["event_type"], json.loads(event["payload"])


class FreshArtifactTests(unittest.TestCase):
    def setUp(self):
        self.no_process = patch("subprocess.Popen", side_effect=AssertionError("UNMOCKED_NATIVE_PROCESS"))
        self.no_process.start(); self.addCleanup(self.no_process.stop)
        self.no_run = patch("subprocess.run", side_effect=AssertionError("UNMOCKED_NATIVE_RUN"))
        self.no_run.start(); self.addCleanup(self.no_run.stop)
        self.f = Fixture(self)

    def test_real_wait_fields_and_fresh_group_bound(self):
        f = self.f
        old = f.old_cache.read_bytes()
        self.assertEqual(f.run(), 0)
        self.assertEqual(f.native_count, 1)
        self.assertEqual(f.exit.read_bytes(), b"0")
        result = f.result(); metadata = f.metadata()
        self.assertTrue(result["fresh_artifacts_verified"])
        self.assertTrue(result["inputs_unchanged"])
        self.assertEqual(result["inputs_after"], result["prepared"]["inputs_before"])
        self.assertEqual(result["actual_child_exit_code"], 0)
        self.assertEqual(result["child_pid"], f.pid)
        self.assertEqual(metadata["command"], [fresh.FRESH_TAG, fresh.FRESH_TARGET])
        self.assertEqual(metadata["actual_command"], result["actual_command"])
        self.assertEqual(metadata["returncode_kind"], "ACTUAL_CHILD_EXIT")
        self.assertEqual(fresh.validate_fresh_result(f.root, f.row())["actual_child_pid"], f.pid)
        for suffix in fresh.REQUIRED_SUFFIXES:
            ref = result["outputs"][suffix]["binding"]
            self.assertTrue(ref["path"].startswith(fresh.FRESH_ROOT + "/" + f.bid + "/"))
            self.assertGreater(ref["bytes"], 0)
        self.assertEqual(f.old_cache.read_bytes(), old)
        self.assertFalse(result["runtime_qualified"])
        self.assertFalse(result["baseline_qualified"])

    def test_zero_child_missing_output_is_failed_build(self):
        f = self.f
        self.assertEqual(f.run(missing=(".olean",)), 0)
        self.assertFalse(f.result()["fresh_artifacts_verified"])
        row, kind, payload = f.finalize()
        self.assertEqual(row["state"], "FAILED")
        self.assertEqual(row["exit_code"], core.CLAIM_FAIL)
        self.assertEqual(kind, "BUILD_FAIL")
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["supervisor_exit_code"], 0)
        self.assertEqual(payload["artifact_validation_exit_code"], core.CLAIM_FAIL)
        self.assertTrue(payload["resource_lock_released"])
        self.assertEqual(f.exit.read_bytes(), b"0")

    def test_each_required_output_is_rechecked(self):
        f = self.f; self.assertEqual(f.run(), 0)
        for suffix in fresh.REQUIRED_SUFFIXES:
            path = fresh.output_paths(f.root, f.bid)[suffix]
            original = path.read_bytes()
            with self.subTest(suffix=suffix):
                path.unlink()
                with self.assertRaises((ValueError, FileNotFoundError)):
                    fresh.validate_fresh_result(f.root, f.row())
                path.write_bytes(original)
        fresh.validate_fresh_result(f.root, f.row())

    def test_empty_output_cannot_pay_artifact_requirement(self):
        f = self.f; self.assertEqual(f.run(), 0)
        path = fresh.output_paths(f.root, f.bid)[".olean"]
        path.write_bytes(b"")
        with self.assertRaises(ValueError):
            fresh.validate_fresh_result(f.root, f.row())
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], kind, payload["actual_process_exit_code"]), ("FAILED", "BUILD_FAIL", 0))

    def test_optional_group_absence_is_explicit(self):
        f = self.f; self.assertEqual(f.run(), 0)
        for suffix in fresh.OPTIONAL_SUFFIXES:
            self.assertEqual(f.result()["outputs"][suffix], {"status": "ABSENT", "binding": None})

    def test_optional_group_present_bytes_are_bound(self):
        f = self.f; self.assertEqual(f.run(optional=fresh.OPTIONAL_SUFFIXES), 0)
        fresh.validate_fresh_result(f.root, f.row())
        for suffix in fresh.OPTIONAL_SUFFIXES:
            self.assertEqual(f.result()["outputs"][suffix]["status"], "OBSERVED")

    def test_optional_output_late_appearance_is_refused(self):
        f = self.f; self.assertEqual(f.run(), 0)
        fresh.output_paths(f.root, f.bid)[".olean.server"].write_bytes(b"SYNTHETIC LATE OUTPUT")
        with self.assertRaises(ValueError):
            fresh.validate_fresh_result(f.root, f.row())

    def test_artifact_bytes_changed_after_receipt_are_refused(self):
        f = self.f; self.assertEqual(f.run(), 0)
        fresh.output_paths(f.root, f.bid)[".c"].write_bytes(b"SYNTHETIC TAMPER")
        row, kind, payload = f.finalize()
        self.assertEqual(row["exit_code"], core.CLAIM_FAIL)
        self.assertEqual(kind, "BUILD_FAIL")
        self.assertIsNone(payload["fresh_artifact_evidence"])

    def test_both_raw_stream_bindings_are_rechecked(self):
        f = self.f; self.assertEqual(f.run(), 0)
        for suffix in (".stdout", ".stderr"):
            path = f.exit.with_suffix(suffix); original = path.read_bytes()
            with self.subTest(suffix=suffix):
                path.write_bytes(original + b"SYNTHETIC LATE BYTE")
                with self.assertRaises(ValueError):
                    fresh.validate_fresh_result(f.root, f.row())
                path.write_bytes(original)

    def test_source_drift_during_compilation_preserves_rc_and_fails(self):
        f = self.f
        changed = lambda: (f.root / fresh.FRESH_TARGET).write_bytes(b"import Mathlib\n-- SYNTHETIC CHANGED SOURCE\n")
        self.assertEqual(f.run(on_wait=changed), 0)
        self.assertFalse(f.result()["inputs_unchanged"])
        row, kind, payload = f.finalize()
        self.assertEqual(row["state"], "FAILED")
        self.assertNotEqual(kind, "BUILD_PASS")
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertTrue(payload["stale_input"])

    def test_root_config_drift_is_not_fresh_source_success(self):
        f = self.f
        self.assertEqual(f.run(on_wait=lambda: (f.root / "lakefile.toml").write_bytes(b'name="CHANGED"\n')), 0)
        self.assertFalse(f.result()["fresh_artifacts_verified"])
        self.assertEqual(f.finalize()[0]["state"], "FAILED")

    def test_pinned_binary_drift_is_rejected(self):
        f = self.f
        binary = Path(json.loads(f.fp)["fresh_inputs"]["toolchain"]["tools"]["lean"]["path"])
        self.assertEqual(f.run(on_wait=lambda: binary.write_bytes(b"SYNTHETIC CHANGED BINARY")), 0)
        self.assertFalse(f.result()["fresh_artifacts_verified"])
        self.assertEqual(f.finalize()[0]["state"], "FAILED")

    def test_recipe_source_drift_is_rejected(self):
        f = self.f
        self.assertEqual(f.run(on_wait=lambda: (f.root / "tools/coordinator/fresh_artifact.py").write_bytes(b"# changed\n")), 0)
        self.assertFalse(f.result()["fresh_artifacts_verified"])
        self.assertEqual(f.finalize()[0]["state"], "FAILED")

    def test_child_failure_keeps_actual_nonzero_and_partial_outputs(self):
        f = self.f; self.assertEqual(f.run(rc=7, missing=(".ilean", ".c")), 7)
        result = f.result()
        self.assertEqual(result["actual_child_exit_code"], 7)
        self.assertEqual(result["outputs"][".olean"]["status"], "OBSERVED")
        self.assertFalse(result["fresh_artifacts_verified"])
        row, kind, payload = f.finalize()
        self.assertEqual((row["exit_code"], kind, payload["actual_process_exit_code"]), (7, "BUILD_FAIL", 7))
        self.assertIsNone(payload["artifact_validation_exit_code"])
        self.assertEqual(f.exit.read_bytes(), b"7")

    def test_popen_failure_never_invents_child_outcome(self):
        f = self.f; self.assertEqual(f.run(popen_error=FileNotFoundError("synthetic executable failure")), 1)
        metadata = f.metadata()
        self.assertIsNone(metadata["child_pid"])
        self.assertIsNone(metadata["child_returncode"])
        self.assertFalse((f.output / "result.json").exists())
        row, kind, payload = f.finalize()
        self.assertNotEqual(kind, "BUILD_PASS")
        self.assertFalse(payload["execution_observed"])
        self.assertIsNone(payload["actual_process_exit_code"])
        self.assertFalse(payload["resource_lock_released"])

    def test_wait_failure_preserves_unknown_child_rc(self):
        f = self.f; self.assertEqual(f.run(wait_error=RuntimeError("synthetic failed wait")), 1)
        self.assertIsNone(f.metadata()["child_returncode"])
        self.assertFalse((f.output / "result.json").exists())
        self.assertNotEqual(f.finalize()[1], "BUILD_PASS")

    def test_boolean_wait_result_is_not_integer_rc(self):
        f = self.f; self.assertEqual(f.run(rc=False), 1)
        self.assertIsNone(f.metadata()["child_returncode"])
        self.assertNotEqual(f.finalize()[1], "BUILD_PASS")

    def test_existing_output_directory_preserved_without_popen(self):
        f = self.f
        f.output.mkdir(parents=True)
        precious = f.output / "retain.txt"; precious.write_bytes(b"KEEP PRIOR ATTEMPT")
        self.assertEqual(f.run(), 1)
        self.assertEqual(f.native_count, 0)
        self.assertEqual(precious.read_bytes(), b"KEEP PRIOR ATTEMPT")

    def test_each_preexisting_log_or_rc_is_refused_without_truncation(self):
        f = self.f
        for suffix in (".rc", ".stdout", ".stderr", ".metadata.json"):
            with self.subTest(suffix=suffix):
                path = f.exit.with_suffix(suffix)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"KEEP PRIOR LOG")
                with self.assertRaises(ValueError):
                    fresh.require_fresh_outputs_absent(f.root, f.bid)
                self.assertEqual(path.read_bytes(), b"KEEP PRIOR LOG")
                path.unlink()

    def test_runner_collision_preserves_old_stdout(self):
        f = self.f
        path = f.put(".coord/build_exit/" + f.bid + ".stdout", b"OLD STDOUT")
        self.assertEqual(f.run(), 1)
        self.assertEqual(f.native_count, 0)
        self.assertEqual(path.read_bytes(), b"OLD STDOUT")
        self.assertFalse(f.output.exists())

    def test_build_id_is_not_an_output_path_parameter(self):
        for bid in ("", "../B-escape", "B-../escape", "B-C:/escape", "B-x\\y", "B-x/y", "B-x.y", "B-" + "a" * 90):
            with self.subTest(bid=bid), self.assertRaises(ValueError):
                fresh.fresh_output_dir(self.f.root, bid)
        self.assertEqual(fresh.fresh_output_dir(self.f.root, self.f.bid), self.f.output)

    def test_arbitrary_target_flags_and_absolute_paths_are_rejected(self):
        for target in ("", "../Other.lean", "C:/Other.lean", "FinitePGroups/Other.lean",
                       fresh.FRESH_TARGET + " -o arbitrary", fresh.FRESH_TARGET.replace("/", "\\")):
            with self.subTest(target=target):
                self.assertFalse(fresh.validate_fresh_target(self.f.root, target)[0])

    def test_module_header_requires_separate_recipe(self):
        (self.f.root / fresh.FRESH_TARGET).write_bytes(b"module\nimport Mathlib\n")
        self.assertFalse(fresh.validate_fresh_target(self.f.root, fresh.FRESH_TARGET)[0])

    def test_runner_rejects_raw_argv_and_worker_origin(self):
        f = self.f
        choices = [
            ([fresh.FRESH_TAG, fresh.FRESH_TARGET, "--out", "x"], "MAIN_CANONICAL_BUILDER"),
            (["lake", "env", "lean", fresh.FRESH_TARGET, "-o", "x"], "MAIN_CANONICAL_BUILDER"),
            (["python", "-c", "pass"], "MAIN_CANONICAL_BUILDER"),
            ([fresh.FRESH_TAG, fresh.FRESH_TARGET], "WORKER"),
        ]
        with patch.object(runner.Path, "cwd", return_value=f.root), redirect_stderr(io.StringIO()):
            for command, origin in choices:
                with self.subTest(command=command, origin=origin):
                    self.assertEqual(runner.main([str(f.exit), json.dumps(command), origin, "BUILD_RUNNER_V1"]), 2)
        self.assertFalse(f.output.exists())

    def test_observation_route_still_rejects_opaque_recipe(self):
        f = self.f
        with patch.object(runner, "prepare_fresh_run") as prepare, redirect_stderr(io.StringIO()):
            self.assertEqual(runner.main([str(f.exit), json.dumps([fresh.FRESH_TAG, fresh.FRESH_TARGET]),
                                          "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_OBSERVATION_V1", "a" * 64]), 2)
        prepare.assert_not_called()

    def test_fixed_supervisor_is_required(self):
        with self.assertRaises(core.PolicyError):
            builds.popen_drain_job([fresh.FRESH_TAG, fresh.FRESH_TARGET], cwd=str(self.f.root),
                                  wait_sync=True, command_origin="MAIN_CANONICAL_BUILDER")

    def test_worker_request_vocabulary_is_unchanged(self):
        self.assertNotIn(fresh.FRESH_KIND, core.WORKER_BUILD_INTENT_KINDS)
        valid, reason, _, _ = worker_protocol.validate_worker_request_target(
            self.f.root, fresh.FRESH_KIND, fresh.FRESH_TARGET)
        self.assertFalse(valid)
        self.assertEqual(reason, "WORKER_BUILD_KIND_FORBIDDEN")

    def test_legacy_fresh_execution_refused_with_original_guards_preserved(self):
        f = self.f
        command, reason = builds.build_job_execution_command(f.conn, f.root, f.row())
        self.assertIsNone(command)
        # This historical fixture has no current certificate registration. The
        # original target-authority gate must refuse before the new mode gate.
        self.assertEqual(reason, "BUILD_EXECUTION_POLICY_REFUSED:TARGET_NOT_VALIDATED:"
                         "CERTIFICATE_EVIDENCE_UNKNOWN_NO_LAKE:MISSING_OR_OUTSIDE_FILE:"
                         "docs/registry/base_certificates.jsonl")
        for key, value in (("cmd", json.dumps(["lake", "build"])), ("source_request_sha256", "0" * 64),
                           ("source_fingerprint", "0" * 64), ("run_id", "RUN-OTHER"),
                           ("class", "B2"), ("resource_class", "B2"), ("exclusive", 1)):
            row = dict(f.row()); row[key] = value
            with self.subTest(key=key):
                command, reason = builds.build_job_execution_command(f.conn, f.root, row)
                self.assertIsNone(command)
                self.assertTrue(reason)

    def test_main_kind_rejects_worker_provenance_even_with_matching_inputs(self):
        f = self.f
        task = f.conn.execute("SELECT * FROM tasks").fetchone()
        for key, value in (("provenance_status", "LEASE_AND_SCOPE_VALIDATED"),
                           ("worker_id", "WORKER-X"), ("lease_id", "LEASE-SYNTHETIC")):
            row = dict(f.row()); row[key] = value
            with self.subTest(key=key):
                command, reason = builds._execution_guard_intent_policy(f.root, row, task)
                self.assertIsNone(command)
                self.assertIn("FRESH_ARTIFACT_MAIN_ONLY", reason)

    def test_task_state_and_scope_remain_authoritative(self):
        f = self.f
        for state, owner, scope in (("DONE", "RUN-FA", [fresh.FRESH_TARGET]),
                                    ("RUNNING", "RUN-OTHER", [fresh.FRESH_TARGET]),
                                    ("RUNNING", "RUN-FA", ["FinitePGroups/Other.lean"])):
            with self.subTest(state=state, owner=owner, scope=scope):
                f.conn.execute("UPDATE tasks SET state=?,owner_run_id=?,read_set=?", (state, owner, json.dumps(scope)))
                self.assertIsNone(builds.build_job_execution_command(f.conn, f.root, f.row())[0])

    def test_unbound_or_wrong_recipe_fingerprint_is_refused(self):
        original = json.loads(self.f.fp)
        self.assertTrue(builds._content_fingerprint_is_bound(self.f.fp))
        changes = [
            {"class": "B2"}, {"target": "../Other.lean"},
            {"argv": ["lake", "env", "lean", fresh.FRESH_TARGET]},
            {"fresh_inputs": {}}, {"extra": "caller option"},
        ]
        for changeset in changes:
            altered = dict(original); altered.update(changeset)
            with self.subTest(changes=changeset):
                self.assertFalse(builds._content_fingerprint_is_bound(json.dumps(altered)))

    def test_success_remains_excluded_from_ordinary_qualified_consumers(self):
        f = self.f; self.assertEqual(f.run(), 0)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], kind), ("DONE", "BUILD_PASS"))
        self.assertEqual(payload["effective_input_qualification"], "PARTIAL_NOT_BASELINE_ACCEPTANCE")
        self.assertFalse(payload["runtime_qualified"]); self.assertFalse(payload["baseline_qualified"])
        self.assertIsNotNone(payload["fresh_artifact_evidence"])
        self.assertFalse(reuse.qualified_build_pass(f.conn, f.root, row, f.ckey, f.fp))
        self.assertIsNone(reuse.strict_reusable_module_build(f.conn, f.root, cls="B1",
            kind=fresh.FRESH_KIND, argv=[fresh.FRESH_TAG, fresh.FRESH_TARGET],
            target=fresh.FRESH_TARGET, content_key=f.ckey, content_fingerprint=f.fp,
            source_fingerprint=f.source_sha))

    def test_failed_release_cannot_emit_qualified_pass(self):
        f = self.f; self.assertEqual(f.run(), 0)
        row, kind, payload = f.finalize(release=False)
        self.assertEqual(kind, "PROGRESS")
        self.assertEqual(payload["kind"], "BUILD_RESULT_UNQUALIFIED")
        self.assertFalse(payload["resource_lock_released"])
        self.assertFalse(reuse.qualified_build_pass(f.conn, f.root, row, f.ckey, f.fp))

    def test_missing_original_grant_cannot_emit_qualified_pass(self):
        f = self.f; self.assertEqual(f.run(), 0)
        f.conn.execute("DELETE FROM events WHERE event_type='BUILD_GRANTED'")
        self.assertNotEqual(f.finalize()[1], "BUILD_PASS")

    def test_result_receipt_deletion_cannot_be_plain_green(self):
        f = self.f; self.assertEqual(f.run(), 0)
        (f.output / "result.json").unlink()
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], kind), ("FAILED", "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)

    def test_metadata_process_or_recipe_mutation_is_refused(self):
        f = self.f; self.assertEqual(f.run(), 0)
        path = f.exit.with_suffix(".metadata.json"); original = path.read_bytes()
        meta = json.loads(original)
        for key, value in (("child_pid", f.pid + 1), ("supervisor_pid", os.getpid() + 1),
                           ("actual_command", ["lake", "build"]), ("state", "RUNNING"),
                           ("artifact_observation_error", "synthetic evidence loss")):
            with self.subTest(key=key):
                changed = dict(meta); changed[key] = value
                path.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(ValueError):
                    fresh.validate_fresh_result(f.root, f.row())
                path.write_bytes(original)

    def test_nonregular_output_is_rejected(self):
        f = self.f; self.assertEqual(f.run(), 0)
        path = fresh.output_paths(f.root, f.bid)[".olean"]
        path.unlink(); path.mkdir()
        with self.assertRaises(ValueError):
            fresh.validate_fresh_result(f.root, f.row())

    def test_reparse_metadata_is_fail_closed(self):
        path = self.f.root / fresh.FRESH_TARGET
        original = Path.lstat
        def lstat(item, *args, **kwargs):
            result = original(item, *args, **kwargs)
            if item == path:
                return SimpleNamespace(st_mode=result.st_mode, st_file_attributes=0x400)
            return result
        with patch.object(Path, "lstat", new=lstat):
            self.assertFalse(fresh.validate_fresh_target(self.f.root, fresh.FRESH_TARGET)[0])

    def test_read_race_is_not_a_stable_binding(self):
        path = self.f.root / fresh.FRESH_TARGET
        original = os.fstat
        calls = 0
        def changing(fd):
            nonlocal calls
            calls += 1
            result = original(fd)
            if calls == 2:
                return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino,
                    st_size=result.st_size, st_mtime_ns=result.st_mtime_ns + 1,
                    st_ctime_ns=result.st_ctime_ns)
            return result
        with patch.object(fresh.os, "fstat", side_effect=changing), self.assertRaises(ValueError):
            fresh._read_regular(path)

    def test_legacy_commands_keep_their_existing_shapes(self):
        self.assertEqual(builds.build_intent_to_command("LEAN_FILE", "FinitePGroups/Test.lean"),
                         ["lake", "env", "lean", "FinitePGroups/Test.lean"])
        self.assertEqual(builds.build_intent_to_command("LAKE_MODULE", "FinitePGroups.Test"),
                         ["lake", "build", "FinitePGroups.Test"])
        self.assertEqual(builds.build_intent_to_command("BASIS_REPLAY", "SYNTHETIC-ASSET"),
                         [builds.REPLAY_TAG, "SYNTHETIC-ASSET"])
        self.assertTrue(runner._canonical_lake_command(["lake", "env", "lean", "FinitePGroups/Test.lean"]))
        self.assertFalse(runner._canonical_lake_command([fresh.FRESH_TAG, fresh.FRESH_TARGET]))


    def test_reap_rc_file_retains_zero_on_missing_artifact(self):
        f = self.f; self.assertEqual(f.run(missing=(".olean",)), 0)
        original = f.exit.read_bytes()
        counts, row, kind, payload = f.reap()
        self.assertEqual(counts, (1, 0, 0))
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", core.CLAIM_FAIL, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["supervisor_exit_code"], 0)
        self.assertEqual(f.exit.read_bytes(), original)
        self.assertEqual(original, b"0")

    def test_reap_original_pid_branch_retains_zero_on_missing_artifact(self):
        f = self.f; self.assertEqual(f.run(missing=(".ilean",)), 0)
        counts, row, kind, payload = f.reap(poll_branch=True)
        self.assertEqual(counts, (1, 0, 0))
        self.assertEqual((row["state"], kind), ("FAILED", "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["supervisor_exit_code"], 0)
        self.assertEqual(f.exit.read_bytes(), b"0")

    def test_reap_success_preserves_original_exit_receipt(self):
        f = self.f; self.assertEqual(f.run(), 0)
        counts, row, kind, payload = f.reap()
        self.assertEqual((counts, row["state"], kind), ((1, 0, 0), "DONE", "BUILD_PASS"))
        self.assertIsNotNone(payload["fresh_artifact_evidence"])
        self.assertEqual(f.exit.read_bytes(), b"0")

    def test_legacy_reap_receipt_cleanup_is_unchanged(self):
        f = self.f
        f.conn.execute("UPDATE builds SET build_kind='LEAN_FILE',cmd=?",
                       (json.dumps(["lake", "env", "lean", fresh.FRESH_TARGET]),))
        for poll_branch in (False, True):
            with self.subTest(poll_branch=poll_branch):
                f.exit.parent.mkdir(parents=True, exist_ok=True)
                f.exit.write_bytes(b"0")
                with patch.object(builds, "finalize_executed_build") as finalize, \
                     patch.object(build_fingerprint, 'observe_job_fingerprint', return_value=(f.ckey, f.fp, "")):
                    counts, _, _, _ = f.reap(poll_branch=poll_branch)
                self.assertEqual(counts, (1, 0, 0))
                finalize.assert_called_once()
                self.assertFalse(f.exit.exists())

    def test_program_finish_cannot_use_fresh_kind_as_ordinary_kernel_pass(self):
        f = self.f; self.assertEqual(f.run(), 0)
        self.assertEqual(f.finalize()[1], "BUILD_PASS")
        evidence = f.put("work/synthetic-evidence.txt", b"SYNTHETIC PROGRAM EVIDENCE\n")
        task = dict(f.conn.execute("SELECT * FROM tasks").fetchone())
        task["jsonl_raw"] = json.dumps({"program_id": program.PROGRAM_ID,
            "program_kind": "KERNEL", "program_task_sha256": "a" * 64})
        result = {"schema": "PROGRAM_TASK_RESULT_V1", "task_id": "TASK-FA", "run_id": "RUN-FA",
            "task_sha256": "a" * 64, "outcome": "PASS", "limitations": ["synthetic only"],
            "evidence": [{"path": evidence.relative_to(f.root).as_posix(),
                          "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()}],
            "build_ids": [f.bid], "lean_declarations": ["Synthetic.declaration"]}
        with patch.object(program, "preflight_program_task", return_value=""), \
             patch.object(program, "read_json", return_value=result), \
             patch.object(program, "load_manifest", return_value={"tasks": [{"task_id": "TASK-FA"}]}), \
             patch.object(program, "statement_specification", return_value={
                 "declarations": ["Synthetic.declaration"],
                 "modules": ["FinitePGroups.FrontierR4.KernelProjectionRank"]}):
            for mode, reason in (("EXECUTED_THIS_RUN", "RESULT_BUILD_NOT_QUALIFIED"),
                                 ("REUSED_CURRENT", "RESULT_REUSED_OUTPUT_NOT_CURRENT")):
                result["build_evidence_mode"] = mode
                with self.subTest(mode=mode):
                    self.assertEqual(program.validate_task_finish(f.root, f.conn, task,
                        fingerprint=lambda root, row: (f.ckey, f.fp)), reason)



    def check_artifact_failure_cache(self, poll_branch):
        f = self.f; self.assertEqual(f.run(missing=(".c",)), 0)
        counts, row, kind, payload = f.reap(poll_branch=poll_branch, cache=True)
        self.assertEqual((counts, row["state"], row["exit_code"], kind),
                         ((1, 0, 0), "FAILED", core.CLAIM_FAIL, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["supervisor_exit_code"], 0)
        self.assertEqual(payload["artifact_validation_exit_code"], core.CLAIM_FAIL)
        self.assertEqual(f.exit.read_bytes(), b"0")
        entry = neg_cache.last_failure(f.conn, f.ckey)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["fail_class"], neg_cache.FAIL_BROKER_TOOL)
        self.assertEqual(entry["last_exit_code"], core.CLAIM_FAIL)
        failed = datetime.fromisoformat(entry["last_failed_at"].replace("Z", "+00:00")).timestamp()
        self.assertEqual(neg_cache.RESOURCE_FAIL_TTL_SECONDS, 300.0)
        self.assertIsNotNone(neg_cache.should_refuse(f.conn, f.ckey, now_epoch=failed + 300.0))
        self.assertIsNone(neg_cache.should_refuse(f.conn, f.ckey, now_epoch=failed + 301.0))
        self.assertEqual(neg_cache.last_failure(f.conn, f.ckey)["fail_class"], neg_cache.FAIL_BROKER_TOOL)

    def test_rc_reap_artifact_failure_cache_expires_as_broker_tool(self):
        self.check_artifact_failure_cache(poll_branch=False)

    def test_pid_reap_artifact_failure_cache_expires_as_broker_tool(self):
        self.check_artifact_failure_cache(poll_branch=True)

    def test_actual_nonzero_child_keeps_existing_proof_failure_cache(self):
        f = self.f; self.assertEqual(f.run(rc=7), 7)
        row, kind, payload = f.finalize(cache=True)
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 7, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 7)
        self.assertIsNone(payload["artifact_validation_exit_code"])
        entry = neg_cache.last_failure(f.conn, f.ckey)
        self.assertEqual(entry["fail_class"], neg_cache.FAIL_LEAN_PROOF)
        failed = datetime.fromisoformat(entry["last_failed_at"].replace("Z", "+00:00")).timestamp()
        self.assertIsNotNone(neg_cache.should_refuse(f.conn, f.ckey, now_epoch=failed + 86400.0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
