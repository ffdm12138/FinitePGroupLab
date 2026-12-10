"""Focused whole-module synthetic tests for the fixed fresh-tree route.

Main admits this module in a frozen private snapshot. Explicit historical wire
data replaces native execution; all SQLite connections are :memory:. Virtual bytes model
653 local sources and outputs without making 30 copies of thousands of files.
Real temporary generation/config/phase receipts and streams exercise persistence.
These tests are engineering evidence, never a Lean proof or a runtime baseline.
"""
from __future__ import annotations
import build_fingerprint
import build_resources
import build_terminal
import build_recovery
import build_records
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

if os.environ.get("FPG_FT_SYNTHETIC") != "MAIN_GRANTED_SYNTHETIC_ONLY":
    raise RuntimeError("Main exact synthetic grant is required")
SNAPSHOT = Path(os.environ["FPG_FT_SNAPSHOT_ROOT"]).resolve()
FIXTURES = Path(os.environ["FPG_FT_FIXTURE_ROOT"]).resolve()
COORD = SNAPSHOT / "tools/coordinator"
# Main canonical runs use an explicitly designated in-project synthetic area.
# Historical private snapshots retain their original sibling-only separation.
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
    raise RuntimeError("Invalid explicitly admitted synthetic fixture area")
from test_support import install_test_guard
install_test_guard()
sys.path.insert(0, str(COORD))
import core
import fresh_artifact as fresh
import fresh_full_tree as tree
import build_runner as runner
import builds
import build_reuse as reuse
import build_neg_cache as neg_cache
import worker_protocol
import history_schema
import build_resource_native
for module in (core, fresh, tree, runner, builds, reuse, neg_cache, worker_protocol, history_schema):
    if Path(module.__file__).resolve().parent != COORD:
        raise RuntimeError("Whole module escaped snapshot: " + module.__name__)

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
RAW_READER = fresh._read_regular


def synthetic_history_run(fixture, module, codes=(0, 0), missing=(), on_wait=None,
                          *, target=None, identity_mutator=None, wait_error_phase=None):
    """Construct labelled old wire data for reader tests; never create a process."""
    is_tree = module is tree
    prepare = module.prepare_tree_run if is_tree else module.prepare_recovery_run
    checked = module.checked_tree_job if is_tree else module.checked_recovery_job
    paths_for = module.phase_paths if is_tree else module.recovery_phase_paths
    observe = module.observe_tree_phase if is_tree else module.observe_recovery_phase
    finish = module.finish_tree_run if is_tree else module.finish_recovery_run
    if target is None:
        target = module.TREE_TARGET if is_tree else module.RECOVERY_TARGET
    native_profile = not is_tree and module.get_recovery_profile(target).native_identity_required
    if identity_mutator is not None or wait_error_phase is not None:
        fixture.test.assertTrue(native_profile)
    fixture.test.assertIn(wait_error_phase, (None, 1, 2))
    root, bid, exit_path = fixture.root, fixture.bid, fixture.exit
    stamp = lambda: datetime.now(timezone.utc).isoformat()
    dump = lambda path, value: path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    try:
        prepared = prepare(root, target, bid)
        exit_path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in (".stdout", ".stderr", ".metadata.json", ".rc"):
            if exit_path.with_suffix(suffix).exists():
                return 1
        for suffix in (".stdout", ".stderr"):
            exit_path.with_suffix(suffix).write_bytes(b"SYNTHETIC HISTORICAL READER FIXTURE\n")
        outer = {"schema": "BUILD_RUNNER_FULL_TREE_V1" if is_tree else "BUILD_RUNNER_GENERATION_RECOVERY_V1",
            "state": "FINISHED", "command": [module.TREE_TAG if is_tree else module.RECOVERY_TAG, target],
            "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(root),
            "runner_pid": os.getpid(), "supervisor_pid": os.getpid(), "prepared": prepared,
            "phases": [{"phase": 1, "status": "NOT_STARTED_BY_PARENT", "reason": "BEFORE_FIRST_LAUNCH"},
                {"phase": 2, "status": "NOT_STARTED_BY_PARENT", "reason": "PHASE1_GATE_NOT_PAID"}],
            "returncode": None, "returncode_kind": "ACTUAL_LAST_STARTED_PHASE_EXIT",
            "runner_error": None, "artifact_receipt": None, "artifact_observation_error": None,
            "logging_errors": [], "started_at_utc": stamp(), "finished_at_utc": None,
            "duration_seconds": 0, "runtime_qualified": False, "baseline_qualified": False,
            "time_semantics": "Synthetic historical reader fixture; no native execution"}
        rc = 1
        for phase in (1, 2):
            expected_job = prepared["broker_job"]
            try:
                observed_job = checked(root, target, bid)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                prelaunch_error = type(exc).__name__ + ":" + str(exc)
            else:
                prelaunch_error = "" if observed_job == expected_job else "SYNTHETIC_JOB_CHANGED"
            if prelaunch_error:
                outer["runner_error"] = prelaunch_error
                outer["phases"][phase - 1]["reason"] = "PHASE_PRELAUNCH_GUARD:" + prelaunch_error
                break
            fixture.calls += 1
            command = prepared["actual_commands"][phase - 1]
            fixture.commands.append(command)
            leaves = paths_for(root, bid, phase)
            pid = 810000 + phase
            rc = codes[phase - 1]
            timing = stamp()
            meta = {"schema": "BUILD_RUNNER_LOG_V1", "state": "RUNNING",
                "command": command, "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(root),
                "runner_pid": os.getpid(), "supervisor_pid": os.getpid(), "child_pid": pid,
                "child_returncode": rc, "returncode": rc, "returncode_kind": "ACTUAL_CHILD_EXIT",
                "started_at_utc": timing, "child_start_observed_before_utc": timing,
                "child_start_observed_after_utc": timing, "child_exit_observed_after_utc": timing,
                "finished_at_utc": timing, "duration_seconds": 0, "lean_num_threads": "1",
                "stdout_path": leaves["stdout"].relative_to(root).as_posix(),
                "stderr_path": leaves["stderr"].relative_to(root).as_posix(),
                "runner_error": None, "artifact_receipt": None, "artifact_observation_error": None,
                "logging_errors": [], "time_semantics": "Synthetic old wire record; no native execution"}
            output = b"SYNTHETIC HISTORICAL PHASE\n" if is_tree else (
                "\n".join(f"[{i + 1}] {'Replayed' if name in fixture.root_modules[3:] else 'Built'} {name}" for i, name in enumerate(
                    fixture.root_modules if phase == 1 else fixture.modules)) + "\n").encode()
            leaves["stdout"].write_bytes(output)
            leaves["stderr"].write_bytes(b"SYNTHETIC HISTORICAL STDERR\n")
            if native_profile:
                # Declared synthetic historical identity data, never an OS
                # handle observation or permission to launch a retired route.
                meta["child_creation_identity"] = {
                    "schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
                    "pid": pid,
                    "creation_filetime_100ns": module._filetime_ticks(datetime.fromisoformat(timing)),
                    "image_path": command[0], "observed_at_utc": timing,
                    "basis": "ORIGINAL_POPEN_HANDLE"}
                if identity_mutator is not None:
                    identity_mutator(meta["child_creation_identity"], phase)
                meta.update(child_returncode=None, returncode=None, returncode_kind="UNKNOWN")
            dump(leaves["metadata.json"], meta)
            fixture.outputs(phase, missing)
            if on_wait is not None:
                on_wait(phase)
            if wait_error_phase == phase:
                error = "SYNTHETIC UNKNOWN R9 WAIT"
                meta.update(state="RUNNING", child_returncode=None, returncode=None,
                    returncode_kind="UNKNOWN", child_exit_observed_after_utc=None,
                    finished_at_utc=None, runner_error=error)
                dump(leaves["metadata.json"], meta)
                outer["phases"][phase - 1] = {
                    "phase": phase, "status": "RUNNING", "gate_passed": False,
                    "actual_child_pid": pid, "actual_child_exit_code": None,
                    "metadata": module._binding(root, leaves["metadata.json"], nonempty=True),
                    "result": None, "validation_error": error,
                    "observed_child_outcome": {"wait_returned_integer": False,
                                               "child_exit_code": None}}
                outer.update(runner_error=error, returncode_kind="UNKNOWN")
                if phase == 1:
                    outer["phases"][1]["reason"] = "PHASE1_WAIT_UNKNOWN"
                rc = 1  # Synthetic supervisor status; never an observed child exit.
                break
            meta.update(state="FINISHED", child_returncode=rc, returncode=rc,
                        returncode_kind="ACTUAL_CHILD_EXIT")
            dump(leaves["metadata.json"], meta)
            leaves["rc"].write_bytes(str(rc).encode("ascii"))
            item = {"phase": phase, "status": "FINISHED", "gate_passed": False,
                "actual_child_pid": pid, "actual_child_exit_code": rc,
                "metadata": module._binding(root, leaves["metadata.json"], nonempty=True),
                "result": None, "validation_error": None,
                "observed_child_outcome": {"wait_returned_integer": True, "child_exit_code": rc}}
            outer["phases"][phase - 1] = item
            try:
                observed = observe(root, prepared, phase, rc)
                item.update(result=observed["reference"], gate_passed=observed["value"]["phase_gate_passed"],
                    artifact_validation_exit_code=observed["value"]["artifact_validation_exit_code"])
            except (OSError, ValueError, TypeError, KeyError) as exc:
                item.update(validation_error=str(exc), artifact_validation_exit_code=2)
            if rc != 0 or not item["gate_passed"]:
                if phase == 1:
                    outer["phases"][1]["reason"] = "PHASE1_ACTUAL_NONZERO" if rc else "PHASE1_VALIDATION_FAILED"
                break
        try:
            outer["artifact_receipt"] = finish(root, prepared, outer["phases"], outer["runner_error"])
        except (OSError, ValueError, TypeError, KeyError) as exc:
            if not native_profile:
                raise
            # Missing launch/artifact qualification must not erase the recorded
            # synthetic integer wait, or turn an unknown wait into an integer.
            outer["artifact_observation_error"] = type(exc).__name__ + ":" + str(exc)
        outer.update(returncode=rc, finished_at_utc=stamp())
        dump(exit_path.with_suffix(".metadata.json"), outer)
        if is_tree:
            exit_path.write_bytes(str(rc).encode("ascii"))
        else:
            pending = exit_path.with_suffix(".pending-rc")
            pending.write_bytes(str(rc).encode("ascii"))
            os.link(pending, exit_path)
        return rc
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print("SYNTHETIC_HISTORY_FIXTURE_ERROR=" + repr(exc), file=sys.stderr)
        return 1


class Fixture:
    def __init__(self, test):
        global NEXT_FIXTURE
        NEXT_FIXTURE += 1
        self.test = test
        self.root = Path(tempfile.mkdtemp(prefix="historical-tree-", dir=FIXTURES)).resolve()
        self.bid = "B-FT-%03d" % NEXT_FIXTURE
        self.exit = self.root / ".coord/build_exit" / (self.bid + ".rc")
        self.output = tree.tree_generation(self.root, self.bid)
        self.virtual, self.external_reads = {}, []
        self.modules = ["FinitePGroups"] + ["FinitePGroups.M%03d" % i for i in range(1, 652)] + ["FinitePGroups.Audit.FullCertification"]
        self.root_modules = self.modules[:354]
        self.targets = ["FinitePGroups"] + self.modules[354:516] + [self.modules[-1]]
        self.assert_counts = (len(self.modules), len(self.root_modules), len(self.targets))
        test.assertEqual(self.assert_counts, (653, 354, 164))
        config = b'name = "FinitePGroups"\nversion = "0.1.0"\n[leanOptions]\nrelaxedAutoImplicit = false\nmaxSynthPendingDepth = 3\n[[lean_lib]]\nname = "FinitePGroups"\nglobs = ["FinitePGroups"]\n'
        self.vput("lakefile.toml", config)
        self.original_config = config
        self.vput("lean-toolchain", b"leanprover/lean4:v4.34.0-rc1\n")
        self.vput("lake-manifest.json", b'{"synthetic":true,"packagesDir":".lake/packages"}\n')
        for rel in tree.INPUT_PATHS[3:]:
            self.vput(rel, ("# SYNTHETIC BINDING FOR " + rel + "\n").encode())
        sources = []
        for module in self.modules:
            rel = module.replace(".", "/") + ".lean"
            raw = ("-- SYNTHETIC ONLY " + module + "\n").encode()
            self.vput(rel, raw)
            sources.append({"module": module, **self.bind_virtual(rel)})
        by_module = {x["module"]: x for x in sources}
        selected = []
        extras = self.modules[516:652]
        for i, target in enumerate(self.targets):
            closure = self.root_modules if i == 0 else [target] + ([extras[i - 1]] if i <= len(extras) else [])
            selected.append({
                "order": i + 1, "build_kind": "LAKE_MODULE", "target": target,
                "local_dependency_closure_including_target": closure,
                "closure_source_vector": [by_module[x] for x in closure],
                "lexical_review_signal_modules": [],
            })
        plan = {
            "current_source_vector": sources, "current_source_vector_sha256": tree.canonical_hash(sources),
            "current_import_graph_sha256": "a" * 64,
            "version_file_bindings": [self.bind_virtual(rel) for rel in ("lakefile.toml", "lean-toolchain", "lake-manifest.json")],
            "established_coverage": {
                "modules": self.modules, "count": 653, "root_modules": self.root_modules,
                "unreached_modules": self.modules[354:],
            },
            "initial_once_only_validation": {"selected_targets": selected},
        }
        self.plan_blob = (json.dumps(plan, ensure_ascii=False, sort_keys=True) + "\n").encode()
        self.vput(tree.PLAN_PATH, self.plan_blob)
        self.elan = self.root / "elan"
        for name in ("lake", "lean"):
            self.vput("elan/toolchains/leanprover--lean4---v4.34.0-rc1/bin/" + name + (".exe" if os.name == "nt" else ""),
                      b"SYNTHETIC NONEXECUTABLE TOOL\n" + name.encode())
        self.stack = ExitStack()
        test.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, {"ELAN_HOME": str(self.elan)}))
        for name, value in (
            ("PLAN_BYTES", len(self.plan_blob)), ("PLAN_SHA256", hashlib.sha256(self.plan_blob).hexdigest()),
            ("SOURCE_VECTOR_SHA256", tree.canonical_hash(sources)),
            ("TARGET_VECTOR_SHA256", tree.canonical_hash(self.targets)),
        ):
            self.stack.enter_context(patch.object(tree, name, value))
        self.original_reader = RAW_READER
        self.stack.enter_context(patch.object(fresh, "_read_regular", side_effect=self.read))
        self.stack.enter_context(patch.object(tree, "_read_regular", side_effect=self.read))
        self.ckey, self.fp = tree.tree_fingerprint(self.root, tree.TREE_TARGET)
        self.source_sha = tree.tree_source_fingerprint(self.root, tree.TREE_TARGET)
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        test.addCleanup(self.conn.close)
        columns = ",".join('"' + k + '" ' + ("INTEGER" if k in INTEGER_COLUMNS else "TEXT") for k in BUILD_COLUMNS)
        self.conn.execute("CREATE TABLE builds (" + columns + ",PRIMARY KEY(build_id))")
        self.conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,state TEXT,owner_run_id TEXT,lane TEXT,read_set TEXT,write_set TEXT,target TEXT)")
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,build_id TEXT,task_id TEXT,run_id TEXT,payload TEXT)")
        self.conn.execute("CREATE TABLE worker_leases(lease_id TEXT,task_id TEXT,run_id TEXT,worker_id TEXT,state TEXT,expires_at TEXT)")
        self.conn.execute("CREATE TABLE task_fencing(task_id TEXT PRIMARY KEY)")
        self.conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
        self.conn.execute("INSERT INTO meta VALUES(?,?)", (core.TREE_HEALTH_META, "UNKNOWN"))
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)", (
            "TASK-FT", "RUNNING", "RUN-FT", "engineering",
            json.dumps(["FinitePGroups.lean", "FinitePGroups/"]), "[]", tree.TREE_TARGET))
        # Historical synthetic rows use the frozen classifier, never current admission.
        policy = builds._recorded_build_policy(tree.TREE_KIND, tree.TREE_TARGET)
        values = {x: "" for x in BUILD_COLUMNS}
        values.update(build_id=self.bid, **{"class": "B3"}, cost=1, tokens=1, exclusive=1,
            state="RUNNING", target_key="SYNTHETIC", cmd=json.dumps([tree.TREE_TAG, tree.TREE_TARGET]),
            task_id="TASK-FT", run_id="RUN-FT", created_at=datetime.now(timezone.utc).isoformat(),
            content_key=self.ckey, content_fingerprint=self.fp, plane="BUILD",
            command_origin="MAIN_CANONICAL_BUILDER", build_kind=tree.TREE_KIND, validated_target=tree.TREE_TARGET,
            command_template_version=core.BUILD_COMMAND_TEMPLATE_VERSION,
            source_request_id="BR-SYNTHETIC-FT", source_fingerprint=self.source_sha,
            provenance_status="MAIN_STRUCTURED_VALIDATED", resource_class="B3",
            policy_version=policy["policy_version"], scheduling_policy=policy["scheduling_policy"],
            intent_key=builds.canonical_build_intent_key("TASK-FT", tree.TREE_KIND, tree.TREE_TARGET, self.source_sha),
            trigger_type="REGRESSION_SUSPECT", checkpoint_ref="SYNTHETIC-CHECKPOINT",
            admission_status="ACCEPTED", pid=os.getpid(), exit_code=None)
        request = {"schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
            "request_id": values["source_request_id"], "task_id": "TASK-FT", "run_id": "RUN-FT",
            "build_kind": tree.TREE_KIND, "validated_target": tree.TREE_TARGET, "source_fingerprint": self.source_sha}
        values["source_request_sha256"] = tree.canonical_hash(request)
        self.conn.execute("INSERT INTO builds (" + ",".join('"' + k + '"' for k in BUILD_COLUMNS) + ") VALUES(" +
                          ",".join("?" for _ in BUILD_COLUMNS) + ")", [values[k] for k in BUILD_COLUMNS])
        holder = "BUILD:" + self.bid + ":B3"
        self.put("tools/coordinator/.lean_resource.lock", holder.encode())
        self.lock_receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                             "holder": holder, "identity": {"dev": 1, "ino": NEXT_FIXTURE, "size": len(holder), "mtime_ns": 10, "ctime_ns": 10}}
        self.emit(self.conn, "BUILD_GRANTED", task_id="TASK-FT", run_id="RUN-FT", build_id=self.bid,
                  payload={"class": "B3", "drain": True, "resource_lock_receipt": self.lock_receipt})
        self.old_cache = self.put(".lake/build/lib/lean/FinitePGroups.olean", b"OLD SYNTHETIC CACHE\n")
        self.calls, self.live, self.commands = 0, 0, []
        self.release_calls = 0

    def vput(self, rel, raw):
        self.virtual[self.root / rel] = raw

    def bind_virtual(self, rel):
        raw = self.virtual[self.root / rel]
        return {"path": rel, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def read(self, path, *, nonempty=False):
        path = Path(path)
        # The real current-policy gate reads this one executing code input.
        # All synthetic data and every other external path retain the original boundary.
        if path == COORD / "generation_recovery_policy.py":
            return self.original_reader(path, nonempty=nonempty)
        if not path.is_relative_to(self.root):
            raise AssertionError("READ_OUTSIDE_EXACT_SYNTHETIC_ROOT:" + str(path))
        if "external_selected" in path.parts:
            self.external_reads.append(str(path))
            raise AssertionError("EXTERNAL_CACHE_BYTES_MUST_NOT_BE_READ")
        if path in self.virtual:
            raw = self.virtual[path]
            if nonempty and not raw:
                raise ValueError("FRESH_ARTIFACT_EMPTY_OR_TRUNCATED")
            return raw
        if path.is_relative_to(self.output / "b"):
            raise FileNotFoundError(str(path))
        return self.original_reader(path, nonempty=nonempty)

    def put(self, rel, raw):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def row(self):
        return self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone()

    def emit(self, conn, kind, *, task_id="", run_id="", build_id="", payload=None, root=None, agent=None):
        if conn is not self.conn:
            raise AssertionError("event escaped exact in-memory fixture")
        conn.execute("INSERT INTO events(event_type,build_id,task_id,run_id,payload) VALUES(?,?,?,?,?)",
                     (kind, build_id, task_id, run_id, json.dumps(payload or {})))

    def ro_connection(self, database, *, uri=False):
        if database != (self.root / ".coord/state.sqlite").as_uri() + "?mode=ro" or uri is not True:
            raise AssertionError("adapter escaped exact synthetic RO mapping")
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
                if sql != "SELECT * FROM builds WHERE build_id=?":
                    raise AssertionError("non-readonly adapter SQL")
                return fixture.conn.execute(sql, parameters)
            def close(inner):
                pass
        return ReadOnlyView()

    def outputs(self, phase, missing):
        modules = self.root_modules if phase == 1 else self.modules
        for module in modules:
            paths = tree.module_output_paths(self.root, self.bid, module)
            is_module = module == self.modules[1]
            required = tree.REQUIRED + (tree.MODULE_REQUIRED if is_module else ())
            for suffix in required:
                if (phase, module, suffix) in missing:
                    self.virtual.pop(paths[suffix], None)
                    continue
                if suffix == "setup.json":
                    payload = {"name": module, "package": None, "isModule": is_module,
                        "imports": None,
                        "importArts": {"Mathlib.Synthetic": [[str(self.root / "external_selected/Mathlib.olean")], []]},
                        "dynlibs": [str(self.root / "external_selected/one.dll")],
                        "plugins": [{"path": str(self.root / "external_selected/plugin.dll"), "initFn": None}],
                        "options": {"relaxedAutoImplicit": False, "maxSynthPendingDepth": 3}}
                    raw = json.dumps(payload, sort_keys=True).encode()
                else:
                    raw = ("SYNTHETIC OUTPUT " + module + " " + suffix + "\n").encode()
                self.virtual[paths[suffix]] = raw

    def run(self, codes=(0, 0), missing=(), on_wait=None):
        with patch.object(tree.sqlite3, "connect", side_effect=self.ro_connection):
            return synthetic_history_run(self, tree, codes, missing, on_wait)


    def metadata(self):
        return json.loads(self.exit.with_suffix(".metadata.json").read_bytes())

    def result(self):
        return tree._json_file(tree.tree_generation(self.root, self.bid) / "result.json")

    def phase_result(self, phase):
        return tree._json_file(tree.phase_paths(self.root, self.bid, phase)["result.json"])

    def release(self, root, receipt):
        self.test.assertEqual(root, self.root)
        self.test.assertEqual(receipt, self.lock_receipt)
        self.release_calls += 1
        return True

    def finalize(self, cache=False, reap=False, poll_branch=False):
        current_key, current_fp, error = build_fingerprint.observe_job_fingerprint(self.root, self.row())
        with ExitStack() as stack:
            stack.enter_context(patch.object(build_terminal, "emit_event", side_effect=self.emit))
            stack.enter_context(patch.object(build_resources, "release_lean_resource_lock", side_effect=self.release))
            stack.enter_context(patch.object(build_terminal, "refresh_full_waiting"))
            meta = stack.enter_context(patch.object(build_terminal, "meta_set"))
            stack.enter_context(patch.object(build_terminal, "bnc", neg_cache if cache else None))
            stack.enter_context(redirect_stdout(io.StringIO()))
            stack.enter_context(redirect_stderr(io.StringIO()))
            if reap:
                stack.enter_context(patch.object(builds, "resolve_build_timeout_s", return_value=600))
                stack.enter_context(patch.object(build_recovery, 'recover_terminal_resource_lock', return_value=0))
                stack.enter_context(patch.object(build_recovery, 'recover_main_killed_resource_lock', return_value=0))
                poll = stack.enter_context(patch.object(build_resource_native, 'poll_pid_exit', return_value=("exited", int(self.exit.read_text()))))
                if poll_branch:
                    stack.enter_context(patch.object(build_records, "read_build_exit_file", return_value=None))
                counts = build_recovery.reap_finished_and_sweep_ghosts(self.conn, self.root, self.root / ".coord/state.sqlite", timeout_s=600)
                # Current resource-only policy never promotes an unbound PID
                # poll to a terminal receipt. Missing canonical bytes retain
                # the row, tokens and original acquisition.
                self.test.assertEqual(counts, (0, 0, 0) if poll_branch else (1, 0, 0))
                self.test.assertEqual(poll.call_count, 0)
            else:
                build_terminal.finalize_executed_build(self.conn, self.root, self.row(), int(self.exit.read_text()),
                    current_key, current_fp, fingerprint_error=error)
            meta.assert_not_called()
        event = self.conn.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
        return self.row(), event["event_type"], json.loads(event["payload"])


class FullTreeTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture(self)

    def test_two_observed_fake_waits_same_generation_and_exact_vectors(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        self.assertEqual((f.calls, f.live), (2, 0))
        metadata = f.metadata()
        self.assertEqual([x["actual_child_exit_code"] for x in metadata["phases"]], [0, 0])
        self.assertEqual(metadata["phases"][0]["status"], "FINISHED")
        self.assertEqual(metadata["phases"][1]["status"], "FINISHED")
        self.assertEqual(f.commands[0][:-1], f.commands[1][:-163])
        self.assertEqual(f.commands[0][-1:], ["FinitePGroups"])
        self.assertEqual(f.commands[1][-163:], f.targets[1:])
        self.assertIn("--verbose", f.commands[0])
        self.assertEqual(len(f.phase_result(1)["output_observation"]["modules"]), 354)
        self.assertEqual(len(f.phase_result(2)["output_observation"]["modules"]), 653)
        self.assertTrue(tree.validate_tree_result(f.root, f.row())["full_local_output_coverage_verified"])
        self.assertEqual(f.old_cache.read_bytes(), b"OLD SYNTHETIC CACHE\n")

    def test_derived_toml_only_adds_two_top_level_fields(self):
        f = self.f
        blob = tree.derived_tree_toml(f.root, f.bid)
        parsed = tomllib.loads(blob.decode())
        self.assertFalse(parsed.pop("enableArtifactCache"))
        self.assertEqual(parsed.pop("buildDir"), (tree.tree_generation(f.root, f.bid) / "b").relative_to(f.root).as_posix())
        self.assertEqual(parsed, tomllib.loads(f.original_config.decode()))
        self.assertEqual(f.virtual[f.root / "lakefile.toml"], f.original_config)
        for prefix in (b'buildDir = "other"\n', b'enableArtifactCache = true\n'):
            with self.subTest(prefix=prefix):
                f.vput("lakefile.toml", prefix + f.original_config)
                with self.assertRaisesRegex(ValueError, "ALREADY_OVERRIDES"):
                    tree.derived_tree_toml(f.root, f.bid)

    def test_phase1_nonzero_preserves_original_and_does_not_launch_phase2(self):
        f = self.f
        self.assertEqual(f.run(codes=(7, 0)), 7)
        self.assertEqual(f.calls, 1)
        self.assertEqual(f.metadata()["phases"][1]["status"], "NOT_STARTED_BY_PARENT")
        self.assertFalse(f.result()["full_local_output_coverage_verified"])
        self.assertEqual(tree.phase_paths(f.root, f.bid, 1)["rc"].read_bytes(), b"7")
        self.assertFalse(tree.phase_paths(f.root, f.bid, 2)["rc"].exists())
        row, kind, payload = f.finalize(cache=True)
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 7, "BUILD_FAIL"))
        self.assertEqual(payload["actual_phase_outcomes"][0]["actual_exit_code"], 7)
        self.assertEqual(neg_cache.last_failure(f.conn, f.ckey)["fail_class"], neg_cache.FAIL_LEAN_PROOF)

    def test_phase1_zero_missing_olean_stops_before_phase2(self):
        f = self.f
        self.assertEqual(f.run(missing={(1, f.modules[2], "olean")}), 0)
        self.assertEqual(f.calls, 1)
        self.assertEqual(f.metadata()["phases"][1]["status"], "NOT_STARTED_BY_PARENT")
        row, kind, payload = f.finalize(cache=True)
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["supervisor_exit_code"], 0)
        self.assertEqual(payload["artifact_validation_exit_code"], 2)
        self.assertEqual(f.exit.read_bytes(), b"0")
        self.assertEqual(neg_cache.last_failure(f.conn, f.ckey)["fail_class"], neg_cache.FAIL_BROKER_TOOL)

    def test_phase1_setup_trace_and_required_groups_are_not_optional(self):
        for suffix in ("setup.json", "trace", "ilean", "c"):
            with self.subTest(suffix=suffix):
                f = Fixture(self)
                self.assertEqual(f.run(missing={(1, f.modules[2], suffix)}), 0)
                self.assertEqual(f.calls, 1)
                self.assertFalse(f.phase_result(1)["phase_gate_passed"])

    def test_module_setup_true_requires_server_private_and_ir_group(self):
        for suffix in tree.MODULE_REQUIRED:
            with self.subTest(suffix=suffix):
                f = Fixture(self)
                self.assertEqual(f.run(missing={(1, f.modules[1], suffix)}), 0)
                self.assertEqual(f.calls, 1)
                self.assertIn(f.modules[1] + ":REQUIRED_OUTPUT:" + suffix, f.phase_result(1)["errors"])

    def test_empty_required_output_is_validation_failure(self):
        f = self.f
        def changed(phase):
            if phase == 1:
                f.virtual[tree.module_output_paths(f.root, f.bid, f.modules[2])["olean"]] = b""
        self.assertEqual(f.run(on_wait=changed), 0)
        self.assertEqual(f.calls, 1)
        self.assertFalse(f.phase_result(1)["phase_gate_passed"])

    def test_phase1_source_change_is_not_hidden_by_zero_child(self):
        f = self.f
        def changed(phase):
            if phase == 1:
                f.vput(f.modules[2].replace(".", "/") + ".lean", b"CHANGED SYNTHETIC SOURCE")
        self.assertEqual(f.run(on_wait=changed), 0)
        self.assertEqual(f.calls, 1)
        self.assertIn("INPUT_CHANGED", f.phase_result(1)["errors"])
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"]), ("FAILED", 2))
        self.assertTrue(payload["stale_input"])
        self.assertNotEqual(kind, "BUILD_PASS")

    def test_derived_config_tamper_stops_phase2(self):
        f = self.f
        def changed(phase):
            if phase == 1:
                (tree.tree_generation(f.root, f.bid) / "lakefile.toml").write_bytes(b'name="tampered"\n')
        self.assertEqual(f.run(on_wait=changed), 0)
        self.assertEqual(f.calls, 1)
        self.assertIn("DERIVED_CONFIG_CHANGED", f.phase_result(1)["errors"])

    def test_pre_phase2_guard_failure_is_honestly_not_started(self):
        f = self.f
        original = tree.checked_tree_job
        fired = False
        def checked(*args):
            nonlocal fired
            if f.calls == 1 and not fired:
                fired = True
                raise ValueError("SYNTHETIC PRE-PHASE2 CHANGE")
            return original(*args)
        with patch.object(tree, "checked_tree_job", side_effect=checked):
            self.assertEqual(f.run(), 0)
        self.assertTrue(fired)
        self.assertEqual(f.calls, 1)
        self.assertEqual(f.metadata()["phases"][1]["status"], "NOT_STARTED_BY_PARENT")
        self.assertTrue(tree.tree_terminal_observation(f.root, f.row(), 0)["terminal"])
        self.assertEqual(f.finalize()[0]["state"], "FAILED")

    def test_phase2_nonzero_keeps_both_phase_raw_outcomes(self):
        f = self.f
        self.assertEqual(f.run(codes=(0, 9)), 9)
        self.assertEqual(f.calls, 2)
        self.assertEqual([tree.phase_paths(f.root, f.bid, i)["rc"].read_bytes() for i in (1, 2)], [b"0", b"9"])
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 9, "BUILD_FAIL"))
        self.assertEqual([x["actual_exit_code"] for x in payload["actual_phase_outcomes"]], [0, 9])
        self.assertEqual(f.release_calls, 1)

    def test_phase2_zero_missing_new_local_output_cannot_pass(self):
        f = self.f
        self.assertEqual(f.run(missing={(2, f.modules[-2], "olean")}), 0)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
        self.assertEqual(payload["actual_phase_outcomes"][-1]["actual_exit_code"], 0)
        self.assertEqual(f.exit.read_bytes(), b"0")

    def test_setup_dedup_records_selection_without_external_byte_reads(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        observation = f.phase_result(2)["output_observation"]
        self.assertEqual(len(observation["selected_import_artifacts_deduplicated"]), 1)
        self.assertEqual(len(observation["selected_libraries_deduplicated"]), 2)
        self.assertEqual(f.external_reads, [])
        self.assertFalse(observation["external_artifact_bytes_read"])
        self.assertFalse(observation["external_consumption_time_qualified"])
        info = observation["modules"][f.modules[2]]["setup"]
        self.assertEqual(info["options"]["maxSynthPendingDepth"], 3)
        self.assertEqual(info["complete_selection_payload"],
                         observation["modules"][f.modules[2]]["outputs"]["setup.json"]["binding"])

    def test_optional_absence_is_explicit_and_not_module_proof(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        item = f.phase_result(2)["output_observation"]["modules"][f.modules[2]]
        self.assertEqual(item["outputs"]["bc"], {"status": "ABSENT", "binding": None})
        self.assertEqual(item["outputs"]["olean.server"], {"status": "ABSENT", "binding": None})
        self.assertFalse(item["proof_or_module_process_outcome_inferred_from_presence"])

    def test_output_tamper_after_wait_is_rejected(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        path = tree.module_output_paths(f.root, f.bid, f.modules[-2])["olean"]
        f.virtual[path] += b"TAMPER"
        with self.assertRaisesRegex(ValueError, "CURRENT_OUTPUT_GROUP_CHANGED"):
            tree.validate_tree_result(f.root, f.row())
        self.assertEqual(f.finalize()[0]["exit_code"], 2)

    def test_raw_stream_tamper_keeps_terminal_but_refuses_evidence(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        paths = tree.phase_paths(f.root, f.bid, 1)
        with paths["stdout"].open("ab") as stream:
            stream.write(b"TAMPER")
        self.assertTrue(tree.tree_terminal_observation(f.root, f.row(), 0)["terminal"])
        with self.assertRaisesRegex(ValueError, "PHASE_RECEIPT_MISMATCH"):
            tree.validate_tree_result(f.root, f.row())

    def test_phase_metadata_mismatch_cannot_release_resource(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        path = tree.phase_paths(f.root, f.bid, 2)["metadata.json"]
        data = json.loads(path.read_bytes())
        data["child_pid"] += 1
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertFalse(tree.tree_terminal_observation(f.root, f.row(), 0)["terminal"])
        row, kind, payload = f.finalize()
        self.assertEqual(f.release_calls, 0)
        self.assertEqual(kind, "PROGRESS")
        self.assertFalse(payload["resource_lock_released"])



    def test_preexisting_generation_is_preserved_without_native_attempt(self):
        f = self.f
        generation = tree.tree_generation(f.root, f.bid)
        generation.mkdir(parents=True)
        marker = generation / "keep"
        marker.write_bytes(b"ORIGINAL")
        self.assertEqual(f.run(), 1)
        self.assertEqual(f.calls, 0)
        self.assertEqual(marker.read_bytes(), b"ORIGINAL")

    def test_each_preexisting_global_raw_or_exit_leaf_is_preserved(self):
        for suffix in (".rc", ".stdout", ".stderr", ".metadata.json"):
            with self.subTest(suffix=suffix):
                f = Fixture(self)
                path = f.put(".coord/build_exit/" + f.bid + suffix, b"KEEP")
                self.assertEqual(f.run(), 1)
                self.assertEqual(f.calls, 0)
                self.assertEqual(path.read_bytes(), b"KEEP")

    def test_opaque_target_and_build_id_are_not_arbitrary_paths(self):
        f = self.f
        for target in ("", "../Elsewhere", tree.TREE_TARGET + " --flags", "FinitePGroups"):
            with self.subTest(target=target):
                self.assertFalse(tree.validate_tree_target(f.root, target)[0])
        for bid in ("../../escape", "B-../escape", "C:/x", "B-" + "x" * 100):
            with self.subTest(build_id=bid):
                with self.assertRaises(ValueError):
                    tree.tree_generation(f.root, bid)

    def test_fixed_B3_policy_and_worker_kind_boundary(self):
        # Historical synthetic rows use the frozen classifier, never current admission.
        policy = builds._recorded_build_policy(tree.TREE_KIND, tree.TREE_TARGET)
        self.assertEqual((policy["resource_class"], policy["resource_tier"], policy["exclusive"]), ("B3", "EXCLUSIVE", True))
        self.assertEqual(policy["command"], [tree.TREE_TAG, tree.TREE_TARGET])
        with self.assertRaisesRegex(ValueError, "FULL_BUILD_FORBIDDEN_R12"):
            builds.build_policy(tree.TREE_KIND, tree.TREE_TARGET)
        with patch.object(runner.subprocess, "Popen", side_effect=AssertionError("current full build")):
            self.assertEqual(runner.main([str(self.f.exit), json.dumps([tree.TREE_TAG, tree.TREE_TARGET]),
                "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"]), 2)
        self.assertNotIn(tree.TREE_KIND, core.WORKER_BUILD_INTENT_KINDS)
        self.assertEqual(worker_protocol.validate_worker_request_target(self.f.root, tree.TREE_KIND, tree.TREE_TARGET)[1], "WORKER_BUILD_KIND_FORBIDDEN")
        with self.assertRaises(builds.PolicyError):
            builds.popen_drain_job([tree.TREE_TAG, tree.TREE_TARGET], cwd=str(self.f.root),
                                   wait_sync=True, command_origin="MAIN_CANONICAL_BUILDER")

    def test_secondary_guard_requires_exact_main_provenance_and_B3_fields(self):
        f = self.f
        command, reason = builds.build_job_execution_command(f.conn, f.root, f.row())
        self.assertIsNone(command)
        self.assertTrue(reason)
        cases = [("class", "B1"), ("resource_class", "B2"), ("exclusive", 0),
                 ("source_request_sha256", "0" * 64), ("source_fingerprint", "0" * 64),
                 ("run_id", "OTHER"), ("worker_id", "WORKER"), ("lease_id", "LEASE"),
                 ("request_path", "work/request.json"), ("trigger_type", ""), ("checkpoint_ref", ""),
                 ("cmd", json.dumps(["lake", "build"]))]
        for name, value in cases:
            with self.subTest(field=name):
                row = dict(f.row()); row[name] = value
                self.assertIsNone(builds.build_job_execution_command(f.conn, f.root, row)[0])

    def test_task_scope_must_cover_every_frozen_source(self):
        f = self.f
        task = dict(f.conn.execute("SELECT * FROM tasks").fetchone())
        task["read_set"] = json.dumps(["FinitePGroups.lean"])
        self.assertFalse(builds.main_task_scope(f.root, task, tree.TREE_TARGET, tree.TREE_KIND))
        f.conn.execute("UPDATE tasks SET state='DONE'")
        self.assertIsNone(builds.build_job_execution_command(f.conn, f.root, f.row())[0])

    def test_unbound_plan_and_full_fingerprint_are_rejected(self):
        f = self.f
        self.assertTrue(tree.tree_fingerprint_is_bound(json.loads(f.fp)))
        for changes in ({"class": "B1"}, {"target": "../bad"}, {"argv": ["lake", "build"]}, {"tree_inputs": {}}, {"extra": "caller"}):
            with self.subTest(changes=changes):
                value = json.loads(f.fp); value.update(changes)
                self.assertFalse(tree.tree_fingerprint_is_bound(value))
        f.virtual[f.root / tree.PLAN_PATH] += b" "
        with self.assertRaisesRegex(ValueError, "FROZEN_PLAN_CHANGED"):
            tree.load_tree_plan(f.root)

    def test_observation_mode_cannot_smuggle_opaque_or_raw_commands(self):
        f = self.f
        with patch.object(runner.Path, "cwd", return_value=f.root), \
             patch.object(runner.subprocess, "Popen", side_effect=AssertionError("native forbidden")), \
             redirect_stderr(io.StringIO()):
            self.assertFalse(runner._allowed_command(f.commands or ["lake", "-f", "caller", "build"], "MAIN_CANONICAL_BUILDER"))
            self.assertEqual(runner.main([str(f.exit), json.dumps([tree.TREE_TAG, tree.TREE_TARGET]),
                "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_OBSERVATION_V1", "0" * 64]), 2)
            self.assertFalse(runner._allowed_command([tree.TREE_TAG, tree.TREE_TARGET], "WORKER"))

    def test_success_cannot_pay_ordinary_green_or_reuse(self):
        f = self.f
        self.assertEqual(f.run(), 0)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], kind), ("DONE", "BUILD_PASS"))
        self.assertEqual(payload["tree_health"], "TREE_UNCHANGED")
        self.assertEqual(payload["effective_input_qualification"], "PARTIAL_NOT_BASELINE_ACCEPTANCE")
        self.assertFalse(payload["runtime_qualified"]); self.assertFalse(payload["baseline_qualified"])
        self.assertFalse(reuse.qualified_build_pass(f.conn, f.root, row, f.ckey, f.fp))
        self.assertIsNone(reuse.strict_reusable_module_build(f.conn, f.root, cls="B3", kind=tree.TREE_KIND,
            argv=[tree.TREE_TAG, tree.TREE_TARGET], target=tree.TREE_TARGET,
            content_key=f.ckey, content_fingerprint=f.fp, source_fingerprint=f.source_sha))
        self.assertEqual(f.conn.execute("SELECT value FROM meta WHERE key=?", (core.TREE_HEALTH_META,)).fetchone()[0], "UNKNOWN")

    def test_async_receipt_reap_and_missing_receipt_hold_preserve_raw_zero(self):
        for poll_branch in (False, True):
            with self.subTest(poll_branch=poll_branch):
                f = Fixture(self)
                self.assertEqual(f.run(missing={(2, f.modules[-2], "olean")}), 0)
                row, kind, payload = f.finalize(cache=True, reap=True, poll_branch=poll_branch)
                if poll_branch:
                    self.assertEqual((row["state"], row["tokens"], kind), ("RUNNING", 1, "BUILD_GRANTED"))
                    self.assertIsNone(row["exit_code"])
                    self.assertEqual(f.release_calls, 0)
                    self.assertEqual(f.exit.read_bytes(), b"0")
                    self.assertIsNone(neg_cache.last_failure(f.conn, f.ckey))
                    continue
                self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
                self.assertEqual(f.exit.read_bytes(), b"0")
                self.assertEqual(payload["actual_process_exit_code"], 0)
                entry = neg_cache.last_failure(f.conn, f.ckey)
                self.assertEqual(entry["fail_class"], neg_cache.FAIL_BROKER_TOOL)
                when = datetime.fromisoformat(entry["last_failed_at"].replace("Z", "+00:00")).timestamp()
                self.assertIsNotNone(neg_cache.should_refuse(f.conn, f.ckey, now_epoch=when + 300))
                self.assertIsNone(neg_cache.should_refuse(f.conn, f.ckey, now_epoch=when + 301))

    def test_b3_admission_retains_trigger_checkpoint_and_production_lease_guards(self):
        f = self.f
        f.conn.execute("UPDATE builds SET state='FAILED'")
        with patch.object(builds, "production_lease_count", return_value=0), patch.object(builds, "bnc", None):
            self.assertEqual(builds.b3_admission_reason(f.conn, f.root, content_key=f.ckey,
                content_fingerprint=f.fp, trigger_type="", checkpoint_ref="checkpoint"), "B3_TRIGGER_INVALID")
            self.assertEqual(builds.b3_admission_reason(f.conn, f.root, content_key=f.ckey,
                content_fingerprint=f.fp, trigger_type="REGRESSION_SUSPECT", checkpoint_ref=""), "B3_CHECKPOINT_REF_REQUIRED")
            self.assertEqual(builds.b3_admission_reason(f.conn, f.root, content_key=f.ckey,
                content_fingerprint=f.fp, trigger_type="REGRESSION_SUSPECT", checkpoint_ref="checkpoint"), "")
        with patch.object(builds, "production_lease_count", return_value=1):
            self.assertEqual(builds.b3_admission_reason(f.conn, f.root, content_key=f.ckey,
                trigger_type="REGRESSION_SUSPECT", checkpoint_ref="checkpoint"), "B3_PRODUCTION_LEASE_ACTIVE")



class FullTreeFrozenPlanTests(unittest.TestCase):
    def test_exact_original_plan_in_snapshot_matches_fixed_recipe(self):
        # Main copies this one already granted data file; no embedded source IO.
        plan = tree.load_tree_plan(SNAPSHOT)
        self.assertEqual((len(plan["sources"]), len(plan["root_modules"]), len(plan["targets"])), (653, 354, 164))
        self.assertEqual(tree.validate_tree_target(SNAPSHOT, tree.TREE_TARGET)[:3], (True, "", tree.TREE_TARGET))
        self.assertEqual(plan["targets"][0], "FinitePGroups")
        self.assertEqual(plan["targets"][-1], "FinitePGroups.Audit.FullCertification")


class FullTreeHistoryGuardTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
        self.conn.execute("""CREATE TABLE builds(build_id TEXT PRIMARY KEY,command_origin TEXT,
            build_kind TEXT,command_template_version TEXT,source_fingerprint TEXT,
            provenance_status TEXT,validated_target TEXT)""")
        history_schema.ensure_history_schema(self.conn)

    def insert(self, bid, **changes):
        values = dict(build_id=bid, command_origin="MAIN_CANONICAL_BUILDER", build_kind=tree.TREE_KIND,
                      command_template_version="BUILD_INTENT_V1", source_fingerprint="a" * 64,
                      provenance_status="MAIN_STRUCTURED_VALIDATED", validated_target=tree.TREE_TARGET)
        values.update(changes)
        self.conn.execute("INSERT INTO builds(" + ",".join(values) + ") VALUES(" +
                          ",".join("?" for _ in values) + ")", list(values.values()))

    def test_actual_full_DDL_accepts_new_kind_on_insert_and_update(self):
        self.insert("tree")
        self.insert("ordinary", build_kind="LEAN_FILE", validated_target="FinitePGroups.lean")
        self.conn.execute("UPDATE builds SET build_kind=?,validated_target=? WHERE build_id='ordinary'",
                          (tree.TREE_KIND, tree.TREE_TARGET))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds WHERE build_kind=?", (tree.TREE_KIND,)).fetchone()[0], 2)

    def test_new_kind_does_not_relax_other_INSERT_UPDATE_predicates(self):
        self.insert("good")
        original = tuple(self.conn.execute("SELECT * FROM builds WHERE build_id='good'").fetchone())
        for i, fields in enumerate((
            {"command_origin": "WORKER"}, {"command_template_version": "RAW"},
            {"source_fingerprint": ""}, {"provenance_status": "UNVALIDATED"},
            {"validated_target": ""}, {"build_kind": "LAKE_FRESH_BASELINE_EXTRA"},
            {"historical_predecessor_id": "missing"},
        )):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.insert("bad" + str(i), **fields)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.conn.execute("UPDATE builds SET " + ",".join(k + "=?" for k in fields) +
                                      " WHERE build_id='good'", list(fields.values()))
                self.assertEqual(tuple(self.conn.execute("SELECT * FROM builds WHERE build_id='good'").fetchone()), original)







if __name__ == "__main__":
    unittest.main(verbosity=2)
