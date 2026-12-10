"""Whole-module synthetic timeout recovery regressions; no compiler or native query.

Main must separately admit this suite. Only temporary fixture files and an
private SQLite database are mutated. Fixtures remain for diagnosis; native
PID/inventory observations and pinned lock release are explicit boundary mocks.
These tests certify control-flow/consumption behavior, never process or Lean facts.
"""
import build_resources
import build_recovery
from contextlib import ExitStack, contextmanager, redirect_stdout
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
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import builds
import build_dispatch
import build_observation as observation
import basis_portfolio as portfolio
from test_build_resources import PROPOSED_BUDGET, policy_bytes
import build_resource_native
import build_request_protocol

FIXTURE_PARENT = Path(os.environ.get("R11_TEST_TMP_ROOT", str(ROOT / "work/test_timeout_resource_recovery")))
BID = "B-TIMEOUT-FIXTURE"
TASK, RUN = "TASK-TIMEOUT-FIXTURE", "RUN-TIMEOUT-FIXTURE"
TARGET = "FinitePGroups/TimeoutFixture.lean"
MAIN, SUPERVISOR, CHILD = 40101, 40102, 40103
COLUMNS = (
    "build_id class cost state target_key cmd run_id task_id tokens exclusive created_at "
    "started_at finished_at join_of pid exit_code dispatch_value weight content_key content_fingerprint "
    "plane command_origin build_kind validated_target command_template_version source_request_id "
    "source_request_sha256 source_fingerprint request_path worker_id lease_id expected_artifact "
    "provenance_status resource_class policy_version scheduling_policy intent_key historical_predecessor_id "
    "revalidation_reason trigger_type checkpoint_ref admission_status refusal_reason").split()

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def stamp():
    return datetime.now(timezone.utc).isoformat()

class Fixture:
    def __init__(self):
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="tr-", dir=FIXTURE_PARENT)
        if hasattr(self.tmp, "_finalizer"):
            self.tmp._finalizer.detach()
        self.root = Path(self.tmp.name).resolve()
        self.dbpath = self.root / ".coord/state.sqlite"
        self.source = self.put(TARGET, b"-- synthetic timeout fixture; never compiled\n")
        self.put(portfolio.CERTIFICATES, b"")
        self.put(portfolio.PORTFOLIO, b'{"assets":[]}\n')
        self.put("config/coordinator.toml", policy_bytes(dict(PROPOSED_BUDGET, MAX_DURATION_SECONDS=0)))
        self.put("lean-toolchain", b"synthetic-toolchain-not-executed\n")
        self.put("lakefile.toml", b'name = "timeout-fixture"\n')
        self.put("lake-manifest.json", b"{}\n")
        self.exit_rel = ".coord/build_exit/" + BID
        self.obs_rel = ".coord/build_observations/" + BID
        for suffix in (".stdout", ".stderr"):
            self.put(self.exit_rel + suffix, b"")
        for suffix in (".supervisor.stdout.bin", ".supervisor.stderr.bin"):
            self.put(self.obs_rel + suffix, b"")
        for relative in observation.SOURCE_FILES:
            self.put(relative, (ROOT / relative).read_bytes())
        self.command = ["lake", "env", "lean", TARGET]
        self.ckey, self.fp = builds.content_fingerprint_for_build(self.root, "B1", self.command, TARGET)
        self.source_sha = digest(self.source.read_bytes())
        self.lock = self.put("tools/coordinator/.lean_resource.lock", ("BUILD:" + BID + ":B1").encode())
        st = self.lock.stat()
        self.receipt = dict(schema="LEAN_RESOURCE_LOCK_RECEIPT_V1", evidence_kind="ACQUIRED_HANDLE",
            holder="BUILD:" + BID + ":B1", identity=dict(dev=st.st_dev, ino=st.st_ino,
            size=st.st_size, mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns))
        anchor = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0)
        self.t = [(anchor + timedelta(seconds=i)).isoformat() for i in range(7)]
        self.conn = sqlite3.connect(self.dbpath, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self._official_connection_proxy = None
        ints = {"cost", "tokens", "exclusive", "pid", "exit_code"}
        self.conn.execute("CREATE TABLE builds (" + ",".join(
            '"' + name + '" ' + ("INTEGER" if name in ints else "TEXT") for name in COLUMNS) + ", PRIMARY KEY(build_id))")
        self.conn.executescript("""
CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT, owner_run_id TEXT, lane TEXT,
 target TEXT, read_set TEXT, write_set TEXT);
CREATE TABLE events (event_id INTEGER PRIMARY KEY, ts TEXT, event_type TEXT, task_id TEXT,
 run_id TEXT, build_id TEXT, agent TEXT, object_id TEXT, payload TEXT);
""")
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)",
            (TASK, "DONE", "", "architecture", TARGET, json.dumps([TARGET]), "[]"))
        request = dict(schema_version="MAIN_STRUCTURED_BUILD_REQUEST_V1",
            request_id="BR-TIMEOUT-FIXTURE", task_id=TASK, run_id=RUN, build_kind="LEAN_FILE",
            validated_target=TARGET, source_fingerprint=self.source_sha)
        row = dict.fromkeys(COLUMNS, "")
        row.update(build_id=BID, **{"class": "B1"}, cost=1, state="FAILED",
            target_key="synthetic-target-key",
            cmd=json.dumps(self.command), run_id=RUN, task_id=TASK, tokens=0, exclusive=0,
            created_at=self.t[0], started_at=self.t[1], finished_at=self.t[6],
            pid=None, exit_code=124, weight="LIGHT", content_key=self.ckey, content_fingerprint=self.fp,
            plane="BUILD", command_origin="MAIN_CANONICAL_BUILDER", build_kind="LEAN_FILE",
            validated_target=TARGET, command_template_version="BUILD_INTENT_V1",
            source_request_id=request["request_id"], source_request_sha256=digest(canonical(request)),
            source_fingerprint=self.source_sha, provenance_status="MAIN_STRUCTURED_VALIDATED",
            resource_class="B1", policy_version="BUILD_POLICY_V1", scheduling_policy="MAIN_LIGHT_VALIDATION",
            intent_key=builds.canonical_build_intent_key(TASK, "LEAN_FILE", TARGET, self.source_sha),
            revalidation_reason="MAIN_EXPLICIT_FRESH", admission_status="ACCEPTED")
        self.conn.execute("INSERT INTO builds (" + ",".join('"' + c + '"' for c in COLUMNS) +
            ") VALUES (" + ",".join("?" for _ in COLUMNS) + ")", [row[c] for c in COLUMNS])
        self.event("BUILD_REQUEST", dict(**{"class": "B1"}, state="QUEUED", content_key=self.ckey,
            target=TARGET, command_origin="MAIN_CANONICAL_BUILDER", build_kind="LEAN_FILE",
            validated_target=TARGET, intent_key=row["intent_key"], historical_predecessor_id="",
            trigger_type="", checkpoint_ref=""), self.t[0])
        self.event("BUILD_ADMISSION", dict(trigger_type="", checkpoint_ref="", admission_status="ACCEPTED",
            refusal_reason="", content_key=self.ckey), self.t[0], task_id="", run_id="")
        self.event("BUILD_GRANTED", dict(**{"class": "B1"}, tokens=1, drain=True,
            resource_lock_receipt=self.receipt), self.t[1])
        self.event("BUILD_FAIL", dict(exit_code=124, **{"class": "B1"}, content_key=self.ckey,
            content_fingerprint=self.fp, drain=True, reason="TIMEOUT_RESOURCE",
            fail_class="TIMEOUT_RESOURCE"), self.t[6])
        source_bindings = {relative:dict(bytes=len((self.root / relative).read_bytes()),
            sha256=digest((self.root / relative).read_bytes())) for relative in observation.SOURCE_FILES}
        # Historical builds is deliberately a different source generation.
        historical_builds = b"synthetic prior builds generation; never imported\n"
        source_bindings["tools/coordinator/builds.py"] = dict(bytes=len(historical_builds), sha256=digest(historical_builds))
        self.spec = dict(schema="BUILD_OBSERVATION_SPEC_V1", actor="main", build_id=BID,
            task_id=TASK, run_id=RUN, build_class="B1", canonical_command=self.command,
            content_fingerprint_sha256=digest(self.fp.encode()), source_bindings=source_bindings,
            environment_policy="EXACT_PASSED_MAPPING_ALLOWLIST23_V1",
            runtime_qualified=False, baseline_qualified=False)
        self.grant = dict(schema="BUILD_OBSERVATION_GRANT_V1", actor="main", build_id=BID,
            task_id=TASK, run_id=RUN, build_class="B1", canonical_command=self.command,
            canonical_command_sha256=digest(canonical(self.command)), content_fingerprint=self.fp,
            content_fingerprint_sha256=digest(self.fp.encode()), source_bindings=copy.deepcopy(source_bindings),
            acquisition_receipt=copy.deepcopy(self.receipt), acquisition_receipt_sha256=digest(canonical(self.receipt)),
            Main_call_site="AFTER_ORIGINAL_BUILD_GRANTED_COMMIT", created_at_utc=self.t[2], Main_pid=MAIN,
            runtime_qualified=False, baseline_qualified=False)
        self.super_record = self.launch("SUPERVISOR", SUPERVISOR, MAIN, self.t[3], r"C:\synthetic\python.exe")
        self.child_record = self.launch("LAKE_CHILD", CHILD, SUPERVISOR, self.t[5], r"C:\synthetic\lake.exe")
        self.metadata = dict(schema="BUILD_RUNNER_LOG_V1", state="RUNNING", command=self.command,
            command_origin="MAIN_CANONICAL_BUILDER", cwd=str(self.root), runner_pid=SUPERVISOR,
            supervisor_pid=SUPERVISOR, child_pid=CHILD, child_returncode=None, returncode=None,
            returncode_kind=None, started_at_utc=self.t[4], child_start_observed_before_utc=self.t[4],
            child_start_observed_after_utc=self.t[5], child_exit_observed_after_utc=None,
            finished_at_utc=None, duration_seconds=None, runner_error=None, artifact_receipt=None,
            stdout_path=self.exit_rel + ".stdout", stderr_path=self.exit_rel + ".stderr")
        self.flush()
        self.absence = dict(scope="full Windows inventory; no runner/descendant/build workload; exact server-only Lean",
            observed_process_count=5, allowed_language_servers=[], inventory_sha256="a" * 64,
            descendant_roots=sorted((SUPERVISOR, CHILD)))
        self.conn.execute("BEGIN IMMEDIATE")

    def close(self):
        self.conn.close()
    def put(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path
    def bind(self, relative):
        data = (self.root / relative).read_bytes()
        return dict(path=relative, bytes=len(data), sha256=digest(data))
    def row(self):
        return self.conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    def row_update(self, **changes):
        self.conn.execute("UPDATE builds SET " + ",".join('"' + k + '"=?' for k in changes) +
            " WHERE build_id=?", [*changes.values(), BID])
    def event(self, kind, payload, when=None, task_id=TASK, run_id=RUN):
        self.conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
            (when or stamp(), kind, task_id, run_id, BID, "", "", json.dumps(payload)))
    def events(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,))]
    def event_payload(self, kind):
        return json.loads(self.conn.execute("SELECT payload FROM events WHERE event_type=?", (kind,)).fetchone()[0])
    def change_event(self, kind, payload):
        self.conn.execute("UPDATE events SET payload=? WHERE event_type=?", (json.dumps(payload), kind))
    def launch(self, role, pid, owner, when, image):
        native = dict(native_supported=True, pid_before=pid, pid_after=pid,
            creation_filetime_before=134391183500000001 + pid,
            creation_filetime_after=134391183500000001 + pid, image_path=image,
            image_utf16_units=len(image.encode("utf-16-le")) // 2, wait_result=258,
            terminal_exit_code=None, failures=[], api_calls=[
                "GetProcessId:pid_before", "GetProcessTimes:creation_filetime_before",
                "QueryFullProcessImageNameW", "WaitForSingleObject:zero_timeout",
                "GetProcessId:pid_after", "GetProcessTimes:creation_filetime_after"])
        ident = dict(schema="ORIGINAL_POPEN_HANDLE_IDENTITY_V1", status="OBSERVED",
            role=role, popen_pid=pid, owner_pid=owner, native=native, failures=[],
            handle_origin="BORROWED_ORIGINAL_POPEN_HANDLE", started_at_utc=when, finished_at_utc=when,
            runtime_qualified=False, baseline_qualified=False, proof_kind="NONE", discharged_obligations=[], A=[])
        return dict(schema="BUILD_OBSERVATION_RECORD_V1", phase="AFTER_ORIGINAL_POPEN",
            role=role, status="OBSERVED_LIMITED_PHASE_I", identity=ident, observed_at_utc=when,
            environment=dict(status="OBSERVED_SELECTED_MAPPING"), runtime_qualified=False,
            baseline_qualified=False, proof_kind="NONE", discharged_obligations=[], A=[])
    def write_journals(self):
        for suffix, record in ((".supervisor.jsonl", self.super_record), (".lake-child.jsonl", self.child_record)):
            self.put(self.obs_rel + suffix, canonical(record) + b"\n")
        self.metadata["build_observation"] = dict(scope="LIMITED_PHASE_I", runtime_qualified=False,
            baseline_qualified=False, launch=dict(phase="AFTER_ORIGINAL_POPEN",
            status="OBSERVED_LIMITED_PHASE_I", event_offset=0,
            event_bytes=self.bind(self.obs_rel + ".lake-child.jsonl")["bytes"],
            event_sha256=self.bind(self.obs_rel + ".lake-child.jsonl")["sha256"], persisted=True))
        self.put(self.exit_rel + ".metadata.json", canonical(self.metadata) + b"\n")
    def flush(self, rebind_association=True):
        self.put(self.obs_rel + ".spec.json", canonical(self.spec) + b"\n")
        self.grant["spec_binding"] = self.bind(self.obs_rel + ".spec.json")
        self.grant["observation_spec_sha256"] = self.grant["spec_binding"]["sha256"]
        self.put(self.obs_rel + ".grant.json", canonical(self.grant) + b"\n")
        association = {key:self.grant[key] for key in (
            "build_id", "task_id", "run_id", "canonical_command_sha256",
            "content_fingerprint_sha256", "observation_spec_sha256", "acquisition_receipt_sha256")}
        for record in (self.super_record, self.child_record):
            record["grant_binding"] = self.bind(self.obs_rel + ".grant.json")
            if rebind_association:
                record["association"] = copy.deepcopy(association)
                record["identity"]["association"] = copy.deepcopy(association)
        self.write_journals()
    def preserved_bytes(self):
        # SQLite may append the authorized recovery event. Historical rows and
        # events are checked separately; only this exact fixture DB and its
        # SQLite-owned sidecars are mutable, never the original native evidence.
        mutable_paths = {self.lock, self.dbpath}
        mutable_paths.update(self.dbpath.with_name(self.dbpath.name + suffix)
                             for suffix in ("-journal", "-wal", "-shm"))
        return {p.relative_to(self.root).as_posix():p.read_bytes() for p in self.root.rglob("*")
                if p.is_file() and p not in mutable_paths}
    def fake_release(self, root, receipt):
        if Path(root) != self.root:
            raise AssertionError("release escaped synthetic root")
        self.lock.unlink()
        return True
    def emit(self, conn, event_type, **kwargs):
        # Only this fixture's explicitly registered proxy may be unwrapped.
        if self._official_connection_proxy is not None and conn is self._official_connection_proxy:
            conn = conn._fixture_connection
        if conn is not self.conn or kwargs["build_id"] != BID:
            raise AssertionError("event escaped synthetic database")
        self.event(event_type, kwargs["payload"])
        return self.conn.execute("SELECT max(event_id) FROM events").fetchone()[0]

class TimeoutRecoveryTests(unittest.TestCase):
    def fixture(self):
        f = Fixture()
        self.addCleanup(f.close)
        return f

    @contextmanager
    def boundaries(self, f, *, pid=None, absence=None, release=True):
        with ExitStack() as stack:
            states = stack.enter_context(patch.object(build_resources, '_terminal_lock_pid_state',
                side_effect=pid, return_value="not_running"))
            workloads = stack.enter_context(patch.object(build_resources, '_main_killed_workload_absence',
                side_effect=absence, return_value=copy.deepcopy(f.absence)))
            released = stack.enter_context(patch.object(build_resources, 'release_lean_resource_lock',
                side_effect=f.fake_release if release else None, return_value=release))
            emitted = stack.enter_context(patch.object(build_recovery, 'emit_event', side_effect=f.emit))
            stack.enter_context(patch.object(build_resource_native, 'kill_pid', side_effect=AssertionError("unexpected actual termination")))
            stack.enter_context(patch.object(builds, "popen_drain_job", side_effect=AssertionError("unexpected process launch")))
            yield states, workloads, released, emitted

    def recover(self, f):
        return build_recovery.recover_timeout_resource_lock(f.conn, f.root, f.dbpath)

    def refuse(self, f, **kwargs):
        original = dict(f.row())
        historical = f.events()
        with self.boundaries(f, **kwargs) as handles:
            self.assertFalse(self.recover(f))
            handles[2].assert_not_called()
            handles[3].assert_not_called()
        self.assertTrue(f.lock.exists())
        self.assertEqual(dict(f.row()), original)
        self.assertEqual(f.events(), historical)

    def test_actual_null_pid_done_task_preserves_all_history(self):
        f = self.fixture()
        row, events, files = dict(f.row()), f.events(), f.preserved_bytes()
        with self.boundaries(f) as (states, workload, release, emitted):
            self.assertTrue(self.recover(f))
            self.assertEqual([c.args[0] for c in states.call_args_list], [SUPERVISOR, CHILD] * 3)
            self.assertEqual(workload.call_count, 2)
            self.assertTrue(all(c.kwargs == {"additional_roots": (CHILD,)} for c in workload.call_args_list))
            self.assertTrue(all(c.args[1]["pid"] == SUPERVISOR for c in workload.call_args_list))
            release.assert_called_once_with(f.root, f.receipt)
            emitted.assert_called_once()
        self.assertFalse(f.lock.exists())
        self.assertEqual(dict(f.row()), row)
        self.assertEqual(f.events()[:4], events)
        self.assertEqual(f.preserved_bytes(), files)
        payload = json.loads(f.events()[-1]["payload"])
        self.assertEqual(payload["kind"], "TIMEOUT_BUILD_RESOURCE_RECOVERY")
        self.assertIsNone(payload["actual_target_exit"])
        self.assertIsNone(payload["historical_pid"])
        self.assertTrue(payload["build_row_unchanged"])
        self.assertFalse(payload["runtime_qualified"])
        self.assertFalse((f.root / (f.exit_rel + ".rc")).exists())

    def test_retained_original_pid_is_supported(self):
        f = self.fixture()
        f.row_update(pid=SUPERVISOR)
        with self.boundaries(f):
            self.assertTrue(self.recover(f))
        self.assertEqual(f.row()["pid"], SUPERVISOR)
        self.assertEqual(f.row()["exit_code"], 124)

    def test_only_builds_may_differ_from_historical_source_generation(self):
        f = self.fixture()
        self.assertNotEqual(f.spec["source_bindings"]["tools/coordinator/builds.py"]["sha256"],
                            digest((f.root / "tools/coordinator/builds.py").read_bytes()))
        with self.boundaries(f):
            self.assertTrue(self.recover(f))
        for relative in observation.SOURCE_FILES:
            if relative == "tools/coordinator/builds.py":
                continue
            with self.subTest(source=relative):
                f = self.fixture()
                path = f.root / relative
                path.write_bytes(path.read_bytes() + b"\n# unrelated drift\n")
                self.refuse(f)

    def test_four_original_events_and_exact_payloads_required(self):
        for change in ("missing_request", "extra_event", "wrong_request_target",
                       "wrong_admission", "wrong_grant_tokens", "wrong_fail_reason",
                       "wrong_fail_fingerprint", "wrong_event_run", "duplicate_json"):
            with self.subTest(change=change):
                f = self.fixture()
                if change == "missing_request":
                    f.conn.execute("DELETE FROM events WHERE event_type='BUILD_REQUEST'")
                elif change == "extra_event":
                    f.event("PROGRESS", {"unrelated": True})
                elif change == "wrong_event_run":
                    f.conn.execute("UPDATE events SET run_id='OTHER' WHERE event_type='BUILD_GRANTED'")
                elif change == "duplicate_json":
                    old = f.conn.execute("SELECT payload FROM events WHERE event_type='BUILD_FAIL'").fetchone()[0]
                    f.conn.execute("UPDATE events SET payload=? WHERE event_type='BUILD_FAIL'",
                                   ('{"exit_code":124,' + old[1:],))
                else:
                    kind, key, value = {
                        "wrong_request_target":("BUILD_REQUEST", "target", "FinitePGroups/Other.lean"),
                        "wrong_admission":("BUILD_ADMISSION", "admission_status", "REFUSED"),
                        "wrong_grant_tokens":("BUILD_GRANTED", "tokens", 2),
                        "wrong_fail_reason":("BUILD_FAIL", "reason", "GHOST_RUNNING"),
                        "wrong_fail_fingerprint":("BUILD_FAIL", "content_fingerprint", "{}"),
                    }[change]
                    data = f.event_payload(kind); data[key] = value; f.change_event(kind, data)
                self.refuse(f)

    def test_request_scope_canonical_command_and_provenance_fail_closed(self):
        changes = [
            {"cmd":json.dumps(["cmd", "/c", "lake"])},
            {"build_kind":"LAKE_MODULE"}, {"provenance_status":"LEASE_AND_SCOPE_VALIDATED"},
            {"source_request_sha256":"0" * 64}, {"source_fingerprint":"0" * 64},
            {"intent_key":"0" * 64}, {"pid":SUPERVISOR + 50},
            {"tokens":1}, {"state":"DONE"}, {"exit_code":-9}]
        for changeset in changes:
            with self.subTest(changes=changeset):
                f = self.fixture(); f.row_update(**changeset); self.refuse(f)
        f = self.fixture()
        f.conn.execute("UPDATE tasks SET read_set='[]',write_set='[]',target='outside'")
        self.refuse(f)

    def test_original_receipt_kind_holder_and_each_identity_field_required(self):
        for change in ("kind", "holder", "dev", "ino", "size", "mtime_ns", "ctime_ns"):
            with self.subTest(change=change):
                f = self.fixture()
                data = f.event_payload("BUILD_GRANTED")
                receipt = data["resource_lock_receipt"]
                if change == "kind":
                    receipt["evidence_kind"] = "RECOVERY_SNAPSHOT"
                elif change == "holder":
                    receipt["holder"] = "BUILD:B-OTHER:B1"
                else:
                    receipt["identity"][change] += 1
                f.change_event("BUILD_GRANTED", data)
                self.refuse(f)

    def test_spec_grant_and_physical_association_fail_closed(self):
        for change in ("spec_task", "spec_schema", "grant_fingerprint", "grant_main_pid",
                       "grant_receipt", "grant_role", "record_grant_binding", "record_association"):
            with self.subTest(change=change):
                f = self.fixture()
                if change == "spec_task": f.spec["task_id"] = "TASK-OTHER"
                elif change == "spec_schema": f.spec["unexpected"] = True
                elif change == "grant_fingerprint": f.grant["content_fingerprint"] = "{}"
                elif change == "grant_main_pid": f.grant["Main_pid"] = SUPERVISOR
                elif change == "grant_receipt": f.grant["acquisition_receipt"]["identity"]["ino"] += 1
                elif change == "grant_role": f.grant["actor"] = "worker"
                f.flush()
                if change == "record_grant_binding":
                    f.super_record["grant_binding"]["sha256"] = "0" * 64; f.write_journals()
                elif change == "record_association":
                    f.child_record["identity"]["association"]["run_id"] = "RUN-OTHER"; f.write_journals()
                self.refuse(f)

    def test_recorded_pids_metadata_and_owner_chain_must_agree(self):
        for change in ("runner", "supervisor", "child", "same_pid", "owner", "popen_pid", "metadata_digest"):
            with self.subTest(change=change):
                f = self.fixture()
                if change == "runner": f.metadata["runner_pid"] = CHILD
                elif change == "supervisor": f.metadata["supervisor_pid"] = CHILD
                elif change == "child": f.metadata["child_pid"] = CHILD + 10
                elif change == "same_pid": f.metadata["child_pid"] = SUPERVISOR
                elif change == "owner": f.child_record["identity"]["owner_pid"] = MAIN
                elif change == "popen_pid": f.super_record["identity"]["popen_pid"] = SUPERVISOR + 10
                f.write_journals()
                if change == "metadata_digest":
                    f.metadata["build_observation"]["launch"]["event_sha256"] = "0" * 64
                    f.put(f.exit_rel + ".metadata.json", canonical(f.metadata))
                self.refuse(f)

    def test_partial_or_inconsistent_native_launch_record_refused(self):
        for change in ("status", "pid_before", "creation", "wait", "terminal_rc", "calls", "failure"):
            with self.subTest(change=change):
                f = self.fixture(); ident = f.child_record["identity"]; native = ident["native"]
                if change == "status": ident["status"] = "PARTIAL"
                elif change == "pid_before": native["pid_before"] += 1
                elif change == "creation": native["creation_filetime_after"] += 1
                elif change == "wait": native["wait_result"] = 0
                elif change == "terminal_rc": native["terminal_exit_code"] = 0
                elif change == "calls": native["api_calls"] = []
                elif change == "failure": native["failures"] = [{"api":"query", "error":"UNKNOWN"}]
                f.write_journals(); self.refuse(f)

    def test_live_or_unknown_either_recorded_pid_refused(self):
        for blocked in (SUPERVISOR, CHILD):
            for status in ("running", "unknown"):
                with self.subTest(pid=blocked, status=status):
                    f = self.fixture()
                    self.refuse(f, pid=lambda pid: status if pid == blocked else "not_running")

    def test_both_workload_samples_must_be_positive(self):
        for ordinal in (1, 2):
            for value in (None, {}, False):
                with self.subTest(sample=ordinal, result=value):
                    f = self.fixture(); calls = []
                    def sample(root, row, **kwargs):
                        calls.append(True)
                        return value if len(calls) == ordinal else copy.deepcopy(f.absence)
                    self.refuse(f, absence=sample)

    def test_pid_becoming_live_at_final_recheck_refused(self):
        f = self.fixture()
        self.refuse(f, pid=["not_running"] * 4 + ["running"])

    def test_source_or_sidecar_change_during_absence_retains_lock(self):
        for relative in (TARGET, "tools/coordinator/builds.py",
                         ".coord/build_exit/" + BID + ".stderr",
                         ".coord/build_observations/" + BID + ".lake-child.jsonl"):
            with self.subTest(path=relative):
                f = self.fixture(); calls = []
                def sample(root, row, **kwargs):
                    calls.append(True)
                    if len(calls) == 2:
                        path = f.root / relative; path.write_bytes(path.read_bytes() + b"\n")
                    return copy.deepcopy(f.absence)
                with self.boundaries(f, absence=sample) as handles:
                    self.assertFalse(self.recover(f)); handles[2].assert_not_called()
                self.assertTrue(f.lock.exists())

    def test_row_event_task_competitor_or_lock_change_during_absence_refused(self):
        for change in ("row", "event", "task", "competitor", "lock"):
            with self.subTest(change=change):
                f = self.fixture(); calls = []
                def sample(root, row, **kwargs):
                    calls.append(True)
                    if len(calls) == 2:
                        if change == "row": f.row_update(weight="CHANGED")
                        elif change == "event": f.conn.execute("UPDATE events SET agent='changed' WHERE event_type='BUILD_FAIL'")
                        elif change == "task": f.conn.execute("UPDATE tasks SET lane='changed'")
                        elif change == "lock": f.lock.write_bytes(b"BUILD:B-OTHER:B1")
                        else:
                            f.conn.execute("INSERT INTO builds(build_id,state,tokens) VALUES('B-COMPETITOR','RUNNING',1)")
                    return copy.deepcopy(f.absence)
                with self.boundaries(f, absence=sample) as handles:
                    self.assertFalse(self.recover(f)); handles[2].assert_not_called()
                self.assertTrue(f.lock.exists())

    def test_running_competitor_refused_before_native_checks(self):
        f = self.fixture()
        f.conn.execute("INSERT INTO builds(build_id,state,tokens) VALUES('B-COMPETITOR','RUNNING',1)")
        with self.boundaries(f) as handles:
            self.assertFalse(self.recover(f)); handles[0].assert_not_called(); handles[1].assert_not_called()
        self.assertTrue(f.lock.exists())

    def test_missing_stream_or_noncanonical_metadata_path_refused(self):
        for change in ("stdout", "stderr", "supervisor_raw", "path"):
            with self.subTest(change=change):
                f = self.fixture()
                if change == "path":
                    f.metadata["stdout_path"] = "../elsewhere"; f.write_journals()
                else:
                    relative = f.obs_rel + ".supervisor.stderr.bin" if change == "supervisor_raw" else f.exit_rel + "." + change
                    (f.root / relative).unlink()
                self.refuse(f)

    def test_existing_rc_or_terminal_artifact_is_preserved_and_refused(self):
        for relative, content in ((self.exit_name(".rc"), b"17\n"), (self.obs_name(".supervisor-terminal.json"), b"{}\n")):
            with self.subTest(path=relative):
                f = self.fixture(); path = f.put(relative, content); self.refuse(f)
                self.assertEqual(path.read_bytes(), content)

    @staticmethod
    def exit_name(suffix):
        return ".coord/build_exit/" + BID + suffix
    @staticmethod
    def obs_name(suffix):
        return ".coord/build_observations/" + BID + suffix

    def test_bad_or_reversed_times_refused(self):
        for change in ("missing", "reversed", "future"):
            with self.subTest(change=change):
                f = self.fixture()
                if change == "missing": f.metadata["started_at_utc"] = ""
                elif change == "reversed": f.child_record["identity"]["started_at_utc"] = f.t[0]
                else: f.row_update(finished_at="9999-01-01T00:00:00+00:00")
                f.write_journals(); self.refuse(f)

    def test_pinned_release_failure_retains_historical_state(self):
        f = self.fixture(); before = dict(f.row())
        with self.boundaries(f, release=False) as handles:
            self.assertFalse(self.recover(f))
            handles[2].assert_called_once_with(f.root, f.receipt)
            handles[3].assert_not_called()
        self.assertTrue(f.lock.exists()); self.assertEqual(dict(f.row()), before)

    def official_args(self, f, **changes):
        values = dict(root=str(f.root), db=str(f.dbpath), actor="main", _control_plane="main",
            reap_only=True, dry_run=False, wait=False, limit=1, timeout=45,
            observation_build_id=None, observation_spec_sha256=None)
        values.update(changes)
        return SimpleNamespace(**values)

    @contextmanager
    def official_connection(self, f):
        class NonClosing:
            def __init__(self, connection): self._fixture_connection = connection
            def __getattr__(self, name): return getattr(self._fixture_connection, name)
            def close(self): pass
        if f.conn.in_transaction: f.conn.execute("COMMIT")
        if f._official_connection_proxy is not None:
            raise AssertionError("nested official fixture connection")
        proxy = NonClosing(f.conn)
        f._official_connection_proxy = proxy
        try:
            with patch.object(builds, "connect", return_value=proxy), \
                    patch.object(builds, "apply_memory_tick"), \
                    patch.object(builds, "memory_state", return_value="GREEN"), \
                    patch.object(builds, "ingest_pending_build_requests", side_effect=AssertionError("unexpected ingestion")):
                yield
        finally:
            f._official_connection_proxy = None

    def test_official_reap_only_recovers_without_admission_or_execution(self):
        f = self.fixture(); before = dict(f.row()); out = io.StringIO()
        with self.boundaries(f), self.official_connection(f), redirect_stdout(out):
            self.assertEqual(build_dispatch.cmd_build_drain(self.official_args(f)), 0)
        self.assertFalse(f.lock.exists()); self.assertEqual(dict(f.row()), before)
        self.assertIn("TIMEOUT_BUILD_LOCK_RECOVERED=" + BID, out.getvalue())
        self.assertIn("DRAIN_MODE=REAP_ONLY", out.getvalue())
        self.assertIn("ADMITTED_N=0", out.getvalue())

    def test_default_sweep_and_dry_reap_do_not_enable_timeout_recovery(self):
        f = self.fixture()
        with self.boundaries(f) as handles:
            self.assertEqual(build_recovery.reap_finished_and_sweep_ghosts(f.conn, f.root, f.dbpath), (0, 0, 0))
            handles[0].assert_not_called(); handles[2].assert_not_called()
        self.assertTrue(f.lock.exists())
        f = self.fixture()
        with self.boundaries(f) as handles, self.official_connection(f), redirect_stdout(io.StringIO()):
            self.assertEqual(build_dispatch.cmd_build_drain(self.official_args(f, dry_run=True)), 0)
            handles[0].assert_not_called(); handles[2].assert_not_called()
        self.assertTrue(f.lock.exists())

    def test_spoofed_main_actor_refused_before_connect(self):
        f = self.fixture()
        with patch.object(builds, "connect", side_effect=AssertionError("control-plane bypass")), redirect_stdout(io.StringIO()):
            self.assertNotEqual(build_dispatch.cmd_build_drain(self.official_args(f, _control_plane="worker")), 0)
        self.assertTrue(f.lock.exists())

    def test_old_main_killed_minus9_recovery_is_unchanged(self):
        f = self.fixture(); f.row_update(exit_code=-9, pid=SUPERVISOR)
        f.conn.execute("DELETE FROM events WHERE event_type='BUILD_FAIL'")
        before = dict(f.row())
        with self.boundaries(f) as handles:
            self.assertTrue(build_recovery.recover_main_killed_resource_lock(f.conn, f.root, f.dbpath))
            self.assertEqual(handles[2].call_args.args[1]["evidence_kind"], "RECOVERY_SNAPSHOT")
        self.assertEqual(dict(f.row()), before)
        self.assertEqual(json.loads(f.events()[-1]["payload"])["kind"], "MAIN_KILLED_BUILD_RESOURCE_RECOVERY")

    def test_old_finished_minus9_recovery_is_unchanged(self):
        f = self.fixture()
        request = dict(task_id=TASK, run_id=RUN, worker_id="worker-fixture", lease_id="lease-fixture",
            build_kind="LEAN_FILE", target=TARGET, source_fingerprint=f.source_sha,
            request_sha256="d" * 64)
        request_path = "work/build_requests/inbox/BR-TIMEOUT-FIXTURE.json"
        req_path = f.put(request_path, canonical(request))
        f.row_update(exit_code=-9, pid=SUPERVISOR, provenance_status="LEASE_AND_SCOPE_VALIDATED",
            request_path=request_path, worker_id=request["worker_id"], lease_id=request["lease_id"],
            source_request_sha256=request["request_sha256"])
        f.conn.execute("DELETE FROM events WHERE event_type='BUILD_FAIL'")
        f.put(f.exit_rel + ".rc", b"0\n")
        f.metadata.update(state="FINISHED", returncode=0, child_returncode=0,
            returncode_kind="ACTUAL_CHILD_EXIT", child_exit_observed_after_utc=f.t[5],
            finished_at_utc=f.t[5])
        f.put(f.exit_rel + ".metadata.json", canonical(f.metadata))
        before = dict(f.row())
        with self.boundaries(f), patch.object(build_request_protocol, "read_build_request_file",
                return_value=(request, f.row()["source_request_id"], [])) as read_request:
            self.assertTrue(build_recovery.recover_terminal_resource_lock(f.conn, f.root, f.dbpath))
            read_request.assert_called_once_with(f.root, req_path)
        self.assertEqual(dict(f.row()), before)
        self.assertEqual((f.root / (f.exit_rel + ".rc")).read_bytes(), b"0\n")
        self.assertEqual(json.loads(f.events()[-1]["payload"])["kind"], "TERMINAL_BUILD_RESOURCE_RECOVERY")

    def test_124_case_is_still_refused_by_both_old_routes(self):
        f = self.fixture()
        with self.boundaries(f) as handles:
            self.assertFalse(build_recovery.recover_terminal_resource_lock(f.conn, f.root, f.dbpath))
            self.assertFalse(build_recovery.recover_main_killed_resource_lock(f.conn, f.root, f.dbpath))
            handles[0].assert_not_called(); handles[2].assert_not_called()
        self.assertTrue(f.lock.exists())

    def test_timeout_preserves_existing_rc_and_actual_pid(self):
        f = self.fixture()
        f.conn.execute("DELETE FROM events WHERE event_type='BUILD_FAIL'")
        f.row_update(state="RUNNING", exit_code=None, pid=SUPERVISOR, tokens=1)
        marker = f.put(f.exit_rel + ".rc", b"17\n"); files = f.preserved_bytes()
        with patch.object(build_resource_native, 'kill_pid') as kill, patch.object(build_recovery, 'emit_event', side_effect=f.emit):
            self.assertFalse(build_recovery.timeout_running_build(f.conn, f.root, f.dbpath, f.row(), f.ckey, f.fp))
            kill.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"17\n")
        self.assertEqual(f.preserved_bytes(), files)
        self.assertEqual((f.row()["state"], f.row()["exit_code"], f.row()["pid"], f.row()["tokens"]),
                         ("RUNNING", None, SUPERVISOR, 1))
        failure = builds.bnc.last_failure(f.conn, f.ckey)
        self.assertIsNone(failure)
        self.assertTrue(f.lock.exists())

    def test_timeout_without_rc_never_manufactures_terminal(self):
        f = self.fixture()
        f.conn.execute("DELETE FROM events WHERE event_type='BUILD_FAIL'")
        f.row_update(state="RUNNING", exit_code=None, pid=SUPERVISOR, tokens=1)
        before = (f.root / (f.exit_rel + ".metadata.json")).read_bytes()
        with patch.object(build_resource_native, 'kill_pid'), patch.object(build_recovery, 'emit_event', side_effect=f.emit):
            build_recovery.timeout_running_build(f.conn, f.root, f.dbpath, f.row(), f.ckey, f.fp)
        self.assertFalse((f.root / (f.exit_rel + ".rc")).exists())
        self.assertFalse((f.root / (f.obs_rel + ".supervisor-terminal.json")).exists())
        self.assertEqual((f.root / (f.exit_rel + ".metadata.json")).read_bytes(), before)
        self.assertEqual(f.row()["pid"], SUPERVISOR)

    def test_missing_transaction_refused_before_evidence_io(self):
        f = self.fixture(); f.conn.execute("COMMIT")
        with patch.object(observation, "_fixed", side_effect=AssertionError("IO without Main transaction")), self.boundaries(f):
            self.assertFalse(self.recover(f))


    def complete_inventory(self, orphan_parent=None):
        current = os.getpid()
        probe = current + 1000000
        processes = [
            dict(ProcessId=current, ParentProcessId=0, Name="python.exe",
                 ExecutablePath=r"C:\synthetic\python.exe",
                 CommandLine=r"C:\synthetic\python.exe suite.py"),
            dict(ProcessId=probe, ParentProcessId=current, Name="powershell.exe",
                 ExecutablePath=r"C:\synthetic\powershell.exe",
                 CommandLine=r"C:\synthetic\powershell.exe -NoProfile sample.ps1"),
        ]
        if orphan_parent is not None:
            processes.append(dict(ProcessId=probe + 1, ParentProcessId=orphan_parent,
                Name="python.exe", ExecutablePath=r"C:\synthetic\python.exe",
                CommandLine=r"C:\synthetic\python.exe passive.py"))
        return dict(schema="MAIN_KILLED_PROCESS_INVENTORY_V1", probe_pid=probe, processes=processes)

    def test_F1_absent_child_root_with_unmarked_python_descendant_is_refused(self):
        real_workload = build_resources._main_killed_workload_absence
        for orphan_parent in (CHILD, SUPERVISOR):
            with self.subTest(orphan_parent=orphan_parent):
                f = self.fixture()
                inventory = self.complete_inventory(orphan_parent)
                self.assertNotIn(SUPERVISOR, [p["ProcessId"] for p in inventory["processes"]])
                self.assertNotIn(CHILD, [p["ProcessId"] for p in inventory["processes"]])
                with patch.object(build_resources, "_main_killed_windows_process_inventory", return_value=inventory) as probe, \
                        self.boundaries(f) as handles:
                    handles[1].side_effect = real_workload
                    self.assertFalse(self.recover(f))
                    probe.assert_called_once_with()
                    handles[2].assert_not_called()
                self.assertTrue(f.lock.exists())
                self.assertEqual((f.row()["state"], f.row()["exit_code"], f.row()["pid"]), ("FAILED", 124, None))

    def test_same_inventory_two_root_positive_and_legacy_default_shape(self):
        f = self.fixture()
        inventory = self.complete_inventory()
        process_row = dict(f.row()); process_row["pid"] = SUPERVISOR
        with patch.object(build_resources, "_main_killed_windows_process_inventory", return_value=inventory) as probe:
            legacy = build_resources._main_killed_workload_absence(f.root, process_row)
            self.assertIsNotNone(legacy)
            self.assertNotIn("descendant_roots", legacy)
            probe.assert_called_once_with()
        real_workload = build_resources._main_killed_workload_absence
        with patch.object(build_resources, "_main_killed_windows_process_inventory", return_value=inventory) as probe, \
                self.boundaries(f) as handles:
            handles[1].side_effect = real_workload
            self.assertTrue(self.recover(f))
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(handles[1].call_count, 2)
        payload = json.loads(f.events()[-1]["payload"])
        self.assertEqual([item["descendant_roots"] for item in payload["process_absence_observations"]],
                         [sorted((SUPERVISOR, CHILD))] * 2)

    def test_second_full_inventory_child_root_descendant_is_refused(self):
        f = self.fixture()
        real_workload = build_resources._main_killed_workload_absence
        samples = [self.complete_inventory(), self.complete_inventory(CHILD)]
        with patch.object(build_resources, "_main_killed_windows_process_inventory", side_effect=samples) as probe, \
                self.boundaries(f) as handles:
            handles[1].side_effect = real_workload
            self.assertFalse(self.recover(f))
            self.assertEqual(probe.call_count, 2)
            handles[2].assert_not_called()
        self.assertTrue(f.lock.exists())

    def test_wrong_or_missing_two_root_binding_is_not_positive_absence(self):
        for roots in (None, [SUPERVISOR], [CHILD], [SUPERVISOR, CHILD + 10]):
            with self.subTest(roots=roots):
                f = self.fixture()
                value = {**f.absence, "descendant_roots": roots}
                self.refuse(f, absence=lambda root, row, **kwargs: value)

    def test_invalid_additional_roots_refused_before_inventory_query(self):
        f = self.fixture()
        process_row = dict(f.row()); process_row["pid"] = SUPERVISOR
        with patch.object(build_resources, "_main_killed_windows_process_inventory",
                side_effect=AssertionError("invalid roots reached native inventory")):
            for roots in (None, [CHILD], (0,), (True,), (-1,), (2 ** 32,)):
                with self.subTest(roots=roots):
                    self.assertIsNone(build_resources._main_killed_workload_absence(
                        f.root, process_row, additional_roots=roots))

if __name__ == "__main__":
    unittest.main()
