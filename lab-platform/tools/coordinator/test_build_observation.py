"""Proposed focused fixtures for complete Phase I modules.

UNEXECUTED in the author task. Main must separately admit a full-source fixture
runner. Every temporary fixture is deliberately retained; no cleanup or real
Popen/native/Lean/lock acquisition occurs in these tests.
"""
import build_recovery
from contextlib import ExitStack, redirect_stderr
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import build_observation as observation
import build_runner
import builds
import build_dispatch
import basis_portfolio as portfolio

FIXTURE_PARENT = Path(os.environ.get("R11_TEST_TMP_ROOT", str(
    ROOT / "work/session/FRONTIER-20261113-R6/main/build_observation_validation_01/fixtures")))
CREATED_FIXTURES = []


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode()


def fixture(*, write_spec=True):
    FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="r6_build_observation_", dir=FIXTURE_PARENT)).resolve()
    CREATED_FIXTURES.append(str(root))
    (root / "tools/coordinator").mkdir(parents=True)
    (root / ".coord/build_observations").mkdir(parents=True)
    (root / ".coord/build_exit").mkdir()
    sources = {}
    for relative in observation.SOURCE_FILES:
        raw = (ROOT / relative).read_bytes()
        (root / relative).write_bytes(raw)
        sources[relative] = {"bytes": len(raw), "sha256": digest(raw)}
    target = "FinitePGroups.ObservationFixture"
    source = root / "FinitePGroups/ObservationFixture.lean"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"-- synthetic single-leaf fixture; never compiled\n")
    for relative, raw in ((portfolio.CERTIFICATES, b""), (portfolio.PORTFOLIO, b'{"assets":[]}\n')):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    artifact = root / ".lake/build/lib/lean/FinitePGroups/ObservationFixture.olean"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"synthetic historical artifact; never a Lean certificate\n")
    command = ["lake", "build", target]
    full = json.dumps({"class": "B2", "target": "", "argv": command,
        "neg_cache": {"class": "B2", "cmd": command, "targets": {},
                      "imports": {}, "toolchain": {}, "options": {}}},
        ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    case = SimpleNamespace(root=root, bid="B-observation-fixture", tid="TASK-OBS-FIXTURE",
        rid="RUN-OBS-FIXTURE", command=command, full=full, target=target,
        exit_path=root / ".coord/build_exit/B-observation-fixture.rc")
    case.spec = {"schema": observation.SPEC_SCHEMA, "actor": "main",
        "build_id": case.bid, "task_id": case.tid, "run_id": case.rid, "build_class": "B2",
        "canonical_command": command, "content_fingerprint_sha256": digest(full.encode()),
        "source_bindings": sources, "environment_policy": "EXACT_PASSED_MAPPING_ALLOWLIST23_V1",
        "runtime_qualified": False, "baseline_qualified": False}
    holder = "BUILD:" + case.bid + ":B2"
    case.receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
        "holder": holder, "identity": {"dev": 123, "ino": (1 << 56) + 3,
        "size": len(holder.encode()), "mtime_ns": (1 << 60) + 7, "ctime_ns": (1 << 60) + 11}}
    if write_spec:
        persist_spec(case)
    return case


def persist_spec(case):
    raw = json.dumps(case.spec, ensure_ascii=True, indent=2).encode() + b"\n"
    path = case.root / ".coord/build_observations" / (case.bid + ".spec.json")
    with path.open("xb") as stream:
        stream.write(raw)
    case.spec_path = path
    case.spec_digest = digest(raw)
    return raw


def admit(case):
    return observation.admit_spec(case.root, case.bid, case.spec_digest,
        task_id=case.tid, run_id=case.rid, build_class="B2",
        command=case.command, content_fingerprint=case.full)


def issue(case):
    case.request = admit(case)
    case.grant = observation.issue_grant(case.root, case.request, case.receipt)
    return case.grant


def fake_capture(proc, **kwargs):
    return {"status": "PARTIAL", "role": kwargs["role"], "popen_pid": proc.pid,
            "association": kwargs["association"], "failures": [{"winerror": 31}],
            "helper_closes_handle": False, "helper_mutates_popen": False}


def fake_context_factory(real_open):
    def open_context(*args, **kwargs):
        context = real_open(*args, **kwargs)
        context["capture"] = fake_capture
        return context
    return open_context


class Handle:
    def __init__(self, events):
        self.events = events
        self.closed = False
    def Close(self):
        self.closed = True
        self.events.append("detach-close")


class Process:
    pid = 700001
    def __init__(self, events, rc=0):
        self.events, self.rc = events, rc
        self.returncode = None
        self._handle = Handle(events)
        self.stdin = self.stdout = self.stderr = None
    def wait(self, **kwargs):
        self.events.append("wait")
        self.returncode = self.rc
        return self.rc
    def poll(self):
        return self.returncode
    def kill(self):
        self.events.append("kill")
        raise AssertionError("observer faults may not kill this fixture process")


class AdmissionTests(unittest.TestCase):
    def test_selection_rejects_invalid_or_incomplete_identity(self):
        cases = [(None, "a"*64), ("B-ok", None), (True, "a"*64),
                 ("A:B", "a"*64), ("../B", "a"*64), ("CON", "a"*64),
                 ("B-ok", "A"*64), ("B-ok", "a"*63), ("", "a"*64)]
        for bid, sha in cases:
            with self.subTest(bid=bid, sha=sha), self.assertRaises(ValueError):
                observation.selection(bid, sha, dry_run=False, reap_only=False)
        for dry, reap in [(True, False), (False, True)]:
            with self.subTest(dry=dry, reap=reap), self.assertRaises(ValueError):
                observation.selection("B-ok", "a"*64, dry_run=dry, reap_only=reap)

    def test_full_raw_fingerprint_and_physical_spec_digests(self):
        case = fixture()
        request = admit(case)
        self.assertEqual(request["content_fingerprint"], case.full)
        self.assertEqual(request["spec"]["content_fingerprint_sha256"],
                         hashlib.sha256(case.full.encode("utf-8")).hexdigest())
        self.assertNotEqual(request["spec"]["content_fingerprint_sha256"],
                            digest(canonical(json.loads(case.full))))
        self.assertEqual(request["spec_binding"]["sha256"], digest(case.spec_path.read_bytes()))
        self.assertNotEqual(request["spec_binding"]["sha256"], digest(canonical(case.spec)))

    def test_spec_schema_association_policy_and_argv_refusals(self):
        changes = [
            {"schema": "UNKNOWN"}, {"actor": "worker"}, {"build_id": "B-other"},
            {"task_id": "TASK-other"}, {"run_id": "RUN-other"}, {"build_class": "B0"},
            {"canonical_command": ["python", "-c", "pass"]},
            {"canonical_command": [build_runner.REPLAY_TAG, "ANY"]},
            {"canonical_command": ["lake", "env", "lean", "../Outside.lean"]},
            {"content_fingerprint_sha256": "0"*64}, {"environment_policy": "CALLER_NAMES"},
            {"runtime_qualified": True}, {"baseline_qualified": True}, {"unknown": 1},
        ]
        for changeset in changes:
            with self.subTest(changeset=changeset):
                case = fixture(write_spec=False)
                case.spec.update(changeset)
                persist_spec(case)
                with self.assertRaises((ValueError, OSError)):
                    admit(case)

    def test_spec_duplicate_json_key_refused(self):
        case = fixture(write_spec=False)
        raw = json.dumps(case.spec).encode()
        raw = b'{"schema":"DUPLICATE",' + raw[1:]
        path = case.root / ".coord/build_observations" / (case.bid + ".spec.json")
        path.write_bytes(raw)
        case.spec_digest = digest(raw)
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            admit(case)

    def test_unknown_source_table_digest_and_core_change_refused(self):
        for mutation in ("missing", "unknown", "sha", "bool-size", "core-byte"):
            with self.subTest(mutation=mutation):
                case = fixture(write_spec=False)
                table = case.spec["source_bindings"]
                if mutation == "missing":
                    table.pop("tools/coordinator/builds.py")
                elif mutation == "unknown":
                    table["arbitrary.py"] = {"bytes": 1, "sha256": "a"*64}
                elif mutation == "sha":
                    table["tools/coordinator/builds.py"]["sha256"] = "b"*64
                elif mutation == "bool-size":
                    table["tools/coordinator/builds.py"]["bytes"] = True
                else:
                    path = case.root / observation.CORE_PATH
                    before = path.read_bytes()
                    path.with_suffix(".before.py").write_bytes(before)
                    raw = before + b"\n"
                    path.write_bytes(raw)
                    table[observation.CORE_PATH] = {"bytes": len(raw), "sha256": digest(raw)}
                persist_spec(case)
                with self.assertRaises(ValueError):
                    admit(case)

    def test_recovery_wrong_holder_and_malformed_identity_are_not_acquisitions(self):
        for mutation in ("recovery", "holder", "dev", "ino", "size", "boolean", "extra"):
            with self.subTest(mutation=mutation):
                case = fixture()
                request = admit(case)
                receipt = copy.deepcopy(case.receipt)
                if mutation == "recovery":
                    receipt["evidence_kind"] = "RECOVERY_SNAPSHOT"
                elif mutation == "holder":
                    receipt["holder"] = "BUILD:B-other:B1"
                elif mutation == "boolean":
                    receipt["identity"]["mtime_ns"] = True
                elif mutation == "extra":
                    receipt["unknown"] = 1
                else:
                    receipt["identity"][mutation] = 0
                with self.assertRaises(ValueError):
                    observation.issue_grant(case.root, request, receipt)
                self.assertFalse((case.root / ".coord/build_observations" /
                                  (case.bid + ".grant.json")).exists())

    def test_grant_hashes_actual_receipt_without_spec_cycle_and_no_overwrite(self):
        case = fixture()
        grant = issue(case)
        raw = (case.root / grant["path"]).read_bytes()
        value = json.loads(raw)
        self.assertEqual(value["acquisition_receipt"], case.receipt)
        self.assertEqual(value["acquisition_receipt_sha256"], digest(canonical(case.receipt)))
        self.assertEqual(value["canonical_command_sha256"],
                         digest(b'["lake","build","FinitePGroups.ObservationFixture"]'))
        self.assertEqual(value["observation_spec_sha256"], case.spec_digest)
        self.assertNotIn("acquisition_receipt", case.spec)
        self.assertEqual(grant["sha256"], digest(raw))
        with self.assertRaises(FileExistsError):
            observation.issue_grant(case.root, case.request, case.receipt)
        self.assertEqual((case.root / grant["path"]).read_bytes(), raw)

    def test_wrong_grant_digest_and_canonical_exit_path_refused(self):
        case = fixture()
        grant = issue(case)
        with self.assertRaises(ValueError):
            observation.open_context(case.root, case.exit_path, "0"*64, case.command, "SUPERVISOR")
        with self.assertRaises(ValueError):
            observation.open_context(case.root, case.root / "outside.rc",
                                     grant["sha256"], case.command, "SUPERVISOR")
        with self.assertRaises(ValueError):
            observation.open_context(case.root, case.exit_path,
                                     grant["sha256"], case.command, "DESCENDANT")

    def test_preexisting_output_preserved_and_reparse_leaf_refused(self):
        case = fixture()
        precious = case.exit_path.with_suffix(".metadata.json")
        precious.write_bytes(b"historical")
        with self.assertRaisesRegex(ValueError, "PREEXISTING_BUILD_OUTPUT"):
            admit(case)
        self.assertEqual(precious.read_bytes(), b"historical")
        case2 = fixture()
        original = Path.lstat
        def lstat(path, *args, **kwargs):
            if path == case2.spec_path:
                return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0x400)
            return original(path, *args, **kwargs)
        with patch.object(Path, "lstat", new=lstat), self.assertRaises(ValueError):
            admit(case2)

    def test_oversize_spec_refused_before_parse(self):
        case = fixture(write_spec=False)
        path = case.root / ".coord/build_observations" / (case.bid + ".spec.json")
        raw = b" " * (observation.MAX_SPEC_BYTES + 1)
        path.write_bytes(raw)
        case.spec_digest = digest(raw)
        with self.assertRaisesRegex(ValueError, "FIXED_FILE_TOO_LARGE"):
            admit(case)


    def test_grant_schema_and_association_tamper_refused_even_with_new_bytes_digest(self):
        for key, value in [("schema", "UNKNOWN"), ("task_id", "TASK-other"),
                           ("acquisition_receipt_sha256", "0"*64),
                           ("canonical_command_sha256", "0"*64),
                           ("content_fingerprint", "{}")]:
            with self.subTest(key=key):
                case = fixture()
                grant = issue(case)
                path = case.root / grant["path"]
                original = path.read_bytes()
                path.with_suffix(".before.json").write_bytes(original)
                altered = json.loads(original)
                altered[key] = value
                raw = canonical(altered) + b"\n"
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    observation.open_context(case.root, case.exit_path, digest(raw),
                                             case.command, "LAKE_CHILD")
                self.assertFalse((case.root / ".coord/build_observations" /
                                  (case.bid + ".lake-child.jsonl")).exists())

    def test_changed_source_after_grant_refused_before_opening_process_journal(self):
        case = fixture()
        grant = issue(case)
        path = case.root / "tools/coordinator/build_runner.py"
        original = path.read_bytes()
        path.with_suffix(".before.py").write_bytes(original)
        path.write_bytes(original + b"\n")
        with self.assertRaisesRegex(ValueError, "SOURCE_BINDING_MISMATCH"):
            observation.open_context(case.root, case.exit_path, grant["sha256"],
                                     case.command, "SUPERVISOR")


class EnvironmentTests(unittest.TestCase):
    def windows_project(self, env):
        with patch.object(observation, "os", SimpleNamespace(name="nt")):
            return observation.project_environment(env)

    def test_windows_case_missing_empty_and_unrelated_values(self):
        sentinel = object()
        passed = {"SYSTEMROOT": "C:\\Windows", "path": "", "LEAN_NUM_THREADS": "1",
                  "UNRELATED_SECRET": sentinel}
        before = dict(passed)
        result = self.windows_project(passed)
        self.assertEqual(result["values"]["SystemRoot"], "C:\\Windows")
        self.assertEqual(result["values"]["PATH"], "")
        self.assertIsNone(result["values"]["ELAN_HOME"])
        self.assertEqual(set(result["values"]), set(observation.ENV_NAMES))
        self.assertNotIn("UNRELATED_SECRET", repr(result))
        self.assertEqual(passed, before)
        self.assertFalse(result["inherited_environment_complete"])
        self.assertFalse(result["target_environment_observed"])

    def test_case_collision_is_partial_without_mapping_mutation(self):
        passed = {"SystemRoot": "one", "SYSTEMROOT": "two"}
        result = self.windows_project(passed)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertIsNone(result["values"]["SystemRoot"])
        self.assertEqual(result["failures"], [
            {"name": "SystemRoot", "reason": "CASE_EQUIVALENT_KEY_CONFLICT"}])
        self.assertEqual(passed, {"SystemRoot": "one", "SYSTEMROOT": "two"})

    def test_environment_invalid_and_total_bounds_are_explicit(self):
        for passed in ({"PATH": object()}, {"PATH": "x"*65537}, {"PATH": "a\0b"}):
            with self.subTest(kind=type(passed["PATH"]).__name__):
                result = self.windows_project(passed)
                self.assertEqual(result["status"], "PARTIAL")
                self.assertIsNone(result["values"]["PATH"])
        result = self.windows_project({name: "x"*65536 for name in observation.ENV_NAMES})
        self.assertEqual(result["status"], "PARTIAL")
        self.assertTrue(any(x["reason"] == "SELECTED_VALUE_TOTAL_BOUND" for x in result["failures"]))

    def test_posix_mapping_remains_case_sensitive(self):
        with patch.object(observation, "os", SimpleNamespace(name="posix")):
            result = observation.project_environment({"SYSTEMROOT": "not-an-exact-key"})
        self.assertIsNone(result["values"]["SystemRoot"])


class OriginalOwnerAndRunnerTests(unittest.TestCase):
    def invoke_runner(self, case, version="BUILD_RUNNER_OBSERVATION_V1", extra=None):
        args = [str(case.exit_path), json.dumps(case.command), "MAIN_CANONICAL_BUILDER", version]
        if version != "BUILD_RUNNER_V1":
            args.append(case.grant["sha256"] if extra is None else extra)
        with patch.object(build_runner.Path, "cwd", return_value=case.root):
            return build_runner.main(args)


    def test_observer_preserves_original_handle_and_raw_streams_before_owner_detach(self):
        case = fixture()
        grant = issue(case)
        events = []
        proc = Process(events)
        context = observation.open_context(case.root, case.exit_path, grant["sha256"], case.command, "SUPERVISOR")
        def capture(actual, **kwargs):
            self.assertIs(actual, proc)
            self.assertFalse(actual._handle.closed)
            events.append("capture")
            return fake_capture(actual, **kwargs)
        context["capture"] = capture
        stdout, stderr = observation.open_supervisor_raw(context)
        stdout.write(b"supervisor raw stdout\n")
        stderr.write(b"preflight diagnostic\n")
        observation.record_launch(context, proc, observation.project_environment({}))
        observation.close_context(context)
        self.assertIsNone(proc.returncode)
        self.assertFalse(proc._handle.closed)
        builds.detach_popen_handle(proc)
        self.assertEqual(events, ["capture", "detach-close"])
        self.assertEqual(proc.returncode, 0)  # explicitly only destructor bookkeeping
        self.assertEqual((case.root / ".coord/build_observations" /
                          (case.bid + ".supervisor.stderr.bin")).read_bytes(), b"preflight diagnostic\n")

    def test_observer_append_failure_never_takes_ownership_of_existing_proc(self):
        case = fixture()
        grant = issue(case)
        events = []
        proc = Process(events, 7)
        context = observation.open_context(case.root, case.exit_path, grant["sha256"], case.command, "SUPERVISOR")
        context["capture"] = fake_capture
        try:
            with patch.object(observation, "_append", side_effect=RuntimeError("fixture append fault")):
                with self.assertRaisesRegex(RuntimeError, "append fault"):
                    observation.record_launch(context, proc, observation.project_environment({}))
        finally:
            observation.close_context(context)
        self.assertIsNone(proc.returncode)
        self.assertFalse(proc._handle.closed)
        self.assertNotIn("kill", events)

    def test_ordinary_supervisor_requires_strict_context_before_popen_or_observer(self):
        case = fixture()
        grant = issue(case)
        with patch.object(builds.subprocess, "Popen") as child, \
             patch.object(observation, "record_launch") as record, redirect_stderr(io.StringIO()):
            with self.assertRaises((ValueError, builds.PolicyError)):
                builds.popen_drain_job(case.command, cwd=str(case.root), wait_sync=False,
                    command_origin="MAIN_CANONICAL_BUILDER", exit_path=case.exit_path,
                    observation_grant_sha256=grant["sha256"])
        child.assert_not_called()
        record.assert_not_called()






    def test_observation_replay_refused_before_legacy_replay_target_loader(self):
        case = fixture()
        case.command = [build_runner.REPLAY_TAG, "ASSET"]
        case.grant = {"sha256": "a"*64}
        with patch.object(build_runner, "validate_replay_target") as target, \
             patch.object(build_runner, "execute_replay") as replay, \
             patch.object(build_runner.subprocess, "Popen") as child, \
             redirect_stderr(io.StringIO()):
            self.assertEqual(self.invoke_runner(case), 2)
        target.assert_not_called(); replay.assert_not_called(); child.assert_not_called()

    def test_legacy_runner_and_replay_never_execute_or_load_observation_context(self):
        case = fixture()
        with patch.object(build_runner.subprocess, "Popen") as child, \
             patch.object(observation, "open_context") as open_context:
            self.assertEqual(self.invoke_runner(case, "BUILD_RUNNER_V1"), 2)
        open_context.assert_not_called()
        child.assert_not_called()
        self.assertFalse(case.exit_path.exists())
        case2 = fixture()
        case2.command = [build_runner.REPLAY_TAG, "ASSET"]
        with patch.object(build_runner, "validate_replay_target") as target, \
             patch.object(build_runner, "execute_replay") as replay, \
             patch.object(build_runner.subprocess, "Popen") as child:
            self.assertEqual(self.invoke_runner(case2, "BUILD_RUNNER_V1"), 2)
        target.assert_not_called()
        replay.assert_not_called()
        child.assert_not_called()


class Cursor:
    def __init__(self, rows=()):
        self.rows = list(rows)
    def __iter__(self):
        return iter(self.rows)
    def fetchone(self):
        return self.rows[0] if self.rows else None


class Connection:
    def __init__(self, case, events, *, missing=False):
        self.case, self.events, self.missing = case, events, missing
        self.row = {"build_id": case.bid, "task_id": case.tid, "run_id": case.rid,
            "class": "B2", "state": "QUEUED", "cmd": json.dumps(case.command),
            "command_origin": "MAIN_CANONICAL_BUILDER", "content_key": "fixture-key",
            "content_fingerprint": case.full, "trigger_type": "FIXTURE",
            "checkpoint_ref": "", "target_key": case.target, "build_kind": "LAKE_MODULE",
            "validated_target": case.target, "pid": 700001}
        self.in_transaction = True
    def execute(self, sql, args=()):
        if sql == "COMMIT":
            self.events.append("COMMIT")
        if sql.startswith("SELECT * FROM builds WHERE state IN"):
            return Cursor([] if self.missing else [self.row])
        if sql.startswith("SELECT * FROM builds WHERE build_id"):
            return Cursor([self.row])
        if "FROM events WHERE event_type='BUILD_GRANTED'" in sql:
            return Cursor([{"task_id": self.case.tid, "run_id": self.case.rid,
                "payload": json.dumps({"class": "B2", "drain": True,
                                     "resource_lock_receipt": self.case.receipt})}])
        return Cursor()
    def close(self):
        pass


class MainIntegrationTests(unittest.TestCase):

    def test_spoofed_actor_without_main_control_plane_is_refused_before_io(self):
        args = SimpleNamespace(actor="main")
        with patch.object(builds, "connect") as connect, \
             patch.object(builds, "ingest_pending_build_requests") as ingest, \
             patch.object(builds.subprocess, "Popen") as child, redirect_stderr(io.StringIO()):
            self.assertEqual(build_dispatch.cmd_build_drain(args), builds.CLAIM_FAIL)
        connect.assert_not_called(); ingest.assert_not_called(); child.assert_not_called()


    def test_legacy_process_observation_refused_before_grant_or_process(self):
        selections = (
            {"observation_build_id": "HISTORICAL"},
            {"observation_spec_sha256": "a" * 64},
            {"observation_build_id": "HISTORICAL", "observation_spec_sha256": "a" * 64},
        )
        for selection in selections:
            for wait in (False, True):
                with self.subTest(selection=selection, wait=wait):
                    args = SimpleNamespace(actor="main", _control_plane="main",
                                           wait=wait, **selection)
                    with patch.object(builds, "connect") as conn, \
                         patch.object(builds, "ingest_pending_build_requests") as ingest, \
                         patch.object(builds, "acquire_lean_resource_lock") as lock, \
                         patch.object(observation, "issue_grant") as grant, \
                         patch.object(builds.subprocess, "Popen") as child, \
                         patch.object(builds, "emit_err") as diagnostic:
                        self.assertEqual(build_dispatch.cmd_build_drain(args), builds.CLAIM_FAIL)
                    for unopened in (conn, ingest, lock, grant, child):
                        unopened.assert_not_called()
                    diagnostic.assert_called_once_with(
                        "BUILD_DRAIN_REFUSED=OWNED_TYPED_INPUT_REQUIRED:LEGACY_POPEN_OBSERVATION")


    def test_raw_binding_schema_does_not_claim_original_file_identity_or_detached_closure(self):
        case = fixture()
        grant = issue(case)
        context = observation.open_context(case.root, case.exit_path, grant["sha256"],
                                           case.command, "SUPERVISOR")
        context["capture"] = fake_capture
        stdout, stderr = observation.open_supervisor_raw(context)
        stdout.write(b"original fixture stdout\n")
        stderr.write(b"original fixture stderr\n")
        observation.record_launch(context, Process([]), observation.project_environment({}))
        summary = observation.close_context(context)
        self.assertTrue(summary["capture_complete"])
        self.assertEqual(summary["capture_complete_scope"],
                         "ATTEMPTED_JOURNAL_WRITES_AND_READBACK_ONLY")
        self.assertTrue(summary["supervisor_raw_terminal_digests_pending"])
        self.assertFalse(summary["supervisor_raw_terminal_capture_complete"])
        self.assertFalse(summary["original_stream_file_identity_continuity_proven"])
        self.assertFalse(summary["detached_terminal_reconciliation_provided"])
        # Deliberately replace the original file, retaining original bytes by rename.
        # Current terminal reader binds the present fixed path, without continuity proof.
        path = case.root / ".coord/build_observations" / (case.bid + ".supervisor.stdout.bin")
        path.rename(path.with_suffix(".original.bin"))
        path.write_bytes(b"replacement fixture bytes\n")
        result = observation.finalize_supervisor_raw(case.root, case.bid, 700001, 7, grant["sha256"])
        record = json.loads((case.root / result["path"]).read_text())
        self.assertEqual(result["raw_binding_scope"], "POST_WAIT_FIXED_PATH_BYTES_ONLY")
        self.assertFalse(result["original_stream_file_identity_continuity_proven"])
        self.assertFalse(record["original_stream_file_identity_continuity_proven"])
        self.assertFalse(record["detached_terminal_reconciliation_provided"])
        self.assertEqual(record["raw_streams"][0]["sha256"], digest(b"replacement fixture bytes\n"))
        self.assertEqual(record["actual_supervisor_rc"], 7)
        self.assertTrue(record["Lake_child_exit_not_inferred"])

    def test_existing_finalizer_distinguishes_no_supervisor_from_unknown_lake_child(self):
        for process_started, release_expected in [(False, True), (True, False)]:
            with self.subTest(process_started=process_started):
                case = fixture()
                conn = Connection(case, [])
                emitted = []
                with patch.object(builds, "release_lean_resource_lock", return_value=True) as release, \
                     patch.object(builds, "emit_event", side_effect=lambda *a, **k: emitted.append(k)), \
                     patch.object(builds, "emit_err"):
                    builds.finalize_executed_build(conn, case.root, conn.row, 1,
                        "fixture-key", case.full, execution_observed=process_started,
                        process_started=process_started)
                self.assertEqual(release.called, release_expected)
                payload = emitted[-1]["payload"]
                if process_started:
                    self.assertEqual(payload["kind"], "ORDINARY_LEAN_V2_TERMINAL_UNKNOWN")
                    self.assertTrue(payload["accounting_unchanged"])
                    self.assertTrue(payload["resource_lock_retained"])
                    self.assertIsNone(payload["actual_child_exit_code"])
                else:
                    self.assertEqual(payload["resource_lock_released"], release_expected)
                    self.assertFalse(payload["execution_observed"])
                    self.assertIsNone(payload["actual_process_exit_code"])




class StaticObservationCoreTests(unittest.TestCase):
    """Real grant bytes and the actual statically imported fixed core."""

    def setUp(self):
        self.case = fixture()
        self.grant = issue(self.case)

    def open(self):
        return observation.open_context(
            self.case.root, self.case.exit_path, self.grant["sha256"],
            self.case.command, "SUPERVISOR")

    def refused_before_journal(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.open()
        self.assertFalse((self.case.root / ".coord/build_observations" /
                          (self.case.bid + ".supervisor.jsonl")).exists())

    def test_static_core_preserves_grant_capture_and_journal_owner(self):
        context = self.open()
        try:
            self.assertIs(context["capture"],
                          observation.observation_core.capture_original_popen_identity)
            self.assertEqual(context["association"]["build_id"], self.case.bid)
            receipt = observation.record_launch(
                context, object(), {"status": "OBSERVED_SELECTED_MAPPING"})
            self.assertTrue(receipt["persisted"])
        finally:
            summary = observation.close_context(context)
        record = json.loads(context["path"].read_text(encoding="utf-8"))
        self.assertEqual(record["identity"]["status"], "REFUSED")
        self.assertEqual(record["identity"]["failures"][0]["detail"],
                         "ACTUAL_POPEN_OBJECT_REQUIRED")
        self.assertFalse(record["identity"]["helper_closes_handle"])
        self.assertFalse(record["runtime_qualified"])
        self.assertTrue(context["stream"].closed)
        self.assertTrue(summary["capture_complete"])
        self.assertEqual(summary["attempted_records"], 1)
        self.assertFalse(summary["runtime_qualified"])

    def test_static_core_rejects_rebound_loaded_function(self):
        def substituted(*args, **kwargs):
            return {}
        with patch.object(observation.observation_core,
                          "capture_original_popen_identity", substituted):
            self.refused_before_journal("SCOPED_RUNTIME_READER_LOADED_CODE")

    def test_static_core_rejects_foreign_origin_and_loader(self):
        core = observation.observation_core
        changed = copy.copy(core.__spec__)
        changed.origin = str(self.case.root / "foreign_core.py")
        with patch.object(core, "__spec__", changed):
            self.refused_before_journal("SCOPED_RUNTIME_READER_ORIGIN")
        changed = copy.copy(core.__spec__)
        changed.loader = object()
        with patch.object(core, "__spec__", changed):
            self.refused_before_journal("REVIEWED_CORE02_IMPORT_IDENTITY")

    def test_static_core_rejects_changed_integer_domain(self):
        core = observation.observation_core
        for name in ("DWORD_MAX", "UINT64_MAX"):
            for value in (True, getattr(core, name) - 1):
                with self.subTest(name=name, value=value):
                    with patch.object(core, name, value):
                        self.refused_before_journal("REVIEWED_CORE02_INTEGER_DOMAIN")

    def test_static_core_rejects_substituted_process_type_owner(self):
        with patch.object(observation.observation_core, "subprocess",
                          SimpleNamespace(Popen=object)):
            self.refused_before_journal("REVIEWED_CORE02_IMPORT_BINDING")

    def test_static_core_rejects_relocated_loaded_code(self):
        function = observation.observation_core.capture_original_popen_identity
        original = function.__code__
        changed = original.replace(
            co_filename=str(self.case.root / "foreign_loaded_code.py"))
        try:
            function.__code__ = changed
            self.refused_before_journal(
                "SCOPED_RUNTIME_READER_LOADED_CODE|REVIEWED_CORE02_CODE_ORIGIN")
        finally:
            function.__code__ = original
        self.assertIs(function.__code__, original)


if __name__ == "__main__":
    unittest.main()
