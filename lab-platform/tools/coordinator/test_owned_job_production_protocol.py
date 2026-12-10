"""Pure tests of the NEW production protocol; no Win32 or process launches.

These prove framing, immutable bindings and Python state/EOF behavior only.
They do not qualify native handle custody, actual Main admission or production.
"""
from copy import deepcopy
import hashlib
import json
import struct
import types
import unittest
from unittest.mock import patch

import owned_job_production_protocol as p


NOW = "2026-11-24T18:30:00+00:00"
SMOKE_TASK = "TASK-FRONTIER-20261125-R122-P02-R133-OWNED-JOB-PRODUCTION"
SMOKE_RUN = "R133-OWNED-PRODUCTION-WORKER-02"
_CREDENTIAL_KEYS = frozenset({"TASK_ID", "RUN_ID", "WORKER_ID", "LEASE_ID", "LEASE_TOKEN"})


def _credential_values(value):
    p.need(type(value) is dict and set(value) == _CREDENTIAL_KEYS
           and all(type(value[k]) is str and 0 < len(value[k]) <= 2048
                   and "\0" not in value[k] for k in _CREDENTIAL_KEYS),
           "SMOKE_CREDENTIAL_FIELDS")
    p.need(value["TASK_ID"] == SMOKE_TASK and value["RUN_ID"] == SMOKE_RUN,
           "SMOKE_REQUIRES_CURRENT_RUN02")
    return dict(value)


def _stdin_credentials(stream):
    raw = stream.read(16385)
    p.need(type(raw) is bytes and 0 < len(raw) <= 16384, "SMOKE_STDIN_CREDENTIAL_BOUND")
    return _credential_values(json.loads(raw.decode("utf-8")))


class _MemoryCredentials:
    """Only the source read by the installed Authority; never a file or log."""
    def __init__(self, values):
        self.__text = json.dumps(_credential_values(values), ensure_ascii=True)

    def read_text(self, *, encoding):
        p.need(encoding == "utf-8", "SMOKE_CREDENTIAL_ENCODING")
        return self.__text

    def __repr__(self):
        return "<private in-memory credentials>"


def _native_authority(values):
    from owned_job_controller import Authority
    class MemoryAuthority(Authority):
        def __init__(self, credentials):
            # The original snapshot implementation performs every actual
            # SQLite/token/lease/fence/ACKed-slot check without modification.
            # Only its credential byte source differs; there is no path to
            # validate because these bytes arrived through private stdin/IPC.
            self.credentials = _MemoryCredentials(credentials)
    return MemoryAuthority(values)


def ref(path, value=None, *, sha="b" * 64, size=100):
    if value is not None:
        sha, size = p.digest(value), len(p.payload(value))
    return {"path": path, "bytes": size, "sha256": sha}


def sample():
    content = '{"locked":"content"}'
    job = {"schema": "ORDINARY_LEAN_JOB_CONTEXT_V2", "build_id": "B-PURE-133",
        "build_kind": "LAKE_MODULE", "validated_target": "FinitePGroups.Example",
        "command_origin": "MAIN_CANONICAL_BUILDER", "class": "B2",
        "content_key": "content-key", "source_fingerprint": "b" * 64,
        "task_id": "TASK-PURE", "run_id": "RUN-PURE", "worker_id": "WORKER-PURE",
        "lease_id": "LEASE-PURE", "source_request_id": "REQUEST-PURE",
        "source_request_sha256": "a" * 64, "provenance_status": "VALID",
        "command": ["lake", "build", "FinitePGroups.Example"],
        "content_fingerprint_sha256": hashlib.sha256(content.encode()).hexdigest()}
    owner = {k: job[k] for k in ("task_id", "run_id", "worker_id", "lease_id")}
    owner.update(fencing_generation=3, attempt_id="ATTEMPT-PURE", owner_role="CHILD_WORKER",
                 admission_transaction_id="TX-PURE", task_contract_sha256="d" * 64)
    lease = {k: owner[k] for k in ("task_id", "run_id", "worker_id", "lease_id",
                                  "attempt_id", "fencing_generation")}
    lease.update(state="ACTIVE", invalidated_at=None,
                 issued_at="2026-11-24T18:00:00+00:00", expires_at="2099-11-24T19:00:00+00:00")
    build = {k: v for k, v in job.items() if k not in {"schema", "command", "content_fingerprint_sha256"}}
    build.update(state="RUNNING", tokens=1, exit_code=None, content_fingerprint=content,
                 cmd=json.dumps(job["command"]), pid=1234)
    holder = "BUILD:" + job["build_id"] + ":B2"
    lock = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
        "holder": holder, "identity": {"dev": 123, "ino": 456, "size": len(holder),
            "mtime_ns": 1795540000000000001, "ctime_ns": 1795540000000000003}}
    inputs = [ref("config/coordinator.toml"), ref("FinitePGroups/Example.lean")]
    authority = {"owner": owner, "fence_record": {"fencing_generation": 3,
        "current_attempt_id": "ATTEMPT-PURE"}, "lease": lease, "build": build,
        "original_lock": lock, "inputs": inputs, "policy": inputs[0]}
    nonce = "c" * 32
    job_name = "Local\\FPG.production." + p.digest(job)[:16] + "." + nonce
    native_owner = {"production_ack_required": True, "kill_on_close": True,
        "breakaway_allowed": False, "controller_in_own_job": False, "handle_inherited": False,
        "job_name": job_name, "active_limit": 32, "limit_flags": 0x2308}
    identity = {"basis": "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE", "pid": 1001,
        "process_handle": 216, "thread_id": 1002, "creation_filetime_100ns": 134399926425873765,
        "image_path": r"C:\toolchain\lean.exe", "observed_at_utc": NOW,
        "is_process_in_this_job": True, "job_handle": 212}
    offer = {"schema": p.OFFER_SCHEMA, "nonce": nonce, "job": job, "owner": native_owner,
        "identity": identity, "original_job_handle": 212, "original_process_handle": 216,
        "inputs": inputs, "subject_sha256": "f" * 64,
        "launch_reference": ref("work/pure.launch.json")}
    job_offer = {"schema": p.JOB_OFFER_SCHEMA, "nonce": nonce, "job": job,
                 "owner": native_owner, "original_job_handle": 212}
    custody = {"schema": "OWNED_JOB_MAIN_CUSTODY_V1", "same_named_job_object": True,
               "test_scope": "PURE_NOT_NATIVE"}
    return job, authority, offer, job_offer, custody


class AuthorityAndAckTests(unittest.TestCase):
    def setUp(self):
        self.job, self.authority, self.offer, self.job_offer, self.custody = sample()

    def validate(self):
        return p.validate_current_authority(self.job, self.authority, now_utc=NOW)

    def envelope(self):
        value = p.make_ack(self.offer, self.custody, self.authority,
                           event_id=123, committed_at_utc=NOW)
        return {"ack": value, "reference": ref("work/pure.ack.json", value)}

    def test_exact_new_job_schema_keeps_provenance(self):
        self.validate()
        for key in ("schema", "provenance_status"):
            bad = deepcopy(self.job)
            del bad[key]
            with self.assertRaises(p.Refused):
                p.validate_job(bad)

    def test_official_initial_generation_zero_with_absent_fence(self):
        self.authority["owner"]["fencing_generation"] = 0
        self.authority["lease"]["fencing_generation"] = 0
        self.authority["fence_record"] = None
        self.validate()

    def test_missing_fence_does_not_accept_nonzero_generation(self):
        self.authority["fence_record"] = None
        with self.assertRaisesRegex(p.Refused, "ABSENT_FENCE"):
            self.validate()

    def test_real_fence_and_current_lease_must_agree(self):
        self.authority["fence_record"]["current_attempt_id"] = "ATTEMPT-NEW"
        with self.assertRaisesRegex(p.Refused, "FENCE_ATTEMPT"):
            self.validate()

    def test_expired_and_invalidated_lease_refuse(self):
        for field, value in (("expires_at", NOW), ("invalidated_at", NOW)):
            with self.subTest(field=field):
                authority = deepcopy(self.authority)
                authority["lease"][field] = value
                with self.assertRaises(p.Refused):
                    p.validate_current_authority(self.job, authority, now_utc=NOW)

    def test_ack_binds_full_offer_and_unchanged_original_lock(self):
        envelope = self.envelope()
        p.validate_ack(envelope, self.offer, self.custody, now_utc=NOW)
        self.offer["identity"]["creation_filetime_100ns"] += 1
        with self.assertRaisesRegex(p.Refused, "ACK_LAUNCH_BINDING"):
            p.validate_ack(envelope, self.offer, self.custody, now_utc=NOW)

    def test_ack_requires_actual_reference_bytes_and_event(self):
        for field, value in (("event_id", 0), ("event_id", True)):
            envelope = self.envelope()
            envelope["ack"][field] = value
            with self.assertRaisesRegex(p.Refused, "ACK_COMMIT"):
                p.validate_ack(envelope, self.offer, self.custody, now_utc=NOW)
        envelope = self.envelope()
        envelope["reference"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(p.Refused, "ACK_DURABLE_BYTES"):
            p.validate_ack(envelope, self.offer, self.custody, now_utc=NOW)

    def test_policy_must_be_one_of_exact_signed_inputs(self):
        self.authority["policy"] = ref("config/coordinator.toml", sha="a" * 64)
        with self.assertRaisesRegex(p.Refused, "CURRENT_POLICY_INPUT"):
            self.validate()

    def test_current_recheck_detects_new_original_lock_inode(self):
        runner = p.RunnerChannel()
        runner.job, runner.offer = self.job, self.offer
        envelope = self.envelope()
        changed = deepcopy(self.authority)
        changed["original_lock"]["identity"]["ino"] += 1
        with self.assertRaisesRegex(p.Refused, "CURRENT_AUTHORITY_CHANGED"):
            runner._verify_current_ack(envelope, lambda _e, _o: changed)


class FramingTests(unittest.TestCase):
    def test_split_frame_preserves_large_native_integer(self):
        value = {"creation": 134399926425873765, "mtime_ns": 1795540000000000003}
        raw = p.payload(value)
        frame = struct.pack("<I", len(raw)) + raw
        decoder = p.FrameDecoder()
        for byte in frame[:-1]:
            self.assertIsNone(decoder.feed(bytes([byte])))
        self.assertEqual(decoder.feed(frame[-1:]), value)

    def test_two_frames_are_not_lost(self):
        values = [{"one": 1}, {"two": 2}]
        wire = b"".join(struct.pack("<I", len(p.payload(v))) + p.payload(v) for v in values)
        decoder = p.FrameDecoder()
        self.assertEqual(decoder.feed(wire), values[0])
        self.assertEqual(decoder.feed(b""), values[1])

    def test_oversized_and_zero_frame_refuse_before_decode(self):
        for size in (0, p.MAX_FRAME + 1):
            with self.subTest(size=size), self.assertRaisesRegex(p.Refused, "FRAME_LENGTH_BOUND"):
                p.FrameDecoder().feed(struct.pack("<I", size))


class PrivateCredentialTests(unittest.TestCase):
    def values(self):
        return {"TASK_ID": SMOKE_TASK, "RUN_ID": SMOKE_RUN, "WORKER_ID": "WORKER-PURE",
                "LEASE_ID": "LEASE-PURE", "LEASE_TOKEN": "PURE_TEST_SECRET_NEVER_NATIVE"}

    def test_bounded_stdin_preserves_private_values_without_repr(self):
        import io
        values = self.values()
        parsed = _stdin_credentials(io.BytesIO(json.dumps(values).encode("utf-8")))
        source = _MemoryCredentials(parsed)
        self.assertEqual(json.loads(source.read_text(encoding="utf-8")), values)
        self.assertNotIn(values["LEASE_TOKEN"], repr(source))

    def test_old_run01_is_rejected_even_before_actual_db_check(self):
        values = self.values()
        values["RUN_ID"] = "R133-OWNED-PRODUCTION-WORKER-01"
        with self.assertRaisesRegex(p.Refused, "CURRENT_RUN02"):
            _credential_values(values)

    def test_oversized_or_extra_credentials_are_rejected(self):
        import io
        with self.assertRaisesRegex(p.Refused, "CREDENTIAL_BOUND"):
            _stdin_credentials(io.BytesIO(b"x" * 16385))
        values = self.values()
        values["LOG_TOKEN"] = True
        with self.assertRaisesRegex(p.Refused, "CREDENTIAL_FIELDS"):
            _credential_values(values)


class PureStateTests(unittest.TestCase):
    def setUp(self):
        self.job, self.authority, self.offer, self.job_offer, self.custody = sample()

    def test_no_leaf_offer_before_main_holds_original_job(self):
        runner = p.RunnerChannel()
        runner.phase = "PREPARING"
        backend = types.SimpleNamespace(production_go=False)
        with self.assertRaisesRegex(p.Refused, "SUSPENDED_LAUNCH_REQUIRED"):
            runner.offer_launch(backend, inputs=[], subject_sha256="f" * 64,
                                launch_reference=ref("work/launch.json"))

    def test_empty_custody_receipt_is_explicitly_not_go(self):
        runner = p.RunnerChannel()
        runner.phase, runner.job, runner.nonce = "WAITING_JOB_HELD", self.job, self.offer["nonce"]
        runner.job_name, runner.job_offer = self.offer["owner"]["job_name"], self.job_offer
        value = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1", "nonce": runner.nonce,
            "job_name": runner.job_name, "job_offer_sha256": p.digest(self.job_offer),
            "empty_custody_sha256": "e" * 64, "main_job_handle": 512, "go_authorized": False}
        runner.channel = types.SimpleNamespace(poll=lambda: {"kind": "JOB_HELD", "value": value})
        backend = types.SimpleNamespace(main_job_custody=None, stop_only_this_job=lambda _x: None)
        runner.await_job_held(backend)
        self.assertEqual(runner.phase, "JOB_HELD")
        self.assertIs(backend.main_job_custody["go_authorized"], False)
        with self.assertRaisesRegex(p.Refused, "RUNNER_GO_ORDER"):
            runner.resume(backend, None, None, None)

    def test_private_pipe_eof_before_ack_stops_exact_backend_and_no_go(self):
        runner = p.RunnerChannel()
        runner.phase = "WAITING_ACK"
        def eof():
            raise p.PeerClosed("test EOF")
        stopped = []
        runner.channel = types.SimpleNamespace(poll=eof)
        backend = types.SimpleNamespace(stop_only_this_job=stopped.append)
        with self.assertRaises(p.PeerClosed):
            runner.await_ack(backend, lambda *_: self.fail("no ACK callback on EOF"))
        self.assertEqual(stopped, [p.STOP_CODE])
        self.assertEqual(runner.phase, "WAITING_ACK")

    def test_private_pipe_eof_during_run_stops_exact_backend(self):
        runner = p.RunnerChannel()
        def eof():
            raise p.PeerClosed("test EOF")
        stopped = []
        runner.channel = types.SimpleNamespace(poll=eof)
        backend = types.SimpleNamespace(stop_only_this_job=stopped.append)
        with self.assertRaises(p.PeerClosed):
            runner.check_parent(backend)
        self.assertEqual(stopped, [p.STOP_CODE])

    def test_launch_cannot_reach_main_authorization_before_job_stage(self):
        main = p.MainChannel.__new__(p.MainChannel)
        main.proc, main.phase, main.peer_closed, main.keeper = object(), "WAITING_JOB", False, None
        closed = []
        main.channel = types.SimpleNamespace(
            poll=lambda: {"kind": "LAUNCH", "value": self.offer}, close=lambda: closed.append(True))
        with self.assertRaisesRegex(p.Refused, "EARLY_LAUNCH"):
            main.pump(lambda *_: self.fail("must not call authority before native custody"))
        self.assertEqual(closed, [True])

    def test_main_eof_stops_verified_job_even_with_live_supervisor(self):
        main = p.MainChannel.__new__(p.MainChannel)
        main.proc, main.phase, main.peer_closed = object(), "RUNNING", False
        stopped, closed = [], []
        def eof():
            raise p.PeerClosed("test EOF before supervisor exit")
        main.channel = types.SimpleNamespace(poll=eof, close=lambda: closed.append(True))
        main.keeper = types.SimpleNamespace(stop_only_this_job=stopped.append)
        result = main.pump(lambda *_: self.fail("EOF cannot authorize"))
        self.assertEqual(stopped, [p.STOP_CODE])
        self.assertEqual(closed, [True])
        self.assertEqual(result["value"], {"stop_issued": True})

    def test_failed_main_wait_persistence_does_not_close_leaf_or_ack(self):
        main = p.MainChannel.__new__(p.MainChannel)
        main.proc, main.phase, main.peer_closed = object(), "RUNNING", False
        main.custody = {"leaf": {"pid": 1001, "creation_filetime_100ns": 134399926425873765}}
        main.main_leaf_wait = main.main_leaf_wait_value = None
        wait = {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
            "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "pid": 1001,
            "creation_filetime_100ns": 134399926425873765,
            "actual_child_exit_code": 0, "returncode_kind": "ACTUAL_CHILD_EXIT"}
        sends, closes, stops = [], [], []
        main.channel = types.SimpleNamespace(
            poll=lambda: {"kind": "HEAD_WAITED", "value": {"wait": wait,
                            "reference": ref("work/wait.json", wait)}},
            close=lambda: None, send=lambda *args: sends.append(args))
        main.keeper = types.SimpleNamespace(leaf_verified=True, wait=lambda _ms: 0,
            close_leaf_after_durable_wait=lambda: closes.append(True), stop_only_this_job=stops.append)
        def fail_persistence(_value):
            raise OSError("simulated fsync failure")
        with self.assertRaisesRegex(OSError, "fsync failure"):
            main.pump(lambda *_: self.fail("must not authorize"), fail_persistence)
        self.assertFalse(sends)
        self.assertFalse(closes)
        self.assertEqual(stops, [p.STOP_CODE])


def _native_save(root, directory, name, value):
    """Use the installed immutable fsync/readback writer, not a mocked write."""
    from arch2_job_members import _new_json
    saved = _new_json(directory / name, value)
    # The installed writer's reference is project-relative and its payload
    # format is exactly the production protocol format.
    p.need(saved["sha256"] == p.digest(value)
           and saved["bytes"] == len(p.payload(value)), "SMOKE_WRITER_FORMAT")
    # The installed writer reports an absolute native path.  The wire
    # protocol deliberately accepts only project-relative references.
    path = (directory / name).resolve()
    p.need(path.is_relative_to(root.resolve()), "SMOKE_WRITER_ROOT")
    return {"path": path.relative_to(root.resolve()).as_posix(),
            "bytes": saved["bytes"], "sha256": saved["sha256"]}


def _native_receive(channel, kind, *, timeout=8):
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        message = channel.poll()
        if message is not None:
            p.need(message["kind"] == kind, "SMOKE_MESSAGE_ORDER:" + kind)
            return message["value"]
        time.sleep(0.005)
    raise p.Refused("OWNED_JOB_PROTOCOL:FIXED_NATIVE_SMOKE_HANDSHAKE_TIMEOUT")


def _native_smoke_runner(directory, job):
    """Only a fixed Python no-op; never authorizes a production ACK or build."""
    import os
    from pathlib import Path
    import sys
    import time
    from owned_job_controller import ROOT
    from owned_job_production_backend import ProductionNamedJob
    import build_resources as resource

    channel = p.RunnerChannel.from_environment(job)
    credentials = _credential_values(_native_receive(channel.channel, "SMOKE_CREDENTIALS"))
    authority = _native_authority(credentials)
    granted = authority.snapshot()
    directory = authority.assert_path(Path(directory).resolve(), granted)
    p.need(granted["task_id"] == SMOKE_TASK and granted["run_id"] == SMOKE_RUN,
           "SMOKE_EXACT_ENGINEERING_TASK")
    p.need(all(job[key] == granted[key] for key in ("task_id", "run_id", "worker_id", "lease_id")),
           "SMOKE_PRIVATE_CREDENTIAL_JOB_BINDING")
    native = ProductionNamedJob()
    streams = []
    completed = False
    try:
        streams = [open(os.devnull, "rb"), (directory / "leaf.stdout").open("xb"),
                   (directory / "leaf.stderr").open("xb")]
        budget = resource.load_budget(ROOT)
        native.prepare_production(streams, budget, channel.job_name)
        channel.offer_job(native)
        channel.await_job_held(native)
        # This is explicitly an isolated native fixture. It uses the real
        # production setup/custody primitives but has no BUILD_GRANTED row,
        # Main production ACK, mathematical qualification or production GO.
        command = [str(Path(sys.executable).resolve()), "-B", "-c", "pass"]
        env = dict(os.environ, LEAN_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1")
        env.pop(p.ENVIRONMENT_KEY, None)
        identity = native.launch_production_suspended(command, env, ROOT)
        launch = {"schema": "ISOLATED_PRODUCTION_NATIVE_HANDLE_SMOKE_LAUNCH_V1",
            "purpose": "FIXED_PYTHON_NOOP_ONLY", "production_ack": False,
            "command": command, "identity": identity, "owner": native.production_owner}
        launch_ref = _native_save(ROOT, directory, "runner.launch.json", launch)
        inputs = [ref("config/coordinator.toml", sha=hashlib.sha256(
            (ROOT / "config/coordinator.toml").read_bytes()).hexdigest(),
            size=(ROOT / "config/coordinator.toml").stat().st_size)]
        channel.offer_launch(native, inputs=inputs, subject_sha256=p.digest(launch),
                             launch_reference=launch_ref)
        permit = _native_receive(channel.channel, "SMOKE_NATIVE_RESUME")
        p.need(permit == {"purpose": "FIXED_PYTHON_NOOP_ONLY", "production_ack": False,
                          "offer_sha256": p.digest(channel.offer)}, "SMOKE_ONLY_RESUME_BINDING")
        authority.snapshot(granted)
        p.need(channel.channel.poll() is None, "SMOKE_PARENT_CHANGED_BEFORE_RESUME")
        previous = int(native.k.ResumeThread(native.pi.hThread))
        p.need(previous == 1, "SMOKE_NATIVE_RESUME_COUNT")
        deadline = time.monotonic() + 5
        actual = None
        while time.monotonic() < deadline:
            actual = native.wait(20)
            if actual is not None:
                break
            p.need(channel.channel.poll() is None, "SMOKE_PARENT_LOST_DURING_NOOP")
        p.need(actual == 0, "SMOKE_ACTUAL_NOOP_WAIT")
        wait = native.wait_receipt()
        wait_ref = _native_save(ROOT, directory, "runner.wait.json", wait)
        closes = native.close_heads()
        p.need(all(x.get("returned") is True for x in closes), "SMOKE_RUNNER_HEAD_CLOSE")
        before = native.state()
        channel.channel.send("SMOKE_HEAD_WAITED", {"wait": wait, "reference": wait_ref,
            "runner_heads_closed": closes, "state_with_main_duplicate_still_held": before})
        main_closed = _native_receive(channel.channel, "SMOKE_MAIN_HEAD_CLOSED")
        p.need(main_closed["actual_child_exit_code"] == actual, "SMOKE_INDEPENDENT_WAIT_DISAGREES")
        final = native.state()
        deadline = time.monotonic() + 2
        while not final["empty"] and time.monotonic() < deadline:
            time.sleep(0.01)
            final = native.state()
        p.need(final["empty"], "SMOKE_ORIGINAL_JOB_NOT_EMPTY_AFTER_BOTH_HEAD_CLOSES")
        for stream in streams[1:]:
            stream.flush()
            os.fsync(stream.fileno())
        terminal = {"schema": "ISOLATED_PRODUCTION_NATIVE_HANDLE_SMOKE_TERMINAL_V1",
            "purpose": "FIXED_PYTHON_NOOP_ONLY", "production_ack": False,
            "mathematical_pass": False, "production_release_authorized": False,
            "actual_child_exit_code": actual, "original_wait": wait_ref,
            "state_with_main_duplicate_still_held": before,
            "state_after_main_duplicate_closed": final, "main_close": main_closed}
        terminal_ref = _native_save(ROOT, directory, "runner.terminal.json", terminal)
        channel.channel.send("SMOKE_TERMINAL", terminal_ref)
        completed = True
        return 0
    finally:
        if not completed and native.job:
            try:
                native.stop_only_this_job(p.STOP_CODE)
                if native.process_handle():
                    native.wait(5000)
            finally:
                native.close_heads()
        if native.job:
            native.close_after_zero()
        for stream in streams:
            stream.close()
        channel.close()


def native_handle_smoke(credentials, directory, *, outer_slot_token=None):
    """Run only by Main in this admitted engineering scope, on real Windows.

    With outer_slot_token, the caller already owns the actual canonical lock
    and retains release responsibility. Without it, this foreground fixture
    acquires/releases its own exact native slot. It launches one supervisor
    and one fixed Python no-op, waits both, and never runs Lean/Lake.
    """
    import os
    from pathlib import Path
    import subprocess
    import sys
    import time
    from owned_job_controller import Authority, ROOT, file_ref
    import build_resources as resource
    import lean_resource_lock as locks

    p.need(os.name == "nt", "SMOKE_REAL_WINDOWS_ONLY")
    if type(credentials) is dict:
        values = _credential_values(credentials)
        authority = _native_authority(values)
    else:
        # Compatibility for an already existing protected credential file.
        # It is not created here or passed onward to the child command line.
        authority = Authority(Path(credentials))
        values = _credential_values(json.loads(authority.credentials.read_text(encoding="utf-8")))
    granted = authority.snapshot()
    p.need(granted["task_id"] == SMOKE_TASK and granted["run_id"] == SMOKE_RUN,
           "SMOKE_EXACT_ENGINEERING_TASK")
    directory = authority.assert_path(Path(directory).resolve(), granted)
    relative = directory.relative_to(ROOT).as_posix()
    p.need(relative.startswith("work/session/R13-20261125/owned-job-production/native-"),
           "SMOKE_EXACT_EVIDENCE_SCOPE")
    directory.mkdir(exist_ok=False)
    lock_path = ROOT / "tools/coordinator/.lean_resource.lock"
    token = (locks.acquire(lock_path, str(os.getpid()) + ":VERIFY")
             if outer_slot_token is None else outer_slot_token)
    p.need(token is not None, "SMOKE_CANONICAL_NATIVE_SLOT_BUSY")
    with lock_path.open("rb") as held:
        p.need(locks._identity(held.fileno()) == token["identity"]
               and held.read(4097) == token["holder"].encode("utf-8"),
               "SMOKE_ORIGINAL_CANONICAL_SLOT_IDENTITY")
    job = sample()[0]
    job.update({key: granted[key] for key in ("task_id", "run_id", "worker_id", "lease_id")})
    job["build_id"] = "B-ISOLATED-NATIVE-SMOKE-" + directory.name
    # The fixture context is never written to builds or offered to an ACK
    # producer. This context only exercises private pipe/job hash binding.
    channel = p.MainChannel(job)
    proc = None
    streams = []
    record = {"schema": "ISOLATED_PRODUCTION_NATIVE_HANDLE_SMOKE_V1",
        "purpose": "FIXED_PYTHON_NOOP_ONLY", "production_ack": False,
        "mathematical_pass": False, "production_release_authorized": False,
        "authority": granted, "slot_holder": token["holder"],
        "slot_identity": deepcopy(token["identity"]), "pass": False, "errors": [],
        "closure_verified": False, "slot_released": False,
        "inputs": [file_ref(ROOT / path) for path in (
            "tools/coordinator/owned_job_controller.py", "tools/coordinator/arch2_job_members.py",
            "tools/coordinator/owned_job_production_backend.py",
            "tools/coordinator/owned_job_production_protocol.py",
            "tools/coordinator/test_owned_job_production_protocol.py",
            "tools/coordinator/build_resources.py", "config/coordinator.toml")]}
    result_ref = None
    try:
        streams = [(directory / "supervisor.stdout").open("xb"),
                   (directory / "supervisor.stderr").open("xb")]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", LEAN_NUM_THREADS="1")
        env.pop(p.ENVIRONMENT_KEY, None)
        options = {**resource.hidden_process_options(), "cwd": str(ROOT), "shell": False,
            "stdin": subprocess.DEVNULL, "stdout": streams[0], "stderr": streams[1]}
        channel.configure_popen(options, env)
        command = [str(Path(sys.executable).resolve()), "-B", str(Path(__file__).resolve()),
            "--native-smoke-runner", str(directory),
            json.dumps(job, ensure_ascii=True)]
        proc = subprocess.Popen(command, **options)
        channel.after_spawn(proc)
        channel.channel.send("SMOKE_CREDENTIALS", values)
        def never_production_ack(*_args):
            raise AssertionError("This isolated fixture must never request a production ACK")
        deadline = time.monotonic() + 8
        while channel.phase == "WAITING_JOB" and time.monotonic() < deadline:
            channel.pump(never_production_ack)
            time.sleep(0.005)
        p.need(channel.phase == "JOB_HELD", "SMOKE_MAIN_EMPTY_JOB_CUSTODY")
        offer = _native_receive(channel.channel, "LAUNCH")
        p.validate_offer(offer)
        p.need(offer["job"] == job and offer["nonce"] == channel.nonce,
               "SMOKE_LAUNCH_PRIVATE_BINDING")
        channel.offer = offer
        channel.custody = channel.keeper.attach_leaf(proc, offer)
        record["native_custody"] = _native_save(ROOT, directory, "main.custody.json", channel.custody)
        authority.snapshot(granted)
        channel.channel.send("SMOKE_NATIVE_RESUME", {"purpose": "FIXED_PYTHON_NOOP_ONLY",
            "production_ack": False, "offer_sha256": p.digest(offer)})
        waited = _native_receive(channel.channel, "SMOKE_HEAD_WAITED")
        p.need(waited["wait"]["actual_child_exit_code"] == 0, "SMOKE_RUNNER_NATIVE_WAIT")
        actual = channel.keeper.wait(5000)
        p.need(actual == 0, "SMOKE_MAIN_DUPLICATE_NATIVE_WAIT")
        value = {"schema": "ISOLATED_SMOKE_MAIN_DUPLICATE_WAIT_V1",
            "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
            "pid": channel.custody["leaf"]["pid"],
            "creation_filetime_100ns": channel.custody["leaf"]["creation_filetime_100ns"],
            "actual_child_exit_code": actual, "production_ack": False}
        main_wait = _native_save(ROOT, directory, "main.leaf.wait.json", value)
        before_close = channel.keeper.state()
        channel.keeper.close_leaf_after_durable_wait()
        after_close = channel.keeper.state()
        channel.channel.send("SMOKE_MAIN_HEAD_CLOSED", {"actual_child_exit_code": actual,
            "main_wait": main_wait, "original_job_still_held": True})
        terminal_ref = _native_receive(channel.channel, "SMOKE_TERMINAL")
        p.reference(terminal_ref)
        terminal_raw = (ROOT / terminal_ref["path"]).read_bytes()
        p.need(hashlib.sha256(terminal_raw).hexdigest() == terminal_ref["sha256"],
               "SMOKE_TERMINAL_BYTES")
        record.update(runner_wait=waited, main_leaf_wait=main_wait,
            main_state_before_duplicate_leaf_close=before_close,
            main_state_after_duplicate_leaf_close=after_close,
            runner_terminal=terminal_ref,
            main_duplicate_obstructed_empty_query=not waited["state_with_main_duplicate_still_held"]["empty"])
        actual_supervisor = proc.wait(timeout=8)
        p.need(actual_supervisor == 0, "SMOKE_ACTUAL_SUPERVISOR_WAIT")
        record["pass"] = True
    except BaseException as exc:
        record["errors"].append({"type": type(exc).__name__, "message": str(exc)})
    finally:
        try:
            if channel.channel is not None:
                channel.channel.close()
            if channel.keeper is not None and not channel.keeper.state()["empty"]:
                channel.keeper.stop_only_this_job(p.STOP_CODE)
            if proc is not None:
                try:
                    actual_supervisor = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    # This is only this fixture's original Popen supervisor,
                    # never a reopened PID or a process outside the fixture.
                    record["supervisor_forced_stop"] = True
                    proc.kill()
                    actual_supervisor = proc.wait(timeout=5)
                record["supervisor_wait"] = {"basis": "ORIGINAL_POPEN_WAIT",
                    "pid": proc.pid, "actual_supervisor_exit_code": actual_supervisor}
            if channel.keeper is not None:
                if channel.keeper.leaf:
                    actual = channel.keeper.wait(1000)
                    if actual is not None:
                        cleanup_wait = {"schema": "ISOLATED_SMOKE_CLEANUP_WAIT_V1",
                            "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
                            "actual_child_exit_code": actual}
                        _native_save(ROOT, directory, "main.cleanup.wait.json", cleanup_wait)
                        channel.keeper.close_leaf_after_durable_wait()
                record["final_main_job_state"] = channel.keeper.state()
                record["closure_verified"] = bool(
                    record.get("supervisor_wait") and record["final_main_job_state"]["empty"])
            elif proc is None:
                record["closure_verified"] = True
            record["inputs_after"] = [file_ref(ROOT / value["path"]) for value in record["inputs"]]
            p.need(record["inputs_after"] == record["inputs"], "SMOKE_INPUTS_CHANGED")
            for stream in streams:
                stream.flush()
                os.fsync(stream.fileno())
            closure_ref = _native_save(ROOT, directory, "main.closure.json", record)
            if record["closure_verified"] and outer_slot_token is None:
                p.need(locks.release(lock_path, token), "SMOKE_ORIGINAL_SLOT_RELEASE")
                record["slot_released"] = True
            record["closure_reference"] = closure_ref
            record["pass"] = bool(record["pass"] and record["closure_verified"] and not record["errors"])
            result_ref = _native_save(ROOT, directory, "result.json", record)
        finally:
            channel.close()
            for stream in streams:
                stream.close()
    return {"pass": record["pass"], "reference": result_ref,
            "closure_verified": record["closure_verified"],
            "slot_released": record["slot_released"],
            "main_duplicate_obstructed_empty_query": record.get("main_duplicate_obstructed_empty_query"),
            "production_ack": False, "mathematical_pass": False}


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 4 and sys.argv[1] == "--native-smoke-runner":
        raise SystemExit(_native_smoke_runner(sys.argv[2], json.loads(sys.argv[3])))
    if len(sys.argv) == 3 and sys.argv[1] == "--native-handle-smoke-stdin":
        result = native_handle_smoke(_stdin_credentials(sys.stdin.buffer), sys.argv[2])
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        raise SystemExit(0 if result["pass"] else 1)
    if len(sys.argv) == 4 and sys.argv[1] == "--native-handle-smoke":
        result = native_handle_smoke(sys.argv[2], sys.argv[3])
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        raise SystemExit(0 if result["pass"] else 1)
    unittest.main()
