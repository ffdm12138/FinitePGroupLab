"""Private synchronous Main/runner protocol for the production owned Job.

This is not a durable transport or an admission API. Main supplies its actual
existing-ledger transaction callback; the runner supplies a read-only current
authority/ACK recheck. No environment marker, PID, name or JSON assertion alone
can grant GO. Win32 custody is obtained before Main invokes that callback.
Imports are side-effect free so pure protocol tests do not open native handles.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time
import uuid

import owned_job_fault_contract as faults
import owned_job_production_backend as owned_backend


SCHEMA = "OWNED_JOB_PRODUCTION_PROTOCOL_V1"
OFFER_SCHEMA = "OWNED_JOB_SUSPENDED_LAUNCH_OFFER_V1"
JOB_OFFER_SCHEMA = "OWNED_JOB_EMPTY_JOB_OFFER_V1"
ACK_SCHEMA = "OWNED_JOB_MAIN_PRODUCTION_ACK_V1"
ENVIRONMENT_KEY = "FPG_OWNED_JOB_PRIVATE_CHANNEL_V1"
MAX_FRAME = 65536
STOP_CODE = 0xE0013301
OWNER_FIELDS = frozenset({"task_id", "run_id", "fencing_generation", "attempt_id",
    "task_contract_sha256", "admission_transaction_id", "owner_role", "worker_id", "lease_id"})
JOB_FIELDS = frozenset({"schema", "build_id", "build_kind", "validated_target",
    "command_origin", "class", "content_key", "source_fingerprint", "task_id",
    "run_id", "worker_id", "lease_id", "source_request_id", "source_request_sha256",
    "provenance_status", "command", "content_fingerprint_sha256"})


class Refused(RuntimeError):
    pass


class PeerClosed(Refused):
    pass


def need(ok, reason):
    if not ok:
        raise Refused("OWNED_JOB_PROTOCOL:" + reason)


def utc():
    return datetime.now(timezone.utc).isoformat()


def payload(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def digest(value):
    return hashlib.sha256(payload(value)).hexdigest()


def instant(value):
    need(type(value) is str, "TIME_STRING")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(result.utcoffset() is not None, "TIME_ZONE")
    return result.astimezone(timezone.utc)


def reference(value):
    need(type(value) is dict and set(value) == {"path", "bytes", "sha256"},
         "REFERENCE_FIELDS")
    path = value["path"]
    need(type(path) is str and path and "\\" not in path and ":" not in path
         and not path.startswith("/") and all(x not in {"", ".", ".."}
                                                for x in path.split("/")),
         "REFERENCE_RELATIVE_PATH")
    need(type(value["bytes"]) is int and value["bytes"] >= 0
         and type(value["sha256"]) is str
         and re.fullmatch("[0-9a-f]{64}", value["sha256"]), "REFERENCE_VALUE")
    return value


def reference_vector(values):
    need(type(values) is list and values, "INPUTS_REQUIRED")
    for value in values:
        reference(value)
    need(len({value["path"] for value in values}) == len(values), "DUPLICATE_INPUT")


def validate_job(job):
    need(type(job) is dict and set(job) == JOB_FIELDS
         and job["schema"] == "ORDINARY_LEAN_JOB_CONTEXT_V2", "JOB_CONTEXT_FIELDS")
    need((job["class"], job["build_kind"]) in {
        ("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE"), ("B2", "LEAN_FRESH_ARTIFACT")}
         and job["command_origin"] == "MAIN_CANONICAL_BUILDER", "JOB_PROVENANCE")
    need(all(type(job[key]) is str and job[key] for key in JOB_FIELDS - {"command"}),
         "JOB_STRING_FIELDS")
    need(type(job["command"]) is list and job["command"]
         and all(type(x) is str and x and "\0" not in x for x in job["command"]),
         "JOB_ARGV")
    need(re.fullmatch("[A-Za-z0-9._-]+", job["build_id"]), "BUILD_ID")
    for key in ("source_fingerprint", "source_request_sha256", "content_fingerprint_sha256"):
        need(re.fullmatch("[0-9a-f]{64}", job[key]), "JOB_DIGEST:" + key)


def validate_current_authority(job, authority, *, now_utc=None):
    """Validate an actually observed Main snapshot, including legal gen-zero.

    Origin is guaranteed by the calling Main transaction/current runner reader,
    not this pure function. In particular, callers must call the installed
    frontier_authority.current_owner_binding and retain the actual fence row
    (or None). They must not manufacture that row for this validator.
    """
    validate_job(job)
    need(type(authority) is dict and set(authority) == {
        "owner", "fence_record", "lease", "build", "original_lock", "inputs", "policy"},
        "AUTHORITY_FIELDS")
    owner = authority["owner"]
    need(type(owner) is dict and set(owner) == OWNER_FIELDS
         and owner["owner_role"] == "CHILD_WORKER"
         and type(owner["fencing_generation"]) is int
         and owner["fencing_generation"] >= 0, "OFFICIAL_OWNER_FIELDS")
    need(all(type(owner[k]) is str and owner[k] for k in
         OWNER_FIELDS - {"fencing_generation", "admission_transaction_id"}),
         "OFFICIAL_OWNER_VALUES")
    need(all(owner[k] == job[k] for k in ("task_id", "run_id", "worker_id", "lease_id")),
         "CURRENT_OWNER_JOB")
    need(re.fullmatch("[0-9a-f]{64}", owner["task_contract_sha256"]), "TASK_CONTRACT_DIGEST")
    fence = authority["fence_record"]
    if fence is None:
        need(owner["fencing_generation"] == 0, "ABSENT_FENCE_NONZERO_GENERATION")
    else:
        need(type(fence) is dict and set(fence) == {"fencing_generation", "current_attempt_id"}
             and type(fence["fencing_generation"]) is int
             and fence["fencing_generation"] == owner["fencing_generation"], "CURRENT_FENCE")
        need(fence["current_attempt_id"] == owner["attempt_id"]
             or (owner["fencing_generation"] == 0 and fence["current_attempt_id"] == ""),
             "CURRENT_FENCE_ATTEMPT")
    lease = authority["lease"]
    need(type(lease) is dict and all(lease.get(k) == owner[k] for k in
        ("task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation"))
         and lease.get("state") == "ACTIVE" and not lease.get("invalidated_at"),
         "CURRENT_LIVE_LEASE")
    now = instant(now_utc or utc())
    need(instant(lease["issued_at"]) <= now < instant(lease["expires_at"]), "LEASE_TIME")
    build = authority["build"]
    need(type(build) is dict and build.get("state") == "RUNNING"
         and type(build.get("tokens")) is int and build["tokens"] == 1
         and build.get("exit_code") is None, "BUILD_NOT_RUNNING_GRANTED")
    fields = JOB_FIELDS - {"schema", "command", "content_fingerprint_sha256"}
    need(all(build.get(k) == job[k] for k in fields), "BUILD_BINDING_CHANGED")
    need(type(build.get("content_fingerprint")) is str
         and hashlib.sha256(build["content_fingerprint"].encode("utf-8")).hexdigest()
             == job["content_fingerprint_sha256"]
         and json.loads(build["cmd"]) == job["command"], "BUILD_COMMAND_OR_FINGERPRINT")
    lock = authority["original_lock"]
    need(type(lock) is dict and set(lock) == {"schema", "evidence_kind", "holder", "identity"}
         and lock["schema"] == "LEAN_RESOURCE_LOCK_RECEIPT_V1"
         and lock["evidence_kind"] == "ACQUIRED_HANDLE"
         and lock["holder"] == "BUILD:" + job["build_id"] + ":" + job["class"],
         "ORIGINAL_ACQUIRED_LOCK")
    ident = lock["identity"]
    need(type(ident) is dict and set(ident) == {"dev", "ino", "size", "mtime_ns", "ctime_ns"}
         and all(type(v) is int and v >= 0 for v in ident.values())
         and ident["dev"] > 0 and ident["ino"] > 0
         and ident["size"] == len(lock["holder"].encode("utf-8")), "ORIGINAL_LOCK_IDENTITY")
    reference_vector(authority["inputs"])
    reference(authority["policy"])
    need(authority["policy"]["path"] == "config/coordinator.toml"
         and authority["policy"] in authority["inputs"], "CURRENT_POLICY_INPUT")
    return authority


def make_ack(offer, custody, authority, *, event_id, committed_at_utc):
    """Build the payload Main persists only after its official ACK COMMIT."""
    validate_offer(offer)
    validate_current_authority(offer["job"], authority, now_utc=committed_at_utc)
    need(type(event_id) is int and event_id > 0, "OFFICIAL_ACK_EVENT_ID")
    need(authority["inputs"] == offer["inputs"], "ACK_INPUTS_CHANGED")
    need(type(custody) is dict and custody.get("schema") == "OWNED_JOB_MAIN_CUSTODY_V1"
         and custody.get("same_named_job_object") is True, "MAIN_NATIVE_CUSTODY")
    return {"schema": ACK_SCHEMA, "nonce": offer["nonce"],
            "job": offer["job"], "offer_sha256": digest(offer),
            "custody_sha256": digest(custody), "authority": authority,
            "event_id": event_id, "committed_at_utc": committed_at_utc}


def validate_job_offer(offer):
    need(type(offer) is dict and set(offer) == {"schema", "nonce", "job", "owner",
        "original_job_handle"} and offer["schema"] == JOB_OFFER_SCHEMA,
        "EMPTY_JOB_OFFER_FIELDS")
    validate_job(offer["job"])
    need(type(offer["nonce"]) is str and re.fullmatch("[0-9a-f]{32}", offer["nonce"])
         and type(offer["original_job_handle"]) is int and offer["original_job_handle"] > 0,
         "EMPTY_JOB_OFFER_VALUES")
    owner = offer["owner"]
    need(type(owner) is dict and owner.get("production_ack_required") is True
         and owner.get("kill_on_close") is True and owner.get("breakaway_allowed") is False
         and owner.get("controller_in_own_job") is False and owner.get("handle_inherited") is False
         and owner.get("job_name") == "Local\\FPG.production." + digest(offer["job"])[:16]
             + "." + offer["nonce"], "EMPTY_JOB_OWNER")


def validate_offer(offer):
    need(type(offer) is dict and set(offer) == {"schema", "nonce", "job", "owner",
        "identity", "original_job_handle", "original_process_handle", "inputs",
        "subject_sha256", "launch_reference"}, "OFFER_FIELDS")
    need(offer["schema"] == OFFER_SCHEMA and type(offer["nonce"]) is str
         and re.fullmatch("[0-9a-f]{32}", offer["nonce"]), "OFFER_SCHEMA_NONCE")
    validate_job(offer["job"])
    reference_vector(offer["inputs"])
    reference(offer["launch_reference"])
    need(type(offer["subject_sha256"]) is str
         and re.fullmatch("[0-9a-f]{64}", offer["subject_sha256"]), "OFFER_SUBJECT")
    need(type(offer["owner"]) is dict and offer["owner"]["production_ack_required"] is True
         and offer["owner"]["kill_on_close"] is True
         and offer["owner"]["breakaway_allowed"] is False
         and offer["owner"]["controller_in_own_job"] is False
         and offer["owner"]["handle_inherited"] is False
         and offer["owner"]["job_name"].startswith("Local\\FPG."), "OFFER_JOB_OWNER")
    identity = offer["identity"]
    need(type(identity) is dict and identity["is_process_in_this_job"] is True,
         "OFFER_ATOMIC_MEMBERSHIP")
    for key in ("pid", "process_handle", "thread_id", "creation_filetime_100ns", "job_handle"):
        need(type(identity[key]) is int and identity[key] > 0, "OFFER_IDENTITY:" + key)
    need(identity["job_handle"] == offer["original_job_handle"]
         and identity["process_handle"] == offer["original_process_handle"],
         "OFFER_ORIGINAL_HANDLE_BINDING")


def validate_ack(envelope, offer, custody=None, *, now_utc=None):
    need(type(envelope) is dict and set(envelope) == {"ack", "reference"}, "ACK_ENVELOPE")
    ack = envelope["ack"]
    need(type(ack) is dict and set(ack) == {"schema", "nonce", "job", "offer_sha256",
        "custody_sha256", "authority", "event_id", "committed_at_utc"}, "ACK_FIELDS")
    need(ack["schema"] == ACK_SCHEMA and ack["nonce"] == offer["nonce"]
         and ack["job"] == offer["job"] and ack["offer_sha256"] == digest(offer),
         "ACK_LAUNCH_BINDING")
    need(type(ack["custody_sha256"]) is str
         and re.fullmatch("[0-9a-f]{64}", ack["custody_sha256"])
         and (custody is None or ack["custody_sha256"] == digest(custody)),
         "ACK_CUSTODY_BINDING")
    need(type(ack["event_id"]) is int and ack["event_id"] > 0
         and instant(ack["committed_at_utc"]) <= instant(now_utc or utc()), "ACK_COMMIT")
    reference(envelope["reference"])
    need(envelope["reference"]["sha256"] == digest(ack)
         and envelope["reference"]["bytes"] == len(payload(ack)), "ACK_DURABLE_BYTES")
    validate_current_authority(offer["job"], ack["authority"], now_utc=now_utc)
    need(ack["authority"]["inputs"] == offer["inputs"], "ACK_INPUTS")
    return ack


class FrameDecoder:
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        need(type(data) is bytes, "FRAME_BYTES")
        self.buffer.extend(data)
        need(len(self.buffer) <= MAX_FRAME + 4, "FRAME_BUFFER_BOUND")
        if len(self.buffer) < 4:
            return None
        length = struct.unpack("<I", self.buffer[:4])[0]
        need(0 < length <= MAX_FRAME, "FRAME_LENGTH_BOUND")
        if len(self.buffer) < length + 4:
            return None
        raw = bytes(self.buffer[4:4 + length])
        del self.buffer[:4 + length]
        value = json.loads(raw.decode("utf-8"))
        need(type(value) is dict, "FRAME_OBJECT")
        return value


class _PipeNative:
    def __init__(self):
        need(os.name == "nt", "WINDOWS_PRIVATE_PIPE_REQUIRED")
        import ctypes as c
        from ctypes import wintypes as w
        self.c, self.w = c, w
        self.k = c.WinDLL("kernel32", use_last_error=True)
        class SA(c.Structure):
            _fields_ = [("size", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]
        self.SA = SA
        signatures = {
            "CreatePipe": ([c.POINTER(w.HANDLE), c.POINTER(w.HANDLE), c.POINTER(SA), w.DWORD], w.BOOL),
            "SetHandleInformation": ([w.HANDLE, w.DWORD, w.DWORD], w.BOOL),
            "CloseHandle": ([w.HANDLE], w.BOOL),
            "PeekNamedPipe": ([w.HANDLE, c.c_void_p, w.DWORD, c.c_void_p, c.POINTER(w.DWORD), c.c_void_p], w.BOOL),
            "ReadFile": ([w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p], w.BOOL),
            "WriteFile": ([w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p], w.BOOL),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(self.k, name)
            fn.argtypes, fn.restype = args, result

    def ok(self, result, reason):
        if not result:
            error = self.c.get_last_error()
            if error in {109, 232}:
                raise PeerClosed("OWNED_JOB_PROTOCOL:PRIVATE_PIPE_EOF")
            raise OSError(error, reason)

    def pipe(self):
        r, w = self.w.HANDLE(), self.w.HANDLE()
        sa = self.SA(self.c.sizeof(self.SA), None, True)
        self.ok(self.k.CreatePipe(self.c.byref(r), self.c.byref(w), self.c.byref(sa),
                                 MAX_FRAME + 4), "CreatePrivatePipe")
        return int(r.value), int(w.value)

    def noninheritable(self, handle):
        self.ok(self.k.SetHandleInformation(handle, 1, 0), "PrivatePipeNoninheritable")

    def close(self, handle):
        self.ok(self.k.CloseHandle(handle), "ClosePrivatePipe")


class _Channel:
    def __init__(self, native, read_handle, write_handle, nonce, job):
        self.native, self.read_handle, self.write_handle = native, read_handle, write_handle
        self.nonce, self.job = nonce, job
        self.decoder = FrameDecoder()
        self.closed = False
        self.native.noninheritable(read_handle)
        self.native.noninheritable(write_handle)

    def send(self, kind, value):
        raw = payload({"schema": SCHEMA, "nonce": self.nonce,
                       "job_sha256": digest(self.job), "kind": kind, "value": value})
        need(0 < len(raw) <= MAX_FRAME, "SEND_FRAME_BOUND")
        raw = struct.pack("<I", len(raw)) + raw
        buffer = self.native.c.create_string_buffer(raw)
        offset = 0
        while offset < len(raw):
            count = self.native.w.DWORD()
            self.native.ok(self.native.k.WriteFile(self.write_handle,
                self.native.c.byref(buffer, offset), len(raw) - offset,
                self.native.c.byref(count), None), "WritePrivatePipe")
            need(count.value > 0, "PRIVATE_PIPE_ZERO_WRITE")
            offset += count.value

    def poll(self):
        need(not self.closed, "CHANNEL_CLOSED")
        value = self.decoder.feed(b"")
        if value is None:
            available = self.native.w.DWORD()
            self.native.ok(self.native.k.PeekNamedPipe(self.read_handle, None, 0, None,
                self.native.c.byref(available), None), "PeekPrivatePipe")
            if not available.value:
                return None
            size = min(available.value, MAX_FRAME + 4 - len(self.decoder.buffer))
            need(size > 0, "PRIVATE_PIPE_OVERFLOW")
            buffer = self.native.c.create_string_buffer(size)
            count = self.native.w.DWORD()
            self.native.ok(self.native.k.ReadFile(self.read_handle, buffer, size,
                self.native.c.byref(count), None), "ReadPrivatePipe")
            need(count.value > 0, "PRIVATE_PIPE_ZERO_READ")
            value = self.decoder.feed(buffer.raw[:count.value])
        if value is None:
            return None
        need(set(value) == {"schema", "nonce", "job_sha256", "kind", "value"}
             and value["schema"] == SCHEMA and value["nonce"] == self.nonce
             and value["job_sha256"] == digest(self.job), "PRIVATE_PIPE_BINDING")
        return value

    def close_write(self):
        if self.write_handle:
            handle, self.write_handle = self.write_handle, 0
            self.native.close(handle)

    def close(self):
        if self.closed:
            return
        self.closed = True
        first = None
        for field in ("read_handle", "write_handle"):
            handle = getattr(self, field)
            setattr(self, field, 0)
            if handle:
                try:
                    self.native.close(handle)
                except BaseException as exc:
                    first = first or exc
        if first:
            raise first


class MainChannel:
    def __init__(self, job, *, engineering=None):
        validate_job(job)
        self.job = job
        self.engineering = engineering
        self.main_witness = None
        self.main_witness_descriptor = None
        if engineering is not None:
            faults.validate(engineering["value"], job=job)
        self.nonce = uuid.uuid4().hex
        self.job_name = "Local\\FPG.production." + digest(job)[:16] + "." + self.nonce
        self.native = _PipeNative()
        self.child_read = self.child_write = 0
        self.channel = None
        self.proc = self.keeper = None
        self.job_offer = self.job_held = None
        self.offer = self.ack = self.go = self.terminal = None
        self.phase = "NEW"
        self.peer_closed = False
        self.custody = None
        self.main_leaf_wait = self.main_leaf_wait_value = None

    def configure_popen(self, options, environment):
        need(self.phase == "NEW", "MAIN_CHANNEL_REUSED")
        need(ENVIRONMENT_KEY not in environment, "PREEXISTING_PRIVATE_CHANNEL")
        parent_read = parent_write = 0
        try:
            self.child_read, parent_write = self.native.pipe()
            parent_read, self.child_write = self.native.pipe()
            self.channel = _Channel(self.native, parent_read, parent_write, self.nonce, self.job)
            startup = options.get("startupinfo") or subprocess.STARTUPINFO()
            attrs = dict(startup.lpAttributeList or {})
            handles = list(attrs.get("handle_list", []))
            need(not ({self.child_read, self.child_write} & set(handles)), "PIPE_HANDLE_DUPLICATE")
            marker = {}
            if self.engineering is not None:
                self.main_witness = owned_backend.ProcessWitness.current_main()
                self.main_witness_descriptor = self.main_witness.main_descriptor()
                self.main_witness.native._ok(self.main_witness.native.k.SetHandleInformation(
                    self.main_witness.handle, 1, 1), "MainWitnessExplicitInheritance")
                handles.append(self.main_witness.handle)
                marker = {"engineering": self.engineering,
                          "main_witness": self.main_witness_descriptor,
                          "main_process_handle": self.main_witness.handle}
            attrs["handle_list"] = handles + [self.child_read, self.child_write]
            startup.lpAttributeList = attrs
            options["startupinfo"] = startup
            options["close_fds"] = True
            environment[ENVIRONMENT_KEY] = json.dumps({"schema": SCHEMA, "nonce": self.nonce,
                "job_sha256": digest(self.job), "job_name": self.job_name,
                "read_handle": self.child_read, "write_handle": self.child_write, **marker},
                ensure_ascii=True, separators=(",", ":"))
            options["env"] = environment
            self.phase = "CONFIGURED"
        except BaseException:
            try:
                if self.channel is None:
                    for handle in (parent_read, parent_write):
                        if handle:
                            self.native.close(handle)
            finally:
                self.close()
            raise

    def after_spawn(self, original_popen):
        need(self.phase == "CONFIGURED" and isinstance(original_popen, subprocess.Popen),
             "MAIN_ORIGINAL_POPEN_REQUIRED")
        self.proc = original_popen
        if self.main_witness is not None:
            self.native.noninheritable(self.main_witness.handle)
        self._close_child_ends()
        self.phase = "WAITING_JOB"

    def _close_child_ends(self):
        first = None
        for field in ("child_read", "child_write"):
            handle = getattr(self, field)
            setattr(self, field, 0)
            if handle:
                try:
                    self.native.close(handle)
                except BaseException as exc:
                    first = first or exc
        if first is not None:
            raise first

    def pump(self, authorize_launch, persist_leaf_wait=None, persist_job_custody=None):
        """Call on every supervisor wait tick, including before its first wait.

        authorize_launch(offer, custody) must COMMIT its real Main ACK event,
        fsync the immutable ACK bytes and return {ack, reference}. It is never
        called before exact native custody succeeds. persist_leaf_wait(value)
        fsyncs Main's own duplicate-original-handle wait and returns its ref.
        Production Main also supplies persist_job_custody(offer, receipt).
        Its immutable, fsynced original-empty-Job receipt precedes JOB_HELD,
        hence precedes any leaf creation. The optional form remains solely
        for isolated native custody fixtures; it does not qualify a build.
        A callback exception sends no ACK and closes the control channel.
        Call once before each original proc.wait(timeout=0.05); use that short
        interval through HEAD_WAITED/ACK_HEAD_CLOSED and terminal/EOF. This is
        a foreground polling tick, not a thread or a durable submission API.
        """
        need(self.proc is not None and self.phase != "CLOSED", "MAIN_NO_SUPERVISOR")
        if self.peer_closed:
            return None
        try:
            message = self.channel.poll()
            if message is None:
                return None
            kind, value = message["kind"], message["value"]
            if kind == "JOB":
                need(self.phase == "WAITING_JOB", "REPEATED_OR_LATE_JOB")
                validate_job_offer(value)
                need(value["job"] == self.job and value["nonce"] == self.nonce,
                     "MAIN_EMPTY_JOB_BINDING")
                self.job_offer = value
                self.keeper = owned_backend.RetainedMainJob(self.proc, value)
                if persist_job_custody is not None:
                    need(callable(persist_job_custody), "EMPTY_CUSTODY_PERSISTER")
                    saved = persist_job_custody(value, self.keeper.receipt)
                    reference(saved)
                    need(saved["sha256"] == digest(self.keeper.receipt)
                         and saved["bytes"] == len(payload(self.keeper.receipt)),
                         "MAIN_EMPTY_CUSTODY_DURABILITY")
                self.job_held = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1",
                    "nonce": self.nonce, "job_name": self.job_name,
                    "job_offer_sha256": digest(value),
                    "empty_custody_sha256": digest(self.keeper.receipt),
                    "main_job_handle": self.keeper.job_handle(), "go_authorized": False}
                self.channel.send("JOB_HELD", self.job_held)
                self.phase = "JOB_HELD"
            elif kind == "LAUNCH":
                need(self.phase == "JOB_HELD", "REPEATED_OR_EARLY_LAUNCH")
                validate_offer(value)
                need(value["job"] == self.job and value["nonce"] == self.nonce
                     and value["owner"]["job_name"] == self.job_name, "MAIN_LAUNCH_BINDING")
                self.offer = value
                self.custody = self.keeper.attach_leaf(self.proc, value)
                envelope = authorize_launch(value, self.custody)
                validate_ack(envelope, value, self.custody)
                self.ack = envelope
                self.channel.send("ACK", envelope)
                self.phase = "ACK_SENT"
            elif kind == "GO":
                need(self.phase == "ACK_SENT" and type(value) is dict
                     and value.get("ack_sha256") == self.ack["reference"]["sha256"]
                     and value.get("resume_previous_suspend_count") == 1, "MAIN_GO_RECEIPT")
                self.go = value
                self.phase = "RUNNING"
            elif kind == "HEAD_WAITED":
                need(self.phase in {"ACK_SENT", "RUNNING"} and callable(persist_leaf_wait),
                     "MAIN_HEAD_WAIT_ORDER_OR_PERSISTER")
                need(type(value) is dict and set(value) == {"wait", "reference"},
                     "RUNNER_HEAD_WAIT_FIELDS")
                wait = value["wait"]
                need(type(wait) is dict and wait.get("schema") == "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1"
                     and wait.get("basis") == "ORIGINAL_CREATEPROCESS_HANDLE_WAIT"
                     and wait.get("pid") == self.custody["leaf"]["pid"]
                     and wait.get("creation_filetime_100ns") ==
                         self.custody["leaf"]["creation_filetime_100ns"]
                     and type(wait.get("actual_child_exit_code")) is int,
                     "RUNNER_HEAD_WAIT_IDENTITY")
                reference(value["reference"])
                need(value["reference"]["sha256"] == digest(wait)
                     and value["reference"]["bytes"] == len(payload(wait)),
                     "RUNNER_HEAD_WAIT_DURABILITY")
                actual = self._persist_main_leaf_wait(persist_leaf_wait, 0)
                need(actual == wait["actual_child_exit_code"], "TWO_ORIGINAL_HANDLE_WAITS_DIFFER")
                self.channel.send("ACK_HEAD_CLOSED", {
                    "schema": "OWNED_JOB_MAIN_HEAD_CLOSED_V1",
                    "runner_wait_sha256": value["reference"]["sha256"],
                    "main_wait": self.main_leaf_wait,
                    "actual_child_exit_code": actual,
                    "original_job_still_held": True})
                self.phase = "HEAD_CLOSED"
            elif kind == "TERMINAL":
                need(self.phase == "HEAD_CLOSED", "MAIN_TERMINAL_ORDER")
                reference(value)
                self.terminal = value
                self.phase = "TERMINAL_REPORTED"
            else:
                raise Refused("OWNED_JOB_PROTOCOL:UNEXPECTED_RUNNER_MESSAGE")
            return {"kind": kind, "value": value}
        except PeerClosed:
            self.peer_closed = True
            stopped = False
            try:
                self.channel.close()
            finally:
                if self.keeper is not None:
                    # Loss of runner IPC is itself a stop condition, even if
                    # the original supervisor process has not exited. Only a
                    # reported terminal plus exact empty Job avoids the stop.
                    clean_terminal = (self.phase == "TERMINAL_REPORTED"
                                      and self.keeper.state()["empty"])
                    if not clean_terminal:
                        self.keeper.stop_only_this_job(STOP_CODE)
                        stopped = True
            return {"kind": "EOF", "value": {"stop_issued": stopped}}
        except BaseException:
            # EOF gives the suspended/running runner an immediate stop signal.
            try:
                self.channel.close()
            finally:
                if self.keeper is not None:
                    self.keeper.stop_only_this_job(STOP_CODE)
            raise

    def _persist_main_leaf_wait(self, persist_leaf_wait, wait_ms):
        if self.main_leaf_wait is not None:
            return self.main_leaf_wait_value["actual_child_exit_code"]
        need(self.keeper is not None and self.keeper.leaf_verified
             and self.custody is not None, "MAIN_VERIFIED_LEAF_REQUIRED")
        actual = self.keeper.wait(wait_ms)
        if actual is None:
            return None
        value = {"schema": "OWNED_JOB_MAIN_LEAF_WAIT_V1",
            "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
            "custody_sha256": digest(self.custody),
            "pid": self.custody["leaf"]["pid"],
            "creation_filetime_100ns": self.custody["leaf"]["creation_filetime_100ns"],
            "actual_child_exit_code": actual}
        saved = persist_leaf_wait(value)
        reference(saved)
        need(saved["sha256"] == digest(value) and saved["bytes"] == len(payload(value)),
             "MAIN_LEAF_WAIT_DURABILITY")
        self.main_leaf_wait_value, self.main_leaf_wait = value, saved
        self.keeper.close_leaf_after_durable_wait()
        return actual

    def finish_supervisor(self, actual_rc, persist_leaf_wait, *, drain_ms=5000):
        """Observe independent exact-Job closure after caller's actual Popen wait.

        This does not finalize a build, release a lock or close the retained
        Job. Main persists this receipt and the existing finalizer cross-checks
        it with the runner terminal. Unknown custody always remains HOLD.
        """
        need(type(actual_rc) is int and self.proc is not None
             and self.proc.returncode == actual_rc, "MAIN_ACTUAL_SUPERVISOR_WAIT_REQUIRED")
        if self.keeper is None:
            return {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "verified_empty": False,
                    "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "actual_supervisor_exit_code": actual_rc}
        before = self.keeper.state()
        stopped = not before["empty"]
        if stopped:
            self.keeper.stop_only_this_job(STOP_CODE)
        actual = (self._persist_main_leaf_wait(persist_leaf_wait, max(0, int(drain_ms)))
                  if self.keeper.leaf_verified else None)
        wait_ref = self.main_leaf_wait
        deadline = time.monotonic() + max(0, int(drain_ms)) / 1000
        final = self.keeper.state()
        while not final["empty"] and time.monotonic() < deadline:
            time.sleep(0.02)
            final = self.keeper.state()
        return {"schema": "OWNED_JOB_MAIN_CLOSURE_V1",
                "custody_sha256": digest(self.custody or self.keeper.receipt),
                "actual_supervisor_exit_code": actual_rc, "actual_child_exit_code": actual,
                "stop_issued": stopped, "before": before, "final": final,
                "main_leaf_wait": wait_ref, "runner_terminal": self.terminal,
                "verified_job_empty": final["empty"],
                "head_never_offered": self.custody is None,
                "verified_empty": bool(wait_ref and final["empty"])}

    def close(self):
        self.phase = "CLOSED"
        first = None
        closers = [self._close_child_ends]
        if self.main_witness is not None:
            closers.append(self.main_witness.close)
        if self.channel is not None:
            closers.append(self.channel.close)
        if self.keeper is not None:
            closers.append(self.keeper.close)
        for closer in closers:
            try:
                closer()
            except BaseException as exc:
                first = first or exc
        if first is not None:
            raise first


class RunnerChannel:
    @classmethod
    def from_environment(cls, job, environment=None):
        validate_job(job)
        environment = os.environ if environment is None else environment
        raw = environment.pop(ENVIRONMENT_KEY, None)
        need(type(raw) is str and len(raw) < 16384, "PRIVATE_CHANNEL_REQUIRED")
        value = json.loads(raw)
        extra = {"engineering", "main_witness", "main_process_handle"} if type(value) is dict and "engineering" in value else set()
        need(type(value) is dict and set(value) - extra == {"schema", "nonce", "job_sha256", "job_name",
            "read_handle", "write_handle"} and value["schema"] == SCHEMA
             and value["job_sha256"] == digest(job)
             and re.fullmatch("[0-9a-f]{32}", value["nonce"])
             and value["job_name"] == "Local\\FPG.production." + digest(job)[:16] + "." + value["nonce"],
             "PRIVATE_CHANNEL_BOOTSTRAP")
        need(all(type(value[k]) is int and value[k] > 0 for k in ("read_handle", "write_handle"))
             and value["read_handle"] != value["write_handle"], "PRIVATE_CHANNEL_HANDLES")
        self = cls()
        self.job, self.nonce, self.job_name = job, value["nonce"], value["job_name"]
        self.channel = _Channel(_PipeNative(), value["read_handle"], value["write_handle"],
                                self.nonce, job)
        self.engineering = value.get("engineering")
        self.main_witness = None
        self.main_death = self.parent_transport_failure = None
        if extra:
            transferred = value.get("main_process_handle")
            adopted = False
            try:
                need(extra.issubset(value) and type(transferred) is int and transferred > 0
                     and transferred not in {value["read_handle"], value["write_handle"]},
                     "FAULT_DISTINCT_INHERITED_MAIN_HANDLE")
                faults.validate(self.engineering["value"], job=job)
                faults.validate_main_witness(value["main_witness"])
                adopted = True  # ProcessWitness owns cleanup even when adoption fails.
                self.main_witness = owned_backend.ProcessWitness(transferred,
                    "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE", expected=value["main_witness"]["identity"])
            except BaseException:
                try:
                    self.channel.close()
                finally:
                    if not adopted and type(transferred) is int and transferred > 0 and transferred not in {
                            value["read_handle"], value["write_handle"]}:
                        self.channel.native.close(transferred)
                raise
        self.offer = self.ack = self.job_offer = self.job_held = None
        self.head_wait = self.head_closed = None
        self.phase = "PREPARING"
        return self

    def offer_job(self, backend):
        need(self.phase == "PREPARING" and not backend.started
             and backend.name == self.job_name and backend.state()["empty"],
             "RUNNER_EMPTY_PREPARED_JOB_REQUIRED")
        value = {"schema": JOB_OFFER_SCHEMA, "nonce": self.nonce, "job": self.job,
            "owner": backend.production_owner, "original_job_handle": backend.job_handle()}
        validate_job_offer(value)
        self.job_offer = value
        self.channel.send("JOB", value)
        self.phase = "WAITING_JOB_HELD"
        return value

    def await_job_held(self, backend, *, on_poll=None, handshake_seconds=30):
        need(self.phase == "WAITING_JOB_HELD", "RUNNER_JOB_HELD_ORDER")
        deadline = time.monotonic() + handshake_seconds
        try:
            while time.monotonic() < deadline:
                message = self.channel.poll()
                if message is not None:
                    value = message["value"]
                    need(message["kind"] == "JOB_HELD" and type(value) is dict
                         and set(value) == {"schema", "nonce", "job_name", "job_offer_sha256",
                             "empty_custody_sha256", "main_job_handle", "go_authorized"}
                         and value["schema"] == "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1"
                         and value["nonce"] == self.nonce and value["job_name"] == self.job_name
                         and value["job_offer_sha256"] == digest(self.job_offer)
                         and value["go_authorized"] is False
                         and type(value["main_job_handle"]) is int and value["main_job_handle"] > 0
                         and re.fullmatch("[0-9a-f]{64}", value["empty_custody_sha256"]),
                         "RUNNER_MAIN_EMPTY_CUSTODY_BINDING")
                    self.job_held = value
                    backend.main_job_custody = value
                    self.phase = "JOB_HELD"
                    return value
                if on_poll is not None:
                    on_poll()
                time.sleep(0.02)
            raise Refused("OWNED_JOB_PROTOCOL:JOB_CUSTODY_HANDSHAKE_TIMEOUT_NO_LEAF")
        except BaseException:
            backend.stop_only_this_job(STOP_CODE)
            raise

    def offer_launch(self, backend, *, inputs, subject_sha256, launch_reference):
        need(self.phase == "JOB_HELD" and backend.production_go is False
             and backend.name == self.job_name and backend.wait(0) is None,
             "RUNNER_SUSPENDED_LAUNCH_REQUIRED")
        offer = {"schema": OFFER_SCHEMA, "nonce": self.nonce, "job": self.job,
            "owner": backend.production_owner, "identity": backend.production_identity,
            "original_job_handle": backend.job_handle(),
            "original_process_handle": backend.process_handle(), "inputs": inputs,
            "subject_sha256": subject_sha256, "launch_reference": launch_reference}
        validate_offer(offer)
        self.offer = offer
        self.channel.send("LAUNCH", offer)
        self.phase = "WAITING_ACK"
        return offer

    def await_ack(self, backend, verify_ack, *, on_poll=None, handshake_seconds=30):
        need(self.phase == "WAITING_ACK", "RUNNER_ACK_ORDER")
        deadline = time.monotonic() + handshake_seconds
        try:
            while time.monotonic() < deadline:
                message = self.channel.poll()
                if message is not None:
                    need(message["kind"] == "ACK", "RUNNER_EXPECTED_ACK")
                    envelope = message["value"]
                    self._verify_current_ack(envelope, verify_ack)
                    self.ack = envelope
                    self.phase = "ACK_CHECKED"
                    return envelope
                if on_poll is not None:
                    on_poll()
                need(backend.wait(0) is None, "SUSPENDED_HEAD_DIED_BEFORE_ACK")
                time.sleep(0.02)
            raise Refused("OWNED_JOB_PROTOCOL:ACK_HANDSHAKE_TIMEOUT_NO_GO")
        except BaseException:
            backend.stop_only_this_job(STOP_CODE)
            raise

    def _verify_current_ack(self, envelope, verify_ack):
        ack = validate_ack(envelope, self.offer)
        # The installed reader checks the fsynced file, exact event row,
        # current frontier owner/fence/lease, guarded inputs and original lock.
        current = verify_ack(envelope, self.offer)
        validate_current_authority(self.job, current)
        need(current == ack["authority"], "CURRENT_AUTHORITY_CHANGED_AFTER_MAIN_ACK")
        return ack

    def resume(self, backend, verify_ack, persist_go_intent, persist_go_return):
        need(self.phase == "ACK_CHECKED", "RUNNER_GO_ORDER")
        def check():
            need(self.channel.poll() is None, "UNEXPECTED_MAIN_MESSAGE_BEFORE_GO")
            self._verify_current_ack(self.ack, verify_ack)
            return self.ack
        try:
            result = backend.resume_after_main_ack(self.offer["identity"],
                                                   persist_go_intent, check)
            value = {"schema": "OWNED_JOB_GO_RETURN_V1", "nonce": self.nonce,
                "ack_sha256": self.ack["reference"]["sha256"],
                "offer_sha256": digest(self.offer),
                "resume_previous_suspend_count": result["resume_previous_suspend_count"],
                "go_intent_reference": result["go_intent_reference"]}
            ref = persist_go_return(value)
            reference(ref)
            need(ref["sha256"] == digest(value) and ref["bytes"] == len(payload(value)),
                 "GO_RETURN_DURABILITY")
            self.phase = "RUNNING"
            self.channel.send("GO", value)
            return {"value": value, "reference": ref}
        except BaseException:
            backend.stop_only_this_job(STOP_CODE)
            raise

    def observe_parent(self, *, pipe_eof=False):
        """Keep actual process wait and transport EOF as separate observations."""
        witness = getattr(self, "main_witness", None)
        if witness is None:
            return None
        waited = witness.wait(0)
        if waited is not None and self.main_death is None:
            self.main_death = waited
        if pipe_eof and self.parent_transport_failure is None:
            self.parent_transport_failure = {
                "schema": "OWNED_JOB_PRIVATE_PIPE_EOF_OBSERVED_V1",
                "main_identity": witness.identity,
                "main_wait_result": 0 if waited is not None else 258,
                "observed_at_utc": utc()}
        return self.main_death

    def check_parent(self, backend):
        """Call once per sample and during terminal cleanup, using original custody."""
        try:
            need(self.observe_parent() is None, "ORIGINAL_MAIN_HANDLE_SIGNALED")
            try:
                need(self.channel.poll() is None, "UNEXPECTED_MAIN_MESSAGE_AFTER_ACK")
            except PeerClosed:
                self.observe_parent(pipe_eof=True)
                raise
        except BaseException:
            backend.stop_only_this_job(STOP_CODE)
            raise

    def head_waited(self, backend, wait_reference):
        """Call after fsynced original wait and backend.close_heads()."""
        need(self.phase in {"ACK_CHECKED", "RUNNING"}, "RUNNER_HEAD_WAIT_ORDER")
        value = backend.wait_receipt()
        reference(wait_reference)
        need(wait_reference["sha256"] == digest(value)
             and wait_reference["bytes"] == len(payload(value)), "RUNNER_WAIT_DURABILITY")
        need(backend.process_handle() == 0, "RUNNER_HEAD_HANDLES_MUST_CLOSE_AFTER_DURABLE_WAIT")
        self.head_wait = {"wait": value, "reference": wait_reference}
        self.channel.send("HEAD_WAITED", self.head_wait)
        self.phase = "WAITING_HEAD_CLOSED"

    def await_head_closed(self, backend, *, on_poll=None, handshake_seconds=30):
        need(self.phase == "WAITING_HEAD_CLOSED", "RUNNER_HEAD_CLOSED_ORDER")
        deadline = time.monotonic() + handshake_seconds
        try:
            while time.monotonic() < deadline:
                message = self.channel.poll()
                if message is not None:
                    value = message["value"]
                    need(message["kind"] == "ACK_HEAD_CLOSED" and type(value) is dict
                         and set(value) == {"schema", "runner_wait_sha256", "main_wait",
                             "actual_child_exit_code", "original_job_still_held"}
                         and value["schema"] == "OWNED_JOB_MAIN_HEAD_CLOSED_V1"
                         and value["runner_wait_sha256"] == self.head_wait["reference"]["sha256"]
                         and value["actual_child_exit_code"] == self.head_wait["wait"]["actual_child_exit_code"]
                         and value["original_job_still_held"] is True,
                         "RUNNER_MAIN_HEAD_CLOSED_BINDING")
                    reference(value["main_wait"])
                    self.head_closed = value
                    self.phase = "HEAD_CLOSED"
                    return value
                if on_poll is not None:
                    on_poll()
                time.sleep(0.02)
            raise Refused("OWNED_JOB_PROTOCOL:MAIN_HEAD_CLOSE_HANDSHAKE_TIMEOUT")
        except BaseException as exc:
            try:
                self.observe_parent(pipe_eof=isinstance(exc, PeerClosed))
            finally:
                backend.stop_only_this_job(STOP_CODE)
            raise

    def send_terminal(self, terminal_reference):
        need(self.phase == "HEAD_CLOSED", "RUNNER_TERMINAL_ORDER")
        reference(terminal_reference)
        self.channel.send("TERMINAL", terminal_reference)
        self.phase = "TERMINAL_SENT"

    def close(self):
        try:
            self.channel.close()
        finally:
            if self.main_witness is not None:
                self.main_witness.close()
            self.phase = "CLOSED"
