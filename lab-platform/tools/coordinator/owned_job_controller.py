"""Prospective named Windows Job lifecycle; no Broker/build/lock mutation.

This slice accepts only tiny Python fixtures in the currently granted task
write scope. It is not a durable submit service and grants no production
release or mathematical qualification. It reuses the existing native Job and
resource observers without changing their bytes.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import uuid

# A candidate lives below its task; an installed module lives below tools.
ROOT = next((p for p in Path(__file__).resolve().parents
             if (p / "config/coordinator.toml").is_file()
             and (p / ".coord/state.sqlite").is_file()), None)
if ROOT is None:
    raise RuntimeError("PROJECT_ROOT_NOT_FOUND")
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import arch2_job_members as native
import build_resource_native as resources

SCHEMA = "OWNED_NAMED_JOB_PROSPECTIVE_V1"
PURPOSE = "PROSPECTIVE_PYTHON_FIXTURE"
SCOPE = "OWN_JOB_OBSERVATION_ONLY_NO_PRODUCTION_RELEASE"
STOP_RC = resources.RESOURCE_STOP_EXIT
CREATE_SUSPENDED = 0x4
JOB_ACCESS = 0x0004 | 0x0008  # query and terminate only
LIMIT_FLAGS = 0x2308  # kill-on-close, process/job memory, active process count
BOUNDARIES = [
    "No production Broker token or lock release; no build or mathematical PASS.",
    "No durable submit transport, unattended host service, or cloud wake-up.",
    "Reopen requires the retained original Job handle and CompareObjectHandles.",
    "After all controller handles are lost, named existence/absence alone is not terminal proof.",
    "Current-user and SYSTEM DACL is not isolation from a malicious same-user process or admin.",
    "Complete controller-process death and last-handle proof are not certified by this slice.",
]


class Refused(RuntimeError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True).encode()).hexdigest()


def file_ref(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": path.relative_to(ROOT).as_posix(), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def plain(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "NON_CANONICAL_PATH")
    need(path.is_relative_to(ROOT), "OUTSIDE_PROJECT")
    for parent in [path, *path.parents]:
        if parent == ROOT.parent:
            break
        if parent.exists():
            st = parent.lstat()
            need(not parent.is_symlink() and
                 not (getattr(st, "st_file_attributes", 0) & 0x400), "REPARSE_POINT")
    return path


class Authority:
    """Read-only current lease, attempt, fence, ACKed host slot and write scope."""

    def __init__(self, credentials):
        self.credentials = plain(Path(credentials).resolve())

    def snapshot(self, expected=None):
        d = json.loads(self.credentials.read_text(encoding="utf-8"))
        keys = ["TASK_ID", "RUN_ID", "WORKER_ID", "LEASE_ID", "LEASE_TOKEN"]
        need(all(isinstance(d.get(k), str) and d[k] for k in keys), "LEASE_FIELDS")
        with closing(sqlite3.connect((ROOT / ".coord/state.sqlite").as_uri() +
                                     "?mode=ro", uri=True, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            lease = db.execute("SELECT * FROM worker_leases WHERE lease_id=?",
                               (d["LEASE_ID"],)).fetchone()
            need(lease is not None, "LEASE_UNKNOWN")
            need(lease["state"] == "ACTIVE" and not lease["invalidated_at"],
                 "LEASE_INACTIVE")
            need(datetime.fromisoformat(lease["expires_at"].replace("Z", "+00:00"))
                 > datetime.now(timezone.utc), "LEASE_EXPIRED")
            for field in ["task_id", "run_id", "worker_id", "lease_id"]:
                need(lease[field] == d[field.upper()], "LEASE_IDENTITY")
            need(hmac.compare_digest(lease["lease_token_sha256"],
                 hashlib.sha256(d["LEASE_TOKEN"].encode()).hexdigest()), "LEASE_TOKEN")
            task = db.execute("SELECT state,owner_run_id,owner_role,write_set FROM tasks "
                              "WHERE task_id=?", (d["TASK_ID"],)).fetchone()
            need(task is not None and task["state"] == "RUNNING"
                 and task["owner_run_id"] == d["RUN_ID"]
                 and task["owner_role"] == "CHILD_WORKER", "TASK_NOT_CURRENT_RUNNING")
            fence = db.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing "
                               "WHERE task_id=?", (d["TASK_ID"],)).fetchone()
            if fence is None:
                need(lease["fencing_generation"] == 0 and
                     lease["attempt_id"] == "ATTEMPT-" + d["RUN_ID"], "MISSING_FENCE")
            else:
                need(lease["fencing_generation"] == fence["fencing_generation"]
                     and lease["attempt_id"] == fence["current_attempt_id"], "STALE_FENCE")
            rows = db.execute("SELECT o.outbox_id,o.slot_id,s.holder,s.state "
                              "FROM spawn_outbox o JOIN agent_slots s ON s.slot_id=o.slot_id "
                              "WHERE o.task_id=? AND o.attempt_id=? AND o.host_actor_id=? "
                              "AND o.state='ACKED' AND s.task_id=?",
                              (d["TASK_ID"], lease["attempt_id"], d["WORKER_ID"],
                               d["TASK_ID"])).fetchall()
            need(len(rows) == 1 and rows[0]["state"] == "HELD"
                 and rows[0]["holder"] == d["RUN_ID"], "HOST_SLOT_NOT_ACKED")
            result = {k: lease[k] for k in ["task_id", "run_id", "worker_id", "lease_id",
                                           "attempt_id", "fencing_generation"]}
            result.update(outbox_id=rows[0]["outbox_id"], slot_id=rows[0]["slot_id"],
                          write_set=json.loads(task["write_set"]))
        if expected is not None:
            need(result == expected, "AUTHORITY_CHANGED")
        return result

    def assert_path(self, path, snapshot):
        p = plain(Path(path).resolve())
        relative = p.relative_to(ROOT).as_posix()
        need(any(relative == s.rstrip("/") or
                 (s.endswith("/") and relative.startswith(s))
                 for s in snapshot["write_set"]), "WRITE_SCOPE")
        return p


class Journal:
    def __init__(self, authority, directory, snapshot):
        self.path = authority.assert_path(directory, snapshot)
        self.path.mkdir(parents=True, exist_ok=False)
        self.sequence = 0
        self.refs = []

    def add(self, kind, payload):
        need(re.fullmatch("[a-z0-9-]{1,60}", kind) is not None, "JOURNAL_KIND")
        self.sequence += 1
        value = {"schema": SCHEMA, "sequence": self.sequence, "kind": kind,
                 "at_utc": utc(), "scope": SCOPE, **payload}
        raw = (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()
        target = self.path / f"{self.sequence:03d}-{kind}.json"
        tmp = self.path / ("." + target.name + "." + uuid.uuid4().hex + ".tmp")
        need(not target.exists(), "JOURNAL_ALREADY_EXISTS")
        with tmp.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(tmp, target)  # Windows rename refuses an existing target.
        ref = file_ref(target)
        self.refs.append(ref)
        return ref


class NamedJob(native._WindowsJob):
    """External owner, named noninheritable Job, atomic suspended process."""

    def __init__(self):
        super().__init__()
        self.observer = resources.WindowsNative()
        self._signature("OpenJobObjectW", [self.w.DWORD, self.w.BOOL, self.w.LPCWSTR],
                        self.w.HANDLE)
        self._signature("GetCurrentProcess", [], self.w.HANDLE)
        self._signature("GetHandleInformation", [self.w.HANDLE,
                        self.c.POINTER(self.w.DWORD)], self.w.BOOL)
        self._signature("SetInformationJobObject", [self.w.HANDLE, self.c.c_int,
                        self.c.c_void_p, self.w.DWORD], self.w.BOOL)
        self._signature("TerminateJobObject", [self.w.HANDLE, self.w.UINT], self.w.BOOL)
        self._signature("ResumeThread", [self.w.HANDLE], self.w.DWORD)
        self._signature("PeekNamedPipe", [self.w.HANDLE, self.c.c_void_p, self.w.DWORD,
                        self.c.c_void_p, self.c.POINTER(self.w.DWORD), self.c.c_void_p],
                        self.w.BOOL)
        self.base = self.c.WinDLL("KernelBase", use_last_error=True)
        self.base.CompareObjectHandles.argtypes = [self.w.HANDLE, self.w.HANDLE]
        self.base.CompareObjectHandles.restype = self.w.BOOL
        self.name = None

    def handle_identity(self, handle, basis):
        c, w = self.c, self.w
        pid = int(self.k.GetProcessId(handle))
        need(pid > 0, "HANDLE_IDENTITY_PID")
        times = [w.FILETIME() for _ in range(4)]
        self._ok(self.k.GetProcessTimes(handle, *[c.byref(x) for x in times]),
                 "HandleIdentityTimes")
        creation = (int(times[0].dwHighDateTime) << 32) | int(times[0].dwLowDateTime)
        size = w.DWORD(32768)
        image = c.create_unicode_buffer(size.value)
        self._ok(self.k.QueryFullProcessImageNameW(handle, 0, image, c.byref(size)),
                 "HandleIdentityImage")
        return {"pid": pid, "creation_filetime_100ns": creation,
                "image_path": image.value, "basis": basis, "observed_at_utc": utc()}

    def _security(self):
        c, w = self.c, self.w
        adv = c.WinDLL("advapi32", use_last_error=True)
        adv.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
        adv.OpenProcessToken.restype = w.BOOL
        adv.GetTokenInformation.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD,
                                           c.POINTER(w.DWORD)]
        adv.GetTokenInformation.restype = w.BOOL
        adv.ConvertSidToStringSidW.argtypes = [c.c_void_p, c.POINTER(w.LPWSTR)]
        adv.ConvertSidToStringSidW.restype = w.BOOL
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
        self.k.LocalFree.argtypes, self.k.LocalFree.restype = [c.c_void_p], c.c_void_p
        token, size, sid_text = w.HANDLE(), w.DWORD(), w.LPWSTR()
        self._ok(adv.OpenProcessToken(self.k.GetCurrentProcess(), 8, c.byref(token)),
                 "OpenOwnProcessToken")
        try:
            adv.GetTokenInformation(token, 1, None, 0, c.byref(size))
            need(0 < size.value < 65536, "TOKEN_USER_SIZE")
            buf = c.create_string_buffer(size.value)
            self._ok(adv.GetTokenInformation(token, 1, buf, size, c.byref(size)),
                     "OwnTokenUser")
            sid = c.c_void_p.from_buffer(buf).value
            self._ok(adv.ConvertSidToStringSidW(sid, c.byref(sid_text)), "OwnSidText")
            user_sid = sid_text.value
        finally:
            if sid_text:
                self.k.LocalFree(c.cast(sid_text, c.c_void_p))
            self.win.CloseHandle(token.value)
        text = "D:P(A;;GA;;;SY)(A;;GA;;;" + user_sid + ")"
        sd = c.c_void_p()
        self._ok(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text, 1, c.byref(sd), None), "OwnJobSDDL")
        class SA(c.Structure):
            _fields_ = [("length", w.DWORD), ("descriptor", c.c_void_p),
                        ("inherit", w.BOOL)]
        return SA(c.sizeof(SA), sd, False), sd, text

    def prepare_named(self, streams, budget, name):
        c, w = self.c, self.w
        need(self.job == 0 and name.startswith("Local\\FPG."), "JOB_NAME_OR_REUSE")
        sa, sd, sddl = self._security()
        try:
            c.set_last_error(0)
            handle = self.k.CreateJobObjectW(c.byref(sa), name)
            error = c.get_last_error()
            self._ok(handle, "CreateNamedJob")
            if error == 183:
                self.win.CloseHandle(handle)  # Do not alter an existing instance.
                raise Refused("JOB_NAME_ALREADY_EXISTS")
            self.job = int(handle)
        finally:
            self.k.LocalFree(sd)
        self.name = name
        self.observer.job = self.job
        flags = w.DWORD()
        self._ok(self.k.GetHandleInformation(self.job, c.byref(flags)), "JobHandleFlags")
        need(not flags.value & 1, "JOB_HANDLE_INHERITABLE")
        limits = self.observer.LIMITS()
        limits.basic.flags = LIMIT_FLAGS
        limits.basic.active_limit = min(8, budget["MAX_PROCESSES"])
        limits.process_memory = min(96 << 20, budget["MAX_PROCESS_PRIVATE_BYTES"])
        limits.job_memory = min(128 << 20, budget["MAX_JOB_PRIVATE_BYTES"])
        self._ok(self.k.SetInformationJobObject(self.job, 9, c.byref(limits),
                                              c.sizeof(limits)), "SetOwnJobLimits")
        member = w.BOOL()
        self._ok(self.k.IsProcessInJob(self.k.GetCurrentProcess(), self.job,
                                      c.byref(member)), "ExternalController")
        need(not member.value, "CONTROLLER_INSIDE_OWN_JOB")
        handles = []
        for stream in streams:
            os.set_inheritable(stream.fileno(), True)
            handles.append(self.msvcrt.get_osfhandle(stream.fileno()))
        size = c.c_size_t()
        first = self.k.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
        need(not first and 0 < size.value < 1 << 20, "ATTRIBUTE_SIZE")
        self.attributes = c.create_string_buffer(size.value)
        self._ok(self.k.InitializeProcThreadAttributeList(
            self.attributes, 2, 0, c.byref(size)), "InitializeAttributes")
        self.attributes_initialized = True
        for key, value in [(native.JOB_LIST, (w.HANDLE * 1)(self.job)),
                           (native.HANDLE_LIST, (w.HANDLE * 3)(*handles))]:
            self.values.append(value)
            self._ok(self.k.UpdateProcThreadAttribute(self.attributes, 0, key, value,
                c.sizeof(value), None, None), "SetOwnJobAttribute")
        options = resources.hidden_process_options()
        self.si.StartupInfo.cb = c.sizeof(self.SX)
        self.si.StartupInfo.dwFlags = native.STARTF_USESTDHANDLES | options["startupinfo"].dwFlags
        self.si.StartupInfo.wShowWindow = options["startupinfo"].wShowWindow
        self.si.StartupInfo.hStdInput, self.si.StartupInfo.hStdOutput, self.si.StartupInfo.hStdError = handles
        self.si.lpAttributeList = c.cast(self.attributes, c.c_void_p)
        self.launch_flags = native.CREATION_FLAGS | options["creationflags"] | CREATE_SUSPENDED
        return {"job_name": name, "sddl": sddl, "handle_inherited": False,
                "controller_in_own_job": False, "limit_flags": LIMIT_FLAGS,
                "process_memory_limit": int(limits.process_memory),
                "job_memory_limit": int(limits.job_memory),
                "active_limit": int(limits.basic.active_limit),
                "creation_flags": self.launch_flags, "stdio_handles": handles,
                "kill_on_close": True, "breakaway_allowed": False}

    def launch_suspended(self, argv):
        c = self.c
        command = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        block = c.create_unicode_buffer("\0".join(k + "=" + v for k, v in
            sorted(environment.items(), key=lambda x: x[0].upper())) + "\0\0")
        self.values.extend([command, block])
        self.create_entered = True
        result = self.k.CreateProcessW(argv[0], command, None, None, True,
            self.launch_flags, c.cast(block, c.c_void_p), str(ROOT),
            c.cast(c.byref(self.si), self.k.CreateProcessW.argtypes[8]), c.byref(self.pi))
        self.create_return = int(result)
        self._ok(result, "CreateSuspendedInNamedJob")
        self.started = True
        identity = self.identity()
        need(identity["is_process_in_this_job"], "ATOMIC_MEMBERSHIP_MISSING")
        return identity

    def reopen(self, name):
        need(self.job and name == self.name, "REOPEN_INSTANCE_NAME")
        handle = self.k.OpenJobObjectW(JOB_ACCESS, False, name)
        self._ok(handle, "OpenExistingNamedJob")
        try:
            need(self.base.CompareObjectHandles(self.job, handle), "REOPEN_DIFFERENT_OBJECT")
            flags = self.w.DWORD()
            self._ok(self.k.GetHandleInformation(handle, self.c.byref(flags)),
                     "ReopenedHandleFlags")
            need(not flags.value & 1, "REOPENED_HANDLE_INHERITABLE")
            return int(handle)
        except BaseException:
            self.win.CloseHandle(handle)
            raise

    def wait(self, ms):
        need(self.process_handle(), "ORIGINAL_HEAD_HANDLE_MISSING")
        code = self.win.WaitForSingleObject(self.process_handle(), ms)
        if code == 258:
            return None
        need(code == 0, "ORIGINAL_WAIT_UNKNOWN")
        return int(self.win.GetExitCodeProcess(self.process_handle()))

    def state(self):
        raw = self.query()
        decoded = native.decode_query(raw)
        pids = self.observer.members(8)
        return {"raw_query": raw, "accounting": decoded["accounting"],
                "limits": decoded["limits"], "member_pids": pids,
                "empty": decoded["accounting"]["ActiveProcesses"] == 0 and pids == []}

    def control_closed(self, fd):
        available = self.w.DWORD()
        handle = self.msvcrt.get_osfhandle(fd)
        result = self.k.PeekNamedPipe(handle, None, 0, None,
                                     self.c.byref(available), None)
        if result:
            return False
        code = self.c.get_last_error()
        need(code == 109, "CONTROL_PIPE_OBSERVATION_UNKNOWN")
        return True


class Controller:
    """One foreground external controller; never releases production resources."""

    def __init__(self, authority, directory, argv, inputs):
        self.authority = authority
        self.grant = authority.snapshot()
        self.directory = authority.assert_path(directory, self.grant)
        need(argv[:4] == [str(Path(sys.executable).resolve()), "-B", "-X", "utf8"],
             "ONLY_PYTHON_FIXTURE_ALLOWED")
        script = authority.assert_path(Path(argv[4]).resolve(), self.grant)
        need(script.is_file() and len(argv) >= 7 and argv[5] == "--child", "FIXTURE_COMMAND")
        need(inputs and file_ref(script) in inputs, "FIXTURE_SOURCE_UNBOUND")
        need(all(file_ref(ROOT / x["path"]) == x for x in inputs), "INPUT_CHANGED")
        self.argv, self.inputs = list(argv), list(inputs)
        self.budget = resources.load_budget(ROOT)
        need(self.budget is not None and self.budget["MAX_DURATION_SECONDS"] == 0,
             "RESOURCE_POLICY")
        self.native = NamedJob()
        self.controller_identity = self.native.handle_identity(
            self.native.k.GetCurrentProcess(), "OWN_CURRENT_PROCESS_HANDLE")
        host = self.native.observer.host(ROOT)
        need(resources.budget_reason(self.budget, host) is None, "HOST_RESOURCE_PRECHECK")
        self.journal = Journal(authority, self.directory, self.grant)
        self.subject = {"purpose": PURPOSE, "argv": argv, "inputs": inputs,
                        "authority": self.grant, "policy": file_ref(ROOT / "config/coordinator.toml")}
        self.subject_sha256 = digest(self.subject)
        self.name = "Local\\FPG." + digest(self.grant)[:16] + "." + uuid.uuid4().hex
        self.streams = []
        self.identity = None
        self.ack = None
        self.go = False
        self.actual_rc = None
        self.wait_ref = None
        self.terminal = None
        self.terminal_ref = None
        self.close_ref = None
        self.cleanup_verified_empty = False
        self.errors = []
        self.sample_count = 0
        self.minimum_physical = host["physical_available_bytes"]
        self.minimum_commit = host["commit_limit_bytes"] - host["committed_bytes"]
        self.minimum_disk = host["disk_free_bytes"]
        self.peak_job_private = 0
        self.journal.add("intent", {"subject": self.subject,
            "subject_sha256": self.subject_sha256, "name": self.name,
            "controller_identity": self.controller_identity,
            "boundaries": BOUNDARIES, "host_before": host})

    def event(self, kind, **payload):
        return self.journal.add(kind, {"subject_sha256": self.subject_sha256,
                                      "job_name": self.name, **payload})

    def launch(self):
        self.authority.snapshot(self.grant)
        need(self.identity is None, "ALREADY_LAUNCHED")
        self.streams = [open(os.devnull, "rb"),
                        (self.directory / "head.stdout").open("xb"),
                        (self.directory / "head.stderr").open("xb")]
        try:
            owner = self.native.prepare_named(self.streams, self.budget, self.name)
            self.event("job-created", ownership=owner,
                       controller_identity=self.controller_identity)
            self.identity = self.native.launch_suspended(self.argv)
        finally:
            for stream in self.streams:
                os.set_inheritable(stream.fileno(), False)
        self.event("launch-suspended", identity=self.identity,
                   original_head_wait=self.native.wait(0),
                   members=self.native.state(), started_user_code=False)
        return dict(self.identity)

    def acknowledge(self, identity, authority):
        need(self.identity is not None and not self.go, "ACK_STATE")
        self.authority.snapshot(authority)
        need(authority == self.grant, "ACK_AUTHORITY_MISMATCH")
        current = self.native.identity()
        for key in ["pid", "creation_filetime_100ns", "thread_id", "image_path",
                    "is_process_in_this_job", "job_handle"]:
            need(identity.get(key) == self.identity[key] == current[key], "ACK_IDENTITY:" + key)
        need(self.native.wait(0) is None, "ACK_HEAD_ALREADY_EXITED")
        need(all(file_ref(ROOT / x["path"]) == x for x in self.inputs), "ACK_INPUT_CHANGED")
        reopened = self.native.reopen(self.name)
        self.native.win.CloseHandle(reopened)
        self.ack = self.event("ack", authority=authority, identity=current,
                              basis="CURRENT_TASK_HOST_ACK_AND_LOCAL_FIXTURE_OWNER_CHECK",
                              main_production_build_ack=False)
        return self.ack

    def resume(self):
        need(self.ack is not None and not self.go, "NO_ACK_OR_ALREADY_GO")
        self.authority.snapshot(self.grant)
        need(self.native.wait(0) is None, "GO_HEAD_ALREADY_EXITED")
        need(all(file_ref(ROOT / x["path"]) == x for x in self.inputs), "GO_INPUT_CHANGED")
        need(file_ref(ROOT / "config/coordinator.toml") == self.subject["policy"],
             "GO_POLICY_CHANGED")
        # Intent is durable before ResumeThread; actual return is separate evidence.
        self.event("go-intent", ack=self.ack)
        prior = self.native.k.ResumeThread(self.native.pi.hThread)
        need(prior == 1, "RESUME_SUSPEND_COUNT")
        self.go = True
        self.event("go", resume_previous_suspend_count=prior, identity=self.identity)

    def sample(self):
        host = self.native.observer.host(ROOT)
        job = self.native.observer.job_sample(8)
        self.sample_count += 1
        self.minimum_physical = min(self.minimum_physical, host["physical_available_bytes"])
        self.minimum_commit = min(self.minimum_commit, host["commit_limit_bytes"] - host["committed_bytes"])
        self.minimum_disk = min(self.minimum_disk, host["disk_free_bytes"])
        self.peak_job_private = max(self.peak_job_private, job["job_private_bytes"])
        return {"host": host, "job": job, "index": self.sample_count}

    def observe_wait(self, ms=0):
        if self.wait_ref is not None:
            return self.actual_rc
        actual = self.native.wait(ms)
        if actual is not None:
            self.actual_rc = actual
            self.wait_ref = self.event("original-head-wait", actual_child_exit_code=actual,
                basis="ORIGINAL_CREATEPROCESS_PROCESS_HANDLE",
                pid=self.identity["pid"],
                creation_filetime_100ns=self.identity["creation_filetime_100ns"])
        return actual

    def close_heads(self):
        need(self.wait_ref is not None, "CLOSE_BEFORE_DURABLE_WAIT")
        observed = self.native.close_heads()
        need(all(x["returned"] for x in observed), "HEAD_HANDLE_CLOSE_UNKNOWN")
        return observed

    def certify_empty(self):
        state = self.native.state()
        self.event("members-observed", state=state)
        need(state["empty"], "OWN_JOB_WRITERS_REMAIN")
        need(self.wait_ref is not None, "ORIGINAL_WAIT_MISSING")
        return state

    def stop(self, reason):
        """Cleanup authority is the retained own Job, even after GO lease loss."""
        self.errors.append(reason)
        self.event("stop-request", reason=reason, before=self.native.state())
        handle = self.native.reopen(self.name)
        held = []
        try:
            for pid in self.native.observer.members(8):
                if self.identity and pid == self.identity["pid"]:
                    continue
                h = self.native.observer.k.OpenProcess(0x1000 | 0x100000, False, pid)
                if not h and self.native.c.get_last_error() == 87:
                    continue  # Not a proof of emptiness; final Job query is still required.
                self.native._ok(h, "OpenOwnMemberForWait")
                held.append((pid, h))
                self.native.observer._member(h, pid)
                identity = self.native.handle_identity(h, "RETAINED_OWN_JOB_MEMBER_HANDLE")
                need(identity["pid"] == pid, "MEMBER_IDENTITY_CHANGED")
                self.event("member-before-stop", identity=identity)
            self.native._ok(self.native.k.TerminateJobObject(handle, STOP_RC),
                            "TerminateOnlyOwnNamedJob")
            self.event("stop-issued", reason=reason, own_job_only=True)
            need(self.observe_wait(5000) is not None, "STOP_HEAD_WAIT_UNKNOWN")
            for pid, h in held:
                status = self.native.win.WaitForSingleObject(h, 5000)
                self.event("member-wait", pid=pid, wait_result=status,
                           basis="RETAINED_VERIFIED_OWN_JOB_MEMBER_HANDLE")
                need(status == 0, "STOP_MEMBER_WAIT_UNKNOWN")
        finally:
            for _, h in held:
                self.native.win.CloseHandle(h)
            self.native.win.CloseHandle(handle)
        self.close_heads()
        return self._drain()

    def _drain(self):
        deadline = time.monotonic() + 5
        while True:
            state = self.native.state()
            if state["empty"]:
                self.event("job-empty", state=state)
                return state
            need(time.monotonic() < deadline, "OWN_JOB_NOT_DRAINED")
            time.sleep(0.015)

    def finish(self, fixture_seconds=4, control_read_fd=None, soft_limit=None):
        """Bounded foreground fixture only, not a production wall-clock policy."""
        need(self.go, "NO_GO")
        deadline = time.monotonic() + fixture_seconds
        reason = None
        state = None
        try:
            while True:
                sample = self.sample()
                self.event("sample", sample=sample)
                reason = resources.budget_reason(self.budget, sample["host"])
                if reason:
                    reason = "HOST_RESOURCE:" + reason
                if soft_limit is not None and sample["job"]["job_private_bytes"] >= soft_limit:
                    reason = reason or "FIXTURE_JOB_PRIVATE_SOFT_LIMIT"
                if control_read_fd is not None and self.native.control_closed(control_read_fd):
                    reason = reason or "CONTROL_CHANNEL_CLOSED"
                if reason:
                    break
                self.authority.snapshot(self.grant)
                if self.observe_wait(25) is not None:
                    self.close_heads()
                    state = self.native.state()
                    if not state["empty"]:
                        reason = "DESCENDANTS_AFTER_HEAD_EXIT"
                    break
                if time.monotonic() >= deadline:
                    reason = "FIXTURE_DEADLINE"
                    break
            if reason:
                state = self.stop(reason)
            else:
                state = self._drain()
        except BaseException as exc:
            self.event("observation-error", error=type(exc).__name__ + ":" + str(exc))
            # Keep the original exception. Safe cleanup is a distinct later observation.
            state = self.stop("OBSERVATION_ERROR:" + type(exc).__name__ + ":" + str(exc))
        return self._terminal(state)

    def _terminal(self, state):
        need(self.wait_ref is not None and state["empty"], "NO_PROVEN_TERMINAL")
        if self.terminal is not None:
            need(self.terminal_durable(), "TERMINAL_RECEIPT_NOT_DURABLE")
            return self.terminal
        sample = self.sample()
        self.event("terminal-sample", sample=sample)
        outcome = ("SUCCEEDED_OWN_FIXTURE" if self.actual_rc == 0 and not self.errors
                   else "FAILED_SAFE_TO_RELEASE_OWN_FIXTURE_ONLY")
        candidate = {"outcome": outcome, "actual_child_exit_code": self.actual_rc,
            "original_wait": self.wait_ref, "errors": self.errors,
            "job_empty_observation": state, "go_occurred": self.go,
            "minimum_physical_bytes": self.minimum_physical,
            "minimum_commit_headroom_bytes": self.minimum_commit,
            "minimum_disk_free_bytes": self.minimum_disk,
            "peak_job_private_bytes": self.peak_job_private,
            "sample_count": self.sample_count, "authority": self.grant,
            "production_release_permitted": False, "proof_kind": "NONE",
            "mathematical_pass": False, "scope": SCOPE, "boundaries": BOUNDARIES}
        terminal_ref = self.event("terminal", result=candidate)
        # Cache only after the real file was flushed, renamed and read back.
        self.terminal_ref = terminal_ref
        self.terminal = candidate
        return self.terminal

    def terminal_durable(self):
        if self.terminal is None or self.terminal_ref is None:
            return False
        try:
            return file_ref(ROOT / self.terminal_ref["path"]) == self.terminal_ref
        except (OSError, ValueError, KeyError):
            return False

    def abort_before_go(self, reason):
        need(not self.go, "ALREADY_GO")
        return self._terminal(self.stop(reason))

    def close(self):
        if self.close_ref is not None:
            need(file_ref(ROOT / self.close_ref["path"]) == self.close_ref,
                 "OWNER_CLOSE_RECEIPT_CHANGED")
            return
        errors = []
        observed_empty = self.cleanup_verified_empty
        if self.native.job:
            try:
                # Head handles may already be closed while a descendant is alive.
                # Retained own-Job authority, not head handle presence, drives cleanup.
                if not self.terminal_durable():
                    self._terminal(self.stop("OWNER_CONTEXT_CLEANUP"))
                state = self.native.state()
                need(state["empty"], "JOB_NONEMPTY_AFTER_TERMINAL")
                observed_empty = True
                self.cleanup_verified_empty = True
            except BaseException as exc:
                errors.append(type(exc).__name__ + ":" + str(exc))
        if self.native.attributes_initialized:
            self.native.k.DeleteProcThreadAttributeList(self.native.attributes)
            self.native.attributes_initialized = False
        for stream in self.streams:
            try:
                if stream.closed:
                    continue
                if stream.writable():
                    stream.flush()
                    os.fsync(stream.fileno())
                stream.close()
            except BaseException as exc:
                errors.append(type(exc).__name__ + ":" + str(exc))
        if self.native.job:
            handle, self.native.job = self.native.job, 0
            self.native.observer.job = 0
            self.native.win.CloseHandle(handle)
        close_ref = self.event("owner-closed", terminal_persisted=self.terminal_durable(),
                               terminal_reference=self.terminal_ref,
                               actual_job_empty_observed=observed_empty,
                               close_errors=errors, production_resources_touched=False)
        need(not errors and observed_empty, "CLEANUP_UNCONFIRMED")
        self.close_ref = close_ref
