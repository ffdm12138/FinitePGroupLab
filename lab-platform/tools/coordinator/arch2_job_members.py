"""Prospective Windows Job MEMBER observations, never complete resource recovery.

No existing coordinator dispatch imports this module. It has no CLI, DB, lock,
release, kill, PID-reopen or historical-attempt reconciliation entry point.
CreateProcessW uses JOB_LIST at creation. The original returned process handle
is waited; its DWORD is durably preserved before any evidence postprocessing.
Job accounting is a point observation of members, not of WMI/service-created
executors, alternate parents or all possible executors. Main authorization and
a separate native validation remain prerequisites to any future invocation.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import time

SCOPE = "PROSPECTIVE_WINDOWS_JOB_MEMBERS_ONLY"
SUBJECT_SCHEMA = "ARCH2_JOB_MEMBERS_SUBJECT_V1"
RESULT_SCHEMA = "ARCH2_JOB_MEMBERS_RESULT_V1"
WAIT_SCHEMA = "ARCH2_JOB_MEMBERS_ORIGINAL_NATIVE_WAIT_V1"
QUERY_SCHEMA = "ARCH2_JOB_MEMBERS_QUERY_V1"
WAIT_BASIS = "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE"
DEBTS = (
    "WIN32_PROCESS_CREATE_AND_EXTERNAL_BROKER_EXECUTORS_NOT_COVERED",
    "ALTERNATE_PARENT_AND_PRIVILEGED_PROCESS_HANDLES_NOT_EXCLUDED",
    "NO_SECURITY_SANDBOX_OR_COMPLETE_POSSIBLE_EXECUTOR_DOMAIN",
    "NO_RETROSPECTIVE_COVERAGE_OF_UNCONTAINED_ATTEMPTS",
    "NO_GUARANTEE_AGAINST_FOREIGN_HANDLE_MUTATION_OR_FUTURE_ASSIGNMENTS",
)
CLAIMS = {"complete_resource_domain_qualified": False, "resource_release_permitted": False,
          "runtime_qualified": False, "baseline_qualified": False, "ARCH2": False}
# Exact Microsoft WinBase.h named constants, pinned in API_LEDGER.
JOB_LIST = (13 & 0xFFFF) | 0x00020000
HANDLE_LIST = (2 & 0xFFFF) | 0x00020000
CREATION_FLAGS = 0x00080000 | 0x00000400  # extended startup + Unicode environment
STARTF_USESTDHANDLES = 0x00000100
ACCOUNTING_FIELDS = ("TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime",
    "ThisPeriodTotalKernelTime", "TotalPageFaultCount", "TotalProcesses",
    "ActiveProcesses", "TotalTerminatedProcesses")
LIMIT_FIELDS = ("PerProcessUserTimeLimit", "PerJobUserTimeLimit", "LimitFlags",
    "MinimumWorkingSetSize", "MaximumWorkingSetSize", "ActiveProcessLimit",
    "Affinity", "PriorityClass", "SchedulingClass")
MAX_EVIDENCE = 4 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
BUILD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")


class MemberError(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise MemberError("ARCH2_JOB_MEMBERS:" + code)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def _instant(value):
    need(type(value) is str, "TIME_TYPE")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(parsed.tzinfo is not None, "TIME_ZONE")
    return parsed.astimezone(timezone.utc)


def _filetime(value):
    start = datetime(1601, 1, 1, tzinfo=timezone.utc)
    delta = _instant(value) - start
    return (delta.days * 86400 + delta.seconds) * 10000000 + delta.microseconds * 10


def _plain(path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_PLAIN_PATH")
    for item in reversed((path, *path.parents)):
        try:
            s = item.lstat()
        except FileNotFoundError:
            continue
        need(not stat.S_ISLNK(s.st_mode)
             and not (getattr(s, "st_file_attributes", 0) & 0x400), "REPARSE_OR_LINK")
    return path


def _identity(s):
    return tuple(int(getattr(s, k)) for k in ("st_dev", "st_ino"))


def _read(path, maximum=MAX_EVIDENCE):
    path = _plain(path)
    with path.open("rb") as f:
        first = os.fstat(f.fileno())
        need(stat.S_ISREG(first.st_mode), "REGULAR_FILE")
        raw = f.read(maximum + 1)
        last = os.fstat(f.fileno())
    need(len(raw) <= maximum and _identity(first) == _identity(last)
         and first.st_size == last.st_size == len(raw)
         and first.st_mtime_ns == last.st_mtime_ns, "FILE_CHANGED_OR_LIMIT")
    return raw


def _reference(path, maximum=MAX_EVIDENCE):
    raw = _read(path, maximum)
    return {"path": str(Path(path)), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def _read_ref(ref, maximum=MAX_EVIDENCE):
    need(type(ref) is dict and set(ref) == {"path", "bytes", "sha256"}, "REF_FIELDS")
    need(type(ref["path"]) is str and type(ref["bytes"]) is int and ref["bytes"] >= 0
         and type(ref["sha256"]) is str and SHA.fullmatch(ref["sha256"]), "REF_TYPES")
    raw = _read(ref["path"], maximum)
    need(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
         "REF_BYTES")
    return raw


def _json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    def invalid(value):
        raise MemberError("ARCH2_JOB_MEMBERS:NONFINITE_JSON:" + value)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def _payload(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       indent=2, allow_nan=False) + "\n").encode("utf-8")


def _persist(path, raw, ownership):
    """Exclusive, exact full write, fsync and same-handle readback.

    Retry only a complete payload in the SAME file this call sequence created.
    Never overwrite/truncate a partial or foreign file. A durability failure
    cannot be interpreted as persistence of a wait integer.
    """
    path = _plain(path)
    try:
        f = path.open("x+b")
    except FileExistsError:
        need(ownership.get("created") is True, "FOREIGN_EVIDENCE")
        f = path.open("r+b")
        try:
            need(_identity(os.fstat(f.fileno())) == ownership["file_identity"],
                 "EVIDENCE_IDENTITY")
            need(f.read() == raw, "PARTIAL_OR_FOREIGN_EVIDENCE")
        except BaseException:
            f.close()
            raise
    else:
        try:
            ownership["created"] = True
            ownership["file_identity"] = _identity(os.fstat(f.fileno()))
            count = f.write(raw)
            need(type(count) is int and count == len(raw), "SHORT_WRITE")
        except BaseException:
            f.close()
            raise
    with f:
        f.flush()
        os.fsync(f.fileno())
        f.seek(0)
        need(f.read() == raw and _identity(os.fstat(f.fileno())) == ownership["file_identity"],
             "EVIDENCE_READBACK")
    ref = _reference(path)
    need(ref["bytes"] == len(raw) and ref["sha256"] == hashlib.sha256(raw).hexdigest(),
         "EVIDENCE_PATH_READBACK")
    return ref


def _new_json(path, value):
    return _persist(path, _payload(value), {})


def _note(notes, phase, exc):
    try:
        notes["count"] += 1
        if len(notes["first"]) < 16:
            notes["first"].append({"phase": phase, "type": type(exc).__name__,
                                   "message": str(exc)[:1000]})
    except BaseException:
        pass


def _pause():
    try:
        time.sleep(0.1)
    except BaseException:
        pass


def _claim_values(value):
    return (type(value) is dict and set(value) == set(CLAIMS)
            and all(value[k] is False for k in CLAIMS))


def decode_query(value):
    """Recompute members/limits from the actual returned fixed native buffers."""
    need(type(value) is dict and set(value) == {"schema", "basis", "job_handle",
        "pointer_bytes", "accounting_class", "accounting_returned_bytes", "accounting_hex",
        "limits_class", "limits_returned_bytes", "limits_hex",
        "observed_before_utc", "observed_after_utc"}, "QUERY_FIELDS")
    need(value["schema"] == QUERY_SCHEMA and value["basis"] == "ORIGINAL_CREATEJOB_HANDLE"
         and type(value["job_handle"]) is int and value["job_handle"] > 0
         and type(value["pointer_bytes"]) is int and value["pointer_bytes"] == 8
         and type(value["accounting_class"]) is int and value["accounting_class"] == 1
         and type(value["limits_class"]) is int and value["limits_class"] == 2,
         "QUERY_BASIS")
    a = bytes.fromhex(value["accounting_hex"])
    b = bytes.fromhex(value["limits_hex"])
    need(type(value["accounting_returned_bytes"]) is int
         and value["accounting_returned_bytes"] == len(a) == 48
         and type(value["limits_returned_bytes"]) is int
         and value["limits_returned_bytes"] == len(b) == 64, "QUERY_RETURNED_LENGTH")
    accounting = dict(zip(ACCOUNTING_FIELDS, struct.unpack("<qqqqIIII", a)))
    limits = dict(zip(LIMIT_FIELDS, struct.unpack("<qqI4xQQI4xQII", b)))
    need(all(type(x) is int and x >= 0 for x in accounting.values()), "ACCOUNTING_VALUES")
    need(_instant(value["observed_before_utc"]) <= _instant(value["observed_after_utc"]),
         "QUERY_TIME_ORDER")
    return {"accounting": accounting, "limits": limits}


def _validate_launch_identity(identity, setup, initial, before, after, binding):
    need(type(identity) is dict and set(identity) == {"basis", "pid", "process_handle",
        "thread_id", "creation_filetime_100ns", "image_path", "observed_at_utc",
        "is_process_in_this_job", "job_handle"}, "IDENTITY_FIELDS")
    need(identity["basis"] == WAIT_BASIS and identity["is_process_in_this_job"] is True
         and all(type(identity[k]) is int and identity[k] > 0
                 for k in ("pid", "process_handle", "thread_id", "creation_filetime_100ns",
                           "job_handle")) and identity["job_handle"] == setup["job_handle"]
         and type(identity["image_path"]) is str
         and os.path.normcase(identity["image_path"]) ==
             os.path.normcase(binding["executable"]["path"]), "IDENTITY_VALUES")
    need(_instant(initial["observed_after_utc"]) <= _instant(before)
         <= _instant(after) <= _instant(identity["observed_at_utc"])
         and _filetime(before) <= identity["creation_filetime_100ns"]
         <= _filetime(after), "CREATE_TIME_IDENTITY")


class _WindowsJob:
    """Native owner. Constructing/using it is runtime, never a static probe.

    Only anonymous CreateJobObjectW; no PID reopen, assign-after-running,
    termination, breakaway flag, alternate parent or caller-supplied attributes.
    """
    def __init__(self):
        need(os.name == "nt", "WINDOWS_REQUIRED")
        import ctypes as c
        from ctypes import wintypes as w
        import _winapi
        import msvcrt
        need(c.sizeof(c.c_void_p) == 8, "EXPLICIT_X64_LAYOUT_REQUIRED")
        self.c, self.w, self.win, self.msvcrt = c, w, _winapi, msvcrt
        self.k = c.WinDLL("kernel32", use_last_error=True)

        class SI(c.Structure):
            _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR),
                ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
                *[(name, w.DWORD) for name in ("dwX", "dwY", "dwXSize", "dwYSize",
                    "dwXCountChars", "dwYCountChars", "dwFillAttribute", "dwFlags")],
                ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
                ("lpReserved2", c.POINTER(w.BYTE)), ("hStdInput", w.HANDLE),
                ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE)]

        class SX(c.Structure):
            _fields_ = [("StartupInfo", SI), ("lpAttributeList", c.c_void_p)]

        class PI(c.Structure):
            _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE),
                        ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]

        class AC(c.Structure):
            _fields_ = [(x, c.c_int64 if i < 4 else w.DWORD)
                        for i, x in enumerate(ACCOUNTING_FIELDS)]

        class LI(c.Structure):
            _fields_ = [("PerProcessUserTimeLimit", c.c_int64),
                ("PerJobUserTimeLimit", c.c_int64), ("LimitFlags", w.DWORD),
                ("MinimumWorkingSetSize", c.c_size_t), ("MaximumWorkingSetSize", c.c_size_t),
                ("ActiveProcessLimit", w.DWORD), ("Affinity", c.c_size_t),
                ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]
        need([c.sizeof(x) for x in (SI, SX, PI, AC, LI)] == [104, 112, 24, 48, 64],
             "NATIVE_LAYOUT")
        self.SX, self.PI, self.AC, self.LI = SX, PI, AC, LI
        self.pi, self.si = PI(), SX()
        self.job = 0
        self.attributes = None
        self.attributes_initialized = False
        self.values = []
        self.started = False
        self.create_entered = False
        self.create_return = None
        self.close_observations = []
        self.stdin_fd = None
        self.log_fd = None
        self._signature("CreateJobObjectW", [c.c_void_p, w.LPCWSTR], w.HANDLE)
        self._signature("InitializeProcThreadAttributeList",
            [c.c_void_p, w.DWORD, w.DWORD, c.POINTER(c.c_size_t)], w.BOOL)
        self._signature("DeleteProcThreadAttributeList", [c.c_void_p], None)
        self._signature("UpdateProcThreadAttribute", [c.c_void_p, w.DWORD, c.c_size_t,
            c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p], w.BOOL)
        self._signature("CreateProcessW", [w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p,
            w.BOOL, w.DWORD, c.c_void_p, w.LPCWSTR, c.POINTER(SI), c.POINTER(PI)], w.BOOL)
        self._signature("QueryInformationJobObject",
            [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)], w.BOOL)
        self._signature("IsProcessInJob", [w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)], w.BOOL)
        self._signature("GetProcessId", [w.HANDLE], w.DWORD)
        self._signature("GetProcessTimes",
            [w.HANDLE] + [c.POINTER(w.FILETIME)] * 4, w.BOOL)
        self._signature("QueryFullProcessImageNameW",
            [w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)], w.BOOL)

    def _signature(self, name, args, result):
        fn = getattr(self.k, name)
        fn.argtypes, fn.restype = args, result

    def _ok(self, value, label):
        if not value:
            raise OSError(self.c.get_last_error(), label)

    def process_handle(self):
        return int(self.pi.hProcess or 0)

    def process_id(self):
        return int(self.pi.dwProcessId)

    def job_handle(self):
        return int(self.job)

    def prepare(self, log_fd):
        c, w = self.c, self.w
        # NULL name: new unnamed object; NULL attributes: noninheritable handle.
        self.job = int(self.k.CreateJobObjectW(None, None) or 0)
        self._ok(self.job, "CreateJobObjectW")
        self.stdin_fd = os.open(os.devnull, os.O_RDONLY | os.O_BINARY)
        self.log_fd = os.dup(log_fd)
        os.set_inheritable(self.stdin_fd, True)
        os.set_inheritable(self.log_fd, True)
        input_handle = self.msvcrt.get_osfhandle(self.stdin_fd)
        output_handle = self.msvcrt.get_osfhandle(self.log_fd)
        need(self.job not in (input_handle, output_handle), "JOB_NOT_INHERITED_STDIO")
        size = c.c_size_t()
        first = self.k.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
        need(not first and 0 < size.value <= 1024 * 1024, "ATTRIBUTE_SIZE_QUERY")
        self.attributes = c.create_string_buffer(size.value)
        self._ok(self.k.InitializeProcThreadAttributeList(
            self.attributes, 2, 0, c.byref(size)), "InitializeProcThreadAttributeList")
        self.attributes_initialized = True
        jobs = (w.HANDLE * 1)(self.job)
        handles = (w.HANDLE * 2)(input_handle, output_handle)
        self.values = [jobs, handles]  # lpValue lives until DeleteProcThreadAttributeList.
        for key, value in ((JOB_LIST, jobs), (HANDLE_LIST, handles)):
            self._ok(self.k.UpdateProcThreadAttribute(self.attributes, 0, key,
                c.cast(value, c.c_void_p), c.sizeof(value), None, None),
                "UpdateProcThreadAttribute")
        self.si.StartupInfo.cb = c.sizeof(self.SX)
        self.si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        self.si.StartupInfo.hStdInput = input_handle
        self.si.StartupInfo.hStdOutput = output_handle
        self.si.StartupInfo.hStdError = output_handle
        self.si.lpAttributeList = c.cast(self.attributes, c.c_void_p)
        return {"job_handle": self.job, "job_name": None, "job_handle_inherited": False,
                "attribute_keys": [JOB_LIST, HANDLE_LIST], "creation_flags": CREATION_FLAGS,
                "startup_flags": STARTF_USESTDHANDLES,
                "attribute_count": 2, "pointer_bytes": 8,
                "stdio_handle_list": [input_handle, output_handle],
                "process_handle_basis": WAIT_BASIS}

    def launch(self, argv, cwd, environment):
        c = self.c
        command = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        block = c.create_unicode_buffer("\0".join(
            key + "=" + value for key, value in sorted(
                environment.items(), key=lambda item: item[0].upper())) + "\0\0")
        self.values.extend((command, block))
        self.create_entered = True
        # self.pi is already owned by the caller's finally. Even an exception
        # after the C call must inspect its returned original handle, not a PID.
        returned = self.k.CreateProcessW(argv[0], command, None, None, True,
            CREATION_FLAGS, c.cast(block, c.c_void_p), cwd,
            c.cast(c.byref(self.si), self.k.CreateProcessW.argtypes[8]), c.byref(self.pi))
        self.create_return = int(returned)
        self._ok(returned, "CreateProcessW")
        self.started = True

    def identity(self):
        c, w = self.c, self.w
        handle = self.process_handle()
        need(handle > 0, "ORIGINAL_PROCESS_HANDLE")
        pid = int(self.k.GetProcessId(handle))
        need(pid == self.process_id() and pid > 0, "HANDLE_PID")
        times = [w.FILETIME() for _ in range(4)]
        self._ok(self.k.GetProcessTimes(handle, *[c.byref(x) for x in times]),
                 "GetProcessTimes")
        ticks = (int(times[0].dwHighDateTime) << 32) | int(times[0].dwLowDateTime)
        size = w.DWORD(32768)
        image = c.create_unicode_buffer(size.value)
        self._ok(self.k.QueryFullProcessImageNameW(handle, 0, image, c.byref(size)),
                 "QueryFullProcessImageNameW")
        member = w.BOOL()
        self._ok(self.k.IsProcessInJob(handle, self.job, c.byref(member)), "IsProcessInJob")
        return {"basis": WAIT_BASIS, "pid": pid, "process_handle": handle,
                "thread_id": int(self.pi.dwThreadId), "creation_filetime_100ns": ticks,
                "image_path": image.value, "observed_at_utc": utc(),
                "is_process_in_this_job": bool(member.value),
                "job_handle": self.job}

    def wait_once(self):
        status = self.win.WaitForSingleObject(self.process_handle(), 10000)
        need(type(status) is int, "NATIVE_WAIT_STATUS_TYPE")
        if status == 258:
            return None
        need(status == 0, "NATIVE_WAIT_NOT_SIGNALED")
        actual = self.win.GetExitCodeProcess(self.process_handle())
        need(type(actual) is int and 0 <= actual <= 0xFFFFFFFF, "NATIVE_DWORD")
        # 259 is a valid observed exit DWORD after a signaled original handle.
        return actual

    def query(self):
        c, w = self.c, self.w
        need(self.job > 0, "ORIGINAL_JOB_HANDLE")
        before = utc()
        accounting, limits = self.AC(), self.LI()
        alen, llen = w.DWORD(), w.DWORD()
        self._ok(self.k.QueryInformationJobObject(self.job, 1, c.byref(accounting),
            c.sizeof(accounting), c.byref(alen)), "QueryJobAccounting")
        self._ok(self.k.QueryInformationJobObject(self.job, 2, c.byref(limits),
            c.sizeof(limits), c.byref(llen)), "QueryJobLimits")
        return {"schema": QUERY_SCHEMA, "basis": "ORIGINAL_CREATEJOB_HANDLE",
                "job_handle": self.job, "pointer_bytes": 8,
                "accounting_class": 1, "accounting_returned_bytes": int(alen.value),
                "accounting_hex": c.string_at(c.byref(accounting), c.sizeof(accounting)).hex(),
                "limits_class": 2, "limits_returned_bytes": int(llen.value),
                "limits_hex": c.string_at(c.byref(limits), c.sizeof(limits)).hex(),
                "observed_before_utc": before, "observed_after_utc": utc()}

    def close_heads(self):
        # Native process references may keep limit-violation accounting active.
        # Close only AFTER durable actual wait; retain the original Job handle.
        for field in ("hThread", "hProcess"):
            handle = int(getattr(self.pi, field) or 0)
            if not handle:
                continue
            setattr(self.pi, field, None)  # No automatic retry of an uncertain close.
            item = {"role": field, "handle": handle, "entered": True, "returned": False}
            try:
                self.win.CloseHandle(handle)
                item["returned"] = True
            except BaseException as exc:
                item["error"] = type(exc).__name__ + ":" + str(exc)
            self.close_observations.append(item)
        return list(self.close_observations)

    def close_after_zero(self):
        # No KILL_ON_CLOSE was ever set. Caller has a durable empty-members query.
        # This closes only this owner's handles, never a file resource lock.
        errors = []
        if self.attributes_initialized:
            self.attributes_initialized = False
            try:
                self.k.DeleteProcThreadAttributeList(self.attributes)
            except BaseException as exc:
                errors.append(type(exc).__name__ + ":" + str(exc))
        for field in ("stdin_fd", "log_fd"):
            fd = getattr(self, field)
            if fd is not None:
                setattr(self, field, None)
                try:
                    os.close(fd)
                except BaseException as exc:
                    errors.append(type(exc).__name__ + ":" + str(exc))
        if self.job:
            handle, self.job = self.job, 0
            try:
                self.win.CloseHandle(handle)
            except BaseException as exc:
                errors.append(type(exc).__name__ + ":" + str(exc))
        return errors


def _native_owner():
    return _WindowsJob()


def _make_subject(root, spec, environment, binding):
    need(type(binding) is dict and set(binding) == {"build_id", "content_key",
        "inputs_sha256", "executable", "implementation"}, "BINDING_FIELDS")
    need(type(binding["build_id"]) is str and BUILD.fullmatch(binding["build_id"])
         and binding["build_id"] not in (".", ".."), "BUILD_ID")
    need(all(type(binding[k]) is str and SHA.fullmatch(binding[k])
             for k in ("content_key", "inputs_sha256")), "INPUT_DIGEST")
    need(type(spec) is dict and set(spec) == {"role", "argv"}
         and type(spec["role"]) is str and bool(spec["role"])
         and type(spec["argv"]) is list and bool(spec["argv"])
         and all(type(v) is str and v and "\0" not in v for v in spec["argv"]),
         "COMMAND_SPEC")
    need(type(environment) is dict and bool(environment)
         and all(type(k) is str and k and "=" not in k and "\0" not in k
                 and type(v) is str and "\0" not in v for k, v in environment.items())
         and len({k.upper() for k in environment}) == len(environment)
         and environment.get("LEAN_NUM_THREADS") == "1", "EXPLICIT_ENVIRONMENT")
    need(Path(spec["argv"][0]).is_absolute()
         and os.path.normcase(str(Path(spec["argv"][0]))) ==
             os.path.normcase(binding["executable"]["path"]), "PINNED_EXECUTABLE")
    need(os.path.normcase(str(Path(__file__).absolute())) ==
         os.path.normcase(binding["implementation"]["path"]), "IMPLEMENTATION_ORIGIN")
    _read_ref(binding["executable"], 512 * 1024 * 1024)
    _read_ref(binding["implementation"])
    return {"schema": SUBJECT_SCHEMA, "scope": SCOPE, "binding": binding,
            "spec": spec, "cwd": str(root), "environment_sha256": digest(environment),
            "creation_flags": CREATION_FLAGS, "attributes": [JOB_LIST, HANDLE_LIST],
            "claims": dict(CLAIMS), "debts": list(DEBTS)}


def _prepare_member_attempt(root, spec, environment, binding):
    """Freeze the caller inputs and create the one-shot immutable subject before native ownership."""
    root = _plain(Path(root).absolute())
    # Freeze caller-owned containers before validation; do not follow later edits.
    spec, environment, binding = (_json(canonical(value)) for value in (spec, environment, binding))
    subject = _make_subject(root, spec, environment, binding)
    subject_sha = digest(subject)
    parent = _plain(root / ".coord/job_members")
    parent.mkdir(parents=True, exist_ok=True)
    attempt = _plain(parent / binding["build_id"])
    attempt.mkdir()  # One-shot: never reuse/clean/retry another attempt.
    subject_ref = _new_json(attempt / "SUBJECT.json", subject)
    return root, spec, environment, binding, subject_sha, attempt, subject_ref


def _publish_member_observation_evidence(
        attempt, binding, notes, subject_sha, launch_entered, confirmed, before, after,
        identity, close_heads, launch_ref, log_ref):
    """Recheck input bytes and bind launch and raw evidence only after native ownership is closed."""
    inputs_current = False
    try:
        _read_ref(binding["executable"], 512 * 1024 * 1024)
        _read_ref(binding["implementation"])
        inputs_current = True
    except BaseException as exc:
        _note(notes, "CURRENT_INPUTS", exc)
    try:
        launch_ref = _new_json(attempt / "LAUNCH.json", {
            "schema": "ARCH2_JOB_MEMBERS_LAUNCH_V1", "subject_sha256": subject_sha,
            "create_entered": launch_entered, "create_return_confirmed": confirmed,
            "before_utc": before, "after_utc": after, "identity": identity,
            "head_handle_close_observations": close_heads})
    except BaseException as exc:
        _note(notes, "LAUNCH_EVIDENCE", exc)
    try:
        log_ref = _reference(attempt / "raw.log", 64 * 1024 * 1024)
    except BaseException as exc:
        _note(notes, "RAW_LOG_BINDING", exc)
    return inputs_current, launch_ref, log_ref



def record_job_members(root, spec, environment, binding):
    """One prospective observation, not a broker or permission-grant interface.

    The integrating caller must have its own exact Main authorization. This
    library does not read grants or enable any current route. Output is a new
    .coord/job_members/<build_id> directory. Existing attempts always refuse.
    """
    root, spec, environment, binding, subject_sha, attempt, subject_ref = _prepare_member_attempt(
        root, spec, environment, binding)
    owner = None
    log = None
    ready = identity = before = after = None
    actual = None
    head_handle = 0
    pid = 0
    wait_ref = member_ref = launch_ref = ready_ref = log_ref = intent_ref = None
    wait_raw = member_raw = None
    wait_owner, member_owner = {}, {}
    notes = {"count": 0, "first": []}
    launch_entered = False
    confirmed = False
    close_heads = []
    query_count = 0
    wait_timeouts = 0
    terminal_query = None
    try:
        log = (attempt / "raw.log").open("xb")
        owner = _native_owner()
        setup = owner.prepare(log.fileno())
        initial = owner.query()
        decoded = decode_query(initial)
        need(decoded["accounting"]["TotalProcesses"] == 0
             and decoded["accounting"]["ActiveProcesses"] == 0
             and decoded["limits"]["LimitFlags"] == 0, "NEW_EMPTY_UNLIMITED_JOB")
        ready = {"schema": "ARCH2_JOB_MEMBERS_READY_V1", "subject_sha256": subject_sha,
                 "setup": setup, "initial_query": initial}
        ready_ref = _new_json(attempt / "READY.json", ready)
        # Recheck actual source/executable bytes before the sole native call.
        _read_ref(binding["executable"], 512 * 1024 * 1024)
        _read_ref(binding["implementation"])
        intent_ref = _new_json(attempt / "CREATE_INTENT.json", {
            "schema": "ARCH2_JOB_MEMBERS_CREATE_INTENT_V1",
            "subject_sha256": subject_sha, "ready": ready_ref,
            "status": "UNKNOWN_UNTIL_ORIGINAL_WAIT_AND_MEMBER_RECEIPTS",
            "claims": dict(CLAIMS), "debts": list(DEBTS)})
        before = utc()
        launch_entered = True
        owner.launch(spec["argv"], str(root), environment)
        confirmed = True
        after = utc()
        identity = owner.identity()
        _validate_launch_identity(identity, setup, initial, before, after, binding)
    except BaseException as exc:
        _note(notes, "PREPARE_CREATE_OR_IDENTITY", exc)
    finally:
        # Active before owner.launch/CreateProcessW. Every loop operation is inside
        # its BaseException guard; no clock/log/path exception abandons a handle.
        while owner is not None and wait_ref is None:
            try:
                handle = owner.process_handle()
                if not handle:
                    break  # Not evidence of exit. Final status remains UNKNOWN/not-started.
                head_handle = handle
                pid = owner.process_id()
                if actual is None:
                    value = owner.wait_once()
                    if value is None:
                        wait_timeouts += 1
                        continue
                    need(type(value) is int and 0 <= value <= 0xFFFFFFFF, "EXACT_NATIVE_INTEGER")
                    actual = value  # First truth before any clock/hash/report call.
                if wait_raw is None:
                    wait_raw = _payload({"schema": WAIT_SCHEMA, "basis": WAIT_BASIS,
                        "subject_sha256": subject_sha, "process_handle": head_handle,
                        "pid": pid, "creation_filetime_100ns":
                            identity.get("creation_filetime_100ns") if identity else None,
                        "wait_status": 0, "actual_exit_dword": actual,
                        "returncode_kind": "ACTUAL_ORIGINAL_NATIVE_PROCESS_EXIT"})
                wait_ref = _persist(attempt / "WAIT.json", wait_raw, wait_owner)
            except BaseException as exc:
                _note(notes, "ORIGINAL_NATIVE_WAIT_OR_DURABILITY", exc)
                _pause()
        if wait_ref is not None:
            try:
                close_heads = owner.close_heads()
                need(all(v["returned"] is True for v in close_heads), "HEAD_HANDLE_CLOSE_UNKNOWN")
            except BaseException as exc:
                _note(notes, "POST_WAIT_HEAD_CLOSE", exc)
        # Original Job stays owned even after head exit. Neither head wait nor a
        # failed query is a zero member count. No timeout/kill/reopen fallback.
        while owner is not None and member_ref is None:
            try:
                if not owner.job_handle():
                    break
                if member_raw is None:
                    candidate = owner.query()
                    query_count += 1
                    decoded = decode_query(candidate)
                    need(decoded["limits"]["LimitFlags"] == 0, "JOB_LIMITS_CHANGED")
                    if decoded["accounting"]["ActiveProcesses"] != 0:
                        _pause()
                        continue
                    terminal_query = candidate
                    member_raw = _payload({"schema": "ARCH2_JOB_MEMBERS_ZERO_V1",
                        "subject_sha256": subject_sha, "query": candidate,
                        "scope": SCOPE, "claims": dict(CLAIMS), "debts": list(DEBTS)})
                member_ref = _persist(attempt / "MEMBERS.json", member_raw, member_owner)
            except BaseException as exc:
                _note(notes, "JOB_QUERY_OR_DURABILITY_UNKNOWN", exc)
                _pause()
        if owner is not None and member_ref is not None:
            try:
                errors = owner.close_after_zero()
                need(not errors, "OWNER_CLOSE_UNKNOWN:" + repr(errors))
            except BaseException as exc:
                _note(notes, "POST_MEMBER_ZERO_OWNER_CLOSE", exc)
        if log is not None:
            try:
                log.flush()
                os.fsync(log.fileno())
                log.close()
            except BaseException as exc:
                _note(notes, "LOG_CLOSE", exc)
    inputs_current, launch_ref, log_ref = _publish_member_observation_evidence(
        attempt, binding, notes, subject_sha, launch_entered, confirmed, before, after,
        identity, close_heads, launch_ref, log_ref)
    qualified = bool(confirmed and identity and identity["is_process_in_this_job"] is True
        and actual is not None and wait_ref and member_ref and ready_ref and intent_ref and launch_ref
        and log_ref and inputs_current and notes["count"] == 0
        and terminal_query and decode_query(terminal_query)["accounting"]["TotalProcesses"] >= 1)
    result = {"schema": RESULT_SCHEMA, "scope": SCOPE, "subject": subject_ref,
        "subject_sha256": subject_sha, "ready": ready_ref, "create_intent": intent_ref, "launch": launch_ref,
        "original_wait": wait_ref, "members": member_ref, "raw": log_ref,
        "create_entered": launch_entered, "create_return_confirmed": confirmed,
        "actual_exit_dword": actual, "job_member_zero_observed": member_ref is not None,
        "member_observation_qualified": qualified, "inputs_current": inputs_current,
        "wait_timeout_count": wait_timeouts, "member_query_count": query_count,
        "diagnostics": notes, "claims": dict(CLAIMS), "debts": list(DEBTS),
        "status": "MEMBER_OBSERVATION_ONLY" if qualified else "UNKNOWN_OR_UNQUALIFIED"}
    result_ref = None
    try:
        result_ref = _new_json(attempt / "RESULT.json", result)
    except BaseException as exc:
        # The immutable wait/member evidence stays unchanged. No synthesized rc.
        _note(notes, "RESULT_DURABILITY", exc)
        result["member_observation_qualified"] = False
        result["status"] = "UNKNOWN_OR_UNQUALIFIED"
    return {"result": result, "reference": result_ref}


def validate_job_member_record(root, reference, expected_subject):
    """Validate only the strict member-observation chain, with current bindings.

    Trusted producer/provenance is a caller obligation. Rehashing arbitrary JSON
    cannot create a genuine OS observation; this API is not an authorization or
    cryptographic attestation system and never permits resource release.
    """
    root = _plain(Path(root).absolute())
    need(type(expected_subject) is dict and expected_subject.get("schema") == SUBJECT_SCHEMA,
         "EXPECTED_SUBJECT")
    binding = expected_subject["binding"]
    expected_path = root / ".coord/job_members" / binding["build_id"] / "RESULT.json"
    need(reference["path"] == str(expected_path), "CANONICAL_RESULT_PATH")
    result = _json(_read_ref(reference))
    need(set(result) == {"schema", "scope", "subject", "subject_sha256", "ready", "create_intent", "launch",
        "original_wait", "members", "raw", "create_entered", "create_return_confirmed",
        "actual_exit_dword", "job_member_zero_observed", "member_observation_qualified",
        "inputs_current", "wait_timeout_count", "member_query_count", "diagnostics",
        "claims", "debts", "status"}, "RESULT_FIELDS")
    need(result["schema"] == RESULT_SCHEMA and result["scope"] == SCOPE
         and _claim_values(result["claims"]) and result["debts"] == list(DEBTS),
         "MEMBERS_ONLY_NO_PROMOTION")
    subject = _json(_read_ref(result["subject"]))
    need(canonical(subject) == canonical(expected_subject) and result["subject_sha256"] == digest(subject),
         "EXACT_SUBJECT")
    need(_claim_values(subject["claims"]) and subject["debts"] == list(DEBTS)
         and subject["scope"] == SCOPE and subject["attributes"] == [JOB_LIST, HANDLE_LIST]
         and subject["creation_flags"] == CREATION_FLAGS, "SUBJECT_SCOPE")
    for key, leaf in (("subject", "SUBJECT.json"), ("ready", "READY.json"),
                     ("create_intent", "CREATE_INTENT.json"), ("launch", "LAUNCH.json"), ("original_wait", "WAIT.json"),
                     ("members", "MEMBERS.json"), ("raw", "raw.log")):
        need(type(result[key]) is dict and result[key]["path"] == str(expected_path.with_name(leaf)),
             "EVIDENCE_ROLE:" + key)
    intent = _json(_read_ref(result["create_intent"]))
    ready = _json(_read_ref(result["ready"]))
    launch = _json(_read_ref(result["launch"]))
    wait = _json(_read_ref(result["original_wait"]))
    members = _json(_read_ref(result["members"]))
    _read_ref(result["raw"], 64 * 1024 * 1024)
    sh = digest(subject)
    need(type(ready) is dict and set(ready) ==
         {"schema", "subject_sha256", "setup", "initial_query"}, "READY_FIELDS")
    need(type(intent) is dict and set(intent) ==
         {"schema", "subject_sha256", "ready", "status", "claims", "debts"}
         and intent["schema"] == "ARCH2_JOB_MEMBERS_CREATE_INTENT_V1"
         and intent["subject_sha256"] == sh and intent["ready"] == result["ready"]
         and intent["status"] == "UNKNOWN_UNTIL_ORIGINAL_WAIT_AND_MEMBER_RECEIPTS"
         and _claim_values(intent["claims"]) and intent["debts"] == list(DEBTS), "DURABLE_UNKNOWN_INTENT")
    need(ready["schema"] == "ARCH2_JOB_MEMBERS_READY_V1"
         and ready["subject_sha256"] == sh, "READY_SUBJECT")
    setup = ready["setup"]
    need(set(setup) == {"job_handle", "job_name", "job_handle_inherited", "attribute_keys",
        "creation_flags", "startup_flags", "attribute_count", "pointer_bytes",
        "stdio_handle_list", "process_handle_basis"}, "SETUP_FIELDS")
    need(type(setup["job_handle"]) is int and setup["job_handle"] > 0
         and setup["job_name"] is None and setup["job_handle_inherited"] is False
         and setup["attribute_keys"] == [JOB_LIST, HANDLE_LIST]
         and setup["creation_flags"] == CREATION_FLAGS
         and setup["startup_flags"] == STARTF_USESTDHANDLES
         and type(setup["creation_flags"]) is int and type(setup["startup_flags"]) is int
         and type(setup["attribute_count"]) is int and setup["attribute_count"] == 2
         and type(setup["pointer_bytes"]) is int and setup["pointer_bytes"] == 8
         and setup["process_handle_basis"] == WAIT_BASIS
         and type(setup["stdio_handle_list"]) is list and len(setup["stdio_handle_list"]) == 2
         and all(type(x) is int and x > 0 for x in setup["stdio_handle_list"])
         and setup["job_handle"] not in setup["stdio_handle_list"], "SETUP_VALUES")
    initial = decode_query(ready["initial_query"])
    need(ready["initial_query"]["job_handle"] == setup["job_handle"]
         and initial["accounting"]["TotalProcesses"] == 0
         and initial["accounting"]["ActiveProcesses"] == 0
         and initial["limits"]["LimitFlags"] == 0, "EMPTY_BEFORE_CREATION")
    need(type(launch) is dict and set(launch) ==
         {"schema", "subject_sha256", "create_entered", "create_return_confirmed",
          "before_utc", "after_utc", "identity", "head_handle_close_observations"}, "LAUNCH_FIELDS")
    need(launch["schema"] == "ARCH2_JOB_MEMBERS_LAUNCH_V1"
         and launch["subject_sha256"] == sh
         and launch["create_entered"] is True and launch["create_return_confirmed"] is True,
         "ACTUAL_CREATE_RETURN")
    identity = launch["identity"]
    _validate_launch_identity(identity, setup, ready["initial_query"],
                              launch["before_utc"], launch["after_utc"], binding)
    need(set(wait) == {"schema", "basis", "subject_sha256", "process_handle", "pid",
        "creation_filetime_100ns", "wait_status", "actual_exit_dword", "returncode_kind"}
         and wait["schema"] == WAIT_SCHEMA and wait["basis"] == WAIT_BASIS
         and wait["subject_sha256"] == sh and type(wait["wait_status"]) is int
         and wait["wait_status"] == 0
         and all(type(wait[k]) is int and wait[k] == identity[k]
                 for k in ("process_handle", "pid", "creation_filetime_100ns"))
         and type(wait["actual_exit_dword"]) is int and 0 <= wait["actual_exit_dword"] <= 0xFFFFFFFF
         and type(result["actual_exit_dword"]) is int
         and result["actual_exit_dword"] == wait["actual_exit_dword"]
         and wait["returncode_kind"] == "ACTUAL_ORIGINAL_NATIVE_PROCESS_EXIT", "ORIGINAL_WAIT")
    need(type(members) is dict and set(members) ==
         {"schema", "subject_sha256", "query", "scope", "claims", "debts"}, "MEMBERS_FIELDS")
    need(members["schema"] == "ARCH2_JOB_MEMBERS_ZERO_V1" and members["scope"] == SCOPE
         and members["subject_sha256"] == sh and _claim_values(members["claims"])
         and members["debts"] == list(DEBTS), "MEMBERS_SCOPE")
    terminal = decode_query(members["query"])
    need(members["query"]["job_handle"] == setup["job_handle"]
         and terminal["accounting"]["ActiveProcesses"] == 0
         and terminal["accounting"]["TotalProcesses"] >= 1
         and terminal["limits"]["LimitFlags"] == 0
         and _instant(identity["observed_at_utc"]) <=
             _instant(members["query"]["observed_before_utc"]), "ZERO_MEMBERS_OBSERVATION")
    closes = launch["head_handle_close_observations"]
    need(type(closes) is list and len(closes) == 2
         and [x["role"] for x in closes] == ["hThread", "hProcess"]
         and all(type(x) is dict and set(x) == {"role", "handle", "entered", "returned"}
                 and type(x["handle"]) is int and x["handle"] > 0
                 and x["entered"] is True and x["returned"] is True for x in closes)
         and closes[1]["handle"] == identity["process_handle"], "POST_WAIT_CLOSE")
    need(result["create_entered"] is True and result["create_return_confirmed"] is True
         and result["job_member_zero_observed"] is True
         and result["member_observation_qualified"] is True and result["inputs_current"] is True
         and result["status"] == "MEMBER_OBSERVATION_ONLY"
         and type(result["diagnostics"]) is dict and set(result["diagnostics"]) == {"count", "first"}
         and type(result["diagnostics"]["count"]) is int and result["diagnostics"]["count"] == 0
         and result["diagnostics"]["first"] == []
         and type(result["wait_timeout_count"]) is int and result["wait_timeout_count"] >= 0
         and type(result["member_query_count"]) is int and result["member_query_count"] >= 1,
         "QUALIFIED_MEMBER_RECORD")
    _read_ref(binding["implementation"])
    _read_ref(binding["executable"], 512 * 1024 * 1024)
    # Return current point-observation only. No state/token/lock mutation.
    return {"scope": SCOPE, "actual_exit_dword": wait["actual_exit_dword"],
            "job_member_zero_observed": True, "claims": dict(CLAIMS), "debts": list(DEBTS),
            "observation_time": members["query"]["observed_after_utc"]}
