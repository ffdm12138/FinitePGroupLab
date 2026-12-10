"""Low-level budget checks and Windows resource primitives.

These primitives perform no work at import time. Native operations and current
borrowed-handle interval checks remain inside their explicit guarded calls.
They grant no task, Broker, ACK, build settlement, or mathematical authority.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import shutil
import subprocess
import time
import tomllib
from typing import (
    Optional,
)
import signal
import sys

import runtime_observation as _original_process

SCHEMA = "BOUNDED_BUILD_RESOURCES_V1"

SECTION = "build_resources"

INTEGER_RANGES = {
    "RESERVE_PHYSICAL_BYTES": (0, 1 << 50),
    "RESERVE_COMMIT_BYTES": (0, 1 << 50),
    "RESERVE_DISK_BYTES": (0, 1 << 50),
    "MAX_PROCESS_PRIVATE_BYTES": (16 << 20, 1 << 50),
    "MAX_JOB_PRIVATE_BYTES": (32 << 20, 1 << 50),
    "MAX_OUTPUT_BYTES": (1024, 1 << 30),
    "MAX_DURATION_SECONDS": (0, 86400),  # 0 = no wall-clock cap; memory/resource boundaries still apply
    "SAMPLE_INTERVAL_MS": (50, 10000),
    "MAX_SAMPLES": (2, 256),
    "MAX_PROCESSES": (2, 128),
    "MAX_EVIDENCE_RETRIES": (1, 10),
    "MAX_TERMINATE_PASSES": (1, 10),
}

# TerminateProcess uses this exact nonzero DWORD for a monitored resource stop.
RESOURCE_STOP_EXIT = 0xE0000001

def hidden_process_options(*, new_group=False):
    """Keep native console children on their existing streams and process handles."""
    if os.name != "nt":
        return {}
    flags = subprocess.CREATE_NO_WINDOW
    if new_group:
        flags |= subprocess.CREATE_NEW_PROCESS_GROUP
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    return {"creationflags": flags, "startupinfo": startup}

class ResourceError(ValueError):
    pass

def utc():
    return datetime.now(timezone.utc).isoformat()

def validate_budget(value):
    if type(value) is not dict or set(value) != {"SCHEMA", "ENABLED", *INTEGER_RANGES}:
        raise ResourceError("RESOURCE_POLICY_FIELDS")
    if value["SCHEMA"] != SCHEMA or value["ENABLED"] is not True:
        raise ResourceError("RESOURCE_POLICY_SCHEMA_OR_DISABLED")
    for key, (low, high) in INTEGER_RANGES.items():
        if type(value[key]) is not int or not low <= value[key] <= high:
            raise ResourceError("RESOURCE_POLICY_RANGE:" + key)
    if value["MAX_JOB_PRIVATE_BYTES"] < value["MAX_PROCESS_PRIVATE_BYTES"]:
        raise ResourceError("RESOURCE_JOB_LIMIT_BELOW_PROCESS_LIMIT")
    return dict(value)

def load_budget(root):
    raw = (Path(root) / "config/coordinator.toml").read_bytes()
    data = tomllib.loads(raw.decode("utf-8"))
    # The old V2 runner remains readable. New production enablement is explicit
    # and journaled through Main's typed policy-update request.
    section = data.get(SECTION)
    if section is None:
        return None
    return validate_budget(section)

class WindowsNative:
    """Exact Windows byte counters and an anonymous, noninheritable Job handle."""
    def __init__(self):
        if os.name != "nt" or c.sizeof(c.c_void_p) != 8:
            raise ResourceError("RESOURCE_WINDOWS_X64_REQUIRED")
        self.k = c.WinDLL("kernel32", use_last_error=True)
        self.p = c.WinDLL("psapi", use_last_error=True)
        self.job = 0
        self.supervisor_pid = os.getpid()
        class MEMORY(c.Structure):
            _fields_ = [("length", w.DWORD), ("load", w.DWORD)] + [
                (key, c.c_ulonglong) for key in ("total_phys", "avail_phys",
                "total_pagefile", "avail_pagefile", "total_virtual",
                "avail_virtual", "avail_extended_virtual")]
        class PERF(c.Structure):
            _fields_ = [("cb", w.DWORD)] + [(key, c.c_size_t) for key in (
                "commit_total", "commit_limit", "commit_peak", "physical_total",
                "physical_available", "system_cache", "kernel_total", "kernel_paged",
                "kernel_nonpaged", "page_size")] + [(key, w.DWORD) for key in (
                "handle_count", "process_count", "thread_count")]
        class PAGE(c.Structure):
            _fields_ = [("cb", w.DWORD), ("reserved", w.DWORD)] + [
                (key, c.c_size_t) for key in ("total_size", "total_in_use", "peak_usage")]
        class PMC(c.Structure):
            _fields_ = [("cb", w.DWORD), ("page_faults", w.DWORD)] + [
                (key, c.c_size_t) for key in ("peak_working_set", "working_set",
                "peak_paged", "paged", "peak_nonpaged", "nonpaged",
                "pagefile", "peak_pagefile", "private")]
        class BASIC(c.Structure):
            _fields_ = [("process_time", c.c_int64), ("job_time", c.c_int64),
                ("flags", w.DWORD), ("min_ws", c.c_size_t), ("max_ws", c.c_size_t),
                ("active_limit", w.DWORD), ("affinity", c.c_size_t),
                ("priority", w.DWORD), ("scheduling", w.DWORD)]
        class IO(c.Structure):
            _fields_ = [(key, c.c_ulonglong) for key in (
                "read_operations", "write_operations", "other_operations",
                "read_bytes", "write_bytes", "other_bytes")]
        class LIMITS(c.Structure):
            _fields_ = [("basic", BASIC), ("io", IO)] + [(key, c.c_size_t) for key in (
                "process_memory", "job_memory", "peak_process_memory", "peak_job_memory")]
        self.MEMORY, self.PERF, self.PAGE, self.PMC = MEMORY, PERF, PAGE, PMC
        self.LIMITS = LIMITS
        if [c.sizeof(x) for x in (MEMORY, PERF, PAGE, PMC, BASIC, LIMITS)] != [64, 104, 32, 80, 64, 144]:
            raise ResourceError("RESOURCE_NATIVE_LAYOUT")
        self.cb_type = c.WINFUNCTYPE(w.BOOL, c.c_void_p, c.POINTER(PAGE), w.LPCWSTR)
        def sig(lib, name, args, restype):
            fn = getattr(lib, name)
            fn.argtypes, fn.restype = args, restype
        sig(self.k, "GlobalMemoryStatusEx", [c.POINTER(MEMORY)], w.BOOL)
        sig(self.p, "GetPerformanceInfo", [c.POINTER(PERF), w.DWORD], w.BOOL)
        sig(self.p, "EnumPageFilesW", [self.cb_type, c.c_void_p], w.BOOL)
        sig(self.p, "GetProcessMemoryInfo", [w.HANDLE, c.POINTER(PMC), w.DWORD], w.BOOL)
        sig(self.k, "CreateJobObjectW", [c.c_void_p, w.LPCWSTR], w.HANDLE)
        sig(self.k, "GetCurrentProcess", [], w.HANDLE)
        sig(self.k, "GetProcessId", [w.HANDLE], w.DWORD)
        sig(self.k, "SetInformationJobObject", [w.HANDLE, c.c_int, c.c_void_p, w.DWORD], w.BOOL)
        sig(self.k, "AssignProcessToJobObject", [w.HANDLE, w.HANDLE], w.BOOL)
        sig(self.k, "QueryInformationJobObject", [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)], w.BOOL)
        sig(self.k, "IsProcessInJob", [w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)], w.BOOL)
        sig(self.k, "OpenProcess", [w.DWORD, w.BOOL, w.DWORD], w.HANDLE)
        sig(self.k, "TerminateProcess", [w.HANDLE, w.UINT], w.BOOL)
        sig(self.k, "WaitForSingleObject", [w.HANDLE, w.DWORD], w.DWORD)
        sig(self.k, "CloseHandle", [w.HANDLE], w.BOOL)

    def ok(self, value, operation):
        if not value:
            raise OSError(c.get_last_error(), operation)

    def host(self, root):
        mem, perf = self.MEMORY(), self.PERF()
        mem.length, perf.cb = c.sizeof(mem), c.sizeof(perf)
        self.ok(self.k.GlobalMemoryStatusEx(c.byref(mem)), "GlobalMemoryStatusEx")
        self.ok(self.p.GetPerformanceInfo(c.byref(perf), c.sizeof(perf)), "GetPerformanceInfo")
        pages = {"allocated": 0, "in_use": 0, "peak": 0}
        def page_cb(_ctx, info, _path):
            pages["allocated"] += int(info.contents.total_size)
            pages["in_use"] += int(info.contents.total_in_use)
            pages["peak"] += int(info.contents.peak_usage)
            return True
        callback = self.cb_type(page_cb)
        self.ok(self.p.EnumPageFilesW(callback, None), "EnumPageFilesW")
        size = int(perf.page_size)
        return {"at_utc": utc(), "physical_total_bytes": int(mem.total_phys),
            "physical_available_bytes": int(mem.avail_phys),
            "committed_bytes": int(perf.commit_total) * size,
            "commit_limit_bytes": int(perf.commit_limit) * size,
            "system_commit_historical_peak_bytes": int(perf.commit_peak) * size,
            "pagefile_allocated_bytes": pages["allocated"] * size,
            "pagefile_in_use_bytes": pages["in_use"] * size,
            "pagefile_historical_peak_bytes": pages["peak"] * size,
            "disk_free_bytes": shutil.disk_usage(root).free}

    def create_owner_job(self, budget):
        self.job = int(self.k.CreateJobObjectW(None, None) or 0)
        self.ok(self.job, "CreateJobObjectW")
        limits = self.LIMITS()
        # Memory + active-process bounds, no breakaway and no KILL_ON_CLOSE
        # (the dedicated supervisor is itself a member and must persist wait).
        limits.basic.flags = 0x100 | 0x200 | 0x8
        limits.basic.active_limit = budget["MAX_PROCESSES"]
        limits.process_memory = budget["MAX_PROCESS_PRIVATE_BYTES"]
        limits.job_memory = budget["MAX_JOB_PRIVATE_BYTES"]
        self.ok(self.k.SetInformationJobObject(self.job, 9, c.byref(limits), c.sizeof(limits)),
                "SetInformationJobObject")
        self.ok(self.k.AssignProcessToJobObject(self.job, self.k.GetCurrentProcess()),
                "AssignSupervisorToJob")
        self._member(self.k.GetCurrentProcess(), self.supervisor_pid)
        return {"job_handle_inherited": False, "job_name": None,
            "scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
            "supervisor_pid": self.supervisor_pid, "limit_flags": int(limits.basic.flags),
            "process_memory_limit_bytes": int(limits.process_memory),
            "job_memory_limit_bytes": int(limits.job_memory),
            "active_process_limit": int(limits.basic.active_limit),
            "kill_on_close": False, "breakaway_allowed": False}

    def _member(self, handle, pid):
        member = w.BOOL()
        self.ok(self.k.IsProcessInJob(handle, self.job, c.byref(member)), "IsProcessInJob")
        if not member.value or int(self.k.GetProcessId(handle)) != pid:
            raise ResourceError("RESOURCE_PROCESS_NOT_OWNED")

    def members(self, capacity):
        if not self.job:
            raise ResourceError("RESOURCE_JOB_NOT_CREATED")
        # Two DWORDs followed by an ULONG_PTR array. Strictly bounded buffer.
        buf = c.create_string_buffer(8 + capacity * c.sizeof(c.c_void_p))
        got = w.DWORD()
        self.ok(self.k.QueryInformationJobObject(self.job, 3, buf, len(buf), c.byref(got)),
                "QueryJobMembers")
        assigned, count = (w.DWORD.from_buffer(buf, off).value for off in (0, 4))
        if assigned != count or count > capacity:
            raise ResourceError("RESOURCE_JOB_MEMBERS_TRUNCATED")
        return [int(c.c_size_t.from_buffer(buf, 8 + i * 8).value) for i in range(count)]

    def job_sample(self, capacity):
        private = working = process_peak = 0
        members = self.members(capacity)
        for pid in members:
            h = self.k.OpenProcess(0x1000 | 0x0010 | 0x100000, False, pid)
            if not h:
                if c.get_last_error() == 87:  # exited during snapshot
                    continue
                self.ok(h, "OpenOwnedProcess")
            try:
                if self.k.WaitForSingleObject(h, 0) == 0:
                    continue
                self._member(h, pid)
                pm = self.PMC()
                pm.cb = c.sizeof(pm)
                self.ok(self.p.GetProcessMemoryInfo(h, c.byref(pm), c.sizeof(pm)),
                        "GetProcessMemoryInfo")
                private += int(pm.private)
                working += int(pm.working_set)
                process_peak = max(process_peak, int(pm.peak_pagefile))
            finally:
                self.k.CloseHandle(h)
        limits, got = self.LIMITS(), w.DWORD()
        self.ok(self.k.QueryInformationJobObject(self.job, 9, c.byref(limits),
                c.sizeof(limits), c.byref(got)), "QueryJobMemory")
        return {"job_member_count": len(members), "job_member_pids": members,
            "job_private_bytes": private, "job_working_set_bytes": working,
            "largest_process_peak_commit_bytes": process_peak,
            "job_peak_commit_bytes": int(limits.peak_job_memory),
            "job_peak_process_commit_bytes": int(limits.peak_process_memory)}

    def stop_descendants(self, budget):
        terminated = []
        for _ in range(budget["MAX_TERMINATE_PASSES"]):
            members = [p for p in self.members(budget["MAX_PROCESSES"])
                       if p != self.supervisor_pid]
            if not members:
                return terminated
            for pid in members:
                h = self.k.OpenProcess(0x1000 | 0x0001 | 0x100000, False, pid)
                if not h:
                    if c.get_last_error() == 87:
                        continue
                    self.ok(h, "OpenOwnedTerminationHandle")
                try:
                    # Native handle membership is checked immediately before
                    # termination. A reused/unrelated PID is never authority.
                    if self.k.WaitForSingleObject(h, 0) == 0:
                        continue
                    self._member(h, pid)
                    returned = self.k.TerminateProcess(h, RESOURCE_STOP_EXIT)
                    if not returned and self.k.WaitForSingleObject(h, 0) != 0:
                        self.ok(returned, "TerminateOwnedProcess")
                    terminated.append(pid)
                finally:
                    self.k.CloseHandle(h)
            time.sleep(min(0.05, budget["SAMPLE_INTERVAL_MS"] / 1000))
        remaining = [p for p in self.members(budget["MAX_PROCESSES"])
                     if p != self.supervisor_pid]
        if remaining:
            raise ResourceError("RESOURCE_TERMINATION_UNCONFIRMED")
        return terminated

    def close(self):
        if self.job:
            handle, self.job = self.job, 0
            self.ok(self.k.CloseHandle(handle), "CloseOwnedJobHandle")

def budget_reason(budget, sample, elapsed=0.0, output_bytes=0):
    checks = (
        (sample["physical_available_bytes"] < budget["RESERVE_PHYSICAL_BYTES"], "PHYSICAL_RESERVE"),
        (sample["commit_limit_bytes"] - sample["committed_bytes"] < budget["RESERVE_COMMIT_BYTES"], "COMMIT_RESERVE"),
        (sample["disk_free_bytes"] < budget["RESERVE_DISK_BYTES"], "DISK_RESERVE"),
        (sample.get("job_private_bytes", 0) >= budget["MAX_JOB_PRIVATE_BYTES"], "JOB_MEMORY"),
        (output_bytes > budget["MAX_OUTPUT_BYTES"], "OUTPUT_BUDGET"),
        (bool(budget["MAX_DURATION_SECONDS"]) and elapsed > budget["MAX_DURATION_SECONDS"], "TIME_BUDGET"),
    )
    return next((name for exceeded, name in checks if exceeded), None)

STILL_ACTIVE_WIN = 259
WAIT_TIMEOUT_WIN = 258

def kill_pid(pid: Optional[int]) -> None:
    """Kill a pid and its process tree. Windows: taskkill /F /T. POSIX: killpg then kill."""
    if not pid:
        return
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return
    if pid_i <= 0:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid_i), "/F", "/T"],
                **hidden_process_options(),
                capture_output=True,
                timeout=15,
            )
            return
        try:
            os.killpg(pid_i, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
        os.kill(pid_i, signal.SIGKILL)
    except Exception:
        pass

def poll_pid_exit(pid: int) -> tuple[str, Optional[int]]:
    """Non-blocking exit poll. Returns (running|exited|query_failed, rc|None).

    Windows: WaitForSingleObject(0) + GetExitCodeProcess via _winapi (ctypes
    without argtypes can treat timeout 0 as INFINITE on 64-bit).
    POSIX: waitpid(WNOHANG) when we are the parent; otherwise kill(pid, 0).
    """
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return ("query_failed", None)
    if pid_i <= 0:
        return ("query_failed", None)
    if os.name == "nt":
        try:
            import _winapi
        except ImportError:
            return ("query_failed", None)
        access = 0x00100000 | 0x00001000  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        try:
            handle = _winapi.OpenProcess(access, False, pid_i)
        except OSError:
            handle = None
        if not handle:
            try:
                handle = _winapi.OpenProcess(0x00100000, False, pid_i)
            except OSError:
                return ("query_failed", None)
        if not handle:
            return ("query_failed", None)
        try:
            wait = int(_winapi.WaitForSingleObject(handle, 0))
            if wait == int(getattr(_winapi, "WAIT_TIMEOUT", WAIT_TIMEOUT_WIN)):
                return ("running", None)
            if wait == 0xFFFFFFFF:
                return ("query_failed", None)
            try:
                rc = int(_winapi.GetExitCodeProcess(handle))
            except OSError:
                return ("query_failed", None)
            if rc == STILL_ACTIVE_WIN:
                return ("running", None)
            return ("exited", rc)
        finally:
            try:
                _winapi.CloseHandle(handle)
            except OSError:
                pass
    try:
        wpid, status = os.waitpid(pid_i, os.WNOHANG)
    except ChildProcessError:
        try:
            os.kill(pid_i, 0)
            return ("running", None)
        except ProcessLookupError:
            return ("query_failed", None)
        except PermissionError:
            return ("running", None)
        except OSError:
            return ("query_failed", None)
    except OSError:
        return ("query_failed", None)
    if wpid == 0:
        return ("running", None)
    try:
        rc = int(os.waitstatus_to_exitcode(status))
    except (ValueError, AttributeError, OSError):
        rc = int(status)
    return ("exited", rc)


CURRENT_ORIGINAL_INTERVAL_SCHEMA = "CURRENT_RETAINED_POPEN_INTERVAL_V1"


def validate_current_terminal_identity(before, after, ownership, *, pid, returncode, image):
    """Validate one current original-handle interval without changing raw API facts."""
    fields = {"schema", "handle_origin", "original_handle_value", "terminal_handle_value",
              "same_handle_object", "handle_closed", "popen_pid", "process_returncode",
              "terminal_image_state"}
    if (type(before) is not dict or type(after) is not dict or type(ownership) is not dict
            or set(ownership) != fields or ownership["schema"] != CURRENT_ORIGINAL_INTERVAL_SCHEMA
            or ownership["handle_origin"] != "BORROWED_ORIGINAL_POPEN_HANDLE"):
        raise ResourceError("CURRENT_ORIGINAL_INTERVAL_FIELDS")
    if (type(pid) is not int or not 4 < pid <= 2**32 - 1
            or type(returncode) is not int or not 0 <= returncode <= 2**32 - 1
            or type(ownership["original_handle_value"]) is not int
            or not 0 < ownership["original_handle_value"] < 2**64 - 1
            or type(ownership["terminal_handle_value"]) is not int
            or ownership["terminal_handle_value"] != ownership["original_handle_value"]
            or ownership["same_handle_object"] is not True or ownership["handle_closed"] is not False
            or type(ownership["popen_pid"]) is not int or ownership["popen_pid"] != pid
            or type(ownership["process_returncode"]) is not int
            or ownership["process_returncode"] != returncode):
        raise ResourceError("CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED")
    raw_fields = {"native_supported", "api_calls", "failures", "pid_before", "pid_after",
                  "creation_filetime_before", "creation_filetime_after", "image_path",
                  "image_utf16_units", "wait_result", "terminal_exit_code"}
    live_calls = ["GetProcessId:pid_before", "GetProcessTimes:creation_filetime_before",
                  "QueryFullProcessImageNameW", "WaitForSingleObject:zero_timeout",
                  "GetProcessId:pid_after", "GetProcessTimes:creation_filetime_after"]
    terminal_calls = live_calls[:4] + ["GetExitCodeProcess"] + live_calls[4:]
    if (set(before) != raw_fields or set(after) != raw_fields
            or before["api_calls"] != live_calls or after["api_calls"] != terminal_calls):
        raise ResourceError("CURRENT_ORIGINAL_NATIVE_FIELDS_OR_CALLS")
    if (before.get("native_supported") is not True or before.get("failures") != []
            or _original_process._validate_observation(dict(before), pid)
            or type(before.get("wait_result")) is not int or before["wait_result"] != 0x102
            or before.get("terminal_exit_code") is not None
            or Path(before["image_path"]).resolve() != Path(image).resolve()):
        raise ResourceError("CURRENT_LIVE_ORIGINAL_IMAGE_REQUIRED")
    creation = before["creation_filetime_before"]
    if (after.get("native_supported") is not True
            or any(type(after.get(key)) is not int or after[key] != pid
                   for key in ("pid_before", "pid_after"))
            or any(type(after.get(key)) is not int or after[key] != creation
                   for key in ("creation_filetime_before", "creation_filetime_after"))
            or type(after.get("wait_result")) is not int or after["wait_result"] != 0
            or type(after.get("terminal_exit_code")) is not int
            or after["terminal_exit_code"] != returncode):
        raise ResourceError("CURRENT_TERMINAL_PID_CREATION_OR_EXIT_CHANGED")
    if after.get("failures") == []:
        if (_original_process._validate_observation(dict(after), pid)
                or after["image_path"] != before["image_path"]):
            raise ResourceError("CURRENT_TERMINAL_IMAGE_CHANGED")
        state = "OBSERVED"
    elif (after.get("failures") == [{"operation": "QueryFullProcessImageNameW",
                                   "reason": "API_RETURNED_FAILURE", "winerror": 31}]
            and after.get("image_path") is None and after.get("image_utf16_units") is None):
        state = "UNAVAILABLE_AFTER_TERMINATION_ERROR_31"
    else:
        raise ResourceError("CURRENT_TERMINAL_NATIVE_QUERY_FAILED")
    if ownership["terminal_image_state"] != state:
        raise ResourceError("CURRENT_TERMINAL_IMAGE_STATE_CHANGED")
    return state


def capture_current_terminal_identity(proc, handle, handle_value, pid, before, after, returncode):
    """Borrow the still-owned original Popen handle; never open, wait, close or repair it."""
    if not isinstance(proc, subprocess.Popen):
        raise ResourceError("CURRENT_ACTUAL_ORIGINAL_POPEN_REQUIRED")
    current_handle = getattr(proc, "_handle", None)
    ownership = {
        "schema": CURRENT_ORIGINAL_INTERVAL_SCHEMA,
        "handle_origin": "BORROWED_ORIGINAL_POPEN_HANDLE",
        "original_handle_value": handle_value,
        "terminal_handle_value": int(current_handle) if current_handle is not None else 0,
        "same_handle_object": current_handle is handle,
        "handle_closed": getattr(handle, "closed", True),
        "popen_pid": proc.pid,
        "process_returncode": proc.returncode,
        "terminal_image_state": ("OBSERVED" if after.get("failures") == []
                                 else "UNAVAILABLE_AFTER_TERMINATION_ERROR_31"),
    }
    validate_current_terminal_identity(before, after, ownership, pid=pid, returncode=returncode,
                                       image=sys.executable)
    return ownership
