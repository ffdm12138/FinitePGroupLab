"""Bounded interactive-desktop observer for two read-only Main coordinator controls.

Print a JSON receipt to stdout. The caller chooses a safe, exclusive receipt file.
The exit status returned for a completed command is the original process exit.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from build_resources import WindowsNative, hidden_process_options


ROOT = Path(__file__).resolve().parents[2]
COMMANDS = {
    "status": ("status", "--actor", "main"),
    "missing": ("show", "TASK-R125-OBSERVER-NEGATIVE-DOES-NOT-EXIST"),
}
CONSOLES = {"consolewindowclass", "cascadia_hosting_window_class", "pseudoconsolewindow"}
RESERVE = 3 << 30
SHOW = 0x8002
CREATE_SUSPENDED = 4
K = C.WinDLL("kernel32", use_last_error=True)
U = C.WinDLL("user32", use_last_error=True)
HOOKPROC = C.WINFUNCTYPE(None, W.HANDLE, W.DWORD, W.HWND, W.LONG, W.LONG, W.DWORD, W.DWORD)


def binding(dll, name, args, result):
    fn = getattr(dll, name)
    fn.argtypes = args
    fn.restype = result
    return fn


def checked(result):
    if not result:
        raise C.WinError(C.get_last_error())
    return result


open_process = binding(K, "OpenProcess", [W.DWORD, W.BOOL, W.DWORD], W.HANDLE)
close_handle = binding(K, "CloseHandle", [W.HANDLE], W.BOOL)
times = binding(K, "GetProcessTimes", [W.HANDLE] + [C.POINTER(W.FILETIME)] * 4, W.BOOL)
session_id = binding(K, "ProcessIdToSessionId", [W.DWORD, C.POINTER(W.DWORD)], W.BOOL)
image_name = binding(K, "QueryFullProcessImageNameW", [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)], W.BOOL)
is_member = binding(K, "IsProcessInJob", [W.HANDLE, W.HANDLE, C.POINTER(W.BOOL)], W.BOOL)
active_session = binding(K, "WTSGetActiveConsoleSessionId", [], W.DWORD)
ticks = binding(K, "GetTickCount64", [], C.c_uint64)
window_pid = binding(U, "GetWindowThreadProcessId", [W.HWND, C.POINTER(W.DWORD)], W.DWORD)
get_class = binding(U, "GetClassNameW", [W.HWND, W.LPWSTR, C.c_int], C.c_int)
visible = binding(U, "IsWindowVisible", [W.HWND], W.BOOL)
install_hook = binding(U, "SetWinEventHook", [W.DWORD, W.DWORD, W.HMODULE, HOOKPROC, W.DWORD, W.DWORD, W.DWORD], W.HANDLE)
unhook = binding(U, "UnhookWinEvent", [W.HANDLE], W.BOOL)
create_window = binding(U, "CreateWindowExW", [W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD] + [C.c_int]*4 + [W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID], W.HWND)
show_window = binding(U, "ShowWindow", [W.HWND, C.c_int], W.BOOL)
destroy_window = binding(U, "DestroyWindow", [W.HWND], W.BOOL)
peek = binding(U, "PeekMessageW", [C.POINTER(W.MSG), W.HWND, W.UINT, W.UINT, W.UINT], W.BOOL)
dispatch = binding(U, "DispatchMessageW", [C.POINTER(W.MSG)], C.c_ssize_t)


def process_identity(pid, job):
    handle = open_process(0x1000, False, pid)
    if not handle:
        return {"pid": pid, "in_job": None, "status": "UNKNOWN_OPEN", "winerror": C.get_last_error()}
    try:
        stamp = [W.FILETIME() for _ in range(4)]
        checked(times(handle, *map(C.byref, stamp)))
        sid, member = W.DWORD(), W.BOOL()
        checked(session_id(pid, C.byref(sid)))
        checked(is_member(handle, job, C.byref(member)))
        image = C.create_unicode_buffer(32768)
        size = W.DWORD(len(image))
        checked(image_name(handle, 0, image, C.byref(size)))
        return {"pid": pid, "creation_filetime": stamp[0].dwHighDateTime << 32 | stamp[0].dwLowDateTime,
                "basename": Path(image.value).name, "session": sid.value,
                "in_job": bool(member.value), "status": "OBSERVED"}
    except OSError as exc:
        return {"pid": pid, "in_job": None, "status": "UNKNOWN_QUERY", "winerror": exc.winerror}
    finally:
        close_handle(handle)


def pump(seconds):
    end = time.monotonic() + seconds
    message = W.MSG()
    while time.monotonic() < end:
        for _ in range(128):
            if not peek(C.byref(message), None, 0, 0, 1):
                break
            dispatch(C.byref(message))
        time.sleep(.003)


class Desktop:
    def __init__(self, job):
        self.job = job
        self.events = []
        self.unknown_class = 0
        self.dropped = 0
        self.errors = 0
        self.calibration = 0
        self.hwnd = None
        self.callback = HOOKPROC(self.observe)

    def observe(self, _hook, event, hwnd, obj, child, thread, tick):
        if not hwnd or obj or child:
            return
        try:
            if hwnd == self.hwnd:
                self.calibration += 1
                return
            cls = C.create_unicode_buffer(128)
            if not get_class(hwnd, cls, len(cls)):
                self.unknown_class += 1
                return
            if cls.value.lower() not in CONSOLES:
                return
            if len(self.events) >= 256:
                self.dropped += 1
                return
            pid = W.DWORD()
            tid = window_pid(hwnd, C.byref(pid))
            now_ticks, now_ns = ticks(), time.time_ns()
            identity = process_identity(pid.value, self.job)
            again = W.DWORD()
            stable = bool(tid and tid == thread and tid == window_pid(hwnd, C.byref(again)) and pid.value == again.value)
            at_callback = bool(visible(hwnd))
            self.events.append({"event": event, "hwnd": int(hwnd), "class": cls.value, "thread_id": thread,
                                "event_tick32": tick, "receive_tick64": now_ticks, "receive_utc_ns": now_ns,
                                "visible_at_callback": at_callback, "stable_recheck": stable,
                                "identity": identity, "window_server_in_job": identity["in_job"] if stable else None,
                                "terminal_client_in_job": None})
        except Exception:
            self.errors += 1

    def __enter__(self):
        self.hook = checked(install_hook(SHOW, SHOW, None, self.callback, 0, 0, 0))
        try:
            self.hwnd = checked(create_window(0x08000080, "STATIC", "", 0x80000000,
                                               -30000, -30000, 1, 1, None, None, None, None))
            show_window(self.hwnd, 4)
            pump(.28)
            if self.calibration == 0:
                raise RuntimeError("CALIBRATION_EVENT_MISSING")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *exc):
        unhook(self.hook)
        if self.hwnd:
            destroy_window(self.hwnd)


class ThreadEntry(C.Structure):
    _fields_ = [(k, W.DWORD) for k in ("size", "usage", "tid", "owner_pid")] + [
        ("base", W.LONG), ("delta", W.LONG), ("flags", W.DWORD)]


def resume_primary(pid):
    # Popen closes its original thread handle. Only a suspended, not-yet-run
    # process with exactly one owned thread is eligible for this handshake.
    snap = binding(K, "CreateToolhelp32Snapshot", [W.DWORD, W.DWORD], W.HANDLE)(4, 0)
    if snap in (None, C.c_void_p(-1).value):
        raise C.WinError(C.get_last_error())
    tids = []
    try:
        row = ThreadEntry()
        row.size = C.sizeof(row)
        first = binding(K, "Thread32First", [W.HANDLE, C.POINTER(ThreadEntry)], W.BOOL)
        more = binding(K, "Thread32Next", [W.HANDLE, C.POINTER(ThreadEntry)], W.BOOL)
        valid = checked(first(snap, C.byref(row)))
        while valid:
            if row.owner_pid == pid:
                tids.append(row.tid)
            row.size = C.sizeof(row)
            valid = more(snap, C.byref(row))
        if C.get_last_error() != 18 or len(tids) != 1:
            raise RuntimeError("SUSPENDED_PRIMARY_THREAD_UNVERIFIED")
    finally:
        close_handle(snap)
    th = checked(binding(K, "OpenThread", [W.DWORD, W.BOOL, W.DWORD], W.HANDLE)(0x802, False, tids[0]))
    try:
        if binding(K, "GetProcessIdOfThread", [W.HANDLE], W.DWORD)(th) != pid:
            raise RuntimeError("THREAD_OWNER_CHANGED")
        if binding(K, "ResumeThread", [W.HANDLE], W.DWORD)(th) != 1:
            raise RuntimeError("SUSPEND_COUNT_CHANGED")
    finally:
        close_handle(th)


def memory(native):
    mem = native.MEMORY()
    mem.length = C.sizeof(mem)
    checked(native.k.GlobalMemoryStatusEx(C.byref(mem)))
    if mem.avail_phys < RESERVE:
        raise RuntimeError("PHYSICAL_RESERVE")
    return mem.avail_phys


def observe(mode):
    args = COMMANDS[mode]
    native = WindowsNative()
    minimum = memory(native)
    native.job = checked(native.k.CreateJobObjectW(None, None))
    process = pool = None
    try:
        limits = native.LIMITS()
        limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE; no breakaway.
        checked(native.k.SetInformationJobObject(native.job, 9, C.byref(limits), C.sizeof(limits)))
        observer = process_identity(os.getpid(), native.job)
        if observer.get("session") != active_session() or observer["in_job"] is not False:
            raise RuntimeError("OBSERVER_DESKTOP_OR_JOB_UNVERIFIED")
        impossible = process_identity(0, native.job)
        if impossible["in_job"] is not None:
            raise RuntimeError("UNKNOWN_PID_MISCLASSIFIED")
        started = time.time_ns()
        with Desktop(native.job) as desktop:
            options = hidden_process_options()
            options["creationflags"] |= CREATE_SUSPENDED
            process = subprocess.Popen([sys.executable, "-B", "-X", "utf8",
                                        str(ROOT / "tools/coordinator/coord.py"), *args], shell=False,
                                       cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, **options)
            checked(native.k.AssignProcessToJobObject(native.job, int(process._handle)))
            subject = process_identity(process.pid, native.job)
            if subject.get("in_job") is not True or subject["session"] != observer["session"]:
                raise RuntimeError("SUBJECT_IDENTITY_OR_JOB_UNVERIFIED")
            minimum = min(minimum, memory(native))
            resume_primary(process.pid)
            pool = ThreadPoolExecutor(max_workers=1)
            output = pool.submit(process.communicate)
            deadline = time.monotonic() + 30
            while not output.done() or native.members(64):
                if time.monotonic() >= deadline:
                    raise TimeoutError("BOUNDED_JOB_OR_EXIT_TIMEOUT")
                minimum = min(minimum, memory(native))
                pump(.025)
            stdout, stderr = output.result()
            code = process.wait(timeout=1)
            pump(.15)
            end = time.time_ns()
            incomplete = bool(desktop.errors or desktop.dropped or desktop.unknown_class)
            return {"schema": "R125_BOUNDED_MAIN_DESKTOP_V1", "mode": mode, "args": list(args),
                    "started_utc_ns": started, "ended_utc_ns": end, "duration_s": (end - started) / 1e9,
                    "observer": observer, "unknown_pid_control": impossible, "subject": subject,
                    "creationflags": options["creationflags"], "shell": False, "exit": code,
                    "exit_basis": "ORIGINAL_POPEN_WAIT", "terminal_job_pids": native.members(64),
                    "minimum_physical_available_bytes_sampled": minimum, "calibration_show": desktop.calibration,
                    "console_show": desktop.events, "callback_errors": desktop.errors,
                    "unknown_window_class": desktop.unknown_class, "dropped_events": desktop.dropped,
                    "coverage_incomplete": incomplete,
                    "stdout_bytes": len(stdout), "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                    "stderr_bytes": len(stderr), "stderr_sha256": hashlib.sha256(stderr).hexdigest()}
    finally:
        native.close()
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=3)
        if pool is not None:
            pool.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=COMMANDS)
    result = observe(parser.parse_args().mode)
    print(json.dumps(result, ensure_ascii=True))
    sys.exit(result["exit"])
