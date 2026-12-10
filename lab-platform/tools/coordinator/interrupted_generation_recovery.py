"""Original process-handle identities and owned raw supervisor evidence.

These providers never settle a build, modify task state or release a resource
lock. Main-only interrupted-generation reconciliation lives in build_recovery.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat


IDENTITY_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
NULL_TERMINAL_FIELDS = ("child_returncode", "returncode", "returncode_kind",
                        "child_exit_observed_after_utc", "finished_at_utc",
                        "duration_seconds", "runner_error")
RAW_LIMIT = 64 * 1024 * 1024


def _need(condition, reason):
    if not condition:
        raise ValueError("INTERRUPTED_GENERATION_" + reason)


def _json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            _need(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    def constant(value):
        raise ValueError("INTERRUPTED_GENERATION_NONFINITE_JSON:" + value)
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs,
                       parse_constant=constant)
    _need(type(value) is dict, "JSON_OBJECT_REQUIRED")
    return value


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _utc():
    return datetime.now(timezone.utc).isoformat()


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _path(root, relative):
    _need(type(relative) is str and relative and "\\" not in relative
          and ":" not in relative and not relative.startswith("/")
          and all(part not in ("", ".", "..") for part in relative.split("/")),
          "NONCANONICAL_PATH")
    value = root / relative
    # Reject reparse points in the full existing path, including ancestors.
    for part in reversed((value, *value.parents)):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        _need(not stat.S_ISLNK(st.st_mode)
              and not getattr(st, "st_file_attributes", 0) & 0x400,
              "REPARSE_INPUT")
    _need(value.resolve() == value and value.is_relative_to(root), "PATH_ESCAPE")
    return value


def _snapshot(root, relative, limit=RAW_LIMIT):
    path = _path(root, relative)
    before = path.lstat()
    _need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit,
          "INPUT_NOT_BOUNDED_REGULAR")
    raw = path.read_bytes()
    after = path.lstat()
    _need(_identity(before) == _identity(after) and len(raw) == after.st_size,
          "INPUT_CHANGED_DURING_READ")
    return raw, _identity(after)


def _missing(root, relative):
    path = _path(root, relative)
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _write_exclusive(root, relative, value):
    path = _path(root, relative)
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                      allow_nan=False) + "\n").encode("utf-8")
    # Existing build_exit directory is required. No arbitrary path creation.
    with path.open("xb") as stream:
        _need(stream.write(raw) == len(raw), "JOURNAL_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    saved = _snapshot(root, relative)
    _need(saved[0] == raw, "JOURNAL_CHANGED_AFTER_CLOSE")
    return {"path": relative, "bytes": len(raw), "sha256": _digest(raw)}








def native_process_identity(proc):
    """Read creation identity through the actual Popen handle; no PID reopening."""
    unavailable = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "UNAVAILABLE"}
    if os.name != "nt":
        return {**unavailable, "reason": "NON_WINDOWS"}
    try:
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE(int(proc._handle))
        kernel.GetProcessId.argtypes = [wintypes.HANDLE]
        kernel.GetProcessId.restype = wintypes.DWORD
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        kernel.GetProcessTimes.restype = wintypes.BOOL
        kernel.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
        actual_pid = int(kernel.GetProcessId(handle))
        _need(type(proc.pid) is int and actual_pid == proc.pid and actual_pid > 0, "POPEN_HANDLE_PID")
        creation, exit_time, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
        _need(kernel.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_time),
              ctypes.byref(kernel_time), ctypes.byref(user_time)), "GET_PROCESS_TIMES")
        ticks = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
        _need(ticks > 0, "PROCESS_CREATION_TIME")
        size = wintypes.DWORD(32768)
        image = ctypes.create_unicode_buffer(size.value)
        _need(kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size)),
              "PROCESS_IMAGE")
        return {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
                "pid": actual_pid, "creation_filetime_100ns": ticks,
                "image_path": image.value, "observed_at_utc": _utc(),
                "basis": "ORIGINAL_POPEN_HANDLE"}
    except Exception as exc:
        return {**unavailable, "reason": type(exc).__name__ + ":" + str(exc)}


def launch_with_raw_logs(popen, argv, kwargs, root, exit_path):
    """Persist supervisor stderr/stdout and launch identity without changing ownership.

    Only canonical tree/recovery callers use this path. Post-Popen observation
    failures never escape and never transfer the process handle to another owner.
    """
    root = Path(root).resolve()
    exit_path = Path(exit_path).resolve()
    bid = exit_path.stem
    _need(re.fullmatch(r"[A-Za-z0-9._-]+", bid) is not None
          and exit_path == root / ".coord/build_exit" / (bid + ".rc"),
          "SUPERVISOR_EXIT_PATH")
    prefix = ".coord/build_exit/" + bid
    relatives = {kind: prefix + ".supervisor." + kind for kind in ("stdout", "stderr", "launch.json")}
    for relative in relatives.values():
        _need(_missing(root, relative), "SUPERVISOR_EVIDENCE_EXISTS")
    streams = []
    proc = None
    try:
        streams.append(_path(root, relatives["stdout"]).open("xb"))
        streams.append(_path(root, relatives["stderr"]).open("xb"))
        options = dict(kwargs, stdout=streams[0], stderr=streams[1])
        before = _utc()
        proc = popen(argv, **options)
    finally:
        close_errors = []
        for stream in streams:
            try:
                stream.close()  # Child inherits its own handles.
            except Exception as exc:
                close_errors.append(type(exc).__name__ + ":" + str(exc))
        if proc is None and close_errors:
            raise OSError("SUPERVISOR_RAW_CLOSE_BEFORE_LAUNCH:" + ";".join(close_errors))
    try:
        value = {"schema": "BUILD_SUPERVISOR_RAW_LAUNCH_V1", "build_id": bid,
            "supervisor_pid": proc.pid, "Main_pid": os.getpid(),
            "command": list(argv), "cwd": str(root),
            "popen_before_utc": before, "popen_after_utc": _utc(),
            "native_identity": native_process_identity(proc),
            "stdout_path": relatives["stdout"], "stderr_path": relatives["stderr"],
            "raw_handle_close_errors": close_errors,
            "child_exit_observed": False, "runtime_qualified": False, "baseline_qualified": False}
        _write_exclusive(root, relatives["launch.json"], value)
    except Exception as exc:
        import sys
        try:
            print("SUPERVISOR_LAUNCH_DIAGNOSTIC_UNAVAILABLE=" + type(exc).__name__ + ":" + str(exc),
                  file=sys.stderr, flush=True)
        except Exception:
            pass
    return proc
