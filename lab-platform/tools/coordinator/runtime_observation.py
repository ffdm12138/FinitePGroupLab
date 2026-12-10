"""Borrowed original-Popen-handle identity observations; no build authorization.

No process is opened by PID, launched, waited on, killed or closed here.
The caller must own the real Popen object and serialize this call before any
handle close/reassignment. Python object/type checks are not an OS trust boundary.
Only exact Main callers may associate these observations with admitted builds.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import PureWindowsPath
import os
import re
import subprocess

SCHEMA = "ORIGINAL_POPEN_HANDLE_IDENTITY_V1"
ROLES = frozenset({"SUPERVISOR", "LAKE_CHILD"})
DWORD_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
PATH_CAPACITY = 32768
ASSOCIATION_IDS = ("build_id", "task_id", "run_id")
ASSOCIATION_DIGESTS = ("acquisition_receipt_sha256", "canonical_command_sha256",
                       "content_fingerprint_sha256", "observation_spec_sha256")


class ObservationRefused(ValueError):
    """Fixed validation refusal; messages contain no caller payloads."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _public_image(value: object) -> bool:
    return (isinstance(value, str) and bool(value) and "\x00" not in value
            and len(value.encode("utf-16-le", errors="surrogatepass")) // 2 < PATH_CAPACITY
            and PureWindowsPath(value).is_absolute()
            and not any("private" in part.casefold() for part in PureWindowsPath(value).parts))


def _association(value: object) -> dict[str, str]:
    if type(value) is not dict or set(value) != set(ASSOCIATION_IDS + ASSOCIATION_DIGESTS):
        raise ObservationRefused("EXACT_ASSOCIATION_FIELDS_REQUIRED")
    for key in ASSOCIATION_IDS:
        text = value[key]
        if (not isinstance(text, str) or not 1 <= len(text) <= 256
                or not re.fullmatch(r"[A-Za-z0-9._:-]+", text)):
            raise ObservationRefused("INVALID_ASSOCIATION_ID:" + key)
    for key in ASSOCIATION_DIGESTS:
        if not isinstance(value[key], str) or not re.fullmatch(r"[0-9a-f]{64}", value[key]):
            raise ObservationRefused("INVALID_ASSOCIATION_DIGEST:" + key)
    return dict(value)


def _native_query(handle_value: int, expected_pid: int) -> dict[str, object]:
    """Fixed lazy Windows adapter; receives only a borrowed original handle."""
    result: dict[str, object] = {
        "native_supported": False, "api_calls": [], "failures": [],
        "pid_before": None, "pid_after": None,
        "creation_filetime_before": None, "creation_filetime_after": None,
        "image_path": None, "image_utf16_units": None,
        "wait_result": None, "terminal_exit_code": None,
    }
    calls, failures = result["api_calls"], result["failures"]
    stage = "LOAD_FIXED_SYSTEM_KERNEL"
    try:
        import ctypes
        from ctypes import wintypes
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            raise RuntimeError("REVIEWED_64_BIT_WINDOWS_REQUIRED")
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x00000800)
        kernel.GetProcessId.argtypes = [wintypes.HANDLE]
        kernel.GetProcessId.restype = wintypes.DWORD
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        kernel.GetProcessTimes.restype = wintypes.BOOL
        kernel.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetExitCodeProcess.restype = wintypes.BOOL
        result["native_supported"] = True
        handle = wintypes.HANDLE(handle_value)

        def failed(operation: str) -> None:
            # A failure is the event, including the diagnostic value zero.
            diagnostic = int(ctypes.get_last_error())
            failures.append({"operation": operation, "reason": "API_RETURNED_FAILURE",
                             "winerror": diagnostic})

        def process_id(label: str) -> int:
            calls.append("GetProcessId:" + label)
            value = int(kernel.GetProcessId(handle))
            result[label] = value
            if value == 0:
                failed("GetProcessId:" + label)
            elif value != expected_pid:
                failures.append({"operation": "GetProcessId:" + label,
                                 "reason": "HANDLE_PID_MISMATCH"})
            return value

        def creation_time(label: str) -> None:
            fields = [wintypes.FILETIME() for _ in range(4)]
            calls.append("GetProcessTimes:" + label)
            if kernel.GetProcessTimes(handle, *(ctypes.byref(item) for item in fields)):
                result[label] = (int(fields[0].dwHighDateTime) << 32) | int(fields[0].dwLowDateTime)
            else:
                failed("GetProcessTimes:" + label)

        stage = "QUERY_ORIGINAL_HANDLE"
        if process_id("pid_before") != expected_pid:
            return result
        creation_time("creation_filetime_before")
        image = ctypes.create_unicode_buffer(PATH_CAPACITY)
        length = wintypes.DWORD(PATH_CAPACITY)
        calls.append("QueryFullProcessImageNameW")
        if kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(length)):
            result["image_utf16_units"] = int(length.value)
            if 0 < length.value < PATH_CAPACITY and _public_image(image.value):
                result["image_path"] = image.value
            else:
                failures.append({"operation": "QueryFullProcessImageNameW",
                                 "reason": "IMAGE_EMPTY_TRUNCATED_NONABSOLUTE_OR_PRIVATE"})
        else:
            failed("QueryFullProcessImageNameW")
        calls.append("WaitForSingleObject:zero_timeout")
        wait_result = int(kernel.WaitForSingleObject(handle, 0))
        result["wait_result"] = wait_result
        if wait_result == 0:
            code = wintypes.DWORD()
            calls.append("GetExitCodeProcess")
            if kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
                result["terminal_exit_code"] = int(code.value)
            else:
                failed("GetExitCodeProcess")
        elif wait_result != 0x102:
            failed("WaitForSingleObject")
        process_id("pid_after")
        # A planned stability sample, not a retry of a failed first query.
        if result["creation_filetime_before"] is not None:
            creation_time("creation_filetime_after")
    except Exception as exc:
        entry = {"operation": stage, "reason": "EXCEPTION", "type": type(exc).__name__}
        code = getattr(exc, "winerror", None)
        if type(code) is int:
            entry["winerror"] = code
        failures.append(entry)
    return result


def _validate_observation(native: dict[str, object], pid: int) -> list[dict[str, str]]:
    errors = []
    def reject(reason: str) -> None:
        errors.append({"operation": "VALIDATE_OBSERVATION", "reason": reason})
    if any(type(native.get(key)) is not int or native.get(key) != pid
           for key in ("pid_before", "pid_after")):
        reject("PID_OBSERVATIONS_DO_NOT_MATCH_ORIGINAL_POPEN")
    before = native.get("creation_filetime_before")
    after = native.get("creation_filetime_after")
    if (type(before) is not int or not 0 < before <= UINT64_MAX
            or type(after) is not int or before != after):
        reject("CREATION_ID_MISSING_INVALID_OR_CHANGED")
    image = native.get("image_path")
    units = native.get("image_utf16_units")
    if not _public_image(image):
        # Never return a private or unbounded path even from a malformed adapter.
        native["image_path"] = None
        reject("PUBLIC_BOUNDED_IMAGE_REQUIRED")
    elif (type(units) is not int or not 0 < units < PATH_CAPACITY
          or units != len(image.encode("utf-16-le", errors="surrogatepass")) // 2):
        reject("IMAGE_LENGTH_INCONSISTENT")
    wait = native.get("wait_result")
    code = native.get("terminal_exit_code")
    if type(wait) is not int or wait not in (0, 0x102):
        reject("TERMINAL_STATE_UNOBSERVED")
    elif wait == 0 and (type(code) is not int or not 0 <= code <= DWORD_MAX):
        reject("TERMINAL_EXIT_CODE_UNOBSERVED")
    elif wait == 0x102 and code is not None:
        reject("RUNNING_PROCESS_CANNOT_HAVE_OBSERVED_TERMINAL_CODE")
    return errors


def capture_original_popen_identity(
    proc: subprocess.Popen, *, role: str, association: dict[str, str]
) -> dict[str, object]:
    """Observe the caller-owned original handle; return data, never close it.

    LAKE_CHILD denotes the immediate child of the canonical Lake invocation,
    not proof of its final executable, descendants or effective runtime closure.
    Association syntax is checked here; Main admission/authentication is external.
    """
    result: dict[str, object] = {
        "schema": SCHEMA, "status": "REFUSED", "role": None,
        "owner_pid": os.getpid(), "popen_pid": None, "association": {},
        "started_at_utc": _utc(), "finished_at_utc": None, "native": None,
        "failures": [], "handle_origin": "BORROWED_ORIGINAL_POPEN_HANDLE",
        "helper_closes_handle": False, "helper_mutates_popen": False,
        "main_admission_validated_by_helper": False,
        "file_contents_observed": False, "full_loader_history_observed": False,
        "descendant_lifecycle_observed": False, "target_environment_observed": False,
        "runtime_qualified": False, "baseline_qualified": False,
        "proof_kind": "NONE", "discharged_obligations": [], "A": [],
    }
    validated = False
    try:
        if role not in ROLES:
            raise ObservationRefused("UNKNOWN_PROCESS_ROLE")
        result["role"] = role
        result["association"] = _association(association)
        if not isinstance(proc, subprocess.Popen):
            raise ObservationRefused("ACTUAL_POPEN_OBJECT_REQUIRED")
        pid = proc.pid
        if type(pid) is not int or not 4 < pid <= DWORD_MAX:
            raise ObservationRefused("PID_OUTSIDE_DWORD_DOMAIN")
        result["popen_pid"] = pid
        handle = getattr(proc, "_handle", None)
        if handle is None or isinstance(handle, bool):
            raise ObservationRefused("ORIGINAL_HANDLE_UNAVAILABLE")
        value = int(handle)
        if not 0 < value < UINT64_MAX:
            raise ObservationRefused("ORIGINAL_HANDLE_INVALID")
        validated = True
        if os.name != "nt":
            result["status"] = "UNSUPPORTED"
            result["failures"].append({"operation": "PLATFORM", "reason": "WINDOWS_REQUIRED"})
            return result
        native = _native_query(value, pid)
        if type(native) is not dict or type(native.get("failures")) is not list:
            raise ObservationRefused("MALFORMED_NATIVE_RESULT")
        result["native"] = native
        failures = list(native["failures"])
        failures.extend(_validate_observation(native, pid))
        if getattr(proc, "_handle", None) is not handle or proc.pid != pid:
            failures.append({"operation": "OWNER_HANDLE", "reason": "POpen_IDENTITY_CHANGED_DURING_OBSERVATION"})
        result["failures"] = failures
        if native.get("native_supported") is not True:
            result["status"] = "UNSUPPORTED"
        else:
            result["status"] = "OBSERVED" if not failures else "PARTIAL"
    except Exception as exc:
        result["status"] = "PARTIAL" if validated else "REFUSED"
        failure = {"operation": "CAPTURE", "reason": type(exc).__name__}
        # Validation messages are fixed field names, not caller payloads.
        if isinstance(exc, ObservationRefused):
            failure["detail"] = str(exc)
        code = getattr(exc, "winerror", None)
        if type(code) is int:
            failure["winerror"] = code
        result["failures"].append(failure)
    finally:
        result["finished_at_utc"] = _utc()
    return result
