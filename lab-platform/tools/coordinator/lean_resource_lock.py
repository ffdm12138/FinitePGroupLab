"""Owned Windows file mutex shared by broker, inspector and axiom checks.

The holder body stays compatible with historical BUILD records. A receipt is
an ownership observation, not an execution permission or a proof certificate.
Only a caller which already established lawful recovery may serialize a
RECOVERY_SNAPSHOT. Unknown ownership never falls back to deleting a path.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
import stat
import threading

SCHEMA = "LEAN_RESOURCE_LOCK_RECEIPT_V1"
_ID_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
_KINDS = frozenset({"ACQUIRED_HANDLE", "RECOVERY_SNAPSHOT"})


class LockError(OSError):
    """The lock operation cannot establish the required ownership."""


def _holder_bytes(holder: str) -> bytes:
    if not isinstance(holder, str) or not holder:
        raise ValueError("LOCK_HOLDER_REQUIRED")
    data = holder.encode("utf-8", errors="strict")
    if len(data) > 4096 or b"\0" in data:
        raise ValueError("LOCK_HOLDER_INVALID")
    return data


def _receipt(holder: str, values: tuple[int, int, int, int, int],
             kind: str) -> dict:
    data = _holder_bytes(holder)
    if kind not in _KINDS or len(values) != len(_ID_FIELDS):
        raise ValueError("LOCK_RECEIPT_FORMAT")
    if any(type(value) is not int or value < 0 for value in values):
        raise ValueError("LOCK_RECEIPT_IDENTITY")
    if values[0] == 0 or values[1] == 0 or values[2] != len(data):
        raise ValueError("LOCK_RECEIPT_IDENTITY_UNAVAILABLE")
    return {"schema": SCHEMA, "evidence_kind": kind, "holder": holder,
            "identity": dict(zip(_ID_FIELDS, values))}


def receipt_from_snapshot(holder_bytes: bytes,
                          stat_tuple: tuple[int, int, int, int, int]) -> dict:
    """Serialize an already-authorized recovery observation; perform no IO."""
    if not isinstance(holder_bytes, bytes):
        raise ValueError("LOCK_SNAPSHOT_BYTES_REQUIRED")
    return _receipt(holder_bytes.decode("utf-8", errors="strict"),
                    tuple(stat_tuple), "RECOVERY_SNAPSHOT")


def _validate_receipt(receipt: dict) -> tuple[bytes, dict]:
    if not isinstance(receipt, dict) or receipt.get("schema") != SCHEMA:
        raise ValueError("LOCK_RECEIPT_SCHEMA")
    identity = receipt.get("identity")
    if not isinstance(identity, dict) or set(identity) != set(_ID_FIELDS):
        raise ValueError("LOCK_RECEIPT_IDENTITY")
    expected = _receipt(receipt.get("holder"),
                        tuple(identity[name] for name in _ID_FIELDS),
                        receipt.get("evidence_kind"))
    return _holder_bytes(expected["holder"]), expected["identity"]


def _path(path: Path) -> Path:
    value = Path(path)
    if value.name != ".lean_resource.lock" or ".." in value.parts:
        raise ValueError("LOCK_PATH_NOT_CANONICAL")
    return value.absolute()


def _check_parents(path: Path) -> None:
    # These checks reject observed reparse ancestors. They are not a claim
    # that OPEN_REPARSE_POINT atomically validates an entire ancestor chain.
    for parent in reversed(path.parents):
        try:
            value = os.lstat(parent)
        except FileNotFoundError:
            continue
        attrs = getattr(value, "st_file_attributes", None)
        if attrs is None or not stat.S_ISDIR(value.st_mode) or attrs & 0x400:
            raise LockError("LOCK_PARENT_UNVERIFIED:" + str(parent))


def _identity(fd: int) -> dict:
    value = os.fstat(fd)
    attrs = getattr(value, "st_file_attributes", None)
    if attrs is None or attrs & 0x400 or not stat.S_ISREG(value.st_mode):
        raise LockError("LOCK_HANDLE_NOT_REGULAR")
    result = dict(zip(_ID_FIELDS, (int(value.st_dev), int(value.st_ino),
                                  int(value.st_size), int(value.st_mtime_ns),
                                  int(value.st_ctime_ns))))
    if result["dev"] == 0 or result["ino"] == 0:
        raise LockError("LOCK_HANDLE_IDENTITY_UNAVAILABLE")
    return result


def _windows_api():
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.LPVOID,
                                  wintypes.DWORD, wintypes.DWORD,
                                  wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel.SetFileInformationByHandle.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    return ctypes, kernel


def _pin(path: Path) -> int:
    """Open the existing leaf exclusively; transfer the handle to one CRT fd."""
    if os.name != "nt":
        raise LockError("LOCK_ATOMIC_RELEASE_PLATFORM_UNSUPPORTED")
    import msvcrt
    ctypes, kernel = _windows_api()
    # GENERIC_READ | DELETE, no sharing, OPEN_EXISTING, OPEN_REPARSE_POINT.
    handle = kernel.CreateFileW(str(path), 0x80000000 | 0x00010000, 0, None,
                                3, 0x00200000, None)
    if handle in (None, 0, ctypes.c_void_p(-1).value):
        raise LockError("LOCK_PIN_FAILED:" + str(ctypes.get_last_error()))
    try:
        return msvcrt.open_osfhandle(
            int(handle), os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        # Transfer did not succeed; the native handle is still ours.
        kernel.CloseHandle(handle)
        raise


def _read(fd: int, limit: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    parts = []
    left = limit + 1
    while left:
        data = os.read(fd, left)
        if not data:
            break
        parts.append(data)
        left -= len(data)
    return b"".join(parts)


def _mark_delete(fd: int) -> None:
    import msvcrt
    ctypes, kernel = _windows_api()

    class FILE_DISPOSITION_INFO(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]  # Windows BOOLEAN, not BOOL.

    info = FILE_DISPOSITION_INFO(1)
    handle = msvcrt.get_osfhandle(fd)
    if not kernel.SetFileInformationByHandle(
            handle, 4, ctypes.byref(info), ctypes.sizeof(info)):
        raise LockError("LOCK_DISPOSITION_FAILED:" + str(ctypes.get_last_error()))


class TransitionBusy(LockError):
    """Another native process owns the host slot."""


@contextmanager
def native_slot_transition(path: Path, *, timeout_ms: int = 5000):
    """Serialize the short ledger-to-inode handoff with direct and broker acquisition."""
    import hashlib
    from ctypes import wintypes
    path=_path(path)
    _check_parents(path)
    ctypes,kernel=_windows_api()
    name=r"Global\FPG.NativeResourceTransition."+hashlib.sha256(
        os.path.normcase(str(path.parent.resolve()/path.name)).encode("utf-8")).hexdigest()
    kernel.CreateMutexW.argtypes=[wintypes.LPVOID,wintypes.BOOL,wintypes.LPCWSTR]
    kernel.CreateMutexW.restype=wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    kernel.WaitForSingleObject.restype=wintypes.DWORD
    kernel.ReleaseMutex.argtypes=[wintypes.HANDLE]
    kernel.ReleaseMutex.restype=wintypes.BOOL
    handle=kernel.CreateMutexW(None,False,name)
    if not handle:
        raise LockError("RESOURCE_TRANSITION_CREATE:"+str(ctypes.get_last_error()))
    held=False
    try:
        status=kernel.WaitForSingleObject(handle,timeout_ms)
        if status == 0x102:
            raise TransitionBusy("RESOURCE_TRANSITION_BUSY")
        held=status in (0,0x80)
        if not held:
            raise LockError("RESOURCE_TRANSITION_BUSY:"+str(status))
        yield
    finally:
        try:
            if held and not kernel.ReleaseMutex(handle):
                raise LockError("RESOURCE_TRANSITION_RELEASE:"+str(ctypes.get_last_error()))
        finally:
            kernel.CloseHandle(handle)


# Historical recovery and publication share this same kernel object.
_native_slot_transition = native_slot_transition
_HEAVY_SLOTS = threading.local()


@contextmanager
def heavy_verification_slot(path: Path):
    """Block same-thread recursion during heavyweight verification."""
    path = _path(path)
    key = os.path.normcase(str(path.parent.resolve() / path.name))
    previous = getattr(_HEAVY_SLOTS, "owned", frozenset())
    if key in previous:
        raise TransitionBusy("RESOURCE_TRANSITION_REENTRANT")
    with native_slot_transition(path, timeout_ms=0):
        _HEAVY_SLOTS.owned = previous | {key}
        try:
            yield
        finally:
            _HEAVY_SLOTS.owned = previous


def _unsettled_native_preparation(path: Path) -> bool:
    """A committed Main preparation reserves the same lock until its original row is terminal."""
    import json
    import sqlite3
    from contextlib import closing
    if path.parent.name != "coordinator" or path.parent.parent.name != "tools":
        return False
    root=path.parents[2]
    database=root/".coord/state.sqlite"
    if not database.exists() and not (root/".coord").exists():
        return False
    _check_parents(database)
    info=database.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & 0x400:
        raise LockError("RESOURCE_LEDGER_UNVERIFIED")
    with closing(sqlite3.connect(database.as_uri()+"?mode=ro",uri=True,timeout=0)) as conn:
        for bid, in conn.execute("SELECT build_id FROM builds WHERE state='RUNNING' AND tokens=1 "
                                "AND build_kind='LEAN_FRESH_ARTIFACT'"):
            for payload, in conn.execute("SELECT payload FROM events WHERE build_id=? AND event_type='PROGRESS' "
                                        "AND agent='main'",(bid,)):
                value=json.loads(payload)
                if isinstance(value,dict) and value.get("kind")=="MAIN_PREPARED_COMPLETED_NATIVE_ADOPTION_V1":
                    # The existing holder or its exact retired inode belongs to settlement.
                    # Missing or foreign evidence likewise cannot authorize a fresh lock.
                    return True
    return False


def acquire(path: Path, holder: str) -> dict | None:
    if os.name != "nt":
        raise LockError("LOCK_ATOMIC_RELEASE_PLATFORM_UNSUPPORTED")
    path = _path(path)
    if os.path.normcase(str(path.parent.resolve() / path.name)) in getattr(_HEAVY_SLOTS, "owned", ()):
        return None
    try:
        with native_slot_transition(path, timeout_ms=0):
            return _acquire_during_transition(path, holder)
    except TransitionBusy:
        return None


def _acquire_during_transition(path: Path, holder: str) -> dict | None:
    """Create exclusively and return a receipt for the actual created file.

    None means occupied. Other failures raise and retain any uncertain lock.
    A failed operation never deletes a path in an attempt to make progress.
    """
    if os.name != "nt":
        raise LockError("LOCK_ATOMIC_RELEASE_PLATFORM_UNSUPPORTED")
    data = _holder_bytes(holder)
    path = _path(path)
    fd = None
    created = False
    try:
        _check_parents(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        _check_parents(path)
        if os.path.lexists(path) or _unsettled_native_preparation(path):
            return None
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_RDWR
                         | os.O_BINARY | os.O_NOINHERIT, 0o600)
        except FileExistsError:
            return None
        created = True
        offset = 0
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written <= 0:
                raise LockError("LOCK_WRITE_INCOMPLETE")
            offset += written
        os.fsync(fd)
        original = _identity(fd)
        closing, fd = fd, None
        os.close(closing)
        # Closing a write handle can finalize timestamps on Windows. Reopen
        # exclusively and require the original file identity before recording
        # the final timestamps. This cannot rebind a different path occupant.
        fd = _pin(path)
        current = _identity(fd)
        for key in ("dev", "ino", "ctime_ns"):
            if current[key] != original[key]:
                raise LockError("LOCK_CREATED_FILE_REPLACED")
        if _read(fd, len(data)) != data or _identity(fd) != current:
            raise LockError("LOCK_CREATED_FILE_CHANGED")
        receipt = _receipt(holder, tuple(current[k] for k in _ID_FIELDS),
                           "ACQUIRED_HANDLE")
        closing, fd = fd, None
        os.close(closing)
        return receipt
    except BaseException as exc:
        close_error = None
        if fd is not None:
            closing, fd = fd, None
            try:
                os.close(closing)
            except OSError as failure:
                close_error = failure
        if not isinstance(exc, Exception):
            raise
        detail = type(exc).__name__ + ":" + str(exc)
        if close_error is not None:
            detail += ";close_error=" + type(close_error).__name__
        raise LockError("LOCK_ACQUIRE_FAILED:created=" + str(created)
                        + ";" + detail) from exc


def release(path: Path, receipt: dict) -> bool:
    """Delete only the pinned, fully matching file; never unlink by pathname."""
    fd = None
    deleted = False
    try:
        data, expected = _validate_receipt(receipt)
        path = _path(path)
        _check_parents(path)
        fd = _pin(path)
        if _identity(fd) == expected and _read(fd, len(data)) == data:
            if _identity(fd) == expected:
                _mark_delete(fd)
                deleted = True
    except Exception:
        deleted = False
    finally:
        if fd is not None:
            closing, fd = fd, None
            try:
                os.close(closing)  # Owns and closes the native handle exactly once.
            except OSError:
                deleted = False
    return deleted


def _retired_path(root, build_id):
    import re
    if not isinstance(build_id,str) or not re.fullmatch(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}",build_id):
        raise LockError("LOCK_RETIRE_BUILD_ID")
    return Path(root).resolve()/".coord/fresh_artifacts"/build_id/"retired-resource.receipt"


def _rename_exact_handle(fd, destination):
    """SetFileInformationByHandle(FileRenameInfo); ReplaceIfExists remains FALSE."""
    import msvcrt
    from ctypes import wintypes
    ctypes,kernel=_windows_api()

    class RenameInfo(ctypes.Structure):
        _fields_=[("ReplaceIfExists",ctypes.c_ubyte),("RootDirectory",wintypes.HANDLE),
                  ("FileNameLength",wintypes.DWORD),("FileName",wintypes.WCHAR*1)]

    name=str(destination).encode("utf-16-le")
    length=RenameInfo.FileName.offset+len(name)
    buf=ctypes.create_string_buffer(max(length+2,ctypes.sizeof(RenameInfo)))
    info=RenameInfo.from_buffer(buf)
    info.FileNameLength=len(name)
    ctypes.memmove(ctypes.addressof(buf)+RenameInfo.FileName.offset,name,len(name))
    if not kernel.SetFileInformationByHandle(msvcrt.get_osfhandle(fd),3,buf,ctypes.sizeof(buf)):
        raise LockError("LOCK_HANDLE_RENAME_FAILED:"+str(ctypes.get_last_error()))


def _verify_retirement_file(path,receipt):
    data,expected=_validate_receipt(receipt)
    _check_parents(path)
    fd=_pin(path)
    try:
        if (_identity(fd)!=expected or os.fstat(fd).st_nlink!=1 or _read(fd,len(data))!=data
                or _identity(fd)!=expected):
            raise LockError("LOCK_RETIRE_WRONG_INODE")
    finally:
        os.close(fd)


def verify_retired_build_receipt(root,build_id,receipt):
    """Authenticate the permanently retained original inode, independent of later slot owners."""
    if receipt.get("holder")!="BUILD:"+build_id+":B2" or receipt.get("evidence_kind")!="ACQUIRED_HANDLE":
        raise LockError("LOCK_RETIRE_ORIGINAL_RECEIPT")
    retired=_retired_path(root,build_id)
    _verify_retirement_file(retired,receipt)
    return retired


def retire_build_for_main_adoption(root,build_id,receipt):
    """Called only by the authorized Main settlement under its DB writer transaction.

    Move the acquired inode from its normal canonical name to one fixed, non-lock evidence name.
    An interrupted call can identify the exact inode at one of those two locations.
    """
    root=Path(root).resolve(); canonical=_path(root/"tools/coordinator/.lean_resource.lock")
    retired=_retired_path(root,build_id)
    if receipt.get("evidence_kind")!="ACQUIRED_HANDLE" or receipt.get("holder")!="BUILD:"+build_id+":B2":
        raise LockError("LOCK_RETIRE_ORIGINAL_RECEIPT")
    _check_parents(canonical);_check_parents(retired)
    if os.path.lexists(retired):
        if os.path.lexists(canonical):
            raise LockError("LOCK_RETIRE_BOTH_OCCUPIED")
        return verify_retired_build_receipt(root,build_id,receipt)
    data,expected=_validate_receipt(receipt)
    fd=_pin(canonical)
    try:
        if (_identity(fd)!=expected or os.fstat(fd).st_nlink!=1 or _read(fd,len(data))!=data
                or _identity(fd)!=expected):
            raise LockError("LOCK_RETIRE_WRONG_INODE")
        _rename_exact_handle(fd,retired)
    finally:
        os.close(fd)
    if os.path.lexists(canonical):
        raise LockError("LOCK_RETIRE_CANONICAL_REOCCUPIED")
    return verify_retired_build_receipt(root,build_id,receipt)

def build_lock_path(root: Path) -> Path:
    return Path(root) / "tools" / "coordinator" / ".lean_resource.lock"
