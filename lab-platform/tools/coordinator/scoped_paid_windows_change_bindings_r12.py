"""Bind a local NTFS file's bytes to a verified CLOSE record on its own handle.

The caller authenticates the old manifest and checks the canonical complete map.
This module never treats an unverified token as a content digest.
"""
import ctypes
import hashlib
import json
import re
import sqlite3
import sys
from contextlib import closing
import os
import stat
import struct
import time
import uuid
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path, WindowsPath

import build_records
import build_input_manifest as current_inputs
import owned_native_records


import fresh_artifact as _static_fresh_artifact
import planning_input_paths as _static_planning_input_paths
import theorem_tree_leaf as _static_theorem_tree_leaf

class ChangeBindingError(ValueError):
    pass


def check(condition, message):
    if not condition:
        raise ChangeBindingError(message)


class WindowsFile:
    def __init__(self):
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        ptr, handle, dword = ctypes.c_void_p, wintypes.HANDLE, wintypes.DWORD
        self.open = self.api.CreateFileW
        self.open.argtypes = [wintypes.LPCWSTR, dword, dword, ptr, dword, dword, handle]
        self.open.restype = handle
        self.api.CloseHandle.argtypes = [handle]
        self.api.GetFileInformationByHandleEx.argtypes = [handle, ctypes.c_int, ptr, dword]
        self.api.DeviceIoControl.argtypes = [handle, dword, ptr, dword, ptr, dword,
                                              ctypes.POINTER(dword), ptr]
        self.api.GetFinalPathNameByHandleW.argtypes = [handle, wintypes.LPWSTR, dword, dword]
        self.api.GetFinalPathNameByHandleW.restype = dword
        self.api.GetVolumeInformationByHandleW.argtypes = [handle, wintypes.LPWSTR, dword,
            ctypes.POINTER(dword), ctypes.POINTER(dword), ctypes.POINTER(dword), wintypes.LPWSTR, dword]
        self.api.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        self.volumes = set()

    def info(self, h, kind, size):
        buf = ctypes.create_string_buffer(size)
        if not self.api.GetFileInformationByHandleEx(h, kind, buf, size):
            raise ctypes.WinError(ctypes.get_last_error())
        return buf.raw

    def ioctl(self, h, code, data=b"", capacity=512):
        out = ctypes.create_string_buffer(capacity)
        count = wintypes.DWORD()
        inp = ctypes.create_string_buffer(data) if data else None
        if not self.api.DeviceIoControl(h, code, inp, len(data), out, capacity,
                                        ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return out.raw[:count.value]

    def verify_path(self, h, path, *, directory=False):
        name = ctypes.create_unicode_buffer(32768)
        count = self.api.GetFinalPathNameByHandleW(h, name, len(name), 0)
        prefix = chr(92) * 2 + "?" + chr(92)
        check(0 < count < len(name) and name.value.startswith(prefix)
              and Path(name.value[len(prefix):]) == path, "HANDLE_NAME_CHANGED")
        flags, unused = struct.unpack("<II", self.info(h, 9, 8))
        check(not flags & 0x400 and bool(flags & 0x10) == directory, "REPARSE_OR_WRONG_TYPE")

    @contextmanager
    def guarded(self, path):
        import msvcrt
        path = Path(path)
        check(path.is_absolute() and len(path.drive) == 2 and ":" not in str(path)[2:]
              and self.api.GetDriveTypeW(path.anchor) == 3, "LOCAL_FIXED_VOLUME_REQUIRED")
        h = self.open(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        if h == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.verify_path(h, path)
            fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            self.api.CloseHandle(h)
            raise
        with os.fdopen(fd, "rb") as stream:
            yield h, stream
            self.verify_path(h, path)

    def status(self, h):
        ident = self.info(h, 18, 24)
        volume, file_id = ident[:8], ident[8:]
        if volume not in self.volumes:
            name = ctypes.create_unicode_buffer(64)
            ok = self.api.GetVolumeInformationByHandleW(h, None, 0, None, None, None, name, len(name))
            check(ok and name.value == "NTFS", "NTFS_REQUIRED")
            self.volumes.add(volume)
        record = self.ioctl(h, 0x900EB, struct.pack("<HH", 2, 3))
        frn, usn, _ = self.record(record)
        check(frn == file_id, "FILE_ID_MISMATCH")
        raw = self.ioctl(h, 0x900F4)
        check(len(raw) >= 56, "INCOMPLETE_JOURNAL")
        epoch, first, next_usn, lowest = struct.unpack_from("<Qqqq", raw)
        check(epoch > 0 and 0 < usn < next_usn and 0 <= first <= next_usn
              and 0 <= lowest <= next_usn, "INVALID_JOURNAL_POSITION")
        return (volume.hex(), file_id.hex(), epoch, usn), max(first, lowest), next_usn

    @staticmethod
    def record(raw):
        check(len(raw) >= 8, "MISSING_FILE_RECORD")
        length, major, minor = struct.unpack_from("<IHH", raw)
        check(major in (2, 3) and minor == 0, "UNSUPPORTED_USN_RECORD")
        size, offset = (8, 24) if major == 2 else (16, 40)
        check(offset + 36 <= length <= len(raw), "INVALID_USN_RECORD_LENGTH")
        return (raw[8:8 + size].ljust(16, bytes(1)), struct.unpack_from("<q", raw, offset)[0],
                struct.unpack_from("<I", raw, offset + 16)[0])

    def last_was_close(self, h, identity, floor):
        _, file_hex, epoch, usn = identity
        if usn < floor:
            return False
        args = struct.pack("<qIIQQQHH4x", usn, 0xFFFFFFFF, 0, 0, 0, epoch, 2, 3)
        raw = self.ioctl(h, 0x903AB, args, capacity=4096)
        if len(raw) < 16:
            return False
        file_id, at, reason = self.record(raw[8:])
        return file_id.hex() == file_hex and at == usn and bool(reason & 0x80000000)

    def closed_checkpoint(self, h, current):
        identity, floor, next_usn = current
        if self.last_was_close(h, identity, floor):
            return current
        # NTFS coalesces repeated overwrites while even a query-only handle lives.
        # A kernel-generated CLOSE starts a new reason interval for this file.
        stamp = self.ioctl(h, 0x900EF)
        check(len(stamp) == 8, "MISSING_CLOSE_STAMP")
        identity, floor, next_usn = self.status(h)
        check(struct.unpack("<q", stamp)[0] == identity[3]
              and self.last_was_close(h, identity, floor), "UNVERIFIED_CLOSE_STAMP")
        return identity, floor, next_usn


BUILD = "B-20261121T071513Z-5324f162"
MODULE = "FinitePGroups.FrontierR4.PGroupOriginalSelectedZeroBalance"
TASK = "TASK-FRONTIER-20261119-R12-P02-ORIGINAL-PAID-ARTIFACT-CHANGE-JOURNAL-REUSE"
RUN = "RUN-R12-P02-ORIGINAL-PAID-ARTIFACT-CHANGE-JOURNAL-REUSE-01"
SCHEMA = "SCOPED_PAID_INPUT_BINDINGS_R12_V1"
KIND = "MAIN_REGISTER_PAID_INPUT_BINDINGS_R12"
REL = f".coord/build_exit/{BUILD}.paid-input-bindings-r12.json"
PUBLICATION = {"path": f".coord/fresh_artifacts/{BUILD}/publication.json", "bytes": 1866,
               "sha256": "f29b167d5e89dfe33e703d0f516eb8dcb6ab9fbf2417f5a4e1a5d5b6079fa0ea"}
ORIGINAL_MAP = {"bytes": 8515720392, "files": 56120, "pinned_core_files": 12592,
                "pinned_runtime_libraries": 9,
                "sha256": "de19b8500ddeb47efa65b45c37ccb960f09de6a723849c42ee253794ba801175"}
MAX_MANIFEST = 64 << 20


def logical_path(root, path):
    # Only concrete Windows paths share pathlib\'s exact lexical implementation.
    # Custom path/root objects retain the original two-call protocol.
    if type(root) is not WindowsPath or type(path) is not WindowsPath:
        return path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    try:
        relative = path.relative_to(root)
    except ValueError:
        return str(path)
    return relative.as_posix()


def host_binding(root):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                        access=winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        guid, kind = winreg.QueryValueEx(key, "MachineGuid")
    check(kind == winreg.REG_SZ and re.fullmatch(r"[\da-fA-F-]{36}", guid), "HOST_ID")
    return {"machine_guid": guid.lower(), "root": str(root), "os": sys.getwindowsversion().build}


def valid_token(token):
    if not isinstance(token, dict) or set(token) != {"identity", "bytes", "checkpoint", "sha256"}:
        return False
    ident = token["identity"]
    return (type(ident) is list and len(ident) == 4
            and type(ident[0]) is str and re.fullmatch(r"[0-9a-f]{16}", ident[0]) is not None
            and type(ident[1]) is str and re.fullmatch(r"[0-9a-f]{32}", ident[1]) is not None
            and type(ident[2]) is int and ident[2] > 0
            and type(ident[3]) is int and type(token["checkpoint"]) is int
            and 0 < ident[3] < token["checkpoint"]
            and type(token["bytes"]) is int and token["bytes"] > 0 and type(token["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", token["sha256"]) is not None)


def same_interval(first, final):
    ident, floor, checkpoint = first
    end_ident, end_floor, end = final
    return ident == end_ident and end_floor <= checkpoint <= end and floor <= checkpoint


def full_hash(stream, size):
    stream.seek(0)
    digest = hashlib.sha256()
    count = 0
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
        count += len(chunk)
    check(count == size, "CONTENT_SIZE_CHANGED")
    return digest.hexdigest()


class JournalWindow:
    """Prove a continuous same-volume namespace interval for live held bytes.

    Hold the exact materialized setup and directory anchors. This object is
    process-local. The persisted V1 token never supplies its journal cursor.
    """

    def __init__(self, batch):
        self.batch = batch
        self.api = batch.api
        self.path = batch.root / batch.reference["path"]
        check(self.path.is_relative_to(batch.root), "PHASE_SETUP_ORIGIN")
        self.dirs = {}
        self.directory_ids = set()
        self.file_ids = set()
        self.dynamic_dirs = set()
        self.anchors = {}
        self.records = 0
        self.stream_guard = self.api.guarded(self.path)
        self.h, stream = self.stream_guard.__enter__()
        try:
            self.api.status(self.h)  # verifies a real local NTFS file and its native file ID
            self.volume, self.setup_id = self.ident(self.h)
            self.epoch, floor, self.start = self.state()
            check(full_hash(stream, batch.reference["bytes"]) == batch.reference["sha256"],
                  "PHASE_SETUP_DIGEST")
            self.file_ids.add(self.setup_id)
        except BaseException:
            self.close()
            raise

    def ident(self, h):
        raw = self.api.info(h, 18, 24)
        return raw[:8], raw[8:24]

    def state(self):
        raw = self.api.ioctl(self.h, 0x900F4)
        check(len(raw) >= 64, "PHASE_EXTENDED_JOURNAL_UNAVAILABLE")
        epoch, first, end, lowest = struct.unpack_from("<Qqqq",raw)
        minver, maxver, flags = struct.unpack_from("<HHI",raw,56)
        check(epoch and 0 <= max(first, lowest) <= end and minver <= 2 and maxver >= 3
              and flags == 0, "PHASE_UNSUPPORTED_JOURNAL")
        return epoch, max(first,lowest), end

    def directory(self, path, *, dynamic=False, anchor=False):
        if path in self.dirs:
            if dynamic:
                self.dynamic_dirs.add(self.dirs[path])
            return
        if path != path.parent:
            self.directory(path.parent, anchor=anchor)
        # Share all access. Directory observations never lock another writer.
        h = self.api.open(str(path), 0x80, 7, None, 3, 0x02200000, None)
        if h in (None, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.api.verify_path(h,path,directory=True)
            volume, ident = self.ident(h)
            check(volume == self.volume, "PHASE_MULTIPLE_VOLUMES")
            self.dirs[path] = ident
            self.directory_ids.add(ident)
            if dynamic:
                self.dynamic_dirs.add(ident)
            if anchor:
                self.anchors[path] = h
                h = None
        finally:
            if h is not None:
                self.api.api.CloseHandle(h)

    def file(self,path,h):
        self.directory(path.parent)
        volume, ident = self.ident(h)
        check(volume == self.volume, "PHASE_MULTIPLE_VOLUMES")
        self.file_ids.add(ident)

    def prove(self):
        # Recheck names and IDs for this bounded set of roots, as well as the
        # held setup. Every other file remains under its original no-write/delete
        # handle. A tracked change anywhere in the continuous interval rejects.
        self.api.verify_path(self.h,self.path)
        for path,h in self.anchors.items():
            self.api.verify_path(h,path,directory=True)
            check(self.ident(h) == (self.volume,self.dirs[path]), "PHASE_ROOT_CHANGED")
        epoch, floor, stop = self.state()
        if epoch != self.epoch or not floor <= self.start <= stop or stop-self.start > (8 << 20):
            return False
        cursor = self.start
        while cursor < stop:
            args = struct.pack("<qIIQQQHH4x", cursor, 0xffffffff, 0, 0, 0, self.epoch, 2, 3)
            raw = self.api.ioctl(self.h, 0x903AB, args, capacity=65536)
            check(len(raw) >= 8, "PHASE_SHORT_JOURNAL_PAGE")
            following = struct.unpack_from("<q",raw)[0]
            check(following > cursor, "PHASE_NO_JOURNAL_PROGRESS")
            pos = 8
            prev = cursor-1
            while pos < len(raw):
                length,version,minor = struct.unpack_from("<IHH",raw,pos)
                check(version in (2,3) and minor == 0 and length % 8 == 0
                      and length >= (60 if version == 2 else 76) and pos+length <= len(raw),
                      "PHASE_BAD_JOURNAL_RECORD")
                width,offset = (8,24) if version == 2 else (16,40)
                ident = raw[pos+8:pos+8+width].ljust(16,b"\0")
                parent = raw[pos+8+width:pos+8+2*width].ljust(16,b"\0")
                usn = struct.unpack_from("<q",raw,pos+offset)[0]
                reason = struct.unpack_from("<I",raw,pos+offset+16)[0]
                check(prev < usn < following, "PHASE_NONMONOTONE_JOURNAL")
                prev = usn
                if usn < stop:
                    self.records += 1
                    # Child membership of the implicitly enumerated toolchain
                    # directories matters, even for newly allocated file IDs.
                    if reason & 0x7fffffff and (ident in self.file_ids or ident in self.directory_ids
                                                or parent in self.dynamic_dirs):
                        raise ChangeBindingError("PHASE_TRACKED_JOURNAL_CHANGE")
                pos += length
            cursor = following
        final_epoch, final_floor, final_end = self.state()
        if final_epoch != epoch or final_floor > self.start or stop != final_end:
            return False
        self.start = stop
        return True

    def close(self):
        for h in self.anchors.values():
            self.api.api.CloseHandle(h)
        self.anchors.clear()
        if self.stream_guard is not None:
            callback, self.stream_guard = self.stream_guard, None
            callback.__exit__(None,None,None)


class NativePhaseGuards:
    """Non-inheritable read guards for the life of one native supervisor.

    Every included byte was read through the same kernel file object being
    retained here. Directory notifications cover transient namespace changes.
    No authority survives process exit or a failed notification.
    """

    handle_limit = 65536  # memory bound for this optional optimization

    def __init__(self, root, pinned, reference, reserve=0):
        self.root, self.pinned = Path(root), Path(pinned)
        self.reference = dict(reference)
        self.api = WindowsFile()
        self.handles = {}
        self.window = None
        self.memo = None
        self.memo_hits = 0
        self.notifications = []
        self.checked_dirs = set()
        self.reserve = reserve
        self.warm_hits = 0
        self.directory_scans = 0
        self.directory_entries = 0
        self.closed = False
        self.pid = os.getpid()
        k = self.api.api
        k.GetCurrentProcess.restype = wintypes.HANDLE
        k.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                      ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                                      wintypes.BOOL, wintypes.DWORD]
        k.FindFirstChangeNotificationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
        k.FindFirstChangeNotificationW.restype = wintypes.HANDLE
        k.FindCloseChangeNotification.argtypes = [wintypes.HANDLE]
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        self.process = k.GetCurrentProcess()
        roots = (self.root / ".lake", self.pinned / "lib/lean", self.pinned / "bin")
        directories = {p: False for subtree in roots for p in subtree.parents}
        directories.update({p: True for p in roots})
        try:
            for path, subtree in sorted(directories.items(), key=lambda item: len(item[0].parts)):
                check(path.is_absolute() and self.api.api.GetDriveTypeW(path.anchor) == 3,
                      "PHASE_LOCAL_FIXED_VOLUME_REQUIRED")
                # Existing file data is protected by the kernel guards. Names,
                # directory entries, attributes and security are namespace inputs.
                notification = k.FindFirstChangeNotificationW(str(path), subtree, 0x107)
                if notification in (None, ctypes.c_void_p(-1).value):
                    raise ctypes.WinError(ctypes.get_last_error())
                self.notifications.append(notification)
            self.check_memory()
            self.check_clean()
            try:
                self.window = JournalWindow(self)
                for path in roots:
                    self.window.directory(path,anchor=True,dynamic=path in roots[1:])
                self.window.directory(self.window.path.parent,anchor=True)
            except (OSError, ChangeBindingError):
                self.disable_window()
        except BaseException:
            self.close()
            raise

    def disable_window(self):
        if self.window is not None:
            window, self.window = self.window, None
            window.close()

    def regular_directory(self,path):
        if self.window is not None:
            try:
                self.window.directory(path,dynamic=True)
            except (OSError,ChangeBindingError):
                self.disable_window()

    def remember_map(self,key,result):
        if self.window is not None and key is not None:
            encoded = json.dumps(result,sort_keys=True,separators=(",",":")).encode()
            self.memo = (key,dict(result),hashlib.sha256(encoded).digest())

    def unchanged_map(self,key):
        if self.window is None or key is None or self.memo is None or self.memo[0] != key:
            return None
        self.check_clean()
        try:
            quiet = self.window.prove()
        except (OSError,struct.error):
            quiet = False
        if not quiet:
            self.disable_window()
            return None
        self.check_clean()
        encoded = json.dumps(self.memo[1],sort_keys=True,separators=(",",":")).encode()
        check(hashlib.sha256(encoded).digest() == self.memo[2],"PHASE_INMEMORY_RECEIPT_CHANGE")
        self.memo_hits += 1
        return dict(self.memo[1])

    def check_memory(self):
        # MEMORYSTATUSEX contains two DWORDs followed by seven 64-bit values.
        value = ctypes.create_string_buffer(64)
        struct.pack_into("<I", value, 0, len(value))
        if not self.api.api.GlobalMemoryStatusEx(ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
        available = struct.unpack_from("<Q", value, 16)[0]
        check(available >= self.reserve, "PHASE_GUARDS_PHYSICAL_RESERVE")

    def check_clean(self):
        check(not self.closed and self.pid == os.getpid(), "PHASE_GUARDS_NO_LIVE_OWNER")
        for handle in self.notifications:
            check(self.api.api.WaitForSingleObject(handle, 0) == 258, "PHASE_NAMESPACE_CHANGED")
        self.check_memory()

    def retain(self, path, h, ref):
        name = str(path)
        if name in self.handles:
            check(self.handles[name][1] == ref, "PHASE_DUPLICATE_CHANGED")
            return
        count = len(self.handles)
        if count >= self.handle_limit:
            # Drop the optional batch before the native process starts. A larger
            # graph continues with the normal verified per-file finish path.
            self.close()
            return
        if count % 512 == 0:
            self.check_clean()
        duplicate = wintypes.HANDLE()
        if not self.api.api.DuplicateHandle(self.process, h, self.process, ctypes.byref(duplicate),
                                            0, False, 2):
            raise ctypes.WinError(ctypes.get_last_error())
        self.handles[name] = (duplicate.value, dict(ref))
        if self.window is not None:
            try:
                self.window.file(path,h)
            except (OSError,ChangeBindingError):
                self.disable_window()

    def read(self, path):
        fresh = _static_planning_input_paths
        check(not self.closed and self.pid == os.getpid(), "PHASE_GUARDS_NO_LIVE_OWNER")
        if path.parent not in self.checked_dirs:
            fresh.artifact_path(path.parent)
            self.checked_dirs.add(path.parent)
        item = self.handles.get(str(path))
        check(item is not None, "PHASE_UNGUARDED_PATH")
        handle, ref = item
        self.api.verify_path(handle, path)
        self.warm_hits += 1
        return dict(ref)

    def regular_files(self, directory, recursive):
        # Windows returns the file type/reparse attributes with directory
        # enumeration. Do not open each file a second time solely to test is_file.
        pending = [directory]
        while pending:
            current = pending.pop()
            self.directory_scans += 1
            self.regular_directory(current)
            with os.scandir(current) as items:
                for item in items:
                    self.directory_entries += 1
                    attrs = item.stat(follow_symlinks=False).st_file_attributes
                    check(not attrs & 0x400, "PHASE_REPARSE_DIRECTORY_ENTRY")
                    if attrs & 0x10:
                        if recursive:
                            pending.append(Path(item.path))
                    elif item.is_file(follow_symlinks=False):
                        yield Path(item.path)

    def metrics(self):
        return {"whole_map_hits":self.memo_hits, "journal_records_examined":self.window.records if self.window else None,
                "open_count": 0, "verified_close_hits": 0, "hashed_bytes": 0,
                "unsealable": 0, "live_guard_hits": self.warm_hits,
                "retained_handles": len(self.handles), "directory_scans": self.directory_scans,
                "directory_entries": self.directory_entries, "unique_plain_parents": len(self.checked_dirs)}

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.disable_window()
        finally:
            for handle, _ in self.handles.values():
                self.api.api.CloseHandle(handle)
            self.handles.clear()
            for handle in self.notifications:
                self.api.api.FindCloseChangeNotification(handle)
            self.notifications.clear()

    def __del__(self):
        if hasattr(self, "closed"):
            self.close()


class Reader:
    """Compute the same three-field references under a per-open no-write/no-delete guard."""

    def __init__(self, root, paid=None, *, seeding=False, api=None):
        self.root = Path(root)
        self.api = api if api is not None else WindowsFile()
        self.paid = paid if paid is not None else {}
        self.seeding = seeding
        self.tokens = {}
        self.phase_guards = None
        self.open_count = self.hits = self.hashed_bytes = self.unsealable = 0
        self.retained_reads = self.retained_hits = self.retained_opens = 0

    def _retained_read(self, path, scope):
        # This is the existing full-SHA reader, not a historical token lookup.
        # Counters describe work only; no counter contributes content authority.
        opened = scope.stats["retained_files"]
        hashes = scope.stats["content_hashes"]
        _, actual = current_inputs.read_file(path)
        check(actual["bytes"] > 0, "EMPTY_OR_NONREGULAR_INPUT")
        self.retained_reads += 1
        self.retained_opens += scope.stats["retained_files"] - opened
        if scope.stats["content_hashes"] == hashes:
            self.retained_hits += 1
        else:
            self.hashed_bytes += actual["bytes"]
        return {"path": logical_path(self.root, path), **actual}

    def read(self, path):
        name = logical_path(self.root, path)
        self.open_count += 1
        scope = current_inputs.planning_paths._current()
        if (not self.seeding and self.phase_guards is None and type(self.api) is WindowsFile
                and scope is not None and scope.native is not None):
            return self._retained_read(path, scope)
        with self.api.guarded(path) as (h, stream):
            st = os.fstat(stream.fileno())
            check(stat.S_ISREG(st.st_mode) and st.st_size > 0, "EMPTY_OR_NONREGULAR_INPUT")
            # A fresh guard cannot prove what happened before it was acquired.
            # A released writable mapping can leave the file USN and CLOSE unchanged.
            start = None
            if self.seeding:
                try:
                    start = self.api.closed_checkpoint(h, self.api.status(h))
                except (OSError, ChangeBindingError):
                    pass
            sha = full_hash(stream, st.st_size)
            self.hashed_bytes += st.st_size
            if self.seeding:
                if start is not None:
                    try:
                        current = self.api.status(h)
                    except (OSError, ChangeBindingError):
                        current = None
                    if current is not None and same_interval(start, current):
                        candidate = {"identity": list(start[0]), "bytes": st.st_size,
                                     "sha256": sha, "checkpoint": start[2]}
                        prior = self.tokens.get(name)
                        check(prior is None or prior["identity"] == candidate["identity"]
                              and prior["sha256"] == sha, "SEED_PATH_CHANGED")
                        self.tokens[name] = candidate
                if name not in self.tokens:
                    self.unsealable += 1
            ended = os.fstat(stream.fileno())
            check((ended.st_size, ended.st_mtime_ns, ended.st_ino) ==
                  (st.st_size, st.st_mtime_ns, st.st_ino), "FILE_CHANGED_IN_GUARD")
            ref = {"path": name, "bytes": st.st_size, "sha256": sha}
            if self.phase_guards is not None and not self.phase_guards.closed:
                self.phase_guards.retain(path, h, ref)
        return ref

    def metrics(self):
        return {"open_count": self.open_count - self.retained_reads + self.retained_opens,
                "verified_close_hits": self.hits, "hashed_bytes": self.hashed_bytes,
                "unsealable": self.unsealable, "read_requests": self.open_count,
                "retained_read_requests": self.retained_reads,
                "retained_digest_hits": self.retained_hits}


def readonly(root):
    db = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def registration(db):
    """Only Main's exact task/run can authenticate this manifest; conflicting seals fail closed."""
    leaf = _static_theorem_tree_leaf
    rows = db.execute("SELECT payload FROM events WHERE event_type='PROGRESS' AND agent='main' "
                      "AND task_id=? AND run_id=? AND event_id>61632 ORDER BY event_id", (TASK, RUN))
    seal = None
    for row in rows:
        value = leaf.strict_json(row[0].encode("utf-8"))
        if value.get("kind") != KIND:
            continue
        check(set(value) == {"kind", "build_id", "source_event", "manifest"}
              and value["build_id"] == BUILD and type(value["source_event"]) is int
              and value["source_event"] == 61632, "INVALID_OFFICIAL_SEAL")
        ref = value["manifest"]
        check(isinstance(ref, dict) and ref.get("path") == REL, "INVALID_OFFICIAL_PATH")
        check(seal is None or seal == ref, "CONFLICTING_OFFICIAL_SEALS")
        seal = ref
    return seal




def warm_origin(root, db):
    """Recheck the immutable official row and its physical bindings without traversing ancestral setups."""
    fresh = _static_fresh_artifact
    leaf = _static_theorem_tree_leaf
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (BUILD,)).fetchone()
    ev = db.execute("SELECT * FROM events WHERE event_id=61632").fetchone()
    check(row is not None and ev is not None, "MISSING_ORIGINAL")
    ev = dict(ev)
    event_hash = fresh.canonical_hash(ev)
    check(event_hash == "e5b8d162bd446525ebca78fca08a0ce8337a4024c15d1a0b21e6e146c338a0be"
          and ev["build_id"] == BUILD and ev["event_type"] == "BUILD_PASS"
          and row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0
          and row["task_id"] == ev["task_id"] and row["run_id"] == ev["run_id"]
          and row["validated_target"] == MODULE.replace(".", "/") + ".lean"
          and not build_records._execution_guard_request_provenance(db, root, row), "ORIGINAL_AUTHORITY")
    p = leaf.strict_json(ev["payload"].encode("utf-8"))
    check(p["content_key"] == row["content_key"] and p["content_fingerprint"] == row["content_fingerprint"]
          and p["scoped_native_publication"] == PUBLICATION, "ORIGINAL_FINGERPRINT")
    pub = leaf.strict_json(leaf.bound(root, PUBLICATION, retain=True))
    obs = p["ordinary_module_artifact_observation"]
    before = leaf.strict_json(leaf.bound(root, obs["before"], retain=True))
    out = leaf.strict_json(leaf.bound(root, obs["binding"], retain=True))
    check(pub["schema"] == "SCOPED_NATIVE_LEAF_PUBLICATION_V1" and pub["build_id"] == BUILD
          and pub["original_wait"] == p["ordinary_lean_original_wait"] == out["original_wait"]
          and pub["output"] == obs["binding"] and pub["destination"] == out["output"]
          and pub["stage"] == out["stage"] and os.path.samefile(root / out["stage"]["path"], root / out["output"]["path"])
          and pub["lock"] == owned_native_records._original_build_lock_receipt(db, row)
          and pub["resource_observation"] == p["resource_observation"]
          and before["setup_snapshot"] == out["setup_snapshot"] and before["source"] == out["source"]
          and before["artifact_map"] == out["artifact_map_before_and_after"] == ORIGINAL_MAP,
          "ORIGINAL_PHYSICAL_BINDINGS")
    for ref in [out["source"], out["setup_snapshot"], out["output"], out["original_wait"], *before["configs"].values()]:
        leaf.bound(root, ref)
    parent = {"module": MODULE, "build_id": BUILD, "event": {"event_id": 61632, "row_sha256": event_hash},
              "original_wait": out["original_wait"], "output": obs["binding"], "setup": out["setup_snapshot"],
              "before": obs["before"], "source": out["source"], "olean": out["output"],
              "historical_complete_map": ORIGINAL_MAP}
    return {"parent": parent, "publication": PUBLICATION, "lock": pub["lock"],
            "configs": before["configs"], "toolchain": before["toolchain"]}

def decode(raw, origin, machine):
    leaf = _static_theorem_tree_leaf
    obj = leaf.strict_json(raw)
    check(isinstance(obj, dict) and set(obj) == {"schema", "origin", "host", "artifact_map", "tokens"}
          and obj["schema"] == SCHEMA and obj["origin"] == origin
          and obj["artifact_map"] == ORIGINAL_MAP, "SEALED_ORIGIN_MISMATCH")
    tokens = obj["tokens"]
    check(type(tokens) is dict and len(tokens) <= ORIGINAL_MAP["files"]
          and all(type(k) is str and k and valid_token(v) for k, v in tokens.items()), "SEALED_TOKENS")
    # A manifest copied to another host never authenticates any local contents.
    return tokens if obj["host"] == machine and machine is not None else {}


def trusted_reader(root):
    leaf = _static_theorem_tree_leaf
    root = Path(root).resolve()
    if os.name != "nt" or not (root / REL).is_file():
        return None
    with closing(readonly(root)) as db:
        ref = registration(db)
        if ref is None:
            return None
        raw = leaf.bound(root, ref, retain=True, limit=MAX_MANIFEST)
        origin = warm_origin(root, db)
    try:
        machine = host_binding(root)
    except (OSError, ChangeBindingError):
        machine = None
    return Reader(root, decode(raw, origin, machine))






PROFILE_DIR = Path("work/session/R12-20261119/original-paid-artifact-change-journal-reuse")


def selected_profile(root, target, phase, reference):
    """Opt-in for an exact measured request. The selection contributes no authority to a digest."""
    if not target or not reference or phase not in ("prepare", "finish", "consumer"):
        return None
    selection = root / PROFILE_DIR / "main_selected_profile_runs.json"
    if not selection.is_file():
        return None
    try:
        leaf = _static_theorem_tree_leaf
        obj = leaf.strict_json(leaf.file_bytes(root, selection, retain=True, limit=16384)[0])
        if obj["schema"] != "SCOPED_PAID_MAP_PROFILE_SELECTION_V1":
            return None
        for item in obj["runs"][:12]:
            bid = item["build_id"]
            if (isinstance(bid, str) and re.fullmatch(r"B-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}", bid)
                    and item["target"] == target and item["setup"] == reference
                    and reference["path"] == f".coord/build_exit/{bid}.module.setup.json"
                    and phase in item["phases"]):
                return {"build_id": bid, "target": target, "phase": phase, "setup": reference}
    except (KeyError, ValueError, TypeError, OSError):
        return None
    return None


def record_profile(root, scope, wall, cpu, reader, result):
    if scope is None:
        return
    try:
        uid = uuid.uuid4().hex
        out = dict(scope, schema="SCOPED_PAID_MAP_MEASUREMENT_V1", pid=os.getpid(), uuid=uid,
                   elapsed_ns=time.perf_counter_ns()-wall, process_ns=time.process_time_ns()-cpu,
                   map=result, map_inputs=reader.metrics() if reader is not None else None,
                   mode="certified" if reader is not None else "legacy")
        filename = f"{scope['build_id']}.paid-map-{scope['phase']}-{os.getpid()}-{uid}.json"
        with (root / PROFILE_DIR / filename).open("x", encoding="utf-8") as stream:
            json.dump(out, stream, sort_keys=True)
    except OSError:
        # Optional Main instrumentation is outside all certificate and admission decisions.
        return
