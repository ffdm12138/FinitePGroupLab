"""Windows file-object identity and content hashing; no project or scheduler imports.

The existing NTFS/USN checks are retained exactly. These primitives establish
filesystem identity only and confer no task, build, or mathematical authority.
"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import struct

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
              and (canonical := Path(name.value[len(prefix):])) == path, "HANDLE_NAME_CHANGED")
        flags, unused = struct.unpack("<II", self.info(h, 9, 8))
        check(not flags & 0x400 and bool(flags & 0x10) == directory, "REPARSE_OR_WRONG_TYPE")
        return canonical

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

def duplicate_handle(native, handle):
    """Duplicate an already held Windows object; never reopen its pathname."""
    duplicate = native.api.DuplicateHandle
    duplicate.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
        ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    duplicate.restype = wintypes.BOOL
    copied = wintypes.HANDLE()
    current = wintypes.HANDLE(-1)
    if not duplicate(current, handle, current, ctypes.byref(copied), 0, False, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    return copied.value


@contextmanager
def handle_stream(native, handle):
    """Read the held file through a short-lived object; keep its guard alive."""
    import msvcrt

    identity = native.info(handle, 18, 24)
    reopen = native.api.ReOpenFile
    reopen.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
    reopen.restype = wintypes.HANDLE
    # Reopen the retained object, never its pathname. Closing this read object
    # lets Windows retire its private cache map while the original no-write/
    # no-delete guard and the separate custody DuplicateHandle remain alive.
    copied = reopen(handle, 0x80000000, 1, 0x08000000)
    if copied == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        os.set_handle_inheritable(copied, False)
        check(native.info(copied, 18, 24) == identity, "REOPENED_FILE_ID_CHANGED")
        flags, _ = struct.unpack("<II", native.info(copied, 9, 8))
        check(not flags & (0x400 | 0x10), "REOPENED_REPARSE_OR_WRONG_TYPE")
        descriptor = msvcrt.open_osfhandle(copied, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        native.api.CloseHandle(copied)
        raise
    try:
        reader = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with reader:
        reader.seek(0)
        try:
            yield reader
        finally:
            check(native.info(handle, 18, 24) == identity, "ORIGINAL_FILE_ID_CHANGED")
            check(native.info(copied, 18, 24) == identity, "REOPENED_FILE_ID_CHANGED")

def full_hash(stream, size):
    stream.seek(0)
    digest = hashlib.sha256()
    count = 0
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
        count += len(chunk)
    check(count == size, "CONTENT_SIZE_CHANGED")
    return digest.hexdigest()
