"""One synchronous planning call's retained paths; never native/build authority.

Windows directories keep LIST_DIRECTORY/no-share-delete handles and files keep
read/no-share-write/no-share-delete handles. Repeated references reuse those
same objects. Every handle is checked again and closed before the call returns.
Digests and bounded retained bytes are reused only inside these same live objects.
Native before/GO/after guards still independently hash their own actual inputs.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import ctypes
import os
from pathlib import Path
import stat
import threading

import windows_file_identity as native_files


_ACTIVE = ContextVar("lean_planning_input_paths", default=None)
_MAX_PATHS = 100000
_MAX_RETAINED_BYTES = 16 << 20
_MAX_RETAINED_FILE_BYTES = 1 << 20
_MAX_SOURCE_HEADER_BYTES = 8 << 20
_PATH_TYPE = type(Path())


class PlanningPathError(ValueError):
    pass


def _need(condition, reason):
    if not condition:
        raise PlanningPathError("LEAN_PLANNING_PATHS:" + reason)


def artifact_path(path: Path) -> None:
    """Check existing ancestors too: Windows junctions are not plain directories."""
    scope = None
    if type(path) is _PATH_TYPE and path.is_absolute():
        scope = _current()
        if scope is not None and scope.native is not None:
            held = scope.held.get(path)
            if held is not None:
                canonical = scope.native.verify_path(held[0], path, directory=held[1])
                _need(scope.native.info(held[0], 18, 24) == held[2], "PATH_FILE_ID_CHANGED")
                # Path equality folds case on Windows. Only the exact native
                # canonical spelling may reuse this original protected path.
                if str(canonical) == str(path):
                    scope.stats["artifact_path_hits"] += 1
                    return
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("FRESH_ARTIFACT_PATH_NOT_CANONICAL")
    for item in (path, *path.parents):
        if scope is not None and scope.native is not None:
            held = scope.held.get(item)
            if held is not None and held[1]:
                canonical = scope.native.verify_path(held[0], item, directory=True)
                _need(scope.native.info(held[0], 18, 24) == held[2], "PATH_FILE_ID_CHANGED")
                # This directory and its complete ancestry remain held by this
                # live owner. Reuse only the exact native canonical spelling.
                if str(canonical) == str(item):
                    scope.stats["artifact_ancestor_hits"] += 1
                    return
        try:
            st = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise ValueError("FRESH_ARTIFACT_REPARSE_PATH")



def _absolute(path):
    # pathlib paths are immutable. Reusing an absolute instance preserves its
    # exact spelling without reparsing every component on every reference.
    if type(path) is _PATH_TYPE and path.is_absolute():
        return path
    return Path(path).absolute()


class _PathScope:
    def __init__(self):
        self.owner = (os.getpid(), threading.get_ident())
        self.native = native_files.WindowsFile() if os.name == "nt" else None
        self.held = {}
        self.references = {}
        self.content_references = {}
        self.content_bytes = {}
        self.content_bytes_used = 0
        # Immutable parse data only; every hit still authenticates held content.
        self.source_headers = {}
        self.source_header_bytes = 0
        self.closed = False
        self.stats = {"plain_requests": 0, "unique_paths": 0,
                      "reference_requests": 0, "reference_hits": 0,
                      "retained_directories": 0, "retained_files": 0,
                      "content_hashes": 0, "content_hits": 0, "retained_byte_hits": 0,
                      "artifact_path_hits": 0, "artifact_ancestor_hits": 0,
                      "source_header_hits": 0, "source_header_entries": 0}

    def _check(self):
        _need(not self.closed and self.owner == (os.getpid(), threading.get_ident())
              and _ACTIVE.get() is self, "PRIVATE_LIVE_CALL_REQUIRED")

    def _hold(self, path, directory):
        _need(path not in self.held and len(self.held) < _MAX_PATHS, "PATH_BUDGET_OR_DUPLICATE")
        access, sharing = (0x81, 3) if directory else (0x80000000, 1)
        flags = 0x00200000 | (0x02000000 if directory else 0x08000000)
        handle = self.native.open(str(path), access, sharing, None, 3, flags, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.native.verify_path(handle, path, directory=directory)
            identity = self.native.info(handle, 18, 24)
        except BaseException:
            self._close_handle(handle)
            raise
        self.held[path] = (handle, directory, identity)
        self.stats["unique_paths"] += 1
        self.stats["retained_directories" if directory else "retained_files"] += 1

    def plain(self, path, fallback):
        self._check()
        self.stats["plain_requests"] += 1
        if self.native is None:
            # POSIX directory handles do not enforce the Windows rename lock.
            # Keep the original complete checks instead of emulating assurance.
            return fallback(path)
        path = _absolute(path)
        cached = self.held.get(path)
        if cached is not None:
            if cached[1]:
                self.native.verify_path(cached[0], path, directory=True)
            return path
        _need(path.is_absolute() and len(path.drive) == 2 and ":" not in str(path)[2:]
              and self.native.api.GetDriveTypeW(path.anchor) == 3, "LOCAL_FIXED_VOLUME_REQUIRED")
        _need(".." not in path.parts, "NONCANONICAL_PATH")
        parent = self.held.get(path.parent)
        if parent is None:
            _need(path.resolve() == path, "NONCANONICAL_PATH")
            missing = []
            for ancestor in path.parents:
                retained = self.held.get(ancestor)
                if retained is not None:
                    _need(retained[1], "PARENT_NOT_DIRECTORY")
                    break
                missing.append(ancestor)
            for ancestor in reversed(missing):
                self._hold(ancestor, True)
        else:
            _need(parent[1], "PARENT_NOT_DIRECTORY")
            # This parent and its complete ancestry were checked when held.
            # Their no-share-delete handles prevent replacement. The new child
            # still receives _hold's actual final-name/reparse/type/FileId
            # checks, so aliases cannot use this path to evade canonicality.
        info = path.lstat()
        _need(not stat.S_ISLNK(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)),
            "REPARSE_PATH")
        directory = stat.S_ISDIR(info.st_mode)
        _need(directory or stat.S_ISREG(info.st_mode), "NOT_FILE_OR_DIRECTORY")
        self._hold(path, directory)
        return path

    def resolve(self, root, pinned, ref, resolve):
        self._check()
        self.stats["reference_requests"] += 1
        # Validation of the complete reference remains the caller's job. The
        # entire binding is part of the key; paths alone cannot alias hashes.
        key = (str(_absolute(root)), str(_absolute(pinned)),
               ref["location"], ref["path"], ref["bytes"], ref["sha256"])
        if key in self.references and self.native is not None:
            self.stats["reference_hits"] += 1
            return self.references[key]
        path = resolve()
        _need(self.native is None or path in self.held, "UNRETAINED_RESOLVED_PATH")
        self.references[key] = path
        return path

    @contextmanager
    def _read_stream(self, path):
        """Read the retained file through a temporary object derived from its handle."""
        self._check()
        _need(self.native is not None, "WINDOWS_NATIVE_SCOPE_REQUIRED")
        held = self.held.get(path)
        _need(held is not None and not held[1], "CONTENT_OBJECT_NOT_RETAINED")
        handle, _directory, identity = held
        _need(self.native.info(handle, 18, 24) == identity, "CONTENT_FILE_ID_CHANGED")
        with native_files.handle_stream(self.native, handle) as stream:
            try:
                yield stream
            finally:
                self._check()
                _need(self.native.info(handle, 18, 24) == identity, "CONTENT_FILE_ID_CHANGED")

    def _content_reference(self, path, *, retain=False):
        """Reuse completed content only while its exact original file stays held."""
        self._check()
        if self.native is None:
            return None
        cached = self.content_references.get(path)
        if cached is None:
            return None
        held = self.held.get(path)
        _need(held is not None and not held[1]
              and (held[0], held[2]) == cached[:2], "CONTENT_OBJECT_NOT_RETAINED")
        _need(self.native.info(held[0], 18, 24) == held[2], "CONTENT_FILE_ID_CHANGED")
        if retain:
            raw = self.content_bytes.get(path)
            if raw is None:
                return None
            self.stats["retained_byte_hits"] += 1
        self.stats["content_hits"] += 1
        return (raw, dict(cached[2])) if retain else dict(cached[2])

    def _record_content_reference(self, path, reference, *, retained=None):
        """Record the actual completed read, never a caller's expected reference."""
        self._check()
        if self.native is None:
            return
        held = self.held.get(path)
        _need(held is not None and not held[1], "CONTENT_OBJECT_NOT_RETAINED")
        _need(self.native.info(held[0], 18, 24) == held[2], "CONTENT_FILE_ID_CHANGED")
        old = self.content_references.get(path)
        value = (held[0], held[2], dict(reference))
        _need(old is None or old == value, "CONTENT_CHANGED_WITHIN_RETAINED_CALL")
        _need(retained is None or type(retained) is bytes and len(retained) == reference["bytes"],
              "RETAINED_CONTENT_SHAPE")
        self.content_references[path] = value
        self.stats["content_hashes"] += 1
        # Only read_file's completed, identity-checked byte stream enters here.
        # Capacity changes reuse eligibility only; overflow keeps the normal read.
        if (retained is not None and path not in self.content_bytes
                and len(retained) <= _MAX_RETAINED_FILE_BYTES
                and self.content_bytes_used + len(retained) <= _MAX_RETAINED_BYTES):
            self.content_bytes[path] = retained
            self.content_bytes_used += len(retained)

    def _native_objects(self):
        """Borrow this live call's actual objects; their sole owner remains this scope.

        The native guard must still check status and full content SHA itself.
        A normal public plan closes these objects before returning its selection.
        This accessor neither transfers ownership nor creates native authority.
        """
        self._check()
        _need(self.native is not None, "WINDOWS_NATIVE_SCOPE_REQUIRED")
        return tuple((handle, path, directory)
                     for path, (handle, directory, _identity) in self.held.items())

    def _native_file(self, path):
        """Return only an already held canonical file, never reopen or resolve it."""
        self._check()
        _need(self.native is not None, "WINDOWS_NATIVE_SCOPE_REQUIRED")
        value = self.held.get(path)
        if value is None:
            return None
        handle, directory, _identity = value
        _need(not directory, "NATIVE_INPUT_NOT_FILE")
        return handle

    @contextmanager
    def _native_interval(self):
        """Retain original objects while preventing later control reads from enrolling.

        Borrowing and complete content checks have already finished. During the
        actual native interval normal path readers have their original behavior;
        they cannot add unrelated files to this fixed set of retained objects.
        """
        self._check()
        _need(self.native is not None, "WINDOWS_NATIVE_SCOPE_REQUIRED")
        token = _ACTIVE.set(None)
        try:
            yield
        finally:
            try:
                _need(not self.closed and self.owner == (os.getpid(), threading.get_ident())
                      and _ACTIVE.get() is None, "PRIVATE_NATIVE_INTERVAL_OWNER_CHANGED")
            finally:
                _ACTIVE.reset(token)

    def _close_handle(self, handle):
        _need(self.native.api.CloseHandle(handle), "HANDLE_CLOSE_FAILED")

    def close(self):
        first_error = None
        try:
            if self.native is not None:
                for path, (handle, directory, identity) in self.held.items():
                    try:
                        self.native.verify_path(handle, path, directory=directory)
                        _need(self.native.info(handle, 18, 24) == identity, "FINAL_PATH_IDENTITY_CHANGED")
                    except BaseException as exc:
                        if first_error is None:
                            first_error = exc
        finally:
            if self.native is not None:
                for handle, _directory, _identity in reversed(tuple(self.held.values())):
                    try:
                        self._close_handle(handle)
                    except BaseException as exc:
                        if first_error is None:
                            first_error = exc
            self.closed = True
            self.references.clear()
            self.content_references.clear()
            self.content_bytes.clear()
            self.content_bytes_used = 0
            self.source_headers.clear()
            self.source_header_bytes = 0
            self.held.clear()
        if first_error is not None:
            raise first_error


@contextmanager
def _planning_scope():
    """Create a fresh internal scope, including when a public call is nested."""
    scope = _PathScope()
    token = _ACTIVE.set(scope)
    try:
        yield scope
    finally:
        try:
            scope.close()
        finally:
            _ACTIVE.reset(token)


@contextmanager
def _reading_scope():
    """Continue a private read call's live owner, or own a fresh standalone call.

    Public plans and native selections still use _planning_scope directly.
    This continuation accepts no scope, digest, selection or qualification flag.
    """
    scope = _current()
    if scope is None:
        with _planning_scope() as scope:
            yield scope
    else:
        try:
            yield scope
        finally:
            scope._check()


def _current():
    scope = _ACTIVE.get()
    _need(scope is None or type(scope) is _PathScope, "PRIVATE_SCOPE_TYPE")
    if scope is not None:
        scope._check()
    return scope


def _plain(path, fallback):
    scope = _current()
    return fallback(path) if scope is None else scope.plain(path, fallback)


def _read_stream(path):
    """Retained Windows objects share one reader; ordinary reads stay strict."""
    scope = _current()
    if scope is None or scope.native is None:
        return path.open("rb")
    return scope._read_stream(path)


def _content_reference(path, *, retain=False):
    scope = _current()
    return None if scope is None else scope._content_reference(path, retain=retain)


def _record_content_reference(path, reference, *, retained=None):
    scope = _current()
    if scope is not None:
        scope._record_content_reference(path, reference, retained=retained)


def _resolve(root, pinned, ref, resolve):
    scope = _current()
    return resolve() if scope is None else scope.resolve(root, pinned, ref, resolve)
