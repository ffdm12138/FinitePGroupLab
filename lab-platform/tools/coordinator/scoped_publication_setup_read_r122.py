"""Authenticated setup bytes for explicitly scoped historical-publication readers."""
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import ctypes
import hashlib
import os
from pathlib import Path
import re
import stat
import threading

import scoped_paid_windows_change_bindings_r12 as native
import theorem_tree_leaf as leaf


import scoped_native_runtime as runtime_sources

_ORIGINAL_LEAF = runtime_sources.pin("theorem_tree_leaf.py")
_SELF = Path(__file__).resolve()
_SELF_AT_IMPORT = hashlib.sha256(_SELF.read_bytes()).hexdigest()
_WINDOWS_READER = "b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033"
_ACTIVE = ContextVar("scoped_publication_setup_bytes", default=None)
_MAX_FILES = 64
_MAX_DIRECTORIES = 192
_MAX_RETAINED = 64 << 20
_MAX_FILE = leaf.MAX_JSON_BYTES


class _Memory(ctypes.Structure):
    _fields_ = [("length",ctypes.c_uint32),("load",ctypes.c_uint32)] + [
        (k,ctypes.c_uint64) for k in ("total","available","page","page_available",
                                     "virtual","virtual_available","extended")]


def _headroom(size):
    memory = _Memory()
    memory.length = ctypes.sizeof(memory)
    return bool(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory))
                and memory.available >= (3 << 30) + size + (1 << 20))


def _versions():
    files = [Path(module.__file__).resolve() for module in (leaf, native)]
    if files[0].name != "theorem_tree_leaf.py" or files[1] != files[0].with_name("scoped_paid_windows_change_bindings_r12.py"):
        raise ValueError("SETUP_READER_MODULE_ORIGIN")
    files.append(_SELF)
    versions = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    if (versions[files[0].name] != _ORIGINAL_LEAF or versions[files[1].name] != runtime_sources.pin("scoped_paid_windows_change_bindings_r12.py")
            or versions[_SELF.name] != _SELF_AT_IMPORT):
        raise ValueError("SETUP_READER_SOURCE_CHANGED")
    return versions


def _eligible(root, path):
    if path.parent == root/".coord/build_exit":
        return re.fullmatch(r"B-[A-Za-z0-9_-]+\.module\.setup\.json", path.name) is not None
    ir = root/".lake/build/ir"
    if not path.is_relative_to(ir) or not path.name.endswith(".setup.json"):
        return False
    parts = path.relative_to(ir).parts
    return (bool(parts) and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v)
            for v in (*parts[:-1], parts[-1][:-len(".setup.json")])))


class SetupReads:
    def __init__(self, root, check_budget):
        self.root = root
        self.owner = os.getpid(), threading.get_ident()
        self.check_budget = check_budget
        self.stack = ExitStack()
        self.files = {}
        self.dirs = {}
        self.retained = 0
        self.closed = False
        self.failed = False
        self.api = native.WindowsFile() if os.name == "nt" else None
        self.sources = _versions()
        self.stats = dict(physical_reads=0, physical_bytes=0, cache_hits=0, reused_bytes=0,
                          fallbacks=0, verify_calls=0, peak_retained_bytes=0, held_files=0,
                          held_directories=0)

    def _owner_ok(self):
        return not self.closed and self.owner == (os.getpid(), threading.get_ident()) and _ACTIVE.get() is self

    def _check_budget(self):
        if self.check_budget is not None:
            self.check_budget()

    def _verify_dir(self, path, handle, identity):
        self.api.verify_path(handle, path, directory=True)
        now = path.lstat()
        if (not stat.S_ISDIR(now.st_mode) or now.st_file_attributes & 0x400
                or (now.st_dev, now.st_ino) != identity):
            raise ValueError("SETUP_ANCESTOR_CHANGED")

    def _anchor(self, path):
        if path in self.dirs:
            self._verify_dir(path, *self.dirs[path])
            return
        h = self.api.open(str(path), 0x80, 1|2, None, 3, 0x02000000|0x00200000, None)
        if h == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        self.stack.callback(self.api.api.CloseHandle,h)
        old = path.lstat()
        ident = old.st_dev, old.st_ino
        if not ident[1] or int.from_bytes(self.api.info(h,18,24)[8:24],"little") != ident[1]:
            raise ValueError("SETUP_DIRECTORY_ID_UNAVAILABLE")
        self._verify_dir(path,h,ident)
        self.dirs[path] = h,ident
        self.stats["held_directories"] = len(self.dirs)

    def _verify_file(self, path, entry):
        handle,stream,identity,_,_ = entry
        self.api.verify_path(handle,path)
        now = path.lstat()
        if (not stat.S_ISREG(now.st_mode) or now.st_file_attributes & 0x400
                or leaf._identity(now) != identity or leaf._identity(os.fstat(stream.fileno())) != identity):
            raise ValueError("SETUP_GUARDED_FILE_CHANGED")

    def _read(self, stream, size):
        self._check_budget()
        stream.seek(0)
        # The scope admits at most one bounded setup per read. Reading an
        # extra byte catches either truncation or growth under the same handle.
        raw = stream.read(size+1)
        leaf.need(len(raw) == size, "FILE_CHANGED")
        self._check_budget()
        self.stats["physical_reads"] += 1
        self.stats["physical_bytes"] += len(raw)
        return raw

    def file_bytes(self, path, retain, limit):
        self._check_budget()
        leaf.need(path.is_absolute() and path.resolve() == path
                  and not any(p.is_symlink() for p in (path,*path.parents)), "PLAIN_PATH")
        before = path.stat()
        leaf.need(stat.S_ISREG(before.st_mode) and (limit is None or before.st_size <= limit), "FILE_SIZE")
        size = before.st_size
        if self.api is None or size > _MAX_FILE:
            self.stats["fallbacks"] += 1
            return leaf.file_bytes(self.root,path,retain=retain,limit=limit)
        entry = self.files.get(path)
        if entry is None:
            parents = tuple(reversed(path.parents))
            if (len(self.files) >= _MAX_FILES or size+self.retained > _MAX_RETAINED or not _headroom(size)
                    or len(self.dirs)+sum(p not in self.dirs for p in parents) > _MAX_DIRECTORIES):
                self.stats["fallbacks"] += 1
                return leaf.file_bytes(self.root,path,retain=retain,limit=limit)
            for parent in parents:
                self._anchor(parent)
            handle,stream = self.stack.enter_context(self.api.guarded(path))
            file_id = self.api.status(handle)[0][1]  # confirmed fixed NTFS, file ID and USN
            identity = leaf._identity(before)
            if (not before.st_ino or int.from_bytes(bytes.fromhex(file_id),"little") != before.st_ino
                    or leaf._identity(os.fstat(stream.fileno())) != identity):
                raise ValueError("SETUP_FILE_OPEN_RACE")
            raw = self._read(stream,size)
            digest = hashlib.sha256(raw).hexdigest()
            entry = handle,stream,identity,raw,digest
            self._verify_file(path,entry)
            self.files[path] = entry
            self.retained += size
            self.stats["peak_retained_bytes"] = self.retained
            self.stats["held_files"] = len(self.files)
        else:
            for parent in path.parents:
                self._verify_dir(parent,*self.dirs[parent])
            self._verify_file(path,entry)
            self.stats["cache_hits"] += 1
            self.stats["reused_bytes"] += size
        return (entry[3] if retain else None,
                {"path":path.relative_to(self.root).as_posix(),"bytes":size,"sha256":entry[4]})

    def verify_for_commit(self):
        if not self._owner_ok() or self.failed:
            raise ValueError("SETUP_READ_SCOPE_LOST")
        try:
            self._check_budget()
            if _versions() != self.sources:
                raise ValueError("SETUP_READ_IMPLEMENTATION_CHANGED")
            for path,args in self.dirs.items():
                self._verify_dir(path,*args)
            for path,entry in self.files.items():
                self._verify_file(path,entry)
            self._check_budget()
        except BaseException:
            self.failed = True
            raise
        self.stats["verify_calls"] += 1
        return dict(self.stats,sources=dict(self.sources))

    def close(self):
        self.closed = True
        try:
            # The caller verified while owning its publication/writer. A context
            # leaves only native release work after that irreversible decision.
            self.stack.__exit__(GeneratorExit, GeneratorExit(), None)
        finally:
            self.files.clear()
            self.dirs.clear()
            self.retained = 0


@contextmanager
def held_setup_scope(root, *, check_budget=None):
    root = Path(root).resolve()
    prior = _ACTIVE.get()
    if prior is not None and prior.root == root and prior._owner_ok():
        if check_budget is not None and prior.check_budget != check_budget:
            raise ValueError("SETUP_SCOPE_RESOURCE_OWNER_CHANGED")
        yield prior
        return
    scope = SetupReads(root,check_budget)
    token = _ACTIVE.set(scope)
    try:
        yield scope
    finally:
        try:
            scope.close()
        finally:
            _ACTIVE.reset(token)


def setup_file_bytes(root, path, *, retain=False, limit=None):
    scope = _ACTIVE.get()
    if (scope is None or not scope._owner_ok() or scope.root != Path(root).resolve()
            or not _eligible(scope.root, Path(path))):
        return leaf.file_bytes(root,path,retain=retain,limit=limit)
    if scope.failed:
        raise ValueError("SETUP_READ_SCOPE_LOST")
    try:
        return scope.file_bytes(Path(path),retain,limit)
    except BaseException:
        scope.failed = True
        raise


def setup_bound(root, reference, *, retain=False, limit=None):
    scope = _ACTIVE.get()
    if (scope is None or not scope._owner_ok() or scope.root != Path(root).resolve()
            or type(reference) is not dict or type(reference.get("path")) is not str
            or not _eligible(scope.root, scope.root/reference["path"])):
        return leaf.bound(root,reference,retain=retain,limit=limit)
    # Preserve the original reader's exact reference shape and equality check.
    leaf.need(set(reference) == {"path","bytes","sha256"} and type(reference["bytes"]) is int
              and reference["bytes"] >= 0 and type(reference["sha256"]) is str
              and re.fullmatch(r"[0-9a-f]{64}",reference["sha256"]) is not None, "REFERENCE")
    raw,current = setup_file_bytes(root,scope.root/reference["path"],retain=retain,limit=limit)
    if current != reference:
        scope.failed = True
        leaf.need(False,"REFERENCE_CHANGED")
    return raw
