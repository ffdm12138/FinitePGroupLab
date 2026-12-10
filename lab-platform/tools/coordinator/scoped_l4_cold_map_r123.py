"""Full-content L4 cold reads when a historical token cannot authenticate this file."""
import ctypes
import hashlib
import os
from pathlib import Path
import stat
import time

import scoped_native_runtime as runtime_sources
import native_paid_map as batch
import native_artifact_map as artifact_maps
import scoped_paid_l4_context as l4_context

ORIGINALS = {
    "scoped_leaf_producer_r12.py":"7b36f1baf08961f6016491020aff0bce6128df81eaae399d47788c1aa9b411c6",
    "bounded_paid_input_batch_r122.py":"8d3dabe2280ea41dd09b73f47493e104e8df2c6c466e5cca963d7a19c0e305d8",
    "scoped_paid_windows_change_bindings_r12.py":"b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033",
}

CURRENT_ORIGINALS = {**runtime_sources.group("L4_CORE"), **runtime_sources.group("PAID_MAP")}


import core as _static_core
import planning_input_paths as _static_planning_input_paths

class PlainParents:
    """Verify the actual canonical parents once per protected namespace lifetime."""
    def __init__(self, guard):
        self.guard = guard
        self.window = guard.window
        self.handles = {}
        self.roots = (guard.root/".lake", guard.pinned/"lib/lean", guard.pinned/"bin")

    def begin(self, path):
        fresh = _static_planning_input_paths
        guard, win = self.guard, self.window
        if (guard.closed or win is None or guard.window is not win or not path.is_absolute()
                or not any(path.is_relative_to(base) for base in self.roots)):
            return False
        # Preserve the original canonical check on every file, including a leaf reparse.
        if path.resolve() != path:
            raise ValueError("FRESH_ARTIFACT_PATH_NOT_CANONICAL")
        attrs = path.lstat()
        if stat.S_ISLNK(attrs.st_mode) or attrs.st_file_attributes & 0x400:
            raise ValueError("FRESH_ARTIFACT_REPARSE_PATH")
        parent = path.parent
        if parent in self.handles:
            return True
        if len(self.handles) >= 2048:
            return False
        fresh.artifact_path(parent)
        win.directory(parent)
        # Shared upper roots were certified by JournalWindow; directory replacements and
        # reparse changes inside or above a root invalidate its original continuous interval.
        if any(x not in win.dirs for x in (parent,*parent.parents)):
            return False
        guard.check_clean()
        # Do not deny data reads/writes in unrelated directories. The direct parent
        # itself cannot be renamed/deleted while its scoped handle is open.
        handle = guard.api.open(str(parent), 0x80, 3, None, 3, 0x02200000, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            return False
        try:
            guard.api.verify_path(handle,parent,directory=True)
            if win.ident(handle) != (win.volume,win.dirs[parent]):
                raise ValueError("L4_COLD_PARENT_IDENTITY_CHANGED")
            self.handles[parent] = handle
        except BaseException:
            guard.api.api.CloseHandle(handle)
            raise
        return True

    def verify(self):
        for path,handle in self.handles.items():
            self.guard.api.verify_path(handle,path,directory=True)
            if self.window.ident(handle) != (self.window.volume,self.window.dirs[path]):
                raise ValueError("L4_COLD_PARENT_REPLACED")

    def close(self):
        for handle in self.handles.values():
            self.guard.api.api.CloseHandle(handle)
        self.handles.clear()


def maps_for(root, deadline, *, plain_parents=True):
    """The frozen provider still owns setup selection, original map, budgets, Win32 transfer and final window."""
    fresh = _static_planning_input_paths

    class ColdMaps(batch.FiniteMaps):
        def __init__(self):
            super().__init__(root,deadline)
            self.cold_window = None
            self.floor = None
            self.parents = None
            self.expired_full_hashes = self.absent_full_hashes = 0

        def forget_window(self):
            if self.parents is not None:
                self.parents.close()
            self.cold_window = self.floor = self.parents = None

        def read(self, path):
            guard, reader = self.guard,self.cold
            if (guard is None or reader is None or guard.window is None or guard.closed
                    or reader.seeding or reader.phase_guards is not self.file_guard
                    or str(path) in guard.handles or artifact_maps.R12.reader.get() is not self):
                return super().read(path)
            if self.cold_window is not guard.window:
                self.forget_window()
                epoch,floor,_ = guard.window.state()
                if epoch != guard.window.epoch:
                    return super().read(path)
                self.cold_window,self.floor = guard.window,floor
                if plain_parents:
                    self.parents = PlainParents(guard)
            name = path.relative_to(self.root).as_posix() if path.is_relative_to(self.root) else str(path)
            token = reader.paid.get(name)
            if token is not None:
                ident = token["identity"]
                if not (ident[0] == self.cold_window.volume.hex() and ident[2] == self.cold_window.epoch
                        and token["checkpoint"] < self.floor):
                    return super().read(path)
            batch.require(time.monotonic() < self.deadline,"BATCH_DEADLINE")
            if self.parents is None or not self.parents.begin(path):
                fresh.artifact_path(path)
            if self.resource_check is not None and reader.open_count % 128 == 0:
                self.resource_check()
            reader.open_count += 1
            with reader.api.guarded(path) as (handle, stream):
                before = os.fstat(stream.fileno())
                batch.require(stat.S_ISREG(before.st_mode) and before.st_size > 0,"EMPTY_OR_NONREGULAR_INPUT")
                total = 0
                digest = hashlib.sha256()
                for data in iter(lambda: stream.read(1 << 20),b""):
                    total += len(data)
                    digest.update(data)
                batch.require(total == before.st_size,"CONTENT_SIZE_CHANGED")
                after = os.fstat(stream.fileno())
                batch.require((before.st_size,before.st_mtime_ns,before.st_ino)
                              == (after.st_size,after.st_mtime_ns,after.st_ino),"FILE_CHANGED_IN_GUARD")
                result = {"path":name,"bytes":total,"sha256":digest.hexdigest()}
                reader.hashed_bytes += total
                self.file_guard.retain(path,handle,result)
            batch.require(str(path) in guard.handles and self.cold_window is guard.window,"FILE_NOT_RETAINED")
            self.expired_full_hashes += int(token is not None)
            self.absent_full_hashes += int(token is None)
            self.added.append(result["path"])
            return result

        def close(self):
            try:
                self.forget_window()
            finally:
                super().close()

    return ColdMaps()


def install(root, session, sources):
    is_live_repo_root = _static_core.is_live_repo_root
    if (os.name != "nt" or not is_live_repo_root(root) or type(session) is not l4_context.FiniteL4Maps
            or session.maps is not None or not session.check_slot()
            or sources != {"tools/coordinator/"+k:v for k,v in CURRENT_ORIGINALS.items()}):
        return None
    l4_context.checked_batch(artifact_maps.R12)
    session.check_sources()
    maps = maps_for(session.root,session.started+3*3600)
    maps.resource_check = session.check_resources
    session.created = batch.process_created()
    session.owner = os.getpid()
    session.maps = maps
    return maps
