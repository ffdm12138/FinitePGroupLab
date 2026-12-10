"""Held native input maps and their finite/live authority; no producer callbacks."""
from contextlib import closing
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
import ctypes
import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import threading
import time

import native_artifact_map as artifact_maps
import native_parent_catalog as parent_catalog
import native_module_contract as module_contract
import fresh_artifact as fresh
import scoped_native_runtime as runtime_sources
import theorem_tree_leaf as leaf

R12_SCOPE = artifact_maps.R12
R126_SCOPE = artifact_maps.R126


import build_resource_native as _static_build_resource_native
import fresh_artifact as _static_fresh_artifact
import native_grant_evidence as _static_native_grant_evidence
import planning_input_paths as _static_planning_input_paths
import theorem_tree_leaf as _static_theorem_tree_leaf

def checked_owner():
    path = Path(__file__).resolve()
    module = sys.modules.get(__name__)
    require(module is not None and module.__dict__ is globals(), "BATCH_MAP_OWNER_NAMESPACE")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=512 * 1024)
    runtime_sources.require_current_reader(module, path, raw)
    map_path = path.with_name("native_artifact_map.py")
    raw, _ = leaf.file_bytes(map_path.parent, map_path, retain=True, limit=512 * 1024)
    runtime_sources.require_current_reader(artifact_maps, map_path, raw)
    require(R12_SCOPE is artifact_maps.R12 and R126_SCOPE is artifact_maps.R126
            and R12_SCOPE is not R126_SCOPE, "BATCH_MAP_CONTEXT_SPLIT")
    require(artifact_maps.parent_setup is parent_catalog
            and artifact_maps._derived is parent_catalog.derived
            and artifact_maps.parent_bound is parent_catalog.parent_bound
            and artifact_maps.parent_file_bytes is parent_catalog.parent_file_bytes
            and artifact_maps._setup_path is module_contract._setup_path
            and artifact_maps.need is module_contract.need
            and artifact_maps.MODULE == module_contract.MODULE
            and artifact_maps.TARGET == module_contract.TARGET
            and artifact_maps.SETUP == module_contract.SETUP
            and artifact_maps.leaf is leaf and artifact_maps.fresh is fresh
            and artifact_maps.runtime_sources is runtime_sources, "BATCH_MAP_OWNER_ALIAS")
    return artifact_maps





class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(value):
    fresh_artifact = _static_fresh_artifact
    return fresh_artifact.canonical_hash(value)


def process_created(handle=None):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    stamps = [wintypes.FILETIME() for _ in range(4)]
    if not kernel.GetProcessTimes(handle or kernel.GetCurrentProcess(), *map(ctypes.byref, stamps)):
        raise ctypes.WinError(ctypes.get_last_error())
    return (stamps[0].dwHighDateTime << 32) | stamps[0].dwLowDateTime


def fence(conn,row):
    lease = conn.execute("SELECT w.attempt_id,w.fencing_generation,w.state,w.expires_at,w.invalidated_at,"
        "f.current_attempt_id,f.fencing_generation FROM worker_leases w LEFT JOIN task_fencing f ON f.task_id=w.task_id "
        "WHERE w.task_id=? AND w.run_id=? AND w.lease_id=? AND w.worker_id=?",
        tuple(row[k] for k in ("task_id","run_id","lease_id","worker_id"))).fetchone()
    first = (lease and lease[5] is None and lease[6] is None and lease[1]==0 and
             conn.execute("SELECT count(*) FROM worker_leases WHERE task_id=?",(row["task_id"],)).fetchone()[0]==1)
    require(lease and lease[2]=="ACTIVE" and not lease[4] and (first or (lease[0]==lease[5] and lease[1]==lease[6]))
            and datetime.fromisoformat(lease[3])>datetime.now(timezone.utc), "BATCH_LEASE_OR_FENCE_CHANGED")
    return dict(task_id=row["task_id"],run_id=row["run_id"],worker_id=row["worker_id"],
                lease_id=row["lease_id"],attempt=lease[0],generation=lease[1])


def read_db(root):
    db = sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")
    return db


def live_owner(db, task, run):
    science = _static_native_grant_evidence
    if science._science_is_task(task):
        binding = science._science_live_binding(db, task, run)
        require(fence(db, binding) == {k: binding[k] for k in
                ("task_id", "run_id", "worker_id", "lease_id", "attempt", "generation")},
                "BROKER_CURRENT_SCIENCE_FENCE")
        return binding
    task_row = db.execute("SELECT state,owner_run_id,owner_role FROM tasks WHERE task_id=?",(task,)).fetchone()
    require(task_row and tuple(task_row)==("RUNNING",run,"CHILD_WORKER"),"BROKER_CURRENT_CHILD_TASK")
    leases = db.execute("SELECT lease_id,worker_id FROM worker_leases WHERE task_id=? AND run_id=? AND state='ACTIVE'",
                        (task,run)).fetchall()
    require(len(leases)==1,"BROKER_UNIQUE_LEASE")
    lease,worker = leases[0]
    binding = fence(db, dict(task_id=task,run_id=run,worker_id=worker,lease_id=lease))
    slots = db.execute("SELECT s.slot_id,o.outbox_id FROM agent_slots s JOIN spawn_outbox o USING(task_id,slot_id) "
                       "WHERE s.task_id=? AND s.holder=? AND s.state='HELD' AND o.host_actor_id=? AND o.state='ACKED'",
                       (task,worker,worker)).fetchall()
    require(len(slots)==1,"BROKER_UNIQUE_ACK")
    return dict(binding,slot_id=slots[0][0],outbox_id=slots[0][1])


class LiveAuthority:
    """Continuously validate the signed launcher's source and task/slot/fence.

    The actual worker renews with its own progress. This reader cannot renew,
    switch to another lease or revive a released execution.
    """
    fields = frozenset(("task_id", "run_id", "worker_id", "lease_id", "attempt",
                        "generation", "slot_id", "outbox_id"))

    def __init__(self, root, binding, expected_sha256, *, producer_source):
        build_resources = _static_build_resource_native
        self.root = Path(root).resolve()
        require(type(binding) is dict and set(binding) == self.fields
                and all(isinstance(binding[k], str) and binding[k]
                        for k in self.fields - {"generation"})
                and type(binding["generation"]) is int and binding["generation"] >= 0,
                "BATCH_MISSING_SIGNED_AUTHORITY")
        require(isinstance(expected_sha256, str) and re.fullmatch("[0-9a-f]{64}", expected_sha256),
                "BATCH_PROVIDER_SHA_REQUIRED")
        self.binding = MappingProxyType(dict(binding))
        self.provider = expected_sha256
        self.provider_path = Path(__file__).resolve().with_name("bounded_paid_input_batch_r126.py")
        require(type(producer_source) is dict and set(producer_source) == {"path","bytes","sha256"}
                and type(producer_source["bytes"]) is int and producer_source["bytes"] > 0
                and isinstance(producer_source["sha256"],str)
                and re.fullmatch("[0-9a-f]{64}",producer_source["sha256"])
                and isinstance(producer_source["path"],str), "BATCH_PRODUCER_BINDING")
        self.producer_source = MappingProxyType(dict(producer_source))
        code_root = Path(__file__).resolve().parents[2]
        name = Path(producer_source["path"])
        require(not name.drive and not name.root and ".." not in name.parts
                and name.name == "scoped_leaf_producer_r126.py", "BATCH_PRODUCER_PATH")
        self.producer_path = (code_root/name).resolve()
        require(self.producer_path.is_relative_to(code_root), "BATCH_PRODUCER_PATH")
        self.pid, self.creation = os.getpid(), process_created()
        self.budget = build_resources.load_budget(self.root)
        require(self.budget and self.budget["RESERVE_PHYSICAL_BYTES"] >= 3 * 1024**3
                and self.budget["RESERVE_COMMIT_BYTES"] >= 4 * 1024**3, "BATCH_RESERVE")
        self.interval = self.budget["SAMPLE_INTERVAL_MS"] / 1000
        self.native = build_resources.WindowsNative()
        self._lock = threading.Lock()
        self._next_sample = 0
        self._failure = None
        self.check(force=True)

    def check(self, *, force=False):
        require(self._failure is None, self._failure or "BATCH_AUTHORITY_LOST")
        require(self.pid == os.getpid(), "BATCH_OWNER_PROCESS_CHANGED")
        now = time.monotonic()
        if not force and now < self._next_sample:
            return
        with self._lock:
            require(self._failure is None, self._failure or "BATCH_AUTHORITY_LOST")
            now = time.monotonic()
            if not force and now < self._next_sample:
                return
            self._next_sample = 0
            try:
                valid_for = self._verify()
            except Exception as exc:
                self._failure = type(exc).__name__ + ":" + str(exc)[:200]
                raise
            self._next_sample = now + min(self.interval, valid_for)

    def current_source(self):
        # The producer remains an exact signed source. Map execution belongs here.
        checked_owner()
        require(self.provider == runtime_sources.pin("bounded_paid_input_batch_r126.py")
                and self.producer_source["sha256"] == runtime_sources.pin("scoped_leaf_producer_r126.py"),
                "BATCH_APPROVED_SOURCE_CHANGED")
        require(self.producer_path == Path(__file__).resolve().with_name("scoped_leaf_producer_r126.py"),
                "BATCH_PRODUCER_ORIGIN")
        raw, reference = leaf.file_bytes(self.producer_path.parents[2], self.producer_path,
                                         retain=True, limit=512 * 1024)
        require(reference == dict(self.producer_source), "BATCH_PRODUCER_CHANGED")
        return reference

    def _verify(self):
        build_resources = _static_build_resource_native
        b = self.binding
        require(process_created() == self.creation, "BATCH_OWNER_CREATION")
        require(hashlib.sha256(self.provider_path.read_bytes()).hexdigest() == self.provider,
                "BATCH_PROVIDER_CHANGED")
        raw = self.producer_path.read_bytes()
        require(len(raw) == self.producer_source["bytes"]
                and hashlib.sha256(raw).hexdigest() == self.producer_source["sha256"], "BATCH_PRODUCER_CHANGED")
        self.current_source()
        with closing(sqlite3.connect((self.root / ".coord/state.sqlite").as_uri() + "?mode=ro",
                                     uri=True)) as db:
            db.execute("BEGIN")
            expected = {key: b[key] for key in ("task_id", "run_id", "worker_id",
                                                 "lease_id", "attempt", "generation")}
            require(fence(db, b) == expected, "BATCH_LEASE_OR_FENCE_CHANGED")
            task = db.execute("SELECT state,owner_run_id FROM tasks WHERE task_id=?",
                              (b["task_id"],)).fetchone()
            slot = db.execute("SELECT task_id,holder,state FROM agent_slots WHERE slot_id=?",
                              (b["slot_id"],)).fetchone()
            outbox = db.execute("SELECT task_id,slot_id,host_actor_id,state,attempt_id,created_at,acked_at "
                                "FROM spawn_outbox WHERE outbox_id=?", (b["outbox_id"],)).fetchone()
            issued, expiry = db.execute("SELECT issued_at,expires_at FROM worker_leases WHERE lease_id=?",
                                        (b["lease_id"],)).fetchone()
            # The original Main slot API leaves attempt_id empty for the first
            # run. Bind that record to its sole current lease and post-issue ACK.
            first_ack = (outbox and not outbox[4] and b["generation"] == 0
                         and db.execute("SELECT count(*) FROM worker_leases WHERE task_id=?",
                                        (b["task_id"],)).fetchone()[0] == 1)
            require(task == ("RUNNING", b["run_id"])
                    and slot == (b["task_id"], b["worker_id"], "HELD")
                    and outbox and outbox[:4] == (b["task_id"], b["slot_id"], b["worker_id"], "ACKED")
                    and (outbox[4] == b["attempt"] or first_ack) and outbox[6]
                    and issued <= outbox[5] <= outbox[6], "BATCH_TASK_OR_WORKER_SLOT_CHANGED")
        sample = self.native.host(self.root)
        reason = build_resources.budget_reason(self.budget, sample)
        require(reason is None, "BATCH_RESOURCE_" + str(reason))
        valid_for = (datetime.fromisoformat(expiry) - datetime.now(timezone.utc)).total_seconds()
        require(valid_for > 0, "BATCH_LEASE_OR_FENCE_CHANGED")
        return valid_for


class ScienceLiveAuthority(LiveAuthority):
    """Keep native/process/resource checks; modern slots bind run and worker separately."""

    def _verify(self):
        build_resources = _static_build_resource_native
        science = _static_native_grant_evidence
        if not science._science_is_task(self.binding["task_id"]):
            return super()._verify()
        require(process_created() == self.creation, "BATCH_OWNER_CREATION")
        require(hashlib.sha256(self.provider_path.read_bytes()).hexdigest() == self.provider,
                "BATCH_PROVIDER_CHANGED")
        raw = self.producer_path.read_bytes()
        require(len(raw) == self.producer_source["bytes"] and
                hashlib.sha256(raw).hexdigest() == self.producer_source["sha256"], "BATCH_PRODUCER_CHANGED")
        self.current_source()
        with closing(read_db(self.root)) as db:
            require(live_owner(db, self.binding["task_id"], self.binding["run_id"]) == dict(self.binding),
                    "BATCH_TASK_OR_WORKER_SLOT_CHANGED")
            expiry = db.execute("SELECT expires_at FROM worker_leases WHERE lease_id=?",
                                (self.binding["lease_id"],)).fetchone()[0]
        sample = self.native.host(self.root)
        reason = build_resources.budget_reason(self.budget, sample)
        require(reason is None, "BATCH_RESOURCE_" + str(reason))
        valid_for = (datetime.fromisoformat(expiry) - datetime.now(timezone.utc)).total_seconds()
        require(valid_for > 0, "BATCH_LEASE_OR_FENCE_CHANGED")
        return valid_for


class DirectoryEvents:
    """One overlapped, fixed-buffer directory notification stream on a retained NTFS handle."""
    class Overlap(ctypes.Structure):
        _fields_=[("Internal",ctypes.c_size_t),("InternalHigh",ctypes.c_size_t),
                  ("Offset",wintypes.DWORD),("OffsetHigh",wintypes.DWORD),("hEvent",wintypes.HANDLE)]

    def __init__(self,api,path,subtree):
        self.api,self.path,self.subtree=api,path,subtree
        self.k=api.api
        k=self.k
        k.CreateEventW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.BOOL,wintypes.LPCWSTR]
        k.CreateEventW.restype=wintypes.HANDLE
        k.ResetEvent.argtypes=[wintypes.HANDLE]
        k.ReadDirectoryChangesW.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,wintypes.BOOL,
            wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
        k.GetOverlappedResult.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.POINTER(wintypes.DWORD),wintypes.BOOL]
        k.CancelIoEx.argtypes=[wintypes.HANDLE,ctypes.c_void_p]
        k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
        self.h=api.open(str(path),1,7,None,3,0x42200000,None)
        require(self.h not in (None,ctypes.c_void_p(-1).value),"BATCH_PATH_STREAM_OPEN")
        self.event=None
        self.active=False
        try:
            api.verify_path(self.h,path,directory=True)
            self.event=k.CreateEventW(None,True,False,None)
            require(self.event,"BATCH_PATH_STREAM_EVENT")
            self.ov=self.Overlap()
            self.ov.hEvent=self.event
            self.buffer=ctypes.create_string_buffer(65536)
            self.arm()
        except BaseException:
            self.close()
            raise

    def arm(self):
        require(self.k.ResetEvent(self.event),"BATCH_PATH_STREAM_RESET")
        self.ov.Internal=self.ov.InternalHigh=0
        require(self.k.ReadDirectoryChangesW(self.h,self.buffer,len(self.buffer),self.subtree,0x107,
                    None,ctypes.byref(self.ov),None),"BATCH_PATH_STREAM_ARM")
        self.active=True

    def drain(self):
        self.api.verify_path(self.h,self.path,directory=True)
        rows=[]
        for index in range(16):
            state=self.k.WaitForSingleObject(self.event,0)
            if state==258:
                return rows
            require(state==0,"BATCH_PATH_STREAM_WAIT")
            count=wintypes.DWORD()
            require(self.k.GetOverlappedResult(self.h,ctypes.byref(self.ov),ctypes.byref(count),False),
                    "BATCH_PATH_STREAM_RESULT")
            self.active=False
            require(0<count.value<=len(self.buffer),"BATCH_PATH_STREAM_OVERFLOW")
            raw=self.buffer.raw[:count.value]
            self.arm()
            pos=0
            while pos<len(raw):
                require(pos+12<=len(raw),"BATCH_PATH_STREAM_SHORT")
                delta,action,n=struct.unpack_from("<III",raw,pos)
                require(n>0 and n%2==0 and action in (1,2,3,4,5) and pos+12+n<=len(raw)
                        and (delta==0 or delta%4==0 and 12+n<=delta<=len(raw)-pos-12),
                        "BATCH_PATH_STREAM_INVALID")
                name=raw[pos+12:pos+12+n].decode("utf-16-le")
                path=Path(name)
                require(not path.is_absolute() and not path.drive and ".." not in path.parts
                        and ":" not in name and "\0" not in name,"BATCH_PATH_STREAM_NAME")
                rows.append((action,self.path/path))
                if not delta:
                    break
                pos+=delta
        raise Refused("BATCH_PATH_STREAM_BUDGET")

    def close(self):
        if self.active:
            self.k.CancelIoEx(self.h,ctypes.byref(self.ov))
            count=wintypes.DWORD()
            self.k.GetOverlappedResult(self.h,ctypes.byref(self.ov),ctypes.byref(count),True)
            self.active=False
        if self.event:self.k.CloseHandle(self.event);self.event=None
        if self.h:self.k.CloseHandle(self.h);self.h=None


class SeparateFileObject:
    """Hold a continuously protected name on a distinct, unread kernel file object."""

    def __init__(self, guard):
        self.guard = guard
        self.opened = self.attempts = 0
        self.phase_paths = []

    @property
    def closed(self):
        return self.guard.closed

    def retain(self, path, content_handle, reference):
        guard = self.guard
        window = guard.window
        require(not guard.closed and window is not None, "SEPARATE_GUARD_NO_WINDOW")
        path = Path(path)
        try:
            guard.api.verify_path(content_handle, path)
            self.attempts += 1
            # The existing read handle still denies writes and deletion. Open a
            # second read-only file object at this path and transfer that object
            # to the original phase guard without reading its data stream.
            with guard.api.guarded(path) as (lease_handle, _):
                self.opened += 1
                require(window.ident(content_handle) == window.ident(lease_handle), "SEPARATE_GUARD_FILE_IDENTITY")
                guard.retain(path, lease_handle, reference)
                require(not guard.closed and guard.window is window, "SEPARATE_GUARD_LOST")
                retained, stored = guard.handles[str(path)]
                require(stored == reference and window.ident(retained) == window.ident(content_handle), "SEPARATE_GUARD_TRANSFER")
                guard.api.verify_path(retained, path)
                guard.api.verify_path(content_handle, path)
            self.phase_paths.append(reference["path"])
        except BaseException:
            # The native retain may already have inserted a handle when a later
            # path or journal check fails. No future request may reuse that map.
            guard.close()
            raise


class SharedMaps:
    """The cache and its proof have exactly the same lifetime as the kernel handles."""
    def __init__(self, root):
        self.root = root
        self.guard = self.cold = self.file_guard = None
        self.core = self.runtime = None
        self.hits = 0
        self.added = []
        self.simple = False
        self.baseline_tool = None
        self.memo = None
        self.fallback = None
        self.resource_check = None
        self.previous_setup = None
        self.rebound_files = 0
        self.rebound_directories = 0
        self.anchor_checks = 0
        self.notification_rows = 0
        self.completed = {}
        self.protected_input_prepare = None
        self.protected_input_finish = None
        self.streams = {}
        self.expected_append = None
        self.proved_appends = 0

    def check(self):
        self._check_live(force=True)
        if self.resource_check is not None:
            self.resource_check()
        self.guard.check_clean()
        require(self.guard.window is not None, "BATCH_JOURNAL_UNPROVED")
        self.anchor_checks += len(self.guard.window.anchors)
        require(self.guard.window.prove(), "BATCH_JOURNAL_UNPROVED")
        self.guard.check_clean()

    def read(self, path):
        name = str(path)
        self._check_live(force=False)
        entry = self.guard.handles.get(name)
        if entry is not None:
            self.hits += 1
            return entry[1]
        fresh_artifact = _static_planning_input_paths
        fresh_artifact.artifact_path(path)
        if self.resource_check is not None and self.cold.open_count % 128 == 0:
            self.resource_check()
        result = self.cold.read(path)
        require(name in self.guard.handles and self.guard.window is not None, "FILE_NOT_RETAINED")
        self.added.append(result["path"])
        return result

    def between_grants(self):
        # A previously completed grant can publish a new .lake component. No
        # consumer spans this gap. Rebind all old file names/ancestors when
        # a broad namespace signal requires this conservative O(N) check.
        # Pinned core/runtime and nonrecursive root changes always refuse.
        guard = self.guard
        roots = (guard.root/".lake",guard.pinned/"lib/lean",guard.pinned/"bin")
        directories = {p:False for subtree in roots for p in subtree.parents}
        directories.update({p:True for p in roots})
        ordered = sorted(directories, key=lambda path:len(path.parts))
        require(len(ordered)==len(guard.notifications), "BATCH_NAMESPACE_COVERAGE")
        k = guard.api.api
        signaled = [(path,h) for path,h in zip(ordered,guard.notifications)
                    if k.WaitForSingleObject(h,0) != 258]
        if not signaled:
            return
        require(guard.window is not None and all(path not in roots[1:] for path,h in signaled),
                "BATCH_PINNED_NAMESPACE_CHANGED")
        k.FindNextChangeNotification.argtypes=[wintypes.HANDLE]
        for path,h in signaled:
            require(k.WaitForSingleObject(h,0)==0 and k.FindNextChangeNotification(h),"BATCH_REARM_FAILED")
        # The per-handle detailed buffer was armed before the first cold byte.
        # Windows retains changes between ReadDirectoryChangesW calls. Overflow,
        # an unmatched signal, or a second operation on the named new leaf refuses.
        lake_adds=[]
        for path,h in signaled:
            stream=self.streams.get(path)
            require(stream is not None,"BATCH_DETAIL_UNAVAILABLE")
            changes=stream.drain()
            self.notification_rows+=len(changes)
            require(changes,"BATCH_DETAIL_UNAVAILABLE")
            if path==roots[0]:
                lake_adds+=changes
            else:
                require(all(changed not in guard.window.dirs and str(changed) not in guard.handles
                            for action,changed in changes),"BATCH_ANCESTOR_CHANGED")
        if lake_adds:
            require(self.expected_append is not None and lake_adds==[(1,self.expected_append)]
                    and str(self.expected_append) not in guard.handles,"BATCH_UNEXPECTED_LAKE_NAMESPACE")
            self.proved_appends+=1
            self.expected_append=None
        self.check()

    def core_members(self, path):
        if self.core is None:
            self.core = tuple(self.guard.regular_files(path, True))
        return self.core

    def runtime_members(self, path):
        if self.runtime is None:
            # Keep directories with a library suffix: the ordinary binder rejects them.
            self.runtime = tuple(path.iterdir())
        return self.runtime

    def close(self):
        for stream in self.streams.values():
            stream.close()
        self.streams.clear()
        if self.guard is not None:
            self.guard.close()
        self.core = self.runtime = self.memo = None
        self.completed.clear()
        self.protected_input_prepare = self.protected_input_finish = None
        self.cold = self.guard = self.file_guard = None

    def compute(self, target, inputs, snapshot, pinned, phase):
        build_resources = _static_build_resource_native
        leaf = _static_theorem_tree_leaf
        self._before_compute()
        previous_prepare = self.protected_input_prepare
        previous_finish = self.protected_input_finish
        # A failed or incomplete map pass cannot leave an older callback proof usable.
        self.protected_input_prepare = self.protected_input_finish = None
        require(phase in ("prepare","finish") and self.fallback is None, "BATCH_SCOPE_UNAVAILABLE")
        paid = artifact_maps.paid_change_reader()
        root = self.root
        if self.guard is None:
            require(phase == "prepare", "COLD_START_PHASE_REQUIRED")
            budget = build_resources.load_budget(root)
            require(budget and budget["RESERVE_PHYSICAL_BYTES"] >= 3 * 1024**3, "BATCH_RESERVE")
            api = paid.WindowsFile()
            roots=(root/".lake",pinned/"lib/lean",pinned/"bin")
            scopes={p:False for sub in roots for p in sub.parents}
            scopes[roots[0]]=True
            try:
                for path,subtree in scopes.items():
                    self.streams[path]=DirectoryEvents(api,path,subtree)
                self.guard = paid.NativePhaseGuards(root, pinned, snapshot, budget["RESERVE_PHYSICAL_BYTES"])
            except BaseException:
                self.close()
                raise
            self.baseline_tool = digest(inputs["toolchain"])
            self.cold = paid.trusted_reader(root) or paid.Reader(root)
            self.file_guard = SeparateFileObject(self.guard)
            self.cold.phase_guards = self.file_guard
        require(self.guard.pinned == pinned and self.baseline_tool == digest(inputs["toolchain"]),
                "BATCH_TOOLCHAIN_CHANGED")
        epoch_before, cursor_before = (self.guard.window.epoch,self.guard.window.start) if self.guard.window else (None,None)
        anchor_before, details_before = self.anchor_checks,self.notification_rows
        dirs_before=self.guard.directory_scans
        rebound = self.rebound_files
        appends = self.proved_appends
        if phase=="prepare" and self.previous_setup is not None and self.previous_setup != snapshot["path"]:
            self.between_grants()
        self.previous_setup = snapshot["path"]
        self.check()
        self.added = []
        self.file_guard.phase_paths = []
        guard_opens = self.file_guard.opened
        guard_attempts = self.file_guard.attempts
        before = self.cold.metrics()
        hits = self.hits
        # Snapshot opened by exact absolute name and kept continuously bound through the reply.
        setup_path = root/snapshot["path"]
        require(setup_path.is_relative_to(root/".coord/build_exit") and setup_path.parent == root/".coord/build_exit",
                "BATCH_SETUP_SCOPE")
        with self.guard.api.guarded(setup_path) as (handle, stream):
            self.guard.window.file(setup_path,handle)
            raw = stream.read(leaf.MAX_JSON_BYTES + 1)
            require(len(raw) <= leaf.MAX_JSON_BYTES and len(raw) == snapshot["bytes"]
                    and hashlib.sha256(raw).hexdigest() == snapshot["sha256"],
                    "BATCH_MATERIALIZED_SETUP_CHANGED")
            key = (target, digest(inputs), digest(snapshot))
            matched = phase == "finish" and self.memo is not None and self.memo[0] == key
            if matched:
                result = dict(self.memo[1])
            else:
                self.simple = False
                token = self.scope.reader.set(self)
                try:
                    result = artifact_maps.current_map(self.scope, root,target,inputs,snapshot,pinned,
                                                   phase=phase,initial=phase=="prepare")
                finally:
                    self.scope.reader.reset(token)
            self.check()
        if phase == "prepare":
            self.memo = (key, dict(result)) if self.simple else None
        elif self.simple and len(self.completed)<8:
            self.completed[key] = dict(result)
        after = self.cold.metrics()
        file_guard_opens = self.file_guard.opened - guard_opens
        content_opens = after["open_count"] - before["open_count"]
        require(self.file_guard.phase_paths == self.added and file_guard_opens == len(self.added), "BATCH_GUARD_PATH_DIFFERENTIAL")
        metrics = {"file_guard_opens":file_guard_opens, "file_guard_open_attempts":self.file_guard.attempts-guard_attempts,
            "content_and_file_guard_opens": content_opens + file_guard_opens,
            "file_guard_open_paths":list(self.file_guard.phase_paths) if file_guard_opens <= 128 else None,
            "file_guard_open_paths_sha256":digest(self.file_guard.phase_paths),
            "phase":phase,"complete_map":result,"held_row_hits":self.hits-hits,
            "whole_map_hits":int(matched),"physical_new_paths":list(self.added) if len(self.added)<=128 else None,
            "physical_new_path_count":len(self.added),"physical_new_paths_sha256":digest(self.added),
            "namespace_rebound_file_handles":self.rebound_files-rebound,
            "old_directory_rebind_visits":self.rebound_directories,
            "root_anchor_checks":self.anchor_checks-anchor_before,"detailed_namespace_records":self.notification_rows-details_before,
            "core_directory_scans":self.guard.directory_scans-dirs_before,
            "initial_epoch":epoch_before,"initial_usn":cursor_before, "proved_expected_appends":self.proved_appends-appends,
            "artifact_opens":after["open_count"]-before["open_count"],
            "artifact_hashed_bytes":after["hashed_bytes"]-before["hashed_bytes"],
            "retained_inputs":len(self.guard.handles),"journal_epoch":self.guard.window.epoch,
            "ending_usn":self.guard.window.start,"records_examined_total":self.guard.window.records,
            "core_directory_scans_total":self.guard.directory_scans}
        if not self.simple:
            observed = {"key": key, "map": dict(result), "snapshot": dict(snapshot),
                        "guard": self.guard, "window": self.guard.window, "epoch": self.guard.window.epoch}
            if phase == "prepare":
                self.protected_input_prepare = observed
                if previous_finish == observed:
                    self.protected_input_finish = previous_finish
            elif previous_prepare == observed:
                self.protected_input_prepare = previous_prepare
                self.protected_input_finish = previous_finish if previous_finish == observed else observed
        return result, metrics


class FiniteMaps(SharedMaps):
    def __init__(self, root, deadline):
        super().__init__(root)
        self.deadline = deadline
        self.scope = R12_SCOPE

    def _check_live(self, *, force):
        require(time.monotonic() < self.deadline, "BATCH_DEADLINE")

    def _before_compute(self):
        checked_owner()
        require(self.scope is R12_SCOPE, "BATCH_MAP_CONTEXT_SPLIT")


class LiveMaps(SharedMaps):
    def __init__(self, root, authority):
        root = Path(root).resolve()
        require(isinstance(authority, LiveAuthority) and authority.root == root, "BATCH_LIVE_AUTHORITY_REQUIRED")
        super().__init__(root)
        self.authority = authority
        self.scope = R126_SCOPE

    def _check_live(self, *, force):
        self.authority.check(force=force)

    def _before_compute(self):
        self.authority.check(force=True)
        self.authority.current_source()
        require(self.scope is R126_SCOPE, "BATCH_MAP_CONTEXT_SPLIT")
