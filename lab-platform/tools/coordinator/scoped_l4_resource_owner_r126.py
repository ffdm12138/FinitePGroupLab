"""Current Main L4 paid maps, bound to a native transaction resource slot for their entire lifetime."""
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import stat
import threading

import lean_resource_lock
import performance_resource_scheduling_r122 as scheduling

import scoped_native_runtime as runtime_sources
import scoped_l4_cold_map_r123 as cold_map
import scoped_paid_l4_context as l4_context
import native_artifact_map as artifact_maps
import native_paid_map as paid_maps

ORIGINALS = {
    "scoped_leaf_producer_r12.py": "7b36f1baf08961f6016491020aff0bce6128df81eaae399d47788c1aa9b411c6",
    "bounded_paid_input_batch_r122.py": "8d3dabe2280ea41dd09b73f47493e104e8df2c6c466e5cca963d7a19c0e305d8",
    "scoped_paid_windows_change_bindings_r12.py": "b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033",
    "scoped_l4_cold_map_r123.py": "5dd2a84fdc2111a656f363b844b817326ae17bd4617b3561d5d02545a32e95e9",
}

CURRENT_ORIGINALS = {**runtime_sources.group("L4_OWNER"), **runtime_sources.group("PAID_MAP")}


import native_parent_catalog as _static_native_parent_catalog
import native_publication_state as _static_native_publication_state
import planning_input_paths as _static_planning_input_paths

class ResourceOwner:
    def __init__(self, root, txid, check_budget, stack, adapter_sha):
        self.root = Path(root).resolve()
        self.txid = txid
        self.batch = l4_context.checked_batch(artifact_maps.R12)
        self.slot = getattr(scheduling._ACTIVE_LOCAL,"current",None)
        self.watcher = getattr(check_budget,"__self__",None)
        self.callback = check_budget
        self.pid = os.getpid()
        self.created = self.batch.process_created()
        self.thread = threading.get_ident()
        self.slot_key = os.path.normcase(str(self.root/"tools/coordinator/.lean_resource.lock"))
        self.session = None
        self.held = []
        self.failed = False
        self.directory = Path(__file__).resolve().parent
        if (not txid or type(self.watcher) is not scheduling._MemoryWatch
                or self.watcher.root != self.root or self.watcher.operation != "L4"
                or check_budget != self.watcher.check or self.watcher.budget["MAX_DURATION_SECONDS"] != 0
                or self.watcher.budget["RESERVE_PHYSICAL_BYTES"] < 3 << 30
                or self.watcher.budget["RESERVE_COMMIT_BYTES"] < 4 << 30):
            raise ValueError("L4_R126_RESOURCE_OWNER_REQUIRED")
        self.check(full=True)
        self.api = artifact_maps.paid_change_reader().WindowsFile()
        for name,expected in {**CURRENT_ORIGINALS, "scoped_l4_resource_owner_r126.py":adapter_sha}.items():
            path = Path(__file__).resolve() if name == "scoped_l4_resource_owner_r126.py" else self.directory/name
            handle,stream = stack.enter_context(self.api.guarded(path))
            raw = stream.read()
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("L4_R126_PINNED_SOURCE_CHANGED:"+name)
            self.held.append((path,handle))
            if name == "scoped_l4_cold_map_r123.py":
                runtime_sources.require_current_reader(cold_map, path, raw)
                self.cold = cold_map
        policy_path = self.root/"config/coordinator.toml"
        handle,stream = stack.enter_context(self.api.guarded(policy_path))
        import tomllib
        if tomllib.loads(stream.read().decode("utf8")).get("build_resources") != self.watcher.budget:
            raise ValueError("L4_R126_POLICY_CHANGED")
        self.held.append((policy_path,handle))

    def check(self, *, full=False):
        try:
            slot = getattr(scheduling._ACTIVE_LOCAL,"current",None)
            if self.watcher.reason:
                raise scheduling.ResourceDeferred(self.watcher.reason)
            if (self.failed or slot is not self.slot or not slot
                    or slot[0] != (self.root,"L4",self.txid) or slot[1] != self.callback
                    or self.slot_key not in getattr(lean_resource_lock._HEAVY_SLOTS,"owned",())
                    or self.watcher.stop.is_set()
                    or os.getpid() != self.pid or threading.get_ident() != self.thread):
                raise ValueError("L4_R126_SLOT_OR_OWNER_LOST")
            session = self.session
            if session is not None and (artifact_maps.R12.l4.get() is not session
                    or session.closed or session.poisoned or session.transaction != self.txid
                    or session.maps is not self.maps):
                raise ValueError("L4_R126_PAID_CONTEXT_CHANGED")
            if full:
                if session is None:
                    self.callback()
                else:
                    session.check_resources()
                if self.batch.process_created() != self.created:
                    raise ValueError("L4_R126_PROCESS_CREATION_CHANGED")
                for path,handle in self.held:
                    self.api.verify_path(handle,path)
        except Exception:
            self.failed = True
            raise


def owned_maps(owner):
    # Reuse the original authenticated reader, journal, canonical map computation
    # and producer ContextVar. Only lifetime and the bounded cold fast path differ.
    fresh = _static_planning_input_paths

    class WarmMaps(paid_maps.FiniteMaps):
        def __init__(self):
            # Legacy constructor initializes native-map state. Its two deadline
            # readers are overridden below; no numeric deadline is assigned.
            super().__init__(owner.root,None)

        def check(self):
            owner.check(full=True)
            self.guard.check_clean()
            paid_maps.require(self.guard.window is not None, "BATCH_JOURNAL_UNPROVED")
            self.anchor_checks += len(self.guard.window.anchors)
            paid_maps.require(self.guard.window.prove(), "BATCH_JOURNAL_UNPROVED")
            self.guard.check_clean()

        def read(self, path):
            name = str(path)
            owner.check()
            entry = self.guard.handles.get(name)
            if entry is not None:
                self.hits += 1
                return entry[1]
            fresh_artifact = _static_planning_input_paths
            fresh_artifact.artifact_path(path)
            if self.resource_check is not None and self.cold.open_count % 128 == 0:
                self.resource_check()
            result = self.cold.read(path)
            paid_maps.require(name in self.guard.handles and self.guard.window is not None, "FILE_NOT_RETAINED")
            self.added.append(result["path"])
            return result

    class ColdMaps(WarmMaps):
        def __init__(self):
            super().__init__()
            self.cold_window = None
            self.floor = None
            self.parents = None
            self.expired_full_hashes = self.absent_full_hashes = 0

        def forget_window(self):
            if self.parents is not None:
                self.parents.close()
            self.cold_window = self.floor = self.parents = None

        def read(self,path):
            guard, reader = self.guard,self.cold
            if (guard is None or reader is None or guard.window is None or guard.closed
                    or reader.seeding or reader.phase_guards is not self.file_guard
                    or str(path) in guard.handles or artifact_maps.R12.reader.get() is not self):
                return super().read(path)
            owner.check()
            if self.cold_window is not guard.window:
                self.forget_window()
                epoch,floor,_ = guard.window.state()
                if epoch != guard.window.epoch:
                    return super().read(path)
                self.cold_window,self.floor = guard.window,floor
                self.parents = owner.cold.PlainParents(guard)
            name = path.relative_to(self.root).as_posix() if path.is_relative_to(self.root) else str(path)
            token = reader.paid.get(name)
            if token is not None:
                ident = token["identity"]
                if not (ident[0] == self.cold_window.volume.hex() and ident[2] == self.cold_window.epoch
                        and token["checkpoint"] < self.floor):
                    return super().read(path)
            if self.parents is None or not self.parents.begin(path):
                fresh.artifact_path(path)
            if self.resource_check is not None and reader.open_count % 128 == 0:
                self.resource_check()
            reader.open_count += 1
            with reader.api.guarded(path) as (handle, stream):
                before = os.fstat(stream.fileno())
                paid_maps.require(stat.S_ISREG(before.st_mode) and before.st_size > 0,"EMPTY_OR_NONREGULAR_INPUT")
                total = 0
                digest = hashlib.sha256()
                for data in iter(lambda: stream.read(1 << 20),b""):
                    owner.check()
                    total += len(data)
                    digest.update(data)
                paid_maps.require(total == before.st_size,"CONTENT_SIZE_CHANGED")
                after = os.fstat(stream.fileno())
                paid_maps.require((before.st_size,before.st_mtime_ns,before.st_ino)
                              == (after.st_size,after.st_mtime_ns,after.st_ino),"FILE_CHANGED_IN_GUARD")
                result = {"path":name,"bytes":total,"sha256":digest.hexdigest()}
                reader.hashed_bytes += total
                self.file_guard.retain(path,handle,result)
            paid_maps.require(str(path) in guard.handles and self.cold_window is guard.window,"FILE_NOT_RETAINED")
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


@contextmanager
def paid_scope(root, txid, check_budget, adapter_sha):
    existing = artifact_maps.R12.l4.get()
    if existing is not None:
        owner = getattr(existing,"resource_owner_r126",None)
        if (owner is None or owner.root != Path(root).resolve() or owner.txid != txid
                or owner.callback != check_budget):
            raise ValueError("L4_R126_DISTINCT_NESTED_OWNER")
        owner.check(full=True)
        yield existing
        return

    class ResourceSession(l4_context.FiniteL4Maps):
        def consume(self,target,old,pinned):
            owner.check(full=True)
            try:
                result = super().consume(target,old,pinned)
                if result is None:
                    raise ValueError("L4_R126_ORIGINAL_MAP_UNAVAILABLE:"+str(self.cause or self.poisoned))
            except BaseException:
                owner.failed = True
                raise
            owner.check(full=True)
            return result

        def legacy(self,*args):
            owner.failed = True
            raise ValueError("L4_R126_NO_UNAUTHENTICATED_FALLBACK")

        def verify_for_commit(self):
            owner.check(full=True)
            try:
                value = super().verify_for_commit()
                maps = self.maps
                if self.issued and maps.parents is not None:
                    maps.parents.verify()
                    maps.check()
            except BaseException:
                owner.failed = True
                raise
            owner.check(full=True)
            value["cold_full_hash"] = {"source_sha256":CURRENT_ORIGINALS["scoped_l4_cold_map_r123.py"],
                "expired_files_hashed":maps.expired_full_hashes,
                "unlisted_files_hashed":maps.absent_full_hashes,
                "protected_directories":len(maps.parents.handles) if maps.parents else 0}
            value["resource_owner"] = {"schema":"L4_NATIVE_SLOT_MAPS_R126","transaction":txid,
                "pid":owner.pid,"creation_filetime":owner.created,"adapter_sha256":adapter_sha}
            return value

    with ExitStack() as stack:
        owner = ResourceOwner(root,txid,check_budget,stack,adapter_sha)
        session = ResourceSession(root,txid,check_budget,None)
        owner.maps = owned_maps(owner)
        session.maps = owner.maps
        session.maps.resource_check = session.check_resources
        session.owner,session.created = owner.pid,owner.created
        session.resource_owner_r126 = owner
        session.check_sources()
        token = artifact_maps.R12.l4.set(session)
        owner.session = session
        try:
            PublicationRead = _static_native_publication_state.PublicationRead; ordinary_publication_owner = _static_native_parent_catalog.ordinary_publication_owner; parent_input_reader = _static_native_publication_state.parent_input_reader
            session.publication_view = PublicationRead(session.root)
            with parent_input_reader().held_parent_input_scope(session.root,check_budget=check_budget) as witness:
                with ordinary_publication_owner(session.publication_view,check_budget) as ordinary:
                    session.held_setups,session.ordinary_inputs = witness,ordinary
                    owner.check(full=True)
                    yield session
        finally:
            session.held_setups = session.ordinary_inputs = session.publication_view = None
            artifact_maps.R12.l4.reset(token)
            session.close()
