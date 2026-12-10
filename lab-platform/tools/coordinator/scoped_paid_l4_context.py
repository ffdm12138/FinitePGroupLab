"""L4 lifetime and borrowed publication inputs over the actual paid-map owners."""
from contextlib import closing
from pathlib import Path
import hashlib
import os
import re
import sqlite3
import sys
import time

import fresh_artifact as fresh
import theorem_tree_leaf as leaf
import scoped_native_runtime as runtime_sources
import native_artifact_map as artifact_maps
import native_paid_map as paid_maps
import native_grant_evidence as grants
import native_module_contract as module_contract
import science_native_grant_r131 as science
import bounded_paid_input_batch_r122 as finite_batch
import bounded_paid_input_batch_r126 as live_batch
from native_module_contract import KIND, _module, need


import native_publication_state as _static_native_publication_state
import performance_resource_scheduling_r122 as _static_performance_resource_scheduling_r122

def checked_owner():
    path = Path(__file__).resolve()
    module = sys.modules.get(__name__)
    need(module is not None and module.__dict__ is globals(), "L4_OWNER_NAMESPACE")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=512 * 1024)
    runtime_sources.require_current_reader(module, path, raw)
    need(FiniteL4Maps.scope is artifact_maps.R12 and LiveL4Maps.scope is artifact_maps.R126
         and FiniteBorrowedInputs.scope is artifact_maps.R12
         and LiveBorrowedInputs.scope is artifact_maps.R126, "L4_CONTEXT_SPLIT")
    need(_module is module_contract._module and need is module_contract.need
         and science.applies is grants._science_applies
         and science.grant_owner is grants._science_grant_owner
         and finite_batch.SharedMaps is paid_maps.FiniteMaps
         and live_batch.SharedMaps is paid_maps.LiveMaps
         and paid_maps.R12_SCOPE is artifact_maps.R12 and paid_maps.R126_SCOPE is artifact_maps.R126,
         "L4_OWNER_ALIAS")


def _provider(scope):
    artifact_maps.require_scope(scope)
    return finite_batch if scope is artifact_maps.R12 else live_batch


def checked_batch(scope):
    batch = _provider(scope)
    path = Path(__file__).resolve().with_name(
        "bounded_paid_input_batch_r122.py" if scope is artifact_maps.R12 else "bounded_paid_input_batch_r126.py")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=65536)
    runtime_sources.require_current_reader(batch, path, raw)
    need(batch.READER is scope.reader and batch.CLIENT is scope.client
         and batch.paid_maps is paid_maps
         and batch.SharedMaps is (paid_maps.FiniteMaps if scope is artifact_maps.R12 else paid_maps.LiveMaps),
         "L4_PROVIDER_CONTEXT_SPLIT")
    paid_maps.checked_owner()
    return batch


def verify_original_publication_owner(scope, root, conn, row, module, old, data):
    """Bind the unchanged original grant at its original native settlement."""
    artifact_maps.require_scope(scope)
    if scope is artifact_maps.R126:
        checked_owner()
    atomic = any(isinstance(rec.get("grant"), dict) and "atomic_claim" in rec["grant"]
                 for rec in (old, data))
    if atomic:
        need(isinstance(old["grant"], dict) and old["grant"] == data["grant"],
             "ORIGINAL_ATOMIC_GRANT_BINDING")
    original_grant = old["grant"] if atomic else None
    if scope is artifact_maps.R126 and science.applies(row):
        owner = science.grant_owner(root, conn, row, direct_output=True, module=module,
                                    through=row["finished_at"], original_grant=original_grant)
    else:
        owner = grants._grant_owner(root, conn, row, direct_output=True, module=module,
                                    through=row["finished_at"], original_grant=original_grant)
    need(owner == old["grant"], "ORIGINAL_OWNER_AT_GRANT")





class BorrowedInputs:
    """Use an already-held, authenticated map file as input to this publication proof."""
    def __init__(self, root, maps, slot, owner=None, l4=None):
        self.root = root
        self.maps = maps
        self.slot = slot
        self.owner = owner
        self.l4 = l4
        self.guard = None
        self.epoch = None
        self.window = None
        self.advance = None
        self.created = (l4.created if l4 is not None else owner.descriptor["owner_created"])
        self.files = {}
        self.hits = self.bytes = self.misses = 0
        self.declined = False
        self.certificate = self.original = self.origin_proof = None

    def publication_input_proof(self, row, expected, certificate):
        """Bind a successful callback finish to the current immutable published before and original grant."""
        bid=row["build_id"]
        need(type(expected) is dict and set(expected)=={"build_id","output"} and expected["build_id"]==bid
             and re.fullmatch(r"B-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}",bid), "INPUT_FINISH_EXPECTED")
        record=certificate
        need(self.maps.guard is not None and self.maps.guard.window is not None
             and record is self.maps.protected_input_finish and record["guard"] is self.maps.guard
             and record["window"] is self.maps.guard.window and record["epoch"]==self.maps.guard.window.epoch,
             "INPUT_FINISH_LOST")
        self.slot[1]()
        uri=(self.root/".coord/state.sqlite").as_uri()+"?mode=ro"
        with closing(sqlite3.connect(uri,uri=True)) as db:
            db.row_factory=sqlite3.Row
            db.execute("BEGIN")
            actual=db.execute("SELECT * FROM builds WHERE build_id=?",(bid,)).fetchone()
            ident=("build_id","task_id","run_id","lease_id","worker_id","content_key","build_kind","validated_target")
            need(actual is not None and actual["state"]=="DONE" and actual["exit_code"]==0 and actual["tokens"]==0
                 and actual["build_kind"]==KIND and all(actual[n]==row[n] for n in ident),"INPUT_FINISH_GRANT")
            events=db.execute("SELECT event_id,event_type,task_id,run_id,payload FROM events WHERE build_id=? AND "
                              "event_type IN ('BUILD_GRANTED','BUILD_PASS') ORDER BY event_id LIMIT 3",(bid,)).fetchall()
            need([e["event_type"] for e in events]==["BUILD_GRANTED","BUILD_PASS"] and
                 all((e["task_id"],e["run_id"])==(actual["task_id"],actual["run_id"]) and len(e["payload"])<=4<<20
                     for e in events),"INPUT_FINISH_NATIVE_HISTORY")
            passed=leaf.strict_json(events[1]["payload"].encode())
            obs=passed["ordinary_module_artifact_observation"]
            before=obs["before"]
            need(obs["binding"]==expected["output"] and before["path"]==".coord/build_exit/"+bid+".module.before.json"
                 and passed["actual_process_exit_code"]==0 and passed["resource_quiescence_qualified"] is True
                 and passed["resource_lock_released"] is True and passed["strict_inputs_current"] is True,
                 "INPUT_FINISH_PUBLICATION")
            raw=leaf.bound(self.root,before,retain=True,limit=leaf.MAX_JSON_BYTES)
            old=leaf.strict_json(raw)
            need(old["schema"]=="SCOPED_LEAF_BEFORE_V1" and all(old["job"][n]==actual[n] for n in ident)
                 and old["artifact_map"]==record["map"] and old["setup_snapshot"]==record["snapshot"]
                 and old["setup_snapshot"]["path"]==".coord/build_exit/"+bid+".module.setup.json"
                 and (actual["validated_target"],fresh.canonical_hash(old["inputs"]),fresh.canonical_hash(old["setup_snapshot"]))==record["key"]
                 and fresh.canonical_hash(old["toolchain"])==self.maps.baseline_tool
                 and old["toolchain"]==old["inputs"]["toolchain"],"INPUT_FINISH_SIGNED_MAP")
            # Main grants record the worker in the original task claim/lease and
            # slot. The broker's build row can legitimately have an empty worker.
            output = leaf.strict_json(leaf.bound(self.root, expected["output"], retain=True, limit=leaf.MAX_JSON_BYTES))
            need(output["grant"] == old["grant"] and old["grant"]["grant_event"] == events[0]["event_id"],
                 "INPUT_FINISH_GRANT_BINDING")
            verify_original_publication_owner(self.scope, self.root, db, actual, _module(actual["validated_target"]), old, output)
            need(old["source"]["path"] == actual["validated_target"], "INPUT_FINISH_ORIGINAL_TARGET")
            leaf.bound(self.root, old["source"], limit=leaf.MAX_SOURCE_BYTES)
            wait_ref = passed["ordinary_lean_original_wait"]
            wait = leaf.strict_json(leaf.bound(self.root, wait_ref, retain=True, limit=65536))
            publication = leaf.strict_json(leaf.bound(self.root, passed["scoped_native_publication"], retain=True, limit=65536))
            need(wait_ref["path"] == ".coord/build_exit/" + bid + ".ordinary.wait.json"
                 and wait["schema"] == "ORDINARY_LEAN_ORIGINAL_WAIT_V2" and wait["basis"] == "ORIGINAL_POPEN_WAIT"
                 and wait["actual_child_exit_code"] == 0 and wait["returncode_kind"] == "ACTUAL_CHILD_EXIT"
                 and wait["child_pid"] == passed["child_pid"] and wait["creation_filetime_100ns"] > 0
                 and publication["schema"] == "SCOPED_NATIVE_LEAF_PUBLICATION_V1" and publication["build_id"] == bid
                 and publication["original_wait"] == wait_ref and publication["output"] == expected["output"],
                 "INPUT_FINISH_NATIVE_WAIT")
            event_rows=[tuple(e) for e in events]
        self.slot[1]()
        return fresh.canonical_hash([event_rows,before,expected,old["source"],record["key"],record["map"]])

    @classmethod
    def select(cls, root, row, expected=None):
        resources = _static_performance_resource_scheduling_r122
        slot = getattr(resources._ACTIVE_LOCAL, "current", None)
        if not slot or slot[0][0] != root:
            return None
        checked_owner()
        l4 = cls.scope.l4.get()
        if l4 is not None:
            # L4 replays non-simple parent callbacks as prepare. It has no matching
            # native finish and must use the independent parent input reader there.
            if l4.has_simple_publication(row):
                return cls(root, l4.maps, slot, l4=l4)
            return None
        owner = _provider(cls.scope).ACTIVE.get()
        if (slot[0][1] == "PAID_SCAN" and owner is not None and not owner.stopped
                and owner.root == root and row["build_id"] in owner.ids):
            candidate=cls(root,owner.maps,slot,owner=owner)
            if owner.maps.completed and owner.maps.simple:
                return candidate
            record=owner.maps.protected_input_finish
            if record is not None:
                try:
                    proof=candidate.publication_input_proof(row,expected,record)
                except resources.ResourceDeferred:
                    raise
                except (OSError,ValueError,TypeError,KeyError,sqlite3.Error):
                    return None
                candidate.certificate=record
                candidate.original=row,expected
                candidate.origin_proof=proof
                return candidate
        return None

    def _run(self, action):
        import threading
        resources = _static_performance_resource_scheduling_r122
        need(getattr(resources._ACTIVE_LOCAL, "current", None) is self.slot, "PARENT_PAID_SLOT_CHANGED")
        self.slot[1]()
        if self.l4 is not None:
            need(self.scope.l4.get() is self.l4 and self.l4.check_slot() and self.l4.maps is self.maps
                 and not self.l4.closed and self.l4.poisoned is None, "PARENT_L4_OWNER_CHANGED")
        else:
            owner = self.owner
            if self.scope is artifact_maps.R126:
                checked_owner()
                owner.authority.check()
            need(_provider(self.scope).ACTIVE.get() is owner and not owner.stopped and owner.maps is self.maps
                 and (self.scope is artifact_maps.R126 or time.monotonic() < owner.deadline) and owner.descriptor["owner_pid"] == os.getpid(),
                 "PARENT_GROUP_OWNER_CHANGED")
            worker = owner.worker
            if worker is not None and worker is not threading.current_thread():
                def on_owner():
                    if self.scope is artifact_maps.R126:
                        owner.authority.check()
                    need(not owner.stopped and owner.maps is self.maps
                         and (self.scope is artifact_maps.R126 or time.monotonic() < owner.deadline),
                         "PARENT_GROUP_OWNER_CHANGED")
                    return action()
                return owner.submit(on_owner).result()
        return action()

    def read(self, path, limit):
        path = Path(path)
        if (self.declined or not path.is_relative_to(self.root / ".lake") or
                not path.name.endswith((".olean", ".olean.server", ".olean.private"))):
            return None
        def current():
            maps = self.maps
            guard = maps.guard
            if guard is None or guard.window is None or maps.fallback is not None:
                need(not self.files, "PARENT_PAID_WINDOW_LOST")
                return None
            if self.certificate is not None:
                need(maps.protected_input_finish is self.certificate,"PARENT_CALLBACK_FINISH_CHANGED")
            key = str(path)
            entry = guard.handles.get(key)
            if entry is None or (key not in self.files and len(self.files) >= 512):
                return None
            if self.guard is None:
                # Broad changes are left for the original between-grants admission.
                # No record is consumed or opened to produce a metadata hit.
                maps.check()
                need(checked_batch(self.scope).process_created() == self.created, "PARENT_PAID_PROCESS_CHANGED")
                self.guard, self.window, self.epoch = guard, guard.window, guard.window.epoch
                self.advance = (maps.notification_rows, maps.proved_appends)
            need(guard is self.guard and guard.window is self.window and guard.window.epoch == self.epoch
                 and self.advance == (maps.notification_rows, maps.proved_appends), "PARENT_PAID_WINDOW_CHANGED")
            fresh._plain_path(path)
            binding = guard.read(path)
            need(binding == entry[1] and binding["path"] == path.relative_to(self.root).as_posix()
                 and (limit is None or binding["bytes"] <= limit), "PARENT_PAID_FILE_BINDING")
            previous = self.files.setdefault(key,(entry[0],dict(binding)))
            need(previous == (entry[0],binding), "PARENT_PAID_FILE_CHANGED")
            return binding
        resources = _static_performance_resource_scheduling_r122
        try:
            binding = self._run(current)
        except resources.ResourceDeferred:
            raise
        except (OSError, ValueError, RuntimeError):
            if self.files:
                raise
            self.declined = True
            binding = None
        if binding is None:
            self.misses += 1
        else:
            self.hits += 1
            self.bytes += binding["bytes"]
        return binding

    def verify(self):
        if not self.files:
            return
        def check():
            guard = self.maps.guard
            need(guard is self.guard and guard.window is self.window and guard.window.epoch == self.epoch
                 and self.advance == (self.maps.notification_rows, self.maps.proved_appends)
                 and self.maps.fallback is None and checked_batch(self.scope).process_created() == self.created,
                 "PARENT_PAID_FINAL_WINDOW_CHANGED")
            self.maps.check()
            for key, (handle, binding) in self.files.items():
                need(guard.handles.get(key) == (handle, binding) and guard.read(Path(key)) == binding,
                     "PARENT_PAID_FINAL_FILE_CHANGED")
            self.maps.check()
        self._run(check)
        if self.certificate is not None:
            need(self.publication_input_proof(*self.original,self.certificate)==self.origin_proof,
                 "PARENT_FINISH_PROVENANCE_CHANGED")


class L4Maps:
    """Reuse only fully authenticated original publications inside one existing L4 resource slot."""
    def __init__(self, root, transaction_id, resource_check, emit):
        from contextlib import ExitStack
        checked_owner()
        self.root = Path(root).resolve()
        self.transaction = transaction_id
        self.resource_check = resource_check
        self.emit = emit
        self.stack = ExitStack()
        self.setups = {}
        self.simple = {}
        self.maps = None
        self.issued = 0
        self.attempts = 0
        self.fallbacks = []
        self.legacy_profiles = None
        self.cause = None
        self.resource_checks = 0
        self.commit_checks = 0
        self.sources = None
        self.registrations = None
        self.borrowed = None
        self.held_setups = None
        self.publication_view = None
        self.ordinary_inputs = None
        self.poisoned = None
        self.rows = []
        self.closed = False
        self.owner = None
        self.created = None
        self.started = time.monotonic()

    def check_resources(self):
        self.resource_checks += 1
        self.resource_check()

    def check_sources(self):
        here=Path(__file__).resolve().parent
        names=(("scoped_leaf_producer_r12.py","bounded_paid_input_batch_r122.py")
               if self.scope is artifact_maps.R12 else
               ("scoped_leaf_producer_r126.py","scoped_native_execution.py","bounded_paid_input_batch_r126.py",
                "paid_batch_binding_r126.py","science_native_grant_r131.py"))
        names += ("scoped_paid_windows_change_bindings_r12.py","native_artifact_map.py",
                  "native_paid_map.py","scoped_paid_l4_context.py")
        result=[leaf.file_bytes(here.parents[1],here/n)[1] for n in names]
        if self.sources is None:
            self.sources=result
        else:
            need(self.sources==result,"L4_PAID_PROVIDER_SOURCE_CHANGED")

    def legacy(self,row,old,pinned):
        need(len(self.fallbacks)<512,"L4_PAID_FALLBACK_BOUND")
        rec={"original_build_id":row["build_id"],"target":row["validated_target"],
             "reason":self.cause or self.poisoned or "no_authenticated_shared_map",
             "setup":old["setup_snapshot"],"outcome":"INCOMPLETE"}
        self.fallbacks.append(rec)
        before=self.native_sample() if os.name=="nt" else None
        self.legacy_profiles=[]
        try:
            result=paid_maps.checked_owner().current_map(self.scope, self.root,row["validated_target"],old["inputs"],old["setup_snapshot"],pinned)
            need(result==old["artifact_map"],"L4_INDEPENDENT_COLD_MAP_CHANGED")
            rec.update(outcome="VERIFIED_CURRENT",canonical=result)
            return result
        finally:
            rec["readers"]=self.legacy_profiles
            self.legacy_profiles=None
            if before:
                end=self.native_sample()
                rec.update(wall_s=(end[0]-before[0])/1e9,cpu_s=(end[1]-before[1])/1e9,
                           process_io=[b-a for a,b in zip(before[2],end[2])])

    def check_slot(self):
        resources = _static_performance_resource_scheduling_r122
        slot = getattr(resources._ACTIVE_LOCAL,"current",None)
        return bool(slot and slot[0]==(self.root,"L4",self.transaction) and slot[1]==self.resource_check)

    def native_sample(self):
        import ctypes
        from ctypes import wintypes
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        k.GetCurrentProcess.restype=wintypes.HANDLE
        k.GetProcessIoCounters.argtypes=[wintypes.HANDLE,ctypes.c_void_p]
        io=(ctypes.c_uint64*6)()
        need(k.GetProcessIoCounters(k.GetCurrentProcess(),ctypes.byref(io)),"L4_PAID_PROCESS_IO")
        return time.perf_counter_ns(),time.process_time_ns(),list(io)

    def has_simple_publication(self, row):
        if (not self.issued or self.maps is None or not self.maps.simple or self.closed
                or self.poisoned is not None or not self.check_slot()):
            return False
        return any(r["original_build_id"] == row["build_id"] and r["target"] == row["validated_target"]
                   and r["callback_free_map"] for r in self.rows)

    def consume(self, target, old, pinned):
        resources = _static_performance_resource_scheduling_r122
        self.attempts += 1
        self.cause = None
        if os.name!="nt" or self.closed:
            self.cause = self.poisoned or "PLATFORM_OR_SCOPE_CLOSED"
            need(not self.issued,"L4_PAID_SCOPE_CLOSED")
            return None
        if not self.check_slot():
            self.cause = "NO_EXISTING_L4_SLOT"
            need(not self.issued and not resources.is_live_repo_root(self.root),"L4_PAID_SLOT_LOST")
            return None
        snap,inputs=old["setup_snapshot"],old["inputs"]
        signed=inputs.get("derived_setup")
        if (not isinstance(signed,dict) or signed.get("sha256")!=snap["sha256"] or signed.get("bytes")!=snap["bytes"]
                or snap["path"]!=".coord/build_exit/"+old["job"]["build_id"]+".module.setup.json"):
            self.cause = "NO_DERIVED_ORIGINAL_SETUP_BINDING"
            return None
        need(self.poisoned is None,"L4_PAID_CONTINUOUS_PROOF_LOST")
        if self.maps is None:
            batch=checked_batch(self.scope)
            self.check_sources()
            self.created=batch.process_created()
            self.owner=os.getpid()
            # The independent L4 transaction owns the actual resource and ends this
            # context. This wall cap exceeds the recorded 6,941-second original.
            if self.scope is artifact_maps.R126:
                authority_owner=batch.ACTIVE.get()
                need(authority_owner is not None and authority_owner.root==self.root, "R126_NAMED_OWNER_REQUIRED")
                self.maps=batch.SharedMaps(self.root,authority_owner.authority)
            else:
                self.maps=batch.SharedMaps(self.root,self.started+3*3600)
            self.maps.resource_check=self.check_resources
        maps=self.maps
        start=self.native_sample()
        try:
            self.check_resources()
            key=(target,fresh.canonical_hash(inputs),fresh.canonical_hash(snap))
            known=self.simple.get(key)
            if known is not None:
                maps.memo=(key,dict(known))
            result,counters=maps.compute(target,inputs,snap,pinned,
                                         "finish" if known is not None else "prepare")
            need(result==old["artifact_map"],"L4_PAID_SIGNED_ORIGINAL_MAP_CHANGED")
            if snap["path"] not in self.setups:
                need(len(self.setups)<256,"L4_PAID_SETUP_BOUND")
                import ctypes
                from ctypes import wintypes
                with maps.guard.api.guarded(self.root/snap["path"]) as (h,stream):
                    maps.guard.window.file(self.root/snap["path"],h)
                    raw=stream.read(leaf.MAX_JSON_BYTES+1)
                    need(len(raw)==snap["bytes"] and hashlib.sha256(raw).hexdigest()==snap["sha256"],
                         "L4_PAID_SETUP_REPLACED")
                    duplicate=wintypes.HANDLE()
                    need(maps.guard.api.api.DuplicateHandle(maps.guard.process,h,maps.guard.process,
                         ctypes.byref(duplicate),0,False,2),"L4_PAID_SETUP_DUPLICATE")
                    self.stack.callback(maps.guard.api.api.CloseHandle,duplicate.value)
                self.setups[snap["path"]]=dict(snap)
            need(self.setups[snap["path"]]==snap,"L4_PAID_SETUP_ALIAS")
            if maps.simple:
                self.simple[key]=dict(result)
            self.check_resources()
            self.issued+=1
            end=self.native_sample()
            need(len(self.rows)<512,"L4_PAID_OBSERVATION_BOUND")
            row={"original_build_id":old["job"]["build_id"],"source":old["source"],"setup":snap,
                 "target":target,"original_artifact_map":result,"input_schema":inputs["schema"],
                 "callback_free_map":bool(maps.simple),
                 "wall_s":(end[0]-start[0])/1e9,"cpu_s":(end[1]-start[1])/1e9,
                 "process_io":[b-a for a,b in zip(start[2],end[2])],"counts":counters}
            self.rows.append(row)
            if self.emit is not None:self.emit(row)
            return result
        except resources.ResourceDeferred:
            self.poisoned="L4_RESOURCE_DEFERRED"
            raise
        except (OSError,ValueError,RuntimeError,KeyError) as exc:
            self.poisoned=type(exc).__name__+":"+str(exc)[:160]
            # An incomplete proof after issuance invalidates the transaction.
            # Before first issuance the original independent validator may run.
            if self.issued:
                raise
            self.close()
            return None

    def record_registrations(self, view):
        if self.registrations is None:
            PublicationRead = _static_native_publication_state.PublicationRead
            snapshot = PublicationRead(view.root)
            snapshot.key, snapshot.rows = view.key, view.rows
            snapshot.hits, snapshot.validations = view.hits, view.validations
            snapshot.source_before = dict(view.source_before) if view.source_before is not None else None
            self.registrations = snapshot
        else:
            need(self.registrations.root == view.root and self.registrations.key == view.key
                 and self.registrations.rows == view.rows, "L4_PAID_REGISTRATION_ROWS_CHANGED")

    def record_borrow(self, borrowed):
        need(borrowed.l4 is self, "L4_PARENT_WITNESS_OWNER")
        if self.borrowed is None:
            self.borrowed = borrowed
        elif self.borrowed is not borrowed:
            first = self.borrowed
            need(first.guard is borrowed.guard and first.window is borrowed.window and first.advance == borrowed.advance,
                 "L4_PARENT_WITNESS_CHANGED")
            for key, entry in borrowed.files.items():
                need(first.files.setdefault(key, entry) == entry and len(first.files) <= 512,
                     "L4_PARENT_WITNESS_BOUND")
            first.hits += borrowed.hits
            first.bytes += borrowed.bytes
            first.misses += borrowed.misses

    def verify_for_commit(self):
        if self.issued:
            need(not self.closed and self.poisoned is None and self.check_slot()
                 and self.owner==os.getpid(),"L4_PAID_PRECOMMIT_PROOF")
        inputs = self.held_setups.verify_for_commit() if self.held_setups is not None else None
        ordinary = None
        if self.ordinary_inputs is not None:
            bound_publication = _static_native_publication_state.bound_publication
            with bound_publication(self.publication_view):
                ordinary = self.ordinary_inputs.verify_for_commit()
        if self.borrowed is not None:
            self.borrowed.verify()
        if self.registrations is not None:
            self.registrations.current()
        if self.issued:
            self.check_resources()
            self.maps.check()
            self.commit_checks+=1
            self.check_sources()
            self.check_resources()
        return {"schema":"L4_TRANSACTION_PAID_INPUTS_V1","transaction":self.transaction,
                "pid":self.owner,"creation_filetime":self.created,"issued":self.issued,"calls":self.attempts,
                "resource_check_calls":self.resource_checks,"precommit_namespace_checks":self.commit_checks,
                "parent_input_reads":inputs,"ordinary_record_reads":ordinary,
                "parent_map_witness":{"paths":len(self.borrowed.files),"hits":self.borrowed.hits,
                                      "logical_bytes":self.borrowed.bytes,"misses":self.borrowed.misses}
                                      if self.borrowed is not None else None,
                "production_sources":self.sources,
                "publication_sources":self.registrations.source_before if self.registrations else None,
                "fallbacks":list(self.fallbacks),
                "verified_independent_fallbacks":sum(r["outcome"]=="VERIFIED_CURRENT" for r in self.fallbacks),
                "retained_inputs":len(self.maps.guard.handles) if self.maps and self.maps.guard else 0,
                "retained_setups":len(self.setups),"unavailable":self.poisoned,"observations":list(self.rows)}

    def close(self):
        if not self.closed:
            self.closed=True
            self.registrations=None
            self.borrowed=None
            try:
                self.stack.close()
            finally:
                if self.maps is not None:
                    # The writer has already checked the held evidence. Kernel
                    # destruction here must not convert a durable COMMIT to failure.
                    try:self.maps.close()
                    except (OSError,ValueError,RuntimeError):pass


class FiniteBorrowedInputs(BorrowedInputs):
    scope = artifact_maps.R12


class LiveBorrowedInputs(BorrowedInputs):
    scope = artifact_maps.R126


class FiniteL4Maps(L4Maps):
    scope = artifact_maps.R12


class LiveL4Maps(L4Maps):
    scope = artifact_maps.R126
