"""Finite Main-owned reuse of held native inputs across explicitly named, synchronous grants."""
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
import ctypes
from concurrent.futures import Future
import queue
import hashlib
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time

import native_paid_map as paid_maps
import native_artifact_map as artifact_maps
import native_grant_evidence as grants
from native_paid_map import Refused, require, digest, process_created, DirectoryEvents, SeparateFileObject
from native_paid_map import FiniteMaps as SharedMaps

import build_intent_policy
import legacy_native_protocol
import owned_native_records

ACTIVE = ContextVar("bounded_paid_input_owner", default=None)
READER = artifact_maps.R12.reader
CLIENT = artifact_maps.R12.client
ENV = "FPG_PAID_INPUT_CHANNEL_R122"
MAX_SECONDS = 900
MAX_PACKET = 16384





import theorem_tree_leaf as _static_theorem_tree_leaf

def selection(ids, *, wait, other, limit):
    require(os.name == "nt" and wait and not other and 2 <= len(ids) <= min(8,limit)
            and len(set(ids)) == len(ids)
            and all(re.fullmatch(r"B-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", x) for x in ids),
            "BOUNDED_NAMED_SYNCHRONOUS_BUILDS_REQUIRED")
    return tuple(ids)

def send(pipe, value):
    raw = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
    require(len(raw) <= MAX_PACKET, "PACKET_TOO_LARGE")
    pipe.send_bytes(raw)

def receive(pipe, timeout):
    theorem_tree_leaf = _static_theorem_tree_leaf
    require(timeout > 0 and pipe.poll(timeout), "CHANNEL_DEADLINE")
    return theorem_tree_leaf.strict_json(pipe.recv_bytes(MAX_PACKET))





class Owner:
    def __init__(self, root, ids, timeout):
        self.root, self.ids = Path(root).resolve(), ids
        self.deadline = time.monotonic() + min(MAX_SECONDS, timeout)
        self.descriptor = {"schema":"BOUNDED_PAID_INPUT_GROUP_V1",
            "group":secrets.token_hex(24), "ids":list(ids), "owner_pid":os.getpid(),
            "owner_created":process_created(),"provider":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "expires_utc":time.time()+min(MAX_SECONDS,timeout)}
        self.maps = SharedMaps(self.root,self.deadline)
        self.used = set()
        self.pending_publication = None
        self.task_lock = threading.Lock()
        self.tasks = queue.Queue(maxsize=2)
        self.worker = None
        self.stopped = False

    def submit(self, function, *args):
        with self.task_lock:
            require(not self.stopped and time.monotonic()<self.deadline,"BATCH_OWNER_EXPIRED")
            if self.worker is None:
                self.worker=threading.Thread(target=self.work,name="finite-paid-input-owner")
                self.worker.start()
            future=Future()
            self.tasks.put_nowait((future,function,args))
        return future

    def work(self):
        # Windows directory requests belong to their submitting thread. Keep
        # that thread alive across named grants, including idle inter-grant gaps.
        try:
            while time.monotonic()<self.deadline:
                try:task=self.tasks.get(timeout=max(.001,self.deadline-time.monotonic()))
                except queue.Empty:break
                if task is None:break
                future,method,args=task
                try:future.set_result(method(*args))
                except BaseException as exc:future.set_exception(exc)
        finally:
            with self.task_lock:
                self.stopped=True
                while not self.tasks.empty():
                    task=self.tasks.get_nowait()
                    if task is not None:task[0].set_exception(Refused("BATCH_OWNER_EXPIRED"))
            self.maps.close()

    def close(self):
        self.stopped=True
        if self.worker is not None:
            self.tasks.put_nowait(None)
            self.worker.join()
        self.maps.close()

    def note_publication(self,bid,binding,destination):
        require(bid in self.used and destination.is_relative_to(self.root/".lake/build/lib/lean")
                and destination.suffix==".olean", "BATCH_PUBLICATION_SCOPE")
        self.pending_publication = (bid,dict(binding),destination)

    def confirm_publication(self,bid,result):
        if self.pending_publication is None:
            return
        original,self.pending_publication=self.pending_publication,None
        if original[0]!=bid or result.get("state")!="DONE" or result.get("actual_supervisor_exit_code")!=0:
            return
        with closing(sqlite3.connect((self.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
            rows=db.execute("SELECT payload FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(bid,)).fetchall()
        if len(rows)!=1:
            return
        passed=json.loads(rows[0][0])
        if (passed.get("scoped_native_publication")==original[1] and passed.get("actual_process_exit_code")==0
                and passed.get("resource_quiescence_qualified") is True and passed.get("resource_lock_released") is True
                and passed.get("strict_inputs_current") is True):
            self.maps.expected_append=original[2]

    def completed_consumer(self, producer, target, old, pinned):
        if self.worker is not None and threading.current_thread() is not self.worker:
            if self.stopped:
                return None
            try:
                return self.submit(self.completed_consumer,producer,target,old,pinned).result()
            except Refused:
                return None
        maps = self.maps
        key = (target,digest(old["inputs"]),digest(old["setup_snapshot"]))
        if maps.guard is None or key not in maps.completed or maps.fallback is not None:
            return None
        try:
            # Native publication and original wait have already been verified by
            # producer.consumer. Standalone expensive validation keeps its own slot.
            maps.between_grants()
            maps.check()
            require(maps.guard.pinned==pinned and maps.completed[key]==old["artifact_map"],"BATCH_CONSUMER_BINDING")
            return dict(maps.completed[key])
        except (OSError,ValueError,RuntimeError,struct.error):
            return None

    def select(self, row):
        require(row is not None and row["build_id"] in self.ids and row["state"] in ("QUEUED","DEFERRED")
                and (build_intent_policy._direct_leaf_target(row["build_kind"],row["validated_target"]) and row["class"]=="B2"
                     or row["build_kind"]=="LEAN_FILE" and row["class"]=="B1"),
                "SELECTED_BUILD_NOT_QUEUED_DIRECT_B2")

    def grant(self, row, conn):
        require(row["build_id"] not in self.used, "BATCH_GRANT_ALREADY_USED")
        require(time.monotonic() < self.deadline, "BATCH_DEADLINE")
        self.used.add(row["build_id"])
        return dict(self.descriptor, build_id=row["build_id"], owner=fence(conn,row))

    @contextmanager
    def activate(self):
        token = ACTIVE.set(self)
        try:
            yield self
        finally:
            ACTIVE.reset(token)
            self.close()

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

def grant_state(root, job, descriptor, pid):
    require(time.time()<descriptor["expires_utc"], "BATCH_DEADLINE")
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        events = db.execute("SELECT event_id,task_id,run_id,payload FROM events WHERE build_id=? "
                          "AND event_type='BUILD_GRANTED'",(job["build_id"],)).fetchall()
        require(row and row["pid"]==pid and row["state"]=="RUNNING" and row["tokens"]==1
                and legacy_native_protocol.job_context(row)==job and len(events)==1, "BATCH_NOT_LIVE_NATIVE_GRANT")
        e = events[0]
        grant = json.loads(e["payload"])
        require((e["task_id"],e["run_id"])==(job["task_id"],job["run_id"]) and
                grant.get("paid_input_batch")==descriptor and descriptor["owner"]==fence(db,row),
                "BATCH_ORIGINAL_GRANT_CHANGED")
        grants.check_lock(root,job["build_id"],owned_native_records._original_build_lock_receipt(db,row))
        return e["event_id"],json.loads(row["content_fingerprint"])["direct_inputs"]

def original_descriptor(root,bid):
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        rows=db.execute("SELECT payload FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'",(bid,)).fetchall()
        require(len(rows)==1,"BATCH_UNIQUE_ORIGINAL_GRANT")
        return json.loads(rows[0][0]).get("paid_input_batch")

class ChildChannel:
    def __init__(self, root, job, env):
        from multiprocessing.connection import PipeConnection
        raw = env.pop(ENV, None)
        os.environ.pop(ENV, None)
        require(raw is not None and raw.isdigit(), "BATCH_MISSING_PRIVATE_CHANNEL")
        self.pipe = PipeConnection(int(raw))
        try:
            os.set_handle_inheritable(self.pipe.fileno(),False)
            self.job, self.root = job, root
            self.descriptor = original_descriptor(root,job["build_id"])
            require(isinstance(self.descriptor,dict) and self.descriptor["build_id"]==job["build_id"]
                    and self.descriptor["owner_pid"]==os.getppid()
                    and self.descriptor["provider"]==hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "BATCH_OWNER_OR_PROVIDER")
            k=ctypes.WinDLL("kernel32",use_last_error=True)
            k.GetNamedPipeServerProcessId.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.ULONG)]
            server=wintypes.ULONG()
            require(k.GetNamedPipeServerProcessId(self.pipe.fileno(),ctypes.byref(server)) and
                    server.value==self.descriptor["owner_pid"],"BATCH_PIPE_OWNER")
            k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
            k.OpenProcess.restype=wintypes.HANDLE
            k.CloseHandle.argtypes=[wintypes.HANDLE]
            native=k.OpenProcess(0x1000,False,server.value)
            require(native, "BATCH_ORIGINAL_OWNER_GONE")
            try:
                require(process_created(native)==self.descriptor["owner_created"],"BATCH_OWNER_CREATION")
            finally:
                k.CloseHandle(native)
        except BaseException:
            self.pipe.close()
            raise

    def request(self,phase,target,inputs,snapshot):
        n, official = grant_state(self.root,self.job,self.descriptor,os.getpid())
        require(inputs==official,"BATCH_CHILD_FINGERPRINT_CHANGED")
        packet = {"phase":phase,"group":self.descriptor["group"],"event":n,"pid":os.getpid(),
                  "created":process_created(),"target":target,"snapshot":snapshot,"inputs":digest(inputs)}
        send(self.pipe,packet)
        value = receive(self.pipe, min(MAX_SECONDS,max(0,self.descriptor["expires_utc"]-time.time())))
        require(value.get("request")==digest(packet),"BATCH_RESPONSE_BINDING")
        require("reason" not in value or value.get("cold") is True,"BATCH_IN_FLIGHT_PROOF_LOST")
        if value.get("cold") is True:
            return None
        result=value.get("map")
        require(isinstance(result,dict) and set(result)=={"sha256","files","bytes","pinned_core_files",
                "pinned_runtime_libraries"} and re.fullmatch("[a-f0-9]{64}",result["sha256"])
                and all(type(result[x]) is int and result[x]>0 for x in result if x!="sha256"),
                "BATCH_RESPONSE_MAP")
        return result

class GrantChannel:
    def __init__(self,owner,job,options):
        from multiprocessing import Pipe
        self.owner, self.job = owner, job
        self.thread = None
        self.phases = []
        self.parent,self.child = Pipe()
        try:
            handle = self.child.fileno()
            os.set_handle_inheritable(handle,True)
            options["close_fds"]=True
            options["startupinfo"].lpAttributeList={"handle_list":[handle]}
            options["env"][ENV]=str(handle)
        except BaseException:
            self.close()
            raise

    def start(self,proc,identity):
        self.child.close()
        descriptor=original_descriptor(self.owner.root,self.job["build_id"])
        require(descriptor and all(descriptor.get(k)==v for k,v in self.owner.descriptor.items()),
                "BATCH_DIFFERENT_ORIGINAL_OWNER")
        self.thread = self.owner.submit(self.serve,descriptor,proc,identity)

    def serve(self,descriptor,proc,identity):
        job,owner = self.job,self.owner
        successful_prepare=False
        try:
            for phase in ("prepare","finish"):
                while time.monotonic()<owner.deadline and proc.poll() is None and not self.parent.poll(.2):
                    pass
                req=receive(self.parent,.1)
                event,inputs=grant_state(owner.root,job,descriptor,proc.pid)
                snap=req["snapshot"]
                require(req == {"phase":phase,"group":descriptor["group"],"event":event,"pid":proc.pid,
                       "created":identity["creation_filetime_100ns"],"target":job["validated_target"],
                       "inputs":digest(inputs),"snapshot":snap} and process_created(int(proc._handle))==req["created"]
                       and type(snap) is dict and set(snap)=={"path","bytes","sha256"}
                       and snap["path"]==".coord/build_exit/"+job["build_id"]+".module.setup.json",
                       "BATCH_AUTHENTICATED_REQUEST")
                try:
                    signed_setup = inputs.get("derived_setup")
                    require(isinstance(signed_setup,dict) and signed_setup.get("bytes")==snap["bytes"]
                            and signed_setup.get("sha256")==snap["sha256"],"BATCH_SIGNED_SETUP_MISMATCH")
                    require(owner.maps.fallback is None,"BATCH_COLD_ONLY")
                    pinned=Path(inputs["toolchain"]["tools"]["lean"]["path"]).parent.parent
                    def live_resource():
                        require(proc.poll() is None and time.monotonic()<owner.deadline,"BATCH_ORIGINAL_SUPERVISOR_GONE")
                        owner.maps.guard.check_memory()
                    owner.maps.resource_check=live_resource
                    result,metrics=owner.maps.compute(job["validated_target"],inputs,snap,pinned,phase)
                    owner.maps.resource_check=None
                    require(grant_state(owner.root,job,descriptor,proc.pid)==(event,inputs),"BATCH_GRANT_CHANGED")
                    self.phases.append(dict(metrics,event=event,inputs=digest(inputs),snapshot=snap))
                    send(self.parent,{"request":digest(req),"map":result})
                    successful_prepare = True
                except (ValueError,KeyError,OSError,RuntimeError,struct.error) as exc:
                    owner.maps.fallback = type(exc).__name__+":"+str(exc)[:200]
                    owner.maps.close()
                    self.phases.append({"phase":phase,"fallback":owner.maps.fallback})
                    send(self.parent,{"request":digest(req),"cold":not successful_prepare,
                                      "reason":owner.maps.fallback})
        except (EOFError,OSError,ValueError,KeyError,RuntimeError,struct.error) as exc:
            owner.maps.fallback = type(exc).__name__+":"+str(exc)[:200]
            owner.maps.close()
        finally:
            self.parent.close()

    def close(self):
        self.child.close()
        if self.thread is not None:
            try:self.thread.result()
            except BaseException as exc:
                self.owner.maps.fallback=type(exc).__name__+":BATCH_WORKER_EXIT"
        self.parent.close()
