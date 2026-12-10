"""R126 named Build binding for the ordinary Main Broker. No writes to coordinator state."""
from contextlib import closing
from pathlib import Path
import owned_native_records as native_records
import build_records as requests
import hashlib
import struct
import json
import os
import re
import sqlite3
import sys

import bounded_paid_input_batch_r126 as base
import native_grant_evidence as grants
from native_paid_map import ScienceLiveAuthority as LiveAuthority, read_db, live_owner
import theorem_tree_leaf as leaf
import legacy_native_protocol as legacy_protocol

import scoped_native_runtime as runtime_sources

COORD = Path(__file__).resolve().parent
PROVIDER_SHA = "d6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf"
# One static provider owns the channel state shared by the Broker and producer.
_CURRENT_PROVIDER_SHA = runtime_sources.pin("bounded_paid_input_batch_r126.py")
_provider_path = COORD/"bounded_paid_input_batch_r126.py"
runtime_sources.require_current_reader(base, _provider_path, _provider_path.read_bytes())
ACTIVE, READER, CLIENT = base.ACTIVE, base.READER, base.CLIENT
ENV, Refused, require = base.ENV, base.Refused, base.require
selection, process_created, original_descriptor = base.selection, base.process_created, base.original_descriptor
digest, send, receive = base.digest, base.send, base.receive
SharedMaps = base.SharedMaps
SCHEMA = "LIVE_PAID_INPUT_GROUP_R126"
INPUTS = ("tools/coordinator/scoped_leaf_producer_r126.py", "tools/coordinator/paid_batch_binding_r126.py",
          "tools/coordinator/bounded_paid_input_batch_r126.py", "tools/coordinator/science_native_grant_r131.py")






import scoped_leaf_producer_r126 as _static_scoped_leaf_producer_r126

def active():
    return ACTIVE.get() is not None or CLIENT.get() is not None


def producer():
    selected = _static_scoped_leaf_producer_r126
    return selected


def sources():
    root = COORD.parents[1]
    refs=[leaf.file_bytes(root, root/name, limit=512*1024)[1] for name in INPUTS]
    expected=[runtime_sources.broker_modules()["scoped_leaf_producer_r126"],runtime_sources.broker_modules()["paid_batch_binding_r126"],_CURRENT_PROVIDER_SHA,
              runtime_sources.broker_modules()["science_native_grant_r131"]]
    require([r["sha256"] for r in refs]==expected, "BROKER_APPROVED_IMPLEMENTATIONS_CHANGED")
    return refs


def recorded_sources(inputs):
    """Read the exact original generation; never execute its recorded producer."""
    return legacy_protocol.recorded_r126_sources(inputs)








def request_witness(db, root, row):
    require(row["command_origin"]=="MAIN_CANONICAL_BUILDER" and not requests._execution_guard_request_provenance(db,root,row),
            "BROKER_ORIGINAL_REQUEST")
    req=db.execute("SELECT event_id,task_id,run_id,agent,payload FROM events WHERE build_id=? AND event_type='BUILD_REQUEST'",
                   (row["build_id"],)).fetchall()
    require(len(req)==1 and (req[0][1],req[0][2])==(row["task_id"],row["run_id"]) and not req[0][3],
            "BROKER_ORIGINAL_REQUEST_EVENT")
    payload=leaf.strict_json(req[0][4].encode())
    require(payload.get("content_key")==row["content_key"] and row["content_key"] and
            payload.get("build_kind")==row["build_kind"] and payload.get("validated_target")==row["validated_target"]
            and payload.get("command_origin")==row["command_origin"],"BROKER_REQUEST_EVENT_CONTENT")
    if row["provenance_status"]=="MAIN_STRUCTURED_VALIDATED":
        require(not row["worker_id"] and not row["lease_id"],"BROKER_MAIN_REQUEST_CREDENTIAL_COLUMNS")
    else:
        require(row["provenance_status"]=="LEASE_AND_SCOPE_VALIDATED","BROKER_ORIGIN_CLASS")
        base.fence(db,row)
    raw_fingerprint=row["content_fingerprint"]
    require(isinstance(raw_fingerprint,str) and 0<len(raw_fingerprint)<=leaf.MAX_JSON_BYTES, "BROKER_FINGERPRINT_BYTES")
    if row["build_kind"]=="LEAN_FRESH_ARTIFACT":
        require(digest(leaf.strict_json(raw_fingerprint.encode()))==row["content_key"], "BROKER_FINGERPRINT_KEY")
    return dict(request_event=req[0][0],request_id=row["source_request_id"],request_sha256=row["source_request_sha256"],
                fingerprint_sha256=hashlib.sha256(raw_fingerprint.encode()).hexdigest(),
                task_id=row["task_id"],run_id=row["run_id"],provenance=row["provenance_status"],
                worker_id=row["worker_id"],lease_id=row["lease_id"],content_key=row["content_key"],
                execution=live_owner(db,row["task_id"],row["run_id"]))








def grant_state(root, job, descriptor, pid, authority):
    authority.check()
    require(descriptor.get("schema")==SCHEMA and descriptor.get("broker_sources")==sources()
            and descriptor.get("producer_source")==dict(authority.producer_source)
            and descriptor.get("authority")==dict(authority.binding),"BROKER_DESCRIPTOR_BINDING")
    with closing(read_db(root)) as db:
        row=db.execute("SELECT * FROM builds WHERE build_id=?",(job["build_id"],)).fetchone()
        events=db.execute("SELECT event_id,task_id,run_id,agent,payload FROM events WHERE build_id=? "
                          "AND event_type='BUILD_GRANTED'",(job["build_id"],)).fetchall()
        require(row and row["pid"]==pid and row["state"]=="RUNNING" and row["tokens"]==1
                and native_records.ordinary_job_context(row)==job and len(events)==1, "BATCH_NOT_LIVE_NATIVE_GRANT")
        event=events[0]
        require(not event["agent"] and (event["task_id"],event["run_id"])==(job["task_id"],job["run_id"])
                and leaf.strict_json(event["payload"].encode()).get("paid_input_batch")==descriptor
                and descriptor["requests"][job["build_id"]]==descriptor["owner"]==request_witness(db,root,row)
                and descriptor["owner"]["request_event"]<event["event_id"],"BATCH_ORIGINAL_GRANT_CHANGED")
        live_owner(db,row["task_id"],row["run_id"])
        grants.check_lock(root,job["build_id"],native_records._original_build_lock_receipt(db,row))
        return event["event_id"],json.loads(row["content_fingerprint"])["direct_inputs"]


class ChildChannel(base.ChildChannel):
    def __init__(self, root, job, env):
        """Keep the original private-channel checks; use this binding's authority."""
        from multiprocessing.connection import PipeConnection
        ctypes, wintypes = base.ctypes, base.wintypes
        raw = env.pop(ENV, None)
        os.environ.pop(ENV, None)
        require(raw is not None and raw.isdigit(), "BATCH_MISSING_PRIVATE_CHANNEL")
        self.pipe = PipeConnection(int(raw))
        try:
            os.set_handle_inheritable(self.pipe.fileno(), False)
            self.job, self.root = job, root
            self.descriptor = original_descriptor(root, job["build_id"])
            require(isinstance(self.descriptor, dict) and self.descriptor.get("schema") == SCHEMA
                    and self.descriptor["build_id"] == job["build_id"]
                    and self.descriptor["owner_pid"] == os.getppid()
                    and self.descriptor["provider"] == _CURRENT_PROVIDER_SHA
                    == hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest(),
                    "BATCH_OWNER_OR_PROVIDER")
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
            server = wintypes.ULONG()
            require(k.GetNamedPipeServerProcessId(self.pipe.fileno(), ctypes.byref(server))
                    and server.value == self.descriptor["owner_pid"], "BATCH_PIPE_OWNER")
            k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k.OpenProcess.restype = wintypes.HANDLE
            k.CloseHandle.argtypes = [wintypes.HANDLE]
            self.authority = LiveAuthority(root, self.descriptor["authority"], self.descriptor["provider"],
                                           producer_source=self.descriptor["producer_source"])
            self.kernel = k
            k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k.WaitForSingleObject.restype = wintypes.DWORD
        except BaseException:
            self.pipe.close()
            raise

    def _exchange(self,phase,target,inputs,snapshot,check):
        n, official = grant_state(self.root,self.job,self.descriptor,os.getpid(),self.authority)
        require(inputs==official,"BATCH_CHILD_FINGERPRINT_CHANGED")
        packet = {"phase":phase,"group":self.descriptor["group"],"event":n,"pid":os.getpid(),
                  "created":process_created(),"target":target,"snapshot":snapshot,"inputs":digest(inputs)}
        send(self.pipe,packet)
        def live_request():
            check()
            require(grant_state(self.root,self.job,self.descriptor,os.getpid(),self.authority)==(n,official),
                    "BATCH_GRANT_CHANGED")
        value = receive(self.pipe, live_request, self.authority.interval)
        self.authority.check(force=True)
        require(value.get("request")==digest(packet),"BATCH_RESPONSE_BINDING")
        require("reason" not in value or value.get("cold") is True,"BATCH_IN_FLIGHT_PROOF_LOST")
        require("cold" not in value and "reason" not in value,"BATCH_COLD_SUBSTITUTION_REFUSED")
        result=value.get("map")
        require(isinstance(result,dict) and set(result)=={"sha256","files","bytes","pinned_core_files",
                "pinned_runtime_libraries"} and re.fullmatch("[a-f0-9]{64}",result["sha256"])
                and all(type(result[x]) is int and result[x]>0 for x in result if x!="sha256"),
                "BATCH_RESPONSE_MAP")
        return result


class GrantChannel(base.GrantChannel):
    def serve(self,descriptor,proc,identity):
        job,owner = self.job,self.owner
        owner.authority.current_source()
        try:
            for phase in ("prepare","finish"):
                def live_supervisor():
                    owner.authority.check()
                    require(not self.cancelled.is_set() and not owner.stopped and proc.poll() is None
                            and process_created(int(proc._handle)) == identity["creation_filetime_100ns"],
                            "BATCH_ORIGINAL_SUPERVISOR_GONE")
                req=receive(self.parent,live_supervisor,owner.authority.interval)
                event,inputs=grant_state(owner.root,job,descriptor,proc.pid,owner.authority)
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
                        live_supervisor()
                        owner.maps.guard.check_memory()
                    owner.maps.resource_check=live_resource
                    try:
                        result,metrics=owner.maps.compute(job["validated_target"],inputs,snap,pinned,phase)
                    finally:
                        owner.maps.resource_check=None
                    owner.authority.check(force=True)
                    live_supervisor()
                    require(grant_state(owner.root,job,descriptor,proc.pid,owner.authority)==(event,inputs),"BATCH_GRANT_CHANGED")
                    self.phases.append(dict(metrics,event=event,inputs=digest(inputs),snapshot=snap))
                    send(self.parent,{"request":digest(req),"map":result})
                except (ValueError,KeyError,OSError,RuntimeError,struct.error) as exc:
                    owner.maps.fallback = type(exc).__name__+":"+str(exc)[:200]
                    owner.maps.close()
                    self.phases.append({"phase":phase,"fallback":owner.maps.fallback})
                    send(self.parent,{"request":digest(req),"cold":False,
                                      "reason":owner.maps.fallback})
        except (EOFError,OSError,ValueError,KeyError,RuntimeError,struct.error) as exc:
            owner.maps.fallback = type(exc).__name__+":"+str(exc)[:200]
            owner.maps.close()
        finally:
            self.parent.close()
