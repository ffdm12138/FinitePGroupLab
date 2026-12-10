"""Reuse a successful original ordinary observation under one native publication owner."""
from contextlib import contextmanager
from contextvars import ContextVar
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
from types import MethodType

import build_resources
import fresh_artifact
import fresh_full_tree
import performance_resource_scheduling_r122 as scheduling
import scoped_paid_windows_change_bindings_r12 as native
import scoped_publication_setup_read_r122 as anchors
import theorem_tree_leaf as leaf


import scoped_native_runtime as runtime_sources
import native_publication_state as publication_state

_PINS = {
    leaf: "d7e37b5939df79aff1df4b4d095806cdd4c8e414a110e7afcb73f457cc6c2651",
    build_resources: "9c0fc2051dbe54221ea12e0d86010aec7093c7c4450c8f71d80b78ed6f8545d5",
    fresh_full_tree: "e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f",
    fresh_artifact: "8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168",
    native: "b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033",
    anchors: "2c7620932e377b4449be8716ca5858a0b8980d7f43c1b73b84d358c8d2b138dd",
    scheduling: "f288494effe35a10807762dd083cc95b1755e579339375fec7cde2c103dc58e6",
}

_CURRENT_PINS = {
    leaf: runtime_sources.pin("theorem_tree_leaf.py"),
    build_resources: runtime_sources.pin("build_resources.py"),
    fresh_full_tree: runtime_sources.pin("fresh_full_tree.py"),
    fresh_artifact: runtime_sources.pin("fresh_artifact.py"),
    native: runtime_sources.pin("scoped_paid_windows_change_bindings_r12.py"),
    anchors: runtime_sources.pin("scoped_publication_setup_read_r122.py"),
    scheduling: runtime_sources.pin("performance_resource_scheduling_r122.py"),
}
_SELF = Path(__file__).resolve()
_SELF_DIGEST = hashlib.sha256(_SELF.read_bytes()).hexdigest()
_THIS_MODULE = sys.modules[__name__]
_ORIGINAL = leaf.validate_recorded
_TOOLCHAIN = leaf.toolchain
_ACTIVE = ContextVar("ordinary_publication_records", default=None)
_MAX_ENTRIES = 16
_MAX_RECORD = 256 << 10
_MAX_ARGS = 32 << 10
_MAX_RESULT = 128 << 10


def demand(ok, reason):
    if not ok:
        raise ValueError("ORDINARY_PUBLICATION_" + reason)


def _key(job,before,output,subject,wait,actual,required):
    # Reject unsupported containers and bound the encoder's input before it
    # allocates its bytes. Original callers remain free to validate them cold.
    args=[job,before,output,subject,wait,actual,required]
    pending=[(args,0)]
    remaining=_MAX_ARGS
    while pending:
        value,depth=pending.pop()
        remaining-=1
        if remaining<0 or depth>12:
            return None
        if type(value) is dict:
            if len(value)>64 or any(type(k) is not str for k in value):
                return None
            pending.extend((item,depth+1) for pair in value.items() for item in pair)
        elif type(value) is list:
            if len(value)>64:
                return None
            pending.extend((item,depth+1) for item in value)
        elif type(value) is str:
            remaining-=len(value)
        elif type(value) is int:
            if value.bit_length()>128:
                return None
        elif value is not None and type(value) is not bool:
            return None
    if remaining<0:
        return None
    raw=leaf.canonical(args)
    return raw if len(raw)<=_MAX_ARGS else None


def _callback_matches(left,right):
    return (left is right or (type(left) is MethodType and type(right) is MethodType
                              and left.__self__ is right.__self__ and left.__func__ is right.__func__))


def _publication(root):
    parent=publication_state
    path=Path(parent.__file__).resolve()
    permitted=(Path(leaf.__file__).resolve().parent,_SELF.parent)
    demand(path.name=="native_publication_state.py" and path.parent in permitted
           and Path(parent.__spec__.origin).resolve()==path,"PUBLICATION_SOURCE_ORIGIN")
    view=parent._publication.get()
    if type(view) is parent.PublicationRead and view.root==root:
        return view
    return None


def _slot(root, callback):
    active=getattr(scheduling._ACTIVE_LOCAL,"current",None)
    return (active is not None and active[0][0]==root and active[0][1] in ("L4","PAID_SCAN")
            and _callback_matches(active[1],callback))


class RecordInputs(anchors.SetupReads):
    """Acquire the complete, finite V1 input set before the untouched first read."""

    def __init__(self,root,check):
        super().__init__(root,check)
        self.window=None
        self.watchers={}
        self.missing=set()
        self.tools=None
        self.result=None
        self.result_sha=None

    def hold(self,path):
        path=Path(path)
        demand(path.is_absolute() and path.resolve()==path,"PLAIN_INPUT")
        if path in self.files:
            return self.files[path][1]
        demand(len(self.files)<32 and len(self.dirs)+len(path.parents)<128,"HANDLE_BOUND")
        for parent in reversed(path.parents):
            self._anchor(parent)
        handle,stream=self.stack.enter_context(self.api.guarded(path))
        volume,ident,_,_=self.api.status(handle)[0]
        before=path.lstat()
        demand(stat.S_ISREG(before.st_mode) and before.st_ino and
               int.from_bytes(bytes.fromhex(ident),"little")==before.st_ino,"INPUT_ID")
        entry=handle,stream,leaf._identity(before),None,None
        self._verify_file(path,entry)
        self.files[path]=entry
        if self.window is not None:
            self.window.file(path,handle)
        return stream

    def record(self,path,ref):
        demand(type(ref) is dict and set(ref)=={"path","bytes","sha256"} and
               ref["path"]==path.relative_to(self.root).as_posix() and
               type(ref["bytes"]) is int and 0<ref["bytes"]<=_MAX_RECORD,"RECORD_BINDING")
        stream=self.hold(path)
        stream.seek(0)
        raw=stream.read(ref["bytes"]+1)
        demand(len(raw)==ref["bytes"] and hashlib.sha256(raw).hexdigest()==ref["sha256"],"RECORD_BYTES")
        return leaf.strict_json(raw)

    def watch(self,path):
        parent=path.parent
        if parent not in self.watchers:
            for ancestor in (*reversed(parent.parents),parent):
                self._anchor(ancestor)
            self.window.directory(parent,dynamic=True,anchor=True)
            kernel=self.api.api
            kernel.FindFirstChangeNotificationW.argtypes=[wintypes.LPCWSTR,wintypes.BOOL,wintypes.DWORD]
            kernel.FindFirstChangeNotificationW.restype=wintypes.HANDLE
            kernel.FindCloseChangeNotification.argtypes=[wintypes.HANDLE]
            kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
            # Names, directory names, attributes and security in the actual
            # directory of the two optional facets. Transient adds also reject.
            h=kernel.FindFirstChangeNotificationW(str(parent),False,0x107)
            if h in (None,ctypes.c_void_p(-1).value):
                raise ctypes.WinError(ctypes.get_last_error())
            self.stack.callback(kernel.FindCloseChangeNotification,h)
            self.watchers[parent]=h
        demand(not os.path.lexists(path),"OPTIONAL_PRESENT")
        self.missing.add(path)

    def release_window(self):
        # JournalWindow normally verifies its setup while closing. The writer
        # has already checked it. Unwind that guard as release-only here.
        guard=self.window.stream_guard
        self.window.stream_guard=None
        try:
            if guard is not None:
                guard.__exit__(GeneratorExit,GeneratorExit(),None)
        finally:
            self.window.close()

    def capture(self,job,before_ref,output_ref,wait_ref):
        root=self.root
        evidence,outputs=leaf.paths(root,job["build_id"],job["validated_target"])
        before=self.record(evidence["before"],before_ref)
        output=self.record(evidence["output"],output_ref)
        self.record(root/".coord/build_exit"/(job["build_id"]+".ordinary.wait.json"),wait_ref)
        # Arm the Windows journal on this exact sealed before record. The
        # original reader does all expensive content validation after capture.
        self.reference=before_ref
        self.window=native.JournalWindow(self)
        self.stack.callback(self.release_window)
        for path,entry in self.files.items():
            self.window.file(path,entry[0])
        source=root/build_resources.module_source_relative(job["validated_target"])
        demand(before["source"]["path"]==source.relative_to(root).as_posix(),"SOURCE_PATH")
        self.hold(source)
        for key in ("source","setup"):
            self.hold(evidence[key])
        configs=("lake-manifest.json","lakefile.toml","lean-toolchain")
        demand(set(before["configs"])==set(configs),"CONFIG_SET")
        for name in configs:
            demand(before["configs"][name]["path"]==name,"CONFIG_PATH")
            self.hold(root/name)
        self.hold(outputs["setup.json"])
        self.hold(outputs["olean"])
        for suffix in ("olean.server","olean.private"):
            demand(output["outputs"][suffix]["state"]=="ABSENT","OPTIONAL_SHAPE")
            self.watch(outputs[suffix])
        self.tools=_TOOLCHAIN(root)
        demand(self.tools==before["toolchain"],"TOOLCHAIN")
        for tool in self.tools["tools"].values():
            self.hold(Path(tool["path"]))
        self.verify()

    def verify(self):
        for h in self.watchers.values():
            demand(self.api.api.WaitForSingleObject(h,0)==258,"OPTIONAL_NAMESPACE_CHANGED")
        for path,args in self.dirs.items():
            self._verify_dir(path,*args)
        for path,entry in self.files.items():
            self._verify_file(path,entry)
        demand(not any(os.path.lexists(path) for path in self.missing),"OPTIONAL_CHANGED")
        demand(_TOOLCHAIN(self.root)==self.tools,"TOOLCHAIN_CHANGED")
        demand(self.window.prove(),"JOURNAL_DISCONTINUITY")
        for h in self.watchers.values():
            demand(self.api.api.WaitForSingleObject(h,0)==258,"OPTIONAL_NAMESPACE_CHANGED")


class OrdinaryRecords:
    def __init__(self,root,callback):
        self.root=root
        self.callback=callback
        self.identity=(os.getpid(),threading.get_ident())
        self.entries={}
        self.sources=None
        self.broker=None
        self.enabled=False
        self.publication=None
        self.failed=False
        self.closed=False
        self.stats=dict(calls=0,cold=0,hits=0,declined=0,certified=0,final_checks=0,refusals={})

    def active(self):
        return (not self.closed and _ACTIVE.get() is self and
                self.identity==(os.getpid(),threading.get_ident()))

    def check(self):
        try:
            demand(self.active() and not self.failed and _slot(self.root,self.callback)
                   and _publication(self.root) is self.publication and
                   getattr(self.publication,"ordinary_record_owner",None) is self,"OWNER_LOST")
            self.callback()
            demand(anchors._headroom(8<<20),"PHYSICAL_RESERVE")
        except BaseException:
            self.failed=True
            raise

    def implementations(self):
        if self.sources is not None:
            return
        implementation=RecordInputs(self.root,self.callback)
        try:
            folder=Path(leaf.__file__).resolve().parent
            for module,digest in _CURRENT_PINS.items():
                path=Path(module.__file__).resolve()
                demand(path==folder/(module.__name__+".py") and sys.modules.get(module.__name__) is module,"SOURCE_ORIGIN")
                stream=implementation.hold(path)
                demand(native.full_hash(stream,path.stat().st_size)==digest,"IMPLEMENTATION_DIGEST")
            self.broker=sys.modules["builds"]
            self.publisher=publication_state
            for path in (_SELF,Path(self.broker.__file__).resolve(),Path(self.publisher.__file__).resolve()):
                stream=implementation.hold(path)
                if path==_SELF:
                    demand(native.full_hash(stream,path.stat().st_size)==_SELF_DIGEST,"READER_DIGEST")
        except BaseException:
            implementation.close()
            raise
        self.sources=implementation

    def current_sources(self):
        if self.sources is None:
            return
        demand(sys.modules.get(__name__) is _THIS_MODULE and sys.modules.get("builds") is self.broker
               and sys.modules.get("native_publication_state") is self.publisher
               and leaf.validate_recorded is _ORIGINAL and leaf.toolchain is _TOOLCHAIN and
               all(sys.modules.get(m.__name__) is m for m in _PINS),"LOADED_IMPLEMENTATION")
        for path,args in self.sources.dirs.items():
            self.sources._verify_dir(path,*args)
        for path,entry in self.sources.files.items():
            self.sources._verify_file(path,entry)

    def validate(self,root,job,before,output,subject,wait,actual,*,require_output=True):
        self.check()
        demand(Path(root).resolve()==self.root,"CALL_ROOT")
        args=root,job,before,output,subject,wait,actual
        key=_key(job,before,output,subject,wait,actual,require_output)
        self.stats["calls"]+=1
        if key is None or actual!=0 or require_output is not True or type(job) is not dict or job.get("build_kind")!="LAKE_MODULE" or not re.fullmatch(r"B-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}",str(job.get("build_id"))):
            self.stats["declined"]+=1
            return _ORIGINAL(*args,require_output=require_output)
        entry=self.entries.get(key)
        if entry is not None:
            try:
                self.current_sources()
                entry.verify()
                demand(hashlib.sha256(entry.result).digest()==entry.result_sha,"RESULT_CHANGED")
                result=json.loads(entry.result)
                demand(_key(*args[1:],require_output)==key,"CALL_CHANGED")
                self.check()
            except BaseException:
                self.failed=True
                raise
            self.stats["hits"]+=1
            return result
        self.stats["cold"]+=1
        if len(self.entries)>=_MAX_ENTRIES:
            self.stats["declined"]+=1
            return _ORIGINAL(*args,require_output=require_output)
        # Isolate every argument passed to the historical function from caller
        # mutation during the first evaluation. Its complete canonical key is
        # also compared with the caller again before using the observation.
        frozen=json.loads(key)
        candidate=RecordInputs(self.root,self.callback)
        try:
            try:
                self.implementations()
                self.current_sources()
                candidate.capture(frozen[0],frozen[1],frozen[2],frozen[4])
            except (OSError,ValueError,KeyError,TypeError) as exc:
                reason=type(exc).__name__+":"+str(exc)[:128]
                refusals=self.stats["refusals"]
                if len(refusals)>=16 and reason not in refusals:
                    reason="OTHER_UNPROVEN_INPUT"
                refusals[reason]=refusals.get(reason,0)+1
                self.stats["declined"]+=1
                return _ORIGINAL(*args,require_output=require_output)
            result=_ORIGINAL(root,*frozen[:6],require_output=frozen[6])
            if key!=_key(*args[1:],require_output):
                self.failed=True
                raise ValueError("ORDINARY_PUBLICATION_CALL_CHANGED")
            if result.get("current") is not True:
                self.stats["declined"]+=1
                return result
            try:
                self.check()
                candidate.verify()
                demand(key==_key(*args[1:],require_output),"CALL_CHANGED")
                raw=json.dumps(result,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode()
                demand(len(raw)<=_MAX_RESULT,"RESULT_BOUND")
            except BaseException:
                self.failed=True
                raise
            candidate.result=raw
            candidate.result_sha=hashlib.sha256(raw).digest()
            self.entries[key]=candidate
            self.stats["certified"]+=1
            candidate=None
            return result
        finally:
            if candidate is not None:
                candidate.close()

    def verify_for_commit(self):
        if not self.enabled:
            return dict(self.stats)
        if not self.entries:
            self.check()
            return dict(self.stats)
        try:
            self.check()
            self.current_sources()
            for entry in self.entries.values():
                entry.verify()
                demand(hashlib.sha256(entry.result).digest()==entry.result_sha,"RESULT_CHANGED")
            self.check()
            self.stats["final_checks"]+=1
            return dict(self.stats)
        except BaseException:
            self.failed=True
            raise

    def close(self):
        try:
            for entry in self.entries.values():
                entry.close()
        finally:
            self.entries.clear()
            if self.sources is not None:
                self.sources.close()
            self.closed=True


def selected(root, original):
    scope=_ACTIVE.get()
    if (original is _ORIGINAL and scope is not None and scope.active() and scope.root==Path(root).resolve()):
        return scope.validate
    return original


@contextmanager
def held_ordinary_record_scope(root,*,check_budget=None):
    root=Path(root).resolve()
    prior=_ACTIVE.get()
    if prior is not None and prior.root==root and prior.active():
        demand(_callback_matches(check_budget,prior.callback),"NESTED_OWNER")
        yield prior
        return
    scope=OrdinaryRecords(root,check_budget)
    scope.publication=_publication(root)
    scope.enabled=os.name=="nt" and _slot(root,check_budget) and scope.publication is not None
    if scope.enabled:
        demand(getattr(scope.publication,"ordinary_record_owner",None) is None,"PUBLICATION_ALREADY_OWNED")
        scope.publication.ordinary_record_owner=scope
    token=_ACTIVE.set(scope if scope.enabled else None)
    try:
        yield scope
    finally:
        try:
            scope.close()
        finally:
            if scope.enabled and getattr(scope.publication,"ordinary_record_owner",None) is scope:
                del scope.publication.ordinary_record_owner
            _ACTIVE.reset(token)
