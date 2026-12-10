"""Live file and namespace proofs for explicitly scoped native publication inputs."""
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import re
import stat
import threading
import zlib

import scoped_publication_setup_read_r122 as guards
import theorem_tree_leaf as leaf


import scoped_native_runtime as runtime_sources

_ACTIVE = ContextVar("publication_parent_inputs", default=None)
_GUARD_VERSION = runtime_sources.pin("scoped_publication_setup_read_r122.py")
_SELF = Path(__file__).resolve()
_SELF_AT_IMPORT = hashlib.sha256(_SELF.read_bytes()).hexdigest()
_MAX_DIRS, _MAX_MEMORY, _MAX_FILE = 192, 64 << 20, 16 << 20
_CHUNK = 256 << 10
# The measured publication named 57 distinct setups, 179 distinct outputs
# and 154 directories. Independent ceilings prevent either class from
# displacing the other. Content and codec temporaries keep their own cap.
_MAX_SETUP, _MAX_OUTPUT = 64, 192
_MAX_FILES = _MAX_SETUP + _MAX_OUTPUT
_BUILD = re.compile(r"B-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*")


def _kind(root, path):
    if not path.is_absolute() or not path.is_relative_to(root):
        return None
    if guards._eligible(root, path):
        if path.parent == root/".coord/build_exit" and not _BUILD.fullmatch(path.name[:-len(".module.setup.json")]):
            return None
        return "setup"
    parts = path.relative_to(root).parts
    if parts[:5] == (".lake","build","lib","lean","FinitePGroups"):
        module = parts[4:]
    elif parts[:7] == (".lake","packages","mathlib",".lake","build","lib","lean") and parts[7:8] == ("Mathlib",):
        module = parts[7:]
    elif (len(parts) > 4 and parts[:2] == (".coord","fresh_artifacts")
          and _BUILD.fullmatch(parts[2]) and parts[3] == "FinitePGroups"):
        module = parts[3:]
    else:
        return None
    for suffix in (".olean.server",".olean.private",".olean"):
        if module[-1].endswith(suffix):
            if all(_MODULE.fullmatch(x) for x in (*module[:-1],module[-1][:-len(suffix)])):
                return "output"
    return None


class ParentInputs(guards.SetupReads):
    def __init__(self,root,check_budget):
        super().__init__(root,check_budget)
        if self.sources.get("scoped_publication_setup_read_r122.py") != _GUARD_VERSION:
            raise ValueError("PUBLICATION_PARENT_GUARDS_CHANGED")
        if hashlib.sha256(_SELF.read_bytes()).hexdigest() != _SELF_AT_IMPORT:
            raise ValueError("PUBLICATION_PARENT_READER_CHANGED")
        self.blobs = OrderedDict()
        self.speculative = set()
        self.counts = {"setup":0,"output":0}
        self.stats.update(digest_hits=0,retained_hits=0,retained_rereads=0,
                          compressed_hits=0,compressed_entries_created=0,content_shares=0,
                          evictions=0,held_setup=0,held_output=0,peak_managed_bytes=0,
                          fallback_bytes=0,cold_fallbacks={},first_digest_encodings=0,
                          first_digest_encoded_bytes=0,first_digest_input_bytes=0,
                          first_digest_encoding_declines=0,first_digest_codec_attempts=0,
                          first_digest_codec_input_bytes=0,speculative_evictions=0)

    def _owner_ok(self):
        return not self.closed and self.owner == (os.getpid(),threading.get_ident()) and _ACTIVE.get() is self

    def _space(self,working,*,keep=None):
        """Conservatively bound live stored payload and temporary codec/read buffers."""
        if working > _MAX_MEMORY:
            return False
        while self.retained + working > _MAX_MEMORY or (self.api is not None and not guards._headroom(working)):
            key = next((k for k in self.blobs if k in self.speculative and k != keep),None)
            if key is None:
                key = next((k for k in self.blobs if k != keep),None)
            if key is None:
                return False
            if key in self.speculative:
                self.speculative.remove(key)
                self.stats["speculative_evictions"] += 1
            _,payload = self.blobs.pop(key)
            self.retained -= len(payload)
            del payload
            self.stats["evictions"] += 1
        self.stats["peak_managed_bytes"] = max(self.stats["peak_managed_bytes"],self.retained+working)
        return True

    def _fallback(self,why,path,retain,limit,size):
        reasons = self.stats["cold_fallbacks"]
        self.stats["fallbacks"] += 1
        reasons[why] = reasons.get(why,0)+1
        self.stats["fallback_bytes"] += size
        self._check_budget()
        # The historical reader joins retained chunks into a second raw buffer.
        # Account for both plus chunk/allocator slack, and cap that read at the
        # size we actually reserved even if the unguarded path changes.
        working = 2*_CHUNK + (2*size if retain else 0)
        if not self._space(working):
            raise ValueError("PUBLICATION_PARENT_COLD_READ_RESERVE")
        read_limit = size if limit is None else min(size,limit)
        result = leaf.file_bytes(self.root,path,retain=retain,limit=read_limit)
        leaf.need(result[1]["bytes"]==size,"PUBLICATION_PARENT_COLD_FILE_CHANGED")
        self._check_budget()
        return result

    def _stream_digest(self,stream,size,expected=None):
        if not self._space(_CHUNK * 2):
            raise ValueError("PUBLICATION_PARENT_HASH_RESERVE")
        stream.seek(0)
        total = 0
        dig = hashlib.sha256()
        # Compression is optional. Its worst case includes retained encoded
        # pieces, their final join, the working chunk and zlib's native state.
        # Never evict a requested value to start or finish speculative work.
        working = 2*size + (2 << 20)
        pack = None
        parts = None
        encoded_size = 0
        wanted = expected is not None and size>=1024 and (size,expected) not in self.blobs
        if wanted and self.retained+working<=_MAX_MEMORY and guards._headroom(working):
            try:
                self.stats["first_digest_codec_attempts"]+=1
                pack = zlib.compressobj(1)
                parts = []
            except (MemoryError,zlib.error):
                pack = None
            if pack is not None:
                self.stats["peak_managed_bytes"]=max(self.stats["peak_managed_bytes"],self.retained+working)
        while True:
            self._check_budget()
            try:
                chunk = stream.read(_CHUNK)
            except MemoryError:
                if pack is None:
                    raise
                # Restore the original read budget and exact file offset.
                pack = parts = None
                stream.seek(total)
                chunk = stream.read(_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            leaf.need(total<=size,"FILE_CHANGED")
            dig.update(chunk)
            if pack is not None:
                if not guards._headroom(_CHUNK*2 + (1 << 20)):
                    pack = parts = None
                else:
                    try:
                        self.stats["first_digest_codec_input_bytes"]+=len(chunk)
                        encoded = pack.compress(chunk)
                        encoded_size += len(encoded)
                        if encoded_size >= size:
                            pack = parts = None
                        elif encoded:
                            parts.append(encoded)
                        del encoded
                    except (MemoryError,zlib.error):
                        pack = parts = None
        leaf.need(total==size,"FILE_CHANGED")
        self.stats["physical_reads"] += 1
        self.stats["physical_bytes"] += total
        digest=dig.hexdigest()
        payload=None
        if pack is not None and digest==expected:
            try:
                last=pack.flush()
                encoded_size+=len(last)
                if (encoded_size<size and self.retained+working<=_MAX_MEMORY
                        and guards._headroom(2*encoded_size+(1 << 20))):
                    parts.append(last)
                    payload=b"".join(parts)
            except (MemoryError,zlib.error):
                pass
        if wanted and payload is None:
            self.stats["first_digest_encoding_declines"]+=1
        return digest,payload

    def _read_content(self,stream,size,kind):
        # The original raw return, a worst-case deflate allocation and its
        # output copy all count even when incompressible input is encountered.
        working = (3*size+(1 << 20)) if kind=="setup" else (size+_CHUNK)
        if not self._space(working):
            raise ValueError("PUBLICATION_PARENT_RAW_RESERVE")
        return self._read(stream,size)

    def _remember(self,key,raw,kind):
        if key in self.blobs:
            self.speculative.discard(key)
            self.blobs.move_to_end(key)
            self.stats["content_shares"] += 1
            return
        payload,encoded = raw,False
        if kind=="setup" and len(raw)>=1024:
            candidate = zlib.compress(raw,1)
            if len(candidate)<len(raw):
                payload,encoded = candidate,True
                self.stats["compressed_entries_created"] += 1
        self.blobs[key] = encoded,payload
        self.retained += len(payload)
        self.stats["peak_retained_bytes"] = max(self.stats["peak_retained_bytes"],self.retained)

    def _materialize(self,key):
        encoded,payload = self.blobs[key]
        self.blobs.move_to_end(key)
        size,digest = key
        if encoded:
            if not self._space(2*size+(1 << 20),keep=key):
                raise ValueError("PUBLICATION_PARENT_DECODE_RESERVE")
            self._check_budget()
            decoder = zlib.decompressobj()
            raw = decoder.decompress(payload,size+1)
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise ValueError("PUBLICATION_PARENT_COMPRESSED_BOUNDARY")
            self.stats["compressed_hits"] += 1
        else:
            raw = payload
        if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError("PUBLICATION_PARENT_CONTENT_BINDING")
        self._check_budget()
        self.speculative.discard(key)
        return raw

    def file_input(self,path,kind,retain,limit,reference=None):
        self._check_budget()
        leaf.need(path.is_absolute() and path.resolve()==path
                  and not any(v.is_symlink() for v in (path,*path.parents)),"PLAIN_PATH")
        before = path.stat()
        size = before.st_size
        leaf.need(stat.S_ISREG(before.st_mode) and (limit is None or size<=limit),"FILE_SIZE")
        if self.api is None or size>_MAX_FILE:
            return self._fallback("platform_or_size",path,retain,limit,size)
        entry = self.files.get(path)
        raw = None
        if entry is None:
            parents = tuple(reversed(path.parents))
            cap = _MAX_SETUP if kind=="setup" else _MAX_OUTPUT
            if len(self.files)>=_MAX_FILES or self.counts[kind]>=cap:
                return self._fallback(kind+"_handle_bound",path,retain,limit,size)
            if len(self.dirs)+sum(p not in self.dirs for p in parents)>_MAX_DIRS:
                return self._fallback("directory_bound",path,retain,limit,size)
            for parent in parents:
                self._anchor(parent)
            handle,stream=self.stack.enter_context(self.api.guarded(path))
            file_id=self.api.status(handle)[0][1]
            ident=leaf._identity(before)
            if (not before.st_ino or int.from_bytes(bytes.fromhex(file_id),"little")!=before.st_ino
                    or leaf._identity(os.fstat(stream.fileno()))!=ident):
                raise ValueError("PUBLICATION_PARENT_OPEN_RACE")
            encoded=None
            if retain:
                raw=self._read_content(stream,size,kind)
                digest=hashlib.sha256(raw).hexdigest()
            else:
                expected=None
                if (reference is not None and reference["bytes"]==size
                        and reference["path"]==path.relative_to(self.root).as_posix()
                        and kind=="setup" and path.parent==self.root/".coord/build_exit"):
                    expected=reference["sha256"]
                digest,encoded=self._stream_digest(stream,size,expected)
            entry=handle,stream,ident,None,digest
            self._verify_file(path,entry)
            self.files[path]=entry
            self.counts[kind]+=1
            self.stats["held_files"]=len(self.files)
            self.stats["held_"+kind]=self.counts[kind]
            if raw is not None:
                self._remember((size,digest),raw,kind)
            elif encoded is not None:
                key=size,digest
                # The SHA and size matched the actual reference, and this exact
                # named file has now passed its independent kernel identity check.
                try:
                    self.blobs[key]=True,encoded
                    self.speculative.add(key)
                except MemoryError:
                    self.blobs.pop(key,None)
                    self.speculative.discard(key)
                    self.stats["first_digest_encoding_declines"]+=1
                else:
                    self.retained+=len(encoded)
                    self.stats["first_digest_encodings"]+=1
                    self.stats["compressed_entries_created"]+=1
                    self.stats["first_digest_input_bytes"]+=size
                    self.stats["first_digest_encoded_bytes"]+=len(encoded)
                    self.stats["peak_retained_bytes"]=max(self.stats["peak_retained_bytes"],self.retained)
        else:
            for parent in path.parents:
                self._verify_dir(parent,*self.dirs[parent])
            self._verify_file(path,entry)
            digest=entry[4]
            key=size,digest
            if not retain:
                self.stats["digest_hits"]+=1
            elif key in self.blobs:
                raw=self._materialize(key)
                self.stats["retained_hits"]+=1
            else:
                raw=self._read_content(entry[1],size,kind)
                if hashlib.sha256(raw).hexdigest()!=digest:
                    raise ValueError("PUBLICATION_PARENT_HELD_CONTENT_CHANGED")
                self._verify_file(path,entry)
                self._remember(key,raw,kind)
                self.stats["retained_rereads"]+=1
                return raw,{"path":path.relative_to(self.root).as_posix(),"bytes":size,"sha256":digest}
            self.stats["cache_hits"]+=1
            self.stats["reused_bytes"]+=size
        return raw,{"path":path.relative_to(self.root).as_posix(),"bytes":size,"sha256":digest}

    def verify_for_commit(self):
        try:
            if hashlib.sha256(_SELF.read_bytes()).hexdigest()!=_SELF_AT_IMPORT:
                raise ValueError("PUBLICATION_PARENT_READER_CHANGED")
            result=super().verify_for_commit()
            result["sources"][_SELF.name]=_SELF_AT_IMPORT
            result["cold_fallbacks"]=dict(self.stats["cold_fallbacks"])
            result["retained_content_bytes"]=self.retained
            return result
        except BaseException:
            self.failed=True
            raise

    def close(self):
        try:
            super().close()
        finally:
            self.blobs.clear()
            self.speculative.clear()


@contextmanager
def held_parent_input_scope(root, *, check_budget=None):
    root=Path(root).resolve()
    prior=_ACTIVE.get()
    if prior is not None and prior.root==root and prior._owner_ok():
        if check_budget is not None and prior.check_budget!=check_budget:
            raise ValueError("PUBLICATION_PARENT_RESOURCE_OWNER_CHANGED")
        yield prior
        return
    scope=ParentInputs(root,check_budget)
    token=_ACTIVE.set(scope)
    try:
        yield scope
    finally:
        try:
            scope.close()
        finally:
            _ACTIVE.reset(token)


def parent_file_bytes(root,path,*,retain=False,limit=None):
    return _parent_file_bytes(root,path,retain,limit,None)


def _parent_file_bytes(root,path,retain,limit,reference):
    scope=_ACTIVE.get()
    if scope is None or not scope._owner_ok() or scope.root!=Path(root).resolve():
        return leaf.file_bytes(root,path,retain=retain,limit=limit)
    kind=_kind(scope.root,Path(path))
    if kind is None:
        return leaf.file_bytes(root,path,retain=retain,limit=limit)
    if scope.failed:
        raise ValueError("PUBLICATION_PARENT_SCOPE_LOST")
    try:
        return scope.file_input(Path(path),kind,retain,limit,reference)
    except BaseException:
        scope.failed=True
        raise


def parent_bound(root,reference,*,retain=False,limit=None):
    scope=_ACTIVE.get()
    if (scope is None or not scope._owner_ok() or scope.root!=Path(root).resolve() or type(reference) is not dict
            or type(reference.get("path")) is not str or _kind(scope.root,scope.root/reference["path"]) is None):
        return leaf.bound(root,reference,retain=retain,limit=limit)
    leaf.need(set(reference)=={"path","bytes","sha256"} and type(reference["bytes"]) is int
              and reference["bytes"]>=0 and type(reference["sha256"]) is str
              and re.fullmatch(r"[0-9a-f]{64}",reference["sha256"]) is not None,"REFERENCE")
    raw,current=_parent_file_bytes(root,scope.root/reference["path"],retain,limit,reference)
    if current!=reference:
        scope.failed=True
        leaf.need(False,"REFERENCE_CHANGED")
    return raw
