"""Finite publication read state and guarded input assembly below provenance."""
from collections import OrderedDict
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path
import hashlib
import sqlite3
import sys
import scoped_publication_setup_read_r122 as setup_inputs
import scoped_publication_parent_inputs_r122 as parent_inputs
import theorem_tree_leaf as leaf
import native_module_contract as direct
import scoped_native_runtime as runtime_sources
import scoped_parent_union_r12 as union

_publication = ContextVar("native_publication_read", default=None)
_CURRENT_PARENT_INPUT_READER_SHA = runtime_sources.pin("scoped_publication_parent_inputs_r122.py")
_CURRENT_SETUP_READER_SHA = runtime_sources.pin("scoped_publication_setup_read_r122.py")

def need(ok, why):
    if not ok:
        raise ValueError("PARENT_SETUP:" + why)


def setup_reader():
    return _input_module(setup_inputs, _CURRENT_SETUP_READER_SHA)


def _input_module(reader, expected):
    """Authenticate an explicit static owner once within the guarded read view."""
    name = reader.__name__
    path = Path(leaf.__file__).resolve().with_name(name + ".py")
    view = _publication.get()
    cached = view.input_modules.get(name) if view is not None else None
    if cached is not None:
        need(cached is reader and sys.modules.get(name) is reader, "PARENT_INPUT_READER_CHANGED")
        return reader
    raw, binding = leaf.file_bytes(path.parent, path, retain=True)
    need(binding["sha256"] == expected, "PARENT_INPUT_READER_SOURCE")
    runtime_sources.require_reader_implementation(reader, path, raw, expected)
    need(sys.modules.get(name) is reader, "PARENT_INPUT_READER_CHANGED")
    if view is not None:
        view.input_modules[name] = reader
    return reader


def parent_input_reader():
    return _input_module(parent_inputs, _CURRENT_PARENT_INPUT_READER_SHA)


def parent_file_bytes(root, path, *, retain=False, limit=None):
    view = _publication.get()
    if view is not None and not view.integrated_inputs:
        return setup_reader().setup_file_bytes(root,path,retain=retain,limit=limit)
    if not retain and view is not None and view.borrow is not None and Path(root).resolve() == view.root:
        binding = view.borrow.read(path, limit)
        if binding is not None:
            return None, binding
    return parent_input_reader().parent_file_bytes(root, path, retain=retain, limit=limit)


def parent_bound(root, reference, *, retain=False, limit=None):
    # The signed reader performs its original reference shape, origin and equality
    # checks. This entry also serves setup bytes retained by the finite input scope.
    view = _publication.get()
    if view is not None and not view.integrated_inputs:
        return setup_reader().setup_bound(root,reference,retain=retain,limit=limit)
    return parent_input_reader().parent_bound(root, reference, retain=retain, limit=limit)


def _assemble_guarded_inputs(root, module, records):
    """Use the static union parser and the publication's guarded input readers."""
    require, quote, table_fragments = union.require, union.quote, union.table_fragments
    require(len(records) in (2, 3) and len({r["module"] for r in records}) == len(records), "PARENT_COUNT")
    root = Path(root).resolve()
    envelope = None
    merged = {}
    direct_names = {record["module"] for record in records}
    ancestors = {}
    for parent in records:
        name = parent["module"]
        require(name != module, "SELF")
        raw = parent_bound(root, parent["setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
        before, after, pieces = table_fragments(raw, name, module)
        ancestors[name] = direct_names.intersection(pieces)
        if envelope is None:
            envelope = (before, after)
        require(envelope == (before, after), "ENVELOPE")
        artifact = direct._output(root, name)
        require(parent_file_bytes(root, artifact)[1] == parent["olean"], "DIRECT_BINARY")
        pieces[name] = quote(name) + b':\n  [[' + quote(str(artifact)) + b']]'
        for key, piece in pieces.items():
            require(key not in merged or merged[key] == piece, "OVERLAP:" + key)
            merged[key] = piece
    # Edges between direct parents are legitimate, provided they form a DAG.
    remaining = set(ancestors)
    while remaining:
        ready = {name for name in remaining if remaining.isdisjoint(ancestors[name])}
        require(ready, "CYCLIC_DIRECT_PARENTS")
        remaining.difference_update(ready)
    ordered = sorted(merged, reverse=True)
    combined = envelope[0] + b',\n  '.join(merged[k] for k in ordered) + envelope[1]
    resulting = direct._setup_map(leaf.strict_json(combined), module)
    require(list(resulting) == ordered, "COMBINED_ORDER")
    for key in ordered:
        require(resulting[key] == leaf.strict_json(merged[key].partition(b':\n  ')[2]), "COMBINED_ROW")
    return combined


class _RegistrationLimit(Exception):
    pass


class PublicationRead:
    """Keep the original ordered registration rows inside one finite read transaction."""
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.uri = (self.root / ".coord/state.sqlite").as_uri() + "?mode=ro"
        self.reset_phase()

    def reset_phase(self):
        self.owned = set()
        self.db = None
        self.key = None
        self.rows = None
        self.declined = False
        self.hits = 0
        self.validations = 0
        self.source_before = None
        self.setup_reader = None
        self.input_modules = {}
        self.ordinary_counts = None
        self.borrow = None
        self.borrow_attempted = False
        self.integrated_inputs = False
        self.parent_input_counts = None
        self.proof_final = False
        self.assemblies = OrderedDict()
        self.assembly_bytes = 0
        self.guarded_assemblies = 0
        self.assembly_misses = self.assembly_evictions = self.compressed_assembly_hits = 0
        self.assembly_hits = 0
        self.assembly_rechecked = 0

    @staticmethod
    def sources():
        directory = Path(__file__).resolve().parent
        names = ("native_publication_state.py", "native_parent_catalog.py", "native_module_contract.py",
                 "native_subject_registry.py", "build_scope_validation.py", "full_build_guard_r12.py",
                 "scoped_leaf_producer_r12.py", "scoped_publication_parent_inputs_r122.py",
                 "scoped_ordinary_record_inputs_r122.py", "theorem_tree_leaf.py", "science_ordinary_history_r131.py")
        return {name: leaf.file_bytes(directory, directory / name)[1]["sha256"] for name in names}

    @staticmethod
    def read(db, sql, args):
        rows = []
        size = 0
        for row in db.execute(sql, args):
            item = tuple(row)
            size += sum(len(value.encode("utf8")) if isinstance(value, str) else 8 for value in item)
            if len(rows) >= 4096 or size > 8 << 20:
                raise _RegistrationLimit()
            rows.append(item)
        return tuple(rows)

    def execute(self, sql, args):
        # Only guard.native_registrations receives this narrow adapter. Read the
        # exact predicate/parameters emitted by its original checked implementation.
        key = (sql, tuple(args))
        if not sql.startswith("SELECT event_id,ts,task_id,run_id,build_id,payload FROM events ") or not sql.endswith(" ORDER BY event_id"):
            raise _RegistrationLimit()
        if self.key is None:
            self.source_before = self.sources()
            self.db = sqlite3.connect(self.uri, uri=True)
            self.db.execute("BEGIN")
            self.rows = self.read(self.db, sql, args)
            self.key = key
        elif self.key != key:
            raise _RegistrationLimit()
        else:
            self.hits += 1
        return self.rows

    @staticmethod
    def _assembly_reference(ref):
        return (type(ref) is dict and set(ref) == {"path", "bytes", "sha256"}
                and type(ref["path"]) is str and len(ref["path"]) <= 32768
                and type(ref["bytes"]) is int and ref["bytes"] >= 0
                and type(ref["sha256"]) is str and len(ref["sha256"]) == 64)

    _ASSEMBLY_LIMIT = 48 << 20

    def _room_for_assembly(self, size):
        if size > self._ASSEMBLY_LIMIT:
            return False
        while self.assemblies and (len(self.assemblies) >= 64 or self.assembly_bytes + size > self._ASSEMBLY_LIMIT):
            key, (payload, _, _) = self.assemblies.popitem(last=False)
            self.assembly_bytes -= len(key) + len(payload)
            self.assembly_evictions += 1
        return True

    def _save_assembly(self, key, raw):
        import zlib
        payload, digest = raw, None
        if self.integrated_inputs and len(raw) >= 1 << 20:
            work = 3 * len(raw) + (1 << 20) + len(key)
            if work <= self._ASSEMBLY_LIMIT and setup_reader()._headroom(work):
                self._room_for_assembly(work)
                encoded = zlib.compress(raw, 1)
                if len(encoded) < len(raw):
                    payload, digest = encoded, hashlib.sha256(raw).digest()
        size = len(key) + len(payload)
        if self._room_for_assembly(size):
            self.assemblies[key] = (payload, len(raw), digest)
            self.assembly_bytes += size

    def assemble(self, root, module, records):
        """Replay only the immutable result of the pinned two/three-parent serializer."""
        root = Path(root).resolve()
        if (_publication.get() is not self or root != self.root or type(module) is not str or len(module) > 1024
                or type(records) not in (tuple, list) or len(records) not in (2, 3)):
            return union.assemble(root, module, records)
        inputs = []
        for record in records:
            if (type(record) is not dict or type(record.get("module")) is not str
                    or len(record["module"]) > 1024 or not self._assembly_reference(record.get("setup"))
                    or not self._assembly_reference(record.get("olean"))):
                return union.assemble(root, module, records)
            inputs.append((record["module"], record["setup"], record["olean"]))
        # The original reader also checks its module envelope against direct.OPTIONS.
        # Canonical bytes preserve order of the direct parents and all ref fields.
        key = leaf.canonical([module, direct.OPTIONS, inputs])
        record = self.assemblies.get(key)
        if record is not None:
            payload, length, digest = record
            if digest is None:
                raw = payload
            else:
                # DEFLATE data was generated from these exact immutable bytes in this
                # phase. Bound the working output and verify its digest before use.
                import zlib
                work = 2 * length + (1 << 20)
                if self.assembly_bytes + work > self._ASSEMBLY_LIMIT or not setup_reader()._headroom(work):
                    return union.assemble(root, module, records)
                decoder = zlib.decompressobj()
                raw = decoder.decompress(payload, length + 1)
                need(len(raw) == length and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                     and hashlib.sha256(raw).digest() == digest, "PUBLICATION_ASSEMBLY_BYTES")
                self.compressed_assembly_hits += 1
            for name, setup, olean in inputs:
                parent_bound(root, setup, limit=leaf.MAX_JSON_BYTES)
                if parent_file_bytes(root, direct._output(root, name))[1] != olean:
                    raise ValueError("PARENT_UNION:DIRECT_BINARY")
                self.assembly_rechecked += 1
            self.assembly_hits += 1
            self.assemblies.move_to_end(key)
            return raw
        self.assembly_misses += 1
        if self.integrated_inputs:
            raw = _assemble_guarded_inputs(root, module, records)
            self.guarded_assemblies += 1
        else:
            raw = union.assemble(root, module, records)
        self._save_assembly(key, raw)
        return raw

    def current(self):
        if self.key is not None:
            need(self.sources() == self.source_before, "REGISTRATION_READER_SOURCE_CHANGED")
            try:
                with closing(sqlite3.connect(self.uri, uri=True)) as fresh:
                    fresh.execute("BEGIN")
                    need(self.read(fresh, *self.key) == self.rows, "REGISTRATION_ROWS_CHANGED")
            except _RegistrationLimit as exc:
                raise ValueError("PARENT_SETUP:REGISTRATION_ROWS_CHANGED") from exc
            self.validations += 1

    def close(self):
        if self.db is not None:
            self.db.close()
        self.owned.clear()
        self.assemblies.clear()
        self.assembly_bytes = 0


@contextmanager
def bound_publication(view):
    token = _publication.set(view)
    try:
        yield view
    finally:
        _publication.reset(token)



def assemble(root, module, records):
    """Assemble through the current publication view, preserving its exact input checks."""
    view = _publication.get()
    if view is None:
        return union.assemble(root, module, records)
    return view.assemble(root, module, records)
