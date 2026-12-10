"""Combine the authentic Lake import tables for two or three paid local imports."""
import hashlib
import json
import stat
from pathlib import Path

import theorem_tree_leaf as leaf


import native_module_contract as direct


def require(ok, message):
    if not ok:
        raise ValueError("PARENT_UNION:" + message)


def quote(value):
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def table_fragments(raw, parent, target):
    """Keep the pinned Lake byte representation and check every parsed entry."""
    table = leaf.strict_json(raw)
    entries = direct._setup_map(table, parent)
    require(parent not in entries and target not in entries, "SETUP_CYCLE")
    require(set(entries).isdisjoint({"PINNED_SYSROOT", "PINNED_LEAN_RUNTIME_LIBRARY"}), "RESERVED_IMPORT_NAME")
    require(list(entries) == sorted(entries, reverse=True), "ORDER")
    opening = b'"importArts":\n {'
    closing = b'},\n "dynlibs":'
    require(raw.count(opening) == raw.count(closing) == 1, "AMBIGUOUS_MAP")
    before, body = raw.split(opening)
    body, after = body.split(closing)
    field = b'"name": ' + quote(parent)
    require(before.count(field) == 1, "NAME")
    prefix = before.replace(field, b'"name": ' + quote(target)) + opening
    items = body.split(b',\n  "')
    require(len(items) == len(entries), "SERIALIZED_COUNT")
    fragments = {}
    for idx, (key, value) in enumerate(entries.items()):
        item = items[idx] if idx == 0 else b'"' + items[idx]
        start = quote(key) + b':\n  '
        require(item.startswith(start) and leaf.strict_json(item[len(start):]) == value, "SERIALIZED_ROW")
        fragments[key] = item
    return prefix, closing + after, fragments


def assemble(root, module, records):
    """Reject inconsistent envelopes and collisions, including transitive direct parents."""
    require(len(records) in (2, 3) and len({r["module"] for r in records}) == len(records), "PARENT_COUNT")
    root = Path(root).resolve()
    envelope = None
    merged = {}
    direct_names = {record["module"] for record in records}
    ancestors = {}
    for parent in records:
        name = parent["module"]
        require(name != module, "SELF")
        raw = leaf.bound(root, parent["setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
        before, after, pieces = table_fragments(raw, name, module)
        ancestors[name] = direct_names.intersection(pieces)
        if envelope is None:
            envelope = (before, after)
        require(envelope == (before, after), "ENVELOPE")
        artifact = direct._output(root, name)
        require(leaf.file_bytes(root, artifact)[1] == parent["olean"], "DIRECT_BINARY")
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


class ParentMap:
    """Independently replay one native parent's selected stream from this build's stream."""

    def __init__(self, root, parent, union):
        raw = leaf.bound(root, parent["setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
        entries = direct._setup_map(leaf.strict_json(raw), parent["module"])
        require(all(k in union and union[k] == v for k, v in entries.items()), "PARENT_SUBMAP")
        self.keys = set(entries)
        require(self.keys.isdisjoint({"PINNED_SYSROOT", "PINNED_LEAN_RUNTIME_LIBRARY"}), "RESERVED_IMPORT_NAME")
        self.expected = parent["historical_complete_map"]
        require(isinstance(self.expected, dict), "MISSING_NATIVE_HISTORY")
        self.digest = hashlib.sha256()
        self.count = 0
        self.total = 0

    def update(self, module, serialized, size):
        if module in self.keys or module in {"PINNED_SYSROOT", "PINNED_LEAN_RUNTIME_LIBRARY"}:
            self.digest.update(serialized)
            self.count += 1
            self.total += size

    def verify(self, core_count, library_count):
        observed = {"sha256": self.digest.hexdigest(), "files": self.count,
                    "bytes": self.total, "pinned_core_files": core_count,
                    "pinned_runtime_libraries": library_count}
        require(observed == self.expected, "NATIVE_PARENT_BYTES_CHANGED")


class InputBindings:
    """Read each physical binary once within one pass, keeping logical paths in the stream."""

    def __init__(self, root):
        self.root = root
        self.by_path = {}
        self.by_file = {}

    def read(self, path):
        # The caller has already checked that every component is a plain path.
        st = path.stat()
        require(stat.S_ISREG(st.st_mode) and st.st_size > 0, "EMPTY_OR_NONREGULAR_INPUT")
        identity = leaf._identity(st)
        previous = self.by_path.setdefault(path, identity)
        require(previous == identity, "INPUT_REPLACED_DURING_PASS")
        # Filesystems without a reliable file index still coalesce repeated paths.
        file_id = (st.st_dev, st.st_ino) if st.st_ino else path
        known = self.by_file.get(file_id)
        if known is None:
            _, binding = leaf.file_bytes(self.root, path)
            require(leaf._identity(path.stat()) == identity, "INPUT_CHANGED_DURING_PASS")
            self.by_file[file_id] = (identity, binding["sha256"])
            return binding
        require(known[0] == identity, "INPUT_CHANGED_DURING_PASS")
        name = path.relative_to(self.root).as_posix() if path.is_relative_to(self.root) else str(path)
        return {"path": name, "bytes": st.st_size, "sha256": known[1]}
