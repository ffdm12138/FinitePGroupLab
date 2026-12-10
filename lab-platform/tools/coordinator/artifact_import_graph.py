"""Bounded artifact-header observations; no process, ledger, or L2 authority.

Main runs the fixed Lean reader through its native Broker while retaining every
selected file. This module renders that query and joins its raw rows to current
content references. A structurally valid graph is not native execution evidence
or a mathematical certificate. The upper CLI must authenticate the original
process, fixed reader/query, stdout and retained input interval before issuance.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat


QUERY_SCHEMA = "LEAN_ARTIFACT_HEADER_QUERY_V1"
WIRE_SCHEMA = "LEAN_ARTIFACT_HEADER_OBSERVATION_V1"
GRAPH_SCHEMA = "LEAN_ACTUAL_IMPORT_GRAPH_V1"
PREFIX = "FPG_ARTIFACT_HEADER_V1 "
QUERY_SCHEMA_V2 = "LEAN_ARTIFACT_HEADER_QUERY_V2"
WIRE_SCHEMA_V2 = "LEAN_ARTIFACT_HEADER_OBSERVATION_V2"
PREFIX_V2 = "FPG_ARTIFACT_HEADER_V2 "
MAX_OUTPUT_BYTES_V2 = 16 << 20
MAX_MODULES = 12000
MAX_OUTPUT_BYTES = 32 << 20
MAX_RECORD_BYTES = 512 << 10
MAX_DOCUMENT_BYTES = 16 << 20
MAX_READER_BYTES = 8 << 20
PARTS = ("olean", "olean.server", "olean.private", "ir", "ir.sig")
MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
PIN = re.compile(r"leanprover/lean4:v[0-9A-Za-z_.-]+\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")


class ArtifactGraphError(ValueError):
    def __init__(self, message, *, details=None):
        super().__init__(message)
        self.details = {} if details is None else details


def need(condition, reason):
    if not condition:
        raise ArtifactGraphError("ARTIFACT_IMPORT_GRAPH:" + reason)


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def strict_json(raw, *, limit=MAX_DOCUMENT_BYTES):
    need(type(raw) is bytes and len(raw) <= limit, "JSON_BYTE_LIMIT")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda _x: need(False, "NONFINITE_JSON"))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ArtifactGraphError("ARTIFACT_IMPORT_GRAPH:JSON_ENCODING") from exc


def _relative(value):
    need(type(value) is str and value and "\\" not in value and ":" not in value
         and all(c.isprintable() for c in value)
         and all(p and p not in {".", ".."} and not p.endswith((".", " "))
                 for p in value.split("/")), "RELATIVE_PATH")
    need(PurePosixPath(value).as_posix() == value, "CANONICAL_RELATIVE_PATH")
    return value


def _reference(value, *, located=False, nonempty=False):
    fields = {"path", "bytes", "sha256"} | ({"location"} if located else set())
    need(type(value) is dict and set(value) == fields, "REFERENCE_FIELDS")
    _relative(value["path"])
    need(type(value["bytes"]) is int and value["bytes"] >= int(nonempty)
         and type(value["sha256"]) is str and SHA.fullmatch(value["sha256"]), "REFERENCE_VALUE")
    need(not located or type(value["location"]) is str
         and value["location"] in {"repository", "toolchain"}, "REFERENCE_LOCATION")
    return value


def _plain(path):
    path = Path(path).absolute()
    need(path.resolve() == path, "NONCANONICAL_PATH")
    for parent in (*reversed(path.parents), path):
        info = parent.lstat()
        need(not stat.S_ISLNK(info.st_mode)
             and not getattr(info, "st_file_attributes", 0) & 0x400, "REPARSE_PATH")
        need(parent == path or stat.S_ISDIR(info.st_mode), "PARENT_NOT_DIRECTORY")
    return path


def _read(path, reference, *, retain=False, limit=None):
    """SHA determines identity; timestamps only detect changes during this read."""
    path = _plain(path)
    before = path.stat()
    need(stat.S_ISREG(before.st_mode) and before.st_size == reference["bytes"]
         and (limit is None or before.st_size <= limit), "INPUT_SIZE")
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    hasher, chunks, count = hashlib.sha256(), [], 0
    with path.open("rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(before), "INPUT_CHANGED_BEFORE_READ")
        while True:
            raw = stream.read(min(1 << 20, reference["bytes"] + 1 - count))
            if not raw:
                break
            count += len(raw)
            need(count <= reference["bytes"], "INPUT_GREW_DURING_READ")
            hasher.update(raw)
            if retain:
                chunks.append(raw)
        ended = os.fstat(stream.fileno())
    need(stamp(before) == stamp(ended) == stamp(path.stat()) and count == before.st_size,
         "INPUT_CHANGED_DURING_READ")
    _plain(path)
    need(hasher.hexdigest() == reference["sha256"], "INPUT_SHA_CHANGED:" + reference["path"])
    return b"".join(chunks) if retain else None


def _context(root, basis_reference):
    root = _plain(root)
    _reference(basis_reference, nonempty=True)
    basis = strict_json(_read(root / basis_reference["path"], basis_reference,
                              retain=True, limit=MAX_DOCUMENT_BYTES))
    need(type(basis) is dict and set(basis) == {"schema", "scope", "toolchain", "root_inputs",
         "toolchain_files", "setup_snapshots", "modules"}
         and basis["schema"] == "LEAN_FROZEN_INPUT_BASIS_V1"
         and basis["scope"] == "FROZEN_INPUT_SELECTION_NOT_A_MATHEMATICAL_CERTIFICATE",
         "BASIS_FIELDS")
    pin = basis["toolchain"]
    need(type(pin) is str and PIN.fullmatch(pin), "TOOLCHAIN_PIN")
    need(type(basis["root_inputs"]) is list, "ROOT_INPUTS")
    pins = [r for r in basis["root_inputs"] if type(r) is dict
            and r.get("location") == "repository" and r.get("path") == "lean-toolchain"]
    need(len(pins) == 1, "TOOLCHAIN_PIN_REFERENCE")
    _reference(pins[0], located=True, nonempty=True)
    raw_pin = _read(root / "lean-toolchain", pins[0], retain=True, limit=4096)
    need(raw_pin.decode("utf-8-sig").strip() == pin, "TOOLCHAIN_PIN_CHANGED")
    home = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan"))
    pinned = _plain(home / "toolchains" / pin.replace("/", "--").replace(":", "---"))
    need(pinned.is_dir() and type(basis["modules"]) is dict
         and 0 < len(basis["modules"]) <= MAX_MODULES, "BASIS_MODULE_LIMIT")
    return root, pinned, basis


def _names(value, *, nonempty=False):
    need(type(value) is list and all(type(s) is str and MODULE.fullmatch(s) for s in value)
         and value == sorted(set(value)) and (value or not nonempty), "SORTED_MODULE_NAMES")
    return value


def _module_files(root, pinned, module, record):
    need(type(module) is str and MODULE.fullmatch(module)
         and type(record) is dict and set(record) == {"source", "imports", "artifacts"},
         "BASIS_MODULE_FIELDS")
    _names(record["imports"])
    source = _reference(record["source"], located=True)
    module_path = module.replace(".", "/")
    namespace = module.split(".")[0]
    if namespace in {"Init", "Lean", "Std", "Lake"}:
        source_root = "src/lean/lake/" if namespace == "Lake" else "src/lean/"
        location, source_path, base = "toolchain", source_root + module_path + ".lean", "lib/lean/"
    elif module.startswith("FinitePGroups."):
        location, source_path, base = "repository", module_path + ".lean", ".lake/build/lib/lean/"
    else:
        match = re.fullmatch(r"\.lake/packages/([A-Za-z_][A-Za-z_0-9-]*)/" +
                             re.escape(module_path) + r"\.lean", source["path"])
        need(match is not None, "PACKAGE_SOURCE_LAYOUT")
        location, source_path = "repository", source["path"]
        base = ".lake/packages/" + match[1] + "/.lake/build/lib/lean/"
    need((source["location"], source["path"]) == (location, source_path), "MODULE_SOURCE_LAYOUT")
    directory = root if location == "repository" else pinned
    _read(directory / source_path, source, limit=MAX_READER_BYTES)
    refs = record["artifacts"]
    need(type(refs) is list and len(refs) in {1, len(PARTS)}, "ARTIFACT_PART_COUNT")
    suffixes = PARTS if len(refs) == len(PARTS) else ("olean",)
    paths = {}
    for suffix, ref in zip(suffixes, refs, strict=True):
        _reference(ref, located=True, nonempty=True)
        need((ref["location"], ref["path"]) == (location, base + module_path + "." + suffix),
             "ARTIFACT_MODULE_LAYOUT")
        path = directory / ref["path"]
        _read(path, ref)
        paths[suffix] = str(path)
    return paths


def _expected_query(root, pinned, basis, basis_reference, roots):
    _names(roots, nonempty=True)
    need(set(roots) <= set(basis["modules"]), "ROOT_OUTSIDE_CANDIDATES")
    modules = []
    for module, record in sorted(basis["modules"].items()):
        parts = _module_files(root, pinned, module, record)
        modules.append({"module": module,
            "olean_parts": [parts[k] for k in ("olean", "olean.server", "olean.private") if k in parts],
            "ir_parts": [parts[k] for k in ("ir.sig", "ir") if k in parts]})
    return {"schema": QUERY_SCHEMA, "toolchain": basis["toolchain"], "basis": basis_reference,
            "roots": list(roots), "modules": modules}


def _absolute(value):
    need(type(value) is str and value and all(c.isprintable() for c in value), "ABSOLUTE_PATH")
    windows = re.match(r"^[A-Za-z]:\\", value) is not None
    path = PureWindowsPath(value) if windows else PurePosixPath(value)
    need(path.is_absolute() and str(path) == value and not value.startswith(("//", "\\\\"))
         and (windows or "\\" not in value), "ABSOLUTE_PATH_CANONICAL")
    need(all(p not in {".", ".."} and not p.endswith((".", " ")) and ":" not in p
             for p in path.parts[1:]), "ABSOLUTE_PATH_COMPONENT")
    return value.casefold() if windows else value


def _query_shape(query):
    need(type(query) is dict and set(query) == {"schema", "toolchain", "basis", "roots", "modules"}
         and query["schema"] in (QUERY_SCHEMA, QUERY_SCHEMA_V2) and type(query["toolchain"]) is str
         and PIN.fullmatch(query["toolchain"]), "QUERY_FIELDS")
    _reference(query["basis"], nonempty=True)
    _names(query["roots"], nonempty=True)
    need(type(query["modules"]) is list and 0 < len(query["modules"]) <= MAX_MODULES, "QUERY_MODULE_LIMIT")
    modules, paths = [], set()
    for row in query["modules"]:
        need(type(row) is dict and set(row) == {"module", "olean_parts", "ir_parts"}, "QUERY_MODULE_FIELDS")
        name = row["module"]
        need(type(name) is str and MODULE.fullmatch(name), "QUERY_MODULE_NAME")
        oleans, ir = row["olean_parts"], row["ir_parts"]
        need(type(oleans) is list and type(ir) is list
             and (len(oleans), len(ir)) in {(1, 0), (3, 2)}, "QUERY_PART_GROUPS")
        need(type(oleans[0]) is str and oleans[0].endswith("/" + name.replace(".", "/") + ".olean")
             or type(oleans[0]) is str and oleans[0].endswith("\\" + name.replace(".", "\\") + ".olean"),
             "QUERY_MODULE_PATH")
        if ir:
            need(oleans[1:] == [oleans[0] + ".server", oleans[0] + ".private"]
                 and ir == [oleans[0][:-6] + ".ir.sig", oleans[0][:-6] + ".ir"], "QUERY_PART_ORDER")
        for path in oleans + ir:
            key = _absolute(path)
            need(key not in paths, "DUPLICATE_QUERY_PATH")
            paths.add(key)
        modules.append(name)
    need(modules == sorted(set(modules)) and set(query["roots"]) <= set(modules), "QUERY_MODULE_SET")
    need(len(canonical(query)) <= MAX_READER_BYTES, "QUERY_BYTE_LIMIT")


def render_query(root, *, basis_reference, roots, compact=False):
    """Recheck exact frozen bytes and return an explicit finite candidate query."""
    root, pinned, basis = _context(root, basis_reference)
    need(type(compact) is bool, "QUERY_WIRE_VERSION")
    query = _expected_query(root, pinned, basis, basis_reference, roots)
    if compact:
        query = {**query, "schema": QUERY_SCHEMA_V2}
    _query_shape(query)
    return query


def render_source(query, *, query_file=None):
    """Deterministic source only; the caller must use Main's native B1 Broker."""
    _query_shape(query)
    if query["schema"] == QUERY_SCHEMA_V2:
        return _render_compact_source(query, query_file)
    need(query_file is None, "V1_QUERY_FILE_FORBIDDEN")
    payload = canonical(query).decode("utf-8")
    literal = json.dumps(payload, ensure_ascii=False)
    source = _READER_TEMPLATE.replace('"__MAIN_FROZEN_QUERY_JSON__"', literal)
    source = source.replace("__QUERY_SHA256__", digest(query))
    if len(source.encode("utf-8")) > MAX_READER_BYTES:
        # Preserve every previously admissible frozen reader byte for byte.
        # Lean closes a raw literal at a quote followed by this many hashes.
        count = 1
        for match in re.finditer(r'"(#+)', payload):
            count = max(count, match.end(1) - match.start(1) + 1)
        hashes = "#" * count
        literal = 'r' + hashes + '"' + payload + '"' + hashes
        source = _READER_TEMPLATE.replace("__QUERY_SHA256__", digest(query))
        source = source.replace('"__MAIN_FROZEN_QUERY_JSON__"', literal)
    need(len(source.encode("utf-8")) <= MAX_READER_BYTES, "RENDERED_READER_BYTE_LIMIT")
    return source


def _wire_records(raw, query):
    compact = query["schema"] == QUERY_SCHEMA_V2
    prefix = PREFIX_V2 if compact else PREFIX
    limit = MAX_OUTPUT_BYTES_V2 if compact else MAX_OUTPUT_BYTES
    need(type(raw) is bytes and 0 < len(raw) <= limit and raw.endswith(b"\n"),
         "OUTPUT_BOUND_OR_TRUNCATED")
    records = []
    for line in raw.splitlines(keepends=True):
        need(len(line) <= MAX_RECORD_BYTES and line.startswith(prefix.encode()), "WIRE_PREFIX_OR_LINE_LIMIT")
        row = strict_json(line[len(prefix):].rstrip(b"\r\n"), limit=MAX_RECORD_BYTES)
        need(type(row) is dict and type(row.get("record")) is str, "WIRE_RECORD")
        if compact and row["record"] == "part":
            row = _compact_part(row, query)
        records.append(row)
        need(len(records) <= MAX_MODULES * len(PARTS) + 2, "WIRE_RECORD_COUNT")
    need(len(records) >= 2 and records[0] == {"record": "header", "schema": WIRE_SCHEMA_V2 if compact else WIRE_SCHEMA,
         "query_sha256": digest(query), "roots": query["roots"], "max_modules": MAX_MODULES,
         "max_output_bytes": limit}, "WIRE_HEADER")
    _reject_missing_imports(records[1:], query)
    footer = records[-1]
    need(type(footer) is dict and set(footer) == {"record", "visited_modules", "input_graph_closed",
         "mathematical_acceptance"} and footer["record"] == "footer"
         and type(footer["visited_modules"]) is int and 0 < footer["visited_modules"] <= MAX_MODULES
         and footer["input_graph_closed"] is True and footer["mathematical_acceptance"] is False,
         "WIRE_FOOTER")
    return records[1:-1], footer


def _reject_missing_imports(records, query):
    modules = {row["module"] for row in query["modules"]}
    missing = []
    for row in records:
        if row["record"] != "missing":
            continue
        need(set(row) == {"record", "requested_module", "import"}
             and type(row["requested_module"]) is str and row["requested_module"] in modules
             and type(row["import"]) is str and MODULE.fullmatch(row["import"])
             and row["import"] not in modules, "INVALID_MISSING_IMPORT_RECORD")
        missing.append({"from_module": row["requested_module"], "module": row["import"]})
    if missing:
        raise ArtifactGraphError("ARTIFACT_IMPORT_GRAPH:UNMAPPED_ACTUAL_IMPORT",
                                 details={"missing_imports": missing})


def _parse_parts(records, query):
    selections = {r["module"]: r for r in query["modules"]}
    parts, imports = {}, {}
    fields = {"record", "requested_module", "group", "loaded_path", "mapped_bytes",
              "is_memory_mapped", "is_module", "imports"}
    for row in records:
        need(row["record"] != "missing", "UNMAPPED_ACTUAL_IMPORT")
        need(set(row) == fields and row["record"] == "part", "WIRE_PART_FIELDS")
        name = row["requested_module"]
        need(type(name) is str and name in selections, "EXTRA_OBSERVED_MODULE")
        group, path = row["group"], row["loaded_path"]
        need(type(group) is str and group in {"olean", "ir"} and type(path) is str
             and path in selections[name][group + "_parts"], "OBSERVED_PART_PATH")
        need(type(row["mapped_bytes"]) is int and row["mapped_bytes"] > 0
             and type(row["is_memory_mapped"]) is bool and type(row["is_module"]) is bool,
             "OBSERVED_PART_TYPES")
        key = (name, path)
        need(key not in parts, "DUPLICATE_PART")
        parts[key] = row
        need(type(row["imports"]) is list and len(row["imports"]) <= MAX_MODULES, "IMPORT_LIST_BOUND")
        actual = imports.setdefault(name, set())
        for imp in row["imports"]:
            need(type(imp) is dict and set(imp) == {"module", "import_all", "exported", "meta"}
                 and type(imp["module"]) is str and MODULE.fullmatch(imp["module"])
                 and all(type(imp[k]) is bool for k in ("import_all", "exported", "meta")), "IMPORT_FIELDS")
            need(imp["module"] in selections, "UNMAPPED_ACTUAL_IMPORT:" + imp["module"])
            actual.add(imp["module"])
    return parts, imports


def _closed_modules(query, imports):
    seen, pending = set(), list(query["roots"])
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        need(module in imports, "MISSING_MODULE_HEADER:" + module)
        seen.add(module)
        pending.extend(imports[module] - seen)
    need(seen == set(imports), "EXTRA_UNREACHABLE_MODULE")
    remaining = {name: set(imports[name]) for name in seen}
    children = {name: set() for name in seen}
    for child, parents in remaining.items():
        for parent in parents:
            children[parent].add(child)
    ready = [name for name, parents in remaining.items() if not parents]
    count = 0
    while ready:
        parent = ready.pop()
        count += 1
        for child in children[parent]:
            remaining[child].remove(parent)
            if not remaining[child]:
                ready.append(child)
    need(count == len(seen), "ACTUAL_IMPORT_CYCLE")
    return seen


def _join_parts(query, basis, parts, imports, seen):
    need(seen == set(basis["modules"]), "BASIS_ACTUAL_MODULE_SET_DRIFT")
    result = {}
    observed_paths = {module: set() for module in seen}
    for module, path in parts:
        observed_paths[module].add(path)
    for row in query["modules"]:
        module = row["module"]
        expected = basis["modules"][module]
        expected_mode = len(expected["artifacts"]) == len(PARTS)
        paths = row["olean_parts"] + row["ir_parts"]
        need(observed_paths[module] == set(paths), "MISSING_MODULE_PART:" + module)
        suffixes = PARTS if expected_mode else ("olean",)
        by_suffix = dict(zip(suffixes, expected["artifacts"], strict=True))
        wire_suffixes = ("olean", "olean.server", "olean.private", "ir.sig", "ir") if expected_mode else ("olean",)
        for path, suffix in zip(paths, wire_suffixes, strict=True):
            part = parts[(module, path)]
            need(part["mapped_bytes"] == by_suffix[suffix]["bytes"], "MAPPED_PART_SIZE:" + module)
            if suffix != "ir.sig":
                need(part["is_module"] is expected_mode, "ACTUAL_MODULE_MODE:" + module)
            elif not part["is_module"]:
                need(part["imports"] == [], "INVALID_EMPTY_IR_SIGNATURE_HEADER")
        names = sorted(imports[module])
        if names != expected["imports"]:
            raise ArtifactGraphError("ARTIFACT_IMPORT_GRAPH:ARTIFACT_SOURCE_IMPORT_DRIFT:" + module,
                details={"module": module, "source_imports": expected["imports"], "artifact_imports": names})
        result[module] = {"imports": names, "is_module": expected_mode, "artifacts": expected["artifacts"]}
    return result


def parse_headers(root, raw, query):
    """Return file-bound data; Main independently authenticates native provenance."""
    _query_shape(query)
    records, footer = _wire_records(raw, query)
    parts, imports = _parse_parts(records, query)
    seen = _closed_modules(query, imports)
    need(footer["visited_modules"] == len(seen), "FOOTER_MODULE_COUNT")
    root, pinned, basis = _context(root, query["basis"])
    need({**query, "schema": QUERY_SCHEMA} == _expected_query(
        root, pinned, basis, query["basis"], query["roots"]), "QUERY_BASIS_BINDING")
    modules = _join_parts(query, basis, parts, imports, seen)
    graph = {"schema": GRAPH_SCHEMA, "toolchain": basis["toolchain"], "basis": query["basis"], "modules": modules}
    return {"graph": graph, "observation": {
        "schema": "LEAN_ARTIFACT_HEADER_PARSE_V1", "query_sha256": digest(query),
        "stdout_bytes": len(raw), "stdout_sha256": hashlib.sha256(raw).hexdigest(),
        "module_count": len(modules), "part_count": len(parts),
        "native_evidence_validated": False, "source_artifact_lineage_validated": False,
        "mathematical_acceptance": False}}


# The fixed Lean template is appended below; it does not import queried modules.
_READER_TEMPLATE = r'''import Lean

/-! UNCOMPILED LOCAL DRAFT for the pinned 4.34.0-rc1 toolchain.
Main must render the frozen JSON literal and run only through its B1 Broker.
The reader never imports a queried module or traverses constants/proof bodies.
The fixed reader's own Lean imports are a separate pinned toolchain input.
-/
open Lean
namespace FPG.ArtifactHeaders

def maxModules : Nat := 12000
def maxOutputBytes : Nat := 32 * 1024 * 1024
def maxRecordBytes : Nat := 512 * 1024

structure Selection where
  requestedModule : String
  oleanParts : Array System.FilePath
  irParts : Array System.FilePath

def checked {α : Type} (value : Except String α) : IO α :=
  match value with
  | .ok result => pure result
  | .error reason => throw <| IO.userError ("ARTIFACT_HEADER_QUERY:" ++ reason)

def emit (used : IO.Ref Nat) (row : Json) : IO Unit := do
  let line := "FPG_ARTIFACT_HEADER_V1 " ++ row.compress
  let count := line.utf8ByteSize + 1
  let prior ← used.get
  if count > maxRecordBytes || prior + count > maxOutputBytes then
    throw <| IO.userError "ARTIFACT_HEADER_OUTPUT_LIMIT"
  IO.println line
  used.set (prior + count)

/- Ownership barrier: finish synchronous serialization here; return only region
handles and natural-number query indexes. No ModuleData, Name, Json, String
borrowed from the loaded data, or closure capturing them may escape. -/
@[noinline] def describeGroup (used : IO.Ref Nat) (index : NameMap Nat)
    (label group : String) (paths : Array System.FilePath) :
    IO (Array CompactedRegion × Array Nat × Bool) := do
  let loaded ← readModuleDataParts paths
  let mut next : Array Nat := #[]
  let mut missing := false
  for (data, region) in loaded do
    let imports := data.imports.map fun item => Json.mkObj [
      ("module", toJson item.module.toString), ("import_all", toJson item.importAll),
      ("exported", toJson item.isExported), ("meta", toJson item.isMeta)]
    emit used (Json.mkObj [
      ("record", toJson "part"), ("requested_module", toJson label),
      ("group", toJson group), ("loaded_path", toJson region.filePath.toString),
      ("mapped_bytes", toJson region.size.toNat),
      ("is_memory_mapped", toJson region.isMemoryMapped),
      ("is_module", toJson data.isModule), ("imports", Json.arr imports)])
    for item in data.imports do
      match index.find? item.module with
      | some position => next := next.push position
      | none =>
          missing := true
          emit used (Json.mkObj [("record", toJson "missing"),
            ("requested_module", toJson label), ("import", toJson item.module.toString)])
  return (loaded.map (·.2), next, missing)

unsafe def inspect (query : Json) : IO Unit := do
  let schema ← checked (query.getObjValAs? String "schema")
  if schema != "LEAN_ARTIFACT_HEADER_QUERY_V1" then
    throw <| IO.userError "ARTIFACT_HEADER_QUERY_SCHEMA"
  let rows ← checked (query.getObjValAs? (Array Json) "modules")
  if rows.isEmpty || rows.size > maxModules then
    throw <| IO.userError "ARTIFACT_HEADER_MODULE_LIMIT"
  let mut selections : Array Selection := #[]
  let mut index : NameMap Nat := {}
  for row in rows do
    let name ← checked (row.getObjValAs? String "module")
    let oleans ← checked (row.getObjValAs? (Array String) "olean_parts")
    let ir ← checked (row.getObjValAs? (Array String) "ir_parts")
    if index.contains name.toName || !(oleans.size == 1 || oleans.size == 3) ||
        !(ir.isEmpty || ir.size == 2) then
      throw <| IO.userError "ARTIFACT_HEADER_SELECTION"
    index := index.insert name.toName selections.size
    selections := selections.push ⟨name, oleans.map System.FilePath.mk, ir.map System.FilePath.mk⟩
  let roots ← checked (query.getObjValAs? (Array String) "roots")
  let mut todo : Array Nat := #[]
  let mut scheduled : Std.HashSet Nat := {}
  for name in roots do
    let some position := index.find? name.toName |
      throw <| IO.userError ("ARTIFACT_HEADER_ROOT_MISSING:" ++ name)
    unless scheduled.contains position do
      scheduled := scheduled.insert position
      todo := todo.push position
  if todo.isEmpty then throw <| IO.userError "ARTIFACT_HEADER_EMPTY_ROOTS"
  let used ← IO.mkRef 0
  let mut visited := 0
  emit used (Json.mkObj [("record", toJson "header"),
    ("schema", toJson "LEAN_ARTIFACT_HEADER_OBSERVATION_V1"),
    ("query_sha256", toJson "__QUERY_SHA256__"),
    ("roots", toJson roots), ("max_modules", toJson maxModules),
    ("max_output_bytes", toJson maxOutputBytes)])
  while !todo.isEmpty do
    let position := todo.back!
    todo := todo.pop
    let some selected := selections[position]? |
      throw <| IO.userError "ARTIFACT_HEADER_SELECTION_INDEX"
    for (group, paths) in #[("olean", selected.oleanParts), ("ir", selected.irParts)] do
      unless paths.isEmpty do
        let (regions, next, missing) ←
          describeGroup used index selected.requestedModule group paths
        -- Dependent private/server regions are released before earlier parts.
        for region in regions.reverse do region.free
        if missing then throw <| IO.userError "ARTIFACT_HEADER_UNMAPPED_IMPORT"
        for dependency in next do
          unless scheduled.contains dependency do
            scheduled := scheduled.insert dependency
            todo := todo.push dependency
    visited := visited + 1
  emit used (Json.mkObj [("record", toJson "footer"),
    ("visited_modules", toJson visited), ("input_graph_closed", toJson true),
    ("mathematical_acceptance", toJson false)])

end FPG.ArtifactHeaders

-- Main substitutes this data literal using the fixed versioned renderer.
-- This untouched draft intentionally fails query parsing; it is not evidence.
#eval do
  let query ← FPG.ArtifactHeaders.checked
    (Lean.Json.parse "__MAIN_FROZEN_QUERY_JSON__")
  FPG.ArtifactHeaders.inspect query
'''


def _compact_part(row, query):
    """Decode only observations whose indexes the fixed V2 reader checked."""
    need(set(row) == {"record", "data"} and row["record"] == "part"
         and type(row["data"]) is list and len(row["data"]) == 7, "COMPACT_PART_FIELDS")
    module, group, part, size, mapped, mode, encoded = row["data"]
    modules = query["modules"]
    need(type(module) is int and 0 <= module < len(modules)
         and type(group) is int and group in (0, 1), "COMPACT_MODULE_GROUP_INDEX")
    selected, label = modules[module], ("olean", "ir")[group]
    paths = selected[label + "_parts"]
    need(type(part) is int and 0 <= part < len(paths), "COMPACT_PART_INDEX")
    need(type(encoded) is list and len(encoded) <= MAX_MODULES, "IMPORT_LIST_BOUND")
    imports = []
    for item in encoded:
        need(type(item) is list and len(item) == 2 and type(item[0]) is int
             and 0 <= item[0] < len(modules) and type(item[1]) is int
             and 0 <= item[1] < 8, "COMPACT_IMPORT_INDEX_FLAGS")
        imports.append({"module": modules[item[0]]["module"], "import_all": bool(item[1] & 1),
                        "exported": bool(item[1] & 2), "meta": bool(item[1] & 4)})
    return {"record": "part", "requested_module": selected["module"], "group": label,
            "loaded_path": paths[part], "mapped_bytes": size, "is_memory_mapped": mapped,
            "is_module": mode, "imports": imports}


def _render_compact_source(query, query_file):
    _absolute(query_file)
    source = _READER_TEMPLATE
    start = source.index("@[noinline] def describeGroup")
    end = source.index("unsafe def inspect", start)
    replacements = [
        (source[start:end], _COMPACT_DESCRIBE),
        ("FPG_ARTIFACT_HEADER_V1 ", PREFIX_V2),
        (QUERY_SCHEMA, QUERY_SCHEMA_V2), (WIRE_SCHEMA, WIRE_SCHEMA_V2),
        ("def maxOutputBytes : Nat := 32 * 1024 * 1024", "def maxOutputBytes : Nat := 16 * 1024 * 1024"),
        ('  let roots ← checked (query.getObjValAs? (Array String) "roots")',
         '  let labels := selections.map (·.requestedModule)\n  let roots ← checked (query.getObjValAs? (Array String) "roots")'),
        ("describeGroup used index selected.requestedModule group paths",
         "describeGroup used index labels position selected.requestedModule group paths"),
        (source[source.index("#eval do"):], _COMPACT_FOOTER),
    ]
    for old, new in replacements:
        need(source.count(old) == 1, "COMPACT_TEMPLATE_ANCHOR")
        source = source.replace(old, new, 1)
    source = source.replace("__QUERY_SHA256__", digest(query))
    source = source.replace('"__QUERY_FILE__"', json.dumps(query_file, ensure_ascii=False))
    source = source.replace("__QUERY_BYTES__", str(len(canonical(query))))
    need(len(source.encode("utf-8")) <= MAX_READER_BYTES, "RENDERED_READER_BYTE_LIMIT")
    return source


_COMPACT_DESCRIBE = r"""@[noinline] def describeGroup (used : IO.Ref Nat) (index : NameMap Nat)
    (labels : Array String) (position : Nat) (label group : String) (paths : Array System.FilePath) :
    IO (Array CompactedRegion × Array Nat × Bool) := do
  if labels[position]? != some label then throw <| IO.userError "ARTIFACT_HEADER_LABEL_INDEX"
  let loaded ← readModuleDataParts paths
  let mut next : Array Nat := #[]
  let mut missing := false
  for (data, region) in loaded do
    let mut partIndex : Option Nat := none
    for i in [:paths.size] do
      if paths[i]!.toString == region.filePath.toString then partIndex := some i
    let some observedPartIndex := partIndex |
      throw <| IO.userError "ARTIFACT_HEADER_OBSERVED_PATH"
    let mut imports : Array Json := #[]
    for item in data.imports do
      match index.find? item.module with
      | some dependency =>
          if labels[dependency]? != some item.module.toString then
            throw <| IO.userError "ARTIFACT_HEADER_IMPORT_INDEX"
          let flags : Nat := (if item.importAll then 1 else 0) +
            (if item.isExported then 2 else 0) + (if item.isMeta then 4 else 0)
          imports := imports.push (toJson (#[dependency, flags] : Array Nat))
          next := next.push dependency
      | none =>
          missing := true
          emit used (Json.mkObj [("record", toJson "missing"),
            ("requested_module", toJson label), ("import", toJson item.module.toString)])
    emit used (Json.mkObj [("record", toJson "part"), ("data", Json.arr #[
      toJson position, toJson (if group == "olean" then (0 : Nat) else 1), toJson observedPartIndex,
      toJson region.size.toNat, toJson region.isMemoryMapped, toJson data.isModule, Json.arr imports])])
  return (loaded.map (·.2), next, missing)

"""

_COMPACT_FOOTER = r"""#eval do
  let raw ← IO.FS.readBinFile "__QUERY_FILE__"
  if raw.size != __QUERY_BYTES__ || raw[raw.size - 1]! != 10 then
    throw <| IO.userError "ARTIFACT_HEADER_QUERY_FILE_SIZE_OR_LF"
  let some payload := String.fromUTF8? (raw.extract 0 (raw.size - 1)) |
    throw <| IO.userError "ARTIFACT_HEADER_QUERY_FILE_UTF8"
  let query ← FPG.ArtifactHeaders.checked (Lean.Json.parse payload)
  FPG.ArtifactHeaders.inspect query
"""
