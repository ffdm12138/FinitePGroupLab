"""Finite kernel-ancestor evidence, distinct from source/artifact lineage.

This reader never launches Lean, mutates coordinator state, or upgrades a
discovery/import into a fresh replay. Main owns immutable input snapshots,
measured LEAN_FILE execution and issuance. Subsequent reuse rechecks the current
mathematical inputs while retaining the original controller provenance.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
from typing import Any
import build_input_manifest as inputs
import owned_native_evidence as native_evidence
import ancestor_query_contract as query_contract

# Original public query/error names remain exact aliases for existing consumers.
import legacy_native_evidence as legacy_evidence

AncestorKernelError = query_contract.AncestorKernelError
CHUNK_CHARACTERS = query_contract.CHUNK_CHARACTERS
CHUNK_ENCODING_SCHEMA = query_contract.CHUNK_ENCODING_SCHEMA
COMPACT_DECLARATION_FIELDS = query_contract.COMPACT_DECLARATION_FIELDS
COMPACT_ENCODING_SCHEMA = query_contract.COMPACT_ENCODING_SCHEMA
COMPACT_PREFIX = query_contract.COMPACT_PREFIX
LIMIT_KEYS = query_contract.LIMIT_KEYS
QUERY_SCHEMA = query_contract.QUERY_SCHEMA
QUERY_SCHEMA_V2 = query_contract.QUERY_SCHEMA_V2
QUERY_SCHEMA_V3 = query_contract.QUERY_SCHEMA_V3
_DECLARATION = query_contract._DECLARATION
_MODULE = query_contract._MODULE
_SHA = query_contract._SHA
canonical = query_contract.canonical
digest = query_contract.digest
exact = query_contract.exact
limits_checked = query_contract.limits_checked
names = query_contract.names
need = query_contract.need
query_checked = query_contract.query_checked
query_with_chunked_encoding = query_contract.query_with_chunked_encoding
query_with_compact_wire = query_contract.query_with_compact_wire
render_target = query_contract.render_target
strict_json = query_contract.strict_json
template_path = query_contract.template_path

WIRE_SCHEMA = "BOUNDED_ANCESTOR_KERNEL_WIRE_V1"
EVIDENCE_SCHEMA = "BOUNDED_ANCESTOR_KERNEL_EVIDENCE_V1"
VALIDATED_SCHEMA = "BOUNDED_ANCESTOR_KERNEL_VALIDATED_V1"
SNAPSHOT_SCHEMA = "BOUNDED_ANCESTOR_KERNEL_INPUTS_V1"
SNAPSHOT_SCHEMA_V2 = "BOUNDED_ANCESTOR_KERNEL_INPUTS_V2"
PREFIX = "FPG_ANCESTOR_V1 "
SCOPE = "EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE"
BACKEND = "PINNED_LEAN_KERNEL_EMPTY_TRUST0_REPLAY_AND_ORIGINAL_CHECK"
CYCLE_POLICY = "PINNED_KERNEL_VALIDATED_MUTUAL_INDUCTIVE_BLOCKS_ONLY"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
KINDS = {"axiom", "definition", "theorem", "opaque", "inductive",
         "constructor", "recursor", "quotient"}
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")
IMPLEMENTATION_PATHS = ("tools/coordinator/ancestor_kernel.py",
                        "tools/coordinator/bounded_ancestor_kernel.lean",
                        "tools/coordinator/bounded_ancestor_kernel_compact.lean")
CONTROLLER_PATHS = {
    "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
    "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/build_resources.py", "config/coordinator.toml",
}
# Public declaration subset only; target/artifact modules retain ASCII grammar.
_MAIN_PATH = re.compile(r"work/session/[^/]+/main/.+\Z")


def _decode_compact_declaration(row: dict) -> dict:
    exact(row, {"record", "values"}, "COMPACT_DECLARATION_FIELDS")
    values = row["values"]
    need(type(values) is list and len(values) == len(COMPACT_DECLARATION_FIELDS),
         "COMPACT_DECLARATION_ARITY")
    return {"record": "declaration", **dict(zip(COMPACT_DECLARATION_FIELDS, values))}


def query_from_setup(root: Path, setup_path: str, *, requested_roots: list[str],
                     limits: dict, target_module: str) -> dict:
    """Read the existing explicit Lake map; never discover an alternate import."""
    root = Path(root).resolve()
    setup = strict_json((root / setup_path).read_bytes())
    need(setup.get("name") == target_module and type(setup.get("importArts")) is dict,
         "SETUP_TARGET")
    parts = {}
    for module, groups in setup["importArts"].items():
        need(type(groups) is list and 1 <= len(groups) <= 2 and type(groups[0]) is list,
             "SETUP_GROUPS")
        if groups[0]:
            parts[module] = [str(Path(p).resolve()) for p in groups[0]]
    own = root / ".lake/build/lib/lean" / (target_module.replace(".", "/") + ".olean")
    group = [own]
    server, private = Path(str(own) + ".server"), Path(str(own) + ".private")
    if server.is_file():
        group.append(server)
    if private.is_file():
        need(server.is_file(), "PRIVATE_WITHOUT_SERVER")
        group.append(private)
    need(all(p.is_file() for p in group), "TARGET_ARTIFACT_MISSING")
    parts[target_module] = [str(p.resolve()) for p in group]
    # Lake setup omits the compiler's implicit sysroot search path. Enumerate
    # that one pinned directory explicitly; the native importer keeps its
    # search path empty and cannot fall back to a different installation.
    core_root = _toolchain_dir(root) / "lib/lean"
    need(core_root.is_dir() and not core_root.is_symlink(), "PINNED_CORE_ARTIFACT_DIRECTORY")
    for olean in core_root.rglob("*.olean"):
        need(olean.resolve().is_relative_to(core_root.resolve()) and not olean.is_symlink(),
             "PINNED_CORE_ARTIFACT_ESCAPE")
        module = ".".join(olean.relative_to(core_root).with_suffix("").parts)
        core_parts = [olean]
        server, private = Path(str(olean) + ".server"), Path(str(olean) + ".private")
        if private.is_file():
            need(server.is_file(), "CORE_PRIVATE_WITHOUT_SERVER")
            core_parts.extend([server, private])
        # In non-server mode, .server alone is not read by ImportArtifacts.
        paths = [str(p.resolve()) for p in core_parts]
        need(module not in parts or parts[module] == paths, "CORE_PACKAGE_MODULE_COLLISION")
        parts[module] = paths
        need(len(parts) <= limits["max_import_modules"], "ARTIFACT_MAP_BUDGET")
    query = {"schema": QUERY_SCHEMA, "mode": "DISCOVER",
             "requested_roots": sorted(set(requested_roots)), "target_modules": [target_module],
             "limits": limits_checked(limits),
             "import_artifacts": [{"module": m, "olean_parts": parts[m]} for m in sorted(parts)],
             "expected_closure_sha256": None, "before_snapshot_sha256": None}
    return query_checked(query)


def _name_components(value: Any) -> None:
    need(type(value) is list and value and all(
        (type(p) is str and bool(p)) or (type(p) is int and p >= 0)
        for p in value), "NAME_COMPONENTS")


def _indices(value: Any, count: int, reason: str, *, ordered=True) -> list[int]:
    need(type(value) is list and all(type(i) is int and 0 <= i < count for i in value),
         reason)
    need(len(value) == len(set(value)), reason + ":DUPLICATE")
    if ordered:
        need(value == sorted(value), reason + ":ORDER")
    return value


def _acyclic_expression_edges(rows: list[dict]) -> None:
    # Kernel structural recursion is represented in structural edges. Ordinary
    # type/body dependencies of theorem/definition/opaque constants must not
    # justify one another cyclically. Primitive blocks still require replay.
    graph = {r["id"]: set(r["type"]) | set(r["body"]) for r in rows}
    state = {}
    for start in graph:
        if state.get(start) == 2:
            continue
        todo = [(start, False)]
        while todo:
            node, finish = todo.pop()
            if finish:
                state[node] = 2
                continue
            if state.get(node) == 2:
                continue
            need(state.get(node) != 1, "CYCLIC_TYPE_OR_BODY_JUSTIFICATION")
            state[node] = 1
            todo.append((node, True))
            for parent in sorted(graph[node], reverse=True):
                need(state.get(parent) != 1, "CYCLIC_TYPE_OR_BODY_JUSTIFICATION")
                if state.get(parent) != 2:
                    todo.append((parent, False))


def _validate_structures(rows: list[dict]) -> None:
    for row in rows:
        k, i = row["kind"], row["id"]
        mutual, ctors, recs = row["mutual"], row["constructors"], row["rule_constructors"]
        support = set(row["structural"])
        need(set(mutual) | set(ctors) | set(recs) <= support, "MISSING_STRUCTURAL_EDGE")
        if k == "inductive":
            need(i in mutual and row["inductive"] is None and not recs,
                 "INDUCTIVE_GROUP")
            for peer in mutual:
                need(rows[peer]["kind"] == "inductive" and rows[peer]["mutual"] == mutual,
                     "MUTUAL_INDUCTIVE_GROUP_MISMATCH")
            for ctor in ctors:
                need(rows[ctor]["kind"] == "constructor" and rows[ctor]["inductive"] == i,
                     "INDUCTIVE_CONSTRUCTOR_MISMATCH")
        elif k == "constructor":
            owner = row["inductive"]
            need(type(owner) is int and 0 <= owner < len(rows)
                 and owner in support and rows[owner]["kind"] == "inductive"
                 and i in rows[owner]["constructors"], "CONSTRUCTOR_OWNER")
            need(not mutual and not ctors and not recs, "CONSTRUCTOR_STRUCTURE")
        elif k == "recursor":
            need(mutual and all(rows[j]["kind"] == "inductive" for j in mutual)
                 and all(rows[j]["kind"] == "constructor" for j in recs)
                 and all(rows[j]["inductive"] in mutual for j in recs)
                 and not ctors and row["inductive"] is None, "RECURSOR_STRUCTURE")
        elif k in {"definition", "theorem", "opaque"}:
            need(not ctors and not recs and row["inductive"] is None, "VALUE_STRUCTURE")
            # The kernel, not this graph test, decides whether any mutual block
            # is valid. Group metadata cannot serve as a proof-cycle waiver.
        else:
            need(not mutual and not ctors and not recs and row["inductive"] is None,
                 "PRIMITIVE_STRUCTURE")
        if k == "quotient":
            needed = {"Eq", "Quot", "Quot.mk", "Quot.lift", "Quot.ind"}
            need(needed <= {rows[j]["name"] for j in support}, "QUOTIENT_SUPPORT")


def graph_payload(parsed: dict) -> dict:
    declarations = {}
    for name, row in parsed["declarations"].items():
        declarations[name] = {k: v for k, v in row.items()
                              if k not in {"type_checked", "body_checked", "structural_checked"}}
    return {"requested_roots": parsed["requested_roots"], "declarations": declarations,
            "modules": parsed["modules"]}


def _checked_imported_modules(module_rows, query):
    modules, all_region_paths = {}, set()
    query_arts = {r["module"]: r["olean_parts"] for r in query["import_artifacts"]}
    for i, row in enumerate(module_rows):
        exact(row, {"record", "id", "module", "artifacts", "imports"}, "MODULE_FIELDS")
        need(type(row["id"]) is int and row["id"] == i and row["module"] not in modules,
             "MODULE_ID")
        name = row["module"]
        need(name in query_arts and type(row["artifacts"]) is list, "MODULE_QUERY")
        expected_paths = [p.replace("\\", "/").casefold() for p in query_arts[name]]
        paths = []
        for part in row["artifacts"]:
            exact(part, {"path", "mapped_bytes", "is_memory_mapped"}, "REGION_FIELDS")
            need(type(part["path"]) is str and type(part["mapped_bytes"]) is int
                 and part["mapped_bytes"] > 0 and type(part["is_memory_mapped"]) is bool,
                 "ACTUAL_REGION")
            key = part["path"].replace("\\", "/").casefold()
            need(key not in all_region_paths, "DUPLICATE_MAPPED_REGION")
            all_region_paths.add(key)
            paths.append(key)
        need(paths == expected_paths, "ACTUAL_REGION_QUERY_BINDING")
        need(type(row["imports"]) is list, "MODULE_IMPORTS")
        imports_seen = set()
        for imp in row["imports"]:
            exact(imp, {"module", "import_all", "exported", "meta"}, "IMPORT_FIELDS")
            need(type(imp["module"]) is str and _MODULE.fullmatch(imp["module"])
                 and all(type(imp[k]) is bool for k in ("import_all", "exported", "meta")),
                 "IMPORT_RECORD")
            key = canonical(imp)
            need(key not in imports_seen, "DUPLICATE_IMPORT_RECORD")
            imports_seen.add(key)
        modules[name] = {k: row[k] for k in ("artifacts", "imports")}
    return modules


def parse_output(raw: bytes | str, *, query: dict, require_replay=True) -> dict:
    query_checked(query)
    raw = raw.encode("utf-8") if isinstance(raw, str) else raw
    lim = query["limits"]
    need(len(raw) <= lim["max_batch_bytes"], "BATCH_BYTE_BUDGET")
    lines = raw.decode("utf-8", errors="strict").splitlines()
    compact = query["schema"] == QUERY_SCHEMA_V3
    prefix = COMPACT_PREFIX if compact else PREFIX
    need(lines and all(line.startswith(prefix) for line in lines), "NON_WIRE_OUTPUT")
    records = []
    for line in lines:
        need(len(line.encode("utf-8")) + 1 <= lim["max_record_bytes"], "RECORD_BYTE_BUDGET")
        row = strict_json(line[len(prefix):])
        need(type(row) is dict and type(row.get("record")) is str, "WIRE_RECORD")
        need(row["record"] != "failure", "NATIVE_INCOMPLETE_OR_REJECTED")
        if compact and row["record"] == "declaration":
            row = _decode_compact_declaration(row)
        records.append(row)
    header = records.pop(0)
    need(canonical(header) == canonical({"record": "header", "schema": WIRE_SCHEMA,
                    "query_sha256": digest(query), "mode": query["mode"],
                    "requested_roots": query["requested_roots"], "limits": lim,
                    "trust_level": 0, "scope": SCOPE, "proof_expression_serialized": False}),
         "HEADER_QUERY_BINDING")
    need(records and records[-1].get("record") == "footer", "INCOMPLETE_FOOTER")
    footer = records.pop()
    phase_count = 4 if query["mode"] == "REPLAY" else 2
    need(len(records) >= phase_count, "INCOMPLETE_PHASES")
    phases, records = records[:phase_count], records[phase_count:]
    expected_phases = ["IMPORT_FINISHED", "CLOSURE_FINISHED"]
    if query["mode"] == "REPLAY":
        expected_phases += ["EMPTY_KERNEL_REPLAY_STARTED", "EMPTY_KERNEL_REPLAY_FINISHED"]
    need([r.get("phase") for r in phases] == expected_phases
         and all(r.get("record") == "phase" for r in phases), "PHASE_ORDER")
    exact(phases[0], {"record", "phase", "imported_module_count", "mapped_region_count"},
          "IMPORT_PHASE_FIELDS")
    exact(phases[1], {"record", "phase", "declaration_count", "edge_count",
                     "expression_nodes", "required_module_count"}, "CLOSURE_PHASE_FIELDS")
    for phase in phases[2:]:
        exact(phase, {"record", "phase"}, "REPLAY_PHASE_FIELDS")
    need(type(phases[0]["imported_module_count"]) is int and
         0 < phases[0]["imported_module_count"] <= lim["max_import_modules"]
         and type(phases[0]["mapped_region_count"]) is int and
         0 < phases[0]["mapped_region_count"] <= lim["max_regions"], "IMPORT_BUDGET")
    module_rows, rows = [], []
    for row in records:
        if row.get("record") == "module":
            need(not rows, "MODULE_AFTER_DECLARATION")
            module_rows.append(row)
        elif row.get("record") == "declaration":
            rows.append(row)
        else:
            raise AncestorKernelError("UNEXPECTED_RECORD")
    count, mc = len(rows), len(module_rows)
    need(0 < count <= lim["max_declarations"] and 0 < mc <= lim["max_import_modules"],
         "POPULATION_BUDGET")
    modules = _checked_imported_modules(module_rows, query)
    row_keys = {"record", "id", "name", "name_components", "module", "kind", "type", "body",
                "structural", "mutual", "constructors", "inductive", "rule_constructors",
                "has_body", "scan_nodes", "type_checked", "body_checked", "structural_checked"}
    all_names, component_keys = set(), set()
    edge_count = expr_count = 0
    replay = query["mode"] == "REPLAY"
    for i, row in enumerate(rows):
        exact(row, row_keys, "DECLARATION_FIELDS")
        need(type(row["id"]) is int and row["id"] == i
             and type(row["name"]) is str and row["name"] and row["name"] not in all_names,
             "DECLARATION_IDENTITY")
        _name_components(row["name_components"])
        ckey = canonical(row["name_components"])
        need(ckey not in component_keys, "DUPLICATE_NAME_COMPONENTS")
        component_keys.add(ckey)
        all_names.add(row["name"])
        need(type(row["module"]) is int and 0 <= row["module"] < mc
             and row["kind"] in KINDS, "DECLARATION_MODULE_KIND")
        for field in ("type", "body", "structural", "mutual", "constructors", "rule_constructors"):
            _indices(row[field], count, "EDGE:" + field,
                     ordered=field in {"type", "body", "structural"})
        need(row["inductive"] is None or (type(row["inductive"]) is int and
                                         0 <= row["inductive"] < count), "INDUCTIVE_INDEX")
        has_body = row["kind"] in {"definition", "theorem", "opaque"}
        need(row["has_body"] is has_body and (has_body or row["body"] == []), "BODY_PRESENCE")
        need(row["type_checked"] is replay and row["structural_checked"] is replay
             and row["body_checked"] is (replay if has_body else None), "KERNEL_CHECK_STATUS")
        need(type(row["scan_nodes"]) is int and row["scan_nodes"] >= (2 if has_body else 1),
             "SCAN_NODES")
        if row["kind"] == "axiom":
            need(row["name"] in STANDARD_AXIOMS, "NONSTANDARD_AXIOM")
        edge_count += sum(len(row[f]) for f in ("type", "body", "structural"))
        expr_count += row["scan_nodes"]
    need(edge_count <= lim["max_edges"] and expr_count <= lim["max_total_expression_nodes"],
         "CLOSURE_BUDGET")
    ids_by_name = {r["name"]: r["id"] for r in rows}
    need(set(query["requested_roots"]) <= set(ids_by_name), "MISSING_REQUESTED_ROOT")
    root_ids = [ids_by_name[n] for n in query["requested_roots"]]
    for n in query["requested_roots"]:
        need(rows[ids_by_name[n]]["name_components"] == n.split("."), "ROOT_COMPONENT_IDENTITY")
    reached, todo = set(), list(root_ids)
    while todo:
        i = todo.pop()
        if i in reached:
            continue
        reached.add(i)
        todo.extend(rows[i]["type"] + rows[i]["body"] + rows[i]["structural"])
    need(reached == set(range(count)), "UNRELATED_OR_UNREACHABLE_DECLARATION")
    need({r["module"] for r in rows} == set(range(mc)), "UNUSED_MODULE_RECORD")
    _validate_structures(rows)
    _acyclic_expression_edges(rows)
    need(canonical(phases[1]) == canonical({"record": "phase", "phase": "CLOSURE_FINISHED",
                      "declaration_count": count, "edge_count": edge_count,
                      "expression_nodes": expr_count, "required_module_count": mc}),
         "CLOSURE_COUNTS")
    need(canonical(footer) == canonical({"record": "footer", "schema": WIRE_SCHEMA, "complete": True,
                    "fresh_kernel_replay": replay, "declaration_count": count,
                    "module_count": mc, "edge_count": edge_count,
                    "expression_nodes": expr_count, "required_roots": root_ids,
                    "imported_extras_paid": False, "replay_backend": BACKEND,
                    "structural_cycle_policy": CYCLE_POLICY}), "COMPLETE_FOOTER")
    if require_replay:
        need(replay, "DISCOVERY_IS_NOT_REPLAY")
    declarations = {}
    for row in rows:
        def edge(field):
            return [rows[i]["name"] for i in row[field]]
        declarations[row["name"]] = {
            "declaring_module": module_rows[row["module"]]["module"], "kind": row["kind"],
            "name_components": row["name_components"], "type_dependencies": edge("type"),
            "body_dependencies": edge("body"), "structural_dependencies": edge("structural"),
            "mutual_group": edge("mutual"), "constructors": edge("constructors"),
            "inductive": None if row["inductive"] is None else rows[row["inductive"]]["name"],
            "rule_constructors": edge("rule_constructors"),
            "body_status": "PRESENT" if row["has_body"] else "NO_BODY",
            "scan_nodes": row["scan_nodes"], "type_checked": row["type_checked"],
            "body_checked": row["body_checked"], "structural_checked": row["structural_checked"],
        }
    parsed = {"schema": "BOUNDED_ANCESTOR_KERNEL_OBSERVED_V1",
              "requested_roots": query["requested_roots"], "declarations": declarations,
              "modules": modules, "fresh_kernel_replay": replay,
              "complete_required_ancestor_acceptance": False, "scope": SCOPE,
              "imported_extras_paid": False, "counts": {"declarations": count, "modules": mc,
                 "edges": edge_count, "expression_nodes": expr_count},
              "imported_module_count": phases[0]["imported_module_count"],
              "mapped_region_count": phases[0]["mapped_region_count"]}
    parsed["closure_sha256"] = digest(graph_payload(parsed))
    if replay:
        need(parsed["closure_sha256"] == query["expected_closure_sha256"],
             "DISCOVERY_REPLAY_CLOSURE_CHANGED")
    return parsed


def file_ref(root: Path, path: Path, *, external=False) -> dict:
    root, path = Path(root).resolve(), Path(path)
    path = path if path.is_absolute() else root / path
    resolved = path.resolve()
    need(path == resolved and path.is_file() and not path.is_symlink(), "FILE_PATH")
    need(external or path.is_relative_to(root), "FILE_OUTSIDE_ROOT")
    before = path.stat()
    h, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
            size += len(block)
    after = path.stat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(identity(before) == identity(after) and size == after.st_size, "FILE_CHANGED_DURING_READ")
    return {"path": path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path),
            "sha256": h.hexdigest(), "bytes": size}


def ref_checked(ref: Any) -> dict:
    exact(ref, {"path", "sha256", "bytes"}, "REFERENCE_FIELDS")
    need(type(ref["path"]) is str and bool(ref["path"])
         and type(ref["sha256"]) is str and _SHA.fullmatch(ref["sha256"])
         and type(ref["bytes"]) is int and ref["bytes"] >= 0, "REFERENCE_SHAPE")
    return ref


def read_ref(root: Path, ref: dict, *, main=False, cap=32 << 20, external=False) -> bytes:
    ref_checked(ref)
    need(ref["bytes"] <= cap, "REFERENCE_SIZE")
    if main:
        need(bool(_MAIN_PATH.fullmatch(ref["path"])), "MAIN_PROTECTED_REFERENCE_REQUIRED")
    path = Path(ref["path"])
    if not path.is_absolute():
        path = Path(root).resolve() / path
    need(file_ref(root, path, external=external) == ref, "REFERENCE_CURRENT_BYTES")
    raw = path.read_bytes()
    need(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
         "REFERENCE_READ_RACE")
    return raw


def _toolchain_dir(root: Path) -> Path:
    pinned = (root / "lean-toolchain").read_text(encoding="utf-8-sig").strip()
    need(re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", pinned) is not None,
         "PINNED_TOOLCHAIN")
    return (Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan")) / "toolchains" /
            pinned.replace("/", "--").replace(":", "---")).resolve()


def _module_source(root: Path, toolchain: Path, module: str, artifact: str) -> Path:
    path = Path(artifact).resolve()
    tail = Path(*module.split(".")).with_suffix(".lean")
    build_tail = Path(".lake/build/lib/lean")
    if path.is_relative_to(root):
        rel = path.relative_to(root).as_posix()
        marker = "/.lake/build/lib/lean/"
        if rel.startswith(".lake/build/lib/lean/"):
            base = root
        else:
            need(rel.startswith(".lake/packages/") and marker in rel,
                 "MODULE_ARTIFACT_LOCATION")
            base = root / rel.split(marker, 1)[0]
        expected = base / build_tail / Path(*module.split(".")).with_suffix(".olean")
        need(path == expected.resolve(), "MODULE_ARTIFACT_NAME_PATH")
        return (base / tail).resolve()
    need(path == (toolchain / "lib/lean" / Path(*module.split(".")).with_suffix(".olean")).resolve(),
         "EXTERNAL_ARTIFACT_OUTSIDE_PINNED_TOOLCHAIN")
    return (toolchain / "src/lean" / tail).resolve()


def _git(root: Path, args: list[str]) -> bytes:
    process = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                             timeout=30, check=False, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
    need(process.returncode == 0, "READ_ONLY_GIT_FAILED")
    return process.stdout


def observe_dependencies(root: Path, module_sources: dict[str, dict]) -> dict:
    """Bind selected package HEADs plus full observed dirty bytes.

    Applicability is mechanical: exact required source files and package build,
    lock/toolchain configuration. Unrelated docs/bench files remain observations.
    This is not a historical source-to-artifact certificate.
    """
    root = Path(root).resolve()
    lock = strict_json((root / "lake-manifest.json").read_bytes())
    packages = {p["name"]: p for p in lock["packages"]}
    selected_sources = {r["path"] for r in module_sources.values()}
    selected_packages = sorted({p.split("/")[2] for p in selected_sources
                                if p.startswith(".lake/packages/")})
    out = {}
    for name in selected_packages:
        need(name in packages, "PACKAGE_NOT_LOCKED")
        directory = root / ".lake/packages" / name
        head = _git(directory, ["rev-parse", "HEAD"]).decode("ascii").strip()
        need(head == packages[name]["rev"], "PACKAGE_HEAD_LOCK_MISMATCH:" + name)
        changed = _git(directory, ["diff", "--name-only", "-z", "HEAD"]).split(b"\0")
        untracked = _git(directory, ["ls-files", "--others", "--exclude-standard", "-z"]).split(b"\0")
        relative = sorted({p.decode("utf-8") for p in changed + untracked if p})
        observed, applicable = [], []
        config_names = {"lakefile.lean", "lakefile.toml", "lake-manifest.json", "lean-toolchain"}
        for part in relative:
            path = directory / part
            rel = path.relative_to(root).as_posix()
            need(not path.is_symlink() and path.resolve().is_relative_to(directory.resolve()),
                 "DIRTY_PATH_ESCAPE")
            row = {"path": rel, "state": "PRESENT", "reference": file_ref(root, path)} if path.is_file() else {
                "path": rel, "state": "DELETED", "reference": None}
            observed.append(row)
            if rel in selected_sources or part in config_names:
                applicable.append(row)
        out[name] = {"head": head, "locked_revision": packages[name]["rev"],
                     "lock_entry_sha256": digest(packages[name]), "observed_dirty": observed,
                     "applicable_dirty": applicable}
    return out


def snapshot_relevant_payload(snapshot: dict) -> dict:
    return {k: snapshot[k] for k in ("closure_sha256", "artifacts_by_module", "module_sources",
                                     "root_inputs", "toolchain_artifacts", "implementation")} | {
        "packages": {p: {k: v for k, v in row.items() if k != "observed_dirty"}
                     for p, row in snapshot["packages"].items()}}


def capture_inputs(root: Path, observation: dict, *, schema=SNAPSHOT_SCHEMA) -> dict:
    """Read-only input capture for Main before/after the measured replay.

    The caller writes the returned immutable document under Main's protected
    evidence directory. This function does not certify, launch, or write.
    """
    need(schema in {SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V2}, "SNAPSHOT_SCHEMA")
    root = Path(root).resolve()
    toolchain = _toolchain_dir(root)
    artifacts, sources = {}, {}
    for module, row in sorted(observation["modules"].items()):
        paths = [Path(p["path"]).resolve() for p in row["artifacts"]]
        source = _module_source(root, toolchain, module, str(paths[0]))
        artifacts[module] = [file_ref(root, p, external=True) for p in paths]
        sources[module] = file_ref(root, source, external=True)
    binaries = sorted(p for p in (toolchain / "bin").iterdir()
                      if p.is_file() and p.suffix.lower() in {".exe", ".dll"})
    if os.name != "nt":
        binaries = [toolchain / "bin" / p for p in ("lean", "lake", "leanchecker")]
    need(binaries and any(p.stem == "lean" for p in binaries)
         and any(p.stem == "lake" for p in binaries), "TOOLCHAIN_BINARIES")
    for command in ("lake", "lean", "leanchecker"):
        resolved = shutil.which(command)
        need(type(resolved) is str and bool(resolved), "CURRENT_TOOL_RESOLVER:" + command)
        path = Path(resolved).resolve()
        if path not in binaries:
            binaries.append(path)
    support = [toolchain / "src/lean" / p for p in
               ("Lean/Replay.lean", "Lean/Setup.lean", "Lean/Util/FoldConsts.lean")]
    value = {"schema": schema, "captured_at": datetime.now(timezone.utc).isoformat(),
             "closure_sha256": observation["closure_sha256"],
             "artifacts_by_module": artifacts, "module_sources": sources,
             "root_inputs": [file_ref(root, root / p) for p in ROOT_INPUTS],
             "toolchain_artifacts": [file_ref(root, p, external=True) for p in binaries + support],
             "implementation": [file_ref(root, root / p) for p in
                 (IMPLEMENTATION_PATHS if schema == SNAPSHOT_SCHEMA else IMPLEMENTATION_PATHS[1:])],
             "packages": observe_dependencies(root, sources)}
    value["relevant_sha256"] = digest(snapshot_relevant_payload(value))
    return value


def _snapshot_checked(value: dict, observation: dict) -> None:
    exact(value, {"schema", "captured_at", "closure_sha256", "artifacts_by_module", "module_sources",
                  "root_inputs", "toolchain_artifacts", "implementation", "packages",
                  "relevant_sha256"}, "SNAPSHOT_FIELDS")
    need(value["schema"] in {SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V2} and value["closure_sha256"] == observation["closure_sha256"],
         "SNAPSHOT_CLOSURE")
    need(set(value["artifacts_by_module"]) == set(observation["modules"])
         and set(value["module_sources"]) == set(observation["modules"]), "SNAPSHOT_MODULES")
    need(value["relevant_sha256"] == digest(snapshot_relevant_payload(value)), "SNAPSHOT_DIGEST")
    need([r["path"] for r in value["root_inputs"]] == list(ROOT_INPUTS)
         and [r["path"] for r in value["implementation"]] == list(IMPLEMENTATION_PATHS if value["schema"] == SNAPSHOT_SCHEMA else IMPLEMENTATION_PATHS[1:]),
         "SNAPSHOT_REQUIRED_INPUTS")
    for module, refs in value["artifacts_by_module"].items():
        need(type(refs) is list and 1 <= len(refs) <= 3, "SNAPSHOT_ARTIFACTS")
        for ref in refs:
            ref_checked(ref)
    for ref in [*value["module_sources"].values(), *value["root_inputs"],
                *value["toolchain_artifacts"], *value["implementation"]]:
        ref_checked(ref)


def validate_input_snapshots(root: Path, observation: dict, before: dict, after: dict,
                             *, metadata: dict | None = None) -> dict:
    _snapshot_checked(before, observation)
    _snapshot_checked(after, observation)
    need(before["schema"] == after["schema"], "SNAPSHOT_VERSION_CHANGED")
    need(snapshot_relevant_payload(before) == snapshot_relevant_payload(after),
         "BEFORE_AFTER_RELEVANT_INPUT_CHANGED")
    # Full observed dirty vectors must also remain stable over the actual run.
    need(before["packages"] == after["packages"], "DIRTY_INPUT_CHANGED_DURING_RUN")
    if metadata is not None:
        def instant(text):
            t = datetime.fromisoformat(text)
            need(t.tzinfo is not None, "NAIVE_INPUT_TIME")
            return t
        need(instant(before["captured_at"]) <= instant(metadata["child_start_observed_before_utc"])
             <= instant(metadata["child_exit_observed_after_utc"]) <= instant(after["captured_at"]),
             "INPUT_SNAPSHOT_NATIVE_TIME_ORDER")
        recorded_lake = str(Path(metadata["subject"]["actual_command"][0]).resolve())
        need(any(str((Path(root) / r["path"]).resolve()) == recorded_lake
                 for r in before["toolchain_artifacts"]), "ACTUAL_LAKE_BINARY_NOT_BOUND")
    current = capture_inputs(root, observation, schema=before["schema"])
    need(snapshot_relevant_payload(current) == snapshot_relevant_payload(before),
         "CURRENT_RELEVANT_INPUT_CHANGED")
    return current


def _recorded_owned_native_build(root, db, row, target):
    """Authenticate original owned execution; full replay/math checks follow below."""
    actual, evidence, event, metadata = native_evidence.read_main_interval(
        root, db, row["build_id"], "B1", "LEAN_FILE")
    need(actual == row and row["validated_target"] == target["path"]
         and row["source_fingerprint"] == target["sha256"], "BUILD_TARGET_BINDING")
    read_ref(root, target)
    need(type(row["tokens"]) is int and row["tokens"] == 0
         and metadata.get("schema") in {"BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"}
         and evidence.get("inputs_current") is False
         and evidence.get("historical_native_interval_verified") is True
         and evidence.get("evidence_scope") == "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
         and evidence.get("mathematical_acceptance") is False
         and evidence.get("resource_quiescence_qualified") is True,
         "ORIGINAL_OWNED_NATIVE_REQUIRED")
    payload = strict_json(event["payload"])
    need(event["agent"] == "main" and event["task_id"] == row["task_id"]
         and event["run_id"] == row["run_id"], "MAIN_BUILD_PASS_OWNER")
    retained = metadata["subject"]["inputs_before"]
    by_path = {ref["path"]: ref for ref in retained}
    need(len(by_path) == len(retained) and set(ROOT_INPUTS) <= set(by_path), "REPLAY_ROOT_INPUTS_MISSING")
    for path in ROOT_INPUTS:
        read_ref(root, by_path[path])
    # Report observed control provenance changes honestly. Full current Lean
    # source/artifact/toolchain closure remains mandatory in validate_result.
    drift = []
    for ref in retained:
        if ref["path"] in {*ROOT_INPUTS, target["path"]}:
            continue
        try:
            current = inputs.root_reference(root, root / ref["path"])
        except (OSError, ValueError):
            current = None
        if current != ref:
            drift.append(ref["path"])
    stdout_ref = file_ref(root, root / ".coord/build_exit" / (row["build_id"] + ".stdout"))
    need(metadata["stdout"] == stdout_ref == evidence["verified_stdout"], "NATIVE_STDOUT_BINDING")
    terminal = {k: evidence[k] for k in ("terminal", "child_returncode", "verified_metadata", "verified_stdout",
        "original_wait", "main_ack", "main_job_closure", "resource_observation", "resource_quiescence_qualified",
        "historical_native_interval_verified", "evidence_scope", "inputs_current", "mathematical_acceptance")}
    terminal.update(controller=evidence["controller_ref"], metadata_path=evidence["verified_metadata"]["path"])
    return {"row": row, "terminal": terminal, "metadata": metadata, "stdout": stdout_ref,
        "build_pass_event": {"event_id": event["event_id"], "payload_sha256": digest(payload), "payload": payload},
        "controller_drift": drift}


def validate_native_build(root: Path, build_id: str, *, target: dict,
                          strict_issuance=False) -> dict:
    """Validate the existing Main terminal protocol; never manufacture receipts."""

    root = Path(root).resolve()
    need(type(build_id) is str and re.fullmatch(r"B-[A-Za-z0-9-]+", build_id), "BUILD_ID")
    db = sqlite3.connect("file:" + (root / ".coord/state.sqlite").as_posix() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        row_obj = db.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
        need(row_obj is not None, "BUILD_NOT_FOUND")
        row = dict(row_obj)
        current = db.execute("SELECT agent FROM events WHERE event_type='BUILD_PASS' AND build_id=? "
                             "ORDER BY event_id DESC LIMIT 1", (build_id,)).fetchone()
        if current is not None and current["agent"] == "main":
            # This is original execution only: the existing exact renderer,
            # replay and current complete math-input checks remain below.
            # Failure never falls back to the old agent='' protocol.
            return _recorded_owned_native_build(root, db, row, target)
        need(row["build_kind"] == "LEAN_FILE" and row["state"] == "DONE"
             and type(row["exit_code"]) is int and row["exit_code"] == 0
             and row["tokens"] == 0 and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED", "MAIN_BUILD_NOT_PAID")
        need(row["validated_target"] == target["path"]
             and row["source_fingerprint"] == target["sha256"], "BUILD_TARGET_BINDING")
        read_ref(root, target)
        terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
        need(terminal.get("terminal") is True and terminal.get("child_returncode") == 0
             and terminal.get("resource_quiescence_qualified") is True
             and terminal.get("resource_observation", {}).get("reason") is None,
             "ORIGINAL_NATIVE_WAIT_OR_RESOURCES")
        metadata = strict_json((root / terminal["metadata_path"]).read_bytes())
        before_inputs = {r["path"]: r for r in metadata["subject"]["inputs_before"]}
        drift = []
        for observed in terminal["current_input_observations"]:
            if observed["binding"] != before_inputs[observed["path"]]:
                need(observed["path"] in CONTROLLER_PATHS, "CURRENT_EXECUTED_TARGET_CHANGED")
                drift.append(observed["path"])
        if strict_issuance:
            need(terminal["inputs_current"] is True and not drift, "ISSUANCE_CONTROLLER_NOT_CURRENT")
        # The original execution is immutable engineering evidence. A subsequent
        # controller revision does not alter a paid mathematical ancestor.
        events = db.execute("SELECT * FROM events WHERE event_type='BUILD_PASS' AND agent='' AND build_id=?", (build_id,)).fetchall()
        selected = []
        for event in events:
            e = dict(event)
            payload = strict_json(e["payload"])
            if e["build_id"] == build_id:
                need(payload.get("kind") == "BUILD_RESULT"
                     and payload.get("actual_process_exit_code") == 0
                     and payload.get("resource_lock_released") is True
                     and payload.get("resource_quiescence_qualified") is True
                     and payload.get("content_key") == row["content_key"]
                     and payload.get("canonical_runner_returncode") == 0
                     and payload.get("ordinary_lean_original_wait") == terminal["original_wait"]
                     and payload.get("ordinary_lean_controller") == terminal["controller"]
                     and payload.get("resource_observation") == terminal["resource_observation"],
                     "MAIN_BUILD_PASS_PAYLOAD")
                need(e.get("task_id") == row["task_id"] and e.get("run_id") == row["run_id"],
                     "MAIN_BUILD_PASS_OWNER")
                selected.append({"event_id": e["event_id"], "payload_sha256": digest(payload),
                                 "payload": payload})
        need(len(selected) == 1, "UNIQUE_MAIN_BUILD_PASS")
        stdout_path = root / ".coord/build_exit" / (build_id + ".stdout")
        stdout_ref = file_ref(root, stdout_path)
        need(metadata["stdout"] == stdout_ref, "NATIVE_STDOUT_BINDING")
        return {"row": row, "terminal": terminal, "metadata": metadata,
                "stdout": stdout_ref, "build_pass_event": selected[0], "controller_drift": drift}
    finally:
        db.close()


def validate_result(root: Path, evidence_ref: dict, *, strict_issuance=False) -> dict:
    root = Path(root).resolve()
    evidence = strict_json(read_ref(root, evidence_ref, main=True))
    exact(evidence, {"schema", "query", "target", "before", "after", "build_id"},
          "EVIDENCE_FIELDS")
    need(evidence["schema"] == EVIDENCE_SCHEMA, "EVIDENCE_SCHEMA")
    query = query_checked(strict_json(read_ref(root, evidence["query"], main=True)))
    need(query["mode"] == "REPLAY", "DISCOVERY_CANNOT_PAY_ANCESTORS")
    native = validate_native_build(root, evidence["build_id"], target=evidence["target"],
                                   strict_issuance=strict_issuance)
    template = (root / template_path(query)).read_text(encoding="utf-8")
    expected_source = render_target(template, query).encode("utf-8")
    actual_source = read_ref(root, evidence["target"])
    need(actual_source == expected_source, "EXACT_NATIVE_RENDERER_BINDING")
    parsed = parse_output(read_ref(root, native["stdout"], cap=query["limits"]["max_batch_bytes"]),
                          query=query, require_replay=True)
    need(evidence["before"]["sha256"] == query["before_snapshot_sha256"], "QUERY_BEFORE_BINDING")
    before = strict_json(read_ref(root, evidence["before"], main=True))
    after = strict_json(read_ref(root, evidence["after"], main=True))
    current = validate_input_snapshots(root, parsed, before, after, metadata=native["metadata"])
    row, terminal = native["row"], native["terminal"]
    return {"schema": VALIDATED_SCHEMA, "requested_roots": parsed["requested_roots"],
            "declarations": parsed["declarations"], "artifacts_by_module": current["artifacts_by_module"],
            "closure_sha256": parsed["closure_sha256"],
            "current_inputs": {"root_inputs": current["root_inputs"], "module_sources": current["module_sources"],
                "toolchain_artifacts": current["toolchain_artifacts"], "dependency_observation": evidence["after"],
                "relevant_sha256": current["relevant_sha256"], "packages": current["packages"]},
            "actual_build": {"build_id": row["build_id"], "task_id": row["task_id"], "run_id": row["run_id"],
                "original_wait": terminal["original_wait"], "resource_observation": terminal["resource_observation"],
                "build_pass_event": native["build_pass_event"], "controller": terminal["controller"],
                "controller_drift_since_execution": native["controller_drift"]},
            "fresh_kernel_replay": True, "complete_required_ancestor_acceptance": True,
            "scope": SCOPE, "imported_extras_paid": False, "evidence": evidence_ref,
            "module_imports": {m: v["imports"] for m, v in parsed["modules"].items()},
            "historical_source_artifact_lineage_validated": False,
            "mathematical_semantics_reviewed": False}
