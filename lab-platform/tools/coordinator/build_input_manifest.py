"""Frozen inputs for one ordinary Lean leaf; no build, database or acceptance.

The signed task pins immutable basis, setup and manifest references plus a real
Main qualification event. Completeness joins independently derived source imports
to Main-qualified actual binary headers, never to a caller-supplied file list.
A frozen basis is an input selection, never a mathematical certificate. Main
must authenticate its mathematical parent evidence separately.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import planning_input_paths as planning_paths
import leaf_command_profile as leaf_commands

SCHEMA = "LEAN_LEAF_INPUT_MANIFEST_V1"
TASK_SCHEMA = "LEAN_LEAF_TASK_INPUTS_V1"
RECOMPILE_TASK_SCHEMA = "LEAN_LEAF_TASK_INPUTS_V2"
BASIS_SCHEMA = "LEAN_FROZEN_INPUT_BASIS_V1"
BASIS_SCOPE = "FROZEN_INPUT_SELECTION_NOT_A_MATHEMATICAL_CERTIFICATE"
AUTHORITY_SCHEMA = "LEAN_IMPORT_GRAPH_BASIS_AUTHORITY_V1"
GRAPH_SCHEMA = "LEAN_ACTUAL_IMPORT_GRAPH_V1"
MAX_MANIFEST_BYTES = 16 << 20
MAX_SOURCE_BYTES = 8 << 20
MAX_MODULES = 12000
MAX_FILES = 80000
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")
PARTS = ("olean", "olean.server", "olean.private", "ir", "ir.sig")
TOOLCHAIN_SOURCE_ROOTS = {"Init": "src/lean", "Lean": "src/lean", "Std": "src/lean",
                          "Lake": "src/lean/lake"}
MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")


class ManifestError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise ManifestError("LEAN_INPUT_MANIFEST:" + reason)


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "DUPLICATE_JSON_KEY")
            value[key] = item
        return value
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs,
                      parse_constant=lambda _x: need(False, "NONFINITE_JSON"))


def relative(value):
    need(type(value) is str and value and "\\" not in value and ":" not in value
         and not value.startswith("/") and all(x not in {"", ".", ".."} for x in value.split("/")),
         "RELATIVE_PATH")
    # The slash/component checks above already are the canonical POSIX grammar:
    # no empty, dot, parent, drive or alternate-separator component remains.
    # Reconstructing PurePosixPath cannot reject any additional string here.
    return value


def reference(value, *, located=False):
    fields = {"path", "bytes", "sha256"} | ({"location"} if located else set())
    need(type(value) is dict and set(value) == fields, "REFERENCE_FIELDS")
    relative(value["path"])
    need(type(value["bytes"]) is int and value["bytes"] >= 0
         and type(value["sha256"]) is str and SHA.fullmatch(value["sha256"]), "REFERENCE_VALUE")
    need(not located or value["location"] in {"repository", "toolchain"}, "REFERENCE_LOCATION")
    return value


def task_binding(value):
    need(type(value) is dict and value.get("schema") in {TASK_SCHEMA, RECOMPILE_TASK_SCHEMA},
         "TASK_INPUT_BINDING")
    repeat = value["schema"] == RECOMPILE_TASK_SCHEMA
    need(set(value) == {"schema", "manifest", "basis", "setup", "basis_authority"}
         | ({"publication_policy"} if repeat else set()), "TASK_INPUT_BINDING")
    for field in ("manifest", "basis", "setup"):
        reference(value[field])
    need(len({value[field]["path"] for field in ("manifest", "basis", "setup")}) == 3,
         "TASK_INPUT_PATH_COLLISION")
    authority_reference(value["basis_authority"])
    if repeat:
        leaf_commands.publication_policy(value["publication_policy"])
    return value


def publication_references(value):
    """Exact signed comparison inputs, separate from the mathematical import DAG."""
    value = task_binding(value)
    if value["schema"] == TASK_SCHEMA:
        return ()
    policy = leaf_commands.publication_policy(value["publication_policy"])
    return tuple(policy["outputs"][part] for part in sorted(policy["outputs"]))


def authority_reference(value):
    need(type(value) is dict and set(value) == {"event_id", "event_sha256"}
         and type(value["event_id"]) is int and value["event_id"] > 0
         and type(value["event_sha256"]) is str and SHA.fullmatch(value["event_sha256"]),
         "BASIS_AUTHORITY_REFERENCE")
    return value


def authority_event_digest(event):
    return hashlib.sha256(canonical(dict(event))).hexdigest()


def authority_event(event, binding):
    """Authenticate one existing Main ledger row, never a caller qualification bit."""
    authority_reference(binding)
    event = dict(event)
    need(event.get("event_id") == binding["event_id"] and event.get("agent") == "main"
         and event.get("event_type") == "PROGRESS" and event.get("build_id") in (None, "")
         and authority_event_digest(event) == binding["event_sha256"], "MAIN_BASIS_AUTHORITY_EVENT")
    need(type(event.get("payload")) is str
         and 0 < len(event["payload"].encode("utf-8")) <= (1 << 20), "BASIS_AUTHORITY_PAYLOAD_BOUNDS")
    payload = strict_json(event["payload"].encode("utf-8"))
    need(type(payload) is dict, "BASIS_AUTHORITY_PAYLOAD_OBJECT")
    return {"binding": binding, "payload": payload}


def validate_authority(root, authority, *, build_kind, target, basis_reference):
    need(type(authority) is dict and set(authority) == {"binding", "payload"}, "AUTHORITY_FIELDS")
    authority_reference(authority["binding"])
    return validate_basis_payload(root, authority["payload"], build_kind=build_kind,
                                  target=target, basis_reference=basis_reference)


def validate_basis_payload(root, payload, *, build_kind, target, basis_reference):
    """Check graph/content before issuance; return refs, never Main/native authority.

    Main must independently qualify the original native observation before it
    issues a real ledger event. Consumers still require validate_authority and
    the production read-only join to that existing Main event.
    """
    fields = {"kind", "schema", "build_kind", "target", "basis", "toolchain",
              "actual_import_graph_ref", "actual_import_graph_sha256", "qualified_evidence_refs"}
    need(type(payload) is dict and set(payload) == fields
         and payload["kind"] == "MAIN_CERTIFICATION_INPUT_BASIS_V1"
         and payload["schema"] == AUTHORITY_SCHEMA and payload["build_kind"] == build_kind
         and payload["target"] == target and payload["basis"] == basis_reference, "AUTHORITY_TARGET_BASIS")
    basis = strict_json(read_bound(root, basis_reference))
    need(payload["toolchain"] == basis["toolchain"], "AUTHORITY_TOOLCHAIN")
    graph_ref = reference(payload["actual_import_graph_ref"])
    need(graph_ref["bytes"] > 0, "EMPTY_GRAPH_EVIDENCE")
    graph = strict_json(read_bound(root, graph_ref))
    need(hashlib.sha256(canonical(graph)).hexdigest() == payload["actual_import_graph_sha256"]
         and type(graph) is dict and set(graph) == {"schema", "toolchain", "basis", "modules"}
         and graph["schema"] == GRAPH_SCHEMA and graph["toolchain"] == basis["toolchain"]
         and graph["basis"] == basis_reference and type(graph["modules"]) is dict
         and set(graph["modules"]) == set(basis["modules"]), "ACTUAL_IMPORT_GRAPH_SCOPE")
    for module, actual in graph["modules"].items():
        expected = basis["modules"][module]
        need(type(actual) is dict and set(actual) == {"imports", "is_module", "artifacts"}
             and type(actual["is_module"]) is bool
             and actual["is_module"] == (len(expected["artifacts"]) == len(PARTS))
             and actual["artifacts"] == expected["artifacts"]
             and actual["imports"] == expected["imports"]
             and type(actual["imports"]) is list and actual["imports"] == sorted(set(actual["imports"]))
             and all(type(name) is str and MODULE.fullmatch(name) and name in graph["modules"]
                     for name in actual["imports"]), "ACTUAL_IMPORT_GRAPH_MODULE:" + module)
    evidence = payload["qualified_evidence_refs"]
    need(type(evidence) is list and 0 < len(evidence) <= 256, "QUALIFIED_EVIDENCE_REFERENCE_LIST")
    identities = {basis_reference["path"]}
    for index, ref in enumerate([graph_ref, *evidence]):
        reference(ref)
        need(0 < ref["bytes"] <= MAX_MANIFEST_BYTES and ref["path"] not in identities,
             "QUALIFIED_EVIDENCE_REFERENCE_BOUNDS")
        identities.add(ref["path"])
        # read_bound already fully hashed this exact graph in this call. All
        # evidence refs still receive their own read; aliases are rejected above.
        if index:
            observed = read_file(Path(root) / ref["path"], limit=MAX_MANIFEST_BYTES)[1]
            need(observed == {key: ref[key] for key in ("bytes", "sha256")}, "QUALIFIED_EVIDENCE_CHANGED")
    return [graph_ref, *evidence]


def plain(path):
    return planning_paths._plain(path, _plain)


def _plain(path):
    path = Path(path).absolute()
    need(path.resolve() == path, "NONCANONICAL_PATH")
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)),
            "REPARSE_PATH")
        need(item == path or stat.S_ISDIR(info.st_mode), "PARENT_NOT_DIRECTORY")
    return path


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_file(path, *, limit=None, retain=False):
    """Hash actual bytes, or reuse their digest inside the same retained object."""
    path = plain(path)
    cached_read = planning_paths._content_reference(path, retain=retain)
    if cached_read is not None:
        raw, cached = cached_read if retain else (None, cached_read)
        need(limit is None or cached["bytes"] <= limit, "FILE_SIZE")
        return raw, cached
    before = path.stat()
    need(stat.S_ISREG(before.st_mode) and (limit is None or before.st_size <= limit), "FILE_SIZE")
    digest, chunks, count = hashlib.sha256(), [], 0
    with planning_paths._read_stream(path) as stream:
        need(_identity(os.fstat(stream.fileno())) == _identity(before), "FILE_CHANGED_BEFORE_READ")
        # Bound small-file allocations without using read(0) or inferring EOF.
        read_size = min(1 << 20, max(1, before.st_size))
        while True:
            data = stream.read(read_size)
            if not data:
                break
            count += len(data)
            need(limit is None or count <= limit, "FILE_SIZE")
            digest.update(data)
            if retain:
                chunks.append(data)
        ended = os.fstat(stream.fileno())
    need(_identity(before) == _identity(ended) == _identity(path.stat()) and count == before.st_size,
         "FILE_CHANGED_DURING_READ")
    reference = {"bytes": count, "sha256": digest.hexdigest()}
    raw = b"".join(chunks) if retain else None
    planning_paths._record_content_reference(path, reference, retained=raw)
    return raw, reference


def root_reference(root, path):
    root, path = plain(root), plain(path)
    need(path.is_relative_to(root), "REFERENCE_OUTSIDE_REPOSITORY")
    return {"path": path.relative_to(root).as_posix(), **read_file(path)[1]}


def read_bound(root, ref, *, limit=MAX_MANIFEST_BYTES):
    reference(ref)
    raw, observed = read_file(Path(root) / ref["path"], limit=limit, retain=True)
    need(observed == {k: ref[k] for k in ("bytes", "sha256")}, "BOUND_INPUT_CHANGED")
    return raw


def toolchain_root(root):
    raw, _ = read_file(Path(root) / "lean-toolchain", limit=4096, retain=True)
    pin = raw.decode("utf-8-sig").strip()
    need(re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", pin), "TOOLCHAIN_PIN")
    home = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan"))
    directory = plain(home / "toolchains" / pin.replace("/", "--").replace(":", "---"))
    need(directory.is_dir(), "PINNED_TOOLCHAIN_DIRECTORY")
    return pin, directory


def verify_environment(environment, pin):
    need(not any(environment.get(key) for key in
                 ("LEAN_SYSROOT", "LEAN_PATH", "LEAN_SRC_PATH", "LEAN_PLUGIN_PATH")),
         "ENVIRONMENT_IMPORT_OVERRIDE")
    need(not environment.get("ELAN_TOOLCHAIN") or environment["ELAN_TOOLCHAIN"] == pin,
         "ENVIRONMENT_TOOLCHAIN_OVERRIDE")


def resolve_file(root, pinned, ref):
    reference(ref, located=True)
    return planning_paths._resolve(root, pinned, ref, lambda: _resolve_file(root, pinned, ref))


def _resolve_file(root, pinned, ref):
    base = Path(root) if ref["location"] == "repository" else pinned
    if ref["location"] == "toolchain":
        need(ref["path"].startswith(("src/lean/", "lib/lean/", "bin/")), "TOOLCHAIN_FILE_SCOPE")
    path = plain(base / ref["path"])
    need(path.is_relative_to(base), "FILE_OUTSIDE_APPROVED_ROOT")
    return path


def _located(root, pinned, path):
    path = plain(path)
    location, base = ("repository", root) if path.is_relative_to(root) else ("toolchain", pinned)
    need(path.is_relative_to(base), "FILE_OUTSIDE_APPROVED_ROOT")
    return {"location": location, "path": path.relative_to(base).as_posix(), **read_file(path)[1]}


def _packages(root):
    manifest = strict_json(read_file(root / "lake-manifest.json", limit=MAX_MANIFEST_BYTES, retain=True)[0])
    need(manifest.get("packagesDir") == ".lake/packages" and type(manifest.get("packages")) is list,
         "LOCKED_PACKAGE_LAYOUT")
    result = {}
    for row in manifest["packages"]:
        need(type(row) is dict and type(row.get("name")) is str
             and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9-]*", row["name"])
             and row["name"] not in result and row.get("type") == "git" and row.get("subDir") in (None, "")
             and row.get("configFile") in {"lakefile.lean", "lakefile.toml"}
             and row.get("manifestFile") == "lake-manifest.json", "LOCKED_PACKAGE_ROW")
        result[row["name"]] = row
    return result


def _control_paths(root, packages):
    result = [root / name for name in ROOT_INPUTS]
    for name, row in sorted(packages.items()):
        folder = root / ".lake/packages" / name
        result.append(folder / row["configFile"])
        manifest = folder / row["manifestFile"]
        if manifest.exists():
            result.append(manifest)
        for suffix in ("olean", "olean.server", "olean.private"):
            cached = folder / ".lake" / ("lakefile." + suffix)
            if cached.exists():
                result.append(cached)
    return result


def _runtime_paths(pinned):
    folder = plain(pinned / "bin")
    files = sorted(p for p in folder.iterdir() if p.is_file()
                   and (p.suffix.lower() in {".exe", ".dll"} or p.name in {"lean", "lake", "leanchecker"}))
    need({"lean", "lake"} <= {p.stem for p in files}, "PINNED_EXECUTABLES_MISSING")
    return files


def _header_tokens(text):
    """Lazily scan header words/comments; never interpret body strings or chars."""
    cursor = 0
    while cursor < len(text):
        if text[cursor].isspace():
            cursor += 1
        elif text.startswith("--", cursor):
            while cursor < len(text) and text[cursor] not in "\r\n":
                cursor += 1
        elif text.startswith("/-", cursor):
            depth, cursor = 1, cursor + 2
            while cursor < len(text) and depth:
                if text.startswith("/-", cursor):
                    depth, cursor = depth + 1, cursor + 2
                elif text.startswith("-/", cursor):
                    depth, cursor = depth - 1, cursor + 2
                else:
                    cursor += 1
            need(depth == 0, "UNTERMINATED_HEADER_COMMENT")
        else:
            start = cursor
            while (cursor < len(text) and not text[cursor].isspace()
                   and not text.startswith(("/-", "--", "-/"), cursor)):
                cursor += 1
            need(cursor > start, "UNEXPECTED_HEADER_COMMENT_TERMINATOR")
            yield text[start:cursor]


def _header(text):
    """Parse only the import header, stopping before the first body command.

    The legacy inventory lexer is intentionally not used: valid Lean character
    and raw-string literals in a body must not affect its already parsed header.
    Unsupported import names and malformed header prefixes still fail closed.
    """
    tokens = iter(_header_tokens(text))
    token = next(tokens, None)
    is_module = token == "module"
    if is_module:
        token = next(tokens, None)
    prelude = token == "prelude"
    if prelude:
        token = next(tokens, None)
    imports = []
    while token in {"public", "meta", "import"}:
        public = token == "public"
        if public:
            token = next(tokens, None)
        meta = token == "meta"
        if meta:
            token = next(tokens, None)
        need(token is not None, "INCOMPLETE_IMPORT_PREFIX")
        if token != "import":
            need(token not in {"public", "meta", "module", "prelude", "all"}, "MALFORMED_IMPORT_PREFIX")
            break  # e.g. public section / meta def: do not scan their bodies.
        token = next(tokens, None)
        all_data = token == "all"
        if all_data:
            token = next(tokens, None)
        need(is_module or not (public or meta or all_data), "IMPORT_MODIFIER_WITHOUT_MODULE")
        need(not (public and all_data), "PUBLIC_IMPORT_ALL")
        need(token is not None and MODULE.fullmatch(token), "MODULE_NAME")
        imports.append(token)
        token = next(tokens, None)
    need(token not in {"module", "prelude", "all"}, "MISPLACED_HEADER_TOKEN")
    if not prelude:
        imports.append("Init")
    return is_module, imports


def _checked_imports(imports):
    need(all(MODULE.fullmatch(name) for name in imports), "MODULE_NAME")
    need(not any(name == "work" or name.startswith(("work.", "Research.")) for name in imports),
         "LAB_IMPORT")
    return sorted(set(imports))


def _imports(text):
    return _checked_imports(_header(text)[1])


def _module_source_observation(root, pinned, packages, module):
    """Read one real source once for its hash, import header and artifact parts.

    Only the import header may be reused for this same protected file content.
    Package ambiguity and actual artifact selection are checked on every call.
    This parse data never replaces independent native artifact hashing.
    """
    need(type(module) is str and MODULE.fullmatch(module), "MODULE_NAME")
    relative_module = module.replace(".", "/")
    relative_source = relative_module + ".lean"
    namespace = module.partition(".")[0]
    if namespace in TOOLCHAIN_SOURCE_ROOTS:
        source = pinned / TOOLCHAIN_SOURCE_ROOTS[namespace] / relative_source
        library = pinned / "lib/lean"
    elif namespace == "FinitePGroups":
        source, library = root / relative_source, root / ".lake/build/lib/lean"
    else:
        package_root = root / ".lake/packages"
        candidates = []
        for name in packages:
            folder = package_root / name
            if (folder / relative_source).is_file():
                candidates.append(folder)
        need(len(candidates) == 1, "UNMAPPED_OR_AMBIGUOUS_MODULE:" + module)
        source, library = candidates[0] / relative_source, candidates[0] / ".lake/build/lib/lean"
    source = plain(source)
    base = library / relative_module
    owner = planning_paths._current()
    cache = owner.source_headers if owner is not None and owner.native is not None else None
    key = (source, _header, _header_tokens)
    cached = cache.get(key) if cache is not None else None
    if cached is None:
        raw, observed = read_file(source, limit=MAX_SOURCE_BYTES, retain=True)
        is_module, imports = _header(raw.decode("utf-8-sig"))
        # Charge a conservative amount for entries, references and ASCII module
        # names; neither whole source text nor mutable return lists are retained.
        cost = 512 + sum(64 + 4 * len(name) for name in imports)
        if cache is not None and owner.source_header_bytes + cost <= planning_paths._MAX_SOURCE_HEADER_BYTES:
            cache[key] = (dict(observed), is_module, tuple(imports))
            owner.source_header_bytes += cost
            owner.stats["source_header_entries"] += 1
    else:
        expected, is_module, saved_imports = cached
        observed = planning_paths._content_reference(source)
        need(observed is not None and observed == expected, "SOURCE_HEADER_CONTENT_CHANGED")
        need(observed["bytes"] <= MAX_SOURCE_BYTES, "FILE_SIZE")
        imports = list(saved_imports)
        owner.stats["source_header_hits"] += 1
    parts = PARTS if is_module else ("olean",)
    artifacts = [plain(base.with_name(base.name + "." + part)) for part in parts]
    need(all(stat.S_ISREG(path.stat().st_mode) for path in artifacts),
         "MODULE_ARTIFACT_NOT_FILE:" + module)
    return source, artifacts, observed, imports


def _module_paths(root, pinned, packages, module):
    # Preserve the existing two-value interface for other independent readers.
    source, artifacts, _observed, _imports = _module_source_observation(root, pinned, packages, module)
    return source, artifacts


def source_path(root, kind, target):
    if kind == "LAKE_MODULE":
        need(type(target) is str and MODULE.fullmatch(target) and target.startswith("FinitePGroups."),
             "SINGLE_PRODUCTION_MODULE")
        target = target.replace(".", "/") + ".lean"
    else:
        need(kind == "LEAN_FILE" and type(target) is str and target.startswith("work/session/")
             and len(target.split("/")) >= 4 and target.endswith("/bounded_inspector.lean"),
             "BOUNDED_METADATA_OBSERVER_PATH")
    return plain(root / relative(target))


def _key(ref):
    return ref["location"], ref["path"]


def _ordered(refs):
    result = {}
    for ref in refs:
        reference(ref, located=True)
        key = _key(ref)
        need(key not in result or result[key] == ref, "INCONSISTENT_DUPLICATE_FILE")
        result[key] = ref
    need(len(result) <= MAX_FILES, "FILE_COUNT_BUDGET")
    return [result[key] for key in sorted(result)]


def _closure(root, pinned, packages, source, basis=None, *, setup_references=()):
    """Finish source/path selection before reading any uncaptured artifact bytes."""
    raw = read_file(source, limit=MAX_SOURCE_BYTES, retain=True)[0]
    pending, modules = _imports(raw.decode("utf-8-sig")), {}
    while pending:
        module = pending.pop()
        if module in modules:
            continue
        need(len(modules) < MAX_MODULES, "MODULE_COUNT_BUDGET")
        path, artifacts, observed, imports = _module_source_observation(root, pinned, packages, module)
        need(path != source, "TARGET_IMPORT_CYCLE")
        source_ref = {"location": "repository" if path.is_relative_to(root) else "toolchain",
                      "path": path.relative_to(root if path.is_relative_to(root) else pinned).as_posix(),
                      **observed}
        imports = _checked_imports(imports)
        if basis is None:
            # Paths remain process-local until the entire closure and setup
            # selection pass. An unsupported late import cannot waste gigabytes
            # of artifact hashing, and no placeholder SHA is ever published.
            parts = artifacts
        else:
            need(module in basis["modules"], "BASIS_IMPORT_OMITTED:" + module)
            old = basis["modules"][module]
            need(type(old) is dict and set(old) == {"source", "imports", "artifacts"}
                 and old["source"] == source_ref and old["imports"] == imports, "BASIS_SOURCE_CHANGED:" + module)
            parts = old["artifacts"]
            need(type(parts) is list and parts, "BASIS_ARTIFACTS")
            actual_paths = [resolve_file(root, pinned, ref) for ref in parts]
            need(actual_paths == artifacts and len(set(actual_paths)) == len(actual_paths),
                 "BASIS_ARTIFACT_SELECTION_CHANGED:" + module)
        modules[module] = {"source": source_ref, "imports": imports, "artifacts": parts}
        pending.extend(imports)
    if basis is None:
        _setup_paths(root, list(setup_references), {name: item["artifacts"] for name, item in modules.items()})
        for item in modules.values():
            item["artifacts"] = [_located(root, pinned, path) for path in item["artifacts"]]
    return {name: modules[name] for name in sorted(modules)}


def _setup_value(root, ref):
    value = strict_json(read_bound(root, ref))
    need(type(value) is dict and set(value) == {"name", "package", "isModule", "importArts", "dynlibs", "plugins", "options"}
         and type(value.get("name")) is str and MODULE.fullmatch(value["name"])
         and type(value.get("isModule")) is bool and type(value.get("options")) is dict
         and type(value.get("importArts")) is dict
         and value.get("plugins") == [] and value.get("dynlibs") == [],
         "UNSUPPORTED_SETUP_OR_NATIVE_LIBRARY_INPUTS")
    return value


def _setup_paths(root, setups, module_paths):
    """Validate the frozen native-free setup against exact resolved input paths."""
    need(type(setups) is list and len(setups) <= 32, "SETUP_REFERENCE_LIST")
    selected, producers, identities = set(), set(), set()
    for ref in setups:
        reference(ref)
        need(ref["path"] not in identities, "DUPLICATE_SETUP_REFERENCE")
        identities.add(ref["path"])
        setup = _setup_value(root, ref)
        producers.add(setup["name"])
        for module, groups in setup["importArts"].items():
            if module not in module_paths:
                continue
            need(type(groups) is list and 1 <= len(groups) <= 2
                 and all(type(group) is list and all(type(p) is str for p in group) for group in groups),
                 "SETUP_ARTIFACT_GROUP")
            actual = [plain(Path(path)) for group in groups for path in group]
            expected = module_paths[module]
            need(actual and len(actual) == len(set(actual)) and set(actual) == set(expected),
                 "SETUP_CURRENT_ARTIFACT_SELECTION:" + module)
            selected.add(module)
    noncore = {m for m in module_paths if m.split(".")[0] not in TOOLCHAIN_SOURCE_ROOTS}
    need(noncore <= selected | producers, "SETUP_IMPORT_COVERAGE_MISSING:" + ",".join(sorted(noncore - selected - producers)))


def _setup_selection(root, pinned, setups, modules):
    paths = {name: [resolve_file(root, pinned, ref) for ref in item["artifacts"]]
             for name, item in modules.items()}
    _setup_paths(root, setups, paths)
    return paths


def capture_basis(root, *, build_kind, target, setup_references=()):
    """Return a content-frozen selection for Main to publish and qualify separately."""
    root = plain(root)
    pin, pinned = toolchain_root(root)
    packages = _packages(root)
    source = source_path(root, build_kind, target)
    controls, runtime = _control_paths(root, packages), _runtime_paths(pinned)
    need(all(stat.S_ISREG(plain(path).stat().st_mode) for path in [*controls, *runtime]),
         "FIXED_INPUT_NOT_FILE")
    setups = list(setup_references)
    modules = _closure(root, pinned, packages, source, setup_references=setups)
    value = {"schema": BASIS_SCHEMA, "scope": BASIS_SCOPE, "toolchain": pin,
             "root_inputs": [_located(root, pinned, p) for p in controls],
             "toolchain_files": [_located(root, pinned, p) for p in runtime],
             "setup_snapshots": setups, "modules": modules}
    need(len(canonical(value)) <= MAX_MANIFEST_BYTES, "BASIS_BYTE_BUDGET")
    return value


def _execution_setup(build_kind, target, source, module_paths):
    is_module, _imports = _header(read_file(source, limit=MAX_SOURCE_BYTES, retain=True)[0].decode("utf-8-sig"))
    need(build_kind != "LEAN_FILE" or not is_module, "BOUNDED_OBSERVER_MODULE_MODE")
    arts = {}
    for module, paths in module_paths.items():
        by_suffix = {path.name[len(module.split(".")[-1]) + 1:]: str(path) for path in paths}
        need(set(by_suffix) in ({"olean"}, set(PARTS)), "EXECUTION_MODULE_ARTIFACT_PARTS")
        arts[module] = [[by_suffix[s] for s in ("olean", "olean.server", "olean.private") if s in by_suffix],
                        [by_suffix[s] for s in ("ir.sig", "ir") if s in by_suffix]]
    return {"name": target if build_kind == "LAKE_MODULE" else "Main",
            "package": "FinitePGroups" if build_kind == "LAKE_MODULE" else None,
            "isModule": is_module, "importArts": arts, "dynlibs": [], "plugins": [], "options": {}}


def _expected_inputs(root, *, build_kind, target, basis_reference):
    """Independently derive the selected closure; artifact hashes are checked by the native guard."""
    root = plain(root)
    reference(basis_reference)
    basis = strict_json(read_bound(root, basis_reference))
    need(type(basis) is dict and set(basis) == {"schema", "scope", "toolchain", "root_inputs", "toolchain_files", "setup_snapshots", "modules"}
         and basis["schema"] == BASIS_SCHEMA and basis["scope"] == BASIS_SCOPE
         and type(basis["modules"]) is dict, "BASIS_FIELDS")
    pin, pinned = toolchain_root(root)
    need(basis["toolchain"] == pin, "BASIS_TOOLCHAIN_CHANGED")
    packages = _packages(root)
    control_paths, runtime_paths = _control_paths(root, packages), _runtime_paths(pinned)
    for field, paths in (("root_inputs", control_paths), ("toolchain_files", runtime_paths)):
        refs = basis[field]
        need(type(refs) is list and [resolve_file(root, pinned, ref) for ref in refs] == paths,
             "BASIS_FIXED_INPUT_SET:" + field)
    source = source_path(root, build_kind, target)
    modules = _closure(root, pinned, packages, source, basis)
    need(set(modules) == set(basis["modules"]), "BASIS_MODULE_SET_CHANGED")
    module_paths = _setup_selection(root, pinned, basis["setup_snapshots"], modules)
    files = [_located(root, pinned, source), {"location": "repository", **basis_reference},
             *basis["root_inputs"], *basis["toolchain_files"],
             *({"location": "repository", **ref} for ref in basis["setup_snapshots"])]
    for value in modules.values():
        files.extend([value["source"], *value["artifacts"]])
    value = {"schema": SCHEMA, "build_kind": build_kind, "target": target,
            "source": files[0], "basis": basis_reference, "toolchain": pin,
            "module_closure": sorted(modules), "files": _ordered(files)}
    return value, _execution_setup(build_kind, target, source, module_paths)


def execution_setup(root, *, build_kind, target, basis_reference):
    """Main-derived setup: no import overrides, fallback paths, plugins or options."""
    return _expected_inputs(root, build_kind=build_kind, target=target, basis_reference=basis_reference)[1]


def expected_manifest(root, *, build_kind, target, basis_reference, setup_reference, authority):
    value, setup = _expected_inputs(root, build_kind=build_kind, target=target, basis_reference=basis_reference)
    need(strict_json(read_bound(root, setup_reference)) == setup, "EXPLICIT_SETUP_NOT_DERIVED")
    qualified_refs = validate_authority(root, authority, build_kind=build_kind, target=target,
                                        basis_reference=basis_reference)
    return _manifest_from_derived(value, setup_reference, qualified_refs, authority["binding"])


def _manifest_from_derived(value, setup_reference, qualified_refs, authority_binding):
    """Format this invocation's derived inputs; never grant execution authority.

    The preparation service may use its own freshly derived value to avoid
    repeating a complete source traversal. Every actual native caller still
    invokes public plan/expected_manifest and independently hashes all inputs.
    No cached context or caller-paid flag enters those verification APIs.
    """
    need(setup_reference["path"] not in {ref["path"] for ref in qualified_refs},
         "QUALIFIED_EVIDENCE_SETUP_ALIAS")
    return {**value, "setup": setup_reference, "basis_authority": authority_binding,
        "files": _ordered([*value["files"], {"location": "repository", **setup_reference},
                           *({"location": "repository", **ref} for ref in qualified_refs)])}


def plan(root, *, build_kind, target, manifest_reference, basis_reference, setup_reference, authority):
    """Validate a task-bound manifest; no listed dependency can authorize itself."""
    value = strict_json(read_bound(root, manifest_reference))
    expected = expected_manifest(root, build_kind=build_kind, target=target, basis_reference=basis_reference,
                                 setup_reference=setup_reference, authority=authority)
    need(value == expected, "MANIFEST_INCOMPLETE_OR_CHANGED")
    root = plain(root)
    pin, pinned = toolchain_root(root)
    files = _ordered([*value["files"], {"location": "repository", **manifest_reference}])
    return {"manifest": manifest_reference, "basis": basis_reference, "setup": setup_reference,
            "basis_authority": authority["binding"], "toolchain": pin,
            "closure_sha256": hashlib.sha256(canonical(value)).hexdigest(),
            "file_count": len(files), "bytes": sum(ref["bytes"] for ref in files),
            "files": files, "paths": [resolve_file(root, pinned, ref) for ref in files]}


@contextmanager
def _native_plan(root, *, build_kind, target, manifest_reference, basis_reference,
                 setup_reference, authority):
    """Derive once under private original handles; this is not content acceptance.

    Main and runner each create their own scope and call public plan afresh.
    Their native guard must still hash every byte, retain the actual objects,
    and hide this resolver before yielding the executable native interval.
    """
    with planning_paths._planning_scope() as scope:
        selected = plan(root, build_kind=build_kind, target=target,
            manifest_reference=manifest_reference, basis_reference=basis_reference,
            setup_reference=setup_reference, authority=authority)
        yield selected, scope


def verify_files(selection):
    """Read-only verification for collection/tests; native execution must also retain handles."""
    for path, ref in zip(selection["paths"], selection["files"], strict=True):
        observed = read_file(path)[1]
        need(observed == {k: ref[k] for k in ("bytes", "sha256")}, "INPUT_CONTENT_CHANGED:" + ref["path"])
    return {key: selection[key] for key in ("manifest", "basis", "toolchain", "closure_sha256", "file_count", "bytes")}
