"""Data inputs for the fixed artifact-header reader, never a compilation proof.

Main and the runner must first validate the real signed task/lease, then derive
this selection independently. A plain dictionary is not task authority. The
native caller retains the returned file objects across its actual execution;
this pure module neither opens a Job nor issues a native or mathematical PASS.
The reader's separate trusted toolchain inputs are bound conservatively, without
declaring any mathematical source-to-artifact or L2 qualification.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re

import artifact_import_graph as graph
import build_input_manifest as inputs
from native_data_contracts import (HeaderInputError, header_binding as binding,
    observer_target as _target, header_task_binding as task_binding, recorded_recipe as _recorded_recipe_contract)
import leaf_command_profile as commands


TASK_SCHEMA = "LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1"
INPUT_PROFILE = "OWNED_LEAN_HEADER_DATA_INPUTS_V1"
SELECTION_SCHEMA = "LEAN_ARTIFACT_HEADER_DATA_SELECTION_V1"
OBSERVATION_SCHEMA = "LEAN_ARTIFACT_HEADER_DATA_OBSERVATION_V1"
SCOPE = "HEADER_DATA_ONLY_NOT_COMPILATION_CLOSURE"
READER_SCHEMA = "LEAN_ARTIFACT_HEADER_TOOLCHAIN_V1"
READER_SCOPE = "PINNED_TOOLCHAIN_READER_INPUTS_NOT_MATHEMATICAL_L2"
RECIPE_SCHEMA = "LEAN_ARTIFACT_HEADER_RECIPE_V1"
REFERENCE_FIELDS = ("basis", "query", "reader_toolchain", "reader_setup")
MAX_QUERY_BYTES = graph.MAX_READER_BYTES




def need(condition, reason):
    if not condition:
        raise HeaderInputError("ARTIFACT_HEADER_INPUTS:" + reason)








def _basis(root, value):
    result = inputs.strict_json(inputs.read_bound(root, value["basis"]))
    need(type(result) is dict and set(result) == {"schema", "scope", "toolchain", "root_inputs",
         "toolchain_files", "setup_snapshots", "modules"}
         and result["schema"] == inputs.BASIS_SCHEMA and result["scope"] == inputs.BASIS_SCOPE
         and type(result["modules"]) is dict and 0 < len(result["modules"]) <= inputs.MAX_MODULES,
         "BASIS_SCOPE")
    need(all(type(name) is str and inputs.MODULE.fullmatch(name) for name in result["modules"]), "MODULE_NAMES")
    return result


def _control_refs(root, pinned, basis):
    packages = inputs._packages(root)
    refs = []
    for field, paths in (("root_inputs", inputs._control_paths(root, packages)),
                         ("toolchain_files", inputs._runtime_paths(pinned))):
        recorded = basis[field]
        need(type(recorded) is list
             and [inputs.resolve_file(root, pinned, ref) for ref in recorded] == paths,
             "FROZEN_FIXED_INPUT_SET:" + field)
        refs.extend(recorded)
    snapshots = basis["setup_snapshots"]
    need(type(snapshots) is list and len(snapshots) <= 32, "SETUP_SNAPSHOT_LIST")
    for ref in snapshots:
        inputs.reference(ref)
        need(0 < ref["bytes"] <= inputs.MAX_MANIFEST_BYTES, "SETUP_SNAPSHOT_BOUNDS")
    need(len({ref["path"] for ref in snapshots}) == len(snapshots), "SETUP_SNAPSHOT_ALIAS")
    refs.extend({"location": "repository", **ref} for ref in snapshots)
    return refs


def _fixed_data_refs(root, pinned, value, basis, source):
    refs = [{"location": "repository", **ref} for ref in (value["basis"], value["query"], source)]
    return [*refs, *_control_refs(root, pinned, basis)]


def _module_data(root, pinned, basis, *, context=None):
    """One actual module check shared by data selection and the reader setup."""
    refs, module_paths = [], {}
    packages = inputs._packages(root)
    for name, record in sorted(basis["modules"].items()):
        need(type(record) is dict and set(record) == {"source", "imports", "artifacts"}
             and type(record["artifacts"]) is list and len(record["artifacts"]) in {1, len(inputs.PARTS)},
             "MODULE_DATA_RECORD:" + name)
        actual_source, actual_parts, _observed, _imports = _context_module_observation(
            root, pinned, packages, name, context=context)
        need(inputs.resolve_file(root, pinned, record["source"]) == actual_source
             and [inputs.resolve_file(root, pinned, ref) for ref in record["artifacts"]] == actual_parts,
             "CANONICAL_MODULE_DATA_PATHS:" + name)
        module_paths[name] = tuple(actual_parts)
        for ref in [record["source"], *record["artifacts"]]:
            inputs.reference(ref, located=True)
            need(ref["bytes"] > 0, "EMPTY_MODULE_DATA:" + name)
            refs.append(ref)
    return refs, module_paths


def _data_refs(root, pinned, value, basis, source):
    module_refs, _paths = _module_data(root, pinned, basis)
    return inputs._ordered([*_fixed_data_refs(root, pinned, value, basis, source), *module_refs])


def _query_binding(root, pinned, value, basis, query):
    graph._query_shape(query)
    modules = []
    for name, record in sorted(basis["modules"].items()):
        paths = [str(inputs.resolve_file(root, pinned, ref)) for ref in record["artifacts"]]
        modules.append({"module": name, "olean_parts": paths[:3] if len(paths) == 5 else paths,
                        "ir_parts": [paths[4], paths[3]] if len(paths) == 5 else []})
    need(query == {"schema": query["schema"], "toolchain": basis["toolchain"],
         "basis": value["basis"], "roots": sorted(basis["modules"]), "modules": modules}, "QUERY_BINDING")


def _description(value, build_kind, target, source, toolchain, query_sha256, refs, reader_refs):
    return {"schema": SELECTION_SCHEMA, "scope": SCOPE, "binding": value,
            "build_kind": build_kind, "target": target, "source": source,
            "toolchain": toolchain, "query_sha256": query_sha256,
            "files": refs, "reader_files": reader_refs, "reader_set_sha256": _digest(reader_refs),
            "file_count": len(refs), "bytes": sum(ref["bytes"] for ref in refs),
            "compilation_closure_qualified": False, "mathematical_acceptance": False}


def _digest(value):
    return hashlib.sha256(inputs.canonical(value)).hexdigest()


def _reader_tree(pinned, relative, predicate):
    folder = inputs.plain(pinned / relative)
    selected = []
    for parent, directories, filenames in os.walk(folder, followlinks=False):
        parent = inputs.plain(parent)
        for name in directories:
            inputs.plain(parent / name)
        for name in filenames:
            if predicate(name):
                selected.append(inputs.plain(parent / name))
                need(len(selected) <= inputs.MAX_FILES, "READER_FILE_COUNT_BUDGET")
    return sorted(selected)


def _reader_layout(pinned):
    """Enumerate only the selected pinned installation; never repository artifacts."""
    suffixes = sorted(inputs.PARTS, key=len, reverse=True)
    sources = _reader_tree(pinned, "src/lean", lambda name: name.endswith(".lean"))
    library_files = _reader_tree(pinned, "lib/lean", lambda name:
        any(name.endswith("." + s) for s in suffixes) or name.endswith((".dll", ".so", ".dylib")))
    artifacts = [path for path in library_files if any(path.name.endswith("." + s) for s in suffixes)]
    need(pinned / "src/lean/Lean.lean" in sources, "READER_LEAN_SOURCE_MISSING")
    groups = {}
    library = pinned / "lib/lean"
    for path in artifacts:
        suffix = next(s for s in suffixes if path.name.endswith("." + s))
        module = path.relative_to(library).as_posix()[:-len(suffix) - 1].replace("/", ".")
        need(inputs.MODULE.fullmatch(module), "READER_MODULE_NAME")
        groups.setdefault(module, set()).add(suffix)
    need("Lean" in groups and "Init" in groups and 0 < len(groups) <= inputs.MAX_MODULES, "READER_MODULE_SET")
    modules = {}
    for module, parts in sorted(groups.items()):
        need(parts in ({"olean"}, set(inputs.PARTS)), "READER_INCOMPLETE_MODULE_PARTS:" + module)
        modules[module] = [part for part in inputs.PARTS if part in parts]
    paths = sorted(set([*sources, *library_files, *inputs._runtime_paths(pinned)]))
    need(len(paths) <= inputs.MAX_FILES, "READER_FILE_COUNT_BUDGET")
    return paths, modules


def capture_reader_toolchain(root):
    """Freeze one reusable full toolchain reader selection, without compiling it."""
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    paths, modules = _reader_layout(pinned)
    result = {"schema": READER_SCHEMA, "scope": READER_SCOPE, "toolchain": pin,
              "pin": inputs.root_reference(root, root / "lean-toolchain"),
              "modules": modules, "files": [inputs._located(root, pinned, path) for path in paths]}
    need(len(inputs.canonical(result)) <= inputs.MAX_MANIFEST_BYTES, "READER_MANIFEST_BUDGET")
    return result



def _reader_value(root, reference):
    """Decode the bound original reader manifest; no current layout credit."""
    inputs.reference(reference)
    value = inputs.strict_json(inputs.read_bound(root, reference))
    need(type(value) is dict and set(value) == {"schema", "scope", "toolchain", "pin", "modules", "files"}
         and value["schema"] == READER_SCHEMA and value["scope"] == READER_SCOPE,
         "READER_MANIFEST_FIELDS")
    return value


def _required_module_data(root, pinned, basis, required):
    """Read the actual source and olean group for an exact caller-derived domain.

    This is input data only. The ancestor/semantic owner must independently
    prove that this domain contains every required declaration and dependency.
    Package resolution and optional-part membership are checked on every call.
    """
    need(type(required) is set and 0 < len(required) <= inputs.MAX_MODULES
         and required <= set(basis["modules"]), "REQUIRED_MODULE_DOMAIN")
    selected = {"modules": {name: basis["modules"][name] for name in sorted(required)}}
    _refs, paths = _module_data(root, pinned, selected)
    current = {}
    for name, record in selected["modules"].items():
        parts = [ref for ref in record["artifacts"]
                 if ref["path"].endswith((".olean", ".olean.server", ".olean.private"))]
        need(parts and parts[0]["path"].endswith(".olean"), "REQUIRED_OLEAN_GROUP")
        base = inputs.resolve_file(root, pinned, parts[0])
        selected_paths = set(paths[name])
        for suffix in (".server", ".private"):
            candidate = Path(str(base) + suffix)
            need(candidate in selected_paths or not os.path.lexists(candidate),
                 "REQUIRED_OPTIONAL_PART_CHANGED:" + name)
        observed = []
        for reference in [record["source"], *parts]:
            path = inputs.resolve_file(root, pinned, reference)
            actual = inputs.read_file(path)[1]
            need(actual == {key: reference[key] for key in ("bytes", "sha256")},
                 "REQUIRED_SOURCE_OR_OLEAN_CHANGED:" + name)
            logical = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
            observed.append({"path": logical, **actual})
        current[name] = {"source": observed[0], "artifacts": observed[1:]}
    return current


def _reader_plan(root, reference):
    value = _reader_value(root, reference)
    pin, pinned = inputs.toolchain_root(root)
    need(value["toolchain"] == pin and value["pin"] == inputs.root_reference(root, root / "lean-toolchain"),
         "READER_TOOLCHAIN_PIN_CHANGED")
    paths, modules = _reader_layout(pinned)
    need(type(value["files"]) is list and value["modules"] == modules
         and all(inputs.reference(ref, located=True)["location"] == "toolchain" for ref in value["files"])
         and [inputs.resolve_file(root, pinned, ref) for ref in value["files"]] == paths,
         "READER_INPUT_SET_INCOMPLETE_OR_CHANGED")
    return value, pinned


@dataclass(frozen=True)
class _ReaderContext:
    """One call's validated reader selection; never native or cached authority."""
    root: Path
    reference: dict
    value: dict
    pinned: Path
    planning_owner: object | None = None
    _module_observations: dict = field(default_factory=dict, compare=False, repr=False)


def _context_module_observation(root, pinned, packages, name, *, context=None):
    """Reuse only a fully read fixed toolchain source in this live Windows call.

    Package candidates are deliberately searched on every request: a second
    package source can appear even while an earlier source remains held.
    The returned objects are data, not artifact hashes or native authority.
    """
    inputs.need(type(name) is str and inputs.MODULE.fullmatch(name), "MODULE_NAME")
    if context is None:
        return inputs._module_source_observation(root, pinned, packages, name)
    owner = inputs.planning_paths._current()
    need(type(context) is _ReaderContext and owner is not None
         and context.planning_owner is owner
         and context.root == Path(root).absolute() and context.pinned == Path(pinned).absolute(),
         "READER_CONTEXT_BINDING")
    reusable = owner.native is not None and name.partition(".")[0] in inputs.TOOLCHAIN_SOURCE_ROOTS
    cached = context._module_observations.get(name) if reusable else None
    if cached is not None:
        source, parts, observed, imports = cached
        inputs.need(observed["bytes"] <= inputs.MAX_SOURCE_BYTES, "FILE_SIZE")
        need(inputs.planning_paths._content_reference(source) == observed,
             "READER_MODULE_OBSERVATION_CHANGED")
    else:
        source, parts, observed, imports = inputs._module_source_observation(root, pinned, packages, name)
        if reusable:
            context._module_observations[name] = (source, tuple(parts), dict(observed), tuple(imports))
    return source, list(parts), dict(observed), list(imports)


def _reader_context(root, reference):
    root = inputs.plain(root)
    value, pinned = _reader_plan(root, reference)
    return _ReaderContext(root, dict(reference), value, pinned, inputs.planning_paths._current())


def _reader_context_values(root, reference, context):
    need(type(context) is _ReaderContext and context.root == Path(root).absolute()
         and context.reference == reference
         and context.planning_owner is inputs.planning_paths._current(), "READER_CONTEXT_BINDING")
    return context.value, context.pinned


def _reader_setup(value, pinned):
    arts = {}
    library = pinned / "lib/lean"
    for module, parts in value["modules"].items():
        base = str(library / module.replace(".", "/"))
        arts[module] = [[base + "." + suffix for suffix in group if suffix in parts]
                        for group in (("olean", "olean.server", "olean.private"), ("ir.sig", "ir"))]
    return {"name": "Main", "package": None, "isModule": False, "importArts": arts,
            "plugins": [], "dynlibs": [], "options": {}}


def reader_setup(root, *, reader_toolchain_reference):
    """Explicit every-toolchain-module selection; no workspace import or plugin."""
    return _reader_setup(*_reader_plan(inputs.plain(root), reader_toolchain_reference))


def _reader_refs(root, value, source):
    context = _reader_context(root, value["reader_toolchain"])
    return _reader_refs_from_context(root, value, source, context)


def _reader_refs_from_context(root, value, source, context):
    frozen, pinned = _reader_context_values(root, value["reader_toolchain"], context)
    setup = _reader_setup(frozen, pinned)
    need(inputs.read_bound(root, value["reader_setup"]) == inputs.canonical(setup), "READER_SETUP_NOT_DERIVED")
    refs = [*frozen["files"], *({"location": "repository", **ref} for ref in
            (frozen["pin"], value["reader_toolchain"], value["reader_setup"], source))]
    return inputs._ordered(refs), pinned


def verify_reader_environment(environment, pin):
    inputs.verify_environment(environment, pin)
    need(not any(environment.get(key) for key in ("LAKE", "LAKE_HOME", "LEAN_CC", "LEAN_AR",
         "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES")),
         "READER_ENVIRONMENT_OVERRIDE")


def _recipe(root, source, value, build_id, toolchain):
    need(type(build_id) is str and re.fullmatch(r"B-[A-Za-z0-9_-]+", build_id), "READER_BUILD_ID")
    toolchain = commands._toolchain_shape(toolchain)
    tools = {name: toolchain["tools"][name]["path"] for name in ("lake", "lean")}
    workspace = ".coord/header_bootstrap/" + build_id
    return {"schema": RECIPE_SCHEMA, "build_id": build_id, "workspace": workspace,
            "source": source, "reader_toolchain": value["reader_toolchain"],
            "reader_setup": value["reader_setup"], "toolchain": toolchain,
            "actual_command": [tools["lake"], "--dir", str(Path(root) / workspace), "env", tools["lean"],
                str(Path(root) / source["path"]), "--setup", str(Path(root) / value["reader_setup"]["path"])]}


def execution_recipe(root, selection, *, build_id):
    """Fixed isolated Lake env; the native caller exclusively reserves the directory."""
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    toolchain = commands._current_toolchain(root)
    need(toolchain["pinned"] == pin == selection["toolchain"], "READER_RECIPE_TOOLCHAIN")
    selected = {inputs.resolve_file(root, pinned, ref): ref for ref in selection["reader_files"]}
    for ref in toolchain["tools"].values():
        expected = selected.get(Path(ref["path"]))
        need(expected is not None and all(ref[key] == expected[key] for key in ("bytes", "sha256")),
             "READER_EXECUTABLE_NOT_FROZEN")
    return _recipe(root, selection["source"], selection["binding"], build_id, toolchain)




def plan(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Derive fixed reader/data inputs; all candidate modules are queried once.

    Query and source files must contain the exact renderer bytes, including LF
    newlines. Main should write render_source(query).encode('utf-8') as bytes.
    The separately frozen full toolchain snapshot and exact setup bind the reader
    without conferring mathematical L2 qualification on any selected artifact.
    """
    _target(build_kind, target, source_fingerprint)
    value = binding(binding_value)
    need(target not in {value[key]["path"] for key in REFERENCE_FIELDS}, "OBSERVER_INPUT_ALIAS")
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    verify_reader_environment(os.environ if environment is None else environment, pin)
    basis = _basis(root, value)
    need(pin == basis["toolchain"], "FROZEN_TOOLCHAIN_PIN")
    query_raw = inputs.read_bound(root, value["query"], limit=MAX_QUERY_BYTES)
    query = graph.strict_json(query_raw, limit=MAX_QUERY_BYTES)
    graph._query_shape(query)
    expected = graph.render_query(root, basis_reference=value["basis"], roots=sorted(basis["modules"]),
                                  compact=query["schema"] == graph.QUERY_SCHEMA_V2)
    need(query == expected and query_raw == graph.canonical(query),
         "QUERY_NOT_FIXED_CANONICAL_RENDER")
    path = inputs.source_path(root, build_kind, target)
    raw, observed = inputs.read_file(path, limit=graph.MAX_READER_BYTES, retain=True)
    query_file = str(root / value["query"]["path"]) if query["schema"] == graph.QUERY_SCHEMA_V2 else None
    need(raw == graph.render_source(query, query_file=query_file).encode("utf-8")
         and observed["sha256"] == source_fingerprint,
         "OBSERVER_NOT_FIXED_RENDER")
    source = {"path": target, **observed}
    reader_refs, _pinned = _reader_refs(root, value, source)
    refs = inputs._ordered([*_data_refs(root, pinned, value, basis, source), *reader_refs])
    description = _description(value, build_kind, target, source, pin, graph.digest(query), refs, reader_refs)
    return {**description, "selection_sha256": _digest(description),
            "paths": [inputs.resolve_file(root, pinned, ref) for ref in refs]}


def guard_selection(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Derive one complete native selection; the caller must retain and SHA every entry.

    This returns no content qualification. Unlike the standalone strict plan,
    it does not read each large artifact before the native guard reads the same
    file again. No caller-provided selection or already-validated flag is accepted.
    The returned entries are process-local, never a Worker or IPC authority.
    """
    _target(build_kind, target, source_fingerprint)
    value = binding(binding_value)
    need(target not in {value[key]["path"] for key in REFERENCE_FIELDS}, "OBSERVER_INPUT_ALIAS")
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    verify_reader_environment(os.environ if environment is None else environment, pin)
    basis = _basis(root, value)
    need(pin == basis["toolchain"], "FROZEN_TOOLCHAIN_PIN")
    query_raw = inputs.read_bound(root, value["query"], limit=MAX_QUERY_BYTES)
    query = graph.strict_json(query_raw, limit=MAX_QUERY_BYTES)
    need(query_raw == graph.canonical(query), "QUERY_BINDING")
    _query_binding(root, pinned, value, basis, query)
    raw, observed = inputs.read_file(inputs.source_path(root, build_kind, target),
                                     limit=graph.MAX_READER_BYTES, retain=True)
    query_file = str(root / value["query"]["path"]) if query["schema"] == graph.QUERY_SCHEMA_V2 else None
    need(raw == graph.render_source(query, query_file=query_file).encode("utf-8")
         and observed["sha256"] == source_fingerprint,
         "OBSERVER_NOT_FIXED_RENDER")
    source = {"path": target, **observed}
    reader_refs, _pinned = _reader_refs(root, value, source)
    refs = inputs._ordered([*_data_refs(root, pinned, value, basis, source), *reader_refs])
    description = _description(value, build_kind, target, source, pin, graph.digest(query), refs, reader_refs)
    paths = [inputs.resolve_file(root, pinned, ref) for ref in refs]
    selected = {**description, "selection_sha256": _digest(description), "paths": paths}
    return selected, list(zip(paths, refs, strict=True))


def guard_entries(root, selection):
    """Independently rederive externally supplied selections; never trust their digest alone."""
    fields = {"schema", "scope", "binding", "build_kind", "target", "source", "toolchain",
              "query_sha256", "files", "file_count", "bytes", "compilation_closure_qualified",
              "mathematical_acceptance", "selection_sha256", "paths", "reader_files", "reader_set_sha256"}
    need(type(selection) is dict and set(selection) == fields, "SELECTION_FIELDS")
    source = inputs.reference(selection["source"])
    need(source["path"] == selection["target"], "SELECTION_SOURCE_TARGET")
    inputs.read_bound(root, source, limit=graph.MAX_READER_BYTES)
    derived, entries = guard_selection(root, binding_value=selection["binding"],
        build_kind=selection["build_kind"], target=selection["target"],
        source_fingerprint=source["sha256"], environment={})
    need(type(selection["file_count"]) is int and type(selection["bytes"]) is int
         and selection["compilation_closure_qualified"] is False
         and selection["mathematical_acceptance"] is False
         and all(selection[key] == derived[key] for key in fields - {"paths"}),
         "DERIVED_DATA_SELECTION_CHANGED")
    need(type(selection["paths"]) is list and selection["paths"] == derived["paths"],
         "DERIVED_NATIVE_PATHS_CHANGED")
    return entries


def verify_files(root, selection, *, recipe=None):
    """Current content observation only; actual retained native interval is separate."""
    for path, ref in guard_entries(root, selection):
        observed = inputs.read_file(path)[1]
        need(observed == {key: ref[key] for key in ("bytes", "sha256")}, "DATA_CONTENT_CHANGED:" + ref["path"])
    return _observation_summary(root, selection, recipe=recipe)


def _observation_summary(root, selection, *, recipe=None):
    """Standalone current validation; native guard reuse has a separate live owner."""
    if recipe is not None:
        need(recipe == execution_recipe(root, selection, build_id=recipe["build_id"]), "CURRENT_READER_RECIPE_CHANGED")
    return _observation_fields(selection, recipe=recipe)


def _observation_fields(selection, *, recipe=None):
    """Only format unpaid fields; this pure function establishes no custody."""
    result = {"schema": OBSERVATION_SCHEMA, "scope": SCOPE, "current": True,
            "binding": selection["binding"], "source": selection["source"],
            "toolchain": selection["toolchain"], "query_sha256": selection["query_sha256"],
            "selection_sha256": selection["selection_sha256"],
            "file_count": selection["file_count"], "bytes": selection["bytes"],
            "native_input_interval_qualified": False,
            "compilation_closure_qualified": False, "mathematical_acceptance": False}
    if recipe is not None:
        result["reader_tcb_observation"] = {"schema": "LEAN_ARTIFACT_HEADER_READER_TCB_OBSERVATION_V1",
            "scope": READER_SCOPE, "current": True, "source": selection["source"],
            "reader_toolchain": selection["binding"]["reader_toolchain"],
            "reader_setup": selection["binding"]["reader_setup"], "recipe": recipe,
            "input_set_sha256": selection["reader_set_sha256"], "file_count": len(selection["reader_files"]),
            "bytes": sum(ref["bytes"] for ref in selection["reader_files"]),
            "native_input_interval_qualified": False, "mathematical_acceptance": False}
    return result


def recorded_recipe(root, job, value, recorded):
    """Keep this public entry restricted to its original typed data contract."""
    return _recorded_recipe_contract(root, job, binding(value), recorded)
