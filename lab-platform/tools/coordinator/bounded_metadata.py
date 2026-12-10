"""Fixed, bounded metadata observation; no kernel, semantic or Main acceptance.

The existing bounded inspector supplies the complete Expr/Level codec. This
version emits exact types only for the requested declarations, and a compact
transitive type/body/kernel-structure dependency graph for their ancestors.
Cycles caused by inductives and constructors are legal. No proof is rendered.

The caller must qualify the real native run, fixed source, stdout, complete
input selection and checked parent provenance before using this observation.
In particular collectAxioms uses imported artifact metadata in the pinned Lean;
an accepted whitelist is not independent evidence of that artifact's origin.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import build_input_manifest as inputs
import theorem_tree as codec
import bounded_semantic_compact as compact_semantic
import bounded_inspection_contract as compact_contract
import scoped_native_runtime as compact_runtime_identity

from metadata_source import (
    CAPS,
    SEMANTIC_OBSERVER_QUERY_SCHEMA,
    SEMANTIC_OBSERVER_PACKAGE_SCHEMA,
    SEMANTIC_OBSERVER_OBSERVATION_SCHEMA,
    SEMANTIC_OBSERVER_LIMITS,
    semantic_observer_query,
    COMPACT_WIRE_SCHEMA,
    DECLARATION_WIRE_FIELDS,
    compact_wire_selected,
    query_with_compact_wire,
    COMPANION_ENCODING,
    COMPANION_QUERY_SCHEMA,
    COMPANION_QUERY_SCHEMAS,
    ALL_COMPANION_QUERY_SCHEMAS,
    FULL_SCOPE_COMPANION_QUERY_SCHEMA,
    FULL_SCOPE_COMPANION_SCHEMA,
    full_local_import_scope_v3,
    local_module_scope_v3,
    query_with_full_scope_companion,
    COMPANION_SCHEMA,
    DRIVER_TEMPLATE,
    FQN,
    MODULE,
    MetadataError,
    QUERY_SCHEMA,
    REGION_COMPANION_HELPER,
    REGION_COMPANION_QUERY_SCHEMA,
    _checked_data_query,
    _data_query,
    _render_data_source,
    _render_source,
    _scope,
    checked_query,
    local_module_scope,
    need,
    query,
    query_with_companion,
    render_source,
)


# Fixed Lean code is governed by this Python module's retained source SHA.


SCHEMA = "LEAN_BOUNDED_METADATA_OBSERVATION_V1"
WIRE_SCHEMA = "LEAN_BOUNDED_METADATA_WIRE_V1"
ASSURANCE = "LOADED_ENVIRONMENT_OBSERVATION_NOT_CERTIFICATION"
MODE = "TYPE_BODY_AND_KERNEL_STRUCTURE"
NAME_CODEC = "RAW_DOTTED_NAME_WITH_EXACT_COMPONENTS_V1"
DATA_OBSERVATION_SCHEMA = "LEAN_BOUNDED_METADATA_DATA_OBSERVATION_V1"
STANDARD_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
PREFIXES = {kind: "FPG_METADATA_" + tag + "_V1 " for kind, tag in
            (("header", "HEADER"), ("module", "MODULE"), ("declaration", "DECL"),
             ("target", "TARGET"), ("footer", "FOOTER"))}
EDGE_FIELDS = ("type_dependencies", "body_dependencies", "structural_dependencies")
COUNTS = ("type_scan_nodes", "body_scan_nodes", "rule_scan_nodes")
DECL_FIELDS = {"name", "name_components", "declaration_kind", "declaring_module",
    "unsafe", "partial", "body_status", "dependencies", *EDGE_FIELDS, *COUNTS}
TARGET_FIELDS = {"name", "declaring_module", "level_parameters", "type_expr",
                 "type_display", "type_display_authoritative", "axioms"}


# V3 reads the actual files retained by Lean's imported environment. The pinned
# Lean frontend itself uses CompactedRegion.filePath to recover loaded artifacts.
# It does not consult or modify LEAN_PATH and does not reconstruct expected paths.


























def metadata_prefixes(query_value):
    return ({k: v.replace("_V1 ", "_V2 ") for k, v in PREFIXES.items()}
            if compact_wire_selected(query_value) else PREFIXES)


def encode_declaration_wire_v2(row):
    """Pure diagnostic encoder; the native renderer compares exact Name arrays."""
    need(type(row) is dict and set(row) == DECL_FIELDS, "COMPACT_DECLARATION_FIELDS")
    need(all(type(row[k]) is list for k in (*EDGE_FIELDS, "dependencies")), "COMPACT_EDGE_LIST")
    return [0 if k in EDGE_FIELDS and row[k] == row["dependencies"] else row[k]
            for k in DECLARATION_WIRE_FIELDS]


def decode_declaration_wire_v2(value):
    need(type(value) is list and len(value) == len(DECLARATION_WIRE_FIELDS), "COMPACT_DECLARATION_SLOTS")
    row = dict(zip(DECLARATION_WIRE_FIELDS, value))
    need(type(row["dependencies"]) is list, "COMPACT_DEPENDENCIES_LIST")
    for key in EDGE_FIELDS:
        slot = row[key]
        if type(slot) is int and slot == 0:
            row[key] = list(row["dependencies"])
        else:
            need(type(slot) is list, "COMPACT_EDGE_REFERENCE")
    return row


def _names(value, label):
    codec.name_list(value, label, sorted_required=False)
    return sorted(value)


def _header(row, q):
    expected = {"schema": WIRE_SCHEMA, "query_sha256": codec.digest(q), "limits": q["limits"],
        "exports": q["fqns"], "target_module": q["target_module"], "type_codec": codec.TYPE_CODEC,
        "name_codec": NAME_CODEC, "dependency_mode": MODE, "assurance": ASSURANCE}
    if compact_wire_selected(q):
        expected.update(schema=COMPACT_WIRE_SCHEMA, wire_encoding=q["wire_encoding"])
    need(row == expected, "HEADER_QUERY_BINDING")


def _module(row, expected_imports):
    need(set(row) == {"module", "has_data", "is_module", "imports"}, "MODULE_FIELDS")
    name = row["module"]
    need(type(name) is str and name in expected_imports and row["has_data"] is True
         and type(row["is_module"]) is bool and type(row["imports"]) is list, "MODULE_BINDING")
    for entry in row["imports"]:
        need(type(entry) is dict and set(entry) == {"module", "import_all", "exported", "meta"},
             "IMPORT_FIELDS")
        need(entry["module"] in expected_imports
             and all(type(entry[k]) is bool for k in ("import_all", "exported", "meta")), "IMPORT_BINDING")
    # Lean's actual module header retains repeated imports (including implicit
    # and explicit Init). Multiplicity adds no dependency. Preserve every raw
    # row; the exact unique module graph below remains the authority boundary.
    need({x["module"] for x in row["imports"]} == set(expected_imports[name]), "ACTUAL_MODULE_IMPORT_DRIFT")
    return name


def _declaration(row, modules, limits):
    need(set(row) == DECL_FIELDS, "DECLARATION_FIELDS")
    name, kind = row["name"], row["declaration_kind"]
    need(type(name) is str and name and codec.name_text(row["name_components"]) == name,
         "DECLARATION_NAME_COMPONENTS")
    need(row["declaring_module"] in modules and kind in codec.KINDS, "DECLARATION_ORIGIN_OR_KIND")
    need(row["unsafe"] is False and row["partial"] is False, "UNSAFE_OR_PARTIAL_DECLARATION")
    present = kind in {"definition", "theorem", "opaque"}
    need(row["body_status"] == ("PRESENT" if present else "NO_BODY"), "BODY_PRESENCE")
    for field in (*EDGE_FIELDS, "dependencies"):
        row[field] = _names(row[field], field)
    need(row["dependencies"] == sorted(set().union(*(row[k] for k in EDGE_FIELDS))), "DEPENDENCY_UNION")
    need(len(row["dependencies"]) <= limits["max_dependencies"], "DEPENDENCY_BUDGET")
    need(present or not row["body_dependencies"], "BODY_EDGE_WITHOUT_BODY")
    need(kind in {"inductive", "constructor", "recursor"} or not row["structural_dependencies"],
         "UNEXPECTED_STRUCTURAL_EDGE")
    need(all(type(row[k]) is int and 0 <= row[k] <= limits["max_expression_nodes"] for k in COUNTS),
         "SCAN_NODE_BUDGET")
    need(row["type_scan_nodes"] > 0 and (row["body_scan_nodes"] > 0 if present
         else row["body_scan_nodes"] == 0), "SCAN_COMPLETENESS")
    need(kind == "recursor" or row["rule_scan_nodes"] == 0, "UNEXPECTED_RULE_SCAN")
    need(kind != "axiom" or name in STANDARD_AXIOMS, "UNAPPROVED_AXIOM:" + name)
    return name


def _target(row, declarations, q):
    need(set(row) == TARGET_FIELDS and row["name"] in q["fqns"], "TARGET_FIELDS")
    name = row["name"]
    need(name in declarations and row["declaring_module"] == q["target_module"]
         == declarations[name]["declaring_module"], "TARGET_DECLARING_MODULE")
    need(declarations[name]["body_status"] == "PRESENT", "TARGET_WITHOUT_PROOF_OR_DEFINITION")
    params = row["level_parameters"]
    need(type(params) is list, "LEVEL_PARAMETERS")
    for part in params:
        codec.name_parts(part)
        need(bool(part), "EMPTY_LEVEL_PARAMETER")
    declared = {codec.canonical(part) for part in params}
    need(len(declared) == len(params), "DUPLICATE_LEVEL_PARAMETER")
    exact = codec.validate_expr(row["type_expr"], q["limits"])
    need(exact["universes"] <= declared, "UNDECLARED_TYPE_UNIVERSE")
    need(exact["constants"] == declarations[name]["type_dependencies"], "TYPE_DEPENDENCY_DRIFT")
    need(type(row["type_display"]) is str and row["type_display"].strip()
         and row["type_display_authoritative"] is False, "NONAUTHORITATIVE_TYPE_DISPLAY")
    row["axioms"] = _names(row["axioms"], "AXIOMS")
    need(set(row["axioms"]) <= STANDARD_AXIOMS, "UNAPPROVED_COLLECT_AXIOMS:" + name)
    row["type_expr_sha256"] = codec.digest({"codec": codec.TYPE_CODEC,
        "level_parameters": params, "expression": row["type_expr"]})
    row["type_binder_inventory"] = codec.type_binder_inventory(row["type_expr"], params)
    return name


def _reachable(declarations, starts):
    todo, seen = list(starts), set()
    while todo:
        name = todo.pop()
        if name not in seen:
            need(name in declarations, "MISSING_TRANSITIVE_DECLARATION:" + name)
            seen.add(name)
            todo.extend(declarations[name]["dependencies"])
    return seen


def _complete(footer, declarations, targets, q):
    need(footer is not None and set(footer) == {"schema", "declarations", "count",
         "expression_nodes", "dependency_edges", "complete"}, "FOOTER_FIELDS")
    need(footer["schema"] == "LEAN_BOUNDED_METADATA_COMPLETE_V1" and footer["complete"] is True
         and type(footer["count"]) is int and footer["count"] == len(declarations)
         and _names(footer["declarations"], "FOOTER_NAMES") == sorted(declarations), "FOOTER_COVERAGE")
    expression_nodes = sum(sum(row[k] for k in COUNTS) for row in declarations.values())
    edges = sum(len(row["dependencies"]) for row in declarations.values())
    need(type(footer["expression_nodes"]) is int and type(footer["dependency_edges"]) is int
         and footer["expression_nodes"] == expression_nodes <= q["limits"]["max_total_expression_nodes"]
         and footer["dependency_edges"] == edges <= q["limits"]["max_total_dependencies"], "TOTAL_SCAN_COUNTS")
    need(set(targets) == set(q["fqns"]) and _reachable(declarations, q["fqns"]) == set(declarations),
         "INCOMPLETE_OR_UNRELATED_DECLARATIONS")
    for name, target in targets.items():
        ancestors = _reachable(declarations, [name])
        axioms = {n for n in ancestors if declarations[n]["declaration_kind"] == "axiom"}
        need(set(target["axioms"]) <= axioms <= STANDARD_AXIOMS, "AXIOM_GRAPH_MISMATCH")
        target["closure_axioms"] = sorted(axioms)
        target["structural_extra_axioms"] = sorted(axioms - set(target["axioms"]))
        target["transitive_declarations"] = sorted(ancestors)


def parse_output(raw, *, query_value, expected_imports):
    """Parse exact metadata and complete graph; native qualification is external."""
    if type(query_value) is dict and query_value.get("schema") == SEMANTIC_OBSERVER_QUERY_SCHEMA:
        return _parse_semantic_observer_output(raw, query_value=query_value,
            expected_imports=expected_imports)
    checked_query(query_value)
    if query_value["schema"] == FULL_SCOPE_COMPANION_QUERY_SCHEMA:
        return _parse_full_scope_companion_output(raw, query_value=query_value, expected_imports=expected_imports)
    if query_value["schema"] in COMPANION_QUERY_SCHEMAS:
        return _parse_companion_output(raw, query_value=query_value, expected_imports=expected_imports)
    return _parse_data_output(raw, query_value=query_value, expected_imports=expected_imports)


def _companion_segments(raw, limits, *, footer_prefix="FPG_METADATA_FOOTER_V1 "):
    need(type(raw) is str and len(raw.encode("utf-8")) <= limits["max_batch_bytes"], "RAW_BATCH_BUDGET")
    first, second, begun, complete = [], [], False, False
    for line in raw.splitlines(keepends=True):
        if line.startswith(codec.PREFIXES["header"]):
            need(complete and not begun, "COMPANION_SEGMENT_ORDER")
            begun = True
        if begun:
            need(not line.startswith(("FPG_METADATA_", "FPG_ENV_", "FPG_RESOLVER_")),
                 "COMPANION_MIXED_WIRE")
            second.append(line)
        else:
            need(not line.startswith("FPG_BOUNDED_"), "COMPANION_SEGMENT_ORDER")
            if line.startswith(footer_prefix):
                complete = True
            first.append(line)
    need(begun and complete and second, "COMPANION_SEGMENT_MISSING")
    return "".join(first), "".join(second)


def _parse_companion_output(raw, *, query_value, expected_imports):
    item = query_value["semantic_inspection"]
    need(item["scope_modules"] == local_module_scope(query_value["target_module"], expected_imports),
         "COMPANION_LOCAL_IMPORT_CLOSURE")
    first, second = _companion_segments(raw, query_value["limits"],
        footer_prefix=metadata_prefixes(query_value)["footer"])
    observed = _parse_data_output(first, query_value=query_value, expected_imports=expected_imports)
    actual = codec.parse_output(second, expected_exports=item["exports"],
        expected_scope=item["scope_modules"], limits=item["limits"])
    for module, row in actual["modules"].items():
        need(row["imports"] == observed["modules"][module]["imports"], "COMPANION_ACTUAL_IMPORT_DRIFT")
    for name, row in actual["declarations"].items():
        graph = observed["declarations"].get(name)
        need(graph is not None and all(row[k] == graph[k] for k in
             ("name_components", "declaring_module", "declaration_kind", "body_status",
              "type_dependencies", "body_dependencies", "type_scan_nodes", "body_scan_nodes")),
             "COMPANION_DECLARATION_GRAPH_DRIFT:" + name)
        need(set(row["axioms"]) <= STANDARD_AXIOMS, "COMPANION_UNAPPROVED_AXIOM:" + name)
        if name in observed["targets"]:
            target = observed["targets"][name]
            need(all(row[k] == target[k] for k in ("type_expr", "level_parameters", "axioms")),
                 "COMPANION_TARGET_TYPE_DRIFT:" + name)
    need(all(actual["declarations"][n]["declaring_module"] == query_value["target_module"]
             for n in item["exports"]), "COMPANION_TARGET_ORIGIN")
    return {**observed, "raw_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "raw_bytes": len(raw.encode("utf-8")), "metadata_segment_sha256": observed["raw_sha256"],
        "semantic_inspection": actual, "semantic_segment_bytes": len(second.encode("utf-8"))}


def _parse_full_scope_companion_output(raw, *, query_value, expected_imports):
    item = query_value["semantic_inspection"]
    need(item["scope_modules"] == full_local_import_scope_v3(query_value["target_module"], expected_imports),
         "COMPANION_LOCAL_IMPORT_CLOSURE")
    first, second = _companion_segments(raw, query_value["limits"],
        footer_prefix=metadata_prefixes(query_value)["footer"])
    observed = _parse_data_output(first, query_value=query_value, expected_imports=expected_imports)
    actual = codec.parse_output(second, expected_exports=item["exports"],
        expected_scope=item["scope_modules"], limits=item["limits"])
    for module, row in actual["modules"].items():
        need(row["imports"] == observed["modules"][module]["imports"], "COMPANION_ACTUAL_IMPORT_DRIFT")
    for name, row in actual["declarations"].items():
        graph = observed["declarations"].get(name)
        need(graph is not None and all(row[k] == graph[k] for k in
             ("name_components", "declaring_module", "declaration_kind", "body_status",
              "type_dependencies", "body_dependencies", "type_scan_nodes", "body_scan_nodes")),
             "COMPANION_DECLARATION_GRAPH_DRIFT:" + name)
        need(set(row["axioms"]) <= STANDARD_AXIOMS, "COMPANION_UNAPPROVED_AXIOM:" + name)
        if name in observed["targets"]:
            target = observed["targets"][name]
            need(all(row[k] == target[k] for k in ("type_expr", "level_parameters", "axioms")),
                 "COMPANION_TARGET_TYPE_DRIFT:" + name)
    need(all(actual["declarations"][n]["declaring_module"] in item["scope_modules"]
             for n in item["exports"])
         and all(actual["declarations"][n]["declaring_module"] == query_value["target_module"]
                 for n in query_value["fqns"]), "FULL_COMPANION_ACTUAL_ROOT_ORIGIN")
    return {**observed, "raw_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "raw_bytes": len(raw.encode("utf-8")), "metadata_segment_sha256": observed["raw_sha256"],
        "semantic_inspection": actual, "semantic_segment_bytes": len(second.encode("utf-8"))}


def _parse_data_output(raw, *, query_value, expected_imports):
    """Shared strict wire checks without any task, production or native authority."""
    q = _checked_data_query(query_value)
    need(type(expected_imports) is dict, "EXPECTED_IMPORTS")
    scope = _scope(sorted(expected_imports))
    scope_set = set(scope)
    need(q["target_module"] in scope_set, "TARGET_MODULE_SCOPE")
    for names in expected_imports.values():
        need(type(names) is list and len(names) == len(set(names))
             and set(names) <= scope_set, "EXPECTED_IMPORT_CLOSURE")
    limits = q["limits"]
    need(type(raw) is str and len(raw.encode("utf-8")) <= limits["max_batch_bytes"], "RAW_BATCH_BUDGET")
    header = footer = None
    prefixes = metadata_prefixes(q)
    modules, declarations, targets = {}, {}, {}
    for line in raw.splitlines():
        hit = next(((k, p) for k, p in prefixes.items() if line.startswith(p)), None)
        if hit is None:
            need(not line.startswith(("FPG_METADATA_", "FPG_BOUNDED_", "FPG_ENV_", "FPG_RESOLVER_")),
                 "MIXED_OR_UNKNOWN_WIRE")
            continue
        kind, prefix = hit
        need(footer is None, "TRAILING_WIRE_AFTER_FOOTER")
        need(len((line + "\n").encode("utf-8")) <= limits["max_record_bytes"], "RAW_RECORD_BUDGET")
        row = codec.strict_json(line[len(prefix):])
        if compact_wire_selected(q) and kind == "declaration":
            row = decode_declaration_wire_v2(row)
        need(type(row) is dict, "WIRE_OBJECT")
        if compact_wire_selected(q) and kind == "footer":
            need(row.get("schema") == "LEAN_BOUNDED_METADATA_COMPLETE_V2", "COMPACT_FOOTER_SCHEMA")
            row = {**row, "schema": "LEAN_BOUNDED_METADATA_COMPLETE_V1"}
        if kind == "header":
            need(header is None and not modules and not declarations, "HEADER_ORDER_OR_DUPLICATE")
            _header(row, q)
            header = row
            continue
        need(header is not None, "HEADER_MISSING")
        if kind == "module":
            need(not declarations and not targets, "MODULE_ORDER")
            name = _module(row, expected_imports)
            need(name not in modules, "DUPLICATE_MODULE")
            modules[name] = row
        elif kind == "declaration":
            # The first declaration seals the module phase: MODULE_ORDER above
            # rejects every later module, so this exact set cannot change.
            if not declarations:
                need(set(modules) == scope_set, "INCOMPLETE_MODULES")
            name = _declaration(row, modules, limits)
            need(name not in declarations and len(declarations) < limits["max_declarations"],
                 "DECLARATION_DUPLICATE_OR_BUDGET")
            declarations[name] = row
        elif kind == "target":
            name = _target(row, declarations, q)
            need(name not in targets, "DUPLICATE_TARGET")
            targets[name] = row
        else:
            footer = row
    need(header is not None and set(modules) == scope_set, "INCOMPLETE_MODULES")
    _complete(footer, declarations, targets, q)
    return {"schema": SCHEMA, "query": q, "modules": modules, "declarations": declarations,
        "targets": targets, "footer": footer, "raw_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "raw_bytes": len(raw.encode("utf-8")),
        "declaration_graph_sha256": codec.digest(declarations), "assurance": ASSURANCE,
        "native_execution_qualified": False, "mathematical_acceptance": False,
        "semantic_review": "PENDING_INDEPENDENT_REVIEW", "main_settlement": "NOT_SETTLED"}


def bind_input_fingerprints(observation, *, manifest_reference, manifest_raw, basis_raw):
    """Join hashes already present in the input selection, without paying lineage.

    No current file IO or native evidence is verified here. Main must supply the
    exact separately validated observer manifest, including the leaf's output.
    """
    need(type(observation) is dict and observation.get("schema") == SCHEMA
         and observation.get("mathematical_acceptance") is False, "OBSERVATION_SCHEMA")
    inputs.reference(manifest_reference)
    need(type(manifest_raw) is bytes and 0 < len(manifest_raw) <= inputs.MAX_MANIFEST_BYTES
         and len(manifest_raw) == manifest_reference["bytes"]
         and hashlib.sha256(manifest_raw).hexdigest() == manifest_reference["sha256"], "MANIFEST_RAW_BINDING")
    manifest = inputs.strict_json(manifest_raw)
    need(type(manifest) is dict and manifest.get("schema") == inputs.SCHEMA
         and manifest.get("build_kind") == "LEAN_FILE", "OBSERVER_INPUT_MANIFEST")
    ref = inputs.reference(manifest.get("basis"))
    need(type(basis_raw) is bytes and 0 < len(basis_raw) <= inputs.MAX_MANIFEST_BYTES
         and len(basis_raw) == ref["bytes"] and hashlib.sha256(basis_raw).hexdigest() == ref["sha256"],
         "BASIS_RAW_BINDING")
    basis = inputs.strict_json(basis_raw)
    need(type(basis) is dict and basis.get("schema") == inputs.BASIS_SCHEMA
         and basis.get("scope") == inputs.BASIS_SCOPE and basis.get("toolchain") == manifest.get("toolchain")
         and type(basis.get("modules")) is dict, "FROZEN_BASIS_SCHEMA")
    need(set(basis["modules"]) == set(observation["modules"])
         and manifest.get("module_closure") == sorted(basis["modules"]), "BASIS_MODULE_COVERAGE")
    files = manifest.get("files")
    need(type(files) is list and 0 < len(files) <= inputs.MAX_FILES, "MANIFEST_FILES")
    indexed = {}
    for item in files:
        inputs.reference(item, located=True)
        key = (item["location"], item["path"])
        need(key not in indexed, "FILE_REFERENCE_ALIAS")
        indexed[key] = item
    required = [manifest["source"], {"location": "repository", **ref}]
    for key in ("root_inputs", "toolchain_files"):
        need(type(basis.get(key)) is list and basis[key], "BASIS_FIXED_INPUTS:" + key)
        required.extend(basis[key])
    for module, record in basis["modules"].items():
        need(type(record) is dict and set(record) == {"source", "imports", "artifacts"}
             and type(record["artifacts"]) is list and record["artifacts"], "BASIS_MODULE_FIELDS")
        need(set(record["imports"]) == {x["module"] for x in observation["modules"][module]["imports"]},
             "BASIS_ACTUAL_IMPORT_JOIN")
        required.extend([record["source"], *record["artifacts"]])
    for item in required:
        inputs.reference(item, located=True)
        need(indexed.get((item["location"], item["path"])) == item, "DEPENDENCY_FILE_OMITTED_OR_CHANGED")
    target_module = observation["query"]["target_module"]
    return {"schema": "LEAN_METADATA_INPUT_FINGERPRINT_JOIN_V1", "basis": ref,
        "manifest": manifest_reference, "toolchain": manifest["toolchain"],
        "module_count": len(basis["modules"]), "module_fingerprints_sha256": codec.digest(basis["modules"]),
        "target_inputs": basis["modules"][target_module], "root_inputs": basis["root_inputs"],
        "toolchain_input_set_sha256": codec.digest(basis["toolchain_files"]), "file_count": len(files),
        "selected_bytes": sum(item["bytes"] for item in files),
        "source_artifact_lineage": "REQUIRES_EXISTING_TRUSTED_PARENT_EVIDENCE",
        "current_files_verified": False, "native_execution_qualified": False,
        "mathematical_acceptance": False}


SUMMARY_SCHEMA = "LEAN_BOUNDED_METADATA_SUMMARY_V1"
SUMMARY_SCHEMA_V2 = "LEAN_BOUNDED_METADATA_SUMMARY_V2"


def compact_summary(observation, *, stdout_reference, input_binding, summary_schema=SUMMARY_SCHEMA):
    """Reference complete original evidence; V1 stays byte-compatible.

    V2 leaves complete type Expr and non-authoritative display text in the
    SHA-bound original target records. It does not introduce a proof cache or
    alter parsing, native currentness, semantic review or kernel obligations.
    """
    if type(observation) is dict and observation.get("schema") == SEMANTIC_OBSERVER_OBSERVATION_SCHEMA:
        return _semantic_observer_summary(observation, stdout_reference=stdout_reference,
            input_binding=input_binding)
    need(summary_schema in {SUMMARY_SCHEMA, SUMMARY_SCHEMA_V2}, "SUMMARY_SCHEMA")
    inputs.reference(stdout_reference)
    need(type(observation) is dict and observation.get("schema") == SCHEMA
         and observation.get("mathematical_acceptance") is False
         and stdout_reference["sha256"] == observation.get("raw_sha256")
         and stdout_reference["bytes"] == observation.get("raw_bytes"), "RAW_OBSERVATION_REFERENCE")
    need(type(input_binding) is dict
         and input_binding.get("schema") in {"LEAN_METADATA_INPUT_FINGERPRINT_JOIN_V1", "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1"}
         and input_binding.get("current_files_verified") is False
         and input_binding.get("native_execution_qualified") is False
         and input_binding.get("mathematical_acceptance") is False, "INPUT_JOIN_NOT_AUTHORITY")
    need(observation["declaration_graph_sha256"] == codec.digest(observation["declarations"]),
         "DECLARATION_GRAPH_CHANGED")
    targets = {}
    if summary_schema == SUMMARY_SCHEMA_V2:
        need(set(observation["targets"]) == set(observation["query"]["fqns"]), "SUMMARY_TARGET_SCOPE")
    for name, row in observation["targets"].items():
        omitted = {"transitive_declarations"}
        if summary_schema == SUMMARY_SCHEMA_V2:
            need(row["name"] == name and row["declaring_module"] == observation["declarations"][name]["declaring_module"],
                 "SUMMARY_TARGET_IDENTITY")
            need(row["type_expr_sha256"] == codec.digest({"codec": codec.TYPE_CODEC,
                "level_parameters": row["level_parameters"], "expression": row["type_expr"]}),
                 "SUMMARY_TARGET_TYPE_CHANGED")
            need(row["type_binder_inventory"] == codec.type_binder_inventory(row["type_expr"], row["level_parameters"]),
                 "SUMMARY_TARGET_BINDERS_CHANGED")
            need(type(row["type_display"]) is str and row["type_display"].strip()
                 and row["type_display_authoritative"] is False, "NONAUTHORITATIVE_TYPE_DISPLAY")
            omitted.update(("type_expr", "type_display"))
        targets[name] = {key: value for key, value in row.items() if key not in omitted}
        if summary_schema == SUMMARY_SCHEMA_V2:
            display = row["type_display"].encode("utf-8")
            targets[name].update(complete_record_location="BOUND_STDOUT_TARGET_RECORD_BY_NAME",
                type_display_bytes=len(display), type_display_sha256=hashlib.sha256(display).hexdigest())
        targets[name].update(declaration_kind=observation["declarations"][name]["declaration_kind"],
            transitive_declaration_count=len(row["transitive_declarations"]),
            transitive_declarations_sha256=codec.digest(row["transitive_declarations"]))
    result = {"schema": summary_schema, "query": observation["query"],
        "targets": targets, "stdout": stdout_reference, "inputs": input_binding,
        "declaration_graph_sha256": observation["declaration_graph_sha256"],
        "declaration_count": len(observation["declarations"]),
        "complete_graph_location": "BOUND_STDOUT_ROWS",
        "approved_axioms": sorted(STANDARD_AXIOMS), "assurance": ASSURANCE,
        "native_execution_qualified": False, "mathematical_acceptance": False,
        "semantic_review": "PENDING_INDEPENDENT_REVIEW", "main_settlement": "NOT_SETTLED"}
    if observation["query"]["schema"] in ALL_COMPANION_QUERY_SCHEMAS:
        actual = observation["semantic_inspection"]
        result["semantic_inspection"] = {
            "schema": observation["query"]["semantic_inspection"]["schema"], "wire_schema": actual["schema"],
            "query": observation["query"]["semantic_inspection"],
            "segment_sha256": actual["raw_sha256"], "segment_bytes": observation["semantic_segment_bytes"],
            "declarations_sha256": codec.digest(actual["declarations"]),
            "declaration_count": len(actual["declarations"]),
            "complete_records_location": "BOUND_STDOUT_SECOND_SEGMENT",
            "fresh_kernel_replay": False, "mathematical_acceptance": False}
    return result


def bind_data_fingerprints(observation, *, basis_raw, data_observation):
    """Compact hash join; Main separately authenticates the supplied native data row."""
    if type(observation) is dict and observation.get("schema") == SEMANTIC_OBSERVER_OBSERVATION_SCHEMA:
        return _bind_semantic_observer_fingerprints(observation, basis_raw=basis_raw,
            data_observation=data_observation)
    need(type(observation) is dict and observation.get("schema") == SCHEMA
         and observation.get("mathematical_acceptance") is False, "OBSERVATION_SCHEMA")
    need(type(data_observation) is dict and data_observation.get("schema") == DATA_OBSERVATION_SCHEMA
         and data_observation.get("compilation_closure_qualified") is False
         and data_observation.get("parent_l2_qualified") is False
         and data_observation.get("mathematical_acceptance") is False, "TYPED_DATA_OBSERVATION")
    binding = data_observation.get("binding")
    need(type(binding) is dict and set(binding) == {"schema", "basis", "query", "reader_toolchain", "reader_setup", "producer"}
         and binding["schema"] == "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1", "TYPED_DATA_BINDING")
    for key, ref in binding.items():
        if key != "schema":
            inputs.reference(ref)
    ref = binding["basis"]
    need(type(basis_raw) is bytes and 0 < len(basis_raw) <= inputs.MAX_MANIFEST_BYTES
         and len(basis_raw) == ref["bytes"] and hashlib.sha256(basis_raw).hexdigest() == ref["sha256"], "BASIS_RAW_BINDING")
    basis = inputs.strict_json(basis_raw)
    need(basis.get("schema") == inputs.BASIS_SCHEMA and basis.get("scope") == inputs.BASIS_SCOPE
         and basis.get("toolchain") == data_observation.get("toolchain")
         and set(basis["modules"]) == set(observation["modules"])
         and data_observation.get("query_sha256") == codec.digest(observation["query"]), "DATA_BASIS_QUERY_BINDING")
    for name, record in basis["modules"].items():
        need(set(record) == {"source", "imports", "artifacts"}
             and set(record["imports"]) == {item["module"] for item in observation["modules"][name]["imports"]},
             "BASIS_ACTUAL_IMPORT_JOIN")
        inputs.reference(record["source"], located=True)
        need(type(record["artifacts"]) is list and record["artifacts"], "MODULE_ARTIFACTS")
        for artifact in record["artifacts"]:
            inputs.reference(artifact, located=True)
    return {"schema": "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1", "basis": ref, "data_binding": binding,
        "toolchain": basis["toolchain"], "selection_sha256": data_observation["selection_sha256"],
        "module_count": len(basis["modules"]), "module_fingerprints_sha256": codec.digest(basis["modules"]),
        "target_inputs": basis["modules"][observation["query"]["target_module"]], "root_inputs": basis["root_inputs"],
        "file_count": data_observation["file_count"], "selected_bytes": data_observation["bytes"],
        "source_artifact_lineage": "REQUIRES_EXISTING_TRUSTED_PARENT_EVIDENCE",
        "current_files_verified": False, "native_execution_qualified": False, "mathematical_acceptance": False}


SEMANTIC_DATA_JOIN_SCHEMA = "LEAN_COMPACT_SEMANTIC_OBSERVER_DATA_FINGERPRINT_JOIN_V1"
SEMANTIC_SUMMARY_SCHEMA = "LEAN_COMPACT_SEMANTIC_OBSERVER_SUMMARY_V1"


def _parse_semantic_observer_output(raw, *, query_value, expected_imports):
    _checked_compact_decoder()
    q = checked_query(query_value)
    need(q["schema"] == SEMANTIC_OBSERVER_QUERY_SCHEMA, "SEMANTIC_QUERY_VERSION")
    need(type(raw) is str and not any(line.startswith(("FPG_METADATA_", "FPG_ANCESTOR_"))
        for line in raw.splitlines()), "SEMANTIC_EXCLUSIVE_WIRE")
    need(q["scope_modules"] == full_local_import_scope_v3(q["target_module"], expected_imports),
         "SEMANTIC_COMPLETE_LOCAL_IMPORT_SCOPE")
    actual = compact_semantic.parse_output(raw, expected_exports=q["exports"],
        expected_scope=q["scope_modules"], limits=q["limits"])
    for name, row in actual["modules"].items():
        need({item["module"] for item in row["imports"]} == set(expected_imports[name]),
             "SEMANTIC_ACTUAL_IMPORT_DRIFT:" + name)
    for name, row in actual["declarations"].items():
        need(set(row["axioms"]) <= STANDARD_AXIOMS, "SEMANTIC_UNAPPROVED_AXIOM:" + name)
    need(all(actual["declarations"][n]["declaring_module"] == q["target_module"] for n in q["fqns"])
         and all(actual["declarations"][n]["declaring_module"] in q["scope_modules"] for n in q["exports"]),
         "SEMANTIC_ACTUAL_ROOT_ORIGIN")
    return {"schema": SEMANTIC_OBSERVER_OBSERVATION_SCHEMA, "query": q,
        "semantic_inspection": actual, "raw_sha256": actual["raw_sha256"],
        "raw_bytes": len(raw.encode("utf-8")), "fresh_kernel_replay": False,
        "complete_dependency_graph_observed": False, "mathematical_acceptance": False}


def _bind_semantic_observer_fingerprints(observation, *, basis_raw, data_observation):
    need(observation.get("schema") == SEMANTIC_OBSERVER_OBSERVATION_SCHEMA
         and observation.get("mathematical_acceptance") is False
         and observation.get("fresh_kernel_replay") is False
         and observation.get("complete_dependency_graph_observed") is False, "SEMANTIC_OBSERVATION_SCOPE")
    q = checked_query(observation["query"])
    actual = observation["semantic_inspection"]
    need(type(data_observation) is dict and data_observation.get("schema") == DATA_OBSERVATION_SCHEMA
         and data_observation.get("compilation_closure_qualified") is False
         and data_observation.get("parent_l2_qualified") is False
         and data_observation.get("mathematical_acceptance") is False, "TYPED_DATA_OBSERVATION")
    binding = data_observation.get("binding")
    need(type(binding) is dict and set(binding) == {"schema", "basis", "query", "reader_toolchain", "reader_setup", "producer"}
         and binding["schema"] == "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1", "TYPED_DATA_BINDING")
    for key, ref in binding.items():
        if key != "schema":
            inputs.reference(ref)
    ref = binding["basis"]
    need(type(basis_raw) is bytes and 0 < len(basis_raw) <= inputs.MAX_MANIFEST_BYTES
         and len(basis_raw) == ref["bytes"] and hashlib.sha256(basis_raw).hexdigest() == ref["sha256"],
         "BASIS_RAW_BINDING")
    basis = inputs.strict_json(basis_raw)
    need(basis.get("schema") == inputs.BASIS_SCHEMA and basis.get("scope") == inputs.BASIS_SCOPE
         and basis.get("toolchain") == data_observation.get("toolchain")
         and data_observation.get("query_sha256") == codec.digest(q), "DATA_BASIS_QUERY_BINDING")
    selection = local_module_scope_v3(q["target_module"], basis["modules"])
    need(q["scope_modules"] == selection["modules"] and q["source_bytes"] == selection["source_bytes"]
         and set(actual["modules"]) == set(selection["modules"]), "SEMANTIC_COMPLETE_SOURCE_BASIS")
    # Validate every full-basis reference; only the explicitly observed local modules
    # have native generic module rows. No external metadata graph is fabricated.
    for name, record in basis["modules"].items():
        need(set(record) == {"source", "imports", "artifacts"}, "BASIS_MODULE_FIELDS")
        inputs.reference(record["source"], located=True)
        need(type(record["artifacts"]) is list and record["artifacts"], "MODULE_ARTIFACTS")
        for artifact in record["artifacts"]:
            inputs.reference(artifact, located=True)
        if name in actual["modules"]:
            need(set(record["imports"]) == {item["module"] for item in actual["modules"][name]["imports"]},
                 "BASIS_ACTUAL_IMPORT_JOIN")
    return {"schema": SEMANTIC_DATA_JOIN_SCHEMA, "basis": ref, "data_binding": binding,
        "toolchain": basis["toolchain"], "selection_sha256": data_observation["selection_sha256"],
        "full_basis_module_count": len(basis["modules"]), "observed_local_module_count": len(actual["modules"]),
        "module_fingerprints_sha256": codec.digest(basis["modules"]),
        "target_inputs": basis["modules"][q["target_module"]], "root_inputs": basis["root_inputs"],
        "file_count": data_observation["file_count"], "selected_bytes": data_observation["bytes"],
        "source_artifact_lineage": "REQUIRES_EXISTING_TRUSTED_PARENT_EVIDENCE",
        "complete_dependency_graph_observed": False, "fresh_kernel_replay": False,
        "current_files_verified": False, "native_execution_qualified": False, "mathematical_acceptance": False}


def _semantic_observer_summary(observation, *, stdout_reference, input_binding):
    _checked_compact_decoder()
    need(observation.get("schema") == SEMANTIC_OBSERVER_OBSERVATION_SCHEMA
         and observation.get("mathematical_acceptance") is False
         and observation.get("complete_dependency_graph_observed") is False
         and observation.get("fresh_kernel_replay") is False, "SEMANTIC_SUMMARY_SCOPE")
    inputs.reference(stdout_reference)
    actual = observation["semantic_inspection"]
    need(stdout_reference["sha256"] == observation["raw_sha256"] == actual["raw_sha256"]
         and stdout_reference["bytes"] == observation["raw_bytes"], "RAW_OBSERVATION_REFERENCE")
    need(type(input_binding) is dict and input_binding.get("schema") == SEMANTIC_DATA_JOIN_SCHEMA
         and all(input_binding.get(k) is False for k in ("current_files_verified", "native_execution_qualified",
             "mathematical_acceptance", "complete_dependency_graph_observed", "fresh_kernel_replay")),
         "INPUT_JOIN_NOT_AUTHORITY")
    q = checked_query(observation["query"])
    query_ref = input_binding["data_binding"]["query"]
    qraw = inputs.canonical(q)
    need(query_ref["bytes"] == len(qraw) and query_ref["sha256"] == hashlib.sha256(qraw).hexdigest(),
         "SEMANTIC_SUMMARY_QUERY_BINDING")
    roots = {}
    for name in q["exports"]:
        row = actual["declarations"][name]
        need(row["type_expr_sha256"] == codec.digest({"codec": codec.TYPE_CODEC,
            "level_parameters": row["level_parameters"], "expression": row["type_expr"]}),
            "SUMMARY_TARGET_TYPE_CHANGED")
        need(row["type_binder_inventory"] == codec.type_binder_inventory(row["type_expr"], row["level_parameters"]),
             "SUMMARY_TARGET_BINDERS_CHANGED")
        roots[name] = {key: row[key] for key in ("declaring_module", "declaration_kind", "body_status",
            "type_expr_sha256", "type_display_authoritative", "axioms")}
        roots[name].update(type_binder_inventory_sha256=codec.digest(row["type_binder_inventory"]),
            complete_record_location="BOUND_STDOUT_FPG_SEMANTIC_DECL_V1_BY_TYPED_SYMBOL")
    return {"schema": SEMANTIC_SUMMARY_SCHEMA, "query": query_ref, "stdout": stdout_reference, "targets": roots,
        "scope_module_count": len(q["scope_modules"]), "scope_modules_sha256": codec.digest(q["scope_modules"]),
        "source_bytes": q["source_bytes"], "semantic_declaration_count": len(actual["declarations"]),
        "semantic_declarations_sha256": compact_semantic.streaming_digest(actual["declarations"]),
        "inputs": {"schema": SEMANTIC_DATA_JOIN_SCHEMA, "basis": input_binding["basis"],
            "data_binding": input_binding["data_binding"], "complete_binding_sha256": codec.digest(input_binding),
            "complete_binding_location": "BOUND_BASIS_AND_NATIVE_DATA_OBSERVATION"},
        "complete_records_location": "BOUND_STDOUT_FPG_SEMANTIC_COMPACT_V1",
        "native_execution_qualified": False, "mathematical_acceptance": False,
        "complete_dependency_graph_observed": False, "fresh_kernel_replay": False,
        "semantic_review": "PENDING_INDEPENDENT_REVIEW", "main_settlement": "NOT_SETTLED"}


_COMPACT_READER_PINS = {'bounded_semantic_compact.py': {'bytes': 27929, 'sha256': 'db043c7f3ef4be4c83f25daac1107fa16a9b27112db1bdbf288a27229583d066'}, 'theorem_tree.py': {'bytes': 25249, 'sha256': '92924223018f707d2e44801547f2b302a51b3a3c4f9c2125977d3a52bc2033ae'}, 'bounded_inspection_contract.py': {'bytes': 1356, 'sha256': '7d1420a21f29752b52b21ca0578133721570e3b13631bf21e46639d3a548e1e2'}}


def _checked_compact_decoder():
    """Post-hoc current reader only; never a native producer input or grant.

    The caller cannot substitute a checksum or a parsed result. Fixed accepted
    bytes bind actual modules, constants, functions, class methods, co_filename
    and globals through the existing owner. Original imported helpers are
    separately pinned and their exact aliases are checked.
    """
    for module, path in (
        (compact_semantic, Path(__file__).with_name("bounded_semantic_compact.py")),
        (codec, Path(codec.__file__)),
        (compact_contract, Path(compact_contract.__file__)),
    ):
        expected = _COMPACT_READER_PINS[path.name]
        need(path.stat().st_size == expected["bytes"], "COMPACT_READER_SOURCE_SIZE")
        raw = path.read_bytes()
        need(len(raw) == expected["bytes"] and hashlib.sha256(raw).hexdigest() == expected["sha256"],
             "COMPACT_READER_SOURCE_PIN")
        compact_runtime_identity.require_reader_implementation(module, path, raw, expected["sha256"])
    need(compact_semantic.tree is codec, "COMPACT_ORIGINAL_PARSER_ALIAS")
    for name in ("BODY_CODEC", "TYPE_CODEC", "DECL_FIELDS", "KINDS", "canonical",
                 "digest", "name_list", "name_parts", "name_text", "validate_expr",
                 "type_binder_inventory", "topological_order"):
        need(getattr(compact_semantic, name) is getattr(codec, name),
             "COMPACT_ORIGINAL_HELPER_ALIAS:" + name)
    for name in ("InspectionError", "need", "limits_checked"):
        need(getattr(compact_semantic, name) is getattr(compact_contract, name),
             "COMPACT_CONTRACT_ALIAS:" + name)
