"""Bounded Lean observation and dependency algorithms.

This module is a reader/validator, not a certificate issuer or Build Broker.
A parsed observation proves only what the selected loaded environment reported.
Main must bind actual raw exits, current source-to-olean lineage, approved roots,
independent semantics and acceptance separately. No theorem proof-text hashes
are manufactured. Legacy generation wire schemas remain the legacy readers' job.
"""
from __future__ import annotations
from bounded_inspection_source import render_inspector

from collections import deque
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from bounded_inspection_contract import (
    InspectionError, LIMIT_KEYS, canonical, digest, limits_checked, need,
)

SCHEMA = "FPG_BOUNDED_INSPECTION_V2"
TYPE_CODEC = "LEAN_EXPR_DAG_JSON_MDATA_ERASED_V1"
BODY_CODEC = "RESOLVED_MODULE_ARTIFACTS_AND_FQN_V1"
ENV_SCHEMA = "BASIS_BOUNDED_ENVIRONMENT_V1"
PREFIXES = {
    "header": "FPG_BOUNDED_HEADER_V2 ",
    "module": "FPG_BOUNDED_MODULE_V2 ",
    "declaration": "FPG_BOUNDED_DECL_V2 ",
    "footer": "FPG_BOUNDED_FOOTER_V2 ",
}
DECL_FIELDS = {
    "name", "name_components", "level_parameters", "declaration_kind",
    "declaring_module", "elaborated_type", "type_expr", "definition_expr", "type_display_authoritative",
    "body_status", "body_representation", "type_dependencies",
    "body_dependencies", "dependencies", "dependency_origins", "axioms",
    "type_scan_nodes", "body_scan_nodes",
}
KINDS = {"definition", "theorem", "opaque", "axiom", "constructor", "recursor", "inductive", "quotient"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
# Only U+03C0 is added to public declarations; literal module imports stay ASCII.


def strict_json(raw: str) -> Any:
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "DUPLICATE_JSON_KEY:" + key)
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(InspectionError("NONFINITE_JSON")))


def name_list(value: Any, label: str, *, sorted_required: bool = True) -> list[str]:
    need(type(value) is list and all(type(x) is str and x for x in value), label)
    need(len(value) == len(set(value)), label + ":DUPLICATE")
    need(not sorted_required or value == sorted(value), label + ":NOT_SORTED")
    return value


def name_parts(value: Any) -> None:
    need(type(value) is list, "NAME_COMPONENTS")
    for part in value:
        need(type(part) is list and len(part) == 2, "NAME_COMPONENT")
        need((part[0] == "s" and type(part[1]) is str and bool(part[1]))
             or (part[0] == "n" and type(part[1]) is int and part[1] >= 0),
             "NAME_COMPONENT_TAG")


def name_text(value: Any) -> str:
    name_parts(value)
    return ".".join(str(part[1]) for part in value)


def validate_expr(value: Any, limits: Mapping[str, int]) -> dict:
    """Validate an exact, canonical shared DAG without expanding repeated terms.

    Nodes use deterministic postorder indices. All nodes must be reachable;
    references point backwards, so cycles/forward references are impossible.
    The minimum binder depth across *every* path pays closed-bvar validation,
    including subexpressions shared between different binder contexts.
    """
    need(type(value) is dict and set(value) == {"codec", "root", "nodes", "levels"}
         and value["codec"] == TYPE_CODEC, "EXPR_DAG_SCHEMA")
    nodes, levels, root = value["nodes"], value["levels"], value["root"]
    need(type(nodes) is list and bool(nodes) and type(levels) is list, "EXPR_DAG_TABLES")
    need(len(nodes) + len(levels) <= limits["max_type_nodes"], "TYPE_NODE_BUDGET")
    need(type(root) is int and root == len(nodes) - 1, "EXPR_DAG_ROOT")
    level_edges, level_heights, universes, unique_levels = [], [], set(), set()
    def reference(x, before, reason):
        need(type(x) is int and 0 <= x < before, reason)
        return x
    for index, node in enumerate(levels):
        need(type(node) is list and node and type(node[0]) is str, "LEVEL_NODE")
        tag, refs = node[0], []
        if tag == "zero":
            need(len(node) == 1, "LEVEL_ZERO")
        elif tag in {"succ", "max", "imax"}:
            need(len(node) == (2 if tag == "succ" else 3), "LEVEL_ARITY")
            refs = [reference(x, index, "LEVEL_FORWARD_OR_CYCLIC_REFERENCE") for x in node[1:]]
        elif tag == "param":
            need(len(node) == 2 and bool(node[1]), "LEVEL_PARAM")
            name_parts(node[1])
            universes.add(canonical(node[1]))
        else:
            raise InspectionError("UNKNOWN_OR_UNRESOLVED_LEVEL:" + tag)
        key = canonical(node)
        need(key not in unique_levels, "NONCANONICAL_DUPLICATE_LEVEL")
        unique_levels.add(key)
        level_edges.append(refs)
        level_heights.append(1 + max((level_heights[x] for x in refs), default=-1))
    edges, heights, level_roots = [], [], []
    constants, unique_nodes = set(), set()
    for index, node in enumerate(nodes):
        need(type(node) is list and node and type(node[0]) is str, "EXPR_NODE")
        tag, children, levs = node[0], [], []
        if tag == "bvar":
            need(len(node) == 2 and type(node[1]) is int and node[1] >= 0, "BOUND_VARIABLE")
        elif tag == "sort":
            need(len(node) == 2, "SORT_ARITY")
            levs = [reference(node[1], len(levels), "SORT_LEVEL_REFERENCE")]
        elif tag == "const":
            need(len(node) == 3 and type(node[2]) is list and bool(node[1]), "CONST_ARITY")
            constants.add(name_text(node[1]))
            levs = [reference(x, len(levels), "CONSTANT_LEVEL_REFERENCE") for x in node[2]]
        elif tag == "app":
            need(len(node) == 3, "APP_ARITY")
            children = [(node[1], 0), (node[2], 0)]
        elif tag in {"lam", "forall"}:
            need(len(node) == 5 and node[2] in
                 {"explicit", "implicit", "strict_implicit", "instance_implicit"}, "BINDER_ARITY")
            name_parts(node[1])
            children = [(node[3], 0), (node[4], 1)]
        elif tag == "let":
            need(len(node) == 6 and type(node[2]) is bool, "LET_ARITY")
            name_parts(node[1])
            children = [(node[3], 0), (node[4], 0), (node[5], 1)]
        elif tag == "proj":
            need(len(node) == 4 and type(node[2]) is int and node[2] >= 0 and bool(node[1]), "PROJECTION")
            constants.add(name_text(node[1]))
            children = [(node[3], 0)]
        elif tag == "nat":
            need(len(node) == 2 and type(node[1]) is int and node[1] >= 0, "NAT_LITERAL")
        elif tag == "string":
            need(len(node) == 2 and type(node[1]) is str, "STRING_LITERAL")
        else:
            raise InspectionError("UNKNOWN_OR_UNRESOLVED_EXPR:" + tag)
        for child, _ in children:
            reference(child, index, "EXPR_FORWARD_OR_CYCLIC_REFERENCE")
        key = canonical(node)
        need(key not in unique_nodes, "NONCANONICAL_DUPLICATE_EXPR_NODE")
        unique_nodes.add(key)
        edges.append(children)
        level_roots.extend(levs)
        heights.append(1 + max([heights[x] for x, _ in children] +
                               [level_heights[x] for x in levs], default=-1))
    need(heights[root] <= limits["max_type_depth"], "TYPE_DEPTH_BUDGET")
    minimum_depth = [None] * len(nodes)
    minimum_depth[root] = 0
    for index in range(root, -1, -1):
        context = minimum_depth[index]
        if context is None:
            continue
        if nodes[index][0] == "bvar":
            need(nodes[index][1] < context, "LOOSE_BOUND_VARIABLE")
        for child, added in edges[index]:
            depth = context + added
            old = minimum_depth[child]
            minimum_depth[child] = depth if old is None else min(old, depth)
    need(all(x is not None for x in minimum_depth), "UNREACHABLE_EXPR_NODE")
    reached, todo = set(), list(level_roots)
    while todo:
        index = todo.pop()
        if index not in reached:
            reached.add(index)
            todo.extend(level_edges[index])
    need(len(reached) == len(levels), "UNREACHABLE_LEVEL_NODE")
    return {"constants": sorted(constants), "universes": universes,
            "nodes": len(nodes) + len(levels)}


def type_binder_inventory(expression: dict, level_parameters: list) -> dict:
    """Exact outer forall spine for review; node IDs refer to the complete DAG.

    This view does not unfold aliases or manufacture hidden binders. If the
    remaining node is not a forall, its exact tag/node is reported as the stop.
    """
    node_id = expression["root"]
    binders = []
    while expression["nodes"][node_id][0] == "forall":
        node = expression["nodes"][node_id]
        binders.append({"index": len(binders), "binder_node": node_id,
                        "name_components": node[1], "display_name": name_text(node[1]),
                        "binder_info": node[2], "domain_node": node[3], "body_node": node[4]})
        node_id = node[4]
    return {"schema": "LEAN_EXACT_OUTER_BINDER_INVENTORY_V1",
            "type_codec": TYPE_CODEC, "level_parameters": level_parameters,
            "binders": binders, "conclusion_node": node_id,
            "conclusion_tag": expression["nodes"][node_id][0],
            "domains_are_exact_dag_references": True, "alias_unfolding_performed": False}


def parse_output(raw: str, *, expected_exports: list[str], expected_scope: list[str],
                 limits: Mapping[str, int]) -> dict:
    limits = limits_checked(dict(limits))
    need(type(raw) is str and len(raw.encode("utf-8")) <= limits["max_batch_bytes"],
         "RAW_BATCH_BUDGET")
    name_list(expected_exports, "EXPECTED_EXPORTS", sorted_required=False)
    name_list(expected_scope, "EXPECTED_SCOPE", sorted_required=False)
    need(bool(expected_exports) and len(expected_exports) <= limits["max_declarations"]
         and 0 < len(expected_scope) <= limits["max_declarations"], "EXPECTED_QUERY_BUDGET")
    header = footer = None
    modules, declarations = {}, {}
    for line in raw.splitlines():
        hit = next(((kind, prefix) for kind, prefix in PREFIXES.items() if line.startswith(prefix)), None)
        if hit is None:
            need(not line.startswith(("FPG_ENV_", "FPG_RESOLVER_", "FPG_BOUNDED_")), "MIXED_WIRE_SCHEMA")
            continue
        need(footer is None, "TRAILING_WIRE_AFTER_FOOTER")
        kind, prefix = hit
        need(len((line + "\n").encode("utf-8")) <= limits["max_record_bytes"], "RAW_RECORD_BUDGET")
        row = strict_json(line[len(prefix):])
        need(type(row) is dict, "WIRE_OBJECT")
        if kind == "header":
            need(header is None and not modules and not declarations, "HEADER_ORDER_OR_DUPLICATE")
            need(set(row) == {"schema", "exports", "scope_modules", "limits", "type_codec",
                              "body_identity_codec", "type_display_mode", "assurance"}, "HEADER_FIELDS")
            need(row["schema"] == SCHEMA and row["exports"] == expected_exports
                 and row["scope_modules"] == expected_scope and row["limits"] == limits
                 and row["type_codec"] == TYPE_CODEC and row["body_identity_codec"] == BODY_CODEC
                 and row["type_display_mode"] == "NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN"
                 and row["assurance"] == "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY", "HEADER_BINDING")
            header = row
            continue
        need(header is not None, "HEADER_MISSING")
        if kind == "module":
            need(not declarations and set(row) == {"module", "olean_path", "imports", "has_data"},
                 "MODULE_ORDER_OR_FIELDS")
            module = row["module"]
            need(type(module) is str and module in expected_scope and module not in modules
                 and row["has_data"] is True and type(row["olean_path"]) is str
                 and bool(row["olean_path"]) and type(row["imports"]) is list, "MODULE_BINDING")
            imported = set()
            for imp in row["imports"]:
                need(type(imp) is dict and set(imp) == {"module", "import_all", "exported", "meta"},
                     "IMPORT_FIELDS")
                need(type(imp["module"]) is str and bool(imp["module"])
                     and all(type(imp[k]) is bool for k in ("import_all", "exported", "meta")),
                     "IMPORT_BINDING")
                identity = (imp["module"], imp["import_all"], imp["exported"], imp["meta"])
                need(identity not in imported, "DUPLICATE_IMPORT_RECORD")
                imported.add(identity)
            modules[module] = row
        elif kind == "declaration":
            need(set(modules) == set(expected_scope) and set(row) == DECL_FIELDS, "DECLARATION_FIELDS")
            name = row["name"]
            need(type(name) is str and bool(name) and name not in declarations, "DECLARATION_NAME")
            need(len(declarations) < limits["max_declarations"], "DECLARATION_BUDGET")
            need(name_text(row["name_components"]) == name, "DECLARATION_NAME_COMPONENTS")
            need(type(row["level_parameters"]) is list, "LEVEL_PARAMETERS")
            for item in row["level_parameters"]:
                need(bool(item), "EMPTY_LEVEL_PARAMETER")
                name_parts(item)
            declared_universes = {canonical(item) for item in row["level_parameters"]}
            need(len(declared_universes) == len(row["level_parameters"]), "DUPLICATE_LEVEL_PARAMETER")
            need(row["declaring_module"] in modules and row["declaration_kind"] in KINDS,
                 "DECLARATION_ORIGIN_OR_KIND")
            present = row["declaration_kind"] in {"definition", "theorem", "opaque"}
            need(row["body_status"] == ("PRESENT" if present else "NO_BODY")
                 and row["body_representation"] == (BODY_CODEC if present else "NO_BODY"), "BODY_PRESENCE")
            need(type(row["elaborated_type"]) is str and bool(row["elaborated_type"].strip())
                 and row["type_display_authoritative"] is False, "TYPE_DISPLAY")
            type_info = validate_expr(row["type_expr"], limits)
            need(type_info["universes"] <= declared_universes, "UNDECLARED_TYPE_UNIVERSE")
            if row["declaration_kind"] == "definition":
                need(row["definition_expr"] is not None, "DEFINITION_EXPRESSION_MISSING")
                body_info = validate_expr(row["definition_expr"], limits)
                need(body_info["universes"] <= declared_universes, "UNDECLARED_BODY_UNIVERSE")
            else:
                need(row["definition_expr"] is None, "UNREQUESTED_PROOF_TEXT")
            for key in ("type_dependencies", "body_dependencies", "dependencies", "axioms"):
                name_list(row[key], key.upper(), sorted_required=False)
                row[key] = sorted(row[key])
            need(type_info["constants"] == row["type_dependencies"], "TYPE_EXPRESSION_DEPENDENCIES")
            if row["declaration_kind"] == "definition":
                need(body_info["constants"] == row["body_dependencies"], "DEFINITION_EXPRESSION_DEPENDENCIES")
            need(row["dependencies"] == sorted(set(row["type_dependencies"]) | set(row["body_dependencies"])),
                 "TYPE_BODY_UNION")
            need(len(row["type_dependencies"]) + len(row["body_dependencies"]) <= limits["max_dependencies"],
                 "DEPENDENCY_BUDGET")
            need(present or not row["body_dependencies"], "NO_BODY_HAS_EDGES")
            origins = row["dependency_origins"]
            need(type(origins) is list and all(type(x) is list and len(x) == 2
                 and all(type(s) is str and s for s in x) for x in origins), "DEPENDENCY_ORIGINS")
            need(len(origins) == len(row["dependencies"])
                 and sorted(x[0] for x in origins) == row["dependencies"], "DEPENDENCY_ORIGIN_COVERAGE")
            row["dependency_origins"] = sorted(origins)
            need(all(type(row[k]) is int and 0 <= row[k] <= limits["max_expression_nodes"]
                     for k in ("type_scan_nodes", "body_scan_nodes")), "SCAN_COUNT")
            need(row["type_scan_nodes"] > 0 and (row["body_scan_nodes"] > 0 if present else row["body_scan_nodes"] == 0), "SCAN_COMPLETENESS")
            row["type_binder_inventory"] = type_binder_inventory(row["type_expr"], row["level_parameters"])
            row["type_sha256"] = hashlib.sha256(row["elaborated_type"].encode("utf-8")).hexdigest()
            row["type_expr_sha256"] = digest({"codec": TYPE_CODEC, "level_parameters": row["level_parameters"],
                                                "expression": row["type_expr"]})
            row["definition_expr_sha256"] = (
                digest({"codec": TYPE_CODEC, "expression": row["definition_expr"]})
                if row["definition_expr"] is not None else None)
            row["declaration_binding_sha256"] = digest({
                "name_components": row["name_components"], "declaring_module": row["declaring_module"],
                "declaration_kind": row["declaration_kind"], "type_expr_sha256": row["type_expr_sha256"]})
            declarations[name] = row
        else:
            need(set(row) == {"schema", "declarations", "count", "complete"}
                 and row["schema"] == "FPG_BOUNDED_INSPECTION_COMPLETE_V2"
                 and row["complete"] is True and type(row["count"]) is int
                 and row["count"] == len(declarations)
                 and type(row["declarations"]) is list
                 and len(row["declarations"]) == len(declarations)
                 and sorted(row["declarations"]) == sorted(declarations), "FOOTER_COMPLETENESS")
            footer = row
    need(header is not None and footer is not None and set(modules) == set(expected_scope)
         and set(expected_exports) <= set(declarations), "INCOMPLETE_INSPECTION")
    for row in declarations.values():
        for dep, module in row["dependency_origins"]:
            need(module not in modules or dep in declarations, "LOCAL_PARENT_NOT_INSPECTED:" + dep)
            if dep in declarations:
                need(declarations[dep]["declaring_module"] == module, "PARENT_ORIGIN_MISMATCH")
    topological_order({n: [p for p in r["dependencies"] if p in declarations]
                       for n, r in declarations.items()})
    return {"schema": SCHEMA, "header": header, "modules": modules, "declarations": declarations,
            "footer": footer, "raw_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"}


def topological_order(parents: Mapping[str, Iterable[str]]) -> list[str]:
    graph = {n: set(ps) for n, ps in parents.items()}
    need(all(type(n) is str and n for n in graph), "GRAPH_NODE")
    need(all(p in graph for ps in graph.values() for p in ps), "GRAPH_PARENT_MISSING")
    children = {n: set() for n in graph}
    for n, ps in graph.items():
        for p in ps:
            children[p].add(n)
    pending = {n: len(ps) for n, ps in graph.items()}
    ready = deque(sorted(n for n, count in pending.items() if count == 0))
    order = []
    while ready:
        node = ready.popleft()
        order.append(node)
        for child in sorted(children[node]):
            pending[child] -= 1
            if pending[child] == 0:
                ready.append(child)
    need(len(order) == len(graph), "DEPENDENCY_CYCLE")
    return order


def affected_subtree(parents: Mapping[str, Iterable[str]], changed: Iterable[str]) -> set[str]:
    """Node->parent graph; external changed roots are allowed seeds."""
    children: dict[str, set[str]] = {}
    for child, ps in parents.items():
        for parent in ps:
            children.setdefault(parent, set()).add(child)
    affected = set(changed)
    todo = deque(affected)
    while todo:
        for child in children.get(todo.popleft(), ()):
            if child not in affected:
                affected.add(child)
                todo.append(child)
    return affected & set(parents)


def declaration_dag(inspection: dict, approved_external: Mapping[str, str]) -> dict:
    """Require exact Main-qualified external FQN->module roots, not namespace guesses."""
    rows = inspection["declarations"]
    graph = {}
    for name, row in rows.items():
        origins = dict(row["dependency_origins"])
        for dep in row["dependencies"]:
            if dep not in rows:
                need(approved_external.get(dep) == origins[dep], "UNPAID_EXTERNAL_PARENT:" + dep)
        graph[name] = {
            "type_parents": row["type_dependencies"],
            "body_parents": row["body_dependencies"],
        }
    return graph


def module_dag(inspection: dict, approved_external_modules: Iterable[str]) -> dict[str, list[str]]:
    rows = inspection["modules"]
    roots = set(approved_external_modules)
    graph = {}
    for name, row in rows.items():
        parents = sorted({item["module"] for item in row["imports"]})
        need(all(p in rows or p in roots for p in parents), "UNPAID_MODULE_IMPORT:" + name)
        graph[name] = parents
    topological_order({n: [p for p in ps if p in graph] for n, ps in graph.items()})
    return graph


def bind_body_identity(row: dict, module_artifact_bindings: list[dict]) -> dict:
    """Bind an observed body to all selected module artifacts; NOT a proof-only hash."""
    need(type(module_artifact_bindings) is list and bool(module_artifact_bindings), "MODULE_ARTIFACTS")
    seen = set()
    for item in module_artifact_bindings:
        need(type(item) is dict and set(item) == {"path", "sha256", "bytes"}, "ARTIFACT_FIELDS")
        need(type(item["path"]) is str and item["path"] not in seen
             and bool(_SHA.fullmatch(item["sha256"]))
             and type(item["bytes"]) is int and item["bytes"] > 0, "ARTIFACT_BINDING")
        seen.add(item["path"])
    need(any(x["path"].endswith(".olean") for x in module_artifact_bindings), "OLEAN_REQUIRED")
    subject = {"codec": BODY_CODEC, "fqn": row["name"], "module": row["declaring_module"],
               "artifacts": sorted(module_artifact_bindings, key=lambda x: x["path"]),
               "body_status": row["body_status"]}
    return {"subject": subject, "sha256": digest(subject),
            "proof_expression_hash": False, "fresh_kernel_replay": False}


def cache_key(*, fqn: str, declaration_parents: Mapping[str, Iterable[str]],
              declaration_modules: Mapping[str, str], module_fingerprints: Mapping[str, dict],
              toolchain_fingerprint: Mapping[str, str]) -> str:
    """Hash only the applicable transitive parent/module closure.

    Each module fingerprint must already bind its source->artifact lineage,
    direct imports and relevant dirty dependency inputs. Qualification belongs
    to Main; this function never upgrades an unqualified receipt.
    """
    need(fqn in declaration_parents, "CACHE_FQN_MISSING")
    todo, seen = [fqn], set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        need(name in declaration_parents and name in declaration_modules, "CACHE_PARENT_MISSING")
        seen.add(name)
        todo.extend(declaration_parents[name])
    module_names = sorted({declaration_modules[n] for n in seen})
    need(all(m in module_fingerprints for m in module_names), "CACHE_MODULE_MISSING")
    topological_order({n: list(declaration_parents[n]) for n in seen})
    required = {"source_sha256", "artifacts_sha256", "import_closure_sha256", "dirty_dependencies_sha256"}
    for module in module_names:
        binding = module_fingerprints[module]
        need(type(binding) is dict and required <= set(binding)
             and all(type(binding[k]) is str and bool(_SHA.fullmatch(binding[k])) for k in required),
             "CACHE_INCOMPLETE_MODULE_LINEAGE:" + module)
    need({"lean_toolchain_sha256", "lake_manifest_sha256", "compiler_sha256"} <= set(toolchain_fingerprint)
         and all(type(v) is str and bool(_SHA.fullmatch(v))
         for v in toolchain_fingerprint.values()), "CACHE_TOOLCHAIN_BINDING")
    return digest({"schema": "FPG_APPLICABLE_DECLARATION_CACHE_V1", "fqn": fqn,
                   "declarations": sorted(seen),
                   "edges": {n: sorted(set(declaration_parents[n])) for n in sorted(seen)},
                   "modules": {m: module_fingerprints[m] for m in module_names},
                   "toolchain": dict(toolchain_fingerprint)})


def reuse_decision(previous: dict, current_key: str, *, main_receipt_validated: bool) -> str:
    """Main supplies the result of its existing official receipt validator."""
    need(main_receipt_validated is True, "MAIN_RECEIPT_UNPAID")
    need(previous.get("schema") == "FPG_APPLICABLE_DECLARATION_CACHE_V1"
         and previous.get("cache_key") == current_key
         and previous.get("raw_exit_code") == 0 and type(previous.get("raw_exit_code")) is int
         and previous.get("kernel_evidence_status") == "VERIFIED_SCOPED"
         and type(previous.get("build_id")) is str and bool(previous["build_id"]), "CACHE_MISMATCH_OR_UNPAID")
    return "CACHED_REUSED"
