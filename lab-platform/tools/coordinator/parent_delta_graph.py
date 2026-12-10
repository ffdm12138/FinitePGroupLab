"""Strict incremental wire consumer; no ledger, current-file authority or verdict cache.

The composed graph keeps only actual root-reachable nodes. Parent graph bytes
become usable only after the normal current certificate reader authenticates
them; this parser alone grants no mathematical acceptance.
"""
from __future__ import annotations

import ancestor_kernel as ancestor
from ancestor_query_contract import (
    PARENT_DELTA_PREFIX, PARENT_DELTA_QUERY_SCHEMA, canonical, digest, exact,
    need, query_checked, strict_json,
)

WIRE_SCHEMA = "BOUNDED_PARENT_DELTA_WIRE_V1"
BACKEND = "PINNED_LOADED_TRUST0_ADDDECL_ORIGINAL_COPY"
CYCLE_POLICY = "UNPAID_STRUCTURES_AND_VALUE_CYCLES_REJECTED"
EDGE_FIELDS = ("type_dependencies", "body_dependencies", "structural_dependencies")
EMPTY_PROOF = "ORIGINAL_EMPTY_KERNEL_REPLAY"
DELTA_PROOF = "LOADED_TRUST0_ORIGINAL_COPY"


def reachable(rows, roots):
    reached, todo = set(), list(roots)
    while todo:
        name = todo.pop()
        if name in reached:
            continue
        need(name in rows, "DELTA_UNPAID_DEPENDENCY:" + name)
        reached.add(name)
        todo.extend(dep for field in EDGE_FIELDS for dep in rows[name][field])
    return reached


def _module_rows(records, query):
    modules, parts_seen = {}, set()
    arts = {r["module"]: r["olean_parts"] for r in query["import_artifacts"]}
    for i, row in enumerate(records):
        exact(row, {"record", "id", "module", "artifacts", "imports"}, "DELTA_MODULE_FIELDS")
        name = row["module"]
        need(type(row["id"]) is int and row["id"] == i and name in arts
             and name not in modules and type(row["artifacts"]) is list, "DELTA_MODULE_ID")
        paths = []
        for part in row["artifacts"]:
            exact(part, {"path", "mapped_bytes", "is_memory_mapped"}, "DELTA_REGION_FIELDS")
            need(type(part["path"]) is str and type(part["mapped_bytes"]) is int
                 and part["mapped_bytes"] > 0 and type(part["is_memory_mapped"]) is bool,
                 "DELTA_ACTUAL_REGION")
            key = part["path"].replace("\\", "/").casefold()
            need(key not in parts_seen, "DELTA_REGION_ALIAS")
            parts_seen.add(key)
            paths.append(key)
        need(paths == [p.replace("\\", "/").casefold() for p in arts[name]],
             "DELTA_MAPPED_ARTIFACT")
        need(type(row["imports"]) is list, "DELTA_MODULE_IMPORTS")
        seen = set()
        for imp in row["imports"]:
            exact(imp, {"module", "import_all", "exported", "meta"}, "DELTA_IMPORT_FIELDS")
            need(type(imp["module"]) is str and ancestor._MODULE.fullmatch(imp["module"])
                 and all(type(imp[k]) is bool for k in ("import_all", "exported", "meta"))
                 and canonical(imp) not in seen, "DELTA_IMPORT_IDENTITY")
            seen.add(canonical(imp))
        modules[name] = {"artifacts": row["artifacts"], "imports": row["imports"]}
    return modules


def _record_rows(records, module_names, query, parent):
    rows, cuts, names, identities = [], set(), set(), set()
    count = len(records)
    query_cuts = {r["name"]: r for r in query["parent_cutoffs"]}
    parent_identities = {canonical(r["name_components"]) for r in parent.values()}
    for i, raw in enumerate(records):
        is_cut = raw.get("record") == "cut"
        row = raw if is_cut else ancestor._decode_compact_declaration(raw)
        exact(row, ({"record", "id", "name", "name_components", "module", "kind"} if is_cut
            else {"record", *ancestor.COMPACT_DECLARATION_FIELDS}), "DELTA_DECLARATION_FIELDS")
        name, parts = row["name"], row["name_components"]
        ancestor._name_components(parts)
        key = canonical(parts)
        need(type(row["id"]) is int and row["id"] == i and type(name) is str and name
             and name not in names and key not in identities and type(row["module"]) is int
             and 0 <= row["module"] < len(module_names), "DELTA_DECLARATION_IDENTITY")
        module = module_names[row["module"]]
        names.add(name)
        identities.add(key)
        if is_cut:
            need(name in query_cuts and name in parent and query_cuts[name] == {
                "name": name, "name_components": parts, "module": module, "kind": row["kind"]},
                "DELTA_FALSE_PARENT_CUT")
            prior = parent[name]
            need(prior["name_components"] == parts and prior["declaring_module"] == module
                 and prior["kind"] == row["kind"], "DELTA_PARENT_IDENTITY_CHANGED")
            cuts.add(name)
        else:
            need(name not in parent and key not in parent_identities
                 and row["kind"] in {"definition", "theorem", "opaque"},
                 "DELTA_UNPAID_STRUCTURE_OR_AXIOM")
            for field in ("type", "body", "structural", "mutual", "constructors", "rule_constructors"):
                ancestor._indices(row[field], count, "DELTA_EDGE:" + field,
                                  ordered=field in {"type", "body", "structural"})
            need(row["mutual"] in ([], [i]) and not row["constructors"]
                 and row["inductive"] is None and not row["rule_constructors"],
                 "DELTA_UNPAID_MUTUAL_OR_STRUCTURE")
            need(row["has_body"] is True and row["type_checked"] is True
                 and row["body_checked"] is True and row["structural_checked"] is True,
                 "DELTA_ORIGINAL_VALUE_NOT_CHECKED")
            need(type(row["scan_nodes"]) is int and 2 <= row["scan_nodes"] <=
                 2 * query["limits"]["max_expression_nodes"],
                 "DELTA_EXPRESSION_COUNT")
            need(i not in row["type"] and i not in row["body"], "DELTA_SELF_JUSTIFICATION")
        rows.append(row)
    return rows, cuts


def _compose(rows, cuts, modules, query, parent):
    merged = dict(parent)
    for row in rows:
        if row["name"] in cuts:
            continue
        edge = lambda field: [rows[i]["name"] for i in row[field]]
        merged[row["name"]] = {"name_components": row["name_components"],
            "declaring_module": list(modules)[row["module"]], "kind": row["kind"],
            "type_dependencies": edge("type"), "body_dependencies": edge("body"),
            "structural_dependencies": edge("structural"), "mutual_group": edge("mutual"),
            "constructors": [], "inductive": None, "rule_constructors": [],
            "body_status": "PRESENT", "scan_nodes": row["scan_nodes"],
            "type_checked": True, "body_checked": True, "structural_checked": True,
            "qualification": DELTA_PROOF}
    roots = query["requested_roots"]
    for name in roots:
        need(name in merged and name not in parent
             and merged[name]["name_components"] == name.split(".")
             and merged[name]["declaring_module"] in query["target_modules"], "DELTA_NEW_ROOT")
    selected = reachable(merged, roots)
    need({r["name"] for r in rows} <= selected, "DELTA_UNREACHABLE_NATIVE_RECORD")
    final = {name: merged[name] for name in sorted(selected)}
    indices = {name: i for i, name in enumerate(final)}
    checks = []
    for name, row in final.items():
        need(row["qualification"] in {EMPTY_PROOF, DELTA_PROOF}
             and row["type_checked"] is True and row["structural_checked"] is True
             and (row["body_status"] != "PRESENT" or row["body_checked"] is True),
             "DELTA_UNPAID_GRAPH_NODE")
        if row["kind"] == "axiom":
            need(name in ancestor.STANDARD_AXIOMS and row["name_components"] == name.split("."),
                 "DELTA_NONSTANDARD_AXIOM")
        edge = lambda field: [indices[n] for n in row[field]]
        checks.append({"id": indices[name], "name": name, "kind": row["kind"],
            "type": edge("type_dependencies"), "body": edge("body_dependencies"),
            "structural": edge("structural_dependencies"), "mutual": edge("mutual_group"),
            "constructors": edge("constructors"), "rule_constructors": edge("rule_constructors"),
            "inductive": None if row["inductive"] is None else indices[row["inductive"]]})
    ancestor._validate_structures(checks)
    ancestor._acyclic_expression_edges(checks)
    return final


def parse_output(raw, *, query, parent_scope):
    query_checked(query)
    need(query["schema"] == PARENT_DELTA_QUERY_SCHEMA, "DELTA_EXPLICIT_QUERY")
    parent = parent_scope["kernel"]["declarations"]
    need(query["parent_scope_sha256"] == digest(parent_scope), "DELTA_PARENT_SCOPE_DIGEST")
    expected = [{"name": n, "name_components": r["name_components"],
        "module": r["declaring_module"], "kind": r["kind"]} for n, r in parent.items()]
    need(query["parent_cutoffs"] == sorted(expected, key=lambda r: canonical(r["name_components"])),
         "DELTA_EXACT_PARENT_CUT_DOMAIN")
    raw = raw.encode("utf-8") if isinstance(raw, str) else raw
    lim = query["limits"]
    need(len(raw) <= lim["max_batch_bytes"], "DELTA_BATCH_BUDGET")
    lines = raw.decode("utf-8", errors="strict").splitlines()
    need(lines and all(line.startswith(PARENT_DELTA_PREFIX) for line in lines), "DELTA_NON_WIRE_OUTPUT")
    records = []
    for line in lines:
        need(len(line.encode("utf-8")) + 1 <= lim["max_record_bytes"], "DELTA_RECORD_BUDGET")
        value = strict_json(line[len(PARENT_DELTA_PREFIX):])
        need(type(value) is dict and value.get("record") != "failure", "DELTA_NATIVE_FAILURE")
        records.append(value)
    expected_header = {"record": "header", "schema": WIRE_SCHEMA,
        "query_sha256": digest(query), "mode": "DELTA", "requested_roots": query["requested_roots"],
        "limits": lim, "trust_level": 0, "scope": ancestor.SCOPE, "proof_expression_serialized": False}
    need(len(records) >= 8 and records.pop(0) == expected_header, "DELTA_HEADER_BINDING")
    footer = records.pop()
    phases, records = records[:4], records[4:]
    need([p.get("phase") for p in phases] == ["IMPORT_FINISHED", "CLOSURE_FINISHED",
        "LOADED_KERNEL_DELTA_STARTED", "LOADED_KERNEL_DELTA_FINISHED"]
        and all(p.get("record") == "phase" for p in phases), "DELTA_PHASE_ORDER")
    exact(phases[0], {"record", "phase", "imported_module_count", "mapped_region_count"}, "DELTA_IMPORT_PHASE")
    for key, cap in (("imported_module_count", "max_import_modules"), ("mapped_region_count", "max_regions")):
        need(type(phases[0][key]) is int and 0 < phases[0][key] <= lim[cap], "DELTA_IMPORT_BUDGET")
    need(all(set(p) == {"record", "phase"} for p in phases[2:]), "DELTA_KERNEL_PHASE")
    boundary = next((i for i, r in enumerate(records) if r.get("record") != "module"), len(records))
    modules = _module_rows(records[:boundary], query)
    rows, cuts = _record_rows(records[boundary:], list(modules), query, parent)
    need(0 < len(modules) <= lim["max_import_modules"] and 0 < len(rows) <= lim["max_declarations"]
         and len(cuts) < len(rows), "DELTA_POPULATION")
    need({r["module"] for r in rows} == set(range(len(modules))), "DELTA_UNUSED_MODULE")
    new = [r for r in rows if r["name"] not in cuts]
    edges = sum(sum(len(r[f]) for f in ("type", "body", "structural")) for r in new)
    expressions = sum(r["scan_nodes"] for r in new)
    need(edges <= lim["max_edges"] and expressions <= lim["max_total_expression_nodes"],
         "DELTA_CLOSURE_BUDGET")
    need(phases[1] == {"record": "phase", "phase": "CLOSURE_FINISHED",
        "declaration_count": len(rows), "edge_count": edges, "expression_nodes": expressions,
        "required_module_count": len(modules)}, "DELTA_CLOSURE_COUNTS")
    names = {r["name"]: r["id"] for r in rows}
    need(set(query["requested_roots"]) <= set(names), "DELTA_ROOT_RECORD_MISSING")
    need(footer == {"record": "footer", "schema": WIRE_SCHEMA, "complete": True,
        "fresh_kernel_replay": False, "loaded_kernel_checked_delta": len(new), "parent_cut_count": len(cuts),
        "invalid_value_control": "UNKNOWN_CONSTANT_REJECTED_FOR_EACH_NEW_VALUE",
        "declaration_count": len(rows), "module_count": len(modules), "edge_count": edges,
        "expression_nodes": expressions, "required_roots": [names[n] for n in query["requested_roots"]],
        "imported_extras_paid": False, "replay_backend": BACKEND, "structural_cycle_policy": CYCLE_POLICY},
        "DELTA_COMPLETE_FOOTER")
    declarations = _compose(rows, cuts, modules, query, parent)
    required_modules = {r["declaring_module"] for r in declarations.values()}
    combined = dict(parent_scope["kernel"]["modules"])
    for name, observed in modules.items():
        row = {"artifacts": [{"path": p["path"]} for p in observed["artifacts"]],
               "imports": observed["imports"]}
        if name in combined:
            original = combined[name]
            paths = lambda item: [p["path"].replace("\\", "/").casefold() for p in item["artifacts"]]
            need(paths(row) == paths(original) and row["imports"] == original["imports"],
                 "DELTA_PARENT_MODULE_CHANGED")
        combined[name] = row
    need(required_modules <= set(combined), "DELTA_MISSING_REQUIRED_MODULE")
    need(len(declarations) <= lim["max_declarations"]
         and len(required_modules) <= lim["max_import_modules"], "DELTA_COMPOSED_BUDGET")
    selected_modules = {m: combined[m] for m in sorted(required_modules)}
    result = {"requested_roots": query["requested_roots"], "declarations": declarations,
        "modules": selected_modules, "fresh_kernel_replay": False, "scope": ancestor.SCOPE,
        "complete_required_ancestor_acceptance": False, "imported_extras_paid": False}
    result["closure_sha256"] = digest(ancestor.graph_payload(result))
    result["counts"] = {"declarations": len(declarations), "modules": len(selected_modules),
        "edges": sum(len(r[f]) for r in declarations.values() for f in EDGE_FIELDS),
        "expression_nodes": sum(r["scan_nodes"] for r in declarations.values()),
        "new_checked": len(new), "parent_reused": len(declarations) - len(new),
        "parent_cuts": len(cuts)}
    need(result["counts"]["edges"] <= lim["max_edges"] and result["counts"]["expression_nodes"] <=
         lim["max_total_expression_nodes"], "DELTA_COMPOSED_EXPRESSION_BUDGET")
    result["assurance_partition"] = {kind: sum(r["qualification"] == kind for r in declarations.values())
                                   for kind in (EMPTY_PROOF, DELTA_PROOF)}
    return result
