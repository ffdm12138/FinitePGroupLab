"""Full ARCH2 direct-union collector adapter candidate.

No import-time project access, process, database, compiler or qualification.
The single-command backend is deliberately separate from the frozen 164 CLI
contract. Runtime entry points require future protected Main admission data and
the existing Broker integration. Pure decoders do not authenticate execution.
"""
from __future__ import annotations
import strict_evidence_io
from arch2_external_inputs import canonical_replay_row_policy
import arch2_external_evidence as external_route


from contextlib import closing
import hashlib
import json
import ntpath
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
from typing import Any
import arch2_coverage as coverage
import basis_generation as generation
import basis_inventory as replay
import theorem_tree as bounded

PURPOSE = "FULL_ARCH2_ENVIRONMENT_INVENTORY_V1"
TARGET = "R9_ARCH2_FULL_ENVIRONMENT_V1"
MODE = "collect-and-replay-union"
ROLE = "arch2:collect-direct-replay-union"
WIRE_SCHEMA = "ARCH2_DIRECT_UNION_WIRE_V1"
WIRE_PREFIX = "FPG_ARCH2_DIRECT_V1 "
NAME_CODEC = "LEAN_NAME_COMPONENTS_V1"
EXPR_CODEC = "PINNED_EXPR_REPR_NOT_SOURCE_RECONSTRUCTION"
BACKEND = "PINNED_EMPTY_KERNEL_DIRECT_UNION_REPLAY"
MAIN = "work/session/FRONTIER-20261115-R9/main/"
ADMISSION_INDEX = MAIN + "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX.json"
PROGRAM = "tools/coordinator/arch2_collector.lean"
ADAPTER = "tools/coordinator/arch2_collector.py"
KINDS = {"axiom", "definition", "theorem", "opaque", "inductive", "constructor", "recursor", "quotient"}
BODY_KINDS = {"definition", "theorem", "opaque"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_BID = re.compile(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}\Z")
LIMITS = {"runtime_qualified": False, "baseline_qualified": False,
          "ARCH2": False, "proof_kind": "NONE"}


class CollectorError(ValueError):
    """Evidence/input refusal, never an invented process return code."""


def need(ok: bool, reason: str) -> None:
    if not ok:
        raise CollectorError("ARCH2_DIRECT_" + reason)


def keys(value: Any, expected: set[str], reason: str) -> dict:
    need(type(value) is dict and set(value) == expected, reason)
    return value


def digest(value: Any) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def nat(value: Any, reason: str) -> int:
    need(type(value) is int and value >= 0, reason)
    return value


def exact_json(raw: str | bytes) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def nonfinite(value):
        raise CollectorError("ARCH2_DIRECT_NONFINITE_JSON:" + value)
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CollectorError("ARCH2_DIRECT_JSON") from exc




def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def name_components(value: Any, *, anonymous: bool = True) -> list:
    need(type(value) is list and (anonymous or bool(value)), "NAME_COMPONENTS")
    for component in value:
        need(type(component) is list and len(component) == 2, "NAME_COMPONENT")
        tag, part = component
        need((tag == "str" and type(part) is str) or
             (tag == "num" and type(part) is int and part >= 0), "NAME_VALUE")
    return value


def name_id(value: Any) -> str:
    return sha({"codec": NAME_CODEC, "components": name_components(value)})


def module_name(text: str) -> list:
    # Only the already-paid simple module spelling is split. Actual declarations
    # and every observed Name are always decoded structurally.
    need(type(text) is str and bool(text) and
         all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", x) for x in text.split(".")),
         "PAID_SIMPLE_MODULE_NAME")
    return [["str", part] for part in text.split(".")]


def unique_names(values: Any, reason: str, *, nonempty_names: bool = True) -> dict[str, list]:
    need(type(values) is list, reason)
    result = {}
    for value in values:
        name_components(value, anonymous=not nonempty_names)
        identifier = name_id(value)
        need(identifier not in result, reason + "_DUPLICATE")
        result[identifier] = value
    return result


def edge_ids(values: Any) -> list[str]:
    need(type(values) is list, "EDGE_NAMES")
    return sorted({name_id(name_components(v, anonymous=False)) for v in values})


def expression(value: Any) -> dict:
    keys(value, {"text", "expr", "codec"}, "EXPRESSION_FIELDS")
    need(value["codec"] == EXPR_CODEC and
         all(type(value[x]) is str and bool(value[x]) for x in ("text", "expr")),
         "ACTUAL_EXPRESSION_REQUIRED")
    return value


def _structural_ids(kind: str, value: Any) -> list[str]:
    need(type(value) is dict and value.get("tag") == kind, "STRUCTURAL_TAG")
    result = set()
    if kind in BODY_KINDS:
        keys(value, {"tag", "all"}, "MUTUAL_STRUCTURE")
        result.update(edge_ids(value["all"]))
    elif kind == "inductive":
        keys(value, {"tag", "all", "constructors", "parameters", "indices", "nested",
                     "recursive", "reflexive"}, "INDUCTIVE_STRUCTURE")
        for key in ("parameters", "indices", "nested"):
            nat(value[key], "INDUCTIVE_NAT")
        for key in ("recursive", "reflexive"):
            need(type(value[key]) is bool, "INDUCTIVE_BOOL")
        result.update(edge_ids(value["all"]))
        result.update(edge_ids(value["constructors"]))
    elif kind == "constructor":
        keys(value, {"tag", "inductive", "index", "parameters", "fields"}, "CONSTRUCTOR_STRUCTURE")
        result.add(name_id(name_components(value["inductive"], anonymous=False)))
        for key in ("index", "parameters", "fields"):
            nat(value[key], "CONSTRUCTOR_NAT")
    elif kind == "recursor":
        keys(value, {"tag", "all", "parameters", "indices", "motives", "minors", "k", "rules"},
             "RECURSOR_STRUCTURE")
        result.update(edge_ids(value["all"]))
        for key in ("parameters", "indices", "motives", "minors"):
            nat(value[key], "RECURSOR_NAT")
        need(type(value["k"]) is bool and type(value["rules"]) is list, "RECURSOR_RULES")
        seen = set()
        for rule in value["rules"]:
            keys(rule, {"constructor", "fields", "rhs", "rhs_constants"}, "RECURSOR_RULE")
            identifier = name_id(name_components(rule["constructor"], anonymous=False))
            need(identifier not in seen, "DUPLICATE_RECURSOR_RULE")
            seen.add(identifier)
            result.add(identifier)
            nat(rule["fields"], "RECURSOR_FIELDS")
            expression(rule["rhs"])
            result.update(edge_ids(rule["rhs_constants"]))
    elif kind == "quotient":
        keys(value, {"tag", "kind"}, "QUOTIENT_STRUCTURE")
        need(value["kind"] in {"type", "constructor", "lift", "induction"}, "QUOTIENT_KIND")
    else:
        keys(value, {"tag"}, "AXIOM_STRUCTURE")
    return sorted(result)


def _import_record(value: Any) -> str:
    keys(value, {"name", "import_all", "exported", "meta"}, "IMPORT_FIELDS")
    for key in ("import_all", "exported", "meta"):
        need(type(value[key]) is bool, "IMPORT_FLAG")
    return name_id(name_components(value["name"], anonymous=False))


def _checked(row: dict, data_ids: set[str]) -> bool:
    c = keys(row["checks"], {"stage", "type_checked", "body_checked", "type_is_proof",
        "type_returns_prop", "type_is_data", "data_policy", "errors"}, "CHECK_FIELDS")
    for key in ("type_checked", "body_checked", "type_is_proof", "type_returns_prop", "type_is_data"):
        need(c[key] is None or type(c[key]) is bool, "CHECK_BOOL_OR_NULL")
    need(type(c["errors"]) is list and all(type(x) is str and x for x in c["errors"]), "CHECK_ERRORS")
    safety = keys(row["safety"], {"is_unsafe", "is_partial", "definition_safety"}, "SAFETY_FIELDS")
    need(type(safety["is_unsafe"]) is bool and type(safety["is_partial"]) is bool,
         "ACTUAL_SAFETY")
    need(not (safety["is_unsafe"] and safety["is_partial"]), "SAFETY_CONTRADICTION")
    state = safety["definition_safety"]
    if row["kind"] == "definition":
        need(state in {"safe", "unsafe", "partial"} and
             safety["is_unsafe"] == (state == "unsafe") and
             safety["is_partial"] == (state == "partial"), "DEFINITION_SAFETY")
    else:
        need(state is None and safety["is_partial"] is False, "NONDEFINITION_SAFETY")
    if row["kind"] in {"theorem", "quotient"}:
        need(safety["is_unsafe"] is False, "SAFE_KERNEL_KIND")
    if safety["is_unsafe"] or safety["is_partial"]:
        need(c["stage"] == "NOT_CHECKED" and
             c["errors"] == ["UNSAFE_OR_PARTIAL_PINNED_REPLAY_SKIP"] and
             all(c[k] is None for k in ("type_checked", "body_checked", "type_is_proof",
                  "type_returns_prop", "type_is_data", "data_policy")), "SKIP_NOT_CHECKED")
        return False
    need(c["stage"] == "AFTER_EMPTY_KERNEL_REPLAY_CHECK_ORIGINAL_EXPRESSIONS"
         and c["type_checked"] is True and c["errors"] == [], "ACTUAL_ORIGINAL_TYPE_CHECK")
    need(c["body_checked"] is (True if row["body"] is not None else None), "ACTUAL_ORIGINAL_BODY_CHECK")
    need(type(c["type_is_proof"]) is bool and type(c["type_returns_prop"]) is bool and
         not (c["type_is_proof"] and c["type_returns_prop"]), "PROOF_VS_PREDICATE")
    need(row["kind"] != "theorem" or c["type_is_proof"] is True, "THEOREM_IS_PROOF")
    if name_id(row["name"]) in data_ids:
        need(c["data_policy"] == "EXPLICIT_NAME_AND_KERNEL_STRING_TYPE" and
             c["type_is_data"] is True and c["type_is_proof"] is False and
             c["type_returns_prop"] is False, "APPROVED_STRING_DATA_TYPE")
    else:
        need(c["data_policy"] is None and c["type_is_data"] is None, "DATA_NOT_COMPLEMENT")
    return True


def windows_key(path: Any) -> str:
    need(type(path) is str and path and "\x00" not in path and ntpath.isabs(path)
         and not path.startswith(("\\\\", "//")), "ABSOLUTE_ORDINARY_WINDOWS_PATH")
    drive, tail = ntpath.splitdrive(path)
    need(re.fullmatch(r"[A-Za-z]:", drive) is not None and ":" not in tail,
         "WINDOWS_DRIVE_OR_STREAM")
    return ntpath.normcase(ntpath.normpath(path))


def validate_regions(headers: list[dict], regions: list[dict], plans: list[dict]) -> dict:
    expected = {}
    by_module = {}
    for plan in plans:
        keys(plan, {"module", "olean_parts", "ir_parts"}, "ARTIFACT_PLAN_FIELDS")
        identifier = name_id(name_components(plan["module"], anonymous=False))
        need(identifier not in by_module, "DUPLICATE_PLAN_MODULE")
        need(type(plan["olean_parts"]) is list and 1 <= len(plan["olean_parts"]) <= 3 and
             type(plan["ir_parts"]) is list and len(plan["ir_parts"]) <= 2, "ARTIFACT_PART_GROUPS")
        by_module[identifier] = plan
        for group in ("olean_parts", "ir_parts"):
            for index, path in enumerate(plan[group]):
                key = windows_key(path)
                need(key not in expected, "ARTIFACT_PATH_ALIAS")
                expected[key] = {"module": plan["module"], "group": group, "index": index, "path": path}
    required = set()
    actual_modules = set()
    for header in headers:
        identifier = name_id(header["name"])
        need(identifier in by_module, "OBSERVED_MODULE_MISSING_PLAN")
        actual_modules.add(identifier)
        plan = by_module[identifier]
        # The selected backend uses global private/importAll. The pinned importer
        # loads all supplied IR parts, including [] for legacy single-olean modules.
        need(header["import"]["import_all"] is True, "PRIVATE_IMPORT_ALL")
        groups = ["ir_parts"] + (["olean_parts"] if header["has_data"] else [])
        for group in groups:
            required.update(windows_key(path) for path in plan[group])
    observed = {}
    for index, row in enumerate(regions):
        keys(row, {"record", "index", "path", "mapped_bytes", "is_memory_mapped", "basis"},
             "REGION_FIELDS")
        need(row["record"] == "REGION" and type(row["index"]) is int and row["index"] == index,
             "REGION_ORDER")
        nat(row["mapped_bytes"], "REGION_SIZE")
        need(row["mapped_bytes"] > 0 and type(row["is_memory_mapped"]) is bool and
             row["basis"] == "COMPACTED_REGION_RETURNED_BY_ACTUAL_READ", "ACTUAL_REGION")
        key = windows_key(row["path"])
        need(key in required and key not in observed, "UNEXPECTED_OR_DUPLICATE_ACTUAL_REGION")
        observed[key] = row
    need(set(observed) == required, "MISSING_ACTUAL_SELECTED_PART")
    return {"basis": "ACTUAL_HEADER_REGIONS_MATCHED_TO_PRIOR_UNIQUE_PATH_REGISTRY",
            "observations": [{"actual": observed[k], "expected_binding": expected[k]}
                             for k in sorted(observed)],
            "unused_plan_modules": [p["module"] for k, p in by_module.items() if k not in actual_modules],
            "historical_descendant_OS_trace_claimed": False}


def _wire_request_scope(request):
    keys(request, {"schema", "mode", "subject_sha256", "local_modules", "root_modules",
                   "ordered_targets", "import_artifacts", "data_names"}, "WIRE_INPUT_FIELDS")
    need(request["schema"] == WIRE_SCHEMA and request["mode"] == MODE and
         digest(request["subject_sha256"]), "WIRE_INPUT_IDENTITY")
    local = unique_names(request["local_modules"], "LOCAL_SCOPE")
    roots = unique_names(request["root_modules"], "ROOT_SCOPE")
    targets = unique_names(request["ordered_targets"], "TARGET_SCOPE")
    data = unique_names(request["data_names"], "DATA_POLICY_NAMES")
    need(bool(local) and bool(targets) and set(roots) <= set(local) and
         set(targets) <= set(local), "MODULE_SCOPE")
    return local, targets, data


def _append_header_module(row, headers, header_data_ids):
    keys(row, {"record", "index", "name", "import", "has_data", "ir_phases", "is_module",
               "imports", "data_names", "extra_names"}, "HEADER_FIELDS")
    need(type(row["index"]) is int and row["index"] == len(headers), "HEADER_INDEX")
    name_components(row["name"], anonymous=False)
    need(_import_record(row["import"]) == name_id(row["name"]), "HEADER_IMPORT_NAME")
    need(type(row["has_data"]) is bool and type(row["is_module"]) is bool and
         type(row["ir_phases"]) is str and bool(row["ir_phases"]), "HEADER_FLAGS")
    need(type(row["imports"]) is list, "HEADER_IMPORTS")
    for item in row["imports"]:
        _import_record(item)
    header_data_ids.append(set(unique_names(row["data_names"], "HEADER_DATA_NAMES")))
    unique_names(row["extra_names"], "HEADER_EXTRA_NAMES")
    headers.append(row)


def _append_wire_declaration(row, all_names, declarations, headers, header_data_ids, data):
    keys(row, {"record", "name", "display", "origin", "kind", "level_parameters", "type",
               "body", "safety", "structure", "checks"}, "DECLARATION_FIELDS")
    identifier = name_id(name_components(row["name"], anonymous=False))
    need(identifier in all_names and identifier not in declarations and row["kind"] in KINDS
         and type(row["display"]) is str, "ACTUAL_DECLARATION_IDENTITY")
    unique_names(row["level_parameters"], "LEVEL_PARAMETERS", nonempty_names=False)
    expression(row["type"])
    need((row["body"] is not None) == (row["kind"] in BODY_KINDS), "ACTUAL_BODY_KIND")
    if row["body"] is not None:
        expression(row["body"])
    origin = keys(row["origin"], {"index", "module"}, "ACTUAL_MODULE_ORIGIN")
    index = nat(origin["index"], "ORIGIN_INDEX")
    need(index < len(headers) and headers[index]["name"] == origin["module"],
         "MODULE_INDEX_BINDING")
    need(identifier in header_data_ids[index],
         "NAME_IN_ACTUAL_MODULE_DATA")
    _structural_ids(row["kind"], row["structure"])
    _checked(row, set(data))
    declarations[identifier] = row
    return identifier


def decode_wire(raw_text: str, request: dict) -> dict:
    """Strict low-level decoder. Caller must separately authenticate command/current inputs."""
    local, targets, data = _wire_request_scope(request)
    need(type(raw_text) is str, "WIRE_TEXT")
    begin = replay_start = replay_finish = complete = None
    headers, regions, local_rows = [], [], []
    header_data_ids = []
    declarations, edges = {}, {}
    stage = 0
    pending = None
    for line in raw_text.splitlines():
        if not line.startswith(WIRE_PREFIX):
            need(not line.startswith("FPG_ARCH2_"), "OTHER_ARCH2_PROTOCOL")
            continue
        row = exact_json(line[len(WIRE_PREFIX):])
        need(type(row) is dict and type(row.get("record")) is str, "WIRE_RECORD")
        tag = row["record"]
        need(complete is None, "TRAILING_PROTOCOL_RECORD")
        if tag == "BEGIN":
            need(stage == 0 and begin is None, "BEGIN_ORDER")
            keys(row, {"record", "schema", "mode", "subject_sha256", "population_basis",
                       "all_names", "count"}, "BEGIN_FIELDS")
            need(row["schema"] == WIRE_SCHEMA and row["mode"] == MODE and
                 row["subject_sha256"] == request["subject_sha256"] and
                 row["population_basis"] == "CHECKED_CONSTANTS_FULL_SMAP_FOLD", "BEGIN_SUBJECT")
            all_names = unique_names(row["all_names"], "POPULATION")
            need(nat(row["count"], "POPULATION_COUNT") == len(all_names), "POPULATION_COUNT")
            begin = row
            stage = 1
        elif tag == "HEADER_MODULE":
            need(stage == 1, "HEADER_ORDER")
            _append_header_module(row, headers, header_data_ids)
        elif tag == "REGION":
            need(stage in (1, 2) and headers, "REGION_ORDER")
            stage = 2
            regions.append(row)
        elif tag == "LOCAL_MODULE":
            need(stage in (2, 3), "LOCAL_MODULE_ORDER")
            stage = 3
            keys(row, {"record", "name", "names", "count", "observation"}, "LOCAL_MODULE_FIELDS")
            name_components(row["name"], anonymous=False)
            ns = unique_names(row["names"], "MODULE_NAMES")
            need(nat(row["count"], "MODULE_COUNT") == len(ns), "MODULE_NAME_COUNT")
            local_rows.append(row)
        elif tag == "REPLAY_START":
            need(stage == 3 and replay_start is None, "REPLAY_START_ORDER")
            keys(row, {"record", "backend", "candidate_names", "skipped_names", "safe_count",
                       "empty_initial_environment"}, "REPLAY_START_FIELDS")
            need(row["backend"] == BACKEND and row["empty_initial_environment"] is True,
                 "EMPTY_KERNEL_BACKEND")
            need(unique_names(row["candidate_names"], "REPLAY_CANDIDATES") == all_names,
                 "REPLAY_WHOLE_POPULATION")
            skipped = unique_names(row["skipped_names"], "REPLAY_SKIPS")
            need(set(skipped) <= set(all_names) and
                 nat(row["safe_count"], "SAFE_COUNT") == len(all_names) - len(skipped), "REPLAY_PARTITION")
            replay_start = row
            stage = 4
        elif tag == "REPLAY_FINISH":
            need(stage == 4 and replay_finish is None, "REPLAY_FINISH_ORDER")
            keys(row, {"record", "completed", "error", "theorem_duplicate_rule",
                       "original_body_followup"}, "REPLAY_FINISH_FIELDS")
            need(row["completed"] is True and row["error"] is None and
                 row["theorem_duplicate_rule"] == "PINNED_REPLAY_NAME_TYPE_LEVELS_ALL" and
                 row["original_body_followup"] == "CHECK_EACH_ORIGINAL_BODY_IN_RECONSTRUCTED_ENV",
                 "ACTUAL_EMPTY_REPLAY_COMPLETION")
            replay_finish = row
            stage = 5
        elif tag == "DECLARATION":
            need(stage == 5 and pending is None, "DECLARATION_ORDER")
            pending = _append_wire_declaration(row, all_names, declarations, headers, header_data_ids, data)
        elif tag == "EDGES":
            need(stage == 5 and pending is not None, "EDGE_ORDER")
            keys(row, {"record", "name", "type", "body", "structure"}, "EDGE_FIELDS")
            identifier = name_id(row["name"])
            need(identifier == pending and identifier not in edges, "EDGE_OBJECT_BINDING")
            row_ids = {key: edge_ids(row[key]) for key in ("type", "body", "structure")}
            decl = declarations[identifier]
            need(decl["body"] is not None or row_ids["body"] == [], "BODY_FREE_EDGE")
            need(row_ids["structure"] == _structural_ids(decl["kind"], decl["structure"]),
                 "STRUCTURAL_EDGE_COMPLETENESS")
            edges[identifier] = row_ids
            pending = None
        elif tag == "COMPLETE":
            need(stage == 5 and pending is None, "COMPLETE_ORDER")
            keys(row, {"record", "schema", "subject_sha256", "population_count", "declaration_count",
                "edge_count", "local_count", "local_module_count", "header_module_count", "region_count",
                "origin_errors", "check_errors", "replay_completed", "skipped_names", "completed",
                "all_local_scope_rows_emitted", "unimported_local_modules",
                "full_local_population_observed", *LIMITS}, "COMPLETE_FIELDS")
            complete = row
            stage = 6
        else:
            raise CollectorError("ARCH2_DIRECT_ERROR_OR_UNKNOWN_RECORD:" + tag)
    need(begin is not None and replay_start is not None and replay_finish is not None
         and complete is not None and stage == 6, "TRUNCATED_PROTOCOL")
    need(set(declarations) == set(edges) == set(all_names), "WHOLE_POPULATION_COVERAGE")
    header_ids = [name_id(x["name"]) for x in headers]
    need(len(header_ids) == len(set(header_ids)) and set(targets) <= set(header_ids),
         "COMPLETE_HEADER_LOCAL_SCOPE")
    need([row["name"] for row in local_rows] == request["local_modules"], "ALL_LOCAL_MODULES_IN_ORDER")
    local_ids = set()
    by_module = {}
    for identifier, decl in declarations.items():
        by_module.setdefault(name_id(decl["origin"]["module"]), set()).add(identifier)
    unimported = []
    for row in local_rows:
        module_id = name_id(row["name"])
        observed = by_module.get(module_id, set())
        imported = module_id in set(header_ids)
        status = ("IMPORTED_NONEMPTY" if observed else "IMPORTED_ZERO") if imported else "NOT_IMPORTED_UNPAID"
        need(row["observation"] == status, "IMPORTED_VS_UNIMPORTED_ZERO")
        if not imported:
            unimported.append(row["name"])
        reported = unique_names(row["names"], "LOCAL_NAMES")
        need(set(reported) == observed and not (local_ids & observed), "LOCAL_NAME_DENOMINATOR")
        local_ids.update(observed)
    skip_ids = {identifier for identifier, decl in declarations.items()
                if decl["safety"]["is_unsafe"] or decl["safety"]["is_partial"]}
    need(set(unique_names(replay_start["skipped_names"], "REPLAY_SKIPS")) == skip_ids ==
         set(unique_names(complete["skipped_names"], "COMPLETE_SKIPS")), "ACTUAL_SKIP_ACCOUNTING")
    counts = {"population_count": len(all_names), "declaration_count": len(declarations),
              "edge_count": len(edges), "local_count": len(local_ids), "local_module_count": len(local),
              "header_module_count": len(headers), "region_count": len(regions),
              "origin_errors": 0, "check_errors": 0}
    need(all(type(complete[k]) is int and complete[k] == v for k, v in counts.items()),
         "COMPLETION_COUNTS")
    need(complete["schema"] == WIRE_SCHEMA and complete["subject_sha256"] == request["subject_sha256"]
         and complete["completed"] is True and complete["replay_completed"] is True and
         complete["all_local_scope_rows_emitted"] is True and
         complete["unimported_local_modules"] == unimported and
         complete["full_local_population_observed"] is (not unimported) and
         all(complete[k] == v and type(complete[k]) is type(v) for k, v in LIMITS.items()),
         "COMPLETION_FLAGS")
    need(set(data) <= set(local_ids), "DATA_POLICY_NAME_NOT_OBSERVED_LOCAL")
    selection = validate_regions(headers, regions, request["import_artifacts"])
    missing = sorted({n for edge in edges.values() for values in edge.values() for n in values} - set(all_names))
    # Missing nodes remain explicit debt; no collectAxioms cache default may erase them.
    recursive_axioms = axiom_closures(declarations, edges)
    return {"schema": "ARCH2_DIRECT_DECODED_INVENTORY_V1",
            "subject_sha256": request["subject_sha256"], "all_names": all_names,
            "local_ids": sorted(local_ids), "declarations": declarations, "edges": edges,
            "unimported_local_modules": unimported,
            "full_local_population_observed": not unimported,
            "modules": local_rows, "header_modules": headers, "selection": selection,
            "missing_nodes": missing, "recursive_axioms": recursive_axioms,
            "axiom_basis": "EXPLICIT_ACTUAL_TYPE_BODY_STRUCTURAL_GRAPH_NOT_IMPORTED_CACHE",
            "skipped_ids": sorted(skip_ids), "population_sha256": sha(sorted(all_names)),
            "edge_sha256": sha(edges), "completion": complete, **LIMITS}



def axiom_closures(declarations: dict, edges: dict) -> dict[str, list[str]]:
    """Exact graph closure with SCCs; legitimate recursive support is not a cycle error.

    Iterative Kosaraju visits each edge linearly before propagating usually-small
    axiom sets on the condensation DAG. It avoids a full graph DFS for every one
    of the potentially hundreds of thousands of declarations.
    """
    adjacent = {n: set(edges[n]["type"] + edges[n]["body"] + edges[n]["structure"]) & declarations.keys()
                for n in declarations}
    reverse = {n: set() for n in declarations}
    for node, dependencies in adjacent.items():
        for dependency in dependencies:
            reverse[dependency].add(node)
    order, visited = [], set()
    for start in declarations:
        if start in visited:
            continue
        visited.add(start)
        stack = [(start, iter(adjacent[start]))]
        while stack:
            node, iterator = stack[-1]
            child = next(iterator, None)
            if child is None:
                stack.pop()
                order.append(node)
            elif child not in visited:
                visited.add(child)
                stack.append((child, iter(adjacent[child])))
    component, members = {}, []
    for start in reversed(order):
        if start in component:
            continue
        number = len(members)
        nodes, todo = [], [start]
        component[start] = number
        while todo:
            node = todo.pop()
            nodes.append(node)
            for child in reverse[node]:
                if child not in component:
                    component[child] = number
                    todo.append(child)
        members.append(nodes)
    dag = [set() for _ in members]
    own_axioms = [set() for _ in members]
    for node, dependencies in adjacent.items():
        number = component[node]
        if declarations[node]["kind"] == "axiom":
            own_axioms[number].add(node)
        dag[number].update(component[d] for d in dependencies if component[d] != number)
    answers = {}
    for start in range(len(members)):
        if start in answers:
            continue
        stack = [(start, False)]
        while stack:
            number, expanded = stack.pop()
            if number in answers:
                continue
            if expanded:
                value = set(own_axioms[number])
                for dependency in dag[number]:
                    value.update(answers[dependency])
                answers[number] = value
            else:
                stack.append((number, True))
                stack.extend((dependency, False) for dependency in dag[number] if dependency not in answers)
    return {n: sorted(answers[component[n]]) for n in declarations}

def ref_shape(reference: Any, *, external: bool = False) -> dict:
    keys(reference, {"path", "bytes", "sha256"}, "REFERENCE_FIELDS")
    path = reference["path"]
    need(type(path) is str and path and "\x00" not in path and
         type(reference["bytes"]) is int and reference["bytes"] > 0 and digest(reference["sha256"]),
         "REFERENCE_VALUE")
    if external and ntpath.isabs(path):
        windows_key(path)
    else:
        need(not PurePosixPath(path).is_absolute() and "\\" not in path and ":" not in path and
             all(x not in {"", ".", ".."} for x in path.split("/")), "RELATIVE_REFERENCE_PATH")
    return reference


def _file(root: Path, reference: dict, external_roots: list[str] | None = None) -> Path:
    ref_shape(reference, external=external_roots is not None)
    raw = reference["path"]
    if ntpath.isabs(raw):
        need(external_roots is not None and bool(external_roots), "UNAPPROVED_EXTERNAL_FILE")
        key = windows_key(raw)
        need(any(key.startswith(windows_key(base).rstrip("\\") + "\\") for base in external_roots),
             "EXTERNAL_ROOT_BOUNDARY")
        path = Path(raw)
    else:
        path = root / raw
    # Every existing component is checked; no glob, walk or discovery.
    for part in [path, *path.parents]:
        st = part.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & 0x400),
             "REPARSE_OR_SYMLINK")
    need(stat.S_ISREG(path.stat().st_mode), "PLAIN_FILE")
    return path


def read_ref(root: Path, reference: dict, external_roots: list[str] | None = None) -> bytes:
    raw = _file(root, reference, external_roots).read_bytes()
    need(len(raw) == reference["bytes"] and hashlib.sha256(raw).hexdigest() == reference["sha256"],
         "CURRENT_REFERENCE_BYTES")
    return raw


def _bound(root: Path, reference: dict) -> Any:
    return exact_json(read_ref(root, reference))


def _main_ref(reference: dict) -> None:
    ref_shape(reference)
    need(reference["path"].startswith(MAIN), "MAIN_CONTROL_REFERENCE")


def _binding(root: Path, path: Path) -> dict:
    raw = path.read_bytes()
    reference = {"path": path.relative_to(root).as_posix(), "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}
    read_ref(root, reference)
    return reference


def _absolute(root: Path, reference: dict) -> str:
    return str(Path(reference["path"]) if ntpath.isabs(reference["path"])
               else root / reference["path"])


def _exclusive_json(root: Path, path: Path, value: dict) -> dict:
    payload = canonical(value) + b"\n"
    with path.open("xb") as stream:
        written = stream.write(payload)
        need(type(written) is int and written == len(payload), "SHORT_EVIDENCE_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    reference = _binding(root, path)
    need(path.read_bytes() == payload, "EVIDENCE_READBACK")
    return reference


def _observed_output(value: Any, reason: str) -> dict:
    need(type(value) is dict and value.get("status") == "OBSERVED", reason)
    return ref_shape(value.get("binding"))


def _module_parts(root: Path, producer: dict, scope: dict,
                  external_receipts: list[dict], external_roots: list[str], *,
                  producer_scope: dict | None = None) -> tuple[list, list, list]:
    """Derive local parts from the current public producer, never caller local replacements."""
    observation = producer["last"]["output_observation"]
    need(type(observation) is dict and observation.get("errors") == [] and
         type(observation.get("modules")) is dict, "PRODUCER_OUTPUT_OBSERVATION")
    modules = observation["modules"]
    full_scope = scope if producer_scope is None else producer_scope
    need(set(modules) == set(full_scope["module_order"]), "ALL_PRODUCER_MODULE_OUTPUTS")
    selected = set(scope["module_order"])
    need(selected <= set(full_scope["module_order"])
         and scope["module_order"] == [m for m in full_scope["module_order"] if m in selected]
         and scope["source_vector"] == [r for r in full_scope["source_vector"] if r["module"] in selected],
         "SELECTED_PRODUCER_SOURCE_VECTOR")
    plans, registry, external = [], [], []
    for module in scope["module_order"]:
        group = modules[module]
        need(group.get("status") == "OBSERVED_BOUND_OUTPUT_GROUP", "LOCAL_OUTPUT_GROUP")
        outputs = group["outputs"]
        names = ["olean", "olean.server", "olean.private"]
        olean = []
        for role in names:
            value = outputs[role]
            if value.get("status") == "OBSERVED":
                need(len(olean) == names.index(role), "LOCAL_OLEAN_PART_GAP")
                binding = _observed_output(value, "LOCAL_OLEAN")
                read_ref(root, binding)
                olean.append(binding)
            else:
                need(value.get("status") == "ABSENT", "LOCAL_PART_OBSERVATION_UNKNOWN")
        need(olean, "LOCAL_OLEAN_MISSING")
        ir = []
        for role in ("ir.sig", "ir"):
            value = outputs[role]
            if value.get("status") == "OBSERVED":
                binding = _observed_output(value, "LOCAL_IR")
                read_ref(root, binding)
                ir.append(binding)
            else:
                need(value.get("status") == "ABSENT", "LOCAL_IR_OBSERVATION_UNKNOWN")
        if group["setup"]["isModule"]:
            need(len(olean) == 3 and len(ir) == 2, "MODULE_PRIVATE_AND_IR_PARTS")
        plans.append({"module": module_name(module),
                      "olean_parts": [_absolute(root, x) for x in olean],
                      "ir_parts": [_absolute(root, x) for x in ir]})
        for part_group, refs in (("olean_parts", olean), ("ir_parts", ir)):
            for index, reference in enumerate(refs):
                registry.append({"module": module_name(module), "group": part_group, "index": index,
                                 "reference": reference, "local": True})
    seen = set(scope["module_order"])
    for receipt_ref in external_receipts:
        receipt = _bound(root, receipt_ref)
        keys(receipt, {"schema", "module", "olean_parts", "ir_parts", "source_refs",
                       "causal_evidence"}, "EXTERNAL_PART_RECEIPT")
        module = receipt["module"]
        need(receipt["schema"] in {"ARCH2_FINITE_EXTERNAL_PARTS_V1", "ARCH2_FINITE_EXTERNAL_PARTS_V2"} and
             type(module) is str and module not in seen, "EXTERNAL_PART_IDENTITY")
        causal_validated = False
        if receipt["schema"] == "ARCH2_FINITE_EXTERNAL_PARTS_V2":
            causal = external_route.validate_external_causality(
                root, receipt["causal_evidence"], module)
            for field in ("source_refs", "olean_parts", "ir_parts"):
                need(sha(receipt[field]) == sha(causal[field]), "ACTUAL_FRESH_EXTERNAL_PARTS")
            causal_validated = True
        seen.add(module)
        need(type(receipt["olean_parts"]) is list and 1 <= len(receipt["olean_parts"]) <= 3 and
             type(receipt["ir_parts"]) is list and len(receipt["ir_parts"]) <= 2,
             "EXTERNAL_PART_GROUPS")
        for group in ("olean_parts", "ir_parts"):
            for index, reference in enumerate(receipt[group]):
                read_ref(root, reference, external_roots)
                registry.append({"module": module_name(module), "group": group, "index": index,
                                 "reference": reference, "local": False})
        need(type(receipt["source_refs"]) is list, "EXTERNAL_SOURCE_VECTOR")
        for reference in receipt["source_refs"]:
            read_ref(root, reference, external_roots)
        if receipt["causal_evidence"] is not None:
            # Binding a named receipt is not its semantic/source-artifact validation.
            read_ref(root, receipt["causal_evidence"])
        external.append({"receipt": receipt_ref, "module": module,
                         "source_refs": receipt["source_refs"],
                         "causal_evidence": receipt["causal_evidence"],
                         "causal_evidence_validated": causal_validated})
        plans.append({"module": module_name(module),
                      "olean_parts": [_absolute(root, x) for x in receipt["olean_parts"]],
                      "ir_parts": [_absolute(root, x) for x in receipt["ir_parts"]]})
    # Global path alias checks are also applied before the native command starts.
    flat = [windows_key(path) for p in plans for key in ("olean_parts", "ir_parts") for path in p[key]]
    need(len(flat) == len(set(flat)), "PRECOMMAND_PART_ALIAS")
    return plans, registry, external


def _load_current(root: Path, policy_ref: dict) -> dict:
    """No prequalified context parameter; all authorities/current producer are reloaded."""
    root = root.resolve()
    _main_ref(policy_ref)
    policy = coverage.load_exact_coverage_policy(root, policy_ref)
    producer_scope = coverage.derive_module_scope(root, policy["target"])
    scope = coverage._collection_scope(root, policy, producer_scope)
    approval_ref = policy["collector_approval"]
    _main_ref(approval_ref)
    approval = _bound(root, approval_ref)
    keys(approval, {"schema", "decision", "purpose", "mode", "scope_sha256", "implementation_refs",
                    "inspection_program", "toolchain", "api_review", "external_parts",
                    "external_roots", "data_policy", "command_contract", "environment", "tooling_inputs"},
         "DIRECT_APPROVAL_FIELDS")
    need(approval["schema"] == "ARCH2_DIRECT_UNION_COLLECTOR_APPROVAL_V1" and
         approval["decision"] == "EXACT_COLLECTOR_IMPLEMENTATION_APPROVED" and
         approval["purpose"] == PURPOSE and approval["mode"] == MODE and
         approval["scope_sha256"] == scope["scope_sha256"] and
         approval["command_contract"] == "BASIS_GENERATION_COMMAND_V2", "DIRECT_APPROVAL")
    need(getattr(generation, "COMMAND_SCHEMA", None) == "BASIS_GENERATION_COMMAND_V2", "V2_SUPERVISION")
    need(type(approval["implementation_refs"]) is list, "IMPLEMENTATION_VECTOR")
    paths_seen = set()
    required = set(generation.IMPLEMENTATIONS) | {ADAPTER, PROGRAM, "tools/coordinator/arch2_coverage.py",
        "tools/coordinator/generation_recovery.py", "tools/coordinator/interrupted_generation_recovery.py",
        "tools/coordinator/lean_resource_lock.py", "tools/coordinator/arch2_replay_settlement.py",
        "tools/coordinator/strict_evidence_io.py"}
    for reference in approval["implementation_refs"]:
        need(reference["path"] not in paths_seen, "IMPLEMENTATION_DUPLICATE")
        paths_seen.add(reference["path"])
        read_ref(root, reference)
    need(required <= paths_seen and approval["inspection_program"]["path"] == PROGRAM and
         approval["inspection_program"] in approval["implementation_refs"], "EXACT_PROGRAM_AND_ADAPTER")
    need(Path(__file__).resolve() == (root / ADAPTER).resolve(), "ACTUAL_ADAPTER_IMPORT_PATH")
    need(Path(strict_evidence_io.__file__).resolve() ==
         (root / "tools/coordinator/strict_evidence_io.py").resolve(), "ACTUAL_EVIDENCE_IO_IMPORT_PATH")
    _main_ref(approval["api_review"])
    api = _bound(root, approval["api_review"])
    keys(api, {"schema", "backend", "source_refs", "source_binary_boundary"}, "PINNED_API_REVIEW")
    need(api["schema"] == "ARCH2_DIRECT_UNION_PINNED_API_REVIEW_V1" and api["backend"] == BACKEND and
         api["source_binary_boundary"] == "PINNED_TOOLCHAIN_TRUST_NOT_SOURCE_BINARY_CERTIFICATE" and
         type(api["source_refs"]) is list and bool(api["source_refs"]), "PINNED_API_BINDING")
    for reference in api["source_refs"]:
        read_ref(root, reference)
    tools = replay.toolchain_identity(root)
    need(tools == approval["toolchain"], "CURRENT_PINNED_TOOLS")
    keys(approval["environment"], {"LEAN_NUM_THREADS"}, "ENVIRONMENT_CONTRACT")
    need(type(approval["environment"]["LEAN_NUM_THREADS"]) is str and
         approval["environment"]["LEAN_NUM_THREADS"] == "1", "THREAD_CONTRACT")
    need(type(approval["external_roots"]) is list and type(approval["external_parts"]) is list,
         "FINITE_EXTERNAL_INPUTS")
    for path in approval["external_roots"]:
        windows_key(path)
    need(type(approval["tooling_inputs"]) is list, "DECLARED_TOOLING_INPUTS")
    for tooling in approval["tooling_inputs"]:
        keys(tooling, {"role", "reference"}, "TOOLING_INPUT_FIELDS")
        need(tooling["role"] in {"LEAN_PROGRAM_IMPORT", "DYNAMIC_LIBRARY", "PLUGIN"},
             "TOOLING_INPUT_ROLE")
        read_ref(root, tooling["reference"], approval["external_roots"])
    producer = generation.accepted_recovery_producer(root, policy["generation"])
    need(producer["anchor"].get("profile") == producer_scope["profile"] and
         producer["current_inputs"]["sources"] == producer_scope["source_vector"] and
         producer["current_inputs"]["source_vector_sha256"] == producer_scope["source_vector_sha256"],
         "CURRENT_PRODUCER_SCOPE")
    need(len(producer_scope["module_order"]) == 653 and len(producer_scope["root_modules"]) == 354 and
         len(producer_scope["unreached_modules"]) == 299 and len(producer_scope["ordered_targets"]) == 164 and
         producer_scope["ordered_targets"][0] == "FinitePGroups", "PAID_FIXED_SCOPE")
    plans, registry, external = _module_parts(root, producer, scope,
        approval["external_parts"], approval["external_roots"], producer_scope=producer_scope)
    data_names, data_ids = [], set()
    need(type(approval["data_policy"]) is list, "EXPLICIT_DATA_POLICY")
    source_by_path = {x["path"]: {k: x[k] for k in ("path", "bytes", "sha256")}
                      for x in scope["source_vector"]}
    dispositions = {x["id"]: x for x in policy["dispositions"] if x["role"] == "DATA_ONLY"}
    for row in approval["data_policy"]:
        keys(row, {"name", "type", "source", "disposition"}, "DATA_POLICY")
        identifier = name_id(name_components(row["name"], anonymous=False))
        need(identifier not in data_ids and row["type"] == "String" and
             identifier in dispositions and row["disposition"] == dispositions[identifier] and
             source_by_path.get(row["source"]["path"]) == row["source"] and
             row["source"] == row["disposition"]["source"], "DATA_SOURCE_DISPOSITION")
        read_ref(root, row["source"])
        data_ids.add(identifier)
        data_names.append(row["name"])
    static = {"schema": "ARCH2_DIRECT_STATIC_INPUTS_V1", "target": TARGET, "purpose": PURPOSE, "mode": MODE,
              "policy": policy_ref, "collector_approval": approval_ref,
              "scope_sha256": scope["scope_sha256"], "profile": scope["profile"],
              "producer": producer["anchor"], "toolchain": tools,
              "implementation_refs": approval["implementation_refs"], "api_review": approval["api_review"],
              "derived_config": producer["derived_config"], "parts": registry,
              "external_receipts": external, "external_roots": approval["external_roots"],
              "data_policy": approval["data_policy"], "environment": approval["environment"],
              "declared_tooling_inputs": approval["tooling_inputs"],
              "tooling_selection_observed": False}
    return {"policy": policy, "scope": scope, "approval": approval, "producer": producer,
            "static": static, "static_sha256": sha(static), "plans": plans,
            "registry": registry, "external": external, "data_names": data_names}




def _recorded_result_shape(root: Path, result: Any) -> dict:
    keys(result, {"schema", "purpose", "backend", "policy", "admission", "subject", "input",
        "command", "command_record", "actual_process_exit_code", "actual_process_kind",
        "adapter_exit_code", "command_attempts", "no_further_children", "terminal_evidence_qualified",
        "finished_at_utc", "observed_environment_inventory_qualified", "inventory", "validation_error",
        "external_source_artifact_bridge", "external_causal_evidence_requires_coverage_consumer",
        *LIMITS}, "RESULT_FIELDS")
    attempts = result["command_attempts"]
    need(type(attempts) is list and len(attempts) == 1, "SINGLE_COMMAND_ATTEMPT")
    attempt = keys(attempts[0], {"record", "reference", "adapter_exit_code"}, "COMMAND_ATTEMPT_FIELDS")
    need(attempt["record"] == result["command_record"] and attempt["reference"] == result["command"],
         "RECORDED_COMMAND_PREFIX")
    record = result["command_record"]
    need(type(record) is dict and result["actual_process_exit_code"] == record.get("actual_child_exit_code")
         and type(result["actual_process_exit_code"]) is type(record.get("actual_child_exit_code"))
         and result["actual_process_kind"] == record.get("returncode_kind")
         and result["finished_at_utc"] == record.get("finished_at_utc")
         and result["no_further_children"] is True and result["terminal_evidence_qualified"] is False,
         "ACTUAL_TERMINAL_FIELDS_NOT_RELABELLED")
    if result["command"] is not None:
        need(_bound(root, result["command"]["metadata"]) == record, "ACTUAL_PROCESS_METADATA")
    return result

def _fingerprint_payload(context: dict, policy_ref: dict) -> dict:
    """Pure field constructor; only private call sites receive a reloaded context."""
    return {"schema": "ARCH2_DIRECT_FINGERPRINT_V1", "target": TARGET, "purpose": PURPOSE, "mode": MODE,
            "policy": policy_ref, "static_inputs_sha256": context["static_sha256"]}


def collector_input_snapshot(root: Path, policy_ref: dict) -> dict:
    """Public request-time data, without any future build/admission/input-file ref."""
    context = _load_current(root.resolve(), policy_ref)
    return {"schema": "ARCH2_DIRECT_REQUEST_SNAPSHOT_V1", "target": TARGET, "purpose": PURPOSE, "mode": MODE,
            "policy": policy_ref, "static_inputs": context["static"],
            "snapshot_sha256": context["static_sha256"],
            "fingerprint_payload": _fingerprint_payload(context, policy_ref),
            "modules": context["scope"]["ordered_targets"], **LIMITS}


def broker_context(root: Path, policy_ref: dict) -> dict:
    """Exact full-purpose Broker context; no fabricated pilot declarations.

    The future Main route index is resolved by the separately reviewed
    full-purpose route, before this call. This function independently reloads
    the protected policy and all current static inputs through the public
    snapshot API. No future build/admission/result belongs in this snapshot.
    """
    snapshot = collector_input_snapshot(root, policy_ref)
    return {"asset_id": TARGET,
            "contract": {"purpose": PURPOSE, "mode": MODE, "modules": snapshot["modules"]},
            "snapshot": snapshot}


def validate_running_result(root: Path, policy_ref: dict, admission_ref: dict,
                            input_ref: dict, result_ref: dict) -> dict:
    """Zero-only pre-finalization validation. No dependency on a future PASS event.

    A nonzero terminal is not certified here; the separate Main-owned terminal
    resource-settlement hook remains required. The recorded actual integer is
    retained in the result and must not be replaced by UNKNOWN or synthetic 1.
    """
    root = root.resolve()
    context, admission, subject, request, command_digest = _current_execution(
        root, policy_ref, admission_ref, input_ref, finished=False)
    result = _recorded_result_shape(root, _bound(root, result_ref))
    need(result_ref["path"] == ".coord/arch2_direct/" + admission["build_id"] + "/result.json"
         and result.get("schema") == "ARCH2_DIRECT_EXECUTION_RESULT_V1"
         and result.get("purpose") == PURPOSE and result.get("backend") == BACKEND
         and result.get("policy") == policy_ref and result.get("admission") == admission_ref
         and result.get("subject") == subject and result.get("input") == input_ref,
         "RUNNING_RESULT_SUBJECT")
    spec = command_spec(root, context, admission, input_ref)
    raw = generation.validate_command(root, spec, result["command"], command_digest)
    inventory = decode_wire(raw, request)
    _bind_actual_part_sizes(root, context, inventory)
    need(result.get("inventory") == inventory and
         result.get("observed_environment_inventory_qualified") is True and
         type(result.get("actual_process_exit_code")) is int and result["actual_process_exit_code"] == 0
         and result.get("actual_process_kind") == "ACTUAL_CHILD_EXIT" and
         type(result.get("adapter_exit_code")) is int and result["adapter_exit_code"] == 0
         and result.get("validation_error") is None and result.get("no_further_children") is True
         and result.get("terminal_evidence_qualified") is False
         and result.get("external_source_artifact_bridge") is False
         and all(result.get(k) == v and type(result.get(k)) is type(v) for k, v in LIMITS.items()),
         "RUNNING_RESULT_RECOMPUTED_ZERO")
    return {"schema": "ARCH2_DIRECT_RUNNING_ZERO_EVIDENCE_V1",
            "result": result_ref, "input": input_ref, "inventory": inventory,
            "actual_process_exit_code": 0, "actual_process_kind": "ACTUAL_CHILD_EXIT",
            "no_further_children": True, "external_source_artifact_bridge": False, **LIMITS}

def _admission(root: Path, reference: dict, context: dict, *, finished: bool) -> dict:
    """Future Main-only index plus actual Broker row. No actor-string shortcut."""
    _main_ref(reference)
    index_ref = _binding(root, root / ADMISSION_INDEX)
    index = _bound(root, index_ref)
    keys(index, {"schema", "admissions"}, "ADMISSION_INDEX")
    need(index["schema"] == "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX_V1" and
         type(index["admissions"]) is list and index["admissions"].count(reference) == 1,
         "ACTUAL_INDEXED_ADMISSION")
    admission = _bound(root, reference)
    keys(admission, {"schema", "purpose", "mode", "policy", "collector_approval", "build_id",
        "task_id", "run_id", "validated_target", "source_request_sha256", "content_key",
        "static_inputs_sha256", "command"}, "ADMISSION_FIELDS")
    need(admission["schema"] == "ARCH2_DIRECT_COLLECTOR_ADMISSION_V1" and
         admission["purpose"] == PURPOSE and admission["mode"] == MODE and
         admission["validated_target"] == TARGET and
         admission["policy"] == context["static"]["policy"] and
         admission["collector_approval"] == context["static"]["collector_approval"] and
         admission["static_inputs_sha256"] == context["static_sha256"] and
         digest(admission["source_request_sha256"]) and digest(admission["content_key"]) and
         type(admission["build_id"]) is str and _BID.fullmatch(admission["build_id"]) is not None,
         "ADMISSION_SUBJECT")
    need(replay.REPLAY_TAG == "BASIS_REPLAY_V1" and
         admission["command"] == [replay.REPLAY_TAG, TARGET],
         "CANONICAL_EXISTING_REPLAY_ROUTE")
    # This new purpose/fingerprint integration is an explicit required successor.
    # Current 26-query routes cannot satisfy it and are never relabelled.
    db = root / ".coord/state.sqlite"
    need(db.is_file(), "BROKER_DATABASE_ABSENT")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (admission["build_id"],)).fetchone()
    need(row is not None, "BROKER_ROW")
    row = dict(row)
    need(row["state"] == ("DONE" if finished else "RUNNING") and
         row.get("build_kind") == "BASIS_REPLAY" and row.get("class") == "B2" and
         row.get("resource_class") == "B2" and canonical_replay_row_policy(row, TARGET) and
         type(row.get("exclusive")) is int and row["exclusive"] == 0 and
         row.get("scheduling_policy") == "MAIN_BASIS_REPLAY_HEAVY" and
         not row.get("worker_id") and not row.get("lease_id") and
         row.get("command_origin") == "MAIN_CANONICAL_BUILDER" and
         row.get("provenance_status") == "MAIN_STRUCTURED_VALIDATED" and
         exact_json(row["cmd"]) == admission["command"], "ACTUAL_MAIN_BROKER_ADMISSION")
    for key in ("build_id", "task_id", "run_id", "validated_target", "source_request_sha256", "content_key"):
        need(row.get(key) == admission[key], "ADMISSION_ROW:" + key)
    fingerprint = exact_json(row["content_fingerprint"])
    need(sha(fingerprint) == admission["content_key"] and fingerprint.get("arch2_collector") == _fingerprint_payload(context, admission["policy"]),
         "EXPLICIT_DIRECT_PURPOSE_FINGERPRINT")
    if finished:
        need(type(row.get("exit_code")) is int and row["exit_code"] == 0 and row.get("tokens") == 0,
             "FINISHED_MAIN_ZERO")
    else:
        need(row.get("exit_code") is None and type(row.get("tokens")) is int and row["tokens"] > 0,
             "ACTIVE_MAIN_TOKEN")
    return admission


def _subject(context: dict, admission_ref: dict, admission: dict) -> dict:
    return {"schema": "ARCH2_DIRECT_INPUT_SUBJECT_V1", "static_inputs": context["static"],
            "admission": admission_ref, "broker_build_id": admission["build_id"]}


def _request(context: dict, subject: dict) -> dict:
    scope = context["scope"]
    return {"schema": WIRE_SCHEMA, "mode": MODE, "subject_sha256": sha(subject),
            "local_modules": [module_name(x) for x in scope["module_order"]],
            "root_modules": [module_name(x) for x in scope["root_modules"]],
            "ordered_targets": [module_name(x) for x in scope["ordered_targets"]],
            "import_artifacts": context["plans"], "data_names": context["data_names"]}


def command_spec(root: Path, context: dict, admission: dict, input_ref: dict) -> dict:
    directory = root / ".coord/arch2_direct" / admission["build_id"]
    need(input_ref["path"] == (directory / "input.json").relative_to(root).as_posix(),
         "EXACT_COMMAND_INPUT_PATH")
    tools = context["approval"]["toolchain"]["tools"]
    argv = [tools["lake"]["path"], "-d", str(root), "-f",
            str(root / context["producer"]["derived_config"]["path"]), "env",
            tools["lean"]["path"], "--run", str(root / PROGRAM), MODE, str(root / input_ref["path"])]
    return {"role": ROLE, "argv": argv, "path": directory / "collector.log"}


def prepare_input(root: Path, policy_ref: dict, admission_ref: dict) -> dict:
    """Future authorized integration only. Does not start a child."""
    root = root.resolve()
    context = _load_current(root, policy_ref)
    admission = _admission(root, admission_ref, context, finished=False)
    subject = _subject(context, admission_ref, admission)
    request = _request(context, subject)
    directory = root / ".coord/arch2_direct" / admission["build_id"]
    for parent in [directory.parent, *directory.parent.parents]:
        if parent.exists():
            st = parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)
                 and not (getattr(st, "st_file_attributes", 0) & 0x400), "ATTEMPT_DIRECTORY_REPARSE")
    directory.mkdir(parents=True, exist_ok=False)
    input_ref = _exclusive_json(root, directory / "input.json", request)
    return {"subject": subject, "input": input_ref, "request": request}


def _current_execution(root: Path, policy_ref: dict, admission_ref: dict,
                       input_ref: dict, *, finished: bool) -> tuple[dict, dict, dict, dict, str]:
    context = _load_current(root, policy_ref)
    admission = _admission(root, admission_ref, context, finished=finished)
    subject = _subject(context, admission_ref, admission)
    request = _request(context, subject)
    need(read_ref(root, input_ref) == canonical(request) + b"\n", "EXACT_BOUND_INPUT_JSON")
    command_digest = sha({"subject": subject, "input": input_ref})
    return context, admission, subject, request, command_digest


def execute(root: Path, policy_ref: dict, admission_ref: dict, input_ref: dict) -> dict:
    """Use the installed original-handle supervisor, never another process engine."""
    root = root.resolve()
    context, admission, subject, request, command_digest = _current_execution(
        root, policy_ref, admission_ref, input_ref, finished=False)
    spec = command_spec(root, context, admission, input_ref)
    environment = os.environ.copy()
    environment.update(context["approval"]["environment"])
    def after():
        return _current_execution(root, policy_ref, admission_ref, input_ref, finished=False)[4]
    observed = generation.record_command(root, spec, environment, command_digest, after)
    result = {"schema": "ARCH2_DIRECT_EXECUTION_RESULT_V1", "purpose": PURPOSE,
              "backend": BACKEND, "policy": policy_ref, "admission": admission_ref,
              "subject": subject, "input": input_ref, "command": observed.get("reference"),
              "command_record": observed["record"],
              "actual_process_exit_code": observed["record"]["actual_child_exit_code"],
              "actual_process_kind": observed["record"]["returncode_kind"],
              "adapter_exit_code": observed["adapter_exit_code"],
              "command_attempts": [observed],
              "no_further_children": True,
              "terminal_evidence_qualified": False,
              "finished_at_utc": observed["record"].get("finished_at_utc"),
              "observed_environment_inventory_qualified": False, "inventory": None, "validation_error": None,
              "external_source_artifact_bridge": False,
              "external_causal_evidence_requires_coverage_consumer": context["external"], **LIMITS}
    try:
        need(observed["adapter_exit_code"] == 0 and observed.get("reference") is not None,
             "COMMAND_NOT_QUALIFIED_ZERO")
        raw = generation.validate_command(root, spec, observed["reference"], command_digest)
        inventory = decode_wire(raw, request)
        _bind_actual_part_sizes(root, context, inventory)
        result["inventory"] = inventory
        result["observed_environment_inventory_qualified"] = True
    except (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error) as exc:
        result["validation_error"] = type(exc).__name__ + ":" + str(exc)
        if result["adapter_exit_code"] == 0:
            result["adapter_exit_code"] = 2
    result_path = root / ".coord/arch2_direct" / admission["build_id"] / "result.json"
    result_ref = _exclusive_json(root, result_path, result)
    return {"result": result, "result_reference": result_ref,
            "actual_process_exit_code": result["actual_process_exit_code"],
            "adapter_exit_code": result["adapter_exit_code"]}


def _bind_actual_part_sizes(root: Path, context: dict, inventory: dict) -> None:
    registry = {windows_key(_absolute(root, row["reference"])): row for row in context["registry"]}
    for selected in inventory["selection"]["observations"]:
        actual = selected["actual"]
        row = registry[windows_key(actual["path"])]
        reference = row["reference"]
        read_ref(root, reference, None if row["local"] else context["approval"]["external_roots"])
        need(actual["mapped_bytes"] == reference["bytes"], "ACTUAL_REGION_MAPPING_SIZE")
        need(selected["expected_binding"]["module"] == row["module"] and
             selected["expected_binding"]["group"] == row["group"] and
             selected["expected_binding"]["index"] == row["index"], "ACTUAL_PART_ROLE_BINDING")


def validate_result(root: Path, policy_ref: dict, admission_ref: dict,
                    input_ref: dict, result_ref: dict, event_ref: dict) -> dict:
    """Reload DONE/public producer/current parts and raw output; never trust saved inventory."""
    root = root.resolve()
    context, admission, subject, request, command_digest = _current_execution(
        root, policy_ref, admission_ref, input_ref, finished=True)
    result = _recorded_result_shape(root, _bound(root, result_ref))
    expected_path = ".coord/arch2_direct/" + admission["build_id"] + "/result.json"
    need(result_ref["path"] == expected_path and
         result.get("schema") == "ARCH2_DIRECT_EXECUTION_RESULT_V1" and
         result.get("purpose") == PURPOSE and result.get("backend") == BACKEND and
         result.get("policy") == policy_ref and result.get("admission") == admission_ref and
         result.get("subject") == subject and result.get("input") == input_ref,
         "RESULT_SUBJECT")
    # Exact event is checked independently; a successful command is not a BUILD_PASS.
    keys(event_ref, {"event_id", "payload_sha256"}, "PASS_EVENT_REFERENCE")
    need(type(event_ref["event_id"]) is int and event_ref["event_id"] > 0 and
         digest(event_ref["payload_sha256"]), "PASS_EVENT_IDENTITY")
    with closing(sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        events = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                              (admission["build_id"],)).fetchall()
    need(len(events) == 1, "UNIQUE_MAIN_PASS")
    event = dict(events[0])
    need(event["event_id"] == event_ref["event_id"] and
         hashlib.sha256(event["payload"].encode("utf-8")).hexdigest() == event_ref["payload_sha256"]
         and event["task_id"] == admission["task_id"] and event["run_id"] == admission["run_id"],
         "MAIN_PASS_BINDING")
    payload = exact_json(event["payload"])
    need(type(payload.get("exit_code")) is int and payload["exit_code"] == 0 and
         payload.get("stale_input") is False and payload.get("content_key") == admission["content_key"]
         and payload.get("basis_environment_evidence") == {
             "path": result_ref["path"], "sha256": result_ref["sha256"]}, "EXPLICIT_PASS_RESULT")
    spec = command_spec(root, context, admission, input_ref)
    raw = generation.validate_command(root, spec, result["command"], command_digest)
    inventory = decode_wire(raw, request)
    _bind_actual_part_sizes(root, context, inventory)
    need(result.get("inventory") == inventory and result.get("observed_environment_inventory_qualified") is True
         and type(result.get("actual_process_exit_code")) is int and result["actual_process_exit_code"] == 0
         and result.get("actual_process_kind") == "ACTUAL_CHILD_EXIT" and
         type(result.get("adapter_exit_code")) is int and result["adapter_exit_code"] == 0
         and result.get("validation_error") is None and result.get("external_source_artifact_bridge") is False
         and all(result.get(k) == v and type(result.get(k)) is type(v) for k, v in LIMITS.items()),
         "RESULT_RECOMPUTED_QUALIFICATION")
    return {"schema": "ARCH2_DIRECT_VALIDATED_RESULT_V1", "inventory": inventory,
            "event": event_ref, "result": result_ref, "input": input_ref,
            "current_subject_sha256": sha(subject),
            "external_causal_evidence_requires_coverage_consumer": context["external"],
            "external_source_artifact_bridge": False, **LIMITS}



def decode_bounded_local_observation(raw_text: str, *, exports: list[str],
                                      scope_modules: list[str], limits: dict) -> dict:
    """Explicit bounded adapter; never a fresh collector/union payload.

    Callers must retain the original Main raw process receipt and current
    source/artifact lineage. The existing full ARCH2 acceptance route will
    reject this schema until its separately reviewed migration is installed.
    """
    observation = bounded.parse_output(raw_text, expected_exports=exports,
                                        expected_scope=scope_modules, limits=limits)
    return {"schema": "ARCH2_BOUNDED_LOCAL_OBSERVATION_V1", "observation": observation,
            "kernel_assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY",
            "raw_process_receipt_paid": False, "source_artifact_lineage_paid": False,
            "external_parent_closure_paid": False, "l3_semantics_paid": False,
            "l4_current_acceptance_paid": False, "fresh_empty_kernel_replay": False,
            "original_collector_evidence_compatible": False}
