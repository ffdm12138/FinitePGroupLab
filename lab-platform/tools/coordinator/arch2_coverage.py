"""Exact full-local coverage contracts; no compiler, writer or certificate issuer.

Preparation may derive the fixed module denominator. Public validation must reload
the protected Main approval index, current producer, raw collector/checker evidence
and finite dependency acceptances. Internal reducers only describe obligations.
No function turns the conditional 26-query contract into a full collector.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
from typing import Any
import generation_recovery as recipe
import fresh_full_tree as tree
import basis_generation as generation
import basis_inventory as replay

INDEX_PATH = "work/session/FRONTIER-20261115-R9/main/ARCH2_COVERAGE_APPROVAL_INDEX.json"
MAIN_PREFIX = "work/session/FRONTIER-20261115-R9/main/"
PURPOSE = "FULL_ARCH2_ENVIRONMENT_INVENTORY_V1"
SCOPE_SCHEMA = "ARCH2_MODULE_SCOPE_V1"
POLICY_SCHEMA = "ARCH2_COVERAGE_POLICY_V1"
SELECTED_POLICY_SCHEMA = "ARCH2_COVERAGE_POLICY_V2"
APPROVAL_SCHEMA = "ARCH2_COLLECTOR_APPROVAL_V1"
EVIDENCE_SCHEMA = "ARCH2_COLLECTOR_EVIDENCE_V1"
RESULT_SCHEMA = "ARCH2_COVERAGE_CONTRACT_RESULT_V1"
NAME_CODEC = "LEAN_NAME_COMPONENTS_V1"
POPULATION_PREFIX = "FPG_ARCH2_POPULATION_V2 "
DECLARATION_PREFIX = "FPG_ARCH2_DECLARATION_V2 "
EDGE_PREFIX = "FPG_ARCH2_EDGES_V2 "
COMPLETE_PREFIX = "FPG_ARCH2_COMPLETE_V2 "
KINDS = frozenset({"definition", "theorem", "opaque", "axiom", "constructor",
                   "recursor", "inductive", "quotient"})
BODY_KINDS = frozenset({"definition", "theorem", "opaque"})
STANDARD_AXIOM_NAMES = ("propext", "Classical.choice", "Quot.sound")
TRUST_ASSUMPTIONS = frozenset({"protected_Main_control", "ordinary_OS_filesystem",
                              "pinned_Lean_kernel_checker", "approved_Lake_launcher"})
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class CoverageError(ValueError):
    """Malformed or unauthenticated evidence; never an invented process exit."""


def _need(ok: bool, reason: str) -> None:
    if not ok:
        raise CoverageError("ARCH2_COVERAGE_" + reason)


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def _keys(value: Any, expected: set[str], reason: str) -> dict:
    _need(type(value) is dict and set(value) == expected, reason)
    return value


def _digest(value: Any) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _text(value: Any) -> bool:
    return type(value) is str and bool(value)


def _json(raw: bytes | str) -> Any:
    def pairs(items):
        value = {}
        for key, item in items:
            _need(key not in value, "DUPLICATE_JSON_KEY")
            value[key] = item
        return value
    def constant(value):
        raise CoverageError("ARCH2_COVERAGE_NONFINITE_JSON_NUMBER:" + value)
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CoverageError("ARCH2_COVERAGE_JSON") from exc


def _ref_shape(value: Any) -> dict:
    value = _keys(value, {"path", "bytes", "sha256"}, "REFERENCE_FIELDS")
    path = value["path"]
    _need(_text(path) and "\\" not in path and "\x00" not in path
          and not PurePosixPath(path).is_absolute()
          and ":" not in path and all(p not in {"", ".", ".."} for p in path.split("/")),
          "REFERENCE_PATH")
    _need(type(value["bytes"]) is int and value["bytes"] > 0 and _digest(value["sha256"]),
          "REFERENCE_DIGEST")
    return value


def _plain_file(root: Path, relative: str) -> Path:
    root = root.resolve()
    parts = relative.split("/")
    _need(bool(parts) and all(p not in {"", ".", ".."} for p in parts)
          and not PurePosixPath(relative).is_absolute() and "\\" not in relative
          and ":" not in relative and "\x00" not in relative, "FILE_PATH")
    path = root
    try:
        for part in parts:
            path = path / part
            st = path.lstat()
            _need(not stat.S_ISLNK(st.st_mode)
                  and not (getattr(st, "st_file_attributes", 0) & 0x400), "REPARSE_PATH")
        _need(stat.S_ISREG(st.st_mode) and path.resolve().is_relative_to(root), "REGULAR_FILE")
    except OSError as exc:
        raise CoverageError("ARCH2_COVERAGE_REQUIRED_FILE_UNPAID:" + relative) from exc
    return path


def _binding(root: Path, relative: str) -> dict:
    raw = _plain_file(root, relative).read_bytes()
    return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _read_ref(root: Path, reference: dict) -> bytes:
    _ref_shape(reference)
    raw = _plain_file(root, reference["path"]).read_bytes()
    _need(len(raw) == reference["bytes"]
          and hashlib.sha256(raw).hexdigest() == reference["sha256"], "CURRENT_BYTES_CHANGED")
    return raw


def _bound_json(root: Path, reference: dict) -> Any:
    return _json(_read_ref(root, reference))


def _name_id(name: Any) -> str:
    _need(type(name) is list and bool(name), "NAME_COMPONENTS")
    for component in name:
        _need(type(component) is list and len(component) == 2, "NAME_COMPONENT")
        tag, value = component
        _need((tag == "str" and type(value) is str)
              or (tag == "num" and type(value) is int and value >= 0), "NAME_COMPONENT_VALUE")
    return canonical_hash({"codec": NAME_CODEC, "components": name})


def _simple_name(text: str) -> list:
    return [["str", part] for part in text.split(".")]


def _ids(values: Any, reason: str) -> list[str]:
    _need(type(values) is list and all(_digest(x) for x in values)
          and values == sorted(set(values)), reason)
    return values


def _make_scope(profile: dict, sources: list, roots: list[str],
                targets: list[str], graph: dict) -> dict:
    """Pure metadata construction. The public wrapper enforces the paid counts."""
    _need(type(sources) is list and bool(sources), "SOURCE_VECTOR")
    modules = []
    for row in sources:
        _keys(row, {"module", "path", "bytes", "sha256"}, "SOURCE_ROW")
        _need(_text(row["module"])
              and row["path"] == row["module"].replace(".", "/") + ".lean", "SOURCE_MODULE")
        _ref_shape({k: row[k] for k in ("path", "bytes", "sha256")})
        modules.append(row["module"])
    _need(len(modules) == len(set(modules)), "DUPLICATE_MODULE")
    _need(type(roots) is list and len(roots) == len(set(roots)) and set(roots) <= set(modules),
          "ROOT_MODULES")
    _need(type(targets) is list and bool(targets) and len(targets) == len(set(targets))
          and set(targets) <= set(modules), "TARGET_ORDER")
    _need(graph["targets"] == targets and graph["root_modules"] == roots
          and graph["covered_modules"] == modules, "GRAPH_MODULE_SCOPE")
    rows = graph["graph_vector"]
    _need(type(rows) is list and [r["module"] for r in rows] == modules, "GRAPH_ORDER")
    local = {}
    for row in rows:
        _keys(row, {"module", "imports"}, "GRAPH_ROW")
        imports = row["imports"]
        _need(type(imports) is list and all(_text(x) for x in imports)
              and len(imports) == len(set(imports)), "GRAPH_IMPORTS")
        local[row["module"]] = [x for x in imports if x in set(modules)]
    colors = {}
    def visit(module):
        _need(colors.get(module) != 1, "IMPORT_CYCLE")
        if colors.get(module) == 2:
            return
        colors[module] = 1
        for dep in local[module]:
            visit(dep)
        colors[module] = 2
    for module in modules:
        visit(module)
    def closure(target):
        pending, seen = [target], set()
        while pending:
            node = pending.pop()
            if node not in seen:
                seen.add(node)
                pending.extend(local[node])
        return sorted(seen)
    closures = graph["target_closures"]
    _need(type(closures) is list and [x["target"] for x in closures] == targets,
          "TARGET_CLOSURE_ORDER")
    union = set()
    for row in closures:
        _keys(row, {"target", "local_dependency_closure_including_target"}, "TARGET_CLOSURE")
        actual = row["local_dependency_closure_including_target"]
        _need(actual == closure(row["target"]), "TARGET_CLOSURE_CHANGED")
        union.update(actual)
    _need(union == set(modules) and roots == closure(targets[0]), "COVERAGE_UNION")
    result = {
        "schema": SCOPE_SCHEMA, "profile": profile, "source_vector": sources,
        "source_vector_sha256": canonical_hash(sources),
        "import_graph_sha256": canonical_hash(rows), "module_order": modules,
        "root_modules": roots, "unreached_modules": [m for m in modules if m not in set(roots)],
        "ordered_targets": targets,
        "module_rows": [{"module": m, "inventory_state": "DECLARATION_INVENTORY_PENDING",
                         "declaration_count": None, "proof_count": None} for m in modules],
        "declaration_count": None, "proof_count": None,
        "runtime_qualified": False, "baseline_qualified": False,
    }
    return {**result, "scope_sha256": canonical_hash(result)}


def derive_module_scope(root: Path, target: str) -> dict:
    """Only paid immutable metadata, not a fresh source-tree census."""
    root = root.resolve()
    profile = recipe.get_recovery_profile(target)
    _need(profile.native_identity_required is True
          and profile.source_policy.approved_graph is not None, "APPROVED_PROFILE_REQUIRED")
    plan = tree.load_tree_plan(root)
    policy = profile.source_policy
    # These are the actual narrow component interfaces, not a fake full manifest.
    source_component = {
        "source_deltas": policy.delta_bindings(),
        "expected_source_vector": policy.expected_ref.binding(),
        "source_acceptance": policy.source_approval_ref.binding(),
        "current_hash_recipe_decision": policy.recipe_ref.binding(),
    }
    sources = recipe._load_profile_sources(root, profile, source_component, plan)
    recipe._load_approved_graph(root, profile,
                                {"approved_import_graph": policy.approved_graph.binding()}, plan)
    graph = _bound_json(root, policy.approved_graph.graph_evidence_ref.binding())
    result = _make_scope(profile.binding(), sources, plan["root_modules"], plan["targets"], graph)
    _need(len(result["module_order"]) == 653 and len(result["root_modules"]) == 354
          and len(result["unreached_modules"]) == 299 and len(result["ordered_targets"]) == 164
          and result["ordered_targets"][0] == "FinitePGroups"
          and result["source_vector_sha256"] == policy.expected_source_sha256
          and result["import_graph_sha256"] == policy.import_graph_sha256, "PAID_SCOPE_COUNTS")
    return result


def _selected_collection_scope(full_scope: dict, graph: dict, targets: list[str]) -> dict:
    """Pure projection of the already paid graph; no new producer or qualification."""
    _need(_make_scope(full_scope["profile"], full_scope["source_vector"],
                      full_scope["root_modules"], full_scope["ordered_targets"], graph)
          == full_scope, "COLLECTION_PARENT_GRAPH")
    modules = set(full_scope["module_order"])
    _need(type(targets) is list and bool(targets) and all(_text(x) for x in targets)
          and len(targets) == len(set(targets)) and set(targets) <= modules,
          "COLLECTION_TARGETS")
    imports = {r["module"]: [m for m in r["imports"] if m in modules]
               for r in graph["graph_vector"]}
    def closure(target):
        pending, seen = [target], set()
        while pending:
            module = pending.pop()
            if module not in seen:
                seen.add(module)
                pending.extend(imports[module])
        return sorted(seen)
    closures = [{"target": target, "local_dependency_closure_including_target": closure(target)}
                for target in targets]
    selected = set().union(*(set(r["local_dependency_closure_including_target"]) for r in closures))
    sources = [r for r in full_scope["source_vector"] if r["module"] in selected]
    selected_graph = {
        "targets": list(targets), "root_modules": closure(targets[0]),
        "covered_modules": [r["module"] for r in sources],
        "graph_vector": [r for r in graph["graph_vector"] if r["module"] in selected],
        "target_closures": closures,
    }
    result = _make_scope(full_scope["profile"], sources, selected_graph["root_modules"],
                         list(targets), selected_graph)
    del result["scope_sha256"]
    result["producer_scope_sha256"] = full_scope["scope_sha256"]
    return {**result, "scope_sha256": canonical_hash(result)}


def _collection_scope(root: Path, policy: dict, full_scope: dict) -> dict:
    """Internal projection only; callers obtain the full scope from its public validator."""
    _policy_shape(policy, full_scope)
    if policy["schema"] == POLICY_SCHEMA:
        return full_scope
    graph = _bound_json(root, full_scope["profile"]["approved_graph"]["graph_evidence"])
    return _selected_collection_scope(full_scope, graph, policy["collection_targets"])


def derive_collection_scope(root: Path, policy: dict) -> dict:
    """Reload the complete paid producer scope, then derive the Main-bound import closure."""
    return _collection_scope(root, policy, derive_module_scope(root, policy["target"]))


def _policy_shape(policy: Any, scope: dict) -> dict:
    selected = type(policy) is dict and policy.get("schema") == SELECTED_POLICY_SCHEMA
    _keys(policy, {"schema", "policy_id", "target", "module_scope_sha256", "generation",
                   "collector_approval", "accepted_axioms", "kernel_primitives", "dispositions",
                   "ordinary_trust", "require_complete_trace"} | ({"collection_targets"} if selected else set()),
          "POLICY_FIELDS")
    _need(policy["schema"] in {POLICY_SCHEMA, SELECTED_POLICY_SCHEMA} and _text(policy["policy_id"])
          and policy["target"] == scope["profile"]["target"]
          and policy["module_scope_sha256"] == scope["scope_sha256"], "POLICY_CURRENT_SCOPE")
    if selected:
        targets = policy["collection_targets"]
        _need(type(targets) is list and bool(targets) and all(_text(x) for x in targets)
              and len(targets) == len(set(targets)) and set(targets) <= set(scope["module_order"]),
              "COLLECTION_TARGETS")
    _need(type(policy["ordinary_trust"]) is list
          and set(policy["ordinary_trust"]) == TRUST_ASSUMPTIONS
          and len(policy["ordinary_trust"]) == len(TRUST_ASSUMPTIONS)
          and type(policy["require_complete_trace"]) is bool, "TRUST_POLICY")
    ax = policy["accepted_axioms"]
    _need(type(ax) is list and ax == sorted(STANDARD_AXIOM_NAMES), "AXIOM_POLICY")
    _ids(policy["kernel_primitives"], "PRIMITIVE_NAMES")
    _need(type(policy["dispositions"]) is list, "DISPOSITION_VECTOR")
    seen = set()
    for row in policy["dispositions"]:
        _keys(row, {"id", "role", "source", "body_sha256"}, "DISPOSITION_FIELDS")
        _need(_digest(row["id"]) and row["id"] not in seen
              and row["role"] in {"STATEMENT_ONLY", "DATA_ONLY"}
              and _digest(row["body_sha256"]), "DISPOSITION")
        _ref_shape(row["source"])
        seen.add(row["id"])
    _ref_shape(policy["collector_approval"])
    generation = _keys(policy["generation"], {
        "schema", "producer_kind", "origin_generation_build_id", "producer_build_id",
        "producer_content_key", "producer_result", "producer_event", "derived_config_sha256"},
        "GENERATION_ANCHOR_FIELDS")
    _need(generation["schema"] == "BASIS_GENERATION_DESCRIPTOR_V2"
          and generation["producer_kind"] == "LAKE_GENERATION_RECOVERY"
          and all(_digest(generation[x]) for x in ("producer_content_key", "derived_config_sha256")),
          "GENERATION_ANCHOR")
    # This is only the existing accepted_recovery_producer input component.
    # No asset/query contract or complete recovery manifest is synthesized.
    return policy


def _index(root: Path) -> tuple[dict, dict]:
    reference = _binding(root, INDEX_PATH)
    value = _bound_json(root, reference)
    _keys(value, {"schema", "policies"}, "APPROVAL_INDEX")
    _need(value["schema"] == "ARCH2_MAIN_APPROVAL_INDEX_V1" and type(value["policies"]) is list,
          "APPROVAL_INDEX_SCHEMA")
    ids = set()
    for row in value["policies"]:
        _keys(row, {"policy_id", "policy", "collector_approval", "executions",
                    "dependencies", "trace_acceptances"}, "INDEX_POLICY")
        _need(_text(row["policy_id"]) and row["policy_id"] not in ids, "INDEX_POLICY_ID")
        ids.add(row["policy_id"])
        for key in ("policy", "collector_approval"):
            _ref_shape(row[key])
        _need(type(row["executions"]) is list and type(row["dependencies"]) is list
              and type(row["trace_acceptances"]) is list, "INDEX_RECEIPTS")
    return value, reference


def load_exact_coverage_policy(root: Path, policy_ref: dict) -> dict:
    """Reload a fixed Main-controlled index; no actor-string or snapshot authority.

    A missing index/policy is currently unpaid. A future actually approved entry
    can pay it without changing this implementation or adding a hardcoded target.
    """
    root = root.resolve()
    index, _ = _index(root)
    matches = [x for x in index["policies"] if x["policy"] == policy_ref]
    _need(len(matches) == 1, "POLICY_NOT_INDEXED_BY_MAIN")
    policy = _bound_json(root, policy_ref)
    scope = derive_module_scope(root, policy.get("target"))
    _policy_shape(policy, scope)
    _need(matches[0]["policy_id"] == policy["policy_id"]
          and matches[0]["collector_approval"] == policy["collector_approval"],
          "POLICY_APPROVAL_ROLE")
    return policy


def _structural_constants(row: dict) -> list[str]:
    """Pinned structural fields are separate from an optional term value."""
    structure = row["structure"]
    if structure is None:
        return []  # Absence is recorded as debt, never as observed completeness.
    tag = {"inductive": "INDUCTIVE", "constructor": "CONSTRUCTOR",
           "recursor": "RECURSOR"}.get(row["kind"], "NONE")
    fields = {
        "NONE": {"kind"}, "INDUCTIVE": {"kind", "mutuals", "constructors"},
        "CONSTRUCTOR": {"kind", "inductive"},
        "RECURSOR": {"kind", "mutuals", "rules"},
    }[tag]
    _keys(structure, fields, "STRUCTURAL_FIELDS")
    _need(structure["kind"] == tag, "STRUCTURAL_KIND")
    if tag == "NONE":
        return []
    if tag == "CONSTRUCTOR":
        _need(_digest(structure["inductive"]), "CONSTRUCTOR_INDUCTIVE")
        # FoldConsts' ctor case includes its own name; the actual parent field
        # is also retained. Self edges are harmless under visited-set closure.
        return sorted({row["id"], structure["inductive"]})
    constants = set(_ids(structure["mutuals"], "STRUCTURAL_MUTUALS"))
    if tag == "INDUCTIVE":
        constants.update(_ids(structure["constructors"], "STRUCTURAL_CONSTRUCTORS"))
    else:
        _need(type(structure["rules"]) is list, "RECURSOR_RULES")
        constructors = set()
        for rule in structure["rules"]:
            _keys(rule, {"constructor", "fields", "rhs", "rhs_constants"}, "RECURSOR_RULE")
            _need(_digest(rule["constructor"]) and rule["constructor"] not in constructors
                  and type(rule["fields"]) is int and rule["fields"] >= 0,
                  "RECURSOR_RULE_IDENTITY")
            constructors.add(rule["constructor"])
            _keys(rule["rhs"], {"text", "expr"}, "RECURSOR_RHS")
            _need(all(_text(x) for x in rule["rhs"].values()), "ACTUAL_RECURSOR_RHS")
            constants.add(rule["constructor"])
            constants.update(_ids(rule["rhs_constants"], "RECURSOR_RHS_CONSTANTS"))
    return sorted(constants)


def _declaration(row: Any, modules: set[str]) -> dict:
    fields = {"id", "name", "display", "module", "origin", "kind", "type", "body",
              "type_is_proof", "type_returns_prop", "type_is_data", "type_constants",
              "body_constants", "structure", "structural_constants", "safety",
              "recursive_axioms", "checked", "source", "artifact"}
    _keys(row, fields, "DECLARATION_FIELDS")
    _need(row["id"] == _name_id(row["name"]) and type(row["display"]) is str, "DECLARATION_NAME")
    _need(row["kind"] in KINDS and row["origin"] in {"LOCAL", "EXTERNAL", "PRIMITIVE"}
          and _text(row["module"]) and type(row["checked"]) is bool, "DECLARATION_ORIGIN")
    _need((row["origin"] == "LOCAL") == (row["module"] in modules), "LOCAL_ORIGIN")
    safety = _keys(row["safety"], {"is_unsafe", "is_partial", "definition_safety"},
                   "SAFETY_FIELDS")
    for field in ("is_unsafe", "is_partial"):
        _need(safety[field] is None or type(safety[field]) is bool, "SAFETY_OBSERVATION")
    state = safety["definition_safety"]
    _need(state is None or type(state) is str and state in {"safe", "unsafe", "partial"},
          "DEFINITION_SAFETY")
    _need(not (safety["is_unsafe"] is True and safety["is_partial"] is True),
          "SAFETY_CONTRADICTION")
    if row["kind"] == "definition":
        if state is not None:
            _need((safety["is_unsafe"] is None or safety["is_unsafe"] == (state == "unsafe"))
                  and (safety["is_partial"] is None or safety["is_partial"] == (state == "partial")),
                  "DEFINITION_SAFETY_CONTRADICTION")
    else:
        _need(state is None and safety["is_partial"] is not True, "NONDEFINITION_SAFETY")
        if row["kind"] in {"theorem", "quotient"}:
            _need(safety["is_unsafe"] is not True, "PINNED_SAFE_KIND_CONTRADICTION")
    _keys(row["type"], {"text", "expr"}, "TYPE_FIELDS")
    _need(all(_text(x) for x in row["type"].values()), "ACTUAL_TYPE_REQUIRED")
    for field in ("type_is_proof", "type_returns_prop", "type_is_data"):
        _need(row[field] is None or type(row[field]) is bool, "TYPE_ROLE_OBSERVATION")
    _need(row["kind"] != "theorem" or row["type_is_proof"] in (True, None),
          "THEOREM_TYPE_ROLE_CONTRADICTION")
    _need(not (row["type_is_proof"] is True and row["type_returns_prop"] is True)
          and not (row["type_is_data"] is True and row["type_is_proof"] is True),
          "CONTRADICTORY_TYPE_ROLES")
    if row["body"] is not None:
        _keys(row["body"], {"text", "expr"}, "BODY_FIELDS")
        _need(all(_text(x) for x in row["body"].values()) and row["kind"] in BODY_KINDS,
              "ACTUAL_BODY_KIND")
    _ids(row["type_constants"], "TYPE_CONSTANTS")
    _ids(row["body_constants"], "BODY_CONSTANTS")
    _ids(row["structural_constants"], "STRUCTURAL_CONSTANTS")
    _need(row["structural_constants"] == _structural_constants(row), "STRUCTURAL_EDGE_MISMATCH")
    _ids(row["recursive_axioms"], "RECURSIVE_AXIOMS")
    _need(row["body"] is not None or row["body_constants"] == [], "BODY_FREE_EDGES")
    for field in ("source", "artifact"):
        if row[field] is not None:
            _ref_shape(row[field])
    return row


def decode_complete_declaration_inventory(raw_text: str, scope: dict,
                                          subject_sha256: str) -> dict:
    """Parse sealed raw output, never an inventory list chosen by the caller."""
    _need(type(raw_text) is str and _digest(subject_sha256), "RAW_INSPECTION")
    population = complete = None
    declarations, edges = {}, {}
    protocol_started = False
    for line in raw_text.splitlines():
        if line.startswith(POPULATION_PREFIX):
            _need(population is None and not declarations and not edges and complete is None,
                  "POPULATION_ORDER_OR_DUPLICATE")
            population = _json(line[len(POPULATION_PREFIX):])
            protocol_started = True
        elif line.startswith(DECLARATION_PREFIX):
            _need(protocol_started and complete is None, "DECLARATION_PROTOCOL_ORDER")
            row = _declaration(_json(line[len(DECLARATION_PREFIX):]), set(scope["module_order"]))
            _need(row["id"] not in declarations, "DUPLICATE_DECLARATION")
            declarations[row["id"]] = row
        elif line.startswith(EDGE_PREFIX):
            _need(protocol_started and complete is None, "EDGE_PROTOCOL_ORDER")
            row = _keys(_json(line[len(EDGE_PREFIX):]), {"id", "type", "body", "structure"}, "EDGE_FIELDS")
            _need(_digest(row["id"]) and row["id"] not in edges, "DUPLICATE_EDGE_WITNESS")
            _ids(row["type"], "EDGE_TYPE")
            _ids(row["body"], "EDGE_BODY")
            _ids(row["structure"], "EDGE_STRUCTURE")
            edges[row["id"]] = row
        elif line.startswith(COMPLETE_PREFIX):
            _need(protocol_started and complete is None, "COMPLETE_ORDER_OR_DUPLICATE")
            complete = _json(line[len(COMPLETE_PREFIX):])
        elif line.startswith("FPG_ARCH2_"):
            raise CoverageError("ARCH2_COVERAGE_UNKNOWN_RAW_RECORD")
    _keys(population, {"schema", "subject_sha256", "name_codec", "modules",
                       "all_local_names_sha256"}, "POPULATION_REQUIRED")
    _need(population["schema"] == "ARCH2_ACTUAL_POPULATION_V2"
          and population["subject_sha256"] == subject_sha256
          and population["name_codec"] == NAME_CODEC, "POPULATION_SUBJECT")
    rows = population["modules"]
    _need(type(rows) is list and [r["module"] for r in rows] == scope["module_order"],
          "COMPLETE_MODULE_DENOMINATOR")
    all_local = []
    for row in rows:
        _keys(row, {"module", "names", "count", "names_sha256"}, "POPULATION_MODULE")
        names = _ids(row["names"], "POPULATION_NAMES")
        _need(type(row["count"]) is int and row["count"] == len(names)
              and row["names_sha256"] == canonical_hash(names), "POPULATION_COUNT_DIGEST")
        actual = sorted(k for k, d in declarations.items()
                        if d["origin"] == "LOCAL" and d["module"] == row["module"])
        _need(names == actual, "DECLARATION_OMITTED_FROM_POPULATION")
        all_local.extend(names)
    _need(len(all_local) == len(set(all_local))
          and population["all_local_names_sha256"] == canonical_hash(sorted(all_local)),
          "POPULATION_GLOBAL_DIGEST")
    _need(set(edges) == set(declarations), "INDEPENDENT_EDGE_WITNESS_COVERAGE")
    for key, row in declarations.items():
        _need(edges[key]["type"] == row["type_constants"]
              and edges[key]["body"] == row["body_constants"]
              and edges[key]["structure"] == row["structural_constants"], "EXPR_EDGE_MISMATCH")
    _keys(complete, {"schema", "subject_sha256", "population_sha256",
                    "declarations_sha256", "edges_sha256", "declaration_count"}, "COMPLETE_REQUIRED")
    ordered_decls = [declarations[k] for k in sorted(declarations)]
    ordered_edges = [edges[k] for k in sorted(edges)]
    _need(complete == {
        "schema": "ARCH2_ACTUAL_INVENTORY_COMPLETE_V2", "subject_sha256": subject_sha256,
        "population_sha256": canonical_hash(population),
        "declarations_sha256": canonical_hash(ordered_decls),
        "edges_sha256": canonical_hash(ordered_edges), "declaration_count": len(declarations)},
        "COMPLETE_RAW_DIGEST")
    return {"population": population, "declarations": declarations, "edges": edges,
            "subject_sha256": subject_sha256}


def _partition_and_close(scope: dict, policy: dict, inventory: dict,
                         verified_nodes: set[str], checker_modules: set[str],
                         trace_satisfied: bool) -> dict:
    """Pure obligation reduction. Inputs here never issue a public certificate."""
    declarations = inventory["declarations"]
    local_ids = sorted(k for k, v in declarations.items() if v["origin"] == "LOCAL")
    dispositions = {x["id"]: x for x in policy["dispositions"]}
    _need(set(dispositions) <= set(local_ids), "DISPOSITION_WITHOUT_ACTUAL_DECLARATION")
    permitted_axioms = {_name_id(_simple_name(x)) for x in policy["accepted_axioms"]}
    primitives = set(policy["kernel_primitives"])
    rows, proof_roots, frontier = [], [], {}
    roles = {}
    for key in local_ids:
        d = declarations[key]
        disposition = dispositions.get(key)
        if d["kind"] == "theorem" or (d["kind"] in BODY_KINDS and d["type_is_proof"] is True):
            role = "PROOF_CANDIDATE"
            proof_roots.append(key)
        elif d["type_returns_prop"] is True:
            role = "STATEMENT_ONLY"
        elif d["type_is_data"] is True and d["type_is_proof"] is False:
            role = "DATA_ONLY"
        elif disposition is not None and disposition["role"] == "DATA_ONLY":
            raise CoverageError("ARCH2_COVERAGE_DATA_DISPOSITION_TYPE_MISMATCH")
        elif (d["kind"] == "axiom" or d["type_is_proof"] is None
              or d["kind"] in BODY_KINDS and d["body"] is None):
            role = "FORMAL_UNPAID"
        else:
            role = "DEFINITION_OR_KERNEL_SUPPORT"
        if disposition:
            _need(d["source"] == disposition["source"] and d["body"] is not None
                  and canonical_hash(d["body"]) == disposition["body_sha256"]
                  and role == disposition["role"], "DISPOSITION_CURRENT_DECLARATION")
        roles[key] = role
        rows.append({"id": key, "name": d["name"], "module": d["module"], "role": role,
                     "safety": d["safety"], "structural_observed": d["structure"] is not None,
                     "semantic_status": "UNPAID_SEPARATE_ORIGINAL_S_REVIEW"})
    eligible, debts = [], []
    for root_id in proof_roots:
        pending, seen, missing = [root_id], set(), set()
        while pending:
            key = pending.pop()
            if key in seen:
                continue
            seen.add(key)
            if key in permitted_axioms and key not in declarations:
                continue  # Explicit standard-axiom policy boundary, not missing-body inference.
            d = declarations.get(key)
            if d is None:
                missing.add("MISSING_CONSTANT:" + key)
                frontier[key] = {"id": key, "reason": "NO_CHECKED_NODE_OR_ADMITTED_BOUNDARY"}
                continue
            safety = d["safety"]
            if safety["is_unsafe"] is True:
                missing.add("UNSAFE_DECLARATION:" + key)
            if safety["is_partial"] is True:
                missing.add("PARTIAL_DECLARATION:" + key)
            if (safety["is_unsafe"] is None or safety["is_partial"] is None
                    or d["kind"] == "definition" and safety["definition_safety"] is None):
                missing.add("SAFETY_UNOBSERVED:" + key)
            if d["structure"] is None:
                missing.add("STRUCTURE_UNOBSERVED:" + key)
            if key in permitted_axioms:
                if d["kind"] != "axiom":
                    missing.add("ADMITTED_AXIOM_KIND_MISMATCH:" + key)
                continue
            if key not in verified_nodes:
                missing.add("CURRENT_SOURCE_ARTIFACT_LINEAGE:" + key)
                frontier[key] = {"id": key, "module": d["module"],
                                 "reason": "UNPAID_CURRENT_SOURCE_ARTIFACT_ORIGIN"}
            if not d["checked"] or d["type_is_proof"] is None:
                missing.add("TYPE_OR_CHECKED_OBSERVATION:" + key)
            if d["origin"] == "LOCAL" and d["module"] not in checker_modules:
                missing.add("CURRENT_CHECKER:" + d["module"])
            if d["kind"] == "axiom" and key not in permitted_axioms:
                missing.add("UNAPPROVED_AXIOM:" + key)
            if d["origin"] == "PRIMITIVE" and key not in primitives:
                missing.add("UNADMITTED_PRIMITIVE:" + key)
            if d["kind"] in BODY_KINDS and d["body"] is None:
                missing.add("BODY_UNOBSERVED:" + key)
            for ax in d["recursive_axioms"]:
                if ax not in permitted_axioms:
                    missing.add("UNAPPROVED_RECURSIVE_AXIOM:" + ax)
            # Predicates, constructors, recursors and recursive support are valid
            # dependency nodes; no cycle rejection is imposed on this graph.
            pending.extend(d["type_constants"])
            pending.extend(d["body_constants"])
            pending.extend(d["structural_constants"])
        if policy["require_complete_trace"] and not trace_satisfied:
            missing.add("REQUIRED_COMPLETE_TRACE_UNPAID")
        if missing:
            debts.append({"root_id": root_id, "reasons": sorted(missing),
                          "reachable_constants": sorted(seen)})
        else:
            eligible.append(root_id)
    return {
        "schema": "ARCH2_OBLIGATION_REDUCTION_V1", "module_count": len(scope["module_order"]),
        "actual_local_declaration_count": len(local_ids),
        "actual_declaration_count_including_external": len(declarations),
        "partition": rows, "proof_candidate_roots": proof_roots,
        "contract_eligible_roots": eligible, "proof_debts": debts,
        "statement_or_data_obligations": [r["id"] for r in rows if r["role"] in {
            "STATEMENT_ONLY", "DATA_ONLY", "FORMAL_UNPAID"}],
        "missing_frontier": [frontier[k] for k in sorted(frontier)],
        "full_local_population_accounted": True,
        "trusted_trace_contract_satisfied": trace_satisfied,
        "runtime_qualified": False, "baseline_qualified": False, "ARCH2": False,
        "proof_kind": "NONE",
    }

def _main_ref(reference: dict) -> None:
    _ref_shape(reference)
    _need(reference["path"].startswith(MAIN_PREFIX), "MAIN_APPROVAL_LOCATION")


def _main_job(root: Path, admission: dict, event_ref: dict) -> dict:
    """Read actual existing Broker rows, never a caller's claimed job status."""
    fields = {"build_id", "task_id", "run_id", "build_kind", "validated_target",
              "command_origin", "source_request_id", "source_request_sha256",
              "source_fingerprint", "content_key", "content_fingerprint",
              "class", "resource_class", "command"}
    _keys(admission, fields, "ADMISSION_FIELDS")
    _keys(event_ref, {"event_id", "payload_sha256"}, "EVENT_REFERENCE")
    _need(type(event_ref["event_id"]) is int and event_ref["event_id"] > 0
          and _digest(event_ref["payload_sha256"]), "EVENT_IDENTITY")
    _need(admission["build_kind"] in {
        "LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK", "BASIS_REPLAY", "LEAN_FRESH_ARTIFACT",
        "LAKE_FRESH_BASELINE", "LAKE_GENERATION_RECOVERY"},
        "REAL_EXISTING_ADMISSION_REQUIRED")
    # Existing kind vocabulary is not authority for this purpose. Exact Main
    # admission/collector/execution approval still binds a real command; the
    # existing 26-query BASIS_REPLAY contract is not thereby enlarged or renamed.
    _need(admission["command_origin"] == "MAIN_CANONICAL_BUILDER"
          and type(admission["command"]) is list and bool(admission["command"])
          and all(_text(x) for x in admission["command"]), "CANONICAL_COMMAND")
    db = _plain_file(root, ".coord/state.sqlite")
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM builds WHERE build_id=?",
                               (admission["build_id"],)).fetchone()
            events = conn.execute(
                "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS' ORDER BY event_id",
                (admission["build_id"],)).fetchall()
    except sqlite3.Error as exc:
        raise CoverageError("ARCH2_COVERAGE_MAIN_STATE_UNPAID") from exc
    _need(row is not None and len(events) == 1, "ACTUAL_MAIN_JOB_EVENT")
    row, event = dict(row), dict(events[0])
    _need(row.get("state") == "DONE" and type(row.get("exit_code")) is int
          and row["exit_code"] == 0 and row.get("tokens") == 0
          and not row.get("worker_id") and not row.get("lease_id")
          and row.get("provenance_status") == "MAIN_STRUCTURED_VALIDATED"
          and bool(row.get("started_at")) and bool(row.get("finished_at")),
          "MAIN_JOB_NOT_DONE_ZERO")
    for key in fields - {"command"}:
        _need(row.get(key) == admission[key], "ADMISSION_ROW_BINDING:" + key)
    _need(_json(row["cmd"]) == admission["command"], "ACTUAL_BROKER_ARGV")
    _need(canonical_hash(_json(row["content_fingerprint"])) == row["content_key"],
          "ACTUAL_BROKER_FINGERPRINT")
    _need(event["event_id"] == event_ref["event_id"]
          and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
          and hashlib.sha256(event["payload"].encode("utf-8")).hexdigest()
          == event_ref["payload_sha256"], "ACTUAL_MAIN_EVENT_BINDING")
    payload = _json(event["payload"])
    _need(type(payload.get("exit_code")) is int and payload["exit_code"] == 0
          and payload.get("stale_input") is False
          and payload.get("content_key") == row["content_key"]
          and payload.get("content_fingerprint") == row["content_fingerprint"],
          "MAIN_EVENT_NOT_CURRENT_ZERO")
    return {"row": row, "event": event_ref}


def _current_context(root: Path, policy_ref: dict) -> dict:
    policy = load_exact_coverage_policy(root, policy_ref)
    _need(policy["schema"] == POLICY_SCHEMA, "LEGACY_FULL_POLICY_REQUIRED")
    scope = derive_module_scope(root, policy["target"])
    approval_ref = policy["collector_approval"]
    _main_ref(approval_ref)
    approval = _bound_json(root, approval_ref)
    _keys(approval, {"schema", "decision", "purpose", "scope_sha256",
                    "implementation_refs", "inspection_program", "toolchain",
                    "command_contract", "capabilities", "checker_contract"}, "COLLECTOR_APPROVAL_FIELDS")
    _need(approval["schema"] == APPROVAL_SCHEMA
          and approval["decision"] == "EXACT_COLLECTOR_IMPLEMENTATION_APPROVED"
          and approval["purpose"] == PURPOSE
          and approval["scope_sha256"] == scope["scope_sha256"]
          and approval["command_contract"] == "BASIS_GENERATION_COMMAND_V2",
          "COLLECTOR_APPROVAL_SUBJECT")
    _need(type(approval["implementation_refs"]) is list and bool(approval["implementation_refs"]),
          "IMPLEMENTATION_VECTOR")
    paths = []
    for reference in approval["implementation_refs"]:
        _read_ref(root, reference)
        paths.append(reference["path"])
    required = set(generation.IMPLEMENTATIONS) | {
        "tools/coordinator/arch2_coverage.py", "tools/coordinator/generation_recovery.py",
        "tools/coordinator/lean_resource_lock.py",
        "tools/coordinator/interrupted_generation_recovery.py"}
    _need(len(paths) == len(set(paths)) and required <= set(paths),
        "REQUIRED_CURRENT_IMPLEMENTATIONS")
    _need(type(approval["capabilities"]) is list and set(approval["capabilities"]) == {
        "ENUMERATE_ACTUAL_ENVIRONMENT_BEFORE_FILTER",
        "ALL_LOCAL_NAMES_AND_ORIGINS_INCLUDING_ZERO_MODULES",
        "PINNED_TYPE_PROOF_ROLE_AND_EXPR_EDGES",
        "PINNED_SAFETY_AND_STRUCTURAL_SUPPORT_EDGES",
        "RAW_POPULATION_AND_RECORDS_AND_EDGES"}, "COLLECTOR_CAPABILITIES")
    checker = _keys(approval["checker_contract"], {
        "schema", "coverage_basis", "pinned_API_review"}, "CHECKER_CONTRACT")
    _need(checker["schema"] == "ARCH2_PINNED_CHECKER_CONTRACT_V1"
          and checker["coverage_basis"] == "ACTUAL_FRESH_IMPORT_CLOSURE_REPLAY",
          "CHECKER_CLOSURE_BASIS_UNPAID")
    _main_ref(checker["pinned_API_review"])
    checker_review = _bound_json(root, checker["pinned_API_review"])
    _keys(checker_review, {"schema", "toolchain", "coverage_basis", "source_refs"},
          "PINNED_CHECKER_API_REVIEW")
    _need(checker_review["schema"] == "ARCH2_PINNED_CHECKER_API_REVIEW_V1"
          and checker_review["toolchain"] == approval["toolchain"]
          and checker_review["coverage_basis"] == "ACTUAL_FRESH_IMPORT_CLOSURE_REPLAY"
          and type(checker_review["source_refs"]) is list and bool(checker_review["source_refs"]),
          "PINNED_CHECKER_REVIEW_BINDING")
    for reference in checker_review["source_refs"]:
        _read_ref(root, reference)
    _read_ref(root, approval["inspection_program"])
    tools = replay.toolchain_identity(root)
    _need(approval["toolchain"] == tools, "CURRENT_TOOLCHAIN")
    producer = generation.accepted_recovery_producer(root, policy["generation"])
    _need(producer["anchor"].get("profile") == scope["profile"]
          and producer["current_inputs"]["sources"] == scope["source_vector"]
          and producer["current_inputs"]["source_vector_sha256"] == scope["source_vector_sha256"],
          "CURRENT_PRODUCER_SCOPE")
    _need(getattr(generation, "COMMAND_SCHEMA", None) == "BASIS_GENERATION_COMMAND_V2",
          "CURRENT_SUPERVISION_V2_UNPAID")
    subject = {
        "schema": "ARCH2_COLLECTOR_INPUT_SUBJECT_V1", "purpose": PURPOSE,
        "policy": policy_ref, "scope_sha256": scope["scope_sha256"],
        "profile": scope["profile"], "producer": producer["anchor"],
        "collector_approval": approval_ref,
        "implementation_refs": approval["implementation_refs"],
        "inspection_program": approval["inspection_program"], "toolchain": tools,
        "derived_config": producer["derived_config"],
    }
    return {"policy": policy, "scope": scope, "approval": approval,
            "producer": producer, "subject": subject,
            "subject_sha256": canonical_hash(subject)}


def _execution_context(context: dict, admission: dict) -> dict:
    # Actual collector admission is part of each native command's input digest.
    # Equal source/policy in a later job cannot reuse this job's raw receipts.
    subject = {**context["subject"], "collector_admission": admission}
    return {**context, "subject": subject, "subject_sha256": canonical_hash(subject)}


def _execution(root: Path, index_entry: dict, context: dict,
               policy_ref: dict, evidence_ref: dict) -> tuple[dict, dict, dict]:
    matches = []
    for row in index_entry["executions"]:
        _keys(row, {"evidence", "acceptance"}, "INDEX_EXECUTION")
        _ref_shape(row["evidence"])
        _main_ref(row["acceptance"])
        if row["evidence"] == evidence_ref:
            matches.append(row)
    _need(len(matches) == 1, "ACTUAL_EXECUTION_NOT_ACCEPTED_BY_MAIN")
    acceptance_ref = matches[0]["acceptance"]
    acceptance = _bound_json(root, acceptance_ref)
    _keys(acceptance, {"schema", "decision", "purpose", "policy", "collector_approval",
                      "scope_sha256", "input_subject_sha256", "evidence",
                      "admission", "event"}, "EXECUTION_ACCEPTANCE_FIELDS")
    _need(acceptance["schema"] == "ARCH2_MAIN_EXECUTION_ACCEPTANCE_V1"
          and acceptance["decision"] == "ACCEPTED_RAW_COVERAGE_EXECUTION"
          and acceptance["purpose"] == PURPOSE and acceptance["policy"] == policy_ref
          and acceptance["collector_approval"] == context["policy"]["collector_approval"]
          and acceptance["scope_sha256"] == context["scope"]["scope_sha256"]
          and acceptance["evidence"] == evidence_ref, "EXECUTION_ACCEPTANCE_SUBJECT")
    actual = _main_job(root, acceptance["admission"], acceptance["event"])
    context = _execution_context(context, acceptance["admission"])
    _need(acceptance["input_subject_sha256"] == context["subject_sha256"],
          "EXECUTION_ADMISSION_INPUT_DIGEST")
    evidence = _bound_json(root, evidence_ref)
    _keys(evidence, {"schema", "purpose", "broker_build_id", "input_subject",
                    "inspection_command", "checker_commands", "dependency_receipts",
                    "trace_receipt"}, "EVIDENCE_FIELDS")
    _need(evidence["schema"] == EVIDENCE_SCHEMA and evidence["purpose"] == PURPOSE
          and evidence["broker_build_id"] == actual["row"]["build_id"]
          and evidence["input_subject"] == context["subject"], "EVIDENCE_CURRENT_SUBJECT")
    return evidence, acceptance_ref, context
