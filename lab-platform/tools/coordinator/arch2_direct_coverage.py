"""Explicit direct-union coverage companion; preparation candidate only.

This does not replace arch2_coverage.validate_coverage, fabricate its 165 commands,
launch a process, or issue a baseline. Public validation reloads protected Main
policy/index, the real direct collector DONE result, and current causal inputs.
Private reducers accept synthetic data for tests and confer no authority.
"""
from __future__ import annotations
from arch2_external_inputs import (
    NAME_CODEC,
    LIMITS,
    _SHA,
    DirectCoverageError,
    _need,
    _keys,
    _sha,
    _digest,
    _name_id,
    _paid_module,
    _same,
    EXTERNAL_PLAN_SCHEMA,
    EXTERNAL_METHOD,
    EXTERNAL_PART_ROLES,
    EXTERNAL_MISSING_CAPABILITIES,
    _external_path_key,
    _external_ref,
    _external_imports,
    _external_parts,
    _external_plan,
    _external_plain_path,
    _external_read_file,
    _external_file,
    _external_snapshot,
    _external_write,
    _external_json,
    EXTERNAL_TARGET,
    EXTERNAL_PURPOSE,
    EXTERNAL_FRONTEND,
    EXTERNAL_MAIN,
    EXTERNAL_ROUTE_INDEX,
    EXTERNAL_ADMISSION_INDEX,
    EXTERNAL_ACCEPTANCE_INDEX,
    EXTERNAL_RUN_ROOT,
    EXTERNAL_WIRE,
    EXTERNAL_TRUST,
    EXTERNAL_REQUIRED_IMPLEMENTATIONS,
    _producer_json,
    _producer_binding,
    _producer_main,
    _producer_index,
    _producer_plan,
    _producer_import_rows,
    _producer_closure,
    _producer_current,
    _producer_fingerprint,
    external_broker_context,
    external_replay_fingerprint,
    _producer_directory,
    _producer_job,
    _producer_layout,
    _producer_source_path,
    _producer_bootstrap,
    _producer_input,
    _producer_command,
    _producer_inputs_current,
    _producer_decode,
    _producer_outputs,
)
from arch2_external_production import execute_external_production
from arch2_external_evidence import (
    _producer_validate_result,
    validate_external_running_result,
    _producer_pass_event,
    validate_external_causality,
)


from datetime import datetime
import hashlib
import json
import ntpath
import os
import stat
from pathlib import Path
import re
from typing import Any
import arch2_collector as collector
import arch2_coverage as coverage

TARGET = "R9_ARCH2_FULL_ENVIRONMENT_V1"
PURPOSE = "FULL_ARCH2_ENVIRONMENT_INVENTORY_V1"
MODE = "collect-and-replay-union"
BACKEND = "PINNED_EMPTY_KERNEL_DIRECT_UNION_REPLAY"
SELF_PATH = "tools/coordinator/arch2_direct_coverage.py"
EVIDENCE_SCHEMA = "ARCH2_DIRECT_COVERAGE_EVIDENCE_V1"
EXECUTION_SCHEMA = "ARCH2_DIRECT_MAIN_EXECUTION_ACCEPTANCE_V1"
DEPENDENCY_SCHEMA = "ARCH2_DIRECT_MAIN_DEPENDENCY_ACCEPTANCE_V1"
TRACE_SCHEMA = "ARCH2_DIRECT_MAIN_TRACE_ACCEPTANCE_V1"
RESULT_SCHEMA = "ARCH2_DIRECT_COVERAGE_RESULT_V1"
BODY_KINDS = frozenset({"theorem", "definition", "opaque"})
PRIMITIVE_KINDS = frozenset({"constructor", "inductive", "recursor", "quotient"})


def _event(value: Any) -> dict:
    _keys(value, {"event_id", "payload_sha256"}, "EVENT_REFERENCE")
    _need(type(value["event_id"]) is int and value["event_id"] > 0
          and _digest(value["payload_sha256"]), "EVENT_IDENTITY")
    return value


def _bound(root: Path, reference: dict, *, external_roots: list | None = None) -> Any:
    return collector.exact_json(collector.read_ref(root, reference, external_roots))


def _main_bound(root: Path, reference: dict) -> Any:
    coverage._main_ref(reference)
    return _bound(root, reference)


def _current(root: Path, policy_ref: dict) -> dict:
    """Reload real authorities; no public caller-supplied context argument."""
    _need(Path(__file__).resolve() == (root / SELF_PATH).resolve(), "ACTUAL_COMPANION_PATH")
    index, index_ref = coverage._index(root)
    policy = coverage.load_exact_coverage_policy(root, policy_ref)
    scope = coverage.derive_collection_scope(root, policy)
    snapshot = collector.collector_input_snapshot(root, policy_ref)
    _need(snapshot["schema"] == "ARCH2_DIRECT_REQUEST_SNAPSHOT_V1"
          and snapshot["target"] == TARGET and snapshot["purpose"] == PURPOSE
          and snapshot["mode"] == MODE and snapshot["policy"] == policy_ref
          and snapshot["modules"] == scope["ordered_targets"],
          "REAL_DIRECT_SNAPSHOT")
    static = snapshot["static_inputs"]
    _need(static["scope_sha256"] == scope["scope_sha256"]
          and snapshot["snapshot_sha256"] == _sha(static), "CURRENT_STATIC_SCOPE")
    entries = [p for p in index["policies"] if p["policy"] == policy_ref]
    _need(len(entries) == 1, "UNIQUE_INDEXED_POLICY")
    entry = entries[0]
    _need(entry["collector_approval"] == policy["collector_approval"]
          == static["collector_approval"], "DIRECT_APPROVAL_BINDING")
    approval = _main_bound(root, policy["collector_approval"])
    own_refs = [r for r in static["implementation_refs"] if r["path"] == SELF_PATH]
    _need(len(own_refs) == 1 and own_refs[0] in approval["implementation_refs"],
          "COMPANION_IN_PROTECTED_FINGERPRINT")
    collector.read_ref(root, own_refs[0])
    return {"policy": policy, "scope": scope, "snapshot": snapshot, "static": static,
            "approval": approval, "entry": entry, "index": index_ref,
            "companion": own_refs[0]}


def _execution(root: Path, context: dict, policy_ref: dict, evidence_ref: dict) -> dict:
    """Distinct direct schema and actual collector validator; no old-wire adapter."""
    coverage._ref_shape(evidence_ref)
    matches = []
    for row in context["entry"]["executions"]:
        _keys(row, {"evidence", "acceptance"}, "INDEX_EXECUTION_FIELDS")
        coverage._ref_shape(row["evidence"])
        coverage._main_ref(row["acceptance"])
        if row["evidence"] == evidence_ref:
            matches.append(row)
    _need(len(matches) == 1, "UNIQUE_DIRECT_EXECUTION")
    acceptance_ref = matches[0]["acceptance"]
    evidence = _bound(root, evidence_ref)
    _keys(evidence, {"schema", "purpose", "target", "policy", "collector_approval",
        "collector_admission", "collector_input", "collector_result", "collector_event",
        "input_subject_sha256", "dependency_acceptances", "trace_receipt"},
        "DIRECT_EVIDENCE_FIELDS")
    _need(evidence["schema"] == EVIDENCE_SCHEMA and evidence["purpose"] == PURPOSE
          and evidence["target"] == TARGET and evidence["policy"] == policy_ref
          and evidence["collector_approval"] == context["policy"]["collector_approval"]
          and _digest(evidence["input_subject_sha256"]), "DIRECT_EVIDENCE_IDENTITY")
    _event(evidence["collector_event"])
    collector._main_ref(evidence["collector_admission"])
    for key in ("collector_input", "collector_result"):
        collector.ref_shape(evidence[key])
    acceptance = _main_bound(root, acceptance_ref)
    _keys(acceptance, {"schema", "decision", "purpose", "target", "mode", "backend",
        "policy", "collector_approval", "scope_sha256", "static_inputs_sha256",
        "input_subject_sha256", "evidence", "admission", "input", "result", "event"},
        "DIRECT_EXECUTION_ACCEPTANCE_FIELDS")
    expected = {
        "schema": EXECUTION_SCHEMA, "decision": "ACCEPTED_DIRECT_UNION_RAW_EXECUTION",
        "purpose": PURPOSE, "target": TARGET, "mode": MODE, "backend": BACKEND,
        "policy": policy_ref, "collector_approval": evidence["collector_approval"],
        "scope_sha256": context["scope"]["scope_sha256"],
        "static_inputs_sha256": context["snapshot"]["snapshot_sha256"],
        "input_subject_sha256": evidence["input_subject_sha256"], "evidence": evidence_ref,
        "admission": evidence["collector_admission"], "input": evidence["collector_input"],
        "result": evidence["collector_result"], "event": evidence["collector_event"]}
    _same(acceptance, expected, "DIRECT_MAIN_ACCEPTANCE_BINDING")
    # This is the real public post-DONE call, not a supplied success dictionary.
    checked = collector.validate_result(root, policy_ref, evidence["collector_admission"],
        evidence["collector_input"], evidence["collector_result"], evidence["collector_event"])
    _need(checked["schema"] == "ARCH2_DIRECT_VALIDATED_RESULT_V1"
          and checked["current_subject_sha256"] == evidence["input_subject_sha256"]
          and checked["result"] == evidence["collector_result"]
          and checked["input"] == evidence["collector_input"]
          and checked["event"] == evidence["collector_event"], "DIRECT_PUBLIC_RESULT_BINDING")
    _same(checked["external_causal_evidence_requires_coverage_consumer"],
          context["static"]["external_receipts"], "DIRECT_EXTERNAL_INPUT_BINDING")
    _need(checked["external_source_artifact_bridge"] is False and
          all(type(checked[k]) is type(v) and checked[k] == v for k, v in LIMITS.items()),
          "COLLECTOR_NOT_COVERAGE_AUTHORITY")
    admission = _main_bound(root, evidence["collector_admission"])
    _need(admission["static_inputs_sha256"] == context["snapshot"]["snapshot_sha256"]
          and admission["policy"] == policy_ref, "CURRENT_EXECUTION_STATIC_INPUTS")
    return {"evidence": evidence, "acceptance": acceptance, "acceptance_ref": acceptance_ref,
            "validated": checked, "admission": admission}


def _project_inventory(root: Path, scope: dict, static: dict, inventory: dict) -> dict:
    """Lossless indexed view of actual direct rows; never synthesize old wire.

    The returned public result retains the entire original recomputed inventory.
    Node entries point by id and exact row SHA into it. Module bindings retain
    all actual selected regions and every planned part, rather than one .olean.
    """
    _need(inventory["schema"] == "ARCH2_DIRECT_DECODED_INVENTORY_V1", "DIRECT_INVENTORY_SCHEMA")
    declarations, edges = inventory["declarations"], inventory["edges"]
    _need(set(declarations) == set(edges) == set(inventory["all_names"]), "FULL_ACTUAL_POPULATION")
    _need([r["name"] for r in inventory["modules"]] ==
          [_paid_module(m) for m in scope["module_order"]], "PAID_LOCAL_MODULE_ORDER")
    local_sources = {_name_id(_paid_module(r["module"])): r for r in scope["source_vector"]}
    _need(len(local_sources) == len(scope["module_order"]), "LOCAL_SOURCE_DENOMINATOR")
    external = {}
    for receipt in static["external_receipts"]:
        mid = _name_id(_paid_module(receipt["module"]))
        _need(mid not in local_sources and mid not in external, "EXTERNAL_SOURCE_ALIAS")
        external[mid] = receipt
    plans = {}
    for row in static["parts"]:
        _keys(row, {"module", "group", "index", "reference", "local"}, "STATIC_PART_FIELDS")
        mid = _name_id(row["module"])
        _need(row["group"] in {"olean_parts", "ir_parts"} and type(row["index"]) is int
              and row["index"] >= 0 and row["local"] is (mid in local_sources),
              "STATIC_PART_ROLE")
        key = (mid, row["group"], row["index"])
        _need(key not in plans, "PART_KEY_ALIAS")
        plans[key] = row
    selected = {}
    for row in inventory["selection"]["observations"]:
        expected = row["expected_binding"]
        mid = _name_id(expected["module"])
        key = (mid, expected["group"], expected["index"])
        _need(key in plans and key not in selected, "ACTUAL_SELECTION_UNIQUE_ROLE")
        actual = row["actual"]
        refpath = plans[key]["reference"]["path"]
        absolute = refpath if ntpath.isabs(refpath) else ntpath.join(str(root), refpath)
        _need(collector.windows_key(actual["path"]) == collector.windows_key(expected["path"])
              == collector.windows_key(absolute), "ACTUAL_SELECTION_CURRENT_PATH")
        _need(type(actual["mapped_bytes"]) is int
              and actual["mapped_bytes"] == plans[key]["reference"]["bytes"],
              "ACTUAL_SELECTION_SIZE")
        selected[key] = {"group": key[1], "index": key[2],
                         "reference": plans[key]["reference"], "observation": row}
    planned_by_module, selected_by_module = {}, {}
    for key in sorted(plans):
        planned_by_module.setdefault(key[0], []).append(
            {"group": key[1], "index": key[2], "reference": plans[key]["reference"]})
    for key in sorted(selected):
        selected_by_module.setdefault(key[0], []).append(selected[key])
    modules = {}
    for header in inventory["header_modules"]:
        mid = _name_id(header["name"])
        _need(mid not in modules, "HEADER_MODULE_ALIAS")
        source = local_sources.get(mid)
        ext = external.get(mid)
        modules[mid] = {
            "name": header["name"], "header_index": header["index"], "header": header,
            "origin": "LOCAL" if source is not None else "EXTERNAL",
            "paid_module": source["module"] if source is not None else ext["module"] if ext else None,
            "source_refs": [{k: source[k] for k in ("path", "bytes", "sha256")}] if source else (
                ext["source_refs"] if ext else []),
            "external_input_receipt": ext if ext else None,
            "planned_parts": planned_by_module.get(mid, []),
            "actual_parts": selected_by_module.get(mid, []),
            "source_artifact_binding": "CURRENT_PUBLIC_LOCAL_PRODUCER" if source else
                                       "DECLARED_EXTERNAL_INPUT_NOT_CAUSAL_ACCEPTANCE"}
    nodes, actual_local = {}, set()
    for key, row in declarations.items():
        _need(_name_id(row["name"]) == key and inventory["all_names"][key] == row["name"],
              "ACTUAL_NAME_ID")
        mid = _name_id(row["origin"]["module"])
        _need(mid in modules and modules[mid]["header_index"] == row["origin"]["index"],
              "ACTUAL_ORIGIN_INDEX")
        local = mid in local_sources
        if local:
            actual_local.add(key)
        _keys(edges[key], {"type", "body", "structure"}, "DIRECT_EDGE_FIELDS")
        for group in edges[key].values():
            _need(type(group) is list and group == sorted(set(group))
                  and all(_digest(n) for n in group), "DIRECT_EDGE_IDENTITIES")
        _need(key in inventory["recursive_axioms"], "ACTUAL_AXIOM_CLOSURE")
        nodes[key] = {"id": key, "module_id": mid, "origin": "LOCAL" if local else "EXTERNAL",
                      "declaration_sha256": _sha(row)}
    _need(actual_local == set(inventory["local_ids"]), "LOCAL_DENOMINATOR_EXACT")
    unimported, imported_zero = [], []
    for module in inventory["modules"]:
        mid = _name_id(module["name"])
        if module["observation"] == "NOT_IMPORTED_UNPAID":
            _need(mid not in modules and module["names"] == [], "UNIMPORTED_NOT_ZERO")
            unimported.append(module["name"])
        elif module["observation"] == "IMPORTED_ZERO":
            _need(mid in modules and module["names"] == [], "ACTUAL_IMPORTED_ZERO")
            imported_zero.append(module["name"])
        else:
            _need(module["observation"] == "IMPORTED_NONEMPTY" and mid in modules
                  and bool(module["names"]), "ACTUAL_IMPORTED_NONEMPTY")
    _need(unimported == inventory["unimported_local_modules"]
          and inventory["full_local_population_observed"] is (not unimported),
          "ACTUAL_POPULATION_BOUNDARY")
    return {"schema": "ARCH2_DIRECT_LOSSLESS_MAPPING_V1",
            "inventory_sha256": _sha(inventory), "modules": modules, "nodes": nodes,
            "actual_local_ids": sorted(actual_local), "unimported_modules": unimported,
            "observed_zero_modules": imported_zero,
            "all_local_scope_rows_accounted": True,
            "all_local_module_population_observed": not unimported,
            "original_direct_rows_retained_in_result_inventory": True,
            "constructor_self_edges_synthesized": False,
            "old_wire_or_checker_commands_synthesized": False}


def _node_signature(identifier: str, inventory: dict) -> dict:
    """Stable direct node payload; retain origin module, not an unrelated import ordinal."""
    row = inventory["declarations"][identifier]
    return {"id": identifier, "name": row["name"], "origin_module": row["origin"]["module"],
            **{k: row[k] for k in ("kind", "level_parameters", "type", "body",
                                  "safety", "structure", "checks")},
            "edges": inventory["edges"][identifier],
            "recursive_axioms": inventory["recursive_axioms"][identifier]}


def _selected_part_bindings(module: dict) -> list:
    return [{k: part[k] for k in ("group", "index", "reference")} for part in module["actual_parts"]]


def _dependency_shape(receipt: dict, module: dict, inventory: dict) -> set[str]:
    """Pure exact binding; caller must separately authenticate index, job and raw commands."""
    _keys(receipt, {"schema", "decision", "module", "source_refs", "artifact_refs",
        "selected_parts", "checked_nodes", "checked_nodes_sha256", "admission",
        "event", "source_artifact_causal_evidence"}, "DIRECT_DEPENDENCY_FIELDS")
    _need(receipt["schema"] == DEPENDENCY_SCHEMA
          and receipt["decision"] == "CURRENT_DIRECT_CHECKED_NODE_SUBSET_ACCEPTED"
          and receipt["module"] == module["paid_module"]
          and module["origin"] == "EXTERNAL" and module["external_input_receipt"] is not None,
          "DIRECT_DEPENDENCY_IDENTITY")
    _same(receipt["source_refs"], module["source_refs"], "DEPENDENCY_EXACT_SOURCES")
    _need(bool(receipt["source_refs"]) and bool(module["planned_parts"])
          and bool(module["actual_parts"]), "DEPENDENCY_REQUIRED_SOURCE_AND_PARTS")
    _same(receipt["artifact_refs"], [r["reference"] for r in module["planned_parts"]],
          "DEPENDENCY_ALL_PLANNED_PARTS")
    _same(receipt["selected_parts"], _selected_part_bindings(module), "DEPENDENCY_ACTUAL_SELECTED_PARTS")
    _same(receipt["source_artifact_causal_evidence"],
          module["external_input_receipt"]["causal_evidence"], "FINITE_EXTERNAL_CAUSAL_ROLE")
    _need(receipt["source_artifact_causal_evidence"] is not None, "EXTERNAL_CAUSAL_EVIDENCE_ABSENT")
    rows = receipt["checked_nodes"]
    _need(type(rows) is list and bool(rows) and _sha(rows) == receipt["checked_nodes_sha256"],
          "DIRECT_DEPENDENCY_NODE_DIGEST")
    accepted = set()
    for row in rows:
        _need(type(row) is dict and _digest(row.get("id")), "DIRECT_DEPENDENCY_NODE_ID")
        key = row["id"]
        _need(key not in accepted and key in inventory["declarations"]
              and inventory["declarations"][key]["origin"]["module"] == module["name"],
              "DIRECT_DEPENDENCY_NODE_ORIGIN")
        _same(row, _node_signature(key, inventory), "DIRECT_DEPENDENCY_ACTUAL_NODE")
        accepted.add(key)
    _need([row["id"] for row in rows] == sorted(accepted), "DIRECT_DEPENDENCY_NODE_ORDER")
    return accepted


# Finite-plan and producer names above are exact compatibility aliases to
# their actual lower owners; causal acceptance remains an independent read.


def _causality(root: Path, context: dict, receipt: dict) -> dict:
    """Authenticate actual fresh production; never promote hash-only old-cache input."""
    verified = validate_external_causality(
        root, receipt["source_artifact_causal_evidence"], receipt["module"])
    _same(receipt["source_refs"], verified["source_refs"], "CAUSAL_EXACT_PRODUCED_SOURCE")
    _same(receipt["artifact_refs"], verified["olean_parts"] + verified["ir_parts"],
          "CAUSAL_ALL_FRESH_PARTS")
    expected = {(group, index): reference
                for group in ("olean_parts", "ir_parts")
                for index, reference in enumerate(verified[group])}
    selected = receipt["selected_parts"]
    _need(type(selected) is list and bool(selected), "CAUSAL_ACTUAL_PART_SELECTION")
    seen = set()
    for part in selected:
        _keys(part, {"group", "index", "reference"}, "CAUSAL_SELECTED_PART_FIELDS")
        _need(type(part["group"]) is str and type(part["index"]) is int,
              "CAUSAL_SELECTED_PART_IDENTITY")
        key = (part["group"], part["index"])
        _need(key in expected and key not in seen, "CAUSAL_SELECTED_PART_SCOPE")
        _same(part["reference"], expected[key], "CAUSAL_ACTUAL_FRESH_PART")
        seen.add(key)
    return verified


def _dependency_nodes(root: Path, context: dict, execution: dict,
                      inventory: dict, mapping: dict) -> dict:
    """All present references are authenticated; absent acceptance stays explicit debt."""
    indexed = {}
    for row in context["entry"]["dependencies"]:
        _keys(row, {"module", "acceptance"}, "INDEX_DEPENDENCY_FIELDS")
        _paid_module(row["module"])
        _need(row["module"] not in indexed, "DUPLICATE_INDEX_DEPENDENCY")
        coverage._main_ref(row["acceptance"])
        indexed[row["module"]] = row["acceptance"]
    supplied = execution["evidence"]["dependency_acceptances"]
    _need(type(supplied) is list, "DIRECT_DEPENDENCY_LIST")
    by_module, attestations, accepted = {}, [], set()
    for row in supplied:
        _keys(row, {"module", "acceptance"}, "DIRECT_DEPENDENCY_REFERENCE")
        _paid_module(row["module"])
        _need(row["module"] not in by_module and indexed.get(row["module"]) == row["acceptance"],
              "UNIQUE_INDEXED_DIRECT_DEPENDENCY")
        by_module[row["module"]] = row["acceptance"]
        mid = _name_id(_paid_module(row["module"]))
        _need(mid in mapping["modules"], "DEPENDENCY_NOT_ACTUALLY_IMPORTED")
        module = mapping["modules"][mid]
        receipt = _main_bound(root, row["acceptance"])
        nodes = _dependency_shape(receipt, module, inventory)
        for reference in receipt["source_refs"] + receipt["artifact_refs"]:
            collector.read_ref(root, reference, context["approval"]["external_roots"])
        causal = _causality(root, context, receipt)
        accepted.update(nodes)
        attestations.append({"module": row["module"], "acceptance": row["acceptance"],
                             "accepted_node_ids": sorted(nodes), "causality": causal})
    local = set()
    primitives = set()
    primitive_policy = set(context["policy"]["kernel_primitives"])
    for key, view in mapping["nodes"].items():
        module = mapping["modules"][view["module_id"]]
        if view["origin"] == "LOCAL":
            # Exact source and all parts came from current public accepted producer;
            # matching to actual regions was independently paid by collector.validate_result.
            if module["source_refs"] and module["actual_parts"]:
                local.add(key)
        elif key in primitive_policy:
            _need(inventory["declarations"][key]["kind"] in PRIMITIVE_KINDS,
                  "EXPLICIT_PRIMITIVE_KIND_MISMATCH")
            primitives.add(key)
    return {"schema": "ARCH2_DIRECT_CAUSAL_NODE_BINDINGS_V1",
            "local_producer_nodes": sorted(local),
            "external_causal_nodes": sorted(accepted),
            "explicit_kernel_primitive_nodes": sorted(primitives),
            "attestations": attestations,
            "all_verified_nodes": sorted(local | accepted | primitives)}


def _trace(root: Path, context: dict, execution: dict) -> dict:
    """Missing stays unpaid; a supplied receipt cannot implement trace semantics."""
    reference = execution["evidence"]["trace_receipt"]
    if reference is None:
        return {"satisfied": False, "receipt": None}
    raise DirectCoverageError(
        "ARCH2_DIRECT_COVERAGE_COMPLETE_TRACE_PRODUCER_VERIFIER_UNIMPLEMENTED")


def _classify(policy: dict, inventory: dict, mapping: dict) -> dict:
    """Same proof/Prop-returning/data distinction as frozen coverage; no S semantics."""
    dispositions = {row["id"]: row for row in policy["dispositions"]}
    local = mapping["actual_local_ids"]
    _need(set(dispositions) <= set(local), "DISPOSITION_NOT_ACTUAL_LOCAL")
    rows, roots = [], []
    for key in local:
        row = inventory["declarations"][key]
        checks = row["checks"]
        disposition = dispositions.get(key)
        if row["kind"] == "theorem" or (
                row["kind"] in BODY_KINDS and checks["type_is_proof"] is True):
            role = "PROOF_CANDIDATE"
            roots.append(key)
        elif checks["type_returns_prop"] is True:
            role = "STATEMENT_ONLY"
        elif checks["type_is_data"] is True and checks["type_is_proof"] is False:
            role = "DATA_ONLY"
        elif disposition is not None and disposition["role"] == "DATA_ONLY":
            raise DirectCoverageError("ARCH2_DIRECT_COVERAGE_DATA_DISPOSITION_TYPE_MISMATCH")
        elif row["kind"] == "axiom" or checks["type_is_proof"] is None or (
                row["kind"] in BODY_KINDS and row["body"] is None):
            role = "FORMAL_UNPAID"
        else:
            role = "DEFINITION_OR_KERNEL_SUPPORT"
        if disposition:
            module = mapping["modules"][mapping["nodes"][key]["module_id"]]
            _need(row["body"] is not None, "DISPOSITION_BODY_REQUIRED")
            # Frozen B policy hashes exactly text+expr. Codec remains in original
            # row and is checked by the real direct decoder; no expression is lost.
            body_for_existing_policy = {k: row["body"][k] for k in ("text", "expr")}
            _need(module["source_refs"] == [disposition["source"]]
                  and disposition["body_sha256"] == _sha(body_for_existing_policy)
                  and disposition["role"] == role, "CURRENT_DISPOSITION_BINDING")
        rows.append({"id": key, "name": row["name"],
                     "module_id": mapping["nodes"][key]["module_id"], "role": role,
                     "safety": row["safety"], "checks": checks,
                     "declaration_sha256": _sha(row),
                     "semantic_status": "UNPAID_SEPARATE_ORIGINAL_S_REVIEW"})
    return {"partition": rows, "proof_roots": roots}


def _scc_obligations(adjacent: dict[str, set[str]], reasons: dict[str, list[str]]) -> dict:
    """Complete obligation DAG, without copying a 161k-node closure for every root.

    A root's complete debts are all own_reasons in components reachable through
    dependencies, plus its global_reasons. Witnesses are pointers, not a deletion
    of other debt. SCCs preserve legal recursive support; no cycle is an error.
    """
    _need(set(adjacent) == set(reasons) and all(
        values <= adjacent.keys() for values in adjacent.values()), "CLOSED_OBLIGATION_GRAPH")
    reverse = {key: set() for key in adjacent}
    for key, values in adjacent.items():
        for value in values:
            reverse[value].add(key)
    order, visited = [], set()
    for start in sorted(adjacent):
        if start in visited:
            continue
        visited.add(start)
        todo = [(start, iter(sorted(adjacent[start])))]
        while todo:
            node, iterator = todo[-1]
            nxt = next(iterator, None)
            if nxt is None:
                todo.pop()
                order.append(node)
            elif nxt not in visited:
                visited.add(nxt)
                todo.append((nxt, iter(sorted(adjacent[nxt]))))
    component, members = {}, []
    for start in reversed(order):
        if start in component:
            continue
        number = len(members)
        part, todo = [], [start]
        component[start] = number
        while todo:
            node = todo.pop()
            part.append(node)
            for nxt in sorted(reverse[node], reverse=True):
                if nxt not in component:
                    component[nxt] = number
                    todo.append(nxt)
        members.append(sorted(part))
    dag, own = [], []
    for number, nodes in enumerate(members):
        dag.append(sorted({component[n] for key in nodes for n in adjacent[key]
                           if component[n] != number}))
        own.append([{"node_id": key, "reasons": reasons[key]} for key in nodes if reasons[key]])
    resolved = {}
    for start in range(len(members)):
        if start in resolved:
            continue
        todo = [(start, False)]
        while todo:
            number, expanded = todo.pop()
            if number in resolved:
                continue
            if not expanded:
                todo.append((number, True))
                todo.extend((n, False) for n in reversed(dag[number]) if n not in resolved)
                continue
            if own[number]:
                resolved[number] = {"has_debt": True, "witness": {"own_node": own[number][0]["node_id"]}}
            else:
                bad = next((n for n in dag[number] if resolved[n]["has_debt"]), None)
                resolved[number] = {"has_debt": bad is not None,
                                    "witness": None if bad is None else {"dependency": bad}}
    return {"schema": "ARCH2_DIRECT_OBLIGATION_DAG_V1", "node_component": component,
            "components": [{"id": number, "members": nodes, "dependencies": dag[number],
                            "own_reasons": own[number], **resolved[number]}
                           for number, nodes in enumerate(members)],
            "complete_root_debt_rule": "ALL_REACHABLE_COMPONENT_OWN_REASONS_PLUS_ROOT_GLOBAL_REASONS",
            "cycles_rejected": False, "witness_is_exhaustive_debt_list": False}


def _reduce(scope: dict, policy: dict, inventory: dict, mapping: dict,
            verified: set[str], trace_satisfied: bool) -> dict:
    """Pure conditional reducer only. Public authentication occurs outside this function."""
    classification = _classify(policy, inventory, mapping)
    declarations, edges = inventory["declarations"], inventory["edges"]
    permitted = {_name_id(_paid_module(n)) for n in policy["accepted_axioms"]}
    all_ids = set(declarations)
    for edge in edges.values():
        all_ids.update(edge["type"] + edge["body"] + edge["structure"])
    adjacent, reasons, frontier = {}, {}, []
    for key in sorted(all_ids):
        row = declarations.get(key)
        why = []
        if row is None:
            adjacent[key] = set()
            if key not in permitted:
                why.append("MISSING_CONSTANT:" + key)
                frontier.append({"id": key, "reason": "NO_ACTUAL_NODE_OR_EXPLICIT_STANDARD_AXIOM"})
            reasons[key] = why
            continue
        safety, checks = row["safety"], row["checks"]
        if safety["is_unsafe"] is True:
            why.append("UNSAFE_DECLARATION:" + key)
        if safety["is_partial"] is True:
            why.append("PARTIAL_DECLARATION:" + key)
        if type(safety["is_unsafe"]) is not bool or type(safety["is_partial"]) is not bool or (
                row["kind"] == "definition" and safety["definition_safety"] not in {"safe", "unsafe", "partial"}):
            why.append("SAFETY_UNOBSERVED:" + key)
        if row["structure"] is None:
            why.append("STRUCTURE_UNOBSERVED:" + key)
        if key in permitted:
            if row["kind"] != "axiom":
                why.append("ADMITTED_AXIOM_KIND_MISMATCH:" + key)
            # Explicit same standard-axiom boundary as frozen B policy.
            adjacent[key] = set()
            reasons[key] = sorted(set(why))
            continue
        if key not in verified:
            why.append("CURRENT_SOURCE_ARTIFACT_LINEAGE:" + key)
            frontier.append({"id": key, "module_id": mapping["nodes"][key]["module_id"],
                             "reason": "UNPAID_CURRENT_SOURCE_ARTIFACT_ORIGIN"})
        if checks["stage"] != "AFTER_EMPTY_KERNEL_REPLAY_CHECK_ORIGINAL_EXPRESSIONS" or (
                checks["type_checked"] is not True) or checks["type_is_proof"] is None or checks["errors"]:
            why.append("TYPE_OR_CHECKED_OBSERVATION:" + key)
        if row["body"] is not None and checks["body_checked"] is not True:
            why.append("ORIGINAL_BODY_UNCHECKED:" + key)
        if mapping["nodes"][key]["origin"] == "LOCAL":
            module = mapping["modules"][mapping["nodes"][key]["module_id"]]
            if not module["actual_parts"]:
                why.append("LOCAL_SELECTED_PARTS_UNOBSERVED:" + key)
        if row["kind"] == "axiom":
            why.append("UNAPPROVED_AXIOM:" + key)
        if row["kind"] in BODY_KINDS and row["body"] is None:
            why.append("BODY_UNOBSERVED:" + key)
        for axiom in inventory["recursive_axioms"][key]:
            if axiom not in permitted:
                why.append("UNAPPROVED_RECURSIVE_AXIOM:" + axiom)
        adjacent[key] = set(edges[key]["type"] + edges[key]["body"] + edges[key]["structure"])
        reasons[key] = sorted(set(why))
    graph = _scc_obligations(adjacent, reasons)
    global_reasons = []
    if mapping["unimported_modules"]:
        global_reasons.append("FULL_LOCAL_MODULE_POPULATION_UNOBSERVED")
    if policy["require_complete_trace"] and not trace_satisfied:
        global_reasons.append("REQUIRED_COMPLETE_TRACE_UNPAID")
    eligible, debt = [], []
    for root in classification["proof_roots"]:
        number = graph["node_component"][root]
        if graph["components"][number]["has_debt"] or global_reasons:
            debt.append({"root_id": root, "root_component": number,
                         "global_reasons": list(global_reasons)})
        else:
            eligible.append(root)
    return {"schema": "ARCH2_DIRECT_OBLIGATION_REDUCTION_V1",
            "module_count": len(scope["module_order"]),
            "actual_local_declaration_count": len(mapping["actual_local_ids"]),
            "actual_declaration_count_including_external": len(declarations),
            **classification, "contract_eligible_roots": eligible, "proof_debts": debt,
            "obligation_graph": graph, "dependency_frontier": frontier,
            "module_frontier": [{"name": n, "reason": "NOT_IMPORTED_UNPAID_NOT_ZERO"}
                                for n in mapping["unimported_modules"]],
            "observed_zero_modules": mapping["observed_zero_modules"],
            "full_local_population_accounted": mapping["all_local_module_population_observed"],
            "all_local_scope_rows_accounted": True,
            "statement_or_data_obligations": [
                r["id"] for r in classification["partition"] if r["role"] in {
                    "STATEMENT_ONLY", "DATA_ONLY", "FORMAL_UNPAID"}],
            "trusted_trace_contract_satisfied": trace_satisfied, **LIMITS}


def validate_direct_coverage(root: Path, policy_ref: dict, evidence_ref: dict) -> dict:
    """Explicit public direct-union consumer; no process, writes, or success promotion.

    Requires future installed/approved exact implementations, Main publications and
    an actual indexed DONE0 direct execution. Revalidates current raw/causal inputs
    before returning. Ordinary protected-Main/OS/kernel trust is explicit; this is
    not an atomic snapshot or a source/binary equivalence proof.
    """
    root = root.resolve()
    context = _current(root, policy_ref)
    execution = _execution(root, context, policy_ref, evidence_ref)
    inventory = execution["validated"]["inventory"]
    mapping = _project_inventory(root, context["scope"], context["static"], inventory)
    bindings = _dependency_nodes(root, context, execution, inventory, mapping)
    trace = _trace(root, context, execution)
    obligations = _reduce(context["scope"], context["policy"], inventory, mapping,
                          set(bindings["all_verified_nodes"]), trace["satisfied"])
    # Revalidate both actual collector raw/current producer and actual external
    # receipts again, not merely a digest of saved "verified" flags.
    again = _current(root, policy_ref)
    _same(again, context, "CURRENT_AUTHORITY_OR_INPUT_CHANGED")
    execution_after = _execution(root, again, policy_ref, evidence_ref)
    _same(execution_after, execution, "CURRENT_DIRECT_EXECUTION_CHANGED")
    mapping_after = _project_inventory(root, again["scope"], again["static"],
                                       execution_after["validated"]["inventory"])
    _same(mapping_after, mapping, "CURRENT_ACTUAL_SELECTION_CHANGED")
    bindings_after = _dependency_nodes(root, again, execution_after,
                                      execution_after["validated"]["inventory"], mapping_after)
    _same(bindings_after, bindings, "CURRENT_CAUSAL_INPUT_CHANGED")
    _same(_trace(root, again, execution_after), trace, "CURRENT_TRACE_CHANGED")
    coverage._read_ref(root, evidence_ref)
    coverage._read_ref(root, execution["acceptance_ref"])
    _need(coverage._binding(root, coverage.INDEX_PATH) == context["index"],
          "MAIN_INDEX_CHANGED_AT_RETURN")
    unpaid = bool(obligations["proof_debts"] or obligations["module_frontier"] or any(
        row["role"] == "FORMAL_UNPAID" for row in obligations["partition"]))
    return {"schema": RESULT_SCHEMA, "purpose": PURPOSE, "target": TARGET, "backend": BACKEND,
            "policy": policy_ref, "Main_approval_index": context["index"],
            "execution_acceptance": execution["acceptance_ref"], "evidence": evidence_ref,
            "collector_result": execution["evidence"]["collector_result"],
            "collector_event": execution["evidence"]["collector_event"],
            "companion_implementation": context["companion"],
            "current_subject_sha256": execution["validated"]["current_subject_sha256"],
            "static_inputs_sha256": context["snapshot"]["snapshot_sha256"],
            "scope_sha256": context["scope"]["scope_sha256"],
            "inventory": inventory, "lossless_mapping": mapping,
            "causal_node_bindings": bindings, "obligations": obligations,
            "status": "ACCOUNTED_WITH_UNPAID_OBLIGATIONS" if unpaid
                      else "CURRENT_PROOF_SUBSET_CONTRACT_SATISFIED",
            "semantic_status": "UNPAID_SEPARATE_ORIGINAL_S_REVIEW",
            "ordinary_trust": context["policy"]["ordinary_trust"],
            "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS",
            "historical_file_access_attestation": False, "all_runtime_inputs_bound": False,
            "complete_trace_contract_satisfied": trace["satisfied"],
            "source_binary_equivalence_proved": False,
            "same_request_currentness_revalidated": True, "atomic_filesystem_snapshot_claimed": False,
            **LIMITS}
