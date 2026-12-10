"""Main service for composing a new leaf's input graph from a certified parent.

This service-layer owner authenticates existing evidence for the existing Main
input-authority transaction. It does not write a ledger, launch a native process
or grant a new leaf mathematical acceptance.
"""
from __future__ import annotations

from pathlib import Path

import artifact_import_graph as graph
import build_input_manifest as inputs
import math_review_intake as review
import metadata_observer_inputs as metadata
import public_evidence_io as public
import theorem_tree_lineage as lineage
from ancestor_query_contract import digest as kernel_digest
from asset_semantics_v2 import VALID
from strict_evidence_io import digest as row_digest


COMPOSITION_SCHEMA = "LEAN_CERTIFIED_PARENT_INPUT_COMPOSITION_V1"


def need(condition, reason):
    if not condition:
        raise ValueError("CERTIFIED_PARENT_INPUTS:" + reason)


def _latest_pass(conn, row, passed):
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (row["build_id"],)).fetchone()
    need(current is not None and dict(current) == row, "BUILD_CHANGED_BEFORE_QUALIFICATION")
    candidates = conn.execute("SELECT * FROM events WHERE build_id=? AND event_id>=? "
        "AND event_type IN ('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC",
        (row["build_id"], passed["event_id"]))
    latest = next((event for event in candidates if event["event_type"] != "PROGRESS"
        or inputs.strict_json(event["payload"].encode()).get("kind") == "BUILD_RESULT_UNQUALIFIED"), None)
    need(latest is not None and dict(latest) == passed, "MAIN_PASS_CHANGED_BEFORE_QUALIFICATION")


def check_authority_inputs(conn, root, row, pass_event, composition):
    """Recheck genuine original rows within the existing Main issuer's transaction."""
    _latest_pass(conn, row, pass_event)
    if composition is None:
        return
    for previous, passed in composition["witnesses"]:
        _latest_pass(conn, previous, passed)
    for previous in composition["authority_events"]:
        current = conn.execute("SELECT * FROM events WHERE event_id=?",
                               (previous["event_id"],)).fetchone()
        need(current is not None and dict(current) == previous, "PARENT_AUTHORITY_CHANGED")
    guard = composition["parent_guard"]
    certificate, receipt = review._committed_acceptance(
        root, conn, guard["transaction_id"], guard["asset_id"])
    need(certificate == guard["certificate"] and receipt == guard["receipt"],
         "PARENT_ACCEPTANCE_CHANGED_BEFORE_QUALIFICATION")


def _current_parent(root, conn, asset_id, transaction_id):
    """The real public certificate reader reconstructs independently, exactly once."""
    certificate, receipt = review._committed_acceptance(root, conn, transaction_id, asset_id)
    rows = public.read_json_strict(root, review.CONTRACTS)["assets"]
    selected = [row for row in rows if row.get("asset_id") == asset_id]
    need(len(selected) == 1, "EXACT_REGISTERED_PARENT_CONTRACT")
    contract = selected[0]
    acceptance = lineage.protected_json(root, certificate["acceptance"])
    value = lineage.protected_json(root, acceptance["environment_evidence"])
    need(value.get("schema") == "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1",
         "CURRENT_SOURCE_BOUND_PARENT_REQUIRED")
    approval = lineage.validate_certificate(root, contract, value["snapshot"], certificate)
    environment = value["environment"]
    tree = environment["dependency_tree"]
    need(approval.get("status") == VALID
         and approval.get("snapshot_sha256") == acceptance["snapshot_sha256"]
         and approval.get("environment_evidence") == acceptance["environment_evidence"]
         and approval.get("main_event_id") == acceptance["main_event_id"]
         and approval.get("required_ancestor_closure") == tree
         and tree["complete_required_ancestor_acceptance"] is True
         and tree["whole_environment_qualified"] is False, "PARENT_CURRENT_ACCEPTANCE:" + str(approval.get("reasons")))
    guard = {"asset_id": asset_id, "transaction_id": transaction_id,
             "certificate": certificate, "receipt": receipt}
    return contract, acceptance, value, guard


def _witness(conn, build_id, reference, *, payload=False):
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    event = conn.execute("SELECT * FROM events WHERE event_id=?", (reference["event_id"],)).fetchone()
    need(row is not None and event is not None, "PARENT_NATIVE_WITNESS_MISSING")
    row, event = dict(row), dict(event)
    need(row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0
         and event["event_type"] == "BUILD_PASS" and event["build_id"] == build_id
         and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"],
         "PARENT_NATIVE_WITNESS_SCOPE")
    if payload:
        observed = inputs.strict_json(event["payload"].encode())
        need(observed == reference["payload"] and
             kernel_digest(observed) == reference["payload_sha256"],
             "PARENT_KERNEL_EVENT_CHANGED")
    else:
        need(row_digest(event) == reference["row_sha256"],
             "PARENT_OBSERVER_EVENT_CHANGED")
    return row, event


def _module_node(root, module, producer, environment):
    published = producer["observation"]["module_artifact_observation"]
    expected = environment["lineage"]["current_local_producers"].get(module)
    actual = environment["modules"].get(module)
    need(expected is not None and actual is not None
         and producer["build"]["validated_target"] == module
         and expected["build_id"] == producer["build"]["build_id"]
         and expected["source"] == published["source"]
         and expected["output"] == published["binding"]
         and expected["publication"] == published["publication"]
         and actual["module"] == module and actual["has_data"] is True,
         "CERTIFIED_MODULE_PRODUCER_BINDING")
    raw = inputs.read_bound(root, published["source"], limit=inputs.MAX_SOURCE_BYTES)
    is_module, source_imports = inputs._header(raw.decode("utf-8-sig"))
    names = set()
    for item in actual["imports"]:
        need(type(item) is dict and set(item) == {"module", "import_all", "exported", "meta"}
             and type(item["module"]) is str and inputs.MODULE.fullmatch(item["module"])
             and all(type(item[key]) is bool for key in ("import_all", "exported", "meta")),
             "ACTUAL_IMPORT_FIELDS")
        names.add(item["module"])
    names = sorted(names)
    need(names == inputs._checked_imports(source_imports), "ACTUAL_SOURCE_IMPORT_DRIFT")
    suffixes = inputs.PARTS if is_module else ("olean",)
    need(set(published["outputs"]) == set(suffixes), "PUBLISHED_MODULE_PARTS")
    artifacts = []
    for part in suffixes:
        output = published["outputs"][part]
        expected_path = ".lake/build/lib/lean/" + module.replace(".", "/") + "." + part
        need(output["state"] == "PRESENT" and output["binding"]["path"] == expected_path,
             "PUBLISHED_ARTIFACT_IDENTITY")
        artifacts.append({"location": "repository", **output["binding"]})
    need(Path(actual["olean_path"]) == Path(root) / published["outputs"]["olean"]["binding"]["path"],
         "ACTUALLY_LOADED_PARENT_OLEAN")
    source = {"location": "repository", **published["source"]}
    return {"source": source, "imports": names, "artifacts": artifacts}, {
        "imports": names, "is_module": is_module, "artifacts": artifacts}


def _compose_graph(basis, actual, module, node, module_graph):
    need(set(actual["modules"]) == set(basis["modules"]) and
         module not in basis["modules"], "EXACT_OLD_GRAPH_AND_NEW_MODULE")
    need(set(node["imports"]) <= set(basis["modules"]), "UNPAID_PARENT_MODULE_IMPORT")
    modules = {**basis["modules"], module: node}
    observed = {**actual["modules"], module: module_graph}
    imports = {name: set(value["imports"]) for name, value in observed.items()}
    graph._closed_modules({"roots": [module]}, imports)
    return {**basis, "modules": {name: modules[name] for name in sorted(modules)}}, {
        name: observed[name] for name in sorted(observed)}


def _evidence_refs(root, references):
    """Normalize already authenticated refs; the ordinary authority reader hashes them."""
    result = {}
    for supplied in references:
        need(type(supplied) is dict and set(supplied) in
             ({"path", "sha256"}, {"path", "bytes", "sha256"}), "EVIDENCE_REFERENCE_FIELDS")
        ref = supplied
        if "bytes" not in ref:
            ref = inputs.root_reference(root, Path(root) / supplied["path"])
            need(ref["sha256"] == supplied["sha256"], "EVIDENCE_REFERENCE_CHANGED")
        inputs.reference(ref)
        old = result.get(ref["path"])
        need(old is None or old == ref, "EVIDENCE_REFERENCE_DISAGREEMENT")
        result[ref["path"]] = ref
    return [result[path] for path in sorted(result)]


def compose_parent(root, conn, *, parent_asset_id, parent_module, parent_transaction_id,
                   target):
    """Authenticate originals; return graph data, never a caller-qualified context."""
    need(inputs.MODULE.fullmatch(parent_module) and inputs.MODULE.fullmatch(target)
         and parent_module != target, "DISTINCT_PARENT_AND_NEW_TARGET")
    contract, acceptance, value, guard = _current_parent(
        root, conn, parent_asset_id, parent_transaction_id)
    environment = value["environment"]
    current = environment["lineage"]["current_local_producers"].get(parent_module)
    need(current is not None and parent_module in contract["modules"]
         and current["source"]["path"] == parent_module.replace(".", "/") + ".lean"
         and value["snapshot"]["files"].get(current["source"]["path"]) == current["source"]["sha256"],
         "PARENT_SOURCE_IN_ACCEPTED_CONTRACT")
    producer, producer_ref = metadata.read_producer_snapshot(
        root, conn, current["producer_snapshot"]["path"], current["build_id"])
    need(producer_ref == current["producer_snapshot"], "CERTIFIED_PRODUCER_SNAPSHOT_CHANGED")
    authority = inputs.authority_event(producer["basis_authority_event"],
                                       producer["certification_inputs"]["basis_authority"])
    old_basis_ref = producer["certification_inputs"]["basis"]
    old_basis = inputs.strict_json(inputs.read_bound(root, old_basis_ref))
    old_graph_ref = authority["payload"]["actual_import_graph_ref"]
    old_graph = inputs.strict_json(inputs.read_bound(root, old_graph_ref))
    node, module_graph = _module_node(root, parent_module, producer, environment)
    basis, modules = _compose_graph(old_basis, old_graph, parent_module, node, module_graph)
    parent_setup = producer["observation"]["module_artifact_observation"]["setup_snapshot"]
    setup = inputs._setup_value(root, parent_setup)
    need(setup["name"] == parent_module and setup["isModule"] is module_graph["is_module"],
         "REAL_PARENT_PRODUCER_SETUP")
    setups = {ref["path"]: ref for ref in basis["setup_snapshots"]}
    need(parent_setup["path"] not in setups or setups[parent_setup["path"]] == parent_setup,
         "PARENT_SETUP_REFERENCE_CONFLICT")
    setups[parent_setup["path"]] = parent_setup
    basis = {**basis, "setup_snapshots": list(setups.values())}
    inspection = environment["inspection"]
    kernel = environment["lineage"]["kernel_build"]
    witnesses = [_witness(conn, inspection["build_id"], inspection["event"]),
                 _witness(conn, kernel["build_id"], kernel["build_pass_event"], payload=True)]
    receipt_ref = inputs.root_reference(root, Path(root) /
                                       ("work/receipts/" + parent_transaction_id + ".receipt.json"))
    refs = _evidence_refs(root, [producer_ref, old_basis_ref, old_graph_ref,
        guard["certificate"]["acceptance"], acceptance["environment_evidence"], receipt_ref,
        *producer["evidence_refs"], inspection["source"], inspection["stdout"]])
    summary = {"schema": COMPOSITION_SCHEMA, "parent_asset_id": parent_asset_id,
        "parent_module": parent_module, "parent_acceptance_transaction": parent_transaction_id,
        "parent_certificate": guard["certificate"], "parent_snapshot_sha256": acceptance["snapshot_sha256"],
        "parent_contract_sha256": acceptance["contract_sha256"],
        "parent_main_event_id": acceptance["main_event_id"],
        "parent_basis_authority": producer["certification_inputs"]["basis_authority"],
        "parent_producer": producer_ref, "old_basis": old_basis_ref, "old_graph": old_graph_ref,
        "parent_observation_build": inspection["build_id"],
        "target": target, "build_kind": "LAKE_MODULE",
        "old_module_count": len(old_basis["modules"]), "input_module_count": len(basis["modules"]),
        "added_module": parent_module, "actual_imports": environment["modules"][parent_module]["imports"],
        "native_input_verification": "UNPAID_MAIN_AND_RUNNER_RETAINED_GUARDS",
        "new_leaf_metadata": "UNPAID_ACTUAL_TYPE_AXIOMS_AND_DELTA_CLOSURE",
        "new_native_execution": False, "mathematical_acceptance": False}
    return {"basis": basis, "modules": modules, "summary": summary, "evidence_refs": refs,
            "row": producer["build"], "pass_event": producer["main_pass"],
            "witnesses": witnesses, "parent_guard": guard,
            "authority_events": [producer["basis_authority_event"]]}
