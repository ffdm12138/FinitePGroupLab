"""Current consumption of one real loaded-kernel delta in existing lineage.

No native launch, ledger write, semantic approval or empty-replay claim. The
caller is the normal current-certificate reconstruction, which supplies its
independently reconstructed registered parent, never a caller-paid flag.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import os
import artifact_header_inputs as headers

import ancestor_kernel as ancestor
import ancestor_query_contract as query
import build_input_manifest as inputs
import certification_task_contract as contracts
import metadata_observer_inputs as capsule
import parent_delta_graph as graph
import parent_delta_inputs as data

VALIDATED_SCHEMA = "BOUNDED_PARENT_DELTA_VALIDATED_V1"


def scope_from_parent(root, parent):
    current = parent["context"]
    kernel = current["required_kernel"]
    need = query.need
    need(kernel["complete_required_ancestor_acceptance"] is True
         and current["environment"]["dependency_tree"]["whole_environment_qualified"] is False,
         "DELTA_PARENT_CURRENT_CLOSURE")
    fresh = kernel["fresh_kernel_replay"]
    rows = {}
    for name, original in kernel["declarations"].items():
        row = dict(original)
        if fresh:
            need("qualification" not in row or row["qualification"] == graph.EMPTY_PROOF,
                 "DELTA_PARENT_FRESH_PARTITION")
            row["qualification"] = graph.EMPTY_PROOF
        else:
            need(kernel["schema"] == VALIDATED_SCHEMA
                 and row.get("qualification") in {graph.EMPTY_PROOF, graph.DELTA_PROOF},
                 "DELTA_PARENT_RECURSIVE_PARTITION")
        rows[name] = row
    arts = kernel["artifacts_by_module"]
    modules = {name: {"artifacts": [{"path": str((Path(root) / r["path"]).resolve())} for r in parts],
                      "imports": kernel["module_imports"][name]} for name, parts in arts.items()}
    pair_ref = lambda ref: inputs.root_reference(root, Path(root) / ref["path"])
    acceptance = parent["acceptance"]
    need(pair_ref(parent["certificate"]["acceptance"])["sha256"] ==
         parent["certificate"]["acceptance"]["sha256"], "DELTA_PARENT_ACCEPTANCE_BYTES")
    need(pair_ref(acceptance["environment_evidence"])["sha256"] ==
         acceptance["environment_evidence"]["sha256"], "DELTA_PARENT_ENVIRONMENT_BYTES")
    return {"schema": data.SCOPE_SCHEMA, "asset_id": parent["contract"]["asset_id"],
        "transaction_id": parent["transaction_id"],
        "certificate": pair_ref(parent["certificate"]["acceptance"]),
        "environment": pair_ref(acceptance["environment_evidence"]),
        "contract_sha256": acceptance["contract_sha256"],
        "snapshot_sha256": current["snapshot"]["snapshot_sha256"],
        "kernel": {"requested_roots": kernel["requested_roots"], "declarations": rows,
            "modules": modules, "artifacts_by_module": arts,
            "module_sources": kernel["current_inputs"]["module_sources"],
            "root_inputs": kernel["current_inputs"]["root_inputs"]}}


def kernel_record(root, reference):
    return ancestor.strict_json(ancestor.read_ref(root, reference, main=True))


def read_evidence(root, reference):
    value = inputs.strict_json(inputs.read_bound(root, data.main_ref(reference), limit=29999))
    query.exact(value, {"schema", "preparation", "build_id", "parent_scope"}, "DELTA_EVIDENCE_FIELDS")
    query.need(value["schema"] == data.EVIDENCE_SCHEMA, "DELTA_EVIDENCE_SCHEMA")
    inputs.reference(value["preparation"])
    scope = inputs.strict_json(inputs.read_bound(root, data.main_ref(value["parent_scope"])))
    return value, scope


def _native_package(root, evidence):
    package = inputs.strict_json(inputs.read_bound(root, evidence["preparation"], limit=29999))
    query.exact(package, {"schema", "task_id", "mode", "binding", "source", "subject",
        "producer_build_id", "admission", "mathematical_acceptance"}, "DELTA_PACKAGE_FIELDS")
    query.need(package["schema"] == "LEAN_ANCESTOR_PREPARATION_V1"
         and package["mode"] == "DELTA" and package["mathematical_acceptance"] is False,
         "DELTA_PACKAGE_SCHEMA")
    binding = capsule.ancestor_binding(package["binding"])
    query.need(binding["schema"] == capsule.ANCESTOR_TASK_SCHEMA, "DELTA_EXACT_TASK_VERSION")
    native = ancestor.validate_native_build(root, evidence["build_id"], target=package["source"])
    row, metadata = native["row"], native["metadata"]
    query.need(row["task_id"] == package["task_id"]
         and capsule.recorded_binding(metadata["subject"]) == binding
         and capsule.input_profile_allows(binding, metadata["subject"].get("input_profile")),
         "DELTA_ACTUAL_NATIVE_TASK_BINDING")
    with closing(sqlite3.connect("file:" + (Path(root) / ".coord/state.sqlite").as_posix() + "?mode=ro",
                                 uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        stored = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
        query.need(stored is not None, "DELTA_ACTUAL_TASK")
        card = inputs.strict_json(stored["jsonl_raw"].encode())
        proposal = inputs.strict_json(inputs.read_bound(root, package["admission"], limit=29999))
        query.need(type(proposal) is list and len(proposal) == 1 and set(proposal[0]) == {"op", "record"}
             and proposal[0]["op"] == "CREATE_FOLLOWUP_TASK"
             and contracts.parse_task(card) == contracts.parse_task(proposal[0]["record"]),
             "DELTA_ACTUAL_ADMISSION")
        parsed_card = contracts.parse_task(card)
        query.need(parsed_card["kind"] == "ANCESTOR" and parsed_card["input_binding"] == binding
             and parsed_card["subject"] == package["subject"] and parsed_card["source"] ==
             {k: package["source"][k] for k in ("path", "sha256")}, "DELTA_SIGNED_PACKAGE")
        producer, _ = capsule.read_producer_snapshot(root, conn, binding["producer"]["path"],
                                                      package["producer_build_id"])
        query.need(producer["subject"] == package["subject"], "DELTA_PRODUCER_SUBJECT")
        capsule.validate_ancestor_phase_ledger(conn, root, binding)
    return package, native


def _bound_delta_inputs(root, reference, parent):
    evidence, recorded_parent = read_evidence(root, reference)
    actual_parent = scope_from_parent(root, parent)
    query.need(actual_parent == recorded_parent, "DELTA_CURRENT_PARENT_CHANGED")
    package, native = _native_package(root, evidence)
    binding = package["binding"]
    q = query.query_checked(inputs.strict_json(inputs.read_bound(root, binding["query"])))
    phase, scope, _ = data.read_phase(root, binding, q)
    query.need(scope == actual_parent and phase["parent_scope"] == evidence["parent_scope"],
               "DELTA_NATIVE_PARENT_BINDING")
    template = inputs.read_file(root / query.template_path(q), limit=inputs.MAX_SOURCE_BYTES,
                                retain=True)[0].decode("utf-8")
    query.need(inputs.read_bound(root, package["source"], limit=inputs.MAX_SOURCE_BYTES) ==
         query.render_target(template, q).encode("utf-8"), "DELTA_EXACT_NATIVE_RENDERER")
    capsule.ancestor_main_data_join(native["metadata"], native["build_pass_event"]["payload"])
    return actual_parent, package, native, binding, q, scope


def _validated_result(actual_parent, native, parsed, current, reference):
    row, terminal = native["row"], native["terminal"]
    return {"schema": VALIDATED_SCHEMA, "requested_roots": parsed["requested_roots"],
        "declarations": parsed["declarations"], "artifacts_by_module": current["artifacts_by_module"],
        "closure_sha256": parsed["closure_sha256"], "current_inputs": {
            "root_inputs": current["root_inputs"], "module_sources": current["module_sources"],
            "toolchain_artifacts": current["toolchain_artifacts"], "dependency_observation": reference,
            "relevant_sha256": current["relevant_sha256"], "packages": current["packages"]},
        "actual_build": {"build_id": row["build_id"], "task_id": row["task_id"], "run_id": row["run_id"],
            "original_wait": terminal["original_wait"], "resource_observation": terminal["resource_observation"],
            "build_pass_event": native["build_pass_event"], "controller": terminal["controller"],
            "controller_drift_since_execution": native["controller_drift"]},
        "fresh_kernel_replay": False, "complete_required_ancestor_acceptance": True,
        "scope": ancestor.SCOPE, "imported_extras_paid": False, "evidence": reference,
        "module_imports": {m: r["imports"] for m, r in parsed["modules"].items()},
        "assurance_partition": parsed["assurance_partition"], "counts": parsed["counts"],
        "parent": {k: actual_parent[k] for k in ("asset_id", "certificate", "environment",
                                               "contract_sha256", "snapshot_sha256")},
        "historical_source_artifact_lineage_validated": False, "mathematical_semantics_reviewed": False}


def validate_result(root, reference, parent):
    root = Path(root).resolve()
    actual_parent, package, native, binding, q, scope = _bound_delta_inputs(root, reference, parent)
    with inputs.planning_paths._reading_scope():
        selected = capsule._plan(root, binding_value=binding, build_kind="LEAN_FILE",
            target=package["source"]["path"], source_fingerprint=package["source"]["sha256"])
        for path, ref in zip(selected["paths"], selected["files"], strict=True):
            query.need(inputs.read_file(path)[1] == {k: ref[k] for k in ("bytes", "sha256")},
                       "DELTA_CURRENT_NATIVE_INPUT_CHANGED")
        recipe = capsule.field(native["metadata"]["subject"], binding, "recipe")
        observed = capsule._observation_summary(root, selected, recipe=recipe)
        query.need(observed == native["metadata"][capsule.ANCESTOR_KEYS["observation"]],
                   "DELTA_ORIGINAL_INPUT_CUSTODY_CHANGED")
        parsed = graph.parse_output(ancestor.read_ref(root, native["stdout"],
            cap=q["limits"]["max_batch_bytes"]), query=q, parent_scope=scope)
        current = ancestor.capture_inputs(root, parsed, schema=ancestor.SNAPSHOT_SCHEMA_V2)
        _, pinned = inputs.toolchain_root(root)
        composed_scope = {"kernel": {"declarations": parsed["declarations"], "modules": parsed["modules"],
            "artifacts_by_module": current["artifacts_by_module"],
            "module_sources": current["module_sources"], "root_inputs": current["root_inputs"]}}
        data.assert_custody(root, pinned, composed_scope, selected["files"], q)
    return _validated_result(actual_parent, native, parsed, current, reference)


def validate_current_closure(root, reference, parent):
    """Reuse the exact native DELTA proof and freshly bind its full math closure.

    The historical 34k-style selection is reconstructed and checked in full.
    It is not relabelled as a current whole-tree or new native qualification.
    """
    root = Path(root).resolve()
    actual_parent, package, native, binding, q, scope = _bound_delta_inputs(root, reference, parent)
    with inputs.planning_paths._reading_scope():
        selected = capsule._recorded_ancestor_selection(root, package, native)
        parsed = graph.parse_output(ancestor.read_ref(root, native["stdout"],
            cap=q["limits"]["max_batch_bytes"]), query=q, parent_scope=scope)
        current = ancestor.capture_inputs(root, parsed, schema=ancestor.SNAPSHOT_SCHEMA_V2)
        pin, pinned = inputs.toolchain_root(root)
        headers.verify_reader_environment(os.environ, pin)
        basis = headers._basis(root, binding)
        query.need(pin == basis["toolchain"] == selected["toolchain"], "DELTA_CURRENT_TOOLCHAIN_PIN")
        modules = {row["declaring_module"] for row in parsed["declarations"].values()}
        query.need(modules == set(parsed["modules"]) == set(current["artifacts_by_module"])
                   == set(current["module_sources"]), "DELTA_CURRENT_MODULE_DOMAIN")
        observed = headers._required_module_data(root, pinned, basis, modules)
        for module, item in observed.items():
            query.need(item["source"] == current["module_sources"][module]
                       and item["artifacts"] == current["artifacts_by_module"][module],
                       "DELTA_CURRENT_SOURCE_OR_OLEAN:" + module)
        parent_tools = parent["context"]["required_kernel"]["current_inputs"]["toolchain_artifacts"]
        query.need(current["toolchain_artifacts"] == parent_tools, "DELTA_PARENT_TOOLCHAIN_CHANGED")
        original = {}
        for ref in selected["files"]:
            key = str(capsule._recorded_path(root, pinned, ref)).casefold()
            previous = original.get(key)
            query.need(previous is None or previous == ref, "DELTA_RECORDED_PATH_ALIAS")
            original[key] = ref
        for ref in current["toolchain_artifacts"]:
            path = root / ref["path"]
            # The parent's exact original/current snapshot binds resolver shims
            # outside this installation; the original reader binds pinned files.
            if path.is_relative_to(pinned):
                recorded = original.get(str(path).casefold())
                query.need(recorded is not None
                           and all(recorded[k] == ref[k] for k in ("bytes", "sha256")),
                           "DELTA_RECORDED_TOOLCHAIN_CHANGED")
        current_refs = [*current["root_inputs"], *current["module_sources"].values(),
                        *(ref for refs in current["artifacts_by_module"].values() for ref in refs)]
        names = {str(root / ref["path"]).casefold() for ref in current_refs}
        query.need(names <= set(original), "DELTA_CURRENT_CLOSURE_OUTSIDE_NATIVE_CUSTODY")
        closed_refs = [original[name] for name in sorted(names)]
        composed_scope = {"kernel": {"declarations": parsed["declarations"], "modules": parsed["modules"],
            "artifacts_by_module": current["artifacts_by_module"],
            "module_sources": current["module_sources"], "root_inputs": current["root_inputs"]}}
        data.assert_custody(root, pinned, composed_scope, closed_refs, q)
    return _validated_result(actual_parent, native, parsed, current, reference)
