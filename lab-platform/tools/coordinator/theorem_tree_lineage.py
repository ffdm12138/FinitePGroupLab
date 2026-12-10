"""Explicit current mathematical lineage over immutable historical production.

No process launch, policy mutation, or certificate issuance occurs here.
Loaded structural inspection, historical source/artifact production, and a new
finite empty-kernel ancestor replay remain three distinct evidence components.
"""
from __future__ import annotations
from protected_math_records import (lineage_need as need, stream_ref, check_ref,
                                    protected_json, CERTIFICATE_SCHEMA)
from basis_inventory import CURRENT_LEAF_HISTORICAL_MAIN as MAIN
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path
import hashlib
import json
import os
import re
import sqlite3
import subprocess

import strict_evidence_io as io
from basis_inventory import BasisError, canonical_hash
import bounded_metadata as metadata
import build_input_manifest as inputs
import certification_task_contract as contracts
import metadata_observer_inputs as capsule
import owned_native_evidence as native_evidence

from lineage_evidence import (
    _companion_inspection,
    _current_kernel,
    _external_reuse,
    _historical_output_fields,
    _observe_context_from_native,
    _recovery_field_heap,
    _recovery_projection_readers_current,
    _required_local_names,
    _same_edge_set,
    actual_inspection,
    current_external_reuse,
    current_local_reuse,
    dependency_applicability,
    historical_producer,
    qualified_observe_context,
    recorded_observe_context,
    verify_recovery_projection,
)


import extension_graph_evidence
import original_frontier_evidence
import prime_shear_evidence
import binary_selection_evidence
import parent_delta_evidence as parent_delta
import parent_delta_inputs as parent_delta_data
import math_review_intake as current_review
import public_evidence_io as parent_registry
from asset_semantics_v2 import VALID as CURRENT_VALID
_EXTENSION_ACTIVE = ContextVar("active_math_extension_assets", default=())
_PARENT_DELTA_ACTIVE = ContextVar("active_certified_parent_delta_assets", default=())

EVIDENCE_SCHEMA = "BASIS_BOUNDED_LINEAGE_EVIDENCE_V1"
ENV_SCHEMA = "BASIS_BOUNDED_LINEAGE_ENVIRONMENT_V1"
SNAPSHOT_SCHEMA = "BASIS_INCREMENTAL_MATHEMATICAL_SNAPSHOT_V1"
MODULE = "tools/coordinator/theorem_tree_lineage.py"
PARTS = ("olean", "olean.server", "olean.private")
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")
COMPANION_INSPECTION_SCHEMA = "CURRENT_BOUND_METADATA_COMPANION_INSPECTION_V1"
CROSS_MODULE_COMPANION_INSPECTION_SCHEMA = "CURRENT_BOUND_METADATA_CROSS_MODULE_COMPANION_INSPECTION_V2"
COMPANION_INSPECTION_SCHEMAS = frozenset({
    COMPANION_INSPECTION_SCHEMA, CROSS_MODULE_COMPANION_INSPECTION_SCHEMA})


_RECOVERY_PROJECTION_READERS = {
    "generation_recovery.py": "f0207c99ba600da38a625f4c5f786960ec11df4a164bec6c60803f571b021369",
    "fresh_artifact.py": "8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168",
}






































import archived_review_authority as _static_archived_review_authority
import asset_cumulative_context_r12 as _static_asset_cumulative_context_r12
import asset_math_io as _static_asset_math_io
import asset_section9_history_r12 as _static_asset_section9_history_r12
import asset_section9_native_r12 as _static_asset_section9_native_r12
import asset_section9_owners_r12 as _static_asset_section9_owners_r12
import asset_semantics_v2 as _static_asset_semantics_v2
import basis_generation as _static_basis_generation
import basis_inventory as _static_basis_inventory
import binary_selection_evidence as _static_binary_selection_evidence
import prime_shear_evidence as _static_prime_shear_evidence
import scoped_l4_read_snapshot_r122 as _static_scoped_l4_read_snapshot_r122
import theorem_tree as _static_theorem_tree
import verified_read_window_context as _static_verified_read_window_context


def reconstruct_context(root, contract, specification):
    """Each public issuance owns fresh objects, even inside another reader."""
    with inputs.planning_paths._planning_scope():
        return _reconstruct_context(root, contract, specification, registered_environment=None)


def _prepare_current_leaf_context(root, contract, specification, *, registered_environment=None):
    """Consume actual producers, existing exact inspector and real ancestor validator."""
    generation = _static_basis_inventory
    leaf_context = _static_asset_math_io
    root = Path(root).resolve()
    desc = leaf_context.descriptor(contract)
    io.exact_keys(specification, {"producer_descriptor_sha256", "inspection",
        "ancestor_kernel", "dependency_applicability"}, "CURRENT_LEAF_SPECIFICATION_FIELDS")
    leaf_context.need(specification["producer_descriptor_sha256"] == canonical_hash(desc),
         "PRODUCER_DESCRIPTOR_BINDING")
    leaf_context.need(specification["inspection"]["limits"] == generation.bounded_policy(contract)["limits"],
         "INSPECTION_CONTRACT_LIMITS")
    anchor = protected_json(root, desc["historical_anchor"])
    history = historical_producer(root, anchor)
    local = (leaf_context.current_local_production_origins(root, contract, history)
             if (specification["inspection"].get("schema") in COMPANION_INSPECTION_SCHEMAS
                 or specification["inspection"].get("schema") == COMPACT_SEMANTIC_INSPECTION_SCHEMA)
             else leaf_context.current_local(root, contract, history))
    inspection = actual_inspection(root, contract, specification["inspection"], local,
                                           registered_environment=registered_environment)
    for name, module in desc["declaration_origins"].items():
        leaf_context.need(inspection["observation"]["declarations"][name]["declaring_module"] == module,
             "ACTUAL_DECLARATION_ORIGIN_MISMATCH:" + name)
    helper_authority = None
    kernel_record = parent_delta.kernel_record(root, specification["ancestor_kernel"])
    if kernel_record.get("schema") == parent_delta_data.EVIDENCE_SCHEMA:
        _record, scope = parent_delta.read_evidence(root, specification["ancestor_kernel"])
        stack = _PARENT_DELTA_ACTIVE.get()
        need(contract["asset_id"] not in stack and len(stack) < 64, "CYCLIC_OR_OVERDEEP_DELTA_PARENT")
        token = _PARENT_DELTA_ACTIVE.set(stack + (contract["asset_id"],))
        try:
            need(contract["dependency_asset_ids"] == [scope["asset_id"]]
                 and scope["asset_id"] not in _PARENT_DELTA_ACTIVE.get(), "EXACT_SINGLE_DELTA_PARENT")
            parent = registered_parent_context(root, scope["asset_id"], scope["transaction_id"])
            if "certification_subject" in contract:
                helper_authority = {
                    "producer_subjects": local["authenticated_subjects"],
                    "parent_contract": parent["contract"],
                    "parent_acceptance": parent["acceptance"],
                    "parent_transaction_id": parent["transaction_id"]}
            kernel, paid_local, external, applicability = _current_kernel(
                root, contract, specification, history, local, inspection, parent_context=parent)
        finally:
            _PARENT_DELTA_ACTIVE.reset(token)
    else:
        kernel, paid_local, external, applicability = _current_kernel(
            root, contract, specification, history, local, inspection,
            registered_environment=registered_environment)
    return {"history": history, "local": local, "inspection": inspection, "kernel": kernel,
            "paid_local": paid_local, "external": external, "applicability": applicability,
            "historical_anchor": desc["historical_anchor"],
            **({"helper_authority": helper_authority} if "certification_subject" in contract else {})}



def _reconstruct_context(root, contract, specification, *, registered_environment):
    # A private registered-parent reconstruction repeats every current gate.
    # Only actual bytes held by the same live owner can be shared with its child;
    # standalone reads own a fresh window, and no qualification is cached.
    with inputs.planning_paths._reading_scope():
        return _reconstruct_in_scope(root, contract, specification,
                                     registered_environment=registered_environment)


def _reconstruct_in_scope(root, contract, specification, *, registered_environment):
    if isinstance(specification, dict) and specification.get("schema") in ("CURRENT_ORIGINAL_FRONTIER_SPECIFICATION_V1", "SECTION9_ORIGINAL_RESTRICTION_FRONTIER_SPECIFICATION_V1"):
        return build_original_frontier_context(root, contract, specification)
    if isinstance(specification, dict) and specification.get("schema") == "CURRENT_REGISTERED_PARENT_EXTENSION_SPECIFICATION_V1":
        return build_extension_context(root, contract, specification)
    if isinstance(specification, dict) and specification.get("schema") == "CURRENT_CUMULATIVE_KERNEL_SPECIFICATION_V1":
        cumulative = _static_asset_cumulative_context_r12
        return cumulative.build_context(root, contract, specification)
    bounded = _static_theorem_tree
    generation = _static_basis_generation
    semantics = _static_asset_semantics_v2
    read_rows = _static_basis_inventory.read_rows
    root = Path(root).resolve()
    semantics.validate_profile_contract(contract)
    policy = generation.bounded_policy(contract)
    leaf_context = _static_asset_math_io
    current_leaf = leaf_context.selected(contract)
    if current_leaf:
        prepared = (_prepare_current_leaf_context(root, contract, specification) if registered_environment is None else
                    _prepare_current_leaf_context(root, contract, specification, registered_environment=registered_environment))
        history, local, inspection, kernel, paid_local, external, applicability = (
            prepared[k] for k in ("history", "local", "inspection", "kernel",
                                 "paid_local", "external", "applicability"))
    else:
        io.exact_keys(specification, {"historical_producer_build_id", "inspection",
                                      "ancestor_kernel", "dependency_applicability"},
                      "INCREMENTAL_SPECIFICATION_FIELDS")
        need(specification["inspection"]["limits"] == policy["limits"], "INSPECTION_CONTRACT_LIMITS")
        history = historical_producer(root, contract)
        need(history["row"]["build_id"] == specification["historical_producer_build_id"],
             "EXACT_HISTORICAL_PRODUCER_REQUIRED")
        local = current_local_reuse(root, contract, history)
        inspection = actual_inspection(root, contract, specification["inspection"], local, registered_environment=registered_environment)
        kernel, paid_local, external, applicability = _current_kernel(
            root, contract, specification, history, local, inspection, registered_environment=registered_environment)
    declarations = {}
    for name, row in inspection["observation"]["declarations"].items():
        declarations[name] = dict(row, body_artifact_identity=(
            bounded.bind_body_identity(row, local["artifacts"][row["declaring_module"]])
            if row["body_status"] == "PRESENT" else None))
    local_sources = {
        module: {"module": module, "path": item["path"], "sha256": item["sha256"],
                 "bytes": (root / item["path"]).stat().st_size}
        for module, item in local["modules"].items()}
    files = {item["path"]: item["sha256"] for item in local_sources.values()}
    files.update({ref["path"]:ref["sha256"] for ref in local["root_inputs"]})
    for path in contract["source_files"]:
        files[path] = stream_ref(root, root / path)["sha256"]
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    oid = contract.get("legacy_object_id")
    registry = {"object":objects.get(oid, {}), "gate":gates.get(oid, {})}
    math_subject = {
        "root_inputs": local["root_inputs"], "local_sources": local_sources,
        "current_artifacts": kernel["artifacts_by_module"],
        "current_module_sources": kernel["current_inputs"]["module_sources"],
        "toolchain_artifacts": kernel["current_inputs"]["toolchain_artifacts"],
        "required_roots": kernel["requested_roots"],
        "checked_closure_sha256": canonical_hash(kernel["declarations"]),
        "inspector_template": specification["inspection"]["template"],
        "inspector_renderer": specification["inspection"]["renderer"],
        "declaration_bindings": {n:declarations[n]["declaration_binding_sha256"] for n in paid_local},
        "dependency_heads": {name:{"head":p["head"],"lock":p["lock"]}
                             for name,p in applicability["packages"].items()},
    }
    snapshot_subject = {"schema":(leaf_context.SNAPSHOT_SCHEMA if current_leaf else SNAPSHOT_SCHEMA),
        "asset_id":contract["asset_id"],
        "contract_sha256":canonical_hash(contract), "files":dict(sorted(files.items())),
        "registry_rows_sha256":canonical_hash(registry),
        "mathematical_inputs_sha256":canonical_hash(math_subject)}
    snapshot = {**snapshot_subject, "snapshot_sha256":canonical_hash(snapshot_subject),
        "local_module_closure":local["scope"], "lexical_risks":[],
        "external_integrity":{"status":"EXACT_REQUIRED_ANCESTORS_CHECKED",
                              "whole_environment_qualified":False}}
    extra_declarations = sorted(set(declarations) - set(paid_local))
    imported_modules = sorted({edge["module"] for row in inspection["observation"]["modules"].values()
                               for edge in row["imports"]} - set(kernel["artifacts_by_module"]))
    environment = {
        "schema":(leaf_context.ENV_SCHEMA if current_leaf else ENV_SCHEMA),
        "asset_id":contract["asset_id"],
        "contract_sha256":canonical_hash(contract), "snapshot_sha256":snapshot["snapshot_sha256"],
        "declarations":declarations,
        "axioms_by_declaration":{n:row["axioms"] for n,row in declarations.items()},
        "generation_inputs":{"schema":"CURRENT_LOCAL_SOURCE_VECTOR_V1",
                             "current_local_sources":local_sources},
        "current_local_sources":local_sources, "modules":inspection["observation"]["modules"],
        "inspection":{"build_id":inspection["build_id"], "source":inspection["source"],
                      "stdout":inspection["stdout"], "event":inspection["event"],
                      "original_wait":inspection["terminal"]["original_wait"],
                      "resource_observation":inspection["terminal"]["resource_observation"],
                      "assurance":"LOADED_STRUCTURAL_OBSERVATION_NOT_FRESH_REPLAY"},
        "lineage":{"historical_producer":history["historical"], "producer_event":history["event"],
                   "local_artifact_reuse":local["artifact_reuse"],
                   "required_external_artifacts":external, "dependency_applicability":applicability,
                   "kernel_result":specification["ancestor_kernel"],
                   "kernel_build":{k:v for k,v in kernel["actual_build"].items()
                                   if k != "controller_drift_since_execution"},
                   "kernel_input_observation":kernel["current_inputs"]["dependency_observation"],
                   "mathematical_inputs_sha256":canonical_hash(math_subject)},
        "dependency_tree":{"schema":"BASIS_BOUNDED_PAID_REQUIRED_CLOSURE_V1",
            "requested_roots":kernel["requested_roots"], "paid_local_declarations":paid_local,
            "required_declaration_count":len(kernel["declarations"]),
            "required_declarations_sha256":canonical_hash(kernel["declarations"]),
            "required_modules":sorted(kernel["artifacts_by_module"]),
            "complete_required_ancestor_acceptance":True,
            "fresh_kernel_replay":kernel["fresh_kernel_replay"], "whole_environment_qualified":False,
            "unpaid_observed_declarations_outside_root_closure":extra_declarations,
            "unpaid_imported_modules_outside_root_closure":imported_modules},
        "assurance_limit":"Only the exact required type/body/structural ancestor closure is paid; extra loaded inventory, other registered assets and original unqualified producer scope are not promoted.",
    }
    if not kernel["fresh_kernel_replay"]:
        environment["dependency_tree"].update(
            assurance_partition=kernel["assurance_partition"],
            delta_counts=kernel["counts"], parent=kernel["parent"])
        environment["assurance_limit"] = (
            "Exact root-reachable accepted parent declarations plus original loaded-kernel "
            "value checks for every unpaid value. No whole-environment or empty-replay claim.")
    if current_leaf:
        environment["lineage"].update(
            current_local_producers=local["current_producers"],
            historical_producer_anchor=prepared["historical_anchor"],
            historical_local_scope=local["historical_local_scope"])
    evidence_value = {"schema":(leaf_context.EVIDENCE_SCHEMA if current_leaf else EVIDENCE_SCHEMA),
        "asset_id":contract["asset_id"],
        "contract_sha256":canonical_hash(contract), "specification":specification,
        "snapshot":snapshot, "environment":environment}
    return {"contract":contract, "snapshot":snapshot, "environment":environment,
            "required_kernel": kernel, "evidence_value":evidence_value,
            "current_engineering_observations":{"controller_drift_since_kernel_execution":
                kernel["actual_build"].get("controller_drift_since_execution", []),
                **({"current_module_producers":local["engineering"]} if current_leaf else {})},
            **({"helper_authority": prepared["helper_authority"]}
               if current_leaf and "certification_subject" in contract else {})}


def load_asset_context(root, contract, evidence_ref):
    if isinstance(evidence_ref, dict) and str(evidence_ref.get("path", "")).startswith("work/session/R12-20261119/main/verified_original_frontiers/"):
        return load_original_frontier_context(root, contract, evidence_ref)
    if isinstance(evidence_ref, dict) and str(evidence_ref.get("path", "")).startswith("work/session/R12-20261119/main/verified_extensions/"):
        return load_extension_context(root, contract, evidence_ref)
    # R12 cumulative evidence has a disjoint protected namespace and schema.
    if isinstance(evidence_ref, dict) and str(evidence_ref.get("path", "")).startswith("work/session/R12-20261119/main/"):
        cumulative = _static_asset_cumulative_context_r12
        return cumulative.load_context(root, contract, evidence_ref)
    value = protected_json(root, evidence_ref)
    io.exact_keys(value, {"schema","asset_id","contract_sha256","specification","snapshot","environment"},
                  "LINEAGE_EVIDENCE_FIELDS")
    leaf_context = _static_asset_math_io
    expected_schema = leaf_context.EVIDENCE_SCHEMA if leaf_context.selected(contract) else EVIDENCE_SCHEMA
    need(value["schema"] == expected_schema and value["asset_id"] == contract["asset_id"]
         and value["contract_sha256"] == canonical_hash(contract), "LINEAGE_EVIDENCE_SCOPE")
    archived_review_authority = _static_archived_review_authority
    historical_ref = (evidence_ref if archived_review_authority.registered_environment(root, contract, evidence_ref) else None)
    if historical_ref is None:
        current = reconstruct_context(root, contract, value["specification"])
    else:
        current = _reconstruct_context(root, contract, value["specification"], registered_environment=historical_ref)
    need(current["evidence_value"] == value, "LINEAGE_CURRENT_CONTEXT_CHANGED")
    current["evidence_ref"] = evidence_ref
    current["registered_historical_review"] = historical_ref is not None
    return current



def registered_parent_context(root, asset_id, transaction_id):
    """Independently reconstruct the real committed parent, including its graph.

    This public reader accepts identities only. No supplied context, summary,
    cached verdict or freshness flag can replace certificate reconstruction.
    """
    root = Path(root).resolve()
    need(asset_id not in _PARENT_DELTA_ACTIVE.get(), "CYCLIC_DELTA_PARENT")
    with closing(sqlite3.connect("file:" + (root / ".coord/state.sqlite").as_posix() +
                                 "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        certificate, _receipt = current_review._committed_acceptance(
            root, conn, transaction_id, asset_id)
    rows = parent_registry.read_json_strict(root, current_review.CONTRACTS)["assets"]
    selected = [row for row in rows if row.get("asset_id") == asset_id]
    need(len(selected) == 1, "EXACT_REGISTERED_DELTA_PARENT_CONTRACT")
    contract = selected[0]
    current, verdict = _certificate_evaluation(root, contract, None, certificate, None, for_report=True)
    need(verdict.get("status") == CURRENT_VALID and current is not None
         and "required_kernel" in current and not current["snapshot"]["lexical_risks"],
         "CURRENT_DELTA_PARENT_INVALID:" + str(verdict.get("reasons")))
    acceptance = protected_json(root, certificate["acceptance"])
    need(current["snapshot"]["snapshot_sha256"] == acceptance["snapshot_sha256"]
         and current["environment"]["dependency_tree"] == verdict["required_ancestor_closure"]
         and current["environment"]["dependency_tree"]["whole_environment_qualified"] is False,
         "CURRENT_DELTA_PARENT_SCOPE")
    return {"contract": contract, "certificate": certificate, "acceptance": acceptance,
            "context": current, "transaction_id": transaction_id}


def is_incremental_certificate(root, row):
    """Explicit schema dispatch; malformed legacy certificates keep old readers."""
    if not isinstance(row, dict) or not isinstance(row.get("acceptance"), dict):
        return False
    semantics = _static_asset_semantics_v2
    return semantics.bound_json(root, row["acceptance"]).get("schema") == CERTIFICATE_SCHEMA


def validate_certificate(root, contract, snapshot, row, *, context=None):
    """Reconstruct even when an external caller supplies comparison data."""
    _, verdict = _certificate_evaluation(root, contract, snapshot, row, context, for_report=False)
    return verdict


def checked_report_certificate(root, contract, row):
    """Return the scoped report's own reconstructed snapshot and its checked verdict."""
    current, verdict = _certificate_evaluation(root, contract, None, row, None, for_report=True)
    return current["contract"], current["snapshot"], verdict


# The old seven-asset report could retain at most six one-MiB parents.
_MAX_OBSERVED_PARENT_BYTES = 6 << 20
_REPORT_PARENT_SINK = ContextVar("l4_report_parent_sink", default=None)


@contextmanager
def independent_report_observations():
    # A nested normal proposal never contributes to its caller's observation.
    token = _REPORT_PARENT_SINK.set(None)
    try:
        yield
    finally:
        _REPORT_PARENT_SINK.reset(token)


def observed_parent_reports(root, target, proposed, contracts, contract_hashes, certs):
    """Reuse only actual successful parent checks from this live named report."""
    current = _static_scoped_l4_read_snapshot_r122.current
    semantics = _static_asset_semantics_v2
    window = current(root)
    if (not proposed or window is None or window.portfolio_stack is None
            or window.transaction_assets is None or _REPORT_PARENT_SINK.get() is not None):
        return {}
    try:
        keys = tuple(contracts)
        if (not keys or len(keys) > 256 or keys[-1] != target
                or set(contract_hashes) != set(keys)
                or not is_incremental_certificate(root, proposed)):
            return {}
        # The caller supplies its actual dependency-first named closure. Unknown,
        # cyclic, unrelated or incomplete graphs retain the ordinary full reader.
        previous = set()
        for key in keys:
            contract = contracts[key]
            dependencies = contract.get("dependency_asset_ids")
            if (contract.get("asset_id") != key or not isinstance(dependencies, list)
                    or not all(isinstance(dep, str) for dep in dependencies)
                    or not set(dependencies) <= previous
                    or canonical_hash(contract) != contract_hashes[key]):
                return {}
            previous.add(key)
        required = {target}
        for key in reversed(keys):
            if key not in required:
                return {}
            required.update(contracts[key]["dependency_asset_ids"])
        subjects = {key: (contract_hashes[key],
                          canonical_hash(proposed if key == target else certs.get(key)))
                    for key in keys}
        owner, artifacts = window.portfolio_stack, window.transaction_assets

        def verify_owner():
            need(current(root) is window and window.portfolio_stack is owner
                 and window.transaction_assets is artifacts and artifacts.exact_owner(),
                 "REPORT_OBSERVATION_OWNER_CHANGED")
            need(tuple(contracts) == keys and set(contract_hashes) == set(keys)
                 and all(subjects[key] == (
                     canonical_hash(contracts[key]),
                     canonical_hash(proposed if key == target else certs.get(key)))
                     and contract_hashes[key] == subjects[key][0] for key in keys),
                 "REPORT_OBSERVATION_GRAPH_CHANGED")

        frozen, seen = {}, {}
        retained_bytes, failure = 0, None

        def observe(observed_root, actual, contract, certificate, acceptance, verdict):
            nonlocal retained_bytes, failure
            key = contract["asset_id"]
            if key == target or key not in subjects:
                return
            try:
                verify_owner()
                need(observed_root == root and actual["contract"] == contract
                     and acceptance.get("schema") == CERTIFICATE_SCHEMA
                     and verdict.get("status") == semantics.VALID
                     and subjects[key] == (canonical_hash(contract), canonical_hash(certificate)),
                     "REPORT_OBSERVED_PARENT_AUTHORITY_CHANGED")
                # Detached bytes cannot be changed through the recursive result's
                # dictionaries. A duplicate must reproduce the same actual observation.
                raw = json.dumps([actual["snapshot"], verdict, canonical_hash(acceptance)],
                                 ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
                digest = hashlib.sha256(raw).digest()
                need(seen.setdefault(key, digest) == digest, "REPORT_OBSERVED_PARENT_CHANGED:" + key)
                if (key not in frozen and len(raw) <= 1 << 20
                        and retained_bytes + len(raw) <= _MAX_OBSERVED_PARENT_BYTES):
                    frozen[key] = raw
                    retained_bytes += len(raw)
            except Exception as exc:
                # The certificate reader converts failures into invalid verdicts.
                # Retain the first failure even if a recursive caller handles it.
                frozen.clear()
                failure = failure or str(exc)[:1024]
                raise

        verify_owner()
        token = _REPORT_PARENT_SINK.set(observe)
        try:
            head = checked_report_certificate(root, contracts[target], proposed)
        finally:
            _REPORT_PARENT_SINK.reset(token)
        verify_owner()
        need(failure is None, "REPORT_OBSERVATION_FAILED:" + str(failure))
        rows = {target: head}
        if head[2]["status"] == semantics.VALID:
            for key, raw in frozen.items():
                verify_owner()
                snapshot, verdict, acceptance_hash = json.loads(raw)
                # Preserve the report reader's independent protected-envelope rules.
                protected = protected_json(root, certs[key]["acceptance"])
                need(canonical_hash(protected) == acceptance_hash and
                     protected["environment_evidence"] == verdict["environment_evidence"],
                     "REPORT_OBSERVED_PROTECTED_ENVELOPE_CHANGED:" + key)
                rows[key] = contracts[key], snapshot, verdict
        verify_owner()
        return rows
    except Exception:
        # Observation is only an optimization. The caller's unchanged complete
        # readers decide qualification when any local observation is unusable.
        return {}


def _certificate_evaluation(root, contract, snapshot, row, context, *, for_report):
    current = None
    if for_report:
        # Preserve the report's original protected-envelope path rules and errors.
        protected = protected_json(root, row["acceptance"])
        current = load_asset_context(root, contract, protected["environment_evidence"])
        snapshot = current["snapshot"]
    s = _static_asset_semantics_v2
    result = {"status":"NOT_REVALIDATED_V2","profile":s.PROFILE,
        "accepted_scope":contract.get("accepted_scope"),"reasons":[],
        "review_assurance":"DIFFERENT_AUTHOR_DISCLOSED","host_enforced_access":"NOT_ASSERTED",
        "assurance_limit":s._TRUST}
    if row is None:
        return current, dict(result,reasons=["CURRENT_INCREMENTAL_CERTIFICATE_MISSING"])
    try:
        s.validate_profile_contract(contract)
        s.object_value(row,"ACCEPTANCE_ENVELOPE",{"schema","profile","asset_id","acceptance"})
        s.need(row["schema"] == s.ACCEPTANCE_SCHEMA and row["profile"] == s.PROFILE
               and row["asset_id"] == contract["asset_id"], "PROFILE_MISMATCH:ACCEPTANCE")
        acceptance = s.bound_json(root,row["acceptance"])
        s.object_value(acceptance,"INCREMENTAL_ACCEPTANCE_FIELDS",{
            "schema","profile","asset_id","contract_sha256","snapshot_sha256","statement_track",
            "accepted_scope","source_bindings","environment_evidence","semantic_dossier",
            "dependency_evidence","main_review","main_event_id"})
        s.need(acceptance["schema"] == CERTIFICATE_SCHEMA,"INCREMENTAL_ACCEPTANCE_SCHEMA")
        s._same_scope(acceptance,contract,snapshot)
        if for_report:
            need(acceptance == protected, "ACCEPTANCE_CONTEXT_CHANGED")
            actual = current
        else:
            actual = load_asset_context(root,contract,acceptance["environment_evidence"])
        need(actual["snapshot"] == snapshot, "ACCEPTANCE_CURRENT_SNAPSHOT")
        if context is not None:
            need(context["snapshot"] == actual["snapshot"]
                 and context["environment"] == actual["environment"], "ACCEPTANCE_CONTEXT_CHANGED")
        environment = actual["environment"]
        s.need(not snapshot["lexical_risks"],"SOURCE_OR_L2_STALE:LEXICAL_TRUST_FLAGS")
        expected = {p:snapshot["files"][p] for p in contract["source_files"]}
        s.need(acceptance["source_bindings"] == expected,"SOURCE_OR_L2_STALE:SOURCES")
        for p,digest in expected.items():
            s.bound_bytes(root,{"path":p,"sha256":digest})
        required = set(contract["declarations"]) | set(contract["critical_declarations"])
        s.need(required <= set(environment["declarations"]),"SOURCE_OR_L2_STALE:DECLARATIONS")
        s.need(all(set(environment["axioms_by_declaration"][n]) <= s.STANDARD_AXIOMS for n in required),
               "NONSTANDARD_AXIOM")
        dossier = s._semantic_dossier(root,acceptance["semantic_dossier"])
        s.object_value(dossier,"DOSSIER_FIELDS",{"schema","profile","asset_id","contract_sha256",
            "snapshot_sha256","statement_track","accepted_scope","identities","review",
            "source_reconstruction","formal_interpretation","critical_definitions",
            "mathematical_adjudication","consumers","new_findings","challenges"})
        s.need(dossier["schema"] == s.BOUNDED_DOSSIER_SCHEMA,"SEMANTIC_DOSSIER_SCHEMA")
        s._same_scope(dossier,contract,snapshot)
        source = s.object_value(dossier["source_reconstruction"],"SOURCE_RECONSTRUCTION",
                                {"citations","quantifiers","hypotheses","conclusion","definitions"})
        s.validate_source_reconstruction(root,source,contract,snapshot)
        s.need({r["path"] for r in source["citations"]} == set(contract["source_files"]),
               "SEMANTIC_DEBT:SOURCE_COVERAGE")
        s._bounded_formal(dossier,contract,environment)
        s._challenges(root,dossier,contract,snapshot)
        read_context = s._read_ledger(root,dossier,contract,acceptance)
        if "certification_subject" in contract:
            paths = s._bounded_consumers(root,dossier,contract,environment,
                helper_authority=actual.get("helper_authority"), snapshot=snapshot)
        else:
            paths = s._bounded_consumers(root,dossier,contract,environment)
        s._dependencies(root,acceptance["dependency_evidence"],acceptance,contract,snapshot)
        main = s.bound_json(root,acceptance["main_review"])
        if actual.get("registered_historical_review") is True:
            s._official_review(root,acceptance,dossier,main,contract,snapshot,read_context,archived_acceptance=True)
        else:
            s._official_review(root,acceptance,dossier,main,contract,snapshot,read_context)
        verdict = dict(result,status=s.VALID,reasons=[],contract_sha256=canonical_hash(contract),
            snapshot_sha256=snapshot["snapshot_sha256"],
            scope_sha256=canonical_hash(contract["accepted_scope"]),
            environment_evidence=acceptance["environment_evidence"],
            semantic_dossier=acceptance["semantic_dossier"],main_event_id=acceptance["main_event_id"],
            actual_consumer_dependencies=paths, complete_required_ancestor_acceptance=True,
            required_ancestor_closure=environment["dependency_tree"],
            mathematical_inputs_sha256=environment["lineage"]["mathematical_inputs_sha256"],
            acceptance_schema=CERTIFICATE_SCHEMA, shared_host=True, blindness="DISCLOSED_NONBLIND",
            consumer_use_assurance="VALIDATED_BODY_DEPENDENCIES_PLUS_DISTINCT_AUTHOR_AND_MAIN_MATHEMATICAL_JUDGMENT")
        observe = _REPORT_PARENT_SINK.get()
        # Registered report-mode parents also finish this complete validation.
        # The live sink excludes its root and binds only named actual parents.
        if observe is not None and context is None:
            observe(root, actual, contract, row, acceptance, verdict)
        return current, verdict
    except (BasisError,OSError,ValueError,KeyError,TypeError,UnicodeError,ImportError) as exc:
        return current, dict(result,status="INVALID_OR_STALE_V2",reasons=[str(exc)])


@contextmanager
def extension_asset_scope(asset):
    stack = _EXTENSION_ACTIVE.get()
    extension_graph_evidence.need(asset not in stack and len(stack) < 3, "CYCLIC_OR_OVERDEEP_PARENT")
    token = _EXTENSION_ACTIVE.set(stack + (asset,))
    try:
        yield
    finally:
        _EXTENSION_ACTIVE.reset(token)


def registered_extension_parent(root, contracts, registered, requirements, asset, cumulative):
    extension_graph_evidence.need(asset in requirements and asset in contracts and asset in registered and asset not in _EXTENSION_ACTIVE.get(),
         "WRONG_OR_UNREGISTERED_PARENT:" + asset)
    contract, cert, expected = contracts[asset], registered[asset], requirements[asset]
    extension_graph_evidence.need(expected == {"asset_id": asset, "profile": extension_graph_evidence.semantics.PROFILE, "contract_sha256": extension_graph_evidence.canonical_hash(contract),
                      "accepted_scope": contract["accepted_scope"]}, "PARENT_CONTRACT_SCOPE:" + asset)
    acceptance = extension_graph_evidence.lineage_reads.protected_json(root, cert["acceptance"])
    value = (extension_graph_evidence.prior.read_project_evidence(root, acceptance["environment_evidence"]) if cumulative else
             extension_graph_evidence.lineage_reads.protected_json(root, acceptance["environment_evidence"]))
    extension_graph_evidence.need(acceptance["asset_id"] == value["asset_id"] == asset and acceptance["schema"] == extension_graph_evidence.lineage_reads.CERTIFICATE_SCHEMA
         and value["contract_sha256"] == acceptance["contract_sha256"] == expected["contract_sha256"]
         and value["snapshot"]["snapshot_sha256"] == acceptance["snapshot_sha256"]
         and value["environment"]["snapshot_sha256"] == acceptance["snapshot_sha256"], "PARENT_SNAPSHOT:" + asset)
    tree = value["environment"]["dependency_tree"]
    extension_graph_evidence.need(tree["complete_required_ancestor_acceptance"] is True and tree["whole_environment_qualified"] is False,
         "PARENT_ANCESTORS:" + asset)
    if cumulative:
        extension_graph_evidence.need(extension_graph_evidence.prior.selected(value["specification"]) and tree["fresh_kernel_replay"] is False,
             "REGISTERED_FIRST_GENERATION_CUMULATIVE_PARENT_REQUIRED")
    else:
        extension_graph_evidence.need(tree["fresh_kernel_replay"] is True, "ORIGINAL_EMPTY_KERNEL_ARCHIVE_REQUIRED")
    # Both generations must pass the public current-certificate reader. It
    # independently reconstructs the environment and authenticates the original
    # semantic dossier, reviewer ledger and Main approval from the registered row.
    approval = validate_certificate(root, contract, value["snapshot"], cert)
    extension_graph_evidence.need(approval.get("status") == extension_graph_evidence.semantics.VALID and approval.get("required_ancestor_closure") == tree
         and approval["snapshot_sha256"] == acceptance["snapshot_sha256"]
         and approval["environment_evidence"] == acceptance["environment_evidence"]
         and approval["main_event_id"] == acceptance["main_event_id"], "PARENT_CURRENT_ACCEPTANCE:" + asset + ":" + str(approval.get("reasons")))
    return {"acceptance": cert["acceptance"], "environment": acceptance["environment_evidence"],
            "main_event_id": acceptance["main_event_id"], "contract_sha256": expected["contract_sha256"],
            "snapshot_sha256": acceptance["snapshot_sha256"]}, value


def build_extension_context(root, contract, spec):
    root = extension_graph_evidence.Path(root).resolve()
    extension_graph_evidence.lineage_reads.io.exact_keys(spec, {"schema", "base_asset", "producer_descriptor_sha256", "inspection", "values"},
                          "EXTENSION_SPECIFICATION_FIELDS")
    extension_graph_evidence.need(extension_graph_evidence.selected(spec) and extension_graph_evidence.producer.selected(contract), "EXTENSION_CONTRACT_REQUIRED")
    extension_graph_evidence.semantics.validate_profile_contract(contract)
    with extension_asset_scope(contract["asset_id"]):
        scoped_read = _static_verified_read_window_context
        window = scoped_read.current(root)
        official = (window.contract_rows(contract) if window is not None
                    else extension_graph_evidence.read_json(root, "docs/registry/base_contracts.json")["assets"])
        contracts = {r["asset_id"]: r for r in official}
        extension_graph_evidence.need(len(contracts) == len(official) and contracts.get(contract["asset_id"]) == contract, "REGISTERED_PROSPECTIVE_CONTRACT")
        registered = extension_graph_evidence.read_rows(root, "docs/registry/base_certificates.jsonl", "asset_id")
        requirements = {r["asset_id"]: r for r in contract["dependency_requirements"]}
        extension_graph_evidence.need(set(requirements) == set(contract["dependency_asset_ids"]) and len(requirements) == len(contract["dependency_requirements"])
             and 1 < len(requirements) <= 8 and spec["base_asset"] in requirements, "EXACT_PARENT_SET")
        parent, base = registered_extension_parent(root, contracts, registered, requirements, spec["base_asset"], True)
        parents, old_values = {spec["base_asset"]: parent}, {}
        for asset in sorted(set(requirements) - {spec["base_asset"]}):
            parents[asset], old_values[asset] = registered_extension_parent(root, contracts, registered, requirements, asset, False)
        local, history, sources, declarations, modules, required, obs, applicability, graph, partition, pairs = extension_graph_evidence.current_graph(
            root, contract, spec, parents, base, old_values)
    files = {r["path"]: r["sha256"] for r in [*sources.values(), *local["root_inputs"]]}
    for name in contract["source_files"]:
        files[name] = extension_graph_evidence.lineage_reads.stream_ref(root, root / name)["sha256"]
    legacy = contract.get("legacy_object_id")
    registry = {"object": extension_graph_evidence.read_rows(root, "docs/registry/objects.jsonl", "object_id").get(legacy, {}),
                "gate": extension_graph_evidence.read_rows(root, "docs/registry/object_gates.jsonl", "object_id").get(legacy, {})}
    graph_sha = extension_graph_evidence.canonical_hash(graph)
    math_sha = extension_graph_evidence.canonical_hash({"graph_sha256": graph_sha, "artifacts": local["artifacts"],
            "inputs": local["root_inputs"], "sources": sources, "producers": local["current_producers"],
            "inspector_template": spec["inspection"]["template"], "renderer": spec["inspection"]["renderer"],
            "parent_mathematical_inputs": base["snapshot"]["mathematical_inputs_sha256"],
            "dependency_heads": {n: [x["head"], x["lock"]] for n, x in applicability["packages"].items()},
            "declaration_bindings": {n: declarations[n]["declaration_binding_sha256"] for n in required}})
    subject = {"schema": extension_graph_evidence.SNAP_SCHEMA, "asset_id": contract["asset_id"], "contract_sha256": extension_graph_evidence.canonical_hash(contract),
               "files": dict(sorted(files.items())), "registry_rows_sha256": extension_graph_evidence.canonical_hash(registry), "mathematical_inputs_sha256": math_sha}
    snapshot = dict(subject, snapshot_sha256=extension_graph_evidence.canonical_hash(subject), local_module_closure=local["scope"], lexical_risks=[],
                    external_integrity={"status": "CUMULATIVE_REQUIRED_ANCESTORS_CHECKED", "whole_environment_qualified": False})
    defining_modules = sorted({m for _, m in pairs})
    tree = {"schema": "BASIS_REGISTERED_PARENT_REQUIRED_CLOSURE_V1", "requested_roots": spec["inspection"]["exports"],
            "paid_local_declarations": required, "required_declaration_count": partition["total"],
            "required_declarations_sha256": graph_sha, "required_modules": defining_modules,
            "historical_empty_kernel_ancestors": partition["prior_empty"] + partition["additional_historical_empty"],
            "loaded_kernel_checked_delta": partition["prior_loaded"] + partition["new_loaded"], "assurance_partition": partition,
            "fresh_kernel_replay": False, "complete_required_ancestor_acceptance": True, "whole_environment_qualified": False,
            "loaded_kernel_trust_level": graph["checked_original_values"]["trust_level"],
            "unpaid_observed_declarations_outside_root_closure": sorted(set(declarations) - set(required)),
            "unpaid_imported_modules_outside_root_closure": sorted({edge["module"] for row in modules.values()
                for edge in row["imports"]} - set(defining_modules))}
    inspection = dict(graph["new_observation"], original_wait=obs["terminal"]["original_wait"],
                      resource_observation=obs["terminal"]["resource_observation"], assurance="LOADED_TWO_MODULE_STRUCTURAL_OBSERVATION")
    environment = {"schema": extension_graph_evidence.ENV_SCHEMA, "asset_id": contract["asset_id"], "contract_sha256": subject["contract_sha256"],
            "snapshot_sha256": snapshot["snapshot_sha256"], "declarations": declarations, "modules": modules,
            "axioms_by_declaration": {n: r["axioms"] for n, r in declarations.items()}, "dependency_tree": tree,
            "generation_inputs": {"schema": "CURRENT_LOCAL_SOURCE_VECTOR_V1", "current_local_sources": sources},
            "current_local_sources": sources, "inspection": inspection, "lineage": {
                "historical_producer": history["historical"], "producer_event": history["event"],
                "historical_producer_anchor": contract["artifact_generation"]["historical_anchor"],
                "current_local_producers": local["current_producers"], "historical_local_scope": local["historical_local_scope"],
                "local_artifact_reuse": local["artifact_reuse"], "dependency_applicability": applicability,
                "graph_subject": graph, "mathematical_inputs_sha256": math_sha},
            "assurance_limit": "Scoped historical empty-kernel and successive loaded-kernel values on the authenticated current inputs. Independent semantic review remains separate."}
    evidence = {"schema": extension_graph_evidence.prior.EVIDENCE_SCHEMA, "asset_id": contract["asset_id"], "contract_sha256": subject["contract_sha256"],
                "specification": spec, "snapshot": snapshot, "environment": environment}
    return {"contract": contract, "snapshot": snapshot, "environment": environment, "evidence_value": evidence,
            "current_engineering_observations": {"current_module_producers": local["engineering"]}}


def load_extension_context(root, contract, ref):
    extension_graph_evidence.need(isinstance(ref, dict) and isinstance(ref.get("path"), str)
         and ref["path"].startswith(extension_graph_evidence.PROTECTED_PREFIX), "PROTECTED_EXTENSION_REFERENCE")
    value = extension_graph_evidence.prior.read_project_evidence(root, ref)
    extension_graph_evidence.lineage_reads.io.exact_keys(value, {"schema","asset_id","contract_sha256","specification","snapshot","environment"},
                          "REGISTERED_PARENT_ENVELOPE_FIELDS")
    extension_graph_evidence.need(extension_graph_evidence.prior.project_evidence_reference(ref) and value["schema"] == extension_graph_evidence.prior.EVIDENCE_SCHEMA
         and value["asset_id"] == contract["asset_id"] and value["contract_sha256"] == extension_graph_evidence.canonical_hash(contract)
         and extension_graph_evidence.selected(value["specification"]), "WRONG_REGISTERED_PARENT_ENVELOPE")
    current = build_extension_context(root, contract, value["specification"])
    extension_graph_evidence.need(value == current["evidence_value"], "REGISTERED_PARENT_CONTEXT_CHANGED")
    return dict(current, evidence_ref=ref)


def signed_frontier_archives(root, parents, envelopes, *, typed_reader=None):
    """Locate original replay stdout by the build in each protected signed dependency dossier."""
    graphs, bindings = {}, {}
    for asset, envelope in envelopes.items():
        env = envelope["environment"]
        tree = env["dependency_tree"]
        subject = env["lineage"]
        acceptance = original_frontier_evidence.lineage_reads.protected_json(root, parents[asset]["acceptance"])
        dependency = original_frontier_evidence.lineage_reads.protected_json(root, acceptance["dependency_evidence"])
        original_frontier_evidence.need(dependency["asset_id"] == asset and dependency["environment_evidence"] == parents[asset]["environment"]
             and dependency["snapshot_sha256"] == parents[asset]["snapshot_sha256"], "SIGNED_DEPENDENCY_IDENTITY")
        replay = original_frontier_evidence.lineage_reads.protected_json(root, subject["kernel_result"])
        build = replay["build_id"]
        original_frontier_evidence.need(build == subject["kernel_build"]["build_id"] and replay["after"] == subject["kernel_input_observation"],
             "HISTORICAL_KERNEL_PRODUCER")
        refs = [r for r in dependency["raw_evidence"] if r["path"] == ".coord/build_exit/" + build + ".stdout"]
        original_frontier_evidence.need(len(refs) == 1, "SIGNED_RAW_REPLAY:" + asset)
        binding = {"original_kernel_stdout": refs[0], "build_id": build, "kernel_result": subject["kernel_result"],
                   "before": replay["before"], "after": replay["after"], "dependency_evidence": acceptance["dependency_evidence"],
                   "registered_graph_sha256": tree["required_declarations_sha256"]}
        scoped_read = _static_verified_read_window_context
        window = scoped_read.current(root)
        if window is not None:
            shear = _static_prime_shear_evidence
            selection = _static_binary_selection_evidence
        if window is not None and (typed_reader is None or typed_reader is shear.typed_archive
                                   or typed_reader is selection.typed_archive):
            nodes, index = window.decoded_archive(asset, binding, typed_reader or original_frontier_evidence.archive.archive_graph,
                                                  typed=typed_reader is not None)
        else:
            nodes, index = (typed_reader(root, asset, binding) if typed_reader is not None
                            else original_frontier_evidence.archive.archive_graph(root, binding))
        roots = [(n, env["declarations"][n]["declaring_module"]) for n in tree["requested_roots"]]
        original_frontier_evidence.need(all(n in index for n in roots) and original_frontier_evidence.archive.closure(nodes, [index[n] for n in roots]) == set(index)
             and len(index) == tree["required_declaration_count"], "ORIGINAL_UNREACHABLE_ARCHIVE_ROWS:" + asset)
        graphs[asset], bindings[asset] = (nodes, index), binding
    return graphs, bindings


def build_original_frontier_context(root, contract, spec):
    root = original_frontier_evidence.Path(root).resolve()
    selection = None
    if contract["asset_id"] == "R12-P02-R0-NONCYCLIC-ORIGINAL-SELECTION":
        selection = _static_binary_selection_evidence
        selection.exact_scope(contract, spec)
    shear = None
    if contract["asset_id"] == "R12-P02-PRIME-CHARACTER-SHEAR-AND-TRACKED-BINARY":
        shear = _static_prime_shear_evidence
        shear.exact_scope(contract, spec)
    section9 = contract["asset_id"] == "R12-P02-SELF-UPPER-RESTRICTION"
    if section9:
        section = _static_asset_section9_native_r12
        historical = _static_asset_section9_history_r12
        owners = _static_asset_section9_owners_r12
        expected_schema, field = section.SPEC_SCHEMA, "original_ordinary_and_structural_stages"
    else:
        expected_schema, field = original_frontier_evidence.SPEC_SCHEMA, "values"
    original_frontier_evidence.lineage_reads.io.exact_keys(spec, {"schema", "producer_descriptor_sha256", "inspection", field}, "ORIGINAL_FRONTIER_SPECIFICATION")
    original_frontier_evidence.need(spec["schema"] == expected_schema and original_frontier_evidence.producer.selected(contract), "ORIGINAL_FRONTIER_CONTRACT")
    original_frontier_evidence.semantics.validate_profile_contract(contract)
    asset_id = contract["asset_id"]
    original_frontier_evidence.need(section9 or selection is not None or shear is not None or asset_id in original_frontier_evidence.PROGRAMS, "UNREVIEWED_ASSET_PROFILE")
    program = original_frontier_evidence.PROGRAMS.get(asset_id)
    with extension_asset_scope(asset_id):
        registered = original_frontier_evidence.read_rows(root, "docs/registry/base_certificates.jsonl", "asset_id")
        scoped_read = _static_verified_read_window_context
        window = scoped_read.current(root)
        official = (window.contract_rows(contract) if window is not None
                    else original_frontier_evidence.read_json(root, "docs/registry/base_contracts.json")["assets"])
        contracts = {r["asset_id"]: r for r in official}
        original_frontier_evidence.need(len(contracts) == len(official) and contracts.get(asset_id) == contract, "REGISTERED_PROSPECTIVE_CONTRACT")
        requirements = {r["asset_id"]: r for r in contract["dependency_requirements"]}
        original_frontier_evidence.need(0 < len(requirements) <= 8 and set(requirements) == set(contract["dependency_asset_ids"])
             and len(requirements) == len(contract["dependency_requirements"]), "PARENT_SET")
        descriptor = original_frontier_evidence.producer.descriptor(contract)
        original_frontier_evidence.need(original_frontier_evidence.canonical_hash(descriptor) == spec["producer_descriptor_sha256"], "WRONG_PRODUCER_DESCRIPTOR")
        history = original_frontier_evidence.lineage_reads.historical_producer(root, original_frontier_evidence.lineage_reads.protected_json(root, descriptor["historical_anchor"]))
        local = original_frontier_evidence.producer.current_local(root, contract, history)
        settings = spec["inspection"]
        original_frontier_evidence.need(settings["limits"] == original_frontier_evidence.generation.bounded_policy(contract)["limits"] and len(settings["scope"]) == 2
             and set(settings["scope"]) == set(contract["modules"]), "INSPECTION_SCOPE_OR_LIMITS")
        if shear is None:
            observation = original_frontier_evidence.lineage_reads.actual_inspection(root, contract, settings, {"scope": settings["scope"]})
        else:
            observation = shear.inspect_originals(root, contract, spec)
        if not section9 and selection is None and shear is None:
            original, candidates = original_frontier_evidence.original_rows(root, observation, program)
            wire_value, receipt = original_frontier_evidence.actual_values(root, spec["values"], program)
            checked, direct = original_frontier_evidence.native_graph(wire_value, original, candidates, program)
            native_nodes = {(n, row["module"]) for n, row in checked.items()}
        parents, envelopes = {}, {}
        for asset in sorted(requirements):
            if shear is not None and asset == shear.R0:
                parents[asset], envelopes[asset] = registered_shear_parent(root, contracts, registered, requirements)
            elif selection is not None and asset == selection.SECTION2:
                parents[asset], envelopes[asset] = registered_section2_parent(root, contracts, registered, requirements)
            else:
                parents[asset], envelopes[asset] = registered_extension_parent(root, contracts, registered, requirements, asset, False)
        if shear is not None:
            history_envelopes = {a: envelopes[a] for a in shear.ARCHIVES}
            graphs, bindings = signed_frontier_archives(root, parents, history_envelopes, typed_reader=shear.typed_archive)
            checked, direct, receipt = shear.decode(root, observation)
            native_nodes = {(n,row["module"]) for n,row in checked.items()}
            paid, cutoffs, by_asset = shear.reconcile(direct, graphs, native_nodes)
        elif section9:
            graphs, bindings = historical.read_registered(root, parents, envelopes)
            checked, direct, actual_owners, receipt = section.current_graph(root, spec, observation, graphs)
            native_nodes = {(n, row["module"]) for n, row in checked.items()}
            paid, cutoffs, by_asset, section9_history = historical.reconcile(direct, graphs, native_nodes, actual_owners)
        elif selection is not None:
            history_envelopes = {a: envelopes[a] for a in selection.ARCHIVES}
            graphs, bindings = signed_frontier_archives(root, parents, history_envelopes, typed_reader=selection.typed_archive)
            checked, direct, receipt = selection.decode(root, observation, spec)
            paid, cutoffs, by_asset, native_nodes, inherited = selection.reconcile(checked, direct, graphs, envelopes[selection.SECTION2])
            receipt["signed_section2_frontier"] = inherited
        else:
            graphs, bindings = signed_frontier_archives(root, parents, envelopes)
            paid, cutoffs, by_asset = original_frontier_evidence.reconstruct_cutoffs(direct, graphs, native_nodes)
        if program is original_frontier_evidence.R0:
            original_frontier_evidence.need(set(parents) == {"R11-P02-CRITICAL-FAMILY"}, "WRONG_CENTER_SIGNED_ARCHIVE")
            # All fresh Mathlib values must use modules whose source and mapped artifacts
            # are independently rebound by live_inputs from this one signed replay.
            external_modules = {m for _, m in native_nodes} - set(settings["scope"])
            original_frontier_evidence.need(external_modules <= {m for _, m in paid}, "UNCHECKED_FRESH_ORIGIN_INPUTS")
        files, applicability = original_frontier_evidence.live_inputs(root, envelopes, bindings, by_asset)
        if shear is not None:
            sources, modules, declarations, outside, receipt["scoped_local_observations"] = shear.local_rows(
                root, contract, local, observation, checked, envelopes[shear.R0])
            receipt["new_defining_module_inputs"] = shear.current_external(root, local, checked, files, applicability)
        elif section9:
            sources, modules, declarations, outside, local_evidence = section.section9_local(
                root, contract, spec, envelopes, local, observation, checked, paid)
            section9_history["physically_matching_imported_theorem_values"] = owners.physical_owners(root, files)
            receipt["scoped_local_observations"] = local_evidence
            receipt["original_import_histories"] = section9_history
            receipt["new_defining_module_inputs"] = section.current_external(root, local, checked, files, applicability)
        elif selection is not None:
            sources, modules, declarations, outside, receipt["scoped_local_observations"] = selection.local_rows(
                root, contract, spec, envelopes, local, observation, checked, paid, native_nodes)
        else:
            sources, modules, declarations, outside = original_frontier_evidence.local_rows(root, contract, spec, envelopes, local, observation, paid, native_nodes)

    return _assemble_original_frontier_context(
        root, contract, spec, descriptor, history, local, settings, observation,
        parents, envelopes, checked, native_nodes, paid, bindings, cutoffs, files,
        applicability, sources, modules, declarations, outside, receipt,
        section9=section9, selection=selection, shear=shear,
        inherited=inherited if selection is not None else None)


def load_original_frontier_context(root, contract, ref):
    original_frontier_evidence.need(isinstance(ref, dict) and isinstance(ref.get("path"), str) and ref["path"].startswith(original_frontier_evidence.PROTECTED_PREFIX),
         "PROTECTED_ORIGINAL_FRONTIER_REFERENCE")
    value = original_frontier_evidence.protected.read_project_evidence(root, ref)
    original_frontier_evidence.lineage_reads.io.exact_keys(value, {"schema", "asset_id", "contract_sha256", "specification", "snapshot", "environment"},
                          "ORIGINAL_FRONTIER_ENVELOPE")
    original_frontier_evidence.need(value["asset_id"] == contract["asset_id"] and value["contract_sha256"] == original_frontier_evidence.canonical_hash(contract)
         and value["specification"]["schema"] == ("SECTION9_ORIGINAL_RESTRICTION_FRONTIER_SPECIFICATION_V1"
             if contract["asset_id"] == "R12-P02-SELF-UPPER-RESTRICTION" else original_frontier_evidence.SPEC_SCHEMA), "ORIGINAL_FRONTIER_SUBJECT")
    result = build_original_frontier_context(root, contract, value["specification"])
    original_frontier_evidence.need(result["evidence_value"] == value, "REGISTERED_ORIGINAL_FRONTIER_CONTEXT_CHANGED")
    return dict(result, evidence_ref=ref)


def registered_shear_parent(root,contracts,registered,requirements):
    c=contracts[prime_shear_evidence.R0];cert=registered[prime_shear_evidence.R0];expected=requirements[prime_shear_evidence.R0]
    prime_shear_evidence.need(prime_shear_evidence.R0 not in _EXTENSION_ACTIVE.get() and expected=={"asset_id":prime_shear_evidence.R0,"profile":prime_shear_evidence.front.semantics.PROFILE,
         "contract_sha256":prime_shear_evidence.canonical_hash(c),"accepted_scope":c["accepted_scope"]},"SHEAR_R0_REQUIREMENT")
    a=prime_shear_evidence.lineage_reads.protected_json(root,cert["acceptance"]);ref=a["environment_evidence"]
    e=prime_shear_evidence.front.protected.read_project_evidence(root,ref);s=e["snapshot"];tree=e["environment"]["dependency_tree"]
    prime_shear_evidence.need(a["asset_id"]==e["asset_id"]==prime_shear_evidence.R0 and e["environment"]["asset_id"]==prime_shear_evidence.R0
         and a["contract_sha256"]==e["contract_sha256"]==expected["contract_sha256"]
         and a["schema"]==prime_shear_evidence.lineage_reads.CERTIFICATE_SCHEMA and a["snapshot_sha256"]==s["snapshot_sha256"]==e["environment"]["snapshot_sha256"]
         and tree["fresh_kernel_replay"] is False and tree["complete_required_ancestor_acceptance"] is True
         and tree["whole_environment_qualified"] is False,"SHEAR_SIGNED_R0_SCOPE")
    valid=validate_certificate(root,c,s,cert)
    prime_shear_evidence.need(valid.get("status")==prime_shear_evidence.front.semantics.VALID and valid.get("required_ancestor_closure")==tree
         and valid.get("environment_evidence")==ref and valid.get("snapshot_sha256")==s["snapshot_sha256"]
         and valid.get("main_event_id")==a["main_event_id"],"SHEAR_CURRENT_R0_AUTHORITY")
    return {"acceptance":cert["acceptance"],"environment":ref,"main_event_id":a["main_event_id"],
            "contract_sha256":expected["contract_sha256"],"snapshot_sha256":s["snapshot_sha256"]},e


def registered_section2_parent(root, contracts, registered, requirements):
    """Read a signed loaded-value parent through its own public reader."""
    asset=binary_selection_evidence.SECTION2
    binary_selection_evidence.need(asset in contracts and asset in registered and asset not in _EXTENSION_ACTIVE.get(),"SECTION2_REGISTERED_PARENT")
    contract=contracts[asset]
    expected={"asset_id":asset,"profile":binary_selection_evidence.front.semantics.PROFILE,"contract_sha256":binary_selection_evidence.canonical_hash(contract),
              "accepted_scope":contract["accepted_scope"]}
    cert=registered[asset]
    acceptance=binary_selection_evidence.lineage_reads.protected_json(root,cert["acceptance"])
    frozen=binary_selection_evidence.front.protected.read_project_evidence(root,acceptance["environment_evidence"])
    tree=frozen["environment"]["dependency_tree"]
    snap=frozen["snapshot"]
    binary_selection_evidence.need(requirements[asset]==expected and acceptance["asset_id"]==frozen["asset_id"]==asset
         and acceptance["schema"]==binary_selection_evidence.lineage_reads.CERTIFICATE_SCHEMA and acceptance["contract_sha256"]==frozen["contract_sha256"]==expected["contract_sha256"]
         and snap["snapshot_sha256"]==acceptance["snapshot_sha256"]==frozen["environment"]["snapshot_sha256"]
         and tree["complete_required_ancestor_acceptance"] is True and tree["fresh_kernel_replay"] is False
         and tree["whole_environment_qualified"] is False,"SECTION2_QUALIFICATION")
    valid=validate_certificate(root,contract,snap,cert)
    binary_selection_evidence.need(valid.get("status")==binary_selection_evidence.front.semantics.VALID and valid.get("required_ancestor_closure")==tree
         and valid.get("snapshot_sha256")==snap["snapshot_sha256"] and valid.get("environment_evidence")==acceptance["environment_evidence"]
         and valid.get("main_event_id")==acceptance["main_event_id"],"SECTION2_ACTIVE_APPROVAL")
    return {"acceptance":cert["acceptance"],"environment":acceptance["environment_evidence"],"main_event_id":acceptance["main_event_id"],
            "contract_sha256":expected["contract_sha256"],"snapshot_sha256":snap["snapshot_sha256"]},frozen



def _assemble_original_frontier_context(
        root, contract, spec, descriptor, history, local, settings, observation, parents, envelopes, checked, native_nodes, paid, bindings, cutoffs, files, applicability, sources, modules, declarations, outside, receipt,
        *, section9, selection, shear, inherited=None):
    asset_id = contract["asset_id"]
    inputs = {ref["path"]: ref["sha256"] for ref in [*sources.values(), *local["root_inputs"]]}
    for path in contract["source_files"]:
        inputs[path] = original_frontier_evidence.lineage_reads.stream_ref(root, root / path)["sha256"]
    legacy = contract.get("legacy_object_id")
    registry = {"object": original_frontier_evidence.read_rows(root, "docs/registry/objects.jsonl", "object_id").get(legacy, {}),
                "gate": original_frontier_evidence.read_rows(root, "docs/registry/object_gates.jsonl", "object_id").get(legacy, {})}
    all_pairs = paid | native_nodes
    defining_modules = sorted({m for _, m in all_pairs})
    partition = {"historical_empty": len(paid), "loaded_original": len(checked), "total": len(all_pairs)}
    if section9:
        partition = {"historical_empty": len(paid), "loaded_original": len(checked)-5,
                     "kernel_generated_recursors": 5, "total": len(all_pairs)}
    if selection is not None:
        partition = {"historical_empty":len(paid), "previously_signed_loaded_original":len(inherited["signed_section2_values"]),
                     "current_ordinary_original":len(checked)-2, "current_generated_inductive_and_constructor":2, "total":len(all_pairs)}
    if shear is not None:
        partition = {"historical_empty":len(paid), "current_ordinary_original":95,
                     "current_generated_inductive_and_constructor":2, "total":len(all_pairs)}
    graph = {"parents": parents, "historical_archives": bindings, "cutoffs": cutoffs,
             "historical_checked_files": files, "historical_qualified_pairs_sha256": original_frontier_evidence.canonical_hash(original_frontier_evidence.archive.qualified_pair_rows(paid)),
             "original_values": checked, "native_validation": receipt, "assurance_partition": partition,
             "new_observation": {k: observation[k] for k in ("build_id", "source", "stdout", "event")}}
    graph_sha = original_frontier_evidence.canonical_hash(graph)
    math_sha = original_frontier_evidence.canonical_hash({"graph_sha256": graph_sha, "sources": sources, "artifacts": local["artifacts"],
             "producers": local["current_producers"], "root_inputs": local["root_inputs"],
             "inspector_template": settings["template"], "renderer": settings["renderer"],
             "parent_mathematical_inputs": {a: e["snapshot"]["mathematical_inputs_sha256"] for a, e in envelopes.items()},
             "dependency_heads": {n: [v["head"], v["lock"]] for n, v in applicability["packages"].items()},
             "declaration_bindings": {n: v["declaration_binding_sha256"] for n, v in declarations.items()}})
    subject = {"schema": original_frontier_evidence.SNAP_SCHEMA, "asset_id": asset_id, "contract_sha256": original_frontier_evidence.canonical_hash(contract),
               "files": dict(sorted(inputs.items())), "registry_rows_sha256": original_frontier_evidence.canonical_hash(registry), "mathematical_inputs_sha256": math_sha}
    snapshot = dict(subject, snapshot_sha256=original_frontier_evidence.canonical_hash(subject), local_module_closure=local["scope"], lexical_risks=[],
                    external_integrity={"status": "CUMULATIVE_REQUIRED_ANCESTORS_CHECKED", "whole_environment_qualified": False})
    tree = {"schema": "BASIS_ORIGINAL_FRONTIER_REQUIRED_CLOSURE_V1", "requested_roots": settings["exports"],
            "paid_local_declarations": sorted(declarations), "required_declaration_count": len(all_pairs),
            "required_declarations_sha256": graph_sha, "required_modules": defining_modules, "assurance_partition": partition,
            "historical_empty_kernel_ancestors": len(paid), "loaded_kernel_checked_delta": len(checked), "fresh_kernel_replay": False,
            "complete_required_ancestor_acceptance": True, "whole_environment_qualified": False, "loaded_kernel_trust_level": 1025,
            "unpaid_observed_declarations_outside_root_closure": outside,
            "unpaid_imported_modules_outside_root_closure": sorted({item["module"] for row in modules.values()
                for item in row["imports"]} - set(defining_modules))}
    if section9:
        tree["paid_local_declarations"] = sorted(n for n,m in all_pairs if m in local["modules"])
        tree["full_type_dag_declarations"] = sorted(declarations)
        tree["loaded_ordinary_values"] = len(checked)-5
        tree["loaded_generated_recursors"] = 5
    if selection is not None:
        tree["paid_local_declarations"] = sorted(n for n,m in all_pairs if m in local["modules"])
        tree["full_type_dag_declarations"] = sorted(declarations)
        tree["previously_signed_loaded_original"] = partition["previously_signed_loaded_original"]
        tree["additional_generated_recursor_in_required_count"] = False
    observed = dict(graph["new_observation"], original_wait=observation["terminal"]["original_wait"],
                    resource_observation=observation["terminal"]["resource_observation"], assurance="LOADED_TWO_MODULE_STRUCTURAL_OBSERVATION")
    if shear is not None:
        tree["full_type_dag_declarations"] = sorted(declarations)
        tree["loaded_ordinary_values"] = partition["current_ordinary_original"]
        observed["assurance"] = "FOUR_ORIGINAL_SINGLE_ROOT_OBSERVATIONS"
        observed["separate_original_streams"] = receipt["four_actual_observers"]
        tree["additional_generated_recursor_in_required_count"] = False
    environment = {"schema": original_frontier_evidence.ENV_SCHEMA, "asset_id": asset_id, "contract_sha256": subject["contract_sha256"],
                   "snapshot_sha256": snapshot["snapshot_sha256"], "declarations": declarations, "modules": modules,
                   "axioms_by_declaration": {n: r["axioms"] for n, r in declarations.items()}, "dependency_tree": tree,
                   "generation_inputs": {"schema": "CURRENT_LOCAL_SOURCE_VECTOR_V1", "current_local_sources": sources},
                   "current_local_sources": sources, "inspection": observed, "lineage": {
                       "historical_producer": history["historical"], "producer_event": history["event"],
                       "historical_producer_anchor": descriptor["historical_anchor"], "current_local_producers": local["current_producers"],
                       "historical_local_scope": local["historical_local_scope"], "local_artifact_reuse": local["artifact_reuse"],
                       "dependency_applicability": applicability, "graph_subject": graph, "mathematical_inputs_sha256": math_sha},
                   "assurance_limit": "Original loaded-kernel values on current authenticated inputs with independent signed historical empty-kernel cutoffs. Semantic review is separate."}
    evidence = {"schema": original_frontier_evidence.protected.EVIDENCE_SCHEMA, "asset_id": asset_id, "contract_sha256": subject["contract_sha256"],
                "snapshot": snapshot, "specification": spec, "environment": environment}
    return {"contract": contract, "snapshot": snapshot, "environment": environment, "evidence_value": evidence,
            "current_engineering_observations": {"current_module_producers": local["engineering"]}}


COMPACT_SEMANTIC_INSPECTION_SCHEMA = "CURRENT_BOUND_COMPACT_SEMANTIC_INSPECTION_V1"
