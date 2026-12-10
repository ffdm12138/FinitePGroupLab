"""R14 mathematical-review intake and committed-L4 task closeout.

This adapter issues no mathematical verdict. Intake freezes the exact protected
review object and current source pins, without paying or claiming L2. Finish
consumes a real committed ACCEPT_BASE_ASSET; only existing L4 pays full validity.
"""
from __future__ import annotations

import re
import certification_task_contract as contracts
import public_evidence_io as public
import review_run_identity as identity
import strict_evidence_io as strict
from asset_semantics_v2 import _semantic_dossier, validate_profile_contract
from basis_inventory import (canonical_hash, current_leaf_descriptor,
                             CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA)
from protected_math_records import protected_json
from db_meta import meta_get
from frontier_admission_io import _committed_admission
from task_admission_identity import (
    _commit_decision_key, canonical_admission_transaction_id, task_contract,
)

SCHEMA = "CURRENT_MATH_REVIEW_TASK_V1"
CLOSEOUT_SCHEMA = "CURRENT_MATH_REVIEW_CLOSEOUT_V1"
CONTRACTS = "docs/registry/base_contracts.json"
CERTIFICATES = "docs/registry/base_certificates.jsonl"


def _need(ok, reason):
    if not ok:
        raise ValueError("MATH_REVIEW:" + reason)


def _pair(reference):
    return {key: reference[key] for key in ("path", "sha256")}


def _registered_contract(root, binding):
    _need(contracts.math_review_contract_size_ok(binding.get("schema"), binding["contract"]["bytes"]),
          "CONTRACT_RECEIPT_SIZE")
    contract = strict._bound(root, binding["contract"])
    rows = public.read_json_strict(root, CONTRACTS)["assets"]
    matching = [row for row in rows if row.get("asset_id") == contract.get("asset_id")]
    _need(matching == [contract], "EXACT_REGISTERED_CONTRACT")
    _need(contract.get("assurance_profile") == "CURRENT_MATH_ASSET_V2",
          "CURRENT_MATH_PROFILE_REQUIRED")
    if binding["schema"] == contracts.MATH_REVIEW_SCHEMA_V2:
        descriptor = current_leaf_descriptor(contract)
        _need(descriptor["schema"] == CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA,
              "V2_REQUIRES_CURRENT_LOCAL_V3")
    return contract


def _frozen_context(root, binding, contract):
    """Inspect the frozen target, not requalify its mathematical closure."""
    validate_profile_contract(contract)
    descriptor = current_leaf_descriptor(contract)
    value = protected_json(root, binding["environment"])
    strict.exact_keys(value, {"schema", "asset_id", "contract_sha256",
                             "specification", "snapshot", "environment"}, "REVIEW_ENV_FIELDS")
    snapshot, environment = value["snapshot"], value["environment"]
    subject_keys = {"schema", "asset_id", "contract_sha256", "files",
                    "registry_rows_sha256", "mathematical_inputs_sha256"}
    strict.exact_keys(snapshot, subject_keys | {"snapshot_sha256", "local_module_closure",
                     "lexical_risks", "external_integrity"}, "REVIEW_SNAPSHOT_FIELDS")
    strict.exact_keys(environment, {"schema", "asset_id", "contract_sha256",
        "snapshot_sha256", "declarations", "axioms_by_declaration", "generation_inputs",
        "current_local_sources", "modules", "inspection", "lineage", "dependency_tree",
        "assurance_limit"}, "REVIEW_ENVIRONMENT_FIELDS")
    strict.exact_keys(value["specification"], {"producer_descriptor_sha256", "inspection",
                     "ancestor_kernel", "dependency_applicability"}, "REVIEW_SPEC_FIELDS")
    _need(value["schema"] == "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1"
          and snapshot["schema"] == "BASIS_CURRENT_LEAF_MATHEMATICAL_SNAPSHOT_V1"
          and environment["schema"] == "BASIS_CURRENT_LEAF_LINEAGE_ENVIRONMENT_V1"
          and all(item["asset_id"] == contract["asset_id"] and
                  item["contract_sha256"] == canonical_hash(contract)
                  for item in (value, snapshot, environment))
          and environment["snapshot_sha256"] == snapshot["snapshot_sha256"] ==
              binding["snapshot_sha256"] ==
              canonical_hash({key: snapshot[key] for key in subject_keys})
          and value["specification"]["producer_descriptor_sha256"] == canonical_hash(descriptor),
          "FROZEN_REVIEW_SCOPE")
    _need(type(snapshot["files"]) is dict and
          set(contract["source_files"]) <= set(snapshot["files"]),
          "FROZEN_REVIEW_SOURCE_SCOPE")
    return value


def validate_admission(root, card):
    """Freeze exact review inputs; no L2 credit or across-call validity cache."""
    if "math_review_inputs" not in card:
        return
    parsed = contracts.parse_task(card)
    _need(parsed["kind"] == "REVIEW", "REVIEW_ONLY")
    binding = parsed["input_binding"]
    contract = _registered_contract(root, binding)
    frozen = _frozen_context(root, binding, contract)
    pins = {item["path"]: item["sha256"] for item in card["source_bindings"]}
    for path, sha in frozen["snapshot"]["files"].items():
        _need(pins.get(path) == sha, "CURRENT_SNAPSHOT_SOURCE_PINS")
        public.bound_bytes(root, {"path": path, "sha256": sha})
    # Main creates the target with the existing current-lineage reader. Admission
    # does not trust its qualification flags: L4 independently reconstructs and
    # validates that same target when accepting the actual completed review.


def _review_card(root, row):
    card = identity.strict_json(row["jsonl_raw"] or "{}")
    if "math_review_inputs" not in card:
        return None
    _need(contracts.task_kind(row["task_id"]) == "REVIEW", "REVIEW_ONLY")
    parsed = contracts.parse_task(card)
    admission = _committed_admission(
        root, canonical_admission_transaction_id(row["task_id"]))
    operations = admission["operations"]
    _need(len(operations) == 1 and operations[0].get("op") == "CREATE_FOLLOWUP_TASK"
          and task_contract(operations[0]["record"]) == task_contract(card),
          "CURRENT_TASK_ADMISSION")
    return card, parsed


def _committed_acceptance(root, conn, txid, asset_id):
    _need(type(txid) is str and re.fullmatch(r"TX-[A-Za-z0-9._-]+", txid),
          "ACCEPTANCE_TRANSACTION_ID")
    transaction = _committed_admission(root, txid)
    _need(transaction.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1",
          "SQLITE_COMMIT_RECEIPT_REQUIRED")
    raw_decision = meta_get(conn, _commit_decision_key(txid), "")
    _need(bool(raw_decision), "OFFICIAL_SQLITE_COMMIT_DECISION")
    decision = identity.strict_json(raw_decision)
    receipt = public.read_json_strict(root, transaction["receipt"])
    _need(decision == receipt, "COMMIT_DECISION_RECEIPT_CHANGED")
    matches = [
        operation["record"] for operation in transaction["operations"]
        if operation.get("op") == "ACCEPT_BASE_ASSET"
        and operation.get("record", {}).get("asset_id") == asset_id
    ]
    _need(len(matches) == 1 and "ACCEPT_BASE_ASSET" in receipt["operations_applied"],
          "EXACT_ACCEPTANCE_OPERATION")
    certificate = matches[0]
    current = public.read_rows_strict(root, CERTIFICATES, "asset_id").get(asset_id)
    _need(current == certificate, "CURRENT_REGISTERED_ACCEPTANCE_ROW")
    return certificate, receipt


def _accepted_review(root, conn, row, binding, contract, certificate, receipt):
    acceptance = public.bound_json(root, certificate["acceptance"])
    frozen = _frozen_context(root, binding, contract)
    snapshot = frozen["snapshot"]
    scope = {
        "profile": "CURRENT_MATH_ASSET_V2", "asset_id": contract["asset_id"],
        "contract_sha256": canonical_hash(contract),
        "snapshot_sha256": binding["snapshot_sha256"],
        "statement_track": contract["statement_track"],
        "accepted_scope": contract["accepted_scope"],
    }
    _need(acceptance.get("schema") == "MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1"
          and all(acceptance.get(key) == value for key, value in scope.items())
          and frozen["contract_sha256"] == scope["contract_sha256"]
          and snapshot["snapshot_sha256"] == scope["snapshot_sha256"]
          and acceptance["environment_evidence"] == _pair(binding["environment"])
          and acceptance["source_bindings"] ==
              {path: snapshot["files"][path] for path in contract["source_files"]},
          "ACCEPTED_FROZEN_CONTEXT")
    dossier = _semantic_dossier(root, acceptance["semantic_dossier"])
    _need(dossier.get("schema") == "MATH_ASSET_BOUNDED_SEMANTIC_DOSSIER_V1"
          and all(dossier.get(key) == value for key, value in scope.items()),
          "ACCEPTED_DOSSIER_SCOPE")
    reviewer = dossier["identities"]["reviewer"]
    _need(reviewer["task_id"] == row["task_id"]
          and reviewer["run_id"] == row["owner_run_id"],
          "EXACT_CURRENT_REVIEW_RUN")
    main = public.bound_json(root, acceptance["main_review"])
    actor = identity.participant(conn, reviewer, main["main_actor_references"])
    _need(actor not in contract["author_actor_ids"], "DISTINCT_ACTUAL_AUTHOR")
    lower, upper = identity.review_window(conn, reviewer, current_actions=True)
    completed = identity.timestamp(dossier["review"]["completed_at"])
    accepted = identity.timestamp(receipt["applied_at"])
    _need(lower <= completed <= identity.timestamp(main["reviewed_at"]) <= accepted
          and (upper is None or accepted <= upper), "ACCEPTANCE_RUN_WINDOW")
    return {
        "schema": "CURRENT_MATH_REVIEW_COMMITTED_L4_V1",
        "asset_id": contract["asset_id"], "acceptance": certificate["acceptance"],
        "semantic_dossier": acceptance["semantic_dossier"],
        "contract_sha256": scope["contract_sha256"],
        "snapshot_sha256": scope["snapshot_sha256"],
        "reviewer_task_id": reviewer["task_id"], "reviewer_run_id": reviewer["run_id"],
        "acceptance_transaction_id": receipt["transaction_id"],
        "commit_record_sha256": receipt["record_sha256"],
    }


def validate_finish(root, conn, row):
    """Bind a completed review to actual committed L4; never reissue qualification.

    This records acceptance at that commit. It makes no assertion that mathematical
    source bytes remain current after the commit; future consumers use the normal
    current-asset validator. No source/artifact closure is reread here.
    """
    selected = _review_card(root, row)
    if selected is None:
        return None
    card, parsed = selected
    path = public.public_file(root, card["expected_artifact"])
    _need(0 < path.stat().st_size < 30000, "CLOSEOUT_RECEIPT_SIZE")
    closeout = public.read_json_strict(root, card["expected_artifact"])
    public.object_value(closeout, "MATH_REVIEW_CLOSEOUT_FIELDS",
                        {"schema", "task_id", "run_id", "acceptance_transaction_id"})
    _need(closeout["schema"] == CLOSEOUT_SCHEMA
          and closeout["task_id"] == row["task_id"]
          and closeout["run_id"] == row["owner_run_id"], "CLOSEOUT_RUN")
    binding = parsed["input_binding"]
    contract = _registered_contract(root, binding)
    certificate, receipt = _committed_acceptance(
        root, conn, closeout["acceptance_transaction_id"], contract["asset_id"])
    return _accepted_review(root, conn, row, binding, contract, certificate, receipt)
