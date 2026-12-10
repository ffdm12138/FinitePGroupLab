"""Pure identity contract shared by admission producers and committed-card readers.

This module derives existing names. It creates no transaction, alters no ledger,
and grants no task admission or scientific authority.
"""
from __future__ import annotations
import copy
import hashlib
import json

import re

_FRONTIER_ID = re.compile(r"TASK-FRONTIER-[0-9]{8}-(?P<suffix>[A-Z0-9]+(?:-[A-Z0-9]+)*)")
_R14_MAINTENANCE_ID = re.compile(
    r"TASK-FRONTIER-[0-9]{8}-R122-P02-R140-MAINTENANCE-[A-Z0-9]+(?:-[A-Z0-9]+)*")
TASK_LEDGER = "docs/dispatch/tasks.jsonl"


def canonical_admission_transaction_id(task_id: str) -> str:
    """Keep the established committed-reader identity, including date omission."""
    match = _FRONTIER_ID.fullmatch(task_id) if isinstance(task_id, str) else None
    if match is None:
        raise ValueError("ADMISSION_TASK_ID_NOT_CANONICAL")
    return "TX-" + match["suffix"] + "-01"


def maintenance_admission_identity(operations):
    """Identify the current single-card R14 contract; other operations are unchanged."""
    if not isinstance(operations, list):
        return None  # The outer transaction shape validator owns this error.
    subjects = []
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        kind = str(operation.get("op", operation.get("operation", ""))).strip().upper()
        card = operation.get("record")
        task_id = card.get("task_id") if isinstance(card, dict) else None
        if (kind == "CREATE_FOLLOWUP_TASK" and isinstance(task_id, str)
                and _R14_MAINTENANCE_ID.fullmatch(task_id)):
            subjects.append(task_id)
            if operation.get("op") != "CREATE_FOLLOWUP_TASK":
                raise ValueError("MAINTENANCE_ADMISSION_CANONICAL_OPERATION_REQUIRED")
    if not subjects:
        return None
    if len(subjects) != 1 or len(operations) != 1:
        raise ValueError("MAINTENANCE_ADMISSION_SINGLE_CREATE_REQUIRED")
    task_id, = subjects
    return task_id, canonical_admission_transaction_id(task_id)


def maintenance_admission_errors(record):
    """Refuse a draft that the existing committed-card consumer cannot accept."""
    try:
        identity = maintenance_admission_identity(record.get("operations"))
    except ValueError as exc:
        return [str(exc)]
    if identity is None:
        return []
    task_id, transaction_id = identity
    errors = []
    if record.get("transaction_id") != transaction_id:
        errors.append("MAINTENANCE_ADMISSION_TRANSACTION_ID_REQUIRED:" + transaction_id)
    if record.get("task_id") != task_id:
        errors.append("MAINTENANCE_ADMISSION_TASK_ID_MISMATCH")
    if record.get("expected_writes") != [TASK_LEDGER]:
        errors.append("MAINTENANCE_ADMISSION_EXACT_TASK_LEDGER_REQUIRED")
    return errors


def _commit_decision_key(txid: str) -> str:
    return "transaction_commit_receipt_v1:" + txid

def _applying_record_hash(record):
    subject = {k: v for k, v in record.items() if k not in {"record_sha256", "updated_at"}}
    encoded = json.dumps(subject, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


RUNTIME_FIELDS = frozenset({
    "state", "blocker", "owner_run_id", "owner_role", "claimed_at", "heartbeat",
    "heartbeat_at", "updated_at", "last_seen_at", "created_at",
})


def task_contract(raw):
    """Freeze every non-runtime field, including otherwise unknown extensions."""
    return {k: copy.deepcopy(v) for k, v in raw.items() if k not in RUNTIME_FIELDS}


def committed_admission_card(task_id, transaction, receipt):
    """Validate the original signed CREATE_FOLLOWUP payload, without authority or I/O."""
    try:
        txid = canonical_admission_transaction_id(task_id)
        receipt_path = "work/receipts/" + txid + ".receipt.json"
        operation, = transaction["operations"]
        card = operation["record"]
        if not (transaction["actor"] == "main"
                and transaction["state"] == receipt["state"] == "COMMITTED"
                and transaction["transaction_id"] == receipt["transaction_id"] == txid
                and transaction["task_id"] == receipt["task_id"] == card["task_id"] == task_id
                and transaction["receipt"] == receipt_path
                and operation["op"] == "CREATE_FOLLOWUP_TASK"
                and receipt["operations_applied"] == ["CREATE_FOLLOWUP_TASK"]
                and transaction["expected_writes"] == receipt["files_changed"] == [TASK_LEDGER]):
            return None
        post_apply = {"record_sha256", "updated_at", "applied_at", "ledger_hash_before",
                      "ledger_hash_after", "receipt", "projection_journal_result",
                      "projection_journal_completed"}
        signed = {key: value for key, value in transaction.items() if key not in post_apply}
        signed.update(state="APPLYING", files_changed=[], operations_applied=[])
        digest = hashlib.sha256(json.dumps(signed, ensure_ascii=False, sort_keys=True,
                                separators=(",", ":")).encode("utf-8")).hexdigest()
        if digest != transaction["record_sha256"] or digest != receipt["record_sha256"]:
            return None
        return card
    except (TypeError, ValueError, IndexError, KeyError, UnicodeError):
        return None
