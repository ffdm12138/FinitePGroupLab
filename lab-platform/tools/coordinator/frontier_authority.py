"""Explicit Main authority continuation; never revises a mathematical contract.

The only write is the canonical task marker. Existing transaction journaling owns
backup, commit, receipt and recovery. Main must sync the committed cards before
claiming them. Historical admissions and policy receipts remain immutable.
"""
from __future__ import annotations
from task_admission_identity import RUNTIME_FIELDS, task_contract
from stop_gate_state import stop_override

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import frontier_admission_io as fc
from core import EXECUTION_TRANSITION_STATE_META, age_seconds, parse_iso, parse_path_list, paths_conflict
from store import get_stale_seconds, meta_get
from policy import load_policy, policy_sha256
from maintenance_journal import _covers, _path, _read_journal, pending_policy_update

OP = "REBIND_FRONTIER_AUTHORITY"
SCHEMA = "FRONTIER_AUTHORITY_REBIND_V1"
AUTHORIZATION_SCHEMA = "FRONTIER_AUTHORITY_RECOVERY_AUTHORIZATION_V1"
SCOPE = "FRONTIER-20261106-R2"
FIELDS = frozenset({
    "schema", "task_id", "expected_state", "previous_authority", "authority",
    "predecessor", "previous_contract_sha256", "frozen_contract_sha256",
    "authority_evidence", "previous_policy", "policy_activation", "authorization",
    "reason",
})
OWNER_FIELDS = frozenset({
    "task_id", "run_id", "fencing_generation", "attempt_id",
    "task_contract_sha256", "admission_transaction_id", "owner_role", "worker_id", "lease_id",
})


def _require(ok, reason):
    if not ok:
        raise fc.FrontierError("AUTHORITY_REBIND:" + reason)




def frozen_contract(raw):
    result = task_contract(raw)
    marker = result.get("open_frontier")
    if isinstance(marker, dict):
        marker.pop("authority", None)
        marker.pop("admission_transaction_id", None)
    return result


def admission_reference(root, txid):
    tx = fc._committed_admission(root, txid)
    return {
        "transaction_id": txid, "record_sha256": tx["record_sha256"],
        "journal_sha256": tx["journal_sha256"],
        "receipt_sha256": fc._file_hash(root / tx["receipt"]),
    }


def policy_reference(root, txid):
    _, tx = _read_journal(root, txid)
    return {
        "transaction_id": txid, "binding_sha256": tx["binding_sha256"],
        "request_sha256": tx["request_file_sha256"],
        "after_sha256": tx["after_sha256"],
        "receipt_sha256": fc._file_hash(root / ("work/receipts/" + txid + ".receipt.json")),
    }


def _policy(root, ref, authority):
    _require(isinstance(ref, dict) and set(ref) == {
        "transaction_id", "binding_sha256", "request_sha256", "after_sha256",
        "receipt_sha256",
    }, "POLICY_REFERENCE")
    txid = ref["transaction_id"]
    _, tx = _read_journal(root, txid)
    _require(ref == policy_reference(root, txid), "POLICY_REFERENCE_CHANGED")
    receipt = json.loads(_path(root, "work/receipts/" + txid + ".receipt.json").read_text(encoding="utf-8"))
    _require(tx.get("state") == receipt.get("state") == "COMMITTED", "POLICY_NOT_COMMITTED")
    _require(not _path(root, "work/receipts/" + txid + ".rollback.receipt.json").exists(),
             "POLICY_ROLLED_BACK")
    _require(all(receipt.get(k) == value for k, value in {
        "transaction_id": txid, "binding_sha256": tx["binding_sha256"],
        "request_sha256": tx["request_file_sha256"], "after_sha256": tx["after_sha256"],
        "event_id": tx.get("event_id"),
    }.items()), "POLICY_RECEIPT_MISMATCH")
    _require(tx["request"].get("authority") == authority, "POLICY_AUTHORITY_MISMATCH")
    _require(tx["request"].get("updates") == {
        "NEW_THEOREM_EXPLORATION": True, "NEW_RESEARCH_FRONTIER_ADVANCE": True,
    }, "POLICY_RESEARCH_FLAGS")
    return tx


def _evidence(root, refs, before, after):
    _require(isinstance(refs, dict) and set(refs) == {"before", "after", "diff"},
             "AUTHORITY_EVIDENCE_REQUIRED")
    for key, ref in refs.items():
        _require(isinstance(ref, dict) and set(ref) == {"path", "sha256"}, "EVIDENCE_REFERENCE")
        rel = ref["path"]
        _require(isinstance(rel, str) and rel.startswith("work/") and
                 "\\" not in rel and ".." not in rel.split("/"), "EVIDENCE_PATH")
        path = _path(root, rel)
        _require(path.is_file() and path.stat().st_size <= 1024 * 1024, "EVIDENCE_FILE")
        _require(fc._file_hash(path) == ref["sha256"], "EVIDENCE_SHA_MISMATCH")
    _require(refs["before"]["sha256"] == before["sha256"] and
             refs["after"]["sha256"] == after["sha256"], "AUTHORITY_SNAPSHOT_MISMATCH")


def _authorization(root, tx, payload, seen):
    owner = payload["authorization"]
    _require(isinstance(owner, dict) and set(owner) == OWNER_FIELDS, "OWNER_BINDING")
    # Initial child leases have an attempt before generic transaction envelopes
    # gain a task_fencing row. The payload still seals the actual unique lease.
    initial_child = (owner["owner_role"] == "CHILD_WORKER" and owner["fencing_generation"] == 0 and
                     tx.get("attempt_id", "") == "" and bool(owner["attempt_id"]) and
                     bool(owner["worker_id"]) and bool(owner["lease_id"]))
    _require(tx.get("actor") == "main" and tx.get("task_id") == owner["task_id"] and
             tx.get("fencing_generation") == owner["fencing_generation"] and
             (tx.get("attempt_id", "") == owner["attempt_id"] or initial_child),
             "MAIN_ENVELOPE_BINDING")
    owner_raw = admitted_task(root, owner["admission_transaction_id"], owner["task_id"], seen)
    _require(str(owner_raw.get("task_class", "")).startswith("ARCHITECTURE"),
             "ARCHITECTURE_AUTHORIZATION_REQUIRED")
    _require(fc.digest(task_contract(owner_raw)) == owner["task_contract_sha256"],
             "OWNER_CONTRACT_CHANGED")
    grant = owner_raw.get("frontier_authority_recovery")
    required = {"schema", "scope_id", "tasks", "previous_authority", "authority",
                "authority_evidence", "previous_policy", "policy_activation_transaction_id"}
    _require(isinstance(grant, dict) and set(grant) == required and
             grant["schema"] == AUTHORIZATION_SCHEMA and grant["scope_id"] == SCOPE,
             "EXPLICIT_RECOVERY_AUTHORIZATION_REQUIRED")
    for key in ("previous_authority", "authority", "authority_evidence", "previous_policy"):
        _require(grant[key] == payload[key], "AUTHORIZATION_REFERENCE_MISMATCH:" + key)
    _require(grant["policy_activation_transaction_id"] == payload["policy_activation"]["transaction_id"],
             "AUTHORIZATION_POLICY_TRANSACTION_MISMATCH")
    operations = tx.get("operations", [])
    _require(isinstance(operations, list) and all(isinstance(op, dict) and
             op.get("op") == OP and isinstance(op.get("record"), dict) for op in operations),
             "EXACT_AUTHORIZED_BATCH_REQUIRED")
    ids = [op["record"].get("task_id") for op in operations]
    _require(len(ids) == len(set(ids)) and isinstance(grant["tasks"], dict) and
             set(ids) == set(grant["tasks"]), "EXACT_AUTHORIZED_BATCH_REQUIRED")
    _require(grant["tasks"].get(payload["task_id"]) == payload["frozen_contract_sha256"],
             "TASK_NOT_EXACTLY_AUTHORIZED")
    return owner_raw


def _derive(root, tx, payload, seen):
    _require(isinstance(payload, dict) and set(payload) == FIELDS and
             payload.get("schema") == SCHEMA, "OPERATION_SCHEMA")
    _require(isinstance(payload["reason"], str) and bool(payload["reason"].strip()),
             "EXPLICIT_REASON_REQUIRED")
    before, after = payload["previous_authority"], payload["authority"]
    for authority in (before, after):
        _require(isinstance(authority, dict) and set(authority) == {"path", "sha256"} and
                 authority["path"] in fc.AUTHORITY_PATHS and
                 re.fullmatch(r"[0-9a-f]{64}", str(authority["sha256"])), "AUTHORITY_REFERENCE")
    _require(before["path"] == after["path"] and before != after, "AUTHORITY_DELTA")
    ref = payload["predecessor"]
    _require(isinstance(ref, dict) and set(ref) == {
        "transaction_id", "record_sha256", "journal_sha256", "receipt_sha256",
    }, "PREDECESSOR_REFERENCE")
    _require(ref == admission_reference(root, ref["transaction_id"]), "PREDECESSOR_CHANGED")
    old = admitted_task(root, ref["transaction_id"], payload["task_id"], seen)
    marker = old.get("open_frontier", {})
    _require(marker.get("schema") == fc.SCHEMA and marker.get("scope_id") == SCOPE and
             old.get("session_label") == SCOPE and marker.get("authority") == before and
             marker.get("admission_transaction_id") == ref["transaction_id"],
             "PREDECESSOR_MARKER_MISMATCH")
    _require(fc.digest(task_contract(old)) == payload["previous_contract_sha256"],
             "PREVIOUS_CONTRACT_CHANGED")
    _require(fc.digest(frozen_contract(old)) == payload["frozen_contract_sha256"],
             "FROZEN_CONTRACT_CHANGED")
    _evidence(root, payload["authority_evidence"], before, after)
    prior = _policy(root, payload["previous_policy"], before)
    current = _policy(root, payload["policy_activation"], after)
    _require(prior["after_sha256"] == current["before_sha256"] == current["after_sha256"],
             "POLICY_BYTES_MUST_REMAIN_UNCHANGED")
    _authorization(root, tx, payload, seen)
    result = copy.deepcopy(old)
    result["open_frontier"]["authority"] = copy.deepcopy(after)
    result["open_frontier"]["admission_transaction_id"] = tx["transaction_id"]
    return result


def admitted_task(root, txid, task_id, seen=()):
    """Verify the entire append-only admission chain, without current-state writes."""
    _require(txid not in seen and len(seen) < 16, "ADMISSION_CHAIN_CYCLE_OR_DEPTH")
    tx = fc._committed_admission(root, txid)
    matches = [op for op in tx.get("operations", []) if op.get("op") in {
        "CREATE_FOLLOWUP_TASK", OP,
    } and isinstance(op.get("record"), dict) and op["record"].get("task_id") == task_id]
    _require(len(matches) == 1, "ADMISSION_TASK_IDENTITY")
    op = matches[0]
    if op["op"] == "CREATE_FOLLOWUP_TASK":
        return copy.deepcopy(op["record"])
    return _derive(root, tx, op["record"], (*seen, txid))


def current_owner_binding(root, conn, task_id, run_id, admission_transaction_id):
    """Bind the lawful executor; Main remains the only transaction caller."""
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    _require(row is not None and row["state"] == "RUNNING" and
             bool(str(run_id).strip()) and row["owner_run_id"] == run_id,
             "CURRENT_OWNER_RUNNING_REQUIRED")
    mode = str(load_policy(root).get("EXECUTION_MODE", "SINGLE")).upper()
    role = row["owner_role"]
    _require((mode == "SINGLE" and role == "MAIN_INLINE") or
             (mode == "THUNDER" and role == "CHILD_WORKER"), "EXECUTION_MODE_OWNER_MISMATCH")
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (task_id,)).fetchone()
    generation, attempt = (int(fence[0]), str(fence[1])) if fence else (0, "")
    worker_id, lease_id = "", ""
    if role == "CHILD_WORKER":
        leases = conn.execute("SELECT lease_id,worker_id,expires_at,fencing_generation,attempt_id "
                              "FROM worker_leases WHERE task_id=? AND run_id=? AND state='ACTIVE'",
                              (task_id, run_id)).fetchall()
        live = [x for x in leases if parse_iso(str(x["expires_at"])) is not None and
                parse_iso(str(x["expires_at"])) > datetime.now(timezone.utc) and
                int(x["fencing_generation"]) == generation]
        _require(len(live) == 1, "CURRENT_WORKER_LEASE_REQUIRED")
        lease = live[0]
        if generation == 0 and not attempt:
            attempt = str(lease["attempt_id"])
        _require(bool(attempt) and str(lease["attempt_id"]) == attempt and
                 bool(str(lease["worker_id"])), "CURRENT_WORKER_ATTEMPT_REQUIRED")
        worker_id, lease_id = str(lease["worker_id"]), str(lease["lease_id"])
    return {
        "task_id": task_id, "run_id": run_id, "fencing_generation": generation,
        "attempt_id": attempt, "task_contract_sha256": fc.digest(task_contract(fc._raw(row))),
        "admission_transaction_id": admission_transaction_id, "owner_role": role,
        "worker_id": worker_id, "lease_id": lease_id,
    }


def _owner(root, conn, tx, payload):
    owner = payload["authorization"]
    actual = current_owner_binding(root, conn, owner["task_id"], owner["run_id"],
                                   owner["admission_transaction_id"])
    _require((actual["fencing_generation"], actual["attempt_id"]) ==
             (owner["fencing_generation"], owner["attempt_id"]), "OWNER_FENCED")
    _require(actual == owner, "CURRENT_OWNER_BINDING_CHANGED")
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (owner["task_id"],)).fetchone()
    _require(age_seconds(str(row["heartbeat"] or "")) <= get_stale_seconds(conn, root),
             "CURRENT_OWNER_HEARTBEAT_REQUIRED")
    _require(meta_get(conn, EXECUTION_TRANSITION_STATE_META, "STABLE") in {"", "STABLE"},
             "MODE_TRANSITION_PENDING")
    raw = fc._raw(row)
    _require(str(row["task_class"]).startswith("ARCHITECTURE"), "ARCHITECTURE_OWNER_REQUIRED")
    canonical = fc._rows(root, fc.TASKS_REL, "task_id").get(owner["task_id"])
    _require(canonical is not None and task_contract(canonical) == task_contract(raw),
             "OWNER_CANONICAL_CONTRACT_CHANGED")
    granted = parse_path_list(row["write_set"])
    _require(granted == raw.get("write_set") and _covers(granted, fc.TASKS_REL),
             "REGISTRY_WRITE_SCOPE_REQUIRED")
    held = [str(x[0]) for x in conn.execute(
        "SELECT path FROM leases WHERE exclusive=1 AND task_id=? AND run_id=?",
        (owner["task_id"], owner["run_id"]))]
    _require(_covers(held, fc.TASKS_REL), "CURRENT_REGISTRY_LEASE_REQUIRED")
    others = [str(x[0]) for x in conn.execute(
        "SELECT path FROM leases WHERE exclusive=1 AND NOT(task_id=? AND run_id=?)",
        (owner["task_id"], owner["run_id"]))]
    _require(not paths_conflict([fc.TASKS_REL], others), "CONFLICTING_REGISTRY_LEASE")


def replacement(root, conn, tx, payload):
    """Recheck all live CAS/ownership guards at validation and inside apply's DB lock."""
    expected = _derive(root, tx, payload, (tx["transaction_id"],))
    _owner(root, conn, tx, payload)
    _require(not stop_override(root), "USER_STOP_OR_STOP_GATE_PENDING")
    _require(not pending_policy_update(root), "POLICY_TRANSACTION_PENDING")
    fc._authority(root, {"authority": payload["authority"]})
    _require(policy_sha256(root) == payload["policy_activation"]["after_sha256"],
             "CURRENT_POLICY_SHA_MISMATCH")
    _require(not conn.execute(
        "SELECT 1 FROM builds WHERE state IN ('QUEUED','DEFERRED','RUNNING') OR tokens>0 LIMIT 1"
    ).fetchone(), "BUILD_QUEUE_OR_TOKEN_BUSY")
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (payload["task_id"],)).fetchone()
    _require(row is not None and row["state"] == payload["expected_state"] and
             row["state"] in {"READY", "BLOCKED"} and not row["owner_run_id"],
             "TARGET_MUST_BE_INACTIVE_PENDING")
    _require(row["state"] != "BLOCKED" or row["blocker"] == "DEPS_UNSATISFIED",
             "EXPLICIT_TARGET_BLOCK")
    _require(not conn.execute("SELECT 1 FROM leases WHERE task_id=? LIMIT 1",
                              (payload["task_id"],)).fetchone() and
             not conn.execute("SELECT 1 FROM worker_leases WHERE task_id=? AND state='ACTIVE' LIMIT 1",
                              (payload["task_id"],)).fetchone(), "TARGET_LEASE_PRESENT")
    raw = fc._rows(root, fc.TASKS_REL, "task_id").get(payload["task_id"])
    _require(raw is not None and task_contract(raw) == task_contract(fc._raw(row)),
             "TARGET_CANONICAL_CONTRACT_CHANGED")
    _require(fc.digest(task_contract(raw)) == payload["previous_contract_sha256"],
             "CURRENT_TASK_CONTRACT_CHANGED")
    _require(raw.get("state") == row["state"] and str(raw.get("blocker", "")) == str(row["blocker"] or ""),
             "TARGET_CANONICAL_STATE_CHANGED")
    result = copy.deepcopy(raw)
    result["open_frontier"] = expected["open_frontier"]
    _require(frozen_contract(result) == frozen_contract(raw), "FROZEN_CONTRACT_CHANGED")
    # Findings are immutable authority inputs too; validate them using the existing
    # marker validator with only the not-yet-committed journal check deferred.
    marker = result["open_frontier"]
    if "finding" in marker:
        ref = marker["finding"]
        _require(isinstance(ref, dict) and set(ref) == {
            "finding_id", "finding_sha256", "question_sha256",
        }, "FINDING_REFERENCE_REQUIRED")
        found = fc._rows(root, fc.FINDINGS_REL, "finding_id").get(ref["finding_id"])
        _require(found is not None and "_ambiguous_versions" not in found and
                 fc.digest(found) == ref["finding_sha256"] and
                 any(fc.digest(q) == ref["question_sha256"] for q in fc._questions(found)),
                 "FINDING_CHANGED")
    return result
