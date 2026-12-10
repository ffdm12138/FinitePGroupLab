#!/usr/bin/env python3
"""Handoff transaction journal with explicit validate, apply, rollback and recovery.

OWNED: journal preparation, hashing and restore, backup plus apply inside one
       transaction scope, receipt validation, stale APPLYING recovery and reconciliation.
       Read-only admission and evidence checks belong to transaction_validation.
FORBIDDEN: release snapshots, tickets and FSM, readiness computation, resolving an
           operation to executable code by name, task transition rules, Main CLI wiring.
"""

from __future__ import annotations

from task_state import restore_transaction_task_states, capture_transaction_task_states
from projection_journal import (restore_transaction_files, restore_projection_bytes,
                                capture_transaction_files, materialize_append_undo_backup,
                                verify_append_undo_after)

from projection_journal import (
    transaction_backup_dir,
    transaction_prepare_journal,
    transaction_receipt_valid,
    _finish_projection_journal,
    _applied_receipt,
)

import basis_portfolio


from projection_journal import (
    _projection_ledger,
    capture_shared_projection,
    commit_shared_projection,
    shared_projection_manifest_path,
)

import os

import frontier_authority
import recovery_quarantine
import scoped_native_runtime as runtime_sources
import scoped_leaf_producer_r12 as leaf
import scoped_l4_resource_owner_r126 as l4_resource_owner
import scoped_l4_cold_map_r123 as l4_cold_map
import scoped_l4_read_snapshot_r122 as l4_snapshot
import lineage_evidence
import build_resource_native

import p02_formal_gate_r1212 as p02_formal
import performance_resource_scheduling_r122 as perf_resources

from program import (
    validate_program_replacement,
    relative_path,
    load_manifest,
    PROGRAM_PATH,
    digest,
    target_contract,
    validate_task_finish,
    program_snapshot_read,
)

from literature import append_proof_route, load_literature_ledger

from basis_evidence import validate_portfolio

from build_fingerprint import current_job_fingerprint
from build_terminal import terminal_observation as _ordinary_lean_terminal_observation


import contextlib
import io
import shutil
import sys
import tempfile

from handoff_validate import validate_handoff_record
from task_admission_identity import _commit_decision_key, _applying_record_hash
from core import (
    Any,
    CLAIM_FAIL,
    COORD_LIVE_ROOT,
    HANDOFF_SCHEMA_REL,
    LITERATURE_ACTIONS,
    Optional,
    PROBE_MINIMAL_CONFIG,
    Path,
    TRANSACTION_OPERATION_KEYS,
    TRANSACTION_OPERATION_PATHS,
    argparse,
    atomic_write_bytes,
    atomic_write_json,
    datetime,
    emit,
    emit_err,
    file_sha256,
    hashlib,
    is_live_repo_root,
    json,
    now_iso,
    parse_json_list_arg,
    require_main_actor,
    root_relative_path,
    sqlite3,
    timezone,
    transaction_actor,
    transaction_dir,
    transaction_load,
    transaction_path,
    uuid,
)

from db_meta import meta_get
from leases import current_fence, ensure_fencing_schema
from policy import architecture_mode_enabled
from store import apply_jsonl_patches, begin_immediate, connect, emit_event, meta_set, rollback
from tasks import cmd_init
from policy import is_architecture_task
import transaction_validation as validation

def _write_handoff_probe_config(root: Path, *, workers: int = 3) -> Path:
    (root / "config").mkdir(parents=True, exist_ok=True)
    path = root / "config" / "coordinator.toml"
    path.write_text(
        PROBE_MINIMAL_CONFIG.format(workers=int(workers)), encoding="utf-8"
    )
    return path


@contextlib.contextmanager
def _captured_stdout() -> Any:
    buffer = io.StringIO()
    real_out, real_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buffer, buffer
    try:
        yield buffer
    finally:
        sys.stdout, sys.stderr = real_out, real_err


def handoff_binding_probe() -> bool:
    """Prove SHA-256 handoff binding in an isolated root.

    A well-formed handoff validates; the *same* transaction then fails
    validation once the handoff bytes are mutated after the fact.
    """
    with tempfile.TemporaryDirectory(prefix="coord-handoff-probe-") as name:
        root = Path(name)
        _write_handoff_probe_config(root)
        (root / HANDOFF_SCHEMA_REL.parent).mkdir(parents=True, exist_ok=True)
        live_schema = COORD_LIVE_ROOT / HANDOFF_SCHEMA_REL
        if live_schema.is_file():
            shutil.copy2(live_schema, root / HANDOFF_SCHEMA_REL)
        (root / "work" / "handoffs").mkdir(parents=True, exist_ok=True)
        (root / "work" / "transactions").mkdir(parents=True, exist_ok=True)
        (root / "work" / "receipts").mkdir(parents=True, exist_ok=True)
        (root / "docs" / "registry").mkdir(parents=True, exist_ok=True)
        (root / "docs" / "dispatch").mkdir(parents=True, exist_ok=True)
        jsonl = root / "docs" / "dispatch" / "tasks.jsonl"
        task_id = "TASK-PROBE-HANDOFF"
        jsonl.write_text(json.dumps({
            "task_id": task_id, "state": "READY", "lane": "semantic",
            "task_class": "ARCHITECTURE_VALIDATION", "priority": 2,
            "write_set": ["work/handoffs/probe.json"],
            "read_set": [], "depends_on": [], "build_depends_on": [],
            "target": "synthetic handoff binding probe",
            "acceptance": "handoff binding verified",
            "deliverable": "probe only", "promotion_candidate": "NO",
        }, ensure_ascii=False) + "\n", encoding="utf-8")
        db = root / ".coord" / "state.sqlite"
        # This is a Main-owned integrity probe, so process-plane marking is
        # sufficient.
        with _captured_stdout():
            cmd_init(argparse.Namespace(
                _control_plane="main", actor="main", root=str(root),
                db=str(db), jsonl=str(jsonl),
            ))
        handoff_rel = "work/handoffs/probe.json"
        handoff_path = root / handoff_rel
        record = {
            "task_id": task_id, "worker_id": "probe-worker",
            "started_at": now_iso(), "finished_at": now_iso(),
            "result_status": "PASS", "files_changed": [handoff_rel],
            "lean": {"declarations": [], "build_requests": [], "build_results": []},
            "findings": [], "blockers": [], "suggested_followups": [],
            "source_impact": "none", "literature_impact": "none",
            "novelty_impact": "none", "notes": "synthetic probe",
        }
        atomic_write_json(handoff_path, record)
        with _captured_stdout() as buf:
            rc_create = cmd_transaction(argparse.Namespace(
                actor="main", _control_plane="main", root=str(root), db=str(db),
                jsonl=str(jsonl), transaction_action="create",
                transaction_id="TX-PROBE-HANDOFF", task_id=task_id,
                handoff=handoff_rel, expected_writes="[]", preconditions="[]",
                postconditions="[]", operations="[]", note="probe",
            ))
            rc_valid = cmd_transaction(argparse.Namespace(
                actor="main", _control_plane="main", root=str(root), db=str(db),
                jsonl=str(jsonl), transaction_action="validate",
                transaction_id="TX-PROBE-HANDOFF",
            ))
        if rc_create != 0 or rc_valid != 0:
            return False
        mutated = dict(record)
        mutated["notes"] = "synthetic probe MUTATED"
        atomic_write_json(handoff_path, mutated)
        with _captured_stdout() as buf_mut:
            rc_after = cmd_transaction(argparse.Namespace(
                actor="main", _control_plane="main", root=str(root), db=str(db),
                jsonl=str(jsonl), transaction_action="validate",
                transaction_id="TX-PROBE-HANDOFF",
            ))
        return rc_after != 0 and "HANDOFF_MUTATED_AFTER_VALIDATION" in buf_mut.getvalue()


def transaction_upsert_jsonl(path: Path, key: str, record: dict[str, Any]) -> bool:
    """Replace one record without reformatting unrelated historical lines."""
    return transaction_upsert_jsonl_many(path, key, [record])

def transaction_upsert_jsonl_many(path: Path, key: str, records: list[dict[str, Any]]) -> bool:
    replacements = {}
    for record in records:
        identity = str(record.get(key) or "").strip()
        if not identity or identity in replacements:
            raise ValueError("DUPLICATE_OR_EMPTY_BATCH_IDENTITY")
        replacements[identity] = record
    original = path.read_bytes().decode("utf-8") if path.is_file() else ""
    lines = original.splitlines(keepends=True)
    found, changed, out = set(), False, []
    for line in lines:
        try:
            old = json.loads(line)
        except (ValueError, TypeError):
            out.append(line)
            continue
        identity = str(old.get(key) or "") if isinstance(old, dict) else ""
        if identity not in replacements:
            out.append(line)
            continue
        if identity in found:
            raise ValueError("DUPLICATE_EXISTING_BATCH_IDENTITY:" + identity)
        found.add(identity)
        new = replacements[identity]
        if new == old:
            out.append(line)
            continue
        changed = True
        ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else "\r" if line.endswith("\r") else ""
        out.append(json.dumps(new, ensure_ascii=False, separators=(",", ":")) + ending)
    for identity, record in replacements.items():
        if identity in found:
            continue
        if out and not out[-1].endswith(("\n", "\r")):
            out.append("\n")
        out.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        changed = True
    if changed:
        atomic_write_bytes(path, "".join(out).encode("utf-8"))
    return changed


def apply_transaction_operations(
    conn: sqlite3.Connection, root: Path, record: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Apply only named main-coordinator operations; return (changed paths, applied ops)."""
    changed: list[str] = []
    applied: list[str] = []
    # B03: a fenced-out attempt may not overwrite current state via apply.
    rec_task = str(record.get("task_id") or "").strip()
    rec_gen = record.get("fencing_generation")
    if rec_task:
        try:
            ensure_fencing_schema(conn)
            fence_gen, _ = current_fence(conn, rec_task)
            if fence_gen > 0:
                if rec_gen is None:
                    raise ValueError(
                        f"FENCED_TRANSACTION_MISSING_GENERATION:task={rec_task} fence_gen={fence_gen}"
                    )
                if int(rec_gen) < int(fence_gen):
                    raise ValueError(
                        f"FENCED_STALE_TRANSACTION:gen={rec_gen}<{fence_gen}"
                    )
        except ImportError:
            pass
    operations = record.get("operations") or []
    retirement_errors = validation.followup_task_retirement_errors(conn, root, operations)
    if retirement_errors:
        raise ValueError("FOLLOWUP_TASK_RETIRED:" + ";".join(retirement_errors))
    stage_errors = validation.followup_task_stage_errors(conn, root, operations, admission=record)
    if stage_errors:
        raise ValueError("FOLLOWUP_TASK_STAGE_POLICY:" + ";".join(stage_errors))
    if any(op.get("op") == "REBIND_FRONTIER_AUTHORITY" for op in operations):
        if not all(op.get("op") == "REBIND_FRONTIER_AUTHORITY" for op in operations):
            raise ValueError("AUTHORITY_REBIND:EXACT_AUTHORIZED_BATCH_REQUIRED")
        # Validate every member again under BEGIN IMMEDIATE before any file write.
        cards = [frontier_authority.replacement(root, conn, record, op["record"]) for op in operations]
        rel = TRANSACTION_OPERATION_PATHS["REBIND_FRONTIER_AUTHORITY"]
        changed_batch = transaction_upsert_jsonl_many(root / rel, "task_id", cards)
        for card in cards:
            emit_event(conn, "ARCHITECTURE_TRANSACTION", task_id=rec_task,
                       payload={"op": "REBIND_FRONTIER_AUTHORITY",
                                "transaction_id": record["transaction_id"],
                                "rebound_task_id": card["task_id"]}, root=root)
        return ([rel] if changed_batch else []), ["REBIND_FRONTIER_AUTHORITY"] * len(cards)
    if operations and all(str(op.get("op", op.get("operation", ""))).upper() == "CREATE_FOLLOWUP_TASK" for op in operations):
        rel = TRANSACTION_OPERATION_PATHS["CREATE_FOLLOWUP_TASK"]
        changed_batch = transaction_upsert_jsonl_many(root / rel, "task_id", [dict(op["record"]) for op in operations])
        return ([rel] if changed_batch else []), ["CREATE_FOLLOWUP_TASK"] * len(operations)
    for index, operation in enumerate(operations):
        kind = str(operation.get("op", operation.get("operation", "")) or "").strip().upper()
        if kind == "TASK_STATUS_UPDATE":
            task_id = str(operation.get("task_id") or record.get("task_id") or "").strip()
            wanted = str(operation.get("expected_state") or "").strip()
            new_state = str(operation.get("new_state") or "").strip()
            row = conn.execute("SELECT state, blocker FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise ValueError(f"task_not_found:{task_id}")
            old_state = str(row["state"] or "")
            if wanted and str(row["state"] or "") != wanted:
                raise ValueError(f"task_state_precondition:{task_id}")
            if old_state == "FROZEN" and new_state != "FROZEN":
                raise ValueError("FROZEN_TASK_STATE_IMMUTABLE")
            task_row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if (
                architecture_mode_enabled(conn, root)
                and new_state == "READY"
                and task_row is not None
                and not is_architecture_task(task_row)
            ):
                raise ValueError("ARCHITECTURE_REPAIR_READY_REQUEUE_FORBIDDEN")
            if new_state == "DONE" and old_state != "DONE":
                problem = p02_formal.transaction_done_error(conn, task_id)
                if problem:
                    raise ValueError(problem)
                reason = validate_task_finish(root, conn, task_row, fingerprint=current_job_fingerprint,
                    terminal_observer=_ordinary_lean_terminal_observation)
                if reason:
                    raise ValueError("PROGRAM_FINISH_EVIDENCE:" + reason)
            new_blocker = str(operation.get("new_blocker", "" if new_state == "READY" else (row["blocker"] or "")))
            path = validation.task_status_jsonl_path(root, task_id)
            conn.execute("UPDATE tasks SET state=?, blocker=? WHERE task_id=?", (new_state, new_blocker, task_id))
            if apply_jsonl_patches(path, {task_id: {"state": new_state, "blocker": new_blocker, "_force": True}}):
                changed.append(TRANSACTION_OPERATION_PATHS[kind])
            emit_event(conn, "ARCHITECTURE_TRANSACTION", task_id=task_id, payload={"op": kind, "new_state": new_state}, root=root)
            applied.append(kind)
            continue
        path_rel = TRANSACTION_OPERATION_PATHS[kind]
        payload = dict(operation.get("record") or {})
        if kind == "INDEX_COMMITTED_MATH_ASSET":
            payload = validation.committed_math_asset_index(root, conn, payload)
        if kind == "ACCEPT_BASE_ASSET":
            if "l4_checked_inputs" in record:
                # Compare the exact qualified subject again in the existing writer transaction.
                failures, binding = validation._checked_acceptance_operation(root, operation, payload)
                expected = record["l4_checked_inputs"]
                slot = str(index)
                if (not isinstance(expected, dict) or expected.get(slot) != binding
                        or (slot in expected) != (binding is not None)):
                    failures = [*failures, "L4_CHECKED_INPUTS_CHANGED"]
            else:
                failures = basis_portfolio.validate_acceptance_proposal(root, payload)
            if failures:
                raise ValueError("BASE_ACCEPTANCE_REFUSED:" + ";".join(failures))
        if kind == "ADD_PROOF_ROUTE":
            changed.extend(append_proof_route(root, payload))
            emit_event(conn, "ARCHITECTURE_TRANSACTION", task_id=rec_task,
                       payload={"op": kind, "route_id": payload["route_id"],
                                "source_artifacts": payload["source_artifacts"]}, root=root)
            applied.append(kind)
            continue
        key = "object_id" if kind == "INDEX_COMMITTED_MATH_ASSET" else TRANSACTION_OPERATION_KEYS[kind]
        path = root / Path(path_rel)
        if kind == "ADD_LITERATURE_ROUTE" and path_rel.endswith("LITERATURE_STOP.jsonl"):
            allowed = set(LITERATURE_ACTIONS)
            if not isinstance(payload.get("allowed_actions"), list) or not set(
                str(x).upper() for x in payload.get("allowed_actions")
            ).issubset(allowed):
                raise ValueError("literature_route_bad_allowed_actions")
        before = path.read_bytes() if path.is_file() else b""
        if kind == "SET_REPRODUCTION_PROGRAM":
            validate_program_replacement(root, payload)
            atomic_write_json(path, payload)
        elif kind == "UPSERT_BASE_CONTRACT":
            portfolio = json.loads(path.read_text(encoding="utf-8"))
            portfolio["assets"] = [c for c in portfolio["assets"] if c["asset_id"] != payload["asset_id"]] + [payload]
            validate_portfolio(portfolio)
            atomic_write_json(path, portfolio)
        else:
            transaction_upsert_jsonl(path, key, payload)
        after = path.read_bytes() if path.is_file() else b""
        if before != after:
            changed.append(path_rel)
        applied.append(kind)
    if any(kind in applied for kind in ("SET_REPRODUCTION_PROGRAM", "UPSERT_LITERATURE_CLAIM")):
        ledger, failures = load_literature_ledger(root)
        if (root / PROGRAM_PATH).is_file():
            manifest = load_manifest(root)
            for target in manifest["targets"]:
                claim = ledger.get(target["claim_id"], {})
                if target["target_id"] not in claim.get("project_targets", []) or claim.get("program_contract_sha256") != digest(target_contract(target)):
                    failures.append("PROGRAM_CLAIM_BINDING:" + target["target_id"])
        if failures:
            raise ValueError("LITERATURE_TRANSACTION_INVALID:" + ";".join(failures[:10]))
    return sorted(set(changed)), applied



def transaction_restore_journal(conn: sqlite3.Connection, root: Path, record: dict[str, Any]) -> None:
    restore_transaction_files(root, record)
    restore_transaction_task_states(conn, record)




def _has_l4_operation(record):
    return any(isinstance(op, dict)
               and str(op.get("op", op.get("operation", ""))).strip().upper() == "ACCEPT_BASE_ASSET"
               for op in record.get("operations") or [])


def _already_applied(conn, root, path, record):
    txid = record["transaction_id"]
    if record.get("state") == "APPLYING" and record.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1":
        decision = meta_get(conn, _commit_decision_key(txid), "")
        if decision:
            _publish_sqlite_commit(root, path, record, json.loads(decision))
    if record.get("state") not in {"COMMITTED", "APPLIED"}:
        return False
    if record.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1":
        decision = meta_get(conn, _commit_decision_key(txid), "")
        if (not decision or not transaction_receipt_valid(root, record)
                or json.loads((root / record["receipt"]).read_text(encoding="utf-8")) != json.loads(decision)):
            raise ValueError("TRANSACTION_DB_COMMIT_RECEIPT_MISSING_OR_CHANGED")
    _finish_projection_journal(root, path, record)
    emit(f"TRANSACTION_ID={txid}")
    emit("TRANSACTION_STATE=APPLIED")
    emit("TRANSACTION_IDEMPOTENT=TRUE")
    return True




def _publish_sqlite_commit(root, path, record, payload):
    if (record.get("commit_decision_schema") != "SQLITE_COMMIT_RECEIPT_V1"
            or payload.get("transaction_id") != record.get("transaction_id")
            or record.get("record_sha256") != _applying_record_hash(record)
            or payload.get("record_sha256") != record.get("record_sha256")
            or payload.get("state") != "COMMITTED"):
        raise ValueError("TRANSACTION_DB_COMMIT_BINDING_MISMATCH")
    receipt = root / "work" / "receipts" / (record["transaction_id"] + ".receipt.json")
    if receipt.exists():
        if json.loads(receipt.read_text(encoding="utf-8")) != payload:
            raise ValueError("TRANSACTION_DB_COMMIT_RECEIPT_CONFLICT")
    else:
        atomic_write_json(receipt, payload)
    record.update(state="COMMITTED", applied_at=payload["applied_at"], updated_at=now_iso(),
                  files_changed=payload["files_changed"], operations_applied=payload["operations_applied"],
                  handoff_sha256=payload["handoff_sha256"], ledger_hash_before=payload["ledger_hash_before"],
                  ledger_hash_after=payload["ledger_hash_after"], receipt=root_relative_path(root, str(receipt)))
    atomic_write_json(path, record)
    _finish_projection_journal(root, path, record)


def recover_transactions(conn: sqlite3.Connection, root: Path) -> dict[str, Any]:
    """Recover stale APPLYING journals; never replay an operation blindly."""
    scanned = applying = committed = rolled_back = 0
    mismatches: list[str] = []
    projection_pending: list[str] = []
    directory = transaction_dir(root)
    if not directory.is_dir():
        return {"scanned": 0, "applying": 0, "committed": 0, "rolled_back": 0, "mismatches": []}
    for path in sorted(directory.glob("TX-*.json")):
        scanned += 1
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            mismatches.append(path.name + ":INVALID_RECORD")
            continue
        if not isinstance(record, dict):
            continue
        state = str(record.get("state") or "").upper()
        if state in {"COMMITTED", "APPLIED", "ROLLED_BACK"}:
            if (record.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1"
                    and not record.get("projection_journal_completed")):
                if not conn.in_transaction:
                    mismatches.append(path.name + ":L4_RECOVERY_WRITER_REQUIRED")
                    continue
                try:
                    if state == "ROLLED_BACK":
                        _finish_projection_journal(root, path, record)
                    else:
                        _already_applied(conn, root, path, record)
                except (OSError, ValueError, KeyError) as exc:
                    mismatches.append(path.name + ":L4_TERMINAL_RECOVERY:" + str(exc))
                continue
            if record.get("projection_journal_before") is not None and not record.get("projection_journal_completed"):
                if state in {"COMMITTED", "APPLIED"} and not transaction_receipt_valid(root, record):
                    mismatches.append(path.name + ":TERMINAL_PROJECTION_RECEIPT_INVALID")
                else:
                    projection_pending.append(root_relative_path(root, str(path)))
            continue
        if state != "APPLYING":
            continue
        applying += 1
        txid = str(record.get("transaction_id") or path.stem)
        if record.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1":
            if not conn.in_transaction:
                mismatches.append(txid + ":L4_RECOVERY_WRITER_REQUIRED")
                continue
            decision = meta_get(conn, _commit_decision_key(txid), "")
            if decision:
                try:
                    _publish_sqlite_commit(root, path, record, json.loads(decision))
                    committed += 1
                except (OSError, ValueError, KeyError) as exc:
                    mismatches.append(txid + ":DB_COMMIT_RECOVERY:" + str(exc))
                continue
            if transaction_receipt_valid(root, record):
                mismatches.append(txid + ":FILE_RECEIPT_WITHOUT_SQLITE_DECISION")
                continue
        if transaction_receipt_valid(root, record):
            materialize_append_undo_backup(root, record)
            receipt_rel = str(record.get("receipt") or ("work/receipts/" + txid + ".receipt.json"))
            receipt_data = json.loads((root / receipt_rel).read_text(encoding="utf-8"))
            record.update(receipt=receipt_rel, files_changed=receipt_data.get("files_changed", []),
                          ledger_hash_after=receipt_data.get("ledger_hash_after", {}))
            record["state"] = "COMMITTED"
            record["recovered_at"] = now_iso()
            record["recovery"] = "RECEIPT_CONFIRMED"
            record["updated_at"] = now_iso()
            atomic_write_json(path, record)
            projection_pending.append(root_relative_path(root, str(path)))
            committed += 1
            continue
        try:
            if record.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1":
                if _applying_record_hash(record) != record.get("record_sha256"):
                    raise ValueError("L4_APPLYING_RECORD_CHANGED")
                for backup in record.get("backup_manifest") or []:
                    if backup["existed"] and file_sha256(root / backup["backup"]) != backup["sha256"]:
                        raise ValueError("L4_RECOVERY_BACKUP_CHANGED:" + backup["path"])
                capture = record.get("projection_journal_before") or {}
                present = shared_projection_manifest_path(root).is_file()
                if capture.get("manifest_present") != present:
                    raise ValueError("PROJECTION_BASELINE_PRESENCE_CHANGED")
                if present:
                    entries = _projection_ledger(root)[1]
                    for rel, before in capture["before"].items():
                        row = entries.get(rel)
                        current = {k: row[k] for k in ("sha256", "size")} if row is not None else None
                        if current != before:
                            raise ValueError("PROJECTION_BASELINE_CHANGED_DURING_RECOVERY:" + rel)
            transaction_restore_journal(conn, root, record)
            record["state"] = "ROLLED_BACK"
            record["recovered_at"] = now_iso()
            record["recovery"] = "STALE_APPLYING_ROLLED_BACK"
            record["updated_at"] = now_iso()
            atomic_write_json(path, record)
            projection_pending.append(root_relative_path(root, str(path)))
            rolled_back += 1
        except Exception as exc:
            mismatches.append(txid + ":RECOVERY_ERROR:" + type(exc).__name__)
    return {
        "scanned": scanned,
        "applying": applying,
        "committed": committed,
        "rolled_back": rolled_back,
        "mismatches": mismatches,
        "projection_pending": projection_pending,
    }


def reconcile_transaction_recovery(root: Path, db: Path) -> dict[str, Any]:
    """Run crash recovery explicitly at the Main orchestration boundary."""
    conn = connect(Path(db), Path(root))
    try:
        begin_immediate(conn)
        recovery = recover_transactions(conn, Path(root))
        # M15: stale RUNNING / expired leases from an old snapshot must not
        # become live work.  Quarantine before any further dispatch.
        try:
            q = recovery_quarantine.quarantine_stale_live_rows(conn, root=Path(root))
            recovery["quarantine"] = {
                "tasks": len(q.get("tasks_quarantined", [])),
                "leases": len(q.get("leases_invalidated", [])),
            }
        except Exception as qexc:  # noqa: BLE001
            recovery["quarantine_error"] = str(qexc)
        # File journaling follows the real recovery COMMIT. A terminal receipt
        # with a pending journal is work even when the record is COMMITTED.
        conn.execute("COMMIT")
        for rel in recovery.pop("projection_pending", []):
            pending_path = Path(root) / rel
            try:
                _finish_projection_journal(Path(root), pending_path, json.loads(pending_path.read_text(encoding="utf-8")))
            except Exception as exc:
                recovery["mismatches"].append(rel + ":PROJECTION_RECOVERY:" + str(exc))
        begin_immediate(conn)
        # F09: quarantine or exact projection recovery errors prevent PASS.
        if recovery.get("mismatches") or recovery.get("quarantine_error"):
            meta_set(conn, "transaction_recovery_status", "FAIL")
            meta_set(
                conn,
                "transaction_recovery_mismatches",
                json.dumps(recovery["mismatches"], ensure_ascii=False),
            )
        else:
            meta_set(conn, "transaction_recovery_status", "PASS")
            meta_set(conn, "transaction_recovery_last", now_iso())
            meta_set(conn, "transaction_recovery_mismatches", "[]")
        conn.execute("COMMIT")
        return recovery
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

_L4_RESOURCE_OWNER = "0f7ddfb6f651c42a27bf6b11075330fb508052fe680c8fa7c3772cf9281fab96"
_L4_COLD_SOURCE = "5dd2a84fdc2111a656f363b844b817326ae17bd4617b3561d5d02545a32e95e9"


class _L4PaidInputs:
    def __init__(self, root, txid, check_budget, resources):
        self.resource_owner_sha = runtime_sources.pin("scoped_l4_resource_owner_r126.py")
        self.cold_source_sha = runtime_sources.pin("scoped_l4_cold_map_r123.py")
        self.directory = Path(leaf.__file__).resolve().parent
        self.sources = self._source_versions()
        self.txid = txid
        self.cold_maps = None
        if os.name == "nt" and (is_live_repo_root(root) or (Path(root)/"config/coordinator.toml").is_file()):
            watcher = getattr(check_budget, "__self__", None)
            if type(watcher) is perf_resources._MemoryWatch:
                duration = watcher.budget["MAX_DURATION_SECONDS"]
            else:
                budget = build_resource_native.load_budget(root)
                duration = budget.get("MAX_DURATION_SECONDS") if budget is not None else None
            if duration == 0:
                path = Path(__file__).resolve().with_name("scoped_l4_resource_owner_r126.py")
                raw = path.read_bytes()
                if hashlib.sha256(raw).hexdigest() != self.resource_owner_sha:
                    raise ValueError("L4_R126_OWNER_SOURCE_CHANGED")
                runtime_sources.require_current_reader(l4_resource_owner, path, raw)
                self.session = resources.enter_context(l4_resource_owner.paid_scope(
                    root, txid, check_budget, self.resource_owner_sha))
                return
        self.session = resources.enter_context(leaf.paid_l4_scope(root, txid, check_budget))
        self.cold_source = self.directory / "scoped_l4_cold_map_r123.py"
        if os.name == "nt" and is_live_repo_root(root):
            try:
                raw = self.cold_source.read_bytes()
            except OSError:
                raw = None
            if raw is not None and hashlib.sha256(raw).hexdigest() == self.cold_source_sha:
                runtime_sources.require_current_reader(l4_cold_map, self.cold_source, raw)
                self.cold_maps = l4_cold_map.install(root, self.session, self.sources)

    def _source_versions(self):
        names = ("scoped_leaf_producer_r12.py", "bounded_paid_input_batch_r122.py",
                 "scoped_paid_windows_change_bindings_r12.py", "native_artifact_map.py",
                 "native_paid_map.py", "scoped_paid_l4_context.py")
        return {"tools/coordinator/" + n: file_sha256(self.directory / n) for n in names}

    def verify_for_commit(self, request):
        owner = getattr(self.session, "resource_owner_r126", None)
        if owner is not None and request.get("transaction_id") != self.txid:
            owner.failed = True
            raise ValueError("L4_R126_TRANSACTION_CHANGED")
        value = self.session.verify_for_commit()
        if self.cold_maps is not None:
            if file_sha256(self.cold_source) != self.cold_source_sha:
                raise ValueError("L4_COLD_READER_SOURCE_CHANGED")
            maps = self.cold_maps
            if self.session.issued and maps.parents is not None:
                maps.parents.verify()
                maps.check()
            value["cold_full_hash"] = {"source_sha256": self.cold_source_sha,
                "expired_files_hashed": maps.expired_full_hashes, "unlisted_files_hashed": maps.absent_full_hashes,
                "protected_directories": len(maps.parents.handles) if maps.parents is not None else 0}
        if not value.get("issued") and not value.get("fallbacks") and not value.get("calls"):
            return None
        if value.get("transaction") != self.txid or self._source_versions() != self.sources:
            raise ValueError("L4_PAID_MEASUREMENT_SOURCE_OR_TRANSACTION_CHANGED")
        # Keep every original publication distinct even if two of them name
        # the very same canonical file map. Aggregate only actual counters.
        groups = {}
        fields = ("artifact_opens", "artifact_hashed_bytes", "held_row_hits", "whole_map_hits",
                  "physical_new_path_count", "namespace_rebound_file_handles", "root_anchor_checks",
                  "detailed_namespace_records", "proved_expected_appends", "core_directory_scans")
        for row in value["observations"]:
            build = row["original_build_id"]
            key = (build, row["source"]["sha256"], row["setup"]["sha256"],
                   row["original_artifact_map"]["sha256"], row["input_schema"])
            group = groups.setdefault(key, {"original_build_id": build, "target": row["target"],
                "source": row["source"], "setup": row["setup"], "artifact_map": row["original_artifact_map"],
                "input_schema": row["input_schema"], "visits": 0, "full_cold_passes": 0,
                "wall_s": 0.0, "cpu_s": 0.0, "read_ops": 0, "read_bytes": 0,
                "counts": {field: 0 for field in fields}})
            counts = row["counts"]
            if not group["visits"]:
                group["first_change_checkpoint"] = {k: counts[k] for k in ("initial_epoch", "initial_usn")}
            group["last_change_checkpoint"] = {k: counts[k] for k in ("journal_epoch", "ending_usn")}
            group["visits"] += 1
            group["full_cold_passes"] += int(not counts["held_row_hits"] and not counts["whole_map_hits"]
                                             and counts["artifact_opens"] == row["original_artifact_map"]["files"])
            group["wall_s"] += row["wall_s"]
            group["cpu_s"] += row["cpu_s"]
            group["read_ops"] += row["process_io"][0]
            group["read_bytes"] += row["process_io"][3]
            for field in fields:
                group["counts"][field] += counts[field]
        result = {k: v for k, v in value.items() if k != "observations"}
        result.update(request_sha256=_l4_transaction_binding(request), sources=self.sources,
                      original_publications=list(groups.values()),
                      distinct_canonical_maps=len({k[3] for k in groups}),
                      observations_sha256=hashlib.sha256(json.dumps(value["observations"],
                          sort_keys=True, separators=(",", ":")).encode("utf8")).hexdigest())
        return result


def _l4_verify_window(window, binding):
    window.verify_for_commit(binding)
    lineage_evidence.verify_recovery_projection(window)

def _l4_resources(root, conn, txid, resources):
    check = resources.enter_context(perf_resources.heavy_l4(root, conn, txid))
    return check, _L4PaidInputs(root, txid, check, resources)


def _emit_l4_paid_measurement(value):
    if value:
        # Measurement output follows publication. A closed stdout cannot
        # change the durable decision or send the caller back through apply.
        try:
            emit("TRANSACTION_L4_PAID_INPUTS=" + json.dumps(value, sort_keys=True, separators=(",", ":")))
        except Exception:
            # The optional sink includes encoding, serialization, and user-supplied streams.
            pass


def _l4_transaction_binding(record):
    # Applying adds journal metadata. Every caller-owned input remains exact.
    fields = ("transaction_id", "created_at", "actor", "task_id", "attempt_id",
              "fencing_generation", "handoff", "handoff_sha256", "expected_writes",
              "preconditions", "postconditions", "operations", "l4_checked_inputs")
    raw = json.dumps({k: record[k] for k in fields if k in record},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _l4_check_fence(conn, record):
    generation, attempt = current_fence(conn, record["task_id"])
    asserted = record.get("fencing_generation")
    if ((generation or asserted is not None) and (type(asserted) is not int or asserted != generation)
            or (attempt or record.get("attempt_id")) and (record.get("attempt_id") or "") != attempt):
        raise ValueError("L4_TRANSACTION_FENCE_OR_ATTEMPT_CHANGED")


@program_snapshot_read
def _create_transaction(root, db, args, actor, resources):
    """Prepare a journal after admission; release its own connection before guards."""
    conn = None
    paid_measurement = None
    try:
        txid = str(
            getattr(args, "transaction_id", None)
            or f"TX-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
        )
        expected = [
            root_relative_path(root, raw)
            for raw in parse_json_list_arg(args.expected_writes, "--expected-writes")
        ]
        handoff = root_relative_path(root, args.handoff) if args.handoff else ""
        pre = parse_json_list_arg(args.preconditions, "--preconditions")
        post = parse_json_list_arg(args.postconditions, "--postconditions")
        operations_file = str(getattr(args, "operations_file", "") or "")
        if operations_file:
            source = relative_path(root, operations_file, exists=True)
            if not operations_file.startswith("work/") or source.stat().st_size > 8 * 1024 * 1024:
                raise ValueError("OPERATIONS_FILE_OUTSIDE_WORK_OR_TOO_LARGE")
            operations = json.loads(source.read_text(encoding="utf-8-sig"))
        else:
            operations = json.loads(args.operations or "[]")
        if not isinstance(operations, list):
            raise ValueError("--operations must be a JSON list")
        admission = validation._admission_identity(operations)
        if admission is not None:
            if not getattr(args, "transaction_id", None):
                txid = admission[1]
            reasons = validation._admission_errors({
                "transaction_id": txid, "task_id": str(args.task_id or ""), "actor": actor,
                "operations": operations, "expected_writes": expected})
            if reasons:
                raise ValueError(";".join(reasons))
        path = transaction_path(root, txid)
        conn = connect(db, root)
        if _has_l4_operation({"operations": operations}):
            check_budget, paid_inputs = _l4_resources(root, conn, txid, resources)
        handoff_hash = ""
        if handoff:
            _, handoff_hash, handoff_errors = validate_handoff_record(
                root, conn, str(args.task_id or ""), handoff
            )
            if handoff_errors:
                for error in handoff_errors:
                    emit("TRANSACTION_ERROR=" + error)
                return 1
        rec_gen = None
        rec_attempt = None
        if args.task_id:
            try:
                ensure_fencing_schema(conn)
                rec_gen, rec_attempt = current_fence(conn, str(args.task_id))
            except Exception:
                pass
        record = {
            "transaction_id": txid,
            "state": "PREPARED",
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "actor": actor,
            "task_id": str(args.task_id or ""),
            "attempt_id": rec_attempt or "",
            "fencing_generation": rec_gen,
            "handoff": handoff,
            "handoff_sha256": handoff_hash,
            "expected_writes": expected,
            "preconditions": pre,
            "postconditions": post,
            "operations": operations,
            "files_changed": [],
            "operations_applied": [],
            "notes": str(args.note or ""),
        }
        prepare_l4 = bool(getattr(args, "for_validate_apply", False))
        if prepare_l4 and not _has_l4_operation(record):
            raise ValueError("L4_PREPARATION_REQUIRES_ACCEPT_BASE_ASSET")
        if prepare_l4:
            errors, _ = validation._validate_record_inputs(root, conn, record, prepare_l4=True)
        else:
            errors, _ = validation.transaction_validate_record(root, conn, record)
        if errors:
            for error in errors:
                emit("TRANSACTION_ERROR=" + error)
            return 1
        if _has_l4_operation(record):
            check_budget()
            begin_immediate(conn)
        if path.is_file():
            _old_path, old = transaction_load(root, txid)
            if old == record:
                emit(f"TRANSACTION_ID={txid}")
                emit("TRANSACTION_STATE=PREPARED")
                emit("TRANSACTION_IDEMPOTENT=TRUE")
                return 0
            emit("TRANSACTION_REFUSED=ID_CONFLICT")
            return 1
        if _has_l4_operation(record):
            paid_measurement = paid_inputs.verify_for_commit(record)
            check_budget()
        atomic_write_json(path, record)
        _emit_l4_paid_measurement(paid_measurement)
        emit(f"TRANSACTION_ID={txid}")
        emit("TRANSACTION_STATE=PREPARED")
        emit(f"TRANSACTION_RECORD={path}")
        return 0
    finally:
        if conn is not None:
            conn.close()


def _rollback_transaction(root, db, path, txid, record, args):
    """Withdraw an uncommitted journal while retaining any required writer lock."""
    conn = None
    state = record.get("state")
    try:
        if _has_l4_operation(record):
            conn = connect(db, root)
            begin_immediate(conn)
            _, record = transaction_load(root, txid)
            state = record.get("state")
        if state == "ROLLED_BACK":
            emit(f"TRANSACTION_ID={txid}")
            emit("TRANSACTION_STATE=ROLLED_BACK")
            emit("TRANSACTION_IDEMPOTENT=TRUE")
            return 0
        if state in {"COMMITTED", "APPLIED"}:
            emit("TRANSACTION_REFUSED=APPLIED_REQUIRES_EXPLICIT_INVERSE")
            return 1
        if state not in {"PREPARED", "CREATED", "VALIDATED"}:
            emit(f"TRANSACTION_REFUSED=STATE_{state or 'UNKNOWN'}")
            return 1
        record["state"] = "ROLLED_BACK"
        record["rolled_back_at"] = now_iso()
        record["updated_at"] = now_iso()
        record["rollback_reason"] = str(args.reason or "main rollback")
        atomic_write_json(path, record)
        emit(f"TRANSACTION_ID={txid}")
        emit("TRANSACTION_STATE=ROLLED_BACK")
        return 0
    finally:
        if conn is not None:
            conn.close()


def cmd_transaction(args: argparse.Namespace) -> int:
    """Main-only atomic/idempotent whitelist transaction for worker handoffs."""
    if not require_main_actor(args, "transaction"):
        return CLAIM_FAIL
    actor = transaction_actor(args)
    root = Path(args.root)
    db = Path(args.db)
    action = str(getattr(args, "transaction_action", "") or "").lower()
    conn: Optional[sqlite3.Connection] = None
    resources = contextlib.ExitStack()
    paid_measurement = None
    try:
        if action == "create":
            return _create_transaction(root, db, args, actor, resources)

        txid = str(args.transaction_id or "")
        path, record = transaction_load(root, txid)
        state = str(record.get("state") or "")
        combined = action == "validate-apply"
        continued = False
        window_binding = None
        if combined:
            if not _has_l4_operation(record) or record.get("transaction_id") != txid:
                raise ValueError("L4_COMBINED_REQUIRES_EXACT_TRANSACTION")
            # A restart from a durable VALIDATED/APPLYING/COMMITTED journal
            # follows ordinary cold apply/reconciliation. No prior owner survives.
            action = "validate" if state in {"PREPARED", "CREATED"} else "apply"
        if action == "validate":
            conn = connect(db, root)
            if _has_l4_operation(record):
                check_budget, paid_inputs = _l4_resources(root, conn, txid, resources)
            if combined:
                window_binding = _l4_transaction_binding(record)
                read_window = resources.enter_context(l4_snapshot.transaction_evaluation(
                    root, window_binding, check_budget=check_budget))
            acceptance_inputs = {}
            errors, handoff_hash = validation.transaction_validate_record(
                root, conn, record, acceptance_inputs=acceptance_inputs)
            if errors:
                emit("TRANSACTION_VALIDATE=FAIL")
                for error in errors:
                    emit("TRANSACTION_ERROR=" + error)
                return 1
            if _has_l4_operation(record):
                check_budget()
                begin_immediate(conn)
                _, current = transaction_load(root, txid)
                if current != record:
                    emit("TRANSACTION_REFUSED=JOURNAL_CHANGED_DURING_VALIDATION")
                    return 1
                if combined:
                    _l4_check_fence(conn, record)
                    _l4_verify_window(read_window, window_binding)
                paid_measurement = paid_inputs.verify_for_commit(record)
                check_budget()
            if state in {"VALIDATED", "COMMITTED", "APPLIED"}:
                _emit_l4_paid_measurement(paid_measurement)
                emit(f"TRANSACTION_ID={txid}")
                emit(f"TRANSACTION_STATE={state}")
                emit("TRANSACTION_IDEMPOTENT=TRUE")
                return 0
            if state not in {"PREPARED", "CREATED"}:
                emit(f"TRANSACTION_REFUSED=STATE_{state or 'UNKNOWN'}")
                return 1
            if acceptance_inputs:
                record["l4_checked_inputs"] = acceptance_inputs
            record["state"] = "VALIDATED"
            record["validated_at"] = now_iso()
            record["updated_at"] = now_iso()
            if handoff_hash:
                record["handoff_sha256"] = handoff_hash
            if not combined:
                atomic_write_json(path, record)
                _emit_l4_paid_measurement(paid_measurement)
                emit(f"TRANSACTION_ID={txid}")
                emit("TRANSACTION_STATE=VALIDATED")
                return 0
            # current was read by this SQLite writer as the exact PREPARED request.
            # Only these validation-derived fields were assigned above. Bind both sides
            # before releasing the first writer, retaining the physical guards throughout.
            validated = dict(current, state="VALIDATED", validated_at=record["validated_at"],
                             updated_at=record["updated_at"])
            if acceptance_inputs:
                validated["l4_checked_inputs"] = acceptance_inputs
            if handoff_hash:
                validated["handoff_sha256"] = handoff_hash
            if digest(record) != digest(validated) or _l4_transaction_binding(current) != window_binding:
                raise ValueError("L4_COMBINED_VALIDATION_CHANGED_REQUEST")
            validated_binding = _l4_transaction_binding(validated)
            atomic_write_json(path, validated)
            validated_journal_sha = file_sha256(path)
            checked_phase = {k: paid_measurement[k] for k in (
                "calls", "issued", "verified_independent_fallbacks", "resource_check_calls",
                "precommit_namespace_checks", "retained_inputs", "retained_setups")
                if paid_measurement and k in paid_measurement}
            conn.execute("COMMIT")
            _, record = transaction_load(root, txid)
            if digest(record) != digest(validated) or file_sha256(path) != validated_journal_sha:
                raise ValueError("L4_COMBINED_PUBLISHED_VALIDATION_CHANGED")
            check_budget()
            action, state, continued = "apply", "VALIDATED", True

        if action == "apply":
            scoped_l4 = _has_l4_operation(record)
            if scoped_l4 and state in {"APPLYING", "COMMITTED", "APPLIED"}:
                conn = connect(db, root)
                begin_immediate(conn)
                _, record = transaction_load(root, txid)
                if _already_applied(conn, root, path, record):
                    return 0
                state = str(record.get("state") or "")
            if state in {"COMMITTED", "APPLIED"}:
                _finish_projection_journal(root, path, record)
                emit(f"TRANSACTION_ID={txid}")
                emit("TRANSACTION_STATE=APPLIED")
                emit("TRANSACTION_IDEMPOTENT=TRUE")
                return 0
            if state != "VALIDATED":
                emit(f"TRANSACTION_REFUSED=STATE_{state or 'UNKNOWN'}")
                return 1
            if not continued:
                conn = connect(db, root)
            if scoped_l4:
                # Stale named inputs can be refused without loading an expensive proof graph.
                # Recheck every precondition under the writer after the heavy preflight.
                for condition in record.get("preconditions") or []:
                    ok, detail = validation.transaction_condition_ok(condition, root, conn)
                    if not ok:
                        emit("TRANSACTION_APPLY=REFUSED")
                        emit("TRANSACTION_ERROR=PRECONDITION:" + detail)
                        return 1
                if not continued:
                    check_budget, paid_inputs = _l4_resources(root, conn, txid, resources)
                    window_binding = _l4_transaction_binding(record)
                    read_window = resources.enter_context(l4_snapshot.transaction_evaluation(
                        root, window_binding, check_budget=check_budget))
            if continued:
                if (l4_snapshot.current(root.resolve()) is not read_window
                        or read_window.transaction_binding != window_binding
                        or _l4_transaction_binding(record) != validated_binding):
                    raise ValueError("L4_COMBINED_VALIDATED_OWNER_OR_INPUT_CHANGED")
                errors, handoff_hash = validation._validate_record_inputs(
                    root, conn, record, current_validation=acceptance_inputs)
            else:
                errors, handoff_hash = validation.transaction_validate_record(root, conn, record)
            if errors:
                emit("TRANSACTION_APPLY=REFUSED")
                for error in errors:
                    emit("TRANSACTION_ERROR=" + error)
                return 1
            if scoped_l4:
                check_budget()
                # Heavy correctness preflight runs outside the writer. The original
                # journal, its preconditions and every before-image are current again
                # under the same writer that performs and, if needed, restores changes.
                begin_immediate(conn)
                _, current = transaction_load(root, txid)
                if current != record:
                    request_fields = ("transaction_id", "created_at", "actor", "task_id", "attempt_id",
                                      "fencing_generation", "handoff", "expected_writes", "preconditions",
                                      "postconditions", "operations", "l4_checked_inputs")
                    if (all(current.get(k) == record.get(k) for k in request_fields)
                            and _already_applied(conn, root, path, current)):
                        return 0
                    emit("TRANSACTION_REFUSED=JOURNAL_CHANGED_DURING_PREFLIGHT")
                    return 1
                if continued and (file_sha256(path) != validated_journal_sha
                                  or _l4_transaction_binding(current) != validated_binding):
                    raise ValueError("L4_COMBINED_VALIDATED_INPUT_CHANGED_BEFORE_APPLY")
                if meta_get(conn, _commit_decision_key(txid), ""):
                    raise ValueError("TRANSACTION_DB_COMMIT_ALREADY_RECORDED")
                _l4_check_fence(conn, record)
            for condition in record.get("preconditions") or []:
                ok, detail = validation.transaction_condition_ok(condition, root, conn)
                if not ok:
                    emit("TRANSACTION_APPLY=REFUSED")
                    emit("TRANSACTION_ERROR=PRECONDITION:" + detail)
                    return 1
            touched, before_bytes = capture_transaction_files(root, record)
            task_states_before = capture_transaction_task_states(conn, record)
            record["projection_journal_before"] = capture_shared_projection(root, touched, operation="TRANSACTION:" + txid)
            if scoped_l4:
                record["commit_decision_schema"] = "SQLITE_COMMIT_RECEIPT_V1"
            transaction_prepare_journal(path, root, record, before_bytes, task_states_before)
            if not scoped_l4:
                begin_immediate(conn)
            try:
                changed, applied_ops = apply_transaction_operations(conn, root, record)
                verify_append_undo_after(root, record)
                for condition in record.get("postconditions") or []:
                    ok, detail = validation.transaction_condition_ok(condition, root, conn)
                    if not ok:
                        raise ValueError("POSTCONDITION:" + detail)
                if scoped_l4:
                    receipt_payload = _applied_receipt(root, record, before_bytes, touched, changed,
                                                       applied_ops, handoff_hash)
                    meta_set(conn, _commit_decision_key(txid), json.dumps(receipt_payload, sort_keys=True))
                    if not conn.in_transaction or transaction_load(root, txid)[1] != record:
                        raise ValueError("L4_TRANSACTION_CHANGED_BEFORE_COMMIT")
                    _l4_check_fence(conn, record)
                    final_binding = _l4_transaction_binding(record)
                    if continued and final_binding != validated_binding:
                        raise ValueError("L4_COMBINED_VALIDATED_INPUT_CHANGED_BEFORE_COMMIT")
                    _l4_verify_window(read_window, window_binding if continued else final_binding)
                    paid_measurement = paid_inputs.verify_for_commit(record)
                    if continued and paid_measurement is not None:
                        paid_measurement["validated_checkpoint"] = dict(checked_phase,
                            prepared_request_sha256=window_binding, validated_request_sha256=validated_binding,
                            validated_journal_sha256=validated_journal_sha)
                    check_budget()
                conn.execute("COMMIT")
            except Exception:
                if not scoped_l4:
                    rollback(conn)
                elif not conn.in_transaction:
                    # The DB decision determines recovery when SQLite no longer holds
                    # this writer. Never restore a before-image without ownership.
                    raise
                materialize_append_undo_backup(root, record, before_bytes)
                restore_projection_bytes(root, before_bytes)
                record["state"] = "ROLLED_BACK"
                record["rolled_back_at"] = now_iso()
                record["rollback_reason"] = "APPLY_FAILED"
                record["updated_at"] = now_iso()
                atomic_write_json(path, record)
                _finish_projection_journal(root, path, record)
                if scoped_l4:
                    rollback(conn)
                raise
            if scoped_l4:
                begin_immediate(conn)
                _, record = transaction_load(root, txid)
                if record.get("state") == "APPLYING":
                    _publish_sqlite_commit(root, path, record, receipt_payload)
                elif _already_applied(conn, root, path, record):
                    return 0
                else:
                    raise ValueError("TRANSACTION_DB_COMMIT_FINALIZATION_CONFLICT")
                _emit_l4_paid_measurement(paid_measurement)
                emit(f"TRANSACTION_ID={txid}")
                emit("TRANSACTION_STATE=COMMITTED")
                emit("TRANSACTION_RECEIPT=" + str(root / record["receipt"]))
                emit("TRANSACTION_ATOMIC=TRUE")
                return 0
            receipt_payload = _applied_receipt(
                root, record, before_bytes, touched, changed, applied_ops, handoff_hash)
            record.update({key: receipt_payload[key] for key in (
                "state", "applied_at", "handoff_sha256", "files_changed",
                "operations_applied", "ledger_hash_before", "ledger_hash_after")})
            record["updated_at"] = now_iso()
            receipt = root / "work" / "receipts" / f"{txid}.receipt.json"
            record["receipt"] = root_relative_path(root, str(receipt))
            atomic_write_json(receipt, receipt_payload)
            atomic_write_json(path, record)
            _finish_projection_journal(root, path, record)
            emit(f"TRANSACTION_ID={txid}")
            emit("TRANSACTION_STATE=COMMITTED")
            emit(f"TRANSACTION_RECEIPT={receipt}")
            emit("TRANSACTION_ATOMIC=TRUE")
            return 0

        if action == "receipt":
            emit(json.dumps(record, ensure_ascii=False, sort_keys=True))
            return 0

        if action == "rollback":
            return _rollback_transaction(root, db, path, txid, record, args)

        emit_err("transaction action must be create/validate/validate-apply/apply/receipt/rollback")
        return 1
    except (FileNotFoundError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
        emit_err(f"TRANSACTION_ERROR={type(exc).__name__}:{exc}")
        return 1
    finally:
        try:
            if conn is not None:
                conn.close()
        finally:
            resources.close()
