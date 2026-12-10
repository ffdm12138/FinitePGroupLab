"""Narrow Main operator transition for a specifically bound historical stop override.

No mathematical state or completion certificate is changed. The archived marker
and durable pending file make interruption fail closed. A rollback never
overwrites a newly created disable marker. Workers do not register this command.
"""
from __future__ import annotations
from stop_gate_state import (
    SCHEMA, MARKER, PENDING, JOURNALS, ENV_FLAGS, StopGateError,
    stop_override, _journal_path, pending_stop_gate,
)
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any

from core import (CLAIM_FAIL, atomic_write_json, emit, emit_err, now_iso, parse_iso,
                  parse_path_list, paths_conflict, require_main_actor, transaction_actor,
                  exclusive_lock_paths)
from execution_mode import execution_mode_lock
from policy import policy_sha256
from maintenance_journal import (PolicyUpdateError, _connection, _covers, _digest,
                           _json_digest, _path, _task_contract, pending_policy_update)
from store import begin_immediate, emit_event, rollback

REQUEST_SCHEMA = "STOP_GATE_RESUME_REQUEST_V1"
IDENTITY_KEYS = ("sha256", "size", "mtime_ns", "ctime_ns", "dev", "ino", "mode")
STABLE_IDENTITY_KEYS = ("sha256", "size", "mtime_ns", "dev", "ino", "mode")








import frontier_continuation as _static_frontier_continuation


def marker_identity(path: Path) -> dict:
    """Observe the same regular file before/through/after reading its bytes."""
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or path.is_symlink():
        raise StopGateError("MARKER_NOT_REGULAR_FILE")
    if st.st_size > 65536:
        raise StopGateError("MARKER_TOO_LARGE")
    with path.open("rb") as handle:
        before = os.fstat(handle.fileno())
        data = handle.read(65537)
        after = os.fstat(handle.fileno())
    final = path.lstat()
    signature = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns, x.st_mode)
    if any(signature(x) != signature(st) for x in (before, after, final)):
        raise StopGateError("MARKER_CHANGED_DURING_OBSERVATION")
    return {"sha256": _digest(data), "size": len(data), "mtime_ns": st.st_mtime_ns,
            "ctime_ns": st.st_ctime_ns, "dev": st.st_dev, "ino": st.st_ino,
            "mode": st.st_mode}




def _archive_path(root: Path, txid: str) -> Path:
    _journal_path(root, txid)
    return _path(root, JOURNALS + "/" + txid + ".marker")


def _receipt_path(root: Path, txid: str, *, undo: bool = False) -> Path:
    _journal_path(root, txid)
    return _path(root, "work/receipts/" + txid + (".rollback" if undo else "") + ".receipt.json")


def _scope_paths(txid: str) -> list[str]:
    return [MARKER, PENDING, JOURNALS,
            "work/receipts/" + txid + ".receipt.json",
            "work/receipts/" + txid + ".rollback.receipt.json"]




def _context(root: Path, request: dict) -> None:
    if request.get("schema") != REQUEST_SCHEMA or request.get("scope_id") != "FRONTIER-20261106-R2":
        raise StopGateError("REQUEST_SCHEMA_OR_SCOPE")
    if not str(request.get("reason", "")).strip():
        raise StopGateError("EXPLICIT_OPERATOR_REASON_REQUIRED")
    if pending_policy_update(root):
        raise StopGateError("POLICY_TRANSACTION_PENDING")
    if request.get("expected_policy_sha256") != policy_sha256(root):
        raise StopGateError("POLICY_SHA_MISMATCH")
    policy_scope_authorities = _static_frontier_continuation.policy_scope_authorities
    current = policy_scope_authorities(root).get("FRONTIER-20261106-R2")
    if not current or request.get("authority") != current["authority"]:
        raise StopGateError("CURRENT_R2_POLICY_AUTHORITY_REQUIRED")
    expected = {k: current[k] for k in ("activation_transaction_id", "activation_binding_sha256")}
    if request.get("policy_activation") != expected:
        raise StopGateError("POLICY_ACTIVATION_BINDING_MISMATCH")


def _owner(conn: sqlite3.Connection, request: dict, previous: dict | None = None,
           *, require_held: bool = True) -> dict:
    tid, run = request.get("task_id"), request.get("run_id")
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
    if row is None or row["state"] != "RUNNING" or row["owner_run_id"] != run:
        raise StopGateError("TASK_RUN_NOT_CURRENT_RUNNING_OWNER")
    if not str(row["task_class"]).upper().startswith("ARCHITECTURE"):
        raise StopGateError("ARCHITECTURE_TASK_REQUIRED")
    contract = _task_contract(row)
    if not str(row["target"] or contract["raw"].get("target") or "").strip():
        raise StopGateError("TASK_TARGET_REQUIRED")
    required = _scope_paths(request["transaction_id"])
    granted = parse_path_list(row["write_set"])
    held = [str(x[0]) for x in conn.execute(
        "SELECT path FROM leases WHERE exclusive=1 AND task_id=? AND run_id=?", (tid, run))]
    if not all(_covers(granted, p) for p in required):
        raise StopGateError("STOP_GATE_WRITE_SCOPE_REQUIRED")
    if require_held and not all(_covers(held, p) for p in required):
        raise StopGateError("CURRENT_STOP_GATE_WRITE_LEASE_REQUIRED")
    others = [str(x[0]) for x in conn.execute(
        "SELECT path FROM leases WHERE exclusive=1 AND NOT(task_id=? AND run_id=?)", (tid, run))]
    if paths_conflict(required, others):
        raise StopGateError("CONFLICTING_STOP_GATE_LEASE")
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (tid,)).fetchone()
    generation, attempt = (int(fence[0]), str(fence[1])) if fence else (0, "")
    if row["owner_role"] == "CHILD_WORKER":
        leases = conn.execute("SELECT expires_at,fencing_generation,attempt_id,worker_id FROM worker_leases "
                              "WHERE task_id=? AND run_id=? AND state='ACTIVE'", (tid, run)).fetchall()
        live = [x for x in leases if parse_iso(str(x[0])) is not None
                and parse_iso(str(x[0])) > datetime.now(timezone.utc) and int(x[1]) == generation]
        if generation == 0 and not attempt:
            identities = {(str(x[2]), str(x[3])) for x in live}
            if len(identities) != 1 or not next(iter(identities))[0]:
                raise StopGateError("CURRENT_WORKER_LEASE_REQUIRED")
            attempt, _ = next(iter(identities))
        if not attempt or not any(str(x[2]) == attempt for x in live):
            raise StopGateError("CURRENT_WORKER_LEASE_REQUIRED")
    elif row["owner_role"] != "MAIN_INLINE":
        raise StopGateError("KNOWN_EXECUTOR_ROLE_REQUIRED")
    binding = {"task_id": tid, "run_id": run, "fencing_generation": generation,
               "attempt_id": attempt, "task_contract_sha256": _json_digest(contract),
               "write_set_sha256": _digest(str(row["write_set"]).encode())}
    if previous is not None and binding != previous:
        raise StopGateError("TASK_AUTHORITY_CHANGED")
    return binding


def _acquire_omitted_scopes(root: Path, conn: sqlite3.Connection, request: dict,
                            owner: dict, request_sha256: str, identity: dict) -> dict:
    """Acquire only two required scopes omitted by canonical claim filtering.

    This is part of real Main prepare under execution_mode_lock. The full
    original lease guard remains mandatory after this audited transaction.
    """
    begin_immediate(conn)
    try:
        _context(root, request)
        current = _owner(conn, request, owner, require_held=False)
        if marker_identity(root / MARKER) != identity:
            raise StopGateError("MARKER_CAS_MISMATCH")
        reason = stop_override(root, include_marker=False, include_pending=False)
        if reason:
            raise StopGateError("EXPLICIT_STOP_OVERRIDE:" + reason)
        tid, run = request["task_id"], request["run_id"]
        held = [str(x[0]) for x in conn.execute(
            "SELECT path FROM leases WHERE exclusive=1 AND task_id=? AND run_id=?", (tid, run))]
        missing = [p for p in _scope_paths(request["transaction_id"]) if not _covers(held, p)]
        row = conn.execute("SELECT write_set FROM tasks WHERE task_id=?", (tid,)).fetchone()
        ordinary = exclusive_lock_paths(parse_path_list(row["write_set"]))
        if any(p not in {MARKER, JOURNALS} or _covers(ordinary, p) for p in missing):
            raise StopGateError("CURRENT_STOP_GATE_WRITE_LEASE_REQUIRED")
        # A conflicting active grant can be real even when its directory lease
        # was filtered out by generic claim. No parent-task exemption exists.
        for other in conn.execute(
                "SELECT task_id,write_set FROM tasks "
                "WHERE state IN ('CLAIMED','RUNNING') AND task_id != ?", (tid,)):
            overlap = [p for p in parse_path_list(other["write_set"])
                       if paths_conflict([p], missing)]
            if overlap:
                raise StopGateError("ACTIVE_TASK_STOP_GATE_SCOPE_CONFLICT:"
                                    + str(other["task_id"]) + ":" + ",".join(overlap))
        for rel in missing:
            conn.execute("INSERT INTO leases(path,task_id,run_id,exclusive,acquired_at) VALUES(?,?,?,?,?)",
                         (rel, tid, run, 1, now_iso()))
        _owner(conn, request, current)
        if missing:
            emit_event(conn, "ARCHITECTURE_TRANSACTION", task_id=tid, run_id=run,
                payload={"operation": "ACQUIRE_STOP_GATE_SCOPES",
                         "transaction_id": request["transaction_id"],
                         "acquired_paths": missing, "owner_binding": current,
                         "request_sha256": request_sha256,
                         "authority": request["authority"],
                         "policy_activation": request["policy_activation"],
                         "before_identity": identity,
                         "reason": "Two required scopes omitted by canonical exclusive_lock_paths"})
        conn.execute("COMMIT")
        return current
    except Exception:
        rollback(conn)
        raise


def _bound(record: dict) -> dict:
    return {k: record[k] for k in ("request", "request_file_sha256", "owner_binding",
                                  "before_identity", "before_base64", "archive_path")}


def _save(path: Path, record: dict, state: str, **updates: Any) -> None:
    record.update(state=state, updated_at=now_iso(), **updates)
    record["journal_sha256"] = _json_digest({k: v for k, v in record.items() if k != "journal_sha256"})
    atomic_write_json(path, record)


def _read(root: Path, txid: str) -> tuple[Path, dict]:
    path = _journal_path(root, txid)
    record = json.loads(path.read_text(encoding="utf-8"))
    if record.get("schema") != SCHEMA or record.get("transaction_id") != txid:
        raise StopGateError("JOURNAL_SCHEMA_OR_ID")
    if record.get("binding_sha256") != _json_digest(_bound(record)):
        raise StopGateError("JOURNAL_BINDING_MISMATCH")
    if record.get("journal_sha256") != _json_digest({k: v for k, v in record.items() if k != "journal_sha256"}):
        raise StopGateError("JOURNAL_DIGEST_MISMATCH")
    before = base64.b64decode(record["before_base64"], validate=True)
    if _digest(before) != record["before_identity"]["sha256"] or len(before) != record["before_identity"]["size"]:
        raise StopGateError("BEFORE_IMAGE_CORRUPT")
    if record["before_identity"] != record["request"]["expected_marker"]:
        raise StopGateError("MARKER_BINDING_MISMATCH")
    if (root / record["archive_path"]).resolve() != _archive_path(root, txid):
        raise StopGateError("ARCHIVE_PATH_MISMATCH")
    return path, record


def _pending(root: Path, record: dict, phase: str) -> None:
    atomic_write_json(root / PENDING, {"schema": SCHEMA, "transaction_id": record["transaction_id"],
        "binding_sha256": record["binding_sha256"], "phase": phase, "updated_at": now_iso()})


def _pending_check(root: Path, record: dict) -> None:
    pending = pending_stop_gate(root)
    if pending and pending != record["transaction_id"]:
        raise StopGateError("OTHER_PENDING_STOP_GATE_TRANSACTION")
    if pending:
        value = json.loads((root / PENDING).read_text(encoding="utf-8"))
        if value.get("binding_sha256") != record["binding_sha256"]:
            raise StopGateError("PENDING_BINDING_MISMATCH")


def _event(conn: sqlite3.Connection, record: dict, phase: str) -> int:
    req = record["request"]
    begin_immediate(conn)
    try:
        eid = emit_event(conn, "ARCHITECTURE_TRANSACTION", task_id=req["task_id"], run_id=req["run_id"],
            payload={"operation": "STOP_GATE_OPERATOR_RESUME", "phase": phase,
                     "transaction_id": record["transaction_id"], "binding_sha256": record["binding_sha256"],
                     "authority": req["authority"], "policy_activation": req["policy_activation"],
                     "recovery_authority": record.get("recovery_authority")})
        conn.execute("COMMIT")
        return eid
    except Exception:
        rollback(conn)
        raise


def _write_receipt(root: Path, record: dict, *, undo: bool = False) -> None:
    path = _receipt_path(root, record["transaction_id"], undo=undo)
    value = {"schema": SCHEMA, "transaction_id": record["transaction_id"], "state": record["state"],
             "binding_sha256": record["binding_sha256"], "request_sha256": record["request_file_sha256"],
             "event_id": record["event_id"], "authority": record["request"]["authority"],
             "policy_activation": record["request"]["policy_activation"],
             "before_identity": record["before_identity"], "archive_path": record["archive_path"],
             "updated_at": record["updated_at"], "restoration": record.get("restoration")}
    if path.exists():
        if json.loads(path.read_text(encoding="utf-8")) != value:
            raise StopGateError("RECEIPT_ALREADY_EXISTS_DIFFERENT")
    else:
        atomic_write_json(path, value)


def _verify_terminal_event(conn: sqlite3.Connection, record: dict) -> None:
    if record["state"] not in {"COMMITTED", "ROLLED_BACK"}:
        return
    row = conn.execute("SELECT event_type,task_id,run_id,payload FROM events WHERE event_id=?",
                       (record.get("event_id"),)).fetchone()
    if row is None:
        raise StopGateError("TERMINAL_AUDIT_EVENT_MISSING")
    payload = json.loads(row["payload"])
    if (row["event_type"] != "ARCHITECTURE_TRANSACTION"
        or row["task_id"] != record["request"]["task_id"]
        or row["run_id"] != record["request"]["run_id"]
        or payload.get("operation") != "STOP_GATE_OPERATOR_RESUME"
        or payload.get("phase") != record["state"]
        or payload.get("binding_sha256") != record["binding_sha256"]):
        raise StopGateError("TERMINAL_AUDIT_EVENT_MISMATCH")


def _committed_check(root: Path, record: dict) -> None:
    if (root / MARKER).exists():
        raise StopGateError("NEW_DISABLE_MARKER_PRESENT")
    if _receipt_path(root, record["transaction_id"], undo=True).exists():
        raise StopGateError("ROLLBACK_RECEIPT_SUPERSEDES_COMMIT")
    current = marker_identity(root / record["archive_path"])
    if current != record.get("archive_identity"):
        raise StopGateError("ARCHIVE_IDENTITY_DRIFT")
    receipt_path = _receipt_path(root, record["transaction_id"])
    if not receipt_path.exists() and pending_stop_gate(root) != record["transaction_id"]:
        raise StopGateError("COMMIT_RECEIPT_MISSING_NO_PENDING_RECOVERY")
    # The caller has verified the real terminal SQLite event. An interrupted
    # commit may finish the missing identical receipt only while its own durable
    # pending marker remains; an existing receipt must match every field.
    _write_receipt(root, record)


def _resume(root: Path, conn: sqlite3.Connection, path: Path, record: dict) -> None:
    reason = stop_override(root, include_marker=False, include_pending=False)
    if reason:
        raise StopGateError("EXPLICIT_STOP_OVERRIDE:" + reason)
    _pending_check(root, record)
    if record["state"] == "COMMITTED":
        _committed_check(root, record)
        (root / PENDING).unlink(missing_ok=True)
        return
    if record["state"] != "PREPARED":
        raise StopGateError("RESUME_REQUIRES_PREPARED_OR_ROLLBACK_RECOVERY")
    marker, archive = root / MARKER, root / record["archive_path"]
    if marker_identity(marker) != record["before_identity"]:
        raise StopGateError("MARKER_CAS_MISMATCH")
    if archive.exists():
        raise StopGateError("ARCHIVE_ALREADY_EXISTS")
    _save(path, record, "RESUMING")
    _pending(root, record, "RESUMING")
    # The marker is moved intact. Pending override remains authoritative throughout.
    os.rename(marker, archive)
    observed = marker_identity(archive)
    _save(path, record, "RESUMING", archive_identity=observed)
    if any(observed[k] != record["before_identity"][k] for k in STABLE_IDENTITY_KEYS):
        raise StopGateError("MARKER_REPLACED_DURING_ARCHIVE_REQUIRES_ROLLBACK")
    reason = stop_override(root, include_pending=False)
    if reason:
        raise StopGateError("NEW_STOP_OVERRIDE_DURING_RESUME:" + reason)
    eid = _event(conn, record, "COMMITTED")
    _save(path, record, "COMMITTED", event_id=eid)
    _write_receipt(root, record)
    (root / PENDING).unlink()


def _rollback(root: Path, conn: sqlite3.Connection, path: Path, record: dict) -> None:
    _pending_check(root, record)
    previous = record["state"]
    if previous == "ROLLED_BACK":
        # A crash may occur after the durable rollback journal/audit commit but
        # before its receipt. Recreate only the identical bound receipt.
        _write_receipt(root, record, undo=True)
        (root / PENDING).unlink(missing_ok=True)
        return
    if previous not in {"PREPARED", "RESUMING", "COMMITTED", "ROLLING_BACK"}:
        raise StopGateError("INVALID_ROLLBACK_STATE")
    archive, marker = root / record["archive_path"], root / MARKER
    restore = archive.exists()
    # A PREPARED cancellation has changed no marker and must preserve later updates.
    if previous == "PREPARED" and restore:
        raise StopGateError("UNEXPECTED_ARCHIVE_BEFORE_RESUME")
    already_linked = False
    if restore and marker.exists():
        if previous == "ROLLING_BACK" and os.path.samefile(archive, marker):
            already_linked = True
        else:
            raise StopGateError("NEW_DISABLE_MARKER_ROLLBACK_NO_OVERWRITE")
    record["recovery_authority"] = {"kind": "ACTUAL_MAIN_JOURNAL_ROLLBACK",
        "at": now_iso(), "original_owner_binding": record["owner_binding"],
        "original_live_lease_not_impersonated": True}
    _save(path, record, "ROLLING_BACK", rollback_from=previous)
    _pending(root, record, "ROLLING_BACK")
    restoration = {"marker_mutated": False, "prepared_cancel": previous == "PREPARED"}
    if restore:
        observed = marker_identity(archive)
        bound_archive = record.get("archive_identity")
        compare_keys = STABLE_IDENTITY_KEYS if already_linked else IDENTITY_KEYS
        if bound_archive is not None and any(observed[k] != bound_archive[k] for k in compare_keys):
            raise StopGateError("ARCHIVE_IDENTITY_DRIFT")
        # Atomic create-if-absent: no overwrite even if a new flag arrives now.
        # After interruption, the identical archive inode may already be linked.
        if not already_linked:
            os.link(archive, marker)
        restored = marker_identity(marker)
        restoration = {"marker_mutated": not already_linked,
                       "method": "already_linked_archive" if already_linked else "exclusive_hardlink",
                       "restored_identity": restored,
                       "historical_identity_matches": all(
                           restored[k] == record["before_identity"][k] for k in STABLE_IDENTITY_KEYS),
                       "archived_override_preserved": True}
    elif previous != "PREPARED":
        if not marker.exists() or marker_identity(marker) != record["before_identity"]:
            raise StopGateError("NO_KNOWN_MARKER_OR_ARCHIVE_TO_RECOVER")
    eid = _event(conn, record, "ROLLED_BACK")
    _save(path, record, "ROLLED_BACK", event_id=eid, restoration=restoration)
    _write_receipt(root, record, undo=True)
    (root / PENDING).unlink()


def cmd_stop_gate_control(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "stop_gate_control") or transaction_actor(args) != "main":
        emit_err("STOP_GATE_CONTROL_REFUSED=EXPLICIT_MAIN_ACTOR_REQUIRED")
        return CLAIM_FAIL
    root, db = Path(args.root).resolve(), Path(args.db).resolve()
    action = args.stop_gate_action
    conn = None
    try:
        if action == "status":
            marker = root / MARKER
            emit(json.dumps({"schema": SCHEMA, "effective_override": stop_override(root),
                "marker": marker_identity(marker) if marker.exists() else None,
                "pending": pending_stop_gate(root), "environment": {k: os.environ.get(k) for k in ENV_FLAGS},
                "mathematical_completion_claimed": False}, sort_keys=True))
            return 0
        with execution_mode_lock(root):
            conn = _connection(root, db)
            if action == "prepare":
                if pending_stop_gate(root):
                    raise StopGateError("PENDING_STOP_GATE_TRANSACTION")
                rel = str(args.request_file)
                if not rel.startswith("work/"):
                    raise StopGateError("REQUEST_OUTSIDE_WORK")
                raw = _path(root, rel).read_bytes()
                if len(raw) > 65536 or _digest(raw) != args.request_sha256:
                    raise StopGateError("REQUEST_SIZE_OR_SHA_MISMATCH")
                request = json.loads(raw)
                path = _journal_path(root, str(request.get("transaction_id", "")))
                _context(root, request)
                if path.exists():
                    owner = _owner(conn, request)
                    _, record = _read(root, request["transaction_id"])
                    if record["request"] != request or record["owner_binding"] != owner:
                        raise StopGateError("TRANSACTION_ID_CONFLICT")
                    if record["state"] == "COMMITTED":
                        _verify_terminal_event(conn, record)
                        _committed_check(root, record)
                    elif record["state"] != "PREPARED":
                        raise StopGateError("EXISTING_TRANSACTION_TERMINAL_OR_INTERRUPTED")
                    elif marker_identity(root / MARKER) != record["before_identity"]:
                        raise StopGateError("MARKER_CAS_MISMATCH")
                    emit("STOP_GATE_CONTROL_IDEMPOTENT=TRUE")
                else:
                    owner = _owner(conn, request, require_held=False)
                    reason = stop_override(root, include_marker=False, include_pending=False)
                    if reason:
                        raise StopGateError("EXPLICIT_STOP_OVERRIDE:" + reason)
                    identity = marker_identity(root / MARKER)
                    if set(request.get("expected_marker", {})) != set(IDENTITY_KEYS) or identity != request["expected_marker"]:
                        raise StopGateError("MARKER_CAS_MISMATCH")
                    before = (root / MARKER).read_bytes()
                    if _digest(before) != identity["sha256"]:
                        raise StopGateError("MARKER_CHANGED_DURING_PREPARE")
                    owner = _acquire_omitted_scopes(root, conn, request, owner, _digest(raw), identity)
                    record = {"schema": SCHEMA, "transaction_id": request["transaction_id"],
                        "request": request, "request_file_sha256": _digest(raw), "owner_binding": owner,
                        "before_identity": identity, "before_base64": base64.b64encode(before).decode(),
                        "archive_path": _archive_path(root, request["transaction_id"]).relative_to(root).as_posix(),
                        "created_at": now_iso()}
                    record["binding_sha256"] = _json_digest(_bound(record))
                    _save(path, record, "PREPARED")
                    eid = _event(conn, record, "PREPARED")
                    _save(path, record, "PREPARED", event_id=eid)
            else:
                path, record = _read(root, args.transaction_id)
                if args.expected_binding_sha256 != record["binding_sha256"]:
                    raise StopGateError("REVIEWED_BINDING_SHA_MISMATCH")
                _context(root, record["request"])
                _verify_terminal_event(conn, record)
                if action == "resume":
                    _owner(conn, record["request"], record["owner_binding"])
                    _resume(root, conn, path, record)
                elif action == "rollback":
                    _rollback(root, conn, path, record)
                else:
                    raise StopGateError("UNKNOWN_ACTION")
            emit("STOP_GATE_CONTROL_ID=" + record["transaction_id"])
            emit("STOP_GATE_CONTROL_STATE=" + record["state"])
            emit("STOP_GATE_CONTROL_BINDING_SHA256=" + record["binding_sha256"])
            emit("STOP_GATE_CURRENT_OVERRIDE=" + stop_override(root))
            return 0
    except (StopGateError, PolicyUpdateError, OSError, ValueError, KeyError, TypeError,
            RuntimeError, sqlite3.Error) as exc:
        if conn is not None:
            rollback(conn)
        emit_err("STOP_GATE_CONTROL_REFUSED=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
