#!/usr/bin/env python3
"""Main-only, journaled update of the two R2 research permission flags.

Canonical TOML replacement is atomic.  SQLite projections and generated files
form a recoverable transaction, not an imaginary multi-filesystem ACID commit.
A durable pending marker blocks new Main mutations until commit/recovery.
Existing leases, mathematical gates, fixed scopes and capacity values are never
rewritten. Worker entrypoints do not register this command.
"""
from __future__ import annotations
import build_resource_native as resource_native

from projections import cmd_policy_regenerate

from projection_journal import (
    _projection_ledger,
    capture_shared_projection,
    commit_shared_projection,
    shared_projection_manifest_path,
)

import argparse
import base64
import contextlib
import io
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

from core import (
    CLAIM_FAIL, EXECUTION_MATH_POLICY_SHA256_META, EXECUTION_POLICY_SHA256_META,
    EXECUTION_TRANSITION_STATE_META, atomic_write_bytes, atomic_write_json,
    emit, emit_err, now_iso, parse_iso, parse_path_list, paths_conflict,
    require_main_actor, transaction_actor,
)
from execution_mode import execution_mode_lock
from policy import load_policy, math_policy_sha256, policy_sha256
from store import begin_immediate, emit_event, meta_get, meta_set, rollback
import build_resources as resources
import stage_policy

# Preserve the established policy_update helper interface while readers
# depend directly on its lower journal/codec owner.
from maintenance_journal import (
    SCHEMA,
    REQUEST_SCHEMA,
    ALLOWLIST,
    PENDING_REL,
    JOURNAL_DIR,
    PROJECTION_FILES,
    PROJECTION_DIRS,
    PolicyUpdateError,
    _digest,
    _json_digest,
    _path,
    _journal_path,
    pending_policy_update,
    _connection,
    _covers,
    _task_contract,
    _replacement,
    _read_journal,
)

POLICY_REL = "config/coordinator.toml"
AUTHORITY_PATHS = frozenset({
    "THUNDER_GOAL_6PRO_R2_20261106.md", "docs/reference/program-goal-prompt.md",
})
TOUCHED_SCOPES = (POLICY_REL, *PROJECTION_FILES, *PROJECTION_DIRS)
TERMINAL = frozenset({"COMMITTED", "ROLLED_BACK"})


def _idle_guard(conn: sqlite3.Connection, task_id: str, run_id: str) -> None:
    held = list(conn.execute("SELECT path,task_id,run_id FROM leases WHERE exclusive=1"))
    others = [str(x["path"]) for x in held
              if (x["task_id"], x["run_id"]) != (task_id, run_id)]
    if paths_conflict(list(TOUCHED_SCOPES), others):
        raise PolicyUpdateError("CONFLICTING_POLICY_OR_PROJECTION_LEASE")
    if str(meta_get(conn, EXECUTION_TRANSITION_STATE_META, "STABLE")) not in {"", "STABLE"}:
        raise PolicyUpdateError("MODE_TRANSITION_PENDING")
    if conn.execute(
        "SELECT 1 FROM builds WHERE state IN ('QUEUED','DEFERRED','RUNNING') "
        "OR tokens>0 LIMIT 1"
    ).fetchone():
        raise PolicyUpdateError("BUILD_QUEUE_OR_TOKEN_BUSY")
    for other in conn.execute(
        "SELECT task_id,write_set FROM tasks WHERE state IN ('CLAIMED','RUNNING') AND task_id!=?",
        (task_id,),
    ):
        if paths_conflict(parse_path_list(other["write_set"]), ["FinitePGroups"]):
            raise PolicyUpdateError("PRODUCTION_PROOF_LEASE_BUSY")


def _authority(root: Path, request: dict) -> dict:
    authority = request.get("authority")
    if not isinstance(authority, dict) or set(authority) != {"path", "sha256"}:
        raise PolicyUpdateError("EXACT_AUTHORITY_REFERENCE_REQUIRED")
    rel = str(authority["path"])
    if _digest(_path(root, rel).read_bytes()) != authority["sha256"]:
        raise PolicyUpdateError("AUTHORITY_SHA_MISMATCH")
    return authority


def _owner(conn: sqlite3.Connection, root: Path, request: dict,
           *, previous_binding: dict | None = None) -> dict:
    tid, run = request.get("task_id"), request.get("run_id")
    if not isinstance(tid, str) or not tid or not isinstance(run, str) or not run:
        raise PolicyUpdateError("TASK_RUN_REQUIRED")
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
    if row is None or row["state"] != "RUNNING" or row["owner_run_id"] != run:
        raise PolicyUpdateError("TASK_RUN_NOT_CURRENT_RUNNING_OWNER")
    if not str(row["task_class"]).upper().startswith("ARCHITECTURE"):
        raise PolicyUpdateError("ARCHITECTURE_TASK_REQUIRED")
    contract = _task_contract(row)
    if not str(row["target"] or contract["raw"].get("target") or "").strip():
        raise PolicyUpdateError("TASK_TARGET_REQUIRED")
    if not _covers(parse_path_list(row["write_set"]), POLICY_REL):
        raise PolicyUpdateError("POLICY_WRITE_SCOPE_REQUIRED")
    held = conn.execute("SELECT path FROM leases WHERE exclusive=1 AND task_id=? AND run_id=?",
                        (tid, run)).fetchall()
    if not _covers([str(x[0]) for x in held], POLICY_REL):
        raise PolicyUpdateError("CURRENT_POLICY_WRITE_LEASE_REQUIRED")
    _idle_guard(conn, tid, run)
    if tid == stage_policy.R126_RESOURCE_TASK:
        state = stage_policy.current_stage(conn, root)
        if not stage_policy.dispatch_allowed(state, root, row):
            raise PolicyUpdateError("R126_COMMITTED_CARD_REQUIRED")
        if row["owner_role"] != "CHILD_WORKER" or POLICY_REL not in [x[0] for x in held]:
            raise PolicyUpdateError("R126_EXACT_WORKER_POLICY_LEASE_REQUIRED")
        for dependency in json.loads(row["depends_on"]):
            paid = conn.execute("SELECT state FROM tasks WHERE task_id=?", (dependency,)).fetchone()
            if not paid or paid[0] != "DONE":
                raise PolicyUpdateError("R126_UNPAID_POLICY_DEPENDENCY")
    fence = conn.execute(
        "SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?", (tid,)
    ).fetchone()
    generation, attempt = (int(fence[0]), str(fence[1])) if fence else (0, "")
    if row["owner_role"] == "CHILD_WORKER":
        from datetime import datetime, timezone
        leases = conn.execute(
            "SELECT expires_at,fencing_generation,attempt_id,worker_id FROM worker_leases "
            "WHERE task_id=? AND run_id=? AND state='ACTIVE'", (tid, run)
        ).fetchall()
        live = [x for x in leases if parse_iso(str(x[0])) is not None
                and parse_iso(str(x[0])) > datetime.now(timezone.utc)
                and int(x[1]) == generation]
        if generation == 0 and not attempt:
            # issue_worker_lease gives the initial attempt its identity without
            # creating task_fencing; bind that actual unique live lease identity.
            identities = {(str(x[2]), str(x[3])) for x in live}
            if len(identities) != 1 or not next(iter(identities))[0]:
                raise PolicyUpdateError("CURRENT_WORKER_LEASE_REQUIRED")
            attempt, _worker = next(iter(identities))
        if not attempt or not any(str(x[2]) == attempt for x in live):
            raise PolicyUpdateError("CURRENT_WORKER_LEASE_REQUIRED")
    elif row["owner_role"] != "MAIN_INLINE":
        raise PolicyUpdateError("KNOWN_EXECUTOR_ROLE_REQUIRED")
    if tid == stage_policy.R126_RESOURCE_TASK:
        current = conn.execute(
            "SELECT lease_id,worker_id,issued_at FROM worker_leases WHERE task_id=? AND run_id=? "
            "AND attempt_id=? AND fencing_generation=? AND state='ACTIVE' "
            "AND coalesce(invalidated_at,'')=''", (tid,run,attempt,generation)).fetchall()
        if len(current) != 1:
            raise PolicyUpdateError("R126_CURRENT_WORKER_LEASE_REQUIRED")
        unique_first = (generation == 0 and conn.execute(
            "SELECT count(*) FROM worker_leases WHERE task_id=?", (tid,)).fetchone()[0] == 1)
        seats = conn.execute(
            "SELECT s.slot_id,o.outbox_id FROM agent_slots s JOIN spawn_outbox o ON o.slot_id=s.slot_id "
            "WHERE s.task_id=? AND s.state='HELD' AND s.holder=? AND o.task_id=s.task_id "
            "AND o.host_actor_id=s.holder AND o.state='ACKED' AND o.acked_at>=o.created_at "
            "AND o.created_at>=? AND (o.attempt_id=? OR (? AND coalesce(o.attempt_id,'')=''))",
            (tid, current[0]["worker_id"], current[0]["issued_at"], attempt, unique_first)).fetchall()
        if len(seats) != 1:
            raise PolicyUpdateError("R126_CURRENT_ACKED_SLOT_REQUIRED")
    binding = {
        "task_id": tid, "run_id": run, "fencing_generation": generation,
        "attempt_id": attempt, "task_contract_sha256": _json_digest(contract),
        "write_set_sha256": _digest(str(row["write_set"]).encode("utf-8")),
    }
    if tid == stage_policy.R126_RESOURCE_TASK:
        binding.update(worker_lease_id=current[0]["lease_id"], worker_id=current[0]["worker_id"],
                       slot_id=seats[0]["slot_id"], outbox_id=seats[0]["outbox_id"])
    if previous_binding is not None and binding != previous_binding:
        raise PolicyUpdateError("TASK_AUTHORITY_CHANGED")
    authority = request.get("authority")
    if not isinstance(authority, dict) or set(authority) != {"path", "sha256"}:
        raise PolicyUpdateError("EXACT_AUTHORITY_REFERENCE_REQUIRED")
    rel = str(authority["path"])
    if tid == stage_policy.R126_RESOURCE_TASK and rel != (
            "docs/exec-plans/active/2026-11-22-r126-no-wallclock-resource-and-native-resume.md"):
        raise PolicyUpdateError("R126_EXACT_REQUIREMENT_AUTHORITY_REQUIRED")
    if rel not in AUTHORITY_PATHS and not _covers(parse_path_list(row["read_set"]), rel):
        raise PolicyUpdateError("AUTHORITY_OUTSIDE_CONTRACT_READ_SCOPE")
    _authority(root, request)
    return binding


def _recovery_authority(conn: sqlite3.Connection, root: Path, record: dict) -> dict:
    # Main repairs its own durable incomplete transaction, without impersonating
    # an expired worker or claiming that its execution lease is still current.
    if pending_policy_update(root) != record["transaction_id"]:
        raise PolicyUpdateError("RECOVERY_REQUIRES_MATCHING_PENDING_TRANSACTION")
    if record["state"] not in {"APPLYING", "ROLLING_BACK", "COMMITTED"}:
        raise PolicyUpdateError("RECOVERY_REQUIRES_INCOMPLETE_TRANSACTION")
    request = record["request"]
    _authority(root, request)
    _idle_guard(conn, request["task_id"], request["run_id"])
    row = conn.execute("SELECT state,owner_run_id FROM tasks WHERE task_id=?",
                       (request["task_id"],)).fetchone()
    return {"kind": "MAIN_JOURNAL_RECOVERY", "actor": "main", "at": now_iso(),
            "journal_binding_sha256": record["binding_sha256"],
            "authority": request["authority"],
            "original_task_state": row["state"] if row else "MISSING",
            "current_owner_run_id": row["owner_run_id"] if row else ""}


def _pid_dead(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        dll.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        dll.OpenProcess.restype = wintypes.HANDLE
        dll.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        dll.WaitForSingleObject.restype = wintypes.DWORD
        dll.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = dll.OpenProcess(0x00100000, False, pid)
        if not handle:
            return ctypes.get_last_error() == 87  # invalid PID, not access denied
        try:
            return dll.WaitForSingleObject(handle, 0) == 0
        finally:
            dll.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def _recover_orphan_lock(root: Path, db: Path, args: argparse.Namespace) -> None:
    expected = getattr(args, "orphan_lock_sha256", None)
    if not expected:
        return
    if args.policy_action != "recover":
        raise PolicyUpdateError("ORPHAN_LOCK_RECOVERY_ONLY")
    path, record = _read_journal(root, args.transaction_id)
    if policy_sha256(root) != args.expected_sha256:
        raise PolicyUpdateError("POLICY_SHA_MISMATCH")
    conn = _connection(root, db)
    try:
        _recovery_authority(conn, root, record)
    finally:
        conn.close()
    lock = root / ".coord/execution_mode_transition.lock"
    raw = lock.read_bytes()
    if _digest(raw) != expected or not _pid_dead(int(json.loads(raw)["pid"])):
        raise PolicyUpdateError("ORPHAN_LOCK_CAS_OR_LIVENESS_REFUSED")
    saved = path.with_name(record["transaction_id"] + ".orphan-lock." + expected + ".json")
    if saved.exists():
        raise PolicyUpdateError("ORPHAN_LOCK_EVIDENCE_ALREADY_EXISTS")
    if lock.read_bytes() != raw:
        raise PolicyUpdateError("ORPHAN_LOCK_CHANGED")
    os.replace(lock, saved)
    if saved.read_bytes() != raw:
        raise PolicyUpdateError("ORPHAN_LOCK_CHANGED_DURING_RECOVERY")
    record["orphan_lock_evidence"] = saved.relative_to(root).as_posix()
    _save(path, record, record["state"])


def _snapshots(root: Path) -> dict[str, str | None]:
    paths = set(PROJECTION_FILES)
    for rel in PROJECTION_DIRS:
        base = _path(root, rel)
        if base.exists():
            paths.update(p.relative_to(root).as_posix() for p in base.iterdir() if p.is_file())
    return {rel: base64.b64encode(_path(root, rel).read_bytes()).decode("ascii")
            if _path(root, rel).is_file() else None for rel in sorted(paths)}


def _restore_projections(root: Path, snapshots: dict) -> None:
    # Only the explicitly guarded generated directories can acquire new files.
    for rel in PROJECTION_DIRS:
        base = _path(root, rel)
        if base.exists():
            for p in base.iterdir():
                if p.is_file() and p.relative_to(root).as_posix() not in snapshots:
                    p.unlink()
    for rel, encoded in snapshots.items():
        p = _path(root, rel)
        if encoded is None:
            p.unlink(missing_ok=True)
        else:
            atomic_write_bytes(p, base64.b64decode(encoded, validate=True))


def _save(path: Path, record: dict, state: str, **changes: Any) -> None:
    record.update(state=state, updated_at=now_iso(), **changes)
    atomic_write_json(path, record)


def _set_hashes(conn: sqlite3.Connection, root: Path) -> None:
    meta_set(conn, EXECUTION_POLICY_SHA256_META, policy_sha256(root))
    meta_set(conn, EXECUTION_MATH_POLICY_SHA256_META, math_policy_sha256(load_policy(root)))


def _request_updates(request: dict) -> dict:
    if request.get("schema") == resources.POLICY_REQUEST_SCHEMA:
        return {resource_native.SECTION: request["resource_policy"]}
    return request["updates"]


def _event(conn: sqlite3.Connection, record: dict, phase: str) -> int:
    req = record["request"]
    return emit_event(
        conn, "ARCHITECTURE_TRANSACTION", task_id=req["task_id"], run_id=req["run_id"],
        payload={"operation": ("BUILD_RESOURCE_POLICY_UPDATE" if req.get("schema") == resources.POLICY_REQUEST_SCHEMA
                               else "RESEARCH_POLICY_UPDATE"), "phase": phase,
                 "transaction_id": record["transaction_id"],
                 "before_sha256": record["before_sha256"],
                 "after_sha256": record["after_sha256"], "updates": _request_updates(req),
                 "recovery_authority": record.get("recovery_authority")},
    )


def _regenerate(root: Path, db: Path) -> str:
    args = argparse.Namespace(root=str(root), db=str(db), actor="main", _control_plane="main")
    log = io.StringIO()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        rc = cmd_policy_regenerate(args)
    if rc:
        raise PolicyUpdateError("PROJECTION_REGENERATION_FAILED:" + log.getvalue()[-600:])
    return log.getvalue()


def _projection_hashes(snapshots: dict) -> dict:
    return {p: _digest(base64.b64decode(b)) if b is not None else None
            for p, b in snapshots.items()}


def _finish_policy_projection(root: Path, record: dict, *, rolled_back: bool = False) -> None:
    capture = record.get("projection_rollback_before") if rolled_back else None
    capture = capture or record.get("projection_journal_before")
    if capture is None:
        return  # Legacy policy receipts retain their original provenance.
    expected = {POLICY_REL: record["before_sha256"] if rolled_back else record["after_sha256"]}
    if not rolled_back:
        receipt = json.loads((root / "work/receipts" / (record["transaction_id"] + ".receipt.json")).read_text(encoding="utf-8"))
        if (not isinstance(receipt, dict) or receipt.get("state") != "COMMITTED" or receipt.get("transaction_id") != record["transaction_id"]
                or receipt.get("binding_sha256") != record["binding_sha256"]
                or receipt.get("before_sha256") != record["before_sha256"]
                or receipt.get("after_sha256") != record["after_sha256"]
                or receipt.get("event_id") != record.get("event_id")):
            raise PolicyUpdateError("PROJECTION_COMMIT_RECEIPT_MISMATCH")
    expected.update(_projection_hashes(record["projection_snapshots"]) if rolled_back
                    else record["projection_sha256"])
    record["projection_journal_result"] = commit_shared_projection(
        root, capture, list(expected), outcome="ROLLED_BACK" if rolled_back else "COMMITTED",
        expected_after=expected)


def _unreceipted_commit(root, conn, record, reason, current):
    txid = record["transaction_id"]
    pending = json.loads((root / PENDING_REL).read_bytes()) if (root / PENDING_REL).is_file() else {}
    if (reason != "EXPLICIT_MAIN_RECOVER" or current != record["after_sha256"]
            or not isinstance(pending,dict) or pending.get("schema") != SCHEMA
            or pending.get("transaction_id") != txid or pending.get("phase") != "APPLYING"
            or not pending.get("updated_at") or "projection_journal_result" in record
            or type(record.get("event_id")) is not int):
        raise PolicyUpdateError("UNRECEIPTED_COMMIT_RECOVERY_IDENTITY")
    req = record["request"]
    row = conn.execute("SELECT event_type,task_id,run_id,payload FROM events WHERE event_id=?",
                       (record["event_id"],)).fetchone()
    expected = {"operation": "BUILD_RESOURCE_POLICY_UPDATE" if req["schema"] == resources.POLICY_REQUEST_SCHEMA
                else "RESEARCH_POLICY_UPDATE", "phase":"COMMITTED", "transaction_id":txid,
                "before_sha256":record["before_sha256"], "after_sha256":record["after_sha256"],
                "updates":_request_updates(req), "recovery_authority":None}
    if (not row or tuple(row)[:3] != ("ARCHITECTURE_TRANSACTION",req["task_id"],req["run_id"])
            or _json_digest(json.loads(row["payload"])) != _json_digest(expected)):
        raise PolicyUpdateError("UNRECEIPTED_COMMIT_EVENT_MISMATCH")
    capture = record["projection_journal_before"]
    present = shared_projection_manifest_path(root).is_file()
    if (capture.get("schema") != "SHARED_PROJECTION_WRITE_CAPTURE_V1"
            or capture.get("operation") != "POLICY_UPDATE:" + txid
            or capture.get("manifest_present") is not present):
        raise PolicyUpdateError("UNRECEIPTED_COMMIT_PROJECTION_IDENTITY")
    if present:
        entries = _projection_ledger(root)[1]
        for path,before in capture["before"].items():
            entry = entries.get(path)
            recorded = {k:entry[k] for k in ("sha256","size")} if entry is not None else None
            if recorded != before:
                raise PolicyUpdateError("UNRECEIPTED_COMMIT_PROJECTION_DRIFT")
    record["unreceipted_commit_event_id"] = record["event_id"]


def _rollback(root: Path, conn: sqlite3.Connection, path: Path, record: dict,
              *, reason: str) -> None:
    current = policy_sha256(root)
    if current not in {record["before_sha256"], record["after_sha256"]}:
        raise PolicyUpdateError("ROLLBACK_POLICY_DRIFT_REFUSED")
    previous_state = record["state"]
    restore_required = (record.get("rollback_restore_required", True)
                        if previous_state == "ROLLING_BACK" else previous_state != "PREPARED")
    if not restore_required and current != record["before_sha256"]:
        raise PolicyUpdateError("PREPARED_POLICY_DRIFT_REFUSED")
    observed = _snapshots(root)
    if previous_state == "COMMITTED" and (
        _projection_hashes(observed) != record.get("projection_sha256")
    ):
        raise PolicyUpdateError("ROLLBACK_PROJECTION_DRIFT_REFUSED")
    if previous_state == "COMMITTED" and record.get("projection_journal_before") is not None:
        receipt = root / "work/receipts" / (record["transaction_id"] + ".receipt.json")
        if os.path.lexists(receipt):
            _finish_policy_projection(root, record)
            record["projection_rollback_before"] = capture_shared_projection(
                root, [POLICY_REL, *observed], operation="POLICY_ROLLBACK:" + record["transaction_id"])
        else:
            # The original COMMITTED event can precede its disk receipt. The
            # shared ledger must still contain the signed pre-application images.
            _unreceipted_commit(root, conn, record, reason, current)
    # Retain interrupted generated artifacts as evidence before restoration.
    _save(path, record, "ROLLING_BACK", rollback_from_state=previous_state,
          interrupted_projection_snapshots=observed, rollback_reason=reason,
          rollback_restore_required=restore_required)
    atomic_write_json(root / PENDING_REL, {
        "schema": SCHEMA, "transaction_id": record["transaction_id"],
        "phase": "ROLLING_BACK", "updated_at": now_iso()})
    begin_immediate(conn)
    try:
        if restore_required:
            atomic_write_bytes(root / POLICY_REL, base64.b64decode(record["before_base64"]))
            _restore_projections(root, record["projection_snapshots"])
            _set_hashes(conn, root)
        event_id = _event(conn, record, "ROLLED_BACK")
        conn.execute("COMMIT")
    except BaseException:
        rollback(conn)
        raise
    receipt = {
        "schema": SCHEMA, "state": "ROLLED_BACK", "transaction_id": record["transaction_id"],
        "journal_binding_sha256": record["binding_sha256"], "event_id": event_id,
        "policy_sha256": policy_sha256(root), "reason": reason,
        "original_task_id": record["request"]["task_id"],
        "original_run_id": record["request"]["run_id"],
        "recovery_authority": record.get("recovery_authority"),
        "rolled_back_at": now_iso(),
        "supersedes_current_status_of": record["transaction_id"] + ".receipt.json",
    }
    atomic_write_json(root / "work/receipts" /
                      (record["transaction_id"] + ".rollback.receipt.json"), receipt)
    _finish_policy_projection(root, record, rolled_back=True)
    _save(path, record, "ROLLED_BACK", rollback_event_id=event_id)
    (root / PENDING_REL).unlink(missing_ok=True)


def _apply_prepared_policy(root, db, conn, path, record, request, after):
    try:
        _save(path, record, "APPLYING")
        atomic_write_json(root / PENDING_REL, {
            "schema": SCHEMA, "transaction_id": record["transaction_id"],
            "phase": "APPLYING", "updated_at": now_iso()})
        atomic_write_bytes(root / POLICY_REL, after)
        _set_hashes(conn, root)
        _event(conn, record, "APPLYING")
        conn.execute("COMMIT")
        generation_log = _regenerate(root, db)
        if policy_sha256(root) != record["after_sha256"]:
            raise PolicyUpdateError("POLICY_DRIFT_DURING_REGENERATION")
        begin_immediate(conn)
        _owner(conn, root, request, previous_binding=record["owner_binding"])
        _set_hashes(conn, root)
        event_id = _event(conn, record, "COMMITTED")
        conn.execute("COMMIT")
        _save(path, record, "COMMITTED", event_id=event_id,
              projection_log=generation_log,
              projection_sha256=_projection_hashes(_snapshots(root)))
        atomic_write_json(root / "work/receipts" /
                          (record["transaction_id"] + ".receipt.json"), {
            "schema": SCHEMA, "state": "COMMITTED",
            "transaction_id": record["transaction_id"],
            "request_sha256": record["request_file_sha256"],
            "binding_sha256": record["binding_sha256"],
            "before_sha256": record["before_sha256"],
            "after_sha256": record["after_sha256"], "event_id": event_id,
            "task_id": request["task_id"], "run_id": request["run_id"],
            "authority": request["authority"], "updates": _request_updates(request),
            "committed_at": record["updated_at"]})
        _finish_policy_projection(root, record)
        _save(path, record, "COMMITTED")
        (root / PENDING_REL).unlink(missing_ok=True)
    except Exception as exc:
        rollback(conn)
        _rollback(root, conn, path, record, reason=str(exc))
        raise


def cmd_policy_update(args: argparse.Namespace) -> int:
    """Only a bound Main control-plane request can mutate the canonical policy."""
    if not require_main_actor(args, "policy_update") or transaction_actor(args) != "main":
        emit_err("POLICY_UPDATE_REFUSED=EXPLICIT_MAIN_ACTOR_REQUIRED")
        return CLAIM_FAIL
    root, db = Path(args.root).resolve(), Path(args.db).resolve()
    action = str(getattr(args, "policy_action", ""))
    conn = None
    try:
        _recover_orphan_lock(root, db, args)
        with execution_mode_lock(root):
            conn = _connection(root, db)
            if action == "prepare":
                if pending_policy_update(root):
                    raise PolicyUpdateError("PENDING_POLICY_TRANSACTION")
                rel = str(args.request_file)
                if not rel.startswith("work/"):
                    raise PolicyUpdateError("REQUEST_OUTSIDE_WORK")
                raw_request = _path(root, rel).read_bytes()
                if len(raw_request) > 65536:
                    raise PolicyUpdateError("REQUEST_TOO_LARGE")
                if _digest(raw_request) != args.request_sha256:
                    raise PolicyUpdateError("REQUEST_SHA_MISMATCH")
                request = json.loads(raw_request)
                path = _journal_path(root, str(request.get("transaction_id", "")))
                begin_immediate(conn)
                binding = _owner(conn, root, request)
                if path.exists():
                    _, old = _read_journal(root, request["transaction_id"])
                    if old["request"] != request or old["owner_binding"] != binding:
                        raise PolicyUpdateError("TRANSACTION_ID_CONFLICT")
                    emit("POLICY_UPDATE_IDEMPOTENT=TRUE")
                    emit("POLICY_UPDATE_STATE=" + old["state"])
                    conn.execute("COMMIT")
                    return 0
                before = (root / POLICY_REL).read_bytes()
                after = _replacement(before, request)
                bound = {"request": request, "owner_binding": binding,
                         "before_base64": base64.b64encode(before).decode("ascii"),
                         "before_sha256": _digest(before), "after_sha256": _digest(after),
                         "projection_snapshots": _snapshots(root)}
                bound["projection_journal_before"] = capture_shared_projection(
                    root, [POLICY_REL, *bound["projection_snapshots"]],
                    operation="POLICY_UPDATE:" + request["transaction_id"])
                record = {"schema": SCHEMA, "transaction_id": request["transaction_id"],
                          "created_at": now_iso(), "request_file": rel,
                          "request_file_sha256": args.request_sha256,
                          **bound, "binding_sha256": _json_digest(bound)}
                _save(path, record, "PREPARED")
                _event(conn, record, "PREPARED")
                conn.execute("COMMIT")
            else:
                path, record = _read_journal(root, str(args.transaction_id))
                request = record["request"]
                if str(args.expected_sha256) != policy_sha256(root):
                    raise PolicyUpdateError("POLICY_SHA_MISMATCH")
                pending = pending_policy_update(root)
                if pending and pending != record["transaction_id"]:
                    raise PolicyUpdateError("OTHER_PENDING_POLICY_TRANSACTION")
                begin_immediate(conn)
                if action == "recover":
                    if record["state"] == "ROLLED_BACK":
                        _authority(root, request)
                    else:
                        record["recovery_authority"] = _recovery_authority(conn, root, record)
                else:
                    _owner(conn, root, request, previous_binding=record["owner_binding"])
                state = record["state"]
                if action == "apply":
                    if state == "COMMITTED":
                        if policy_sha256(root) != record["after_sha256"]:
                            raise PolicyUpdateError("COMMITTED_POLICY_DRIFT")
                        conn.execute("COMMIT")
                        _finish_policy_projection(root, record)
                        emit("POLICY_UPDATE_IDEMPOTENT=TRUE")
                        emit("POLICY_UPDATE_STATE=COMMITTED")
                        return 0
                    if state != "PREPARED":
                        raise PolicyUpdateError("APPLY_REQUIRES_PREPARED")
                    before = (root / POLICY_REL).read_bytes()
                    after = _replacement(before, request)
                    if _snapshots(root) != record["projection_snapshots"]:
                        raise PolicyUpdateError("PROJECTION_CHANGED_AFTER_PREPARE")
                    if record.get("projection_journal_before") is not None:
                        observed_before = capture_shared_projection(root, [POLICY_REL, *record["projection_snapshots"]],
                            operation="POLICY_UPDATE:" + record["transaction_id"])
                        if observed_before != record["projection_journal_before"]:
                            raise PolicyUpdateError("PROJECTION_BASELINE_CHANGED_AFTER_PREPARE")
                    _apply_prepared_policy(root, db, conn, path, record, request, after)
                elif action in {"rollback", "recover"}:
                    if state == "ROLLED_BACK":
                        if policy_sha256(root) != record["before_sha256"]:
                            raise PolicyUpdateError("ROLLED_BACK_POLICY_DRIFT")
                        conn.execute("COMMIT")
                        _finish_policy_projection(root, record, rolled_back=True)
                        emit("POLICY_UPDATE_IDEMPOTENT=TRUE")
                        if pending == record["transaction_id"]:
                            if not (root / "work/receipts" /
                                    (record["transaction_id"] + ".rollback.receipt.json")).is_file():
                                raise PolicyUpdateError("ROLLBACK_RECEIPT_MISSING")
                            (root / PENDING_REL).unlink()
                        emit("POLICY_UPDATE_STATE=ROLLED_BACK")
                        return 0
                    allowed = {"PREPARED", "APPLYING", "ROLLING_BACK", "COMMITTED"}
                    if state not in allowed or (action == "recover" and state not in {"APPLYING", "ROLLING_BACK", "COMMITTED"}):
                        raise PolicyUpdateError("INVALID_ROLLBACK_OR_RECOVERY_STATE")
                    conn.execute("COMMIT")
                    _rollback(root, conn, path, record, reason="EXPLICIT_MAIN_" + action.upper())
                else:
                    raise PolicyUpdateError("UNKNOWN_POLICY_ACTION")
            emit("POLICY_UPDATE_ID=" + record["transaction_id"])
            emit("POLICY_UPDATE_STATE=" + record["state"])
            emit("POLICY_SHA256=" + policy_sha256(root))
            emit("MATH_POLICY_SHA256=" + math_policy_sha256(load_policy(root)))
            return 0
    except (PolicyUpdateError, OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        if conn is not None:
            rollback(conn)
        emit_err("POLICY_UPDATE_REFUSED=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
