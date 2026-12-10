#!/usr/bin/env python3
"""Primitive task-state transitions shared by task and build services.

The public task command workflow remains in :mod:`tasks`.  This lower layer
contains row metadata checks and guarded state clearing so the
build broker does not import the task command module back into itself.
"""

from __future__ import annotations

from core import (EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE, UPSERT_COLS, WAIT_REVIEW_EQUIV, READY_MUST_NOT_CLOBBER, _read_json_object, exclusive_lock_paths, parse_path_list, PROMOTION_GATES, TRUTHY_FLAGS)
from store import emit_event, meta_set, read_jsonl_records
from leases import insert_leases, issue_worker_lease, _adopt_checkpoint

import json
import sqlite3
from pathlib import Path
from policy import execution_mode, load_policy

from store import meta_get

from typing import Any, Optional

from core import (
    now_iso, DISPATCH_VALUES, NOVELTY_BLOCKING_STATES, FRONTIER_META_FIELDS,
    OBJECT_DISPATCH_LANES, ROUTE_KEY_BLOCKS_NEW_READY, VALUE_GATE_BASIS,
)
from leases import drop_leases_for_task, release_held_slots
from policy import architecture_mode_enabled, is_architecture_task


def get_task(conn: sqlite3.Connection, task_id: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()


def clear_runtime(
    conn: sqlite3.Connection,
    task_id: str,
    new_state: str,
    blocker: str = "",
    *,
    root: Optional[Path] = None,
) -> None:
    previous = get_task(conn, task_id)
    if previous is None:
        raise ValueError(f"unknown_task:{task_id}")
    old_state = str(previous["state"] or "")
    if old_state == "FROZEN" and new_state != "FROZEN":
        raise ValueError("FROZEN_TASK_STATE_IMMUTABLE")
    if (
        root is not None
        and architecture_mode_enabled(conn, root)
        and new_state == "READY"
        and not is_architecture_task(previous)
    ):
        raise ValueError("ARCHITECTURE_REPAIR_READY_REQUEUE_FORBIDDEN")
    allowed = {
        "CLAIMED": {"READY", "RUNNING", "BLOCKED", "DONE", "STALE"},
        "RUNNING": {"READY", "BLOCKED", "DONE", "STALE"},
        "READY": {"BLOCKED", "FROZEN", "DONE"},
        "STALE": {"READY", "BLOCKED", "FROZEN"},
        "BLOCKED": {"READY", "FROZEN"},
        "PARKED": {"READY", "BLOCKED", "FROZEN"},
        "FROZEN": {"FROZEN"},
        "WAIT_REVIEW": {"READY", "BLOCKED", "DONE"},
        "WAIT_PROMOTION": {"READY", "BLOCKED", "DONE"},
        "WAIT_XCHECK": {"READY", "BLOCKED", "DONE"},
        "RECOVERY_PENDING": {"READY", "BLOCKED", "FROZEN"},
    }
    if new_state not in allowed.get(old_state, set()) and old_state != new_state:
        raise ValueError(f"INVALID_TASK_TRANSITION:{old_state}->{new_state}")
    run_id = str(previous["owner_run_id"] or "")
    conn.execute(
        "UPDATE tasks SET state=?, owner_run_id='', claimed_at='', heartbeat=?, blocker=? "
        "WHERE task_id=?",
        (
            new_state,
            "" if new_state in {"READY", "DONE"} else now_iso(),
            blocker,
            task_id,
        ),
    )
    drop_leases_for_task(conn, task_id)
    if new_state not in {"CLAIMED", "RUNNING"}:
        release_held_slots(
            conn, task_id=task_id, run_id=run_id, root=root
        )


def task_execution_role_error(
    row: sqlite3.Row, root: Path, *, allow_quiescing_child: bool = False
) -> str:
    """Ensure a lifecycle mutation is owned by the active execution mode."""
    role = str(row["owner_role"] or "").strip().upper()
    if not role:
        return "TASK_OWNER_ROLE_MISSING"
    mode = execution_mode(load_policy(root))
    # The quiesce phase is intentionally allowed to drain existing children;
    # it must not permit any new child claim or inline takeover.
    if mode == "SINGLE" and role == "MAIN_INLINE":
        return ""
    if mode == "THUNDER" and role == "CHILD_WORKER":
        return ""
    if allow_quiescing_child and role == "CHILD_WORKER":
        return ""
    return f"TASK_ROLE_INCOMPATIBLE:{role}:{mode}"


def task_dispatch_value(row: sqlite3.Row) -> str:
    raw = ""
    try:
        raw = str(row["dispatch_value"] or "").strip().upper()
    except (KeyError, IndexError):
        raw = ""
    if raw in DISPATCH_VALUES:
        return raw
    lane = str(row["lane"] or "").strip().lower()
    if lane == "scout":
        return "MEDIUM"
    try:
        pri = int(row["priority"] or 5)
    except (TypeError, ValueError):
        pri = 5
    if pri <= 2:
        return "HIGH"
    if pri >= 8:
        return "LOW"
    return "MEDIUM"


def task_novelty_key(row: sqlite3.Row) -> str:
    try:
        return str(row["novelty_key"] or "").strip()
    except (KeyError, IndexError):
        return ""


def task_independent_verification(row: sqlite3.Row) -> bool:
    try:
        return int(row["independent_verification"] or 0) != 0
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def low_suppressed(conn: sqlite3.Connection) -> bool:
    return meta_get(conn, "suppress_low_ready", "0") == "1"


def novelty_holder(
    conn: sqlite3.Connection, novelty_key: str, except_task: str
) -> Optional[sqlite3.Row]:
    if not novelty_key:
        return None
    states = tuple(sorted(NOVELTY_BLOCKING_STATES))
    placeholders = ",".join("?" for _ in states)
    return conn.execute(
        "SELECT task_id, state FROM tasks WHERE novelty_key=? AND task_id!=? "
        f"AND state IN ({placeholders}) LIMIT 1",
        (novelty_key, except_task, *states),
    ).fetchone()


VALUE_GATED_TASK_CLASSES = frozenset({"ADAPTER", "WRAPPER", "COMPOSITION"})


def value_gate_error(rec: dict[str, Any]) -> str:
    """Reject low-value adapter cards at creation without judging old cards."""
    task_class = str(rec.get("task_class") or "").strip().upper()
    if task_class not in VALUE_GATED_TASK_CLASSES:
        return ""
    basis = str(rec.get("value_basis") or "").strip().upper()
    reference = str(rec.get("value_ref") or "").strip()
    if basis not in VALUE_GATE_BASIS:
        return "VALUE_GATE_REQUIRED"
    if not reference:
        return "VALUE_GATE_REFERENCE_REQUIRED"
    return ""


def is_umbrella_row(row: sqlite3.Row) -> bool:
    blocker = row["blocker"] or ""
    route_key = row["route_key"] or ""
    return "伞卡" in blocker or str(route_key).endswith("-spine")


def route_key_ready_holder(
    conn: sqlite3.Connection, route_key: str, except_task: str
) -> Optional[sqlite3.Row]:
    if not route_key:
        return None
    states = tuple(sorted(ROUTE_KEY_BLOCKS_NEW_READY))
    placeholders = ",".join("?" for _ in states)
    return conn.execute(
        "SELECT task_id, state FROM tasks WHERE route_key=? AND task_id!=? "
        f"AND state IN ({placeholders}) LIMIT 1",
        (route_key, except_task, *states),
    ).fetchone()


def _row_get(row: sqlite3.Row, key: str) -> str:
    try:
        return str(row[key] or "")
    except (KeyError, IndexError):
        return ""


def jsonl_raw_dict(row: sqlite3.Row) -> dict[str, Any]:
    try:
        raw = row["jsonl_raw"]
    except (KeyError, IndexError):
        raw = ""
    if not raw:
        return {}
    try:
        loaded = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _row_text(row: sqlite3.Row, raw: dict[str, Any], key: str) -> str:
    if key in raw and raw.get(key) not in (None, ""):
        return str(raw.get(key)).strip()
    try:
        return str(row[key] or "").strip()
    except (KeyError, IndexError):
        return str(raw.get(key) or "").strip()


def frontier_meta_incomplete(row: sqlite3.Row) -> list[str]:
    """Missing required fields on new/migrated math/xcheck READY. Legacy cards without keys pass."""
    lane = str(row["lane"] or "").strip().lower()
    if lane not in OBJECT_DISPATCH_LANES:
        return []
    raw = jsonl_raw_dict(row)
    if not any(k in raw for k in (*FRONTIER_META_FIELDS, "theorem_id", "route_id")):
        return []
    missing: list[str] = []
    for key in FRONTIER_META_FIELDS:
        val = _row_text(row, raw, key)
        if key == "dispatch_value":
            if val.upper() not in DISPATCH_VALUES:
                missing.append(key)
            continue
        if not val:
            missing.append(key)
    if not _row_text(row, raw, "theorem_id") and not _row_text(row, raw, "route_id"):
        missing.append("theorem_id|route_id")
    return missing


def payload_int(payload: dict[str, Any], *keys: str) -> Optional[int]:
    for key in keys:
        if key not in payload:
            continue
        raw = payload.get(key)
        if raw is None or raw == "":
            continue
        try:
            return int(raw)
        except (TypeError, ValueError):
            continue
    return None


def live_execution_mode(root: Path) -> str:
    """Read the canonical execution mode; never infer it from worker count."""
    return execution_mode(load_policy(Path(root)))


def transition_pending(conn: sqlite3.Connection) -> bool:
    return str(
        meta_get(conn, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE)
        or EXECUTION_TRANSITION_STABLE
    ).strip().upper() != EXECUTION_TRANSITION_STABLE


def claim_owner_role(root: Path, requested: str = "") -> tuple[str, str]:
    """Return (owner role, refusal reason) for a Main claim."""
    mode = live_execution_mode(root)
    wanted = str(requested or "").strip().upper()
    if mode == "SINGLE":
        if wanted and wanted != "MAIN_INLINE":
            return "", "SINGLE_CHILD_CLAIM_REFUSED"
        return "MAIN_INLINE", ""
    if wanted and wanted != "CHILD_WORKER":
        return "", "THUNDER_MAIN_INLINE_CLAIM_REFUSED"
    return "CHILD_WORKER", ""


def insert_task_row(conn: sqlite3.Connection, row: dict[str, Any]) -> None:
    cols = UPSERT_COLS
    vals: list[Any] = []
    for c in cols:
        if c in row:
            vals.append(row[c])
        elif c == "independent_verification":
            vals.append(0)
        elif c in {"depends_on", "read_set", "write_set", "build_depends_on", "literature_route_ids"}:
            vals.append("[]")
        elif c == "requires_proof_route":
            vals.append(-1)
        else:
            vals.append("")
    q = f"INSERT INTO tasks ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})"
    conn.execute(q, vals)


def update_task_keep_runtime_state(conn: sqlite3.Connection, row: dict[str, Any],
                                   existing_blocker: str, jsonl_state: str) -> None:
    if str(row["task_id"]).startswith("TASK-LF-"):
        blocker = existing_blocker
    elif jsonl_state in ({"FROZEN", "BLOCKED"} | WAIT_REVIEW_EQUIV):
        blocker = row["blocker"]
    else:
        blocker = existing_blocker
    required = ("jsonl_raw", "parent_id", "lane", "target", "priority", "route_key", "depends_on",
                "reopen_token", "read_set", "write_set", "deliverable", "acceptance", "build_class",
                "promotion_candidate", "next_on_success", "next_on_failure", "session_label")
    values = dict(row)
    values.update({field: row[field] for field in required})
    values.update(blocker=blocker,
                  independent_verification=int(row.get("independent_verification") or 0),
                  requires_proof_route=int(row.get("requires_proof_route", -1)),
                  build_depends_on=row.get("build_depends_on", "[]"),
                  literature_route_ids=row.get("literature_route_ids", "[]"))
    _write_task_plan(conn, values, _TASK_PLAN_FIELDS, preserve_owner_role=True)


def update_task_plan_fields(conn: sqlite3.Connection, row: dict[str, Any], include_state: bool) -> None:
    fields = list(_TASK_PLAN_FIELDS)
    if include_state:
        fields = ["state", *fields]
        if row.get("state") in {"READY", "BLOCKED", "FROZEN", "DONE", "DEAD", "WAIT_REVIEW",
                                "WAIT_PROMOTION", "WAIT_XCHECK", "PARKED"}:
            # plan-state refresh from jsonl also clears runtime owner if not protected
            fields.extend(["owner_run_id", "claimed_at", "heartbeat"])
    _write_task_plan(conn, row, fields)


def applied_thaw_task_ids(root: Path) -> list[str]:
    """Read the task ids from the immutable selective-thaw receipt."""
    marker = Path(root) / "docs" / "architecture" / "THAW_APPLIED.json"
    if not marker.is_file():
        return []
    data = _read_json_object(marker)
    if data.get("schema_version") != "THAW_APPLIED_V1" or data.get("selective_only") is not True:
        return []
    raw_ids = data.get("task_ids")
    if not isinstance(raw_ids, list):
        return []
    return [str(raw_id or "").strip() for raw_id in raw_ids if str(raw_id or "").strip()]


def reconcile_applied_thaw(conn: sqlite3.Connection, root: Path) -> list[str]:
    """Restore a selectively released frontier when an older release omitted JSONL writeback.

    ``THAW_APPLIED.json`` is the immutable Main release receipt.  A candidate
    is eligible for this compatibility repair only while its current blocker
    still says that the architecture freeze was the cause.  This prevents a
    later, deliberate BLOCKED/PARKED/FROZEN decision from being overwritten.
    """
    changed: list[str] = []
    for task_id in applied_thaw_task_ids(root):
        row = conn.execute(
            "SELECT state, blocker FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if row is None or str(row["state"] or "") not in {"FROZEN", "PARKED"}:
            continue
        blocker = str(row["blocker"] or "")
        if not blocker.startswith("FROZEN_BY_ARCH_REPAIR"):
            continue
        conn.execute(
            "UPDATE tasks SET state='READY', blocker='THUNDER_RELEASE_SELECTIVE_THAW' "
            "WHERE task_id=? AND state IN ('FROZEN','PARKED')",
            (task_id,),
        )
        if conn.execute("SELECT changes()").fetchone()[0]:
            emit_event(
                conn,
                "ARCHITECTURE_TRANSACTION",
                task_id=task_id,
                payload={
                    "operation": "THAW_APPLIED_RECONCILE",
                    "selective_only": True,
                },
                root=root,
            )
            changed.append(task_id)
    return changed


def freeze_ready_for_architecture(
    conn: sqlite3.Connection, root: Path
) -> list[str]:
    """Freeze every non-architecture READY card while the repair receipt is active.

    The JSONL record, evidence, and task identity are preserved.  Only the
    machine state and blocker are changed, and the caller performs the normal
    SQLite→JSONL writeback after committing.
    """
    if not architecture_mode_enabled(conn, root):
        return []
    frozen: list[str] = []
    # The first activation predates the blocker writeback fix.  Repair empty
    # markers on already-frozen non-architecture cards without touching their
    # task identity or any mathematical payload.
    conn.execute(
        "UPDATE tasks SET blocker='FROZEN_BY_ARCH_REPAIR' "
        "WHERE state='FROZEN' AND blocker='' AND task_class NOT LIKE 'ARCHITECTURE%'")
    rows = list(conn.execute("SELECT * FROM tasks WHERE state='READY'"))
    for row in rows:
        if is_architecture_task(row):
            continue
        tid = str(row["task_id"] or "")
        if not tid:
            continue
        previous = str(row["blocker"] or "").strip()
        blocker = "FROZEN_BY_ARCH_REPAIR"
        if previous and previous != blocker:
            blocker += f";previous_blocker={previous}"
        conn.execute(
            "UPDATE tasks SET state='FROZEN', owner_run_id='', claimed_at='', "
            "heartbeat='', blocker=? WHERE task_id=? AND state='READY'",
            (blocker, tid),
        )
        if conn.execute("SELECT changes()").fetchone()[0]:
            frozen.append(tid)
    if frozen:
        meta_set(conn, "last_architecture_freeze", now_iso())
        meta_set(conn, "math_ready_frozen_n", str(len(frozen)))
        emit_event(
            conn,
            "ARCHITECTURE_FREEZE",
            payload={
                "frozen_task_ids": frozen,
                "count": len(frozen),
                "reason": "MATH_ADVANCE=FALSE",
            },
            root=root,
        )
    return frozen


def architecture_ready_count(conn: sqlite3.Connection) -> int:
    rows = conn.execute(
        "SELECT task_class FROM tasks WHERE state='READY'"
    )
    return sum(
        1
        for row in rows
        if is_architecture_task(row)
    )


def scout_live_count(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM tasks WHERE state IN ('CLAIMED','RUNNING') "
        "AND lane='scout'"
    ).fetchone()
    return int(row["n"] or 0)


def claim_row(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    run_id: str,
    agent: str,
    owner_role: str,
    root: Optional[Path] = None,
) -> dict[str, str]:
    locks = exclusive_lock_paths(parse_path_list(row["write_set"]))
    ts = now_iso()
    conn.execute(
        "UPDATE tasks SET state=?, owner_run_id=?, claimed_at=?, heartbeat=?, owner_role=? "
        "WHERE task_id=?",
        ("CLAIMED", run_id, ts, ts, owner_role, row["task_id"]),
    )
    insert_leases(conn, row["task_id"], run_id, locks)
    worker_lease: dict[str, str] = {}
    if owner_role == "CHILD_WORKER":
        worker_lease = issue_worker_lease(
            conn,
            root or Path("."),
            task_id=str(row["task_id"]),
            run_id=run_id,
            worker_id=agent,
        )
        meta_set(conn, f"run:{run_id}:agent", worker_lease["worker_id"])
        meta_set(conn, f"run:{run_id}:lease_id", worker_lease["lease_id"])
    else:
        meta_set(conn, f"run:{run_id}:owner_role", "MAIN_INLINE")
        _adopt_checkpoint(conn, root or Path("."), str(row["task_id"]),
                          attempt_id=f"MAIN-{run_id}")
    emit_event(
        conn,
        "CLAIM",
        task_id=row["task_id"],
        run_id=run_id,
        agent=agent,
        payload={
            "lane": row["lane"],
            "target": row["target"],
            "owner_role": owner_role,
        },
        root=root,
    )
    return worker_lease


def jsonl_sqlite_protected_drift(
    conn: sqlite3.Connection, jsonl_path: Path
) -> list[str]:
    if not jsonl_path.is_file():
        return []
    drift: list[str] = []
    sqlite_states = {
        r["task_id"]: r["state"]
        for r in conn.execute("SELECT task_id, state FROM tasks")
    }
    for rec in read_jsonl_records(jsonl_path):
        tid = str(rec.get("task_id") or "")
        js = str(rec.get("state") or "")
        sq = sqlite_states.get(tid)
        if not tid or sq is None:
            continue
        if js == "READY" and sq in READY_MUST_NOT_CLOBBER:
            drift.append(f"{tid}:jsonl=READY,sqlite={sq}")
    return drift


def gate_bit_true(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return int(val) != 0
    if isinstance(val, str):
        return val.strip().upper() in TRUTHY_FLAGS
    return False


def promotion_gates_ok(row: Optional[sqlite3.Row], payload: Optional[dict[str, Any]] = None) -> tuple[bool, list[str]]:
    missing: list[str] = []
    src = payload or {}
    for gate in PROMOTION_GATES:
        val = src.get(gate)
        if val is None and row is not None:
            try:
                val = row[gate]
            except (KeyError, IndexError):
                val = 0
        if not gate_bit_true(val):
            missing.append(gate)
    return (not missing, missing)


def in_core_gate_unpaid(row: sqlite3.Row) -> list[str]:
    """Unpaid six-gate bits plus unverified_legacy. Missing row is CORE_GATES_MISSING."""
    _, missing = promotion_gates_ok(row)
    try:
        ul = row["unverified_legacy"]
    except (KeyError, IndexError):
        ul = 0
    if gate_bit_true(ul):
        missing = list(missing) + ["unverified_legacy"]
    return missing


def _task_dependencies_current(conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
    deps = parse_path_list(row["depends_on"])
    deps.extend(parse_path_list(row["build_depends_on"]))
    if not deps:
        return True
    placeholders = ",".join("?" for _ in deps)
    found = {
        str(item["task_id"]): str(item["state"])
        for item in conn.execute(
            f"SELECT task_id,state FROM tasks WHERE task_id IN ({placeholders})", deps
        )
    }
    return len(found) == len(set(deps)) and all(
        found[item] in {"DONE", "WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK"}
        for item in deps
    )


_TASK_PLAN_FIELDS = ('parent_id', 'lane', 'target', 'priority', 'route_key', 'depends_on', 'blocker', 'reopen_token', 'read_set', 'write_set', 'deliverable', 'acceptance', 'build_class', 'promotion_candidate', 'next_on_success', 'next_on_failure', 'session_label', 'jsonl_raw', 'theorem_id', 'route_id', 'hypothesis_slice', 'task_class', 'expected_artifact', 'novelty_key', 'downstream_bearing', 'independent_verification', 'dispatch_value', 'build_depends_on', 'literature_claim_id', 'literature_action', 'literature_route_ids', 'requires_proof_route', 'owner_role', 'value_basis', 'value_ref')


def _write_task_plan(conn, row, fields, *, preserve_owner_role=False):
    assignments = [
        "owner_role=CASE WHEN owner_role<>'' THEN owner_role ELSE ? END"
        if preserve_owner_role and field == "owner_role" else field + "=?"
        for field in fields
    ]
    conn.execute("UPDATE tasks SET " + ", ".join(assignments) + " WHERE task_id=?",
                 [row.get(field, "") for field in fields] + [row["task_id"]])


def restore_transaction_task_states(conn, record):
    """Restore only task columns present in the original transaction journal."""
    for item in record.get("task_states_before") or []:
        if not isinstance(item, dict):
            continue
        task_id = str(item.get("task_id") or "")
        old_state = str(item.get("state") or "")
        if task_id and old_state:
            if "blocker" in item:
                conn.execute(
                    "UPDATE tasks SET state=?, blocker=? WHERE task_id=?",
                    (old_state, str(item.get("blocker") or ""), task_id),
                )
            else:
                # Older journals only recorded state; do not invent a blocker.
                conn.execute("UPDATE tasks SET state=? WHERE task_id=?", (old_state, task_id))


def capture_transaction_task_states(conn, record):
    """Capture only task state updates declared by this exact transaction."""
    task_states_before: list[dict[str, str]] = []
    for operation in record.get("operations") or []:
        if not isinstance(operation, dict):
            continue
        if str(operation.get("op", operation.get("operation", "")) or "").strip().upper() != "TASK_STATUS_UPDATE":
            continue
        task_id = str(operation.get("task_id") or record.get("task_id") or "").strip()
        old = conn.execute("SELECT state, blocker FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if old is not None:
            task_states_before.append({
                "task_id": task_id, "state": str(old["state"] or ""),
                "blocker": str(old["blocker"] or ""),
            })
    return task_states_before
