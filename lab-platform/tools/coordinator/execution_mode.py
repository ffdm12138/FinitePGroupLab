#!/usr/bin/env python3
"""Execution-mode state machine for the V6 coordinator.

The TOML file is the only policy authority. This module owns the runtime
projection and journaled handoff of idle scheduling authority. A mode change
never requests a build or certifies mathematics. Historical checkpoint states
are resumed through the same live quiescence gate as new transitions.
"""

from __future__ import annotations

import contextlib
import json
import os
import uuid
from pathlib import Path
from typing import Any, Iterator, Optional

import build_resources
import lean_resource_lock

from core import (
    CLAIM_FAIL,
    EXECUTION_MATH_POLICY_SHA256_META,
    EXECUTION_MODE_META,
    EXECUTION_POLICY_SHA256_META,
    EXECUTION_TRANSITION_CHECKPOINT_PENDING,
    EXECUTION_TRANSITION_COMMITTING,
    EXECUTION_TRANSITION_QUIESCE_PENDING,
    EXECUTION_TRANSITION_STATE_META,
    EXECUTION_TRANSITION_STABLE,
    EXECUTION_TRANSITION_TARGET_META,
    MODE_TRANSITION_EVENT,
    atomic_write_json,
    atomic_write_bytes,
    emit,
    emit_err,
    now_iso,
    require_main_actor,
)
from policy import (
    execution_matrix,
    execution_mode,
    load_policy,
    math_policy_sha256,
    policy_sha256,
    lake_max_from_policy,
)
from store import (
    begin_immediate,
    connect,
    emit_event,
    meta_get,
    meta_set,
    rollback,
    tokens_used,
)
from policy import effective_lake_capacity


JOURNAL_REL = Path(".coord") / "execution_mode_transition.json"
LOCK_REL = Path(".coord") / "execution_mode_transition.lock"
MODE_MUTEX_REL = Path(".coord") / "execution_mode" / ".lean_resource.lock"
RESOURCE_LOCK_REL = Path("tools") / "coordinator" / ".lean_resource.lock"


import architecture_policy as _static_architecture_policy


class ExecutionModeLockBusy(RuntimeError):
    """Another owner holds the execution-mode transition lock."""


def journal_path(root: Path) -> Path:
    return Path(root) / JOURNAL_REL


def lock_path(root: Path) -> Path:
    return Path(root) / LOCK_REL


def mode_mutex_path(root: Path) -> Path:
    """Separate native name with the existing mutex API's canonical basename."""
    return Path(root) / MODE_MUTEX_REL


@contextlib.contextmanager
def execution_mode_lock(root: Path) -> Iterator[None]:
    """Retain an independent native mutex; process exit leaves no new PID file.

    A pre-R14 file is an unresolved old owner, never permission to guess that
    owner's death or remove its evidence. Main must resolve that legacy case.
    """
    path = lock_path(Path(root).resolve())
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise ExecutionModeLockBusy("EXECUTION_MODE_REFUSED=LEGACY_TRANSITION_LOCK_PRESENT")
    try:
        with lean_resource_lock.native_slot_transition(mode_mutex_path(root), timeout_ms=0):
            if os.path.lexists(path):
                raise ExecutionModeLockBusy("EXECUTION_MODE_REFUSED=LEGACY_TRANSITION_LOCK_PRESENT")
            yield
    except lean_resource_lock.TransitionBusy as exc:
        raise ExecutionModeLockBusy("EXECUTION_MODE_REFUSED=TRANSITION_LOCK_BUSY") from exc


def read_journal(root: Path) -> dict[str, Any]:
    path = journal_path(root)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _write_journal(root: Path, payload: dict[str, Any]) -> None:
    atomic_write_json(journal_path(root), payload)


def transition_state(conn) -> str:
    value = str(meta_get(conn, EXECUTION_TRANSITION_STATE_META, "") or "").strip().upper()
    return value or EXECUTION_TRANSITION_STABLE


def transition_target(conn) -> str:
    return str(meta_get(conn, EXECUTION_TRANSITION_TARGET_META, "") or "").strip().upper()


def child_counts(conn) -> dict[str, int]:
    active_leases = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM worker_leases WHERE state='ACTIVE'"
        ).fetchone()["n"]
        or 0
    )
    active_child_tasks = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM tasks WHERE owner_role='CHILD_WORKER' "
            "AND state IN ('CLAIMED','RUNNING')"
        ).fetchone()["n"]
        or 0
    )
    held_child_slots = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD'"
        ).fetchone()["n"]
        or 0
    )
    running_child_builds = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING' "
            "AND run_id IN (SELECT DISTINCT run_id FROM worker_leases WHERE state='ACTIVE')"
        ).fetchone()["n"]
        or 0
    )
    return {
        "child_leases": active_leases,
        "child_tasks": active_child_tasks,
        "child_slots": held_child_slots,
        "child_builds": running_child_builds,
    }


def child_quiescent(conn) -> bool:
    counts = child_counts(conn)
    running_builds = int(
        conn.execute("SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING'").fetchone()["n"]
        or 0
    )
    return all(value == 0 for value in counts.values()) and running_builds == 0


def main_inline_active(conn) -> bool:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM tasks WHERE owner_role='MAIN_INLINE' "
        "AND state IN ('CLAIMED','RUNNING')"
    ).fetchone()
    return bool(int(row["n"] or 0))


def mode_status(root: Path, conn) -> dict[str, Any]:
    pol = load_policy(root)
    matrix = execution_matrix(pol)
    counts = child_counts(conn)
    active = counts["child_leases"]
    worker_cap = int(matrix["MAX_ACTIVE_WORKERS"])
    lake_cap = effective_lake_capacity(root, conn)
    lake_used = tokens_used(conn)
    return {
        **matrix,
        "TRANSITION_STATE": transition_state(conn),
        "TRANSITION_TARGET": transition_target(conn),
        "ROOT_INLINE_ACTIVE": 1 if main_inline_active(conn) else 0,
        "CHILD_WORKERS": counts["child_leases"],
        "CHILD_TASKS": counts["child_tasks"],
        "CHILD_SLOTS": counts["child_slots"],
        "CHILD_BUILDS": counts["child_builds"],
        "FREE_WORKER_SLOTS": max(0, worker_cap - active),
        "LAKE_TOKEN_CAPACITY": lake_cap,
        "LAKE_TOKENS_USED": lake_used,
        "LAKE_FREE_TOKENS": max(0, lake_cap - lake_used),
        "POLICY_SHA256": policy_sha256(root),
        "MATH_POLICY_SHA256": math_policy_sha256(pol),
    }


def _mode_line_replace(text: str, mode: str) -> str:
    import re

    pattern = re.compile(
        r"(?m)^(\s*EXECUTION_MODE\s*=\s*)(?:['\"])(?:SINGLE|THUNDER)(?:['\"])(\s*)$"
    )
    # Single quotes match the canonical file style and need no escaping:
    # a backslash before the quote would leak into the value and make the
    # TOML unparsable (re replacement templates keep unknown escapes).
    replacement = rf"\g<1>'{mode}'\g<2>"
    result, n = pattern.subn(replacement, text, count=1)
    if n:
        return result
    section = re.search(r"(?m)^\[scheduler\]\s*$", text)
    if section is None:
        raise RuntimeError("EXECUTION_MODE_REFUSED=SCHEDULER_SECTION_MISSING")
    pos = section.end()
    return text[:pos] + f"\nEXECUTION_MODE='{mode}'" + text[pos:]


def replace_policy_mode(root: Path, mode: str) -> None:
    path = Path(root) / "config" / "coordinator.toml"
    old = path.read_text(encoding="utf-8")
    new = _mode_line_replace(old, mode)
    if new == old:
        return
    atomic_write_bytes(path, new.encode("utf-8"))


def _journal_payload(old: str, target: str, state: str, root: Path) -> dict[str, Any]:
    pol = load_policy(root)
    return {
        "schema_version": "EXECUTION_MODE_TRANSITION_V1",
        "old_mode": old,
        "target_mode": target,
        "state": state,
        "policy_sha256_before": policy_sha256(root),
        "math_policy_sha256": math_policy_sha256(pol),
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "transition_id": "MODE-" + uuid.uuid4().hex,
    }


def _begin_transition(root: Path, db: Path, old: str, target: str, state: str) -> None:
    payload = _journal_payload(old, target, state, root)
    _write_journal(root, payload)
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        meta_set(conn, EXECUTION_TRANSITION_STATE_META, state)
        meta_set(conn, EXECUTION_TRANSITION_TARGET_META, target)
        emit_event(
            conn,
            MODE_TRANSITION_EVENT,
            payload={
                "phase": state,
                "old_mode": old,
                "target_mode": target,
                "transition_id": payload["transition_id"],
                "policy_sha256": policy_sha256(root),
                "math_policy_sha256": math_policy_sha256(load_policy(root)),
                "counts": child_counts(conn),
            },
            root=root,
        )
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()


def _transition_readiness(conn, root: Path) -> dict[str, Any]:
    """Read current occupancy; the caller holds SQLite and the native slot mutex."""
    counts = child_counts(conn)
    for key, sql in {
        "active_tasks": "SELECT COUNT(*) FROM tasks WHERE state IN ('CLAIMED','RUNNING')",
        "path_leases": "SELECT COUNT(*) FROM leases",
        "pending_spawns": "SELECT COUNT(*) FROM spawn_outbox WHERE state='PENDING'",
        "running_builds": "SELECT COUNT(*) FROM builds WHERE state='RUNNING'",
        "reserved_builds": "SELECT COUNT(*) FROM builds WHERE tokens<>0",
    }.items():
        counts[key] = int(conn.execute(sql).fetchone()[0])
    counts["native_lock"] = int(os.path.lexists(Path(root) / RESOURCE_LOCK_REL))
    result = {"ready": False, "counts": counts, "mathematical_acceptance": False}
    if any(counts.values()):
        return {**result, "reason": "DISPATCH_NOT_QUIESCENT"}
    budget = build_resources.load_budget(root)
    if (budget is None or budget["RESERVE_PHYSICAL_BYTES"] < 3 * 1024**3
            or budget["MAX_DURATION_SECONDS"] != 0
            or lake_max_from_policy(load_policy(root)) != 1):
        return {**result, "reason": "R14_RESOURCE_POLICY_REQUIRED"}
    # Reuse Main's physical/commit/disk observation, without acquiring a token.
    observation = build_resources.preflight(root)
    ready = observation.get("allowed") is True and observation.get("qualified") is True
    return {**result, "ready": ready, "reason": "" if ready else "RESOURCE_PREFLIGHT",
            "resource_preflight": observation}


def _regenerate_policy_projections(root: Path, db: Path) -> None:
    """Regenerate the canonical policy projection in this Main process."""
    render_effective_policy = _static_architecture_policy.render_effective_policy

    pol = load_policy(root)
    matrix = execution_matrix(pol)
    extras = {key: str(value).upper() if isinstance(value, bool) else str(value) for key, value in matrix.items()}
    extras.update({
        "POLICY_SHA256": policy_sha256(root),
        "MATH_POLICY_SHA256": math_policy_sha256(pol),
        "TRANSITION_STATE": "STABLE",
    })
    atomic_write_bytes(Path(root) / "docs" / "EFFECTIVE_POLICY.md",
                       (render_effective_policy(pol, extras) + "\n").encode("utf-8"))


def _completed_transition(conn, root: Path, target: str, journal: dict[str, Any]) -> bool:
    """Recognize only the already committed Main event after journal-unlink failure."""
    if (journal.get("schema_version") != "EXECUTION_MODE_TRANSITION_V1"
            or journal.get("target_mode") != target
            or not isinstance(journal.get("transition_id"), str) or not journal["transition_id"]
            or transition_state(conn) != EXECUTION_TRANSITION_STABLE or transition_target(conn)
            or meta_get(conn, EXECUTION_MODE_META, "") != target
            or execution_mode(load_policy(root)) != target):
        return False
    row = conn.execute("SELECT payload FROM events WHERE event_type=? ORDER BY event_id DESC LIMIT 1",
                       (MODE_TRANSITION_EVENT,)).fetchone()
    if row is None:
        return False
    payload = json.loads(row["payload"])
    return (payload.get("phase") == "COMMITTED" and payload.get("target_mode") == target
            and payload.get("transition_id") == journal.get("transition_id")
            and payload.get("policy_sha256") == policy_sha256(root)
            and payload.get("math_policy_sha256") == journal.get("math_policy_sha256"))


def _commit_transition(root: Path, db: Path, target: str) -> int:
    """Commit under the same DB -> native mutex order as Broker acquisition.

    The journal precedes TOML publication. A failure rolls back SQLite and leaves
    the COMMITTING journal; recovery must repeat every live handoff check.
    """
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        # Exclude both Broker and direct inspector acquisition. Never acquire,
        # delete, or take over the Lake resource lock itself.
        with lean_resource_lock.native_slot_transition(Path(root) / RESOURCE_LOCK_REL):
            observation = _transition_readiness(conn, root)
            if not observation["ready"]:
                rollback(conn)
                emit("EXECUTION_MODE_TRANSITION=PENDING")
                emit("EXECUTION_MODE_HOLD=" + json.dumps(observation, sort_keys=True))
                return 0
            journal = read_journal(root)
            if _completed_transition(conn, root, target, journal):
                journal_path(root).unlink(missing_ok=True)
                conn.execute("COMMIT")
                emit("EXECUTION_MODE_TRANSITION=ALREADY_COMMITTED")
                return 0
            if (journal.get("schema_version") != "EXECUTION_MODE_TRANSITION_V1"
                    or journal.get("target_mode") != target
                    or transition_target(conn) != target
                    or transition_state(conn) not in {
                        EXECUTION_TRANSITION_QUIESCE_PENDING,
                        EXECUTION_TRANSITION_CHECKPOINT_PENDING,
                        EXECUTION_TRANSITION_COMMITTING}):
                raise RuntimeError("TRANSITION_JOURNAL_OR_STATE_MISMATCH")
            math_sha = math_policy_sha256(load_policy(root))
            if journal.get("math_policy_sha256") != math_sha:
                raise RuntimeError("TRANSITION_MATH_POLICY_CHANGED")
            journal.update(state=EXECUTION_TRANSITION_COMMITTING, updated_at=now_iso(),
                           transition_basis="LIVE_DISPATCH_QUIESCENCE", mathematical_acceptance=False)
            _write_journal(root, journal)
            meta_set(conn, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_COMMITTING)
            replace_policy_mode(root, target)
            _regenerate_policy_projections(root, db)
            pol = load_policy(root)
            if math_policy_sha256(pol) != math_sha or execution_mode(pol) != target:
                raise RuntimeError("TRANSITION_POLICY_CHANGED_DURING_COMMIT")
            meta_set(conn, EXECUTION_MODE_META, target)
            meta_set(conn, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE)
            meta_set(conn, EXECUTION_TRANSITION_TARGET_META, "")
            meta_set(conn, EXECUTION_POLICY_SHA256_META, policy_sha256(root))
            meta_set(conn, EXECUTION_MATH_POLICY_SHA256_META, math_sha)
            emit_event(conn, MODE_TRANSITION_EVENT, payload={
                "phase": "COMMITTED", "target_mode": target,
                "transition_id": journal["transition_id"],
                "policy_sha256": policy_sha256(root), "math_policy_sha256": math_sha,
                "transition_basis": "LIVE_DISPATCH_QUIESCENCE", "observation": observation,
                "mathematical_acceptance": False}, root=root)
            conn.execute("COMMIT")
    except Exception as exc:
        rollback(conn)
        emit_err(f"EXECUTION_MODE_COMMITTING={exc}")
        return CLAIM_FAIL
    finally:
        conn.close()
    try:
        journal_path(root).unlink(missing_ok=True)
    except OSError:
        pass
    emit(f"EXECUTION_MODE={target}")
    emit("EXECUTION_MODE_TRANSITION=COMMITTED")
    return 0


def maybe_finalize_transition(root: Path, db: Path) -> int:
    """Finalize either direction only through the serialized live handoff gate."""
    with execution_mode_lock(root):
        conn = connect(db, root)
        try:
            state = transition_state(conn)
            target = transition_target(conn)
            if state == EXECUTION_TRANSITION_STABLE:
                if target:
                    emit_err("EXECUTION_MODE_REFUSED=STABLE_WITH_PENDING_TARGET")
                    return CLAIM_FAIL
                return 0
            if target not in {"SINGLE", "THUNDER"}:
                emit_err("EXECUTION_MODE_REFUSED=BAD_TRANSITION_TARGET")
                return CLAIM_FAIL
        finally:
            conn.close()
        return _commit_transition(root, db, target)


def recover_transition(root: Path, db: Path) -> int:
    """Recover a file-side COMMITTING journal only after a fresh idle handoff."""
    journal = read_journal(root)
    if not journal:
        return 0
    target = str(journal.get("target_mode") or "").strip().upper()
    if target not in {"SINGLE", "THUNDER"}:
        return CLAIM_FAIL
    conn = connect(db, root)
    try:
        state = transition_state(conn)
    finally:
        conn.close()
    if state == EXECUTION_TRANSITION_COMMITTING or journal.get("state") == EXECUTION_TRANSITION_COMMITTING:
        with execution_mode_lock(root):
            return _commit_transition(root, db, target)
    return 0


def cmd_execution_mode(args) -> int:
    if not require_main_actor(args, "execution_mode"):
        return CLAIM_FAIL
    root, db = Path(args.root).resolve(), Path(args.db).resolve()
    target = str(getattr(args, "mode", "") or "").strip().upper()
    if target not in {"SINGLE", "THUNDER"}:
        emit_err("EXECUTION_MODE_REFUSED=EXPECTED_SINGLE_OR_THUNDER")
        return CLAIM_FAIL
    recovery_rc = recover_transition(root, db)
    if recovery_rc:
        return recovery_rc
    with execution_mode_lock(root):
        conn = connect(db, root)
        start = False
        try:
            current = execution_mode(load_policy(root))
            state, pending_target = transition_state(conn), transition_target(conn)
            if state != EXECUTION_TRANSITION_STABLE:
                if pending_target != target:
                    emit_err("EXECUTION_MODE_REFUSED=TRANSITION_ALREADY_PENDING")
                    return CLAIM_FAIL
            elif pending_target:
                emit_err("EXECUTION_MODE_REFUSED=STABLE_WITH_PENDING_TARGET")
                return CLAIM_FAIL
            elif current == target:
                emit(f"EXECUTION_MODE={current}")
                emit("EXECUTION_MODE_TRANSITION=NOOP")
                return 0
            elif current == "SINGLE" and main_inline_active(conn):
                emit_err("EXECUTION_MODE_REFUSED=MAIN_INLINE_TASK_ACTIVE")
                return CLAIM_FAIL
            else:
                start = True
        finally:
            conn.close()
        if start:
            _begin_transition(root, db, current, target, EXECUTION_TRANSITION_QUIESCE_PENDING)
    rc = maybe_finalize_transition(root, db)
    if rc == 0:
        conn = connect(db, root)
        try:
            emit(f"EXECUTION_MODE={execution_mode(load_policy(root))}")
            emit(f"TRANSITION_STATE={transition_state(conn)}")
            emit(f"TRANSITION_TARGET={transition_target(conn)}")
            if transition_state(conn) != EXECUTION_TRANSITION_STABLE:
                emit("EXECUTION_MODE_TRANSITION=PENDING")
        finally:
            conn.close()
    return rc


def emit_mode_status(root: Path, conn) -> None:
    values = mode_status(root, conn)
    for key in (
        "EXECUTION_MODE",
        "TRANSITION_STATE",
        "TRANSITION_TARGET",
        "ROOT_INLINE_EXECUTION",
        "ROOT_INLINE_ACTIVE",
        "CHILD_WORKERS",
        "CHILD_TASKS",
        "CHILD_SLOTS",
        "CHILD_BUILDS",
        "FREE_WORKER_SLOTS",
        "LAKE_TOKEN_CAPACITY",
        "LAKE_TOKENS_USED",
        "LAKE_FREE_TOKENS",
        "PARALLELISM_EXPECTED",
        "MAX_ACTIVE_WORKERS",
        "TARGET_ACTIVE_WORKERS",
        "POLICY_SHA256",
        "MATH_POLICY_SHA256",
    ):
        value = values.get(key, "")
        if isinstance(value, bool):
            value = "TRUE" if value else "FALSE"
        emit(f"{key}={value}")
    emit("H=0" if values["EXECUTION_MODE"] == "SINGLE" else f"H={values['CHILD_WORKERS']}")
    emit(
        "PARALLELISM_EXPECTED=FALSE" if values["EXECUTION_MODE"] == "SINGLE"
        else "PARALLELISM_EXPECTED=TRUE"
    )
