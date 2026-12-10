#!/usr/bin/env python3
"""M15: QUARANTINED_RECOVERY for stale runtime snapshots.

An old package's RUNNING tasks / ACTIVE leases are NOT a live recovery list.
Recovery must reconcile processes, leases and on-disk files before any new
dispatch.  This module is the Main-side admission helper.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]


import core as _static_core
import store as _static_store


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def quarantine_stale_live_rows(
    conn: sqlite3.Connection,
    *,
    snapshot_time: str = "",
    max_lease_age_s: int = 3600,
    root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Isolate live-looking rows from an old snapshot.

    - Tasks in CLAIMED/RUNNING whose heartbeat/lease is older than
      ``max_lease_age_s`` relative to *now* move to RECOVERY_PENDING (not DONE).
    - Expired ACTIVE worker leases are invalidated, never auto-renewed.
    - Returns a structured report; never invents host actor identity.
    """
    age_seconds = _static_core.age_seconds
    now_iso = _static_core.now_iso
    emit_event = _static_store.emit_event
    meta_set = _static_store.meta_set

    report: Dict[str, Any] = {
        "schema_version": "QUARANTINED_RECOVERY_V1",
        "snapshot_time": snapshot_time or "",
        "now": _now(),
        "tasks_quarantined": [],
        "leases_invalidated": [],
        "projection_note": "tasks.jsonl is not interchangeable with SQLite; SQLite is authoritative",
    }

    # Worker leases: expired ACTIVE must die.
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(worker_leases)")}
        if "state" in cols:
            rows = conn.execute(
                "SELECT lease_id, task_id, expires_at, last_heartbeat FROM worker_leases WHERE state='ACTIVE'"
            ).fetchall()
            for row in rows:
                expires = str(row["expires_at"] or "")
                hb = str(row["last_heartbeat"] or expires)
                # F09: expired OR heartbeat stale - either is grounds for quarantine
                should_quarantine = False
                if age_seconds(hb) >= max_lease_age_s:
                    should_quarantine = True
                try:
                    if age_seconds(expires) >= 0:  # expires_at is in the past
                        should_quarantine = True
                except Exception:
                    pass
                if should_quarantine:
                    conn.execute(
                        "UPDATE worker_leases SET state='INVALIDATED', invalidated_at=?, "
                        "invalidation_reason='QUARANTINED_RECOVERY_STALE' "
                        "WHERE lease_id=? AND state='ACTIVE'",
                        (now_iso(), row["lease_id"]),
                    )
                    report["leases_invalidated"].append(str(row["lease_id"]))
    except sqlite3.OperationalError:
        pass

    # Tasks: CLAIMED/RUNNING with stale heartbeat -> RECOVERY_PENDING (not live).
    try:
        rows = conn.execute(
            "SELECT task_id, state, heartbeat, claimed_at FROM tasks "
            "WHERE state IN ('CLAIMED','RUNNING')"
        ).fetchall()
        for row in rows:
            hb = str(row["heartbeat"] or row["claimed_at"] or "")
            if not hb or age_seconds(hb) >= max_lease_age_s:
                conn.execute(
                    "UPDATE tasks SET state='RECOVERY_PENDING', blocker=? WHERE task_id=? AND state IN ('CLAIMED','RUNNING')",
                    (f"QUARANTINED_RECOVERY:stale_heartbeat({hb or 'none'})", row["task_id"]),
                )
                report["tasks_quarantined"].append(
                    {"task_id": str(row["task_id"]), "was": str(row["state"]), "heartbeat": hb}
                )
    except sqlite3.OperationalError:
        pass

    try:
        meta_set(conn, "recovery_mode", "QUARANTINED_RECOVERY")
        meta_set(conn, "recovery_last", _now())
        meta_set(conn, "snapshot_time_observed", snapshot_time or "")
        # M15: mark projection as behind live SQLite authority.
        meta_set(conn, "projection_watermark", f"QUARANTINED@{_now()}")
        meta_set(conn, "projection_authoritative", "SQLITE")
    except Exception:
        pass
    if root is not None:
        try:
            emit_event(
                conn,
                "RECOVERY_QUARANTINE",
                payload={
                    "tasks": len(report["tasks_quarantined"]),
                    "leases": len(report["leases_invalidated"]),
                },
                root=root,
            )
        except Exception:
            pass
    return report
