#!/usr/bin/env python3
"""Worker lease issuance and validation plus canonical Main spawn-slot accounting.

OWNED: lease minting, token and identity validation, heartbeat freshness and the
       stale-lease ttl, lease invalidation plus drop and orphan sweep, exclusive
       path holding, held-slot counting and slot release inside a caller transaction.
FORBIDDEN: task lifecycle decisions, build admission and execution, release tickets,
           literature semantics, policy parsing, SQLite connections and schema.
"""

from __future__ import annotations

import os
from store import meta_get, meta_set
from policy import load_policy, parse_harness_count, policy_int, stale_seconds_resolved
from resume import adopt_latest_checkpoint

import json

from core import (
    CLAIM_FAIL,
    Any,
    Optional,
    Path,
    Sequence,
    age_seconds,
    argparse,
    datetime,
    emit,
    emit_err,
    hmac,
    now_iso,
    parse_iso,
    paths_conflict,
    require_main_actor,
    secrets,
    sqlite3,
    text_sha256,
    timezone,
    uuid,
)

from store import (
    begin_immediate,
    connect,
    emit_event,
    get_stale_seconds,
    rollback,
)


def lease_conflict(conn: sqlite3.Connection, locks: Sequence[str], except_task: str = "") -> bool:
    held = held_exclusive_paths(conn)
    mine = list(locks)
    others = [p for p, tid in held if tid != except_task]
    return paths_conflict(mine, others)

def new_run_id(explicit: Optional[str] = None) -> str:
    if explicit:
        return explicit
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"RUN-{stamp}-{uuid.uuid4().hex[:8]}"

def insert_leases(conn: sqlite3.Connection, task_id: str, run_id: str, locks: Sequence[str]) -> None:
    ts = now_iso()
    for p in locks:
        conn.execute(
            "INSERT INTO leases(path, task_id, run_id, exclusive, acquired_at) VALUES(?,?,?,?,?)",
            (p, task_id, run_id, 1, ts),
        )

def worker_lease_expiry(conn: sqlite3.Connection, root: Path) -> str:
    """Return a short renewable expiry for a worker lease.

    The lease is deliberately tied to the same stale interval used by task
    reclaim.  A heartbeat renews it; a reclaim invalidates it permanently.
    """
    ttl = max(60, min(24 * 60 * 60, get_stale_seconds(conn, root) * 2))
    return datetime.fromtimestamp(
        datetime.now(timezone.utc).timestamp() + ttl, timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

def ensure_fencing_schema(conn: sqlite3.Connection) -> None:
    """B03: add fencing columns on older DBs (idempotent)."""
    for ddl in (
        "CREATE TABLE IF NOT EXISTS task_fencing ("
        "task_id TEXT PRIMARY KEY,"
        "fencing_generation INTEGER NOT NULL DEFAULT 0,"
        "current_attempt_id TEXT NOT NULL DEFAULT '',"
        "updated_at TEXT NOT NULL DEFAULT '',"
        "note TEXT NOT NULL DEFAULT '')",
    ):
        conn.execute(ddl)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(worker_leases)")}
    for col, decl in (
        ("fencing_generation", "INTEGER NOT NULL DEFAULT 0"),
        ("attempt_id", "TEXT NOT NULL DEFAULT ''"),
        ("progress_watermark", "TEXT NOT NULL DEFAULT ''"),
        ("independent_renewals", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if col not in cols:
            conn.execute(f"ALTER TABLE worker_leases ADD COLUMN {col} {decl}")


def current_fence(conn: sqlite3.Connection, task_id: str) -> tuple[int, str]:
    ensure_fencing_schema(conn)
    row = conn.execute(
        "SELECT fencing_generation, current_attempt_id FROM task_fencing WHERE task_id=?",
        (task_id,),
    ).fetchone()
    if row is None:
        return 0, ""
    return int(row["fencing_generation"] or 0), str(row["current_attempt_id"] or "")


def bump_fence(
    conn: sqlite3.Connection,
    task_id: str,
    *,
    attempt_id: str = "",
    note: str = "takeover",
) -> int:
    """B03: new attempt raises the fence and invalidates every older lease."""
    ensure_fencing_schema(conn)
    gen, _ = current_fence(conn, task_id)
    gen += 1
    ts = now_iso()
    conn.execute(
        "INSERT INTO task_fencing(task_id, fencing_generation, current_attempt_id, updated_at, note) "
        "VALUES(?,?,?,?,?) "
        "ON CONFLICT(task_id) DO UPDATE SET "
        "fencing_generation=excluded.fencing_generation,"
        "current_attempt_id=excluded.current_attempt_id,"
        "updated_at=excluded.updated_at,"
        "note=excluded.note",
        (task_id, gen, attempt_id, ts, note),
    )
    conn.execute(
        "UPDATE worker_leases SET state='INVALIDATED', invalidated_at=?, "
        "invalidation_reason=? WHERE task_id=? AND state='ACTIVE' "
        "AND (fencing_generation IS NULL OR fencing_generation < ?)",
        (ts, f"fenced_by_generation_{gen}", task_id, gen),
    )
    return gen


def issue_worker_lease(
    conn: sqlite3.Connection,
    root: Path,
    *,
    task_id: str,
    run_id: str,
    worker_id: str,
    attempt_id: str = "",
    takeover: bool = False,
) -> dict[str, str]:
    """Issue one bearer lease to the worker selected for a claimed task.

    Only the hash is stored in SQLite.  The raw token is returned to Main so
    the harness can deliver it to the worker over its worker message channel;
    it is never part of a canonical projection or event payload.

    B03: when ``takeover`` is true (or an ACTIVE lease already exists for a
    different attempt/run), the task fence is bumped and old leases die.
    """
    ensure_fencing_schema(conn)
    worker = str(worker_id or "").strip() or f"worker:{run_id}"
    if len(worker) > 200:
        raise ValueError("worker_id_too_long")
    attempt = str(attempt_id or "").strip() or f"ATTEMPT-{run_id}"

    existing = conn.execute(
        "SELECT lease_id, run_id, attempt_id, fencing_generation FROM worker_leases "
        "WHERE task_id=? AND state='ACTIVE'",
        (task_id,),
    ).fetchall()
    any_prior = conn.execute(
        "SELECT COUNT(*) AS c FROM worker_leases WHERE task_id=? AND (run_id != ? OR attempt_id != ?)",
        (task_id, run_id, attempt),
    ).fetchone()
    has_prior_attempt = bool(any_prior and int(any_prior["c"] or 0) > 0)
    need_fence = takeover or has_prior_attempt or any(
        (str(r["run_id"] or "") != run_id or str(r["attempt_id"] or "") != attempt)
        for r in existing
    )
    if need_fence:
        gen = bump_fence(conn, task_id, attempt_id=attempt, note="new_attempt_lease")
        _adopt_checkpoint(conn, root, task_id, attempt_id=attempt, generation=gen)
    else:
        gen, _ = current_fence(conn, task_id)

    lease_id = "LEASE-" + uuid.uuid4().hex
    token = "WLEASE2_" + secrets.token_urlsafe(30)
    ts = now_iso()
    conn.execute(
        "INSERT INTO worker_leases(lease_id, task_id, run_id, worker_id, "
        "lease_token_sha256, state, issued_at, expires_at, last_heartbeat, "
        "fencing_generation, attempt_id, progress_watermark, independent_renewals) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            lease_id, task_id, run_id, worker, text_sha256(token),
            "ACTIVE", ts, worker_lease_expiry(conn, root), ts,
            gen, attempt, ts, 0,
        ),
    )
    return {
        "lease_id": lease_id,
        "lease_token": token,
        "worker_id": worker,
        "fencing_generation": str(gen),
        "attempt_id": attempt,
    }

def invalidate_worker_leases_for_task(
    conn: sqlite3.Connection, task_id: str, *, reason: str = "task_not_live"
) -> int:
    """Invalidate every lease for a task; invalidation is one-way."""
    cur = conn.execute(
        "UPDATE worker_leases SET state='INVALIDATED', invalidated_at=?, "
        "invalidation_reason=? WHERE task_id=? AND state='ACTIVE'",
        (now_iso(), str(reason or "task_not_live"), task_id),
    )
    return int(cur.rowcount or 0)

def validate_worker_lease(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    run_id: str,
    worker_id: str,
    lease_id: str,
    lease_token: str,
    fencing_generation: Optional[int] = None,
) -> tuple[bool, str, Optional[sqlite3.Row]]:
    """Validate the complete task/run/worker/lease binding.

    ``STALE_LEASE_REFUSED`` is kept distinct from a malformed/mismatched
    lease so callers can prove that a reclaimed worker cannot revive itself.
    B03: a lease whose fencing_generation is behind the task fence is dead,
    even if its token still matches.
    This function performs no writes and never refreshes a timestamp.
    """
    task = str(task_id or "").strip()
    run = str(run_id or "").strip()
    worker = str(worker_id or "").strip()
    lease = str(lease_id or "").strip()
    token = str(lease_token or "").strip()
    if not task or not run or not worker or not lease or not token:
        return False, "WORKER_LEASE_FIELDS_MISSING", None
    try:
        row = conn.execute(
            "SELECT * FROM worker_leases WHERE lease_id=?", (lease,)
        ).fetchone()
    except sqlite3.OperationalError:
        return False, "WORKER_LEASE_TABLE_MISSING", None
    if row is None:
        return False, "WORKER_LEASE_UNKNOWN", None
    if str(row["state"] or "").upper() != "ACTIVE":
        return False, "STALE_LEASE_REFUSED", row
    expires = parse_iso(str(row["expires_at"] or ""))
    if expires is None or expires <= datetime.now(timezone.utc):
        return False, "STALE_LEASE_REFUSED", row
    if (
        str(row["task_id"] or "") != task
        or str(row["run_id"] or "") != run
        or str(row["worker_id"] or "") != worker
    ):
        return False, "WORKER_LEASE_OWNERSHIP_MISMATCH", row
    wanted = str(row["lease_token_sha256"] or "").strip().lower()
    if not wanted or not hmac.compare_digest(
        wanted, text_sha256(token).lower()
    ):
        return False, "WORKER_LEASE_TOKEN_MISMATCH", row

    # Validation is read-only on every caller, including Worker mode=ro.
    # Schema migration belongs to Main issue/bump, never to lease inspection.
    try:
        fence = conn.execute(
            "SELECT fencing_generation, current_attempt_id FROM task_fencing WHERE task_id=?",
            (task,),
        ).fetchone()
        lease_gen = row["fencing_generation"]
        attempt = str(row["attempt_id"] or "")
        if (type(lease_gen) is not int or lease_gen < 0 or not attempt
                or attempt != attempt.strip() or row["invalidated_at"]):
            return False, "WORKER_LEASE_IDENTITY_INVALID", row
        # Historical first issuance records generation zero without a fence
        # row. Its real lease attempt remains mandatory and message-bound.
        if fence is None:
            if lease_gen != 0:
                return False, "FENCED_STALE_LEASE", row
        elif type(fence["fencing_generation"]) is not int or fence["fencing_generation"] < 0:
            return False, "WORKER_FENCING_SCHEMA_INVALID", row
        elif lease_gen != fence["fencing_generation"]:
            return False, "FENCED_STALE_LEASE", row
        elif not fence["current_attempt_id"] or attempt != str(fence["current_attempt_id"]):
            return False, "FENCING_ATTEMPT_MISMATCH", row
        if fencing_generation is not None and int(fencing_generation) != lease_gen:
            return False, "FENCING_GENERATION_MISMATCH", row
    except (sqlite3.DatabaseError, IndexError, KeyError, TypeError, ValueError):
        return False, "WORKER_FENCING_SCHEMA_INVALID", row

    task_row = conn.execute(
        "SELECT state, owner_run_id FROM tasks WHERE task_id=?", (task,)
    ).fetchone()
    if task_row is None:
        return False, "WORKER_LEASE_TASK_MISSING", row
    if str(task_row["owner_run_id"] or "") != run:
        return False, "WORKER_LEASE_TASK_OWNER_MISMATCH", row
    if str(task_row["state"] or "") not in {"CLAIMED", "RUNNING"}:
        return False, "STALE_LEASE_REFUSED", row
    return True, "WORKER_LEASE_VALID", row

def drop_leases_for_task(conn: sqlite3.Connection, task_id: str) -> None:
    invalidate_worker_leases_for_task(conn, task_id)
    conn.execute("DELETE FROM leases WHERE task_id=?", (task_id,))

def heartbeat_iso(row: sqlite3.Row) -> str:
    return (row["heartbeat"] or row["claimed_at"] or "") if row is not None else ""

def is_heartbeat_stale(row: sqlite3.Row, stale_s: int) -> bool:
    return age_seconds(heartbeat_iso(row)) >= stale_s

def drop_orphan_leases(conn: sqlite3.Connection) -> None:
    conn.execute(
        "DELETE FROM leases WHERE task_id NOT IN ("
        "SELECT task_id FROM tasks WHERE state IN ('CLAIMED','RUNNING'))"
    )


def held_exclusive_paths(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    rows = conn.execute("SELECT path, task_id FROM leases WHERE exclusive=1").fetchall()
    return [(str(row["path"]), str(row["task_id"])) for row in rows]


def slots_held_count(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD'"
    ).fetchone()
    return int(row["n"] or 0)


def release_held_slots(
    conn: sqlite3.Connection,
    *,
    task_id: str = "",
    run_id: str = "",
    root: Optional[Path] = None,
    reason: str = "task_left_live",
) -> int:
    """Release HELD agent slots for a task or run within the caller transaction."""
    clauses: list[str] = []
    args: list[Any] = []
    if task_id:
        clauses.append("task_id=?")
        args.append(task_id)
    if run_id:
        clauses.append("holder=?")
        args.append(run_id)
    if not clauses:
        return 0
    rows = list(
        conn.execute(
            "SELECT slot_id FROM agent_slots WHERE state='HELD' AND ("
            + " OR ".join(clauses)
            + ")",
            args,
        )
    )
    for row in rows:
        conn.execute(
            "UPDATE agent_slots SET state='RELEASED' WHERE slot_id=? AND state='HELD'",
            (row["slot_id"],),
        )
    if rows and root is not None:
        emit_event(
            conn,
            "SLOT_RELEASE",
            task_id=task_id,
            run_id=run_id,
            payload={"reason": reason, "n": len(rows)},
            root=root,
        )
    return len(rows)


def release_detached_held_slots(conn: sqlite3.Connection, root: Path) -> int:
    """Release HELD slots whose bound task is no longer live."""
    rows = list(
        conn.execute(
            "SELECT slot_id, task_id, holder, role, claimed_at, heartbeat FROM agent_slots WHERE state='HELD'"
        )
    )
    released = 0
    for row in rows:
        if str(row["role"] or "") == "harness_reconcile":
            continue
        task_id = str(row["task_id"] or "")
        if not task_id:
            hb = str(row["heartbeat"] or row["claimed_at"] or "")
            if hb:
                try:
                    if age_seconds(hb) > 300:
                        conn.execute(
                            "UPDATE agent_slots SET state='RELEASED' WHERE slot_id=? AND state='HELD'",
                            (row["slot_id"],),
                        )
                        released += 1
                except Exception:
                    pass
            continue
        task = conn.execute(
            "SELECT state FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if task is not None and str(task["state"] or "") in {"CLAIMED", "RUNNING"}:
            continue
        conn.execute(
            "UPDATE agent_slots SET state='RELEASED' WHERE slot_id=? AND state='HELD'",
            (row["slot_id"],),
        )
        released += 1
    if released:
        emit_event(
            conn,
            "SLOT_RELEASE",
            payload={"reason": "detached_held_nonlive_task", "n": released},
            root=root,
        )
    return released


def count_held_slots_for_nonlive_tasks(conn: sqlite3.Connection) -> int:
    count = 0
    for row in conn.execute(
        "SELECT task_id, role FROM agent_slots WHERE state='HELD'"
    ):
        if str(row["role"] or "") == "harness_reconcile":
            continue
        task_id = str(row["task_id"] or "")
        if not task_id:
            continue
        task = conn.execute(
            "SELECT state FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if task is None or str(task["state"] or "") not in {"CLAIMED", "RUNNING"}:
            count += 1
    return count


def reconcile_spawn_outbox(conn: sqlite3.Connection, *, root: Optional[Path] = None) -> int:
    """FPG-017: Reconcile dangling PENDING spawn_outbox entries.

    Transitions PENDING entries where:
    - the slot is absent or no longer HELD -> CANCELLED (error: SLOT_RELEASED_OR_ABSENT)
    - the task is terminal (DONE, FAILED, CANCELLED, PARKED, REJECTED) or absent -> STALE (error: TASK_TERMINAL_OR_ABSENT)

    Preserves full audit history (never deletes outbox rows).
    """
    ts = now_iso()
    reconciled = 0
    try:
        pending_rows = conn.execute(
            "SELECT outbox_id, task_id, slot_id FROM spawn_outbox WHERE state='PENDING'"
        ).fetchall()
    except sqlite3.OperationalError:
        return 0

    for row in pending_rows:
        outbox_id = row["outbox_id"]
        task_id = str(row["task_id"] or "").strip()
        slot_id = str(row["slot_id"] or "").strip()

        slot_row = None
        if slot_id:
            slot_row = conn.execute(
                "SELECT state FROM agent_slots WHERE slot_id=?", (slot_id,)
            ).fetchone()

        task_row = None
        if task_id:
            task_row = conn.execute(
                "SELECT state FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()

        slot_dead = slot_row is None or str(slot_row["state"] or "") != "HELD"
        task_dead = task_row is None or str(task_row["state"] or "").upper() in (
            "DONE", "FAILED", "CANCELLED", "PARKED", "REJECTED"
        )

        if slot_dead or task_dead:
            new_state = "STALE" if task_dead else "CANCELLED"
            reason = "TASK_TERMINAL_OR_ABSENT" if task_dead else "SLOT_RELEASED_OR_ABSENT"
            conn.execute(
                "UPDATE spawn_outbox SET state=?, acked_at=?, ack_error=? WHERE outbox_id=?",
                (new_state, ts, reason, outbox_id),
            )
            reconciled += 1
            if root is not None:
                emit_event(
                    conn,
                    "SPAWN_OUTBOX_RECONCILE",
                    task_id=task_id,
                    payload={
                        "outbox_id": outbox_id,
                        "slot_id": slot_id,
                        "old_state": "PENDING",
                        "new_state": new_state,
                        "reason": reason,
                    },
                    root=root,
                )
    return reconciled


def cmd_spawn_outbox_reconcile(args: argparse.Namespace) -> int:
    """FPG-017: Reconcile dangling PENDING spawn outbox entries."""
    if not require_main_actor(args, "spawn_outbox_reconcile"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        n = reconcile_spawn_outbox(conn, root=root)
        conn.execute("COMMIT")
        emit(f"RECONCILED_OUTBOX={n}")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()


def harness_fresh_seconds(root: Path) -> int:
    pol = load_policy(root)
    n = policy_int(pol, "HARNESS_FRESH_SECONDS", 0)
    if n > 0:
        return n
    return stale_seconds_resolved(pol)


def harness_snapshot(
    conn: sqlite3.Connection, root: Path
) -> tuple[str, Optional[int]]:
    """Return (FRESH|STALE|UNKNOWN, count). Env count is always FRESH for this process."""
    env_n = parse_harness_count(os.environ.get("COORD_HARNESS_LIVE_COUNT", ""))
    if env_n is not None:
        return "FRESH", env_n
    raw = meta_get(conn, "harness_live_count", "")
    n = parse_harness_count(raw)
    if n is None:
        return "UNKNOWN", None
    ts = meta_get(conn, "harness_live_count_ts", "")
    if not ts or age_seconds(ts) >= harness_fresh_seconds(root):
        return "STALE", n
    return "FRESH", n


def persist_harness_count(
    conn: sqlite3.Connection,
    n: int,
    *,
    root: Path,
    agent: str = "root",
    note: str = "",
) -> None:
    meta_set(conn, "harness_live_count", str(n))
    meta_set(conn, "harness_live_count_ts", now_iso())
    payload: dict[str, Any] = {"H": n, "source": "coord.py", "role": "root"}
    if note:
        payload["note"] = note
    emit_event(conn, "HARNESS_LIVE", agent=agent, payload=payload, root=root)


def reconcile_slots_to_count(
    conn: sqlite3.Connection,
    want: int,
    *,
    root: Path,
    cap: int,
    agent: str = "root",
    note: str = "harness-reconcile",
    record_observation: bool = True,
) -> dict[str, Any]:
    """Reconcile count-only reservations while retaining current worker allocations."""
    want = max(0, int(want))
    target = min(want, cap)
    held_rows = list(
        conn.execute(
            "SELECT slot_id, role, claimed_at, task_id, holder FROM agent_slots WHERE state='HELD' "
            "ORDER BY CASE WHEN role='harness_reconcile' THEN 0 "
            "WHEN task_id='' OR holder='' THEN 1 ELSE 2 END, claimed_at ASC"
        )
    )
    n = len(held_rows)
    created = 0
    released = 0
    ts = now_iso()
    if n > target:
        for row in held_rows:
            if released == n - target:
                break
            if _slot_has_current_spawn(conn, row):
                continue
            conn.execute(
                "UPDATE agent_slots SET state='RELEASED' WHERE slot_id=? AND state='HELD'",
                (row["slot_id"],),
            )
            # A global count-only release retroactively closes every grant interval.
            # Report the stable slot ID, including for anonymous reservations.
            emit_event(conn, "SLOT_RELEASE", run_id=row["holder"],
                       payload={"slot_id": row["slot_id"], "holder": row["holder"],
                                "reason": "harness_count"}, root=root)
            released += 1
    elif n < target:
        for _i in range(target - n):
            slot_id = f"SLOT-REC-{uuid.uuid4().hex[:12]}"
            holder = f"HARNESS-REC-{uuid.uuid4().hex[:8]}"
            conn.execute(
                "INSERT INTO agent_slots(slot_id, holder, parent_slot_id, role, task_id, state, "
                "claimed_at, heartbeat, note) VALUES(?,?,?,?,?,?,?,?,?)",
                (slot_id, holder, "", "harness_reconcile", "", "HELD", ts, ts, note),
            )
            created += 1
    if record_observation:
        persist_harness_count(conn, want, root=root, agent=agent, note=note)
    held = slots_held_count(conn)
    reconcile_spawn_outbox(conn, root=root)
    if created:
        emit_event(conn, "SLOT_CLAIM", payload={"reconcile": True, "want": want,
                   "held": held, "created": created, "released": 0}, root=root)
    return {
        "want": want,
        "target": target,
        "held": held,
        "created": created,
        "released": released,
        "full": want > cap,
    }


def _stage_spawn_lease(conn: sqlite3.Connection, row: sqlite3.Row, holder: str):
    """Read the one active lease and its fence inside the allocation/ACK transaction."""
    if row["state"] not in {"CLAIMED", "RUNNING"} or row["owner_role"] != "CHILD_WORKER":
        return None, "STAGE_SPAWN_REQUIRES_CLAIMED_CHILD"
    run_id = row["owner_run_id"]
    if not run_id or not holder:
        return None, "STAGE_SPAWN_OWNER_MISSING"
    leases = conn.execute(
        "SELECT run_id,worker_id,attempt_id,fencing_generation,issued_at,expires_at,invalidated_at "
        "FROM worker_leases WHERE task_id=? AND state='ACTIVE' LIMIT 2", (row["task_id"],),
    ).fetchall()
    if len(leases) == 1:
        lease = leases[0]
        fence = conn.execute(
            "SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
            (row["task_id"],),
        ).fetchone()
        generation, attempt = (tuple(fence) if fence else (0, ""))
        now = parse_iso(now_iso())
        issued = parse_iso(str(lease["issued_at"] or ""))
        expires = parse_iso(str(lease["expires_at"] or ""))
        if (lease["run_id"] == run_id and lease["worker_id"] and holder in {run_id, lease["worker_id"]}
                and lease["attempt_id"] and not lease["invalidated_at"]
                and lease["fencing_generation"] == generation
                and (lease["attempt_id"] == attempt or (generation == 0 and not attempt))
                and issued and now and expires and issued <= now < expires):
            return lease, ""
    return None, "STAGE_SPAWN_OWNER_OR_LEASE_MISMATCH"


def _outbox_matches_lease(conn, box, slot, lease):
    """Use the allocation's persisted identity for pending and acknowledged reservations."""
    acked = box["state"] == "ACKED"
    if not acked and box["state"] != "PENDING":
        return False
    created = parse_iso(str(box["created_at"] or ""))
    issued = parse_iso(lease["issued_at"])
    now = parse_iso(now_iso())
    host = lease["worker_id"] if acked else slot["holder"]
    if (slot["task_id"] != box["task_id"] or slot["role"] != box["role"]
            or box["host_actor_id"] != host or box["ack_error"]
            or not created or not (issued <= created <= now)):
        return False
    if acked:
        ack = parse_iso(str(box["acked_at"] or ""))
        if not ack or not (created <= ack <= now):
            return False
    if box["attempt_id"] == lease["attempt_id"]:
        return True
    # Only a first-generation ACK with exactly one historical lease predates
    # attempt binding unambiguously. A blank pending request has no such proof.
    return (acked and not box["attempt_id"] and lease["fencing_generation"] == 0
            and conn.execute("SELECT count(*) FROM worker_leases WHERE task_id=?",
                             (box["task_id"],)).fetchone()[0] == 1)


def _slot_has_current_spawn(conn, slot):
    if not slot["task_id"] or not slot["holder"]:
        return False
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (slot["task_id"],)).fetchone()
    if task is None:
        return False
    lease, error = _stage_spawn_lease(conn, task, slot["holder"])
    if error:
        return False
    origins = conn.execute(
        "SELECT * FROM spawn_outbox WHERE slot_id=? AND state IN ('PENDING','ACKED') LIMIT 2",
        (slot["slot_id"],),
    ).fetchall()
    if len(origins) != 1 or not _outbox_matches_lease(conn, origins[0], slot, lease):
        return False
    # A copied slot/outbox pair does not establish an allocation. Verify the
    # identity-bound event that Main commits in the same allocation transaction.
    origin = conn.execute(
        "WITH claims(data) AS (SELECT CASE WHEN json_valid(payload) THEN payload END "
        "FROM events WHERE event_type='SLOT_CLAIM' AND task_id=? AND run_id=?) "
        "SELECT count(*) FROM claims WHERE json_extract(data,'$.slot_id')=? "
        "AND json_type(data,'$.identity_bound')='true' AND json_extract(data,'$.role')=?",
        (slot["task_id"], slot["holder"], slot["slot_id"], slot["role"]),
    ).fetchone()
    return origin[0] == 1


def _stage_spawn_owner_error(conn: sqlite3.Connection, row: sqlite3.Row, holder: str,
                             *, require_worker_id: bool = False) -> str:
    lease, error = _stage_spawn_lease(conn, row, holder)
    if not error and require_worker_id and holder != lease["worker_id"]:
        return "STAGE_SPAWN_OWNER_OR_LEASE_MISMATCH"
    return error


def current_occupancy_h(conn: sqlite3.Connection, root: Path) -> int:
    n = harness_snapshot(conn, root)[1]
    if n is not None:
        return int(n)
    return slots_held_count(conn)


def _adopt_checkpoint(conn, root, task_id, *, attempt_id, generation=None):
    """Transfer a checkpoint through the same attempt-owned metadata path for both claim roles."""
    try:
        if generation is None:
            generation, _ = current_fence(conn, task_id)
        adoption = adopt_latest_checkpoint(root, task_id, attempt_id=attempt_id, generation=generation)
        if adoption.get("adopted"):
            meta_set(conn, f"checkpoint_adopt:{task_id}", json.dumps(adoption, ensure_ascii=False))
    except Exception:
        # Checkpoints remain best-effort; claim authority comes from the lease and fence.
        pass
