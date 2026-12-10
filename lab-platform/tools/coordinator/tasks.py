#!/usr/bin/env python3
"""Task lifecycle: claim, start, finish, block and release, plus sync, recovery and refill.

OWNED: task row insert and JSONL/SQLite sync, claim preflight and dispatch gating,
       runtime state transitions with heartbeat, finish/block/release, status
       aggregation, slot reconciliation, refill planning, the spawn-slot command
       surface on top of lease accounting, promote and breakthrough handling.
FORBIDDEN: release FSM and tickets, build classification and execution internals
           (owned by builds), projection and evidence generation, Main CLI wiring.
"""

from __future__ import annotations

from leases import (
    harness_fresh_seconds,
    harness_snapshot,
    persist_harness_count,
    reconcile_slots_to_count,
    _stage_spawn_lease,
    _outbox_matches_lease,
    _slot_has_current_spawn,
    _stage_spawn_owner_error,
    current_occupancy_h,
)

from task_state import (
    live_execution_mode,
    transition_pending,
    claim_owner_role,
    insert_task_row,
    update_task_keep_runtime_state,
    update_task_plan_fields,
    applied_thaw_task_ids,
    reconcile_applied_thaw,
    freeze_ready_for_architecture,
    architecture_ready_count,
    scout_live_count,
    claim_row,
    jsonl_sqlite_protected_drift,
    gate_bit_true,
    promotion_gates_ok,
    in_core_gate_unpaid,
)
import p02_formal_gate_r1212 as p02_formal
import math_review_intake

from projection_journal import (
    capture_shared_projection,
    commit_shared_projection,
)

from build_fingerprint import current_job_fingerprint
from build_terminal import terminal_observation as _ordinary_lean_terminal_observation

from program import active_program, load_manifest, program_snapshot_read, validate_task_finish


from core import (
    ALLOWED_REJECTED_MARKERS, ARCHITECTURE_SPAWN_ATTEMPTS_META, Any, CLAIMABLE_BY_ID_STATES,
    CLAIM_FAIL, EXECUTION_MODE_META, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE,
    EVENT_TYPES, JSONL_NON_AUTHORITATIVE_STATES, OBJECT_DISPATCH_LANES, Optional,
    POLICY_BLOCKER_RE, PROMOTION_GATES, PROTECTED_RUNTIME_STATES, Path, Preflight,
    READY_MUST_NOT_CLOBBER, REJECTED_LITERAL_MARKERS, SPAWN_CONTRACT, TRUTHY_FLAGS, UPSERT_COLS,
    WAIT_REVIEW_EQUIV, _REJECTED_THEOREM_IDS, _read_json_object, age_seconds, argparse, emit,
    emit_err, exclusive_lock_paths, is_human_check_path, is_shared_ledger_path, json, now_iso, os,
    parse_iso, parse_path_list, re, require_main_actor, root_scratch_paths, sqlite3, uuid,
)

import architecture_policy
import architecture_milestones
import stage_policy
import research_continuity as research_continuity
import build_neg_cache as bnc
import worker_protocol as worker_messages
from scope_batch import choose_scope_disjoint_rows

from builds import sweep_stale
from build_history import dependency_status

from leases import (
    cmd_spawn_outbox_reconcile,
    current_fence,
    insert_leases,
    issue_worker_lease,
    is_heartbeat_stale,
    lease_conflict,
    new_run_id,
    reconcile_spawn_outbox,
    slots_held_count,
    validate_worker_lease,
    worker_lease_expiry,
)
from literature import (
    build_deps_satisfied,
    deps_satisfied,
    ensure_literature_scout_admissions,
    literature_gate_preflight,
    load_literature_ledger,
    parse_build_depends_on,
    redirect_known_literature_tasks,
)
from policy import (
    apply_memory_tick, architecture_mode_enabled, autm2_fibre_dispatch_suppressed,
    effective_worker_cap, execution_mode, execution_matrix, harness_live_count_label,
    host_critical_active, is_architecture_task, is_autm2_fibre_task_id, lake_max_from_policy,
    literature_gate_enabled, load_policy, memory_state, normalize_role, parse_harness_count,
    policy_flag, policy_int, preferred_band_from_policy, ready_reservoir_target_from_policy,
    refill_threshold_from_policy, repo_worker_cap_from_policy, role_dispatch_allowed,
    root_reserve_from_policy, runtime_soft_fill_ceiling, runtime_worker_cap,
    scout_fraction_from_policy, stale_seconds_resolved, target_active_from_policy,
)
from store import (
    begin_immediate,
    connect,
    connect_read_only,
    dedup_tasks_jsonl,
    emit_event,
    get_capacity,
    get_stale_seconds,
    ingest_task_watches,
    meta_get,
    meta_set,
    projection_stale_s,
    read_jsonl_records,
    rec_to_row,
    rollback,
    tokens_used,
    writeback_runtime_states_to_jsonl,
)
from task_state import (
    clear_runtime, get_task, task_execution_role_error, task_dispatch_value, task_novelty_key,
    task_independent_verification, low_suppressed, novelty_holder, value_gate_error,
    is_umbrella_row, route_key_ready_holder, _row_get, jsonl_raw_dict, _row_text,
    frontier_meta_incomplete, payload_int,
)
from execution_mode import emit_mode_status












import frontier_continuation as _static_frontier_continuation
import performance_acceptance_r122 as _static_performance_acceptance_r122


def sync_jsonl(conn: sqlite3.Connection, jsonl_path: Path) -> tuple[int, int]:
    recs = read_jsonl_records(jsonl_path)
    preexisting_ids = {
        r["task_id"] for r in conn.execute("SELECT task_id FROM tasks")
    }
    n = 0
    skipped = 0
    for rec in recs:
        row = rec_to_row(rec)
        if not row["task_id"]:
            continue
        existing = conn.execute(
            "SELECT state, blocker FROM tasks WHERE task_id=?", (row["task_id"],)
        ).fetchone()
        jsonl_state = row["state"]
        if existing is None:
            value_error = value_gate_error(rec)
            if value_error:
                skipped += 1
                emit_err(
                    f"VALUE_GATE_REJECTED TASK_ID={row['task_id']} "
                    f"REASON={value_error}"
                )
                continue
            alias_of = str(rec.get("alias_of") or "").strip()
            # Only refuse a brand-new READY against holders already in sqlite
            # before this sync. Same-file GATE/XV/PROMOTE twins must still ingest.
            if jsonl_state == "READY" and not alias_of:
                holder = route_key_ready_holder(conn, row["route_key"], row["task_id"])
                if holder is not None and holder["task_id"] in preexisting_ids:
                    skipped += 1
                    emit_err(
                        f"SKIP_ROUTE_KEY TASK_ID={row['task_id']} ROUTE_KEY={row['route_key']} "
                        f"HELD_BY={holder['task_id']} HELD_STATE={holder['state']}"
                    )
                    continue
            if alias_of:
                canon = conn.execute(
                    "SELECT state FROM tasks WHERE task_id=?", (alias_of,)
                ).fetchone()
                if canon is not None:
                    row["state"] = canon["state"]
            insert_task_row(conn, row)
            ingest_task_watches(conn, rec)
            n += 1
            continue
        cur = existing["state"]
        keep_state = (
            cur in PROTECTED_RUNTIME_STATES
            or str(row["task_id"]).startswith("TASK-LF-")
            or cur == "FROZEN"
            or (jsonl_state == "READY" and cur in READY_MUST_NOT_CLOBBER)
            or jsonl_state in JSONL_NON_AUTHORITATIVE_STATES
        )
        if keep_state:
            update_task_keep_runtime_state(conn, row, existing["blocker"], jsonl_state)
        else:
            update_task_plan_fields(conn, row, include_state=True)
        ingest_task_watches(conn, rec)
        n += 1
    meta_set(conn, "last_sync", now_iso())
    return n, skipped





def cmd_init(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "init"):
        return CLAIM_FAIL
    root = Path(args.root)
    db = Path(args.db)
    jsonl = Path(args.jsonl)
    projection_before = capture_shared_projection(root, [str(jsonl)], operation="MAIN_TASK_SYNC")
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        n, skipped = sync_jsonl(conn, jsonl)
        thaw_ids = applied_thaw_task_ids(root)
        thaw_reconciled = reconcile_applied_thaw(conn, root)
        gc_marked, gc_requed, _gc_ids = sweep_stale(conn, root, requeue_marked=True)
        apply_memory_tick(conn, root)
        admitted = ensure_literature_scout_admissions(conn, root)
        redirected = redirect_known_literature_tasks(conn, root)
        parked = park_unready(conn, root)
        frozen_n = sum(1 for _tid, dest, _reason in parked if dest == "FROZEN")
        # Legacy gate rows are historical observations, never sync prerequisites.
        gates_n, gates_false = 0, 0
        conn.execute("COMMIT")
        dedup_n = dedup_tasks_jsonl(jsonl)
        wb = writeback_runtime_states_to_jsonl(conn, jsonl)
        wb_thaw = writeback_runtime_states_to_jsonl(
            conn, jsonl, only_ids=thaw_ids, force=True
        )
        wb_lit = writeback_runtime_states_to_jsonl(
            conn,
            jsonl,
            only_ids=[task_id for task_id, _old, _new in redirected],
            include_literature=True,
            force=True,
        )
        if dedup_n or wb or wb_thaw or wb_lit:
            commit_shared_projection(root, projection_before, [str(jsonl)])
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()
    emit(
        f"INIT_OK DB={db} JSONL={jsonl} TASKS={n} "
        f"SKIPPED_ROUTE_KEY={skipped} JSONL_WRITEBACK={wb} "
        f"LITERATURE_SCOUT_ADMITTED_N={len(admitted)} "
        f"LITERATURE_REDIRECT_N={len(redirected)} JSONL_LITERATURE_WRITEBACK={wb_lit} "
        f"ARCH_FREEZE_N={frozen_n} "
        f"THAW_RECONCILED_N={len(thaw_reconciled)} "
        f"THAW_JSONL_WRITEBACK={wb_thaw} "
        f"STALE_GC={gc_marked} STALE_REQUEUED={gc_requed} "
        f"CORE_GATES_ROWS={gates_n} CORE_GATES_FALSE={gates_false} CORE_GATES_RETIRED=1"
        + (f" JSONL_DEDUP={dedup_n}" if dedup_n else "")
    )
    return 0

def cmd_sync(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "sync"):
        return CLAIM_FAIL
    root = Path(args.root)
    db = Path(args.db)
    jsonl = Path(args.jsonl)
    projection_before = capture_shared_projection(root, [str(jsonl)], operation="MAIN_TASK_SYNC")
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        n, skipped = sync_jsonl(conn, jsonl)
        thaw_ids = applied_thaw_task_ids(root)
        thaw_reconciled = reconcile_applied_thaw(conn, root)
        gc_marked, gc_requed, _gc_ids = sweep_stale(conn, root, requeue_marked=True)
        apply_memory_tick(conn, root)
        admitted = ensure_literature_scout_admissions(conn, root)
        redirected = redirect_known_literature_tasks(conn, root)
        parked = park_unready(conn, root)
        frozen_n = sum(1 for _tid, dest, _reason in parked if dest == "FROZEN")
        # Legacy gate rows are historical observations, never sync prerequisites.
        gates_n, gates_false = 0, 0
        conn.execute("COMMIT")
        dedup_n = dedup_tasks_jsonl(jsonl)
        wb = writeback_runtime_states_to_jsonl(conn, jsonl)
        wb_thaw = writeback_runtime_states_to_jsonl(
            conn, jsonl, only_ids=thaw_ids, force=True
        )
        wb_lit = writeback_runtime_states_to_jsonl(
            conn,
            jsonl,
            only_ids=[task_id for task_id, _old, _new in redirected],
            include_literature=True,
            force=True,
        )
        if dedup_n or wb or wb_thaw or wb_lit:
            commit_shared_projection(root, projection_before, [str(jsonl)])
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()
    emit(
        f"SYNC_OK DB={db} JSONL={jsonl} TASKS={n} "
        f"SKIPPED_ROUTE_KEY={skipped} JSONL_WRITEBACK={wb} "
        f"LITERATURE_SCOUT_ADMITTED_N={len(admitted)} "
        f"LITERATURE_REDIRECT_N={len(redirected)} JSONL_LITERATURE_WRITEBACK={wb_lit} "
        f"ARCH_FREEZE_N={frozen_n} "
        f"THAW_RECONCILED_N={len(thaw_reconciled)} "
        f"THAW_JSONL_WRITEBACK={wb_thaw} "
        f"STALE_GC={gc_marked} STALE_REQUEUED={gc_requed} "
        f"CORE_GATES_ROWS={gates_n} CORE_GATES_FALSE={gates_false} CORE_GATES_RETIRED=1"
        + (f" JSONL_DEDUP={dedup_n}" if dedup_n else "")
    )
    return 0

def claim_preflight(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    root: Path,
    *,
    lane: Optional[str] = None,
    check_leases: bool = True,
) -> Preflight:
    """Read-only. True iff claim --task would succeed (ignoring the claim write)."""
    task_id = str(row["task_id"] or "")
    state = str(row["state"] or "")
    stage_error = stage_policy.preflight_error(conn, root, row)
    if stage_error:
        return Preflight(False, "STAGE_POLICY", stage_error)
    if state == "READY":
        formal_priority = formal_link_selection_error(root, conn, row)
        if formal_priority:
            return Preflight(False, "FORMAL_PRIORITY", formal_priority)
    if transition_pending(conn):
        return Preflight(False, "MODE_TRANSITION", "execution mode transition pending")
    value_error = value_gate_error(jsonl_raw_dict(row))
    if value_error:
        return Preflight(False, "VALUE_GATE", value_error)
    if state == "FROZEN":
        return Preflight(False, "FROZEN", "frozen")
    frontier_preflight_error = _static_frontier_continuation.preflight_error
    frontier_error = frontier_preflight_error(root, row)
    if frontier_error:
        return Preflight(False, "OPEN_FRONTIER", frontier_error)
    if architecture_mode_enabled(conn, root) and not is_architecture_task(row):
        return Preflight(
            False,
            "ARCH_REPAIR_FREEZE",
            "only ARCHITECTURE/AUDIT/CLEANUP/VALIDATION cards are dispatchable",
        )
    if autm2_fibre_dispatch_suppressed(root) and is_autm2_fibre_task_id(task_id):
        return Preflight(False, "SUPPRESSED", "AUTM2_FIBRE")
    if task_dispatch_value(row) == "LOW" and policy_flag(
        load_policy(root), "LOW_NEVER_FILL", True
    ):
        return Preflight(False, "LOW", "LOW_NEVER_FILL")
    if state == "PARKED":
        return Preflight(False, "PARKED", str(row["blocker"] or "PARKED"))
    if state == "BLOCKED":
        return Preflight(False, "NO_READY", "BLOCKED")
    missing_meta = frontier_meta_incomplete(row)
    if missing_meta:
        return Preflight(False, "META", ",".join(missing_meta))
    lit_pf = literature_gate_preflight(conn, row, root)
    if lit_pf is not None:
        return lit_pf
    if state not in CLAIMABLE_BY_ID_STATES:
        return Preflight(False, "NO_READY", state or "NO_READY")
    if lane and str(row["lane"] or "") != lane:
        return Preflight(False, "NO_READY", "lane_mismatch")
    if not task_independent_verification(row):
        holder = novelty_holder(conn, task_novelty_key(row), task_id)
        if holder is not None:
            return Preflight(
                False,
                "NOVELTY",
                f"HELD_BY={holder['task_id']}\nHELD_STATE={holder['state']}",
            )
    if not deps_satisfied(conn, parse_path_list(row["depends_on"])):
        return Preflight(False, "DEPS", "depends_on")
    blocker = str(row["blocker"] or "").strip()
    if state == "READY" and blocker and blocker != "THUNDER_RELEASE_SELECTIVE_THAW":
        return Preflight(False, "BLOCKER", blocker)
    build_ids = parse_build_depends_on(row)
    historical_build_ids = [
        build_id
        for build_id in build_ids
        if dependency_status(conn, build_id) == "HISTORICAL_REVALIDATION_REQUIRED"
    ]
    if historical_build_ids:
        return Preflight(
            False,
            "BUILD_DEP",
            "HISTORICAL_REVALIDATION_REQUIRED:" + ",".join(historical_build_ids),
        )
    if not build_deps_satisfied(conn, build_ids):
        return Preflight(False, "BUILD_DEP", ",".join(build_ids))
    write_paths = parse_path_list(row["write_set"])
    task_lane = str(row["lane"] or "").strip().lower()
    if task_lane in OBJECT_DISPATCH_LANES and (
        any(is_shared_ledger_path(p) for p in write_paths)
        or any(is_human_check_path(p) for p in write_paths)
    ):
        return Preflight(False, "LEDGER", "SHARED_LEDGER_WRITE_FORBIDDEN")
    if task_targets_rejected_literal(row, root):
        return Preflight(False, "REJECTED", "REJECTED_LITERAL_PROOF_FORBIDDEN")
    if check_leases:
        locks = exclusive_lock_paths(write_paths)
        if lease_conflict(conn, locks, except_task=task_id):
            return Preflight(False, "CONFLICT", "WRITE_CONFLICT")
    return Preflight(True, "CLAIMABLE", "")

def emit_preflight_failure(pf: Preflight, row: Optional[sqlite3.Row] = None) -> None:
    if pf.code == "FROZEN":
        emit("FROZEN")
        return
    if pf.code == "FORMAL_PRIORITY":
        emit("FORMAL_PRIORITY")
        emit("REASON=" + pf.reason)
        return
    if pf.code == "ARCH_REPAIR_FREEZE":
        emit("ARCHITECTURE_REPAIR_FREEZE")
        emit("REASON=" + str(pf.reason or "math advancement disabled"))
        return
    if pf.code == "MODE_TRANSITION":
        emit("EXECUTION_MODE_TRANSITION_PENDING")
        emit("REASON=" + str(pf.reason or "transition pending"))
        return
    if pf.code == "VALUE_GATE":
        emit("VALUE_GATE_REJECTED")
        emit("REASON=" + str(pf.reason or "value basis missing"))
        return
    if pf.code == "SUPPRESSED":
        emit("DISPATCH_SUPPRESSED")
        emit("REASON=AUTM2_FIBRE")
        return
    if pf.code == "LOW":
        emit("LOW_NEVER_FILL")
        return
    if pf.code == "META":
        emit("MISSING_FRONTIER_META")
        if pf.reason:
            emit("MISSING=" + pf.reason)
        return
    if pf.code in {"PROOF_ROUTE_REQUIRED", "PROOF_ROUTE_UNRESOLVED"}:
        emit("PROOF_ROUTE_REQUIRED")
        emit("REASON=" + str(pf.reason or pf.code))
        return
    if pf.code == "NOVELTY":
        emit("DUPLICATE_NOVELTY")
        for line in str(pf.reason or "").splitlines():
            if line:
                emit(line)
        return
    if pf.code in {
        "LIT_GATE",
        "LIT_SCOUT_LIMIT",
        "LIT_KNOWN_REDIRECT",
        "LIT_STOP",
        "PROOF_ROUTE_REQUIRED",
        "PROOF_ROUTE_UNRESOLVED",
    }:
        emit("LITERATURE_GATE_BLOCKED")
        emit("REASON=" + str(pf.reason or pf.code))
        return
    if pf.code in {"LEDGER", "WRITE"}:
        emit("SHARED_LEDGER_WRITE_FORBIDDEN")
        if row is not None:
            emit("WRITE_SET=" + ",".join(parse_path_list(row["write_set"])))
        return
    if pf.code == "REJECTED":
        emit("REJECTED_LITERAL_PROOF_FORBIDDEN")
        return
    if pf.code == "CONFLICT":
        emit("WRITE_CONFLICT")
        return
    if pf.code == "PARKED":
        emit("PARKED")
        return
    emit("NO_READY")


def park_unready(conn: sqlite3.Connection, root: Path) -> list[tuple[str, str, str]]:
    """Move READY rows that cannot be claimed to PARKED or BLOCKED. No fibre remint."""
    ensure_literature_scout_admissions(conn, root)
    reconcile_program_dependencies(conn, root)
    moved: list[tuple[str, str, str]] = [
        (tid, "FROZEN", "FROZEN_BY_ARCH_REPAIR")
        for tid in freeze_ready_for_architecture(conn, root)
    ]
    rows = list(conn.execute("SELECT * FROM tasks WHERE state='READY'"))
    for row in rows:
        tid = str(row["task_id"] or "")
        blocker = str(row["blocker"] or "").strip()
        dest = ""
        reason = ""
        if is_autm2_fibre_task_id(tid) and autm2_fibre_dispatch_suppressed(root):
            dest, reason = "PARKED", "POLICY_SUPPRESSED_AUTM2_FIBRE"
        elif not deps_satisfied(conn, parse_path_list(row["depends_on"])):
            dest, reason = "BLOCKED", "DEPS_UNSATISFIED"
        elif task_dispatch_value(row) == "LOW" and policy_flag(
            load_policy(root), "LOW_NEVER_FILL", True
        ):
            dest, reason = "PARKED", "LOW_NEVER_FILL"
        elif blocker and POLICY_BLOCKER_RE.search(blocker):
            dest, reason = "PARKED", "POLICY_BLOCKER"
        elif blocker and blocker != "THUNDER_RELEASE_SELECTIVE_THAW":
            dest, reason = "PARKED", "NONEMPTY_BLOCKER"
        else:
            pf = claim_preflight(conn, row, root, check_leases=False)
            if pf.ok:
                continue
            if pf.code == "CONFLICT":
                continue
            dest, reason = "PARKED", pf.code
        new_blocker = blocker or reason
        conn.execute(
            "UPDATE tasks SET state=?, blocker=? WHERE task_id=? AND state='READY'",
            (dest, new_blocker, tid),
        )
        moved.append((tid, dest, reason))
    return moved

def ready_not_claimable_rows(
    conn: sqlite3.Connection, root: Path
) -> list[tuple[str, str, str]]:
    bad: list[tuple[str, str, str]] = []
    for row in conn.execute("SELECT * FROM tasks WHERE state='READY'"):
        pf = claim_preflight(conn, row, root, check_leases=False)
        if not pf.ok:
            bad.append((str(row["task_id"]), pf.code, pf.reason))
    return bad


def rejected_theorem_ids(root: Path) -> frozenset[str]:
    """Cached set of theorem_ids whose semantic_verdict is REJECTED_*.

    v2.3 P1-5 firewall: a theorem formally rejected (kernel CE on the literal)
    must not be re-dispatched as a literal-proof task.
    """
    global _REJECTED_THEOREM_IDS
    if _REJECTED_THEOREM_IDS is not None and _REJECTED_THEOREM_IDS[1] == str(root):
        return _REJECTED_THEOREM_IDS[0]
    ids: set[str] = set()
    path = root / "docs" / "registry" / "theorems.jsonl"
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if str(rec.get("semantic_verdict") or "").startswith("REJECTED"):
                ids.add(str(rec.get("theorem_id") or ""))
    _REJECTED_THEOREM_IDS = (frozenset(ids), str(root))
    return _REJECTED_THEOREM_IDS[0]

def task_targets_rejected_literal(row: sqlite3.Row, root: Path) -> bool:
    """True if this task asks to prove the LITERAL statement of a rejected theorem."""
    tid = _row_get(row, "theorem_id")
    if not tid or tid not in rejected_theorem_ids(root):
        return False
    raw = jsonl_raw_dict(row)
    target = str(raw.get("target") or _row_get(row, "target") or "").lower()
    if not target:
        return False
    has_literal = any(m in target for m in REJECTED_LITERAL_MARKERS)
    has_allow = any(m in target for m in ALLOWED_REJECTED_MARKERS)
    return has_literal and not has_allow






from frontier_continuation import (
    admitted_ids as frontier_admitted_ids, snapshot_read as frontier_snapshot_read,
)


def _stage_dispatch_ids(conn: sqlite3.Connection, root: Path) -> frozenset[str]:
    try:
        return stage_policy.dispatch_task_ids(conn, root)
    except stage_policy.StagePolicyError:
        return frozenset()  # failed authority cannot expose the legacy pool










@frontier_snapshot_read
def dispatchable_hm_rows(
    conn: sqlite3.Connection, root: Path
) -> list[sqlite3.Row]:
    """READY HIGH/MEDIUM that pass claim_preflight. LOW never fills occupancy."""
    rows = list(
        conn.execute(
            "SELECT * FROM tasks WHERE state='READY' ORDER BY priority ASC, task_id ASC"
        )
    )
    high: list[sqlite3.Row] = []
    medium: list[sqlite3.Row] = []
    scope_ids = _stage_dispatch_ids(conn, root)
    for row in rows:
        if scope_ids is not None and str(row["task_id"]) not in scope_ids:
            continue
        if architecture_mode_enabled(conn, root) and not is_architecture_task(row):
            continue
        pf = claim_preflight(conn, row, root, check_leases=True)
        if not pf.ok:
            continue
        value = task_dispatch_value(row)
        if value == "LOW":
            continue
        if value == "HIGH":
            high.append(row)
        else:
            medium.append(row)
    return high + medium

def build_refill_plan(
    conn: sqlite3.Connection,
    root: Path,
    h: int,
    *,
    held: int,
    created: int = 0,
    released: int = 0,
) -> dict[str, Any]:
    pol = load_policy(root)
    document_policy = research_continuity.document_observation(root, conn)
    if execution_mode(pol) == "SINGLE":
        # SINGLE is not a one-worker Thunder configuration.  It has no
        # child scheduler, no refill reservoir, and no spawn planning path.
        return {
            "document_policy": document_policy,
            "h": 0,
            "held": 0,
            "auto_dispatch_scope": "ACTIVE_PROGRAM" if active_program(root) else "LEGACY",
            "thresh": 0,
            "soft": 0,
            "cap": 0,
            "repo_cap": repo_worker_cap_from_policy(pol),
            "runtime_cap": runtime_worker_cap(conn),
            "reserve": 0,
            "action": "SINGLE_NO_REFILL",
            "interrupt": False,
            "vacancy": 0,
            "refill_n": 0,
            "refill_task_n": 0,
            "generator_n": 0,
            "generation_need": False,
            "post_dispatch_ready": 0,
            "total_planned_spawn": 0,
            "hm": 0,
            "generate_scout": False,
            "res_lo": 0,
            "res_hi": 0,
            "scout_budget": 0,
            "spawn_tasks": [],
            "created": 0,
            "released": 0,
        }
    cap = effective_worker_cap(root, conn)
    soft = runtime_soft_fill_ceiling(root, conn)
    thresh = refill_threshold_from_policy(pol)
    reserve = root_reserve_from_policy(pol)
    res_lo, res_hi = ready_reservoir_target_from_policy(pol)
    scout_frac = scout_fraction_from_policy(pol)
    rows = dispatchable_hm_rows(conn, root)
    hm = len(rows)
    occupancy = max(h, held)
    if occupancy >= cap:
        action = "HARD_STOP"
        vacancy = 0
    elif occupancy >= soft:
        action = "HIGH_WATER"
        vacancy = 0
    elif occupancy < thresh:
        action = "REFILL_INTERRUPT"
        vacancy = max(0, soft - occupancy)
    else:
        action = "REFILL_CONTINUE"
        vacancy = max(0, soft - occupancy)
    scout_budget = max(0, int(round(soft * scout_frac)))
    counts = (
        architecture_policy.compute_refill_counts(
            occupancy, hm, soft=soft, cap=cap, thresh=thresh, res_lo=res_lo,
            scout_budget=scout_budget,
        )
        if architecture_policy is not None
        else None
    )
    if counts is None:
        research_n = min(vacancy, hm)
        generator_n = 0
        generation_need = (hm - research_n) < res_lo
        post_dispatch = hm - research_n
        total_planned = research_n
        action = action
        interrupt = action == "REFILL_INTERRUPT"
    else:
        research_n = int(counts["research_n"])
        generator_n = int(counts["generator_n"])
        generation_need = bool(counts["generation_need"])
        post_dispatch = int(counts["post_dispatch_ready"])
        total_planned = int(counts["total_planned_spawn"])
        action = str(counts["action"])
        interrupt = bool(counts["interrupt"])
        vacancy = int(counts["vacancy"])
    # The fixed literature program already has a reviewed, admitted task DAG.
    # An empty scoped READY set must not trigger unbounded legacy SCOUT
    # generation or silently change the current completion denominator.
    program_scope_ids = _stage_dispatch_ids(conn, root)
    selected_rows = rows[:research_n]
    if program_scope_ids is not None:
        # THUNDER is one dynamic pool, never three fixed queues. Select only
        # mutually independent READY cards for a single advisory spawn batch.
        selected_rows = choose_scope_disjoint_rows(rows, research_n)
        research_n = len(selected_rows)
        generator_n = 0
        generation_need = False
        post_dispatch = max(0, hm - research_n)
        total_planned = research_n
    refill_n = research_n
    return {
        "document_policy": document_policy,
        "auto_dispatch_scope": "STRICT_STAGE_POLICY",
        "h": int(h),
        "held": int(held),
        "thresh": thresh,
        "soft": soft,
        "cap": cap,
        "repo_cap": repo_worker_cap_from_policy(pol),
        "runtime_cap": runtime_worker_cap(conn),
        "reserve": reserve,
        "action": action,
        "interrupt": interrupt,
        "vacancy": vacancy,
        "refill_n": refill_n,
        "refill_task_n": research_n,
        "generator_n": generator_n,
        "generation_need": generation_need,
        "post_dispatch_ready": post_dispatch,
        "total_planned_spawn": total_planned,
        "hm": hm,
        "generate_scout": generation_need,
        "res_lo": res_lo,
        "res_hi": res_hi,
        "scout_budget": scout_budget,
        "spawn_tasks": [str(r["task_id"]) for r in selected_rows],
        "created": created,
        "released": released,
    }

def emit_refill_plan(plan: dict[str, Any]) -> None:
    if plan.get("document_policy"):
        for line in research_continuity.observation_lines(plan["document_policy"]):
            emit(line)
    emit(f"HARNESS_LIVE_CHILD_COUNT={plan['h']}")
    emit(f"ACTIVE_WORKERS={plan['h']}")
    emit(f"SLOT_HELD={plan['held']}")
    emit(f"REPO_WORKER_CAP={plan.get('repo_cap', plan['cap'])}")
    runtime_cap = plan.get("runtime_cap")
    emit(f"RUNTIME_WORKER_CAP={runtime_cap if runtime_cap is not None else 'UNKNOWN'}")
    emit(f"EFFECTIVE_WORKER_CAP={plan['cap']}")
    emit(f"TARGET_WORKER_COUNT={min(40, int(plan['cap']))}")
    occupancy = max(int(plan["h"]), int(plan["held"]))
    emit(f"FREE_WORKER_SLOTS={max(0, int(plan['cap']) - occupancy)}")
    emit(f"REFILL_THRESHOLD={plan['thresh']}")
    emit(f"SOFT_FILL_CEILING={plan['soft']}")
    emit(f"HARD_CAP={plan['cap']}")
    emit(f"ROOT_RESERVE={plan['reserve']}")
    emit(f"REFILL_ACTION={plan['action']}")
    emit(f"REFILL_INTERRUPT={'TRUE' if plan['interrupt'] else 'FALSE'}")
    emit(f"REFILL_VACANCY={plan['vacancy']}")
    emit(f"REFILL_N={plan['refill_n']}")
    emit(f"REFILL_TASK_N={plan.get('refill_task_n', plan['refill_n'])}")
    emit(f"GENERATOR_N={plan.get('generator_n', 0)}")
    emit(f"GENERATION_NEED={'TRUE' if plan.get('generation_need') else 'FALSE'}")
    emit(f"POST_DISPATCH_READY={plan.get('post_dispatch_ready', 0)}")
    emit(f"TOTAL_PLANNED_SPAWN={plan.get('total_planned_spawn', plan['refill_n'])}")
    emit(f"DISPATCHABLE_HIGH_MEDIUM={plan['hm']}")
    emit(f"AUTO_DISPATCH_SCOPE={plan.get('auto_dispatch_scope', 'LEGACY')}")
    emit(f"READY_RESERVOIR_TARGET={plan['res_lo']}..{plan['res_hi']}")
    emit(f"GENERATE_SCOUT={'TRUE' if plan['generate_scout'] else 'FALSE'}")
    emit("FILL_WITH_LOW=FALSE")
    emit(f"SCOUT_BUDGET={plan['scout_budget']}")
    emit(f"SPAWN_TASKS={','.join(plan['spawn_tasks'])}")
    emit("SPAWN_CONTRACT=" + SPAWN_CONTRACT)
    if plan.get("auto_dispatch_scope") == "ACTIVE_PROGRAM":
        emit("NOTE=versioned program tasks only; no unscoped scout generation; "
             "host spawn-alloc and a real child are still required")
    else:
        emit(
            "NOTE=refill pump uses POST_DISPATCH_READY; generators 0..SCOUT_BUDGET; "
            "root spawn-alloc then Task() for the whole batch; LOW never fills"
        )

def refill_on_connection(
    conn: sqlite3.Connection,
    root: Path,
    h: int,
    *,
    reconcile: bool,
    record_observation: bool = True,
) -> dict[str, Any]:
    if execution_mode(load_policy(root)) == "SINGLE":
        return build_refill_plan(conn, root, 0, held=0)
    cap = effective_worker_cap(root, conn)
    created = 0
    released = 0
    if reconcile:
        info = reconcile_slots_to_count(conn, h, root=root, cap=cap, note="refill",
                                        record_observation=record_observation)
        created = int(info["created"])
        released = int(info["released"])
        held = int(info["held"])
    else:
        held = slots_held_count(conn)
    return build_refill_plan(
        conn, root, h, held=held, created=created, released=released
    )


def cli_refill_after(args: argparse.Namespace, h: int, *, reconcile: bool = True,
                     record_observation: bool = True) -> None:
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        plan = refill_on_connection(conn, root, max(0, int(h)), reconcile=reconcile,
                                    record_observation=record_observation)
        conn.execute("COMMIT")
        emit_refill_plan(plan)
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()



def print_claim(
    row: sqlite3.Row,
    run_id: str,
    lease: Optional[dict[str, str]] = None,
    owner_role: str = "",
) -> None:
    ws = parse_path_list(row["write_set"])
    emit(f"TASK_ID={row['task_id']}")
    emit(f"RUN_ID={run_id}")
    emit("STATE=CLAIMED")
    emit(f"LANE={row['lane']}")
    emit(f"TARGET={row['target']}")
    emit(f"WRITE_SET={';'.join(ws)}")
    emit(f"BUILD_CLASS={row['build_class']}")
    emit(f"OWNER_ROLE={owner_role or row['owner_role'] or ''}")
    if lease:
        emit(f"WORKER_ID={lease['worker_id']}")
        emit(f"LEASE_ID={lease['lease_id']}")
        emit(f"LEASE_TOKEN={lease['lease_token']}")

def cmd_claim(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "claim"):
        return CLAIM_FAIL
    root = Path(args.root)
    owner_role, role_error = claim_owner_role(
        root, str(getattr(args, "owner_role", "") or "")
    )
    if role_error:
        emit(f"CLAIM_REFUSED={role_error}")
        return CLAIM_FAIL
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        try:
            for line in research_continuity.observation_lines(
                research_continuity.document_observation(root, conn)
            ):
                emit(line)
            sweep_stale(conn, root, requeue_marked=True)
            task_id = args.task
            lane = args.lane
            run_id = new_run_id(args.run_id)
            agent = args.agent or ""

            if task_id:
                row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                if row is None:
                    conn.execute("COMMIT")
                    emit("UNKNOWN_TASK")
                    return CLAIM_FAIL
                pf = claim_preflight(conn, row, root, lane=lane, check_leases=True)
                if not pf.ok:
                    conn.execute("COMMIT")
                    emit_preflight_failure(pf, row)
                    return CLAIM_FAIL
                lease = claim_row(conn, row, run_id, agent, owner_role, root=root)
                conn.execute("COMMIT")
                print_claim(row, run_id, lease, owner_role)
                return 0

            # Lottery is not object dispatch. math/xcheck must use --task jsonl PK.
            # Failed --task never falls through here.
            if lane in OBJECT_DISPATCH_LANES:
                conn.execute("COMMIT")
                emit("REQUIRE_TASK_ID")
                return CLAIM_FAIL

            rows = conn.execute(
                "SELECT * FROM tasks WHERE state='READY'"
                + (" AND lane=?" if lane else "")
                + " ORDER BY priority ASC, task_id ASC",
                ((lane,) if lane else ()),
            ).fetchall()
            conflicted = 0
            suppress_low = low_suppressed(conn)
            scope_ids = _stage_dispatch_ids(conn, root)
            high_medium: list[sqlite3.Row] = []
            scouts: list[sqlite3.Row] = []
            for row in rows:
                if scope_ids is not None and str(row["task_id"]) not in scope_ids:
                    continue
                if is_umbrella_row(row):
                    continue
                if not lane and (row["lane"] or "") in OBJECT_DISPATCH_LANES:
                    continue
                pf = claim_preflight(conn, row, root, lane=lane, check_leases=True)
                if not pf.ok:
                    if pf.code == "CONFLICT":
                        conflicted += 1
                    continue
                value = task_dispatch_value(row)
                if suppress_low and value != "HIGH":
                    continue
                if (row["lane"] or "") == "scout":
                    scouts.append(row)
                else:
                    high_medium.append(row)
            pol = load_policy(root)
            chosen = None
            if high_medium:
                chosen = high_medium[0]
            elif (
                execution_matrix(pol)["AGGRESSIVE_PARALLELISM"]
                and scouts
            ):
                frac = scout_fraction_from_policy(pol)
                budget = max(1, int(frac * max(slots_held_count(conn), 1)))
                if scout_live_count(conn) < budget:
                    chosen = scouts[0]
            if chosen is None:
                conn.execute("COMMIT")
                emit("WRITE_CONFLICT" if conflicted else "NO_READY")
                return CLAIM_FAIL
            # Re-check immediately before write (lease race).
            pf = claim_preflight(conn, chosen, root, lane=lane, check_leases=True)
            if not pf.ok:
                conn.execute("COMMIT")
                emit_preflight_failure(pf, chosen)
                return CLAIM_FAIL
            lease = claim_row(conn, chosen, run_id, agent, owner_role, root=root)
            conn.execute("COMMIT")
            print_claim(chosen, run_id, lease, owner_role)
            return 0
        except sqlite3.IntegrityError:
            rollback(conn)
            emit("WRITE_CONFLICT")
            return CLAIM_FAIL
        except Exception:
            rollback(conn)
            raise
    finally:
        conn.close()

def cmd_start(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "start"):
        return CLAIM_FAIL
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        sweep_stale(conn, Path(args.root), requeue_marked=True)
        row = get_task(conn, args.task_id)
        if row is None:
            conn.execute("COMMIT")
            emit_err(f"unknown task {args.task_id}")
            return 1
        if args.run_id and row["owner_run_id"] and row["owner_run_id"] != args.run_id:
            conn.execute("COMMIT")
            emit_err("run-id mismatch")
            return 1
        if row["state"] not in {"CLAIMED", "RUNNING"}:
            conn.execute("COMMIT")
            emit_err(f"cannot start from {row['state']}")
            return 1
        if row["state"] == "CLAIMED":
            stage_error = stage_policy.preflight_error(conn, Path(args.root), row)
            if stage_error:
                conn.execute("COMMIT")
                emit("TASK_START_REFUSED=STAGE_POLICY:" + stage_error)
                return CLAIM_FAIL
        # Existing RUNNING holders retain the ordinary safe closeout path.
        role_error = task_execution_role_error(row, Path(args.root))
        if role_error:
            conn.execute("COMMIT")
            emit(f"TASK_START_REFUSED={role_error}")
            return CLAIM_FAIL
        conn.execute(
            "UPDATE tasks SET state='RUNNING', heartbeat=? WHERE task_id=?",
            (now_iso(), args.task_id),
        )
        emit_event(
            conn,
            "PROGRESS",
            task_id=args.task_id,
            run_id=args.run_id or row["owner_run_id"] or "",
            payload={"state": "RUNNING"},
            root=Path(args.root),
        )
        if row["state"] == "CLAIMED" and research_continuity.governance_last(conn)[0]:
            governance = research_continuity.prepare_governance_event(conn,
                {"kind": research_continuity.GOVERNANCE_KIND, "action": "ATTEMPT"},
                args.task_id, args.run_id or row["owner_run_id"] or "")
            emit_event(conn, "PROGRESS", task_id=args.task_id,
                run_id=args.run_id or row["owner_run_id"] or "", agent="main",
                object_id=research_continuity.GOVERNANCE_KIND, payload=governance,
                root=Path(args.root))
        conn.execute("COMMIT")
        emit(f"TASK_ID={args.task_id}")
        emit("STATE=RUNNING")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_show(args: argparse.Namespace) -> int:
    conn = connect_read_only(Path(args.db))
    try:
        row = get_task(conn, args.task_id)
        if row is None:
            emit_err(f"unknown task {args.task_id}")
            return 1
        for k in UPSERT_COLS:
            emit(f"{k.upper()}={row[k]}")
        leases = conn.execute(
            "SELECT path FROM leases WHERE task_id=? ORDER BY path", (args.task_id,)
        ).fetchall()
        emit("LEASES=" + ";".join(r["path"] for r in leases))
        return 0
    finally:
        conn.close()

def _heartbeat_main_connection(db_path: Path) -> sqlite3.Connection:
    """Main-only existing-database connection; no schema or recovery work."""
    path = Path(db_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=rw", uri=True, timeout=60.0)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None
    conn.execute("PRAGMA busy_timeout=60000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _heartbeat_live_lease(conn, root, message, token):
    if (live_execution_mode(root) != "THUNDER"
            or meta_get(conn, EXECUTION_TRANSITION_STATE_META, "") != EXECUTION_TRANSITION_STABLE):
        raise ValueError("HEARTBEAT_MODE_NOT_STABLE_THUNDER")
    if meta_get(conn, EXECUTION_MODE_META, "") != "THUNDER":
        raise ValueError("HEARTBEAT_MODE_NOT_STABLE_THUNDER")
    ok, reason, lease = validate_worker_lease(conn, lease_token=token,
        fencing_generation=message["fencing_generation"],
        **{key: message[key] for key in ("task_id", "run_id", "worker_id", "lease_id")})
    if not ok:
        raise ValueError(reason)
    if str(lease["attempt_id"]) != message["attempt_id"]:
        raise ValueError("HEARTBEAT_ATTEMPT_MISMATCH")
    task = get_task(conn, message["task_id"])
    if task["owner_role"] != "CHILD_WORKER":
        raise ValueError("HEARTBEAT_OWNER_ROLE_MISMATCH")
    return lease


def _heartbeat_prior_event(conn, message):
    rows = conn.execute("SELECT event_id,payload,task_id,run_id,agent FROM events WHERE event_type='PROGRESS' "
                        "AND object_id=? ORDER BY event_id", (message["submission_id"],)).fetchall()
    if not rows:
        return None
    digest = worker_messages.heartbeat_payload_sha256(message)
    if len(rows) != 1:
        raise ValueError("HEARTBEAT_CONSUMPTION_AMBIGUOUS")
    prior = json.loads(rows[0]["payload"])
    if (rows[0]["task_id"] != message["task_id"] or rows[0]["run_id"] != message["run_id"]
            or rows[0]["agent"] != "main" or prior.get("kind") != "WORKER_HEARTBEAT_APPLIED_V1"
            or prior.get("submission_sha256") != digest
            or prior.get("message") != message):
        raise ValueError("HEARTBEAT_SUBMISSION_REPLAY_CONFLICT")
    return int(rows[0]["event_id"])


def _heartbeat_progress(lease, message):
    issued = parse_iso(str(lease["issued_at"]))
    created = parse_iso(message["created_at"])
    deadline = parse_iso(message["valid_until"])
    expires = parse_iso(str(lease["expires_at"]))
    current = parse_iso(now_iso())
    if (None in (issued, created, deadline, expires, current)
            or not issued <= created <= current < deadline <= expires):
        raise ValueError("HEARTBEAT_MESSAGE_EXPIRED_OR_TIME_INVALID")
    try:
        renewals = int(lease["independent_renewals"])
        watermark = str(lease["progress_watermark"] or "")
    except (TypeError, ValueError, KeyError, IndexError) as exc:
        raise ValueError("HEARTBEAT_PROGRESS_STATE_INVALID") from exc
    if renewals < 0:
        raise ValueError("HEARTBEAT_PROGRESS_STATE_INVALID")
    advance = message["progress_watermark"]
    if advance and advance != watermark:
        return 0, advance
    renewals += 1
    if renewals > 3:
        raise ValueError("INDEPENDENT_RENEWAL_BUDGET_EXCEEDED")
    return renewals, watermark


def _apply_heartbeat_message(conn, root, message, lease):
    """Consume a real authenticated Worker message in this short Main txn."""
    renewals, watermark = _heartbeat_progress(lease, message)
    ts = now_iso()
    expires = worker_lease_expiry(conn, root)
    task = conn.execute("UPDATE tasks SET heartbeat=? WHERE task_id=? AND owner_run_id=? "
                        "AND owner_role='CHILD_WORKER' AND state IN ('CLAIMED','RUNNING')",
                        (ts, message["task_id"], message["run_id"]))
    updated = conn.execute("UPDATE worker_leases SET last_heartbeat=?,expires_at=?,"
        "independent_renewals=?,progress_watermark=? WHERE lease_id=? AND task_id=? AND run_id=? "
        "AND worker_id=? AND attempt_id=? AND fencing_generation=? AND state='ACTIVE' "
        "AND expires_at=? AND COALESCE(invalidated_at,'')=''",
        (ts, expires, renewals, watermark, message["lease_id"], message["task_id"],
         message["run_id"], message["worker_id"], message["attempt_id"],
         message["fencing_generation"], lease["expires_at"]))
    if task.rowcount != 1 or updated.rowcount != 1:
        raise ValueError("HEARTBEAT_STATE_COMPARE_AND_SWAP_FAILED")
    return emit_event(conn, "PROGRESS", task_id=message["task_id"], run_id=message["run_id"],
        agent="main", object_id=message["submission_id"], payload={
            "kind": "WORKER_HEARTBEAT_APPLIED_V1", "message": message,
            "submission_sha256": worker_messages.heartbeat_payload_sha256(message),
            "independent_renewals": renewals, "progress_watermark": watermark,
            "expires_at": expires, "authority": "MAIN_CONSUMED_AUTHENTIC_WORKER_MESSAGE"})


def cmd_heartbeat_ingest(args: argparse.Namespace) -> int:
    """Main consumes a Worker message using the original private lease token.

    The token comes from the Main claim channel, never from this message or a
    submit receipt. This command cannot manufacture Worker progress. Callers
    must keep the token out of captures, event payloads and ordinary logs.
    """
    if not require_main_actor(args, "heartbeat-ingest"):
        return CLAIM_FAIL
    root = Path(args.root)
    token = str(getattr(args, "lease_token", "") or "").strip()
    submission = str(getattr(args, "submission", "") or "")
    conn = None
    try:
        message = worker_messages.read_heartbeat_submission(root, submission, token)
        conn = _heartbeat_main_connection(Path(args.db))
        begin_immediate(conn)
        # Bounded immutable bytes are re-read after the writer lock; no file
        # name, validated flag, receipt, or cached dict can confer authority.
        current = worker_messages.read_heartbeat_submission(root, submission, token)
        if worker_messages.heartbeat_payload_bytes(current) != worker_messages.heartbeat_payload_bytes(message):
            raise ValueError("HEARTBEAT_SUBMISSION_CHANGED")
        event_id = _heartbeat_prior_event(conn, current)
        duplicate = event_id is not None
        if not duplicate:
            lease = _heartbeat_live_lease(conn, root, current, token)
            event_id = _apply_heartbeat_message(conn, root, current, lease)
        conn.execute("COMMIT")
        emit("HEARTBEAT_INGEST=" + ("ALREADY_CONSUMED" if duplicate else "APPLIED"))
        emit("HEARTBEAT_EVENT_ID=" + str(event_id))
        return 0
    except (OSError, ValueError, sqlite3.DatabaseError, worker_messages.request_queue.QueueError) as exc:
        if conn is not None:
            rollback(conn)
        reason = type(exc).__name__ if isinstance(exc, sqlite3.DatabaseError) else str(exc)
        emit("HEARTBEAT_INGEST_REFUSED=" + reason)
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()


@program_snapshot_read
def wake_program_dependencies(conn, root, claim_check):
    """Main transaction helper: wake only automatic dependency blocks.

    Explicit blockers and frozen/dead/parked work are never reopened here.
    Current stage policy supplies scope; the caller's full claim preflight still
    must pass. This READY wake does not claim a task or create a lease.
    """
    try:
        stage = stage_policy.current_stage(conn, root)
    except stage_policy.StagePolicyError:
        return []  # no wake on invalid authority; lawful finish may still complete
    changed = []
    rows = list(conn.execute("SELECT * FROM tasks WHERE state='BLOCKED' AND blocker='DEPS_UNSATISFIED'"))
    for row in rows:
        if not stage_policy.dispatch_allowed(stage, root, row):
            continue
        candidate = dict(row)
        candidate.update(state="READY", blocker="")
        check = claim_check(candidate)
        if not check.ok:
            continue
        conn.execute("UPDATE tasks SET state='READY', blocker='' WHERE task_id=? AND state='BLOCKED' AND blocker='DEPS_UNSATISFIED'", (row["task_id"],))
        emit_event(conn, "PROGRESS", task_id=row["task_id"], payload={"kind":"PROGRAM_DEPENDENCIES_SATISFIED","previous_state":"BLOCKED","reason":"DEPS_UNSATISFIED","evidence":"existing dependent tasks DONE plus current claim preflight"}, root=root)
        changed.append(row["task_id"])
    return changed


def active_auto_dispatch_ids(root: Path) -> Optional[frozenset[str]]:
    """Bound *automatic* selection to the current versioned literature program.

    None means the original thesis/legacy goal is active and preserves its
    pre-existing dispatch behavior. An invalid active program raises instead
    of silently falling back to unrelated tasks. This does not alter explicit
    --task claims, old task states, or the original thesis completion gate.
    """
    if not active_program(root):
        # Legacy selection still uses the same claim preflight, including the
        # explicit research-policy gate on marked tasks.
        return None
    manifest = load_manifest(root)  # old invalid scope must still fail closed
    scope = manifest["active_scope"]
    literature_ids = frozenset(
        str(task["task_id"])
        for task in manifest["tasks"]
        if task["admission"] == "ENABLED" and task["scope_id"] == scope
    )
    return literature_ids | frontier_admitted_ids(root)


def reconcile_program_dependencies(conn, root):
    return wake_program_dependencies(conn, root, lambda candidate: claim_preflight(conn, candidate, root, check_leases=False))


def cmd_finish(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "finish"):
        return CLAIM_FAIL
    projection_before = capture_shared_projection(Path(args.root), [str(args.jsonl)], operation="MAIN_TASK_FINISH:" + args.task_id)
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        row = get_task(conn, args.task_id)
        if row is None:
            conn.execute("COMMIT")
            emit_err("unknown task")
            return 1
        if row["state"] not in {"CLAIMED", "RUNNING"}:
            conn.execute("COMMIT")
            emit(f"TASK_TRANSITION_REFUSED={row['state']}->DONE")
            return CLAIM_FAIL
        role_error = task_execution_role_error(
            row,
            Path(args.root),
            allow_quiescing_child=True,
        )
        if role_error:
            conn.execute("COMMIT")
            emit(f"TASK_FINISH_REFUSED={role_error}")
            return CLAIM_FAIL
        if args.run_id and row["owner_run_id"] and row["owner_run_id"] != args.run_id:
            conn.execute("COMMIT")
            emit_err("run-id mismatch")
            return 1
        program_error = validate_task_finish(Path(args.root), conn, row, fingerprint=current_job_fingerprint,
            terminal_observer=_ordinary_lean_terminal_observation)
        if program_error:
            conn.execute("COMMIT")
            emit("TASK_FINISH_REFUSED=PROGRAM_EVIDENCE:" + program_error)
            return CLAIM_FAIL
        formal_error, formal_link = research_continuity.formal_link_check(Path(args.root), conn, row)
        if formal_error:
            conn.execute("COMMIT")
            emit("TASK_FINISH_REFUSED=PCR_FORMAL_LINK:" + formal_error)
            return CLAIM_FAIL
        try:
            math_review_link = math_review_intake.validate_finish(Path(args.root), conn, row)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            conn.execute("COMMIT")
            emit("TASK_FINISH_REFUSED=MATH_REVIEW:" + str(exc))
            return CLAIM_FAIL
        done_run = args.run_id or row["owner_run_id"] or ""
        clear_runtime(conn, args.task_id, "DONE", root=Path(args.root))
        woken = reconcile_program_dependencies(conn, Path(args.root))
        done_event_id = emit_event(
            conn,
            "TASK_DONE",
            task_id=args.task_id,
            run_id=done_run,
            payload={"target": row["target"],
                     **({"pcr_formal_link": formal_link} if formal_link else {}),
                     **({"math_review_committed_l4": math_review_link} if math_review_link else {})},
            root=Path(args.root),
        )
        governance = research_continuity.governance_completed_act(conn, row, done_event_id)
        if governance is not None:
            emit_event(conn, "PROGRESS", task_id=args.task_id, run_id=done_run, agent="main",
                       object_id=research_continuity.GOVERNANCE_KIND, payload=governance,
                       root=Path(args.root))
        conn.execute("COMMIT")
        wb = writeback_runtime_states_to_jsonl(
            conn,
            Path(args.jsonl),
            only_ids=[args.task_id, *woken],
            include_promotion=True,
            force=True,
        )
        if wb:
            commit_shared_projection(Path(args.root), projection_before, [str(args.jsonl)])
        emit(f"TASK_ID={args.task_id}")
        emit("STATE=DONE")
        emit(f"JSONL_WRITEBACK={wb}")
        cli_refill_after(args, current_occupancy_h(conn, Path(args.root)), record_observation=False)
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_block(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "block"):
        return CLAIM_FAIL
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        row = get_task(conn, args.task_id)
        if row is None:
            conn.execute("COMMIT")
            emit_err("unknown task")
            return 1
        if row["state"] not in {"READY", "CLAIMED", "RUNNING"}:
            conn.execute("COMMIT")
            emit(f"TASK_TRANSITION_REFUSED={row['state']}->BLOCKED")
            return CLAIM_FAIL
        clear_runtime(conn, args.task_id, "BLOCKED", args.reason, root=Path(args.root))
        blocked_event_id = emit_event(
            conn,
            "PROGRESS",
            task_id=args.task_id,
            run_id=getattr(args, "run_id", None) or row["owner_run_id"] or "",
            payload={"state": "BLOCKED", "reason": args.reason},
            root=Path(args.root),
        )
        governance_error = ""
        try:
            governance = research_continuity.governance_completed_act(
                conn, row, blocked_event_id, root=Path(args.root))
        except Exception as exc:
            # Safety isolation must commit even if accounting itself is broken.
            # This records the unresolved accounting explicitly; it grants no credit.
            governance = None
            governance_error = (type(exc).__name__ + ":" + str(exc))[:500]
            emit_event(conn, "PROGRESS", task_id=args.task_id,
                       run_id=getattr(args, "run_id", None) or row["owner_run_id"] or "", agent="main",
                       payload={"kind": "ARC_GOVERNANCE_ACT_UNKNOWN", "terminal_event_id": blocked_event_id,
                                "status": "UNKNOWN", "counter_update": "NOT_APPLIED",
                                "reconciliation_required": True, "reason": governance_error,
                                "scientific_progress_verified": False, "mathematical_acceptance": False},
                       root=Path(args.root))
        if governance is not None:
            emit_event(conn, "PROGRESS", task_id=args.task_id,
                       run_id=getattr(args, "run_id", None) or row["owner_run_id"] or "", agent="main",
                       object_id=research_continuity.GOVERNANCE_KIND, payload=governance,
                       root=Path(args.root))
        conn.execute("COMMIT")
        emit(f"TASK_ID={args.task_id}")
        emit("STATE=BLOCKED")
        emit(f"REASON={args.reason}")
        if governance_error:
            emit("GOVERNANCE_ACCOUNTING=UNKNOWN_RECONCILIATION_REQUIRED:" + governance_error)
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_release(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "release"):
        return CLAIM_FAIL
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        row = get_task(conn, args.task_id)
        if row is None:
            conn.execute("COMMIT")
            emit_err("unknown task")
            return 1
        if row["state"] == "FROZEN":
            conn.execute("COMMIT")
            emit("FROZEN")
            return CLAIM_FAIL
        if row["state"] not in {"CLAIMED", "RUNNING", "RECOVERY_PENDING"}:
            conn.execute("COMMIT")
            emit(f"TASK_TRANSITION_REFUSED={row['state']}->READY")
            return CLAIM_FAIL
        if args.run_id and row["owner_run_id"] and row["owner_run_id"] != args.run_id:
            conn.execute("COMMIT")
            emit_err("run-id mismatch")
            return 1
        clear_runtime(conn, args.task_id, "READY", root=Path(args.root))
        emit_event(
            conn,
            "PROGRESS",
            task_id=args.task_id,
            run_id=args.run_id or row["owner_run_id"] or "",
            payload={"state": "READY"},
            root=Path(args.root),
        )
        conn.execute("COMMIT")
        emit(f"TASK_ID={args.task_id}")
        emit("STATE=READY")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_status(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "status"):
        return CLAIM_FAIL
    root = Path(args.root)
    jsonl_path = Path(args.jsonl)
    # status is an observation, never an implicit task requeue or lease writer.
    # Use --sweep-stale only after Main has inspected real host process ownership.
    maintain = bool(getattr(args, "sweep_stale", False))
    if maintain:
        projection_before = capture_shared_projection(root, [str(jsonl_path)], operation="MAIN_STATUS_EXPLICIT_SWEEP")
        conn = connect(Path(args.db), root)
    else:
        conn = sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
    try:
        gc_marked, gc_requed, gc_ids = 0, 0, []
        if maintain:
            begin_immediate(conn)
            gc_marked, gc_requed, gc_ids = sweep_stale(
                conn, root, requeue_marked=True, include_main_inline=True)
            apply_memory_tick(conn, root)
            conn.execute("COMMIT")
        wb = 0
        if maintain and gc_ids and jsonl_path.is_file():
            wb = writeback_runtime_states_to_jsonl(conn, jsonl_path, only_ids=gc_ids)
            if wb:
                commit_shared_projection(root, projection_before, [str(jsonl_path)])
        stale_s = get_stale_seconds(conn, root)
        counts: dict[str, int] = {}
        for row in conn.execute("SELECT state, COUNT(*) AS n FROM tasks GROUP BY state"):
            counts[row["state"]] = row["n"]
        wait_review = sum(counts.get(s, 0) for s in WAIT_REVIEW_EQUIV)
        cap = get_capacity(conn, root)
        used = tokens_used(conn)
        claimed = running = wait_build = 0
        live_ids: set[str] = set()
        for row in conn.execute(
            "SELECT task_id, state, heartbeat, claimed_at FROM tasks "
            "WHERE state IN ('CLAIMED','RUNNING')"
        ):
            if is_heartbeat_stale(row, stale_s):
                continue
            live_ids.add(row["task_id"])
            if row["state"] == "CLAIMED":
                claimed += 1
            elif row["state"] == "RUNNING":
                running += 1
            else:
                wait_build += 1
        leases = [
            r
            for r in conn.execute("SELECT path, task_id FROM leases ORDER BY path")
            if r["task_id"] in live_ids
        ]
        pol = load_policy(root)
        mode_matrix = execution_matrix(pol)
        stalled = counts.get("STALE", 0)
        wait_lock = 0
        tracked_runs = claimed + running + wait_build
        tracked_productive = max(0, tracked_runs - wait_build - wait_lock)
        target = target_active_from_policy(pol)
        band_lo, band_hi = preferred_band_from_policy(pol)
        sqlite_ready = counts.get("READY", 0)
        jsonl_ready = 0
        if jsonl_path.is_file():
            jsonl_ready = sum(
                1 for rec in read_jsonl_records(jsonl_path) if rec.get("state") == "READY"
            )
        reservoir_lo, reservoir_hi = ready_reservoir_target_from_policy(pol)
        suppress_fibres = autm2_fibre_dispatch_suppressed(root)
        suppressed_fibres = 0
        if suppress_fibres:
            suppressed_fibres = int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM tasks WHERE state IN ('READY','PARKED') AND ("
                    "task_id LIKE 'TASK-AUTM2-XP-%' OR task_id LIKE 'TASK-AUTM2-YP-%')"
                ).fetchone()["n"]
            )
        dispatchable_ready = len(dispatchable_hm_rows(conn, root))
        active_auto_ids = _stage_dispatch_ids(conn, root)
        excluded_auto_ready = (
            sum(1 for row in conn.execute("SELECT task_id FROM tasks WHERE state='READY'")
                if str(row["task_id"]) not in active_auto_ids)
            if active_auto_ids is not None else 0
        )
        lit_ledger, lit_errors = load_literature_ledger(root)
        lit_blocked_ready = 0
        if literature_gate_enabled(root):
            for lit_row in conn.execute("SELECT * FROM tasks WHERE state='READY'"):
                if literature_gate_preflight(conn, lit_row, root) is not None:
                    lit_blocked_ready += 1
        repo_cap = repo_worker_cap_from_policy(pol)
        runtime_cap = runtime_worker_cap(conn)
        effective_cap = effective_worker_cap(root, conn)
        math_frozen = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN' "
                "AND blocker LIKE 'FROZEN_BY_ARCH_REPAIR%'").fetchone()["n"]
            or 0
        )
        arch_ready = architecture_ready_count(conn)
        nested_agents = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' "
                "AND (LOWER(role)='nested' OR parent_slot_id<>'')"
            ).fetchone()["n"]
            or 0
        )
        emit(f"READY={sqlite_ready}")
        emit(f"SQLITE_READY={sqlite_ready}")
        emit(f"DISPATCHABLE_READY={dispatchable_ready}")
        emit("AUTO_DISPATCH_SCOPE=STRICT_STAGE_POLICY")
        try:
            stage_snapshot = stage_policy.current_stage(conn, root)
            emit("ACTIVE_STAGE=" + stage_snapshot.stage)
            emit("STAGE_BASIS=" + stage_snapshot.basis)
        except stage_policy.StagePolicyError as exc:
            emit("ACTIVE_STAGE=REFUSED")
            emit("STAGE_POLICY_ERROR=" + str(exc))
        emit("STAGE_ACCEPTANCE_PRODUCER_IMPLEMENTED=FALSE")
        emit(f"AUTO_DISPATCH_EXCLUDED_READY={excluded_auto_ready}")
        emit(f"LITERATURE_LEDGER_ROWS={len(lit_ledger)}")
        emit(f"LITERATURE_LEDGER_ERRORS={len(lit_errors)}")
        emit(f"LIT_GATE_BLOCKED_READY={lit_blocked_ready}")
        emit(f"SUPPRESSED_AUTM2_FIBRE={suppressed_fibres}")
        live_unacked_inbox = int(
            conn.execute("SELECT COUNT(*) AS n FROM inbox WHERE acked=0").fetchone()["n"] or 0
        )
        watch_archive_manifest = root / "archive" / "watch_inbox_20260828" / "MANIFEST.json"
        watch_archive_data = _read_json_object(watch_archive_manifest) if watch_archive_manifest.is_file() else {}
        emit(f"UNACKED_INBOX={live_unacked_inbox}")
        emit(f"INBOX_ARCHIVED_TOTAL={int(watch_archive_data.get('inbox_archived', 0) or 0)}")
        emit(f"INBOX_ACK_WATERMARK={meta_get(conn, 'inbox_ack_watermark', '0')}")
        emit(f"LIVE_WATCHES={int(conn.execute('SELECT COUNT(*) AS n FROM watches').fetchone()['n'] or 0)}")
        emit(f"WATCHES_ARCHIVED_TOTAL={int(watch_archive_data.get('watches_archived', 0) or 0)}")
        emit(f"PARKED={counts.get('PARKED', 0)}")
        emit(f"JSONL_READY={jsonl_ready}")
        emit(f"READY_RESERVOIR={dispatchable_ready}")
        emit(f"READY_RESERVOIR_TARGET={reservoir_lo}..{reservoir_hi}")
        if jsonl_ready > sqlite_ready:
            emit(f"JSONL_READY_DRIFT={jsonl_ready},{sqlite_ready}")
        emit(f"CLAIMED={claimed}")
        emit(f"RUNNING={running}")
        emit(f"WAIT_BUILD={wait_build}")
        emit("WAIT_BUILD_PLANE=BUILD_JOB")
        emit(
            "BUILD_RUNNING="
            + str(
                int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING'"
                    ).fetchone()["n"]
                    or 0
                )
            )
        )
        emit(f"MEMORY_STATE={memory_state(root, conn)}")
        emit(f"HOST_CRITICAL={'TRUE' if host_critical_active(root, conn) else 'FALSE'}")
        deferred_n = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM builds WHERE state='DEFERRED'"
            ).fetchone()["n"]
            or 0
        )
        queued_n = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM builds WHERE state='QUEUED'"
            ).fetchone()["n"]
            or 0
        )
        emit(f"BUILD_DEFERRED={deferred_n}")
        emit(f"BUILD_QUEUED={queued_n}")
        emit(f"WAIT_REVIEW={wait_review}")
        emit(f"BLOCKED={counts.get('BLOCKED', 0)}")
        emit(f"FROZEN={counts.get('FROZEN', 0)}")
        emit(f"DONE={counts.get('DONE', 0)}")
        emit(f"DEAD={counts.get('DEAD', 0)}")
        emit(f"STALE={stalled}")
        emit(f"STALE_GC={gc_marked}")
        emit(f"STALE_REQUEUED={gc_requed}")
        emit(f"JSONL_WRITEBACK={wb}")
        emit(f"BUILD_TOKENS_USED={used}")
        emit(f"BUILD_TOKENS_CAPACITY={cap}")
        emit(f"LAKE_MAX_CAPACITY={lake_max_from_policy(pol)}")
        emit(f"LAKE_EFFECTIVE_CAPACITY={cap}")
        emit(f"MAX_ACTIVE_WORKERS={mode_matrix['MAX_ACTIVE_WORKERS']}")
        emit(f"MAX_LEGAL_WORKERS={mode_matrix['MAX_ACTIVE_WORKERS']}")
        emit(f"REPO_WORKER_CAP={repo_cap}")
        emit(f"RUNTIME_WORKER_CAP={runtime_cap if runtime_cap is not None else 'UNKNOWN'}")
        emit(f"EFFECTIVE_WORKER_CAP={effective_cap}")
        emit(f"TARGET_WORKER_COUNT={min(40, effective_cap)}")
        emit(f"SLOT_HELD={slots_held_count(conn)}")
        emit(f"SOFT_FILL_CEILING={runtime_soft_fill_ceiling(root, conn)}")
        emit(f"TARGET_ACTIVE_WORKERS={mode_matrix['TARGET_ACTIVE_WORKERS']}")
        emit("TARGET_BAND_ROLE=TELEMETRY_ONLY")
        emit(f"PREFERRED_ACTIVE_BAND={band_lo}..{band_hi}")
        emit(f"CAMPAIGN_MODE={pol.get('CAMPAIGN_MODE', 'NORMAL')}")
        emit("ARCHITECTURE_MODE=RETIRED")
        emit_mode_status(root, conn)
        emit(f"MATH_ADVANCE={'TRUE' if policy_flag(pol, 'MATH_ADVANCE', True) else 'FALSE'}")
        emit(f"MATH_READY_FROZEN={math_frozen}")
        emit(f"ARCH_READY={arch_ready}")
        emit(f"NESTED_AGENT_SLOTS={nested_agents}")
        emit(f"WORKER_SPAWN_ATTEMPTS={meta_get(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META, '0')}")
        emit(f"ROOT_SCRATCH_COUNT={len(root_scratch_paths(root))}")
        emit(f"TRACKED_TASK_RUNS={tracked_runs}")
        emit(f"WAIT_LOCK={wait_lock}")
        emit(f"STALLED={stalled}")
        emit(f"TRACKED_PRODUCTIVE_RUNS={tracked_productive}")
        harness = harness_live_count_label(conn)
        freshness, h_n = harness_snapshot(conn, root)
        if mode_matrix["EXECUTION_MODE"] == "SINGLE":
            harness = "0"
            freshness, h_n = "NOT_APPLICABLE", 0
        emit(f"HARNESS_LIVE_CHILD_COUNT={harness}")
        emit(f"HARNESS_FRESHNESS={freshness}")
        emit(f"ACTIVE_WORKERS={h_n if h_n is not None else slots_held_count(conn)}")
        emit(
            f"FREE_WORKER_SLOTS={max(0, effective_cap - (h_n if h_n is not None else slots_held_count(conn)))}"
        )
        emit("NOTE=TRACKED_TASK_RUNS/TRACKED_PRODUCTIVE_RUNS are coord claim/start/heartbeat task runs, not Cursor subagent counts")
        if freshness == "UNKNOWN":
            emit(
                "HARNESS_LIVE_HINT=root should run coord.py harness --root --count H "
                "or coord.py harness --root --count H "
                "(or COORD_HARNESS_ROLE=root) and/or set COORD_HARNESS_LIVE_COUNT=H; "
                "leaves must not persist global H; coord does not spawn"
            )
        elif freshness == "STALE":
            emit("HARNESS_STALE=TRUE")
            emit("NOTE=meta.harness_live_count untrusted until root writes this tick")
        elif h_n is not None and h_n != slots_held_count(conn):
            emit("HARNESS_SLOT_MISMATCH=TRUE")
        emit(f"FULL_WAITING={meta_get(conn, 'full_waiting', '0')}")
        emit(f"ACTIVE_LEASES={len(leases)}")
        emit("LEASES=" + ";".join(f"{r['path']}@{r['task_id']}" for r in leases))
        last_ev = meta_get(conn, "last_machine_event", "")
        last_snap = meta_get(conn, "last_snapshot", "")
        emit(f"LAST_MACHINE_EVENT={last_ev or '—'}")
        emit(f"LAST_SNAPSHOT={last_snap or '—'}")
        lag = 0
        ev_dt = parse_iso(last_ev)
        snap_dt = parse_iso(last_snap)
        if ev_dt and snap_dt:
            lag = max(0, int((ev_dt - snap_dt).total_seconds()))
        emit(f"PROJECTION_LAG_SECONDS={lag}")
        emit(f"STALE_PROJECTION={'TRUE' if lag > projection_stale_s() else 'FALSE'}")
        emit(
            "ROOT_LOOP=SYNC,LITERATURE_GATE,FRONTIER,GENERATE,DISPATCH,MONITOR,CONCENTRATE,"
            "BUILD,VERIFY,COMPRESS,PROMOTE,SYNC"
        )
        emit("DOCTOR_HINT=coord.py doctor  # root recon always runs doctor")
        if bnc is not None:
            mets = bnc.metrics(conn)
            emit(f"NEG_CACHE_REFUSED_TOTAL={mets.get('NEG_CACHE_REFUSED_TOTAL', 0)}")
            emit(f"NEG_CACHE_UNIQUE_ATTEMPTS={mets.get('NEG_CACHE_UNIQUE_ATTEMPTS', 0)}")
        # Emit the mode block last so consumers cannot mistake legacy
        # telemetry fields for an active child count in SINGLE.
        emit_mode_status(root, conn)
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def handle_breakthrough(
    conn: sqlite3.Connection,
    *,
    src_task: str,
    payload: dict[str, Any],
    root: Optional[Path] = None,
) -> list[str]:
    """Record explicit progress/priority without generating retired handoff cards."""
    if payload.get("suppress_low", True) is not False:
        meta_set(conn, "suppress_low_ready", "1")
    meta_set(conn, "breakthrough_task", src_task or str(payload.get("name") or ""))
    if src_task:
        meta_set(conn, "breakthrough_lake_priority", src_task)
    emit_event(
        conn,
        "PROGRESS",
        task_id=src_task or "",
        payload={"breakthrough_fanout": [], "legacy_fanout_retired": True, "fibres": False},
        root=root,
    )
    return []

def _cmd_architecture_milestone(args: argparse.Namespace, request: dict) -> int:
    """Main measures before locking; one transaction records evidence and credit."""
    if str(args.event_type).upper() != "PROGRESS" or args.agent not in (None, "", "main"):
        emit_err("ARCH_MILESTONE_MAIN_PROGRESS_REQUIRED")
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        prepared = architecture_milestones.prepare(
            root, conn, request, research_continuity.governance_observation(conn),
            args.task_id or "", args.run_id or "")
        begin_immediate(conn)
        record = architecture_milestones.verify_prepared(
            root, conn, prepared, research_continuity.governance_observation(conn))
        event_id = emit_event(conn, "PROGRESS", task_id=args.task_id or "", run_id=args.run_id or "",
                              agent="main", object_id=record["kind"], payload=record, root=root)
        if record["kind"] == architecture_milestones.ACCEPTANCE_KIND:
            accepted = architecture_milestones.verified_acceptance(conn, event_id, record)
            governance = research_continuity.prepare_governance_event(conn,
                {"kind": research_continuity.GOVERNANCE_KIND, "action": "VERIFIED_ARCHITECTURE",
                 "acceptance_event_id": event_id}, args.task_id or "", args.run_id or "",
                verified_architecture=accepted, root=root)
            emit_event(conn, "PROGRESS", task_id=args.task_id or "", run_id=args.run_id or "",
                       agent="main", object_id=research_continuity.GOVERNANCE_KIND, payload=governance, root=root)
        conn.execute("COMMIT")
        emit("ARCH_MILESTONE_EVENT_ID=" + str(event_id))
        emit("ARCH_MILESTONE_KIND=" + record["kind"])
        emit("ARCH_SOURCE_SHA256=" + record["source"]["sha256"])
        emit("ARCH_MATHEMATICAL_ACCEPTANCE=FALSE")
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        rollback(conn)
        emit_err("ARCH_MILESTONE_REFUSED=" + str(exc))
        return CLAIM_FAIL
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()


def cmd_event(args: argparse.Namespace) -> int:
    et = str(args.event_type or "").upper()
    if et != "PERF_ACCEPTED" and et not in EVENT_TYPES:
        emit_err(f"unknown event type {args.event_type}; want {sorted(EVENT_TYPES)}")
        return 1
    if not require_main_actor(args, "event"):
        return CLAIM_FAIL
    try:
        payload = json.loads(args.payload or "{}")
    except json.JSONDecodeError as exc:
        emit_err(f"bad --payload JSON: {exc}")
        return 1
    if not isinstance(payload, dict):
        emit_err("--payload must be a JSON object")
        return 1
    reserved_negative = {"NEGATIVE_REGRESSION_ACCEPTANCE_V1", "NEGATIVE_REVIEW_PREPARATION_V1"}
    if (payload.get("kind") in reserved_negative or getattr(args, "object_id", "") in reserved_negative):
        emit_err("NEGATIVE_REVIEW_REQUIRES_CONTROLLED_MAIN_SETTLEMENT")
        return CLAIM_FAIL
    if payload.get("kind") in architecture_milestones.RESERVED_KINDS:
        emit_err("ARCH_MEASUREMENT_REQUIRES_CONTROLLED_PRODUCER")
        return CLAIM_FAIL
    if payload.get("kind") == architecture_milestones.COMMAND_KIND:
        return _cmd_architecture_milestone(args, payload)
    if et == "PERF_ACCEPTED":
        cmd_performance_event = _static_performance_acceptance_r122.cmd_performance_event
        return cmd_performance_event(args, payload)
    if et == "OBJECT_UPSERT" and not args.object_id:
        emit_err("OBJECT_UPSERT requires --object-id")
        return 1
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        if (payload.get("kind") == research_continuity.GOVERNANCE_KIND
                or args.object_id == research_continuity.GOVERNANCE_KIND):
            try:
                if et != "PROGRESS" or args.agent not in (None, "", "main"):
                    raise research_continuity.ContinuityError("GOVERNANCE_MAIN_PROGRESS_REQUIRED")
                accepted = (stage_policy._verified_performance_candidate(conn, root)
                            if payload.get("action") == "VERIFIED_PERFORMANCE" else None)
                payload = research_continuity.prepare_governance_event(
                    conn, payload, args.task_id or "", args.run_id or "",
                    verified_performance=accepted, root=root)
                args.object_id = research_continuity.GOVERNANCE_KIND
                args.agent = "main"
            except (research_continuity.ContinuityError, ValueError, OSError, KeyError, TypeError) as exc:
                conn.execute("ROLLBACK")
                emit_err("GOVERNANCE_EVENT_REFUSED=" + str(exc))
                return CLAIM_FAIL
        if payload.get("kind") == research_continuity.DOCUMENT_KIND:
            try:
                if et != "PROGRESS":
                    raise research_continuity.ContinuityError("DOCUMENT_ACK_EVENT_TYPE")
                payload = research_continuity.prepare_document_ack(root, conn, payload)
            except research_continuity.ContinuityError as exc:
                conn.execute("ROLLBACK")
                emit_err("DOCUMENT_ACK_REFUSED=" + str(exc))
                return CLAIM_FAIL
        emit_event(
            conn,
            et,
            task_id=args.task_id or "",
            run_id=args.run_id or "",
            build_id=args.build_id or "",
            agent=args.agent or "",
            object_id=args.object_id or "",
            payload=payload,
            root=root,
        )
        fanout: list[str] = []
        if et == "BREAKTHROUGH":
            fanout = handle_breakthrough(
                conn,
                src_task=args.task_id or "",
                payload=payload,
                root=root,
            )
        occupancy_h = current_occupancy_h(conn, root)
        conn.execute("COMMIT")
        emit(f"EVENT_OK TYPE={et} OBJECT_ID={args.object_id or ''}")
        if et == "BREAKTHROUGH":
            emit("SUPPRESS_LOW=" + ("TRUE" if payload.get("suppress_low", True) is not False else "FALSE"))
            emit("FANOUT=" + ",".join(fanout))
            emit("FIBRES=FALSE")
        if et in {"TASK_DONE", "SLOT_RELEASE", "HARNESS_LIVE"}:
            if et == "HARNESS_LIVE":
                new_h = payload_int(payload, "H", "held")
                if new_h is None:
                    new_h = occupancy_h
            elif et == "SLOT_RELEASE":
                new_h = payload_int(payload, "H")
                if new_h is None:
                    new_h = max(0, occupancy_h - 1)
            else:
                new_h = occupancy_h
            cli_refill_after(args, new_h, record_observation=(et != "TASK_DONE"))
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def barrel_imports_work(root: Path) -> bool:
    p = root / "FinitePGroups.lean"
    if not p.is_file():
        return False
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("import work") or s.startswith("import Work"):
            return True
        if re.search(r"\bimport\s+work\b", s, re.I):
            return True
    return False





def cmd_promote(args: argparse.Namespace) -> int:
    """Read a legacy gate record; this retired endpoint cannot certify anything."""
    if not require_main_actor(args, "promote"):
        return CLAIM_FAIL
    oid = str(getattr(args, "object_id", None) or "")
    if not oid:
        emit_err("promote requires --object-id")
        return 1
    try:
        payload = json.loads(getattr(args, "payload", None) or "{}")
    except json.JSONDecodeError as exc:
        emit_err(f"bad --payload JSON: {exc}")
        return 1
    emit("PROMOTE_RETIRED")
    emit("NON_CERTIFYING=TRUE")
    emit(f"OBJECT_ID={oid}")
    if payload:
        emit("PAYLOAD_IGNORED=TRUE")
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        row = conn.execute(
            "SELECT * FROM object_gates WHERE object_id=?", (oid,)
        ).fetchone()
        if row is None:
            emit("LEGACY_GATE_RECORD=MISSING")
            return CLAIM_FAIL
        emit("LEGACY_GATE_RECORD=PRESENT")
        emit("LEGACY_GATE_UNPAID=" + ",".join(in_core_gate_unpaid(row)))
        emit("NOTE=historical observation only; no admission, certification, or CORE change")
        return 0
    except (OSError, sqlite3.Error) as exc:
        emit_err("LEGACY_GATE_LOOKUP_UNAVAILABLE=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()

def cmd_compact(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "compact"):
        return CLAIM_FAIL
    root = Path(args.root)
    path = Path(getattr(args, "findings", None) or (root / "docs" / "registry" / "findings.jsonl"))
    recs = read_jsonl_records(path) if path.is_file() else []
    clusters: dict[str, list[str]] = {}
    for rec in recs:
        fid = str(rec.get("finding_id") or "")
        key = str(rec.get("duplicate_of") or rec.get("novelty_key") or fid or "").strip()
        if not key:
            key = fid or "ungrouped"
        clusters.setdefault(key, []).append(fid)
    emit(f"FINDINGS={len(recs)}")
    emit(f"COMPACT_CLUSTERS={len(clusters)}")
    for key, ids in list(clusters.items())[:20]:
        emit(f"CLUSTER={key}:{','.join(ids)}")
    return 0

def _allocate_spawn_slot(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "spawn_alloc"):
        return CLAIM_FAIL
    root = Path(args.root)
    if live_execution_mode(root) != "THUNDER":
        emit("SPAWN_REFUSED=SINGLE_CHILD_SPAWN_DISABLED")
        return CLAIM_FAIL
    use_reserve = bool(getattr(args, "use_reserve", False))
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        if transition_pending(conn):
            conn.execute("COMMIT")
            emit("SPAWN_REFUSED=EXECUTION_MODE_TRANSITION_PENDING")
            return CLAIM_FAIL
        cap = effective_worker_cap(root, conn)
        soft = runtime_soft_fill_ceiling(root, conn)
        held = slots_held_count(conn)
        if held >= cap:
            conn.execute("COMMIT")
            emit("SLOT_FULL")
            emit(f"SLOT_HELD={held}")
            emit(f"MAX_ACTIVE_WORKERS={cap}")
            return CLAIM_FAIL
        if held >= soft and not use_reserve:
            conn.execute("COMMIT")
            emit("SLOT_SOFT_CEILING")
            emit(f"SLOT_HELD={held}")
            emit(f"SOFT_FILL_CEILING={soft}")
            emit("NOTE=pass --use-reserve to consume root reserve (hard cap still MAX)")
            return CLAIM_FAIL
        # M07: role/class caps are a hard scheduling constraint.
        role = normalize_role(getattr(args, "role", "") or "root_child") or "root_child"
        task_for_role = str(getattr(args, "task", None) or "")
        stage_row = get_task(conn, task_for_role) if task_for_role else None
        stage_error = ("STAGE_TASK_REQUIRED" if stage_row is None else
                       stage_policy.preflight_error(conn, root, stage_row))
        if not stage_error and stage_row is not None:
            lease, stage_error = _stage_spawn_lease(
                conn, stage_row, str(getattr(args, "holder", "") or "")
            )
        if stage_error:
            conn.execute("COMMIT")
            emit("SPAWN_REFUSED=STAGE_POLICY:" + stage_error)
            return CLAIM_FAIL
        ok_role, role_reason = role_dispatch_allowed(root, conn, role, task_for_role)
        if not ok_role:
            conn.execute("COMMIT")
            emit("SPAWN_REFUSED=" + role_reason)
            return CLAIM_FAIL
        slot_id = str(getattr(args, "slot_id", None) or f"SLOT-{uuid.uuid4().hex[:12]}")
        ts = now_iso()
        # M06: bind task + holder identity into the slot (not anonymous count fill).
        conn.execute(
            "INSERT INTO agent_slots(slot_id, holder, parent_slot_id, role, task_id, state, "
            "claimed_at, heartbeat, note) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                slot_id,
                str(getattr(args, "holder", None) or ""),
                "",
                role,
                task_for_role,
                "HELD",
                ts,
                ts,
                str(getattr(args, "note", None) or ""),
            ),
        )
        # M06 outbox: persist a spawn request for host ack; unacked requests are
        # visible and must not be treated as confirmed host actors.
        try:
            outbox_id = f"OUT-{uuid.uuid4().hex[:12]}"
            conn.execute(
                "INSERT INTO spawn_outbox(outbox_id, task_id, attempt_id, slot_id, "
                "host_actor_id, role, state, created_at) VALUES(?,?,?,?,?,?,?,?)",
                (
                    outbox_id,
                    task_for_role,
                    lease["attempt_id"],
                    slot_id,
                    str(getattr(args, "holder", None) or ""),
                    role,
                    "PENDING",
                    ts,
                ),
            )
        except sqlite3.OperationalError:
            rollback(conn)
            emit("SPAWN_REFUSED=OUTBOX_UNAVAILABLE")
            return CLAIM_FAIL
        if outbox_id:
            emit(f"OUTBOX_ID={outbox_id}")
            emit("SPAWN_ACK_REQUIRED=1")
        emit_event(
            conn,
            "SLOT_CLAIM",
            task_id=task_for_role,
            run_id=str(getattr(args, "holder", None) or ""),
            payload={
                "slot_id": slot_id,
                "role": role,
                "held": held + 1,
                "identity_bound": bool(task_for_role and str(getattr(args, "holder", None) or "")),
            },
            root=root,
        )
        conn.execute("COMMIT")
        emit(f"SLOT_ID={slot_id}")
        emit("STATE=HELD")
        emit(f"SLOT_HELD={held + 1}")
        emit(f"MAX_ACTIVE_WORKERS={cap}")
        emit(f"SOFT_FILL_CEILING={soft}")
        return 0
    except sqlite3.IntegrityError:
        rollback(conn)
        emit("SLOT_CONFLICT")
        return CLAIM_FAIL
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def _ack_spawn_outbox(args: argparse.Namespace) -> int:
    """M06: host confirms or rejects a spawn; unacked rows stay non-actors."""
    if not require_main_actor(args, "spawn_ack"):
        return CLAIM_FAIL
    root = Path(args.root)
    outbox_id = str(getattr(args, "outbox_id", "") or "").strip()
    if not outbox_id:
        emit_err("spawn-ack requires --outbox-id")
        return 1
    ok = bool(getattr(args, "ok", True))
    host_actor = str(getattr(args, "host_actor_id", "") or "").strip()
    err = str(getattr(args, "error", "") or "").strip()
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        row = conn.execute(
            "SELECT * FROM spawn_outbox WHERE outbox_id=?", (outbox_id,)
        ).fetchone()
        if row is None:
            conn.execute("COMMIT")
            emit("SPAWN_ACK=UNKNOWN_OUTBOX")
            return CLAIM_FAIL
        # F10: validate that the spawn is still valid
        current_state = str(row["state"] or "")
        # Historical taskless ACKs are bookkeeping only. Replays retain their
        # original idempotent status and cannot issue a new worker authority.
        if current_state == "ACKED" and ok and not row["task_id"]:
            conn.execute("COMMIT")
            emit("SPAWN_ACK=ALREADY_ACKED")
            return 0
        if current_state != "PENDING" and not (current_state == "ACKED" and ok):
            conn.execute("COMMIT")
            emit(f"SPAWN_ACK=ALREADY_{current_state}")
            return 0 if current_state == "ACKED" and ok else CLAIM_FAIL
        # F10: check that the slot is still HELD
        slot_id = str(row["slot_id"] or "")
        slot_row = None
        if slot_id:
            slot_row = conn.execute(
                "SELECT state,task_id,holder,role FROM agent_slots WHERE slot_id=?", (slot_id,)
            ).fetchone()
            if slot_row is None or str(slot_row["state"] or "") != "HELD":
                if current_state == "ACKED":
                    conn.execute("COMMIT")
                    emit("SPAWN_ACK=SLOT_RELEASED")
                    return CLAIM_FAIL
                conn.execute(
                    "UPDATE spawn_outbox SET state='CANCELLED', acked_at=?, ack_error='SLOT_RELEASED' "
                    "WHERE outbox_id=?",
                    (now_iso(), outbox_id),
                )
                conn.execute("COMMIT")
                emit("SPAWN_ACK=SLOT_RELEASED")
                return CLAIM_FAIL
        if ok:
            task_row = get_task(conn, str(row["task_id"] or ""))
            stage_error = ("STAGE_TASK_REQUIRED" if task_row is None else
                           stage_policy.preflight_error(conn, root, task_row))
            if not stage_error and task_row is not None:
                original_holder = slot_row["holder"] if slot_row else ""
                lease, stage_error = _stage_spawn_lease(conn, task_row, original_holder)
                if not stage_error:
                    if (host_actor != lease["worker_id"]
                            or not _outbox_matches_lease(conn, row, slot_row, lease)):
                        stage_error = "STAGE_SPAWN_ATTEMPT_OR_SLOT_MISMATCH"
            if stage_error:
                conn.execute("COMMIT")
                emit("SPAWN_ACK=STAGE_POLICY:" + stage_error)
                return CLAIM_FAIL
        if current_state == "ACKED":
            conn.execute("COMMIT")
            emit("SPAWN_ACK=ALREADY_ACKED")
            return 0
        state = "ACKED" if ok else "REJECTED"
        conn.execute(
            "UPDATE spawn_outbox SET state=?, host_actor_id=?, acked_at=?, ack_error=? "
            "WHERE outbox_id=?",
            (state, host_actor, now_iso(), err, outbox_id),
        )
        if not ok:
            # release the reserved slot; never leave anonymous HELD rows
            conn.execute(
                "UPDATE agent_slots SET state='RELEASED' WHERE slot_id=? AND state='HELD'",
                (str(row["slot_id"] or ""),),
            )
        conn.execute("COMMIT")
        emit(f"SPAWN_ACK={state}")
        emit(f"OUTBOX_ID={outbox_id}")
        return 0 if ok else CLAIM_FAIL
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()


def _release_spawn_slot(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "spawn_release"):
        return CLAIM_FAIL
    root = Path(args.root)
    slot_id = str(getattr(args, "slot_id", None) or getattr(args, "slot", None) or "")
    holder = str(
        getattr(args, "holder", None)
        or getattr(args, "run", None)
        or getattr(args, "run_id", None)
        or ""
    )
    if not slot_id and not holder:
        emit_err("spawn-release requires --slot-id or --holder")
        return 1
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        old_h = current_occupancy_h(conn, root)
        # A holder name can be reused. A delayed retry must never release its
        # replacement. Require the stable slot ID when the name is ambiguous.
        column, value = ("slot_id", slot_id) if slot_id else ("holder", holder)
        matches = conn.execute(
            f"SELECT slot_id,holder,state FROM agent_slots WHERE {column}=? LIMIT 2", (value,)
        ).fetchall()
        if len(matches) != 1 or (holder and matches[0]["holder"] != holder):
            rollback(conn)
            emit("SLOT_RELEASE_REFUSED=UNKNOWN_AMBIGUOUS_OR_MISMATCHED_OWNER")
            return CLAIM_FAIL
        selected = matches[0]
        slot_id, holder = selected["slot_id"], selected["holder"]
        if selected["state"] not in {"HELD", "RELEASED"}:
            rollback(conn)
            emit("SLOT_RELEASE_REFUSED=UNEXPECTED_SLOT_STATE")
            return CLAIM_FAIL
        # Terminal task settlement may already have released this exact slot
        # while a spawn request was pending. Retire only that pending request.
        conn.execute(
            "UPDATE spawn_outbox SET state='CANCELLED', acked_at=?, ack_error='SLOT_RELEASED' "
            "WHERE slot_id=? AND state='PENDING'", (now_iso(), slot_id)
        )
        if selected["state"] == "RELEASED":
            conn.execute("COMMIT")
            emit("STATE=RELEASED")
            emit("SLOT_RELEASE_ALREADY_APPLIED=TRUE")
            return 0
        conn.execute("UPDATE agent_slots SET state='RELEASED' WHERE slot_id=?", (slot_id,))
        emit_event(conn, "SLOT_RELEASE", run_id=holder,
                   payload={"slot_id": slot_id, "holder": holder}, root=root)

        # A local release owns exactly one identity. Real remaining slots
        # survive stale host telemetry and a recently lowered capacity. The
        # independently authorized harness command reconciles host-wide state.
        assigned = conn.execute(
            "SELECT COUNT(*) FROM agent_slots WHERE state='HELD' AND role<>'harness_reconcile'"
        ).fetchone()[0]
        explicit = getattr(args, "count", None)
        new_h = max(0, int(explicit)) if explicit is not None else max(assigned, old_h - 1)
        reconcile = min(new_h, effective_worker_cap(root, conn)) >= assigned
        if not reconcile:
            persist_harness_count(conn, new_h, root=root, agent="root", note="targeted slot release")
        plan = refill_on_connection(conn, root, new_h, reconcile=reconcile)
        conn.execute("COMMIT")
        emit("STATE=RELEASED")
        emit_refill_plan(plan)
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_spawn_alloc(args: argparse.Namespace) -> int:
    """ALLOCATE SLOT before any Cursor Task spawn. Prints SLOT_ID / holder."""
    if not str(getattr(args, "holder", "") or "").strip():
        args.holder = f"SPAWN-{uuid.uuid4().hex[:12]}"
    rc = _allocate_spawn_slot(args)
    if rc == 0:
        emit(f"HOLDER={args.holder}")
        emit("SPAWN_CONTRACT=" + SPAWN_CONTRACT)
        emit("NOTE=root: spawn-alloc then Task(); on child complete spawn-release")
    return rc


def cmd_spawn_ack(args: argparse.Namespace) -> int:
    """M06: host ack of spawn outbox; REJECTED frees the slot."""
    return _ack_spawn_outbox(args)

def cmd_refill(args: argparse.Namespace) -> int:
    """Reconcile fresh H, drop ghost HARNESS-REC slots, emit REFILL_N. Does not spawn."""
    if not require_main_actor(args, "refill"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        if transition_pending(conn):
            conn.execute("COMMIT")
            emit("REFILL_REFUSED=EXECUTION_MODE_TRANSITION_PENDING")
            return CLAIM_FAIL
        count = getattr(args, "count", None)
        if count is None:
            h = current_occupancy_h(conn, root)
        else:
            h = max(0, int(count))
        plan = refill_on_connection(conn, root, h, reconcile=True, record_observation=count is not None)
        conn.execute("COMMIT")
        emit_refill_plan(plan)
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_spawn_release(args: argparse.Namespace) -> int:
    if not str(getattr(args, "slot_id", "") or "") and not str(getattr(args, "holder", "") or ""):
        emit_err("spawn-release requires --slot-id or --holder")
        return 1
    rc = _release_spawn_slot(args)
    if rc == 0:
        emit("SPAWN_CONTRACT=" + SPAWN_CONTRACT)
    return rc


def formal_link_selection_error(root, conn, row):
    match = stage_policy.SCIENCE_TASK.fullmatch(row["task_id"])
    if match is None or match[1] != "RESEARCH":
        return ""
    card = json.loads(row["jsonl_raw"])
    if not card.get("formal_link"):
        return ""
    try:
        p02_formal.contract(root, card)
        p02_formal.continuation(root, conn, card)
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        return str(exc)
    # Probe only live READY single-leaf candidates. A blocked or stale leaf is
    # insufficient; the normal preflight checks scope, stage, source and lease.
    ready = conn.execute("SELECT * FROM tasks WHERE state='READY' AND task_id GLOB ? ORDER BY rowid DESC",
                         ("TASK-FRONTIER-*-R122-P02-R128-LEAN-LEAF-*",))
    for candidate in ready:
        if claim_preflight(conn, candidate, root).ok:
            return "R1212_ACTIONABLE_FORMAL_LEAF:" + candidate["task_id"]
    return ""
