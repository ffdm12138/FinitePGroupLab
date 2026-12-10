#!/usr/bin/env python3
"""Main operational commands used by the ordinary coordinator CLI.

Retired one-shot migrations are intentionally absent.  This module contains
repeatable operational diagnostics, policy views, plan-only maintenance, and
state projection commands; it is not an offline migration namespace.
"""

from __future__ import annotations
from projections import cmd_policy_regenerate

from architecture_policy import (candidate_semantics, candidate_requires_proof_route, candidate_summary_counts, build_candidate_summary, proof_route_exemption_valid)
from task_state import (_task_dependencies_current, _row_text, architecture_ready_count, in_core_gate_unpaid, jsonl_raw_dict, jsonl_sqlite_protected_drift)
from leases import harness_snapshot, reconcile_slots_to_count
from policy import is_architecture_task, is_autm2_fibre_task_id

from contextlib import closing

import stage_policy
from resume_readiness import P02_DIRECTION, P02_READY_ORDER

import program_controller
from program import active_program

import sys
import stat

from core import (
    ARCHITECTURE_MODE_META,
    ARCHITECTURE_SPAWN_ATTEMPTS_META,
    ARCHITECTURE_TASK_CLASSES,
    ARCH_FREEZE_VERSION,
    AUTHORITY_MODEL_V5,
    Any,
    CANDIDATE_SEMANTIC_AUDIT,
    CANONICAL_LAUNCH_READINESS_SCHEMA,
    CANONICAL_LAUNCH_READINESS_REL,
    CLAIM_FAIL,
    DEFAULT_AMBER_AVAILABLE_PCT,
    DEFAULT_CAPACITY,
    DEFAULT_CRITICAL_AVAILABLE_PCT,
    DEFAULT_GREEN_AVAILABLE_PCT,
    DEFAULT_HARNESS_FRESH_SECONDS,
    DEFAULT_STALE_SECONDS,
    EXEMPT_MATH_TASK_TYPES,
    HISTORICAL_RUN_META_RE,
    Iterable,
    NON_MATH_TASK_TYPES,
    Path,
    PolicyError,
    RUNTIME_WORKER_CAP_META,
    SPAWN_CONTRACT,
    THAW_MERGE_TARGETS,
    UNRESOLVED_ROUTE_KINDS,
    WORKER_ENTRYPOINT_REL,
    _read_json_object,
    architecture_dir,
    argparse,
    atomic_write_bytes,
    atomic_write_json,
    emit,
    emit_err,
    file_sha256,
    hashlib,
    json,
    now_iso,
    parse_dep_tokens,
    parse_path_list,
    re,
    require_main_actor,
    root_relative_path,
    root_scratch_paths,
    root_unknown_paths,
    set_sha256,
    sqlite3,
)

import architecture_policy
from basis_portfolio import planner_guidance

from builds import running_build_is_ghost
from leases import is_heartbeat_stale
from literature import (
    load_literature_ledger,
    load_literature_stop_registry,
    load_proof_route_registry,
    proof_route_correction_bundle,
    proof_route_ids,
    proof_route_required,
    proof_route_semantic_preflight,
)
from policy import (
    apply_memory_tick,
    architecture_config_enabled,
    architecture_mode_enabled,
    capacity_from_policy,
    coordinator_toml_path,
    effective_lake_capacity,
    execution_matrix,
    math_policy_sha256,
    effective_worker_cap,
    harness_live_count_label,
    harness_persist_authorized,
    lake_max_from_policy,
    literature_gate_enabled,
    literature_unknown_scout_limit,
    load_policy,
    max_active_from_policy,
    policy_flag,
    policy_int,
    preferred_band_from_policy,
    ready_reservoir_target_from_policy,
    refill_threshold_from_policy,
    repo_worker_cap_from_policy,
    root_reserve_from_policy,
    runtime_worker_cap,
    scout_fraction_from_policy,
    soft_fill_ceiling_from_policy,
    stale_seconds_resolved,
    target_active_from_policy,
    policy_sha256,
)
from projections import reconcile_shared_projection, verify_shared_projection_manifest
from readiness import run_canonical_launch_readiness_v5, resolve_v5_evidence_path
from store import (
    begin_immediate,
    connect,
    connect_read_only,
    get_stale_seconds,
    jsonl_duplicate_task_ids,
    meta_get,
    meta_set,
    read_jsonl_records,
    read_governance_detail_bytes,
    rollback,
    tokens_used,
    upsert_watch,
)
from tasks import barrel_imports_work, build_refill_plan, emit_refill_plan, ready_not_claimable_rows
from leases import (
    count_held_slots_for_nonlive_tasks,
    release_detached_held_slots,
    slots_held_count,
)


import tasks as _static_tasks

def cmd_tick(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "tick"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        info = apply_memory_tick(conn, root)
        conn.execute("COMMIT")
        for key, val in info.items():
            emit(f"{key}={val}")
        emit("TICK=OK")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()


def cmd_print_policy(args: argparse.Namespace) -> int:
    """Print the canonical TOML policy and its derived execution matrix."""
    root = Path(args.root)
    pol = load_policy(root)
    matrix = execution_matrix(pol)
    cap = capacity_from_policy(pol)
    lake_max = lake_max_from_policy(pol)
    nmax = int(matrix["MAX_ACTIVE_WORKERS"])
    target = int(matrix["TARGET_ACTIVE_WORKERS"])
    lo, hi = preferred_band_from_policy(pol)
    emit(f"POLICY_SOURCE={coordinator_toml_path(root)}")
    emit(f"POLICY_SHA256={policy_sha256(root)}")
    emit(f"MATH_POLICY_SHA256={math_policy_sha256(pol)}")
    for key in (
        "EXECUTION_MODE", "ROOT_INLINE_EXECUTION", "CHILD_SPAWN_ENABLED",
        "AGGRESSIVE_PARALLELISM", "PARALLELISM_EXPECTED",
        "MAX_ACTIVE_WORKERS", "TARGET_ACTIVE_WORKERS", "LAKE_SERIAL",
        "LAKE_GREEN_CAPACITY", "LAKE_AMBER_CAPACITY", "LAKE_NEVER_CAPACITY",
    ):
        val = matrix[key]
        if isinstance(val, bool):
            val = "TRUE" if val else "FALSE"
        emit(f"{key}={val}")
    lake_default = policy_int(pol, "LAKE_DEFAULT_CAPACITY", DEFAULT_CAPACITY)
    emit(f"LAKE_MAX_CAPACITY={lake_max}")
    emit(f"LAKE_DEFAULT_CAPACITY={lake_default}")
    emit(f"LAKE_ADAPTIVE_BACKOFF={'TRUE' if policy_flag(pol, 'LAKE_ADAPTIVE_BACKOFF', True) else 'FALSE'}")
    emit("NOTE=LAKE_EFFECTIVE_CAPACITY is runtime-only (status/tick/doctor); not printed here")
    emit(f"LEAN_BUILD_CAPACITY={lake_default}")
    emit(f"capacity_from_policy={cap}")
    emit(f"BUILD_TOKENS_CAPACITY={lake_max}")
    emit(f"DEFAULT_CAPACITY={DEFAULT_CAPACITY}")
    emit(f"MAX_CONCURRENT_FULL_LAKE_BUILD={policy_int(pol, 'MAX_CONCURRENT_FULL_LAKE_BUILD', 1)}")
    emit(f"MAX_CONCURRENT_HEAVY_BUILDS={policy_int(pol, 'MAX_CONCURRENT_HEAVY_BUILDS', 1)}")
    emit("class_cost=B0:0,B1:1,B2:1+heavy_exclusive,B3:exclusive_full")
    emit("mix=B1+B1_ok,heavy+B1_ok,heavy+heavy_forbid")
    emit(f"MAX_ACTIVE_WORKERS={matrix['MAX_ACTIVE_WORKERS']}")
    emit(f"MAX_LEGAL_WORKERS={matrix['MAX_ACTIVE_WORKERS']}")
    emit(f"REPO_WORKER_CAP={repo_worker_cap_from_policy(pol)}")
    emit("RUNTIME_WORKER_CAP=UNKNOWN")
    emit("EFFECTIVE_WORKER_CAP=UNKNOWN")
    emit("TARGET_WORKER_COUNT=UNKNOWN")
    emit("ACTIVE_WORKERS=UNKNOWN")
    emit("FREE_WORKER_SLOTS=UNKNOWN")
    emit(f"legal_concurrent_max={nmax}")
    emit("H_legal=H<=MAX_ACTIVE_WORKERS")
    emit(f"GREEN_AVAILABLE_PCT={policy_int(pol, 'GREEN_AVAILABLE_PCT', DEFAULT_GREEN_AVAILABLE_PCT)}")
    emit(f"AMBER_AVAILABLE_PCT={policy_int(pol, 'AMBER_AVAILABLE_PCT', DEFAULT_AMBER_AVAILABLE_PCT)}")
    emit(f"CRITICAL_AVAILABLE_PCT={policy_int(pol, 'CRITICAL_AVAILABLE_PCT', DEFAULT_CRITICAL_AVAILABLE_PCT)}")
    emit(f"ARCH_FREEZE_VERSION={ARCH_FREEZE_VERSION}")
    emit(f"CAMPAIGN_MODE={pol.get('CAMPAIGN_MODE', 'NORMAL')}")
    emit(f"MATH_ADVANCE={'TRUE' if policy_flag(pol, 'MATH_ADVANCE', True) else 'FALSE'}")
    emit(f"NEW_THEOREM_EXPLORATION={'TRUE' if policy_flag(pol, 'NEW_THEOREM_EXPLORATION', True) else 'FALSE'}")
    emit(f"NEW_SOURCE_FRONTIER_ADVANCE={'TRUE' if policy_flag(pol, 'NEW_SOURCE_FRONTIER_ADVANCE', True) else 'FALSE'}")
    emit(f"NEW_RESEARCH_FRONTIER_ADVANCE={'TRUE' if policy_flag(pol, 'NEW_RESEARCH_FRONTIER_ADVANCE', True) else 'FALSE'}")
    emit(f"MAX_AGENT_DEPTH={policy_int(pol, 'MAX_AGENT_DEPTH', 1)}")
    emit(f"CHILD_MAY_SPAWN={'TRUE' if policy_flag(pol, 'CHILD_MAY_SPAWN', False) else 'FALSE'}")
    emit(f"WORKER_MAY_DISPATCH={'TRUE' if policy_flag(pol, 'WORKER_MAY_DISPATCH', False) else 'FALSE'}")
    emit(f"WORKER_MAY_CREATE_AGENT={'TRUE' if policy_flag(pol, 'WORKER_MAY_CREATE_AGENT', False) else 'FALSE'}")
    emit(f"WORKER_MAY_MANAGE_WORKER={'TRUE' if policy_flag(pol, 'WORKER_MAY_MANAGE_WORKER', False) else 'FALSE'}")
    emit("RESEARCH_CLAIM_GATED_BY_MEMORY=FALSE")
    emit("HOST_CRITICAL_PAUSES_SPAWN=FALSE")
    emit("MEMORY_DEFERRED_COMPILE=FALSE")
    emit("LAKE_HYSTERESIS=FALSE")
    emit("LAKE_EFFECTIVE_RULE=THUNDER_GREEN:2,THUNDER_AMBER:1,SINGLE:1,NEVER:0")
    emit("HOST_CRITICAL_IS_TELEMETRY=TRUE")
    emit("HOST_CRITICAL_IS_NOT_NO_READY=TRUE")
    emit("SCOUT_RANGE=0..SCOUT_BUDGET")
    emit("REFILL_USES_POST_DISPATCH_READY=TRUE")
    emit(f"HARNESS_FRESH_SECONDS={policy_int(pol, 'HARNESS_FRESH_SECONDS', DEFAULT_HARNESS_FRESH_SECONDS)}")
    emit("SPAWN_CONTRACT=" + SPAWN_CONTRACT)
    emit("spawn_rule=spawn-alloc;slot_lease;refill;H+new<=SOFT_FILL_CEILING;H<=MAX_ACTIVE_WORKERS")
    emit("REFILL_PUMP=CHILD_COMPLETE→RELEASE→RECONCILE→REFILL")
    emit("spawn_if_TARGET=FALSE")
    emit("spawn_if_BAND=FALSE")
    emit("TARGET_BAND_ROLE=TELEMETRY_ONLY")
    emit(f"TARGET_ACTIVE_WORKERS={matrix['TARGET_ACTIVE_WORKERS']}")
    emit(f"PREFERRED_ACTIVE_BAND={lo}..{hi}")
    emit("occupancy_rule=HIGH_MEDIUM_VALUE")
    emit(f"AGGRESSIVE_PARALLELISM={'TRUE' if matrix['AGGRESSIVE_PARALLELISM'] else 'FALSE'}")
    reserve = root_reserve_from_policy(pol) if matrix["EXECUTION_MODE"] == "THUNDER" else 0
    soft = soft_fill_ceiling_from_policy(pol) if matrix["EXECUTION_MODE"] == "THUNDER" else 0
    emit(f"ROOT_RESERVE_SLOTS={reserve}")
    emit(f"SOFT_FILL_CEILING={soft}")
    emit(f"REFILL_THRESHOLD={refill_threshold_from_policy(pol)}")
    emit(f"SCOUT_BUDGET_FRACTION={scout_fraction_from_policy(pol)}")
    emit(f"LIT_GATE_ENABLED={'TRUE' if policy_flag(pol, 'LIT_GATE_ENABLED', True) else 'FALSE'}")
    emit(f"LIT_UNKNOWN_SCOUT_LIMIT={literature_unknown_scout_limit(root)}")
    emit("LIT_GATE_LANES=discovery")
    emit(f"LOW_NEVER_FILL={'TRUE' if policy_flag(pol, 'LOW_NEVER_FILL', True) else 'FALSE'}")
    emit("NESTED_ALLOCATION=REMOVED")
    emit("WORKER_MAY_TASK_SPAWN=FALSE")
    emit(f"STALE_SECONDS={stale_seconds_resolved(pol)}")
    emit(f"MAX_STATE_STALENESS={policy_int(pol, 'MAX_STATE_STALENESS', DEFAULT_STALE_SECONDS)}")
    emit(
        "SUPPRESS_AUTM2_FIBRE_DISPATCH="
        + ("TRUE" if policy_flag(pol, "SUPPRESS_AUTM2_FIBRE_DISPATCH", True) else "FALSE")
    )
    emit(
        "FROZEN_AUTM2_XP_YP="
        + ("TRUE" if policy_flag(pol, "FROZEN_AUTM2_XP_YP", True) else "FALSE")
    )
    emit("DISPATCHER_LOOP=SYNC,LITERATURE_GATE,FRONTIER,GENERATE,DISPATCH,MONITOR,CONCENTRATE,BUILD,VERIFY,COMPRESS,PROMOTE,SYNC")
    return 0



def cmd_watch(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "watch"):
        return CLAIM_FAIL
    tag = str(args.tag or "").strip()
    if not tag:
        emit_err("watch requires --tag")
        return 1
    task_id = args.task_id or ""
    run_id = args.run_id or ""
    if not task_id and not run_id:
        emit_err("watch requires --task and/or --run-id")
        return 1
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        upsert_watch(conn, tag=tag, owner_task_id=task_id, owner_run_id=run_id)
        conn.execute("COMMIT")
        emit(f"WATCH_OK TAG={tag} TASK_ID={task_id} RUN_ID={run_id}")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_inbox(args: argparse.Namespace) -> int:
    run_id = args.run_id or ""
    task_id = args.task_id or ""
    if not run_id and not task_id:
        emit_err("inbox requires --run or --task")
        return 1
    if bool(getattr(args, "ack", False)) and not require_main_actor(args, "inbox_ack"):
        return CLAIM_FAIL
    conn = (
        connect(Path(args.db), Path(args.root))
        if bool(getattr(args, "ack", False))
        else connect_read_only(Path(args.db))
    )
    try:
        clauses = []
        params: list[str] = []
        if run_id:
            clauses.append("i.owner_run_id=?")
            params.append(run_id)
        if task_id:
            clauses.append("i.owner_task_id=?")
            params.append(task_id)
        where = " OR ".join(clauses)
        rows = list(
            conn.execute(
                "SELECT i.inbox_id, i.ts, i.event_id, i.event_type, i.tag, i.acked, "
                "e.task_id, e.run_id, e.object_id, e.payload "
                "FROM inbox i LEFT JOIN events e ON e.event_id=i.event_id "
                f"WHERE i.acked=0 AND ({where}) ORDER BY i.inbox_id ASC",
                params,
            )
        )
        emit(f"INBOX_COUNT={len(rows)}")
        for row in rows:
            emit(
                f"INBOX_ID={row['inbox_id']} EVENT_ID={row['event_id']} "
                f"TYPE={row['event_type']} TAG={row['tag']} "
                f"TASK={row['task_id'] or ''} RUN={row['run_id'] or ''} "
                f"OBJECT={row['object_id'] or ''}"
            )
        if args.ack and rows:
            begin_immediate(conn)
            ids = [int(r["inbox_id"]) for r in rows]
            conn.execute(
                f"UPDATE inbox SET acked=1 WHERE inbox_id IN ({','.join('?' for _ in ids)})",
                ids,
            )
            conn.execute("COMMIT")
            emit(f"INBOX_ACKED={len(ids)}")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def _emit_harness_read(conn: sqlite3.Connection, *, report_local: bool) -> int:
    current = harness_live_count_label(conn)
    emit(f"HARNESS_LIVE_CHILD_COUNT={current}")
    emit("HARNESS_REPORT=local" if report_local else "HARNESS_REPORT=read")
    emit(
        "NOTE=read-only; persist requires harness --root or COORD_HARNESS_ROLE=root; "
        "TRACKED_TASK_RUNS is not H"
    )
    return 0

def cmd_harness(args: argparse.Namespace) -> int:
    """Read or persist tree-wide H. Persist is root-only. Does not spawn."""
    root = Path(args.root)
    report_local = bool(getattr(args, "report_local", False))
    authorized = harness_persist_authorized(args)
    count = getattr(args, "count", None)
    runtime_cap_arg = getattr(args, "runtime_cap", None)
    if runtime_cap_arg is not None and int(runtime_cap_arg) <= 0:
        emit_err("harness --runtime-cap must be > 0")
        return 1
    if count is not None:
        n = int(count)
        if n < 0:
            emit_err("harness --count must be >= 0")
            return 1
        if not authorized:
            conn = connect(Path(args.db), root)
            try:
                current = harness_live_count_label(conn)
            finally:
                conn.close()
            emit(f"HARNESS_LIVE_CHILD_COUNT={current}")
            emit("HARNESS_PERSIST_DENIED=leaf_must_not_write_global_H")
            emit(
                "NOTE=leaves may read (coord.py harness or harness --report-local) "
                "but must not persist; only root: coord.py harness --root --count H "
                "or COORD_HARNESS_ROLE=root"
            )
            emit_err("harness --count is root-only; not writing harness_live_count")
            return 2
        if not require_main_actor(args, "harness"):
            return CLAIM_FAIL
        if not report_local:
            conn = connect(Path(args.db), root)
            try:
                begin_immediate(conn)
                if runtime_cap_arg is not None:
                    meta_set(conn, RUNTIME_WORKER_CAP_META,
                             f"{int(runtime_cap_arg)}@{now_iso()}")
                cap = effective_worker_cap(root, conn)
                info = reconcile_slots_to_count(
                    conn,
                    n,
                    root=root,
                    cap=cap,
                    agent=args.agent or "root",
                    note=str(getattr(args, "note", "") or "harness --root --count"),
                )
                plan = build_refill_plan(
                    conn,
                    root,
                    n,
                    held=int(info["held"]),
                    created=int(info["created"]),
                    released=int(info["released"]),
                )
                conn.execute("COMMIT")
                emit(f"HARNESS_LIVE_CHILD_COUNT={n}")
                emit(f"COORD_HARNESS_LIVE_COUNT={n}")
                emit("HARNESS_PERSIST=root")
                emit(f"SLOT_HELD={info['held']}")
                emit(f"SLOT_RECONCILE_CREATED={info['created']}")
                emit(f"SLOT_RECONCILE_RELEASED={info['released']}")
                emit("NOTE=TRACKED_TASK_RUNS is not H; SLOT_HELD reconciled to live H")
                emit_refill_plan(plan)
                if info["full"]:
                    emit("SLOT_FULL")
                    return CLAIM_FAIL
                return 0
            except Exception:
                rollback(conn)
                raise
            finally:
                conn.close()
    conn = connect(Path(args.db), root)
    try:
        return _emit_harness_read(conn, report_local=report_local)
    finally:
        conn.close()

def theorem_self_loops(path: Path) -> list[tuple[str, str]]:
    loops: list[tuple[str, str]] = []
    if not path.is_file():
        return loops
    for rec in read_jsonl_records(path):
        tid = str(rec.get("theorem_id") or "")
        if not tid:
            continue
        short = tid[7:] if tid.startswith("THESIS-") else tid
        for tok in parse_dep_tokens(rec.get("dependencies")):
            if tok == tid or tok == short or f"THESIS-{tok}" == tid:
                loops.append((tid, tok))
    return loops

def _iter_production_lean_code(root: Path):
    """Yield (relpath, lineno, code, raw_line) for FinitePGroups/**/*.lean, comments stripped."""
    tree = root / "FinitePGroups"
    if not tree.is_dir():
        return
    for p in tree.rglob("*.lean"):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        in_block = False
        for i, line in enumerate(text.splitlines(), 1):
            if in_block:
                if "-/" in line:
                    in_block = False
                continue
            stripped = line.lstrip()
            if stripped.startswith("/-"):
                if "-/" not in stripped[2:]:
                    in_block = True
                continue
            if stripped.startswith("--"):
                continue
            code = line.split("--", 1)[0]
            yield rel, i, code, line

def scan_production_sorry(root: Path) -> list[str]:
    """Scan FinitePGroups/** for sorry/admit in code, not comments."""
    hits: list[str] = []
    pat = re.compile(r"\b(sorry|admit)\b")
    for rel, i, code, _line in _iter_production_lean_code(root):
        if pat.search(code):
            hits.append(f"{rel}:{i}")
            if len(hits) >= 20:
                return hits
    return hits

def scan_production_prop_false(root: Path) -> list[str]:
    """Scan FinitePGroups/** for definitional `: Prop := False` sentinels.

    ExactGap/Obligation leftovers must be unpaid mathematical Props, not
    `False` (a later `h : ExactGap.xxx` would admit `False.elim`).
    Genuinely false printed claims stay as the claim itself, not `:= False`.
    Tag a remaining definitional False with trailing `-- PROP_FALSE_OK` only
    if a future CE must be definitional False.
    """
    hits: list[str] = []
    pat_same = re.compile(r":\s*Prop\s*:=\s*False\s*$")
    pat_ascribe = re.compile(r":\s*Prop\s*:=\s*$")
    pat_false = re.compile(r"^\s*False\s*$")
    pending: tuple[str, int] | None = None
    last_rel = ""
    for rel, i, code, raw in _iter_production_lean_code(root):
        if rel != last_rel:
            pending = None
            last_rel = rel
        if "PROP_FALSE_OK" in raw:
            pending = None
            continue
        if pat_same.search(code.rstrip()):
            hits.append(f"{rel}:{i}")
            pending = None
            if len(hits) >= 20:
                return hits
            continue
        if pat_ascribe.search(code.rstrip()):
            pending = (rel, i)
            continue
        if pending is not None and pat_false.match(code):
            hits.append(f"{pending[0]}:{pending[1]}")
            pending = None
            if len(hits) >= 20:
                return hits
            continue
        if code.strip():
            pending = None
    return hits

def cmd_direction(args: argparse.Namespace) -> int:
    """Steering wheel. Cannot change policy / CORE / freeze / constitution."""
    if architecture_policy is None:
        emit_err("architecture_policy module missing")
        return 1
    root = Path(args.root)
    fields = architecture_policy.load_direction(root)
    focus = getattr(args, "focus", None)
    intent = getattr(args, "intent", None)
    hint = getattr(args, "hint", None)
    boundary = getattr(args, "boundary", None)
    auto = bool(getattr(args, "auto", False))
    writing = any(v is not None for v in (focus, intent, hint, boundary)) or auto
    if writing:
        if not require_main_actor(args, "direction"):
            return CLAIM_FAIL
        proposed = dict(fields)
        if auto:
            proposed = architecture_policy.empty_direction()
        if focus is not None:
            proposed["FOCUS"] = focus
            proposed["MODE"] = "EXPLICIT" if focus.strip() else "AUTO"
        if intent is not None:
            proposed["INTENT"] = intent
        if hint is not None:
            proposed["HINT"] = hint
        if boundary is not None:
            proposed["BOUNDARY"] = boundary
        if auto and not (focus or intent or hint or boundary):
            proposed = architecture_policy.empty_direction()
        hits = architecture_policy.direction_engine_violations(
            proposed.get("FOCUS", ""),
            proposed.get("INTENT", ""),
            proposed.get("HINT", ""),
            proposed.get("BOUNDARY", ""),
        )
        if hits:
            emit("DIRECTION_REFUSED")
            emit("REASON=ENGINE_KEYS_FORBIDDEN")
            emit("KEYS=" + ",".join(hits))
            emit("NOTE=/direction cannot change policy, CORE, freeze, or Lake")
            return CLAIM_FAIL
        architecture_policy.write_direction(root, proposed)
        fields = proposed
        emit("DIRECTION_WRITTEN=TRUE")
    else:
        emit("DIRECTION_WRITTEN=FALSE")
    emit(f"MODE={fields.get('MODE') or 'AUTO'}")
    emit(f"FOCUS={fields.get('FOCUS') or ''}")
    emit(f"INTENT={fields.get('INTENT') or ''}")
    emit(f"HINT={fields.get('HINT') or ''}")
    emit(f"BOUNDARY={fields.get('BOUNDARY') or ''}")
    emit("NOTE=steering wheel only; engine stays in toml/constitution")
    return 0

def _claimable_ready_frontier(root: Path, db_path: Path, limit: int = 5, *, stage=None, reader=None) -> list[str]:
    """Read-only global successor candidates; never infer readiness from READY alone.

    A narrower, active legacy program may be BLOCKED_ONLY even when current
    authorized architecture/frontier tasks are claimable. This uses the SAME
    admission preflight as Main claim, without mutating SQLite or leases.
    """
    claim_preflight = _static_tasks.claim_preflight

    if reader is None:
        with closing(connect_read_only(db_path)) as conn, stage_policy.read_only_plan(root, conn):
            return _claimable_ready_frontier(root, db_path, limit, stage=stage, reader=conn)
    order = (P02_READY_ORDER if stage is not None and stage.stage == stage_policy.STAGE_B
             else "CASE WHEN lane='architecture' THEN 0 ELSE 1 END, rowid DESC")
    result: list[str] = []
    with closing(reader.execute("SELECT * FROM tasks WHERE state='READY' ORDER BY " + order)) as rows:
        for row in rows:
            if stage is not None and not stage_policy.dispatch_allowed(stage, root, row):
                continue
            preflight = claim_preflight(reader, row, root)
            if preflight.ok:
                result.append(str(row["task_id"]))
                if len(result) >= limit:
                    break
    return result


def cmd_plan(args: argparse.Namespace) -> int:
    """Permanent autonomous planner: orthogonal channels, not parameter grids."""
    if architecture_policy is None:
        emit_err("architecture_policy module missing")
        return 1
    root = Path(args.root)
    try:
        with closing(connect_read_only(Path(args.db))) as reader, stage_policy.read_only_plan(root, reader):
            stage_snapshot = stage_policy.current_stage(reader, root)
            science_first = stage_snapshot.stage == stage_policy.STAGE_B
            try:
                global_ready = _claimable_ready_frontier(
                    root, Path(args.db), stage=stage_snapshot if science_first else None, reader=reader)
            except (OSError, sqlite3.Error, ValueError, PolicyError) as exc:
                emit("GLOBAL_READY_PREFLIGHT_ERROR=" + str(exc))
                emit("FRONTIER_ACTIONABLE=FALSE")
                emit("SELECTED_FRONTIER=")
                return 1
    except (stage_policy.StagePolicyError, OSError, sqlite3.Error) as exc:
        emit("ACTIVE_STAGE=REFUSED")
        emit("STAGE_POLICY_ERROR=" + str(exc))
        emit("FRONTIER_ACTIONABLE=FALSE")
        return 1
    if science_first:
        ready = global_ready
        emit("ACTIVE_STAGE=" + stage_snapshot.stage)
        emit("STAGE_BASIS=" + stage_snapshot.basis)
        emit("PERFORMANCE_GATE=" + stage_snapshot.performance_gate)
        emit("GLOBAL_CLAIMABLE_READY_SHOWN=" + str(len(ready)))
        emit("DIRECTION_MODE=" + P02_DIRECTION)
        emit("SELECTED_FRONTIER=" + (ready[0] if ready else ""))
        emit("FRONTIER_ACTIONABLE=" + ("TRUE" if ready else "FALSE"))
        emit("WHY=ORIGINAL_P02_PRIORITY")
        emit("ACTIONABILITY_REASON=" + ("CLAIM_PREFLIGHT_OK" if ready else "NO_CLAIMABLE_P02_TASK"))
        emit("ALTERNATIVES=" + ",".join(ready[1:]))
        emit("CHANNELS=proof,verification")
        emit("RESIDUAL_OBLIGATION=Close an original P02 proof gap. Track performance acceptance independently.")
        emit("NEXT_REPRESENTATION=" + ("main_task_claim_start" if ready else "admit_evidence_backed_p02_task"))
        return 0
    fields = architecture_policy.load_direction(root)
    findings = Path(
        getattr(args, "findings", None)
        or (root / "docs" / "registry" / "findings.jsonl")
    )
    clusters = architecture_policy.findings_cluster_counts(findings)
    plan = architecture_policy.plan_from_direction(
        fields,
        cluster_counts=clusters,
        root=root,
        theorems_path=root / "docs" / "registry" / "theorems.jsonl",
        findings_path=findings,
        tasks_path=Path(args.jsonl),
        goal_path=root / "campaign" / "CURRENT_GOAL.md",
    )
    for key, value in planner_guidance(root).items():
        emit(f"{key}={value}")
    if active_program(root):
        plan = program_controller.planner_projection(root)
    # The global list already uses the exact current Main claim preflight.
    emit("ACTIVE_STAGE=" + stage_snapshot.stage)
    emit("STAGE_BASIS=" + stage_snapshot.basis)
    emit("PERFORMANCE_GATE=" + stage_snapshot.performance_gate)
    emit("STAGE_ACCEPTANCE_PRODUCER_IMPLEMENTED=FALSE")
    if stage_snapshot.stage == stage_policy.STAGE_A:
        plan = {
            **plan,
            "selected_frontier": global_ready[0] if global_ready else "",
            "frontier_actionable": bool(global_ready),
            "score": "MAIN_CLAIM_PREFLIGHT_PASS" if global_ready else "",
            "why": "STRICT_STAGE_A",
            "actionability_reason": "CLAIM_PREFLIGHT_OK" if global_ready else "NO_STAGE_A_CLAIMABLE_TASK",
            "residual_obligation": "Main must formally claim/start a same-stage task." if global_ready else
                                   "Diagnose or admit a lawful Stage A engineering successor; do not dispatch P02/P05.",
            "alternatives": global_ready[1:],
            "next_representation": "main_task_claim_start" if global_ready else "stage_a_recovery",
            "channels": ["architecture"],
            "program_error": "",
            "global_ready_override": bool(global_ready),
        }
    if global_ready and not plan.get("frontier_actionable") and not plan.get("program_error"):
        plan = {
            **plan,
            "selected_frontier": global_ready[0],
            "frontier_actionable": True,
            "score": "MAIN_CLAIM_PREFLIGHT_PASS",
            "why": "GLOBAL_READY_OUTSIDE_SCOPED_PROGRAM",
            "actionability_reason": "CLAIM_PREFLIGHT_OK",
            "residual_obligation": "Main must formally claim/start this authorized READY task; no auto-spawn.",
            "alternatives": global_ready[1:],
            "next_representation": "main_task_claim_start",
            "global_ready_override": True,
        }
    emit(f"GLOBAL_CLAIMABLE_READY_SHOWN={len(global_ready)}")
    if plan.get("global_ready_override"):
        emit("SCOPED_PROGRAM_BLOCKED_BUT_GLOBAL_WORK_AVAILABLE=TRUE")
    emit(f"DIRECTION_MODE={plan['mode']}")
    emit(f"SELECTED_FRONTIER={plan.get('selected_frontier') or ''}")
    emit(f"SCORE={plan.get('score') or ''}")
    emit(f"WHY={plan.get('why') or ''}")
    emit(f"FRONTIER_ACTIONABLE={'TRUE' if plan.get('frontier_actionable') else 'FALSE'}")
    emit(f"RESIDUAL_OBLIGATION={plan.get('residual_obligation') or ''}")
    emit(f"ACTIONABILITY_REASON={plan.get('actionability_reason') or ''}")
    emit(f"ALTERNATIVES={','.join(plan.get('alternatives') or [])}")
    emit(f"CHANNELS={','.join(plan['channels'])}")
    emit(f"SYNTHESIS_CLUSTERS={','.join(plan['saturated_clusters'])}")
    emit(f"FORBID_FURTHER_MINT={','.join(plan['forbid_further_mint'])}")
    emit(f"NEXT_REPRESENTATION={plan['next_representation']}")
    emit(f"ASK_USER={plan['ask_user']}")
    emit("FORBIDDEN=" + ",".join(plan["forbidden"]))
    emit("LADDER=" + ",".join(plan["ladder"]))
    if plan.get("program_scope"):
        emit("PROGRAM_SCOPE=" + plan["program_scope"])
        emit("NOTE=versioned program specifications; runtime and proof acceptance remain separate")
    else:
        emit("NOTE=planner reads compressed findings first; no Aut-M2 fibres; no occupancy padding")
    if plan.get("program_error"):
        emit("PROGRAM_ERROR=" + plan["program_error"])
        return 1
    return 0

def cmd_refill_matrix(args: argparse.Namespace) -> int:
    """Dry-run refill matrix (H × READY). Does not spawn and does not write tasks."""
    if architecture_policy is None:
        emit_err("architecture_policy module missing")
        return 1
    root = Path(args.root)
    pol = load_policy(root)
    soft = soft_fill_ceiling_from_policy(pol)
    cap = max_active_from_policy(pol)
    thresh = refill_threshold_from_policy(pol)
    res_lo, _res_hi = ready_reservoir_target_from_policy(pol)
    scout_budget = max(0, int(round(soft * scout_fraction_from_policy(pol))))
    hs = [0, 19, 30, 40, 47, 48, 50]
    readies = [0, 5, 19, 30, 60]
    emit(f"SOFT_FILL_CEILING={soft}")
    emit(f"HARD_CAP={cap}")
    emit(f"SCOUT_BUDGET={scout_budget}")
    emit(f"READY_RESERVOIR_LOW={res_lo}")
    for h in hs:
        for ready in readies:
            c = architecture_policy.compute_refill_counts(
                h, ready, soft=soft, cap=cap, thresh=thresh,
                res_lo=res_lo, scout_budget=scout_budget,
            )
            emit(
                f"MATRIX H={h} READY={ready} ACTION={c['action']} "
                f"TASK_N={c['research_n']} GEN_N={c['generator_n']} "
                f"POST={c['post_dispatch_ready']} NEED={'TRUE' if c['generation_need'] else 'FALSE'} "
                f"TOTAL={c['total_planned_spawn']}"
            )
    return 0



def cmd_doctor(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "doctor"):
        return CLAIM_FAIL
    root = Path(args.root)
    jsonl = Path(args.jsonl)
    theorems = Path(getattr(args, "theorems", None) or (root / "docs" / "registry" / "theorems.jsonl"))
    fail = 0
    warn = 0
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        apply_memory_tick(conn, root)
        n_detach = release_detached_held_slots(conn, root)
        conn.execute("COMMIT")
        pol = load_policy(root)
        repo_cap = repo_worker_cap_from_policy(pol)
        runtime_cap = runtime_worker_cap(conn)
        cap = effective_worker_cap(root, conn)
        held = slots_held_count(conn)
        emit(f"SLOT_HELD={held}")
        emit(f"MAX_ACTIVE_WORKERS={max_active_from_policy(pol)}")
        emit(f"REPO_WORKER_CAP={repo_cap}")
        emit(f"RUNTIME_WORKER_CAP={runtime_cap if runtime_cap is not None else 'UNKNOWN'}")
        emit(f"EFFECTIVE_WORKER_CAP={cap}")
        emit(f"TARGET_WORKER_COUNT={min(40, cap)}")
        emit(f"SLOT_DETACHED_RELEASED={n_detach}")
        leftover_slots = count_held_slots_for_nonlive_tasks(conn)
        emit(f"SLOT_HELD_NONLIVE={leftover_slots}")
        if leftover_slots:
            emit("FAIL=held_slot_task_not_live")
            fail += 1
        if held > cap:
            emit("FAIL=agent_slots_exceed_cap")
            fail += 1
        nested_agents = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' "
                "AND (LOWER(role)='nested' OR parent_slot_id<>'')"
            ).fetchone()["n"]
            or 0
        )
        arch_active = architecture_mode_enabled(conn, root)
        emit(f"ARCHITECTURE_MODE={'ACTIVE' if arch_active else 'INACTIVE'}")
        emit(f"NESTED_AGENT_SLOTS={nested_agents}")
        emit(f"WORKER_SPAWN_ATTEMPTS={meta_get(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META, '0')}")
        if arch_active and nested_agents:
            emit("FAIL=nested_agent_slot_in_flat_mode")
            fail += 1
        freshness, h_n = harness_snapshot(conn, root)
        emit(f"HARNESS_FRESHNESS={freshness}")
        emit(f"HARNESS_LIVE_CHILD_COUNT={h_n if h_n is not None else 'UNKNOWN'}")
        emit(f"ACTIVE_WORKERS={h_n if h_n is not None else held}")
        emit(f"FREE_WORKER_SLOTS={max(0, cap - (h_n if h_n is not None else held))}")
        if freshness == "STALE":
            emit("FAIL=HARNESS_STALE")
            fail += 1
        elif freshness == "FRESH":
            if h_n is None or int(h_n) != held:
                emit("FAIL=HARNESS_SLOT_MISMATCH")
                fail += 1
        else:
            if held != 0:
                emit("FAIL=HARNESS_SLOT_MISMATCH")
                fail += 1
            else:
                emit("WARN=HARNESS_UNKNOWN")
                warn += 1
        lake_max = lake_max_from_policy(pol)
        effective = effective_lake_capacity(root, conn)
        used = tokens_used(conn)
        emit(f"LAKE_MAX_CAPACITY={lake_max}")
        emit(f"LAKE_EFFECTIVE_CAPACITY={effective}")
        emit(f"BUILD_TOKENS_USED={used}")
        if used > lake_max or used > 2:
            emit("FAIL=lake_tokens_exceed_max")
            fail += 1
        elif used > effective:
            emit("FAIL=lake_tokens_exceed_effective")
            fail += 1
        loops = theorem_self_loops(theorems)
        emit(f"THEOREM_SELF_LOOPS={len(loops)}")
        if loops:
            emit("FAIL=theorem_dependency_self_loop")
            for tid, tok in loops[:10]:
                emit(f"SELF_LOOP={tid}:{tok}")
            fail += 1
        drift = jsonl_sqlite_protected_drift(conn, jsonl)
        emit(f"PROTECTED_DRIFT={len(drift)}")
        if drift:
            emit("WARN=sqlite_jsonl_protected_drift")
            for item in drift[:8]:
                emit(f"DRIFT={item}")
            warn += 1
        if not bool(getattr(args, "skip_scan", False)):
            sorry = scan_production_sorry(root)
            emit(f"PRODUCTION_SORRY={len(sorry)}")
            if sorry:
                emit("FAIL=production_sorry_or_admit")
                for hit in sorry[:8]:
                    emit(f"SORRY={hit}")
                fail += 1
            prop_false = scan_production_prop_false(root)
            emit(f"PRODUCTION_PROP_FALSE={len(prop_false)}")
            if prop_false:
                emit("FAIL=production_prop_eq_false")
                for hit in prop_false[:8]:
                    emit(f"PROP_FALSE={hit}")
                fail += 1
            work_imp = barrel_imports_work(root)
            emit(f"BARREL_IMPORTS_WORK={'TRUE' if work_imp else 'FALSE'}")
            if work_imp:
                emit("FAIL=production_barrel_imports_work")
                fail += 1
        stale_s = get_stale_seconds(conn, root)
        stale_leases = 0
        for row in conn.execute("SELECT task_id, heartbeat, claimed_at FROM tasks WHERE state IN ('CLAIMED','RUNNING')"):
            if is_heartbeat_stale(row, stale_s):
                stale_leases += 1
        emit(f"STALE_LIVE_TASKS={stale_leases}")
        wb_n = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE state=?",
                ("WAIT_BUILD",),
            ).fetchone()["n"]
            or 0
        )
        emit(f"RESEARCH_WAIT_BUILD={wb_n}")
        if wb_n:
            emit("FAIL=research_wait_build")
            fail += 1
        jsonl_wb = 0
        if jsonl.is_file():
            jsonl_wb = sum(
                1
                for rec in read_jsonl_records(jsonl)
                if str(rec.get("state") or "") == "WAIT_BUILD"
            )
        emit(f"JSONL_WAIT_BUILD={jsonl_wb}")
        if jsonl_wb:
            emit("FAIL=jsonl_research_wait_build")
            fail += 1
        dup_n, dup_ids = jsonl_duplicate_task_ids(jsonl)
        emit(f"JSONL_DUPLICATE_TASK_ID={dup_n}")
        if dup_n:
            emit("FAIL=jsonl_duplicate_task_id")
            for tid in dup_ids[:8]:
                emit(f"JSONL_DUPLICATE={tid}")
            fail += 1
        lit_ledger, lit_errors = load_literature_ledger(root)
        emit(f"LITERATURE_LEDGER_ROWS={len(lit_ledger)}")
        emit(f"LITERATURE_LEDGER_ERRORS={len(lit_errors)}")
        if literature_gate_enabled(root) and lit_errors:
            emit("FAIL=literature_ledger_invalid")
            for item in lit_errors[:8]:
                emit(f"LITERATURE_ERROR={item}")
            fail += 1
        lit_live_missing = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE lane='discovery' "
                "AND state IN ('CLAIMED','RUNNING') "
                "AND (literature_claim_id='' OR literature_action='')"
            ).fetchone()["n"]
            or 0
        )
        emit(f"LIT_GATE_LIVE_MISSING={lit_live_missing}")
        if lit_live_missing:
            emit("WARN=literature_gate_live_legacy")
            warn += 1
        ready_bad = ready_not_claimable_rows(conn, root)
        emit(f"READY_NOT_CLAIMABLE_N={len(ready_bad)}")
        if ready_bad:
            emit("FAIL=ready_not_claimable")
            for tid, code, _reason in ready_bad[:8]:
                emit(f"READY_NOT_CLAIMABLE={tid}:{code}")
            fail += 1
        ghost_n = 0
        db_path = Path(args.db)
        for brow in conn.execute(
            "SELECT build_id, pid, started_at, created_at FROM builds WHERE state='RUNNING'"
        ):
            if running_build_is_ghost(brow, db_path):
                ghost_n += 1
        emit(f"GHOST_RUNNING_BUILDS={ghost_n}")
        if ghost_n:
            emit("FAIL=ghost_running_build")
            fail += 1
        if stale_leases:
            emit("WARN=stale_tokens_or_leases")
            warn += 1
        incomplete = 0
        unpaid_n = 0
        unpaid_samples: list[str] = []
        objects = Path(getattr(args, "objects", None) or (root / "docs" / "registry" / "objects.jsonl"))
        if objects.is_file():
            gated = {
                r["object_id"]: r
                for r in conn.execute("SELECT * FROM object_gates")
            }
            for rec in read_jsonl_records(objects):
                if str(rec.get("core_status") or "") != "IN_CORE":
                    continue
                oid = str(rec.get("object_id") or "")
                if not oid:
                    continue
                row = gated.get(oid)
                if row is None:
                    incomplete += 1
                    continue
                missing = in_core_gate_unpaid(row)
                if missing:
                    unpaid_n += 1
                    if len(unpaid_samples) < 8:
                        unpaid_samples.append(oid + ":" + ",".join(missing))
        emit("CORE_GATES_ROLE=LEGACY_NON_CERTIFYING")
        emit(f"CORE_GATES_MISSING={incomplete}")
        emit(f"CORE_GATES_INCOMPLETE={unpaid_n}")
        if incomplete:
            emit("WARN=legacy_core_gates_missing_row")
            warn += 1
        if unpaid_n:
            emit("WARN=legacy_core_in_core_unpaid_gates")
            warn += 1
            for item in unpaid_samples:
                emit(f"CORE_UNPAID={item}")
        arch_failures: list[str] = []
        math_ready = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE state='READY' "
                "AND task_class NOT IN (?,?,?,?,?,?,?)",
                tuple(sorted(ARCHITECTURE_TASK_CLASSES)),
            ).fetchone()["n"]
            or 0
        )
        math_frozen = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN' "
                "AND blocker LIKE 'FROZEN_BY_ARCH_REPAIR%'").fetchone()["n"]
            or 0
        )
        arch_ready = architecture_ready_count(conn)
        unknown_n = len(root_unknown_paths(root))
        scratch_n = len(root_scratch_paths(root))
        emit(f"MATH_READY={math_ready}")
        emit(f"MATH_READY_FROZEN={math_frozen}")
        emit(f"ARCH_READY={arch_ready}")
        emit(f"ROOT_SCRATCH_COUNT={scratch_n}")
        emit(f"ROOT_UNKNOWN_COUNT={unknown_n}")
        emit(f"FREE_WORKER_SLOTS={max(0, cap - held)}")
        # Fail-closed audit: a shared projection that changed without a Main
        # reconciliation entry is unauthorized mutation until proven otherwise.
        integrity_ok, integrity_drift = verify_shared_projection_manifest(root)
        emit(f"SHARED_INTEGRITY={'PASS' if integrity_ok else 'DRIFT'}")
        emit(f"SHARED_INTEGRITY_DRIFT_N={len(integrity_drift)}")
        for item in integrity_drift[:30]:
            emit("SHARED_INTEGRITY_DRIFT=" + item)
        if not integrity_ok:
            emit("FAIL=shared_projection_drift")
            fail += 1
        worker_entrypoint = root / WORKER_ENTRYPOINT_REL
        if not worker_entrypoint.is_file():
            emit("FAIL=worker_message_plane_entrypoint_missing")
            fail += 1
        else:
            emit("WORKER_MESSAGE_PLANE_ENTRYPOINT=PASS")
        if arch_active:
            required_false = (
                "MATH_ADVANCE",
                "NEW_THEOREM_EXPLORATION",
                "NEW_SOURCE_FRONTIER_ADVANCE",
                "NEW_RESEARCH_FRONTIER_ADVANCE",
                "CHILD_MAY_SPAWN",
                "WORKER_MAY_DISPATCH",
                "WORKER_MAY_CREATE_AGENT",
                "WORKER_MAY_MANAGE_WORKER",
            )
            for key in required_false:
                if policy_flag(pol, key, True):
                    arch_failures.append(f"{key}_TRUE")
            if math_ready:
                arch_failures.append(f"MATH_READY={math_ready}")
            if nested_agents:
                arch_failures.append(f"NESTED_AGENT_SLOTS={nested_agents}")
            if runtime_cap is None:
                arch_failures.append("RUNTIME_WORKER_CAP_UNKNOWN")
            if unknown_n:
                arch_failures.append(f"ROOT_UNKNOWN_COUNT={unknown_n}")
            if int(meta_get(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META, "0") or 0):
                arch_failures.append("NESTED_SPAWN_ATTEMPT_RECORDED")
        for item in arch_failures:
            emit("ARCH_FAIL=" + item)
        emit(f"ARCH_HEALTH={'FAIL' if arch_failures else 'PASS'}")
        if arch_failures:
            fail += len(arch_failures)
        policy_md = root / "docs" / "EFFECTIVE_POLICY.md"
        if policy_md.is_file():
            head = policy_md.read_text(encoding="utf-8", errors="replace")[:400]
            if "GENERATED" not in head and "coordinator.toml" not in head:
                emit("WARN=effective_policy_not_marked_generated")
                warn += 1
        if architecture_policy is not None:
            coord_src = architecture_policy.coordinator_sources(Path(__file__).resolve().parent)
            doc_texts: dict[str, str] = {}
            for rel in (
                "docs/AGENT_WORKFLOW.md",
                "CLAUDE.md",
                "docs/CONSTITUTION.md",
                "docs/dispatch/SCHEMA.md",
                ".cursor/rules/dispatch-pass-ab.mdc",
            ):
                p = root / rel
                if p.is_file():
                    doc_texts[rel] = p.read_text(encoding="utf-8", errors="replace")
            arch_fails = architecture_policy.architecture_regression_fails(coord_src, doc_texts)
            emit(f"ARCH_REGRESSION_N={len(arch_fails)}")
            for item in arch_fails:
                emit(f"FAIL=arch_{item}")
                fail += 1
            emit(f"ARCH_FREEZE_VERSION={ARCH_FREEZE_VERSION}")
        # Doctor checks the live process/interface boundary and the exact
        # Worker parser surface. Worker leases are ordinary task liveness
        # credentials, not Main authority.
        worker_source = worker_entrypoint.read_text(encoding="utf-8", errors="replace") if worker_entrypoint.is_file() else ""
        worker_protocol = root / "tools" / "coordinator" / "worker_protocol.py"
        worker_source += "\n" + (
            worker_protocol.read_text(encoding="utf-8", errors="replace")
            if worker_protocol.is_file() else ""
        )
        worker_commands = set(re.findall(r'\.add_parser\(\s*"([^\"]+)"', worker_source))
        doctor_v5_checks = {
            "worker_parser_control_api_absent": worker_commands == {
                "heartbeat-submit", "handoff-submit", "build-intent-submit"
            } and not re.search(
                r'add_parser\(\s*"(?:transaction|thunder-release|registry-write|'
                r'thaw-apply|state-export|candidate-reaudit)"', worker_source
            ),
            "main_control_plane_without_bearer": AUTHORITY_MODEL_V5 == "MAIN_CONTROL_PLANE",
            "worker_control_plane_refused": not require_main_actor(
                argparse.Namespace(_control_plane="worker", actor="main"),
                "doctor_v5_worker",
            ),
            "active_release_uses_canonical_v5_runner": callable(run_canonical_launch_readiness_v5),
            "canonical_readiness_schema": (
                _read_json_object(resolve_v5_evidence_path(root, CANONICAL_LAUNCH_READINESS_REL)).get("schema_version")
                == CANONICAL_LAUNCH_READINESS_SCHEMA
            ),
        }
        doctor_v5_failures = [key for key, value in doctor_v5_checks.items() if not value]
        emit(f"ARCH_DOCTOR_V5={'PASS' if not doctor_v5_failures else 'FAIL'}")
        for key, value in doctor_v5_checks.items():
            emit(f"ARCH_DOCTOR_V5_{key.upper()}={'PASS' if value else 'FAIL'}")
        if doctor_v5_failures:
            for key in doctor_v5_failures:
                emit("FAIL=doctor_v5_" + key)
            fail += len(doctor_v5_failures)
        emit(f"DOCTOR_FAIL={fail}")
        emit(f"DOCTOR_WARN={warn}")
        if fail:
            emit("DOCTOR=FAIL")
            return 1
        emit("DOCTOR=OK")
        return 0
    finally:
        conn.close()


def archive_autm2_fibres(conn: sqlite3.Connection, root: Path) -> dict[str, Any]:
    """Archive all suppressed Aut-M2 fibres without deleting or reactivating rows."""
    directory = root / "archive" / "aut_m2_fibres_20260828"
    directory.mkdir(parents=True, exist_ok=True)
    rows = list(conn.execute(
        "SELECT * FROM tasks WHERE task_id LIKE 'TASK-AUTM2-XP-%' "
        "OR task_id LIKE 'TASK-AUTM2-YP-%' ORDER BY task_id"
    ))
    out = directory / "AUTM2_FIBRES.jsonl"
    encoded: list[str] = []
    for row in rows:
        raw = jsonl_raw_dict(row)
        raw["_archive_sqlite_state"] = str(row["state"] or "")
        raw["_archive_sqlite_blocker"] = str(row["blocker"] or "")
        encoded.append(json.dumps(raw, ensure_ascii=False, separators=(",", ":")))
    atomic_write_bytes(out, ("\n".join(encoded) + ("\n" if encoded else "")).encode("utf-8"))
    manifest = {
        "schema_version": "AUTM2_FIBRE_ARCHIVE_V1",
        "generated_at": now_iso(),
        "source_filter": "TASK-AUTM2-XP-* OR TASK-AUTM2-YP-*",
        "count": len(rows),
        "records": out.name,
        "records_sha256": file_sha256(out),
        "live_scheduler_excluded": True,
        "database_rows_retained": True,
        "provenance_note": "archive-only history; no task state or mathematical payload was changed",
    }
    manifest_path = directory / "MANIFEST.json"
    atomic_write_json(manifest_path, manifest)
    manifest["manifest_sha256"] = file_sha256(manifest_path)
    return {"path": root_relative_path(root, str(manifest_path)), **manifest}







def _compact_governance_summary(root: Path, name: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Keep current counts hot and publish historical detail once, without authority changes."""
    sources = {
        "THAW_PLAN.json": ("candidate_semantic_reaudit", "cards", "semantic_audit_cards"),
        "STATE_EXPORT.json": ("historical_run_metadata", "entries", "historical_run_entries"),
    }
    if name not in sources:
        raise ValueError("GOVERNANCE_SUMMARY:DOCUMENT")
    if name == "THAW_PLAN.json" and payload.get("schema_version") != "THAW_PLAN_V3":
        raise ValueError("GOVERNANCE_SUMMARY:THAW_SCHEMA")
    summary = dict(payload)
    parent, field, detail_key = sources[name]
    nested = dict(summary[parent])
    detail = {"schema_version": Path(name).stem + "_DETAILS_V1", detail_key: nested.pop(field)}
    summary[parent] = nested
    if name == "THAW_PLAN.json":
        detail["cards"] = summary.pop("cards")
    if name == "STATE_EXPORT.json":
        receipt_key = "r122_main_performance_authority_v1"
        meta = dict(summary["meta"])
        if receipt_key in meta:
            detail["performance_authority_receipt"] = meta[receipt_key]
            meta[receipt_key] = {"details_field": "performance_authority_receipt"}
            summary["meta"] = meta
    raw = (json.dumps(detail, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > 16 << 20:
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_LIMIT")
    stem = Path(name).stem.lower()
    digest = hashlib.sha256(raw).hexdigest()
    relative = "docs/history/governance-objects/" + stem + "-" + digest + ".json"
    reference = {"path": relative, "bytes": len(raw), "sha256": digest}
    summary["details"] = reference
    rendered = (json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(rendered) >= 30000:
        raise ValueError("GOVERNANCE_SUMMARY:SUMMARY_LIMIT")
    path = Path(root).resolve() / relative
    if path.resolve() != path:
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_ALIAS")
    try:
        atomic_write_bytes(path, raw, overwrite=False)
    except FileExistsError:
        pass
    read_governance_detail_bytes(root, reference, stem)
    path.chmod(stat.S_IREAD)
    return summary


def _thaw_plan_cards(root: Path, plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Read only the current V3 plan's exact immutable card object."""
    if (plan.get("schema_version") != "THAW_PLAN_V3" or "cards" in plan
            or "cards" in (plan.get("candidate_semantic_reaudit") or {})):
        raise ValueError("GOVERNANCE_SUMMARY:THAW_SCHEMA")
    raw = read_governance_detail_bytes(root, plan.get("details"), "thaw_plan")
    detail = json.loads(raw)
    if (json.dumps(detail, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8") != raw:
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_NONCANONICAL")
    if (not isinstance(detail, dict)
            or set(detail) != {"schema_version", "cards", "semantic_audit_cards"}
            or detail["schema_version"] != "THAW_PLAN_DETAILS_V1"
            or not isinstance(detail["cards"], list)
            or not all(isinstance(card, dict) for card in detail["cards"])
            or not isinstance(detail["semantic_audit_cards"], dict)):
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_SHAPE")
    return detail["cards"]


def cmd_thaw_plan(args: argparse.Namespace) -> int:
    """Build the frozen candidate plan; this command never changes task state."""
    if not require_main_actor(args, "thaw_plan"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect_read_only(Path(args.db))
    try:
        ledger, ledger_errors = load_literature_ledger(root)
        routes, route_errors = load_proof_route_registry(root)
        archive = archive_autm2_fibres(conn, root)
        entries: list[dict[str, Any]] = []
        groups: dict[str, list[str]] = {}
        prep_classes = {"LEANPREP", "XCHECK", "SYNTH", "SYNTHESIS"}
        derived_routes = {
            "LIT-METACYC-STANDARD-POWER": "PROOF-METACYC-STANDARD-POWER",
            # P0-3: the general congruence floor is Lazard/DDMS, NOT Hall.
            "LIT-R1-GENERAL-FLOOR": "PROOF-LAZARD-PRINCIPAL-CONGRUENCE",
            "LIT-R1-PMINUS1-THRESHOLD": "PROOF-CP-INTEGRAL-REPRESENTATION",
            "LIT-SCHWEIZER-SPLIT-MAP": "PROOF-SCHWEIZER-METACYC-SPLIT",
            "LIT-HALL-REGULAR-POWER": "PROOF-HALL-REGULAR-POWER",
            "LIT-BIDWELL-CURRAN-SPLIT-AUT": "PROOF-BIDWELL-CURRAN-SPLIT-AUT",
            "LIT-ALIAS-SPLIT-AUT-DESC": "PROOF-ALIAS-SPLIT-AUT-MATRIX",
            "LIT-CURRAN-NONSPLIT-AUT": "PROOF-CURRAN-NONSPLIT-AUT",
        }
        frozen_rows = list(conn.execute(
            "SELECT * FROM tasks WHERE state='FROZEN' AND blocker LIKE 'FROZEN_BY_ARCH_REPAIR%' "
            "ORDER BY task_id"
        ))
        candidate_ids: list[str] = []
        for row in frozen_rows:
            raw = jsonl_raw_dict(row)
            task_id = str(row["task_id"] or "")
            theorem_id = _row_text(row, raw, "theorem_id")
            claim_id = _row_text(row, raw, "literature_claim_id")
            lit = ledger.get(claim_id, {}) if claim_id else {}
            status = str(lit.get("literature_status") or "").upper() or "UNMAPPED"
            cls = str(row["task_class"] or "").strip().upper()
            deps_current = _task_dependencies_current(conn, row)
            audit = candidate_semantics(task_id)
            route_ids = list(audit.get("proof_route_ids") or proof_route_ids(row))
            if not route_ids and claim_id in derived_routes:
                route_ids = [derived_routes[claim_id]]
            route_ids = proof_route_correction_bundle(route_ids, routes)
            requires_pr = candidate_requires_proof_route(task_id, proof_route_required(row))
            required_topics = list(audit.get("required_topics") or [])
            ids_known = bool(route_ids) and not route_errors and all(r in routes for r in route_ids)
            if requires_pr and ids_known:
                probe_rec = dict(jsonl_raw_dict(row))
                probe_rec.update({
                    "task_id": task_id,
                    "lane": str(row["lane"] or ""),
                    "task_class": str(row["task_class"] or ""),
                    "requires_proof_route": 1,
                    "literature_route_ids": route_ids,
                    "required_topics": required_topics,
                })
                semantic_pf = proof_route_semantic_preflight(probe_rec, root)
            else:
                semantic_pf = None
            semantic_reason = "" if semantic_pf is None else f"{semantic_pf.code}:{semantic_pf.reason}"
            route_resolved = (not requires_pr) or (ids_known and semantic_pf is None)
            merge_target = THAW_MERGE_TARGETS.get(task_id)
            build_evidence = int(conn.execute(
                "SELECT COUNT(*) AS n FROM builds WHERE task_id=?", (task_id,)
            ).fetchone()["n"] or 0)
            if is_autm2_fibre_task_id(task_id):
                decision, reason = "SUPERSEDED", "AUTM2_FIBRE_ARCHIVED_AND_SCHEDULER_EXCLUDED"
            elif merge_target:
                decision, reason = "MERGE_INTO:" + merge_target, "SYNTHESIS_ENVELOPE_COMPRESSED"
            elif audit and requires_pr and not route_resolved:
                # Only candidates carrying an explicit semantic audit may be
                # demoted this way.  Non-candidate frozen cards keep their
                # PARKED/REBASE decisions; inferring BLOCKED from the default
                # route rule would silently reclassify half the plan.
                decision = "BLOCKED"
                reason = str(audit.get("block_reason") or "PROOF_ROUTE_SEMANTIC_UNRESOLVED")
                if semantic_reason:
                    reason = reason + "|" + semantic_reason
            elif (cls in prep_classes or (str(row["lane"] or "").lower() == "discovery" and status in {"COROLLARY_OF_KNOWN", "FRAMEWORK_KNOWN"} and route_resolved)) and deps_current:
                decision, reason = "READY_CANDIDATE", "PREP_OR_CROSSCHECK_CARD_AFTER_REBASE"
                candidate_ids.append(task_id)
            elif status == "UNKNOWN":
                decision, reason = "PARKED", "UNKNOWN_LITERATURE_RESIDUAL_SEARCH_FORBIDDEN_IN_CLOSEOUT"
            elif proof_route_required(row) and not route_resolved:
                decision, reason = "BLOCKED", "PROOF_ROUTE_UNRESOLVED"
            elif status in {"EXACT_KNOWN", "COROLLARY_OF_KNOWN", "FRAMEWORK_KNOWN"}:
                decision, reason = "PARKED", "REBASE_TO_PROOF_EXTRACTION_OR_PARAMETER_TRANSLATION"
            else:
                decision, reason = "PARKED", "REBASE_REQUIRED_AFTER_ARCHITECTURE_REPAIR"
            group = theorem_id or claim_id or cls or "UNCLASSIFIED"
            groups.setdefault(group, []).append(task_id)
            entries.append({
                "task_id": task_id,
                "theorem_id": theorem_id,
                "literature_claim_id": claim_id,
                "literature_status": status,
                "task_class": str(row["task_class"] or ""),
                "lane": str(row["lane"] or ""),
                "depends_on": parse_path_list(row["depends_on"]),
                "build_depends_on": parse_path_list(row["build_depends_on"]),
                "write_set": parse_path_list(row["write_set"]),
                "proof_route_ids": route_ids,
                "proof_route_resolved": route_resolved,
                "proof_route_semantic_reason": semantic_reason,
                "requires_proof_route": requires_pr,
                "mathematical_bearing": bool(audit.get("mathematical_bearing", False)),
                "semantic_task_type": str(audit.get("semantic_task_type") or ""),
                "route_kind": str(audit.get("route_kind") or ""),
                "required_topics": required_topics,
                "proof_route_exemption_reason": str(audit.get("proof_route_exemption_reason") or ""),
                "semantic_audit_present": bool(audit),
                "still_required": decision in {"READY_CANDIDATE", "PARKED", "BLOCKED"},
                "already_paid": False,
                "literature_redirected": status in {"EXACT_KNOWN", "COROLLARY_OF_KNOWN", "FRAMEWORK_KNOWN"},
                "duplicate_or_superseded": decision == "SUPERSEDED" or decision.startswith("MERGE_INTO:"),
                "compressible": True,
                "dependencies_current": deps_current,
                "decision": decision,
                "recommended_state": decision if decision in {"READY_CANDIDATE", "PARKED", "BLOCKED", "SUPERSEDED", "CANCELLED"} else "PARKED",
                "reason": reason,
                "source_evidence": ["sqlite:tasks", "docs/dispatch/tasks.jsonl", "docs/LITERATURE_LEDGER.jsonl"],
                "decision_evidence": {
                    "paid_by_theorem": False,
                    "literature_route_ids": route_ids,
                    "literature_route_resolved": route_resolved,
                    "duplicate_or_merge_target": merge_target or "",
                    "dependencies_current": deps_current,
                    "old_blocker": str(row["blocker"] or ""),
                    "obsolete_fibre": is_autm2_fibre_task_id(task_id),
                    "build_evidence_rows": build_evidence,
                    "proof_gate": "PASS" if (not proof_route_required(row) or route_resolved) else "PROOF_ROUTE_UNRESOLVED",
                },
            })
        counts: dict[str, int] = {}
        for item in entries:
            d = str(item["decision"])
            key = d.split(":", 1)[0]
            counts[key] = counts.get(key, 0) + 1
        candidate_summary = build_candidate_summary(entries, candidate_ids)
        final_counts = candidate_summary["final_candidate_counts"]
        plan = {
            "schema_version": "THAW_PLAN_V3",
            "generated_at": now_iso(),
            "source_state": "FROZEN_BY_ARCH_REPAIR",
            "apply_allowed": False,
            "architecture_mode": "ACTIVE",
            "ledger_errors": ledger_errors,
            "proof_route_errors": route_errors,
            "frozen_card_count": len(entries),
            "frozen_card_set_sha256": set_sha256(item["task_id"] for item in entries),
            "target_ready_reservoir": "20..30",
            "candidate_frontier": {
                "task_ids": candidate_ids,
                "candidate_count": len(candidate_ids),
                "selective_only": True,
                "compressed": True,
                "target_range": "20..30",
                "mathematical_bearing_true": final_counts["mathematical_bearing_true"],
                "requires_proof_route_true": final_counts["requires_proof_route_true"],
                "semantic_audit_coverage_n": final_counts["semantic_audit_present"],
                "route_status": final_counts["route_status"],
                "task_class": final_counts["task_class"],
                "route_unresolved_blocked": sorted(
                    item["task_id"] for item in entries
                    if item.get("semantic_audit_present")
                    and item.get("task_id") in set(candidate_ids)
                    and item.get("decision") == "BLOCKED"
                    and not item.get("proof_route_resolved")
                ),
            },
            "candidate_summary": candidate_summary,
            "candidate_frontier_compressed": True,
            "candidate_semantic_reaudit": {
                "schema_version": "CANDIDATE_SEMANTIC_REAUDIT_V1",
                "generated_at": now_iso(),
                "classified_by": "main, from each task target's content",
                "audited_task_count": len(CANDIDATE_SEMANTIC_AUDIT),
                "non_math_task_types": sorted(NON_MATH_TASK_TYPES),
                "exempt_math_task_types": sorted(EXEMPT_MATH_TASK_TYPES),
                "exemptions_valid": all(
                    proof_route_exemption_valid(audit) for audit in CANDIDATE_SEMANTIC_AUDIT.values()
                ),
                "cards": {
                    task_id: dict(audit) for task_id, audit in sorted(CANDIDATE_SEMANTIC_AUDIT.items())
                },
            },
            "rebase_completed": len(entries) == 74 and all(str(item.get("decision")) for item in entries),
            "decision_counts": counts,
            "recommended_compressed_group_count": len(groups),
            "groups": groups,
            "cards": entries,
            "suppressed_fibres": archive,
            "no_task_state_changes": True,
            "note": "Plan only. No FROZEN row is changed; release requires a separate future explicit authorization.",
        }
        path = architecture_dir(root) / "THAW_PLAN.json"
        atomic_write_json(path, _compact_governance_summary(root, "THAW_PLAN.json", plan))
        reconcile_shared_projection(root, [root_relative_path(root, str(path))])
        emit(f"THAW_PLAN={path}")
        emit(f"THAW_PLAN_FROZEN_CARDS={len(entries)}")
        emit(f"THAW_PLAN_GROUPS={len(groups)}")
        emit(f"THAW_PLAN_CANDIDATES={len(candidate_ids)}")
        emit(f"THAW_PLAN_AUTM2_ARCHIVE={archive['path']}")
        emit("THAW_APPLY_ALLOWED=FALSE")
        return 0
    finally:
        conn.close()

def cmd_candidate_reaudit(args: argparse.Namespace) -> int:
    """Emit and validate the per-candidate mathematical-semantics reaudit.

    This is a Main authority record, not a scheduler mutation: it re-derives
    ``mathematical_bearing`` and ``requires_proof_route`` for the candidate
    frontier from the content of each task target.  The old rule inferred
    "no proof route" from task_class alone, which is not credible.
    """
    if not require_main_actor(args, "candidate_reaudit"):
        return CLAIM_FAIL
    root = Path(args.root)
    registry, route_errors = load_proof_route_registry(root)
    rows: list[dict[str, Any]] = []
    problems: list[str] = []
    unresolved: list[str] = []
    for task_id, audit in sorted(CANDIDATE_SEMANTIC_AUDIT.items()):
        task_type = str(audit.get("semantic_task_type") or "").strip().upper()
        if not task_type:
            problems.append(f"MISSING_SEMANTIC_TASK_TYPE:{task_id}")
        if not proof_route_exemption_valid(audit):
            problems.append(f"BAD_PROOF_ROUTE_EXEMPTION:{task_id}")
        route_ids = proof_route_correction_bundle(
            list(audit.get("proof_route_ids") or []), registry
        )
        if bool(audit.get("requires_proof_route")):
            if not route_ids:
                if str(audit.get("route_kind") or "").upper() in UNRESOLVED_ROUTE_KINDS:
                    unresolved.append(task_id)
                else:
                    problems.append(f"UNRESOLVED_PROOF_ROUTE:{task_id}")
            else:
                missing = [r for r in route_ids if r not in registry]
                if missing:
                    problems.append(f"UNKNOWN_ROUTE:{task_id}:{','.join(missing)}")
                else:
                    probe = {
                        "task_id": task_id, "lane": "semantic", "task_class": "PROOF",
                        "requires_proof_route": 1,
                        "literature_route_ids": route_ids,
                        "required_topics": list(audit.get("required_topics") or []),
                    }
                    pf = proof_route_semantic_preflight(probe, root)
                    if pf is not None:
                        problems.append(f"SEMANTIC_MISMATCH:{task_id}:{pf.reason}")
        rows.append({
            "task_id": task_id,
            "mathematical_bearing": bool(audit.get("mathematical_bearing", False)),
            "requires_proof_route": bool(audit.get("requires_proof_route", False)),
            "semantic_task_type": task_type,
            "route_kind": str(audit.get("route_kind") or ""),
            "proof_route_ids": route_ids,
            "required_topics": list(audit.get("required_topics") or []),
            "rationale": str(audit.get("rationale") or ""),
        })
    # Three distinct populations must never share a name in this receipt: all
    # frozen cards (``all_frozen_counts``), the semantic-audit pool
    # (``semantic_audit_pool_count``), and the thaw frontier
    # (``candidate_frontier_count`` plus ``final_candidate_ids``).  The frontier
    # is authoritative only as the explicit id list read from THAW_PLAN.json;
    # never infer it from the audit-pool size.
    plan = _read_json_object(architecture_dir(root) / "THAW_PLAN.json")
    plan_cards = _thaw_plan_cards(root, plan)
    frontier = plan.get("candidate_frontier") if isinstance(plan.get("candidate_frontier"), dict) else {}
    candidate_ids = [
        str(item).strip() for item in (frontier.get("task_ids") or [])
        if str(item).strip()
    ]
    candidate_summary = build_candidate_summary(
        [item for item in plan_cards if isinstance(item, dict)], candidate_ids
    )
    summary_invariants = dict(candidate_summary.get("invariants") or {})
    summary_invariants["final_candidate_summary_count_matches_ids"] = (
        int(candidate_summary.get("final_candidate_count", -1)) == len(candidate_ids)
        and int((candidate_summary.get("final_candidate_counts") or {}).get("count", -1))
        == len(candidate_ids)
    )
    audited_ids = {str(r["task_id"]) for r in rows}
    summary_invariants["semantic_audit_pool_covers_frontier"] = set(candidate_ids) <= audited_ids
    report = {
        "schema_version": "CANDIDATE_SEMANTIC_REAUDIT_V1",
        "generated_at": now_iso(),
        "semantic_audit_pool": {
            "count": len(rows),
            "mathematical_bearing_true": sum(1 for r in rows if r["mathematical_bearing"]),
            "requires_proof_route_true": sum(1 for r in rows if r["requires_proof_route"]),
        },
        "candidate_frontier": {
            "count": len(candidate_ids),
            "mathematical_bearing_true": int(
                (candidate_summary.get("final_candidate_counts") or {}).get(
                    "mathematical_bearing_true", -1
                )
            ),
            "requires_proof_route_true": int(
                (candidate_summary.get("final_candidate_counts") or {}).get(
                    "requires_proof_route_true", -1
                )
            ),
        },
        "route_registry_errors": route_errors,
        "problems": problems,
        "route_unresolved_pending_scoped_search": unresolved,
        "cards": rows,
        "all_frozen_counts": candidate_summary.get("all_frozen_counts", {}),
        "semantic_audit_counts": candidate_summary.get("semantic_audit_counts", {}),
        "final_candidate_counts": candidate_summary.get("final_candidate_counts", {}),
        "final_candidate_count": candidate_summary.get("final_candidate_count", 0),
        "final_candidate_ids": candidate_ids,
        "candidate_summary_invariants": summary_invariants,
        "note": (
            "Literature entries are proof-planning evidence only; every load-bearing "
            "conclusion must still be rebuilt in the Lean kernel."
        ),
    }
    path = architecture_dir(root) / "CANDIDATE_FRONTIER_REAUDIT.json"
    atomic_write_json(path, report)
    reconcile_shared_projection(root, [root_relative_path(root, str(path))])
    emit(f"CANDIDATE_REAUDIT={path}")
    emit(f"CANDIDATE_REAUDIT_POOL={report['semantic_audit_pool']['count']}")
    emit(f"CANDIDATE_REAUDIT_FRONTIER={report['candidate_frontier']['count']}")
    emit(f"CANDIDATE_REAUDIT_MATH={report['candidate_frontier']['mathematical_bearing_true']}")
    emit(f"CANDIDATE_REAUDIT_REQUIRES_ROUTE={report['candidate_frontier']['requires_proof_route_true']}")
    emit(f"CANDIDATE_REAUDIT_PROBLEMS={len(problems)}")
    for item in problems[:40]:
        emit("CANDIDATE_REAUDIT_PROBLEM=" + item)
    emit(f"CANDIDATE_REAUDIT_UNRESOLVED={len(unresolved)}")
    for item in unresolved[:40]:
        emit("CANDIDATE_REAUDIT_UNRESOLVED_TASK=" + item)
    return 0 if not problems and not route_errors else 1

def cmd_thaw_apply(args: argparse.Namespace) -> int:
    """Refuse thaw during repair; this command is intentionally not implicit."""
    if not require_main_actor(args, "thaw_apply"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect_read_only(Path(args.db))
    try:
        active = architecture_config_enabled(root) or meta_get(conn, ARCHITECTURE_MODE_META, "0") == "1"
        if active:
            emit("THAW_APPLY_REFUSED=ARCHITECTURE_REPAIR_ACTIVE")
            emit("THAW_APPLY_ALLOWED=FALSE")
            return 1
        if not bool(getattr(args, "confirm", False)):
            emit("THAW_APPLY_REFUSED=EXPLICIT_CONFIRM_REQUIRED")
            return 1
        emit("THAW_APPLY_REFUSED=NO_RELEASE_IMPLEMENTED")
        emit("NOTE=generate a reviewed plan first; no automatic math release is permitted")
        return 1
    finally:
        conn.close()


def cmd_state_export(args: argparse.Namespace) -> int:
    """Export a reproducible state fingerprint without copying the raw DB."""
    if not require_main_actor(args, "state_export"):
        return CLAIM_FAIL
    root = Path(args.root)
    db = Path(args.db)
    conn = connect_read_only(db)
    try:
        table_names = [str(row["name"]) for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        )]
        table_counts: dict[str, int] = {}
        for name in table_names:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                table_counts[name] = int(conn.execute(f"SELECT COUNT(*) AS n FROM \"{name}\"").fetchone()["n"] or 0)
        state = {
            "schema_version": meta_get(conn, "schema_version", ""),
            "exported_at": now_iso(),
            "root": str(root),
            "database": {
                "path": root_relative_path(root, str(db)),
                "sha256": file_sha256(db) if db.is_file() else "",
                "tables": table_counts,
                "integrity_check": str(conn.execute("PRAGMA integrity_check").fetchone()[0]),
                "foreign_key_check": [list(row) for row in conn.execute("PRAGMA foreign_key_check")],
            },
            "events": {
                "max_event_id": int(conn.execute("SELECT COALESCE(MAX(event_id),0) AS n FROM events").fetchone()["n"] or 0),
                "max_ts": str(conn.execute("SELECT COALESCE(MAX(ts),'') AS ts FROM events").fetchone()["ts"] or ""),
                "last_machine_event": meta_get(conn, "last_machine_event", ""),
                "projection_dirty": meta_get(conn, "projection_dirty", "0"),
            },
            "meta": {
                str(row["key"]): str(row["value"])
                for row in conn.execute("SELECT key, value FROM meta ORDER BY key")
                if not HISTORICAL_RUN_META_RE.match(str(row["key"]))
            },
            # Historical per-run bookkeeping (run:*:agent and friends).  It is
            # retained for provenance but is NON-NORMATIVE and must never be
            # read as live launch-relevant topology metadata: nested topology
            # was removed permanently by the flat-topology repair.
            "historical_run_metadata": {
                "schema_version": "HISTORICAL_RUN_METADATA_V1",
                "normative": False,
                "note": (
                    "Archive-grade per-run records. Historical 'leaf / nested' readings "
                    "here describe the retired pre-flat topology and are HISTORY only."
                ),
                "count": sum(
                    1 for row in conn.execute("SELECT key FROM meta")
                    if HISTORICAL_RUN_META_RE.match(str(row["key"]))
                ),
                "entries": {
                    str(row["key"]): str(row["value"])
                    for row in conn.execute("SELECT key, value FROM meta ORDER BY key")
                    if HISTORICAL_RUN_META_RE.match(str(row["key"]))
                },
            },
            "tasks": {str(row["state"]): int(row["n"] or 0) for row in conn.execute("SELECT state, COUNT(*) AS n FROM tasks GROUP BY state")},
            "slots": {
                "held": slots_held_count(conn),
                "by_role_state": [dict(row) for row in conn.execute(
                    "SELECT role, state, COUNT(*) AS n FROM agent_slots GROUP BY role, state ORDER BY role, state"
                )],
            },
            "builds": {str(row["state"]): int(row["n"] or 0) for row in conn.execute("SELECT state, COUNT(*) AS n FROM builds GROUP BY state")},
            "leases": [dict(row) for row in conn.execute("SELECT path, task_id, exclusive FROM leases ORDER BY path")],
            "literature": {
                "ledger_rows": len(load_literature_ledger(root)[0]),
                "ledger_errors": load_literature_ledger(root)[1],
                "stop_rows": len(load_literature_stop_registry(root)[0]),
                "stop_errors": load_literature_stop_registry(root)[1],
                "proof_route_rows": len(load_proof_route_registry(root)[0]),
                "proof_route_errors": load_proof_route_registry(root)[1],
            },
            "root_hygiene": {
                "unknown_paths": [p.name for p in root_unknown_paths(root)],
                "unknown_count": len(root_unknown_paths(root)),
            },
            "architecture": {
                "ready": architecture_ready_count(conn),
                "math_ready": sum(1 for row in conn.execute("SELECT * FROM tasks WHERE state='READY'") if not is_architecture_task(row)),
                "nested_held": int(conn.execute(
                    "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' AND (LOWER(role)='nested' OR parent_slot_id<>'')"
                ).fetchone()["n"] or 0),
                "thaw_plan": (architecture_dir(root) / "THAW_PLAN.json").is_file(),
                "thaw_applied": (architecture_dir(root) / "THAW_APPLIED.json").is_file(),
                "transaction_recovery_status": meta_get(conn, "transaction_recovery_status", ""),
            },
        }
        path = architecture_dir(root) / "STATE_EXPORT.json"
        atomic_write_json(path, _compact_governance_summary(root, "STATE_EXPORT.json", state))
        digest = file_sha256(path)
        atomic_write_bytes(path.with_suffix(path.suffix + ".sha256"), (digest + "  " + path.name + "\n").encode("ascii"))
        reconcile_shared_projection(root, [
            root_relative_path(root, str(path)),
            root_relative_path(root, str(path.with_suffix(path.suffix + ".sha256"))),
        ])
        emit(f"STATE_EXPORT={path}")
        emit(f"STATE_EXPORT_SHA256={digest}")
        emit(f"STATE_EXPORT_TABLES={len(table_counts)}")
        return 0
    finally:
        conn.close()

def cmd_policy_check(args: argparse.Namespace) -> int:
    """Check canonical policy and permanent flat-topology invariants."""
    if not require_main_actor(args, "policy_check"):
        return CLAIM_FAIL
    root = Path(args.root)
    failures: list[str] = []
    try:
        policy = load_policy(root)
    except PolicyError as exc:
        emit("POLICY_CONSISTENCY=FAIL")
        emit("POLICY_ERROR=" + str(exc))
        return 1
    legacy = {
        "MAX_ACTIVE_SUBAGENTS", "MAX_ACTIVE_SUBAGENTS_EXCLUSIVE",
        "MAX_LIVE_NESTED_CHILDREN_PER_LEAF", "WORKER_MAY_TASK_SPAWN",
        "TARGET_ACTIVE_SUBAGENTS", "TELEMETRY_TARGET_ACTIVE",
    }
    for key in sorted(legacy & set(policy)):
        failures.append(f"LEGACY_ACTIVE_KEY:{key}")
    if policy_int(policy, "MAX_AGENT_DEPTH", 0) != 1:
        failures.append("MAX_AGENT_DEPTH_NOT_ONE")
    if policy_int(policy, "MAX_ACTIVE_WORKERS", 0) <= 0:
        failures.append("MAX_ACTIVE_WORKERS_MISSING")
    for key in ("CHILD_MAY_SPAWN", "WORKER_MAY_DISPATCH", "WORKER_MAY_CREATE_AGENT", "WORKER_MAY_MANAGE_WORKER"):
        if policy_flag(policy, key, True):
            failures.append(key + "_TRUE")
    stop_rows, stop_errors = load_literature_stop_registry(root)
    if stop_errors and stop_errors != ["MISSING_STOP_REGISTRY"]:
        failures.extend("STOP_REGISTRY:" + item for item in stop_errors)
    ledger_rows, ledger_errors = load_literature_ledger(root)
    if ledger_errors:
        failures.extend("LITERATURE_LEDGER:" + item for item in ledger_errors)
    proof_rows, proof_errors = load_proof_route_registry(root)
    if proof_errors:
        failures.extend("PROOF_ROUTE_REGISTRY:" + item for item in proof_errors)
    emit(f"POLICY_CONSISTENCY={'FAIL' if failures else 'PASS'}")
    emit(f"POLICY_KEYS={len(policy)}")
    emit(f"LITERATURE_LEDGER_ROWS={len(ledger_rows)}")
    emit(f"LITERATURE_STOP_ROWS={len(stop_rows)}")
    emit(f"PROOF_ROUTE_ROWS={len(proof_rows)}")
    for item in failures:
        emit("POLICY_FAIL=" + item)
    return 1 if failures else 0
