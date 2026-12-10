#!/usr/bin/env python3
"""State export, shared projection integrity manifest, snapshot orchestration and evidence layer.

OWNED: projection stamping, debounce, finalize and refresh, auto/architecture/state
       snapshot commands, shared projection manifest build, reconcile and verify,
       human_check staleness and refresh, compact evidence writing, evidence and
       launch manifests, test summary digest, document mirror refresh.
FORBIDDEN: readiness verdict computation, release snapshot/ticket/FSM transitions,
           build execution, task lifecycle rules, Main CLI wiring and argument parsing.
"""

from __future__ import annotations

import architecture_policy
from readiness import resolve_v5_evidence_path
from build_resource_native import hidden_process_options

from projection_journal import (
    shared_projection_paths,
    shared_projection_manifest_path,
    build_shared_projection_manifest,
    ProjectionJournalError,
    capture_shared_projection,
    commit_shared_projection,
    projection_write_observer,
    reconcile_shared_projection,
    write_shared_projection_manifest,
    verify_shared_projection_manifest,
)

from core import (
    ARCHITECTURE_SPAWN_ATTEMPTS_META,
    AUTHORITY_MODEL_V5,
    Any,
    CLAIM_FAIL,
    HUMAN_CHECK_INPUTS,
    Optional,
    PROCESS_ISOLATION_ASSUMPTION,
    Path,
    _read_json_object,
    age_seconds,
    architecture_dir,
    argparse,
    atomic_write_json,
    atomic_write_bytes,
    canonical_repo_identity_v1,
    emit,
    emit_err,
    file_sha256,
    hashlib,
    json,
    now_iso,
    set_sha256,
    os,
    parse_iso,
    re,
    read_json_object,
    require_main_actor,
    root_relative_path,
    root_scratch_paths,
    root_unknown_paths,
    sqlite3,
    subprocess,
    sys,
    time,
    transaction_dir,
    write_text_file,
)

from literature import load_literature_ledger
from policy import (
    architecture_mode_enabled,
    execution_matrix,
    math_policy_sha256,
    policy_sha256,
    is_architecture_task,
    effective_lake_capacity,
    effective_worker_cap,
    lake_max_from_policy,
    load_policy,
    policy_flag,
    policy_int,
    repo_worker_cap_from_policy,
    runtime_worker_cap,
)
import snapshot as snap
from transactions import handoff_binding_probe
from leases import slots_held_count, harness_snapshot

from store import (
    auto_snapshot_enabled,
    begin_immediate,
    connect,
    meta_get,
    meta_set,
    pid_alive,
    projection_debounce_s,
    projection_stale_s,
    rollback,
    tokens_used,
)
from task_state import architecture_ready_count


EVIDENCE_REL = Path("docs") / "architecture" / "V5_DECOUPLING_EVIDENCE"
EVIDENCE_MANIFEST_NAME = "EVIDENCE_MANIFEST.json"
DETACHED_HASH_NAME = "manifest.sha256"
CANONICAL_WORKER_SURFACE_REL = Path("docs") / "architecture" / "WORKER_API_SURFACE.json"


def stamp_projection_headers(root: Path, db: Path) -> None:
    conn = connect(db, root)
    try:
        fields = snap.projection_fields_from_conn(
            conn,
            freshly_written=False,
            stale_threshold=projection_stale_s(),
        )
    finally:
        conn.close()
    observe = projection_write_observer(root, "STAMP_PROJECTION_HEADERS")
    for path, begin, end in ((root / "docs/STATUS.md", snap.STATUS_BEGIN, snap.STATUS_END),
                             (root / "docs/DISPATCH_BOARD.md", snap.BOARD_BEGIN, snap.BOARD_END)):
        observe(path, "before")
        if snap.stamp_projection_meta(path, begin, end, fields):
            observe(path, "after")

def run_auto_snapshot(root: Path, db: Path, jsonl: Path) -> int:
    def quiet(msg: str) -> None:
        if (os.environ.get("COORD_PROJECTION_VERBOSE") or "").strip():
            emit(msg)

    rc = snap.run_snapshot(
        root=root,
        db=db,
        jsonl_path=jsonl,
        emit=quiet,
        write_observer=projection_write_observer(root, "AUTO_SNAPSHOT"),
    )
    emit("PROJECTION_REFRESH=auto")
    return int(rc or 0)

def spawn_projection_waiter(root: Path, db: Path, jsonl: Path) -> None:
    delay = projection_debounce_s()
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        raw_pid = meta_get(conn, "projection_waiter_pid", "0") or "0"
        try:
            pid = int(raw_pid)
        except ValueError:
            pid = 0
        if pid_alive(pid):
            conn.execute("COMMIT")
            return
        cmd = [
            sys.executable,
            str(Path(__file__).with_name("coord.py").resolve()),
            "--db",
            str(db),
            "--root",
            str(root),
            "--jsonl",
            str(jsonl),
            "projection-refresh",
            "--delay",
            str(delay),
        ]
        kwargs: dict[str, Any] = {
            "cwd": str(root),
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "stdin": subprocess.DEVNULL,
            "shell": False,
        }
        if os.name == "nt":
            kwargs.update(hidden_process_options(new_group=True))
            # Do not leak the parent MCP/subprocess pipes into the delayed
            # projector. Inherited handles keep communicate() waiting for the
            # debounce child after the Main command has already committed.
            kwargs["close_fds"] = True
        else:
            kwargs["start_new_session"] = True
        env = os.environ.copy()
        env.pop("COORD_AUTO_SNAPSHOT", None)
        proc = subprocess.Popen(cmd, env=env, **kwargs)
        meta_set(conn, "projection_waiter_pid", str(proc.pid or 0))
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def finalize_projection(root: Path, db: Path, jsonl: Path) -> None:
    """Debounced auto-snapshot. Immediate on Writer promotion / key build / batch DONE."""
    if not auto_snapshot_enabled(root, db):
        return
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        dirty = meta_get(conn, "projection_dirty", "0") == "1"
        immediate = meta_get(conn, "projection_force_immediate", "0") == "1"
        dirty_since = meta_get(conn, "projection_dirty_since", "")
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()
    if not dirty:
        return
    debounce = projection_debounce_s()
    due = immediate or debounce <= 0
    if not due and dirty_since:
        due = age_seconds(dirty_since) >= debounce
    if due:
        run_auto_snapshot(root, db, jsonl)
        return
    try:
        stamp_projection_headers(root, db)
    except Exception as exc:
        emit_err(f"PROJECTION_STAMP_WARN={exc}")
    spawn_projection_waiter(root, db, jsonl)

def cmd_projection_refresh(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "projection_refresh"):
        return CLAIM_FAIL
    delay = float(getattr(args, "delay", 0) or 0)
    if delay > 0:
        time.sleep(delay)
    root = Path(args.root)
    db = Path(args.db)
    jsonl = Path(args.jsonl)
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        dirty = meta_get(conn, "projection_dirty", "0") == "1"
        immediate = meta_get(conn, "projection_force_immediate", "0") == "1"
        dirty_since = meta_get(conn, "projection_dirty_since", "")
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()
    if not dirty:
        emit("PROJECTION_REFRESH=skip")
        return 0
    debounce = projection_debounce_s()
    due = immediate or debounce <= 0
    if not due and dirty_since:
        due = age_seconds(dirty_since) >= (debounce - 1.0)
    if not due:
        emit("PROJECTION_REFRESH=not_due")
        return 0
    return run_auto_snapshot(root, db, jsonl)



def cmd_shared_integrity(args: argparse.Namespace) -> int:
    """Write or audit the shared-projection integrity manifest."""
    root = Path(args.root)
    action = str(getattr(args, "integrity_action", "audit") or "audit").lower()
    if action == "write":
        if not require_main_actor(args, "shared_integrity"):
            return CLAIM_FAIL
        manifest = write_shared_projection_manifest(root)
        emit(f"SHARED_INTEGRITY_MANIFEST={shared_projection_manifest_path(root)}")
        emit(f"SHARED_INTEGRITY_FILES={manifest['file_count']}")
        emit("SHARED_INTEGRITY=BASELINE_WRITTEN")
        return 0
    ok, drift = verify_shared_projection_manifest(root)
    emit(f"SHARED_INTEGRITY={'PASS' if ok else 'DRIFT'}")
    emit(f"SHARED_INTEGRITY_DRIFT_N={len(drift)}")
    for item in drift[:50]:
        emit("SHARED_INTEGRITY_DRIFT=" + item)
    if not ok:
        emit("ACTION=main must reconcile or roll back the shared projections")
    return 0 if ok else 1

def architecture_snapshot_data(
    conn: sqlite3.Connection, root: Path
) -> dict[str, Any]:
    pol = load_policy(root)
    states = {
        str(row["state"]): int(row["n"] or 0)
        for row in conn.execute("SELECT state, COUNT(*) AS n FROM tasks GROUP BY state")
    }
    ready_math = sum(
        1
        for row in conn.execute("SELECT * FROM tasks WHERE state='READY'")
        if not is_architecture_task(row)
    )
    nested = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' "
            "AND (LOWER(role)='nested' OR parent_slot_id<>'')"
        ).fetchone()["n"]
        or 0
    )
    held = slots_held_count(conn)
    freshness, h_n = harness_snapshot(conn, root)
    active = int(h_n if h_n is not None else held)
    effective = effective_worker_cap(root, conn)
    tx_states: dict[str, int] = {}
    tx_dir = transaction_dir(root)
    if tx_dir.is_dir():
        for path in tx_dir.glob("TX-*.json"):
            try:
                state = str(json.loads(path.read_text(encoding="utf-8")).get("state") or "UNKNOWN")
            except (OSError, json.JSONDecodeError):
                state = "INVALID"
            tx_states[state] = tx_states.get(state, 0) + 1
    lit_rows, lit_errors = load_literature_ledger(root)
    latest_event_row = conn.execute("SELECT ts FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
    latest_event = str(latest_event_row["ts"] or "") if latest_event_row else ""
    recorded_event = meta_get(conn, "last_machine_event", "")
    projection_dirty = meta_get(conn, "projection_dirty", "0") == "1"
    event_cursor_drift = bool(
        latest_event
        and (
            not recorded_event
            or not parse_iso(recorded_event)
            or (parse_iso(latest_event) and parse_iso(latest_event) > parse_iso(recorded_event))
        )
    )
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
    arch_active = architecture_mode_enabled(conn, root)
    health = "PASS"
    if arch_active and (
        ready_math
        or nested
        or runtime_worker_cap(conn) is None
        or root_unknown_paths(root)
        or projection_dirty
        or event_cursor_drift
        or any(policy_flag(pol, key, True) for key in required_false)
    ):
        health = "FAIL"
    return {
        "timestamp": now_iso(),
        "campaign_mode": pol.get("CAMPAIGN_MODE", "NORMAL"),
        "architecture_mode": "ACTIVE" if arch_active else "INACTIVE",
        "flags": {key: policy_flag(pol, key, True) for key in required_false},
        "capacity": {
            "repo_worker_cap": repo_worker_cap_from_policy(pol),
            "runtime_worker_cap": runtime_worker_cap(conn),
            "effective_worker_cap": effective,
            "target_worker_count": min(40, effective),
            "active_workers": active,
            "free_worker_slots": max(0, effective - active),
            "harness_freshness": freshness,
        },
        "queue": {
            "states": states,
            "math_ready": ready_math,
            "math_ready_frozen": int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN' "
                    "AND blocker LIKE 'FROZEN_BY_ARCH_REPAIR%'").fetchone()["n"]
                or 0
            ),
            "architecture_ready": architecture_ready_count(conn),
        },
        "lake": {
            "max": lake_max_from_policy(pol),
            "effective": effective_lake_capacity(root, conn),
            "used": tokens_used(conn),
        },
        "topology": {
            "max_agent_depth": policy_int(pol, "MAX_AGENT_DEPTH", 1),
            "nested_agents": nested,
            "spawn_attempts": int(meta_get(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META, "0") or 0),
            "scheduler_writer": "main_only",
            "worker_may_dispatch": False,
            "worker_may_create_agent": False,
            "worker_may_manage_worker": False,
        },
        "root_hygiene": {
            "unknown_count": len(root_unknown_paths(root)),
            "unknown_paths": [p.name for p in root_unknown_paths(root)],
            "scratch_count": len(root_scratch_paths(root)),
            "scratch_files": [p.name for p in root_scratch_paths(root)],
        },
        "handoffs": {
            "directory": "work/handoffs",
            "json_count": len(list((root / "work" / "handoffs").glob("*.json")))
            if (root / "work" / "handoffs").is_dir()
            else 0,
        },
        "transactions": tx_states,
        "literature": {
            "ledger_rows": len(lit_rows),
            "ledger_errors": len(lit_errors),
            "new_frontier_advance": False,
        },
        "projection": {
            "canonical": ".coord/state.sqlite",
            "last_snapshot": meta_get(conn, "last_snapshot", ""),
            "last_architecture_snapshot": meta_get(conn, "last_architecture_snapshot", ""),
            "last_machine_event": recorded_event,
            "latest_event": latest_event,
            "event_cursor_drift": event_cursor_drift,
            "dirty": projection_dirty,
        },
        "arch_health": health,
    }

def cmd_architecture_snapshot(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "architecture_snapshot"):
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        data = architecture_snapshot_data(conn, root)
        data["projection"]["last_architecture_snapshot"] = data["timestamp"]
        path = root / "docs" / "architecture" / "ARCHITECTURE_SNAPSHOT.json"
        before = capture_shared_projection(root, [str(path)], operation="ARCHITECTURE_SNAPSHOT")
        atomic_write_json(path, data)
        begin_immediate(conn)
        meta_set(conn, "last_architecture_snapshot", data["timestamp"])
        conn.execute("COMMIT")
        commit_shared_projection(root, before, [str(path)])
        emit(f"ARCHITECTURE_SNAPSHOT={path}")
        emit(f"ARCH_HEALTH={data['arch_health']}")
        emit(f"MATH_READY={data['queue']['math_ready']}")
        emit(f"ARCH_READY={data['queue']['architecture_ready']}")
        emit(f"ROOT_SCRATCH_COUNT={data['root_hygiene']['scratch_count']}")
        emit(f"EFFECTIVE_WORKER_CAP={data['capacity']['effective_worker_cap']}")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()

def cmd_snapshot(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "snapshot"):
        return CLAIM_FAIL
    def opt_path(raw: Optional[str]) -> Optional[Path]:
        return Path(raw).resolve() if raw else None

    root = Path(args.root)
    rc = snap.run_snapshot(
        root=root,
        db=Path(args.db),
        jsonl_path=Path(args.jsonl),
        status_path=opt_path(args.status),
        core_generated_path=opt_path(args.core_generated),
        objects_file=opt_path(args.objects),
        theorems_file=opt_path(args.theorems),
        coverage_path=opt_path(args.coverage),
        theorem_registry_path=opt_path(args.theorem_registry),
        dependency_graph_path=opt_path(args.dependency_graph),
        dispatch_board_path=opt_path(args.dispatch_board),
        frontier_path=opt_path(args.frontier),
        stdout_only=bool(args.stdout),
        emit=emit,
        write_observer=projection_write_observer(root, "MAIN_SNAPSHOT"),
    )
    if rc == 0 and not bool(args.stdout):
        maybe_refresh_human_check(root)
    return rc

def human_check_manifest_stale(root: Path) -> bool:
    manifest = root / "human_check" / "generated" / "sync_manifest.json"
    if not manifest.is_file():
        return True
    stamp = manifest.stat().st_mtime
    for rel in HUMAN_CHECK_INPUTS:
        p = root / rel
        if p.is_file() and p.stat().st_mtime > stamp:
            return True
    return False

def maybe_refresh_human_check(root: Path) -> str:
    """Debounced: regenerate human_check/generated if registries are newer than the manifest."""
    script = root / "human_check" / "update.py"
    if not script.is_file():
        return "SKIP"
    if not human_check_manifest_stale(root):
        emit("HUMAN_CHECK=FRESH")
        return "FRESH"
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode == 0:
        emit("HUMAN_CHECK=REFRESHED")
        return "REFRESHED"
    emit("HUMAN_CHECK=STALE")
    if proc.stdout:
        emit(proc.stdout.strip().splitlines()[-1][:200])
    return "FAIL"

def settle_projections(root: Path, db: Path, jsonl: Path) -> bool:
    """Force an immediate projection rebuild and report whether it landed.

    The debounced background refresher can legitimately leave
    ``projection_dirty=1`` for up to the debounce window.  A release gate must
    not read that as a failure, and must not silently ignore a genuinely dirty
    projection either: it forces the rebuild and only then checks.
    """
    # Projection regeneration is Main-owned by the process plane.
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        meta_set(conn, "projection_force_immediate", "1")
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
    finally:
        conn.close()
    try:
        cmd_projection_refresh(argparse.Namespace(
            actor="main", _control_plane="main", root=str(root), db=str(db),
            jsonl=str(jsonl), delay=0.0,
        ))
    except Exception:
        pass
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        meta_set(conn, "projection_force_immediate", "0")
        conn.execute("COMMIT")
        clean = meta_get(conn, "projection_dirty", "0") == "0"
    finally:
        conn.close()
    # The snapshot rewrite of docs/STATUS.md is a Main-authorized projection
    # rebuild, so it is journaled rather than reported as drift.
    reconcile_shared_projection(root, ["docs/STATUS.md"])
    return clean

def handoff_hash_binding_ok(root: Path) -> bool:
    """Handoff binding: stored digests agree, and a mutation is rejected.

    Stored transactions are re-hashed rather than trusted, and — because the
    live repository may hold no handoff-bearing transaction at all — the
    binding is additionally *proved* by a synthetic mutate-and-reject probe.
    """
    directory = transaction_dir(root)
    if not directory.is_dir():
        return False
    for path in sorted(directory.glob("TX-*.json")):
        record = _read_json_object(path)
        if not record:
            continue
        handoff_rel = str(record.get("handoff") or "").strip()
        if not handoff_rel:
            continue
        handoff_path = root / handoff_rel
        if not handoff_path.is_file():
            return False
        stamped = str(record.get("handoff_sha256") or "").strip().casefold()
        if not stamped or stamped != file_sha256(handoff_path).casefold():
            return False
    return handoff_binding_probe()

ARCHITECTURE_SEAL_NAME = "V5_ARCHITECTURE_SEAL.json"
ARCHITECTURE_REOPEN_REASONS = (
    "P0 correctness defect",
    "data loss",
    "security or trust-boundary failure",
    "release failure",
)

SEAL_DIR_NAME = "seals"
SEAL_BUNDLE_MANIFEST_NAME = "BUNDLE_MANIFEST.json"
SEAL_BUNDLE_SCHEMA = "V5_ARCHITECTURE_SEAL_BUNDLE_V1"

# Exact frozen logical IDs; new seals keep the live writer destination.
FROZEN_V5_SEAL_IDS = frozenset({
    "V5-SEAL-20260830-363a904f9179",
    "V5-SEAL-20260901-a5f662fdea35",
    "V5-SEAL-20260903-f3e90b054229",
    "V5-SEAL-20260904-0f5bd2ee423f",
    "V5-SEAL-20260904-75c02b7e037b",
    "V5-SEAL-20260905-3b32c5a352fe",
    "V5-SEAL-20260909-0231d96d018a",
    "V5-SEAL-20260915-35dade08c6cb",
    "V5-SEAL-20260915-4c9053a2ea6d",
    "V5-SEAL-20260916-ebb3b03e660e",
    "V5-SEAL-20261002-a79982c7a7fc",
    "V5-SEAL-20261003-cc8aa13cc38c",
})


def seal_bundle_read_dir(root: Path, relative: str) -> Path:
    """Locate frozen seal bytes without changing their signed logical path."""
    prefix = "docs/architecture/seals/"
    if relative.startswith(prefix) and relative[len(prefix):] in FROZEN_V5_SEAL_IDS:
        return root / "docs" / "history" / "v5" / SEAL_DIR_NAME / relative[len(prefix):]
    return root / relative


def seal_bundle_root_digest(entries: list[dict[str, Any]]) -> str:
    """One content digest over the sealed files; the manifest itself is excluded."""
    material = json.dumps(
        {"schema_version": SEAL_BUNDLE_SCHEMA, "files": entries},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256((SEAL_BUNDLE_SCHEMA + "|" + material).encode("utf-8")).hexdigest()


def git_head_binding(root: Path) -> dict[str, str]:
    """Bind the seal to the implementation commit and tree.

    A tree that is not a git checkout (an isolated synthetic target or a
    relocated audit copy) has no implementation commit to bind, so it yields an
    empty binding; the independent verifier skips the git check there exactly as
    it skips for any non-git root.  A git checkout whose HEAD cannot be resolved
    still fails closed.
    """
    try:
        probe = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-dir"],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"implementation_commit": "", "implementation_tree_sha256_named": ""}
    if probe.returncode != 0:
        return {"implementation_commit": "", "implementation_tree_sha256_named": ""}

    def _rev(arg: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", arg],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise RuntimeError("SEAL_GIT_BINDING_UNAVAILABLE:" + arg)
        return proc.stdout.strip()

    return {
        "implementation_commit": _rev("HEAD"),
        "implementation_tree_sha256_named": _rev("HEAD^{tree}"),
    }


def write_architecture_seal(root: Path, seal_binding: dict[str, Any]) -> Path:
    """Seal the V5 architecture certificate from already-sealed artifacts.

    It reads closeout receipts and adds no verdict of its own; size or taste is
    deliberately not a reason to reopen the architecture line.  The certificate
    binds the immutable seal bundle, the canonical repository identity, and the
    implementation commit — never the mutable launch readiness, whose later
    refresh may expire without invalidating this certificate.
    """
    root = Path(root).resolve()
    arch = architecture_dir(root)
    report = _read_json_object(resolve_v5_evidence_path(root, "docs/architecture/THUNDER_LAUNCH_READINESS_REPORT.json"))
    summary = _read_json_object(resolve_v5_evidence_path(root, EVIDENCE_REL / "TEST_SUMMARY_V5.json"))
    bundle = _read_json_object(resolve_v5_evidence_path(root, EVIDENCE_REL / EVIDENCE_MANIFEST_NAME))
    metrics = _read_json_object(arch / "COORDINATOR_MODULARITY_REPORT.json")
    plan = _read_json_object(arch / "THAW_PLAN.json")
    frontier = plan.get("candidate_frontier") if isinstance(plan.get("candidate_frontier"), dict) else {}
    previous = _read_json_object(arch / ARCHITECTURE_SEAL_NAME)
    git_binding = git_head_binding(root)
    payload: dict[str, Any] = {
        "schema_version": "V5_ARCHITECTURE_SEAL_V1",
        "architecture_version": "V5",
        "sealed_at": now_iso(),
        "ARCHITECTURE_FROZEN": True,
        "reopen_requires_one_of": list(ARCHITECTURE_REOPEN_REASONS),
        "reopen_not_supported_by": ["module is large", "code is ugly", "want to optimize"],
        "seal_id": str(seal_binding.get("seal_id") or ""),
        "seal_bundle": {
            "dir": str(seal_binding.get("dir") or ""),
            "manifest_sha256": str(seal_binding.get("manifest_sha256") or ""),
            "root_sha256": str(seal_binding.get("root_sha256") or ""),
            "source_inventory_sha256": str(seal_binding.get("source_inventory_sha256") or ""),
            "readiness_at_seal_sha256": str(seal_binding.get("readiness_at_seal_sha256") or ""),
        },
        "canonical_repo_identity": canonical_repo_identity_v1(root),
        "implementation_commit": git_binding["implementation_commit"],
        "implementation_tree": git_binding["implementation_tree_sha256_named"],
        "supersedes_seal_id": str(previous.get("seal_id") or "") or None,
        "coord_LOC": metrics.get("coord_LOC"),
        "worker_LOC": metrics.get("worker_LOC"),
        "module_count": metrics.get("module_count"),
        "total_coordinator_LOC": metrics.get("total_coordinator_LOC"),
        "full_dependency_SCC_count": metrics.get("FULL_DEPENDENCY_SCC_COUNT"),
        "deferred_internal_import_count": metrics.get("COORDINATOR_DEFERRED_INTERNAL_IMPORTS"),
        "module_size_exception_count": metrics.get("MODULE_SIZE_EXCEPTION_COUNT"),
        "function_size_exception_count": metrics.get("FUNCTION_SIZE_EXCEPTION_COUNT"),
        "worker_command_count": metrics.get("WORKER_COMMAND_COUNT"),
        "admin_offline_command_count": metrics.get("ADMIN_OFFLINE_COMMAND_COUNT"),
        "hidden_command_surface_count": metrics.get("HIDDEN_COMMAND_SURFACE_COUNT"),
        "readiness": {
            "verdict": report.get("thunder_launch_readiness"),
            "check_count": len(report.get("checks") or {}),
            "sha256": file_sha256(resolve_v5_evidence_path(root, "docs/architecture/THUNDER_LAUNCH_READINESS_REPORT.json")),
        },
        "tests": {
            "unit": (summary.get("component_suites") or {}).get("unit", {}).get("test_count"),
            "synthetic": (summary.get("component_suites") or {}).get("synthetic", {}).get("test_count"),
            "live": (summary.get("component_suites") or {}).get("live", {}).get("test_count"),
            "aggregate": summary.get("test_count"),
            "status": summary.get("status"),
        },
        "frontier": {
            "candidate_count": len(frontier.get("task_ids") or []),
            "candidate_ids_sha256": set_sha256(str(x) for x in (frontier.get("task_ids") or [])),
            "apply_allowed": plan.get("apply_allowed"),
        },
        "portable_evidence_root_sha256": bundle.get("root_sha256"),
        "launch_control_manifest_sha256": _read_json_object(
            resolve_v5_evidence_path(root, "docs/architecture/LAUNCH_CONTROL_MANIFEST.json")).get("manifest_sha256"),
        "note": "Architecture freeze only. No math advance, thaw, dispatch or release apply.",
    }
    path = arch / ARCHITECTURE_SEAL_NAME
    atomic_write_json(path, payload)
    return path


def verify_architecture_seal(root: Path) -> tuple[bool, list[str]]:
    """Independent post-seal verification of the architecture certificate.

    Re-derives every binding from the tracked bundle and the repository state;
    never consumes the certificate's own presence as evidence.  Runs after the
    seal and on any later audit or clean worktree; a mutable readiness refresh
    does not invalidate the certificate checked here.
    """
    root = Path(root).resolve()
    arch = architecture_dir(root)
    failures: list[str] = []
    cert = _read_json_object(arch / ARCHITECTURE_SEAL_NAME)
    if cert.get("schema_version") != "V5_ARCHITECTURE_SEAL_V1":
        return False, ["CERT_SCHEMA_INVALID"]
    if cert.get("ARCHITECTURE_FROZEN") is not True:
        failures.append("CERT_NOT_FROZEN")
    bundle_info = cert.get("seal_bundle") if isinstance(cert.get("seal_bundle"), dict) else {}
    bundle_dir = seal_bundle_read_dir(root, str(bundle_info.get("dir") or ""))
    manifest_path = bundle_dir / SEAL_BUNDLE_MANIFEST_NAME
    if not str(bundle_info.get("dir") or "") or not manifest_path.is_file():
        failures.append("SEAL_BUNDLE_MISSING")
        return (not failures), failures
    if file_sha256(manifest_path) != str(bundle_info.get("manifest_sha256") or ""):
        failures.append("SEAL_BUNDLE_MANIFEST_HASH")
    manifest = _read_json_object(manifest_path)
    entries = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    if manifest.get("schema_version") != SEAL_BUNDLE_SCHEMA or not entries:
        failures.append("SEAL_BUNDLE_MANIFEST_INVALID")
        return (not failures), failures
    for entry in entries:
        name = str(entry.get("path") or "")
        path = bundle_dir / name
        if not name or "/" in name or ".." in name:
            failures.append("SEAL_BUNDLE_ENTRY_PATH:" + name)
            continue
        if not path.is_file():
            failures.append("SEAL_BUNDLE_MISSING_FILE:" + name)
        elif file_sha256(path) != str(entry.get("sha256") or ""):
            failures.append("SEAL_BUNDLE_HASH:" + name)
        elif int(path.stat().st_size) != int(entry.get("size", -1)):
            failures.append("SEAL_BUNDLE_SIZE:" + name)
    if seal_bundle_root_digest(entries) != str(manifest.get("root_sha256") or ""):
        failures.append("SEAL_BUNDLE_ROOT_DIGEST")
    if str(manifest.get("root_sha256") or "") != str(bundle_info.get("root_sha256") or ""):
        failures.append("SEAL_BUNDLE_ROOT_BINDING")
    if str(manifest.get("seal_id") or "") != str(cert.get("seal_id") or ""):
        failures.append("SEAL_ID_MISMATCH")
    identity = cert.get("canonical_repo_identity") if isinstance(cert.get("canonical_repo_identity"), dict) else {}
    if str(identity.get("identity_sha256") or "") != canonical_repo_identity_v1(root)["identity_sha256"]:
        failures.append("CERT_ROOT_IDENTITY_DRIFT")
    readiness_at_seal = bundle_dir / "READINESS_AT_SEAL.json"
    if readiness_at_seal.is_file():
        if str(bundle_info.get("readiness_at_seal_sha256") or "") != file_sha256(readiness_at_seal):
            failures.append("READINESS_AT_SEAL_HASH")
    else:
        failures.append("READINESS_AT_SEAL_MISSING")
    commit = str(cert.get("implementation_commit") or "")
    tree = str(cert.get("implementation_tree") or "")
    if (root / ".git").exists() or subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--git-dir"],
        capture_output=True, timeout=60,
    ).returncode == 0:
        probe = subprocess.run(
            ["git", "-C", str(root), "cat-file", "-t", commit],
            capture_output=True, text=True, timeout=60,
        )
        if probe.returncode != 0 or probe.stdout.strip() != "commit":
            failures.append("IMPLEMENTATION_COMMIT_ABSENT")
        else:
            tree_probe = subprocess.run(
                ["git", "-C", str(root), "rev-parse", commit + "^{tree}"],
                capture_output=True, text=True, timeout=60,
            )
            if tree_probe.returncode != 0 or tree_probe.stdout.strip() != tree:
                failures.append("IMPLEMENTATION_TREE_MISMATCH")
    return (not failures), failures


def copy_evidence_document(text: str) -> str:
    """Copy a document into evidence without changing its semantics."""
    return str(text).rstrip() + "\n"

def unittest_result_summary(process: subprocess.CompletedProcess[str]) -> dict[str, int | str]:
    """Extract stable counts and failing test IDs from one unittest process.

    Only per-test identifiers and failure classes are retained; tracebacks and
    full output are deliberately never stored.
    """
    combined = "\n".join((str(process.stdout or ""), str(process.stderr or "")))
    match = re.search(r"Ran\s+(\d+)\s+tests?", combined)
    test_count = int(match.group(1)) if match else 0
    skipped_match = re.search(r"skipped=(\d+)", combined)
    failed_match = re.search(r"failures=(\d+)", combined)
    error_match = re.search(r"errors=(\d+)", combined)
    skipped = int(skipped_match.group(1)) if skipped_match else 0
    failed = int(failed_match.group(1)) if failed_match else 0
    errors = int(error_match.group(1)) if error_match else 0
    passed = max(0, test_count - skipped - failed - errors)

    def _ids(pattern: str) -> list[str]:
        found: set[str] = set()
        for item in re.finditer(pattern, combined, re.M):
            method, qual = item.group(1), item.group(2)
            found.add(method if qual.endswith("." + method) else f"{qual}.{method}")
        return sorted(found)

    verbose_result = r"^(\S+) \(([^)]+)\) \.\.\. "
    failed_ids = _ids(verbose_result + r"FAIL$") or _ids(r"^FAIL: (\S+) \(([^)]+)\)")
    error_ids = _ids(verbose_result + r"ERROR$") or _ids(r"^ERROR: (\S+) \(([^)]+)\)")
    skipped_ids = _ids(verbose_result + r"skipped(?:\s|$)")
    return {
        "test_count": test_count,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "failed_tests": failed_ids,
        "error_tests": error_ids,
        "skipped_tests": skipped_ids,
        "failure_classes": sorted(
            {label for label, ids in (("FAIL", failed_ids), ("ERROR", error_ids), ("SKIP", skipped_ids)) if ids}
        ),
        "summary_line": next(
            (line.strip() for line in reversed(combined.splitlines())
             if line.strip() == "OK" or line.strip() == "FAILED" or line.strip().startswith("Ran ")),
            "",
        ),
    }

DOCUMENT_MIRROR_SOURCES = {
    "AUTHORITY_MODEL.md": Path("docs") / "architecture" / "AUTHORITY_MODEL.md",
    "CURRENT_GOAL.md": Path("campaign") / "CURRENT_GOAL.md",
    "NEXT_MATH_GOAL_DRAFT.md": Path("docs") / "NEXT_MATH_GOAL_DRAFT.md",
}

def refresh_document_mirrors(root: Path) -> Path:
    """Copy the active control documents into the evidence bundle verbatim.

    Idempotent, and deliberately callable before the scan: the legacy scanner
    exempts a mirror only while it still duplicates its source, so a stale copy
    would otherwise block the seal that refreshes it.
    """
    dest = root / EVIDENCE_REL
    dest.mkdir(parents=True, exist_ok=True)
    for name, source in DOCUMENT_MIRROR_SOURCES.items():
        path = resolve_v5_evidence_path(root, source)
        text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
        write_text_file(dest / name, copy_evidence_document(text or f"# {name} — ABSENT\n"))
    return dest

def write_compact_evidence(
    root: Path,
    db: Path,
    *,
    worker_surface_payload: dict[str, Any],
    main_surface_payload: dict[str, Any],
    counts: dict[str, Any],
    broker: dict[str, Any],
    human: dict[str, Any],
    checks: dict[str, bool],
    test_summary: dict[str, Any],
) -> Path:
    dest = root / EVIDENCE_REL
    dest.mkdir(parents=True, exist_ok=True)
    refresh_document_mirrors(root)
    atomic_write_json(dest / "WORKER_API_SURFACE.json", worker_surface_payload)
    atomic_write_json(dest / "MAIN_CONTROL_SURFACE.json", main_surface_payload)
    atomic_write_json(dest / "STATE_COUNTS.json", counts)
    atomic_write_json(dest / "BUILD_BROKER_SUMMARY.json", broker)
    atomic_write_json(dest / "THAW_PLAN.json", read_json_object(root / "docs" / "architecture" / "THAW_PLAN.json"))
    write_text_file(
        dest / "HUMAN_CHECK_STATUS.txt",
        "HUMAN_CHECK_FRESH=" + str(bool(human.get("fresh"))).lower() + "\n"
        + "UPDATE_RETURNCODE=" + str(human.get("update_returncode", "")) + "\n"
        + "UPDATE_STDOUT_SHA256=" + str(human.get("stdout_sha256", "")) + "\n"
        + "UPDATE_STDERR_SHA256=" + str(human.get("stderr_sha256", "")) + "\n",
    )
    unknown = root_unknown_paths(root)
    write_text_file(
        dest / "ROOT_HYGIENE_STATUS.txt",
        "ROOT_HYGIENE=" + ("PASS" if not unknown else "FAIL") + "\n"
        + "UNKNOWN_COUNT=" + str(len(unknown)) + "\n"
        + "UNKNOWN_PATHS=" + ",".join(root_relative_path(root, str(p)) for p in unknown[:20]) + "\n",
    )
    atomic_write_json(dest / "TEST_SUMMARY_V5.json", test_summary)
    return dest

def evidence_manifest(dest: Path) -> tuple[dict[str, Any], str]:
    entries: list[dict[str, Any]] = []
    for path in sorted(dest.rglob("*"), key=lambda p: p.as_posix().casefold()):
        if not path.is_file() or path.name in {EVIDENCE_MANIFEST_NAME, DETACHED_HASH_NAME}:
            continue
        entries.append({
            "path": path.relative_to(dest).as_posix(),
            "sha256": file_sha256(path) if path.is_file() else "",
            "size": path.stat().st_size,
        })
    payload: dict[str, Any] = {
        "schema_version": "V5_DECOUPLING_EVIDENCE_MANIFEST_V1",
        "file_count": len(entries),
        "files": entries,
        "root_sha256": "",
    }
    material = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(("V5_DECOUPLING_EVIDENCE_V1|" + material).encode("utf-8")).hexdigest()
    payload["root_sha256"] = digest
    atomic_write_json(dest / EVIDENCE_MANIFEST_NAME, payload)
    write_text_file(dest / DETACHED_HASH_NAME, digest + "  " + EVIDENCE_MANIFEST_NAME + "\n")
    return payload, digest

def launch_manifest(root: Path, checks: dict[str, bool]) -> dict[str, Any]:
    binding_rels = [
        "config/coordinator.toml",
        "tools/coordinator/coord.py",
        "tools/coordinator/core.py",
        "tools/coordinator/db_meta.py",
        "tools/coordinator/policy.py",
        "tools/coordinator/store.py",
        "tools/coordinator/tasks.py",
        "tools/coordinator/leases.py",
        "tools/coordinator/task_state.py",
        "tools/coordinator/transactions.py",
        "tools/coordinator/worker_protocol.py",
        "tools/coordinator/builds.py",
        "tools/coordinator/literature.py",
        "tools/coordinator/projections.py",
        "tools/coordinator/operations.py",
        "tools/coordinator/release.py",
        "tools/coordinator/readiness.py",
        "tools/coordinator/main_cli.py",
        "tools/coordinator/worker.py",
        "tools/coordinator/closeout.py",
        "tools/coordinator/test_launch_gate.py",
        "tools/coordinator/test_unit_v5.py",
        "tools/coordinator/test_synthetic_release_v5.py",
        "tools/coordinator/test_live_state_v5.py",
        "tools/coordinator/schema.sql",
        "tools/coordinator/handoff_schema.json",
        "tools/coordinator/build_request_schema.json",
        "docs/architecture/AUTHORITY_MODEL.md",
        "docs/architecture/THUNDER_RELEASE_PROTOCOL.md",
        "docs/architecture/LAST_CHANGE_IMPACT.json",
        "docs/architecture/DECOUPLING_BASELINE.json",
        "docs/architecture/COORDINATOR_MODULARITY_REPORT.json",
        "docs/architecture/DECOUPLING_CLOSEOUT_REPORT.md",
        "docs/architecture/THAW_PLAN.json",
        "docs/architecture/CANDIDATE_FRONTIER_REAUDIT.json",
        "docs/architecture/STATE_EXPORT.json",
        "docs/architecture/STATE_EXPORT.json.sha256",
        "campaign/CURRENT_GOAL.md",
        "campaign/CURRENT_DIRECTION.md",
        "docs/NEXT_MATH_GOAL_DRAFT.md",
        "docs/EFFECTIVE_POLICY.md",
        "docs/AGENT_WORKFLOW.md",
        "docs/CONSTITUTION.md",
        "docs/LAB_ARCHITECTURE.md",
        "CLAUDE.md",
        "tools/check_active_legacy_refs.py",
        "tools/check_canonical_consistency.py",
        "tools/check_coordinator_boundaries.py",
        "docs/LITERATURE_LEDGER.jsonl",
        "docs/registry/PROOF_ROUTE_REGISTRY.jsonl",
        "docs/registry/PROOF_ROUTE_SEEDS.json",
    ]
    files: list[dict[str, Any]] = []
    missing: list[str] = []
    for item in binding_rels:
        path = resolve_v5_evidence_path(root, item)
        if not path.is_file():
            missing.append(item)
            continue
        files.append({"path": item, "sha256": file_sha256(path) if path.is_file() else "", "size": path.stat().st_size})
    policy = load_policy(root)
    payload: dict[str, Any] = {
        "schema_version": "LAUNCH_CONTROL_MANIFEST_V5",
        "authority_model": AUTHORITY_MODEL_V5,
        "generated_at": now_iso(),
        "root": str(root.resolve()),
        "binding_scope": "V5 Main control-plane and Worker message-plane inputs",
        "files": files,
        "missing_files": missing,
        "file_count": len(files),
        "expected_file_count": len(binding_rels),
        "control_flags": {
            "CAMPAIGN_MODE": str(policy.get("CAMPAIGN_MODE") or ""),
            "MATH_ADVANCE": policy_flag(policy, "MATH_ADVANCE", True),
            "NEW_SOURCE_FRONTIER_ADVANCE": policy_flag(policy, "NEW_SOURCE_FRONTIER_ADVANCE", True),
            "NEW_THEOREM_EXPLORATION": policy_flag(policy, "NEW_THEOREM_EXPLORATION", True),
            "NEW_RESEARCH_FRONTIER_ADVANCE": policy_flag(policy, "NEW_RESEARCH_FRONTIER_ADVANCE", True),
            "THUNDER_RELEASE_APPLIED": (architecture_dir(root) / "THUNDER_RELEASE_APPLIED.json").is_file(),
            "MATH_THAW_APPLIED": (architecture_dir(root) / "THAW_APPLIED.json").is_file(),
        },
        "bootstrap_secret_required": False,
        "main_capability_required": False,
        "token_rotation_or_expiry_gate": False,
        "process_isolation_assumption": bool(PROCESS_ISOLATION_ASSUMPTION),
        "worker_commands": ["heartbeat-submit", "handoff-submit", "build-intent-submit"],
        "release_or_thaw_apply_performed": False,
        "checks_at_seal": {str(k): bool(v) for k, v in sorted(checks.items())},
        "fail_closed": True,
        "manifest_sha256": "",
    }
    unsigned = dict(payload)
    unsigned["manifest_sha256"] = ""
    material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["manifest_sha256"] = hashlib.sha256(("LAUNCH_CONTROL_MANIFEST_V5|" + str(root.resolve()) + "|" + material).encode("utf-8")).hexdigest()
    return payload

def test_summary_digest(root: Path, payload: dict[str, Any]) -> str:
    """Digest a V5 test summary without creating a self-hash cycle."""
    unsigned = dict(payload)
    unsigned["summary_sha256"] = ""
    material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        ("TEST_SUMMARY_V5|" + str(Path(root).resolve()) + "|" + material).encode("utf-8")
    ).hexdigest()


def cmd_policy_regenerate(args: argparse.Namespace) -> int:
    """Regenerate only generated policy and live architecture projections."""
    if not require_main_actor(args, "policy_regenerate"):
        return CLAIM_FAIL
    root = Path(args.root)
    pol = load_policy(root)
    matrix = execution_matrix(pol)
    extras: dict[str, str] = {
        key: ("TRUE" if val else "FALSE") if isinstance(val, bool) else str(val)
        for key, val in matrix.items()
    }
    extras.update({
        "POLICY_SHA256": policy_sha256(root),
        "MATH_POLICY_SHA256": math_policy_sha256(pol),
        "PREFERRED_ACTIVE_BAND": pol.get("PREFERRED_ACTIVE_BAND", "40..50"),
        "ROOT_RESERVE_SLOTS": pol.get("ROOT_RESERVE_SLOTS", "2"),
        "REFILL_THRESHOLD": pol.get("REFILL_THRESHOLD", "42"),
        "LOW_NEVER_FILL": pol.get("LOW_NEVER_FILL", "TRUE"),
        "SUPPRESS_AUTM2_FIBRE_DISPATCH": pol.get("SUPPRESS_AUTM2_FIBRE_DISPATCH", "TRUE"),
        "FROZEN_PAIRWISE_311": pol.get("FROZEN_PAIRWISE_311", "TRUE"),
        "FROZEN_PAIRWISE_317": pol.get("FROZEN_PAIRWISE_317", "TRUE"),
    })
    atomic_write_bytes(
        root / "docs" / "EFFECTIVE_POLICY.md",
        (architecture_policy.render_effective_policy(pol, extras) + "\n").encode("utf-8"),
    )
    update = root / "human_check" / "update.py"
    if update.is_file():
        import subprocess

        proc = subprocess.run(
            [sys.executable, str(update), "--architecture-only"],
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        if proc.returncode:
            emit_err("POLICY_REGENERATE_HUMAN_CHECK_FAILED=" + proc.stdout[-500:])
            return CLAIM_FAIL
    emit("POLICY_REGENERATE=PASS")
    emit(f"POLICY_SHA256={policy_sha256(root)}")
    emit(f"MATH_POLICY_SHA256={math_policy_sha256(pol)}")
    return 0
