#!/usr/bin/env python3
"""Read-only, fail-closed next-session resume gate for the finite p-group lab.

This is a *diagnostic*, never a scheduler, build executor, lease reaper,
cloud-session launcher, or mathematical acceptance gate. REQ-FPG-034 controls
the three-stage dispatch order. All proposed tasks remain subject to Main's
real claim_preflight / lease / write-scope / single-Lake authorization.
"""
from __future__ import annotations

from contextlib import closing

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any

import stage_policy
import research_continuity
import prejob_refusal_recovery_r152 as prejob_refusal
import prejob_refusal_large_r152 as prejob_refusal_large
import prejob_refusal_carrier_v3_r152 as prejob_refusal_carrier_v3
import prejob_refusal_carrier_v3_02_r152 as prejob_refusal_carrier_v3_02
from policy import PolicyError, execution_mode, load_policy, stale_seconds_resolved

# Preserve the outer schema consumed by the historical ARCH7 verifier.
# The additive owner/native inventory has its own explicit version.
SCHEMA = "FINITE_P_GROUP_SAFE_RESUME_GATE_V1"
INFLIGHT_SCHEMA = "FPG_CURRENT_OWNER_NATIVE_AUDIT_V2"
CONTRACT = stage_policy.CONTRACT
REQUIREMENTS = "docs/requirements/USER_REQUIREMENTS.md"
LOCK_REL = "tools/coordinator/.lean_resource.lock"
STAGE_A = "STAGE_A_PROJECT_CLEANUP"
STAGE_B = "STAGE_B_P02_EXCLUSIVE"
STAGE_C = "STAGE_C_OPEN_FRONTIERS"
GATE_A = "ARCH7_FINAL_ACCEPTED"
GATE_B = "P02_FULLY_CERTIFIED"
P02_DIRECTION = "P02_RESEARCH_FIRST"
# Sorting is advisory. The Stage B authority still verifies each actual card.
P02_READY_ORDER = "CASE WHEN lane='proof' THEN 0 ELSE 1 END, rowid DESC"


class ResumeAuditError(ValueError):
    pass


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except ValueError:
        return None


def _read_marker(root: Path) -> None:
    try:
        stage_policy.require_contract(root)
    except stage_policy.StagePolicyError as exc:
        raise ResumeAuditError(str(exc)) from exc


def _connect_read_only(db: Path) -> sqlite3.Connection:
    if not db.is_file():
        raise ResumeAuditError("MISSING_CANONICAL_MAIN_DATABASE")
    try:
        conn = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro",
                               uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        return conn
    except sqlite3.Error as exc:
        raise ResumeAuditError("MAIN_DATABASE_READONLY_OPEN_FAILED") from exc


def _stage(conn: sqlite3.Connection, root: Path) -> tuple[str, str]:
    try:
        snapshot = stage_policy.current_stage(conn, root)
        return snapshot.stage, snapshot.basis
    except stage_policy.StagePolicyError as exc:
        raise ResumeAuditError(str(exc)) from exc


ACTIVE_TASK_STATES = frozenset({"CLAIMED", "RUNNING", "WAIT_BUILD"})
LEASE_ELIGIBLE_TASK_STATES = frozenset({"CLAIMED", "RUNNING"})
NONTERMINAL_BUILD_STATES = frozenset({"QUEUED", "DEFERRED", "RUNNING"})
TERMINAL_BUILD_STATES = frozenset({"DONE", "FAILED", "CANCELLED"})
# Broker grant-time refusals/input retirement, not successful computation.
# PARKED can only return through the official re-admission/recovery path.
INACTIVE_ADMISSION_BUILD_STATES = frozenset({"PARKED", "REFUSED", "STALE_INPUT", "SUPERSEDED"})
KNOWN_BUILD_STATES = NONTERMINAL_BUILD_STATES | TERMINAL_BUILD_STATES | INACTIVE_ADMISSION_BUILD_STATES


def _main_inline_owner_snapshot(conn, now, root, tasks, leases):
    """Observe the claim_row Main path without issuing or inferring authority.

    MAIN_INLINE has no worker lease. Its task role, current run marker, live
    execution policy and existing heartbeat-staleness policy must all agree.
    Heartbeat age is diagnostic only; this never stops a native workload.
    """
    if root is None or not (Path(root) / "config/coordinator.toml").is_file():
        return "UNOBSERVED", set(), []
    try:
        policy = load_policy(Path(root))
        mode = execution_mode(policy)
    except (OSError, ValueError, PolicyError) as exc:
        raise ResumeAuditError("MAIN_EXECUTION_POLICY_UNREADABLE") from exc
    meta_columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(meta)")}
    if mode != "SINGLE" or not {"key", "value"} <= meta_columns:
        return mode, set(), []
    row = conn.execute("SELECT value FROM meta WHERE key='stale_seconds'").fetchone()
    stale_seconds = stale_seconds_resolved(policy, str(row[0]) if row else None)
    current, conflicts = set(), []
    active_worker_owners = {(lease.get("task_id"), lease.get("run_id")) for lease in leases}
    for task_id, task in tasks.items():
        if task.get("owner_role") != "MAIN_INLINE" or task.get("state") not in LEASE_ELIGIBLE_TASK_STATES:
            continue
        run = str(task.get("owner_run_id") or "")
        if not run.strip():
            continue
        if (task_id, run) in active_worker_owners:
            conflicts.append(task_id + ":MAIN_INLINE_HAS_ACTIVE_WORKER_LEASE")
            continue
        marker = conn.execute("SELECT value FROM meta WHERE key=?", ("run:" + run + ":owner_role",)).fetchone()
        if marker is None or marker[0] != "MAIN_INLINE":
            continue
        heartbeat = _timestamp(task.get("heartbeat") or task.get("claimed_at"))
        if heartbeat is None or not 0 <= (now - heartbeat).total_seconds() < stale_seconds:
            continue
        current.add(task_id)
    return mode, current, conflicts


def _audit_active_leases(tasks, leases, fences, missing, now, conflicts):
    """Classify current lease metadata without granting execution authority."""
    audited_leases = []
    current: dict[str, dict[str, Any]] = {}
    legacy_zero: dict[str, dict[str, Any]] = {}
    for lease in leases:
        task_id, run_id = str(lease.get("task_id") or ""), str(lease.get("run_id") or "")
        task = tasks.get(task_id)
        expiry = _timestamp(lease.get("expires_at"))
        reason = ""
        if expiry is None or expiry <= now:
            reason = "EXPIRED_OR_INVALID_EXPIRY"
        elif lease.get("invalidated_at"):
            reason = "INVALIDATED"
        elif not task or task.get("state") not in LEASE_ELIGIBLE_TASK_STATES:
            reason = "TASK_NOT_LEASE_ELIGIBLE"
        elif str(task.get("owner_run_id") or "") != run_id:
            reason = "TASK_OWNER_MISMATCH"
        elif any(not str(lease.get(key) or "").strip()
                 for key in ("lease_id", "run_id", "worker_id", "attempt_id")):
            reason = "IDENTITY_FIELDS_MISSING"
        elif "worker_leases" in missing or "task_fencing" in missing:
            reason = "AUTHORITY_SCHEMA_INCOMPLETE"
        elif task_id not in fences:
            # leases.current_fence() explicitly supports a missing first-attempt
            # row as (0, ""). Report that compatibility path without asserting
            # a verified current attempt/fence or granting any execution right.
            if int(lease.get("fencing_generation") or 0) == 0:
                reason = "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED"
            else:
                reason = "POSITIVE_LEASE_FENCE_WITHOUT_TASK_RECORD"
                conflicts.append(task_id + ":" + reason)
        else:
            fence = fences[task_id]
            generation = int(fence.get("fencing_generation") or 0)
            lease_generation = int(lease.get("fencing_generation") or 0)
            attempt = str(fence.get("current_attempt_id") or "")
            if lease_generation < generation:
                reason = "FENCED_STALE_LEASE"
            elif lease_generation > generation:
                reason = "LEASE_AHEAD_OF_TASK_FENCE"
                conflicts.append(task_id + ":" + reason)
            elif attempt and str(lease.get("attempt_id") or "") != attempt:
                reason = "CURRENT_ATTEMPT_MISMATCH"
                conflicts.append(task_id + ":" + reason)
            else:
                reason = "OWNER_LEASE_CURRENT"
        item = {key: lease.get(key) for key in (
            "lease_id", "task_id", "run_id", "worker_id", "state", "expires_at",
            "invalidated_at", "attempt_id", "fencing_generation"
        )}
        item["classification"] = reason
        item["owner_metadata_consistent"] = reason in {
            "OWNER_LEASE_CURRENT", "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED"
        }
        item["legacy_zero_fence"] = reason == "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED"
        item["execution_authorized"] = False
        audited_leases.append(item)
        if reason == "OWNER_LEASE_CURRENT":
            current[str(lease["lease_id"])] = item
        elif reason == "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED":
            legacy_zero[str(lease["lease_id"])] = item

    owner_matches = list(current.values()) + list(legacy_zero.values())
    for task_id in sorted({str(item["task_id"]) for item in owner_matches}):
        count = sum(item["task_id"] == task_id for item in owner_matches)
        if count > 1:
            conflicts.append(task_id + ":MULTIPLE_UNEXPIRED_OWNER_MATCHED_LEASES:" + str(count))
    return audited_leases, current, legacy_zero, owner_matches


def _inventory_outstanding_builds(conn, missing, current, conflicts, *, root=None, settled=None):
    """Observe every recorded build and preserve unresolved native identities."""
    # Scan every build's minimal metadata, not recent history or full fingerprints.
    # An inactive/terminal label never hides held tokens or an unresolved native
    # start. In particular PARKED/REFUSED are not evidence of execution success.
    fields = ("build_id", "task_id", "run_id", "lease_id", "worker_id", "state",
              "tokens", "pid", "exit_code", "started_at", "finished_at")
    columns = ["NULL AS " + field if field in missing.get("builds", []) else field for field in fields]
    rows = conn.execute("SELECT " + ",".join(columns) + " FROM builds ORDER BY build_id")
    outstanding = []
    inactive_admission = []
    build_state_counts: dict[str, int] = {}
    for row in rows:
        build = dict(row)
        state = str(build.get("state") or "")
        build_state_counts[state] = build_state_counts.get(state, 0) + 1
        tokens = int(build.get("tokens") or 0)
        start_recorded = bool(build.get("pid") or build.get("started_at"))
        native_recorded = bool(start_recorded or tokens or state == "RUNNING")
        if state in INACTIVE_ADMISSION_BUILD_STATES and not native_recorded:
            inactive_admission.append({
                "build_id": build["build_id"], "state": state,
                "classification": "INACTIVE_ADMISSION_NO_NATIVE_RECORDED",
                "requires_official_readmission": True,
                "successful_computation_inferred": False,
            })
            continue
        if (root is not None and build["build_id"] == prejob_refusal.BID
                and state == "FAILED" and tokens == 0 and build.get("exit_code") is None):
            evidence = prejob_refusal.settled_evidence(conn, root, build)
            if evidence is not None:
                if settled is not None:
                    settled.append(evidence)
                continue  # Exact sealed failure only; all other native rules remain below.
        if (root is not None and build['build_id'] == prejob_refusal_large.BID
                and state == 'FAILED' and tokens == 0 and build.get('exit_code') is None):
            evidence = prejob_refusal_large.settled_evidence(conn, root, build)
            if evidence is not None:
                if settled is not None:
                    settled.append(evidence)
                continue  # Exact failure only; never PASS.
        if (root is not None and build["build_id"] == prejob_refusal_carrier_v3.BID
                and state == "FAILED" and tokens == 0 and build.get("exit_code") is None):
            evidence = prejob_refusal_carrier_v3.settled_evidence(conn, root, build)
            if evidence is not None:
                if settled is not None:
                    settled.append(evidence)
                continue  # Exact pre-Job failure; no historical Job-empty or PASS claim.
        if (root is not None and build["build_id"] == prejob_refusal_carrier_v3_02.BID
                and state == "FAILED" and tokens == 0 and build.get("exit_code") is None):
            evidence = prejob_refusal_carrier_v3_02.settled_evidence(conn, root, build)
            if evidence is not None:
                if settled is not None:
                    settled.append(evidence)
                continue  # Exact pre-Job failure; no historical Job-empty or PASS claim.
        if state in TERMINAL_BUILD_STATES and tokens == 0:
            # Cancellation is normally prelaunch. A cancelled native identity
            # is still reconciled even if stray terminal fields exist.
            settled_native = (state in {"DONE", "FAILED"}
                              and _timestamp(build.get("finished_at")) is not None
                              and build.get("exit_code") is not None)
            if not start_recorded or settled_native:
                continue
        lease = current.get(str(build.get("lease_id") or ""))
        owner_current = bool(lease and all(str(build.get(key) or "") == str(lease.get(key) or "")
                                         for key in ("task_id", "run_id", "worker_id")))
        if state not in KNOWN_BUILD_STATES:
            conflicts.append(str(build.get("build_id")) + ":UNKNOWN_BUILD_STATE:" + state)
        if state in TERMINAL_BUILD_STATES and tokens:
            classification = "TERMINAL_WITH_HELD_TOKENS"
        elif state in TERMINAL_BUILD_STATES:
            classification = "TERMINAL_NATIVE_IDENTITY_NEEDS_RECONCILIATION"
        elif state in INACTIVE_ADMISSION_BUILD_STATES:
            classification = "INACTIVE_ADMISSION_WITH_RESOURCE_OR_NATIVE_RECORD"
        elif state in {"QUEUED", "DEFERRED"} and not native_recorded:
            classification = "QUEUED_NOT_STARTED"
        elif build.get("finished_at") or build.get("exit_code") is not None:
            classification = "TERMINAL_EVIDENCE_NEEDS_SETTLEMENT"
        else:
            classification = "NATIVE_IDENTITY_REQUIRES_HOST_VERIFICATION"
        item = {key: build.get(key) for key in (
            "build_id", "task_id", "run_id", "worker_id", "lease_id", "state",
            "tokens", "pid", "started_at", "finished_at", "exit_code"
        )}
        item.update(classification=classification, owner_lease_current=owner_current,
                    native_activity_recorded=native_recorded,
                    pid_liveness_verified=False, process_creation_identity_verified=False)
        outstanding.append(item)
    return outstanding, inactive_admission, build_state_counts


def inspect_inflight(conn: sqlite3.Connection, now: datetime, *, root: Path | None = None) -> dict[str, Any]:
    """Read all outstanding identities; never infer host liveness or mint authority.

    This metadata audit deliberately does not call lease helpers that migrate
    schemas, verify bearer tokens, refresh leases, or inspect/kill OS processes.
    Missing modern columns are exposed as incomplete, never silently accepted.
    """
    required = {
        "tasks": {"task_id", "state", "owner_run_id"},
        "worker_leases": {"lease_id", "task_id", "run_id", "worker_id", "state",
                         "expires_at", "invalidated_at", "attempt_id", "fencing_generation"},
        "task_fencing": {"task_id", "fencing_generation", "current_attempt_id"},
        "builds": {"build_id", "task_id", "run_id", "lease_id", "worker_id", "state",
                   "tokens", "pid", "exit_code", "started_at", "finished_at"},
    }
    missing = {
        table: sorted(columns - {str(r[1]) for r in conn.execute("PRAGMA table_info(" + table + ")")})
        for table, columns in required.items()
    }
    missing = {table: columns for table, columns in missing.items() if columns}
    task_columns = {str(r[1]) for r in conn.execute("PRAGMA table_info(tasks)")}
    optional = [field if field in task_columns else "NULL AS " + field
                for field in ("owner_role", "heartbeat", "claimed_at")]
    tasks = {str(r["task_id"]): dict(r) for r in conn.execute(
        "SELECT task_id,state,owner_run_id," + ",".join(optional) + " FROM tasks ORDER BY task_id"
    )}
    leases = [dict(r) for r in conn.execute(
        "SELECT * FROM worker_leases WHERE state='ACTIVE' ORDER BY task_id,run_id"
    )]
    fences = {}
    if "task_fencing" not in missing:
        fences = {str(r["task_id"]): dict(r) for r in conn.execute(
            "SELECT task_id,fencing_generation,current_attempt_id FROM task_fencing"
        )}
    observed_mode, main_inline, inline_conflicts = _main_inline_owner_snapshot(conn, now, root, tasks, leases)
    conflicts: list[str] = list(inline_conflicts)
    audited_leases, current, legacy_zero, owner_matches = _audit_active_leases(
        tasks, leases, fences, missing, now, conflicts)

    inflight = []
    for task_id, task in tasks.items():
        if task.get("state") not in ACTIVE_TASK_STATES:
            continue
        matching = sorted(lease_id for lease_id, lease in current.items()
                          if lease["task_id"] == task_id and lease["run_id"] == task["owner_run_id"])
        legacy_matching = sorted(lease_id for lease_id, lease in legacy_zero.items()
                                 if lease["task_id"] == task_id and lease["run_id"] == task["owner_run_id"])
        classification = ("MAIN_INLINE_OWNER_CURRENT" if task_id in main_inline else
                          "OWNER_LEASE_CURRENT" if matching and task.get("owner_role") != "MAIN_INLINE" else
                          "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED"
                          if legacy_matching and task.get("owner_role") != "MAIN_INLINE" else
                          "STALE_OR_UNLEASED_TASK")
        inflight.append(dict(task, current_owner_lease_ids=matching,
                             legacy_owner_lease_ids=legacy_matching,
                             classification=classification))

    prejob_failure_settlements = []
    outstanding, inactive_admission, build_state_counts = _inventory_outstanding_builds(
        conn, missing, current, conflicts, root=root, settled=prejob_failure_settlements)
    return {
        "inflight_snapshot_schema": INFLIGHT_SCHEMA,
        "authority_snapshot_complete": not missing,
        "authority_schema_missing": missing,
        "authority_conflicts": sorted(set(conflicts)),
        "lease_classification_authorizes_execution": False,
        "main_inline_classification_authorizes_execution": False,
        "observed_execution_mode": observed_mode,
        "main_inline_owner_task_ids_not_cloud_agents": sorted(main_inline),
        "inflight_tasks": inflight,
        "active_lease_audit": audited_leases,
        "outstanding_builds": outstanding,
        "prejob_failure_settlements": prejob_failure_settlements,
        "build_state_counts": build_state_counts,
        "inactive_admission_builds": inactive_admission,
        "outstanding_build_scan_complete": True,
        "valid_lease_count_not_cloud_agents": len({
            (str(item["task_id"]), str(item["run_id"])) for item in owner_matches
        }),
        "current_fenced_owner_lease_count": len(current),
        "legacy_zero_fence_owner_lease_count_not_verified": len(legacy_zero),
        "stale_running_task_ids": [item["task_id"] for item in inflight
                                    if item["state"] == "RUNNING"
                                    and item["classification"] == "STALE_OR_UNLEASED_TASK"],
        "unleased_inflight_task_ids": [item["task_id"] for item in inflight
                                        if item["classification"] == "STALE_OR_UNLEASED_TASK"],
        "expired_active_lease_task_ids": sorted({
            str(item["task_id"]) for item in audited_leases
            if item["classification"] == "EXPIRED_OR_INVALID_EXPIRY"
        }),
    }


def _resource_lock_snapshot(conn, root):
    """Read the broker's lock identity without changing its ownership."""
    lock_path = root / LOCK_REL
    lock = {"present": lock_path.is_file(), "relative_path": LOCK_REL,
            "safe_to_remove_automatically": False}
    if lock["present"]:
        # The lock is the broker's own owned token; reading its bounded
        # holder name does not release or authorize an OS handle.
        value = lock_path.read_bytes()[:256].decode("utf-8", errors="replace").strip()
        lock["holder"] = value
        parts = value.split(":")
        if len(parts) == 3 and parts[0] == "BUILD":
            holder = conn.execute(
                "SELECT state,exit_code FROM builds WHERE build_id=?", (parts[1],)
            ).fetchone()
            lock["recorded_build_state"] = str(holder["state"]) if holder else "NOT_FOUND"
            lock["recorded_build_exit"] = holder["exit_code"] if holder else None
        else:
            lock["recorded_build_state"] = "UNKNOWN"
    else:
        lock["holder"] = ""
    return lock


def inspect(root: Path, db: Path | None = None, *, now: datetime | None = None) -> dict[str, Any]:
    root = root.resolve()
    _read_marker(root)
    database = db.resolve() if db is not None else root / ".coord" / "state.sqlite"
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ResumeAuditError("NAIVE_NOW_NOT_ALLOWED")
    now = now.astimezone(timezone.utc)
    with closing(_connect_read_only(database)) as conn:
        try:
            try:
                stage_snapshot = stage_policy.current_stage(conn, root)
            except stage_policy.StagePolicyError as exc:
                raise ResumeAuditError(str(exc)) from exc
            stage, stage_basis = stage_snapshot.stage, stage_snapshot.basis
            rows = conn.execute("SELECT state,COUNT(*) AS n FROM tasks GROUP BY state").fetchall()
            counts = {str(x["state"]): int(x["n"]) for x in rows}
            latest = conn.execute(
                "SELECT event_id,ts,event_type,task_id FROM events "
                "ORDER BY event_id DESC LIMIT 1"
            ).fetchone()
            ready_order = P02_READY_ORDER if stage == STAGE_B else "rowid DESC"
            ready = list(conn.execute("SELECT * FROM tasks WHERE state='READY' ORDER BY " + ready_order))
            stage_ready = [str(r["task_id"]) for r in ready if stage_policy.dispatch_allowed(stage_snapshot, root, r)]
            excluded_ready = len(ready) - len(stage_ready)
            lifecycle = inspect_inflight(conn, now, root=root)
            stale_running = lifecycle["stale_running_task_ids"]
            expired_lease_ids = lifecycle["expired_active_lease_task_ids"]
            last_builds = list(conn.execute(
                "SELECT build_id,state,exit_code,validated_target,pid,"
                "started_at,finished_at FROM builds ORDER BY created_at DESC LIMIT 4"
            ))
            builds = [{
                "build_id": str(b["build_id"]),
                "state": str(b["state"]),
                "exit_code": b["exit_code"],
                "target": str(b["validated_target"] or ""),
                "pid_recorded": b["pid"],
                "pid_liveness_verified": False,
                "started_at": b["started_at"],
                "finished_at": b["finished_at"],
            } for b in last_builds]
            lock = _resource_lock_snapshot(conn, root)
            alerts = []
            if not lifecycle["authority_snapshot_complete"]:
                alerts.append("AUTHORITY_SCHEMA_INCOMPLETE_NO_EXECUTION_INFERENCE")
            if lifecycle["authority_conflicts"]:
                alerts.append("AUTHORITY_IDENTITY_CONFLICT_READ_ONLY_RECHECK")
            if stale_running:
                alerts.append("STALE_RUNNING_TASKS_NEED_FORMAL_MAIN_RECOVERY")
            if expired_lease_ids:
                alerts.append("EXPIRED_ACTIVE_LEASE_ROWS_NOT_VALID_LIVE_WORKERS")
            if lock["present"]:
                alerts.append("RESOURCE_LOCK_NEEDS_NATIVE_OWNER_VERIFICATION_NO_AUTO_UNLINK")
            if builds and builds[0]["state"] != "DONE":
                alerts.append("LATEST_BUILD_NOT_CERTIFIED_DO_NOT_REPLAY_AS_SUCCESS")
            if stage == STAGE_A and excluded_ready:
                alerts.append("NON_ARCH_READY_EXCLUDED_BY_STRICT_STAGE_A")
            if not stage_ready:
                alerts.append("NO_SAME_STAGE_READY_PREVIEW_DIAGNOSE_BEFORE_NEW_TASK")
            next_actions = [
                "Read the current Main event, exact checkpoint and native Build/exit sidecars.",
            ]
            if lock["present"]:
                next_actions.append(
                    "Check the actual native broker lock owner/PID and creation identity; never unlink by hand."
                )
            if stale_running or expired_lease_ids:
                next_actions.append(
                    "Reconcile only the identified stale runs/expired leases through authorized "
                    "Main fencing and recovery, preserving every old receipt."
                )
            if stage_ready:
                next_actions.append(
                    "Run official coord.py plan and claim preflight for a real READY task; "
                    "the same-stage preview does not itself grant claim authority."
                )
            elif stage == STAGE_B:
                next_actions.append(
                    "Use the Main plan to admit a scoped original P02 research or minimal Lean task "
                    "for a verified proof gap, or document the precise blocker."
                )
            else:
                next_actions.append(
                    "No same-stage READY preview: inspect Main plan for a legal maintenance "
                    "successor or an exact external blocker. Do not invent or re-open DONE tasks."
                )
            if stage == STAGE_B:
                if stage_snapshot.performance_gate == stage_policy.PERF_UNPAID:
                    next_actions.append("Track unpaid performance independently while pursuing authorized P02 work.")
                next_actions.append(
                    "Pay original full-domain P02 L2, independent S-L L3 and Main L4; "
                    "order exactly p in the original group, noninner, all primes including 2."
                )
            elif stage == STAGE_A:
                next_actions.append(
                    "Continue authorized ARCH2-7 before dispatching P02 or other mathematics."
                )
            else:
                next_actions.append(
                    "Follow the formally accepted active-stage frontier, not a historical Goal."
                )
            return {
                "schema": SCHEMA,
                "governance": research_continuity.governance_observation(conn),
                "performance_gate": stage_snapshot.performance_gate,
                "observed_at_utc": now.isoformat(),
                "read_only": True,
                "production_writes": 0,
                "cloud_model_running_inferred": False,
                "cloud_background_restart_supported": False,
                "root": str(root),
                "active_stage": stage,
                "p02_research_first": stage == STAGE_B,
                "stage_basis": stage_basis,
                "stage_acceptance_producer_implemented": stage_snapshot.acceptance_producer_implemented,
                "stage_authority_scope": "Historical engineering acceptance; current mathematics must validate at consumption",
                "p02_full_domain_certified": False,
                "exit_acceptance_producers": {
                    "full_domain_p02": {"implemented": False, "verified": False},
                    "all_tracks_external_block": {"implemented": False, "verified": False},
                },
                "stage_c_authorized": False,
                "main_last_event": {
                    "id": int(latest["event_id"]) if latest else None,
                    "ts": str(latest["ts"]) if latest else "",
                    "type": str(latest["event_type"]) if latest else "",
                    "task_id": str(latest["task_id"]) if latest else "",
                },
                "task_counts": counts,
                "ready_total": len(ready),
                "ready_in_stage_preview_only": len(stage_ready),
                "ready_excluded_by_stage": excluded_ready,
                "ready_preview_not_claimability": stage_ready[:8],
                "ready_task_metadata": [
                    {"task_id": str(r["task_id"]), "lane": str(r["lane"] or "")}
                    for r in ready if str(r["task_id"]) in stage_ready
                ],
                "stale_running_task_ids": stale_running,
                "expired_active_lease_task_ids": expired_lease_ids,
                **lifecycle,
                "last_builds": builds,
                "resource_lock": lock,
                "alerts": alerts,
                "ordered_next_actions": next_actions,
                "no_build_or_lease_changes_performed": True,
            }
        except sqlite3.Error as exc:
            raise ResumeAuditError("MAIN_DATABASE_SCHEMA_OR_READ_ERROR") from exc


def render_text(report: dict[str, Any]) -> str:
    lines = [
        f"RESUME_GATE_SCHEMA={report['schema']}",
        f"READ_ONLY=TRUE",
        f"ACTIVE_STAGE={report['active_stage']}",
        f"STAGE_BASIS={report['stage_basis']}",
        f"PERFORMANCE_GATE={report['performance_gate']}",
        f"MAIN_LAST_EVENT_ID={report['main_last_event']['id']}",
        f"MAIN_LAST_EVENT_TS={report['main_last_event']['ts']}",
        "READY_TOTAL=" + str(report["ready_total"]),
        "READY_SAME_STAGE_PREVIEW_ONLY=" + str(report["ready_in_stage_preview_only"]),
        "READY_EXCLUDED_BY_STAGE=" + str(report["ready_excluded_by_stage"]),
        "STALE_RUNNING=" + ",".join(report["stale_running_task_ids"]),
        "EXPIRED_ACTIVE_LEASES=" + ",".join(report["expired_active_lease_task_ids"]),
        "BROKER_LOCK_PRESENT=" + str(report["resource_lock"]["present"]).upper(),
        "BROKER_LOCK_HOLDER=" + str(report["resource_lock"]["holder"]),
        "CURRENT_BUILD=" + (report["last_builds"][0]["build_id"] if report["last_builds"] else ""),
        "CURRENT_BUILD_STATE=" + (report["last_builds"][0]["state"] if report["last_builds"] else ""),
        "READY_PREVIEW_ONLY=" + ",".join(report["ready_preview_not_claimability"]),
        "WARNINGS=" + ",".join(report["alerts"]),
        "NO_AUTO_RECOVERY_OR_CLOUD_WAKE=TRUE",
        "NEXT=MAIN_VERIFY_RUNTIME_THEN_LEGAL_" + report['active_stage'] + "_CLAIM",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only actual-stage resume gate; no Main writes")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--db", type=Path, default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        report = inspect(args.root, args.db)
    except (ResumeAuditError, OSError, UnicodeError) as exc:
        print("RESUME_GATE=REFUSED\nERROR=" + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
