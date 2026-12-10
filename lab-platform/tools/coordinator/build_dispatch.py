"""Main dispatch: transaction-bounded admission and existing execution routing.

The entry owns queue selection, grant transactions and dispatch reporting.
The lower broker retains provenance, resource/native observations and settlement.
Only Main invokes this entry; Workers retain their three declarative channels.
No imports from this module are needed by builds or the native runner.
"""
from __future__ import annotations

import build_fingerprint
import build_resources
import build_terminal
import build_recovery
import owned_job_cold_custody as cold_custody
import owned_job_fault_contract as faults

from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import builds as broker


@dataclass
class _DrainOptions:
    root: Path
    db: Path
    dry: bool
    wait_sync: bool
    reap_only: bool
    engineering_selection: Any = None
    ttl: Any = None
    limit: int = 8


@dataclass
class _DrainStats:
    admitted: list[str] = field(default_factory=list)
    stale_ids: list[str] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)
    started: list[str] = field(default_factory=list)
    deferred_left: int = 0
    reaped_n: int = 0
    ghost_n: int = 0
    timeout_n: int = 0
    mem: str = "GREEN"


@dataclass(frozen=True)
class _GrantedBuild:
    row: Any
    command: list[str]
    receipt: Any


def _retired_drain_mode(args):
    """Reject retired producer selections before any queue or native action."""
    if getattr(args, "paid_batch_build_id", None):
        return "OWNED_STANDALONE_REQUIRED:LEGACY_PAID_BATCH"
    if (getattr(args, "observation_build_id", None) is not None
            or getattr(args, "observation_spec_sha256", None) is not None):
        return "OWNED_TYPED_INPUT_REQUIRED:LEGACY_POPEN_OBSERVATION"
    return ""


def cmd_build_drain(args: broker.argparse.Namespace) -> int:
    if not broker.require_main_actor(args, "build_drain"):
        return broker.CLAIM_FAIL
    reason = _retired_drain_mode(args)
    if reason:
        broker.emit_err("BUILD_DRAIN_REFUSED=" + reason)
        return broker.CLAIM_FAIL
    fault_requested = any(getattr(args, name, None) for name in ("owned_job_fault_spec",
        "owned_job_fault_sha256", "owned_job_cold_observer", "owned_job_fault_recover"))
    if fault_requested:
        try:
            root = Path(args.root).resolve()
            selected = broker._owned_engineering_selection(root, Path(args.db), args)
            if getattr(args, "owned_job_fault_recover", False):
                return _recover_owned_fault(args, selected)
            if getattr(args, "owned_job_cold_observer", False):
                api, _protocol = build_fingerprint.owned_runtime(root)
                job = selected["value"]["job"]
                inputs = [api._ordinary_lean_read(root, root / path)[1] for path in
                          api._owned_lean_inputs(job["build_kind"], job["validated_target"])]
                with broker._owned_lean_input_guard(root, inputs):
                    cold_custody.require_current_implementations(root, inputs)
                    return cold_custody.observe_main(root, args, selected)
            if selected["value"]["case"] == faults.MAIN_LOSS:
                broker.os.environ[cold_custody.ENVIRONMENT_KEY]  # Required actual private transport.
        except (ValueError, RuntimeError, OSError, TypeError, KeyError, broker.sqlite3.Error) as exc:
            broker.emit_err("ENGINEERING_FAULT_REFUSED=" + type(exc).__name__ + ":" + str(exc))
            return broker.CLAIM_FAIL
    return _build_drain(args)


def _recover_owned_fault(args, selection):
    """Select one original failed resource interval; reuse existing PREP/DONE."""
    root, db = Path(args.root).resolve(), Path(args.db)
    faults.validate(selection["value"])
    if selection["value"]["case"] != faults.MAIN_LOSS:
        raise ValueError("COLD_RECOVERY_EXACT_CASE")
    job = selection["value"]["job"]
    conn = broker.connect_read_only(db)
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        if row is None or broker.native_records.ordinary_job_context(row) != job:
            raise ValueError("COLD_RECOVERY_ORIGINAL_JOB")
        original = dict(row)
        if row["state"] == "RUNNING":
            observation = broker._owned_lean_resource_observation(root, row, conn=conn)
            if (not observation["resource_terminal"]
                    or observation.get("basis") != "ORIGINAL_COLD_MAIN_AND_RUNNER_WAITS"):
                raise ValueError("COLD_RECOVERY_HOLD:" + observation["reason"])
        elif row["state"] != "FAILED":
            raise ValueError("COLD_RECOVERY_TERMINAL_STATE")
    finally:
        conn.close()
    if original["state"] == "RUNNING":
        with broker.lean_lock.native_slot_transition(broker.lean_resource_lock_path(root)):
            conn = broker.connect(db, root)
            try:
                broker.begin_immediate(conn)
                current = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
                if current is None or dict(current) != original:
                    raise ValueError("COLD_RECOVERY_ORIGINAL_ROW_CHANGED")
                if not build_terminal._owned_lean_prepare_resource_failure(conn, root, current,
                        observation["actual_supervisor_exit_code"],
                        "CONTROLLED_MAIN_LOSS_ORIGINAL_HANDLES_RESOURCE_ONLY"):
                    raise ValueError("COLD_RECOVERY_EVIDENCE_HOLD")
                conn.execute("COMMIT")
            except BaseException:
                broker.rollback(conn)
                raise
            finally:
                conn.close()
    completed = build_terminal.complete_resource_failure(root, db, job["build_id"])
    if completed is None:
        raise ValueError("COLD_RECOVERY_ORIGINAL_PREP_REQUIRED")
    broker.emit("OWNED_JOB_COLD_RESOURCE_FAILURE_COMPLETION=" +
                broker.json.dumps(completed, ensure_ascii=True))
    return 0


def _drain_options(args):
    reason = _retired_drain_mode(args)
    if reason:
        broker.emit_err("BUILD_DRAIN_REFUSED=" + reason)
        return None
    options = _DrainOptions(
        root=Path(args.root), db=Path(args.db),
        dry=bool(getattr(args, "dry_run", False)),
        wait_sync=bool(getattr(args, "wait", False)),
        reap_only=bool(getattr(args, "reap_only", False)))
    if not options.wait_sync and not (options.dry or options.reap_only):
        broker.emit_err("BUILD_DRAIN_REFUSED=OWNED_SYNCHRONOUS_EXECUTION_REQUIRED")
        return None
    try:
        options.engineering_selection = broker._owned_engineering_selection(options.root.resolve(), options.db, args)
    except Exception as exc:
        broker.emit_err("ENGINEERING_PREACK_REFUSED=" + type(exc).__name__ + ":" + str(exc))
        return None
    options.ttl = build_recovery.broker_wall_budget(options.root, getattr(args, "timeout", None))
    broker.emit(f"DRAIN_WAIT={'TRUE' if options.wait_sync else 'FALSE'}")
    broker.emit(f"BUILD_TIMEOUT_S={options.ttl if options.ttl is not None else 'NONE'}")
    options.limit = int(getattr(args, "limit", 8) or 8)
    return options


def _prepare_requests(options):
    if options.engineering_selection is None and not options.dry:
        try:
            for completed in build_terminal.resume_resource_failures(options.root, options.db):
                broker.emit("OWNED_JOB_RESOURCE_FAILURE_COMPLETION=" + broker.json.dumps(completed, ensure_ascii=True))
        except Exception as exc:
            broker.emit_err("OWNED_JOB_RESOURCE_FAILURE_RETIREMENT_HOLD=" + str(exc))
            return False
    if options.engineering_selection is None and not options.dry and not options.reap_only:
        ingestion_results = broker.ingest_pending_build_requests(options.root, options.db, options.limit)
        for item in ingestion_results:
            rid = str(item.get("request_id") or "")
            status = str(item.get("status") or "")
            if status in {"INGESTED", "ALREADY_INGESTED", "COALESCED", "REUSED"}:
                broker.emit(f"BUILD_REQUEST_INGESTED={rid}")
                if item.get("build_id"):
                    broker.emit(f"BUILD_REQUEST_BUILD_ID={item['build_id']}")
                if status in {"COALESCED", "REUSED"}:
                    broker.emit(f"BUILD_REQUEST_{status}={rid}")
                    broker.emit(f"REASON={item.get('reason') or ''}")
            elif status == "REQUEST_ONLY":
                broker.emit(f"BUILD_REQUEST_REQUEST_ONLY={rid}")
                broker.emit(f"REASON={item.get('reason') or 'MAIN_DECISION_REQUIRED'}")
            else:
                broker.emit(f"BUILD_REQUEST_REFUSED={rid}")
                broker.emit(f"REASON={item.get('reason') or 'BUILD_REQUEST_SCHEMA_INVALID'}")
                for error in list(item.get("errors") or [])[:12]:
                    broker.emit("BUILD_REQUEST_ERROR=" + str(error))
    return True


def _select_candidates(options, stats):
    """First transaction: reaping, selection or a read-only execution plan."""
    should_reap = options.reap_only or (options.engineering_selection is None and not options.dry)
    with (build_terminal.prepare_finished_builds(options.root, options.db) if should_reap else nullcontext()):
        conn = broker.connect(options.db, options.root)
        try:
            broker.begin_immediate(conn)
            broker.apply_memory_tick(conn, options.root)
            if options.reap_only:
                stats.reaped_n, stats.ghost_n, stats.timeout_n = build_recovery.reap_finished_and_sweep_ghosts(
                    conn, options.root, options.db, timeout_s=options.ttl, recover_timeout_locks=not options.dry
                )
                conn.execute("COMMIT")
                if not options.dry:
                    build_terminal.resume_resource_failures(options.root, options.db)
                broker.emit(f"MEMORY_STATE={broker.memory_state(options.root, conn)}")
                broker.emit("DRAIN_MODE=REAP_ONLY")
                broker.emit(f"REAPED_N={stats.reaped_n}")
                broker.emit(f"GHOST_MARKED_N={stats.ghost_n}")
                broker.emit(f"TIMEOUT_N={stats.timeout_n}")
                broker.emit("ADMITTED_N=0")
                broker.emit("NOTE=reconcile RUNNING jobs and verified terminal/timeout BUILD locks; no queued job is admitted or started")
                return None, 0
            if options.engineering_selection is None and not options.dry:
                stats.reaped_n, stats.ghost_n, stats.timeout_n = build_recovery.reap_finished_and_sweep_ghosts(
                    conn, options.root, options.db, timeout_s=options.ttl
                )
            stats.mem = broker.memory_state(options.root, conn)
            if not options.dry:
                if options.engineering_selection is not None:
                    conn.execute("UPDATE builds SET state='QUEUED' WHERE state='DEFERRED' AND build_id=?",
                                 (options.engineering_selection["value"]["job"]["build_id"],))
                else:
                    conn.execute(
                        "UPDATE builds SET state='QUEUED' WHERE state='DEFERRED' AND class IN ('B1','B2','B3')"
                    )
            if options.engineering_selection is not None:
                candidates = list(conn.execute(
                    "SELECT * FROM builds WHERE state IN ('QUEUED','DEFERRED') AND build_id=?",
                    (options.engineering_selection["value"]["job"]["build_id"],)))
                if len(candidates) != 1:
                    conn.execute("COMMIT")
                    broker.emit_err("ENGINEERING_PREACK_REFUSED=SELECTED_BUILD_NOT_QUEUED")
                    return None, broker.CLAIM_FAIL
            else:
                candidates = list(
                    conn.execute(
                        "SELECT * FROM builds WHERE state IN ('QUEUED','DEFERRED') "
                        "ORDER BY created_at ASC"
                    )
                )
            if options.dry:
                plan_ids: list[str] = []
                for row in candidates:
                    cls = str(row["class"] or "").upper()
                    if broker._owned_engineering_build(row):
                        if options.engineering_selection is None:
                            broker.emit(f"ENGINEERING_PREACK_SELECTION_REQUIRED={row['build_id']}")
                            continue
                        broker._owned_engineering_validate_selection(options.root, conn, row, options.engineering_selection)
                    _command, policy_reason = broker.build_job_execution_command(conn, options.root, row)
                    if policy_reason:
                        broker.emit(f"BUILD_EXECUTION_POLICY_REFUSED={row['build_id']}:{policy_reason}")
                        continue
                    runtime_reason = broker.b3_runtime_block_reason(conn, row)
                    if runtime_reason:
                        broker.emit(f"BUILD_ADMISSION_REFUSED={row['build_id']}:{runtime_reason}")
                        continue
                    if not broker.can_admit_new_compile(cls, stats.mem, root=options.root):
                        stats.deferred_left += 1
                        continue
                    resource_preflight = broker._resource_preflight(options.root, row)
                    if not resource_preflight["allowed"]:
                        stats.deferred_left += 1
                        broker.emit(f"BUILD_RESOURCE_DEFERRED={row['build_id']}:{resource_preflight.get('reason')}")
                        continue
                    reason = build_fingerprint.revalidate_build_job(conn, options.root, row)
                    if reason:
                        broker.emit(f"{reason}={row['build_id']}")
                        continue
                    if not broker.can_grant_build(conn, cls, broker.get_capacity(conn, options.root)):
                        continue
                    if len(plan_ids) >= max(1, options.limit):
                        break
                    plan_ids.append(str(row["build_id"]))
                conn.execute("COMMIT")
                broker.emit(f"MEMORY_STATE={stats.mem}")
                broker.emit("DRAIN_MODE=DRY_RUN")
                broker.emit(f"PLAN_N={len(plan_ids)}")
                broker.emit(f"PLAN={','.join(plan_ids)}")
                broker.emit("ADMITTED_N=0")
                broker.emit("ADMITTED=")
                broker.emit(f"DEFERRED_N={stats.deferred_left}")
                broker.emit("NOTE=dry-run/build-plan does not mark RUNNING and does not exec")
                return None, 0
            conn.execute("COMMIT")
        except Exception:
            broker.rollback(conn)
            raise
        finally:
            conn.close()
        return candidates, None


def _admission_policy(conn, options, stats, row, bid):
    """Keep all refusal writes and COMMITs inside the original row transaction."""
    cls = str(row["class"] or "").upper()
    command, policy_reason = broker.build_job_execution_command(conn, options.root, row)
    if policy_reason or command is None:
        broker.mark_build_execution_refused(
            conn, options.root, row,
            policy_reason or "BUILD_EXECUTION_POLICY_REFUSED:COMMAND_MISSING",
        )
        broker.emit(f"BUILD_EXECUTION_POLICY_REFUSED={bid}")
        broker.emit("BUILD_STATE=PARKED")
        broker.emit("REASON=" + (policy_reason or "COMMAND_MISSING"))
        conn.execute("COMMIT")
        return None
    runtime_reason = broker.b3_runtime_block_reason(conn, row)
    if runtime_reason:
        conn.execute(
            "UPDATE builds SET state='DEFERRED', admission_status='DEFERRED', "
            "refusal_reason=? WHERE build_id=?",
            (runtime_reason, bid),
        )
        broker.record_build_admission(
            conn,
            options.root,
            build_id=bid,
            trigger_type=str(row["trigger_type"] or ""),
            checkpoint_ref=str(row["checkpoint_ref"] or ""),
            status="REFUSED",
            reason=runtime_reason,
            content_key=str(row["content_key"] or ""),
        )
        broker.emit(f"BUILD_ADMISSION_REFUSED={bid}")
        broker.emit("REASON=" + runtime_reason)
        conn.execute("COMMIT")
        return None
    if not broker.can_admit_new_compile(cls, stats.mem, root=options.root):
        stats.deferred_left += 1
        conn.execute("COMMIT")
        return None
    resource_preflight = broker._resource_preflight(options.root, row)
    if not resource_preflight["allowed"]:
        stats.deferred_left += 1
        conn.execute("UPDATE builds SET state='DEFERRED', admission_status='DEFERRED', "
                     "refusal_reason=? WHERE build_id=?",
                     ("ENV_RESOURCE_FAILURE:" + str(resource_preflight.get("reason")), bid))
        broker.emit_event(conn, "PROGRESS", task_id=row["task_id"] or "",
            run_id=row["run_id"] or "", build_id=bid, root=options.root,
            payload={"kind": "BUILD_RESOURCE_DEFERRED", "observation": resource_preflight,
                     "process_started": False, "tokens_acquired": False})
        broker.emit(f"BUILD_RESOURCE_DEFERRED={bid}:{resource_preflight.get('reason')}")
        conn.execute("COMMIT")
        return None
    reason = build_fingerprint.revalidate_build_job(conn, options.root, row)
    if reason:
        conn.execute(
            "UPDATE builds SET state=?, tokens=0, finished_at=? WHERE build_id=?",
            (reason, broker.now_iso(), bid),
        )
        broker.emit_event(
            conn,
            "PROGRESS",
            task_id=row["task_id"] or "",
            run_id=row["run_id"] or "",
            build_id=bid,
            payload={"reason": reason, "class": cls},
            root=options.root,
        )
        stats.stale_ids.append(bid)
        broker.emit(f"{reason}={bid}")
        conn.execute("COMMIT")
        return None
    if broker.bnc is not None:
        stored_key = str(row["content_key"] or "")
        if stored_key:
            hit = broker.bnc.should_refuse(conn, stored_key)
            if hit is not None:
                broker.bnc.record_refuse(conn, stored_key)
                conn.execute(
                    "UPDATE builds SET state='REFUSED', tokens=0, finished_at=?, "
                    "exit_code=? WHERE build_id=?",
                    (broker.now_iso(), broker.CLAIM_FAIL, bid),
                )
                broker.emit(f"BUILD_REFUSED={bid}")
                broker.emit("REASON=NEG_CACHE_UNCHANGED_FAIL")
                broker.emit(f"FAIL_CLASS={hit['fail_class']}")
                conn.execute("COMMIT")
                return None
    cap = broker.get_capacity(conn, options.root)
    if not broker.can_grant_build(conn, cls, cap):
        conn.execute("COMMIT")
        return None
    return cls, command, cap


def _commit_grant(conn, options, stats, row, bid, admission):
    """Acquire the one lock and durably grant before returning a launch subject."""
    cls, command, cap = admission
    tokens = broker.class_cost(cls, cap)
    exclusive = 1 if cls == "B3" else 0
    # M09: VERIFY and BUILD share the single-path Lean resource lock.
    if not build_resources.acquire_lean_resource_lock(options.root, holder=f"BUILD:{bid}:{cls}"):
        conn.execute("COMMIT")
        broker.emit(f"BUILD_DEFERRED={bid}")
        broker.emit("REASON=LEAN_RESOURCE_LOCK_BUSY")
        return None, None
    grant_receipt = build_resources.acquired_lean_resource_receipt(options.root, f"BUILD:{bid}:{cls}")
    if grant_receipt is None:
        conn.execute("COMMIT")
        broker.emit(f"BUILD_DEFERRED={bid}")
        broker.emit("REASON=LEAN_RESOURCE_LOCK_RECEIPT_UNAVAILABLE")
        return None, None
    try:
        conn.execute(
            "UPDATE builds SET state='RUNNING', tokens=?, exclusive=?, started_at=? "
            "WHERE build_id=?",
            (tokens, exclusive, broker.now_iso(), bid),
        )
        if cls == "B3":
            broker.refresh_full_waiting(conn)
        broker.emit_event(
            conn, "BUILD_GRANTED",
            task_id=row["task_id"] or "", run_id=row["run_id"] or "",
            build_id=bid,
            agent="main",
            payload={"class": cls, "tokens": tokens, "drain": True,
                     "resource_lock_receipt": grant_receipt,
                     "ordinary_execution_protocol": "OWNED_JOB_PRODUCTION_PROTOCOL_V1",
                     "ordinary_runner_mode": "BUILD_RUNNER_ORDINARY_LEAN_V3"},
            root=options.root,
        )
        conn.execute("COMMIT")
    except Exception:
        # No child launch occurred; only this acquisition may be released.
        build_resources.release_lean_resource_lock(options.root, grant_receipt)
        raise
    stats.admitted.append(bid)
    return _GrantedBuild(row, list(command), grant_receipt), None


def _admit_candidate(options, stats, bid):
    conn = broker.connect(options.db, options.root)
    try:
        broker.begin_immediate(conn)
        broker.apply_memory_tick(conn, options.root)
        stats.mem = broker.memory_state(options.root, conn)
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None or str(row["state"] or "") not in {"QUEUED", "DEFERRED"}:
            conn.execute("COMMIT")
            return None, None
        if broker._owned_engineering_build(row):
            if options.engineering_selection is None:
                conn.execute("COMMIT")
                broker.emit(f"ENGINEERING_PREACK_SELECTION_REQUIRED={bid}")
                return None, None
            broker._owned_engineering_validate_selection(options.root, conn, row, options.engineering_selection)
        elif options.engineering_selection is not None:
            conn.execute("COMMIT")
            broker.emit_err("ENGINEERING_PREACK_REFUSED=SELECTED_ORDINARY_TASK")
            return None, broker.CLAIM_FAIL
        admission = _admission_policy(conn, options, stats, row, bid)
        if admission is None:
            return None, None
        return _commit_grant(conn, options, stats, row, bid, admission)
    except Exception:
        broker.rollback(conn)
        raise
    finally:
        conn.close()


def _execute_granted(options, stats, grant):
    bid = str(grant.row["build_id"])
    # The command was built and checked from the fresh DB row above.  Do
    # not re-read an arbitrary argv from the historical row after the
    # admission decision.
    argv = list(grant.command or [])
    ckey, fp, fingerprint_error = build_fingerprint.observe_job_fingerprint(options.root, grant.row)
    strict_result = broker._ordinary_lean_run_admitted(options.root, options.db, grant.row, argv, ckey, fp, fingerprint_error,
        wait_sync=options.wait_sync, observation_request=None,
        acquisition_receipt=grant.receipt, engineering_selection=options.engineering_selection)
    if strict_result["handoff"]:
        stats.started.append(bid)
    if type(strict_result["actual_supervisor_exit_code"]) is int:
        stats.executed.append(bid)
    broker._ordinary_lean_emit_result(bid, ckey, strict_result)
    return








def _finish_drain(options, stats):
    broker.emit(f"MEMORY_STATE={stats.mem}")
    broker.emit("DRAIN_MODE=EXEC")
    broker.emit(f"DRAIN_WAIT={'TRUE' if options.wait_sync else 'FALSE'}")
    broker.emit(f"ADMITTED_N={len(stats.admitted)}")
    broker.emit(f"ADMITTED={','.join(stats.admitted)}")
    broker.emit(f"STARTED_N={len(stats.started)}")
    broker.emit(f"EXECUTED_N={len(stats.executed)}")
    broker.emit(f"REAPED_N={stats.reaped_n}")
    broker.emit(f"GHOST_MARKED_N={stats.ghost_n}")
    broker.emit(f"TIMEOUT_N={stats.timeout_n}")
    broker.emit(f"STALE_N={len(stats.stale_ids)}")
    broker.emit(f"DEFERRED_N={stats.deferred_left}")
    broker.emit(
        "NOTE=execution requires --wait and the current standalone owned B1/B2 protocol; "
        "terminal accounting uses original exit and Job evidence"
    )
    return 0



def _build_drain(args):
    if not broker.require_main_actor(args, "build_drain"):
        return broker.CLAIM_FAIL
    options = _drain_options(args)
    if options is None:
        return broker.CLAIM_FAIL
    stats = _DrainStats()
    if not _prepare_requests(options):
        return broker.CLAIM_FAIL
    candidates, finished = _select_candidates(options, stats)
    if finished is not None:
        return finished
    if options.engineering_selection is None:
        build_terminal.resume_resource_failures(options.root, options.db)
    for row in candidates:
        if len(stats.admitted) >= max(1, options.limit):
            break
        grant, finished = _admit_candidate(options, stats, str(row["build_id"]))
        if finished is not None:
            return finished
        if grant is not None:
            _execute_granted(options, stats, grant)
    return _finish_drain(options, stats)
