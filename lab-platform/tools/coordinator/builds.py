#!/usr/bin/env python3
"""Main build broker: declarative intent admission, canonical classification, queue and execution evidence.

OWNED: declarative worker intent validation (build kind and target only, never argv nor a
       caller chosen resource class), canonical build policy with Main-exclusive full B3,
       coalescing, content fingerprints, lease binding, queue, execution guards,
       shell=False Lean execution and real terminal observations, build provenance.
FORBIDDEN: release and thaw semantics, literature/proof-route judgement, task
           lifecycle transitions beyond build provenance, policy parsing, CLI wiring,
           drain orchestration (owned by build_dispatch).
"""

from __future__ import annotations
import build_resource_native as resource_native
import build_records

from build_fingerprint import (
    checked_intent_policy as _checked_intent_policy,
    content_fingerprint_for_build,
    current_job_fingerprint,
    direct_leaf_provider as _direct_leaf_api,
    fingerprint_is_bound as _content_fingerprint_is_bound,
    main_build_target,
    main_source_fingerprint,
    main_task_scope,
    observe_job_fingerprint as _observe_current_job_fingerprint,
    ordinary_runtime as _ordinary_lean_api,
    owned_runtime as _owned_lean_api,
    revalidate_build_job,
)
from build_terminal import _terminal_evidence_references, prepare_executed_build as _prepare_executed_build, complete_resource_failure as _owned_lean_complete_resource_failure, resume_resource_failures as _owned_lean_resume_resource_failures, _owned_lean_terminal_observation, terminal_observation as _ordinary_lean_terminal_observation, _ordinary_lean_terminal_observation_v2, finalize_executed_build
from build_records import (
    build_exit_path,
    read_build_exit_file,
)
from build_resources import acquire_lean_resource_lock, release_lean_resource_lock
from build_resources import acquired_lean_resource_receipt as _acquired_lean_resource_receipt


import owned_job_fault_contract as faults
import owned_job_cold_custody as cold_custody
from build_resources import (
    _terminal_lock_pid_state,
    _main_killed_windows_process_inventory,
    _main_killed_workload_absence,
)
from build_intent_policy import _direct_leaf_target, build_intent_to_command, build_policy, _recorded_build_policy
from owned_build_authority import _owned_lean_authority_snapshot, _owned_lean_verify_ack
from build_neg_cache import BuildFingerprintError
from certification_scope import scoped_command_reason as _scoped_command_reason
import self0_execution_contract as self0_contract
from self0_execution_contract import _SELF0_TARGET, _self0_command
from p02_four_parent_runner_r12121 import _self0_api

# Retained public historical pin; current legacy source identity has its own generation.
_SELF0_R12121_RUNNER_SHA256 = self0_contract._SELF0_R12121_RUNNER_SHA256


from core import Any, BUILD_COMMAND_ORIGINS, BUILD_COMMAND_TEMPLATE_VERSION, BUILD_INTENT_KINDS, BUILD_POLICY_VERSION, BUILD_REUSE_WINDOW_S, BUILD_TRIGGER_TYPES, CLAIM_FAIL, Optional, Path, PolicyError, Sequence, TREE_HEALTH_META, age_seconds, argparse, datetime, emit, emit_err, hashlib, json, now_iso, os, parse_iso, re, require_main_actor, root_relative_path, sqlite3, subprocess, sys, time, timezone, uuid

from build_input_guards import _owned_lean_data_api, _owned_lean_artifact_directories, _owned_lean_command_profile, _owned_lean_header_binding, _owned_lean_header_workspace, _owned_lean_input_guard, _owned_lean_manifest_binding, _owned_lean_publication_scope, lean_resource_lock_path

import owned_native_records as native_records
import build_intent_policy as intent
from owned_native_records import (
    _ordinary_lean_paths, _owned_lean_paths, _main_killed_json_object,
    _owned_lean_ack_event, _original_build_lock_receipt, _owned_lean_decode_state,
)
from owned_job_evidence import read_resource_interval as _owned_lean_resource_observation

import full_build_guard_r12 as scope_guard
import build_request_queue as request_queue
from build_records import refresh_full_waiting, make_target_key, canonical_build_intent_key, record_build_admission, allocate_unique_build_id, build_cancel_binding, cmd_build_queue, _execution_guard_request_provenance, mark_build_execution_refused, inspect_build_request_record, record_project_validation_request, coalesced_build_request, record_ingested_build_request
from build_request_protocol import build_request_receipt_path, read_build_request_file, source_fingerprint_for_intent
import leaf_command_profile as leaf_commands
import certification_scope as leaf_scope
import leaf_compilation_evidence as explicit_leaf
import native_data_contracts as data_contracts
from build_task_scope import (
    SCIENCE_TASK, science_build_scope as r128_science_build_scope,
    current_task_context as _r14_task_scope_context,
)
import build_neg_cache as bnc
import build_resources as resources
import lean_resource_lock as lean_lock
import performance_resource_scheduling_r122 as perf_resources
from build_reuse import qualified_build_pass, strict_reusable_module_build
from basis_replay import REPLAY_KIND, REPLAY_TAG


from worker_protocol import (validate_worker_request_target, task_scope_allows_build)
from leases import (
    drop_leases_for_task,
    drop_orphan_leases,
    is_heartbeat_stale,
    release_detached_held_slots,
    release_held_slots,
)
from policy import (
    apply_memory_tick, can_admit_new_compile, load_policy, memory_state, policy_flag,
    resolve_build_timeout_s,
)
from store import begin_immediate, can_grant_build, class_cost, connect, connect_read_only, emit_event, get_capacity, get_stale_seconds, meta_get, production_lease_count, rollback
from task_state import clear_runtime
from build_resource_native import (
    kill_pid,
    poll_pid_exit,
)


















import build_task_scope as _static_build_task_scope
import frontier_authority as _static_frontier_authority
import stage_policy as _static_stage_policy
import theorem_tree_leaf as _static_theorem_tree_leaf

def _resource_preflight(root, row):
    kind, target = str(row["build_kind"]), str(row["validated_target"])
    if kind == "LEAN_FRESH_ARTIFACT" and target == _SELF0_TARGET:
        return _self0_api(root).preflight(root, kind, target)
    if _direct_leaf_target(kind, target):
        return _direct_leaf_api().preflight(root, kind, target)
    return resources.preflight(root, kind, target)


def fail_builds_for_run(conn: sqlite3.Connection, run_id: str) -> None:
    rows = conn.execute(
        "SELECT * FROM builds "
        "WHERE run_id=? AND state IN ('QUEUED','RUNNING')",
        (run_id,),
    ).fetchall()
    ts = now_iso()
    for r in rows:
        if r["state"] == "RUNNING":
            # A granted ordinary build can already own its resource lock before
            # the controller commits a supervisor PID. Only the broker settles it.
            if intent.ordinary_monitored(r):
                emit_err("ORDINARY_LEAN_V2_STALE_RUN_RETAINED=" + r["build_id"])
                continue
            kill_pid(r["pid"])
        conn.execute(
            "UPDATE builds SET state='FAILED', tokens=0, finished_at=?, exit_code=? WHERE build_id=?",
            (ts, -9, r["build_id"]),
        )


def sweep_stale(
    conn: sqlite3.Connection,
    root: Path,
    *,
    requeue_marked: bool = False,
    include_main_inline: bool = False,
) -> tuple[int, int, list[str]]:
    """Recover expired worker tasks; Main logical work needs explicit recovery.

    Passive sync/claim/start cannot infer Main task death from heartbeat age.
    Explicit recover/status --sweep-stale may include MAIN_INLINE holders.

    If requeue_marked, only those just marked return to READY (historical STALE
    stays quarantined until ``recover --requeue``). Caller must be in a write txn.
    Returns (marked, requed, marked_task_ids).
    """
    stale_s = get_stale_seconds(conn, root)
    rows = conn.execute(
        "SELECT * FROM tasks WHERE state IN ('CLAIMED','RUNNING')"
    ).fetchall()
    marked_ids: list[str] = []
    for row in rows:
        if str(row["owner_role"] or "") == "MAIN_INLINE" and not include_main_inline:
            continue
        if not is_heartbeat_stale(row, stale_s):
            continue
        run_id = row["owner_run_id"]
        conn.execute(
            "UPDATE tasks SET state='STALE' WHERE task_id=?",
            (row["task_id"],),
        )
        drop_leases_for_task(conn, row["task_id"])
        release_held_slots(
            conn,
            task_id=row["task_id"],
            run_id=str(run_id or ""),
            root=root,
            reason="sweep_stale",
        )
        if run_id:
            fail_builds_for_run(conn, run_id)
        marked_ids.append(row["task_id"])
        emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=str(run_id or ""),
            agent="main", payload={"kind": "TASK_STALE_RECLAIM",
                "previous_state": row["state"], "owner_role": row["owner_role"],
                "previous_heartbeat": row["heartbeat"], "claimed_at": row["claimed_at"],
                "stale_seconds": stale_s, "explicit_main_recovery": include_main_inline,
                "requeue_requested": requeue_marked}, root=root)
    drop_orphan_leases(conn)
    release_detached_held_slots(conn, root)
    requed = 0
    if requeue_marked:
        for tid in marked_ids:
            clear_runtime(conn, tid, "READY", root=root)
            requed += 1
    refresh_full_waiting(conn)
    return len(marked_ids), requed, marked_ids

def cmd_recover(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "recover"):
        return CLAIM_FAIL
    conn = connect(Path(args.db), Path(args.root))
    try:
        begin_immediate(conn)
        stale_s = get_stale_seconds(conn, Path(args.root))
        marked, _requed, _ids = sweep_stale(conn, Path(args.root), requeue_marked=False, include_main_inline=True)
        requed = 0
        if args.requeue:
            qrows = conn.execute("SELECT task_id FROM tasks WHERE state='STALE'").fetchall()
            for r in qrows:
                clear_runtime(conn, r["task_id"], "READY", root=Path(args.root))
                requed += 1
        refresh_full_waiting(conn)
        conn.execute("COMMIT")
        emit(f"RECOVER_OK STALE_MARKED={marked} REQUEUED={requed} STALE_SECONDS={stale_s}")
        return 0
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()






# T05: verification_scope and resource_class are independent axes.

























def _ordinary_lean_absent(paths: dict[str, Path]) -> None:
    for path in paths.values():
        if path.resolve() != path or os.path.lexists(path):
            raise PolicyError("ORDINARY_LEAN_V2:PREEXISTING_EVIDENCE:" + path.name)


def _ordinary_lean_write(api, root: Path, path: Path, value: dict, *, compact=False) -> dict:
    # Preserve protocol/digest encodings by default. The resource terminal can
    # use a lossless compact wire form; its consumers bind actual file bytes.
    payload = ((json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                + "\n").encode("utf-8") if compact else api._ordinary_lean_bytes(value))
    api._ordinary_lean_need(len(payload) < 30000, "CONTROL_RECEIPT_SIZE_LIMIT")
    api._ordinary_lean_persist(path, payload, {"created": False})
    raw, binding = api._ordinary_lean_read(root, path, 262144)
    api._ordinary_lean_need(raw == payload, "CONTROLLER_WRITE_READBACK")
    return binding










































_OWNED_ENGINEERING_SPEC_SCHEMA = "OWNED_JOB_PREACK_REVOCATION_SPEC_V1"
_OWNED_ENGINEERING_HANDSHAKE_SECONDS = 5.0


def _owned_engineering_build(row):
    stage_policy = _static_build_task_scope
    return (stage_policy.native_engineering_task(str(row["task_id"] or ""))
            or stage_policy.native_engineering_target(str(row["validated_target"] or "")))


def _owned_engineering_paths(root, selection):
    parent = Path(selection["value"]["job"]["validated_target"]).parent
    return {key: Path(root) / parent / ("engineering." + suffix + ".json") for key, suffix in (
        ("armed", "preack.armed"), ("released", "release.observed"), ("refused", "authority.rejected"))}


def _owned_engineering_selection(root, db, args):
    """Select one real worker-ingested B1; this function never grants or spawns."""
    path = getattr(args, "owned_preack_revocation_spec", None)
    digest = getattr(args, "owned_preack_revocation_sha256", None)
    fault_path = getattr(args, "owned_job_fault_spec", None)
    fault_digest = getattr(args, "owned_job_fault_sha256", None)
    post_go = fault_path is not None or fault_digest is not None
    if post_go:
        if path is not None or digest is not None:
            raise PolicyError("ENGINEERING_MUTUALLY_EXCLUSIVE_SELECTIONS")
        path, digest = fault_path, fault_digest
    if path is None and digest is None:
        if any(getattr(args, key, False) for key in ("owned_job_cold_observer", "owned_job_fault_recover")):
            raise PolicyError("ENGINEERING_EXACT_SPEC_REQUIRED")
        return None
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(type(path) is str and type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest),
         "ENGINEERING_EXACT_SPEC_REFERENCE_REQUIRED")
    need(getattr(args, "wait", False) is True and type(getattr(args, "limit", None)) is int
         and args.limit == 1
         and not any(getattr(args, name, None) for name in (
             "reap_only", "paid_batch_build_id", "observation_build_id", "observation_spec_sha256")),
         "ENGINEERING_SYNCHRONOUS_EXACT_SINGLE_SELECTION")
    protocol.reference({"path": path, "bytes": 0, "sha256": digest})
    raw, reference = api._ordinary_lean_read(root, Path(root) / path, 65536)
    need(reference["sha256"] == digest, "ENGINEERING_SPEC_BYTES_CHANGED")
    value = api._ordinary_lean_json(raw.decode("utf-8"))
    need(type(value) is dict and set(value) == {
        "schema", "case", "job", "owner", "nonce", "proof_kind", "mathematical_pass"}
        | ({"resource_limit"} if post_go else set()), "ENGINEERING_SPEC_FIELDS")
    stage_policy = _static_build_task_scope
    if post_go:
        faults.validate(value)
    need((post_go or (value["schema"] == _OWNED_ENGINEERING_SPEC_SCHEMA
         and value["case"] == stage_policy.NATIVE_ENGINEERING_CASE))
         and value["proof_kind"] == "NONE" and value["mathematical_pass"] is False
         and type(value["nonce"]) is str and re.fullmatch("[0-9a-f]{32}", value["nonce"]),
         "ENGINEERING_ONLY_PREACK_OWNER_RELEASE")
    protocol.validate_job(value["job"])
    job, owner = value["job"], value["owner"]
    need(_owned_engineering_build(job) and job["class"] == "B1" and job["build_kind"] == "LEAN_FILE"
         and job["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
         and job["source_fingerprint"] == (faults.SOURCE_SHA if post_go else stage_policy.NATIVE_ENGINEERING_SOURCE_SHA),
         "ENGINEERING_REAL_WORKER_FIXED_TARGET")
    need(type(owner) is dict and set(owner) == protocol.OWNER_FIELDS
         and owner["owner_role"] == "CHILD_WORKER"
         and (post_go or owner["admission_transaction_id"] == "")
         and type(owner["fencing_generation"]) is int
         and owner["fencing_generation"] >= (0 if post_go else 1)
         and all(owner[k] == job[k] and type(owner[k]) is str and owner[k]
                 for k in ("task_id", "run_id", "worker_id", "lease_id")),
         "ENGINEERING_ACTUAL_POSITIVE_FENCE_OWNER")
    need(path == (faults.spec_path(job) if post_go else
                  str(Path(job["validated_target"]).parent.as_posix()) + "/preack-revocation.spec.json"),
         "ENGINEERING_SPEC_TASK_DIRECTORY")
    selected = {"value": value, "reference": reference}
    observer = bool(getattr(args, "owned_job_cold_observer", False))
    recover = bool(getattr(args, "owned_job_fault_recover", False))
    need(not observer or (post_go and value["case"] == faults.MAIN_LOSS and not recover),
         "EXACT_COLD_OBSERVER_ONLY")
    need(not recover or (post_go and value["case"] == faults.MAIN_LOSS), "EXACT_COLD_RECOVERY_ONLY")
    fresh_paths = cold_custody.paths(root, job) if post_go else _owned_engineering_paths(root, selected)
    need(recover or not any(os.path.lexists(p) for p in fresh_paths.values()),
         "ENGINEERING_FRESH_CONTROL_EVIDENCE")
    conn = connect_read_only(Path(db))
    try:
        conn.execute("BEGIN")
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        if recover:
            need(row is not None and native_records.ordinary_job_context(row) == job
                 and row["state"] in {"RUNNING", "FAILED"}, "COLD_RECOVERY_ORIGINAL_ROW")
        else:
            _owned_engineering_validate_selection(root, conn, row, selected)
        conn.execute("COMMIT")
    finally:
        conn.close()
    return selected


def _owned_engineering_validate_selection(root, conn, row, selection):
    """Recheck a selected official queued row before taking its BUILD lock."""
    stage_policy = _static_stage_policy
    current_owner_binding = _static_frontier_authority.current_owner_binding
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(type(selection) is dict and set(selection) == {"value", "reference"},
         "ENGINEERING_EXPLICIT_MAIN_SELECTION_REQUIRED")
    value, reference = selection["value"], selection["reference"]
    job = value["job"]
    need(row is not None and _owned_engineering_build(row)
         and native_records.ordinary_job_context(row) == job and row["state"] in {"QUEUED", "DEFERRED"}
         and type(row["tokens"]) is int and row["tokens"] == 0 and row["pid"] is None
         and row["exit_code"] is None and not row["started_at"], "ENGINEERING_PRISTINE_QUEUED_ROW")
    need(api._ordinary_lean_read(root, Path(root) / reference["path"], 65536)[1] == reference,
         "ENGINEERING_SPEC_CHANGED_BEFORE_GRANT")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (job["task_id"],)).fetchone()
    need(task is not None and stage_policy.native_engineering_build_scope(
        task, job["validated_target"], job["build_kind"])
        and stage_policy.dispatch_allowed(stage_policy.current_stage(conn, root), root, task),
        "ENGINEERING_COMMITTED_CARD_REQUIRED")
    post_go = value.get("schema") == faults.SCHEMA
    if post_go:
        faults.validate(value, job=job)
        need(faults.case_from_route(task["route_key"]) == value["case"], "FAULT_COMMITTED_CASE")
    source = stage_policy.native_engineering_source(root, task)
    need(source["sha256"] == job["source_fingerprint"], "ENGINEERING_FIXED_SOURCE_FINGERPRINT")
    owner = current_owner_binding(root, conn, job["task_id"], job["run_id"], "")
    need(owner == value["owner"], "ENGINEERING_CURRENT_OWNER_CHANGED")
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (job["task_id"],)).fetchone()
    need((post_go and fence is None and owner["fencing_generation"] == 0)
         or (fence is not None and dict(fence) == {"fencing_generation": owner["fencing_generation"],
                                              "current_attempt_id": owner["attempt_id"]}
         and type(owner["fencing_generation"]) is int and owner["fencing_generation"] > 0),
         "ENGINEERING_REAL_FENCE_ROW_REQUIRED")
    _ordinary_lean_absent(_owned_lean_paths(root, job["build_id"]))


def _owned_engineering_release_observation(root, conn, job, before, event_floor):
    """Read committed cmd_release effects; never write or relabel an event author."""
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(conn.in_transaction and conn.execute("PRAGMA query_only").fetchone()[0] == 1,
         "ENGINEERING_RELEASE_READ_SNAPSHOT")
    rows = conn.execute("SELECT event_id,ts,event_type,task_id,run_id,build_id,agent,payload "
        "FROM events WHERE event_id>? AND task_id=? AND run_id=? ORDER BY event_id",
        (event_floor, job["task_id"], job["run_id"])).fetchall()
    ready, released = [], []
    for row in rows:
        value = _main_killed_json_object(row["payload"])
        if row["event_type"] == "PROGRESS" and value == {"state": "READY"}:
            ready.append(dict(row))
        if row["event_type"] == "SLOT_RELEASE" and value == {"reason": "task_left_live", "n": 1}:
            released.append(dict(row))
    if not ready:
        return None
    need(len(ready) == len(released) == 1 and released[0]["event_id"] < ready[0]["event_id"]
         and all(not event["agent"] and not event["build_id"] for event in ready + released),
         "ENGINEERING_ACTUAL_RELEASE_EVENT_SHAPE")
    task = conn.execute("SELECT state,owner_run_id,claimed_at FROM tasks WHERE task_id=?",
                        (job["task_id"],)).fetchone()
    need(task is not None and dict(task) == {"state": "READY", "owner_run_id": "", "claimed_at": ""},
         "ENGINEERING_RELEASED_TASK_STATE")
    keys = ("task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation",
            "issued_at", "expires_at", "state", "invalidated_at", "invalidation_reason")
    lease = conn.execute("SELECT " + ",".join(keys) + " FROM worker_leases WHERE lease_id=?",
                         (job["lease_id"],)).fetchone()
    need(lease is not None and all(lease[k] == before["lease"][k] for k in keys[:8])
         and lease["state"] == "INVALIDATED" and bool(lease["invalidated_at"])
         and lease["invalidation_reason"] == "task_not_live", "ENGINEERING_REAL_LEASE_INVALIDATION")
    protocol.instant(lease["invalidated_at"])
    old_slot = before["lease"]["host_slot"]
    slot = conn.execute("SELECT o.outbox_id,o.slot_id,o.attempt_id,o.host_actor_id,o.state AS outbox_state,"
        "s.task_id,s.holder,s.state AS slot_state FROM spawn_outbox o JOIN agent_slots s ON s.slot_id=o.slot_id "
        "WHERE o.outbox_id=?", (old_slot["outbox_id"],)).fetchone()
    need(slot is not None and dict(slot) == dict(old_slot, slot_state="RELEASED"),
         "ENGINEERING_ORIGINAL_HOST_SLOT_RELEASED")
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (job["task_id"],)).fetchone()
    need(fence is not None and dict(fence) == before["fence_record"], "ENGINEERING_NO_REPLACEMENT_OWNER")
    need(conn.execute("SELECT COUNT(*) FROM leases WHERE task_id=?", (job["task_id"],)).fetchone()[0] == 0
         and conn.execute("SELECT COUNT(*) FROM worker_leases WHERE task_id=? AND state='ACTIVE'",
                          (job["task_id"],)).fetchone()[0] == 0, "ENGINEERING_RELEASE_ONE_WAY")
    live = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
    need(live is not None and native_records.ordinary_job_context(live) == job
         and all(live[k] == before["build"][k] for k in before["build"]),
         "ENGINEERING_RELEASE_MUST_NOT_SETTLE_BUILD")
    return {"ready_event": ready[0], "slot_release_event": released[0], "task": dict(task),
            "lease": dict(lease), "slot": dict(slot), "fence_record": dict(fence),
            "original_build_unchanged": True}


def _owned_engineering_preack_barrier(root, db, job, state, selection):
    """Bounded permission handshake, with no writer transaction or GO authority.

    An external foreground Main calls the unchanged exact-task release API after
    the armed receipt is durable. This function only observes its committed
    effects. Timeout/EOF/error refuses ACK; it is not a workload runtime limit.
    """
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(selection is not None and selection["value"]["job"] == job
         and state["main_custody_ref"] is not None, "ENGINEERING_NATIVE_CUSTODY_BEFORE_BARRIER")
    conn = connect_read_only(Path(db))
    try:
        need(conn.execute("PRAGMA query_only").fetchone()[0] == 1, "ENGINEERING_QUERY_ONLY_BARRIER")
        conn.execute("BEGIN")
        before = _owned_lean_authority_snapshot(root, conn, job, state["context"]["inputs_before"],
                                               expected_pid=state["supervisor_pid"])
        need(before["owner"] == selection["value"]["owner"]
             and before["owner"] == state["context"]["owner"]
             and before["fence_record"] is not None and before["owner"]["fencing_generation"] > 0,
             "ENGINEERING_OWNER_AT_NATIVE_BARRIER")
        need((protocol.instant(before["lease"]["expires_at"]) - protocol.instant(protocol.utc())).total_seconds()
             > _OWNED_ENGINEERING_HANDSHAKE_SECONDS + 1, "ENGINEERING_LEASE_MARGIN_REQUIRED")
        slot = before["lease"]["host_slot"]
        held = conn.execute("SELECT slot_id FROM agent_slots WHERE state='HELD' AND (task_id=? OR holder=?)",
                            (job["task_id"], job["run_id"])).fetchall()
        need(len(held) == 1 and held[0]["slot_id"] == slot["slot_id"],
             "ENGINEERING_RELEASE_MUST_OWN_ONLY_THIS_SLOT")
        event_floor = conn.execute("SELECT COALESCE(MAX(event_id),0) FROM events").fetchone()[0]
        conn.execute("COMMIT")
    finally:
        conn.close()
    ref = selection["reference"]
    need(api._ordinary_lean_read(root, Path(root) / ref["path"], 65536)[1] == ref,
         "ENGINEERING_SPEC_CHANGED_AT_NATIVE_BARRIER")
    paths = _owned_engineering_paths(root, selection)
    armed = _ordinary_lean_write(api, root, paths["armed"], {
        "schema": "OWNED_JOB_PREACK_REVOCATION_ARMED_V1", "case": selection["value"]["case"],
        "specification": ref, "job": job, "nonce": selection["value"]["nonce"],
        "context": state["context_ref"], "main_custody": state["main_custody_ref"],
        "main_empty_custody": state["main_empty_custody_ref"], "authority_before": before,
        "event_floor": event_floor, "writer_transaction_held": False, "go_authorized": False,
        "handshake_seconds": _OWNED_ENGINEERING_HANDSHAKE_SECONDS, "observed_at_utc": protocol.utc(),
        "proof_kind": "NONE", "mathematical_pass": False})
    deadline = time.monotonic() + _OWNED_ENGINEERING_HANDSHAKE_SECONDS
    channel = state["owned_channel"]
    while time.monotonic() < deadline:
        try:
            channel.proc.wait(timeout=0)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise PolicyError("ORDINARY_LEAN_V3:ENGINEERING_SUPERVISOR_EXITED_BEFORE_RELEASE")
        need(channel.channel.poll() is None, "ENGINEERING_UNEXPECTED_PREACK_MESSAGE")
        conn = connect_read_only(Path(db))
        try:
            conn.execute("BEGIN")
            observed = _owned_engineering_release_observation(root, conn, job, before, event_floor)
            conn.execute("COMMIT")
        finally:
            conn.close()
        if observed is not None:
            return _ordinary_lean_write(api, root, paths["released"], {
                "schema": "OWNED_JOB_PREACK_RELEASE_OBSERVED_V1", "specification": ref, "armed": armed,
                "job": job, "basis": "COMMITTED_TASK_RELEASE_STATE_AND_EVENTS", "observed": observed,
                "observed_at_utc": protocol.utc(), "go_authorized": False,
                "proof_kind": "NONE", "mathematical_pass": False})
        time.sleep(0.02)
    raise PolicyError("ORDINARY_LEAN_V3:ENGINEERING_PREACK_RELEASE_HANDSHAKE_EXPIRED_NO_GO")


def _owned_lean_authorize_launch(root, db, job, state, offer, custody, *, engineering_selection=None):
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(offer["job"] == job and offer["inputs"] == state["context"]["inputs_before"]
         and custody["supervisor"]["pid"] == state["supervisor_pid"], "V3_ACK_CONTEXT")
    if state["context"].get("certification_inputs") is not None:
        expected_profile = _owned_lean_command_profile(root, job, state["context"]["certification_inputs"])
        need(expected_profile == state["context"]["command_profile"], "V3_MAIN_FROZEN_COMMAND_PROFILE")
        expected_command = expected_profile["actual_command"]
        scoped = _r14_task_scope_context(root, job["task_id"])
        if scoped:
            reason = leaf_scope.command_reason(root, expected_command, card=scoped["card"],
                profile=expected_profile, build_id=job["build_id"])
            need(not reason, "V3_MAIN_EXPLICIT_COMMAND:" + reason)
    elif state["header_data_selection"] is not None:
        recipe = _owned_lean_data_api(state["header_data_selection"]["binding"]).execution_recipe(
            root, state["header_data_selection"], build_id=job["build_id"])
        need(recipe == data_contracts.field(state["context"], state["header_data_selection"]["binding"], "recipe"), "V3_MAIN_FROZEN_HEADER_RECIPE")
        expected_command = recipe["actual_command"]
    elif job["build_kind"] == "LAKE_MODULE":
        leaf = _static_theorem_tree_leaf
        expected_command = leaf.actual_command(root, job["command"])
    else:
        executable = api.shutil.which("lake", path=state["resolver_path"])
        need(type(executable) is str and executable, "V3_MAIN_EXECUTABLE_RESOLUTION")
        expected_command = [str(Path(executable).resolve()), *job["command"][1:]]
    need(os.path.normcase(str(Path(custody["leaf"]["image_path"]).resolve())) ==
         os.path.normcase(str(Path(expected_command[0]).resolve())), "V3_MAIN_CANONICAL_EXECUTABLE")
    paths = _owned_lean_paths(root, job["build_id"])
    state["main_custody_ref"] = _ordinary_lean_write(api, root, paths["main_custody"], custody)
    engineering = _owned_engineering_build(job)
    need(engineering == (engineering_selection is not None), "ENGINEERING_EXACT_SELECTION_AT_ACK")
    preack = engineering and engineering_selection["value"]["schema"] == _OWNED_ENGINEERING_SPEC_SCHEMA
    if engineering and not preack:
        faults.validate_selection(engineering_selection, job, state["context"]["inputs_before"])
    released = (_owned_engineering_preack_barrier(root, db, job, state, engineering_selection)
                if preack else None)
    conn = connect(db, root)
    committed = False
    try:
        begin_immediate(conn)
        try:
            authority = _owned_lean_authority_snapshot(root, conn, job, offer["inputs"],
                                                      expected_pid=state["supervisor_pid"])
        except BaseException as exc:
            if preack:
                rollback(conn)
                _ordinary_lean_write(api, root, _owned_engineering_paths(root, engineering_selection)["refused"], {
                    "schema": "OWNED_JOB_PREACK_AUTHORITY_REJECTED_V1", "job": job,
                    "specification": engineering_selection["reference"], "release_observation": released,
                    "main_custody": state["main_custody_ref"], "actual_authority_check": True,
                    "exception": type(exc).__name__, "message": str(exc)[:2000],
                    "writer_rolled_back": not conn.in_transaction, "ack_committed": False,
                    "go_authorized": False, "observed_at_utc": protocol.utc(),
                    "proof_kind": "NONE", "mathematical_pass": False})
            raise
        need(not preack, "ENGINEERING_EXPECTED_CURRENT_AUTHORITY_REJECTION_MISSING_NO_GO")
        need(authority["owner"] == state["context"]["owner"]
             and authority["original_lock"] == state["context"]["original_lock"],
             "V3_OWNER_OR_ORIGINAL_LOCK_CHANGED_BEFORE_ACK")
        previous = conn.execute("SELECT payload FROM events WHERE event_type='PROGRESS' AND build_id=?",
                                 (job["build_id"],)).fetchall()
        need(not any(_main_killed_json_object(row["payload"]).get("kind") == "OWNED_JOB_MAIN_ACK_V1"
                     for row in previous), "V3_REPEATED_MAIN_ACK_REFUSED")
        event_id = emit_event(conn, "PROGRESS", task_id=job["task_id"], run_id=job["run_id"],
            build_id=job["build_id"], agent="main", root=root, payload={
                "kind": "OWNED_JOB_MAIN_ACK_V1", "schema": "ORDINARY_LEAN_MAIN_ACK_EVENT_V3",
                "job_sha256": protocol.digest(job), "offer_sha256": protocol.digest(offer),
                "custody_sha256": protocol.digest(custody), "authority_sha256": protocol.digest(authority),
                "original_lock": authority["original_lock"], "owner": authority["owner"]})
        conn.execute("COMMIT")
        committed = True
        ack = protocol.make_ack(offer, custody, authority,
                                event_id=event_id, committed_at_utc=api._ordinary_lean_now())
        reference = _ordinary_lean_write(api, root, paths["main_ack"], ack)
        envelope = {"ack": ack, "reference": reference}
        _owned_lean_verify_ack(root, job, envelope, offer)
        state["main_ack_ref"] = reference
        return envelope
    except BaseException:
        if not committed:
            rollback(conn)
        raise
    finally:
        conn.close()


def _ordinary_lean_popen(argv, *, cwd, wait_sync, command_origin, exit_path,
                         job, state, observation_grant_sha256, engineering_selection=None):
    """Only the V3 owned bridge launches current ordinary B1/B2 workloads."""
    root = Path(cwd).resolve()
    api, protocol = _owned_lean_api(root)
    if exit_path is None or type(state) is not dict or state:
        raise PolicyError("ORDINARY_LEAN_V3:FIXED_SUPERVISOR_AND_EMPTY_LOCAL_STATE_REQUIRED")
    if not wait_sync or observation_grant_sha256 is not None or _paid_batch_owner() is not None:
        raise PolicyError("ORDINARY_LEAN_V3:SYNCHRONOUS_UNOBSERVED_STANDALONE_ONLY")
    job = api._ordinary_lean_job_input(root, Path(exit_path), list(argv), job)
    if (job["class"], job["build_kind"]) not in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}:
        raise PolicyError("ORDINARY_LEAN_V3:THIS_VERSION_SUPPORTS_B1_FILE_AND_B2_MODULE")
    paths = _owned_lean_paths(root, job["build_id"])
    _ordinary_lean_absent(paths)
    paths["rc"].parent.mkdir(parents=True, exist_ok=True)
    command = [str(Path(sys.executable).resolve()), "-B", "-X", "utf8",
        str(root / "tools/coordinator/build_runner.py"), str(paths["rc"]),
        json.dumps(list(argv), ensure_ascii=True), command_origin, api.OWNED_LEAN_MODE,
        json.dumps(job, ensure_ascii=True, sort_keys=True)]
    environment = os.environ.copy()
    environment.pop("FPG_PAID_INPUT_CHANNEL_R122",None)
    environment.pop("FPG_PAID_INPUT_CHANNEL_R126",None)
    environment.pop(protocol.ENVIRONMENT_KEY, None)
    environment["LEAN_NUM_THREADS"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    conn = connect_read_only(root / ".coord/state.sqlite")
    try:
        conn.execute("BEGIN")
        certification = _owned_lean_manifest_binding(root, job, conn)
        header_data = _owned_lean_header_binding(root, job, conn)
        scoped = _r14_task_scope_context(root, job["task_id"], conn)
        inputs = [api._ordinary_lean_read(root, root / relative)[1]
                  for relative in api._owned_lean_inputs(job["build_kind"], job["validated_target"],
                                                       certification=certification, header_data=header_data)]
        initial = _owned_lean_authority_snapshot(root, conn, job, inputs)
        granted = conn.execute("SELECT event_id,ts,event_type,task_id,run_id,build_id,agent,payload "
            "FROM events WHERE event_type='BUILD_GRANTED' AND build_id=? ORDER BY event_id DESC LIMIT 1",
            (job["build_id"],)).fetchone()
        authority_record = {"schema": "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1", "job": job,
            "authority": initial, "grant": dict(granted), "resource_budget": resource_native.load_budget(root),
            "observed_at_utc": api._ordinary_lean_now()}
        conn.execute("COMMIT")
    finally:
        conn.close()
    post_go = engineering_selection is not None and engineering_selection["value"]["schema"] == faults.SCHEMA
    if post_go:
        faults.validate_selection(engineering_selection, job, inputs)
    environment.pop(cold_custody.ENVIRONMENT_KEY, None)
    channel = protocol.MainChannel(job, engineering=engineering_selection if post_go else None)
    state.update(context=None, context_ref=None, command=command, popen_entered=False,
                 observation=None, streams=[], environment=None, before=None,
                 owned_channel=channel, input_guard=None, supervisor_pid=None,
                 header_workspace_guard=None, header_data_selection=None,
                 main_custody_ref=None, main_ack_ref=None, main_empty_custody_ref=None,
                 main_job_offer_ref=None, resolver_path=environment.get("PATH"))
    retained = []
    guard = _owned_lean_input_guard(root, inputs, initial["original_lock"],
        certification=certification, header_data=header_data, environment=environment, job=job,
        retained=retained if certification is not None or header_data is not None else None)
    selected = guard.__enter__()
    state["input_guard"] = guard
    cold_custody.require_current_implementations(root, inputs)
    state["dependency_selection"] = selected if certification is not None else None
    state["header_data_selection"] = selected if header_data is not None else None
    state["input_retention"] = retained[0] if retained else None
    authority_ref = _ordinary_lean_write(api, root, paths["prelaunch_authority"], authority_record)
    context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": job,
        "input_profile": api.OWNED_LEAN_INPUT_PROFILE,
        "cwd": str(root), "supervisor_command": command, "controller_pid": os.getpid(),
        "wait_sync": True, "observation_grant_sha256": None, "inputs_before": inputs,
        "owner": initial["owner"], "original_lock": initial["original_lock"],
        "prelaunch_authority": authority_ref,
        "nonce": channel.nonce, "job_name": channel.job_name,
        "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB"}
    if certification is not None:
        context["certification_inputs"] = certification
        context["command_profile"] = _owned_lean_command_profile(root, job, certification)
        if scoped:
            reason = leaf_scope.command_reason(root, context["command_profile"]["actual_command"],
                card=scoped["card"], profile=context["command_profile"], build_id=job["build_id"])
            if reason:
                raise PolicyError(reason)
        if job["build_kind"] == "LAKE_MODULE":
            _owned_lean_publication_scope(root, context["command_profile"], state["dependency_selection"])
    if header_data is not None:
        recipe = state["input_retention"].reader_recipe(root, job, inputs, header_data, selected)
        workspace = _owned_lean_header_workspace(root, job, header_data, recipe, create=True)
        marker = workspace.__enter__()
        state["header_workspace_guard"] = workspace
        context.update(data_contracts.subject_fields(header_data, recipe, marker))
    options = {**resource_native.hidden_process_options(),
               "cwd": str(root), "env": environment, "shell": False,
               "stdin": subprocess.DEVNULL}
    for name in ("supervisor_stdout", "supervisor_stderr"):
        state["streams"].append(paths[name].open("xb"))
    options["stdout"], options["stderr"] = state["streams"]
    channel.configure_popen(options, environment)
    if post_go:
        context.update(engineering_fault=engineering_selection,
                       main_process_witness=channel.main_witness_descriptor)
    state.update(context=context, context_ref=_ordinary_lean_write(
        api, root, paths["context"], context))
    state["before"] = api._ordinary_lean_now()
    state["popen_entered"] = True
    return subprocess.Popen(command, **options)


def _ordinary_lean_commit_pid(root: Path, db: Path, job: dict, pid: int) -> None:
    """Successful COMMIT is required before any async handle handoff."""
    if type(pid) is not int or pid <= 0:
        raise PolicyError("ORDINARY_LEAN_V2:SUPERVISOR_PID")
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        live = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        if (live is None or live["state"] != "RUNNING" or live["pid"] is not None
                or native_records.ordinary_job_context(live) != job):
            raise PolicyError("ORDINARY_LEAN_V2:PID_COMMIT_ROW_CHANGED")
        conn.execute("UPDATE builds SET pid=? WHERE build_id=?", (pid, job["build_id"]))
        conn.execute("COMMIT")
    except BaseException:
        rollback(conn)
        raise
    finally:
        conn.close()


def _owned_lean_publish_explicit_leaf(root, job, state, record, closure, closure_ref, controller_wait):
    """Publish only after Main's retained original Job and supervisor are empty."""
    api, _protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    need(record["errors"] == [] and record["actual_supervisor_exit_code"] == 0
         and closure["verified_empty"] is True and closure["actual_child_exit_code"] == 0
         and state["input_guard"] is not None, "V3_EXPLICIT_PUBLICATION_ORIGINAL_WAITS")
    path = _owned_lean_paths(root, job["build_id"])["metadata"]
    raw, _metadata_ref = api._ordinary_lean_read(root, path, 262144)
    metadata = api._ordinary_lean_json(raw.decode("utf-8"))
    subject = metadata["subject"]
    need(metadata["schema"] in api.OWNED_LEAN_METADATA_SCHEMAS and subject["job"] == job
         and subject["command_profile"] == state["context"]["command_profile"]
         and subject["certification_inputs"] == state["context"]["certification_inputs"]
         and metadata["errors"] == [] and metadata["child_returncode"] == metadata["returncode"] == 0
         and metadata["subject_sha256"] == _protocol.digest(subject),
         "V3_EXPLICIT_PUBLICATION_RUNNER_SUBJECT")
    if metadata["schema"] == api.OWNED_LEAN_METADATA_SCHEMA_V4:
        need(0 < _metadata_ref["bytes"] < api.OWNED_LEAN_METADATA_MAX_BYTES,
             "V4_METADATA_RECEIPT_SIZE")
        native_records.read_metadata_inputs_after(root, metadata, job)
    output = explicit_leaf.producer(root, job, subject["module_before"], metadata["module_artifacts"],
        metadata["subject_sha256"], metadata["original_wait"])
    authority = {"main_ack": state["main_ack_ref"], "main_closure": closure_ref, "controller_wait": controller_wait}
    with _owned_lean_artifact_directories(root, output["profile"], selection=state["dependency_selection"]):
        with _owned_lean_input_guard(root, list(output["outputs"].values())):
            return explicit_leaf.publish(root, job, subject["module_before"], metadata["module_artifacts"],
                metadata["subject_sha256"], metadata["original_wait"], authority)


def _ordinary_lean_controller_record(job):
    return {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": job,
        "state": "NOT_STARTED", "context": None, "launch": None, "handoff": None,
        "original_wait": None, "supervisor_pid": None, "supervisor_creation_identity": None,
        "popen_after_utc": None, "finished_at_utc": None, "actual_supervisor_exit_code": None,
        "popen_entered": False, "pid_committed": False, "errors": [], "wait_timeout_count": 0,
        "build_observation": None, "inputs_after": None, "owned_job": None,
        "resource_terminal": None, "teardown": {"job_handles_closed": False, "input_guard_closed": False},
        "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
        "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False}


def _ordinary_lean_finish_controller(api, protocol, root, job, paths, state, record, proc, channel,
                                     closure, closure_ref, wait_ref, actual, terminal_retention_sink):
    reference = None
    record["state"] = ("WAITED" if proc is not None else
        "POPEN_OUTCOME_UNCONFIRMED" if state.get("popen_entered", False) else "PRELAUNCH_REFUSED")
    record["actual_supervisor_exit_code"] = actual
    record["popen_entered"] = state.get("popen_entered", False)
    record["context"] = state.get("context_ref")
    if channel is not None:
        record["owned_job"] = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1",
            "protocol_schema": protocol.SCHEMA, "nonce": channel.nonce,
            "job_name": channel.job_name,
            "job_offer_sha256": protocol.digest(channel.job_offer) if channel.job_offer is not None else None,
            "launch_offer_sha256": protocol.digest(channel.offer) if channel.offer is not None else None,
            "main_job_held": channel.job_held, "main_custody": state.get("main_custody_ref"),
            "main_job_offer": state.get("main_job_offer_ref"),
            "main_empty_custody": state.get("main_empty_custody_ref"),
            "main_ack": state.get("main_ack_ref"), "go": channel.go,
            "main_leaf_wait": channel.main_leaf_wait, "main_closure": closure_ref,
            "runner_terminal": channel.terminal, "phase": channel.phase,
            "peer_closed": channel.peer_closed}
    for stream in state.get("streams", []):
        try:
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException as exc:
            api._ordinary_lean_note(record, "SUPERVISOR_RAW_FLUSH", exc)
        try:
            stream.close()
        except BaseException as exc:
            api._ordinary_lean_note(record, "SUPERVISOR_RAW_CLOSE", exc)
    try:
        record["finished_at_utc"] = api._ordinary_lean_now()
        if state.get("context") is not None:
            if state.get("dependency_selection") is not None:
                selected = state["input_retention"].require_current(root, job,
                    state["context"]["inputs_before"], state["context"]["certification_inputs"])
                api._ordinary_lean_need(selected is state["dependency_selection"],
                                       "V3_CONTROLLER_ORIGINAL_INPUT_SELECTION")
            if state.get("header_data_selection") is not None:
                data_binding = state["header_data_selection"]["binding"]
                record[data_contracts.record_keys(data_binding)["observation"]] = state["input_retention"].reader_observation(
                    root, job, state["context"]["inputs_before"], data_binding,
                    state["header_data_selection"], data_contracts.field(state["context"], data_binding, "recipe"))
            record["inputs_after"] = [api._ordinary_lean_read(root, root / item["path"])[1]
                                      for item in state["context"]["inputs_before"]]
            api._ordinary_lean_need(record["inputs_after"] == state["context"]["inputs_before"],
                                   "V3_CONTROLLER_INPUT_CHANGED")
    except BaseException as exc:
        api._ordinary_lean_note(record, "CONTROLLER_FINAL_INPUT_READ", exc)
    if state.get("dependency_selection") is not None and job["build_kind"] == "LAKE_MODULE":
        record["leaf_publication"] = None
        if actual == 0 and closure_ref is not None and wait_ref is not None and not record["errors"]:
            try:
                record["leaf_publication"] = _owned_lean_publish_explicit_leaf(
                    root, job, state, record, closure, closure_ref, wait_ref)
            except BaseException as exc:
                api._ordinary_lean_note(record, "EXPLICIT_LEAF_PUBLICATION", exc)
    if channel is not None and closure_ref is not None and wait_ref is not None:
        try:
            record["resource_terminal"] = _owned_lean_persist_resource_terminal(
                root, job, state, record, channel, closure, closure_ref)
        except BaseException as exc:
            api._ordinary_lean_note(record, "MAIN_RESOURCE_TERMINAL_DURABILITY", exc)
    # The retained Job and all input/lock guards outlive durable Main
    # terminal. Only after they close may the existing finalizer retire
    # the original canonical lock and settle the existing build tokens.
    if channel is not None:
        try:
            channel.close()
            record["teardown"]["job_handles_closed"] = True
        except BaseException as exc:
            api._ordinary_lean_note(record, "OWNED_JOB_HANDLE_CLOSE", exc)
    workspace_closed = state.get("header_workspace_guard") is None
    if not workspace_closed:
        try:
            state["header_workspace_guard"].__exit__(None, None, None)
            workspace_closed = True
        except BaseException as exc:
            api._ordinary_lean_note(record, "HEADER_WORKSPACE_GUARD_CLOSE", exc)
    if state.get("input_guard") is not None:
        if state.get("input_retention") is not None and terminal_retention_sink is not None:
            try:
                # Duplicate before closing any original. The same no-write/
                # no-delete objects then remain held through ledger COMMIT.
                terminal_retention_sink.append(state["input_retention"].duplicate())
            except BaseException as exc:
                api._ordinary_lean_note(record, "ORIGINAL_INPUT_RETENTION_TRANSFER", exc)
        try:
            state["input_guard"].__exit__(None, None, None)
            record["teardown"]["input_guard_closed"] = workspace_closed
        except BaseException as exc:
            api._ordinary_lean_note(record, "ORIGINAL_INPUT_LOCK_GUARD_CLOSE", exc)
    # The pre-close resource terminal contains the live original-handle
    # query. The final controller record is written after teardown so a
    # failed close cannot disappear into an already-fsynced older record.
    try:
        record["finished_at_utc"] = api._ordinary_lean_now()
        reference = _ordinary_lean_write(api, root, paths["controller"], record)
    except BaseException as exc:
        api._ordinary_lean_note(record, "CONTROLLER_TERMINAL_DURABILITY", exc)
    return reference


def _ordinary_lean_controller(root: Path, db: Path, row, argv: list[str], *,
                               wait_sync: bool, observation_grant_sha256=None,
                               engineering_selection=None, terminal_retention_sink=None) -> dict:
    """Foreground Main custody, real ACK transaction, original waits and closure."""
    root = root.resolve()
    api, protocol = _owned_lean_api(root)
    api._ordinary_lean_need(terminal_retention_sink is None or
        (type(terminal_retention_sink) is list and not terminal_retention_sink),
        "V3_EMPTY_TERMINAL_RETENTION_SINK_REQUIRED")
    job = native_records.ordinary_job_context(row, argv)
    paths = _owned_lean_paths(root, job["build_id"])
    state = {}
    record = _ordinary_lean_controller_record(job)
    proc = channel = None
    actual = wait_ref = closure_ref = reference = closure = None
    protocol_failed = False
    wait_ownership = {"created": False}
    main_wait_ownership = {"created": False}

    def persist_main_leaf_wait(value):
        raw = protocol.payload(value)
        api._ordinary_lean_persist(paths["main_leaf_wait"], raw, main_wait_ownership)
        observed, binding = api._ordinary_lean_read(root, paths["main_leaf_wait"], 65536)
        api._ordinary_lean_need(observed == raw, "V3_MAIN_LEAF_WAIT_READBACK")
        return binding

    def authorize_launch(offer, custody):
        return _owned_lean_authorize_launch(root, db, job, state, offer, custody,
                                           engineering_selection=engineering_selection)

    def persist_job_custody(offer, custody):
        # This callback runs before JOB_HELD is sent. The runner therefore
        # cannot create even a suspended leaf before these originals exist.
        state["main_job_offer_ref"] = _ordinary_lean_write(api, root, paths["main_job_offer"], offer)
        state["main_empty_custody_ref"] = _ordinary_lean_write(
            api, root, paths["main_empty_custody"], custody)
        return state["main_empty_custody_ref"]

    def abort_control(stage, exc):
        nonlocal protocol_failed
        protocol_failed = True
        api._ordinary_lean_note(record, stage, exc)
        if channel is not None:
            try:
                if channel.channel is not None:
                    channel.channel.close()  # EOF prevents suspended/running continuation.
            except BaseException as close_error:
                api._ordinary_lean_note(record, "CONTROL_PIPE_CLOSE", close_error)
            if channel.keeper is not None:
                try:
                    channel.keeper.stop_only_this_job(protocol.STOP_CODE)
                except BaseException as stop_error:
                    api._ordinary_lean_note(record, "EXACT_JOB_STOP", stop_error)

    try:
        api._ordinary_lean_need(_owned_engineering_build(job) == (engineering_selection is not None)
            and (engineering_selection is None or engineering_selection["value"]["job"] == job),
            "ENGINEERING_EXACT_SELECTION_BEFORE_SUPERVISOR")
        native_identity, _helper_ref = api._ordinary_lean_native_api(root)
        proc = popen_drain_job(argv, cwd=str(root), wait_sync=wait_sync,
            command_origin=str(row["command_origin"]), exit_path=paths["rc"],
            observation_grant_sha256=observation_grant_sha256,
            ordinary_lean_job=job, ordinary_launch_state=state,
            engineering_selection=engineering_selection)
        # The original Popen object is owned by this finally before callbacks,
        # identity reads, PID commit or any wait can fail.
        channel = state["owned_channel"]
        channel.after_spawn(proc)
        record["context"] = state["context_ref"]
        record["popen_after_utc"] = api._ordinary_lean_now()
        pid = proc.pid
        api._ordinary_lean_need(type(pid) is int and pid > 0
            and pid != state["context"]["controller_pid"], "V3_ORIGINAL_SUPERVISOR_PID")
        record["supervisor_pid"] = state["supervisor_pid"] = pid
        record["supervisor_creation_identity"] = native_identity(proc)
        api._ordinary_lean_native(record["supervisor_creation_identity"], pid,
            state["command"][0], state["before"], record["popen_after_utc"])
        launch = {"schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3",
            "context_sha256": state["context_ref"]["sha256"],
            "supervisor_pid": pid, "native_identity": record["supervisor_creation_identity"],
            "popen_before_utc": state["before"], "popen_after_utc": record["popen_after_utc"]}
        record["launch"] = _ordinary_lean_write(api, root, paths["supervisor_launch"], launch)
        _ordinary_lean_commit_pid(root, db, job, pid)
        record["pid_committed"] = True
        if channel.engineering is not None and channel.engineering["value"]["case"] == faults.MAIN_LOSS:
            state["cold_custody_ref"] = cold_custody.join_observer(
                root, channel.engineering, proc, state["context_ref"], record["launch"])
    except BaseException as exc:
        channel = channel or state.get("owned_channel")
        abort_control("OPEN_SUPERVISOR_OR_PID_COMMIT", exc)
    finally:
        while proc is not None and actual is None:
            if channel is not None and not protocol_failed and not channel.peer_closed:
                try:
                    channel.pump(authorize_launch, persist_main_leaf_wait, persist_job_custody)
                    cold_custody.main_post_go(root, job, state, channel)
                except BaseException as exc:
                    abort_control("OWNED_PROTOCOL", exc)
            try:
                observed = proc.wait(timeout=0.05)
                api._ordinary_lean_need(type(observed) is int, "V3_ORIGINAL_SUPERVISOR_WAIT_INTEGER")
                actual = observed
            except subprocess.TimeoutExpired:
                record["wait_timeout_count"] += 1
                continue  # Polling interval is not a wall-clock termination policy.
            except BaseException as exc:
                abort_control("ORIGINAL_SUPERVISOR_WAIT", exc)
                try:
                    time.sleep(0.05)
                except BaseException:
                    pass
        if type(actual) is int:
            try:
                identity = record["supervisor_creation_identity"]
                value = {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3",
                    "context_sha256": state.get("context_ref", {}).get("sha256"),
                    "supervisor_pid": record["supervisor_pid"],
                    "creation_filetime_100ns": (identity.get("creation_filetime_100ns")
                                               if type(identity) is dict else None),
                    "actual_supervisor_exit_code": actual, "basis": "ORIGINAL_POPEN_WAIT",
                    "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}
                raw = api._ordinary_lean_bytes(value)
                api._ordinary_lean_persist(paths["controller_wait"], raw, wait_ownership)
                saved, wait_ref = api._ordinary_lean_read(root, paths["controller_wait"], 65536)
                api._ordinary_lean_need(saved == raw, "V3_SUPERVISOR_WAIT_READBACK")
                record["original_wait"] = wait_ref
            except BaseException as exc:
                abort_control("ORIGINAL_SUPERVISOR_WAIT_DURABILITY", exc)
            # A process can exit after sending terminal but before the final
            # short wait tick. Drain its already buffered messages through EOF.
            while channel is not None and not protocol_failed and not channel.peer_closed:
                try:
                    item = channel.pump(authorize_launch, persist_main_leaf_wait, persist_job_custody)
                    if item is None:
                        time.sleep(0.01)
                except BaseException as exc:
                    abort_control("OWNED_PROTOCOL_AFTER_SUPERVISOR_WAIT", exc)
            if channel is not None:
                try:
                    closure = channel.finish_supervisor(actual, persist_main_leaf_wait)
                    closure_ref = _ordinary_lean_write(api, root, paths["main_closure"], closure)
                    record["resource_quiescence_qualified"] = closure["verified_empty"] is True
                except BaseException as exc:
                    api._ordinary_lean_note(record, "MAIN_INDEPENDENT_JOB_CLOSURE", exc)
        reference = _ordinary_lean_finish_controller(api, protocol, root, job, paths, state, record, proc, channel,
            closure, closure_ref, wait_ref, actual, terminal_retention_sink)
    return {"record": record, "reference": reference, "handed_off": False,
            "process_returned": proc is not None, "popen_entered": state.get("popen_entered", False),
            "actual_supervisor_exit_code": actual}




















def _ordinary_lean_run_admitted(root: Path, db: Path, row, argv, ckey, fp, fingerprint_error,
                                  *, wait_sync, observation_request, acquisition_receipt,
                                  engineering_selection=None) -> dict:
    """Strict-only integration after the unchanged official BUILD_GRANTED commit."""
    api = _ordinary_lean_api(root)
    bid = str(row["build_id"])
    paths = _owned_lean_paths(root, bid)
    pristine = False
    result = None
    terminal_retention = []
    error = None
    controller_called = False
    try:
        _ordinary_lean_absent(paths)
        pristine = True
        _owned_lean_api(root)
        bound_job = native_records.ordinary_job_context(row, argv)
        if (_owned_engineering_build(bound_job) != (engineering_selection is not None)
                or (engineering_selection is not None and engineering_selection["value"]["job"] != bound_job)):
            raise PolicyError("ORDINARY_LEAN_V3:ENGINEERING_EXACT_SELECTION_BEFORE_NATIVE")
        if (not wait_sync or observation_request is not None or _paid_batch_owner() is not None
                or (bound_job["class"], bound_job["build_kind"]) not in
                    {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}):
            raise PolicyError("ORDINARY_LEAN_V3:SYNCHRONOUS_STANDALONE_B1_FILE_OR_B2_MODULE_REQUIRED")
        if (fingerprint_error or ckey != str(row["content_key"] or "")
                or fp != str(row["content_fingerprint"] or "")):
            raise BuildFingerprintError(fingerprint_error or "input_changed_before_launch")
        observation_digest = None
        controller_called = True
        result = _ordinary_lean_controller(root, db, row, list(argv),
            wait_sync=wait_sync, observation_grant_sha256=observation_digest,
            engineering_selection=engineering_selection, terminal_retention_sink=terminal_retention)
    except BaseException as exc:
        error = {"exception": type(exc).__name__, "message": str(exc)[:2000]}
    actual = result["actual_supervisor_exit_code"] if result is not None else None
    retained_inputs = terminal_retention[0] if terminal_retention else None
    prelaunch_refused = pristine and (not controller_called or
        (result is not None and not result["popen_entered"] and not result["process_returned"]))
    state = "RUNNING"
    accounting_committed = False
    if type(actual) is int or prelaunch_refused:
        conn = None
        try:
            with _prepare_executed_build(root, db, bid,
                    actual if type(actual) is int else CLAIM_FAIL,
                    execution_observed=type(actual) is int, process_started=not prelaunch_refused,
                    retained_inputs=retained_inputs) as prepared:
                conn = connect(db, root)
                begin_immediate(conn)
                live = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
                if live is not None and live["state"] == "RUNNING":
                    end_key, end_fp, end_error = prepared.fingerprint
                    finalize_executed_build(conn, root, live,
                        actual if type(actual) is int else CLAIM_FAIL, end_key, end_fp,
                        fingerprint_error=end_error or fingerprint_error,
                        execution_observed=type(actual) is int,
                        process_started=not prelaunch_refused)
                    current = conn.execute("SELECT state FROM builds WHERE build_id=?", (bid,)).fetchone()
                    state = str(current["state"])
                conn.execute("COMMIT")
                accounting_committed = True
        except BaseException as exc:
            if conn is not None:
                try:
                    rollback(conn)
                except BaseException:
                    pass
            error = {"exception": type(exc).__name__, "message": str(exc)[:2000]}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except BaseException:
                    pass
    if retained_inputs is not None:
        try:
            retained_inputs.close()
        except BaseException as exc:
            error = {"exception": type(exc).__name__, "message": str(exc)[:2000]}
    if accounting_committed:
        try:
            if engineering_selection is not None:
                _owned_lean_complete_resource_failure(root, db, bid)
            else:
                _owned_lean_resume_resource_failures(root, db)
        except BaseException as exc:
            error = {"exception": type(exc).__name__,
                     "message": "Resource-failure lock retirement remains prepared: " + str(exc)[:1600]}
    return {"handoff": False, "actual_supervisor_exit_code": actual, "state": state,
            "receipt": result["reference"] if result is not None else None, "error": error}


def _ordinary_lean_emit_result(build_id: str, content_key: str, result: dict) -> None:
    """Reporting receives no process handle and cannot undo a completed handoff."""
    try:
        emit(f"BUILD_ID={build_id}")
        emit("BUILD_STATE=" + result["state"])
        emit(f"CONTENT_KEY={content_key}")
        emit("ORDINARY_LEAN_V3=" + json.dumps(result, ensure_ascii=True))
    except BaseException:
        pass




def _owned_lean_persist_resource_terminal(root, job, state, record, channel, closure, closure_ref):
    """Persist a resource fact while Main still owns the verified original Job.

    This receipt cannot grant a mathematical PASS. A missing leaf offer leaves
    the actual leaf exit code unknown even when the original Job is empty.
    """
    api, protocol = _owned_lean_api(root)
    need = api._ordinary_lean_need
    keeper = channel.keeper
    need(keeper is not None and keeper.receipt is not None
         and state.get("main_job_offer_ref") is not None
         and state.get("main_empty_custody_ref") is not None
         and record["original_wait"] is not None and record["pid_committed"] is True
         and type(record["actual_supervisor_exit_code"]) is int
         and closure.get("verified_job_empty") is True
         and record["inputs_after"] == state["context"]["inputs_before"],
         "V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED")
    # This fresh query still uses the retained duplicate of the original Job,
    # after the original supervisor wait and before closing Main's last copy.
    final = keeper.state()
    _owned_lean_decode_state(final, job_handle=keeper.job_handle(), duplicated=True, empty=True)
    if channel.custody is not None and state.get("main_custody_ref") is None:
        # Native attachment can succeed before an authority/image/ACK check
        # refuses. Preserve that genuine custody for failure settlement too.
        custody_path = _owned_lean_paths(root, job["build_id"])["main_custody"]
        if os.path.lexists(custody_path):
            saved, custody_ref = api._ordinary_lean_read(root, custody_path, 262144)
            need(saved == protocol.payload(channel.custody), "V3_RESOURCE_EXISTING_CUSTODY_BYTES")
            with custody_path.open("r+b") as stream:
                os.fsync(stream.fileno())
            need(api._ordinary_lean_read(root, custody_path, 262144)[1] == custody_ref,
                 "V3_RESOURCE_CUSTODY_CHANGED_AFTER_FSYNC")
        else:
            custody_ref = _ordinary_lean_write(api, root, custody_path, channel.custody)
        state["main_custody_ref"] = custody_ref
        record["owned_job"]["main_custody"] = custody_ref
    original = state["context"]["original_lock"]
    with lean_resource_lock_path(root).open("rb") as stream:
        need(lean_lock._identity(stream.fileno()) == original["identity"]
             and stream.read(4097) == original["holder"].encode("utf-8"),
             "V3_RESOURCE_ONLY_ORIGINAL_LOCK_CHANGED")
    actual_leaf = channel.main_leaf_wait_value["actual_child_exit_code"] \
        if channel.main_leaf_wait is not None else None
    need(closure["actual_child_exit_code"] == actual_leaf,
         "V3_RESOURCE_ONLY_LEAF_WAIT_DISAGREES")
    value = {"schema": "OWNED_JOB_MAIN_RESOURCE_TERMINAL_V1", "job": job,
        "context": record["context"], "supervisor_launch": record["launch"],
        "supervisor_wait": record["original_wait"],
        "job_offer": state["main_job_offer_ref"],
        "empty_custody": state["main_empty_custody_ref"],
        "main_custody": state.get("main_custody_ref"),
        "main_leaf_wait": channel.main_leaf_wait, "main_closure": closure_ref,
        "main_job_held": channel.job_held, "launch_offer": channel.offer,
        "main_ack": state.get("main_ack_ref"), "go": channel.go,
        "runner_terminal": channel.terminal, "phase": channel.phase,
        "actual_supervisor_exit_code": record["actual_supervisor_exit_code"],
        "actual_child_exit_code": actual_leaf, "final_job_state": final,
        "original_job_retained_during_observation": True,
        "original_input_lock_guard_held": True, "inputs_after": record["inputs_after"],
        "proof_kind": "NONE", "mathematical_pass": False,
        "runtime_qualified": False, "baseline_qualified": False,
        "observed_at_utc": api._ordinary_lean_now()}
    return _ordinary_lean_write(api, root, _owned_lean_paths(root, job["build_id"])[
        "main_resource_terminal"], value, compact=True)


























def popen_drain_job(
    argv: Sequence[str], *, cwd: str, wait_sync: bool, command_origin: str,
    exit_path: Optional[Path] = None,
    observation_grant_sha256: Optional[str] = None,
    ordinary_lean_job: Optional[dict] = None,
    ordinary_launch_state: Optional[dict] = None,
    engineering_selection: Optional[dict] = None,
) -> subprocess.Popen:
    origin = str(command_origin or "").strip().upper()
    if origin != "MAIN_CANONICAL_BUILDER":
        raise PolicyError("BUILD_EXECUTION_POLICY_REFUSED:COMMAND_ORIGIN_NOT_TRUSTED")
    task_id = ordinary_lean_job.get("task_id", "") if type(ordinary_lean_job) is dict else ""
    reason = _scoped_command_reason(Path(cwd), list(argv),
        **_r14_task_scope_context(Path(cwd), task_id))
    if reason:
        raise PolicyError(reason)
    if (_self0_command(argv) or scope_guard.native_command(list(argv),Path(cwd))
            or (len(argv) == 4 and list(argv)[:3] == ["lake", "env", "lean"])
            or (len(argv) == 3 and list(argv)[:2] == ["lake", "build"])):
        return _ordinary_lean_popen(argv, cwd=cwd, wait_sync=wait_sync,
            command_origin=origin, exit_path=exit_path, job=ordinary_lean_job,
            state=ordinary_launch_state, observation_grant_sha256=observation_grant_sha256,
            engineering_selection=engineering_selection)
    raise PolicyError("ORDINARY_LEAN_V3:ONLY_CANONICAL_OWNED_B1_FILE_OR_B2_MODULE")

def detach_popen_handle(proc: subprocess.Popen) -> None:
    """Drop this process's wait handle so coord.py can exit while the job runs."""
    proc.stdin = None
    proc.stdout = None
    proc.stderr = None
    handle = getattr(proc, "_handle", None)
    if handle is not None:
        try:
            handle.Close()
        except Exception:
            pass
        try:
            proc._handle = None
        except Exception:
            pass
    if proc.returncode is None:
        # Lie only to Popen.__del__; real rc lives in the exit file / pid poll.
        proc.returncode = 0





































def running_build_is_ghost(row: sqlite3.Row, db: Path) -> bool:
    """GHOST predicate for doctor. Unreaped clean exits are not ghosts."""
    bid = str(row["build_id"] or "")
    if read_build_exit_file(build_exit_path(db, bid)) is not None:
        return False
    pid = row["pid"]
    if pid is None:
        return age_seconds(row["started_at"] or row["created_at"] or "") >= 2
    try:
        status, _rc = poll_pid_exit(int(pid))
    except (TypeError, ValueError):
        return True
    if status in {"running", "exited"}:
        return False
    return True


def cited_build_pass_matches(
    conn: sqlite3.Connection, root: Path, build_id: str
) -> tuple[bool, str]:
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    if row is None:
        return False, "unknown_build"
    if str(row["state"] or "") != "DONE" or int(row["exit_code"] if row["exit_code"] is not None else 1) != 0:
        return False, "not_pass"
    ev = conn.execute(
        "SELECT payload FROM events WHERE event_type='BUILD_PASS' AND build_id=? "
        "ORDER BY event_id DESC LIMIT 1", (build_id,),
    ).fetchone()
    if ev is None:
        return False, "no_pass_event"
    try:
        payload = json.loads(ev["payload"] or "{}")
    except (TypeError, ValueError):
        return False, "invalid_pass_event"
    if (not isinstance(payload, dict) or payload.get("stale_input") is not False
            or payload.get("execution_observed") is not True
            or type(payload.get("exit_code")) is not int or payload.get("exit_code") != 0):
        return False, "stale_or_unqualified_pass"
    if payload.get("fingerprint_error"):
        return False, "fingerprint_unavailable"
    stored_key = str(row["content_key"] or "")
    stored_fp = str(row["content_fingerprint"] or "")
    if not stored_key or not _content_fingerprint_is_bound(stored_fp,root):
        return False, "unbound_admission_fingerprint"
    if (payload.get("content_key") != stored_key
            or payload.get("admission_content_key") != stored_key
            or payload.get("recomputed_content_key") != stored_key
            or payload.get("content_fingerprint") != stored_fp
            or payload.get("recomputed_content_fingerprint") != stored_fp):
        return False, "event_mismatch"
    now_key, now_fp, error = _observe_current_job_fingerprint(root, row)
    if error:
        return False, "fingerprint_unavailable:" + error
    if now_key != stored_key or now_fp != stored_fp:
        return False, "stale_input"
    return True, ""


def b3_admission_reason(
    conn: sqlite3.Connection,
    root: Path,
    *,
    content_key: str,
    content_fingerprint: str = "",
    trigger_type: str,
    checkpoint_ref: str,
) -> str:
    """Pure B3 admission gate; callers record the result before returning."""
    trigger = str(trigger_type or "").strip().upper()
    if trigger not in BUILD_TRIGGER_TYPES:
        return "B3_TRIGGER_INVALID"
    if not str(checkpoint_ref or "").strip():
        return "B3_CHECKPOINT_REF_REQUIRED"
    if meta_get(conn, TREE_HEALTH_META, "UNKNOWN") == "TREE_RED" and trigger != "REGRESSION_SUSPECT":
        return "TREE_RED_BLOCKS_B3"
    if production_lease_count(conn) > 0:
        return "B3_PRODUCTION_LEASE_ACTIVE"
    active = conn.execute(
        "SELECT build_id FROM builds WHERE class='B3' AND state IN ('QUEUED','DEFERRED','RUNNING') "
        "AND content_key=? LIMIT 1",
        (content_key,),
    ).fetchone()
    if active is not None:
        return "B3_DEDUP_ACTIVE:" + str(active["build_id"])
    recent = conn.execute(
        "SELECT * FROM builds WHERE class='B3' AND state='DONE' "
        "AND exit_code=0 AND content_key=? ORDER BY finished_at DESC LIMIT 1",
        (content_key,),
    ).fetchone()
    if recent is not None:
        finished = parse_iso(str(recent["finished_at"] or ""))
        if finished is not None and (
            datetime.now(timezone.utc).timestamp() - finished.timestamp()
        ) <= BUILD_REUSE_WINDOW_S and qualified_build_pass(
            conn, root, recent, content_key, content_fingerprint
        ):
            return "B3_REUSE_GREEN:" + str(recent["build_id"])
    if bnc is not None:
        hit = bnc.should_refuse(conn, content_key)
        if hit is not None and trigger != "REGRESSION_SUSPECT":
            return "B3_COOLDOWN_UNCHANGED_FAIL:" + str(hit["fail_class"] or "UNKNOWN")
    return ""


def b3_runtime_block_reason(conn: sqlite3.Connection, row: sqlite3.Row) -> str:
    """Recheck mutable safety facts immediately before a B3 lease grant."""
    if str(row["class"] or "").upper() != "B3":
        return ""
    trigger = str(row["trigger_type"] or "").strip().upper()
    if meta_get(conn, TREE_HEALTH_META, "UNKNOWN") == "TREE_RED" and trigger != "REGRESSION_SUSPECT":
        return "TREE_RED_BLOCKS_B3"
    if production_lease_count(conn) > 0:
        return "B3_PRODUCTION_LEASE_ACTIVE"
    return ""


def _reused_module_receipt(
    conn: sqlite3.Connection, root: Path, *,
    cls: str, build_kind: str, argv: Sequence[str],
    validated_target: str, content_key: str, fingerprint: str,
    source_fingerprint: str, force: bool, task_id: str, run_id: str,
    request_id: str, target_key: str, memory_label: str,
) -> Optional[dict[str, str]]:
    """Main-owned immutable provenance event; never constructs a new build."""
    source = strict_reusable_module_build(
        conn, root, cls=cls, kind=build_kind, argv=list(argv),
        target=validated_target, content_key=content_key,
        content_fingerprint=fingerprint,
        source_fingerprint=source_fingerprint, force_revalidate=force,
        terminal_observer=_ordinary_lean_terminal_observation,
    )
    if source is None:
        return None
    emit_event(
        conn, "PROGRESS", task_id=task_id, run_id=run_id,
        build_id=source["build_id"],
        payload={
            "kind": "BUILD_REUSED_CURRENT", "request_id": request_id,
            "reused_build_id": source["build_id"],
            "original_task": source["task_id"],
            "original_run": source["run_id"],
            "content_key": content_key, "validated_target": validated_target,
            "artifact": source["artifact"],
            "artifact_sha256": source["artifact_sha256"],
            "executed_this_run": False,
        }, root=root,
    )
    return {
        "build_id": source["build_id"], "state": "REUSED_CURRENT",
        "content_key": content_key, "target_key": target_key,
        "memory_state": memory_label, "reuse_of": source["build_id"],
    }




def _validate_build_enqueue_scope(conn, root, cls_u, argv, task_id, run_id, target, build_kind,
                                  validated_target, resource_class, command_origin, command_template_version,
                                  provenance_status, worker_id, lease_id):
    r128_owner = None
    scoped_intent = {}
    if SCIENCE_TASK.fullmatch(task_id):
        row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None or target != validated_target or not r128_science_build_scope(row, validated_target, build_kind):
            raise ValueError("R128_EXACT_LEAF_SCOPE_REQUIRED")
        policy = build_policy(build_kind, validated_target)
        if (cls_u != policy["resource_class"] or resource_class != cls_u or list(argv) != policy["command"]
                or command_origin != "MAIN_CANONICAL_BUILDER" or command_template_version != BUILD_COMMAND_TEMPLATE_VERSION):
            raise ValueError("R128_CANONICAL_LEAF_INTENT_REQUIRED")
        r128_owner = build_records._r128_current_owner(root, conn, task_id, run_id, provenance_status, worker_id, lease_id)
    if cls_u != "B0" or argv:
        scoped_intent = _r14_task_scope_context(root, task_id, conn)
        reason = _scoped_command_reason(root, list(argv), **scoped_intent)
        if reason:
            raise ValueError(reason)
        reason = perf_resources.build_refusal(conn, root, task_id)
        if reason:
            raise ValueError(reason)
    return r128_owner, scoped_intent


def enqueue_build_job(
    conn: sqlite3.Connection,
    *,
    root: Path,
    cls: str,
    argv: Sequence[str],
    task_id: str = "",
    run_id: str = "",
    target: str = "",
    force_deferred: bool = False,
    command_origin: str = "MAIN_CANONICAL_BUILDER",
    build_kind: str = "",
    validated_target: str = "",
    command_template_version: str = "",
    source_request_id: str = "",
    source_request_sha256: str = "",
    source_fingerprint: str = "",
    request_path: str = "",
    worker_id: str = "",
    lease_id: str = "",
    expected_artifact: str = "",
    provenance_status: str = "MAIN_AUTHORIZED",
    resource_class: str = "",
    policy_version: str = "",
    scheduling_policy: str = "",
    intent_key: str = "",
    historical_predecessor_id: str = "",
    revalidation_reason: str = "",
    trigger_type: str = "",
    checkpoint_ref: str = "",
    admission_status: str = "ACCEPTED",
    refusal_reason: str = "",
) -> dict[str, str]:
    cls_u = str(cls or "").upper()
    r128_owner, scoped_intent = _validate_build_enqueue_scope(conn, root, cls_u, argv,
        task_id, run_id, target, build_kind, validated_target, resource_class, command_origin,
        command_template_version, provenance_status, worker_id, lease_id)
    mem = memory_state(root, conn)
    ckey, fp = content_fingerprint_for_build(root, cls_u, argv, target)
    state = (
        "DEFERRED"
        if force_deferred or not can_admit_new_compile(cls_u, mem, root=root)
        else "QUEUED"
    )
    target_key = make_target_key(cls_u, root, argv or ["__queued__"])
    ts = now_iso()
    exclusive = 1 if cls_u == "B3" else 0
    cost = class_cost(cls_u, get_capacity(conn, root)) if cls_u != "B0" else 0
    origin = str(command_origin or "").strip().upper()
    if origin not in BUILD_COMMAND_ORIGINS:
        raise ValueError("BUILD_COMMAND_ORIGIN_INVALID")
    if origin != "MAIN_CANONICAL_BUILDER":
        raise ValueError("ACTIVE_BUILD_REQUIRES_CANONICAL_ORIGIN")
    resource_u = str(resource_class or cls_u).strip().upper()
    policy_u = str(policy_version or "").strip() or BUILD_POLICY_VERSION
    schedule_u = str(scheduling_policy or "").strip() or "MAIN_POLICY_DEFAULT"
    trigger_u = str(trigger_type or "").strip().upper()
    if trigger_u and trigger_u not in BUILD_TRIGGER_TYPES:
        raise ValueError("BUILD_TRIGGER_INVALID")
    if cls_u == "B3" and not trigger_u:
        raise ValueError("B3_TRIGGER_REQUIRED")
    if cls_u != "B3" and trigger_u:
        raise ValueError("BUILD_TRIGGER_ONLY_FOR_B3")
    intent_u = str(intent_key or "").strip().lower()
    if not intent_u and str(build_kind or "").strip().upper() in BUILD_INTENT_KINDS:
        intent_u = canonical_build_intent_key(
            task_id, str(build_kind or ""), str(validated_target or ""),
            str(source_fingerprint or ""),
        )
    reuse = _reused_module_receipt(
        conn, root, cls=cls_u, build_kind=str(build_kind or "").upper(),
        argv=argv, validated_target=str(validated_target or ""),
        content_key=ckey, fingerprint=fp,
        source_fingerprint=str(source_fingerprint or ""),
        force=bool(revalidation_reason or historical_predecessor_id
                   or trigger_u or checkpoint_ref
                   or scoped_intent.get("recipe") == leaf_commands.RECOMPILE_SCHEMA),
        task_id=task_id, run_id=run_id, request_id=source_request_id,
        target_key=target_key, memory_label=mem,
    )
    if reuse is not None:
        return reuse
    build_id = allocate_unique_build_id(conn)
    conn.execute(
        "INSERT INTO builds(build_id, class, cost, state, target_key, cmd, run_id, task_id, "
        "tokens, exclusive, created_at, content_key, content_fingerprint, plane, "
        "command_origin, build_kind, validated_target, command_template_version, "
        "source_request_id, source_request_sha256, source_fingerprint, request_path, "
        "worker_id, lease_id, expected_artifact, provenance_status, resource_class, "
        "policy_version, scheduling_policy, intent_key, historical_predecessor_id, "
        "revalidation_reason, trigger_type, checkpoint_ref, admission_status, refusal_reason) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            build_id, cls_u, cost, state, target_key,
            json.dumps(list(argv), ensure_ascii=False),
            run_id, task_id, 0, exclusive, ts, ckey, fp, "BUILD",
            origin, str(build_kind or ""), str(validated_target or ""),
            str(command_template_version or ""), str(source_request_id or ""),
            str(source_request_sha256 or ""), str(source_fingerprint or ""),
            str(request_path or ""), str(worker_id or ""), str(lease_id or ""),
            str(expected_artifact or ""), str(provenance_status or ""),
            resource_u, policy_u, schedule_u, intent_u,
            str(historical_predecessor_id or ""), str(revalidation_reason or ""),
            trigger_u, str(checkpoint_ref or ""), str(admission_status or "ACCEPTED"),
            str(refusal_reason or ""),
        ),
    )
    emit_event(
        conn,
        "BUILD_REQUEST",
        task_id=task_id,
        run_id=run_id,
        build_id=build_id,
        payload={
            "class": cls_u,
            "state": state,
            "content_key": ckey,
            "target": target,
            "command_origin": origin,
            "build_kind": str(build_kind or ""),
            "validated_target": str(validated_target or ""),
            "intent_key": intent_u,
            **({"r128_owner": r128_owner} if r128_owner is not None else {}),
            "historical_predecessor_id": str(historical_predecessor_id or ""),
            "trigger_type": trigger_u,
            "checkpoint_ref": str(checkpoint_ref or ""),
        },
        root=root,
    )
    record_build_admission(
        conn,
        root,
        build_id=build_id,
        trigger_type=trigger_u,
        checkpoint_ref=str(checkpoint_ref or ""),
        status="ACCEPTED",
        content_key=ckey,
    )
    if cls_u == "B3":
        refresh_full_waiting(conn)
    return {
        "build_id": build_id,
        "state": state,
        "content_key": ckey,
        "target_key": target_key,
        "memory_state": mem,
    }

def ingest_build_request_file(
    conn: sqlite3.Connection, root: Path, path: Path
) -> dict[str, Any]:
    """Main-only ingestion of one immutable worker request."""
    payload, request_id, request_hash, task, result = inspect_build_request_record(conn, root, Path(path))
    if result is not None:
        return result
    task_id = str(payload.get("task_id") or "")
    kind = str(payload.get("build_kind") or "").upper()
    try:
        valid, target_reason, validated_target, _target_path = validate_worker_request_target(
            root, kind, str(payload.get("target") or ""), **leaf_scope.task_context(task))
    except (ValueError, TypeError, KeyError) as exc:
        valid, target_reason, validated_target, _target_path = False, scope_guard.refused(str(exc)), "", None
    if not valid:
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": target_reason,
            "errors": [target_reason],
            "path": str(path),
        }
    if not task_scope_allows_build(task, validated_target, kind):
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:TASK_SCOPE_FORBIDDEN",
            "errors": ["TASK_SCOPE_FORBIDDEN"],
            "path": str(path),
        }
    policy = load_policy(root)
    if str(task["state"] or "") not in {"CLAIMED", "RUNNING"}:
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:TASK_NOT_ACTIVE",
            "errors": ["TASK_NOT_ACTIVE"],
            "path": str(path),
        }
    if str(task["lane"] or "").lower() == "math" and not policy_flag(
        policy, "MATH_ADVANCE", False
    ):
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_POLICY_FORBIDDEN:MATH_ADVANCE_DISABLED",
            "errors": ["MATH_ADVANCE_DISABLED"],
            "path": str(path),
        }
    # Reject authenticated stale content before the stage gate rechecks task
    # source pins. Success still requires every original stage/resource gate.
    source_fp = source_fingerprint_for_intent(root, kind, validated_target)
    supplied_fp = str(payload.get("source_fingerprint") or "").lower()
    if supplied_fp and supplied_fp != source_fp.lower():
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_SOURCE_FINGERPRINT_MISMATCH",
            "errors": ["SOURCE_FINGERPRINT_MISMATCH"],
            "path": str(path),
        }
    gate_reason = perf_resources.build_refusal(conn, root, task_id)
    if gate_reason:
        return {"request_id": request_id, "status": "REFUSED", "reason": gate_reason,
                "errors": [gate_reason], "path": str(path)}
    if kind == "REQUEST_PROJECT_VALIDATION":
        return record_project_validation_request(conn, root, path, request_id, request_hash)
    try:
        policy = build_policy({"build_kind": kind, "validated_target": validated_target})
    except ValueError as exc:
        return {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": str(exc),
            "errors": [str(exc)],
            "path": str(path),
        }
    command = list(policy["command"])
    source_fp = source_fingerprint_for_intent(root, kind, validated_target)
    intent_key = canonical_build_intent_key(
        task_id, kind, validated_target, source_fp,
    )
    coalesced = coalesced_build_request(conn, root, path, request_id, request_hash, intent_key)
    if coalesced is not None:
        return coalesced
    # The same Main-owned strict evidence gate serves worker and Main requests.
    # The old intent_key-only time-window reuse ignored source, output and
    # runner metadata, and also prevented reuse across different tasks.
    try:
        job = enqueue_build_job(
            conn,
            root=root,
            cls=str(policy["resource_class"]),
            argv=command,
            task_id=task_id,
            run_id=str(payload.get("run_id") or ""),
            target=validated_target,
            command_origin="MAIN_CANONICAL_BUILDER",
            build_kind=kind,
            validated_target=validated_target,
            command_template_version=BUILD_COMMAND_TEMPLATE_VERSION,
            source_request_id=request_id,
            source_request_sha256=request_hash,
            source_fingerprint=source_fp,
            request_path=root_relative_path(root, str(path)),
            worker_id=str(payload.get("worker_id") or ""),
            lease_id=str(payload.get("lease_id") or ""),
            expected_artifact=str(payload.get("expected_artifact") or ""),
            provenance_status="LEASE_AND_SCOPE_VALIDATED",
            resource_class=str(policy["resource_class"]),
            policy_version=str(policy["policy_version"]),
            scheduling_policy=str(policy["scheduling_policy"]),
            intent_key=intent_key,
        )
    except BuildFingerprintError as exc:
        return {
            "request_id": request_id, "status": "REFUSED",
            "reason": "BUILD_FINGERPRINT_UNAVAILABLE", "errors": [str(exc)],
            "request_sha256": request_hash, "path": str(path),
        }
    return record_ingested_build_request(conn, root, path, request_id, request_hash, job)

def _finish_build_request(root, result):
    """Publish evidence after COMMIT, then archive without rewriting history."""
    request_id = str(result.get("request_id") or "")
    if not request_id:
        result["archive_status"] = "HOLD"
        result["archive_reason"] = "REQUEST_ID_UNAVAILABLE"
        return
    try:
        receipt = build_request_receipt_path(root, request_id, "ingest")
        status = str(result.get("status") or "REFUSED")
        accepted = {"INGESTED", "ALREADY_INGESTED", "COALESCED", "REUSED"}
        record = {
            "schema_version": "BUILD_REQUEST_INGESTION_V1", "request_id": request_id,
            "request_sha256": str(result.get("request_sha256") or ""),
            "build_id": str(result.get("build_id") or ""), "status": status,
            "reason": str(result.get("reason") or ""), "ingested_at": now_iso(),
            "main_canonical_builder": status in accepted,
            "raw_sha256": result["raw_sha256"],
        }
        if receipt.exists():
            old = request_queue.read_json(receipt)
            same_status = old.get("status") == status or (old.get("status") in accepted and status in accepted)
            if (not same_status or any(old.get(k, "") != record[k] for k in
                    ("request_id", "request_sha256", "build_id"))
                    or (old.get("raw_sha256") and old["raw_sha256"] != record["raw_sha256"])):
                raise request_queue.QueueError("INGESTION_RECEIPT_CONFLICT")
            # Legacy refused receipts did not bind bytes. Preserve them; do
            # not retroactively label today's input as their original input.
            if status == "REFUSED" and not old.get("raw_sha256"):
                raise request_queue.QueueError("LEGACY_REFUSAL_BYTES_UNBOUND")
            record = old
        request_queue.immutable_write_json(receipt, record)
        request_queue.archive_request(root, Path(result["path"]), result, result["raw_sha256"])
        result["archive_status"] = "ARCHIVED"
    except (OSError, ValueError, KeyError) as exc:
        result["archive_status"] = "HOLD"
        result["archive_reason"] = str(exc)
        try:
            held = request_queue.hold_request(root, Path(result["path"]),
                "POST_COMMIT_ARCHIVE_HOLD:" + str(exc), result["raw_sha256"])
            result["archive_status"] = "HELD"
            result["hold_evidence"] = held
        except (OSError, ValueError, KeyError) as hold_error:
            result["hold_reason"] = str(hold_error)


def ingest_pending_build_requests(root: Path, db: Path, limit: int = 8) -> list[dict[str, Any]]:
    """Bound enumeration before the write transaction; never scan archives."""
    paths = request_queue.pending_paths(root, limit)
    if not paths:
        return []
    snapshots = {path: hashlib.sha256(request_queue.read_pending_bytes(root, path)).hexdigest() for path in paths}
    results: list[dict[str, Any]] = []
    conn = connect(db, root)
    try:
        begin_immediate(conn)
        for path in paths:
            result = ingest_build_request_file(conn, root, path)
            if hashlib.sha256(request_queue.read_pending_bytes(root, path)).hexdigest() != snapshots[path]:
                raise request_queue.QueueError("REQUEST_CHANGED_DURING_INGESTION")
            result["raw_sha256"] = snapshots[path]
            if result.get("status") == "REFUSED":
                # A malformed payload cannot redirect a refusal receipt to
                # another request identity supplied inside its JSON.
                result["reported_request_id"] = str(result.get("request_id") or "")
                result["request_id"] = path.stem
            results.append(result)
        conn.execute("COMMIT")
    except Exception:
        rollback(conn)
        raise
    finally:
        conn.close()
    for result in results:
        _finish_build_request(root, result)
    return results


def _archive_consumed_requests(root, db, limit, dry_run):
    """Explicit one-time migration; no admission, compilation or ledger edits."""
    paths = request_queue.pending_paths(root, limit)
    results = []
    conn = connect_read_only(db)
    try:
        for path in paths:
            row = conn.execute("SELECT * FROM build_request_ingestions WHERE request_id=?", (path.stem,)).fetchone()
            if row is None:
                results.append({"request_id": path.stem, "archive_status": "NOT_INGESTED"})
                continue
            payload, request_id, errors = read_build_request_file(root, path)
            if errors or request_id != path.stem or payload.get("request_sha256") != row["request_sha256"]:
                results.append({"request_id": path.stem, "archive_status": "HOLD", "archive_reason": "ORIGINAL_REQUEST_BINDING_MISMATCH"})
                continue
            result = {"request_id": request_id, "request_sha256": row["request_sha256"],
                "build_id": row["build_id"],
                "status": "REQUEST_ONLY" if row["status"] == "PROJECT_VALIDATION_REQUEST" else "ALREADY_INGESTED",
                "path": str(path),
                "raw_sha256": hashlib.sha256(request_queue.read_request_bytes(root, path)).hexdigest()}
            if dry_run:
                result["archive_status"] = "WOULD_ARCHIVE"
            else:
                _finish_build_request(root, result)
            results.append(result)
    finally:
        conn.close()
    return results


def cmd_build_inbox(args: argparse.Namespace) -> int:
    """Main maintenance surface, deliberately separate from build execution."""
    if not require_main_actor(args, "build_inbox"):
        return CLAIM_FAIL
    try:
        root, db = Path(args.root), Path(args.db)
        limit = int(args.limit)
        if args.archive_consumed:
            results = _archive_consumed_requests(root, db, limit, args.dry_run)
        elif args.dry_run:
            results = [{"request_id": p.stem, "archive_status": "PENDING"}
                       for p in request_queue.pending_paths(root, limit)]
        else:
            results = ingest_pending_build_requests(root, db, limit)
        counts = {}
        for result in results:
            key = str(result.get("archive_status") or "HOLD")
            counts[key] = counts.get(key, 0) + 1
            if key == "HOLD":
                emit("BUILD_INBOX_HOLD=" + json.dumps(result, ensure_ascii=True))
        emit("BUILD_INBOX_COUNTS=" + json.dumps(counts, sort_keys=True))
        emit("BUILD_INBOX_SCANNED=" + str(len(results)))
        emit("BUILD_EXECUTED_THIS_RUN=FALSE")
        return CLAIM_FAIL if counts.get("HOLD") else 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        emit_err("BUILD_INBOX_REFUSED=" + str(exc))
        return CLAIM_FAIL








def _commit_main_build_request(conn, root, kind, task_id, run_id, validated_target, request_id,
                               trigger_type, checkpoint_ref, force_revalidate, policy, command):
    gate_reason = perf_resources.build_refusal(conn, root, task_id)
    if gate_reason:
        emit("BUILD_REQUEST_REFUSED=" + gate_reason)
        return CLAIM_FAIL
    source_fingerprint = main_source_fingerprint(root, kind, validated_target)
    begin_immediate(conn)
    apply_memory_tick(conn, root)
    content_key, _content_fp = content_fingerprint_for_build(
        root, str(policy["resource_class"]), command, validated_target
    )
    if str(policy["resource_class"]).upper() == "B3":
        admission_reason = b3_admission_reason(
            conn,
            root,
            content_key=content_key,
            content_fingerprint=_content_fp,
            trigger_type=trigger_type,
            checkpoint_ref=checkpoint_ref,
        )
        if admission_reason:
            record_build_admission(
                conn,
                root,
                trigger_type=trigger_type,
                checkpoint_ref=checkpoint_ref,
                status="REFUSED",
                reason=admission_reason,
                content_key=content_key,
            )
            conn.execute("COMMIT")
            emit(f"BUILD_REQUEST_REFUSED={admission_reason}")
            return CLAIM_FAIL
    elif trigger_type or checkpoint_ref:
        record_build_admission(
            conn,
            root,
            trigger_type=trigger_type,
            checkpoint_ref=checkpoint_ref,
            status="REFUSED",
            reason="BUILD_TRIGGER_ONLY_FOR_B3",
            content_key=content_key,
        )
        conn.execute("COMMIT")
        emit("BUILD_REQUEST_REFUSED=BUILD_TRIGGER_ONLY_FOR_B3")
        return CLAIM_FAIL
    if task_id:
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if task is None:
            raise ValueError("BUILD_REQUEST_TASK_NOT_FOUND")
        if str(task["state"] or "") not in {"CLAIMED", "RUNNING"}:
            raise ValueError("BUILD_REQUEST_TASK_NOT_ACTIVE")
        owner_run = str(task["owner_run_id"] or "")
        if run_id and owner_run != run_id:
            raise ValueError("BUILD_REQUEST_RUN_PROVENANCE_MISMATCH")
        run_id = owner_run
        if not main_task_scope(root, task, validated_target, kind):
            raise ValueError("BUILD_REQUEST_TASK_SCOPE_FORBIDDEN")
    request_payload = {
        "schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
        "request_id": request_id,
        "task_id": task_id,
        "run_id": run_id,
        "build_kind": kind,
        "validated_target": validated_target,
        "source_fingerprint": source_fingerprint,
    }
    request_hash = hashlib.sha256(
        json.dumps(request_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    job = enqueue_build_job(
        conn,
        root=root,
        cls=str(policy["resource_class"]),
        argv=command,
        task_id=task_id,
        run_id=run_id,
        target=validated_target,
        command_origin="MAIN_CANONICAL_BUILDER",
        build_kind=kind,
        validated_target=validated_target,
        command_template_version=BUILD_COMMAND_TEMPLATE_VERSION,
        source_request_id=request_id,
        source_request_sha256=request_hash,
        source_fingerprint=source_fingerprint,
        resource_class=str(policy["resource_class"]),
        policy_version=str(policy["policy_version"]),
        scheduling_policy=str(policy["scheduling_policy"]),
        intent_key=canonical_build_intent_key(
            task_id, kind, validated_target, source_fingerprint,
        ),
        provenance_status="MAIN_STRUCTURED_VALIDATED",
        revalidation_reason="MAIN_EXPLICIT_FRESH" if force_revalidate else "",
        trigger_type=trigger_type,
        checkpoint_ref=checkpoint_ref,
    )
    conn.execute("COMMIT")
    emit(f"BUILD_ID={job['build_id']}")
    emit(f"BUILD_STATE={job['state']}")
    if job["state"] == "REUSED_CURRENT":
        emit(f"BUILD_REUSED_FROM={job['build_id']}")
        emit("BUILD_EVIDENCE_MODE=REUSED_CURRENT")
        emit("BUILD_EXECUTED_THIS_RUN=FALSE")
    else:
        emit("BUILD_EVIDENCE_MODE=NOT_EXECUTED")
        emit("BUILD_EXECUTED_THIS_RUN=FALSE")
    emit(f"CONTENT_KEY={job['content_key']}")
    emit(f"MEMORY_STATE={job['memory_state']}")
    emit("BUILD_REQUEST_INTENT=STRUCTURED_ONLY")
    return 0


def cmd_build_request(args: argparse.Namespace) -> int:
    """Create one Main-owned build from a finite structured intent."""
    if not require_main_actor(args, "build_request"):
        return CLAIM_FAIL
    root = Path(args.root)
    kind = str(getattr(args, "build_kind", None) or "").strip().upper()
    task_id = str(getattr(args, "task", None) or "")
    run_id = str(getattr(args, "run_id", None) or "")
    target = str(getattr(args, "target", None) or "").strip()
    request_id = str(getattr(args, "request_id", None) or "").strip()
    trigger_type = str(getattr(args, "trigger", None) or "").strip().upper()
    checkpoint_ref = str(getattr(args, "checkpoint_ref", None) or "").strip()
    force_revalidate = bool(getattr(args, "force_revalidate", False))
    if kind == "LEAN_FRESH_ARTIFACT" and target == _SELF0_TARGET:
        try:
            direct = _self0_api(root)
            if task_id != direct.pub.PUBLISH_TASK or not run_id or trigger_type or checkpoint_ref:
                raise ValueError("SELF0_V4:EXACT_MAIN_REQUEST_REQUIRED")
            if request_id and not re.fullmatch(r"BR-[A-Za-z0-9][A-Za-z0-9_-]{3,79}", request_id):
                raise ValueError("REQUEST_ID_INVALID")
            from contextlib import closing
            with closing(connect(Path(args.db),root)) as register_db:
                reason = perf_resources.build_refusal(register_db,root,task_id)
                if reason:
                    raise ValueError(reason)
                ref = direct.register(args,root,register_db,task_id,run_id)
            emit(f"SELF0_V4_REGISTRATION_EVENT={ref['event_id']}")
        except (ValueError, KeyError, OSError, TypeError, sqlite3.Error) as exc:
            emit(f"BUILD_REQUEST_REFUSED={exc}")
            return CLAIM_FAIL
    try:
        scoped = _r14_task_scope_context(root, task_id)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        emit(f"BUILD_REQUEST_REFUSED={exc}")
        return CLAIM_FAIL
    valid, target_reason, validated_target, _path = main_build_target(root, kind, target, **scoped)
    if not valid:
        if target_reason.startswith(scope_guard.REUSE + ":"):
            emit("BUILD_STATE=" + scope_guard.REUSE)
            emit("BUILD_EVIDENCE=" + target_reason)
            emit("BUILD_EXECUTED_THIS_RUN=FALSE")
            return 0
        emit(f"BUILD_REQUEST_REFUSED={target_reason}")
        return CLAIM_FAIL
    if kind != "LAKE_PROJECT_CHECK" and not task_id:
        emit("BUILD_REQUEST_REFUSED=TASK_REQUIRED_FOR_SCOPED_BUILD")
        return CLAIM_FAIL
    try:
        policy = build_policy(kind, validated_target)
    except ValueError as exc:
        emit(f"BUILD_REQUEST_REFUSED={exc}")
        return CLAIM_FAIL
    command = list(policy["command"])
    request_id = request_id or (
        "BR-MAIN-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-" + uuid.uuid4().hex[:8]
    )
    if not re.fullmatch(r"BR-[A-Za-z0-9][A-Za-z0-9_-]{3,79}", request_id):
        emit("BUILD_REQUEST_REFUSED=REQUEST_ID_INVALID")
        return CLAIM_FAIL
    conn = connect(Path(args.db), root)
    try:
        return _commit_main_build_request(conn, root, kind, task_id, run_id, validated_target,
            request_id, trigger_type, checkpoint_ref, force_revalidate, policy, command)
    except (sqlite3.Error, ValueError) as exc:
        rollback(conn)
        emit_err(str(exc))
        return CLAIM_FAIL
    finally:
        conn.close()

def _execution_guard_origin_and_task(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row
) -> tuple[Optional[sqlite3.Row], str]:
    """Origin, provenance status, parent task, lease, and math-lane checks."""
    origin = str(row["command_origin"] or "").strip().upper()
    if origin != "MAIN_CANONICAL_BUILDER" or origin not in BUILD_COMMAND_ORIGINS:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:COMMAND_ORIGIN_UNKNOWN"
    provenance = str(row["provenance_status"] or "").strip().upper()
    if provenance not in {
        "LEASE_AND_SCOPE_VALIDATED",
        "MAIN_STRUCTURED_VALIDATED",
        "MAIN_REVALIDATION_VALIDATED",
    }:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:PROVENANCE_STATUS_INVALID"
    task_id = str(row["task_id"] or "")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone() if task_id else None
    if task_id and task is None:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:TASK_MISSING"
    if task is not None:
        state = str(task["state"] or "").upper()
        if state not in {"CLAIMED", "RUNNING"}:
            return None, "BUILD_EXECUTION_POLICY_REFUSED:PARENT_TASK_NOT_ACTIVE"
        if str(task["owner_run_id"] or "") != str(row["run_id"] or ""):
            return None, "BUILD_EXECUTION_POLICY_REFUSED:RUN_PROVENANCE_MISMATCH"
        if SCIENCE_TASK.fullmatch(task_id) and str(row["state"]).upper() in {"QUEUED", "DEFERRED"}:
            try:
                current = build_records._r128_current_owner(root, conn, task_id, str(row["run_id"]), provenance,
                                              str(row["worker_id"] or ""), str(row["lease_id"] or ""))
                issued = conn.execute("SELECT payload FROM events WHERE build_id=? AND task_id=? AND run_id=? "
                                      "AND event_type='BUILD_REQUEST' LIMIT 2",
                                      (row["build_id"], task_id, row["run_id"])).fetchall()
                if len(issued) != 1 or json.loads(issued[0][0]).get("r128_owner") != current:
                    raise ValueError("R128_ORIGINAL_BUILD_OWNER_CHANGED")
            except (ValueError, TypeError, AttributeError, sqlite3.Error) as exc:
                return None, "BUILD_EXECUTION_POLICY_REFUSED:" + str(exc)
        if provenance == "LEASE_AND_SCOPE_VALIDATED":
            lease = conn.execute(
                "SELECT state, expires_at FROM worker_leases WHERE lease_id=? "
                "AND task_id=? AND run_id=? AND worker_id=?",
                (
                    str(row["lease_id"] or ""), task_id, str(row["run_id"] or ""),
                    str(row["worker_id"] or ""),
                ),
            ).fetchone()
            if lease is None or str(lease["state"] or "").upper() != "ACTIVE":
                return None, "BUILD_EXECUTION_POLICY_REFUSED:STALE_LEASE_REFUSED"
            expiry = parse_iso(str(lease["expires_at"] or ""))
            if expiry is None or expiry <= datetime.now(timezone.utc):
                return None, "BUILD_EXECUTION_POLICY_REFUSED:STALE_LEASE_REFUSED"
        if str(task["lane"] or "").lower() == "math" and not policy_flag(
            load_policy(root), "MATH_ADVANCE", False
        ):
            return None, "BUILD_EXECUTION_POLICY_REFUSED:MATH_ADVANCE_DISABLED"
    return task, ""


def _execution_guard_intent_policy(
    root: Path, row: sqlite3.Row, task: Optional[sqlite3.Row]
) -> tuple[Optional[list[str]], str]:
    return _checked_intent_policy(root, row, task, main_build_target, build_policy)






def build_job_execution_command(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row
) -> tuple[Optional[list[str]], str]:
    """Secondary, fail-closed execution guard for every drain candidate."""
    task, reason = _execution_guard_origin_and_task(conn, root, row)
    if reason:
        return None, reason
    if str(row["state"] or "") in {"QUEUED", "DEFERRED"}:
        gate_reason = perf_resources.build_refusal(conn, root, str(row["task_id"] or ""))
        if gate_reason:
            return None, "BUILD_EXECUTION_POLICY_REFUSED:" + gate_reason
    command, reason = _execution_guard_intent_policy(root, row, task)
    if reason:
        return None, reason
    reason = _execution_guard_request_provenance(conn, root, row)
    if reason:
        return None, reason
    if (row["class"], row["build_kind"]) not in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:OWNED_STANDALONE_B1_FILE_OR_B2_MODULE_REQUIRED"
    return command, ""


def _r126_batch_active():
    binding = sys.modules.get("paid_batch_binding_r126")
    return binding is not None and binding.ACTIVE.get() is not None


def _paid_batch_owner():
    import sys
    if _r126_batch_active():
        return sys.modules["paid_batch_binding_r126"].ACTIVE.get()
    producer = sys.modules.get("scoped_leaf_producer_r12")
    module = getattr(producer,"_batch_module",None)
    return module.ACTIVE.get() if module is not None else None
