"""Main-only terminal/recovery orchestration over actual broker observations.

This upper workflow owns no Lean launcher and grants no mathematical authority.
The original transaction, positive process-absence checks, immutable intent /
outcome journals and pinned original-lock release remain mandatory.
"""
from __future__ import annotations

import build_fingerprint
import build_records
import build_resources
import build_terminal
import build_intent_policy as intent

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import uuid
import sqlite3
from typing import Optional

import generation_recovery as recovery
import fresh_full_tree as tree
from interrupted_generation_recovery import (
    IDENTITY_FIELDS, NULL_TERMINAL_FIELDS, _need, _json, _digest, _utc,
    _snapshot, _missing, _write_exclusive,
)
import build_resource_native as resource_native
import build_request_protocol as request_protocol
import build_request_queue as request_queue
import owned_native_records as native_records
import build_evidence_io as evidence_io
import build_observation as observation
import lean_resource_lock as lean_lock
import build_neg_cache as bnc
import policy
import hashlib
from core import DEFAULT_BUILD_TIMEOUT_S, TIMEOUT_FAIL, age_seconds, emit, emit_err, now_iso, parse_iso
from store import (
    emit_event,
)
from fresh_artifact import (
    FRESH_KIND,
)


def _time(value):
    _need(type(value) is str and bool(value), "TIME_MISSING")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _need(parsed.tzinfo is not None, "TIME_WITHOUT_ZONE")
    return parsed

def recover_interrupted_generation(conn, root, db):
    """Release only the original pinned lock after positive native absence.

    Must run in Main's explicit reap-only transaction. The journal is an intent
    before release, not a claim that release or the SQLite commit succeeded.
    If release succeeds but later audit IO/COMMIT fails, the immutable journal
    and optional outcome remain for Main reconciliation; old FAILED/1 remains.
    No automatic re-signing, journal overwrite, or historical-result rewrite.
    """

    if not conn.in_transaction:
        return False
    root = Path(root).resolve()
    lock_rel = "tools/coordinator/.lean_resource.lock"
    if not (root / lock_rel).exists():
        return False
    eligible = False
    try:
        lock_snapshot = _snapshot(root, lock_rel, 4096)
        match = re.fullmatch(rb"BUILD:([A-Za-z0-9._-]+):B3", lock_snapshot[0])
        if match is None:
            return False
        bid = match.group(1).decode("ascii")
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None or row["build_kind"] != recovery.RECOVERY_KIND:
            return False
        eligible = True
        original_row = dict(row)
        original_task, command, inputs, events, receipt = _interrupted_original_binding(
            conn, root, row, lock_snapshot, bid)


        prefix = ".coord/build_exit/" + bid
        _need(build_records.build_exit_path(Path(db), bid).resolve() == root / (prefix + ".rc"),
              "BUILD_EXIT_DIRECTORY")
        directory = recovery.recovery_receipt_dir(root, bid).relative_to(root).as_posix()
        snapshots = {}
        def save(relative):
            if relative not in snapshots:
                snapshots[relative] = _snapshot(root, relative)
            return snapshots[relative][0]
        def bound(ref):
            _need(type(ref) is dict and set(ref) == {"path", "bytes", "sha256"}
                  and type(ref["bytes"]) is int and ref["bytes"] >= 0
                  and type(ref["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]),
                  "REFERENCE_SHAPE")
            raw = save(ref["path"])
            _need(len(raw) == ref["bytes"] and _digest(raw) == ref["sha256"], "REFERENCE_BYTES")
            return raw

        outer = _json(save(prefix + ".metadata.json"))
        save(prefix + ".stdout")
        save(prefix + ".stderr")
        prepared = _json(save(directory + "/prepared.json"))
        phase = _json(save(directory + "/p1.metadata.json"))
        save(directory + "/p1.stdout")
        save(directory + "/p1.stderr")
        _interrupted_prepared_binding(prepared, outer, row, inputs, directory)
        for name in ("manifest", "implementation_acceptance", "plan"):
            bound(inputs[name])
        for ref in inputs["historical_references"].values():
            bound(ref)
        bound(prepared["derived_config"])
        child = _interrupted_launch_binding(
            root, row, command, inputs, directory, outer, phase, events, prepared)
        absent = [prefix + ".rc", prefix + ".pending-rc",
                  directory + "/p1.rc", directory + "/p1.result.json", directory + "/result.json"]
        absent += [directory + "/p2." + suffix
                   for suffix in ("rc", "stdout", "stderr", "metadata.json", "result.json")]
        attempt_id = uuid.uuid4().hex
        intent_rel = prefix + ".resource-recovery." + attempt_id + ".intent.json"
        outcome_rel = prefix + ".resource-recovery." + attempt_id + ".outcome.json"
        _need(all(_missing(root, rel) for rel in absent + [intent_rel, outcome_rel]),
              "LATER_OR_PRIOR_RECOVERY_EVIDENCE")
        def unchanged():
            _need(all(_missing(root, rel) for rel in absent), "LATER_TERMINAL_EVIDENCE")
            _need(all(_snapshot(root, rel) == saved for rel, saved in snapshots.items()),
                  "EVIDENCE_CHANGED")
            current = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
            current_task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            _need(current is not None and dict(current) == original_row
                  and current_task is not None and dict(current_task) == original_task
                  and build_records.build_event_rows(conn, bid) == events
                  and not conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()
                  and _snapshot(root, lock_rel, 4096) == lock_snapshot, "CONTROL_OR_LOCK_CHANGED")
        def absence():
            _need(all(build_resources._terminal_lock_pid_state(pid) == "not_running"
                      for pid in (row["pid"], child)), "NATIVE_PID_PRESENT_OR_UNKNOWN")
            observed = build_resources._main_killed_workload_absence(root, row, additional_roots=(child,))
            _need(observed is not None, "NATIVE_WORKLOAD_NOT_ABSENT")
            return observed
        observations = [absence()]
        unchanged()
        intent = {"schema": "INTERRUPTED_GENERATION_RESOURCE_RECOVERY_INTENT_V1",
            "build_id": bid, "attempt_id": attempt_id, "actor": "main", "task_id": row["task_id"], "run_id": row["run_id"],
            "resource_only": True, "child_exit_unknown": True, "actual_child_exit": None,
            "historical_state": "FAILED", "historical_exit_code": 1,
            "supervisor_pid": row["pid"], "child_pid": child, "acquisition_receipt": receipt,
            "original_event_ids": [e["event_id"] for e in events],
            "original_event_sha256": _digest(json.dumps(events, sort_keys=True,
                ensure_ascii=False, separators=(",", ":")).encode("utf-8")),
            "evidence": {rel: {"bytes": len(saved[0]), "sha256": _digest(saved[0]),
                              "identity": list(saved[1])} for rel, saved in snapshots.items()},
            "first_native_absence": observations[0], "created_at_utc": _utc(),
            "intent_is_not_release_or_commit_certificate": True}
        intent_ref = _write_exclusive(root, intent_rel, intent)
        # Final byte/row/lock checks followed by a fresh complete native inventory.
        unchanged()
        observations.append(absence())
        unchanged()
        _need(all(build_resources._terminal_lock_pid_state(pid) == "not_running"
                  for pid in (row["pid"], child)), "FINAL_NATIVE_PID_CHECK")
        _need(all(_missing(root, rel) for rel in absent)
              and _snapshot(root, lock_rel, 4096) == lock_snapshot,
              "FINAL_TERMINAL_OR_LOCK_CHANGE")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError) as exc:
        if eligible:
            emit_err("INTERRUPTED_GENERATION_RECOVERY_REFUSED=" + type(exc).__name__ + ":" + str(exc))
        return False

    # Use the original acquisition receipt, never a new receipt made from a pathname.
    released = build_resources.release_lean_resource_lock(root, receipt)
    if not released or not _missing(root, lock_rel):
        emit_err("INTERRUPTED_GENERATION_RECOVERY_REFUSED=PINNED_RELEASE_NOT_CONFIRMED")
        return False
    outcome = {"schema": "INTERRUPTED_GENERATION_RESOURCE_RECOVERY_OUTCOME_V1",
        "build_id": bid, "attempt_id": attempt_id, "intent": intent_ref, "pinned_release_returned": True,
        "resource_only": True, "actual_child_exit": None, "child_exit_unknown": True,
        "historical_failed_result_preserved": True, "build_row_unchanged": True,
        "native_absence_observations": observations, "released_at_utc": _utc(),
        "sqlite_commit_observed": False}
    # An exception here propagates: successful release must not be reported as a
    # successful transaction. The fsynced intent survives any SQLite rollback.
    outcome_ref = _write_exclusive(root, outcome_rel, outcome)
    emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"],
        build_id=bid, agent="main", root=root,
        payload={"kind": "INTERRUPTED_GENERATION_RESOURCE_RECOVERY",
                 "resource_only": True, "build_row_unchanged": True,
                 "historical_state": "FAILED", "historical_exit_code": 1,
                 "actual_child_exit": None, "child_exit_unknown": True,
                 "supervisor_pid": row["pid"], "child_pid": child,
                 "intent": intent_ref, "outcome": outcome_ref})
    emit("INTERRUPTED_GENERATION_LOCK_RECOVERED=" + bid)
    return True

def reap_finished_and_sweep_ghosts(
    conn: sqlite3.Connection, root: Path, db: Path,
    timeout_s: Optional[int] = None,
    *, recover_timeout_locks: bool = False,
) -> tuple[int, int, int]:
    """Finalize RUNNING jobs with a real rc. GHOST only if pid unset+aged or query fails.

    Clean exits must not be stamped GHOST_RUNNING / exit_code=-9.
    The legacy elapsed-time branch is available only under a positive resource
    policy. An unbound legacy PID cannot establish a current owned result.
    """
    ttl = broker_wall_budget(root, timeout_s)
    reaped = 0
    ghosted = 0
    timed_out = 0
    rows = list(conn.execute("SELECT * FROM builds WHERE state='RUNNING'"))
    for row in rows:
        bid = str(row["build_id"])
        if intent.ordinary_monitored(row):
            prepared = build_terminal._active_terminal_preparation(root, row)
            if prepared is None:
                emit_err("ORDINARY_LEAN_TERMINAL_UNKNOWN=" + bid)
                continue  # A writer transaction never starts an expensive terminal observation.
            strict_rc = prepared.rc
            ckey, fp, fingerprint_error = prepared.fingerprint
            build_terminal.finalize_executed_build(conn, root, row, strict_rc, ckey, fp,
                                    fingerprint_error=fingerprint_error)
            current = conn.execute("SELECT state FROM builds WHERE build_id=?", (bid,)).fetchone()
            if current is not None and current["state"] in {"DONE", "FAILED"}:
                reaped += 1
            continue  # Every strict receipt, including canonical rc, remains immutable.
        exit_path = build_records.build_exit_path(db, bid)
        file_rc = build_records.read_build_exit_file(exit_path)
        if file_rc is None and ttl is None:
            emit_err("BUILD_NATIVE_TERMINAL_RECEIPT_REQUIRED=" + bid)
            continue  # Never poll or kill a legacy process by cached PID alone.
        prepared = build_terminal._active_terminal_preparation(root, row)
        ckey, fp, fingerprint_error = (prepared.fingerprint if prepared is not None else
                                      build_fingerprint.observe_job_fingerprint(root, row))
        if file_rc is not None:
            build_terminal.finalize_executed_build(conn, root, row, file_rc, ckey, fp,
                                    fingerprint_error=fingerprint_error)
            if str(row["build_kind"] or "") not in {FRESH_KIND, tree.TREE_KIND, recovery.RECOVERY_KIND}:
                try:
                    exit_path.unlink()
                except OSError:
                    pass
            reaped += 1
            continue
        pid = row["pid"]
        if pid is None:
            age = age_seconds(row["started_at"] or row["created_at"] or "")
            if age >= 2:
                build_records.mark_ghost_running_build(conn, root, row)
                ghosted += 1
            continue
        try:
            status, rc = resource_native.poll_pid_exit(int(pid))
        except (TypeError, ValueError):
            status, rc = "query_failed", None
        if status == "running":
            if running_build_past_ttl(row, ttl) and timeout_running_build(conn, root, db, row, ckey, fp):
                timed_out += 1
                emit(f"TIMEOUT_RESOURCE={bid}")
            continue
        if status == "exited" and rc is not None:
            build_terminal.finalize_executed_build(conn, root, row, int(rc), ckey, fp,
                                    fingerprint_error=fingerprint_error)
            if str(row["build_kind"] or "") not in {FRESH_KIND, tree.TREE_KIND, recovery.RECOVERY_KIND}:
                try:
                    exit_path.unlink()
                except OSError:
                    pass
            reaped += 1
            continue
        build_records.mark_ghost_running_build(conn, root, row)
        ghosted += 1
    if ghosted:
        build_records.refresh_full_waiting(conn)
    recovered = recover_terminal_resource_lock(conn, root, db)
    if not recovered:
        recovered = recover_main_killed_resource_lock(conn, root, db)
    if not recovered and recover_timeout_locks:
        recovered = recover_timeout_resource_lock(conn, root, db)
        if not recovered:
            # Explicit Main reap-only only; no resettlement of historical FAILED.
            recover_interrupted_generation(conn, root, db)
    return reaped, ghosted, timed_out

def broker_wall_budget(root, requested):
    """The typed resource policy governs elapsed-time actions on this host."""
    try:
        budget = build_resources.load_budget(root)
    except FileNotFoundError:
        # No resource authority to kill a process based on its age.
        return None
    if budget is None or budget["MAX_DURATION_SECONDS"] == 0:
        return None
    return policy.resolve_build_timeout_s(requested)

def running_build_past_ttl(row: sqlite3.Row, timeout_s: int) -> bool:
    """True when started_at + timeout < now. Empty timestamps count as expired."""
    ttl = int(timeout_s) if timeout_s and int(timeout_s) > 0 else DEFAULT_BUILD_TIMEOUT_S
    try:
        started = str(row["started_at"] or row["created_at"] or "")
    except (KeyError, IndexError, TypeError):
        started = ""
    return age_seconds(started) >= float(ttl)

def timeout_running_build(
    conn: sqlite3.Connection,
    root: Path,
    db: Path,
    row: sqlite3.Row,
    ckey: str,
    fp: str,
) -> bool:
    """Record controller timeout while retaining original PID and exit evidence.

    A kill attempt is not an actual child exit or a process-absence receipt.

    Does not requeue this row. The existing neg-cache retry policy records
    TIMEOUT_RESOURCE so unchanged content cannot grab another Lake token.
    """
    if broker_wall_budget(root, None) is None:
        emit_err("BUILD_ELAPSED_TERMINATION_DISABLED=" + str(row["build_id"]))
        return False
    if intent.ordinary_monitored(row):
        emit_err("ORDINARY_LEAN_V2_TIMEOUT_UNKNOWN=" + str(row["build_id"]))
        return False  # No kill or accounting transition from timeout/PID evidence alone.
    pid = row["pid"]
    try:
        pid_i = int(pid) if pid is not None else None
    except (TypeError, ValueError):
        pid_i = None
    resource_native.kill_pid(pid_i)
    bid = str(row["build_id"])
    cls = str(row["class"] or "").upper()
    argv = build_records.parse_build_argv(row)
    conn.execute(
        "UPDATE builds SET state='FAILED', tokens=0, finished_at=?, exit_code=? "
        "WHERE build_id=?",
        (now_iso(), TIMEOUT_FAIL, bid),
    )
    if cls == "B3":
        build_records.refresh_full_waiting(conn)
    if (bnc is not None and ckey == str(row["content_key"] or "") and ckey
            and fp == str(row["content_fingerprint"] or "")
            and build_fingerprint.fingerprint_is_bound(fp,root)):
        bnc.record_failure(
            conn,
            content_key=ckey,
            target_key=str(row["target_key"] or ""),
            fail_class=bnc.FAIL_TIMEOUT_RESOURCE,
            argv=argv,
            fingerprint_json=build_fingerprint.fingerprint_payload(fp),
            failed_at=now_iso(),
            exit_code=TIMEOUT_FAIL,
        )
    emit_event(
        conn,
        "BUILD_FAIL",
        task_id=row["task_id"] or "",
        run_id=row["run_id"] or "",
        build_id=bid,
        payload={
            "exit_code": TIMEOUT_FAIL,
            "class": cls,
            "content_key": ckey,
            "content_fingerprint": fp,
            "drain": True,
            "reason": "TIMEOUT_RESOURCE",
            "fail_class": "TIMEOUT_RESOURCE",
        },
        root=root,
    )
    # Preserve any raced real runner .rc and the actual PID; neither is invented.
    return True

def recover_terminal_resource_lock(
    conn: sqlite3.Connection, root: Path, db: Path,
) -> bool:
    """Recover only an authenticated, finished, GC-failed BUILD's orphan lock.

    Resource reconciliation only: the historical FAILED/-9 row and every runner
    sidecar remain unchanged. Called inside the existing Main write transaction.
    Unknown holders, live/unknown processes, or any identity drift fail closed.
    """
    if not conn.in_transaction:
        return False
    root = root.resolve()
    lock_path = lean_lock.build_lock_path(root)


    try:
        lock_snapshot = evidence_io.recovery_file_snapshot(lock_path, change_reason='resource recovery input changed while reading')
        match = re.fullmatch(rb"BUILD:([A-Za-z0-9._-]+):(B[123])", lock_snapshot[0])
        if match is None:
            return False
        bid, cls = (part.decode("ascii") for part in match.groups())
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None:
            return False
        original_row = dict(row)
        if (row["state"] != "FAILED" or row["exit_code"] != -9 or row["tokens"] != 0
                or row["class"] != cls or row["plane"] != "BUILD"
                or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] != "LEASE_AND_SCOPE_VALIDATED"
                or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()):
            return False
        kind, target = row["build_kind"], row["validated_target"]
        # Whole-project/replay jobs require other evidence and are not repaired here.
        if kind not in {"LEAN_FILE", "LAKE_MODULE"}:
            return False
        ok, _reason, canonical, source_path = request_protocol.validate_build_target(root, kind, target)
        if (not ok or canonical != target or source_path is None
                or intent._recorded_build_policy(kind, canonical)["resource_class"] != cls):
            return False
        command = intent._recorded_intent_command(kind, canonical)
        if build_records.parse_build_argv(row) != command:
            return False

        request_path = root / str(row["request_path"] or "")
        physical_request = request_queue.resolve_request_path(root, request_path)
        exit_path = build_records.build_exit_path(db, bid)
        metadata_path = exit_path.with_suffix(".metadata.json")
        snapshots = {path: evidence_io.recovery_file_snapshot(path, change_reason='resource recovery input changed while reading') for path in
                     (physical_request, source_path, exit_path, metadata_path)}
        request, request_id, errors = request_protocol.read_build_request_file(root, request_path)
        if (errors or not isinstance(request, dict)
                or request_id != row["source_request_id"]
                or request.get("request_sha256") != row["source_request_sha256"]):
            return False
        fields = {"task_id": "task_id", "run_id": "run_id", "worker_id": "worker_id",
                  "lease_id": "lease_id", "build_kind": "build_kind",
                  "target": "validated_target", "source_fingerprint": "source_fingerprint"}
        if any(not row[col] or request.get(field) != row[col] for field, col in fields.items()):
            return False
        source_sha = hashlib.sha256(snapshots[source_path][0]).hexdigest()
        if source_sha != row["source_fingerprint"]:
            return False

        metadata = json.loads(snapshots[metadata_path][0].decode("utf-8"))
        marker = snapshots[exit_path][0].decode("ascii").strip()
        if not isinstance(metadata, dict) or not re.fullmatch(r"-?[0-9]+", marker):
            return False
        runner_rc = metadata.get("returncode")
        pid = row["pid"]
        if (metadata.get("schema") != "BUILD_RUNNER_LOG_V1"
                or metadata.get("state") != "FINISHED"
                or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or metadata.get("command") != command
                or type(pid) is not int or pid <= 0
                or type(metadata.get("runner_pid")) is not int or metadata["runner_pid"] != pid
                or type(runner_rc) is not int or runner_rc != int(marker)
                or not isinstance(metadata.get("cwd"), str)
                or Path(metadata["cwd"]).resolve() != root):
            return False
        for field, suffix in (("stdout_path", ".stdout"), ("stderr_path", ".stderr")):
            if (not isinstance(metadata.get(field), str)
                    or (root / metadata[field]).resolve() != exit_path.with_suffix(suffix).resolve()):
                return False
        times = [row["started_at"], metadata.get("started_at_utc"),
                 metadata.get("finished_at_utc"), row["finished_at"]]
        if any(not isinstance(value, str) or not value for value in times):
            return False
        parsed = [parse_iso(value) for value in times]
        if any(value is None for value in parsed) or not all(
                left <= right for left, right in zip(parsed, parsed[1:])):
            return False
        if build_resources._terminal_lock_pid_state(pid) != "not_running":
            return False

        # Main's transaction serializes control-plane writers. This is an explicit
        # immediate identity recheck, not a claim of atomic cross-filesystem state.
        if any(evidence_io.recovery_file_snapshot(path, change_reason='resource recovery input changed while reading') != saved for path, saved in snapshots.items()):
            return False
        current = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if (current is None or dict(current) != original_row
                or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()
                or evidence_io.recovery_file_snapshot(lock_path, change_reason='resource recovery input changed while reading') != lock_snapshot):
            return False
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError):
        return False

    try:
        recovery_receipt = lean_lock.receipt_from_snapshot(lock_snapshot[0], lock_snapshot[1])
    except (ValueError, TypeError):
        return False
    if not build_resources.release_lean_resource_lock(root, recovery_receipt) or lock_path.exists():
        return False
    emit_event(
        conn, "PROGRESS", task_id=str(row["task_id"]), run_id=str(row["run_id"]),
        build_id=bid, agent="main", root=root,
        payload={
            "kind": "TERMINAL_BUILD_RESOURCE_RECOVERY",
            "holder": lock_snapshot[0].decode("ascii"),
            "historical_state": "FAILED", "historical_exit_code": -9,
            "runner_returncode": runner_rc, "runner_pid": pid,
            "build_row_unchanged": True, "resource_only": True,
            "request_id": request_id, "request_sha256": row["source_request_sha256"],
            "source_fingerprint": source_sha,
            "evidence_sha256": {str(path.relative_to(root)).replace("\\", "/"):
                               hashlib.sha256(saved[0]).hexdigest()
                               for path, saved in snapshots.items()},
            "metadata_finished_at_utc": metadata["finished_at_utc"],
        },
    )
    emit(f"TERMINAL_BUILD_LOCK_RECOVERED={bid}")
    return True

def recover_main_killed_resource_lock(
    conn: sqlite3.Connection, root: Path, db: Path,
) -> bool:
    """Reconcile only a canonical Main B1 controller-failure with no target rc.

    The old authenticated FINISHED/rc recovery remains separate and unchanged.
    This never turns controller -9 into a target exit, rewrites a historical row,
    manufactures a terminal sidecar, or executes the failed job.
    """
    if not conn.in_transaction:
        return False
    root = root.resolve()
    lock_path = lean_lock.build_lock_path(root)


    try:
        lock_snapshot = evidence_io.recovery_file_snapshot(lock_path, change_reason='recovery input changed while reading')
        match = re.fullmatch(rb"BUILD:([A-Za-z0-9._-]+):B1", lock_snapshot[0])
        if match is None:
            return False
        bid = match.group(1).decode("ascii")
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None:
            return False
        original_row = dict(row)
        if (row["state"] != "FAILED" or row["exit_code"] != -9 or row["tokens"] != 0
                or row["class"] != "B1" or row["plane"] != "BUILD"
                or row["build_kind"] != "LEAN_FILE"
                or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] != "MAIN_STRUCTURED_VALIDATED"
                or not row["task_id"] or not row["run_id"]
                or type(row["pid"]) is not int or row["pid"] <= 0
                or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()):
            return False
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
        if task is None:
            return False
        original_task = dict(task)
        command, reason = build_fingerprint.recorded_failed_lean_file_policy(root, row, task)
        if reason or command is None or build_records._execution_guard_request_provenance(conn, root, row):
            return False
        ok, _reason, canonical, source = request_protocol.validate_build_target(
            root, row["build_kind"], row["validated_target"])
        if not ok or canonical != row["validated_target"] or source is None:
            return False
        events = _main_killed_event_binding(conn, row, canonical, bid)
        if events is None:
            return False
        request_event, admission_event, granted_event = events
        exit_path = build_records.build_exit_path(db, bid)
        if exit_path.exists() or exit_path.is_symlink():
            return False
        metadata_path = exit_path.with_suffix(".metadata.json")
        paths = (source, metadata_path, exit_path.with_suffix(".stdout"),
                 exit_path.with_suffix(".stderr"))
        snapshots = {path: evidence_io.recovery_file_snapshot(path, change_reason='recovery input changed while reading') for path in paths}
        source_sha = hashlib.sha256(snapshots[source][0]).hexdigest()
        if source_sha != row["source_fingerprint"]:
            return False
        metadata = evidence_io._main_killed_json_object(snapshots[metadata_path][0].decode("utf-8-sig"))
        if (metadata.get("schema") != "BUILD_RUNNER_LOG_V1"
                or metadata.get("state") != "RUNNING"
                or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or metadata.get("command") != command
                or type(metadata.get("runner_pid")) is not int
                or metadata["runner_pid"] != row["pid"]
                or any(key not in metadata or metadata[key] is not None for key in
                       ("returncode", "finished_at_utc", "duration_seconds", "runner_error"))
                or not isinstance(metadata.get("cwd"), str)
                or Path(metadata["cwd"]).resolve() != root):
            return False
        for field, suffix in (("stdout_path", ".stdout"), ("stderr_path", ".stderr")):
            if (not isinstance(metadata.get(field), str)
                    or (root / metadata[field]).resolve() != exit_path.with_suffix(suffix).resolve()):
                return False
        values = [row["created_at"], request_event["ts"], admission_event["ts"],
                  row["started_at"], granted_event["ts"], metadata.get("started_at_utc"),
                  row["finished_at"]]
        if any(not isinstance(value, str) or not value for value in values):
            return False
        times = [parse_iso(value) for value in values]
        if (any(value is None for value in times)
                or not all(left <= right for left, right in zip(times, times[1:]))
                or times[-1] > datetime.now(timezone.utc)):
            return False
        observations = []
        for _ in range(2):
            if build_resources._terminal_lock_pid_state(row["pid"]) != "not_running":
                return False
            observed = build_resources._main_killed_workload_absence(root, row)
            if observed is None:
                return False
            observations.append(observed)
        if (build_resources._terminal_lock_pid_state(row["pid"]) != "not_running"
                or exit_path.exists() or exit_path.is_symlink()
                or any(evidence_io.recovery_file_snapshot(path, change_reason='recovery input changed while reading') != saved for path, saved in snapshots.items())):
            return False
        current = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        current_task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
        if (current is None or dict(current) != original_row
                or current_task is None or dict(current_task) != original_task
                or build_records.build_event_rows(conn, bid) != events
                or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()
                or evidence_io.recovery_file_snapshot(lock_path, change_reason='recovery input changed while reading') != lock_snapshot):
            return False
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError):
        return False

    try:
        recovery_receipt = lean_lock.receipt_from_snapshot(lock_snapshot[0], lock_snapshot[1])
    except (ValueError, TypeError):
        return False
    if not build_resources.release_lean_resource_lock(root, recovery_receipt) or lock_path.exists():
        return False
    emit_event(
        conn, "PROGRESS", task_id=str(row["task_id"]), run_id=str(row["run_id"]),
        build_id=bid, agent="main", root=root,
        payload={
            "kind": "MAIN_KILLED_BUILD_RESOURCE_RECOVERY",
            "holder": lock_snapshot[0].decode("ascii"),
            "historical_state": "FAILED", "historical_exit_code": -9,
            "actual_target_exit": None, "runner_metadata_state": "RUNNING",
            "runner_pid": row["pid"], "target_terminal_receipt_present": False,
            "resource_only": True, "build_row_unchanged": True,
            "request_id": row["source_request_id"],
            "request_sha256": row["source_request_sha256"],
            "source_fingerprint": source_sha,
            "original_lifecycle_event_ids": [event["event_id"] for event in events],
            "controller_failure_basis": "FAILED/-9 after canonical grant; no target/ghost terminal event",
            "process_absence_observations": observations,
            "evidence_sha256": {str(path.relative_to(root)).replace("\\", "/"):
                               hashlib.sha256(saved[0]).hexdigest()
                               for path, saved in snapshots.items()},
        },
    )
    emit(f"MAIN_KILLED_BUILD_LOCK_RECOVERED={bid}")
    return True

def recover_timeout_resource_lock(
    conn: sqlite3.Connection, root: Path, db: Path,
) -> bool:
    """Reconcile one observed canonical Main B1 FAILED/124 resource, not its result.

    Only the explicit Main reap-only call enables this route. Historical task
    completion and a timeout-cleared DB pid are permitted; immutable launch
    associations must instead supply both original positive PIDs. Current
    absence is not a past child return code or a complete lifecycle proof.
    """
    if not conn.in_transaction:
        return False
    root = root.resolve()


    try:
        lock_path, lock_snapshot = _timeout_snapshot(root, "tools/coordinator/.lean_resource.lock", 4096)
        match = re.fullmatch(rb"BUILD:([A-Za-z0-9._-]+):B1", lock_snapshot[0])
        if match is None:
            return False
        bid = observation._build_id(match.group(1).decode("ascii"))
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None:
            return False
        original = _timeout_original_binding(conn, root, row, bid, lock_snapshot)
        if original is None:
            return False
        original_row, original_task, command, target, events, receipt = original

        exit_rel = ".coord/build_exit/" + bid
        obs_rel = ".coord/build_observations/" + bid
        if (build_records.build_exit_path(db, bid).resolve() != root / (exit_rel + ".rc")
                or not _timeout_missing(root, exit_rel + ".rc")
                or not _timeout_missing(root, obs_rel + ".supervisor-terminal.json")):
            return False
        # Keep exact raw streams, historical observation inputs and current
        # recovery source files stable. They are distinct source generations.
        relatives = [target] + [exit_rel + suffix for suffix in
                     (".metadata.json", ".stdout", ".stderr")]
        relatives += [obs_rel + suffix for suffix in
                      (".spec.json", ".grant.json", ".supervisor.jsonl", ".lake-child.jsonl",
                       ".supervisor.stdout.bin", ".supervisor.stderr.bin")]
        relatives += list(observation.SOURCE_FILES)
        snapshots = dict(_timeout_snapshot(root, relative) for relative in relatives)
        observed = _timeout_observation_binding(
            root, row, command, bid, receipt, snapshots, exit_rel, obs_rel)
        if observed is None:
            return False
        metadata, supervisor, child, main_pid, historical_sources, grant = observed
        if not _timeout_launch_binding(
                root, row, metadata, supervisor, child, main_pid, grant, events, snapshots, obs_rel):
            return False

        # The inventory helper needs a root PID; use an in-memory view bound
        # above, never backfill the historical database row.
        process_row = dict(row)
        process_row["pid"] = supervisor
        observations = []
        for _ in range(2):
            if any(build_resources._terminal_lock_pid_state(pid) != "not_running" for pid in (supervisor, child)):
                return False
            observed = build_resources._main_killed_workload_absence(
                root, process_row, additional_roots=(child,))
            if (type(observed) is not dict
                    or observed.get("scope") != "full Windows inventory; no runner/descendant/build workload; exact server-only Lean"
                    or type(observed.get("observed_process_count")) is not int
                    or observed["observed_process_count"] <= 0
                    or type(observed.get("allowed_language_servers")) is not list
                    or observed.get("descendant_roots") != sorted((supervisor, child))):
                return False
            observation._sha(observed.get("inventory_sha256"))
            observations.append(observed)
        if (any(build_resources._terminal_lock_pid_state(pid) != "not_running" for pid in (supervisor, child))
                or not _timeout_missing(root, exit_rel + ".rc") or not _timeout_missing(root, obs_rel + ".supervisor-terminal.json")
                or any(_timeout_snapshot(root, path.relative_to(root).as_posix())[1] != saved
                       for path, saved in snapshots.items())):
            return False
        current = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        current_task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
        if (current is None or dict(current) != original_row
                or current_task is None or dict(current_task) != original_task
                or build_records.build_event_rows(conn, bid) != events
                or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()
                or _timeout_snapshot(root, "tools/coordinator/.lean_resource.lock", 4096)[1] != lock_snapshot):
            return False
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            OverflowError, sqlite3.Error):
        return False

    if not build_resources.release_lean_resource_lock(root, receipt) or lock_path.exists():
        return False
    emit_event(
        conn, "PROGRESS", task_id=str(row["task_id"]), run_id=str(row["run_id"]),
        build_id=bid, agent="main", root=root,
        payload={
            "kind": "TIMEOUT_BUILD_RESOURCE_RECOVERY",
            "holder": receipt["holder"], "historical_state": "FAILED",
            "historical_exit_code": TIMEOUT_FAIL, "historical_pid": row["pid"],
            "runner_pid": supervisor, "direct_child_pid": child,
            "actual_target_exit": None, "target_terminal_receipt_present": False,
            "runner_metadata_state": "RUNNING", "build_row_unchanged": True,
            "resource_only": True, "runtime_qualified": False, "baseline_qualified": False,
            "original_acquisition_receipt_sha256": grant["acquisition_receipt_sha256"],
            "original_lifecycle_event_ids": [event["event_id"] for event in events],
            "source_request_id": row["source_request_id"],
            "source_request_sha256": row["source_request_sha256"],
            "source_fingerprint": row["source_fingerprint"],
            "process_absence_observations": observations,
            "process_scope": "current absence of recorded PIDs and bounded workload inventories; no historical full-tree/target-rc claim",
            "historical_launch_source_bindings": historical_sources,
            "current_recovery_source_bindings": {
                relative: _timeout_binding(root, snapshots, relative) for relative in observation.SOURCE_FILES},
            "evidence_sha256": {path.relative_to(root).as_posix(): observation._digest(saved[0])
                               for path, saved in snapshots.items()},
        },
    )
    emit("TIMEOUT_BUILD_LOCK_RECOVERED=" + bid)
    return True

def _main_killed_event_binding(conn, row, canonical, bid):
    events = build_records.build_event_rows(conn, bid)
    if [event["event_type"] for event in events] != [
            "BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED"]:
        return None
    request_event, admission_event, granted_event = events
    for event in (request_event, granted_event):
        if event["task_id"] != row["task_id"] or event["run_id"] != row["run_id"]:
            return None
    if admission_event["task_id"] or admission_event["run_id"]:
        return None
    requested, admitted, granted = [
        evidence_io._main_killed_json_object(event["payload"]) for event in events]
    expected = {"class": "B1", "state": "QUEUED", "content_key": row["content_key"],
                "target": canonical, "command_origin": "MAIN_CANONICAL_BUILDER",
                "build_kind": "LEAN_FILE", "validated_target": canonical,
                "intent_key": row["intent_key"]}
    if any(requested.get(key) != value for key, value in expected.items()):
        return None
    if (admitted.get("admission_status") != "ACCEPTED"
            or admitted.get("refusal_reason") != ""
            or admitted.get("content_key") != row["content_key"]
            or granted.get("class") != "B1" or granted.get("drain") is not True
            or type(granted.get("tokens")) is not int or granted["tokens"] <= 0
            or granted["tokens"] != row["cost"]):
        return None
    return events

def _interrupted_event_binding(conn, row, lock_snapshot, events):
    _need([e["event_type"] for e in events] ==
          ["BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED", "PROGRESS"],
          "ORIGINAL_EVENT_SEQUENCE")
    _need(all(type(e["event_id"]) is int and e["event_id"] > 0 for e in events)
          and all(a["event_id"] < b["event_id"] for a, b in zip(events, events[1:])),
          "EVENT_ID_ORDER")
    for event in (events[0], events[2], events[3]):
        _need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"],
              "EVENT_OWNER")
    _need(not events[1]["task_id"] and not events[1]["run_id"], "ADMISSION_OWNER")
    request, admitted, grant, terminal = [_json(e["payload"].encode("utf-8")) for e in events]
    request_expected = {"class": "B3", "state": "QUEUED", "content_key": row["content_key"],
        "target": row["validated_target"], "command_origin": row["command_origin"],
        "build_kind": row["build_kind"], "validated_target": row["validated_target"],
        "intent_key": row["intent_key"], "historical_predecessor_id": "",
        "trigger_type": row["trigger_type"], "checkpoint_ref": row["checkpoint_ref"]}
    _need(request == request_expected, "REQUEST_EVENT_BINDING")
    _need(admitted == {"trigger_type": row["trigger_type"], "checkpoint_ref": row["checkpoint_ref"],
        "admission_status": "ACCEPTED", "refusal_reason": "", "content_key": row["content_key"]},
        "ADMISSION_EVENT_BINDING")
    receipt = grant.get("resource_lock_receipt")
    _need(type(receipt) is dict and receipt.get("schema") == "LEAN_RESOURCE_LOCK_RECEIPT_V1"
          and receipt.get("evidence_kind") == "ACQUIRED_HANDLE"
          and receipt.get("holder", "").encode("ascii") == lock_snapshot[0]
          and receipt.get("identity") == dict(zip(IDENTITY_FIELDS, lock_snapshot[1]))
          and native_records._original_build_lock_receipt(conn, row) == receipt,
          "ORIGINAL_LOCK_RECEIPT")
    _need(type(row["cost"]) is int and row["cost"] > 0
          and type(grant.get("tokens")) is int
          and grant == {"class": "B3", "tokens": row["cost"], "drain": True,
                        "resource_lock_receipt": receipt}, "GRANT_EVENT_BINDING")
    wanted = {"kind": "BUILD_RESULT_UNQUALIFIED", "exit_code": 1,
        "actual_process_exit_code": None, "actual_process_kind": "LAST_PHASE_LAKE_CHILD",
        "supervisor_exit_code": 1, "supervisor_exit_observed": True, "process_started": True,
        "execution_observed": False, "child_pid": None,
        "child_termination_reason": "GENERATION_RECOVERY_PHASE_TERMINATION_UNVERIFIED",
        "resource_lock_receipt_present": True, "resource_lock_released": False,
        "class": "B3", "content_key": row["content_key"],
        "content_fingerprint": row["content_fingerprint"], "stale_input": False,
        "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE"}
    _need(all(key in terminal and type(terminal[key]) is type(value) and terminal[key] == value
              for key, value in wanted.items()), "UNQUALIFIED_RESULT_BINDING")
    _need(events[-1]["ts"] == row["finished_at"], "RESULT_TIME_BINDING")
    return receipt

def _interrupted_launch_binding(root, row, command, inputs, directory, outer, phase, events, prepared):
    _need(outer.get("schema") == "BUILD_RUNNER_GENERATION_RECOVERY_V1"
          and outer.get("state") == "STARTING"
          and outer.get("command") == command
          and outer.get("command_origin") == "MAIN_CANONICAL_BUILDER"
          and Path(outer.get("cwd", "")).resolve() == root
          and outer.get("runner_pid") == row["pid"] == outer.get("supervisor_pid")
          and all(key in outer and outer[key] is None for key in
                  ("returncode", "returncode_kind", "runner_error", "artifact_receipt",
                   "artifact_observation_error", "finished_at_utc"))
          and outer.get("logging_errors") == [], "OUTER_UNKNOWN_STATE")
    phases = outer.get("phases")
    _need(type(phases) is list and len(phases) == 2
          and phases[0] == {"phase": 1, "status": "STARTING", "gate_passed": False,
              "actual_child_pid": None, "actual_child_exit_code": None, "metadata": None,
              "result": None, "validation_error": None, "observed_child_outcome": {}}
          and phases[1] == {"phase": 2, "status": "NOT_STARTED_BY_PARENT",
                            "reason": "PHASE1_GATE_NOT_PAID"}, "OUTER_PHASES")
    child = phase.get("child_pid")
    _need(type(child) is int and 0 < child <= 0xFFFFFFFF and child != row["pid"]
          and phase.get("schema") == "BUILD_RUNNER_LOG_V1" and phase.get("state") == "RUNNING"
          and phase.get("runner_pid") == row["pid"] == phase.get("supervisor_pid")
          and phase.get("command") == inputs["actual_commands"][0]
          and phase.get("command_origin") == "MAIN_CANONICAL_BUILDER"
          and Path(phase.get("cwd", "")).resolve() == root
          and phase.get("lean_num_threads") == "1"
          and phase.get("stdout_path") == directory + "/p1.stdout"
          and phase.get("stderr_path") == directory + "/p1.stderr"
          and phase.get("logging_errors") == []
          and all(key in phase and phase[key] is None for key in NULL_TERMINAL_FIELDS),
          "PHASE_UNKNOWN_CHILD_BINDING")
    times = [_time(v) for v in (row["created_at"], events[0]["ts"], events[1]["ts"],
        row["started_at"], events[2]["ts"], prepared["prepared_at_utc"],
        outer["started_at_utc"], phase["started_at_utc"],
        phase["child_start_observed_before_utc"], phase["child_start_observed_after_utc"],
        row["finished_at"])]
    _need(all(a <= b for a, b in zip(times, times[1:]))
          and times[-1] <= datetime.now(timezone.utc), "LIFECYCLE_TIME_ORDER")
    return child

def _interrupted_original_binding(conn, root, row, lock_snapshot, bid):
    _need(row["state"] == "FAILED" and type(row["exit_code"]) is int
          and row["exit_code"] == 1 and type(row["tokens"]) is int
          and row["tokens"] == 0 and row["class"] == "B3"
          and row["plane"] == "BUILD" and row["exclusive"] == 1
          and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
          and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
          and row["admission_status"] == "ACCEPTED" and not row["refusal_reason"]
          and row["validated_target"] == recovery.RECOVERY_TARGET
          and row["task_id"] and row["run_id"]
          and type(row["pid"]) is int and 0 < row["pid"] <= 0xFFFFFFFF,
          "BUILD_CONTRACT")
    _need(not conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone(),
          "OTHER_BUILD_RUNNING")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    _need(task is not None, "ORIGINAL_TASK_MISSING")
    original_task = dict(task)
    _need(not build_records._execution_guard_request_provenance(conn, root, row),
          "ORIGINAL_MAIN_REQUEST_PROVENANCE")
    command = [recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET]
    _need(build_records.parse_build_argv(row) == command, "CANONICAL_COMMAND")
    fp = _json(row["content_fingerprint"].encode("utf-8"))
    _need(recovery.recovery_fingerprint_is_bound(fp)
          and recovery.canonical_hash(fp) == row["content_key"], "BOUND_FINGERPRINT")
    inputs = fp["recovery_inputs"]
    _need(recovery.canonical_hash(inputs["sources"]) == row["source_fingerprint"]
          == recovery.EXPECTED_SOURCE_SHA256, "SOURCE_VECTOR_BINDING")
    events = build_records.build_event_rows(conn, bid)
    receipt = _interrupted_event_binding(conn, row, lock_snapshot, events)
    return original_task, command, inputs, events, receipt

def _interrupted_prepared_binding(prepared, outer, row, inputs, directory):
    _need(prepared == outer.get("prepared") and prepared.get("broker_job") == tree.tree_job(row)
          and prepared.get("schema") == "LOCAL_TREE_INCREMENTAL_RECOVERY_PREPARED_V1"
          and prepared.get("receipt_directory") == directory
          and prepared.get("generation") == recovery.ORIGIN_GENERATION
          and prepared.get("origin_generation_build_id") == recovery.ORIGIN_BUILD_ID
          and prepared.get("inputs_before") == inputs
          and prepared.get("actual_commands") == inputs["actual_commands"],
          "PREPARED_BINDING")

def _timeout_snapshot(root, relative: str, limit: int = 6 * 1024 * 1024):
    path = observation._fixed(root, relative)
    before = observation._ordinary(path, directory=False)
    raw = observation._read(path, limit)
    after = observation._ordinary(path, directory=False)
    if observation._identity(before) != observation._identity(after):
        raise ValueError("timeout recovery input changed")
    return path, (raw, observation._identity(after))

def _timeout_missing(root, relative: str) -> bool:
    path = observation._fixed(root, relative)
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False

def _timeout_timestamp(value):
    if type(value) is not str or not value:
        raise ValueError("timeout recovery timestamp missing")
    parsed = parse_iso(value)
    if parsed is None or parsed.tzinfo is None:
        raise ValueError("timeout recovery timestamp invalid")
    return parsed

def _timeout_ordered(values):
    times = [_timeout_timestamp(value) for value in values]
    return all(left <= right for left, right in zip(times, times[1:]))

def _timeout_raw(root, snapshots, relative):
    return snapshots[root / relative][0]

def _timeout_binding(root, snapshots, relative):
    return observation._binding(root / relative, root, _timeout_raw(root, snapshots, relative))

def _timeout_original_binding(conn, root, row, bid, lock_snapshot):
    original_row = dict(row)
    if (row["state"] != "FAILED" or type(row["exit_code"]) is not int
            or row["exit_code"] != TIMEOUT_FAIL or type(row["tokens"]) is not int
            or row["tokens"] != 0 or row["class"] != "B1" or row["plane"] != "BUILD"
            or row["build_kind"] != "LEAN_FILE"
            or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
            or row["provenance_status"] != "MAIN_STRUCTURED_VALIDATED"
            or row["admission_status"] != "ACCEPTED" or row["refusal_reason"]
            or not row["task_id"] or not row["run_id"]
            or (row["pid"] is not None and
                (type(row["pid"]) is not int or not 0 < row["pid"] <= 0xFFFFFFFF))
            or conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' LIMIT 1").fetchone()):
        return None
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    if task is None:
        return None
    original_task = dict(task)
    # This is recovery of history, not execution admission: no active-task/
    # owner_run_id requirement and no reactivation of a completed task.
    command, reason = build_fingerprint.recorded_failed_lean_file_policy(root, row, task)
    if reason or command is None or build_records._execution_guard_request_provenance(conn, root, row):
        return None
    if (not re.fullmatch(r"BR-[A-Za-z0-9][A-Za-z0-9_-]{3,79}", row["source_request_id"])
            or not build_fingerprint.fingerprint_is_bound(row["content_fingerprint"])):
        return None
    target = row["validated_target"]
    events = build_records.build_event_rows(conn, bid)
    if ([event["event_type"] for event in events] !=
            ["BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED", "BUILD_FAIL"]):
        return None
    if (any(event["build_id"] != bid for event in events)
            or any(type(event["event_id"]) is not int or event["event_id"] <= 0 for event in events)
            or not all(a["event_id"] < b["event_id"] for a, b in zip(events, events[1:]))):
        return None
    for event in (events[0], events[2], events[3]):
        if event["task_id"] != row["task_id"] or event["run_id"] != row["run_id"]:
            return None
    if events[1]["task_id"] or events[1]["run_id"]:
        return None
    requested, admitted, granted, failed = [
        observation._json(event["payload"].encode("utf-8")) for event in events]
    if requested != {
            "class": "B1", "state": "QUEUED", "content_key": row["content_key"],
            "target": target, "command_origin": "MAIN_CANONICAL_BUILDER",
            "build_kind": "LEAN_FILE", "validated_target": target,
            "intent_key": row["intent_key"], "historical_predecessor_id": "",
            "trigger_type": "", "checkpoint_ref": ""}:
        return None
    if admitted != {"trigger_type": "", "checkpoint_ref": "",
            "admission_status": "ACCEPTED", "refusal_reason": "",
            "content_key": row["content_key"]}:
        return None
    receipt = observation._receipt(granted.get("resource_lock_receipt"), bid, "B1")
    if (type(row["cost"]) is not int or row["cost"] <= 0
            or granted != {"class": "B1", "tokens": row["cost"],
                           "drain": True, "resource_lock_receipt": receipt}
            or type(granted["tokens"]) is not int or granted["drain"] is not True
            or native_records._original_build_lock_receipt(conn, row) != receipt):
        return None
    if (failed != {"exit_code": TIMEOUT_FAIL, "class": "B1",
            "content_key": row["content_key"], "content_fingerprint": row["content_fingerprint"],
            "drain": True, "reason": "TIMEOUT_RESOURCE", "fail_class": "TIMEOUT_RESOURCE"}
            or type(failed["exit_code"]) is not int or failed["drain"] is not True):
        return None
    identity_names = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
    if (receipt["holder"].encode("utf-8") != lock_snapshot[0]
            or receipt["identity"] != dict(zip(identity_names, lock_snapshot[1]))):
        return None
    return original_row, original_task, command, target, events, receipt

def _timeout_observation_binding(root, row, command, bid, receipt, snapshots, exit_rel, obs_rel):
    target = row["validated_target"]
    if observation._digest(_timeout_raw(root, snapshots, target)) != row["source_fingerprint"]:
        return None
    metadata = observation._json(_timeout_raw(root, snapshots, exit_rel + ".metadata.json"))
    supervisor, child = metadata.get("supervisor_pid"), metadata.get("child_pid")
    if (type(supervisor) is not int or not 0 < supervisor <= 0xFFFFFFFF
            or type(child) is not int or not 0 < child <= 0xFFFFFFFF or child == supervisor
            or type(metadata.get("runner_pid")) is not int or metadata["runner_pid"] != supervisor
            or (row["pid"] is not None and row["pid"] != supervisor)
            or metadata.get("schema") != "BUILD_RUNNER_LOG_V1"
            or metadata.get("state") != "RUNNING"
            or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
            or metadata.get("command") != command
            or type(metadata.get("cwd")) is not str or Path(metadata["cwd"]).resolve() != root
            or any(key not in metadata or metadata[key] is not None for key in
                   ("returncode", "child_returncode", "returncode_kind",
                    "child_exit_observed_after_utc", "finished_at_utc",
                    "duration_seconds", "runner_error", "artifact_receipt"))
            or metadata.get("stdout_path") != exit_rel + ".stdout"
            or metadata.get("stderr_path") != exit_rel + ".stderr"):
        return None
    spec = observation._json(_timeout_raw(root, snapshots, obs_rel + ".spec.json"))
    fp_sha = observation._digest(row["content_fingerprint"].encode("utf-8"))
    historical_sources = spec.get("source_bindings")
    if type(historical_sources) is not dict or set(historical_sources) != set(observation.SOURCE_FILES):
        return None
    for relative, item in historical_sources.items():
        if (type(item) is not dict or set(item) != {"bytes", "sha256"}
                or type(item["bytes"]) is not int or not 0 < item["bytes"] <= observation.MAX_SOURCE_BYTES):
            return None
        observation._sha(item["sha256"])
        # Only builds.py is being repaired. Do not turn that necessary
        # difference into permission for unrelated runtime source drift.
        if relative != "tools/coordinator/builds.py" and item != {
                "bytes": len(_timeout_raw(root, snapshots, relative)), "sha256": observation._digest(_timeout_raw(root, snapshots, relative))}:
            return None
    if historical_sources[observation.CORE_PATH] != {
            "bytes": observation.CORE_BYTES, "sha256": observation.CORE_SHA256}:
        return None
    expected_spec = {
        "schema": observation.SPEC_SCHEMA, "actor": "main", "build_id": bid,
        "task_id": row["task_id"], "run_id": row["run_id"], "build_class": "B1",
        "canonical_command": command, "content_fingerprint_sha256": fp_sha,
        "source_bindings": historical_sources,
        "environment_policy": "EXACT_PASSED_MAPPING_ALLOWLIST23_V1",
        "runtime_qualified": False, "baseline_qualified": False}
    if (spec != expected_spec or spec["runtime_qualified"] is not False
            or spec["baseline_qualified"] is not False):
        return None
    grant = observation._json(_timeout_raw(root, snapshots, obs_rel + ".grant.json"))
    main_pid = grant.get("Main_pid")
    if type(main_pid) is not int or not 0 < main_pid <= 0xFFFFFFFF or main_pid in (supervisor, child):
        return None
    expected_grant = {
        "schema": observation.GRANT_SCHEMA, "actor": "main", "build_id": bid,
        "task_id": row["task_id"], "run_id": row["run_id"], "build_class": "B1",
        "canonical_command": command,
        "canonical_command_sha256": observation._digest(observation._canonical(command)),
        "content_fingerprint": row["content_fingerprint"], "content_fingerprint_sha256": fp_sha,
        "observation_spec_sha256": _timeout_binding(root, snapshots, obs_rel + ".spec.json")["sha256"],
        "spec_binding": _timeout_binding(root, snapshots, obs_rel + ".spec.json"), "source_bindings": historical_sources,
        "acquisition_receipt": receipt,
        "acquisition_receipt_sha256": observation._digest(observation._canonical(receipt)),
        "Main_call_site": "AFTER_ORIGINAL_BUILD_GRANTED_COMMIT",
        "created_at_utc": grant.get("created_at_utc"), "Main_pid": main_pid,
        "runtime_qualified": False, "baseline_qualified": False}
    if (grant != expected_grant or grant["runtime_qualified"] is not False
            or grant["baseline_qualified"] is not False):
        return None
    return metadata, supervisor, child, main_pid, historical_sources, grant

def _timeout_launch_binding(root, row, metadata, supervisor, child, main_pid, grant, events, snapshots, obs_rel):
    association = {key:grant[key] for key in (
        "build_id", "task_id", "run_id", "canonical_command_sha256",
        "content_fingerprint_sha256", "observation_spec_sha256", "acquisition_receipt_sha256")}
    launches = []
    for suffix, role, pid, owner in (
            (".supervisor.jsonl", "SUPERVISOR", supervisor, main_pid),
            (".lake-child.jsonl", "LAKE_CHILD", child, supervisor)):
        lines = _timeout_raw(root, snapshots, obs_rel + suffix).splitlines()
        if len(lines) != 1 or not lines[0]:
            return False
        event = observation._json(lines[0])
        ident = event.get("identity")
        if (event.get("schema") != observation.RECORD_SCHEMA
                or event.get("phase") != "AFTER_ORIGINAL_POPEN"
                or event.get("role") != role or event.get("status") != "OBSERVED_LIMITED_PHASE_I"
                or event.get("association") != association
                or event.get("grant_binding") != _timeout_binding(root, snapshots, obs_rel + ".grant.json")
                or type(ident) is not dict
                or ident.get("schema") != "ORIGINAL_POPEN_HANDLE_IDENTITY_V1"
                or ident.get("status") != "OBSERVED" or ident.get("role") != role
                or ident.get("association") != association
                or ident.get("handle_origin") != "BORROWED_ORIGINAL_POPEN_HANDLE"
                or type(ident.get("popen_pid")) is not int or ident["popen_pid"] != pid
                or type(ident.get("owner_pid")) is not int or ident["owner_pid"] != owner
                or ident.get("failures") != []):
            return False
        for record in (event, ident):
            if (record.get("runtime_qualified") is not False
                    or record.get("baseline_qualified") is not False
                    or record.get("proof_kind") != "NONE"
                    or record.get("A") != [] or record.get("discharged_obligations") != []):
                return False
        native = ident.get("native")
        if (type(native) is not dict or native.get("native_supported") is not True
                or type(native.get("pid_before")) is not int or native["pid_before"] != pid
                or type(native.get("pid_after")) is not int or native["pid_after"] != pid
                or type(native.get("creation_filetime_before")) is not int
                or native["creation_filetime_before"] <= 0
                or type(native.get("creation_filetime_after")) is not int
                or native["creation_filetime_after"] != native["creation_filetime_before"]
                or type(native.get("wait_result")) is not int or native["wait_result"] != 258
                or "terminal_exit_code" not in native or native["terminal_exit_code"] is not None
                or native.get("failures") != []
                or native.get("api_calls") != [
                    "GetProcessId:pid_before", "GetProcessTimes:creation_filetime_before",
                    "QueryFullProcessImageNameW", "WaitForSingleObject:zero_timeout",
                    "GetProcessId:pid_after", "GetProcessTimes:creation_filetime_after"]
                or type(native.get("image_path")) is not str or not native["image_path"]):
            return False
        if not _timeout_ordered([grant["created_at_utc"], event.get("observed_at_utc"),
                        ident.get("started_at_utc"), ident.get("finished_at_utc"),
                        row["finished_at"]]):
            return False
        launches.append(ident)
    metadata_observation = metadata.get("build_observation")
    if type(metadata_observation) is not dict:
        return False
    expected_launch = {
        "phase": "AFTER_ORIGINAL_POPEN", "status": "OBSERVED_LIMITED_PHASE_I",
        "event_offset": 0, "event_bytes": len(_timeout_raw(root, snapshots, obs_rel + ".lake-child.jsonl")),
        "event_sha256": _timeout_binding(root, snapshots, obs_rel + ".lake-child.jsonl")["sha256"], "persisted": True}
    if (metadata_observation != {"scope": "LIMITED_PHASE_I", "runtime_qualified": False,
                                "baseline_qualified": False, "launch": expected_launch}
            or metadata_observation["runtime_qualified"] is not False
            or metadata_observation["baseline_qualified"] is not False
            or metadata_observation["launch"]["persisted"] is not True):
        return False
    if not _timeout_ordered([
            row["created_at"], events[0]["ts"], events[1]["ts"],
            row["started_at"], events[2]["ts"], grant["created_at_utc"],
            launches[0]["started_at_utc"], launches[0]["finished_at_utc"],
            metadata.get("started_at_utc"), metadata.get("child_start_observed_before_utc"),
            metadata.get("child_start_observed_after_utc"),
            launches[1]["started_at_utc"], launches[1]["finished_at_utc"],
            row["finished_at"], events[3]["ts"], now_iso()]):
        return False
    return True
