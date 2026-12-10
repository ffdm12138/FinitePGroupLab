"""Explicit full-purpose Broker adapter and separately authorized Main settlement.

No import-time IO. This is not an existing coordinator command, a success fallback,
or permission for a worker to release a lock. Each Main action needs an exact
protected grant and a real authorization event. File deletion and SQLite events
are not jointly atomic; incomplete actions are never automatically replayed.
"""
from __future__ import annotations
from datetime import datetime, timezone
from strict_evidence_io import (RouteError, require, exact_keys, exact_json, canonical,
                                digest, instant, relative_path, _plain, _stat_key,
                                read_bytes, reference, read_ref, _bound, _open_db)
import stop_gate_state

import maintenance_journal

from contextlib import closing
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import sqlite3
from typing import Any
import arch2_collector as collector
import basis_inventory as replay
import execution_mode
import store
import core
import basis_generation as generation
import build_resources as broker
import lean_resource_lock

TARGET = "R9_ARCH2_FULL_ENVIRONMENT_V1"
PURPOSE = "FULL_ARCH2_ENVIRONMENT_INVENTORY_V1"
MODE = "collect-and-replay-union"
ROLE = "arch2:collect-direct-replay-union"
MAIN = "work/session/FRONTIER-20261115-R9/main/"
ROUTE_INDEX = MAIN + "ARCH2_FULL_PURPOSE_ROUTE_INDEX.json"
ADMISSION_INDEX = MAIN + "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX.json"
MODULE_PATH = "tools/coordinator/arch2_replay_settlement.py"
GRANT_SCHEMA = "ARCH2_MAIN_RESOURCE_SETTLEMENT_GRANT_V1"
AUTHORIZATION_KIND = "ARCH2_MAIN_RESOURCE_SETTLEMENT_AUTHORIZED_V1"
OUTCOME_KIND = "ARCH2_MAIN_RESOURCE_SETTLEMENT_RESULT_V1"
ACTION = "RELEASE_EXACT_FAILED_FULL_PURPOSE_LOCK_ONLY"
GENERATION_ACTION = "RELEASE_EXACT_FAILED_GENERATION_INSPECTION_LOCK_ONLY"
GENERATION_PURPOSE = "FAILED_BASIS_GENERATION_FIRST_INSPECTION_RESOURCE_ONLY"
GENERATION_MODE = "generation-first-inspection-resource-only"
GENERATION_MAIN = "work/session/R10-20261117/main/"
LIMITS = {"runtime_qualified": False, "baseline_qualified": False,
          "ARCH2": False, "proof_kind": "NONE"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_BID = re.compile(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}\Z")
_REF_KEYS = {"path", "bytes", "sha256"}
_RESULT_KEYS = {"schema", "purpose", "backend", "policy", "admission", "subject", "input",
    "command", "command_record", "actual_process_exit_code", "actual_process_kind",
    "adapter_exit_code", "command_attempts", "no_further_children", "terminal_evidence_qualified",
    "finished_at_utc", "observed_environment_inventory_qualified", "inventory", "validation_error",
    "external_source_artifact_bridge", "external_causal_evidence_requires_coverage_consumer", *LIMITS}
_META_KEYS = {"schema", "role", "argv", "cwd", "lean_num_threads", "supervisor_pid", "child_pid",
    "actual_child_exit_code", "returncode_kind", "execution_status",
    "child_start_observed_before_utc", "child_start_observed_after_utc",
    "child_exit_observed_after_utc", "finished_at_utc", "inputs_before_sha256",
    "inputs_after_sha256", "log_binding", "errors", "combined_stdout_stderr",
    "effective_input_qualification", "command_subject", "command_sha256",
    "child_creation_identity", "native_identity_helper", "original_wait",
    "native_identity_scope", "wait_timeout_count"}
_ADMISSION_KEYS = {"schema", "purpose", "mode", "policy", "collector_approval", "build_id",
    "task_id", "run_id", "validated_target", "source_request_sha256", "content_key",
    "static_inputs_sha256", "command"}


def _write_new(root: Path, relative: str, value: dict) -> dict:
    path = _plain(root, relative, existing=False)
    raw = canonical(value) + b"\n"
    with path.open("xb") as stream:
        written = stream.write(raw)
        require(type(written) is int and written == len(raw), "SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    require(read_bytes(root, relative) == raw, "WRITE_READBACK")
    bound = reference(root, relative)
    require(bound == {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
            "WRITE_FINAL_BINDING")
    return bound


def load_route(root: Path, target: str) -> dict:
    require(target == TARGET, "TARGET")
    route_ref = reference(root, ROUTE_INDEX)
    route = _bound(root, route_ref, main=True)
    exact_keys(route, {"schema", "target", "purpose", "policy"}, "ROUTE_INDEX_FIELDS")
    require(route["schema"] == "ARCH2_FULL_PURPOSE_ROUTE_INDEX_V1"
            and route["target"] == TARGET and route["purpose"] == PURPOSE, "ROUTE_INDEX")
    read_ref(root, route["policy"], main=True)
    return {"index": route_ref, "policy": route["policy"]}


def load_broker_context(root: Path, target: str) -> dict:
    route = load_route(root, target)
    context = collector.broker_context(root.resolve(), route["policy"])
    exact_keys(context, {"asset_id", "contract", "snapshot"}, "BROKER_CONTEXT_FIELDS")
    contract, snapshot = context["contract"], context["snapshot"]
    exact_keys(contract, {"purpose", "mode", "modules"}, "FULL_CONTRACT_FIELDS")
    require(context["asset_id"] == TARGET and contract["purpose"] == PURPOSE
            and contract["mode"] == MODE and contract["modules"] == snapshot["modules"]
            and type(contract["modules"]) is list and bool(contract["modules"])
            and all(type(m) is str and bool(m) for m in contract["modules"])
            and len(set(contract["modules"])) == len(contract["modules"]),
            "BROKER_CONTEXT")
    require(snapshot["target"] == TARGET and snapshot["purpose"] == PURPOSE
            and snapshot["policy"] == route["policy"]
            and snapshot["snapshot_sha256"] == digest(snapshot["static_inputs"]), "STATIC_SNAPSHOT")
    own = reference(root, MODULE_PATH)
    require(own in snapshot["static_inputs"]["implementation_refs"]
            and Path(__file__).resolve() == (root.resolve() / MODULE_PATH).resolve(),
            "CURRENT_ROUTE_IMPLEMENTATION")
    return context


def full_replay_fingerprint(root: Path, target: str) -> tuple[str, str]:
    context = load_broker_context(root, target)
    route = load_route(root, target)
    payload = {"class": "B2", "target": target, "argv": [replay.REPLAY_TAG, target],
        "basis_snapshot": context["snapshot"], "toolchain_identity": replay.toolchain_identity(root),
        "adapter_sha256": reference(root, "tools/coordinator/basis_replay.py")["sha256"],
        "runner_sha256": reference(root, "tools/coordinator/build_runner.py")["sha256"],
        "arch2_collector": context["snapshot"]["fingerprint_payload"],
        "arch2_route_index": route["index"]}
    require(payload["arch2_collector"]["policy"] == route["policy"], "ROUTE_CHANGED")
    return digest(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _admission_ref(root: Path, build_id: str, policy_ref: dict) -> dict:
    require(type(build_id) is str and _BID.fullmatch(build_id) is not None, "BUILD_ID")
    index = exact_json(read_bytes(root, ADMISSION_INDEX))
    exact_keys(index, {"schema", "admissions"}, "ADMISSION_INDEX_FIELDS")
    require(index["schema"] == "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX_V1"
            and type(index["admissions"]) is list, "ADMISSION_INDEX")
    matches, seen = [], set()
    for ref in index["admissions"]:
        value = _bound(root, ref, main=True)
        exact_keys(value, _ADMISSION_KEYS, "ADMISSION_FIELDS")
        require(ref["path"] not in seen, "DUPLICATE_ADMISSION_REFERENCE")
        seen.add(ref["path"])
        if value["build_id"] == build_id:
            require(value["schema"] == "ARCH2_DIRECT_COLLECTOR_ADMISSION_V1"
                    and value["validated_target"] == TARGET and value["purpose"] == PURPOSE
                    and value["mode"] == MODE and value["policy"] == policy_ref, "ADMISSION_SUBJECT")
            matches.append(ref)
    require(len(matches) == 1, "UNIQUE_INDEXED_ADMISSION")
    return matches[0]


def execute_broker(root: Path, target: str, build_id: str) -> int:
    root = root.resolve()
    require(target == TARGET, "TARGET")
    checked_row = replay.read_running_replay_job(root, target, build_id)
    current_source = load_broker_context(root, target)["snapshot"]["snapshot_sha256"]
    current_key, current_fingerprint = full_replay_fingerprint(root, target)
    replay.bind_running_replay_inputs(root, checked_row, source_fingerprint=current_source,
                                      content_key=current_key, content_fingerprint=current_fingerprint)
    route = load_route(root, target)
    admission = _admission_ref(root, build_id, route["policy"])
    prepared = collector.prepare_input(root, route["policy"], admission)
    exact_keys(prepared, {"subject", "input", "request"}, "PREPARED_INPUT_FIELDS")
    observed = collector.execute(root, route["policy"], admission, prepared["input"])
    exact_keys(observed, {"result", "result_reference", "actual_process_exit_code",
                         "adapter_exit_code"}, "EXECUTION_FIELDS")
    actual = observed["actual_process_exit_code"]
    code = observed["adapter_exit_code"]
    require(type(code) is int and (actual is None or type(actual) is int), "EXECUTION_INTEGER")
    # Preserve a real nonzero even if postprocessing/result validation failed.
    if type(actual) is int and actual != 0:
        require(code == actual, "NONZERO_REWRITTEN")
        return actual
    require(actual is not None or code != 0, "UNKNOWN_CANNOT_RETURN_ZERO")
    return code


def validate_running_broker_result(root: Path, row: Any) -> dict[str, str]:
    root = root.resolve()
    require(row["validated_target"] == TARGET and row["build_kind"] == "BASIS_REPLAY"
            and row["state"] == "RUNNING", "RUNNING_BROKER_ROW")
    route = load_route(root, TARGET)
    admission = _admission_ref(root, row["build_id"], route["policy"])
    directory = ".coord/arch2_direct/" + row["build_id"] + "/"
    input_ref = reference(root, directory + "input.json")
    result_ref = reference(root, directory + "result.json")
    evidence = collector.validate_running_result(root, route["policy"], admission, input_ref, result_ref)
    require(evidence["schema"] == "ARCH2_DIRECT_RUNNING_ZERO_EVIDENCE_V1"
            and evidence["result"] == result_ref and evidence["input"] == input_ref
            and type(evidence["actual_process_exit_code"]) is int
            and evidence["actual_process_exit_code"] == 0, "RUNNING_RESULT")
    # Existing Main finalizer owns this actual two-field evidence slot.
    return {key: result_ref[key] for key in ("path", "sha256")}



def _main_event(conn, event_ref: Any) -> tuple[dict, dict]:
    exact_keys(event_ref, {"event_id", "row_sha256"}, "EVENT_REFERENCE")
    require(type(event_ref["event_id"]) is int and event_ref["event_id"] > 0
            and type(event_ref["row_sha256"]) is str and _SHA.fullmatch(event_ref["row_sha256"]),
            "EVENT_REFERENCE_VALUE")
    row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_ref["event_id"],)).fetchone()
    require(row is not None, "EVENT_ABSENT")
    value = dict(row)
    require(digest(value) == event_ref["row_sha256"], "EVENT_CHANGED")
    payload = exact_json(value["payload"])
    require(type(payload) is dict, "EVENT_PAYLOAD")
    return value, payload


def _grant(root: Path, grant_ref: dict, now: datetime) -> dict:
    require(type(grant_ref) is dict and type(grant_ref.get("path")) is str
            and grant_ref["path"].startswith((MAIN, GENERATION_MAIN)), "PROTECTED_MAIN_REFERENCE")
    value = _bound(root, grant_ref)
    generation = value.get("action") == GENERATION_ACTION
    require(grant_ref["path"].startswith(GENERATION_MAIN if generation else MAIN),
            "PROTECTED_ACTION_MAIN_REFERENCE")
    extras = ({"original_events", "generation_failure", "inspection_source"} if generation
              else {"route_index", "policy", "admission", "input", "result"})
    exact_keys(value, {"schema", "action", "action_id", "root", "target", "purpose", "mode",
        "issued_at", "expires_at", "execution_context", "expected_build",
        "original_grant_event", "failed_result_event", "resource_lock_receipt",
        "implementation_refs", "quiescence_confirmed", *extras, *LIMITS}, "SETTLEMENT_GRANT_FIELDS")
    target_ok = (type(value["target"]) is str
                 and re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,127}", value["target"])
                 and value["target"] not in {TARGET, "R9_EXTERNAL_CAUSAL_ENVIRONMENT_V1"}
                 if generation else value["target"] == TARGET)
    require(value["schema"] == GRANT_SCHEMA and value["action"] == (GENERATION_ACTION if generation else ACTION)
            and value["root"] == str(root) and target_ok
            and value["purpose"] == (GENERATION_PURPOSE if generation else PURPOSE)
            and value["mode"] == (GENERATION_MODE if generation else MODE)
            and value["quiescence_confirmed"] is True
            and all(type(value[k]) is type(v) and value[k] == v for k, v in LIMITS.items()),
            "SETTLEMENT_GRANT")
    require(type(value["action_id"]) is str
            and re.fullmatch(r"RS-[A-Za-z0-9][A-Za-z0-9_-]{0,100}", value["action_id"]),
            "ACTION_ID")
    start, end = instant(value["issued_at"]), instant(value["expires_at"])
    require(start <= now < end and 0 < (end - start).total_seconds() <= 300,
            "EXPIRED_OR_INVALID_GRANT_WINDOW")
    identity = exact_keys(value["execution_context"],
        {"task_id", "run_id", "worker_id", "lease_id", "fencing_generation"}, "EXECUTION_CONTEXT")
    require(all(type(identity[k]) is str and bool(identity[k])
                for k in ("task_id", "run_id", "worker_id", "lease_id"))
            and type(identity["fencing_generation"]) is int and identity["fencing_generation"] >= 0,
            "EXECUTION_CONTEXT_VALUE")
    expected = exact_keys(value["expected_build"], {"build_id", "row_sha256"}, "EXPECTED_BUILD")
    require(type(expected["build_id"]) is str and _BID.fullmatch(expected["build_id"])
            and type(expected["row_sha256"]) is str and _SHA.fullmatch(expected["row_sha256"]),
            "EXPECTED_BUILD_VALUE")
    return value


def _authority(conn, grant: dict, grant_ref: dict, authorization_id: int,
               now: datetime) -> dict:
    """Main grant + actual official event authorize; a lease alone never does."""
    require(type(authorization_id) is int and authorization_id > 0, "AUTHORIZATION_EVENT_ID")
    row = conn.execute("SELECT * FROM events WHERE event_id=?", (authorization_id,)).fetchone()
    require(row is not None, "AUTHORIZATION_EVENT_ABSENT")
    event = dict(row)
    identity = grant["execution_context"]
    expected = {"kind": AUTHORIZATION_KIND, "grant": grant_ref, "action": grant["action"],
                "action_id": grant["action_id"], "target": grant["target"], "purpose": grant["purpose"],
                "build_id": grant["expected_build"]["build_id"],
                "execution_context": identity, **LIMITS}
    require(event["event_type"] == "PROGRESS" and event["agent"] == "main"
            and event["task_id"] == identity["task_id"] and event["run_id"] == identity["run_id"]
            and event["build_id"] == grant["expected_build"]["build_id"]
            and exact_json(event["payload"]) == expected
            and instant(grant["issued_at"]) <= instant(event["ts"]) <= now
            and instant(event["ts"]) < instant(grant["expires_at"]), "MAIN_AUTHORIZATION_EVENT")
    # Only actual observed table/column names. There is no assumed runs table.
    task = conn.execute("SELECT task_id,state,owner_run_id,heartbeat FROM tasks WHERE task_id=?",
                        (identity["task_id"],)).fetchone()
    lease = conn.execute(
        "SELECT lease_id,task_id,run_id,worker_id,state,issued_at,expires_at,last_heartbeat,"
        "fencing_generation FROM worker_leases WHERE lease_id=?", (identity["lease_id"],)).fetchone()
    require(task is not None and lease is not None, "CURRENT_EXECUTION_IDENTITY_ABSENT")
    require(task["state"] == "RUNNING" and task["owner_run_id"] == identity["run_id"]
            and lease["state"] == "ACTIVE"
            and all(lease[k] == identity[k] for k in
                    ("lease_id", "task_id", "run_id", "worker_id", "fencing_generation"))
            and type(lease["fencing_generation"]) is int, "CURRENT_EXECUTION_IDENTITY")
    heartbeat = instant(lease["last_heartbeat"])
    require(instant(lease["issued_at"]) <= heartbeat <= now < instant(lease["expires_at"])
            and 0 <= (now - heartbeat).total_seconds() <= 300
            and instant(task["heartbeat"]) <= now, "STALE_EXECUTION_IDENTITY")
    return {"event_id": authorization_id, "row_sha256": digest(event)}


def _control_gates(root: Path, conn) -> None:
    require(store.meta_get(conn, core.EXECUTION_TRANSITION_STATE_META, None) == "STABLE"
            and store.meta_get(conn, core.EXECUTION_TRANSITION_TARGET_META, None) == "",
            "MODE_METADATA_EXPLICIT")
    require(maintenance_journal.pending_policy_update(root) == "", "POLICY_PENDING")
    require(stop_gate_state.pending_stop_gate(root) == "", "STOP_PENDING")
    require(execution_mode.transition_state(conn) == "STABLE"
            and execution_mode.transition_target(conn) == "", "MODE_TRANSITION")
    # Even a corrupt/unreadable leftover journal is not silently treated as stable.
    require(not (root / execution_mode.JOURNAL_REL).exists()
            and not (root / execution_mode.LOCK_REL).exists(), "MODE_JOURNAL_OR_LOCK")
    require(conn.execute("SELECT COUNT(*) FROM builds WHERE state='RUNNING' OR tokens<>0")
            .fetchone()[0] == 0, "ACTIVE_BUILD_OR_TOKENS")


def _implementation_bindings(root: Path, refs: Any, *, generation: bool = False) -> dict[str, dict]:
    required = {
        MODULE_PATH, "tools/coordinator/basis_replay.py", "tools/coordinator/arch2_collector.py",
        "tools/coordinator/arch2_collector.lean", "tools/coordinator/basis_generation.py",
        "tools/coordinator/interrupted_generation_recovery.py", "tools/coordinator/lean_resource_lock.py",
        "tools/coordinator/core.py", "tools/coordinator/store.py", "tools/coordinator/policy_update.py",
        "tools/coordinator/stop_gate_control.py", "tools/coordinator/execution_mode.py",
        "tools/coordinator/maintenance_journal.py", "tools/coordinator/stop_gate_state.py"}
    if generation:
        required |= {"tools/coordinator/builds.py", "tools/coordinator/build_runner.py",
                     "tools/coordinator/basis_environment.py", "tools/coordinator/basis_inventory.py",
                     "tools/coordinator/generation_recovery.py"}
    require(type(refs) is list and len(refs) == len(required), "IMPLEMENTATION_REFERENCE_COUNT")
    result = {}
    for ref in refs:
        read_ref(root, ref)
        require(ref["path"] in required and ref["path"] not in result, "IMPLEMENTATION_REFERENCE_PATH")
        result[ref["path"]] = ref
    require(set(result) == required and Path(__file__).resolve() == (root / MODULE_PATH).resolve(),
            "IMPLEMENTATION_ORIGIN")
    return result


def _failed_build(conn, grant: dict) -> tuple[dict, dict, dict]:
    expected = grant["expected_build"]
    target = grant["target"]
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (expected["build_id"],)).fetchone()
    require(row is not None, "FAILED_BUILD_ABSENT")
    row = dict(row)
    require(digest(row) == expected["row_sha256"], "FAILED_BUILD_CHANGED")
    require(row["state"] == "FAILED" and type(row["tokens"]) is int and row["tokens"] == 0
            and type(row["exit_code"]) is int and row["exit_code"] != 0
            and row["build_kind"] == "BASIS_REPLAY" and row["validated_target"] == target
            and row["class"] == "B2" and row["resource_class"] == "B2"
            and collector.canonical_replay_row_policy(row, target) and type(row["exclusive"]) is int
            and row["exclusive"] == 0 and row["scheduling_policy"] == "MAIN_BASIS_REPLAY_HEAVY"
            and not row["worker_id"] and not row["lease_id"]
            and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
            and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
            and exact_json(row["cmd"]) == ["BASIS_REPLAY_V1", target]
            and type(row["pid"]) is int and row["pid"] > 0, "FAILED_BUILD_CONTRACT")
    granted, grant_payload = _main_event(conn, grant["original_grant_event"])
    failed, failure = _main_event(conn, grant["failed_result_event"])
    for event in (granted, failed):
        require(all(event[k] == row[k] for k in ("task_id", "run_id", "build_id")),
                "ORIGINAL_EVENT_JOB")
    require(granted["event_type"] == "BUILD_GRANTED" and grant_payload.get("drain") is True
            and grant_payload.get("class") == "B2"
            and grant_payload.get("resource_lock_receipt") == grant["resource_lock_receipt"],
            "ORIGINAL_ACQUIRED_EVENT")
    receipt = exact_keys(grant["resource_lock_receipt"],
                         {"schema", "evidence_kind", "holder", "identity"}, "LOCK_RECEIPT_FIELDS")
    require(receipt["schema"] == "LEAN_RESOURCE_LOCK_RECEIPT_V1"
            and receipt["evidence_kind"] == "ACQUIRED_HANDLE"
            and receipt["holder"] == "BUILD:" + row["build_id"] + ":B2", "ORIGINAL_ACQUIRED_RECEIPT")
    values = exact_keys(receipt["identity"], {"dev", "ino", "size", "mtime_ns", "ctime_ns"},
                        "LOCK_IDENTITY_FIELDS")
    require(all(type(x) is int and x >= 0 for x in values.values())
            and values["dev"] > 0 and values["ino"] > 0
            and values["size"] == len(receipt["holder"].encode("utf-8")), "LOCK_IDENTITY")
    require(failed["event_type"] == "PROGRESS" and failure.get("kind") == "BUILD_RESULT_UNQUALIFIED"
            and type(failure.get("exit_code")) is int and failure["exit_code"] == row["exit_code"]
            and failure.get("supervisor_exit_observed") is True
            and type(failure.get("supervisor_exit_code")) is int
            and failure.get("process_started") is True and failure.get("execution_observed") is False
            and failure.get("resource_lock_receipt_present") is True
            and failure.get("resource_lock_released") is False
            and failure.get("class") == "B2"
            and failure.get("content_key") == row["content_key"]
            and failure.get("content_fingerprint") == row["content_fingerprint"]
            and granted["event_id"] < failed["event_id"], "ORIGINAL_UNQUALIFIED_FAILURE")
    return row, failure, receipt


def terminal_evidence(root: Path, grant: dict, row: dict, failure: dict) -> dict:
    """Original Lake Popen termination only; no descendant/domain qualification."""
    root = root.resolve()
    route = load_route(root, TARGET)
    require(route["index"] == grant["route_index"] and route["policy"] == grant["policy"],
            "TERMINAL_ROUTE_CHANGED")
    require(_admission_ref(root, row["build_id"], route["policy"]) == grant["admission"],
            "TERMINAL_ADMISSION_INDEX")
    admission = _bound(root, grant["admission"], main=True)
    exact_keys(admission, _ADMISSION_KEYS, "TERMINAL_ADMISSION_FIELDS")
    require(all(admission[k] == row[k] for k in
                ("build_id", "task_id", "run_id", "validated_target", "source_request_sha256", "content_key"))
            and admission["command"] == ["BASIS_REPLAY_V1", TARGET], "TERMINAL_ADMISSION_ROW")
    fingerprint = exact_json(row["content_fingerprint"])
    require(digest(fingerprint) == row["content_key"]
            and fingerprint["class"] == "B2" and fingerprint["target"] == TARGET
            and fingerprint["argv"] == ["BASIS_REPLAY_V1", TARGET]
            and fingerprint["arch2_route_index"] == grant["route_index"], "ADMITTED_FINGERPRINT")
    snapshot = fingerprint["basis_snapshot"]
    static = snapshot["static_inputs"]
    require(snapshot["schema"] == "ARCH2_DIRECT_REQUEST_SNAPSHOT_V1"
            and snapshot["target"] == TARGET and snapshot["purpose"] == PURPOSE
            and snapshot["mode"] == MODE and snapshot["policy"] == grant["policy"]
            and snapshot["snapshot_sha256"] == digest(static) == admission["static_inputs_sha256"]
            and row["source_fingerprint"] == snapshot["snapshot_sha256"]
            and fingerprint["arch2_collector"] == snapshot["fingerprint_payload"]
            and snapshot["fingerprint_payload"] == {"schema": "ARCH2_DIRECT_FINGERPRINT_V1",
                "target": TARGET, "purpose": PURPOSE, "mode": MODE,
                "policy": grant["policy"], "static_inputs_sha256": digest(static)},
            "ADMITTED_STATIC_SUBJECT")
    require(static["schema"] == "ARCH2_DIRECT_STATIC_INPUTS_V1" and static["target"] == TARGET and static["purpose"] == PURPOSE and static["mode"] == MODE
            and static["policy"] == grant["policy"]
            and static["collector_approval"] == admission["collector_approval"], "ADMITTED_STATIC_IDENTITY")
    result = _bound(root, grant["result"])
    exact_keys(result, _RESULT_KEYS, "TERMINAL_RESULT_FIELDS")
    directory = ".coord/arch2_direct/" + row["build_id"] + "/"
    require(grant["input"]["path"] == directory + "input.json"
            and grant["result"]["path"] == directory + "result.json", "FIXED_ATTEMPT_PATHS")
    subject = {"schema": "ARCH2_DIRECT_INPUT_SUBJECT_V1", "static_inputs": static,
               "admission": grant["admission"], "broker_build_id": row["build_id"]}
    request = _bound(root, grant["input"])
    require(request["schema"] == "ARCH2_DIRECT_UNION_WIRE_V1"
            and request["mode"] == MODE and request["subject_sha256"] == digest(subject),
            "TERMINAL_INPUT_SUBJECT")
    require(result["schema"] == "ARCH2_DIRECT_EXECUTION_RESULT_V1"
            and result["purpose"] == PURPOSE and result["backend"] == "PINNED_EMPTY_KERNEL_DIRECT_UNION_REPLAY"
            and result["policy"] == grant["policy"] and result["admission"] == grant["admission"]
            and result["subject"] == subject and result["input"] == grant["input"]
            and result["no_further_children"] is True and result["terminal_evidence_qualified"] is False
            and result["external_source_artifact_bridge"] is False
            and all(type(result[k]) is type(v) and result[k] == v for k, v in LIMITS.items()),
            "CLOSED_TERMINAL_RESULT")
    attempts = result["command_attempts"]
    require(type(attempts) is list and len(attempts) == 1, "SINGLE_CLOSED_ATTEMPT")
    attempt = exact_keys(attempts[0], {"record", "reference", "adapter_exit_code"}, "ATTEMPT_FIELDS")
    meta = result["command_record"]
    exact_keys(meta, _META_KEYS, "CURRENT_COMMAND_V2_FIELDS")
    require(attempt["record"] == meta and attempt["reference"] == result["command"]
            and type(attempt["adapter_exit_code"]) is int
            and attempt["adapter_exit_code"] == generation.command_exit(meta),
            "ATTEMPT_RECORD_EQUALITY")
    command = exact_keys(result["command"],
        {"role", "argv", "path", "bytes", "sha256", "metadata", "exit_code", "execution_status"},
        "COMPLETE_COMMAND_REFERENCE_REQUIRED")
    raw_ref = {key: command[key] for key in ("path", "bytes", "sha256")}
    require(raw_ref["path"] == directory + "collector.log"
            and command["metadata"]["path"] == directory + "collector.process.json"
            and _bound(root, command["metadata"]) == meta, "FIXED_PROCESS_METADATA")
    read_ref(root, raw_ref)
    tools = static["toolchain"]["tools"]
    argv = [tools["lake"]["path"], "-d", str(root), "-f",
            str(root / relative_path(static["derived_config"]["path"])), "env",
            tools["lean"]["path"], "--run", str(root / "tools/coordinator/arch2_collector.lean"),
            MODE, str(root / grant["input"]["path"])]
    spec = {"role": ROLE, "argv": argv, "path": root / raw_ref["path"]}
    actual, adapter = meta["actual_child_exit_code"], result["adapter_exit_code"]
    require(type(actual) is int and type(adapter) is int
            and meta["schema"] == generation.COMMAND_SCHEMA
            and meta["returncode_kind"] == "ACTUAL_CHILD_EXIT" and meta["execution_status"] == "EXECUTED"
            and meta["role"] == ROLE and meta["argv"] == argv and meta["cwd"] == str(root)
            and meta["lean_num_threads"] == "1" and meta["combined_stdout_stderr"] is True
            and meta["log_binding"] == raw_ref and type(meta["errors"]) is list
            and meta["effective_input_qualification"] == generation.LIMIT
            and meta["native_identity_scope"] == "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS"
            and type(meta["wait_timeout_count"]) is int and meta["wait_timeout_count"] >= 0
            and command["role"] == ROLE and command["argv"] == argv
            and type(command["exit_code"]) is int and command["exit_code"] == actual
            and command["execution_status"] == "EXECUTED", "CURRENT_COMMAND_TERMINAL")
    require(type(meta["child_pid"]) is int and meta["child_pid"] > 0
            and type(meta["supervisor_pid"]) is int and meta["supervisor_pid"] == row["pid"]
            and meta["supervisor_pid"] != meta["child_pid"], "ORIGINAL_PROCESS_IDS")
    command_digest = digest({"subject": subject, "input": grant["input"]})
    helper = reference(root, generation.COMMAND_IDENTITY_HELPER)
    require(meta["inputs_before_sha256"] == command_digest
            and meta["native_identity_helper"] == helper, "ORIGINAL_COMMAND_INPUT_AND_HELPER")
    expected_subject = generation._command_subject(root, spec, command_digest, row["pid"], helper)
    require(meta["command_subject"] == expected_subject
            and meta["command_sha256"] == digest(expected_subject), "ORIGINAL_COMMAND_SUBJECT")
    generation._command_identity(meta)
    wait_ref = meta["original_wait"]
    require(type(wait_ref) is dict and wait_ref.get("path") == directory + "collector.wait.json",
            "ORIGINAL_WAIT_PATH")
    wait = _bound(root, wait_ref)
    exact_keys(wait, {"schema", "command_sha256", "child_pid", "creation_filetime_100ns",
        "actual_child_exit_code", "returncode_kind", "basis"}, "ORIGINAL_WAIT_FIELDS")
    require(wait["schema"] == generation.COMMAND_WAIT_SCHEMA and wait["basis"] == "ORIGINAL_POPEN_WAIT"
            and wait["command_sha256"] == meta["command_sha256"]
            and type(wait["child_pid"]) is int and wait["child_pid"] == meta["child_pid"]
            and type(wait["creation_filetime_100ns"]) is int
            and wait["creation_filetime_100ns"] == meta["child_creation_identity"]["creation_filetime_100ns"]
            and type(wait["actual_child_exit_code"]) is int and wait["actual_child_exit_code"] == actual
            and wait["returncode_kind"] == "ACTUAL_CHILD_EXIT", "ORIGINAL_INTEGER_WAIT")
    require(type(result["actual_process_exit_code"]) is int and result["actual_process_exit_code"] == actual
            and result["actual_process_kind"] == "ACTUAL_CHILD_EXIT"
            and result["finished_at_utc"] == meta["finished_at_utc"]
            and failure["supervisor_exit_code"] == adapter
            and (adapter == actual if actual != 0 else adapter in (0, 2))
            and (adapter == attempt["adapter_exit_code"]
                 or (attempt["adapter_exit_code"] == 0 and adapter == 2
                     and type(result["validation_error"]) is str and bool(result["validation_error"])))
            and row["exit_code"] == (adapter if adapter != 0 else 2),
            "ORIGINAL_FAILURE_INTEGERS")
    # Input drift/diagnostics remain failure debt. This function authenticates
    # termination only, never inventory, source semantics or zero qualification.
    return {"schema": "ARCH2_ORIGINAL_POPEN_TERMINAL_EVIDENCE_V1",
            "build_id": row["build_id"], "result": grant["result"], "input": grant["input"],
            "metadata": command["metadata"], "original_wait": wait_ref, "raw": raw_ref,
            "native_identity": meta["child_creation_identity"], "supervisor_pid": row["pid"],
            "actual_child_exit_code": actual, "record_adapter_exit_code": attempt["adapter_exit_code"],
            "actual_supervisor_exit_code": adapter,
            "original_failed_exit_code": row["exit_code"], "errors": meta["errors"],
            "inputs_after_match": meta["inputs_after_sha256"] == command_digest,
            "original_popen_termination_observed": True,
            "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS",
            "resource_domain_termination_observed": False, **LIMITS}


def _validated_context(root: Path, conn, grant_ref: dict, authorization_id: int,
                       now: datetime) -> dict:
    grant = _grant(root, grant_ref, now)
    bindings = _implementation_bindings(root, grant["implementation_refs"])
    authorization = _authority(conn, grant, grant_ref, authorization_id, now)
    _control_gates(root, conn)
    row, failure, receipt = _failed_build(conn, grant)
    terminal = terminal_evidence(root, grant, row, failure)
    original, _ = _main_event(conn, grant["original_grant_event"])
    failed, _ = _main_event(conn, grant["failed_result_event"])
    meta = _bound(root, terminal["metadata"])
    require(instant(original["ts"]) <= instant(meta["child_start_observed_before_utc"])
            and instant(meta["finished_at_utc"]) <= instant(failed["ts"])
            <= instant(grant["issued_at"])
            and failed["event_id"] < authorization_id, "TERMINAL_AUTHORIZATION_ORDER")
    admitted = exact_json(row["content_fingerprint"])["basis_snapshot"]["static_inputs"]["implementation_refs"]
    # The resource-only action may not silently consume a different terminal
    # recorder/collector/route than the admitted implementation.
    for relative in (MODULE_PATH, "tools/coordinator/basis_replay.py",
                     "tools/coordinator/arch2_collector.py", "tools/coordinator/arch2_collector.lean",
                     "tools/coordinator/basis_generation.py",
                     "tools/coordinator/interrupted_generation_recovery.py"):
        require(bindings[relative] in admitted, "ADMITTED_IMPLEMENTATION_CHANGED:" + relative)
    return {"grant": grant, "authorization": authorization, "row": row,
            "terminal": terminal, "lock_receipt": receipt, "bindings": bindings}


def _same_original_state(conn, context: dict) -> None:
    row = conn.execute("SELECT * FROM builds WHERE build_id=?",
                       (context["row"]["build_id"],)).fetchone()
    require(row is not None and dict(row) == context["row"], "ORIGINAL_BUILD_MUTATED")
    for key in ("original_grant_event", "failed_result_event"):
        _main_event(conn, context["grant"][key])


def settle_resources(root: Path, grant_ref: dict, authorization_id: int, *, apply: bool) -> dict:
    """Prepared Main entry; complete resource-domain termination is still unpaid.

    A valid original Lake Popen integer/native identity does not establish the
    termination of its possible Lean descendants. No complete-domain verifier
    has been implemented or accepted here. A Main receipt shape, event, bool,
    caller context or switch cannot substitute for that missing implementation.

    Only read-only authorization and head-evidence checks occur. This entry
    refuses before a writable DB, action directory, intent/outcome, event or
    resource release. Future enabling code requires separate exact review.
    """
    root = root.resolve()
    require(apply is True, "EXPLICIT_APPLY_REQUIRED")
    grant = _grant(root, grant_ref, datetime.now(timezone.utc))
    if grant["action"] == GENERATION_ACTION:
        return _settle_failed_generation(root, grant_ref, authorization_id)
    with closing(_open_db(root)) as reader:
        _validated_context(root, reader, grant_ref, authorization_id,
                           datetime.now(timezone.utc))
    raise RouteError("ARCH2_FULL_ROUTE_RESOURCE_DOMAIN_TERMINAL_VERIFIER_UNIMPLEMENTED")


def _generation_terminal(root: Path, grant: dict, row: dict, failure: dict,
                         bindings: dict) -> dict:
    """Authenticate the first nonzero inspection; never call success validation."""
    fingerprint = exact_json(row["content_fingerprint"])
    exact_keys(fingerprint, {"class", "target", "argv", "basis_snapshot", "toolchain_identity",
        "adapter_sha256", "runner_sha256", "generation_inputs"}, "GENERATION_FINGERPRINT_FIELDS")
    require(digest(fingerprint) == row["content_key"]
            and fingerprint["class"] == "B2" and fingerprint["target"] == grant["target"]
            and fingerprint["argv"] == ["BASIS_REPLAY_V1", grant["target"]]
            and fingerprint["adapter_sha256"] == bindings["tools/coordinator/basis_replay.py"]["sha256"]
            and fingerprint["runner_sha256"] == bindings["tools/coordinator/build_runner.py"]["sha256"],
            "GENERATION_ADMITTED_FINGERPRINT")
    inputs, snapshot = fingerprint["generation_inputs"], fingerprint["basis_snapshot"]
    require(type(inputs) is dict and inputs.get("schema") == generation.RECOVERY_INPUT_SCHEMA
            and all(inputs.get(k) is False for k in generation.FLAGS)
            and inputs.get("effective_input_qualification") == generation.LIMIT
            and inputs.get("replay_toolchain_identity") == fingerprint["toolchain_identity"]
            and type(snapshot) is dict and snapshot.get("schema") == "BASIS_SNAPSHOT_V1"
            and snapshot.get("snapshot_sha256") == row["source_fingerprint"]
            and snapshot.get("local_module_closure") == inputs.get("local_module_closure"),
            "GENERATION_ADMITTED_INPUTS")
    admitted = inputs.get("implementation_bindings")
    required_recorders = {*generation.IMPLEMENTATIONS, "tools/coordinator/generation_recovery.py",
                          "tools/coordinator/lean_resource_lock.py"}
    require(type(admitted) is dict and set(admitted) == required_recorders
            and all(bindings[p]["sha256"] == admitted[p] for p in admitted),
            "GENERATION_ADMITTED_RECORDER_CHANGED")
    # Only small local source/config/implementation bindings are paid here.
    # Do not call generation_inputs or accepted_recovery_producer: this is resource-only.
    source_refs = []
    require(type(snapshot.get("files")) is dict and bool(snapshot["files"]), "GENERATION_SOURCE_FILES")
    for relative, sha in snapshot["files"].items():
        ref = reference(root, relative)
        require(ref["sha256"] == sha, "GENERATION_LOCAL_SOURCE_CHANGED")
        source_refs.append(ref)
    read_ref(root, inputs["derived_config"])
    query = exact_keys(inputs.get("query"), {"modules", "declarations", "declaration_origins"},
                       "GENERATION_QUERY_FIELDS")
    scope = inputs["local_module_closure"]
    for names in (scope, query["modules"], query["declarations"]):
        require(type(names) is list and bool(names)
                and all(type(n) is str and bool(n) for n in names)
                and len(set(names)) == len(names), "GENERATION_QUERY_NAMES")
    require(set(query["modules"]) <= set(scope)
            and type(query["declaration_origins"]) is dict
            and set(query["declaration_origins"]) == set(query["declarations"])
            and set(query["declaration_origins"].values()) <= set(scope),
            "GENERATION_QUERY_SCOPE")
    directory = ".coord/basis_replay/" + row["build_id"] + "/"
    require(grant["generation_failure"]["path"] == directory + "failure.json"
            and grant["inspection_source"]["path"] == directory + "inspect.lean",
            "GENERATION_CANONICAL_SIDECARS")
    source = read_ref(root, grant["inspection_source"])
    names_literal = lambda xs: "#[" + ", ".join(json.dumps(n) + ".toName" for n in xs) + "]"
    expected_source = ("\n".join("import " + m for m in query["modules"]) + "\n"
        + replay._GENERATION_INSPECT_TEMPLATE.replace("__EXPORTS__", names_literal(query["declarations"]))
          .replace("__SCOPE__", names_literal(scope))).encode("utf-8")
    require(source == expected_source, "GENERATION_INSPECTION_SOURCE")
    failed = _bound(root, grant["generation_failure"])
    attempts = failed.get("commands")
    require(type(attempts) is list and len(attempts) == 1, "GENERATION_FIRST_INSPECTION_ONLY")
    attempt = exact_keys(attempts[0], {"record", "reference", "adapter_exit_code"},
                         "GENERATION_ATTEMPT_FIELDS")
    command = exact_keys(attempt["reference"], {"role", "argv", "path", "bytes", "sha256",
        "metadata", "exit_code", "execution_status"}, "GENERATION_COMMAND_FIELDS")
    raw_ref = {key: command[key] for key in ("path", "bytes", "sha256")}
    require(raw_ref["path"] == directory + "inspection.log"
            and command["metadata"]["path"] == directory + "inspection.process.json",
            "GENERATION_COMMAND_PATHS")
    raw = read_ref(root, raw_ref)
    meta = _bound(root, command["metadata"])
    exact_keys(meta, _META_KEYS, "GENERATION_COMMAND_V2_FIELDS")
    tools = inputs["replay_toolchain_identity"]["tools"]
    argv = [tools["lake"]["path"], "-d", str(root), "-f",
            str(root / relative_path(inputs["derived_config"]["path"])), "env",
            tools["lean"]["path"], str(root / (directory + "inspect.lean"))]
    spec = {"role": "inspection", "argv": argv, "path": root / raw_ref["path"]}
    actual = meta["actual_child_exit_code"]
    require(type(actual) is int and actual != 0 and actual == row["exit_code"]
            == failure["supervisor_exit_code"]
            and meta["schema"] == generation.COMMAND_SCHEMA and meta["role"] == "inspection"
            and meta["argv"] == argv and meta["cwd"] == str(root)
            and meta["lean_num_threads"] == "1" and meta["combined_stdout_stderr"] is True
            and meta["log_binding"] == raw_ref and meta["errors"] == []
            and meta["returncode_kind"] == "ACTUAL_CHILD_EXIT" and meta["execution_status"] == "EXECUTED"
            and meta["inputs_before_sha256"] == digest(inputs) == meta["inputs_after_sha256"]
            and meta["effective_input_qualification"] == generation.LIMIT
            and meta["native_identity_scope"] == "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS"
            and type(meta["wait_timeout_count"]) is int and meta["wait_timeout_count"] >= 0
            and type(meta["child_pid"]) is int and 0 < meta["child_pid"] <= 0xFFFFFFFF
            and type(meta["supervisor_pid"]) is int and meta["supervisor_pid"] == row["pid"]
            and meta["child_pid"] != row["pid"], "GENERATION_KNOWN_NONZERO_OUTCOME")
    expected_command = {"role": "inspection", "argv": argv, **raw_ref,
        "metadata": command["metadata"], "exit_code": actual, "execution_status": "EXECUTED"}
    expected_failure = {"schema": "BASIS_GENERATION_FAILURE_V1",
        "failure": {"stage": "COMMAND", "role": "inspection", "adapter_exit_code": actual},
        "commands": [{"record": meta, "reference": expected_command, "adapter_exit_code": actual}],
        "actual_nonzero_child_exit_code": actual, "adapter_exit_code": actual,
        "outcome_not_inferred_from_outputs": True, **generation.FLAGS}
    require(canonical(failed) == canonical(expected_failure), "GENERATION_FAILURE_EXACT_RECORD")
    helper = bindings[generation.COMMAND_IDENTITY_HELPER]
    subject = generation._command_subject(root, spec, digest(inputs), row["pid"], helper)
    require(meta["native_identity_helper"] == helper and meta["command_subject"] == subject
            and meta["command_sha256"] == digest(subject), "GENERATION_COMMAND_SUBJECT")
    generation._command_identity(meta)
    wait_ref = meta["original_wait"]
    require(type(wait_ref) is dict and wait_ref.get("path") == directory + "inspection.wait.json",
            "GENERATION_ORIGINAL_WAIT_PATH")
    wait = _bound(root, wait_ref)
    expected_wait = {"schema": generation.COMMAND_WAIT_SCHEMA, "basis": "ORIGINAL_POPEN_WAIT",
        "command_sha256": meta["command_sha256"], "child_pid": meta["child_pid"],
        "creation_filetime_100ns": meta["child_creation_identity"]["creation_filetime_100ns"],
        "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT"}
    require(canonical(wait) == canonical(expected_wait), "GENERATION_ORIGINAL_INTEGER_WAIT")
    lines = raw.decode("utf-8").splitlines()
    require(bool(lines) and lines[0].startswith(generation.LOG_HEADER)
            and exact_json(lines[0][len(generation.LOG_HEADER):]) == {
                "role": "inspection", "argv": argv, "execution_status": "START_ATTEMPT"}
            and lines[-1] == generation.LOG_FOOTER + str(actual), "GENERATION_RAW_LOG")
    return {"schema": "ARCH2_FAILED_GENERATION_INSPECTION_TERMINAL_V1",
        "generation_failure": grant["generation_failure"], "inspection_source": grant["inspection_source"],
        "metadata": command["metadata"], "raw": raw_ref, "original_wait": wait_ref,
        "native_identity": meta["child_creation_identity"], "child_pid": meta["child_pid"],
        "supervisor_pid": row["pid"], "actual_child_exit_code": actual,
        "actual_supervisor_exit_code": failure["supervisor_exit_code"],
        "original_failed_exit_code": row["exit_code"], "inputs_before_after_match": True,
        "first_started_at": meta["child_start_observed_before_utc"], "finished_at": meta["finished_at_utc"],
        "small_input_refs": source_refs + [inputs["derived_config"]],
        "resource_domain_termination_observed": False, **LIMITS}


def _generation_context(root: Path, conn, grant_ref: dict, authorization_id: int,
                        now: datetime) -> dict:
    grant = _grant(root, grant_ref, now)
    require(grant["action"] == GENERATION_ACTION, "GENERATION_ACTION_REQUIRED")
    bindings = _implementation_bindings(root, grant["implementation_refs"], generation=True)
    authorization = _authority(conn, grant, grant_ref, authorization_id, now)
    identity = grant["execution_context"]
    leases = [dict(r) for r in conn.execute(
        "SELECT lease_id,fencing_generation,attempt_id FROM worker_leases WHERE task_id=? AND state='ACTIVE'",
        (identity["task_id"],))]
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (identity["task_id"],)).fetchone()
    require(len(leases) == 1 and leases[0]["lease_id"] == identity["lease_id"], "GENERATION_UNIQUE_LIVE_LEASE")
    # leases.current_fence defines an absent row as the initial fence 0.
    # Do not call it: its schema initializer is a write and is unnecessary here.
    require((fence is None and identity["fencing_generation"] == 0)
            or (fence is not None and type(fence["fencing_generation"]) is int
                and fence["fencing_generation"] == identity["fencing_generation"]
                and fence["current_attempt_id"] == leases[0]["attempt_id"]),
            "GENERATION_CURRENT_FENCE")
    _control_gates(root, conn)
    row, failure, receipt = _failed_build(conn, grant)
    require(row["plane"] == "BUILD" and row["command_template_version"] == "BUILD_INTENT_V1"
            and row["admission_status"] == "ACCEPTED" and row["refusal_reason"] == ""
            and type(row["source_request_id"]) is str and bool(row["source_request_id"])
            and type(row["source_request_sha256"]) is str and _SHA.fullmatch(row["source_request_sha256"])
            and failure.get("stale_input") is False and failure.get("fingerprint_error") == ""
            and failure.get("tree_health") == "TREE_UNCHANGED"
            and failure.get("recomputed_content_key") == row["content_key"]
            and failure.get("recomputed_content_fingerprint") == row["content_fingerprint"]
            and failure.get("supervisor_exit_code") == row["exit_code"]
            and failure.get("actual_process_kind") == "VALIDATED_REPLAY_SUPERVISOR"
            and failure.get("actual_process_exit_code") is None and failure.get("child_pid") is None
            and failure.get("child_termination_reason") == "BASIS_REPLAY_TERMINATION_UNVERIFIED",
            "GENERATION_MAIN_NONSTALE_FAILURE")
    refs = grant["original_events"]
    require(type(refs) is list and len(refs) == 4
            and refs[2] == grant["original_grant_event"] and refs[3] == grant["failed_result_event"],
            "GENERATION_ORIGINAL_EVENTS")
    originals = [_main_event(conn, ref) for ref in refs]
    events = [v[0] for v in originals]
    require([e["event_type"] for e in events] == ["BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED", "PROGRESS"]
            and all(e["build_id"] == row["build_id"] for e in events)
            and all(events[i]["event_id"] < events[i + 1]["event_id"] for i in range(3))
            and events[-1]["event_id"] < authorization_id, "GENERATION_EVENT_ORDER")
    request, admission = originals[0][1], originals[1][1]
    require(all(events[0][k] == row[k] for k in ("task_id", "run_id"))
            and all(request.get(k) == row[k] for k in
                ("build_kind", "class", "command_origin", "content_key", "intent_key", "validated_target"))
            and request.get("target") == row["validated_target"] and request.get("state") == "QUEUED"
            and admission.get("admission_status") == "ACCEPTED"
            and admission.get("refusal_reason") == "" and admission.get("content_key") == row["content_key"],
            "GENERATION_CANONICAL_MAIN_ADMISSION")
    current_events = [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE build_id=? ORDER BY event_id", (row["build_id"],))]
    require([e["event_id"] for e in current_events] == [e["event_id"] for e in events] + [authorization_id],
            "GENERATION_UNEXPECTED_BUILD_EVENT")
    terminal = _generation_terminal(root, grant, row, failure, bindings)
    times = [instant(v) for v in (row["created_at"], events[0]["ts"], events[1]["ts"],
        row["started_at"], events[2]["ts"], terminal["first_started_at"], terminal["finished_at"],
        row["finished_at"], events[3]["ts"], grant["issued_at"])]
    require(all(a <= b for a, b in zip(times, times[1:])), "GENERATION_LIFECYCLE_TIME_ORDER")
    return {"grant": grant, "authorization": authorization, "row": row, "terminal": terminal,
            "lock_receipt": receipt, "bindings": bindings, "events": current_events}


def _settle_failed_generation(root: Path, grant_ref: dict, authorization_id: int) -> dict:
    """One explicit Main resource action; filesystem release and DB commit differ."""
    with closing(_open_db(root)) as reader:
        _generation_context(root, reader, grant_ref, authorization_id, datetime.now(timezone.utc))
    with closing(_open_db(root, writable=True)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            context = _generation_context(root, conn, grant_ref, authorization_id, datetime.now(timezone.utc))
            row, grant, terminal = context["row"], context["grant"], context["terminal"]
            bid, receipt = row["build_id"], context["lock_receipt"]
            directory = ".coord/basis_replay/" + bid + "/"
            prefix = ".coord/build_exit/" + bid
            intent_rel, outcome_rel, commit_rel = [prefix + ".generation-resource." + x + ".json"
                                                   for x in ("intent", "release", "commit")]
            lock_rel = "tools/coordinator/.lean_resource.lock"
            def missing(relative):
                path = _plain(root, relative, existing=False)
                try:
                    path.lstat()
                except FileNotFoundError:
                    return True
                return False
            require(all(missing(p) for p in (intent_rel, outcome_rel, commit_rel)), "GENERATION_PRIOR_ACTION")
            refs = [grant_ref, *context["bindings"].values(), *terminal["small_input_refs"]]
            refs += [terminal[k] for k in ("generation_failure", "inspection_source", "metadata", "raw", "original_wait")]
            snapshots = {}
            for ref in refs:
                raw = read_ref(root, ref)
                snapshots[ref["path"]] = (raw, _stat_key(_plain(root, ref["path"]).stat()))
            lock_raw = read_bytes(root, lock_rel)
            lock_identity = _stat_key(_plain(root, lock_rel).stat())
            require(lock_raw == receipt["holder"].encode("utf-8") and lock_identity == tuple(
                receipt["identity"][k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")),
                "GENERATION_ORIGINAL_LOCK")
            intent_ref = None
            def authority_state():
                identity = grant["execution_context"]
                task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (identity["task_id"],)).fetchone()
                active = [dict(r) for r in conn.execute(
                    "SELECT lease_id,task_id,run_id,worker_id,state,issued_at,expires_at,last_heartbeat,"
                    "fencing_generation,attempt_id FROM worker_leases WHERE task_id=? AND state='ACTIVE' ORDER BY lease_id",
                    (identity["task_id"],))]
                fences = [dict(r) for r in conn.execute("SELECT * FROM task_fencing WHERE task_id=?",
                                                        (identity["task_id"],))]
                return {"task": dict(task) if task is not None else None, "active_leases": active, "fences": fences}
            initial_authority_state = authority_state()
            def unchanged():
                _authority(conn, grant, grant_ref, authorization_id, datetime.now(timezone.utc))
                require(datetime.now(timezone.utc) < instant(grant["expires_at"]), "GENERATION_GRANT_EXPIRED")
                _control_gates(root, conn)
                require(authority_state() == initial_authority_state, "GENERATION_AUTHORITY_CHANGED")
                _same_original_state(conn, context)
                require([dict(r) for r in conn.execute(
                    "SELECT * FROM events WHERE build_id=? ORDER BY event_id", (bid,))] == context["events"],
                    "GENERATION_EVENTS_CHANGED")
                require(all(read_bytes(root, p) == raw and _stat_key(_plain(root, p).stat()) == identity
                            for p, (raw, identity) in snapshots.items()), "GENERATION_EVIDENCE_CHANGED")
                require(read_bytes(root, lock_rel) == lock_raw
                        and _stat_key(_plain(root, lock_rel).stat()) == lock_identity, "GENERATION_LOCK_CHANGED")
                require(sorted(p.name for p in (root / directory).iterdir()) == [
                    "failure.json", "inspect.lean", "inspection.log", "inspection.process.json", "inspection.wait.json"],
                    "GENERATION_LATER_OR_UNKNOWN_ATTEMPT")
                allowed = {Path(intent_rel).name} if intent_ref is not None else set()
                require({p.name for p in (root / ".coord/build_exit").glob(bid + "*")} == allowed,
                        "GENERATION_REAP_CONSUMED_EXIT_OR_PRIOR_ACTION_CHANGED")
                if intent_ref is not None:
                    read_ref(root, intent_ref)
            def absence():
                require(all(broker._terminal_lock_pid_state(pid) == "not_running"
                            for pid in (row["pid"], terminal["child_pid"])), "GENERATION_NATIVE_PID_PRESENT_OR_UNKNOWN")
                observed = broker._main_killed_workload_absence(root, row, additional_roots=(terminal["child_pid"],))
                require(type(observed) is dict and bool(observed), "GENERATION_NATIVE_WORKLOAD_NOT_ABSENT")
                return observed
            unchanged()
            observations = [absence()]
            unchanged()
            intent_ref = _write_new(root, intent_rel, {
                "schema": "ARCH2_FAILED_GENERATION_RESOURCE_INTENT_V1", "action": GENERATION_ACTION,
                "action_id": grant["action_id"], "grant": grant_ref, "authorization": context["authorization"],
                "build_id": bid, "original_row_sha256": digest(row), "original_events_sha256": digest(context["events"]),
                "resource_only": True, "original_lock_receipt": receipt, "terminal": terminal,
                "first_native_absence": observations[0],
                "evidence": {p: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                                 "identity": list(identity)} for p, (raw, identity) in snapshots.items()},
                "created_at_utc": datetime.now(timezone.utc).isoformat(),
                "intent_is_not_release_or_commit_certificate": True, **LIMITS})
            unchanged()
            observations.append(absence())
            unchanged()
            require(all(broker._terminal_lock_pid_state(pid) == "not_running"
                        for pid in (row["pid"], terminal["child_pid"])), "GENERATION_FINAL_NATIVE_PID_CHECK")
            require(datetime.now(timezone.utc) < instant(grant["expires_at"]), "GENERATION_GRANT_EXPIRED")
            release_error = None
            try:
                released = lean_resource_lock.release(root / lock_rel, receipt)
            except Exception as exc:
                released = None
                release_error = {"type": type(exc).__name__, "message": str(exc)}
            absent_after = missing(lock_rel)
            outcome_ref = _write_new(root, outcome_rel, {
                "schema": "ARCH2_FAILED_GENERATION_RESOURCE_RELEASE_V1", "build_id": bid,
                "action_id": grant["action_id"], "intent": intent_ref, "resource_only": True,
                "pinned_release_returned": released, "release_error": release_error,
                "lock_absence_observed": absent_after,
                "resource_released": True if released is True and absent_after else None,
                "native_absence_observations": observations, "historical_failed_result_preserved": True,
                "historical_exit_code": row["exit_code"], "actual_child_exit_code": terminal["actual_child_exit_code"],
                "released_at_utc": datetime.now(timezone.utc).isoformat(),
                "sqlite_commit_observed": False, **LIMITS})
            require(released is True and absent_after, "GENERATION_PINNED_RELEASE_NOT_CONFIRMED")
            _same_original_state(conn, context)
            event_id = store.emit_event(conn, "PROGRESS", task_id=grant["execution_context"]["task_id"],
                run_id=grant["execution_context"]["run_id"], build_id=bid, agent="main", root=root,
                payload={"kind": OUTCOME_KIND, "action": GENERATION_ACTION, "action_id": grant["action_id"],
                    "grant": grant_ref, "authorization": context["authorization"], "resource_only": True,
                    "resource_released": True, "build_row_unchanged": True, "historical_state": "FAILED",
                    "historical_exit_code": row["exit_code"], "actual_child_exit_code": terminal["actual_child_exit_code"],
                    "intent": intent_ref, "release_outcome": outcome_ref, **LIMITS})
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            # Fsynced intent/release remain. Never reacquire, retry, or claim rollback undid release.
            raise
    commit_ref = _write_new(root, commit_rel, {
        "schema": "ARCH2_FAILED_GENERATION_RESOURCE_COMMIT_V1", "build_id": bid,
        "action_id": grant["action_id"], "release_outcome": outcome_ref,
        "resource_released": True, "resource_only": True, "sqlite_commit_observed": True,
        "official_event_id": event_id, "committed_at_utc": datetime.now(timezone.utc).isoformat(), **LIMITS})
    return {"resource_only": True, "resource_released": True, "sqlite_commit_observed": True,
            "build_id": bid, "official_event_id": event_id, "intent": intent_ref,
            "release_outcome": outcome_ref, "commit": commit_ref, "historical_failed_result_preserved": True, **LIMITS}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Explicit Main-only full-purpose resource settlement")
    parser.add_argument("--root", required=True)
    parser.add_argument("--grant", required=True)
    parser.add_argument("--grant-sha256", required=True)
    parser.add_argument("--authorization-event-id", required=True, type=int)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    ref = reference(root, relative_path(args.grant))
    require(ref["sha256"] == args.grant_sha256, "GRANT_DIGEST")
    result = settle_resources(root, ref, args.authorization_event_id, apply=args.apply)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["resource_released"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
