"""Current original-job authority and ACK checks shared below execution.

Reads actual Main grants, owner/lease/fence/slot rows, original request bytes,
the original acquired lock identity and every selected small producer input.
No process is started and no SQLite row, grant, token or evidence is written.
Historical native readers do not call this current-execution authority module.
"""
from __future__ import annotations

from pathlib import Path

import build_evidence_io as evidence_io
import build_input_guards as input_guards
import build_neg_cache as fingerprints
import build_task_scope as task_scope
import frontier_authority
import lean_resource_lock as lean_lock
import native_data_contracts as observer_inputs
import owned_job_production_protocol as protocol
import owned_native_inputs as native_inputs
import owned_native_records as records
from build_request_protocol import read_build_request_file
from core import PolicyError
from store import connect_read_only


def _installed(root):
    expected = Path(root).resolve() / "tools/coordinator"
    if (Path(__file__).resolve() != expected / "owned_build_authority.py"
            or protocol.SCHEMA != "OWNED_JOB_PRODUCTION_PROTOCOL_V1"
            or records.OWNED_LEAN_MODE != "BUILD_RUNNER_ORDINARY_LEAN_V3"):
        raise PolicyError("ORDINARY_LEAN_V3:VERSIONED_PRODUCTION_BRIDGE_REQUIRED")
    for module in (evidence_io, input_guards, fingerprints, task_scope,
                   frontier_authority, lean_lock, observer_inputs, protocol, native_inputs, records):
        if Path(module.__file__).resolve() != expected / (module.__name__ + ".py"):
            raise PolicyError("ORDINARY_LEAN_V3:VERSIONED_PRODUCTION_BRIDGE_REQUIRED")

def _owned_lean_authority_snapshot(root: Path, conn, job: dict, inputs: list[dict], *,
                                   expected_pid=None) -> dict:
    """Current official owner/lease/grant, with the actual fence row or None."""
    _installed(root)
    need = evidence_io._ordinary_lean_need
    need(job["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
         and all(job[key] for key in ("worker_id", "lease_id")),
         "V3_ORIGINAL_WORKER_INBOX_INGEST_REQUIRED")
    live = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
    need(live is not None and records.job_context(live) == job
         and live["state"] == "RUNNING" and type(live["tokens"]) is int
         and live["tokens"] == 1 and live["exit_code"] is None,
         "V3_CURRENT_GRANTED_BUILD")
    grant = conn.execute("SELECT payload FROM events WHERE event_type='BUILD_GRANTED' AND build_id=? "
                         "ORDER BY event_id DESC LIMIT 1", (job["build_id"],)).fetchone()
    grant_value = records._main_killed_json_object(grant["payload"]) if grant is not None else {}
    need(grant_value.get("ordinary_execution_protocol") == protocol.SCHEMA
         and grant_value.get("ordinary_runner_mode") == records.OWNED_LEAN_MODE,
         "V3_ORIGINAL_VERSIONED_BUILD_GRANT")
    if expected_pid is not None:
        need(type(expected_pid) is int and live["pid"] == expected_pid,
             "V3_CURRENT_ORIGINAL_SUPERVISOR")
    else:
        need(live["pid"] is None, "V3_PRELAUNCH_PID_ALREADY_SET")
    need(fingerprints.ordinary_job_inputs_current(root, live), "V3_CURRENT_BUILD_INPUT_FINGERPRINT")
    owner = frontier_authority.current_owner_binding(root, conn, job["task_id"], job["run_id"], "")
    need(all(owner[key] == job[key] for key in ("task_id", "run_id", "worker_id", "lease_id")),
         "V3_CURRENT_OWNER_JOB")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (job["task_id"],)).fetchone()
    need(task is not None and task["state"] == "RUNNING"
         and task["owner_run_id"] == job["run_id"] and task["owner_role"] == "CHILD_WORKER",
         "V3_CURRENT_RUNNING_TASK")
    need(task_scope.task_scope_allows_build(task, job["validated_target"], job["build_kind"]),
         "V3_CURRENT_TASK_BUILD_SCOPE")
    certification = input_guards._owned_lean_manifest_binding(root, job, conn, task=task)
    header_data = input_guards._owned_lean_header_binding(root, job, conn, task=task)
    if certification is not None:
        input_guards._owned_lean_basis_authority(root, job, certification, conn)
    need([item["path"] for item in inputs] == list(native_inputs._owned_lean_inputs(
         job["build_kind"], job["validated_target"], certification=certification,
         header_data=header_data)), "V3_TASK_INPUT_VECTOR")
    need(certification is None or certification["manifest"] in inputs, "V3_TASK_MANIFEST_REFERENCE")
    need(header_data is None or all(header_data[key] in inputs for key in observer_inputs.reference_fields(header_data)),
         "V3_TASK_HEADER_REFERENCES")
    request_path = root / str(live["request_path"] or "")
    request, request_id, request_errors = read_build_request_file(root, request_path)
    need(not request_errors and isinstance(request, dict)
         and request_id == job["source_request_id"]
         and request.get("request_sha256") == job["source_request_sha256"]
         and all(request.get(key) == job[key] for key in
                 ("task_id", "run_id", "worker_id", "lease_id", "build_kind", "source_fingerprint"))
         and request.get("target") == job["validated_target"], "V3_CURRENT_ORIGINAL_BUILD_REQUEST")
    lease = conn.execute("SELECT * FROM worker_leases WHERE lease_id=?", (job["lease_id"],)).fetchone()
    need(lease is not None, "V3_CURRENT_LEASE_MISSING")
    lease_fields = ("task_id", "run_id", "worker_id", "lease_id", "attempt_id",
                    "fencing_generation", "state", "invalidated_at", "issued_at", "expires_at")
    lease_value = {key: lease[key] for key in lease_fields}
    slots = conn.execute(
        "SELECT o.outbox_id,o.slot_id,o.attempt_id,o.host_actor_id,o.state AS outbox_state,"
        "s.task_id,s.holder,s.state AS slot_state FROM spawn_outbox o "
        "JOIN agent_slots s ON s.slot_id=o.slot_id WHERE o.task_id=? AND o.attempt_id=? "
        "AND o.host_actor_id=? AND o.state='ACKED' AND s.task_id=?",
        (job["task_id"], owner["attempt_id"], job["worker_id"], job["task_id"])).fetchall()
    need(len(slots) == 1 and slots[0]["slot_state"] == "HELD"
         and slots[0]["holder"] == job["run_id"], "V3_CURRENT_ACKED_HOST_SLOT")
    lease_value["host_slot"] = dict(slots[0])
    fence = conn.execute("SELECT fencing_generation,current_attempt_id FROM task_fencing WHERE task_id=?",
                         (job["task_id"],)).fetchone()
    original = records._original_build_lock_receipt(conn, live)
    need(type(original) is dict, "V3_ORIGINAL_BUILD_GRANTED_LOCK_REQUIRED")
    with input_guards.lean_resource_lock_path(root).open("rb") as stream:
        need(lean_lock._identity(stream.fileno()) == original["identity"]
             and stream.read(4097) == original["holder"].encode("utf-8"),
             "V3_CURRENT_ORIGINAL_LOCK_CHANGED")
    actual_inputs = [evidence_io._ordinary_lean_read(root, root / item["path"])[1] for item in inputs]
    need(actual_inputs == inputs, "V3_CURRENT_INPUT_VECTOR_CHANGED")
    build_fields = protocol.JOB_FIELDS - {"schema", "command", "content_fingerprint_sha256"}
    build_value = {key: live[key] for key in build_fields}
    build_value.update({key: live[key] for key in
        ("state", "tokens", "exit_code", "pid", "cmd", "content_fingerprint")})
    result = {"owner": owner, "fence_record": dict(fence) if fence is not None else None,
        "lease": lease_value, "build": build_value, "original_lock": original,
        "inputs": actual_inputs, "policy": evidence_io._ordinary_lean_read(root, root / "config/coordinator.toml")[1]}
    protocol.validate_current_authority(job, result)
    return result

def _owned_lean_verify_ack(root: Path, job: dict, envelope: dict, offer: dict) -> dict:
    """Runner's read-only current verifier, reusing the same Main binding code."""
    root = Path(root).resolve()
    _installed(root)
    paths = records._owned_lean_paths(root, job["build_id"])
    raw, binding = evidence_io._ordinary_lean_read(root, paths["main_ack"], 262144)
    evidence_io._ordinary_lean_need(binding == envelope["reference"]
        and raw == protocol.payload(envelope["ack"]) and offer["job"] == job,
        "V3_ACTUAL_MAIN_ACK_FILE")
    conn = connect_read_only(root / ".coord/state.sqlite")
    try:
        conn.execute("BEGIN")
        records._owned_lean_ack_event(conn, job, envelope, offer)
        result = _owned_lean_authority_snapshot(root, conn, job, offer["inputs"],
            expected_pid=envelope["ack"]["authority"]["build"]["pid"])
        evidence_io._ordinary_lean_need(result == envelope["ack"]["authority"],
                               "V3_AUTHORITY_CHANGED_AFTER_MAIN_ACK")
        conn.execute("COMMIT")
        return result
    finally:
        conn.close()
