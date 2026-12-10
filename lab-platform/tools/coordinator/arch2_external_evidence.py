"""Read-only current external-production result and Main causal acceptance.

The real command/wait, original output bytes, exact Main admission and unique
Main PASS remain mandatory. This module neither launches nor pins itself as a
native compiler input, and it never grants mathematical or runtime credit.
"""
from __future__ import annotations

from contextlib import closing
import sqlite3
from pathlib import Path
from typing import Any
import basis_generation as generation
import basis_inventory as replay
from arch2_external_inputs import (
    LIMITS,
    _need,
    _keys,
    _sha,
    _digest,
    _paid_module,
    _same,
    EXTERNAL_METHOD,
    _external_plain_path,
    _external_read_file,
    _external_file,
    EXTERNAL_TARGET,
    EXTERNAL_PURPOSE,
    EXTERNAL_ACCEPTANCE_INDEX,
    EXTERNAL_TRUST,
    _producer_json,
    _producer_binding,
    _producer_main,
    _producer_index,
    _producer_current,
    _producer_directory,
    _producer_job,
    _producer_source_path,
    _producer_bootstrap,
    _producer_input,
    _producer_command,
    _producer_inputs_current,
    _producer_decode,
    _producer_outputs,
    CURRENT_EXTERNAL_RESULT_SCHEMA,
)


def _producer_validate_result(root: Path, context: dict, build_id: str, *,
                              finished: bool) -> dict:
    job, admission, authorities = _producer_job(root, context, build_id, finished=finished)
    directory = _producer_directory(root, build_id)
    result_ref = _producer_binding(root, directory / "result.json")
    _, raw = _external_file(root, result_ref)
    result = _producer_json(raw)
    _keys(result, {"schema", "target", "purpose", "policy", "static_sha256", "admission",
        "broker_job", "source_copies", "attempts", "produced", "adapter_exit_code",
        "validation_error", "complete_resource_domain_qualified",
        "historical_file_access_attestation", "all_runtime_inputs_bound", *LIMITS},
        "PRODUCER_RESULT_FIELDS")
    _need(result["schema"] == CURRENT_EXTERNAL_RESULT_SCHEMA
          and result["target"] == EXTERNAL_TARGET and result["purpose"] == EXTERNAL_PURPOSE
          and result["policy"] == context["policy_ref"]
          and result["static_sha256"] == context["static_sha256"]
          and result["admission"] == authorities["admission"]
          and type(result["adapter_exit_code"]) is int and result["adapter_exit_code"] == 0
          and result["validation_error"] is None, "PRODUCER_RESULT_ZERO")
    _same(result["broker_job"], replay.broker_job(job), "PRODUCER_RESULT_JOB")
    for field in ("complete_resource_domain_qualified", "historical_file_access_attestation",
                  "all_runtime_inputs_bound"):
        _need(result[field] is False, "PRODUCER_RESULT_LIMIT")
    for key, expected in LIMITS.items():
        _same(result[key], expected, "PRODUCER_RESULT_CREDIT_BOUNDARY")
    modules = context["checked"]["plan"]["modules"]
    _need(type(result["attempts"]) is list and len(result["attempts"]) == len(modules)
          and type(result["source_copies"]) is list and len(result["source_copies"]) == len(modules),
          "PRODUCER_COMPLETE_ATTEMPT_CHAIN")
    copies, groups, available = [], [], _producer_bootstrap(context["checked"]["plan"])
    for number, row in enumerate(modules):
        _, source = _external_file(root, row["source"])
        copy_path = _producer_source_path(directory, row["module"])
        copy_ref = _producer_binding(root, copy_path)
        _need(_external_read_file(copy_path) == source, "PRODUCER_CURRENT_SOURCE_COPY")
        copies.append({"module": row["module"], "source": row["source"], "copy": copy_ref})
        step = result["attempts"][number]
        _keys(step, {"module", "input", "inputs_sha256", "record", "command",
                     "adapter_exit_code", "frontend_observation", "outputs"},
              "PRODUCER_STEP_FIELDS")
        _need(step["module"] == row["module"] and type(step["adapter_exit_code"]) is int
              and step["adapter_exit_code"] == 0, "PRODUCER_STEP_ZERO")
        digest = _producer_inputs_current(root, context, admission, number, available, step["input"])
        _same(step["inputs_sha256"], digest, "PRODUCER_STEP_DIGEST")
        spec = _producer_command(root, context, admission, number, step["input"])
        text = generation.validate_command(root, spec, step["command"], digest)
        _, metadata = _external_file(root, step["command"]["metadata"])
        _same(step["record"], _producer_json(metadata), "PRODUCER_ORIGINAL_METADATA")
        _need(type(job["pid"]) is int and job["pid"] > 0
              and type(step["record"]["supervisor_pid"]) is int
              and step["record"]["supervisor_pid"] == job["pid"],
              "PRODUCER_COMMAND_OWNED_BY_CANONICAL_SUPERVISOR")
        request = _producer_input(root, context, admission, number, available)
        wire = _producer_decode(text, request, source)
        _same(step["frontend_observation"], wire, "PRODUCER_ORIGINAL_FRONTEND_WIRE")
        group = _producer_outputs(root, directory, row)
        _same(step["outputs"], group, "PRODUCER_ORIGINAL_OUTPUTS")
        groups.append(group)
        available[row["module"]] = group["parts"]
    _same(result["source_copies"], copies, "PRODUCER_ALL_COPIES")
    _same(result["produced"], groups, "PRODUCER_ALL_OUTPUTS")
    _same(_producer_current(root), context, "PRODUCER_VALIDATION_CURRENTNESS")
    _same(_producer_binding(root, directory / "result.json"), result_ref,
          "PRODUCER_RESULT_CHANGED")
    return {"result": result_ref, "value": result, "groups": groups,
            "admission": authorities["admission"], "admission_index": authorities["index"],
            "job": job}


def validate_external_running_result(root: Path, row: Any) -> dict:
    """Existing Broker finalizer receives its exact two-field evidence contract."""
    root = root.resolve()
    context = _producer_current(root)
    value = _producer_validate_result(root, context, str(row["build_id"]), finished=False)
    _same(replay.broker_job(row), replay.broker_job(value["job"]), "PRODUCER_FINALIZER_ROW")
    return {key: value["result"][key] for key in ("path", "sha256")}


def _producer_pass_event(root: Path, validated: dict, acceptance: dict) -> dict:
    event_ref = _keys(acceptance["event"], {"event_id", "row_sha256"}, "PRODUCER_EVENT_REFERENCE")
    _need(type(event_ref["event_id"]) is int and event_ref["event_id"] > 0
          and _digest(event_ref["row_sha256"]), "PRODUCER_EVENT_ID")
    db = root / ".coord/state.sqlite"
    _external_plain_path(db)
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM events WHERE build_id=? AND event_type=? ORDER BY event_id",
            (validated["job"]["build_id"], "BUILD_PASS")).fetchall()
        _need(len(rows) == 1, "PRODUCER_UNIQUE_REAL_PASS_EVENT_REQUIRED")
        event = dict(rows[0])
    _need(event["event_id"] == event_ref["event_id"]
          and _sha(event) == event_ref["row_sha256"] and event["event_type"] == "BUILD_PASS",
          "PRODUCER_PASS_EVENT_IDENTITY")
    job = validated["job"]
    _need(all(event[field] == job[field] for field in ("build_id", "task_id", "run_id")),
          "PRODUCER_PASS_EVENT_JOB")
    value = _producer_json(event["payload"])
    _need(type(value) is dict and value.get("kind") == "BUILD_RESULT"
          and value.get("actual_process_kind") == "VALIDATED_REPLAY_SUPERVISOR"
          and value.get("class") == "B2" and value.get("drain") is True
          and value.get("fingerprint_error") == "" and value.get("stale_input") is False,
          "PRODUCER_QUALIFIED_PASS")
    for field in ("exit_code", "actual_process_exit_code", "supervisor_exit_code"):
        _need(type(value.get(field)) is int and value[field] == 0, "PRODUCER_PASS_ACTUAL_INTEGER")
    for field in ("supervisor_exit_observed", "process_started", "execution_observed",
                  "resource_lock_receipt_present", "resource_lock_released"):
        _need(value.get(field) is True, "PRODUCER_PASS_ACTUAL_OBSERVATION")
    for field in ("content_key", "admission_content_key", "recomputed_content_key"):
        _same(value.get(field), job["content_key"], "PRODUCER_PASS_CONTENT_KEY")
    for field in ("content_fingerprint", "recomputed_content_fingerprint"):
        _same(value.get(field), job["content_fingerprint"], "PRODUCER_PASS_FINGERPRINT")
    expected = {key: validated["result"][key] for key in ("path", "sha256")}
    _same(value.get("basis_environment_evidence"), expected, "PRODUCER_PASS_RESULT_ROLE")
    return event


def validate_external_causality(root: Path, acceptance_ref: dict, module: str) -> dict:
    """Positive only after real current production, indexed Main acceptance and PASS.

    This does not claim byte reproduction of the old cache, complete OS access,
    descendant termination, runtime/baseline qualification or mathematical truth.
    """
    root = root.resolve()
    _paid_module(module)
    index, index_ref = _producer_index(
        root, EXTERNAL_ACCEPTANCE_INDEX, "ARCH2_EXTERNAL_PRODUCTION_ACCEPTANCE_INDEX_V1")
    for row in index["entries"]:
        _keys(row, {"module", "acceptance"}, "PRODUCER_ACCEPTANCE_ENTRY")
    rows = [row for row in index["entries"] if row["module"] == module]
    _need(len(rows) == 1, "PRODUCER_INDEXED_ACCEPTANCE_REQUIRED")
    _same(rows[0]["acceptance"], acceptance_ref, "PRODUCER_EXACT_ACCEPTANCE_REFERENCE")
    acceptance = _producer_main(root, acceptance_ref)
    _keys(acceptance, {"schema", "decision", "target", "purpose", "policy", "static_sha256",
        "admission", "build_id", "result", "event", "modules", "ordinary_trust"},
        "PRODUCER_ACCEPTANCE_FIELDS")
    _need(acceptance["schema"] == "ARCH2_EXTERNAL_PRODUCTION_MAIN_ACCEPTANCE_V1"
          and acceptance["decision"] == "ACTUAL_FRESH_EXTERNAL_PRODUCTION_ACCEPTED"
          and acceptance["target"] == EXTERNAL_TARGET and acceptance["purpose"] == EXTERNAL_PURPOSE
          and acceptance["ordinary_trust"] == EXTERNAL_TRUST, "PRODUCER_ACCEPTANCE")
    context = _producer_current(root)
    _need(module in context["checked"]["ordered_source_modules"],
          "PRODUCER_BOOTSTRAP_NOT_CAUSAL_CREDIT")
    _same(acceptance["policy"], context["policy_ref"], "PRODUCER_ACCEPTANCE_POLICY")
    _same(acceptance["static_sha256"], context["static_sha256"], "PRODUCER_ACCEPTANCE_CURRENT_INPUT")
    validated = _producer_validate_result(root, context, acceptance["build_id"], finished=True)
    _same(acceptance["admission"], validated["admission"], "PRODUCER_ACCEPTANCE_ADMISSION")
    _same(acceptance["result"], validated["result"], "PRODUCER_ACCEPTANCE_RESULT")
    _same(acceptance["modules"], validated["groups"], "PRODUCER_ACCEPTANCE_ALL_GROUPS")
    event = _producer_pass_event(root, validated, acceptance)
    group = next(row for row in validated["groups"] if row["module"] == module)
    parts = {row["role"]: row["reference"] for row in group["parts"]}
    olean = [parts[role] for role in ("olean", "olean.server", "olean.private") if role in parts]
    ir = [parts[role] for role in ("ir.sig", "ir") if role in parts]
    _same(_producer_current(root), context, "PRODUCER_ACCEPTANCE_CURRENTNESS_AT_RETURN")
    _same(_producer_validate_result(root, context, acceptance["build_id"], finished=True), validated,
          "PRODUCER_ACCEPTANCE_EXECUTION_CHANGED")
    _same(_producer_pass_event(root, validated, acceptance), event, "PRODUCER_EVENT_CHANGED")
    _same(_producer_binding(root, root / EXTERNAL_ACCEPTANCE_INDEX), index_ref,
          "PRODUCER_ACCEPTANCE_INDEX_CHANGED")
    _producer_main(root, acceptance_ref)
    return {"schema": "ARCH2_CURRENT_EXTERNAL_CAUSAL_BINDING_V1", "module": module,
            "source_refs": group["source_refs"], "olean_parts": olean, "ir_parts": ir,
            "acceptance": acceptance_ref, "event": acceptance["event"],
            "producer_result": validated["result"], "method": EXTERNAL_METHOD,
            "actual_source_to_selected_fresh_parts": True,
            "old_cache_reproducibility_claimed": False,
            "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS",
            "complete_resource_domain_qualified": False,
            "historical_file_access_attestation": False, "all_runtime_inputs_bound": False, **LIMITS}
