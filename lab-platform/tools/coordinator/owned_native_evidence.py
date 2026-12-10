"""Original native execution evidence, independent of current producer code.

The readers join immutable process identities, actual waits, Main grants/ACKs,
original Job custody, resource closure and raw outputs. They never qualify a
current cache or mathematical statement, launch a process, or write SQLite.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import build_evidence_io as evidence_io
import build_input_manifest as input_manifest
import build_resources as resources
import native_data_contracts as observer_inputs
import owned_job_production_protocol as protocol
import owned_native_inputs as input_profiles
import owned_native_records as records
from owned_native_inputs import (
    _owned_lean_recorded_header, _owned_lean_recorded_input_profile, _owned_lean_recorded_profile,
)
from store import connect_read_only

from owned_job_evidence import read_resource_interval


def _recorded_subject(need, root, row, job, paths, metadata, metadata_ref, module, *,
                      _historical_input_version=None):
    """Validate the original metadata subject and exact input and command profile."""
    after_field = records.metadata_inputs_field(metadata)
    if metadata["schema"] == records.OWNED_LEAN_METADATA_SCHEMA_V4:
        need(0 < metadata_ref["bytes"] < records.OWNED_LEAN_METADATA_MAX_BYTES,
             "V4_METADATA_RECEIPT_SIZE")
    subject = metadata["subject"]
    need(type(subject) is dict and type(subject.get("inputs_before")) is list, "V3_SUBJECT_INPUTS")
    certification = _owned_lean_recorded_profile(root, job, subject)
    header_data = _owned_lean_recorded_header(root, job, subject)
    input_profile = _owned_lean_recorded_input_profile(subject)
    need(set(metadata) == {"schema", "state", "subject", "subject_sha256", "child_pid",
        "child_creation_identity", "child_returncode", "returncode_kind", "returncode",
        "original_wait", "launch", "stdout", "stderr", after_field,
        "child_start_observed_before_utc", "child_start_observed_after_utc",
        "child_exit_observed_after_utc", "finished_at_utc", "wait_timeout_count", "errors",
        "build_observation", "native_identity_scope", "resource_quiescence_qualified",
        "runtime_qualified", "baseline_qualified", "owned_job"} | ({"module_artifacts"} if module else set())
        | ({observer_inputs.record_keys(header_data)["observation"]} if header_data is not None else set())
        and metadata["schema"] in records.OWNED_LEAN_METADATA_SCHEMAS,
        "STRICT_V3_METADATA_REQUIRED")
    inputs = subject["inputs_before"]
    protocol.reference_vector(inputs)
    if _historical_input_version is None:
        expected_inputs = input_profiles._owned_lean_inputs(
            job["build_kind"], job["validated_target"], certification=certification,
            header_data=header_data, input_profile=input_profile)
    else:
        import historical_owned_module_origin_r131 as historical
        expected_inputs = historical.input_paths(root, job, inputs, version=_historical_input_version,
            certification=certification, header_data=header_data, input_profile=input_profile)
    need([x["path"] for x in inputs] == list(expected_inputs)
         and (certification is None or certification["manifest"] in inputs)
         and (header_data is None or all(header_data[key] in inputs for key in observer_inputs.reference_fields(header_data)))
         and inputs[-1]["sha256"] == job["source_fingerprint"], "V3_EXACT_INPUT_VECTOR")
    command = subject.get("actual_command")
    if certification is not None:
        need(command == subject["command_profile"]["actual_command"], "V3_EXPLICIT_NATIVE_COMMAND")
    elif header_data is not None:
        need(command == observer_inputs.field(subject, header_data, "recipe")["actual_command"], "V3_EXACT_HEADER_READER_COMMAND")
    else:
        need(type(command) is list and len(command) == len(job["command"])
             and all(type(x) is str and x for x in command) and Path(command[0]).is_absolute()
             and command[1:] == job["command"][1:], "V3_EXACT_NATIVE_COMMAND")
    expected_subject = {"schema": records.OWNED_LEAN_SUBJECT_SCHEMA, "mode": records.OWNED_LEAN_MODE,
        "job": job, "canonical_command": job["command"], "actual_command": command,
        "cwd": str(root), "supervisor_pid": row["pid"], "lean_num_threads": "1",
        "exit_path": paths["rc"].relative_to(root).as_posix(),
        "paths": {key: paths[key].relative_to(root).as_posix()
                  for key in ("stdout", "stderr", "metadata", "launch", "wait")},
        "inputs_before": inputs}
    if metadata["schema"] == records.OWNED_LEAN_METADATA_SCHEMA_V4:
        expected_subject["metadata_schema"] = records.OWNED_LEAN_METADATA_SCHEMA_V4
    if input_profile is not None:
        expected_subject["input_profile"] = input_profile
    if module:
        protocol.reference(subject.get("module_before"))
        expected_subject["module_before"] = subject["module_before"]
    if certification is not None:
        expected_subject.update(certification_inputs=certification, command_profile=subject["command_profile"])
    if header_data is not None:
        expected_subject.update(observer_inputs.subject_fields(header_data,
            observer_inputs.field(subject, header_data, "recipe"), observer_inputs.field(subject, header_data, "workspace")))
    need(subject == expected_subject and metadata["subject_sha256"] == protocol.digest(subject),
         "V3_RECORDED_SUBJECT")
    return subject, certification, header_data, input_profile, inputs, command


def _recorded_native_outcome(need, row, metadata, supervisor_rc):
    """Validate the recorded native and supervisor outcomes without inferring success."""
    pid, actual = metadata["child_pid"], metadata["child_returncode"]
    need(type(pid) is int and pid > 0 and type(row["pid"]) is int and row["pid"] > 0
         and pid != row["pid"] and type(actual) is int and 0 <= actual <= 0xFFFFFFFF
         and metadata["state"] == "FINISHED" and metadata["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and type(supervisor_rc) is int and type(metadata["returncode"]) is int
         and metadata["returncode"] == supervisor_rc
         and type(metadata["wait_timeout_count"]) is int and metadata["wait_timeout_count"] >= 0
         and type(metadata["errors"]) is list and metadata["build_observation"] is None
         and metadata["native_identity_scope"] == "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB"
         and metadata["resource_quiescence_qualified"] is True
         and metadata["runtime_qualified"] is False and metadata["baseline_qualified"] is False,
         "V3_ACTUAL_NATIVE_OUTCOME")
    return pid, actual


def _check_original_native_wait(need, values, pid, identity, actual):
    """Check the actual original-handle wait identity and DWORD result."""
    native_wait = values["native_wait"]
    need(type(native_wait.get("actual_child_exit_code")) is int
         and native_wait == {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
        "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "pid": pid,
        "creation_filetime_100ns": identity["creation_filetime_100ns"],
        "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT"},
        "V3_ORIGINAL_NATIVE_WAIT")


def _recorded_controller_context(
        need, root, row, job, paths, context, inputs, subject, certification, header_data,
        input_profile, pid):
    """Join the recorded Main context to the exact subject and supervisor command."""
    need(set(context) == {"schema", "job", "cwd", "supervisor_command", "controller_pid",
        "wait_sync", "observation_grant_sha256", "inputs_before", "owner", "original_lock",
        "prelaunch_authority", "nonce", "job_name", "native_identity_scope"}
        | ({"certification_inputs", "command_profile"} if certification is not None else set())
        | (observer_inputs.subject_keys(header_data) if header_data is not None else set())
        | ({"input_profile"} if input_profile is not None else set())
        and context["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3"
        and context["job"] == job and context["cwd"] == str(root)
        and context["inputs_before"] == inputs and context["wait_sync"] is True
        and context["observation_grant_sha256"] is None
        and type(context["controller_pid"]) is int and context["controller_pid"] > 0
        and context["controller_pid"] not in {row["pid"], pid}
        and context["native_identity_scope"] == "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
        "V3_MAIN_CONTEXT")
    need(_owned_lean_recorded_input_profile(context) == input_profile, "V3_MAIN_RUNNER_INPUT_PROFILE")
    if certification is not None:
        need(context["certification_inputs"] == certification
             and context["command_profile"] == subject["command_profile"], "V3_MAIN_RUNNER_EXPLICIT_PROFILE")
    if header_data is not None:
        need(all(context[key] == subject[key] for key in
             observer_inputs.subject_keys(header_data)), "V3_MAIN_RUNNER_HEADER_RECIPE")
    supervisor_command = context["supervisor_command"]
    need(type(supervisor_command) is list and len(supervisor_command) in {7, 10}
        and all(type(x) is str for x in supervisor_command) and Path(supervisor_command[0]).is_absolute()
        and supervisor_command == [str(Path(supervisor_command[0]).resolve()),
            *(["-B", "-X", "utf8"] if len(supervisor_command) == 10 else []),
            str(root / "tools/coordinator/build_runner.py"), str(paths["rc"]),
            json.dumps(job["command"], ensure_ascii=True), "MAIN_CANONICAL_BUILDER",
            records.OWNED_LEAN_MODE, json.dumps(job, ensure_ascii=True, sort_keys=True)],
        "V3_ORIGINAL_SUPERVISOR_COMMAND")
    return supervisor_command


def _check_controller_result(
        need, row, job, paths, controller, context, context_ref, supervisor_launch,
        supervisor_launch_ref, supervisor_rc, inputs, resource_safety, module, certification,
        header_data):
    """Check durable Main finalization against the same original interval."""
    need(set(controller) == {"schema", "job", "state", "context", "launch", "handoff",
        "original_wait", "supervisor_pid", "supervisor_creation_identity", "popen_after_utc",
        "finished_at_utc", "actual_supervisor_exit_code", "popen_entered", "pid_committed", "errors",
        "wait_timeout_count", "build_observation", "inputs_after", "owned_job", "native_identity_scope",
        "resource_quiescence_qualified", "runtime_qualified", "baseline_qualified", "resource_terminal", "teardown"}
        | ({"leaf_publication"} if certification is not None and module else set())
        | ({observer_inputs.record_keys(header_data)["observation"]} if header_data is not None else set())
        and controller["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V3" and controller["job"] == job
        and controller["state"] == "WAITED" and controller["context"] == context_ref
        and controller["launch"] == supervisor_launch_ref and controller["handoff"] is None
        and not os.path.lexists(paths["handoff"]) and controller["supervisor_pid"] == row["pid"]
        and controller["supervisor_creation_identity"] == supervisor_launch["native_identity"]
        and controller["popen_after_utc"] == supervisor_launch["popen_after_utc"]
        and controller["popen_entered"] is True and controller["pid_committed"] is True
        and controller["actual_supervisor_exit_code"] == supervisor_rc and controller["inputs_after"] == inputs
        and controller["native_identity_scope"] == context["native_identity_scope"]
        and controller["resource_quiescence_qualified"] is True
        and controller["resource_terminal"] == resource_safety["terminal_reference"]
        and controller["teardown"] == {"job_handles_closed": True, "input_guard_closed": True}
        and controller["runtime_qualified"] is False and controller["baseline_qualified"] is False
        and type(controller["errors"]) is list and controller["build_observation"] is None
        and type(controller["wait_timeout_count"]) is int and controller["wait_timeout_count"] >= 0,
        "V3_DURABLE_MAIN_CONTROLLER")


def _recorded_main_offers(
        need, controller, values, job, inputs, identity, launch_ref, metadata, context):
    """Join the original two-stage offers to Main's retained Job chain."""
    main_chain = controller["owned_job"]
    need(type(main_chain) is dict and set(main_chain) == {"schema", "protocol_schema", "nonce", "job_name",
        "job_offer_sha256", "launch_offer_sha256", "main_job_held", "main_custody", "main_ack", "go",
        "main_leaf_wait", "main_closure", "runner_terminal", "phase", "peer_closed",
        "main_job_offer", "main_empty_custody"}
        and main_chain["schema"] == "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1"
        and main_chain["protocol_schema"] == protocol.SCHEMA
        and main_chain["phase"] == "TERMINAL_REPORTED" and main_chain["peer_closed"] is True,
        "V3_MAIN_CHAIN")
    job_offer, offer = values["job_offer"], values["launch_offer"]
    protocol.validate_job_offer(job_offer)
    protocol.validate_offer(offer)
    need(offer["job"] == job_offer["job"] == job and offer["inputs"] == inputs
        and offer["identity"] == identity and offer["launch_reference"] == launch_ref
        and offer["subject_sha256"] == metadata["subject_sha256"]
        and offer["nonce"] == job_offer["nonce"] == context["nonce"] == main_chain["nonce"]
        and offer["owner"] == job_offer["owner"]
        and offer["owner"]["job_name"] == context["job_name"] == main_chain["job_name"]
        and main_chain["job_offer_sha256"] == protocol.digest(job_offer)
        and main_chain["launch_offer_sha256"] == protocol.digest(offer), "V3_TWO_STAGE_ORIGINAL_OFFERS")
    return main_chain, job_offer, offer


def _check_original_custody(
        need, custody, custody_ref, main_chain, context, identity, supervisor_launch, pid,
        values, job_offer):
    """Verify original handle duplication, empty-before-leaf custody and held ACK."""
    need(main_chain["main_custody"] == custody_ref and custody["schema"] == "OWNED_JOB_MAIN_CUSTODY_V1"
        and custody["basis"] == "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR"
        and custody["same_named_job_object"] is True and custody["main_in_workload_job"] is False
        and custody["supervisor_in_workload_job"] is False and custody["duplicated_handles_inheritable"] is False
        and custody["job_name"] == context["job_name"]
        and custody["original_job_handle_in_supervisor"] == identity["job_handle"]
        and custody["original_process_handle_in_supervisor"] == identity["process_handle"]
        and all(custody["leaf"][k] == identity[k] for k in ("pid", "creation_filetime_100ns", "image_path"))
        and all(custody["supervisor"][k] == supervisor_launch["native_identity"][k]
                for k in ("pid", "creation_filetime_100ns", "image_path")), "V3_MAIN_ORIGINAL_HANDLE_CUSTODY")
    empty_custody = custody["empty_custody"]
    need(empty_custody["schema"] == "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1"
        and empty_custody["main_job_handle"] == custody["main_job_handle"]
        and empty_custody["same_named_job_object"] is True, "V3_EMPTY_JOB_CUSTODY_BEFORE_LEAF")
    records._owned_lean_decode_state(empty_custody["initial_state"], job_handle=custody["main_job_handle"],
                             duplicated=True, empty=True)
    need(empty_custody["initial_state"]["accounting"]["TotalProcesses"] == 0,
         "V3_JOB_CUSTODY_PRECEDES_ANY_LEAF")
    records._owned_lean_decode_state(custody["initial_state"], job_handle=custody["main_job_handle"],
                             duplicated=True, empty=False)
    need(custody["initial_state"]["member_pids"] == [pid]
        and custody["initial_state"]["accounting"]["ActiveProcesses"] == 1,
        "V3_MAIN_SUSPENDED_EXCLUSIVE_MEMBER")
    held = values["main_job_held"]
    need(held == main_chain["main_job_held"] == {
        "schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1", "nonce": context["nonce"],
        "job_name": context["job_name"], "job_offer_sha256": protocol.digest(job_offer),
        "empty_custody_sha256": protocol.digest(empty_custody),
        "main_job_handle": custody["main_job_handle"], "go_authorized": False},
        "V3_EMPTY_CUSTODY_NOT_GO")


def _recorded_resume_and_close(
        need, values, context, ack_ref, ack, offer, identity, main_chain, chain):
    """Check Main ACK before resume and the original head-handle close observations."""
    intent, go = values["go_intent"], values["go_return"]
    need(set(intent) == {"schema", "nonce", "ack", "ack_sha256", "offer_sha256", "identity"}
        and intent["schema"] == "OWNED_JOB_GO_INTENT_V1" and intent["nonce"] == context["nonce"]
        and intent["ack"] == ack_ref and intent["ack_sha256"] == protocol.digest(ack)
        and intent["offer_sha256"] == protocol.digest(offer)
        and all(intent["identity"][k] == identity[k] for k in identity if k != "observed_at_utc"),
        "V3_MAIN_ACK_BEFORE_GO_INTENT")
    need(go == main_chain["go"] == {"schema": "OWNED_JOB_GO_RETURN_V1", "nonce": context["nonce"],
        "ack_sha256": ack_ref["sha256"], "offer_sha256": protocol.digest(offer),
        "resume_previous_suspend_count": 1, "go_intent_reference": chain["go_intent"]},
        "V3_ACTUAL_RESUME_RETURN")
    head_close = values["head_close"]
    need(set(head_close) == {"schema", "native_wait", "observations"}
        and head_close["schema"] == "OWNED_JOB_RUNNER_HEAD_CLOSE_V1"
        and head_close["native_wait"] == chain["native_wait"], "V3_HEAD_CLOSE_AFTER_DURABLE_WAIT")
    closes = head_close["observations"]
    need(type(closes) is list and len(closes) == 2 and {x["role"] for x in closes} == {"hThread", "hProcess"}
        and all(set(x) == {"role", "handle", "entered", "returned"} and type(x["handle"]) is int
                and x["handle"] > 0 and x["entered"] is True and x["returned"] is True for x in closes)
        and next(x["handle"] for x in closes if x["role"] == "hProcess") == identity["process_handle"],
        "V3_ORIGINAL_HEAD_HANDLES_CLOSED")
    return closes


def _recorded_terminal_resource(
        need, values, job, metadata, offer, chain, actual, wait_ref, closes, identity, context,
        row, root, inputs, checked):
    """Join the original runner terminal to its independent resource receipt."""
    terminal = values["terminal"]
    need(set(terminal) == {"schema", "job", "subject_sha256", "owner", "resource_ownership", "chain",
        "actual_child_exit_code", "original_wait", "head_handles_closed", "final_job_state", "outputs",
        "errors", "verified_empty", "finished_at_utc"}
        and terminal["schema"] == "OWNED_LEAN_RUNNER_TERMINAL_V1" and terminal["job"] == job
        and terminal["subject_sha256"] == metadata["subject_sha256"] and terminal["owner"] == offer["owner"]
        and terminal["chain"] == {k: v for k, v in chain.items() if k != "terminal"}
        and type(terminal["actual_child_exit_code"]) is int
        and terminal["actual_child_exit_code"] == actual and terminal["original_wait"] == wait_ref
        and terminal["head_handles_closed"] == closes and terminal["verified_empty"] is True
        and terminal["outputs"] == {k: metadata[k] for k in ("stdout", "stderr")}
        and terminal["errors"] == [] and metadata["errors"] == [], "V3_DURABLE_RUNNER_TERMINAL")
    records._owned_lean_decode_state(terminal["final_job_state"], job_handle=identity["job_handle"],
                             duplicated=False, empty=True)
    expected_ownership = {"schema": "ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1",
        "job_name": context["job_name"], "job_handle_inherited": False,
        "scope": "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES", "supervisor_pid": row["pid"],
        "controller_in_own_job": False, "limit_flags": 0x2308, "kill_on_close": True,
        "breakaway_allowed": False, "process_memory_limit_bytes": offer["owner"]["process_memory_limit"],
        "job_memory_limit_bytes": offer["owner"]["job_memory_limit"],
        "active_process_limit": offer["owner"]["active_limit"]}
    need(terminal["resource_ownership"] == expected_ownership, "V3_INDEPENDENT_RESOURCE_OWNER")
    resource_observation = resources.validate_receipt(root, row, metadata["subject_sha256"], actual,
        inputs, owned_ownership=expected_ownership)
    need(resource_observation["binding"] == chain["resources"], "V3_RESOURCE_RECEIPT_CHAIN")
    checked.append(chain["resources"])
    return terminal, resource_observation


def _check_original_closure(
        need, main_chain, closure_ref, chain, closure, custody, supervisor_rc, actual,
        main_wait_ref, terminal, metadata, controller):
    """Verify independent Main Job closure and the original terminal ordering."""
    need(main_chain["main_closure"] == closure_ref and main_chain["runner_terminal"] == chain["terminal"]
        and closure["schema"] == "OWNED_JOB_MAIN_CLOSURE_V1"
        and closure["custody_sha256"] == protocol.digest(custody)
        and type(closure["actual_supervisor_exit_code"]) is int
        and type(closure["actual_child_exit_code"]) is int
        and closure["actual_supervisor_exit_code"] == supervisor_rc
        and closure["actual_child_exit_code"] == actual and closure["main_leaf_wait"] == main_wait_ref
        and closure["runner_terminal"] == chain["terminal"] and closure["verified_empty"] is True
        and closure["verified_job_empty"] is True and closure["head_never_offered"] is False,
        "V3_INDEPENDENT_MAIN_JOB_CLOSURE")
    records._owned_lean_decode_state(closure["final"], job_handle=custody["main_job_handle"], duplicated=True, empty=True)
    need(protocol.instant(terminal["finished_at_utc"]) <= protocol.instant(metadata["finished_at_utc"])
         <= protocol.instant(controller["finished_at_utc"]), "V3_TERMINAL_BEFORE_MAIN_FINALIZE")



def read_original_interval(root: Path, row, supervisor_rc: int = 0, *,
                           _historical_input_version=None) -> dict:
    """Verify the original owned chain with exact V3/V4 wire; never downgrade."""
    root = Path(root).resolve()
    records.check_source_origin(root)
    need = evidence_io._ordinary_lean_need
    job = records.job_context(row)
    need((job["class"], job["build_kind"]) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")},
         "V3_SUPPORTED_RECORDED_KIND")
    resource_safety = read_resource_interval(root, row, supervisor_rc,
        _historical_input_version=_historical_input_version)
    need(resource_safety["resource_terminal"] is True,
         "V3_INDEPENDENT_MAIN_RESOURCE_TERMINAL:" + resource_safety["reason"])
    module = job["build_kind"] == "LAKE_MODULE"
    paths = records._owned_lean_paths(root, job["build_id"])
    checked = []
    def read_path(path, limit=262144):
        raw, binding = evidence_io._ordinary_lean_read(root, path, limit)
        value = evidence_io._ordinary_lean_json(raw.decode("utf-8"))
        need(type(value) is dict, "V3_RECORDED_OBJECT")
        checked.append(binding)
        return value, binding
    def read(name):
        return read_path(paths[name])
    def read_ref(binding):
        protocol.reference(binding)
        need(binding["path"].startswith(".coord/build_exit/" + job["build_id"] + "."),
             "V3_SIDECAR_BUILD_SCOPE")
        value, current = read_path(root / binding["path"])
        need(current == binding, "V3_SIDECAR_REFERENCE")
        return value
    metadata, metadata_ref = read("metadata")
    subject, certification, header_data, input_profile, inputs, command = _recorded_subject(
        need, root, row, job, paths, metadata, metadata_ref, module,
        _historical_input_version=_historical_input_version)
    after_inputs = records.read_metadata_inputs_after(root, metadata, job, checked=checked)
    need(after_inputs == inputs, "V3_RECORDED_SUBJECT")
    pid, actual = _recorded_native_outcome(need, row, metadata, supervisor_rc)
    launch, launch_ref = read("launch")
    identity, child_creation_lower_bound = records.validate_leaf_launch(row, metadata, launch, launch_ref)
    chain = metadata["owned_job"]
    chain_keys = {"schema", "job_offer", "main_job_held", "launch_offer", "main_ack",
        "go_intent", "go_return", "native_wait", "head_close", "main_head_closed", "resources", "terminal"}
    need(type(chain) is dict and set(chain) == chain_keys
         and chain["schema"] == "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1", "V3_RUNNER_CHAIN")
    values = {key: read_ref(chain[key]) for key in chain_keys - {"schema", "resources"}}
    _check_original_native_wait(need, values, pid, identity, actual)
    wait, wait_ref = read("wait")
    need(type(wait.get("actual_child_exit_code")) is int
         and wait == {"schema": records.OWNED_LEAN_WAIT_SCHEMA,
        "subject_sha256": metadata["subject_sha256"], "supervisor_pid": row["pid"],
        "child_pid": pid, "creation_filetime_100ns": identity["creation_filetime_100ns"],
        "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
        "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "native_wait": chain["native_wait"]}
        and metadata["original_wait"] == wait_ref, "V3_BOUND_NATIVE_WAIT_WRAPPER")
    for key in ("stdout", "stderr"):
        current = evidence_io._ordinary_lean_read(root, paths[key])[1]
        need(metadata[key] == current, "V3_RAW_OUTPUT")
        checked.append(current)
    context, context_ref = read("context")
    supervisor_command = _recorded_controller_context(
        need, root, row, job, paths, context, inputs, subject, certification, header_data,
        input_profile, pid)
    supervisor_launch, supervisor_launch_ref = read("supervisor_launch")
    need(set(supervisor_launch) == {"schema", "context_sha256", "supervisor_pid", "native_identity",
        "popen_before_utc", "popen_after_utc"}
        and supervisor_launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3"
        and supervisor_launch["context_sha256"] == context_ref["sha256"]
        and supervisor_launch["supervisor_pid"] == row["pid"], "V3_SUPERVISOR_LAUNCH")
    records._ordinary_lean_native(supervisor_launch["native_identity"], row["pid"], supervisor_command[0],
        supervisor_launch["popen_before_utc"], supervisor_launch["popen_after_utc"])
    need(supervisor_launch["native_identity"]["creation_filetime_100ns"] <= child_creation_lower_bound,
         "V3_PARENT_BEFORE_NATIVE_CHILD")
    controller, controller_ref = read("controller")
    _check_controller_result(
        need, row, job, paths, controller, context, context_ref, supervisor_launch,
        supervisor_launch_ref, supervisor_rc, inputs, resource_safety, module, certification,
        header_data)
    controller_wait, controller_wait_ref = read("controller_wait")
    need(type(controller.get("actual_supervisor_exit_code")) is int
         and type(controller_wait.get("actual_supervisor_exit_code")) is int
         and controller["original_wait"] == controller_wait_ref and controller_wait == {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "context_sha256": context_ref["sha256"],
        "supervisor_pid": row["pid"],
        "creation_filetime_100ns": supervisor_launch["native_identity"]["creation_filetime_100ns"],
        "actual_supervisor_exit_code": supervisor_rc, "basis": "ORIGINAL_POPEN_WAIT",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}, "V3_ACTUAL_MAIN_SUPERVISOR_WAIT")
    main_chain, job_offer, offer = _recorded_main_offers(
        need, controller, values, job, inputs, identity, launch_ref, metadata, context)
    custody, custody_ref = read("main_custody")
    _check_original_custody(
        need, custody, custody_ref, main_chain, context, identity, supervisor_launch, pid,
        values, job_offer)
    ack, ack_ref = read("main_ack")
    need(chain["main_ack"] == main_chain["main_ack"] == ack_ref and values["main_ack"] == ack,
         "V3_ONE_DURABLE_MAIN_ACK")
    envelope = {"ack": ack, "reference": ack_ref}
    protocol.validate_ack(envelope, offer, custody, now_utc=ack["committed_at_utc"])
    need(ack["authority"]["owner"] == context["owner"]
        and ack["authority"]["original_lock"] == context["original_lock"], "V3_ACK_OWNER_LOCK_CONTEXT")
    conn = connect_read_only(root / ".coord/state.sqlite")
    try:
        records._owned_lean_ack_event(conn, job, envelope, offer, custody)
        need(records._original_build_lock_receipt(conn, row) == ack["authority"]["original_lock"],
             "V3_ACK_ORIGINAL_BUILD_GRANTED_LOCK")
    finally:
        conn.close()
    closes = _recorded_resume_and_close(
        need, values, context, ack_ref, ack, offer, identity, main_chain, chain)
    main_wait, main_wait_ref = read("main_leaf_wait")
    need(type(main_wait.get("actual_child_exit_code")) is int
         and main_chain["main_leaf_wait"] == main_wait_ref and main_wait == {
        "schema": "OWNED_JOB_MAIN_LEAF_WAIT_V1", "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
        "custody_sha256": protocol.digest(custody), "pid": pid,
        "creation_filetime_100ns": identity["creation_filetime_100ns"], "actual_child_exit_code": actual},
        "V3_INDEPENDENT_MAIN_LEAF_WAIT")
    need(type(values["main_head_closed"].get("actual_child_exit_code")) is int
         and values["main_head_closed"] == {"schema": "OWNED_JOB_MAIN_HEAD_CLOSED_V1",
        "runner_wait_sha256": chain["native_wait"]["sha256"], "main_wait": main_wait_ref,
        "actual_child_exit_code": actual, "original_job_still_held": True},
        "V3_MAIN_HEAD_CLOSED_ACK")
    terminal, resource_observation = _recorded_terminal_resource(
        need, values, job, metadata, offer, chain, actual, wait_ref, closes, identity, context,
        row, root, inputs, checked)
    closure, closure_ref = read("main_closure")
    _check_original_closure(
        need, main_chain, closure_ref, chain, closure, custody, supervisor_rc, actual,
        main_wait_ref, terminal, metadata, controller)
    marker, marker_ref = evidence_io._ordinary_lean_read(root, paths["rc"], 128)
    pending, pending_ref = evidence_io._ordinary_lean_read(root, paths["pending_rc"], 128)
    published, retained = paths["rc"].stat(), paths["pending_rc"].stat()
    need(marker == pending == str(supervisor_rc).encode("ascii")
         and (published.st_dev, published.st_ino) == (retained.st_dev, retained.st_ino),
         "V3_ATOMIC_CANONICAL_RUNNER_RC")
    checked.extend((marker_ref, pending_ref))
    reason = resource_observation["reason"]
    need(supervisor_rc == (actual if actual != 0 else 2 if reason else 0), "V3_SUPERVISOR_VS_CHILD_RESULT")
    for binding in checked:
        need(evidence_io._ordinary_lean_read(root, root / binding["path"])[1] == binding,
             "V3_EVIDENCE_CHANGED_BEFORE_RETURN")
    return {'job': job, 'paths': paths, 'metadata': metadata, 'controller': controller, 'header_data': header_data, 'certification': certification, 'input_profile': input_profile, 'subject': subject, 'inputs': inputs, 'command': command, 'module': module, 'pid': pid, 'actual': actual, 'resource_observation': resource_observation, 'checked': checked, 'metadata_ref': metadata_ref, 'wait_ref': wait_ref, 'controller_ref': controller_ref, 'controller_wait_ref': controller_wait_ref, 'closure_ref': closure_ref, 'ack_ref': ack_ref}


def read_main_interval(root, conn, build_id, cls, kind):
    """Read an immutable native interval, not the current build-reuse predicate.

    The native reader still verifies the full original V3 process/Job/wait chain.
    This join accepts only the latest actual Main PASS for that exact task/run;
    a historical observation never supplies current cache or mathematical L2.
    """
    need = evidence_io._ordinary_lean_need
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    need(row is not None and (cls, kind) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}
         and row["class"] == cls and row["build_kind"] == kind
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0,
         "REAL_BUILD_REQUIRED")
    event = payload = None
    for candidate in conn.execute("SELECT * FROM events WHERE build_id=? "
            "AND event_type IN ('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (build_id,)):
        body = input_manifest.strict_json(candidate["payload"].encode())
        need(type(body) is dict, "RECORDED_NATIVE_EVENT_OBJECT")
        if candidate["event_type"] != "PROGRESS" or body.get("kind") == "BUILD_RESULT_UNQUALIFIED":
            event, payload = candidate, body
            break
    need(event is not None and event["event_type"] == "BUILD_PASS"
         and event["agent"] == "main" and event["task_id"] == row["task_id"]
         and event["run_id"] == row["run_id"], "REAL_MAIN_PASS_REQUIRED")
    need(payload.get("kind") == "BUILD_RESULT" and payload.get("class") == cls
         and payload.get("stale_input") is False and not payload.get("fingerprint_error")
         and payload.get("actual_process_kind") == "LAKE_CHILD"
         and payload.get("child_termination_reason") == ""
         and all(payload.get(key) is True for key in ("strict_inputs_current", "resource_quiescence_qualified",
             "execution_observed", "supervisor_exit_observed", "process_started",
             "resource_lock_receipt_present", "resource_lock_released"))
         and all(type(payload.get(key)) is int and payload[key] == 0
                 for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code"))
         and all(payload.get(key) == row["content_key"] for key in
                 ("content_key", "admission_content_key", "recomputed_content_key"))
         and all(payload.get(key) == row["content_fingerprint"] for key in
                 ("content_fingerprint", "recomputed_content_fingerprint")), "REAL_NATIVE_MAIN_PASS_REQUIRED")
    observed = read_original_interval(root, row, 0)
    metadata, controller = observed["metadata"], observed["controller"]
    need(not controller["errors"] and metadata["child_returncode"] == 0
         and not observed["resource_observation"]["reason"], "REAL_NATIVE_MAIN_PASS_REQUIRED")
    observed.update(terminal=True, child_pid=metadata["child_pid"], child_returncode=0,
        metadata_path=observed["metadata_ref"]["path"], verified_metadata=observed["metadata_ref"],
        verified_stdout=metadata["stdout"], original_wait=observed["wait_ref"],
        main_ack=observed["ack_ref"], main_job_closure=observed["closure_ref"],
        resource_quiescence_qualified=True, controller_wait_observed=True,
        inputs_current=False, historical_native_interval_verified=True,
        evidence_scope="HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL", mathematical_acceptance=False)
    for key in ("verified_metadata", "verified_stdout", "resource_observation"):
        need(key in observed and payload.get(key) == observed[key], "EXACT_VERIFIED_NATIVE_RAW")
    for key, field in (("original_wait", "ordinary_lean_original_wait"),
                       ("controller_ref", "ordinary_lean_controller"), ("main_ack", "owned_job_main_ack"),
                       ("main_job_closure", "owned_job_main_closure")):
        need(key in observed and payload.get(field) == observed[key], "HISTORICAL_NATIVE_REF_JOIN")
    raw_metadata = input_manifest.strict_json(input_manifest.read_bound(root, observed["verified_metadata"]))
    need(observed["metadata_path"] == observed["verified_metadata"]["path"]
         and raw_metadata["stdout"] == observed["verified_stdout"], "NATIVE_STDOUT_BINDING")
    if raw_metadata.get("schema") == records.OWNED_LEAN_METADATA_SCHEMA_V4:
        # Recheck the independently bound sidecar after the final metadata read;
        # return the real V4 object, never a fabricated normalized V3 record.
        records.read_metadata_inputs_after(root, raw_metadata, records.job_context(row))
    return dict(row), observed, dict(event), raw_metadata
