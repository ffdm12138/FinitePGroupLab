"""Read-only original Job closure evidence, including failed executions.

This is resource safety evidence only. It never kills processes, retires locks,
updates a ledger, starts work, or supplies mathematical success.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import build_evidence_io as evidence_io
import native_data_contracts as observer_inputs
import owned_job_production_protocol as protocol
import owned_job_fault_contract as faults
import owned_job_cold_custody as cold_custody
import build_resources as resources
import lean_resource_lock as resource_lock
import owned_native_inputs as input_profiles
import owned_native_records as records
from owned_native_inputs import (
    _owned_lean_recorded_header, _owned_lean_recorded_input_profile, _owned_lean_recorded_profile,
)
from store import connect_read_only


def _original_resource_origin(root, row, job, read, conn, context_reference, launch_reference, *,
                              _historical_input_version=None):
    """Shared exact original grant/source/process context for both resource readers."""
    need = evidence_io._ordinary_lean_need
    context, context_ref = read("context", context_reference)
    certification = _owned_lean_recorded_profile(root, job, context)
    header_data = _owned_lean_recorded_header(root, job, context)
    input_profile = _owned_lean_recorded_input_profile(context)
    need(set(context) == {"schema", "job", "cwd", "supervisor_command", "controller_pid",
        "wait_sync", "observation_grant_sha256", "inputs_before", "owner", "original_lock",
        "prelaunch_authority", "nonce", "job_name", "native_identity_scope"}
        | ({"certification_inputs", "command_profile"} if certification is not None else set())
        | (observer_inputs.subject_keys(header_data) if header_data is not None else set())
        | ({"input_profile"} if input_profile is not None else set())
        | faults.context_fields(context)
        and context["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3" and context["job"] == job
        and context["cwd"] == str(root) and context["wait_sync"] is True
        and context["observation_grant_sha256"] is None
        and type(context["controller_pid"]) is int and context["controller_pid"] > 0
        and context["native_identity_scope"] == "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
        "V3_RESOURCE_MAIN_CONTEXT")
    inputs = context["inputs_before"]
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
         and inputs[-1]["sha256"] == job["source_fingerprint"], "V3_RESOURCE_SOURCE_VECTOR")
    if "engineering_fault" in context:
        selection = context["engineering_fault"]
        need(cold_custody.read_ref(root, selection["reference"]) == selection["value"]
             and selection["value"]["owner"] == context["owner"], "FAULT_ORIGINAL_SPEC_OWNER")
    before, before_ref = read("prelaunch_authority", context["prelaunch_authority"])
    need(set(before) == {"schema", "job", "authority", "grant", "resource_budget", "observed_at_utc"}
         and before["schema"] == "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1" and before["job"] == job,
         "V3_RESOURCE_PRELAUNCH_AUTHORITY")
    authority = protocol.validate_current_authority(job, before["authority"], now_utc=before["observed_at_utc"])
    need(authority["owner"] == context["owner"] and authority["inputs"] == inputs
         and authority["original_lock"] == context["original_lock"]
         and authority["build"]["pid"] is None, "V3_RESOURCE_ORIGINAL_OWNER_INPUT_LOCK")
    slot = authority["lease"].get("host_slot")
    need(type(slot) is dict and set(slot) == {"outbox_id", "slot_id", "attempt_id", "host_actor_id",
        "outbox_state", "task_id", "holder", "slot_state"}
        and slot["outbox_state"] == "ACKED" and slot["slot_state"] == "HELD"
        and slot["task_id"] == job["task_id"] and slot["holder"] == job["run_id"]
        and slot["host_actor_id"] == job["worker_id"] and slot["attempt_id"] == authority["owner"]["attempt_id"],
        "V3_RESOURCE_ORIGINAL_HOST_SLOT")
    grant = conn.execute("SELECT event_id,ts,event_type,task_id,run_id,build_id,agent,payload "
        "FROM events WHERE event_type='BUILD_GRANTED' AND build_id=? ORDER BY event_id DESC LIMIT 1",
        (job["build_id"],)).fetchone()
    need(grant is not None and dict(grant) == before["grant"]
         and grant["task_id"] == job["task_id"] and grant["run_id"] == job["run_id"]
         and grant["agent"] == "main", "V3_RESOURCE_REAL_ORIGINAL_GRANT")
    grant_payload = records._main_killed_json_object(grant["payload"])
    need(grant_payload.get("ordinary_execution_protocol") == protocol.SCHEMA
         and grant_payload.get("ordinary_runner_mode") == records.OWNED_LEAN_MODE
         and grant_payload.get("class") == job["class"] and grant_payload.get("tokens") == 1
         and grant_payload.get("drain") is True
         and records._original_build_lock_receipt(conn, row) == context["original_lock"],
         "V3_RESOURCE_ORIGINAL_GRANTED_LOCK")
    command = context["supervisor_command"]
    need(type(command) is list and len(command) in {7, 10} and Path(command[0]).is_absolute()
         and command == [str(Path(command[0]).resolve()),
             *(["-B", "-X", "utf8"] if len(command) == 10 else []),
             str(root / "tools/coordinator/build_runner.py"),
             str(records._owned_lean_paths(root, job["build_id"])["rc"]),
             json.dumps(job["command"], ensure_ascii=True), "MAIN_CANONICAL_BUILDER",
             records.OWNED_LEAN_MODE, json.dumps(job, ensure_ascii=True, sort_keys=True)],
         "V3_RESOURCE_FIXED_SUPERVISOR_COMMAND")
    launch, launch_ref = read("supervisor_launch", launch_reference)
    need(set(launch) == {"schema", "context_sha256", "supervisor_pid", "native_identity",
        "popen_before_utc", "popen_after_utc"} and launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3"
        and launch["context_sha256"] == context_ref["sha256"]
        and type(row["pid"]) is int and row["pid"] > 0 and launch["supervisor_pid"] == row["pid"]
        and row["pid"] != context["controller_pid"], "V3_RESOURCE_ORIGINAL_SUPERVISOR_LAUNCH")
    records._ordinary_lean_native(launch["native_identity"], row["pid"], command[0],
                              launch["popen_before_utc"], launch["popen_after_utc"])
    return context, context_ref, inputs, before, grant, launch, launch_ref


def _original_empty_custody(job, context, launch, before, read, job_offer_reference, empty_reference, held):
    """Original pre-leaf Job duplication and exact unchanged production limits."""
    need = evidence_io._ordinary_lean_need
    offer, offer_ref = read("main_job_offer", job_offer_reference)
    protocol.validate_job_offer(offer)
    need(offer["job"] == job and offer["nonce"] == context["nonce"]
         and offer["owner"]["job_name"] == context["job_name"], "V3_RESOURCE_ORIGINAL_JOB_OFFER")
    empty, empty_ref = read("main_empty_custody", empty_reference)
    need(set(empty) == {"schema", "basis", "supervisor", "job_name", "original_job_handle_in_supervisor",
        "main_job_handle", "same_named_job_object", "main_in_workload_job", "supervisor_in_workload_job",
        "duplicated_handles_inheritable", "initial_state"}
        and empty["schema"] == "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1"
        and empty["basis"] == "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR"
        and empty["same_named_job_object"] is True and empty["main_in_workload_job"] is False
        and empty["supervisor_in_workload_job"] is False and empty["duplicated_handles_inheritable"] is False
        and empty["job_name"] == context["job_name"]
        and empty["original_job_handle_in_supervisor"] == offer["original_job_handle"]
        and all(empty["supervisor"][k] == launch["native_identity"][k]
                for k in ("pid", "creation_filetime_100ns", "image_path"))
        and empty["supervisor"]["basis"] == "ORIGINAL_POPEN_SUPERVISOR_HANDLE",
        "V3_RESOURCE_ORIGINAL_EMPTY_CUSTODY")
    records._owned_lean_decode_state(empty["initial_state"], job_handle=empty["main_job_handle"], duplicated=True, empty=True)
    budget = before["resource_budget"]
    need(type(budget) is dict and budget["MAX_DURATION_SECONDS"] == 0
         and budget["RESERVE_PHYSICAL_BYTES"] >= 3 << 30
         and budget["RESERVE_COMMIT_BYTES"] >= 4 << 30 and budget["RESERVE_DISK_BYTES"] >= 2 << 30
         and empty["initial_state"]["accounting"]["TotalProcesses"] == 0
         and empty["initial_state"]["limits"]["ActiveProcessLimit"] == budget["MAX_PROCESSES"]
         and offer["owner"]["active_limit"] == budget["MAX_PROCESSES"]
         and offer["owner"]["process_memory_limit"] == budget["MAX_PROCESS_PRIVATE_BYTES"]
         and offer["owner"]["job_memory_limit"] == budget["MAX_JOB_PRIVATE_BYTES"]
         and offer["owner"]["limit_flags"] == 0x2308, "V3_RESOURCE_NO_BREAKAWAY_POLICY")
    need(held == {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1", "nonce": context["nonce"],
        "job_name": context["job_name"], "job_offer_sha256": protocol.digest(offer),
        "empty_custody_sha256": protocol.digest(empty), "main_job_handle": empty["main_job_handle"],
        "go_authorized": False}, "V3_RESOURCE_CUSTODY_BEFORE_ANY_LEAF")
    return offer, offer_ref, empty, empty_ref


def _original_leaf_custody(job, inputs, offer, offered, empty, custody):
    """The same actual suspended-leaf custody predicates for both resource paths."""
    need = evidence_io._ordinary_lean_need
    need(custody["schema"] == "OWNED_JOB_MAIN_CUSTODY_V1" and custody["empty_custody"] == empty
         and custody["same_named_job_object"] is True and custody["main_job_handle"] == empty["main_job_handle"]
         and custody["basis"] == "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR"
         and custody["main_in_workload_job"] is False and custody["supervisor_in_workload_job"] is False
         and custody["duplicated_handles_inheritable"] is False and custody["job_name"] == empty["job_name"]
         and custody["original_job_handle_in_supervisor"] == offer["original_job_handle"],
         "V3_RESOURCE_ATTACHED_LEAF_CUSTODY")
    protocol.validate_offer(offered)
    need(offered["job"] == job and offered["nonce"] == offer["nonce"]
         and offered["owner"] == offer["owner"] and offered["inputs"] == inputs
         and offered["original_process_handle"] == custody["original_process_handle_in_supervisor"]
         and all(offered["identity"][k] == custody["leaf"][k]
                 for k in ("pid", "creation_filetime_100ns", "image_path")),
         "V3_RESOURCE_ORIGINAL_LEAF_OFFER")
    leaf_pid = custody["leaf"]["pid"]
    records._owned_lean_decode_state(custody["initial_state"],
        job_handle=empty["main_job_handle"], duplicated=True, empty=False)
    need(custody["initial_state"]["member_pids"] == [leaf_pid]
         and custody["initial_state"]["accounting"]["ActiveProcesses"] == 1,
         "V3_RESOURCE_EXACT_OFFERED_MEMBER")
    return leaf_pid


def _recorded_resource_terminal(need, terminal, job, supervisor_rc):
    """Validate the strict resource-only terminal and original supervisor outcome."""
    need(set(terminal) == {"schema", "job", "context", "supervisor_launch", "supervisor_wait",
        "job_offer", "empty_custody", "main_custody", "main_leaf_wait", "main_closure",
        "main_job_held", "launch_offer", "main_ack", "go", "runner_terminal", "phase",
        "actual_supervisor_exit_code", "actual_child_exit_code", "final_job_state",
        "original_job_retained_during_observation", "original_input_lock_guard_held", "inputs_after",
        "proof_kind", "mathematical_pass", "runtime_qualified", "baseline_qualified", "observed_at_utc"}
        and terminal["schema"] == "OWNED_JOB_MAIN_RESOURCE_TERMINAL_V1" and terminal["job"] == job
        and terminal["original_job_retained_during_observation"] is True
        and terminal["original_input_lock_guard_held"] is True
        and terminal["proof_kind"] == "NONE" and terminal["mathematical_pass"] is False
        and terminal["runtime_qualified"] is False and terminal["baseline_qualified"] is False,
        "V3_RESOURCE_ONLY_TERMINAL_FIELDS")
    actual_supervisor = terminal["actual_supervisor_exit_code"]
    need(type(actual_supervisor) is int and 0 <= actual_supervisor <= 0xFFFFFFFF
         and (supervisor_rc is None or actual_supervisor == supervisor_rc),
         "V3_RESOURCE_ORIGINAL_SUPERVISOR_EXIT")
    return actual_supervisor



# These current producer bytes give the precheck its precise before-Job meaning.
# Bind them to the original input vector; never recognize a special BuildID.
_PREJOB_CAUSAL_SOURCES = tuple("tools/coordinator/" + name for name in (
    "build_runner.py", "owned_job_production_backend.py",
    "owned_job_production_protocol.py", "owned_job_controller.py",
    "arch2_job_members.py", "build_resource_native.py"))
_PREJOB_FORBIDDEN_SIDECARS = (
    "launch", "wait", "resources", "handoff", "main_job_offer",
    "main_empty_custody", "main_custody", "main_ack", "main_leaf_wait",
    "main_resource_terminal")


def _prejob_refusal_subject(root, row, job, paths, context, metadata, metadata_ref):
    """Exact V4 B1 subject; no child-wait rule in the native reader is relaxed."""
    need = evidence_io._ordinary_lean_need
    need(job["build_kind"] == "LEAN_FILE"
         and metadata["schema"] == records.OWNED_LEAN_METADATA_SCHEMA_V4
         and 0 < metadata_ref["bytes"] < records.OWNED_LEAN_METADATA_MAX_BYTES,
         "PREJOB_V4_B1_SCOPE")
    subject, inputs = metadata["subject"], context["inputs_before"]
    certification = _owned_lean_recorded_profile(root, job, context)
    header_data = _owned_lean_recorded_header(root, job, context)
    profile = _owned_lean_recorded_input_profile(context)
    command = subject.get("actual_command")
    if certification is not None:
        need(command == context["command_profile"]["actual_command"], "PREJOB_EXPLICIT_COMMAND")
    elif header_data is not None:
        need(command == observer_inputs.field(context, header_data, "recipe")["actual_command"],
             "PREJOB_READER_COMMAND")
    else:
        need(type(command) is list and len(command) == len(job["command"])
             and all(type(x) is str and x for x in command) and Path(command[0]).is_absolute()
             and command[1:] == job["command"][1:], "PREJOB_NATIVE_COMMAND")
    expected = {"schema": records.OWNED_LEAN_SUBJECT_SCHEMA, "mode": records.OWNED_LEAN_MODE,
        "metadata_schema": records.OWNED_LEAN_METADATA_SCHEMA_V4, "job": job,
        "canonical_command": job["command"], "actual_command": command,
        "cwd": str(root), "supervisor_pid": row["pid"], "lean_num_threads": "1",
        "exit_path": paths["rc"].relative_to(root).as_posix(),
        "paths": {key: paths[key].relative_to(root).as_posix()
                  for key in ("stdout", "stderr", "metadata", "launch", "wait")},
        "inputs_before": inputs}
    if profile is not None:
        expected["input_profile"] = profile
    if certification is not None:
        expected.update(certification_inputs=certification, command_profile=context["command_profile"])
    if header_data is not None:
        expected.update({key: context[key] for key in observer_inputs.subject_keys(header_data)})
    need(protocol.digest(subject) == protocol.digest(expected)
         and metadata["subject_sha256"] == protocol.digest(subject),
         "PREJOB_EXACT_SUBJECT")
    return header_data


def _read_prejob_refusal(root, row, job, read, conn, checked, supervisor_rc):
    """Settle only an original resource refusal before any Job or child existed.

    The supervisor really ran. Its original wait remains distinct from a Lean
    child exit. The existing failure-only two-phase settlement owns all writes
    and lock retirement; this reader neither manufactures Job custody nor
    qualifies Header data, compilation, runtime, or mathematics.
    """
    need = evidence_io._ordinary_lean_need
    paths = records._owned_lean_paths(root, job["build_id"])
    def no_later_stage():
        need(not any(os.path.lexists(paths[key]) for key in _PREJOB_FORBIDDEN_SIDECARS),
             "PREJOB_CONFLICTING_NATIVE_SIDECAR")
    no_later_stage()
    controller, controller_ref = read("controller")
    context, context_ref, inputs, before, grant, launch, launch_ref = _original_resource_origin(
        root, row, job, read, conn, controller["context"], controller["launch"])
    metadata, metadata_ref = read("metadata")
    header_data = _prejob_refusal_subject(root, row, job, paths, context, metadata, metadata_ref)
    sources = {ref["path"]: ref for ref in inputs}
    for relative in _PREJOB_CAUSAL_SOURCES:
        need(relative in sources, "PREJOB_CAUSAL_SOURCE_MISSING")
        _raw, ref = evidence_io._ordinary_lean_read(root, root / relative, 524288)
        need(ref == sources[relative], "PREJOB_CAUSAL_SOURCE_CHANGED")
        checked.append(ref)
    error = [{"exception": "Refused", "message": "PRODUCTION_RESOURCE_PRECHECK",
              "stage": "OWNED_START_ACK_GO_OR_WAIT"}]
    chain = {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1",
        **{key: None for key in ("job_offer", "launch_offer", "main_job_held", "main_ack",
            "go_intent", "go_return", "native_wait", "head_close", "main_head_closed", "resources")}}
    terminal, terminal_ref = read("runner_terminal")
    expected_metadata = {"schema": records.OWNED_LEAN_METADATA_SCHEMA_V4,
        "state": "NOT_STARTED", "subject": metadata["subject"],
        "subject_sha256": metadata["subject_sha256"],
        **{key: None for key in ("child_pid", "child_creation_identity", "child_returncode",
            "original_wait", "launch", "child_start_observed_before_utc",
            "child_start_observed_after_utc", "child_exit_observed_after_utc", "build_observation")},
        "returncode_kind": "UNKNOWN", "returncode": 2,
        "stdout": metadata["stdout"], "stderr": metadata["stderr"],
        "inputs_after_ref": metadata["inputs_after_ref"],
        "finished_at_utc": metadata["finished_at_utc"], "wait_timeout_count": 0, "errors": error,
        "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
        "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False,
        "owned_job": dict(chain, terminal=terminal_ref)}
    if header_data is not None:
        key = observer_inputs.record_keys(header_data)["observation"]
        need(metadata[key] == controller[key], "PREJOB_DATA_OBSERVATION_CHANGED")
        expected_metadata[key] = metadata[key]
    need(protocol.digest(metadata) == protocol.digest(expected_metadata), "PREJOB_EXACT_NOT_STARTED_METADATA")
    after, after_ref = read("inputs_after", metadata["inputs_after_ref"])
    need(0 < after_ref["bytes"] < records.OWNED_LEAN_METADATA_MAX_BYTES
         and after == {"schema": records.OWNED_LEAN_INPUTS_AFTER_SCHEMA,
            "build_id": job["build_id"], "subject_sha256": metadata["subject_sha256"],
            "original_wait": None, "inputs_after": inputs},
         "PREJOB_EXACT_INPUTS_AFTER_WITHOUT_CHILD")
    outputs = {}
    for key in ("stdout", "stderr", "supervisor_stdout", "supervisor_stderr"):
        raw, ref = evidence_io._ordinary_lean_read(root, paths[key], 0)
        need(raw == b"", "PREJOB_NONEMPTY_OUTPUT")
        checked.append(ref)
        if key in ("stdout", "stderr"):
            need(metadata[key] == ref, "PREJOB_OUTPUT_REFERENCE")
            outputs[key] = ref
    for key in ("rc", "pending_rc"):
        raw, ref = evidence_io._ordinary_lean_read(root, paths[key], 1)
        need(raw == b"2", "PREJOB_SUPERVISOR_RC")
        checked.append(ref)
    need(terminal == {"schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": job,
        "subject_sha256": metadata["subject_sha256"], "actual_child_exit_code": None,
        "original_wait": None, "owner": None, "resource_ownership": None,
        "final_job_state": None, "head_handles_closed": [], "verified_empty": False,
        "chain": chain, "errors": error, "finished_at_utc": metadata["finished_at_utc"],
        "outputs": outputs}, "PREJOB_EXACT_RUNNER_REFUSAL")
    need(supervisor_rc is None or type(supervisor_rc) is int and supervisor_rc == 2,
         "PREJOB_SUPERVISOR_RESULT")
    wait, wait_ref = read("controller_wait", controller["original_wait"])
    need(wait == {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "context_sha256": context_ref["sha256"],
        "supervisor_pid": row["pid"], "creation_filetime_100ns": launch["native_identity"]["creation_filetime_100ns"],
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}, "PREJOB_ORIGINAL_SUPERVISOR_WAIT")
    closure, closure_ref = read("main_closure", controller["owned_job"]["main_closure"])
    need(closure == {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "actual_supervisor_exit_code": 2,
        "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "verified_empty": False},
         "PREJOB_NO_JOB_CLOSURE")
    main_chain = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1",
        "protocol_schema": protocol.SCHEMA, "nonce": context["nonce"], "job_name": context["job_name"],
        "phase": "WAITING_JOB", "peer_closed": True, "main_closure": closure_ref,
        **{key: None for key in ("job_offer_sha256", "launch_offer_sha256", "main_job_held",
            "main_custody", "main_ack", "go", "main_leaf_wait", "runner_terminal",
            "main_job_offer", "main_empty_custody")}}
    expected_controller = {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": job,
        "state": "WAITED", "context": context_ref, "launch": launch_ref, "handoff": None,
        "original_wait": wait_ref, "supervisor_pid": row["pid"],
        "supervisor_creation_identity": launch["native_identity"],
        "popen_after_utc": launch["popen_after_utc"], "finished_at_utc": controller["finished_at_utc"],
        "actual_supervisor_exit_code": 2, "popen_entered": True, "pid_committed": True,
        "errors": [{"exception": "ValueError",
            "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
            "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}],
        "wait_timeout_count": controller["wait_timeout_count"], "build_observation": None,
        "inputs_after": inputs, "owned_job": main_chain, "native_identity_scope": context["native_identity_scope"],
        "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False,
        "resource_terminal": None, "teardown": {"job_handles_closed": True, "input_guard_closed": True}}
    if header_data is not None:
        key = observer_inputs.record_keys(header_data)["observation"]
        expected_controller[key] = metadata[key]
    need(protocol.digest(controller) == protocol.digest(expected_controller)
         and type(controller["wait_timeout_count"]) is int
         and controller["wait_timeout_count"] >= 0, "PREJOB_EXACT_FINAL_CONTROLLER")
    need(protocol.instant(grant["ts"]) <= protocol.instant(before["observed_at_utc"])
         <= protocol.instant(launch["popen_before_utc"]) <= protocol.instant(launch["popen_after_utc"])
         <= protocol.instant(launch["native_identity"]["observed_at_utc"])
         <= protocol.instant(metadata["finished_at_utc"]) <= protocol.instant(controller["finished_at_utc"]),
         "PREJOB_ORIGINAL_OBSERVATION_ORDER")
    for ref in checked:
        need(evidence_io._ordinary_lean_read(root, root / ref["path"], 524288)[1] == ref,
             "PREJOB_EVIDENCE_CHANGED")
    no_later_stage()
    return {"resource_terminal": True, "child_pid": None, "child_returncode": None,
        "actual_supervisor_exit_code": 2, "reason": "PRE_JOB_RESOURCE_REFUSAL_NO_MATHEMATICAL_PASS",
        "resource_scope": "PRE_JOB_NO_WORKLOAD_CREATED",
        "terminal_reference": terminal_ref, "controller_reference": controller_ref,
        "original_lock": context["original_lock"], "original_grant_event": grant["event_id"],
        "original_owner": context["owner"], "inputs": inputs, "main_closure": closure_ref,
        "proof_kind": "NONE", "mathematical_pass": False, "runtime_qualified": False,
        "baseline_qualified": False}


_PUBLISHED_REFUSAL_FILES = (
    "context", "controller", "controller_wait", "pending_rc", "supervisor_launch",
    "prelaunch_authority", "main_closure", "rc", "supervisor_stderr", "supervisor_stdout",
)
_PUBLISHED_REFUSAL_CAUSAL_SOURCES = (
    *_PREJOB_CAUSAL_SOURCES, "tools/coordinator/leaf_compilation_evidence.py",
    "tools/coordinator/leaf_command_profile.py", "tools/coordinator/build_input_guards.py",
)


def _published_refusal_source_order(runner_source, leaf_source):
    """Bind this refusal to the unchanged producer's pre-snapshot/pre-Job path."""
    need = evidence_io._ordinary_lean_need
    body = runner_source.split("def _owned_lean_held_logs(", 1)[1].split(
        "\ndef _owned_lean_main(", 1)[0]
    names = (
        "module_prepared = explicit_leaf.prepare(",
        "supervisor, chain, record = _owned_lean_make_record(",
        "channel = protocol.RunnerChannel.from_environment(",
        "backend = owned_backend.ProductionNamedJob()",
        "backend.prepare_production(",
        "_owned_lean_launch_and_go(",
    )
    positions = [body.index(name) for name in names]
    need(positions == sorted(positions) and len(set(positions)) == len(names),
         "PUBLISHED_PREJOB_GUARD_ORDER")
    leaf = leaf_source.split("def prepare(", 1)[1].split("\ndef finish(", 1)[0]
    need(leaf.index('"PUBLISHED_TARGET_ALREADY_EXISTS"') < leaf.index("snapshot = persist("),
         "PUBLISHED_PREJOB_SNAPSHOT_ORDER")


def _read_published_prejob_refusal(root, row, job, read, conn, checked, supervisor_rc):
    """Read one real early publication refusal; never invent a child or empty Job."""
    need = evidence_io._ordinary_lean_need
    paths = records._owned_lean_paths(root, job["build_id"])
    need((job["class"], job["build_kind"]) == ("B2", "LAKE_MODULE"),
         "PUBLISHED_PREJOB_EXPLICIT_B2_ONLY")

    def exact_sidecars():
        expected = {paths[key].name for key in _PUBLISHED_REFUSAL_FILES}
        # The existing PREP/DONE owner alone creates this original-inode receipt.
        # It is not native launch evidence and may exist during failed replay.
        if os.path.lexists(paths["retired_lock"]):
            need(row["state"] == "FAILED" and row["tokens"] == 0 and row["exit_code"] is None,
                 "PUBLISHED_PREJOB_PREMATURE_RETIREMENT")
            expected.add(paths["retired_lock"].name)
        actual = {path.name for path in paths["rc"].parent.glob(job["build_id"] + ".*")}
        need(actual == expected, "PUBLISHED_PREJOB_EXACT_SIDECARS")

    exact_sidecars()
    controller, controller_ref = read("controller")
    context, context_ref, inputs, before, grant, launch, launch_ref = _original_resource_origin(
        root, row, job, read, conn, controller["context"], controller["launch"])
    need(_owned_lean_recorded_profile(root, job, context) is not None
         and context["command_profile"]["schema"] == "LEAN_EXPLICIT_SETUP_COMMAND_V1",
         "PUBLISHED_PREJOB_NEW_TARGET_RECIPE")
    def no_staged_outputs():
        need(all(not os.path.lexists(root / relative)
                 for relative in context["command_profile"]["output_paths"].values()),
             "PUBLISHED_PREJOB_STAGED_OUTPUT_PRESENT")

    no_staged_outputs()
    sources = {ref["path"]: ref for ref in inputs}
    causal = {}
    for relative in _PUBLISHED_REFUSAL_CAUSAL_SOURCES:
        need(relative in sources, "PUBLISHED_PREJOB_CAUSAL_SOURCE_MISSING")
        raw, ref = evidence_io._ordinary_lean_read(root, root / relative, 524288)
        need(ref == sources[relative], "PUBLISHED_PREJOB_CAUSAL_SOURCE_CHANGED")
        checked.append(ref)
        causal[relative] = raw.decode("utf-8")
    _published_refusal_source_order(causal["tools/coordinator/build_runner.py"],
                                   causal["tools/coordinator/leaf_compilation_evidence.py"])
    raw_refs = {}
    for key in ("supervisor_stdout", "supervisor_stderr", "rc", "pending_rc"):
        raw, ref = evidence_io._ordinary_lean_read(root, paths[key], 4096)
        raw_refs[key] = (raw, ref)
        checked.append(ref)
    prefix = b"OWNED_LEAN_SUPERVISOR_EXCEPTION="
    stderr = raw_refs["supervisor_stderr"][0]
    need(stderr.startswith(prefix) and evidence_io._ordinary_lean_json(
        stderr[len(prefix):].decode("utf-8")) == {
            "exception": "ValueError", "message": "EXPLICIT_LEAF_EVIDENCE:PUBLISHED_TARGET_ALREADY_EXISTS",
            "stage": "OWNED_LEAN_SUPERVISOR"}, "PUBLISHED_PREJOB_EXACT_REFUSAL")
    need(raw_refs["supervisor_stdout"][0] == b""
         and raw_refs["rc"][0] == raw_refs["pending_rc"][0] == b"2"
         and os.path.samefile(paths["rc"], paths["pending_rc"]),
         "PUBLISHED_PREJOB_ORIGINAL_ATOMIC_RC")
    need(supervisor_rc is None or type(supervisor_rc) is int and supervisor_rc == 2,
         "PUBLISHED_PREJOB_SUPERVISOR_RESULT")
    wait, wait_ref = read("controller_wait", controller["original_wait"])
    need(protocol.digest(wait) == protocol.digest({
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": context_ref["sha256"], "supervisor_pid": row["pid"],
        "creation_filetime_100ns": launch["native_identity"]["creation_filetime_100ns"],
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT"}),
        "PUBLISHED_PREJOB_ORIGINAL_WAIT")
    closure, closure_ref = read("main_closure", controller["owned_job"]["main_closure"])
    need(closure == {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "actual_supervisor_exit_code": 2,
        "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "verified_empty": False},
        "PUBLISHED_PREJOB_NO_JOB_CLOSURE")
    main_chain = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1",
        "protocol_schema": protocol.SCHEMA, "nonce": context["nonce"], "job_name": context["job_name"],
        "phase": "WAITING_JOB", "peer_closed": True, "main_closure": closure_ref,
        **{key: None for key in ("go", "job_offer_sha256", "launch_offer_sha256", "main_ack",
            "main_custody", "main_empty_custody", "main_job_held", "main_job_offer",
            "main_leaf_wait", "runner_terminal")}}
    expected = {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": job, "state": "WAITED",
        "context": context_ref, "launch": launch_ref, "handoff": None, "original_wait": wait_ref,
        "supervisor_pid": row["pid"], "supervisor_creation_identity": launch["native_identity"],
        "popen_after_utc": launch["popen_after_utc"], "finished_at_utc": controller["finished_at_utc"],
        "actual_supervisor_exit_code": 2, "popen_entered": True, "pid_committed": True,
        "errors": [{"exception": "ValueError",
            "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
            "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}],
        "wait_timeout_count": controller["wait_timeout_count"], "build_observation": None,
        "inputs_after": inputs, "owned_job": main_chain, "native_identity_scope": context["native_identity_scope"],
        "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False,
        "resource_terminal": None, "leaf_publication": None,
        "teardown": {"job_handles_closed": True, "input_guard_closed": True}}
    need(protocol.digest(controller) == protocol.digest(expected)
         and type(controller["wait_timeout_count"]) is int and controller["wait_timeout_count"] >= 0,
         "PUBLISHED_PREJOB_EXACT_CONTROLLER")
    need(protocol.instant(grant["ts"]) <= protocol.instant(before["observed_at_utc"])
         <= protocol.instant(launch["popen_before_utc"]) <= protocol.instant(launch["popen_after_utc"])
         <= protocol.instant(launch["native_identity"]["observed_at_utc"])
         <= protocol.instant(controller["finished_at_utc"]), "PUBLISHED_PREJOB_OBSERVATION_ORDER")
    if os.path.lexists(paths["retired_lock"]):
        resource_lock._verify_retirement_file(paths["retired_lock"], context["original_lock"])
    for ref in checked:
        need(evidence_io._ordinary_lean_read(root, root / ref["path"], 524288)[1] == ref,
             "PUBLISHED_PREJOB_EVIDENCE_CHANGED")
    exact_sidecars()
    no_staged_outputs()
    need(os.path.samefile(paths["rc"], paths["pending_rc"]), "PUBLISHED_PREJOB_RC_IDENTITY_CHANGED")
    return {"resource_terminal": True, "child_pid": None, "child_returncode": None,
        "actual_supervisor_exit_code": 2, "reason": "PRE_JOB_PUBLISHED_TARGET_REFUSAL_NO_MATHEMATICAL_PASS",
        "resource_scope": "PRE_JOB_NO_WORKLOAD_CREATED",
        "terminal_reference": wait_ref, "refusal_reference": raw_refs["supervisor_stderr"][1],
        "controller_reference": controller_ref, "original_lock": context["original_lock"],
        "original_grant_event": grant["event_id"], "original_owner": context["owner"],
        "inputs": inputs, "main_closure": closure_ref, "proof_kind": "NONE",
        "historical_verified_empty": False, "resource_quiescence_qualified": False,
        "mathematical_pass": False, "runtime_qualified": False, "baseline_qualified": False}


def read_resource_interval(root: Path, row, supervisor_rc=None, *, conn=None,
                           _historical_input_version=None) -> dict:
    """Independent original-Job safety reader; never accepts mathematical success.

    The trusted Main producer observed the exact retained Job while it was
    still open. Neither current PIDs nor a replacement canonical lock can
    repair missing original custody. Historical authority is checked at its
    actual observation time; a later owner is not substituted for that owner.
    """
    unknown = {"resource_terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "OWNED_JOB_RESOURCE_TERMINAL_UNKNOWN"}
    owned_conn = None
    try:
        root = Path(root).resolve()
        records.check_source_origin(root)
        need = evidence_io._ordinary_lean_need
        job = records.job_context(row)
        need((job["class"], job["build_kind"]) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}
             and job["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED", "V3_RESOURCE_JOB_SCOPE")
        paths, checked = records._owned_lean_paths(root, job["build_id"]), []
        def read(name, expected=None):
            raw, ref = evidence_io._ordinary_lean_read(root, paths[name], 524288)
            value = evidence_io._ordinary_lean_json(raw.decode("utf-8"))
            need(type(value) is dict and (expected is None or ref == expected),
                 "V3_RESOURCE_EVIDENCE_REFERENCE:" + name)
            checked.append(ref)
            return value, ref
        if conn is None:
            owned_conn = conn = connect_read_only(root / ".coord/state.sqlite")
        if (not os.path.lexists(paths["main_resource_terminal"])
                and faults.target(job["validated_target"])):
            return _read_orphan_interval(root, row, job, read, conn, checked, supervisor_rc)
        if not os.path.lexists(paths["main_resource_terminal"]):
            if not os.path.lexists(paths["metadata"]):
                return _read_published_prejob_refusal(root, row, job, read, conn, checked, supervisor_rc)
            return _read_prejob_refusal(root, row, job, read, conn, checked, supervisor_rc)
        terminal, terminal_ref = read("main_resource_terminal")
        actual_supervisor = _recorded_resource_terminal(need, terminal, job, supervisor_rc)
        context, context_ref, inputs, before, grant, launch, launch_ref = _original_resource_origin(
            root, row, job, read, conn, terminal["context"], terminal["supervisor_launch"],
            _historical_input_version=_historical_input_version)
        need(inputs == terminal["inputs_after"], "V3_RESOURCE_SOURCE_AFTER_VECTOR")
        wait, wait_ref = read("controller_wait", terminal["supervisor_wait"])
        need(wait == {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3", "context_sha256": context_ref["sha256"],
            "supervisor_pid": row["pid"], "creation_filetime_100ns": launch["native_identity"]["creation_filetime_100ns"],
            "actual_supervisor_exit_code": actual_supervisor, "basis": "ORIGINAL_POPEN_WAIT",
            "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}, "V3_RESOURCE_ACTUAL_SUPERVISOR_WAIT")
        held = terminal["main_job_held"]
        offer, offer_ref, empty, empty_ref = _original_empty_custody(job, context, launch, before,
            read, terminal["job_offer"], terminal["empty_custody"], held)
        closure, closure_ref = read("main_closure", terminal["main_closure"])
        need(set(closure) == {"schema", "custody_sha256", "actual_supervisor_exit_code", "actual_child_exit_code",
            "stop_issued", "before", "final", "main_leaf_wait", "runner_terminal", "verified_job_empty",
            "head_never_offered", "verified_empty"} and closure["schema"] == "OWNED_JOB_MAIN_CLOSURE_V1"
            and closure["actual_supervisor_exit_code"] == actual_supervisor
            and closure["actual_child_exit_code"] == terminal["actual_child_exit_code"]
            and closure["verified_job_empty"] is True and type(closure["stop_issued"]) is bool
            and closure["runner_terminal"] == terminal["runner_terminal"], "V3_RESOURCE_INDEPENDENT_CLOSURE")
        for value in (closure["before"], closure["final"], terminal["final_job_state"]):
            records._owned_lean_decode_state(value, job_handle=empty["main_job_handle"], duplicated=True,
                                     empty=None if value is closure["before"] else True)
            need(value["limits"] == empty["initial_state"]["limits"], "V3_RESOURCE_LIMITS_UNCHANGED")
        actual_leaf, leaf_pid = terminal["actual_child_exit_code"], None
        custody = None
        if terminal["main_custody"] is None:
            need(terminal["main_leaf_wait"] is None and actual_leaf is None
                 and closure["main_leaf_wait"] is None and closure["head_never_offered"] is True
                 and closure["verified_empty"] is False and closure["custody_sha256"] == protocol.digest(empty),
                 "V3_RESOURCE_UNKNOWN_LEAF_REMAINS_UNKNOWN")
        else:
            custody, custody_ref = read("main_custody", terminal["main_custody"])
            offered = terminal["launch_offer"]
            leaf_pid = _original_leaf_custody(job, inputs, offer, offered, empty, custody)
            need(closure["custody_sha256"] == protocol.digest(custody)
                 and closure["head_never_offered"] is False, "V3_RESOURCE_ATTACHED_LEAF_CUSTODY")
            if terminal["main_leaf_wait"] is None:
                need(actual_leaf is None and closure["main_leaf_wait"] is None
                     and closure["verified_empty"] is False, "V3_RESOURCE_UNOBSERVED_LEAF_CODE")
            else:
                leaf_wait, leaf_wait_ref = read("main_leaf_wait", terminal["main_leaf_wait"])
                need(type(actual_leaf) is int and 0 <= actual_leaf <= 0xFFFFFFFF
                     and leaf_wait == {"schema": "OWNED_JOB_MAIN_LEAF_WAIT_V1",
                         "basis": "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
                         "custody_sha256": protocol.digest(custody), "pid": leaf_pid,
                         "creation_filetime_100ns": custody["leaf"]["creation_filetime_100ns"],
                         "actual_child_exit_code": actual_leaf}
                     and closure["main_leaf_wait"] == leaf_wait_ref and closure["verified_empty"] is True,
                     "V3_RESOURCE_ACTUAL_DUPLICATE_LEAF_WAIT")
        if terminal["main_ack"] is not None:
            need(custody is not None, "V3_RESOURCE_ACK_WITHOUT_ORIGINAL_LEAF")
            ack, ack_ref = read("main_ack", terminal["main_ack"])
            records._owned_lean_ack_event(conn, job, {"ack": ack, "reference": ack_ref}, terminal["launch_offer"], custody)
            need(ack["authority"]["owner"] == context["owner"]
                 and ack["authority"]["original_lock"] == context["original_lock"], "V3_RESOURCE_ACK_OWNER_LOCK")
        if terminal["go"] is not None:
            need(terminal["main_ack"] is not None and terminal["go"]["ack_sha256"] == terminal["main_ack"]["sha256"]
                 and terminal["go"]["resume_previous_suspend_count"] == 1, "V3_RESOURCE_GO_MAIN_ACK")
        controller, controller_ref = read("controller")
        need(controller["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V3" and controller["job"] == job
             and controller["resource_terminal"] == terminal_ref and controller["context"] == context_ref
             and controller["launch"] == launch_ref and controller["original_wait"] == wait_ref
             and controller["state"] == "WAITED" and controller["supervisor_pid"] == row["pid"]
             and controller["supervisor_creation_identity"] == launch["native_identity"]
             and controller["actual_supervisor_exit_code"] == actual_supervisor
             and controller["popen_entered"] is True and controller["pid_committed"] is True
             and controller["handoff"] is None and not os.path.lexists(paths["handoff"])
             and controller["inputs_after"] == inputs
             and controller["teardown"] == {"job_handles_closed": True, "input_guard_closed": True}
             and controller["runtime_qualified"] is False and controller["baseline_qualified"] is False,
             "V3_RESOURCE_DURABLE_FINAL_CONTROLLER")
        chain = controller["owned_job"]
        need(chain["protocol_schema"] == protocol.SCHEMA and chain["nonce"] == context["nonce"]
             and chain["job_name"] == context["job_name"]
             and chain["job_offer_sha256"] == protocol.digest(offer)
             and chain["main_job_offer"] == offer_ref and chain["main_empty_custody"] == empty_ref
             and chain["main_job_held"] == held and chain["main_custody"] == terminal["main_custody"]
             and chain["main_ack"] == terminal["main_ack"] and chain["go"] == terminal["go"]
             and chain["main_leaf_wait"] == terminal["main_leaf_wait"] and chain["main_closure"] == closure_ref
             and chain["runner_terminal"] == terminal["runner_terminal"] and chain["phase"] == terminal["phase"],
             "V3_RESOURCE_MAIN_CHAIN")
        need(protocol.instant(grant["ts"]) <= protocol.instant(before["observed_at_utc"])
             <= protocol.instant(launch["popen_before_utc"])
             <= protocol.instant(empty["initial_state"]["raw_query"]["observed_before_utc"])
             <= protocol.instant(closure["final"]["raw_query"]["observed_after_utc"])
             <= protocol.instant(terminal["final_job_state"]["raw_query"]["observed_before_utc"])
             <= protocol.instant(terminal["observed_at_utc"])
             <= protocol.instant(controller["finished_at_utc"]), "V3_RESOURCE_NATIVE_OBSERVATION_ORDER")
        for ref in checked:
            need(evidence_io._ordinary_lean_read(root, root / ref["path"], 524288)[1] == ref,
                 "V3_RESOURCE_EVIDENCE_CHANGED")
        return {"resource_terminal": True, "child_pid": leaf_pid, "child_returncode": actual_leaf,
            "actual_supervisor_exit_code": actual_supervisor, "reason": "RESOURCE_CLOSED_ONLY_NO_MATHEMATICAL_PASS",
            "terminal_reference": terminal_ref, "controller_reference": controller_ref,
            "original_lock": context["original_lock"], "original_grant_event": grant["event_id"],
            "original_owner": context["owner"], "inputs": inputs, "main_closure": closure_ref,
            "proof_kind": "NONE", "mathematical_pass": False}
    except Exception as exc:
        unknown["reason"] += ":" + type(exc).__name__ + ":" + str(exc)[:1200]
        return unknown
    finally:
        if owned_conn is not None:
            owned_conn.close()


def _read_exact_json(root, path, checked, expected=None, *, limit=29999):
    raw, ref = evidence_io._ordinary_lean_read(root, path, limit)
    value = evidence_io._ordinary_lean_json(raw.decode("utf-8"))
    evidence_io._ordinary_lean_need(type(value) is dict and (expected is None or ref == expected),
                                    "ORPHAN_EXACT_ORIGINAL_REFERENCE")
    checked.append(ref)
    return value, ref


def _orphan_observer_waits(job, context, context_ref, launch, launch_ref,
                           preclose, complete, read_cold):
    need = evidence_io._ordinary_lean_need
    refs = complete["references"]
    need(type(refs) is dict and set(refs) == {
        "custody", "main_wait", "runner_wait", "preclose", "teardown"}, "ORPHAN_OBSERVER_REFERENCE_SET")
    ready, ready_ref = read_cold("observer_custody", refs["custody"])
    custody, custody_ref = read_cold("main_custody", preclose["cold_custody"])
    need(ready["schema"] == "OWNED_JOB_COLD_OBSERVER_CUSTODY_V1" and ready["job"] == job
         and ready["specification"] == preclose["specification"]
         and ready["context"] == context_ref and ready["launch"] == launch_ref
         and ready["access"] == 0x00101000 and ready["runner_wait_before_leaf"] == 258
         and ready["inheritable"] is False and ready["observer_in_job"] is False
         and ready["job_handles_acquired"] == 0
         and type(ready["original_runner_handle_in_main"]) is int
         and ready["original_runner_handle_in_main"] > 0
         and ready["main"]["basis"] == "ORIGINAL_POPEN_MAIN_HANDLE"
         and ready["runner"]["basis"] == "DUPLICATE_OF_ORIGINAL_POPEN_SUPERVISOR_HANDLE"
         and cold_custody.same_identity(ready["main"], context["main_process_witness"]["identity"])
         and cold_custody.same_identity(ready["runner"], launch["native_identity"]),
         "ORPHAN_QUERY_SYNC_ORIGINAL_CUSTODY")
    command = [context["supervisor_command"][0], "-B", "-X", "utf8",
        str(Path(context["cwd"]) / "tools/coordinator/coord.py"), "--root", context["cwd"],
        "--db", str(Path(context["cwd"]) / ".coord/state.sqlite"), "build-drain", "--actor", "main",
        "--wait", "--limit", "1", "--owned-job-fault-spec", preclose["specification"]["path"],
        "--owned-job-fault-sha256", preclose["specification"]["sha256"]]
    need(ready["main_command"] == command
         and custody["schema"] == "OWNED_JOB_COLD_MAIN_CUSTODY_ACK_V1"
         and custody["specification"] == preclose["specification"]
         and custody["context"] == context_ref and custody["launch"] == launch_ref
         and custody["observer_custody"] == ready_ref and custody["before_job_held"] is True,
         "ORPHAN_CUSTODY_ACK_BEFORE_LEAF")
    main_wait, _ = read_cold("observer_main_wait", refs["main_wait"])
    runner_wait, _ = read_cold("observer_runner_wait", refs["runner_wait"])
    need(set(main_wait) == {"schema", "custody", "basis", "identity", "actual_exit_code",
            "wait_result", "observed_at_utc"}
         and main_wait["schema"] == "OWNED_JOB_COLD_MAIN_WAIT_V1"
         and main_wait["basis"] == "ORIGINAL_POPEN_MAIN_WAIT"
         and main_wait["identity"] == ready["main"] and main_wait["custody"] == ready_ref
         and main_wait["wait_result"] == 0 and main_wait["actual_exit_code"] == faults.MAIN_EXIT,
         "ORPHAN_TRUE_ORIGINAL_MAIN_WAIT")
    need(set(runner_wait) == {"schema", "custody", "basis", "identity", "wait_result",
            "actual_exit_code", "observed_at_utc"}
         and runner_wait["schema"] == "OWNED_JOB_COLD_RUNNER_WAIT_V1"
         and runner_wait["basis"] == "DUPLICATE_OF_ORIGINAL_POPEN_SUPERVISOR_HANDLE_WAIT"
         and runner_wait["identity"] == ready["runner"] and runner_wait["custody"] == ready_ref
         and runner_wait["wait_result"] == 0
         and type(runner_wait["actual_exit_code"]) is int
         and 0 <= runner_wait["actual_exit_code"] <= 0xFFFFFFFF
         and complete["actual_main_exit_code"] == main_wait["actual_exit_code"]
         and complete["actual_supervisor_exit_code"] == runner_wait["actual_exit_code"],
         "ORPHAN_TRUE_INDEPENDENT_RUNNER_WAIT")
    parent, _ = read_cold("parent_observation", preclose["parent_observation"])
    death = parent["main_death"]
    need(parent["schema"] == "OWNED_JOB_RUNNER_PARENT_OBSERVATION_V1" and parent["job"] == job
         and parent["specification"] == preclose["specification"]
         and type(death) is dict and set(death) == {
             "basis", "identity", "wait_result", "actual_exit_code", "observed_at_utc"}
         and death["basis"] == "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE_WAIT"
         and death["wait_result"] == 0 and death["actual_exit_code"] == main_wait["actual_exit_code"]
         and cold_custody.same_identity(death["identity"], ready["main"]),
         "ORPHAN_RUNNER_TRUE_MAIN_DEATH_NOT_EOF")
    need(protocol.instant(ready["popen_before_utc"]) <= protocol.instant(ready["main"]["observed_at_utc"])
         <= protocol.instant(ready["custody_ready_at_utc"]) <= protocol.instant(custody["observed_at_utc"])
         and protocol.instant(main_wait["observed_at_utc"]) <= protocol.instant(runner_wait["observed_at_utc"]),
         "ORPHAN_CUSTODY_AND_WAIT_ORDER")
    return ready, custody, main_wait, runner_wait, death


def _orphan_runner_chain(root, row, job, preclose, context, context_ref, inputs, before,
                         launch, read, read_runner, read_cold, conn, checked):
    need = evidence_io._ordinary_lean_need
    terminal, terminal_ref = read("runner_terminal", preclose["normal_terminal"])
    metadata, metadata_ref = read("metadata")
    chain, subject = terminal["chain"], metadata["subject"]
    need(terminal["schema"] == "OWNED_LEAN_RUNNER_TERMINAL_V1" and terminal["job"] == job
         and terminal["verified_empty"] is False and chain["main_head_closed"] is None
         and metadata["schema"] == records.OWNED_LEAN_METADATA_SCHEMA_V4
         and metadata["state"] == "FINISHED" and subject["job"] == job
         and subject["supervisor_pid"] == row["pid"] and subject["inputs_before"] == inputs
         and subject["cwd"] == str(root) and subject["canonical_command"] == job["command"]
         and subject["mode"] == records.OWNED_LEAN_MODE
         and subject["metadata_schema"] == records.OWNED_LEAN_METADATA_SCHEMA_V4
         and protocol.digest(subject) == metadata["subject_sha256"] == terminal["subject_sha256"]
             == preclose["subject_sha256"]
         and metadata["owned_job"] == dict(chain, terminal=terminal_ref)
         and metadata["resource_quiescence_qualified"] is False
         and metadata["runtime_qualified"] is False and metadata["baseline_qualified"] is False,
         "ORPHAN_ORIGINAL_FAILED_NORMAL_TERMINAL")
    need(type(subject["actual_command"]) is list
         and len(subject["actual_command"]) == len(job["command"])
         and all(type(x) is str and x for x in subject["actual_command"])
         and Path(subject["actual_command"][0]).is_absolute()
         and subject["actual_command"][1:] == job["command"][1:]
         and subject["input_profile"] == context["input_profile"]
         and metadata["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and type(metadata["child_pid"]) is int and metadata["child_pid"] > 0
         and metadata["child_pid"] not in {row["pid"], context["controller_pid"]}
         and metadata["native_identity_scope"] == "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
         "ORPHAN_ORIGINAL_COMMAND_AND_CHILD_SCOPE")
    child_launch, child_launch_ref = read("launch", metadata["launch"])
    identity, child_creation_lower_bound = records.validate_leaf_launch(row, metadata, child_launch, child_launch_ref)
    need(launch["native_identity"]["creation_filetime_100ns"] <= child_creation_lower_bound,
         "ORPHAN_ORIGINAL_PARENT_BEFORE_CHILD")
    after, _ = read("inputs_after", preclose["inputs_after"])
    need(after == {"schema": records.OWNED_LEAN_INPUTS_AFTER_SCHEMA, "build_id": job["build_id"],
            "subject_sha256": metadata["subject_sha256"], "original_wait": metadata["original_wait"],
            "inputs_after": inputs} and metadata["inputs_after_ref"] == preclose["inputs_after"],
         "ORPHAN_ACTUAL_SOURCE_AFTER")
    held, _ = read_runner("main_job_held", chain["main_job_held"])
    offer, _, empty, _ = _original_empty_custody(job, context, launch, before, read,
        preclose["origin"]["main_job_offer"], preclose["origin"]["main_empty_custody"], held)
    runner_offer, _ = read_runner("job_offer", chain["job_offer"])
    need(runner_offer == offer, "ORPHAN_SAME_ORIGINAL_JOB_OFFER")
    offered, _ = read_runner("launch_offer", chain["launch_offer"])
    protocol.validate_offer(offered)
    custody, custody_ref = read("main_custody", preclose["origin"]["main_custody"])
    ack, ack_ref = read("main_ack", preclose["origin"]["main_ack"])
    records._owned_lean_ack_event(conn, job, {"ack": ack, "reference": ack_ref}, offered, custody)
    _original_leaf_custody(job, inputs, offer, offered, empty, custody)
    need(offered["job"] == job and offered["inputs"] == inputs and offered["nonce"] == context["nonce"]
         and offered["owner"] == offer["owner"] == terminal["owner"]
         and offered["original_job_handle"] == offer["original_job_handle"] == preclose["original_job_handle"]
         and offered["subject_sha256"] == metadata["subject_sha256"] and chain["main_ack"] == ack_ref
         and offered["identity"] == identity and offered["launch_reference"] == child_launch_ref
         and custody["empty_custody"] == empty and custody["job_name"] == context["job_name"]
         and ack["authority"]["owner"] == context["owner"]
         and ack["authority"]["original_lock"] == context["original_lock"], "ORPHAN_REAL_ACK_OWNER_JOB")
    go, _ = read_runner("go_return", chain["go_return"])
    intent, _ = read_runner("go_intent", chain["go_intent"])
    need(go["schema"] == "OWNED_JOB_GO_RETURN_V1" and go["nonce"] == context["nonce"]
         and go["ack_sha256"] == ack_ref["sha256"] and go["offer_sha256"] == protocol.digest(offered)
         and go["resume_previous_suspend_count"] == 1 and go["go_intent_reference"] == chain["go_intent"]
         and intent["schema"] == "OWNED_JOB_GO_INTENT_V1" and intent["ack"] == ack_ref
         and intent["ack_sha256"] == protocol.digest(ack) and intent["offer_sha256"] == protocol.digest(offered)
         and type(intent["identity"]) is dict and set(intent["identity"]) == set(offered["identity"])
         and all(type(intent["identity"][key]) is type(value) and intent["identity"][key] == value
                 for key, value in offered["identity"].items() if key != "observed_at_utc"),
         "ORPHAN_REAL_GO")
    waited, _ = read_runner("native_wait", chain["native_wait"])
    actual = preclose["actual_child_exit_code"]
    need(type(actual) is int and 0 <= actual <= 0xFFFFFFFF
         and waited == {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
             "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "pid": offered["identity"]["pid"],
             "creation_filetime_100ns": offered["identity"]["creation_filetime_100ns"],
             "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT"}
         and metadata["child_returncode"] == terminal["actual_child_exit_code"] == actual
         and metadata["child_pid"] == waited["pid"], "ORPHAN_ORIGINAL_LEAF_WAIT")
    head, _ = read_runner("head_close", chain["head_close"])
    need(head["schema"] == "OWNED_JOB_RUNNER_HEAD_CLOSE_V1" and head["native_wait"] == chain["native_wait"]
         and head["observations"] == terminal["head_handles_closed"]
         and records.owned_heads_closed(head["observations"]), "ORPHAN_DURABLE_ORIGINAL_HEAD_CLOSE")
    wait, _ = read("wait", metadata["original_wait"])
    need(wait == {"schema": records.OWNED_LEAN_WAIT_SCHEMA, "subject_sha256": metadata["subject_sha256"],
        "supervisor_pid": row["pid"], "child_pid": waited["pid"],
        "creation_filetime_100ns": waited["creation_filetime_100ns"], "actual_child_exit_code": actual,
        "returncode_kind": "ACTUAL_CHILD_EXIT", "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT",
        "native_wait": chain["native_wait"]} and terminal["original_wait"] == metadata["original_wait"],
        "ORPHAN_ORIGINAL_WAIT_WRAPPER")
    for state in (preclose["final_job_state"], terminal["final_job_state"]):
        records._owned_lean_decode_state(state, job_handle=preclose["original_job_handle"], duplicated=False, empty=True)
        need(state["limits"] == empty["initial_state"]["limits"], "ORPHAN_UNCHANGED_JOB_LIMITS")
    observed = resources.validate_receipt(root, row, metadata["subject_sha256"], actual, inputs,
                                         owned_ownership=terminal["resource_ownership"])
    need(terminal["resource_ownership"]["job_name"] == context["job_name"]
         and observed["binding"] == chain["resources"], "ORPHAN_REAL_RESOURCE_RECEIPT")
    checked.append(observed["binding"])
    for key in ("stdout", "stderr"):
        raw, ref = evidence_io._ordinary_lean_read(root, records._owned_lean_paths(root, job["build_id"])[key])
        need(ref == metadata[key] == terminal["outputs"][key], "ORPHAN_DURABLE_ORIGINAL_OUTPUT")
        checked.append(ref)
    main_intent, _ = read_cold("main_intent", preclose["fault_intent"])
    need(main_intent["schema"] == "OWNED_JOB_MAIN_CONTROLLED_FAULT_INTENT_V1"
         and main_intent["job"] == job and main_intent["case"] == faults.MAIN_LOSS
         and main_intent["specification"] == preclose["specification"]
         and main_intent["context"] == context_ref and main_intent["main_ack"] == ack_ref
         and main_intent["go"] == go and main_intent["cold_custody"] == preclose["cold_custody"]
         and main_intent["original_runner_wait_pending"] is True, "ORPHAN_ACTUAL_MAIN_FAULT_INTENT")
    need(protocol.instant(offered["identity"]["observed_at_utc"])
         <= protocol.instant(intent["identity"]["observed_at_utc"])
         <= protocol.instant(main_intent["observed_at_utc"]), "ORPHAN_GO_OBSERVATION_ORDER")
    records._owned_lean_decode_state(main_intent["pre_fault_job_state"],
        job_handle=empty["main_job_handle"], duplicated=True, empty=False)
    return metadata, metadata_ref, empty, main_intent


def _read_orphan_interval(root, row, job, read, conn, checked, supervisor_rc):
    """Resource-only cold closure; never relabel an old Main terminal as present."""
    need = evidence_io._ordinary_lean_need
    cold_paths = cold_custody.paths(root, job)
    runner_paths = records.owned_runner_sidecars(records._owned_lean_paths(root, job["build_id"])["rc"])
    def read_cold(name, expected=None):
        return _read_exact_json(root, cold_paths[name], checked, expected)
    def read_runner(name, expected=None):
        return _read_exact_json(root, runner_paths[name], checked, expected)
    preclose, pre_ref = read_cold("orphan_preclose")
    teardown, teardown_ref = read_cold("orphan_teardown")
    complete, complete_ref = read_cold("observer_complete")
    need(preclose["schema"] == "OWNED_JOB_ORPHAN_PRECLOSE_V1"
         and teardown["schema"] == "OWNED_JOB_ORPHAN_TEARDOWN_V1"
         and complete["schema"] == "OWNED_JOB_COLD_OBSERVER_COMPLETE_V1"
         and all(value["job"] == job and value["proof_kind"] == "NONE"
                 and value["mathematical_pass"] is False and value["runtime_qualified"] is False
                 and value["baseline_qualified"] is False for value in (preclose, teardown, complete)),
         "ORPHAN_EXACT_RESOURCE_ONLY_SCHEMAS")
    origin = preclose["origin"]
    need(type(origin) is dict and set(origin) == {"context", "supervisor_launch", "prelaunch_authority",
        "main_job_offer", "main_empty_custody", "main_custody", "main_ack"}, "ORPHAN_ORIGIN_SET")
    context, context_ref, inputs, before, grant, launch, launch_ref = _original_resource_origin(
        root, row, job, read, conn, origin["context"], origin["supervisor_launch"])
    selection = context["engineering_fault"]
    need(selection["value"]["case"] == faults.MAIN_LOSS
         and selection["reference"] == preclose["specification"] == teardown["specification"]
             == complete["specification"] and context["prelaunch_authority"] == origin["prelaunch_authority"]
         and preclose["original_job_and_input_guards_held"] is True
         and preclose["normal_terminal_verified_empty"] is False
         and complete["references"]["preclose"] == pre_ref
         and complete["references"]["teardown"] == teardown_ref,
         "ORPHAN_EXACT_SIGNED_MAIN_LOSS")
    ready, custody, main_wait, runner_wait, death = _orphan_observer_waits(
        job, context, context_ref, launch, launch_ref, preclose, complete, read_cold)
    actual_supervisor = runner_wait["actual_exit_code"]
    need(supervisor_rc is None or supervisor_rc == actual_supervisor, "ORPHAN_ACTUAL_RUNNER_EXIT")
    metadata, metadata_ref, empty, main_intent = _orphan_runner_chain(
        root, row, job, preclose, context, context_ref, inputs, before, launch, read,
        read_runner, read_cold, conn, checked)
    rc_path = records._owned_lean_paths(root, job["build_id"])["rc"]
    raw, rc_ref = evidence_io._ordinary_lean_read(root, rc_path, 128)
    checked.append(rc_ref)
    need(raw == str(actual_supervisor).encode("ascii") and metadata["returncode"] == actual_supervisor
         and teardown["preclose"] == pre_ref and teardown["complete"] is True
         and teardown["original_job_handle_closed"] is True and teardown["main_witness_closed"] is True
         and teardown["private_channel_closed"] is True and teardown["input_guards_closed"] is True
         and teardown["postclose_job_query"] is None
         and teardown["final_files"] == {"metadata": metadata_ref, "rc": rc_ref},
         "ORPHAN_REAL_AFTER_GUARDS_METADATA_RC_TEARDOWN")
    closes = complete["observer_handle_closes"]
    need(type(closes) is list and len(closes) == 3
         and {item["role"] for item in closes} == {"channel", "runner_witness", "main_popen"}
         and all(set(item) == {"role", "entered", "returned"} and item["entered"] is True
                 and item["returned"] is True for item in closes)
         and complete["observer_job_handles"] == 0 and complete["process_termination_calls"] == 0,
         "ORPHAN_OBSERVER_NO_JOB_AND_ACTUAL_HANDLE_CLOSE")
    need(protocol.instant(custody["observed_at_utc"])
         <= protocol.instant(empty["initial_state"]["raw_query"]["observed_before_utc"])
         <= protocol.instant(main_intent["observed_at_utc"])
         <= protocol.instant(death["observed_at_utc"])
         <= protocol.instant(preclose["final_job_state"]["raw_query"]["observed_before_utc"])
         <= protocol.instant(preclose["observed_at_utc"])
         <= protocol.instant(metadata["finished_at_utc"])
         <= protocol.instant(teardown["finished_at_utc"])
         <= protocol.instant(runner_wait["observed_at_utc"])
         <= protocol.instant(complete["finished_at_utc"]), "ORPHAN_ORIGINAL_EVENT_ORDER")
    protocol.reference_vector(complete["pinned_originals"])
    pinned = {ref["path"]: ref for ref in complete["pinned_originals"]}
    need(all(pinned.get(ref["path"]) == ref for ref in [*inputs, *checked]
             if ref != complete_ref), "ORPHAN_OBSERVER_PINNED_ALL_ORIGINALS")
    source_paths = {ref["path"] for ref in inputs}
    for ref in [*checked, *(ref for ref in pinned.values() if ref["path"] not in source_paths)]:
        need(evidence_io._ordinary_lean_read(root, root / ref["path"])[1] == ref,
             "ORPHAN_ORIGINAL_EVIDENCE_CHANGED")
    return {"resource_terminal": True, "child_pid": metadata["child_pid"],
        "child_returncode": preclose["actual_child_exit_code"],
        "actual_supervisor_exit_code": actual_supervisor,
        "basis": "ORIGINAL_COLD_MAIN_AND_RUNNER_WAITS",
        "reason": "RESOURCE_CLOSED_ONLY_NO_MATHEMATICAL_PASS",
        "terminal_reference": pre_ref, "controller_reference": complete_ref,
        "controller_reference_basis": "FOREGROUND_OBSERVER_ORIGINAL_HANDLE_RESULT",
        "original_lock": context["original_lock"], "original_grant_event": grant["event_id"],
        "original_owner": context["owner"], "inputs": inputs, "orphan_teardown": teardown_ref,
        "proof_kind": "NONE", "mathematical_pass": False}
