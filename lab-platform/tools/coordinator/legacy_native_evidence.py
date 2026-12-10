"""Read original V2 process intervals without importing Main or a native producer.

The raw reader verifies native identity, all original waits, immutable source-vector
bindings, controller/grant facts, raw output SHA, atomic rc and resource evidence.
It does not validate a current source domain or issue current cache/math authority.
The B1/B2 observer composes that raw interval with the unchanged current validators.
"""
from __future__ import annotations
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil

import build_evidence_io as evidence_io
import build_resources as resources
import build_intent_policy as intent
import legacy_native_protocol as wire
import owned_native_records as records
import theorem_tree_leaf as leaf
from self0_execution_contract import _self0_command
import scoped_native_runtime as runtime_sources

_ordinary_lean_paths = records._ordinary_lean_paths
_direct_leaf_target = intent._direct_leaf_target


def check_source_origin(root):
    expected = Path(root).resolve() / "tools/coordinator"
    evidence_io._ordinary_lean_need(Path(__file__).resolve() == expected / "legacy_native_evidence.py"
        and Path(wire.__file__).resolve() == expected / "legacy_native_protocol.py",
        "VERSIONED_LEGACY_EVIDENCE_READER_REQUIRED")


def observe_phase(value: dict, stage: str) -> None:
    evidence_io._ordinary_lean_need(type(value) is dict, "OBSERVER_RESULT")
    if stage == "journal":
        evidence_io._ordinary_lean_need(value.get("capture_complete") is True and value.get("errors") == []
                            and evidence_io._ordinary_lean_ref(value.get("journal")), "OBSERVER_JOURNAL")
    else:
        status = "OBSERVED_LIMITED_PHASE_I" if stage == "launch" else "ACTUAL_WAIT_RETURN"
        evidence_io._ordinary_lean_need(value.get("persisted") is True and value.get("status") == status,
                            "OBSERVER_" + stage.upper())



def _read_child_interval(root, row, supervisor_rc, paths, read, checked_refs):
    api = evidence_io
    need = api._ordinary_lean_need
    job = wire.job_context(row)
    is_direct = _direct_leaf_target(job["build_kind"], job["validated_target"])
    is_module = job["build_kind"] == "LAKE_MODULE" or is_direct
    need(type(supervisor_rc) is int and type(row["pid"]) is int and row["pid"] > 0,
         "ACTUAL_SUPERVISOR_INTEGER")
    metadata, metadata_ref = read("metadata")
    wire.original_grant(root, job["build_id"])
    need(set(metadata) == {"schema", "state", "subject", "subject_sha256", "child_pid",
        "child_creation_identity", "child_returncode", "returncode_kind", "returncode",
        "original_wait", "launch", "stdout", "stderr", "inputs_after",
        "child_start_observed_before_utc", "child_start_observed_after_utc",
        "child_exit_observed_after_utc", "finished_at_utc", "wait_timeout_count", "errors",
        "build_observation", "native_identity_scope", "resource_quiescence_qualified",
        "runtime_qualified", "baseline_qualified"} | ({"module_artifacts"} if is_module else set())
        and metadata["schema"] == wire.ORDINARY_LEAN_METADATA_SCHEMA, "STRICT_V2_REQUIRED")
    subject = metadata["subject"]
    need(type(subject) is dict and type(subject.get("inputs_before")) is list, "INPUT_VECTOR")
    recorded_command = subject.get("actual_command")
    need(type(recorded_command) is list and (is_direct or len(recorded_command) == len(job["command"]))
         and all(type(v) is str for v in recorded_command)
         and Path(recorded_command[0]).is_absolute(), "RECORDED_LAKE_COMMAND")
    actual_command = recorded_command
    named_r126 = any(isinstance(ref, dict) and ref.get("path") ==
        "tools/coordinator/paid_batch_binding_r126.py" for ref in subject["inputs_before"])
    modern_self0 = any(isinstance(ref, dict) and ref.get("path") ==
        "tools/coordinator/p02_four_parent_runner_r12121.py" for ref in subject["inputs_before"])
    need(not (named_r126 or modern_self0) or is_direct, "DIRECT_ONLY_RECORDED_PROFILE")
    need(not is_direct or (modern_self0 == _self0_command(job["command"])
         and not (modern_self0 and named_r126)), "EXACT_SELF0_BROKER_INPUTS")
    inputs = subject["inputs_before"]
    source_relative = wire.source_relative(job["build_kind"], job["validated_target"])
    vectors = [[*wire.recorded_inputs(job["build_kind"],job["validated_target"]), source_relative],
               [*wire.recorded_active_inputs(job["build_kind"],job["validated_target"]), source_relative]]
    if is_direct:
        vectors = [[*wire.recorded_active_inputs(job["build_kind"],job["validated_target"],
                                                     named_r126=named_r126,modern_self0=modern_self0),source_relative]]
        for generation in ("SCOPED_NATIVE_RUNTIME_V2", "SCOPED_NATIVE_RUNTIME_V3"):
            vectors.append([*wire.recorded_current_inputs(job["build_kind"], job["validated_target"],
                             named_r126=named_r126, modern_self0=modern_self0, generation=generation), source_relative])
        generation = runtime_sources.recorded_generation(inputs)
        if generation in (runtime_sources.V4_GENERATION, runtime_sources.V5_GENERATION, runtime_sources.GENERATION):
            vectors.append([*wire.recorded_current_inputs(
                job["build_kind"], job["validated_target"], named_r126=named_r126,
                modern_self0=modern_self0, generation=generation), source_relative])
    if not is_module:
        vectors.append([*resources.LEGACY_RUNNER_INPUTS, source_relative])
    paths_before = [item["path"] for item in inputs if api._ordinary_lean_ref(item)]
    need(len(paths_before) == len(inputs) and paths_before in vectors, "EXACT_INPUT_PATHS")
    resource_guarded = is_module or paths_before != [*resources.LEGACY_RUNNER_INPUTS, source_relative]
    controller_inputs = inputs[:-1]
    expected_subject = {"schema": wire.ORDINARY_LEAN_SUBJECT_SCHEMA, "mode": wire.ORDINARY_LEAN_MODE,
        "job": job, "canonical_command": job["command"], "actual_command": actual_command,
        "cwd": str(root), "supervisor_pid": row["pid"], "lean_num_threads": "1",
        "exit_path": paths["rc"].relative_to(root).as_posix(),
        "paths": {key: paths[key].relative_to(root).as_posix()
                  for key in ("stdout", "stderr", "metadata", "launch", "wait")},
        "inputs_before": inputs}
    if is_module:
        need(api._ordinary_lean_ref(subject.get("module_before")), "MODULE_BEFORE_REFERENCE")
        expected_subject["module_before"] = subject["module_before"]
    need(subject == expected_subject and metadata["subject_sha256"] == api._ordinary_lean_digest(subject)
         and inputs[-1]["sha256"] == job["source_fingerprint"]
         and type(metadata["inputs_after"]) is list
         and all(api._ordinary_lean_ref(item) for item in metadata["inputs_after"])
         and metadata["inputs_after"] == inputs, "RECORDED_SUBJECT_INPUT_BINDING")
    pid, actual = metadata["child_pid"], metadata["child_returncode"]
    need(type(pid) is int and pid > 0 and pid != row["pid"]
         and type(actual) is int and metadata["state"] == "FINISHED"
         and metadata["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and type(metadata["returncode"]) is int and metadata["returncode"] == supervisor_rc
         and type(metadata["wait_timeout_count"]) is int and metadata["wait_timeout_count"] >= 0
         and type(metadata["errors"]) is list, "CHILD_OUTCOME")
    need(metadata["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY"
         and metadata["resource_quiescence_qualified"] is False
         and metadata["runtime_qualified"] is False and metadata["baseline_qualified"] is False,
         "QUALIFICATION_LIMIT")
    records._ordinary_lean_native(metadata["child_creation_identity"], pid, actual_command[0],
        metadata["child_start_observed_before_utc"], metadata["child_start_observed_after_utc"],
        metadata["child_exit_observed_after_utc"], metadata["finished_at_utc"])
    wait, wait_ref = read("wait")
    need(wait == {"schema": wire.ORDINARY_LEAN_WAIT_SCHEMA,
        "subject_sha256": metadata["subject_sha256"], "supervisor_pid": row["pid"],
        "child_pid": pid,
        "creation_filetime_100ns": metadata["child_creation_identity"]["creation_filetime_100ns"],
        "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
        "basis": "ORIGINAL_POPEN_WAIT"}
        and type(wait["actual_child_exit_code"]) is int and type(wait["child_pid"]) is int
        and type(wait["supervisor_pid"]) is int and type(wait["creation_filetime_100ns"]) is int
        and api._ordinary_lean_ref(metadata["original_wait"], wait_ref), "ORIGINAL_WAIT_BINDING")
    launch, launch_ref = read("launch")
    need(launch == {"schema": wire.ORDINARY_LEAN_LAUNCH_SCHEMA,
        "subject_sha256": metadata["subject_sha256"], "supervisor_pid": row["pid"],
        "child_pid": pid, "child_creation_identity": metadata["child_creation_identity"],
        "popen_before_utc": metadata["child_start_observed_before_utc"],
        "popen_after_utc": metadata["child_start_observed_after_utc"]}
        and api._ordinary_lean_ref(metadata["launch"], launch_ref)
        and type(launch["child_pid"]) is int and type(launch["supervisor_pid"]) is int,
        "CHILD_LAUNCH_BINDING")
    for name in ("stdout", "stderr"):
        actual_raw = api._ordinary_lean_read(root, paths[name])[1]
        need(api._ordinary_lean_ref(metadata[name], actual_raw), "RAW_OUTPUT_BINDING")
        checked_refs.append(actual_raw)
    return {'job': job, 'metadata': metadata, 'metadata_ref': metadata_ref, 'subject': subject, 'inputs': inputs, 'actual_command': actual_command, 'is_direct': is_direct, 'is_module': is_module, 'named_r126': named_r126, 'modern_self0': modern_self0, 'pid': pid, 'actual': actual, 'wait_ref': wait_ref, 'controller_inputs': controller_inputs, 'resource_guarded': resource_guarded}


def _read_controller_interval(root, row, supervisor_rc, paths, read, child):
    api = evidence_io
    need = api._ordinary_lean_need
    job = child['job']
    metadata = child['metadata']
    inputs = child['inputs']
    actual_command = child['actual_command']
    is_direct = child['is_direct']
    named_r126 = child['named_r126']
    pid = child['pid']
    controller_inputs = child['controller_inputs']
    context, context_ref = read("context")
    need(set(context) == {"schema", "job", "cwd", "supervisor_command", "controller_pid",
        "wait_sync", "observation_grant_sha256", "inputs_before", "native_identity_scope"}
        and context["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2"
        and context["job"] == job and context["cwd"] == str(root)
        and type(context["inputs_before"]) is list
        and all(api._ordinary_lean_ref(item) for item in context["inputs_before"])
        and context["inputs_before"] == controller_inputs
        and type(context["wait_sync"]) is bool
        and type(context["controller_pid"]) is int and context["controller_pid"] > 0
        and context["controller_pid"] != row["pid"]
        and context["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY", "CONTROLLER_CONTEXT")
    recorded_argv = context.get("supervisor_command")
    need(type(recorded_argv) is list and len(recorded_argv) in (7, 8)
         and all(type(v) is str for v in recorded_argv)
         and Path(recorded_argv[0]).is_absolute(), "RECORDED_SUPERVISOR_ARGV")
    expected_argv = [str(Path(recorded_argv[0]).resolve()), str(root / "tools/coordinator/build_runner.py"),
        str(paths["rc"]), json.dumps(job["command"], ensure_ascii=True), "MAIN_CANONICAL_BUILDER",
        wire.ORDINARY_LEAN_MODE, json.dumps(job, ensure_ascii=True, sort_keys=True)]
    observation_digest = context["observation_grant_sha256"]
    if observation_digest is not None:
        need(type(observation_digest) is str and re.fullmatch(r"[0-9a-f]{64}", observation_digest),
             "OBSERVER_GRANT_DIGEST")
        expected_argv.append(observation_digest)
    need(context["supervisor_command"] == expected_argv, "SUPERVISOR_EXACT_ARGV")
    supervisor_launch, supervisor_launch_ref = read("supervisor_launch")
    need(set(supervisor_launch) == {"schema", "context_sha256", "supervisor_pid",
        "native_identity", "popen_before_utc", "popen_after_utc"}
        and supervisor_launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2"
        and supervisor_launch["context_sha256"] == context_ref["sha256"]
        and type(supervisor_launch["supervisor_pid"]) is int
        and supervisor_launch["supervisor_pid"] == row["pid"], "SUPERVISOR_LAUNCH")
    records._ordinary_lean_native(supervisor_launch["native_identity"], row["pid"], expected_argv[0],
        supervisor_launch["popen_before_utc"], supervisor_launch["popen_after_utc"])
    controller, controller_ref = read("controller")
    group_fields = set()
    need(not named_r126 or "paid_input_batch" in controller, "R126_PAID_CONTROLLER_REQUIRED")
    if "paid_input_batch" in controller:
        need(not _self0_command(job["command"]), "SELF0_STANDALONE_CONTROLLER")
        group_fields = {"paid_input_batch"}
        descriptor = wire.original_grant(root, row["build_id"], unique=True).get("paid_input_batch")
        if is_direct:
            need(bool(descriptor and descriptor.get("schema")=="LIVE_PAID_INPUT_GROUP_R126")==named_r126,
                 "R126_ORIGINAL_VERSIONED_GRANT")
        if named_r126:
            need(descriptor.get("broker_sources") == wire.recorded_r126_sources(inputs),
                 "R126_RECORDED_BROKER_INPUTS")
        observed = controller["paid_input_batch"]
        need(type(observed) is dict and set(observed)=={"owner","phases"} and type(observed["owner"]) is dict
             and descriptor and descriptor["build_id"]==row["build_id"] and
             observed["owner"]=={k:v for k,v in descriptor.items() if k not in ("build_id","owner")}
             and context["wait_sync"] is True and type(observed["phases"]) is list
             and len(observed["phases"])<=2,"BOUNDED_PAID_CONTROLLER_ORIGIN")
    need(set(controller) == group_fields | {"schema", "job", "state", "context", "launch", "handoff",
        "original_wait", "supervisor_pid", "supervisor_creation_identity", "popen_after_utc",
        "finished_at_utc", "actual_supervisor_exit_code", "popen_entered", "pid_committed",
        "errors", "wait_timeout_count", "build_observation", "inputs_after",
        "native_identity_scope", "resource_quiescence_qualified", "runtime_qualified",
        "baseline_qualified"}
        and controller["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V2"
        and controller["job"] == job and api._ordinary_lean_ref(controller["context"], context_ref)
        and api._ordinary_lean_ref(controller["launch"], supervisor_launch_ref)
        and type(controller["supervisor_pid"]) is int and controller["supervisor_pid"] == row["pid"]
        and controller["supervisor_creation_identity"] == supervisor_launch["native_identity"]
        and controller["popen_after_utc"] == supervisor_launch["popen_after_utc"]
        and controller["popen_entered"] is True and controller["pid_committed"] is True
        and type(controller["inputs_after"]) is list
        and all(api._ordinary_lean_ref(item) for item in controller["inputs_after"])
        and controller["inputs_after"] == controller_inputs
        and controller["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY"
        and controller["resource_quiescence_qualified"] is False
        and controller["runtime_qualified"] is False and controller["baseline_qualified"] is False
        and type(controller["wait_timeout_count"]) is int and controller["wait_timeout_count"] >= 0
        and type(controller["errors"]) is list, "CONTROLLER_RESULT")
    if controller["state"] == "HANDED_OFF":
        handoff, handoff_ref = read("handoff")
        need(context["wait_sync"] is False and api._ordinary_lean_ref(controller["handoff"], handoff_ref)
            and controller["original_wait"] is None and controller["actual_supervisor_exit_code"] is None
            and not os.path.lexists(paths["controller_wait"])
            and set(handoff) == {"schema", "context_sha256", "supervisor_launch", "supervisor_pid",
                "pid_commit", "supervisor_exit_observed", "ownership", "at_utc"}
            and handoff["schema"] == "ORDINARY_LEAN_ASYNC_HANDOFF_V2"
            and handoff["context_sha256"] == context_ref["sha256"]
            and api._ordinary_lean_ref(handoff["supervisor_launch"], supervisor_launch_ref)
            and type(handoff["supervisor_pid"]) is int and handoff["supervisor_pid"] == row["pid"]
            and handoff["pid_commit"] == "COMMITTED"
            and handoff["supervisor_exit_observed"] is False
            and handoff["ownership"] == ("RUNNER_OWNS_NATIVE_LEAN_HEAD" if _direct_leaf_target(job["build_kind"], job["validated_target"]) else "RUNNER_OWNS_LAKE_HEAD")
            and type(handoff["at_utc"]) is str, "ASYNC_HANDOFF_NOT_A_WAIT")
    else:
        controller_wait, controller_wait_ref = read("controller_wait")
        need(controller["state"] == "WAITED" and controller["handoff"] is None
            and not os.path.lexists(paths["handoff"])
            and api._ordinary_lean_ref(controller["original_wait"], controller_wait_ref)
            and type(controller["actual_supervisor_exit_code"]) is int
            and controller["actual_supervisor_exit_code"] == supervisor_rc
            and controller_wait == {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V2",
                "context_sha256": context_ref["sha256"], "supervisor_pid": row["pid"],
                "creation_filetime_100ns": supervisor_launch["native_identity"]["creation_filetime_100ns"],
                "actual_supervisor_exit_code": supervisor_rc, "basis": "ORIGINAL_POPEN_WAIT",
                "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"}
            and type(controller_wait["actual_supervisor_exit_code"]) is int
            and type(controller_wait["supervisor_pid"]) is int
            and type(controller_wait["creation_filetime_100ns"]) is int, "CONTROLLER_ORIGINAL_WAIT")
    def instant(value):
        need(type(value) is str and bool(value), "TERMINAL_TIME")
        parsed = datetime.fromisoformat(value)
        need(parsed.tzinfo is not None, "TERMINAL_TIMEZONE")
        return parsed.astimezone(timezone.utc)
    supervisor_observed = instant(supervisor_launch["native_identity"]["observed_at_utc"])
    controller_finished = instant(controller["finished_at_utc"])
    need(supervisor_observed <= controller_finished and pid != context["controller_pid"],
         "CONTROLLER_TIME_OR_CHILD_ID")
    child_before = instant(metadata["child_start_observed_before_utc"])
    epoch_delta = child_before - datetime(1601, 1, 1, tzinfo=timezone.utc)
    child_before_ticks = ((epoch_delta.days * 86400 + epoch_delta.seconds) * 1000000
                          + epoch_delta.microseconds) * 10
    need(supervisor_launch["native_identity"]["creation_filetime_100ns"] <= child_before_ticks,
         "PARENT_CREATION_AFTER_CHILD")
    if controller["state"] == "HANDED_OFF":
        need(supervisor_observed <= instant(handoff["at_utc"]) <= controller_finished, "HANDOFF_TIME")
    else:
        need(instant(metadata["finished_at_utc"]) <= controller_finished, "SUPERVISOR_WAIT_ORDER")
    return {'controller': controller, 'controller_ref': controller_ref, 'context': context, 'observation_digest': observation_digest}


def read_original_interval(root: Path, row, supervisor_rc: int) -> dict:
    """Read all three original evidence phases, granting no current/math authority."""
    root = root.resolve()
    api = evidence_io
    check_source_origin(root)
    need = api._ordinary_lean_need
    paths = _ordinary_lean_paths(root, str(row["build_id"]))
    checked_refs = []
    def read(name):
        raw, binding = api._ordinary_lean_read(root, paths[name], 262144)
        value = api._ordinary_lean_json(raw.decode("utf-8"))
        need(type(value) is dict, "OBJECT_REQUIRED")
        checked_refs.append(binding)
        return value, binding
    child = _read_child_interval(root, row, supervisor_rc, paths, read, checked_refs)
    control = _read_controller_interval(root, row, supervisor_rc, paths, read, child)
    job = child['job']
    metadata = child['metadata']
    metadata_ref = child['metadata_ref']
    subject = child['subject']
    inputs = child['inputs']
    actual_command = child['actual_command']
    is_direct = child['is_direct']
    is_module = child['is_module']
    named_r126 = child['named_r126']
    modern_self0 = child['modern_self0']
    pid = child['pid']
    actual = child['actual']
    wait_ref = child['wait_ref']
    controller_inputs = child['controller_inputs']
    resource_guarded = child['resource_guarded']
    controller = control['controller']
    controller_ref = control['controller_ref']
    context = control['context']
    observation_digest = control['observation_digest']
    if observation_digest is None:
        need(metadata["build_observation"] is None and controller["build_observation"] is None,
             "UNREQUESTED_OBSERVER")
    else:
        for value, suffix, required in (
            (metadata["build_observation"], ".lake-child.jsonl", {"launch", "outcome", "journal"}),
            (controller["build_observation"], ".supervisor.jsonl",
             {"launch", "journal"} if controller["state"] == "HANDED_OFF"
             else {"launch", "outcome", "journal", "terminal_raw"})):
            need(type(value) is dict and set(value) == required, "OBSERVER_FIELDS")
            for phase in required - {"terminal_raw"}:
                observe_phase(value[phase], phase)
            journal_path = root / ".coord/build_observations" / (job["build_id"] + suffix)
            journal_ref = api._ordinary_lean_read(root, journal_path)[1]
            need(api._ordinary_lean_ref(value["journal"]["journal"], journal_ref), "OBSERVER_JOURNAL_BYTES")
            checked_refs.append(journal_ref)
    canonical_runner_rc = None
    if os.path.lexists(paths["rc"]):
        marker, marker_ref = api._ordinary_lean_read(root, paths["rc"], 128)
        pending, pending_ref = api._ordinary_lean_read(root, paths["pending_rc"], 128)
        need(marker == pending == str(supervisor_rc).encode("ascii"), "ATOMIC_RC_BYTES")
        published, retained = paths["rc"].stat(), paths["pending_rc"].stat()
        need((published.st_dev, published.st_ino) == (retained.st_dev, retained.st_ino),
             "ATOMIC_RC_PUBLICATION_IDENTITY")
        checked_refs.extend((marker_ref, pending_ref))
        canonical_runner_rc = supervisor_rc
    else:
        need(controller["state"] == "WAITED", "ASYNC_REQUIRES_ATOMIC_RC")
    # Preserve valid actual nonzero independently; no evidence error becomes PASS.
    resource_observation = None
    if resource_guarded:
        resource_observation = resources.validate_receipt(
            root, row, metadata["subject_sha256"], actual, inputs)
        checked_refs.append(resource_observation["binding"])
    resource_reason = resource_observation["reason"] if resource_observation else None
    expected_rc = actual if actual != 0 else (2 if metadata["errors"] or resource_reason else 0)
    need(supervisor_rc == expected_rc, "SUPERVISOR_VS_CHILD_RESULT")
    for binding in checked_refs:
        need(api._ordinary_lean_read(root, root / binding["path"])[1] == binding,
             "TERMINAL_EVIDENCE_CHANGED_BEFORE_RETURN")
    return {"root": root, "job": job, "metadata": metadata, "metadata_ref": metadata_ref,
            "subject": subject, "inputs": inputs, "actual_command": actual_command,
            "is_direct": is_direct, "is_module": is_module, "named_r126": named_r126,
            "modern_self0": modern_self0, "pid": pid, "actual": actual,
            "wait_ref": wait_ref, "controller": controller, "controller_ref": controller_ref,
            "resource_observation": resource_observation, "resource_reason": resource_reason,
            "canonical_runner_rc": canonical_runner_rc, "checked_refs": checked_refs,
            "original_interval_verified": True, "inputs_current": False,
            "mathematical_acceptance": False}


def original_observation(evidence, *, module_observation=None):
    """Return independently rejoined original facts, never current input authority."""
    root = evidence["root"]
    metadata = evidence['metadata']
    metadata_ref = evidence['metadata_ref']
    inputs = evidence['inputs']
    is_module = evidence['is_module']
    pid = evidence['pid']
    actual = evidence['actual']
    wait_ref = evidence['wait_ref']
    controller = evidence['controller']
    controller_ref = evidence['controller_ref']
    resource_observation = evidence['resource_observation']
    canonical_runner_rc = evidence['canonical_runner_rc']
    for binding in evidence["checked_refs"]:
        evidence_io._ordinary_lean_need(evidence_io._ordinary_lean_read(root, root / binding["path"])[1] == binding,
                                      "TERMINAL_EVIDENCE_CHANGED_BEFORE_RETURN")
    # A recorded terminal contradiction is UNKNOWN. A current source/code
    # disappearance or drift is a qualification debt, not a fabricated wait.
    known = {"terminal": not metadata["errors"] and not controller["errors"], "child_pid": pid,
        "child_returncode": actual,
        "reason": "" if not metadata["errors"] and not controller["errors"] else "ORDINARY_LEAN_V2_EVIDENCE_ERROR",
        "metadata_path": metadata_ref["path"], "original_wait": wait_ref,
        "controller": controller_ref, "native_identity_scope": "ORIGINAL_POPEN_HEAD_ONLY",
        "resource_quiescence_qualified": bool(resource_observation),
        "resource_observation": resource_observation, "inputs_current": False,
        "current_input_observations": [],
        "controller_wait_observed": controller["state"] == "WAITED",
        "canonical_runner_returncode": canonical_runner_rc,
        "supervisor_returncode_basis": ("ORIGINAL_CONTROLLER_POPEN_WAIT" if controller["state"] == "WAITED"
            else "RUNNER_ATOMIC_RC_PUBLICATION_AFTER_DURABLE_CHILD_WAIT")}
    if is_module:
        known["module_artifact_observation"] = module_observation
    return known


def _current_observation(evidence, *, resolver_current, module_observation):
    known = original_observation(evidence, module_observation=module_observation)
    root, inputs = evidence["root"], evidence["inputs"]
    current_input_observations = []
    inputs_current = bool(resolver_current)
    for recorded in inputs:
        try:
            current = evidence_io._ordinary_lean_read(root, root / recorded["path"])[1]
            current_input_observations.append(
                {"path": recorded["path"], "binding": current, "error": None})
            inputs_current = inputs_current and current == recorded
        except Exception as exc:
            current_input_observations.append(
                {"path": recorded["path"], "binding": None, "error": type(exc).__name__})
            inputs_current = False
    if module_observation is not None and module_observation["binding"] is not None:
        inputs_current = inputs_current and module_observation["current"]
    known["inputs_current"] = inputs_current
    known["current_input_observations"] = current_input_observations
    return known


def observe_standard_terminal(root: Path, row, supervisor_rc: int) -> dict:
    """Current B1/B2 observation; no direct-native recipe or scheduling callback.

    Full ordinary module validation reads the actual original before/output records
    and current source/toolchain/artifacts. It never adopts a historical paid-cache
    object from a production module. New owned V3 evidence has its separate reader.
    """
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "ORDINARY_LEAN_V2_TERMINAL_UNKNOWN"}
    try:
        need = evidence_io._ordinary_lean_need
        root = Path(root).resolve()
        need((str(row["class"]), str(row["build_kind"])) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")},
             "STANDARD_B1_B2_ONLY")
        evidence = read_original_interval(root, row, supervisor_rc)
        job, metadata, subject = (evidence[k] for k in ("job", "metadata", "subject"))
        recorded = subject["actual_command"]
        actual_command = [str(Path(recorded[0]).resolve()), *job["command"][1:]]
        need(recorded == actual_command, "RECORDED_LAKE_COMMAND")
        module_observation = None
        if evidence["is_module"]:
            try:
                resolver_current = actual_command == leaf.actual_command(root, job["command"])
            except (OSError, ValueError, KeyError, TypeError):
                resolver_current = False
            module_observation = leaf.validate_recorded(root, job, subject["module_before"],
                metadata["module_artifacts"], metadata["subject_sha256"], evidence["wait_ref"], evidence["actual"],
                require_output=evidence["actual"] == 0 and not metadata["errors"] and not evidence["resource_reason"])
        else:
            resolved = shutil.which("lake", path=os.environ.get("PATH"))
            resolver_current = (type(resolved) is str and bool(resolved)
                                and os.path.normcase(str(Path(resolved).resolve()))
                                == os.path.normcase(actual_command[0]))
        return _current_observation(evidence, resolver_current=resolver_current, module_observation=module_observation)
    except Exception:
        return unknown
