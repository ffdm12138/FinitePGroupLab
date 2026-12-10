"""One pinned historical owned-module origin; no execution or current-cache grant.

This reader concerns the original 27-reference owner contract. The recorded
input_profile=None reader remains at 32 references; the new-execution default
V10 profile remains at 65. Public execution/current readers are unchanged.
Only scoped_leaf_producer_r12.module_production_origin selects this protocol.
"""
from __future__ import annotations

from pathlib import Path
from datetime import timedelta
import re
import sys
import scoped_native_runtime as runtime_sources

import build_evidence_io as evidence_io
import build_input_manifest as inputs
import owned_native_records as records
import owned_job_production_protocol as protocol
import strict_evidence_io as io
import theorem_tree_leaf as leaf
from basis_inventory import _current_leaf_need as need
from native_task_evidence import _worker_scope

VERSION = "ORIGINAL_OWNED_MODULE_SOURCE_CONTRACT_20261125_V1"
CONTROL_REFS_SHA256 = "01606443afa6dbd0be13bf83b0d47e4efc875751a8115630eaa5aa9145718c9e"
RUNNER_SHA256 = "7e9f124838d9b15e2fc54eb62be3882f3a1dd4a0fcd8001b53584ba5e10d93bc"
# Membership/order was independently derived from the three pinned source owners:
# resources.RUNNER_INPUTS; leaf.MODULE_INPUTS; runner._active_ordinary_lean_inputs
# and runner._owned_lean_inputs. No caller or observed vector chooses this list.
CONTROL_PATHS = (
    "tools/coordinator/build_runner.py",
    "tools/coordinator/builds.py",
    "tools/coordinator/build_resources.py",
    "config/coordinator.toml",
    "tools/coordinator/theorem_tree_leaf.py",
    "tools/coordinator/fresh_full_tree.py",
    "tools/coordinator/fresh_artifact.py",
    "lean-toolchain",
    "lake-manifest.json",
    "lakefile.toml",
    "tools/coordinator/full_build_guard_r12.py",
    "tools/coordinator/basis_inventory.py",
    "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/owned_job_production_protocol.py",
    "tools/coordinator/owned_job_production_backend.py",
    "tools/coordinator/owned_job_controller.py",
    "tools/coordinator/arch2_job_members.py",
    "tools/coordinator/lean_resource_lock.py",
    "tools/coordinator/frontier_authority.py",
    "tools/coordinator/frontier_continuation.py",
    "tools/coordinator/worker_protocol.py",
    "tools/coordinator/scoped_paid_windows_change_bindings_r12.py",
    "tools/coordinator/policy.py",
    "tools/coordinator/store.py",
    "tools/coordinator/core.py",
    "tools/coordinator/stage_policy.py",
)
# The exact saved writer also establishes why this historical Main PASS has an
# empty actor: its checked finalize_executed_build calls emit_event without agent.
# These files are read as inert original bytes. They are never imported/executed.
SOURCE_CONTRACT_PROOFS = (
    ("tools/coordinator/build_runner.py", {
        "path": "work/session/R13-20261125/owned-job-production/wiring01/frozen_runtime01/build_runner.py",
        "bytes": 128430, "sha256": RUNNER_SHA256}),
    ("tools/coordinator/build_resources.py", {
        "path": "work/session/R13-20261125/owned-job-production/wiring01/frozen_runtime01/build_resources.py",
        "bytes": 38378, "sha256": "f3cdd72b15a52fda865513d6dddbc3e112b68361c85fcae0b38b2da0addf6c64"}),
    ("tools/coordinator/theorem_tree_leaf.py", {
        "path": "work/session/R13-20261125/owned-job-b2-origin/theorem_tree_leaf_candidate01.py",
        "bytes": 17942, "sha256": "ae05928aaa7b6cd682880d4ef898e60ef004fa7d2ea8ed55b82d7610530d9deb"}),
    ("tools/coordinator/builds.py", {
        "path": "work/session/R13-20261125/owned-job-engineering-slice-policy/candidate01/builds.py",
        "bytes": 351530, "sha256": "9930416048ebade82fdea66ecbca9e3fa603751cb839caa0ce92d0251046a03a"}),
    ("tools/coordinator/owned_job_controller.py", {
        "path": "work/session/R13-20261125/owned-job-lifecycle/candidate/owned_job_controller.py",
        "bytes": 34082, "sha256": "c1911898eba9aa724eb5a44de8ae788b8b3bbeaff2784ae06334baa73a158659"}),
    ("tools/coordinator/owned_job_production_protocol.py", {
        "path": "work/session/R13-20261125/owned-job-engineering-slice-policy/candidate01/owned_job_production_protocol.py",
        "bytes": 41543, "sha256": "8c6bf93a55128765a5eaf631c40a71ce1fb50e0262816ec1ad025a75f98436d2"}),
)
PARTS = ("olean", "olean.server", "olean.private")


def _require_implementation():
    path = Path(__file__).resolve()
    raw, _reference = leaf.file_bytes(path.parent, path, retain=True, limit=131072)
    runtime_sources.require_reader_implementation(sys.modules[__name__], path, raw,
        runtime_sources.CURRENT_PINS["historical_owned_module_origin_r131.py"])


def input_paths(root, job, recorded, *, version, certification=None, header_data=None, input_profile=None):
    """Validate a fixed archived owner version, returning only its fixed paths."""
    _require_implementation()
    need(version == VERSION and certification is None and header_data is None and input_profile is None,
         "HISTORICAL_OWNED_EXACT_VERSION")
    need((job["class"], job["build_kind"]) == ("B2", "LAKE_MODULE")
         and job["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED",
         "HISTORICAL_OWNED_MODULE_ONLY")
    module = job["validated_target"]
    need(type(module) is str and re.fullmatch(r"FinitePGroups(?:\.[A-Za-z_][A-Za-z0-9_]*)+", module),
         "HISTORICAL_OWNED_LOCAL_MODULE")
    protocol.reference_vector(recorded)
    expected = (*CONTROL_PATHS, module.replace(".", "/") + ".lean")
    need(tuple(item["path"] for item in recorded) == expected
         and io.digest(recorded[:-1]) == CONTROL_REFS_SHA256
         and recorded[-1]["sha256"] == job["source_fingerprint"],
         "HISTORICAL_OWNED_FIXED_SOURCE_VECTOR")
    by_path = {item["path"]: item for item in recorded}
    for logical, proof in SOURCE_CONTRACT_PROOFS:
        need(all(by_path[logical][key] == proof[key] for key in ("bytes", "sha256")),
             "HISTORICAL_OWNED_SOURCE_VERSION:" + logical)
        io.read_ref(Path(root), proof)
    return expected


def select_version(root, conn, row):
    """Choose only from a genuine original grant and the pinned owner source."""
    if (row["class"], row["build_kind"]) != ("B2", "LAKE_MODULE"):
        return None
    grants = list(conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'",
                              (row["build_id"],)))
    owned = [g for g in grants if io.exact_json(g["payload"]).get("ordinary_execution_protocol") == protocol.SCHEMA]
    if not owned:
        return None
    need(len(grants) == len(owned) == 1 and owned[0]["agent"] == "main"
         and owned[0]["task_id"] == row["task_id"] and owned[0]["run_id"] == row["run_id"],
         "HISTORICAL_OWNED_UNIQUE_ORIGINAL_GRANT")
    path = records._owned_lean_paths(Path(root), row["build_id"])["context"]
    raw, _binding = evidence_io._ordinary_lean_read(Path(root), path, 524288)
    context = evidence_io._ordinary_lean_json(raw.decode("utf-8"))
    vector = context.get("inputs_before") if type(context) is dict else None
    # Unknown owners are not an invitation to normalize their records. The old
    # public reader still refuses the owned protocol if no explicit version matches.
    if not (type(vector) is list and vector and type(vector[0]) is dict
            and vector[0].get("path") == CONTROL_PATHS[0]
            and vector[0].get("sha256") == RUNNER_SHA256):
        return None
    job = records.job_context(row)
    need(context.get("schema") == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3"
         and context.get("job") == job and not any(key in context for key in
            ("input_profile", "certification_inputs", "command_profile", "engineering_fault")),
         "HISTORICAL_OWNED_ORIGINAL_UNPROFILED_CONTEXT")
    input_paths(root, job, vector, version=VERSION)
    return VERSION


def _main_pass(conn, row):
    meaningful = []
    for item in conn.execute("SELECT * FROM events WHERE build_id=? AND event_type IN "
            "('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (row["build_id"],)):
        payload = io.exact_json(item["payload"])
        if item["event_type"] != "PROGRESS" or payload.get("kind") == "BUILD_RESULT_UNQUALIFIED":
            meaningful.append((dict(item), payload))
    need(len(meaningful) == 1, "HISTORICAL_OWNED_ORIGINAL_MAIN_EVENT")
    event, payload = meaningful[0]
    passed = list(conn.execute("SELECT event_id FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                               (row["build_id"],)))
    need(len(passed) == 1 and passed[0]["event_id"] == event["event_id"]
         and event["event_type"] == "BUILD_PASS" and event["agent"] == ""
         and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
         and event["ts"] == row["finished_at"], "HISTORICAL_OWNED_ORIGINAL_MAIN_EVENT")
    need(payload.get("kind") == "BUILD_RESULT" and payload.get("class") == "B2"
         and payload.get("failure_class") is None and payload.get("stale_input") is False
         and payload.get("fingerprint_error") == ""
         and payload.get("actual_process_kind") == "LAKE_CHILD"
         and payload.get("child_termination_reason") == ""
         and all(payload.get(k) is True for k in (
             "strict_inputs_current", "resource_quiescence_qualified", "execution_observed",
             "supervisor_exit_observed", "process_started", "resource_lock_receipt_present",
             "resource_lock_released", "drain"))
         and all(type(payload.get(k)) is int and payload[k] == 0 for k in (
             "exit_code", "actual_process_exit_code", "supervisor_exit_code", "canonical_runner_returncode"))
         and all(payload.get(k) == row["content_key"] for k in (
             "content_key", "admission_content_key", "recomputed_content_key"))
         and all(payload.get(k) == row["content_fingerprint"] for k in (
             "content_fingerprint", "recomputed_content_fingerprint"))
         and payload.get("effective_input_qualification") == "PARTIAL_NOT_BASELINE_ACCEPTANCE"
         and payload.get("native_identity_scope") == "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB"
         and payload.get("supervisor_returncode_basis") == "ORIGINAL_CONTROLLER_POPEN_WAIT"
         and payload.get("resource_scope") == "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES",
         "HISTORICAL_OWNED_EXACT_MAIN_RESULT")
    return event, payload


def _main_event_after_native(native_finished, event_time):
    """Compare at the timestamp precision actually present in this old SQL wire.

    The SQL event is a whole-second UTC label, not a claim that finalization
    happened at microsecond zero. Internal original native chronology remains
    checked at its original full precision by the unchanged interval reader.
    """
    need(type(event_time) is str
         and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", event_time),
         "HISTORICAL_OWNED_ORIGINAL_EVENT_PRECISION")
    return io.instant(native_finished) < io.instant(event_time) + timedelta(seconds=1)


def module_production_origin(root, conn, row, module, expected, *, version):
    """Full immutable owned interval plus today's exact source/output objects."""
    import owned_native_evidence as native
    root = Path(root).resolve()
    need(version == VERSION and select_version(root, conn, row) == version,
         "HISTORICAL_OWNED_SELECTED_VERSION")
    need(type(expected) is dict and set(expected) <= {"build_id", "output", "task_admission_transaction"}
         and {"build_id", "output"} <= set(expected) and expected["build_id"] == row["build_id"],
         "HISTORICAL_OWNED_DESCRIPTOR")
    need(row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == module
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and type(row["tokens"]) is int and row["tokens"] == 0
         and row["class"] == row["resource_class"] == "B2"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
         and row["task_id"] and row["run_id"] and row["worker_id"]
         and row["started_at"] and row["finished_at"]
         and io.exact_json(row["cmd"]) == ["lake", "build", module],
         "HISTORICAL_OWNED_OFFICIAL_MODULE_PRODUCTION")
    event, payload = _main_pass(conn, row)
    # This executes every original resource/Job/process/wait/ACK/closure check.
    # The private parameter changes only the two pinned input-vector contracts.
    interval = native.read_original_interval(root, row, 0, _historical_input_version=version)
    metadata, controller = interval["metadata"], interval["controller"]
    need(not controller["errors"] and metadata["child_returncode"] == 0
         and not interval["resource_observation"]["reason"]
         and metadata["runtime_qualified"] is controller["runtime_qualified"] is False
         and metadata["baseline_qualified"] is controller["baseline_qualified"] is False,
         "HISTORICAL_OWNED_CLEAN_ORIGINAL_INTERVAL")
    for key, field in (("wait_ref", "ordinary_lean_original_wait"),
                       ("controller_ref", "ordinary_lean_controller"),
                       ("ack_ref", "owned_job_main_ack"),
                       ("closure_ref", "owned_job_main_closure"),
                       ("resource_observation", "resource_observation")):
        need(payload.get(field) == interval[key], "HISTORICAL_OWNED_MAIN_INTERVAL_JOIN:" + field)
    need(payload.get("child_pid") == interval["pid"]
         and _main_event_after_native(metadata["finished_at_utc"], event["ts"]),
         "HISTORICAL_OWNED_MAIN_NATIVE_CHRONOLOGY")
    claims = list(conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                              (row["task_id"], row["run_id"])))
    need(len(claims) == 1 and claims[0]["agent"] == row["worker_id"]
         and claims[0]["event_id"] < event["event_id"]
         and io.instant(claims[0]["ts"]) <= io.instant(row["started_at"]),
         "HISTORICAL_OWNED_ORIGINAL_WORKER_CLAIM")
    _worker_scope(root, row, module, expected, claims[0])
    observation = leaf.validate_recorded(root, interval["job"], metadata["subject"]["module_before"],
        metadata["module_artifacts"], metadata["subject_sha256"], interval["wait_ref"], 0,
        require_output=True, observation_origin="RUNNER_BEFORE_ORIGINAL_CREATEPROCESS")
    need(observation == payload.get("ordinary_module_artifact_observation")
         and observation["binding"] == expected["output"] and observation["current"] is True
         and observation["origin_observation"] == "NEW_TARGET_OUTPUT"
         and observation["source_artifact_assurance"] == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"
         and observation["fresh_kernel_replay"] is False and observation["mathematical_acceptance"] is False,
         "HISTORICAL_OWNED_ORIGINAL_PUBLICATION_JOIN")
    output = leaf.strict_json(leaf.bound(root, expected["output"], retain=True, limit=leaf.MAX_JSON_BYTES))
    before = leaf.strict_json(leaf.bound(root, observation["before"], retain=True, limit=leaf.MAX_JSON_BYTES))
    parts = [output["outputs"][part]["binding"] for part in PARTS
             if output["outputs"][part]["state"] == "PRESENT"]
    need(parts and parts[0]["path"] == ".lake/build/lib/lean/" + module.replace(".", "/") + ".olean",
         "HISTORICAL_OWNED_EXACT_OLEAN")
    summary = {"module": module, "build_id": row["build_id"], "kind": "LAKE_MODULE",
        "historical_input_version": version, "source": output["source"],
        "source_snapshot": output["source_snapshot"], "output": expected["output"],
        "before": observation["before"], "setup_snapshot": output["setup_snapshot"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "original_wait": interval["wait_ref"], "resource_observation": interval["resource_observation"],
        "metadata": interval["metadata_ref"], "original_controller": interval["controller_ref"],
        "main_ack": interval["ack_ref"], "main_job_closure": interval["closure_ref"],
        "origin_observation": observation["origin_observation"],
        "source_artifact_assurance": observation["source_artifact_assurance"],
        "historical_native_interval_verified": True, "runtime_qualified": False,
        "baseline_qualified": False, "controller_inputs_current": False,
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    return {"summary": summary, "artifacts": parts, "before": before,
            "controller_inputs_current": False}
