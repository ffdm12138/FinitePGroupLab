"""Exact Coefficient B2 resource-stop recovery; failed accounting only.

The original Lake head and supervisor waits are different real unsigned exits.
Current absence never repairs incomplete historical descendant observation.
No compiler, kill, PASS, artifact, runtime or L2 qualification is produced.
"""
from __future__ import annotations
import build_resource_native as resource_native
import tomllib
import build_records

import build_terminal
import owned_native_records as native_records
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import ntpath
import os
import re
import sqlite3
import subprocess

import build_runner as runner
import build_resources as resources
import lean_resource_lock as locks
import ordinary_controller_loss_recovery as census
import scoped_leaf_producer_r12 as native
import science_native_registration_r131 as registration
import science_registration_inputs as registration_inputs
import frontier_authority as authority
from core import now_iso, require_main_actor
from late_native_publication_r12 import canonical_database
from store import begin_immediate, connect, emit_event, rollback

OWN = "work/session/R12-20261119/r131-coefficient-resource-recovery"
BID = "B-20261124T111720Z-0d90407f"
TARGET = "FinitePGroups.FrontierR4.NonselfResidualCoefficientKernelLift"
SOURCE = "FinitePGroups/FrontierR4/NonselfResidualCoefficientKernelLift.lean"
SOURCE_SHA = "68542fd31cfc3b33db4870d8318c4423809acf4fec161fce6f213fc53e5a601e"
REPAIR = "TASK-FRONTIER-20261124-R122-P02-R131-COEFFICIENT-RESOURCE-RECOVERY"
RUN = "R131-COEFFICIENT-RECOVERY-WORKER-01"
WORKER = "gpt6-astra-coefficientrecovery"
LEASE = "LEASE-df87037618064ae2b3bab3c91ff90fa8"
SLOT = "SLOT-ec390772dc8d"
OUTBOX = "OUT-712efbdfcb71"
REPAIR_TX = "TX-R122-P02-R131-COEFFICIENT-RESOURCE-RECOVERY-01"
COMMAND = "build-recover-coefficient-resource-r131"
MODULE = "tools/coordinator/coefficient_resource_failure_recovery_r131.py"
REQUEST = OWN + "/recovery_request01.json"
REQUEST_SCHEMA = "R131_COEFFICIENT_RESOURCE_FAILURE_REQUEST_V1"
SCOPE = "FAILED_HEAD_ACCOUNTING_AND_CURRENT_ABSENCE_ONLY"
AUTH = "MAIN_AUTHORIZE_COEFFICIENT_RESOURCE_FAILURE_R131_V1"
PREP = "MAIN_PREPARED_COEFFICIENT_RESOURCE_FAILURE_R131_V1"
DONE = "MAIN_RETIRED_COEFFICIENT_RESOURCE_FAILURE_R131_V1"
HEAD_RC = 3758096385
SUPERVISOR_RC = 4294967295
SNAPSHOT = {"path": OWN + "/main_original_failure_snapshot01.json", "bytes": 124808,
            "sha256": "a682dbeb347644d0b20e6faa45504e558a37fc0e0d4441658b86b055f13a9b0e"}
CARD = {"path": OWN + "/main_admit_operations.json", "bytes": 15793,
        "sha256": "8ce09b5d14d0a534d3b0a9f210afc0a2abb5e2e28cde420e26827c07b319d99f"}
SUFFIXES = (
    ".metadata.json", ".module.before.json", ".module.source.lean",
    ".ordinary.context.json", ".ordinary.controller.json", ".ordinary.controller.wait.json",
    ".ordinary.launch.json", ".ordinary.pending-rc", ".ordinary.supervisor.launch.json",
    ".ordinary.wait.json", ".rc", ".resources.json", ".stderr", ".stdout",
    ".supervisor.stderr", ".supervisor.stdout",
)
IMPLEMENTATIONS = (
    MODULE, "tools/coordinator/main_cli.py", "tools/coordinator/lean_resource_lock.py",
    "tools/coordinator/ordinary_controller_loss_recovery.py",
    "tools/coordinator/late_native_publication_r12.py",
    "tools/coordinator/science_native_registration_r131.py",
    "tools/coordinator/frontier_authority.py", "tools/coordinator/core.py",
    "tools/coordinator/store.py", "tools/coordinator/stage_policy.py",
)
REQUEST_FIELDS = {"schema", "scope", "build_id", "repair_task_id", "repair_run_id",
                  "original_snapshot", "admitted_card", "expected_row_sha256",
                  "original_refs", "original_inputs", "protected_refs", "implementation_refs"}
META_ERRORS = [
    {"exception": "OSError", "message": "[Errno 5] TerminateOwnedProcess",
     "stage": "ORIGINAL_WAIT_OR_DURABILITY"},
    {"exception": "ResourceError", "message": "RESOURCE_OBSERVATION_INCOMPLETE",
     "stage": "RESOURCE_RECEIPT"},
]
DIGEST = runner._ordinary_lean_digest


def need(ok, reason):
    if not ok:
        raise ValueError("COEFFICIENT_RESOURCE_RECOVERY_R131:" + reason)


def bound(root, ref, limit=2 << 20):
    need(runner._ordinary_lean_ref(ref), "REFERENCE_SCHEMA")
    raw, actual = runner._ordinary_lean_read(root, root / ref["path"], limit)
    need(actual == ref, "REFERENCE_CHANGED:" + ref["path"])
    return raw


def obj(raw):
    return runner._ordinary_lean_json(raw.decode("utf-8"))


def load_request(root, path):
    supplied = Path(path)
    supplied = supplied if supplied.is_absolute() else root / supplied
    need(supplied.absolute() == root / REQUEST, "EXACT_REQUEST_PATH")
    raw, request_ref = runner._ordinary_lean_read(root, root / REQUEST, 1 << 20)
    request = obj(raw)
    need(type(request) is dict and set(request) == REQUEST_FIELDS
         and request["schema"] == REQUEST_SCHEMA and request["scope"] == SCOPE
         and request["build_id"] == BID and request["repair_task_id"] == REPAIR
         and request["repair_run_id"] == RUN and request["original_snapshot"] == SNAPSHOT
         and request["admitted_card"] == CARD, "EXACT_REQUEST_SCOPE")
    snapshot = obj(bound(root, SNAPSHOT))
    need(snapshot.get("schema") == "R131_MAIN_COEFFICIENT_ORIGINAL_RESOURCE_FAILURE_SNAPSHOT_V1"
         and snapshot.get("actor") == "main" and snapshot.get("rc_samefile") is True
         and snapshot.get("original_resource_closure_not_qualified") is True
         and snapshot.get("published_target_olean_exists") is False, "ORIGINAL_MAIN_SNAPSHOT")
    original = snapshot["raw_build"]
    need(type(original) is dict and original.get("build_id") == BID
         and {"CURRENT_EVIDENCE", "EXECUTABLE", "RECORD_CLASS"}.isdisjoint(original)
         and DIGEST(original) == request["expected_row_sha256"]
         and request["original_refs"] == [entry["original"] for entry in snapshot["original_sidecars"]],
         "REQUEST_RAW_ROW_AND_ORIGINAL_BINDING")
    card = obj(bound(root, CARD))
    need(type(card) is list and len(card) == 1 and card[0]["op"] == "CREATE_FOLLOWUP_TASK"
         and card[0]["record"]["task_id"] == REPAIR, "ADMITTED_REPAIR_CARD")
    admitted = authority.admitted_task(root, REPAIR_TX, REPAIR)
    need(admitted == card[0]["record"], "SIGNED_REPAIR_ADMISSION")
    protected = request["protected_refs"]
    pins = admitted["source_bindings"]
    need(type(protected) is list and len(protected) == len(pins) == 40
         and all(type(p) is dict and set(p) == {"path", "sha256"} for p in pins)
         and [{k: r[k] for k in ("path", "sha256")} for r in protected] == pins,
         "SIGNED_PROTECTED_INPUT_SET")
    refs = request["implementation_refs"]
    need(type(refs) is list and tuple(r["path"] for r in refs) == IMPLEMENTATIONS,
         "IMPLEMENTATION_SET")
    for ref in [*protected, *refs]:
        bound(root, ref)
    return request, request_ref, snapshot, original, admitted


def read_originals(root, request, snapshot):
    refs = request["original_refs"]
    prefix = ".coord/build_exit/" + BID
    need(type(refs) is list and len(refs) == len(SUFFIXES)
         and {r["path"] for r in refs} == {prefix + s for s in SUFFIXES}, "EXACT_SIXTEEN_SIDECARS")
    actual = {p.name[len(BID):] for p in (root / ".coord/build_exit").glob(BID + ".*")}
    need(actual == set(SUFFIXES), "LATE_OR_MISSING_ORIGINAL_SIDECAR")
    copies = {entry["original"]["path"]: entry for entry in snapshot["original_sidecars"]}
    by_suffix, raw, data = {}, {}, {}
    for ref in refs:
        suffix = ref["path"][len(prefix):]
        by_suffix[suffix] = ref
        raw[suffix] = bound(root, ref)
        entry = copies[ref["path"]]
        need(bound(root, entry["copy"]) == raw[suffix]
             and (root / ref["path"]).stat().st_mtime_ns == entry["original_mtime_ns"],
             "ORIGINAL_COPY_OR_MTIME_CHANGED")
        if suffix.endswith(".json"):
            data[suffix] = obj(raw[suffix])
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == str(HEAD_RC).encode("ascii")
         and os.path.samefile(root / (prefix + ".rc"), root / (prefix + ".ordinary.pending-rc")),
         "ORIGINAL_ATOMIC_HEAD_RC")
    need(raw[".supervisor.stdout"] == raw[".supervisor.stderr"] == b"", "ORIGINAL_EMPTY_SUPERVISOR_LOGS")
    need(data[".ordinary.wait.json"] == snapshot["original_wait"]
         and data[".ordinary.controller.wait.json"] == snapshot["original_supervisor_wait"]
         and data[".resources.json"] == snapshot["resources"], "ORIGINAL_SNAPSHOT_PAYLOAD")
    return data, by_suffix, raw


def validate_original_payload(root, row, request, data, refs, raw):
    need(row["build_id"] == BID and row["validated_target"] == TARGET
         and row["state"] == "RUNNING" and row["exit_code"] is None and not row["finished_at"]
         and row["class"] == row["resource_class"] == "B2" and row["cost"] == row["tokens"] == 1
         and row["build_kind"] == "LAKE_MODULE" and row["plane"] == "BUILD"
         and row["pid"] == 12460 and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
         and row["source_fingerprint"] == SOURCE_SHA, "ORIGINAL_RUNNING_ROW")
    m, context, controller, supervisor, wait = [data[s] for s in (
        ".metadata.json", ".ordinary.context.json", ".ordinary.controller.json",
        ".ordinary.supervisor.launch.json", ".ordinary.controller.wait.json")]
    subject = m["subject"]
    job = native_records.ordinary_job_context(row)
    command = ["lake", "build", TARGET]
    need(json.loads(row["cmd"]) == command and context["job"] == controller["job"] == subject["job"] == job,
         "ORIGINAL_EXACT_JOB")
    exit_path = root / ".coord/build_exit" / (BID + ".rc")
    runner._ordinary_lean_job_input(root, exit_path, command, job)
    inputs = context["inputs_before"]
    source = data[".module.before.json"]["source"]
    complete_inputs = [*inputs, source]
    need(tuple(r["path"] for r in inputs) ==
         tuple(runner._active_ordinary_lean_inputs("LAKE_MODULE", TARGET))
         and source["path"] == SOURCE and source["sha256"] == SOURCE_SHA
         and complete_inputs == subject["inputs_before"] == m["inputs_after"]
         and inputs == request["original_inputs"] == controller["inputs_after"]
         and MODULE not in {r["path"] for r in complete_inputs}
         and "tools/coordinator/main_cli.py" not in {r["path"] for r in complete_inputs},
         "EXACT_UNCHANGED_ORIGINAL_INPUT_VECTOR")
    for ref in complete_inputs:
        bound(root, ref)
    need(context["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2"
         and context["cwd"] == str(root) and context["wait_sync"] is True
         and context["observation_grant_sha256"] is None
         and context["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY"
         and context["controller_pid"] == 23648, "ORIGINAL_WAIT_SYNC_CONTEXT")
    scmd = context["supervisor_command"]
    need(type(scmd) is list and len(scmd) == 7
         and Path(scmd[1]).resolve() == root / "tools/coordinator/build_runner.py"
         and Path(scmd[2]).resolve() == exit_path and json.loads(scmd[3]) == command
         and scmd[4:6] == ["MAIN_CANONICAL_BUILDER", runner.ORDINARY_LEAN_MODE]
         and json.loads(scmd[6]) == job, "ORIGINAL_SUPERVISOR_COMMAND")
    identity = supervisor["native_identity"]
    need(supervisor["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2"
         and supervisor["context_sha256"] == refs[".ordinary.context.json"]["sha256"]
         and supervisor["supervisor_pid"] == row["pid"]
         and type(identity["creation_filetime_100ns"]) is int
         and identity["creation_filetime_100ns"] == 134399926425873765,
         "ORIGINAL_SUPERVISOR_IDENTITY")
    runner._ordinary_lean_native(identity, row["pid"], scmd[0],
                                supervisor["popen_before_utc"], supervisor["popen_after_utc"])
    need(wait == {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V2", "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": refs[".ordinary.context.json"]["sha256"],
        "supervisor_pid": row["pid"], "creation_filetime_100ns": 134399926425873765,
        "actual_supervisor_exit_code": SUPERVISOR_RC, "basis": "ORIGINAL_POPEN_WAIT",
    } and type(wait["actual_supervisor_exit_code"]) is int, "ORIGINAL_UNSIGNED_SUPERVISOR_WAIT")
    need(controller["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V2"
         and controller["state"] == "WAITED" and controller["pid_committed"] is True
         and controller["supervisor_pid"] == row["pid"] and controller["supervisor_creation_identity"] == identity
         and controller["original_wait"] == refs[".ordinary.controller.wait.json"]
         and controller["context"] == refs[".ordinary.context.json"]
         and controller["launch"] == refs[".ordinary.supervisor.launch.json"]
         and controller["handoff"] is None and controller["errors"] == []
         and type(controller["actual_supervisor_exit_code"]) is int
         and controller["actual_supervisor_exit_code"] == SUPERVISOR_RC
         and controller["popen_entered"] is True and controller["wait_timeout_count"] == 51
         and controller["popen_after_utc"] == supervisor["popen_after_utc"]
         and controller["build_observation"] is None
         and controller["resource_quiescence_qualified"] is False
         and controller["runtime_qualified"] is False and controller["baseline_qualified"] is False,
         "ORIGINAL_WAITED_CONTROLLER")
    actual = subject["actual_command"]
    expected_subject = {
        "schema": runner.ORDINARY_LEAN_SUBJECT_SCHEMA, "mode": runner.ORDINARY_LEAN_MODE,
        "job": job, "canonical_command": command, "actual_command": actual, "cwd": str(root),
        "supervisor_pid": row["pid"], "lean_num_threads": "1", "exit_path": refs[".rc"]["path"],
        "paths": {k: refs[s]["path"] for k, s in (
            ("metadata", ".metadata.json"), ("launch", ".ordinary.launch.json"),
            ("stdout", ".stdout"), ("stderr", ".stderr"), ("wait", ".ordinary.wait.json"))},
        "inputs_before": complete_inputs, "module_before": refs[".module.before.json"],
    }
    need(subject == expected_subject and type(actual) is list and len(actual) == 3
         and actual[1:] == command[1:] and Path(actual[0]).is_absolute()
         and Path(actual[0]).name.casefold() == "lake.exe", "ORIGINAL_LAKE_SUBJECT")
    subject_sha = DIGEST(subject)
    need(m["schema"] == runner.ORDINARY_LEAN_METADATA_SCHEMA and m["state"] == "FINISHED"
         and m["subject_sha256"] == subject_sha and m["errors"] == META_ERRORS
         and type(m["child_returncode"]) is int and m["child_returncode"] == m["returncode"] == HEAD_RC
         and m["returncode_kind"] == "ACTUAL_CHILD_EXIT" and m["module_artifacts"] is None
         and m["resource_quiescence_qualified"] is False and m["runtime_qualified"] is False
         and m["baseline_qualified"] is False and m["build_observation"] is None
         and m["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY"
         and m["wait_timeout_count"] == 510, "ORIGINAL_INCOMPLETE_METADATA")
    pid, child_identity = m["child_pid"], m["child_creation_identity"]
    need(pid == 11108 and type(child_identity["creation_filetime_100ns"]) is int
         and child_identity["creation_filetime_100ns"] == 134399926431230875, "ORIGINAL_HEAD_IDENTITY")
    runner._ordinary_lean_native(child_identity, pid, actual[0], m["child_start_observed_before_utc"],
        m["child_start_observed_after_utc"], m["child_exit_observed_after_utc"], m["finished_at_utc"])
    need(data[".ordinary.launch.json"] == {
        "schema": runner.ORDINARY_LEAN_LAUNCH_SCHEMA, "subject_sha256": subject_sha,
        "child_pid": pid, "child_creation_identity": child_identity,
        "popen_before_utc": m["child_start_observed_before_utc"],
        "popen_after_utc": m["child_start_observed_after_utc"], "supervisor_pid": row["pid"],
    }, "ORIGINAL_HEAD_LAUNCH")
    head_wait = data[".ordinary.wait.json"]
    need(head_wait == {
        "schema": runner.ORDINARY_LEAN_WAIT_SCHEMA, "subject_sha256": subject_sha,
        "child_pid": pid, "creation_filetime_100ns": child_identity["creation_filetime_100ns"],
        "actual_child_exit_code": HEAD_RC, "basis": "ORIGINAL_POPEN_WAIT",
        "returncode_kind": "ACTUAL_CHILD_EXIT", "supervisor_pid": row["pid"],
    } and type(head_wait["actual_child_exit_code"]) is int
      and type(head_wait["creation_filetime_100ns"]) is int, "ORIGINAL_UNSIGNED_HEAD_WAIT")
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == str(HEAD_RC).encode("ascii"), "ORIGINAL_HEAD_RC_BYTES")
    for key, suffix in (("original_wait", ".ordinary.wait.json"), ("launch", ".ordinary.launch.json"),
                        ("stdout", ".stdout"), ("stderr", ".stderr")):
        need(m[key] == refs[suffix], "METADATA_REFERENCE_" + key)
    before = data[".module.before.json"]
    need(before["schema"] == "ORDINARY_MODULE_BEFORE_V1" and before["job"] == job
         and before["actual_command"] == actual and before["source_snapshot"] == refs[".module.source.lean"]
         and before["source"] == source and before["source_snapshot"]["sha256"] == SOURCE_SHA
         and before["observation_origin"] == "RUNNER_BEFORE_ORIGINAL_POPEN"
         and before["caller_absence_claim_accepted"] is False, "ORIGINAL_MODULE_BEFORE")
    times = [row["created_at"], row["started_at"], supervisor["popen_before_utc"],
             supervisor["popen_after_utc"], before["observed_at_utc"],
             m["child_start_observed_before_utc"], m["child_start_observed_after_utc"],
             m["child_exit_observed_after_utc"], m["finished_at_utc"], controller["finished_at_utc"]]
    instants = [registration_inputs.instant(t) for t in times]
    need(instants == sorted(instants), "ORIGINAL_TIME_ORDER")
    roots, budget = validate_resource(row, data, complete_inputs, subject_sha)
    roots.add(context["controller_pid"])
    requested = registration_inputs.instant(row["created_at"]) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    cutoff = (requested.days * 86400 + requested.seconds) * 10000000 + requested.microseconds * 10
    return {
        "original_head_wait": refs[".ordinary.wait.json"],
        "actual_head_exit_code": HEAD_RC, "original_process_kind": "ORIGINAL_LAKE_HEAD",
        "original_supervisor_wait": refs[".ordinary.controller.wait.json"],
        "actual_supervisor_exit_code": SUPERVISOR_RC, "original_lean_exit_code": None,
        "head_identity": child_identity, "supervisor_identity": identity,
        "finished_at_utc": controller["finished_at_utc"],
        "original_inputs": complete_inputs, "original_sidecars": request["original_refs"],
        "resource": refs[".resources.json"], "original_resource_errors": data[".resources.json"]["errors"],
        "original_metadata_errors": m["errors"], "original_owned_descendants_quiescent": False,
        "failure_class": "ENV_RESOURCE_FAILURE", "resource_reason": "PHYSICAL_RESERVE",
        "trigger_sample": data[".resources.json"]["trigger_sample"], "original_budget": budget,
        "recorded_member_pids_not_complete_lifecycle": sorted(roots), "census_cutoff_filetime": str(cutoff),
    }


def validate_resource(row, data, inputs, subject_sha):
    resource = data[".resources.json"]
    budget = resource_native.validate_budget(resource["budget"])
    input_map = {item["path"]: item for item in inputs}
    need(resource["schema"] == resource_native.SCHEMA and resource["build_id"] == BID
         and resource["supervisor_pid"] == row["pid"] and resource["subject_sha256"] == subject_sha
         and resource["source_fingerprint"] == SOURCE_SHA
         and type(resource["actual_child_exit_code"]) is int and resource["actual_child_exit_code"] == HEAD_RC
         and resource["reason"] == "PHYSICAL_RESERVE" and resource["failure_class"] == "ENV_RESOURCE_FAILURE"
         and resource["owned_descendants_quiescent"] is False and resource["remaining_descendant_pids"] is None
         and resource["terminated_member_pids"] == []
         and resource["errors"] == ["OSError:[Errno 5] TerminateOwnedProcess"]
         and resource["implementation"] == input_map[resources.INPUTS[0]]
         and resource["policy"] == input_map[resources.INPUTS[1]], "ORIGINAL_INCOMPLETE_RESOURCE")
    policy = resource["policy_raw_utf8"]
    need(type(policy) is str and hashlib.sha256(policy.encode("utf-8")).hexdigest() == resource["policy"]["sha256"]
         and len(policy.encode("utf-8")) == resource["policy"]["bytes"]
         and tomllib.loads(policy).get(resource_native.SECTION) == budget
         and budget["MAX_DURATION_SECONDS"] == 0 and budget["RESERVE_PHYSICAL_BYTES"] == 3221225472,
         "ORIGINAL_RESOURCE_POLICY")
    need(resource["ownership"] == {
        "job_handle_inherited": False, "job_name": None,
        "scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
        "supervisor_pid": row["pid"], "limit_flags": 0x308,
        "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
        "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
        "active_process_limit": budget["MAX_PROCESSES"], "kill_on_close": False, "breakaway_allowed": False,
    }, "ORIGINAL_JOB_OWNERSHIP")
    trigger = resource["trigger_sample"]
    need(type(trigger) is dict and trigger["physical_available_bytes"] == 3192451072
         and resource_native.budget_reason(budget, trigger, trigger["elapsed_seconds"], trigger["output_bytes"]) ==
             "PHYSICAL_RESERVE", "MEASURED_PHYSICAL_RESERVE")
    recent, count = resource["recent_samples"], resource["sample_count"]
    need(type(count) is int and count == 513 and type(recent) is list
         and len(recent) == min(count, budget["MAX_SAMPLES"])
         and [s.get("sample_index") for s in recent] == list(range(count - len(recent) + 1, count + 1)),
         "ORIGINAL_SAMPLE_WINDOW")
    roots = {row["pid"], data[".metadata.json"]["child_pid"]}
    for sample in [resource["first_sample"], trigger, *recent]:
        members = sample["job_member_pids"]
        need(type(members) is list and len(set(members)) == len(members) == sample["job_member_count"]
             and 1 <= len(members) <= budget["MAX_PROCESSES"] and row["pid"] in members
             and all(type(v) is int and 0 < v <= 0xFFFFFFFF for v in members),
             "ORIGINAL_MEMBER_SAMPLE")
        roots.update(members)
    return roots, budget


def current_repair_owner(root, db, admitted):
    api = registration
    db = api.named_connection(db)
    row = db.execute("SELECT * FROM tasks WHERE task_id=?", (REPAIR,)).fetchone()
    need(row is not None and row["owner_run_id"] == RUN, "CURRENT_REPAIR_RUN")
    need(authority.task_contract(api.strict_json(row["jsonl_raw"])) == authority.task_contract(admitted),
         "CURRENT_SIGNED_REPAIR_CONTRACT")
    owner = api.live_owner(db, row, RUN)
    need(owner["worker_id"] == WORKER and owner["lease_id"] == LEASE
         and owner["slot_id"] == SLOT and owner["outbox_id"] == OUTBOX and owner["fencing_generation"] == 0
         and owner["attempt_id"] == "ATTEMPT-" + RUN
         and owner["write_paths"] == sorted(p.replace("\\", "/").rstrip("/") for p in admitted["write_set"]),
         "ADMITTED_REPAIR_WRITE_SET")
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (REPAIR, RUN)))
    starts = [e for e in db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (REPAIR, RUN))
              if api.strict_json(e["payload"]) == {"state": "RUNNING"}]
    need(len(claims) == len(starts) == 1 and claims[0]["agent"] == WORKER and not starts[0]["agent"]
         and claims[0]["event_id"] < owner["slot_claim"]["event_id"] < starts[0]["event_id"]
         and registration_inputs.instant(owner["issued_at"]) <= registration_inputs.instant(claims[0]["ts"])
         <= registration_inputs.instant(owner["acked_at"]) <= registration_inputs.instant(starts[0]["ts"]),
         "REPAIR_CLAIM_SLOT_ACK_START")
    return {k: v for k, v in owner.items() if k != "expires_at_at_registration"}


def exact_snapshot_events(db, snapshot):
    expected_ids = [65348, 65349, 65350, 65351]
    need([e["event_id"] for e in snapshot["events"]] == expected_ids, "SEALED_EVENT_IDS")
    for event in snapshot["events"]:
        need("payload_parsed" in event and obj(event["payload"].encode("utf-8")) == event["payload_parsed"],
             "DERIVED_EVENT_PAYLOAD_MISMATCH")
        original = {k: v for k, v in event.items() if k != "payload_parsed"}
        live = db.execute("SELECT * FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
        need(live is not None and dict(live) == original, "ORIGINAL_EVENT_CHANGED")
    events = list(db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,)))
    need(not any(e["event_type"] in {"BUILD_PASS", "BUILD_FAIL"} for e in events), "PRIOR_BUILD_RESULT")
    for kind, identity in (("BUILD_REQUEST", 65348), ("BUILD_ADMISSION", 65349), ("BUILD_GRANTED", 65350)):
        need([e["event_id"] for e in events if e["event_type"] == kind] == [identity],
             "UNIQUE_ORIGINAL_" + kind)


def original_authority(root, db, row, snapshot):
    db = registration.named_connection(db)
    events = {e["event_id"]: e for e in snapshot["events"]}
    request_event, grant_event = events[65348], events[65350]
    for event in (request_event, grant_event):
        need((event["task_id"], event["run_id"], event["build_id"]) ==
             (row["task_id"], row["run_id"], BID) and not event["agent"], "ORIGINAL_MAIN_EVENT_BINDING")
    need(registration.strict_json(events[65349]["payload"])["admission_status"] == "ACCEPTED",
         "ORIGINAL_ADMISSION")
    registration_inputs._request_provenance(root, db, row)
    source_row = db.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(source_row is not None, "ORIGINAL_SOURCE_TASK")
    tx = "TX-" + row["task_id"].split("-", 3)[3] + "-01"
    admitted = authority.admitted_task(root, tx, row["task_id"])
    contract = authority.task_contract(admitted)
    need(contract == authority.task_contract(registration.strict_json(source_row["jsonl_raw"]))
         == authority.task_contract(registration.strict_json(snapshot["raw_task"]["jsonl_raw"]))
         and admitted["target"] == SOURCE, "SIGNED_SOURCE_CARD")
    source_owner = registration.live_owner(db, source_row, row["run_id"])
    expected = build_records._r128_current_owner(root, db, row["task_id"], row["run_id"],
                                         row["provenance_status"], row["worker_id"], row["lease_id"])
    request = registration.strict_json(request_event["payload"])
    need(request["r128_owner"] == expected
         and expected == {k: source_owner[k] for k in
                          ("run_id", "fencing_generation", "attempt_id", "worker_id", "lease_id")}
         and request["class"] == "B2" and request["state"] == "QUEUED"
         and request["target"] == TARGET and request["content_key"] == row["content_key"],
         "ORIGINAL_CURRENT_SOURCE_OWNER")
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                             (row["task_id"], row["run_id"])))
    starts = [e for e in db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'",
                                    (row["task_id"], row["run_id"]))
              if registration.strict_json(e["payload"]) == {"state": "RUNNING"}]
    need(len(claims) == len(starts) == 1 and claims[0]["agent"] == row["worker_id"]
         and not starts[0]["agent"]
         and claims[0]["event_id"] < source_owner["slot_claim"]["event_id"] < starts[0]["event_id"] < 65348 < 65350
         and registration_inputs.instant(source_owner["issued_at"]) <= registration_inputs.instant(claims[0]["ts"])
         <= registration_inputs.instant(source_owner["acked_at"]) <= registration_inputs.instant(starts[0]["ts"])
         <= registration_inputs.instant(request_event["ts"]) <= registration_inputs.instant(grant_event["ts"]),
         "ORIGINAL_SOURCE_CLAIM_SLOT_ACK_START")
    grant = registration.strict_json(grant_event["payload"])
    need(set(grant) == {"class", "tokens", "drain", "resource_lock_receipt"}
         and grant["class"] == "B2" and grant["tokens"] == 1 and grant["drain"] is True,
         "ORIGINAL_SINGLE_ORDINARY_GRANT")
    receipt = native_records._original_build_lock_receipt(db, row)
    need(receipt is not None and receipt == grant["resource_lock_receipt"]
         and receipt["evidence_kind"] == "ACQUIRED_HANDLE" and receipt["holder"] == "BUILD:" + BID + ":B2",
         "ORIGINAL_ACQUIRED_LOCK_RECEIPT")
    event_ref = {k: v for k, v in grant_event.items() if k != "payload_parsed"}
    return {
        "source_owner": {k: v for k, v in source_owner.items() if k != "expires_at_at_registration"},
        "source_contract_sha256": DIGEST(contract),
        "original_grant": {"event_id": 65350, "sha256": DIGEST(event_ref)},
        "original_lock": receipt,
    }


def unpublished(root):
    path = root / ".lake/build/lib/lean" / (TARGET.replace(".", "/") + ".olean")
    need(not os.path.lexists(path), "UNEXPECTED_TARGET_OLEAN")
    return {"path": path.relative_to(root).as_posix(), "state": "ABSENT",
            "other_artifacts_qualified": False}


def check_row(current, original, preparation=None):
    actual = dict(current)
    if preparation is not None:
        need(actual["state"] == "FAILED" and actual["tokens"] == 0 and actual["exit_code"] == HEAD_RC
             and actual["finished_at"] == preparation["settled_at"], "PREPARED_ROW_CHANGED")
        for key in ("state", "tokens", "exit_code", "finished_at"):
            actual[key] = original[key]
    need(actual == original, "EXACT_ORIGINAL_ROW_CAS")


def idle(db, prepared):
    rows = [(r["build_id"], r["state"], r["tokens"]) for r in db.execute(
        "SELECT build_id,state,tokens FROM builds WHERE state IN ('QUEUED','DEFERRED','RUNNING') OR tokens>0")]
    need(rows == ([] if prepared else [(BID, "RUNNING", 1)]), "OTHER_OUTSTANDING_BUILD_OR_TOKEN")


CIM = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$a=@(Get-CimInstance Win32_Process | ForEach-Object {
 $t=$null
 if($_.CreationDate){$t=$_.CreationDate.ToUniversalTime().ToFileTimeUtc().ToString()}
 [PSCustomObject]@{p=$_.ProcessId;q=$_.ParentProcessId;t=$t;n=$_.Name;e=$_.ExecutablePath;c=$_.CommandLine}
})
[PSCustomObject]@{probe=$PID;processes=$a} | ConvertTo-Json -Depth 4 -Compress
"""



def validate_inventory(inventory, current_pid, cutoff, roots):
    need(type(inventory) is dict and set(inventory) == {"probe", "processes"}, "CENSUS_SCHEMA")
    rows = inventory["processes"]
    # The sealed request time precedes every recorded native birth; all known roots must be absent.
    ancestry = census.prove_ancestry(rows, cutoff, set(roots))
    table = {r["p"]: r for r in rows}
    probe = table.get(inventory["probe"])
    need(current_pid in table and probe is not None and probe["q"] == current_pid
         and probe["n"].casefold() == "powershell.exe", "CENSUS_ORIGIN")
    compilers = {"lake", "leanc", "clang", "gcc", "cc", "cc1", "ld", "lld", "cl", "link"}
    launchers = {"python", "pythonw", "cmd", "powershell", "pwsh", "bash", "sh"}
    servers = []
    for entry in rows:
        need(set(entry) == {"p", "q", "t", "n", "e", "c"} and type(entry["n"]) is str
             and (entry["e"] is None or type(entry["e"]) is str)
             and (entry["c"] is None or type(entry["c"]) is str), "UNKNOWN_PROCESS")
        name = entry["n"].casefold().removesuffix(".exe")
        command, executable = entry["c"], entry["e"]
        image = ntpath.basename(executable or "").casefold().removesuffix(".exe")
        need(name and name not in compilers and image not in compilers, "ACTIVE_COMPILER")
        if name in launchers or re.fullmatch(r"python[w0-9.]*", name):
            need(command and command.strip(), "UNINSPECTABLE_LAUNCHER")
        if name == "lean" or image == "lean":
            match = re.fullmatch(r'\s*(?:"([^"\r\n]+)"|([^\s"\r\n]+))\s+--server\s*', command or "")
            need(name == image == "lean" and match and ntpath.isabs(executable)
                 and ntpath.normcase(ntpath.normpath(match.group(1) or match.group(2)))
                 == ntpath.normcase(ntpath.normpath(executable)), "ACTIVE_OR_UNVERIFIED_LEAN")
            servers.append(entry["p"])
        normalized = (command or "").replace("\\", "/").casefold()
        need(not any(marker in normalized for marker in (BID.casefold(), TARGET.casefold(), SOURCE.casefold(), "build_runner.py")),
             "ACTIVE_TARGET_OR_RUNNER_REFERENCE")
    return dict(ancestry, probe_pid=inventory["probe"], verified_lean_server_pids=servers,
                scope="CURRENT_ABSENCE_ONLY", historical_descendant_completeness=False)


def observe(root, evidence):
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    observations = []
    for _ in range(2):
        result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", CIM],
                                capture_output=True, text=True, encoding="utf-8-sig", timeout=30,
                                check=True, **resource_native.hidden_process_options())
        need(not result.stderr.strip(), "INCOMPLETE_PROCESS_CENSUS")
        observations.append(dict(validate_inventory(json.loads(result.stdout), os.getpid(),
                      int(evidence["census_cutoff_filetime"]),
                      evidence["recorded_member_pids_not_complete_lifecycle"]),
                                 observed_at=runner._ordinary_lean_now()))
    return observations


def authorization(db, event_id, request_ref, seal):
    event = db.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
    need(event is not None and type(event_id) is int and event_id > 65354
         and event["event_type"] == "PROGRESS" and event["agent"] == "main"
         and event["task_id"] == REPAIR and event["run_id"] == RUN and event["build_id"] == BID,
         "MAIN_AUTHORIZATION_EVENT")
    need(registration.strict_json(event["payload"]) == {
        "kind": AUTH, "request": request_ref, "scope": SCOPE,
        "seal_sha256": seal, "no_pass_or_historical_quiescence": True,
    }, "EXACT_MAIN_AUTHORIZATION_AND_SEAL")
    need(registration_inputs.instant(event["ts"]) > registration_inputs.instant("2026-11-24T11:25:56.948438+00:00"),
         "AUTHORIZATION_BEFORE_ORIGINAL_FAILURE")
    return {"event_id": event_id, "sha256": DIGEST(dict(event))}


def history(db, request_ref):
    chain = []
    for event in db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,)):
        data = registration.strict_json(event["payload"])
        if data.get("kind") not in {PREP, DONE}:
            continue
        need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
             and (event["task_id"], event["run_id"]) == (REPAIR, RUN)
             and data["request"] == request_ref and data["scope"] == SCOPE,
             "RECOVERY_EVENT_PROVENANCE")
        need(data["authorization"] == authorization(db, data["authorization"]["event_id"], request_ref,
                                                   data["seal_sha256"])
             and data["authorization"]["event_id"] < event["event_id"]
             and data["actual_head_exit_code"] == HEAD_RC and data["actual_supervisor_exit_code"] == SUPERVISOR_RC
             and data["original_process_kind"] == "ORIGINAL_LAKE_HEAD" and data["original_lean_exit_code"] is None
             and data["original_owned_descendants_quiescent"] is False
             and data["historical_descendant_completeness"] is False and data["runtime_qualified"] is False
             and data["resource_quiescence_qualified"] is False and data["baseline_qualified"] is False
             and data["proof_kind"] == "NONE" and data["build_pass_issued"] is False
             and data["negative_cache_changed"] is False and data["original_evidence_changed"] is False
             and data["processes_terminated"] == 0, "RECOVERY_SCOPE_CHANGED")
        if not chain:
            need(data["kind"] == PREP and data["seal_sha256"] == DIGEST(data["facts"])
                 and data["facts"]["snapshot"] == SNAPSHOT
                 and data["facts"]["original_grant"]["event_id"] == 65350
                 and data["facts"]["actual_head_exit_code"] == HEAD_RC
                 and data["facts"]["actual_supervisor_exit_code"] == SUPERVISOR_RC
                 and data["accounting"] == "ORIGINAL_LAKE_HEAD_FAILURE_ONLY"
                 and len(data["observations"]) == 2
                 and all(x["scope"] == "CURRENT_ABSENCE_ONLY" and x["historical_descendant_completeness"] is False
                         for x in data["observations"]), "INVALID_PREPARATION")
        else:
            need(len(chain) == 1 and data["kind"] == DONE and data["preparation_event"] == chain[0][0]
                 and chain[0][0] < event["event_id"]
                 and data["seal_sha256"] == chain[0][1]["seal_sha256"]
                 and data["authorization"] == chain[0][1]["authorization"]
                 and data["repair_owner"] == chain[0][1]["repair_owner"]
                 and data["original_lock"] == chain[0][1]["facts"]["original_lock"]
                 and data["resource_lock_retired"] is True, "BROKEN_RETIREMENT_CHAIN")
        chain.append((event["event_id"], data))
    return chain


def retired(root, receipt):
    if not os.path.lexists(locks._retired_path(root, BID)):
        return False
    locks.verify_retired_build_receipt(root, BID, receipt)
    need(not os.path.lexists(locks.build_lock_path(root)), "CANONICAL_LOCK_REOCCUPIED")
    return True


def facts(root, db, request, snapshot, original, current):
    data, refs, raw = read_originals(root, request, snapshot)
    result = validate_original_payload(root, original, request, data, refs, raw)
    exact_snapshot_events(db, snapshot)
    result.update(original_authority(root, db, original, snapshot))
    result.update(snapshot=SNAPSHOT, original_row_sha256=request["expected_row_sha256"],
                  current_absent_output=unpublished(root))
    need(build_terminal.terminal_observation(root, current, SUPERVISOR_RC)["terminal"] is False
         and build_terminal.terminal_observation(root, current, HEAD_RC)["terminal"] is False,
         "STRICT_TERMINAL_MUST_REMAIN_UNQUALIFIED")
    native.check_lock(root, BID, result["original_lock"])
    return result


def record(db, root, kind, request_ref, owner, auth, body):
    payload = dict(body, kind=kind, scope=SCOPE, request=request_ref, repair_owner=owner, authorization=auth,
                   actual_head_exit_code=HEAD_RC, actual_supervisor_exit_code=SUPERVISOR_RC,
                   original_process_kind="ORIGINAL_LAKE_HEAD", original_lean_exit_code=None,
                   original_owned_descendants_quiescent=False,
                   historical_descendant_completeness=False, runtime_qualified=False,
                   resource_quiescence_qualified=False, baseline_qualified=False,
                   proof_kind="NONE", build_pass_issued=False, negative_cache_changed=False,
                   original_evidence_changed=False, processes_terminated=0)
    return emit_event(db, "PROGRESS", task_id=REPAIR, run_id=RUN, build_id=BID,
                      agent="main", payload=payload, root=root)


def transition(root, db, args):
    request, request_ref, snapshot, original, admitted = load_request(root, args.request)
    chain = history(db, request_ref)
    first = chain[0][1] if chain else None
    current = db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None, "ORIGINAL_ROW_MISSING")
    check_row(current, original, first)
    if chain and chain[-1][1]["kind"] == DONE:
        need(args.seal_sha256 in (None, first["seal_sha256"])
             and args.authorization_event in (None, first["authorization"]["event_id"])
             and args.preparation_event in (None, chain[0][0]), "COMPLETED_REQUEST_MISMATCH")
        need(retired(root, first["facts"]["original_lock"]), "FINAL_ORIGINAL_RECEIPT")
        read_originals(root, request, snapshot)
        exact_snapshot_events(db, snapshot)
        idle(db, True)
        return {"phase": "ALREADY_SETTLED", "event_id": chain[-1][0],
                "seal_sha256": first["seal_sha256"], "actual_head_exit_code": HEAD_RC, "actual_supervisor_exit_code": SUPERVISOR_RC,
                "original_lean_exit_code": None}
    owner = current_repair_owner(root, db, admitted)
    already_retired = bool(first and retired(root, first["facts"]["original_lock"]))
    if already_retired:
        idle(db, True)
        evidence = first["facts"]
        read_originals(root, request, snapshot)
        exact_snapshot_events(db, snapshot)
    else:
        idle(db, bool(first))
        evidence = facts(root, db, request, snapshot, original, current)
    seal = DIGEST(evidence)
    need(not first or first["seal_sha256"] == seal, "PREPARED_FACTS_CHANGED")
    if args.phase == "inspect":
        return {"phase": "INSPECT", "seal_sha256": seal, "facts": evidence, "repair_owner": owner,
                "request": request_ref, "preparation_event": chain[0][0] if chain else None,
                "retired": already_retired, "observations": None if already_retired else observe(root, evidence)}
    need(args.phase in {"prepare", "settle"} and args.seal_sha256 == seal, "EXPLICIT_MAIN_SEAL")
    auth = authorization(db, args.authorization_event, request_ref, seal)
    if first:
        need(first["repair_owner"] == owner and first["authorization"] == auth, "PREPARED_AUTHORITY_CHANGED")
    if not chain:
        need(args.phase == "prepare" and args.preparation_event is None, "PREPARATION_REQUIRED")
        scans = observe(root, evidence)
        need(facts(root, db, request, snapshot, original, current) == evidence
             and current_repair_owner(root, db, admitted) == owner, "PREPARATION_RECHECK")
        check_row(db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone(), original)
        idle(db, False)
        at = now_iso()
        changed = db.execute("UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=? "
                             "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=12460",
                             (at, HEAD_RC, BID)).rowcount
        need(changed == 1, "FAILURE_CAS")
        event = record(db, root, PREP, request_ref, owner, auth,
                       dict(facts=evidence, seal_sha256=seal, settled_at=at, observations=scans,
                            accounting="ORIGINAL_LAKE_HEAD_FAILURE_ONLY"))
        # The command commits failed accounting and this durable anchor before any lock operation.
        return {"phase": "PREPARED", "event_id": event, "seal_sha256": seal}
    if args.phase == "prepare":
        need(args.preparation_event in (None, chain[0][0]), "EXACT_PREPARATION_EVENT")
        return {"phase": "ALREADY_PREPARED", "event_id": chain[0][0], "seal_sha256": seal}
    need(args.preparation_event == chain[0][0], "EXACT_PREPARATION_EVENT")
    receipt = evidence["original_lock"]
    if not already_retired:
        scans = observe(root, evidence)
        need(facts(root, db, request, snapshot, original, current) == evidence
             and current_repair_owner(root, db, admitted) == owner, "RETIREMENT_RECHECK")
        idle(db, True)
        check_row(db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone(), original, first)
        path = locks._retired_path(root, BID)
        locks._check_parents(path)
        path.parent.mkdir(parents=False, exist_ok=True)
        locks._check_parents(path)
        with locks.native_slot_transition(locks.build_lock_path(root)):
            locks.retire_build_for_main_adoption(root, BID, receipt)
    else:
        scans = None
    need(retired(root, receipt), "DURABLE_ORIGINAL_INODE_REQUIRED")
    event = record(db, root, DONE, request_ref, owner, auth,
                   dict(preparation_event=chain[0][0], seal_sha256=seal, resource_lock_retired=True,
                        previously_retired=already_retired, retirement_observations=scans,
                        original_lock=receipt, outcome="FAILED_RESOURCE_ACCOUNTING_NO_HISTORICAL_QUIESCENCE"))
    return {"phase": "SETTLED", "event_id": event, "seal_sha256": seal,
            "actual_head_exit_code": HEAD_RC, "actual_supervisor_exit_code": SUPERVISOR_RC,
            "original_lean_exit_code": None}


def cmd_recover_coefficient_resources(args):
    if not require_main_actor(args, COMMAND):
        return 1
    root = Path(args.root).resolve()
    need(Path(__file__).resolve() == root / MODULE, "INSTALLED_COMMAND_ORIGIN")
    db = None
    try:
        storage = canonical_database(root, args.db)
        if args.phase == "inspect":
            db = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
        else:
            db = connect(Path(args.db), root)
            begin_immediate(db)
        need(canonical_database(root, args.db, db) == storage, "OPEN_DATABASE_CHANGED")
        result = transition(root, db, args)
        db.execute("ROLLBACK" if args.phase == "inspect" else "COMMIT")
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError,
            sqlite3.Error, subprocess.SubprocessError) as exc:
        if db is not None:
            rollback(db)
        print("COEFFICIENT_RESOURCE_RECOVERY_REFUSED=" + str(exc))
        return 1
    finally:
        if db is not None:
            db.close()
