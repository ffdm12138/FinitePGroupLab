"""Failure-only settlement for a Main ordinary B2 physical-reserve stop.

This separate explicit command never changes the ordinary terminal validator.
The original head wait is known; the original descendant observation remains
incomplete. Two fresh full-system workload-absence observations permit only
failed accounting and release of the original exact resource-lock receipt.
No historical-tree completeness, runtime qualification, build PASS or artifacts
are conferred. No process is terminated and no original evidence is rewritten.
"""
from __future__ import annotations
import build_resource_native as resource_native
import tomllib
import owned_native_records
import lean_resource_lock

import build_resources
import build_terminal
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import re
import sqlite3

import build_runner as api
import build_resources as resources

REQUEST_SCHEMA = "ORDINARY_V2_INCOMPLETE_RESOURCE_RECOVERY_REQUEST_V1"
AUTH_KIND = "MAIN_AUTHORIZE_ORDINARY_V2_INCOMPLETE_RESOURCE_RECOVERY"
RESULT_KIND = "ORDINARY_V2_INCOMPLETE_RESOURCE_FAILURE_SETTLED"
FAILURE_RC = 3758096385
SUFFIXES = (
    ".metadata.json", ".module.before.json", ".module.source.lean",
    ".ordinary.context.json", ".ordinary.controller.json",
    ".ordinary.handoff.json", ".ordinary.launch.json",
    ".ordinary.pending-rc", ".ordinary.supervisor.launch.json",
    ".ordinary.wait.json", ".rc", ".resources.json", ".stderr", ".stdout",
    ".supervisor.stderr", ".supervisor.stdout",
)
META_ERRORS = [
    {"exception": "OSError", "message": "[Errno 5] TerminateOwnedProcess",
     "stage": "ORIGINAL_WAIT_OR_DURABILITY"},
    {"exception": "ResourceError", "message": "RESOURCE_OBSERVATION_INCOMPLETE",
     "stage": "RESOURCE_RECEIPT"},
]


import core as _static_core
import scoped_resource_failure_recovery_r12 as _static_scoped_resource_failure_recovery_r12
import store as _static_store

def need(condition, reason):
    if not condition:
        raise ValueError("ORDINARY_FAILURE_RECOVERY:" + reason)


def read_bound(root, binding, limit=2 << 20):
    need(api._ordinary_lean_ref(binding), "REFERENCE")
    raw, actual = api._ordinary_lean_read(root, root / binding["path"], limit)
    need(actual == binding, "REFERENCE_CHANGED")
    return raw


def load_originals(root, bid, bindings, *, scoped=False):
    need(type(bindings) is list, "ORIGINAL_REFERENCE_LIST")
    expected = {".coord/build_exit/" + bid + suffix for suffix in SUFFIXES}
    setup = ".coord/build_exit/" + bid + ".module.setup.json"
    if scoped:
        expected.add(setup)
    need(len(bindings) == len(expected)
         and {b.get("path") for b in bindings if type(b) is dict} == expected,
         "EXACT_ORIGINAL_REFERENCE_SET")
    refs, raw, data = {}, {}, {}
    for binding in bindings:
        suffix = binding["path"].split(bid, 1)[1]
        raw[suffix] = read_bound(root, binding, 16 << 20) if scoped and binding["path"] == setup else read_bound(root, binding)
        refs[suffix] = binding
        if suffix.endswith(".json"):
            data[suffix] = api._ordinary_lean_json(raw[suffix].decode("utf-8"))
    a = root / refs[".rc"]["path"]
    b = root / refs[".ordinary.pending-rc"]["path"]
    sa, sb = a.stat(), b.stat()
    need((sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino), "ATOMIC_RC_IDENTITY")
    return data, refs, raw


# Main's immutable installation record binds the original runner, replacement
# runner and the observed transition time. Neither an input count nor the
# currently imported Python module establishes which binary ran in the past.
RUNNER_INSTALL = {
    "path": "work/session/R12-20261119/main/scope_and_windows_install.json",
    "bytes": 2058,
    "sha256": "a52ba8e5539ec5ad52911d64d7ef1cd82e6dee2585affce5036ca39d66a4ae87",
}
RUNNER_PATH = "tools/coordinator/build_runner.py"
R11_MODULE_INPUTS = (
    RUNNER_PATH, "tools/coordinator/builds.py", "tools/coordinator/build_resources.py",
    "config/coordinator.toml", "tools/coordinator/theorem_tree_leaf.py",
    "tools/coordinator/fresh_full_tree.py", "tools/coordinator/fresh_artifact.py",
    "lean-toolchain", "lake-manifest.json", "lakefile.toml",
    "tools/coordinator/interrupted_generation_recovery.py",
)
R12_SCOPE_INPUTS = ("tools/coordinator/full_build_guard_r12.py", "tools/coordinator/basis_inventory.py")


def _instant(value):
    parsed = datetime.fromisoformat(value)
    need(parsed.utcoffset() is not None, "RUNNER_TIME_ZONE")
    return parsed


DIRECT_TRANSITION_KIND = "MAIN_SCOPED_NATIVE_LEAF_RUNNER_INSTALL_V1"
DIRECT_TRANSITION_PATH = "work/session/R12-20261119/direct-leaf-producer/runner_install_chronology01.json"
DIRECT_DRAFT_SOURCE = "work/session/R12-20261119/direct-leaf-producer/candidate07/build_runner.py"
DIRECT_OLD_SOURCE = "work/session/R12-20261119/direct-leaf-producer/source-before/build_runner.py"
DIRECT_RUNNER_SHA256 = "63cfbaf8a8f24f0ddd1d2c9dc869bbf77ce6bd18ae1064cae8cbb659a79f97fd"


PARENT_TRANSITION_KIND = "MAIN_PARENT_SETUP_NATIVE_RUNNER_INSTALL_V1"
PARENT_TRANSITION_PATH = "work/session/R12-20261119/parent-setup-native-leaves/runner_install_chronology01.json"
PARENT_DRAFT_SOURCE = "work/session/R12-20261119/parent-setup-native-leaves/frozen-runner/build_runner.py"
PARENT_RUNNER_SHA256 = "0d1a88c8d3279e53a35bb9af407a44d7dc5b57ff828472408a6633978ec2dfdc"


def direct_runner_transition(root, previous_digest):
    return _runner_transition(root,previous_digest,DIRECT_TRANSITION_KIND,DIRECT_TRANSITION_PATH,
                              "SCOPED_NATIVE_LEAF_RUNNER_TRANSITION_V1",DIRECT_OLD_SOURCE,DIRECT_DRAFT_SOURCE,
                              DIRECT_RUNNER_SHA256)


def parent_runner_transition(root):
    return _runner_transition(root,DIRECT_RUNNER_SHA256,PARENT_TRANSITION_KIND,PARENT_TRANSITION_PATH,
                              "PARENT_SETUP_NATIVE_LEAF_RUNNER_TRANSITION_V1",DIRECT_DRAFT_SOURCE,PARENT_DRAFT_SOURCE,
                              PARENT_RUNNER_SHA256)


def _runner_transition(root,previous_digest,kind,path,schema,before,after,new_digest):
    """Look up Main's actual post-install event. The reference alone grants nothing."""
    db=root/".coord/state.sqlite"
    if not db.is_file():
        return None
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as conn:
        conn.row_factory=sqlite3.Row
        candidates=conn.execute("SELECT * FROM events WHERE event_type='PROGRESS' AND lower(agent)='main' "
                                "AND instr(payload,?)>0",(kind,))
        rows=[(r,api._ordinary_lean_json(r["payload"])) for r in candidates]
    rows=[(r,p) for r,p in rows if p.get("kind")==kind]
    if not rows:
        return None
    need(len(rows)==1,"AMBIGUOUS_RUNNER_INSTALL")
    event,binding=rows[0]
    need(set(binding)=={"kind","installation"} and event["task_id"] and event["run_id"]
         and binding["installation"]["path"]==path, "DIRECT_INSTALL_EVENT")
    value=api._ordinary_lean_json(read_bound(root,binding["installation"]).decode("utf-8"))
    need(set(value)=={"schema","path","installed_at","before","after","task_id","run_id"}
         and value["schema"]==schema and value["path"]==RUNNER_PATH
         and value["task_id"]==event["task_id"] and value["run_id"]==event["run_id"]
         and value["before"]["path"]==before and value["before"]["sha256"]==previous_digest
         and value["after"]["path"]==after and value["after"]["sha256"]==new_digest,
         "DIRECT_INSTALL_BINDING")
    instant=_instant(value["installed_at"])
    # Ledger stamps have whole-second resolution. The install must precede the next timestamp tick.
    event_time=_instant(event["ts"])
    need(instant.replace(microsecond=0)<=event_time,"DIRECT_INSTALL_TIME")
    read_bound(root,value["before"])
    read_bound(root,value["after"])
    return instant,value


def validate_runner_inputs(root, row, inputs, metadata, *, scoped=False):
    need(type(inputs) is list and inputs and all(api._ordinary_lean_ref(b) for b in inputs)
         and inputs[0]["path"] == RUNNER_PATH, "EXACT_RUNNER_INPUTS")
    install = api._ordinary_lean_json(read_bound(root, RUNNER_INSTALL).decode("utf-8"))
    revisions = install["files"][RUNNER_PATH]
    transition = _instant(install["time"])
    original = inputs[0]
    started = _instant(row["started_at"])
    launched = _instant(metadata["child_start_observed_before_utc"])
    finished = _instant(metadata["finished_at_utc"])
    need(_instant(row["created_at"]) <= started <= launched <= finished, "RUNNER_TIME_ORDER")
    upgrade=direct_runner_transition(root,revisions["after"])
    derived=parent_runner_transition(root)
    if derived is not None:
        need(upgrade is not None and transition<upgrade[0]<derived[0],"RUNNER_TRANSITION_ORDER")
    scope_inputs = ()
    if original["sha256"] == revisions["before"]:
        need(finished < transition, "RUNNER_REVISION_WINDOW")
        signed_source = root / install["historical_sources"] / RUNNER_PATH
    elif original["sha256"] == revisions["after"]:
        need(started >= transition, "RUNNER_REVISION_WINDOW")
        if upgrade is None:
            signed_source = root / RUNNER_PATH
        else:
            instant,record=upgrade
            need(finished < instant,"RUNNER_REVISION_WINDOW")
            signed_source=root/record["before"]["path"]
        scope_inputs = R12_SCOPE_INPUTS
    elif upgrade is not None and original["sha256"]==DIRECT_RUNNER_SHA256:
        instant,record=upgrade
        need(started>=instant and (derived is None or finished<derived[0]),"RUNNER_REVISION_WINDOW")
        signed_source=root/record["after"]["path"]
        scope_inputs=R12_SCOPE_INPUTS
    elif derived is not None and original["sha256"]==PARENT_RUNNER_SHA256:
        instant,record=derived
        need(started>=instant,"RUNNER_REVISION_WINDOW")
        signed_source=root/record["after"]["path"]
        scope_inputs=R12_SCOPE_INPUTS
    else:
        raise ValueError("ORDINARY_FAILURE_RECOVERY:UNKNOWN_RUNNER_REVISION")
    _, actual = api._ordinary_lean_read(root, signed_source, 256 << 10)
    need((actual["sha256"], actual["bytes"]) == (original["sha256"], original["bytes"]),
         "RUNNER_SOURCE_BINDING")
    if scoped:
        need(derived is not None and original["sha256"] == PARENT_RUNNER_SHA256, "SCOPED_RUNNER_REVISION")
        expected = (*api._active_ordinary_lean_inputs(row["build_kind"], row["validated_target"]),row["validated_target"])
    else:
        source = api._ordinary_lean_source_relative("LAKE_MODULE", row["validated_target"])
        expected = (*R11_MODULE_INPUTS[:-1], *scope_inputs, R11_MODULE_INPUTS[-1], source)
    need(tuple(b["path"] for b in inputs) == expected, "EXACT_RUNNER_INPUTS")
    # The settlement command reads every signed input twice, including both
    # scope files. Historical payload inspection retains its separate meaning.


def _original_resource_members(row, data, inputs, bid, subject_sha, pid, scoped):
    """Validate the recorded reserve budget, ownership and sampled member roots."""
    resource = data[".resources.json"]
    budget = resource_native.validate_budget(resource.get("budget"))
    expected_input_map = {b["path"]: b for b in inputs}
    need(resource.get("schema") == resource_native.SCHEMA
         and resource.get("build_id") == bid
         and resource.get("supervisor_pid") == row["pid"]
         and resource.get("subject_sha256") == subject_sha
         and resource.get("source_fingerprint") == row["source_fingerprint"]
         and resource.get("actual_child_exit_code") == FAILURE_RC
         and resource.get("reason") == "PHYSICAL_RESERVE"
         and resource.get("failure_class") == "ENV_RESOURCE_FAILURE"
         and resource.get("owned_descendants_quiescent") is bool(scoped)
         and resource.get("remaining_descendant_pids") == ([] if scoped else None)
         and resource.get("errors") == ([] if scoped else ["OSError:[Errno 5] TerminateOwnedProcess"])
         and resource.get("implementation") == expected_input_map[resources.INPUTS[0]]
         and resource.get("policy") == expected_input_map[resources.INPUTS[1]],
         "ORIGINAL_INCOMPLETE_RESOURCE")
    policy = resource.get("policy_raw_utf8")
    need(type(policy) is str
         and hashlib.sha256(policy.encode("utf-8")).hexdigest() == resource["policy"]["sha256"]
         and len(policy.encode("utf-8")) == resource["policy"]["bytes"]
         and tomllib.loads(policy).get(resource_native.SECTION) == budget,
         "ORIGINAL_BUDGET")
    need(resource.get("ownership") == {
        "job_handle_inherited": False, "job_name": None,
        "scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
        "supervisor_pid": row["pid"], "limit_flags": 0x308,
        "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
        "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
        "active_process_limit": budget["MAX_PROCESSES"],
        "kill_on_close": False, "breakaway_allowed": False}, "ORIGINAL_OWNERSHIP")
    trigger = resource.get("trigger_sample")
    need(type(trigger) is dict
         and resource_native.budget_reason(budget, trigger, trigger["elapsed_seconds"],
                                     trigger["output_bytes"]) == "PHYSICAL_RESERVE",
         "MEASURED_PHYSICAL_RESERVE")
    recent = resource.get("recent_samples")
    count = resource.get("sample_count")
    need(type(count) is int and count > 0 and type(recent) is list
         and len(recent) == min(count, budget["MAX_SAMPLES"])
         and [s.get("sample_index") for s in recent]
             == list(range(count - len(recent) + 1, count + 1)), "RECORDED_SAMPLE_WINDOW")
    roots = {row["pid"], pid}
    for sample in [resource.get("first_sample"), trigger, *recent]:
        need(type(sample) is dict and type(sample.get("job_member_pids")) is list,
             "RECORDED_MEMBER_SAMPLE")
        members = sample["job_member_pids"]
        need(len(set(members)) == len(members) == sample.get("job_member_count")
             and 1 <= len(members) <= budget["MAX_PROCESSES"]
             and row["pid"] in members
             and all(type(v) is int and 0 < v <= 0xFFFFFFFF for v in members),
             "RECORDED_MEMBER_PIDS")
        roots.update(members)
    return roots


def _read_recovery_request(root, args):
    """Authenticate the explicit failure-only request and actual installed source references."""
    path = Path(args.request)
    if not path.is_absolute():
        path = root / path
    raw_request, request_ref = api._ordinary_lean_read(root, path, 256 << 10)
    request = api._ordinary_lean_json(raw_request.decode("utf-8"))
    need(type(request) is dict and request.get("schema") == REQUEST_SCHEMA
         and request.get("scope") == "FAILED_ACCOUNTING_AND_CURRENT_ABSENCE_ONLY",
         "REQUEST_SCOPE")
    bid = request.get("build_id")
    need(type(bid) is str and re.fullmatch(r"B-[A-Za-z0-9_-]+", bid), "BUILD_ID")
    implementation = request.get("implementation_refs")
    base_paths = {"tools/coordinator/ordinary_incomplete_resource_recovery.py","tools/coordinator/main_cli.py"}
    # The scoped branch additionally authenticates the original grant and all independent evidence readers.
    scoped_paths = base_paths | {"tools/coordinator/scoped_resource_failure_recovery_r12.py",
                                 "tools/coordinator/scoped_parent_union_r12.py"}
    paths = {b.get("path") for b in implementation if type(b) is dict} if type(implementation) is list else set()
    need(paths in (base_paths, scoped_paths) and len(implementation) == len(paths), "IMPLEMENTATION_REFS")
    need(Path(__file__).resolve() == root / "tools/coordinator/ordinary_incomplete_resource_recovery.py",
         "INSTALLED_IMPLEMENTATION_ORIGIN")
    for binding in implementation:
        read_bound(root, binding)
    return request, request_ref, bid, implementation, base_paths, scoped_paths, paths



def validate_original_payload(root, row, data, refs, raw, *, scoped=None):
    """Pure semantic checks on actual captured inputs; tests mutate copies only."""
    need(row["state"] == "RUNNING" and row["exit_code"] is None
         and row["class"] == row["resource_class"] == "B2"
         and row["build_kind"] == ("LEAN_FRESH_ARTIFACT" if scoped else "LAKE_MODULE") and row["plane"] == "BUILD"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
         and type(row["tokens"]) is int and row["tokens"] == row["cost"] == 1
         and type(row["pid"]) is int and row["pid"] > 0
         and row["task_id"] and row["run_id"], "LIVE_MAIN_B2_ROW")
    bid = row["build_id"]
    m = data[".metadata.json"]
    subject = m.get("subject")
    need(type(subject) is dict, "SUBJECT")
    command = scoped.command(row) if scoped else ["lake", "build", row["validated_target"]]
    exit_path = root / ".coord/build_exit" / (bid + ".rc")
    job = api._ordinary_lean_job_input(root, exit_path, command, subject.get("job"))
    for key in ("build_id", "build_kind", "class", "command_origin", "content_key",
                "source_fingerprint", "task_id", "run_id", "worker_id", "lease_id",
                "source_request_id", "source_request_sha256", "provenance_status",
                "validated_target"):
        need(job[key] == (row[key] or ""), "ORIGINAL_JOB_" + key)
    need(job["content_fingerprint_sha256"]
         == hashlib.sha256(row["content_fingerprint"].encode("utf-8")).hexdigest(),
         "ORIGINAL_FINGERPRINT")
    need(json.loads(row["cmd"]) == command, "ROW_COMMAND")
    subject_sha = api._ordinary_lean_digest(subject)
    need(m.get("schema") == api.ORDINARY_LEAN_METADATA_SCHEMA
         and m.get("state") == "FINISHED"
         and m.get("subject_sha256") == subject_sha
         and m.get("errors") == (META_ERRORS[:1] if scoped else META_ERRORS)
         and type(m.get("child_returncode")) is int
         and m["child_returncode"] == m.get("returncode") == FAILURE_RC
         and m.get("returncode_kind") == "ACTUAL_CHILD_EXIT"
         and m.get("module_artifacts") is None
         and m.get("resource_quiescence_qualified") is False
         and m.get("runtime_qualified") is False
         and m.get("baseline_qualified") is False
         and m.get("build_observation") is None, "EXACT_INCOMPLETE_FAILURE")
    inputs = subject.get("inputs_before")
    need(type(inputs) is list and inputs == m.get("inputs_after")
         and subject.get("schema") == api.ORDINARY_LEAN_SUBJECT_SCHEMA
         and subject.get("mode") == api.ORDINARY_LEAN_MODE
         and subject.get("canonical_command") == command
         and Path(subject.get("cwd", "")).resolve() == root
         and subject.get("exit_path") == refs[".rc"]["path"]
         and subject.get("supervisor_pid") == row["pid"]
         and subject.get("lean_num_threads") == "1", "ORIGINAL_SUBJECT_BINDING")
    validate_runner_inputs(root, row, inputs, m, scoped=bool(scoped))
    need(inputs[-1]["sha256"] == row["source_fingerprint"]
         == refs[".module.source.lean"]["sha256"], "ACTUAL_SOURCE")
    actual_command = subject.get("actual_command")
    if scoped:
        scoped.check_before(root, row, job, data, refs, actual_command)
    else:
        need(type(actual_command) is list and len(actual_command) == 3
             and actual_command[1:] == command[1:], "ACTUAL_COMMAND")
    pid = m.get("child_pid")
    identity = m.get("child_creation_identity")
    api._ordinary_lean_native(identity, pid, actual_command[0],
        m.get("child_start_observed_before_utc"), m.get("child_start_observed_after_utc"),
        m.get("child_exit_observed_after_utc"), m.get("finished_at_utc"))
    launch = data[".ordinary.launch.json"]
    need(launch == {
        "schema": api.ORDINARY_LEAN_LAUNCH_SCHEMA, "subject_sha256": subject_sha,
        "child_pid": pid, "child_creation_identity": identity,
        "popen_before_utc": m["child_start_observed_before_utc"],
        "popen_after_utc": m["child_start_observed_after_utc"],
        "supervisor_pid": row["pid"]}, "ORIGINAL_CHILD_LAUNCH")
    wait = data[".ordinary.wait.json"]
    need(wait == {
        "schema": api.ORDINARY_LEAN_WAIT_SCHEMA, "subject_sha256": subject_sha,
        "child_pid": pid, "creation_filetime_100ns": identity["creation_filetime_100ns"],
        "actual_child_exit_code": FAILURE_RC, "basis": "ORIGINAL_POPEN_WAIT",
        "returncode_kind": "ACTUAL_CHILD_EXIT", "supervisor_pid": row["pid"]}
        and type(wait["creation_filetime_100ns"]) is int
        and type(wait["actual_child_exit_code"]) is int, "ORIGINAL_NONZERO_WAIT")
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == str(FAILURE_RC).encode("ascii"),
         "ORIGINAL_ATOMIC_RC")
    for key, suffix in (("original_wait", ".ordinary.wait.json"),
                        ("launch", ".ordinary.launch.json"),
                        ("stdout", ".stdout"), ("stderr", ".stderr")):
        need(m.get(key) == refs[suffix], "METADATA_REFERENCE_" + key)
    need(subject.get("module_before") == refs[".module.before.json"],
         "ORIGINAL_MODULE_BEFORE")
    context = data[".ordinary.context.json"]
    supervisor = data[".ordinary.supervisor.launch.json"]
    controller = data[".ordinary.controller.json"]
    handoff = data[".ordinary.handoff.json"]
    need(context.get("schema") == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2"
         and context.get("job") == job
         and context.get("inputs_before") == inputs[:-1]
         and context.get("wait_sync") is False
         and context.get("observation_grant_sha256") is None
         and Path(context.get("cwd", "")).resolve() == root, "ORIGINAL_CONTEXT")
    scmd = context.get("supervisor_command")
    need(type(scmd) is list and len(scmd) == 7
         and Path(scmd[1]).resolve() == root / "tools/coordinator/build_runner.py"
         and Path(scmd[2]).resolve() == exit_path
         and json.loads(scmd[3]) == command
         and scmd[4:6] == ["MAIN_CANONICAL_BUILDER", api.ORDINARY_LEAN_MODE]
         and json.loads(scmd[6]) == job, "SUPERVISOR_COMMAND")
    need(supervisor.get("schema") == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2"
         and supervisor.get("context_sha256") == refs[".ordinary.context.json"]["sha256"]
         and supervisor.get("supervisor_pid") == row["pid"], "SUPERVISOR_BINDING")
    api._ordinary_lean_native(supervisor.get("native_identity"), row["pid"], scmd[0],
        supervisor.get("popen_before_utc"), supervisor.get("popen_after_utc"))
    need(controller.get("schema") == "ORDINARY_LEAN_CONTROLLER_RESULT_V2"
         and controller.get("state") == "HANDED_OFF"
         and controller.get("errors") == []
         and controller.get("job") == job
         and controller.get("inputs_after") == inputs[:-1]
         and controller.get("context") == refs[".ordinary.context.json"]
         and controller.get("launch") == refs[".ordinary.supervisor.launch.json"]
         and controller.get("handoff") == refs[".ordinary.handoff.json"]
         and controller.get("supervisor_pid") == row["pid"]
         and controller.get("supervisor_creation_identity") == supervisor["native_identity"]
         and controller.get("pid_committed") is True
         and controller.get("original_wait") is None
         and controller.get("actual_supervisor_exit_code") is None
         and controller.get("resource_quiescence_qualified") is False
         and controller.get("runtime_qualified") is False, "ORIGINAL_HANDOFF_CONTROLLER")
    need(handoff.get("schema") == "ORDINARY_LEAN_ASYNC_HANDOFF_V2"
         and handoff.get("context_sha256") == refs[".ordinary.context.json"]["sha256"]
         and handoff.get("supervisor_launch") == refs[".ordinary.supervisor.launch.json"]
         and handoff.get("supervisor_pid") == row["pid"]
         and handoff.get("pid_commit") == "COMMITTED"
         and handoff.get("ownership") == ("RUNNER_OWNS_NATIVE_LEAN_HEAD" if scoped else "RUNNER_OWNS_LAKE_HEAD")
         and handoff.get("supervisor_exit_observed") is False, "ORIGINAL_ASYNC_HANDOFF")
    roots = _original_resource_members(row, data, inputs, bid, subject_sha, pid, scoped)
    return {"actual_child_exit_code": FAILURE_RC, "subject_sha256": subject_sha,
            "child_pid": pid, "child_creation_filetime_decimal": str(identity["creation_filetime_100ns"]),
            "supervisor_creation_filetime_decimal":
                str(supervisor["native_identity"]["creation_filetime_100ns"]),
            "recorded_member_pids_not_complete_lifecycle": sorted(roots),
            "original_finished_at_utc": m["finished_at_utc"], "inputs": inputs}


def observe_absence_twice(root, row, roots):
    observations = []
    for _ in range(2):
        value = resources._main_killed_workload_absence(root, row, additional_roots=tuple(roots))
        need(type(value) is dict and value.get("descendant_roots") == sorted(roots),
             "CURRENT_WORKLOAD_ABSENCE_UNAVAILABLE")
        observations.append({"at_utc": datetime.now(timezone.utc).isoformat(), **value})
    return observations


def cmd_recover_incomplete_ordinary_resources(args):
    require_main_actor = _static_core.require_main_actor; emit = _static_core.emit; emit_err = _static_core.emit_err; now_iso = _static_core.now_iso
    connect = _static_store.connect; begin_immediate = _static_store.begin_immediate; rollback = _static_store.rollback; emit_event = _static_store.emit_event
    if not require_main_actor(args, "ordinary_incomplete_resource_recovery"):
        return 1
    root = Path(args.root).resolve()
    conn = None
    try:
        request, request_ref, bid, implementation, base_paths, scoped_paths, paths = _read_recovery_request(
            root, args)
        conn = connect(Path(args.db), root)
        begin_immediate(conn)
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        need(row is not None and api._ordinary_lean_digest(dict(row))
             == request.get("expected_row_sha256"), "EXACT_LIVE_ROW")
        scoped = None
        if row["build_kind"] == "LEAN_FRESH_ARTIFACT":
            need(paths == scoped_paths, "SCOPED_IMPLEMENTATION_REFS")
            scoped = _static_scoped_resource_failure_recovery_r12
            need(Path(scoped.__file__).resolve() == root / "tools/coordinator/scoped_resource_failure_recovery_r12.py",
                 "INSTALLED_SCOPED_ORIGIN")
        else:
            need(paths == base_paths, "IMPLEMENTATION_REFS")
        auth = conn.execute("SELECT * FROM events WHERE event_id=?",
                            (args.authorization_event,)).fetchone()
        need(auth is not None and auth["event_type"] == "PROGRESS"
             and auth["agent"] == "main" and auth["build_id"] == bid
             and auth["task_id"] == row["task_id"] and auth["run_id"] == row["run_id"],
             "MAIN_AUTHORIZATION_EVENT")
        authorization = api._ordinary_lean_json(auth["payload"])
        need(authorization.get("kind") == AUTH_KIND
             and authorization.get("request") == request_ref
             and authorization.get("scope") == request["scope"]
             and authorization.get("no_pass_or_historical_quiescence") is True,
             "EXACT_AUTHORIZATION")
        active = list(conn.execute("SELECT build_id FROM builds WHERE state='RUNNING'"))
        need(len(active) == 1 and active[0]["build_id"] == bid, "SOLE_RUNNING_BUILD")
        events = list(conn.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (bid,)))
        need(not any(e["event_type"] in {"BUILD_PASS", "BUILD_FAIL"} for e in events),
             "NO_PRIOR_TERMINAL_EVENT")
        need(not any(RESULT_KIND in str(e["payload"]) for e in events), "NO_REPLAY")
        granted = [e for e in events if e["event_type"] == "BUILD_GRANTED"]
        need(len(granted) == 1, "ONE_ORIGINAL_GRANT")
        grant = api._ordinary_lean_json(granted[0]["payload"])
        need(grant.get("class") == "B2" and grant.get("tokens") == 1
             and grant.get("drain") is True, "ORIGINAL_GRANT")
        original_row = dict(row)
        data, refs, raw = load_originals(root, bid, request.get("original_refs"), scoped=bool(scoped))
        paid = validate_original_payload(root, row, data, refs, raw, scoped=scoped)
        if scoped:
            scoped_evidence = scoped.authority(root, conn, row, data, granted[0], events)
        for binding in paid["inputs"]:
            read_bound(root, binding)
        need(build_terminal.terminal_observation(root, row, FAILURE_RC)["terminal"] is False,
             "ORIGINAL_STRICT_TERMINAL_MUST_REMAIN_UNQUALIFIED")
        receipt = owned_native_records._original_build_lock_receipt(conn, row)
        need(receipt is not None and receipt == grant.get("resource_lock_receipt"),
             "ORIGINAL_LOCK_RECEIPT")
        if scoped:
            scoped.native.check_lock(root, bid, receipt)
        lock_path = lean_resource_lock.build_lock_path(root)
        lock_raw, lock_ref = api._ordinary_lean_read(root, lock_path, 256)
        need(lock_raw == ("BUILD:" + bid + ":B2").encode("ascii"), "ORIGINAL_LOCK_HOLDER")
        observations = observe_absence_twice(
            root, row, paid["recorded_member_pids_not_complete_lifecycle"])
        need(dict(conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone())
             == original_row, "ROW_CHANGED")
        for binding in [*request["original_refs"], *paid["inputs"], *implementation, request_ref, lock_ref]:
            if scoped and binding == refs[".module.setup.json"]:
                read_bound(root, binding, 16 << 20)
            else:
                read_bound(root, binding)
        if scoped:
            rechecked = scoped.authority(root, conn, row, data, granted[0], events)
            time_field = "current_checked_before_settlement"
            need({k:v for k,v in rechecked.items() if k!=time_field} ==
                 {k:v for k,v in scoped_evidence.items() if k!=time_field}, "SCOPED_AUTHORITY_CHANGED")
            scoped_evidence["rechecked_before_release"] = rechecked[time_field]
            scoped.check_unpublished(root, row, data[".module.before.json"])
            scoped.native.check_lock(root, bid, receipt)
        need(build_resources.release_lean_resource_lock(root, receipt)
             and not os.path.lexists(lock_path), "EXACT_LOCK_RELEASE_FAILED")
        settled_at = now_iso()
        changed = conn.execute(
            "UPDATE builds SET state='FAILED', tokens=0, finished_at=?, exit_code=? "
            "WHERE build_id=? AND state='RUNNING' AND exit_code IS NULL AND tokens=1 AND pid=?",
            (settled_at, FAILURE_RC, bid, row["pid"])).rowcount
        need(changed == 1, "FAILURE_CAS")
        payload = {
            "kind": RESULT_KIND, "authorization_event_id": args.authorization_event,
            "request": request_ref, "implementation_refs": implementation,
            "original_evidence_refs": request["original_refs"],
            "original_row_sha256": request["expected_row_sha256"],
            "state": "FAILED", "exit_code": FAILURE_RC, "tokens": 0,
            "failure_class": "ENV_RESOURCE_FAILURE", "resource_reason": "PHYSICAL_RESERVE",
            "original_head_wait_observed": True, "original_wait": refs[".ordinary.wait.json"],
            "actual_process_exit_code": FAILURE_RC, "actual_process_kind": ("ORIGINAL_PINNED_LEAN_HEAD" if scoped else "ORIGINAL_LAKE_HEAD"),
            "original_resource_errors": data[".resources.json"]["errors"],
            "original_metadata_errors": data[".metadata.json"]["errors"],
            "resource_quiescence_qualified": False, "historical_descendant_completeness": False,
            "execution_observed": False, "runtime_qualified": False, "baseline_qualified": False,
            "proof_kind": "NONE", "build_pass_issued": False, "negative_cache_changed": False,
            "original_evidence_changed": False, "processes_terminated": 0,
            "resource_lock_receipt": receipt, "resource_lock_released": True,
            "current_workload_absence_observations": observations,
            "recovery_scope": "CURRENT_WORKLOAD_ABSENCE_FOR_FAILURE_ACCOUNTING_ONLY",
            "recorded_identity_and_timing": {k: v for k, v in paid.items() if k != "inputs"},
            "original_inputs_still_current": True,
            "ordinary_validator_unchanged_and_still_refuses_original": True,
        }
        if scoped:
            payload.update(scoped_failure_authority=scoped_evidence, original_owned_descendants_quiescent=True)
        emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"],
                   build_id=bid, agent="main", payload=payload, root=root)
        event_id = conn.execute(
            "SELECT MAX(event_id) AS n FROM events WHERE build_id=?", (bid,)).fetchone()["n"]
        conn.execute("COMMIT")
        emit("ORDINARY_RESOURCE_FAILURE_RECOVERED=" + bid)
        emit("STATE=FAILED")
        emit("ACTUAL_CHILD_EXIT_CODE=" + str(FAILURE_RC))
        emit("RECOVERY_EVENT_ID=" + str(event_id))
        emit("ORIGINAL_RESOURCE_QUALIFIED=FALSE")
        emit("BUILD_PASS_ISSUED=FALSE")
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        if conn is not None:
            rollback(conn)
        emit_err(str(exc))
        return 1
    finally:
        if conn is not None:
            conn.close()
