"""Exact failure-only settlement for the CarrierV3 V4 B2 pre-Job resource refusal.

No child exit, Job-empty observation, native PASS or mathematical PASS is
manufactured. Original sidecars and existing published artifacts are untouched.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
import sqlite3

import build_runner as api
import build_resources as resources
import lean_resource_lock as locks
import owned_native_records as records
import leaf_compilation_evidence as evidence
from core import emit, emit_err, now_iso, require_main_actor
from store import begin_immediate, connect, connect_read_only, emit_event, rollback

BID = "B-20261206T111804Z-ce2f921e"
TASK = "TASK-FRONTIER-20261205-R122-P02-R140-LEAF-PROOF-HELPER-CARRIER-V3-R152-A1"
RUN = "R152-HELPER-CARRIER-V3-BODY-20261206-A1"
ROW_SHA = "1665fcaf3e27948d3734f638e826214bb9b50f511611cce77f145d2ebbf75344"
GRANT = (74700, '3fec76118f7cc270f59b9e4f44075f189520acba1a14046605aad9a400fe85ec')
MODULE = "tools/coordinator/prejob_refusal_carrier_v3_02_r152.py"
COMMAND = "build-recover-prejob-carrier-v3-02-r152"
SCOPE = "FAILED_PREJOB_ACCOUNTING_AND_CURRENT_ABSENCE_ONLY"
AUTH = "MAIN_AUTHORIZE_R152_CARRIER_V3_02_PREJOB_REFUSAL_V1"
PREP = "MAIN_PREPARED_R152_CARRIER_V3_02_PREJOB_REFUSAL_V1"
DONE = "MAIN_RETIRED_R152_CARRIER_V3_02_PREJOB_REFUSAL_V1"
FAIL = "R152_CARRIER_V3_02_PREJOB_REFUSAL_FAILED_ACCOUNTING_V1"
PREFIX = ".coord/build_exit/" + BID
TABLE = (
    ('.explicit.before.json', 3312, '5681149299dfc9f2b45d181ee4e20c873c5c02b6cd98f38b07dd784d5ebc48e5'),
    ('.explicit.source.lean', 337544, '22c12ce37fbbff8791e6630308fe029bb6bfa5207b1e174b2f093f5e73c8e642'),
    ('.metadata.json', 16169, '76de7e44440edc3a059f865339a8b5779f3c555e03a0f8b836ee87422010c049'),
    ('.ordinary.context.json', 19018, 'e68e19e67c9b7e3f3126019fb948294670bb3cf554dbc08b42e42865eb7d5022'),
    ('.ordinary.controller.json', 15476, '38fd838bc2bbd7052142131a3d77b4370552ced7067bf14fc847cbf46594a629'),
    ('.ordinary.controller.wait.json', 332, 'a1371d742ecd0313e4682050b0a668bdf79890d87c01038e35a10a2f841cdb4f'),
    ('.ordinary.pending-rc', 1, 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35'),
    ('.ordinary.supervisor.launch.json', 649, '7309eea3903e774b447ba64e6a3ca9c2f78cecb1fd9084ae7287284690dea227'),
    ('.owned.inputs.after.json', 9556, '235b0f38e450d0a7cec064fd005319065b94cfacaa79b1d10eaef486f7a2d2d5'),
    ('.owned.main.authority.json', 18803, '8902409fa174da7f1e092ec90323daf3c5a5ae50a4606cc5e43be6b547405d6d'),
    ('.owned.main.closure.json', 155, 'ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da'),
    ('.owned.terminal.json', 2378, '24c0f9f44599c2531945c2a0c0e6574bde78a5ab30a62702895699409218a241'),
    ('.rc', 1, 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35'),
    ('.stderr', 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    ('.stdout', 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    ('.supervisor.stderr', 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    ('.supervisor.stdout', 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
)
REFS = {s: {"path": PREFIX + s, "bytes": n, "sha256": h} for s, n, h in TABLE}
GUARDS = {'tools/coordinator/arch2_job_members.py': '1a09f25c87a9241e49b620a853b5398475032d0da01f7b36540f4ae3597d05ac', 'tools/coordinator/build_resource_native.py': '59c61c396aa0a388c151992c7aecabec4b73ab11811192ab81b6fa395ff98426', 'tools/coordinator/build_runner.py': 'a4c3446640920301ef19536992ce9f95e3c7ab30da0ad9f8cf281fe4f047f4d5', 'tools/coordinator/leaf_compilation_evidence.py': '7136c68d501f5fae5769d6523b92aab64e6beb07cec7b87a933ebc3202ace622', 'tools/coordinator/owned_job_controller.py': 'bda448be80065040314495264b6c7aa6a2646858d6202d365e9414959f93a19f', 'tools/coordinator/owned_job_production_backend.py': '7af0564f4b9fb0fde27acdbc96cc4e9b648c0fb896d8e5ec38f44a23f12c3940', 'tools/coordinator/owned_job_production_protocol.py': '44d73deffacfeb79cdaba3a97665acd06d37a148ab6d009e9d65e639ae193ce4'}
FALSE_FACTS = {
    "actual_child_exit_code": None, "actual_supervisor_exit_code": 2,
    "historical_verified_empty": False, "resource_quiescence_qualified": False,
    "runtime_qualified": False, "baseline_qualified": False,
    "mathematical_pass": False, "proof_kind": "NONE",
    "negative_cache_changed": False, "original_evidence_changed": False,
}
digest = api._ordinary_lean_digest


def need(ok, reason):
    if not ok:
        raise ValueError("PREJOB_REFUSAL_CARRIER_V3_02_R152:" + reason)


def bound(root, ref):
    raw, actual = api._ordinary_lean_read(root, root / ref["path"], 8 << 20)
    need(actual == ref, "CHANGED:" + ref["path"])
    return raw


def check_order(runner_source, leaf_source, backend_source, controller_source):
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
         "GUARD_NOT_BEFORE_WORKLOAD")
    leaf = leaf_source.split("def prepare(", 1)[1].split("\ndef finish(", 1)[0]
    need(leaf.index('"PUBLISHED_TARGET_ALREADY_EXISTS"') <
         leaf.index("snapshot = persist("), "GUARD_NOT_BEFORE_LEAF_SNAPSHOT")
    backend = backend_source.split("def prepare_production(", 1)[1].split(
        "\ndef launch_production_suspended(", 1)[0]
    need(backend.index('"PRODUCTION_RESOURCE_PRECHECK"') <
         backend.index("super().prepare_named("), "PRECHECK_NOT_BEFORE_JOB")
    controller = controller_source.split("def prepare_named(", 1)[1]
    need("self.k.CreateJobObjectW(" in controller, "JOB_CREATION_CAUSAL_SOURCE")


def semantic(root, data, raw, refs, expected_job):
    c = data[".ordinary.controller.json"]
    x = data[".ordinary.context.json"]
    launch = data[".ordinary.supervisor.launch.json"]
    wait = data[".ordinary.controller.wait.json"]
    closure = data[".owned.main.closure.json"]
    need(c["job"] == x["job"] == expected_job, "ORIGINAL_JOB")
    need(x["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3" and
         x["wait_sync"] is True and Path(x["cwd"]).resolve() == root and
         c["inputs_after"] == x["inputs_before"], "CONTEXT")
    need(c["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V3" and
         c["state"] == "WAITED" and c["popen_entered"] is True and
         c["pid_committed"] is True and c["supervisor_pid"] == 20444 and
         type(c["actual_supervisor_exit_code"]) is int and
         c["actual_supervisor_exit_code"] == 2 and
         c["resource_terminal"] is None and c["build_observation"] is None and
         c["runtime_qualified"] is False and c["baseline_qualified"] is False and
         c["resource_quiescence_qualified"] is False, "WAITED_SUPERVISOR_ONLY")
    need(c["errors"] == [{
        "exception": "ValueError",
        "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
        "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}], "EXACT_SECONDARY_ERROR")
    need(c["context"] == refs[".ordinary.context.json"] and
         c["launch"] == refs[".ordinary.supervisor.launch.json"] and
         c["original_wait"] == refs[".ordinary.controller.wait.json"], "CROSS_REFS")
    identity = launch["native_identity"]
    need(launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3" and
         launch["supervisor_pid"] == 20444 and
         identity == c["supervisor_creation_identity"] and
         identity["creation_filetime_100ns"] == 134410295458810262 and
         launch["context_sha256"] == refs[".ordinary.context.json"]["sha256"],
         "ORIGINAL_CREATION")
    api._ordinary_lean_native(
        identity, 20444, x["supervisor_command"][0],
        launch["popen_before_utc"], launch["popen_after_utc"])
    need(wait == {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": refs[".ordinary.context.json"]["sha256"],
        "supervisor_pid": 20444, "creation_filetime_100ns": 134410295458810262,
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT"},
        "ORIGINAL_WAIT")
    owned = c["owned_job"]
    need(owned["phase"] == "WAITING_JOB" and owned["peer_closed"] is True and
         all(owned[k] is None for k in (
             "go", "job_offer_sha256", "launch_offer_sha256", "main_ack",
             "main_custody", "main_empty_custody", "main_job_held",
             "main_job_offer", "main_leaf_wait", "runner_terminal")),
         "WORKLOAD_CUSTODY_OR_LAUNCH_PRESENT")
    need(owned["main_closure"] == refs[".owned.main.closure.json"] and
         closure == {"schema": "OWNED_JOB_MAIN_CLOSURE_V1",
                     "actual_supervisor_exit_code": 2,
                     "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY",
                     "verified_empty": False}, "HISTORICAL_FALSE_CHANGED")
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == b"2" and
         raw[".supervisor.stdout"] == b"", "EXACT_RC")
    prejob_metadata(root, data, raw, refs, expected_job)


def prejob_metadata(root, data, raw, refs, job):
    """Additional V4 B2 evidence; no B1/native-reader guard is changed."""
    x = data[".ordinary.context.json"]
    c = data[".ordinary.controller.json"]
    m = data[".metadata.json"]
    profile = x["command_profile"]
    need(job["build_id"] == BID and job["task_id"] == TASK and job["run_id"] == RUN
         and job["build_kind"] == "LAKE_MODULE" and job["class"] == "B2"
         and profile["schema"] == "LEAN_EXPLICIT_SETUP_COMMAND_V1"
         and profile["build_id"] == BID and profile["build_kind"] == "LAKE_MODULE"
         and profile["target"] == job["validated_target"]
         and profile["source"]["sha256"] == job["source_fingerprint"], "EXACT_B2_PROFILE")
    need(c["handoff"] is None and c["leaf_publication"] is None
         and c["teardown"] == {"job_handles_closed": True, "input_guard_closed": True},
         "NO_PUBLICATION_OR_UNCLOSED_TEARDOWN")
    before = data[".explicit.before.json"]
    need(before == {
        "schema": "LEAN_EXPLICIT_SETUP_BEFORE_V1", "job": job, "profile": profile,
        "source_snapshot": refs[".explicit.source.lean"],
        "published_before": {part: {"state": "ABSENT", "path": path}
                             for part, path in profile["published_paths"].items()},
        "observation_origin": "RUNNER_BEFORE_ORIGINAL_CREATEPROCESS",
        "caller_absence_claim_accepted": False}, "EXACT_B2_BEFORE_SNAPSHOT")
    snapshot = refs[".explicit.source.lean"]
    need(len(raw[".explicit.source.lean"]) == profile["source"]["bytes"]
         and snapshot["bytes"] == profile["source"]["bytes"]
         and snapshot["sha256"] == profile["source"]["sha256"], "SOURCE_SNAPSHOT_BINDING")
    need(set(profile["output_paths"]) == set(profile["published_paths"]) == {"olean"}
         and profile["output_paths"]["olean"] ==
             ".coord/leaf_artifacts/" + BID + "/FinitePGroups/FrontierR4/P02ProofHelperCarrierV3.olean"
         and profile["published_paths"]["olean"] ==
             ".lake/build/lib/lean/FinitePGroups/FrontierR4/P02ProofHelperCarrierV3.olean",
         "EXACT_OUTPUT_PATHS")
    need(x["input_profile"] == "OWNED_LEAN_PRODUCER_INPUTS_V10", "INPUT_PROFILE")
    subject = {
        "schema": "ORDINARY_LEAN_COMMAND_SUBJECT_V3", "mode": "BUILD_RUNNER_ORDINARY_LEAN_V3",
        "metadata_schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4", "job": job,
        "canonical_command": job["command"], "actual_command": profile["actual_command"],
        "cwd": str(root), "supervisor_pid": 20444, "lean_num_threads": "1",
        "exit_path": refs[".rc"]["path"],
        "paths": {key: PREFIX + suffix for key, suffix in (
            ("stdout", ".stdout"), ("stderr", ".stderr"), ("metadata", ".metadata.json"),
            ("launch", ".ordinary.launch.json"), ("wait", ".ordinary.wait.json"))},
        "inputs_before": x["inputs_before"], "input_profile": x["input_profile"],
        "certification_inputs": x["certification_inputs"], "command_profile": profile,
        "module_before": refs[".explicit.before.json"]}
    need(m["subject"] == subject and m["subject_sha256"] == digest(subject), "EXACT_B2_SUBJECT")
    error = [{"exception": "Refused", "message": "PRODUCTION_RESOURCE_PRECHECK",
              "stage": "OWNED_START_ACK_GO_OR_WAIT"}]
    chain = {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1", **dict.fromkeys((
        "job_offer", "launch_offer", "main_job_held", "main_ack", "go_intent",
        "go_return", "native_wait", "head_close", "main_head_closed", "resources"))}
    expected = {
        "schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4", "state": "NOT_STARTED",
        "subject": subject, "subject_sha256": digest(subject),
        **dict.fromkeys(("child_pid", "child_creation_identity", "child_returncode",
            "original_wait", "launch", "child_start_observed_before_utc",
            "child_start_observed_after_utc", "child_exit_observed_after_utc",
            "build_observation", "module_artifacts")),
        "returncode_kind": "UNKNOWN", "returncode": 2,
        "stdout": refs[".stdout"], "stderr": refs[".stderr"],
        "inputs_after_ref": refs[".owned.inputs.after.json"],
        "finished_at_utc": m["finished_at_utc"], "wait_timeout_count": 0, "errors": error,
        "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
        "resource_quiescence_qualified": False, "runtime_qualified": False,
        "baseline_qualified": False, "owned_job": dict(chain, terminal=refs[".owned.terminal.json"])}
    need(m == expected, "EXACT_NOT_STARTED_METADATA")
    need(data[".owned.inputs.after.json"] == {
        "schema": "OWNED_LEAN_INPUTS_AFTER_V1", "build_id": BID,
        "subject_sha256": digest(subject), "original_wait": None,
        "inputs_after": x["inputs_before"]}, "EXACT_AFTER_INPUTS")
    need(data[".owned.terminal.json"] == {
        "schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": job,
        "subject_sha256": digest(subject), "actual_child_exit_code": None,
        "original_wait": None, "owner": None, "resource_ownership": None,
        "final_job_state": None, "head_handles_closed": [], "verified_empty": False,
        "chain": chain, "errors": error, "finished_at_utc": m["finished_at_utc"],
        "outputs": {"stdout": refs[".stdout"], "stderr": refs[".stderr"]}},
        "EXACT_PREJOB_TERMINAL")
    need(all(raw[s] == b"" for s in
             (".stdout", ".stderr", ".supervisor.stdout", ".supervisor.stderr")),
         "NONEMPTY_REFUSAL_OUTPUT")
    authority = data[".owned.main.authority.json"]
    projected_grant = dict(authority["grant"])
    # The immutable prelaunch receipt omits only object_id; the database export is whole.
    projected_grant["object_id"] = ""
    need(projected_grant["event_id"] == GRANT[0] and digest(projected_grant) == GRANT[1],
         "ORIGINAL_AUTHORITY_GRANT")
    lock = json.loads(projected_grant["payload"])["resource_lock_receipt"]
    need(authority["schema"] == "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1"
         and authority["job"] == job and authority["authority"]["inputs"] == x["inputs_before"]
         and records.ordinary_job_context(authority["authority"]["build"]) == job
         and authority["authority"]["build"]["pid"] is None
         and authority["authority"]["build"]["state"] == "RUNNING"
         and authority["authority"]["build"]["tokens"] == 1
         and authority["authority"]["build"]["exit_code"] is None
         and authority["authority"]["original_lock"] == x["original_lock"] == lock
         and authority["authority"]["owner"] == x["owner"]
         and x["prelaunch_authority"] == refs[".owned.main.authority.json"],
         "ORIGINAL_AUTHORITY_BINDING")


def current_unpublished(root, data):
    """Only current settlement; never reinterpret a later valid publication as history."""
    profile = data[".ordinary.context.json"]["command_profile"]
    for relative in (*profile["output_paths"].values(), *profile["published_paths"].values()):
        path = root / relative
        need(path.is_relative_to(root) and path.resolve() == path
             and not any(p.is_symlink() for p in (path, *path.parents))
             and not os.path.lexists(path), "UNEXPECTED_CURRENT_OUTPUT:" + relative)




def originals(root, job, *, current_inputs):
    actual = {p.name[len(BID):] for p in (root / ".coord/build_exit").glob(BID + ".*")}
    need(actual == set(REFS), "LATE_OR_MISSING_SIDECAR")
    raw = {s: bound(root, ref) for s, ref in REFS.items()}
    data = {s: json.loads(b) for s, b in raw.items() if s.endswith(".json")}
    need(os.path.samefile(root / REFS[".rc"]["path"],
                         root / REFS[".ordinary.pending-rc"]["path"]), "RC_INODE")
    semantic(root, data, raw, REFS, job)
    sources = {}
    for ref in data[".ordinary.context.json"]["inputs_before"]:
        if current_inputs or ref["path"] in GUARDS:
            body = bound(root, ref)
            if ref["path"] in GUARDS:
                need(ref["sha256"] == GUARDS[ref["path"]], "CAUSAL_SOURCE_SHA")
                sources[ref["path"]] = body.decode("utf-8")
    need(set(sources) == set(GUARDS), "CAUSAL_SOURCES_MISSING")
    check_order(sources["tools/coordinator/build_runner.py"],
                sources["tools/coordinator/leaf_compilation_evidence.py"],
                sources["tools/coordinator/owned_job_production_backend.py"],
                sources["tools/coordinator/owned_job_controller.py"])
    if current_inputs:
        current_unpublished(root, data)
    return data


IMPLEMENTATIONS = (MODULE, "tools/coordinator/main_cli.py",
                   "tools/coordinator/resume_readiness.py")
READINESS_FIELDS = {"build_id", "task_id", "run_id", "lease_id", "worker_id", "state",
                    "tokens", "pid", "exit_code", "started_at", "finished_at"}


def authorization_fields(implementations):
    need(type(implementations) is list and len(implementations) == len(IMPLEMENTATIONS) and
         [ref["path"] for ref in implementations] == list(IMPLEMENTATIONS) and
         all(api._ordinary_lean_ref(ref) for ref in implementations), "IMPLEMENTATION_REFS")
    return {"kind": AUTH, "scope": SCOPE, "build_id": BID,
            "original_row_sha256": ROW_SHA, "original_refs_sha256": digest(REFS),
            "original_grant_event": GRANT[0], "original_grant_sha256": GRANT[1],
            "implementation_refs": implementations,
            "no_pass_or_historical_quiescence": True}


def authorization_payload(root):
    return authorization_fields([
        api._ordinary_lean_read(root, root / name, 1 << 20)[1]
        for name in IMPLEMENTATIONS])


def snapshot_reference(ref):
    return dict(ref, path=".coord/fresh_artifacts/" + BID +
                "/prejob-recovery-sources/" + Path(ref["path"]).name + ".source")


def freeze_implementations(root, payload):
    snapshots = []
    for ref in payload["implementation_refs"]:
        raw = bound(root, ref)
        snapshot = snapshot_reference(ref)
        path = root / snapshot["path"]
        need(path.resolve() == path and not any(p.is_symlink() for p in (path, *path.parents)),
             "PLAIN_SNAPSHOT_PATH")
        path.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(path):
            need(evidence.persist(root, path, raw, raw=True) == snapshot, "SNAPSHOT_COPY")
        need(bound(root, snapshot) == raw, "SNAPSHOT_BYTES")
        snapshots.append({"implementation": ref, "snapshot": snapshot})
    return snapshots


def historical_authorization_payload(root, prepared, auth):
    payload = json.loads(auth["payload"])
    expected = authorization_fields(payload["implementation_refs"])
    need(payload == expected, "HISTORICAL_AUTHORIZATION")
    snapshots = prepared[1]["implementation_snapshots"]
    need(type(snapshots) is list and len(snapshots) == len(IMPLEMENTATIONS), "SNAPSHOT_SET")
    for pair, ref in zip(snapshots, payload["implementation_refs"]):
        need(pair == {"implementation": ref, "snapshot": snapshot_reference(ref)},
             "SNAPSHOT_BINDING")
        bound(root, pair["snapshot"])
    return expected


def check_observed_row(row, current):
    observed = dict(row)
    need(set(observed) in (set(current), READINESS_FIELDS) and
         all(current[key] == value for key, value in observed.items()), "OBSERVED_ROW_DRIFT")


def check_authorization(event, expected):
    need(event is not None and event["event_type"] == "PROGRESS" and
         event["agent"] == "main" and event["build_id"] == BID and
         event["task_id"] == TASK and event["run_id"] == RUN and
         type(event["event_id"]) is int and event["event_id"] > GRANT[0] and
         json.loads(event["payload"]) == expected, "MAIN_AUTHORIZATION")


def one_event(conn, kind):
    found = []
    for e in conn.execute("SELECT * FROM events WHERE build_id=?", (BID,)):
        try:
            value = json.loads(e["payload"])
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict) and value.get("kind") == kind:
            need(e["agent"] == "main" and e["task_id"] == TASK and
                 e["run_id"] == RUN, "EVENT_OWNER")
            found.append((dict(e), value))
    need(len(found) <= 1, "DUPLICATE_EVENT:" + kind)
    return found[0] if found else None


def failed_row(original, settled_at):
    return dict(original, state="FAILED", tokens=0, exit_code=None,
                finished_at=settled_at)


def row_state(conn, prepared):
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None, "MISSING_BUILD")
    current = dict(current)
    original = prepared[1]["original_row"] if prepared else current
    need(digest(original) == ROW_SHA, "ORIGINAL_ROW_SHA")
    expected = failed_row(original, prepared[1]["settled_at"]) if prepared else original
    need(current == expected, "LIVE_ROW_CHANGED")
    return current, original


def cas_failed(conn, original, settled_at):
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None and dict(current) == original, "ROW_CAS")
    changed = conn.execute(
        "UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=NULL "
        "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=?",
        (settled_at, BID, original["pid"])).rowcount
    need(changed == 1, "FAILURE_CAS")


def original_receipt(conn, original):
    grants = list(conn.execute(
        "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'", (BID,)))
    need(len(grants) == 1 and grants[0]["event_id"] == GRANT[0] and
         digest(dict(grants[0])) == GRANT[1], "ORIGINAL_GRANT")
    receipt = records._original_build_lock_receipt(conn, original)
    need(receipt is not None and receipt["holder"] == "BUILD:" + BID + ":B2" and
         receipt["evidence_kind"] == "ACQUIRED_HANDLE", "ORIGINAL_LOCK")
    return receipt


def absence(root, original):
    result = []
    for _ in range(2):
        need(resources._terminal_lock_pid_state(20444) == "not_running",
             "SUPERVISOR_CURRENT_STATE_UNKNOWN")
        observation = resources._main_killed_workload_absence(
            root, original, additional_roots=(20444,))
        need(isinstance(observation, dict) and
             observation.get("descendant_roots") == [20444], "CURRENT_ABSENCE_UNKNOWN")
        result.append({"observed_at": now_iso(), **observation})
    return result


def check_prepared(prepared, auth, original, receipt):
    event, value = prepared
    need(event["event_type"] == "PROGRESS" and
         auth["event_id"] < event["event_id"] and
         value["authorization_event"] == auth["event_id"] and
         value["authorization_sha256"] == digest(dict(auth)) and
         value["original_row"] == original and value["original_lock"] == receipt and
         value["original_refs_sha256"] == digest(REFS) and
         value["scope"] == SCOPE and
         all(value[k] == v for k, v in FALSE_FACTS.items()), "PREPARATION_SEAL")


def check_failure(failure, prepared):
    need(failure is not None and failure[0]["event_type"] == "BUILD_FAIL" and
         prepared[0]["event_id"] < failure[0]["event_id"] and
         failure[1]["preparation_event"] == prepared[0]["event_id"] and
         all(failure[1][k] == v for k, v in FALSE_FACTS.items()), "FAILURE_RECEIPT")


def settled_evidence(conn, root, row):
    """Read-only, exact-incident exception; all other builds retain existing rules."""
    if row is None or row["build_id"] != BID:
        return None
    try:
        prepared, done = one_event(conn, PREP), one_event(conn, DONE)
        need(prepared is not None and done is not None, "NOT_SETTLED")
        current, original = row_state(conn, prepared)
        check_observed_row(row, current)
        auth = conn.execute("SELECT * FROM events WHERE event_id=?",
                            (prepared[1]["authorization_event"],)).fetchone()
        check_authorization(auth, historical_authorization_payload(root, prepared, auth))
        receipt = original_receipt(conn, original)
        check_prepared(prepared, auth, original, receipt)
        originals(root, records.ordinary_job_context(original), current_inputs=False)
        failure = one_event(conn, FAIL)
        check_failure(failure, prepared)
        event, value = done
        need(event["event_type"] == "PROGRESS" and
             failure[0]["event_id"] < event["event_id"] and
             value["resource_lock_retired"] is True and
             value["preparation_event"] == prepared[0]["event_id"] and
             value["preparation_sha256"] == digest(prepared[0]) and
             value["scope"] == SCOPE and
             all(value[k] == v for k, v in FALSE_FACTS.items()), "SETTLEMENT_SEAL")
        retired = locks.verify_retired_build_receipt(root, BID, receipt)
        need(api._ordinary_lean_read(root, retired, 256)[1] == value["retired_receipt"],
             "RETIRED_RECEIPT_CHANGED")
        return {"build_id": BID, "scope": SCOPE,
                "preparation_event": prepared[0]["event_id"],
                "settlement_event": event["event_id"],
                "settlement_event_sha256": digest(event),
                "retired_receipt": value["retired_receipt"], **FALSE_FACTS}
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error):
        return None


def cmd_recover_prejob_refusal(args):
    if not require_main_actor(args, "r152_carrier_v3_02_prejob_refusal_recovery"):
        return 1
    root, db = Path(args.root).resolve(), Path(args.db).resolve()
    conn = None
    try:
        need(Path(__file__).resolve() == root / MODULE and
             db == root / ".coord/state.sqlite", "INSTALLED_CANONICAL_ORIGIN")
        conn = connect_read_only(db) if args.phase == "inspect" else connect(db, root)
        prepared = one_event(conn, PREP)
        current, original = row_state(conn, prepared)
        data = originals(root, records.ordinary_job_context(original), current_inputs=True)
        receipt = original_receipt(conn, original)
        payload = authorization_payload(root)
        if args.phase == "inspect":
            emit("AUTHORIZATION_TASK=" + TASK)
            emit("AUTHORIZATION_RUN=" + RUN)
            emit("AUTHORIZATION_BUILD=" + BID)
            emit("AUTHORIZATION_PAYLOAD=" + json.dumps(payload, ensure_ascii=False, sort_keys=True))
            emit("SEAL_SHA256=" + digest(payload))
            return 0
        need(args.phase in {"prepare", "settle"} and
             args.seal_sha256 == digest(payload), "CURRENT_SEAL_REQUIRED")
        auth = conn.execute("SELECT * FROM events WHERE event_id=?",
                            (args.authorization_event,)).fetchone()
        check_authorization(auth, payload)
        if one_event(conn, DONE):
            need(settled_evidence(conn, root, current) is not None, "EXISTING_DONE_INVALID")
            emit("ALREADY_SETTLED=" + BID)
            return 0
        if prepared:
            check_prepared(prepared, auth, original, receipt)
            historical_authorization_payload(root, prepared, auth)
            check_failure(one_event(conn, FAIL), prepared)
        else:
            need(args.phase == "prepare", "PREPARE_REQUIRED")
        with locks.native_slot_transition(locks.build_lock_path(root)):
            observations = absence(root, original)
            active = [r[0] for r in conn.execute("SELECT build_id FROM builds WHERE state='RUNNING'")]
            need(active == ([] if prepared else [BID]), "OTHER_RUNNING_BUILD")
            if args.phase == "prepare" and prepared:
                emit("ALREADY_PREPARED=" + str(prepared[0]["event_id"]))
                return 0
            retired_path = locks._retired_path(root, BID)
            if not retired_path.exists():
                locks._verify_retirement_file(locks.build_lock_path(root), receipt)
            else:
                need(prepared is not None, "UNPREPARED_RETIRED_LOCK")
                locks.verify_retired_build_receipt(root, BID, receipt)
            snapshots = (prepared[1]["implementation_snapshots"] if prepared else
                         freeze_implementations(root, payload))
            # Recheck frozen sources and raw evidence before the short transaction.
            originals(root, records.ordinary_job_context(original), current_inputs=True)
            begin_immediate(conn)
            row_state(conn, prepared)
            check_authorization(conn.execute("SELECT * FROM events WHERE event_id=?",
                                (args.authorization_event,)).fetchone(), authorization_payload(root))
            if args.phase == "prepare":
                need(not any(e[0] in {"BUILD_PASS", "BUILD_FAIL"} for e in conn.execute(
                    "SELECT event_type FROM events WHERE build_id=?", (BID,))), "PRIOR_TERMINAL_EVENT")
                settled_at = now_iso()
                cas_failed(conn, original, settled_at)
                value = {"kind": PREP, "scope": SCOPE,
                         "authorization_event": auth["event_id"],
                         "authorization_sha256": digest(dict(auth)),
                         "original_row": original, "original_lock": receipt,
                         "implementation_snapshots": snapshots,
                         "original_refs_sha256": digest(REFS), "settled_at": settled_at,
                         "current_absence": observations, **FALSE_FACTS}
                eid = emit_event(conn, "PROGRESS", task_id=TASK, run_id=RUN, agent="main",
                                 build_id=BID, payload=value, root=root)
                emit_event(conn, "BUILD_FAIL", task_id=TASK, run_id=RUN, agent="main",
                           build_id=BID, root=root,
                           payload={"kind": FAIL, "preparation_event": eid,
                                    "failure_class": "RESOURCE",
                                    "reason": "PRODUCTION_RESOURCE_PRECHECK_BEFORE_JOB",
                                    "exit_code": None, "resource_lock_released": False,
                                    **FALSE_FACTS})
            else:
                # Preserve the original inode. Never synthesize a missing lock.
                if retired_path.exists():
                    retired = locks.verify_retired_build_receipt(root, BID, receipt)
                else:
                    retired_path.parent.mkdir(parents=True, exist_ok=True)
                    retired = locks.retire_build_for_main_adoption(root, BID, receipt)
                value = {"kind": DONE, "scope": SCOPE,
                         "preparation_event": prepared[0]["event_id"],
                         "preparation_sha256": digest(prepared[0]),
                         "retired_receipt": api._ordinary_lean_read(root, retired, 256)[1],
                         "current_absence": observations, "resource_lock_retired": True,
                         **FALSE_FACTS}
                eid = emit_event(conn, "PROGRESS", task_id=TASK, run_id=RUN, agent="main",
                                 build_id=BID, payload=value, root=root)
            conn.commit()
        emit(args.phase.upper() + "_EVENT=" + str(eid))
        emit("CHILD_EXIT=UNKNOWN;HISTORICAL_JOB_EMPTY=FALSE;MATHEMATICAL_PASS=FALSE")
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        if conn is not None and conn.in_transaction:
            rollback(conn)
        emit_err(str(exc))
        return 1
    finally:
        if conn is not None:
            conn.close()
