"""One sealed R131 supervisor failure: failed accounting and current absence only.

The original supervisor wait is real. No Lean head wait or resource receipt
exists. This command never qualifies that missing evidence, emits BUILD_PASS,
changes a cache, kills a process, or rewrites the original eight sidecars.
"""
from __future__ import annotations
import build_resource_native as resource_native

import build_terminal
import owned_native_records as native_records
from pathlib import Path
import json
import ntpath
import os
import re
import sqlite3
import subprocess

import build_runner as runner
import lean_resource_lock as locks
import ordinary_controller_loss_recovery as census
import scoped_leaf_producer_r12 as native
from core import now_iso, require_main_actor
from late_native_publication_r12 import canonical_database
from store import begin_immediate, connect, emit_event, rollback

# Validate the original broker at each actual recovery-consumption entry.

OWN = "work/session/R12-20261119/r131-native-supervisor-recovery"
BID = "B-20261124T080338Z-cbe2da90"
OTHER = "B-20261124T080345Z-577212eb"
TARGET = "FinitePGroups/FrontierR4/NonselfOriginalInnerNormCorrection.lean"
REPAIR = "TASK-FRONTIER-20261124-R122-P02-R131-NATIVE-SUPERVISOR-RECOVERY"
RUN = "R131-NATIVE-SUPERVISOR-RECOVERY-WORKER-01"
WORKER = "gpt6-astra-nativesupervisor"
COMMAND = "build-recover-native-supervisor-r131"
MODULE = "tools/coordinator/native_supervisor_failure_recovery_r131.py"
REQUEST = OWN + "/recovery_request02.json"
REQUEST_SCHEMA = "R131_NATIVE_SUPERVISOR_FAILURE_REQUEST_V1"
SCOPE = "FAILED_SUPERVISOR_ACCOUNTING_AND_CURRENT_ABSENCE_ONLY"
AUTH = "MAIN_AUTHORIZE_NATIVE_SUPERVISOR_FAILURE_R131_V1"
PREP = "MAIN_PREPARED_NATIVE_SUPERVISOR_FAILURE_R131_V1"
DONE = "MAIN_RETIRED_NATIVE_SUPERVISOR_FAILURE_R131_V1"
SNAPSHOT = {"path": OWN + "/main_original_failure_snapshot.json", "bytes": 166839,
            "sha256": "240fe31dabc25b589b127bb327c0a055ab2b1a70d682cb4b95395da9c7c9e27a"}
CARD = {"path": OWN + "/main_admit_operations.json", "bytes": 18025,
        "sha256": "d7873e2d1e8e6921e03bd347be89e64b54667cfc05f68538a54116cd6639a2be"}
RAW_ROWS = {"path": OWN + "/main_raw_build_rows01.json", "bytes": 21636,
            "sha256": "93a134f7c4682a3f5deeddec345c366f45eda9e0cd9d8040e91151bdf4646d69"}
DERIVED = {"CURRENT_EVIDENCE", "EXECUTABLE", "RECORD_CLASS"}
SUFFIXES = (".ordinary.context.json", ".ordinary.controller.json",
            ".ordinary.controller.wait.json", ".ordinary.pending-rc",
            ".ordinary.supervisor.launch.json", ".rc",
            ".supervisor.stderr", ".supervisor.stdout")
IMPLEMENTATIONS = (
    MODULE, "tools/coordinator/main_cli.py", "tools/coordinator/lean_resource_lock.py",
    "tools/coordinator/ordinary_controller_loss_recovery.py",
    "tools/coordinator/late_native_publication_r12.py",
    "tools/coordinator/science_native_registration_r131.py",
    "tools/coordinator/core.py", "tools/coordinator/store.py",
)
REQUEST_FIELDS = {"schema", "scope", "build_id", "repair_task_id", "repair_run_id",
                  "original_snapshot", "admitted_card", "raw_rows", "expected_row_sha256",
                  "original_refs", "original_inputs", "implementation_refs"}
DIGEST = runner._ordinary_lean_digest


import native_subject_registry as _static_native_subject_registry

def need(ok, reason):
    if not ok:
        raise ValueError("NATIVE_SUPERVISOR_RECOVERY_R131:" + reason)


def bound(root, ref, limit=2 << 20):
    need(runner._ordinary_lean_ref(ref), "REFERENCE_SCHEMA")
    raw, actual = runner._ordinary_lean_read(root, root / ref["path"], limit)
    need(actual == ref, "REFERENCE_CHANGED:" + ref["path"])
    return raw


def obj(raw):
    return runner._ordinary_lean_json(raw.decode("utf-8"))


def rows_from_capture(capture):
    """Only the explicit raw-row capture is used for SQL CAS."""
    need(type(capture) is dict and capture.get("schema") == "R131_MAIN_ORIGINAL_NATIVE_RAW_SQL_ROWS_V1"
         and capture.get("actor") == "main" and type(capture.get("raw_builds")) is dict,
         "RAW_ROW_CAPTURE_SCHEMA")
    return capture["raw_builds"]


def validate_raw_rows(snapshot, rows):
    need(set(rows) == {BID, OTHER} and set(snapshot["builds"]) == set(rows), "RAW_ROW_IDS")
    for bid in rows:
        official = snapshot["builds"][bid]
        need(type(rows[bid]) is dict and DERIVED.isdisjoint(rows[bid])
             and set(official) == set(rows[bid]) | DERIVED
             and {k: v for k, v in official.items() if k not in DERIVED} == rows[bid],
             "OFFICIAL_RAW_ROW_DIFFERENCE")
    return rows[BID]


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
         and request["admitted_card"] == CARD and request["raw_rows"] == RAW_ROWS,
         "EXACT_REQUEST_SCOPE")
    snapshot = obj(bound(root, SNAPSHOT))
    need(snapshot.get("schema") == "R131_MAIN_ORIGINAL_NATIVE_FAILURE_SNAPSHOT_V1"
         and snapshot.get("actor") == "main" and snapshot.get("rc_samefile") is True,
         "ORIGINAL_MAIN_SNAPSHOT")
    rows = rows_from_capture(obj(bound(root, request["raw_rows"])))
    original = validate_raw_rows(snapshot, rows)
    need(DIGEST(original) == request["expected_row_sha256"]
         and request["original_refs"] == snapshot["sidecars"], "REQUEST_ORIGINAL_BINDING")
    card = obj(bound(root, CARD))
    need(type(card) is list and len(card) == 1 and card[0]["op"] == "CREATE_FOLLOWUP_TASK"
         and card[0]["record"]["task_id"] == REPAIR, "ADMITTED_REPAIR_CARD")
    refs = request["implementation_refs"]
    need(type(refs) is list and tuple(r["path"] for r in refs) == IMPLEMENTATIONS,
         "IMPLEMENTATION_SET")
    for ref in refs:
        bound(root, ref)
    return request, request_ref, snapshot, rows, card[0]["record"]


def read_originals(root, request):
    refs = request["original_refs"]
    prefix = ".coord/build_exit/" + BID
    need(type(refs) is list and len(refs) == len(SUFFIXES)
         and {r["path"] for r in refs} == {prefix + s for s in SUFFIXES}, "EXACT_EIGHT_SIDECARS")
    actual = {p.name[len(BID):] for p in (root / ".coord/build_exit").glob(BID + ".*")}
    need(actual == set(SUFFIXES), "LATE_OR_MISSING_NATIVE_SIDECAR")
    by_suffix, raw, data = {}, {}, {}
    for ref in refs:
        suffix = ref["path"][len(prefix):]
        by_suffix[suffix] = ref
        raw[suffix] = bound(root, ref)
        if suffix.endswith(".json"):
            data[suffix] = obj(raw[suffix])
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == b"2"
         and os.path.samefile(root / (prefix + ".rc"), root / (prefix + ".ordinary.pending-rc")),
         "ORIGINAL_ATOMIC_SUPERVISOR_RC")
    need(raw[".supervisor.stdout"] == raw[".supervisor.stderr"] == b"", "ORIGINAL_EMPTY_SUPERVISOR_LOGS")
    return data, by_suffix


def validate_original_payload(root, row, request, data, refs):
    science = runner._science_native_grant_api()
    need(row["build_id"] == BID and row["validated_target"] == TARGET
         and row["state"] == "RUNNING" and row["exit_code"] is None and not row["finished_at"]
         and row["class"] == row["resource_class"] == "B2" and row["cost"] == row["tokens"] == 1
         and row["build_kind"] == "LEAN_FRESH_ARTIFACT" and row["plane"] == "BUILD"
         and row["pid"] == 1512 and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED", "ORIGINAL_RUNNING_ROW")
    context, controller, launch, wait = [data[s] for s in (
        ".ordinary.context.json", ".ordinary.controller.json",
        ".ordinary.supervisor.launch.json", ".ordinary.controller.wait.json")]
    job = native_records.ordinary_job_context(row)
    command = ["SCOPED_NATIVE_LEAF_V1", TARGET]
    need(json.loads(row["cmd"]) == command and context["job"] == controller["job"] == job,
         "ORIGINAL_EXACT_JOB")
    exit_path = root / ".coord/build_exit" / (BID + ".rc")
    runner._ordinary_lean_job_input(root, exit_path, command, job)
    inputs = context["inputs_before"]
    need(context["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2"
         and context["cwd"] == str(root) and context["wait_sync"] is True
         and context["observation_grant_sha256"] is None
         and context["native_identity_scope"] == "ORIGINAL_POPEN_HEAD_ONLY"
         and context["controller_pid"] == 13504
         and inputs == request["original_inputs"] == controller["inputs_after"],
         "ORIGINAL_CONTEXT")
    scmd = context["supervisor_command"]
    need(type(scmd) is list and len(scmd) == 7
         and Path(scmd[1]).resolve() == root / "tools/coordinator/build_runner.py"
         and Path(scmd[2]).resolve() == exit_path and json.loads(scmd[3]) == command
         and scmd[4:6] == ["MAIN_CANONICAL_BUILDER", runner.ORDINARY_LEAN_MODE]
         and json.loads(scmd[6]) == job, "ORIGINAL_FIVE_ARGUMENTS")
    identity = launch["native_identity"]
    need(launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2"
         and launch["context_sha256"] == refs[".ordinary.context.json"]["sha256"]
         and launch["supervisor_pid"] == 1512
         and type(identity["creation_filetime_100ns"]) is int
         and identity["creation_filetime_100ns"] == 134399811072324226,
         "ORIGINAL_SUPERVISOR_IDENTITY")
    runner._ordinary_lean_native(identity, 1512, scmd[0],
                                launch["popen_before_utc"], launch["popen_after_utc"])
    need(wait == {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V2",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": refs[".ordinary.context.json"]["sha256"],
        "supervisor_pid": 1512, "creation_filetime_100ns": 134399811072324226,
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT",
    }, "ORIGINAL_SUPERVISOR_WAIT")
    need(controller["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V2"
         and controller["state"] == "WAITED" and controller["pid_committed"] is True
         and controller["supervisor_pid"] == 1512 and controller["supervisor_creation_identity"] == identity
         and controller["original_wait"] == refs[".ordinary.controller.wait.json"]
         and controller["context"] == refs[".ordinary.context.json"]
         and controller["launch"] == refs[".ordinary.supervisor.launch.json"]
         and controller["handoff"] is None and controller["errors"] == []
         and type(controller["actual_supervisor_exit_code"]) is int
         and controller["actual_supervisor_exit_code"] == 2
         and controller["popen_entered"] is True and controller["wait_timeout_count"] == 0
         and controller["popen_after_utc"] == launch["popen_after_utc"]
         and controller["build_observation"] is None
         and controller["resource_quiescence_qualified"] is False
         and controller["runtime_qualified"] is False and controller["baseline_qualified"] is False,
         "ORIGINAL_WAITED_CONTROLLER")
    need(controller["paid_input_batch"]["phases"] == [], "ORIGINAL_EMPTY_PHASES")
    times = [row["created_at"], row["started_at"], launch["popen_before_utc"],
             launch["popen_after_utc"], controller["finished_at_utc"]]
    instants = [science.registration_api().instant(x) for x in times]
    need(instants == sorted(instants), "ORIGINAL_TIME_ORDER")
    return {"original_supervisor_wait": refs[".ordinary.controller.wait.json"],
            "actual_supervisor_exit_code": 2, "original_lean_head_wait": None,
            "original_lean_exit_code": None, "supervisor_identity": identity,
            "finished_at_utc": controller["finished_at_utc"],
            "original_inputs": inputs, "original_sidecars": request["original_refs"]}


def current_repair_owner(db, admitted):
    science = runner._science_native_grant_api()
    api = science.registration_api()
    db = api.named_connection(db)
    row = db.execute("SELECT * FROM tasks WHERE task_id=?", (REPAIR,)).fetchone()
    need(row is not None and row["owner_run_id"] == RUN, "CURRENT_REPAIR_RUN")
    owner = api.live_owner(db, row, RUN)
    need(owner["worker_id"] == WORKER
         and owner["attempt_id"] == "ATTEMPT-" + RUN
         and owner["write_paths"] == sorted(p.replace("\\", "/").rstrip("/") for p in admitted["write_set"]),
         "ADMITTED_REPAIR_WRITE_SET")
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (REPAIR, RUN)))
    starts = [e for e in db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (REPAIR, RUN))
              if api.strict_json(e["payload"]) == {"state": "RUNNING"}]
    need(len(claims) == len(starts) == 1 and claims[0]["agent"] == WORKER and not starts[0]["agent"]
         and claims[0]["event_id"] < owner["slot_claim"]["event_id"] < starts[0]["event_id"]
         and api.instant(owner["issued_at"]) <= api.instant(claims[0]["ts"])
         <= api.instant(owner["acked_at"]) <= api.instant(starts[0]["ts"]),
         "REPAIR_CLAIM_SLOT_ACK_START")
    return {k: v for k, v in owner.items() if k != "expires_at_at_registration"}


def exact_snapshot_events(db, snapshot):
    for event in snapshot["events"]:
        live = db.execute("SELECT * FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
        need(live is not None and dict(live) == event, "ORIGINAL_EVENT_CHANGED")
    events = list(db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,)))
    need(not any(e["event_type"] in {"BUILD_PASS", "BUILD_FAIL"} for e in events), "PRIOR_BUILD_RESULT")
    need([e["event_id"] for e in events if e["event_type"] == "BUILD_REQUEST"] == [65228]
         and [e["event_id"] for e in events if e["event_type"] == "BUILD_ADMISSION"] == [65229]
         and [e["event_id"] for e in events if e["event_type"] == "BUILD_GRANTED"] == [65233],
         "UNIQUE_ORIGINAL_REQUEST_ADMISSION_GRANT")


def original_authority(root, db, row, snapshot, rows, data):
    science = runner._science_native_grant_api()
    api = science.registration_api()
    named = api.named_connection(db)
    events = {e["event_id"]: e for e in snapshot["events"]}
    grant = api.strict_json(events[65233]["payload"])
    descriptor = grant["paid_input_batch"]
    controller = data[".ordinary.controller.json"]
    base = {k: v for k, v in descriptor.items() if k not in {"build_id", "owner"}}
    need(descriptor["schema"] == "LIVE_PAID_INPUT_GROUP_R126" and descriptor["build_id"] == BID
         and descriptor["ids"] == [BID, OTHER] and descriptor["owner_pid"] == 13504
         and type(descriptor["owner_created"]) is int
         and descriptor["owner_created"] == 134399810940082227
         and controller["paid_input_batch"]["owner"] == base
         and descriptor["owner"] == descriptor["requests"][BID], "ORIGINAL_BROKER_DESCRIPTOR")
    group = api.strict_json(events[65232]["payload"])
    need(events[65232]["agent"] == "" and not events[65232]["build_id"]
         and (events[65232]["task_id"], events[65232]["run_id"]) == (row["task_id"], row["run_id"])
         and group == {"schema": "R126_NAMED_BUILD_GROUP", "ids": [BID, OTHER],
                       "authority": descriptor["authority"], "requests": descriptor["requests"],
                       "sources": descriptor["broker_sources"]}
         and 65228 < 65230 < 65232 < 65233, "ORIGINAL_MAIN_GROUP")
    for ref in descriptor["broker_sources"]:
        bound(root, ref)
    need(descriptor["producer_source"] == descriptor["broker_sources"][0]
         and descriptor["provider"] == descriptor["broker_sources"][2]["sha256"],
         "ORIGINAL_BROKER_PROVIDER")
    guard = _static_native_subject_registry
    official = guard.native_registrations(root, named, targets={r["validated_target"] for r in rows.values()})
    registrations = {}
    for bid, registration_id, request_id in ((BID, 65116, 65228), (OTHER, 65225, 65230)):
        member = rows[bid]
        event = events[registration_id]
        packet = api.strict_json(event["payload"])
        subject = api.read_registration(root, named, event, packet)
        matches = official.get(member["validated_target"], [])
        need(matches and all(m["data"] == subject for m in matches)
             and sum((m["task_id"], m["run_id"], m["event_id"]) ==
                     (member["task_id"], member["run_id"], registration_id) for m in matches) == 1,
             "ORIGINAL_REGISTERED_MEMBER")
        sealed = packet["authority"]["owner"]
        reference = science._request(root, named, member, events[request_id], subject, sealed)
        execution = dict(task_id=member["task_id"], run_id=member["run_id"], worker_id=sealed["worker_id"],
                         lease_id=sealed["lease_id"], attempt=sealed["attempt_id"], generation=sealed["fencing_generation"],
                         slot_id=sealed["slot_id"], outbox_id=sealed["outbox_id"])
        witness = descriptor["requests"][bid]
        need(witness == dict(request_event=request_id, request_id=member["source_request_id"],
                             request_sha256=member["source_request_sha256"],
                             fingerprint_sha256=reference["fingerprint_sha256"],
                             task_id=member["task_id"], run_id=member["run_id"],
                             provenance=member["provenance_status"], worker_id=member["worker_id"],
                             lease_id=member["lease_id"], content_key=member["content_key"], execution=execution),
             "ORIGINAL_GROUP_MEMBER_REQUEST")
        # The second member was never granted. Check its prospective membership
        # interval using its real request event, as _interval's prospective mode
        # does; never manufacture a second BUILD_GRANTED.
        if bid == OTHER:
            claims = list(named.execute(
                "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                (member["task_id"], member["run_id"])))
            starts = [e for e in named.execute(
                "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'",
                (member["task_id"], member["run_id"]))
                if api.strict_json(e["payload"]) == {"state": "RUNNING"}]
            need(len(claims) == len(starts) == 1, "ORIGINAL_OTHER_MEMBER_CLAIM_START")
            science._interval(named, sealed, claims[0], starts[0], event,
                              events[request_id], events[request_id],
                              api.instant(events[65233]["ts"]), current=False)
        registrations[bid] = {"event_id": registration_id, "sha256": DIGEST(event)}
    need(descriptor["authority"] == descriptor["requests"][BID]["execution"], "ORIGINAL_GROUP_ANCHOR")
    owner = science.grant_owner(root, named, row, direct_output=True,
                               module=native._module(TARGET), through=controller["finished_at_utc"])
    receipt = native_records._original_build_lock_receipt(db, row)
    need(receipt is not None and receipt == grant["resource_lock_receipt"]
         and receipt["evidence_kind"] == "ACQUIRED_HANDLE" and receipt["holder"] == "BUILD:" + BID + ":B2",
         "ORIGINAL_ACQUIRED_LOCK_RECEIPT")
    fingerprint = api.strict_json(row["content_fingerprint"])
    need(native.trusted_inputs(root, TARGET) == fingerprint["direct_inputs"], "CURRENT_ORIGINAL_REGISTERED_INPUTS")
    return {"source_owner": owner, "registrations": registrations,
            "original_grant": {"event_id": 65233, "sha256": DIGEST(events[65233])},
            "original_group": {"event_id": 65232, "sha256": DIGEST(events[65232])},
            "original_lock": receipt, "descriptor_sha256": DIGEST(descriptor)}


def unpublished(root):
    absent = native.outputs_absent(root, TARGET)
    paths, _ = native.leaf.paths(root, BID, native._module(TARGET))
    for path in [native._stage(root, BID, TARGET), *paths.values()]:
        need(not os.path.lexists(path), "UNEXPECTED_NATIVE_HEAD_ARTIFACT")
    directory = native.fresh.fresh_output_dir(root, BID)
    native.fresh._plain_path(directory)
    if directory.exists():
        need(directory.is_dir() and all(p.is_dir() and not p.is_symlink() for p in directory.rglob("*")),
             "UNEXPECTED_STAGED_CONTENT")
    return absent


def check_row(current, original, preparation=None):
    actual = dict(current)
    if preparation is not None:
        need(actual["state"] == "FAILED" and actual["tokens"] == 0 and actual["exit_code"] == 2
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


def validate_inventory(inventory, current_pid):
    need(type(inventory) is dict and set(inventory) == {"probe", "processes"}, "CENSUS_SCHEMA")
    rows = inventory["processes"]
    # CIM has microsecond resolution. Round the earlier owner handle identity down.
    ancestry = census.prove_ancestry(rows, 134399810940082220, {1512, 13504})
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
        need(not any(marker in normalized for marker in (BID.casefold(), OTHER.casefold(),
                 TARGET.casefold(), "finitepgroups/frontierr4/nonselfresidualsquareimplementer.lean", "build_runner.py")),
             "ACTIVE_TARGET_OR_RUNNER_REFERENCE")
    return dict(ancestry, probe_pid=inventory["probe"], verified_lean_server_pids=servers,
                scope="CURRENT_ABSENCE_ONLY", historical_descendant_completeness=False)


def observe(root):
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    observations = []
    for _ in range(2):
        result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", CIM],
                                capture_output=True, text=True, encoding="utf-8-sig", timeout=30,
                                check=True, **resource_native.hidden_process_options())
        need(not result.stderr.strip(), "INCOMPLETE_PROCESS_CENSUS")
        observations.append(dict(validate_inventory(json.loads(result.stdout), os.getpid()),
                                 observed_at=runner._ordinary_lean_now()))
    return observations


def authorization(db, event_id, request_ref):
    science = runner._science_native_grant_api()
    event = db.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
    need(event is not None and type(event_id) is int and event_id > 65235
         and event["event_type"] == "PROGRESS" and event["agent"] == "main"
         and event["task_id"] == REPAIR and event["run_id"] == RUN and event["build_id"] == BID,
         "MAIN_AUTHORIZATION_EVENT")
    need(science.registration_api().strict_json(event["payload"]) ==
         {"kind": AUTH, "request": request_ref, "scope": SCOPE,
          "no_pass_or_historical_quiescence": True}, "EXACT_MAIN_AUTHORIZATION")
    need(science.registration_api().instant(event["ts"]) >
         science.registration_api().instant("2026-11-24T08:05:08.237421+00:00"),
         "AUTHORIZATION_BEFORE_ORIGINAL_FAILURE")
    return {"event_id": event_id, "sha256": DIGEST(dict(event))}


def history(db, request_ref):
    science = runner._science_native_grant_api()
    chain = []
    for event in db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,)):
        data = science.registration_api().strict_json(event["payload"])
        if data.get("kind") not in {PREP, DONE}:
            continue
        need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
             and (event["task_id"], event["run_id"]) == (REPAIR, RUN)
             and data["request"] == request_ref and data["scope"] == SCOPE,
             "RECOVERY_EVENT_PROVENANCE")
        need(data["authorization"] == authorization(db, data["authorization"]["event_id"], request_ref)
             and data["original_lean_exit_code"] is None and data["actual_supervisor_exit_code"] == 2
             and data["historical_descendant_completeness"] is False and data["runtime_qualified"] is False
             and data["resource_quiescence_qualified"] is False and data["baseline_qualified"] is False
             and data["proof_kind"] == "NONE" and data["build_pass_issued"] is False
             and data["negative_cache_changed"] is False and data["original_evidence_changed"] is False
             and data["processes_terminated"] == 0, "RECOVERY_SCOPE_CHANGED")
        if not chain:
            need(data["kind"] == PREP and data["seal_sha256"] == DIGEST(data["facts"])
                 and data["facts"]["snapshot"] == SNAPSHOT and data["facts"]["raw_rows"] == RAW_ROWS
                 and data["facts"]["original_grant"]["event_id"] == 65233
                 and data["facts"]["original_group"]["event_id"] == 65232
                 and len(data["observations"]) == 2 and data["original_lean_exit_code"] is None
                 and data["actual_supervisor_exit_code"] == 2, "INVALID_PREPARATION")
        else:
            need(len(chain) == 1 and data["kind"] == DONE and data["preparation_event"] == chain[0][0]
                 and data["seal_sha256"] == chain[0][1]["seal_sha256"]
                 and data["authorization"] == chain[0][1]["authorization"]
                 and data["repair_owner"] == chain[0][1]["repair_owner"]
                 and data["resource_lock_retired"] is True, "BROKEN_RETIREMENT_CHAIN")
        chain.append((event["event_id"], data))
    return chain


def retired(root, receipt):
    if not os.path.lexists(locks._retired_path(root, BID)):
        return False
    locks.verify_retired_build_receipt(root, BID, receipt)
    return True


def facts(root, db, request, snapshot, rows, current):
    data, refs = read_originals(root, request)
    result = validate_original_payload(root, rows[BID], request, data, refs)
    need(tuple(r["path"] for r in request["original_inputs"]) ==
         tuple(runner._active_ordinary_lean_inputs("LEAN_FRESH_ARTIFACT", TARGET, named_r126=True)), "EXACT_ORIGINAL_INPUT_VECTOR")
    for ref in request["original_inputs"]:
        bound(root, ref)
    exact_snapshot_events(db, snapshot)
    result.update(original_authority(root, db, current, snapshot, rows, data))
    result.update(snapshot=SNAPSHOT, raw_rows=request["raw_rows"],
                  original_row_sha256=request["expected_row_sha256"],
                  current_absent_outputs=unpublished(root))
    need(build_terminal.terminal_observation(root, current, 2)["terminal"] is False,
         "STRICT_TERMINAL_MUST_REMAIN_UNQUALIFIED")
    native.check_lock(root, BID, result["original_lock"])
    return result


def record(db, root, kind, request_ref, owner, auth, body):
    payload = dict(body, kind=kind, scope=SCOPE, request=request_ref, repair_owner=owner,
                   authorization=auth, actual_supervisor_exit_code=2, original_lean_exit_code=None,
                   historical_descendant_completeness=False, runtime_qualified=False,
                   resource_quiescence_qualified=False, baseline_qualified=False,
                   proof_kind="NONE", build_pass_issued=False, negative_cache_changed=False,
                   original_evidence_changed=False, processes_terminated=0)
    return emit_event(db, "PROGRESS", task_id=REPAIR, run_id=RUN, build_id=BID,
                      agent="main", payload=payload, root=root)


def transition(root, db, args):
    request, request_ref, snapshot, rows, admitted = load_request(root, args.request)
    chain = history(db, request_ref)
    first = chain[0][1] if chain else None
    current = db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None, "ORIGINAL_ROW_MISSING")
    check_row(current, rows[BID], first)
    if chain and chain[-1][1]["kind"] == DONE:
        need(args.seal_sha256 in (None, first["seal_sha256"])
             and args.authorization_event in (None, first["authorization"]["event_id"])
             and args.preparation_event in (None, chain[0][0]), "COMPLETED_REQUEST_MISMATCH")
        need(retired(root, first["facts"]["original_lock"]), "FINAL_ORIGINAL_RECEIPT")
        read_originals(root, request)
        return {"phase": "ALREADY_SETTLED", "event_id": chain[-1][0],
                "seal_sha256": first["seal_sha256"], "original_lean_exit_code": None}
    owner = current_repair_owner(db, admitted)
    already_retired = bool(first and retired(root, first["facts"]["original_lock"]))
    if already_retired:
        evidence = first["facts"]
        read_originals(root, request)
        exact_snapshot_events(db, snapshot)
    else:
        idle(db, bool(first))
        evidence = facts(root, db, request, snapshot, rows, current)
    seal = DIGEST(evidence)
    need(not first or first["seal_sha256"] == seal, "PREPARED_FACTS_CHANGED")
    if args.phase == "inspect":
        return {"phase": "INSPECT", "seal_sha256": seal, "facts": evidence, "repair_owner": owner,
                "request": request_ref, "preparation_event": chain[0][0] if chain else None,
                "retired": already_retired, "observations": None if already_retired else observe(root)}
    need(args.phase in {"prepare", "settle"} and args.seal_sha256 == seal, "EXPLICIT_MAIN_SEAL")
    auth = authorization(db, args.authorization_event, request_ref)
    if first:
        need(first["repair_owner"] == owner and first["authorization"] == auth, "PREPARED_AUTHORITY_CHANGED")
    if not chain:
        need(args.phase == "prepare" and args.preparation_event is None, "PREPARATION_REQUIRED")
        scans = observe(root)
        need(facts(root, db, request, snapshot, rows, current) == evidence
             and current_repair_owner(db, admitted) == owner, "PREPARATION_RECHECK")
        check_row(db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone(), rows[BID])
        idle(db, False)
        at = now_iso()
        changed = db.execute("UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=2 "
                             "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=1512",
                             (at, BID)).rowcount
        need(changed == 1, "FAILURE_CAS")
        event = record(db, root, PREP, request_ref, owner, auth,
                       dict(facts=evidence, seal_sha256=seal, settled_at=at, observations=scans,
                            accounting="SUPERVISOR_FAILURE_ONLY", original_process_kind="SUPERVISOR"))
        # The command commits failed accounting and this durable anchor before any lock operation.
        return {"phase": "PREPARED", "event_id": event, "seal_sha256": seal}
    if args.phase == "prepare":
        need(args.preparation_event in (None, chain[0][0]), "EXACT_PREPARATION_EVENT")
        return {"phase": "ALREADY_PREPARED", "event_id": chain[0][0], "seal_sha256": seal}
    need(args.preparation_event == chain[0][0], "EXACT_PREPARATION_EVENT")
    receipt = evidence["original_lock"]
    if not already_retired:
        scans = observe(root)
        need(facts(root, db, request, snapshot, rows, current) == evidence
             and current_repair_owner(db, admitted) == owner, "RETIREMENT_RECHECK")
        idle(db, True)
        check_row(db.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone(), rows[BID], first)
        path = locks._retired_path(root, BID)
        locks._check_parents(path)
        path.parent.mkdir(parents=False, exist_ok=True)
        locks._check_parents(path)
        with locks._native_slot_transition(locks.build_lock_path(root)):
            locks.retire_build_for_main_adoption(root, BID, receipt)
    else:
        scans = None
    need(retired(root, receipt), "DURABLE_ORIGINAL_INODE_REQUIRED")
    event = record(db, root, DONE, request_ref, owner, auth,
                   dict(preparation_event=chain[0][0], seal_sha256=seal, resource_lock_retired=True,
                        previously_retired=already_retired, retirement_observations=scans,
                        original_lock=receipt, outcome="FAILED_SUPERVISOR_NO_LEAN_RESULT"))
    return {"phase": "SETTLED", "event_id": event, "seal_sha256": seal,
            "actual_supervisor_exit_code": 2, "original_lean_exit_code": None}


def cmd_recover_native_supervisor(args):
    if not require_main_actor(args, COMMAND):
        return 1
    root = Path(args.root).resolve()
    need(Path(__file__).resolve() == root / MODULE, "INSTALLED_COMMAND_ORIGIN")
    runner._science_native_grant_api()
    db = None
    try:
        storage = canonical_database(root, args.db)
        if args.phase == "inspect":
            db = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
            db.row_factory = sqlite3.Row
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
        print("NATIVE_SUPERVISOR_RECOVERY_REFUSED=" + str(exc))
        return 1
    finally:
        if db is not None:
            db.close()
