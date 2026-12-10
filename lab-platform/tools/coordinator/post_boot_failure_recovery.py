"""Main reconciliation of an ordinary B2 resource failure after a new kernel epoch.

This is failure accounting, never proof/artifact publication.  Original sidecars,
unsigned exits, incomplete old Job observation and old ownership remain unchanged.
The old owner is authenticated historically; the repair owner must be live now.

The protocol intentionally accepts only the ordinary V2 resource-stop evidence
family.  It is generic in build/task/run/lease/host identities, not in unreviewed
failure formats.  An unknown format stays HOLD.
"""
from __future__ import annotations
import build_resource_native as resource_native
import owned_native_records
import science_registration_inputs as registration_inputs

from datetime import datetime, timezone
from pathlib import Path
import ctypes
import hashlib
import json
import ntpath
import os
import re
import sqlite3
import subprocess
import xml.etree.ElementTree as ET

MODULE = "tools/coordinator/post_boot_failure_recovery.py"
COMMAND = "build-reconcile-post-boot-failure"
SCHEMA = "POST_BOOT_FAILURE_RECONCILIATION_REQUEST_V1"
SCOPE = "FAILED_ACCOUNTING_AFTER_NEW_KERNEL_EPOCH_NO_MATH"
PREP = "MAIN_PREPARED_POST_BOOT_FAILURE_V1"
DONE = "MAIN_RETIRED_POST_BOOT_FAILURE_V1"
MAX_FILE = 32 << 20
SUFFIXES = (
    ".metadata.json", ".module.before.json", ".module.source.lean",
    ".ordinary.context.json", ".ordinary.controller.json", ".ordinary.controller.wait.json",
    ".ordinary.launch.json", ".ordinary.pending-rc", ".ordinary.supervisor.launch.json",
    ".ordinary.wait.json", ".rc", ".resources.json", ".stderr", ".stdout",
    ".supervisor.stderr", ".supervisor.stdout",
)


import build_evidence_io as _static_build_evidence_io
import core as _static_core
import frontier_authority as _static_frontier_authority
import late_native_publication_r12 as _static_late_native_publication_r12
import lean_resource_lock as _static_lean_resource_lock
import native_grant_evidence as _static_native_grant_evidence
import science_registration_inputs as _static_science_registration_inputs
import store as _static_store

class Refused(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused("POST_BOOT_FAILURE:" + reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def legacy_subject_digest(value):
    """ORDINARY_LEAN_V2 signs pretty JSON plus newline, not this protocol's compact JSON."""
    return hashlib.sha256((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")).hexdigest()


def strict(raw):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "DUPLICATE_JSON_KEY")
        return obj
    obj = json.loads(raw, object_pairs_hook=unique,
                     parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))
    need(type(obj) is dict, "JSON_OBJECT_REQUIRED")
    return obj


def instant(value):
    need(type(value) is str, "TIME_STRING")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(result.utcoffset() is not None, "TIME_ZONE")
    return result.astimezone(timezone.utc)


def relative(value):
    need(type(value) is str and value and "\\" not in value and ":" not in value
         and not value.startswith("/") and all(x not in {"", ".", ".."} for x in value.split("/")),
         "PROJECT_RELATIVE_PATH")
    return value


def reference(value):
    need(type(value) is dict and set(value) == {"path", "bytes", "sha256"}
         and type(value["bytes"]) is int and 0 <= value["bytes"] <= MAX_FILE
         and type(value["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]),
         "REFERENCE_SCHEMA")
    relative(value["path"])
    return value


def bound(root, ref):
    runner = _static_build_evidence_io
    reference(ref)
    raw, actual = runner._ordinary_lean_read(root, root / ref["path"], MAX_FILE)
    need(actual == ref, "REFERENCE_CHANGED:" + ref["path"])
    return raw


def read_object(root, ref):
    return strict(bound(root, ref).decode("utf-8-sig"))


def normalize_host_observation(value):
    """Accept the already recorded pre-maintenance shape without editing it."""
    need(type(value) is dict and value.get("wmi_return_code") == 0
         and value.get("wmi_stderr", "").strip() == "", "HOST_OBSERVATION_FAILED")
    wmi = value["wmi"]
    need(type(wmi) is dict and strict(value["wmi_stdout"]) == wmi, "HOST_RAW_WMI_BINDING")
    before, after = value["before"], value["after"]
    for point in (before, after):
        need(type(point) is dict and type(point.get("GetTickCount64_ms")) is int
             and 0 <= point["GetTickCount64_ms"] < (1 << 63), "WIN32_TICK64_REQUIRED")
        instant(point["utc"])
    elapsed = (instant(after["utc"]) - instant(before["utc"])).total_seconds()
    tick_delta = (after["GetTickCount64_ms"] - before["GetTickCount64_ms"]) / 1000.0
    need(0 <= elapsed <= 60 and 0 <= tick_delta <= 60 and abs(elapsed - tick_delta) <= 2,
         "HOST_SAMPLE_CLOCK_OR_EPOCH_CHANGED")
    for field in ("ComputerName", "LastBootUpTimeUTC", "OSVersion", "BuildNumber"):
        need(type(wmi.get(field)) is str and wmi[field], "HOST_WMI_FIELD:" + field)
    boot = instant(wmi["LastBootUpTimeUTC"])
    # This consistency bound is corroboration on an ordinary retail host; the
    # absolute tick zero is never used as the sole reboot proof.
    for point in (before, after):
        since_boot = (instant(point["utc"]) - boot).total_seconds()
        need(since_boot >= 0 and abs(since_boot - point["GetTickCount64_ms"] / 1000) <= 180,
             "BOOT_WALL_TICK_INCONSISTENT")
    return {
        "computer_name": wmi["ComputerName"].casefold(),
        "boot_utc": boot.isoformat(), "os_version": wmi["OSVersion"],
        "build_number": wmi["BuildNumber"], "before": before, "after": after,
        "project_root": ntpath.normcase(ntpath.normpath(value["project_root"])),
    }


def boot_event_evidence(observation):
    """Authenticate flattened event fields against their original native XML."""
    value = observation["wmi"]
    namespace = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    output = {}
    for field, provider, event_id in (("BootEvents", "Microsoft-Windows-Kernel-General", "12"),
                                      ("BootKindEvents", "Microsoft-Windows-Kernel-Boot", "27")):
        records = value.get(field)
        need(type(records) is list and 1 <= len(records) <= 8, "KERNEL_EVENT_EVIDENCE_REQUIRED:" + field)
        matches = []
        for record in records:
            xml = record["XML"]
            need(type(xml) is str and len(xml) <= 32768 and "<!" not in xml, "KERNEL_EVENT_XML")
            tree = ET.fromstring(xml)
            system = tree.find("e:System", namespace)
            need(system is not None and system.find("e:Provider", namespace).attrib["Name"] == provider
                 and system.findtext("e:EventID", namespaces=namespace) == event_id
                 and system.findtext("e:Channel", namespaces=namespace) == "System"
                 and system.findtext("e:Computer", namespaces=namespace).casefold() == value["ComputerName"].casefold()
                 and int(system.findtext("e:EventRecordID", namespaces=namespace)) == record["RecordId"]
                 and instant(system.find("e:TimeCreated", namespace).attrib["SystemTime"]) == instant(record["TimeCreatedUTC"]),
                 "KERNEL_EVENT_XML_BINDING")
            fields = {node.attrib["Name"]: node.text for node in tree.findall("e:EventData/e:Data", namespace)}
            boot = instant(value["LastBootUpTimeUTC"])
            when = instant(record["TimeCreatedUTC"])
            if not 0 <= (when - boot).total_seconds() <= 120:
                continue
            if event_id == "12":
                need(instant(fields["StartTime"]) == boot and int(fields["BootMode"], 0) == 0,
                     "KERNEL_START_EPOCH_OR_MODE")
            else:
                need(int(fields["BootType"], 0) == 0, "HIBERNATION_OR_FAST_STARTUP_NOT_ACCEPTED")
            matches.append({"record_id": record["RecordId"], "event_id": int(event_id),
                            "xml_sha256": hashlib.sha256(xml.encode("utf-8")).hexdigest()})
        need(len(matches) == 1, "CURRENT_KERNEL_EVENT_NOT_UNIQUE:" + field)
        output[field] = matches[0]
    return output


def validate_epoch(before, after, original, lock_receipt, root_string):
    old, new = normalize_host_observation(before), normalize_host_observation(after)
    expected_root = ntpath.normcase(ntpath.normpath(root_string))
    need(old["project_root"] == new["project_root"] == expected_root, "WRONG_PROJECT_ROOT")
    for field in ("computer_name", "os_version", "build_number"):
        need(old[field] == new[field], "HOST_OR_OS_IDENTITY_CHANGED:" + field)
    old_boot, new_boot = instant(old["boot_utc"]), instant(new["boot_utc"])
    need(old_boot < instant(original["created_at"]) <= instant(original["started_at"])
         < instant(old["before"]["utc"]) <= instant(old["after"]["utc"])
         < new_boot <= instant(new["before"]["utc"]), "NEW_KERNEL_EPOCH_NOT_ESTABLISHED")
    # Neither WMI/wall time change nor absent PIDs suffices. A measured reset of
    # the 64-bit Win32 monotonic clock rules out unchanged sleep/hibernation epoch.
    need(new["after"]["GetTickCount64_ms"] + 60000 < old["before"]["GetTickCount64_ms"],
         "WIN32_MONOTONIC_EPOCH_NOT_RESET")
    need(before["original_build"] == {k: original[k] for k in ("build_id", "state", "tokens", "exit_code")},
         "PRE_BOOT_BUILD_BINDING")
    ident = lock_receipt["identity"]
    need(before["lock_file_identity"] == {"st_dev": ident["dev"], "st_ino": ident["ino"]},
         "PRE_BOOT_ORIGINAL_LOCK_IDENTITY")
    expected_bytes = lock_receipt["holder"].encode("utf-8")
    need(before["lock"] == {
        "path": "tools/coordinator/.lean_resource.lock", "bytes": len(expected_bytes),
        "sha256": hashlib.sha256(expected_bytes).hexdigest()}, "PRE_BOOT_ORIGINAL_LOCK_BYTES")
    return {"old": old, "new": new, "kernel_events": boot_event_evidence(after),
            "basis": "SAME_PROJECT_LOCK_HOST_WMI_WIN32_TICK_RESET_AND_KERNEL_BOOT_EVENTS",
            "old_epoch_writers_cannot_survive_new_kernel_epoch": True,
            "historical_job_closure_rewritten": False}


def validate_fresh_epoch(sealed, fresh):
    current = normalize_host_observation(fresh)
    for key in ("computer_name", "boot_utc", "os_version", "build_number", "project_root"):
        need(current[key] == sealed["new"][key], "POST_BOOT_EPOCH_DRIFT:" + key)
    need(instant(current["before"]["utc"]) >= instant(sealed["new"]["after"]["utc"])
         and current["before"]["GetTickCount64_ms"] >= sealed["new"]["after"]["GetTickCount64_ms"],
         "POST_BOOT_OBSERVATION_REPLAY_OR_CLOCK_ROLLBACK")
    need(boot_event_evidence(fresh) == sealed["kernel_events"], "POST_BOOT_KERNEL_EVENT_CHANGED")
    return current


def check_current_writers(observation, root, original):
    """Only native compiler candidates; unrelated process Job membership is irrelevant."""
    rows = observation["wmi"].get("TargetedProcesses")
    need(type(rows) is list, "CURRENT_COMPILER_OBSERVATION_REQUIRED")
    servers = []
    for row in rows:
        name = str(row.get("Name", "")).casefold().removesuffix(".exe")
        if name not in {"lean", "lake", "leanc", "clang", "gcc", "cc", "cl", "link", "lld"}:
            continue
        command, executable = row.get("CommandLine"), row.get("ExecutablePath")
        need(type(command) is str and command.strip() and type(executable) is str and ntpath.isabs(executable),
             "UNINSPECTABLE_COMPILER_CANDIDATE")
        if name == "lean":
            match = re.fullmatch(r'\s*(?:"([^"\r\n]+)"|([^\s"\r\n]+))\s+--server\s*', command)
            if match and ntpath.normcase(ntpath.normpath(match.group(1) or match.group(2))) == ntpath.normcase(ntpath.normpath(executable)):
                servers.append(row["ProcessId"])
                continue
        # This narrow version cannot prove an unscoped live compiler uses a
        # different project. HOLD rather than terminating it or guessing ancestry.
        need(False, "CURRENT_NATIVE_COMPILER_CANDIDATE")
    return {"verified_lean_server_pids": servers, "artifact_writer_candidates": [],
            "scope": "CURRENT_COMPILER_CANDIDATES_ONLY_NO_FOREIGN_JOB_INFERENCE"}


def validate_failure_payload(original, data, raw, refs):
    bid = original["build_id"]
    need(original["state"] == "RUNNING" and original["tokens"] == 1 and original["cost"] == 1
         and original["class"] == original["resource_class"] == "B2"
         and original["build_kind"] == "LAKE_MODULE" and original["plane"] == "BUILD"
         and original["exit_code"] is None and not original["finished_at"]
         and original["command_origin"] == "MAIN_CANONICAL_BUILDER", "SUPPORTED_ORIGINAL_ROW")
    meta, resource = data[".metadata.json"], data[".resources.json"]
    wait, supervisor_wait = data[".ordinary.wait.json"], data[".ordinary.controller.wait.json"]
    context, controller = data[".ordinary.context.json"], data[".ordinary.controller.json"]
    launch = data[".ordinary.launch.json"]
    supervisor_launch = data[".ordinary.supervisor.launch.json"]
    schemas = {
        ".metadata.json": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2",
        ".module.before.json": "ORDINARY_MODULE_BEFORE_V1",
        ".ordinary.context.json": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2",
        ".ordinary.controller.json": "ORDINARY_LEAN_CONTROLLER_RESULT_V2",
        ".ordinary.controller.wait.json": "ORDINARY_LEAN_CONTROLLER_WAIT_V2",
        ".ordinary.launch.json": "ORDINARY_LEAN_CHILD_LAUNCH_V2",
        ".ordinary.supervisor.launch.json": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2",
        ".ordinary.wait.json": "ORDINARY_LEAN_ORIGINAL_WAIT_V2",
        ".resources.json": "BOUNDED_BUILD_RESOURCES_V1",
    }
    need(all(data[s].get("schema") == schema for s, schema in schemas.items()), "SUPPORTED_ORIGINAL_SIDECAR_SCHEMAS")
    subject = meta["subject"]
    head_rc, supervisor_rc = wait["actual_child_exit_code"], supervisor_wait["actual_supervisor_exit_code"]
    need(type(head_rc) is int and 0 < head_rc <= 0xFFFFFFFF and type(supervisor_rc) is int
         and 0 <= supervisor_rc <= 0xFFFFFFFF, "ORIGINAL_UNSIGNED_NATIVE_EXITS")
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == str(head_rc).encode("ascii"), "ORIGINAL_RC_BYTES")
    need(meta["state"] == "FINISHED" and meta["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and meta["child_returncode"] == meta["returncode"] == head_rc
         and resource["actual_child_exit_code"] == head_rc
         and controller["actual_supervisor_exit_code"] == supervisor_rc,
         "NATIVE_WAIT_RETURN_CODES_DISAGREE")
    need(wait["basis"] == supervisor_wait["basis"] == "ORIGINAL_POPEN_WAIT"
         and wait["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and supervisor_wait["returncode_kind"] == "ACTUAL_SUPERVISOR_EXIT", "ORIGINAL_NATIVE_WAIT_BASIS")
    need(resource["failure_class"] == "ENV_RESOURCE_FAILURE"
         and resource["reason"] in {"PHYSICAL_RESERVE", "COMMIT_RESERVE", "DISK_RESERVE", "JOB_PRIVATE", "PROCESS_PRIVATE", "PROCESS_COUNT"}
         and resource["owned_descendants_quiescent"] is False
         and meta["resource_quiescence_qualified"] is False
         and controller["resource_quiescence_qualified"] is False, "RESOURCE_FAILURE_SCOPE")
    need(meta["subject_sha256"] == legacy_subject_digest(subject) == wait["subject_sha256"]
         == resource["subject_sha256"] == launch["subject_sha256"], "ORIGINAL_SUBJECT_CHAIN")
    job = subject["job"]
    job_fields = ("build_id", "build_kind", "validated_target", "command_origin", "class",
                  "content_key", "source_fingerprint", "task_id", "run_id", "worker_id",
                  "lease_id", "source_request_id", "source_request_sha256", "provenance_status")
    expected_job = {key: str(original[key] or "") for key in job_fields}
    expected_job.update(schema="ORDINARY_LEAN_JOB_CONTEXT_V2",
                        command=["lake", "build", original["validated_target"]],
                        content_fingerprint_sha256=hashlib.sha256(str(original["content_fingerprint"] or "").encode("utf-8")).hexdigest())
    need(job == context["job"] == controller["job"] == data[".module.before.json"]["job"]
         == expected_job, "ORIGINAL_JOB_BINDING")
    need(subject["supervisor_pid"] == wait["supervisor_pid"] == resource["supervisor_pid"]
         == supervisor_wait["supervisor_pid"] == original["pid"], "ORIGINAL_SUPERVISOR_BINDING")
    need(wait["child_pid"] == launch["child_pid"] == meta["child_pid"]
         and wait["creation_filetime_100ns"] == launch["child_creation_identity"]["creation_filetime_100ns"]
         == meta["child_creation_identity"]["creation_filetime_100ns"], "ORIGINAL_HEAD_IDENTITY_CHAIN")
    need(type(wait["creation_filetime_100ns"]) is int and wait["creation_filetime_100ns"] > 0
         and type(supervisor_wait["creation_filetime_100ns"]) is int
         and supervisor_wait["creation_filetime_100ns"] > 0
         and supervisor_launch["supervisor_pid"] == controller["supervisor_pid"] == original["pid"]
         and supervisor_launch["native_identity"] == controller["supervisor_creation_identity"]
         and supervisor_launch["native_identity"]["pid"] == original["pid"]
         and supervisor_launch["native_identity"]["creation_filetime_100ns"] == supervisor_wait["creation_filetime_100ns"]
         and supervisor_launch["context_sha256"] == supervisor_wait["context_sha256"], "ORIGINAL_SUPERVISOR_IDENTITY_CHAIN")
    need(meta["original_wait"] == refs[".ordinary.wait.json"]
         and controller["original_wait"] == refs[".ordinary.controller.wait.json"]
         and supervisor_wait["context_sha256"] == refs[".ordinary.context.json"]["sha256"], "ORIGINAL_WAIT_REFERENCES")
    command = ["lake", "build", original["validated_target"]]
    need(json.loads(original["cmd"]) == subject["canonical_command"] == command
         and data[".module.before.json"]["source_snapshot"] == refs[".module.source.lean"]
         and refs[".module.source.lean"]["sha256"] == original["source_fingerprint"], "ORIGINAL_TARGET_SOURCE_BINDING")
    return {"failure_class": "ENV_RESOURCE_FAILURE", "resource_reason": resource["reason"],
            "actual_head_exit_code": head_rc, "actual_supervisor_exit_code": supervisor_rc,
            "original_lean_exit_code": None, "historical_owned_descendants_quiescent": False,
            "resource": refs[".resources.json"], "head_wait": refs[".ordinary.wait.json"],
            "supervisor_wait": refs[".ordinary.controller.wait.json"]}


def original_evidence(root, db, request):
    authority = _static_frontier_authority
    snapshot = read_object(root, request["original_snapshot"])
    original = snapshot["raw_build"]
    bid = request["build_id"]
    need(original["build_id"] == bid and digest(original) == request["original_row_sha256"], "ORIGINAL_ROW_BINDING")
    need(snapshot.get("actor") == "main" and snapshot.get("original_resource_closure_not_qualified") is True,
         "ORIGINAL_MAIN_FAILURE_SNAPSHOT")
    prefix = ".coord/build_exit/" + bid
    entries = snapshot["original_sidecars"]
    need(type(entries) is list and len(entries) == len(SUFFIXES), "ORIGINAL_SIDECAR_SET")
    refs, raw, data = {}, {}, {}
    need({p.name[len(bid):] for p in (root / ".coord/build_exit").glob(bid + ".*")} == set(SUFFIXES),
         "LATE_OR_MISSING_ORIGINAL_SIDECAR")
    for entry in entries:
        ref = reference(entry["original"])
        need(ref["path"].startswith(prefix), "SIDECAR_WRONG_BUILD")
        suffix = ref["path"][len(prefix):]
        need(suffix in SUFFIXES and suffix not in refs, "SIDECAR_SUFFIX_OR_DUPLICATE")
        content = bound(root, ref)
        need(bound(root, entry["copy"]) == content
             and (root / ref["path"]).stat().st_mtime_ns == entry["original_mtime_ns"], "ORIGINAL_SIDECAR_CHANGED")
        refs[suffix], raw[suffix] = ref, content
        if suffix.endswith(".json"):
            data[suffix] = strict(content.decode("utf-8-sig"))
    need(os.path.samefile(root / (prefix + ".rc"), root / (prefix + ".ordinary.pending-rc")), "ORIGINAL_RC_FILE_IDENTITY")
    failure = validate_failure_payload(original, data, raw, refs)
    events = []
    for sealed in snapshot["events"]:
        if "payload_parsed" in sealed:
            need(strict(sealed["payload"]) == sealed["payload_parsed"], "SEALED_EVENT_DERIVED_PAYLOAD")
        entry = {k: v for k, v in sealed.items() if k != "payload_parsed"}
        live = db.execute("SELECT * FROM events WHERE event_id=?", (entry["event_id"],)).fetchone()
        need(live is not None and dict(live) == entry, "ORIGINAL_EVENT_CHANGED")
        events.append(entry)
    kinds = {kind: [e for e in events if e["event_type"] == kind]
             for kind in ("BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED")}
    need(all(len(v) == 1 for v in kinds.values()), "UNIQUE_ORIGINAL_EVENT_CHAIN")
    for kind, selected in kinds.items():
        current_ids = [r[0] for r in db.execute("SELECT event_id FROM events WHERE build_id=? AND event_type=? ORDER BY event_id", (bid, kind))]
        need(current_ids == [selected[0]["event_id"]], "LATE_OR_DUPLICATE_ORIGINAL_EVENT:" + kind)
    need(not db.execute("SELECT 1 FROM events WHERE build_id=? AND event_type IN ('BUILD_PASS','BUILD_FAIL') LIMIT 1", (bid,)).fetchone(),
         "COMPETING_ORIGINAL_BUILD_RESULT")
    requested, admitted, granted = (kinds[k][0] for k in ("BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED"))
    need(requested["event_id"] < admitted["event_id"] < granted["event_id"], "ORIGINAL_EVENT_ORDER")
    for event in (requested, granted):
        need((event["build_id"], event["task_id"], event["run_id"], event["agent"]) ==
             (bid, original["task_id"], original["run_id"], ""), "ORIGINAL_EVENT_OWNERSHIP")
    need(strict(admitted["payload"])["admission_status"] == "ACCEPTED", "ORIGINAL_ADMISSION")
    registration_inputs._request_provenance(root, db, original)
    old_task = strict(snapshot["raw_task"]["jsonl_raw"])
    admitted_task = authority.admitted_task(root, request["original_admission_transaction_id"], original["task_id"])
    need(authority.task_contract(admitted_task) == authority.task_contract(old_task), "ORIGINAL_SIGNED_TASK")
    old_owner = strict(requested["payload"]).get("r128_owner")
    need(type(old_owner) is dict and old_owner["run_id"] == original["run_id"]
         and old_owner["worker_id"] == original["worker_id"]
         and old_owner["lease_id"] == original["lease_id"], "HISTORICAL_SOURCE_OWNER_BINDING")
    lease = db.execute("SELECT * FROM worker_leases WHERE lease_id=?", (old_owner["lease_id"],)).fetchone()
    need(lease is not None and all(lease[k] == old_owner[k] for k in
         ("run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation"))
         and lease["task_id"] == original["task_id"], "HISTORICAL_SOURCE_LEASE")
    need(instant(lease["issued_at"]) <= instant(requested["ts"]) <= instant(granted["ts"]) < instant(lease["expires_at"])
         and (not lease["invalidated_at"] or instant(lease["invalidated_at"]) > instant(granted["ts"])),
         "HISTORICAL_SOURCE_AUTHORITY_WINDOW")
    grant = strict(granted["payload"])
    receipt = owned_native_records._original_build_lock_receipt(db, original)
    need(grant["tokens"] == 1 and grant["class"] == "B2" and grant["drain"] is True
         and receipt == grant["resource_lock_receipt"] == request["original_lock"]
         and receipt["evidence_kind"] == "ACQUIRED_HANDLE"
         and receipt["holder"] == "BUILD:" + bid + ":B2", "ORIGINAL_LOCK_GRANT")
    return original, failure, receipt, {"original_snapshot": request["original_snapshot"],
        "original_row_sha256": digest(original), "sidecars": [refs[s] for s in SUFFIXES],
        "source_owner_historical_only": old_owner,
        "event_refs": [{"event_id": e["event_id"], "sha256": digest(e)} for e in events]}


def covers(paths, wanted):
    wanted = wanted.replace("\\", "/").rstrip("/")
    return any(wanted == p.replace("\\", "/").rstrip("/") or
               wanted.startswith(p.replace("\\", "/").rstrip("/") + "/") for p in paths)


def current_owner(root, db, args, request):
    authority = _static_frontier_authority
    registration = _static_science_registration_inputs
    parse_path_list = _static_core.parse_path_list; exclusive_lock_paths = _static_core.exclusive_lock_paths
    admitted = authority.admitted_task(root, args.admission_transaction_id, args.repair_task)
    row = db.execute("SELECT * FROM tasks WHERE task_id=?", (args.repair_task,)).fetchone()
    need(row is not None and (str(row["task_class"]).startswith("ARCHITECTURE")
                             or row["task_class"] == "INTEGRATION")
         and row["target"] == MODULE and admitted["target"] == MODULE,
         "LIVE_REPAIR_INTEGRATION_TASK")
    need(authority.task_contract(strict(row["jsonl_raw"])) == authority.task_contract(admitted), "LIVE_SIGNED_REPAIR_CONTRACT")
    owner = authority.current_owner_binding(root, db, args.repair_task, args.repair_run, args.admission_transaction_id)
    if owner["owner_role"] == "CHILD_WORKER":
        registration.live_owner(db, row, args.repair_run)
    writes = parse_path_list(row["write_set"])
    reads = parse_path_list(row["read_set"])
    need(covers(writes, MODULE) and covers(writes, request["recovery_directory"]), "REPAIR_EVIDENCE_WRITE_SCOPE")
    need(all(covers(reads, request[field]["path"]) for field in ("original_snapshot", "pre_boot")),
         "REPAIR_ORIGINAL_EVIDENCE_READ_SCOPE")
    held = {p[0].replace("\\", "/").rstrip("/") for p in db.execute(
        "SELECT path FROM leases WHERE exclusive=1 AND task_id=? AND run_id=?", (args.repair_task, args.repair_run))}
    need({p.replace("\\", "/").rstrip("/") for p in exclusive_lock_paths(writes)}.issubset(held),
         "REPAIR_EXCLUSIVE_WRITE_LEASES")
    return owner


def load_context(root, db, request_path):
    runner = _static_build_evidence_io
    p = Path(request_path)
    p = p if p.is_absolute() else root / p
    need(p.resolve().is_relative_to(root), "REQUEST_OUTSIDE_PROJECT")
    raw, ref = runner._ordinary_lean_read(root, p, MAX_FILE)
    request = strict(raw.decode("utf-8-sig"))
    need(set(request) == {"schema", "scope", "build_id", "original_snapshot", "original_row_sha256",
        "original_admission_transaction_id", "original_lock", "pre_boot", "post_boot", "recovery_directory"}
        and request["schema"] == SCHEMA and request["scope"] == SCOPE
        and re.fullmatch(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}", request["build_id"]), "REQUEST_SCHEMA")
    relative(request["recovery_directory"])
    need(covers([request["recovery_directory"]], ref["path"]), "REQUEST_NOT_IN_RECOVERY_SCOPE")
    original, failure, receipt, original_refs = original_evidence(root, db, request)
    epoch = validate_epoch(read_object(root, request["pre_boot"]), read_object(root, request["post_boot"]),
                           original, receipt, str(root))
    facts = {"request": ref, "build_id": request["build_id"], "original": original_refs,
             "failure": failure, "original_lock": receipt, "pre_boot": request["pre_boot"],
             "post_boot": request["post_boot"], "epoch": epoch}
    return {"request": request, "request_ref": ref, "original_row": original,
            "facts": facts, "seal_sha256": digest(facts)}


def probe_current(root):
    """Read only: no whole-system ancestry/Job inference, no process termination."""
    need(os.name == "nt", "WINDOWS_HOST_REQUIRED")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetTickCount64.argtypes = []
    kernel.GetTickCount64.restype = ctypes.c_ulonglong
    def point():
        return {"utc": datetime.now(timezone.utc).isoformat(), "GetTickCount64_ms": int(kernel.GetTickCount64())}
    before = point()
    ps = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
    script = r"""$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$o=Get-CimInstance Win32_OperatingSystem
$a=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12} -MaxEvents 2 | ForEach-Object {[PSCustomObject]@{TimeCreatedUTC=$_.TimeCreated.ToUniversalTime().ToString('o');XML=$_.ToXml();RecordId=$_.RecordId}})
$b=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Boot';Id=27} -MaxEvents 2 | ForEach-Object {[PSCustomObject]@{TimeCreatedUTC=$_.TimeCreated.ToUniversalTime().ToString('o');XML=$_.ToXml();RecordId=$_.RecordId}})
$p=@(Get-CimInstance Win32_Process -Filter "Name='lean.exe' OR Name='lake.exe' OR Name='leanc.exe' OR Name='clang.exe' OR Name='gcc.exe' OR Name='cc.exe' OR Name='cl.exe' OR Name='link.exe' OR Name='lld.exe'" | Select-Object ProcessId,ParentProcessId,CreationDate,Name,ExecutablePath,CommandLine)
[PSCustomObject]@{ComputerName=$o.CSName;LastBootUpTimeUTC=$o.LastBootUpTime.ToUniversalTime().ToString('o');OSVersion=$o.Version;BuildNumber=$o.BuildNumber;BootEvents=$a;BootKindEvents=$b;TargetedProcesses=$p}|ConvertTo-Json -Depth 6 -Compress
"""
    result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, encoding="utf-8-sig", timeout=30,
                            **resource_native.hidden_process_options())
    after = point()
    value = {"schema": "POST_BOOT_HOST_OBSERVATION_V1", "project_root": str(root),
             "before": before, "after": after, "wmi_return_code": result.returncode,
             "wmi_stdout": result.stdout, "wmi_stderr": result.stderr,
             "wmi": strict(result.stdout) if result.returncode == 0 else {}}
    normalize_host_observation(value)
    return value


def check_original_lock(root, bid, receipt):
    native = _static_native_grant_evidence
    native.check_lock(root, bid, receipt)


def retired_receipt(root, bid, receipt):
    locks = _static_lean_resource_lock
    if not os.path.lexists(locks._retired_path(root, bid)):
        return False
    locks.verify_retired_build_receipt(root, bid, receipt)
    # A later legitimate canonical holder does not alter this permanently
    # retained original inode. Never delete or examine that later lock here.
    return True


def retire_original_lock(root, bid, receipt):
    locks = _static_lean_resource_lock
    destination = locks._retired_path(root, bid)
    locks._check_parents(destination)
    destination.parent.mkdir(parents=False, exist_ok=True)
    locks._check_parents(destination)
    locks.retire_build_for_main_adoption(root, bid, receipt)


def check_row(current, original, prepared=None):
    need(current is not None, "ORIGINAL_ROW_MISSING")
    actual = dict(current)
    if prepared is not None:
        need(actual["state"] == "FAILED" and actual["tokens"] == 0
             and actual["exit_code"] == prepared["facts"]["failure"]["actual_head_exit_code"]
             and actual["finished_at"] == prepared["settled_at"], "PREPARED_ROW_CHANGED")
        for field in ("state", "tokens", "exit_code", "finished_at"):
            actual[field] = original[field]
    need(actual == original, "ORIGINAL_ROW_CAS_CHANGED")


def exclusive(db, original, prepared=False):
    rows = [dict(r) for r in db.execute(
        "SELECT build_id,state,tokens FROM builds WHERE state IN ('QUEUED','DEFERRED','RUNNING') OR tokens>0")]
    expected = [] if prepared else [{"build_id": original["build_id"], "state": "RUNNING", "tokens": 1}]
    need(rows == expected, "OTHER_CURRENT_BUILD_OR_TOKEN")


def history(db, context):
    chain = []
    bid = context["request"]["build_id"]
    for event in db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (bid,)):
        payload = strict(event["payload"])
        if payload.get("kind") not in {PREP, DONE}:
            continue
        need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
             and payload["scope"] == SCOPE and payload["request"] == context["request_ref"]
             and payload["seal_sha256"] == context["seal_sha256"]
             and payload["facts"] == context["facts"] and payload["proof_kind"] == "NONE"
             and payload["mathematical_pass"] is False and payload["historical_closure_rewritten"] is False
             and payload["original_evidence_changed"] is False and payload["processes_terminated"] == 0,
             "RECOVERY_EVENT_CHAIN_CHANGED")
        need((event["task_id"], event["run_id"]) ==
             (payload["repair_owner"]["task_id"], payload["repair_owner"]["run_id"]), "RECOVERY_AUTHOR_EVENT_BINDING")
        need((not chain and payload["kind"] == PREP) or
             (len(chain) == 1 and payload["kind"] == DONE and payload["preparation_event"] == chain[0][0]),
             "RECOVERY_PHASE_CHAIN")
        instant(payload["settled_at"])
        if payload["kind"] == PREP:
            need(payload["accounting"] == "ORIGINAL_NATIVE_RESOURCE_FAILURE_ONLY", "PREPARED_ACCOUNTING_SCOPE")
            validate_fresh_epoch(context["facts"]["epoch"], payload["fresh_host_observation"])
        else:
            need(payload["resource_lock_retired"] is True and payload["outcome"] == "FAILED_ENV_RESOURCE_NO_MATH"
                 and payload["settled_at"] == chain[0][1]["settled_at"]
                 and type(payload["previously_retired"]) is bool, "RETIRED_ACCOUNTING_SCOPE")
            if payload["fresh_host_observation"] is not None:
                validate_fresh_epoch(context["facts"]["epoch"], payload["fresh_host_observation"])
            else:
                need(payload["previously_retired"] is True, "MISSING_RETIREMENT_HOST_OBSERVATION")
        chain.append((event["event_id"], payload))
    return chain


def record(root, db, kind, context, owner, extra):
    emit_event = _static_store.emit_event
    payload = dict(extra, kind=kind, scope=SCOPE, request=context["request_ref"],
                   seal_sha256=context["seal_sha256"], facts=context["facts"], repair_owner=owner,
                   proof_kind="NONE", mathematical_pass=False, historical_closure_rewritten=False,
                   original_evidence_changed=False, processes_terminated=0)
    return emit_event(db, "PROGRESS", task_id=owner["task_id"], run_id=owner["run_id"],
                      build_id=context["request"]["build_id"], agent="main", payload=payload, root=root)


def transition(root, db, args):
    context = load_context(root, db, args.request)
    request, facts, original = context["request"], context["facts"], context["original_row"]
    bid, receipt = request["build_id"], facts["original_lock"]
    chain = history(db, context)
    first = chain[0][1] if chain else None
    check_row(db.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone(), original, first)
    if chain and chain[-1][1]["kind"] == DONE:
        need(retired_receipt(root, bid, receipt), "SETTLED_ORIGINAL_LOCK_MISSING")
        need(args.seal_sha256 in (None, context["seal_sha256"]), "COMPLETED_SEAL_MISMATCH")
        return {"phase": "ALREADY_SETTLED", "event_id": chain[-1][0], "build_id": bid,
                "seal_sha256": context["seal_sha256"], "proof_kind": "NONE"}
    owner = current_owner(root, db, args, request)
    already_retired = bool(first and retired_receipt(root, bid, receipt))
    if not already_retired:
        exclusive(db, original, bool(first))
        check_original_lock(root, bid, receipt)
    observation = None
    if not already_retired:
        observation = probe_current(root)
        validate_fresh_epoch(facts["epoch"], observation)
        check_current_writers(observation, root, original)
    if args.phase == "inspect":
        return {"phase": "INSPECT", "build_id": bid, "seal_sha256": context["seal_sha256"],
                "repair_owner": owner, "facts": facts, "fresh_host_observation": observation,
                "preparation_event": chain[0][0] if chain else None, "retired": already_retired}
    need(args.phase in {"prepare", "settle"} and args.seal_sha256 == context["seal_sha256"], "EXPLICIT_MAIN_SEAL")
    if not chain:
        need(args.phase == "prepare" and args.preparation_event is None, "PREPARATION_REQUIRED")
        # Second source/authority read under the same DB and resource mutex.
        need(load_context(root, db, args.request) == context
             and current_owner(root, db, args, request) == owner, "PREPARATION_RECHECK_CHANGED")
        check_original_lock(root, bid, receipt)
        exclusive(db, original)
        at = datetime.now(timezone.utc).isoformat()
        rc = facts["failure"]["actual_head_exit_code"]
        changed = db.execute("UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=? "
                             "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL "
                             "AND pid=? AND run_id=? AND task_id=?",
                             (at, rc, bid, original["pid"], original["run_id"], original["task_id"])).rowcount
        need(changed == 1, "FAILURE_ACCOUNTING_CAS")
        event = record(root, db, PREP, context, owner,
                       {"settled_at": at, "fresh_host_observation": observation,
                        "accounting": "ORIGINAL_NATIVE_RESOURCE_FAILURE_ONLY"})
        return {"phase": "PREPARED", "event_id": event, "build_id": bid,
                "seal_sha256": context["seal_sha256"], "proof_kind": "NONE"}
    if args.phase == "prepare":
        need(args.preparation_event in (None, chain[0][0]), "PREPARATION_EVENT_MISMATCH")
        return {"phase": "ALREADY_PREPARED", "event_id": chain[0][0], "build_id": bid,
                "seal_sha256": context["seal_sha256"], "proof_kind": "NONE"}
    need(args.preparation_event == chain[0][0], "PREPARATION_EVENT_MISMATCH")
    if not already_retired:
        need(load_context(root, db, args.request) == context
             and current_owner(root, db, args, request) == owner, "RETIREMENT_RECHECK_CHANGED")
        check_original_lock(root, bid, receipt)
        exclusive(db, original, True)
        retire_original_lock(root, bid, receipt)
    need(retired_receipt(root, bid, receipt), "ORIGINAL_RETIRED_INODE_REQUIRED")
    # A crash after handle rename but before COMMIT is replayed from PREP plus
    # the exact retained inode. No second token release, no canonical path unlink.
    event = record(root, db, DONE, context, owner,
                   {"preparation_event": chain[0][0], "settled_at": first["settled_at"],
                    "previously_retired": already_retired, "fresh_host_observation": observation,
                    "resource_lock_retired": True, "outcome": "FAILED_ENV_RESOURCE_NO_MATH"})
    return {"phase": "SETTLED", "event_id": event, "build_id": bid,
            "seal_sha256": context["seal_sha256"], "proof_kind": "NONE"}


def cmd_reconcile_post_boot(args):
    require_main_actor = _static_core.require_main_actor
    canonical_database = _static_late_native_publication_r12.canonical_database
    connect = _static_store.connect; begin_immediate = _static_store.begin_immediate; rollback = _static_store.rollback
    locks = _static_lean_resource_lock
    if not require_main_actor(args, COMMAND):
        return 1
    root = Path(args.root).resolve()
    need(Path(__file__).resolve() == root / MODULE, "INSTALLED_MODULE_ORIGIN")
    db = None
    try:
        storage = canonical_database(root, args.db)
        # Acquisition and retirement use this SAME kernel mutex as Broker. It
        # remains held through COMMIT, including the filesystem/ledger handoff.
        with locks.native_slot_transition(root / "tools/coordinator/.lean_resource.lock"):
            if args.phase == "inspect":
                db = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
            else:
                db = connect(Path(args.db), root)
                begin_immediate(db)
            need(canonical_database(root, args.db, db) == storage, "DATABASE_IDENTITY_CHANGED")
            result = transition(root, db, args)
            db.execute("ROLLBACK" if args.phase == "inspect" else "COMMIT")
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError,
            sqlite3.Error, subprocess.SubprocessError, ET.ParseError) as exc:
        if db is not None:
            rollback(db)
        print("POST_BOOT_FAILURE_RECONCILIATION_REFUSED=" + str(exc))
        return 1
    finally:
        if db is not None:
            db.close()
