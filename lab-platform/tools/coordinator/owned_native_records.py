"""Native record structure and original ledger identities, without dispatch.

These functions interpret existing immutable evidence and exact B1/B2 job rows.
They never start processes, update SQLite, issue grants, or authorize reuse.
"""
from __future__ import annotations
from build_evidence_io import _main_killed_json_object
import build_evidence_io as evidence_io

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
from typing import Any, Optional

import arch2_job_members as native
import build_resources as resources
import build_intent_policy as intent
from build_evidence_io import _ordinary_lean_need
import lean_resource_lock as lean_lock
import owned_job_production_protocol as protocol
from core import PolicyError

OWNED_LEAN_MODE = "BUILD_RUNNER_ORDINARY_LEAN_V3"
OWNED_LEAN_SUBJECT_SCHEMA = "ORDINARY_LEAN_COMMAND_SUBJECT_V3"
OWNED_LEAN_WAIT_SCHEMA = "ORDINARY_LEAN_ORIGINAL_WAIT_V3"
OWNED_LEAN_METADATA_SCHEMA = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3"
# Wire V4 keeps the same owned execution protocol and every historical profile.
# The original subject digest binds this explicit selection before native GO.
OWNED_LEAN_METADATA_SCHEMA_V4 = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"
OWNED_LEAN_METADATA_SCHEMAS = frozenset({OWNED_LEAN_METADATA_SCHEMA, OWNED_LEAN_METADATA_SCHEMA_V4})
OWNED_LEAN_CURRENT_METADATA_SCHEMA = OWNED_LEAN_METADATA_SCHEMA_V4
OWNED_LEAN_INPUTS_AFTER_SCHEMA = "OWNED_LEAN_INPUTS_AFTER_V1"
OWNED_LEAN_METADATA_MAX_BYTES = 30000
OWNED_LEAN_LAUNCH_SCHEMA = "ORDINARY_LEAN_CHILD_LAUNCH_V3"
ROOT_MODULE_TARGETS = frozenset({"FinitePGroups", "FinitePGroups.Audit.FullCertification", "Audit.FullCertification"})


def check_source_origin(root: Path) -> None:
    expected = root.resolve() / "tools/coordinator"
    if (Path(__file__).resolve() != expected / "owned_native_records.py"
            or Path(protocol.__file__).resolve() != expected / "owned_job_production_protocol.py"
            or protocol.SCHEMA != "OWNED_JOB_PRODUCTION_PROTOCOL_V1"):
        raise PolicyError("ORDINARY_LEAN_V3:VERSIONED_EVIDENCE_READER_REQUIRED")


def parse_build_argv(row: sqlite3.Row) -> list[str]:
    raw = row["cmd"] if row is not None else "[]"
    try:
        argv = json.loads(raw or "[]")
    except (TypeError, json.JSONDecodeError):
        return []
    return list(argv) if isinstance(argv, list) else []


def job_context(row, command=None) -> dict:
    """Exact original B1/B2 row, independent of current scheduling policy."""
    kind, target = str(row["build_kind"]), str(row["validated_target"])
    if kind == "LEAN_FILE" and target.strip():
        canonical, cls = ["lake", "env", "lean", target.strip().replace("\\", "/")], "B1"
    elif kind == "LAKE_MODULE" and target.strip() and target.strip() not in ROOT_MODULE_TARGETS:
        resources.module_source_relative(target)
        canonical, cls = ["lake", "build", target.strip()], "B2"
    else:
        raise PolicyError("ORDINARY_LEAN_V2:ACTUAL_CANONICAL_ROW_REQUIRED")
    if (parse_build_argv(row) != canonical or (command is not None and list(command) != canonical)
            or str(row["command_origin"]) != "MAIN_CANONICAL_BUILDER" or str(row["class"]) != cls):
        raise PolicyError("ORDINARY_LEAN_V2:ACTUAL_CANONICAL_ROW_REQUIRED")
    fields = ("build_id", "build_kind", "validated_target", "command_origin", "class",
              "content_key", "source_fingerprint", "task_id", "run_id", "worker_id",
              "lease_id", "source_request_id", "source_request_sha256", "provenance_status")
    value = {key: str(row[key] or "") for key in fields}
    value.update(schema="ORDINARY_LEAN_JOB_CONTEXT_V2", command=canonical,
        content_fingerprint_sha256=hashlib.sha256(
            str(row["content_fingerprint"] or "").encode("utf-8")).hexdigest())
    return value


def _ordinary_lean_paths(root: Path, build_id: str) -> dict[str, Path]:
    if re.fullmatch(r"[A-Za-z0-9._-]+", build_id) is None:
        raise PolicyError("ORDINARY_LEAN_V2:BUILD_ID")
    base = Path(root).resolve() / ".coord/build_exit" / build_id
    return {key: Path(str(base) + suffix) for key, suffix in (
        ("rc", ".rc"), ("pending_rc", ".ordinary.pending-rc"), ("stdout", ".stdout"),
        ("stderr", ".stderr"), ("metadata", ".metadata.json"),
        ("launch", ".ordinary.launch.json"), ("wait", ".ordinary.wait.json"),
        ("context", ".ordinary.context.json"),
        ("supervisor_launch", ".ordinary.supervisor.launch.json"),
        ("controller_wait", ".ordinary.controller.wait.json"),
        ("handoff", ".ordinary.handoff.json"), ("controller", ".ordinary.controller.json"),
        ("supervisor_stdout", ".supervisor.stdout"), ("supervisor_stderr", ".supervisor.stderr"))}


def _owned_lean_paths(root: Path, build_id: str) -> dict[str, Path]:
    paths = _ordinary_lean_paths(root, build_id)
    base = Path(root).resolve() / ".coord/build_exit" / build_id
    paths.update({key: Path(str(base) + suffix) for key, suffix in (
        ("resources", ".resources.json"),
        ("inputs_after", ".owned.inputs.after.json"),
        ("prelaunch_authority", ".owned.main.authority.json"),
        ("main_job_offer", ".owned.main.job.offer.json"),
        ("main_empty_custody", ".owned.main.empty.custody.json"),
        ("main_custody", ".owned.main.custody.json"),
        ("main_ack", ".owned.main.ack.json"),
        ("main_leaf_wait", ".owned.main.leaf.wait.json"),
        ("main_closure", ".owned.main.closure.json"),
        ("main_resource_terminal", ".owned.main.resource.terminal.json"),
        ("retired_lock", ".owned.retired-resource.receipt"),
        ("runner_terminal", ".owned.terminal.json"))})
    return paths


def metadata_inputs_field(metadata):
    """Select the exact wire, without reinterpreting a V4 record as old V3."""
    need = _ordinary_lean_need
    need(type(metadata) is dict and metadata.get("schema") in OWNED_LEAN_METADATA_SCHEMAS,
         "OWNED_METADATA_WIRE_SCHEMA")
    subject = metadata.get("subject")
    need(type(subject) is dict, "OWNED_METADATA_WIRE_SUBJECT")
    if metadata["schema"] == OWNED_LEAN_METADATA_SCHEMA_V4:
        need(subject.get("metadata_schema") == OWNED_LEAN_METADATA_SCHEMA_V4
             and "inputs_after" not in metadata and "inputs_after_ref" in metadata,
             "V4_METADATA_WIRE_BINDING")
        return "inputs_after_ref"
    need("metadata_schema" not in subject and "inputs_after_ref" not in metadata
         and "inputs_after" in metadata, "V3_METADATA_WIRE_BINDING")
    return "inputs_after"


def read_metadata_inputs_after(root, metadata, job, *, checked=None):
    """Read complete original after observations; this grants no currentness.

    A V4 ref is confined to the exact original BuildID path. Its subject and
    original wait bind the same native interval, and the unabridged vector must
    equal the recorded before vector. The main interval reader separately checks
    the actual wait, the original Job/ACK chain, every source and final raw refs.
    """
    need = _ordinary_lean_need
    field = metadata_inputs_field(metadata)
    subject = metadata["subject"]
    inputs = subject.get("inputs_before")
    protocol.reference_vector(inputs)
    need(subject.get("job") == job and metadata.get("subject_sha256") == protocol.digest(subject),
         "OWNED_METADATA_INPUT_SUBJECT")
    if field == "inputs_after":
        after = metadata[field]
    else:
        root = Path(root).resolve()
        paths = _owned_lean_paths(root, job["build_id"])
        binding = protocol.reference(metadata[field])
        need(binding["path"] == paths["inputs_after"].relative_to(root).as_posix()
             and 0 < binding["bytes"] < OWNED_LEAN_METADATA_MAX_BYTES,
             "V4_INPUTS_AFTER_REFERENCE_SCOPE")
        raw, actual = evidence_io._ordinary_lean_read(
            root, paths["inputs_after"], OWNED_LEAN_METADATA_MAX_BYTES - 1)
        need(actual == binding, "V4_INPUTS_AFTER_REFERENCE")
        value = evidence_io._ordinary_lean_json(raw.decode("utf-8"))
        need(type(value) is dict and set(value) == {
            "schema", "build_id", "subject_sha256", "original_wait", "inputs_after"}
             and value["schema"] == OWNED_LEAN_INPUTS_AFTER_SCHEMA
             and value["build_id"] == job["build_id"]
             and value["subject_sha256"] == metadata["subject_sha256"],
             "V4_INPUTS_AFTER_INTERVAL")
        wait = protocol.reference(value["original_wait"])
        protocol.reference(metadata.get("original_wait"))
        need(wait == metadata["original_wait"]
             and wait["path"] == paths["wait"].relative_to(root).as_posix(),
             "V4_INPUTS_AFTER_ORIGINAL_WAIT")
        after = value["inputs_after"]
        if checked is not None:
            need(type(checked) is list, "V4_INPUTS_AFTER_CHECKED_SINK")
            checked.append(actual)
    protocol.reference_vector(after)
    need(after == inputs, "OWNED_METADATA_INPUT_CHANGED")
    return after


def _ordinary_lean_native(identity: dict, pid: int, executable: str,
                          before: str, after: str, exited: str | None = None,
                          finished: str | None = None) -> None:
    _ordinary_lean_need(type(identity) is dict and set(identity) == {
        "schema", "status", "pid", "creation_filetime_100ns", "image_path", "observed_at_utc", "basis"},
        "NATIVE_FIELDS")
    _ordinary_lean_need(identity["schema"] == "WINDOWS_PROCESS_HANDLE_IDENTITY_V1"
                        and identity["status"] == "OBSERVED"
                        and identity["basis"] == "ORIGINAL_POPEN_HANDLE"
                        and type(pid) is int and pid > 0
                        and type(identity["pid"]) is int and identity["pid"] == pid
                        and type(identity["creation_filetime_100ns"]) is int
                        and identity["creation_filetime_100ns"] > 0, "NATIVE_IDENTITY")
    image = identity["image_path"]
    _ordinary_lean_need(type(image) is str and Path(image).is_absolute()
                        and os.path.normcase(str(Path(image).resolve()))
                        == os.path.normcase(str(Path(executable).resolve())), "NATIVE_IMAGE")
    def instant(value):
        _ordinary_lean_need(type(value) is str and bool(value), "NATIVE_TIME")
        parsed = datetime.fromisoformat(value)
        _ordinary_lean_need(parsed.tzinfo is not None, "NATIVE_TIMEZONE")
        return parsed.astimezone(timezone.utc)
    def ticks(value):
        delta = value - datetime(1601, 1, 1, tzinfo=timezone.utc)
        return ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10
    a, b, observed = (instant(value) for value in (before, after, identity["observed_at_utc"]))
    creation = identity["creation_filetime_100ns"]
    _ordinary_lean_need(a <= b <= observed and ticks(a) <= creation <= ticks(b), "NATIVE_WINDOW")
    if exited is not None or finished is not None:
        _ordinary_lean_need(observed <= instant(exited) <= instant(finished), "NATIVE_EXIT_ORDER")




def _owned_lean_ack_event(conn, job, envelope, offer, custody=None):
    """Read the real committed existing-ledger event; no synthetic ACK row."""
    ack = envelope["ack"]
    protocol.validate_ack(envelope, offer, custody, now_utc=ack["committed_at_utc"])
    event = conn.execute("SELECT * FROM events WHERE event_id=?", (ack["event_id"],)).fetchone()
    if (event is None or event["event_type"] != "PROGRESS" or event["agent"] != "main"
            or event["task_id"] != job["task_id"] or event["run_id"] != job["run_id"]
            or event["build_id"] != job["build_id"]):
        raise PolicyError("ORDINARY_LEAN_V3:COMMITTED_MAIN_ACK_EVENT_REQUIRED")
    value = _main_killed_json_object(event["payload"])
    expected = {"kind": "OWNED_JOB_MAIN_ACK_V1", "schema": "ORDINARY_LEAN_MAIN_ACK_EVENT_V3",
        "job_sha256": protocol.digest(job), "offer_sha256": protocol.digest(offer),
        "custody_sha256": ack["custody_sha256"], "authority_sha256": protocol.digest(ack["authority"]),
        "original_lock": ack["authority"]["original_lock"], "owner": ack["authority"]["owner"]}
    if value != expected or protocol.instant(event["ts"]) > protocol.instant(ack["committed_at_utc"]):
        raise PolicyError("ORDINARY_LEAN_V3:COMMITTED_MAIN_ACK_EVENT_BINDING")
    return event


def _original_build_lock_receipt(conn: sqlite3.Connection, row: sqlite3.Row) -> Optional[dict[str, Any]]:
    """Read only the acquisition recorded by this job's original canonical grant."""
    try:
        event = conn.execute(
            "SELECT task_id,run_id,payload FROM events WHERE event_type='BUILD_GRANTED' "
            "AND build_id=? ORDER BY event_id DESC LIMIT 1", (row["build_id"],),
        ).fetchone()
        if (event is None or event["task_id"] != row["task_id"]
                or event["run_id"] != row["run_id"]):
            return None
        payload = _main_killed_json_object(event["payload"])
        receipt = payload.get("resource_lock_receipt")
        holder = "BUILD:" + str(row["build_id"]) + ":" + str(row["class"]).upper()
        if (payload.get("class") != str(row["class"]).upper()
                or payload.get("drain") is not True
                or not isinstance(receipt, dict)
                or receipt.get("schema") != lean_lock.SCHEMA
                or receipt.get("evidence_kind") != "ACQUIRED_HANDLE"
                or receipt.get("holder") != holder):
            return None
        return receipt
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, IndexError):
        return None


def _owned_lean_decode_state(value, *, job_handle, duplicated, empty=None):
    """Decode recorded native buffers without relabelling their handle basis."""
    protocol.need(type(value) is dict and set(value) == {
        "raw_query", "accounting", "limits", "member_pids", "empty"}, "TERMINAL_JOB_STATE_FIELDS")
    raw = value["raw_query"]
    protocol.need(type(raw) is dict and set(raw) == {"schema", "basis", "job_handle",
        "pointer_bytes", "accounting_class", "accounting_returned_bytes", "accounting_hex",
        "limits_class", "limits_returned_bytes", "limits_hex", "observed_before_utc", "observed_after_utc"},
        "TERMINAL_JOB_QUERY_FIELDS")
    protocol.need(raw["schema"] == ("OWNED_NAMED_JOB_QUERY_V1" if duplicated else native.QUERY_SCHEMA)
        and raw["basis"] == ("DUPLICATE_OF_ORIGINAL_CREATEJOB_HANDLE" if duplicated
                              else "ORIGINAL_CREATEJOB_HANDLE")
        and type(raw["job_handle"]) is int and raw["job_handle"] == job_handle > 0
        and raw["pointer_bytes"] == 8 and raw["accounting_class"] == 1 and raw["limits_class"] == 2,
        "TERMINAL_JOB_QUERY_BASIS")
    accounting_raw, limits_raw = bytes.fromhex(raw["accounting_hex"]), bytes.fromhex(raw["limits_hex"])
    protocol.need(raw["accounting_returned_bytes"] == len(accounting_raw) == 48
        and raw["limits_returned_bytes"] == len(limits_raw) == 64, "TERMINAL_JOB_QUERY_LENGTH")
    accounting = dict(zip(native.ACCOUNTING_FIELDS, struct.unpack("<qqqqIIII", accounting_raw)))
    limits = dict(zip(native.LIMIT_FIELDS, struct.unpack("<qqI4xQQI4xQII", limits_raw)))
    protocol.need(all(type(v) is int and v >= 0 for v in accounting.values())
        and accounting == value["accounting"] and limits == value["limits"]
        and limits["LimitFlags"] == 0x2308
        and protocol.instant(raw["observed_before_utc"]) <= protocol.instant(raw["observed_after_utc"]),
        "TERMINAL_JOB_QUERY_DECODE")
    pids = value["member_pids"]
    protocol.need(type(pids) is list and all(type(pid) is int and pid > 0 for pid in pids)
        and len(pids) == len(set(pids)) and type(value["empty"]) is bool,
        "TERMINAL_JOB_PID_LIST")
    proven_empty = accounting["ActiveProcesses"] == 0 and pids == []
    protocol.need(value["empty"] == proven_empty and (empty is None or proven_empty == empty),
                  "TERMINAL_JOB_EMPTINESS")
    return value


def ordinary_job_context(row: sqlite3.Row, command=None) -> dict:
    if (str(row["class"]), str(row["build_kind"])) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}:
        return job_context(row, command)
    canonical = intent._recorded_intent_command(str(row["build_kind"]), str(row["validated_target"]))
    kind = str(row["build_kind"])
    if kind == "LAKE_MODULE":
        resources.module_source_relative(str(row["validated_target"]))
    if (not intent.ordinary_monitored(row) or parse_build_argv(row) != canonical
            or (command is not None and list(command) != canonical)
            or str(row["command_origin"]) != "MAIN_CANONICAL_BUILDER"
            or str(row["class"]) != intent._recorded_build_policy(kind, str(row["validated_target"]))["resource_class"]):
        raise PolicyError("ORDINARY_LEAN_V2:ACTUAL_CANONICAL_ROW_REQUIRED")
    fields = ("build_id", "build_kind", "validated_target", "command_origin", "class",
              "content_key", "source_fingerprint", "task_id", "run_id", "worker_id",
              "lease_id", "source_request_id", "source_request_sha256", "provenance_status")
    value = {key: str(row[key] or "") for key in fields}
    value.update(schema="ORDINARY_LEAN_JOB_CONTEXT_V2", command=canonical,
        content_fingerprint_sha256=hashlib.sha256(
            str(row["content_fingerprint"] or "").encode("utf-8")).hexdigest())
    return value


def owned_runner_sidecars(exit_path):
    return {key: exit_path.with_suffix(suffix) for key, suffix in (
        ("job_offer", ".owned.job.offer.json"),
        ("main_job_held", ".owned.main.job.held.json"),
        ("launch_offer", ".owned.launch.offer.json"),
        ("go_intent", ".owned.go.intent.json"),
        ("go_return", ".owned.go.return.json"),
        ("native_wait", ".owned.native.wait.json"),
        ("head_close", ".owned.head.close.json"),
        ("main_head_closed", ".owned.main.head.closed.json"),
        ("resources", ".resources.json"),
        ("terminal", ".owned.terminal.json"),
        ("inputs_after", ".owned.inputs.after.json"),
    )}


def owned_heads_closed(observations):
    return (type(observations) is list and len(observations) == 2
        and all(type(item) is dict and set(item) == {"role", "handle", "entered", "returned"}
                and type(item["role"]) is str
                and type(item["handle"]) is int and item["handle"] > 0
                and item["entered"] is True and item["returned"] is True
                for item in observations)
        and {item["role"] for item in observations} == {"hThread", "hProcess"}
        and len({item["handle"] for item in observations}) == 2)


def validate_leaf_launch(row, metadata, launch, launch_ref):
    """Exact original CreateProcess identity and launch window, shared by readers."""
    need = _ordinary_lean_need
    pid, command = metadata["child_pid"], metadata["subject"]["actual_command"]
    identity = metadata["child_creation_identity"]
    need(type(identity) is dict and set(identity) == {"basis", "pid", "process_handle",
        "thread_id", "creation_filetime_100ns", "image_path", "observed_at_utc",
        "is_process_in_this_job", "job_handle"}
        and identity["basis"] == "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE"
        and identity["pid"] == pid and identity["is_process_in_this_job"] is True
        and all(type(identity[k]) is int and identity[k] > 0 for k in
                ("pid", "process_handle", "thread_id", "creation_filetime_100ns", "job_handle"))
        and os.path.normcase(str(Path(identity["image_path"]).resolve())) ==
            os.path.normcase(str(Path(command[0]).resolve())), "V3_ORIGINAL_NATIVE_IDENTITY")
    before = protocol.instant(metadata["child_start_observed_before_utc"])
    after = protocol.instant(metadata["child_start_observed_after_utc"])
    observed = protocol.instant(identity["observed_at_utc"])
    def ticks(value):
        delta = value - datetime(1601, 1, 1, tzinfo=timezone.utc)
        return ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10
    need(before <= observed <= after
         and ticks(before) <= identity["creation_filetime_100ns"] <= ticks(after)
         and after <= protocol.instant(metadata["child_exit_observed_after_utc"])
            <= protocol.instant(metadata["finished_at_utc"]), "V3_NATIVE_CREATION_WAIT_WINDOW")
    need(launch == {"schema": OWNED_LEAN_LAUNCH_SCHEMA,
        "subject_sha256": metadata["subject_sha256"], "supervisor_pid": row["pid"],
        "child_pid": pid, "child_creation_identity": identity,
        "createprocess_before_utc": metadata["child_start_observed_before_utc"],
        "createprocess_after_utc": metadata["child_start_observed_after_utc"]}
        and metadata["launch"] == launch_ref, "V3_NATIVE_LAUNCH")
    return identity, ticks(before)
