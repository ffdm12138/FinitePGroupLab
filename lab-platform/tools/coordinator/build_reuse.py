"""Fail-closed reuse of finished *module* Lake builds, and B1 import readiness.

This module never writes task/build state, starts Lake, or accepts a theorem.
The Main broker decides when to use the proposed existing build ID.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Callable

from lean_resource_lock import SCHEMA as LOCK_RECEIPT_SCHEMA

MODULE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
BUILD_ID = re.compile(r"B-[A-Za-z0-9_-]+\Z")
IMPORT_LINE = re.compile(r"(?m)^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)\s*(?:--[^\n]*)?$")


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve()) and path.resolve() == path
    except (OSError, RuntimeError):
        return False


def _nonempty(path: Path, root: Path) -> bool:
    try:
        return _inside(path, root) and path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _module_paths(root: Path, module: str) -> tuple[Path, Path] | None:
    if not isinstance(module, str) or MODULE_NAME.fullmatch(module) is None:
        return None
    base = Path(*module.split("."))
    source = root / base.with_suffix(".lean")
    artifact = root / ".lake/build/lib/lean" / base.with_suffix(".olean")
    return source, artifact


def _datetime_timestamp(value: str) -> float | None:
    try:
        return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError, OverflowError):
        return None


def module_output_evidence(
    root: Path, module: str, *,
    successful_finish: str | None = None,
    legacy_time_checks: bool = True,
) -> dict[str, str] | None:
    """Read stable output bytes; legacy V1 additionally checks its time window.

    V3 reuse is governed by exact source/output SHA and the native producer's
    bound receipts. Touching unchanged bytes does not change that authority.
    This helper alone never establishes kernel/source equivalence.
    """
    pair = _module_paths(root, module)
    if pair is None:
        return None
    source, output = pair
    if not _nonempty(source, root) or not _nonempty(output, root):
        return None
    try:
        src_stat, out_stat = source.stat(), output.stat()
    except OSError:
        return None
    # Preserve the historical V1 reader; V3 content evidence does not use mtime.
    if legacy_time_checks and out_stat.st_mtime + 1.0 < src_stat.st_mtime:
        return None
    if legacy_time_checks and successful_finish is not None:
        finished = _datetime_timestamp(successful_finish)
        if finished is None or out_stat.st_mtime > finished + 3.0:
            # Artifact changed after recorded proof run: don't trust history.
            return None
    try:
        raw = output.read_bytes()
        after = output.stat()
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if identity(after) != identity(out_stat) or len(raw) != out_stat.st_size:
            return None
        artifact_sha = hashlib.sha256(raw).hexdigest()
    except OSError:
        return None
    return {"artifact": output.relative_to(root).as_posix(),
            "artifact_sha256": artifact_sha,
            "artifact_bytes": str(out_stat.st_size)}


def _canonical_runner_pass(root: Path, build_id: str, command: list[str],
                           output: dict[str, str]) -> bool:
    if BUILD_ID.fullmatch(build_id) is None:
        return False
    base = root / ".coord/build_exit"
    meta, stdout = base / (build_id + ".metadata.json"), base / (build_id + ".stdout")
    if not _nonempty(meta, root) or not _nonempty(stdout, root) or meta.stat().st_size > 16384:
        return False
    try:
        payload = json.loads(meta.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return False
        receipt = payload.get("artifact_receipt")
        child = payload.get("child_pid")
        if (payload.get("schema") != "BUILD_RUNNER_LOG_V1"
                or payload.get("state") != "FINISHED"
                or type(payload.get("returncode")) is not int or payload["returncode"] != 0
                or type(payload.get("child_returncode")) is not int or payload["child_returncode"] != 0
                or type(child) is not int or child <= 0
                or payload.get("returncode_kind") != "ACTUAL_CHILD_EXIT"
                or payload.get("command") != command
                or payload.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or Path(str(payload.get("cwd", ""))).resolve() != root.resolve()
                or not isinstance(receipt, dict)):
            return False
        if (receipt.get("schema") != "BUILD_RUNNER_ARTIFACT_V1"
                or receipt.get("build_id") != build_id
                or receipt.get("target") != command[2]
                or receipt.get("command") != command
                or type(receipt.get("child_pid")) is not int
                or receipt.get("child_pid") != child
                or receipt.get("captured_after_child_exit") is not True
                or receipt.get("artifact") != output["artifact"]
                or receipt.get("artifact_sha256") != output["artifact_sha256"]
                or type(receipt.get("artifact_bytes")) is not int
                or receipt["artifact_bytes"] != int(output["artifact_bytes"])):
            return False
        times = [_datetime_timestamp(payload.get("child_exit_observed_after_utc")),
                 _datetime_timestamp(receipt.get("observed_at_utc")),
                 _datetime_timestamp(payload.get("finished_at_utc"))]
        if any(value is None for value in times) or not times[0] <= times[1] <= times[2]:
            return False
        with stdout.open("rb") as stream:
            stream.seek(max(0, stdout.stat().st_size - 8192))
            tail = stream.read()
        return b"Build completed successfully" in tail
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        return False


def _qualified_owned_observation(root, row, payload, granted, metadata, terminal_observer):
    """Use Main's native verifier; no callback means no new V3 authority."""
    if (not callable(terminal_observer)
            or granted.get("ordinary_execution_protocol") != "OWNED_JOB_PRODUCTION_PROTOCOL_V1"
            or granted.get("ordinary_runner_mode") != "BUILD_RUNNER_ORDINARY_LEAN_V3"
            or (row["class"], row["build_kind"]) not in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}):
        return None
    try:
        observed = terminal_observer(root, row, 0)
    except Exception:
        return None
    if (type(observed) is not dict or observed.get("terminal") is not True
            or type(observed.get("child_returncode")) is not int or observed["child_returncode"] != 0
            or type(observed.get("child_pid")) is not int or observed["child_pid"] <= 0
            or observed["child_pid"] != payload["child_pid"]
            or observed["child_pid"] != metadata.get("child_pid")
            or observed.get("reason") != ""
            or observed.get("resource_quiescence_qualified") is not True
            or observed.get("inputs_current") is not True
            or observed.get("controller_wait_observed") is not True
            or type(observed.get("canonical_runner_returncode")) is not int
            or observed["canonical_runner_returncode"] != 0
            or observed.get("supervisor_returncode_basis") != "ORIGINAL_CONTROLLER_POPEN_WAIT"
            or observed.get("native_identity_scope") != "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB"
            or payload.get("strict_inputs_current") is not True
            or payload.get("resource_quiescence_qualified") is not True
            or payload.get("native_identity_scope") != observed["native_identity_scope"]
            or type(payload.get("canonical_runner_returncode")) is not int
            or payload["canonical_runner_returncode"] != observed["canonical_runner_returncode"]
            or payload.get("supervisor_returncode_basis") != observed["supervisor_returncode_basis"]
            or observed.get("metadata_path") != ".coord/build_exit/" + str(row["build_id"]) + ".metadata.json"):
        return None
    for key, event_key, suffix in (
            ("original_wait", "ordinary_lean_original_wait", ".ordinary.wait.json"),
            ("controller", "ordinary_lean_controller", ".ordinary.controller.json"),
            ("main_ack", "owned_job_main_ack", ".owned.main.ack.json"),
            ("main_job_closure", "owned_job_main_closure", ".owned.main.closure.json")):
        ref = observed.get(key)
        if (type(ref) is not dict or set(ref) != {"path", "bytes", "sha256"}
                or ref.get("path") != ".coord/build_exit/" + str(row["build_id"]) + suffix
                or type(ref.get("bytes")) is not int or ref["bytes"] <= 0
                or type(ref.get("sha256")) is not str or re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is None
                or payload.get(event_key) != ref):
            return None
    if row["build_kind"] == "LAKE_MODULE":
        module = observed.get("module_artifact_observation")
        if (type(module) is not dict or module.get("current") is not True
                or payload.get("ordinary_module_artifact_observation") != module):
            return None
    if (("dependency_manifest" in observed or "dependency_manifest" in payload)
            and observed.get("dependency_manifest") != payload.get("dependency_manifest")):
        return None
    return {"schema": metadata["schema"], "observation": observed}


def _read_runner_metadata(root: Path, build_id: str) -> tuple[dict, int] | None:
    """Read one bounded, stable metadata snapshot without trusting filesystem age."""
    path = root / ".coord/build_exit" / (build_id + ".metadata.json")
    try:
        if not _nonempty(path, root) or path.stat().st_size > 262144:
            return None
        before = path.stat()
        with path.open("rb") as stream:
            raw = stream.read(262145)
        after = path.stat()
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if (len(raw) > 262144 or len(raw) != before.st_size
                or identity(before) != identity(after) or not _inside(path, root)):
            return None
        metadata = json.loads(raw.decode("utf-8"))
        return (metadata, len(raw)) if isinstance(metadata, dict) else None
    except (OSError, ValueError):
        return None


def _qualified_build_evidence(
    conn: sqlite3.Connection,
    root: Path,
    row: sqlite3.Row,
    content_key: str,
    fingerprint: str,
    *, terminal_observer: Callable[[Path, Any, int], dict] | None = None,
) -> dict | None:
    """Join current fingerprints, Main ledger and one versioned runner result."""
    try:
        cls, kind = str(row["class"]), str(row["build_kind"])
        target = str(row["validated_target"] or "")
        command = json.loads(row["cmd"] or "[]")
        if kind == "LEAN_FILE" and cls == "B1":
            normalized = target.replace("\\", "/")
            if (not normalized.endswith(".lean") or normalized.startswith("/")
                    or ":" in normalized or ".." in normalized.split("/")):
                return None
            canonical = ["lake", "env", "lean", normalized]
        elif kind == "LAKE_MODULE" and cls in {"B2", "B3"} and MODULE_NAME.fullmatch(target):
            canonical = ["lake", "build", target]
        elif kind == "LAKE_PROJECT_CHECK" and cls == "B3" and not target:
            canonical = ["lake", "build"]
        else:
            # BASIS_REPLAY has separate environment validation, not an ordinary child.
            return None
        if (row["state"] != "DONE" or type(row["exit_code"]) is not int
                or row["exit_code"] != 0 or command != canonical
                or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] not in {
                    "MAIN_STRUCTURED_VALIDATED", "LEASE_AND_SCOPE_VALIDATED",
                    "MAIN_REVALIDATION_VALIDATED"}
                or row["admission_status"] != "ACCEPTED"
                or row["command_template_version"] != "BUILD_INTENT_V1"
                or not content_key or row["content_key"] != content_key
                or not fingerprint or row["content_fingerprint"] != fingerprint):
            return None
        supplied = json.loads(fingerprint)
        producer = supplied.get("neg_cache") if isinstance(supplied, dict) else None
        if (not isinstance(producer, dict)
                or not all(key in producer for key in
                           ("class", "cmd", "targets", "imports", "toolchain", "options"))
                or supplied.get("class") != cls or producer.get("class") != cls
                or supplied.get("argv") != command or producer.get("cmd") != command
                or supplied.get("target") != target):
            return None
        # An earlier PASS cannot hide a later unqualified terminal observation.
        for event in conn.execute(
            "SELECT event_id,event_type,task_id,run_id,payload FROM events "
            "WHERE build_id=? AND event_type IN ('BUILD_PASS','BUILD_FAIL','PROGRESS') "
            "ORDER BY event_id DESC", (row["build_id"],),
        ):
            payload = json.loads(event["payload"] or "{}")
            if not isinstance(payload, dict):
                return None
            if (event["event_type"] != "PROGRESS"
                    or payload.get("kind") == "BUILD_RESULT_UNQUALIFIED"):
                break
        else:
            return None
        if (event["event_type"] != "BUILD_PASS"
                or str(event["task_id"] or "") != str(row["task_id"] or "")
                or str(event["run_id"] or "") != str(row["run_id"] or "")
                or payload.get("kind") != "BUILD_RESULT"
                or payload.get("class") != cls
                or payload.get("stale_input") is not False
                or payload.get("execution_observed") is not True
                or payload.get("supervisor_exit_observed") is not True
                or payload.get("process_started") is not True
                or payload.get("resource_lock_receipt_present") is not True
                or payload.get("resource_lock_released") is not True
                or payload.get("actual_process_kind") != "LAKE_CHILD"
                or payload.get("child_termination_reason") != ""
                or payload.get("fingerprint_error")
                or any(type(payload.get(key)) is not int or payload[key] != 0
                       for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code"))
                or payload.get("content_key") != content_key
                or payload.get("admission_content_key") != content_key
                or payload.get("recomputed_content_key") != content_key
                or payload.get("content_fingerprint") != fingerprint
                or payload.get("recomputed_content_fingerprint") != fingerprint
                or (cls == "B3" and payload.get("tree_health") != "TREE_GREEN")):
            return None
        grant = conn.execute(
            "SELECT event_id,task_id,run_id,payload FROM events "
            "WHERE event_type='BUILD_GRANTED' AND build_id=? ORDER BY event_id DESC LIMIT 1",
            (row["build_id"],),
        ).fetchone()
        if (grant is None or grant["event_id"] >= event["event_id"]
                or str(grant["task_id"] or "") != str(row["task_id"] or "")
                or str(grant["run_id"] or "") != str(row["run_id"] or "")):
            return None
        granted = json.loads(grant["payload"] or "{}")
        receipt = granted.get("resource_lock_receipt") if isinstance(granted, dict) else None
        holder = "BUILD:" + str(row["build_id"]) + ":" + cls
        if (not isinstance(receipt, dict) or granted.get("class") != cls
                or granted.get("drain") is not True
                or receipt.get("schema") != LOCK_RECEIPT_SCHEMA
                or receipt.get("evidence_kind") != "ACQUIRED_HANDLE"
                or receipt.get("holder") != holder):
            return None
        identity = receipt.get("identity")
        fields = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
        if (not isinstance(identity, dict) or set(identity) != set(fields)
                or any(type(identity[key]) is not int or identity[key] < 0 for key in fields)
                or not identity["dev"] or not identity["ino"]
                or identity["size"] != len(holder.encode("utf-8"))):
            return None
        bid = str(row["build_id"])
        if BUILD_ID.fullmatch(bid) is None:
            return None
        root = root.resolve()
        snapshot = _read_runner_metadata(root, bid)
        if snapshot is None:
            return None
        metadata, metadata_bytes = snapshot
        if metadata.get("schema") in {"BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"}:
            return _qualified_owned_observation(root, row, payload, granted, metadata, terminal_observer)
        # An original V3 grant can never be reinterpreted as historical V1
        # evidence by replacing or deleting the runner's schema/version.
        if ("ordinary_execution_protocol" in granted or "ordinary_runner_mode" in granted
                or metadata_bytes > 65536):
            return None
        supervisor, child = row["pid"], metadata.get("child_pid")
        if (metadata.get("schema") != "BUILD_RUNNER_LOG_V1"
                or metadata.get("state") != "FINISHED"
                or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or metadata.get("command") != command
                or type(supervisor) is not int or supervisor <= 0
                or type(metadata.get("runner_pid")) is not int or metadata["runner_pid"] != supervisor
                or type(metadata.get("supervisor_pid")) is not int or metadata["supervisor_pid"] != supervisor
                or type(child) is not int or child <= 0 or child == supervisor
                or type(payload.get("child_pid")) is not int or payload["child_pid"] != child
                or metadata.get("returncode_kind") != "ACTUAL_CHILD_EXIT"
                or any(type(metadata.get(key)) is not int or metadata[key] != 0
                       for key in ("returncode", "child_returncode"))
                or metadata.get("runner_error") is not None
                or not isinstance(metadata.get("cwd"), str)
                or Path(metadata["cwd"]).resolve() != root):
            return None
        times = [_datetime_timestamp(metadata.get(key)) for key in (
            "child_start_observed_before_utc", "child_start_observed_after_utc",
            "child_exit_observed_after_utc", "finished_at_utc")]
        if (all(value is not None for value in times)
                and all(left <= right for left, right in zip(times, times[1:]))):
            return {"schema": "BUILD_RUNNER_LOG_V1"}
        return None
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, IndexError):
        return None


def qualified_build_pass(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row,
    content_key: str, fingerprint: str, *,
    terminal_observer: Callable[[Path, Any, int], dict] | None = None,
) -> bool:
    """Qualified execution, independent of mathematical certification.

    Main supplies its read-only native terminal verifier for V3. Missing,
    downgraded or mismatched V3 evidence is never treated as legacy V1.
    A B2 output additionally needs strict_reusable_module_build's SHA binding.
    """
    return _qualified_build_evidence(conn, root, row, content_key, fingerprint,
        terminal_observer=terminal_observer) is not None


def _complete_dependency_observation(value) -> bool:
    """Require the native verifier's complete closure, not its old target-only flag."""
    fields = {"schema", "authority", "current", "manifest", "basis", "toolchain",
              "closure_sha256", "file_count", "bytes"}
    if (type(value) is not dict or set(value) != fields
            or value["schema"] != "LEAN_LEAF_DEPENDENCY_OBSERVATION_V1"
            or value["authority"] != "MAIN_REDERIVED_COMPLETE_FROZEN_IMPORT_AND_ARTIFACT_CLOSURE"
            or value["current"] is not True
            or type(value["toolchain"]) is not str
            or re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", value["toolchain"]) is None
            or type(value["closure_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", value["closure_sha256"]) is None
            or type(value["file_count"]) is not int or not 1 <= value["file_count"] <= 80000
            or type(value["bytes"]) is not int or value["bytes"] <= 0):
        return False
    for key in ("manifest", "basis"):
        ref = value[key]
        if (type(ref) is not dict or set(ref) != {"path", "bytes", "sha256"}
                or type(ref["path"]) is not str or not ref["path"] or "\\" in ref["path"]
                or ":" in ref["path"] or any(x in {"", ".", ".."} for x in ref["path"].split("/"))
                or type(ref["bytes"]) is not int or ref["bytes"] <= 0
                or type(ref["sha256"]) is not str or re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is None):
            return False
    return (value["manifest"]["path"] != value["basis"]["path"]
            and value["bytes"] >= value["manifest"]["bytes"] + value["basis"]["bytes"])


def _owned_module_output_matches(root, row, observed, output):
    """Only a verified new target output may originate reusable V3 evidence."""
    module = observed.get("module_artifact_observation")
    if (type(module) is not dict or module.get("current") is not True
            or (module.get("recipe"), module.get("origin_observation")) not in {
                ("LEAN_EXPLICIT_SETUP_COMMAND_V1", "NEW_TARGET_OUTPUT"),
                ("LEAN_EXPLICIT_SETUP_COMMAND_V2", "FRESH_RECOMPILATION_MATCHING_EXISTING_CANONICAL")}
            or module.get("source_artifact_assurance") != "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"
            or module.get("fresh_kernel_replay") is not False
            or module.get("mathematical_acceptance") is not False):
        return False
    # The explicit-setup producer has its own immutable record schema.  A
    # historical module observation cannot be upgraded by relabelling authority.
    for key, suffix in (("binding", ".explicit.outputs.json"), ("before", ".explicit.before.json"),
                        ("publication", ".explicit.publication.json")):
        ref = module.get(key)
        if (type(ref) is not dict or set(ref) != {"path", "bytes", "sha256"}
                or ref.get("path") != ".coord/build_exit/" + str(row["build_id"]) + suffix
                or type(ref.get("bytes")) is not int or ref["bytes"] <= 0
                or type(ref.get("sha256")) is not str or re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is None):
            return False
    artifact = {"path": output["artifact"], "bytes": int(output["artifact_bytes"]),
                "sha256": output["artifact_sha256"]}
    outputs = module.get("outputs")
    if type(outputs) is not dict or outputs.get("olean") != {"state": "PRESENT", "binding": artifact}:
        return False
    if type(outputs["olean"]["binding"].get("bytes")) is not int:
        return False
    source_ref = module.get("source")
    if type(source_ref) is not dict or type(source_ref.get("bytes")) is not int:
        return False
    pair = _module_paths(root, str(row["validated_target"]))
    if pair is None or not _nonempty(pair[0], root):
        return False
    source = pair[0]
    before = source.stat()
    with source.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    after = source.stat()
    identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return (_inside(source, root) and identity(before) == identity(after)
            and digest == row["source_fingerprint"]
            and module.get("source") == {"path": source.relative_to(root).as_posix(),
                                        "bytes": before.st_size, "sha256": digest})


def strict_reusable_module_build(
    conn: sqlite3.Connection,
    root: Path,
    *,
    cls: str,
    kind: str,
    argv: list[str],
    target: str,
    content_key: str,
    content_fingerprint: str,
    source_fingerprint: str,
    force_revalidate: bool = False,
    required_build_id: str = "",
    terminal_observer: Callable[[Path, Any, int], dict] | None = None,
) -> dict[str, str] | None:
    """Return provenanced previous success or None. No side effects.

    Only an exact B2 LAKE_MODULE may skip a fresh execution. B3, LEAN_FILE,
    BASIS_REPLAY and all explicitly requested revalidations stay genuine.
    """
    if force_revalidate or cls != "B2" or kind != "LAKE_MODULE":
        return None
    if argv != ["lake", "build", target]:
        return None
    if _module_paths(root, target) is None:
        return None
    try:
        supplied = json.loads(content_fingerprint)
        producer = supplied.get("neg_cache") if isinstance(supplied, dict) else None
        if (not isinstance(producer, dict)
                or not all(key in producer for key in
                           ("class", "cmd", "targets", "imports", "toolchain", "options"))
                or supplied.get("argv") != argv or producer.get("cmd") != argv
                or supplied.get("class") != cls or producer.get("class") != cls):
            return None
    except (TypeError, ValueError):
        return None
    imports_ready, _missing = file_imports_oleans_ready(root, target, legacy_time_checks=False)
    if not imports_ready:
        # Even a present target .olean cannot excuse missing direct imports.
        return None
    # Avoid accidental acceptance of a 128-bit short-key collision: the whole
    # imported-source/target/toolchain/options fingerprint must agree.
    for row in conn.execute(
        "SELECT * FROM builds WHERE state='DONE' AND exit_code=0 "
        "AND class='B2' AND build_kind='LAKE_MODULE' "
        "AND validated_target=? AND content_key=? "
        "ORDER BY finished_at DESC, created_at DESC LIMIT 32",
        (target, content_key),
    ):
        try:
            if required_build_id and row["build_id"] != required_build_id:
                continue
            if (row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] not in {
                    "MAIN_STRUCTURED_VALIDATED", "LEASE_AND_SCOPE_VALIDATED"}
                or row["admission_status"] != "ACCEPTED"
                or row["command_template_version"] != "BUILD_INTENT_V1"
                or not str(row["task_id"] or "")
                or not str(row["run_id"] or "")
                or row["content_fingerprint"] != content_fingerprint
                or row["source_fingerprint"] != source_fingerprint
                or json.loads(row["cmd"]) != argv):
                continue
            execution = _qualified_build_evidence(conn, root, row, content_key,
                content_fingerprint, terminal_observer=terminal_observer)
            if execution is None:
                continue
            owned = execution["schema"] in {"BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"}
            if owned:
                if not _complete_dependency_observation(execution["observation"].get("dependency_manifest")):
                    continue
            elif not file_imports_oleans_ready(root, target)[0]:
                continue  # Preserve the legacy V1 import timestamp gate.
            output = module_output_evidence(root, target, successful_finish=row["finished_at"],
                legacy_time_checks=execution["schema"] == "BUILD_RUNNER_LOG_V1")
            if output is None:
                continue
            if owned:
                if not _owned_module_output_matches(root, row, execution["observation"], output):
                    continue
            elif not _canonical_runner_pass(root, str(row["build_id"]), argv, output):
                continue
            return {
                "build_id": str(row["build_id"]),
                "task_id": str(row["task_id"]),
                "run_id": str(row["run_id"]),
                "content_key": content_key,
                **output,
            }
        except (KeyError, IndexError, TypeError, ValueError, OSError, json.JSONDecodeError):
            continue
    return None


def file_imports_oleans_ready(root: Path, module: str, *,
                             legacy_time_checks: bool = True) -> tuple[bool, list[str]]:
    """Conservative B1 hint for a PROOF card, not a new proof or kernel gate."""
    pair = _module_paths(root, module)
    if pair is None or not _nonempty(pair[0], root):
        return False, ["SOURCE_MODULE_MISSING"]
    source = pair[0]
    missing: list[str] = []
    try:
        contents = source.read_text(encoding="utf-8")
        for dep in IMPORT_LINE.findall(contents):
            if dep.startswith("Mathlib"):
                output = root / ".lake/packages/mathlib/.lake/build/lib/lean" / Path(*dep.split(".")).with_suffix(".olean")
                dep_source = root / ".lake/packages/mathlib" / Path(*dep.split(".")).with_suffix(".lean")
            elif dep.startswith("FinitePGroups"):
                output = root / ".lake/build/lib/lean" / Path(*dep.split(".")).with_suffix(".olean")
                dep_source = root / Path(*dep.split(".")).with_suffix(".lean")
            else:
                # Other library packages may be supported by Lake's search path,
                # but absence of a checked path cannot license the fast route.
                missing.append("UNMAPPED_IMPORT:" + dep)
                continue
            if not _nonempty(output, root):
                missing.append("MISSING_OLEAN:" + dep)
            elif (legacy_time_checks and dep_source.is_file()
                  and output.stat().st_mtime + 1.0 < dep_source.stat().st_mtime):
                missing.append("STALE_OLEAN:" + dep)
    except OSError as exc:
        return False, ["IMPORT_SCAN_ERROR:" + type(exc).__name__]
    return not missing, missing
