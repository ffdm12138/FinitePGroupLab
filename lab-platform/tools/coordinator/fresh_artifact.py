"""Finite Main-only source-to-new-artifact recipe; no checker or cache promotion.

This first recipe supports the existing non-module KernelProjectionRank source.
Only Main's canonical job can select it. The output subtree comes from Build ID,
never a caller path. Existing Lake artifacts and receipts are not overwritten.
Successful output binding is deliberately not full dependency qualification.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from planning_input_paths import artifact_path as _plain_path

FRESH_KIND = "LEAN_FRESH_ARTIFACT"
FRESH_TAG = "LEAN_FRESH_ARTIFACT_V1"
FRESH_TARGET = "FinitePGroups/FrontierR4/KernelProjectionRank.lean"
FRESH_ROOT = ".coord/fresh_artifacts"
FRESH_SCHEMA = "FRESH_SOURCE_ARTIFACT_RESULT_V1"
REQUIRED_SUFFIXES = (".olean", ".ilean", ".c")
OPTIONAL_SUFFIXES = (".olean.server", ".olean.private", ".ir", ".ir.sig")
ALL_SUFFIXES = REQUIRED_SUFFIXES + OPTIONAL_SUFFIXES
INPUT_PATHS = (
    FRESH_TARGET, "lean-toolchain", "lakefile.toml", "lake-manifest.json",
    "tools/coordinator/fresh_artifact.py", "tools/coordinator/build_runner.py",
    "tools/coordinator/builds.py", "tools/coordinator/core.py",
    "tools/coordinator/main_cli.py",
)
JOB_FIELDS = (
    "build_id", "task_id", "run_id", "build_kind", "validated_target",
    "command_origin", "source_request_id", "source_request_sha256",
    "source_fingerprint", "content_key", "content_fingerprint", "provenance_status",
    "resource_class", "policy_version", "command_template_version", "intent_key",
    "scheduling_policy",
)
_BID = re.compile(r"B-[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")


def canonical_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False).encode("utf-8")).hexdigest()



def _read_regular(path: Path, *, nonempty: bool = False) -> bytes:
    _plain_path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("FRESH_ARTIFACT_NOT_REGULAR")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read()
        closed = os.fstat(stream.fileno())
    after = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(opened) or identity(opened) != identity(closed) or identity(closed) != identity(after):
        raise ValueError("FRESH_ARTIFACT_CHANGED_DURING_READ")
    if len(raw) != after.st_size or (nonempty and not raw):
        raise ValueError("FRESH_ARTIFACT_EMPTY_OR_TRUNCATED")
    return raw


def _binding(root: Path, path: Path, *, nonempty: bool = False) -> dict:
    raw = _read_regular(path, nonempty=nonempty)
    name = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    return {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _json_file(path: Path) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("FRESH_ARTIFACT_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    result = json.loads(_read_regular(path).decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("FRESH_ARTIFACT_JSON_OBJECT_REQUIRED")
    return result


def validate_fresh_target(root: Path, target: str) -> tuple[bool, str, str, Path | None]:
    if target != FRESH_TARGET:
        return False, "FRESH_ARTIFACT_PILOT_TARGET_REQUIRED", "", None
    try:
        path = root.resolve() / FRESH_TARGET
        raw = _read_regular(path, nonempty=True)
        # The v1 output requirement is for this ordinary source, not Lean's
        # module/postponeCompile/leanir recipe. Refuse a changed header layout.
        if not raw.startswith(b"import "):
            raise ValueError("FRESH_ARTIFACT_NON_MODULE_PILOT_HEADER_REQUIRED")
        return True, "", FRESH_TARGET, path
    except (OSError, ValueError) as exc:
        return False, str(exc), "", None


def fresh_source_fingerprint(root: Path, target: str) -> str:
    valid, reason, _, path = validate_fresh_target(root, target)
    if not valid:
        raise ValueError(reason)
    return _binding(root.resolve(), path, nonempty=True)["sha256"]


def _toolchain_identity(root: Path) -> dict:
    pinned = _read_regular(root / "lean-toolchain", nonempty=True).decode("utf-8-sig").strip()
    if not re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", pinned):
        raise ValueError("FRESH_ARTIFACT_TOOLCHAIN_UNSUPPORTED")
    elan = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan")).absolute()
    directory = elan / "toolchains" / pinned.replace("/", "--").replace(":", "---") / "bin"
    tools = {}
    for name in ("lake", "lean"):
        path = directory / (name + (".exe" if os.name == "nt" else ""))
        _plain_path(path)
        observed = _binding(root, path, nonempty=True)
        tools[name] = {**observed, "path": str(path)}
    return {"pinned": pinned, "tools": tools}


def fresh_input_snapshot(root: Path, target: str) -> dict:
    root = root.resolve()
    valid, reason, _, _ = validate_fresh_target(root, target)
    if not valid:
        raise ValueError(reason)
    return {
        "files": [_binding(root, root / rel, nonempty=True) for rel in INPUT_PATHS],
        "toolchain": _toolchain_identity(root),
        "recipe": FRESH_TAG,
        "input_scope": "TARGET_CONFIG_RECIPE_AND_PINNED_BINARIES_ONLY",
        "import_artifact_closure_qualified": False,
    }


def fresh_fingerprint(root: Path, target: str) -> tuple[str, str]:
    value = {"class": "B1", "target": target, "argv": [FRESH_TAG, target],
             "fresh_inputs": fresh_input_snapshot(root, target)}
    return canonical_hash(value), json.dumps(value, ensure_ascii=False, sort_keys=True)


def fresh_fingerprint_is_bound(value: dict) -> bool:
    try:
        if set(value) != {"class", "target", "argv", "fresh_inputs"}:
            return False
        if value["class"] != "B1" or value["target"] != FRESH_TARGET or value["argv"] != [FRESH_TAG, FRESH_TARGET]:
            return False
        inputs = value["fresh_inputs"]
        if inputs["recipe"] != FRESH_TAG or inputs["import_artifact_closure_qualified"] is not False:
            return False
        files = inputs["files"]
        if [item["path"] for item in files] != list(INPUT_PATHS):
            return False
        tools = inputs["toolchain"]["tools"]
        if set(tools) != {"lake", "lean"}:
            return False
        return all(type(item["bytes"]) is int and item["bytes"] > 0
                   and isinstance(item["sha256"], str) and _SHA.fullmatch(item["sha256"])
                   and isinstance(item["path"], str) and bool(item["path"])
                   for item in [*files, *tools.values()])
    except (KeyError, TypeError, AttributeError):
        return False


def fresh_output_dir(root: Path, build_id: str) -> Path:
    if not isinstance(build_id, str) or _BID.fullmatch(build_id) is None:
        raise ValueError("FRESH_ARTIFACT_BUILD_ID_INVALID")
    path = root.resolve() / FRESH_ROOT / build_id
    _plain_path(path)
    return path


def output_paths(root: Path, build_id: str) -> dict[str, Path]:
    output = fresh_output_dir(root, build_id)
    stem = output / Path(FRESH_TARGET).with_suffix("")
    return {suffix: Path(str(stem) + suffix) for suffix in ALL_SUFFIXES}


def require_fresh_outputs_absent(root: Path, build_id: str) -> None:
    root = root.resolve()
    output = fresh_output_dir(root, build_id)
    paths = [output]
    for suffix in (".rc", ".metadata.json", ".stdout", ".stderr"):
        paths.append(root / ".coord/build_exit" / (build_id + suffix))
    for path in paths:
        _plain_path(path)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("FRESH_ARTIFACT_PREEXISTING_OUTPUT:" + path.relative_to(root).as_posix())


def actual_command(root: Path, build_id: str, inputs: dict) -> list[str]:
    paths = output_paths(root, build_id)
    tools = inputs["toolchain"]["tools"]
    result = [tools["lake"]["path"], "env", tools["lean"]["path"], FRESH_TARGET]
    for flag, suffix in (("-o", ".olean"), ("-i", ".ilean"), ("-c", ".c")):
        result.extend([flag, paths[suffix].relative_to(root.resolve()).as_posix()])
    return result


def broker_job(row) -> dict:
    return {**{key: row[key] for key in JOB_FIELDS}, "command": json.loads(row["cmd"])}








def validate_fresh_result(root: Path, row) -> dict:
    """Main finalization binds current bytes; compiler rc alone is insufficient."""
    root = root.resolve()
    build_id = str(row["build_id"])
    result_path = fresh_output_dir(root, build_id) / "result.json"
    result = _json_file(result_path)
    metadata_path = root / ".coord/build_exit" / (build_id + ".metadata.json")
    metadata = _json_file(metadata_path)
    expected_job = broker_job(row)
    before = json.loads(row["content_fingerprint"])["fresh_inputs"]
    prepared = result.get("prepared")
    if not isinstance(prepared, dict):
        raise ValueError("FRESH_ARTIFACT_PREPARED_EVIDENCE_MISSING")
    expected_command = actual_command(root, build_id, before)
    paths = output_paths(root, build_id)
    ref = _binding(root, result_path, nonempty=True)
    if (result.get("schema") != FRESH_SCHEMA or result.get("broker_job") != expected_job
            or prepared.get("broker_job") != expected_job
            or prepared.get("inputs_before") != before
            or result.get("inputs_after") != before
            or fresh_input_snapshot(root, row["validated_target"]) != before
            or result.get("inputs_unchanged") is not True
            or result.get("fresh_artifacts_verified") is not True
            or result.get("errors") != []
            or result.get("runtime_qualified") is not False or result.get("baseline_qualified") is not False):
        raise ValueError("FRESH_ARTIFACT_INPUT_OR_RESULT_MISMATCH")
    if (prepared.get("schema") != "FRESH_SOURCE_ARTIFACT_PREPARED_V1"
            or prepared.get("output_directory") != fresh_output_dir(root, build_id).relative_to(root).as_posix()
            or prepared.get("output_directory_was_absent") is not True
            or prepared.get("output_paths_were_absent") != [p.relative_to(root).as_posix() for p in paths.values()]
            or prepared.get("required_suffixes") != list(REQUIRED_SUFFIXES)
            or prepared.get("optional_suffixes") != list(OPTIONAL_SUFFIXES)
            or prepared.get("actual_command") != expected_command
            or result.get("actual_command") != expected_command):
        raise ValueError("FRESH_ARTIFACT_RECIPE_OR_ABSENCE_MISMATCH")
    pid = result.get("child_pid")
    if (type(pid) is not int or pid <= 0 or type(result.get("actual_child_exit_code")) is not int
            or result["actual_child_exit_code"] != 0 or result.get("captured_after_actual_wait") is not True
            or metadata.get("schema") != "BUILD_RUNNER_LOG_V1" or metadata.get("state") != "FINISHED"
            or metadata.get("command") != [FRESH_TAG, FRESH_TARGET]
            or metadata.get("actual_command") != expected_command
            or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
            or metadata.get("fresh_artifact_prepared") != prepared
            or metadata.get("artifact_receipt") != ref
            or metadata.get("artifact_observation_error") is not None
            or metadata.get("returncode_kind") != "ACTUAL_CHILD_EXIT"
            or metadata.get("returncode") != 0 or metadata.get("child_returncode") != 0
            or metadata.get("child_pid") != pid or metadata.get("runner_error") is not None
            or metadata.get("runner_pid") != row["pid"] or metadata.get("supervisor_pid") != row["pid"]
            or metadata.get("cwd") != str(root)):
        raise ValueError("FRESH_ARTIFACT_ACTUAL_PROCESS_MISMATCH")
    if set(result.get("outputs", {})) != set(ALL_SUFFIXES):
        raise ValueError("FRESH_ARTIFACT_OUTPUT_GROUP_MISMATCH")
    for suffix, path in paths.items():
        output = result["outputs"][suffix]
        try:
            current = _binding(root, path, nonempty=True)
        except FileNotFoundError:
            if suffix in REQUIRED_SUFFIXES or output != {"status": "ABSENT", "binding": None}:
                raise ValueError("FRESH_ARTIFACT_REQUIRED_OUTPUT_MISSING")
        else:
            if output != {"status": "OBSERVED", "binding": current}:
                raise ValueError("FRESH_ARTIFACT_OUTPUT_BYTES_CHANGED")
    expected_raw = {suffix[1:]: _binding(root, root / ".coord/build_exit" / (build_id + suffix))
                    for suffix in (".stdout", ".stderr")}
    if result.get("raw_streams") != expected_raw:
        raise ValueError("FRESH_ARTIFACT_RAW_STREAM_CHANGED")
    return {"path": ref["path"], "bytes": ref["bytes"], "sha256": ref["sha256"],
            "source_sha256": before["files"][0]["sha256"], "actual_child_pid": pid,
            "actual_child_exit_code": 0, "runtime_qualified": False, "baseline_qualified": False}
