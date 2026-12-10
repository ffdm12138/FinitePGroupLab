"""R128 signed read-only diagnostic requests and raw host observations.

Only a trusted controller with restricted Windows rights can execute a request.
This module performs no execution, scheduling, replay or mathematical acceptance.
The trusted publisher owns its spool directories; the child receives no spool rights.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import tempfile

SCHEMA = "FPG_LIGHT_COMPUTE_REQUEST_R128_V1"
RECEIPT = "FPG_LIGHT_COMPUTE_RECEIPT_R128_V1"
RESERVE = 3 << 30
ID = re.compile(r"FPGC-[A-Z0-9]+(?:-[A-Z0-9]+)*")
HASH = re.compile(r"[0-9a-f]{64}")


class ComputeContractError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ComputeContractError(reason)


def encoded(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def path_at(root, name):
    require(isinstance(name, str) and name, "REFERENCE_PATH")
    rel = PurePosixPath(name)
    windows = PureWindowsPath(name)
    require(not windows.anchor and not rel.is_absolute() and str(rel) == name
            and ".." not in rel.parts and all(not part.endswith((".", " "))
            and not PureWindowsPath(part).is_reserved() for part in rel.parts)
            and not re.search(r'[\\:<>"|?*\x00-\x1f]', name), "REFERENCE_PATH")
    path = root.joinpath(*rel.parts)
    require(path.resolve() == path and path.is_relative_to(root), "REFERENCE_REPARSE")
    return path


def reference(root, ref):
    require(type(ref) is dict and set(ref) == {"path", "sha256"}
            and isinstance(ref["sha256"], str) and HASH.fullmatch(ref["sha256"]), "REFERENCE_FORMAT")
    path = path_at(root, ref["path"])
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(actual == ref["sha256"], "SOURCE_SHA_MISMATCH")
    return path


def inspect(root, request):
    root = Path(root).resolve()
    require(type(request) is dict and set(request) == {"schema", "job_id", "entry", "reads",
            "kind", "output_dir", "min_available_physical_bytes", "exclusive_resource", "retry_policy"},
            "REQUEST_FIELDS")
    name = request["job_id"]
    require(request["schema"] == SCHEMA and isinstance(name, str) and len(name) <= 90
            and ID.fullmatch(name), "REQUEST_ID")
    require(request["kind"] == "NON_CERTIFYING_READ_ONLY_DIAGNOSTIC"
            and request["exclusive_resource"] == "LEAN_OR_PAID_SCAN_ONE_HEAD"
            and request["retry_policy"] == "NO_AUTOMATIC_REPLAY", "NON_CERTIFYING_SCOPE")
    require(type(request["min_available_physical_bytes"]) is int
            and request["min_available_physical_bytes"] >= RESERVE, "MEMORY_RESERVE")
    require(request["output_dir"] == "work/compute/" + name + "/", "OUTPUT_SCOPE")
    path_at(root, request["output_dir"].rstrip("/"))
    entry = reference(root, request["entry"])
    require(entry.suffix == ".py" and entry.is_relative_to(root / "work/session"), "ENTRY_SCOPE")
    reads = request["reads"]
    require(type(reads) is list and 1 <= len(reads) <= 128, "READ_SCOPE")
    paths = {entry}
    for ref in reads:
        path = reference(root, ref)
        require(path not in paths, "DUPLICATE_SOURCE")
        paths.add(path)
    return {"job_id": name, "request_sha256": hashlib.sha256(encoded(request)).hexdigest(),
            "job_started": False, "mathematical_certificate_authorized": False}


def _publish(path, data):
    """Atomic no-replace, including concurrent attempts or publisher death before linking."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def create_request(root, request):
    status = inspect(root, request)
    root = Path(root).resolve()
    name = "work/compute/requests/" + status["job_id"] + ".json"
    _publish(path_at(root, name), encoded(request))
    return dict(status, request_path=name)


def record_terminal(root, request, observation):
    """Retain OS measurements even on failure. A raw receipt cannot certify a proof."""
    root = Path(root).resolve()
    # Retain failures after post-launch source drift as well. Authority is the
    # exact published request, never a fresh self-reported input fingerprint.
    name = request["job_id"]
    require(isinstance(name, str) and ID.fullmatch(name) and len(name) <= 90, "REQUEST_ID")
    signed = path_at(root, "work/compute/requests/" + name + ".json").read_bytes()
    require(signed == encoded(request), "REQUEST_BINDING")
    fields = {"request_sha256", "pid", "creation_filetime", "native_exit_code", "wait_result",
              "cpu_100ns", "wall_100ns", "read_bytes", "write_bytes", "read_operations", "write_operations",
              "physical_available_min_bytes", "private_peak_bytes", "commit_safe", "disk_safe",
              "job_limit_safe", "restricted_execution", "descendants_empty", "result"}
    require(type(observation) is dict and set(observation) == fields, "OBSERVATION_FIELDS")
    require(observation["request_sha256"] == hashlib.sha256(signed).hexdigest(), "REQUEST_DIGEST")
    for key in ("pid", "creation_filetime"):
        require(type(observation[key]) is int and observation[key] > 0, "NATIVE_IDENTITY")
    for key in ("native_exit_code", "wait_result", "cpu_100ns", "wall_100ns", "read_bytes", "write_bytes",
                "read_operations", "write_operations", "physical_available_min_bytes", "private_peak_bytes"):
        require(type(observation[key]) is int and observation[key] >= 0, "NATIVE_MEASUREMENT")
    flags = ("commit_safe", "disk_safe", "job_limit_safe", "restricted_execution", "descendants_empty")
    require(all(type(observation[k]) is bool for k in flags), "NATIVE_GUARD")
    ref = observation["result"]
    if ref is not None:
        require(type(ref) is dict and ref.get("path") == request["output_dir"] + "result.json",
                "RESULT_SCOPE")
        reference(root, ref)
    try:
        inspect(root, request)
        inputs_current = True
    except (OSError, ValueError):
        inputs_current = False
    normal = (ref is not None and inputs_current and all(observation[k] for k in flags)
              and observation["physical_available_min_bytes"] >= request["min_available_physical_bytes"]
              and observation["wait_result"] == 0 and observation["native_exit_code"] == 0)
    record = {"schema": RECEIPT, "job_id": name, "observation": observation,
              "classification": "RAW_EVIDENCE_REVIEW_NEEDED" if normal else "RAW_FAILURE_REVIEW_NEEDED",
              "inputs_current": inputs_current, "proof_certified": False, "performance_accepted": False}
    _publish(path_at(root, "work/compute/receipts/" + name + ".json"), encoded(record))
    return record
