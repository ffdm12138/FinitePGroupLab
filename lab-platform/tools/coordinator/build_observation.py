"""Main-owned, explicitly selected Phase I build observation sidecars.

This module does not acquire/release the Lean lock, authorize arbitrary commands,
modify fingerprints, or qualify effective runtime inputs. Its receipt checks
validate structure; the Main call site supplies the real committed acquisition.
Files are sampled independently with stable lstat/fstat checks, not an atomic
repository snapshot or proof of code already loaded by the coordinator.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import types
import subprocess
from _frozen_importlib import ModuleSpec
from _frozen_importlib_external import SourceFileLoader

import runtime_observation as observation_core
import scoped_native_runtime as runtime_identity

SPEC_SCHEMA = "BUILD_OBSERVATION_SPEC_V1"
GRANT_SCHEMA = "BUILD_OBSERVATION_GRANT_V1"
RUNNER_VERSION = "BUILD_RUNNER_OBSERVATION_V1"
RECORD_SCHEMA = "BUILD_OBSERVATION_RECORD_V1"
SOURCE_FILES = (
    "tools/coordinator/builds.py",
    "tools/coordinator/build_runner.py",
    "tools/coordinator/main_cli.py",
    "tools/coordinator/build_observation.py",
    "tools/coordinator/runtime_observation.py",
    "tools/coordinator/lean_resource_lock.py",
)
CORE_PATH = "tools/coordinator/runtime_observation.py"
CORE_BYTES = 12409
CORE_SHA256 = "0451ff639abe7aea8a1d7e9f32c64277035f4e96777e6b0b4db7c31592be2109"
ENV_NAMES = (
    "PATH", "PATHEXT", "SystemRoot", "WINDIR", "COMSPEC", "USERPROFILE",
    "HOME", "ELAN_HOME", "ELAN_TOOLCHAIN", "LEAN_PATH", "LEAN_SRC_PATH",
    "LEAN_SYSROOT", "LEAN_NUM_THREADS", "LAKE_HOME", "CC", "CXX", "AR",
    "LD", "INCLUDE", "LIB", "LIBPATH", "TEMP", "TMP",
)
MAX_SPEC_BYTES = 65536
MAX_SOURCE_BYTES = 1048576
MAX_FINGERPRINT_BYTES = 1048576
MAX_GRANT_BYTES = 2097152
MAX_ENV_KEYS = 16384
MAX_ENV_VALUE_CHARS = 65536
MAX_ENV_SELECTED_UTF8_BYTES = 262144
MAX_RECORD_BYTES = 2097152
MAX_JOURNAL_BYTES = 6291456
_ROLES = {"SUPERVISOR": "supervisor", "LAKE_CHILD": "lake-child"}
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


class ObservationRefused(ValueError):
    pass


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _sha(value: object) -> str:
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ObservationRefused("INVALID_SHA256")
    return value


def _build_id(value: object) -> str:
    if (type(value) is not str or
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is None):
        raise ObservationRefused("INVALID_BUILD_ID")
    if re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])",
                    value.split(".", 1)[0], flags=re.IGNORECASE):
        raise ObservationRefused("RESERVED_BUILD_ID")
    return value


def _id(value: object) -> str:
    if (type(value) is not str or
            re.fullmatch(r"[A-Za-z0-9._:-]{1,256}", value) is None):
        raise ObservationRefused("INVALID_ASSOCIATION_ID")
    return value


def selection(build_id: object, spec_sha256: object, *,
              dry_run: bool, reap_only: bool) -> tuple[str, str]:
    if dry_run or reap_only:
        raise ObservationRefused("OBSERVATION_REQUIRES_EXEC_SELECTION")
    return _build_id(build_id), _sha(spec_sha256)


def _canonical_lake(command: object) -> bool:
    if (type(command) is not list or not command or len(command) > 8 or
            any(type(x) is not str or not 1 <= len(x) <= 2048 for x in command)):
        return False
    if command == ["lake", "build"]:
        return True
    if len(command) == 4 and command[:3] == ["lake", "build", "-j"]:
        return command[3].isascii() and command[3].isdigit()
    if len(command) == 3 and command[:2] == ["lake", "build"]:
        return bool(_MODULE.fullmatch(command[2]))
    if len(command) == 5 and command[:3] == ["lake", "build", "-j"]:
        return command[3].isascii() and command[3].isdigit() and bool(_MODULE.fullmatch(command[4]))
    if len(command) == 4 and command[:3] == ["lake", "env", "lean"]:
        target = command[3].replace("\\", "/")
        parts = [part for part in target.split("/") if part]
        return (target.lower().endswith(".lean") and ".." not in parts
                and not target.startswith("/") and ":" not in target
                and "\x00" not in target)
    return False


def _ordinary(path: Path, *, directory: bool) -> os.stat_result:
    value = path.lstat()
    if (getattr(value, "st_file_attributes", 0) & 0x400 or
            (not stat.S_ISDIR(value.st_mode) if directory else not stat.S_ISREG(value.st_mode))):
        raise ObservationRefused("NONORDINARY_FIXED_PATH")
    return value


def _fixed(root: Path, relative: str) -> Path:
    root = Path(root).resolve()
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts or ":" in relative or "\\" in relative:
        raise ObservationRefused("NONCANONICAL_FIXED_PATH")
    path = root / rel
    current = root
    for part in rel.parts[:-1]:
        current /= part
        _ordinary(current, directory=True)
    return path


def _sidecar(root: Path, build_id: str, suffix: str) -> Path:
    if suffix not in (".spec.json", ".grant.json", ".supervisor.jsonl", ".lake-child.jsonl",
                      ".supervisor.stdout.bin", ".supervisor.stderr.bin", ".supervisor-terminal.json"):
        raise ObservationRefused("UNKNOWN_SIDECAR_SUFFIX")
    return _fixed(root, ".coord/build_observations/" + _build_id(build_id) + suffix)


def _identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def _read(path: Path, limit: int) -> bytes:
    before = _ordinary(path, directory=False)
    if before.st_size > limit:
        raise ObservationRefused("FIXED_FILE_TOO_LARGE")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        after_open = os.fstat(stream.fileno())
    after = _ordinary(path, directory=False)
    if (len(raw) > limit or len(raw) != after.st_size or
            not (_identity(before) == _identity(opened) == _identity(after_open) == _identity(after))):
        raise ObservationRefused("FIXED_FILE_CHANGED_DURING_READ")
    return raw


def _binding(path: Path, root: Path, raw: bytes) -> dict[str, object]:
    return {"path": path.relative_to(Path(root).resolve()).as_posix(),
            "bytes": len(raw), "sha256": _digest(raw)}


def _json(raw: bytes) -> dict[str, object]:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ObservationRefused("DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(
                           ObservationRefused("NONFINITE_JSON_CONSTANT")))
    if type(value) is not dict:
        raise ObservationRefused("JSON_OBJECT_REQUIRED")
    return value


def _source_bytes(root: Path, bindings: object) -> dict[str, bytes]:
    if type(bindings) is not dict or set(bindings) != set(SOURCE_FILES):
        raise ObservationRefused("EXACT_SOURCE_TABLE_REQUIRED")
    result = {}
    for relative in SOURCE_FILES:
        item = bindings[relative]
        if (type(item) is not dict or set(item) != {"bytes", "sha256"} or
                type(item["bytes"]) is not int or not 0 < item["bytes"] <= MAX_SOURCE_BYTES):
            raise ObservationRefused("INVALID_SOURCE_BINDING")
        raw = _read(_fixed(root, relative), MAX_SOURCE_BYTES)
        if len(raw) != item["bytes"] or _digest(raw) != _sha(item["sha256"]):
            raise ObservationRefused("SOURCE_BINDING_MISMATCH")
        result[relative] = raw
    if len(result[CORE_PATH]) != CORE_BYTES or _digest(result[CORE_PATH]) != CORE_SHA256:
        raise ObservationRefused("REVIEWED_CORE02_REQUIRED")
    return result


def _fingerprint(raw: object) -> str:
    if type(raw) is not str or not raw or len(raw.encode("utf-8")) > MAX_FINGERPRINT_BYTES:
        raise ObservationRefused("COMPLETE_PRODUCER_FINGERPRINT_REQUIRED")
    # Exact saved complete string, not content_key or parsed/canonicalized subset.
    return _digest(raw.encode("utf-8"))


def _receipt(value: object, build_id: str, build_class: str) -> dict[str, object]:
    if (type(value) is not dict or
            set(value) != {"schema", "evidence_kind", "holder", "identity"} or
            value["schema"] != "LEAN_RESOURCE_LOCK_RECEIPT_V1" or
            value["evidence_kind"] != "ACQUIRED_HANDLE" or
            value["holder"] != "BUILD:" + build_id + ":" + build_class):
        raise ObservationRefused("ORIGINAL_ACQUIRED_HANDLE_RECEIPT_REQUIRED")
    identity = value["identity"]
    names = {"dev", "ino", "size", "mtime_ns", "ctime_ns"}
    if (type(identity) is not dict or set(identity) != names or
            any(type(identity[k]) is not int or identity[k] < 0 for k in names) or
            identity["dev"] == 0 or identity["ino"] == 0 or
            identity["size"] != len(value["holder"].encode("utf-8"))):
        raise ObservationRefused("ACQUISITION_FILE_IDENTITY_INVALID")
    return json.loads(_canonical(value))


def _spec(root: Path, build_id: str, digest: str) -> tuple[dict, dict]:
    path = _sidecar(root, build_id, ".spec.json")
    raw = _read(path, MAX_SPEC_BYTES)
    if _digest(raw) != _sha(digest):
        raise ObservationRefused("SPEC_BYTES_DIGEST_MISMATCH")
    value = _json(raw)
    fields = {"schema", "actor", "build_id", "task_id", "run_id", "build_class",
              "canonical_command", "content_fingerprint_sha256", "source_bindings",
              "environment_policy", "runtime_qualified", "baseline_qualified"}
    if (set(value) != fields or value["schema"] != SPEC_SCHEMA or value["actor"] != "main"
            or value["build_id"] != _build_id(build_id)
            or value["build_class"] not in {"B1", "B2", "B3"}
            or value["environment_policy"] != "EXACT_PASSED_MAPPING_ALLOWLIST23_V1"
            or value["runtime_qualified"] is not False or value["baseline_qualified"] is not False):
        raise ObservationRefused("SPEC_SCHEMA_OR_SCOPE_REFUSED")
    _id(value["task_id"]); _id(value["run_id"]); _sha(value["content_fingerprint_sha256"])
    if not _canonical_lake(value["canonical_command"]):
        raise ObservationRefused("OBSERVATION_CANONICAL_LAKE_ONLY")
    _source_bytes(root, value["source_bindings"])
    return value, _binding(path, root, raw)


def admit_spec(root: Path, build_id: str, digest: str, *, task_id: str,
               run_id: str, build_class: str, command: list[str],
               content_fingerprint: str) -> dict[str, object]:
    value, binding = _spec(root, build_id, digest)
    fresh_legacy_outputs(root, Path(root).resolve() / ".coord/build_exit" / (build_id + ".rc"))
    if (value["task_id"] != _id(task_id) or value["run_id"] != _id(run_id)
            or value["build_class"] != build_class
            or value["canonical_command"] != command or not _canonical_lake(command)
            or value["content_fingerprint_sha256"] != _fingerprint(content_fingerprint)):
        raise ObservationRefused("SPEC_ACTUAL_BUILD_ASSOCIATION_MISMATCH")
    return {"spec": value, "spec_binding": binding,
            "content_fingerprint": content_fingerprint}


def fresh_legacy_outputs(root: Path, exit_path: Path) -> None:
    """Observation mode may not overwrite any previous build's V1 receipts."""
    root = Path(root).resolve()
    build_id = _build_id(Path(exit_path).stem)
    if Path(exit_path).resolve() != root / ".coord/build_exit" / (build_id + ".rc"):
        raise ObservationRefused("CANONICAL_EXIT_PATH_REQUIRED")
    for suffix in (".rc", ".stdout", ".stderr", ".metadata.json"):
        path = _fixed(root, ".coord/build_exit/" + build_id + suffix)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ObservationRefused("PREEXISTING_BUILD_OUTPUT_REFUSED")


def _write_exclusive(root: Path, path: Path, value: dict, limit: int) -> dict:
    raw = _canonical(value) + b"\n"
    if len(raw) > limit:
        raise ObservationRefused("OUTPUT_TOO_LARGE")
    # Existing leaf (including a symlink) refuses; never truncate/replace.
    with path.open("xb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("OBSERVATION_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    check = _read(path, limit)
    if check != raw:
        raise ObservationRefused("EXCLUSIVE_WRITE_READBACK_MISMATCH")
    return _binding(path, root, raw)


def issue_grant(root: Path, request: dict, acquisition_receipt: dict) -> dict:
    """Main calls only after its real BUILD_GRANTED emit and successful COMMIT."""
    spec = request["spec"]
    fresh = admit_spec(root, spec["build_id"], request["spec_binding"]["sha256"],
        task_id=spec["task_id"], run_id=spec["run_id"],
        build_class=spec["build_class"], command=spec["canonical_command"],
        content_fingerprint=request["content_fingerprint"])
    if fresh != request:
        raise ObservationRefused("SPEC_CHANGED_AFTER_ACQUISITION")
    receipt = _receipt(acquisition_receipt, spec["build_id"], spec["build_class"])
    value = {
        "schema": GRANT_SCHEMA, "actor": "main",
        "build_id": spec["build_id"], "task_id": spec["task_id"], "run_id": spec["run_id"],
        "build_class": spec["build_class"], "canonical_command": spec["canonical_command"],
        "canonical_command_sha256": _digest(_canonical(spec["canonical_command"])),
        "content_fingerprint": request["content_fingerprint"],
        "content_fingerprint_sha256": spec["content_fingerprint_sha256"],
        "observation_spec_sha256": request["spec_binding"]["sha256"],
        "spec_binding": request["spec_binding"], "source_bindings": spec["source_bindings"],
        "acquisition_receipt": receipt, "acquisition_receipt_sha256": _digest(_canonical(receipt)),
        "Main_call_site": "AFTER_ORIGINAL_BUILD_GRANTED_COMMIT",
        "created_at_utc": _utc(), "Main_pid": os.getpid(),
        "runtime_qualified": False, "baseline_qualified": False,
    }
    return _write_exclusive(root, _sidecar(root, spec["build_id"], ".grant.json"),
                            value, MAX_GRANT_BYTES)


def _load_grant(root: Path, exit_path: Path, digest: str, command: list[str]) -> tuple[dict, dict, bytes]:
    root = Path(root).resolve()
    build_id = _build_id(Path(exit_path).stem)
    if (Path(exit_path).suffix != ".rc" or
            Path(exit_path).resolve() != root / ".coord/build_exit" / (build_id + ".rc")):
        raise ObservationRefused("CANONICAL_EXIT_PATH_REQUIRED")
    path = _sidecar(root, build_id, ".grant.json")
    raw = _read(path, MAX_GRANT_BYTES)
    if _digest(raw) != _sha(digest):
        raise ObservationRefused("GRANT_BYTES_DIGEST_MISMATCH")
    value = _json(raw)
    fields = {"schema", "actor", "build_id", "task_id", "run_id", "build_class",
              "canonical_command", "canonical_command_sha256", "content_fingerprint",
              "content_fingerprint_sha256", "observation_spec_sha256", "spec_binding",
              "source_bindings", "acquisition_receipt", "acquisition_receipt_sha256",
              "Main_call_site", "created_at_utc", "Main_pid",
              "runtime_qualified", "baseline_qualified"}
    if (set(value) != fields or value["schema"] != GRANT_SCHEMA or value["actor"] != "main"
            or value["build_id"] != build_id
            or value["Main_call_site"] != "AFTER_ORIGINAL_BUILD_GRANTED_COMMIT"
            or type(value["Main_pid"]) is not int or value["Main_pid"] <= 0
            or type(value["created_at_utc"]) is not str or len(value["created_at_utc"]) > 64
            or value["runtime_qualified"] is not False or value["baseline_qualified"] is not False):
        raise ObservationRefused("GRANT_SCHEMA_OR_SCOPE_REFUSED")
    request = admit_spec(root, build_id, value["observation_spec_sha256"],
        task_id=value["task_id"], run_id=value["run_id"], build_class=value["build_class"],
        command=command, content_fingerprint=value["content_fingerprint"])
    if (request["spec_binding"] != value["spec_binding"]
            or request["spec"]["source_bindings"] != value["source_bindings"]
            or request["spec"]["content_fingerprint_sha256"] != value["content_fingerprint_sha256"]
            or value["canonical_command"] != command
            or value["canonical_command_sha256"] != _digest(_canonical(command))):
        raise ObservationRefused("GRANT_ASSOCIATION_MISMATCH")
    receipt = _receipt(value["acquisition_receipt"], build_id, value["build_class"])
    if value["acquisition_receipt_sha256"] != _digest(_canonical(receipt)):
        raise ObservationRefused("ACQUISITION_RECEIPT_DIGEST_MISMATCH")
    core = _source_bytes(root, value["source_bindings"])[CORE_PATH]
    return value, _binding(path, root, raw), core


def error_summary(exc: Exception) -> dict[str, object]:
    result = {"type": type(exc).__name__}
    if isinstance(exc, ObservationRefused) and re.fullmatch(r"[A-Z0-9_]+", str(exc)):
        result["reason"] = str(exc)
    code = getattr(exc, "winerror", None)
    if type(code) is int:
        result["winerror"] = code
    return result


def project_environment(passed: dict[str, str]) -> dict[str, object]:
    """Snapshot selected keys from the exact map immediately before Popen."""
    result = {"schema": "PASSED_ENVIRONMENT_ALLOWLIST23_V1", "values": {},
              "matched_keys": {}, "status": "OBSERVED_SELECTED_MAPPING", "failures": [],
              "capture_point": "IMMEDIATELY_BEFORE_THIS_POPEN",
              "source": "EXACT_MAPPING_PASSED_TO_POPEN",
              "inherited_environment_complete": False, "target_environment_observed": False}
    insensitive = os.name == "nt"
    result["key_matching"] = "WINDOWS_CASE_INSENSITIVE" if insensitive else "EXACT_CASE"
    if type(passed) is not dict or len(passed) > MAX_ENV_KEYS:
        result["status"] = "PARTIAL"
        result["failures"].append({"reason": "PASSED_MAPPING_TYPE_OR_KEY_COUNT"})
        return result
    # Inspect names only; never read unrelated inherited values.
    names = tuple(passed)
    total = 0
    for wanted in ENV_NAMES:
        matches = [key for key in names if type(key) is str and
                   (key.casefold() == wanted.casefold() if insensitive else key == wanted)]
        result["matched_keys"][wanted] = matches
        result["values"][wanted] = None
        if len(matches) > 1:
            result["failures"].append({"name": wanted, "reason": "CASE_EQUIVALENT_KEY_CONFLICT"})
            continue
        if not matches:
            continue
        value = passed[matches[0]]
        if type(value) is not str or len(value) > MAX_ENV_VALUE_CHARS or "\x00" in value:
            result["failures"].append({"name": wanted, "reason": "INVALID_OR_UNBOUNDED_VALUE"})
            continue
        size = len(value.encode("utf-8", errors="surrogatepass"))
        if total + size > MAX_ENV_SELECTED_UTF8_BYTES:
            result["failures"].append({"name": wanted, "reason": "SELECTED_VALUE_TOTAL_BOUND"})
            continue
        total += size
        result["values"][wanted] = value
    if result["failures"]:
        result["status"] = "PARTIAL"
    return result


def open_context(root: Path, exit_path: Path, digest: str,
                 command: list[str], role: str) -> dict:
    """Pre-launch checks and exclusive journal open; may refuse before Popen."""
    if role not in _ROLES:
        raise ObservationRefused("UNKNOWN_PROCESS_ROLE")
    grant, binding, core = _load_grant(root, exit_path, digest, command)
    granted_path = _fixed(root, CORE_PATH)
    path = _fixed(Path(__file__).resolve().parents[2], CORE_PATH)
    # Grants bind their data/source snapshot. Static code is owned by this
    # actual installed module; a separate snapshot must contain identical core.
    if path != granted_path and _read(path, MAX_SOURCE_BYTES) != core:
        raise ObservationRefused("REVIEWED_CORE02_INSTALLED_SOURCE_MISMATCH")
    module = observation_core
    runtime_identity.require_reader_implementation(module, path, core, CORE_SHA256)
    spec = module.__spec__
    if (module.__name__ != "runtime_observation" or type(spec) is not ModuleSpec
            or spec.name != module.__name__ or type(spec.loader) is not SourceFileLoader
            or module.__loader__ is not spec.loader
            or Path(spec.loader.get_filename(spec.name)).resolve() != path.resolve()):
        raise ObservationRefused("REVIEWED_CORE02_IMPORT_IDENTITY")
    expected_imports = (("datetime", datetime), ("timezone", timezone),
                        ("PureWindowsPath", PureWindowsPath), ("os", os),
                        ("re", re), ("subprocess", subprocess))
    if any(getattr(module, name, None) is not value for name, value in expected_imports):
        raise ObservationRefused("REVIEWED_CORE02_IMPORT_BINDING")
    # The existing generic literal reader deliberately does not evaluate Sub.
    # These are the only two fixed-core computed literals it cannot evaluate.
    if (type(module.DWORD_MAX) is not int or module.DWORD_MAX != (1 << 32) - 1
            or type(module.UINT64_MAX) is not int or module.UINT64_MAX != (1 << 64) - 1):
        raise ObservationRefused("REVIEWED_CORE02_INTEGER_DOMAIN")
    if any(isinstance(value, types.FunctionType)
           and value.__module__ == module.__name__
           and Path(value.__code__.co_filename).resolve() != path.resolve()
           for value in vars(module).values()):
        raise ObservationRefused("REVIEWED_CORE02_CODE_ORIGIN")
    association = {key: grant[key] for key in (
        "build_id", "task_id", "run_id", "acquisition_receipt_sha256",
        "canonical_command_sha256", "content_fingerprint_sha256", "observation_spec_sha256")}
    path = _sidecar(root, grant["build_id"], "." + _ROLES[role] + ".jsonl")
    stream = path.open("xb")
    return {"root": Path(root).resolve(), "path": path, "stream": stream, "role": role,
            "grant_binding": binding, "association": association,
            "capture": module.capture_original_popen_identity,
            "attempted": 0, "persisted": 0, "expected_bytes": 0,
            "hasher": hashlib.sha256(), "failed": False, "errors": [],
            "closed": False}


def open_supervisor_raw(context: dict) -> tuple[object, object]:
    """Open fixed new raw streams before Popen; parent closes its copies only."""
    if context["role"] != "SUPERVISOR":
        raise ObservationRefused("SUPERVISOR_RAW_ROLE_REQUIRED")
    context["raw_streams"] = []
    for suffix in (".supervisor.stdout.bin", ".supervisor.stderr.bin"):
        path = _sidecar(context["root"], context["association"]["build_id"], suffix)
        stream = path.open("xb")
        context["raw_streams"].append({"path": path, "stream": stream})
    return tuple(item["stream"] for item in context["raw_streams"])


def finalize_supervisor_raw(root: Path, build_id: str, supervisor_pid: int,
                            actual_supervisor_rc: int, grant_sha256: str) -> dict:
    """Bind post-wait fixed-path bytes; no original stream identity continuity proof."""
    if (type(supervisor_pid) is not int or supervisor_pid <= 0 or
            type(actual_supervisor_rc) is not int):
        raise ObservationRefused("ACTUAL_SUPERVISOR_WAIT_REQUIRED")
    streams = []
    for suffix in (".supervisor.stdout.bin", ".supervisor.stderr.bin"):
        path = _sidecar(root, build_id, suffix)
        raw = _read(path, MAX_JOURNAL_BYTES)
        streams.append(_binding(path, root, raw))
    record = {"schema": "BUILD_OBSERVATION_SUPERVISOR_TERMINAL_V1",
              "build_id": _build_id(build_id), "supervisor_pid": supervisor_pid,
              "actual_supervisor_rc": actual_supervisor_rc,
              "grant_sha256": _sha(grant_sha256), "raw_streams": streams,
              "observed_after_real_wait_utc": _utc(), "Lake_child_exit_not_inferred": True,
              "runtime_qualified": False, "baseline_qualified": False}
    record["raw_binding_scope"] = "POST_WAIT_FIXED_PATH_BYTES_ONLY"
    record["original_stream_file_identity_continuity_proven"] = False
    record["detached_terminal_reconciliation_provided"] = False
    binding = _write_exclusive(root, _sidecar(root, build_id, ".supervisor-terminal.json"),
                               record, MAX_SPEC_BYTES)
    return {**binding, "raw_binding_scope": record["raw_binding_scope"],
            "original_stream_file_identity_continuity_proven": False,
            "detached_terminal_reconciliation_provided": False}


def _append(context: dict, record: dict) -> dict:
    context["attempted"] += 1
    try:
        if context["failed"] or context["closed"]:
            raise ObservationRefused("JOURNAL_ALREADY_FAILED_OR_CLOSED")
        raw = _canonical(record) + b"\n"
        if len(raw) > MAX_RECORD_BYTES or context["expected_bytes"] + len(raw) > MAX_JOURNAL_BYTES:
            raise ObservationRefused("OBSERVATION_RECORD_BOUND")
        written = context["stream"].write(raw)
        if written != len(raw):
            raise OSError("OBSERVATION_SHORT_WRITE")
        context["stream"].flush()
        os.fsync(context["stream"].fileno())
        context["hasher"].update(raw)
        offset = context["expected_bytes"]
        context["expected_bytes"] += len(raw)
        context["persisted"] += 1
        return {"phase": record["phase"], "status": record["status"],
                "event_offset": offset, "event_bytes": len(raw), "event_sha256": _digest(raw),
                "persisted": True}
    except Exception as exc:
        context["failed"] = True
        failure = error_summary(exc)
        context["errors"].append({"operation": "PERSIST_RECORD", **failure})
        return {"phase": record.get("phase"), "status": "OBSERVATION_PERSISTENCE_FAILED",
                "persisted": False, "failure": failure}


def record_launch(context: dict, proc: object, environment: dict) -> dict:
    """Never let an after-Popen observer fault change the process owner flow."""
    record = {"schema": RECORD_SCHEMA, "phase": "AFTER_ORIGINAL_POPEN",
              "role": context["role"], "association": context["association"],
              "grant_binding": context["grant_binding"], "observed_at_utc": _utc(),
              "environment": environment, "identity": None, "status": "PARTIAL",
              "runtime_qualified": False, "baseline_qualified": False,
              "complete_loader_history": "NOT_PROVIDED", "non_import_file_consumption": "NOT_PROVIDED",
              "trusted_independent_semantic_runtime": "UNSUPPORTED",
              "proof_kind": "NONE", "discharged_obligations": [], "A": []}
    try:
        record["identity"] = context["capture"](
            proc, role=context["role"], association=context["association"])
        if record["identity"].get("status") == "OBSERVED" and environment.get("status") == "OBSERVED_SELECTED_MAPPING":
            record["status"] = "OBSERVED_LIMITED_PHASE_I"
    except Exception as exc:
        record["observer_error"] = error_summary(exc)
    return _append(context, record)




def close_context(context: dict) -> dict:
    """Close owned journal only. Original process handles belong to caller."""
    errors = list(context["errors"])
    raw_paths = []
    for item in context.get("raw_streams", []):
        raw_paths.append(item["path"].relative_to(context["root"]).as_posix())
        try:
            item["stream"].close()
        except Exception as exc:
            errors.append({"operation": "CLOSE_PARENT_RAW_COPY", **error_summary(exc)})
    if not context["closed"]:
        try:
            context["stream"].flush()
            os.fsync(context["stream"].fileno())
        except Exception as exc:
            errors.append({"operation": "FLUSH_JOURNAL", **error_summary(exc)})
        try:
            context["stream"].close()
        except Exception as exc:
            errors.append({"operation": "CLOSE_JOURNAL", **error_summary(exc)})
        context["closed"] = True
    binding = None
    try:
        raw = _read(context["path"], MAX_JOURNAL_BYTES)
        binding = _binding(context["path"], context["root"], raw)
        if len(raw) != context["expected_bytes"] or _digest(raw) != context["hasher"].hexdigest():
            errors.append({"operation": "READBACK_JOURNAL", "reason": "ACTUAL_BYTES_DIFFER"})
    except Exception as exc:
        errors.append({"operation": "READBACK_JOURNAL", **error_summary(exc)})
    complete = not errors and context["attempted"] > 0 and context["persisted"] == context["attempted"]
    return {"schema": "BUILD_OBSERVATION_JOURNAL_SUMMARY_V1",
            "journal": binding, "attempted_records": context["attempted"],
            "persisted_records": context["persisted"], "capture_complete": complete,
            "errors": errors, "supervisor_raw_paths": raw_paths,
            "supervisor_raw_terminal_digests_pending": bool(raw_paths),
            "capture_complete_scope": "ATTEMPTED_JOURNAL_WRITES_AND_READBACK_ONLY",
            "supervisor_raw_terminal_capture_complete": False,
            "original_stream_file_identity_continuity_proven": False,
            "detached_terminal_reconciliation_provided": False,
            "runtime_qualified": False, "baseline_qualified": False}
