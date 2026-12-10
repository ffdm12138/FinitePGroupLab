"""Fixed Main-owned supervisor for detached build-drain jobs.

This file is deliberately small and has no worker-facing request parser.  The
coordinator has already validated the command before invoking it.  The extra
check here prevents a corrupted launch payload from turning the supervisor
into a generic process relay, while the exit receipt lets a short-lived drain
CLI reconcile a detached Windows child after its own process exits.
"""

from __future__ import annotations
import bounded_paid_input_batch_r126 as paid_provider
import science_native_grant_r131 as science_grants
import paid_batch_binding_r126 as paid_binding
import scoped_leaf_producer_r126 as paid_producer
import scoped_native_runtime as runtime_sources
import owned_build_authority as build_authority
import build_task_scope as task_scope
import self0_execution_contract as self0
import p02_four_parent_runner_r12121 as self0_provider

from datetime import datetime, timezone
import hashlib
import json
import os
import re
from contextlib import contextmanager, ExitStack
import subprocess
import shutil
import stat
import sys
import time
from pathlib import Path

from build_evidence_io import (
    _ordinary_lean_bytes,
    _ordinary_lean_digest,
    _ordinary_lean_json,
    _ordinary_lean_need,
    _ordinary_lean_now,
    _ordinary_lean_persist,
    _ordinary_lean_read,
    _ordinary_lean_ref,
)

import build_input_guards as input_guards
from owned_native_inputs import _owned_lean_need, _owned_lean_inputs
from owned_native_records import _ordinary_lean_native
import owned_native_records as native_records
from owned_native_records import (owned_runner_sidecars as _owned_lean_sidecars,
                                  owned_heads_closed as _owned_lean_heads_closed)
import owned_job_fault_contract as faults
import owned_job_cold_custody as cold_custody
import owned_job_production_protocol as protocol

import full_build_guard_r12 as scope_guard
import fresh_full_tree as tree
import generation_recovery as recovery
import build_resources as resources
import build_input_manifest as input_manifest
import leaf_compilation_evidence as explicit_leaf
import certification_scope as leaf_scope
import native_data_contracts as data_contracts
from basis_replay import REPLAY_TAG, validate_replay_target
from fresh_artifact import FRESH_TAG, FRESH_TARGET, validate_fresh_target


_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


import interrupted_generation_recovery as _static_interrupted_generation_recovery
import owned_job_production_backend as _static_owned_job_production_backend
import owned_job_production_protocol as _static_owned_job_production_protocol
import scoped_native_execution as _static_scoped_native_execution
import scoped_native_runtime as _static_scoped_native_runtime
import scoped_paid_windows_change_bindings_r12 as _static_scoped_paid_windows_change_bindings_r12
import stage_policy as _static_stage_policy
import theorem_tree_leaf as _static_theorem_tree_leaf


def _canonical_lake_command(argv: object) -> bool:
    """Current production syntax; historical exit records keep their original parser."""
    if not _recorded_lake_command(argv):
        return False
    if len(argv) == 3 and argv[:2] == ["lake", "build"]:
        return not scope_guard.static_intent_reason("LAKE_MODULE", argv[2])
    if len(argv) == 4 and argv[:3] == ["lake", "env", "lean"]:
        return not scope_guard.static_intent_reason("LEAN_FILE", argv[3])
    return False


def _recorded_lake_command(argv: object) -> bool:
    if not isinstance(argv, list) or not argv or not all(isinstance(item, str) for item in argv):
        return False
    if argv == ["lake", "build"] or (len(argv) == 4 and argv[:2] == ["lake", "build"] and argv[2] == "-j" and argv[3].isdigit()):
        return True
    if len(argv) == 3 and argv[:2] == ["lake", "build"]:
        return bool(_MODULE_RE.fullmatch(argv[2]))
    if len(argv) == 5 and argv[:2] == ["lake", "build"] and argv[2] == "-j" and argv[3].isdigit():
        return bool(_MODULE_RE.fullmatch(argv[4]))
    if len(argv) == 4 and argv[:3] == ["lake", "env", "lean"]:
        target = argv[3].replace("\\", "/")
        parts = [part for part in target.split("/") if part]
        return (
            bool(target)
            and target.lower().endswith(".lean")
            and ".." not in parts
            and not target.startswith("/")
            and not re.match(r"^[A-Za-z]:/", target)
        )
    return False





def _direct_leaf_target(kind, target):
    return kind == "LEAN_FRESH_ARTIFACT" and scope_guard.native_candidate(target)


_R126_MODULES = {'science_native_grant_r131': 'e405fc1230bbc29da2bc0a45a6d9a64afbc1201036c0813fdc83cea847eb509a', 'paid_batch_binding_r126': '68c1e3489da4da77f9755b6872be301c4b49e1409e7a8d2d85cbf7bc43bad1bc', 'scoped_leaf_producer_r126': 'eb1fb169c5f4f59792719c437a3da093344751c1be441ab802ed3ea8a1df5854'}

# The original R126 pins above remain the historical source generation.
# Current Main loads the shared frozen kernel before either consumer.
_R126_ACTIVE_MODULES = {'bounded_paid_input_batch_r126': 'd6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf', 'science_native_grant_r131': 'e405fc1230bbc29da2bc0a45a6d9a64afbc1201036c0813fdc83cea847eb509a', 'paid_batch_binding_r126': '5fa92bdc3812a4ae88353e60dcfad5120fb26f5b847aea4a3a7c6a57b81f40c9', 'scoped_leaf_producer_r126': '8abcc41e7b06b947fe5ba37b09e242d8309a942e04d7c41b463821a0a3da901f'}


def _r126_broker_binding():
    modules = (paid_provider, science_grants, paid_binding, paid_producer)
    expected = runtime_sources.broker_modules()
    if tuple(module.__name__ for module in modules) != tuple(expected):
        raise ValueError("R126_BROKER_MODULE_ORDER")
    for module in modules:
        path = Path(__file__).resolve().with_name(module.__name__ + ".py")
        raw, _binding = _ordinary_lean_read(path.parent, path, 512 * 1024)
        runtime_sources.require_reader_implementation(module, path, raw, expected[module.__name__])
        if sys.modules.get(module.__name__) is not module:
            raise ValueError("R126_BROKER_MODULE_IDENTITY")
    return paid_binding


def _science_native_grant_api():
    """Use the same pinned adapter for ordinary dryrun and the named R126 Broker."""
    _r126_broker_binding()
    return sys.modules["science_native_grant_r131"]


def _direct_leaf_api():
    r126=sys.modules.get("paid_batch_binding_r126")
    if r126 is not None and r126.active():
        return _r126_broker_binding().producer()
    scoped_native_execution = _static_scoped_native_execution
    return scoped_native_execution


def _allowed_command(argv: object, origin: str) -> bool:
    return origin == "MAIN_CANONICAL_BUILDER" and (_canonical_lake_command(argv) or
        (self0._self0_command(argv) and self0_provider._self0_api(Path.cwd()).target_check(Path.cwd(),argv[1])[0]) or
        (isinstance(argv, list) and len(argv) == 2 and argv[0] == recovery.RECOVERY_TAG
         and recovery.is_recovery_target(argv[1]) and recovery.validate_recovery_target(Path.cwd(), argv[1])[0]) or
        (argv == [tree.TREE_TAG, tree.TREE_TARGET] and tree.validate_tree_target(Path.cwd(), tree.TREE_TARGET)[0]) or
        (scope_guard.native_command(argv) and _direct_leaf_api().target_check(Path.cwd(), argv[1])[0]) or
        (argv == [FRESH_TAG, FRESH_TARGET] and validate_fresh_target(Path.cwd(), FRESH_TARGET)[0]) or
        (isinstance(argv, list) and len(argv) == 2 and argv[0] == REPLAY_TAG
         and isinstance(argv[1], str) and validate_replay_target(Path.cwd(), argv[1])[0]))


def _canonical_exit_path(path: Path, root: Path) -> Path:
    """Receipts must stay in the repository's existing build_exit directory."""
    build_id = path.stem
    if path.suffix != ".rc" or not re.fullmatch(r"[A-Za-z0-9._-]+", build_id):
        raise ValueError("BUILD_RUNNER_EXIT_PATH_NOT_CANONICAL")
    expected = root / ".coord" / "build_exit" / (build_id + ".rc")
    if path.resolve() != expected:
        raise ValueError("BUILD_RUNNER_EXIT_PATH_NOT_CANONICAL")
    return expected




ORDINARY_LEAN_MODE = "BUILD_RUNNER_ORDINARY_LEAN_V2"
ORDINARY_LEAN_JOB_SCHEMA = "ORDINARY_LEAN_JOB_CONTEXT_V2"
ORDINARY_LEAN_SUBJECT_SCHEMA = "ORDINARY_LEAN_COMMAND_SUBJECT_V2"
ORDINARY_LEAN_WAIT_SCHEMA = "ORDINARY_LEAN_ORIGINAL_WAIT_V2"
ORDINARY_LEAN_METADATA_SCHEMA = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2"
ORDINARY_LEAN_LAUNCH_SCHEMA = "ORDINARY_LEAN_CHILD_LAUNCH_V2"
ORDINARY_LEAN_INPUTS = resources.RUNNER_INPUTS

# V2 remains readable historical evidence. No new CLI execution selects it.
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
OWNED_LEAN_CHAIN_SCHEMA = "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1"
OWNED_LEAN_TERMINAL_SCHEMA = "OWNED_LEAN_RUNNER_TERMINAL_V1"
LEGACY_HEADER_INPUT_PROFILE = data_contracts.HEADER_INPUT_PROFILE
LEGACY_METADATA_INPUT_PROFILE = data_contracts.METADATA_INPUT_PROFILE
LEGACY_NEGATIVE_INPUT_PROFILE = data_contracts.NEGATIVE_INPUT_PROFILE
LEGACY_RECORD_INPUT_PROFILE = data_contracts.RECORD_INPUT_PROFILE
OWNED_LEAN_INPUT_PROFILE = data_contracts.CURRENT_PRODUCER_INPUT_PROFILE








def _owned_lean_record_bytes(value, schemas, kind):
    """Lossless raw JSON, bounded before opening its durable destination."""
    _owned_lean_need(type(value) is dict and value.get("schema") in schemas,
        "ENGINEERING_ERROR:" + kind + "_SCHEMA")
    try:
        payload = (json.dumps(value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("ORDINARY_LEAN_V3:ENGINEERING_ERROR:" + kind + "_JSON_ENCODING") from exc
    _owned_lean_need(len(payload) < OWNED_LEAN_METADATA_MAX_BYTES,
        "ENGINEERING_ERROR:" + kind + "_RECEIPT_TOO_LARGE:"
        + str(len(payload)) + ">=" + str(OWNED_LEAN_METADATA_MAX_BYTES))
    return payload


def _owned_lean_metadata_bytes(value):
    return _owned_lean_record_bytes(value, OWNED_LEAN_METADATA_SCHEMAS, "METADATA")


def _owned_lean_inputs_after_bytes(value):
    return _owned_lean_record_bytes(value, {OWNED_LEAN_INPUTS_AFTER_SCHEMA}, "INPUTS_AFTER")


def _owned_lean_save(root, path, value, ownership=None, *, metadata=False, inputs_after=False):
    """Exclusive complete bytes, fsync, then independent bounded readback."""
    protocol = _static_owned_job_production_protocol
    _owned_lean_need(not (metadata and inputs_after), "EXCLUSIVE_RECEIPT_WIRE")
    payload = (_owned_lean_metadata_bytes(value) if metadata else
        _owned_lean_inputs_after_bytes(value) if inputs_after else protocol.payload(value))
    _ordinary_lean_persist(path, payload, ownership if ownership is not None else {"created": False})
    raw, reference = _ordinary_lean_read(root, path, max(len(payload), 1))
    _owned_lean_need(raw == payload, "DURABLE_RECEIPT_READBACK")
    return reference


def _owned_lean_save_inputs_after(root, path, record, observed_inputs):
    """Persist the actual after read, including changed inputs on a failed run.

    The caller keeps its original input handles alive and tests equality after
    this durable write. Nothing here substitutes the before vector or grants
    currentness. A missing original wait remains an unqualified failure record.
    """
    _owned_lean_need(record["schema"] == OWNED_LEAN_METADATA_SCHEMA_V4
        and record["subject"]["metadata_schema"] == OWNED_LEAN_METADATA_SCHEMA_V4
        and record["subject_sha256"] == protocol.digest(record["subject"]),
        "V4_AFTER_PRODUCER_SUBJECT")
    protocol.reference_vector(observed_inputs)
    value = {"schema": OWNED_LEAN_INPUTS_AFTER_SCHEMA,
        "build_id": record["subject"]["job"]["build_id"],
        "subject_sha256": record["subject_sha256"],
        "original_wait": record["original_wait"], "inputs_after": observed_inputs}
    expected = native_records._owned_lean_paths(root, value["build_id"])["inputs_after"]
    _owned_lean_need(Path(path) == expected, "V4_AFTER_PRODUCER_PATH")
    return _owned_lean_save(root, expected, value, inputs_after=True)


def _owned_lean_native_identity(identity, supervisor, executable, before, after):
    """Validate the identity sampled inside the original CreateProcess call."""
    protocol = _static_owned_job_production_protocol
    fields = {"basis", "pid", "process_handle", "thread_id", "creation_filetime_100ns",
              "image_path", "observed_at_utc", "is_process_in_this_job", "job_handle"}
    _owned_lean_need(type(identity) is dict and set(identity) == fields
        and identity["basis"] == "ORIGINAL_CREATEPROCESS_PROCESS_HANDLE"
        and identity["is_process_in_this_job"] is True, "ORIGINAL_NATIVE_IDENTITY")
    _owned_lean_need(all(type(identity[key]) is int and identity[key] > 0 for key in
        ("pid", "process_handle", "thread_id", "creation_filetime_100ns", "job_handle"))
        and identity["pid"] != supervisor
        and Path(identity["image_path"]).resolve() == Path(executable).resolve(),
        "ORIGINAL_NATIVE_IDENTITY_VALUES")
    a, b, observed = (protocol.instant(value) for value in
                      (before, after, identity["observed_at_utc"]))
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    def ticks(value):
        delta = value - epoch
        return (delta.days * 86400 + delta.seconds) * 10000000 + delta.microseconds * 10
    _owned_lean_need(a <= observed <= b
        and ticks(a) <= identity["creation_filetime_100ns"] <= ticks(b),
        "CREATEPROCESS_IDENTITY_WINDOW")



















def _ordinary_lean_note(record: dict, stage: str, exc: BaseException) -> None:
    """Evidence diagnostics cannot throw away the original process handle."""
    try:
        if any(item.get("stage") == stage for item in record["errors"]):
            return
        item = {"stage": stage, "exception": "UNREPORTABLE", "message": "Diagnostic unavailable"}
        record["errors"].append(item)
        try:
            item.update(exception=type(exc).__name__, message=str(exc))
        except BaseException:
            pass
    except BaseException:
        pass







def _ordinary_lean_inputs(kind, target=None):
    if kind == "LEAN_FRESH_ARTIFACT":
        # This path is reached only after the exact finite job was admitted; the
        # extension cannot choose or shorten the signed source vector for itself.
        direct_inputs = ("tools/coordinator/scoped_leaf_producer_r12.py", "tools/coordinator/theorem_tree_leaf.py",
                         "tools/coordinator/fresh_artifact.py", "tools/coordinator/fresh_full_tree.py",
                         "tools/coordinator/asset_math_io.py", "lean-toolchain", "lake-manifest.json", "lakefile.toml")
        if scope_guard.native_candidate(target) and target != scope_guard.NATIVE_PILOT:
            direct_inputs = (*direct_inputs,"tools/coordinator/scoped_parent_setup_r12.py")
        return (*ORDINARY_LEAN_INPUTS[:-1], *direct_inputs, ORDINARY_LEAN_INPUTS[-1])
    if kind == "LAKE_MODULE":
        leaf = _static_theorem_tree_leaf
        return (*ORDINARY_LEAN_INPUTS[:-1], *leaf.MODULE_INPUTS, ORDINARY_LEAN_INPUTS[-1])
    return ORDINARY_LEAN_INPUTS


def _active_ordinary_lean_inputs(kind, target=None, *, named_r126=False, modern_self0=False):
    inputs = _ordinary_lean_inputs(kind,target)
    if modern_self0:
        _ordinary_lean_need(kind == "LEAN_FRESH_ARTIFACT" and target == self0._SELF0_TARGET and not named_r126,
                            "SELF0_EXACT_SOURCE_VECTOR")
        inputs = (*inputs[:-1],"tools/coordinator/p02_four_parent_publication_r12121.py",
                  "tools/coordinator/p02_four_parent_runner_r12121.py",inputs[-1])
    if named_r126:
        _ordinary_lean_need(_direct_leaf_target(kind,target), "R126_DIRECT_INPUT_VECTOR")
        inputs = (*inputs[:-1], *_r126_broker_binding().INPUTS, inputs[-1])
        # New native executions bind the historical source-owner reader too.
        # The frozen ordinary/history vectors above retain their exact membership.
        inputs = (*inputs[:-1], "tools/coordinator/science_ordinary_history_r131.py", inputs[-1])
    # Preserve historical input-vector readers and the native helper's last position.
    recorded = (*inputs[:-1], "tools/coordinator/full_build_guard_r12.py",
                "tools/coordinator/basis_inventory.py", inputs[-1])
    if kind == "LEAN_FRESH_ARTIFACT":
        runtime_sources = _static_scoped_native_runtime
        return runtime_sources.current_inputs(recorded)
    return recorded


def _ordinary_lean_source_relative(kind, target):
    return resources.module_source_relative(target) if kind == "LAKE_MODULE" else target


def _ordinary_lean_job_input(root: Path, exit_path: Path, command: list[str], value: dict) -> dict:
    fields = {"schema", "build_id", "build_kind", "validated_target", "command_origin",
              "class", "content_key", "content_fingerprint_sha256", "source_fingerprint",
              "task_id", "run_id", "worker_id", "lease_id", "source_request_id",
              "source_request_sha256", "provenance_status", "command"}
    _ordinary_lean_need(type(value) is dict and set(value) == fields, "JOB_FIELDS")
    is_direct = _direct_leaf_target(value.get("build_kind"), value.get("validated_target"))
    is_module = value.get("build_kind") == "LAKE_MODULE"
    modern_self0 = self0._self0_command(command) and value.get("task_id") == "TASK-FRONTIER-20261123-R122-P02-R128-LEAN-LEAF-SELFZERO-FOUR-PARENT-FRESH-B2-PUBLICATION"
    _ordinary_lean_need((is_direct and (modern_self0 or scope_guard.native_command(command,root))) or not is_direct and _recorded_lake_command(command) and (
        (is_module and len(command) == 3 and command[:2] == ["lake", "build"])
        or (not is_module and len(command) == 4 and command[:3] == ["lake", "env", "lean"])),
        "CANONICAL_SINGLE_MODULE_OR_LEAN_FILE")
    _ordinary_lean_need(all(type(value[key]) is str for key in fields - {"command"})
                        and type(value["command"]) is list
                        and all(type(x) is str for x in value["command"]), "JOB_TYPES")
    _ordinary_lean_need(value["schema"] == ORDINARY_LEAN_JOB_SCHEMA
                        and (value["build_kind"] in {"LEAN_FILE", "LAKE_MODULE"} or is_direct)
                        and value["command_origin"] == "MAIN_CANONICAL_BUILDER"
                        and value["build_id"] == exit_path.stem
                        and value["validated_target"] == command[-1]
                        and value["command"] == command
                        and (value["class"] == "B2" if is_module or is_direct else value["class"] in {"B1", "B2", "B3"})
                        and bool(value["content_key"]) and bool(value["source_fingerprint"])
                        and re.fullmatch(r"[0-9a-f]{64}", value["content_fingerprint_sha256"]) is not None
                        and bool(value["source_request_id"])
                        and re.fullmatch(r"[0-9a-f]{64}", value["source_request_sha256"]) is not None,
                        "JOB_BINDING")
    _ordinary_lean_need(_canonical_exit_path(exit_path, root) == exit_path, "EXIT_PATH")
    target = root / _ordinary_lean_source_relative(value["build_kind"], value["validated_target"])
    _ordinary_lean_need(target.resolve() == target and target.is_relative_to(root), "TARGET_PATH")
    return dict(value, command=list(command))


def _ordinary_lean_native_api(root: Path) -> tuple[object, dict]:
    helper = _static_interrupted_generation_recovery
    expected = root / "tools/coordinator/interrupted_generation_recovery.py"
    _ordinary_lean_need(Path(helper.__file__).resolve() == expected.resolve()
                        == Path(__file__).resolve().with_name("interrupted_generation_recovery.py"),
                        "NATIVE_HELPER_ORIGIN")
    _raw, binding = _ordinary_lean_read(root, expected)
    return helper.native_process_identity, binding




@contextmanager
def _guard_import_probe(root, job):
    stage_policy = _static_stage_policy
    task_id = str(job.get("task_id") or "")
    target = str(job.get("validated_target") or "")
    if not (stage_policy.import_probe_task(task_id) or stage_policy.PROBE_FILE.fullmatch(target)):
        yield
        return
    from contextlib import closing, ExitStack
    import ctypes
    import sqlite3
    WindowsFile = _static_scoped_paid_windows_change_bindings_r12.WindowsFile
    full_hash = _static_scoped_paid_windows_change_bindings_r12.full_hash

    root = Path(root).resolve()
    if os.name != "nt":
        raise ValueError("PROBE_WINDOWS_NATIVE_GUARDS_REQUIRED")
    if (job.get("build_kind"), job.get("class")) != ("LEAN_FILE", "B1"):
        raise ValueError("PROBE_FILE_ONLY")
    if job.get("provenance_status") not in {"LEASE_AND_SCOPE_VALIDATED", "MAIN_STRUCTURED_VALIDATED"}:
        raise ValueError("PROBE_ORDINARY_JOB_PROVENANCE")
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if (task is None or not stage_policy.import_probe_card(task) or target != task["target"]
                or task["state"] not in ("RUNNING", "CLAIMED") or task["owner_run_id"] != job["run_id"]
                or not stage_policy._committed_maintenance(root, task)):
            raise ValueError("PROBE_SIGNED_TASK_OR_OWNER")
        leases = conn.execute(
            "SELECT w.lease_id, w.worker_id, w.fencing_generation, w.attempt_id, "
            "f.fencing_generation AS current_generation, f.current_attempt_id "
            "FROM worker_leases w LEFT JOIN task_fencing f ON f.task_id=w.task_id "
            "WHERE w.task_id=? AND w.run_id=? AND w.state='ACTIVE' "
            "AND julianday(w.expires_at)>julianday('now') LIMIT 2", (task_id,job["run_id"])
        ).fetchall()
        if len(leases) != 1:
            raise ValueError("PROBE_CURRENT_LEASE_AND_FENCE_REQUIRED")
        lease = leases[0]
        generation = lease["current_generation"] if lease["current_generation"] is not None else 0
        attempt = lease["current_attempt_id"] or ("ATTEMPT-" + job["run_id"])
        if (lease["fencing_generation"] != generation or lease["attempt_id"] != attempt
                or (job["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
                    and (job["worker_id"], job["lease_id"]) != (lease["worker_id"], lease["lease_id"]))):
            raise ValueError("PROBE_CURRENT_LEASE_AND_FENCE_REQUIRED")
        refs = stage_policy.probe_inputs(root, task, conn)
        if refs[0]["sha256"] != job["source_fingerprint"]:
            raise ValueError("PROBE_SOURCE_FINGERPRINT")
    api = WindowsFile()
    with ExitStack() as held:
        seen = set()
        for reference in refs:
            path = root/reference["path"]
            for parent in reversed(path.parents):
                if parent in seen:
                    continue
                handle = api.open(str(parent), 0x80, 3, None, 3, 0x02200000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                held.callback(api.api.CloseHandle, handle)
                api.verify_path(handle, parent, directory=True)
                seen.add(parent)
            handle, stream = held.enter_context(api.guarded(path))
            api.status(handle)
            if os.fstat(stream.fileno()).st_size != reference["bytes"] or full_hash(stream, reference["bytes"]) != reference["sha256"]:
                raise ValueError("PROBE_GUARDED_INPUT_CHANGED")
        yield








def _owned_lean_make_record(command, actual_command, root, exit_path, job, paths, before_inputs, is_module, module_prepared,
                            certification, command_profile, header_data, header_recipe, header_workspace, protocol):
    supervisor = os.getpid()
    _owned_lean_need(type(supervisor) is int and supervisor > 0, "SUPERVISOR_PID")
    subject = {"schema": OWNED_LEAN_SUBJECT_SCHEMA, "mode": OWNED_LEAN_MODE,
        "metadata_schema": OWNED_LEAN_CURRENT_METADATA_SCHEMA,
        "input_profile": OWNED_LEAN_INPUT_PROFILE,
        "job": job, "canonical_command": list(command), "actual_command": actual_command,
        "cwd": str(root), "supervisor_pid": supervisor, "lean_num_threads": "1",
        "exit_path": exit_path.relative_to(root).as_posix(),
        "paths": {key: path.relative_to(root).as_posix() for key, path in paths.items()},
        "inputs_before": before_inputs}
    if is_module:
        subject["module_before"] = module_prepared["reference"]
    if certification is not None:
        subject["certification_inputs"] = certification
        subject["command_profile"] = command_profile
    if header_data is not None:
        subject.update(data_contracts.subject_fields(header_data, header_recipe, header_workspace))
    chain = {"schema": OWNED_LEAN_CHAIN_SCHEMA, **{key: None for key in (
        "job_offer", "main_job_held", "launch_offer", "main_ack", "go_intent",
        "go_return", "native_wait", "head_close", "main_head_closed", "resources", "terminal")}}
    record = {"schema": OWNED_LEAN_CURRENT_METADATA_SCHEMA, "state": "NOT_STARTED",
        "subject": subject, "subject_sha256": protocol.digest(subject),
        "child_pid": None, "child_creation_identity": None, "child_returncode": None,
        "returncode_kind": "UNKNOWN", "returncode": 2, "original_wait": None,
        "launch": None, "stdout": None, "stderr": None, "inputs_after_ref": None,
        "child_start_observed_before_utc": None, "child_start_observed_after_utc": None,
        "child_exit_observed_after_utc": None, "finished_at_utc": None,
        "wait_timeout_count": 0, "errors": [], "build_observation": None,
        "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
        "resource_quiescence_qualified": False, "runtime_qualified": False,
        "baseline_qualified": False, "owned_job": chain}
    if is_module:
        record["module_artifacts"] = None
    if header_data is not None:
        record[data_contracts.record_keys(header_data)["observation"]] = None
    return supervisor, chain, record


def _owned_lean_observe_control(monitor):
    monitor.observe()
    _owned_lean_need(monitor.reason is None, "RESOURCE_LIMIT_BEFORE_CONTROL_HANDSHAKE")


def _owned_lean_stop_original(stage, *, backend, protocol, record):
    if backend is not None and backend.job:
        try:
            backend.stop_only_this_job(protocol.STOP_CODE)
        except BaseException as exc:
            _ordinary_lean_note(record, stage, exc)


def _owned_lean_durable_retry(path, value, stage, *, root, record, retries):
    owned = {"created": False}
    for _ in range(retries):
        try:
            return _owned_lean_save(root, path, value, owned)
        except BaseException as exc:
            _ordinary_lean_note(record, stage, exc)
    return None


def _owned_lean_launch_and_go(root, job, env, actual_command, before_inputs, paths, sidecars,
                              supervisor, record, chain, backend, channel, monitor, held, protocol):
    def observe_control():
        _owned_lean_observe_control(monitor)

    def verify_ack(envelope, offer):
        return build_authority._owned_lean_verify_ack(root, job, envelope, offer)

    _owned_lean_need(monitor.reason is None, "RESOURCE_LIMIT_BEFORE_JOB_OFFER")
    chain["job_offer"] = _owned_lean_save(root, sidecars["job_offer"],
                                          channel.offer_job(backend))
    chain["main_job_held"] = _owned_lean_save(root, sidecars["main_job_held"],
        channel.await_job_held(backend, on_poll=observe_control))
    # No CreateProcess call is reachable before Main's actual duplicate
    # original Job has been retained and JOB_HELD has been received.
    record["child_start_observed_before_utc"] = _ordinary_lean_now()
    record["state"] = "START_OUTCOME_UNCONFIRMED"
    identity = backend.launch_production_suspended(actual_command, env, root)
    record["child_start_observed_after_utc"] = _ordinary_lean_now()
    record["child_pid"] = identity["pid"]
    record["child_creation_identity"] = identity
    _owned_lean_native_identity(identity, supervisor, actual_command[0],
        record["child_start_observed_before_utc"], record["child_start_observed_after_utc"])
    launch = {"schema": OWNED_LEAN_LAUNCH_SCHEMA,
        "subject_sha256": record["subject_sha256"], "supervisor_pid": supervisor,
        "child_pid": identity["pid"], "child_creation_identity": identity,
        "createprocess_before_utc": record["child_start_observed_before_utc"],
        "createprocess_after_utc": record["child_start_observed_after_utc"]}
    record["launch"] = _owned_lean_save(root, paths["launch"], launch)
    offer = channel.offer_launch(backend, inputs=before_inputs,
        subject_sha256=record["subject_sha256"], launch_reference=record["launch"])
    chain["launch_offer"] = _owned_lean_save(root, sidecars["launch_offer"], offer)
    ack = channel.await_ack(backend, verify_ack, on_poll=observe_control)
    chain["main_ack"] = ack["reference"]
    held.enter_context(input_guards._owned_lean_input_guard(root, before_inputs,
        lock_receipt=ack["ack"]["authority"]["original_lock"]))

    def persist_go_intent(envelope, current_identity):
        value = {"schema": "OWNED_JOB_GO_INTENT_V1", "nonce": channel.nonce,
            "ack": envelope["reference"], "ack_sha256": protocol.digest(envelope["ack"]),
            "offer_sha256": protocol.digest(offer), "identity": current_identity}
        chain["go_intent"] = _owned_lean_save(root, sidecars["go_intent"], value)
        return chain["go_intent"]

    def persist_go_return(value):
        chain["go_return"] = _owned_lean_save(root, sidecars["go_return"], value)
        return chain["go_return"]

    go = channel.resume(backend, verify_ack, persist_go_intent, persist_go_return)
    record["state"] = "RUNNING"
    cold_custody.runner_post_go(root, job, channel, backend, monitor, before_inputs, go)


def _owned_lean_collect_original_wait(root, paths, sidecars, supervisor, record, chain, backend,
                                     channel, monitor, actual, retries, owned_backend, protocol,
                                     head_observations, heads_closed):
    def observe_control():
        _owned_lean_observe_control(monitor)

    if backend is not None and backend.process_handle():
        if actual is None:
            _owned_lean_stop_original("OWNED_CLEANUP_STOP", backend=backend, protocol=protocol, record=record)
            for _ in range(retries):
                try:
                    observed = backend.wait(1000)
                    if observed is not None:
                        _owned_lean_need(type(observed) is int and 0 <= observed < 2**32,
                                         "CLEANUP_ORIGINAL_WAIT_NOT_DWORD")
                        actual = observed
                        break
                except BaseException as exc:
                    _ordinary_lean_note(record, "OWNED_CLEANUP_ORIGINAL_WAIT", exc)
            if actual is None:
                _ordinary_lean_note(record, "OWNED_CLEANUP_ORIGINAL_WAIT",
                    ValueError("Original native handle did not produce a confirmed exit"))
        if type(actual) is int:
            try:
                # A late identity read is used only to preserve a failed
                # launch's actual original wait, never to manufacture GO.
                if backend.production_identity is None:
                    backend.production_identity = backend.identity()
                if record["child_creation_identity"] is None:
                    record["child_creation_identity"] = dict(backend.production_identity)
                    record["child_pid"] = backend.production_identity["pid"]
                native_wait = backend.wait_receipt()
                chain["native_wait"] = _owned_lean_durable_retry(sidecars["native_wait"], native_wait,
                                                       "NATIVE_WAIT_DURABILITY", root=root, record=record, retries=retries)
            except BaseException as exc:
                _ordinary_lean_note(record, "NATIVE_WAIT_IDENTITY_OR_RECEIPT", exc)
            if chain["native_wait"] is not None:
                record["original_wait"] = _owned_lean_durable_retry(paths["wait"], {
                    "schema": OWNED_LEAN_WAIT_SCHEMA,
                    "subject_sha256": record["subject_sha256"], "supervisor_pid": supervisor,
                    "child_pid": native_wait["pid"],
                    "creation_filetime_100ns": native_wait["creation_filetime_100ns"],
                    "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
                    "basis": owned_backend.NATIVE_WAIT_BASIS,
                    "native_wait": chain["native_wait"]}, "ORIGINAL_WAIT_DURABILITY", root=root, record=record, retries=retries)
                try:
                    head_observations = backend.close_heads()
                    heads_closed = (_owned_lean_heads_closed(head_observations)
                                    and backend.process_handle() == 0)
                    chain["head_close"] = _owned_lean_save(root, sidecars["head_close"], {
                        "schema": "OWNED_JOB_RUNNER_HEAD_CLOSE_V1",
                        "native_wait": chain["native_wait"], "observations": head_observations})
                    _owned_lean_need(heads_closed, "ORIGINAL_HEAD_CLOSE_UNCONFIRMED")
                except BaseException as exc:
                    _ordinary_lean_note(record, "ORIGINAL_HEAD_CLOSE", exc)
                if heads_closed and chain["head_close"] is not None and channel is not None:
                    try:
                        channel.head_waited(backend, chain["native_wait"])
                        closed = channel.await_head_closed(backend, on_poll=observe_control)
                        chain["main_head_closed"] = _owned_lean_save(
                            root, sidecars["main_head_closed"], closed)
                    except BaseException as exc:
                        _ordinary_lean_note(record, "MAIN_HEAD_CLOSED_HANDSHAKE", exc)
        record["child_returncode"] = actual
        record["returncode_kind"] = "ACTUAL_CHILD_EXIT" if type(actual) is int else "UNKNOWN"
        record["state"] = "FINISHED" if type(actual) is int else "EXIT_UNCONFIRMED"
        if type(actual) is int:
            try:
                record["child_exit_observed_after_utc"] = _ordinary_lean_now()
            except BaseException as exc:
                _ordinary_lean_note(record, "ORIGINAL_WAIT_TIMESTAMP", exc)
    return actual, head_observations, heads_closed


def _owned_lean_finish_resources(root, sidecars, actual, monitor, record, chain):
    resource_reason = None
    resource_verified = False
    if monitor is not None:
        try:
            chain["resources"] = monitor.finish(actual)
            resource_reason = monitor.reason
            raw, reference = _ordinary_lean_read(root, sidecars["resources"], resources.MAX_RECEIPT_BYTES - 1)
            _owned_lean_need(reference == chain["resources"]
                and raw == resources.encode_receipt(monitor.record),
                "RESOURCE_RECEIPT_READBACK")
            _owned_lean_need(monitor.errors == [], "RESOURCE_OBSERVATION_INCOMPLETE")
            resource_verified = True
        except BaseException as exc:
            _ordinary_lean_note(record, "RESOURCE_RECEIPT", exc)
    return resource_reason, resource_verified


def _owned_lean_finish_outputs(root, paths, record, actual, stdin, stdout, stderr):
    outputs_durable = type(actual) is int
    for name, stream in (("stdout", stdout), ("stderr", stderr)):
        if stream is None:
            outputs_durable = False
            continue
        try:
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException as exc:
            outputs_durable = False
            _ordinary_lean_note(record, "RAW_" + name.upper() + "_FLUSH", exc)
        try:
            stream.close()
        except BaseException as exc:
            outputs_durable = False
            _ordinary_lean_note(record, "RAW_" + name.upper() + "_CLOSE", exc)
        try:
            record[name] = _ordinary_lean_read(root, paths[name])[1]
        except BaseException as exc:
            outputs_durable = False
            _ordinary_lean_note(record, "RAW_" + name.upper() + "_BINDING", exc)
    if stdin is not None:
        try:
            stdin.close()
        except BaseException as exc:
            _ordinary_lean_note(record, "STDIN_CLOSE", exc)
    return outputs_durable


def _owned_lean_finish_inputs(root, job, before_inputs, certification, header_data,
                              dependency_selection, header_selection, header_recipe, retained, record, sidecars):
    try:
        if dependency_selection is not None:
            selected = retained[0].require_current(root, job, before_inputs, certification)
            _owned_lean_need(selected is dependency_selection, "ORIGINAL_INPUT_SELECTION")
        if header_selection is not None:
            record[data_contracts.record_keys(header_data)["observation"]] = retained[0].reader_observation(
                root, job, before_inputs, header_data, header_selection, header_recipe)
        after_inputs = [_ordinary_lean_read(root, root / item["path"])[1]
                        for item in before_inputs]
        record["inputs_after_ref"] = _owned_lean_save_inputs_after(
            root, sidecars["inputs_after"], record, after_inputs)
        _owned_lean_need(after_inputs == before_inputs, "INPUT_CHANGED")
    except BaseException as exc:
        _ordinary_lean_note(record, "INPUT_AFTER", exc)


def _owned_lean_finish_terminal(root, job, record, chain, backend, channel, monitor, ownership, actual,
                                heads_closed, head_observations, resource_verified, outputs_durable,
                                sidecars, orphan_sink):
    final_state = parent_observation = orphan_pending = None
    terminal_sent = False
    if backend is not None and backend.job:
        try:
            final_state = backend.state()
        except BaseException as exc:
            _ordinary_lean_note(record, "ORIGINAL_JOB_FINAL_QUERY", exc)
    if channel is not None:
        try:
            parent_observation = cold_custody.record_parent_observation(root, job, channel)
        except BaseException as exc:
            _ordinary_lean_note(record, "ORIGINAL_MAIN_WITNESS", exc)
    try:
        if channel is not None and channel.phase == "HEAD_CLOSED":
            channel.check_parent(backend)
        record["finished_at_utc"] = _ordinary_lean_now()
        verified_empty = bool(type(actual) is int and record["original_wait"] is not None
            and chain["native_wait"] is not None and heads_closed
            and chain["head_close"] is not None and chain["main_head_closed"] is not None
            and chain["resources"] is not None and resource_verified and monitor is not None
            and monitor.record.get("owned_descendants_quiescent") is True
            and monitor.record.get("remaining_descendant_pids") == []
            and monitor.record.get("errors") == [] and outputs_durable
            and type(final_state) is dict and final_state.get("empty") is True
            and final_state.get("member_pids") == [])
        terminal = {"schema": OWNED_LEAN_TERMINAL_SCHEMA, "job": job,
            "subject_sha256": record["subject_sha256"],
            "owner": backend.production_owner if backend is not None else None,
            "resource_ownership": ownership,
            "chain": {key: value for key, value in chain.items() if key != "terminal"},
            "actual_child_exit_code": actual, "original_wait": record["original_wait"],
            "head_handles_closed": head_observations, "final_job_state": final_state,
            "outputs": {key: record[key] for key in ("stdout", "stderr")},
            "errors": list(record["errors"]), "verified_empty": verified_empty,
            "finished_at_utc": record["finished_at_utc"]}
        chain["terminal"] = _owned_lean_save(root, sidecars["terminal"], terminal)
        if channel is not None and channel.phase == "HEAD_CLOSED":
            channel.send_terminal(chain["terminal"])
            terminal_sent = True
        record["resource_quiescence_qualified"] = verified_empty and terminal_sent
        # Main still retains its independently verified duplicate. This
        # explicit close occurs only after the complete terminal fsync.
        if verified_empty and terminal_sent:
            close_errors = backend.close_after_zero()
            backend.observer.job = 0
            _owned_lean_need(close_errors == [], "ORIGINAL_JOB_CLOSE_UNCONFIRMED")
        elif channel is not None and channel.engineering is not None:
            _owned_lean_need(type(orphan_sink) is list, "ORPHAN_FINALIZER_REQUIRED")
            orphan_pending = cold_custody.prepare_orphan(root, job, channel, backend,
                record, chain["terminal"], parent_observation, monitor,
                resource_verified=resource_verified, outputs_durable=outputs_durable)
    except BaseException as exc:
        _ordinary_lean_note(record, "TERMINAL_OR_ORIGINAL_JOB_CLOSE", exc)
        record["resource_quiescence_qualified"] = False
    if channel is not None:
        try:
            channel.close()
            if orphan_pending is not None:
                orphan_pending["channel_closed"] = True
                orphan_pending["main_witness_closed"] = channel.main_witness.handle == 0
        except BaseException as exc:
            _ordinary_lean_note(record, "PRIVATE_CHANNEL_CLOSE", exc)
    return orphan_pending


def _owned_lean_store_metadata(root, paths, record, actual, resource_reason, orphan_pending, orphan_sink):
    rc = actual if type(actual) is int and actual != 0 else (
        2 if actual is None or record["errors"] or resource_reason
             or not record["resource_quiescence_qualified"] else 0)
    record["returncode"] = rc
    if orphan_pending is not None:
        record["finished_at_utc"] = _ordinary_lean_now()
    try:
        _owned_lean_save(root, paths["metadata"], record, metadata=True)
    except BaseException as exc:
        try:
            note = {"stage": "OWNED_LEAN_METADATA_WRITE", "failure_class": "ENGINEERING_ERROR",
                "exception": type(exc).__name__[:96], "message": str(exc)[:512]}
            sys.stderr.write("OWNED_LEAN_METADATA_EXCEPTION="
                + json.dumps(note, ensure_ascii=True, sort_keys=True) + "\n")
            sys.stderr.flush()
        except BaseException:
            pass
        return actual if type(actual) is int and actual != 0 else 2
    if orphan_pending is not None:
        orphan_sink.append(orphan_pending)
    return rc


def _owned_lean_with_logs_body(command, env, root, exit_path, job, *, orphan_sink=None):
    """Synchronous V3: retained original Job, actual Main ACK, then native GO.

    This owner never releases the repository resource token. Main retains its
    duplicate original Job and independently reconciles its original Popen wait.
    Missing original waits, close acknowledgements or durable terminal records
    remain unqualified; neither a PID observation nor a pipe EOF is closure.
    """
    owned_backend = _static_owned_job_production_backend
    protocol = _static_owned_job_production_protocol
    root = root.resolve()
    job = _ordinary_lean_job_input(root, exit_path, command, job)
    protocol.validate_job(job)
    _owned_lean_need((job["class"], job["build_kind"]) in {
        ("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}, "SUPPORTED_OWNED_JOB")
    _owned_lean_need(env.get("LEAN_NUM_THREADS") == "1"
        and not any(key in env for key in
                    ("FPG_PAID_INPUT_CHANNEL_R122", "FPG_PAID_INPUT_CHANNEL_R126")),
        "OWNED_STANDALONE_SINGLE_THREAD")
    for module in (build_authority, resources, owned_backend, protocol):
        _owned_lean_need(Path(module.__file__).resolve()
            == root / "tools/coordinator" / (module.__name__ + ".py"), "INSTALLED_MODULE_ORIGIN")
    paths = {name: exit_path.with_suffix(suffix) for name, suffix in (
        ("stdout", ".stdout"), ("stderr", ".stderr"), ("metadata", ".metadata.json"),
        ("launch", ".ordinary.launch.json"), ("wait", ".ordinary.wait.json"))}
    sidecars = _owned_lean_sidecars(exit_path)
    for path in (exit_path, exit_path.with_suffix(".ordinary.pending-rc"),
                 *paths.values(), *sidecars.values()):
        _owned_lean_need(path.resolve() == path and not os.path.lexists(path),
                         "EVIDENCE_ALREADY_EXISTS")
    exit_path.parent.mkdir(parents=True, exist_ok=True)
    certification = input_guards._owned_lean_manifest_binding(root, job)
    header_data = input_guards._owned_lean_header_binding(root, job)
    before_inputs = [_ordinary_lean_read(root, root / relative)[1]
        for relative in _owned_lean_inputs(job["build_kind"], job["validated_target"],
                                           certification=certification, header_data=header_data)]
    protocol.reference_vector(before_inputs)
    _owned_lean_need(before_inputs[-1]["sha256"] == job["source_fingerprint"],
                     "TARGET_SOURCE_FINGERPRINT")
    with ExitStack() as held:
        # These actual source/directory handles outlive GO, wait and terminal.
        retained = []
        guarded_selection = held.enter_context(input_guards._owned_lean_input_guard(
            root, before_inputs, certification=certification, header_data=header_data, environment=env, job=job,
            retained=retained if certification is not None or header_data is not None else None))
        dependency_selection = guarded_selection if certification is not None else None
        header_selection = guarded_selection if header_data is not None else None
        held.enter_context(_guard_import_probe(root, job))
        return _owned_lean_held_logs(command, env, root, exit_path, job, held, paths, sidecars,
            before_inputs, certification, header_data, retained, dependency_selection,
            header_selection, owned_backend, protocol, orphan_sink)


def _owned_lean_held_logs(command, env, root, exit_path, job, held, paths, sidecars,
                          before_inputs, certification, header_data, retained, dependency_selection,
                          header_selection, owned_backend, protocol, orphan_sink):
    is_module = job["build_kind"] == "LAKE_MODULE"
    module_prepared = None
    command_profile = None
    header_recipe = header_workspace = None
    if certification is not None:
        command_profile = input_guards._owned_lean_command_profile(root, job, certification)
        actual_command = command_profile["actual_command"]
        scoped = task_scope.current_task_context(root, job["task_id"])
        if scoped:
            reason = leaf_scope.command_reason(root, actual_command, card=scoped["card"],
                profile=command_profile, build_id=job["build_id"])
            _owned_lean_need(not reason, "EXPLICIT_COMMAND:" + reason)
        if is_module:
            held.enter_context(input_guards._owned_lean_artifact_directories(root, command_profile, stage=True))
            module_prepared = explicit_leaf.prepare(root, job, command_profile)
    elif header_data is not None:
        header_recipe = retained[0].reader_recipe(root, job, before_inputs, header_data, header_selection)
        header_workspace = held.enter_context(input_guards._owned_lean_header_workspace(
            root, job, header_data, header_recipe))
        actual_command = header_recipe["actual_command"]
    elif is_module:
        leaf = _static_theorem_tree_leaf
        actual_command = leaf.actual_command(root, command)
        module_prepared = leaf.prepare(root, job, actual_command, env,
            observation_origin="RUNNER_BEFORE_ORIGINAL_CREATEPROCESS")
    else:
        resolved = shutil.which("lake", path=env.get("PATH"))
        _owned_lean_need(type(resolved) is str and bool(resolved), "LAKE_RESOLUTION")
        actual_command = [str(Path(resolved).resolve()), *command[1:]]
    supervisor, chain, record = _owned_lean_make_record(command, actual_command, root, exit_path, job, paths,
        before_inputs, is_module, module_prepared, certification, command_profile,
        header_data, header_recipe, header_workspace, protocol)
    orphan_pending = None
    stdin = stdout = stderr = backend = channel = monitor = None
    ownership = resource_reason = None
    actual = None
    head_observations = []
    heads_closed = outputs_durable = resource_verified = False
    budget = resources.load_budget(root)
    _owned_lean_need(budget is not None, "RESOURCE_POLICY_REQUIRED")
    retries = budget["MAX_EVIDENCE_RETRIES"]

    try:
        cold_custody.require_current_implementations(root, before_inputs)
        channel = protocol.RunnerChannel.from_environment(job, env)
        if channel.engineering is not None:
            faults.validate_selection(channel.engineering, job, before_inputs)
            _owned_lean_need(cold_custody.read_ref(root, channel.engineering["reference"])
                == channel.engineering["value"], "FAULT_FROZEN_SPEC")
        stdin = open(os.devnull, "rb")
        stdout = paths["stdout"].open("xb")
        stderr = paths["stderr"].open("xb")
        backend = owned_backend.ProductionNamedJob()
        backend.prepare_production([stdin, stdout, stderr], budget, channel.job_name)
        monitor = resources.ResourceMonitor(root, exit_path, job,
            record["subject_sha256"], owned_job=backend)
        ownership = resources.owned_resource_ownership(backend, budget)
        _owned_lean_launch_and_go(root, job, env, actual_command, before_inputs, paths,
            sidecars, supervisor, record, chain, backend, channel, monitor, held, protocol)
        # Resource samples and peer liveness bound control failures, not
        # mathematical runtime. The production wall-clock limit is zero.
        while actual is None:
            actual = backend.wait(monitor.sample_interval_ms)
            if actual is None:
                record["wait_timeout_count"] += 1
                monitor.observe()
                channel.check_parent(backend)
            else:
                _owned_lean_need(type(actual) is int and 0 <= actual < 2**32,
                                 "ORIGINAL_WAIT_NOT_DWORD")
    except BaseException as exc:
        _ordinary_lean_note(record, "OWNED_START_ACK_GO_OR_WAIT", exc)
        _owned_lean_stop_original("OWNED_FAILURE_STOP", backend=backend, protocol=protocol, record=record)
    finally:
        # The actual original handle and every partial acquisition remain visible here.
        actual, head_observations, heads_closed = _owned_lean_collect_original_wait(
            root, paths, sidecars, supervisor, record, chain, backend, channel, monitor,
            actual, retries, owned_backend, protocol, head_observations, heads_closed)
        resource_reason, resource_verified = _owned_lean_finish_resources(
            root, sidecars, actual, monitor, record, chain)
        outputs_durable = _owned_lean_finish_outputs(root, paths, record, actual, stdin, stdout, stderr)
        if is_module and actual == 0 and not record["errors"] and not resource_reason:
            try:
                _owned_lean_need(chain["main_head_closed"] is not None,
                                 "MODULE_OBSERVATION_REQUIRES_HEAD_CLOSED")
                producer = explicit_leaf if certification is not None else leaf
                record["module_artifacts"] = producer.finish(root, job, module_prepared,
                    record["subject_sha256"], record["original_wait"], actual)
            except BaseException as exc:
                _ordinary_lean_note(record, "MODULE_ARTIFACT_OBSERVATION", exc)
        _owned_lean_finish_inputs(root, job, before_inputs, certification, header_data,
            dependency_selection, header_selection, header_recipe, retained, record, sidecars)
        orphan_pending = _owned_lean_finish_terminal(root, job, record, chain, backend, channel,
            monitor, ownership, actual, heads_closed, head_observations, resource_verified,
            outputs_durable, sidecars, orphan_sink)
    return _owned_lean_store_metadata(root, paths, record, actual, resource_reason, orphan_pending, orphan_sink)


def _owned_lean_main(command, env, root, exit_path, job):
    rc = 2
    orphan_pending = []
    body_completed = False
    try:
        rc = _owned_lean_with_logs_body(command, env, root, exit_path, job, orphan_sink=orphan_pending)
        body_completed = True
    except BaseException as exc:
        try:
            note = {"stage": "OWNED_LEAN_SUPERVISOR", "exception": type(exc).__name__[:96],
                    "message": str(exc)[:512]}
            sys.stderr.write("OWNED_LEAN_SUPERVISOR_EXCEPTION=" +
                             json.dumps(note, ensure_ascii=True, sort_keys=True) + "\n")
            sys.stderr.flush()
        except BaseException:
            pass
    try:
        pending = exit_path.with_suffix(".ordinary.pending-rc")
        _owned_lean_need(type(rc) is int and _canonical_exit_path(exit_path, root) == exit_path,
                         "RC_INPUT")
        exit_path.parent.mkdir(parents=True, exist_ok=True)
        payload = str(rc).encode("ascii")
        _ordinary_lean_persist(pending, payload, {"created": False})
        saved, _reference = _ordinary_lean_read(root, pending, 128)
        _owned_lean_need(saved == payload, "RC_READBACK")
        os.link(pending, exit_path)
        if body_completed and orphan_pending:
            _owned_lean_need(len(orphan_pending) == 1, "ORPHAN_SINGLE_TEARDOWN")
            with exit_path.open("r+b") as stream:
                stream.flush()
                os.fsync(stream.fileno())
            cold_custody.finish_orphan(root, job, orphan_pending[0], rc)
    except BaseException:
        return rc if rc != 0 else 2
    return rc






















def main(argv: list[str] | None = None) -> int:
    """Every new CLI build requires the private synchronous V3 Main bridge."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 5 or args[3] != OWNED_LEAN_MODE:
        return 2
    try:
        command = _ordinary_lean_json(args[1])
        origin = str(args[2]).strip().upper()
        if origin != "MAIN_CANONICAL_BUILDER" or not _canonical_lake_command(command):
            return 2
        root = Path.cwd().resolve()
        exit_path = _canonical_exit_path(Path(args[0]), root)
        job = _ordinary_lean_json(args[4])
        _ordinary_lean_job_input(root, exit_path, command, job)
        _owned_lean_need((job["class"], job["build_kind"]) in {
            ("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}, "SUPPORTED_OWNED_JOB")
        reason = leaf_scope.scoped_command_reason(root, command,
            **task_scope.current_task_context(root, job["task_id"]))
        if reason:
            print(reason, file=sys.stderr, flush=True)
            return 2
    except (OSError, ValueError, TypeError, KeyError):
        return 2
    env = os.environ.copy()
    env["LEAN_NUM_THREADS"] = "1"
    return _owned_lean_main(command, env, root, exit_path, job)


def _owned_lean_process_exit_code(rc):
    """Keep the native DWORD's bits while passing a representable C int.

    All durable receipts retain the unsigned original exit DWORD. Only the
    Python process-exit boundary uses the corresponding signed 32-bit value.
    """
    _owned_lean_need(type(rc) is int and 0 <= rc <= 0xFFFFFFFF, "PROCESS_EXIT_DWORD")
    return rc - 0x100000000 if os.name == "nt" and rc >= 0x80000000 else rc


if __name__ == "__main__":
    raise SystemExit(_owned_lean_process_exit_code(main()))
