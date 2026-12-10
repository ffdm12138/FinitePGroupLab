"""Bounded observations and limits for one Main-owned build supervisor.

This module never reads task credentials, mutates the coordinator database, or
releases a Lake lock. Historical V1 uses an unnamed Job containing its dedicated
supervisor and descendants. Production V2 borrows the retained original named
workload Job while its supervisor remains outside it. Neither path uses taskkill
or kills by a cached PID. Historical receipts are inputs, never rewritten.
"""
from __future__ import annotations

import lean_resource_lock as lean_lock
from lean_resource_lock import build_lock_path as lean_resource_lock_path
from core import emit_err
import ntpath
import owned_job_fault_contract as faults
import sqlite3
import subprocess
from typing import Any, Optional
from build_evidence_io import _main_killed_json_object

from collections import deque
from datetime import datetime
import hashlib
import json
import os
import re
from pathlib import Path
import time
import tomllib

from build_resource_native import (
    SCHEMA,
    SECTION,
    INTEGER_RANGES,
    RESOURCE_STOP_EXIT,
    hidden_process_options,
    ResourceError,
    utc,
    validate_budget,
    load_budget,
    WindowsNative,
    budget_reason,
)

POLICY_REQUEST_SCHEMA = "BUILD_RESOURCE_POLICY_REQUEST_V1"
FAILURE_CLASS = "ENV_RESOURCE_FAILURE"
INPUTS = ("tools/coordinator/build_resources.py", "config/coordinator.toml")
LEGACY_RUNNER_INPUTS = (
    "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
    "tools/coordinator/interrupted_generation_recovery.py",
)
RUNNER_INPUTS = (*LEGACY_RUNNER_INPUTS[:2], *INPUTS, LEGACY_RUNNER_INPUTS[-1])


import owned_job_production_backend as _static_owned_job_production_backend

def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def replace_budget_policy(raw, request):
    """A typed compare-and-swap addition/replacement of one canonical section."""
    if request.get("schema") != POLICY_REQUEST_SCHEMA:
        raise ResourceError("RESOURCE_REQUEST_SCHEMA")
    if not str(request.get("reason", "")).strip():
        raise ResourceError("RESOURCE_REASON_REQUIRED")
    if digest(raw) != request.get("expected_policy_sha256"):
        raise ResourceError("RESOURCE_POLICY_SHA_MISMATCH")
    parsed = tomllib.loads(raw.decode("utf-8"))
    old = parsed.get(SECTION)
    if old != request.get("expected_resource_policy"):
        raise ResourceError("RESOURCE_EXPECTED_POLICY_MISMATCH")
    budget = validate_budget(request.get("resource_policy"))
    # Reject colliding flat names elsewhere in the policy, even equal values.
    keys = set(budget)
    def collisions(obj, path=()):
        if type(obj) is not dict:
            return []
        found = []
        for key, val in obj.items():
            if path == () and key == SECTION:
                continue
            if key in keys:
                found.append(".".join((*path, key)))
            if type(val) is dict:
                found += collisions(val, (*path, key))
        return found
    if collisions(parsed):
        raise ResourceError("RESOURCE_POLICY_FLAT_NAME_COLLISION")
    import re
    text = raw.decode("utf-8")
    block = "[build_resources]\n" + "\n".join(
        key + " = " + (json.dumps(val) if type(val) is str else
                       str(val).lower() if type(val) is bool else str(val))
        for key in ("SCHEMA", "ENABLED", *INTEGER_RANGES)
        for val in (budget[key],)) + "\n"
    if old is None:
        result = text.rstrip() + "\n\n" + block
    else:
        pattern = re.compile(r"(?ms)^\[build_resources\][^\r\n]*\r?\n.*?(?=^\[|\Z)")
        if len(list(pattern.finditer(text))) != 1:
            raise ResourceError("RESOURCE_POLICY_SECTION_AMBIGUOUS")
        result = pattern.sub(lambda _m: block + "\n", text)
    wanted = dict(parsed)
    wanted[SECTION] = budget
    if tomllib.loads(result) != wanted:
        raise ResourceError("RESOURCE_POLICY_UNEXPECTED_CHANGE")
    return result.encode("utf-8")


def file_ref(root, path):
    root, path = Path(root).resolve(), Path(path)
    if not path.is_relative_to(root) or path.resolve() != path or path.is_symlink():
        raise ResourceError("RESOURCE_EVIDENCE_PATH")
    before = path.stat()
    if not path.is_file():
        raise ResourceError("RESOURCE_NOT_FILE")
    with path.open("rb") as f:
        h = hashlib.sha256()
        total = 0
        for block in iter(lambda: f.read(65536), b""):
            total += len(block)
            h.update(block)
    after = path.stat()
    identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if identity(before) != identity(after) or total != after.st_size:
        raise ResourceError("RESOURCE_INPUT_CHANGED")
    return {"path": path.relative_to(root).as_posix(), "bytes": total, "sha256": h.hexdigest()}


def read_tail(path, limit=65536):
    """No whole-log allocation, even for a historical oversized output."""
    with Path(path).open("rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - limit))
        return f.read(limit)


def failure_kind(rc, stderr_tail=b"", resource_reason=None, *, broker_error=False, stdout_tail=b""):
    if type(rc) is not int or rc == 0:
        return None
    if resource_reason:
        return FAILURE_CLASS
    streams = (stderr_tail, stdout_tail)
    tail = "\n".join(value.decode("utf-8", errors="replace")
                     if isinstance(value, bytes) else str(value) for value in streams)
    # Match diagnostic lines, not arbitrary mentions inside Lean source excerpts.
    import re
    if re.search(r"(?im)^(?:INTERNAL PANIC:\s*out of memory|(?:fatal error:\s*)?out of memory|std::bad_alloc|libc\+\+abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc)\s*$", tail):
        return FAILURE_CLASS
    if re.search(r"(?m)^.+\.lean:[0-9]+:[0-9]+: error: unknown module prefix '[^'\r\n]+'\r?$", tail):
        return "BROKER_TOOL"
    return "BROKER_TOOL" if broker_error else "LEAN_PROOF"


def failure_from_files(exit_path, rc, resource_reason=None, *, broker_error=False):
    """Classify the two bounded original streams, including Lean stdout errors."""
    exit_path = Path(exit_path)
    return failure_kind(rc, read_tail(exit_path.with_suffix(".stderr")), resource_reason,
                        broker_error=broker_error,
                        stdout_tail=read_tail(exit_path.with_suffix(".stdout")))


def module_source_relative(module):
    """The existing single local module vocabulary; never a wide/root recipe."""
    if (type(module) is not str
            or re.fullmatch(r"FinitePGroups(?:\.[A-Za-z_][A-Za-z0-9_]*)+", module) is None
            or module in {"FinitePGroups.Audit.FullCertification", "Audit.FullCertification"}):
        raise ResourceError("RESOURCE_MONITOR_UNSUPPORTED_MODULE_TARGET")
    return module.replace(".", "/") + ".lean"


def preflight(root, build_kind="LEAN_FILE", validated_target=""):
    """Pure read. Admit only kinds with installed owned-descendant monitoring."""
    if build_kind not in {"LEAN_FILE", "LAKE_MODULE"}:
        return {"allowed": False, "mode": SCHEMA, "qualified": False,
                "reason": "RESOURCE_MONITOR_UNSUPPORTED_BUILD_KIND", "build_kind": build_kind}
    try:
        if build_kind == "LAKE_MODULE":
            source = Path(root).resolve() / module_source_relative(validated_target)
            if source.resolve() != source or source.is_symlink() or not source.is_file():
                raise ResourceError("RESOURCE_MODULE_SOURCE_REQUIRED")
        budget = load_budget(root)
        if budget is None:
            return {"allowed": False, "mode": "LEGACY_UNCONFIGURED", "qualified": False,
                    "reason": "RESOURCE_POLICY_REQUIRED"}
        sample = WindowsNative().host(root)
        reason = budget_reason(budget, sample)
        return {"allowed": reason is None, "mode": SCHEMA, "qualified": True,
                "reason": reason, "sample": sample,
                "policy_sha256": digest((Path(root) / "config/coordinator.toml").read_bytes())}
    except (OSError, ValueError, TypeError) as exc:
        return {"allowed": False, "mode": SCHEMA, "qualified": False,
                "reason": "RESOURCE_OBSERVATION_UNAVAILABLE",
                "error": type(exc).__name__ + ":" + str(exc)}


HISTORICAL_OWNED_SCHEMA = "BOUNDED_OWNED_JOB_RESOURCES_V2"
RECEIPT_SCHEMA = "BOUNDED_BUILD_RESOURCES_V2"
OWNED_SCHEMA = "BOUNDED_OWNED_JOB_RESOURCES_V3"
MAX_RECEIPT_BYTES = 30000  # Strict limit, including the terminal LF.
SAMPLE_COLUMNS = (
    "at_utc", "physical_total_bytes", "physical_available_bytes", "committed_bytes",
    "commit_limit_bytes", "system_commit_historical_peak_bytes", "pagefile_allocated_bytes",
    "pagefile_in_use_bytes", "pagefile_historical_peak_bytes", "disk_free_bytes",
    "job_member_count", "job_private_bytes", "job_working_set_bytes",
    "largest_process_peak_commit_bytes", "job_peak_commit_bytes",
    "job_peak_process_commit_bytes", "job_member_pids", "elapsed_seconds",
    "output_bytes", "sample_index",
)
_LOADED_IMPLEMENTATION_SHA256 = digest(Path(__file__).read_bytes())


def encode_receipt(value):
    """Encode every recent sample without repeating its fixed field names."""
    if (type(value) is not dict or type(value.get("schema")) is not str
            or value["schema"] not in {RECEIPT_SCHEMA, OWNED_SCHEMA}):
        raise ResourceError("RESOURCE_RECEIPT_WRITER_SCHEMA")
    recent = value.get("recent_samples")
    if (type(recent) is not list or not recent
            or any(type(sample) is not dict or set(sample) != set(SAMPLE_COLUMNS)
                   for sample in recent)):
        raise ResourceError("RESOURCE_SAMPLE_FIELDS")
    wire = dict(value, recent_samples={"columns": list(SAMPLE_COLUMNS),
        "rows": [[sample[key] for key in SAMPLE_COLUMNS] for sample in recent]})
    try:
        raw = (json.dumps(wire, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (ValueError, TypeError, UnicodeError) as exc:
        raise ResourceError("ENGINEERING_ERROR:RESOURCE_RECEIPT_ENCODING") from exc
    if len(raw) >= MAX_RECEIPT_BYTES:
        raise ResourceError("ENGINEERING_ERROR:RESOURCE_RECEIPT_OVERSIZE")
    return raw


def _decode_receipt(raw, *, owned, implementation):
    def unique(pairs):
        obj = {}
        for key, val in pairs:
            if key in obj:
                raise ResourceError("RESOURCE_DUPLICATE_JSON_KEY")
            obj[key] = val
        return obj
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    historical = HISTORICAL_OWNED_SCHEMA if owned else SCHEMA
    current = OWNED_SCHEMA if owned else RECEIPT_SCHEMA
    if (type(value) is not dict or type(value.get("schema")) is not str
            or value["schema"] not in {historical, current}):
        raise ResourceError("RESOURCE_RECEIPT_BINDING")
    if value["schema"] == historical:
        # The expected implementation comes from Main's bound input vector,
        # never from this receipt's self-reported implementation descriptor.
        if (type(implementation) is dict
                and implementation.get("sha256") == _LOADED_IMPLEMENTATION_SHA256):
            raise ResourceError("RESOURCE_RECEIPT_SCHEMA_DOWNGRADE")
        return value
    if len(raw) >= MAX_RECEIPT_BYTES:
        raise ResourceError("RESOURCE_RECEIPT_OVERSIZE")
    samples = value.get("recent_samples")
    if (type(samples) is not dict or set(samples) != {"columns", "rows"}
            or samples["columns"] != list(SAMPLE_COLUMNS)
            or type(samples["rows"]) is not list
            or any(type(row) is not list or len(row) != len(SAMPLE_COLUMNS)
                   for row in samples["rows"])):
        raise ResourceError("RESOURCE_SAMPLE_COLUMNS")
    value["recent_samples"] = [dict(zip(SAMPLE_COLUMNS, row)) for row in samples["rows"]]
    return value


def owned_resource_ownership(backend, budget):
    """Describe a retained workload Job, never a Job inferred from a PID/name.

    Main independently verifies its duplicate original handle and the private
    ACK in the production protocol. This descriptor is only the resource
    component of that evidence; it grants neither GO nor resource release.
    """
    ProductionNamedJob = _static_owned_job_production_backend.ProductionNamedJob
    if (type(backend) is not ProductionNamedJob or not backend.job
            or backend.observer.job != backend.job
            or backend.production_budget != budget
            or backend.production_owner is None):
        raise ResourceError("OWNED_RESOURCE_ORIGINAL_BACKEND_REQUIRED")
    source = backend.production_owner
    if (source.get("controller_in_own_job") is not False
            or source.get("job_name") != backend.name
            or source.get("handle_inherited") is not False
            or source.get("kill_on_close") is not True
            or source.get("breakaway_allowed") is not False
            or source.get("limit_flags") != 0x2308
            or source.get("active_limit") != budget["MAX_PROCESSES"]
            or source.get("process_memory_limit") != budget["MAX_PROCESS_PRIVATE_BYTES"]
            or source.get("job_memory_limit") != budget["MAX_JOB_PRIVATE_BYTES"]):
        raise ResourceError("OWNED_RESOURCE_LIMIT_OR_CUSTODY")
    return {"schema": "ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1",
            "job_name": backend.name, "job_handle_inherited": False,
            "scope": "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES",
            "supervisor_pid": os.getpid(), "controller_in_own_job": False,
            "limit_flags": 0x2308, "kill_on_close": True,
            "breakaway_allowed": False,
            "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
            "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
            "active_process_limit": budget["MAX_PROCESSES"]}


class _BorrowedOwnedResourceNative:
    """Resource sampling borrows the controller's original handle.

    Termination is scoped by that exact Job object, not OpenProcess or a PID
    ancestry guess. The production protocol retains and closes the handle.
    """
    def __init__(self, backend):
        self.backend = backend
        self.supervisor_pid = os.getpid()

    def host(self, root):
        return self.backend.observer.host(root)

    def members(self, capacity):
        return self.backend.observer.members(capacity)

    def job_sample(self, capacity):
        return self.backend.observer.job_sample(capacity)

    def stop_descendants(self, budget):
        members = self.members(budget["MAX_PROCESSES"])
        if self.supervisor_pid in members:
            raise ResourceError("EXTERNAL_CONTROLLER_ENTERED_WORKLOAD_JOB")
        if members:
            self.backend.stop_only_this_job(0xE0000001)
        return members

    def close(self):
        # The original owner and Main's duplicate must outlive durable receipts.
        pass


class ResourceMonitor:
    def __init__(self, root, exit_path, job, subject_sha256, *, owned_job=None):
        self.root, self.path = Path(root).resolve(), Path(exit_path).with_suffix(".resources.json")
        self.budget = load_budget(self.root)
        if self.budget is None:
            raise ResourceError("RESOURCE_POLICY_REQUIRED")
        if self.path.exists() or self.path.is_symlink():
            raise ResourceError("RESOURCE_RECEIPT_ALREADY_EXISTS")
        self.owned_job = owned_job
        self.controlled_fault = None
        self.sample_interval_ms = self.budget["SAMPLE_INTERVAL_MS"]
        ownership = None
        if owned_job is None:
            self.native = WindowsNative()
        else:
            ownership = owned_resource_ownership(owned_job, self.budget)
            self.native = _BorrowedOwnedResourceNative(owned_job)
        self.started = time.monotonic()
        self.count = 0
        self.samples = deque(maxlen=self.budget["MAX_SAMPLES"])
        self.peaks = {}
        self.reason = None
        self.trigger_sample = None
        self.terminated = []
        self.errors = []
        self.first = None
        self.closed = False
        self.record = {"schema": OWNED_SCHEMA if owned_job is not None else RECEIPT_SCHEMA,
            "build_id": job["build_id"],
            "source_fingerprint": job["source_fingerprint"], "subject_sha256": subject_sha256,
            "supervisor_pid": os.getpid(), "started_at_utc": utc(), "budget": self.budget,
            "policy": file_ref(self.root, self.root / INPUTS[1]),
            "policy_raw_utf8": (self.root / INPUTS[1]).read_bytes().decode("utf-8"),
            "implementation": file_ref(self.root, self.root / INPUTS[0]),
            "ownership": ownership if owned_job is not None else self.native.create_owner_job(self.budget)}
        self.observe()

    def activate_controlled_fault(self, selection, go_return, inputs):
        """Activate only the signed sampled ceiling after a real durable GO."""
        faults.validate_selection(selection, selection["value"]["job"], inputs)
        if (self.owned_job is None or self.owned_job.production_go is not True
                or self.controlled_fault is not None
                or selection["value"]["case"] != faults.RESOURCE
                or type(go_return) is not dict
                or go_return.get("schema") != "OWNED_JOB_GO_RETURN_V1"
                or go_return.get("resume_previous_suspend_count") != 1):
            raise ResourceError("CONTROLLED_RESOURCE_REAL_GO_REQUIRED")
        ref = file_ref(self.root, self.path.with_name(
            self.record["build_id"] + ".owned.go.return.json"))
        saved = json.loads((self.root / ref["path"]).read_text(encoding="utf-8"))
        if saved != go_return or selection["value"]["job"]["build_id"] != self.record["build_id"]:
            raise ResourceError("CONTROLLED_RESOURCE_GO_BINDING")
        self.controlled_fault = selection
        self.sample_interval_ms = min(self.sample_interval_ms, 50)
        self.record["controlled_fault"] = {"case": faults.RESOURCE,
            "specification": selection["reference"], "go_return": ref,
            "resource_limit": faults.RESOURCE_LIMIT}

    def output_size(self):
        total = 0
        for suffix in (".stdout", ".stderr"):
            # self.path is B.resources.json; actual output is B.stdout.
            p = self.path.with_name(self.record["build_id"] + suffix)
            if p.exists():
                total += p.stat().st_size
        return total

    def observe(self):
        sample = self.native.host(self.root)
        sample.update(self.native.job_sample(self.budget["MAX_PROCESSES"]))
        sample["elapsed_seconds"] = time.monotonic() - self.started
        sample["output_bytes"] = self.output_size()
        self.count += 1
        sample["sample_index"] = self.count
        self.samples.append(sample)
        if self.first is None:
            self.first = sample
        for key in ("committed_bytes", "pagefile_in_use_bytes", "job_private_bytes",
                    "job_working_set_bytes", "job_peak_commit_bytes", "output_bytes"):
            self.peaks[key] = max(self.peaks.get(key, 0), sample[key])
        reason = budget_reason(self.budget, sample, sample["elapsed_seconds"], sample["output_bytes"])
        if reason is None and self.controlled_fault is not None and faults.real_budget_crossing(self.controlled_fault, sample):
            reason = "CONTROLLED_JOB_MEMORY"
        if self.reason is None and reason:
            self.reason = reason
            self.trigger_sample = sample
        if self.reason:
            self.terminated += self.native.stop_descendants(self.budget)
        return sample

    def finish(self, actual):
        if self.closed:
            raise ResourceError("RESOURCE_MONITOR_ALREADY_CLOSED")
        self.closed = True
        remaining = None
        def observed_remaining():
            members = self.native.members(self.budget["MAX_PROCESSES"])
            if self.owned_job is not None:
                if self.native.supervisor_pid in members:
                    raise ResourceError("EXTERNAL_CONTROLLER_ENTERED_WORKLOAD_JOB")
                return members
            return [p for p in members if p != self.native.supervisor_pid]
        try:
            self.observe()
            remaining = observed_remaining()
            if remaining:
                self.reason = self.reason or "DESCENDANTS_AFTER_HEAD_EXIT"
                self.terminated += self.native.stop_descendants(self.budget)
                remaining = observed_remaining()
        except BaseException as exc:
            self.errors.append(type(exc).__name__ + ":" + str(exc))
        try:
            self.native.close()
        except BaseException as exc:
            self.errors.append(type(exc).__name__ + ":" + str(exc))
        self.record.update({"finished_at_utc": utc(), "actual_child_exit_code": actual,
            "reason": self.reason, "failure_class": FAILURE_CLASS if self.reason else None,
            "sample_count": self.count, "first_sample": self.first,
            "trigger_sample": self.trigger_sample,
            "recent_samples": list(self.samples), "observed_peaks": self.peaks,
            "terminated_member_pids": self.terminated, "remaining_descendant_pids": remaining,
            "owned_descendants_quiescent": remaining == [] and not self.errors,
            "errors": self.errors,
            "scope_limit": ("Resource-only observation of the retained original workload Job. "
                            "Main ACK, original handle identity and terminal settlement are separate protocol evidence."
                            if self.owned_job is not None else
                            "No claim about unrelated processes or recovery after external supervisor death.")})
        raw = encode_receipt(self.record)
        with self.path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        return file_ref(self.root, self.path)


def validate_receipt(root, row, subject_sha256, actual, inputs, *, owned_ownership=None):
    path = Path(root) / ".coord/build_exit" / (str(row["build_id"]) + ".resources.json")
    binding = file_ref(root, path)
    if binding["bytes"] > 2 << 20:
        raise ResourceError("RESOURCE_RECEIPT_OVERSIZE")
    owned = owned_ownership is not None
    expected = {item["path"]: item for item in inputs}
    value = _decode_receipt(path.read_bytes(), owned=owned, implementation=expected.get(INPUTS[0]))
    budget = validate_budget(value.get("budget"))
    if (value.get("build_id") != row["build_id"]
            or value.get("supervisor_pid") != row["pid"]
            or value.get("source_fingerprint") != row["source_fingerprint"]
            or value.get("subject_sha256") != subject_sha256
            or type(value.get("actual_child_exit_code")) is not int
            or value["actual_child_exit_code"] != actual
            or value.get("owned_descendants_quiescent") is not True
            or value.get("remaining_descendant_pids") != [] or value.get("errors") != []
            or type(value.get("sample_count")) is not int or value["sample_count"] < 1
            or type(value.get("recent_samples")) is not list
            or not 1 <= len(value["recent_samples"]) <= budget["MAX_SAMPLES"]):
        raise ResourceError("RESOURCE_RECEIPT_BINDING")
    if (value.get("implementation") != expected.get(INPUTS[0])
            or value.get("policy") != expected.get(INPUTS[1])):
        raise ResourceError("RESOURCE_RECEIPT_INPUTS")
    policy_text = value.get("policy_raw_utf8")
    if (type(policy_text) is not str
            or digest(policy_text.encode("utf-8")) != value["policy"]["sha256"]
            or len(policy_text.encode("utf-8")) != value["policy"]["bytes"]
            or tomllib.loads(policy_text).get(SECTION) != budget):
        raise ResourceError("RESOURCE_BUDGET_POLICY_BINDING")
    owner = value.get("ownership")
    expected_owner = {"job_handle_inherited": False, "job_name": None,
        "scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
        "supervisor_pid": row["pid"], "limit_flags": 0x308,
        "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
        "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
        "active_process_limit": budget["MAX_PROCESSES"],
        "kill_on_close": False, "breakaway_allowed": False}
    if owned:
        # This expected descriptor comes only from the independently validated
        # original-handle/ACK/terminal chain, never from this resource file.
        expected_owner = {
            "schema": "ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1",
            "job_name": owned_ownership.get("job_name"),
            "job_handle_inherited": False,
            "scope": "WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES",
            "supervisor_pid": row["pid"], "controller_in_own_job": False,
            "limit_flags": 0x2308, "kill_on_close": True,
            "breakaway_allowed": False,
            "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
            "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
            "active_process_limit": budget["MAX_PROCESSES"]}
        name = expected_owner["job_name"]
        if (owned_ownership != expected_owner or type(name) is not str
                or not name.startswith("Local\\FPG.") or len(name) > 256):
            raise ResourceError("OWNED_RESOURCE_PROTOCOL_OWNER_BINDING")
    if owner != expected_owner or type(owner.get("supervisor_pid")) is not int:
        raise ResourceError("RESOURCE_OWNERSHIP_BINDING")
    integer_fields = {"physical_total_bytes", "physical_available_bytes", "committed_bytes",
        "commit_limit_bytes", "system_commit_historical_peak_bytes", "pagefile_allocated_bytes",
        "pagefile_in_use_bytes", "pagefile_historical_peak_bytes", "disk_free_bytes",
        "job_member_count", "job_private_bytes", "job_working_set_bytes",
        "largest_process_peak_commit_bytes", "job_peak_commit_bytes",
        "job_peak_process_commit_bytes", "output_bytes", "sample_index"}
    def sample_check(sample):
        if (type(sample) is not dict or set(sample) != integer_fields | {
                "at_utc", "job_member_pids", "elapsed_seconds"}
                or any(type(sample[k]) is not int or sample[k] < 0 for k in integer_fields)
                or type(sample["elapsed_seconds"]) not in (int, float)
                or not 0 <= sample["elapsed_seconds"] < float("inf")
                or type(sample["job_member_pids"]) is not list
                or any(type(pid) is not int or pid <= 0 for pid in sample["job_member_pids"])
                or len(set(sample["job_member_pids"])) != sample["job_member_count"]
                or len(sample["job_member_pids"]) != sample["job_member_count"]
                or not (0 if owned else 1) <= sample["job_member_count"] <= budget["MAX_PROCESSES"]
                or (row["pid"] in sample["job_member_pids"] if owned else
                    row["pid"] not in sample["job_member_pids"])
                or sample["physical_available_bytes"] > sample["physical_total_bytes"]
                or sample["committed_bytes"] > sample["commit_limit_bytes"]
                or sample["pagefile_in_use_bytes"] > sample["pagefile_allocated_bytes"]):
            raise ResourceError("RESOURCE_SAMPLE_FIELDS")
        instant = datetime.fromisoformat(sample["at_utc"])
        if instant.tzinfo is None:
            raise ResourceError("RESOURCE_SAMPLE_TIMEZONE")
        return instant
    first = value.get("first_sample")
    recent = value["recent_samples"]
    first_time = sample_check(first)
    times = [sample_check(sample) for sample in recent]
    expected_indices = list(range(value["sample_count"] - len(recent) + 1, value["sample_count"] + 1))
    if (first["sample_index"] != 1 or [s["sample_index"] for s in recent] != expected_indices
            or len(recent) != min(value["sample_count"], budget["MAX_SAMPLES"])
            or first_time > times[0] or times != sorted(times)
            or any(a["elapsed_seconds"] > b["elapsed_seconds"] for a, b in zip(recent, recent[1:]))):
        raise ResourceError("RESOURCE_SAMPLE_ORDER")
    peaks = value.get("observed_peaks")
    peak_keys = {"committed_bytes", "pagefile_in_use_bytes", "job_private_bytes",
                 "job_working_set_bytes", "job_peak_commit_bytes", "output_bytes"}
    if (type(peaks) is not dict or set(peaks) != peak_keys
            or any(type(peaks[k]) is not int or peaks[k] < max(s[k] for s in [first, *recent])
                   for k in peak_keys)):
        raise ResourceError("RESOURCE_PEAKS")
    terminated = value.get("terminated_member_pids")
    if type(terminated) is not list or any(type(pid) is not int or pid <= 0 or pid == row["pid"] for pid in terminated):
        raise ResourceError("RESOURCE_TERMINATION_SCOPE")
    controlled = value.get("controlled_fault")
    if controlled is not None:
        if (not owned or type(controlled) is not dict or set(controlled) != {
                "case", "specification", "go_return", "resource_limit"}
                or controlled["case"] != faults.RESOURCE
                or controlled["resource_limit"] != faults.RESOURCE_LIMIT
                or controlled["specification"] not in inputs):
            raise ResourceError("CONTROLLED_RESOURCE_CONTRACT")
        spec_ref = controlled["specification"]
        if file_ref(root, Path(root) / spec_ref["path"]) != spec_ref:
            raise ResourceError("CONTROLLED_RESOURCE_SPEC_CHANGED")
        specification = json.loads((Path(root) / spec_ref["path"]).read_text(encoding="utf-8"))
        faults.validate(specification)
        if (specification["case"] != faults.RESOURCE
                or any(specification["job"][key] != row[key] for key in
                       ("build_id", "task_id", "run_id", "source_fingerprint"))
                or controlled["go_return"] != file_ref(root, path.with_name(str(row["build_id"]) + ".owned.go.return.json"))):
            raise ResourceError("CONTROLLED_RESOURCE_ORIGINAL_JOB_GO")
    reason = value.get("reason")
    if reason is not None and (type(reason) is not str or not reason):
        raise ResourceError("RESOURCE_REASON_TYPE")
    allowed = {"PHYSICAL_RESERVE", "COMMIT_RESERVE", "DISK_RESERVE", "JOB_MEMORY",
               "OUTPUT_BUDGET", "TIME_BUDGET", "DESCENDANTS_AFTER_HEAD_EXIT",
               "WAIT_OR_DURABILITY_ERROR", "CONTROLLED_JOB_MEMORY"}
    if reason is not None and reason not in allowed:
        raise ResourceError("RESOURCE_UNKNOWN_REASON")
    trigger = value.get("trigger_sample")
    if reason == "CONTROLLED_JOB_MEMORY":
        sample_check(trigger)
        if controlled is None or not faults.real_budget_crossing({"value": specification}, trigger):
            raise ResourceError("CONTROLLED_RESOURCE_ACTUAL_CROSSING_REQUIRED")
    elif reason in allowed - {"DESCENDANTS_AFTER_HEAD_EXIT", "WAIT_OR_DURABILITY_ERROR"}:
        sample_check(trigger)
        if budget_reason(budget, trigger, trigger["elapsed_seconds"], trigger["output_bytes"]) != reason:
            raise ResourceError("RESOURCE_TRIGGER_MISMATCH")
    elif trigger is not None:
        raise ResourceError("RESOURCE_UNEXPECTED_TRIGGER")
    if value.get("failure_class") != (FAILURE_CLASS if reason else None):
        raise ResourceError("RESOURCE_FAILURE_CLASS")
    return {"binding": binding, "reason": reason, "peaks": value["observed_peaks"],
            "owned_descendants_quiescent": True}


def _terminal_lock_pid_state(pid: Any) -> str:
    """Positive process absence only; access/query errors are never absence."""
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return "unknown"
    try:
        if os.name == "nt":
            import _winapi
            try:
                handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            except OSError as exc:
                return "not_running" if exc.winerror == 87 else "unknown"
            if not handle:
                return "unknown"
            try:
                status = _winapi.WaitForSingleObject(handle, 0)
                return {0: "not_running", 258: "running"}.get(status, "unknown")
            finally:
                _winapi.CloseHandle(handle)
        os.kill(pid, 0)
        return "running"
    except ProcessLookupError:
        return "not_running"
    except (ImportError, OSError, OverflowError, ValueError):
        return "unknown"

def _main_killed_windows_process_inventory() -> Optional[dict[str, Any]]:
    """Read the complete current Windows process table, or return UNKNOWN."""
    if os.name != "nt":
        return None
    system_root = os.environ.get("SystemRoot", "")
    if not system_root:
        return None
    powershell = Path(system_root) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        "$ErrorActionPreference='Stop';"
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
        "$recoveryProcesses=@(Get-CimInstance Win32_Process -ErrorAction Stop | "
        "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine);"
        "[PSCustomObject]@{schema='MAIN_KILLED_PROCESS_INVENTORY_V1';"
        "probe_pid=$PID;processes=$recoveryProcesses} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        completed = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            **hidden_process_options(),
            capture_output=True, text=True, encoding="utf-8-sig", errors="strict",
            timeout=15,
        )
        if completed.returncode != 0 or completed.stderr.strip():
            return None
        return _main_killed_json_object(completed.stdout)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None

def _main_killed_workload_absence(
    root: Path, row: sqlite3.Row,
    *, additional_roots: tuple[int, ...] = (),
) -> Optional[dict[str, Any]]:
    """Positive runner/workload absence; only exact lean --server is exempt.

    Missing parent PID alone is insufficient. The full current inventory is
    checked for descendants, all Lake/non-server Lean/compiler processes, and
    target/build/runner command references. No historical-tree completeness or
    atomic OS snapshot is asserted. Additional roots expand this same inventory;
    the empty default preserves the historical single-root behavior.
    """

    if (type(additional_roots) is not tuple
            or any(type(pid) is not int or not 0 < pid <= 0xFFFFFFFF
                   for pid in additional_roots)):
        return None
    roots = {row["pid"], *additional_roots}
    inventory = _main_killed_windows_process_inventory()
    if (not isinstance(inventory, dict)
            or inventory.get("schema") != "MAIN_KILLED_PROCESS_INVENTORY_V1"
            or type(inventory.get("probe_pid")) is not int
            or inventory["probe_pid"] <= 0):
        return None
    processes = inventory.get("processes")
    if not isinstance(processes, list) or not processes:
        return None
    by_pid = {}
    for process in processes:
        if (not isinstance(process, dict)
                or type(process.get("ProcessId")) is not int
                or process["ProcessId"] < 0
                or type(process.get("ParentProcessId")) is not int
                or process["ParentProcessId"] < 0
                or not isinstance(process.get("Name"), str)
                or not process["Name"].strip()
                or process["ProcessId"] in by_pid
                or "CommandLine" not in process or "ExecutablePath" not in process):
            return None
        by_pid[process["ProcessId"]] = process
    probe = by_pid.get(inventory["probe_pid"])
    if (probe is None or probe["Name"].casefold() != "powershell.exe"
            or os.getpid() not in by_pid or roots.intersection(by_pid)):
        return None
    descendants = set(roots)
    while True:
        found = {pid for pid, process in by_pid.items()
                 if process["ParentProcessId"] in descendants}
        if not found - descendants:
            break
        descendants.update(found)
    if descendants.intersection(by_pid):
        return None
    target = str(row["validated_target"]).replace("\\", "/").casefold()
    markers = (target, str(row["build_id"]).casefold(), "build_runner.py")
    build_names = {
        "lake", "lake.exe", "leanc", "leanc.exe", "clang", "clang.exe",
        "gcc", "gcc.exe", "cc", "cc.exe", "cc1", "cc1.exe",
        "ld", "ld.exe", "lld", "lld.exe", "cl.exe", "link.exe",
    }
    launchers = {
        "python", "python.exe", "pythonw", "pythonw.exe",
        "cmd", "cmd.exe", "powershell", "powershell.exe",
        "pwsh", "pwsh.exe", "bash", "bash.exe", "sh", "sh.exe",
    }
    servers = []
    for pid, process in by_pid.items():
        name = process["Name"].casefold()
        executable = process["ExecutablePath"]
        command = process["CommandLine"]
        if name in build_names:
            return None
        if (command is not None and not isinstance(command, str)
                or executable is not None and not isinstance(executable, str)):
            return None
        if isinstance(command, str):
            normalized = command.replace("\\", "/").casefold()
            if any(marker in normalized for marker in markers):
                return None
        if name in {"lean", "lean.exe"}:
            if not isinstance(command, str) or not isinstance(executable, str):
                return None
            match = re.fullmatch(r'\s*(?:"([^"\r\n]+)"|([^\s"\r\n]+))\s+--server\s*', command)
            if match is None:
                return None
            invoked = match.group(1) or match.group(2)
            if (not ntpath.isabs(invoked) or not ntpath.isabs(executable)
                    or ntpath.basename(executable).casefold() != "lean.exe"
                    or ntpath.normcase(ntpath.normpath(invoked))
                    != ntpath.normcase(ntpath.normpath(executable))):
                return None
            servers.append({"pid": pid, "parent_pid": process["ParentProcessId"],
                            "mode": "EXACT_SERVER",
                            "executable_path_sha256": hashlib.sha256(executable.encode("utf-8")).hexdigest(),
                            "command_sha256": hashlib.sha256(command.encode("utf-8")).hexdigest()})
        elif name in launchers or re.fullmatch(r"python[w0-9.]*\.exe", name):
            if not isinstance(command, str) or not command.strip():
                return None
        elif isinstance(executable, str) and ntpath.basename(executable).casefold() in (
                build_names | {"lean", "lean.exe"}):
            return None
    result = {
        "scope": "full Windows inventory; no runner/descendant/build workload; exact server-only Lean",
        "observed_process_count": len(by_pid), "allowed_language_servers": servers,
        "inventory_sha256": hashlib.sha256(
            json.dumps(inventory, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")).encode("utf-8")).hexdigest(),
    }
    if additional_roots:
        result["descendant_roots"] = sorted(roots)
    return result

_LEAN_RESOURCE_ACQUISITIONS: dict[str, dict[str, Any]] = {}

def _lean_resource_cache_key(root: Path) -> str:
    return os.path.normcase(str(lean_resource_lock_path(root).absolute()))

def acquire_lean_resource_lock(root: Path, holder: str = "BUILD") -> bool:
    """Acquire the shared resource only with an actual owned-file receipt."""
    try:
        receipt = lean_lock.acquire(lean_resource_lock_path(root), holder)
        if receipt is None:
            return False
        if (not isinstance(receipt, dict)
                or receipt.get("schema") != lean_lock.SCHEMA
                or receipt.get("evidence_kind") != "ACQUIRED_HANDLE"
                or receipt.get("holder") != holder):
            emit_err("LEAN_RESOURCE_LOCK_ACQUIRE_FAILED=invalid_acquisition_receipt")
            return False
        _LEAN_RESOURCE_ACQUISITIONS[_lean_resource_cache_key(root)] = receipt
        return True
    except (OSError, ValueError, TypeError) as exc:
        emit_err("LEAN_RESOURCE_LOCK_ACQUIRE_FAILED=" + type(exc).__name__ + ":" + str(exc))
        return False

def release_lean_resource_lock(root: Path, receipt: Optional[dict[str, Any]] = None) -> bool:
    """No receipt means no release; never recover ownership from current bytes."""
    if receipt is None:
        return False
    try:
        released = lean_lock.release(lean_resource_lock_path(root), receipt)
    except (OSError, ValueError, TypeError) as exc:
        emit_err("LEAN_RESOURCE_LOCK_RELEASE_FAILED=" + type(exc).__name__ + ":" + str(exc))
        return False
    if released:
        forget_acquisition(root, receipt)
    return released is True

def acquired_lean_resource_receipt(root: Path, holder: str) -> Optional[dict[str, Any]]:
    receipt = _LEAN_RESOURCE_ACQUISITIONS.get(_lean_resource_cache_key(root))
    if not isinstance(receipt, dict) or receipt.get("holder") != holder:
        return None
    return json.loads(json.dumps(receipt))

def forget_acquisition(root: Path, receipt: dict) -> None:
    """Forget only this process cache entry after exact original-inode retirement."""
    if _LEAN_RESOURCE_ACQUISITIONS.get(_lean_resource_cache_key(root)) == receipt:
        _LEAN_RESOURCE_ACQUISITIONS.pop(_lean_resource_cache_key(root), None)
