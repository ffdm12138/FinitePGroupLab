"""Exact post-GO engineering cases; no admission, execution or ledger authority."""
from __future__ import annotations

from pathlib import Path
import re

SCHEMA = "OWNED_JOB_CONTROLLED_FAULT_SPEC_V1"
RUNNER_LOSS = "POST_GO_RUNNER_SELF_EXIT_V1"
TRANSPORT_EOF = "POST_GO_PRIVATE_PIPE_EOF_V1"
RESOURCE = "POST_GO_PRIVATE_JOB_BUDGET_V1"
MAIN_LOSS = "POST_GO_MAIN_SELF_EXIT_V1"
CASES = frozenset({"POST_GO_RUNNER_SELF_EXIT_V1", "POST_GO_PRIVATE_PIPE_EOF_V1",
                   "POST_GO_PRIVATE_JOB_BUDGET_V1", "POST_GO_MAIN_SELF_EXIT_V1"})
BASENAME = "native_engineering_fault_leaf.lean"
FILE = re.compile(r"(work/session/[A-Za-z0-9_-]+/(?:[A-Za-z0-9_-]+/){1,2})native_engineering_fault_leaf\.lean")
SOURCE = (b"-- Controlled native lifecycle fixture. No mathematical acceptance.\n"
          b"#eval IO.sleep 2000\nexample : True := True.intro\n")
SOURCE_SHA = '77441802de9945cb990e6bfe4703b5180e96a183716b3f2344b1e0fb19537049'
ROUTE = "R141_NATIVE_ENGINEERING_FAULT_V1:"
SPEC_NAME = "owned-job-fault.spec.json"
# This signed sampled ceiling is narrower than the unchanged kernel hard cap.
# The private Job is stopped only when its real sampled commitment exceeds it.
RESOURCE_LIMIT = {"counter": "job_private_bytes", "ceiling_bytes": 16777216,
                  "activation": "AFTER_DURABLE_GO", "action": "STOP_ORIGINAL_JOB"}
RUNNER_EXIT = 0xE0014101
MAIN_EXIT = 0xE0014102
CONTEXT_FIELDS = frozenset({"engineering_fault", "main_process_witness"})


def need(ok, reason):
    if not ok:
        raise ValueError("OWNED_JOB_FAULT:" + reason)


def target(value):
    return isinstance(value, str) and value.replace("\\", "/").rsplit("/", 1)[-1].casefold() == BASENAME


def case_from_route(route):
    if not isinstance(route, str):
        return None
    for case in CASES:
        if route == ROUTE + case + ":" + SOURCE_SHA:
            return case
    return None


def source_for_target(value, historical_source):
    return SOURCE if target(value) else historical_source


def spec_path(job):
    need(FILE.fullmatch(job["validated_target"]) is not None, "EXACT_TARGET")
    return Path(job["validated_target"]).parent.as_posix() + "/" + SPEC_NAME


def input_paths(kind, value):
    if not target(value):
        return ()
    need(kind == "LEAN_FILE" and FILE.fullmatch(value) is not None, "INPUT_TARGET")
    return ("tools/coordinator/owned_job_fault_contract.py",
            "tools/coordinator/owned_job_cold_custody.py",
            "tools/coordinator/coord.py", "tools/coordinator/main_cli.py",
            "tools/coordinator/scoped_native_runtime.py",
            Path(value).parent.as_posix() + "/" + SPEC_NAME)


def validate(value, *, job=None):
    need(type(value) is dict and set(value) == {
        "schema", "case", "job", "owner", "nonce", "resource_limit",
        "proof_kind", "mathematical_pass"}, "SPEC_FIELDS")
    need(value["schema"] == SCHEMA and value["case"] in CASES
         and value["proof_kind"] == "NONE" and value["mathematical_pass"] is False
         and type(value["nonce"]) is str and re.fullmatch("[0-9a-f]{32}", value["nonce"]),
         "EXACT_CASE_AND_NO_MATH")
    actual = value["job"]
    need(type(actual) is dict and (job is None or actual == job)
         and actual.get("class") == "B1" and actual.get("build_kind") == "LEAN_FILE"
         and actual.get("provenance_status") == "LEASE_AND_SCOPE_VALIDATED"
         and actual.get("source_fingerprint") == SOURCE_SHA, "JOB_SOURCE_IDENTITY")
    spec_path(actual)
    owner = value["owner"]
    need(type(owner) is dict and owner.get("owner_role") == "CHILD_WORKER"
         and type(owner.get("fencing_generation")) is int and owner["fencing_generation"] >= 0
         and all(owner.get(k) == actual.get(k) and isinstance(owner.get(k), str) and owner[k]
                 for k in ("task_id", "run_id", "worker_id", "lease_id")), "OFFICIAL_OWNER_IDENTITY")
    need(value["resource_limit"] == (RESOURCE_LIMIT if value["case"] == RESOURCE else None),
         "SIGNED_FIXED_PRIVATE_BUDGET")
    return value


def validate_selection(selection, job, inputs):
    need(type(selection) is dict and set(selection) == {"value", "reference"}, "SELECTION_FIELDS")
    validate(selection["value"], job=job)
    ref = selection["reference"]
    need(type(ref) is dict and ref.get("path") == spec_path(job)
         and ref in inputs, "SPEC_IN_GUARDED_INPUTS")
    return selection


def context_fields(context):
    has = bool(CONTEXT_FIELDS.intersection(context))
    need(not has or CONTEXT_FIELDS.issubset(context), "INCOMPLETE_CONTEXT")
    if has:
        validate_selection(context["engineering_fault"], context["job"], context["inputs_before"])
        validate_main_witness(context["main_process_witness"])
    return set(CONTEXT_FIELDS) if has else set()


def validate_main_witness(value):
    need(type(value) is dict and set(value) == {
        "schema", "basis", "access", "identity", "wait_before_launch", "inherited_to_runner",
        "runner_sets_noninheritable"}
         and value["schema"] == "OWNED_JOB_MAIN_PROCESS_WITNESS_V1"
         and value["basis"] == "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE"
         and value["access"] == 0x00101000 and value["wait_before_launch"] == 258
         and value["inherited_to_runner"] is True and value["runner_sets_noninheritable"] is True,
         "ORIGINAL_MAIN_WITNESS")
    identity = value["identity"]
    need(type(identity) is dict and identity.get("basis") == value["basis"]
         and type(identity.get("pid")) is int and identity["pid"] > 0
         and type(identity.get("creation_filetime_100ns")) is int
         and identity["creation_filetime_100ns"] > 0 and isinstance(identity.get("image_path"), str),
         "MAIN_WITNESS_IDENTITY")
    return value


def real_budget_crossing(selection, sample):
    validate(selection["value"])
    if selection["value"]["case"] != RESOURCE:
        return False
    amount = sample.get("job_private_bytes")
    need(type(amount) is int and amount >= 0, "ACTUAL_PRIVATE_COUNTER")
    return amount > RESOURCE_LIMIT["ceiling_bytes"]
