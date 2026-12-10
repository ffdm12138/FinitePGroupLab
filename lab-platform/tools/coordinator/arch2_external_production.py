"""Actual admitted external compiler execution, without coverage consumers.

This preserves the original record_command, before/after input hashes, canonical
Main job and held B2 lock checks. It creates no mathematical acceptance.
"""
from __future__ import annotations

import os
from pathlib import Path
import basis_generation as generation
import basis_inventory as replay
from arch2_external_inputs import (
    LIMITS,
    _need,
    _same,
    _external_plain_path,
    _external_file,
    _external_write,
    _external_json,
    EXTERNAL_TARGET,
    EXTERNAL_PURPOSE,
    _producer_current,
    _producer_directory,
    _producer_job,
    _producer_layout,
    _producer_source_path,
    _producer_bootstrap,
    _producer_input,
    _producer_command,
    _producer_inputs_current,
    _producer_decode,
    _producer_outputs,
    PRODUCTION_PATH,
    CURRENT_EXTERNAL_RESULT_SCHEMA,
)


def execute_external_production(root: Path, target: str, build_id: str) -> int:
    """One canonical admitted attempt; no cleanup, retry, cache or success promotion."""
    root = root.resolve()
    _need(Path(__file__).resolve() == root / PRODUCTION_PATH, "PRODUCER_ACTUAL_EXECUTION_ORIGIN")
    _need(target == EXTERNAL_TARGET, "PRODUCER_TARGET")
    context = _producer_current(root)
    job, admission, authorities = _producer_job(root, context, build_id, finished=False)
    directory = _producer_directory(root, build_id)
    _need(not directory.exists(), "PRODUCER_ATTEMPT_ALREADY_EXISTS")
    directory.mkdir(parents=True, exist_ok=False)
    _external_plain_path(directory)
    result = {"schema": CURRENT_EXTERNAL_RESULT_SCHEMA, "target": EXTERNAL_TARGET,
              "purpose": EXTERNAL_PURPOSE, "policy": context["policy_ref"],
              "static_sha256": context["static_sha256"], "admission": authorities["admission"],
              "broker_job": None, "source_copies": [], "attempts": [], "produced": [],
              "adapter_exit_code": None, "validation_error": None,
              "complete_resource_domain_qualified": False,
              "historical_file_access_attestation": False, "all_runtime_inputs_bound": False,
              **LIMITS}
    result["broker_job"] = replay.broker_job(job)
    actual_adapter = 2
    try:
        for row in context["checked"]["plan"]["modules"]:
            _, source = _external_file(root, row["source"])
            destination = _producer_source_path(directory, row["module"])
            destination.parent.mkdir(parents=True, exist_ok=True)
            copy_ref = _external_write(root, destination, source)
            result["source_copies"].append({"module": row["module"], "source": row["source"], "copy": copy_ref})
        available = _producer_bootstrap(context["checked"]["plan"])
        environment = os.environ.copy()
        environment.update(context["policy"]["environment"])
        for number, row in enumerate(context["checked"]["plan"]["modules"]):
            request = _producer_input(root, context, admission, number, available)
            for path in _producer_layout(directory, row["module"], row["is_module"]).values():
                _external_plain_path(path)
                _need(not path.exists(), "PRODUCER_OUTPUT_PREEXISTS")
                path.parent.mkdir(parents=True, exist_ok=True)
            input_ref = _external_json(root, directory / ("input-" + str(number) + ".json"), request)
            spec = _producer_command(root, context, admission, number, input_ref)
            before = _producer_inputs_current(root, context, admission, number, available, input_ref)
            observed = generation.record_command(root, spec, environment, before,
                lambda: _producer_inputs_current(root, context, admission, number, available, input_ref))
            step = {"module": row["module"], "input": input_ref,
                    "inputs_sha256": before, "record": observed["record"],
                    "command": observed["reference"], "adapter_exit_code": observed["adapter_exit_code"],
                    "frontend_observation": None, "outputs": None}
            result["attempts"].append(step)
            actual_adapter = observed["adapter_exit_code"]
            _need(type(actual_adapter) is int, "PRODUCER_ADAPTER_CODE")
            if actual_adapter != 0:
                break
            raw = generation.validate_command(root, spec, observed["reference"], before)
            _, source = _external_file(root, row["source"])
            step["frontend_observation"] = _producer_decode(raw, request, source)
            group = _producer_outputs(root, directory, row)
            step["outputs"] = group
            result["produced"].append(group)
            available[row["module"]] = group["parts"]
            _producer_inputs_current(root, context, admission, number, available, input_ref)
        if actual_adapter == 0:
            _need(len(result["produced"]) == len(context["checked"]["ordered_source_modules"]),
                  "PRODUCER_INCOMPLETE_COMPILE_CHAIN")
            _same(_producer_current(root), context, "PRODUCER_CURRENTNESS_AT_RETURN")
            again_job, again_admission, again_authorities = _producer_job(
                root, context, build_id, finished=False)
            _same(replay.broker_job(again_job), result["broker_job"], "PRODUCER_JOB_CHANGED")
            _same(again_admission, admission, "PRODUCER_ADMISSION_CHANGED")
            _same(again_authorities, authorities, "PRODUCER_INDEX_CHANGED")
    except BaseException as exc:
        result["validation_error"] = {"type": type(exc).__name__, "message": str(exc)}
        if type(actual_adapter) is not int or actual_adapter == 0:
            actual_adapter = 2
    result["adapter_exit_code"] = actual_adapter
    _external_json(root, directory / "result.json", result)
    return actual_adapter
