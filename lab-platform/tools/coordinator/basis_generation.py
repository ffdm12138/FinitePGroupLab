"""Finite generation-backed BASIS_REPLAY inputs; never a baseline certificate.

The original fresh B3 validator and its ten protected inputs stay unchanged.
V1 consumes a fresh qualified producer. Explicit V2 consumes a different DONE
recovery producer and retains the failed origin only as an artifact locator.
The recovery public validator rechecks its fixed tuple and all 653 outputs; this
adapter then binds the contract's local subset and setup-selected external bytes.
Neither route certifies complete historical IO or runtime/baseline qualification.
"""
from __future__ import annotations
from basis_inventory import (
    DESCRIPTOR_FIELD,
    DESCRIPTOR_SCHEMA,
    RECOVERY_DESCRIPTOR_SCHEMA,
    RECOVERY_KIND,
    INPUT_SCHEMA,
    RECOVERY_INPUT_SCHEMA,
    ENV_SCHEMA,
    ENV_PREFIX,
    RESOLVER_PREFIX,
    RESOLVER_SCHEMA,
    SHA,
    FQN,
    DECLARATION_FQN,
    FLAGS,
    LIMIT,
    require,
    unique_json,
    has_generation,
    names,
    query_names,
    _digest,
    _small_binding,
    _descriptor_structure,
    descriptor,
    has_current_generation,
    BOUNDED_POLICY_FIELD,
    BOUNDED_POLICY_SCHEMA,
    BOUNDED_INPUT_SCHEMA,
    BOUNDED_ENV_SCHEMA,
    BOUNDED_QUALIFICATION,
    has_bounded_inspection,
    bounded_policy,
    bounded_source,
    current_leaf_source_inventory,
    CURRENT_LEAF_DESCRIPTOR_SCHEMAS,
)

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import fresh_artifact as fresh
import fresh_full_tree as tree
from basis_inventory import BasisError, canonical_hash, file_hash
import generation_recovery as recipe
from basis_inventory import _named_module_record, closure
import interrupted_generation_recovery as helper
import theorem_tree as bounded

LEGACY_COMMAND_SCHEMA = "BASIS_GENERATION_COMMAND_V1"
COMMAND_SCHEMA = "BASIS_GENERATION_COMMAND_V2"
COMMAND_WAIT_SCHEMA = "BASIS_GENERATION_ORIGINAL_WAIT_V1"
COMMAND_SUBJECT_SCHEMA = "BASIS_GENERATION_COMMAND_SUBJECT_V1"
COMMAND_IDENTITY_HELPER = "tools/coordinator/interrupted_generation_recovery.py"
LOG_HEADER = "BASIS_GENERATION_COMMAND_ATTEMPT_V1 "
LOG_FOOTER = "BASIS_GENERATION_ACTUAL_EXIT_CODE="
IMPLEMENTATIONS = (
    "tools/coordinator/basis_replay.py", "tools/coordinator/basis_environment.py",
    "tools/coordinator/basis_generation.py", "tools/coordinator/build_runner.py",
    "tools/coordinator/basis_inventory.py", COMMAND_IDENTITY_HELPER,
)
# Pinned Lean isIdFirst/isIdRest admit U+03C0. Module grammar stays ASCII.












def implementation_bindings(root: Path, *, recovery: bool = False) -> dict:
    paths = IMPLEMENTATIONS + (("tools/coordinator/generation_recovery.py",
                                "tools/coordinator/lean_resource_lock.py") if recovery else ())
    return {rel: file_hash(root, rel) for rel in paths}











def current_generation_inventory(root: Path, contract: dict) -> dict:
    """Derive named current sources from an accepted producer's approved graph.

    This is not a whole-tree inventory. The unchanged recovery validator still
    rechecks its fixed source vector and all outputs before any subset is used.
    Historical fresh or recovery profiles without approved graphs are refused
    here; a declared generation never falls back to global inventory.
    """

    root = root.resolve()
    require(has_current_generation(contract), "CURRENT_GENERATION_CONTRACT_REQUIRED")
    desc = _descriptor_structure(contract)
    if desc["schema"] in CURRENT_LEAF_DESCRIPTOR_SCHEMAS:
        return current_leaf_source_inventory(root, contract)
    require(desc["schema"] == RECOVERY_DESCRIPTOR_SCHEMA, "CURRENT_GENERATION_RECOVERY_REQUIRED")
    producer = accepted_recovery_producer(root, desc)
    profile = recipe.get_recovery_profile(producer["row"]["validated_target"])
    policy = profile.source_policy
    require(profile.native_identity_required is True and policy.approved_graph is not None,
            "CURRENT_GENERATION_APPROVED_NATIVE_GRAPH_REQUIRED")
    current = producer["current_inputs"]
    graph_binding = recipe.recovery_graph_binding(profile)
    require(current.get("profile") == profile.binding()
            and current.get("effective_import_graph") == graph_binding
            and producer["anchor"].get("profile") == profile.binding(),
            "CURRENT_GENERATION_PROFILE_BINDING")
    reference = policy.approved_graph.graph_evidence_ref.binding()
    graph = recipe._bound_json(root, reference, reference)
    vector = graph.get("graph_vector")
    require(graph.get("schema") == "LOCAL_TREE_APPROVED_IMPORT_GRAPH_EVIDENCE_V1"
            and graph.get("profile_subject") == recipe._graph_profile_subject(profile)
            and graph.get("source_vector_sha256") == policy.expected_source_sha256
            and graph.get("import_graph_sha256") == policy.import_graph_sha256
            and isinstance(vector, list) and canonical_hash(vector) == policy.import_graph_sha256
            and graph.get("acyclic") is True, "CURRENT_GENERATION_GRAPH_BINDING")
    sources = current["sources"]
    require(current.get("source_vector_sha256") == policy.expected_source_sha256
            and canonical_hash(sources) == policy.expected_source_sha256,
            "CURRENT_GENERATION_SOURCE_VECTOR")
    source_by_module = {item["module"]: item for item in sources}
    graph_by_module = {item["module"]: item for item in vector}
    require(len(source_by_module) == len(sources) == len(graph_by_module) == len(vector) == 653
            and set(source_by_module) == set(graph_by_module), "CURRENT_GENERATION_GRAPH_MODULES")
    scope = closure(graph_by_module, names(contract.get("modules")))
    descriptor(contract, scope)
    modules = {}
    for module in scope:
        expected = source_by_module[module]
        relative = module.replace(".", "/") + ".lean"
        require(expected["path"] == relative, "CURRENT_GENERATION_SOURCE_PATH:" + module)
        record, size = _named_module_record(root, relative)
        require(size == expected["bytes"] and record["sha256"] == expected["sha256"],
                "CURRENT_GENERATION_SOURCE_CHANGED:" + module)
        require(record["imports"] == graph_by_module[module]["imports"],
                "CURRENT_GENERATION_IMPORTS_CHANGED:" + module)
        for dep in record["imports"]:
            if dep == "FinitePGroups" or dep.startswith("FinitePGroups."):
                require(dep in scope, "CURRENT_GENERATION_LOCAL_IMPORT_MISSING:" + module + ":" + dep)
            elif dep == "work" or dep.startswith(("work.", "Research.")):
                raise BasisError("LAB_IMPORT_IN_PRODUCTION:" + module + ":" + dep)
        modules[module] = record
    return {"modules": modules}


def artifact_build_id(desc: dict) -> str:
    """The artifact origin differs from the accepted job only in explicit V2."""
    if desc.get("schema") == DESCRIPTOR_SCHEMA:
        return desc["producer_build_id"]
    require(desc.get("schema") == RECOVERY_DESCRIPTOR_SCHEMA
            and desc.get("producer_kind") == RECOVERY_KIND, "DESCRIPTOR_SCHEMA")
    origin = desc.get("origin_generation_build_id")
    require(isinstance(origin, str) and fresh._BID.fullmatch(origin)
            and origin != desc["producer_build_id"], "RECOVERY_ORIGIN_BUILD_ID")
    return origin


def input_artifact_build_id(inputs: dict) -> str:
    """Do not silently fall back to the new receipt ID for a recovery artifact."""
    if inputs.get("schema") == BOUNDED_INPUT_SCHEMA:
        inputs = {**inputs, "schema": inputs["generation_schema"]}
    anchor = inputs.get("producer")
    require(isinstance(anchor, dict), "PRODUCER_ANCHOR")
    if inputs.get("schema") == INPUT_SCHEMA:
        return anchor["build_id"]
    require(inputs.get("schema") == RECOVERY_INPUT_SCHEMA
            and anchor.get("producer_kind") == RECOVERY_KIND, "RECOVERY_INPUT_SCHEMA")
    origin = anchor.get("origin_generation_build_id")
    require(isinstance(origin, str) and fresh._BID.fullmatch(origin)
            and origin != anchor.get("build_id"), "RECOVERY_INPUT_ORIGIN")
    return origin


def accepted_producer(root: Path, desc: dict) -> dict:
    """Explicit producer versions; a failed origin is never an accepted producer."""
    if desc.get("schema") == DESCRIPTOR_SCHEMA:
        return _accepted_fresh_producer(root, desc)
    require(desc.get("schema") == RECOVERY_DESCRIPTOR_SCHEMA, "DESCRIPTOR_SCHEMA")
    return accepted_recovery_producer(root, desc)


def _recovery_job_event(root: Path, desc: dict, recipe: Any) -> tuple[dict, dict, dict, dict]:
    """Read the new accepted job and its immutable failed origin; never execute."""
    require(recipe.RECOVERY_KIND == RECOVERY_KIND
            and recipe.RECOVERY_TAG == "LAKE_GENERATION_RECOVERY_V1"
            and recipe.RECOVERY_SCHEMA == "LOCAL_TREE_INCREMENTAL_RECOVERY_RESULT_V1",
            "RECOVERY_RECIPE_VERSION")
    require(desc.get("schema") == RECOVERY_DESCRIPTOR_SCHEMA
            and desc.get("producer_kind") == recipe.RECOVERY_KIND
            and desc.get("origin_generation_build_id") == recipe.ORIGIN_BUILD_ID
            and desc["producer_build_id"] != recipe.ORIGIN_BUILD_ID,
            "RECOVERY_PRODUCER_ORIGIN")
    fresh._plain_path(root / ".coord/state.sqlite")
    conn = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN")
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (desc["producer_build_id"],)).fetchone()
        origin = conn.execute("SELECT * FROM builds WHERE build_id=?", (recipe.ORIGIN_BUILD_ID,)).fetchone()
        events = conn.execute(
            "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS' ORDER BY event_id",
            (desc["producer_build_id"],)).fetchall()
    finally:
        conn.close()
    require(found is not None and origin is not None, "RECOVERY_PRODUCER_ORIGIN_MISSING")
    row, original = dict(found), dict(origin)
    try:
        profile = recipe.get_recovery_profile(row.get("validated_target"))
    except (ValueError, TypeError) as exc:
        raise BasisError("BASIS_GENERATION_RECOVERY_PROFILE_REJECTED:" + str(exc)) from exc
    require(original.get("build_id") == recipe.ORIGIN_BUILD_ID
            and original.get("state") == "FAILED"
            and type(original.get("exit_code")) is int and original["exit_code"] == 1
            and original.get("build_kind") == tree.TREE_KIND
            and original.get("class") == "B3", "RECOVERY_ORIGIN_NOT_ORIGINAL_FAILURE")
    require(row.get("state") == "DONE" and type(row.get("exit_code")) is int and row["exit_code"] == 0
            and row.get("class") == "B3" and row.get("resource_class") == "B3"
            and type(row.get("tokens")) is int and row["tokens"] == 0 and row.get("exclusive") == 1
            and row.get("build_kind") == recipe.RECOVERY_KIND
            and row.get("validated_target") == profile.target
            and row.get("command_origin") == "MAIN_CANONICAL_BUILDER"
            and row.get("provenance_status") == "MAIN_STRUCTURED_VALIDATED"
            and not row.get("worker_id") and not row.get("lease_id") and not row.get("request_path")
            and bool(row.get("started_at")) and bool(row.get("finished_at"))
            and row.get("source_request_id") == profile.request_id
            and _digest(row.get("source_request_sha256")),
            "RECOVERY_PRODUCER_JOB_NOT_ACCEPTED")
    require(unique_json(row["cmd"]) == [recipe.RECOVERY_TAG, profile.target], "RECOVERY_PRODUCER_ARGV")
    fingerprint = unique_json(row["content_fingerprint"])
    require(isinstance(fingerprint, dict) and recipe.recovery_fingerprint_is_bound(fingerprint)
            and fingerprint.get("target") == profile.target
            and fingerprint.get("argv") == [recipe.RECOVERY_TAG, profile.target]
            and fingerprint["recovery_inputs"].get("source_vector_sha256") == row.get("source_fingerprint")
            and canonical_hash(fingerprint) == row.get("content_key") == desc["producer_content_key"],
            "RECOVERY_PRODUCER_FINGERPRINT")
    require(len(events) == 1, "RECOVERY_PRODUCER_UNIQUE_PASS_REQUIRED")
    event = dict(events[0])
    require(event.get("event_id") == desc["producer_event"]["event_id"]
            and event.get("task_id") == row.get("task_id") and event.get("run_id") == row.get("run_id")
            and isinstance(event.get("payload"), str)
            and hashlib.sha256(event["payload"].encode("utf-8")).hexdigest() == desc["producer_event"]["payload_sha256"],
            "RECOVERY_PRODUCER_EVENT_IDENTITY")
    payload = unique_json(event["payload"])
    require(isinstance(payload, dict) and payload.get("kind") == "BUILD_RESULT"
            and payload.get("class") == "B3" and payload.get("stale_input") is False
            and payload.get("content_key") == row["content_key"]
            and payload.get("content_fingerprint") == row["content_fingerprint"]
            and payload.get("admission_content_key") == row["content_key"]
            and payload.get("recomputed_content_key") == row["content_key"]
            and payload.get("recomputed_content_fingerprint") == row["content_fingerprint"]
            and payload.get("fingerprint_error") in (None, "")
            and payload.get("artifact_validation_error") in (None, "")
            and payload.get("actual_process_kind") == "LAST_PHASE_LAKE_CHILD"
            and payload.get("tree_health") == "TREE_UNCHANGED", "RECOVERY_PRODUCER_QUALIFIED_EVENT")
    for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code", "artifact_validation_exit_code"):
        require(type(payload.get(key)) is int and payload[key] == 0, "RECOVERY_PRODUCER_ACTUAL_ZERO:" + key)
    for key in ("supervisor_exit_observed", "process_started", "execution_observed",
                "resource_lock_receipt_present", "resource_lock_released"):
        require(payload.get(key) is True, "RECOVERY_PRODUCER_OBSERVATION:" + key)
    require(payload.get("runtime_qualified") is False and payload.get("baseline_qualified") is False
            and payload.get("proof_kind") == "NONE"
            and payload.get("effective_input_qualification") == "PARTIAL_NOT_BASELINE_ACCEPTANCE",
            "RECOVERY_PRODUCER_LIMITS_CHANGED")
    return row, event, payload, fingerprint


def _checked_recovery_phase_results(root, bid, origin, result, current, config):
    last = None
    phase_results = []
    for i, phase in enumerate(result["phases"], 1):
        paths = recipe.recovery_phase_paths(root, bid, i)
        part = fresh._json_file(paths["result.json"])
        require(phase.get("phase") == i and phase.get("status") == "FINISHED"
                and phase.get("gate_passed") is True and phase.get("validation_error") is None
                and type(phase.get("actual_child_exit_code")) is int and phase["actual_child_exit_code"] == 0
                and phase.get("result") == fresh._binding(root, paths["result.json"], nonempty=True)
                and part.get("schema") == "LOCAL_TREE_INCREMENTAL_RECOVERY_PHASE_RESULT_V1"
                and part.get("build_id") == bid and part.get("phase") == i
                and part.get("origin_generation_build_id") == origin
                and part.get("generation") == recipe.ORIGIN_GENERATION
                and type(part.get("actual_child_exit_code")) is int and part["actual_child_exit_code"] == 0
                and part.get("actual_child_pid") == phase.get("actual_child_pid")
                and part.get("actual_command") == current["actual_commands"][i - 1]
                and part.get("inputs_after") == current and part.get("derived_config_after") == config
                and part.get("phase_gate_passed") is True and part.get("errors") == []
                and part.get("raw") == {ext: fresh._binding(root, paths[ext])
                                         for ext in ("stdout", "stderr", "rc")}
                and part.get("phase_metadata") == phase.get("metadata") ==
                    fresh._binding(root, paths["metadata.json"], nonempty=True),
                "RECOVERY_PRODUCER_PHASE_RECEIPT")
        phase_results.append(part)
        last = part
    return phase_results, last


def accepted_recovery_producer(root: Path, desc: dict) -> dict:
    """Consume a new qualified DONE recovery job, with the old directory only as locator.

    The public recovery validator authenticates the original FAILED lineage,
    both actual zero phases, the current fixed input tuple and all 653 outputs.
    At DONE it consumes the recorded acquisition and released PASS; it does not
    acquire a lock or call the running-only checked_recovery_job entry point.
    """

    root = root.resolve()
    row, _event, payload, fingerprint = _recovery_job_event(root, desc, recipe)
    profile = recipe.get_recovery_profile(row["validated_target"])
    try:
        evidence = recipe.validate_recovery_result(root, row)
    except (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error) as exc:
        raise BasisError("BASIS_GENERATION_RECOVERY_RESULT_REJECTED:" + str(exc)) from exc
    current = fingerprint["recovery_inputs"]
    bid, origin = row["build_id"], desc["origin_generation_build_id"]
    directory = recipe.recovery_receipt_dir(root, bid)
    artifact_directory = tree.tree_generation(root, origin)
    require(artifact_directory.relative_to(root).as_posix() == recipe.ORIGIN_GENERATION,
            "RECOVERY_ARTIFACT_DIRECTORY")
    terminal = recipe.recovery_terminal_observation(root, row, 0)
    actual = terminal.get("actual_phases", [])
    require(terminal.get("terminal") is True and len(actual) == 2
            and all(type(item.get("actual_exit_code")) is int
                    and item["actual_exit_code"] == 0 for item in actual)
            and [item.get("phase") for item in actual] == [1, 2], "RECOVERY_PRODUCER_TERMINAL")
    result_path = directory / "result.json"
    result_ref = fresh._binding(root, result_path, nonempty=True)
    prepared_ref = fresh._binding(root, directory / "prepared.json", nonempty=True)
    meta_path = root / ".coord/build_exit" / (bid + ".metadata.json")
    meta_ref = fresh._binding(root, meta_path, nonempty=True)
    require({key: result_ref[key] for key in ("bytes", "sha256")} == desc["producer_result"],
            "RECOVERY_PRODUCER_RESULT_HASH")
    result, stored = fresh._json_file(result_path), fresh._json_file(directory / "prepared.json")
    meta = fresh._json_file(meta_path)
    prepared = result["prepared"]
    locator = prepared["original_prepared_locator"]
    require(result.get("schema") == recipe.RECOVERY_SCHEMA
            and result.get("broker_job") == tree.tree_job(row)
            and prepared == stored == meta.get("prepared")
            and prepared.get("schema") == "LOCAL_TREE_INCREMENTAL_RECOVERY_PREPARED_V1"
            and prepared.get("broker_job") == tree.tree_job(row)
            and prepared.get("inputs_before") == current
            and prepared.get("origin_generation_build_id") == origin
            and prepared.get("generation") == recipe.ORIGIN_GENERATION
            and prepared.get("receipt_directory") == directory.relative_to(root).as_posix()
            and prepared.get("receipt_directory_was_absent") is True
            and prepared.get("exclusive_receipt_directory_created") is True
            and prepared.get("original_prepared_locator_role") == "AUTHENTIC_ORIGINAL_ARTIFACT_LOCATOR_ONLY"
            and prepared.get("root_artifact_cache") is False
            and prepared.get("normal_Lake_build") is True and prepared.get("fixed_rehash") is True
            and prepared.get("original_failure_relabelled") is False
            and locator.get("schema") == "FRESH_LOCAL_TREE_PREPARED_V1"
            and locator.get("broker_job", {}).get("build_id") == origin
            and locator.get("generation") == recipe.ORIGIN_GENERATION
            and result.get("prepared_reference") == prepared_ref
            and result.get("origin_generation_build_id") == origin
            and result.get("generation") == recipe.ORIGIN_GENERATION
            and result.get("receipt_directory") == directory.relative_to(root).as_posix()
            and result.get("full_local_output_coverage_verified") is True
            and result.get("runner_error") is None and meta.get("runner_error") is None
            and meta.get("artifact_observation_error") is None and meta.get("logging_errors") == []
            and result.get("phases") == meta.get("phases")
            and len(result["phases"]) == 2 and meta.get("artifact_receipt") == result_ref,
            "RECOVERY_PRODUCER_RECEIPT")
    for value in (prepared, result):
        require(value.get("runtime_qualified") is False and value.get("baseline_qualified") is False
                and value.get("proof_kind") == "NONE"
                and value.get("effective_input_qualification") == "PARTIAL_NOT_BASELINE_ACCEPTANCE",
                "RECOVERY_RECEIPT_LIMITS_CHANGED")
    config = fresh._binding(root, artifact_directory / "lakefile.toml", nonempty=True)
    require(prepared.get("derived_config") == config == locator.get("derived_config")
            and config["sha256"] == desc["derived_config_sha256"]
            and fresh._read_regular(artifact_directory / "lakefile.toml") == tree.derived_tree_toml(root, origin),
            "RECOVERY_PRODUCER_DERIVED_CONFIG")
    require(result.get("supervisor_raw_streams") == {
        ext: fresh._binding(root, root / ".coord/build_exit" / (bid + "." + ext))
        for ext in ("stdout", "stderr")}, "RECOVERY_PRODUCER_SUPERVISOR_RAW")
    phase_results, last = _checked_recovery_phase_results(root, bid, origin, result, current, config)
    expected = {
        "schema": recipe.RECOVERY_SCHEMA, "build_id": bid, "origin_generation_build_id": origin,
        "generation": recipe.ORIGIN_GENERATION, "receipt_directory": directory.relative_to(root).as_posix(),
        "result": result_ref, "prepared": prepared_ref, "derived_config": config,
        "source_vector_sha256": profile.source_policy.expected_source_sha256,
        "input_snapshot_sha256": canonical_hash(current), "root_coverage_count": 354,
        "local_coverage_count": 653, "actual_phases": actual,
        "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE",
        "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE",
    }
    graph = recipe.recovery_graph_binding(profile)
    if graph is not None:
        require(current.get("effective_import_graph") == graph
                and result.get("effective_import_graph") == graph
                and all(part.get("effective_import_graph") == graph for part in phase_results),
                "RECOVERY_PRODUCER_GRAPH_BINDING")
        expected["effective_import_graph"] = graph
    if profile.native_identity_required:
        # The current public validator above authenticates original process
        # handles. Bind every returned R9 field to its exact result/raw bytes.
        launch = fresh._binding(root, meta_path.with_name(bid + ".supervisor.launch.json"), nonempty=True)
        raw_streams = {ext: fresh._binding(root, meta_path.with_name(bid + ".supervisor." + ext))
                       for ext in ("stdout", "stderr")}
        require(result.get("profile") == profile.binding()
                and result.get("supervisor_launch") == launch
                and result.get("supervisor_process_raw_streams") == raw_streams
                and all(part.get("profile") == profile.binding()
                        and part.get("native_creation_evidence", {}).get("supervisor_launch") == launch
                        for part in phase_results),
                "RECOVERY_PRODUCER_NATIVE_PROFILE_BINDING")
        expected.update(profile=profile.binding(), supervisor_launch=launch,
                        supervisor_process_raw_streams=raw_streams,
                        native_creation_evidence=[part["native_creation_evidence"] for part in phase_results])
    require(evidence == expected and payload.get("generation_recovery_evidence") == expected
            and payload.get("origin_generation_build_id") == origin
            and payload.get("actual_phase_outcomes") == actual
            and payload.get("child_pid") == terminal.get("child_pid"),
            "RECOVERY_PRODUCER_ACCEPTED_RECEIPT_BRIDGE")
    require(last is not None and isinstance(last.get("output_observation"), dict),
            "RECOVERY_PRODUCER_OUTPUT_RECEIPT")
    record = {"row": row, "prepared": prepared, "artifact_prepared": locator,
            "current_inputs": current, "last": last, "derived_config": config,
            "anchor": {"build_id": bid, "producer_kind": recipe.RECOVERY_KIND,
                       "origin_generation_build_id": origin, "artifact_generation": recipe.ORIGIN_GENERATION,
                       "result": result_ref, "prepared": prepared_ref, "metadata": meta_ref,
                       "event": desc["producer_event"], "content_key": row["content_key"],
                       "current_recovery_inputs_sha256": canonical_hash(current),
                       "accepted_recovery_evidence": expected}}
    if profile.native_identity_required:
        # Recomputed generation_inputs carries these exact row/request/source
        # and full native receipt bindings into replay fingerprints and consumers.
        record["anchor"].update(profile=profile.binding(), broker_job=tree.tree_job(row))
    return record


def _accepted_fresh_producer(root: Path, desc: dict) -> dict:
    """Read-only original acceptance anchor, with current ten-input/source fence.

    This does not rerun validate_tree_result's all-653 output observation. The
    original unique BUILD_PASS pays that historical check; generation_inputs
    below checks the necessary current subset independently and reports its limit.
    """
    root = root.resolve()
    bid = desc["producer_build_id"]
    fresh._plain_path(root / ".coord/state.sqlite")
    conn = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        require(found is not None, "PRODUCER_JOB_MISSING")
        row = dict(found)
        events = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS' ORDER BY event_id", (bid,)).fetchall()
    finally:
        conn.close()
    require(row.get("state") == "DONE" and type(row.get("exit_code")) is int
            and row["exit_code"] == 0 and row.get("class") == "B3"
            and type(row.get("tokens")) is int and row["tokens"] == 0
            and row.get("exclusive") == 1 and row.get("resource_class") == "B3"
            and row.get("build_kind") == tree.TREE_KIND and row.get("validated_target") == tree.TREE_TARGET
            and row.get("command_origin") == "MAIN_CANONICAL_BUILDER"
            and row.get("provenance_status") == "MAIN_STRUCTURED_VALIDATED"
            and not row.get("worker_id") and not row.get("lease_id")
            and not row.get("request_path") and bool(row.get("started_at"))
            and bool(row.get("finished_at")) and bool(row.get("source_request_id"))
            and _digest(row.get("source_request_sha256")), "PRODUCER_JOB_NOT_ACCEPTED")
    require(unique_json(row["cmd"]) == [tree.TREE_TAG, tree.TREE_TARGET], "PRODUCER_ARGV")
    fp = unique_json(row["content_fingerprint"])
    require(isinstance(fp, dict) and fp.get("class") == "B3"
            and fp.get("target") == tree.TREE_TARGET
            and fp.get("argv") == [tree.TREE_TAG, tree.TREE_TARGET]
            and canonical_hash(fp) == row.get("content_key") == desc["producer_content_key"], "PRODUCER_FINGERPRINT")
    inputs = fp["tree_inputs"]
    require(tree.tree_input_snapshot(root, tree.TREE_TARGET) == inputs
            and row.get("source_fingerprint") == tree.SOURCE_VECTOR_SHA256,
            "PRODUCER_CURRENT_SOURCE_CONFIG_OR_TOOL_CHANGED")
    require(len(events) == 1, "PRODUCER_UNIQUE_PASS_REQUIRED")
    event = dict(events[0])
    require(event.get("event_id") == desc["producer_event"]["event_id"]
            and event.get("task_id") == row.get("task_id") and event.get("run_id") == row.get("run_id")
            and isinstance(event.get("payload"), str)
            and hashlib.sha256(event["payload"].encode("utf-8")).hexdigest() == desc["producer_event"]["payload_sha256"],
            "PRODUCER_EVENT_IDENTITY")
    payload = unique_json(event["payload"])
    require(isinstance(payload, dict) and payload.get("kind") == "BUILD_RESULT"
            and payload.get("class") == "B3" and payload.get("stale_input") is False
            and payload.get("content_key") == row["content_key"]
            and payload.get("content_fingerprint") == row["content_fingerprint"]
            and payload.get("fingerprint_error") in (None, "")
            and payload.get("admission_content_key") == row["content_key"]
            and payload.get("recomputed_content_key") == row["content_key"]
            and payload.get("recomputed_content_fingerprint") == row["content_fingerprint"]
            and payload.get("actual_process_kind") == "LAST_PHASE_LAKE_CHILD"
            and payload.get("artifact_validation_error") in (None, "")
            and payload.get("tree_health") == "TREE_UNCHANGED", "PRODUCER_QUALIFIED_EVENT")
    for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code", "artifact_validation_exit_code"):
        require(type(payload.get(key)) is int and payload[key] == 0, "PRODUCER_EVENT_ACTUAL_ZERO:" + key)
    for key in ("supervisor_exit_observed", "process_started", "execution_observed",
                "resource_lock_receipt_present", "resource_lock_released"):
        require(payload.get(key) is True, "PRODUCER_EVENT_OBSERVATION:" + key)
    require(payload.get("runtime_qualified") is False and payload.get("baseline_qualified") is False,
            "PRODUCER_LIMITS_CHANGED")
    terminal = tree.tree_terminal_observation(root, row, 0)
    require(terminal.get("terminal") is True and len(terminal.get("actual_phases", [])) == 2
            and all(x["actual_exit_code"] == 0 for x in terminal["actual_phases"]), "PRODUCER_TERMINAL")
    out = tree.tree_generation(root, bid)
    result_path = out / "result.json"
    ref = fresh._binding(root, result_path, nonempty=True)
    require({k: ref[k] for k in ("bytes", "sha256")} == desc["producer_result"], "PRODUCER_RESULT_HASH")
    result = fresh._json_file(result_path)
    meta_path = root / ".coord/build_exit" / (bid + ".metadata.json")
    meta = fresh._json_file(meta_path)
    prepared = result["prepared"]
    require(result.get("schema") == tree.TREE_SCHEMA and result.get("broker_job") == tree.tree_job(row)
            and prepared == meta.get("prepared") and prepared.get("inputs_before") == inputs
            and result.get("full_local_output_coverage_verified") is True
            and result.get("runner_error") is None and meta.get("runner_error") is None
            and meta.get("artifact_observation_error") is None
            and result.get("phases") == meta.get("phases") and meta.get("artifact_receipt") == ref
            and result.get("runtime_qualified") is False and result.get("baseline_qualified") is False
            and result.get("proof_kind") == "NONE"
            and prepared.get("generation_was_absent") is True
            and prepared.get("exclusive_generation_created") is True
            and prepared.get("generation") == out.relative_to(root).as_posix(), "PRODUCER_RESULT_RECEIPT")
    config = fresh._binding(root, out / "lakefile.toml", nonempty=True)
    require(prepared.get("derived_config") == config and config["sha256"] == desc["derived_config_sha256"]
            and fresh._read_regular(out / "lakefile.toml") == tree.derived_tree_toml(root, bid), "PRODUCER_DERIVED_CONFIG")
    require(result.get("supervisor_raw_streams") == {
        ext: fresh._binding(root, root / ".coord/build_exit" / (bid + "." + ext))
        for ext in ("stdout", "stderr")}, "PRODUCER_SUPERVISOR_RAW")
    last = None
    for i, phase in enumerate(result["phases"], 1):
        paths = tree.phase_paths(root, bid, i)
        part = fresh._json_file(paths["result.json"])
        require(phase.get("status") == "FINISHED" and phase.get("gate_passed") is True
                and phase.get("result") == fresh._binding(root, paths["result.json"], nonempty=True)
                and part.get("schema") == "FRESH_LOCAL_TREE_PHASE_RESULT_V1"
                and part.get("phase") == i and part.get("build_id") == bid
                and type(part.get("actual_child_exit_code")) is int and part["actual_child_exit_code"] == 0
                and part.get("actual_child_pid") == phase.get("actual_child_pid")
                and part.get("actual_command") == prepared["actual_commands"][i - 1]
                and part.get("inputs_after") == inputs and part.get("derived_config_after") == config
                and part.get("phase_gate_passed") is True and part.get("errors") == []
                and part.get("raw") == {ext: fresh._binding(root, paths[ext]) for ext in ("stdout", "stderr", "rc", "metadata.json")}
                and part.get("phase_metadata") == fresh._json_file(paths["metadata.json"]), "PRODUCER_PHASE_RECEIPT")
        last = part
    expected_ref = {**ref, "local_module_count": 653, "root_phase_module_count": 354,
                    "actual_phases": terminal["actual_phases"], "full_local_output_coverage_verified": True,
                    "runtime_qualified": False, "baseline_qualified": False,
                    "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE"}
    require(payload.get("fresh_local_tree_evidence") == expected_ref
            and payload.get("actual_phase_outcomes") == terminal["actual_phases"]
            and payload.get("child_pid") == terminal["child_pid"], "PRODUCER_ACCEPTED_RECEIPT_BRIDGE")
    require(last is not None and isinstance(last.get("output_observation"), dict), "PRODUCER_OUTPUT_RECEIPT")
    return {"row": row, "prepared": prepared, "last": last,
            "anchor": {"build_id": bid, "result": ref,
                       "metadata": fresh._binding(root, meta_path, nonempty=True),
                       "event": desc["producer_event"], "content_key": row["content_key"],
                       "current_tree_inputs_sha256": canonical_hash(inputs)}, "derived_config": config}


def selection_path(root: Path, value: str) -> Path:
    require(isinstance(value, str) and bool(value), "SELECTION_PATH")
    path = Path(value)
    if not path.is_absolute():
        path = root / path
    # Resolve first, but also reject a reparse/symlink in the original path chain.
    fresh._plain_path(path.absolute())
    return path.resolve()


def _selected_bindings(root: Path, selections: list[dict], expected: list[dict], *, libraries: bool) -> list[dict]:
    require([x["selection"] for x in expected] == selections, "EXPLICIT_SELECTION_LIST_MISMATCH")
    result = []
    for selection, declared in zip(selections, expected):
        raw_path = selection["selection"] if libraries else selection["path"]
        if libraries and isinstance(raw_path, dict):
            raw_path = raw_path["path"]
        path = selection_path(root, raw_path)
        # The path comes from accepted setup bytes. Incoming descriptor paths only compare.
        binding = fresh._binding(root, path, nonempty=True)
        require(binding == declared["binding"], "SELECTED_ARTIFACT_CHANGED")
        result.append({"selection": selection, "binding": binding})
    return result




def expected_commands(root: Path, context: dict, outdir: Path, tools: dict) -> list[dict]:
    scope = context["snapshot"]["local_module_closure"]
    desc = descriptor(context["contract"], scope)
    config = tree.tree_generation(root, artifact_build_id(desc)) / "lakefile.toml"
    bins = tools["tools"]
    common = [bins["lake"]["path"], "-d", str(root.resolve()), "-f", str(config)]
    result = [{"role": "inspection", "argv": common + ["env", bins["lean"]["path"], str(outdir / "inspect.lean")],
               "path": outdir / "inspection.log"}]
    if has_bounded_inspection(context["contract"]):
        bounded_policy(context["contract"])
        return result
    for i, module in enumerate(context["contract"]["modules"]):
        result.append({"role": "replay:" + module,
                       "argv": common + ["env", bins["leanchecker"]["path"], "--fresh", "--verbose", module],
                       "path": outdir / ("replay-" + str(i) + ".log")})
    return result


def validate_resolver(root: Path, inputs: dict, resolver: Any) -> dict:
    require(isinstance(resolver, dict) and set(resolver) == {"schema", "search_path", "modules"}
            and resolver["schema"] == RESOLVER_SCHEMA, "RESOLVER_SCHEMA")
    require(isinstance(resolver["search_path"], list) and bool(resolver["search_path"])
            and all(isinstance(x, str) and bool(x) for x in resolver["search_path"]), "RESOLVER_SEARCH_PATH")
    require(isinstance(resolver["modules"], list) and bool(resolver["modules"]), "RESOLVER_MODULES")
    modules = {}
    for row in resolver["modules"]:
        require(isinstance(row, dict) and set(row) == {"module", "has_data", "olean_path", "olean_exists"}
                and isinstance(row["module"], str) and bool(row["module"])
                and row["module"] not in modules and type(row["has_data"]) is bool
                and type(row["olean_exists"]) is bool
                and isinstance(row["olean_path"], str) and bool(row["olean_path"]), "RESOLVER_ROW")
        modules[row["module"]] = row
    local = {m for m in modules if m == "FinitePGroups" or m.startswith("FinitePGroups.")}
    require(local == set(inputs["local_module_closure"]), "RESOLVER_LOCAL_SCOPE")
    bid = input_artifact_build_id(inputs)
    for module in sorted(local):
        row = modules[module]
        expected = tree.module_output_paths(root, bid, module)["olean"]
        require(row["olean_exists"] is True
                and Path(row["olean_path"]).is_absolute()
                and selection_path(root, row["olean_path"]) == expected, "RESOLVER_LOCAL_GENERATION")
    external_bound = set()
    for item in inputs["selected_external_artifacts"]:
        selected = item["selection"]
        path = selection_path(root, selected["path"])
        if path.suffix != ".olean":
            continue
        module = selected["module"]
        require(module in modules and modules[module]["olean_exists"] is True
                and Path(modules[module]["olean_path"]).is_absolute()
                and selection_path(root, modules[module]["olean_path"]) == path,
                "RESOLVER_EXTERNAL_SELECTION")
        external_bound.add(module)
    return {"schema": "BASIS_GENERATION_RESOLVER_LIMITS_V1",
            "local_modules_checked": sorted(local), "external_olean_modules_checked": sorted(external_bound),
            "unbound_resolver_modules": sorted(set(modules) - local - external_bound),
            "resolver_is_current_path_observation": True, "historical_file_access_attestation": False,
            "all_runtime_inputs_bound": False, "external_source_artifact_bridge": False, **FLAGS}


def validate_declaration_scope(inputs: dict, declarations: dict, axioms: dict) -> None:
    queries = inputs["query"]["declarations"]
    require(set(queries) <= set(declarations) and set(axioms) == set(declarations), "QUERY_OR_AXIOM_COVERAGE")
    scope = set(inputs["local_module_closure"])
    for name, row in declarations.items():
        require(row.get("declaring_module") in scope, "DECLARATION_OUTSIDE_LOCAL_SCOPE")
        if name in inputs["query"]["declaration_origins"]:
            require(row["declaring_module"] == inputs["query"]["declaration_origins"][name], "DECLARATION_ORIGIN")
        # The checked Lean traversal emits local helpers. Here validate recorded scope;
        # the explicit critical query, rather than a namespace guess, fixes required coverage.
        for dep in row["dependencies"]:
            if dep in declarations:
                require(declarations[dep].get("declaring_module") in scope, "LOCAL_DEPENDENCY_ORIGIN")
    # Nothing here labels a body edge as mathematically load-bearing. The V2 reviewer must do that.


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _error(stage: str, exc: BaseException) -> dict:
    return {"stage": stage, "exception": type(exc).__name__, "message": str(exc)}


def _write_json_exclusive(path: Path, value: dict) -> None:
    with path.open("xb") as stream:
        stream.write((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def command_exit(record: dict) -> int:
    code = record.get("actual_child_exit_code")
    if type(code) is int and code != 0:
        return code
    if type(code) is not int or record.get("errors"):
        return 2  # Adapter failure; never represented as an actual child exit.
    return 0


def _command_note(record: dict, stage: str, exc: BaseException) -> None:
    """Retain a bounded failure marker even when diagnostic formatting fails."""
    if any(item.get("stage") == stage for item in record["errors"]):
        return
    item = {"stage": stage, "exception": "UNREPORTABLE",
            "message": "Diagnostic formatting unavailable"}
    record["errors"].append(item)
    try:
        item.update(_error(stage, exc))
    except BaseException:
        pass


def _command_helper(root: Path) -> tuple[Callable, dict]:
    """Bind the actual unchanged helper source before starting a command."""
    loaded = Path(helper.__file__).resolve()
    require(loaded == Path(__file__).resolve().with_name("interrupted_generation_recovery.py"),
            "COMMAND_HELPER_ORIGIN")
    binding = fresh._binding(root, root / COMMAND_IDENTITY_HELPER, nonempty=True)
    raw = fresh._read_regular(loaded, nonempty=True)
    require(len(raw) == binding["bytes"] and hashlib.sha256(raw).hexdigest() == binding["sha256"],
            "COMMAND_HELPER_BYTES")
    return helper.native_process_identity, binding


def _command_subject(root: Path, spec: dict, inputs_sha256: str,
                     supervisor: int, helper: dict) -> dict:
    path = Path(spec["path"]).resolve()
    require(path.is_relative_to(root) and isinstance(spec["role"], str) and bool(spec["role"])
            and isinstance(spec["argv"], list) and bool(spec["argv"])
            and all(isinstance(x, str) and bool(x) for x in spec["argv"])
            and Path(spec["argv"][0]).is_absolute() and _digest(inputs_sha256),
            "COMMAND_SUBJECT")
    return {"schema": COMMAND_SUBJECT_SCHEMA, "role": spec["role"], "argv": spec["argv"],
            "cwd": str(root), "log_path": path.relative_to(root).as_posix(),
            "inputs_before_sha256": inputs_sha256, "supervisor_pid": supervisor,
            "native_identity_helper": helper}


def _command_persist_wait(path: Path, payload: bytes, ownership: dict) -> None:
    """Never replace partial/foreign evidence; retry only our complete payload."""
    try:
        with path.open("xb") as stream:
            ownership["created"] = True
            written = stream.write(payload)
            require(type(written) is int and written == len(payload), "COMMAND_WAIT_SHORT_WRITE")
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        require(ownership["created"], "COMMAND_WAIT_FOREIGN_FILE")
        fresh._plain_path(path)
        with path.open("r+b") as stream:
            require(stream.read() == payload, "COMMAND_WAIT_EXISTING_BYTES")
            stream.flush()
            os.fsync(stream.fileno())


def _command_instant(value: Any) -> datetime:
    require(isinstance(value, str) and bool(value), "COMMAND_TIME_MISSING")
    instant = datetime.fromisoformat(value)
    require(instant.tzinfo is not None, "COMMAND_TIME_ZONE")
    return instant.astimezone(timezone.utc)


def _command_filetime(instant: datetime) -> int:
    delta = instant - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10


def _command_identity(meta: dict) -> None:
    identity = meta.get("child_creation_identity")
    require(isinstance(identity, dict) and set(identity) == {
        "schema", "status", "pid", "creation_filetime_100ns", "image_path",
        "observed_at_utc", "basis"}, "COMMAND_NATIVE_IDENTITY_FIELDS")
    require(identity["schema"] == "WINDOWS_PROCESS_HANDLE_IDENTITY_V1"
            and identity["status"] == "OBSERVED"
            and identity["basis"] == "ORIGINAL_POPEN_HANDLE"
            and type(identity["pid"]) is int and identity["pid"] > 0
            and identity["pid"] == meta.get("child_pid")
            and type(identity["creation_filetime_100ns"]) is int
            and identity["creation_filetime_100ns"] > 0, "COMMAND_NATIVE_IDENTITY")
    image = identity["image_path"]
    require(isinstance(image, str) and bool(image) and Path(image).is_absolute()
            and os.path.normcase(str(Path(image).resolve()))
                == os.path.normcase(str(Path(meta["argv"][0]).resolve())),
            "COMMAND_NATIVE_IMAGE")
    before = _command_instant(meta["child_start_observed_before_utc"])
    after = _command_instant(meta["child_start_observed_after_utc"])
    observed = _command_instant(identity["observed_at_utc"])
    exited = _command_instant(meta["child_exit_observed_after_utc"])
    finished = _command_instant(meta["finished_at_utc"])
    ticks = identity["creation_filetime_100ns"]
    require(before <= after <= observed <= exited <= finished
            and _command_filetime(before) <= ticks <= _command_filetime(after)
            and ticks <= _command_filetime(observed), "COMMAND_NATIVE_TIME_ORDER")


def record_command(root: Path, spec: dict, environment: dict, before_sha256: str,
                   observe_after: Callable[[], str]) -> dict:
    """Own one original Popen through a durable integer, then process evidence."""
    root = root.resolve()
    path = Path(spec["path"]).resolve()
    metadata_path = path.with_suffix(".process.json")
    wait_path = path.with_suffix(".wait.json")
    record = {"schema": COMMAND_SCHEMA, "role": spec["role"], "argv": spec["argv"],
              "cwd": str(root), "lean_num_threads": environment.get("LEAN_NUM_THREADS"),
              "supervisor_pid": os.getpid(), "child_pid": None, "actual_child_exit_code": None,
              "returncode_kind": "UNKNOWN", "execution_status": "NOT_STARTED",
              "child_start_observed_before_utc": None, "child_start_observed_after_utc": None,
              "child_exit_observed_after_utc": None, "finished_at_utc": None,
              "inputs_before_sha256": before_sha256, "inputs_after_sha256": None,
              "log_binding": None, "errors": [], "combined_stdout_stderr": True,
              "effective_input_qualification": LIMIT, "command_subject": None,
              "command_sha256": None, "child_creation_identity": None,
              "native_identity_helper": None, "original_wait": None,
              "native_identity_scope": "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS",
              "wait_timeout_count": 0}
    log = None
    child = None
    actual = None
    wait_payload = None
    wait_ref = None
    wait_ownership = {"created": False}
    try:
        require(not metadata_path.exists() and not wait_path.exists(), "COMMAND_ATTEMPT_EXISTS")
        native_identity, helper_binding = _command_helper(root)
        record["native_identity_helper"] = helper_binding
        record["command_subject"] = _command_subject(
            root, spec, before_sha256, record["supervisor_pid"], helper_binding)
        record["command_sha256"] = canonical_hash(record["command_subject"])
        log = path.open("xb")
        header = {"role": spec["role"], "argv": spec["argv"], "execution_status": "START_ATTEMPT"}
        log.write((LOG_HEADER + json.dumps(header, sort_keys=True) + "\n").encode("utf-8"))
        log.flush()
        record["child_start_observed_before_utc"] = _utc()
        record["execution_status"] = "START_OUTCOME_UNCONFIRMED"
        # The enclosing finally is active before this call returns a handle.
        child = subprocess.Popen(spec["argv"], cwd=str(root), env=environment,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, shell=False)
        record["child_start_observed_after_utc"] = _utc()
        pid = child.pid
        require(type(pid) is int and pid > 0 and pid != record["supervisor_pid"], "CHILD_PID")
        record["child_pid"] = pid
        record["execution_status"] = "STARTED_OUTCOME_UNKNOWN"
        record["child_creation_identity"] = native_identity(child)
    except BaseException as exc:
        try:
            _command_note(record, "OPEN_START_OR_NATIVE_OBSERVATION", exc)
        except BaseException:
            pass
    finally:
        # Every wait iteration, including diagnostics and persistence, is guarded.
        # A clock, KeyboardInterrupt or write failure cannot abandon this object.
        while child is not None and wait_ref is None:
            try:
                if actual is None:
                    try:
                        observed = child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        record["wait_timeout_count"] += 1
                        continue
                    if type(observed) is not int:
                        raise TypeError("Original Popen.wait did not return an exact integer")
                    actual = observed  # Keep truth before any timestamp, image or logging call.
                record["actual_child_exit_code"] = actual
                record["returncode_kind"] = "ACTUAL_CHILD_EXIT"
                record["execution_status"] = "EXECUTED"
                if wait_payload is None:
                    identity = record["child_creation_identity"]
                    wait_value = {"schema": COMMAND_WAIT_SCHEMA,
                        "command_sha256": record["command_sha256"],
                        "child_pid": record["child_pid"],
                        "creation_filetime_100ns": (identity.get("creation_filetime_100ns")
                                                   if isinstance(identity, dict) else None),
                        "actual_child_exit_code": actual, "returncode_kind": "ACTUAL_CHILD_EXIT",
                        "basis": "ORIGINAL_POPEN_WAIT"}
                    wait_payload = (json.dumps(wait_value, ensure_ascii=False, sort_keys=True,
                                               indent=2) + "\n").encode("utf-8")
                _command_persist_wait(wait_path, wait_payload, wait_ownership)
                observed_binding = fresh._binding(root, wait_path, nonempty=True)
                require(observed_binding["bytes"] == len(wait_payload)
                        and observed_binding["sha256"] == hashlib.sha256(wait_payload).hexdigest(),
                        "COMMAND_WAIT_PAYLOAD_BINDING")
                wait_ref = observed_binding
                record["original_wait"] = wait_ref
            except BaseException as exc:
                try:
                    _command_note(record, "ORIGINAL_WAIT_OR_DURABILITY", exc)
                except BaseException:
                    pass
                try:
                    time.sleep(0.1)
                except BaseException:
                    pass
        # No stream closure or evidence postprocessing precedes durable actual wait.
        if child is not None:
            try:
                record["child_exit_observed_after_utc"] = _utc()
            except BaseException as exc:
                _command_note(record, "WAIT_TIMESTAMP", exc)
            try:
                log.write((LOG_FOOTER + str(actual) + "\n").encode("ascii"))
            except BaseException as exc:
                _command_note(record, "LOG_FOOTER", exc)
        if log is not None:
            try:
                log.flush()
            except BaseException as exc:
                _command_note(record, "LOG_FLUSH", exc)
            try:
                log.close()
            except BaseException as exc:
                _command_note(record, "LOG_CLOSE", exc)
    try:
        record["inputs_after_sha256"] = observe_after()
        require(record["inputs_after_sha256"] == before_sha256, "INPUT_CHANGED_DURING_COMMAND")
    except BaseException as exc:
        _command_note(record, "INPUT_AFTER", exc)
    try:
        record["log_binding"] = fresh._binding(root, path, nonempty=True)
    except BaseException as exc:
        _command_note(record, "RAW_BINDING", exc)
    try:
        record["finished_at_utc"] = _utc()
    except BaseException as exc:
        _command_note(record, "FINISHED_TIMESTAMP", exc)
    if child is not None:
        try:
            _command_identity(record)
        except BaseException as exc:
            _command_note(record, "NATIVE_IDENTITY_QUALIFICATION", exc)
    metadata = None
    try:
        _write_json_exclusive(metadata_path, record)
        metadata = fresh._binding(root, metadata_path, nonempty=True)
    except BaseException as exc:
        _command_note(record, "PROCESS_RECEIPT_WRITE", exc)
    raw = record["log_binding"]
    reference = None if raw is None or metadata is None else {
        "role": spec["role"], "argv": spec["argv"], **raw, "metadata": metadata,
        "exit_code": record["actual_child_exit_code"], "execution_status": record["execution_status"]}
    return {"record": record, "reference": reference, "adapter_exit_code": command_exit(record)}


def validate_command(root: Path, spec: dict, reference: Any, inputs_sha256: str) -> str:
    # V1 remains historical raw evidence, never a current success fallback.
    keys = {"role", "argv", "path", "bytes", "sha256", "metadata", "exit_code", "execution_status"}
    require(isinstance(reference, dict) and set(reference) == keys
            and reference["role"] == spec["role"] and reference["argv"] == spec["argv"]
            and type(reference["exit_code"]) is int and reference["exit_code"] == 0
            and reference["execution_status"] == "EXECUTED", "COMMAND_REFERENCE")
    root = root.resolve()
    raw_ref = fresh._binding(root, spec["path"], nonempty=True)
    require({k: reference[k] for k in ("path", "bytes", "sha256")} == raw_ref, "COMMAND_RAW_BINDING")
    meta_path = spec["path"].with_suffix(".process.json")
    require(reference["metadata"] == fresh._binding(root, meta_path, nonempty=True), "COMMAND_METADATA_BINDING")
    meta = fresh._json_file(meta_path)
    require(isinstance(meta, dict) and set(meta) == {
        "schema", "role", "argv", "cwd", "lean_num_threads", "supervisor_pid", "child_pid",
        "actual_child_exit_code", "returncode_kind", "execution_status",
        "child_start_observed_before_utc", "child_start_observed_after_utc",
        "child_exit_observed_after_utc", "finished_at_utc", "inputs_before_sha256",
        "inputs_after_sha256", "log_binding", "errors", "combined_stdout_stderr",
        "effective_input_qualification", "command_subject", "command_sha256",
        "child_creation_identity", "native_identity_helper", "original_wait",
        "native_identity_scope", "wait_timeout_count"}, "COMMAND_V2_FIELDS")
    require(meta.get("schema") == COMMAND_SCHEMA, "COMMAND_SCHEMA_CURRENT_V2_REQUIRED")
    require(meta.get("role") == spec["role"]
            and meta.get("argv") == spec["argv"] and meta.get("cwd") == str(root)
            and meta.get("lean_num_threads") == "1" and meta.get("combined_stdout_stderr") is True
            and meta.get("log_binding") == raw_ref and meta.get("errors") == []
            and meta.get("returncode_kind") == "ACTUAL_CHILD_EXIT"
            and type(meta.get("actual_child_exit_code")) is int and meta["actual_child_exit_code"] == 0
            and meta.get("execution_status") == "EXECUTED"
            and meta.get("inputs_before_sha256") == inputs_sha256 == meta.get("inputs_after_sha256")
            and meta.get("effective_input_qualification") == LIMIT
            and meta.get("native_identity_scope") == "ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS"
            and type(meta.get("wait_timeout_count")) is int and meta["wait_timeout_count"] >= 0,
            "COMMAND_ACTUAL_OUTCOME_OR_INPUT")
    pid, supervisor = meta.get("child_pid"), meta.get("supervisor_pid")
    require(type(pid) is int and pid > 0 and type(supervisor) is int and supervisor > 0 and pid != supervisor,
            "COMMAND_PIDS")
    helper = fresh._binding(root, root / COMMAND_IDENTITY_HELPER, nonempty=True)
    require(meta["native_identity_helper"] == helper, "COMMAND_HELPER_BINDING")
    subject = _command_subject(root, spec, inputs_sha256, supervisor, helper)
    require(meta["command_subject"] == subject and meta["command_sha256"] == canonical_hash(subject),
            "COMMAND_SUBJECT_BINDING")
    _command_identity(meta)
    wait_path = spec["path"].with_suffix(".wait.json")
    require(meta["original_wait"] == fresh._binding(root, wait_path, nonempty=True),
            "COMMAND_WAIT_BINDING")
    wait = fresh._json_file(wait_path)
    require(isinstance(wait, dict) and set(wait) == {
        "schema", "command_sha256", "child_pid", "creation_filetime_100ns",
        "actual_child_exit_code", "returncode_kind", "basis"}, "COMMAND_WAIT_FIELDS")
    require(wait["schema"] == COMMAND_WAIT_SCHEMA and wait["basis"] == "ORIGINAL_POPEN_WAIT"
            and wait["command_sha256"] == meta["command_sha256"]
            and type(wait["child_pid"]) is int and wait["child_pid"] == pid
            and type(wait["creation_filetime_100ns"]) is int
            and wait["creation_filetime_100ns"] == meta["child_creation_identity"]["creation_filetime_100ns"]
            and type(wait["actual_child_exit_code"]) is int
            and wait["actual_child_exit_code"] == meta["actual_child_exit_code"] == 0
            and wait["returncode_kind"] == "ACTUAL_CHILD_EXIT", "COMMAND_WAIT_OUTCOME_OR_IDENTITY")
    text = fresh._read_regular(spec["path"], nonempty=True).decode("utf-8")
    lines = text.splitlines()
    require(bool(lines) and lines[0].startswith(LOG_HEADER)
            and unique_json(lines[0][len(LOG_HEADER):]) == {
                "role": spec["role"], "argv": spec["argv"], "execution_status": "START_ATTEMPT"}
            and lines[-1] == LOG_FOOTER + "0", "COMMAND_HEADER_OR_FOOTER")
    if spec["role"].startswith("replay:"):
        module = spec["role"].split(":", 1)[1]
        require("replaying " + module + " with --fresh" in text, "COMMAND_REPLAY_TARGET")
    return text






# The bounded route is opt-in and versioned. The legacy wire/receipt readers
# above remain the sole readers of legacy proof-text schemas.








def current_dependency_state(root: Path, selections: list[dict], limits: dict) -> dict:
    """Read current selected-package HEAD and dirty bytes; never certify old IO.

    A clean lockfile alone cannot pay a dirty-source/artifact bridge. This
    fingerprint invalidates subsequent reuse; historical comparison still
    requires an independently validated producer receipt containing this state.
    """
    manifest = fresh._json_file(root / "lake-manifest.json")
    packages = manifest.get("packages")
    require(isinstance(packages, list), "BOUNDED_LOCK_PACKAGES")
    by_name = {x.get("name"): x for x in packages if isinstance(x, dict)}
    require(len(by_name) == len(packages), "BOUNDED_LOCK_PACKAGE_NAMES")
    package_dir = root / manifest.get("packagesDir", ".lake/packages")
    used = set()
    external_paths = []
    for item in selections:
        path = selection_path(root, item["binding"]["path"])
        try:
            relative = path.relative_to(package_dir.resolve())
        except ValueError:
            external_paths.append(item["binding"])
            continue
        require(len(relative.parts) > 1 and relative.parts[0] in by_name, "BOUNDED_UNDECLARED_PACKAGE")
        used.add(relative.parts[0])
    result = {}
    def git(repo, *args):
        proc = subprocess.run(["git", "-C", str(repo), *args], shell=False,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        require(proc.returncode == 0, "BOUNDED_DEPENDENCY_GIT_FAILED")
        require(len(proc.stdout) <= limits["max_record_bytes"], "BOUNDED_DEPENDENCY_STATUS_BUDGET")
        return proc.stdout
    for package in sorted(used):
        repo = (package_dir / package).resolve()
        require(repo.is_dir(), "BOUNDED_PACKAGE_MISSING")
        head = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
        require(re.fullmatch(r"[0-9a-f]{40,64}", head) is not None, "BOUNDED_DEPENDENCY_HEAD")
        raw = git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
        parts = raw.split(b"\0")
        statuses, changed, index = [], set(), 0
        while index < len(parts):
            part = parts[index]
            index += 1
            if not part:
                continue
            require(len(part) >= 4 and part[2:3] == b" ", "BOUNDED_DEPENDENCY_STATUS")
            status = part[:2].decode("ascii")
            names_ = [part[3:].decode("utf-8", errors="strict")]
            if "R" in status or "C" in status:
                require(index < len(parts) and bool(parts[index]), "BOUNDED_DEPENDENCY_RENAME")
                names_.append(parts[index].decode("utf-8", errors="strict"))
                index += 1
            statuses.append({"status": status, "paths": names_})
            changed.update(names_)
        require(len(changed) <= limits["max_dependencies"], "BOUNDED_DIRTY_FILE_BUDGET")
        bindings = {}
        for name in sorted(changed):
            path = repo / name
            require(not path.is_symlink() and path.resolve().is_relative_to(repo),
                    "BOUNDED_DIRTY_PATH_ESCAPE")
            if path.exists():
                require(path.is_file(), "BOUNDED_DIRTY_NONFILE")
                hasher, size = hashlib.sha256(), 0
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        hasher.update(chunk)
                        size += len(chunk)
                bindings[name] = {"status": "PRESENT", "sha256": hasher.hexdigest(), "bytes": size}
            else:
                bindings[name] = {"status": "ABSENT"}
        result[package] = {"locked": by_name[package], "head": head,
                           "status": statuses, "dirty_files": bindings}
    return {"schema": "BASIS_CURRENT_DEPENDENCY_STATE_V1", "packages": result,
            "outside_package_artifact_bindings": sorted(external_paths, key=lambda x: x["path"]),
            "historical_source_artifact_match": "UNPAID_NOT_INFERRED_FROM_CURRENT_STATE"}


def _bounded_inputs(root: Path, context: dict, legacy: dict, producer_inputs: dict) -> dict:
    policy = bounded_policy(context["contract"])
    scope = context["snapshot"]["local_module_closure"]
    sources = {x["module"]: x for x in producer_inputs["sources"] if x["module"] in scope}
    require(set(sources) == set(scope), "BOUNDED_SOURCE_COVERAGE")
    dependencies = current_dependency_state(root, legacy["selected_external_artifacts"], policy["limits"])
    implementations = dict(legacy["implementation_bindings"])
    for relative in ("tools/coordinator/theorem_tree.py", "tools/coordinator/bounded_inspector.lean",
                     "tools/coordinator/asset_semantics_v2.py", "tools/coordinator/arch2_collector.py"):
        implementations[relative] = file_hash(root, relative)
    return {**legacy, "schema": BOUNDED_INPUT_SCHEMA, "generation_schema": legacy["schema"],
            "implementation_bindings": implementations, "bounded_policy": policy,
            "current_local_sources": sources, "current_dependency_state": dependencies,
            "current_dependency_state_sha256": canonical_hash(dependencies),
            "producer_current_inputs_sha256": canonical_hash(producer_inputs),
            "toolchain_lock_fingerprints": {
                "lean_toolchain_sha256": file_hash(root, "lean-toolchain"),
                "lake_manifest_sha256": file_hash(root, "lake-manifest.json"),
                "lakefile_sha256": file_hash(root, "lakefile.toml"),
                "compiler_sha256": legacy["replay_toolchain_identity"]["tools"]["lean"]["sha256"]},
            "native_inspection_qualification": BOUNDED_QUALIFICATION,
            "source_artifact_qualification": "LOCAL_PRODUCER_RECEIPT_REUSED_EXTERNAL_SOURCE_BRIDGE_UNPAID"}


def bind_bounded_observation(root: Path, inputs: dict, observation: dict) -> dict:
    """Recheck resolved local bytes against the actual accepted producer outputs."""
    require(inputs.get("schema") == BOUNDED_INPUT_SCHEMA, "BOUNDED_INPUT_SCHEMA")
    scope = inputs["local_module_closure"]
    require(set(observation["modules"]) == set(scope), "BOUNDED_RESOLVER_SCOPE")
    artifact_id = input_artifact_build_id(inputs)
    artifacts = {}
    for module in scope:
        paths = tree.module_output_paths(root, artifact_id, module)
        observed = observation["modules"][module]
        require(selection_path(root, observed["olean_path"]) == paths["olean"],
                "BOUNDED_RESOLVER_WRONG_GENERATION:" + module)
        group = inputs["local_output_groups"][module]
        require(group["status"] == "OBSERVED_BOUND_OUTPUT_GROUP", "BOUNDED_OUTPUT_GROUP")
        bindings = []
        for suffix in ("olean", "olean.server", "olean.private"):
            expected = group["outputs"][suffix]
            path = paths[suffix]
            if expected["status"] == "OBSERVED":
                binding = fresh._binding(root, path, nonempty=True)
                require(binding == expected["binding"], "BOUNDED_ARTIFACT_CHANGED:" + module)
                bindings.append(binding)
            else:
                require(expected["status"] == "ABSENT" and not path.exists(), "BOUNDED_ARTIFACT_PRESENCE_CHANGED")
        require(any(x["path"].endswith(".olean") for x in bindings), "BOUNDED_OLEAN_MISSING")
        artifacts[module] = bindings
    declarations = {}
    external = {}
    for name, row in observation["declarations"].items():
        record = dict(row)
        record["body_artifact_identity"] = (bounded.bind_body_identity(row, artifacts[row["declaring_module"]])
                                            if row["body_status"] == "PRESENT" else None)
        declarations[name] = record
        for dep, origin in row["dependency_origins"]:
            if dep not in observation["declarations"]:
                require(dep not in external or external[dep] == origin, "BOUNDED_EXTERNAL_ORIGIN_CONFLICT")
                external[dep] = origin
    axioms = {n: row["axioms"] for n, row in declarations.items()}
    validate_declaration_scope(inputs, declarations, axioms)
    local_graph = {n: [p for p in row["dependencies"] if p in declarations]
                   for n, row in declarations.items()}
    module_graph = {n: sorted({r["module"] for r in row["imports"]})
                    for n, row in observation["modules"].items()}
    bounded.topological_order(local_graph)
    bounded.topological_order({n: [p for p in ps if p in module_graph] for n, ps in module_graph.items()})
    return {"declarations": declarations, "axioms_by_declaration": axioms,
            "bounded_observation": observation,
            "resolver_observation": {"schema": "BASIS_BOUNDED_RESOLVER_V1",
                                      "modules": observation["modules"], "artifacts": artifacts},
            "resolver_limits": {"schema": "BASIS_BOUNDED_RESOLVER_LIMITS_V1",
                "local_modules_checked": sorted(scope), "all_environment_modules_enumerated": False,
                "historical_file_access_attestation": False, "external_source_artifact_bridge": False},
            "dependency_tree": {"schema": "BASIS_BOUNDED_DEPENDENCY_TREE_V1",
                "module_imports": module_graph,
                "declaration_type_dependencies": {n: r["type_dependencies"] for n, r in declarations.items()},
                "declaration_body_dependencies": {n: r["body_dependencies"] for n, r in declarations.items()},
                "local_ancestor_closure_complete": True,
                "unpaid_external_declarations": external,
                "unpaid_external_modules": sorted({p for ps in module_graph.values() for p in ps if p not in module_graph}),
                "complete_ancestor_acceptance": False,
                "acceptance_status": "UNPAID_REQUIRES_EXISTING_REGISTRY_PARENT_RECEIPTS"},
            "inspection_qualification": BOUNDED_QUALIFICATION,
            "producer_evidence_reuse": "CACHED_REUSED_NOT_FRESH_REPLAY",
            "proof_body_representation": bounded.BODY_CODEC,
            "proof_expression_hash_produced": False}


def parse_bounded_output(raw: str, inputs: dict) -> dict:
    require(inputs.get("schema") == BOUNDED_INPUT_SCHEMA, "BOUNDED_INPUT_SCHEMA")
    return bounded.parse_output(raw, expected_exports=inputs["query"]["declarations"],
                                expected_scope=inputs["local_module_closure"],
                                limits=inputs["bounded_policy"]["limits"])
