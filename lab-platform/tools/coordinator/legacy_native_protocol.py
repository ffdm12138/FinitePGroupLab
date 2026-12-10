"""Immutable ordinary-V2 wire grammar and recorded source vectors.

This reader never imports or executes a historical producer. These vectors describe
already-recorded V2 intervals. Current owned V3-V6 producer identities stay separate.
"""
from __future__ import annotations
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

import build_resources as resources
import build_intent_policy as intent
import theorem_tree_leaf as leaf
import owned_native_records as records
from build_evidence_io import _ordinary_lean_need as need, _main_killed_json_object
from self0_execution_contract import _SELF0_TARGET, _self0_command

ORDINARY_LEAN_MODE = "BUILD_RUNNER_ORDINARY_LEAN_V2"
ORDINARY_LEAN_JOB_SCHEMA = "ORDINARY_LEAN_JOB_CONTEXT_V2"
ORDINARY_LEAN_SUBJECT_SCHEMA = "ORDINARY_LEAN_COMMAND_SUBJECT_V2"
ORDINARY_LEAN_WAIT_SCHEMA = "ORDINARY_LEAN_ORIGINAL_WAIT_V2"
ORDINARY_LEAN_METADATA_SCHEMA = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2"
ORDINARY_LEAN_LAUNCH_SCHEMA = "ORDINARY_LEAN_CHILD_LAUNCH_V2"
ORDINARY_LEAN_INPUTS = resources.RUNNER_INPUTS
_R126_MODULES = {'science_native_grant_r131': 'e405fc1230bbc29da2bc0a45a6d9a64afbc1201036c0813fdc83cea847eb509a', 'paid_batch_binding_r126': '68c1e3489da4da77f9755b6872be301c4b49e1409e7a8d2d85cbf7bc43bad1bc', 'scoped_leaf_producer_r126': 'eb1fb169c5f4f59792719c437a3da093344751c1be441ab802ed3ea8a1df5854'}
_R126_ACTIVE_MODULES = {'bounded_paid_input_batch_r126': 'd6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf', 'science_native_grant_r131': 'e405fc1230bbc29da2bc0a45a6d9a64afbc1201036c0813fdc83cea847eb509a', 'paid_batch_binding_r126': '5fa92bdc3812a4ae88353e60dcfad5120fb26f5b847aea4a3a7c6a57b81f40c9', 'scoped_leaf_producer_r126': '8abcc41e7b06b947fe5ba37b09e242d8309a942e04d7c41b463821a0a3da901f'}
R126_INPUTS = ("tools/coordinator/scoped_leaf_producer_r126.py", "tools/coordinator/paid_batch_binding_r126.py",
               "tools/coordinator/bounded_paid_input_batch_r126.py", "tools/coordinator/science_native_grant_r131.py")
R126_PROVIDER_SHA = "d6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf"
NATIVE_PILOT = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"


import scoped_native_runtime as _static_scoped_native_runtime


def job_context(row):
    if (str(row["class"]), str(row["build_kind"])) in {("B1", "LEAN_FILE"), ("B2", "LAKE_MODULE")}:
        return records.job_context(row)
    kind, target = str(row["build_kind"]), str(row["validated_target"])
    canonical = intent._recorded_intent_command(kind, target)
    need(intent._direct_leaf_target(kind, target) and records.parse_build_argv(row) == canonical
         and str(row["command_origin"]) == "MAIN_CANONICAL_BUILDER"
         and str(row["class"]) == intent._recorded_build_policy(kind, target)["resource_class"],
         "ACTUAL_CANONICAL_ROW_REQUIRED")
    fields = ("build_id", "build_kind", "validated_target", "command_origin", "class",
              "content_key", "source_fingerprint", "task_id", "run_id", "worker_id", "lease_id",
              "source_request_id", "source_request_sha256", "provenance_status")
    value = {key: str(row[key] or "") for key in fields}
    value.update(schema=ORDINARY_LEAN_JOB_SCHEMA, command=canonical,
        content_fingerprint_sha256=hashlib.sha256(str(row["content_fingerprint"] or "").encode("utf-8")).hexdigest())
    return value


def recorded_inputs(kind, target=None):
    if kind == "LEAN_FRESH_ARTIFACT":
        direct_inputs = ("tools/coordinator/scoped_leaf_producer_r12.py", "tools/coordinator/theorem_tree_leaf.py",
                         "tools/coordinator/fresh_artifact.py", "tools/coordinator/fresh_full_tree.py",
                         "tools/coordinator/asset_math_io.py", "lean-toolchain", "lake-manifest.json", "lakefile.toml")
        if intent.native_candidate(target) and target != NATIVE_PILOT:
            direct_inputs = (*direct_inputs, "tools/coordinator/scoped_parent_setup_r12.py")
        return (*ORDINARY_LEAN_INPUTS[:-1], *direct_inputs, ORDINARY_LEAN_INPUTS[-1])
    if kind == "LAKE_MODULE":
        return (*ORDINARY_LEAN_INPUTS[:-1], *leaf.MODULE_INPUTS, ORDINARY_LEAN_INPUTS[-1])
    return ORDINARY_LEAN_INPUTS


def recorded_active_inputs(kind, target=None, *, named_r126=False, modern_self0=False):
    inputs = recorded_inputs(kind, target)
    if modern_self0:
        need(kind == "LEAN_FRESH_ARTIFACT" and target == _SELF0_TARGET and not named_r126,
             "SELF0_EXACT_SOURCE_VECTOR")
        inputs = (*inputs[:-1], "tools/coordinator/p02_four_parent_publication_r12121.py",
                  "tools/coordinator/p02_four_parent_runner_r12121.py", inputs[-1])
    if named_r126:
        need(intent._direct_leaf_target(kind, target), "R126_DIRECT_INPUT_VECTOR")
        inputs = (*inputs[:-1], *R126_INPUTS, "tools/coordinator/science_ordinary_history_r131.py", inputs[-1])
    return (*inputs[:-1], "tools/coordinator/full_build_guard_r12.py",
            "tools/coordinator/basis_inventory.py", inputs[-1])


def recorded_current_inputs(kind, target=None, *, named_r126=False, modern_self0=False,
                            generation="SCOPED_NATIVE_RUNTIME_V3"):
    runtime_sources = _static_scoped_native_runtime
    need(kind == "LEAN_FRESH_ARTIFACT", "CURRENT_DIRECT_ONLY_INPUT_VECTOR")
    return runtime_sources.current_inputs(recorded_active_inputs(kind, target,
        named_r126=named_r126, modern_self0=modern_self0), generation=generation)


def source_relative(kind, target):
    return resources.module_source_relative(target) if kind == "LAKE_MODULE" else target


def recorded_r126_sources(inputs):
    runtime_sources = _static_scoped_native_runtime
    need(type(inputs) is list, "BROKER_RECORDED_INPUT_VECTOR")
    selected = [ref for ref in inputs if type(ref) is dict and ref.get("path") in R126_INPUTS]
    need(len(selected) == len(R126_INPUTS) and [ref.get("path") for ref in selected] == list(R126_INPUTS)
         and all(set(ref) == {"path", "bytes", "sha256"} and type(ref["bytes"]) is int and ref["bytes"] >= 0
                 and type(ref["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"])
                 for ref in selected), "BROKER_RECORDED_SOURCE_REFS")
    generation = runtime_sources.recorded_generation(inputs)
    profiles = (runtime_sources.broker_modules(generation=generation),) if generation is not None else (_R126_MODULES, _R126_ACTIVE_MODULES)
    approved = ([profile["scoped_leaf_producer_r126"], profile["paid_batch_binding_r126"],
                 profile.get("bounded_paid_input_batch_r126", R126_PROVIDER_SHA),
                 profile["science_native_grant_r131"]]
                for profile in profiles)
    need([ref["sha256"] for ref in selected] in approved, "BROKER_RECORDED_SOURCE_GENERATION")
    return selected


def original_grant(root, build_id, *, unique=False):
    with closing(sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("SELECT payload FROM events WHERE event_type='BUILD_GRANTED' AND build_id=? "
                            "ORDER BY event_id DESC", (build_id,)).fetchall()
    if unique:
        need(len(rows) == 1, "BATCH_UNIQUE_ORIGINAL_GRANT")
    grant = _main_killed_json_object(rows[0][0]) if rows else {}
    need("ordinary_execution_protocol" not in grant, "GRANTED_PROTOCOL_DOWNGRADE_REFUSED")
    return grant
