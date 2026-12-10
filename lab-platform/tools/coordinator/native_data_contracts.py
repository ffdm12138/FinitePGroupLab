"""Pure typed native records and versioned input profiles.

No renderer, output parser, planner, DB, Job, current-file check or paid flag.
These shapes are shared below execution and historical evidence readers.
"""
from __future__ import annotations

from pathlib import Path
import re

import build_input_manifest as inputs
import leaf_command_profile as commands

HEADER_TASK_SCHEMA = "LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1"
METADATA_TASK_SCHEMA = "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1"
NEGATIVE_TASK_SCHEMA = "LEAN_FIXED_NEGATIVE_TASK_INPUTS_V1"
ANCESTOR_TASK_SCHEMA = "LEAN_ANCESTOR_DATA_TASK_INPUTS_V1"
ANCESTOR_ROOT_TASK_SCHEMA = "LEAN_ANCESTOR_DATA_TASK_INPUTS_V2"
ANCESTOR_TASK_SCHEMAS = frozenset({ANCESTOR_TASK_SCHEMA, ANCESTOR_ROOT_TASK_SCHEMA})
HEADER_INPUT_PROFILE = "OWNED_LEAN_HEADER_DATA_INPUTS_V1"
METADATA_INPUT_PROFILE = "OWNED_LEAN_METADATA_DATA_INPUTS_V1"
NEGATIVE_INPUT_PROFILE = "OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1"
RECORD_INPUT_PROFILE = "OWNED_LEAN_BUILD_RECORD_INPUTS_V1"
PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V2"
JOURNAL_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V3"
NATIVE_READER_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V4"
OWNER_CODEC_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V5"
EXECUTION_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V6"
TYPED_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V7"
SCOPE_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V8"
CUSTODY_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V9"
CURRENT_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V10"
HISTORICAL_PRODUCER_INPUT_PROFILES = frozenset({
    PRODUCER_INPUT_PROFILE, JOURNAL_PRODUCER_INPUT_PROFILE,
    NATIVE_READER_PRODUCER_INPUT_PROFILE, OWNER_CODEC_PRODUCER_INPUT_PROFILE,
    EXECUTION_PRODUCER_INPUT_PROFILE})
PRODUCER_INPUT_PROFILES = HISTORICAL_PRODUCER_INPUT_PROFILES | {TYPED_PRODUCER_INPUT_PROFILE, SCOPE_PRODUCER_INPUT_PROFILE, CUSTODY_PRODUCER_INPUT_PROFILE, CURRENT_PRODUCER_INPUT_PROFILE}
HISTORICAL_INPUT_PROFILES = frozenset({HEADER_INPUT_PROFILE, METADATA_INPUT_PROFILE,
    NEGATIVE_INPUT_PROFILE, RECORD_INPUT_PROFILE, *HISTORICAL_PRODUCER_INPUT_PROFILES})
PROFILES = (HEADER_INPUT_PROFILE, METADATA_INPUT_PROFILE, NEGATIVE_INPUT_PROFILE,
    RECORD_INPUT_PROFILE, PRODUCER_INPUT_PROFILE, JOURNAL_PRODUCER_INPUT_PROFILE,
    NATIVE_READER_PRODUCER_INPUT_PROFILE, OWNER_CODEC_PRODUCER_INPUT_PROFILE,
    EXECUTION_PRODUCER_INPUT_PROFILE, TYPED_PRODUCER_INPUT_PROFILE, SCOPE_PRODUCER_INPUT_PROFILE, CUSTODY_PRODUCER_INPUT_PROFILE, CURRENT_PRODUCER_INPUT_PROFILE)
ANCESTOR_INPUT_PROFILES = frozenset({EXECUTION_PRODUCER_INPUT_PROFILE, TYPED_PRODUCER_INPUT_PROFILE, SCOPE_PRODUCER_INPUT_PROFILE, CUSTODY_PRODUCER_INPUT_PROFILE, CURRENT_PRODUCER_INPUT_PROFILE})

HEADER_REFERENCE_FIELDS = ("basis", "query", "reader_toolchain", "reader_setup")
METADATA_REFERENCE_FIELDS = (*HEADER_REFERENCE_FIELDS, "producer")
NEGATIVE_REFERENCE_FIELDS = ("query", "statement", "reader_toolchain", "reader_setup")
ANCESTOR_REFERENCE_FIELDS = (*METADATA_REFERENCE_FIELDS, "phase_context")
ANCESTOR_ROOT_REFERENCE_FIELDS = (*ANCESTOR_REFERENCE_FIELDS, "root_scope")
HEADER_MAX_QUERY_BYTES = 8 << 20
HEADER_RECIPE_SCHEMA = "LEAN_ARTIFACT_HEADER_RECIPE_V1"
METADATA_RECIPE_SCHEMA = "LEAN_BOUNDED_METADATA_RECIPE_V1"
NEGATIVE_RECIPE_SCHEMA = "LEAN_FIXED_NEGATIVE_READER_RECIPE_V1"
ANCESTOR_RECIPE_SCHEMA = "LEAN_ANCESTOR_DATA_RECIPE_V1"
HEADER_KEYS = {"binding": "artifact_header_inputs", "recipe": "header_recipe",
               "workspace": "header_workspace", "observation": "header_data_observation"}
RECORD_KEYS = {"binding": "artifact_metadata_inputs", "recipe": "metadata_recipe",
               "workspace": "metadata_workspace", "observation": "metadata_data_observation"}
NEGATIVE_KEYS = {"binding": "artifact_negative_inputs", "recipe": "negative_recipe",
                "workspace": "negative_workspace", "observation": "negative_data_observation"}
ANCESTOR_KEYS = {"binding": "artifact_ancestor_inputs", "recipe": "ancestor_recipe",
                 "workspace": "ancestor_workspace", "observation": "ancestor_data_observation"}


class HeaderInputError(ValueError):
    pass


def header_need(condition, reason):
    if not condition:
        raise HeaderInputError("ARTIFACT_HEADER_INPUTS:" + reason)


def need(condition, reason):
    if not condition:
        raise ValueError("METADATA_OBSERVER_INPUTS:" + reason)


def negative_need(condition, reason):
    if not condition:
        raise ValueError("FIXED_NEGATIVE_INPUTS:" + reason)


def header_binding(value):
    header_need(type(value) is dict and set(value) == {"schema", *HEADER_REFERENCE_FIELDS}
         and value["schema"] == HEADER_TASK_SCHEMA, "TASK_BINDING_FIELDS")
    for key in HEADER_REFERENCE_FIELDS:
        inputs.reference(value[key])
        limit = HEADER_MAX_QUERY_BYTES if key == "query" else inputs.MAX_MANIFEST_BYTES
        header_need(0 < value[key]["bytes"] <= limit, "TASK_REFERENCE_BOUNDS")
    header_need(len({value[key]["path"] for key in HEADER_REFERENCE_FIELDS}) == len(HEADER_REFERENCE_FIELDS), "TASK_REFERENCE_ALIAS")
    return value


def observer_target(build_kind, target, source_fingerprint):
    header_need(build_kind == "LEAN_FILE" and type(target) is str
         and target.startswith("work/session/") and len(target.split("/")) >= 4
         and target.endswith("/bounded_inspector.lean"), "FIXED_B1_OBSERVER_TARGET")
    inputs.relative(target)
    header_need(type(source_fingerprint) is str and inputs.SHA.fullmatch(source_fingerprint), "SOURCE_FINGERPRINT")


def header_task_binding(card, *, build_kind, target, source_fingerprint):
    """Check pins inside an already authenticated task; do not authenticate it here."""
    observer_target(build_kind, target, source_fingerprint)
    header_need(type(card) is dict and "artifact_header_inputs" in card
         and "certification_inputs" not in card, "EXCLUSIVE_HEADER_TASK_CONTRACT")
    value = header_binding(card["artifact_header_inputs"])
    reads, pins = card.get("read_set"), card.get("source_bindings")
    header_need(type(reads) is list and all(type(path) is str for path in reads)
         and len(reads) == len(set(reads)) and type(pins) is list, "SIGNED_INPUT_COLLECTIONS")
    by_path = {}
    for pin in pins:
        header_need(type(pin) is dict and set(pin) == {"path", "sha256"}, "SIGNED_SOURCE_BINDING_FIELDS")
        inputs.relative(pin["path"])
        header_need(type(pin["sha256"]) is str and inputs.SHA.fullmatch(pin["sha256"])
             and pin["path"] not in by_path, "SIGNED_SOURCE_BINDING_VALUE")
        by_path[pin["path"]] = pin["sha256"]
    required = [(target, source_fingerprint),
                *((value[key]["path"], value[key]["sha256"]) for key in HEADER_REFERENCE_FIELDS)]
    header_need(len({path for path, _sha in required}) == len(required), "OBSERVER_INPUT_ALIAS")
    header_need(all(path in reads and by_path.get(path) == sha for path, sha in required), "SIGNED_INPUT_PIN_MISSING")
    return value


def metadata_binding(value):
    need(type(value) is dict and set(value) == {"schema", *METADATA_REFERENCE_FIELDS}
         and value["schema"] == METADATA_TASK_SCHEMA, "TASK_BINDING_FIELDS")
    for key in METADATA_REFERENCE_FIELDS:
        inputs.reference(value[key])
        need(0 < value[key]["bytes"] <= inputs.MAX_MANIFEST_BYTES, "REFERENCE_BOUNDS")
    need(len({value[k]["path"] for k in METADATA_REFERENCE_FIELDS}) == len(METADATA_REFERENCE_FIELDS), "REFERENCE_ALIAS")
    return value


def ancestor_binding(value):
    need(type(value) is dict and value.get("schema") in ANCESTOR_TASK_SCHEMAS,
         "ANCESTOR_BINDING_FIELDS")
    fields = ancestor_reference_fields(value)
    need(set(value) == {"schema", *fields}, "ANCESTOR_BINDING_FIELDS")
    for key in fields:
        inputs.reference(value[key])
        need(0 < value[key]["bytes"] <= inputs.MAX_MANIFEST_BYTES, "REFERENCE_BOUNDS")
    need(value["phase_context"]["bytes"] < 30000, "ANCESTOR_PHASE_SIZE")
    if value["schema"] == ANCESTOR_ROOT_TASK_SCHEMA:
        need(value["root_scope"]["bytes"] < 30000, "ANCESTOR_ROOT_SCOPE_SIZE")
    need(len({value[k]["path"] for k in fields}) == len(fields), "REFERENCE_ALIAS")
    return value


def ancestor_reference_fields(value):
    return (ANCESTOR_ROOT_REFERENCE_FIELDS if value["schema"] == ANCESTOR_ROOT_TASK_SCHEMA
            else ANCESTOR_REFERENCE_FIELDS)

def _typed_binding(value):
    return ancestor_binding(value) if type(value) is dict and value.get("schema") in ANCESTOR_TASK_SCHEMAS else metadata_binding(value)


def _reference_fields(value):
    return ancestor_reference_fields(value) if value["schema"] in ANCESTOR_TASK_SCHEMAS else METADATA_REFERENCE_FIELDS


def metadata_task_binding(card, *, build_kind, target, source_fingerprint):
    return _signed_task_binding(card, field="artifact_metadata_inputs", build_kind=build_kind,
                                target=target, source_fingerprint=source_fingerprint)


def ancestor_task_binding(card, *, build_kind, target, source_fingerprint):
    return _signed_task_binding(card, field="artifact_ancestor_inputs", build_kind=build_kind,
                                target=target, source_fingerprint=source_fingerprint)


def _signed_task_binding(card, *, field, build_kind, target, source_fingerprint):
    observer_target(build_kind, target, source_fingerprint)
    need(type(card) is dict and field in card
         and not ({"artifact_header_inputs", "artifact_metadata_inputs", "artifact_negative_inputs", "artifact_ancestor_inputs", "certification_inputs"} - {field}).intersection(card), "EXCLUSIVE_TYPED_CONTRACT")
    value = _typed_binding(card[field])
    need(value["schema"] in (ANCESTOR_TASK_SCHEMAS if field == "artifact_ancestor_inputs" else {METADATA_TASK_SCHEMA}),
         "TYPED_FIELD_SCHEMA")
    fields = _reference_fields(value)
    reads, pins = card.get("read_set"), card.get("source_bindings")
    need(type(reads) is list and type(pins) is list and all(type(path) is str for path in reads)
         and len(reads) == len(set(reads)), "SIGNED_INPUTS")
    by_path = {}
    for pin in pins:
        need(type(pin) is dict and set(pin) == {"path", "sha256"}, "SOURCE_PIN")
        inputs.relative(pin["path"])
        need(type(pin["sha256"]) is str and inputs.SHA.fullmatch(pin["sha256"])
             and pin["path"] not in by_path, "SOURCE_PIN_VALUE")
        by_path[pin["path"]] = pin["sha256"]
    required = [(target, source_fingerprint), *((value[k]["path"], value[k]["sha256"]) for k in fields)]
    need(len({p for p, _ in required}) == len(required)
         and all(p in reads and by_path.get(p) == sha for p, sha in required), "EXACT_SIGNED_INPUTS")
    return value


def negative_binding(value):
    negative_need(type(value) is dict and set(value) == {"schema", *NEGATIVE_REFERENCE_FIELDS}
         and value["schema"] == NEGATIVE_TASK_SCHEMA, "FIXED_TASK_BINDING")
    for key in NEGATIVE_REFERENCE_FIELDS:
        inputs.reference(value[key])
        negative_need(0 < value[key]["bytes"] <= inputs.MAX_MANIFEST_BYTES, "REFERENCE_BUDGET")
    negative_need(len({value[key]["path"] for key in NEGATIVE_REFERENCE_FIELDS}) == len(NEGATIVE_REFERENCE_FIELDS), "REFERENCE_ALIAS")
    return value


def negative_task_binding(card, *, build_kind, target, source_fingerprint):
    observer_target(build_kind, target, source_fingerprint)
    negative_need(type(card) is dict and "artifact_negative_inputs" in card
         and not {"artifact_header_inputs", "artifact_metadata_inputs", "certification_inputs", "certification_subject"}.intersection(card),
         "EXCLUSIVE_FIXED_NEGATIVE_CONTRACT")
    value = negative_binding(card["artifact_negative_inputs"])
    reads, pins = card.get("read_set"), card.get("source_bindings")
    negative_need(type(reads) is list and all(type(path) is str for path in reads) and len(reads) == len(set(reads))
         and type(pins) is list, "SIGNED_INPUTS")
    by_path = {}
    for pin in pins:
        negative_need(type(pin) is dict and set(pin) == {"path", "sha256"}, "SOURCE_PIN_FIELDS")
        inputs.relative(pin["path"])
        negative_need(type(pin["sha256"]) is str and inputs.SHA.fullmatch(pin["sha256"])
             and pin["path"] not in by_path, "SOURCE_PIN_VALUE")
        by_path[pin["path"]] = pin["sha256"]
    required = [(target, source_fingerprint), *((value[key]["path"], value[key]["sha256"]) for key in NEGATIVE_REFERENCE_FIELDS)]
    negative_need(len({p for p, _ in required}) == len(required)
         and all(path in reads and by_path.get(path) == sha for path, sha in required), "EXACT_SIGNED_FIXED_INPUTS")
    return value


def binding(value):
    need(type(value) is dict, "DATA_BINDING_OBJECT")
    schema = value.get("schema")
    if schema == HEADER_TASK_SCHEMA:
        return header_binding(value)
    if schema == NEGATIVE_TASK_SCHEMA:
        return negative_binding(value)
    if schema in ANCESTOR_TASK_SCHEMAS:
        return ancestor_binding(value)
    need(schema == METADATA_TASK_SCHEMA, "UNKNOWN_TYPED_DATA_SCHEMA")
    return metadata_binding(value)


def reference_fields(value):
    value = binding(value)
    return {HEADER_TASK_SCHEMA: HEADER_REFERENCE_FIELDS,
            METADATA_TASK_SCHEMA: METADATA_REFERENCE_FIELDS,
            NEGATIVE_TASK_SCHEMA: NEGATIVE_REFERENCE_FIELDS,
            ANCESTOR_TASK_SCHEMA: ANCESTOR_REFERENCE_FIELDS,
            ANCESTOR_ROOT_TASK_SCHEMA: ANCESTOR_ROOT_REFERENCE_FIELDS}[value["schema"]]


def record_keys(value):
    binding(value)
    return {HEADER_TASK_SCHEMA: HEADER_KEYS, METADATA_TASK_SCHEMA: RECORD_KEYS,
            ANCESTOR_TASK_SCHEMA: ANCESTOR_KEYS, ANCESTOR_ROOT_TASK_SCHEMA: ANCESTOR_KEYS,
            NEGATIVE_TASK_SCHEMA: NEGATIVE_KEYS}[value["schema"]]


def input_profile_allows(value, profile):
    """Exact immutable historical profiles and one explicit typed generation."""
    if value is None:
        return profile in PROFILES
    if type(value) is not dict or profile not in PROFILES:
        return False
    schema = value.get("schema")
    if schema in ANCESTOR_TASK_SCHEMAS:
        return profile in ANCESTOR_INPUT_PROFILES
    required = {HEADER_TASK_SCHEMA: 0, METADATA_TASK_SCHEMA: 1, NEGATIVE_TASK_SCHEMA: 2}
    return type(schema) is str and schema in required and PROFILES.index(profile) >= required[schema]


def subject_fields(value, recipe, workspace):
    keys = record_keys(value)
    return {keys["binding"]: value, keys["recipe"]: recipe, keys["workspace"]: workspace}


def recorded_binding(record):
    active = [keys for keys in (HEADER_KEYS, RECORD_KEYS, NEGATIVE_KEYS, ANCESTOR_KEYS) if set(keys.values()).intersection(record)]
    need(len(active) <= 1, "MIXED_TYPED_OBSERVER_RECORD")
    if not active:
        return None
    keys = active[0]
    need({keys[k] for k in ("binding", "recipe", "workspace")} <= set(record), "INCOMPLETE_OBSERVER_RECORD")
    value = record[keys["binding"]]
    need(record_keys(value) == keys, "OBSERVER_SCHEMA_FIELD_MISMATCH")
    return value


def field(record, value, key):
    return record[record_keys(value)[key]]


def subject_keys(value):
    keys = record_keys(value)
    return {keys[k] for k in ("binding", "recipe", "workspace")}


def workspace_marker(value, recipe):
    schema = {HEADER_TASK_SCHEMA: "OWNED_HEADER_WORKSPACE_V1", METADATA_TASK_SCHEMA: "OWNED_METADATA_WORKSPACE_V1",
              ANCESTOR_TASK_SCHEMA: "OWNED_ANCESTOR_WORKSPACE_V1",
              ANCESTOR_ROOT_TASK_SCHEMA: "OWNED_ANCESTOR_WORKSPACE_V1",
              NEGATIVE_TASK_SCHEMA: "OWNED_NEGATIVE_WORKSPACE_V1"}[value["schema"]]
    return {"schema": schema, "recipe": recipe}


def _header_recipe(root, source, value, build_id, toolchain):
    header_need(type(build_id) is str and re.fullmatch(r"B-[A-Za-z0-9_-]+", build_id), "READER_BUILD_ID")
    toolchain = commands._toolchain_shape(toolchain)
    tools = {name: toolchain["tools"][name]["path"] for name in ("lake", "lean")}
    workspace = ".coord/header_bootstrap/" + build_id
    return {"schema": HEADER_RECIPE_SCHEMA, "build_id": build_id, "workspace": workspace,
            "source": source, "reader_toolchain": value["reader_toolchain"],
            "reader_setup": value["reader_setup"], "toolchain": toolchain,
            "actual_command": [tools["lake"], "--dir", str(Path(root) / workspace), "env", tools["lean"],
                str(Path(root) / source["path"]), "--setup", str(Path(root) / value["reader_setup"]["path"])]}


def recipe(root, source, value, build_id, toolchain):
    value = binding(value)
    result = _header_recipe(root, source, value, build_id, toolchain)
    schema = value["schema"]
    if schema == HEADER_TASK_SCHEMA:
        return result
    kind, recipe_schema = {
        METADATA_TASK_SCHEMA: ("metadata", METADATA_RECIPE_SCHEMA),
        NEGATIVE_TASK_SCHEMA: ("negative", NEGATIVE_RECIPE_SCHEMA),
        ANCESTOR_TASK_SCHEMA: ("ancestor", ANCESTOR_RECIPE_SCHEMA),
        ANCESTOR_ROOT_TASK_SCHEMA: ("ancestor", ANCESTOR_RECIPE_SCHEMA),
    }[schema]
    workspace = ".coord/" + kind + "_bootstrap/" + build_id
    command = list(result["actual_command"])
    command[2] = str(Path(root) / workspace)
    return {**result, "schema": recipe_schema, "workspace": workspace, "actual_command": command}


def recorded_recipe(root, job, value, recorded):
    value = binding(value)
    check, reason = (header_need, "RECORDED_READER_RECIPE") if value["schema"] == HEADER_TASK_SCHEMA else (
        (negative_need, "RECORDED_NEGATIVE_RECIPE") if value["schema"] == NEGATIVE_TASK_SCHEMA else
        (need, "RECORDED_RECIPE"))
    check(type(recorded) is dict, reason)
    source = inputs.reference(recorded["source"])
    observer_target(job["build_kind"], job["validated_target"], job["source_fingerprint"])
    check(source["path"] == job["validated_target"] and source["sha256"] == job["source_fingerprint"]
          and recorded == recipe(root, source, value, job["build_id"], recorded["toolchain"]), reason)
    return recorded
