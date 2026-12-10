"""Read-only validation of actual Main-owned BASIS_REPLAY extraction.

Receipt writers cannot supply their own declaration truth. The protected Main
SQLite job and its finalized manifest digest bind the fixed adapter output.
This is an execution boundary, not cryptographic defense against a Main/host
administrator who can replace the database and all evidence.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import basis_replay
from basis_inventory import (BasisError, asset_snapshot, canonical_hash, file_hash,
                             inside_file, inventory, read_json, read_rows)
import basis_generation as generation
import theorem_tree as bounded

ENVIRONMENT_SCHEMA = "TRUSTED_BASE_ENVIRONMENT_V1"
INSPECTION_PREFIX = "FPG_ENV_V1 "
DECLARATION_KINDS = frozenset({"definition", "theorem", "opaque", "axiom",
                             "constructor", "recursor", "inductive", "quotient"})
_BUILD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,127}$")
_HASH_FIELDS = {"elaborated_type": "type_sha256", "type_expr": "type_expr_sha256",
                "definition": "definition_sha256", "definition_expr": "definition_expr_sha256"}
_JOB_FIELDS = ("build_id", "task_id", "run_id", "build_kind", "validated_target",
               "command_origin", "source_request_id", "source_request_sha256",
               "source_fingerprint", "content_key", "content_fingerprint", "provenance_status")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BasisError(message)


def sha(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value)


def text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "ENVIRONMENT_DUPLICATE_JSON_KEY:" + key)
        result[key] = value
    return result


def _json(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise BasisError("ENVIRONMENT_MALFORMED_JSON") from exc


def _names(value: Any, label: str) -> list[str]:
    require(isinstance(value, list) and all(isinstance(name, str) and name for name in value), label)
    require(len(value) == len(set(value)), label)
    return sorted(value)


def _declaration(record: Any) -> dict[str, Any]:
    require(isinstance(record, dict), "ENVIRONMENT_DECLARATION_NOT_OBJECT")
    kind = record.get("declaration_kind")
    require(kind in DECLARATION_KINDS, "ENVIRONMENT_UNKNOWN_DECLARATION_KIND")
    status = record.get("body_status")
    require(status in {"PRESENT", "NO_BODY"}, "ENVIRONMENT_UNKNOWN_BODY_STATUS")
    for text_field, hash_field in _HASH_FIELDS.items():
        value = record.get(text_field)
        require(isinstance(value, str), "ENVIRONMENT_DECLARATION_TEXT_REQUIRED:" + text_field)
        require(record.get(hash_field) == text_hash(value),
                "ENVIRONMENT_DECLARATION_HASH_MISMATCH:" + text_field)
    require(bool(record["elaborated_type"].strip()) and bool(record["type_expr"].strip()),
            "ENVIRONMENT_DECLARATION_TYPE_EMPTY")
    if status == "PRESENT":
        require(kind in {"definition", "theorem", "opaque"}
                and bool(record["definition"].strip()) and bool(record["definition_expr"].strip()),
                "ENVIRONMENT_BODY_REQUIRED")
    else:
        require(kind not in {"definition", "theorem", "opaque"}
                and record["definition"] == "" and record["definition_expr"] == "",
                "ENVIRONMENT_UNEXPECTED_MISSING_BODY")
    require(record.get("dependencies") == _names(record.get("dependencies"),
            "ENVIRONMENT_DEPENDENCIES_MALFORMED"), "ENVIRONMENT_DEPENDENCIES_NOT_CANONICAL")
    return record


def parse_environment_output(output: str) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Independently derive type/body bindings from fixed Lean machine lines.

    Unknown markers, malformed rows, duplicates and empty output fail closed.
    Pretty-print values and raw Expr serializations are both exact bindings;
    the latter retains information hidden by notation or pretty-printing.
    """
    require(isinstance(output, str), "ENVIRONMENT_INSPECTION_OUTPUT_REQUIRED")
    declarations: dict[str, dict[str, Any]] = {}
    axioms: dict[str, list[str]] = {}
    for line in output.splitlines():
        if not line.startswith(INSPECTION_PREFIX):
            require("FPG_ENV_" not in line, "ENVIRONMENT_UNKNOWN_INSPECTION_MARKER")
            continue
        raw = _json(line[len(INSPECTION_PREFIX):])
        require(isinstance(raw, dict), "ENVIRONMENT_INSPECTION_ROW_NOT_OBJECT")
        name = raw.get("name")
        require(isinstance(name, str) and bool(name) and name not in declarations,
                "ENVIRONMENT_INSPECTION_NAME_OR_DUPLICATE")
        require(set(raw) == {"name", "declaration_kind", "elaborated_type", "type_expr",
                            "definition", "definition_expr", "body_status", "dependencies", "axioms"},
                "ENVIRONMENT_INSPECTION_FIELDS_INVALID")
        kind = raw.get("declaration_kind")
        record = {key: raw.get(key) for key in _HASH_FIELDS}
        record.update(declaration_kind=kind, body_status=raw.get("body_status"),
                      dependencies=_names(raw.get("dependencies"), "ENVIRONMENT_DEPENDENCIES_MALFORMED"))
        for text_field, hash_field in _HASH_FIELDS.items():
            require(isinstance(record[text_field], str),
                    "ENVIRONMENT_INSPECTION_TEXT_REQUIRED:" + text_field)
            record[hash_field] = text_hash(record[text_field])
        declarations[name] = _declaration(record)
        axioms[name] = _names(raw.get("axioms"), "ENVIRONMENT_INSPECTION_AXIOMS_MALFORMED")
    require(bool(declarations), "ENVIRONMENT_INSPECTION_NOT_EXECUTED_OR_EMPTY")
    return declarations, axioms


def current_snapshot(root: Path, contract: dict[str, Any]) -> dict[str, Any]:
    """Recompute authority inputs independently of a certificate or report."""
    portfolio = read_json(root, "docs/registry/base_contracts.json")
    require(isinstance(portfolio, dict) and isinstance(portfolio.get("assets"), list),
            "ENVIRONMENT_CURRENT_CONTRACTS_MALFORMED")
    matches = [item for item in portfolio["assets"] if isinstance(item, dict)
               and item.get("asset_id") == contract["asset_id"]]
    require(len(matches) == 1 and matches[0] == contract, "ENVIRONMENT_CURRENT_CONTRACT_MISMATCH")
    if generation.has_current_generation(contract):
        context = basis_replay.load_asset(root, contract["asset_id"])
        require(context["contract"] == contract, "ENVIRONMENT_CURRENT_CONTRACT_MISMATCH")
        return context["snapshot"]
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    object_id = contract.get("legacy_object_id")
    return asset_snapshot(root, contract, inventory(root),
                          {"object": objects.get(object_id, {}), "gate": gates.get(object_id, {})})


def _broker_provenance(root: Path, environment: dict[str, Any], ref: dict[str, Any],
                       contract: dict[str, Any], snapshot: dict[str, Any]) -> None:
    job = environment.get("broker_job")
    require(isinstance(job, dict), "ENVIRONMENT_MAIN_JOB_REQUIRED")
    build_id = job.get("build_id")
    require(isinstance(build_id, str) and bool(_BUILD_ID.fullmatch(build_id)),
            "ENVIRONMENT_BUILD_ID_INVALID")
    require(ref["path"] == f".coord/basis_replay/{build_id}/environment.json",
            "ENVIRONMENT_OUTSIDE_IMMUTABLE_BROKER_DIRECTORY")
    db = inside_file(root, ".coord/state.sqlite")
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
            require(row is not None, "ENVIRONMENT_UNKNOWN_BROKER_BUILD")
            require(row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0,
                    "ENVIRONMENT_BROKER_JOB_NOT_COMPLETED")
            require(bool(row["started_at"]) and bool(row["finished_at"]),
                    "ENVIRONMENT_BROKER_EXECUTION_TIMES_MISSING")
            require(row["class"] == "B2" and row["tokens"] == 0
                    and not row["worker_id"] and not row["lease_id"],
                    "ENVIRONMENT_BROKER_NOT_MAIN_ONLY")
            for field in _JOB_FIELDS:
                require(field in row.keys() and job.get(field) == row[field],
                        "ENVIRONMENT_BROKER_JOB_BINDING:" + field)
            require(job.get("command") == ["BASIS_REPLAY_V1", contract["asset_id"]]
                    and _json(row["cmd"]) == job["command"]
                    and job["build_kind"] == "BASIS_REPLAY"
                    and job["validated_target"] == contract["asset_id"]
                    and job["command_origin"] == "MAIN_CANONICAL_BUILDER"
                    and job["provenance_status"] == "MAIN_STRUCTURED_VALIDATED",
                    "ENVIRONMENT_BROKER_COMMAND_NOT_CANONICAL")
            require(job["source_fingerprint"] == snapshot["snapshot_sha256"]
                    and sha(job["source_request_sha256"])
                    and all(isinstance(job[field], str) and job[field]
                            for field in ("task_id", "run_id", "source_request_id", "content_key",
                                          "content_fingerprint")),
                    "ENVIRONMENT_BROKER_SOURCE_BINDING")
            events = list(conn.execute(
                "SELECT * FROM events WHERE event_type='BUILD_PASS' AND build_id=? ORDER BY event_id",
                (build_id,)))
            require(len(events) == 1, "ENVIRONMENT_FINALIZED_MAIN_EVENT_REQUIRED")
            event = events[0]
            payload = _json(event["payload"])
            require(isinstance(payload, dict) and event["task_id"] == job["task_id"]
                    and event["run_id"] == job["run_id"] and type(payload.get("exit_code")) is int
                    and payload["exit_code"] == 0 and payload.get("stale_input") is False,
                    "ENVIRONMENT_MAIN_EVENT_INVALID_OR_STALE")
            require(payload.get("content_key") == job["content_key"]
                    and payload.get("content_fingerprint") == job["content_fingerprint"],
                    "ENVIRONMENT_MAIN_EVENT_FINGERPRINT")
            require(payload.get("basis_environment_evidence") == ref,
                    "ENVIRONMENT_MAIN_EVENT_MANIFEST_DIGEST")
    except sqlite3.Error as exc:
        raise BasisError("ENVIRONMENT_MAIN_STATE_UNAVAILABLE_OR_MALFORMED") from exc


def validate_environment_evidence(root: Path, contract: dict[str, Any], snapshot: dict[str, Any],
                                  reference: Any) -> dict[str, Any]:
    """Validate actual extraction; do not execute processes or mutate state."""
    require(isinstance(reference, dict) and set(reference) == {"path", "sha256"}
            and isinstance(reference.get("path"), str) and sha(reference.get("sha256")),
            "ENVIRONMENT_EVIDENCE_REQUIRED")
    require(reference["path"].startswith(".coord/basis_replay/"), "ENVIRONMENT_EVIDENCE_OUTSIDE_MAIN")
    require(file_hash(root, reference["path"]) == reference["sha256"], "ENVIRONMENT_EVIDENCE_HASH")
    environment = _json(inside_file(root, reference["path"]).read_text(encoding="utf-8"))
    if generation.has_bounded_inspection(contract):
        return _validate_bounded_environment(root, contract, snapshot, reference, environment)
    if "artifact_generation" in contract:
        return _validate_generation_environment(root, contract, snapshot, reference, environment)
    require(isinstance(environment, dict) and environment.get("schema") == ENVIRONMENT_SCHEMA,
            "ENVIRONMENT_SCHEMA")
    require(environment.get("asset_id") == contract["asset_id"]
            and environment.get("contract_sha256") == canonical_hash(contract)
            and environment.get("snapshot_sha256") == snapshot["snapshot_sha256"],
            "ENVIRONMENT_IDENTITY_OR_STALE")
    require(current_snapshot(root, contract) == snapshot, "ENVIRONMENT_CURRENT_INPUTS_STALE")
    require(environment.get("execution_status") == "EXECUTED"
            and type(environment.get("exit_code")) is int and environment["exit_code"] == 0,
            "ENVIRONMENT_NOT_EXECUTED")
    require(environment.get("local_module_closure") == snapshot["local_module_closure"]
            and environment.get("checked_modules") == contract["modules"],
            "ENVIRONMENT_MODULE_SCOPE_MISMATCH")
    _broker_provenance(root, environment, reference, contract, snapshot)

    # Fixed, currently installed producer implementation and binaries. The
    # read-only context avoids certificate/report recursion.
    try:
        context = basis_replay.load_asset(root, contract["asset_id"])
        expected_toolchain = basis_replay.toolchain_identity(root)
        outdir = inside_file(root, reference["path"]).parent
        command_specs = basis_replay.expected_commands(context, outdir, expected_toolchain)
        expected_commands = {spec["role"]: spec for spec in command_specs}
        expected_source = basis_replay.inspection_source_for_contract(contract, snapshot["local_module_closure"])
        expected_key, expected_fingerprint = basis_replay.replay_fingerprint(root, contract["asset_id"])
    except (ImportError, AttributeError) as exc:
        raise BasisError("ENVIRONMENT_FIXED_ADAPTER_UNAVAILABLE") from exc
    require(environment.get("toolchain_identity") == expected_toolchain, "ENVIRONMENT_TOOLCHAIN_IDENTITY")
    require(environment["broker_job"]["content_key"] == expected_key
            and environment["broker_job"]["content_fingerprint"] == expected_fingerprint,
            "ENVIRONMENT_BROKER_CURRENT_FINGERPRINT")
    require(environment.get("adapter_sha256") == file_hash(root, "tools/coordinator/basis_replay.py")
            and environment.get("runner_sha256") == file_hash(root, "tools/coordinator/build_runner.py"),
            "ENVIRONMENT_PRODUCER_IMPLEMENTATION_STALE")
    source_ref = environment.get("inspection_source")
    require(isinstance(source_ref, dict) and set(source_ref) == {"path", "sha256"}
            and source_ref.get("path") == f".coord/basis_replay/{environment['broker_job']['build_id']}/inspect.lean"
            and sha(source_ref.get("sha256"))
            and file_hash(root, source_ref["path"]) == source_ref["sha256"]
            and inside_file(root, source_ref["path"]).read_text(encoding="utf-8") == expected_source,
            "ENVIRONMENT_FIXED_INSPECTION_SOURCE_MISMATCH")
    require(isinstance(expected_commands, dict) and bool(expected_commands),
            "ENVIRONMENT_EXPECTED_COMMANDS_UNAVAILABLE")
    raw = environment.get("raw_evidence")
    require(isinstance(raw, list) and len(raw) == len(expected_commands), "ENVIRONMENT_RAW_SCOPE_INCOMPLETE")
    logs: dict[str, str] = {}
    for record in raw:
        require(isinstance(record, dict), "ENVIRONMENT_RAW_RECORD_INVALID")
        role = record.get("role")
        require(isinstance(role, str) and role in expected_commands and role not in logs,
                "ENVIRONMENT_RAW_ROLE_INVALID")
        spec = expected_commands[role]
        require(record.get("argv") == spec["argv"], "ENVIRONMENT_RAW_COMMAND_NOT_CANONICAL")
        require(record.get("execution_status") == "EXECUTED"
                and type(record.get("exit_code")) is int and record["exit_code"] == 0,
                "ENVIRONMENT_RAW_NOT_EXECUTED")
        rel = record.get("path")
        require(isinstance(rel, str) and rel == spec["path"].relative_to(root.resolve()).as_posix()
                and sha(record.get("sha256")), "ENVIRONMENT_RAW_OUTSIDE_BROKER_DIRECTORY")
        require(file_hash(root, rel) == record["sha256"], "ENVIRONMENT_RAW_HASH_MISMATCH")
        require(inside_file(root, rel).stat().st_size > 0, "ENVIRONMENT_RAW_EMPTY")
        logs[role] = inside_file(root, rel).read_text(encoding="utf-8")
        lines = logs[role].splitlines()
        require(bool(lines) and _json(lines[0]) == {
            "schema": "BASIS_REPLAY_COMMAND_V1", "role": role,
            "argv": spec["argv"], "execution_status": "EXECUTED"},
            "ENVIRONMENT_RAW_EXECUTION_HEADER")
        require(lines[-1] == "BASIS_REPLAY_EXIT_CODE=0", "ENVIRONMENT_RAW_EXIT_STATUS")
        if role.startswith("replay:"):
            require(f"replaying {role[7:]} with --fresh" in logs[role],
                    "ENVIRONMENT_REPLAY_TARGET_NOT_EXECUTED")
    require(set(logs) == set(expected_commands) and "inspection" in logs,
            "ENVIRONMENT_RAW_SCOPE_INCOMPLETE")
    declarations, axioms = parse_environment_output(logs["inspection"])
    require(set(contract["declarations"]) <= set(declarations), "ENVIRONMENT_EXPORTED_DECLARATIONS_MISSING")
    require(environment.get("declarations") == declarations, "ENVIRONMENT_DECLARATIONS_NOT_ACTUAL_OUTPUT")
    require(environment.get("axioms_by_declaration") == axioms, "ENVIRONMENT_AXIOMS_NOT_ACTUAL_OUTPUT")
    return environment


def parse_generation_environment_output(raw: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Independent consumer decoding of generation rows from the actual raw log."""
    declarations, axioms = {}, {}
    resolver = None
    fields = {"name", "declaration_kind", "declaring_module", "elaborated_type", "type_expr",
              "definition", "definition_expr", "body_status", "type_dependencies", "body_dependencies",
              "body_dependency_status", "dependencies", "axioms"}
    for line in raw.splitlines():
        if line.startswith(generation.RESOLVER_PREFIX):
            require(resolver is None, "GENERATION_DUPLICATE_RESOLVER")
            resolver = _json(line[len(generation.RESOLVER_PREFIX):])
            continue
        if not line.startswith(generation.ENV_PREFIX):
            require(not line.startswith(("FPG_ENV_", "FPG_RESOLVER_")), "GENERATION_MIXED_SCHEMA")
            continue
        row = _json(line[len(generation.ENV_PREFIX):])
        require(isinstance(row, dict) and set(row) == fields, "GENERATION_WIRE_FIELDS")
        name = row.pop("name")
        require(isinstance(name, str) and bool(name) and name not in declarations, "GENERATION_DECLARATION_NAME")
        origin = row.get("declaring_module")
        require(isinstance(origin, str) and bool(origin), "GENERATION_DECLARATION_ORIGIN")
        axioms[name] = _names(row.pop("axioms"), "GENERATION_AXIOMS")
        for key in ("dependencies", "type_dependencies", "body_dependencies"):
            row[key] = _names(row[key], "GENERATION_" + key.upper())
        require(row["dependencies"] == sorted(set(row["type_dependencies"]) | set(row["body_dependencies"])),
                "GENERATION_DEPENDENCY_UNION")
        require(row["body_status"] == "PRESENT" or row["body_dependencies"] == [], "GENERATION_NO_BODY_DEPENDENCIES")
        require(row["body_dependency_status"] == ("RECORDED" if row["body_dependencies"] else "NONE"),
                "GENERATION_BODY_DEPENDENCY_STATUS")
        for text_field, hash_field in _HASH_FIELDS.items():
            require(isinstance(row[text_field], str), "GENERATION_TEXT_FIELD")
            row[hash_field] = text_hash(row[text_field])
        declarations[name] = _declaration(row)
    require(bool(declarations) and isinstance(resolver, dict), "GENERATION_OUTPUT_INCOMPLETE")
    return declarations, axioms, resolver


def _validate_generation_environment(root: Path, contract: dict, snapshot: dict,
                                     reference: dict, environment: Any) -> dict:
    require(isinstance(environment, dict) and environment.get("schema") == generation.ENV_SCHEMA,
            "GENERATION_SCHEMA_REQUIRED")
    # Current exact contract equality is required; a malformed present descriptor
    # cannot fall through to the ordinary environment schema.
    generation.descriptor(contract, snapshot["local_module_closure"])
    require(current_snapshot(root, contract) == snapshot, "GENERATION_CURRENT_SNAPSHOT")
    _broker_provenance(root, environment, reference, contract, snapshot)
    context = basis_replay.load_asset(root, contract["asset_id"])
    require(context["contract"] == contract and context["snapshot"] == snapshot, "GENERATION_CURRENT_CONTRACT")
    identity = basis_replay.toolchain_identity(root)
    raw, inputs = basis_replay.validate_common(root, context, environment, environment["broker_job"], identity)
    declarations, axioms, resolver = parse_generation_environment_output(raw)
    generation.validate_declaration_scope(inputs, declarations, axioms)
    limits = generation.validate_resolver(root, inputs, resolver)
    require(environment.get("declarations") == declarations
            and environment.get("axioms_by_declaration") == axioms
            and environment.get("resolver_observation") == resolver
            and environment.get("resolver_limits") == limits, "GENERATION_EXTRACTION_MISMATCH")
    return environment


def parse_bounded_environment_output(raw: str, *, expected_exports: list[str],
                                      expected_scope: list[str], limits: dict) -> dict:
    """Consumer parses actual native rows; no legacy text/body normalization."""
    return bounded.parse_output(raw, expected_exports=expected_exports,
                                expected_scope=expected_scope, limits=limits)


def _validate_bounded_environment(root: Path, contract: dict, snapshot: dict,
                                  reference: dict, environment: Any) -> dict:
    require(isinstance(environment, dict) and environment.get("schema") == generation.BOUNDED_ENV_SCHEMA,
            "BOUNDED_ENVIRONMENT_SCHEMA_REQUIRED")
    generation.bounded_policy(contract)
    generation.descriptor(contract, snapshot["local_module_closure"])
    require(current_snapshot(root, contract) == snapshot, "BOUNDED_CURRENT_SNAPSHOT")
    _broker_provenance(root, environment, reference, contract, snapshot)
    context = basis_replay.load_asset(root, contract["asset_id"])
    require(context["contract"] == contract and context["snapshot"] == snapshot, "BOUNDED_CURRENT_CONTRACT")
    identity = basis_replay.toolchain_identity(root)
    raw, inputs = basis_replay.validate_common(root, context, environment, environment["broker_job"], identity)
    observation = parse_bounded_environment_output(raw,
        expected_exports=inputs["query"]["declarations"], expected_scope=inputs["local_module_closure"],
        limits=inputs["bounded_policy"]["limits"])
    derived = generation.bind_bounded_observation(root, inputs, observation)
    require(all(environment.get(key) == value for key, value in derived.items()),
            "BOUNDED_EXTRACTION_MISMATCH")
    # This is a qualified extraction receipt, not an ARCH2 fresh-kernel
    # certificate or independent mathematical/source acceptance.
    return environment
