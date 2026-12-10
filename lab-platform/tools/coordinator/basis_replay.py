"""Main-only finite basis environment replay under the existing Build Broker.

The runner accepts a contracted asset identity, never shell/argv or Lean text.
It reads the admitted job, uses the pinned binaries, builds exact modules, then
inspects checked constants and runs leanchecker --fresh on each exact module.
These observations do not adjudicate mathematical/source semantics.
"""
from __future__ import annotations
import arch2_external_inputs as external_inputs
import arch2_external_evidence as external_evidence

from basis_inventory import REPLAY_KIND, REPLAY_TAG, ENV_ROOT, JOB_FIELDS, bytes_hash, toolchain_identity, broker_job, replay_output_dir, _GENERATION_INSPECT_TEMPLATE
from datetime import datetime, timezone
import fresh_artifact as fresh
import fresh_full_tree as tree
import basis_generation as generation

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from basis_inventory import (BasisError, asset_snapshot, canonical_hash, file_hash,
                             inside_file, inventory, read_json, read_rows)
import basis_generation as bounded_generation
import theorem_tree as bounded
import arch2_replay_settlement as full_route

FULL_ARCH2_TARGET = "R9_ARCH2_FULL_ENVIRONMENT_V1"
FULL_ARCH2_PURPOSE = "FULL_ARCH2_ENVIRONMENT_INVENTORY_V1"
EXTERNAL_CAUSAL_TARGET = "R9_ARCH2_EXTERNAL_CAUSAL_PRODUCTION_V1"
ENV_SCHEMA = "TRUSTED_BASE_ENVIRONMENT_V1"
ENV_PREFIX = "FPG_ENV_V1 "
PORTFOLIO = "docs/registry/base_contracts.json"
ASSET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\Z")
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
# Plain declaration subset from pinned Lean; import/module names remain ASCII.
DECLARATION_NAME_RE = re.compile(r"[A-Za-z_π][A-Za-z_0-9'π]*(?:\.[A-Za-z_π][A-Za-z_0-9'π]*)*\Z")
KINDS = frozenset({"definition", "theorem", "opaque", "axiom", "constructor",
                   "recursor", "inductive", "quotient"})




import arch2_replay_settlement as _static_arch2_replay_settlement


def load_asset(root: Path, asset_id: str) -> dict[str, Any]:
    """Return the same current snapshot as the portfolio, without certificate logic."""
    if asset_id == EXTERNAL_CAUSAL_TARGET:
        return external_inputs.external_broker_context(root, asset_id)
    if asset_id == FULL_ARCH2_TARGET:
        return full_route.load_broker_context(root, asset_id)
    if not isinstance(asset_id, str) or not ASSET_RE.fullmatch(asset_id):
        raise BasisError("BASIS_REPLAY_ASSET_GRAMMAR_INVALID")
    value = read_json(root, PORTFOLIO)
    if not isinstance(value, dict) or not isinstance(value.get("assets"), list):
        raise BasisError("BASIS_REPLAY_PORTFOLIO_INVALID")
    contracts = value["assets"]
    if any(not isinstance(c, dict) or not isinstance(c.get("asset_id"), str) for c in contracts):
        raise BasisError("BASIS_REPLAY_CONTRACT_INVALID")
    ids = [c["asset_id"] for c in contracts]
    if len(ids) != len(set(ids)):
        raise BasisError("BASIS_REPLAY_DUPLICATE_ASSET")
    found = [c for c in contracts if c["asset_id"] == asset_id]
    if not found:
        raise BasisError("BASIS_REPLAY_UNKNOWN_ASSET")
    contract = found[0]
    for key in ("modules", "declarations"):
        names = contract.get(key)
        pattern = DECLARATION_NAME_RE if key == "declarations" else NAME_RE
        if (not isinstance(names, list) or not names or len(names) != len(set(names))
                or any(not isinstance(n, str) or not pattern.fullmatch(n) for n in names)):
            raise BasisError(f"BASIS_REPLAY_CONTRACT_{key.upper()}_INVALID")
    inv = (generation.current_generation_inventory(root, contract)
           if generation.has_current_generation(contract) else inventory(root))
    for module in contract["modules"]:
        if module not in inv["modules"]:
            raise BasisError("BASIS_REPLAY_MODULE_NOT_PRODUCTION")
    oid = contract.get("legacy_object_id")
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    bound = {"object": objects.get(oid, {}), "gate": gates.get(oid, {})}
    snapshot = asset_snapshot(root, contract, inv, bound)
    return {"asset_id": asset_id, "contract": contract, "snapshot": snapshot}


def validate_replay_target(root: Path, target: str) -> tuple[bool, str, str, Path | None]:
    try:
        if target == EXTERNAL_CAUSAL_TARGET:
            external_inputs.external_broker_context(root, target)
            return True, "", target, inside_file(root, external_inputs.EXTERNAL_ROUTE_INDEX)
        if target == FULL_ARCH2_TARGET:
            full_route = _static_arch2_replay_settlement
            full_route.load_broker_context(root, target)
            return True, "", target, inside_file(root, full_route.ROUTE_INDEX)
        load_asset(root, target)
        return True, "", target, inside_file(root, PORTFOLIO)
    except (BasisError, OSError, TypeError, ValueError) as exc:
        return False, str(exc), "", None




def replay_fingerprint(root: Path, asset_id: str) -> tuple[str, str]:
    if asset_id == EXTERNAL_CAUSAL_TARGET:
        return external_inputs.external_replay_fingerprint(root, asset_id)
    if asset_id == FULL_ARCH2_TARGET:
        return full_route.full_replay_fingerprint(root, asset_id)
    context = load_asset(root, asset_id)
    payload = {"class": "B2", "target": asset_id, "argv": [REPLAY_TAG, asset_id],
               "basis_snapshot": context["snapshot"], "toolchain_identity": toolchain_identity(root),
               "adapter_sha256": file_hash(root, "tools/coordinator/basis_replay.py"),
               "runner_sha256": file_hash(root, "tools/coordinator/build_runner.py")}
    if "artifact_generation" in context["contract"]:
        payload["generation_inputs"] = generation_inputs(root, context)
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return canonical_hash(payload), raw


def replay_source_fingerprint(root: Path, asset_id: str) -> str:
    return load_asset(root, asset_id)["snapshot"]["snapshot_sha256"]


_INSPECT_TEMPLATE = r'''
import Lean
open Lean Elab Command Meta
set_option pp.all true
set_option pp.universes true
set_option pp.fullNames true
set_option pp.maxSteps 1000000
run_cmd liftTermElabM do
  let env := (← getEnv).setExporting false
  let exports : Array Name := __EXPORTS__
  let scope : Array Name := __SCOPE__
  let mut todo := exports
  let mut seen : NameSet := {}
  while !todo.isEmpty do
    let name := todo.back!
    todo := todo.pop
    if seen.contains name then continue
    seen := seen.insert name
    let some ci := env.checked.get.find? name | throwError "missing checked constant {name}"
    let body := ci.value? (allowOpaque := true)
    let kind := match ci with
      | .defnInfo _ => "definition"
      | .thmInfo _ => "theorem"
      | .opaqueInfo _ => "opaque"
      | .axiomInfo _ => "axiom"
      | .ctorInfo _ => "constructor"
      | .recInfo _ => "recursor"
      | .inductInfo _ => "inductive"
      | .quotInfo _ => "quotient"
    let mut deps : NameSet := {}
    for dep in ci.type.getUsedConstants do deps := deps.insert dep
    if let some value := body then
      for dep in value.getUsedConstants do deps := deps.insert dep
    let ordered := deps.toArray.qsort Name.lt
    for dep in ordered do
      if let some idx := env.getModuleIdxFor? dep then
        if scope.contains env.header.moduleNames[idx.toNat]! then todo := todo.push dep
    if exports.contains name || kind == "definition" || kind == "opaque" then
      let typ := (← ppExpr ci.type).pretty
      let val ← match body with
        | some value => pure (← ppExpr value).pretty
        | none => pure ""
      let expr := body.map reprStr |>.getD ""
      let axioms ← collectAxioms name
      let strings := fun (xs : Array Name) => Json.arr (xs.map fun n => toJson n.toString)
      let record := Json.mkObj [
        ("name", toJson name.toString), ("declaration_kind", toJson kind),
        ("elaborated_type", toJson typ), ("type_expr", toJson (reprStr ci.type)),
        ("definition", toJson val), ("definition_expr", toJson expr),
        ("body_status", toJson (if body.isSome then "PRESENT" else "NO_BODY")),
        ("dependencies", strings ordered), ("axioms", strings axioms)]
      IO.println ("FPG_ENV_V1 " ++ record.compress)
'''


def inspection_source_for_contract(contract: dict[str, Any], local_module_closure: list[str]) -> str:
    # Validate roles before emitting literal imports or Lean string values.
    bounded_generation.names(contract.get("modules"))
    bounded_generation.names(local_module_closure)
    bounded_generation.query_names(contract)
    if bounded_generation.has_bounded_inspection(contract):
        return bounded_generation.bounded_source(contract, local_module_closure)
    if "artifact_generation" in contract:
        generation.descriptor(contract, local_module_closure)
        exports = generation.query_names(contract)
        def generation_names(items):
            return "#[" + ", ".join(json.dumps(n, ensure_ascii=False) + ".toName" for n in items) + "]"
        imports = "\n".join("import " + m for m in contract["modules"])
        return imports + "\n" + _GENERATION_INSPECT_TEMPLATE.replace("__EXPORTS__", generation_names(exports)).replace(
            "__SCOPE__", generation_names(local_module_closure))
    def names(items: list[str]) -> str:
        return "#[" + ", ".join(json.dumps(n, ensure_ascii=False) + ".toName" for n in items) + "]"
    imports = "\n".join("import " + m for m in contract["modules"])
    return imports + "\n" + _INSPECT_TEMPLATE.replace("__EXPORTS__", names(contract["declarations"])).replace(
        "__SCOPE__", names(local_module_closure))


def parse_inspection(raw: str, required_declarations: list[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parse only checked machine lines and derive hashes from their actual bytes."""
    declarations, axioms = {}, {}
    fields = {"name", "declaration_kind", "elaborated_type", "type_expr", "definition",
              "definition_expr", "body_status", "dependencies", "axioms"}
    for line in raw.splitlines():
        if not line.startswith(ENV_PREFIX):
            continue
        try:
            row = json.loads(line[len(ENV_PREFIX):])
        except json.JSONDecodeError as exc:
            raise BasisError("BASIS_REPLAY_INSPECTION_JSON_INVALID") from exc
        if not isinstance(row, dict) or set(row) != fields:
            raise BasisError("BASIS_REPLAY_INSPECTION_FIELDS_INVALID")
        name = row["name"]
        if not isinstance(name, str) or not name or name in declarations:
            raise BasisError("BASIS_REPLAY_INSPECTION_NAME_INVALID_OR_DUPLICATE")
        if row["declaration_kind"] not in KINDS or row["body_status"] not in {"PRESENT", "NO_BODY"}:
            raise BasisError("BASIS_REPLAY_INSPECTION_KIND_INVALID")
        for key in ("elaborated_type", "type_expr", "definition", "definition_expr"):
            if not isinstance(row[key], str) or (key in {"elaborated_type", "type_expr"} and not row[key]):
                raise BasisError("BASIS_REPLAY_INSPECTION_TEXT_INVALID")
        present = row["body_status"] == "PRESENT"
        if present != bool(row["definition"]) or present != bool(row["definition_expr"]):
            raise BasisError("BASIS_REPLAY_INSPECTION_BODY_INVALID")
        if (row["declaration_kind"] in {"definition", "theorem", "opaque"}) != present:
            raise BasisError("BASIS_REPLAY_INSPECTION_BODY_KIND_MISMATCH")
        for key in ("dependencies", "axioms"):
            if not isinstance(row[key], list) or any(not isinstance(n, str) or not n for n in row[key]):
                raise BasisError("BASIS_REPLAY_INSPECTION_NAMES_INVALID")
            if len(row[key]) != len(set(row[key])):
                raise BasisError("BASIS_REPLAY_INSPECTION_NAMES_DUPLICATE")
        axioms[name] = sorted(row.pop("axioms"))
        row.pop("name")
        row["dependencies"] = sorted(row["dependencies"])
        for key, out in (("elaborated_type", "type_sha256"), ("type_expr", "type_expr_sha256"),
                         ("definition", "definition_sha256"), ("definition_expr", "definition_expr_sha256")):
            row[out] = bytes_hash(row[key].encode("utf-8"))
        declarations[name] = row
    if not set(required_declarations) <= set(declarations):
        raise BasisError("BASIS_REPLAY_INSPECTION_EXPORT_MISSING")
    return declarations, axioms


def expected_commands(context: dict[str, Any], output_dir: Path, identity: dict[str, Any]) -> list[dict[str, Any]]:
    if "artifact_generation" in context["contract"]:
        root = output_dir.parents[2]
        generation.require(output_dir == replay_output_dir(root, output_dir.name), "OUTPUT_DIRECTORY")
        return generation.expected_commands(root, context, output_dir, identity)
    lake = identity["tools"]["lake"]["path"]
    lean = identity["tools"]["lean"]["path"]
    checker = identity["tools"]["leanchecker"]["path"]
    commands = []
    modules = context["contract"]["modules"]
    for i, module in enumerate(modules):
        commands.append({"role": "build:" + module, "argv": [lake, "build", module],
                         "path": output_dir / f"build-{i}.log"})
    commands.append({"role": "inspection", "argv": [lake, "env", lean, str(output_dir / "inspect.lean")],
                     "path": output_dir / "inspection.log"})
    for i, module in enumerate(modules):
        commands.append({"role": "replay:" + module,
                         "argv": [lake, "env", checker, "--fresh", "--verbose", module],
                         "path": output_dir / f"replay-{i}.log"})
    return commands










def validate_replay_result(root: Path, row: Any) -> dict[str, str]:
    """Main finalization checks actual result bytes, then binds their hash in its event."""
    if row["validated_target"] == EXTERNAL_CAUSAL_TARGET:
        return external_evidence.validate_external_running_result(root, row)
    if row["validated_target"] == FULL_ARCH2_TARGET:
        return full_route.validate_running_broker_result(root, row)
    asset = str(row["validated_target"])
    context = load_asset(root, asset)
    output = replay_output_dir(root, str(row["build_id"]))
    rel = (output / "environment.json").relative_to(root).as_posix()
    if "artifact_generation" in context["contract"]:
        result = generation.unique_json(inside_file(root, rel).read_text(encoding="utf-8"))
        raw, inputs = validate_common(root, context, result, broker_job(row), toolchain_identity(root))
        if generation.has_bounded_inspection(context["contract"]):
            # validate_common rederives and binds the complete bounded output.
            return {"path": rel, "sha256": file_hash(root, rel)}
        declarations, axioms, resolver = parse_generation_inspection(raw, generation.query_names(context["contract"]))
        generation.validate_declaration_scope(inputs, declarations, axioms)
        limits = generation.validate_resolver(root, inputs, resolver)
        generation.require(result.get("declarations") == declarations and result.get("axioms_by_declaration") == axioms
                           and result.get("resolver_observation") == resolver and result.get("resolver_limits") == limits,
                           "ENVIRONMENT_EXTRACTION")
        return {"path": rel, "sha256": file_hash(root, rel)}
    result = read_json(root, rel)
    if not isinstance(result, dict) or result.get("schema") != ENV_SCHEMA:
        raise BasisError("BASIS_REPLAY_ENVIRONMENT_INVALID")
    if result.get("execution_status") != "EXECUTED" or type(result.get("exit_code")) is not int or result["exit_code"] != 0:
        raise BasisError("BASIS_REPLAY_NOT_EXECUTED")
    if result.get("broker_job") != broker_job(row) or result.get("asset_id") != asset:
        raise BasisError("BASIS_REPLAY_ENVIRONMENT_JOB_MISMATCH")
    snap = context["snapshot"]
    for field in ("contract_sha256", "snapshot_sha256", "local_module_closure"):
        if result.get(field) != snap[field]:
            raise BasisError("BASIS_REPLAY_ENVIRONMENT_STALE")
    identity = toolchain_identity(root)
    if result.get("toolchain_identity") != identity:
        raise BasisError("BASIS_REPLAY_ENVIRONMENT_TOOLCHAIN_MISMATCH")
    commands = expected_commands(context, output, identity)
    raw = result.get("raw_evidence")
    if not isinstance(raw, list) or len(raw) != len(commands):
        raise BasisError("BASIS_REPLAY_ENVIRONMENT_RAW_SCOPE_INVALID")
    for ref, spec in zip(raw, commands):
        expected = {"role": spec["role"], "argv": spec["argv"], "path": spec["path"].relative_to(root).as_posix(),
                    "sha256": bytes_hash(spec["path"].read_bytes()), "execution_status": "EXECUTED", "exit_code": 0}
        if ref != expected:
            raise BasisError("BASIS_REPLAY_ENVIRONMENT_RAW_MISMATCH")
        text = inside_file(root, ref["path"]).read_text(encoding="utf-8")
        first = json.loads(text.splitlines()[0])
        if first != {"schema": "BASIS_REPLAY_COMMAND_V1", "role": spec["role"], "argv": spec["argv"], "execution_status": "EXECUTED"}:
            raise BasisError("BASIS_REPLAY_ENVIRONMENT_COMMAND_MISMATCH")
        if not text.rstrip().endswith("BASIS_REPLAY_EXIT_CODE=0"):
            raise BasisError("BASIS_REPLAY_ENVIRONMENT_EXIT_MISSING")
    source = inspection_source_for_contract(context["contract"], snap["local_module_closure"])
    source_rel = (output / "inspect.lean").relative_to(root).as_posix()
    if inside_file(root, source_rel).read_text(encoding="utf-8") != source:
        raise BasisError("BASIS_REPLAY_INSPECTION_SOURCE_MISMATCH")
    declarations, axioms = parse_inspection((output / "inspection.log").read_text(encoding="utf-8"), context["contract"]["declarations"])
    if result.get("declarations") != declarations or result.get("axioms_by_declaration") != axioms:
        raise BasisError("BASIS_REPLAY_ENVIRONMENT_EXTRACTION_MISMATCH")
    return {"path": rel, "sha256": file_hash(root, rel)}





def parse_generation_inspection(raw: str, required_declarations: list[str]) -> tuple[dict, dict, dict]:
    """Producer decoder for the new version. Consumer has a separate decoder."""
    declarations, axioms = {}, {}
    resolver = None
    fields = {"name", "declaration_kind", "declaring_module", "elaborated_type", "type_expr",
              "definition", "definition_expr", "body_status", "type_dependencies", "body_dependencies",
              "body_dependency_status", "dependencies", "axioms"}
    for line in raw.splitlines():
        if line.startswith(generation.RESOLVER_PREFIX):
            generation.require(resolver is None, "INSPECTION_DUPLICATE_RESOLVER")
            resolver = generation.unique_json(line[len(generation.RESOLVER_PREFIX):])
            continue
        if not line.startswith(generation.ENV_PREFIX):
            generation.require(not line.startswith(("FPG_ENV_", "FPG_RESOLVER_")), "INSPECTION_MIXED_SCHEMA")
            continue
        row = generation.unique_json(line[len(generation.ENV_PREFIX):])
        generation.require(isinstance(row, dict) and set(row) == fields, "INSPECTION_FIELDS")
        name = row["name"]
        generation.require(isinstance(name, str) and bool(name) and name not in declarations, "INSPECTION_NAME")
        generation.require(row["declaration_kind"] in KINDS and row["body_status"] in {"PRESENT", "NO_BODY"}
                           and isinstance(row["declaring_module"], str) and bool(row["declaring_module"]), "INSPECTION_KIND_OR_ORIGIN")
        for key in ("elaborated_type", "type_expr", "definition", "definition_expr"):
            generation.require(isinstance(row[key], str)
                               and (key not in {"elaborated_type", "type_expr"} or bool(row[key].strip())), "INSPECTION_TEXT")
        present = row["body_status"] == "PRESENT"
        generation.require(present == bool(row["definition"].strip()) == bool(row["definition_expr"].strip())
                           and (present or (row["definition"] == "" and row["definition_expr"] == ""))
                           and present == (row["declaration_kind"] in {"definition", "theorem", "opaque"}), "INSPECTION_BODY")
        for key in ("type_dependencies", "body_dependencies", "dependencies", "axioms"):
            value = row[key]
            generation.require(isinstance(value, list) and all(isinstance(x, str) and bool(x) for x in value)
                               and len(value) == len(set(value)), "INSPECTION_DEPENDENCY_LIST")
            row[key] = sorted(value)
        generation.require(row["dependencies"] == sorted(set(row["type_dependencies"]) | set(row["body_dependencies"]))
                           and (present or not row["body_dependencies"])
                           and row["body_dependency_status"] == ("RECORDED" if row["body_dependencies"] else "NONE"),
                           "INSPECTION_TYPE_BODY_DEPENDENCIES")
        axioms[name] = row.pop("axioms")
        row.pop("name")
        for key, out in (("elaborated_type", "type_sha256"), ("type_expr", "type_expr_sha256"),
                         ("definition", "definition_sha256"), ("definition_expr", "definition_expr_sha256")):
            row[out] = bytes_hash(row[key].encode("utf-8"))
        declarations[name] = row
    generation.require(set(required_declarations) <= set(declarations), "INSPECTION_QUERY_MISSING")
    generation.require(isinstance(resolver, dict), "INSPECTION_RESOLVER_MISSING")
    return declarations, axioms, resolver


def parse_bounded_inspection(raw: str, *, expected_exports: list[str],
                             expected_scope: list[str], limits: dict) -> dict:
    """Explicit new wire reader; the legacy body-text reader is unchanged."""
    return bounded.parse_output(raw, expected_exports=expected_exports,
                                expected_scope=expected_scope, limits=limits)


def generation_inputs(root: Path, context: dict) -> dict:
    root = root.resolve()
    generation.require(isinstance(context, dict) and isinstance(context.get("asset_id"), str), "CONTEXT_SHAPE")
    current_context = load_asset(root, context["asset_id"])
    generation.require(context.get("contract") == current_context["contract"]
            and context.get("snapshot") == current_context["snapshot"], "CONTEXT_CURRENT_MISMATCH")
    context = current_context
    scope = context["snapshot"]["local_module_closure"]
    generation.require(isinstance(scope, list) and scope == sorted(set(scope)) and bool(scope), "LOCAL_SCOPE")
    desc = generation.descriptor(context["contract"], scope)
    generation.require(desc["schema"] not in generation.CURRENT_LEAF_DESCRIPTOR_SCHEMAS,
            "CURRENT_LEAF_REQUIRES_EXPLICIT_BOUNDED_LINEAGE_NOT_HISTORICAL_GENERATION_REPLAY")
    producer_record = generation.accepted_producer(root, desc)
    recovery = desc["schema"] == generation.RECOVERY_DESCRIPTOR_SCHEMA
    prepared, original = producer_record["prepared"], producer_record["last"]["output_observation"]
    locator = producer_record["artifact_prepared"] if recovery else prepared
    producer_inputs = producer_record["current_inputs"] if recovery else prepared["inputs_before"]
    origin = generation.artifact_build_id(desc)
    generation.require(locator["broker_job"]["build_id"] == origin, "ARTIFACT_LOCATOR_IDENTITY")
    all_local = {x["module"] for x in producer_inputs["sources"]}
    generation.require(set(scope) <= all_local, "LOCAL_SCOPE_OUTSIDE_PRODUCER")
    observed = tree.observe_tree_outputs(root, locator, scope)
    generation.require(observed.get("errors") == [], "LOCAL_OUTPUT_OBSERVATION")
    generation.require(observed["modules"] == {m: original["modules"][m] for m in scope}
            and canonical_hash(observed["modules"]) == desc["local_output_groups_sha256"], "LOCAL_OUTPUT_GROUP_CHANGED")
    local, external = [], []
    for selection in observed["selected_import_artifacts_deduplicated"]:
        if selection["module"] in all_local:
            generation.require(selection["module"] in scope, "SELECTED_LOCAL_OUTSIDE_CLOSURE")
            path = generation.selection_path(root, selection["path"])
            paths = tree.module_output_paths(root, origin, selection["module"])
            generation.require(path in {paths[x] for x in ("olean", "olean.server", "olean.private", "ir", "ir.sig")},
                    "SELECTED_LOCAL_WRONG_GENERATION")
            local.append({"selection": selection, "binding": fresh._binding(root, path, nonempty=True)})
        else:
            external.append(selection)
    external = generation._selected_bindings(root, external, desc["selected_external_artifacts"], libraries=False)
    libraries = generation._selected_bindings(root, observed["selected_libraries_deduplicated"], desc["selected_libraries"], libraries=True)
    replay_tools = toolchain_identity(root)
    producer_tools = producer_inputs["toolchain"]
    generation.require(replay_tools.get("pinned") == producer_tools.get("pinned")
            and all({k: replay_tools["tools"][name][k] for k in ("path", "sha256")}
                    == {k: producer_tools["tools"][name][k] for k in ("path", "sha256")}
                    for name in ("lake", "lean")), "REPLAY_TOOLCHAIN_DIFFERS_FROM_PRODUCER")
    result = {"schema": generation.RECOVERY_INPUT_SCHEMA if recovery else generation.INPUT_SCHEMA, "descriptor_sha256": canonical_hash(desc),
            "producer": producer_record["anchor"], "derived_config": producer_record["derived_config"],
            "query": {"modules": context["contract"]["modules"], "declarations": generation.query_names(context["contract"]),
                      "declaration_origins": desc["declaration_origins"]},
            "local_module_closure": scope, "local_output_groups": observed["modules"],
            "selected_local_artifacts": local, "selected_external_artifacts": external,
            "selected_libraries": libraries, "implementation_bindings": generation.implementation_bindings(root, recovery=recovery),
            "replay_toolchain_identity": replay_tools,
            "effective_input_qualification": generation.LIMIT, "historical_file_access_attestation": False,
            "external_source_artifact_bridge": False, **generation.FLAGS}
    return (generation._bounded_inputs(root, context, result, producer_inputs)
            if generation.has_bounded_inspection(context["contract"]) else result)

def validate_common(root: Path, context: dict, environment: dict, job: dict, tools: dict) -> tuple[str, dict]:
    """Shared receipt/argv/input checks; callers independently parse actual Lean rows."""
    if generation.has_bounded_inspection(context["contract"]):
        return _validate_bounded_common(root, context, environment, job, tools)
    root = root.resolve()
    contract, snapshot = context["contract"], context["snapshot"]
    inputs = generation_inputs(root, context)
    generation.require(isinstance(environment, dict) and environment.get("schema") == generation.ENV_SCHEMA
            and environment.get("asset_id") == context["asset_id"]
            and environment.get("contract_sha256") == canonical_hash(contract)
            and environment.get("snapshot_sha256") == snapshot["snapshot_sha256"]
            and environment.get("local_module_closure") == snapshot["local_module_closure"]
            and environment.get("checked_modules") == contract["modules"]
            and environment.get("checked_declarations") == generation.query_names(contract)
            and environment.get("generation_descriptor") == contract[generation.DESCRIPTOR_FIELD]
            and environment.get("generation_inputs") == inputs
            and environment.get("implementation_bindings") == inputs["implementation_bindings"]
            and environment.get("toolchain_identity") == tools
            and environment.get("broker_job") == job
            and environment.get("execution_status") == "EXECUTED"
            and type(environment.get("exit_code")) is int and environment["exit_code"] == 0,
            "ENVIRONMENT_IDENTITY_OR_INPUTS")
    generation.require(all(environment.get(k) is v for k, v in generation.FLAGS.items())
            and environment.get("effective_input_qualification") == generation.LIMIT
            and environment.get("historical_file_access_attestation") is False
            and environment.get("external_source_artifact_bridge") is False
            and environment.get("proof_body_use_qualification") == "UNPAID_REQUIRES_INDEPENDENT_SEMANTIC_REVIEW",
            "ENVIRONMENT_LIMITS")
    generation.require(environment.get("adapter_sha256") == file_hash(root, "tools/coordinator/basis_replay.py")
            and environment.get("runner_sha256") == file_hash(root, "tools/coordinator/build_runner.py"),
            "ENVIRONMENT_ADAPTER_BYTES")
    key, fingerprint = replay_fingerprint(root, context["asset_id"])
    generation.require(job.get("content_key") == key and job.get("content_fingerprint") == fingerprint
            and job.get("source_fingerprint") == snapshot["snapshot_sha256"], "ENVIRONMENT_FINGERPRINT")
    out = replay_output_dir(root, job["build_id"])
    source_path = out / "inspect.lean"
    source = inspection_source_for_contract(contract, snapshot["local_module_closure"])
    generation.require(environment.get("inspection_source") == {
        "path": source_path.relative_to(root).as_posix(), "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()}
        and fresh._read_regular(source_path).decode("utf-8") == source, "ENVIRONMENT_INSPECTION_SOURCE")
    specs = generation.expected_commands(root, context, out, tools)
    raw = environment.get("raw_evidence")
    generation.require(isinstance(raw, list) and len(raw) == len(specs), "ENVIRONMENT_RAW_COUNT")
    fresh._plain_path(root / ".coord/state.sqlite")
    conn = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        generation.require(row is not None and broker_job(row) == job
                and type(row["pid"]) is int and row["pid"] > 0, "REPLAY_SUPERVISOR_ROW")
        supervisor = row["pid"]
    finally:
        conn.close()
    inspection = None
    previous_end = None
    for spec, reference in zip(specs, raw):
        text = generation.validate_command(root, spec, reference, canonical_hash(inputs))
        meta = fresh._json_file(spec["path"].with_suffix(".process.json"))
        generation.require(meta["supervisor_pid"] == supervisor, "COMMAND_SUPERVISOR_BRIDGE")
        start = datetime.fromisoformat(meta["child_start_observed_before_utc"])
        generation.require(previous_end is None or previous_end <= start, "COMMAND_SEQUENCE_OVERLAP")
        previous_end = datetime.fromisoformat(meta["finished_at_utc"])
        if spec["role"] == "inspection":
            inspection = text
    generation.require(isinstance(inspection, str), "INSPECTION_LOG_MISSING")
    return inspection, inputs


def _validate_bounded_common(root: Path, context: dict, environment: dict,
                             job: dict, tools: dict) -> tuple[str, dict]:
    """Reuse the exact original command/handle receipts without claiming replay."""
    root = root.resolve()
    contract, snapshot = context["contract"], context["snapshot"]
    inputs = generation_inputs(root, context)
    generation.require(isinstance(environment, dict) and environment.get("schema") == generation.BOUNDED_ENV_SCHEMA
            and environment.get("asset_id") == context["asset_id"]
            and environment.get("contract_sha256") == canonical_hash(contract)
            and environment.get("snapshot_sha256") == snapshot["snapshot_sha256"]
            and environment.get("local_module_closure") == snapshot["local_module_closure"]
            and environment.get("checked_modules") == contract["modules"]
            and environment.get("checked_declarations") == generation.query_names(contract)
            and environment.get("generation_descriptor") == contract[generation.DESCRIPTOR_FIELD]
            and environment.get("generation_inputs") == inputs
            and environment.get("implementation_bindings") == inputs["implementation_bindings"]
            and environment.get("toolchain_identity") == tools
            and environment.get("broker_job") == job
            and environment.get("execution_status") == "EXECUTED"
            and type(environment.get("exit_code")) is int and environment["exit_code"] == 0,
            "BOUNDED_ENVIRONMENT_IDENTITY")
    generation.require(all(environment.get(k) is v for k, v in generation.FLAGS.items())
            and environment.get("effective_input_qualification") == generation.LIMIT
            and environment.get("historical_file_access_attestation") is False
            and environment.get("external_source_artifact_bridge") is False
            and environment.get("proof_body_use_qualification") == "UNPAID_REQUIRES_INDEPENDENT_SEMANTIC_REVIEW",
            "BOUNDED_ENVIRONMENT_LIMITS")
    generation.require(environment.get("adapter_sha256") == file_hash(root, "tools/coordinator/basis_replay.py")
            and environment.get("runner_sha256") == file_hash(root, "tools/coordinator/build_runner.py"),
            "BOUNDED_ADAPTER_BYTES")
    key, fingerprint = replay_fingerprint(root, context["asset_id"])
    generation.require(job.get("content_key") == key and job.get("content_fingerprint") == fingerprint
            and job.get("source_fingerprint") == snapshot["snapshot_sha256"], "BOUNDED_FINGERPRINT")
    out = replay_output_dir(root, job["build_id"])
    source = inspection_source_for_contract(contract, snapshot["local_module_closure"])
    generation.require(environment.get("inspection_source") == {
        "path": (out / "inspect.lean").relative_to(root).as_posix(),
        "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()}
        and fresh._read_regular(out / "inspect.lean").decode("utf-8") == source, "BOUNDED_INSPECTION_SOURCE")
    specs = generation.expected_commands(root, context, out, tools)
    raw = environment.get("raw_evidence")
    generation.require(len(specs) == 1 and specs[0]["role"] == "inspection"
            and isinstance(raw, list) and len(raw) == 1, "BOUNDED_COMMAND_SCOPE")
    fresh._plain_path(root / ".coord/state.sqlite")
    conn = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        generation.require(row is not None and broker_job(row) == job
                and type(row["pid"]) is int and row["pid"] > 0, "BOUNDED_SUPERVISOR_ROW")
        supervisor = row["pid"]
    finally:
        conn.close()
    text_ = generation.validate_command(root, specs[0], raw[0], canonical_hash(inputs))
    metadata = fresh._json_file(specs[0]["path"].with_suffix(".process.json"))
    generation.require(metadata["supervisor_pid"] == supervisor, "BOUNDED_SUPERVISOR_BRIDGE")
    observation = generation.parse_bounded_output(text_, inputs)
    derived = generation.bind_bounded_observation(root, inputs, observation)
    generation.require(all(environment.get(key) == value for key, value in derived.items()),
            "BOUNDED_ACTUAL_OUTPUT_MISMATCH")
    return text_, inputs
