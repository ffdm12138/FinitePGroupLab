"""Fixed negative source production and native input planning.

This module never accepts mathematics, an independent semantic review, or a
native execution. Its fixed Lean source lives only in the signed fixture task's
work directory. It cannot select a production leaf, arbitrary axiom or program.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import artifact_header_inputs as headers
import metadata_source as metadata
import build_input_manifest as inputs
from native_data_contracts import (negative_binding as binding,
    negative_task_binding as task_binding, recorded_recipe as _recorded_recipe_contract)


TASK_SCHEMA = "LEAN_FIXED_NEGATIVE_TASK_INPUTS_V1"
QUERY_SCHEMA = "LEAN_FIXED_NEGATIVE_QUERY_V1"
SPEC_SCHEMA = "LEAN_FIXED_NEGATIVE_STATEMENTS_V1"
SELECTION_SCHEMA = "LEAN_FIXED_NEGATIVE_DATA_SELECTION_V1"
OBSERVATION_SCHEMA = "LEAN_FIXED_NEGATIVE_DATA_OBSERVATION_V1"
RECIPE_SCHEMA = "LEAN_FIXED_NEGATIVE_READER_RECIPE_V1"
INPUT_PROFILE = "OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1"
SCOPE = "FIXED_NEGATIVE_FIXTURE_NEVER_MATHEMATICAL_ACCEPTANCE"
REFERENCE_FIELDS = ("query", "statement", "reader_toolchain", "reader_setup")
RECORD_KEYS = {"binding": "artifact_negative_inputs", "recipe": "negative_recipe",
               "workspace": "negative_workspace", "observation": "negative_data_observation"}
PURPOSES = {"COLLECT", "HASH_MISMATCH"}
HASH_BEFORE = b"/- FIXED_NEGATIVE_HASH_SENTINEL_A -/"
HASH_AFTER = b"/- FIXED_NEGATIVE_HASH_SENTINEL_B -/"
STATEMENT_PREFIX = "FPG_NEGATIVE_STATEMENT_V1 "
NAMESPACE = "FPG.CertificationNegative"
CASE_ORDER = ("SORRY", "CUSTOM_AXIOM", "EXTRA_PREMISE", "EXACT_ORDER")
CASES = {
    "SORRY": {"actual": NAMESPACE + ".bySorry", "axiom": "sorryAx"},
    "CUSTOM_AXIOM": {"actual": NAMESPACE + ".byCustomAxiom", "axiom": NAMESPACE + ".fixtureAxiom"},
    "EXTRA_PREMISE": {"actual": NAMESPACE + ".premiseDrift", "statement": NAMESPACE + ".FrozenPremise",
                      "counterexample": NAMESPACE + ".premiseCounterexample"},
    "EXACT_ORDER": {"actual": NAMESPACE + ".exactOrderDrift", "statement": NAMESPACE + ".FrozenExactOrder",
                    "counterexample": NAMESPACE + ".exactOrderCounterexample"},
}
FROZEN_SPEC = {"schema": SPEC_SCHEMA, "scope": SCOPE, "mathematical_acceptance": False,
    "cases": {
        "SORRY": {"S": "False", "required_refusal": "UNAPPROVED_AXIOM:sorryAx"},
        "CUSTOM_AXIOM": {"S": "False", "required_refusal": "UNAPPROVED_AXIOM:" + NAMESPACE + ".fixtureAxiom"},
        "EXTRA_PREMISE": {"S": "False", "actual_L": "False -> False", "counterexample": "not S",
                          "required_review": "INDEPENDENT_S_L"},
        "EXACT_ORDER": {"S": "ExactOrder 2 ident", "actual_L": "power ident 2 = ident",
            "definition": "0 < p and power f p = ident and forall k, 0 < k -> k < p -> power f k != ident",
            "counterexample": "not S, since power ident 1 = ident and 0 < 1 < 2",
            "required_review": "INDEPENDENT_S_L"},
    }}

# Intentionally invalid proof dependencies are confined to this fixed work-only
# regression source. These declarations are never installed in FinitePGroups/.
FIXTURES = r'''
/- FIXED_NEGATIVE_HASH_SENTINEL_A -/
namespace FPG.CertificationNegative

axiom fixtureAxiom : False
theorem bySorry : False := by sorry
theorem byCustomAxiom : False := fixtureAxiom

def FrozenPremise : Prop := False
theorem premiseDrift (impossible : False) : False := impossible
theorem premiseCounterexample : ¬ FrozenPremise := fun h => h

def power (f : Unit → Unit) : Nat → Unit → Unit
  | 0 => fun x => x
  | n + 1 => fun x => f (power f n x)
def ident : Unit → Unit := fun x => x
def ExactOrder (p : Nat) (f : Unit → Unit) : Prop :=
  0 < p ∧ power f p = ident ∧ ∀ k, 0 < k → k < p → power f k ≠ ident
def FrozenExactOrder : Prop := ExactOrder 2 ident
theorem exactOrderDrift : power ident 2 = ident := rfl
theorem exactOrderCounterexample : ¬ FrozenExactOrder := by
  intro h
  exact h.2.2 1 (by decide) (by decide) rfl

end FPG.CertificationNegative
'''

LOCAL_ORIGIN = r'''def origin (env : Environment) (localNames : NameSet) (name : Name) : MetaM Name := do
  if let some index := env.getModuleIdxFor? name then
    return env.header.modules[index.toNat]!.module
  unless localNames.contains name do
    throwError "FPG_METADATA_MISSING_ORIGIN:{name}"
  return env.mainModule
'''

LOCAL_MODULE_ROW = r'''      let md ← if moduleName == env.mainModule then
        pure localData
      else do
        let some index := env.getModuleIdx? moduleName
          | throwError "FPG_METADATA_MISSING_MODULE:{moduleName}"
        let moduleInfo := env.header.modules[index.toNat]!
        unless moduleInfo.hasData do throwError "FPG_METADATA_MODULE_WITHOUT_DATA:{moduleName}"
        pure env.header.moduleData[index.toNat]!
'''

STATEMENT_READER = r'''
run_cmd liftTermElabM do
  let env := (← getEnv).setExporting false
  for name in #["FPG.CertificationNegative.FrozenPremise".toName,
                "FPG.CertificationNegative.FrozenExactOrder".toName] do
    let some ci := env.checked.get.find? name
      | throwError "FPG_NEGATIVE_MISSING_STATEMENT:{name}"
    let some value := ci.value? (allowOpaque := true)
      | throwError "FPG_NEGATIVE_MISSING_STATEMENT_VALUE:{name}"
    let typ ← FPG.BoundedInspection.encodedExpr ci.type 64 1024
    let proposition ← FPG.BoundedInspection.encodedExpr value 64 1024
    let row := Json.mkObj [
      ("schema", toJson "LEAN_FIXED_NEGATIVE_STATEMENT_EXPR_V1"),
      ("name", toJson name.toString), ("type_expr", typ), ("statement_expr", proposition)]
    discard <| (FPG.BoundedInspection.emit "FPG_NEGATIVE_STATEMENT_V1 " row 262144 524288).run' 0
'''


def need(condition, reason):
    if not condition:
        raise ValueError("FIXED_NEGATIVE_INPUTS:" + reason)


def query(purpose="COLLECT"):
    need(type(purpose) is str and purpose in PURPOSES, "FIXED_PURPOSE")
    limits = {**metadata.CAPS, "max_batch_bytes": 16 << 20}
    cases = {}
    for case in CASE_ORDER:
        fields = CASES[case]
        names = [fields["actual"], *(fields[key] for key in ("statement", "counterexample") if key in fields)]
        cases[case] = metadata._data_query("Main", names, limits=limits)
    return {"schema": QUERY_SCHEMA, "purpose": purpose, "cases": cases,
            "mathematical_acceptance": False, "scope": SCOPE}


def checked_query(value):
    need(type(value) is dict and value == query(value.get("purpose")), "EXACT_FIXED_QUERY")
    return value


def _once(text, old, new, reason):
    need(text.count(old) == 1, "SHARED_DRIVER_LAYOUT:" + reason)
    return text.replace(old, new)


def fixed_driver():
    """Adapt only actual current-module origins/data; imported origin checks remain.

    Locked Lean's public mkModuleData reads checked kernel stage-2 constants and
    actual header imports. No synthetic module or declaration is inserted into
    the environment, and no .olean or extra process is created by this adapter.
    """
    driver = metadata.DRIVER_TEMPLATE
    start, end = driver.index("def origin ("), driver.index("\ndef targetRow (")
    driver = driver[:start] + LOCAL_ORIGIN + driver[end:]
    driver = _once(driver, "  let env := (← getEnv).setExporting false\n",
        "  let env := (← getEnv).setExporting false\n"
        "  let localData ← _root_.liftM (m := IO) (n := Lean.Elab.Term.TermElabM) (Lean.mkModuleData env)\n"
        "  let mut localNames : NameSet := {}\n  for name in localData.constNames do\n"
        "    localNames := localNames.insert name\n", "CHECKED_LOCAL_MODULE_DATA")
    driver = _once(driver, "  unless env.header.modules.size == scope.size do\n",
        "  unless env.mainModule == targetModule && scope.contains env.mainModule &&\n"
        "      env.header.modules.size + 1 == scope.size do\n", "LOCAL_MODULE_SCOPE")
    start = driver.index("      let some index := env.getModuleIdx? moduleName\n")
    end = driver.index("      let imports := md.imports.map", start)
    driver = driver[:start] + LOCAL_MODULE_ROW + driver[end:]
    driver = _once(driver, '("has_data", toJson moduleInfo.hasData)', '("has_data", toJson true)', "ACTUAL_MODULE_DATA")
    return _once(driver, "FPG.BoundedMetadata.origin env name", "FPG.BoundedMetadata.origin env localNames name",
                 "LOCAL_ORIGIN_ARGUMENT")


def render_source(*, query_value, scope_modules):
    value = checked_query(query_value)
    metadata._scope(scope_modules)
    need("Main" in scope_modules and "Lean" in scope_modules and "Init" in scope_modules, "FIXTURE_SCOPE")
    path = Path(metadata.__file__).with_name("bounded_inspector.lean")
    shared = inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0].decode("utf-8-sig").replace("\r\n", "\n")
    driver = fixed_driver()
    prefix, blocks = None, []
    for case in CASE_ORDER:
        source = metadata._render_data_source(query_value=value["cases"][case], scope_modules=scope_modules,
                                         shared_template=shared, driver_template=driver)
        source = _once(source, "import Main\nimport Lean\n", "import Lean\n", "NO_SELF_IMPORT")
        before, block = source.split("\nrun_cmd liftTermElabM do\n")
        need(prefix is None or prefix == before, "SHARED_PREFIX_PER_CASE")
        prefix = before
        blocks.append("\nrun_cmd liftTermElabM do\n" + block)
    source = prefix + FIXTURES + STATEMENT_READER + "".join(blocks)
    need(len(source.encode("utf-8")) <= inputs.MAX_SOURCE_BYTES, "SOURCE_BUDGET")
    return source














def reader_scope(root, reader_toolchain_reference):
    context = headers._reader_context(root, reader_toolchain_reference)
    return _reader_scope(root, reader_toolchain_reference, context)


def _reader_scope(root, reader_toolchain_reference, context):
    reader, pinned = headers._reader_context_values(root, reader_toolchain_reference, context)
    refs = {ref["path"]: ref for ref in reader["files"]}
    selected, pending = {}, ["Lean", "Init"]
    packages = inputs._packages(root)
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        need(len(selected) < inputs.MAX_MODULES and name != "Main", "READER_MODULE_BUDGET_OR_COLLISION")
        source, parts = inputs._module_paths(root, pinned, packages, name)
        need(source.is_relative_to(pinned) and all(p.is_relative_to(pinned) for p in parts), "ONLY_PINNED_READER_MODULES")
        names = [source.relative_to(pinned).as_posix(), *(p.relative_to(pinned).as_posix() for p in parts)]
        need(all(path in refs for path in names), "READER_SELECTION_INCOMPLETE")
        raw = inputs.read_file(source, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0]
        need(hashlib.sha256(raw).hexdigest() == refs[names[0]]["sha256"], "READER_SOURCE_CHANGED")
        selected[name] = inputs._imports(raw.decode("utf-8-sig"))
        pending.extend(selected[name])
    selected["Main"] = ["Init", "Lean"]
    return {name: selected[name] for name in sorted(selected)}


def plan(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    headers._target(build_kind, target, source_fingerprint)
    value = binding(binding_value)
    need(target not in {value[k]["path"] for k in REFERENCE_FIELDS}, "FIXTURE_INPUT_ALIAS")
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    headers.verify_reader_environment(os.environ if environment is None else environment, pin)
    qraw = inputs.read_bound(root, value["query"])
    q = checked_query(inputs.strict_json(qraw))
    need(qraw == inputs.canonical(q) and inputs.read_bound(root, value["statement"]) == inputs.canonical(FROZEN_SPEC),
         "FIXED_QUERY_AND_STATEMENTS")
    # The context is born and consumed in this call. The native guard still
    # opens and hashes every selected file before granting an execution interval.
    context = headers._reader_context(root, value["reader_toolchain"])
    imports = _reader_scope(root, value["reader_toolchain"], context)
    raw, observed = inputs.read_file(inputs.source_path(root, build_kind, target), limit=inputs.MAX_SOURCE_BYTES, retain=True)
    need(observed["sha256"] == source_fingerprint, "FIXTURE_SOURCE_SHA_CHANGED")
    need(raw == render_source(query_value=q, scope_modules=sorted(imports)).encode(), "FIXED_NEGATIVE_SOURCE")
    source = {"path": target, **observed}
    reader_refs, _pinned = headers._reader_refs_from_context(root, value, source, context)
    refs = inputs._ordered([*reader_refs, *({"location": "repository", **value[key]} for key in REFERENCE_FIELDS)])
    summary = {"schema": SELECTION_SCHEMA, "scope": SCOPE, "binding": value, "purpose": q["purpose"],
        "build_kind": build_kind, "target": target, "source": source, "toolchain": pin,
        "query_sha256": metadata.codec.digest(q), "module_imports": imports,
        "module_imports_sha256": headers._digest(imports), "files": refs,
        "reader_files": reader_refs, "reader_set_sha256": headers._digest(reader_refs),
        "file_count": len(refs), "bytes": sum(ref["bytes"] for ref in refs),
        "compilation_closure_qualified": False, "mathematical_acceptance": False, "asset_settlement_allowed": False}
    return {**summary, "selection_sha256": headers._digest(summary),
            "paths": [inputs.resolve_file(root, pinned, ref) for ref in refs]}


def guard_entries(root, selection):
    current = plan(root, binding_value=selection["binding"], build_kind=selection["build_kind"],
                   target=selection["target"], source_fingerprint=selection["source"]["sha256"])
    need(current == selection, "DERIVED_NEGATIVE_INPUTS_CHANGED")
    return list(zip(current["paths"], current["files"], strict=True))


def guard_selection(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Derive once for a same-context native caller that hashes every retained handle."""
    selected = plan(root, binding_value=binding_value, build_kind=build_kind, target=target,
                    source_fingerprint=source_fingerprint, environment=environment)
    return selected, list(zip(selected["paths"], selected["files"], strict=True))


def _recipe(root, source, value, build_id, toolchain):
    result = headers._recipe(root, source, value, build_id, toolchain)
    workspace = ".coord/negative_bootstrap/" + build_id
    command = list(result["actual_command"])
    command[2] = str(Path(root) / workspace)
    return {**result, "schema": RECIPE_SCHEMA, "workspace": workspace, "actual_command": command}


def execution_recipe(root, selection, *, build_id):
    need(selection["purpose"] == "COLLECT", "HASH_FIXTURE_HAS_NO_NATIVE_EXECUTION")
    result = headers.execution_recipe(root, selection, build_id=build_id)
    return _recipe(root, selection["source"], selection["binding"], build_id, result["toolchain"])




def verify_files(root, selection, *, recipe=None):
    for path, ref in guard_entries(root, selection):
        need(inputs.read_file(path)[1] == {key: ref[key] for key in ("bytes", "sha256")}, "NEGATIVE_INPUT_SHA_CHANGED")
    return _observation_summary(root, selection, recipe=recipe)


def _observation_summary(root, selection, *, recipe=None):
    """Standalone current validation; native guard reuse has a separate live owner."""
    if recipe is not None:
        need(recipe == execution_recipe(root, selection, build_id=recipe["build_id"]), "CURRENT_NEGATIVE_RECIPE")
    return _observation_fields(selection, recipe=recipe)


def _observation_fields(selection, *, recipe=None):
    """Only format unpaid fields; this pure function establishes no custody."""
    result = {"schema": OBSERVATION_SCHEMA, "scope": SCOPE, "current": True,
        **{key: selection[key] for key in ("binding", "purpose", "source", "toolchain", "query_sha256",
                                         "module_imports_sha256", "selection_sha256", "file_count", "bytes")},
        "native_input_interval_qualified": False, "compilation_closure_qualified": False,
        "mathematical_acceptance": False, "asset_settlement_allowed": False}
    if recipe is not None:
        result["reader_tcb_observation"] = {"schema": "LEAN_FIXED_NEGATIVE_READER_TCB_OBSERVATION_V1",
            "scope": headers.READER_SCOPE, "current": True, "source": selection["source"],
            "reader_toolchain": selection["binding"]["reader_toolchain"],
            "reader_setup": selection["binding"]["reader_setup"], "recipe": recipe,
            "input_set_sha256": selection["reader_set_sha256"], "file_count": len(selection["reader_files"]),
            "bytes": sum(ref["bytes"] for ref in selection["reader_files"]),
            "native_input_interval_qualified": False, "mathematical_acceptance": False}
    return result


def recorded_recipe(root, job, value, recorded):
    """Keep this public entry restricted to its original typed data contract."""
    return _recorded_recipe_contract(root, job, binding(value), recorded)
