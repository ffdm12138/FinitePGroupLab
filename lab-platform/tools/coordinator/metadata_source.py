"""Fixed metadata query/source production, independent of output consumers.

This owner only validates query shape and renders the exact Lean program.
It does not parse native output, issue certificates, read a ledger or launch Lean.
Historical public names are true aliases in bounded_metadata.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

import build_input_manifest as inputs
import bounded_inspection_contract as codec
import bounded_inspection_source as inspection_source


DRIVER_TEMPLATE = r'''/-! Fixed V1 metadata driver. The shared bounded-inspector codec is prepended
by the versioned renderer. This file never serializes a theorem proof term. -/
namespace FPG.BoundedMetadata

/- Match the shared DAG's raw dotted name view. Exact components accompany
each declaration; colliding display IDs are rejected by the consumer. -/
def strings (names : Array Name) : Json :=
  Json.arr (names.map fun n => toJson (n.toString (escape := false)))

/- Scope is bounded source data, not thousands of nested Name applications.
The renderer rejects newlines inside module names before joining them. -/
def scopeData : String := __SCOPE__

def structuralEdges (ci : ConstantInfo) (limit : Nat) : MetaM (Array Name × Nat) := do
  let mut deps : NameSet := {}
  let mut scanned := 0
  match ci with
  | .inductInfo value =>
      for name in value.all ++ value.ctors do deps := deps.insert name
  | .ctorInfo value => deps := deps.insert value.induct
  | .recInfo value =>
      for name in value.all do deps := deps.insert name
      for rule in value.rules do
        deps := deps.insert rule.ctor
        let (names, count) ← FPG.BoundedInspection.scanConstants rule.rhs limit
        scanned := scanned + count
        if scanned > limit then throwError "FPG_METADATA_LIMIT:RULE_NODES"
        for name in names do deps := deps.insert name
  | _ => pure ()
  return (deps.toArray.qsort Name.lt, scanned)

def origin (env : Environment) (name : Name) : MetaM Name := do
  let some index := env.getModuleIdxFor? name
    | throwError "FPG_METADATA_MISSING_ORIGIN:{name}"
  return env.header.modules[index.toNat]!.module

def targetRow (ci : ConstantInfo) (moduleName : Name) (maxDepth maxType : Nat) : MetaM Json := do
  let typ ← FPG.BoundedInspection.encodedExpr ci.type maxDepth maxType
  let display := (← ppExpr ci.type).pretty
  let axioms ← collectAxioms ci.name
  return Json.mkObj [
    ("name", toJson (ci.name.toString (escape := false))),
    ("declaring_module", toJson moduleName.toString),
    ("level_parameters", Json.arr (ci.levelParams.toArray.map fun n =>
      Json.arr (FPG.BoundedInspection.nameParts n))),
    ("type_expr", typ), ("type_display", toJson display),
    ("type_display_authoritative", toJson false),
    ("axioms", FPG.BoundedMetadata.strings (axioms.qsort Name.lt))]

end FPG.BoundedMetadata

run_cmd liftTermElabM do
  let env := (← getEnv).setExporting false
  let exports : Array Name := __EXPORTS__
  let scope : Array Name := (FPG.BoundedMetadata.scopeData.splitOn "\n").toArray.map String.toName
  let targetModule : Name := __TARGET_MODULE__
  let querySha : String := __QUERY_SHA__
  let limits : Json := __POLICY_JSON__
  let maxDecl : Nat := __MAX_DECLARATIONS__
  let maxExpr : Nat := __MAX_EXPRESSION_NODES__
  let maxTotalExpr : Nat := __MAX_TOTAL_EXPRESSION_NODES__
  let maxType : Nat := __MAX_TYPE_NODES__
  let maxDepth : Nat := __MAX_TYPE_DEPTH__
  let maxRecord : Nat := __MAX_RECORD_BYTES__
  let maxBatch : Nat := __MAX_BATCH_BYTES__
  let maxDeps : Nat := __MAX_DEPENDENCIES__
  let maxTotalDeps : Nat := __MAX_TOTAL_DEPENDENCIES__
  unless env.header.modules.size == scope.size do
    throwError "FPG_METADATA_LOADED_MODULE_COUNT"
  for moduleInfo in env.header.modules do
    unless scope.contains moduleInfo.module do
      throwError "FPG_METADATA_UNSELECTED_MODULE:{moduleInfo.module}"
  let output : StateT Nat MetaM Unit := do
    let emit := fun p r => FPG.BoundedInspection.emit p r maxRecord maxBatch
    emit "FPG_METADATA_HEADER_V1 " (Json.mkObj [
      ("schema", toJson "LEAN_BOUNDED_METADATA_WIRE_V1"),
      ("query_sha256", toJson querySha), ("limits", limits),
      ("exports", FPG.BoundedMetadata.strings exports),
      ("target_module", toJson targetModule.toString),
      ("type_codec", toJson "LEAN_EXPR_DAG_JSON_MDATA_ERASED_V1"),
      ("name_codec", toJson "RAW_DOTTED_NAME_WITH_EXACT_COMPONENTS_V1"),
      ("dependency_mode", toJson "TYPE_BODY_AND_KERNEL_STRUCTURE"),
      ("assurance", toJson "LOADED_ENVIRONMENT_OBSERVATION_NOT_CERTIFICATION")])
    for moduleName in scope do
      let some index := env.getModuleIdx? moduleName
        | throwError "FPG_METADATA_MISSING_MODULE:{moduleName}"
      let moduleInfo := env.header.modules[index.toNat]!
      unless moduleInfo.hasData do throwError "FPG_METADATA_MODULE_WITHOUT_DATA:{moduleName}"
      let md := env.header.moduleData[index.toNat]!
      let imports := md.imports.map fun i => Json.mkObj [
        ("module", toJson i.module.toString), ("import_all", toJson i.importAll),
        ("exported", toJson i.isExported), ("meta", toJson i.isMeta)]
      emit "FPG_METADATA_MODULE_V1 " (Json.mkObj [
        ("module", toJson moduleName.toString), ("has_data", toJson moduleInfo.hasData),
        ("is_module", toJson md.isModule), ("imports", Json.arr imports)])
    let mut todo := exports
    let mut seen : NameSet := {}
    let mut totalExpr := 0
    let mut totalDeps := 0
    while !todo.isEmpty do
      let name := todo.back!
      todo := todo.pop
      if seen.contains name then continue
      if seen.size ≥ maxDecl then throwError "FPG_METADATA_LIMIT:DECLARATIONS"
      seen := seen.insert name
      let some ci := env.checked.get.find? name
        | throwError "FPG_METADATA_MISSING_CHECKED_CONSTANT:{name}"
      let declaringModule ← FPG.BoundedMetadata.origin env name
      unless scope.contains declaringModule do
        throwError "FPG_METADATA_UNSELECTED_ORIGIN:{name}"
      if exports.contains name && declaringModule != targetModule then
        throwError "FPG_METADATA_TARGET_ORIGIN:{name}"
      if ci.isUnsafe || ci.isPartial then throwError "FPG_METADATA_UNSAFE_DECLARATION:{name}"
      let body := ci.value? (allowOpaque := true)
      let (typeDeps, typeNodes) ← FPG.BoundedInspection.scanConstants ci.type maxExpr
      let (bodyDeps, bodyNodes) ← match body with
        | some value => FPG.BoundedInspection.scanConstants value maxExpr
        | none => pure (#[], 0)
      let (structuralDeps, ruleNodes) ← FPG.BoundedMetadata.structuralEdges ci maxExpr
      let mut allDeps : NameSet := {}
      for dep in typeDeps ++ bodyDeps ++ structuralDeps do allDeps := allDeps.insert dep
      let deps := allDeps.toArray.qsort Name.lt
      if deps.size > maxDeps then throwError "FPG_METADATA_LIMIT:DEPENDENCIES"
      totalDeps := totalDeps + deps.size
      totalExpr := totalExpr + typeNodes + bodyNodes + ruleNodes
      if totalDeps > maxTotalDeps || totalExpr > maxTotalExpr then
        throwError "FPG_METADATA_LIMIT:TOTAL_SCAN"
      for dep in deps do todo := todo.push dep
      emit "FPG_METADATA_DECL_V1 " (Json.mkObj [
        ("name", toJson (name.toString (escape := false))),
        ("name_components", Json.arr (FPG.BoundedInspection.nameParts name)),
        ("declaration_kind", toJson (FPG.BoundedInspection.kind ci)),
        ("declaring_module", toJson declaringModule.toString),
        ("unsafe", toJson ci.isUnsafe), ("partial", toJson ci.isPartial),
        ("body_status", toJson (if body.isSome then "PRESENT" else "NO_BODY")),
        ("type_dependencies", FPG.BoundedMetadata.strings typeDeps),
        ("body_dependencies", FPG.BoundedMetadata.strings bodyDeps),
        ("structural_dependencies", FPG.BoundedMetadata.strings structuralDeps),
        ("dependencies", FPG.BoundedMetadata.strings deps),
        ("type_scan_nodes", toJson typeNodes), ("body_scan_nodes", toJson bodyNodes),
        ("rule_scan_nodes", toJson ruleNodes)])
      if exports.contains name then
        emit "FPG_METADATA_TARGET_V1 " (← FPG.BoundedMetadata.targetRow ci declaringModule maxDepth maxType)
    emit "FPG_METADATA_FOOTER_V1 " (Json.mkObj [
      ("schema", toJson "LEAN_BOUNDED_METADATA_COMPLETE_V1"),
      ("declarations", FPG.BoundedMetadata.strings (seen.toArray.qsort Name.lt)),
      ("count", toJson seen.size), ("expression_nodes", toJson totalExpr),
      ("dependency_edges", toJson totalDeps), ("complete", toJson true)])
  discard <| output.run' 0
'''


# Explicit output encoding only; mathematical query and V1 driver stay intact.
COMPACT_WIRE_SCHEMA = "LEAN_BOUNDED_METADATA_WIRE_V2"
COMPACT_ENCODING_SCHEMA = "METADATA_DECLARATION_POSITIONAL_EQUAL_EDGES_V2"
DECLARATION_WIRE_FIELDS = (
    "name", "name_components", "declaration_kind", "declaring_module",
    "unsafe", "partial", "body_status", "type_dependencies", "body_dependencies",
    "structural_dependencies", "dependencies", "type_scan_nodes", "body_scan_nodes", "rule_scan_nodes")


def compact_wire_selected(value):
    return "wire_encoding" in value


def _compact_encoding():
    return {"schema": COMPACT_ENCODING_SCHEMA,
            "declaration_fields": list(DECLARATION_WIRE_FIELDS), "dependency_reference": 0}


def query_with_compact_wire(value):
    checked_query(value)
    need(not compact_wire_selected(value), "COMPACT_WIRE_ALREADY_SELECTED")
    return checked_query({**value, "wire_encoding": _compact_encoding()})


def _compact_driver_template():
    """V2 changes transport after the identical native scans and union checks."""
    start = '      emit "FPG_METADATA_DECL_V1 " (Json.mkObj [\n'
    end = '        ("rule_scan_nodes", toJson ruleNodes)])'
    need(DRIVER_TEMPLATE.count(start) == DRIVER_TEMPLATE.count(end) == 1,
         "COMPACT_DRIVER_DECLARATION_ANCHOR")
    begin = DRIVER_TEMPLATE.index(start)
    finish = DRIVER_TEMPLATE.index(end, begin) + len(end)
    need(re.findall(r'\("([a-z_]+)",', DRIVER_TEMPLATE[begin:finish]) == list(DECLARATION_WIRE_FIELDS),
         "COMPACT_DRIVER_FIELD_ORDER")
    expressions = [
        'toJson (name.toString (escape := false))',
        'Json.arr (FPG.BoundedInspection.nameParts name)',
        'toJson (FPG.BoundedInspection.kind ci)', 'toJson declaringModule.toString',
        'toJson ci.isUnsafe', 'toJson ci.isPartial',
        'toJson (if body.isSome then "PRESENT" else "NO_BODY")',
        'dependencySlot typeDeps', 'dependencySlot bodyDeps', 'dependencySlot structuralDeps',
        'FPG.BoundedMetadata.strings deps', 'toJson typeNodes', 'toJson bodyNodes', 'toJson ruleNodes']
    replacement = (
        '      let dependencySlot := fun (values : Array Name) =>\n'
        '        if values == deps then toJson (0 : Nat) else FPG.BoundedMetadata.strings values\n'
        '      emit "FPG_METADATA_DECL_V2 " (Json.arr #[\n        '
        + ',\n        '.join(expressions) + '])')
    driver = DRIVER_TEMPLATE[:begin] + replacement + DRIVER_TEMPLATE[finish:]
    fields = 'Json.arr #[' + ', '.join('toJson ' + json.dumps(x) for x in DECLARATION_WIRE_FIELDS) + ']'
    encoding = ('Json.mkObj [("schema", toJson ' + json.dumps(COMPACT_ENCODING_SCHEMA)
        + '), ("declaration_fields", ' + fields + '), ("dependency_reference", toJson (0 : Nat))]')
    old = '("schema", toJson "LEAN_BOUNDED_METADATA_WIRE_V1"),'
    need(driver.count(old) == 1, "COMPACT_DRIVER_HEADER_ANCHOR")
    driver = driver.replace(old, '("schema", toJson ' + json.dumps(COMPACT_WIRE_SCHEMA)
        + '),\n      ("wire_encoding", ' + encoding + '),', 1)
    for tag in ("HEADER", "MODULE", "TARGET", "FOOTER"):
        old = 'FPG_METADATA_' + tag + '_V1 '
        need(driver.count(old) == 1, "COMPACT_DRIVER_PREFIX_ANCHOR")
        driver = driver.replace(old, 'FPG_METADATA_' + tag + '_V2 ', 1)
    old = 'LEAN_BOUNDED_METADATA_COMPLETE_V1'
    need(driver.count(old) == 1, "COMPACT_DRIVER_FOOTER_ANCHOR")
    return driver.replace(old, 'LEAN_BOUNDED_METADATA_COMPLETE_V2', 1)


QUERY_SCHEMA = "LEAN_BOUNDED_METADATA_QUERY_V1"


COMPANION_QUERY_SCHEMA = "LEAN_BOUNDED_METADATA_QUERY_V2"


REGION_COMPANION_QUERY_SCHEMA = "LEAN_BOUNDED_METADATA_QUERY_V3"


COMPANION_QUERY_SCHEMAS = frozenset({COMPANION_QUERY_SCHEMA, REGION_COMPANION_QUERY_SCHEMA})


# Explicit complete-local-scope version. Legacy V2/V3 queries keep their 64
# module contract. These fixed budgets are never caller-selectable.
FULL_SCOPE_COMPANION_QUERY_SCHEMA = "LEAN_BOUNDED_METADATA_QUERY_V4"
FULL_SCOPE_COMPANION_SCHEMA = "LEAN_BOUND_SEMANTIC_INSPECTION_V2"
FULL_SCOPE_MAX_LOCAL_MODULES = 256
FULL_SCOPE_MAX_SOURCE_BYTES = 4 << 20
ALL_COMPANION_QUERY_SCHEMAS = COMPANION_QUERY_SCHEMAS | {FULL_SCOPE_COMPANION_QUERY_SCHEMA}


COMPANION_SCHEMA = "LEAN_BOUND_SEMANTIC_INSPECTION_V1"


COMPANION_ENCODING = "SPLIT_STRING_NAMES_V1"


MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


FQN = re.compile(r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*\Z")


CAPS = {"max_declarations": 100000, "max_expression_nodes": 500000,
    "max_total_expression_nodes": 16000000, "max_type_nodes": 200000,
    "max_type_depth": 512, "max_record_bytes": 4 << 20, "max_batch_bytes": 64 << 20,
    "max_dependencies": 10000, "max_total_dependencies": 2000000,
    "pp_steps": 100000, "recursion_depth": 2048}


REGION_COMPANION_HELPER = r'''namespace FPG.CompanionRegions

def loadedOLean (env : Environment) (moduleName : Name) : MetaM System.FilePath := do
  let suffix := "/" ++ (moduleName.toString (escape := false)).replace "." "/" ++ ".olean"
  let mut loadedPaths : Array System.FilePath := #[]
  for region in env.header.regions do
    let path := region.filePath
    if path.extension == some "olean" && (path.toString.replace "\\" "/").endsWith suffix then
      loadedPaths := loadedPaths.push path
  unless loadedPaths.size == 1 do
    throwError "FPG_COMPANION_LOADED_OLEAN_COUNT:{moduleName}:{loadedPaths.size}"
  return loadedPaths[0]!

end FPG.CompanionRegions
'''


class MetadataError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise MetadataError("BOUNDED_METADATA:" + reason)


def query(module, fqns, *, limits=None):
    value = _data_query(module, fqns, limits=limits)
    need(module.startswith("FinitePGroups.") and module != "FinitePGroups.Audit.FullCertification",
         "SINGLE_PRODUCTION_MODULE")
    return value


def _data_query(module, fqns, *, limits=None):
    """Pure wire shape only; fixed nonproduction callers supply their own protocol gate."""
    limits = dict(CAPS if limits is None else limits)
    need(set(limits) == set(CAPS) and all(type(v) is int and 0 < v <= CAPS[k]
         for k, v in limits.items()), "FIXED_LIMIT_CAPS")
    codec.limits_checked({k: limits[k] for k in codec.LIMIT_KEYS})
    need(type(module) is str and MODULE.fullmatch(module), "MODULE_NAME")
    need(type(fqns) is list and 0 < len(fqns) <= 32 and len(set(fqns)) == len(fqns)
         and all(type(n) is str and FQN.fullmatch(n) for n in fqns), "EXACT_TARGET_FQNS")
    return {"schema": QUERY_SCHEMA, "target_module": module,
            "fqns": sorted(fqns), "limits": limits}


def checked_query(value):
    if type(value) is dict and value.get("schema") == SEMANTIC_OBSERVER_QUERY_SCHEMA:
        return _checked_semantic_observer_query(value)
    expected = _checked_data_query(value)
    query(value["target_module"], value["fqns"], limits=value["limits"])
    return expected


def local_module_scope(module, imports):
    """The exact project import slice; no whole repository enumeration."""
    need(type(imports) is dict and module in imports, "COMPANION_MODULE_GRAPH")
    pending, selected = [module], set()
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        need(name.startswith("FinitePGroups.") and name in imports
             and len(selected) < 64, "COMPANION_LOCAL_SCOPE")
        selected.add(name)
        need(type(imports[name]) is list, "COMPANION_MODULE_IMPORTS")
        pending.extend(n for n in imports[name] if n.startswith("FinitePGroups."))
    return sorted(selected)


def query_with_companion(value, *, exports, scope_modules, loaded_regions=False):
    """Explicit observed definitions; no claim of semantics or fresh replay."""
    need(type(loaded_regions) is bool, "COMPANION_RESOLVER_VERSION")
    base = _checked_data_query(value)
    need(base["schema"] == QUERY_SCHEMA, "COMPANION_REQUIRES_V1_QUERY")
    limits = {k: base["limits"][k] for k in sorted(codec.LIMIT_KEYS)}
    limits["max_declarations"] = min(limits["max_declarations"], 4096)
    limits["max_batch_bytes"] = min(limits["max_batch_bytes"], 8 << 20)
    result = {**base, "schema": REGION_COMPANION_QUERY_SCHEMA if loaded_regions else COMPANION_QUERY_SCHEMA,
        "semantic_inspection": {"schema": COMPANION_SCHEMA, "exports": sorted(exports),
            "scope_modules": scope_modules, "limits": limits, "encoding": COMPANION_ENCODING}}
    return checked_query(result)


def full_local_import_scope_v3(module, imports):
    """Complete project closure with a fixed 256-module budget, no subset input."""
    need(type(imports) is dict and type(module) is str and module in imports,
         "FULL_COMPANION_MODULE_GRAPH")
    pending, selected = [module], set()
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        need(type(name) is str and MODULE.fullmatch(name)
             and name.startswith("FinitePGroups.") and name in imports
             and len(selected) < FULL_SCOPE_MAX_LOCAL_MODULES, "FULL_COMPANION_LOCAL_SCOPE")
        selected.add(name)
        names = imports[name]
        need(type(names) is list and all(type(n) is str and MODULE.fullmatch(n) for n in names),
             "FULL_COMPANION_MODULE_IMPORTS")
        pending.extend(n for n in names if n == "FinitePGroups" or n.startswith("FinitePGroups."))
    return sorted(selected)


def local_module_scope_v3(module, modules):
    """Use actual basis source references; native planning verifies their bytes."""
    need(type(modules) is dict and all(type(row) is dict and "imports" in row for row in modules.values()),
         "FULL_COMPANION_MODULE_BASIS")
    scope = full_local_import_scope_v3(module, {name: row["imports"] for name, row in modules.items()})
    source_bytes = 0
    for name in scope:
        ref = modules[name].get("source")
        need(type(ref) is dict and set(ref) == {"location", "path", "bytes", "sha256"}
             and ref["location"] == "repository"
             and ref["path"] == name.replace(".", "/") + ".lean"
             and type(ref["bytes"]) is int and ref["bytes"] >= 0
             and type(ref["sha256"]) is str and inputs.SHA.fullmatch(ref["sha256"]),
             "FULL_COMPANION_LOCAL_SOURCE:" + name)
        source_bytes += ref["bytes"]
        need(source_bytes <= FULL_SCOPE_MAX_SOURCE_BYTES, "FULL_COMPANION_SOURCE_BYTES")
    return {"modules": scope, "source_bytes": source_bytes}


def query_with_full_scope_companion(value, *, exports, modules):
    """Explicit V4 query: complete dynamic local closure and fixed source budget."""
    base = _checked_data_query(value)
    need(base["schema"] == QUERY_SCHEMA, "COMPANION_REQUIRES_V1_QUERY")
    selection = local_module_scope_v3(base["target_module"], modules)
    limits = {k: base["limits"][k] for k in sorted(codec.LIMIT_KEYS)}
    limits["max_declarations"] = min(limits["max_declarations"], 4096)
    limits["max_batch_bytes"] = min(limits["max_batch_bytes"], 8 << 20)
    result = {**base, "schema": FULL_SCOPE_COMPANION_QUERY_SCHEMA,
        "semantic_inspection": {"schema": FULL_SCOPE_COMPANION_SCHEMA, "exports": sorted(exports),
            "scope_modules": selection["modules"], "source_bytes": selection["source_bytes"],
            "limits": limits, "encoding": COMPANION_ENCODING}}
    return checked_query(result)


def _checked_full_scope_query(value):
    need(set(value) == {"schema", "target_module", "fqns", "limits", "semantic_inspection"},
         "FULL_COMPANION_QUERY_FIELDS")
    base = {k: value[k] for k in ("target_module", "fqns", "limits")}
    _checked_data_query({"schema": QUERY_SCHEMA, **base})
    need(value["target_module"].startswith("FinitePGroups."), "COMPANION_PRODUCTION_MODULE")
    item = value["semantic_inspection"]
    need(type(item) is dict and set(item) == {"schema", "exports", "scope_modules", "source_bytes", "limits", "encoding"}
         and item["schema"] == FULL_SCOPE_COMPANION_SCHEMA and item["encoding"] == COMPANION_ENCODING,
         "FULL_COMPANION_INSPECTION_FIELDS")
    names = item["exports"]
    need(type(names) is list and 0 < len(names) <= 32 and names == sorted(set(names))
         and all(type(n) is str and FQN.fullmatch(n) for n in names)
         and set(value["fqns"]) <= set(names), "COMPANION_EXACT_EXPORTS")
    scope = item["scope_modules"]
    need(type(scope) is list and 0 < len(scope) <= FULL_SCOPE_MAX_LOCAL_MODULES
         and scope == sorted(set(scope))
         and all(type(n) is str and MODULE.fullmatch(n) and n.startswith("FinitePGroups.") for n in scope)
         and value["target_module"] in scope, "FULL_COMPANION_EXACT_LOCAL_SCOPE")
    need(type(item["source_bytes"]) is int and 0 <= item["source_bytes"] <= FULL_SCOPE_MAX_SOURCE_BYTES,
         "FULL_COMPANION_SOURCE_BYTES")
    expected_limits = {k: value["limits"][k] for k in sorted(codec.LIMIT_KEYS)}
    expected_limits["max_declarations"] = min(expected_limits["max_declarations"], 4096)
    expected_limits["max_batch_bytes"] = min(expected_limits["max_batch_bytes"], 8 << 20)
    need(item["limits"] == expected_limits, "COMPANION_FIXED_LIMITS")
    codec.limits_checked(item["limits"])
    return value


def _checked_data_query(value):
    if type(value) is dict and compact_wire_selected(value):
        encoding = value["wire_encoding"]
        need(type(encoding) is dict and set(encoding) == {"schema", "declaration_fields", "dependency_reference"}
             and encoding["schema"] == COMPACT_ENCODING_SCHEMA
             and type(encoding["declaration_fields"]) is list
             and encoding["declaration_fields"] == list(DECLARATION_WIRE_FIELDS)
             and type(encoding["dependency_reference"]) is int and encoding["dependency_reference"] == 0,
             "COMPACT_WIRE_ENCODING")
        _checked_data_query({k: v for k, v in value.items() if k != "wire_encoding"})
        return value
    if type(value) is dict and value.get("schema") == FULL_SCOPE_COMPANION_QUERY_SCHEMA:
        return _checked_full_scope_query(value)
    if type(value) is dict and value.get("schema") in COMPANION_QUERY_SCHEMAS:
        need(set(value) == {"schema", "target_module", "fqns", "limits", "semantic_inspection"},
             "COMPANION_QUERY_FIELDS")
        base = {k: value[k] for k in ("target_module", "fqns", "limits")}
        _checked_data_query({"schema": QUERY_SCHEMA, **base})
        need(value["target_module"].startswith("FinitePGroups."), "COMPANION_PRODUCTION_MODULE")
        item = value["semantic_inspection"]
        need(type(item) is dict and set(item) == {"schema", "exports", "scope_modules", "limits", "encoding"}
             and item["schema"] == COMPANION_SCHEMA and item["encoding"] == COMPANION_ENCODING,
             "COMPANION_INSPECTION_FIELDS")
        names = item["exports"]
        need(type(names) is list and 0 < len(names) <= 32 and names == sorted(set(names))
             and all(type(n) is str and FQN.fullmatch(n) for n in names)
             and set(value["fqns"]) <= set(names), "COMPANION_EXACT_EXPORTS")
        scope = item["scope_modules"]
        need(type(scope) is list and 0 < len(scope) <= 64 and scope == sorted(set(scope))
             and all(type(n) is str and MODULE.fullmatch(n) and n.startswith("FinitePGroups.") for n in scope)
             and value["target_module"] in scope, "COMPANION_EXACT_LOCAL_SCOPE")
        expected_limits = {k: value["limits"][k] for k in sorted(codec.LIMIT_KEYS)}
        expected_limits["max_declarations"] = min(expected_limits["max_declarations"], 4096)
        expected_limits["max_batch_bytes"] = min(expected_limits["max_batch_bytes"], 8 << 20)
        need(item["limits"] == expected_limits, "COMPANION_FIXED_LIMITS")
        codec.limits_checked(item["limits"])
        return value
    need(type(value) is dict and set(value) == {"schema", "target_module", "fqns", "limits"}
         and value["schema"] == QUERY_SCHEMA, "QUERY_FIELDS")
    expected = _data_query(value["target_module"], value["fqns"], limits=value["limits"])
    need(value == expected, "QUERY_NOT_CANONICAL")
    return expected


def _scope(value):
    need(type(value) is list and 0 < len(value) <= inputs.MAX_MODULES
         and all(type(n) is str and MODULE.fullmatch(n) for n in value)
         and value == sorted(set(value)), "EXACT_MODULE_SCOPE")
    need({"Init", "Lean"} <= set(value), "IMPLICIT_INIT_AND_READER_SCOPE")
    return value


def render_source(*, query_value, scope_modules):
    """Read the installed shared codec; the fixed driver is bound by this module."""
    path = Path(__file__).with_name("bounded_inspector.lean")
    shared = inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0].decode("utf-8-sig")
    return _render_source(query_value=query_value, scope_modules=scope_modules,
                          shared_template=shared.replace("\r\n", "\n"), driver_template=DRIVER_TEMPLATE)


def _render_source(*, query_value, scope_modules, shared_template, driver_template):
    if type(query_value) is dict and query_value.get("schema") == SEMANTIC_OBSERVER_QUERY_SCHEMA:
        return _render_semantic_observer_source(query_value=query_value,
            scope_modules=scope_modules, shared_template=shared_template)
    checked_query(query_value)
    return _render_data_source(query_value=query_value, scope_modules=scope_modules,
        shared_template=shared_template, driver_template=driver_template)


def _render_data_source(*, query_value, scope_modules, shared_template, driver_template):
    """Use the existing codec definitions; preserve the historical V2 template.

    The shared codec file and this renderer must be native retained inputs. This
    function validates a deterministic source, not its admission or execution.
    """
    q = _checked_data_query(query_value)
    if compact_wire_selected(q):
        need(driver_template == DRIVER_TEMPLATE, "COMPACT_FIXED_DRIVER_REQUIRED")
        driver_template = _compact_driver_template()
    _scope(scope_modules)
    need(q["target_module"] in scope_modules, "TARGET_MODULE_SCOPE")
    marker = "\nend FPG.BoundedInspection\n"
    need(type(shared_template) is str and shared_template.count(marker) == 1
         and shared_template.startswith("__IMPORTS__\nimport Lean\n"), "SHARED_CODEC_TEMPLATE")
    support, old_driver = shared_template.split(marker)
    need(old_driver.lstrip().startswith("run_cmd liftTermElabM do"), "SHARED_CODEC_BOUNDARY")
    need(type(driver_template) is str and driver_template.count("run_cmd liftTermElabM do") == 1
         and "__QUERY_SHA__" in driver_template, "FIXED_DRIVER_TEMPLATE")
    support = support.replace("set_option pp.explicit false", "set_option pp.explicit true")
    support = support.replace("set_option pp.notation true", "set_option pp.notation false")
    source = support + marker + "\n" + driver_template
    def names(values):
        return "#[" + ", ".join(json.dumps(n) + ".toName" for n in values) + "]"
    policy = "Json.mkObj [" + ", ".join("(" + json.dumps(k) + ", toJson (" + str(v)
        + " : Nat))" for k, v in sorted(q["limits"].items())) + "]"
    substitutions = {"IMPORTS": "import " + q["target_module"], "EXPORTS": names(q["fqns"]),
        "SCOPE": json.dumps("\n".join(scope_modules)), "TARGET_MODULE": json.dumps(q["target_module"]) + ".toName",
        "QUERY_SHA": json.dumps(codec.digest(q)), "POLICY_JSON": policy,
        **{k.upper(): str(v) for k, v in q["limits"].items()}}
    for key, value in substitutions.items():
        source = source.replace("__" + key + "__", value)
    if q["schema"] in ALL_COMPANION_QUERY_SCHEMAS:
        item = q["semantic_inspection"]
        need(set(item["scope_modules"]) <= set(scope_modules), "COMPANION_SCOPE_NOT_LOADED")
        # Preserve V2's exact historical source. V3 changes only how the same
        # extractor identifies an already loaded artifact; its real Expr records
        # still go through the existing complete old parser.
        data = "\nset_option pp.explicit false\nset_option pp.notation true\n"
        for label, values in (("exports", item["exports"]), ("scope", item["scope_modules"])):
            data += ("private def FPGCompanion" + label + "Data : String := "
                     + json.dumps("\n".join(values)) + "\n")
        companion = old_driver
        if q["schema"] in {REGION_COMPANION_QUERY_SCHEMA, FULL_SCOPE_COMPANION_QUERY_SCHEMA}:
            lookup = "      let path ← findOLean moduleName\n"
            need(companion.count(lookup) == 1, "COMPANION_ORIGINAL_PATH_LOOKUP")
            companion = companion.replace(lookup,
                "      let path ← FPG.CompanionRegions.loadedOLean env moduleName\n", 1)
            data += REGION_COMPANION_HELPER
        replacements = {
            "EXPORTS": '(FPGCompanionexportsData.splitOn "\\n").toArray.map String.toName',
            "SCOPE": '(FPGCompanionscopeData.splitOn "\\n").toArray.map String.toName',
            "POLICY_JSON": "Json.mkObj [" + ", ".join("(" + json.dumps(k) + ", toJson (" + str(v)
                + " : Nat))" for k, v in sorted(item["limits"].items())) + "]",
            **{k.upper(): str(v) for k, v in item["limits"].items()}}
        for key, value in replacements.items():
            companion = companion.replace("__" + key + "__", value)
        source += data + companion
    need(not re.search(r"__[A-Z_]+__", source), "UNEXPANDED_TEMPLATE")
    need(len(source.encode("utf-8")) <= inputs.MAX_SOURCE_BYTES, "SOURCE_BYTES")
    return source


# Explicit semantic-only observation. This does not claim the full metadata DAG.
SEMANTIC_OBSERVER_QUERY_SCHEMA = "LEAN_BOUNDED_COMPACT_SEMANTIC_OBSERVER_QUERY_V1"
SEMANTIC_OBSERVER_PACKAGE_SCHEMA = "LEAN_COMPACT_SEMANTIC_OBSERVER_PREPARATION_V1"
SEMANTIC_OBSERVER_OBSERVATION_SCHEMA = "LEAN_COMPACT_SEMANTIC_OBSERVER_OBSERVATION_V1"
SEMANTIC_OBSERVER_LIMITS = {k: CAPS[k] for k in sorted(codec.LIMIT_KEYS)}
SEMANTIC_OBSERVER_LIMITS.update(max_declarations=4096, max_batch_bytes=8 << 20)


def semantic_observer_query(value, *, exports, modules):
    """Select the complete local basis closure; keep the true producer subject."""
    base = _checked_data_query(value)
    need(base["schema"] == QUERY_SCHEMA, "SEMANTIC_BASE_QUERY_VERSION")
    selection = local_module_scope_v3(base["target_module"], modules)
    result = {"schema": SEMANTIC_OBSERVER_QUERY_SCHEMA,
        "target_module": base["target_module"], "fqns": base["fqns"],
        "exports": sorted(exports), "scope_modules": selection["modules"],
        "source_bytes": selection["source_bytes"], "limits": dict(SEMANTIC_OBSERVER_LIMITS)}
    return _checked_semantic_observer_query(result)


def _checked_semantic_observer_query(value):
    need(type(value) is dict and set(value) == {"schema", "target_module", "fqns",
         "exports", "scope_modules", "source_bytes", "limits"}
         and value["schema"] == SEMANTIC_OBSERVER_QUERY_SCHEMA, "SEMANTIC_QUERY_FIELDS")
    base = query(value["target_module"], value["fqns"])
    need(value["fqns"] == base["fqns"], "SEMANTIC_PRODUCER_SUBJECT_ORDER")
    names = value["exports"]
    need(type(names) is list and 0 < len(names) <= 32 and names == sorted(set(names))
         and all(type(n) is str and FQN.fullmatch(n) for n in names)
         and set(value["fqns"]) <= set(names), "SEMANTIC_EXACT_EXPORTS")
    scope = value["scope_modules"]
    need(type(scope) is list and 0 < len(scope) <= FULL_SCOPE_MAX_LOCAL_MODULES
         and scope == sorted(set(scope))
         and all(type(n) is str and MODULE.fullmatch(n) and n.startswith("FinitePGroups.") for n in scope)
         and value["target_module"] in scope, "SEMANTIC_EXACT_LOCAL_SCOPE")
    need(type(value["source_bytes"]) is int
         and 0 <= value["source_bytes"] <= FULL_SCOPE_MAX_SOURCE_BYTES, "SEMANTIC_SOURCE_BYTES")
    need(type(value["limits"]) is dict and value["limits"] == SEMANTIC_OBSERVER_LIMITS,
         "SEMANTIC_FIXED_LIMITS")
    codec.limits_checked(value["limits"])
    return value


def _render_semantic_observer_source(*, query_value, scope_modules, shared_template):
    q = _checked_semantic_observer_query(query_value)
    available = _scope(scope_modules)
    need(set(q["scope_modules"]) <= set(available), "SEMANTIC_SCOPE_OUTSIDE_BASIS")
    template = _compact_semantic_template(shared_template)
    return inspection_source.render_inspector(template, exports=q["exports"],
        scope=q["scope_modules"], limits={k: q["limits"][k] for k in sorted(codec.LIMIT_KEYS)})


_COMPACT_NATIVE_HELPERS = 'namespace FPG.BoundedSemanticCompact\n\nstructure WireState where\n  used : Nat := 0\n  atoms : Std.HashMap String Nat := {}\n  modules : Std.HashMap String Nat := {}\n  symbols : Std.HashMap Name Nat := {}\n\nabbrev WireM := StateT WireState MetaM\n\ndef field (row : Json) (key : String) : MetaM Json := do\n  match row.getObjVal? key with\n  | .ok value => pure value\n  | .error _ => throwError "FPG_COMPACT_INTERNAL:FIELD:{key}"\n\ndef array (value : Json) : MetaM (Array Json) := do\n  match value with\n  | .arr values => pure values\n  | _ => throwError "FPG_COMPACT_INTERNAL:ARRAY"\n\ndef checkLogical (wirePrefix : String) (row : Json) (maxRecord : Nat) : MetaM Unit := do\n  if wirePrefix.utf8ByteSize + row.compress.utf8ByteSize + 1 > maxRecord then\n    throwError "FPG_BOUNDED_LIMIT:RECORD_BYTES"\n\ndef lzKey (data : ByteArray) (offset : Nat) : Nat :=\n  (((data.get! offset).toNat * 257 + (data.get! (offset + 1)).toNat) * 257 +\n    (data.get! (offset + 2)).toNat) % 4096\n\ndef lzPack (data : ByteArray) : ByteArray := Id.run do\n  let mut positions : Array Nat := Array.replicate 4096 0\n  let mut output := ByteArray.emptyWithCapacity data.size\n  let mut cursor := 0\n  while cursor < data.size do\n    let flagOffset := output.size\n    output := output.push 0\n    let mut flags := 0\n    for bit in [0:8] do\n      if cursor < data.size then\n        let mut count := 0\n        let mut previous := 0\n        if cursor + 2 < data.size then\n          let marker := positions[lzKey data cursor]!\n          if 0 < marker then\n            previous := marker - 1\n            if previous < cursor then\n              if cursor - previous ≤ 4096 then\n                if data.get! previous == data.get! cursor &&\n                    data.get! (previous + 1) == data.get! (cursor + 1) &&\n                    data.get! (previous + 2) == data.get! (cursor + 2) then\n                  count := 3\n                  let bound := min 18 (data.size - cursor)\n                  let mut matching := true\n                  for _ in [3:18] do\n                    if matching then\n                      if count < bound then\n                        if data.get! (previous + count) == data.get! (cursor + count) then\n                          count := count + 1\n                        else\n                          matching := false\n                      else\n                        matching := false\n        let stop :=\n          if 3 ≤ count then cursor + count\n          else cursor + 1\n        if 3 ≤ count then\n          flags := flags + 2 ^ bit\n          let code := (cursor - previous - 1) * 16 + (count - 3)\n          output := (output.push (UInt8.ofNat (code % 256))).push (UInt8.ofNat (code / 256))\n        else\n          output := output.push (data.get! cursor)\n        while cursor < stop do\n          if cursor + 2 < data.size then\n            positions := positions.set! (lzKey data cursor) (cursor + 1)\n          cursor := cursor + 1\n    output := output.set! flagOffset (UInt8.ofNat flags)\n  return output\n\ndef lzBase64 (data : ByteArray) : MetaM String := do\n  let alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toUTF8\n  let mut output := ByteArray.emptyWithCapacity (4 * ((data.size + 2) / 3))\n  let mut cursor := 0\n  while cursor < data.size do\n    let first := (data.get! cursor).toNat\n    let second := if cursor + 1 < data.size then (data.get! (cursor + 1)).toNat else 0\n    let third := if cursor + 2 < data.size then (data.get! (cursor + 2)).toNat else 0\n    output := output.push (alphabet.get! (first / 4))\n    output := output.push (alphabet.get! ((first % 4) * 16 + second / 16))\n    output := output.push\n      (if cursor + 1 < data.size then alphabet.get! ((second % 16) * 4 + third / 64) else 61)\n    output := output.push\n      (if cursor + 2 < data.size then alphabet.get! (third % 64) else 61)\n    cursor := cursor + 3\n  match String.fromUTF8? output with\n  | some value => return value\n  | none => throwError "FPG_COMPACT_INTERNAL:BASE64_ASCII"\n\ndef emitWire (wirePrefix : String) (row : Json) (maxRecord maxBatch : Nat) : WireM Unit := do\n  let raw := row.compress\n  let original := wirePrefix ++ raw\n  let originalSize := original.utf8ByteSize + 1\n  if originalSize > maxRecord then throwError "FPG_BOUNDED_LIMIT:RECORD_BYTES"\n  let mut line := original\n  if wirePrefix == "FPG_SEMANTIC_DECL_V1 " then\n    let data := raw.toUTF8\n    let packed := lzPack data\n    let packedPrefix := "FPG_SEMANTIC_DECL_LZ_V1 "\n    let predictedSize := packedPrefix.utf8ByteSize + (toString data.size).utf8ByteSize +\n      4 * ((packed.size + 2) / 3) + 6\n    if predictedSize < originalSize then\n      let encoded ← lzBase64 packed\n      let frame := packedPrefix ++ (Json.arr #[toJson data.size, toJson encoded]).compress\n      unless frame.utf8ByteSize + 1 == predictedSize do\n        throwError "FPG_COMPACT_INTERNAL:PACKED_FRAME_SIZE"\n      line := frame\n  let size := line.utf8ByteSize + 1\n  if size > maxRecord then throwError "FPG_BOUNDED_LIMIT:RECORD_BYTES"\n  let state ← get\n  if state.used + size > maxBatch then throwError "FPG_BOUNDED_LIMIT:BATCH_BYTES"\n  IO.println line\n  set { state with used := state.used + size }\n\ndef atom (parts : Json) (maxRecord maxBatch : Nat) : WireM Nat := do\n  let key := parts.compress\n  if let some index := (← get).atoms[key]? then return index\n  let index := (← get).atoms.size\n  emitWire "FPG_SEMANTIC_ATOM_V1 " (Json.arr #[toJson index, parts]) maxRecord maxBatch\n  modify fun state => { state with atoms := state.atoms.insert key index }\n  return index\n\ndef moduleName (name : Name) (maxRecord maxBatch : Nat) : WireM Nat := do\n  let key := name.toString\n  if let some index := (← get).modules[key]? then return index\n  let index := (← get).modules.size\n  emitWire "FPG_SEMANTIC_ORIGIN_V1 " (Json.arr #[toJson index, toJson key]) maxRecord maxBatch\n  modify fun state => { state with modules := state.modules.insert key index }\n  return index\n\ndef symbol (env : Environment) (name : Name) (maxRecord maxBatch : Nat) : WireM Nat := do\n  if let some index := (← get).symbols[name]? then return index\n  let origin := match env.getModuleIdxFor? name with\n    | some idx => env.header.modules[idx.toNat]!.module\n    | none => Name.str Name.anonymous "_LEAN_KERNEL_"\n  let aid ← atom (Json.arr (FPG.BoundedInspection.nameParts name)) maxRecord maxBatch\n  let mid ← moduleName origin maxRecord maxBatch\n  let index := (← get).symbols.size\n  emitWire "FPG_SEMANTIC_SYMBOL_V1 "\n    (Json.arr #[toJson index, toJson aid, toJson name.toString, toJson mid]) maxRecord maxBatch\n  modify fun state => { state with symbols := state.symbols.insert name index }\n  return index\n\ndef symbolIds (env : Environment) (names : Array Name) (maxRecord maxBatch : Nat) : WireM Json := do\n  let values ← names.mapM fun name => do\n    let index ← symbol env name maxRecord maxBatch\n    pure (toJson index)\n  return Json.arr values\n\ndef expr (value : Json) (maxRecord maxBatch : Nat) : WireM Json := do\n  if value == Json.null then return Json.null\n  let root ← field value "root"\n  let nodes ← array (← field value "nodes")\n  let levels ← array (← field value "levels")\n  let mut compactNodes : Array Json := #[]\n  for value in nodes do\n    let node ← array value\n    let tag := node[0]!\n    if tag == toJson "const" || tag == toJson "lam" || tag == toJson "forall" ||\n        tag == toJson "let" || tag == toJson "proj" then\n      let index ← atom node[1]! maxRecord maxBatch\n      compactNodes := compactNodes.push (Json.arr (node.set! 1 (toJson index)))\n    else\n      compactNodes := compactNodes.push value\n  let mut compactLevels : Array Json := #[]\n  for value in levels do\n    let node ← array value\n    if node[0]! == toJson "param" then\n      let index ← atom node[1]! maxRecord maxBatch\n      compactLevels := compactLevels.push (Json.arr (node.set! 1 (toJson index)))\n    else\n      compactLevels := compactLevels.push value\n  return Json.mkObj [("codec", toJson "LEAN_EXPR_DAG_ATOM_REFERENCE_JSON_V1"),\n    ("root", root), ("nodes", Json.arr compactNodes), ("levels", Json.arr compactLevels)]\n\ndef same (left right : Json) : MetaM Unit := do\n  unless left.compress == right.compress do\n    throwError "FPG_COMPACT_INTERNAL:LOSSLESS_BINDING"\n\ndef declaration (env : Environment) (name : Name)\n    (typeDeps bodyDeps deps axioms : Array Name) (row : Json)\n    (maxRecord maxBatch : Nat) : WireM Unit := do\n  checkLogical "FPG_BOUNDED_DECL_V2 " row maxRecord\n  same (← field row "name") (toJson name.toString)\n  same (← field row "name_components") (Json.arr (FPG.BoundedInspection.nameParts name))\n  same (← field row "type_dependencies") (FPG.BoundedInspection.strings typeDeps)\n  same (← field row "body_dependencies") (FPG.BoundedInspection.strings bodyDeps)\n  same (← field row "dependencies") (FPG.BoundedInspection.strings deps)\n  same (← field row "axioms") (FPG.BoundedInspection.strings axioms)\n  let some ownIdx := env.getModuleIdxFor? name | throwError "FPG_COMPACT_INTERNAL:OWN_ORIGIN"\n  same (← field row "declaring_module") (toJson env.header.modules[ownIdx.toNat]!.module.toString)\n  let mut union : NameSet := {}\n  for dep in typeDeps ++ bodyDeps do union := union.insert dep\n  same (FPG.BoundedInspection.strings deps)\n    (FPG.BoundedInspection.strings (union.toArray.qsort Name.lt))\n  let mut origins : Array Json := #[]\n  for dep in deps do\n    let origin := match env.getModuleIdxFor? dep with\n      | some idx => env.header.modules[idx.toNat]!.module\n      | none => Name.str Name.anonymous "_LEAN_KERNEL_"\n    origins := origins.push (Json.arr #[toJson dep.toString, toJson origin.toString])\n  same (← field row "dependency_origins") (Json.arr origins)\n  let sid ← symbol env name maxRecord maxBatch\n  let typeIds ← symbolIds env typeDeps maxRecord maxBatch\n  let bodyIds ← symbolIds env bodyDeps maxRecord maxBatch\n  let axiomIds ← symbolIds env axioms maxRecord maxBatch\n  let levels ← array (← field row "level_parameters")\n  let levelIds ← levels.mapM fun parts => do\n    let index ← atom parts maxRecord maxBatch\n    pure (toJson index)\n  let typ ← expr (← field row "type_expr") maxRecord maxBatch\n  let defn ← expr (← field row "definition_expr") maxRecord maxBatch\n  let kind ← field row "declaration_kind"\n  let pretty ← field row "elaborated_type"\n  let status ← field row "body_status"\n  let bodyCodec ← field row "body_representation"\n  let authoritative ← field row "type_display_authoritative"\n  let typeCount ← field row "type_scan_nodes"\n  let bodyCount ← field row "body_scan_nodes"\n  emitWire "FPG_SEMANTIC_DECL_V1 "\n    (Json.arr #[toJson sid, Json.arr levelIds, kind, pretty, typ, defn, status,\n      bodyCodec, authoritative, typeIds, bodyIds, axiomIds, typeCount, bodyCount])\n    maxRecord maxBatch\n\ndef emitSimple (wirePrefix : String) (row : Json) (maxRecord maxBatch : Nat) : WireM Unit := do\n  checkLogical wirePrefix row maxRecord\n  let tag ←\n    if wirePrefix == "FPG_BOUNDED_HEADER_V2 " then pure "FPG_SEMANTIC_HEADER_V1 "\n    else if wirePrefix == "FPG_BOUNDED_MODULE_V2 " then pure "FPG_SEMANTIC_MODULE_V1 "\n    else throwError "FPG_COMPACT_INTERNAL:SIMPLE_TAG"\n  emitWire tag row maxRecord maxBatch\n\ndef footer (names : Array Name) (row : Json) (maxRecord maxBatch : Nat) : WireM Unit := do\n  checkLogical "FPG_BOUNDED_FOOTER_V2 " row maxRecord\n  same (← field row "declarations") (FPG.BoundedInspection.strings names)\n  let ids ← names.mapM fun name => do\n    let some index := (← get).symbols[name]? | throwError "FPG_COMPACT_INTERNAL:FOOTER_SYMBOL"\n    pure (toJson index)\n  let count ← field row "count"\n  let complete ← field row "complete"\n  emitWire "FPG_SEMANTIC_FOOTER_V1 " (Json.mkObj [\n    ("schema", toJson "FPG_COMPACT_SEMANTIC_COMPLETE_V1"),\n    ("declarations", Json.arr ids), ("count", count), ("complete", complete)])\n    maxRecord maxBatch\n\nend FPG.BoundedSemanticCompact\n'


def _compact_semantic_template(shared_template):
    """Fixed source-only transport; no parser, runtime or subprocess dependency."""
    changes = [
        ("end FPG.BoundedInspection\n\nrun_cmd",
         "end FPG.BoundedInspection\n\n" + REGION_COMPANION_HELPER + "\n" + _COMPACT_NATIVE_HELPERS + "\nrun_cmd"),
        ("      let path ← findOLean moduleName\n",
         "      let path ← FPG.CompanionRegions.loadedOLean env moduleName\n"),
        ("let output : StateT Nat MetaM Unit := do",
         "let output : FPG.BoundedSemanticCompact.WireM Unit := do"),
        ("FPG.BoundedInspection.emit p r maxRecord maxBatch",
         "FPG.BoundedSemanticCompact.emitSimple p r maxRecord maxBatch"),
        ('toJson "FPG_BOUNDED_INSPECTION_V2"', 'toJson "FPG_COMPACT_SEMANTIC_INSPECTION_V1"'),
        ('      emit "FPG_BOUNDED_DECL_V2 " (Json.mkObj [',
         '      let originalRow := Json.mkObj ['),
        ('("type_scan_nodes", toJson typeNodes), ("body_scan_nodes", toJson bodyNodes)])',
         '("type_scan_nodes", toJson typeNodes), ("body_scan_nodes", toJson bodyNodes)]\n'
         '      FPG.BoundedSemanticCompact.declaration env name typeDeps bodyDeps deps\n'
         '        (axioms.qsort Name.lt) originalRow maxRecord maxBatch'),
        ('    emit "FPG_BOUNDED_FOOTER_V2 " (Json.mkObj [',
         '    let originalFooter := Json.mkObj ['),
        ('("count", toJson seen.size), ("complete", toJson true)])',
         '("count", toJson seen.size), ("complete", toJson true)]\n'
         '    FPG.BoundedSemanticCompact.footer (seen.toArray.qsort Name.lt)\n'
         '      originalFooter maxRecord maxBatch'),
        ("discard <| output.run' 0", "discard <| output.run' {}"),
    ]
    result = shared_template
    for old, new in changes:
        need(result.count(old) == 1, "COMPACT_FIXED_SHARED_TEMPLATE")
        result = result.replace(old, new, 1)
    return result
