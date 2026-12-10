__IMPORTS__
import Lean

/-! Versioned, bounded declaration inspection.  This is an observation of the
loaded checked environment, not a fresh empty-kernel replay.  Proof terms stay
in the resolved .olean artifacts; no theorem proof is pretty-printed. -/
open Lean Elab Command Meta
set_option autoImplicit false
set_option pp.all false
set_option pp.universes true
set_option pp.fullNames true
set_option pp.explicit false
set_option pp.notation true
set_option pp.maxSteps __PP_STEPS__
set_option maxRecDepth __RECURSION_DEPTH__

namespace FPG.BoundedInspection

def nameParts : Name → Array Json
  | .anonymous => #[]
  | .str pre s => (nameParts pre).push (Json.arr #[toJson "s", toJson s])
  | .num pre n => (nameParts pre).push (Json.arr #[toJson "n", toJson n])

def binderTag : BinderInfo → String
  | .default => "explicit"
  | .implicit => "implicit"
  | .strictImplicit => "strict_implicit"
  | .instImplicit => "instance_implicit"

structure DagState where
  exprMemo : ExprStructMap Nat := {}
  levelMemo : LevelMap Nat := {}
  exprIntern : Std.HashMap String Nat := {}
  levelIntern : Std.HashMap String Nat := {}
  nodes : Array Json := #[]
  levels : Array Json := #[]

abbrev CodecM := StateT DagState MetaM

def room (limit : Nat) : CodecM Unit := do
  let state ← get
  if state.nodes.size + state.levels.size ≥ limit then
    throwError "FPG_BOUNDED_LIMIT:TYPE_NODES"

partial def levelDag (u : Level) (depth maxDepth limit : Nat) : CodecM Nat := do
  if depth > maxDepth then throwError "FPG_BOUNDED_LIMIT:TYPE_DEPTH"
  if let some idx := (← get).levelMemo[u]? then return idx
  let child := fun v => levelDag v (depth+1) maxDepth limit
  let node : Json ← match u with
    | .zero => pure (Json.arr #[toJson "zero"])
    | .succ v => do
        let vIdx ← child v
        pure (Json.arr #[toJson "succ", toJson vIdx])
    | .max a b => do
        let aIdx ← child a
        let bIdx ← child b
        pure (Json.arr #[toJson "max", toJson aIdx, toJson bIdx])
    | .imax a b => do
        let aIdx ← child a
        let bIdx ← child b
        pure (Json.arr #[toJson "imax", toJson aIdx, toJson bIdx])
    | .param n => pure (Json.arr #[toJson "param", Json.arr (nameParts n)])
    | .mvar _ => throwError "FPG_BOUNDED_UNCLOSED:LEVEL_MVAR"
  let key := node.compress
  let state ← get
  if let some idx := state.levelIntern[key]? then
    set { state with levelMemo := state.levelMemo.insert u idx }
    return idx
  room limit
  let idx := state.levels.size
  set { state with levelMemo := state.levelMemo.insert u idx, levelIntern := state.levelIntern.insert key idx, levels := state.levels.push node }
  return idx

partial def exprDag (e : Expr) (depth maxDepth limit : Nat) : CodecM Nat := do
  if depth > maxDepth then throwError "FPG_BOUNDED_LIMIT:TYPE_DEPTH"
  if let .mdata _ body := e then
    return ← exprDag body depth maxDepth limit
  let exprKey : ExprStructEq := ⟨e⟩
  if let some idx := (← get).exprMemo[exprKey]? then return idx
  let child := fun x => exprDag x (depth+1) maxDepth limit
  let node : Json ← match e with
    | .bvar i => pure (Json.arr #[toJson "bvar", toJson i])
    | .fvar _ => throwError "FPG_BOUNDED_UNCLOSED:FVAR"
    | .mvar _ => throwError "FPG_BOUNDED_UNCLOSED:MVAR"
    | .sort u => do
        let uIdx ← levelDag u (depth+1) maxDepth limit
        pure (Json.arr #[toJson "sort", toJson uIdx])
    | .const n us => do
        let levels ← us.toArray.mapM fun u => levelDag u (depth+1) maxDepth limit
        pure (Json.arr #[toJson "const", Json.arr (nameParts n), Json.arr (levels.map toJson)])
    | .app f a => do
        let fIdx ← child f
        let aIdx ← child a
        pure (Json.arr #[toJson "app", toJson fIdx, toJson aIdx])
    | .lam n typ body info => do
        let tIdx ← child typ
        let bIdx ← child body
        pure (Json.arr #[toJson "lam", Json.arr (nameParts n), toJson (binderTag info), toJson tIdx, toJson bIdx])
    | .forallE n typ body info => do
        let tIdx ← child typ
        let bIdx ← child body
        pure (Json.arr #[toJson "forall", Json.arr (nameParts n), toJson (binderTag info), toJson tIdx, toJson bIdx])
    | .letE n typ value body nondep => do
        let tIdx ← child typ
        let vIdx ← child value
        let bIdx ← child body
        pure (Json.arr #[toJson "let", Json.arr (nameParts n), toJson nondep, toJson tIdx, toJson vIdx, toJson bIdx])
    | .lit (.natVal n) => pure (Json.arr #[toJson "nat", toJson n])
    | .lit (.strVal s) => pure (Json.arr #[toJson "string", toJson s])
    | .mdata _ _ => throwError "FPG_BOUNDED_INTERNAL:METADATA_BRANCH"
    | .proj n i body => do
        let bIdx ← child body
        pure (Json.arr #[toJson "proj", Json.arr (nameParts n), toJson i, toJson bIdx])
  let key := node.compress
  let state ← get
  if let some idx := state.exprIntern[key]? then
    set { state with exprMemo := state.exprMemo.insert exprKey idx }
    return idx
  room limit
  let idx := state.nodes.size
  set { state with exprMemo := state.exprMemo.insert exprKey idx, exprIntern := state.exprIntern.insert key idx, nodes := state.nodes.push node }
  return idx

def encodedExpr (e : Expr) (maxDepth limit : Nat) : MetaM Json := do
  let (root, state) ← (exprDag e 0 maxDepth limit).run {}
  return Json.mkObj [("codec", toJson "LEAN_EXPR_DAG_JSON_MDATA_ERASED_V1"),
    ("root", toJson root), ("nodes", Json.arr state.nodes), ("levels", Json.arr state.levels)]

def scanConstants (initial : Expr) (limit : Nat) : MetaM (Array Name × Nat) := do
  let mut todo : Array Expr := #[initial]
  let mut seen : ExprSet := {}
  let mut deps : NameSet := {}
  let mut count := 0
  while !todo.isEmpty do
    let e := todo.back!
    todo := todo.pop
    if seen.contains e then continue
    if count ≥ limit then throwError "FPG_BOUNDED_LIMIT:EXPRESSION_NODES"
    count := count + 1
    seen := seen.insert e
    match e with
    | .const n _ => deps := deps.insert n
    | .app f a => todo := (todo.push f).push a
    | .lam _ t b _ | .forallE _ t b _ => todo := (todo.push t).push b
    | .letE _ t v b _ => todo := ((todo.push t).push v).push b
    | .mdata _ b => todo := todo.push b
    | .proj n _ b => deps := deps.insert n; todo := todo.push b
    | .fvar _ | .mvar _ => throwError "FPG_BOUNDED_UNCLOSED:DEPENDENCY_EXPR"
    | _ => pure ()
  return (deps.toArray.qsort Name.lt, count)

def kind (ci : ConstantInfo) : String :=
  match ci with
  | .defnInfo _ => "definition"
  | .thmInfo _ => "theorem"
  | .opaqueInfo _ => "opaque"
  | .axiomInfo _ => "axiom"
  | .ctorInfo _ => "constructor"
  | .recInfo _ => "recursor"
  | .inductInfo _ => "inductive"
  | .quotInfo _ => "quotient"

def strings (xs : Array Name) : Json :=
  Json.arr (xs.map fun n => toJson n.toString)

def emit (recordPrefix : String) (row : Json) (maxRecord maxBatch : Nat) : StateT Nat MetaM Unit := do
  let line := recordPrefix ++ row.compress
  let size := line.utf8ByteSize + 1
  if size > maxRecord then throwError "FPG_BOUNDED_LIMIT:RECORD_BYTES"
  let used ← get
  if used + size > maxBatch then throwError "FPG_BOUNDED_LIMIT:BATCH_BYTES"
  IO.println line
  set (used + size)

end FPG.BoundedInspection

run_cmd liftTermElabM do
  let env := (← getEnv).setExporting false
  let exports : Array Name := __EXPORTS__
  let scope : Array Name := __SCOPE__
  let maxDecl : Nat := __MAX_DECLARATIONS__
  let maxExpr : Nat := __MAX_EXPRESSION_NODES__
  let maxType : Nat := __MAX_TYPE_NODES__
  let maxDepth : Nat := __MAX_TYPE_DEPTH__
  let maxRecord : Nat := __MAX_RECORD_BYTES__
  let maxBatch : Nat := __MAX_BATCH_BYTES__
  let maxDeps : Nat := __MAX_DEPENDENCIES__
  let policy : Json := __POLICY_JSON__
  if exports.isEmpty || exports.size > maxDecl || scope.isEmpty || scope.size > maxDecl then
    throwError "FPG_BOUNDED_QUERY_SIZE"
  let output : StateT Nat MetaM Unit := do
    let emit := fun p r => FPG.BoundedInspection.emit p r maxRecord maxBatch
    emit "FPG_BOUNDED_HEADER_V2 " (Json.mkObj [
      ("schema", toJson "FPG_BOUNDED_INSPECTION_V2"),
      ("exports", FPG.BoundedInspection.strings exports),
      ("scope_modules", FPG.BoundedInspection.strings scope),
      ("limits", policy),
      ("type_codec", toJson "LEAN_EXPR_DAG_JSON_MDATA_ERASED_V1"),
      ("type_display_mode", toJson "NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN"),
      ("body_identity_codec", toJson "RESOLVED_MODULE_ARTIFACTS_AND_FQN_V1"),
      ("assurance", toJson "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY")])
    for moduleName in scope do
      let some idx := env.getModuleIdx? moduleName | throwError "missing module {moduleName}"
      let path ← findOLean moduleName
      let oleanExists ← path.pathExists
      unless oleanExists do throwError "missing olean {moduleName}"
      let normalized ← realPathNormalized path
      let md := env.header.moduleData[idx.toNat]!
      let imports := md.imports.map fun i => Json.mkObj [
        ("module", toJson i.module.toString), ("import_all", toJson i.importAll),
        ("exported", toJson i.isExported), ("meta", toJson i.isMeta)]
      emit "FPG_BOUNDED_MODULE_V2 " (Json.mkObj [
        ("module", toJson moduleName.toString), ("olean_path", toJson normalized.toString),
        ("imports", Json.arr imports), ("has_data", toJson env.header.modules[idx.toNat]!.hasData)])
    let mut todo := exports
    let mut seen : NameSet := {}
    while !todo.isEmpty do
      let name := todo.back!
      todo := todo.pop
      if seen.contains name then continue
      if seen.size ≥ maxDecl then throwError "FPG_BOUNDED_LIMIT:DECLARATIONS"
      seen := seen.insert name
      let some ci := env.checked.get.find? name | throwError "missing checked constant {name}"
      let some origin := env.getModuleIdxFor? name | throwError "missing declaration origin {name}"
      let declaringModule := env.header.modules[origin.toNat]!.module
      unless scope.contains declaringModule do throwError "declaration outside local scope {name}"
      let body := ci.value? (allowOpaque := true)
      let (typeDeps, typeNodes) ← FPG.BoundedInspection.scanConstants ci.type maxExpr
      let (bodyDeps, bodyNodes) ← match body with
        | some value => FPG.BoundedInspection.scanConstants value maxExpr
        | none => pure (#[], 0)
      if typeDeps.size + bodyDeps.size > maxDeps then throwError "FPG_BOUNDED_LIMIT:DEPENDENCIES"
      let mut allDeps : NameSet := {}
      for dep in typeDeps ++ bodyDeps do allDeps := allDeps.insert dep
      let deps := allDeps.toArray.qsort Name.lt
      let mut origins : Array Json := #[]
      for dep in deps do
        let originName := match env.getModuleIdxFor? dep with
          | some idx => env.header.modules[idx.toNat]!.module
          | none => `_LEAN_KERNEL_
        origins := origins.push (Json.arr #[toJson dep.toString, toJson originName.toString])
        if scope.contains originName then todo := todo.push dep
      let typ ← FPG.BoundedInspection.encodedExpr ci.type maxDepth maxType
      let pretty := (← ppExpr ci.type).pretty
      let defExpr ← match ci with
        | .defnInfo value => FPG.BoundedInspection.encodedExpr value.value maxDepth maxType
        | _ => pure Json.null
      let axioms ← collectAxioms name
      emit "FPG_BOUNDED_DECL_V2 " (Json.mkObj [
        ("name", toJson name.toString),
        ("name_components", Json.arr (FPG.BoundedInspection.nameParts name)),
        ("level_parameters", Json.arr (ci.levelParams.toArray.map fun n => Json.arr (FPG.BoundedInspection.nameParts n))),
        ("declaration_kind", toJson (FPG.BoundedInspection.kind ci)),
        ("declaring_module", toJson declaringModule.toString),
        ("elaborated_type", toJson pretty), ("type_expr", typ),
        ("type_display_authoritative", toJson false),
        ("definition_expr", defExpr),
        ("body_status", toJson (if body.isSome then "PRESENT" else "NO_BODY")),
        ("body_representation", toJson (if body.isSome then "RESOLVED_MODULE_ARTIFACTS_AND_FQN_V1" else "NO_BODY")),
        ("type_dependencies", FPG.BoundedInspection.strings typeDeps),
        ("body_dependencies", FPG.BoundedInspection.strings bodyDeps),
        ("dependencies", FPG.BoundedInspection.strings deps),
        ("dependency_origins", Json.arr origins),
        ("axioms", FPG.BoundedInspection.strings (axioms.qsort Name.lt)),
        ("type_scan_nodes", toJson typeNodes), ("body_scan_nodes", toJson bodyNodes)])
    emit "FPG_BOUNDED_FOOTER_V2 " (Json.mkObj [
      ("schema", toJson "FPG_BOUNDED_INSPECTION_COMPLETE_V2"),
      ("declarations", FPG.BoundedInspection.strings (seen.toArray.qsort Name.lt)),
      ("count", toJson seen.size), ("complete", toJson true)])
  discard <| output.run' 0
