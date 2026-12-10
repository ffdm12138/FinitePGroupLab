/-
Full ARCH2 collector candidate. Static preparation only; not yet compiled.
The target environment is distinct from this program's own Lean tool environment.
One explicitly named command imports the fixed target union, records actual mapped
regions, replays its complete safe constant map into an empty kernel environment,
then checks each original type/body in that reconstructed environment.
-/
import Lean
import Lean.Replay
import Lean.Setup
import Lean.Util.FoldConsts
import Lean.Data.Json.Parser
import Lean.Data.Json.Printer

open Lean

namespace Arch2Collector

def schema := "ARCH2_DIRECT_UNION_WIRE_V1"
def mode := "collect-and-replay-union"
def wirePrefix := "FPG_ARCH2_DIRECT_V1 "

def jNat (n : Nat) : Json := Json.num n
def nameComponents : Name → Array Json
  | .anonymous => #[]
  | .str p s => (nameComponents p).push (Json.arr #[Json.str "str", Json.str s])
  | .num p n => (nameComponents p).push (Json.arr #[Json.str "num", jNat n])
def nameJson (n : Name) : Json := Json.arr (nameComponents n)
def jNames (xs : Array Name) : Json := Json.arr (xs.map nameJson)

def need (ok : Bool) (message : String) : Except String Unit :=
  if ok then .ok () else .error message

def exactKeys (j : Json) (keys : List String) : Except String Unit := do
  let obj ← j.getObj?
  let actual := obj.foldl (init := ([] : List String)) fun xs k _ => k :: xs
  need (actual.length == keys.length && actual.all keys.contains) "unexpected JSON fields"

def decodeName (j : Json) : Except String Name := do
  let xs ← j.getArr?
  let mut n := Name.anonymous
  for x in xs do
    let pair ← x.getArr?
    need (pair.size == 2) "name component arity"
    let tag ← pair[0]!.getStr?
    if tag == "str" then
      n := .str n (← pair[1]!.getStr?)
    else if tag == "num" then
      n := .num n (← pair[1]!.getNat?)
    else
      throw "name component tag"
  return n

def decodeNames (j : Json) : Except String (Array Name) := do
  (← j.getArr?).mapM decodeName

def fromExcept {α : Type} (x : Except String α) : IO α :=
  match x with
  | .ok a => pure a
  | .error e => throw <| IO.userError e

def paths (j : Json) : Except String (Array System.FilePath) := do
  (← j.getArr?).mapM fun x => return System.FilePath.mk (← x.getStr?)

structure Input where
  subject : String
  locals : Array Name
  roots : Array Name
  targets : Array Name
  artifacts : NameMap ImportArtifacts
  artifactModules : Array Name
  dataNames : Array Name

def inputOfJson (j : Json) : Except String Input := do
  exactKeys j ["schema", "mode", "subject_sha256", "local_modules", "root_modules",
    "ordered_targets", "import_artifacts", "data_names"]
  need ((← (← j.getObjVal? "schema").getStr?) == schema) "wire schema"
  need ((← (← j.getObjVal? "mode").getStr?) == mode) "wire mode"
  let subject ← (← j.getObjVal? "subject_sha256").getStr?
  need (subject.length == 64) "subject digest"
  let locals ← decodeNames (← j.getObjVal? "local_modules")
  let roots ← decodeNames (← j.getObjVal? "root_modules")
  let targets ← decodeNames (← j.getObjVal? "ordered_targets")
  need (!locals.isEmpty && !targets.isEmpty) "empty scope"
  let mut artifacts : NameMap ImportArtifacts := {}
  let mut artifactModules := #[]
  for item in (← (← j.getObjVal? "import_artifacts").getArr?) do
    exactKeys item ["module", "olean_parts", "ir_parts"]
    let n ← decodeName (← item.getObjVal? "module")
    need (!n.isAnonymous && !(artifactModules.contains n)) "duplicate artifact module"
    let os ← paths (← item.getObjVal? "olean_parts")
    let ir ← paths (← item.getObjVal? "ir_parts")
    need (!os.isEmpty && os.size <= 3 && ir.size <= 2) "invalid module data/IR part groups"
    artifacts := artifacts.insert n (ImportArtifacts.ofArrays #[os, ir])
    artifactModules := artifactModules.push n
  for n in targets do
    need (artifactModules.contains n) "target missing from explicit artifact map"
  return { subject := subject, locals := locals, roots := roots, targets := targets, artifacts := artifacts, artifactModules := artifactModules, dataNames := (← decodeNames (← j.getObjVal? "data_names")) }

def emit (kind : String) (fields : List (String × Json)) : IO Unit := do
  IO.println (wirePrefix ++ (Json.mkObj (("record", Json.str kind) :: fields)).compress)

def expression (e : Expr) : Json :=
  -- reprStr is an actual pinned Expr presentation, not a lossless source serializer.
  Json.mkObj [("text", Json.str (toString e)), ("expr", Json.str (reprStr e)),
    ("codec", Json.str "PINNED_EXPR_REPR_NOT_SOURCE_RECONSTRUCTION")]

def kindOf : ConstantInfo → String
  | .axiomInfo _ => "axiom"
  | .defnInfo _ => "definition"
  | .thmInfo _ => "theorem"
  | .opaqueInfo _ => "opaque"
  | .inductInfo _ => "inductive"
  | .ctorInfo _ => "constructor"
  | .recInfo _ => "recursor"
  | .quotInfo _ => "quotient"

def definitionSafety : ConstantInfo → Json
  | .defnInfo v => Json.str <| match v.safety with
      | .safe => "safe"
      | .unsafe => "unsafe"
      | .partial => "partial"
  | _ => Json.null

def structureOf : ConstantInfo → Json
  | .inductInfo v => Json.mkObj [
      ("tag", Json.str "inductive"), ("all", jNames v.all.toArray),
      ("constructors", jNames v.ctors.toArray), ("parameters", jNat v.numParams),
      ("indices", jNat v.numIndices), ("nested", jNat v.numNested),
      ("recursive", Json.bool v.isRec), ("reflexive", Json.bool v.isReflexive)]
  | .ctorInfo v => Json.mkObj [("tag", Json.str "constructor"),
      ("inductive", nameJson v.induct), ("index", jNat v.cidx),
      ("parameters", jNat v.numParams), ("fields", jNat v.numFields)]
  | .recInfo v => Json.mkObj [("tag", Json.str "recursor"),
      ("all", jNames v.all.toArray), ("parameters", jNat v.numParams),
      ("indices", jNat v.numIndices), ("motives", jNat v.numMotives),
      ("minors", jNat v.numMinors), ("k", Json.bool v.k),
      ("rules", Json.arr <| v.rules.toArray.map fun r => Json.mkObj [
        ("constructor", nameJson r.ctor), ("fields", jNat r.nfields),
        ("rhs", expression r.rhs), ("rhs_constants", jNames r.rhs.getUsedConstants)])]
  | .defnInfo v => Json.mkObj [("tag", Json.str "definition"), ("all", jNames v.all.toArray)]
  | .thmInfo v => Json.mkObj [("tag", Json.str "theorem"), ("all", jNames v.all.toArray)]
  | .opaqueInfo v => Json.mkObj [("tag", Json.str "opaque"), ("all", jNames v.all.toArray)]
  | .axiomInfo _ => Json.mkObj [("tag", Json.str "axiom")]
  | .quotInfo v => Json.mkObj [("tag", Json.str "quotient"), ("kind", Json.str <|
      match v.kind with | .type => "type" | .ctor => "constructor" | .lift => "lift" | .ind => "induction")]

def structuralNames : ConstantInfo → Array Name
  | .inductInfo v => v.all.toArray ++ v.ctors.toArray
  | .ctorInfo v => #[v.induct]
  | .recInfo v => v.all.toArray ++ v.rules.toArray.flatMap
      (fun r => #[r.ctor] ++ r.rhs.getUsedConstants)
  | .defnInfo v => v.all.toArray
  | .thmInfo v => v.all.toArray
  | .opaqueInfo v => v.all.toArray
  | _ => #[]

def kernelMessage (ex : Kernel.Exception) : IO String :=
  ex.toMessageData {} |>.toString

/-- This local context is fresh and the original checked closed type has no free
variables. A strictly increasing private FVarId is therefore unique in this context. -/
partial def returnsProp (env : Environment) (ty : Expr)
    (lctx : LocalContext := {}) (serial : Nat := 0) : Except Kernel.Exception Bool := do
  let whnf ← Kernel.whnf env lctx ty
  match whnf with
  | .forallE binder domain body bi =>
      let id : FVarId := ⟨Name.num (Name.str .anonymous "_arch2_telescope") serial⟩
      let ctx := lctx.mkLocalDecl id binder domain bi
      returnsProp env (body.instantiate1 (.fvar id)) ctx (serial + 1)
  | .sort level => return level == .zero
  | _ => return false

def checkOriginal (env : Environment) (ci : ConstantInfo) (allowData : Bool) : IO Json := do
  let mut errs : Array Json := #[]
  let mut typeChecked := false
  let mut bodyChecked := Json.null
  let mut proof := Json.null
  let mut predicate := Json.null
  let mut data := Json.null
  match Kernel.check env {} ci.type with
  | .error e => errs := errs.push (Json.str ("TYPE:" ++ (← kernelMessage e)))
  | .ok typeOfType =>
      typeChecked := true
      match Kernel.whnf env {} typeOfType with
      | .error e => errs := errs.push (Json.str ("TYPE_ROLE:" ++ (← kernelMessage e)))
      | .ok t => proof := Json.bool <| match t with | .sort l => l == .zero | _ => false
      match returnsProp env ci.type with
      | .error e => errs := errs.push (Json.str ("TELESCOPE:" ++ (← kernelMessage e)))
      | .ok p => predicate := Json.bool p
      if allowData then
        match Kernel.isDefEq env {} ci.type (.const (Name.str .anonymous "String") []) with
        | .error e => errs := errs.push (Json.str ("DATA_TYPE:" ++ (← kernelMessage e)))
        | .ok b => data := Json.bool b
  if let some body := ci.value? (allowOpaque := true) then
    match Kernel.check env {} body with
    | .error e =>
        bodyChecked := Json.bool false
        errs := errs.push (Json.str ("BODY:" ++ (← kernelMessage e)))
    | .ok inferred =>
        match Kernel.isDefEq env {} inferred ci.type with
        | .error e =>
            bodyChecked := Json.bool false
            errs := errs.push (Json.str ("BODY_TYPE:" ++ (← kernelMessage e)))
        | .ok b =>
            bodyChecked := Json.bool b
            if !b then errs := errs.push (Json.str "BODY_DECLARED_TYPE_MISMATCH")
  return Json.mkObj [
    ("stage", Json.str "AFTER_EMPTY_KERNEL_REPLAY_CHECK_ORIGINAL_EXPRESSIONS"),
    ("type_checked", Json.bool typeChecked), ("body_checked", bodyChecked),
    ("type_is_proof", proof), ("type_returns_prop", predicate), ("type_is_data", data),
    ("data_policy", if allowData then Json.str "EXPLICIT_NAME_AND_KERNEL_STRING_TYPE" else Json.null),
    ("errors", Json.arr errs)]

def unchecked (reason : String) : Json := Json.mkObj [
  ("stage", Json.str "NOT_CHECKED"), ("type_checked", Json.null), ("body_checked", Json.null),
  ("type_is_proof", Json.null), ("type_returns_prop", Json.null), ("type_is_data", Json.null),
  ("data_policy", Json.null), ("errors", Json.arr #[Json.str reason])]

def importRecord (i : Import) : Json := Json.mkObj [
  ("name", nameJson i.module), ("import_all", Json.bool i.importAll),
  ("exported", Json.bool i.isExported), ("meta", Json.bool i.isMeta)]

/-- No filesystem discovery or alternative default artifact is permitted. The
public importer may call findOLean on an omitted key, but its search path is empty,
so that branch necessarily throws before choosing a default file. -/
def importTarget (input : Input) : IO Environment := do
  let saved ← searchPathRef.get
  searchPathRef.set []
  try
    importModules (input.targets.map fun module => {module, importAll := true})
      {} (trustLevel := 0) (plugins := #[]) (leakEnv := false)
      (loadExts := false) (level := .private) (arts := input.artifacts)
  finally
    searchPathRef.set saved

unsafe def collectInEnv (env : Environment) (input : Input) : IO UInt32 := do
  -- This accessor forces the checked snapshot. Fold BOTH SMap backing maps.
  let actual := env.constants.fold (init := (#[] : Array (Name × ConstantInfo)))
    fun xs name info => xs.push (name, info)
  let mut cmap : Std.HashMap Name ConstantInfo := {}
  for (n, ci) in actual do
    if cmap.contains n || n != ci.name || n.isAnonymous then
      throw <| IO.userError "inconsistent/duplicate/anonymous checked constant"
    cmap := cmap.insert n ci
  emit "BEGIN" [("schema", Json.str schema), ("mode", Json.str mode),
    ("subject_sha256", Json.str input.subject),
    ("population_basis", Json.str "CHECKED_CONSTANTS_FULL_SMAP_FOLD"),
    ("all_names", jNames (actual.map (·.1))), ("count", jNat actual.size)]

  let mut headerNames := #[]
  for h : index in [:env.header.modules.size] do
    let m := env.header.modules[index]
    headerNames := headerNames.push m.module
    let some data := env.header.moduleData[index]? |
      throw <| IO.userError "moduleData/header index mismatch"
    emit "HEADER_MODULE" [
      ("index", jNat index), ("name", nameJson m.module),
      ("import", importRecord m.toImport), ("has_data", Json.bool m.hasData),
      ("ir_phases", Json.str (reprStr m.irPhases)), ("is_module", Json.bool data.isModule),
      ("imports", Json.arr (data.imports.map importRecord)),
      ("data_names", jNames data.constNames),
      ("extra_names", jNames data.extraConstNames)]
    if !(input.artifactModules.contains m.module) then
      throw <| IO.userError "actual imported module absent from explicit map"

  -- These values are actual reader-returned region metadata, never map echoes.
  for h : index in [:env.header.regions.size] do
    let r := env.header.regions[index]
    emit "REGION" [("index", jNat index), ("path", Json.str r.filePath.toString),
      ("mapped_bytes", jNat r.size.toNat), ("is_memory_mapped", Json.bool r.isMemoryMapped),
      ("basis", Json.str "COMPACTED_REGION_RETURNED_BY_ACTUAL_READ")]

  let mut originErrors := 0
  let mut localCount := 0
  let mut unimportedLocals : Array Name := #[]
  let mut grouped : Std.HashMap Name (Array Name) := {}
  for (name, _) in actual do
    if let some i := env.getModuleIdxFor? name then
      if let some m := env.header.modules[i]? then
        grouped := grouped.insert m.module ((grouped[m.module]?).getD #[] |>.push name)
  for n in input.locals do
    let names := (grouped[n]?).getD #[]
    let imported := headerNames.contains n
    if !imported then unimportedLocals := unimportedLocals.push n
    localCount := localCount + names.size
    emit "LOCAL_MODULE" [("name", nameJson n), ("names", jNames names),
      ("count", jNat names.size), ("observation", Json.str <|
        if !imported then "NOT_IMPORTED_UNPAID"
        else if names.isEmpty then "IMPORTED_ZERO" else "IMPORTED_NONEMPTY")]

  let mut skipped : Array Name := #[]
  for (name, ci) in actual do
    if ci.isUnsafe || ci.isPartial then skipped := skipped.push name
  emit "REPLAY_START" [("backend", Json.str "PINNED_EMPTY_KERNEL_DIRECT_UNION_REPLAY"),
    ("candidate_names", jNames (actual.map (·.1))), ("skipped_names", jNames skipped),
    ("safe_count", jNat (actual.size - skipped.size)),
    ("empty_initial_environment", Json.bool true)]
  let empty ← mkEmptyEnvironment (trustLevel := 0)
  let mut replayed : Option Environment := none
  let mut replayError := Json.null
  try
    let fresh ← empty.toKernelEnv.replay cmap
    replayed := some (Environment.ofKernelEnv fresh)
  catch e => replayError := Json.str e.toString
  emit "REPLAY_FINISH" [
    ("completed", Json.bool replayed.isSome), ("error", replayError),
    ("theorem_duplicate_rule", Json.str "PINNED_REPLAY_NAME_TYPE_LEVELS_ALL"),
    ("original_body_followup", Json.str "CHECK_EACH_ORIGINAL_BODY_IN_RECONSTRUCTED_ENV")]

  let mut checkErrors := 0
  for (name, ci) in actual do
    let origin := match env.getModuleIdxFor? name with
      | none => Json.null
      | some i => match env.header.modules[i]? with
        | none => Json.null
        | some m => Json.mkObj [("index", jNat i), ("module", nameJson m.module)]
    if origin.isNull then originErrors := originErrors + 1
    let body := (ci.value? (allowOpaque := true)).map expression |>.getD Json.null
    let typeEdges := ci.type.getUsedConstants
    let bodyEdges := (ci.value? (allowOpaque := true)).map Expr.getUsedConstants |>.getD #[]
    let supportEdges := structuralNames ci
    let checks ← if ci.isUnsafe || ci.isPartial then pure (unchecked "UNSAFE_OR_PARTIAL_PINNED_REPLAY_SKIP")
      else match replayed with
        | none => pure (unchecked "EMPTY_KERNEL_REPLAY_FAILED")
        | some checked =>
            match checked.constants.find? name with
            | none => pure (unchecked "REPLAYED_CONSTANT_MISSING")
            | some copied =>
                if copied.toConstantVal != ci.toConstantVal then
                  pure (unchecked "REPLAYED_NAME_TYPE_LEVELS_DIFFER")
                else checkOriginal checked ci (input.dataNames.contains name)
    if !ci.isUnsafe && !ci.isPartial then
      let errs ← fromExcept (checks.getObjVal? "errors" >>= Json.getArr?)
      if !errs.isEmpty then checkErrors := checkErrors + 1
    emit "DECLARATION" [
      ("name", nameJson name), ("display", Json.str name.toString),
      ("origin", origin), ("kind", Json.str (kindOf ci)),
      ("level_parameters", jNames ci.levelParams.toArray),
      ("type", expression ci.type), ("body", body),
      ("safety", Json.mkObj [("is_unsafe", Json.bool ci.isUnsafe),
        ("is_partial", Json.bool ci.isPartial), ("definition_safety", definitionSafety ci)]),
      ("structure", structureOf ci), ("checks", checks)]
    emit "EDGES" [("name", nameJson name), ("type", jNames typeEdges),
      ("body", jNames bodyEdges), ("structure", jNames supportEdges)]
  let ok := replayed.isSome && originErrors == 0 && checkErrors == 0
  emit "COMPLETE" [("schema", Json.str schema), ("subject_sha256", Json.str input.subject),
    ("population_count", jNat actual.size), ("declaration_count", jNat actual.size),
    ("edge_count", jNat actual.size), ("local_count", jNat localCount),
    ("local_module_count", jNat input.locals.size), ("header_module_count", jNat headerNames.size),
    ("region_count", jNat env.header.regions.size), ("origin_errors", jNat originErrors),
    ("check_errors", jNat checkErrors), ("replay_completed", Json.bool replayed.isSome),
    ("skipped_names", jNames skipped), ("completed", Json.bool ok),
    ("all_local_scope_rows_emitted", Json.bool true),
    ("unimported_local_modules", jNames unimportedLocals),
    ("full_local_population_observed", Json.bool unimportedLocals.isEmpty),
    ("runtime_qualified", Json.bool false), ("baseline_qualified", Json.bool false),
    ("ARCH2", Json.bool false), ("proof_kind", Json.str "NONE")]
  return if ok then 0 else 2

unsafe def collect (input : Input) : IO UInt32 := do
  let env ← importTarget input
  try
    collectInEnv env input
  finally
    env.freeRegions

end Arch2Collector

unsafe def main (args : List String) : IO UInt32 := do
  try
    let [requestedMode, inputPath] := args |
      throw <| IO.userError "expected: collect-and-replay-union EXACT_INPUT_JSON"
    unless requestedMode == Arch2Collector.mode do
      throw <| IO.userError "unknown collector mode"
    let raw ← IO.FS.readFile inputPath
    let j ← Arch2Collector.fromExcept (Json.parse raw)
    let input ← Arch2Collector.fromExcept (Arch2Collector.inputOfJson j)
    Arch2Collector.collect input
  catch e =>
    Arch2Collector.emit "ERROR" [("error", Json.str e.toString),
      ("completed", Json.bool false)]
    return 2
