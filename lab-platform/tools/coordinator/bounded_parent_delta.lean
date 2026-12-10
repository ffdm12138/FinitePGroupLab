import Lean
import Lean.Replay
import Lean.Setup
import Lean.Util.FoldConsts

/-! Incremental loaded-kernel checking at exact certified parent cutoffs.
Only genuinely unpaid values are scanned and submitted to addDeclCore.
Main's original retained input guard binds explicit artifacts and the accepted
parent graph. Unsupported new structures are never promoted. -/
open Lean Elab Command
set_option autoImplicit false
set_option maxRecDepth 8192

namespace FPG.BoundedParentDelta

def wirePrefix := "FPG_PARENT_DELTA_V1 "
def schema := "BOUNDED_PARENT_DELTA_WIRE_V1"

def declarationFields : Array String := #[
  "id", "name", "name_components", "module", "kind", "type", "body", "structural",
  "mutual", "constructors", "inductive", "rule_constructors", "has_body", "scan_nodes",
  "type_checked", "body_checked", "structural_checked"]

structure Limits where
  declarations : Nat
  edges : Nat
  expressionNodes : Nat
  totalExpressionNodes : Nat
  recordBytes : Nat
  batchBytes : Nat
  importModules : Nat
  regions : Nat

structure Input where
  mode : String
  parents : NameMap (Name × String)
  roots : Array Name
  targets : Array Name
  artifacts : NameMap ImportArtifacts
  limits : Limits
  policy : Json

def fromExcept {α : Type} (x : Except String α) : IO α :=
  match x with
  | .ok a => pure a
  | .error _ => throw <| IO.userError "ANCESTOR_INPUT_MALFORMED"

def parseInput (j : Json) : Except String Input := do
  let getNat := fun (p : Json) (k : String) => p.getObjValAs? Nat k
  let names := fun (k : String) => do
    let xs ← j.getObjValAs? (Array String) k
    pure (xs.map String.toName)
  let pol ← j.getObjVal? "limits"
  let limits : Limits := {
    declarations := ← getNat pol "max_declarations"
    edges := ← getNat pol "max_edges"
    expressionNodes := ← getNat pol "max_expression_nodes"
    totalExpressionNodes := ← getNat pol "max_total_expression_nodes"
    recordBytes := ← getNat pol "max_record_bytes"
    batchBytes := ← getNat pol "max_batch_bytes"
    importModules := ← getNat pol "max_import_modules"
    regions := ← getNat pol "max_regions" }
  let mut arts : NameMap ImportArtifacts := {}
  for row in (← j.getObjValAs? (Array Json) "import_artifacts") do
    let n := (← row.getObjValAs? String "module").toName
    if arts.contains n then throw "duplicate artifact module"
    let paths ← row.getObjValAs? (Array String) "olean_parts"
    if paths.isEmpty || paths.size > 3 then throw "artifact parts"
    arts := arts.insert n (ImportArtifacts.ofArrays #[paths.map System.FilePath.mk, #[]])
  let mode ← j.getObjValAs? String "mode"
  if mode != "DELTA" then throw "mode"
  let mut parents : NameMap (Name × String) := {}
  for row in (← j.getObjValAs? (Array Json) "parent_cutoffs") do
    let mut n := Name.anonymous
    for part in (← row.getObjValAs? (Array Json) "name_components") do
      if let .ok s := part.getStr? then
        if s.isEmpty then throw "empty name component"
        n := .str n s
      else
        n := .num n (← part.getNat?)
    if n.isAnonymous || parents.contains n then throw "duplicate parent name"
    if n.toString != (← row.getObjValAs? String "name") then throw "parent display mismatch"
    parents := parents.insert n
      ((← row.getObjValAs? String "module").toName, ← row.getObjValAs? String "kind")
  return { mode, parents, roots := ← names "requested_roots", targets := ← names "target_modules", artifacts := arts, limits, policy := pol }

def nameParts : Name → Array Json
  | .anonymous => #[]
  | .str pre val => (nameParts pre).push (toJson val)
  | .num pre val => (nameParts pre).push (toJson val)

def kind : ConstantInfo → String
  | .axiomInfo _ => "axiom"
  | .defnInfo _ => "definition"
  | .thmInfo _ => "theorem"
  | .opaqueInfo _ => "opaque"
  | .inductInfo _ => "inductive"
  | .ctorInfo _ => "constructor"
  | .recInfo _ => "recursor"
  | .quotInfo _ => "quotient"

def sortedNames (xs : Array Name) : Array Name :=
  (xs.foldl (fun (acc : NameSet) n => acc.insert n) {}).toArray.qsort Name.lt

def standardAxiom (n : Name) : Bool :=
  n == `propext || n == `Classical.choice || n == `Quot.sound

def fail {α : Type} (code : String) : IO α :=
  throw <| IO.userError ("FPG_ANCESTOR:" ++ code)

/-- Explicit stack and memo bound every type/body/recursor-rule scan.
Literal kernel support is separate from syntactic constant edges. -/
def scan (initial : Expr) (cap : Nat) : IO (Array Name × Array Name × Nat) := do
  let mut todo := #[initial]
  let mut seen : ExprSet := {}
  let mut deps : NameSet := {}
  let mut intrinsic : NameSet := {}
  let mut count := 0
  while !todo.isEmpty do
    let e := todo.back!
    todo := todo.pop
    if seen.contains e then continue
    if count ≥ cap then fail "EXPRESSION_NODE_BUDGET"
    count := count + 1
    seen := seen.insert e
    match e with
    | .const n _ => deps := deps.insert n
    | .app f a => todo := (todo.push f).push a
    | .lam _ t b _ | .forallE _ t b _ => todo := (todo.push t).push b
    | .letE _ t v b _ => todo := ((todo.push t).push v).push b
    | .mdata _ b => todo := todo.push b
    | .proj n _ b => deps := deps.insert n; todo := todo.push b
    | .lit (.natVal _) => intrinsic := intrinsic.insert `Nat
    | .lit (.strVal _) => intrinsic := intrinsic.insert `String
    | .fvar _ | .mvar _ => fail "UNCLOSED_EXPRESSION"
    | _ => pure ()
  return (deps.toArray.qsort Name.lt, intrinsic.toArray.qsort Name.lt, count)

structure Node where
  ci : ConstantInfo
  moduleName : Name
  typ : Array Name
  body : Array Name
  support : Array Name
  mutualNames : Array Name
  constructors : Array Name
  inductiveName : Option Name
  ruleConstructors : Array Name
  scanNodes : Nat
  paid : Bool := false

structure Closure where
  nodes : NameMap Node := {}
  edges : Nat := 0
  expressions : Nat := 0

def collect (env : Environment) (input : Input) : IO Closure := do
  let mut result : Closure := {}
  let mut todo := input.roots
  while !todo.isEmpty do
    let n := todo.back!
    todo := todo.pop
    if result.nodes.contains n then continue
    if result.nodes.size >= input.limits.declarations then fail "DECLARATION_BUDGET"
    let some ci := env.checked.get.find? n | fail ("UNKNOWN_CONSTANT:" ++ n.toString)
    if ci.name != n || n.isAnonymous then fail "CONSTANT_IDENTITY"
    if ci.isUnsafe || ci.isPartial then fail ("UNSAFE_OR_PARTIAL:" ++ n.toString)
    let some mi := env.getModuleIdxFor? n | fail ("UNKNOWN_DECLARATION_ORIGIN:" ++ n.toString)
    let some md := env.header.modules[mi.toNat]? | fail "MODULE_ORIGIN"
    let empty : Node := {
      ci, moduleName := md.module, typ := #[], body := #[],
      support := #[], mutualNames := #[], constructors := #[], inductiveName := none,
      ruleConstructors := #[], scanNodes := 0 }
    if let some expected := input.parents.find? n then
      if expected.1 != md.module || expected.2 != kind ci then fail "PARENT_CUT_ORIGIN_OR_KIND"
      result := { result with nodes := result.nodes.insert n { empty with paid := true } }
      continue
    let all ← match ci with
      | .defnInfo v => pure v.all
      | .thmInfo v => pure v.all
      | .opaqueInfo v => pure v.all
      | _ => fail ("HOLD_UNPAID_STRUCTURE_OR_AXIOM:" ++ n.toString)
    if !(all.isEmpty || all == [n]) then fail "HOLD_UNPAID_MUTUAL_BLOCK"
    let some value := ci.value? (allowOpaque := true) | fail "MISSING_ORIGINAL_VALUE"
    let (typ, ti, tc) ← scan ci.type input.limits.expressionNodes
    let (body, bi, bc) ← scan value input.limits.expressionNodes
    if typ.contains n || body.contains n then fail "SELF_JUSTIFYING_VALUE"
    let support := sortedNames (ti ++ bi ++ all.toArray)
    let node : Node := { empty with
      typ, body, support, mutualNames := all.toArray,
      scanNodes := tc + bc }
    let edges := result.edges + typ.size + body.size + support.size
    let expressions := result.expressions + tc + bc
    if edges > input.limits.edges then fail "EDGE_BUDGET"
    if expressions > input.limits.totalExpressionNodes then fail "TOTAL_EXPRESSION_BUDGET"
    result := { nodes := result.nodes.insert n node, edges, expressions }
    todo := todo ++ typ ++ body ++ support
  return result

/-- Each original value is checked under a fresh name: the loaded original
cannot cause Replay's same-name theorem fast path. No type/value is repaired. -/
def checkCopy (env : Environment) (ci : ConstantInfo) (i : Nat) : IO Unit := do
  let kernel := env.checked.get
  let checkedName := Name.num `FPG.BoundedParentDelta.Checked i
  let badName := Name.num `FPG.BoundedParentDelta.Bad i
  let absentName := Name.num `FPG.BoundedParentDelta.Absent i
  if (kernel.find? checkedName).isSome || (kernel.find? badName).isSome ||
      (kernel.find? absentName).isSome then fail "CHECK_NAME_OCCUPIED"
  let (original, wrong) ← match ci with
    | .defnInfo v => pure (
        Declaration.defnDecl { v with name := checkedName, all := [checkedName] },
         Declaration.defnDecl { v with name := badName, all := [badName], value := mkConst absentName })
    | .thmInfo v => pure (
        Declaration.thmDecl { v with name := checkedName, all := [checkedName] },
         Declaration.thmDecl { v with name := badName, all := [badName], value := mkConst absentName })
    | .opaqueInfo v => pure (
        Declaration.opaqueDecl { v with name := checkedName, all := [checkedName] },
         Declaration.opaqueDecl { v with name := badName, all := [badName], value := mkConst absentName })
    | _ => fail "HOLD_UNPAID_STRUCTURE_OR_AXIOM"
  match kernel.addDeclCore 0 0 wrong none with
  | .error (.unknownConstant _ actual) =>
      if actual != absentName then fail "INVALID_VALUE_CONTROL_IDENTITY"
  | _ => fail "INVALID_VALUE_CONTROL_NOT_REJECTED"
  match kernel.addDeclCore 0 0 original none with
  | .error _ => fail ("ORIGINAL_VALUE_KERNEL_REJECTED:" ++ ci.name.toString)
  | .ok checked =>
      let some copied := checked.find? checkedName | fail "CHECKED_COPY_MISSING"
      if copied.type != ci.type || copied.levelParams != ci.levelParams ||
          copied.value? (allowOpaque := true) != ci.value? (allowOpaque := true) then
        fail "ORIGINAL_COPY_CHANGED"

def emit (used : IO.Ref Nat) (input : Input) (recordKind : String)
    (fields : List (String × Json)) : IO Unit := do
  let payload : Json ← if recordKind == "declaration" then do
      if fields.length != declarationFields.size then fail "DECLARATION_FIELD_ARITY"
      let mut values : Array Json := #[]
      for (actual, expected) in fields.zip declarationFields.toList do
        if actual.1 != expected then fail "DECLARATION_FIELD_ORDER"
        values := values.push actual.2
      pure (Json.mkObj [("record", toJson recordKind), ("values", Json.arr values)])
    else
      pure (Json.mkObj (("record", toJson recordKind) :: fields))
  let line := wirePrefix ++ payload.compress
  let bytes := line.utf8ByteSize + 1
  if bytes > input.limits.recordBytes then fail "RECORD_BYTE_BUDGET"
  let old ← used.get
  if old + bytes > input.limits.batchBytes then fail "BATCH_BYTE_BUDGET"
  IO.println line
  used.set (old + bytes)

def importTarget (input : Input) : IO Environment := do
  let saved ← searchPathRef.get
  searchPathRef.set []
  try
    importModules (input.targets.map fun m => { module := m, importAll := true })
      {} (trustLevel := 0) (plugins := #[]) (leakEnv := false)
      (loadExts := false) (level := .private) (arts := input.artifacts)
  finally
    searchPathRef.set saved

def ids (index : NameMap Nat) (names : Array Name) : IO Json := do
  let values ← names.mapM fun n => do
    let some i := index.find? n | fail ("UNCLOSED_EDGE:" ++ n.toString)
    pure (toJson i)
  return Json.arr values

structure PreparedDelta where
  closure : Closure
  names : Array Name
  index : NameMap Nat
  moduleNames : Array Name
  moduleIndex : NameMap Nat
  env : Environment
  moduleRawImports : Array (Name × Array Import)
  regionDescriptors : Array CompactedRegion

@[noinline]
def prepareDelta (input : Input) (subject : String) (used : IO.Ref Nat) :
    IO PreparedDelta := do
  let out := emit used input
  out "header" [
    ("schema", toJson schema), ("query_sha256", toJson subject),
    ("mode", toJson input.mode), ("requested_roots", toJson (input.roots.map Name.toString)),
    ("limits", input.policy), ("trust_level", toJson (0 : Nat)),
    ("scope", toJson "EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE"),
    ("proof_expression_serialized", toJson false)]
  let env ← importTarget input
  if env.header.trustLevel != 0 then fail "LOADED_KERNEL_TRUST_LEVEL"
  if env.header.modules.size > input.limits.importModules then fail "IMPORT_MODULE_BUDGET"
  if env.header.regions.size > input.limits.regions then fail "IMPORT_REGION_BUDGET"
  out "phase" [("phase", toJson "IMPORT_FINISHED"),
    ("imported_module_count", toJson env.header.modules.size),
    ("mapped_region_count", toJson env.header.regions.size)]
  let closure ← collect env input
  let names := closure.nodes.toArray.map (·.1) |>.qsort Name.lt
  let mut index : NameMap Nat := {}
  let mut modules : NameSet := {}
  for h : i in [:names.size] do
    let n := names[i]
    let some node := closure.nodes.find? n | fail "INTERNAL_NODE"
    index := index.insert n i
    modules := modules.insert node.moduleName
  let moduleNames := modules.toArray.qsort Name.lt
  let mut moduleIndex : NameMap Nat := {}
  for h : i in [:moduleNames.size] do
    moduleIndex := moduleIndex.insert moduleNames[i] i
  out "phase" [("phase", toJson "CLOSURE_FINISHED"),
    ("declaration_count", toJson names.size), ("edge_count", toJson closure.edges),
    ("expression_nodes", toJson closure.expressions), ("required_module_count", toJson moduleNames.size)]
  let mut moduleRawImports : Array (Name × Array Import) := #[]
  for h : i in [:moduleNames.size] do
    let m := moduleNames[i]
    let some mi := env.getModuleIdx? m | fail "MODULE_ORIGIN"
    let some moduleData := env.header.moduleData[mi.toNat]? | fail "MODULE_ORIGIN"
    moduleRawImports := moduleRawImports.push (m, moduleData.imports)
  return PreparedDelta.mk closure names index moduleNames moduleIndex env moduleRawImports env.header.regions

def process (input : Input) (subject : String) (used : IO.Ref Nat) : IO Unit := do
  let prepared ← prepareDelta input subject used
  let out := emit used input
  let closure := prepared.closure
  let names := prepared.names
  let index := prepared.index
  let moduleNames := prepared.moduleNames
  let moduleIndex := prepared.moduleIndex
  out "phase" [("phase", toJson "LOADED_KERNEL_DELTA_STARTED")]
  let mut checkedCount := 0
  for h : i in [:names.size] do
    let some node := closure.nodes.find? names[i] | fail "INTERNAL_NODE"
    if !node.paid then
      checkCopy prepared.env node.ci i
      checkedCount := checkedCount + 1
  if checkedCount == 0 then fail "NO_NEW_KERNEL_VALUES"
  out "phase" [("phase", toJson "LOADED_KERNEL_DELTA_FINISHED")]
  let mut regions : Std.HashMap String (Nat × Bool) := {}
  for region in prepared.regionDescriptors do
    let path ← realPathNormalized region.filePath
    let key := path.toString
    if regions.contains key then fail "DUPLICATE_ACTUAL_REGION"
    regions := regions.insert key (region.size.toNat, region.isMemoryMapped)
  if prepared.moduleRawImports.size != moduleNames.size then fail "MODULE_ORIGIN"
  for h : i in [:moduleNames.size] do
    let m := moduleNames[i]
    let some rawEntry := prepared.moduleRawImports[i]? | fail "MODULE_ORIGIN"
    if rawEntry.1 != m then fail "MODULE_ORIGIN"
    let some arts := input.artifacts.find? m | fail "MISSING_EXPLICIT_ARTIFACT"
    let mut actual := #[]
    for path in arts.oleanParts false do
      let normalized ← realPathNormalized path
      let some (bytes, mapped) := regions[normalized.toString]? | fail "ARTIFACT_NOT_ACTUALLY_MAPPED"
      actual := actual.push (Json.mkObj [
        ("path", toJson normalized.toString), ("mapped_bytes", toJson bytes),
        ("is_memory_mapped", toJson mapped)])
    let imports := rawEntry.2.map fun dep => Json.mkObj [
      ("module", toJson dep.module.toString), ("import_all", toJson dep.importAll),
      ("exported", toJson dep.isExported), ("meta", toJson dep.isMeta)]
    out "module" [("id", toJson i), ("module", toJson m.toString),
      ("artifacts", Json.arr actual), ("imports", Json.arr imports)]
  for h : i in [:names.size] do
    let n := names[i]
    let some node := closure.nodes.find? n | fail "INTERNAL_NODE"
    if node.paid then
      out "cut" [("id", toJson i), ("name", toJson n.toString),
        ("name_components", Json.arr (nameParts n)),
        ("module", toJson ((moduleIndex.find? node.moduleName).getD 0)),
        ("kind", toJson (kind node.ci))]
      continue
    let hasBody := (node.ci.value? (allowOpaque := true)).isSome
    out "declaration" [
      ("id", toJson i), ("name", toJson n.toString),
      ("name_components", Json.arr (nameParts n)),
      ("module", toJson ((moduleIndex.find? node.moduleName).getD 0)),
      ("kind", toJson (kind node.ci)),
      ("type", ← ids index node.typ), ("body", ← ids index node.body),
      ("structural", ← ids index node.support), ("mutual", ← ids index node.mutualNames),
      ("constructors", ← ids index node.constructors),
      ("inductive", ← match node.inductiveName with
        | none => pure Json.null
        | some p => do
            let some j := index.find? p | fail "UNCLOSED_INDUCTIVE"
            pure (toJson j)),
      ("rule_constructors", ← ids index node.ruleConstructors),
      ("has_body", toJson hasBody), ("scan_nodes", toJson node.scanNodes),
      ("type_checked", toJson true),
      ("body_checked", if hasBody then toJson true else Json.null),
      ("structural_checked", toJson true)]
  out "footer" [("schema", toJson schema), ("complete", toJson true),
    ("fresh_kernel_replay", toJson false),
    ("loaded_kernel_checked_delta", toJson checkedCount),
    ("parent_cut_count", toJson (names.size - checkedCount)),
    ("invalid_value_control", toJson "UNKNOWN_CONSTANT_REJECTED_FOR_EACH_NEW_VALUE"),
    ("declaration_count", toJson names.size), ("module_count", toJson moduleNames.size),
    ("edge_count", toJson closure.edges), ("expression_nodes", toJson closure.expressions),
    ("required_roots", ← ids index input.roots),
    ("imported_extras_paid", toJson false),
    ("replay_backend", toJson "PINNED_LOADED_TRUST0_ADDDECL_ORIGINAL_COPY"),
    ("structural_cycle_policy", toJson "UNPAID_STRUCTURES_AND_VALUE_CYCLES_REJECTED")]

def run (queryJson subject : String) : IO Unit := do
  let j ← fromExcept (Json.parse queryJson)
  let input ← fromExcept (parseInput j)
  let used ← IO.mkRef 0
  try
    process input subject used
  catch err =>
    let message := err.toString
    let clipped := String.ofList (message.toList.take 512)
    try
      emit used input "failure" [("complete", toJson false), ("error", toJson clipped),
        ("fresh_kernel_replay", toJson false)]
    catch _ => pure ()
    fail "INCOMPLETE_OR_REJECTED"

end FPG.BoundedParentDelta

__RUN_COMMAND__
