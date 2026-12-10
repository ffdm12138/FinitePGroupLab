import Lean.Elab.Frontend
import Lean.Elab.Import
import Lean.Util.Path

/- Prospective pinned frontend. No execution or qualification is implied by this source.
   The wrapper's own Lean imports belong to the approved pinned-compiler trust base.
   External source imports below use an explicit typed map and an empty search path. -/
open Lean

namespace FPG.ExternalFrontend

structure ImportRow where
  module_name : String
  import_all : Bool
  is_exported : Bool
  is_meta : Bool
  deriving FromJson, ToJson, BEq

structure PartRow where
  module_name : String
  is_module : Bool
  imports : Array ImportRow
  olean_parts : Array String
  ir_parts : Array String
  deriving FromJson, ToJson, BEq

structure Request where
  schema : String
  subject_sha256 : String
  module_name : String
  source_path : String
  source_root : String
  is_module : Bool
  imports : Array ImportRow
  package_id : String
  parts : Array PartRow
  output_olean : String
  output_ilean : String
  deriving FromJson, ToJson

private def need (ok : Bool) (why : String) : IO Unit := do
  unless ok do
    throw <| IO.userError ("ARCH2_EXTERNAL_FRONTEND_" ++ why)

private def simpleName (s : String) : IO Name := do
  let pieces := s.splitOn "."
  need (!s.isEmpty && pieces.all (fun p => !p.isEmpty)) "MODULE_NAME"
  return pieces.foldl Name.mkStr .anonymous

private def importRow (i : Import) : ImportRow :=
  { module_name := i.module.toString
    import_all := i.importAll
    is_exported := i.isExported
    is_meta := i.isMeta }

private def importRows (items : Array Import) : Array ImportRow :=
  items.map importRow

private def partHeader (r : PartRow) (data : ModuleData) : Json :=
  Json.mkObj [
    ("module_name", toJson r.module_name),
    ("is_module", toJson data.isModule),
    ("imports", toJson (importRows data.imports))]

def compileOne (r : Request) : IO Json := do
  need (r.schema == "ARCH2_EXTERNAL_FRONTEND_INPUT_V1") "SCHEMA"
  need (r.subject_sha256.length == 64) "SUBJECT"
  let modName ← simpleName r.module_name
  let source : System.FilePath := ⟨r.source_path⟩
  let sourceRoot : System.FilePath := ⟨r.source_root⟩
  need ((← moduleNameOfFileName source (some sourceRoot)) == modName) "SOURCE_MODULE"
  let sourceText ← IO.FS.readFile source
  let inputCtx := Parser.mkInputContext sourceText r.source_path
  let (header, _, messages) ← Parser.parseHeader inputCtx
  need (!messages.hasErrors) "HEADER_PARSE"
  let header : Elab.HeaderSyntax := header
  need (header.isModule == r.is_module &&
        importRows header.imports == r.imports) "ACTUAL_HEADER"
  -- Do not call initSearchPath: even an empty argument adds LEAN_PATH and builtins.
  searchPathRef.set []
  let mut arts : NameMap ImportArtifacts := {}
  let mut names : Array Name := #[]
  let mut headers : Array Json := #[]
  let mut allowedPaths : Array String := #[]
  for row in r.parts do
    let name ← simpleName row.module_name
    need (name != modName && !names.contains name) "PART_MODULE"
    names := names.push name
    need (row.olean_parts.size == (if row.is_module then 3 else 1) &&
          row.ir_parts.size == (if row.is_module then 2 else 0)) "PART_GROUP"
    for path in row.olean_parts ++ row.ir_parts do
      need (!allowedPaths.contains path) "PART_ALIAS"
      allowedPaths := allowedPaths.push path
    let oleanPaths := row.olean_parts.map (fun p => System.FilePath.mk p)
    let irPaths := row.ir_parts.map (fun p => System.FilePath.mk p)
    -- Parts are chained compacted regions; never load private/IR parts independently.
    let datas ← readModuleDataParts oleanPaths
    need (!datas.isEmpty) "EMPTY_OLEAN_GROUP"
    for (data, _) in datas do
      need (data.isModule == row.is_module &&
            importRows data.imports == row.imports) "ACTUAL_PART_HEADER"
    let irDatas ← readModuleDataParts irPaths
    if row.is_module then
      let some (irData, _) := irDatas.back? |
        throw <| IO.userError "ARCH2_EXTERNAL_FRONTEND_IR_GROUP"
      need (irData.isModule == row.is_module &&
            importRows irData.imports == row.imports) "ACTUAL_IR_HEADER"
    let data := datas.back!.1
    headers := headers.push (partHeader row data)
    arts := arts.insert name (.ofArrays #[oleanPaths, irPaths])
  -- Each metadata edge must be covered. This checks implicit Init and meta flags
  -- against the actual source and actual serialized headers, not a regex census.
  for i in header.imports do
    need (names.contains i.module) "DIRECT_IMPORT_UNCOVERED"
  for row in r.parts do
    for i in row.imports do
      need (names.contains (← simpleName i.module_name)) "TRANSITIVE_IMPORT_UNCOVERED"
  let setup : ModuleSetup := {
    name := modName
    package? := if r.package_id.isEmpty then none else some r.package_id
    isModule := r.is_module
    imports? := none
    importArts := arts
    dynlibs := #[]
    plugins := #[]
    options := {}
  }
  let olean : System.FilePath := ⟨r.output_olean⟩
  let ilean : System.FilePath := ⟨r.output_ilean⟩
  let produced := if r.is_module then
      #[olean, olean.addExtension "server", olean.addExtension "private",
        olean.withExtension "ir.sig", olean.withExtension "ir", ilean]
    else #[olean, ilean]
  for path in produced do
    need (!(← path.pathExists)) "OUTPUT_PREEXISTS"
  need ((← searchPathRef.get).isEmpty) "SEARCH_PATH_BEFORE"
  let some env ← Elab.runFrontend sourceText {} r.source_path modName
      (trustLevel := 0) (oleanFileName? := some olean) (ileanFileName? := some ilean)
      (setup? := some setup) |
    throw <| IO.userError "ARCH2_EXTERNAL_FRONTEND_COMPILE_FAILED"
  need ((← searchPathRef.get).isEmpty) "SEARCH_PATH_AFTER"
  need (env.mainModule == modName && env.header.isModule == r.is_module &&
        importRows env.header.imports == r.imports) "COMPILED_MODULE_IDENTITY"
  let actualNames := env.allImportedModuleNames
  need (actualNames.all (fun name => names.contains name)) "UNDECLARED_EFFECTIVE_MODULE"
  let regions := env.header.regions.map (fun region => region.filePath.toString)
  -- String spelling is compared canonically again by the Python verifier.
  for path in produced do
    need (← path.pathExists) "OUTPUT_ABSENT"
  need ((← IO.FS.readFile source) == sourceText) "SOURCE_CHANGED"
  return Json.mkObj [
    ("schema", toJson "ARCH2_EXTERNAL_FRONTEND_OUTPUT_V1"),
    ("subject_sha256", toJson r.subject_sha256),
    ("module_name", toJson r.module_name),
    ("source_utf8", toJson sourceText),
    ("source_path", toJson r.source_path),
    ("source_root", toJson r.source_root),
    ("is_module", toJson env.header.isModule),
    ("imports", toJson (importRows env.header.imports)),
    ("package_id", toJson r.package_id),
    ("part_headers", toJson headers),
    ("effective_modules", toJson (actualNames.map Name.toString)),
    ("region_paths", toJson regions),
    ("output_olean", toJson r.output_olean),
    ("output_ilean", toJson r.output_ilean),
    ("search_path_after", toJson ((← searchPathRef.get).map System.FilePath.toString)),
    ("typed_setup_json", toJson setup)
  ]

end FPG.ExternalFrontend

unsafe def main (args : List String) : IO UInt32 := do
  try
    let ["--input", path] := args |
      throw <| IO.userError "ARCH2_EXTERNAL_FRONTEND_EXACT_ARGUMENTS"
    let raw ← IO.FS.readFile ⟨path⟩
    let request : FPG.ExternalFrontend.Request ←
      IO.ofExcept (Json.parse raw >>= fromJson?)
    enableInitializersExecution
    let result ← FPG.ExternalFrontend.compileOne request
    IO.println ("FPG_EXTERNAL_FRONTEND_V1 " ++ result.compress)
    return 0
  catch e =>
    IO.eprintln ("ARCH2_EXTERNAL_FRONTEND_FAILED: " ++ e.toString)
    return 1
