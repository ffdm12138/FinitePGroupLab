"""Read-only structural inventory for the thesis-derived base; never a proof checker.

Local Lean import closure is conservative. Package internals are NOT audited by
this scanner: pinned dependencies must be replayed/checked by the evidence issuer.
"""
from __future__ import annotations
import os
import sqlite3
import fresh_artifact as fresh
import bounded_inspection_source as bounded
import build_resources

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any


class BasisError(ValueError):
    """Malformed/missing input must not silently become a clean inventory."""


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def inside_file(root: Path, relative: str) -> Path:
    """Reject absolute paths, traversal, symlinks escaping root and missing files."""
    if not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative:
        raise BasisError(f"BAD_RELATIVE_PATH:{relative!r}")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts:
        raise BasisError(f"PATH_ESCAPE:{relative}")
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise BasisError(f"MISSING_OR_OUTSIDE_FILE:{relative}")
    return path


def file_hash(root: Path, relative: str) -> str:
    return hashlib.sha256(inside_file(root, relative).read_bytes()).hexdigest()


def read_json(root: Path, relative: str) -> Any:
    try:
        return json.loads(inside_file(root, relative).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BasisError(f"INVALID_JSON:{relative}:{exc}") from exc


def read_rows(root: Path, relative: str, id_key: str) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for n, line in enumerate(inside_file(root, relative).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BasisError(f"BAD_JSONL:{relative}:{n}") from exc
        if not isinstance(row, dict) or not isinstance(row.get(id_key), str) or not row[id_key]:
            raise BasisError(f"ROW_ID_MISSING:{relative}:{n}")
        if row[id_key] in rows:
            raise BasisError(f"DUPLICATE_ID:{relative}:{row[id_key]}")
        rows[row[id_key]] = row
    return rows


def _lean_identifier_rest(c: str) -> bool:
    """Current Lean isIdRest; raw prefixes inside identifiers are not tokens."""
    n = ord(c)
    return (c in "_'!?" or "a" <= c <= "z" or "A" <= c <= "Z" or "0" <= c <= "9"
            or (0x03B1 <= n <= 0x03C9 and n != 0x03BB)
            or (0x0391 <= n <= 0x03A9 and n not in (0x03A0, 0x03A3))
            or (0x00C0 <= n <= 0x00FF and n not in (0x00D7, 0x00F7))
            or any(lo <= n <= hi for lo, hi in (
                (0x03CA, 0x03FB), (0x1F00, 0x1FFE), (0x2100, 0x214F),
                (0x1D49C, 0x1D59F), (0x0100, 0x017F), (0x2080, 0x2089),
                (0x2090, 0x209C), (0x1D62, 0x1D6A), (0x2C7C, 0x2C7C))))


def lean_code(text: str) -> str:
    """Mask nested comments and ordinary/raw strings, retaining positions/newlines.

    This is a lexical inventory helper, NOT an elaborated declaration parser.
    Unterminated comments/strings fail closed. Apostrophes in Lean identifiers
    are retained; uncommon quoted/module syntax is rejected by import parsing.
    """
    out = list(text)
    i, depth, in_string = 0, 0, False
    while i < len(text):
        if depth:
            if text.startswith("/-", i):
                out[i:i + 2] = "  "; depth += 1; i += 2
            elif text.startswith("-/", i):
                out[i:i + 2] = "  "; depth -= 1; i += 2
            else:
                if text[i] != "\n": out[i] = " "
                i += 1
        elif in_string:
            if text[i] == "\\":
                out[i] = " "; i += 1
                if i < len(text):
                    if text[i] != "\n": out[i] = " "
                    i += 1
            else:
                if text[i] == '"': in_string = False
                if text[i] != "\n": out[i] = " "
                i += 1
        elif text.startswith("/-", i):
            out[i:i + 2] = "  "; depth = 1; i += 2
        elif text.startswith("--", i):
            j = text.find("\n", i)
            if j < 0: j = len(text)
            out[i:j] = " " * (j - i); i = j
        elif (text[i] == "r" and
              (i == 0 or (not _lean_identifier_rest(text[i - 1])
                          and text[i - 1] not in ".«»"))):
            j = i + 1
            while j < len(text) and text[j] == "#":
                j += 1
            if j == len(text) or text[j] != '"':
                i += 1
                continue
            # Lean rawStrLitFnAux: backslashes do not escape the closing quote.
            closing = '"' + "#" * (j - i - 1)
            end = text.find(closing, j + 1)
            if end < 0:
                raise BasisError("UNTERMINATED_LEAN_COMMENT_OR_STRING")
            end += len(closing)
            out[i:end] = ["\n" if c == "\n" else " " for c in text[i:end]]
            i = end
        elif text[i] == '"':
            out[i] = " "; in_string = True; i += 1
        else:
            i += 1
    if depth or in_string:
        raise BasisError("UNTERMINATED_LEAN_COMMENT_OR_STRING")
    return "".join(out)


_MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
_IMPORT = re.compile(r"^[ \t]*(?:(?:public|private|meta)[ \t]+)*import[ \t]+([^\n]+)", re.M)
_RISK = re.compile(r"\b(?:sorry|admit|axiom|sorryAx|native_decide|implemented_by)\b|debug\.skipKernelTC|decide\s*\+native")


def module_role(name: str) -> str:
    if name.startswith(("FinitePGroups.Audit", "FinitePGroups.SemanticRegression")):
        return "VALIDATION_CANDIDATE"
    if name.startswith("FinitePGroups.Foundations."):
        return "FOUNDATION_CANDIDATE"
    if name.startswith("FinitePGroups.Arithmetic."):
        return "ARITHMETIC_CANDIDATE"
    if name.startswith("FinitePGroups.Preliminaries."):
        return "STRUCTURAL_OR_INTERFACE_CANDIDATE"
    if name.startswith("FinitePGroups.Thesis"):
        return "THESIS_ADAPTER_OR_PROBE_CANDIDATE"
    return "UNCLASSIFIED_CANDIDATE"


def _named_module_record(root: Path, relative: str) -> tuple[dict[str, Any], int]:
    """Parse one named source with the inventory's lexical rules; no enumeration."""
    if not relative.endswith(".lean"):
        raise BasisError("NAMED_SOURCE_NOT_LEAN:" + relative)
    raw = inside_file(root, relative).read_bytes()
    source = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    code = lean_code(source)
    imports = []
    for match in _IMPORT.finditer(code):
        tokens = match[1].split()
        if tokens[:1] == ["all"]: tokens = tokens[1:]
        if not tokens or any(not _MODULE.fullmatch(x) for x in tokens):
            raise BasisError(f"UNSUPPORTED_IMPORT_SYNTAX:{relative}:{match[1]}")
        imports.extend(tokens)
    name = relative[:-5].replace("/", ".")
    return ({"path": relative, "sha256": hashlib.sha256(raw).hexdigest(), "imports": imports,
             "role": module_role(name), "role_review": "HEURISTIC_NOT_CERTIFICATION",
             "lexical_risks": [{"line": code.count("\n", 0, m.start()) + 1,
                                "token": m.group()} for m in _RISK.finditer(code)]}, len(raw))


def inventory(root: Path) -> dict[str, Any]:
    """Every production file is inventoried, including unimported experiments."""
    tree = root / "FinitePGroups"
    if not tree.is_dir(): raise BasisError("PRODUCTION_TREE_MISSING")
    paths = sorted(tree.rglob("*.lean")) + [inside_file(root, "FinitePGroups.lean")]
    modules: dict[str, Any] = {}
    for path in paths:
        rel = path.relative_to(root).as_posix()
        name = rel[:-5].replace("/", ".")
        source = inside_file(root, rel).read_text(encoding="utf-8-sig")
        code = lean_code(source)
        imports = []
        for match in _IMPORT.finditer(code):
            tokens = match[1].split()
            if tokens[:1] == ["all"]: tokens = tokens[1:]
            if not tokens or any(not _MODULE.fullmatch(x) for x in tokens):
                raise BasisError(f"UNSUPPORTED_IMPORT_SYNTAX:{rel}:{match[1]}")
            imports.extend(tokens)
        modules[name] = {"path": rel, "sha256": file_hash(root, rel), "imports": imports,
                         "role": module_role(name), "role_review": "HEURISTIC_NOT_CERTIFICATION",
                         "lexical_risks": [{"line": code.count("\n", 0, m.start()) + 1,
                                            "token": m.group()} for m in _RISK.finditer(code)]}
    visiting: set[str] = set()
    done: set[str] = set()
    def visit(name: str) -> None:
        if name in visiting: raise BasisError(f"LOCAL_IMPORT_CYCLE:{name}")
        if name in done: return
        visiting.add(name)
        for dep in modules[name]["imports"]:
            if dep == "FinitePGroups" or dep.startswith("FinitePGroups."):
                if dep not in modules: raise BasisError(f"MISSING_LOCAL_IMPORT:{name}:{dep}")
                visit(dep)
            elif dep == "work" or dep.startswith(("work.", "Research.")):
                raise BasisError(f"LAB_IMPORT_IN_PRODUCTION:{name}:{dep}")
        visiting.remove(name); done.add(name)
    for name in modules: visit(name)
    roots = ["FinitePGroups", "FinitePGroups.Audit.FullCertification"]
    covered = {name: closure(modules, [name]) if name in modules else [] for name in roots}
    production = set(modules) - {"FinitePGroups"}
    union = set().union(*(set(x) for x in covered.values()))
    return {"modules": modules, "production_count": len(production),
            "entrypoint_coverage": {name: len(set(items) & production) for name, items in covered.items()},
            "outside_entrypoints": sorted(production - union),
            "limitations": ["Import coverage is not build success or declaration dependency extraction.",
                            "Roles are provisional path classifications, not permission to exclude modules.",
                            "External package contents are not inspected by this inventory."]}


def closure(modules: dict[str, Any], starts: list[str]) -> list[str]:
    seen: set[str] = set()
    todo = list(starts)
    while todo:
        name = todo.pop()
        if name in seen: continue
        if name not in modules: raise BasisError(f"UNKNOWN_MODULE:{name}")
        seen.add(name)
        todo.extend(d for d in modules[name]["imports"] if d in modules)
    return sorted(seen)


def asset_snapshot(root: Path, contract: dict[str, Any], inv: dict[str, Any],
                   registry_rows: dict[str, Any]) -> dict[str, Any]:
    scope = closure(inv["modules"], contract["modules"])
    files = {inv["modules"][m]["path"]: inv["modules"][m]["sha256"] for m in scope}
    for rel in ["lean-toolchain", "lakefile.toml", "lake-manifest.json", *contract["source_files"]]:
        files[rel] = file_hash(root, rel)
    payload = {"schema": "BASIS_SNAPSHOT_V1", "contract_sha256": canonical_hash(contract),
               "files": files, "registry_rows_sha256": canonical_hash(registry_rows)}
    return {**payload, "snapshot_sha256": canonical_hash(payload), "local_module_closure": scope,
            "lexical_risks": [{"module": m, **r} for m in scope for r in inv["modules"][m]["lexical_risks"]],
            "external_integrity": "REQUIRES_DEPENDENCY_RECEIPT_NOT_INFERRED_FROM_LOCKFILE"}


# Shared immutable contract grammar and named current-source inventory.
CURRENT_LEAF_HISTORICAL_MAIN = "work/session/R11-20261117/main/"

DESCRIPTOR_FIELD = "artifact_generation"

DESCRIPTOR_SCHEMA = "BASIS_GENERATION_DESCRIPTOR_V1"

RECOVERY_DESCRIPTOR_SCHEMA = "BASIS_GENERATION_DESCRIPTOR_V2"

RECOVERY_KIND = "LAKE_GENERATION_RECOVERY"

INPUT_SCHEMA = "BASIS_GENERATION_INPUTS_V1"

RECOVERY_INPUT_SCHEMA = "BASIS_GENERATION_INPUTS_V2"

ENV_SCHEMA = "TRUSTED_BASE_GENERATION_ENVIRONMENT_V1"

ENV_PREFIX = "FPG_ENV_GENERATION_V1 "

RESOLVER_PREFIX = "FPG_RESOLVER_GENERATION_V1 "

RESOLVER_SCHEMA = "BASIS_GENERATION_RESOLVER_V1"

SHA = re.compile(r"[0-9a-f]{64}\Z")

FQN = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")

DECLARATION_FQN = re.compile(r"[A-Za-z_π][A-Za-z_0-9'π]*(?:\.[A-Za-z_π][A-Za-z_0-9'π]*)*\Z")

FLAGS = {"runtime_qualified": False, "baseline_qualified": False,
         "semantics_certified": False, "basis_certified": False}

LIMIT = "FINITE_LOCAL_AND_SETUP_SELECTION_NOT_COMPLETE_RUNTIME_OR_BASELINE"

def require(ok: bool, message: str) -> None:
    if not ok:
        raise BasisError("BASIS_GENERATION_" + message)

def unique_json(raw: str) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "JSON_DUPLICATE_KEY")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)

def has_generation(contract: dict) -> bool:
    return DESCRIPTOR_FIELD in contract

def names(value: Any, *, allow_empty: bool = False, declarations: bool = False) -> list[str]:
    pattern = DECLARATION_FQN if declarations else FQN
    require(isinstance(value, list) and (allow_empty or bool(value))
            and all(isinstance(x, str) and pattern.fullmatch(x) for x in value), "QUERY_NAMES")
    require(len(value) == len(set(value)), "QUERY_DUPLICATE")
    return value

def query_names(contract: dict) -> list[str]:
    # The ordinary declarations field remains unchanged; the generation query is explicit.
    exports = names(contract.get("declarations"), declarations=True)
    critical = names(contract.get("critical_declarations", []), allow_empty=True, declarations=True)
    return sorted(set(exports) | set(critical))

def _digest(value: Any) -> bool:
    return isinstance(value, str) and SHA.fullmatch(value) is not None

def _small_binding(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and value["bytes"] > 0
            and _digest(value["sha256"]))

def _descriptor_structure(contract: dict) -> dict:
    require(has_generation(contract), "DESCRIPTOR_REQUIRED")
    value = contract[DESCRIPTOR_FIELD]
    if isinstance(value, dict) and value.get("schema") in CURRENT_LEAF_DESCRIPTOR_SCHEMAS:
        return current_leaf_descriptor(contract)
    fields = {"schema", "producer_build_id", "producer_content_key", "producer_result",
              "producer_event", "derived_config_sha256", "declaration_origins",
              "query_sha256", "local_output_groups_sha256", "selected_external_artifacts",
              "selected_libraries"}
    require(isinstance(value, dict), "DESCRIPTOR_FIELDS")
    schema = value.get("schema")
    require(isinstance(schema, str) and schema in {DESCRIPTOR_SCHEMA, RECOVERY_DESCRIPTOR_SCHEMA},
            "DESCRIPTOR_SCHEMA")
    expected_fields = fields if schema == DESCRIPTOR_SCHEMA else fields | {
        "producer_kind", "origin_generation_build_id"}
    require(set(value) == expected_fields, "DESCRIPTOR_FIELDS")
    if schema == RECOVERY_DESCRIPTOR_SCHEMA:
        require(value["producer_kind"] == RECOVERY_KIND, "RECOVERY_PRODUCER_KIND")
        origin = value["origin_generation_build_id"]
        require(isinstance(origin, str) and fresh._BID.fullmatch(origin)
                and origin != value.get("producer_build_id"), "RECOVERY_ORIGIN_BUILD_ID")
    require(isinstance(value["producer_build_id"], str)
            and fresh._BID.fullmatch(value["producer_build_id"]), "PRODUCER_BUILD_ID")
    for key in ("producer_content_key", "derived_config_sha256", "query_sha256",
                "local_output_groups_sha256"):
        require(_digest(value[key]), "DESCRIPTOR_DIGEST:" + key)
    require(_small_binding(value["producer_result"]), "PRODUCER_RESULT_BINDING")
    event = value["producer_event"]
    require(isinstance(event, dict) and set(event) == {"event_id", "payload_sha256"}
            and type(event["event_id"]) is int and event["event_id"] > 0
            and _digest(event["payload_sha256"]), "PRODUCER_EVENT_BINDING")
    origins, queries = value["declaration_origins"], query_names(contract)
    require(isinstance(origins, dict) and set(origins) == set(queries)
            and all(isinstance(m, str) for m in origins.values()), "DECLARATION_ORIGINS")
    query = {"modules": names(contract.get("modules")), "declarations": queries,
             "declaration_origins": origins}
    require(canonical_hash(query) == value["query_sha256"], "QUERY_DIGEST")
    for key in ("selected_external_artifacts", "selected_libraries"):
        rows = value[key]
        require(isinstance(rows, list), "SELECTED_LIST:" + key)
        for item in rows:
            require(isinstance(item, dict) and set(item) == {"selection", "binding"}
                    and isinstance(item["selection"], dict), "SELECTED_ROW")
            binding = item["binding"]
            require(isinstance(binding, dict) and set(binding) == {"path", "bytes", "sha256"}
                    and isinstance(binding["path"], str) and bool(binding["path"])
                    and type(binding["bytes"]) is int and binding["bytes"] > 0
                    and _digest(binding["sha256"]), "SELECTED_BINDING")
    return value

def descriptor(contract: dict, scope: list[str]) -> dict:
    value = _descriptor_structure(contract)
    require(all(m in scope for m in value["declaration_origins"].values()), "DECLARATION_ORIGINS")
    return value

def has_current_generation(contract: dict) -> bool:
    """An explicit declaration selects the checked branch even when malformed."""
    return (isinstance(contract, dict)
            and contract.get("assurance_profile") == "CURRENT_MATH_ASSET_V2"
            and has_generation(contract))

BOUNDED_POLICY_FIELD = "bounded_inspection"

BOUNDED_POLICY_SCHEMA = "BASIS_BOUNDED_INSPECTION_POLICY_V1"

BOUNDED_INPUT_SCHEMA = "BASIS_BOUNDED_GENERATION_INPUTS_V1"

BOUNDED_ENV_SCHEMA = "BASIS_BOUNDED_ENVIRONMENT_V1"

BOUNDED_QUALIFICATION = "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"

def has_bounded_inspection(contract: dict) -> bool:
    return BOUNDED_POLICY_FIELD in contract

def bounded_policy(contract: dict) -> dict:
    value = contract.get(BOUNDED_POLICY_FIELD)
    require(has_generation(contract) and isinstance(value, dict)
            and set(value) == {"schema", "limits"}
            and value["schema"] == BOUNDED_POLICY_SCHEMA, "BOUNDED_POLICY_SCHEMA")
    bounded.limits_checked(value["limits"])
    return value

def bounded_source(contract: dict, scope: list[str]) -> str:
    policy = bounded_policy(contract)
    descriptor(contract, scope)
    template = Path(__file__).with_name("bounded_inspector.lean").read_text(encoding="utf-8")
    return bounded.render_inspector(template, exports=query_names(contract),
                                    scope=scope, limits=policy["limits"])

CURRENT_LEAF_DESCRIPTOR_SCHEMA = "CURRENT_LOCAL_MODULE_PRODUCER_SET_V1"

CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA = "CURRENT_LOCAL_MODULE_PRODUCER_SET_V2"

CURRENT_LEAF_MAX_LOCAL_MODULES = 64

# V1/V2 retain their original 64-module policy. V3 is an explicit, fixed
# complete-local-closure policy; no contract field can choose either budget.
CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA = "CURRENT_LOCAL_MODULE_PRODUCER_SET_V3"
CURRENT_LEAF_V3_MAX_LOCAL_MODULES = 256
CURRENT_LEAF_V3_MAX_SOURCE_BYTES = 4 * 1024 * 1024
CURRENT_LEAF_DESCRIPTOR_SCHEMAS = frozenset({
    CURRENT_LEAF_DESCRIPTOR_SCHEMA, CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA,
    CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA,
})
CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMAS = frozenset({
    CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA, CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA,
})

def _current_leaf_need(ok, reason):
    if not ok:
        raise BasisError("CURRENT_LEAF:" + reason)

def current_leaf_selected(contract):
    return (type(contract) is dict and type(contract.get("artifact_generation")) is dict
            and contract["artifact_generation"].get("schema") in
                CURRENT_LEAF_DESCRIPTOR_SCHEMAS)

def current_leaf_reference(value):
    return (type(value) is dict and set(value) == {"path", "bytes", "sha256"}
            and type(value["path"]) is str and bool(value["path"])
            and type(value["bytes"]) is int and value["bytes"] > 0
            and type(value["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None)

def current_leaf_descriptor(contract):
    """Explicit structure only; producer authority is checked from real records later."""
    _current_leaf_need(current_leaf_selected(contract), "EXPLICIT_DESCRIPTOR_REQUIRED")
    value = contract["artifact_generation"]
    _current_leaf_need(set(value) == {"schema", "historical_anchor", "producer_modules",
                        "declaration_origins", "query_sha256"}, "DESCRIPTOR_FIELDS")
    _current_leaf_need(current_leaf_reference(value["historical_anchor"])
         and value["historical_anchor"]["path"].startswith(CURRENT_LEAF_HISTORICAL_MAIN),
         "PROTECTED_HISTORICAL_ANCHOR")
    producers = value["producer_modules"]
    _current_leaf_need(type(producers) is dict and bool(producers), "MODULE_PRODUCERS_REQUIRED")
    for module, item in producers.items():
        build_resources.module_source_relative(module)
        if value["schema"] in CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMAS and type(item) is dict and "producer_snapshot" in item:
            _current_leaf_need(set(item) == {"build_id", "producer_snapshot"}
                 and type(item["build_id"]) is str
                 and re.fullmatch(r"B-[A-Za-z0-9._-]+", item["build_id"]) is not None
                 and current_leaf_reference(item["producer_snapshot"]), "PUBLISHED_MODULE_PRODUCER_REFERENCE")
            continue
        _current_leaf_need(type(item) is dict and set(item) in ({"build_id", "output"},
             {"build_id", "output", "task_admission_transaction"})
             and ("task_admission_transaction" not in item or (type(item["task_admission_transaction"]) is str
                  and re.fullmatch(r"TX-[A-Za-z0-9._-]+", item["task_admission_transaction"])))
             and type(item["build_id"]) is str
             and re.fullmatch(r"B-[A-Za-z0-9._-]+", item["build_id"]) is not None
             and current_leaf_reference(item["output"])
             and item["output"]["path"] ==
                 ".coord/build_exit/" + item["build_id"] + ".module.outputs.json",
             "MODULE_PRODUCER_REFERENCE")
    queries = query_names(contract)
    origins = value["declaration_origins"]
    _current_leaf_need(type(origins) is dict and set(origins) == set(queries)
         and all(type(v) is str for v in origins.values()), "DECLARATION_ORIGINS")
    for module in origins.values():
        build_resources.module_source_relative(module)
    modules = names(contract.get("modules"))
    _current_leaf_need(set(modules) <= set(producers), "NEW_ROOT_MODULE_PRODUCER_REQUIRED")
    query = {"modules": modules, "declarations": queries, "declaration_origins": origins}
    _current_leaf_need(value["query_sha256"] == canonical_hash(query), "QUERY_DIGEST")
    return value

def current_leaf_source_inventory(root, contract):
    """Read only named local import ancestors, never a whole project inventory."""
    desc = current_leaf_descriptor(contract)
    policy = bounded_policy(contract)
    root = Path(root).resolve()
    modules, pending = {}, list(contract["modules"])
    # This adapter is a bounded local slice; it never derives a whole-tree producer.
    # The declaration/output limits remain the explicit inspector policy.
    cap = CURRENT_LEAF_MAX_LOCAL_MODULES
    source_limit = None
    if desc["schema"] == CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA:
        cap = CURRENT_LEAF_V3_MAX_LOCAL_MODULES
        source_limit = CURRENT_LEAF_V3_MAX_SOURCE_BYTES
    source_bytes = 0
    while pending:
        module = pending.pop()
        if module in modules:
            continue
        _current_leaf_need(len(modules) < cap, "LOCAL_IMPORT_SCOPE_LIMIT")
        relative = build_resources.module_source_relative(module)
        if source_limit is not None:
            # Preflight avoids reading an already oversized named source. The
            # actual raw byte count below also checks changes after this stat.
            _current_leaf_need(
                inside_file(root, relative).stat().st_size <= source_limit - source_bytes,
                "LOCAL_SOURCE_BYTES_LIMIT")
        record, size = _named_module_record(root, relative)
        source_bytes += size
        _current_leaf_need(source_limit is None or source_bytes <= source_limit,
                           "LOCAL_SOURCE_BYTES_LIMIT")
        _current_leaf_need(not record["lexical_risks"], "LOCAL_LEXICAL_TRUST_FLAGS:" + module)
        modules[module] = record
        for dependency in record["imports"]:
            if dependency == "FinitePGroups" or dependency.startswith("FinitePGroups."):
                build_resources.module_source_relative(dependency)
                pending.append(dependency)
            elif dependency == "work" or dependency.startswith(("work.", "Research.")):
                raise BasisError("CURRENT_LEAF:LAB_IMPORT_IN_PRODUCTION:" + dependency)
    _current_leaf_need(set(desc["producer_modules"]) <= set(modules)
         and set(desc["declaration_origins"].values()) <= set(modules),
         "PRODUCER_OR_DECLARATION_OUTSIDE_LOCAL_SCOPE")
    return {"modules": modules}


REPLAY_KIND = "BASIS_REPLAY"

REPLAY_TAG = "BASIS_REPLAY_V1"

ENV_ROOT = ".coord/basis_replay"

JOB_FIELDS = ("build_id", "task_id", "run_id", "build_kind", "validated_target",
              "command_origin", "source_request_id", "source_request_sha256",
              "source_fingerprint", "content_key", "content_fingerprint", "provenance_status")

def bytes_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def toolchain_identity(root: Path) -> dict[str, Any]:
    """Resolve pinned binaries directly; never install, upgrade or use PATH guesses."""
    pinned = inside_file(root, "lean-toolchain").read_text(encoding="utf-8-sig").strip()
    if not re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", pinned):
        raise BasisError("BASIS_REPLAY_TOOLCHAIN_UNSUPPORTED")
    elan = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan"))
    directory = elan / "toolchains" / pinned.replace("/", "--").replace(":", "---") / "bin"
    tools = {}
    for name in ("lake", "lean", "leanchecker"):
        path = (directory / (name + (".exe" if os.name == "nt" else ""))).resolve()
        if not path.is_file():
            raise BasisError(f"BASIS_REPLAY_PINNED_TOOL_MISSING:{name}")
        tools[name] = {"path": str(path), "sha256": bytes_hash(path.read_bytes())}
    return {"pinned": pinned, "tools": tools}

def broker_job(row: Any) -> dict[str, Any]:
    return {**{key: row[key] for key in JOB_FIELDS}, "command": json.loads(row["cmd"])}

def replay_output_dir(root: Path, build_id: str) -> Path:
    if not re.fullmatch(r"B-[A-Za-z0-9_-]+", build_id):
        raise BasisError("BASIS_REPLAY_BUILD_ID_INVALID")
    path = root / ENV_ROOT / build_id
    if not path.resolve().is_relative_to(root.resolve()):
        raise BasisError("BASIS_REPLAY_OUTPUT_ESCAPE")
    return path

_GENERATION_INSPECT_TEMPLATE = r"""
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
  let search ← searchPathRef.get
  let mut searchPaths : Array Json := #[]
  for p in search do searchPaths := searchPaths.push (toJson p.toString)
  let mut modules : Array Json := #[]
  for imp in env.header.modules do
    let path ← findOLean imp.module
    let exists ← path.pathExists
    let normalized ← if exists then realPathNormalized path else pure path.normalize
    modules := modules.push (Json.mkObj [
      ("module", toJson imp.module.toString), ("has_data", toJson imp.hasData),
      ("olean_path", toJson normalized.toString), ("olean_exists", toJson exists)])
  let resolution := Json.mkObj [
    ("schema", toJson "BASIS_GENERATION_RESOLVER_V1"),
    ("search_path", Json.arr searchPaths), ("modules", Json.arr modules)]
  IO.println ("FPG_RESOLVER_GENERATION_V1 " ++ resolution.compress)
  let mut todo := exports
  let mut seen : NameSet := {}
  while !todo.isEmpty do
    let name := todo.back!
    todo := todo.pop
    if seen.contains name then continue
    seen := seen.insert name
    let some ci := env.checked.get.find? name | throwError "missing checked constant {name}"
    let some origin := env.getModuleIdxFor? name | throwError "missing imported origin {name}"
    let declaringModule := env.header.moduleNames[origin.toNat]!
    unless scope.contains declaringModule do throwError "constant outside local scope {name}"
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
    let mut typeDeps : NameSet := {}
    for dep in ci.type.getUsedConstants do typeDeps := typeDeps.insert dep
    let mut bodyDeps : NameSet := {}
    if let some value := body then
      for dep in value.getUsedConstants do bodyDeps := bodyDeps.insert dep
    let mut deps := typeDeps
    for dep in bodyDeps.toArray do deps := deps.insert dep
    let ordered := deps.toArray.qsort Name.lt
    let orderedType := typeDeps.toArray.qsort Name.lt
    let orderedBody := bodyDeps.toArray.qsort Name.lt
    for dep in ordered do
      if let some idx := env.getModuleIdxFor? dep then
        if scope.contains env.header.moduleNames[idx.toNat]! then todo := todo.push dep
    let typ := (← ppExpr ci.type).pretty
    let val ← match body with
      | some value => pure (← ppExpr value).pretty
      | none => pure ""
    let expr := body.map reprStr |>.getD ""
    let axioms ← collectAxioms name
    let strings := fun (xs : Array Name) => Json.arr (xs.map fun n => toJson n.toString)
    let record := Json.mkObj [
      ("name", toJson name.toString), ("declaration_kind", toJson kind),
      ("declaring_module", toJson declaringModule.toString),
      ("elaborated_type", toJson typ), ("type_expr", toJson (reprStr ci.type)),
      ("definition", toJson val), ("definition_expr", toJson expr),
      ("body_status", toJson (if body.isSome then "PRESENT" else "NO_BODY")),
      ("type_dependencies", strings orderedType), ("body_dependencies", strings orderedBody),
      ("body_dependency_status", toJson (if orderedBody.isEmpty then "NONE" else "RECORDED")),
      ("dependencies", strings ordered), ("axioms", strings axioms)]
    IO.println ("FPG_ENV_GENERATION_V1 " ++ record.compress)
"""


def read_running_replay_job(root: Path, asset_id: str, build_id: str) -> dict[str, Any]:
    """Read an actual canonical admitted row; this alone is not current-input authority."""
    db = inside_file(root, ".coord/state.sqlite")
    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
        if row is None or row["state"] != "RUNNING" or row["tokens"] != 1:
            raise BasisError("BASIS_REPLAY_JOB_NOT_RUNNING")
        if (row["build_kind"] != REPLAY_KIND or row["validated_target"] != asset_id
                or json.loads(row["cmd"]) != [REPLAY_TAG, asset_id]
                or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] != "MAIN_STRUCTURED_VALIDATED"
                or row["worker_id"] or row["lease_id"]):
            raise BasisError("BASIS_REPLAY_JOB_NOT_MAIN_CANONICAL")
        return dict(row)
    finally:
        conn.close()


def bind_running_replay_inputs(root: Path, row: dict, *, source_fingerprint: str,
                               content_key: str, content_fingerprint: str) -> dict[str, Any]:
    """Join a real row to freshly computed provider bytes and the held token.

    The calling dispatcher/provider must compute those bytes using its current
    original selection. This data join returns no mathematical or reuse credit.
    No bool can replace either exact fingerprint or the original lock contents.
    """
    if row["source_fingerprint"] != source_fingerprint:
        raise BasisError("BASIS_REPLAY_STALE_INPUT")
    if row["content_key"] != content_key or row["content_fingerprint"] != content_fingerprint:
        raise BasisError("BASIS_REPLAY_JOB_FINGERPRINT_MISMATCH")
    lock = inside_file(root, "tools/coordinator/.lean_resource.lock").read_text(encoding="utf-8")
    if lock != f"BUILD:{row['build_id']}:B2":
        raise BasisError("BASIS_REPLAY_SHARED_TOKEN_NOT_HELD")
    return broker_job(row)


# Shared native-admission import grammar; it does not read certificates.
NATIVE_IMPORT_MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
NATIVE_IMPORT_HEADER = re.compile(r"^(?:(?:public|private|meta)\s+)*import\b")

def native_module_path(name):
    if not NATIVE_IMPORT_MODULE.fullmatch(name):
        raise ValueError("UNSCOPED_MODULE")
    return Path(*name.split(".")).with_suffix(".lean")


def native_local_imports(source):
    """Read Lean's ordinary import header. Unfamiliar header syntax must not hide a root."""
    # The same lexer used for project source inventory handles nested block comments,
    # line comments, strings, and unterminated input. Header parsing stops at the code.
    header = lean_code(source)
    imports = []
    awaiting = False
    after_import = False
    for raw in header.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line in {"module", "prelude"}:
            continue
        match = NATIVE_IMPORT_HEADER.match(line)
        if match:
            if awaiting:
                raise ValueError("INCOMPLETE_IMPORT")
            line = line[match.end():].strip()
            if line == "all" or line.startswith("all "):
                line = line[3:].strip()
            awaiting = not line
            after_import = True
            if not line:
                continue
        elif awaiting:
            awaiting = False
        elif after_import and (raw[:1].isspace() or line[:1].isupper()) and all(
                NATIVE_IMPORT_MODULE.fullmatch(word) and word.split(".")[0][:1].isupper() for word in line.split()):
            pass
        else:
            # Header keywords can occur on separate lines, e.g. public newline import.
            if line in {"public", "private", "meta"}:
                continue
            if "import" in line.split() or line.startswith("«"):
                raise ValueError("UNSUPPORTED_IMPORT_HEADER")
            break
        words = line.split()
        if not words or not all(NATIVE_IMPORT_MODULE.fullmatch(word) for word in words):
            raise ValueError("UNSUPPORTED_IMPORT_HEADER")
        imports.extend(words)
    if awaiting:
        raise ValueError("INCOMPLETE_IMPORT")
    return imports
