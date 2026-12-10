"""Finite external compilation inputs and exact Main row contracts.

This is the actual input/command implementation shared by the producer and its
read-only evidence consumers. It never launches a process or grants a theorem.
The old V1 finite-plan codec and implementation vector remain named historical
contracts. Only an explicitly approved V2 policy can execute this new producer.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any

import basis_generation as generation
import basis_inventory as replay
import build_intent_policy as intent_policy

INPUTS_PATH = "tools/coordinator/arch2_external_inputs.py"
PRODUCTION_PATH = "tools/coordinator/arch2_external_production.py"
LEGACY_COMPANION_PATH = "tools/coordinator/arch2_direct_coverage.py"
CURRENT_EXTERNAL_INPUT_PROFILE = "ARCH2_EXTERNAL_PRODUCER_INPUTS_V2"
CURRENT_EXTERNAL_POLICY_SCHEMA = "ARCH2_EXTERNAL_PRODUCTION_POLICY_V2"
CURRENT_EXTERNAL_STATIC_SCHEMA = "ARCH2_EXTERNAL_PRODUCTION_STATIC_INPUTS_V2"
CURRENT_EXTERNAL_SNAPSHOT_SCHEMA = "ARCH2_EXTERNAL_PRODUCTION_SNAPSHOT_V2"
CURRENT_EXTERNAL_RESULT_SCHEMA = "ARCH2_EXTERNAL_PRODUCTION_RESULT_V2"

NAME_CODEC = "LEAN_NAME_COMPONENTS_V1"


LIMITS = {"runtime_qualified": False, "baseline_qualified": False,
          "ARCH2": False, "proof_kind": "NONE"}


_SHA = re.compile(r"[0-9a-f]{64}\Z")


class DirectCoverageError(ValueError):
    """A malformed/currentness refusal, never a fabricated process exit."""


def _need(ok: bool, reason: str) -> None:
    if not ok:
        raise DirectCoverageError("ARCH2_DIRECT_COVERAGE_" + reason)


def _keys(value: Any, expected: set[str], reason: str) -> dict:
    _need(type(value) is dict and set(value) == expected, reason)
    return value


def _sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def _digest(value: Any) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _name_id(value: Any) -> str:
    _need(type(value) is list and bool(value), "NONANONYMOUS_STRUCTURAL_NAME")
    for part in value:
        _need(type(part) is list and len(part) == 2 and (
            part[0] == "str" and type(part[1]) is str or
            part[0] == "num" and type(part[1]) is int and part[1] >= 0),
            "STRUCTURAL_NAME_COMPONENT")
    return _sha({"codec": NAME_CODEC, "components": value})


def _paid_module(text: str) -> list:
    # Actual declarations are never split on dots. Only paid simple module names.
    _need(type(text) is str and bool(text) and all(
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", p) for p in text.split(".")),
        "PAID_MODULE_NAME")
    return [["str", part] for part in text.split(".")]


def _same(before: Any, after: Any, reason: str) -> None:
    # Exact JSON hash also distinguishes bool from int, unlike Python equality.
    _need(_sha(before) == _sha(after), reason)


EXTERNAL_PLAN_SCHEMA = "ARCH2_FINITE_EXTERNAL_PRODUCTION_PLAN_V1"


EXTERNAL_METHOD = "FRESH_CLOSED_MODULE_PARTS_V1"


EXTERNAL_PART_ROLES = ("olean", "olean.server", "olean.private", "ir.sig", "ir")


EXTERNAL_MISSING_CAPABILITIES = (
    "PINNED_CANONICAL_COMPILER_SETUP_FRONTEND",
    "COMPLETE_ACTUAL_IMPORT_COVERAGE_WITHOUT_UNADMITTED_FALLBACK",
    "OFFICIAL_EXISTING_ROUTE_ADMISSION_AND_EXECUTION_ACCEPTANCE",
    "ACTUAL_PRODUCER_COMMAND_AND_SELECTED_OUTPUT_OBSERVATION",
)


def _external_path_key(value: Any) -> str:
    """Finite lexical identity; actual path/reparse checks are separate."""
    _need(type(value) is str and bool(value) and "\x00" not in value
          and not value.replace("\\", "/").startswith("//")
          and not value.endswith(("/", "\\")), "EXTERNAL_PATH")
    normalized = value.replace("\\", "/")
    drive, tail = ntpath.splitdrive(normalized)
    _need(bool(drive) or "\\" not in value, "EXTERNAL_RELATIVE_PATH_STYLE")
    _need(not drive or re.fullmatch(r"[A-Za-z]:", drive) is not None
          and tail.startswith("/"), "EXTERNAL_PATH_DRIVE")
    _need(bool(drive) or not tail.startswith("/"), "EXTERNAL_PATH_ROOT")
    parts = tail.lstrip("/").split("/")
    _need(all(p and p not in {".", ".."} and p[-1] not in " ."
              and not any(c in p for c in '<>:"|?*') for p in parts),
          "EXTERNAL_PATH_SEGMENTS")
    reserved = {"CON", "PRN", "AUX", "NUL"} | {
        prefix + str(i) for prefix in ("COM", "LPT") for i in range(1, 10)}
    _need(all(p.split(".")[0].upper() not in reserved for p in parts),
          "EXTERNAL_WINDOWS_DEVICE_PATH")
    return ntpath.normcase(ntpath.normpath(value))


def _external_ref(value: Any) -> dict:
    _keys(value, {"path", "bytes", "sha256"}, "EXTERNAL_REFERENCE_FIELDS")
    _external_path_key(value["path"])
    _need(type(value["bytes"]) is int and value["bytes"] > 0
          and _digest(value["sha256"]), "EXTERNAL_REFERENCE_BYTES")
    return value


def _external_imports(value: Any) -> list[str]:
    _need(type(value) is list, "EXTERNAL_IMPORTS")
    names = []
    for row in value:
        _keys(row, {"module", "importAll", "isExported", "isMeta"},
              "EXTERNAL_IMPORT_FIELDS")
        _paid_module(row["module"])
        _need(all(type(row[k]) is bool for k in ("importAll", "isExported", "isMeta")),
              "EXTERNAL_IMPORT_FLAGS")
        _need(row["module"] not in names, "EXTERNAL_DUPLICATE_IMPORT")
        names.append(row["module"])
    return names


def _external_parts(value: Any, is_module: bool) -> list[dict]:
    _need(type(value) is list, "EXTERNAL_PARTS")
    expected = EXTERNAL_PART_ROLES if is_module else ("olean",)
    _need([r.get("role") if type(r) is dict else None for r in value] == list(expected),
          "EXTERNAL_PART_ROLE_ORDER")
    for row in value:
        _keys(row, {"role", "reference"}, "EXTERNAL_PART_FIELDS")
        _external_ref(row["reference"])
    return value


def _external_plan(value: Any) -> dict:
    """Check finite declared data; no statement about actual parser/import output."""
    _keys(value, {"schema", "method", "requested_modules", "modules",
                  "bootstrap_modules", "toolchain"}, "EXTERNAL_PLAN_FIELDS")
    _need(value["schema"] == EXTERNAL_PLAN_SCHEMA and value["method"] == EXTERNAL_METHOD,
          "EXTERNAL_PLAN_METHOD")
    modules, bootstrap = value["modules"], value["bootstrap_modules"]
    _need(type(modules) is list and bool(modules) and type(bootstrap) is list,
          "EXTERNAL_PLAN_POPULATION")
    graph, names, source_paths, artifact_paths, input_refs = {}, [], set(), set(), []
    all_path_values = {}
    def remember(reference: dict) -> None:
        _external_ref(reference)
        key = _external_path_key(reference["path"])
        if key in all_path_values:
            _same(all_path_values[key], reference, "EXTERNAL_ALIAS_OR_REBIND")
        else:
            all_path_values[key] = reference
            input_refs.append(reference)
    for row in bootstrap:
        _keys(row, {"module", "is_module", "imports", "parts", "trust_basis"},
              "EXTERNAL_BOOTSTRAP_FIELDS")
        name = row["module"]
        _paid_module(name)
        _need(name not in graph and type(row["is_module"]) is bool,
              "EXTERNAL_BOOTSTRAP_IDENTITY")
        graph[name] = _external_imports(row["imports"])
        remember(row["trust_basis"])
        for part in _external_parts(row["parts"], row["is_module"]):
            key = _external_path_key(part["reference"]["path"])
            _need(key not in artifact_paths, "EXTERNAL_ARTIFACT_ALIAS")
            artifact_paths.add(key)
            remember(part["reference"])
    bootstrap_names = set(graph)
    for row in modules:
        _keys(row, {"module", "is_module", "imports", "source"},
              "EXTERNAL_SOURCE_FIELDS")
        name = row["module"]
        _paid_module(name)
        _need(name not in graph and type(row["is_module"]) is bool,
              "EXTERNAL_SOURCE_IDENTITY")
        graph[name] = _external_imports(row["imports"])
        names.append(name)
        remember(row["source"])
        key = _external_path_key(row["source"]["path"])
        _need(row["source"]["path"].endswith(".lean")
              and key not in source_paths and key not in artifact_paths,
              "EXTERNAL_SOURCE_PATH")
        source_paths.add(key)
    _need(len({x.casefold() for x in graph}) == len(graph), "EXTERNAL_MODULE_CASE_ALIAS")
    _need(all(dep in graph for deps in graph.values() for dep in deps),
          "EXTERNAL_UNDECLARED_DEPENDENCY")
    kinds = {row["module"]: row["is_module"] for row in bootstrap + modules}
    _need(all(not kinds[name] or all(kinds[dep] for dep in deps)
              for name, deps in graph.items()), "EXTERNAL_MODULE_IMPORT_KIND")
    _need(all(set(graph[name]) <= bootstrap_names for name in bootstrap_names),
          "EXTERNAL_BOOTSTRAP_DEPENDS_ON_NEW_OUTPUT")
    # Iterative topological closure also rejects a cycle entirely inside bootstrap.
    done = set()
    while len(done) < len(graph):
        layer = {n for n, deps in graph.items() if n not in done and set(deps) <= done}
        _need(bool(layer), "EXTERNAL_IMPORT_CYCLE")
        done.update(layer)
    done = set(bootstrap_names)
    for name in names:
        _need(set(graph[name]) <= done, "EXTERNAL_SOURCE_ORDER")
        done.add(name)
    requested = value["requested_modules"]
    _need(type(requested) is list and bool(requested)
          and all(type(n) is str and n in names for n in requested)
          and len(requested) == len(set(requested)), "EXTERNAL_REQUESTED_MODULES")
    reachable, pending = set(), list(requested)
    while pending:
        name = pending.pop()
        if name not in reachable:
            reachable.add(name)
            pending.extend(graph[name])
    _need(reachable == set(graph), "EXTERNAL_EXTRANEOUS_POPULATION")
    toolchain = value["toolchain"]
    _keys(toolchain, {"compiler", "pinned_toolchain", "configuration_refs",
                      "implementation_refs"}, "EXTERNAL_TOOLCHAIN_FIELDS")
    remember(toolchain["compiler"])
    remember(toolchain["pinned_toolchain"])
    for role in ("configuration_refs", "implementation_refs"):
        rows = toolchain[role]
        _need(type(rows) is list and bool(rows), "EXTERNAL_TOOLCHAIN_VECTOR")
        keys = []
        for reference in rows:
            remember(reference)
            keys.append(_external_path_key(reference["path"]))
        _need(len(keys) == len(set(keys)), "EXTERNAL_TOOLCHAIN_DUPLICATE")
    # A private deep copy prevents later caller mutation of this checked data.
    detached = json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))
    return {"schema": "ARCH2_EXTERNAL_CHECKED_PLAN_DATA_V1", "plan": detached,
            "plan_sha256": _sha(detached), "input_refs": json.loads(json.dumps(input_refs)),
            "ordered_source_modules": names, "bootstrap_modules": sorted(bootstrap_names),
            "missing_capabilities": list(EXTERNAL_MISSING_CAPABILITIES),
            "causal_credit": False, "authority_validated": False}


def _external_plain_path(path: Path) -> None:
    _need(path.is_absolute() and path.resolve() == path, "EXTERNAL_CANONICAL_PATH")
    for item in (path, *path.parents):
        try:
            observed = item.lstat()
        except FileNotFoundError:
            continue
        _need(not stat.S_ISLNK(observed.st_mode)
              and not getattr(observed, "st_file_attributes", 0) & 0x400,
              "EXTERNAL_REPARSE_PATH")


def _external_read_file(path: Path, *, nonempty: bool = True) -> bytes:
    """Finite regular-file observation, not an historical access attestation."""
    _external_plain_path(path)
    before = path.lstat()
    _need(stat.S_ISREG(before.st_mode), "EXTERNAL_REGULAR_FILE")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read()
        closed = os.fstat(stream.fileno())
    after = path.lstat()
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    _need(identity(before) == identity(opened) == identity(closed) == identity(after)
          and len(raw) == after.st_size and (bool(raw) or not nonempty),
          "EXTERNAL_FILE_CHANGED_DURING_READ")
    return raw


def _external_file(root: Path, reference: dict) -> tuple[Path, bytes]:
    _external_ref(reference)
    text = reference["path"]
    path = Path(text) if ntpath.isabs(text) else root / text
    _need(path.is_absolute(), "EXTERNAL_ABSOLUTE_READ_PATH")
    raw = _external_read_file(path)
    _need(len(raw) == reference["bytes"]
          and hashlib.sha256(raw).hexdigest() == reference["sha256"],
          "EXTERNAL_CURRENT_INPUT_CHANGED")
    return path, raw


def _external_snapshot(root: Path, checked: dict) -> str:
    for reference in checked["input_refs"]:
        _external_file(root, reference)
    return _sha({"plan_sha256": checked["plan_sha256"],
                 "input_refs": checked["input_refs"]})


def _external_write(root: Path, path: Path, raw: bytes) -> dict:
    _external_plain_path(path)
    with path.open("xb") as stream:
        count = stream.write(raw)
        _need(type(count) is int and count == len(raw), "EXTERNAL_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    _need(_external_read_file(path) == raw, "EXTERNAL_WRITE_READBACK")
    return {"path": path.relative_to(root).as_posix(), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def _external_json(root: Path, path: Path, value: dict) -> dict:
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                      allow_nan=False) + "\n").encode("utf-8")
    return _external_write(root, path, raw)


EXTERNAL_TARGET = "R9_ARCH2_EXTERNAL_CAUSAL_PRODUCTION_V1"


EXTERNAL_PURPOSE = "EXTERNAL_SOURCE_CAUSAL_PRODUCTION_V1"


EXTERNAL_FRONTEND = "tools/coordinator/arch2_external_frontend.lean"


EXTERNAL_MAIN = "work/session/FRONTIER-20261115-R9/main/"


EXTERNAL_ROUTE_INDEX = EXTERNAL_MAIN + "ARCH2_EXTERNAL_PRODUCTION_ROUTE_INDEX.json"


EXTERNAL_ADMISSION_INDEX = EXTERNAL_MAIN + "ARCH2_EXTERNAL_PRODUCTION_ADMISSION_INDEX.json"


EXTERNAL_ACCEPTANCE_INDEX = EXTERNAL_MAIN + "ARCH2_EXTERNAL_PRODUCTION_ACCEPTANCE_INDEX.json"


EXTERNAL_RUN_ROOT = ".coord/arch2_external"


EXTERNAL_WIRE = "FPG_EXTERNAL_FRONTEND_V1 "


EXTERNAL_TRUST = "PROTECTED_MAIN_PINNED_COMPILER_AND_APPROVED_SOURCE_NOT_OS_TRACE"


EXTERNAL_REQUIRED_IMPLEMENTATIONS = (
    LEGACY_COMPANION_PATH, "tools/coordinator/basis_replay.py", "tools/coordinator/basis_generation.py",
    "tools/coordinator/basis_inventory.py", "tools/coordinator/basis_environment.py",
    "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
    "tools/coordinator/fresh_artifact.py", "tools/coordinator/fresh_full_tree.py",
    "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/lean_resource_lock.py", EXTERNAL_FRONTEND,
)

# New native identity contains the implementation that actually derives,
# records and supervises production. Pure causal/coverage readers are excluded.
# Never rewrite EXTERNAL_REQUIRED_IMPLEMENTATIONS: it names the original V1.
EXTERNAL_CONSUMER_PATHS = frozenset({
    LEGACY_COMPANION_PATH,
    "tools/coordinator/arch2_external_evidence.py",
    "tools/coordinator/basis_environment.py",
})
CURRENT_EXTERNAL_REQUIRED_IMPLEMENTATIONS = (
    INPUTS_PATH, PRODUCTION_PATH,
    *(path for path in EXTERNAL_REQUIRED_IMPLEMENTATIONS if path not in EXTERNAL_CONSUMER_PATHS),
    "tools/coordinator/build_intent_policy.py",
)


def _current_implementation_refs(implementations: list) -> None:
    """No implicit V1 upgrade or consumer-to-native invalidation."""
    _need(type(implementations) is list, "PRODUCER_IMPLEMENTATION_CLOSURE")
    for ref in implementations:
        _external_ref(ref)
    paths = [ref["path"] for ref in implementations]
    _need(len(paths) == len(set(paths))
          and set(CURRENT_EXTERNAL_REQUIRED_IMPLEMENTATIONS) <= set(paths),
          "PRODUCER_IMPLEMENTATION_CLOSURE")
    _need(not EXTERNAL_CONSUMER_PATHS.intersection(paths), "PRODUCER_CONSUMER_IDENTITY")


def canonical_replay_row_policy(row: dict, target: str) -> bool:
    """Check persisted replay axes against the existing canonical builder.

    The current writer omits weight: its schema-default LIGHT is a legacy
    compatibility value, not resource_tier. Never infer scheduling from it.
    Optional future axis columns are observations to check, not policy inputs.
    This function is read-only and leaves the original row/digest untouched.
    """
    if (type(row) is not dict or row.get("build_kind") != "BASIS_REPLAY"
            or row.get("validated_target") != target or type(target) is not str
            or not target or row.get("weight") != "LIGHT"):
        return False
    try:
        policy = intent_policy.build_policy(row["build_kind"], row["validated_target"])
        command = _producer_json(row["cmd"])
    except (KeyError, TypeError, ValueError):
        return False
    return (
        policy["resource_class"] == "B2"
        and policy["resource_tier"] == "HEAVY"
        and policy["verification_scope"] == "MODULE"
        and row.get("class") == policy["build_class"]
        and row.get("resource_class") == policy["resource_class"]
        and type(row.get("exclusive")) is int
        and row["exclusive"] == int(policy["exclusive"])
        and row.get("policy_version") == policy["policy_version"]
        and row.get("scheduling_policy") == policy["scheduling_policy"]
        and command == policy["command"]
        and all(key not in row or row[key] == policy[key]
                for key in ("resource_tier", "verification_scope"))
    )


def _producer_json(raw: bytes | str) -> Any:
    def pairs(items):
        value = {}
        for key, item in items:
            _need(key not in value, "PRODUCER_DUPLICATE_JSON_KEY")
            value[key] = item
        return value
    def constant(_):
        raise DirectCoverageError("ARCH2_DIRECT_COVERAGE_PRODUCER_NONFINITE_JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _producer_binding(root: Path, path: Path) -> dict:
    raw = _external_read_file(path)
    return {"path": path.relative_to(root).as_posix(), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def _producer_main(root: Path, reference: dict) -> dict:
    _external_ref(reference)
    _need(reference["path"].startswith(EXTERNAL_MAIN)
          and not ntpath.isabs(reference["path"]), "PRODUCER_MAIN_PUBLICATION_PATH")
    _, raw = _external_file(root, reference)
    value = _producer_json(raw)
    _need(type(value) is dict, "PRODUCER_MAIN_OBJECT")
    return value


def _producer_index(root: Path, path: str, schema: str) -> tuple[dict, dict]:
    reference = _producer_binding(root, root / path)
    value = _producer_main(root, reference)
    _keys(value, {"schema", "entries"}, "PRODUCER_INDEX_FIELDS")
    _need(value["schema"] == schema and type(value["entries"]) is list,
          "PRODUCER_INDEX_SCHEMA")
    return value, reference


def _producer_plan(value: dict) -> dict:
    """Preserve actual ordered header flags, including implicit dual Init imports.

    Only a detached graph projection deduplicates module names. The original
    finite-IO plan validator is retained verbatim and does not observe headers.
    Actual source and serialized headers must later match the full arrays.
    """
    projected = json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))
    _need(type(projected) is dict, "PRODUCER_PLAN_OBJECT")
    for field in ("modules", "bootstrap_modules"):
        _need(type(projected.get(field)) is list, "PRODUCER_PLAN_POPULATION")
        for row in projected[field]:
            _need(type(row) is dict and type(row.get("imports")) is list,
                  "PRODUCER_IMPORT_ROWS")
            distinct, seen = [], set()
            for item in row["imports"]:
                name = _external_imports([item])[0]
                if name not in seen:
                    distinct.append(item)
                    seen.add(name)
            row["imports"] = distinct
    checked = _external_plan(projected)
    original = json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))
    checked["plan"] = original
    checked["plan_sha256"] = _sha(original)
    checked["header_contract"] = "FULL_ORDERED_IMPORT_FLAGS_WITH_NAME_ONLY_GRAPH_PROJECTION"
    checked["schema"] = "ARCH2_EXTERNAL_CHECKED_COMPILER_PLAN_V1"
    checked["missing_capabilities"] = [
        "ACTUAL_LEAN_FRONTEND_COMPILATION_AND_EXECUTION",
        "ACTUAL_CANONICAL_MAIN_ADMISSION_AND_PASS",
        "ACTUAL_CURRENT_SOURCE_TO_SELECTED_PARTS_ACCEPTANCE"]
    # This helper remains data validation, not authority or actual causal credit.
    return checked


def _producer_import_rows(items: list) -> list:
    return [{"module_name": row["module"], "import_all": row["importAll"],
             "is_exported": row["isExported"], "is_meta": row["isMeta"]} for row in items]


def _producer_closure(plan: dict, module: str) -> list[str]:
    rows = {row["module"]: row for row in plan["bootstrap_modules"] + plan["modules"]}
    _need(module in rows, "PRODUCER_UNKNOWN_MODULE")
    pending = [x["module"] for x in rows[module]["imports"]]
    found = set()
    while pending:
        name = pending.pop()
        _need(name in rows and name != module, "PRODUCER_CLOSURE")
        if name not in found:
            found.add(name)
            pending.extend(x["module"] for x in rows[name]["imports"])
    return sorted(found)


def _producer_current(root: Path) -> dict:
    """Reload actual protected policy, installed code and finite current inputs.

    The trust anchor is the controlled Main publication path plus the actual
    canonical Broker/event chain. No caller-supplied snapshot is accepted.
    """
    root = root.resolve()
    _external_plain_path(root)
    for module, path in ((replay, "tools/coordinator/basis_inventory.py"),
                         (generation, "tools/coordinator/basis_generation.py")):
        loaded = Path(module.__file__).resolve()
        origin = getattr(getattr(module, "__spec__", None), "origin", None)
        _need(loaded == root / path and type(origin) is str
              and Path(origin).resolve() == loaded, "PRODUCER_ACTUAL_MODULE_ORIGIN")
    _need(Path(__file__).resolve() == root / INPUTS_PATH, "PRODUCER_ACTUAL_SELF_PATH")
    _need(generation.COMMAND_SCHEMA == "BASIS_GENERATION_COMMAND_V2",
          "PRODUCER_V2_SUPERVISION_REQUIRED")
    index, index_ref = _producer_index(
        root, EXTERNAL_ROUTE_INDEX, "ARCH2_EXTERNAL_PRODUCTION_ROUTE_INDEX_V1")
    for entry in index["entries"]:
        _keys(entry, {"target", "purpose", "policy"}, "PRODUCER_ROUTE_ENTRY")
    entries = [x for x in index["entries"] if x["target"] == EXTERNAL_TARGET]
    _need(len(entries) == 1 and entries[0]["purpose"] == EXTERNAL_PURPOSE,
          "PRODUCER_UNIQUE_ROUTE")
    policy_ref = entries[0]["policy"]
    policy = _producer_main(root, policy_ref)
    _keys(policy, {"schema", "decision", "target", "purpose", "method", "plan",
                   "frontend", "toolchain_identity", "environment", "package_ids",
                   "ordinary_trust", "input_profile"}, "PRODUCER_POLICY_FIELDS")
    _need(policy["schema"] == CURRENT_EXTERNAL_POLICY_SCHEMA
          and policy["input_profile"] == CURRENT_EXTERNAL_INPUT_PROFILE
          and policy["decision"] == "EXACT_EXTERNAL_FRONTEND_AND_PRODUCER_APPROVED"
          and policy["target"] == EXTERNAL_TARGET and policy["purpose"] == EXTERNAL_PURPOSE
          and policy["method"] == EXTERNAL_METHOD and policy["ordinary_trust"] == EXTERNAL_TRUST,
          "PRODUCER_POLICY")
    _same(policy["environment"],
          {"LEAN_NUM_THREADS": "1", "LEAN_PATH": "", "LEAN_SRC_PATH": ""},
          "PRODUCER_ENVIRONMENT")
    _, raw_plan = _external_file(root, policy["plan"])
    checked = _producer_plan(_producer_json(raw_plan))
    plan = checked["plan"]
    _external_snapshot(root, checked)
    tools = replay.toolchain_identity(root)
    _same(tools, policy["toolchain_identity"], "PRODUCER_PINNED_TOOLCHAIN")
    compiler, _ = _external_file(root, plan["toolchain"]["compiler"])
    _need(str(compiler) == tools["tools"]["lean"]["path"]
          and plan["toolchain"]["compiler"]["sha256"] == tools["tools"]["lean"]["sha256"]
          and plan["toolchain"]["pinned_toolchain"]["path"] == "lean-toolchain",
          "PRODUCER_COMPILER_AND_PIN")
    implementations = plan["toolchain"]["implementation_refs"]
    _current_implementation_refs(implementations)
    _need(policy["frontend"]["path"] == EXTERNAL_FRONTEND
          and policy["frontend"] in implementations, "PRODUCER_FRONTEND_ROLE")
    _external_file(root, policy["frontend"])
    _need(type(policy["package_ids"]) is dict
          and set(policy["package_ids"]) == set(checked["ordered_source_modules"])
          and all(type(v) is str and "\x00" not in v for v in policy["package_ids"].values()),
          "PRODUCER_PACKAGE_IDS")
    # Bootstrap is an explicitly accepted pinned compiler library boundary.
    # It cannot quietly admit a Mathlib/cache package as source-produced evidence.
    sdk_lib = compiler.parent.parent / "lib" / "lean"
    bootstrap_authorities = []
    for row in plan["bootstrap_modules"]:
        _need(row["module"].split(".")[0] in {"Init", "Lean", "Std", "Lake"},
              "PRODUCER_NONCOMPILER_BOOTSTRAP")
        trust = _producer_main(root, row["trust_basis"])
        _keys(trust, {"schema", "decision", "pinned_toolchain", "modules", "ordinary_trust"},
              "PRODUCER_BOOTSTRAP_TRUST_FIELDS")
        _need(trust["schema"] == "ARCH2_PINNED_COMPILER_PARTS_ACCEPTANCE_V1"
              and trust["decision"] == "EXACT_PINNED_COMPILER_PARTS_ACCEPTED"
              and trust["pinned_toolchain"] == plan["toolchain"]["pinned_toolchain"]
              and trust["ordinary_trust"] == EXTERNAL_TRUST
              and type(trust["modules"]) is list, "PRODUCER_BOOTSTRAP_TRUST")
        expected = {k: row[k] for k in ("module", "is_module", "imports", "parts")}
        matching = [r for r in trust["modules"] if type(r) is dict and r.get("module") == row["module"]]
        _need(len(matching) == 1, "PRODUCER_BOOTSTRAP_UNIQUE")
        _same(matching[0], expected, "PRODUCER_BOOTSTRAP_EXACT")
        for item in row["parts"]:
            path, _ = _external_file(root, item["reference"])
            expected_path = sdk_lib.joinpath(*row["module"].split(".")).with_suffix("." + item["role"])
            _need(path == expected_path, "PRODUCER_BOOTSTRAP_SDK_LOCATION")
        if row["trust_basis"] not in bootstrap_authorities:
            bootstrap_authorities.append(row["trust_basis"])
    static = {"schema": CURRENT_EXTERNAL_STATIC_SCHEMA,
              "input_profile": CURRENT_EXTERNAL_INPUT_PROFILE,
              "target": EXTERNAL_TARGET, "purpose": EXTERNAL_PURPOSE,
              "route_index": index_ref, "policy": policy_ref, "plan": policy["plan"],
              "plan_sha256": checked["plan_sha256"], "input_refs": checked["input_refs"],
              "frontend": policy["frontend"], "toolchain_identity": tools,
              "environment": policy["environment"], "package_ids": policy["package_ids"],
              "bootstrap_authorities": bootstrap_authorities, "ordinary_trust": EXTERNAL_TRUST}
    return {"policy": policy, "policy_ref": policy_ref, "checked": checked,
            "static": static, "static_sha256": _sha(static)}


def _producer_fingerprint(context: dict) -> tuple[str, str]:
    paths = {item["path"]: item for item in context["checked"]["plan"]["toolchain"]["implementation_refs"]}
    snapshot = {"schema": CURRENT_EXTERNAL_SNAPSHOT_SCHEMA,
                "snapshot_sha256": context["static_sha256"], "static_inputs": context["static"]}
    payload = {"class": "B2", "target": EXTERNAL_TARGET,
               "argv": [replay.REPLAY_TAG, EXTERNAL_TARGET], "basis_snapshot": snapshot,
               "toolchain_identity": context["static"]["toolchain_identity"],
               "adapter_sha256": paths["tools/coordinator/basis_replay.py"]["sha256"],
               "runner_sha256": paths["tools/coordinator/build_runner.py"]["sha256"],
               "purpose": EXTERNAL_PURPOSE}
    return replay.canonical_hash(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)


def external_broker_context(root: Path, target: str) -> dict:
    _need(target == EXTERNAL_TARGET, "PRODUCER_TARGET")
    context = _producer_current(root.resolve())
    return {"asset_id": EXTERNAL_TARGET,
            "contract": {"purpose": EXTERNAL_PURPOSE,
                         "modules": context["checked"]["ordered_source_modules"]},
            "snapshot": {"schema": CURRENT_EXTERNAL_SNAPSHOT_SCHEMA,
                         "snapshot_sha256": context["static_sha256"],
                         "static_inputs": context["static"]}}


def external_replay_fingerprint(root: Path, target: str) -> tuple[str, str]:
    _need(target == EXTERNAL_TARGET, "PRODUCER_TARGET")
    return _producer_fingerprint(_producer_current(root.resolve()))


def _producer_directory(root: Path, build_id: str) -> Path:
    _need(type(build_id) is str and re.fullmatch(r"B-[A-Za-z0-9_-]+", build_id) is not None,
          "PRODUCER_BUILD_ID")
    path = root / EXTERNAL_RUN_ROOT / build_id
    _external_plain_path(path)
    _need(path.is_relative_to(root), "PRODUCER_OUTPUT_ROOT")
    return path


def _producer_job(root: Path, context: dict, build_id: str, *, finished: bool) -> tuple[dict, dict, dict]:
    index, index_ref = _producer_index(
        root, EXTERNAL_ADMISSION_INDEX, "ARCH2_EXTERNAL_PRODUCTION_ADMISSION_INDEX_V1")
    for entry in index["entries"]:
        _keys(entry, {"build_id", "admission"}, "PRODUCER_ADMISSION_ENTRY")
    matches = [x for x in index["entries"] if x["build_id"] == build_id]
    _need(len(matches) == 1, "PRODUCER_INDEXED_ADMISSION_REQUIRED")
    admission_ref = matches[0]["admission"]
    admission = _producer_main(root, admission_ref)
    _keys(admission, {"schema", "decision", "build_id", "task_id", "run_id", "target",
        "purpose", "policy", "static_sha256", "content_key", "content_fingerprint",
        "source_request_id", "source_request_sha256", "command", "write_root",
        "command_contract"}, "PRODUCER_ADMISSION_FIELDS")
    key, fingerprint = _producer_fingerprint(context)
    _need(admission["schema"] == "ARCH2_EXTERNAL_PRODUCTION_ADMISSION_V1"
          and admission["decision"] == "EXACT_EXISTING_BASIS_REPLAY_EXTERNAL_PRODUCTION_ADMITTED"
          and admission["build_id"] == build_id and admission["target"] == EXTERNAL_TARGET
          and admission["purpose"] == EXTERNAL_PURPOSE and admission["policy"] == context["policy_ref"]
          and admission["static_sha256"] == context["static_sha256"]
          and admission["content_key"] == key and admission["content_fingerprint"] == fingerprint
          and admission["command"] == [replay.REPLAY_TAG, EXTERNAL_TARGET]
          and admission["write_root"] == _producer_directory(root, build_id).relative_to(root).as_posix()
          and admission["command_contract"] == "BASIS_GENERATION_COMMAND_V2",
          "PRODUCER_ADMISSION_BINDING")
    _need(all(type(admission[k]) is str and admission[k] for k in
              ("task_id", "run_id", "source_request_id"))
          and _digest(admission["source_request_sha256"]), "PRODUCER_ADMISSION_IDENTITY")
    db = root / ".coord/state.sqlite"
    _external_plain_path(db)
    _need(db.is_file(), "PRODUCER_REAL_DATABASE_REQUIRED")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
        _need(found is not None, "PRODUCER_OFFICIAL_JOB_REQUIRED")
        row = dict(found)
    _need(row["state"] == ("DONE" if finished else "RUNNING")
          and type(row["tokens"]) is int and row["tokens"] == (0 if finished else 1)
          and (type(row["exit_code"]) is int and row["exit_code"] == 0 if finished
               else row["exit_code"] is None), "PRODUCER_ACTUAL_JOB_STATE")
    _need(row["build_kind"] == "BASIS_REPLAY" and row["validated_target"] == EXTERNAL_TARGET
          and row["class"] == "B2" and row["resource_class"] == "B2"
          and canonical_replay_row_policy(row, EXTERNAL_TARGET) and type(row["exclusive"]) is int
          and row["exclusive"] == 0 and row["scheduling_policy"] == "MAIN_BASIS_REPLAY_HEAVY"
          and row["worker_id"] == "" and row["lease_id"] == ""
          and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
          and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
          and _producer_json(row["cmd"]) == admission["command"]
          and row["source_fingerprint"] == context["static_sha256"]
          and row["content_key"] == key and row["content_fingerprint"] == fingerprint,
          "PRODUCER_CANONICAL_JOB")
    for field in ("build_id", "task_id", "run_id", "source_request_id", "source_request_sha256"):
        _same(row[field], admission[field], "PRODUCER_JOB_ADMISSION_IDENTITY")
    if not finished:
        # This public API additionally checks current Main-canonical job and held B2 lock.
        checked_row = replay.read_running_replay_job(root, EXTERNAL_TARGET, build_id)
        current_source = external_broker_context(root, EXTERNAL_TARGET)["snapshot"]["snapshot_sha256"]
        current_key, current_fingerprint = external_replay_fingerprint(root, EXTERNAL_TARGET)
        checked_job = replay.bind_running_replay_inputs(root, checked_row,
            source_fingerprint=current_source, content_key=current_key, content_fingerprint=current_fingerprint)
        _same(checked_job, replay.broker_job(row),
              "PRODUCER_CURRENT_LOCK_AND_JOB")
    return row, admission, {"index": index_ref, "admission": admission_ref}


def _producer_layout(directory: Path, module: str, is_module: bool) -> dict:
    _paid_module(module)
    base = directory / "outputs" / Path(*module.split("."))
    roles = (list(EXTERNAL_PART_ROLES) if is_module else ["olean"]) + ["ilean"]
    return {role: base.with_suffix("." + role) for role in roles}


def _producer_source_path(directory: Path, module: str) -> Path:
    return directory / "sources" / Path(*module.split(".")).with_suffix(".lean")


def _producer_bootstrap(plan: dict) -> dict:
    return {row["module"]: row["parts"] for row in plan["bootstrap_modules"]}


def _producer_input(root: Path, context: dict, admission: dict, number: int,
                    available: dict) -> dict:
    plan = context["checked"]["plan"]
    row = plan["modules"][number]
    directory = _producer_directory(root, admission["build_id"])
    all_rows = {item["module"]: item for item in plan["bootstrap_modules"] + plan["modules"]}
    imports = []
    for name in _producer_closure(plan, row["module"]):
        _need(name in available, "PRODUCER_PRIOR_OUTPUT_REQUIRED")
        observed = all_rows[name]
        parts = _external_parts(available[name], observed["is_module"])
        references = {item["role"]: item["reference"] for item in parts}
        paths = {role: str(_external_file(root, ref)[0]) for role, ref in references.items()}
        imports.append({"module_name": name, "is_module": observed["is_module"],
                        "imports": _producer_import_rows(observed["imports"]),
                        "olean_parts": [paths[k] for k in
                            (("olean", "olean.server", "olean.private") if observed["is_module"] else ("olean",))],
                        "ir_parts": [paths[k] for k in ("ir.sig", "ir")] if observed["is_module"] else []})
    outputs = _producer_layout(directory, row["module"], row["is_module"])
    subject = {"schema": "ARCH2_EXTERNAL_FRONTEND_SUBJECT_V1",
               "static_sha256": context["static_sha256"], "admission": admission,
               "module_index": number, "source": row["source"],
               "selected_parts": [{"module": name, "parts": available[name]}
                                  for name in _producer_closure(plan, row["module"])]}
    return {"schema": "ARCH2_EXTERNAL_FRONTEND_INPUT_V1", "subject_sha256": _sha(subject),
            "module_name": row["module"], "source_path": str(_producer_source_path(directory, row["module"])),
            "source_root": str(directory / "sources"), "is_module": row["is_module"],
            "imports": _producer_import_rows(row["imports"]),
            "package_id": context["policy"]["package_ids"][row["module"]],
            "parts": imports, "output_olean": str(outputs["olean"]), "output_ilean": str(outputs["ilean"])}


def _producer_command(root: Path, context: dict, admission: dict, number: int, input_ref: dict) -> dict:
    directory = _producer_directory(root, admission["build_id"])
    expected = directory / ("input-" + str(number) + ".json")
    _need(input_ref["path"] == expected.relative_to(root).as_posix(), "PRODUCER_INPUT_PATH")
    frontend, _ = _external_file(root, context["policy"]["frontend"])
    return {"role": "external-source:" + context["checked"]["ordered_source_modules"][number],
            "argv": [context["static"]["toolchain_identity"]["tools"]["lean"]["path"],
                     "--run", str(frontend), "--input", str(expected)],
            "path": directory / ("compile-" + str(number) + ".log")}


def _producer_inputs_current(root: Path, context: dict, admission: dict, number: int,
                             available: dict, input_ref: dict) -> str:
    again = _producer_current(root)
    _same(again, context, "PRODUCER_STATIC_INPUT_CHANGED")
    directory = _producer_directory(root, admission["build_id"])
    # Every copied source remains the exact original approved bytes.
    for row in context["checked"]["plan"]["modules"]:
        _, original = _external_file(root, row["source"])
        _same_bytes = _external_read_file(_producer_source_path(directory, row["module"]))
        _need(_same_bytes == original, "PRODUCER_COPIED_SOURCE_CHANGED")
    _, raw = _external_file(root, input_ref)
    request = _producer_input(root, context, admission, number, available)
    _same(_producer_json(raw), request, "PRODUCER_ACTUAL_INPUT")
    return _sha({"static_sha256": context["static_sha256"], "admission": admission,
                 "input": input_ref, "request": request})


def _producer_decode(raw: str, request: dict, source_bytes: bytes) -> dict:
    lines = [line[len(EXTERNAL_WIRE):] for line in raw.splitlines() if line.startswith(EXTERNAL_WIRE)]
    _need(len(lines) == 1, "PRODUCER_UNIQUE_ACTUAL_FRONTEND_OUTPUT")
    value = _producer_json(lines[0])
    _keys(value, {"schema", "subject_sha256", "module_name", "source_utf8", "source_path",
                  "source_root", "is_module", "imports", "package_id", "part_headers",
                  "effective_modules", "region_paths", "output_olean", "output_ilean",
                  "search_path_after", "typed_setup_json"}, "PRODUCER_FRONTEND_OUTPUT_FIELDS")
    _need(value["schema"] == "ARCH2_EXTERNAL_FRONTEND_OUTPUT_V1"
          and type(value["source_utf8"]) is str
          and value["source_utf8"].encode("utf-8") == source_bytes,
          "PRODUCER_ACTUAL_SOURCE_BYTES")
    for key in ("subject_sha256", "module_name", "source_path", "source_root", "is_module",
                "imports", "package_id", "output_olean", "output_ilean"):
        _same(value[key], request[key], "PRODUCER_ACTUAL_" + key.upper())
    expected_headers = [{key: part[key] for key in ("module_name", "is_module", "imports")}
                        for part in request["parts"]]
    _same(value["part_headers"], expected_headers, "PRODUCER_ACTUAL_PART_HEADERS")
    _same(value["search_path_after"], [], "PRODUCER_FALLBACK_SEARCH_PATH")
    names = value["effective_modules"]
    permitted = {row["module_name"] for row in request["parts"]}
    _need(type(names) is list and all(type(name) is str for name in names)
          and len(names) == len(set(names)) and set(names) <= permitted,
          "PRODUCER_ACTUAL_EFFECTIVE_IMPORTS")
    _need({row["module_name"] for row in request["imports"]} <= set(names),
          "PRODUCER_ACTUAL_DIRECT_IMPORTS")
    allowed_paths = {_external_path_key(path) for row in request["parts"]
                     for group in ("olean_parts", "ir_parts") for path in row[group]}
    regions = value["region_paths"]
    _need(type(regions) is list, "PRODUCER_REGION_LIST")
    region_keys = [_external_path_key(path) for path in regions]
    _need(len(region_keys) == len(set(region_keys))
          and all(key in allowed_paths for key in region_keys),
          "PRODUCER_ACTUAL_REGION_BINDING")
    _need(bool(regions) or not names, "PRODUCER_EMPTY_REGION_OBSERVATION")
    # The typed Lean object is retained as actual evidence; no guessed NameMap
    # JSON serialization is used as its independent semantic validator.
    _need(type(value["typed_setup_json"]) is dict, "PRODUCER_TYPED_SETUP_OBSERVATION")
    return value


def _producer_outputs(root: Path, directory: Path, row: dict) -> dict:
    layout = _producer_layout(directory, row["module"], row["is_module"])
    parts = []
    for role, path in layout.items():
        reference = _producer_binding(root, path)
        _external_file(root, reference)
        parts.append({"role": role, "reference": reference})
    # runFrontend/writeModule does not emit C, and never fills absent roles.
    base = directory / "outputs" / Path(*row["module"].split("."))
    forbidden = ["c"] + ([] if row["is_module"] else ["olean.server", "olean.private", "ir.sig", "ir"])
    _need(all(not base.with_suffix("." + role).exists() for role in forbidden),
          "PRODUCER_UNREQUESTED_OUTPUT")
    return {"module": row["module"], "source_refs": [row["source"]],
            "outputs": parts, "parts": [part for part in parts if part["role"] != "ilean"]}
