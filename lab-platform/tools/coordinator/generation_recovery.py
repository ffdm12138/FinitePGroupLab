"""Fixed Main-only incremental recovery of one failed local generation.

Original failure receipts are immutable inputs; current output bytes are evidence,
never part of the stable input fingerprint. This is not a baseline certificate.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

import fresh_full_tree as tree
import lean_resource_lock as lock_api
from fresh_artifact import (
    _BID, _SHA, _binding, _plain_path, _read_regular, _toolchain_identity,
    canonical_hash,
)

import generation_recovery_policy as recovery_policy
from generation_recovery_policy import (
    ACCEPTANCE_PATH, ApprovedSourceDelta, CHANGED_CONTROLLER_PATHS,
    CURRENT_INPUT_PATHS, EXPECTED_SOURCE_SHA256, MANIFEST_PATH,
    MODE, ORIGIN_BUILD_ID, ORIGIN_GENERATION,
    R9_CURRENT_CONTROLLER_RECOVERY_TARGET, R9_CURRENT_INPUT_PATHS, R9_L219_RECOVERY_TARGET,
    R9_MANIFEST_PATH, R9_NATIVE_ERROR_RECOVERY_TARGET, R9_NATIVE_RESIDUAL_RECOVERY_TARGET,
    R9_RECOVERY_TARGET, R9_REPAIRED_RECOVERY_TARGET, R9_REQUEST_ID,
    RECEIPT_ROOT, RECOVERY_KIND, RECOVERY_SCHEMA,
    RECOVERY_TAG, RECOVERY_TARGET, RECOVERY_TARGETS,
    REQUEST_ID, RecoveryProfile, RecoverySourcePolicy,
    SourceBinding, _HISTORY, _LOCK_HELPER_REF,
    _MANIFEST_KEYS, _OLD_INPUTS, _PLAN_REF,
    _RECOVERED_PAID_GRAPH_REF, _RECOVERY_PROFILES, _SCOPE,
    _TOOLS, _graph_profile_subject, _need,
    _ref_shape, _reviewed_graph_deltas, get_recovery_profile,
    is_recovery_target, recovery_graph_binding,
)



def _loads(raw: bytes) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def reject_constant(value):
        raise ValueError("GENERATION_RECOVERY_NONFINITE_JSON:" + value)
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs,
                       parse_constant=reject_constant)
    _need(type(value) is dict, "JSON_OBJECT_REQUIRED")
    return value


def _relative(root: Path, name: str) -> Path:
    _need(isinstance(name, str) and bool(name) and "\\" not in name
          and not name.startswith("/") and ":" not in name
          and all(x not in {"", ".", ".."} for x in name.split("/"))
          and not any(x.upper().startswith(("PRIVATE", "_PRIVATE")) for x in name.split("/")),
          "PUBLIC_CANONICAL_RELATIVE_PATH_REQUIRED")
    path = root / name
    _plain_path(path)
    _need(path.is_relative_to(root), "PATH_ESCAPE")
    return path




def _bound_raw(root: Path, ref: dict, expected: dict | None = None) -> bytes:
    _need(_ref_shape(ref), "BINDING_SHAPE")
    if expected is not None:
        _need(ref == expected, "FIXED_BINDING_MISMATCH")
    raw = _read_regular(_relative(root, ref["path"]))
    _need(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
          "BOUND_BYTES_CHANGED:" + ref["path"])
    return raw


def _bound_json(root: Path, ref: dict, expected: dict | None = None) -> dict:
    return _loads(_bound_raw(root, ref, expected))


def _write_json(path: Path, value: dict) -> None:
    _plain_path(path)
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                      allow_nan=False) + "\n").encode("utf-8")
    with path.open("xb") as stream:
        stream.write(raw)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
def _header_modules(header: tuple[str, ...]) -> list[str]:
    """Only normalized plain imports are paid by this graph policy."""
    modules = []
    for line in header:
        _need(re.fullmatch(
            r"import [A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
            r"(?: [A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)*", line) is not None,
            "GRAPH_UNSUPPORTED_IMPORT_HEADER")
        modules.extend(line.split(" ")[1:])
    _need(len(modules) == len(set(modules)), "GRAPH_DUPLICATE_IMPORT")
    return modules


def _approved_import_expectations(policy: RecoverySourcePolicy, plan: dict) -> dict[str, tuple[str, ...]]:
    _need(policy.approved_graph is not None, "APPROVED_GRAPH_POLICY_REQUIRED")
    by_path = {item["path"]: item["module"] for item in plan["sources"]}
    imports = {}
    for delta in _reviewed_graph_deltas(policy):
        _need(delta.source_path in by_path, "GRAPH_SOURCE_DOMAIN_CHANGED")
        before, after = _header_modules(delta.imports_before), _header_modules(delta.imports_after)
        _need(after[:len(before)] == before
              and all(module in by_path.values() for module in after[len(before):]),
              "GRAPH_ONLY_EXISTING_LOCAL_IMPORT_APPEND")
        if delta.source_path in imports:
            _need(imports[delta.source_path] == delta.imports_before, "SOURCE_IMPORT_DELTA_CHAIN")
        imports[delta.source_path] = delta.imports_after
    return imports


def _graph_closures(vector: list[dict], plan: dict) -> dict[str, list[str]]:
    """Check the exact finite module domain and recompute local forward closures."""
    modules = [item["module"] for item in plan["sources"]]
    _need(len(modules) == len(set(modules)) == 653
          and modules == sorted(modules)
          and all(item["path"] == item["module"].replace(".", "/") + ".lean"
                  for item in plan["sources"]), "GRAPH_SOURCE_DOMAIN_CHANGED")
    _need(type(vector) is list and len(vector) == 653
          and all(type(item) is dict and set(item) == {"module", "imports"} for item in vector)
          and [item["module"] for item in vector] == modules, "GRAPH_MODULE_VECTOR")
    local = set(modules)
    edges = {}
    for item in vector:
        imports = item["imports"]
        _need(type(imports) is list
              and all(type(name) is str and re.fullmatch(
                  r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", name)
                      for name in imports), "GRAPH_IMPORT_SHAPE")
        _need(len(imports) == len(set(imports)), "GRAPH_DUPLICATE_IMPORT")
        _need(all(name in local for name in imports
                  if name == "FinitePGroups" or name.startswith("FinitePGroups.")),
              "GRAPH_MISSING_LOCAL_NODE")
        edges[item["module"]] = [name for name in imports if name in local]
    active, memo = set(), {}
    def visit(module):
        _need(module not in active, "GRAPH_LOCAL_CYCLE")
        if module in memo:
            return memo[module]
        active.add(module)
        closure = {module}
        for dependency in edges[module]:
            closure.update(visit(dependency))
        active.remove(module)
        memo[module] = closure
        return closure
    for module in modules:
        visit(module)
    return {module: sorted(memo[module]) for module in modules}


def _approved_graph_evidence(profile: RecoveryProfile, plan: dict, paid: dict) -> dict:
    policy = profile.source_policy
    graph = policy.approved_graph
    _need(graph is not None and graph.recovered_graph_ref == _RECOVERED_PAID_GRAPH_REF,
          "FIXED_RECOVERED_GRAPH_REQUIRED")
    _need(plan["binding"] == _PLAN_REF
          and plan["import_graph_sha256"] == recovery_policy._LEGACY_SOURCE_POLICY.import_graph_sha256
          and paid["schema"] == "R9_RECOVERED_PAID_LEXICAL_IMPORT_GRAPH_V1"
          and paid["paid_plan"] == plan["binding"]
          and paid["canonical_sha256"] == plan["import_graph_sha256"]
          and canonical_hash(paid["graph_vector"]) == plan["import_graph_sha256"],
          "PAID_ORIGINAL_GRAPH_CHANGED")
    original_closures = _graph_closures(paid["graph_vector"], plan)
    _need(paid["root_modules"] == plan["root_modules"] == original_closures["FinitePGroups"]
          and len(plan["root_modules"]) == 354
          and paid["selected_targets"] == plan["targets"]
          and len(plan["targets"]) == len(set(plan["targets"])) == 164
          and canonical_hash(plan["targets"]) == tree.TARGET_VECTOR_SHA256,
          "PAID_ORIGINAL_COVERAGE_CHANGED")
    _approved_import_expectations(policy, plan)
    by_path = {item["path"]: item["module"] for item in plan["sources"]}
    imports = {item["module"]: list(item["imports"]) for item in paid["graph_vector"]}
    changed = False
    for delta in _reviewed_graph_deltas(policy):
        module = by_path[delta.source_path]
        before, after = _header_modules(delta.imports_before), _header_modules(delta.imports_after)
        _need(imports[module] == before, "GRAPH_IMPORT_BEFORE_CHAIN")
        changed = changed or before != after
        imports[module] = after
    vector = [{"module": item["module"], "imports": imports[item["module"]]}
              for item in paid["graph_vector"]]
    _need(changed and policy.import_graph_sha256 != plan["import_graph_sha256"]
          and canonical_hash(vector) == policy.import_graph_sha256,
          "APPROVED_EFFECTIVE_GRAPH_HASH")
    closures = _graph_closures(vector, plan)
    root = closures["FinitePGroups"]
    targets = plan["targets"]
    covered = sorted(set().union(*(set(closures[target]) for target in targets)))
    _need(root == plan["root_modules"] and len(root) == 354,
          "APPROVED_GRAPH_ROOT_CLOSURE_CHANGED")
    _need(covered == [item["module"] for item in plan["sources"]],
          "APPROVED_GRAPH_INCOMPLETE_COVERAGE")
    return {
        "schema": "LOCAL_TREE_APPROVED_IMPORT_GRAPH_EVIDENCE_V1",
        "profile_subject": _graph_profile_subject(profile),
        "original_plan": dict(_PLAN_REF), "recovered_paid_graph": graph.recovered_graph_ref.binding(),
        "original_import_graph_sha256": plan["import_graph_sha256"],
        "source_vector_sha256": policy.expected_source_sha256,
        "graph_vector": vector, "import_graph_sha256": policy.import_graph_sha256,
        "root_modules": root, "targets": list(targets),
        "target_closures": [
            {"target": target, "local_dependency_closure_including_target": closures[target]}
            for target in targets],
        "covered_modules": covered, "acyclic": True,
        "source_count": 653, "root_coverage_count": 354, "target_count": 164,
        **_SCOPE,
    }


def _load_approved_graph(root: Path, profile: RecoveryProfile, manifest: dict, plan: dict) -> dict | None:
    graph = profile.source_policy.approved_graph
    if graph is None:
        _need("approved_import_graph" not in manifest, "UNREGISTERED_GRAPH_EVIDENCE")
        return None
    binding = recovery_graph_binding(profile)
    _need(manifest.get("approved_import_graph") == graph.binding(), "MANIFEST_GRAPH_BINDING")
    paid = _bound_json(root, graph.recovered_graph_ref.binding(), _RECOVERED_PAID_GRAPH_REF.binding())
    expected = _approved_graph_evidence(profile, plan, paid)
    evidence = _bound_json(root, graph.graph_evidence_ref.binding(), graph.graph_evidence_ref.binding())
    _need(evidence == expected, "APPROVED_GRAPH_EVIDENCE_CHANGED")
    approval = _bound_json(root, graph.approval_ref.binding(), graph.approval_ref.binding())
    _need(approval == {
        "schema": "LOCAL_TREE_IMPORT_GRAPH_APPROVAL_V1",
        "decision": "EXACT_SOURCE_GRAPH_COVERAGE_APPROVED", "actor": "main",
        "profile_subject": _graph_profile_subject(profile),
        "original_plan": dict(_PLAN_REF),
        "recovered_paid_graph": graph.recovered_graph_ref.binding(),
        "graph_evidence": graph.graph_evidence_ref.binding(),
        "effective_import_graph_sha256": profile.source_policy.import_graph_sha256,
        "source_vector_sha256": profile.source_policy.expected_source_sha256,
        "scope": dict(_SCOPE),
    }, "MAIN_GRAPH_APPROVAL_CHANGED")
    return binding


def _same_plan_import_expectations(policy: RecoverySourcePolicy, plan: dict) -> dict:
    """Additional repairs may reuse this paid plan only with unchanged imports."""
    _need(policy.import_graph_sha256 == plan["import_graph_sha256"],
          "SOURCE_IMPORT_GRAPH_REQUIRES_NEW_PLAN")
    historical = recovery_policy._LEGACY_SOURCE_POLICY.source_deltas
    _need(type(policy.source_deltas) is tuple
          and policy.source_deltas[:len(historical)] == historical,
          "SOURCE_LEGACY_DELTA_CHAIN")
    imports = {}
    for delta in policy.source_deltas[len(historical):]:
        _need(type(delta) is ApprovedSourceDelta
              and type(delta.imports_before) is tuple and type(delta.imports_after) is tuple
              and all(type(line) is str for line in delta.imports_before + delta.imports_after),
              "SOURCE_IMPORT_REVIEW_REQUIRED")
        _need(delta.imports_before == delta.imports_after,
              "SOURCE_IMPORT_CHANGE_REQUIRES_NEW_PLAN")
        if delta.source_path in imports:
            _need(imports[delta.source_path] == delta.imports_before,
                  "SOURCE_IMPORT_DELTA_CHAIN")
        imports[delta.source_path] = delta.imports_after
    return imports


def _source_import_header(raw: bytes) -> tuple[str, ...]:
    """Conservative header signature; unsupported import syntax fails closed.

    This only handles the simple import headers frozen for same-plan repairs.
    It does not compute or certify a new dependency graph.
    """
    header = []
    depth = 0
    module = r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*"
    for line in raw.decode("utf-8-sig").splitlines():
        visible = []
        index = 0
        while index < len(line):
            pair = line[index:index + 2]
            if pair == "/-":
                if depth == 0:
                    visible.append(" ")
                depth += 1
                index += 2
            elif depth and pair == "-/":
                depth -= 1
                index += 2
            elif depth:
                index += 1
            elif pair == "--":
                break
            else:
                visible.append(line[index])
                index += 1
        statement = "".join(visible).strip()
        if not statement:
            continue
        if statement in {"module", "prelude"}:
            header.append(statement)
            continue
        if re.fullmatch(r"(?:(?:public|private|meta)\s+)*import\s+" + module
                        + r"(?:\s+" + module + r")*", statement):
            header.append(" ".join(statement.split()))
            continue
        _need(not re.match(r"(?:(?:public|private|meta)\s+)*(?:import|module|prelude)\b", statement)
              and statement not in {"public", "private", "meta"},
              "SOURCE_IMPORT_SYNTAX_REQUIRES_REVIEW")
        _need(re.match(r"(?:namespace|section|end|open|universe|variable|noncomputable|"
                       r"def|theorem|lemma|instance|abbrev|structure|class|inductive|"
                       r"example|set_option|attribute|local|scoped|opaque|axiom)\b|#", statement)
              is not None, "SOURCE_IMPORT_HEADER_BOUNDARY_REQUIRES_REVIEW")
        return tuple(header)
    _need(depth == 0, "SOURCE_IMPORT_HEADER_UNTERMINATED_COMMENT")
    return tuple(header)


def _expected_source_vector(plan: dict, policy: RecoverySourcePolicy, expected: dict) -> list[dict]:
    if policy.approved_graph is None:
        _same_plan_import_expectations(policy, plan)
    else:
        _approved_import_expectations(policy, plan)
    by_path = {item["path"]: dict(item) for item in plan["sources"]}
    _need(len(by_path) == len(plan["sources"]), "DUPLICATE_SOURCE")
    for delta in policy.source_deltas:
        before = by_path.get(delta.source_path)
        _need(before is not None
              and {key: before[key] for key in ("path", "bytes", "sha256")} == delta.before.binding()
              and delta.after.path == delta.source_path,
              "APPROVED_OLD_SOURCE")
        by_path[delta.source_path] = {"module": before["module"], **delta.after.binding()}
    sources = [by_path[item["path"]] for item in plan["sources"]]
    _need(expected.get("sources") == sources
          and expected.get("canonical_json_sha256") == policy.expected_source_sha256
          and canonical_hash(sources) == policy.expected_source_sha256,
          "EXPECTED_TWO_SOURCE_VECTOR" if policy == recovery_policy._LEGACY_SOURCE_POLICY else "EXPECTED_SOURCE_VECTOR")
    return sources


def _load_profile_sources(root: Path, profile: RecoveryProfile, manifest: dict, plan: dict) -> list[dict]:
    policy = profile.source_policy
    _need(manifest["source_deltas"] == policy.delta_bindings(), "MANIFEST_LINEAGE")
    expected = _bound_json(root, manifest["expected_source_vector"], policy.expected_ref.binding())
    _bound_raw(root, manifest["source_acceptance"], policy.source_approval_ref.binding())
    _bound_raw(root, manifest["current_hash_recipe_decision"], policy.recipe_ref.binding())
    return _expected_source_vector(plan, policy, expected)


def load_recovery_manifest(root: Path, target: str = RECOVERY_TARGET) -> dict:
    """Read the selected fixed manifest; the default is historical R7 compatibility."""
    root = root.resolve()
    profile = get_recovery_profile(target)
    manifest_path = _relative(root, profile.manifest_path)
    raw = _read_regular(manifest_path, nonempty=True)
    manifest = _loads(raw)
    manifest_keys = _MANIFEST_KEYS | ({"approved_import_graph"}
                                     if profile.source_policy.approved_graph is not None else set())
    _need(set(manifest) == manifest_keys, "MANIFEST_KEYS")
    _need(manifest["schema"] == "LOCAL_TREE_INCREMENTAL_RECOVERY_MANIFEST_V1"
          and manifest["target"] == profile.target and manifest["canonical_mode"] == MODE
          and manifest["request_id"] == profile.request_id
          and manifest["origin_generation_build_id"] == ORIGIN_BUILD_ID
          and manifest["origin_generation"] == ORIGIN_GENERATION
          and type(manifest["origin_terminal_event_id"]) is int
          and manifest["origin_terminal_event_id"] > 0
          and manifest["runtime_qualified"] is False and manifest["baseline_qualified"] is False
          and manifest["proof_kind"] == "NONE", "MANIFEST_IDENTITY")
    _need(manifest["historical_references"] == _HISTORY
          and manifest["old_protected_inputs"] == _OLD_INPUTS
          and manifest["toolchain_identity"] == _TOOLS, "MANIFEST_LINEAGE")
    blobs = {name: _bound_raw(root, ref, _HISTORY[name])
             for name, ref in manifest["historical_references"].items()}
    _bound_raw(root, manifest["plan"], _PLAN_REF)
    plan = tree.load_tree_plan(root)
    _need(plan["binding"] == _PLAN_REF, "ORIGINAL_PLAN")
    _need(len(plan["sources"]) == 653 and len(plan["root_modules"]) == 354
          and len(plan["targets"]) == 164 and plan["targets"][0] == "FinitePGroups",
          "PLAN_COVERAGE")
    expected_sources = _load_profile_sources(root, profile, manifest, plan)
    effective_graph = _load_approved_graph(root, profile, manifest, plan)
    old_final = _loads(blobs["final_result"])
    old_outer = _loads(blobs["outer_metadata"])
    old_phase = _loads(blobs["phase_result"])
    old_meta = _loads(blobs["phase_metadata"])
    seal = _loads(blobs["failure_seal"])
    original = old_final["prepared"]
    old_inputs = original["inputs_before"]
    old_job = original["broker_job"]
    _need(original["schema"] == "FRESH_LOCAL_TREE_PREPARED_V1"
          and original["generation"] == ORIGIN_GENERATION
          and original["generation_was_absent"] is True
          and original["exclusive_generation_created"] is True
          and original["root_artifact_cache"] is False
          and original["derived_config"] == _HISTORY["derived_config"]
          and old_inputs["files"] == _OLD_INPUTS and old_inputs["toolchain"] == _TOOLS
          and old_inputs["sources"] == plan["sources"]
          and old_inputs["root_modules"] == plan["root_modules"]
          and old_inputs["targets"] == plan["targets"]
          and old_inputs["import_graph_sha256"] == plan["import_graph_sha256"]
          and old_job["build_id"] == ORIGIN_BUILD_ID
          and old_job["build_kind"] == tree.TREE_KIND
          and old_job["command"] == [tree.TREE_TAG, tree.TREE_TARGET],
          "ORIGINAL_PREPARED_LINEAGE")
    _need(old_final["schema"] == "FRESH_LOCAL_TREE_RESULT_V1"
          and old_final["broker_job"] == old_job
          and old_final["full_local_output_coverage_verified"] is False
          and old_outer["schema"] == "BUILD_RUNNER_FULL_TREE_V1"
          and old_outer["prepared"] == original and old_outer["state"] == "FINISHED"
          and old_outer["returncode"] == 1
          and old_outer["returncode_kind"] == "ACTUAL_LAST_STARTED_PHASE_EXIT"
          and old_outer["runner_error"] is None
          and old_outer["phases"] == old_final["phases"]
          and old_outer["phases"][1] == {
              "phase": 2, "reason": "PHASE1_ACTUAL_NONZERO", "status": "NOT_STARTED_BY_PARENT"}
          and old_outer["phases"][0]["actual_child_exit_code"] == 1
          and old_outer["phases"][0]["result"] == _HISTORY["phase_result"]
          and old_phase["actual_child_exit_code"] == 1
          and old_phase["build_id"] == ORIGIN_BUILD_ID and old_phase["phase"] == 1
          and old_phase["phase_gate_passed"] is False
          and old_phase["phase_metadata"] == old_meta
          and blobs["phase_rc"] == b"1" and blobs["outer_rc"] == b"1"
          and seal["actual_broker_row"]["build_id"] == ORIGIN_BUILD_ID
          and seal["actual_broker_row"]["state"] == "FAILED"
          and seal["actual_broker_row"]["exit_code"] == 1,
          "ORIGINAL_FAILURE_REQUIRED")
    tree._validate_phase_metadata(root, original, 1, old_meta, 1)
    _need(old_meta["child_pid"] == old_phase["actual_child_pid"]
          and old_meta["supervisor_pid"] == old_outer["supervisor_pid"]
          and old_outer["artifact_receipt"] == _HISTORY["final_result"],
          "ORIGINAL_ACTUAL_PROCESS")
    current = manifest["current_implementation_inputs"]
    _need(type(current) is list and len(current) == len(profile.input_paths)
          and all(_ref_shape(x) for x in current)
          and [x["path"] for x in current] == list(profile.input_paths),
          "CURRENT_IMPLEMENTATION_VECTOR")
    old_by_path = {x["path"]: x for x in _OLD_INPUTS}
    for ref in current:
        if ref["path"] in old_by_path and ref["path"] not in CHANGED_CONTROLLER_PATHS:
            _need(ref == old_by_path[ref["path"]], "UNAPPROVED_OLD_CONTROLLER_DELTA")
    _need(next(x for x in current if x["path"] == "tools/coordinator/lean_resource_lock.py")
          == _LOCK_HELPER_REF, "LOCK_HELPER_CHANGED")
    acceptance_ref = manifest["implementation_acceptance"]
    _need(_ref_shape(acceptance_ref) and acceptance_ref["path"] == profile.acceptance_path,
          "FIXED_IMPLEMENTATION_ACCEPTANCE_REQUIRED")
    acceptance = _bound_json(root, acceptance_ref)
    acceptance_keys = {"schema", "decision", "current_implementation_inputs",
                       "source_review", "synthetic_test_result", "scope"}
    if profile.native_identity_required:
        acceptance_keys.add("profile")
        _need(acceptance.get("profile") == profile.binding(), "IMPLEMENTATION_PROFILE")
    _need(set(acceptance) == acceptance_keys
          and acceptance["schema"] == "LOCAL_TREE_RECOVERY_IMPLEMENTATION_ACCEPTANCE_V1"
          and acceptance["decision"] == "SOURCE_AND_SYNTHETIC_ACCEPTED"
          and acceptance["current_implementation_inputs"] == current
          and acceptance["scope"] == _SCOPE, "IMPLEMENTATION_ACCEPTANCE")
    _bound_raw(root, acceptance["source_review"])
    tests = _bound_json(root, acceptance["synthetic_test_result"])
    _need(tests.get("schema") == "LOCAL_TREE_RECOVERY_SYNTHETIC_TEST_ACCEPTANCE_V1"
          and type(tests.get("actual_return_code")) is int and tests["actual_return_code"] == 0
          and tests.get("all_tests_passed") is True
          and tests.get("current_implementation_inputs") == current
          and type(tests.get("actual_evidence")) is list and bool(tests["actual_evidence"]),
          "ACTUAL_SYNTHETIC_TEST_ACCEPTANCE")
    if profile.native_identity_required:
        _need(tests.get("profile") == profile.binding(), "SYNTHETIC_TEST_PROFILE")
    for ref in tests["actual_evidence"]:
        _bound_raw(root, ref)
    return {
        "manifest": manifest,
        "binding": {"path": profile.manifest_path, "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest()},
        "plan": plan, "expected_sources": expected_sources,
        **({"effective_import_graph": effective_graph} if effective_graph is not None else {}),
        "original_prepared": original, "original_phase_result": old_phase,
        "original_result": old_final, "original_metadata": old_outer,
    }


def validate_recovery_target(root: Path, target: str):
    if not is_recovery_target(target):
        return False, "GENERATION_RECOVERY_FIXED_TARGET_REQUIRED", target, None
    try:
        profile = get_recovery_profile(target)
        load_recovery_manifest(root.resolve(), target)
        return True, "", target, root.resolve() / profile.manifest_path
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        return False, "GENERATION_RECOVERY_REFUSED:" + str(exc), target, None


def _current_sources(root: Path, loaded: dict) -> list[dict]:
    policy = get_recovery_profile(loaded["manifest"]["target"]).source_policy
    imports = (_same_plan_import_expectations(policy, loaded["plan"])
               if policy.approved_graph is None
               else _approved_import_expectations(policy, loaded["plan"]))
    result = []
    for expected in loaded["expected_sources"]:
        actual = {"module": expected["module"],
                  **_binding(root, _relative(root, expected["path"]), nonempty=True)}
        _need(actual == expected, "SOURCE_CHANGED:" + expected["path"])
        if expected["path"] in imports:
            _need(_source_import_header(_read_regular(_relative(root, expected["path"])))
                  == imports[expected["path"]],
                  "SOURCE_IMPORT_CHANGE_REQUIRES_NEW_PLAN" if policy.approved_graph is None
                  else "SOURCE_APPROVED_IMPORT_CHANGED")
        result.append(actual)
    _need(canonical_hash(result) == policy.expected_source_sha256, "CURRENT_SOURCE_VECTOR")
    return result


def recovery_source_fingerprint(root: Path, target: str) -> str:
    get_recovery_profile(target)
    return canonical_hash(_current_sources(root.resolve(), load_recovery_manifest(root.resolve(), target)))


def _commands(root: Path, loaded: dict) -> list[list[str]]:
    lake = loaded["original_prepared"]["inputs_before"]["toolchain"]["tools"]["lake"]["path"]
    prefix = [lake, "-d", str(root), "-f", str(root / ORIGIN_GENERATION / "lakefile.toml"),
              "--no-cache", "--rehash", "--verbose", "build"]
    result = [prefix + ["FinitePGroups"], prefix + loaded["plan"]["targets"][1:]]
    _need(len(result[0]) == 10 and len(result[1]) == 172
          and all(cmd.count("--rehash") == 1 for cmd in result), "FIXED_COMMAND_VECTOR")
    return result


def recovery_input_snapshot(root: Path, target: str) -> dict:
    root = root.resolve()
    tree.verify_current_policy_source()
    profile = get_recovery_profile(target)
    loaded = load_recovery_manifest(root, target)
    manifest = loaded["manifest"]
    files = [_binding(root, _relative(root, name), nonempty=True) for name in profile.input_paths]
    _need(files == manifest["current_implementation_inputs"], "CURRENT_CONTROLLER_BYTES_CHANGED")
    toolchain = _toolchain_identity(root)
    _need(toolchain == manifest["toolchain_identity"], "PINNED_TOOLS_CHANGED")
    _need(tree.derived_tree_toml(root, ORIGIN_BUILD_ID) ==
          _bound_raw(root, _HISTORY["derived_config"]),
          "DERIVED_CONFIG_SEMANTICS_CHANGED")
    return {
        **({"profile": profile.binding()} if profile.native_identity_required else {}),
        "recipe": RECOVERY_TAG, "manifest": loaded["binding"],
        "origin_generation_build_id": ORIGIN_BUILD_ID, "origin_generation": ORIGIN_GENERATION,
        "historical_references": manifest["historical_references"],
        "plan": loaded["plan"]["binding"], "sources": _current_sources(root, loaded),
        "source_vector_sha256": profile.source_policy.expected_source_sha256,
        "root_modules": loaded["plan"]["root_modules"], "targets": loaded["plan"]["targets"],
        "import_graph_sha256": profile.source_policy.import_graph_sha256,
        **({"effective_import_graph": loaded["effective_import_graph"]}
           if profile.source_policy.approved_graph is not None else {}),
        "files": files, "toolchain": toolchain, "actual_commands": _commands(root, loaded),
        "implementation_acceptance": manifest["implementation_acceptance"],
        "effective_external_inputs": "RECORDED_SETUP_SELECTION_WITHOUT_BASELINE_QUALIFICATION",
        **_SCOPE,
    }


def recovery_fingerprint(root: Path, target: str) -> tuple[str, str]:
    payload = {"class": "B3", "target": target, "argv": [RECOVERY_TAG, target],
               "recovery_inputs": recovery_input_snapshot(root, target)}
    return canonical_hash(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)


def recovery_fingerprint_is_bound(payload: dict) -> bool:
    """Recognize historical R7 unchanged; require explicit R9 profile bindings."""
    try:
        profile = get_recovery_profile(payload["target"])
        inputs = payload["recovery_inputs"]
        common = (set(payload) == {"class", "target", "argv", "recovery_inputs"}
                and payload["class"] == "B3"
                and payload["argv"] == [RECOVERY_TAG, profile.target]
                and inputs["recipe"] == RECOVERY_TAG and _ref_shape(inputs["manifest"])
                and inputs["origin_generation_build_id"] == ORIGIN_BUILD_ID
                and inputs["origin_generation"] == ORIGIN_GENERATION
                and inputs["source_vector_sha256"] == profile.source_policy.expected_source_sha256
                and inputs["import_graph_sha256"] == profile.source_policy.import_graph_sha256
                and len(inputs["sources"]) == 653 and len(inputs["root_modules"]) == 354
                and len(inputs["targets"]) == 164
                and [x["path"] for x in inputs["files"]] == list(profile.input_paths)
                and inputs["runtime_qualified"] is False and inputs["baseline_qualified"] is False
                and inputs["proof_kind"] == "NONE")
        if not common:
            return False
        graph = recovery_graph_binding(profile)
        if graph is None:
            if "effective_import_graph" in inputs:
                return False
        elif (inputs.get("effective_import_graph") != graph
              or canonical_hash(inputs["sources"]) != profile.source_policy.expected_source_sha256
              or canonical_hash(inputs["targets"]) != tree.TARGET_VECTOR_SHA256):
            return False
        if not profile.native_identity_required:
            return "profile" not in inputs
        return (inputs.get("profile") == profile.binding()
                and inputs["manifest"]["path"] == profile.manifest_path
                and _ref_shape(inputs["implementation_acceptance"])
                and inputs["implementation_acceptance"]["path"] == profile.acceptance_path
                and all(_ref_shape(ref) for ref in inputs["files"]))
    except (ValueError, TypeError, KeyError):
        return False


def _prepared_profile(prepared: dict) -> RecoveryProfile:
    job = prepared["broker_job"]
    profile = get_recovery_profile(job["validated_target"])
    payload = _loads(job["content_fingerprint"].encode("utf-8"))
    _need(job["command"] == [RECOVERY_TAG, profile.target]
          and job["source_request_id"] == profile.request_id
          and recovery_fingerprint_is_bound(payload)
          and payload["target"] == profile.target
          and canonical_hash(payload) == job["content_key"]
          and prepared["inputs_before"] == payload["recovery_inputs"],
          "PREPARED_PROFILE_BINDING")
    return profile


def _connect_readonly(root: Path):
    path = root / ".coord/state.sqlite"
    _plain_path(path)
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("BEGIN")
    return conn


def _original_db_lineage(conn, root: Path, loaded: dict) -> None:
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (ORIGIN_BUILD_ID,)).fetchone()
    original_job = loaded["original_prepared"]["broker_job"]
    _need(row is not None and row["state"] == "FAILED" and row["exit_code"] == 1
          and tree.tree_job(row) == original_job
          and row["pid"] == loaded["original_metadata"]["supervisor_pid"],
          "ORIGINAL_FAILED_ROW_CHANGED")
    terminal = tree.tree_terminal_observation(root, row, 1)
    _need(terminal["terminal"] is True and terminal["child_returncode"] == 1,
          "ORIGINAL_TERMINAL_UNVERIFIED")
    events = conn.execute(
        "SELECT event_id,event_type,task_id,run_id,build_id,payload FROM events "
        "WHERE event_type='BUILD_FAIL' AND build_id=?", (ORIGIN_BUILD_ID,)).fetchall()
    _need(len(events) == 1, "ORIGINAL_FAIL_EVENT_NOT_UNIQUE")
    event = events[0]
    payload = _loads(event["payload"].encode("utf-8"))
    _need(event["event_id"] == loaded["manifest"]["origin_terminal_event_id"]
          and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
          and payload.get("kind") == "BUILD_RESULT" and payload.get("exit_code") == 1
          and payload.get("actual_process_exit_code") == 1
          and payload.get("supervisor_exit_code") == 1
          and payload.get("actual_process_kind") == "LAST_PHASE_LAKE_CHILD"
          and payload.get("execution_observed") is True
          and payload.get("resource_lock_released") is True
          and payload.get("stale_input") is False
          and payload.get("content_key") == row["content_key"]
          and payload.get("content_fingerprint") == row["content_fingerprint"],
          "ORIGINAL_FAIL_EVENT_UNVERIFIED")


def _grant_receipt(conn, row) -> dict:
    events = conn.execute(
        "SELECT task_id,run_id,payload FROM events WHERE event_type='BUILD_GRANTED' "
        "AND build_id=?", (row["build_id"],)).fetchall()
    _need(len(events) == 1, "NEW_GRANT_NOT_UNIQUE")
    event = events[0]
    payload = _loads(event["payload"].encode("utf-8"))
    receipt = payload.get("resource_lock_receipt")
    _need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
          and payload.get("class") == "B3" and payload.get("drain") is True
          and isinstance(receipt, dict)
          and receipt.get("evidence_kind") == "ACQUIRED_HANDLE"
          and receipt.get("holder") == "BUILD:" + row["build_id"] + ":B3",
          "CURRENT_ACQUIRED_HANDLE_REQUIRED")
    lock_api._validate_receipt(receipt)  # Pure format validation, no acquisition or deletion.
    return receipt


def _live_lock_matches(root: Path, receipt: dict) -> None:
    data, expected = lock_api._validate_receipt(receipt)
    path = root / "tools/coordinator/.lean_resource.lock"
    _plain_path(path)
    before = path.lstat()
    actual = _read_regular(path, nonempty=True)
    after = path.lstat()
    def identity(value):
        return dict(zip(("dev", "ino", "size", "mtime_ns", "ctime_ns"),
                        (value.st_dev, value.st_ino, value.st_size,
                         value.st_mtime_ns, value.st_ctime_ns)))
    _need(actual == data and identity(before) == expected and identity(after) == expected,
          "CURRENT_LOCK_INSTANCE_CHANGED")


def _row_contract(row, target: str, *, running: bool) -> None:
    profile = get_recovery_profile(target)
    _need(row is not None
          and isinstance(row["build_id"], str) and _BID.fullmatch(row["build_id"])
          and row["build_id"] != ORIGIN_BUILD_ID
          and row["class"] == "B3" and row["resource_class"] == "B3"
          and row["exclusive"] == 1 and row["build_kind"] == RECOVERY_KIND
          and row["validated_target"] == profile.target
          and json.loads(row["cmd"]) == [RECOVERY_TAG, profile.target]
          and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
          and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
          and not row["worker_id"] and not row["lease_id"] and not row["request_path"]
          and not row["historical_predecessor_id"]
          and row["source_request_id"] == profile.request_id
          and row["scheduling_policy"] == "MAIN_EXCLUSIVE_GENERATION_RECOVERY"
          and row["policy_version"] == "BUILD_POLICY_V1"
          and row["command_template_version"] == "BUILD_INTENT_V1",
          "JOB_NOT_MAIN_CANONICAL")
    _need(row["trigger_type"] in {"UNIT_BATCH", "MERGE_BATCH", "MODE_CHECKPOINT", "RELEASE_PACKAGE", "REGRESSION_SUSPECT"}
          and isinstance(row["checkpoint_ref"], str) and bool(row["checkpoint_ref"]),
          "B3_TRIGGER_CHECKPOINT")
    intent = {"task_id": row["task_id"], "build_kind": RECOVERY_KIND,
              "validated_target": profile.target, "source_fingerprint": profile.source_policy.expected_source_sha256}
    _need(row["source_fingerprint"] == profile.source_policy.expected_source_sha256
          and row["intent_key"] == canonical_hash(intent), "INTENT_IDENTITY")
    request = {"schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
               "request_id": profile.request_id, "task_id": row["task_id"], "run_id": row["run_id"],
               "build_kind": RECOVERY_KIND, "validated_target": profile.target,
               "source_fingerprint": profile.source_policy.expected_source_sha256}
    _need(row["source_request_sha256"] == canonical_hash(request), "REQUEST_IDENTITY")
    if running:
        _need(row["state"] == "RUNNING" and type(row["tokens"]) is int and row["tokens"] > 0,
              "LIVE_RUNNING_JOB_REQUIRED")
    else:
        _need(row["state"] in {"RUNNING", "DONE"}, "CURRENT_PRODUCER_STATE_REQUIRED")
        if row["state"] == "DONE":
            _need(type(row["exit_code"]) is int and row["exit_code"] == 0
                  and row["tokens"] == 0, "DONE_ZERO_PRODUCER_REQUIRED")


def checked_recovery_job(root: Path, target: str, build_id: str) -> dict:
    root = root.resolve()
    loaded = load_recovery_manifest(root, target)
    conn = _connect_readonly(root)
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
        _row_contract(row, target, running=True)
        key, fingerprint = recovery_fingerprint(root, target)
        _need(row["content_key"] == key and row["content_fingerprint"] == fingerprint,
              "ADMITTED_INPUT_CHANGED")
        _original_db_lineage(conn, root, loaded)
        receipt = _grant_receipt(conn, row)
        _live_lock_matches(root, receipt)
        return tree.tree_job(row)
    finally:
        conn.close()


def recovery_receipt_dir(root: Path, build_id: str) -> Path:
    root = root.resolve()
    _need(isinstance(build_id, str) and _BID.fullmatch(build_id) is not None
          and build_id != ORIGIN_BUILD_ID, "NEW_BUILD_ID_REQUIRED")
    digest = hashlib.sha256(build_id.encode("ascii")).hexdigest()[:16]
    return _relative(root, RECEIPT_ROOT + "/" + digest)


def require_recovery_receipts_absent(root: Path, build_id: str) -> None:
    root = root.resolve()
    paths = [recovery_receipt_dir(root, build_id)]
    paths.extend(root / ".coord/build_exit" / (build_id + suffix)
                 for suffix in (".rc", ".metadata.json", ".stdout", ".stderr", ".pending-rc"))
    for path in paths:
        _plain_path(path)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("GENERATION_RECOVERY_PREEXISTING_RECEIPT:" + str(path))


def recovery_phase_paths(root: Path, build_id: str, phase: int) -> dict:
    _need(type(phase) is int and phase in (1, 2), "PHASE_NUMBER")
    directory = recovery_receipt_dir(root, build_id)
    return {ext: directory / ("p" + str(phase) + "." + ext)
            for ext in ("rc", "stdout", "stderr", "metadata.json", "result.json")}


def _reuse_candidates(old: dict, before: dict) -> dict:
    result = {}
    for module, original in old["modules"].items():
        current = before["modules"].get(module)
        required = ["olean", "ilean", "c", "setup.json", "trace"]
        if (original.get("setup") or {}).get("isModule") is True:
            required += ["olean.server", "olean.private", "ir", "ir.sig"]
        eligible = original["status"] == "OBSERVED_BOUND_OUTPUT_GROUP"
        same = bool(eligible and current
                    and current["status"] == "OBSERVED_BOUND_OUTPUT_GROUP"
                    and all(original["outputs"][key] == current["outputs"][key]
                            for key in required))
        result[module] = {
            "old_status": original["status"], "eligible_old_bound_group": eligible,
            "required_suffixes_compared": required,
            "status": ("RETAINED_REQUIRED_BYTES_MATCH" if same else "REUSE_NOT_CONFIRMED"),
            "Lake_reuse_or_rebuild_not_yet_observed": True,
        }
    return result


def prepare_recovery_run(root: Path, target: str, build_id: str) -> dict:
    root = root.resolve()
    job = checked_recovery_job(root, target, build_id)
    inputs = recovery_input_snapshot(root, target)
    require_recovery_receipts_absent(root, build_id)
    loaded = load_recovery_manifest(root, target)
    directory = recovery_receipt_dir(root, build_id)
    original_directory = _relative(root, ORIGIN_GENERATION)
    _need(original_directory.is_dir() and (original_directory / "b").is_dir(),
          "ORIGINAL_ARTIFACT_DIRECTORY_REQUIRED")
    before = tree.observe_tree_outputs(
        root, loaded["original_prepared"], loaded["plan"]["root_modules"])
    _need(recovery_input_snapshot(root, target) == inputs, "INPUT_CHANGED_DURING_PREPARATION")
    _need(checked_recovery_job(root, target, build_id) == job, "JOB_CHANGED_DURING_PREPARATION")
    directory.parent.mkdir(parents=True, exist_ok=True)
    _plain_path(directory.parent)
    directory.mkdir(exist_ok=False)
    _plain_path(directory)
    prepared = {
        "schema": "LOCAL_TREE_INCREMENTAL_RECOVERY_PREPARED_V1",
        "broker_job": job, "inputs_before": inputs,
        "receipt_directory": directory.relative_to(root).as_posix(),
        "receipt_directory_was_absent": True, "exclusive_receipt_directory_created": True,
        "origin_generation_build_id": ORIGIN_BUILD_ID, "generation": ORIGIN_GENERATION,
        "original_prepared_locator": loaded["original_prepared"],
        "original_prepared_locator_role": "AUTHENTIC_ORIGINAL_ARTIFACT_LOCATOR_ONLY",
        "derived_config": _HISTORY["derived_config"], "actual_commands": inputs["actual_commands"],
        "output_before": before,
        "retained_group_observations": _reuse_candidates(
            loaded["original_phase_result"]["output_observation"], before),
        "prepared_at_utc": _now(), "root_artifact_cache": False,
        "normal_Lake_build": True, "fixed_rehash": True, "original_failure_relabelled": False,
        **_SCOPE,
    }
    _write_json(directory / "prepared.json", prepared)
    return prepared


def validate_recovery_phase_metadata(root: Path, prepared: dict, phase: int,
                                     meta: dict, rc: int) -> None:
    root = root.resolve()
    _prepared_profile(prepared)
    paths = recovery_phase_paths(root, prepared["broker_job"]["build_id"], phase)
    _need(meta.get("schema") == "BUILD_RUNNER_LOG_V1" and meta.get("state") == "FINISHED"
          and meta.get("command_origin") == "MAIN_CANONICAL_BUILDER"
          and meta.get("command") == prepared["actual_commands"][phase - 1]
          and meta.get("cwd") == str(root) and meta.get("lean_num_threads") == "1"
          and type(rc) is int and type(meta.get("child_pid")) is int and meta["child_pid"] > 0
          and type(meta.get("supervisor_pid")) is int and meta["supervisor_pid"] > 0
          and meta["child_pid"] != meta["supervisor_pid"]
          and meta.get("runner_pid") == meta["supervisor_pid"]
          and meta.get("returncode_kind") == "ACTUAL_CHILD_EXIT"
          and type(meta.get("returncode")) is int and meta["returncode"] == rc
          and type(meta.get("child_returncode")) is int and meta["child_returncode"] == rc
          and meta.get("runner_error") is None
          and meta.get("artifact_observation_error") is None and meta.get("logging_errors") == []
          and meta.get("stdout_path") == paths["stdout"].relative_to(root).as_posix()
          and meta.get("stderr_path") == paths["stderr"].relative_to(root).as_posix()
          and _read_regular(paths["rc"], nonempty=True) == str(rc).encode("ascii"),
          "PHASE_METADATA_UNAUTHENTICATED")
    tree._times(meta)
    for key in ("stdout", "stderr"):
        _binding(root, paths[key])


def _identity_time(value, reason: str) -> datetime:
    _need(type(value) is str and bool(value), reason)
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _need(instant.tzinfo is not None, reason)
    return instant.astimezone(timezone.utc)


def _filetime_ticks(instant: datetime) -> int:
    delta = instant - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def _native_identity(identity: dict, pid: int, executable: str,
                     before: datetime, after: datetime, observed_latest: datetime) -> None:
    _need(type(identity) is dict
          and set(identity) == {"schema", "status", "pid", "creation_filetime_100ns",
                               "image_path", "observed_at_utc", "basis"}
          and identity.get("schema") == "WINDOWS_PROCESS_HANDLE_IDENTITY_V1"
          and identity.get("status") == "OBSERVED"
          and identity.get("basis") == "ORIGINAL_POPEN_HANDLE"
          and type(pid) is int and 0 < pid <= 0xFFFFFFFF
          and type(identity.get("pid")) is int and identity["pid"] == pid
          and type(identity.get("creation_filetime_100ns")) is int
          and identity["creation_filetime_100ns"] > 0,
          "NATIVE_CREATION_IDENTITY_REQUIRED")
    image = identity["image_path"]
    _need(type(image) is str and Path(image).is_absolute()
          and type(executable) is str and Path(executable).is_absolute()
          and Path(image).resolve() == Path(executable).resolve(),
          "NATIVE_CREATION_IMAGE_MISMATCH")
    observed = _identity_time(identity["observed_at_utc"], "NATIVE_IDENTITY_TIME")
    _need(before <= after <= observed_latest and before <= observed <= observed_latest
          and _filetime_ticks(before) <= identity["creation_filetime_100ns"] <= _filetime_ticks(after)
          and identity["creation_filetime_100ns"] <= _filetime_ticks(observed),
          "NATIVE_CREATION_INTERVAL")


def _validate_recovery_native_identity(root: Path, prepared: dict, phase: int, meta: dict,
                                       *, recorded_interpreter: bool = False) -> dict:
    """R9 qualification, separate from integer wait/termination evidence.

    Main writes its launch sidecar only after Popen returns. It is first consumed
    after a phase has finished, never during the supervisor's preparation race.
    """
    root = root.resolve()
    profile = _prepared_profile(prepared)
    _need(profile.native_identity_required, "NATIVE_IDENTITY_PROFILE_REQUIRED")
    bid = prepared["broker_job"]["build_id"]
    paths = recovery_phase_paths(root, bid, phase)
    prefix = ".coord/build_exit/" + bid
    launch_ref = _binding(root, _relative(root, prefix + ".supervisor.launch.json"), nonempty=True)
    launch = _bound_json(root, launch_ref)
    interpreter = sys.executable
    if recorded_interpreter:
        argv = launch.get("command")
        _need(type(argv) is list and len(argv) == 6 and all(type(x) is str for x in argv)
              and Path(argv[0]).is_absolute(), "HISTORICAL_SUPERVISOR_ARGV")
        interpreter = argv[0]
    expected_command = [
        interpreter, str(root / "tools/coordinator/build_runner.py"),
        str(root / (prefix + ".rc")), json.dumps([RECOVERY_TAG, profile.target], ensure_ascii=True),
        "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1",
    ]
    _need(set(launch) == {"schema", "build_id", "supervisor_pid", "Main_pid", "command", "cwd",
                         "popen_before_utc", "popen_after_utc", "native_identity", "stdout_path",
                         "stderr_path", "raw_handle_close_errors", "child_exit_observed",
                         "runtime_qualified", "baseline_qualified"}
          and launch["schema"] == "BUILD_SUPERVISOR_RAW_LAUNCH_V1"
          and launch["build_id"] == bid and launch["command"] == expected_command
          and launch["cwd"] == str(root)
          and type(launch["supervisor_pid"]) is int
          and launch["supervisor_pid"] == meta["supervisor_pid"]
          and type(launch["Main_pid"]) is int and launch["Main_pid"] > 0
          and launch["Main_pid"] != launch["supervisor_pid"]
          and launch["stdout_path"] == prefix + ".supervisor.stdout"
          and launch["stderr_path"] == prefix + ".supervisor.stderr"
          and launch["raw_handle_close_errors"] == []
          and launch["child_exit_observed"] is False
          and launch["runtime_qualified"] is False and launch["baseline_qualified"] is False,
          "SUPERVISOR_LAUNCH_BINDING")
    times = tree._times(meta)
    before = _identity_time(launch["popen_before_utc"], "SUPERVISOR_POPEN_TIME")
    after = _identity_time(launch["popen_after_utc"], "SUPERVISOR_POPEN_TIME")
    _native_identity(launch["native_identity"], meta["supervisor_pid"], expected_command[0],
                     before, after, times[-1])
    observed = _identity_time(launch["native_identity"]["observed_at_utc"], "SUPERVISOR_IDENTITY_TIME")
    _need(after <= observed and before <= times[0]
          and launch["native_identity"]["creation_filetime_100ns"] <= _filetime_ticks(times[0]),
          "SUPERVISOR_CREATION_ORDER")
    _native_identity(meta.get("child_creation_identity"), meta["child_pid"],
                     prepared["actual_commands"][phase - 1][0], times[0], times[1], times[1])
    _need(meta["command"] == prepared["actual_commands"][phase - 1]
          and meta["stdout_path"] == paths["stdout"].relative_to(root).as_posix()
          and meta["stderr_path"] == paths["stderr"].relative_to(root).as_posix(),
          "NATIVE_PHASE_BINDING")
    if phase == 2:
        previous = _loads(_read_regular(recovery_phase_paths(root, bid, 1)["metadata.json"], nonempty=True))
        first = previous.get("child_creation_identity", {})
        second = meta["child_creation_identity"]
        _need((first.get("pid"), first.get("creation_filetime_100ns")) !=
              (second["pid"], second["creation_filetime_100ns"]), "NATIVE_PHASE_INSTANCE_REUSED")
    return {"supervisor_launch": launch_ref, "supervisor_native_identity": launch["native_identity"],
            "child_native_identity": meta["child_creation_identity"]}


def validate_recovery_native_identity(root: Path, prepared: dict, phase: int, meta: dict) -> dict:
    """Legacy/current native validator retains its original interpreter contract."""
    return _validate_recovery_native_identity(root, prepared, phase, meta)


def _lake_statuses(raw: bytes, modules: list[str]) -> list[dict]:
    names = set(modules)
    events = []
    pattern = re.compile(
        r"^(?:[✔✓ℹ⚠✖]\s*)?\[[^\]\r\n]+\]\s+(Built|Replayed)\s+"
        r"(FinitePGroups(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?:\s|$)")
    for number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
        match = pattern.match(line)
        if match and match[2] in names:
            events.append({"line": number, "module": match[2], "reported_status": match[1],
                           "raw_line": line, "new_Lean_process_inferred": False})
    return events


def _reuse_after(prepared: dict, outputs: dict, statuses: list[dict]) -> dict:
    result = {}
    before = prepared["output_before"]["modules"]
    for module, current in outputs["modules"].items():
        prior = before.get(module)
        same = bool(prior and prior["outputs"] == current["outputs"])
        reported = sorted({x["reported_status"] for x in statuses if x["module"] == module})
        valid = current["status"] == "OBSERVED_BOUND_OUTPUT_GROUP"
        byte_status = "UNCHANGED_OBSERVED" if same else "REOBSERVED_OR_CHANGED_STATUS_UNRESOLVED"
        status = byte_status
        if valid and reported == ["Built"]:
            status = "REPORTED_BUILT_CURRENT_OUTPUTS"
        elif valid and same and reported == ["Replayed"]:
            status = "REPORTED_REUSE_UNCHANGED"
        result[module] = {
            "byte_comparison": byte_status, "current_Lake_reported_statuses": reported,
            "classification": status, "new_Lean_process_inferred": False,
            "Replayed_diagnostics_may_be_old": True,
        }
    return result


def observe_recovery_phase(root: Path, prepared: dict, phase: int, actual_rc: int) -> dict:
    root = root.resolve()
    profile = _prepared_profile(prepared)
    build_id = prepared["broker_job"]["build_id"]
    paths = recovery_phase_paths(root, build_id, phase)
    meta = _loads(_read_regular(paths["metadata.json"], nonempty=True))
    validate_recovery_phase_metadata(root, prepared, phase, meta, actual_rc)
    raw = {key: _binding(root, paths[key]) for key in ("stdout", "stderr", "rc")}
    errors = []
    native_evidence = None
    if profile.native_identity_required:
        try:
            native_evidence = validate_recovery_native_identity(root, prepared, phase, meta)
        except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
            errors.append(type(exc).__name__ + ":" + str(exc))
    inputs_after, derived_after = None, None
    try:
        inputs_after = recovery_input_snapshot(root, profile.target)
        _need(inputs_after == prepared["inputs_before"], "PHASE_INPUT_CHANGED")
        derived_after = _binding(root, root / ORIGIN_GENERATION / "lakefile.toml", nonempty=True)
        _need(derived_after == prepared["derived_config"], "PHASE_CONFIG_CHANGED")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        errors.append(type(exc).__name__ + ":" + str(exc))
    modules = (prepared["inputs_before"]["root_modules"] if phase == 1
               else [x["module"] for x in prepared["inputs_before"]["sources"]])
    outputs = tree.observe_tree_outputs(root, prepared["original_prepared_locator"], modules)
    errors.extend(outputs["errors"])
    if actual_rc != 0:
        errors.append("ACTUAL_LAKE_CHILD_NONZERO:" + str(actual_rc))
    statuses = _lake_statuses(_read_regular(paths["stdout"]), modules)
    result = {
        "schema": "LOCAL_TREE_INCREMENTAL_RECOVERY_PHASE_RESULT_V1",
        **({"profile": profile.binding(), "native_creation_evidence": native_evidence}
           if profile.native_identity_required else {}),
        "build_id": build_id, "origin_generation_build_id": ORIGIN_BUILD_ID,
        "generation": ORIGIN_GENERATION, "phase": phase,
        "actual_command": prepared["actual_commands"][phase - 1],
        "actual_child_pid": meta["child_pid"], "actual_child_exit_code": actual_rc,
        "phase_metadata": _binding(root, paths["metadata.json"], nonempty=True),
        "raw": raw, "inputs_after": inputs_after, "derived_config_after": derived_after,
        "output_observation": outputs, "current_Lake_reported_events": statuses,
        "reuse_accounting": _reuse_after(prepared, outputs, statuses),
        "phase_gate_passed": not errors, "artifact_validation_exit_code": 0 if not errors else 2,
        "errors": errors, "recorded_at_utc": _now(), **_SCOPE,
    }
    graph = recovery_graph_binding(profile)
    if graph is not None:
        result["effective_import_graph"] = graph
    _write_json(paths["result.json"], result)
    return {"reference": _binding(root, paths["result.json"], nonempty=True), "value": result}


def finish_recovery_run(root: Path, prepared: dict, phases: list, runner_error) -> dict:
    root = root.resolve()
    profile = _prepared_profile(prepared)
    bid = prepared["broker_job"]["build_id"]
    directory = recovery_receipt_dir(root, bid)
    result = {
        "schema": RECOVERY_SCHEMA, "broker_job": prepared["broker_job"],
        "prepared": prepared, "prepared_reference": _binding(root, directory / "prepared.json", nonempty=True),
        "origin_generation_build_id": ORIGIN_BUILD_ID, "generation": ORIGIN_GENERATION,
        "receipt_directory": directory.relative_to(root).as_posix(),
        "phases": phases, "runner_error": runner_error,
        "supervisor_raw_streams": {
            key: _binding(root, root / ".coord/build_exit" / (bid + "." + key))
            for key in ("stdout", "stderr")},
        "full_local_output_coverage_verified": (
            len(phases) == 2 and runner_error is None
            and all(x.get("status") == "FINISHED" and x.get("actual_child_exit_code") == 0
                    and x.get("gate_passed") is True for x in phases)),
        "raw_logs_are_authoritative_for_reported_reuse_or_rebuild": True,
        "reported_Built_is_not_OS_process_attestation": True,
        "internal_Lake_DAG_schedule_inferred_from_argv_order": False,
        "observed_at_utc": _now(), **_SCOPE,
    }
    if profile.native_identity_required:
        result["profile"] = profile.binding()
        prefix = ".coord/build_exit/" + bid
        result["supervisor_launch"] = _binding(
            root, _relative(root, prefix + ".supervisor.launch.json"), nonempty=True)
        result["supervisor_process_raw_streams"] = {
            key: _binding(root, _relative(root, prefix + ".supervisor." + key))
            for key in ("stdout", "stderr")}
    graph = recovery_graph_binding(profile)
    if graph is not None:
        result["effective_import_graph"] = graph
    path = directory / "result.json"
    _write_json(path, result)
    return _binding(root, path, nonempty=True)


def recovery_terminal_observation(root: Path, row, supervisor_rc: int) -> dict:
    """No current source/lock or artifact-success test is used as a wait result."""
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "GENERATION_RECOVERY_PHASE_TERMINATION_UNVERIFIED"}
    try:
        root = root.resolve()
        profile = get_recovery_profile(row["validated_target"])
        bid = row["build_id"]
        directory = recovery_receipt_dir(root, bid)
        path = root / ".coord/build_exit" / (bid + ".metadata.json")
        metadata = _loads(_read_regular(path, nonempty=True))
        prepared = metadata["prepared"]
        stored = _loads(_read_regular(directory / "prepared.json", nonempty=True))
        payload = _loads(row["content_fingerprint"].encode("utf-8"))
        _need(_prepared_profile(prepared) == profile
              and recovery_fingerprint_is_bound(payload)
              and payload["target"] == profile.target
              and canonical_hash(payload) == row["content_key"]
              and metadata.get("schema") == "BUILD_RUNNER_GENERATION_RECOVERY_V1"
              and metadata.get("state") == "FINISHED"
              and metadata.get("command") == [RECOVERY_TAG, profile.target]
              and metadata.get("command_origin") == "MAIN_CANONICAL_BUILDER"
              and metadata.get("cwd") == str(root)
              and type(row["pid"]) is int and row["pid"] > 0
              and metadata.get("runner_pid") == row["pid"]
              and metadata.get("supervisor_pid") == row["pid"]
              and type(supervisor_rc) is int and type(metadata.get("returncode")) is int
              and metadata["returncode"] == supervisor_rc
              and metadata.get("returncode_kind") == "ACTUAL_LAST_STARTED_PHASE_EXIT"
              and prepared == stored and prepared["broker_job"] == tree.tree_job(row)
              and prepared["inputs_before"] == payload["recovery_inputs"]
              and prepared["actual_commands"] == payload["recovery_inputs"]["actual_commands"]
              and prepared["schema"] == "LOCAL_TREE_INCREMENTAL_RECOVERY_PREPARED_V1"
              and prepared["origin_generation_build_id"] == ORIGIN_BUILD_ID
              and prepared["generation"] == ORIGIN_GENERATION,
              "TERMINAL_METADATA")
        phases = metadata["phases"]
        _need(type(phases) is list and len(phases) == 2, "TERMINAL_PHASE_VECTOR")
        actual, previous_end = [], None
        for i, item in enumerate(phases, 1):
            _need(item.get("phase") == i, "TERMINAL_PHASE_ORDER")
            if item.get("status") == "NOT_STARTED_BY_PARENT":
                _need(i == 2 and len(actual) == 1 and bool(item.get("reason")),
                      "UNSUPPORTED_NOT_STARTED")
                continue
            _need(item.get("status") == "FINISHED"
                  and type(item.get("actual_child_exit_code")) is int, "CHILD_OUTCOME_UNKNOWN")
            if i == 2:
                _need(phases[0].get("gate_passed") is True
                      and phases[0]["actual_child_exit_code"] == 0, "ROOT_GATE_UNPAID")
            paths = recovery_phase_paths(root, bid, i)
            meta = _loads(_read_regular(paths["metadata.json"], nonempty=True))
            code = item["actual_child_exit_code"]
            validate_recovery_phase_metadata(root, prepared, i, meta, code)
            _need(meta["supervisor_pid"] == row["pid"]
                  and item["actual_child_pid"] == meta["child_pid"]
                  and item["metadata"] == _binding(root, paths["metadata.json"], nonempty=True),
                  "PHASE_PID_OR_METADATA")
            times = tree._times(meta)
            _need(previous_end is None or previous_end <= times[0], "OVERLAPPING_CHILD_PHASES")
            previous_end = times[-1]
            actual.append({"phase": i, "pid": meta["child_pid"], "actual_exit_code": code})
        _need(bool(actual) and actual[-1]["actual_exit_code"] == supervisor_rc,
              "LAST_ACTUAL_EXIT_MISMATCH")
        return {"terminal": True, "child_pid": actual[-1]["pid"],
                "child_returncode": actual[-1]["actual_exit_code"], "reason": "",
                "actual_phases": actual, "metadata_path": path.relative_to(root).as_posix()}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return unknown


def _result_db_context(root: Path, row, loaded: dict, evidence: dict) -> None:
    """At DONE consume the genuine released result; never demand an already-released lock."""
    conn = _connect_readonly(root)
    try:
        actual = conn.execute("SELECT * FROM builds WHERE build_id=?", (row["build_id"],)).fetchone()
        _row_contract(actual, row["validated_target"], running=False)
        _need(tree.tree_job(actual) == tree.tree_job(row) and actual["state"] == row["state"]
              and actual["pid"] == row["pid"], "RESULT_ROW_CHANGED")
        _original_db_lineage(conn, root, loaded)
        receipt = _grant_receipt(conn, actual)
        if actual["state"] == "RUNNING":
            _need(type(actual["tokens"]) is int and actual["tokens"] > 0, "RUNNING_TOKENS")
            _live_lock_matches(root, receipt)
            return
        events = conn.execute(
            "SELECT task_id,run_id,payload FROM events WHERE event_type='BUILD_PASS' AND build_id=?",
            (actual["build_id"],)).fetchall()
        _need(len(events) == 1, "DONE_PASS_EVENT_NOT_UNIQUE")
        event = events[0]
        payload = _loads(event["payload"].encode("utf-8"))
        _need(event["task_id"] == actual["task_id"] and event["run_id"] == actual["run_id"]
              and payload.get("kind") == "BUILD_RESULT" and payload.get("exit_code") == 0
              and payload.get("actual_process_exit_code") == 0
              and payload.get("supervisor_exit_code") == 0
              and payload.get("actual_process_kind") == "LAST_PHASE_LAKE_CHILD"
              and payload.get("execution_observed") is True
              and payload.get("supervisor_exit_observed") is True
              and payload.get("resource_lock_receipt_present") is True
              and payload.get("resource_lock_released") is True
              and payload.get("stale_input") is False
              and payload.get("content_key") == actual["content_key"]
              and payload.get("admission_content_key") == actual["content_key"]
              and payload.get("recomputed_content_key") == actual["content_key"]
              and payload.get("content_fingerprint") == actual["content_fingerprint"]
              and payload.get("recomputed_content_fingerprint") == actual["content_fingerprint"]
              and payload.get("artifact_validation_error") == ""
              and type(payload.get("artifact_validation_exit_code")) is int
              and payload["artifact_validation_exit_code"] == 0
              and payload.get("generation_recovery_evidence") == evidence
              and payload.get("origin_generation_build_id") == ORIGIN_BUILD_ID
              and payload.get("tree_health") == "TREE_UNCHANGED"
              and payload.get("runtime_qualified") is False
              and payload.get("baseline_qualified") is False and payload.get("proof_kind") == "NONE",
              "DONE_RELEASED_PASS_UNVERIFIED")
    finally:
        conn.close()


def _validate_published_exit(root: Path, build_id: str, actual_rc: int) -> None:
    """Require the closed pending and published leaf to name the same regular file."""
    recovery_receipt_dir(root, build_id)
    canonical = root / ".coord/build_exit" / (build_id + ".rc")
    pending = canonical.with_suffix(".pending-rc")
    paths = (canonical, pending)
    for path in paths:
        _plain_path(path)
    before = [path.lstat() for path in paths]
    data = [_read_regular(path, nonempty=True) for path in paths]
    after = [path.lstat() for path in paths]
    def identity(value):
        return (value.st_dev, value.st_ino, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns)
    _need(type(actual_rc) is int and before[0].st_ino != 0
          and all(identity(value) == identity(before[0]) for value in before + after)
          and all(raw == str(actual_rc).encode("ascii") for raw in data),
          "PUBLISHED_EXIT_NOT_SAME_CLOSED_FILE")


def _validate_recovery_result(root: Path, row, *, historical: bool = False) -> dict:
    """Validate finite recovered outputs for a live finalizer or a genuine DONE consumer."""
    root = root.resolve()
    profile = get_recovery_profile(row["validated_target"])
    _row_contract(row, profile.target, running=False)
    bid = row["build_id"]
    directory = recovery_receipt_dir(root, bid)
    terminal = recovery_terminal_observation(root, row, 0)
    _need(terminal["terminal"] is True and len(terminal["actual_phases"]) == 2,
          "TWO_ZERO_TERMINAL_PHASES_REQUIRED")
    _validate_published_exit(root, bid, 0)
    loaded = load_recovery_manifest(root, profile.target)
    if historical:
        payload = _loads(row["content_fingerprint"].encode("utf-8"))
        _need(row["state"] == "DONE" and row["exit_code"] == 0
              and recovery_fingerprint_is_bound(payload), "HISTORICAL_ACCEPTED_FINGERPRINT")
        current = payload["recovery_inputs"]
        manifest, plan = loaded["manifest"], loaded["plan"]
        _need(current["manifest"] == loaded["binding"]
              and current["files"] == manifest["current_implementation_inputs"]
              and current["sources"] == loaded["expected_sources"]
              and current["root_modules"] == plan["root_modules"]
              and current["targets"] == plan["targets"]
              and current["toolchain"] == manifest["toolchain_identity"]
              and current["actual_commands"] == _commands(root, loaded)
              and current["historical_references"] == manifest["historical_references"]
              and current["plan"] == plan["binding"]
              and current["implementation_acceptance"] == manifest["implementation_acceptance"],
              "HISTORICAL_FROZEN_INPUT_BINDING")
    else:
        current = recovery_input_snapshot(root, profile.target)
    graph = recovery_graph_binding(profile)
    if graph is not None:
        _need(current.get("effective_import_graph") == graph, "RESULT_CURRENT_GRAPH_BINDING")
    if historical:
        key, fingerprint = canonical_hash(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)
    else:
        key, fingerprint = recovery_fingerprint(root, profile.target)
    _need(row["content_key"] == key and row["content_fingerprint"] == fingerprint,
          "RESULT_ADMITTED_INPUT_CHANGED")
    prepared_path = directory / "prepared.json"
    prepared = _loads(_read_regular(prepared_path, nonempty=True))
    metadata = _loads(_read_regular(root / terminal["metadata_path"], nonempty=True))
    result_path = directory / "result.json"
    result_ref = _binding(root, result_path, nonempty=True)
    result = _loads(_read_regular(result_path, nonempty=True))
    _need(result["schema"] == RECOVERY_SCHEMA and result["broker_job"] == tree.tree_job(row)
          and result["prepared"] == prepared and metadata["prepared"] == prepared
          and result["prepared_reference"] == _binding(root, prepared_path, nonempty=True)
          and metadata["artifact_receipt"] == result_ref
          and metadata["runner_error"] is None and metadata["artifact_observation_error"] is None
          and metadata["logging_errors"] == [] and result["runner_error"] is None
          and result["full_local_output_coverage_verified"] is True
          and result["phases"] == metadata["phases"]
          and prepared["inputs_before"] == current
          and prepared["original_prepared_locator"] == loaded["original_prepared"]
          and prepared["receipt_directory"] == directory.relative_to(root).as_posix()
          and prepared["receipt_directory_was_absent"] is True
          and prepared["exclusive_receipt_directory_created"] is True
          and result["origin_generation_build_id"] == ORIGIN_BUILD_ID
          and result["generation"] == ORIGIN_GENERATION
          and result["runtime_qualified"] is False and result["baseline_qualified"] is False
          and result["proof_kind"] == "NONE", "RESULT_BINDING_OR_SCOPE")
    if graph is not None:
        _need(result.get("effective_import_graph") == graph, "RESULT_GRAPH_BINDING")
    _need(type(result["supervisor_raw_streams"]) is dict
          and set(result["supervisor_raw_streams"]) == {"stdout", "stderr"}, "OUTER_RAW_VECTOR")
    for stream, ref in result["supervisor_raw_streams"].items():
        _need(stream in {"stdout", "stderr"} and ref ==
              _binding(root, root / ".coord/build_exit" / (bid + "." + stream)),
              "OUTER_RAW_CHANGED")
    if profile.native_identity_required:
        _need(_prepared_profile(prepared) == profile
              and result.get("profile") == profile.binding(), "RESULT_PROFILE_BINDING")
        prefix = ".coord/build_exit/" + bid
        _need(result.get("supervisor_launch") == _binding(
                  root, _relative(root, prefix + ".supervisor.launch.json"), nonempty=True)
              and result.get("supervisor_process_raw_streams") == {
                  key: _binding(root, _relative(root, prefix + ".supervisor." + key))
                  for key in ("stdout", "stderr")}, "SUPERVISOR_RAW_CHANGED")
    phase_results = []
    for phase, item in enumerate(result["phases"], 1):
        paths = recovery_phase_paths(root, bid, phase)
        _need(item["status"] == "FINISHED" and item["actual_child_exit_code"] == 0
              and item["gate_passed"] is True and item["validation_error"] is None
              and item["artifact_validation_exit_code"] == 0
              and item["result"] == _binding(root, paths["result.json"], nonempty=True),
              "PHASE_RESULT_REFERENCE")
        value = _bound_json(root, item["result"])
        _need(value["schema"] == "LOCAL_TREE_INCREMENTAL_RECOVERY_PHASE_RESULT_V1"
              and value["build_id"] == bid and value["phase"] == phase
              and value["actual_child_pid"] == item["actual_child_pid"]
              and value["actual_child_exit_code"] == 0
              and value["phase_gate_passed"] is True and value["errors"] == []
              and value["artifact_validation_exit_code"] == 0
              and value["inputs_after"] == current
              and value["derived_config_after"] == _HISTORY["derived_config"]
              and value["phase_metadata"] == item["metadata"]
              and value["actual_command"] == current["actual_commands"][phase - 1]
              and value["runtime_qualified"] is False and value["baseline_qualified"] is False,
              "PHASE_GATE_OR_INPUT_CHANGED")
        if graph is not None:
            _need(value.get("effective_import_graph") == graph, "PHASE_GRAPH_BINDING")
        if profile.native_identity_required:
            meta = _loads(_read_regular(paths["metadata.json"], nonempty=True))
            native = _validate_recovery_native_identity(root, prepared, phase, meta,
                                                        recorded_interpreter=historical)
            _need(value.get("profile") == profile.binding()
                  and value.get("native_creation_evidence") == native
                  and native["supervisor_launch"] == result["supervisor_launch"],
                  "PHASE_NATIVE_IDENTITY_CHANGED")
        for name in ("stdout", "stderr", "rc"):
            _need(value["raw"][name] == _binding(root, paths[name]), "PHASE_RAW_CHANGED")
        expected_modules = current["root_modules"] if phase == 1 else [x["module"] for x in current["sources"]]
        _need(set(value["output_observation"]["modules"]) == set(expected_modules)
              and all(x["status"] == "OBSERVED_BOUND_OUTPUT_GROUP"
                      for x in value["output_observation"]["modules"].values())
              and value["output_observation"]["errors"] == [], "PHASE_OUTPUT_COVERAGE")
        phase_results.append(value)
    if not historical:
        outputs = tree.observe_tree_outputs(
            root, loaded["original_prepared"], [x["module"] for x in current["sources"]])
        _need(outputs["errors"] == [] and len(outputs["modules"]) == 653
              and all(x["status"] == "OBSERVED_BOUND_OUTPUT_GROUP" for x in outputs["modules"].values())
              and outputs == phase_results[1]["output_observation"], "CURRENT_LOCAL_OUTPUTS_CHANGED")
    # Historical mode authenticates the original event/raw receipt only.
    # A separate versioned lineage consumer must check every current reused input/output.
    evidence = {
        "schema": RECOVERY_SCHEMA, "build_id": bid, "origin_generation_build_id": ORIGIN_BUILD_ID,
        "generation": ORIGIN_GENERATION, "receipt_directory": directory.relative_to(root).as_posix(),
        "result": result_ref, "prepared": _binding(root, prepared_path, nonempty=True),
        "derived_config": _HISTORY["derived_config"],
        "source_vector_sha256": profile.source_policy.expected_source_sha256,
        "input_snapshot_sha256": canonical_hash(current), "root_coverage_count": 354,
        "local_coverage_count": 653, "actual_phases": terminal["actual_phases"], **_SCOPE,
    }
    if profile.native_identity_required:
        evidence.update(profile=profile.binding(), supervisor_launch=result["supervisor_launch"],
                        supervisor_process_raw_streams=result["supervisor_process_raw_streams"],
                        native_creation_evidence=[x["native_creation_evidence"] for x in phase_results])
    if graph is not None:
        evidence["effective_import_graph"] = graph
    _result_db_context(root, row, loaded, evidence)
    return evidence


def validate_recovery_result(root: Path, row) -> dict:
    """Existing public current validator: all original currentness checks remain."""
    return _validate_recovery_result(root, row, historical=False)


def validate_historical_recovery_result(root: Path, row) -> dict:
    """Authenticate accepted historical production; confer no current reuse.

    This distinct API uses the recorded native interpreter, frozen source vector
    and original actual waits. It never runs old code or relabels the failed
    origin, and never claims the current filesystem still matches all outputs.
    """
    evidence = _validate_recovery_result(root, row, historical=True)
    return {"schema": "R11_HISTORICAL_RECOVERY_VALIDATED_V1",
        "historical_evidence": evidence, "historical_producer_build_id": row["build_id"],
        "current_inputs_checked": False, "current_artifact_reuse_qualified": False,
        "fresh_kernel_replay": False, "runtime_qualified": False,
        "baseline_qualified": False, "original_scope_preserved": True}
