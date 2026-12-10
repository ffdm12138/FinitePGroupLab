"""Main-only, fixed two-phase normal-Lake build of the frozen 653-source tree.

This is finite fresh-local compilation evidence. External setup selections are
recorded without a recursive cache audit or source-to-old-artifact certificate.
Only the existing Broker may execute it; ordinary baseline consumers stay narrow.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tomllib

from fresh_artifact import (
    JOB_FIELDS, _BID, _SHA, _binding, _json_file, _plain_path, _read_regular,
    _toolchain_identity, canonical_hash,
)
import generation_recovery_policy as recovery_policy
from generation_recovery_policy import FULL_TREE_INPUT_PATHS as INPUT_PATHS

TREE_KIND = "LAKE_FRESH_BASELINE"
TREE_TAG = "LAKE_FRESH_BASELINE_V1"
TREE_TARGET = "R7_CURRENT_TREE_653_V1"
TREE_ROOT = "work/r7fb"
TREE_SCHEMA = "FRESH_LOCAL_TREE_RESULT_V1"
PLAN_PATH = "work/session/FRONTIER-20261113-R6/asset-l2-qualification/QUALIFIED_BASELINE_PLAN_01.json"
PLAN_BYTES = 2796449
PLAN_SHA256 = "ae98f517f9c5bf54152526d9630889050ef218fead7475cdfa850866815ca882"
SOURCE_VECTOR_SHA256 = "ebcad1f84607607c91b5b5cfeb582059fb8c46ab6e7085a325ce31d35dddf81b"
TARGET_VECTOR_SHA256 = "a9bb5918cc44a034ea62d7b8df2f016203912e34b2b12af346aa720550fd8f80"
MODULE_RE = re.compile(r"FinitePGroups(?:\.[A-Za-z_][A-Za-z0-9_']*)*\Z")
LIB_SUFFIXES = ("olean", "ilean", "olean.server", "olean.private", "ir", "ir.sig", "trace")
IR_SUFFIXES = ("c", "bc", "setup.json", "ltar", "c.o.export", "c.o.noexport", "bc.o")
HASHED_SUFFIXES = ("olean", "ilean", "olean.server", "olean.private", "ir", "ir.sig", "c", "bc")
REQUIRED = ("olean", "ilean", "c", "setup.json", "trace")
MODULE_REQUIRED = ("olean.server", "olean.private", "ir", "ir.sig")
TREE_JOB_FIELDS = JOB_FIELDS + ("class", "exclusive", "trigger_type", "checkpoint_ref")


_CURRENT_POLICY_SOURCE = {'path': 'tools/coordinator/generation_recovery_policy.py', 'bytes': 102766, 'sha256': '8435679d89bc29915ff9a6ffbbf3ade940bb50472d09b6f8f6971b314b4e42d1'}


def verify_current_policy_source() -> None:
    """Bind the actual shared policy before producing a current input snapshot."""
    directory = Path(__file__).resolve().parent
    path = Path(recovery_policy.__file__).absolute()
    if path.name != "generation_recovery_policy.py" or path.parent != directory:
        raise ValueError("FRESH_TREE_POLICY_SOURCE_PATH")
    if _binding(directory.parent.parent, path, nonempty=True) != _CURRENT_POLICY_SOURCE:
        raise ValueError("FRESH_TREE_POLICY_SOURCE_CHANGED")


def load_tree_plan(root: Path) -> dict:
    raw = _read_regular(root / PLAN_PATH, nonempty=True)
    if len(raw) != PLAN_BYTES or hashlib.sha256(raw).hexdigest() != PLAN_SHA256:
        raise ValueError("FRESH_TREE_FROZEN_PLAN_CHANGED")
    plan = json.loads(raw)
    sources = plan["current_source_vector"]
    coverage = plan["established_coverage"]
    selected = plan["initial_once_only_validation"]["selected_targets"]
    modules = [x["module"] for x in sources]
    targets = [x["target"] for x in selected]
    if (len(sources) != 653 or len(set(modules)) != 653
            or canonical_hash(sources) != SOURCE_VECTOR_SHA256
            or plan["current_source_vector_sha256"] != SOURCE_VECTOR_SHA256
            or len(targets) != 164 or len(set(targets)) != 164
            or canonical_hash(targets) != TARGET_VECTOR_SHA256
            or targets[0] != "FinitePGroups"
            or targets[-1] != "FinitePGroups.Audit.FullCertification"
            or coverage["modules"] != modules or coverage["count"] != 653
            or len(coverage["root_modules"]) != 354
            or len(set(coverage["root_modules"])) != 354
            or len(coverage["unreached_modules"]) != 299
            or set(coverage["root_modules"]) & set(coverage["unreached_modules"])
            or set(coverage["root_modules"]) | set(coverage["unreached_modules"]) != set(modules)):
        raise ValueError("FRESH_TREE_FROZEN_PLAN_SHAPE")
    for item in sources:
        if (not MODULE_RE.fullmatch(item["module"])
                or item["path"] != item["module"].replace(".", "/") + ".lean"
                or type(item["bytes"]) is not int or item["bytes"] <= 0
                or not _SHA.fullmatch(item["sha256"])):
            raise ValueError("FRESH_TREE_SOURCE_VECTOR_SHAPE")
    union = set()
    by_module = {x["module"]: x for x in sources}
    for i, item in enumerate(selected, 1):
        closure = item["local_dependency_closure_including_target"]
        if (item["order"] != i or item["build_kind"] != "LAKE_MODULE"
                or item["target"] not in by_module or not closure
                or len(closure) != len(set(closure))
                or item["target"] not in closure or not set(closure) <= set(modules)
                or item["closure_source_vector"] != [by_module[m] for m in closure]
                or item["lexical_review_signal_modules"]):
            raise ValueError("FRESH_TREE_TARGET_CLOSURE_SHAPE")
        union.update(closure)
    if union != set(modules) or selected[0]["local_dependency_closure_including_target"] != coverage["root_modules"]:
        raise ValueError("FRESH_TREE_CLOSURE_NOT_COMPLETE")
    return {
        "binding": {"path": PLAN_PATH, "bytes": len(raw), "sha256": PLAN_SHA256},
        "sources": sources, "root_modules": coverage["root_modules"], "targets": targets,
        "versions": plan["version_file_bindings"],
        "import_graph_sha256": plan["current_import_graph_sha256"],
    }


def validate_tree_target(root: Path, target: str) -> tuple[bool, str, str, Path | None]:
    if target != TREE_TARGET:
        return False, "FRESH_TREE_FIXED_TARGET_REQUIRED", "", None
    try:
        load_tree_plan(root.resolve())
        return True, "", TREE_TARGET, root.resolve() / PLAN_PATH
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return False, str(exc), "", None


def current_tree_sources(root: Path, plan: dict) -> list[dict]:
    result = [{"module": item["module"], **_binding(root, root / item["path"], nonempty=True)}
              for item in plan["sources"]]
    if result != plan["sources"]:
        raise ValueError("FRESH_TREE_LOCAL_SOURCE_CHANGED")
    return result


def tree_source_fingerprint(root: Path, target: str) -> str:
    if target != TREE_TARGET:
        raise ValueError("FRESH_TREE_FIXED_TARGET_REQUIRED")
    root = root.resolve()
    return canonical_hash(current_tree_sources(root, load_tree_plan(root)))


def tree_input_snapshot(root: Path, target: str) -> dict:
    if target != TREE_TARGET:
        raise ValueError("FRESH_TREE_FIXED_TARGET_REQUIRED")
    root = root.resolve()
    verify_current_policy_source()
    plan = load_tree_plan(root)
    files = [_binding(root, root / rel, nonempty=True) for rel in INPUT_PATHS]
    versions = {x["path"]: x for x in files}
    if any(versions.get(x["path"]) != x for x in plan["versions"]):
        raise ValueError("FRESH_TREE_PLAN_CONFIG_CHANGED")
    return {
        "recipe": TREE_TAG, "plan": plan["binding"],
        "sources": current_tree_sources(root, plan), "files": files,
        "toolchain": _toolchain_identity(root),
        "root_modules": plan["root_modules"], "targets": plan["targets"],
        "import_graph_sha256": plan["import_graph_sha256"],
        "effective_external_inputs": "RECORDED_FROM_ACTUAL_SETUP_WITHOUT_FULL_BYTE_OR_CONSUMPTION_CERTIFICATE",
        "import_artifact_closure_qualified": False,
    }


def tree_fingerprint(root: Path, target: str) -> tuple[str, str]:
    value = {"class": "B3", "target": target, "argv": [TREE_TAG, target],
             "tree_inputs": tree_input_snapshot(root, target)}
    return canonical_hash(value), json.dumps(value, ensure_ascii=False, sort_keys=True)


def tree_fingerprint_is_bound(value: dict) -> bool:
    try:
        if (set(value) != {"class", "target", "argv", "tree_inputs"}
                or value["class"] != "B3" or value["target"] != TREE_TARGET
                or value["argv"] != [TREE_TAG, TREE_TARGET]):
            return False
        inputs = value["tree_inputs"]
        sources = inputs["sources"]
        files = inputs["files"]
        tools = inputs["toolchain"]["tools"]
        return (
            inputs["recipe"] == TREE_TAG
            and inputs["plan"] == {"path": PLAN_PATH, "bytes": PLAN_BYTES, "sha256": PLAN_SHA256}
            and len(sources) == 653 and canonical_hash(sources) == SOURCE_VECTOR_SHA256
            and len(inputs["root_modules"]) == len(set(inputs["root_modules"])) == 354
            and set(inputs["root_modules"]) <= {x["module"] for x in sources}
            and len(inputs["targets"]) == 164 and canonical_hash(inputs["targets"]) == TARGET_VECTOR_SHA256
            and [x["path"] for x in files] == list(INPUT_PATHS)
            and set(tools) == {"lake", "lean"}
            and inputs["import_artifact_closure_qualified"] is False
            and all(type(x["bytes"]) is int and x["bytes"] > 0
                    and isinstance(x["path"], str) and bool(x["path"])
                    and isinstance(x["sha256"], str) and _SHA.fullmatch(x["sha256"])
                    for x in [*files, *tools.values()])
        )
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def tree_generation(root: Path, build_id: str) -> Path:
    if not isinstance(build_id, str) or _BID.fullmatch(build_id) is None:
        raise ValueError("FRESH_TREE_BUILD_ID_INVALID")
    # A collision is refused by exclusive creation; never reuse or clean an old generation.
    name = hashlib.sha256(build_id.encode("ascii")).hexdigest()[:16]
    path = root.resolve() / TREE_ROOT / name
    _plain_path(path)
    return path


def require_tree_outputs_absent(root: Path, build_id: str) -> None:
    root = root.resolve()
    paths = [tree_generation(root, build_id)]
    paths.extend(root / ".coord/build_exit" / (build_id + ext)
                 for ext in (".rc", ".metadata.json", ".stdout", ".stderr"))
    for path in paths:
        _plain_path(path)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("FRESH_TREE_PREEXISTING_OUTPUT:" + path.relative_to(root).as_posix())


def derived_tree_toml(root: Path, build_id: str) -> bytes:
    raw = _read_regular(root / "lakefile.toml", nonempty=True)
    config = tomllib.loads(raw.decode("utf-8"))
    if "buildDir" in config or "enableArtifactCache" in config:
        raise ValueError("FRESH_TREE_ORIGINAL_CONFIG_ALREADY_OVERRIDES")
    where = re.search(rb"(?m)^[ \t]*\[", raw)
    if where is None:
        raise ValueError("FRESH_TREE_CONFIG_TABLE_MISSING")
    directory = (tree_generation(root, build_id) / "b").relative_to(root).as_posix()
    extra = ('buildDir = ' + json.dumps(directory) + '\nenableArtifactCache = false\n\n').encode("utf-8")
    derived = raw[:where.start()] + extra + raw[where.start():]
    parsed = tomllib.loads(derived.decode("utf-8"))
    if parsed.pop("buildDir", None) != directory or parsed.pop("enableArtifactCache", None) is not False or parsed != config:
        raise ValueError("FRESH_TREE_CONFIG_SEMANTICS_CHANGED")
    return derived


def tree_commands(root: Path, build_id: str, inputs: dict) -> list[list[str]]:
    root = root.resolve()
    common = [inputs["toolchain"]["tools"]["lake"]["path"], "-d", str(root), "-f",
              str(tree_generation(root, build_id) / "lakefile.toml"), "--no-cache", "--verbose", "build"]
    return [common + ["FinitePGroups"], common + inputs["targets"][1:]]


def tree_job(row) -> dict:
    return {**{key: row[key] for key in TREE_JOB_FIELDS}, "command": json.loads(row["cmd"])}


def checked_tree_job(root: Path, target: str, build_id: str) -> dict:
    root = root.resolve()
    path = root / ".coord/state.sqlite"
    _plain_path(path)
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
        if (row is None or row["state"] != "RUNNING" or type(row["tokens"]) is not int or row["tokens"] <= 0
                or row["class"] != "B3" or row["resource_class"] != "B3" or row["exclusive"] != 1
                or row["build_kind"] != TREE_KIND or row["validated_target"] != TREE_TARGET or target != TREE_TARGET
                or json.loads(row["cmd"]) != [TREE_TAG, TREE_TARGET]
                or row["command_origin"] != "MAIN_CANONICAL_BUILDER"
                or row["provenance_status"] != "MAIN_STRUCTURED_VALIDATED"
                or row["worker_id"] or row["lease_id"] or row["request_path"]):
            raise ValueError("FRESH_TREE_JOB_NOT_MAIN_B3_CANONICAL")
        key, fingerprint = tree_fingerprint(root, target)
        if (row["source_fingerprint"] != SOURCE_VECTOR_SHA256
                or row["content_key"] != key or row["content_fingerprint"] != fingerprint):
            raise ValueError("FRESH_TREE_ADMITTED_INPUT_CHANGED")
        lock = _read_regular(root / "tools/coordinator/.lean_resource.lock").decode("utf-8")
        if lock != "BUILD:" + build_id + ":B3":
            raise ValueError("FRESH_TREE_SHARED_TOKEN_NOT_HELD")
        return tree_job(row)
    finally:
        conn.close()


def prepare_tree_run(root: Path, target: str, build_id: str) -> dict:
    root = root.resolve()
    job = checked_tree_job(root, target, build_id)
    inputs = json.loads(job["content_fingerprint"])["tree_inputs"]
    require_tree_outputs_absent(root, build_id)
    generation = tree_generation(root, build_id)
    derived = derived_tree_toml(root, build_id)
    generation.parent.mkdir(parents=True, exist_ok=True)
    _plain_path(generation.parent)
    generation.mkdir(exist_ok=False)
    with (generation / "lakefile.toml").open("xb") as stream:
        stream.write(derived)
    return {
        "schema": "FRESH_LOCAL_TREE_PREPARED_V1", "broker_job": job, "inputs_before": inputs,
        "generation": generation.relative_to(root).as_posix(),
        "generation_was_absent": True, "exclusive_generation_created": True,
        "derived_config": _binding(root, generation / "lakefile.toml", nonempty=True),
        "actual_commands": tree_commands(root, build_id, inputs),
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "local_output_scope": "EXACT_FROZEN_653_MODULES_ONLY",
        "root_artifact_cache": False, "normal_Lake_build": True,
        "runtime_qualified": False, "baseline_qualified": False,
    }


def module_output_paths(root: Path, build_id: str, module: str) -> dict[str, Path]:
    if not isinstance(module, str) or MODULE_RE.fullmatch(module) is None:
        raise ValueError("FRESH_TREE_MODULE_INVALID")
    build = tree_generation(root, build_id) / "b"
    rel = module.replace(".", "/")
    paths = {**{ext: build / "lib/lean" / (rel + "." + ext) for ext in LIB_SUFFIXES},
             **{ext: build / "ir" / (rel + "." + ext) for ext in IR_SUFFIXES}}
    paths.update({ext + ".hash": Path(str(paths[ext]) + ".hash") for ext in HASHED_SUFFIXES})
    return paths


def _observe_path(root: Path, path: Path) -> dict:
    try:
        return {"status": "OBSERVED", "binding": _binding(root, path, nonempty=True)}
    except FileNotFoundError:
        return {"status": "ABSENT", "binding": None}
    except (OSError, ValueError) as exc:
        return {"status": "OBSERVATION_ERROR", "binding": None, "error": type(exc).__name__ + ":" + str(exc)}


def setup_selection(root: Path, path: Path, module: str) -> dict:
    setup = _json_file(path)
    if (setup.get("name") != module or type(setup.get("isModule")) is not bool
            or not isinstance(setup.get("importArts"), dict)
            or not isinstance(setup.get("dynlibs"), list) or not isinstance(setup.get("plugins"), list)
            or not isinstance(setup.get("options"), dict)):
        raise ValueError("FRESH_TREE_SETUP_SHAPE")
    selected = []
    for name, groups in sorted(setup["importArts"].items()):
        if (not isinstance(name, str) or not name or not isinstance(groups, list)
                or len(groups) > 2 or any(not isinstance(group, list) for group in groups)):
            raise ValueError("FRESH_TREE_SETUP_IMPORT_SHAPE")
        for group_index, group in enumerate(groups):
            if len(group) > (3 if group_index == 0 else 2):
                raise ValueError("FRESH_TREE_SETUP_IMPORT_ARITY")
            for index, raw_path in enumerate(group):
                if not isinstance(raw_path, str) or not raw_path:
                    raise ValueError("FRESH_TREE_SETUP_IMPORT_PATH")
                # Selected names are evidence, not transitive IO authorization.
                selected.append({"module": name, "group": group_index, "index": index, "path": raw_path})
    for name in ("dynlibs", "plugins"):
        for value in setup[name]:
            if not isinstance(value, str) and not (isinstance(value, dict) and isinstance(value.get("path"), str)):
                raise ValueError("FRESH_TREE_SETUP_LIBRARY_SHAPE")
    return {
        "isModule": setup["isModule"], "package": setup.get("package"),
        "imports": setup.get("imports"), "selected_import_artifacts": selected,
        "dynlibs": setup["dynlibs"], "plugins": setup["plugins"], "options": setup["options"],
        "scope": "SETUP_SELECTION_ONLY_NOT_ARTIFACT_BYTE_OR_CONSUMPTION_TIME_QUALIFICATION",
        "external_source_artifact_bridge": False,
    }


def observe_tree_outputs(root: Path, prepared: dict, modules: list[str]) -> dict:
    bid = prepared["broker_job"]["build_id"]
    result, errors = {}, []
    choices, libraries = {}, {}
    for module in modules:
        paths = module_output_paths(root, bid, module)
        outputs = {ext: _observe_path(root, path) for ext, path in paths.items()}
        setup = None
        try:
            if outputs["setup.json"]["status"] == "OBSERVED":
                setup = setup_selection(root, paths["setup.json"], module)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            errors.append(module + ":SETUP:" + type(exc).__name__ + ":" + str(exc))
        required = REQUIRED + (MODULE_REQUIRED if setup is not None and setup["isModule"] else ())
        for ext in required:
            if outputs[ext]["status"] != "OBSERVED":
                errors.append(module + ":REQUIRED_OUTPUT:" + ext)
        if setup is None:
            errors.append(module + ":SETUP_NOT_BOUND")
        for ext, observation in outputs.items():
            if observation["status"] == "OBSERVATION_ERROR":
                errors.append(module + ":OUTPUT_OBSERVATION:" + ext)
        if setup is not None:
            for item in setup["selected_import_artifacts"]:
                choices[(item["module"], item["group"], item["index"], item["path"])] = item
        setup_summary = None
        if setup is not None:
            for role in ("dynlibs", "plugins"):
                for value in setup[role]:
                    libraries[(role, canonical_hash(value))] = {"role": role, "selection": value}
            setup_summary = {
                "isModule": setup["isModule"], "package": setup["package"],
                "options": setup["options"], "selection_sha256": canonical_hash(setup),
                "selected_import_artifact_count": len(setup["selected_import_artifacts"]),
                "dynlib_count": len(setup["dynlibs"]), "plugin_count": len(setup["plugins"]),
                "complete_selection_payload": outputs["setup.json"]["binding"],
                "scope": setup["scope"],
            }
        result[module] = {
            "outputs": outputs, "setup": setup_summary,
            "status": "OBSERVED_BOUND_OUTPUT_GROUP" if setup is not None and all(outputs[x]["status"] == "OBSERVED" for x in required) else "NOT_CONFIRMED",
            "proof_or_module_process_outcome_inferred_from_presence": False,
        }
    return {"modules": result, "errors": errors,
            "selected_import_artifacts_deduplicated": [choices[k] for k in sorted(choices)],
            "selected_libraries_deduplicated": [libraries[k] for k in sorted(libraries)],
            "external_artifact_bytes_read": False, "external_consumption_time_qualified": False}


def phase_paths(root: Path, build_id: str, phase: int) -> dict[str, Path]:
    if phase not in (1, 2):
        raise ValueError("FRESH_TREE_PHASE_INVALID")
    generation = tree_generation(root, build_id)
    return {ext: generation / ("p" + str(phase) + "." + ext)
            for ext in ("rc", "stdout", "stderr", "metadata.json", "result.json")}


def observe_tree_phase(root: Path, prepared: dict, phase: int, actual_rc: int) -> dict:
    """Called after the original phase runner returns; rc is never inferred from outputs."""
    bid = prepared["broker_job"]["build_id"]
    paths = phase_paths(root, bid, phase)
    metadata = _json_file(paths["metadata.json"])
    raw = {ext: _binding(root, paths[ext]) for ext in ("stdout", "stderr", "rc", "metadata.json")}
    _validate_phase_metadata(root, prepared, phase, metadata, actual_rc)
    modules = (prepared["inputs_before"]["root_modules"] if phase == 1
               else [x["module"] for x in prepared["inputs_before"]["sources"]])
    errors = []
    try:
        after = tree_input_snapshot(root, TREE_TARGET)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        after = None
        errors.append("INPUT_OBSERVATION:" + type(exc).__name__ + ":" + str(exc))
    if after != prepared["inputs_before"]:
        errors.append("INPUT_CHANGED")
    try:
        config = _binding(root, tree_generation(root, bid) / "lakefile.toml", nonempty=True)
        if config != prepared["derived_config"] or _read_regular(tree_generation(root, bid) / "lakefile.toml") != derived_tree_toml(root, bid):
            errors.append("DERIVED_CONFIG_CHANGED")
    except (OSError, ValueError) as exc:
        config = None
        errors.append("DERIVED_CONFIG_OBSERVATION:" + type(exc).__name__ + ":" + str(exc))
    outputs = observe_tree_outputs(root, prepared, modules)
    errors.extend(outputs["errors"])
    if actual_rc != 0:
        errors.append("ACTUAL_PHASE_EXIT_NONZERO")
    value = {
        "schema": "FRESH_LOCAL_TREE_PHASE_RESULT_V1", "build_id": bid, "phase": phase,
        "actual_command": prepared["actual_commands"][phase - 1],
        "actual_child_pid": metadata["child_pid"], "actual_child_exit_code": actual_rc,
        "phase_metadata": metadata, "raw": raw, "inputs_after": after,
        "derived_config_after": config, "output_observation": outputs, "errors": errors,
        "phase_gate_passed": actual_rc == 0 and not errors,
        "artifact_validation_exit_code": 0 if not errors else 2,
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "runtime_qualified": False, "baseline_qualified": False,
    }
    blob = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    with paths["result.json"].open("xb") as stream:
        stream.write(blob)
    return {"reference": _binding(root, paths["result.json"], nonempty=True), "value": value}


def _times(metadata: dict) -> list[datetime]:
    result = []
    for key in ("child_start_observed_before_utc", "child_start_observed_after_utc",
                "child_exit_observed_after_utc", "finished_at_utc"):
        value = metadata.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError("FRESH_TREE_PHASE_TIME_MISSING")
        instant = datetime.fromisoformat(value)
        if instant.tzinfo is None:
            raise ValueError("FRESH_TREE_PHASE_TIME_NOT_UTC_BOUND")
        result.append(instant)
    if any(a > b for a, b in zip(result, result[1:])):
        raise ValueError("FRESH_TREE_PHASE_TIME_ORDER")
    return result


def _validate_phase_metadata(root: Path, prepared: dict, phase: int, metadata: dict, actual_rc: int) -> None:
    pid, supervisor = metadata.get("child_pid"), metadata.get("supervisor_pid")
    paths = phase_paths(root, prepared["broker_job"]["build_id"], phase)
    if (type(actual_rc) is not int or type(pid) is not int or pid <= 0
            or type(supervisor) is not int or supervisor <= 0 or supervisor == pid
            or metadata.get("runner_pid") != supervisor
            or metadata.get("schema") != "BUILD_RUNNER_LOG_V1" or metadata.get("state") != "FINISHED"
            or metadata.get("command") != prepared["actual_commands"][phase - 1]
            or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER" or metadata.get("cwd") != str(root)
            or metadata.get("returncode_kind") != "ACTUAL_CHILD_EXIT"
            or type(metadata.get("returncode")) is not int or metadata["returncode"] != actual_rc
            or type(metadata.get("child_returncode")) is not int or metadata["child_returncode"] != actual_rc
            or metadata.get("runner_error") is not None
            or metadata.get("lean_num_threads") != "1"
            or metadata.get("stdout_path") != paths["stdout"].relative_to(root).as_posix()
            or metadata.get("stderr_path") != paths["stderr"].relative_to(root).as_posix()
            or _read_regular(paths["rc"]) != str(actual_rc).encode("ascii")):
        raise ValueError("FRESH_TREE_PHASE_ACTUAL_OUTCOME_UNVERIFIED")
    _times(metadata)


def finish_tree_run(root: Path, prepared: dict, phases: list[dict], runner_error: str | None) -> dict:
    """Persist limited result even when a stage failed or the second was not launched."""
    value = {
        "schema": TREE_SCHEMA, "broker_job": prepared["broker_job"], "prepared": prepared,
        "supervisor_raw_streams": {ext: _binding(root, root / ".coord/build_exit" / (prepared["broker_job"]["build_id"] + "." + ext)) for ext in ("stdout", "stderr")},
        "phases": phases, "runner_error": runner_error,
        "full_local_output_coverage_verified": (
            runner_error is None and len(phases) == 2
            and all(x["status"] == "FINISHED" and x.get("gate_passed") is True for x in phases)),
        "normal_Lake_setup_used_by_recipe": True,
        "raw_logs_are_authoritative_for_internal_reuse_or_rebuild": True,
        "internal_Lake_DAG_schedule_inferred_from_argv_order": False,
        "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE",
        "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE",
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    path = tree_generation(root, prepared["broker_job"]["build_id"]) / "result.json"
    with path.open("xb") as stream:
        stream.write((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    return _binding(root, path, nonempty=True)


def tree_terminal_observation(root: Path, row, supervisor_rc: int) -> dict:
    """Validate all actually started children; artifacts are a separate success gate."""
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "FRESH_TREE_PHASE_TERMINATION_UNVERIFIED"}
    try:
        root = root.resolve()
        bid = str(row["build_id"])
        path = root / ".coord/build_exit" / (bid + ".metadata.json")
        metadata = _json_file(path)
        prepared = metadata["prepared"]
        inputs = json.loads(row["content_fingerprint"])["tree_inputs"]
        if (metadata.get("schema") != "BUILD_RUNNER_FULL_TREE_V1" or metadata.get("state") != "FINISHED"
                or metadata.get("command") != [TREE_TAG, TREE_TARGET]
                or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or type(row["pid"]) is not int or row["pid"] <= 0
                or metadata.get("runner_pid") != row["pid"] or metadata.get("supervisor_pid") != row["pid"]
                or metadata.get("cwd") != str(root)
                or type(supervisor_rc) is not int or type(metadata.get("returncode")) is not int
                or metadata["returncode"] != supervisor_rc
                or metadata.get("returncode_kind") != "ACTUAL_LAST_STARTED_PHASE_EXIT"
                or prepared["broker_job"] != tree_job(row) or prepared["inputs_before"] != inputs
                or prepared["actual_commands"] != tree_commands(root, bid, inputs)):
            return unknown
        phases = metadata["phases"]
        if not isinstance(phases, list) or len(phases) != 2:
            return unknown
        actual = []
        previous_end = None
        for i, item in enumerate(phases, 1):
            if item.get("phase") != i:
                return unknown
            if item.get("status") == "NOT_STARTED_BY_PARENT":
                if i != 2 or len(actual) != 1 or not item.get("reason"):
                    return unknown
                continue
            if item.get("status") != "FINISHED" or type(item.get("actual_child_exit_code")) is not int:
                return unknown
            if i == 2 and (phases[0].get("gate_passed") is not True or phases[0]["actual_child_exit_code"] != 0):
                return unknown
            paths = phase_paths(root, bid, i)
            child_meta = _json_file(paths["metadata.json"])
            code = item["actual_child_exit_code"]
            _validate_phase_metadata(root, prepared, i, child_meta, code)
            if (child_meta["supervisor_pid"] != row["pid"]
                    or item["actual_child_pid"] != child_meta["child_pid"]
                    or item["metadata"] != _binding(root, paths["metadata.json"], nonempty=True)):
                return unknown
            times = _times(child_meta)
            if previous_end is not None and previous_end > times[0]:
                return unknown
            previous_end = times[-1]
            actual.append({"phase": i, "pid": child_meta["child_pid"], "actual_exit_code": code})
        if not actual or actual[-1]["actual_exit_code"] != supervisor_rc:
            return unknown
        return {"terminal": True, "child_pid": actual[-1]["pid"],
                "child_returncode": actual[-1]["actual_exit_code"], "reason": "",
                "actual_phases": actual, "metadata_path": path.relative_to(root).as_posix()}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return unknown


def validate_tree_result(root: Path, row) -> dict:
    root = root.resolve()
    bid = str(row["build_id"])
    output = tree_generation(root, bid)
    metadata = _json_file(root / ".coord/build_exit" / (bid + ".metadata.json"))
    if not tree_terminal_observation(root, row, 0)["terminal"]:
        raise ValueError("FRESH_TREE_TERMINATION_NOT_VERIFIED")
    result = _json_file(output / "result.json")
    prepared = result["prepared"]
    inputs = json.loads(row["content_fingerprint"])["tree_inputs"]
    if (result.get("schema") != TREE_SCHEMA or result.get("broker_job") != tree_job(row)
            or prepared != metadata.get("prepared") or prepared["inputs_before"] != inputs
            or tree_input_snapshot(root, TREE_TARGET) != inputs
            or result.get("full_local_output_coverage_verified") is not True
            or result.get("runner_error") is not None or metadata.get("runner_error") is not None
            or metadata.get("artifact_observation_error") is not None
            or result.get("supervisor_raw_streams") != {ext: _binding(root, root / ".coord/build_exit" / (bid + "." + ext)) for ext in ("stdout", "stderr")}
            or result.get("phases") != metadata.get("phases")
            or result.get("runtime_qualified") is not False or result.get("baseline_qualified") is not False
            or result.get("proof_kind") != "NONE"
            or prepared.get("generation_was_absent") is not True
            or prepared.get("exclusive_generation_created") is not True
            or prepared.get("generation") != output.relative_to(root).as_posix()
            or prepared.get("derived_config") != _binding(root, output / "lakefile.toml", nonempty=True)
            or _read_regular(output / "lakefile.toml") != derived_tree_toml(root, bid)):
        raise ValueError("FRESH_TREE_RESULT_INPUT_OR_GENERATION_MISMATCH")
    last = None
    for i, phase in enumerate(result["phases"], 1):
        paths = phase_paths(root, bid, i)
        current_ref = _binding(root, paths["result.json"], nonempty=True)
        part = _json_file(paths["result.json"])
        if (phase.get("status") != "FINISHED" or phase.get("gate_passed") is not True
                or phase.get("result") != current_ref
                or part.get("schema") != "FRESH_LOCAL_TREE_PHASE_RESULT_V1" or part.get("phase") != i
                or part.get("build_id") != bid or part.get("actual_child_exit_code") != 0
                or type(part.get("actual_child_exit_code")) is not int
                or part.get("actual_child_pid") != phase.get("actual_child_pid")
                or part.get("actual_command") != prepared["actual_commands"][i - 1]
                or part.get("inputs_after") != inputs or part.get("derived_config_after") != prepared["derived_config"]
                or part.get("phase_gate_passed") is not True or part.get("errors") != []
                or part.get("raw") != {ext: _binding(root, paths[ext]) for ext in ("stdout", "stderr", "rc", "metadata.json")}
                or part.get("phase_metadata") != _json_file(paths["metadata.json"])):
            raise ValueError("FRESH_TREE_PHASE_RECEIPT_MISMATCH")
        last = part
    expected = observe_tree_outputs(root, prepared, [x["module"] for x in inputs["sources"]])
    if last is None or expected["errors"] or last.get("output_observation") != expected:
        raise ValueError("FRESH_TREE_CURRENT_OUTPUT_GROUP_CHANGED")
    ref = _binding(root, output / "result.json", nonempty=True)
    if metadata.get("artifact_receipt") != ref:
        raise ValueError("FRESH_TREE_RESULT_BINDING_MISMATCH")
    return {**ref, "local_module_count": 653, "root_phase_module_count": 354,
            "actual_phases": tree_terminal_observation(root, row, 0)["actual_phases"],
            "full_local_output_coverage_verified": True,
            "runtime_qualified": False, "baseline_qualified": False,
            "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE"}
