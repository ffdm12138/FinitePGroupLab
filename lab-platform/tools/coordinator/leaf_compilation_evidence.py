"""Explicit-setup leaf output evidence; no database, scheduling or mathematical acceptance.

The runner writes only its BuildID staging directory and immutable evidence.
Main alone calls publish after independently retaining and waiting on the native
Job. Publication never replaces an existing canonical artifact.
"""
from __future__ import annotations

import os
from pathlib import Path
import re

import build_input_manifest as inputs
import leaf_command_profile as commands


BEFORE_SCHEMA = "LEAN_EXPLICIT_SETUP_BEFORE_V1"
OUTPUT_SCHEMA = "LEAN_EXPLICIT_SETUP_OUTPUTS_V1"
PUBLICATION_SCHEMA = "LEAN_EXPLICIT_SETUP_PUBLICATION_V1"
RECIPE = "LEAN_EXPLICIT_SETUP_COMMAND_V1"
RECOMPILE_RECIPE = commands.RECOMPILE_SCHEMA
RECOMPILE_BEFORE_SCHEMA = "LEAN_EXPLICIT_SETUP_BEFORE_V2"
RECOMPILE_OUTPUT_SCHEMA = "LEAN_EXPLICIT_SETUP_OUTPUTS_V2"
RECOMPILE_PUBLICATION_SCHEMA = "LEAN_EXPLICIT_SETUP_PUBLICATION_V2"
RECOMPILE_PUBLICATION = "EXACT_EXISTING_CANONICAL_AFTER_FRESH_NATIVE"
RECIPE_ORIGINS = {RECIPE: "NEW_TARGET_OUTPUT",
                  RECOMPILE_RECIPE: "FRESH_RECOMPILATION_MATCHING_EXISTING_CANONICAL"}
MAX_RECORD_BYTES = 1 << 20
MAX_RECEIPT_BYTES = 30000


def need(condition, reason):
    if not condition:
        raise ValueError("EXPLICIT_LEAF_EVIDENCE:" + reason)


def before_schema(recipe):
    need(recipe in RECIPE_ORIGINS, "KNOWN_EXPLICIT_RECIPE")
    return BEFORE_SCHEMA if recipe == RECIPE else RECOMPILE_BEFORE_SCHEMA


def _published_before(profile):
    if profile["schema"] == RECIPE:
        return {part: {"state": "ABSENT", "path": path}
                for part, path in profile["published_paths"].items()}
    policy = commands.publication_policy(profile["publication_policy"],
        target=profile["target"], parts=profile["published_paths"])
    return {part: {"state": "PRESENT", "binding": ref} for part, ref in policy["outputs"].items()}


def paths(root, build_id):
    need(type(build_id) is str and re.fullmatch(r"B-[A-Za-z0-9_-]+", build_id), "BUILD_ID")
    base = Path(root) / ".coord/build_exit" / build_id
    return {key: Path(str(base) + suffix) for key, suffix in (
        ("before", ".explicit.before.json"), ("source", ".explicit.source.lean"),
        ("outputs", ".explicit.outputs.json"), ("publication", ".explicit.publication.json"))}


def persist(root, path, value, *, raw=False):
    root = inputs.plain(root)
    need(path.is_relative_to(root) and path.resolve() == path and not os.path.lexists(path), "EXCLUSIVE_EVIDENCE_PATH")
    inputs.plain(path.parent)
    data = value if raw else inputs.canonical(value)
    need(len(data) <= inputs.MAX_SOURCE_BYTES if raw else len(data) < MAX_RECEIPT_BYTES,
         "EVIDENCE_BUDGET")
    with path.open("xb") as stream:
        need(stream.write(data) == len(data), "EVIDENCE_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    ref = inputs.root_reference(root, path)
    need(inputs.read_bound(root, ref, limit=max(len(data), 1)) == data, "EVIDENCE_READBACK")
    return ref


def read_record(root, reference):
    return inputs.strict_json(inputs.read_bound(root, reference, limit=MAX_RECORD_BYTES))


def _job_profile(root, job, profile, *, current=True):
    checked = commands.validate_leaf_command_profile(root, profile, current=current)
    need(checked == profile and profile["schema"] in RECIPE_ORIGINS
         and job["build_kind"] == "LAKE_MODULE" and profile["build_kind"] == job["build_kind"]
         and profile["target"] == job["validated_target"] and profile["build_id"] == job["build_id"]
         and profile["source"]["sha256"] == job["source_fingerprint"], "JOB_COMMAND_PROFILE")


def prepare(root, job, profile):
    """Observe the runner's natively reserved stage, without touching old outputs."""
    root = inputs.plain(root)
    _job_profile(root, job, profile)
    evidence = paths(root, job["build_id"])
    need(all(not os.path.lexists(path) for path in evidence.values()), "PREEXISTING_EVIDENCE")
    published = {key: root / rel for key, rel in profile["published_paths"].items()}
    if profile["schema"] == RECIPE:
        need(all(not os.path.lexists(path) for path in published.values()), "PUBLISHED_TARGET_ALREADY_EXISTS")
    else:
        for part, path in published.items():
            need(inputs.root_reference(root, path) == profile["publication_policy"]["outputs"][part],
                 "RECOMPILE_CANONICAL_CHANGED_BEFORE_NATIVE")
    stage = root / ".coord/leaf_artifacts" / job["build_id"]
    need(inputs.plain(stage).is_dir(), "RESERVED_STAGING_DIRECTORY_REQUIRED")
    for rel in profile["output_paths"].values():
        path = root / rel
        need(path.is_relative_to(stage), "STAGING_SCOPE")
        inputs.plain(path.parent)
        need(not os.path.lexists(path), "STAGED_OUTPUT_ALREADY_EXISTS")
    raw = inputs.read_bound(root, profile["source"], limit=inputs.MAX_SOURCE_BYTES)
    snapshot = persist(root, evidence["source"], raw, raw=True)
    value = {"schema": before_schema(profile["schema"]), "job": job, "profile": profile,
             "source_snapshot": snapshot,
             "published_before": _published_before(profile),
             "observation_origin": "RUNNER_BEFORE_ORIGINAL_CREATEPROCESS",
             "caller_absence_claim_accepted": False}
    return {"reference": persist(root, evidence["before"], value), "value": value}


def finish(root, job, prepared, subject_sha256, original_wait, actual):
    need(type(actual) is int and actual == 0, "SUCCESSFUL_ORIGINAL_WAIT_REQUIRED")
    inputs.reference(original_wait)
    need(type(subject_sha256) is str and inputs.SHA.fullmatch(subject_sha256), "SUBJECT_DIGEST")
    before = read_record(root, prepared["reference"])
    need(before == prepared["value"] and before["job"] == job, "BEFORE_BINDING")
    profile = before["profile"]
    _job_profile(root, job, profile)
    if profile["schema"] == RECOMPILE_RECIPE:
        # Only this BuildID's newly reserved stage is examined, never the tree.
        stage = Path(root) / ".coord/leaf_artifacts" / job["build_id"]
        actual_paths = {inputs.plain(path) for path in stage.rglob("*") if path.is_file()}
        need(actual_paths == {Path(root) / path for path in profile["output_paths"].values()},
             "RECOMPILE_EXACT_FRESH_STAGE_PARTS")
    observed = {key: inputs.root_reference(root, Path(root) / rel) for key, rel in profile["output_paths"].items()}
    need(all(ref["bytes"] > 0 for ref in observed.values()), "MISSING_OR_EMPTY_STAGED_OUTPUT")
    value = {"schema": OUTPUT_SCHEMA if profile["schema"] == RECIPE else RECOMPILE_OUTPUT_SCHEMA,
             "job": job, "recipe": profile["schema"], "before": prepared["reference"],
             "profile": profile, "source": profile["source"], "source_snapshot": before["source_snapshot"],
             "setup": profile["setup"], "outputs": observed, "subject_sha256": subject_sha256,
             "original_wait": original_wait, "actual_child_exit_code": 0,
             "source_artifact_assurance": "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
             "fresh_kernel_replay": False, "mathematical_acceptance": False}
    return persist(root, paths(root, job["build_id"])["outputs"], value)


def producer(root, job, before_ref, output_ref, subject_sha256, original_wait):
    """Validate actual producer records; this function does not establish a wait."""
    root = inputs.plain(root)
    evidence = paths(root, job["build_id"])
    need(before_ref["path"] == evidence["before"].relative_to(root).as_posix()
         and output_ref["path"] == evidence["outputs"].relative_to(root).as_posix(), "PRODUCER_PATH")
    before, output = read_record(root, before_ref), read_record(root, output_ref)
    profile = before["profile"]
    _job_profile(root, job, profile, current=False)
    need(set(before) == {"schema", "job", "profile", "source_snapshot", "published_before",
                        "observation_origin", "caller_absence_claim_accepted"}
         and before["schema"] == before_schema(profile["schema"]) and before["job"] == job
         and before["observation_origin"] == "RUNNER_BEFORE_ORIGINAL_CREATEPROCESS"
         and before["caller_absence_claim_accepted"] is False
         and before["published_before"] == _published_before(profile), "BEFORE_FIELDS")
    raw = inputs.read_bound(root, before["source_snapshot"], limit=inputs.MAX_SOURCE_BYTES)
    need(before["source_snapshot"]["path"] == evidence["source"].relative_to(root).as_posix()
         and len(raw) == profile["source"]["bytes"]
         and inputs.hashlib.sha256(raw).hexdigest() == profile["source"]["sha256"]
         and inputs._header(raw.decode("utf-8-sig"))[0] == profile["is_module"], "SOURCE_SNAPSHOT")
    expected = {"schema": OUTPUT_SCHEMA if profile["schema"] == RECIPE else RECOMPILE_OUTPUT_SCHEMA,
                "job": job, "recipe": profile["schema"], "before": before_ref,
                "profile": profile, "source": profile["source"], "source_snapshot": before["source_snapshot"],
                "setup": profile["setup"], "outputs": output.get("outputs"), "subject_sha256": subject_sha256,
                "original_wait": original_wait, "actual_child_exit_code": 0,
                "source_artifact_assurance": "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
                "fresh_kernel_replay": False, "mathematical_acceptance": False}
    need(output == expected and type(output["outputs"]) is dict
         and set(output["outputs"]) == set(profile["output_paths"]), "OUTPUT_FIELDS")
    for key, ref in output["outputs"].items():
        inputs.reference(ref)
        need(ref["path"] == profile["output_paths"][key] and ref["bytes"] > 0, "OUTPUT_PATH_OR_BYTES")
    return output


def publish(root, job, before_ref, output_ref, subject_sha256, original_wait, authority):
    """Main-only no-overwrite publication after its independently verified waits.

    The caller retains native read guards on staged outputs and native directory
    guards on every destination ancestor. A collision is left intact and never
    converted into a receipt. This helper never creates a destination directory.
    """
    output = producer(root, job, before_ref, output_ref, subject_sha256, original_wait)
    need(type(authority) is dict and set(authority) == {"main_ack", "main_closure", "controller_wait"},
         "MAIN_PUBLICATION_AUTHORITY")
    suffixes = {"main_ack": ".owned.main.ack.json", "main_closure": ".owned.main.closure.json",
                "controller_wait": ".ordinary.controller.wait.json"}
    for key, suffix in suffixes.items():
        inputs.reference(authority[key])
        need(authority[key]["path"] == ".coord/build_exit/" + job["build_id"] + suffix, "MAIN_AUTHORITY_PATH")
        inputs.read_bound(root, authority[key])
    published = {}
    repeat = output["recipe"] == RECOMPILE_RECIPE
    for key, ref in output["outputs"].items():
        source = inputs.plain(Path(root) / ref["path"])
        need(inputs.root_reference(root, source) == ref, "STAGED_OUTPUT_CHANGED")
        destination = Path(root) / output["profile"]["published_paths"][key]
        inputs.plain(destination.parent)
        if repeat:
            # Full real staged and existing bytes are compared after the fresh
            # native wait. No existing name or byte is written in this branch.
            observed = inputs.root_reference(root, destination)
            need(observed == output["profile"]["publication_policy"]["outputs"][key]
                 and all(observed[field] == ref[field] for field in ("bytes", "sha256")),
                 "RECOMPILE_EXISTING_BYTES_DIFFER_FROM_FRESH_STAGE")
        else:
            os.link(source, destination)  # Atomic and fails if destination already exists.
            observed = inputs.root_reference(root, destination)
            need(all(observed[field] == ref[field] for field in ("bytes", "sha256"))
                 and os.path.samefile(source, destination), "PUBLISHED_OUTPUT_BINDING")
        published[key] = observed
    value = {"schema": RECOMPILE_PUBLICATION_SCHEMA if repeat else PUBLICATION_SCHEMA,
             "recipe": output["recipe"], "job": job,
             "producer": output_ref, "before": before_ref, "authority": authority,
             "original_wait": original_wait, "subject_sha256": subject_sha256,
             "outputs": published, "publication": RECOMPILE_PUBLICATION if repeat else "ATOMIC_NO_OVERWRITE_HARDLINK",
             "origin_observation": RECIPE_ORIGINS[output["recipe"]], "mathematical_acceptance": False}
    return persist(root, paths(root, job["build_id"])["publication"], value)


def validate_recorded(root, job, before_ref, output_ref, subject_sha256, original_wait, actual, *, authority):
    if actual != 0:
        need(output_ref is None, "FAILED_BUILD_OUTPUT")
        return {"binding": None, "before": before_ref, "current": False,
                "origin_observation": "ACTUAL_BUILD_FAILED", "fresh_kernel_replay": False}
    output = producer(root, job, before_ref, output_ref, subject_sha256, original_wait)
    path = paths(root, job["build_id"])["publication"]
    publication_ref = inputs.root_reference(root, path)
    publication = read_record(root, publication_ref)
    repeat = output["recipe"] == RECOMPILE_RECIPE
    expected_outputs = {key: {**ref, "path": output["profile"]["published_paths"][key]}
                        for key, ref in output["outputs"].items()}
    if repeat:
        need(expected_outputs == output["profile"]["publication_policy"]["outputs"],
             "RECOMPILE_RECORDED_STAGE_CANONICAL_MISMATCH")
    need(publication == {"schema": RECOMPILE_PUBLICATION_SCHEMA if repeat else PUBLICATION_SCHEMA,
        "recipe": output["recipe"], "job": job,
        "producer": output_ref, "before": before_ref, "authority": authority,
        "original_wait": original_wait, "subject_sha256": subject_sha256,
        "outputs": expected_outputs,
        "publication": RECOMPILE_PUBLICATION if repeat else "ATOMIC_NO_OVERWRITE_HARDLINK",
        "origin_observation": RECIPE_ORIGINS[output["recipe"]], "mathematical_acceptance": False}, "PUBLICATION_FIELDS")
    current = True
    try:
        _job_profile(root, job, output["profile"])
        for key, ref in expected_outputs.items():
            need(inputs.root_reference(root, Path(root) / ref["path"]) == ref, "CURRENT_OUTPUT_CHANGED")
    except (OSError, ValueError, KeyError, TypeError):
        current = False
    return {"recipe": output["recipe"], "binding": output_ref, "before": before_ref, "publication": publication_ref,
            "current": current, "origin_observation": RECIPE_ORIGINS[output["recipe"]],
            "source_artifact_assurance": output["source_artifact_assurance"], "source": output["source"],
            "setup_snapshot": output["setup"],
            "outputs": {key: {"state": "PRESENT", "binding": ref} for key, ref in expected_outputs.items()},
            "fresh_kernel_replay": False, "mathematical_acceptance": False}
