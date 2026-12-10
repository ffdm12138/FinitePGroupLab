"""Exercise the current source/artifact validator on an isolated native copy.

This module neither establishes native provenance nor grants mathematical credit.
Main's caller must first authenticate the original producer against its ledger.
All copied producer records retain their original bytes and relative layout;
only the fixture's current source is changed. No process or database is opened.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import build_input_manifest as inputs
import leaf_compilation_evidence as evidence


SCHEMA = "LEAN_SOURCE_REVISION_WITH_PRESERVED_OLEAN_V1"
MAX_FIXTURE_BYTES = 64 << 20


def need(condition, reason):
    if not condition:
        raise ValueError("STALE_OLEAN:" + reason)


def _write_new(root, relative, raw):
    inputs.relative(relative)
    path = root
    for part in relative.split("/")[:-1]:
        path = path / part
        if not os.path.lexists(path):
            path.mkdir()
        need(inputs.plain(path).is_dir(), "PRIVATE_PARENT")
    path = root / relative
    need(not os.path.lexists(path), "PRIVATE_EXCLUSIVE_FILE")
    with path.open("xb") as stream:
        need(stream.write(raw) == len(raw), "PRIVATE_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    need(inputs.read_file(path, limit=MAX_FIXTURE_BYTES, retain=True)[0] == raw, "PRIVATE_READBACK")
    return inputs.root_reference(root, path)


def _replace_private_source(path, expected, replacement):
    # The sole mutable path is a new ordinary copy in the exclusive fixture.
    need(inputs.plain(path) == path and path.stat().st_nlink == 1, "PRIVATE_SOURCE_ALIAS")
    need(inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0] == expected,
         "PRIVATE_SOURCE_COMPARE_AND_SWAP")
    with path.open("r+b") as stream:
        need(stream.write(replacement) == len(replacement), "PRIVATE_SHORT_WRITE")
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    need(inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0] == replacement,
         "PRIVATE_SOURCE_READBACK")


def exercise(root, *, fixture_relative, producer):
    """Return an A/B/A validator experiment, never a native acceptance record.

    ``producer`` must have passed certification_observe._producer_snapshot in
    the Main caller. The copied payload is bounded and contains no state DB or
    imported artifact tree. Unit fixtures exercise logic only, not real Lean.
    """
    root = inputs.plain(root)
    inputs.relative(fixture_relative)
    need(fixture_relative.startswith("work/session/")
         and fixture_relative.endswith("/source-revision-fixture"), "PRIVATE_FIXTURE_SCOPE")
    fixture = root / fixture_relative
    inputs.plain(fixture.parent)
    need(not os.path.lexists(fixture), "PRIVATE_FIXTURE_ALREADY_EXISTS")
    build = producer["build"]
    observed = producer["observation"]
    module = observed["module_artifact_observation"]
    need(build["class"] == "B2" and build["build_kind"] == "LAKE_MODULE"
         and build["state"] == "DONE" and type(build["exit_code"]) is int
         and build["exit_code"] == 0
         and (module["recipe"], module["origin_observation"]) in evidence.RECIPE_ORIGINS.items()
         and module["source_artifact_assurance"] == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
         "ORIGINAL_PUBLISHED_NATIVE_LEAF_REQUIRED")
    output = evidence.read_record(root, module["binding"])
    job = output["job"]
    need(all(job[key] == build[key] for key in
             ("build_id", "build_kind", "validated_target", "source_fingerprint")), "ORIGINAL_JOB_JOIN")
    before = evidence.read_record(root, module["before"])
    profile = output["profile"]
    need(output["source"] == module["source"] == profile["source"]
         and output["setup"] == module["setup_snapshot"] == profile["setup"]
         and output["original_wait"] == observed["original_wait"], "ORIGINAL_SOURCE_SETUP_WAIT_JOIN")
    controller = evidence.read_record(root, observed["controller"])
    authority = {"main_ack": observed["main_ack"], "main_closure": observed["main_job_closure"],
                 "controller_wait": inputs.reference(controller["original_wait"])}
    arguments = (job, module["before"], module["binding"], output["subject_sha256"],
                 observed["original_wait"], 0)
    # Structural validation is the existing production implementation, not a
    # second source/artifact validator assembled for this regression.
    evidence.producer(root, *arguments[:-1])
    publication = evidence.read_record(root, module["publication"])
    need(publication["authority"] == authority, "ORIGINAL_PUBLICATION_AUTHORITY")
    source_a = inputs.read_bound(root, before["source_snapshot"], limit=inputs.MAX_SOURCE_BYTES)
    need(len(source_a) == profile["source"]["bytes"]
         and hashlib.sha256(source_a).hexdigest() == profile["source"]["sha256"], "SOURCE_A_BINDING")
    marker = "sourceRevisionB_" + hashlib.sha256(source_a).hexdigest()[:20]
    need(marker.encode() not in source_a, "DISTINCT_SOURCE_REVISION")
    source_b = source_a + ("\nnamespace FPGStaleOleanRegression\ntheorem " + marker
        + " : True := True.intro\nend FPGStaleOleanRegression\n").encode("utf-8")
    need(len(source_b) <= inputs.MAX_SOURCE_BYTES, "SOURCE_REVISION_SIZE")
    originals = [module["before"], module["binding"], module["publication"],
        before["source_snapshot"], profile["setup"], profile["toolchain"]["pin"],
        observed["original_wait"], observed["controller"], *authority.values(), *output["outputs"].values(),
        *publication["outputs"].values()]
    selected = {}
    for ref in originals:
        inputs.reference(ref)
        need(ref["path"] not in selected or selected[ref["path"]] == ref, "COPY_REFERENCE_COLLISION")
        selected[ref["path"]] = ref
    need(sum(ref["bytes"] for ref in selected.values()) + len(source_b) <= MAX_FIXTURE_BYTES,
         "BOUNDED_PRIVATE_FIXTURE")
    fixture.mkdir()
    copied = []
    for ref in selected.values():
        raw = inputs.read_bound(root, ref, limit=MAX_FIXTURE_BYTES)
        need(_write_new(fixture, ref["path"], raw) == ref, "EXACT_ORIGINAL_COPY")
        need(not os.path.samefile(root / ref["path"], fixture / ref["path"]), "NO_PRODUCTION_HARDLINK")
        copied.append(ref)
    need(_write_new(fixture, profile["source"]["path"], source_a) == profile["source"],
         "CURRENT_SOURCE_A_COPY")
    positive = evidence.validate_recorded(fixture, *arguments, authority=authority)
    need(positive["current"] is True, "SOURCE_A_POSITIVE_CONTROL")
    source_path = fixture / profile["source"]["path"]
    _replace_private_source(source_path, source_a, source_b)
    negative = evidence.validate_recorded(fixture, *arguments, authority=authority)
    need(negative["current"] is False, "SOURCE_B_MUST_REJECT_OLD_OLEAN")
    # Restore A to rule out unrelated fixture/toolchain failures, then preserve
    # B as the final inspected state. Native output bytes are never modified.
    _replace_private_source(source_path, source_b, source_a)
    restored = evidence.validate_recorded(fixture, *arguments, authority=authority)
    need(restored["current"] is True, "RESTORED_SOURCE_A_POSITIVE_CONTROL")
    _replace_private_source(source_path, source_a, source_b)
    for ref in copied:
        need(inputs.root_reference(fixture, fixture / ref["path"]) == ref,
             "ONLY_CURRENT_SOURCE_MAY_CHANGE")
        need(inputs.root_reference(root, root / ref["path"]) == ref, "ORIGINAL_EVIDENCE_PRESERVED")
    need(inputs.root_reference(root, root / profile["source"]["path"]) == profile["source"],
         "PRODUCTION_SOURCE_PRESERVED")
    return {"schema": SCHEMA, "original_build_id": build["build_id"],
        "fixture_root": fixture_relative, "validator": "leaf_compilation_evidence.validate_recorded",
        "source_a": before["source_snapshot"],
        "source_b": inputs.root_reference(root, source_path),
        "source_revision_declaration": "FPGStaleOleanRegression." + marker,
        "original_staged_outputs": output["outputs"], "original_published_outputs": publication["outputs"],
        "fixture_outputs": {key: inputs.root_reference(root, fixture / ref["path"])
                            for key, ref in publication["outputs"].items()},
        "producer_record": module["binding"], "publication_record": module["publication"],
        "source_a_current": positive["current"], "source_b_current": negative["current"],
        "restored_source_a_current": restored["current"], "preserved_original_file_count": len(copied),
        "original_output_bytes_preserved": True, "production_source_preserved": True,
        "no_native_process_started": True, "fresh_kernel_replay": False,
        "mathematical_acceptance": False}


def verify_recorded_experiment(root, *, producer, experiment):
    """Recheck preserved A/B evidence without writing, copying, or running Lean.

    Main must authenticate ``producer`` against the real native ledger first.
    Historical A/B/A fields alone grant nothing: the production A must still
    validate, every preserved original must match, and the isolated B must now
    fail the same production validator with exactly the recorded source delta.
    This is a fresh read-only A/B check, not a claim to rerun the past sequence.
    """
    root = inputs.plain(root)
    need(type(experiment) is dict and experiment.get("schema") == SCHEMA,
         "RECORDED_EXPERIMENT_SCHEMA")
    relative = experiment.get("fixture_root")
    inputs.relative(relative)
    need(relative.startswith("work/session/") and relative.endswith("/source-revision-fixture"),
         "PRIVATE_FIXTURE_SCOPE")
    fixture = inputs.plain(root / relative)
    need(fixture.is_dir(), "PRIVATE_FIXTURE_MISSING")
    build, observed = producer["build"], producer["observation"]
    module = observed["module_artifact_observation"]
    need(build["class"] == "B2" and build["build_kind"] == "LAKE_MODULE"
         and build["state"] == "DONE" and type(build["exit_code"]) is int and build["exit_code"] == 0
         and (module["recipe"], module["origin_observation"]) in evidence.RECIPE_ORIGINS.items()
         and module["source_artifact_assurance"] == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
         "ORIGINAL_PUBLISHED_NATIVE_LEAF_REQUIRED")
    output = evidence.read_record(root, module["binding"])
    before = evidence.read_record(root, module["before"])
    job, profile = output["job"], output["profile"]
    need(all(job[key] == build[key] for key in
         ("build_id", "build_kind", "validated_target", "source_fingerprint")), "ORIGINAL_JOB_JOIN")
    need(output["source"] == module["source"] == profile["source"]
         and output["setup"] == module["setup_snapshot"] == profile["setup"]
         and output["original_wait"] == observed["original_wait"], "ORIGINAL_SOURCE_SETUP_WAIT_JOIN")
    controller = evidence.read_record(root, observed["controller"])
    authority = {"main_ack": observed["main_ack"], "main_closure": observed["main_job_closure"],
                 "controller_wait": inputs.reference(controller["original_wait"])}
    arguments = (job, module["before"], module["binding"], output["subject_sha256"],
                 observed["original_wait"], 0)
    publication = evidence.read_record(root, module["publication"])
    need(publication["authority"] == authority, "ORIGINAL_PUBLICATION_AUTHORITY")
    positive = evidence.validate_recorded(root, *arguments, authority=authority)
    need(positive["current"] is True, "RECORDED_SOURCE_A_POSITIVE_CONTROL")
    source_a = inputs.read_bound(root, before["source_snapshot"], limit=inputs.MAX_SOURCE_BYTES)
    marker = "sourceRevisionB_" + hashlib.sha256(source_a).hexdigest()[:20]
    source_b = source_a + ("\nnamespace FPGStaleOleanRegression\ntheorem " + marker
        + " : True := True.intro\nend FPGStaleOleanRegression\n").encode("utf-8")
    need(len(source_b) <= inputs.MAX_SOURCE_BYTES and marker.encode() not in source_a,
         "DISTINCT_SOURCE_REVISION")
    source_path = fixture / profile["source"]["path"]
    need(inputs.read_file(source_path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0] == source_b,
         "RECORDED_SOURCE_B_EXACT_DELTA")
    need(source_path.stat().st_nlink == 1 and not os.path.samefile(root / profile["source"]["path"], source_path),
         "NO_PRODUCTION_HARDLINK")
    originals = [module["before"], module["binding"], module["publication"], before["source_snapshot"],
        profile["setup"], profile["toolchain"]["pin"], observed["original_wait"], observed["controller"],
        *authority.values(), *output["outputs"].values(), *publication["outputs"].values()]
    selected = {}
    for ref in originals:
        inputs.reference(ref)
        need(ref["path"] not in selected or selected[ref["path"]] == ref, "COPY_REFERENCE_COLLISION")
        selected[ref["path"]] = ref
    need(sum(ref["bytes"] for ref in selected.values()) + len(source_b) <= MAX_FIXTURE_BYTES,
         "BOUNDED_PRIVATE_FIXTURE")
    for ref in selected.values():
        need(inputs.root_reference(root, root / ref["path"]) == ref, "ORIGINAL_EVIDENCE_PRESERVED")
        need(inputs.root_reference(fixture, fixture / ref["path"]) == ref, "EXACT_ORIGINAL_COPY")
        need(not os.path.samefile(root / ref["path"], fixture / ref["path"]), "NO_PRODUCTION_HARDLINK")
    negative = evidence.validate_recorded(fixture, *arguments, authority=authority)
    need(negative["current"] is False, "RECORDED_SOURCE_B_MUST_REJECT_OLD_OLEAN")
    expected = {"schema": SCHEMA, "original_build_id": build["build_id"], "fixture_root": relative,
        "validator": "leaf_compilation_evidence.validate_recorded", "source_a": before["source_snapshot"],
        "source_b": inputs.root_reference(root, source_path),
        "source_revision_declaration": "FPGStaleOleanRegression." + marker,
        "original_staged_outputs": output["outputs"], "original_published_outputs": publication["outputs"],
        "fixture_outputs": {key: inputs.root_reference(root, fixture / ref["path"])
                            for key, ref in publication["outputs"].items()},
        "producer_record": module["binding"], "publication_record": module["publication"],
        "source_a_current": True, "source_b_current": False, "restored_source_a_current": True,
        "preserved_original_file_count": len(selected), "original_output_bytes_preserved": True,
        "production_source_preserved": True, "no_native_process_started": True,
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    need(experiment == expected, "RECORDED_EXPERIMENT_EXACT_BINDING")
    return {"schema": "RECORDED_STALE_OLEAN_READONLY_RECHECK_V1", "experiment": experiment,
        "source_a_current": True, "source_b_current": False,
        "historical_a_b_a_reexecuted": False, "native_execution": False, "mathematical_acceptance": False}
