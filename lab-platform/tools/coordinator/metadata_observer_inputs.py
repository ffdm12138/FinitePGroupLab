"""Typed metadata-data capsule. No Job, DB mutation, parent L2 or acceptance.

The Main caller verifies a real fresh B2 native PASS before preparation. Before
execution this reader re-joins that exact ledger result and frozen publication.
All original parent inputs, the new output and the pinned reader TCB are held by
the existing native file guards. HEADER records retain their historical schema.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from contextlib import contextmanager
from types import SimpleNamespace

import artifact_header_inputs as headers
import negative_source_inputs as negative_inputs
import ancestor_query_contract as ancestor_query
import parent_delta_inputs as delta_inputs
import metadata_source as metadata
import build_input_manifest as inputs
import native_data_contracts as data_contracts
from native_data_contracts import (metadata_binding as binding, ancestor_binding,
    _typed_binding, _reference_fields, ancestor_reference_fields, metadata_task_binding as task_binding, ancestor_task_binding,
    _signed_task_binding, record_keys, input_profile_allows, subject_fields, recorded_binding,
    field, subject_keys, workspace_marker, recorded_recipe as _recorded_recipe_contract)
import leaf_command_profile as commands
import leaf_compilation_evidence as publication


TASK_SCHEMA = "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1"
INPUT_PROFILE = "OWNED_LEAN_METADATA_DATA_INPUTS_V1"
# A source-vector revision only; the supported data schemas and authority stay exact.
RECORD_INPUT_PROFILE = "OWNED_LEAN_BUILD_RECORD_INPUTS_V1"
PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V2"
JOURNAL_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V3"
NATIVE_READER_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V4"
OWNER_CODEC_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V5"
EXECUTION_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V6"
TYPED_PRODUCER_INPUT_PROFILE = data_contracts.TYPED_PRODUCER_INPUT_PROFILE
CURRENT_PRODUCER_INPUT_PROFILE = data_contracts.CURRENT_PRODUCER_INPUT_PROFILE
PRODUCER_INPUT_PROFILES = data_contracts.PRODUCER_INPUT_PROFILES
PRODUCER_SCHEMA = "MAIN_PUBLISHED_LEAF_METADATA_INPUT_V1"
PRODUCER_RECEIPT_SCHEMA = "MAIN_PUBLISHED_LEAF_METADATA_INPUT_V2"
PRODUCER_DATA_SCHEMA = "MAIN_PUBLISHED_LEAF_PRODUCER_EVIDENCE_DATA_V1"
PRODUCER_DATA_FIELDS = ("build", "main_pass", "observation", "basis_authority_event", "evidence_refs")
SELECTION_SCHEMA = "LEAN_BOUNDED_METADATA_DATA_SELECTION_V1"
OBSERVATION_SCHEMA = "LEAN_BOUNDED_METADATA_DATA_OBSERVATION_V1"
SCOPE = "METADATA_DATA_ONLY_NOT_PARENT_L2_OR_COMPILATION_CERTIFICATE"
RECIPE_SCHEMA = "LEAN_BOUNDED_METADATA_RECIPE_V1"
REFERENCE_FIELDS = ("basis", "query", "reader_toolchain", "reader_setup", "producer")
RECORD_KEYS = {"binding": "artifact_metadata_inputs", "recipe": "metadata_recipe",
               "workspace": "metadata_workspace", "observation": "metadata_data_observation"}
HEADER_KEYS = {"binding": "artifact_header_inputs", "recipe": "header_recipe",
               "workspace": "header_workspace", "observation": "header_data_observation"}

ANCESTOR_TASK_SCHEMA = "LEAN_ANCESTOR_DATA_TASK_INPUTS_V1"
ANCESTOR_ROOT_TASK_SCHEMA = "LEAN_ANCESTOR_DATA_TASK_INPUTS_V2"
ANCESTOR_TASK_SCHEMAS = frozenset({ANCESTOR_TASK_SCHEMA, ANCESTOR_ROOT_TASK_SCHEMA})
ANCESTOR_ROOT_SCOPE_SCHEMA = "MAIN_OBSERVED_ANCESTOR_ROOT_SCOPE_V1"
CROSS_MODULE_ANCESTOR_ROOT_SCOPE_SCHEMA = "MAIN_OBSERVED_CROSS_MODULE_ANCESTOR_ROOT_SCOPE_V2"
SEMANTIC_ANCESTOR_ROOT_SCOPE_SCHEMA = "MAIN_OBSERVED_COMPACT_SEMANTIC_ANCESTOR_ROOT_SCOPE_V1"
ANCESTOR_PHASE_SCHEMA = "LEAN_ANCESTOR_PHASE_CONTEXT_V1"
ANCESTOR_REFERENCE_FIELDS = (*REFERENCE_FIELDS, "phase_context")
ANCESTOR_ROOT_REFERENCE_FIELDS = (*ANCESTOR_REFERENCE_FIELDS, "root_scope")
ANCESTOR_KEYS = {"binding": "artifact_ancestor_inputs", "recipe": "ancestor_recipe",
                 "workspace": "ancestor_workspace", "observation": "ancestor_data_observation"}
ANCESTOR_SCOPE = "ANCESTOR_NATIVE_DATA_ONLY_REPLAY_AND_SEMANTICS_UNPAID"
ANCESTOR_SELECTION_SCHEMA = "LEAN_ANCESTOR_DATA_SELECTION_V1"
ANCESTOR_OBSERVATION_SCHEMA = "LEAN_ANCESTOR_DATA_OBSERVATION_V1"
ANCESTOR_RECIPE_SCHEMA = "LEAN_ANCESTOR_DATA_RECIPE_V1"
ANCESTOR_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V6"


def need(condition, reason):
    if not condition:
        raise ValueError("METADATA_OBSERVER_INPUTS:" + reason)

















# A distinct serialized family: historical native authority never means current reuse.
HISTORICAL_PRODUCER_SCHEMA = "MAIN_HISTORICAL_PUBLISHED_LEAF_METADATA_INPUT_V1"
HISTORICAL_PRODUCER_RECEIPT_SCHEMA = "MAIN_HISTORICAL_PUBLISHED_LEAF_METADATA_INPUT_V2"
HISTORICAL_PRODUCER_DATA_SCHEMA = "MAIN_HISTORICAL_PUBLISHED_LEAF_PRODUCER_EVIDENCE_DATA_V1"
HISTORICAL_PRODUCER_SCOPE = "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
_HISTORICAL_OBSERVATION_FIELDS = frozenset({
    "terminal", "inputs_current", "child_pid", "child_returncode",
    "historical_native_interval_verified", "evidence_scope",
    "current_build_reuse_qualified", "current_mathematical_inputs_verified",
    "mathematical_acceptance", "resource_quiescence_qualified",
    "controller_wait_observed", "metadata_path", "verified_metadata", "verified_stdout",
    "original_wait", "controller", "main_ack", "main_job_closure", "controller_wait",
    "resource_observation", "module_artifact_observation", "dependency_manifest",
    "dependency_manifest_scope",
})


def _historical_producer_shape(value):
    """Decode-only checks. Main/native/publication authority is paid separately."""
    need(type(value) is dict and set(value) == {
        "schema", "build", "main_pass", "observation", "subject", "certification_inputs",
        "basis_authority_event", "evidence_refs", "mathematical_acceptance"}
        and value["schema"] == HISTORICAL_PRODUCER_SCHEMA
        and value["mathematical_acceptance"] is False, "HISTORICAL_PRODUCER_SCHEMA")
    row, observed = value["build"], value["observation"]
    need(type(row) is dict and row.get("class") == "B2"
        and row.get("build_kind") == "LAKE_MODULE" and row.get("state") == "DONE"
        and type(row.get("exit_code")) is int and row["exit_code"] == 0,
        "HISTORICAL_B2_RESULT")
    need(type(observed) is dict and set(observed) == _HISTORICAL_OBSERVATION_FIELDS
        and observed["terminal"] is True and observed["inputs_current"] is False
        and type(observed["child_returncode"]) is int and observed["child_returncode"] == 0
        and type(observed["child_pid"]) is int and observed["child_pid"] > 0
        and observed["historical_native_interval_verified"] is True
        and observed["evidence_scope"] == HISTORICAL_PRODUCER_SCOPE
        and observed["current_build_reuse_qualified"] is False
        and observed["current_mathematical_inputs_verified"] is False
        and observed["mathematical_acceptance"] is False
        and observed["resource_quiescence_qualified"] is True
        and observed["controller_wait_observed"] is True
        and observed["dependency_manifest_scope"] ==
            "ORIGINAL_MAIN_EVENT_ONLY_NOT_CURRENT_CLOSURE", "HISTORICAL_PRODUCER_OBSERVATION")
    module = observed["module_artifact_observation"]
    need(type(module) is dict
        and (module.get("recipe"), module.get("origin_observation")) in publication.RECIPE_ORIGINS.items()
        and module.get("current") is True
        and module.get("source_artifact_assurance") == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"
        and module.get("mathematical_acceptance") is False, "HISTORICAL_SOURCE_BOUND_PUBLICATION")
    source = inputs.reference(module["source"])
    need(source["path"] == row["validated_target"].replace(".", "/") + ".lean"
        and source["sha256"] == row["source_fingerprint"], "HISTORICAL_PRODUCER_SOURCE_IDENTITY")
    inputs.task_binding(value["certification_inputs"])
    need(module["recipe"] == (commands.RECOMPILE_SCHEMA
        if value["certification_inputs"]["schema"] == inputs.RECOMPILE_TASK_SCHEMA else commands.SCHEMA),
        "HISTORICAL_PRODUCER_RECIPE_BINDING")
    refs = value["evidence_refs"]
    need(type(refs) is list and 0 < len(refs) <= 1024, "HISTORICAL_PRODUCER_EVIDENCE_REFS")
    for ref in refs:
        inputs.reference(ref)
    need(len({ref["path"] for ref in refs}) == len(refs), "HISTORICAL_PRODUCER_EVIDENCE_ALIAS")
    return value


def _historical_producer_value(root, reference, raw):
    """Read the distinct bounded receipt/data format, without minting authority."""
    receipt = inputs.strict_json(raw)
    need(len(raw) < 30000, "HISTORICAL_PRODUCER_RECEIPT_SIZE")
    need(type(receipt) is dict and set(receipt) == {
        "schema", "producer_build_id", "producer_task_id", "subject",
        "certification_inputs", "producer_data", "mathematical_acceptance"}
        and receipt["schema"] == HISTORICAL_PRODUCER_RECEIPT_SCHEMA
        and receipt["mathematical_acceptance"] is False, "HISTORICAL_PRODUCER_RECEIPT_SCHEMA")
    data_ref = inputs.reference(receipt["producer_data"])
    need(0 < data_ref["bytes"] <= inputs.MAX_MANIFEST_BYTES
        and data_ref["path"] != reference["path"], "HISTORICAL_PRODUCER_DATA_REFERENCE")
    data = inputs.strict_json(inputs.read_bound(root, data_ref))
    need(type(data) is dict and set(data) == {"schema", *PRODUCER_DATA_FIELDS}
        and data["schema"] == HISTORICAL_PRODUCER_DATA_SCHEMA, "HISTORICAL_PRODUCER_DATA_SCHEMA")
    row = data["build"]
    need(type(row) is dict and type(receipt["producer_build_id"]) is str
        and type(receipt["producer_task_id"]) is str
        and row.get("build_id") == receipt["producer_build_id"]
        and row.get("task_id") == receipt["producer_task_id"], "HISTORICAL_PRODUCER_DATA_IDENTITY")
    value = {"schema": HISTORICAL_PRODUCER_SCHEMA,
        **{key: data[key] for key in PRODUCER_DATA_FIELDS},
        "subject": receipt["subject"], "certification_inputs": receipt["certification_inputs"],
        "mathematical_acceptance": False}
    return _historical_producer_shape(value), [data_ref]


def _historical_published_producer(root, conn, build_id):
    """Rebuild only from real B2 Main/native/task/basis/publication authority.

    No supplied observation, qualification flag or closure cache is accepted.
    The dependency summary remains the original Main-event record, not a fresh
    content check. Native metadata planning/guards still owe their full closure.
    """
    import certification_task_contract as contracts
    import owned_native_evidence as native
    # This reader only issues SELECT. The caller may own a Main write transaction;
    # do not require or change the connection's query_only setting.
    root = inputs.plain(root)
    row, evidence, passed, raw_metadata = native.read_main_interval(
        root, conn, build_id, "B2", "LAKE_MODULE")
    need(evidence.get("inputs_current") is False
        and evidence.get("historical_native_interval_verified") is True
        and evidence.get("evidence_scope") == HISTORICAL_PRODUCER_SCOPE
        and evidence.get("mathematical_acceptance") is False,
        "HISTORICAL_NATIVE_SCOPE")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(task is not None, "HISTORICAL_REAL_LEAF_TASK")
    card = inputs.strict_json(task["jsonl_raw"].encode())
    parsed = contracts.parse_task(card)
    cert = parsed["input_binding"]
    need(parsed["kind"] == "LEAF" and parsed["build_target"] == row["validated_target"]
        and parsed["source"]["sha256"] == row["source_fingerprint"]
        and cert == evidence["certification"]
        and card.get("certification_inputs") == cert
        and card.get("certification_subject") == parsed["subject"], "HISTORICAL_EXACT_LEAF_TASK")
    authority = {"main_ack": evidence["ack_ref"], "main_closure": evidence["closure_ref"],
                 "controller_wait": evidence["controller_wait_ref"]}
    module = publication.validate_recorded(root, evidence["job"], evidence["subject"]["module_before"],
        raw_metadata["module_artifacts"], raw_metadata["subject_sha256"],
        evidence["wait_ref"], 0, authority=authority)
    payload = inputs.strict_json(passed["payload"].encode())
    need(module == payload.get("ordinary_module_artifact_observation")
        and module["publication"] == evidence["controller"]["leaf_publication"],
        "HISTORICAL_MAIN_PUBLICATION_JOIN")
    event = conn.execute("SELECT * FROM events WHERE event_id=?",
                         (cert["basis_authority"]["event_id"],)).fetchone()
    need(event is not None, "HISTORICAL_PARENT_AUTHORITY")
    parent_authority = inputs.authority_event(dict(event), cert["basis_authority"])
    parent_refs = inputs.validate_authority(root, parent_authority, build_kind="LAKE_MODULE",
        target=row["validated_target"], basis_reference=cert["basis"])
    output = publication.read_record(root, module["binding"])
    need(output["profile"].get("publication_policy") == cert.get("publication_policy"),
        "HISTORICAL_PUBLICATION_POLICY")
    observed = {
        "terminal": True, "inputs_current": False, "child_pid": evidence["child_pid"],
        "child_returncode": 0, "historical_native_interval_verified": True,
        "evidence_scope": HISTORICAL_PRODUCER_SCOPE, "current_build_reuse_qualified": False,
        "current_mathematical_inputs_verified": False, "mathematical_acceptance": False,
        "resource_quiescence_qualified": True, "controller_wait_observed": True,
        "metadata_path": evidence["metadata_path"], "verified_metadata": evidence["verified_metadata"],
        "verified_stdout": evidence["verified_stdout"], "original_wait": evidence["wait_ref"],
        "controller": evidence["controller_ref"], "main_ack": evidence["ack_ref"],
        "main_job_closure": evidence["closure_ref"], "controller_wait": evidence["controller_wait_ref"],
        "resource_observation": evidence["resource_observation"],
        "module_artifact_observation": module, "dependency_manifest": payload.get("dependency_manifest"),
        "dependency_manifest_scope": "ORIGINAL_MAIN_EVENT_ONLY_NOT_CURRENT_CLOSURE",
    }
    refs = [*(observed[k] for k in ("original_wait", "controller", "main_ack", "main_job_closure",
        "controller_wait", "verified_metadata", "verified_stdout")),
        *(module[k] for k in ("source", "before", "binding", "publication", "setup_snapshot")),
        output["source_snapshot"], *output["outputs"].values(),
        *(item["binding"] for item in module["outputs"].values()),
        *(cert[k] for k in ("manifest", "basis", "setup")),
        *inputs.publication_references(cert), *parent_refs, parsed["subject"]["frozen_statement"]]
    distinct = {}
    for ref in refs:
        inputs.reference(ref)
        need(ref["path"] not in distinct or distinct[ref["path"]] == ref,
             "HISTORICAL_CONFLICTING_EVIDENCE")
        distinct[ref["path"]] = ref
    value = {"schema": HISTORICAL_PRODUCER_SCHEMA, "build": row, "main_pass": passed,
        "observation": observed, "subject": parsed["subject"], "certification_inputs": cert,
        "basis_authority_event": dict(event),
        "evidence_refs": [distinct[p] for p in sorted(distinct)], "mathematical_acceptance": False}
    _historical_producer_shape(value)
    for ref in value["evidence_refs"]:
        inputs.read_bound(root, ref)
    _publication(root, value)
    return value


def _validate_historical_producer_ledger(conn, root, value):
    _historical_producer_shape(value)
    actual = _historical_published_producer(root, conn, value["build"]["build_id"])
    need(actual == value, "HISTORICAL_PRODUCER_RECONSTRUCTION_MISMATCH")
    return value


def producer_value(root, reference):
    return _producer_value(root, reference)[0]


def _producer_value(root, reference):
    """Decode bound data, then apply the same original producer predicates."""
    raw = inputs.read_bound(root, reference)
    value, data_refs = inputs.strict_json(raw), []
    if type(value) is dict and value.get("schema") == HISTORICAL_PRODUCER_RECEIPT_SCHEMA:
        return _historical_producer_value(root, reference, raw)
    if type(value) is dict and value.get("schema") == PRODUCER_RECEIPT_SCHEMA:
        need(len(raw) < 30000, "PRODUCER_RECEIPT_SIZE")
        need(set(value) == {"schema", "producer_build_id", "producer_task_id", "subject",
             "certification_inputs", "producer_data", "mathematical_acceptance"}
             and value["mathematical_acceptance"] is False, "PRODUCER_RECEIPT_SCHEMA")
        data_ref = inputs.reference(value["producer_data"])
        need(0 < data_ref["bytes"] <= inputs.MAX_MANIFEST_BYTES, "PRODUCER_DATA_SIZE")
        need(data_ref["path"] != reference["path"], "PRODUCER_DATA_ALIAS")
        data = inputs.strict_json(inputs.read_bound(root, data_ref))
        need(type(data) is dict and set(data) == {"schema", *PRODUCER_DATA_FIELDS}
             and data["schema"] == PRODUCER_DATA_SCHEMA, "PRODUCER_DATA_SCHEMA")
        row = data["build"]
        need(type(row) is dict and type(value["producer_build_id"]) is str
             and type(value["producer_task_id"]) is str
             and row.get("build_id") == value["producer_build_id"]
             and row.get("task_id") == value["producer_task_id"], "PRODUCER_DATA_IDENTITY")
        value = {"schema": PRODUCER_SCHEMA, **{key: data[key] for key in PRODUCER_DATA_FIELDS},
            "subject": value["subject"], "certification_inputs": value["certification_inputs"],
            "mathematical_acceptance": False}
        data_refs = [data_ref]
    need(type(value) is dict and set(value) == {"schema", "build", "main_pass", "observation", "subject",
         "certification_inputs", "basis_authority_event", "evidence_refs", "mathematical_acceptance"}
         and value["schema"] == PRODUCER_SCHEMA and value["mathematical_acceptance"] is False, "PRODUCER_SCHEMA")
    row, observed = value["build"], value["observation"]
    need(type(row) is dict and row.get("class") == "B2" and row.get("build_kind") == "LAKE_MODULE"
         and row.get("state") == "DONE" and type(row.get("exit_code")) is int and row["exit_code"] == 0,
         "FRESH_B2_RESULT")
    need(type(observed) is dict and observed.get("terminal") is True
         and observed.get("inputs_current") is True and observed.get("child_returncode") == 0, "PRODUCER_OBSERVATION")
    module = observed.get("module_artifact_observation")
    need(type(module) is dict and (module.get("recipe"), module.get("origin_observation"))
         in publication.RECIPE_ORIGINS.items() and module.get("current") is True
         and module.get("source_artifact_assurance") == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"
         and module.get("mathematical_acceptance") is False, "FRESH_SOURCE_BOUND_PUBLICATION")
    source = module["source"]
    inputs.reference(source)
    need(source["path"] == row["validated_target"].replace(".", "/") + ".lean"
         and source["sha256"] == row["source_fingerprint"], "PRODUCER_SOURCE_IDENTITY")
    inputs.task_binding(value["certification_inputs"])
    need(module["recipe"] == (commands.RECOMPILE_SCHEMA
         if value["certification_inputs"]["schema"] == inputs.RECOMPILE_TASK_SCHEMA else commands.SCHEMA),
         "PRODUCER_PUBLICATION_RECIPE_BINDING")
    refs = value["evidence_refs"]
    need(type(refs) is list and 0 < len(refs) <= 1024, "PRODUCER_EVIDENCE_REFS")
    for ref in refs:
        inputs.reference(ref)
    need(len({ref["path"] for ref in refs}) == len(refs), "PRODUCER_EVIDENCE_ALIAS")
    return value, data_refs


def validate_producer_ledger(conn, root, value):
    """Join a supplied frozen snapshot to actual read-only Main rows, not a bool."""
    if type(value) is dict and value.get("schema") == HISTORICAL_PRODUCER_SCHEMA:
        return _validate_historical_producer_ledger(conn, root, value)
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (value["build"]["build_id"],)).fetchone()
    need(row is not None and dict(row) == value["build"], "REAL_PRODUCER_BUILD_CHANGED")
    task = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    card = inputs.strict_json(task["jsonl_raw"].encode()) if task is not None else {}
    need(card.get("certification_inputs") == value["certification_inputs"]
         and card.get("certification_subject") == value["subject"], "REAL_LEAF_SUBJECT_AND_INPUTS")
    passed = value["main_pass"]
    event = conn.execute("SELECT * FROM events WHERE event_id=?", (passed["event_id"],)).fetchone()
    need(event is not None and dict(event) == passed and event["agent"] == "main"
         and event["event_type"] == "BUILD_PASS" and event["build_id"] == row["build_id"], "REAL_MAIN_PRODUCER_PASS")
    latest = None
    for candidate in conn.execute("SELECT * FROM events WHERE build_id=? "
            "AND event_type IN ('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (row["build_id"],)):
        if candidate["event_type"] != "PROGRESS" or inputs.strict_json(candidate["payload"].encode()).get("kind") == "BUILD_RESULT_UNQUALIFIED":
            latest = candidate
            break
    need(latest is not None and dict(latest) == passed, "SUPERSEDED_PRODUCER_PASS")
    payload = inputs.strict_json(passed["payload"].encode())
    observed = value["observation"]
    need(payload.get("ordinary_module_artifact_observation") == observed["module_artifact_observation"]
         and payload.get("dependency_manifest") == observed.get("dependency_manifest")
         and payload.get("strict_inputs_current") is True and payload.get("resource_quiescence_qualified") is True,
         "MAIN_PRODUCER_NATIVE_JOIN")
    for key in ("verified_metadata", "verified_stdout"):
        need(key in observed and payload.get(key) == observed[key]
             and observed[key] in value["evidence_refs"], "VERIFIED_PRODUCER_RAW_REFERENCE")
    for key, field in (("original_wait", "ordinary_lean_original_wait"), ("controller", "ordinary_lean_controller"),
                       ("main_ack", "owned_job_main_ack"), ("main_job_closure", "owned_job_main_closure")):
        need(payload.get(field) == observed[key] and observed[key] in value["evidence_refs"], "PRODUCER_NATIVE_REF_JOIN")
    cert = value["certification_inputs"]
    authority_row = conn.execute("SELECT * FROM events WHERE event_id=?", (cert["basis_authority"]["event_id"],)).fetchone()
    need(authority_row is not None and dict(authority_row) == value["basis_authority_event"], "REAL_PARENT_BASIS_EVENT")
    authority = inputs.authority_event(dict(authority_row), cert["basis_authority"])
    refs = inputs.validate_authority(root, authority, build_kind="LAKE_MODULE", target=row["validated_target"],
                                    basis_reference=cert["basis"])
    need(all(ref in value["evidence_refs"] for ref in refs), "PARENT_AUTHORITY_INPUT_OMISSION")
    return value


def read_producer_snapshot(root, conn, relative, build_id):
    """Authenticate one frozen producer through the existing ledger/publication readers."""
    producer, reference = _read_producer_snapshot_evidence(root, conn, relative, build_id)
    _publication(root, producer)
    return producer, reference


def _read_producer_snapshot_evidence(root, conn, relative, build_id):
    """Read exact Main/raw bindings; publication remains an explicit obligation.

    The public reader pays it above. Preparation pays it in _derive_basis before
    issuing its admission/package. This helper does not cache a qualification,
    and its returned historical producer is not current mathematical evidence.
    """
    inputs.relative(relative)
    reference = inputs.root_reference(root, Path(root) / relative)
    need(0 < reference["bytes"] <= inputs.MAX_MANIFEST_BYTES, "INPUT_SIZE")
    producer = producer_value(root, reference)
    need(producer["build"]["build_id"] == build_id, "PRODUCER_SNAPSHOT_BUILD_ID")
    validate_producer_ledger(conn, root, producer)
    for ref in producer["evidence_refs"]:
        inputs.read_bound(root, ref)
    observed = producer["observation"]
    metadata_value = inputs.strict_json(inputs.read_bound(root, observed["verified_metadata"]))
    need(type(metadata_value) is dict
         and observed["metadata_path"] == observed["verified_metadata"]["path"]
         and metadata_value["stdout"] == observed["verified_stdout"], "NATIVE_STDOUT_BINDING")
    return producer, reference


def producer_engineering_unpaid(root, producer):
    """Read the authenticated producer's actual governance-reference closure.

    Callers still authenticate the Main ledger/native chain independently. This
    function cannot authorize that chain, and no new observer pays an old write.
    Only this build's referenced governance JSON is followed, never a directory
    scan, a dependency manifest, or a current Python-source qualification.
    """
    observed = producer["observation"]
    payload = inputs.strict_json(producer["main_pass"]["payload"].encode())
    resource = payload.get("resource_observation")
    need(type(resource) is dict and resource == observed.get("resource_observation"),
         "MAIN_PRODUCER_RESOURCE_JOIN")
    reference = inputs.reference(resource.get("binding"))
    metadata_value = inputs.strict_json(inputs.read_bound(root, observed["verified_metadata"]))
    need(type(metadata_value) is dict and type(metadata_value.get("owned_job")) is dict
         and metadata_value["owned_job"].get("resources") == reference
         and reference["path"] == ".coord/build_exit/" + producer["build"]["build_id"] + ".resources.json",
         "PRODUCER_RESOURCE_METADATA_BINDING")
    build_id = producer["build"]["build_id"]
    controller_ref = inputs.reference(payload.get("ordinary_lean_controller"))
    need(payload.get("verified_metadata") == observed["verified_metadata"]
         and controller_ref == observed.get("controller")
         and controller_ref["path"] == ".coord/build_exit/" + build_id + ".ordinary.controller.json",
         "PRODUCER_CONTROLLER_MAIN_BINDING")
    controller = inputs.strict_json(inputs.read_bound(root, controller_ref))
    job = controller.get("job") if type(controller) is dict else None
    need(type(job) is dict and controller.get("schema") == "ORDINARY_LEAN_CONTROLLER_RESULT_V3"
         and all(job.get(key) == producer["build"].get(key) for key in
                 ("build_id", "task_id", "run_id", "worker_id", "lease_id", "source_fingerprint")),
         "PRODUCER_CONTROLLER_JOB_BINDING")
    terminal_ref = inputs.reference(controller.get("resource_terminal"))
    need(terminal_ref["path"] == ".coord/build_exit/" + build_id + ".owned.main.resource.terminal.json",
         "PRODUCER_MAIN_RESOURCE_TERMINAL_PATH")
    terminal = inputs.strict_json(inputs.read_bound(root, terminal_ref))
    need(type(terminal) is dict and terminal.get("schema") == "OWNED_JOB_MAIN_RESOURCE_TERMINAL_V1"
         and terminal.get("job") == job and terminal.get("context") == controller.get("context")
         and terminal.get("inputs_after") == controller.get("inputs_after")
         and terminal.get("proof_kind") == "NONE" and terminal.get("mathematical_pass") is False,
         "PRODUCER_MAIN_RESOURCE_TERMINAL_BINDING")
    prefix = ".coord/build_exit/" + build_id + "."
    found, pending = {}, []
    def collect(value):
        if type(value) is dict:
            if set(value) == {"path", "bytes", "sha256"}:
                path = value["path"]
                if type(path) is str and path.startswith(prefix) and path.endswith(".json"):
                    ref = inputs.reference(value)
                    previous = found.get(ref["path"])
                    need(previous is None or previous == ref, "CONFLICTING_PRODUCER_GOVERNANCE_REFERENCE")
                    if previous is None:
                        found[ref["path"]] = ref
                        pending.append(ref)
            else:
                for child in value.values():
                    collect(child)
        elif type(value) is list:
            for child in value:
                collect(child)
    seeded = {observed["verified_metadata"]["path"]: metadata_value,
              controller_ref["path"]: controller, terminal_ref["path"]: terminal}
    collect(payload)
    collect(terminal_ref)
    while pending:
        ref = pending.pop()
        value = seeded.get(ref["path"])
        if value is None:
            value = inputs.strict_json(inputs.read_bound(root, ref))
        need(type(value) is dict, "PRODUCER_GOVERNANCE_JSON_OBJECT")
        collect(value)
    limit = 30000
    reasons = {reference["path"]: "HISTORICAL_PRODUCER_RESOURCE_RECEIPT_OVERSIZE",
               terminal_ref["path"]: "HISTORICAL_PRODUCER_MAIN_RESOURCE_TERMINAL_OVERSIZE"}
    return [{"kind": "ENGINEERING_ERROR", "status": "UNPAID",
        "reason": reasons.get(ref["path"], "HISTORICAL_PRODUCER_GOVERNANCE_RECEIPT_OVERSIZE"), "receipt": ref,
        "limit_bytes_exclusive": limit}
        for ref in (found[path] for path in sorted(found)) if ref["bytes"] >= limit]


def verify_recorded_metadata_inputs(root, row, evidence):
    """Recheck actual mathematical inputs for an authenticated past observation.

    This function grants no Main/native authority. Its caller must independently
    authenticate the original Job, waits, ACK, resource chain and Main PASS.
    Python consumer revisions are not current-build reuse: the fixed Lean source,
    query, statement, producer, toolchain and full selected input closure remain
    bound and are rederived/hashed by the normal metadata input reader.
    """
    value = binding(evidence["header_data"])
    need(row["class"] == "B1" and row["build_kind"] == "LEAN_FILE"
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0,
         "HISTORICAL_METADATA_B1_ONLY")
    original, controller = evidence["metadata"], evidence["controller"]
    subject = original["subject"]
    retained = subject["inputs_before"]
    by_path = {ref["path"]: ref for ref in retained}
    paths = {"lean-toolchain", "lake-manifest.json", "lakefile.toml", row["validated_target"]}
    need(len(by_path) == len(retained) and paths <= set(by_path)
         and by_path[row["validated_target"]]["sha256"] == row["source_fingerprint"],
         "HISTORICAL_METADATA_MATHEMATICAL_VECTOR")
    for name in sorted(paths):
        inputs.read_bound(root, by_path[name])
    # Keep this call's own resolved objects live through every full content
    # hash, original recipe/summary join and final evidence reread. No earlier
    # call or caller-supplied selection can enter this retained lifetime.
    with inputs.planning_paths._reading_scope():
        selected = _plan(root, binding_value=value, build_kind=row["build_kind"],
            target=row["validated_target"], source_fingerprint=row["source_fingerprint"])
        entries = list(zip(selected["paths"], selected["files"], strict=True))
        recipe = field(subject, value, "recipe")
        # The selection is created here, not supplied by a caller. The same exact
        # per-call entries receive one complete SHA pass; there is no cache and no
        # need to rebuild the same selected tree through public verify_files.
        for path, ref in entries:
            need(inputs.read_file(path)[1] == {k: ref[k] for k in ("bytes", "sha256")}, "INPUT_CONTENT_CHANGED")
        summary = _observation_summary(root, selected, recipe=recipe)
        key = record_keys(value)["observation"]
        need(summary == original[key] == controller[key]
             and summary["binding"] == value
             and summary["source"] == by_path[row["validated_target"]]
             and summary["current"] is True and summary["native_input_interval_qualified"] is False
             and summary["parent_l2_qualified"] is False
             and summary["compilation_closure_qualified"] is False
             and summary["mathematical_acceptance"] is False,
             "HISTORICAL_METADATA_ORIGINAL_INPUT_INTERVAL")
        marker = field(subject, value, "workspace")
        need(inputs.read_bound(root, marker, limit=4096) == inputs.canonical(workspace_marker(value, recipe)),
             "HISTORICAL_METADATA_WORKSPACE_BINDING")
        # The plan can be expensive; finish by rechecking the original native
        # evidence identities, not by trusting an earlier file-age observation.
        for ref in evidence["checked"]:
            inputs.read_bound(root, ref)
    return summary


def _publication(root, producer):
    observed = producer["observation"]
    module = observed["module_artifact_observation"]
    record = publication.read_record(root, module["publication"])
    result = publication.validate_recorded(root, record["job"], module["before"], module["binding"],
        record["subject_sha256"], observed["original_wait"], 0, authority=record["authority"])
    need(result == module and result["current"] is True, "PUBLISHED_LEAF_CHANGED")
    need(record["job"]["build_id"] == producer["build"]["build_id"], "PUBLICATION_BUILD_ID")
    output = publication.read_record(root, module["binding"])
    need(output["profile"].get("publication_policy") ==
         producer["certification_inputs"].get("publication_policy"), "SIGNED_PUBLICATION_POLICY_CHANGED")
    required = [*(module[k] for k in ("source", "before", "binding", "publication", "setup_snapshot")),
                output["source_snapshot"], *output["outputs"].values(),
                *(item["binding"] for item in module["outputs"].values()),
                *(producer["certification_inputs"][k] for k in ("manifest", "basis", "setup")),
                producer["subject"]["frozen_statement"]]
    required.extend(inputs.publication_references(producer["certification_inputs"]))
    need(all(ref in producer["evidence_refs"] for ref in required), "PUBLICATION_EVIDENCE_NOT_HELD")
    return module, record


def derive_basis(root, *, producer_reference, reader_toolchain_reference):
    """Compose data selection from a real source-bound new output and old parent graph.

    Ledger authentication is performed by the Main caller, not by this function.
    No artifact is recompiled or read merely to invent mathematical lineage.
    """
    with inputs.planning_paths._planning_scope():
        context = headers._reader_context(root, reader_toolchain_reference)
        return _derive_basis(root, producer_reference=producer_reference,
                             reader_toolchain_reference=reader_toolchain_reference, context=context)


def _derive_basis(root, *, producer_reference, reader_toolchain_reference, context):
    producer = producer_value(root, producer_reference)
    parent = headers._basis(root, {"basis": producer["certification_inputs"]["basis"]})
    reader, pinned = headers._reader_context_values(root, reader_toolchain_reference, context)
    need(parent["toolchain"] == reader["toolchain"], "READER_PARENT_TOOLCHAIN")
    module, _record = _publication(root, producer)
    source_raw = inputs.read_bound(root, module["source"], limit=inputs.MAX_SOURCE_BYTES)
    target = producer["build"]["validated_target"]
    refs = {ref["path"]: ref for ref in reader["files"]}
    packages = inputs._packages(root)
    selected, pending = {}, [target, "Lean", "Init"]
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        need(len(selected) < inputs.MAX_MODULES, "MODULE_LIMIT")
        if name == target:
            record = {"source": {"location": "repository", **module["source"]},
                "imports": inputs._imports(source_raw.decode("utf-8-sig")),
                "artifacts": [{"location": "repository", **module["outputs"][part]["binding"]}
                              for part in inputs.PARTS if part in module["outputs"]]}
        elif name in parent["modules"]:
            record = parent["modules"][name]
        else:
            source, parts, observed, imports = headers._context_module_observation(
                root, pinned, packages, name, context=context)
            need(source.is_relative_to(pinned) and all(p.is_relative_to(pinned) for p in parts), "UNPAID_EXTRA_REPOSITORY_MODULE")
            paths = [source.relative_to(pinned).as_posix(), *(p.relative_to(pinned).as_posix() for p in parts)]
            need(all(path in refs for path in paths), "READER_INPUT_OMISSION")
            need(observed == {key: refs[paths[0]][key] for key in ("bytes", "sha256")}, "READER_SOURCE_CHANGED")
            record = {"source": refs[paths[0]], "imports": inputs._checked_imports(imports),
                      "artifacts": [refs[path] for path in paths[1:]]}
        selected[name] = record
        pending.extend(record["imports"])
    need(set(parent["modules"]) <= set(selected), "PARENT_CLOSURE_NOT_CONSUMED")
    return {**parent, "modules": {name: selected[name] for name in sorted(selected)}}


def reader_setup(root, *, basis_reference, reader_toolchain_reference):
    with inputs.planning_paths._planning_scope():
        context = headers._reader_context(root, reader_toolchain_reference)
        return _reader_setup_from_context(root, basis_reference=basis_reference,
            reader_toolchain_reference=reader_toolchain_reference, context=context)


def _reader_setup_from_context(root, *, basis_reference, reader_toolchain_reference, context,
                               module_paths=None):
    reader, pinned = headers._reader_context_values(root, reader_toolchain_reference, context)
    setup = headers._reader_setup(reader, pinned)
    if module_paths is None:
        basis = headers._basis(root, {"basis": basis_reference})
        module_paths = {name: [inputs.resolve_file(root, pinned, ref) for ref in record["artifacts"]]
                        for name, record in basis["modules"].items()}
    return _merge_reader_setup(setup, module_paths)


def _merge_reader_setup(setup, module_paths):
    """Assemble explicit artifact names; caller owns provenance/currentness."""
    for name, paths in module_paths.items():
        leaf_offset = len(name.rpartition(".")[-1]) + 1
        by_part = {path.name[leaf_offset:]: str(path) for path in paths}
        need(set(by_part) in ({"olean"}, set(inputs.PARTS)), "MODULE_PARTS")
        group = [[by_part[p] for p in parts if p in by_part]
                 for parts in (("olean", "olean.server", "olean.private"), ("ir.sig", "ir"))]
        need(name not in setup["importArts"] or setup["importArts"][name] == group, "READER_ARTIFACT_CONFLICT")
        setup["importArts"][name] = group
    return setup


def _reader_refs(root, value, source):
    context = headers._reader_context(root, value["reader_toolchain"])
    return _reader_refs_from_context(root, value, source, context)


def _reader_refs_from_context(root, value, source, context, *, prepared_setup=None):
    reader, pinned = headers._reader_context_values(root, value["reader_toolchain"], context)
    setup = (prepared_setup if prepared_setup is not None else
        _reader_setup_from_context(root, basis_reference=value["basis"],
            reader_toolchain_reference=value["reader_toolchain"], context=context))
    need(inputs.read_bound(root, value["reader_setup"]) == inputs.canonical(setup), "EXPLICIT_METADATA_SETUP")
    refs = [*reader["files"], *({"location": "repository", **ref} for ref in
        (reader["pin"], value["reader_toolchain"], value["reader_setup"], source))]
    return inputs._ordered(refs), pinned


def ancestor_query_from_context(root, *, producer, setup, reader_reference, context, limits,
                               root_scope=None):
    """The original explicit setup map plus the complete pinned core inventory.

    The reader context has already proved every pinned module/part path. No
    caller artifact map, filesystem age, or alternative search path is used.
    This is the V3 encoding of query_from_setup's non-server artifact rules.
    """
    reader, pinned = headers._reader_context_values(root, reader_reference, context)
    return _ancestor_query_data(root, producer, setup, reader, pinned, limits, root_scope)


def _ancestor_query_data(root, producer, setup, reader, pinned, limits, root_scope=None):
    """Encode one supplied explicit map; no current-input or native authority."""
    parts = {name: list(groups[0]) for name, groups in setup["importArts"].items() if groups[0]}
    for name, available in reader["modules"].items():
        base = str(pinned / "lib/lean" / (name.replace(".", "/") + ".olean"))
        selected = [base]
        if "olean.private" in available:
            need("olean.server" in available, "CORE_PRIVATE_WITHOUT_SERVER")
            selected.extend([base + ".server", base + ".private"])
        # query_from_setup replaces the sysroot entries with exactly these
        # parts; a .server without .private is not read in non-server mode.
        parts[name] = selected
    target = producer["build"]["validated_target"]
    need(target in parts and target not in reader["modules"], "ANCESTOR_TARGET_MODULE")
    roots = (read_any_ancestor_root_scope(root, root_scope, producer=producer)[0]["roots"]
             if root_scope is not None else sorted(producer["subject"]["fqns"]))
    query = {"schema": ancestor_query.QUERY_SCHEMA, "mode": "DISCOVER",
        "requested_roots": roots, "target_modules": [target],
        "limits": ancestor_query.limits_checked(limits),
        "import_artifacts": [{"module": name, "olean_parts": parts[name]} for name in sorted(parts)],
        "expected_closure_sha256": None, "before_snapshot_sha256": None}
    return ancestor_query.query_with_compact_wire(ancestor_query.query_with_chunked_encoding(query))


def _main_ref(reference):
    inputs.reference(reference)
    path = inputs.relative(reference["path"])
    need(path.startswith("work/session/") and "/main/" in path
         and len(path.split("/main/", 1)[0].split("/")) == 3, "ANCESTOR_MAIN_PROTECTED_REFERENCE")
    return reference


def read_ancestor_root_scope(root, reference, *, producer):
    """Read bound selection data, not a successful observer or a certificate.

    Main reconstructs this object through its real qualified observer reader at
    preparation and consumption. The native ledger join below is separate.
    """
    raw = inputs.read_bound(root, _main_ref(reference), limit=29999)
    value = inputs.strict_json(raw)
    fields = {"schema", "subject", "producer", "observer_package", "observer_build_id",
              "observer_main_pass", "observer_query", "observer_source", "observer_stdout",
              "observer_metadata", "roots", "declaration_graph_sha256", "semantic_segment_sha256"}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == ANCESTOR_ROOT_SCOPE_SCHEMA and raw == inputs.canonical(value),
         "ANCESTOR_ROOT_SCOPE_FIELDS")
    need(value["subject"] == producer["subject"]
         and producer_value(root, value["producer"]) == producer, "ANCESTOR_ROOT_PRODUCER")
    refs = [reference]
    for key in ("producer", "observer_package", "observer_query", "observer_source",
                "observer_stdout", "observer_metadata"):
        inputs.reference(value[key])
        refs.append(value[key])
    bid, event = value["observer_build_id"], value["observer_main_pass"]
    need(type(bid) is str and bid.startswith("B-") and not any(c in bid for c in "/\\\r\n"),
         "ANCESTOR_ROOT_OBSERVER_ID")
    need(type(event) is dict and set(event) == {"event_id", "row_sha256"}
         and type(event["event_id"]) is int and event["event_id"] > 0,
         "ANCESTOR_ROOT_MAIN_ID")
    for sha in (event["row_sha256"], value["declaration_graph_sha256"], value["semantic_segment_sha256"]):
        need(type(sha) is str and inputs.SHA.fullmatch(sha), "ANCESTOR_ROOT_DIGEST")
    need(value["observer_stdout"]["path"] == ".coord/build_exit/" + bid + ".stdout"
         and value["observer_metadata"]["path"] == ".coord/build_exit/" + bid + ".metadata.json",
         "ANCESTOR_ROOT_NATIVE_PATHS")
    package = inputs.strict_json(inputs.read_bound(root, value["observer_package"], limit=29999))
    need(type(package) is dict and set(package) == {"schema", "task_id", "binding", "source", "subject",
         "producer_build_id", "admission", "mathematical_acceptance"}
         and package["schema"] == "LEAN_METADATA_OBSERVER_PREPARATION_V1"
         and package["mathematical_acceptance"] is False, "ANCESTOR_ROOT_OBSERVER_PACKAGE")
    original = binding(package["binding"])
    need(package["subject"] == value["subject"] and original["producer"] == value["producer"]
         and package["producer_build_id"] == producer["build"]["build_id"]
         and package["source"] == value["observer_source"]
         and original["query"] == value["observer_query"], "ANCESTOR_ROOT_OBSERVER_BINDING")
    inputs.reference(package["admission"])
    refs.append(package["admission"])
    qraw = inputs.read_bound(root, value["observer_query"])
    query = metadata.checked_query(inputs.strict_json(qraw))
    need(qraw == inputs.canonical(query) and query["schema"] in metadata.COMPANION_QUERY_SCHEMAS
         and query["target_module"] == producer["build"]["validated_target"]
         and query["fqns"] == sorted(producer["subject"]["fqns"]), "ANCESTOR_ROOT_OBSERVER_QUERY")
    need(value["roots"] == query["semantic_inspection"]["exports"]
         and set(query["fqns"]) < set(value["roots"]), "ANCESTOR_ROOT_EXACT_EXPORTS")
    refs.extend(original[key] for key in REFERENCE_FIELDS)
    return value, package, inputs._ordered([{"location": "repository", **ref} for ref in refs])


def cross_module_ancestor_root_selection(query, parsed):
    """Select only actual native semantic exports and their observed origins."""
    need(query["schema"] == metadata.FULL_SCOPE_COMPANION_QUERY_SCHEMA,
         "CROSS_ANCESTOR_QUALIFIED_COMPANION_REQUIRED")
    actual = parsed.get("semantic_inspection")
    need(type(actual) is dict and type(actual.get("header")) is dict
         and type(actual.get("declarations")) is dict and type(actual.get("modules")) is dict,
         "CROSS_ANCESTOR_ACTUAL_EXPORTS_REQUIRED")
    item = query["semantic_inspection"]
    roots, scope = actual["header"].get("exports"), actual["header"].get("scope_modules")
    need(type(roots) is list and roots == sorted(set(roots))
         and roots == item["exports"] and set(query["fqns"]) < set(roots)
         and type(scope) is list and scope == sorted(set(scope))
         and scope == item["scope_modules"] and set(actual["modules"]) == set(scope),
         "CROSS_ANCESTOR_EXACT_EXPORTED_SCOPE")
    declarations = actual["declarations"]
    need(all(name in declarations and type(declarations[name]) is dict for name in roots),
         "CROSS_ANCESTOR_ACTUAL_ROOTS_REQUIRED")
    origins = {name: declarations[name].get("declaring_module") for name in roots}
    target = query["target_module"]
    need(all(type(module) is str and module in scope for module in origins.values())
         and target in origins.values() and any(module != target for module in origins.values())
         and all(name in parsed["declarations"] and origins[name] == target
                 for name in query["fqns"]), "CROSS_ANCESTOR_ACTUAL_ROOT_ORIGINS")
    return {"roots": roots, "scope_modules": scope, "declaration_origins": origins}


def _read_cross_module_ancestor_root_scope(root, reference, *, producer):
    """Read bound selection data, not a successful observer or a certificate.

    Main reconstructs this object through its real qualified observer reader at
    preparation and consumption. The native ledger join below is separate.
    """
    raw = inputs.read_bound(root, _main_ref(reference), limit=29999)
    value = inputs.strict_json(raw)
    fields = {"schema", "subject", "producer", "observer_package", "observer_build_id",
              "observer_main_pass", "observer_query", "observer_source", "observer_stdout",
              "observer_metadata", "roots", "declaration_graph_sha256", "semantic_segment_sha256",
              "scope_modules", "declaration_origins"}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == CROSS_MODULE_ANCESTOR_ROOT_SCOPE_SCHEMA and raw == inputs.canonical(value),
         "ANCESTOR_ROOT_SCOPE_FIELDS")
    need(value["subject"] == producer["subject"]
         and producer_value(root, value["producer"]) == producer, "ANCESTOR_ROOT_PRODUCER")
    refs = [reference]
    for key in ("producer", "observer_package", "observer_query", "observer_source",
                "observer_stdout", "observer_metadata"):
        inputs.reference(value[key])
        refs.append(value[key])
    bid, event = value["observer_build_id"], value["observer_main_pass"]
    need(type(bid) is str and bid.startswith("B-") and not any(c in bid for c in "/\\\r\n"),
         "ANCESTOR_ROOT_OBSERVER_ID")
    need(type(event) is dict and set(event) == {"event_id", "row_sha256"}
         and type(event["event_id"]) is int and event["event_id"] > 0,
         "ANCESTOR_ROOT_MAIN_ID")
    for sha in (event["row_sha256"], value["declaration_graph_sha256"], value["semantic_segment_sha256"]):
        need(type(sha) is str and inputs.SHA.fullmatch(sha), "ANCESTOR_ROOT_DIGEST")
    need(value["observer_stdout"]["path"] == ".coord/build_exit/" + bid + ".stdout"
         and value["observer_metadata"]["path"] == ".coord/build_exit/" + bid + ".metadata.json",
         "ANCESTOR_ROOT_NATIVE_PATHS")
    package = inputs.strict_json(inputs.read_bound(root, value["observer_package"], limit=29999))
    need(type(package) is dict and set(package) == {"schema", "task_id", "binding", "source", "subject",
         "producer_build_id", "admission", "mathematical_acceptance"}
         and package["schema"] == "LEAN_METADATA_OBSERVER_PREPARATION_V1"
         and package["mathematical_acceptance"] is False, "ANCESTOR_ROOT_OBSERVER_PACKAGE")
    original = binding(package["binding"])
    need(package["subject"] == value["subject"] and original["producer"] == value["producer"]
         and package["producer_build_id"] == producer["build"]["build_id"]
         and package["source"] == value["observer_source"]
         and original["query"] == value["observer_query"], "ANCESTOR_ROOT_OBSERVER_BINDING")
    inputs.reference(package["admission"])
    refs.append(package["admission"])
    qraw = inputs.read_bound(root, value["observer_query"])
    query = metadata.checked_query(inputs.strict_json(qraw))
    need(qraw == inputs.canonical(query) and query["schema"] == metadata.FULL_SCOPE_COMPANION_QUERY_SCHEMA
         and query["target_module"] == producer["build"]["validated_target"]
         and query["fqns"] == sorted(producer["subject"]["fqns"]), "ANCESTOR_ROOT_OBSERVER_QUERY")
    need(value["roots"] == query["semantic_inspection"]["exports"]
         and set(query["fqns"]) < set(value["roots"]), "ANCESTOR_ROOT_EXACT_EXPORTS")
    scope, origins = value["scope_modules"], value["declaration_origins"]
    need(type(scope) is list and scope == sorted(set(scope))
         and scope == query["semantic_inspection"]["scope_modules"]
         and type(origins) is dict and set(origins) == set(value["roots"])
         and all(type(module) is str and module in scope for module in origins.values())
         and any(module != query["target_module"] for module in origins.values())
         and all(origins[name] == query["target_module"] for name in query["fqns"]),
         "CROSS_ANCESTOR_FROZEN_ROOT_ORIGINS")
    refs.extend(original[key] for key in REFERENCE_FIELDS)
    return value, package, inputs._ordered([{"location": "repository", **ref} for ref in refs])



def read_any_ancestor_root_scope(root, reference, *, producer):
    """Explicit version dispatch; the old V1 reader remains byte-for-byte intact."""
    value = inputs.strict_json(inputs.read_bound(root, _main_ref(reference), limit=29999))
    need(type(value) is dict, "ANCESTOR_ROOT_SCOPE_FIELDS")
    if value.get("schema") == SEMANTIC_ANCESTOR_ROOT_SCOPE_SCHEMA:
        return _read_semantic_ancestor_root_scope(root, reference, producer=producer)
    if value.get("schema") == ANCESTOR_ROOT_SCOPE_SCHEMA:
        return read_ancestor_root_scope(root, reference, producer=producer)
    need(value.get("schema") == CROSS_MODULE_ANCESTOR_ROOT_SCOPE_SCHEMA,
         "ANCESTOR_ROOT_SCOPE_VERSION")
    return _read_cross_module_ancestor_root_scope(root, reference, producer=producer)


def ancestor_requested_roots(root, value, producer):
    if value["schema"] == ANCESTOR_TASK_SCHEMA:
        return sorted(producer["subject"]["fqns"])
    scope, package, _ = read_any_ancestor_root_scope(root, value["root_scope"], producer=producer)
    need(scope["producer"] == value["producer"]
         and package["binding"]["reader_toolchain"] == value["reader_toolchain"],
         "ANCESTOR_ROOT_EXACT_INPUTS")
    return scope["roots"]


def _validate_ancestor_root_ledger(conn, root, value):
    if value["schema"] == ANCESTOR_TASK_SCHEMA:
        return
    producer = producer_value(root, value["producer"])
    scope, package, _ = read_any_ancestor_root_scope(root, value["root_scope"], producer=producer)
    ancestor_requested_roots(root, value, producer)
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (scope["observer_build_id"],)).fetchone()
    need(row is not None and row["class"] == "B1" and row["build_kind"] == "LEAN_FILE"
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["task_id"] == package["task_id"]
         and row["validated_target"] == scope["observer_source"]["path"]
         and row["source_fingerprint"] == scope["observer_source"]["sha256"], "ANCESTOR_ROOT_REAL_BUILD")
    latest = payload = None
    for event in conn.execute("SELECT * FROM events WHERE build_id=? AND event_type IN "
            "('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (row["build_id"],)):
        body = inputs.strict_json(event["payload"].encode())
        need(type(body) is dict, "ANCESTOR_ROOT_EVENT_OBJECT")
        if event["event_type"] != "PROGRESS" or body.get("kind") == "BUILD_RESULT_UNQUALIFIED":
            latest, payload = event, body
            break
    need(latest is not None and latest["event_type"] == "BUILD_PASS" and latest["agent"] == "main"
         and latest["task_id"] == row["task_id"] and latest["run_id"] == row["run_id"]
         and scope["observer_main_pass"] == {"event_id": latest["event_id"],
             "row_sha256": metadata.codec.digest(dict(latest))}
         and payload.get("kind") == "BUILD_RESULT" and payload.get("strict_inputs_current") is True
         and payload.get("resource_quiescence_qualified") is True
         and payload.get("verified_stdout") == scope["observer_stdout"]
         and payload.get("verified_metadata") == scope["observer_metadata"], "ANCESTOR_ROOT_REAL_MAIN_PASS")
    data = payload.get("metadata_data_observation")
    need(type(data) is dict and data.get("schema") == OBSERVATION_SCHEMA
         and data.get("current") is True and data.get("native_input_interval_qualified") is True
         and data.get("mathematical_acceptance") is False and data.get("parent_l2_qualified") is False
         and data.get("compilation_closure_qualified") is False
         and data.get("binding") == package["binding"]
         and data.get("source") == scope["observer_source"], "ANCESTOR_ROOT_ACTUAL_OBSERVATION")
    task = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    card = inputs.strict_json(task["jsonl_raw"].encode()) if task is not None else {}
    need(card.get("certification_subject") == producer["subject"], "ANCESTOR_ROOT_ACTUAL_SUBJECT")
    frozen = producer["subject"]["frozen_statement"]
    need(frozen["path"] in card.get("read_set", [])
         and {k: frozen[k] for k in ("path", "sha256")} in card.get("source_bindings", []),
         "ANCESTOR_ROOT_ACTUAL_FROZEN_PIN")
    proposal = inputs.strict_json(inputs.read_bound(root, package["admission"], limit=29999))
    need(type(proposal) is list and len(proposal) == 1 and type(proposal[0]) is dict
         and set(proposal[0]) == {"op", "record"} and proposal[0]["op"] == "CREATE_FOLLOWUP_TASK"
         and type(proposal[0]["record"]) is dict, "ANCESTOR_ROOT_OBSERVER_ADMISSION")
    signed = proposal[0]["record"]
    need(all(card.get(key) == signed.get(key) for key in ("task_id", "target", "owner_role", "read_set",
         "source_bindings", "artifact_metadata_inputs", "certification_subject")),
         "ANCESTOR_ROOT_SIGNED_TASK_INPUTS")
    need(task_binding(card, build_kind="LEAN_FILE", target=row["validated_target"],
                      source_fingerprint=row["source_fingerprint"]) == package["binding"],
         "ANCESTOR_ROOT_ACTUAL_TASK")


def _ancestor_transport(root, reference, expected, actual):
    """Derive the file path from the signed reference, never from query claims."""
    if ancestor_query.uses_query_file(actual):
        _main_ref(reference)
        return ancestor_query.query_with_file_encoding(
            expected, (Path(root) / reference["path"]).as_posix())
    return expected


def ancestor_phase_context(root, value, query):
    """Bind data only; actual Main native authority is separately joined below."""
    value = ancestor_binding(value)
    if query["schema"] == ancestor_query.PARENT_DELTA_QUERY_SCHEMA:
        _main_ref(value["query"])
        phase, _scope, refs = delta_inputs.read_phase(root, value, query)
        return phase, refs
    raw = inputs.read_bound(root, _main_ref(value["phase_context"]), limit=29999)
    phase = inputs.strict_json(raw)
    keys = {"schema", "mode", "discovery_build_id", "discovery_query", "discovery_target",
            "discovery_stdout", "before"}
    need(type(phase) is dict and set(phase) == keys and phase["schema"] == ANCESTOR_PHASE_SCHEMA
         and phase["mode"] == query["mode"] and raw == inputs.canonical(phase), "ANCESTOR_PHASE_FIELDS")
    _main_ref(value["query"])
    need(query == _ancestor_transport(root, value["query"], query, query),
         "ANCESTOR_FILE_QUERY_PATH")
    refs = [value["phase_context"]]
    if phase["mode"] == "DISCOVER":
        need(all(phase[key] is None for key in keys - {"schema", "mode"}), "ANCESTOR_DISCOVER_CONTEXT")
        return phase, refs
    need(phase["mode"] == "REPLAY" and type(phase["discovery_build_id"]) is str
         and phase["discovery_build_id"].startswith("B-"), "ANCESTOR_REPLAY_BUILD")
    for key in ("discovery_query", "discovery_target", "discovery_stdout", "before"):
        inputs.reference(phase[key])
        refs.append(phase[key])
    for key in ("discovery_query", "before"):
        _main_ref(phase[key])
    need(phase["discovery_stdout"]["path"] == ".coord/build_exit/" + phase["discovery_build_id"] + ".stdout",
         "ANCESTOR_DISCOVERY_STDOUT_PATH")
    original_raw = inputs.read_bound(root, phase["discovery_query"])
    original = ancestor_query.query_checked(inputs.strict_json(original_raw))
    need(original_raw == inputs.canonical(original) and original["schema"] == ancestor_query.QUERY_SCHEMA_V3
         and original["mode"] == "DISCOVER", "ANCESTOR_REAL_DISCOVER_QUERY")
    need(original == _ancestor_transport(root, phase["discovery_query"], original, original),
         "ANCESTOR_DISCOVERY_FILE_QUERY_PATH")
    need(query["encoding"]["schema"] == original["encoding"]["schema"],
         "ANCESTOR_REPLAY_TRANSPORT_CHANGED")
    expected = _ancestor_transport(root, value["query"], original, query)
    need(query == {**expected, "mode": "REPLAY", "expected_closure_sha256": query["expected_closure_sha256"],
                   "before_snapshot_sha256": phase["before"]["sha256"]}, "ANCESTOR_REPLAY_DOMAIN_CHANGED")
    before = inputs.strict_json(inputs.read_bound(root, phase["before"]))
    need(type(before) is dict and before.get("schema") == "BOUNDED_ANCESTOR_KERNEL_INPUTS_V2"
         and before.get("closure_sha256") == query["expected_closure_sha256"], "ANCESTOR_BEFORE_BINDING")
    need(len({ref["path"] for ref in refs}) == len(refs), "ANCESTOR_PHASE_ALIAS")
    return phase, refs


def ancestor_main_data_join(recorded, payload):
    """Compare the existing native raw/qualified summary formats exactly."""
    data = recorded.get(ANCESTOR_KEYS["observation"])
    need(type(data) is dict and data.get("schema") == ANCESTOR_OBSERVATION_SCHEMA
         and data.get("scope") == ANCESTOR_SCOPE and data.get("current") is True
         and data.get("native_input_interval_qualified") is False
         and data.get("mathematical_acceptance") is False
         and data.get("compilation_closure_qualified") is False
         and data.get("parent_l2_qualified") is False
         and data.get("binding") == recorded.get("subject", {}).get(ANCESTOR_KEYS["binding"]),
         "ANCESTOR_RAW_DATA_OBSERVATION")
    reader = data.get("reader_tcb_observation")
    need(type(reader) is dict and reader.get("schema") == "LEAN_ANCESTOR_READER_TCB_OBSERVATION_V1"
         and reader.get("current") is True and reader.get("native_input_interval_qualified") is False
         and reader.get("mathematical_acceptance") is False, "ANCESTOR_RAW_READER_OBSERVATION")
    expected = {**data, "native_input_interval_qualified": True,
        "reader_tcb_observation": {**reader, "native_input_interval_qualified": True}}
    need(payload.get(ANCESTOR_KEYS["observation"]) == expected, "ANCESTOR_MAIN_DATA_JOIN")
    return expected


def validate_ancestor_phase_ledger(conn, root, value):
    """Exact read-only discovery ledger join, not a second replay certifier.

    The Main service reuses the original full native/parser checks before it
    creates this protected context. The signed task and native retained guard
    bind its full referenced bytes; final acceptance still calls ancestor_kernel.
    """
    _validate_ancestor_root_ledger(conn, root, value)
    query = ancestor_query.query_checked(inputs.strict_json(inputs.read_bound(root, value["query"])))
    phase, _refs = ancestor_phase_context(root, value, query)
    if phase["mode"] in {"DISCOVER", "DELTA"}:
        return
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (phase["discovery_build_id"],)).fetchone()
    need(row is not None and row["class"] == "B1" and row["build_kind"] == "LEAN_FILE"
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["validated_target"] == phase["discovery_target"]["path"]
         and row["source_fingerprint"] == phase["discovery_target"]["sha256"], "ANCESTOR_REAL_DISCOVERY_BUILD")
    latest = payload = None
    for event in conn.execute("SELECT * FROM events WHERE build_id=? AND event_type IN "
            "('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (row["build_id"],)):
        body = inputs.strict_json(event["payload"].encode())
        need(type(body) is dict, "ANCESTOR_DISCOVERY_EVENT_OBJECT")
        if event["event_type"] != "PROGRESS" or body.get("kind") == "BUILD_RESULT_UNQUALIFIED":
            latest, payload = event, body
            break
    need(latest is not None and latest["event_type"] == "BUILD_PASS" and latest["agent"] == "main"
         and latest["task_id"] == row["task_id"] and latest["run_id"] == row["run_id"]
         and payload.get("kind") == "BUILD_RESULT"
         and payload.get("strict_inputs_current") is True
         and payload.get("resource_quiescence_qualified") is True
         and payload.get("verified_stdout") == phase["discovery_stdout"], "ANCESTOR_REAL_DISCOVERY_MAIN_PASS")
    recorded = inputs.strict_json(inputs.read_bound(root, payload["verified_metadata"]))
    previous = recorded_binding(recorded["subject"])
    need(previous is not None and previous["schema"] == value["schema"]
         and previous["query"] == phase["discovery_query"]
         and recorded.get("stdout") == phase["discovery_stdout"]
         and input_profile_allows(previous, recorded["subject"].get("input_profile")),
         "ANCESTOR_DISCOVERY_NATIVE_DATA_BINDING")
    ancestor_main_data_join(recorded, payload)
    previous_query = ancestor_query.query_checked(inputs.strict_json(inputs.read_bound(root, previous["query"])))
    previous_phase, _ = ancestor_phase_context(root, previous, previous_query)
    need(previous_phase["mode"] == "DISCOVER" and previous["producer"] == value["producer"]
         and previous["reader_toolchain"] == value["reader_toolchain"]
         and previous.get("root_scope") == value.get("root_scope"), "ANCESTOR_DISCOVERY_PRODUCER_CHANGED")
    task = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    card = inputs.strict_json(task["jsonl_raw"].encode()) if task is not None else {}
    need(card.get("artifact_ancestor_inputs") == previous, "ANCESTOR_REAL_DISCOVERY_TASK")
    ancestor_task_binding(card, build_kind="LEAN_FILE", target=row["validated_target"],
                          source_fingerprint=row["source_fingerprint"])


def plan(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Each public plan gets fresh retained paths, never a caller cache/token."""
    with inputs.planning_paths._planning_scope():
        return _plan(root, binding_value=binding_value, build_kind=build_kind,
            target=target, source_fingerprint=source_fingerprint, environment=environment)


@contextmanager
def _native_plan(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Derive inside one owned lifetime that the native guard can continue holding.

    This private entry accepts only the original signed inputs, never a supplied
    selection, validation flag or prior token. The caller must perform the full
    native content checks before these borrowed objects can qualify an interval.
    The normal public plan above continues to close all objects on return.
    """
    with inputs.planning_paths._planning_scope() as scope:
        selected = _plan(root, binding_value=binding_value, build_kind=build_kind,
            target=target, source_fingerprint=source_fingerprint, environment=environment)
        yield selected, scope


def _lossless_v2_owner(root):
    """The explicit U2 route only: fixed current version, original V1 files remain under their own pins."""
    import semantic_transport_v2 as impl
    import scoped_native_runtime as runtime
    from pathlib import Path
    versions = {'semantic_wire_v2.py': 'bb91d3f6b969f0fae37e0e0a3e60f7e2a785c6bf1302e213591082b0fa1dedf0', 'semantic_stream_v2.py': 'a8037c11f05a9ed88eb9c2f728db0e2406867f011794312aa474cfe6e691f546', 'semantic_native_v2.py': 'ef3ad33b0521a377ceb35227729d4b747dee5da333f21dbae9b445f2efc38839', 'semantic_renderer_v2.py': '213365f7e8b112563d0e6d9a07c4c9e863d66dbc6b7632c40a919d42bfb512c4', 'semantic_transport_v2.py': '758d5066704db2cbf32b453b400bf68db6fc1708bf4b0e53b9ab43d59d59ee13'}
    modules = {impl.__name__:impl, impl.reader.__name__:impl.reader, impl.wire.__name__:impl.wire,
               impl.renderer.__name__:impl.renderer, impl.native.__name__:impl.native}
    for name, h in versions.items():
        path=(Path(root)/"tools"/"coordinator"/name).resolve()
        raw=path.read_bytes()
        runtime.require_reader_implementation(modules[name[:-3]],path,raw,h)
    return impl

def _plan(root, *, binding_value, build_kind, target, source_fingerprint, environment=None,
          context=None, derived_basis=None, prepared_setup=None):
    """Internal prepare continuation, only while its own planning call is live."""
    need(inputs.planning_paths._current() is not None, "PRIVATE_METADATA_PLAN_SCOPE")
    headers._target(build_kind, target, source_fingerprint)
    value = _typed_binding(binding_value)
    is_ancestor = value["schema"] in ANCESTOR_TASK_SCHEMAS
    need(target not in {value[k]["path"] for k in _reference_fields(value)}, "OBSERVER_INPUT_ALIAS")
    root = inputs.plain(root)
    pin, pinned = inputs.toolchain_root(root)
    headers.verify_reader_environment(os.environ if environment is None else environment, pin)
    producer, producer_data_refs = _producer_value(root, value["producer"])
    # This per-call object avoids repeated tree scans without accepting a
    # caller-supplied validation flag or a cache from an earlier transaction.
    context = context if context is not None else headers._reader_context(root, value["reader_toolchain"])
    headers._reader_context_values(root, value["reader_toolchain"], context)
    expected_basis = (derived_basis if derived_basis is not None else
        _derive_basis(root, producer_reference=value["producer"],
            reader_toolchain_reference=value["reader_toolchain"], context=context))
    basis = headers._basis(root, value)
    need(basis == expected_basis and pin == basis["toolchain"], "EXACT_DERIVED_METADATA_BASIS")
    qraw = inputs.read_bound(root, value["query"])
    # These paths and references were derived and checked here while their
    # original file objects remain held. Both consumers use this one result;
    # no public API accepts a prepared module selection.
    module_refs, module_paths = headers._module_data(root, pinned, basis, context=context)
    prepared_setup = (prepared_setup if prepared_setup is not None else
        _reader_setup_from_context(root, basis_reference=value["basis"],
            reader_toolchain_reference=value["reader_toolchain"], context=context,
            module_paths=module_paths))
    extra_refs = []
    parent_scope = None
    if is_ancestor:
        q = ancestor_query.query_checked(inputs.strict_json(qraw))
        need(q["schema"] in {ancestor_query.QUERY_SCHEMA_V3, ancestor_query.PARENT_DELTA_QUERY_SCHEMA}
             and qraw == inputs.canonical(q), "ANCESTOR_QUERY_VERSION")
        expected = ancestor_query_from_context(root, producer=producer, setup=prepared_setup,
            reader_reference=value["reader_toolchain"], context=context, limits=q["limits"],
            root_scope=value.get("root_scope"))
        if q["schema"] == ancestor_query.PARENT_DELTA_QUERY_SCHEMA:
            need(value["schema"] == ANCESTOR_TASK_SCHEMA, "DELTA_EXACT_TASK_BINDING")
            _phase, parent_scope, extra_refs = delta_inputs.read_phase(root, value, q)
            need(q == ancestor_query.parent_delta_query(expected, ancestor_query.digest(parent_scope),
                 parent_scope["kernel"]["declarations"]), "DELTA_COMPLETE_PRODUCER_QUERY")
            extra_refs.append(inputs.root_reference(root, root / delta_inputs.SOURCE_PATH))
        else:
            expected = _ancestor_transport(root, value["query"], expected, q)
            need(q == {**expected, "mode": q["mode"], "expected_closure_sha256": q["expected_closure_sha256"],
                       "before_snapshot_sha256": q["before_snapshot_sha256"]}, "ANCESTOR_COMPLETE_PRODUCER_QUERY")
            _phase, extra_refs = ancestor_phase_context(root, value, q)
        if value["schema"] == ANCESTOR_ROOT_TASK_SCHEMA:
            ancestor_requested_roots(root, value, producer)
            _scope, _package, root_refs = read_any_ancestor_root_scope(root, value["root_scope"], producer=producer)
            extra_refs.extend({k: ref[k] for k in ("path", "bytes", "sha256")} for ref in root_refs)
        template_ref = inputs.root_reference(root, Path(root) / ancestor_query.template_path(q))
        template = inputs.read_bound(root, template_ref, limit=inputs.MAX_SOURCE_BYTES).decode("utf-8")
        extra_refs = [*extra_refs, template_ref]
        expected_source = ancestor_query.render_target(template, q).encode("utf-8")
    else:
        q = metadata.checked_query(inputs.strict_json(qraw))
        need(qraw == inputs.canonical(q) and q["target_module"] == producer["build"]["validated_target"]
             and q["fqns"] == sorted(producer["subject"]["fqns"]), "PRODUCER_QUERY_BINDING")
        if q["schema"] == metadata.FULL_SCOPE_COMPANION_QUERY_SCHEMA:
            selection = metadata.local_module_scope_v3(q["target_module"], basis["modules"])
            need(q["semantic_inspection"]["scope_modules"] == selection["modules"]
                 and q["semantic_inspection"]["source_bytes"] == selection["source_bytes"],
                 "FULL_COMPANION_COMPLETE_SOURCE_SCOPE")
        if q["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA:
            selection = metadata.local_module_scope_v3(q["target_module"], basis["modules"])
            need(q["scope_modules"] == selection["modules"] and q["source_bytes"] == selection["source_bytes"],
                 "SEMANTIC_COMPLETE_SOURCE_SCOPE")
        expected_source = metadata.render_source(query_value=q, scope_modules=sorted(basis["modules"])).encode()
        if target.split("/")[-2].endswith("-semantic-compact-lossless-v2"):
            impl = _lossless_v2_owner(root)
            impl.check_location(target, value, q)
            expected_source = impl.render(expected_source.decode("utf-8"), value).encode("utf-8")
            extra_refs.extend(impl.held_refs(root))

    raw, observed = inputs.read_file(inputs.source_path(root, build_kind, target), limit=inputs.MAX_SOURCE_BYTES, retain=True)
    need(raw == expected_source and observed["sha256"] == source_fingerprint,
         "FIXED_ANCESTOR_SOURCE" if is_ancestor else "FIXED_METADATA_SOURCE")
    source = {"path": target, **observed}
    reader_refs, _pinned = _reader_refs_from_context(root, value, source, context,
                                                   prepared_setup=prepared_setup)
    data_refs = headers._fixed_data_refs(root, pinned, value, basis, source)
    refs = inputs._ordered([*data_refs, *module_refs, *reader_refs, {"location": "repository", **value["producer"]},
                           *({"location": "repository", **ref} for ref in [*producer_data_refs, *producer["evidence_refs"], *extra_refs])])
    if parent_scope is not None:
        delta_inputs.assert_custody(root, pinned, parent_scope, refs, q)
    selected = _selection_data(value, build_kind, target, source, pin, q, refs, reader_refs)
    return {**selected, "paths": [inputs.resolve_file(root, pinned, ref) for ref in refs]}


def _selection_data(value, build_kind, target, source, pin, q, refs, reader_refs):
    """Format the deterministic vector; this value carries no qualification."""
    is_ancestor = value["schema"] in ANCESTOR_TASK_SCHEMAS
    description = {"schema": ANCESTOR_SELECTION_SCHEMA if is_ancestor else SELECTION_SCHEMA,
        "scope": ANCESTOR_SCOPE if is_ancestor else SCOPE, "binding": value, "build_kind": build_kind,
        "target": target, "source": source, "toolchain": pin, "query_sha256": ancestor_query.digest(q) if is_ancestor else metadata.codec.digest(q),
        "files": refs, "reader_files": reader_refs, "reader_set_sha256": headers._digest(reader_refs),
        "file_count": len(refs), "bytes": sum(ref["bytes"] for ref in refs),
        "compilation_closure_qualified": False, "mathematical_acceptance": False, "parent_l2_qualified": False}
    return {**description, "selection_sha256": headers._digest(description)}


def guard_entries(root, selection):
    value = _typed_binding(selection["binding"])
    current, entries = guard_selection(root, binding_value=value, build_kind=selection["build_kind"],
        target=selection["target"], source_fingerprint=selection["source"]["sha256"])
    need(current == selection, "DERIVED_SELECTION_CHANGED")
    return entries


def guard_selection(root, *, binding_value, build_kind, target, source_fingerprint, environment=None):
    """Derive once; only the caller's retained-handle SHA loop can qualify an interval."""
    selected = plan(root, binding_value=binding_value, build_kind=build_kind, target=target,
                    source_fingerprint=source_fingerprint, environment=environment)
    return selected, list(zip(selected["paths"], selected["files"], strict=True))


def _recipe(root, source, value, build_id, toolchain):
    result = headers._recipe(root, source, value, build_id, toolchain)
    is_ancestor = value["schema"] in ANCESTOR_TASK_SCHEMAS
    workspace = (".coord/ancestor_bootstrap/" if is_ancestor else ".coord/metadata_bootstrap/") + build_id
    command = list(result["actual_command"])
    command[2] = str(Path(root) / workspace)
    return {**result, "schema": ANCESTOR_RECIPE_SCHEMA if is_ancestor else RECIPE_SCHEMA,
            "workspace": workspace, "actual_command": command}


def execution_recipe(root, selection, *, build_id):
    result = headers.execution_recipe(root, selection, build_id=build_id)
    return _recipe(root, selection["source"], selection["binding"], build_id, result["toolchain"])




def verify_files(root, selection, *, recipe=None):
    for path, ref in guard_entries(root, selection):
        need(inputs.read_file(path)[1] == {k: ref[k] for k in ("bytes", "sha256")}, "INPUT_CONTENT_CHANGED")
    return _observation_summary(root, selection, recipe=recipe)


def _observation_summary(root, selection, *, recipe=None):
    """Standalone current validation; native guard reuse has a separate live owner."""
    if recipe is not None:
        need(recipe == execution_recipe(root, selection, build_id=recipe["build_id"]), "CURRENT_RECIPE_CHANGED")
    return _observation_fields(selection, recipe=recipe)


def _observation_fields(selection, *, recipe=None):
    """Only format unpaid fields; this pure function establishes no custody."""
    is_ancestor = selection["binding"]["schema"] in ANCESTOR_TASK_SCHEMAS
    result = {"schema": ANCESTOR_OBSERVATION_SCHEMA if is_ancestor else OBSERVATION_SCHEMA,
        "scope": ANCESTOR_SCOPE if is_ancestor else SCOPE, "current": True,
        **{key: selection[key] for key in ("binding", "source", "toolchain", "query_sha256",
            "selection_sha256", "file_count", "bytes")},
        "native_input_interval_qualified": False, "compilation_closure_qualified": False,
        "parent_l2_qualified": False, "mathematical_acceptance": False}
    if recipe is not None:
        result["reader_tcb_observation"] = {"schema": ("LEAN_ANCESTOR_READER_TCB_OBSERVATION_V1" if is_ancestor
                else "LEAN_BOUNDED_METADATA_READER_TCB_OBSERVATION_V1"),
            "scope": headers.READER_SCOPE, "current": True, "source": selection["source"],
            "reader_toolchain": selection["binding"]["reader_toolchain"],
            "reader_setup": selection["binding"]["reader_setup"], "recipe": recipe,
            "input_set_sha256": selection["reader_set_sha256"], "file_count": len(selection["reader_files"]),
            "bytes": sum(ref["bytes"] for ref in selection["reader_files"]),
            "native_input_interval_qualified": False, "mathematical_acceptance": False}
    return result



def recorded_recipe(root, job, value, recorded):
    """Keep this public entry restricted to its original typed data contract."""
    return _recorded_recipe_contract(root, job, _typed_binding(value), recorded)

METADATA_API = SimpleNamespace(binding=binding, task_binding=task_binding, plan=plan, guard_selection=guard_selection,
    guard_entries=guard_entries, execution_recipe=execution_recipe, recorded_recipe=recorded_recipe,
    verify_files=verify_files, _observation_summary=_observation_summary, REFERENCE_FIELDS=REFERENCE_FIELDS,
    _native_plan=_native_plan, producer_value=producer_value, validate_producer_ledger=validate_producer_ledger,
    _recipe=_recipe, _observation_fields=_observation_fields)

ANCESTOR_API = SimpleNamespace(binding=ancestor_binding, task_binding=ancestor_task_binding, plan=plan,
    guard_selection=guard_selection, guard_entries=guard_entries, execution_recipe=execution_recipe,
    recorded_recipe=recorded_recipe, verify_files=verify_files, _observation_summary=_observation_summary,
    REFERENCE_FIELDS=ANCESTOR_REFERENCE_FIELDS, _native_plan=_native_plan, producer_value=producer_value,
    validate_producer_ledger=validate_producer_ledger, validate_ancestor_phase_ledger=validate_ancestor_phase_ledger,
    _recipe=_recipe, _observation_fields=_observation_fields)

ANCESTOR_ROOT_API = SimpleNamespace(**{**vars(ANCESTOR_API), "REFERENCE_FIELDS": ANCESTOR_ROOT_REFERENCE_FIELDS})


def data_api(value):
    need(type(value) is dict, "DATA_BINDING_OBJECT")
    if value.get("schema") == headers.TASK_SCHEMA:
        return headers
    if value.get("schema") == data_contracts.NEGATIVE_TASK_SCHEMA:
        return negative_inputs
    if value.get("schema") in ANCESTOR_TASK_SCHEMAS:
        return ANCESTOR_ROOT_API if value["schema"] == ANCESTOR_ROOT_TASK_SCHEMA else ANCESTOR_API
    need(value.get("schema") == TASK_SCHEMA, "UNKNOWN_TYPED_DATA_SCHEMA")
    return METADATA_API
















def _recorded_path(root, pinned, reference):
    """Decode a manifest name without claiming any current filesystem object."""
    inputs.reference(reference, located=True)
    base = root if reference["location"] == "repository" else pinned
    return base / reference["path"]


def _recorded_ancestor_selection(root, package, native):
    """Reconstruct the full original DELTA vector, not a current whole-tree plan.

    The caller independently authenticates the real native interval and parent.
    Every manifest stays raw-SHA bound, both complete original summaries match,
    and current closure custody is a separate obligation of that caller.
    """
    row, recorded = native["row"], native["metadata"]
    subject = recorded["subject"]
    value = ancestor_binding(package["binding"])
    need(value["schema"] == ANCESTOR_TASK_SCHEMA, "RECORDED_DELTA_TASK_VERSION")
    headers._target(row["build_kind"], row["validated_target"], row["source_fingerprint"])
    before = subject["inputs_before"]
    by_path = {ref["path"]: ref for ref in before}
    need(len(by_path) == len(before), "RECORDED_DELTA_INPUT_ALIAS")
    for ref in [package["source"], *(value[key] for key in _reference_fields(value))]:
        need(by_path.get(ref["path"]) == ref, "RECORDED_DELTA_SIGNED_REFERENCE")
        inputs.read_bound(root, ref)
    source = package["source"]
    need(source["path"] == row["validated_target"] and source["sha256"] == row["source_fingerprint"],
         "RECORDED_DELTA_SOURCE")
    producer, producer_data_refs = _producer_value(root, value["producer"])
    basis = headers._basis(root, value)
    reader = headers._reader_value(root, value["reader_toolchain"])
    recipe = field(subject, value, "recipe")
    need(recipe == _recipe(root, source, value, row["build_id"], recipe["toolchain"]),
         "RECORDED_DELTA_RECIPE")
    pinned = Path(recipe["toolchain"]["tools"]["lean"]["path"]).parent.parent
    need(reader["toolchain"] == basis["toolchain"] == recipe["toolchain"]["pinned"]
         and reader["pin"] == by_path.get("lean-toolchain"), "RECORDED_DELTA_TOOLCHAIN")
    module_paths = {name: [_recorded_path(root, pinned, ref) for ref in record["artifacts"]]
                    for name, record in basis["modules"].items()}
    setup = _merge_reader_setup(headers._reader_setup(reader, pinned), module_paths)
    need(inputs.read_bound(root, value["reader_setup"]) == inputs.canonical(setup),
         "RECORDED_DELTA_EXPLICIT_SETUP")
    qraw = inputs.read_bound(root, value["query"])
    q = ancestor_query.query_checked(inputs.strict_json(qraw))
    need(q["schema"] == ancestor_query.PARENT_DELTA_QUERY_SCHEMA and qraw == inputs.canonical(q),
         "ANCESTOR_QUERY_VERSION")
    _phase, parent_scope, extra_refs = delta_inputs.read_phase(root, value, q)
    expected = _ancestor_query_data(root, producer, setup, reader, pinned, q["limits"])
    need(q == ancestor_query.parent_delta_query(expected, ancestor_query.digest(parent_scope),
         parent_scope["kernel"]["declarations"]), "RECORDED_DELTA_COMPLETE_QUERY")
    extra_refs.append(inputs.root_reference(root, root / delta_inputs.SOURCE_PATH))
    template_ref = inputs.root_reference(root, root / ancestor_query.template_path(q))
    extra_refs.append(template_ref)
    module_refs = [ref for record in basis["modules"].values()
                   for ref in [record["source"], *record["artifacts"]]]
    reader_refs = inputs._ordered([*reader["files"], *({"location": "repository", **ref} for ref in
        (reader["pin"], value["reader_toolchain"], value["reader_setup"], source))])
    data_refs = headers._fixed_data_refs(root, pinned, value, basis, source)
    refs = inputs._ordered([*data_refs, *module_refs, *reader_refs,
        {"location": "repository", **value["producer"]},
        *({"location": "repository", **ref}
          for ref in [*producer_data_refs, *producer["evidence_refs"], *extra_refs])])
    selected = _selection_data(value, row["build_kind"], row["validated_target"], source,
                               basis["toolchain"], q, refs, reader_refs)
    controller = inputs.strict_json(inputs.read_bound(root, native["terminal"]["controller"]))
    observed = _observation_fields(selected, recipe=recipe)
    key = ANCESTOR_KEYS["observation"]
    need(observed == recorded[key] == controller[key], "RECORDED_DELTA_FULL_SELECTION_CHANGED")
    marker = field(subject, value, "workspace")
    need(inputs.read_bound(root, marker, limit=4096) == inputs.canonical(workspace_marker(value, recipe)),
         "RECORDED_DELTA_WORKSPACE")
    return selected


def _read_semantic_ancestor_root_scope(root, reference, *, producer):
    """Read bound selection data, not a successful observer or a certificate.

    Main reconstructs this object through its real qualified observer reader at
    preparation and consumption. The native ledger join below is separate.
    """
    raw = inputs.read_bound(root, _main_ref(reference), limit=29999)
    value = inputs.strict_json(raw)
    fields = {"schema", "subject", "producer", "observer_package", "observer_build_id",
              "observer_main_pass", "observer_query", "observer_source", "observer_stdout",
              "observer_metadata", "roots", "semantic_declarations_sha256", "semantic_segment_sha256",
              "scope_modules", "declaration_origins", "fresh_kernel_replay"}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == SEMANTIC_ANCESTOR_ROOT_SCOPE_SCHEMA and value["fresh_kernel_replay"] is False
         and raw == inputs.canonical(value),
         "ANCESTOR_ROOT_SCOPE_FIELDS")
    need(value["subject"] == producer["subject"]
         and producer_value(root, value["producer"]) == producer, "ANCESTOR_ROOT_PRODUCER")
    refs = [reference]
    for key in ("producer", "observer_package", "observer_query", "observer_source",
                "observer_stdout", "observer_metadata"):
        inputs.reference(value[key])
        refs.append(value[key])
    bid, event = value["observer_build_id"], value["observer_main_pass"]
    need(type(bid) is str and bid.startswith("B-") and not any(c in bid for c in "/\\\r\n"),
         "ANCESTOR_ROOT_OBSERVER_ID")
    need(type(event) is dict and set(event) == {"event_id", "row_sha256"}
         and type(event["event_id"]) is int and event["event_id"] > 0,
         "ANCESTOR_ROOT_MAIN_ID")
    for sha in (event["row_sha256"], value["semantic_declarations_sha256"], value["semantic_segment_sha256"]):
        need(type(sha) is str and inputs.SHA.fullmatch(sha), "ANCESTOR_ROOT_DIGEST")
    need(value["observer_stdout"]["path"] == ".coord/build_exit/" + bid + ".stdout"
         and value["observer_metadata"]["path"] == ".coord/build_exit/" + bid + ".metadata.json",
         "ANCESTOR_ROOT_NATIVE_PATHS")
    package = inputs.strict_json(inputs.read_bound(root, value["observer_package"], limit=29999))
    need(type(package) is dict and set(package) == {"schema", "task_id", "binding", "source", "subject",
         "producer_build_id", "admission", "mathematical_acceptance"}
         and package["schema"] == (_lossless_v2_owner(root).PACKAGE if package["task_id"].endswith("-SEMANTIC-COMPACT-LOSSLESS-V2") else metadata.SEMANTIC_OBSERVER_PACKAGE_SCHEMA)
         and package["mathematical_acceptance"] is False, "ANCESTOR_ROOT_OBSERVER_PACKAGE")
    original = binding(package["binding"])
    need(package["subject"] == value["subject"] and original["producer"] == value["producer"]
         and package["producer_build_id"] == producer["build"]["build_id"]
         and package["source"] == value["observer_source"]
         and original["query"] == value["observer_query"], "ANCESTOR_ROOT_OBSERVER_BINDING")
    inputs.reference(package["admission"])
    refs.append(package["admission"])
    qraw = inputs.read_bound(root, value["observer_query"])
    query = metadata.checked_query(inputs.strict_json(qraw))
    need(qraw == inputs.canonical(query) and query["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA
         and query["target_module"] == producer["build"]["validated_target"]
         and query["fqns"] == sorted(producer["subject"]["fqns"]), "ANCESTOR_ROOT_OBSERVER_QUERY")
    need(value["roots"] == query["exports"]
         and set(query["fqns"]) < set(value["roots"]), "ANCESTOR_ROOT_EXACT_EXPORTS")
    scope, origins = value["scope_modules"], value["declaration_origins"]
    need(type(scope) is list and scope == sorted(set(scope))
         and scope == query["scope_modules"]
         and type(origins) is dict and set(origins) == set(value["roots"])
         and all(type(module) is str and module in scope for module in origins.values())
         and any(module != query["target_module"] for module in origins.values())
         and all(origins[name] == query["target_module"] for name in query["fqns"]),
         "CROSS_ANCESTOR_FROZEN_ROOT_ORIGINS")
    refs.extend(original[key] for key in REFERENCE_FIELDS)
    return value, package, inputs._ordered([{"location": "repository", **ref} for ref in refs])


def semantic_ancestor_root_selection(query, parsed):
    """Select observed roots only; this is not the unobserved global ancestor DAG."""
    need(query["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA
         and parsed.get("schema") == metadata.SEMANTIC_OBSERVER_OBSERVATION_SCHEMA
         and parsed.get("query") == query and parsed.get("mathematical_acceptance") is False
         and parsed.get("complete_dependency_graph_observed") is False
         and parsed.get("fresh_kernel_replay") is False, "SEMANTIC_ANCESTOR_OBSERVATION_SCOPE")
    actual = parsed.get("semantic_inspection")
    need(type(actual) is dict and type(actual.get("header")) is dict
         and type(actual.get("declarations")) is dict and type(actual.get("modules")) is dict,
         "SEMANTIC_ANCESTOR_ACTUAL_EXPORTS")
    roots, scope = actual["header"].get("exports"), actual["header"].get("scope_modules")
    need(type(roots) is list and roots == sorted(set(roots))
         and roots == query["exports"] and set(query["fqns"]) < set(roots)
         and type(scope) is list and scope == sorted(set(scope))
         and scope == query["scope_modules"] and set(actual["modules"]) == set(scope),
         "SEMANTIC_ANCESTOR_EXACT_SCOPE")
    declarations = actual["declarations"]
    need(all(name in declarations and type(declarations[name]) is dict for name in roots),
         "SEMANTIC_ANCESTOR_ACTUAL_ROOTS")
    origins = {name: declarations[name].get("declaring_module") for name in roots}
    target = query["target_module"]
    need(all(type(module) is str and module in scope for module in origins.values())
         and target in origins.values() and any(module != target for module in origins.values())
         and all(origins[name] == target for name in query["fqns"]),
         "SEMANTIC_ANCESTOR_ACTUAL_ROOT_ORIGINS")
    need(actual.get("raw_sha256") == parsed.get("raw_sha256"), "SEMANTIC_ANCESTOR_STDOUT_BINDING")
    return {"roots": roots, "scope_modules": scope, "declaration_origins": origins}
