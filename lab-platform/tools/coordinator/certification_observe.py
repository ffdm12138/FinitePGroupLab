"""Main's fixed metadata preparation/qualification; no mathematical settlement."""
from __future__ import annotations

import build_terminal

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

import bounded_metadata as metadata
import ancestor_kernel as ancestor
import build_input_manifest as inputs
import build_reuse
import certification_service as service
import certification_task_contract as contracts
import leaf_compilation_evidence as publication
import metadata_observer_inputs as capsule
from core import emit, emit_err, require_main_actor
from store import connect_read_only
import lineage_evidence as lineage
import theorem_tree_lineage as current_lineage
import ancestor_query_contract as ancestor_query
import parent_delta_evidence as parent_delta
import parent_delta_inputs as delta_inputs


PACKAGE_SCHEMA = "LEAN_METADATA_OBSERVER_PREPARATION_V1"
RECEIPT_SCHEMA = "LEAN_SINGLE_LEAF_METADATA_RECEIPT_V1"
RECEIPT_SCHEMA_V2 = "LEAN_SINGLE_LEAF_METADATA_RECEIPT_V2"
SEMANTIC_RECEIPT_SCHEMA = "LEAN_COMPACT_SEMANTIC_OBSERVER_RECEIPT_V1"
MAX_RECEIPT_BYTES = 30000
METADATA_REFERENCE_SCHEMA = "LEAN_BOUNDED_METADATA_REFERENCE_SUMMARY_V1"


def need(condition, reason):
    service.need(condition, "OBSERVE:" + reason)


def _write_receipt(root, relative, value):
    raw = inputs.canonical(value)
    need(len(raw) < MAX_RECEIPT_BYTES, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:" + relative)
    return service._write(root, relative, raw, raw=True)




def _write_historical_producer(root, directory, producer):
    """Serialize the distinct history family; raw originals keep their schemas."""
    capsule._historical_producer_shape(producer)
    data = {"schema": capsule.HISTORICAL_PRODUCER_DATA_SCHEMA,
            **{key: producer[key] for key in capsule.PRODUCER_DATA_FIELDS}}
    raw = inputs.canonical(data)
    need(0 < len(raw) <= inputs.MAX_MANIFEST_BYTES, "HISTORICAL_PRODUCER_DATA_SIZE")
    data_ref = {"path": directory + "producer-evidence.json", "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}
    inputs.reference(data_ref)
    receipt = {"schema": capsule.HISTORICAL_PRODUCER_RECEIPT_SCHEMA,
        "producer_build_id": producer["build"]["build_id"],
        "producer_task_id": producer["build"]["task_id"],
        "subject": producer["subject"], "certification_inputs": producer["certification_inputs"],
        "producer_data": data_ref, "mathematical_acceptance": False}
    need(len(inputs.canonical(receipt)) < MAX_RECEIPT_BYTES, "HISTORICAL_PRODUCER_RECEIPT_SIZE")
    written = service._write(root, data_ref["path"], raw, raw=True)
    need(written == data_ref, "HISTORICAL_PRODUCER_DATA_WRITE")
    return _write_receipt(root, directory + "producer.json", receipt), data_ref


def export_historical_published_producer(root, conn, build_id, directory):
    """Main's explicit history export; no current-reuse or mathematical credit.

    Only root, a query-only connection, a real B2 build ID and a new work/session
    directory are inputs. The exact public reader must succeed after writing.
    This function does not admit a task, run native work, mutate SQLite or
    validate the current full mathematical dependency closure.
    """
    from datetime import datetime, timezone
    import os
    root = inputs.plain(root)
    need(conn.execute("PRAGMA query_only").fetchone()[0] == 1, "HISTORICAL_READ_ONLY_CONNECTION")
    need(type(directory) is str, "HISTORICAL_OUTPUT_DIRECTORY")
    directory = directory.rstrip("/") + "/"
    inputs.relative(directory.rstrip("/"))
    need(directory.startswith("work/session/"), "HISTORICAL_OUTPUT_SCOPE")
    path = root / directory.rstrip("/")
    need(not os.path.lexists(path), "HISTORICAL_NEW_DIRECTORY_REQUIRED")
    producer = capsule._historical_published_producer(root, conn, build_id)
    unpaid = _producer_engineering_unpaid(root, producer)
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    parent = path.parent.relative_to(root).as_posix()
    service._folder(root, parent + "/")
    path.mkdir()  # Exclusive even if a concurrent directory appeared after preflight.
    inputs.plain(path)
    reference, data_ref = _write_historical_producer(root, directory, producer)
    actual, actual_reference = capsule.read_producer_snapshot(root, conn, reference["path"], build_id)
    need(actual == producer and actual_reference == reference, "HISTORICAL_PUBLIC_READER_READBACK")
    record = {"schema": "MAIN_HISTORICAL_PUBLISHED_PRODUCER_EXPORT_V1",
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "producer_build_id": build_id, "producer_task_id": producer["build"]["task_id"],
        "producer": reference, "producer_data": data_ref,
        "original_main_pass_event_id": producer["main_pass"]["event_id"],
        "evidence_scope": capsule.HISTORICAL_PRODUCER_SCOPE,
        "inputs_current": False, "current_build_reuse_qualified": False,
        "current_mathematical_inputs_verified": False,
        "historical_native_interval_verified": True,
        "public_reader_readback_verified": True, "new_B2_credit": False,
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    export_ref = _write_receipt(root, directory + "export.json", record)
    return {"producer": reference, "producer_data": data_ref, "export": export_ref,
            "inputs_current": False, "mathematical_acceptance": False}


def _write_producer(root, directory, producer):
    """Keep raw producer records separate from the compact identity receipt."""
    if producer.get("schema") == capsule.HISTORICAL_PRODUCER_SCHEMA:
        return _write_historical_producer(root, directory, producer)
    data = {"schema": capsule.PRODUCER_DATA_SCHEMA,
            **{key: producer[key] for key in capsule.PRODUCER_DATA_FIELDS}}
    data_ref = service._write(root, directory + "producer-evidence.json", data)
    receipt = {"schema": capsule.PRODUCER_RECEIPT_SCHEMA,
        "producer_build_id": producer["build"]["build_id"],
        "producer_task_id": producer["build"]["task_id"],
        "subject": producer["subject"], "certification_inputs": producer["certification_inputs"],
        "producer_data": data_ref, "mathematical_acceptance": False}
    return _write_receipt(root, directory + "producer.json", receipt), data_ref


def _compact_observation(observed):
    # The actual Main event binds verified_metadata, whose original source/input
    # vector remains intact. This duplicate list grants no additional authority.
    return {key: value for key, value in observed.items() if key != "current_input_observations"}


def _reference_summary(parsed_metadata, summary):
    """Reference already validated complete records without a parallel data copy."""
    joined = summary["inputs"]
    need(joined.get("schema") == "LEAN_METADATA_DATA_FINGERPRINT_JOIN_V1",
         "REFERENCE_SUMMARY_BOUND_DATA_REQUIRED")
    query_ref = joined["data_binding"]["query"]
    inputs.reference(query_ref)
    query_raw = inputs.canonical(parsed_metadata["query"])
    need(query_ref["bytes"] == len(query_raw)
         and query_ref["sha256"] == hashlib.sha256(query_raw).hexdigest(),
         "REFERENCE_SUMMARY_QUERY_BINDING")
    result = {**summary, "schema": METADATA_REFERENCE_SCHEMA, "query": query_ref,
        "complete_targets_location": "BOUND_STDOUT_PARSED_TARGET_BY_NAME",
        "targets": {name: {"parsed_target_sha256": metadata.codec.digest(row),
            **{key: row[key] for key in ("axioms", "closure_axioms", "structural_extra_axioms")}}
            for name, row in parsed_metadata["targets"].items()}}
    # Both omitted vectors are exact portions of the already bound input basis.
    result["inputs"] = {key: value for key, value in joined.items()
                        if key not in {"schema", "root_inputs", "target_inputs"}}
    result["inputs"].update(complete_binding_sha256=metadata.codec.digest(joined),
        complete_binding_location="BOUND_BASIS_AND_NATIVE_DATA_OBSERVATION")
    if "semantic_inspection" in summary:
        companion = dict(summary["semantic_inspection"])
        companion["query_sha256"] = metadata.codec.digest(companion.pop("query"))
        companion["complete_query_location"] = "BOUND_QUERY_SEMANTIC_INSPECTION"
        result["semantic_inspection"] = companion
    return result


def _producer_snapshot(root, conn, relative, build_id):
    return capsule.read_producer_snapshot(root, conn, relative, build_id)


def _producer_engineering_unpaid(root, producer):
    return capsule.producer_engineering_unpaid(root, producer)


def _native_pass(root, conn, build_id, cls, kind):
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    need(row is not None and row["class"] == cls and row["build_kind"] == kind, "REAL_BUILD_REQUIRED")
    observed = build_terminal.terminal_observation(root, row, 0)
    def cached(actual_root, actual_row, rc):
        need(actual_root == root and dict(actual_row) == dict(row) and rc == 0, "EXACT_NATIVE_OBSERVER_ROW")
        return observed
    need(build_reuse.qualified_build_pass(conn, root, row, row["content_key"], row["content_fingerprint"],
         terminal_observer=cached), "REAL_NATIVE_MAIN_PASS_REQUIRED")
    event = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS' "
                         "ORDER BY event_id DESC LIMIT 1", (build_id,)).fetchone()
    need(event is not None and event["agent"] == "main", "REAL_MAIN_PASS_REQUIRED")
    payload = inputs.strict_json(event["payload"].encode())
    for key in ("verified_metadata", "verified_stdout"):
        need(key in observed and payload.get(key) == observed[key], "EXACT_VERIFIED_NATIVE_RAW")
    raw_metadata = inputs.strict_json(inputs.read_bound(root, observed["verified_metadata"]))
    need(observed["metadata_path"] == observed["verified_metadata"]["path"]
         and raw_metadata["stdout"] == observed["verified_stdout"], "NATIVE_STDOUT_BINDING")
    return dict(row), observed, dict(event), raw_metadata


def _recorded_native_pass(root, conn, build_id, cls, kind):
    """Read an immutable native interval, not the current build-reuse predicate.

    The native reader still verifies the full original V3 process/Job/wait chain.
    This join accepts only the latest actual Main PASS for that exact task/run;
    a historical observation never supplies current cache or mathematical L2.
    """
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    need(row is not None and (cls, kind) == ("B1", "LEAN_FILE")
         and row["class"] == cls and row["build_kind"] == kind
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0,
         "REAL_BUILD_REQUIRED")
    event = payload = None
    for candidate in conn.execute("SELECT * FROM events WHERE build_id=? "
            "AND event_type IN ('BUILD_PASS','BUILD_FAIL','PROGRESS') ORDER BY event_id DESC", (build_id,)):
        body = inputs.strict_json(candidate["payload"].encode())
        need(type(body) is dict, "RECORDED_NATIVE_EVENT_OBJECT")
        if candidate["event_type"] != "PROGRESS" or body.get("kind") == "BUILD_RESULT_UNQUALIFIED":
            event, payload = candidate, body
            break
    need(event is not None and event["event_type"] == "BUILD_PASS"
         and event["agent"] == "main" and event["task_id"] == row["task_id"]
         and event["run_id"] == row["run_id"], "REAL_MAIN_PASS_REQUIRED")
    need(payload.get("kind") == "BUILD_RESULT" and payload.get("class") == cls
         and payload.get("stale_input") is False and not payload.get("fingerprint_error")
         and payload.get("actual_process_kind") == "LAKE_CHILD"
         and payload.get("child_termination_reason") == ""
         and all(payload.get(key) is True for key in ("strict_inputs_current", "resource_quiescence_qualified",
             "execution_observed", "supervisor_exit_observed", "process_started",
             "resource_lock_receipt_present", "resource_lock_released"))
         and all(type(payload.get(key)) is int and payload[key] == 0
                 for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code"))
         and all(payload.get(key) == row["content_key"] for key in
                 ("content_key", "admission_content_key", "recomputed_content_key"))
         and all(payload.get(key) == row["content_fingerprint"] for key in
                 ("content_fingerprint", "recomputed_content_fingerprint")), "REAL_NATIVE_MAIN_PASS_REQUIRED")
    observed = build_terminal.historical_observation(root, row, 0)
    need(observed.get("terminal") is True and observed.get("child_returncode") == 0
         and observed.get("historical_native_interval_verified") is True
         and observed.get("evidence_scope") == "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
         and observed.get("mathematical_sources_current") is True
         and observed.get("inputs_current") is False
         and observed.get("resource_quiescence_qualified") is True, "REAL_NATIVE_MAIN_PASS_REQUIRED")
    for key in ("verified_metadata", "verified_stdout", "resource_observation"):
        need(key in observed and payload.get(key) == observed[key], "EXACT_VERIFIED_NATIVE_RAW")
    for key, field in (("original_wait", "ordinary_lean_original_wait"),
                       ("controller", "ordinary_lean_controller"), ("main_ack", "owned_job_main_ack"),
                       ("main_job_closure", "owned_job_main_closure")):
        need(key in observed and payload.get(field) == observed[key], "HISTORICAL_NATIVE_REF_JOIN")
    raw_metadata = inputs.strict_json(inputs.read_bound(root, observed["verified_metadata"]))
    need(observed["metadata_path"] == observed["verified_metadata"]["path"]
         and raw_metadata["stdout"] == observed["verified_stdout"], "NATIVE_STDOUT_BINDING")
    return dict(row), observed, dict(event), raw_metadata


def _producer(root, conn, build_id):
    row, observed, passed, _raw_metadata = _native_pass(root, conn, build_id, "B2", "LAKE_MODULE")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(task is not None, "REAL_LEAF_TASK")
    card = json.loads(task["jsonl_raw"])
    parsed = contracts.parse_task(card)
    need(parsed["kind"] == "LEAF" and parsed["build_target"] == row["validated_target"]
         and parsed["source"]["sha256"] == row["source_fingerprint"], "EXACT_PUBLISHED_LEAF_TASK")
    module = observed.get("module_artifact_observation")
    need(type(module) is dict and (module.get("recipe"), module.get("origin_observation"))
         in publication.RECIPE_ORIGINS.items() and module.get("current") is True
         and module.get("source_artifact_assurance") == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD", "FRESH_PUBLISHED_LEAF")
    cert = parsed["input_binding"]
    event = conn.execute("SELECT * FROM events WHERE event_id=?", (cert["basis_authority"]["event_id"],)).fetchone()
    need(event is not None, "ACTUAL_PARENT_AUTHORITY")
    authority = inputs.authority_event(dict(event), cert["basis_authority"])
    parent_refs = inputs.validate_authority(root, authority, build_kind="LAKE_MODULE", target=row["validated_target"],
                                            basis_reference=cert["basis"])
    output = publication.read_record(root, module["binding"])
    refs = [*(observed[k] for k in ("original_wait", "controller", "main_ack", "main_job_closure",
                                  "verified_metadata", "verified_stdout")),
        *(module[k] for k in ("source", "before", "binding", "publication", "setup_snapshot")),
        output["source_snapshot"], *output["outputs"].values(),
        *(item["binding"] for item in module["outputs"].values()),
        *(cert[k] for k in ("manifest", "basis", "setup")), *inputs.publication_references(cert), *parent_refs,
        parsed["subject"]["frozen_statement"]]
    distinct = {}
    for ref in refs:
        inputs.reference(ref)
        need(ref["path"] not in distinct or distinct[ref["path"]] == ref, "CONFLICTING_PRODUCER_EVIDENCE")
        distinct[ref["path"]] = ref
    value = {"schema": capsule.PRODUCER_SCHEMA, "build": row, "main_pass": passed,
        "observation": observed, "subject": parsed["subject"], "certification_inputs": cert,
        "basis_authority_event": dict(event), "evidence_refs": [distinct[p] for p in sorted(distinct)],
        "mathematical_acceptance": False}
    capsule.validate_producer_ledger(conn, root, value)
    return value


def prepare_observe(root, conn, *, task_id, producer_build_id, reader_toolchain_snapshot,
                    producer_snapshot="", semantic_fqns=()):
    """One private planning lifetime; no retained paths survive preparation."""
    with inputs.planning_paths._planning_scope():
        return _prepare_observe(root, conn, task_id=task_id, producer_build_id=producer_build_id,
            reader_toolchain_snapshot=reader_toolchain_snapshot, producer_snapshot=producer_snapshot,
            semantic_fqns=semantic_fqns)


def _prepare_observe(root, conn, *, task_id, producer_build_id, reader_toolchain_snapshot,
                     producer_snapshot="", semantic_fqns=()):
    root = inputs.plain(root)
    directory = service._directory(task_id, "OBSERVE")
    if producer_snapshot:
        # _derive_basis below pays the original publication check before admission.
        # Public _producer_snapshot remains strict; no validated flag is accepted.
        producer, snapshot_ref = capsule._read_producer_snapshot_evidence(
            root, conn, producer_snapshot, producer_build_id)
    else:
        producer, snapshot_ref = _producer(root, conn, producer_build_id), None
    unpaid = _producer_engineering_unpaid(root, producer)
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    producer = {**producer, "observation": _compact_observation(producer["observation"])}
    reader_ref = service._current_ref(root, reader_toolchain_snapshot)
    service._folder(root, directory)
    producer_ref, producer_data_ref = _write_producer(root, directory, producer)
    context = capsule.headers._reader_context(root, reader_ref)
    basis = capsule._derive_basis(root, producer_reference=producer_ref,
        reader_toolchain_reference=reader_ref, context=context)
    basis_ref = service._write(root, directory + "basis.json", basis)
    q = metadata.query(producer["build"]["validated_target"], producer["subject"]["fqns"])
    lossless = task_id.endswith("-SEMANTIC-COMPACT-LOSSLESS-V2")
    semantic_only = lossless or task_id.endswith("-SEMANTIC-COMPACT-V1")
    need(not semantic_only or bool(semantic_fqns), "SEMANTIC_OBSERVER_EXPORTS_REQUIRED")
    full_scope = task_id.endswith(("-FULL-SCOPE-V3", "-FULL-SCOPE-V3-COMPACT-WIRE-V2"))
    need(not full_scope or bool(semantic_fqns), "FULL_SCOPE_SEMANTIC_EXPORTS_REQUIRED")
    if semantic_only:
        q = metadata.semantic_observer_query(q, exports=list(semantic_fqns), modules=basis["modules"])
    elif full_scope:
        q = metadata.query_with_full_scope_companion(q, exports=list(semantic_fqns), modules=basis["modules"])
    elif semantic_fqns:
        imports = {name: row["imports"] for name, row in basis["modules"].items()}
        q = metadata.query_with_companion(q, exports=list(semantic_fqns),
            scope_modules=metadata.local_module_scope(q["target_module"], imports), loaded_regions=True)
    if task_id.endswith("-COMPACT-WIRE-V2"):
        q = metadata.query_with_compact_wire(q)
    query_ref = service._write(root, directory + "query.json", q)
    setup = capsule._reader_setup_from_context(root, basis_reference=basis_ref,
        reader_toolchain_reference=reader_ref, context=context)
    setup_ref = service._write(root, directory + "reader_setup.json", setup)
    source = metadata.render_source(query_value=q, scope_modules=sorted(basis["modules"])).encode("utf-8")
    if lossless:
        impl = capsule._lossless_v2_owner(root)
        selected = dict(producer=producer_ref, basis=basis_ref, query=query_ref, reader_toolchain=reader_ref, reader_setup=setup_ref)
        impl.check_location(directory+"bounded_inspector.lean", selected, q)
        source=impl.render(source.decode("utf-8"),selected).encode("utf-8")
    source_ref = service._write(root, directory + "bounded_inspector.lean", source, raw=True)
    binding = {"schema": capsule.TASK_SCHEMA, "basis": basis_ref, "query": query_ref,
               "reader_toolchain": reader_ref, "reader_setup": setup_ref, "producer": producer_ref}
    refs = [source_ref, *(binding[k] for k in capsule.REFERENCE_FIELDS), producer_data_ref,
            producer["subject"]["frozen_statement"]]
    card = service._card(task_id, "OBSERVE", source_ref["path"], directory, refs)
    card.update(lane="verification", task_class="INTEGRATION", build_class="B1",
        artifact_metadata_inputs=binding, certification_subject=producer["subject"],
        requires_proof_route=False, independent_verification=False,
        deliverable="Bounded actual type, axioms and complete dependency observation of one published leaf.",
        acceptance_condition="Real native Main PASS and exact bound metadata; parent L2, independent L3 and asset L4 remain unpaid.",
        next_on_success="Join the compact observation to valid parent evidence and independent S-L review before Main asset settlement.")
    if semantic_only:
        card.update(deliverable="Exact semantic type/body-use observation of all declared roots and the complete local source scope.",
            acceptance_condition="Real Main native PASS and exact compact semantic parser; full joint ancestor DISCOVER/REPLAY, independent L3 and Main L4 remain unpaid.",
            next_on_success="Pay the full joint ancestor DAG in a separately admitted DISCOVER/REPLAY before any mathematical settlement.")
    capsule._plan(root, binding_value=binding, build_kind="LEAN_FILE", target=source_ref["path"],
        source_fingerprint=source_ref["sha256"], context=context, derived_basis=basis, prepared_setup=setup)
    proposal = service._proposal(root, directory, card)
    package = {"schema": (impl.PACKAGE if lossless else metadata.SEMANTIC_OBSERVER_PACKAGE_SCHEMA if semantic_only else PACKAGE_SCHEMA),
        "task_id": task_id, "binding": binding,
        "source": source_ref, "subject": producer["subject"], "producer_build_id": producer_build_id,
        "admission": proposal, "mathematical_acceptance": False}
    return {"package": _write_receipt(root, directory + "preparation.json", package), "admission": proposal,
        "task_id": task_id, "transaction_id": "TX-" + task_id.split("-", 3)[3] + "-01",
        "native_execution": False, "mathematical_acceptance": False,
        "producer_snapshot": snapshot_ref, "engineering_unpaid": unpaid}





def qualified_observe_context(root, conn, *, package_path, build_id):
    """Read-only historical consumption; the receipt writer keeps its own issuance path."""
    return lineage.qualified_observe_context(root, conn, package_path=package_path, build_id=build_id)


def qualify_observe(root, conn, *, package_path, build_id):
    """Write bounded receipts only after the common read-only authority check."""
    root = inputs.plain(root)
    # Initial issuance records that exact historical native interval. It does
    # not request current build-cache or current-mathematical-input reuse.
    context = lineage.recorded_observe_context(root, conn, package_path=package_path, build_id=build_id)
    package_ref, package, directory, row, observed, passed, parsed_metadata, joined, unpaid = (
        context[k] for k in ("package_ref", "package", "directory", "row", "observed",
                            "passed", "metadata", "input_binding", "engineering_unpaid"))
    need(observed.get("evidence_scope") == "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
         and observed.get("inputs_current") is False
         and observed.get("mathematical_sources_current") is False, "RECORDED_OBSERVATION_SCOPE")
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    lossless = package["task_id"].endswith("-SEMANTIC-COMPACT-LOSSLESS-V2")
    if lossless:
        impl = capsule._lossless_v2_owner(root)
        need(package["schema"] == impl.PACKAGE and parsed_metadata.get("outer_transport")==impl.wire.V, "LOSSLESS_ORIGINAL_PACKAGE")
        summary=impl.summary(parsed_metadata,observed["verified_stdout"],joined)
    else:
        summary = metadata.compact_summary(parsed_metadata, stdout_reference=observed["verified_stdout"],
            input_binding=joined, summary_schema=metadata.SUMMARY_SCHEMA_V2)
    pass_ref = _write_receipt(root, directory + "observer_main_pass.json", passed)
    observation_ref = _write_receipt(root, directory + "native_observation-historical-v1.json", _compact_observation(observed))
    result = {"schema": RECEIPT_SCHEMA_V2, "subject": package["subject"], "preparation": package_ref,
        "producer": package["binding"]["producer"], "producer_build_id": package["producer_build_id"],
        "observer_build_id": build_id, "observer_main_pass": pass_ref, "native_observation": observation_ref,
        "metadata": summary, "native_observation_qualified": True, "parent_l2_qualified": False,
        "native_evidence_scope": observed["evidence_scope"],
        "current_mathematical_inputs_rechecked": False, "current_build_reuse_qualified": False,
        "mathematical_acceptance": False, "l2": "UNPAID_TRUSTED_PARENT_PROVENANCE",
        "semantic_review_requirement": ("LIGHTWEIGHT_TYPE_USE_CONSUMER" if package["subject"]["source_grade"] == "TECHNICAL_HELPER"
                                         else "INDEPENDENT_DEEP_S_L"),
        "l3": "PENDING_INDEPENDENT_REVIEW", "l4": "NOT_SETTLED", "engineering_unpaid": unpaid}
    if parsed_metadata["schema"] == metadata.SEMANTIC_OBSERVER_OBSERVATION_SCHEMA:
        result.update(schema=("LEAN_COMPACT_SEMANTIC_OBSERVER_LOSSLESS_RECEIPT_V2" if lossless else SEMANTIC_RECEIPT_SCHEMA), complete_dependency_graph_observed=False,
            fresh_kernel_replay=False, l2="UNPAID_COMPLETE_JOINT_ANCESTOR_DISCOVER_AND_REPLAY")
        result["semantic_inspection"] = result.pop("metadata")
        need(len(inputs.canonical(result)) < 10000, "ENGINEERING_ERROR:DAILY_RECEIPT_SIZE_LIMIT")
    if len(inputs.canonical(result)) >= 10000:
        result["metadata"] = _reference_summary(parsed_metadata, summary)
        need(len(inputs.canonical(result)) < 10000, "ENGINEERING_ERROR:DAILY_RECEIPT_SIZE_LIMIT")
    return {"receipt": _write_receipt(root, directory + "result.json", result), "observer_build_id": build_id,
            "native_observation_qualified": True, "mathematical_acceptance": False,
            "l2": result["l2"], "l3": result["l3"], "l4": result["l4"], "engineering_unpaid": unpaid,
            "native_evidence_scope": result["native_evidence_scope"],
            "current_mathematical_inputs_rechecked": False, "current_build_reuse_qualified": False}


ANCESTOR_PACKAGE_SCHEMA = "LEAN_ANCESTOR_PREPARATION_V1"
ANCESTOR_RECEIPT_SCHEMA = "LEAN_ANCESTOR_PHASE_RECEIPT_V1"
ANCESTOR_PHASES = frozenset({"prepare-ancestor-discover", "qualify-ancestor-discover",
                           "prepare-ancestor-replay", "qualify-ancestor-replay"})


def _ancestor_main_directory(task_id):
    directory = service._directory(task_id, "ANCESTOR")
    return directory.rsplit("/", 2)[0] + "/main/" + task_id + "/"


def _ancestor_root_scope_from_observer(root, conn, *, package_path, build_id, producer):
    """Only an actual qualified observer supplies new explicit ancestor roots."""
    context = qualified_observe_context(root, conn, package_path=package_path, build_id=build_id)
    need(context["producer"] == producer and context["package"]["subject"] == producer["subject"],
         "ANCESTOR_ROOT_SAME_PRODUCER")
    need(not context["engineering_unpaid"], "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID")
    query, parsed = context["query"], context["metadata"]
    need(query["schema"] in metadata.COMPANION_QUERY_SCHEMAS
         and query["fqns"] == sorted(producer["subject"]["fqns"])
         and query["target_module"] == producer["build"]["validated_target"],
         "ANCESTOR_ROOT_QUALIFIED_COMPANION_REQUIRED")
    actual = parsed.get("semantic_inspection")
    need(type(actual) is dict and type(actual.get("header")) is dict,
         "ANCESTOR_ROOT_ACTUAL_EXPORTS_REQUIRED")
    roots = actual["header"].get("exports")
    need(roots == query["semantic_inspection"]["exports"]
         and set(query["fqns"]) < set(roots)
         and all(name in parsed["declarations"] and name in actual["declarations"]
                 and actual["declarations"][name]["declaring_module"] == query["target_module"]
                 for name in roots), "ANCESTOR_ROOT_ACTUAL_EXPORT_SCOPE")
    package, observed, passed = context["package"], context["observed"], context["passed"]
    return {"schema": capsule.ANCESTOR_ROOT_SCOPE_SCHEMA, "subject": producer["subject"],
        "producer": package["binding"]["producer"], "observer_package": context["package_ref"],
        "observer_build_id": context["row"]["build_id"],
        "observer_main_pass": {"event_id": passed["event_id"], "row_sha256": metadata.codec.digest(passed)},
        "observer_query": package["binding"]["query"], "observer_source": package["source"],
        "observer_stdout": observed["verified_stdout"], "observer_metadata": observed["verified_metadata"],
        "roots": roots, "declaration_graph_sha256": parsed["declaration_graph_sha256"],
        "semantic_segment_sha256": actual["raw_sha256"]}


def _cross_module_ancestor_root_scope_from_observer(root, conn, *, package_path, build_id, producer):
    """Only an actual qualified observer supplies new explicit ancestor roots."""
    context = qualified_observe_context(root, conn, package_path=package_path, build_id=build_id)
    need(context["producer"] == producer and context["package"]["subject"] == producer["subject"],
         "ANCESTOR_ROOT_SAME_PRODUCER")
    need(not context["engineering_unpaid"], "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID")
    query, parsed = context["query"], context["metadata"]
    need(query["schema"] == metadata.FULL_SCOPE_COMPANION_QUERY_SCHEMA
         and query["fqns"] == sorted(producer["subject"]["fqns"])
         and query["target_module"] == producer["build"]["validated_target"],
         "ANCESTOR_ROOT_QUALIFIED_COMPANION_REQUIRED")
    selection = capsule.cross_module_ancestor_root_selection(query, parsed)
    actual = parsed["semantic_inspection"]
    roots = selection["roots"]
    package, observed, passed = context["package"], context["observed"], context["passed"]
    return {"schema": capsule.CROSS_MODULE_ANCESTOR_ROOT_SCOPE_SCHEMA, "subject": producer["subject"],
        "producer": package["binding"]["producer"], "observer_package": context["package_ref"],
        "observer_build_id": context["row"]["build_id"],
        "observer_main_pass": {"event_id": passed["event_id"], "row_sha256": metadata.codec.digest(passed)},
        "observer_query": package["binding"]["query"], "observer_source": package["source"],
        "observer_stdout": observed["verified_stdout"], "observer_metadata": observed["verified_metadata"],
        "roots": roots, "scope_modules": selection["scope_modules"],
        "declaration_origins": selection["declaration_origins"],
        "declaration_graph_sha256": parsed["declaration_graph_sha256"],
        "semantic_segment_sha256": actual["raw_sha256"]}



def _read_ancestor_package(root, conn, package_path):
    reference = service._current_ref(root, package_path)
    value = inputs.strict_json(inputs.read_bound(root, reference, limit=29999))
    need(type(value) is dict and set(value) == {"schema", "task_id", "mode", "binding", "source", "subject",
         "producer_build_id", "admission", "mathematical_acceptance"}
         and value["schema"] == ANCESTOR_PACKAGE_SCHEMA and value["mode"] in {"DISCOVER", "REPLAY"}
         and value["mathematical_acceptance"] is False, "ANCESTOR_PACKAGE_SCHEMA")
    directory = service._directory(value["task_id"], "ANCESTOR")
    need(package_path == directory + "preparation.json"
         and value["source"]["path"] == directory + "bounded_inspector.lean", "ANCESTOR_PACKAGE_PATH")
    binding = capsule.ancestor_binding(value["binding"])
    main_directory = _ancestor_main_directory(value["task_id"])
    need(binding["query"]["path"] == main_directory + "query.json"
         and binding["phase_context"]["path"] == main_directory + "phase_context.json", "ANCESTOR_MAIN_INPUT_PATHS")
    proposal = inputs.strict_json(inputs.read_bound(root, value["admission"], limit=29999))
    need(type(proposal) is list and len(proposal) == 1 and type(proposal[0]) is dict
         and set(proposal[0]) == {"op", "record"} and proposal[0]["op"] == "CREATE_FOLLOWUP_TASK",
         "ANCESTOR_ADMISSION_PROPOSAL")
    proposed = contracts.parse_task(proposal[0]["record"])
    row = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (value["task_id"],)).fetchone()
    need(row is not None, "ANCESTOR_ACTUAL_TASK")
    actual = contracts.parse_task(inputs.strict_json(row["jsonl_raw"].encode()))
    need(actual == proposed and actual["kind"] == "ANCESTOR"
         and actual["input_binding"] == binding and actual["subject"] == value["subject"]
         and actual["source"] == {k: value["source"][k] for k in ("path", "sha256")},
         "ANCESTOR_SIGNED_PACKAGE")
    query = ancestor.query_checked(inputs.strict_json(inputs.read_bound(root, binding["query"])))
    need(query["schema"] == ancestor.QUERY_SCHEMA_V3 and query["mode"] == value["mode"], "ANCESTOR_PACKAGE_QUERY")
    phase, _refs = capsule.ancestor_phase_context(root, binding, query)
    capsule.validate_ancestor_phase_ledger(conn, root, binding)
    producer = capsule.producer_value(root, binding["producer"])
    capsule.validate_producer_ledger(conn, root, producer)
    need(producer["build"]["build_id"] == value["producer_build_id"]
         and producer["subject"] == value["subject"], "ANCESTOR_PACKAGE_PRODUCER")
    need(query["requested_roots"] == capsule.ancestor_requested_roots(root, binding, producer),
         "ANCESTOR_PACKAGE_QUERY")
    if binding["schema"] == capsule.ANCESTOR_ROOT_TASK_SCHEMA:
        recorded, _package, _refs = capsule.read_any_ancestor_root_scope(root, binding["root_scope"], producer=producer)
        selector = (_semantic_ancestor_root_scope_from_observer
                    if recorded["schema"] == capsule.SEMANTIC_ANCESTOR_ROOT_SCOPE_SCHEMA else
                    _cross_module_ancestor_root_scope_from_observer
                    if recorded["schema"] == capsule.CROSS_MODULE_ANCESTOR_ROOT_SCOPE_SCHEMA
                    else _ancestor_root_scope_from_observer)
        actual_roots = selector(root, conn,
            package_path=recorded["observer_package"]["path"], build_id=recorded["observer_build_id"], producer=producer)
        need(actual_roots == recorded, "ANCESTOR_ROOT_QUALIFIED_SOURCE_CHANGED")
    return reference, value, directory, query, phase, producer


def _ancestor_context(root, conn, *, package_path, build_id, mode):
    """Original native evidence plus the original parser, with no supplied verdict."""
    reference, package, directory, query, phase, producer = _read_ancestor_package(root, conn, package_path)
    need(query["mode"] == mode, "ANCESTOR_PHASE_MODE")
    native = ancestor.validate_native_build(root, build_id, target=package["source"], strict_issuance=True)
    need(native["row"]["task_id"] == package["task_id"], "ANCESTOR_NATIVE_TASK")
    raw_metadata = native["metadata"]
    need(capsule.recorded_binding(raw_metadata["subject"]) == package["binding"]
         and capsule.input_profile_allows(package["binding"], raw_metadata["subject"].get("input_profile")),
         "ANCESTOR_ORIGINAL_NATIVE_BINDING")
    data = capsule.ancestor_main_data_join(raw_metadata, native["build_pass_event"]["payload"])
    need(data.get("source") == package["source"] and data.get("binding") == package["binding"]
         and data.get("query_sha256") == ancestor.digest(query), "ANCESTOR_ORIGINAL_SOURCE_AND_QUERY")
    source = inputs.read_bound(root, package["source"], limit=inputs.MAX_SOURCE_BYTES)
    template = inputs.read_file(Path(root) / ancestor.template_path(query), limit=inputs.MAX_SOURCE_BYTES, retain=True)[0].decode("utf-8")
    need(source == ancestor.render_target(template, query).encode("utf-8"), "ANCESTOR_EXACT_RENDERER")
    parsed = ancestor.parse_output(ancestor.read_ref(root, native["stdout"], cap=query["limits"]["max_batch_bytes"]),
                                    query=query, require_replay=(mode == "REPLAY"))
    return {"reference": reference, "package": package, "directory": directory,
            "query": query, "phase": phase, "producer": producer, "native": native, "parsed": parsed}


def prepare_ancestor_discover(root, conn, *, task_id, producer_build_id, reader_toolchain_snapshot,
                               limits_path, producer_snapshot="", root_observer_package="", root_observer_build_id=""):
    """Prepare a separately admitted Worker task; do not launch or certify."""
    root = inputs.plain(root)
    limits_ref = service._current_ref(root, limits_path)
    limits = ancestor.limits_checked(inputs.strict_json(inputs.read_bound(root, limits_ref, limit=29999)))
    with inputs.planning_paths._planning_scope():
        if producer_snapshot:
            producer, _ = capsule._read_producer_snapshot_evidence(root, conn, producer_snapshot, producer_build_id)
        else:
            producer = _producer(root, conn, producer_build_id)
        reader_ref = service._current_ref(root, reader_toolchain_snapshot)
        need(bool(root_observer_package) == bool(root_observer_build_id), "ANCESTOR_ROOT_OBSERVER_PAIR")
        semantic_roots = task_id.endswith("-SEMANTIC-COMPACT-ROOTS-V1")
        need(not semantic_roots or bool(root_observer_package), "SEMANTIC_ANCESTOR_REAL_OBSERVER_REQUIRED")
        cross_module = task_id.endswith("-CROSS-MODULE-V2")
        need(not cross_module or bool(root_observer_package), "CROSS_ANCESTOR_REAL_OBSERVER_REQUIRED")
        selector = (_semantic_ancestor_root_scope_from_observer if semantic_roots else
                    _cross_module_ancestor_root_scope_from_observer
                    if cross_module else _ancestor_root_scope_from_observer)
        root_scope = (selector(root, conn, package_path=root_observer_package,
            build_id=root_observer_build_id, producer=producer) if root_observer_package else None)
        return _prepare_ancestor(root, conn, task_id=task_id, producer=producer, reader_ref=reader_ref,
                                 limits=limits, discovery=None, root_scope=root_scope)



def prepare_parent_delta(root, conn, *, task_id, producer_build_id, reader_toolchain_snapshot,
                         limits_path, parent_asset_id, parent_transaction_id, producer_snapshot=""):
    """Normal ANCESTOR task for unpaid values; parent qualification is read anew."""
    root = inputs.plain(root)
    limits_ref = service._current_ref(root, limits_path)
    limits = ancestor.limits_checked(inputs.strict_json(inputs.read_bound(root, limits_ref, limit=29999)))
    parent = current_lineage.registered_parent_context(root, parent_asset_id, parent_transaction_id)
    with inputs.planning_paths._planning_scope():
        producer = (capsule._read_producer_snapshot_evidence(root, conn, producer_snapshot,
                    producer_build_id)[0] if producer_snapshot else _producer(root, conn, producer_build_id))
        need(producer["subject"]["asset_id"] != parent_asset_id, "DELTA_NEW_ASSET_REQUIRED")
        return _prepare_ancestor(root, conn, task_id=task_id, producer=producer,
            reader_ref=service._current_ref(root, reader_toolchain_snapshot), limits=limits,
            discovery=None, parent=parent)


def qualify_parent_delta(root, conn, *, package_path, build_id):
    """Reuse only the actual new delta native interval; no asset acceptance."""
    root = inputs.plain(root)
    reference = service._current_ref(root, package_path)
    package = inputs.strict_json(inputs.read_bound(root, reference, limit=29999))
    need(package.get("schema") == ANCESTOR_PACKAGE_SCHEMA and package.get("mode") == "DELTA",
         "EXACT_DELTA_PACKAGE")
    binding = capsule.ancestor_binding(package["binding"])
    query = ancestor.query_checked(inputs.strict_json(inputs.read_bound(root, binding["query"])))
    phase, scope, _ = delta_inputs.read_phase(root, binding, query)
    parent = current_lineage.registered_parent_context(root, scope["asset_id"], scope["transaction_id"])
    directory, main_directory = service._directory(package["task_id"], "ANCESTOR"), _ancestor_main_directory(package["task_id"])
    need(reference["path"] == directory + "preparation.json", "DELTA_PACKAGE_PATH")
    evidence = {"schema": delta_inputs.EVIDENCE_SCHEMA, "preparation": reference,
        "build_id": build_id, "parent_scope": phase["parent_scope"]}
    evidence_ref = _write_receipt(root, main_directory + "evidence.json", evidence)
    validated = parent_delta.validate_result(root, evidence_ref, parent)
    value = {"schema": ANCESTOR_RECEIPT_SCHEMA, "mode": "DELTA", "preparation": reference,
        "build_id": build_id, "main_event_id": validated["actual_build"]["build_pass_event"]["event_id"],
        "evidence": evidence_ref, "closure_sha256": validated["closure_sha256"],
        "counts": validated["counts"], "assurance_partition": validated["assurance_partition"],
        "ancestor_kernel_qualified": True, "fresh_kernel_replay": False,
        "whole_environment_qualified": False, "mathematical_acceptance": False,
        "l2": "ANCESTOR_KERNEL_ONLY_ASSET_GATES_PENDING",
        "l3": "PENDING_INDEPENDENT_REVIEW", "l4": "NOT_SETTLED"}
    return {"receipt": _write_receipt(root, directory + "result.json", value), "evidence": evidence_ref,
        **{key: value[key] for key in ("mode", "build_id", "ancestor_kernel_qualified",
                                     "fresh_kernel_replay", "mathematical_acceptance", "l2", "l3", "l4")}}


def prepare_ancestor_replay(root, conn, *, task_id, discovery_package, discovery_build_id):
    """Capture Main's actual before inputs after authenticating a real DISCOVER."""
    root = inputs.plain(root)
    discovery = _ancestor_context(root, conn, package_path=discovery_package,
                                  build_id=discovery_build_id, mode="DISCOVER")
    need(task_id != discovery["package"]["task_id"], "ANCESTOR_NEW_REPLAY_TASK")
    with inputs.planning_paths._planning_scope():
        return _prepare_ancestor(root, conn, task_id=task_id, producer=discovery["producer"],
            reader_ref=discovery["package"]["binding"]["reader_toolchain"],
            limits=discovery["query"]["limits"], discovery=discovery)


def _prepare_ancestor(root, conn, *, task_id, producer, reader_ref, limits, discovery, root_scope=None, parent=None):
    directory, main_directory = service._directory(task_id, "ANCESTOR"), _ancestor_main_directory(task_id)
    unpaid = _producer_engineering_unpaid(root, producer)
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    service._folder(root, directory)
    service._folder(root, main_directory)
    root_scope_ref = None
    if discovery is None:
        if root_scope is None:
            compact = {**producer, "observation": _compact_observation(producer["observation"])}
            producer_ref, data_ref = _write_producer(root, directory, compact)
            producer_data_refs = [data_ref]
        else:
            producer_ref = root_scope["producer"]
            producer_data_refs = capsule._producer_value(root, producer_ref)[1]
            root_scope_ref = _write_receipt(root, main_directory + "root_scope.json", root_scope)
    else:
        producer_ref = discovery["package"]["binding"]["producer"]
        producer_data_refs = capsule._producer_value(root, producer_ref)[1]
        root_scope_ref = discovery["package"]["binding"].get("root_scope")
    context = capsule.headers._reader_context(root, reader_ref)
    basis = capsule._derive_basis(root, producer_reference=producer_ref, reader_toolchain_reference=reader_ref,
                                   context=context)
    basis_ref = service._write(root, directory + "basis.json", basis)
    setup = capsule._reader_setup_from_context(root, basis_reference=basis_ref,
        reader_toolchain_reference=reader_ref, context=context)
    setup_ref = service._write(root, directory + "reader_setup.json", setup)
    query = capsule.ancestor_query_from_context(root, producer=producer, setup=setup,
        reader_reference=reader_ref, context=context, limits=limits, root_scope=root_scope_ref)
    phase = {"schema": capsule.ANCESTOR_PHASE_SCHEMA, "mode": "DISCOVER", "discovery_build_id": None,
        "discovery_query": None, "discovery_target": None, "discovery_stdout": None, "before": None}
    if parent is not None:
        need(discovery is None and root_scope is None, "DELTA_SINGLE_NEW_NATIVE_PHASE")
        scope = parent_delta.scope_from_parent(root, parent)
        parent_ref = service._write(root, main_directory + "parent_scope.json", scope)
        query = ancestor_query.parent_delta_query(query, ancestor.digest(scope), scope["kernel"]["declarations"])
        phase = {"schema": delta_inputs.PHASE_SCHEMA, "mode": "DELTA", "parent_scope": parent_ref}
    if discovery is not None:
        query = capsule._ancestor_transport(root, discovery["package"]["binding"]["query"],
                                             query, discovery["query"])
        need(query == discovery["query"], "ANCESTOR_DISCOVERY_DOMAIN_CHANGED")
        # This is actual Main capture, never caller-provided JSON/paid data. The
        # final original validator checks this against replay time and current bytes.
        before = ancestor.capture_inputs(root, discovery["parsed"], schema=ancestor.SNAPSHOT_SCHEMA_V2)
        before_path = main_directory + "before.json"
        if (root / before_path).exists():
            before_ref = service._current_ref(root, before_path)
            original_before = inputs.strict_json(inputs.read_bound(root, before_ref))
            ancestor._snapshot_checked(original_before, discovery["parsed"])
            need(original_before["schema"] == ancestor.SNAPSHOT_SCHEMA_V2
                 and ancestor.snapshot_relevant_payload(original_before) == ancestor.snapshot_relevant_payload(before)
                 and original_before["packages"] == before["packages"], "ANCESTOR_EXISTING_BEFORE_CHANGED")
        else:
            before_ref = service._write(root, before_path, before)
        query = ancestor.query_checked({**query, "mode": "REPLAY",
            "expected_closure_sha256": discovery["parsed"]["closure_sha256"],
            "before_snapshot_sha256": before_ref["sha256"]})
        phase = {"schema": capsule.ANCESTOR_PHASE_SCHEMA, "mode": "REPLAY",
            "discovery_build_id": discovery["native"]["row"]["build_id"],
            "discovery_query": discovery["package"]["binding"]["query"],
            "discovery_target": discovery["package"]["source"], "discovery_stdout": discovery["native"]["stdout"],
            "before": before_ref}
    # Old embedded DISCOVER evidence keeps its exact embedded REPLAY transport.
    # New non-DELTA tasks freeze an explicit file transport before rendering.
    if parent is None and (discovery is None or ancestor_query.uses_query_file(discovery["query"])):
        query = ancestor_query.query_with_file_encoding(
            query, (root / (main_directory + "query.json")).as_posix())
    query_ref = service._write(root, main_directory + "query.json", query)
    phase_ref = _write_receipt(root, main_directory + "phase_context.json", phase)
    template = inputs.read_file(root / ancestor.template_path(query), limit=inputs.MAX_SOURCE_BYTES, retain=True)[0].decode("utf-8")
    source_ref = service._write(root, directory + "bounded_inspector.lean",
        ancestor.render_target(template, query).encode("utf-8"), raw=True)
    binding = {"schema": capsule.ANCESTOR_TASK_SCHEMA, "basis": basis_ref, "query": query_ref,
        "reader_toolchain": reader_ref, "reader_setup": setup_ref, "producer": producer_ref,
        "phase_context": phase_ref}
    if root_scope_ref is not None:
        binding.update(schema=capsule.ANCESTOR_ROOT_TASK_SCHEMA, root_scope=root_scope_ref)
    refs = [source_ref, *(binding[k] for k in capsule.ancestor_reference_fields(binding)),
            *producer_data_refs, producer["subject"]["frozen_statement"]]
    card = service._card(task_id, "ANCESTOR", source_ref["path"], directory, refs)
    card.update(lane="verification", task_class="INTEGRATION", build_class="B1",
        artifact_ancestor_inputs=binding, certification_subject=producer["subject"],
        requires_proof_route=False, independent_verification=False,
        deliverable="Original native ancestor " + phase["mode"] + " with complete bound type/body/structural closure.",
        acceptance_condition="Actual original Main native evidence and original ancestor validator; independent semantics and asset settlement remain unpaid.",
        next_on_success="Use complete original kernel replay in the existing asset gates; preserve separate L3 and Main L4.")
    capsule.validate_ancestor_phase_ledger(conn, root, binding)
    capsule._plan(root, binding_value=binding, build_kind="LEAN_FILE", target=source_ref["path"],
        source_fingerprint=source_ref["sha256"], context=context, derived_basis=basis, prepared_setup=setup)
    proposal = service._proposal(root, directory, card)
    package = {"schema": ANCESTOR_PACKAGE_SCHEMA, "task_id": task_id, "mode": phase["mode"],
        "binding": binding, "source": source_ref, "subject": producer["subject"],
        "producer_build_id": producer["build"]["build_id"], "admission": proposal, "mathematical_acceptance": False}
    return {"package": _write_receipt(root, directory + "preparation.json", package), "admission": proposal,
        "task_id": task_id, "transaction_id": "TX-" + task_id.split("-", 3)[3] + "-01",
        "mode": phase["mode"], "native_execution": False, "ancestor_kernel_qualified": False,
        "mathematical_acceptance": False, "engineering_unpaid": unpaid}


def qualify_ancestor_discover(root, conn, *, package_path, build_id):
    context = _ancestor_context(root, conn, package_path=package_path, build_id=build_id, mode="DISCOVER")
    unpaid = _producer_engineering_unpaid(root, context["producer"])
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    value = {"schema": ANCESTOR_RECEIPT_SCHEMA, "mode": "DISCOVER", "preparation": context["reference"],
        "build_id": build_id, "main_event_id": context["native"]["build_pass_event"]["event_id"],
        "stdout": context["native"]["stdout"], "closure_sha256": context["parsed"]["closure_sha256"],
        "counts": context["parsed"]["counts"], "ancestor_kernel_qualified": False,
        "fresh_kernel_replay": False, "mathematical_acceptance": False,
        "l2": "UNPAID_REPLAY", "l3": "PENDING_INDEPENDENT_REVIEW", "l4": "NOT_SETTLED"}
    return {"receipt": _write_receipt(root, context["directory"] + "result.json", value),
            **{k: value[k] for k in ("mode", "build_id", "ancestor_kernel_qualified", "mathematical_acceptance", "l2", "l3", "l4")}}


def qualify_ancestor_replay(root, conn, *, package_path, build_id):
    root = inputs.plain(root)
    context = _ancestor_context(root, conn, package_path=package_path, build_id=build_id, mode="REPLAY")
    unpaid = _producer_engineering_unpaid(root, context["producer"])
    need(not unpaid, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID:"
         + ",".join(x["receipt"]["path"] for x in unpaid))
    package, phase, native = context["package"], context["phase"], context["native"]
    main_directory = _ancestor_main_directory(package["task_id"])
    after_path = main_directory + "after.json"
    if (root / after_path).exists():
        # Idempotent consumption preserves the original actual capture time.
        after_ref = service._current_ref(root, after_path)
    else:
        after = ancestor.capture_inputs(root, context["parsed"], schema=ancestor.SNAPSHOT_SCHEMA_V2)
        after_ref = service._write(root, after_path, after)
    evidence = {"schema": ancestor.EVIDENCE_SCHEMA, "query": package["binding"]["query"],
        "target": package["source"], "before": phase["before"], "after": after_ref, "build_id": build_id}
    evidence_ref = _write_receipt(root, main_directory + "evidence.json", evidence)
    # The only mathematical ancestor acceptance remains the original validator.
    validated = ancestor.validate_result(root, evidence_ref, strict_issuance=True)
    need(validated.get("fresh_kernel_replay") is True
         and validated.get("complete_required_ancestor_acceptance") is True
         and validated.get("requested_roots") == capsule.ancestor_requested_roots(
             root, package["binding"], context["producer"]), "ANCESTOR_ORIGINAL_FINAL_VALIDATOR")
    value = {"schema": ANCESTOR_RECEIPT_SCHEMA, "mode": "REPLAY", "preparation": context["reference"],
        "build_id": build_id, "main_event_id": native["build_pass_event"]["event_id"],
        "stdout": native["stdout"], "evidence": evidence_ref, "closure_sha256": validated["closure_sha256"],
        "counts": context["parsed"]["counts"], "ancestor_kernel_qualified": True,
        "fresh_kernel_replay": True, "mathematical_acceptance": False,
        "l2": "ANCESTOR_KERNEL_ONLY_ASSET_GATES_PENDING", "l3": "PENDING_INDEPENDENT_REVIEW", "l4": "NOT_SETTLED",
        "engineering_unpaid": unpaid}
    return {"receipt": _write_receipt(root, context["directory"] + "result.json", value), "evidence": evidence_ref,
            **{k: value[k] for k in ("mode", "build_id", "ancestor_kernel_qualified", "mathematical_acceptance", "l2", "l3", "l4")}}


def cmd_certify_leaf(args):
    if (getattr(args, "root_observer_package", "") or getattr(args, "root_observer_build_id", "")) and args.phase != "prepare-ancestor-discover":
        emit_err("CERTIFY_LEAF_REFUSED=ANCESTOR_ROOT_OBSERVER_PHASE")
        return 1
    if getattr(args, "ancestor_limits", "") and args.phase not in {"prepare-ancestor-discover", "prepare-parent-delta"}:
        emit_err("CERTIFY_LEAF_REFUSED=ANCESTOR_LIMITS_PHASE")
        return 1
    if getattr(args, "producer_snapshot", "") and args.phase not in {"prepare-observe", "prepare-ancestor-discover", "prepare-parent-delta"}:
        emit_err("CERTIFY_LEAF_REFUSED=PRODUCER_SNAPSHOT_PHASE")
        return 1
    if args.phase not in {"prepare-observe", "qualify-observe", "prepare-parent-delta", "qualify-parent-delta", *ANCESTOR_PHASES}:
        return service.cmd_certify_leaf(args)
    if not require_main_actor(args, "CERTIFY_LEAF"):
        return 1
    try:
        root = inputs.plain(Path(args.root))
        need(Path(args.db).resolve() == root / ".coord/state.sqlite", "CANONICAL_MAIN_DATABASE")
        with closing(connect_read_only(Path(args.db))) as conn:
            if args.phase == "prepare-observe":
                result = prepare_observe(root, conn, task_id=args.task_id, producer_build_id=args.build_id,
                    reader_toolchain_snapshot=args.reader_toolchain_snapshot,
                    producer_snapshot=getattr(args, "producer_snapshot", ""),
                    semantic_fqns=getattr(args, "fqns", ()))
            elif args.phase == "qualify-observe":
                result = qualify_observe(root, conn, package_path=args.package_path, build_id=args.build_id)
            elif args.phase == "prepare-parent-delta":
                result = prepare_parent_delta(root, conn, task_id=args.task_id, producer_build_id=args.build_id,
                    reader_toolchain_snapshot=args.reader_toolchain_snapshot, limits_path=args.ancestor_limits,
                    parent_asset_id=args.parent_asset_id, parent_transaction_id=args.parent_transaction_id,
                    producer_snapshot=getattr(args, "producer_snapshot", ""))
            elif args.phase == "qualify-parent-delta":
                result = qualify_parent_delta(root, conn, package_path=args.package_path, build_id=args.build_id)
            elif args.phase == "prepare-ancestor-discover":
                result = prepare_ancestor_discover(root, conn, task_id=args.task_id, producer_build_id=args.build_id,
                    reader_toolchain_snapshot=args.reader_toolchain_snapshot,
                    producer_snapshot=getattr(args, "producer_snapshot", ""), limits_path=args.ancestor_limits,
                    root_observer_package=getattr(args, "root_observer_package", ""),
                    root_observer_build_id=getattr(args, "root_observer_build_id", ""))
            elif args.phase == "qualify-ancestor-discover":
                result = qualify_ancestor_discover(root, conn, package_path=args.package_path, build_id=args.build_id)
            elif args.phase == "prepare-ancestor-replay":
                result = prepare_ancestor_replay(root, conn, task_id=args.task_id,
                    discovery_package=args.package_path, discovery_build_id=args.build_id)
            else:
                result = qualify_ancestor_replay(root, conn, package_path=args.package_path, build_id=args.build_id)
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        emit_err("CERTIFY_LEAF_REFUSED=" + str(exc))
        return 1


def _semantic_ancestor_root_scope_from_observer(root, conn, *, package_path, build_id, producer):
    """A real qualified semantic native run supplies roots, never a fabricated graph."""
    context = qualified_observe_context(root, conn, package_path=package_path, build_id=build_id)
    need(context["producer"] == producer and context["package"]["subject"] == producer["subject"],
         "ANCESTOR_ROOT_SAME_PRODUCER")
    need(not context["engineering_unpaid"], "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID")
    query, parsed = context["query"], context["metadata"]
    need(query["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA
         and query["fqns"] == sorted(producer["subject"]["fqns"])
         and query["target_module"] == producer["build"]["validated_target"],
         "SEMANTIC_ANCESTOR_QUALIFIED_OBSERVER_REQUIRED")
    selection = capsule.semantic_ancestor_root_selection(query, parsed)
    actual = parsed["semantic_inspection"]
    package, observed, passed = context["package"], context["observed"], context["passed"]
    return {"schema": capsule.SEMANTIC_ANCESTOR_ROOT_SCOPE_SCHEMA, "subject": producer["subject"],
        "producer": package["binding"]["producer"], "observer_package": context["package_ref"],
        "observer_build_id": context["row"]["build_id"],
        "observer_main_pass": {"event_id": passed["event_id"], "row_sha256": metadata.codec.digest(passed)},
        "observer_query": package["binding"]["query"], "observer_source": package["source"],
        "observer_stdout": observed["verified_stdout"], "observer_metadata": observed["verified_metadata"],
        "roots": selection["roots"], "scope_modules": selection["scope_modules"],
        "declaration_origins": selection["declaration_origins"],
        "semantic_declarations_sha256": metadata.compact_semantic.streaming_digest(actual["declarations"]),
        "semantic_segment_sha256": actual["raw_sha256"], "fresh_kernel_replay": False}
