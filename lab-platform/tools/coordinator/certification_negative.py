"""Main's fixed negative-regression preparation and evidence joins, never asset L4.

The single B1 collection run must come through the existing real Broker. A
separate exact fixture intent exercises the real pre-GO source SHA refusal.
Independent semantic review is deliberately not accepted as a caller Boolean.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3

import build_input_manifest as inputs
import build_request_queue as queue
import builds
import certification_negative_inputs as negative
import negative_review_acceptance as reviews
import certification_observe as observe
import certification_service as service
import certification_stale_olean as stale_olean
import certification_task_contract as contracts
from core import emit, emit_err, require_main_actor
from store import begin_immediate, connect, connect_read_only, emit_event, rollback


PACKAGE_SCHEMA = "LEAN_FIXED_NEGATIVE_PREPARATION_V1"
RECEIPT_SCHEMA = "LEAN_FIXED_NEGATIVE_NATIVE_RECEIPT_V1"
MUTATION_SCHEMA = "LEAN_FIXED_NEGATIVE_SOURCE_MUTATION_V1"
HASH_RECEIPT_SCHEMA = "LEAN_FIXED_NEGATIVE_HASH_REFUSAL_V1"
HASH_REASON = "BUILD_REQUEST_SOURCE_FINGERPRINT_MISMATCH"
PHASES = {"prepare-negative", "qualify-negative", "mutate-negative-source", "qualify-negative-hash",
          "qualify-negative-stale-olean", "prepare-negative-review", "settle-negative-review"}


def need(condition, reason):
    service.need(condition, "NEGATIVE:" + reason)


def prepare_negative(root, *, task_id, reader_toolchain_snapshot, purpose="COLLECT"):
    root = inputs.plain(root)
    directory = service._directory(task_id, "NEGATIVE")
    q = negative.query(purpose)
    reader = service._current_ref(root, reader_toolchain_snapshot)
    imports = negative.reader_scope(root, reader)
    setup = negative.headers.reader_setup(root, reader_toolchain_reference=reader)
    source = negative.render_source(query_value=q, scope_modules=sorted(imports)).encode()
    service._folder(root, directory)
    query = service._write(root, directory + "query.json", q)
    statement = service._write(root, directory + "statement.json", negative.FROZEN_SPEC)
    setup_ref = service._write(root, directory + "reader_setup.json", setup)
    source_ref = service._write(root, directory + "bounded_inspector.lean", source, raw=True)
    binding = {"schema": negative.TASK_SCHEMA, "query": query, "statement": statement,
               "reader_toolchain": reader, "reader_setup": setup_ref}
    refs = [source_ref, *(binding[key] for key in negative.REFERENCE_FIELDS)]
    card = service._card(task_id, "NEGATIVE", source_ref["path"], directory, refs)
    card.update(lane="verification", task_class="INTEGRATION", build_class="B1",
        artifact_negative_inputs=binding, requires_proof_route=False, independent_verification=False,
        deliverable="Fixed regression evidence only; no declaration can become a mathematical asset.",
        acceptance_condition="Specific actual native axiom refusals or exact Broker SHA refusal; independent S-L remains separate.",
        next_on_success="Retain typed regression evidence; never promote a fixture or claim mathematical L2/L3/L4.")
    negative.plan(root, binding_value=binding, build_kind="LEAN_FILE", target=source_ref["path"],
                  source_fingerprint=source_ref["sha256"])
    proposal = service._proposal(root, directory, card)
    package = {"schema": PACKAGE_SCHEMA, "task_id": task_id, "binding": binding, "source": source_ref,
               "purpose": purpose, "admission": proposal, "mathematical_acceptance": False}
    return {"package": service._write(root, directory + "preparation.json", package), "admission": proposal,
            "task_id": task_id, "native_execution": False, "mathematical_acceptance": False}


def _package(root, relative):
    ref = service._current_ref(root, relative)
    value = inputs.strict_json(inputs.read_bound(root, ref))
    need(type(value) is dict and set(value) == {"schema", "task_id", "binding", "source", "purpose",
         "admission", "mathematical_acceptance"} and value["schema"] == PACKAGE_SCHEMA
         and value["mathematical_acceptance"] is False, "PACKAGE_SCHEMA")
    directory = service._directory(value["task_id"], "NEGATIVE")
    need(relative == directory + "preparation.json" and value["source"]["path"] == directory + "bounded_inspector.lean",
         "PACKAGE_PATH")
    negative.binding(value["binding"])
    q = negative.checked_query(inputs.strict_json(inputs.read_bound(root, value["binding"]["query"])))
    need(q["purpose"] == value["purpose"] and inputs.read_bound(root, value["binding"]["statement"])
         == inputs.canonical(negative.FROZEN_SPEC), "PACKAGE_FIXED_PURPOSE")
    return ref, value, directory, q


def _signed_card(conn, package):
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (package["task_id"],)).fetchone()
    need(task is not None, "REAL_NEGATIVE_TASK")
    parsed = contracts.parse_task(json.loads(task["jsonl_raw"]))
    need(parsed["kind"] == "NEGATIVE" and parsed["input_binding"] == package["binding"]
         and parsed["subject"] is None and parsed["source"] == service._pin(package["source"]),
         "SIGNED_NEGATIVE_PACKAGE")
    return task


def _recorded_module_scope(raw, query_value):
    """Read the four fixed native module graphs; this alone grants no authority.

    The caller must first verify the original Main/native/stdout chain and then
    compare this graph with that Main event's recorded module_imports_sha256.
    Raw import multiplicity and flags remain intact and equal across all cases.
    """
    value = negative.checked_query(query_value)
    need(value["purpose"] == "COLLECT", "RECORDED_SCOPE_COLLECT_ONLY")
    _statements, segments = negative.split_output(raw, value)
    metadata = negative.metadata
    agreed = imports = None
    for case in negative.CASE_ORDER:
        rows, modules_finished = {}, False
        for line in segments[case].splitlines():
            if line.startswith(metadata.PREFIXES["module"]):
                need(not modules_finished, "RECORDED_MODULE_ORDER")
                need(len((line + "\n").encode("utf-8")) <= value["cases"][case]["limits"]["max_record_bytes"],
                     "RECORDED_MODULE_RECORD_BUDGET")
                row = metadata.codec.strict_json(line[len(metadata.PREFIXES["module"]):])
                need(type(row) is dict and set(row) == {"module", "has_data", "is_module", "imports"},
                     "RECORDED_MODULE_FIELDS")
                name = row["module"]
                need(type(name) is str and inputs.MODULE.fullmatch(name) and name not in rows
                     and len(rows) < inputs.MAX_MODULES and type(row["imports"]) is list,
                     "RECORDED_MODULE_NAME_OR_DUPLICATE")
                for entry in row["imports"]:
                    need(type(entry) is dict and set(entry) == {"module", "import_all", "exported", "meta"}
                         and type(entry["module"]) is str and inputs.MODULE.fullmatch(entry["module"])
                         and all(type(entry[key]) is bool for key in ("import_all", "exported", "meta")),
                         "RECORDED_IMPORT_FIELDS")
                rows[name] = row
            elif line.startswith(tuple(metadata.PREFIXES[k] for k in ("declaration", "target", "footer"))):
                modules_finished = True
        graph = {name: sorted({entry["module"] for entry in row["imports"]}) for name, row in sorted(rows.items())}
        need({"Init", "Lean", "Main"} <= set(graph) and graph["Main"] == ["Init", "Lean"],
             "RECORDED_FIXED_MODULE_ROOTS")
        for row in rows.values():
            metadata._module(row, graph)
        reached, pending = set(), ["Main"]
        while pending:
            name = pending.pop()
            if name not in reached:
                reached.add(name)
                pending.extend(graph[name])
        need(reached == set(graph), "RECORDED_MODULE_CLOSURE")
        if agreed is None:
            agreed, imports = rows, graph
        else:
            need(rows == agreed and graph == imports, "RECORDED_FOUR_MODULE_GRAPHS_DIFFER")
    return imports


def qualified_negative_context(root, conn, *, package_path, build_id):
    root = inputs.plain(root)
    package_ref, package, directory, q = _package(root, package_path)
    need(package["purpose"] == "COLLECT", "COLLECT_PURPOSE_REQUIRED")
    _signed_card(conn, package)
    row, observed, passed, _raw_metadata = observe._recorded_native_pass(root, conn, build_id, "B1", "LEAN_FILE")
    need(row["task_id"] == package["task_id"] and row["validated_target"] == package["source"]["path"]
         and row["source_fingerprint"] == package["source"]["sha256"], "FIXTURE_BUILD_BINDING")
    data = observed.get("negative_data_observation")
    need(type(data) is dict and data.get("schema") == negative.OBSERVATION_SCHEMA and data.get("current") is True
         and data.get("scope") == negative.SCOPE and data.get("binding") == package["binding"]
         and data.get("purpose") == "COLLECT" and data.get("native_input_interval_qualified") is True
         and data.get("mathematical_acceptance") is False and data.get("asset_settlement_allowed") is False
         and data.get("compilation_closure_qualified") is False, "ACTUAL_FIXED_NEGATIVE_INTERVAL")
    reader = data.get("reader_tcb_observation")
    need(type(reader) is dict and reader.get("current") is True
         and reader.get("native_input_interval_qualified") is True and reader.get("mathematical_acceptance") is False,
         "ACTUAL_NEGATIVE_READER_INTERVAL")
    need(inputs.strict_json(passed["payload"].encode()).get("negative_data_observation") == data,
         "MAIN_NEGATIVE_DATA_JOIN")
    raw = inputs.read_bound(root, observed["verified_stdout"], limit=65 << 20).decode("utf-8")
    imports = _recorded_module_scope(raw, q)
    need(data.get("module_imports_sha256") == negative.headers._digest(imports), "EXACT_NATIVE_MODULE_SCOPE")
    inspection = negative.inspect_output(raw, query_value=q, expected_imports=imports)
    return {"package_ref": package_ref, "package": package, "directory": directory, "query": q,
            "row": row, "observed": observed, "passed": passed, "data": data,
            "imports": imports, "inspection": inspection}


def qualify_negative(root, conn, *, package_path, build_id):
    context = qualified_negative_context(root, conn, package_path=package_path, build_id=build_id)
    package_ref, directory, observed, passed, data, imports, inspection = (
        context[key] for key in ("package_ref", "directory", "observed", "passed", "data", "imports", "inspection"))
    result = {"schema": RECEIPT_SCHEMA, "scope": negative.SCOPE, "preparation": package_ref,
        "build_id": build_id, "native_observation": observe._write_receipt(
            root, directory + "native_observation.json", observe._compact_observation(observed)),
        "main_pass": observe._write_receipt(root, directory + "main_pass.json", passed),
        "stdout": observed["verified_stdout"], "inspection": inspection,
        "native_evidence_scope": observed["evidence_scope"],
        "module_scope_evidence": {"schema": "FIXED_NEGATIVE_RECORDED_MODULE_GRAPH_V1",
            "main_event_id": passed["event_id"], "module_count": len(imports),
            "module_imports_sha256": data["module_imports_sha256"],
            "location": "BOUND_STDOUT_FOUR_COMPLETE_MODULE_GRAPHS", "current_reader_tree_scanned": False},
        "consumer_identity": {"schema": "LEAN_READ_ONLY_CONSUMER_V1", "module": "certification_negative",
            "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
        "native_execution_qualified": True, "specific_axiom_refusals_observed": True,
        "independent_semantics_paid": False, "hash_mismatch_paid": False, "all_four_classes_paid": False,
        "mathematical_acceptance": False, "asset_settlement_allowed": False,
        "l3": "PENDING_INDEPENDENT_S_L", "l4": "NO_MATHEMATICAL_ASSET_SETTLEMENT"}
    return {"receipt": observe._write_receipt(root, directory + "result-native-graph-v1.json", result), "build_id": build_id,
            "specific_axiom_refusals_observed": True, "independent_semantics_paid": False,
            "all_four_classes_paid": False, "mathematical_acceptance": False}


def _request(root, conn, package, request_id, *, require_live):
    path = root / "work/build_requests/inbox" / (request_id + ".json")
    payload, actual_id, errors = builds.read_build_request_file(root, path)
    need(not errors and actual_id == request_id and payload["task_id"] == package["task_id"]
         and payload["build_kind"] == "LEAN_FILE" and payload["target"] == package["source"]["path"]
         and payload["source_fingerprint"] == package["source"]["sha256"], "EXACT_FIXED_INTENT")
    task = _signed_card(conn, package)
    need(conn.execute("SELECT 1 FROM builds WHERE task_id=? OR source_request_id=? LIMIT 1",
         (package["task_id"], request_id)).fetchone() is None, "HASH_FIXTURE_MUST_NEVER_REACH_BUILD_OR_GO")
    need(conn.execute("SELECT 1 FROM build_request_ingestions WHERE request_id=?", (request_id,)).fetchone() is None,
         "HASH_FIXTURE_ALREADY_INGESTED")
    submit_path = builds.build_request_receipt_path(root, request_id, "submit")
    submit_ref = inputs.root_reference(root, submit_path)
    submit = inputs.strict_json(inputs.read_bound(root, submit_ref))
    need(all(submit.get(key) == payload[key] for key in (
        "request_id", "request_sha256", "task_id", "run_id", "worker_id", "lease_id")), "REAL_SUBMISSION_BINDING")
    lease = conn.execute("SELECT * FROM worker_leases WHERE lease_id=?", (payload["lease_id"],)).fetchone()
    need(lease is not None and all(lease[key] == payload[key] for key in ("task_id", "run_id", "worker_id"))
         and lease["lease_token_sha256"] == submit["lease_token_sha256"], "REAL_LEASE_BINDING")
    if require_live:
        need(task["state"] in {"CLAIMED", "RUNNING"} and task["owner_run_id"] == payload["run_id"]
             and lease["state"] == "ACTIVE" and datetime.fromisoformat(lease["expires_at"]) > datetime.now(timezone.utc),
             "LIVE_NEGATIVE_LEASE_REQUIRED")
    raw = queue.read_request_bytes(root, path)
    return payload, {"logical_path": path.relative_to(root).as_posix(), "bytes": len(raw),
                     "sha256": hashlib.sha256(raw).hexdigest()}, submit_ref


def _replace_exact(path, before, after):
    need(len(before) == len(after) and before != after, "SAME_LENGTH_EXACT_MUTATION")
    path = inputs.plain(path)
    with path.open("r+b") as stream:
        need(stream.read(inputs.MAX_SOURCE_BYTES + 1) == before, "SOURCE_CHANGED_BEFORE_EXACT_WRITE")
        stream.seek(0)
        need(stream.write(after) == len(after), "SOURCE_SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    need(inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0] == after, "SOURCE_WRITE_VERIFY")


def mutate_negative_source(root, conn, *, package_path, request_id):
    root = inputs.plain(root)
    package_ref, package, directory, _q = _package(root, package_path)
    need(package["purpose"] == "HASH_MISMATCH", "HASH_PURPOSE_REQUIRED")
    payload, request, submit = _request(root, conn, package, request_id, require_live=True)
    need(not os.path.lexists(builds.build_request_receipt_path(root, request_id, "ingest")), "REFUSAL_ALREADY_EXISTS")
    negative.plan(root, binding_value=package["binding"], build_kind="LEAN_FILE", target=package["source"]["path"],
                  source_fingerprint=package["source"]["sha256"])
    before = inputs.read_bound(root, package["source"], limit=inputs.MAX_SOURCE_BYTES)
    need(before.count(negative.HASH_BEFORE) == 1 and negative.HASH_AFTER not in before, "EXACT_SENTINEL")
    after = before.replace(negative.HASH_BEFORE, negative.HASH_AFTER)
    before_ref = service._write(root, directory + "source-before.txt", before, raw=True)
    after_ref = service._write(root, directory + "source-after.txt", after, raw=True)
    record = {"schema": MUTATION_SCHEMA, "preparation": package_ref, "request": request, "submission": submit,
        "request_id": payload["request_id"], "source": package["source"], "before": before_ref, "after": after_ref,
        "expected_refusal": HASH_REASON, "mathematical_acceptance": False}
    ref = service._write(root, directory + "source-mutation.json", record)
    _replace_exact(root / package["source"]["path"], before, after)
    return {"mutation": ref, "expected_refusal": HASH_REASON, "native_execution": False,
            "hash_mismatch_paid": False, "mathematical_acceptance": False}


def qualify_negative_hash(root, conn, *, package_path, request_id):
    root = inputs.plain(root)
    package_ref, package, directory, _q = _package(root, package_path)
    need(package["purpose"] == "HASH_MISMATCH", "HASH_PURPOSE_REQUIRED")
    payload, request, submit = _request(root, conn, package, request_id, require_live=False)
    mutation_ref = service._current_ref(root, directory + "source-mutation.json")
    mutation = inputs.strict_json(inputs.read_bound(root, mutation_ref))
    need(mutation.get("schema") == MUTATION_SCHEMA and mutation.get("preparation") == package_ref
         and mutation.get("request") == request and mutation.get("submission") == submit
         and mutation.get("request_id") == request_id and mutation.get("source") == package["source"]
         and mutation.get("expected_refusal") == HASH_REASON and mutation.get("mathematical_acceptance") is False,
         "EXACT_RECORDED_MUTATION")
    receipt_path = builds.build_request_receipt_path(root, request_id, "ingest")
    refusal_ref = inputs.root_reference(root, receipt_path)
    refusal = inputs.strict_json(inputs.read_bound(root, refusal_ref))
    need(refusal.get("schema_version") == "BUILD_REQUEST_INGESTION_V1" and refusal.get("request_id") == request_id
         and refusal.get("status") == "REFUSED" and refusal.get("reason") == HASH_REASON
         and refusal.get("raw_sha256") == request["sha256"] and refusal.get("main_canonical_builder") is False
         and not refusal.get("build_id"), "REAL_SPECIFIC_BROKER_SHA_REFUSAL")
    before, after = (inputs.read_bound(root, mutation[key], limit=inputs.MAX_SOURCE_BYTES) for key in ("before", "after"))
    need(hashlib.sha256(before).hexdigest() == package["source"]["sha256"]
         and before.count(negative.HASH_BEFORE) == 1 and after == before.replace(negative.HASH_BEFORE, negative.HASH_AFTER),
         "EXACT_MUTATION_BYTES")
    path = root / package["source"]["path"]
    current = inputs.read_file(path, limit=inputs.MAX_SOURCE_BYTES, retain=True)[0]
    result = {"schema": HASH_RECEIPT_SCHEMA, "scope": negative.SCOPE, "preparation": package_ref,
        "request_id": payload["request_id"], "mutation": mutation_ref, "broker_refusal": refusal_ref,
        "reason": HASH_REASON, "hash_mismatch_paid": True, "source_restored": package["source"],
        "native_execution": False, "all_four_classes_paid": False, "mathematical_acceptance": False}
    if current == before:
        prior = service._current_ref(root, directory + "result.json")
        need(inputs.strict_json(inputs.read_bound(root, prior)) == result, "RESTORATION_REQUIRES_PRIOR_EXACT_RECEIPT")
    else:
        need(current == after, "SOURCE_NOT_OWNED_MUTATION")
        _replace_exact(path, after, before)
    need(inputs.root_reference(root, path) == package["source"], "EXACT_ORIGINAL_SOURCE_RESTORED")
    return {"receipt": service._write(root, directory + "result.json", result), "hash_mismatch_paid": True,
            "all_four_classes_paid": False, "mathematical_acceptance": False}


def qualify_negative_stale_olean(root, conn, *, task_id, producer_snapshot, build_id):
    """Authenticate real native A, then exercise source B on private output copies."""
    root = inputs.plain(root)
    producer, reference = observe._producer_snapshot(root, conn, producer_snapshot, build_id)
    directory = service._directory(task_id, "NEGATIVE")
    service._folder(root, directory)
    experiment = stale_olean.exercise(root, fixture_relative=directory + "source-revision-fixture",
                                      producer=producer)
    result = {"schema": "LEAN_REAL_STALE_OLEAN_NEGATIVE_RECEIPT_V1", "producer_snapshot": reference,
        "original_main_pass_event_id": producer["main_pass"]["event_id"], "experiment": experiment,
        "engineering_unpaid": observe._producer_engineering_unpaid(root, producer),
        "stale_olean_paid": True, "all_four_classes_paid": False, "mathematical_acceptance": False}
    return {"receipt": observe._write_receipt(root, directory + "stale_olean_result.json", result),
        "stale_olean_paid": True, "all_four_classes_paid": False, "mathematical_acceptance": False}


def _negative_review_subject(root, conn, *, package_path, build_id, stale_ref):
    """Reauthenticate originals on every use; no external success/context argument."""
    context = qualified_negative_context(root, conn, package_path=package_path, build_id=build_id)
    package, observed, passed = (context[key] for key in ("package", "observed", "passed"))
    receipt_ref = service._current_ref(root, context["directory"] + "result-native-graph-v1.json")
    receipt = reviews.bound_json(root, receipt_ref)
    need(receipt.get("schema") == RECEIPT_SCHEMA and receipt.get("preparation") == context["package_ref"]
         and receipt.get("build_id") == build_id and receipt.get("stdout") == observed["verified_stdout"]
         and receipt.get("inspection") == context["inspection"]
         and receipt.get("native_execution_qualified") is True
         and receipt.get("mathematical_acceptance") is False
         and receipt.get("asset_settlement_allowed") is False, "REVIEW_NATIVE_RECEIPT_JOIN")
    need(reviews.bound_json(root, receipt["main_pass"]) == passed, "REVIEW_ORIGINAL_MAIN_PASS_JOIN")
    stale = reviews.bound_json(root, stale_ref)
    need(stale.get("schema") == "LEAN_REAL_STALE_OLEAN_NEGATIVE_RECEIPT_V1"
         and stale.get("mathematical_acceptance") is False, "REVIEW_REAL_STALE_RECEIPT")
    producer, producer_ref = observe._producer_snapshot(root, conn, stale["producer_snapshot"]["path"],
        stale["experiment"]["original_build_id"])
    need(producer_ref == stale["producer_snapshot"]
         and producer["main_pass"]["event_id"] == stale["original_main_pass_event_id"], "REVIEW_STALE_MAIN_JOIN")
    rechecked = stale_olean.verify_recorded_experiment(root, producer=producer, experiment=stale["experiment"])
    unpaid = observe._producer_engineering_unpaid(root, producer)
    need(stale.get("engineering_unpaid") == unpaid, "REVIEW_STALE_ENGINEERING_DEBT_CHANGED")
    experiment = rechecked["experiment"]
    subject = {"schema": "FIXED_NEGATIVE_AUTHENTIC_SUBJECT_V1", "preparation": context["package_ref"],
        "build_id": build_id, "main_pass_event_id": passed["event_id"], "source": package["source"],
        "query": package["binding"]["query"], "statement": package["binding"]["statement"],
        "stdout": observed["verified_stdout"], "native_receipt": receipt_ref,
        "native_evidence_scope": observed["evidence_scope"],
        "module_imports_sha256": context["data"]["module_imports_sha256"],
        "inspection_sha256": reviews.digest(context["inspection"]),
        "case_bindings": reviews.case_bindings(context["inspection"]),
        "stale": {"receipt": stale_ref, "producer_snapshot": producer_ref,
            "main_pass_event_id": producer["main_pass"]["event_id"],
            "read_only_recheck_sha256": reviews.digest(rechecked),
            "source_a": experiment["source_a"], "source_b": experiment["source_b"],
            "published_outputs": experiment["original_published_outputs"],
            "private_outputs": experiment["fixture_outputs"]},
        "engineering_unpaid": unpaid, "mathematical_acceptance": False}
    references = [context["package_ref"], package["source"], package["binding"]["query"],
        package["binding"]["statement"], observed["verified_stdout"], receipt_ref, receipt["main_pass"],
        stale_ref, producer_ref, experiment["source_a"], experiment["source_b"],
        experiment["producer_record"], experiment["publication_record"],
        *experiment["original_published_outputs"].values(), *experiment["fixture_outputs"].values()]
    selected = {}
    for ref in references:
        need(ref["path"] not in selected or selected[ref["path"]] == ref, "REVIEW_REFERENCE_COLLISION")
        selected[ref["path"]] = ref
    return subject, [selected[path] for path in sorted(selected)]


def prepare_negative_review(root, conn, *, task_id, package_path, build_id, request_path):
    request = reviews.bound_json(root, service._current_ref(root, request_path))
    reviews.shape(request, {"schema", "stale_receipt", "authors", "main_actor_references", "authorship_basis"},
                  "PREPARATION_REQUEST_FIELDS")
    need(request["schema"] == "FIXED_NEGATIVE_REVIEW_REQUEST_V1", "REVIEW_REQUEST_SCHEMA")
    reviews.author_ids(conn, request["authors"], request["main_actor_references"])
    subject, refs = _negative_review_subject(root, conn, package_path=package_path, build_id=build_id,
                                            stale_ref=request["stale_receipt"])
    directory = service._directory(task_id, "REVIEW")
    service._folder(root, directory)
    fields = {"schema": reviews.CONTRACT_SCHEMA, "task_id": task_id, "subject": subject, "required_reads": refs,
        "authors": request["authors"], "main_actor_references": request["main_actor_references"],
        "authorship_basis": request["authorship_basis"], "mathematical_acceptance": False}
    prior = conn.execute("SELECT event_id,event_type,agent,payload FROM events WHERE object_id=? AND task_id=?",
                         (reviews.PREPARATION_KIND, task_id)).fetchall()
    need(len(prior) <= 1, "REVIEW_PREPARATION_AMBIGUOUS")
    if prior:
        payload = inputs.strict_json(prior[0]["payload"].encode("utf-8"))
        contract = reviews.checked_contract(reviews.bound_json(root, payload["contract"]))
        need(prior[0]["event_type"] == "PROGRESS" and prior[0]["agent"] == "main"
             and payload == {"kind": reviews.PREPARATION_KIND, "contract": payload["contract"],
                             "subject_sha256": reviews.digest(subject), "mathematical_acceptance": False}
             and {key: value for key, value in contract.items() if key != "prepared_at"} == fields,
             "REVIEW_PREPARATION_CONFLICT")
    else:
        need(conn.execute("SELECT 1 FROM events WHERE event_type='CLAIM' AND task_id=? LIMIT 1",
                          (task_id,)).fetchone() is None, "NO_RETROACTIVE_REVIEW_PREPARATION")
        contract = reviews.checked_contract({**fields, "prepared_at": datetime.now(timezone.utc).isoformat()})
    contract_ref = observe._write_receipt(root, directory + "contract.json", contract)
    card = service._card(task_id, "REVIEW", contract_ref["path"], directory, [contract_ref, *refs])
    card.update(lane="verification", task_class="INTEGRATION", build_class="NONE", requires_proof_route=False,
        independent_verification=True,
        negative_review_inputs={"schema": "FIXED_NEGATIVE_REVIEW_TASK_V1", "contract": contract_ref},
        deliverable="Actual different-author fixed-negative review, disclosure, read ledger and authentic Worker handoff.",
        acceptance_condition="All four regression classes rejected from bound native evidence; Main aggregate remains separate.",
        next_on_success="Main revalidates exact originals and actual review; no mathematical asset or P02 certification.")
    card["requirement_ids"].append("REQ-FPG-066")
    card["write_set"].append("work/handoffs/" + task_id + ".json")
    contracts.parse_task(card)
    admission = observe._write_receipt(root, directory + "admission.json", [{"op": "CREATE_FOLLOWUP_TASK", "record": card}])
    event_id = prior[0]["event_id"] if prior else emit_event(conn, "PROGRESS", task_id=task_id, agent="main",
        object_id=reviews.PREPARATION_KIND, payload={"kind": reviews.PREPARATION_KIND, "contract": contract_ref,
            "subject_sha256": reviews.digest(subject), "mathematical_acceptance": False}, root=root)
    return {"preparation_event_id": event_id, "contract": contract_ref, "admission": admission, "task_id": task_id,
            "native_execution": False, "all_four_classes_paid": False, "mathematical_acceptance": False}


def settle_negative_review(root, conn, *, contract_path, review_path, main_path):
    """Called only by Main's writer branch; append one exact aggregate event."""
    contract_ref = service._current_ref(root, contract_path)
    contract = reviews.checked_contract(reviews.bound_json(root, contract_ref))
    original = contract["subject"]
    subject, refs = _negative_review_subject(root, conn, package_path=original["preparation"]["path"],
        build_id=original["build_id"], stale_ref=original["stale"]["receipt"])
    need(refs == contract["required_reads"], "REVIEW_REQUIRED_READS_CHANGED")
    review_ref, main_ref = (service._current_ref(root, path) for path in (review_path, main_path))
    accepted = reviews.validate(root, conn, contract_ref=contract_ref, subject=subject,
                               review_ref=review_ref, main_ref=main_ref)
    reviewer = accepted["reviewer"]
    directory = service._directory(contract["task_id"], "REVIEW")
    result = {"schema": reviews.ACCEPTANCE_KIND, **accepted,
        "l3": "INDEPENDENT_FIXED_NEGATIVE_REJECTION_REVIEW", "l4": "MAIN_FIXED_NEGATIVE_REJECTION_AGGREGATE",
        "native_execution": False, "consumer_source": inputs.root_reference(root, Path(__file__))}
    prior = conn.execute("SELECT event_id,event_type,agent,run_id,payload FROM events WHERE object_id=? AND task_id=?",
                         (reviews.ACCEPTANCE_KIND, contract["task_id"])).fetchall()
    need(len(prior) <= 1, "REVIEW_ACCEPTANCE_AMBIGUOUS")
    if prior:
        event = prior[0]
        value = inputs.strict_json(event["payload"].encode("utf-8"))
        need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
             and event["run_id"] == reviewer["run_id"] and value.get("kind") == reviews.ACCEPTANCE_KIND
             and value.get("contract") == contract_ref and value.get("review") == review_ref
             and reviews.bound_json(root, value["receipt"]) == result, "REVIEW_ACCEPTANCE_CONFLICT")
        return {"event_id": event["event_id"], "receipt": value["receipt"], "replayed": True,
                "all_four_classes_paid": True, "p1_fully_closed": False, "mathematical_acceptance": False}
    ref = observe._write_receipt(root, directory + "result.json", result)
    event_id = emit_event(conn, "PROGRESS", task_id=contract["task_id"], run_id=reviewer["run_id"],
        agent="main", object_id=reviews.ACCEPTANCE_KIND,
        payload={"kind": reviews.ACCEPTANCE_KIND, "receipt": ref, "contract": contract_ref, "review": review_ref,
                 "subject_sha256": accepted["subject_sha256"], "all_four_classes_paid": True,
                 "p1_fully_closed": False, "mathematical_acceptance": False}, root=root)
    return {"event_id": event_id, "receipt": ref, "replayed": False,
            "all_four_classes_paid": True, "p1_fully_closed": False, "mathematical_acceptance": False}


def cmd_certify_leaf(args):
    if args.phase not in PHASES:
        return observe.cmd_certify_leaf(args)
    if not require_main_actor(args, "CERTIFY_LEAF"):
        return 1
    try:
        root = inputs.plain(Path(args.root))
        need(Path(args.db).resolve() == root / ".coord/state.sqlite", "CANONICAL_MAIN_DATABASE")
        if args.phase in {"prepare-negative-review", "settle-negative-review"}:
            with closing(connect(Path(args.db), root)) as conn:
                begin_immediate(conn)
                try:
                    if args.phase == "prepare-negative-review":
                        result = prepare_negative_review(root, conn, task_id=args.task_id, package_path=args.package_path,
                            build_id=args.build_id, request_path=args.review_request)
                    else:
                        result = settle_negative_review(root, conn, contract_path=args.review_contract,
                            review_path=args.review_report, main_path=args.main_review)
                    conn.execute("COMMIT")
                except Exception:
                    rollback(conn)
                    raise
            emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
            return 0
        with closing(connect_read_only(Path(args.db))) as conn:
            if args.phase == "prepare-negative":
                result = prepare_negative(root, task_id=args.task_id, reader_toolchain_snapshot=args.reader_toolchain_snapshot,
                                           purpose=args.negative_purpose)
            elif args.phase == "qualify-negative":
                result = qualify_negative(root, conn, package_path=args.package_path, build_id=args.build_id)
            elif args.phase == "qualify-negative-stale-olean":
                result = qualify_negative_stale_olean(root, conn, task_id=args.task_id,
                    producer_snapshot=args.producer_snapshot, build_id=args.build_id)
            else:
                action = mutate_negative_source if args.phase == "mutate-negative-source" else qualify_negative_hash
                result = action(root, conn, package_path=args.package_path, request_id=args.request_id)
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        emit_err("CERTIFY_LEAF_REFUSED=" + str(exc))
        return 1
