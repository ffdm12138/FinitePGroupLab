"""Actual ordinary/owned module producers, without direct-native recursion."""
from contextlib import closing
from pathlib import Path
import hashlib
import os
import re
from basis_inventory import BasisError, canonical_hash, _current_leaf_need as need, current_leaf_reference as reference
from native_task_evidence import _worker_scope, prior_native
import strict_evidence_io as evidence_io
import theorem_tree_leaf as leaf
import metadata_observer_inputs as capsule
import build_input_manifest as inputs
import leaf_compilation_evidence as publication
import legacy_native_evidence as legacy_evidence
import build_records
import build_request_protocol as request_protocol
import owned_native_records as native_records
import lean_resource_lock as lean_lock
import build_intent_policy as intent
PARTS = ("olean", "olean.server", "olean.private")
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")

import build_request_protocol as _static_build_request_protocol


def _worker_lease_window(conn, row, created, finished, submit):
    """Use the originally issued lease and its fence at the time of this build."""
    import hmac
    at = evidence_io.instant
    leases = conn.execute("SELECT * FROM worker_leases WHERE task_id=? ORDER BY issued_at",
                          (row["task_id"],)).fetchall()
    matches = [item for item in leases if item["run_id"] == row["run_id"]]
    need(len(matches) == 1, "UNIQUE_WORKER_ATTEMPT_LEASE")
    lease = matches[0]
    issued, generation = at(lease["issued_at"]), lease["fencing_generation"]
    attempt = "ATTEMPT-" + row["run_id"]
    need(lease["lease_id"] == row["lease_id"] and lease["worker_id"] == row["worker_id"]
         and lease["attempt_id"] == attempt and type(generation) is int and generation >= 0
         and type(submit.get("lease_token_sha256")) is str
         and re.fullmatch(r"[0-9a-f]{64}", submit["lease_token_sha256"])
         and hmac.compare_digest(lease["lease_token_sha256"], submit["lease_token_sha256"])
         and issued <= created <= finished < at(lease["expires_at"])
         and issued <= at(lease["last_heartbeat"]) < at(lease["expires_at"])
         and ((lease["state"] == "ACTIVE" and not lease["invalidated_at"])
              or (lease["state"] == "INVALIDATED" and finished < at(lease["invalidated_at"])
                  and at(lease["last_heartbeat"]) <= at(lease["invalidated_at"]))),
         "ORIGINAL_WORKER_LEASE_WINDOW")
    prior = [item for item in leases if at(item["issued_at"]) < issued]
    need([item["fencing_generation"] for item in prior] == list(range(len(prior)))
         and generation == len(prior), "INCOMPLETE_OR_REPLAYED_FENCE_HISTORY")
    for other in leases:
        if other["lease_id"] == lease["lease_id"]:
            continue
        previous = at(other["issued_at"]) < issued
        if previous:
            need(other["state"] == "INVALIDATED" and other["invalidated_at"]
                 and at(other["invalidated_at"]) <= issued and other["fencing_generation"] < generation,
                 "OVERLAPPING_OR_WRONG_PREDECESSOR_FENCE")
        else:
            need(at(other["issued_at"]) > finished and other["fencing_generation"] > generation
                 and other["attempt_id"] != attempt, "CONFLICTING_WORKER_ATTEMPT")
    fence = conn.execute("SELECT * FROM task_fencing WHERE task_id=?", (row["task_id"],)).fetchone()
    if fence is None:
        need(generation == 0 and len(leases) == 1, "MISSING_WORKER_FENCE")
    else:
        need((fence["fencing_generation"] == generation and fence["current_attempt_id"] == attempt)
             or (fence["fencing_generation"] > generation and at(fence["updated_at"]) > finished),
             "STALE_WORKER_FENCE")
    return lease


def _worker_claim_and_slot(root, conn, row, module, expected, lease, created, submitted, event):
    at = evidence_io.instant
    task, run, worker = row["task_id"], row["run_id"], row["worker_id"]
    claims = conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                          (task, run)).fetchall()
    starts = [r for r in conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? "
              "AND event_type='PROGRESS'", (task, run)) if evidence_io.exact_json(r["payload"]) == {"state": "RUNNING"}]
    need(len(claims) == len(starts) == 1 and claims[0]["agent"] == worker and starts[0]["agent"] == ""
         and claims[0]["event_id"] < starts[0]["event_id"] < event["event_id"]
         and at(claims[0]["ts"]) <= at(lease["issued_at"]) <= at(starts[0]["ts"]) <= created,
         "ORIGINAL_WORKER_CLAIM_START")
    _worker_scope(root, row, module, expected, claims[0])
    run_slots = list(conn.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='SLOT_CLAIM' "
        "AND event_id>? AND event_id<?", (task, run, claims[0]["event_id"], event["event_id"])))
    if run_slots:
        need(row["class"] == row["resource_class"] == "B2"
             and row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == module,
             "ORIGINAL_RUN_SLOT_B2_MODULE")
        import science_ordinary_history_r131 as slot_history
        import science_registration_inputs as registration_inputs
        import scoped_native_runtime as runtime_sources
        for reader in (slot_history, registration_inputs):
            path = Path(reader.__file__).resolve()
            raw, _ref = leaf.file_bytes(path.parent, path, retain=True, limit=131072)
            runtime_sources.require_current_reader(reader, path, raw)
        slot_history._slot(registration_inputs, conn, row, lease, claims[0], starts[0], event)
        return
    # A later Main grant runs under the broker. The actor's identity must
    # already have been acknowledged when it submitted the exact request.
    outboxes = conn.execute("SELECT o.*,s.holder,s.claimed_at FROM spawn_outbox o JOIN agent_slots s "
        "ON s.slot_id=o.slot_id AND s.task_id=o.task_id AND s.role=o.role "
        "WHERE o.task_id=? AND o.host_actor_id=? AND o.role='root_child' AND o.state='ACKED'",
        (task, worker)).fetchall()
    bound = [o for o in outboxes if o["holder"] == worker and o["attempt_id"] in ("", lease["attempt_id"])
             and not o["ack_error"] and at(starts[0]["ts"]) <= at(o["claimed_at"]) <= at(o["created_at"])
             <= at(o["acked_at"]) <= created]
    need(len(bound) == 1, "ORIGINAL_WORKER_ACKNOWLEDGED_SLOT")
    slot = bound[0]
    slot_events = [r for r in conn.execute("SELECT * FROM events WHERE task_id=? AND "
        "event_type='SLOT_CLAIM' AND run_id=?", (task, worker))
        if evidence_io.exact_json(r["payload"]).get("slot_id") == slot["slot_id"]]
    need(len(slot_events) == 1 and starts[0]["event_id"] < slot_events[0]["event_id"] < event["event_id"]
         and slot_events[0]["ts"] == slot["claimed_at"] and slot_events[0]["agent"] == ""
         and evidence_io.exact_json(slot_events[0]["payload"]).get("identity_bound") is True
         and evidence_io.exact_json(slot_events[0]["payload"]).get("role") == slot["role"],
         "ORIGINAL_IDENTITY_BOUND_SLOT_CLAIM")
    releases = conn.execute("SELECT * FROM events WHERE event_type='SLOT_RELEASE' AND event_id>? "
        "AND event_id<? AND ts<=? AND (task_id='' OR task_id=?)", (slot_events[0]["event_id"],
        event["event_id"], submitted, task))
    for release in releases:
        payload = evidence_io.exact_json(release["payload"])
        need(not ((release["task_id"] == task and release["run_id"] in (run, worker))
                  or payload.get("slot_id") == slot["slot_id"]
                  or (payload.get("reconcile") is True and payload.get("released") != 0)),
             "WORKER_SLOT_RELEASED_OR_AMBIGUOUS_AT_SUBMISSION")
    # Use event ordering for same-second ownership changes.
    conflicts = conn.execute("SELECT 1 FROM events WHERE task_id=? AND event_id>? AND event_id<=? "
        "AND (event_type IN ('CLAIM','TASK_DONE','TASK_BLOCKED') OR "
        "(event_type='SLOT_RELEASE' AND run_id=?)) LIMIT 1",
        (task, claims[0]["event_id"], event["event_id"], run)).fetchone()
    need(conflicts is None, "WORKER_OWNERSHIP_ENDED_BEFORE_PASS")


def _authenticated_worker_module(root, conn, row, module, expected, event):

    build_request_digest = _static_build_request_protocol.build_request_digest
    io = evidence_io
    at = io.instant
    reqid = row["source_request_id"]
    need(type(reqid) is str and re.fullmatch(r"[A-Za-z0-9._-]+", reqid)
         and row["request_path"] == "work/build_requests/inbox/" + reqid + ".json"
         and re.fullmatch(r"[0-9a-f]{64}", row["source_fingerprint"])
         and row["admission_status"] == "ACCEPTED"
         and all(not row[k] for k in ("join_of","refusal_reason","historical_predecessor_id",
                                      "revalidation_reason","trigger_type","checkpoint_ref")),
         "ORIGINAL_SINGLE_WORKER_REQUEST")
    req = leaf.strict_json(leaf.file_bytes(root, root / row["request_path"], retain=True, limit=1 << 20)[0])
    submit = leaf.strict_json(leaf.file_bytes(root, request_protocol.build_request_receipt_path(root, reqid, "submit"),
                                             retain=True, limit=1 << 20)[0])
    need(not build_records._execution_guard_request_provenance(conn, root, row)
         and req["request_sha256"] == build_request_digest(req) == row["source_request_sha256"]
         and all(req[k] == row[k] for k in ("task_id", "run_id", "worker_id", "lease_id", "build_kind"))
         and req["schema_version"] == "BUILD_REQUEST_V1" and req["target"] == module
         and req["source_fingerprint"] == row["source_fingerprint"] and req["request_id"] == reqid
         and row["intent_key"] == build_records.canonical_build_intent_key(row["task_id"], "LAKE_MODULE",
             module, row["source_fingerprint"]) and submit["schema_version"] == "BUILD_REQUEST_SUBMISSION_V1"
         and submit["status"] == "SUBMITTED" and submit["main_ingestion_required"] is True
         and all(submit[k] == req[k] for k in ("request_id","request_sha256","task_id","run_id",
                                                "worker_id","lease_id")),
         "WORKER_REQUEST_AND_SUBMISSION_BINDING")
    ingestions = conn.execute("SELECT * FROM build_request_ingestions WHERE build_id=?",
                              (row["build_id"],)).fetchall()
    need(len(ingestions) == 1 and ingestions[0]["status"] == "INGESTED"
         and ingestions[0]["request_path"] == row["request_path"], "UNIQUE_ORIGINAL_INGESTION")
    records = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type LIKE 'BUILD_%' ORDER BY event_id",
                           (row["build_id"],)).fetchall()
    need([r["event_type"] for r in records] == ["BUILD_REQUEST","BUILD_ADMISSION","BUILD_GRANTED","BUILD_PASS"]
         and records[-1]["event_id"] == event["event_id"], "UNIQUE_ORIGINAL_MODULE_GRANT")
    queued, admit, granted, passed = records
    qr, ar, gr = [io.exact_json(r["payload"]) for r in records[:3]]
    need(all(r["agent"] == "" for r in records)
         and all(r["task_id"] == row["task_id"] and r["run_id"] == row["run_id"]
                 for r in (queued, granted, passed)) and admit["task_id"] == admit["run_id"] == ""
         and all(qr.get(k) == row[k] for k in ("content_key","command_origin","build_kind",
                                                  "validated_target","intent_key","class"))
         and qr["state"] == "QUEUED" and qr["target"] == module
         and ar["admission_status"] == "ACCEPTED" and ar["content_key"] == row["content_key"]
         and ar["refusal_reason"] == "" and type(gr["tokens"]) is int and gr["tokens"] == 1
         and native_records._original_build_lock_receipt(conn, row) is not None, "MAIN_WORKER_GRANT_BINDING")
    lean_lock._validate_receipt(gr["resource_lock_receipt"])
    created = at(req["created_at"])
    finished = at(row["finished_at"])
    need(created <= at(submit["submitted_at"]) <= at(queued["ts"]) <= at(admit["ts"])
         <= at(granted["ts"]) <= finished and at(queued["ts"]) == at(row["created_at"])
         and at(admit["ts"]) <= at(ingestions[0]["ingested_at"]) <= at(granted["ts"])
         and at(granted["ts"]) == at(row["started_at"]) and finished == at(passed["ts"]),
         "MAIN_WORKER_GRANT_CHRONOLOGY")
    lease = _worker_lease_window(conn, row, created, finished, submit)
    _worker_claim_and_slot(root, conn, row, module, expected, lease, created, submit["submitted_at"], event)


def _published_module_producer(root, module, expected):
    """Reuse the real Main-published leaf validator, retaining its native schema."""
    need(type(expected) is dict and set(expected) == {"build_id", "producer_snapshot"}
         and reference(expected["producer_snapshot"]), "PUBLISHED_MODULE_PRODUCER_REFERENCE")
    root = Path(root).resolve()
    with closing(evidence_io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        producer, snapshot = capsule.read_producer_snapshot(root, conn,
            expected["producer_snapshot"]["path"], expected["build_id"])
        need(snapshot == expected["producer_snapshot"], "PUBLISHED_PRODUCER_SNAPSHOT_CHANGED")
        row, terminal = producer["build"], producer["observation"]
        need(row["validated_target"] == module, "PUBLISHED_PRODUCER_MODULE")
        observation = terminal["module_artifact_observation"]
        before = publication.read_record(root, observation["before"])
        output = publication.read_record(root, observation["binding"])
        # The actual explicit-setup before/profile is kept intact; it is never
        # relabelled as an old LAKE_MODULE before record.
        need(before["schema"] == publication.before_schema(observation["recipe"])
             and before["profile"] == output["profile"]
             and before["profile"]["target"] == module
             and before["profile"]["source"] == observation["source"],
             "PUBLISHED_PRODUCER_ORIGINAL_PROFILE")
        metadata = inputs.strict_json(inputs.read_bound(root, terminal["verified_metadata"]))
        recorded = metadata["subject"]["inputs_before"]
        by_path = {ref["path"]: ref for ref in recorded}
        need(len(recorded) == len(by_path) and set(ROOT_INPUTS) <= set(by_path),
             "PUBLISHED_PRODUCER_ROOT_VECTOR")
        roots = [by_path[name] for name in ROOT_INPUTS]
        for ref in roots:
            inputs.read_bound(root, ref)
        parts = [observation["outputs"][part]["binding"] for part in PARTS
                 if part in observation["outputs"]]
        need(parts and parts[0]["path"] == ".lake/build/lib/lean/" + module.replace(".", "/") + ".olean",
             "PUBLISHED_MODULE_OLEAN_REQUIRED")
        event = producer["main_pass"]
        unpaid = capsule.producer_engineering_unpaid(root, producer)
    summary = {"module": module, "build_id": row["build_id"], "kind": "MAIN_PUBLISHED_EXPLICIT_SETUP_LEAF",
        "producer_snapshot": snapshot, "source": observation["source"],
        "source_snapshot": output["source_snapshot"], "output": observation["binding"],
        "before": observation["before"], "publication": observation["publication"],
        "setup_snapshot": observation["setup_snapshot"],
        "event": {"event_id": event["event_id"], "row_sha256": evidence_io.digest(event)},
        "original_wait": terminal["original_wait"], "resource_observation": terminal["resource_observation"],
        "origin_observation": observation["origin_observation"],
        "source_artifact_assurance": observation["source_artifact_assurance"],
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    result = {"summary": summary, "artifacts": parts, "before": before,
        "subject": producer["subject"],
        "recorded_root_inputs": roots, "producer_schema": before["schema"],
        "controller_inputs_current": None, "engineering_unpaid": unpaid}

    if producer["schema"] == capsule.HISTORICAL_PRODUCER_SCHEMA:
        result["controller_inputs_current"] = False
        summary.update(producer_evidence_scope=terminal["evidence_scope"],
            historical_native_interval_verified=True, current_build_reuse_qualified=False)
    return result


def module_producer(root, module, expected):
    """Authenticate one official original wait and the runner's own before snapshot."""
    if type(expected) is dict and "producer_snapshot" in expected:
        return _published_module_producer(root, module, expected)

    io = evidence_io
    root = Path(root).resolve()
    with closing(io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        found = conn.execute("SELECT * FROM builds WHERE build_id=?",
                             (expected["build_id"],)).fetchone()
        need(found is not None, "MODULE_BUILD_MISSING")
        row = dict(found)
        prior_native.require_build(row["build_id"])
        need(row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == module
             and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
             and type(row["tokens"]) is int and row["tokens"] == 0
             and row["class"] == row["resource_class"] == "B2"
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["provenance_status"] in {"MAIN_STRUCTURED_VALIDATED", "LEASE_AND_SCOPE_VALIDATED"}
             and bool(row["task_id"]) and bool(row["run_id"])
             and bool(row["started_at"]) and bool(row["finished_at"])
             and io.exact_json(row["cmd"]) == ["lake", "build", module],
             "OFFICIAL_SINGLE_MODULE_PRODUCTION_REQUIRED")
        terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
        need(terminal["terminal"] is True and type(terminal["child_returncode"]) is int
             and terminal["child_returncode"] == 0
             and terminal["resource_quiescence_qualified"] is True,
             "MODULE_ORIGINAL_WAIT_AND_OWNED_RESOURCES")
        observation = terminal.get("module_artifact_observation")
        need(type(observation) is dict and observation.get("binding") == expected["output"]
             and observation.get("current") is True
             and observation.get("origin_observation") == "NEW_TARGET_OUTPUT"
             and observation.get("source_artifact_assurance") == "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD"
             and observation.get("fresh_kernel_replay") is False
             and observation.get("mathematical_acceptance") is False,
             "NEW_SOURCE_BOUND_PRODUCER_REQUIRED_NOT_CACHED_ZERO")
        events = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                              (row["build_id"],)).fetchall()
        need(len(events) == 1, "UNIQUE_OFFICIAL_MODULE_PASS")
        event = dict(events[0])
        payload = io.exact_json(event["payload"])
        need(event["agent"] == "" and event["task_id"] == row["task_id"]
             and event["run_id"] == row["run_id"]
             and payload.get("kind") == "BUILD_RESULT"
             and type(payload.get("actual_process_exit_code")) is int
             and payload["actual_process_exit_code"] == 0
             and type(payload.get("exit_code")) is int and payload["exit_code"] == 0
             and payload.get("content_key") == row["content_key"]
             and payload.get("content_fingerprint") == row["content_fingerprint"]
             and payload.get("stale_input") is False and payload.get("strict_inputs_current") is True
             and payload.get("resource_lock_released") is True
             and payload.get("resource_quiescence_qualified") is True
             and payload.get("ordinary_lean_original_wait") == terminal["original_wait"]
             and payload.get("resource_observation") == terminal["resource_observation"]
             and payload.get("ordinary_module_artifact_observation") == observation,
             "MODULE_OFFICIAL_PASS_BINDING")
        if row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED":
            try:
                _authenticated_worker_module(root, conn, row, module, expected, event)
            except (ValueError, TypeError, KeyError, IndexError, OSError) as exc:
                raise BasisError("CURRENT_LEAF:WORKER_PROVENANCE:" + str(exc)) from exc
        else:
            need("task_admission_transaction" not in expected, "WORKER_ONLY_TASK_ADMISSION_LOCATOR")
    output = leaf.strict_json(leaf.bound(root, expected["output"], retain=True, limit=leaf.MAX_JSON_BYTES))
    before = leaf.strict_json(leaf.bound(root, observation["before"], retain=True, limit=leaf.MAX_JSON_BYTES))
    parts = [output["outputs"][part]["binding"] for part in PARTS
             if output["outputs"][part]["state"] == "PRESENT"]
    need(bool(parts) and parts[0]["path"].endswith(".olean"), "MODULE_OLEAN_REQUIRED")
    # The immutable source snapshot, config, tools and all loaded parts have
    # already been checked by the strict terminal reader, independently of caller flags.
    summary = {"module": module, "build_id": row["build_id"], "kind": "LAKE_MODULE",
        "source": output["source"], "source_snapshot": output["source_snapshot"],
        "output": expected["output"], "before": observation["before"],
        "setup_snapshot": output["setup_snapshot"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "original_wait": terminal["original_wait"],
        "resource_observation": terminal["resource_observation"],
        "origin_observation": observation["origin_observation"],
        "source_artifact_assurance": observation["source_artifact_assurance"],
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    return {"summary": summary, "artifacts": parts, "before": before,
            "controller_inputs_current": terminal["inputs_current"]}
