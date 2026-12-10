"""Read-only R131 ownership of an original, successful ordinary R128 B1.

This reader is called after original_b1's unchanged native wait/resource/PASS
verification. It authenticates the source owner at the original grant and PASS;
it neither grants a worker output permission nor revives a finished task.
"""
import build_neg_cache as fingerprint_evidence
import build_records as build_evidence
import native_task_evidence as scope_evidence
import native_subject_registry as subject_registry
import owned_native_records as native_records
import scoped_native_runtime as runtime_sources
import stage_policy as stage
import theorem_tree_leaf as leaf
import frontier_authority

from pathlib import Path
import hashlib
import re

SCHEMA = "SCIENCE_ORDINARY_HISTORY_R131_V1"
TASK_RE = re.compile(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R128-LEAN-LEAF-[A-Z0-9]+(?:-[A-Z0-9]+)*\Z")
SCOPE_SHA = "c52323e98ac97937365333ba9c640a4658e16bccca59f4c9648e5842c817e90b"
REGISTRATION_SHA = "bf79cbb2eb92ab0151b60ddfbec5d5ed9336d0e31380e05d0f75351ffac0e5c5"


def need(ok, reason):
    if not ok:
        raise ValueError("SCIENCE_ORDINARY_R131:" + reason)


def applies(row):
    # Shape alone never selects an authority verifier; owner_mode binds history.
    return row["build_kind"] == "LEAN_FILE" and isinstance(row["task_id"], str) and TASK_RE.fullmatch(row["task_id"]) is not None


def _api():
    api = subject_registry.science_registration_api()
    need(api.historical_implementation()["sha256"] == REGISTRATION_SHA,
         "FROZEN_REGISTRATION_READER")
    return api


def owner_mode(conn, row):
    """Choose an evidenced historical layout before either strict verifier runs.

    Both layouts use the actual original actor/request/slot/ACK. Absence,
    mixed layouts, or malformed evidence is refusal, never an exception fallback.
    """
    api = _api()
    db = api.named_connection(conn)
    need(applies(row), "R128_B1_LAYOUT_ONLY")
    task, run = row["task_id"], row["run_id"]
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (task, run)))
    starts = [e for e in db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (task, run))
        if api.strict_json(e["payload"]) == {"state": "RUNNING"}]
    requests = [e for e in db.execute(
        "SELECT * FROM events WHERE build_id=? AND event_type LIKE 'BUILD_%' ORDER BY event_id", (row["build_id"],))
        if e["event_type"] == "BUILD_REQUEST"]
    leases = [x for x in db.execute(
        "SELECT * FROM worker_leases WHERE task_id=? ORDER BY fencing_generation", (task,)) if x["run_id"] == run]
    need(len(claims) == len(starts) == len(requests) == len(leases) == 1, "UNIQUE_ORIGINAL_LAYOUT_AUTHORITY")
    claim, start, request, lease = claims[0], starts[0], requests[0], leases[0]
    worker, when = lease["worker_id"], api.instant
    owner = {k: lease[k] for k in ("run_id", "fencing_generation", "attempt_id", "worker_id", "lease_id")}
    need(claim["agent"] == worker and worker and lease["task_id"] == task
         and lease["attempt_id"] == "ATTEMPT-" + run
         and (request["task_id"], request["run_id"], request["build_id"]) == (task, run, row["build_id"])
         and not request["agent"] and not start["agent"]
         and claim["event_id"] < start["event_id"] < request["event_id"]
         and api.strict_json(request["payload"]).get("r128_owner") == owner, "ORIGINAL_LAYOUT_REQUEST_OWNER")
    outboxes = list(db.execute(
        "SELECT * FROM spawn_outbox WHERE task_id=? AND role='root_child' AND state='ACKED'", (task,)))
    slots = list(db.execute("SELECT * FROM events WHERE task_id=? AND event_type='SLOT_CLAIM'", (task,)))
    choices = []
    for out in outboxes:
        if out["attempt_id"] not in ("", lease["attempt_id"]):
            continue
        need(out["host_actor_id"] == worker and not out["ack_error"], "ORIGINAL_LAYOUT_ACK_OWNER")
        for slot in slots:
            data = api.strict_json(slot["payload"])
            if data.get("slot_id") != out["slot_id"]:
                continue
            if not claim["event_id"] < slot["event_id"] or when(slot["ts"]) > when(row["started_at"]):
                continue
            need(data.get("identity_bound") is True and data.get("role") == "root_child"
                 and not slot["agent"] and not slot["build_id"], "ORIGINAL_LAYOUT_SLOT")
            if slot["run_id"] == run and slot["event_id"] < start["event_id"]:
                need(when(claim["ts"]) <= when(out["created_at"]) <= when(slot["ts"])
                     <= when(out["acked_at"]) <= when(start["ts"]), "MODERN_LAYOUT_WINDOW")
                choices.append("MODERN_RUN_SLOT")
            elif slot["run_id"] == worker and start["event_id"] < slot["event_id"]:
                need(when(start["ts"]) <= when(slot["ts"]) <= when(out["created_at"])
                     <= when(out["acked_at"]) <= when(row["started_at"]), "LEGACY_LAYOUT_WINDOW")
                choices.append("LEGACY_WORKER_SLOT")
    need(len(choices) == 1, "UNIQUE_ORIGINAL_OWNER_LAYOUT")
    return choices[0]


def _event_ref(api, event):
    return {"event_id": event["event_id"], "sha256": api.digest(dict(event))}


def _events(api, db, row):
    task, run, bid = row["task_id"], row["run_id"], row["build_id"]
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (task, run)))
    starts = [x for x in db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (task, run))
        if api.strict_json(x["payload"]) == {"state": "RUNNING"}]
    records = list(db.execute(
        "SELECT * FROM events WHERE build_id=? AND event_type LIKE 'BUILD_%' ORDER BY event_id", (bid,)))
    need(len(claims) == len(starts) == 1, "UNIQUE_CLAIM_START")
    need([x["event_type"] for x in records] ==
         ["BUILD_REQUEST", "BUILD_ADMISSION", "BUILD_GRANTED", "BUILD_PASS"], "ORIGINAL_BUILD_EVENT_SEQUENCE")
    claim, start = claims[0], starts[0]
    request, admission, grant, passed = records
    need(all(type(x["event_id"]) is int and x["event_id"] > 0 for x in [claim, start, *records])
         and all(a["event_id"] < b["event_id"] for a, b in zip([claim, start, *records], [start, *records])),
         "ORIGINAL_EVENT_ORDER")
    need(all((x["task_id"], x["run_id"], x["build_id"]) == (task, run, bid)
             and not x["agent"] for x in (request, grant, passed))
         and admission["build_id"] == bid and not admission["task_id"]
         and not admission["run_id"] and not admission["agent"]
         and not start["agent"] and not start["build_id"] and not claim["build_id"],
         "ORIGINAL_EVENT_IDENTITIES")
    when = api.instant
    need(when(start["ts"]) <= when(request["ts"]) <= when(admission["ts"]) <= when(grant["ts"]) <= when(passed["ts"])
         and request["ts"] == row["created_at"] and grant["ts"] == row["started_at"]
         and passed["ts"] == row["finished_at"], "ORIGINAL_BUILD_WINDOW")
    admitted = api.strict_json(admission["payload"])
    given = api.strict_json(grant["payload"])
    result = api.strict_json(passed["payload"])
    need(admitted.get("admission_status") == "ACCEPTED" and admitted.get("content_key") == row["content_key"]
         and admitted.get("refusal_reason") == "" and admitted.get("trigger_type") == ""
         and admitted.get("checkpoint_ref") == "", "ORIGINAL_BUILD_ADMISSION")
    need(given.get("class") == "B1" and given.get("drain") is True
         and type(given.get("tokens")) is int and given["tokens"] == row["cost"] == 1
         and type(given.get("resource_lock_receipt")) is dict
         and "paid_input_batch" not in given, "ORIGINAL_ORDINARY_GRANT")
    need(native_records._original_build_lock_receipt(db, row) == given["resource_lock_receipt"],
         "ORIGINAL_RESOURCE_LOCK_GRANT")
    need(result.get("kind") == "BUILD_RESULT"
         and type(result.get("actual_process_exit_code")) is int and result["actual_process_exit_code"] == 0
         and type(result.get("exit_code")) is int and result["exit_code"] == 0
         and result.get("content_key") == row["content_key"]
         and result.get("content_fingerprint") == row["content_fingerprint"]
         and result.get("stale_input") is False and result.get("strict_inputs_current") is True
         and result.get("resource_lock_released") is True
         and result.get("resource_quiescence_qualified") is True
         and type(result.get("ordinary_lean_original_wait")) is dict
         and type(result.get("resource_observation")) is dict, "ORIGINAL_PASS")
    return claim, start, request, admission, grant, passed


def _after_pass(api, event, passed):
    """Second-resolution timestamps need the real append-only event boundary."""
    stamp, finish = api.instant(event["ts"]), api.instant(passed["ts"])
    return event["event_id"] > passed["event_id"] and stamp >= finish


def _later_transition(api, db, task, run, stamp, passed, kinds):
    # A same-second invalidation/reclaim needs a real later transition, not a
    # fabricated extra nanosecond or the task's mutable present-day state.
    candidates = db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_id>?",
        (task, run, passed["event_id"]))
    return any(e["event_type"] in kinds and api.instant(e["ts"]) == api.instant(stamp)
               and _after_pass(api, e, passed) for e in candidates)


def _lease(api, db, row, claim, start, passed):
    task, run = row["task_id"], row["run_id"]
    when, end = api.instant, api.instant(passed["ts"])
    leases = list(db.execute("SELECT * FROM worker_leases WHERE task_id=? ORDER BY fencing_generation", (task,)))
    chosen = [x for x in leases if x["run_id"] == run]
    need(len(chosen) == 1 and all(type(x["fencing_generation"]) is int for x in leases)
         and [x["fencing_generation"] for x in leases] == list(range(len(leases))),
         "UNIQUE_LEASE_AND_COMPLETE_FENCE_HISTORY")
    lease = chosen[0]
    worker, attempt, generation = lease["worker_id"], lease["attempt_id"], lease["fencing_generation"]
    need(lease["task_id"] == task and worker and claim["agent"] == worker
         and attempt == "ATTEMPT-" + run
         and when(lease["issued_at"]) <= when(claim["ts"]) <= when(start["ts"]) <= end < when(lease["expires_at"])
         and when(lease["issued_at"]) <= when(lease["last_heartbeat"]) < when(lease["expires_at"]),
         "ORIGINAL_LEASE_IDENTITY_WINDOW")
    invalidated = lease["invalidated_at"]
    if lease["state"] == "ACTIVE":
        need(not invalidated, "ACTIVE_LEASE_INVALIDATED")
    else:
        need(lease["state"] == "INVALIDATED" and invalidated
             and when(lease["last_heartbeat"]) <= when(invalidated)
             and (end < when(invalidated) or
                  (end == when(invalidated) and _later_transition(
                      api, db, task, run, invalidated, passed, {"TASK_DONE", "TASK_BLOCKED", "RELEASE", "SLOT_RELEASE"}))),
             "LEASE_ENDED_BEFORE_PASS")
    for old, new in zip(leases, leases[1:]):
        need(old["state"] == "INVALIDATED" and old["invalidated_at"]
             and when(old["invalidated_at"]) <= when(new["issued_at"]), "OVERLAPPING_FENCES")
    for other in leases:
        if other["fencing_generation"] <= generation:
            continue
        need(other["attempt_id"] == "ATTEMPT-" + other["run_id"]
             and (when(other["issued_at"]) > end or
                  (when(other["issued_at"]) == end and _later_transition(
                      api, db, task, other["run_id"], other["issued_at"], passed, {"CLAIM"}))),
             "RECLAIM_BEFORE_PASS")
    fence = db.execute("SELECT * FROM task_fencing WHERE task_id=?", (task,)).fetchone()
    if fence is None:
        need(generation == 0 and len(leases) == 1, "MISSING_FENCE")
    else:
        need(type(fence["fencing_generation"]) is int and fence["task_id"] == task, "FENCE_IDENTITY")
        current = [x for x in leases if x["fencing_generation"] == fence["fencing_generation"]]
        need(len(current) == 1 and fence["current_attempt_id"] == current[0]["attempt_id"], "CURRENT_FENCE_LEASE")
        need((fence["fencing_generation"] == generation and fence["current_attempt_id"] == attempt)
             or (fence["fencing_generation"] > generation and
                 (when(fence["updated_at"]) > end or
                  (when(fence["updated_at"]) == end and _later_transition(
                      api, db, task, current[0]["run_id"], fence["updated_at"], passed, {"CLAIM"})))),
             "FENCE_CHANGED_BEFORE_PASS")
    return lease


def _slot(api, db, row, lease, claim, start, passed):
    task, run = row["task_id"], row["run_id"]
    when = api.instant
    records = list(db.execute(
        "SELECT * FROM spawn_outbox WHERE task_id=? AND role='root_child' AND state='ACKED'", (task,)))
    # A foreign actor on the selected attempt is an error, not a filter.
    matches = [x for x in records if x["attempt_id"] == lease["attempt_id"]]
    need(len(matches) == 1, "UNIQUE_ORIGINAL_ACK")
    out = matches[0]
    need(out["task_id"] == task and out["role"] == "root_child" and out["state"] == "ACKED"
         and out["host_actor_id"] == lease["worker_id"] and not out["ack_error"]
         and out["outbox_id"] and out["slot_id"] and out["acked_at"], "ORIGINAL_ACK_IDENTITY")
    slots = [x for x in db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='SLOT_CLAIM'", (task, run))
        if x["event_id"] <= passed["event_id"]
        and api.strict_json(x["payload"]).get("slot_id") == out["slot_id"]]
    need(len(slots) == 1, "UNIQUE_RUN_SLOT_CLAIM")
    slot = slots[0]
    data = api.strict_json(slot["payload"])
    need(data.get("identity_bound") is True and data.get("role") == "root_child"
         and not slot["agent"] and not slot["build_id"]
         and claim["event_id"] < slot["event_id"] < start["event_id"]
         and when(lease["issued_at"]) <= when(claim["ts"]) <= when(out["created_at"])
         <= when(slot["ts"]) <= when(out["acked_at"]) <= when(start["ts"]), "ORIGINAL_RUN_SLOT_ACK_WINDOW")
    # Do not join agent_slots: it is mutable current occupancy, not history.
    for event in db.execute(
            "SELECT * FROM events WHERE event_id>? AND event_type IN "
            "('CLAIM','TASK_BLOCKED','TASK_DONE','RELEASE','SLOT_RELEASE','SLOT_CLAIM')", (claim["event_id"],)):
        if event["event_id"] == slot["event_id"] or _after_pass(api, event, passed):
            continue
        data = api.strict_json(event["payload"])
        need(not (event["task_id"] == task or data.get("slot_id") == out["slot_id"]
                  or (data.get("reconcile") is True and data.get("released") != 0)),
             "OWNER_OR_SLOT_ENDED_BEFORE_PASS")
    return out, slot


def _admission(api, root, db, row, module, claim):
    scope_path = Path(scope_evidence.__file__).resolve()
    scope_raw, scope_binding = leaf.file_bytes(scope_path.parent, scope_path, retain=True)
    need(scope_path == Path(__file__).resolve().with_name("native_task_evidence.py")
         and scope_binding["sha256"] == runtime_sources.pin("native_task_evidence.py"),
         "FROZEN_WORKER_SCOPE_READER")
    runtime_sources.require_current_reader(scope_evidence, scope_path, scope_raw)
    task = db.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(task is not None and task["task_id"] == row["task_id"], "ORIGINAL_TASK")
    card = api.strict_json(task["jsonl_raw"])
    txid = "TX-" + row["task_id"].split("-", 3)[3] + "-01"
    tx, txref = api._read_json(root, "work/transactions/" + txid + ".json")
    receipt, receiptref = api._read_json(root, "work/receipts/" + txid + ".receipt.json")
    need(card.get("task_id") == row["task_id"] and card.get("owner_role") == "CHILD_WORKER"
         and card.get("requires_proof_route") is True
         and stage.science_build_scope(task, row["validated_target"], "LEAN_FILE")
         and stage._committed_maintenance(Path(root), task, exact_card=True),
         "EXACT_COMMITTED_B1_CARD")
    need(type(tx.get("operations")) is list and len(tx["operations"]) == 1
         and tx["operations"][0].get("op") == "CREATE_FOLLOWUP_TASK"
         and frontier_authority.task_contract(card) == frontier_authority.task_contract(tx["operations"][0]["record"]),
         "ORIGINAL_COMMITTED_CARD")
    # Authenticate the actual full journal+receipt and exact original source
    # permission. There is no worker permission for any broker .olean output.
    scope_evidence._worker_scope(root, row, module, {"task_admission_transaction": txid}, claim, direct_output=False)
    return {"transaction": txref, "receipt": receiptref,
            "contract_sha256": api.digest(frontier_authority.task_contract(card)),
            "record_sha256": tx["record_sha256"], "journal_sha256": tx["journal_sha256"]}


def grant_owner(root, conn, row, *, module, through):
    root = Path(root).resolve()
    api = _api()
    db = api.named_connection(conn)
    need(applies(row) and api.MODULE_RE.fullmatch(module) is not None, "ORDINARY_R128_B1_ONLY")
    target = module.replace(".", "/") + ".lean"
    command = ["lake", "env", "lean", target]
    need(row["validated_target"] == target and row["state"] == "DONE"
         and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["class"] == row["resource_class"] == "B1"
         and type(row["tokens"]) is int and row["tokens"] == 0
         and type(row["cost"]) is int and row["cost"] == 1
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
         and row["command_template_version"] == "BUILD_INTENT_V1"
         and row["admission_status"] == "ACCEPTED"
         and all(not row[k] for k in ("join_of", "refusal_reason", "historical_predecessor_id",
                                      "revalidation_reason", "trigger_type", "checkpoint_ref"))
         and through == row["finished_at"]
         and row["intent_key"] == build_evidence.canonical_build_intent_key(row["task_id"], "LEAN_FILE", target, row["source_fingerprint"])
         and leaf.strict_json(row["cmd"].encode()) == command
         and not build_evidence._execution_guard_request_provenance(db, root, row), "EXACT_ORIGINAL_MAIN_B1")
    source = api.file_ref(root, target)
    need(source["sha256"] == row["source_fingerprint"], "ORIGINAL_SOURCE")
    fp = api.strict_json(row["content_fingerprint"])
    producer = fp.get("neg_cache")
    need(set(fp) == {"argv", "class", "neg_cache", "target"} and fp["argv"] == command
         and fp["class"] == "B1" and fp["target"] == target and type(producer) is dict
         and producer.get("class") == "B1" and producer.get("cmd") == command
         and producer.get("targets") == [{"path": target, "hash": row["source_fingerprint"]}]
         and all(type(producer.get(k)) is str and re.fullmatch("[0-9a-f]{64}", producer[k])
                 for k in ("imports", "toolchain", "options"))
         and fingerprint_evidence.ordinary_content_fingerprint_bound(fp), "ORIGINAL_FINGERPRINT")
    claim, start, request, admission_event, grant, passed = _events(api, db, row)
    lease = _lease(api, db, row, claim, start, passed)
    owner = {k: lease[k] for k in ("run_id", "fencing_generation", "attempt_id", "worker_id", "lease_id")}
    expected_request = {"class": "B1", "state": "QUEUED", "content_key": row["content_key"],
                        "target": target, "command_origin": row["command_origin"], "build_kind": "LEAN_FILE",
                        "validated_target": target, "intent_key": row["intent_key"], "r128_owner": owner,
                        "historical_predecessor_id": "", "trigger_type": "", "checkpoint_ref": ""}
    need(api.strict_json(request["payload"]) == expected_request, "ORIGINAL_REQUEST_OWNER")
    outbox, slot = _slot(api, db, row, lease, claim, start, passed)
    admission = _admission(api, root, db, row, module, claim)
    implementation = leaf.file_bytes(root, Path(__file__).resolve())[1]
    witness = {
        "schema": SCHEMA, "implementation": implementation,
        "frozen_worker_scope_sha256": SCOPE_SHA, "frozen_registration_sha256": REGISTRATION_SHA,
        "admission": admission, "worker_source": source,
        "request_id": row["source_request_id"], "request_sha256": row["source_request_sha256"],
        "content_key": row["content_key"],
        "fingerprint_sha256": hashlib.sha256(row["content_fingerprint"].encode()).hexdigest(),
        "lease": {k: lease[k] for k in ("task_id", "run_id", "worker_id", "lease_id",
                                      "attempt_id", "fencing_generation", "issued_at")},
        "ack": {k: outbox[k] for k in ("outbox_id", "slot_id", "task_id", "role", "attempt_id",
                                       "host_actor_id", "created_at", "acked_at")},
        "events": {k: _event_ref(api, e) for k, e in zip(
            ("claim", "slot_claim", "start", "request", "build_admission", "grant", "pass"),
            (claim, slot, start, request, admission_event, grant, passed))}
    }
    return {"task_id": row["task_id"], "run_id": row["run_id"], "grant_event": grant["event_id"],
            "actor": lease["worker_id"], "generation": lease["fencing_generation"],
            "attempt": lease["attempt_id"], "outbox": outbox["outbox_id"],
            "ordinary_history": witness}
