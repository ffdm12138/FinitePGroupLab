"""Original native task, lease, Main grant and science-registration identity."""
from pathlib import Path
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import re
from datetime import datetime, timezone
import theorem_tree_leaf as leaf
import fresh_artifact as fresh
import build_records as requests
import build_request_protocol as request_protocol
import strict_evidence_io as strict_io
import native_task_evidence as task_evidence
import native_subject_registry as guard
from native_module_contract import need, MODULE, KIND, TARGET, TAG, _module, selected
from late_native_execution_r12 import SUFFIXES, require, check_execution, instant

_SCIENCE_GRANT_SCHEMA = "SCIENCE_NATIVE_GRANT_R131_V1"

import lean_resource_lock as _static_lean_resource_lock
import theorem_tree_leaf as _static_theorem_tree_leaf

def _recovered_task_ledger(root, tx, *, rollback):
    """Verify the original task-ledger image and the terminal projection reconciliation."""
    txid = tx["transaction_id"]
    state = "ROLLED_BACK" if rollback else "COMMITTED"
    rel = "docs/dispatch/tasks.jsonl"
    backup = "work/transactions/" + txid + ".backup/" + hashlib.sha256(rel.encode()).hexdigest() + ".bin"
    capture = tx["projection_journal_before"]
    original = capture["before"][rel]
    need(tx["expected_writes"] == [rel] and type(original.get("size")) is int and original["size"] > 0
         and capture["manifest_present"] is True and capture == {"schema":"SHARED_PROJECTION_WRITE_CAPTURE_V1", "operation":"TRANSACTION:"+txid,
                         "manifest_present":True, "before":{rel:original}}, "RECOVERED_ADMISSION_CAPTURE")
    raw, _ = leaf.file_bytes(root, root / backup, retain=True, limit=original["size"])
    digest = hashlib.sha256(raw).hexdigest()
    need(original == {"size":len(raw), "sha256":digest} and tx["backup_manifest"][0]["existed"] is True
         and tx["backup_manifest"] ==
         [{"path":rel, "existed":True, "sha256":digest, "backup":backup}],
         "RECOVERED_ADMISSION_ORIGINAL_BACKUP")
    journal = hashlib.sha256(json.dumps(capture, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    need(tx["projection_journal_completed"] is True and tx["projection_journal_result"] == {
        "status":"EXACT_WRITES_RECONCILED", "paths":[rel], "changed_entries":[] if rollback else [rel],
        "outcome":state, "capture_sha256":journal}, "RECOVERED_ADMISSION_PROJECTION")
    card = tx["operations"][0]["record"]
    for line in raw.splitlines():
        if line.strip():
            prior = leaf.strict_json(line)
            need(isinstance(prior, dict) and prior.get("task_id") != card["task_id"], "RECOVERED_ADMISSION_NOT_NEW")
    if rollback:
        need(tx.get("recovery") == "STALE_APPLYING_ROLLED_BACK" and tx["task_states_before"] == []
             and tx["files_changed"] == [] and tx["operations_applied"] == []
             and not any(k in tx for k in ("receipt","applied_at","ledger_hash_after","ledger_hash_before"))
             and not any((root/"work/receipts"/(txid+suffix)).exists()
                         for suffix in (".receipt.json",".rollback.receipt.json")), "RECOVERED_ADMISSION_ROLLBACK")
        terminal = {"record_sha256","updated_at","recovery","recovered_at",
                    "projection_journal_completed","projection_journal_result"}
        sealed = {k:v for k,v in tx.items() if k not in terminal}
        sealed["state"] = "APPLYING"
        need(strict_io.digest(sealed) == tx["record_sha256"]
             and strict_io.digest({k:v for k,v in sealed.items() if k != "journal_sha256"}) == tx["journal_sha256"],
             "RECOVERED_ADMISSION_ORIGINAL_JOURNAL")
    else:
        # CREATE_FOLLOWUP_TASK appends the absent record without reformatting earlier JSONL rows.
        addition = json.dumps(card, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        after = hashlib.sha256(raw)
        if raw and not raw.endswith((b"\n", b"\r")):
            after.update(b"\n")
        after.update(addition)
        need(tx["files_changed"] == [rel] and tx["operations_applied"] == ["CREATE_FOLLOWUP_TASK"]
             and tx["ledger_hash_before"] == {rel:digest} and tx["ledger_hash_after"] == {rel:after.hexdigest()},
             "RECOVERED_ADMISSION_APPLIED_BYTES")


def _creates_native_task(tx, task):
    for op in tx.get("operations", []):
        kind = str(op.get("op", op.get("operation", "")) or "").strip().upper()
        if kind == "CREATE_FOLLOWUP_TASK" and op.get("record", {}).get("task_id") == task:
            return True
    return False


def _other_task_creator(root, directory, known, task):
    # Official records normally contain literal ASCII IDs. Escapes may encode an ID, too.
    marker = task.encode("ascii")
    for path in directory.glob("TX-*.json"):
        if path.stem in known:
            continue
        raw, _ = leaf.file_bytes(root, path, retain=True)
        if marker not in raw and b"\\u" not in raw:
            continue
        data = leaf.strict_json(raw)
        if _creates_native_task(data, task):
            return True
    return False


def _native_task_admission(root, row, claim):
    """Return an explicit admission only for an authenticated rollback/retry chain."""
    root = Path(root).resolve()
    stem, sep, ordinal = row["run_id"].rpartition("-")
    if not sep or not ordinal.isdigit() or not re.fullmatch(r"RUN-[A-Za-z0-9._-]+", stem):
        return {}  # The existing worker scope validates conventional lookup itself.
    prefix = "TX-" + stem[4:] + "-"
    directory = root / "work/transactions"
    names = {p.stem for p in directory.glob(prefix + "[0-9]*")
             if p.suffix in {".json", ".backup"} and p.stem[len(prefix):].isdigit()}
    if not names or (len(names) == 1 and int(next(iter(names))[len(prefix):]) == 1):
        return {}
    chain, records = [], {}
    for name in sorted(names, key=lambda s:int(s[len(prefix):])):
        p = directory / (name + ".json")
        raw, records[name] = leaf.file_bytes(root, p, retain=True, limit=4 << 20)
        tx = leaf.strict_json(raw)
        chain.append((name, tx))
    task = row["task_id"]
    creators = [i for i, (_, tx) in enumerate(chain) if _creates_native_task(tx, task)]
    if not creators:
        return {}
    if creators == [0] and int(chain[0][0][len(prefix):]) == 1:
        return {}
    last_create = creators[-1]
    chain = chain[:last_create + 1]
    need(all(int(name[len(prefix):]) == index for index, (name, _) in enumerate(chain, 1)),
         "RECOVERED_ADMISSION_MISSING_NUMBERED_PREDECESSOR")
    committed_name, committed = chain[-1]
    ops = committed.get("operations")
    need(committed.get("state") == "COMMITTED" and _creates_native_task(committed, task) and len(ops) == 1
         and set(ops[0]) == {"op","record"} and ops[0]["op"] == "CREATE_FOLLOWUP_TASK", "RECOVERED_ADMISSION_UNIQUE_COMMIT")
    at = strict_io.instant
    prev = None
    for name, tx in chain:
        rollback = name != committed_name
        need(tx.get("transaction_id") == name and tx.get("task_id") == task and tx.get("actor") == "main"
             and strict_io.digest(tx.get("operations")) == strict_io.digest(ops) and tx.get("state") == ("ROLLED_BACK" if rollback else "COMMITTED"),
             "RECOVERED_ADMISSION_CHAIN")
        start, checked, applying = (at(tx[k]) for k in ("created_at","validated_at","applying_at"))
        final = at(tx["recovered_at"] if rollback else tx["applied_at"])
        updated = at(tx["updated_at"])
        need((prev is None or prev < start) and start <= checked <= applying <= final <= updated <= at(claim["ts"]),
             "RECOVERED_ADMISSION_WINDOW")
        _recovered_task_ledger(root, tx, rollback=rollback)
        prev = updated
    need(not _other_task_creator(root, directory, {name for name, _ in chain}, task), "RECOVERED_ADMISSION_OTHER_CREATOR")
    receipt = root / "work/receipts" / (committed_name + ".receipt.json")
    _, signed_receipt = leaf.file_bytes(root, receipt, limit=1 << 20)
    return {"task_admission_transaction":committed_name, "original_task_admission":{
        "schema":"NATIVE_RECOVERED_TASK_ADMISSION_V1", "committed_receipt":signed_receipt,
        "records":[{"record":records[name], "record_sha256":tx["record_sha256"],
                    "journal_sha256":tx["journal_sha256"], "state":tx["state"]} for name,tx in chain]}}


def _atomic_claim_evidence(conn, owner, claim, start, slot, slot_claim, recorded):
    """Bind the task update and lease issued by claim_row before it emits CLAIM."""
    when = strict_io.instant
    task, run, actor = owner["task_id"], owner["run_id"], owner["worker_id"]
    body = leaf.strict_json(claim["payload"].encode())
    need(isinstance(body, dict) and set(body) == {"lane", "target", "owner_role"}
         and body["owner_role"] == "CHILD_WORKER" and not claim["build_id"] and not start["build_id"],
         "ATOMIC_CLAIM_ROLE")
    slot_body = leaf.strict_json(slot_claim["payload"].encode())
    need(slot_body.get("role") == "root_child" and not slot_claim["agent"] and not slot_claim["build_id"],
         "ATOMIC_CLAIM_SLOT_EVENT")
    expected_meta = {f"run:{run}:lease_id": owner["lease_id"], f"run:{run}:agent": actor}
    actual_meta = dict(conn.execute("SELECT key,value FROM meta WHERE key IN (?,?)", tuple(expected_meta)))
    need(actual_meta == expected_meta and owner["lease_id"], "ATOMIC_CLAIM_RUN_METADATA")
    if recorded is None:
        current = conn.execute("SELECT state,owner_run_id,owner_role,claimed_at,lane,target "
                               "FROM tasks WHERE task_id=?", (task,)).fetchone()
        need(current is not None and current["state"] == "RUNNING" and current["owner_run_id"] == run
             and {k: current[k] for k in body} == body and owner["state"] == "ACTIVE"
             and when(owner["expires_at"]) > datetime.now(timezone.utc), "ATOMIC_CLAIM_LIVE_TASK")
        current_slot = conn.execute("SELECT state,holder,role,task_id,claimed_at FROM agent_slots WHERE slot_id=?",
                                    (slot["slot_id"],)).fetchone()
        need(current_slot is not None and current_slot["state"] == "HELD" and current_slot["holder"] == actor
             and current_slot["role"] == "root_child" and current_slot["task_id"] == task
             and when(start["ts"]) <= when(current_slot["claimed_at"]) <= when(slot_claim["ts"]),
             "ATOMIC_CLAIM_LIVE_SLOT")
        claimed_at = current["claimed_at"]
    else:
        # Only recorded_native_publication supplies this from the BUILD_PASS-bound before file.
        need(isinstance(recorded, dict), "ATOMIC_CLAIM_RECORDED_WITNESS")
        claimed_at = recorded.get("claimed_at")
    need(isinstance(claimed_at, str) and claimed_at and when(claimed_at) <= when(owner["issued_at"])
         < when(claim["ts"]) <= when(start["ts"]), "ATOMIC_CLAIM_EVENT_WINDOW")
    witness = {"schema": "NATIVE_ATOMIC_CHILD_CLAIM_V1", "claimed_at": claimed_at,
               "lease_id": owner["lease_id"], "issued_at": owner["issued_at"],
               "claim_sha256": fresh.canonical_hash(dict(claim)), "start_sha256": fresh.canonical_hash(dict(start)),
               "slot_claim_sha256": fresh.canonical_hash(dict(slot_claim)), "slot_id": slot["slot_id"],
               "created_at": slot["created_at"], "acked_at": slot["acked_at"]}
    need(recorded is None or recorded == witness, "ATOMIC_CLAIM_RECORDED_WITNESS")
    return witness


def grant_owner(root, conn, row, *, direct_output, through=None, prospective=False, module=MODULE):
    return _grant_owner(root, conn, row, direct_output=direct_output, through=through,
                        prospective=prospective, module=module, original_grant=None)


def _grant_owner(root, conn, row, *, direct_output, module, through=None, prospective=False, original_grant):
    """Authenticate the actor authorized for these bytes when Main granted its own request."""
    when = strict_io.instant
    task, run = row["task_id"], row["run_id"]
    if direct_output and module != MODULE:
        need(task.startswith("TASK-FRONTIER-20261119-R12-P02-") and run.startswith("RUN-R12-P02-"),
             "REGISTERED_P02_SUCCESSOR_REQUIRED")
        spec, _source, _parents, official = guard.resolve_metadata(root, module.replace(".","/")+".lean", conn)
        predecessor=conn.execute("SELECT task_id,run_id,build_kind,validated_target,state,exit_code FROM builds WHERE build_id=?",
                                 (spec.b1,)).fetchone()
        need(predecessor is not None and predecessor["build_kind"]=="LEAN_FILE" and predecessor["validated_target"]==spec.target
             and predecessor["state"]=="DONE" and type(predecessor["exit_code"]) is int and predecessor["exit_code"]==0
             and task!=predecessor["task_id"] and run!=predecessor["run_id"],"DISTINCT_AUTHENTICATED_SUCCESSOR")
    event_type = "BUILD_REQUEST" if prospective else "BUILD_GRANTED"
    grants = conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND build_id=? "
                          "AND event_type=?", (task, run, row["build_id"],event_type)).fetchall()
    claims = conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                          (task,run)).fetchall()
    starts = [r for r in conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'",
                                      (task,run)) if leaf.strict_json(r["payload"].encode()) == {"state":"RUNNING"}]
    need(len(grants) == len(claims) == len(starts) == 1, "UNIQUE_CLAIM_START_GRANT")
    grant, claim, start = grants[0], claims[0], starts[0]
    at = when(grant["ts"])
    end = when(through) if through else at
    need(at <= end, "NEGATIVE_AUTHORITY_INTERVAL")
    need((prospective or grant["ts"] == row["started_at"]) and claim["event_id"] < start["event_id"] < grant["event_id"] and
         not grant["agent"] and not start["agent"], "GRANT_EVENT_WINDOW")
    leases = conn.execute("SELECT * FROM worker_leases WHERE task_id=? ORDER BY issued_at", (task,)).fetchall()
    chosen = [l for l in leases if l["run_id"]==run]
    need(len(chosen) == 1, "GRANT_UNIQUE_LEASE")
    owner = chosen[0]
    actor, attempt, generation = owner["worker_id"], owner["attempt_id"], owner["fencing_generation"]
    early = when(owner["issued_at"]) < when(claim["ts"])
    if early:
        need(direct_output and module != MODULE and spec.registration is not None, "GRANT_LEASE_WINDOW")
        if prospective:
            request = leaf.strict_json(grant["payload"].encode())
            need(isinstance(request, dict) and not grant["agent"] and request.get("state") == "QUEUED"
                 and request.get("content_key") == row["content_key"] and row["content_key"]
                 and request.get("validated_target") == row["validated_target"] == spec.target
                 and request.get("build_kind") == row["build_kind"] == KIND
                 and request.get("command_origin") == row["command_origin"] == "MAIN_CANONICAL_BUILDER",
                 "ATOMIC_CLAIM_REGISTERED_REQUEST")
    need(claim["agent"] == actor and attempt == "ATTEMPT-"+run and type(generation) is int and
         [l["fencing_generation"] for l in leases] == list(range(len(leases))) and
         max(when(claim["ts"]), when(owner["issued_at"])) <= when(start["ts"]) <= at <= end < when(owner["expires_at"])
         and when(owner["issued_at"]) <= when(owner["last_heartbeat"]) < when(owner["expires_at"])
         and ((owner["state"]=="ACTIVE" and not owner["invalidated_at"]) or
              (owner["state"]=="INVALIDATED" and end < when(owner["invalidated_at"]) and
               when(owner["last_heartbeat"])<=when(owner["invalidated_at"]))), "GRANT_LEASE_WINDOW")
    for younger,older in zip(leases[1:],leases):
        need(older["state"]=="INVALIDATED" and older["invalidated_at"] and
             when(older["invalidated_at"]) <= when(younger["issued_at"]), "OVERLAPPING_FENCES")
    fence = conn.execute("SELECT * FROM task_fencing WHERE task_id=?",(task,)).fetchone()
    if fence is None:
        need(generation==0 and len(leases)==1, "MISSING_FENCE")
    else:
        need((fence["fencing_generation"]==generation and fence["current_attempt_id"]==attempt) or
             (fence["fencing_generation"]>generation and when(fence["updated_at"])>end), "STALE_FENCE")
    if through:
        changed = conn.execute("SELECT event_type,payload FROM events WHERE task_id=? AND event_id>? "
                                    "AND ts<=? AND event_type IN ('CLAIM','TASK_BLOCKED','TASK_DONE','SLOT_RELEASE')",
                                    (task,grant["event_id"],through)).fetchone()
        need(changed is None,"OWNER_CHANGED_BEFORE_PUBLICATION")
    evidence = []
    for slot in conn.execute("SELECT * FROM spawn_outbox WHERE task_id=? AND role='root_child' AND state='ACKED'",
                             (task,)):
        if not slot["acked_at"] or when(slot["acked_at"])>end:
            continue
        if slot["attempt_id"] and slot["attempt_id"]!=attempt:
            continue
        if when(slot["created_at"]) < when(start["ts"]):
            need(when(slot["acked_at"]) < when(start["ts"]), "DELAYED_FOREIGN_SLOT_ACK")
            continue
        need(when(slot["acked_at"])<=at and slot["host_actor_id"]==actor and not slot["ack_error"] and
             when(slot["created_at"])<=when(slot["acked_at"]), "CONFLICTING_SLOT_OWNER")
        slot_claims = [r for r in conn.execute("SELECT * FROM events WHERE task_id=? AND event_type='SLOT_CLAIM' "
                   "AND run_id=? AND event_id>? AND event_id<?",(task,actor,start["event_id"],grant["event_id"]))
                   if leaf.strict_json(r["payload"].encode()).get("slot_id")==slot["slot_id"]]
        need(len(slot_claims)==1 and leaf.strict_json(slot_claims[0]["payload"].encode()).get("identity_bound") is True
             and when(slot_claims[0]["ts"])<=when(slot["created_at"]),"ORIGINAL_SLOT_CREATION")
        for closing_event in conn.execute("SELECT * FROM events WHERE event_type IN ('SLOT_RELEASE','CLAIM','TASK_BLOCKED','TASK_DONE') "
                                "AND event_id>? AND event_id<? AND (task_id='' OR task_id=?)",
                                (slot_claims[0]["event_id"],grant["event_id"],task)):
            data=leaf.strict_json(closing_event["payload"].encode())
            need(not (closing_event["task_id"]==task or data.get("slot_id")==slot["slot_id"] or
                      (data.get("reconcile") is True and data.get("released")!=0)), "ENDED_SLOT_AUTHORITY")
        if early:
            if original_grant is not None:
                need(isinstance(original_grant, dict) and isinstance(original_grant.get("atomic_claim"), dict),
                     "ATOMIC_CLAIM_RECORDED_WITNESS")
            atomic_claim = _atomic_claim_evidence(conn, owner, claim, start, slot, slot_claims[0],
                                                  None if original_grant is None else original_grant["atomic_claim"])
        evidence.append(slot["outbox_id"])
    need(len(evidence)==1,"UNIQUE_SLOT")
    try:
        admission = _native_task_admission(root, row, claim)
        task_evidence._worker_scope(root, row, module, admission, claim, direct_output=direct_output)
    except (OSError, TypeError, KeyError, IndexError, AttributeError) as error:
        raise ValueError("DIRECT_LEAF:INVALID_NATIVE_TASK_ADMISSION") from error
    result = {"task_id":task,"run_id":run,"grant_event":grant["event_id"],
            "actor":actor,"generation":generation,"attempt":attempt,"outbox":evidence[0]}
    if early:
        result["atomic_claim"] = atomic_claim
    if admission:
        result["original_task_admission"] = admission["original_task_admission"]
    if direct_output and module!=MODULE and spec.registration is not None:
        matching=[a for a in official if a["task_id"]==task and a["run_id"]==run]
        need(len(matching)==1 and start["event_id"]<matching[0]["event_id"]<grant["event_id"]
             and when(start["ts"])<=when(matching[0]["ts"])<=at,"MAIN_REGISTERED_SUCCESSOR_WINDOW")
        result["subject_registration"]={"event_id":matching[0]["event_id"],"sha256":fresh.canonical_hash(matching[0]["data"])}
        if not prospective and (early or matching[0]["data"]["kind"] in
                                (*guard.NATIVE_PARENT_SET_KINDS, guard.NATIVE_LOCKED_LIBRARY_KIND)):
            requests = conn.execute("SELECT event_id,ts,agent FROM events WHERE event_type='BUILD_REQUEST' "
                                    "AND task_id=? AND run_id=? AND build_id=?", (task,run,row["build_id"])).fetchall()
            need(len(requests) == 1 and not requests[0]["agent"]
                 and matching[0]["event_id"] < requests[0]["event_id"] < grant["event_id"]
                 and when(matching[0]["ts"]) <= when(requests[0]["ts"]) <= at,
                 "ORIGINAL_MULTIPLE_REGISTRATION_REQUEST_WINDOW")
            # At historical readback the grant owner alone cannot attest an ACK already
            # existed at request time. Reuse the original request-window check once.
            if original_grant is None:
                requested = grant_owner(root, conn, row, direct_output=True, prospective=True, module=module)
            else:
                requested = _grant_owner(root, conn, row, direct_output=True, prospective=True, module=module,
                                         original_grant=original_grant)
            need(requested["grant_event"] == requests[0]["event_id"]
                 and dict(requested, grant_event=grant["event_id"]) == result,
                 "ORIGINAL_MULTIPLE_REQUEST_OWNER")

    return result


def _science_need(ok, reason):
    if not ok:
        raise ValueError("SCIENCE_GRANT_R131:" + reason)


def _science_registration_api():
    return guard.science_registration_api()


def _science_is_task(task):
    return isinstance(task, str) and _science_registration_api().TASK_RE.fullmatch(task) is not None


def _science_applies(row):
    return row["build_kind"] == "LEAN_FRESH_ARTIFACT" and _science_is_task(row["task_id"])


def _science_event_ref(event):
    api = _science_registration_api()
    return {"event_id": event["event_id"], "sha256": api.digest(dict(event))}


def _science_registration_event(db, task, run):
    api = _science_registration_api()
    db = api.named_connection(db)
    rows = list(db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS' "
        "AND json_extract(payload,'$.kind')=?", (task, run, api.KIND)))
    _science_need(len(rows) == 1, "UNIQUE_REGISTERED_OWNER")
    event = dict(rows[0])
    payload = api.strict_json(event["payload"])
    _science_need(event["agent"] == "main" and not event["build_id"]
         and set(payload) == api.SUBJECT_FIELDS | {"authority"}, "MAIN_REGISTRATION_EVENT")
    auth = payload["authority"]
    try:
        api.validate_implementation(auth)
    except (ValueError, TypeError, KeyError):
        _science_need(False, "REGISTRATION_IMPLEMENTATION")
    return event, payload


def _science_live_binding(db, task, run):
    """Validate the current run-held slot and worker-held ACK without changing either."""
    api = _science_registration_api()
    db = api.named_connection(db)
    _science_need(_science_is_task(task), "CURRENT_SCIENCE_TASK")
    event, payload = _science_registration_event(db, task, run)
    row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task,)).fetchone()
    _science_need(row is not None, "CURRENT_TASK_MISSING")
    current = api.live_owner(db, row, run)
    sealed = payload["authority"]["owner"]
    _science_need({k: v for k, v in current.items() if k != "expires_at_at_registration"} ==
         {k: v for k, v in sealed.items() if k != "expires_at_at_registration"}, "CURRENT_REGISTERED_OWNER")
    api.historical_owner(db, event, sealed, current["write_paths"])
    return dict(task_id=task, run_id=run, worker_id=current["worker_id"],
                lease_id=current["lease_id"], attempt=current["attempt_id"],
                generation=current["fencing_generation"], slot_id=current["slot_id"],
                outbox_id=current["outbox_id"])


def _science_request(root, db, row, event, subject, owner):
    leaf = _static_theorem_tree_leaf
    api = _science_registration_api()
    _science_need(not requests._execution_guard_request_provenance(db, root, row), "ORIGINAL_REQUEST_PROVENANCE")
    target = subject["module"].replace(".", "/") + ".lean"
    command = ["SCOPED_NATIVE_LEAF_V1", target]
    _science_need(row["class"] == row["resource_class"] == "B2"
         and row["build_kind"] == "LEAN_FRESH_ARTIFACT"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
         and row["validated_target"] == target
         and row["source_fingerprint"] == subject["source_sha256"]
         and leaf.strict_json(row["cmd"].encode()) == command, "EXACT_MAIN_NATIVE_REQUEST")
    data = api.strict_json(event["payload"])
    expected = dict(class_="B2", state="QUEUED", content_key=row["content_key"], target=target,
                    command_origin=row["command_origin"], build_kind=row["build_kind"],
                    validated_target=target, intent_key=row["intent_key"],
                    historical_predecessor_id="", trigger_type="", checkpoint_ref="")
    expected["class"] = expected.pop("class_")
    expected["r128_owner"] = {k: owner[k] for k in
                             ("run_id", "fencing_generation", "attempt_id", "worker_id", "lease_id")}
    _science_need(data == expected and row["content_key"] and not event["agent"], "ORIGINAL_REQUEST_EVENT")
    fingerprint = api.strict_json(row["content_fingerprint"])
    _science_need(api.digest(fingerprint) == row["content_key"]
         and set(fingerprint) == {"argv", "class", "direct_inputs", "target"}
         and fingerprint["argv"] == command and fingerprint["class"] == "B2"
         and fingerprint["target"] == target, "ORIGINAL_REQUEST_FINGERPRINT")
    inputs = fingerprint["direct_inputs"]
    _science_need(type(inputs) is dict and inputs.get("schema") == "DERIVED_NATIVE_MULTIPLE_INPUTS_V2"
         and inputs.get("source_sha256") == subject["source_sha256"]
         and type(inputs.get("b1")) is dict and inputs["b1"].get("build_id") == subject["b1"]
         and type(inputs.get("parents")) is list
         and [p.get("build_id") for p in inputs["parents"] if type(p) is dict] == subject["parent_builds"],
         "REGISTERED_B1_AND_ORDERED_PARENTS")
    return dict(event=_science_event_ref(event), request_id=row["source_request_id"],
                request_sha256=row["source_request_sha256"], content_key=row["content_key"],
                fingerprint_sha256=hashlib.sha256(row["content_fingerprint"].encode()).hexdigest())


def _science_interval(db, owner, claim, start, registered, request, grant, end, *, current):
    api = _science_registration_api()
    when = api.instant
    task, run = owner["task_id"], owner["run_id"]
    leases = list(db.execute("SELECT * FROM worker_leases WHERE task_id=? ORDER BY fencing_generation", (task,)))
    selected = [x for x in leases if x["lease_id"] == owner["lease_id"]]
    _science_need(len(selected) == 1, "UNIQUE_ORIGINAL_LEASE")
    lease = selected[0]
    generation, attempt = owner["fencing_generation"], owner["attempt_id"]
    _science_need(all(lease[k] == owner[k] for k in
             ("task_id", "run_id", "worker_id", "attempt_id", "fencing_generation", "issued_at"))
         and [x["fencing_generation"] for x in leases] == list(range(len(leases)))
         and claim["agent"] == owner["worker_id"] and attempt == "ATTEMPT-" + run
         and not start["agent"] and not request["agent"] and not grant["agent"],
         "ORIGINAL_OWNER_IDENTITY")
    slot = db.execute("SELECT * FROM events WHERE event_id=?", (owner["slot_claim"]["event_id"],)).fetchone()
    _science_need(slot is not None
         and claim["event_id"] < slot["event_id"] < start["event_id"] < registered["event_id"] < request["event_id"]
         and request["event_id"] <= grant["event_id"]
         and when(lease["issued_at"]) <= when(claim["ts"]) <= when(slot["ts"])
         <= when(owner["acked_at"]) <= when(start["ts"]) <= when(registered["ts"])
         <= when(request["ts"]) <= when(grant["ts"]) <= end < when(lease["expires_at"])
         and when(lease["issued_at"]) <= when(lease["last_heartbeat"]) < when(lease["expires_at"]),
         "ORIGINAL_AUTHORITY_WINDOW")
    _science_need((lease["state"] == "ACTIVE" and not lease["invalidated_at"]) or
         (lease["state"] == "INVALIDATED" and lease["invalidated_at"]
          and end < when(lease["invalidated_at"])
          and when(lease["last_heartbeat"]) <= when(lease["invalidated_at"])), "INVALIDATED_AUTHORITY")
    for old, new in zip(leases, leases[1:]):
        _science_need(old["state"] == "INVALIDATED" and old["invalidated_at"]
             and when(old["invalidated_at"]) <= when(new["issued_at"]), "OVERLAPPING_FENCES")
    fence = db.execute("SELECT * FROM task_fencing WHERE task_id=?", (task,)).fetchone()
    _science_need((fence is None and generation == 0 and len(leases) == 1) or
         (fence is not None and
          ((fence["fencing_generation"] == generation and fence["current_attempt_id"] == attempt) or
           (fence["fencing_generation"] > generation and when(fence["updated_at"]) > end))),
         "ORIGINAL_FENCE")
    for later in db.execute(
            "SELECT * FROM events WHERE event_id>? "
            "AND event_type IN ('CLAIM','TASK_BLOCKED','TASK_DONE','RELEASE','SLOT_RELEASE','SLOT_CLAIM')",
            (slot["event_id"],)):
        # Compare parsed instants too: SQLite text ordering is not a timezone comparison.
        if when(later["ts"]) > end:
            continue
        data = api.strict_json(later["payload"])
        _science_need(not (later["task_id"] == task or data.get("slot_id") == owner["slot_id"]
                  or (data.get("reconcile") is True and data.get("released") != 0)),
             "OWNER_ENDED_BEFORE_PUBLICATION")
    if current:
        binding = _science_live_binding(db, task, run)
        _science_need(binding == dict(task_id=task, run_id=run, worker_id=owner["worker_id"],
                             lease_id=owner["lease_id"], attempt=attempt, generation=generation,
                             slot_id=owner["slot_id"], outbox_id=owner["outbox_id"]), "LIVE_OWNER_CHANGED")


def _science_grant_owner(root, conn, row, *, direct_output, module, through=None, prospective=False, original_grant=None):
    """Read one modern grant, preserving the original registration and request."""
    api = _science_registration_api()
    db = api.named_connection(conn)
    _science_need(direct_output and _science_applies(row), "REGISTERED_NATIVE_OUTPUT_ONLY")
    task, run = row["task_id"], row["run_id"]
    registered, payload = _science_registration_event(db, task, run)
    import historical_registration_archive_r131 as original_archives
    if (not prospective and original_archives.eligible_build(row)
            and original_archives.selected(root, payload)):
        subject = original_archives.read_registration(root, db, registered, payload, api)
    else:
        subject = api.read_registration(root, db, registered, payload)
    _science_need(subject["module"] == module, "REGISTERED_MODULE")
    # Use the canonical registry's ambiguity checks as well as the raw sealed authority.
    official = guard.native_registrations(root, db, targets={row["validated_target"]})
    matches = official.get(row["validated_target"], [])
    _science_need(matches and all(item["data"] == subject for item in matches),
         "REGISTERED_SUBJECT_CONSISTENCY")
    selected = [item for item in matches
                if (item["task_id"], item["run_id"], item["event_id"]) ==
                   (task, run, registered["event_id"])]
    _science_need(len(selected) == 1, "UNIQUE_REGISTERED_SUBJECT")
    owner = payload["authority"]["owner"]
    claims = list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (task, run)))
    starts = [x for x in db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (task, run))
        if api.strict_json(x["payload"]) == {"state": "RUNNING"}]
    requests = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_REQUEST'", (row["build_id"],)))
    grants = requests if prospective else list(db.execute(
        "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'", (row["build_id"],)))
    _science_need(len(claims) == len(starts) == len(requests) == len(grants) == 1, "UNIQUE_CLAIM_START_REQUEST_GRANT")
    claim, start, request, grant = claims[0], starts[0], requests[0], grants[0]
    _science_need(all((x["task_id"], x["run_id"], x["build_id"]) == (task, run, row["build_id"])
             for x in (request, grant)), "REQUEST_GRANT_OWNER")
    request_ref = _science_request(root, db, row, request, subject, owner)
    if not prospective:
        given = api.strict_json(grant["payload"])
        _science_need(request["event_id"] < grant["event_id"] and grant["ts"] == row["started_at"]
             and given.get("class") == "B2" and type(given.get("tokens")) is int
             and given["tokens"] == row["cost"] == 1 and given.get("drain") is True
             and type(given.get("resource_lock_receipt")) is dict
             and type(given.get("paid_input_batch")) is dict, "ORIGINAL_NATIVE_BROKER_GRANT")
    end = api.instant(through or grant["ts"])
    current = row["state"] in ("QUEUED", "DEFERRED", "RUNNING") or (prospective and through is not None)
    _science_interval(db, owner, claim, start, registered, request, grant, end, current=current)
    admission = payload["authority"]["inputs"]["admission"]
    tx = Path(admission["transaction"]["path"])
    _science_need(tx.parent.as_posix() == "work/transactions" and tx.suffix == ".json", "EXPLICIT_ADMISSION_PATH")
    # The unchanged scope verifier authenticates full journal and receipt digests.
    # .olean is a Broker destination; it is never represented as worker permission.
    task_evidence._worker_scope(root, row, module, {"task_admission_transaction": tx.stem}, claim, direct_output=False)
    witness = dict(schema=_SCIENCE_GRANT_SCHEMA, registration=_science_event_ref(registered), admission=admission,
                   request=request_ref, worker_source=row["validated_target"],
                   broker_output=".lake/build/lib/lean/" + module.replace(".", "/") + ".olean")
    result = dict(task_id=task, run_id=run, grant_event=grant["event_id"], actor=owner["worker_id"],
                  generation=owner["fencing_generation"], attempt=owner["attempt_id"],
                  outbox=owner["outbox_id"], science_native_grant=witness)
    if original_grant is not None:
        _science_need(original_grant == result, "RECORDED_GRANT_CHANGED")
    return result



def seal_original_execution(root, conn, row, terminal):
    require(row["build_kind"] == KIND and row["class"] == row["resource_class"] == "B2"
            and selected(row["build_kind"], row["validated_target"])
            and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
            and not requests._execution_guard_request_provenance(conn, root, row), "ORIGINAL_REQUEST")
    directory = Path(root) / ".coord/build_exit"
    records, refs = {}, {}
    for suffix in SUFFIXES:
        parse = suffix in (".metadata.json", ".module.before.json", ".module.outputs.json", ".ordinary.wait.json",
                           ".ordinary.launch.json", ".ordinary.supervisor.launch.json", ".resources.json")
        limit = 2 << 20 if parse else 32 << 20
        raw, binding = leaf.file_bytes(root, directory / (row["build_id"] + suffix), retain=parse, limit=limit)
        refs[suffix] = binding
        if parse:
            records["resource" if suffix == ".resources.json" else suffix] = leaf.strict_json(raw)
    gs = list(conn.execute("SELECT event_id,ts FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'",
                           (row["build_id"],)))
    ls = list(conn.execute("SELECT issued_at,expires_at FROM worker_leases WHERE task_id=? AND run_id=?",
                           (row["task_id"],row["run_id"])))
    require(len(gs) == len(ls) == 1, "UNIQUE_GRANT_LEASE")
    result = check_execution(row, records, refs, {"event_id":gs[0]["event_id"], "when":gs[0]["ts"]}, ls[0], terminal)
    owner = grant_owner(root, conn, row, direct_output=True, module=_module(row["validated_target"]),
                               through=result["native_finished_at"])
    require(owner == result["producer"], "ORIGINAL_OWNER_THROUGH_COMPLETE_METADATA")
    slot = conn.execute("SELECT slot_id FROM spawn_outbox WHERE outbox_id=?", (owner["outbox"],)).fetchone()
    require(slot is not None,"ORIGINAL_SLOT")
    # Event timestamps are second-resolution Z whereas the original metadata includes microseconds.
    # A relevant event in the completion second cannot establish uninterrupted historical authority.
    changes = conn.execute("SELECT event_id,task_id,event_type,ts,payload FROM events WHERE event_id>? "
                           "AND (task_id=? OR task_id='') AND event_type IN "
                           "('CLAIM','SLOT_RELEASE','TASK_BLOCKED','TASK_DONE') ORDER BY event_id",
                           (owner["grant_event"],row["task_id"]))
    for change in changes:
        if instant(change["ts"]).replace(microsecond=0) > instant(result["native_finished_at"]).replace(microsecond=0):
            continue
        data=leaf.strict_json(change["payload"].encode())
        require(not (change["task_id"]==row["task_id"] or data.get("slot_id")==slot["slot_id"] or
                     (data.get("reconcile") is True and data.get("released")!=0)), "ORIGINAL_FENCE_OR_SLOT_CHANGE")
    return result


def check_lock(root,bid,receipt):
    lean_resource_lock = _static_lean_resource_lock
    lock = root / "tools/coordinator/.lean_resource.lock"
    data = fresh._read_regular(lock)
    st=lock.stat()
    snapshot=lean_resource_lock.receipt_from_snapshot(data,(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
    need(receipt is not None and receipt.get("evidence_kind")=="ACQUIRED_HANDLE" and
         snapshot["holder"]==receipt["holder"]=="BUILD:"+bid+":B2" and snapshot["identity"]==receipt["identity"],
         "ORIGINAL_LOCK_IDENTITY")
