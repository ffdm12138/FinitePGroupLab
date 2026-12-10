"""Read-only official review identities and run windows shared by consumers.

These are the original CURRENT_MATH_ASSET_V2 predicates, with unchanged error
labels. Main-controlled records authenticate task provenance, not human attention,
cryptographic issuer honesty, or host-enforced isolation. No acceptance is granted.
"""
from __future__ import annotations

from datetime import datetime
import json
import sqlite3
from typing import Any

from basis_inventory import BasisError

def need(value: bool, label: str) -> None:
    if not value:
        raise BasisError(label)


def object_value(value: Any, label: str, keys: set[str] | None = None) -> dict[str, Any]:
    need(isinstance(value, dict), label)
    if keys is not None:
        need(set(value) == keys, label + ":FIELDS")
    return value


def text(value: Any, label: str, minimum: int = 1) -> str:
    need(isinstance(value, str) and len(value.strip()) >= minimum, label)
    return value


def timestamp(value: Any) -> datetime:
    text(value, "REVIEW_TIME_REQUIRED")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BasisError("REVIEW_TIME_MALFORMED") from exc
    need(result.tzinfo is not None, "REVIEW_TIME_ZONE_REQUIRED")
    return result


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        need(key not in out, "DUPLICATE_JSON_KEY:" + key)
        out[key] = value
    return out


def strict_json(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique,
                          parse_constant=lambda v: (_ for _ in ()).throw(BasisError("NONFINITE_JSON:" + v)))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise BasisError("MALFORMED_JSON") from exc


def official_event(conn: sqlite3.Connection, event_id: Any) -> dict[str, Any]:
    need(type(event_id) is int and event_id > 0, "OFFICIAL_EVENT_ID")
    row = conn.execute("SELECT event_id,ts,event_type,task_id,run_id,agent,payload "
                       "FROM events WHERE event_id=?", (event_id,)).fetchone()
    need(row is not None, "OFFICIAL_EVENT_MISSING")
    result = dict(row)
    result["payload"] = object_value(strict_json(result["payload"]), "OFFICIAL_EVENT_PAYLOAD")
    return result


def participant(conn: sqlite3.Connection, record: Any,
                 main_refs: list[dict[str, Any]]) -> str:
    record = object_value(record, "REVIEW_IDENTITY")
    role = record.get("owner_role")
    common = {"actor_id", "task_id", "run_id", "owner_role"}
    if role == "MAIN_CONTROL_PLANE":
        object_value(record, "MAIN_IDENTITY_REFERENCE", common)
        need(record["actor_id"] == "MAIN" and record in main_refs,
             "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:MAIN_REFERENCE")
        text(record["task_id"], "MAIN_TASK"); text(record["run_id"], "MAIN_RUN")
        return "MAIN"
    object_value(record, "WORKER_IDENTITY_REFERENCE",
                 common | {"claim_event_id", "worker_id", "lease_id", "outbox_id"})
    need(role == "CHILD_WORKER", "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:ROLE")
    actor = text(record["actor_id"], "REAL_ACTOR_REQUIRED")
    need(actor != "MAIN", "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:ACTOR")
    event = official_event(conn, record["claim_event_id"])
    need(event["event_type"] == "CLAIM" and event["task_id"] == record["task_id"]
         and event["run_id"] == record["run_id"] and event["agent"] == record["worker_id"]
         and event["payload"].get("owner_role") == "CHILD_WORKER",
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:CLAIM")
    # Select public historical identity fields only: never token/hash/expiry secrets.
    lease = conn.execute("SELECT task_id,run_id,worker_id,issued_at,attempt_id "
                         "FROM worker_leases WHERE lease_id=?", (record["lease_id"],)).fetchone()
    need(lease is not None and all(lease[k] == record[k] for k in ("task_id", "run_id", "worker_id")),
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:LEASE")
    outbox = conn.execute("SELECT task_id,attempt_id,slot_id,host_actor_id,state,created_at,acked_at,ack_error "
                          "FROM spawn_outbox WHERE outbox_id=?", (record["outbox_id"],)).fetchone()
    need(outbox is not None and outbox["task_id"] == record["task_id"]
         and outbox["host_actor_id"] == actor and outbox["state"] == "ACKED"
         and bool(outbox["acked_at"]) and not outbox["ack_error"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:ACK")
    slot = conn.execute("SELECT task_id,holder FROM agent_slots WHERE slot_id=?",
                        (outbox["slot_id"],)).fetchone()
    need(slot is not None and slot["task_id"] == record["task_id"]
         and slot["holder"] in {record["worker_id"], record["run_id"], actor},
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:SLOT")
    need(not outbox["attempt_id"] or outbox["attempt_id"] == lease["attempt_id"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:ATTEMPT")
    need(timestamp(lease["issued_at"]) <= timestamp(event["ts"]),
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:CLAIM_ORDER")
    # Historical DONE/invalidated leases and released slots are not erased or
    # required to be ACTIVE again merely to reuse exact old review evidence.
    return actor


def review_window(conn: sqlite3.Connection, record: dict[str, Any], *,
                   current_actions: bool) -> tuple[datetime, datetime | None]:
    """Official bounds for the referenced worker run, not human-attention proof.

    TASK_DONE is the event actually emitted by tasks.cmd_finish. Absent a close
    event, only the real current owner may attribute new actions to that run.
    Historical frozen observations do not require reactivating an old lease.
    """
    need(record.get("owner_role") == "CHILD_WORKER", "REVIEW_RUN_CLAIM_BOUND_UNSUPPORTED")
    claim = official_event(conn, record["claim_event_id"])
    lower = timestamp(claim["ts"])
    claims = conn.execute(
        "SELECT event_id FROM events WHERE event_type='CLAIM' AND task_id=? AND run_id=?",
        (record["task_id"], record["run_id"])).fetchall()
    need(len(claims) == 1 and claims[0]["event_id"] == record["claim_event_id"],
         "REVIEW_RUN_CLAIM_AMBIGUOUS")
    done = conn.execute(
        "SELECT event_id,ts FROM events WHERE event_type='TASK_DONE' AND task_id=? AND run_id=?",
        (record["task_id"], record["run_id"])).fetchall()
    need(len(done) <= 1, "REVIEW_RUN_DONE_AMBIGUOUS")
    upper = timestamp(done[0]["ts"]) if done else None
    if done:
        need(done[0]["event_id"] > claim["event_id"] and upper >= lower,
             "REVIEW_RUN_DONE_CONTRADICTION")
    if current_actions:
        task = conn.execute("SELECT state,owner_run_id FROM tasks WHERE task_id=?",
                            (record["task_id"],)).fetchone()
        current_owner = (task is not None and task["state"] in {"CLAIMED", "RUNNING"}
                         and task["owner_run_id"] == record["run_id"])
        need(not (done and current_owner), "REVIEW_RUN_DONE_CONTRADICTION")
        need(bool(done) or current_owner, "CURRENT_REVIEW_RUN_AUTHORITY_UNSUPPORTED")
    return lower, upper
