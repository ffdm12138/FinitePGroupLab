"""Main-only exact-CAS repair of a negative-cache classification.

V2 authorization binds this administrative module and its direct dependencies.
Historical V1 result receipts retain their original schema and reader; V1
requests cannot be executed by this relocated writer. No native job is started.
"""
from __future__ import annotations

import build_terminal

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

import arch2_acceptance as gate
import arch2_replay_settlement as evidence
import build_resources
from build_neg_cache import (
    FAIL_ENV_RESOURCE, FAIL_LEAN_PROOF, RECLASSIFY_MAIN, RECLASSIFY_RESULT,
    RECLASSIFY_IMPL as LEGACY_RECLASSIFY_IMPL,
)
from core import emit, emit_err, require_main_actor

MODULE = "tools/coordinator/build_neg_cache_admin.py"
RECLASSIFY_SCHEMA = "BUILD_NEG_CACHE_RECLASSIFICATION_REQUEST_V2"
RECLASSIFY_AUTH = "BUILD_NEG_CACHE_RECLASSIFICATION_AUTHORIZED_V2"
# V1's five-path source contract remains frozen in build_neg_cache. New
# authorizations also bind the moved writer and previously implicit helpers.
RECLASSIFY_IMPL = LEGACY_RECLASSIFY_IMPL | frozenset({
    MODULE, "tools/coordinator/arch2_replay_settlement.py", "tools/coordinator/core.py",
})


def reclassify_oom(root: Path, request_ref: dict, authorization_event: int) -> dict:
    """Exact-CAS derived cache repair through Main's live task/fence authority.

    No caller-provided success flag, new process execution, historical rewriting,
    or generic SQL patch is accepted. The committed audit event is authority;
    a deterministic exclusive file can be safely reused after a failed commit.
    """

    root = Path(root).resolve()
    need = gate.need
    need(request_ref["path"].startswith(RECLASSIFY_MAIN), "CACHE_MAIN_REQUEST_PATH")
    request = evidence.exact_json(evidence.read_ref(root, request_ref))
    evidence.exact_keys(request, {
        "schema", "issued_at", "expires_at", "execution_context", "output",
        "build_id", "expected_build_sha256", "expected_cache_row", "original_wait",
        "stderr", "reason", "implementation_refs"}, "CACHE_RECLASSIFY_FIELDS")
    need(request["schema"] == RECLASSIFY_SCHEMA and type(request["reason"]) is str
         and bool(request["reason"].strip()), "CACHE_RECLASSIFY_SCHEMA_REASON")
    need(Path(__file__).resolve() == root / MODULE,
         "CACHE_RECLASSIFY_IMPLEMENTATION_ORIGIN")
    refs = request["implementation_refs"]
    need(type(refs) is list and len(refs) == len(RECLASSIFY_IMPL)
         and {x["path"] for x in refs} == RECLASSIFY_IMPL, "CACHE_IMPLEMENTATION_SET")
    for ref in refs:
        evidence.read_ref(root, ref)
    expected = request["expected_cache_row"]
    need(type(expected) is dict and set(expected) == {
        "content_key", "target_key", "fail_class", "cmd", "fingerprint_json",
        "last_failed_at", "last_exit_code", "refuse_count"}, "CACHE_EXPECTED_ROW_FIELDS")
    actual_exit_code = expected["last_exit_code"]
    need(expected["fail_class"] == FAIL_LEAN_PROOF and type(actual_exit_code) is int
         and actual_exit_code != 0 and type(expected["refuse_count"]) is int,
         "CACHE_EXPECTED_OOM_ROW")
    need(request["original_wait"]["path"] == ".coord/build_exit/" + request["build_id"] + ".ordinary.wait.json"
         and request["stderr"]["path"] == ".coord/build_exit/" + request["build_id"] + ".stderr",
         "CACHE_EXACT_RAW_PATHS")
    after = dict(expected, fail_class=FAIL_ENV_RESOURCE)
    result = {"schema": RECLASSIFY_RESULT, "decision": "DERIVED_OOM_CLASS_RECLASSIFIED",
        "request": request_ref, "authorization_event": authorization_event,
        "build_id": request["build_id"], "build_row_sha256": request["expected_build_sha256"],
        "before": expected, "after": after, "original_wait": request["original_wait"],
        "stderr": request["stderr"], "original_actual_exit_code": actual_exit_code,
        "original_failed_build_and_raw_unchanged": True,
        "mathematical_qualification": False, "original_failure_time_preserved": True}
    raw_result = evidence.canonical(result) + b"\n"
    result_ref = {"path": request["output"], "bytes": len(raw_result),
                  "sha256": hashlib.sha256(raw_result).hexdigest()}
    identity = request["execution_context"]
    with closing(evidence._open_db(root, writable=True)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            gate.authority(root, conn, request, request_ref, authorization_event,
                datetime.now(timezone.utc), authorization_kind=RECLASSIFY_AUTH)
            need(evidence.exact_json(evidence.read_ref(root, request_ref)) == request,
                 "CACHE_REQUEST_CHANGED")
            for ref in refs:
                evidence.read_ref(root, ref)
            row = conn.execute("SELECT * FROM builds WHERE build_id=?", (request["build_id"],)).fetchone()
            need(row is not None, "CACHE_BUILD_MISSING")
            original = dict(row)
            need(evidence.digest(original) == request["expected_build_sha256"]
                 and original["state"] == "FAILED" and type(original["exit_code"]) is int
                 and original["exit_code"] == actual_exit_code and original["build_kind"] == "LEAN_FILE"
                 and original["content_key"] == expected["content_key"], "CACHE_BUILD_IMMUTABLE_BINDING")
            wait = evidence.exact_json(evidence.read_ref(root, request["original_wait"]))
            stderr_path = evidence._plain(root, request["stderr"]["path"])
            need(build_resources.file_ref(root, stderr_path) == request["stderr"], "CACHE_STDERR_CHANGED")
            stderr = build_resources.read_tail(stderr_path, 65536)
            terminal = build_terminal.terminal_observation(root, row, actual_exit_code)
            need(terminal["terminal"] is True and type(terminal["child_returncode"]) is int
                 and terminal["child_returncode"] == actual_exit_code
                 and wait["basis"] == "ORIGINAL_POPEN_WAIT"
                 and type(wait["actual_child_exit_code"]) is int and wait["actual_child_exit_code"] == actual_exit_code
                 and terminal["original_wait"] == request["original_wait"],
                 "CACHE_ORIGINAL_WAIT_NOT_AUTHENTIC")
            need(build_resources.failure_kind(actual_exit_code, stderr[-65536:]) == FAIL_ENV_RESOURCE,
                 "CACHE_GENUINE_OOM_DIAGNOSTIC_REQUIRED")
            current_row = conn.execute("SELECT * FROM build_neg_cache WHERE content_key=?",
                                       (expected["content_key"],)).fetchone()
            need(current_row is not None, "CACHE_DERIVED_ROW_MISSING")
            current = dict(current_row)
            events = conn.execute("SELECT * FROM events WHERE event_type='PROGRESS' AND agent='main' "
                "AND task_id=? AND run_id=? AND build_id=? ORDER BY event_id DESC",
                (identity["task_id"], identity["run_id"], request["build_id"])).fetchall()
            matches = []
            for event in events:
                payload = evidence.exact_json(event["payload"])
                if payload.get("kind") == RECLASSIFY_RESULT and payload.get("request") == request_ref:
                    matches.append((event, payload))
            need(len(matches) <= 1, "CACHE_DUPLICATE_RECLASSIFICATION_EVENTS")
            if matches:
                event, payload = matches[0]
                need(current == after and payload == {
                    "kind": RECLASSIFY_RESULT, "request": request_ref, "receipt": result_ref,
                    "before_sha256": evidence.digest(expected), "after_sha256": evidence.digest(after),
                    "original_build_row_sha256": request["expected_build_sha256"],
                    "authorization_event": authorization_event}, "CACHE_REPLAY_CONFLICT")
                need(evidence.read_ref(root, result_ref) == raw_result, "CACHE_REPLAY_RECEIPT")
                conn.commit()
                return {**result, "receipt": result_ref, "event_id": event["event_id"], "idempotent": True}
            need(current == expected, "CACHE_EXACT_CAS_MISMATCH")
            target = evidence._plain(root, request["output"], existing=False)
            if target.exists():
                need(evidence.read_ref(root, result_ref) == raw_result, "CACHE_EXISTING_RECEIPT_CONFLICT")
            else:
                need(evidence._write_new(root, request["output"], result) == result_ref,
                     "CACHE_RECEIPT_PUBLICATION")
            changed = conn.execute("UPDATE build_neg_cache SET fail_class=? WHERE content_key=? AND fail_class=?",
                (FAIL_ENV_RESOURCE, expected["content_key"], FAIL_LEAN_PROOF))
            need(changed.rowcount == 1 and
                 dict(conn.execute("SELECT * FROM build_neg_cache WHERE content_key=?",
                                   (expected["content_key"],)).fetchone()) == after,
                 "CACHE_UPDATE_CHANGED_UNEXPECTED_FIELDS")
            need(dict(conn.execute("SELECT * FROM builds WHERE build_id=?", (request["build_id"],)).fetchone()) == original,
                 "CACHE_BUILD_ROW_CHANGED")
            need(evidence.exact_json(evidence.read_ref(root, request["original_wait"])) == wait,
                 "CACHE_WAIT_CHANGED")
            need(build_resources.file_ref(root, stderr_path) == request["stderr"], "CACHE_STDERR_CHANGED")
            payload = {"kind": RECLASSIFY_RESULT, "request": request_ref, "receipt": result_ref,
                "before_sha256": evidence.digest(expected), "after_sha256": evidence.digest(after),
                "original_build_row_sha256": request["expected_build_sha256"],
                "authorization_event": authorization_event}
            cursor = conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload)"
                " VALUES(?,?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), "PROGRESS",
                identity["task_id"], identity["run_id"], request["build_id"], "main",
                json.dumps(payload, ensure_ascii=False, sort_keys=True)))
            conn.commit()
            return {**result, "receipt": result_ref, "event_id": cursor.lastrowid, "idempotent": False}
        except Exception:
            conn.rollback()
            raise


def cmd_reclassify_oom(args) -> int:
    if not require_main_actor(args, "BUILD_NEG_CACHE_RECLASSIFICATION"):
        return 1
    try:
        root = Path(args.root).resolve()
        if Path(args.db).resolve() != root / ".coord/state.sqlite":
            raise ValueError("CACHE_CANONICAL_DB_REQUIRED")
        result = reclassify_oom(root, evidence.reference(root, args.request), args.authorization_event)
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error) as exc:
        emit_err("BUILD_NEG_CACHE_RECLASSIFICATION_REFUSED=" + str(exc))
        return 1
