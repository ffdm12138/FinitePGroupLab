"""Main-only science registration issuer using the shared current evidence reader."""
from __future__ import annotations
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import sys

from core import CLAIM_FAIL, emit, emit_err, require_main_actor
from store import begin_immediate, connect, connect_read_only, emit_event, rollback

import science_registration_inputs as inputs
import scoped_native_runtime as runtime_sources
import stage_policy as stage
from science_registration_inputs import (
    KIND, LEGACY_KINDS, SUBJECT_FIELDS, Refused, need, digest, strict_json,
    named_connection, live_owner, read_registration,
)

def card_inputs(root, db, task_id, b1, parent_builds, *, current_policy):
    """The issuer alone applies live stage policy to independently checked inputs."""
    row, subject, evidence = inputs.card_inputs(root, db, task_id, b1, parent_builds)
    if current_policy:
        state = stage.current_stage(db, Path(root))
        need(state.stage == stage.STAGE_B and stage.dispatch_allowed(state, Path(root), row),
             "CURRENT_STAGE_OR_SCIENCE_POLICY")
    return row, subject, evidence


def _prior(db, module):
    kinds = (KIND, *LEGACY_KINDS)
    return list(db.execute(
        "SELECT * FROM events WHERE event_type='PROGRESS' AND agent='main' "
        "AND json_extract(payload,'$.module')=? AND json_extract(payload,'$.kind') IN (?,?,?,?,?) ORDER BY event_id",
        (module, *kinds)))


def prepare(root, db, task_id, run_id, b1, parent_builds, *, inputs_only=False):
    writer, reader = _current_writer()
    db = named_connection(db)
    row, subject, evidence = card_inputs(root, db, task_id, b1, parent_builds, current_policy=True)
    prior = _prior(db, subject["module"])
    replay = None
    for item in prior:
        data = strict_json(item["payload"])
        if data["kind"] == KIND:
            old = read_registration(root, db, dict(item), data)
            need(old == subject, "CONFLICTING_SUBJECT_REGISTRATION")
            if (item["task_id"], item["run_id"]) == (task_id, run_id):
                need(replay is None, "DUPLICATE_SUBJECT_REGISTRATION")
                replay = item["event_id"]
        else:
            # Legacy registrations retain their own interpretation. The modern
            # writer does not rewrite or shadow any already registered subject.
            raise Refused("SCIENCE_NATIVE_R131:LEGACY_SUBJECT_ALREADY_REGISTERED")
    if inputs_only:
        return {"status": "INPUTS_VERIFIED_ONLY", "registration_authorized": False,
                "subject": subject, "inputs": evidence}
    if replay is not None:
        return {"status": "ALREADY_REGISTERED", "event_id": replay, "subject": subject}
    owner = live_owner(db, row, run_id)
    payload = dict(subject, authority={"schema": inputs.CURRENT_SCHEMA, "inputs": evidence, "owner": owner,
                   "implementation_sha256": writer["sha256"], "reader": reader})
    return {"status": "REGISTRATION_PREPARED", "registration_authorized": True, "payload": payload}


def cmd_register(args):
    if not require_main_actor(args, "science-native-register"):
        return CLAIM_FAIL
    root = Path(args.root).resolve()
    dbpath = Path(args.db).resolve()
    try:
        need(dbpath == root / ".coord/state.sqlite" and dbpath.is_file(), "CANONICAL_DATABASE")
        need(not (args.apply and args.inputs_only), "INPUTS_ONLY_CANNOT_APPLY")
        need(args.inputs_only or bool(args.run_id), "RUN_ID_REQUIRED")
        with closing(connect(dbpath, root) if args.apply else connect_read_only(dbpath)) as db:
            try:
                begin_immediate(db) if args.apply else db.execute("BEGIN")
                result = prepare(root, db, args.task_id, args.run_id, args.b1,
                                 args.parent_builds, inputs_only=args.inputs_only)
                if args.apply and result["status"] == "REGISTRATION_PREPARED":
                    event_id = emit_event(db, "PROGRESS", task_id=args.task_id, run_id=args.run_id,
                                          agent="main", payload=result["payload"])
                    event = db.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
                    read_registration(root, db, dict(event), result["payload"])
                    result = {"status": "REGISTERED", "event_id": event_id, "subject": {
                        k: result["payload"][k] for k in SUBJECT_FIELDS}}
                db.execute("COMMIT") if args.apply else db.execute("ROLLBACK")
            except Exception:
                rollback(db)
                raise
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (Refused, OSError, ValueError, KeyError, IndexError, TypeError, sqlite3.Error) as exc:
        emit_err(str(exc))
        return CLAIM_FAIL



def _current_writer():
    writer, reader, raw = inputs.current_implementation()
    path = Path(__file__).resolve()
    runtime_sources.require_reader_implementation(
        sys.modules[__name__], path, raw, writer["sha256"])
    return writer, reader
