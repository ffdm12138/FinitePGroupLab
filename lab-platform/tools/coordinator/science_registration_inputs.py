"""Read-only original science registration inputs and genuine owner evidence.

The current writer delegates to this sole implementation. Legacy authority is
bound to immutable original source bytes, separately from the current reader.
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import re
import sqlite3
import sys

import basis_inventory as inventory
import build_intent_policy as intent
import build_records as requests
import build_task_scope as task_scope
import scoped_native_runtime as runtime_sources
import task_admission_identity as admission_identity
import theorem_tree_leaf as leaf
from core import exclusive_lock_paths, parse_path_list

KIND = "MAIN_REGISTER_SCIENCE_PAID_PARENTS_R131_V1"


SCHEMA = "R131_SCIENCE_NATIVE_REGISTRATION_AUTHORITY_V1"


MODULE_RE = re.compile(r"FinitePGroups\.FrontierR4\.[A-Z][A-Za-z0-9_]{1,95}\Z")


BUILD_RE = re.compile(r"B-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")


TASK_RE = re.compile(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R128-LEAN-LEAF-[A-Z0-9]+(?:-[A-Z0-9]+)*\Z")


SUBJECT_FIELDS = {"kind", "module", "source_sha256", "b1", "parent_builds"}


LEGACY_KINDS = ("MAIN_REGISTER_PARENT_SETUP_SUBJECT_V1", "MAIN_REGISTER_PAID_PARENT_SET_V2",
                "MAIN_REGISTER_FOUR_PAID_PARENTS_V3", "MAIN_REGISTER_FIXED_FIBER_LOCKED_MATHLIB_V1")


MAX_FILE = 32 << 20


class Refused(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused("SCIENCE_NATIVE_R131:" + reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def instant(value):
    need(isinstance(value, str), "TIME_STRING")
    result = datetime.fromisoformat(value)
    need(result.utcoffset() is not None, "TIME_ZONE")
    return result


def strict_json(raw):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "DUPLICATE_JSON_KEY")
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    return object_value(value, "JSON_OBJECT_REQUIRED")


def object_value(value, reason):
    need(type(value) is dict, reason)
    return value


def file_ref(root, relative, *, retain=False):
    """Use the existing plain-file, bounded, race-detecting input reader."""
    need(isinstance(relative, str) and relative and "\\" not in relative
         and not relative.startswith("/") and ".." not in relative.split("/"), "INPUT_PATH")
    root = Path(root).resolve()
    path = root / relative
    need(path.resolve().is_relative_to(root), "INPUT_ESCAPES_ROOT")
    raw, ref = leaf.file_bytes(root, path, retain=True, limit=MAX_FILE)
    return (raw, ref) if retain else ref


def bound_json(root, reference):
    need(type(reference) is dict and set(reference) == {"path", "bytes", "sha256"}
         and type(reference["bytes"]) is int and 0 < reference["bytes"] <= MAX_FILE
         and type(reference["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", reference["sha256"]),
         "INPUT_REFERENCE")
    raw, observed = file_ref(root, reference["path"], retain=True)
    need(observed == reference, "BOUND_INPUT_CHANGED")
    return strict_json(raw.decode("utf-8-sig"))


def _read_json(root, relative):
    raw, reference = file_ref(root, relative, retain=True)
    return strict_json(raw.decode("utf-8-sig")), reference


def _request_provenance(root, db, row):
    need(not requests._execution_guard_request_provenance(db, root, row), "ORIGINAL_BUILD_REQUEST")


class _Rows:
    """Local cursor view: named/positional SQLite rows without changing its connection."""
    def __init__(self, cursor):
        self.cursor = cursor

    def _row(self, row):
        return None if row is None else sqlite3.Row(self.cursor, tuple(row))

    def fetchone(self):
        return self._row(self.cursor.fetchone())

    def fetchall(self):
        return [self._row(row) for row in self.cursor.fetchall()]

    def __iter__(self):
        return (self._row(row) for row in self.cursor)

    def __getattr__(self, name):
        return getattr(self.cursor, name)


class _NamedConnection:
    def __init__(self, db):
        self.db = db

    def execute(self, sql, args=()):
        cursor = self.db.execute(sql, args)
        return _Rows(cursor) if isinstance(cursor, sqlite3.Cursor) else cursor

    def __getattr__(self, name):
        return getattr(self.db, name)


def named_connection(db):
    return db if isinstance(db, _NamedConnection) else _NamedConnection(db)


def paid_build(root, db, bid, kind, target):
    db = named_connection(db)
    need(isinstance(bid, str) and BUILD_RE.fullmatch(bid), "BUILD_ID")
    need(kind in ("LEAN_FILE", "LEAN_FRESH_ARTIFACT", "LAKE_MODULE") and type(target) is str,
         "PAID_TARGET_SHAPE")
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
    need(row is not None and row["build_kind"] == kind and row["validated_target"] == target
         and row["class"] == ("B1" if kind == "LEAN_FILE" else "B2")
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["tokens"] == 0 and row["command_origin"] == "MAIN_CANONICAL_BUILDER", "PAID_BUILD")
    _request_provenance(root, db, row)
    events = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'", (bid,)))
    need(len(events) == 1, "UNIQUE_ORIGINAL_BUILD_PASS")
    event = events[0]
    need((event["task_id"], event["run_id"]) == (row["task_id"], row["run_id"]), "BUILD_PASS_OWNER")
    payload = strict_json(event["payload"])
    need(payload.get("actual_process_exit_code") == 0 and payload.get("strict_inputs_current") is True
         and payload.get("resource_quiescence_qualified") is True
         and payload.get("resource_lock_released") is True, "BUILD_PASS_QUALIFICATION")
    waitref = payload.get("ordinary_lean_original_wait")
    need(type(waitref) is dict and waitref.get("path") == ".coord/build_exit/" + bid + ".ordinary.wait.json",
         "ORIGINAL_WAIT_PATH")
    wait = bound_json(root, waitref)
    need(wait.get("basis") == "ORIGINAL_POPEN_WAIT" and type(wait.get("actual_child_exit_code")) is int
         and wait["actual_child_exit_code"] == 0 and type(wait.get("child_pid")) is int
         and type(wait.get("creation_filetime_100ns")) is int, "ORIGINAL_WAIT")
    resource = object_value(payload.get("resource_observation"), "RESOURCE_OBJECT")
    need(resource.get("owned_descendants_quiescent") is True and not resource.get("reason"), "RESOURCE_QUIESCENCE")
    bound_json(root, resource.get("binding"))
    sourcepath = target if kind != "LAKE_MODULE" else target.replace(".", "/") + ".lean"
    source = file_ref(root, sourcepath)
    need(source["sha256"] == row["source_fingerprint"], "PAID_SOURCE_CHANGED")
    summary = {"build_id": bid, "kind": kind, "source": source,
               "pass_event": {"event_id": event["event_id"], "sha256": digest(dict(event))},
               "original_wait": waitref, "resources": resource["binding"],
               "started_at": row["started_at"], "finished_at": row["finished_at"]}
    if kind != "LEAN_FILE":
        module = sourcepath[:-5].replace("/", ".")
        observation = object_value(payload.get("ordinary_module_artifact_observation"), "MODULE_OBSERVATION_OBJECT")
        need(observation.get("current") is True and type(observation.get("binding")) is dict
             and observation["binding"].get("path") == ".coord/build_exit/" + bid + ".module.outputs.json",
             "PAID_MODULE_OUTPUT")
        output = bound_json(root, observation["binding"])
        need(output.get("build_id") == bid and output.get("module") == module
             and output.get("source") == source and output.get("original_wait") == waitref, "OUTPUT_IDENTITY")
        olean = file_ref(root, ".lake/build/lib/lean/" + module.replace(".", "/") + ".olean")
        if kind == "LEAN_FRESH_ARTIFACT":
            observed = output.get("output")
        else:
            outputs = object_value(output.get("outputs"), "MODULE_OUTPUTS_OBJECT")
            observed = object_value(outputs.get("olean"), "OLEAN_OUTPUT_OBJECT").get("binding")
        need(observed == olean, "CURRENT_PAID_OLEAN")
        snapshot = file_ref(root, ".coord/build_exit/" + bid + ".module.source.lean")
        need(output.get("source_snapshot") == snapshot and snapshot["sha256"] == source["sha256"], "SOURCE_SNAPSHOT")
        summary.update(module=module, olean=olean, output=observation["binding"])
        if kind == "LEAN_FRESH_ARTIFACT":
            publication, pubref = _read_json(root, ".coord/fresh_artifacts/" + bid + "/publication.json")
            need(publication.get("build_id") == bid and publication.get("destination") == olean
                 and publication.get("original_wait") == waitref and publication.get("output") == observation["binding"],
                 "PAID_NATIVE_PUBLICATION")
            stage = publication.get("stage")
            need(type(stage) is dict and stage.get("sha256") == olean["sha256"]
                 and stage.get("path") == ".coord/fresh_artifacts/" + bid + "/" + module.replace(".", "/") + ".olean"
                 and file_ref(root, stage["path"]) == stage, "PAID_NATIVE_STAGE")
            summary["publication"] = pubref
    return row, summary


def card_inputs(root, db, task_id, b1, parent_builds):
    """Qualify an actual committed R128 card; never use an invented legacy id."""
    db = named_connection(db)
    need(isinstance(task_id, str) and TASK_RE.fullmatch(task_id), "R128_LEAF_TASK")
    row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    need(row is not None, "TASK_MISSING")
    card = strict_json(row["jsonl_raw"])
    target = card.get("target")
    need(isinstance(target, str) and target.endswith(".lean") and
         MODULE_RE.fullmatch(target[:-5].replace("/", ".")) and
         target == target[:-5].replace("/", ".").replace(".", "/") + ".lean", "EXACT_PROJECT_LEAF")
    need(target != intent.NATIVE_PILOT and target not in intent.NATIVE_DERIVED, "RESERVED_NATIVE_SUBJECT")
    txid = "TX-" + task_id.split("-", 3)[3] + "-01"
    tx, txref = _read_json(root, "work/transactions/" + txid + ".json")
    receipt, receiptref = _read_json(root, "work/receipts/" + txid + ".receipt.json")
    operations = tx.get("operations")
    need(type(operations) is list and len(operations) == 1, "ADMISSION_OPERATIONS")
    operation = object_value(operations[0], "ADMISSION_OPERATION_OBJECT")
    object_value(operation.get("record"), "ADMISSION_CARD_OBJECT")
    signed = admission_identity.committed_admission_card(task_id, tx, receipt)
    need(card.get("task_id") == task_id and card.get("owner_role") == "CHILD_WORKER"
         and card.get("requires_proof_route") is True
         and task_scope.science_build_scope(row, target, "LEAN_FRESH_ARTIFACT")
         and signed is not None and admission_identity.task_contract(card) == admission_identity.task_contract(signed)
         and card.get("owner_role") == signed.get("owner_role"), "COMMITTED_SCIENCE_B2_CARD")
    admission = {"transaction": txref, "receipt": receiptref,
                 "contract_sha256": digest(admission_identity.task_contract(card))}
    need(type(card.get("read_set")) is list and all(type(v) is str for v in card["read_set"]),
         "CARD_READ_SET")
    refs = card.get("source_bindings")
    need(type(refs) is list and refs, "SIGNED_INPUTS")
    pins = {}
    for r in refs:
        need(type(r) is dict and set(r) == {"path", "sha256"} and type(r["path"]) is str
             and type(r["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", r["sha256"])
             and r["path"] not in pins, "INPUT_PIN")
        observed = file_ref(root, r["path"])
        need(observed["sha256"] == r["sha256"] and r["path"] in card["read_set"], "SIGNED_INPUT_CHANGED")
        pins[r["path"]] = r["sha256"]
    raw, source = file_ref(root, target, retain=True)
    need(pins.get(target) == source["sha256"], "SIGNED_TARGET_SOURCE")
    original, b1ref = paid_build(root, db, b1, "LEAN_FILE", target)
    need(type(parent_builds) in (list, tuple) and len(parent_builds) in (2, 3)
         and all(type(v) is str and BUILD_RE.fullmatch(v) for v in parent_builds)
         and len(set(parent_builds)) == len(parent_builds) and b1 not in parent_builds, "TWO_OR_THREE_PAID_PARENTS")
    parents = []
    for bid in parent_builds:
        parent = db.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        need(parent is not None and parent["build_kind"] in ("LAKE_MODULE", "LEAN_FRESH_ARTIFACT"), "PARENT_KIND")
        parent, record = paid_build(root, db, bid, parent["build_kind"], parent["validated_target"])
        need(MODULE_RE.fullmatch(record["module"]) and record["module"] != target[:-5].replace("/", ".")
             and all(p["module"] != record["module"] for p in parents), "PARENT_MODULE")
        need(instant(parent["finished_at"]) <= instant(original["started_at"]), "PARENT_PRECEDES_B1")
        need(pins.get(record["source"]["path"]) == record["source"]["sha256"]
             and pins.get(record["olean"]["path"]) == record["olean"]["sha256"], "SIGNED_PAID_PARENT")
        parents.append(record)
    text = raw.decode("utf-8-sig")
    expected_imports = [p["module"] for p in parents]
    # Reuse the existing lexer/parser, then require precisely the canonical
    # header already required by MultipleSubject's _source_header.
    imports = inventory.native_local_imports(text)
    need(imports == expected_imports
         and text.splitlines()[:len(expected_imports)] == ["import " + name for name in expected_imports],
         "EXACT_ORDERED_DIRECT_IMPORTS")
    for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml"):
        need(pins.get(name) == file_ref(root, name)["sha256"], "SIGNED_TOOLCHAIN")
    subject = {"kind": KIND, "module": target[:-5].replace("/", "."),
               "source_sha256": source["sha256"], "b1": b1, "parent_builds": list(parent_builds)}
    return row, subject, {"admission": admission, "source": source, "b1": b1ref, "parents": parents}


def slot_claim(db, task_id, run_id, slot_id, *, sealed=None, window=None):
    sql = "SELECT * FROM events WHERE event_type='SLOT_CLAIM' AND task_id=? AND run_id=?"
    args = [task_id, run_id]
    if sealed is not None:
        need(type(sealed) is dict and set(sealed) == {"event_id", "sha256"}
             and type(sealed["event_id"]) is int and sealed["event_id"] > 0
             and type(sealed["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", sealed["sha256"]),
             "SEALED_SLOT_REFERENCE")
        sql += " AND event_id=?"
        args.append(sealed["event_id"])
    records = []
    for event in db.execute(sql, args):
        data = strict_json(event["payload"])
        if data.get("slot_id") != slot_id:
            continue
        if window is not None and not window[0] <= instant(event["ts"]) <= window[1]:
            continue
        need(data.get("identity_bound") is True and data.get("role") == "root_child"
             and not event["agent"] and not event["build_id"], "ORIGINAL_SLOT_CLAIM")
        records.append(event)
    need(len(records) == 1, "UNIQUE_ORIGINAL_SLOT_CLAIM")
    event = records[0]
    reference = {"event_id": event["event_id"], "sha256": digest(dict(event))}
    need(sealed is None or sealed == reference, "SEALED_SLOT_CLAIM")
    return event, reference


def live_owner(db, row, run_id):
    db = named_connection(db)
    need(row["state"] == "RUNNING" and row["owner_run_id"] == run_id and row["owner_role"] == "CHILD_WORKER",
         "CURRENT_RUNNING_OWNER")
    leases = list(db.execute("SELECT * FROM worker_leases WHERE task_id=? AND run_id=? AND state='ACTIVE'",
                            (row["task_id"], run_id)))
    need(len(leases) == 1, "UNIQUE_ACTIVE_LEASE")
    lease = leases[0]
    need(not lease["invalidated_at"] and lease["attempt_id"] and
         instant(lease["issued_at"]) <= datetime.now(timezone.utc) < instant(lease["expires_at"]), "LIVE_LEASE_WINDOW")
    fence = db.execute("SELECT current_attempt_id,fencing_generation FROM task_fencing WHERE task_id=?",
                       (row["task_id"],)).fetchone()
    initial = (fence is None and lease["fencing_generation"] == 0 and
               db.execute("SELECT count(*) FROM worker_leases WHERE task_id=?", (row["task_id"],)).fetchone()[0] == 1)
    need(initial or (fence is not None and tuple(fence) == (lease["attempt_id"], lease["fencing_generation"])),
         "CURRENT_ATTEMPT_FENCE")
    pairs = list(db.execute(
        "SELECT s.slot_id,o.outbox_id,o.attempt_id,o.created_at,o.acked_at,o.ack_error "
        "FROM agent_slots s JOIN spawn_outbox o ON o.slot_id=s.slot_id AND o.task_id=s.task_id "
        "WHERE s.task_id=? AND s.holder=? AND s.state='HELD' AND o.host_actor_id=? AND o.state='ACKED'",
        (row["task_id"], run_id, lease["worker_id"])))
    need(len(pairs) == 1, "UNIQUE_HELD_ACKED_SLOT")
    pair = pairs[0]
    need(pair["attempt_id"] == lease["attempt_id"] and not pair["ack_error"]
         and instant(pair["created_at"]) <= instant(pair["acked_at"]) <= datetime.now(timezone.utc), "ACKED_ATTEMPT")
    claim, claim_ref = slot_claim(db, row["task_id"], run_id, pair["slot_id"],
                                  window=(instant(pair["created_at"]), instant(pair["acked_at"])))
    need(instant(lease["issued_at"]) <= instant(pair["created_at"]) <= instant(claim["ts"])
         <= instant(pair["acked_at"]), "ORIGINAL_SLOT_ACK_WINDOW")
    write_set = parse_path_list(row["write_set"])
    writes = sorted(p.replace("\\", "/").rstrip("/") for p in write_set)
    required = {p.replace("\\", "/").rstrip("/") for p in exclusive_lock_paths(write_set)}
    held = {str(p[0]).replace("\\", "/").rstrip("/") for p in db.execute(
        "SELECT path FROM leases WHERE task_id=? AND run_id=? AND exclusive=1", (row["task_id"], run_id))}
    need(writes and required.issubset(held), "LIVE_WRITE_SET_LEASES")
    return {"task_id": row["task_id"], "run_id": run_id, "worker_id": lease["worker_id"],
            "lease_id": lease["lease_id"], "attempt_id": lease["attempt_id"],
            "fencing_generation": lease["fencing_generation"], "slot_id": pair["slot_id"],
            "outbox_id": pair["outbox_id"], "issued_at": lease["issued_at"],
            "expires_at_at_registration": lease["expires_at"], "acked_at": pair["acked_at"],
            "write_paths": writes, "slot_claim": claim_ref}


def historical_owner(db, event, owner, expected_writes):
    db = named_connection(db)
    expected = {"task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation",
                "slot_id", "outbox_id", "issued_at", "expires_at_at_registration", "acked_at", "write_paths", "slot_claim"}
    need(type(owner) is dict and set(owner) == expected and
         (owner["task_id"], owner["run_id"]) == (event["task_id"], event["run_id"]), "SEALED_OWNER")
    need(all(type(owner[k]) is str and owner[k] for k in (
         "task_id", "run_id", "worker_id", "lease_id", "attempt_id", "slot_id", "outbox_id",
         "issued_at", "expires_at_at_registration", "acked_at")), "SEALED_OWNER_FIELDS")
    need(type(owner["fencing_generation"]) is int and owner["fencing_generation"] >= 0
         and owner["write_paths"] == expected_writes, "SEALED_FENCE_AND_SCOPE")
    lease = db.execute("SELECT * FROM worker_leases WHERE lease_id=?", (owner["lease_id"],)).fetchone()
    need(lease is not None and all(lease[k] == owner[k] for k in
         ("task_id", "run_id", "worker_id", "attempt_id", "fencing_generation", "issued_at")), "HISTORICAL_LEASE_IDENTITY")
    at = instant(event["ts"])
    need(instant(owner["issued_at"]) <= at < instant(owner["expires_at_at_registration"])
         and instant(owner["acked_at"]) <= at
         and instant(owner["expires_at_at_registration"]) <= instant(lease["expires_at"]),
         "REGISTRATION_WITHIN_AUTHORITY")
    if lease["invalidated_at"]:
        end = instant(lease["invalidated_at"])
        later_close = end == at and db.execute(
            "SELECT 1 FROM events WHERE event_id>? AND task_id=? AND run_id=? "
            "AND event_type IN ('TASK_DONE','TASK_BLOCKED','RELEASE') AND ts=? LIMIT 1",
            (event["event_id"], owner["task_id"], owner["run_id"], lease["invalidated_at"])).fetchone()
        need(end > at or later_close, "REGISTRATION_AFTER_INVALIDATION")
    # agent_slots is live mutable occupancy: never use it as historical identity.
    claim, claim_ref = slot_claim(db, owner["task_id"], owner["run_id"], owner["slot_id"],
                                  sealed=owner["slot_claim"])
    need(owner["slot_claim"] == claim_ref and claim["event_id"] < event["event_id"]
         and instant(claim["ts"]) <= instant(owner["acked_at"]), "SEALED_SLOT_CLAIM")
    out = db.execute("SELECT * FROM spawn_outbox WHERE outbox_id=?", (owner["outbox_id"],)).fetchone()
    need(out is not None and out["task_id"] == owner["task_id"]
         and out["slot_id"] == owner["slot_id"] and out["attempt_id"] == owner["attempt_id"]
         and out["host_actor_id"] == owner["worker_id"] and out["state"] == "ACKED"
         and not out["ack_error"] and out["acked_at"] == owner["acked_at"]
         and instant(owner["issued_at"]) <= instant(out["created_at"]) <= instant(claim["ts"]),
         "HISTORICAL_OUTBOX_ACK")
    for later in db.execute(
            "SELECT * FROM events WHERE event_id>? AND event_id<? AND event_type IN ('SLOT_RELEASE','SLOT_CLAIM')",
            (claim["event_id"], event["event_id"])):
        need(strict_json(later["payload"]).get("slot_id") != owner["slot_id"], "SLOT_RELEASED_OR_REUSED_BEFORE_REGISTRATION")


def read_registration(root, db, event, payload):
    db = named_connection(db)
    need(type(event) is dict and type(event.get("event_id")) is int and event["event_id"] > 0
         and all(type(event.get(k)) is str for k in
                 ("ts", "task_id", "run_id", "build_id", "event_type", "agent")), "REGISTRATION_EVENT_OBJECT")
    need(type(payload) is dict and set(payload) == SUBJECT_FIELDS | {"authority"}
         and payload["kind"] == KIND and not event.get("build_id")
         and event.get("agent") == "main" and event.get("event_type") == "PROGRESS", "REGISTRATION_SHAPE")
    row, expected, inputs = card_inputs(root, db, event["task_id"], payload["b1"],
                                       payload["parent_builds"])
    need({k: payload[k] for k in SUBJECT_FIELDS} == expected, "REGISTERED_SUBJECT_CHANGED")
    auth = payload["authority"]
    validate_implementation(auth)
    need(auth["inputs"] == inputs, "SEALED_AUTHORITY_INPUTS")
    historical_owner(db, event, auth["owner"],
                     sorted(p.replace("\\", "/").rstrip("/") for p in parse_path_list(row["write_set"])))
    need(instant(inputs["b1"]["finished_at"]) <= instant(event["ts"]), "REGISTRATION_AFTER_B1")
    return expected



CURRENT_SCHEMA = "R141_SCIENCE_NATIVE_REGISTRATION_AUTHORITY_V2"
HISTORICAL_WRITER = {
    "path": "tools/coordinator/history/science_native_registration_r131.source",
    "bytes": 27305,
    "sha256": "bf79cbb2eb92ab0151b60ddfbec5d5ed9336d0e31380e05d0f75351ffac0e5c5",
}


def historical_implementation():
    """Read immutable original bytes; never import, compile or execute the archive."""
    root = Path(__file__).resolve().parents[2]
    raw, observed = leaf.file_bytes(root, root / HISTORICAL_WRITER["path"],
                                    retain=True, limit=131072)
    need(observed == HISTORICAL_WRITER
         and hashlib.sha256(raw).hexdigest() == HISTORICAL_WRITER["sha256"],
         "HISTORICAL_REGISTRATION_IMPLEMENTATION")
    return observed


def current_implementation():
    """Bind actual current reader code and the exact current Main writer source."""
    root = Path(__file__).resolve().parents[2]
    reader_path = Path(__file__).resolve()
    raw, reader = leaf.file_bytes(root, reader_path, retain=True, limit=131072)
    runtime_sources.require_reader_implementation(
        sys.modules[__name__], reader_path, raw,
        runtime_sources.CURRENT_PINS["science_registration_inputs.py"])
    writer_path = reader_path.with_name("science_native_registration_r131.py")
    writer_raw, writer = leaf.file_bytes(root, writer_path, retain=True, limit=131072)
    need(hashlib.sha256(writer_raw).hexdigest() ==
         runtime_sources.CURRENT_PINS["science_native_registration_r131.py"],
         "CURRENT_REGISTRATION_WRITER_SOURCE")
    return writer, reader, writer_raw


def validate_implementation(authority):
    """Select only the actual original V1 or exact current V2 evidence shape."""
    need(type(authority) is dict, "SEALED_AUTHORITY_INPUTS")
    fields = {"schema", "inputs", "owner", "implementation_sha256"}
    if authority.get("schema") == SCHEMA:
        need(set(authority) == fields
             and authority["implementation_sha256"] == historical_implementation()["sha256"],
             "SEALED_AUTHORITY_INPUTS")
        return
    need(authority.get("schema") == CURRENT_SCHEMA
         and set(authority) == fields | {"reader"}, "SEALED_AUTHORITY_INPUTS")
    writer, reader, _raw = current_implementation()
    need(authority["implementation_sha256"] == writer["sha256"]
         and authority["reader"] == reader, "SEALED_AUTHORITY_INPUTS")
