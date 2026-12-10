"""Exact failure-only settlement for the Large A4 V3 pre-Job refusal.

No child exit, Job-empty observation, native PASS or mathematical PASS is
manufactured. Original sidecars and existing published artifacts are untouched.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
import sqlite3

import build_runner as api
import build_resources as resources
import lean_resource_lock as locks
import owned_native_records as records
import leaf_compilation_evidence as evidence
from core import emit, emit_err, now_iso, require_main_actor
from store import begin_immediate, connect, connect_read_only, emit_event, rollback

BID = "B-20261205T033959Z-197d139a"
TASK = "TASK-FRONTIER-20261205-R122-P02-R140-LEAF-NARROW-SELF-LARGE-R152-A4"
RUN = "R152-SELF-LARGE-LEAF-20261205-A4"
ROW_SHA = "eab1c9a0044317dee7c11ea14bb98dffdaee42bd51ac43f9039d37581852a26d"
GRANT = (72456, '6098cb86f8ad781b01c6e27de5ec2f34510dfec18533cc5113560f6ff726d70d')
MODULE = "tools/coordinator/prejob_refusal_large_r152.py"
COMMAND = "build-recover-prejob-large-r152"
SCOPE = "FAILED_PREJOB_ACCOUNTING_AND_CURRENT_ABSENCE_ONLY"
AUTH = "MAIN_AUTHORIZE_R152_LARGE_PREJOB_REFUSAL_V1"
PREP = "MAIN_PREPARED_R152_LARGE_PREJOB_REFUSAL_V1"
DONE = "MAIN_RETIRED_R152_LARGE_PREJOB_REFUSAL_V1"
FAIL = "R152_LARGE_PREJOB_REFUSAL_FAILED_ACCOUNTING_V1"
PREFIX = ".coord/build_exit/" + BID
TABLE = (
    ('.ordinary.context.json', 19339, '4d682b975b2a09a931eaa0480bb77282ad9f9ff95cac58343eb9eee47377ff6e'),
    ('.ordinary.controller.json', 15553, '1bfdc960dddb7874553c9cec6c271a21e0ed4c812670b3cdb8aa2d7a87648714'),
    ('.ordinary.controller.wait.json', 332, '79f993892e3c7bb1725f63878b1bc60eab05024dc385adb43b32117831238473'),
    ('.ordinary.pending-rc', 1, 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35'),
    ('.ordinary.supervisor.launch.json', 649, '7ef6797a891399552304b943b723dd6185fb881aa41b57e858493f75e1c527a1'),
    ('.owned.main.authority.json', 18985, 'd85b6a1a336187913d3399f324f670fbdb93f1863952657d780a09978e2a8c43'),
    ('.owned.main.closure.json', 155, 'ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da'),
    ('.rc', 1, 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35'),
    ('.supervisor.stderr', 164, '79508d4e2fe8f571d113de578056affc1f2c1e3295da1538af714ffb3e54cb8d'),
    ('.supervisor.stdout', 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
)
REFS = {s: {"path": PREFIX + s, "bytes": n, "sha256": h} for s, n, h in TABLE}
GUARDS = {
    "tools/coordinator/build_runner.py": "a4c3446640920301ef19536992ce9f95e3c7ab30da0ad9f8cf281fe4f047f4d5",
    "tools/coordinator/leaf_compilation_evidence.py": "7136c68d501f5fae5769d6523b92aab64e6beb07cec7b87a933ebc3202ace622",
}
FALSE_FACTS = {
    "actual_child_exit_code": None, "actual_supervisor_exit_code": 2,
    "historical_verified_empty": False, "resource_quiescence_qualified": False,
    "runtime_qualified": False, "baseline_qualified": False,
    "mathematical_pass": False, "proof_kind": "NONE",
    "negative_cache_changed": False, "original_evidence_changed": False,
}
digest = api._ordinary_lean_digest


def need(ok, reason):
    if not ok:
        raise ValueError("PREJOB_REFUSAL_LARGE_R152:" + reason)


def bound(root, ref):
    raw, actual = api._ordinary_lean_read(root, root / ref["path"], 8 << 20)
    need(actual == ref, "CHANGED:" + ref["path"])
    return raw


def check_order(runner_source, leaf_source):
    body = runner_source.split("def _owned_lean_held_logs(", 1)[1].split(
        "\ndef _owned_lean_main(", 1)[0]
    names = (
        "module_prepared = explicit_leaf.prepare(",
        "supervisor, chain, record = _owned_lean_make_record(",
        "channel = protocol.RunnerChannel.from_environment(",
        "backend = owned_backend.ProductionNamedJob()",
        "backend.prepare_production(",
        "_owned_lean_launch_and_go(",
    )
    positions = [body.index(name) for name in names]
    need(positions == sorted(positions) and len(set(positions)) == len(names),
         "GUARD_NOT_BEFORE_WORKLOAD")
    leaf = leaf_source.split("def prepare(", 1)[1].split("\ndef finish(", 1)[0]
    need(leaf.index('"PUBLISHED_TARGET_ALREADY_EXISTS"') <
         leaf.index("snapshot = persist("), "GUARD_NOT_BEFORE_LEAF_SNAPSHOT")


def semantic(root, data, raw, refs, expected_job):
    c = data[".ordinary.controller.json"]
    x = data[".ordinary.context.json"]
    launch = data[".ordinary.supervisor.launch.json"]
    wait = data[".ordinary.controller.wait.json"]
    closure = data[".owned.main.closure.json"]
    need(c["job"] == x["job"] == expected_job, "ORIGINAL_JOB")
    need(x["schema"] == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3" and
         x["wait_sync"] is True and Path(x["cwd"]).resolve() == root and
         c["inputs_after"] == x["inputs_before"], "CONTEXT")
    need(c["schema"] == "ORDINARY_LEAN_CONTROLLER_RESULT_V3" and
         c["state"] == "WAITED" and c["popen_entered"] is True and
         c["pid_committed"] is True and c["supervisor_pid"] == 22040 and
         type(c["actual_supervisor_exit_code"]) is int and
         c["actual_supervisor_exit_code"] == 2 and
         c["resource_terminal"] is None and c["build_observation"] is None and
         c["runtime_qualified"] is False and c["baseline_qualified"] is False and
         c["resource_quiescence_qualified"] is False, "WAITED_SUPERVISOR_ONLY")
    need(c["errors"] == [{
        "exception": "ValueError",
        "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
        "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}], "EXACT_SECONDARY_ERROR")
    need(c["context"] == refs[".ordinary.context.json"] and
         c["launch"] == refs[".ordinary.supervisor.launch.json"] and
         c["original_wait"] == refs[".ordinary.controller.wait.json"], "CROSS_REFS")
    identity = launch["native_identity"]
    need(launch["schema"] == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3" and
         launch["supervisor_pid"] == 22040 and
         identity == c["supervisor_creation_identity"] and
         identity["creation_filetime_100ns"] == 134409156391790083 and
         launch["context_sha256"] == refs[".ordinary.context.json"]["sha256"],
         "ORIGINAL_CREATION")
    api._ordinary_lean_native(
        identity, 22040, x["supervisor_command"][0],
        launch["popen_before_utc"], launch["popen_after_utc"])
    need(wait == {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": refs[".ordinary.context.json"]["sha256"],
        "supervisor_pid": 22040, "creation_filetime_100ns": 134409156391790083,
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT"},
        "ORIGINAL_WAIT")
    owned = c["owned_job"]
    need(owned["phase"] == "WAITING_JOB" and owned["peer_closed"] is True and
         all(owned[k] is None for k in (
             "go", "job_offer_sha256", "launch_offer_sha256", "main_ack",
             "main_custody", "main_empty_custody", "main_job_held",
             "main_job_offer", "main_leaf_wait", "runner_terminal")),
         "WORKLOAD_CUSTODY_OR_LAUNCH_PRESENT")
    need(owned["main_closure"] == refs[".owned.main.closure.json"] and
         closure == {"schema": "OWNED_JOB_MAIN_CLOSURE_V1",
                     "actual_supervisor_exit_code": 2,
                     "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY",
                     "verified_empty": False}, "HISTORICAL_FALSE_CHANGED")
    need(raw[".rc"] == raw[".ordinary.pending-rc"] == b"2" and
         raw[".supervisor.stdout"] == b"", "EXACT_RC")
    prefix = b"OWNED_LEAN_SUPERVISOR_EXCEPTION="
    stderr = raw[".supervisor.stderr"]
    need(stderr.startswith(prefix) and json.loads(stderr[len(prefix):]) == {
        "exception": "ValueError",
        "message": "EXPLICIT_LEAF_EVIDENCE:PUBLISHED_TARGET_ALREADY_EXISTS",
        "stage": "OWNED_LEAN_SUPERVISOR"}, "EXACT_PREJOB_REFUSAL")


def originals(root, job, *, current_inputs):
    actual = {p.name[len(BID):] for p in (root / ".coord/build_exit").glob(BID + ".*")}
    need(actual == set(REFS), "LATE_OR_MISSING_SIDECAR")
    raw = {s: bound(root, ref) for s, ref in REFS.items()}
    data = {s: json.loads(b) for s, b in raw.items() if s.endswith(".json")}
    need(os.path.samefile(root / REFS[".rc"]["path"],
                         root / REFS[".ordinary.pending-rc"]["path"]), "RC_INODE")
    semantic(root, data, raw, REFS, job)
    sources = {}
    for ref in data[".ordinary.context.json"]["inputs_before"]:
        if current_inputs or ref["path"] in GUARDS:
            body = bound(root, ref)
            if ref["path"] in GUARDS:
                need(ref["sha256"] == GUARDS[ref["path"]], "CAUSAL_SOURCE_SHA")
                sources[ref["path"]] = body.decode("utf-8")
    need(set(sources) == set(GUARDS), "CAUSAL_SOURCES_MISSING")
    check_order(sources["tools/coordinator/build_runner.py"],
                sources["tools/coordinator/leaf_compilation_evidence.py"])
    return data


IMPLEMENTATIONS = (MODULE, "tools/coordinator/main_cli.py",
                   "tools/coordinator/resume_readiness.py")
READINESS_FIELDS = {"build_id", "task_id", "run_id", "lease_id", "worker_id", "state",
                    "tokens", "pid", "exit_code", "started_at", "finished_at"}


def authorization_fields(implementations):
    need(type(implementations) is list and len(implementations) == len(IMPLEMENTATIONS) and
         [ref["path"] for ref in implementations] == list(IMPLEMENTATIONS) and
         all(api._ordinary_lean_ref(ref) for ref in implementations), "IMPLEMENTATION_REFS")
    return {"kind": AUTH, "scope": SCOPE, "build_id": BID,
            "original_row_sha256": ROW_SHA, "original_refs_sha256": digest(REFS),
            "implementation_refs": implementations,
            "no_pass_or_historical_quiescence": True}


def authorization_payload(root):
    return authorization_fields([
        api._ordinary_lean_read(root, root / name, 1 << 20)[1]
        for name in IMPLEMENTATIONS])


def snapshot_reference(ref):
    return dict(ref, path=".coord/fresh_artifacts/" + BID +
                "/prejob-recovery-sources/" + Path(ref["path"]).name + ".source")


def freeze_implementations(root, payload):
    snapshots = []
    for ref in payload["implementation_refs"]:
        raw = bound(root, ref)
        snapshot = snapshot_reference(ref)
        path = root / snapshot["path"]
        need(path.resolve() == path and not any(p.is_symlink() for p in (path, *path.parents)),
             "PLAIN_SNAPSHOT_PATH")
        path.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(path):
            need(evidence.persist(root, path, raw, raw=True) == snapshot, "SNAPSHOT_COPY")
        need(bound(root, snapshot) == raw, "SNAPSHOT_BYTES")
        snapshots.append({"implementation": ref, "snapshot": snapshot})
    return snapshots


def historical_authorization_payload(root, prepared, auth):
    payload = json.loads(auth["payload"])
    expected = authorization_fields(payload["implementation_refs"])
    need(payload == expected, "HISTORICAL_AUTHORIZATION")
    snapshots = prepared[1]["implementation_snapshots"]
    need(type(snapshots) is list and len(snapshots) == len(IMPLEMENTATIONS), "SNAPSHOT_SET")
    for pair, ref in zip(snapshots, payload["implementation_refs"]):
        need(pair == {"implementation": ref, "snapshot": snapshot_reference(ref)},
             "SNAPSHOT_BINDING")
        bound(root, pair["snapshot"])
    return expected


def check_observed_row(row, current):
    observed = dict(row)
    need(set(observed) in (set(current), READINESS_FIELDS) and
         all(current[key] == value for key, value in observed.items()), "OBSERVED_ROW_DRIFT")


def check_authorization(event, expected):
    need(event is not None and event["event_type"] == "PROGRESS" and
         event["agent"] == "main" and event["build_id"] == BID and
         event["task_id"] == TASK and event["run_id"] == RUN and
         json.loads(event["payload"]) == expected, "MAIN_AUTHORIZATION")


def one_event(conn, kind):
    found = []
    for e in conn.execute("SELECT * FROM events WHERE build_id=?", (BID,)):
        try:
            value = json.loads(e["payload"])
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict) and value.get("kind") == kind:
            need(e["agent"] == "main" and e["task_id"] == TASK and
                 e["run_id"] == RUN, "EVENT_OWNER")
            found.append((dict(e), value))
    need(len(found) <= 1, "DUPLICATE_EVENT:" + kind)
    return found[0] if found else None


def failed_row(original, settled_at):
    return dict(original, state="FAILED", tokens=0, exit_code=None,
                finished_at=settled_at)


def row_state(conn, prepared):
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None, "MISSING_BUILD")
    current = dict(current)
    original = prepared[1]["original_row"] if prepared else current
    need(digest(original) == ROW_SHA, "ORIGINAL_ROW_SHA")
    expected = failed_row(original, prepared[1]["settled_at"]) if prepared else original
    need(current == expected, "LIVE_ROW_CHANGED")
    return current, original


def cas_failed(conn, original, settled_at):
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
    need(current is not None and dict(current) == original, "ROW_CAS")
    changed = conn.execute(
        "UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=NULL "
        "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=?",
        (settled_at, BID, original["pid"])).rowcount
    need(changed == 1, "FAILURE_CAS")


def original_receipt(conn, original):
    grants = list(conn.execute(
        "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'", (BID,)))
    need(len(grants) == 1 and grants[0]["event_id"] == GRANT[0] and
         digest(dict(grants[0])) == GRANT[1], "ORIGINAL_GRANT")
    receipt = records._original_build_lock_receipt(conn, original)
    need(receipt is not None and receipt["holder"] == "BUILD:" + BID + ":B2" and
         receipt["evidence_kind"] == "ACQUIRED_HANDLE", "ORIGINAL_LOCK")
    return receipt


def absence(root, original):
    result = []
    for _ in range(2):
        need(resources._terminal_lock_pid_state(22040) == "not_running",
             "SUPERVISOR_CURRENT_STATE_UNKNOWN")
        observation = resources._main_killed_workload_absence(
            root, original, additional_roots=(22040,))
        need(isinstance(observation, dict) and
             observation.get("descendant_roots") == [22040], "CURRENT_ABSENCE_UNKNOWN")
        result.append({"observed_at": now_iso(), **observation})
    return result


def check_prepared(prepared, auth, original, receipt):
    event, value = prepared
    need(event["event_type"] == "PROGRESS" and
         auth["event_id"] < event["event_id"] and
         value["authorization_event"] == auth["event_id"] and
         value["authorization_sha256"] == digest(dict(auth)) and
         value["original_row"] == original and value["original_lock"] == receipt and
         value["original_refs_sha256"] == digest(REFS) and
         value["scope"] == SCOPE and
         all(value[k] == v for k, v in FALSE_FACTS.items()), "PREPARATION_SEAL")


def check_failure(failure, prepared):
    need(failure is not None and failure[0]["event_type"] == "BUILD_FAIL" and
         prepared[0]["event_id"] < failure[0]["event_id"] and
         failure[1]["preparation_event"] == prepared[0]["event_id"] and
         all(failure[1][k] == v for k, v in FALSE_FACTS.items()), "FAILURE_RECEIPT")


def settled_evidence(conn, root, row):
    """Read-only, exact-incident exception; all other builds retain existing rules."""
    if row is None or row["build_id"] != BID:
        return None
    try:
        prepared, done = one_event(conn, PREP), one_event(conn, DONE)
        need(prepared is not None and done is not None, "NOT_SETTLED")
        current, original = row_state(conn, prepared)
        check_observed_row(row, current)
        auth = conn.execute("SELECT * FROM events WHERE event_id=?",
                            (prepared[1]["authorization_event"],)).fetchone()
        check_authorization(auth, historical_authorization_payload(root, prepared, auth))
        receipt = original_receipt(conn, original)
        check_prepared(prepared, auth, original, receipt)
        originals(root, records.ordinary_job_context(original), current_inputs=False)
        failure = one_event(conn, FAIL)
        check_failure(failure, prepared)
        event, value = done
        need(event["event_type"] == "PROGRESS" and
             failure[0]["event_id"] < event["event_id"] and
             value["resource_lock_retired"] is True and
             value["preparation_event"] == prepared[0]["event_id"] and
             value["preparation_sha256"] == digest(prepared[0]) and
             value["scope"] == SCOPE and
             all(value[k] == v for k, v in FALSE_FACTS.items()), "SETTLEMENT_SEAL")
        retired = locks.verify_retired_build_receipt(root, BID, receipt)
        need(api._ordinary_lean_read(root, retired, 256)[1] == value["retired_receipt"],
             "RETIRED_RECEIPT_CHANGED")
        return {"build_id": BID, "scope": SCOPE,
                "preparation_event": prepared[0]["event_id"],
                "settlement_event": event["event_id"],
                "settlement_event_sha256": digest(event),
                "retired_receipt": value["retired_receipt"], **FALSE_FACTS}
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error):
        return None


def cmd_recover_prejob_refusal(args):
    if not require_main_actor(args, "r152_large_prejob_refusal_recovery"):
        return 1
    root, db = Path(args.root).resolve(), Path(args.db).resolve()
    conn = None
    try:
        need(Path(__file__).resolve() == root / MODULE and
             db == root / ".coord/state.sqlite", "INSTALLED_CANONICAL_ORIGIN")
        conn = connect_read_only(db) if args.phase == "inspect" else connect(db, root)
        prepared = one_event(conn, PREP)
        current, original = row_state(conn, prepared)
        data = originals(root, records.ordinary_job_context(original), current_inputs=True)
        receipt = original_receipt(conn, original)
        payload = authorization_payload(root)
        if args.phase == "inspect":
            emit("AUTHORIZATION_TASK=" + TASK)
            emit("AUTHORIZATION_RUN=" + RUN)
            emit("AUTHORIZATION_BUILD=" + BID)
            emit("AUTHORIZATION_PAYLOAD=" + json.dumps(payload, ensure_ascii=False, sort_keys=True))
            emit("SEAL_SHA256=" + digest(payload))
            return 0
        need(args.phase in {"prepare", "settle"} and
             args.seal_sha256 == digest(payload), "CURRENT_SEAL_REQUIRED")
        auth = conn.execute("SELECT * FROM events WHERE event_id=?",
                            (args.authorization_event,)).fetchone()
        check_authorization(auth, payload)
        if one_event(conn, DONE):
            need(settled_evidence(conn, root, current) is not None, "EXISTING_DONE_INVALID")
            emit("ALREADY_SETTLED=" + BID)
            return 0
        if prepared:
            check_prepared(prepared, auth, original, receipt)
            historical_authorization_payload(root, prepared, auth)
            check_failure(one_event(conn, FAIL), prepared)
        else:
            need(args.phase == "prepare", "PREPARE_REQUIRED")
        with locks.native_slot_transition(locks.build_lock_path(root)):
            observations = absence(root, original)
            active = [r[0] for r in conn.execute("SELECT build_id FROM builds WHERE state='RUNNING'")]
            need(active == ([] if prepared else [BID]), "OTHER_RUNNING_BUILD")
            if args.phase == "prepare" and prepared:
                emit("ALREADY_PREPARED=" + str(prepared[0]["event_id"]))
                return 0
            retired_path = locks._retired_path(root, BID)
            if not retired_path.exists():
                locks._verify_retirement_file(locks.build_lock_path(root), receipt)
            else:
                need(prepared is not None, "UNPREPARED_RETIRED_LOCK")
                locks.verify_retired_build_receipt(root, BID, receipt)
            snapshots = (prepared[1]["implementation_snapshots"] if prepared else
                         freeze_implementations(root, payload))
            # Recheck frozen sources and raw evidence before the short transaction.
            originals(root, records.ordinary_job_context(original), current_inputs=True)
            begin_immediate(conn)
            row_state(conn, prepared)
            check_authorization(conn.execute("SELECT * FROM events WHERE event_id=?",
                                (args.authorization_event,)).fetchone(), authorization_payload(root))
            if args.phase == "prepare":
                need(not any(e[0] in {"BUILD_PASS", "BUILD_FAIL"} for e in conn.execute(
                    "SELECT event_type FROM events WHERE build_id=?", (BID,))), "PRIOR_TERMINAL_EVENT")
                settled_at = now_iso()
                cas_failed(conn, original, settled_at)
                value = {"kind": PREP, "scope": SCOPE,
                         "authorization_event": auth["event_id"],
                         "authorization_sha256": digest(dict(auth)),
                         "original_row": original, "original_lock": receipt,
                         "implementation_snapshots": snapshots,
                         "original_refs_sha256": digest(REFS), "settled_at": settled_at,
                         "current_absence": observations, **FALSE_FACTS}
                eid = emit_event(conn, "PROGRESS", task_id=TASK, run_id=RUN, agent="main",
                                 build_id=BID, payload=value, root=root)
                emit_event(conn, "BUILD_FAIL", task_id=TASK, run_id=RUN, agent="main",
                           build_id=BID, root=root,
                           payload={"kind": FAIL, "preparation_event": eid,
                                    "failure_class": "BROKER_TOOL",
                                    "reason": "PUBLISHED_TARGET_ALREADY_EXISTS_BEFORE_JOB",
                                    "exit_code": None, "resource_lock_released": False,
                                    **FALSE_FACTS})
            else:
                # Preserve the original inode. Never synthesize a missing lock.
                if retired_path.exists():
                    retired = locks.verify_retired_build_receipt(root, BID, receipt)
                else:
                    retired_path.parent.mkdir(parents=True, exist_ok=True)
                    retired = locks.retire_build_for_main_adoption(root, BID, receipt)
                value = {"kind": DONE, "scope": SCOPE,
                         "preparation_event": prepared[0]["event_id"],
                         "preparation_sha256": digest(prepared[0]),
                         "retired_receipt": api._ordinary_lean_read(root, retired, 256)[1],
                         "current_absence": observations, "resource_lock_retired": True,
                         **FALSE_FACTS}
                eid = emit_event(conn, "PROGRESS", task_id=TASK, run_id=RUN, agent="main",
                                 build_id=BID, payload=value, root=root)
            conn.commit()
        emit(args.phase.upper() + "_EVENT=" + str(eid))
        emit("CHILD_EXIT=UNKNOWN;HISTORICAL_JOB_EMPTY=FALSE;MATHEMATICAL_PASS=FALSE")
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        if conn is not None and conn.in_transaction:
            rollback(conn)
        emit_err(str(exc))
        return 1
    finally:
        if conn is not None:
            conn.close()
