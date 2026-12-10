"""Original direct-native publication facts, independent of the Main scheduler.

This reader authenticates the recorded execution, its Main PASS and its published
inode. It neither validates today's mathematical inputs nor accepts a caller's
assertion that an input, owner or native interval has already been paid.
"""
from __future__ import annotations

import os
from pathlib import Path

import build_evidence_io as evidence_io
import build_intent_policy as intent
import build_records as requests
import fresh_artifact as fresh
import legacy_native_evidence as legacy
import owned_native_records as records
import theorem_tree_leaf as leaf


def need(ok, reason):
    if not ok:
        raise ValueError("DIRECT_LEAF:" + reason)


def verify_single_head(record,pid):
    need(type(record) is dict and record.get("schema")=="DIRECT_LEAF_SINGLE_HEAD_JOB_V1"
         and record.get("initial_members")==[pid] and type(pid) is int and pid>0
         and record.get("flags")==0x2308 and record.get("limit")==2
         and record["owner"]["supervisor_pid"]==pid and record["owner"]["active_process_limit"]==2
         and record["owner"]["kill_on_close"] is True and record["owner"]["limit_flags"]==0x2308 and record["owner"]["breakaway_allowed"] is False
         and record["owner"]["job_handle_inherited"] is False and record["owner"]["job_name"] is None,
         "SINGLE_HEAD_LIMIT_RECEIPT")


def read_publication(root, conn, row, module, expected):
    """Read original facts; the domain consumer must still revalidate inputs/owner."""
    root = Path(root).resolve()
    target, bid = row["validated_target"], row["build_id"]
    need(Path(__file__).resolve() == root / "tools/coordinator/direct_native_evidence.py",
         "DIRECT_PUBLICATION_READER_ORIGIN")
    need(module == target.removesuffix(".lean").replace("/", ".")
         and intent._direct_leaf_target(row["build_kind"], target)
         and type(expected) is dict and set(expected) == {"build_id", "output"}
         and expected["build_id"] == bid and row["state"] == "DONE"
         and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["tokens"] == 0 and row["resource_class"] == row["class"] == "B2"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and not requests._execution_guard_request_provenance(conn, root, row),
         "OFFICIAL_COMPLETED_PRODUCER")
    interval = legacy.read_original_interval(root, row, 0)
    need(interval["is_direct"] is True and interval["modern_self0"] is False
         and interval["actual"] == 0 and type(interval["actual"]) is int
         and not interval["metadata"]["errors"] and not interval["controller"]["errors"]
         and interval["resource_observation"] and not interval["resource_reason"],
         "DIRECT_PRODUCER_TERMINAL")
    hits = conn.execute("SELECT * FROM events WHERE event_type='BUILD_PASS' AND build_id=?", (bid,)).fetchall()
    need(len(hits) == 1, "UNIQUE_PASS")
    event = dict(hits[0])
    last = conn.execute("SELECT event_id,event_type FROM events WHERE build_id=? "
        "AND event_type IN ('BUILD_PASS','BUILD_FAIL','BUILD_UNQUALIFIED') ORDER BY event_id DESC LIMIT 1",
        (bid,)).fetchone()
    need(last is not None and last[0] == event["event_id"] and last[1] == "BUILD_PASS",
         "LATEST_ORIGINAL_PASS")
    passed = leaf.strict_json(event["payload"].encode())
    obs = passed.get("ordinary_module_artifact_observation")
    need(type(obs) is dict and set(obs) == {"binding", "before", "current", "origin_observation",
        "source_artifact_assurance", "fresh_kernel_replay", "mathematical_acceptance"}
        and obs["binding"] == expected["output"] == interval["metadata"]["module_artifacts"]
        and obs["before"] == interval["subject"]["module_before"] and obs["current"] is True
        and obs["origin_observation"] == "NEW_NATIVE_LEAF_OUTPUT"
        and obs["source_artifact_assurance"] == "NEW_OUTPUT_OF_SCOPED_NATIVE_LEAN"
        and obs["fresh_kernel_replay"] is False and obs["mathematical_acceptance"] is False,
        "ORIGINAL_OUTPUT_OBSERVATION")
    need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"] and not event["agent"]
         and passed.get("kind") == "BUILD_RESULT"
         and type(passed.get("actual_process_exit_code")) is int and passed["actual_process_exit_code"] == 0
         and type(passed.get("exit_code")) is int and passed["exit_code"] == 0
         and passed.get("resource_lock_released") is True
         and passed.get("resource_quiescence_qualified") is True and passed.get("stale_input") is False
         and passed.get("strict_inputs_current") is True and passed.get("content_key") == row["content_key"]
         and passed.get("content_fingerprint") == row["content_fingerprint"]
         and passed.get("resource_observation") == interval["resource_observation"]
         and passed.get("ordinary_lean_original_wait") == interval["wait_ref"], "ORIGINAL_PASS_BINDING")
    if target != legacy.wire.NATIVE_PILOT:
        need(passed.get("actual_process_kind") == "ORIGINAL_NATIVE_LEAN_HEAD", "DIRECT_EXECUTABLE_LABEL")
    checked = []

    def read(ref, limit=leaf.MAX_JSON_BYTES):
        raw = leaf.bound(root, ref, retain=True, limit=limit)
        checked.append((dict(ref), limit))
        return leaf.strict_json(raw)

    old, data = read(obs["before"]), read(obs["binding"])
    paths, _ = leaf.paths(root, bid, module)
    stage = fresh.fresh_output_dir(root, bid) / (module.replace(".", "/") + ".olean")
    dst = root / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")
    need(obs["before"]["path"] == paths["before"].relative_to(root).as_posix()
         and obs["binding"]["path"] == paths["output"].relative_to(root).as_posix()
         and old["schema"] == "SCOPED_LEAF_BEFORE_V1" and old["job"] == interval["job"]
         and old["actual_command"] == interval["actual_command"]
         and old["source"] == interval["inputs"][-1]
         and old["source_snapshot"]["sha256"] == row["source_fingerprint"]
         and old["source_snapshot"]["path"] == paths["source"].relative_to(root).as_posix()
         and old["setup_snapshot"]["path"] == paths["setup"].relative_to(root).as_posix(),
         "ORIGINAL_BEFORE_BINDING")
    verify_single_head(old["single_native_head"], row["pid"])
    for ref in (old["source_snapshot"], old["setup_snapshot"]):
        leaf.bound(root, ref, retain=True, limit=leaf.MAX_JSON_BYTES)
        checked.append((dict(ref), leaf.MAX_JSON_BYTES))
    staged = data["stage"]
    need(evidence_io._ordinary_lean_ref(staged) and staged["bytes"] > 0
         and staged["path"] == stage.relative_to(root).as_posix()
         and data == {"schema": "SCOPED_LEAF_NATIVE_OUTPUT_V1", "before": obs["before"],
             "subject_sha256": interval["metadata"]["subject_sha256"], "build_id": bid, "module": module,
             "original_wait": interval["wait_ref"], "source": old["source"],
             "source_snapshot": old["source_snapshot"], "setup_snapshot": old["setup_snapshot"],
             "output": dict(staged, path=dst.relative_to(root).as_posix()), "stage": staged,
             "artifact_map_before_and_after": old["artifact_map"], "grant": old["grant"]},
         "OUTPUT_ORIGINAL_BINDING")
    publication = passed.get("scoped_native_publication")
    need(evidence_io._ordinary_lean_ref(publication)
         and publication["path"] == (fresh.fresh_output_dir(root, bid) / "publication.json").relative_to(root).as_posix(),
         "OFFICIAL_PUBLICATION")
    published = read(publication, 65536)
    need(published.get("schema") in {"SCOPED_NATIVE_LEAF_PUBLICATION_V1", "SCOPED_NATIVE_LATE_MAIN_PUBLICATION_V1"},
         "OFFICIAL_PUBLICATION_SCHEMA")
    original_lock = records._original_build_lock_receipt(conn, row)
    need(original_lock is not None and published["build_id"] == bid and published["output"] == obs["binding"]
         and published["original_wait"] == interval["wait_ref"]
         and published["lock"] == original_lock
         and published["resource_observation"] == interval["resource_observation"]
         and published["stage"] == staged and published["destination"] == data["output"]
         and os.path.samefile(stage, dst) and leaf.file_bytes(root, stage)[1] == staged
         and leaf.file_bytes(root, dst)[1] == data["output"], "PUBLISHED_ORIGINAL_OLEAN")
    # The same actual records are read again after the last publication/ledger join.
    for ref, limit in checked:
        leaf.bound(root, ref, retain=True, limit=limit)
    for ref in interval["checked_refs"]:
        evidence_io._ordinary_lean_need(evidence_io._ordinary_lean_read(root, root / ref["path"])[1] == ref,
                                       "OBSERVATION_CHANGED_DURING_READ")
    return {"interval": interval, "event": event, "passed": passed,
            "recorded_observation": obs, "before": old, "output": data, "publication": published,
            "original_publication_verified": True, "inputs_current": False, "mathematical_acceptance": False}
