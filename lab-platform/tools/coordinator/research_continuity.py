"""Advisory user-document continuity and opt-in HAND formal-debt linkage.

No scheduler, build fingerprint, new ledger, proof acceptance, or worker API is
defined here. Main records reviewed document versions through its existing
PROGRESS event. A formal link records unpaid obligations, never L2 evidence.
"""
from __future__ import annotations
from research_paths import ContinuityError, _require, _path, _covered

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

DOCUMENT_KIND = "DOCUMENT_POLICY_ACK_V1"
DOCUMENT_SCHEMA = "RESEARCH_DOCUMENT_OBSERVATION_V1"
DOCUMENT_VALIDATOR = "MAIN_DOCUMENT_POLICY_V1"
FORMAL_SCHEMA = "PCR_FORMAL_LINK_V1"
FORMAL_RESULT_SCHEMA = "PCR_FORMAL_LINK_RESULT_V1"
SUCCESSOR_SCHEMA = "PCR_FORMAL_SUCCESSOR_V1"
DOCUMENT_PATHS = (
    "docs/requirements/USER_REQUIREMENTS.md",
    "GOALS.md",
    "PLANS.md",
    "THUNDER_GOAL_6PRO_REUSABLE.md",
    "THUNDER_GOAL_6PRO_R6_20261113.md",
)
ACTIVE_PLANS = "docs/exec-plans/active"




import frontier_continuation as _static_frontier_continuation
import literature as _static_literature
import p02_formal_gate_r1212 as _static_p02_formal_gate_r1212


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")).hexdigest()






def _sha(root: Path, relative: str) -> str:
    return hashlib.sha256(_path(root, relative).read_bytes()).hexdigest()


def _document_versions(root: Path) -> dict[str, str]:
    paths = set(DOCUMENT_PATHS)
    active = root / ACTIVE_PLANS
    if active.is_dir():
        paths.update(p.relative_to(root).as_posix() for p in active.rglob("*.md"))
    else:
        paths.add(ACTIVE_PLANS + "/README.md")
    versions: dict[str, str] = {}
    for rel in sorted(paths):
        try:
            versions[rel] = _sha(root, rel)
        except FileNotFoundError:
            versions[rel] = "MISSING"
        except (OSError, ValueError) as exc:
            versions[rel] = "UNREADABLE:" + type(exc).__name__
    return versions


def _last_ack(conn: sqlite3.Connection) -> tuple[int, dict]:
    # Existing events are the only record. This query never creates tables,
    # updates metadata or treats task/worker liveness as a document review.
    rows = conn.execute(
        "SELECT event_id, payload FROM events WHERE event_type='PROGRESS' "
        "AND payload LIKE ? ORDER BY event_id DESC",
        ("%" + DOCUMENT_KIND + "%",),
    )
    for row in rows:
        try:
            record = json.loads(row[1])
        except (ValueError, TypeError):
            continue
        if (not isinstance(record, dict) or record.get("kind") != DOCUMENT_KIND
                or record.get("validated_by") != DOCUMENT_VALIDATOR):
            continue
        versions = record.get("documents")
        if (not isinstance(versions, dict)
                or not all(isinstance(k, str) and isinstance(v, str)
                           for k, v in versions.items())
                or _digest(versions) != record.get("snapshot_sha256")
                or record.get("decision") not in {"ADOPTED", "DEFERRED"}):
            continue
        return int(row[0]), record
    return 0, {}


def document_observation(root: Path, conn: sqlite3.Connection) -> dict:
    """Pure advisory observation; document errors never alter task readiness."""
    try:
        versions = _document_versions(root)
        previous_id, previous = _last_ack(conn)
        old = previous.get("documents", {})
        changed = sorted(p for p in set(old) | set(versions)
                         if old.get(p) != versions.get(p))
        status = ("INITIAL_UNREVIEWED" if not previous_id
                  else "CHANGED" if changed else "UNCHANGED")
        return {
            "schema": DOCUMENT_SCHEMA,
            "status": status,
            "snapshot_sha256": _digest(versions),
            "documents": versions,
            "previous_ack_event_id": previous_id,
            "previous_decision": previous.get("decision", ""),
            "changed_paths": changed,
            "change_detected": bool(changed) or not previous_id,
            "pending_review": bool(changed) or not previous_id
                              or previous.get("decision") == "DEFERRED",
            "advisory_only": True,
        }
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        return {"schema": DOCUMENT_SCHEMA, "status": "OBSERVATION_ERROR",
                "error": str(exc), "pending_review": True, "advisory_only": True}


def observation_lines(observation: dict) -> list[str]:
    """Bounded CLI output; the complete versions are retained on Main ACK."""
    changed = observation.get("changed_paths", [])
    return [
        "DOCUMENT_POLICY_STATUS=" + str(observation.get("status", "UNKNOWN")),
        "DOCUMENT_POLICY_SNAPSHOT_SHA256=" + str(observation.get("snapshot_sha256", "")),
        "DOCUMENT_POLICY_PREVIOUS_ACK=" + str(observation.get("previous_ack_event_id", 0)),
        "DOCUMENT_POLICY_PENDING_REVIEW=" + ("TRUE" if observation.get("pending_review") else "FALSE"),
        "DOCUMENT_POLICY_CHANGED_COUNT=" + str(len(changed)),
        "DOCUMENT_POLICY_CHANGED_PATHS=" + json.dumps(changed[:24], ensure_ascii=False),
        "DOCUMENT_POLICY_ADVISORY_ONLY=TRUE",
    ] + (["DOCUMENT_POLICY_ERROR=" + str(observation["error"])]
         if observation.get("error") else [])


def prepare_document_ack(root: Path, conn: sqlite3.Connection, payload: dict) -> dict:
    """Called only by Main cmd_event, after its existing actor guard."""
    _require(payload.get("kind") == DOCUMENT_KIND, "DOCUMENT_ACK_KIND")
    _require(set(payload) == {
        "kind", "snapshot_sha256", "decision", "impact", "next_act"
    }, "DOCUMENT_ACK_FIELDS")
    _require(payload.get("decision") in {"ADOPTED", "DEFERRED"}, "DOCUMENT_ACK_DECISION")
    for name in ("impact", "next_act"):
        _require(isinstance(payload.get(name), str) and bool(payload[name].strip()),
                 "DOCUMENT_ACK_" + name.upper() + "_REQUIRED")
    observation = document_observation(root, conn)
    _require(observation["status"] != "OBSERVATION_ERROR", "DOCUMENT_ACK_OBSERVATION_ERROR")
    _require(payload.get("snapshot_sha256") == observation["snapshot_sha256"],
             "DOCUMENT_ACK_STALE_SNAPSHOT")
    return {
        **payload, "validated_by": DOCUMENT_VALIDATOR,
        "documents": observation["documents"],
        "previous_ack_event_id": observation["previous_ack_event_id"],
        "changed_paths": observation["changed_paths"],
        "advisory_only": True,
    }


def _raw(row: Any) -> dict:
    raw = json.loads(row["jsonl_raw"] or "{}")
    _require(isinstance(raw, dict), "TASK_RAW_NOT_OBJECT")
    return raw


def _ids(value: Any, label: str) -> list[str]:
    _require(isinstance(value, list) and bool(value)
             and all(isinstance(v, str) and bool(v.strip()) for v in value),
             label + "_REQUIRED")
    _require(len(value) == len(set(value)), label + "_DUPLICATED")
    return sorted(value)




def _source(root: Path, value: Any) -> dict:
    _require(isinstance(value, dict) and set(value) == {"path", "sha256"},
             "SOURCE_BINDING_REQUIRED")
    _require(isinstance(value["sha256"], str) and len(value["sha256"]) == 64,
             "SOURCE_SHA_REQUIRED")
    _require(_sha(root, value["path"]) == value["sha256"], "SOURCE_SHA_MISMATCH")
    return value


def _successor(root: Path, conn: sqlite3.Connection, ident: str,
               producer: dict, contract: dict, consumers: list[str]) -> None:
    validate_marker = _static_frontier_continuation.validate_marker
    preflight_error = _static_frontier_continuation.preflight_error
    proof_route_preflight = _static_literature.proof_route_preflight
    _require(ident != producer["task_id"], "SUCCESSOR_SELF_REFERENCE")
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (ident,)).fetchone()
    _require(row is not None, "SUCCESSOR_MISSING:" + ident)
    candidate = _raw(row)
    _require(validate_marker(root, candidate) is not None,
             "SUCCESSOR_NOT_ADMITTED:" + ident)
    _require(not preflight_error(root, row), "SUCCESSOR_INVALIDATED:" + ident)
    _require(candidate.get("task_class") in {"PROOF", "PROOF_RECONSTRUCTION", "STRUCTURE"},
             "SUCCESSOR_NOT_FORMAL:" + ident)
    _require(candidate.get("requires_proof_route") is True,
             "SUCCESSOR_PROOF_ROUTE_REQUIRED:" + ident)
    _require(proof_route_preflight(row, root) is None,
             "SUCCESSOR_PROOF_ROUTE_INVALID:" + ident)
    _require(str(row["state"]) in {
        "READY", "CLAIMED", "RUNNING", "BLOCKED", "WAIT_REVIEW", "WAIT_XCHECK",
        "WAIT_PROMOTION", "DONE"
    }, "SUCCESSOR_NOT_CONTINUABLE:" + ident)
    link = candidate.get("acceptance")
    _require(isinstance(link, dict) and link.get("schema") == SUCCESSOR_SCHEMA,
             "SUCCESSOR_BINDING_REQUIRED:" + ident)
    _require(candidate.get("parent_id") == producer["task_id"],
             "SUCCESSOR_PARENT_MISMATCH:" + ident)
    _require(link.get("source") == contract["source"]
             and link.get("formal_goal") == contract["formal_goal"],
             "SUCCESSOR_SOURCE_OR_GOAL_MISMATCH:" + ident)
    _require(_ids(link.get("consumer_task_ids"), "SUCCESSOR_CONSUMERS") == consumers,
             "SUCCESSOR_CONSUMER_MISMATCH:" + ident)


def formal_link_check(root: Path, conn: sqlite3.Connection, row: Any) -> tuple[str, dict]:
    """Validate only new explicit opt-in debt links; never certify a proof.

    Old task contracts are unchanged. A successful result remains either
    FORMAL_UNPAID or BLOCKED, even if a linked formal task happens to be DONE.
    """
    try:
        raw = _raw(row)
        finish_v2 = _static_p02_formal_gate_r1212.finish
        hand = _static_p02_formal_gate_r1212.hand
        if hand(raw) and "formal_link" in raw:
            return "", finish_v2(root, conn, row, raw)
        contract = raw.get("acceptance")
        if not isinstance(contract, dict) or contract.get("schema") != FORMAL_SCHEMA:
            return "", {}
        validate_marker = _static_frontier_continuation.validate_marker
        _require(validate_marker(root, raw) is not None, "PRODUCER_NOT_ADMITTED")
        _require(set(contract) == {
            "schema", "evidence_path", "source", "formal_goal", "consumer_task_ids"
        }, "FORMAL_CONTRACT_FIELDS")
        source = _source(root, contract["source"])
        _require(_covered(source["path"], raw.get("read_set", []))
                 or _covered(source["path"], raw.get("write_set", [])),
                 "SOURCE_OUTSIDE_SCOPE")
        goal = contract["formal_goal"]
        _require(isinstance(goal, str) and bool(goal.strip()), "FORMAL_GOAL_REQUIRED")
        consumers = _ids(contract["consumer_task_ids"], "CONSUMERS")
        for ident in consumers:
            _require(ident != raw["task_id"], "CONSUMER_SELF_REFERENCE")
            _require(conn.execute("SELECT 1 FROM tasks WHERE task_id=?", (ident,)).fetchone()
                     is not None, "CONSUMER_MISSING:" + ident)
        rel = contract["evidence_path"]
        path = _path(root, rel)
        _require(rel.startswith("work/") and rel == raw.get("expected_artifact"),
                 "EVIDENCE_NOT_EXPECTED_ARTIFACT")
        _require(_covered(rel, raw.get("write_set", [])), "EVIDENCE_OUTSIDE_WRITE_SCOPE")
        evidence_bytes = path.read_bytes()
        result = json.loads(evidence_bytes.decode("utf-8-sig"))
        _require(isinstance(result, dict)
                 and result.get("schema") == FORMAL_RESULT_SCHEMA, "FORMAL_RESULT_SCHEMA")
        _require(result.get("task_id") == raw["task_id"], "FORMAL_RESULT_TASK")
        _require(result.get("source") == source and result.get("formal_goal") == goal,
                 "FORMAL_RESULT_SOURCE_OR_GOAL")
        _require(_ids(result.get("consumer_task_ids"), "RESULT_CONSUMERS") == consumers,
                 "FORMAL_RESULT_CONSUMERS")
        status = result.get("formal_status")
        _require(status in {"FORMAL_UNPAID", "BLOCKED"}, "FORMAL_STATUS_NOT_UNPAID")
        for name in ("remaining_goal", "next_action"):
            _require(isinstance(result.get(name), str) and bool(result[name].strip()),
                     "FORMAL_" + name.upper() + "_REQUIRED")
        successor_ids: list[str] = []
        if status == "FORMAL_UNPAID":
            successor_ids = _ids(result.get("successor_task_ids"), "SUCCESSORS")
            for ident in successor_ids:
                _successor(root, conn, ident, raw, contract, consumers)
        else:
            _require(isinstance(result.get("blocker"), str) and bool(result["blocker"].strip()),
                     "FORMAL_BLOCKER_REQUIRED")
            _require(not result.get("successor_task_ids"), "BLOCKED_WITH_UNCHECKED_SUCCESSORS")
        return "", {
            "schema": FORMAL_RESULT_SCHEMA, "formal_status": status,
            "evidence_path": rel,
            "evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
            "source": source, "formal_goal_sha256": _digest(goal),
            "consumer_task_ids": consumers, "successor_task_ids": successor_ids,
            "remaining_goal": result["remaining_goal"], "next_action": result["next_action"],
            "blocker": result.get("blocker", ""), "certifies_lean": False,
        }
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        return str(exc), {}


# ARC-HARNESS-SPEC V4.3 uses the existing Main event log. CURRENT.md is a
# projection, never a reset authority; callers cannot submit counter values.
GOVERNANCE_KIND = "ARC_GOVERNANCE_V43"
GOVERNANCE_VALIDATOR = "MAIN_ARC_GOVERNANCE_V43"
JSON_RECEIPT_LIMIT = 30_000
GOVERNANCE_COUNTERS = (
    "consecutive_zero_science_acts", "consecutive_harness_only_acts",
    "consecutive_reorient_triggers", "maintenance_exemptions_used",
)


def governance_last(conn: sqlite3.Connection) -> tuple[int, dict]:
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    selector = "json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=?"
    arguments = (GOVERNANCE_KIND,)
    if "object_id" in columns:
        selector = "(object_id=? OR " + selector + ")"
        arguments = (GOVERNANCE_KIND, GOVERNANCE_KIND)
    row = conn.execute(
        "SELECT event_id,agent,payload FROM events WHERE event_type='PROGRESS' "
        "AND " + selector + " ORDER BY event_id DESC LIMIT 1", arguments,
    ).fetchone()
    if row is None:
        return 0, {}
    _require(len(row[2].encode("utf-8")) < JSON_RECEIPT_LIMIT, "GOVERNANCE_RECEIPT_TOO_LARGE")
    record = json.loads(row[2])
    _require(isinstance(record, dict), "GOVERNANCE_RECORD_NOT_OBJECT")
    _require(row[1] == "main" and record.get("kind") == GOVERNANCE_KIND
             and record.get("validated_by") == GOVERNANCE_VALIDATOR,
             "GOVERNANCE_PRODUCER_INVALID")
    state = record.get("state")
    _require(isinstance(state, dict) and _digest(state) == record.get("state_sha256"),
             "GOVERNANCE_STATE_INVALID")
    _require(all(type(state.get(k)) is int and state[k] >= 0 for k in GOVERNANCE_COUNTERS),
             "GOVERNANCE_COUNTER_INVALID")
    _require(state["maintenance_exemptions_used"] <= 1, "GOVERNANCE_EXEMPTION_INVALID")
    return int(row[0]), state


# REQ067/R15.2 authorizes these five preserved pre-Lean resource failures.
# The three Coefficient pins were verified from original rows/sidecars on 2026-12-02.
# Pins are the verified original rows and raw sidecar bytes, not caller input.
_REQ067_PRECHECKS = {
    "B-20261201T003055Z-b069e3de": {
        "pid": 23508, "creation_filetime_100ns": 134405591572711640,
        "row_sha256": "36eef119636a16d79adbc0d10add4a9fd050b3694e7bd4b0f17f1c697353d375",
        "sha256": {
            "terminal": "437cf636a8ccd9a0927bf409211a4c3960ad780b6abaaf604e49963af9c81880",
            "closure": "ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da",
            "launch": "43153295eea77c8d46e2da533954ee0b42f792bb2eacc24f1d84dd4b48f9cd81",
            "context": "86ea0f1f26272a18351f23fbb93d1d296257c7c252dc9106abc3bb991466a294",
            "rc": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    },
    "B-20261201T014501Z-d2ffcf50": {
        "pid": 8684, "creation_filetime_100ns": 134405634366929666,
        "row_sha256": "fe739f7b98f813a7c03057099a273fd752aa1d19e25ac4e7b9e7889586f5705e",
        "sha256": {
            "terminal": "2350e6020c526223fe8c0546b04b1e064e02e733e5b01f64f11ec394c3669506",
            "closure": "ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da",
            "launch": "b0c0711738212806943c5c285ec5e5ec3a8cee62c4a71c9cc4b54c8aa0d93e16",
            "context": "105a43a141c8d15775eaf7a0952ac4205ef771b3bdc3b653eb2933976de8c7f9",
            "rc": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    },
    "B-20261201T092343Z-d64dfdb1": {
        "pid": 6340, "creation_filetime_100ns": 134405911499875568,
        "row_sha256": "ebeab62dd5761d93b50453f217206d6cc7152684ef8ce560b6838f8727e6f139",
        "sha256": {
            "terminal": "3713b48176c027b6622b1301ff4c8ea562a3eecd69369413266b4afa942027eb",
            "closure": "ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da",
            "launch": "869cd2f0ecc9401fe56cadcf51f6dba1086b4760a0c65f881d7dd726a118c933",
            "context": "ef17499c94fd72aeab1b309e9c582c00785a065e201e7be3b5ec3d59b9b85d4a",
            "rc": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    },
    "B-20261201T142702Z-193edcbc": {
        "pid": 6452, "creation_filetime_100ns": 134406093076398373,
        "row_sha256": "3b6c0b8633ca3c9727219ee9ce32011d0f7b504aabd1cea5ae3d569803064895",
        "sha256": {
            "terminal": "b11d3912b4e6b0891e11d3b180370beca8cc4ab8a90e6ca2529d5d4c3d4199e3",
            "closure": "ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da",
            "launch": "3e6fc6bb3d8bbf88f888e01faa0093e08dfb1df4c9833e45d3239cc45908d8a4",
            "context": "b80fdfdce046bcb27d0b7b195d499014bc9cfc3eb9eddcf87f73acc274aac6d8",
            "rc": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    },
    "B-20261201T172646Z-0eb23873": {
        "pid": 5044, "creation_filetime_100ns": 134406198712741609,
        "row_sha256": "db6883630fff0db55bedbb34a9eb9dcbd7f5e2eb021d91403356d95a72288d5c",
        "sha256": {
            "terminal": "3de18ee3e9c65666336442b796c9fbf0403325b8d1a544980c02c58bd2f36732",
            "closure": "ae36b2723204bc624ec71765ce9347a459a608528376f81b68d23ce355cc37da",
            "launch": "dad6ed0d0d66cf115315c7773ca86b9d8eafaeadbd3c6e9156d827d983811fb9",
            "context": "f6e197df51e6690c96f876f5264f10e680707569c5dc58b1e4fc996cab749193",
            "rc": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "stdout": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    },
}
_PRECHECK_SUFFIXES = {
    "terminal": ".owned.terminal.json", "closure": ".owned.main.closure.json",
    "launch": ".ordinary.supervisor.launch.json", "context": ".ordinary.context.json",
    "rc": ".rc", "stdout": ".stdout", "stderr": ".stderr",
}
_PRECHECK_ABSENT_SUFFIXES = (
    ".ordinary.launch.json", ".ordinary.wait.json", ".owned.main.ack.json",
    ".owned.main.job.offer.json", ".owned.main.custody.json", ".owned.main.leaf.wait.json",
)
_PRECHECK_SNAPSHOT_FIELDS = (
    "build_id", "task_id", "run_id", "worker_id", "lease_id", "state",
    "tokens", "pid", "started_at", "finished_at", "exit_code",
)


def _precheck_failure_evidence(conn, root, build_id, *, require_unlocked=False):
    """Read preserved failure facts and positive absence; never release or write."""
    import hashlib
    from os.path import lexists
    import build_resources
    import owned_native_records
    _require(build_id in _REQ067_PRECHECKS, "PRECHECK_BUILD_NOT_AUTHORIZED")
    root, pin = Path(root).resolve(), _REQ067_PRECHECKS[build_id]
    found = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    _require(found is not None, "PRECHECK_BUILD_MISSING")
    row = dict(found)
    _require(row["state"] == "FAILED" and type(row["tokens"]) is int
             and row["tokens"] == 0 and row["exit_code"] is None,
             "PRECHECK_ORIGINAL_FAILURE_STATE")
    _require(_digest(row) == pin["row_sha256"], "PRECHECK_ORIGINAL_ROW_CHANGED")
    base = root / ".coord" / "build_exit"
    for path in (root / ".coord", base):
        info = path.lstat()
        _require(not path.is_symlink() and not (getattr(info, "st_file_attributes", 0) & 0x400),
                 "PRECHECK_REPARSE_PATH")
    raw = {}
    for key, suffix in _PRECHECK_SUFFIXES.items():
        path = base / (build_id + suffix)
        info = path.lstat()
        _require(path.is_file() and not path.is_symlink()
                 and not (getattr(info, "st_file_attributes", 0) & 0x400)
                 and info.st_size < JSON_RECEIPT_LIMIT, "PRECHECK_BOUND_ORIGINAL_FILE")
        raw[key] = path.read_bytes()
        _require(hashlib.sha256(raw[key]).hexdigest() == pin["sha256"][key],
                 "PRECHECK_ORIGINAL_BYTES_CHANGED:" + key)
    _require(all(not lexists(base / (build_id + suffix)) for suffix in _PRECHECK_ABSENT_SUFFIXES),
             "PRECHECK_NATIVE_CHILD_SIDECAR_PRESENT")
    terminal, closure, launch, context = (json.loads(raw[key]) for key in
                                         ("terminal", "closure", "launch", "context"))
    expected_error = [{"exception": "Refused", "message": "PRODUCTION_RESOURCE_PRECHECK",
                       "stage": "OWNED_START_ACK_GO_OR_WAIT"}]
    _require(terminal.get("schema") == "OWNED_LEAN_RUNNER_TERMINAL_V1"
             and terminal.get("errors") == expected_error and terminal.get("verified_empty") is False
             and terminal.get("head_handles_closed") == [], "PRECHECK_ORIGINAL_FAILURE_KIND")
    _require(all(key in terminal and terminal[key] is None for key in
                 ("actual_child_exit_code", "owner", "resource_ownership", "original_wait", "final_job_state")),
             "PRECHECK_NO_CHILD_FACTS")
    chain = terminal.get("chain", {})
    chain_fields = {"go_intent", "go_return", "head_close", "job_offer", "launch_offer", "main_ack",
                    "main_head_closed", "main_job_held", "native_wait", "resources"}
    _require(set(chain) == chain_fields | {"schema"}
             and chain["schema"] == "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1"
             and all(chain[key] is None for key in chain_fields), "PRECHECK_NO_START_ACK_GO_WAIT")
    job = owned_native_records.job_context(row)
    _require(terminal["job"] == context.get("job") == job
             and context.get("schema") == "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3"
             and launch.get("schema") == "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3"
             and launch.get("context_sha256") == pin["sha256"]["context"], "PRECHECK_EXACT_JOB_CONTEXT")
    native = launch.get("native_identity", {})
    _require(launch.get("supervisor_pid") == row["pid"] == native.get("pid") == pin["pid"]
             and native.get("creation_filetime_100ns") == pin["creation_filetime_100ns"]
             and native.get("schema") == "WINDOWS_PROCESS_HANDLE_IDENTITY_V1"
             and native.get("status") == "OBSERVED" and native.get("basis") == "ORIGINAL_POPEN_HANDLE",
             "PRECHECK_ORIGINAL_SUPERVISOR_IDENTITY")
    _require(closure == {"actual_supervisor_exit_code": 2, "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY",
                        "schema": "OWNED_JOB_MAIN_CLOSURE_V1", "verified_empty": False}
             and raw["rc"].strip() == b"2" and raw["stdout"] == raw["stderr"] == b"",
             "PRECHECK_SUPERVISOR_ONLY_EXIT")
    # The pinned original pid+ctime is gone if no process at that pid is running.
    # A running reused PID is conservatively refused; UNKNOWN is never absence.
    _require(build_resources._terminal_lock_pid_state(pin["pid"]) == "not_running",
             "PRECHECK_SUPERVISOR_LIVE_OR_UNKNOWN")
    if require_unlocked:
        _require(not lexists(root / "tools/coordinator/.lean_resource.lock"), "PRECHECK_RESOURCE_LOCK_PRESENT")
    return {
        "schema": "REQ067_PRECHECK_FAILURE_DISPOSITION_V1", "build_id": build_id,
        "row_sha256": pin["row_sha256"], "evidence_sha256": dict(pin["sha256"]),
        "build_snapshot": {key: row[key] for key in _PRECHECK_SNAPSHOT_FIELDS},
        "original_supervisor_identity": {key: native[key] for key in
                                         ("pid", "creation_filetime_100ns", "image_path")},
        "supervisor_state": "NOT_RUNNING", "actual_supervisor_exit_code": 2,
        "actual_child_exit_code": None, "exit_code_source": "SUPERVISOR_PRELAUNCH_NO_CHILD",
        "mathematical_pass": False, "proof_kind": "NONE", "build_row_unchanged": True,
    }


def _reconcile_precheck_failure(conn, root, payload, state):
    _require(_req067_authorized(state) and root is not None, "PRECHECK_REQ067_AUTHORIZATION_REQUIRED")
    build_id = payload["build_id"]
    known = state.get("reconciled_precheck_failures", {})
    _require(build_id not in known, "PRECHECK_DISPOSITION_ALREADY_RECORDED")
    evidence = _precheck_failure_evidence(conn, root, build_id, require_unlocked=True)
    state["reconciled_precheck_failures"] = {**known, build_id: {
        "evidence": evidence, "resource_lock_absent_at_reconciliation": True,
    }}


def _verified_precheck_dispositions(conn, root, state):
    """Current read-side consumer: stale bytes/rows never suppress recovery."""
    if not _req067_authorized(state):
        return [], []
    verified, failures = [], []
    for build_id, receipt in state.get("reconciled_precheck_failures", {}).items():
        try:
            _require(set(receipt) == {"evidence", "resource_lock_absent_at_reconciliation"}
                     and receipt["resource_lock_absent_at_reconciliation"] is True,
                     "PRECHECK_DISPOSITION_FIELDS")
            observed = _precheck_failure_evidence(conn, root, build_id)
            _require(observed == receipt["evidence"], "PRECHECK_DISPOSITION_CHANGED")
            verified.append(observed)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            failures.append(build_id + ":" + str(exc)[:200])
    return verified, failures


def governance_observation(conn: sqlite3.Connection, *, root: Path | None = None) -> dict:
    event_id, state = governance_last(conn)
    reconciled, conflicts = _verified_precheck_dispositions(
        conn, root or Path(__file__).resolve().parents[2], state)
    return {"initialized": bool(event_id), "event_id": event_id, "state": state,
            "authority": "MAIN_EVENT_LOG", "current_md_is_authority": False,
            "reconciled_precheck_failures": reconciled,
            "precheck_disposition_errors": conflicts,
            "mathematical_acceptance": False}


REQ066_ROUTE = "ARCHITECTURE_THEN_P02_THEN_STAGE_C"
REQ066_WAIT_REASONS = frozenset({
    "PHYSICAL_INFEASIBILITY", "PROTECTED_SCIENCE_CHANGE_REQUIRED",
    "FIVE_INDEPENDENT_ROUTES_DEADLOCKED",
})


REQ067_ROUTE = "R15_TRIAGE_CLEANUP_P02_OPEN_FRONTIERS"
REQ067_WAIT_REASONS = frozenset({
    "PROTECTED_SCIENCE_CHANGE_REQUIRED", "UNAUTHORIZED_IRREVERSIBLE_ACTION_REQUIRED",
    "PHYSICAL_INFEASIBILITY", "ALL_REVERSIBLE_ROUTES_EXHAUSTED",
})


def _req067_authorized(state: dict) -> bool:
    return (state.get("user_requirement") == "REQ-FPG-067"
            and state.get("authorized_route") == REQ067_ROUTE
            and type(state.get("authorization_event_id")) is int
            and state["authorization_event_id"] > 0)


def _req066_authorized(state: dict) -> bool:
    # Shared acceptance binding accepts the explicit successor authorization.
    return _req067_authorized(state) or (
            state.get("user_requirement") == "REQ-FPG-066"
            and state.get("authorized_route") == REQ066_ROUTE
            and type(state.get("authorization_event_id")) is int
            and state["authorization_event_id"] > 0)


def _req066_user_direction(conn, root, payload, previous_id, state):
    """Consume one exact user authorization; preserve all scientific history."""
    _require(root is not None, "USER_DIRECTION_ROOT_REQUIRED")
    eid = payload["authorization_event_id"]
    _require(type(eid) is int and eid > previous_id, "USER_DIRECTION_EVENT_INVALID")
    event = conn.execute("SELECT event_type,agent,payload FROM events WHERE event_id=?", (eid,)).fetchone()
    _require(event is not None and event[0] == "PROGRESS" and event[1] == "main",
             "USER_DIRECTION_MAIN_EVENT_REQUIRED")
    authorization = json.loads(event[2])
    requirement = authorization.get("requirement_id") if isinstance(authorization, dict) else None
    policies = {
        "REQ-FPG-066": (REQ066_ROUTE, "user_message_2026-11-28", "USER-20261128-REQ-FPG-066"),
        "REQ-FPG-067": (REQ067_ROUTE, "user_message_2026-12-01", "USER-20261201-REQ-FPG-067"),
    }
    _require(requirement in policies, "USER_DIRECTION_BINDING_INVALID")
    route, origin, authorization_id = policies[requirement]
    _require(authorization.get("kind") == "EXPLICIT_USER_AUTHORIZATION"
             and authorization.get("prior_governance_event_id") == previous_id
             and authorization.get("mode") == "CONTINUOUS_EXECUTION"
             and authorization.get("route") == route
             and authorization.get("source") == origin,
             "USER_DIRECTION_BINDING_INVALID")
    _require(state.get("user_requirement") != requirement, "USER_DIRECTION_ALREADY_CONSUMED")
    _require(not _req067_authorized(state), "USER_DIRECTION_DOWNGRADE_REFUSED")
    relative = "docs/requirements/USER_REQUIREMENTS.md"
    _require(_sha(root, relative) == payload["requirements_sha256"], "USER_DIRECTION_SOURCE_CHANGED")
    source = _path(root, relative).read_text(encoding="utf-8")
    _require(requirement in source and "AUTHORIZATION_ID=" + authorization_id in source
             and "AUTHORIZED_ROUTE=" + route in source,
             "USER_DIRECTION_REQUIREMENT_MISSING")
    state.update(user_requirement=requirement, authorized_route=route,
                 authorization_event_id=eid, authorization_requirements_sha256=payload["requirements_sha256"],
                 zero_at_reorient=state["consecutive_zero_science_acts"],
                 harness_at_reorient=state["consecutive_harness_only_acts"],
                 last_reorient_sequence=-1, last_route=route, local={})
    if requirement == "REQ-FPG-066":
        state["consecutive_reorient_triggers"] = 0
    else:
        state["execution_policy_version"] = "V4.4"
        state.pop("objective_wait", None)


def _req066_acceptance(conn, payload, state, verified, kind, fields):
    """Consume a live Main verifier result, never a submitted success report.

    cmd_event must supply this internal argument from the corresponding real
    verifier. Until that producer is connected, the action fails closed. This
    binding grants progress accounting only; it never grants a Lean certificate.
    """
    _require(_req066_authorized(state), "REQ066_AUTHORIZATION_REQUIRED")
    eid = payload["acceptance_event_id"]
    _require(type(eid) is int and eid > max(
        state["authorization_event_id"], state["last_progress_event_id"],
        state.get("last_architecture_progress_event_id", 0),
        state.get("objective_wait", {}).get("acceptance_event_id", 0)),
        "REQ066_ACCEPTANCE_OLD_OR_REPLAYED")
    _require(isinstance(verified, dict) and verified.get("event_id") == eid,
             "REQ066_REAL_ACCEPTANCE_REQUIRED")
    digest = verified.get("evidence_sha256")
    _require(isinstance(digest, str) and len(digest) == 64
             and all(character in "0123456789abcdef" for character in digest),
             "REQ066_ACCEPTANCE_DIGEST_INVALID")
    event = conn.execute("SELECT event_type,agent,payload FROM events WHERE event_id=?", (eid,)).fetchone()
    _require(event is not None and event[0] == "PROGRESS" and event[1] == "main",
             "REQ066_MAIN_ACCEPTANCE_REQUIRED")
    record = json.loads(event[2])
    _require(isinstance(record, dict) and record.get("kind") == kind
             and record.get("evidence_sha256") == digest
             and all(isinstance(verified.get(field), str) and bool(verified[field].strip())
                     and record.get(field) == verified[field] for field in fields),
             "REQ066_ACCEPTANCE_BINDING_INVALID")
    return eid


def _req066_architecture_progress(conn, payload, state, verified):
    eid = _req066_acceptance(conn, payload, state, verified,
                            "ARC_ARCHITECTURE_ACCEPTANCE_V1", ("milestone",))
    kind = verified["milestone"]
    if _req067_authorized(state):
        _require(kind in {"MAIN_BOTTLENECK_ACCELERATION", "P2_BOUNDARY_REDUCTION"},
                 "STAGE_MILESTONE_REQUIRES_REAL_ACCEPTANCE_PRODUCER")
        state.update(last_architecture_progress_event_id=eid, last_architecture_milestone=kind)
        return  # Engineering receipts never reset R15 scientific counters.
    if kind == "MAIN_BOTTLENECK_ACCELERATION":
        # The live verifier, not this counter consumer, must establish a real
        # representative Windows speedup with matching before/after workloads.
        state.update({key: 0 for key in GOVERNANCE_COUNTERS})
        state.update(last_progress_event_id=eid, exemption_task_id="")
    elif kind == "P2_BOUNDARY_REDUCTION":
        state.update(consecutive_reorient_triggers=0, consecutive_harness_only_acts=0)
    else:
        # P1 remains unpaid until its actual L2/L3/L4 producer is connected.
        raise ContinuityError("STAGE_MILESTONE_REQUIRES_REAL_ACCEPTANCE_PRODUCER")
    state.update(last_architecture_progress_event_id=eid,
                 last_architecture_milestone=kind,
                 zero_at_reorient=state["consecutive_zero_science_acts"],
                 harness_at_reorient=state["consecutive_harness_only_acts"],
                 last_reorient_sequence=-1, local={})


def _req066_wait_evidence(conn, payload, state, verified):
    eid = _req066_acceptance(conn, payload, state, verified,
                            "ARC_OBJECTIVE_WAIT_ACCEPTANCE_V1", ("reason", "objective_id"))
    reasons = REQ067_WAIT_REASONS if _req067_authorized(state) else REQ066_WAIT_REASONS
    _require(verified["reason"] in reasons, "WAIT_REASON_NOT_AUTHORIZED")
    extra = {}
    if _req067_authorized(state):
        record = json.loads(conn.execute("SELECT payload FROM events WHERE event_id=?", (eid,)).fetchone()[0])
        required = {"all_reversible_alternatives_exhausted": True,
                    "recommended_default_reversible": False}
        if verified["reason"] == "ALL_REVERSIBLE_ROUTES_EXHAUSTED":
            _require(state["consecutive_reorient_triggers"] >= 3, "WAIT_REORIENT_THRESHOLD")
            required["independent_science_tracks_exhausted"] = True
        for key, expected in required.items():
            _require(verified.get(key) is expected and record.get(key) is expected,
                     "WAIT_REVERSIBLE_ALTERNATIVE_REMAINS")
        extra = {**required, "evidence_status": "VERIFIED"}
    # A real verifier must establish these conditions. Caller fields cannot
    # supply verified_wait, and raw counters alone never establish exhaustion.
    state["objective_wait"] = {"reason": verified["reason"],
                               "objective_id": verified["objective_id"],
                               "evidence_sha256": verified["evidence_sha256"],
                               "acceptance_event_id": eid, **extra}


def governance_decision(observation: dict, now: Any = None) -> str:
    """No writes and no host cancellation; thresholds only request reorientation."""
    from datetime import datetime, timezone
    if not observation.get("initialized"):
        return ""
    state = observation["state"]
    if _req067_authorized(state):
        wait = state.get("objective_wait", {})
        reason = wait.get("reason")
        if (reason in REQ067_WAIT_REASONS
                and wait.get("evidence_status") == "VERIFIED"
                and wait.get("all_reversible_alternatives_exhausted") is True
                and wait.get("recommended_default_reversible") is False
                and (reason != "ALL_REVERSIBLE_ROUTES_EXHAUSTED"
                     or (state["consecutive_reorient_triggers"] >= 3
                         and wait.get("independent_science_tracks_exhausted") is True))):
            return "WAIT_USER_DECISION"
    elif _req066_authorized(state):
        if state.get("objective_wait", {}).get("reason") in REQ066_WAIT_REASONS:
            return "WAIT_USER_DECISION"
    elif state["consecutive_reorient_triggers"] >= 2:
        return "WAIT_USER_DECISION"
    local = state.get("local", {})
    elapsed = 0.0
    if local.get("started_at"):
        start = datetime.fromisoformat(local["started_at"].replace("Z", "+00:00"))
        _require(start.tzinfo is not None, "GOVERNANCE_START_TIME_INVALID")
        elapsed = ((now or datetime.now(timezone.utc)) - start).total_seconds()
    zero = state["consecutive_zero_science_acts"] - state.get("zero_at_reorient", 0)
    harness = state["consecutive_harness_only_acts"] - state.get("harness_at_reorient", 0)
    if elapsed > 7200 or local.get("attempts", 0) > 3 or zero >= 2 or harness >= 2:
        return "STOP_LOSS_REORIENT"
    return ""


def _governance_receipt(previous_id: int, state: dict, action: str, **evidence: Any) -> dict:
    result = {"kind": GOVERNANCE_KIND, "validated_by": GOVERNANCE_VALIDATOR,
              "action": action, "previous_event_id": previous_id,
              "state": state, "state_sha256": _digest(state), **evidence}
    _require(len(json.dumps(result, ensure_ascii=False).encode("utf-8")) < JSON_RECEIPT_LIMIT,
             "GOVERNANCE_RECEIPT_TOO_LARGE")
    return result


def _governance_running_task(conn: sqlite3.Connection, task_id: str, run_id: str) -> dict:
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    _require(row is not None, "GOVERNANCE_TASK_REQUIRED")
    row = dict(row)
    _require(row.get("state") == "RUNNING" and bool(run_id)
             and row.get("owner_run_id") == run_id, "GOVERNANCE_LIVE_OWNER_REQUIRED")
    return row


def _governance_attempt_history(conn: sqlite3.Connection, state: dict, target: str) -> tuple[int, str]:
    """Aggregate this stable target since genuine progress/reorientation, not the last task."""
    boundary = max(state["baseline_event_id"], state["last_progress_event_id"],
                   state.get("last_architecture_progress_event_id", 0), state.get("authorization_event_id", 0))
    focus = str(target).replace("\\", "/").casefold()
    count, started = 0, ""
    for row in conn.execute(
        "SELECT payload FROM events WHERE event_id>? AND event_type='PROGRESS' AND agent='main' "
        "AND (object_id=? OR json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=?) "
        "ORDER BY event_id", (boundary, GOVERNANCE_KIND, GOVERNANCE_KIND),
    ):
        record = json.loads(row[0])
        _require(isinstance(record, dict), "GOVERNANCE_HISTORY_INVALID")
        prior = record.get("state")
        _require(record.get("kind") == GOVERNANCE_KIND and record.get("validated_by") == GOVERNANCE_VALIDATOR
                 and isinstance(prior, dict)
                 and _digest(prior) == record.get("state_sha256"), "GOVERNANCE_HISTORY_INVALID")
        if record.get("action") == "REORIENT":
            count, started = 0, ""
        elif record.get("action") in {"INIT", "ATTEMPT"}:
            local = prior.get("local", {})
            if str(local.get("focus", "")).replace("\\", "/").casefold() == focus:
                from datetime import datetime
                instant = datetime.fromisoformat(local["started_at"].replace("Z", "+00:00"))
                _require(instant.tzinfo is not None, "GOVERNANCE_START_TIME_INVALID")
                if not started or instant < datetime.fromisoformat(started.replace("Z", "+00:00")):
                    started = local["started_at"]
                count += 1
    return count, started


def _governance_bound_record(root: Path, ref: Any, expected: str) -> dict:
    _require(isinstance(ref, dict) and set(ref) == {"path", "bytes", "sha256"}
             and ref.get("path") == expected and type(ref.get("bytes")) is int
             and 0 < ref["bytes"] < JSON_RECEIPT_LIMIT, "GOVERNANCE_EVIDENCE_REFERENCE_INVALID")
    path = _path(root, expected)
    _require(path == root.resolve() / expected and not path.is_symlink(), "GOVERNANCE_EVIDENCE_PATH_INVALID")
    with path.open("rb") as stream:
        raw = stream.read(JSON_RECEIPT_LIMIT)
    _require(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
             "GOVERNANCE_EVIDENCE_BINDING_INVALID")
    value = json.loads(raw)
    _require(isinstance(value, dict), "GOVERNANCE_EVIDENCE_NOT_OBJECT")
    return value


def _governance_native_execution(conn: sqlite3.Connection, root: Path, terminal: Any, baseline: int,
                                 *, strict: bool) -> dict | None:
    """Execution accounting only: raw child evidence or conservative Main-event UNKNOWN."""
    start = conn.execute(
        "SELECT MAX(event_id) FROM events WHERE event_id>? AND event_id<? AND task_id=? AND run_id=? "
        "AND event_type='PROGRESS' AND agent='main' "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=? "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.action')='ATTEMPT'",
        (baseline, terminal["event_id"], terminal["task_id"], terminal["run_id"], GOVERNANCE_KIND),
    ).fetchone()[0]
    if start is None:
        return None
    for event in conn.execute(
        "SELECT * FROM events WHERE event_id>? AND event_id<? AND task_id=? AND run_id=? "
        "AND event_type IN ('BUILD_PASS','BUILD_FAIL') AND agent='main' ORDER BY event_id DESC",
        (start, terminal["event_id"], terminal["task_id"], terminal["run_id"]),
    ):
        try:
            value = json.loads(event["payload"])
            _require(isinstance(value, dict), "GOVERNANCE_EXECUTION_EVENT_INVALID")
            if value.get("process_started") is not True or value.get("execution_observed") is not True:
                continue
            build = conn.execute("SELECT * FROM builds WHERE build_id=?", (event["build_id"],)).fetchone()
            _require(build is not None and build["task_id"] == terminal["task_id"]
                     and build["run_id"] == terminal["run_id"] and bool(build["started_at"])
                     and build["state"] in {"DONE", "FAILED"}, "GOVERNANCE_EXECUTION_LEDGER_INVALID")
            prefix = ".coord/build_exit/" + event["build_id"]
            wait = _governance_bound_record(root, value.get("ordinary_lean_original_wait"), prefix + ".ordinary.wait.json")
            metadata = _governance_bound_record(root, value.get("verified_metadata"), prefix + ".metadata.json")
            # actual_process_exit_code and canonical_runner_returncode can describe
            # a supervisor. Only Main's bound raw metadata identifies the child.
            _require(metadata.get("schema") in {"BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"}
                     and metadata.get("state") == "FINISHED"
                     and metadata.get("returncode_kind") == "ACTUAL_CHILD_EXIT"
                     and type(metadata.get("child_returncode")) is int
                     and type(metadata.get("child_pid")) is int, "GOVERNANCE_CHILD_METADATA_INVALID")
            _require(wait.get("schema") == "ORDINARY_LEAN_ORIGINAL_WAIT_V3"
                     and wait.get("basis") == "ORIGINAL_CREATEPROCESS_HANDLE_WAIT"
                     and wait.get("returncode_kind") == "ACTUAL_CHILD_EXIT"
                     and type(wait.get("actual_child_exit_code")) is int
                     and wait["actual_child_exit_code"] == metadata["child_returncode"]
                     and type(wait.get("child_pid")) is int and wait["child_pid"] > 0
                     and wait["child_pid"] == metadata["child_pid"]
                     and type(wait.get("creation_filetime_100ns")) is int and wait["creation_filetime_100ns"] > 0
                     and type(wait.get("supervisor_pid")) is int
                     and wait["supervisor_pid"] == build["pid"], "GOVERNANCE_ORIGINAL_WAIT_INVALID")
            native = _governance_bound_record(root, wait.get("native_wait"), prefix + ".owned.native.wait.json")
            _require(native.get("schema") == "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1"
                     and native.get("basis") == wait["basis"] and native.get("returncode_kind") == wait["returncode_kind"]
                     and type(native.get("actual_child_exit_code")) is int
                     and native["actual_child_exit_code"] == wait["actual_child_exit_code"]
                     and type(native.get("pid")) is int and native["pid"] == wait["child_pid"]
                     and type(native.get("creation_filetime_100ns")) is int
                     and native["creation_filetime_100ns"] == wait["creation_filetime_100ns"],
                     "GOVERNANCE_NATIVE_WAIT_INVALID")
        except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
            if strict:
                raise
            return {"event_id": int(event["event_id"]), "status": "UNKNOWN",
                    "reason": (type(exc).__name__ + ":" + str(exc))[:500]}
        return {"event_id": int(event["event_id"]), "status": "VERIFIED", "reason": ""}
    return None


def prepare_governance_event(conn: sqlite3.Connection, payload: dict,
                             task_id: str, run_id: str, *, verified_performance: Any = None,
                              verified_architecture: Any = None, verified_wait: Any = None,
                             root: Path | None = None) -> dict:
    """Main cmd_event calls this after its actor guard, inside its transaction.

    No caller-provided success boolean or editable Markdown can clear counters.
    Internal acceptance arguments come only from live Main verifiers. The new
    architecture and objective-wait producers are not yet connected: omission
    refuses those actions. CLI JSON cannot provide these internal arguments.
    A future real leaf L4 consumer must add its exact verified evidence here;
    raw BUILD_PASS / TASK_DONE / test PASS are deliberately insufficient.
    """
    from datetime import datetime, timezone
    _require(payload.get("kind") == GOVERNANCE_KIND, "GOVERNANCE_KIND_REQUIRED")
    action = payload.get("action")
    allowed = {
        "INIT": {"kind", "action"}, "ATTEMPT": {"kind", "action"},
        "MAINTENANCE_EXEMPTION": {"kind", "action"},
        "REORIENT": {"kind", "action", "reason", "next_route"},
        "VERIFIED_PERFORMANCE": {"kind", "action", "acceptance_event_id"},
        "RECONCILE_ACT": {"kind", "action", "terminal_event_id"},
        "USER_DIRECTION": {"kind", "action", "authorization_event_id", "requirements_sha256"},
        "VERIFIED_ARCHITECTURE": {"kind", "action", "acceptance_event_id"},
        "EVIDENCED_WAIT": {"kind", "action", "acceptance_event_id"},
        "RECONCILE_PRECHECK_FAILURE": {"kind", "action", "build_id"},
    }
    _require(action in allowed and set(payload) == allowed[action], "GOVERNANCE_FIELDS_INVALID")
    previous_id, prior = governance_last(conn)
    state = json.loads(json.dumps(prior))
    now = datetime.now(timezone.utc).isoformat()
    if action == "RECONCILE_ACT":
        eid = payload["terminal_event_id"]
        _require(type(eid) is int and eid > 0 and root is not None, "GOVERNANCE_TERMINAL_REFERENCE_INVALID")
        source = conn.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone()
        _require(source is not None and source["task_id"] == task_id and source["run_id"] == run_id,
                 "GOVERNANCE_TERMINAL_OWNER_INVALID")
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        _require(task is not None, "GOVERNANCE_TASK_REQUIRED")
        result = governance_completed_act(conn, task, eid, root=root, strict_execution=True)
        _require(result is not None, "GOVERNANCE_NO_EXECUTED_ACT")
        local = result["state"].get("local", {})
        if local.get("focus"):
            attempts, started = _governance_attempt_history(conn, result["state"], local["focus"])
            _require(attempts >= local.get("attempts", 0) and bool(started), "GOVERNANCE_LOCAL_HISTORY_INVALID")
            local.update(attempts=attempts, started_at=started)
            result["state_sha256"] = _digest(result["state"])
        result["action"] = "ACT_RECONCILED"
        _require(len(json.dumps(result, ensure_ascii=False).encode("utf-8")) < JSON_RECEIPT_LIMIT,
                 "GOVERNANCE_RECEIPT_TOO_LARGE")
        return result
    if action == "INIT":
        _require(not previous_id, "GOVERNANCE_ALREADY_INITIALIZED")
        task = _governance_running_task(conn, task_id, run_id)
        card = json.loads(task.get("jsonl_raw") or "{}")
        _require("REQ-FPG-065" in card.get("requirement_ids", [])
                 and task.get("build_class") == "NONE", "GOVERNANCE_INIT_G5_TASK_REQUIRED")
        state = {k: 0 for k in GOVERNANCE_COUNTERS}
        state.update(maintenance_exemptions_used=1, exemption_task_id=task_id,
                     baseline_event_id=int(conn.execute("SELECT COALESCE(MAX(event_id),0) FROM events").fetchone()[0]),
                     baseline_history="UNKNOWN_BEFORE_ACTIVATION", last_done_event_id=0,
                     zero_at_reorient=0, harness_at_reorient=0,
                     local={"task_id": task_id, "run_id": run_id, "focus": task["target"],
                            "started_at": now, "attempts": 1}, sequence=1,
                     last_reorient_sequence=-1, last_progress_event_id=0)
    else:
        _require(bool(previous_id), "GOVERNANCE_NOT_INITIALIZED")
    if action == "USER_DIRECTION":
        _req066_user_direction(conn, root, payload, previous_id, state)
    elif action == "RECONCILE_PRECHECK_FAILURE":
        _reconcile_precheck_failure(conn, root, payload, state)
    elif action == "VERIFIED_ARCHITECTURE":
        _req066_architecture_progress(conn, payload, state, verified_architecture)
    elif action == "EVIDENCED_WAIT":
        _req066_wait_evidence(conn, payload, state, verified_wait)
    elif action == "MAINTENANCE_EXEMPTION":
        task = _governance_running_task(conn, task_id, run_id)
        card = json.loads(task.get("jsonl_raw") or "{}")
        _require(state["maintenance_exemptions_used"] == 0
                 and "REQ-FPG-065" in card.get("requirement_ids", [])
                 and task.get("build_class") == "NONE", "GOVERNANCE_EXEMPTION_BUDGET")
        state.update(maintenance_exemptions_used=1, exemption_task_id=task_id)
    elif action == "ATTEMPT":
        task = _governance_running_task(conn, task_id, run_id)
        attempts, started = _governance_attempt_history(conn, state, task["target"])
        state["local"] = {"task_id": task_id, "run_id": run_id, "focus": task["target"],
                          "started_at": started or now, "attempts": attempts + 1}
        state["sequence"] += 1
    elif action == "REORIENT":
        _require(governance_decision({"initialized": True, "state": state}) == "STOP_LOSS_REORIENT",
                 "GOVERNANCE_NO_REORIENT_TRIGGER")
        _require(state["sequence"] > state["last_reorient_sequence"], "GOVERNANCE_REORIENT_REPLAY")
        for name in ("reason", "next_route"):
            _require(isinstance(payload[name], str) and 0 < len(payload[name].strip()) <= 1000,
                     "GOVERNANCE_REORIENT_TEXT_REQUIRED")
        _require(payload["next_route"] != state.get("last_route"), "GOVERNANCE_ROUTE_UNCHANGED")
        state["consecutive_reorient_triggers"] += 1
        state.update(zero_at_reorient=state["consecutive_zero_science_acts"],
                     harness_at_reorient=state["consecutive_harness_only_acts"],
                     last_reorient_sequence=state["sequence"], last_route=payload["next_route"], local={})
    elif action == "VERIFIED_PERFORMANCE":
        eid = payload["acceptance_event_id"]
        _require(type(eid) is int and eid > max(state["baseline_event_id"], state["last_progress_event_id"],
                                              state.get("last_performance_event_id", 0)),
                 "GOVERNANCE_PROGRESS_OLD_OR_REPLAYED")
        _require(isinstance(verified_performance, dict) and verified_performance.get("event_id") == eid,
                 "GOVERNANCE_REAL_ACCEPTANCE_REQUIRED")
        event = conn.execute("SELECT event_type,agent,payload FROM events WHERE event_id=?", (eid,)).fetchone()
        _require(event is not None and event[0] == "PERF_ACCEPTED" and event[1] == "main"
                 and json.loads(event[2]).get("evidence_sha256") == verified_performance.get("evidence_sha256")
                 and isinstance(verified_performance.get("evidence_sha256"), str)
                 and len(verified_performance["evidence_sha256"]) == 64,
                 "GOVERNANCE_ACCEPTANCE_BINDING_INVALID")
        if _req067_authorized(state):
            state["last_performance_event_id"] = eid
        else:
            state.update({k: 0 for k in GOVERNANCE_COUNTERS})
            state.update(zero_at_reorient=0, harness_at_reorient=0, local={}, exemption_task_id="",
                         last_progress_event_id=eid, last_reorient_sequence=-1)
    return _governance_receipt(previous_id, state, action,
                               **{k: v for k, v in payload.items() if k not in {"kind", "action"}})


def _completed_architecture_progress(conn: sqlite3.Connection, state: dict, terminal: Any) -> dict:
    """Retain credit already verified by Main for this task/run's first DONE.

    The consumed Main receipt is the authority; do not rerun its measurement.
    Similar labels, later consumption and another act's evidence earn no credit.
    """
    run_id = terminal["run_id"]
    if (not _req066_authorized(state) or terminal["event_type"] != "TASK_DONE"
            or not isinstance(run_id, str) or not run_id.strip()):
        return {}
    task_id, done_id = terminal["task_id"], terminal["event_id"]
    if conn.execute(
        "SELECT 1 FROM events WHERE task_id=? AND run_id=? AND event_type='TASK_DONE' "
        "AND event_id<? LIMIT 1", (task_id, run_id, done_id),
    ).fetchone() is not None:
        return {}
    document = "CASE WHEN json_valid(payload) THEN payload ELSE '{}' END"
    consumed = conn.execute(
        "SELECT event_id,payload FROM events WHERE event_type='PROGRESS' AND agent='main' "
        "AND task_id=? AND run_id=? AND event_id>? AND event_id<? "
        "AND json_extract(" + document + ",'$.kind')=? "
        "AND json_extract(" + document + ",'$.action')='VERIFIED_ARCHITECTURE' "
        "ORDER BY (json_extract(" + document + ",'$.state.last_architecture_milestone')="
        "'MAIN_BOTTLENECK_ACCELERATION') DESC,event_id DESC LIMIT 1",
        (task_id, run_id, state["authorization_event_id"], done_id, GOVERNANCE_KIND),
    ).fetchone()
    if consumed is None:
        return {}
    try:
        receipt = json.loads(consumed["payload"])
        accepted_state = receipt["state"]
        eid = receipt["acceptance_event_id"]
        milestone = accepted_state["last_architecture_milestone"]
        if (receipt.get("validated_by") != GOVERNANCE_VALIDATOR
                or not _req066_authorized(accepted_state)
                or accepted_state["authorization_event_id"] != state["authorization_event_id"]
                or _digest(accepted_state) != receipt.get("state_sha256")
                or type(eid) is not int
                or not state["authorization_event_id"] < eid < consumed["event_id"]
                or eid > state.get("last_architecture_progress_event_id", 0)
                or accepted_state.get("last_architecture_progress_event_id") != eid
                or milestone not in {"P2_BOUNDARY_REDUCTION", "MAIN_BOTTLENECK_ACCELERATION"}):
            return {}
        accepted = conn.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone()
        if (accepted is None or accepted["event_type"] != "PROGRESS" or accepted["agent"] != "main"
                or accepted["task_id"] != task_id or accepted["run_id"] != run_id):
            return {}
        value = json.loads(accepted["payload"])
        digest = value.get("evidence_sha256")
        if (value.get("kind") != "ARC_ARCHITECTURE_ACCEPTANCE_V1"
                or value.get("milestone") != milestone or not isinstance(digest, str)
                or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
            return {}
    except (ValueError, TypeError, KeyError, AttributeError):
        return {}
    return {"architecture_acceptance_event_id": eid,
            "architecture_governance_event_id": consumed["event_id"],
            "architecture_milestone": milestone}


def _completed_science_progress(conn, root, state, row, terminal):
    """Consume the existing real L4 closeout, never a raw DONE or claimed PASS.

    Rebinding uses the existing small committed-receipt consumer. It does not
    rerun the Lean kernel, the dependency closure or L4 acceptance producer.
    """
    if not _req067_authorized(state) or terminal["event_type"] != "TASK_DONE":
        return None
    payload = json.loads(terminal["payload"])
    claimed = payload.get("math_review_committed_l4") if isinstance(payload, dict) else None
    if claimed is None:
        return None
    _require(isinstance(claimed, dict) and claimed.get("schema") == "CURRENT_MATH_REVIEW_COMMITTED_L4_V1",
             "SCIENCE_COMMITTED_L4_REQUIRED")
    _require(terminal["run_id"] == row["owner_run_id"] and bool(terminal["run_id"]),
             "SCIENCE_EXACT_REVIEW_RUN")
    import math_review_intake
    actual = math_review_intake.validate_finish(root or Path(__file__).resolve().parents[2], conn, row)
    _require(actual is not None and actual == claimed, "SCIENCE_REAL_L4_BINDING_INVALID")
    _require(actual["reviewer_task_id"] == row["task_id"]
             and actual["reviewer_run_id"] == terminal["run_id"], "SCIENCE_EXACT_REVIEW_RUN")
    prior_credit = conn.execute(
        "SELECT 1 FROM events WHERE event_type='PROGRESS' AND agent='main' "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=? "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.scientific_progress_verified')=1 "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.math_review_committed_l4.asset_id')=? "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.math_review_committed_l4.snapshot_sha256')=? LIMIT 1",
        (GOVERNANCE_KIND, actual["asset_id"], actual["snapshot_sha256"]),
    ).fetchone()
    _require(prior_credit is None, "SCIENCE_ACCEPTANCE_REPLAY")
    return actual


def governance_completed_act(conn: sqlite3.Connection, row: Any, done_event_id: int,
                             *, root: Path | None = None, strict_execution: bool = False) -> dict | None:
    """Account a real finished act, including an executed attempt closed BLOCKED.

    Historical completions before activation are not rewritten or counted.
    Queue-only cancellation is preparation, not a separate act. Neither genuine
    TASK_DONE nor native execution grants verified science or performance gain.
    """
    previous_id, prior = governance_last(conn)
    if not previous_id:
        return None
    state = json.loads(json.dumps(prior))
    _require(type(done_event_id) is int and done_event_id > max(state["baseline_event_id"], state["last_progress_event_id"]),
             "GOVERNANCE_ACT_BEFORE_BASELINE_OR_PROGRESS")
    accounted = conn.execute(
        "SELECT 1 FROM events WHERE event_id>? AND event_type='PROGRESS' AND agent='main' "
        "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=? "
        "AND (json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.task_done_event_id')=? "
        "OR json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.terminal_event_id')=?) LIMIT 1",
        (state["baseline_event_id"], GOVERNANCE_KIND, done_event_id, done_event_id),
    ).fetchone()
    _require(accounted is None, "GOVERNANCE_ACT_REPLAY")
    event = conn.execute("SELECT * FROM events WHERE event_id=?", (done_event_id,)).fetchone()
    _require(event is not None and event["task_id"] == row["task_id"], "GOVERNANCE_DONE_BINDING")
    evidence = {}
    if event["event_type"] == "TASK_DONE":
        state["last_done_event_id"] = max(state["last_done_event_id"], done_event_id)
        evidence["task_done_event_id"] = done_event_id
    else:
        terminal = json.loads(event["payload"])
        _require(event["event_type"] == "PROGRESS" and isinstance(terminal, dict) and terminal.get("state") == "BLOCKED"
                 and root is not None, "GOVERNANCE_TERMINAL_INVALID")
        execution = _governance_native_execution(conn, root, event, state["baseline_event_id"], strict=strict_execution)
        if execution is None:
            return None
        executed = execution["event_id"]
        duplicate = conn.execute(
            "SELECT 1 FROM events WHERE event_id>? AND event_type='PROGRESS' AND agent='main' "
            "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=? "
            "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.execution_event_id')=? LIMIT 1",
            (state["baseline_event_id"], GOVERNANCE_KIND, executed),
        ).fetchone()
        _require(duplicate is None, "GOVERNANCE_EXECUTION_ALREADY_ACCOUNTED")
        evidence.update(terminal_event_id=done_event_id, execution_event_id=executed, terminal_state="BLOCKED",
                        execution_evidence_status=execution["status"], evidence_error=execution["reason"],
                        accounting_basis=("BOUND_ORIGINAL_CHILD_EVIDENCE" if execution["status"] == "VERIFIED"
                                          else "MAIN_EXECUTION_EVENT_ONLY_CONSERVATIVE"))
        state["last_act_accounting"] = {"terminal_event_id": done_event_id, "execution_event_id": executed,
            "execution_evidence_status": execution["status"], "scientific_progress_verified": False,
            "review_note": ("Retain UNKNOWN execution evidence; no scientific credit or reset."
                            if execution["status"] == "UNKNOWN" else "Bound original child evidence; no scientific credit.")}
    state["sequence"] += 1
    exempt = row["task_id"] == state.get("exemption_task_id")
    science = _completed_science_progress(conn, root, state, row, event)
    if science is not None:
        state.update({key: 0 for key in GOVERNANCE_COUNTERS})
        state.update(zero_at_reorient=0, harness_at_reorient=0, local={}, exemption_task_id="",
                     last_progress_event_id=done_event_id, last_reorient_sequence=-1)
        state.pop("objective_wait", None)
        return _governance_receipt(previous_id, state, "ACT_COMPLETED", task_id=row["task_id"],
            **evidence, exemption_used=False, scientific_progress_verified=True,
            scientific_evidence_status="VERIFIED", math_review_committed_l4=science)
    architecture = ({} if exempt or _req067_authorized(state)
                    else _completed_architecture_progress(conn, state, event))
    evidence.update(architecture)
    milestone = architecture.get("architecture_milestone")
    if not exempt and milestone != "MAIN_BOTTLENECK_ACCELERATION":
        state["consecutive_zero_science_acts"] += 1
        harness_only = not milestone and str(row["target"]).startswith(("tools/", "harness/", "docs/"))
        if harness_only:
            state["consecutive_harness_only_acts"] += 1
        # A late repair counts toward its original period, not a new failed route.
        reoriented_later = conn.execute(
            "SELECT 1 FROM events WHERE event_id>? AND event_id<=? AND event_type='PROGRESS' AND agent='main' "
            "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.kind')=? "
            "AND json_extract(CASE WHEN json_valid(payload) THEN payload ELSE '{}' END,'$.action')='REORIENT' LIMIT 1",
            (done_event_id, previous_id, GOVERNANCE_KIND),
        ).fetchone()
        if milestone == "P2_BOUNDARY_REDUCTION":
            # Count unpaid science honestly without spending a stagnation slot.
            # Preserve any intervening unrelated act's existing counter delta.
            state["zero_at_reorient"] += 1
        elif reoriented_later:
            state["zero_at_reorient"] += 1
            state["harness_at_reorient"] += int(harness_only)
    if state.get("local", {}).get("task_id") == row["task_id"]:
        state["local"] = {}
    return _governance_receipt(previous_id, state, "ACT_COMPLETED", task_id=row["task_id"],
                               **evidence, exemption_used=exempt,
                               scientific_progress_verified=False)
