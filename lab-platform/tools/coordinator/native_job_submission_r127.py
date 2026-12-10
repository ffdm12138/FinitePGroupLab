"""Observe an R126 sample for Main. No connected durable submit transport is installed."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import hashlib
import json
import os
import math
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
SESSION = ROOT / "work/session/R12-20261119"
BRIDGE = SESSION / "r127-native-host-bridge"
KIT = SESSION / "r126-native-owner-consumer"
sys.path.insert(0, str(BRIDGE))
from local_native_bridge_r127 import DEFAULT, SCHEMA, SEAL, folder
from inspect_native_result_r127 import live_win32
from scoped_paid_windows_change_bindings_r12 import WindowsFile

NO_TRANSPORT = "NO_CONNECTED_DURABLE_WINDOWS_SUBMIT_INTERFACE"
SIDECARS = ("host-start.json", "host-owner.json", "host-wait.json", "host-error.json", "result.json")
RAW = ("intent.json", "dispatch.json", "outer-wait.json", "worker-start.json",
       "original-wait.json", "job-receipt.json", "pair_large07.json", "stack-samples.json")
BUILDS = ["B-20261120T185147Z-64a5cfc4", "B-20261121T052856Z-e725b9f8", "B-20261120T210831Z-54669287"]
MAP = {"files": 56118, "bytes": 8515258680,
       "pinned_core_files": 12592, "pinned_runtime_libraries": 9,
       "sha256": "8ba641d6858210d9ee5d7d8ee6f1ad2ff0550b70a600c703510ec1d36c61563b"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def identity(record):
    values = (record["pid"], record["creation"])
    require(all(type(n) is int and n > 0 for n in values), "INVALID_PID_CREATION")
    return values


def clean_wait(receipt, expected):
    return (all(type(receipt[k]) is int and receipt[k] == 0
                for k in ("original_wait", "win32_exit", "wait_object"))
            and identity(receipt["native"]) == identity(expected))


def terminal(task, context, sidecars, read_raw):
    start, owner, wait, result = (sidecars[k] for k in
                                   ("host-start.json", "host-owner.json", "host-wait.json", "result.json"))
    grant = context["grant"]
    require(all(r["schema"] == SCHEMA for r in (start, owner, wait)), "BRIDGE_SCHEMA")
    require(start["task"] == task and all(start[k] == grant[k] for k in ("run", "worker", "slot", "outbox")),
            "START_AUTHORITY_MISMATCH")
    host = identity(start["host"])
    require(host == identity(owner["host"]) == identity(wait["host"]), "BRIDGE_HOST_CHANGED")
    require(identity(owner["owner"]) == identity(wait["owner"]), "BOOTSTRAP_OWNER_CHANGED")
    require(type(wait["native_bootstrap_exit"]) is int and wait["native_bootstrap_exit"] == 0
            and wait["result_present"] is True, "BOOTSTRAP_EXIT")
    require(result["schema"] == "R126_LOCAL_NATIVE_RESULT_V1" and result["source"] == SEAL
            and type(result["supervisor_exit"]) is int and result["supervisor_exit"] == 0
            and result["perf_accepted"] is False, "R126_RESULT")
    require(result["grant"] == grant, "RESULT_GRANT")
    # Hash and parse the same bytes under a retained, deny-write/delete Windows handle.
    raw = {}
    for name in RAW:
        data = read_raw(name)
        ref = result["raw_artifacts"][name]
        require(ref["path"] == grant["folder"] + "native/" + name and type(ref["bytes"]) is int
                and len(data) == ref["bytes"] and hashlib.sha256(data).hexdigest() == ref["sha256"],
                "RAW_REFERENCE_MISMATCH:" + name)
        raw[name] = json.loads(data)
    require(raw["intent.json"]["grant"] == grant and raw["intent.json"]["inputs"]["seal"] == SEAL
            and raw["intent.json"]["inputs"]["ids"] == BUILDS and raw["intent.json"]["inputs"]["original_map"] == MAP, "INTENT_BINDING")
    dispatch, worker = raw["dispatch.json"], raw["worker-start.json"]
    require(identity(dispatch["outer"]) == identity(owner["owner"])
            and identity(worker["owner"]) == identity(dispatch["supervisor"]), "PROCESS_CHAIN")
    require(clean_wait(raw["outer-wait.json"], dispatch["supervisor"])
            and clean_wait(raw["original-wait.json"], worker["worker"]), "ORIGINAL_WAIT")
    job = raw["job-receipt.json"]
    require(job["raw_exit"] == raw["original-wait.json"] and job["stop_reason"] is None
            and job["descendants_empty"] is True
            and job["members_before_release"] == [dispatch["supervisor"]["pid"]], "DESCENDANT_DRAIN")
    require(job["minimum_physical"] >= 3 << 30 and job["minimum_commit_headroom"] >= 4 << 30,
            "RESOURCE_RESERVE")
    pair = raw["pair_large07.json"]
    require(pair["schema"] == "BOUNDED_SHARED_PAID_ARCHIVED_MAP_OBSERVATION_V1" and pair["mode"] == "ARCHIVED_ONLY"
            and [row["id"] for row in pair["originals"]] == BUILDS and type(pair["rc"]) is int and pair["rc"] == 0 and
            [x["phase"] for x in pair["phases"]] == ["prepare", "finish", "formal_consumer"]
            and all(x["canonical"] == MAP and x["bid"] == BUILDS[0] for x in pair["phases"]), "PAIR_PHASES")
    profile = raw["stack-samples.json"]
    require(isinstance(profile, dict) and type(profile["ticks"]) is int and profile["ticks"] > 0
            and isinstance(profile["stacks"], list) and isinstance(profile["threads"], list)
            and isinstance(profile["misses"], dict) and math.isfinite(profile["observer_thread_cpu_s"]),
            "STACK_OBSERVATION_SHAPE")
    return "MATCHED_WAIT_CHAIN_PENDING_INDEPENDENT_MAIN_REVIEW"


def decide(task, context, directory_present, sidecars, read_raw, live):
    state = context.get("state")
    if context["aliases"]:
        return "OUTPUT_SUFFIX_USED_BY_ANOTHER_TASK"
    if state is None:
        return "ORPHAN_OUTPUT_NEEDS_MAIN_REVIEW" if directory_present else "NOT_SUBMITTED_NO_NATIVE_JOB"
    if not directory_present:
        return "EXISTING_MAIN_TASK_NEEDS_RECONCILIATION"
    if "host-error.json" in sidecars:
        return "NATIVE_FAIL_CLOSED_NEEDS_MAIN_REVIEW"
    if not context.get("grant"):
        return "UNVERIFIED_ATTEMPT_OR_ACK"
    start = sidecars.get("host-start.json")
    if not start or start.get("schema") != SCHEMA or start.get("task") != task:
        return "UNBOUND_HOST_START"
    if "result.json" in sidecars and "host-wait.json" not in sidecars:
        return "WAITING_FOR_ORIGINAL_HOST_WAIT"
    if "host-wait.json" in sidecars:
        return terminal(task, context, sidecars, read_raw)
    grant = context["grant"]
    require(all(start[k] == grant[k] for k in ("run", "worker", "slot", "outbox")), "START_AUTHORITY_MISMATCH")
    owner = sidecars.get("host-owner.json")
    if owner:
        require(owner["schema"] == SCHEMA and identity(owner["host"]) == identity(start["host"]), "OWNER_HOST_MISMATCH")
    identity(start["host"])
    if context["current"] and live(start["host"]) is True:
        return "HOST_OBSERVED_PENDING_RESOURCE_AND_JOB_CHECK"
    return "NATIVE_HOST_LIVENESS_OR_GRANT_UNVERIFIED"


def main_state(db, task, home):
    suffix = task.split("-LOCAL-", 1)[1]
    pattern = "TASK-FRONTIER-????????-R122-P02-R126-LARGE02-LOCAL-" + suffix
    aliases = [r[0] for r in db.execute("SELECT task_id FROM tasks WHERE task_id GLOB ? AND task_id<>?",
                                          (pattern, task))]
    row = db.execute("SELECT state, owner_run_id, owner_role, expected_artifact FROM tasks WHERE task_id=?", (task,)).fetchone()
    state = {"aliases": aliases, "state": row["state"] if row else None, "grant": None, "current": False}
    if row is None:
        return state
    base = home.relative_to(ROOT).as_posix() + "/"
    require(row["expected_artifact"] == base + "result.json", "OUTPUT_SCOPE")
    sql = """SELECT l.run_id,l.worker_id,l.lease_id,l.attempt_id,l.fencing_generation,l.state AS lease_state,
             l.expires_at,l.invalidated_at,o.outbox_id,o.slot_id,s.holder,s.state AS slot_state
             FROM worker_leases l JOIN spawn_outbox o ON o.task_id=l.task_id AND o.attempt_id=l.attempt_id
             AND o.host_actor_id=l.worker_id AND o.state='ACKED'
             LEFT JOIN agent_slots s ON s.slot_id=o.slot_id AND s.task_id=l.task_id WHERE l.task_id=?"""
    fence = db.execute("SELECT current_attempt_id,fencing_generation FROM task_fencing WHERE task_id=?", (task,)).fetchone()
    attempts = [x for x in db.execute(sql, (task,))
                if (x["attempt_id"], x["fencing_generation"]) ==
                (tuple(fence) if fence else ("ATTEMPT-" + x["run_id"], 0))]
    if len(attempts) != 1:
        return state
    x = attempts[0]
    state["grant"] = dict(task=task, run=x["run_id"], worker=x["worker_id"], folder=base,
                          lease=x["lease_id"], attempt=x["attempt_id"], generation=x["fencing_generation"],
                          outbox=x["outbox_id"], slot=x["slot_id"])
    held = [x[0] for x in db.execute(
        "SELECT path FROM leases WHERE task_id=? AND run_id=? AND exclusive=1", (task, x["run_id"]))]
    state["current"] = (row["owner_role"] == "CHILD_WORKER" and not x["invalidated_at"]
                        and held == ["work/resume/" + task + ".md"] and row["state"] == "RUNNING" and row["owner_run_id"] == x["run_id"]
                        and x["lease_state"] == "ACTIVE" and x["slot_state"] == "HELD" and x["holder"] == x["worker_id"]
                        and datetime.fromisoformat(x["expires_at"]) > datetime.now(timezone.utc))
    return state


def observe(task=DEFAULT):
    result = dict(task=task, durable_submit_interface=None, submit_authorized=False, perf_accepted=False)
    try:
        home = folder(task)
        require(Path.cwd().resolve() == ROOT and home.resolve() == home, "PROJECT_PATH")
        with closing(sqlite3.connect((ROOT/".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)) as db, ExitStack() as handles:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            context = main_state(db, task, home)
            api = WindowsFile()

            def capture(path):
                _, stream = handles.enter_context(api.guarded(path))
                # Interactive status reads only bounded receipt documents. A larger document
                # remains available to independent Main review through a streaming reader.
                size = os.fstat(stream.fileno()).st_size
                if size > 8 * 1024 * 1024:
                    raise ValueError("RECEIPT_EXCEEDS_INTERACTIVE_READ_BUDGET")
                return stream.read(size)

            # Distinguish true absence from access denial, including an empty or partial output tree.
            try:
                home.stat()
                exists = True
            except FileNotFoundError:
                exists = False
            records = {}
            if exists and context["state"] is not None and not context["aliases"]:
                for name in SIDECARS:
                    try:
                        data = capture(home/name)
                    except FileNotFoundError:
                        continue
                    value = json.loads(data)
                    require(isinstance(value, dict), "INVALID_SIDECAR:" + name)
                    records[name] = value
            result.update(main_task_state=context["state"], same_suffix_other_tasks=context["aliases"],
                          output_present=exists, sidecars=sorted(records))
            result["classification"] = decide(task, context, exists, records,
                                               lambda name: capture(home/"native"/name), live_win32)
    except (OSError, sqlite3.Error, ValueError, KeyError, IndexError, TypeError, AttributeError, RuntimeError) as exc:
        result.update(classification="INCONSISTENT_OR_UNREADABLE_EVIDENCE", reason=str(exc))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "submit"))
    parser.add_argument("--task", default=DEFAULT)
    args = parser.parse_args(argv)
    report = observe(args.task)
    if args.action == "submit":
        report["refusal"] = NO_TRANSPORT
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.action == "submit":
        return 78
    return 2 if report["classification"] == "INCONSISTENT_OR_UNREADABLE_EVIDENCE" else 0


if __name__ == "__main__":
    sys.exit(main())
