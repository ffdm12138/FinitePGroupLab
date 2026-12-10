#!/usr/bin/env python3
"""Read-only Main turn-exit gate for finite p-groups (REQ-FPG-043).

This is an *end-of-turn decision*, not a cloud wakeup, worker scheduler,
lease manager, proof checker or completion certificate. Never claims tasks.
It combines the canonical read-only resume audit with Main's own plan/
claim-preflight preview. When a legal successor exists, a voluntary Main
"all done" exit is forbidden: execute the next authorized ACT first.

IMPORTANT: A host cancellation, quota/turn limit, or disconnected model can
still stop the cloud session. This gate supplies an accurate restart target,
not a fictional host capability.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

import research_continuity
from typing import Any

from resume_readiness import inspect, P02_DIRECTION, ResumeAuditError, STAGE_B

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "FPG_MAIN_TURN_EXIT_GATE_V2"
ARC_CONTRACT = "ARC-HARNESS-SPEC V4.4"
# These commands are a contract for the authorized Main, not an autonomous
# scheduler, a remote model wakeup or authorization from this read-only gate.
# The work-specific admission card must be derived from independently checked
# evidence and verified against current stage/write-set/lease constraints.
OFFICIAL_SUCCESSOR_PROTOCOL = (
    "IDENTIFY: inspect current performance debt and independently actionable paths; reject duplicate DONE or blocked work.",
    "DRAFT: write exactly one bounded evidence-backed Stage-B P02 performance-maintenance card and operations JSON [{op:CREATE_FOLLOWUP_TASK,record:...}] under an authorized work/ scope.",
    "PREFLIGHT: confirm no conflicting live owner, exact read/write sets, stage, resource and task-id identity; never manufacture a lease.",
    "ADMIT: coord.py transaction --actor main create --transaction-id TX-... --task-id TASK-... --expected-writes [docs/dispatch/tasks.jsonl] --operations-file work/...json",
    "VERIFY: coord.py transaction --actor main validate --transaction-id TX-...",
    "COMMIT: coord.py transaction --actor main apply --transaction-id TX-...",
    "DISPATCHABLE: coord.py sync --actor main; coord.py plan; require CLAIM_PREFLIGHT_OK for the exact new task.",
    "ACT: coord.py claim/start with real owner/run/attempt, then execute/verify/settle and recheck the Main gate.",
    "WAIT EVIDENCE: ordinary engineering choices and empty queues require autonomous continuation; only a Main-verified objective blocker authorized by the current user policy may justify a user wait.",
)

# Both protocols use the same official admission and claim commands.
SCIENCE_SUCCESSOR_PROTOCOL = (
    "Identify an unresolved original P02 proof obligation and check prior evidence for duplication.",
    "Draft a scoped research or minimal Lean card and CREATE_FOLLOWUP_TASK operation bound to its registered proof route and source hashes.",
    *OFFICIAL_SUCCESSOR_PROTOCOL[2:-1],
    "Record exact blockers, then autonomously test independent P02 routes; counts or route labels alone never justify a user wait.",
)

REQUIRED_PLAN_KEYS = frozenset({
    "ACTIVE_STAGE", "PERFORMANCE_GATE", "GLOBAL_CLAIMABLE_READY_SHOWN",
    "FRONTIER_ACTIONABLE", "ACTIONABILITY_REASON", "SELECTED_FRONTIER",
    "NEXT_REPRESENTATION",
})


class TurnGateError(ValueError):
    pass


# Aliases preserve interpretation of old callers, not the unsafe old rc0 gate.
LEGACY_DECISION_ALIASES = {
    "FAIL_CLOSED_RECHECK": "FAIL_CLOSED_STATE_CONFLICT",
    "RECONCILE_REQUIRED": "MONITOR_OR_RECOVER",
    "HANDOFF_GAP_BEFORE_CLOSEOUT": "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER",
    "WAIT_EXTERNAL_NOT_COMPLETE": "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER",
}
FINAL_EXIT_CODES = {
    "CONTINUE_REQUIRED": 10,
    "CONTINUE_ISOLATED_SCIENCE_REQUIRED": 10,
    "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER": 10,
    "MONITOR_OR_RECOVER": 20,
    "FAIL_CLOSED_STATE_CONFLICT": 30,
    "STOP_LOSS_REORIENT": 10,
    "WAIT_USER_DECISION": 15,
}
# No real verifier for these terminal decisions is wired into this module yet.
# Never accept caller-provided booleans, DONE counts, or an invented producer.
UNIMPLEMENTED_EXIT_DECISIONS = frozenset({
    "ALLOW_EXIT_WAIT_EXTERNAL", "ALLOW_EXIT_GLOBAL_COMPLETE",
})
SNAPSHOT_KEYS = (
    "main_last_event", "task_counts", "active_stage", "performance_gate",
    "p02_research_first", "ready_preview_not_claimability", "ready_task_metadata",
    "inflight_snapshot_schema", "authority_snapshot_complete", "authority_schema_missing", "authority_conflicts",
    "inflight_tasks", "active_lease_audit", "outstanding_builds",
    "governance", "build_state_counts", "inactive_admission_builds",
    "outstanding_build_scan_complete", "valid_lease_count_not_cloud_agents",
    "stale_running_task_ids", "expired_active_lease_task_ids", "resource_lock",
)


def normalize_decision(result: dict[str, Any]) -> dict[str, Any]:
    """One conservative CLI boundary for modern decisions and explicit aliases."""
    result = dict(result)
    raw = str(result.get("decision") or "")
    decision = LEGACY_DECISION_ALIASES.get(raw, raw)
    if decision in {"STOP_LOSS_REORIENT", "WAIT_USER_DECISION"}:
        observation = result.get("governance", {})
        if (observation.get("authority") != "MAIN_EVENT_LOG"
                or type(observation.get("event_id")) is not int
                or observation["event_id"] <= 0
                or research_continuity.governance_decision(observation) != decision):
            decision = "FAIL_CLOSED_STATE_CONFLICT"
            result["reason"] = "Unverified governance decision; only live Main events can justify reorientation."
    if decision not in FINAL_EXIT_CODES:
        result.update(
            unrecognized_or_unverified_decision=raw,
            reason=("Terminal acceptance producer is not implemented."
                    if raw in UNIMPLEMENTED_EXIT_DECISIONS else "Unknown gate decision."),
            next_action="Read-only recheck of official authority; do not dispatch or exit as complete.",
        )
        decision = "FAIL_CLOSED_STATE_CONFLICT"
    legacy = result.get("legacy_decision") or {
        "FAIL_CLOSED_STATE_CONFLICT": "FAIL_CLOSED_RECHECK",
        "CONTINUE_ISOLATED_SCIENCE_REQUIRED": "CONTINUE_REQUIRED",
    }.get(decision, raw)
    if decision == "FAIL_CLOSED_STATE_CONFLICT":
        legacy = "FAIL_CLOSED_RECHECK"
    result.update(
        schema=SCHEMA, arc_contract=ARC_CONTRACT, decision=decision,
        legacy_decision=legacy, gate_final_exit_code=FINAL_EXIT_CODES[decision],
        voluntary_main_exit_forbidden=(decision != "WAIT_USER_DECISION"
            or bool(result.get("native_or_owner_monitor_required") or result.get("recovery_required"))),
        exit_acceptance_producers_implemented=False,
        gate_does_not_authorize_claim_or_native_launch=True,
    )
    return result


def parse_plan(output: str) -> dict[str, str]:
    """Accept the coordinator's KEY=VALUE status, not arbitrary prose."""
    data: dict[str, str] = {}
    for raw in output.splitlines():
        if not raw.strip():
            continue
        if "=" not in raw:
            raise TurnGateError("UNPARSEABLE_MAIN_PLAN")
        key, value = raw.split("=", 1)
        if not key or key in data:
            raise TurnGateError("AMBIGUOUS_MAIN_PLAN")
        data[key] = value
    if not REQUIRED_PLAN_KEYS.issubset(data):
        raise TurnGateError("MISSING_MAIN_PLAN_KEYS:" + ",".join(sorted(REQUIRED_PLAN_KEYS - data.keys())))
    try:
        if int(data["GLOBAL_CLAIMABLE_READY_SHOWN"]) < 0:
            raise ValueError
    except ValueError as exc:
        raise TurnGateError("INVALID_MAIN_READY_COUNT") from exc
    if data["FRONTIER_ACTIONABLE"] not in {"TRUE", "FALSE"}:
        raise TurnGateError("INVALID_ACTIONABILITY")
    return data


def read_main_plan(root: Path, timeout: int = 40) -> dict[str, str]:
    # Existing coord.py plan is the official *read-only* claim-preflight
    # selection. Never call claim/start here; only Main holds that authority.
    command = [
        sys.executable, "-B", "-X", "utf8",
        str(root / "tools" / "coordinator" / "coord.py"), "plan",
    ]
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        result = subprocess.run(
            command, cwd=root, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, **kwargs,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TurnGateError("MAIN_PLAN_EXECUTION_FAILED:" + type(exc).__name__) from exc
    if result.returncode:
        raise TurnGateError("MAIN_PLAN_RETURNED_NONZERO:" + str(result.returncode) +
                            ":" + result.stderr.strip()[:180])
    return parse_plan(result.stdout)


def _assessment_outcome(meta: dict[str, Any], code: str, explanation: str, next_action: str,
            legacy_decision: str = "") -> dict[str, Any]:
    result = dict(meta, decision=code, reason=explanation, next_action=next_action)
    if legacy_decision:
        result["legacy_decision"] = legacy_decision
    if code in {"CONTINUE_REQUIRED", "CONTINUE_ISOLATED_SCIENCE_REQUIRED"}:
        result["continuation_path"] = "CLAIM_ALREADY_ADMITTED"
        result["handoff_required"] = True
    elif code == "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER":
        if meta["p02_research_first"]:
            result["continuation_path"] = "ADMIT_EVIDENCE_BACKED_P02_TASK"
            result["official_main_successor_protocol"] = list(SCIENCE_SUCCESSOR_PROTOCOL)
        elif str(meta["performance_gate"]).endswith("PERF_UNPAID"):
            result["continuation_path"] = "ADMIT_EVIDENCE_BACKED_PERF_TASK"
            result["official_main_successor_protocol"] = list(OFFICIAL_SUCCESSOR_PROTOCOL)
        else:
            result["continuation_path"] = "VERIFY_EXIT_AUTHORITY_OR_CURRENT_STAGE_SUCCESSOR"
        result["handoff_required"] = True
    return normalize_decision(result)


def assess(report: dict[str, Any], plan: dict[str, str]) -> dict[str, Any]:
    """Pure conservative decision; official preflight still grants no lease."""
    event = report.get("main_last_event", {})
    inflight = report.get("inflight_tasks", [])
    raw_outstanding = report.get("outstanding_builds", [])
    governance = report.get("governance", {})
    reconciled = set()
    if (governance.get("authority") == "MAIN_EVENT_LOG" and governance.get("initialized") is True
            and type(governance.get("event_id")) is int and governance["event_id"] > 0):
        for receipt in governance.get("reconciled_precheck_failures", []):
            snapshot = receipt.get("build_snapshot", {})
            if (receipt.get("schema") == "REQ067_PRECHECK_FAILURE_DISPOSITION_V1"
                    and receipt.get("build_id") in research_continuity._REQ067_PRECHECKS
                    and set(snapshot) == set(research_continuity._PRECHECK_SNAPSHOT_FIELDS)
                    and receipt.get("build_row_unchanged") is True
                    and receipt.get("actual_supervisor_exit_code") == 2
                    and receipt.get("exit_code_source") == "SUPERVISOR_PRELAUNCH_NO_CHILD"
                    and receipt.get("actual_child_exit_code") is None
                    and receipt.get("mathematical_pass") is False
                    and any(all(item.get(key) == value for key, value in snapshot.items())
                            for item in raw_outstanding)
                    and snapshot.get("build_id") == receipt.get("build_id")):
                reconciled.add(receipt["build_id"])
    outstanding = [item for item in raw_outstanding if item["build_id"] not in reconciled]
    leases = report.get("active_lease_audit", [])
    lock = report.get("resource_lock", {})
    unleased = [row["task_id"] for row in inflight
                if row.get("classification") == "STALE_OR_UNLEASED_TASK"]
    recovery_required = bool(
        unleased or any(row.get("classification") != "OWNER_LEASE_CURRENT" for row in leases)
        or any(not row.get("owner_lease_current") for row in outstanding)
        or lock.get("present")
    )
    monitor_required = bool(
        any(row.get("classification") in {"OWNER_LEASE_CURRENT", "LEGACY_ZERO_FENCE_OWNER_MATCH_UNVERIFIED", "MAIN_INLINE_OWNER_CURRENT"}
            for row in inflight)
        or any(row.get("native_activity_recorded") for row in outstanding)
        or lock.get("present")
    )
    metadata = {str(row["task_id"]): row for row in report.get("ready_task_metadata", [])}
    selected = plan["SELECTED_FRONTIER"].strip()
    meta: dict[str, Any] = {
        "schema": SCHEMA, "read_only": True, "production_writes": 0,
        "governance": report.get("governance", {}),
        "main_last_event": event,
        "active_stage": report.get("active_stage", ""),
        "performance_gate": report.get("performance_gate", ""),
        "p02_research_first": report.get("p02_research_first") is True,
        "ready_preview_only": int(report.get("ready_in_stage_preview_only", 0)),
        "claimable_ready": int(plan["GLOBAL_CLAIMABLE_READY_SHOWN"]),
        "selected_task_id": selected,
        "selected_task_lane": metadata.get(selected, {}).get("lane", ""),
        "recovery_required": recovery_required,
        "unleased_inflight_task_ids": unleased,
        "outstanding_build_ids": [row["build_id"] for row in outstanding],
        "raw_outstanding_build_ids": [row["build_id"] for row in raw_outstanding],
        "reconciled_precheck_build_ids": sorted(reconciled),
        "precheck_disposition_errors": governance.get("precheck_disposition_errors", []),
        "native_or_owner_monitor_required": monitor_required,
        "native_liveness_verified_by_this_gate": False,
        "cloud_background_restart_supported": False,
        "host_hook_verified_active": False,
        "proof_or_performance_accepted_by_this_gate": False,
    }
    governance_state = meta["governance"].get("state", {})
    req066 = research_continuity._req066_authorized(governance_state)
    if req066:
        meta["execution_policy"] = {
            "requirement_id": governance_state["user_requirement"],
            "authorized_route": governance_state["authorized_route"],
            "autonomous_engineering_decisions": True,
            "count_threshold_user_wait": False,
            "objective_wait_requires_real_verifier": True,
            "publication_approval_scope": "EXTERNAL_PUSH_AND_ARXIV_ONLY",
            "publication_wait_internal_action": "CONTINUE_STAGE_C_AFTER_P02_FULLY_CERTIFIED",
        }


    if (plan["ACTIVE_STAGE"] != report.get("active_stage")
        or plan["PERFORMANCE_GATE"] != report.get("performance_gate")
        or meta["p02_research_first"] != (plan.get("DIRECTION_MODE") == P02_DIRECTION)
        or (meta["p02_research_first"] and plan["ACTIVE_STAGE"] != STAGE_B)):
        return _assessment_outcome(meta, "FAIL_CLOSED_STATE_CONFLICT", "Main plan and resume stage/gate disagree.",
                       "Re-read official Main status and plan; do not claim from a stale snapshot.")
    if meta["precheck_disposition_errors"]:
        return _assessment_outcome(meta, "FAIL_CLOSED_STATE_CONFLICT",
            "Preserved precheck-failure disposition no longer matches original evidence: " +
            str(meta["precheck_disposition_errors"]),
            "Inspect the exact changed evidence. Preserve child exit NULL and do not suppress recovery.")
    if (report.get("authority_snapshot_complete") is not True
        or report.get("outstanding_build_scan_complete") is not True
        or report.get("authority_conflicts")):
        return _assessment_outcome(meta,
            "FAIL_CLOSED_STATE_CONFLICT",
            "Owner/lease/native metadata is incomplete or inconsistent: " +
            str(report.get("authority_conflicts") or report.get("authority_schema_missing") or "missing V2 snapshot"),
            "Read-only inspect the exact schema/owner/fence conflict; never infer native liveness or repair SQLite by hand.",
        )

    governance_decision = research_continuity.governance_decision(meta["governance"])
    if governance_decision:
        if governance_decision == "STOP_LOSS_REORIENT":
            return _assessment_outcome(meta, governance_decision,
                "Main governance counters require an autonomous route change; no goal is certified.",
                "Settle or hand off owned work safely. Record an evidence-backed REORIENT through Main; "
                "select and execute the next authorized architecture/proof route autonomously. "
                "Do not request user approval for engineering sequencing, patch installation or refactoring.")
        if req066:
            wait = meta["governance"]["state"]["objective_wait"]
            meta["verified_wait_reason"] = wait["reason"]
            return _assessment_outcome(meta, governance_decision,
                "A live Main verifier accepted the current objective blocker: " + wait["reason"] +
                ". This grants no mathematical certificate.",
                "Settle or hand off owned work safely and present the verified blocker with its evidence. "
                "Publication approval concerns external push/arXiv only; after P02_FULLY_CERTIFIED, "
                "continue internal Stage C research while awaiting that approval.")
        return _assessment_outcome(meta, governance_decision,
            "Historical Main governance requires a user direction; no goal is certified.",
            "Record any newer explicit user authorization through Main before applying historical wait policy.")

    claimable = int(plan["GLOBAL_CLAIMABLE_READY_SHOWN"])
    if claimable:
        if (plan["FRONTIER_ACTIONABLE"] != "TRUE"
            or plan["ACTIONABILITY_REASON"] != "CLAIM_PREFLIGHT_OK"
            or plan["NEXT_REPRESENTATION"] != "main_task_claim_start"
            or not selected):
            return _assessment_outcome(meta, "FAIL_CLOSED_STATE_CONFLICT",
                           "Main shows claimable READY but lacks a consistent authorized successor.",
                           "Investigate Main claim preflight; do not synthesize or silently skip a task.")
        preview = report.get("ready_preview_not_claimability", [])
        if len(preview) == meta["ready_preview_only"] and selected not in preview:
            return _assessment_outcome(meta, "FAIL_CLOSED_STATE_CONFLICT",
                           "Selected Main task does not match the same-stage READY snapshot.",
                           "Recheck task IDs, stage policy and official claim preflight.")
        isolated = (meta["p02_research_first"] and meta["selected_task_lane"] == "proof"
                    and (recovery_required or monitor_required))
        return _assessment_outcome(meta,
            "CONTINUE_ISOLATED_SCIENCE_REQUIRED" if isolated else "CONTINUE_REQUIRED",
            "Official Main plan has a claim-preflight-approved successor. Preserve separate recovery obligations.",
            "Run official Main claim/start for " + selected +
            "; perform a real ACT, verify/record it, then run this gate again. " +
            "Recover stale/native records only through their own authorized Main operations.",
        )

    if monitor_required:
        return _assessment_outcome(meta,
            "MONITOR_OR_RECOVER",
            "A current owner record, native activity record, or resource lock requires observation; no host liveness is inferred.",
            "Verify PID plus creation identity, lease/fence and Build sidecars, then monitor or recover "
            "through authorized Main APIs. Never double-claim. Check independent work before voluntary closeout.",
        )
    if meta["p02_research_first"] or str(meta["performance_gate"]).endswith("PERF_UNPAID"):
        return _assessment_outcome(meta,
            "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER",
            "No claimable successor exists; stale task/queued records alone do not prove active computation or global blockage.",
            "Reconcile the identified stale records through Main and inspect the next unpaid obligation. "
            "Admit a genuinely independent, evidence-backed task by official transaction/validate/apply/sync, "
            "then claim/start/ACT; preserve exact blockers and do not invent duplicate work.",
        )
    return _assessment_outcome(meta,
        "CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER",
        "No verified all-tracks external-block or full-domain acceptance producer is implemented; empty queues do not permit completion.",
        "Verify current-stage obligations and exact external prerequisites through official authority. "
        "A supported independent terminal acceptance verifier is required before either ALLOW_EXIT decision.",
    )


def bounded_gate_json(result: dict[str, Any]) -> tuple[dict[str, Any], str]:
    text = json.dumps(result, ensure_ascii=False, indent=2)
    size = len(text.encode("utf-8"))
    if size + 1 >= 30_000:
        result = normalize_decision({"decision": "FAIL_CLOSED_STATE_CONFLICT",
            "reason": "Gate receipt exceeded the strict 30000-byte limit.",
            "observed_receipt_bytes": size + 1, "read_only": True, "production_writes": 0,
            "next_action": "Inspect the bounded authority inputs; no acceptance or exit is granted."})
        text = json.dumps(result, ensure_ascii=False, indent=2)
    return result, text


def audit(root: Path) -> dict[str, Any]:
    root = root.resolve()
    first = inspect(root)
    plan = read_main_plan(root)
    second = inspect(root)
    if any(first.get(key) != second.get(key) for key in SNAPSHOT_KEYS):
        result = assess(second, plan)
        result.update(
            decision="FAIL_CLOSED_STATE_CONFLICT",
            reason="Official Main changed during the read-only exit audit.",
            next_action="Refresh Main status/plan and re-run the gate before deciding.",
            voluntary_main_exit_forbidden=True,
        )
        return normalize_decision(result)
    return assess(second, plan)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Main voluntary-turn-exit guard")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--gate-final", action="store_true",
                        help="ARC final decision: continue/reorient=10, user-wait=15, monitor/recover=20, conflict=30")
    parser.add_argument("--gate-handoff", action="store_true",
                        help="before closing a real work unit, require a legal successor or exact blocker; read-only")
    args = parser.parse_args(argv)
    try:
        result = audit(args.root)
    except (TurnGateError, ResumeAuditError, ValueError, OSError, KeyError, TypeError) as exc:
        result = {
            "schema": SCHEMA, "decision": "FAIL_CLOSED_STATE_CONFLICT",
            "reason": type(exc).__name__ + ":" + str(exc),
            "read_only": True, "production_writes": 0,
            "voluntary_main_exit_forbidden": True,
            "next_action": "Check the official Main database/plan and host status; do not claim completion.",
            "cloud_background_restart_supported": False,
        }
    result = normalize_decision(result)
    if (args.gate_handoff and result.get("decision") == "MONITOR_OR_RECOVER"
        and result.get("claimable_ready", 0) == 0
        and (result.get("p02_research_first") or str(result.get("performance_gate", "")).endswith("PERF_UNPAID"))):
        # This is an explicit pre-closeout *process* check. A running task may
        # finish with a verified blocker; it is never a license to keep leases
        # alive merely to satisfy the gate. After safe settlement, Main must
        # still admit an independent successor or record exact external wait.
        result.update(
            decision="CREATE_LEGAL_SUCCESSOR_OR_REPORT_BLOCKER",
            legacy_decision="HANDOFF_GAP_BEFORE_CLOSEOUT",
            recovery_decision="MONITOR_OR_RECOVER",
            reason="Work is in flight and the next Main-claimable successor has yet to be admitted.",
            next_action="Before voluntary Main closeout, review the current result and "
                        "prepare/admit a genuinely independent successor through the official "
                        "Main transaction, or settle safely and document a verified global blocker.",
            continuation_path="VERIFY_AND_ADMIT_BEFORE_CLOSEOUT",
            handoff_required=True,
            official_main_successor_protocol=list(
                SCIENCE_SUCCESSOR_PROTOCOL if result.get("p02_research_first") else OFFICIAL_SUCCESSOR_PROTOCOL
            ),
            voluntary_main_exit_forbidden=True,
        )
    result = normalize_decision(result)
    result, encoded = bounded_gate_json(result)
    if args.json:
        print(encoded)
    else:
        for key in ("decision", "legacy_decision", "gate_final_exit_code", "reason", "active_stage", "performance_gate",
                    "claimable_ready", "selected_task_id", "main_last_event", "next_action"):
            print(key.upper() + "=" + str(result.get(key, "")))
        if result.get("official_main_successor_protocol"):
            print("CONTINUATION_PATH=" + str(result.get("continuation_path", "")))
            for index, action in enumerate(result["official_main_successor_protocol"], 1):
                print("MAIN_ADMISSION_STEP_" + str(index) + "=" + action)
        print("HOST_CLOUD_WAKEUP=NOT_PROVIDED")
    if args.gate_final or args.gate_handoff:
        return int(result["gate_final_exit_code"])
    # Preserve diagnostic-query success semantics; it is never exit permission.
    return 2 if result["decision"] == "FAIL_CLOSED_STATE_CONFLICT" else 0


if __name__ == "__main__":
    raise SystemExit(main())
