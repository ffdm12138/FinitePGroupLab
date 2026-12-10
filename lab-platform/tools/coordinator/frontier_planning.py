"""Read-only Main continuation composition over current task selection.

Exact proposed successors remain ordinary Main transactions; this reader grants
no admission, mutates no ledger and never turns a finding into proof acceptance.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from frontier_admission_io import (
    FINDINGS_REL, TASKS_REL, FrontierError, _rows, digest, snapshot_read,
)
from frontier_continuation import (
    PLAN_SCHEMA, policy_scope_authorities, preflight_error, successor_plans, validate_marker,
)
from policy import load_policy, policy_flag
from tasks import dispatchable_hm_rows

@snapshot_read
def continuation_snapshot(root: Path) -> dict:
    """Exact eligible Main action or exact successor transaction; never a scheduler."""
    result = {"schema": PLAN_SCHEMA, "actionable": False, "eligible_task_ids": [],
              "live_task_ids": [], "successors": [], "quarantined": [],
              "unresolved": False, "errors": [], "finding_diagnostics": [],
              "evidence_signature": ""}
    try:
        tasks = _rows(root, TASKS_REL, "task_id")
        markers = {}
        for tid, raw in tasks.items():
            try:
                marker = validate_marker(root, raw, check_policy=False)
            except (FrontierError, OSError, ValueError, TypeError, KeyError) as exc:
                result["quarantined"].append({"task_id": tid, "reason": str(exc)})
                continue
            if marker is not None:
                markers[tid] = marker
        findings = _rows(root, FINDINGS_REL, "finding_id")
        result["finding_diagnostics"] = [
            {"finding_id": fid, "reason": "AMBIGUOUS_FINDING_VERSIONS",
             "version_sha256": [digest(version) for version in finding["_ambiguous_versions"]]}
            for fid, finding in findings.items() if "_ambiguous_versions" in finding
        ]
        policy = load_policy(root)
        enabled = all(policy_flag(policy, k, False) for k in
                      ("NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"))
        current_scope = "FRONTIER-20261106-R2" if (
            root / "THUNDER_GOAL_6PRO_R2_20261106.md").is_file() else ""
        if not markers and not current_scope:
            return result
        db = root / ".coord/state.sqlite"
        if not db.is_file():
            raise FrontierError("MISSING_CANONICAL_DATABASE")
        conn = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            result["eligible_task_ids"] = [
                str(row["task_id"]) for row in dispatchable_hm_rows(conn, root)
                if str(row["task_id"]) in markers
            ]
            scopes = {m["scope_id"] for m in markers.values()} | {current_scope}
            for row in conn.execute(
                "SELECT * FROM tasks WHERE state IN ('CLAIMED','RUNNING','READY','BLOCKED','WAIT_REVIEW','WAIT_XCHECK')"
            ):
                if row["session_label"] not in scopes and row["task_id"] not in markers:
                    continue
                result["unresolved"] = True
                if row["state"] in {"CLAIMED", "RUNNING"}:
                    if row["owner_role"] == "MAIN_INLINE":
                        result["live_task_ids"].append(row["task_id"])
                    elif conn.execute(
                        "SELECT 1 FROM worker_leases WHERE task_id=? AND run_id=? AND state='ACTIVE' "
                        "AND expires_at>? LIMIT 1", (row["task_id"], row["owner_run_id"],
                                                    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                    ).fetchone():
                        result["live_task_ids"].append(row["task_id"])
                error = preflight_error(root, row)
                if error.startswith("INVALIDATED_ROUTE_OR_PREMISE:"):
                    result["quarantined"].append({"task_id": row["task_id"], "reason": error})
        finally:
            conn.close()
        activation = policy_scope_authorities(root) if enabled else {}
        result["scope_activations"] = activation
        if enabled and (markers or activation):
            result["successors"] = successor_plans(
                root, tasks, markers, limit=1, scope_authorities=activation)
        result["actionable"] = bool(result["eligible_task_ids"] or result["live_task_ids"]
                                    or result["successors"])
        result["unresolved"] = bool(result["unresolved"] or result["successors"])
        result["evidence_signature"] = digest({
            fid: {k: v for k, v in finding.items() if k != "updated_at"}
            for fid, finding in _rows(root, FINDINGS_REL, "finding_id").items()
        })
    except (FrontierError, OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        result["errors"] = [str(exc)]
        result["actionable"] = False
        result["unresolved"] = True
    return result

def continuation_instructions(snapshot: dict) -> list[str]:
    if snapshot.get("eligible_task_ids"):
        return ["Main dispatches admitted task " + snapshot["eligible_task_ids"][0]
                + " through existing claim/worker/build/acceptance commands."]
    if snapshot.get("successors"):
        plan = snapshot["successors"][0]
        return ["Main executes the exact policy/hash-bound transaction steps in "
                "snapshot.research_continuation.successors[0].main_steps to admit "
                + plan["task_id"] + "; then claim, prove/review, build and independently accept it.",
                "Source finding " + plan["source"]["finding_id"] + " is a diagnostic question; "
                "its verdict is not an accepted proof or a refutation of a broader source statement."]
    if snapshot.get("live_task_ids"):
        return ["Main collects the current handoff/build for " + snapshot["live_task_ids"][0]
                + " and continues the existing task lifecycle."]
    return ["Main resolves the recorded authorized blocker; empty READY is not mathematical completion."]
