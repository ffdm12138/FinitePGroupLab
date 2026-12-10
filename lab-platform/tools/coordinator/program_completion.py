"""Scope-aware composition of existing trusted-base acceptances.

No certificate is minted here. A literature target is complete only if a current
Main-accepted base asset is explicitly bound to its exact source contract.
The legacy full-thesis checker is unchanged and remains separately callable.
"""
from __future__ import annotations

import json
import sqlite3

from completion_evidence import read_completion_evidence

from literature import load_literature_ledger

from basis_portfolio import report

from pathlib import Path
from typing import Any

from program import (ProgramError, active_program, digest, load_manifest, target_contract,
                     runtime_tasks, program_snapshot_read)
from program_controller import program_plan as task_program_plan, cmd_program as cmd_task_program


def _compose(manifest: dict[str, Any], basis_report: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
    """Pure composition seam for tests; public callers obtain real evidence themselves."""
    scope = manifest["active_scope"]
    required = manifest["scopes"][scope]
    targets = {t["target_id"]: t for t in manifest["targets"]}
    assets = basis_report.get("assets", {})
    rows = []
    for tid in required:
        target = targets[tid]
        contract_hash = digest(target_contract(target))
        claim = claims.get(target["claim_id"])
        reasons = []
        if not claim:
            reasons.append("LITERATURE_CLAIM_NOT_ADMITTED")
        elif claim.get("program_contract_sha256") != contract_hash or tid not in claim.get("project_targets", []):
            reasons.append("LITERATURE_TARGET_BINDING_STALE")
        elif claim.get("provenance_stage") not in {"STATEMENT_VERIFIED", "HYPOTHESES_MAPPED", "FORMALIZED"}:
            reasons.append("LITERATURE_STATEMENT_UNVERIFIED")
        asset_id = target.get("acceptance_asset")
        asset = assets.get(asset_id) if asset_id else None
        if asset is None:
            reasons.append("EXACT_TARGET_BASE_CONTRACT_NOT_REGISTERED")
        else:
            binding = asset.get("contract", {}).get("program_binding", {})
            if binding != {"target_id": tid, "target_contract_sha256": contract_hash}:
                reasons.append("BASE_TARGET_BINDING_MISMATCH")
            if asset.get("contract", {}).get("statement_track") != target["statement_track"]:
                reasons.append("BASE_STATEMENT_TRACK_MISMATCH")
            if asset.get("current_evidence", {}).get("status") != "EVIDENCE_VALID" or asset.get("export_ready") is not True:
                reasons.append("CURRENT_BASE_ACCEPTANCE_REQUIRED")
                reasons.extend(asset.get("current_evidence", {}).get("reasons", []))
        rows.append({"target_id": tid, "target_contract_sha256": contract_hash,
                     "asset_id": asset_id, "status": "ACCEPTED_CURRENT" if not reasons else "NOT_COMPLETE",
                     "reasons": reasons, "snapshot_sha256": asset.get("snapshot", {}).get("snapshot_sha256") if asset else None})
    complete = bool(required) and len(rows) == len(required) and all(r["status"] == "ACCEPTED_CURRENT" for r in rows)
    scope_hash = digest({"scope": scope, "required_targets": required,
                         "target_contracts": {r["target_id"]: r["target_contract_sha256"] for r in rows}})
    return {"schema": "PROGRAM_COMPLETION_V1", "completion_scope": scope,
            "status": "COMPLETE" if complete else "CONTINUE", "project_state": "COMPLETE" if complete else "NOT_COMPLETE",
            "scope_claim_allowed": complete, "full_claim_allowed": False,
            "full_claim_scope": "THESIS_FULL_LEANIZATION_NOT_ASSESSED_BY_THIS_GATE",
            "reason": "All exact target assets currently accepted" if complete else "Required literature results still lack exact current acceptance evidence",
            "scope_contract_sha256": scope_hash, "targets": rows,
            "total_source_nodes": len(required), "certified_count": sum(r["status"] == "ACCEPTED_CURRENT" for r in rows),
            "open_theorems_count": sum(r["status"] != "ACCEPTED_CURRENT" for r in rows),
            "partial_count": 0, "external_block_count": 0, "refuted_count": 0,
            "proof_state_counts": {"terminal": sum(r["status"] == "ACCEPTED_CURRENT" for r in rows),
                                   "open": sum(r["status"] != "ACCEPTED_CURRENT" for r in rows), "partial": 0, "external": 0},
            "completion_certificate": {"status": "COMPOSED_CURRENT_ACCEPTANCES" if complete else "MISSING_OR_INCOMPLETE",
                                       "scope_contract_sha256": scope_hash,
                                       "authority": "Existing Main-accepted base certificates; no new certificate issued"},
            "evidence_signature": digest({"scope": scope_hash, "targets": rows}),
            "mathematical_frontier_ids": [r["target_id"] for r in rows if r["status"] != "ACCEPTED_CURRENT"],
            "limitations": ["Task DONE counts are not mathematical evidence.",
                            "Acceptance validators cannot prove issuer honesty or semantic-review infallibility.",
                            "Completion of this scope does not imply completion of the original thesis or the watch list."]}


def certification_recovery(root: Path, manifest: dict[str, Any],
                           runtime: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Describe unpaid acceptances without creating or advertising runnable tasks.

    This is a read-only projection of the same exact-target composition used by
    the completion gate. A missing certificate says nothing about proof closure.
    """
    scope = manifest["active_scope"]
    target_map = {t["target_id"]: t for t in manifest["targets"]}
    basis: dict[str, Any] = {}
    error = ""
    try:
        claims, errors = load_literature_ledger(root)
        if errors:
            raise ProgramError("LITERATURE_LEDGER_INVALID:" + ";".join(errors[:8]))
        basis = report(root)
        assessment = _compose(manifest, basis, claims)
        pending = [r for r in assessment["targets"] if r["status"] != "ACCEPTED_CURRENT"]
        signature = assessment["evidence_signature"]
        complete = assessment["scope_claim_allowed"]
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error) as exc:
        error = str(exc)
        pending = [{"target_id": tid, "asset_id": target_map[tid].get("acceptance_asset"),
                    "status": "UNVERIFIED",
                    "reasons": ["CURRENT_ACCEPTANCE_NOT_ASSESSED", error],
                    "snapshot_sha256": None} for tid in manifest["scopes"][scope]]
        signature, complete = None, False
    obligations = []
    for row in pending:
        tid, asset_id = row["target_id"], row["asset_id"]
        exports = [{"task_id": t["task_id"],
                    "state": runtime.get(t["task_id"], {}).get("state", "NOT_ADMITTED")}
                   for t in manifest["tasks"] if t["target_id"] == tid and t["kind"] == "EXPORT"]
        asset = basis.get("assets", {}).get(asset_id, {})
        commands = [f"python tools/trusted_base.py packet {asset_id} --role integrator"] if asset_id else []
        commands.append("python tools/coordinator/coord.py completion-check --scope active")
        obligations.append({
            "target_id": tid, "asset_id": asset_id,
            "status": "UNVERIFIED" if error else "CERTIFICATION_PENDING",
            "acceptance_status": row["status"], "reasons": list(row["reasons"]),
            "snapshot_sha256": row["snapshot_sha256"],
            "blocking_asset_dependencies": asset.get("blocking_asset_dependencies", []),
            "export_tasks": exports,
            "export_package_state": "EXPORT_PACKAGE_DONE" if exports and all(
                item["state"] == "DONE" for item in exports) else "NOT_ALL_EXPORT_TASKS_DONE",
            "proof_status": "NOT_INFERRED_FROM_TASK_OR_CERTIFICATE_STATE",
            "dispatchable": False, "claim_checked": False, "requires_main_ownership": True,
            "suggested_commands": commands,
            "next_step": "Inspect the current source, signature, kernel, dependencies and real independent-review evidence; use an owned Main transaction only after all acceptance obligations close.",
        })
    return {
        "schema": "PROGRAM_CERTIFICATION_RECOVERY_V1", "scope": scope,
        "status": "EVIDENCE_UNAVAILABLE" if error else "CERTIFIED_CURRENT" if complete else "CERTIFICATION_PENDING",
        "scope_claim_allowed": complete, "evidence_signature": signature,
        "obligation_count": len(obligations), "obligations": obligations, "error": error,
        "verifier_capability": basis.get("semantic_review_capability", {"status": "NOT_ASSESSED"}),
        "authority": "Current exact-target Main acceptance evidence; historical task states are preserved.",
        "boundary": "Recovery suggestions are not READY cards, claims, leases, proof closure or certificates.",
    }


@program_snapshot_read
def program_plan(root: Path, *, db: Path | None = None) -> dict[str, Any]:
    """Main composition: task readiness plus independent acceptance recovery.

    The specification and lifecycle planners remain leaf readers and do not
    import the acceptance layer. Recovery obligations never become task cards.
    """
    plan = task_program_plan(root, db=db)
    plan["certification_recovery"] = certification_recovery(
        root, load_manifest(root), runtime_tasks(root, db))
    return plan


def cmd_program(args) -> int:
    """Enrich only the plan command; all mutations keep their original owner."""
    if args.program_action != "plan":
        return cmd_task_program(args)
    root = Path(args.root).resolve()
    try:
        result = program_plan(root, db=Path(args.db))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error) as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc),
                          "mathematical_completion": False}, ensure_ascii=False))
        return 1


def run_program_completion(root: Path) -> dict[str, Any]:
    try:
        manifest = load_manifest(root)
        claims, errors = load_literature_ledger(root)
        if errors:
            raise ProgramError("LITERATURE_LEDGER_INVALID:" + ";".join(errors[:8]))
        result = _compose(manifest, report(root), claims)
        plan = program_plan(root)
        recovery = plan["certification_recovery"]
        if recovery["error"] or recovery["evidence_signature"] != result["evidence_signature"]:
            raise ProgramError("CURRENT_ACCEPTANCE_CHANGED_OR_UNAVAILABLE_DURING_PLAN:" + recovery["error"])
        result["certification_recovery"] = recovery
        result["certification_pending_count"] = recovery["obligation_count"]
        result["current_executable_frontier"] = plan["current_executable_frontier"]
        result["non_executable_frontier"] = plan["non_executable_frontier"]
        result["non_executable_frontier_count"] = len(plan["non_executable_frontier"])
        result["stall_signature"] = result["evidence_signature"]
        result["dag_residual"] = ",".join(result["mathematical_frontier_ids"])
        if result["status"] != "COMPLETE" and not result["current_executable_frontier"]:
            result["status"] = "BLOCKED_ONLY"
            result["reason"] += "; CERTIFICATION_PENDING: inspect current acceptance obligations, non-executable tasks and owned runs; never declare completion from an empty queue"
        return result
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error) as exc:
        return {"schema": "PROGRAM_COMPLETION_V1", "completion_scope": "PROGRAM", "status": "ERROR",
                "project_state": "INCONSISTENT", "scope_claim_allowed": False, "full_claim_allowed": False,
                "reason": str(exc), "current_executable_frontier": [], "non_executable_frontier": [],
                "completion_certificate": {"status": "INVALID"}, "stall_signature": digest({"error": str(exc)})}


def resolve_completion_scope(root: Path, *, scope: str = "active") -> str:
    """Resolve the existing active/program/thesis selection without repairs."""
    if scope in {"program", "LIT-FOLLOWUP-v1"} or (scope == "active" and active_program(root)):
        return "program"
    return "thesis" if scope in {"active", "thesis"} else scope


def run_scoped_completion(root: Path, *, scope: str = "active", fix: bool = False) -> dict[str, Any]:
    """Read completion evidence; explicit repairs belong to the Main CLI."""
    selected = resolve_completion_scope(root, scope=scope)
    if selected == "program":
        if fix:
            return {"status": "ERROR", "project_state": "INCONSISTENT", "full_claim_allowed": False,
                    "scope_claim_allowed": False, "completion_scope": "PROGRAM",
                    "reason": "PROGRAM_COMPLETION_IS_READ_ONLY; use Main transactions for explicit repairs"}
        return run_program_completion(root)
    if selected != "thesis":
        return {"status": "ERROR", "project_state": "INCONSISTENT", "full_claim_allowed": False,
                "reason": "UNKNOWN_COMPLETION_SCOPE:" + scope}
    if fix:
        return {"status": "ERROR", "project_state": "INCONSISTENT", "full_claim_allowed": False,
                "scope_claim_allowed": False, "completion_scope": "THESIS_FULL_LEANIZATION",
                "reason": "SCOPED_COMPLETION_IS_READ_ONLY; use Main completion-check --fix for explicit repairs"}
    result = read_completion_evidence(root=root)
    return dict(result, completion_scope="THESIS_FULL_LEANIZATION", scope_claim_allowed=result.get("full_claim_allowed", False))


def cmd_program_completion(args):
    result = run_program_completion(Path(args.root).resolve())
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result.get("status") in {"ERROR", "INCONSISTENT"} else 0
