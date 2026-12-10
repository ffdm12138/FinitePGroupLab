"""Read-only bridge from admitted research and findings to Main continuation.

No private task queue, READY mutation, source verdict promotion or proof acceptance
lives here. Proposed successors use the existing Main transaction API, and become
dispatchable only after that transaction and canonical task synchronization.
"""
from __future__ import annotations
from frontier_admission_io import (
    SCHEMA, FINDINGS_REL, TASKS_REL, AUTHORITY_PATHS, FrontierError,
    snapshot_read, digest, _file_hash, _rows, _raw, _authority, _committed_admission, _questions,
)
from maintenance_journal import _read_journal, pending_policy_update, PolicyUpdateError

import fnmatch
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from core import parse_path_list
from policy import load_policy, policy_flag, policy_sha256

PLAN_SCHEMA = "OPEN_FRONTIER_MAIN_CONTINUATION_V1"
TRACKS = frozenset({
    "RESEARCH_PROOF", "APPLICATION_DOMAIN", "SEMANTIC_AUDIT", "COUNTEREXAMPLE_REVIEW",
})
PROOF_TRACKS = frozenset({"RESEARCH_PROOF", "APPLICATION_DOMAIN"})
NEGATIVE_VERDICTS = frozenset({"CE", "FAIL_AS", "REFUTED", "NEGATIVE"})
CONTRACT_FIELDS = (
    "task_id", "target", "task_class", "lane", "read_set", "write_set", "depends_on",
    "build_depends_on", "deliverable", "acceptance_condition", "route_key", "route_id",
    "theorem_id", "hypothesis_slice", "expected_artifact", "novelty_key",
    "downstream_bearing", "independent_verification", "dispatch_value", "open_frontier",
    "literature_claim_id", "literature_action", "literature_route_ids", "proof_route_ids",
    "requires_proof_route", "proof_route_requirements", "value_basis", "value_ref",
    "acceptance", "promotion_candidate",
)
















import core as _static_core
import frontier_authority as _static_frontier_authority


def _contract(raw: dict) -> dict:
    return {k: raw.get(k) for k in CONTRACT_FIELDS}








def _journal_admits(root: Path, raw: dict, txid: str) -> None:
    tx = _committed_admission(root, txid)
    if any(op.get("op") == "REBIND_FRONTIER_AUTHORITY" for op in tx.get("operations", [])):
        admitted_task = _static_frontier_authority.admitted_task
        task_contract = _static_frontier_authority.task_contract
        if task_contract(admitted_task(root, txid, raw.get("task_id"))) != task_contract(raw):
            raise FrontierError("ADMISSION_CONTRACT_MISMATCH")
        return
    matches = [op.get("record") for op in tx.get("operations", [])
               if op.get("op") == "CREATE_FOLLOWUP_TASK"
               and isinstance(op.get("record"), dict)
               and op["record"].get("task_id") == raw.get("task_id")]
    if len(matches) != 1 or _contract(matches[0]) != _contract(raw):
        raise FrontierError("ADMISSION_CONTRACT_MISMATCH")


def validate_marker(root: Path, raw: dict, *, check_policy: bool = True) -> dict | None:
    if "open_frontier" not in raw:
        task_id = str(raw.get("task_id") or "")
        task_class = str(raw.get("task_class") or "").upper()
        PROOF_ROUTE_REQUIRED_CLASSES = _static_core.PROOF_ROUTE_REQUIRED_CLASSES
        if task_id.startswith("TASK-OF-") or (
            raw.get("session_label") == "FRONTIER-20261106-R2" and
            (task_class in PROOF_ROUTE_REQUIRED_CLASSES or task_class.startswith("RESEARCH"))
        ):
            raise FrontierError("OPEN_FRONTIER_MARKER_REQUIRED")
        return None
    marker = raw["open_frontier"]
    required = {"schema", "scope_id", "admission_transaction_id", "authority", "statement_track"}
    if (not isinstance(marker, dict) or marker.get("schema") != SCHEMA
        or not required <= set(marker) or set(marker) - required - {"finding"}):
        raise FrontierError("OPEN_FRONTIER_SCHEMA")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{3,79}", str(marker["scope_id"])):
        raise FrontierError("OPEN_FRONTIER_SCOPE")
    if marker["statement_track"] not in TRACKS:
        raise FrontierError("STATEMENT_TRACK_REQUIRED")
    if raw.get("session_label") != marker["scope_id"]:
        raise FrontierError("OPEN_FRONTIER_SESSION_SCOPE_MISMATCH")
    _authority(root, marker)
    _journal_admits(root, raw, str(marker["admission_transaction_id"]))
    if "finding" in marker:
        ref = marker["finding"]
        if not isinstance(ref, dict) or set(ref) != {
            "finding_id", "finding_sha256", "question_sha256"
        }:
            raise FrontierError("FINDING_REFERENCE_REQUIRED")
        findings = _rows(root, FINDINGS_REL, "finding_id")
        found = findings.get(ref["finding_id"])
        if found is not None and "_ambiguous_versions" in found:
            raise FrontierError("FINDING_SOURCE_AMBIGUOUS")
        if found is None or digest(found) != ref["finding_sha256"]:
            raise FrontierError("FINDING_SOURCE_CHANGED")
        questions = _questions(found)
        if not any(digest(q) == ref["question_sha256"] for q in questions):
            raise FrontierError("FINDING_QUESTION_CHANGED")
    if check_policy:
        policy = load_policy(root)
        for key in ("NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"):
            if not policy_flag(policy, key, False):
                raise FrontierError("RESEARCH_POLICY_DISABLED:" + key)
    return marker


def admitted_ids(root: Path) -> frozenset[str]:
    """Malformed/admission-drifted markers fail closed; disabled policy selects none."""
    policy = load_policy(root)
    enabled = all(policy_flag(policy, key, False) for key in
                  ("NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"))
    ids = set()
    for task_id, raw in _rows(root, TASKS_REL, "task_id").items():
        try:
            marker = validate_marker(root, raw, check_policy=False)
        except (FrontierError, OSError, ValueError, TypeError, KeyError):
            continue  # this task fails closed; independent valid cards remain selectable
        if marker is not None and enabled:
            ids.add(task_id)
    return frozenset(ids)




def invalidation_reasons(raw: dict, tasks: dict[str, dict], findings: dict[str, dict]) -> list[str]:
    marker = raw.get("open_frontier", {})
    if isinstance(marker, dict) and marker.get("statement_track") in {
        "SEMANTIC_AUDIT", "COUNTEREXAMPLE_REVIEW"
    }:
        return []  # A diagnostic may examine a failed route; it cannot certify it.
    todo, seen, reasons = [str(raw.get("task_id") or "")], set(), []
    while todo:
        task_id = todo.pop()
        if task_id in seen:
            continue
        seen.add(task_id)
        task = raw if task_id == raw.get("task_id") else tasks.get(task_id, {})
        identities = [str(task.get(k) or "") for k in ("task_id", "route_id", "route_key", "novelty_key")]
        for finding in findings.values():
            for invalid in finding.get("invalidated_routes", []):
                if isinstance(invalid, str) and any(
                    ident and (ident == invalid or (
                        re.fullmatch(r"TASK-[A-Za-z0-9_.:-]{4,}\*", invalid) is not None
                        and fnmatch.fnmatchcase(ident, invalid))) for ident in identities
                ):
                    reasons.append(f"{finding['finding_id']}:{task_id}:{invalid}")
            if (task_id != raw.get("task_id") and finding.get("task_id") == task_id
                and (str(finding.get("verdict")).upper() in NEGATIVE_VERDICTS
                     or "_ambiguous_versions" in finding)):
                suffix = ("AMBIGUOUS_FINDING_REQUIRES_REVIEW" if "_ambiguous_versions" in finding
                          else "NEGATIVE_FINDING_IS_NOT_PROOF")
                reasons.append(f"{finding['finding_id']}:{task_id}:{suffix}")
        todo.extend(parse_path_list(task.get("depends_on", [])))
    return sorted(set(reasons))


def preflight_error(root: Path, row: Any) -> str:
    """Read-only extension of existing claim preflight; no gate is bypassed."""
    try:
        raw = _raw(row)
        validate_marker(root, raw)
        findings = _rows(root, FINDINGS_REL, "finding_id")
        tasks = _rows(root, TASKS_REL, "task_id")
        reasons = invalidation_reasons(raw, tasks, findings)
        return "INVALIDATED_ROUTE_OR_PREMISE:" + ";".join(reasons[:4]) if reasons else ""
    except (FrontierError, OSError, ValueError, TypeError, KeyError) as exc:
        return "OPEN_FRONTIER_REFUSED:" + str(exc)


def _safe_evidence_path(root: Path, value: Any) -> str:
    if not isinstance(value, str) or not value or "\\\\" in value or ":" in value:
        return ""
    pure = PurePosixPath(value)
    if pure.is_absolute() or ".." in pure.parts:
        return ""
    normalized = pure.as_posix()
    path = (root / normalized).resolve()
    if not path.is_relative_to(root.resolve()):
        return ""
    if normalized in {"FinitePGroups", "article"}:
        return normalized
    if len(pure.parts) < 2:
        return ""
    if normalized == ".lake/packages/mathlib/Mathlib" or normalized.startswith(".lake/packages/mathlib/Mathlib/"):
        return normalized
    if pure.parts[0] not in {"docs", "FinitePGroups", "Research", "article", "work", "audit"}:
        return ""
    if pure.parts[0] == "work":
        if any(x.lower() in {"evidence", "credentials", "secrets"} for x in pure.parts):
            return ""
        if re.search(r"(?i)(lease.?token|credential|secret|claim[.-]|heartbeat)", normalized):
            return ""
        if len(pure.parts) < 3:
            return ""
    return normalized


def _successor_reads(root: Path, finding: dict, producer: dict, marker: dict) -> list[str]:
    base = [FINDINGS_REL, TASKS_REL, marker["authority"]["path"]]
    inherited = []
    for value in [*parse_path_list(producer.get("read_set", [])),
                  *parse_path_list(producer.get("write_set", []))]:
        safe = _safe_evidence_path(root, value)
        if safe and safe not in base and safe not in inherited:
            inherited.append(safe)
    # Handoff/CE strings are data, never executable commands or arbitrary reads.
    for key in ("handoff", "counterexample"):
        value = str(finding.get(key) or "").split(" ", 1)[0]
        safe = _safe_evidence_path(root, value)
        if safe and any(safe == scope or safe.startswith(scope.rstrip("/") + "/")
                        for scope in inherited) and safe not in inherited:
            inherited.append(safe)
    return base + inherited[:32]


def _successor(root: Path, finding: dict, question: dict, marker: dict,
               producer: dict) -> dict:
    reference = {"finding_id": finding["finding_id"], "finding_sha256": digest(finding),
                 "question_sha256": digest(question)}
    key = digest({"scope_id": marker["scope_id"], **reference})
    task_id = "TASK-OF-" + key[:24].upper()
    preconditions = [
        "PATH_SHA256:config/coordinator.toml=" + policy_sha256(root),
        "PATH_SHA256:" + FINDINGS_REL + "=" + _file_hash(root / FINDINGS_REL),
        "PATH_SHA256:" + TASKS_REL + "=" + _file_hash(root / TASKS_REL),
        "PATH_SHA256:" + marker["authority"]["path"] + "=" + marker["authority"]["sha256"],
    ]
    # Stable work identity, separately versioned CAS attempt. A failed plan can
    # be regenerated after legitimate unrelated ledger changes without tx-ID collision.
    txid = "TX-OF-" + key[:24].upper() + "-" + digest(preconditions)[:12].upper()
    directory = f"work/session/{marker['scope_id']}/successors/{task_id}"
    task = {
        "task_id": task_id, "parent_id": str(finding.get("task_id") or ""),
        "lane": "xcheck", "state": "READY", "priority": 2,
        "target": question["text"],
        "task_class": "AUDIT", "dispatch_value": "HIGH",
        "route_key": "open-frontier:" + key, "route_id": "open-frontier:" + key,
        "novelty_key": "open-frontier:" + key,
        "depends_on": [], "build_depends_on": [], "blocker": "", "reopen_token": "",
        "read_set": _successor_reads(root, finding, producer, marker),
        "write_set": [directory, f"work/resume/{task_id}.md"],
        "deliverable": "Exact S/L/P audit plus a concrete Lean proof/counterexample candidate or a sharply stated corrected obligation, with retained failed-route evidence.",
        "acceptance_condition": "Main independently checks source assumptions, quantifiers and statement direction; actual Lean build, axiom/dependency review and semantic acceptance remain mandatory for any mathematical claim. Finding verdict alone is never proof or source refutation.",
        "expected_artifact": directory + "/semantic-and-proof.json",
        "expected_artifact_type": "audit-evidence",
        "theorem_id": str(finding.get("theorem_id") or ""),
        "hypothesis_slice": json.dumps(finding.get("assumptions", []), ensure_ascii=False),
        "downstream_bearing": "Resolve a bounded successor of " + finding["finding_id"]
                              + " and audit consumers of its explicitly invalidated routes.",
        "independent_verification": True, "requires_proof_route": False,
        "promotion_candidate": "NO", "build_class": "B1",
        "next_on_success": "Main reviews the handoff and admits the next evidenced mathematical obligation.",
        "next_on_failure": "Retain the original proposition, actual counterexample, failed route and next question; do not repeat an invalidated proof route.",
        "session_label": marker["scope_id"], "owner_run_id": "", "claimed_at": "",
        "notes": "Generated candidate only; admission requires the named Main transaction. Negative findings are diagnostic, not accepted premises.",
        "open_frontier": {
            "schema": SCHEMA, "scope_id": marker["scope_id"],
            "admission_transaction_id": txid, "authority": marker["authority"],
            "statement_track": "SEMANTIC_AUDIT", "finding": reference,
        },
    }
    operations = [{"op": "CREATE_FOLLOWUP_TASK", "record": task}]
    command = ["tools/coordinator/coord.py", "transaction", "--actor", "main"]
    return {
        "schema": PLAN_SCHEMA, "candidate_id": key, "source": reference,
        "source_verdict": finding.get("verdict"), "usable_proof": False,
        "invalidated_routes": finding.get("invalidated_routes", []),
        "question": question, "task_id": task_id, "transaction_id": txid,
        "operations": operations, "preconditions": preconditions,
        "main_steps": [
            command + ["create", "--transaction-id", txid, "--task-id", "MAIN-" + marker["scope_id"],
                       "--expected-writes", json.dumps([TASKS_REL]), "--preconditions",
                       json.dumps(preconditions), "--operations", json.dumps(operations, ensure_ascii=False)],
            command + ["validate", "--transaction-id", txid],
            command + ["apply", "--transaction-id", txid],
            ["tools/coordinator/coord.py", "sync", "--actor", "main"],
        ],
    }


def policy_scope_authorities(root: Path) -> dict[str, dict]:
    """Activate only exact R2 authority sealed by a completed formal migration."""
    if pending_policy_update(root):
        return {}
    result = {}
    for path in sorted((root / "work/transactions/policy").glob("POLICY-*.json")):
        try:
            _, record = _read_journal(root, path.stem)
            if record.get("state") != "COMMITTED" or record["after_sha256"] != policy_sha256(root):
                continue
            if (root / "work/receipts" / (path.stem + ".rollback.receipt.json")).exists():
                continue
            receipt = json.loads((root / "work/receipts" /
                                  (path.stem + ".receipt.json")).read_text(encoding="utf-8"))
            if (receipt.get("state") != "COMMITTED"
                or receipt.get("transaction_id") != path.stem
                or receipt.get("binding_sha256") != record["binding_sha256"]
                or receipt.get("request_sha256") != record["request_file_sha256"]
                or receipt.get("after_sha256") != record["after_sha256"]
                or receipt.get("event_id") != record.get("event_id")):
                continue
            authority = record["request"]["authority"]
            _authority(root, {"authority": authority})
            if authority["path"] != "THUNDER_GOAL_6PRO_R2_20261106.md":
                continue
            if record["request"]["updates"] != {
                "NEW_THEOREM_EXPLORATION": True, "NEW_RESEARCH_FRONTIER_ADVANCE": True
            }:
                continue
            result["FRONTIER-20261106-R2"] = {
                "scope_id": "FRONTIER-20261106-R2", "authority": authority,
                "activation_transaction_id": path.stem,
                "activation_binding_sha256": record["binding_sha256"],
            }
        except (PolicyUpdateError, OSError, ValueError, TypeError, KeyError):
            continue  # unverified history never activates a scope
    return result


def successor_plans(root: Path, tasks: dict[str, dict], markers: dict[str, dict],
                    *, limit: int = 1, scope_authorities: dict | None = None) -> list[dict]:
    """Bounded deterministic proposals; an already admitted reference is consumed."""
    if limit < 0 or limit > 10:
        raise FrontierError("SUCCESSOR_LIMIT")
    if not limit:
        return []
    findings = _rows(root, FINDINGS_REL, "finding_id")
    consumed = {digest(m["finding"]) for m in markers.values() if "finding" in m}
    scope_markers = dict(scope_authorities or {})
    scope_markers.update({m["scope_id"]: m for m in markers.values()})
    candidates = []
    for finding in findings.values():
        if finding.get("duplicate_of") or "_ambiguous_versions" in finding:
            continue
        producer = tasks.get(str(finding.get("task_id") or ""))
        if producer is None:
            continue
        scope = producer.get("session_label")
        marker = markers.get(producer["task_id"]) or scope_markers.get(scope)
        if marker is None:
            continue  # Old unrelated findings are not silently resurrected.
        for question in _questions(finding):
            plan = _successor(root, finding, question, marker, producer)
            if digest(plan["source"]) in consumed or plan["task_id"] in tasks:
                continue
            candidates.append(plan)
    candidates.sort(key=lambda x: (x["source"]["finding_id"], x["source"]["question_sha256"]))
    return candidates[:limit]
