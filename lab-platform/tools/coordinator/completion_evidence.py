#!/usr/bin/env python3
"""Independent evidence gate for the full-text Lean completion claim.

The theorem registry is a plan/status ledger.  It is not, by itself, a
completion certificate: a row can be edited, copied from a probe, or carry a
slice-level kernel label.  This module validates the separate certificate
that a final integrator must issue after the full build, semantic, and axiom
audits have produced hash-bound receipts.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from architecture_policy import classify_residual_actionability
import project_state as ps


ROOT = Path(__file__).resolve().parents[2]

import lean_audit as _static_lean_audit
import receipt_reconstruction as _static_receipt_reconstruction

class CompletionStatus(str, Enum):
    COMPLETE = "COMPLETE"
    CONTINUE = "CONTINUE"
    BLOCKED_ONLY = "BLOCKED_ONLY"
    INCONSISTENT = "INCONSISTENT"
    ERROR = "ERROR"


FULL_SEMANTIC_VERDICTS = frozenset({
    "VERIFIED_AS_STATED",
    "VERIFIED_ON_APPLICATION_DOMAIN",
    "CORRECTED_SOURCE",
    "RECONSTRUCTED",
    "REJECTED_AS_STATED",
    "REJECTED_BUT_BYPASSED",
})

# These statuses are legal Compose campaign terminals (classes E/H/I).  They
# close dependency traversal but do not count as full mathematical proof and
# must never satisfy the independent full-completion certificate.  The
# two-axis decomposition lives in project_state; this alias remains for
# compatibility with older callers.
CAMPAIGN_CLOSED_STATUSES = frozenset(ps.WORKFLOW_CLOSED_NONTERMINAL_STATUSES)


def compute_stall_signature(
    root: Path,
    theorems_content: str,
    goal_content: str,
    policy_content: str,
    open_ids: List[str],
) -> str:
    """Compute an evidence fingerprint for stall detection.

    The signature is deliberately independent of arbitrary documentation or
    worktree churn.  It changes when the theorem ledger, campaign goal,
    coordinator policy, or open theorem set changes; changing a generated
    Markdown projection alone must not reset an automatic continuation budget.
    ``root`` remains in the API for compatibility with older callers.
    """
    hasher = hashlib.sha256()
    hasher.update(b"COMPLETION_EVIDENCE_SIGNATURE_V2\0")
    hasher.update(theorems_content.encode("utf-8"))
    hasher.update(goal_content.encode("utf-8"))
    hasher.update(policy_content.encode("utf-8"))
    hasher.update(",".join(sorted(open_ids)).encode("utf-8"))
    return hasher.hexdigest()

def _partial_actionability(row: Dict[str, Any]) -> Tuple[bool, str, str]:
    """Return (actionable, residual, reason) for a PARTIAL_PROOF row."""
    return classify_residual_actionability(row)


def get_executable_frontier(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Determine prioritized math actions, not merely unfinished theorem rows."""
    frontier = []
    # Priority 1: Chapter 1 Open Lemmas
    for r in rows:
        if r.get("chapter") == "1" and r.get("proof_terminal_status") == "OPEN":
            frontier.append({
                "id": r.get("theorem_id"),
                "chapter": "1",
                "status": "OPEN",
                "target": r.get("lean_decl", ""),
                "description": r.get("notes", ""),
                "suggested_action": "Complete proof of Chapter 1 basis/order relations",
                "actionable": True,
            })

    # Priority 2: Chapter 3 Open Lemmas
    for r in rows:
        if r.get("chapter") == "3" and r.get("source_type") != "THESIS_RESULT" and r.get("proof_terminal_status") == "OPEN":
            frontier.append({
                "id": r.get("theorem_id"),
                "chapter": "3",
                "status": "OPEN",
                "target": r.get("lean_decl", ""),
                "description": r.get("notes", ""),
                "suggested_action": "Complete proof of Chapter 3 preliminary lemmas (e.g. L3.3-L3.5)",
                "actionable": True,
            })

    # Priority 3: Chapter 3 Main Classification Theorems
    for r in rows:
        if r.get("chapter") == "3" and r.get("source_type") == "THESIS_RESULT" and r.get("proof_terminal_status") == "OPEN":
            frontier.append({
                "id": r.get("theorem_id"),
                "chapter": "3",
                "status": "OPEN",
                "target": r.get("lean_decl", ""),
                "description": r.get("notes", ""),
                "suggested_action": "Close classification theorem family branch",
                "actionable": True,
            })

    # Priority 4: Partial proofs with active residual debt
    for r in rows:
        if r.get("proof_terminal_status") == "PARTIAL_PROOF":
            actionable, residual, reason = _partial_actionability(r)
            if not actionable:
                continue
            frontier.append({
                "id": r.get("theorem_id"),
                "chapter": r.get("chapter", ""),
                "status": "PARTIAL_PROOF",
                "target": r.get("lean_decl", ""),
                "description": r.get("notes", ""),
                "suggested_action": "Close residual mathematical debt named by the completion matrix",
                "actionable": True,
                "residual_obligation": residual,
                "actionability_reason": reason,
            })

    return frontier


def get_non_executable_frontier(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Report unfinished partial rows that currently lack a schedulable action."""
    blocked: List[Dict[str, Any]] = []
    for row in rows:
        if row.get("proof_terminal_status") != "PARTIAL_PROOF":
            continue
        actionable, residual, reason = _partial_actionability(row)
        if actionable:
            continue
        blocked.append({
            "id": row.get("theorem_id"),
            "chapter": row.get("chapter", ""),
            "status": "PARTIAL_PROOF",
            "target": row.get("lean_decl", ""),
            "residual_obligation": residual,
            "actionability_reason": reason,
        })
    return blocked




CERTIFICATE_RELATIVE = Path("docs") / "architecture" / "FULL_LEAN_COMPLETION_CERTIFICATE.json"
CERTIFICATE_SCHEMA = "FULL_LEAN_COMPLETION_CERTIFICATE_V1"
REQUIRED_EVIDENCE = ("lean_tree_green", "semantic_certified", "axiom_audit")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _inside(root: Path, path: Path) -> bool:
    try:
        return os.path.commonpath([str(root.resolve()), str(path.resolve())]) == str(root.resolve())
    except (OSError, ValueError):
        return False


def _failure(code: str, **extra: Any) -> Dict[str, Any]:
    return {"status": "INVALID", "code": code, **extra}


# M19: receipts must bind a schema and the artifact/contract identity.
# A bare {status:PASS} or {verdict:PASS} is never a completion certificate.
REQUIRED_RECEIPT_FIELDS = (
    "schema_version",
    "source_snapshot_sha256",
    "contract_id",
    "toolchain",
)
# M19 kind binding: each evidence slot accepts exactly one schema family.
EVIDENCE_SCHEMA_KIND = {
    "lean_tree_green": ("LEAN_TREE", "BUILD_CERT"),
    "semantic_certified": ("SEMANTIC_CERT", "THEOREM_RECEIPT"),
    "axiom_audit": ("AXIOM_AUDIT", "THEOREM_RECEIPT"),
}
RECEIPT_SCHEMA_PREFIXES = (
    "THEOREM_RECEIPT",
    "LEAN_TREE",
    "SEMANTIC_CERT",
    "AXIOM_AUDIT",
    "BUILD_CERT",
    "COMPLETION_EVIDENCE",
)


def _schema_kind(schema: str) -> str:
    s = str(schema or "")
    for prefix in RECEIPT_SCHEMA_PREFIXES:
        if s.startswith(prefix) or prefix in s:
            return prefix
    return ""


def _validate_evidence(root: Path, name: str, item: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(item, Mapping):
        return _failure(f"{name}:EVIDENCE_OBJECT_MISSING")
    if str(item.get("status", "")).upper() != "PASS":
        return _failure(f"{name}:STATUS_NOT_PASS", evidence_status=item.get("status", ""))
    receipt_raw = str(item.get("receipt", "") or "").strip()
    expected_sha = str(item.get("sha256", "") or "").strip().lower()
    if not receipt_raw:
        return _failure(f"{name}:RECEIPT_MISSING")
    if len(expected_sha) != 64 or any(ch not in "0123456789abcdef" for ch in expected_sha):
        return _failure(f"{name}:RECEIPT_SHA256_MISSING")
    receipt = Path(receipt_raw)
    if not receipt.is_absolute():
        receipt = root / receipt
    try:
        receipt = receipt.resolve()
    except OSError:
        return _failure(f"{name}:RECEIPT_UNRESOLVABLE")
    if not _inside(root, receipt):
        return _failure(f"{name}:RECEIPT_OUTSIDE_ROOT", receipt=receipt_raw)
    if not receipt.is_file():
        return _failure(f"{name}:RECEIPT_NOT_FOUND", receipt=receipt_raw)
    try:
        actual_sha = _sha256_bytes(receipt.read_bytes())
    except OSError as exc:
        return _failure(f"{name}:RECEIPT_READ_ERROR", error=str(exc))
    if actual_sha != expected_sha:
        return _failure(
            f"{name}:RECEIPT_HASH_MISMATCH",
            receipt=receipt_raw,
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
        )
    try:
        content = json.loads(receipt.read_text(encoding="utf-8"))
        if not isinstance(content, Mapping):
            return _failure(f"{name}:RECEIPT_NOT_OBJECT", receipt=receipt_raw)

        # M19 fail-closed: schema-bound identity is mandatory.
        schema = str(content.get("schema_version") or content.get("receipt_schema") or "")
        if not schema:
            return _failure(f"{name}:RECEIPT_SCHEMA_MISSING", receipt=receipt_raw)
        kind = _schema_kind(schema)
        if not kind:
            return _failure(f"{name}:RECEIPT_SCHEMA_UNKNOWN", schema=schema, receipt=receipt_raw)
        # M19 kind binding: schema family must match the evidence slot.
        allowed_kinds = EVIDENCE_SCHEMA_KIND.get(name)
        if allowed_kinds is not None and kind not in allowed_kinds:
            return _failure(
                f"{name}:RECEIPT_KIND_MISMATCH",
                schema=schema,
                schema_kind=kind,
                allowed_kinds=list(allowed_kinds),
                receipt=receipt_raw,
            )
        missing_fields = [f for f in REQUIRED_RECEIPT_FIELDS if not str(content.get(f) or "")]
        if missing_fields:
            return _failure(
                f"{name}:RECEIPT_BINDING_FIELDS_MISSING",
                missing=missing_fields,
                receipt=receipt_raw,
            )

        verdict = str(
            content.get("receipt_verdict")
            or content.get("verdict")
            or ""
        ).upper()
        if not verdict:
            return _failure(f"{name}:RECEIPT_VERDICT_MISSING", receipt=receipt_raw)
        fail_verdicts = {
            "FAIL", "INVALID", "REJECTED", "FAIL_TERMINAL_REJECTED",
            "REJECTED_GATES_FAILED", "REJECTED_CONDITIONAL_DEBT", "INDETERMINATE",
        }
        if verdict in fail_verdicts or verdict.startswith("FAIL") or verdict.startswith("REJECT"):
            return _failure(f"{name}:RECEIPT_VERDICT_FAILED", found_verdict=verdict, receipt=receipt_raw)
        if not verdict.startswith("PASS"):
            return _failure(f"{name}:RECEIPT_VERDICT_NOT_PASS", found_verdict=verdict, receipt=receipt_raw)

        # T03 fail-closed: outer PASS is not enough. Hollow receipts and
        # PASS-with-nonterminal-inner-state must not authorize completion.
        failures = content.get("failures")
        if isinstance(failures, list) and failures:
            return _failure(
                f"{name}:RECEIPT_INNER_FAILURES",
                failures=failures[:8],
                receipt=receipt_raw,
            )
        if "is_terminal" in content and content.get("is_terminal") is False:
            return _failure(
                f"{name}:RECEIPT_INNER_NONTERMINAL",
                machine_status=content.get("machine_determined_status"),
                receipt=receipt_raw,
            )
        if "is_terminal" in content and content.get("is_terminal") is True:
            inner_verdict = str(content.get("receipt_verdict") or content.get("verdict") or "").upper()
            if inner_verdict and not inner_verdict.startswith("PASS"):
                return _failure(
                    f"{name}:RECEIPT_INNER_VERDICT_MISMATCH",
                    found_verdict=inner_verdict,
                    receipt=receipt_raw,
                )
        elif "is_terminal" not in content:
            return _failure(f"{name}:RECEIPT_HOLLOW_PASS", receipt=receipt_raw)
    except Exception as exc:
        return _failure(f"{name}:RECEIPT_PARSE_ERROR", error=str(exc))
    return None


def validate_full_completion_certificate(
    root: Path,
    registry_bytes: bytes,
    theorem_count: int,
) -> Dict[str, Any]:
    """Return ``PASS``, ``MISSING``, or ``INVALID`` for the full claim.

    ``MISSING`` is an unfinished-but-recoverable state.  ``INVALID`` means a
    certificate exists but is stale, malformed, or cites unverifiable
    evidence and therefore makes a would-be terminal registry inconsistent.
    """

    root = Path(root).resolve()
    path = root / CERTIFICATE_RELATIVE
    registry_sha = _sha256_bytes(registry_bytes)
    base = {
        "certificate": str(CERTIFICATE_RELATIVE).replace("\\", "/"),
        "registry_sha256": registry_sha,
        "theorem_count": theorem_count,
    }
    if not path.is_file():
        return {"status": "MISSING", "code": "CERTIFICATE_NOT_FOUND", **base}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return _failure("CERTIFICATE_JSON_INVALID", error=str(exc), **base)
    if not isinstance(value, Mapping):
        return _failure("CERTIFICATE_NOT_OBJECT", **base)

    if value.get("schema_version") != CERTIFICATE_SCHEMA:
        return _failure(
            "CERTIFICATE_SCHEMA_MISMATCH",
            found=value.get("schema_version", ""),
            **base,
        )
    if str(value.get("status", "")).upper() != "PASS":
        return _failure("CERTIFICATE_STATUS_NOT_PASS", found=value.get("status", ""), **base)
    if not str(value.get("issuer", "") or "").strip():
        return _failure("CERTIFICATE_ISSUER_MISSING", **base)
    if not str(value.get("issued_at", "") or "").strip():
        return _failure("CERTIFICATE_ISSUED_AT_MISSING", **base)
    if str(value.get("source_registry_sha256", "")).lower() != registry_sha:
        return _failure(
            "CERTIFICATE_REGISTRY_HASH_MISMATCH",
            expected=registry_sha,
            found=value.get("source_registry_sha256", ""),
            **base,
        )
    try:
        found_count = int(value.get("theorem_count"))
    except (TypeError, ValueError):
        return _failure("CERTIFICATE_THEOREM_COUNT_INVALID", **base)
    if found_count != theorem_count:
        return _failure(
            "CERTIFICATE_THEOREM_COUNT_MISMATCH",
            expected=theorem_count,
            found=found_count,
            **base,
        )

    evidence = value.get("evidence")
    if not isinstance(evidence, Mapping):
        return _failure("CERTIFICATE_EVIDENCE_MISSING", **base)
    failures = []
    for name in REQUIRED_EVIDENCE:
        failure = _validate_evidence(root, name, evidence.get(name))
        if failure is not None:
            failures.append(failure)
    if failures:
        return _failure("CERTIFICATE_EVIDENCE_INVALID", failures=failures, **base)

    # Validate individual theorem receipts: EVERY monograph source node must have a verified terminal receipt
    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
    theorems_jsonl = root / "docs" / "registry" / "theorems.jsonl"
    if not theorems_jsonl.is_file():
        return _failure("THEOREMS_REGISTRY_MISSING", **base)

    try:
        LeanEnvironmentIndex = _static_lean_audit.LeanEnvironmentIndex; generate_theorem_receipt = _static_lean_audit.generate_theorem_receipt; prewarm_kernel_axioms_cache = _static_lean_audit.prewarm_kernel_axioms_cache
        if (root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file() or (root / "FinitePGroups").is_dir():
            lean_idx = LeanEnvironmentIndex(root=root)
            lean_idx.index_repo()
            if not lean_idx.decls:
                return _failure("LEAN_DECLARATIONS_EMPTY", **base)
        else:
            return _failure("LEAN_ENVIRONMENT_MISSING", **base)
    except Exception as exc:
        return _failure("LEAN_INDEX_FAILED", error=str(exc), **base)

    theorem_rows = [json.loads(l) for l in theorems_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
    missing_receipts = []
    unclosed_theorems = []
    tampered_receipts = []

    try:
        prewarm_kernel_axioms_cache(theorem_rows, index=lean_idx, root=root)
    except Exception:
        pass

    for r in theorem_rows:
        tid = r.get("theorem_id", "")
        rec_path = receipts_dir / f"{tid}.json"
        if not rec_path.is_file():
            missing_receipts.append(tid)
            continue
        try:
            rdata = json.loads(rec_path.read_text(encoding="utf-8"))
            if not rdata.get("is_terminal") or rdata.get("receipt_verdict") != "PASS_TERMINAL_CERTIFIED":
                unclosed_theorems.append(f"{tid}:{rdata.get('machine_determined_status') or rdata.get('receipt_verdict')}")
                continue

            # Live reconstruction and comparison: verify disk receipt was not forged
            fresh_rec = generate_theorem_receipt(r, index=lean_idx)
            if not fresh_rec.get("is_terminal") or fresh_rec.get("receipt_verdict") != "PASS_TERMINAL_CERTIFIED":
                unclosed_theorems.append(f"{tid}:LIVE_AUDIT_REJECTED({fresh_rec.get('receipt_verdict')})")
            elif fresh_rec.get("receipt_sha256") != rdata.get("receipt_sha256"):
                tampered_receipts.append(f"{tid}:RECEIPT_HASH_MISMATCH(expected={fresh_rec.get('receipt_sha256')}, found={rdata.get('receipt_sha256')})")
        except Exception as exc:
            unclosed_theorems.append(f"{tid}:READ_ERROR({exc})")

    if missing_receipts:
        return _failure("THEOREM_RECEIPTS_MISSING", missing_theorems=missing_receipts, **base)
    if tampered_receipts:
        return _failure("THEOREM_RECEIPTS_TAMPERED", tampered_count=len(tampered_receipts), tampered_theorems=tampered_receipts, **base)
    if unclosed_theorems:
        return _failure("THEOREMS_NOT_ALL_TERMINAL", unclosed_count=len(unclosed_theorems), unclosed_theorems=unclosed_theorems, **base)

    return {
        "status": "PASS",
        "code": "FULL_LEAN_COMPLETION_CERTIFIED",
        "evidence_keys": list(REQUIRED_EVIDENCE),
        **base,
    }


def _read_completion_inputs(root):
    """Read the exact registry and the existing signature inputs."""
    theorems_path = root / "docs" / "registry" / "theorems.jsonl"
    goal_path = root / "campaign" / "CURRENT_GOAL.md"
    policy_path = root / "config" / "coordinator.toml"
    coverage_path = root / "docs" / "COVERAGE.md"

    if not theorems_path.is_file():
        return {
            "status": CompletionStatus.ERROR.value,
            "reason": f"Missing theorems registry: {theorems_path}",
        }

    try:
        # Keep the byte-exact registry payload for certificate binding.  The
        # text view is used for JSON parsing and stall signatures; the bytes
        # are what a final receipt must actually hash.
        theorems_bytes = theorems_path.read_bytes()
        theorems_raw = theorems_bytes.decode("utf-8")
        rows = [json.loads(line) for line in theorems_raw.splitlines() if line.strip()]
    except Exception as exc:
        return {
            "status": CompletionStatus.ERROR.value,
            "reason": f"Corrupted theorems.jsonl: {exc}",
        }

    goal_raw = goal_path.read_text(encoding="utf-8") if goal_path.is_file() else ""
    policy_raw = policy_path.read_text(encoding="utf-8") if policy_path.is_file() else ""
    return {
        "theorems_bytes": theorems_bytes,
        "theorems_raw": theorems_raw,
        "rows": rows,
        "goal_raw": goal_raw,
        "policy_raw": policy_raw,
        "coverage_path": coverage_path,
    }


def _record_terminal_status(r, tid, counts, open_ids, discrepancies):
    """Classify one registry claim without treating its label as proof."""
    term = r.get("proof_terminal_status", "OPEN")
    if term == "SOURCE_PROOF_FULL":
        counts["proof_full_count"] += 1
    elif term == "APPLICATION_DOMAIN_PROOF_FULL":
        counts["appl_full_count"] += 1
    elif term == "SOURCE_REFUTED_WITH_KERNEL_CE":
        counts["refuted_count"] += 1
    elif term == "CORRECTED_SOURCE_PROOF_FULL":
        counts["corrected_count"] += 1
    elif term == "PARTIAL_PROOF":
        counts["partial_count"] += 1
    elif term == "EXTERNAL_BLOCK":
        stype = r.get("source_type", "")
        source_status = str(r.get("source_status", "") or "")
        notes = str(r.get("notes", "") or "")
        is_external_boundary = (
            stype == "TEXTBOOK_EXTERNAL"
            or source_status in {"EXTERNAL_DEPENDENCY", "TEXTBOOK_UNCHECKED"}
            or "BLOCKED_EXTERNAL" in notes
        )
        if not is_external_boundary:
            discrepancies.append(
                f"{tid}: non-external node (source_type='{stype}') forbidden from having EXTERNAL_BLOCK terminal status"
            )
        counts["block_count"] += 1
    elif term == "OPEN":
        counts["open_count"] += 1
        open_ids.append(tid)
    elif term in CAMPAIGN_CLOSED_STATUSES:
        counts["campaign_closed_count"] += 1
        counts["campaign_closed_status_counts"][term] = counts["campaign_closed_status_counts"].get(term, 0) + 1
    else:
        discrepancies.append(f"{tid}: unknown proof_terminal_status '{term}'")


def _coverage_consistency(coverage_path, audit_full_count, open_count, total):
    """Compare the current projection with the observed registry counts."""
    # Check doc consistency
    doc_inconsistent = False
    doc_reason = ""
    if coverage_path.is_file():
        cov_text = coverage_path.read_text(encoding="utf-8")
        expected_line = f"SOURCE_AUDIT_FULL:              {audit_full_count} / {total}"
        expected_open = f"OPEN / MAIN CLASSIFICATION:     {open_count}"
        if expected_line not in cov_text or expected_open not in cov_text:
            doc_inconsistent = True
            doc_reason = "docs/COVERAGE.md does not reflect current registry counts"
    else:
        doc_inconsistent = True
        doc_reason = "docs/COVERAGE.md missing"
    return doc_inconsistent, doc_reason


def collect_completion_evidence(root: Path = ROOT) -> Dict[str, Any]:
    """Read inputs, row gates and projection state before any explicit repair."""
    evidence = _read_completion_inputs(root)
    if "status" in evidence:
        return evidence
    rows = evidence["rows"]
    # Import completion_gates
    reg_dir = root / "docs" / "registry"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))

    try:
        from completion_gates import audit_gates_for, proof_gates_for
    except Exception as exc:
        return {
            "status": CompletionStatus.ERROR.value,
            "reason": f"Failed to import completion_gates: {exc}",
        }

    try:
        LeanEnvironmentIndex = _static_lean_audit.LeanEnvironmentIndex
        lean_idx = LeanEnvironmentIndex(root=root)
        if (root / "FinitePGroups").is_dir():
            lean_idx.index_repo()
        try:
            check_declaration_in_cert_build = _static_receipt_reconstruction.check_declaration_in_cert_build
            check_declaration_in_cert_build._idx_cache = lean_idx
        except Exception:
            pass
    except Exception:
        lean_idx = None

    row_map = {r["theorem_id"]: r for r in rows}

    # A terminal label is only a candidate claim.  Re-run the proof-gate
    # predicate over every terminal row so a hand-edited/copy-pasted registry
    # cannot become COMPLETE merely by changing `proof_terminal_status`.
    terminal_statuses = {
        "SOURCE_PROOF_FULL",
        "APPLICATION_DOMAIN_PROOF_FULL",
        "SOURCE_REFUTED_WITH_KERNEL_CE",
        "CORRECTED_SOURCE_PROOF_FULL",
    }
    proof_gate_failures: List[str] = []
    semantic_gate_failures: List[str] = []
    for r in rows:
        tid = r.get("theorem_id", "")
        if r.get("proof_terminal_status") not in terminal_statuses:
            continue
        _proof_met, proof_unmet = proof_gates_for(r, row_map, index=lean_idx)
        if proof_unmet:
            proof_gate_failures.append(f"{tid}: " + ", ".join(proof_unmet))
        semantic_verdict = str(r.get("semantic_verdict", "") or "")
        if semantic_verdict not in FULL_SEMANTIC_VERDICTS:
            semantic_gate_failures.append(
                f"{tid}: semantic_verdict={semantic_verdict or 'MISSING'}"
            )
    counts = {
        "audit_full_count": 0,
        "proof_full_count": 0,
        "appl_full_count": 0,
        "refuted_count": 0,
        "corrected_count": 0,
        "partial_count": 0,
        "block_count": 0,
        "open_count": 0,
        "campaign_closed_count": 0,
        "campaign_closed_status_counts": {},
        "faithful_count": 0,
    }
    open_ids = []
    discrepancies = []

    for r in rows:
        tid = r.get("theorem_id", "")
        a_met, a_unmet = audit_gates_for(r)
        if not a_unmet:
            counts["audit_full_count"] += 1
        if r.get("source_prop_decl"):
            counts["faithful_count"] += 1
        _record_terminal_status(r, tid, counts, open_ids, discrepancies)

    doc_inconsistent, doc_reason = _coverage_consistency(
        evidence["coverage_path"], counts["audit_full_count"], counts["open_count"], len(rows))
    evidence.update(
        counts=counts, open_ids=open_ids, discrepancies=discrepancies,
        proof_gate_failures=proof_gate_failures, semantic_gate_failures=semantic_gate_failures,
        doc_inconsistent=doc_inconsistent, doc_reason=doc_reason,
    )
    return evidence


def _completion_status(rows, proof_gate_failures, semantic_gate_failures, discrepancies,
                       doc_inconsistent, doc_reason, ps_counts, project_state,
                       ext_only, completion_certificate):
    """Derive the existing conservative status after all current evidence checks."""
    if proof_gate_failures or semantic_gate_failures:
        status = CompletionStatus.INCONSISTENT
        failures = (proof_gate_failures + semantic_gate_failures)[:8]
        reason = (
            "Registry rows are marked terminal but their proof/semantic gates are unpaid: "
            + "; ".join(failures)
        )
    elif discrepancies or doc_inconsistent:
        status = CompletionStatus.INCONSISTENT
        reason = doc_reason or "; ".join(discrepancies)
    elif project_state == ps.ProjectState.COMPLETE.value:
        status = CompletionStatus.COMPLETE
        reason = (
            f"All {len(rows)} monograph source nodes are mathematically terminal and the "
            "hash-bound full Lean completion certificate is valid."
        )
    elif project_state == ps.ProjectState.NOT_COMPLETE.value and ext_only:
        status = CompletionStatus.BLOCKED_ONLY
        reason = (
            f"PROJECT_STATE=NOT_COMPLETE. Every unproven node ({ps_counts['external']}) is a "
            "genuine EXTERNAL_BLOCK boundary with no executable frontier; this is a pause, "
            "not project completion."
        )
    elif project_state == ps.ProjectState.NOT_COMPLETE.value and not ps_counts["open"] and not ps_counts["partial"]:
        cert_status = str(completion_certificate.get("status", ""))
        if cert_status == "INVALID":
            # A stale/invalid certificate on a would-be-terminal registry is
            # a contradictory claim, not a recoverable gap: fail closed.
            status = CompletionStatus.INCONSISTENT
            reason = (
                "Registry has no OPEN/PARTIAL rows, but the full Lean completion certificate "
                "is present and invalid/stale: "
                f"{completion_certificate.get('code', 'CERTIFICATE_INVALID')}."
            )
        else:
            status = CompletionStatus.CONTINUE
            reason = (
                "Registry has no OPEN/PARTIAL rows, but full Lean completion is not certified: "
                f"{completion_certificate.get('code', completion_certificate.get('status', 'UNKNOWN'))}."
            )
    else:
        status = CompletionStatus.CONTINUE
        reason = (
            f"Active formalization frontier: {ps_counts['open']} theorems OPEN, "
            f"{ps_counts['partial']} partial proofs, {ps_counts['terminal']} mathematically terminal."
        )
    return status, reason


def finish_completion_evidence(root: Path, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Check current certificate/receipts and derive the final completion result."""
    rows = evidence["rows"]
    theorems_bytes = evidence["theorems_bytes"]
    theorems_raw = evidence["theorems_raw"]
    goal_raw = evidence["goal_raw"]
    policy_raw = evidence["policy_raw"]
    open_ids = evidence["open_ids"]
    proof_gate_failures = evidence["proof_gate_failures"]
    semantic_gate_failures = evidence["semantic_gate_failures"]
    discrepancies = evidence["discrepancies"]
    doc_inconsistent = evidence["doc_inconsistent"]
    doc_reason = evidence["doc_reason"]
    counts = evidence["counts"]
    audit_full_count = counts["audit_full_count"]
    proof_full_count = counts["proof_full_count"]
    appl_full_count = counts["appl_full_count"]
    refuted_count = counts["refuted_count"]
    corrected_count = counts["corrected_count"]
    partial_count = counts["partial_count"]
    block_count = counts["block_count"]
    open_count = counts["open_count"]
    campaign_closed_count = counts["campaign_closed_count"]
    campaign_closed_status_counts = counts["campaign_closed_status_counts"]
    faithful_count = counts["faithful_count"]
    # Compute stall signature
    stall_sig = compute_stall_signature(root, theorems_raw, goal_raw, policy_raw, open_ids)

    # The independent certificate is deliberately checked even when the
    # registry looks terminal.  It binds the claim to the exact registry
    # bytes and to hash-checked full-build/semantic/axiom receipts.
    completion_certificate = validate_full_completion_certificate(
        root=root,
        registry_bytes=theorems_bytes,
        theorem_count=len(rows),
    )

    # Live receipt reconstruction.  The gate consumes this instead of the
    # registry's hand labels: every receipt is freshness-checked (self-hash +
    # source file hash), every proof declaration is checked against the
    # current certification build closure, and registry/receipt disagreement
    # fails closed.
    try:
        reconstruct_receipts = _static_receipt_reconstruction.reconstruct
        receipt_check = reconstruct_receipts(root=root, rows=rows, check_cert_build=True)
    except Exception as exc:
        receipt_check = {"verdict": "ERROR", "reason": str(exc), "counts": {"total": len(rows)},
                         "issues": [f"reconstruction_error:{exc}"], "issue_count": 1,
                         "reconstructed_proof_states": {}, "orphan_receipts": []}
    if receipt_check.get("verdict") != "PASS":
        inconsistent = True
        discrepancies = list(discrepancies) + [
            f"receipt_reconstruction:{issue}" for issue in receipt_check.get("issues", [])[:8]
        ]

    # Determine status.  The two-axis model drives the derivation:
    # PROJECT_STATE, TURN_ACTION, and FULL_LEAN_CLAIM_ALLOWED are all derived
    # here; none of them is a stored field.
    ps_counts = ps.summarize(rows)
    inconsistent = bool(proof_gate_failures or semantic_gate_failures
                        or discrepancies or doc_inconsistent)
    project_state = ps.derive_project_state(
        open_count=ps_counts["open"],
        partial_count=ps_counts["partial"],
        external_count=ps_counts["external"],
        terminal_count=ps_counts["terminal"],
        total_count=ps_counts["total"],
        inconsistent=inconsistent,
        certificate_status=str(completion_certificate.get("status", "")),
    )
    ext_only = ps.external_only_blocked(
        open_count=ps_counts["open"],
        partial_count=ps_counts["partial"],
        external_count=ps_counts["external"],
        inconsistent=inconsistent,
    )
    full_claim_allowed = ps.derive_full_claim_allowed(
        project_state=project_state,
        certificate_status=str(completion_certificate.get("status", "")),
    )

    status, reason = _completion_status(
        rows, proof_gate_failures, semantic_gate_failures, discrepancies,
        doc_inconsistent, doc_reason, ps_counts, project_state, ext_only, completion_certificate,
    )

    frontier = get_executable_frontier(rows)
    non_executable_frontier = get_non_executable_frontier(rows)

    turn_action = ps.derive_turn_action(
        project_state=project_state,
        has_executable_frontier=bool(frontier),
        external_only=ext_only,
        certificate_status=str(completion_certificate.get("status", "")),
        completion_error=False,
    )

    return {
        "status": status.value,
        "project_state": project_state,
        "turn_action": turn_action,
        "full_claim_allowed": full_claim_allowed,
        "proof_state_counts": ps_counts,
        "total_source_nodes": len(rows),
        "open_theorems_count": open_count,
        "source_audit_full_count": audit_full_count,
        "source_proof_full_count": proof_full_count,
        "application_domain_proof_full_count": appl_full_count,
        "refuted_count": refuted_count,
        "corrected_source_proof_full_count": corrected_count,
        "partial_count": partial_count,
        "external_block_count": block_count,
        "campaign_closed_count": campaign_closed_count,
        "campaign_closed_status_counts": campaign_closed_status_counts,
        "source_decl_present_count": faithful_count,
        "proof_gate_failure_count": len(proof_gate_failures),
        "proof_gate_failures": proof_gate_failures,
        "semantic_gate_failure_count": len(semantic_gate_failures),
        "semantic_gate_failures": semantic_gate_failures,
        "completion_certificate": completion_certificate,
        "current_executable_frontier": frontier,
        "non_executable_frontier": non_executable_frontier,
        "non_executable_frontier_count": len(non_executable_frontier),
        "stall_signature": stall_sig,
        "evidence_signature": stall_sig,
        "receipt_reconstruction": {
            "verdict": receipt_check.get("verdict"),
            "counts": receipt_check.get("counts"),
            "issue_count": receipt_check.get("issue_count", 0),
        },
        "reason": reason,
    }


def read_completion_evidence(root: Path = ROOT) -> Dict[str, Any]:
    """Read completion evidence without a repair switch or writer dependency."""
    evidence = collect_completion_evidence(root)
    if "status" in evidence:
        return evidence
    return finish_completion_evidence(root, evidence)
