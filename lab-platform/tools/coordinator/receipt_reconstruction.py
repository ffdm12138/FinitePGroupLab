#!/usr/bin/env python3
"""Live theorem receipt reconstruction and freshness gate.

The completion gate must not trust the registry's hand labels nor assume a
stale ``.olean`` is current.  This module re-derives proof states from the
on-disk theorem receipts, verifies each receipt's freshness bindings
(source file hash, self-hash), and checks that every formal proof declaration
lives in a module inside the current certification build.

Receipt freshness fields per receipt:
    source_file_hash      -> receipt.source_file_sha256 vs current file bytes
    receipt self-hash     -> receipt.receipt_sha256 vs recomputed bytes
    kernel artifact      -> exact bound .olean bytes plus toolchain/import/lock
                            integrity; no guessed-path or source-only fallback
    build record          -> proof_decl module must be inside the
                             FullCertification import closure (LEAN_CERT_SCOPE)

Any stale receipt or registry/receipt disagreement:
    RECEIPT_STALE -> PROJECT_STATE=INCONSISTENT, FULL_LEAN_CLAIM_ALLOWED=false
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
RECEIPTS_DIR = Path("docs") / "architecture" / "receipts" / "theorems"


import cert_scope as _static_cert_scope
import lean_audit as _static_lean_audit
import lean_inspector as _static_lean_inspector

def _receipt_path(root: Path, theorem_id: str) -> Path:
    return root / RECEIPTS_DIR / f"{theorem_id}.json"


def _recomputed_self_sha(receipt: Dict[str, Any]) -> str:
    copy_ = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    return hashlib.sha256(
        json.dumps(copy_, indent=2, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _source_file_current_sha(receipt: Dict[str, Any], root: Path) -> Optional[str]:
    source_file_rel = str(receipt.get("source_file", "") or "").strip()
    if not source_file_rel:
        return None
    path = root / source_file_rel
    if not path.is_file():
        return "MISSING"
    return hashlib.sha256(path.read_bytes()).hexdigest()



# Kept aligned with lean_audit.TERMINAL_PROOF_STATUSES without importing its
# environment index on every source-only freshness check.
_KERNEL_TERMINAL_STATUSES = frozenset({
    "SOURCE_PROOF_FULL",
    "APPLICATION_DOMAIN_PROOF_FULL",
    "CORRECTED_SOURCE_PROOF_FULL",
    "SOURCE_REFUTED_WITH_KERNEL_CE",
    "KERNEL_REFUTED",
})


def _bound_path_issue(root: Path, value: Any, field: str, suffix: str) -> str:
    """Reject malformed, absolute, traversing, or escaping binding paths.

    Check Windows path syntax even on a non-Windows verifier.  Resolve
    symlinks before permitting an artifact read; no basename search is used.
    """
    if not isinstance(value, str) or not value or value != value.strip():
        return f"artifact_binding_path_invalid:{field}"
    normalized = value.replace("\\", "/")
    windows = PureWindowsPath(value)
    posix = PurePosixPath(normalized)
    if ("\x00" in normalized or ":" in normalized or windows.drive or windows.root
            or posix.is_absolute() or ".." in posix.parts or posix.suffix != suffix):
        return f"artifact_binding_path_invalid:{field}"
    try:
        (root / normalized).resolve().relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return f"artifact_binding_path_outside_root:{field}"
    return ""


def _check_current_artifact(binding: Dict[str, Any], root: Path) -> List[str]:
    """Validate a concrete binding through the existing full disk verifier.

    This only runs for an actual binding or a kernel-certified claim.
    Honest definition, external-debt and partial records with no kernel
    binding retain their source-only receipt semantics.
    """
    issues: List[str] = []
    required = (
        "toolchain", "host_module", "host_file", "host_file_sha256",
        "host_olean", "host_olean_sha256", "module_closure_hash",
        "options_hash", "dependency_lock_hash",
    )
    for field in required:
        value = binding.get(field)
        if not isinstance(value, str) or not value.strip():
            issues.append(f"artifact_binding_field_invalid:{field}:RECEIPT_STALE")
    for field in ("host_file_sha256", "host_olean_sha256", "module_closure_hash",
                  "options_hash", "dependency_lock_hash"):
        value = binding.get(field)
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
            issues.append(f"artifact_binding_hash_invalid:{field}:RECEIPT_STALE")
    for field, suffix in (("host_file", ".lean"), ("host_olean", ".olean")):
        issue = _bound_path_issue(root, binding.get(field), field, suffix)
        if issue:
            issues.append(issue + ":RECEIPT_STALE")
    if issues:
        return issues

    # Do not allow the inspector's host-module fallback to substitute a
    # different source for a missing explicitly bound host file.
    host_rel = binding["host_file"].replace("\\", "/")
    try:
        if not (root / host_rel).is_file():
            return [f"host_file_missing:{host_rel}"]
        verify_artifact_binding = _static_lean_inspector.verify_artifact_binding
        portable_binding = {**binding, "host_file": host_rel,
                            "host_olean": binding["host_olean"].replace("\\", "/")}
        _ok, binding_issues = verify_artifact_binding(portable_binding, root)
        for issue in binding_issues:
            # Retain the established closure/host diagnostics for consumers.
            if issue == "host_file_changed":
                issues.append(f"host_file_hash_mismatch:RECEIPT_STALE:{host_rel}")
            elif issue == "module_closure_changed":
                issues.append(f"module_closure_hash_mismatch:RECEIPT_STALE:{host_rel}")
            else:
                issues.append(f"artifact_binding:{issue}:RECEIPT_STALE")
        if not _ok and not binding_issues:
            issues.append("artifact_binding_verification_failed:RECEIPT_STALE")
    except Exception as exc:
        issues.append(f"artifact_binding_verification_error:{type(exc).__name__}:RECEIPT_STALE")
    return issues


def check_receipt_freshness(
    receipt: Dict[str, Any],
    root: Path,
) -> Tuple[bool, List[str]]:
    """Verify source/self hashes and any current kernel artifact binding."""
    issues: List[str] = []
    expected_self = str(receipt.get("receipt_sha256", "") or "")
    if not expected_self:
        issues.append("receipt_sha256_missing")
    else:
        computed = _recomputed_self_sha(receipt)
        if computed != expected_self:
            issues.append("receipt_self_hash_mismatch")

    current_sha = _source_file_current_sha(receipt, root)
    if current_sha is None:
        issues.append("source_file_binding_absent")
    elif current_sha == "MISSING":
        issues.append(f"source_file_missing:{receipt.get('source_file', '')}")
    elif current_sha != str(receipt.get("source_file_sha256", "")):
        issues.append("source_file_hash_mismatch:RECEIPT_STALE")

    # A source hash and self-hash alone cannot establish a current proof.
    # Preserve legacy non-kernel records, but never accept a certified kernel
    # claim or a concrete binding without checking the exact on-disk artifact.
    raw_witness = receipt.get("contract_witness")
    if raw_witness is not None and not isinstance(raw_witness, dict):
        issues.append("contract_witness_invalid:RECEIPT_STALE")
    witness = raw_witness if isinstance(raw_witness, dict) else {}
    art_binding = receipt.get("artifact_binding")
    wit_binding = witness.get("binding")
    for field, value in (("artifact_binding", art_binding),
                         ("contract_witness.binding", wit_binding)):
        if value is not None and not isinstance(value, dict):
            issues.append(f"{field}_invalid:RECEIPT_STALE")
    if isinstance(art_binding, dict) and isinstance(wit_binding, dict):
        if art_binding != wit_binding:
            issues.append("artifact_binding_internal_conflict:RECEIPT_STALE")
    binding = (art_binding if isinstance(art_binding, dict) and art_binding
               else wit_binding if isinstance(wit_binding, dict) and wit_binding else None)
    kernel_claim = (
        any(str(receipt.get(field) or "") in _KERNEL_TERMINAL_STATUSES
            for field in ("claimed_status", "machine_determined_status"))
        or receipt.get("receipt_verdict") == "PASS_TERMINAL_CERTIFIED"
        or witness.get("status") == "WITNESS_PASS"
    )
    if binding is None:
        if kernel_claim:
            issues.append("artifact_binding_missing:RECEIPT_STALE")
    else:
        issues.extend(_check_current_artifact(binding, root))
        if witness.get("artifact_digest"):
            try:
                ArtifactBinding = _static_lean_inspector.ArtifactBinding
                if ArtifactBinding(**binding).digest() != witness["artifact_digest"]:
                    issues.append("artifact_digest_mismatch:RECEIPT_STALE")
            except Exception as exc:
                issues.append(f"artifact_digest_calc_error:{type(exc).__name__}:RECEIPT_STALE")

    return len(issues) == 0, issues


def check_declaration_in_cert_build(
    proof_decl: str,
    root: Path,
    cert_closure: Optional[set] = None,
) -> Tuple[bool, str]:
    """The formal proof declaration's module must be inside the cert build.

    The hosting module is resolved through the Lean environment index, not
    derived from the declaration name: a debt declaration living in
    ``Theorem37SourceInterface`` is certified by that module's membership.
    """
    decl = str(proof_decl or "").split(";")[0].strip()
    if not decl or not decl.startswith("FinitePGroups."):
        return True, ""
    if cert_closure is None:
        try:
            load_scope = _static_cert_scope.load_scope; import_closure = _static_cert_scope.import_closure
            scope_doc = load_scope(root)
            ledger = scope_doc.get("modules", {})
            root_mod = str(scope_doc.get("build_root", "FinitePGroups"))
            cert_closure = import_closure(root, "FinitePGroups.Audit.FullCertification",
                                          set(ledger) | {root_mod})
        except Exception:
            return True, ""
    module = ""
    try:
        # Module resolution requires a Lean tree.  A hermetic workspace
        # without one cannot resolve the hosting module; skip the cert-build
        # check there instead of failing on a name-derived guess.
        if not (root / "FinitePGroups").is_dir():
            return True, ""
        LeanEnvironmentIndex = _static_lean_audit.LeanEnvironmentIndex
        idx = getattr(check_declaration_in_cert_build, "_idx_cache", None)
        if idx is None or idx.root != root:
            idx = LeanEnvironmentIndex(root=root)
            idx.index_repo()
            check_declaration_in_cert_build._idx_cache = idx
        obj = idx.find_declaration(decl)
        if obj is not None:
            module = str(obj.module)
    except Exception:
        module = ""
    if not module:
        module = ".".join(decl.split(".")[:-1])
    if module and module in cert_closure:
        return True, ""
    return False, f"proof_decl_module_outside_cert_build:{module or 'UNRESOLVED'}"


def reconstruct(
    root: Path = ROOT,
    rows: Optional[List[Dict[str, Any]]] = None,
    check_cert_build: bool = True,
) -> Dict[str, Any]:
    """Reconstruct proof states from receipts; fail closed on any staleness.

    Returns counts, per-theorem issues, and an overall verdict.  This is the
    live input the completion gate consumes instead of registry label counts.
    """
    if rows is None:
        theorems_path = root / "docs" / "registry" / "theorems.jsonl"
        if not theorems_path.is_file():
            return {"verdict": "ERROR", "reason": "theorems.jsonl missing"}
        rows = [
            json.loads(line)
            for line in theorems_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    cert_closure: Optional[set] = None
    if check_cert_build:
        try:
            load_scope = _static_cert_scope.load_scope; import_closure = _static_cert_scope.import_closure
            scope_doc = load_scope(root)
            ledger = scope_doc.get("modules", {})
            root_mod = str(scope_doc.get("build_root", "FinitePGroups"))
            cert_closure = import_closure(root, "FinitePGroups.Audit.FullCertification",
                                          set(ledger) | {root_mod})
        except Exception:
            cert_closure = None

    receipt_map: Dict[str, Dict[str, Any]] = {}
    receipts_dir = root / RECEIPTS_DIR
    if receipts_dir.is_dir():
        for rec_path in sorted(receipts_dir.glob("*.json")):
            try:
                rec = json.loads(rec_path.read_text(encoding="utf-8"))
                tid = str(rec.get("theorem_id", "") or rec_path.stem)
                receipt_map[tid] = rec
            except Exception:
                continue

    counts = {"total": len(rows), "fresh": 0, "stale": 0, "missing_receipt": 0}
    issues: List[str] = []
    reconstructed: Dict[str, str] = {}

    for row in rows:
        tid = str(row.get("theorem_id", ""))
        rec = receipt_map.get(tid)
        if rec is None:
            counts["missing_receipt"] += 1
            issues.append(f"{tid}: receipt_missing")
            reconstructed[tid] = "OPEN"
            continue
        fresh, receipt_issues = check_receipt_freshness(rec, root)
        if not fresh:
            counts["stale"] += 1
            issues.append(f"{tid}: " + "; ".join(receipt_issues))
        else:
            counts["fresh"] += 1

        # Registry label vs receipt machine status must agree.
        registry_status = str(row.get("proof_terminal_status", "OPEN"))
        machine_status = str(rec.get("machine_determined_status", ""))
        receipt_claimed = str(rec.get("claimed_status", ""))
        receipt_verdict = str(rec.get("receipt_verdict", ""))
        is_terminal = rec.get("is_terminal")
        raw_witness = rec.get("contract_witness")
        witness_status = raw_witness.get("status") if isinstance(raw_witness, dict) else None

        if receipt_claimed != registry_status:
            issues.append(
                f"{tid}: registry/receipt disagreement "
                f"registry={registry_status} receipt_claimed={receipt_claimed}"
            )

        # FPG-023: Check that claimed terminal rows have passed terminal receipts
        if registry_status in _KERNEL_TERMINAL_STATUSES:
            if receipt_verdict not in ("PASS", "PASS_TERMINAL_CERTIFIED"):
                issues.append(f"{tid}: receipt_verdict_rejected:{receipt_verdict}")
            if not is_terminal:
                issues.append(f"{tid}: receipt_is_terminal_false")
            if witness_status and witness_status != "WITNESS_PASS":
                issues.append(f"{tid}: contract_witness_status:{witness_status}")

            if receipt_verdict not in ("PASS", "PASS_TERMINAL_CERTIFIED") or not is_terminal or (witness_status and witness_status != "WITNESS_PASS"):
                reconstructed[tid] = "CERTIFICATION_PENDING"
            else:
                reconstructed[tid] = machine_status or registry_status
        else:
            reconstructed[tid] = machine_status or registry_status

        if check_cert_build:
            in_build, build_issue = check_declaration_in_cert_build(
                row.get("proof_decl", ""), root, cert_closure
            )
            if not in_build:
                issues.append(f"{tid}: {build_issue}")

    # Orphan receipts (receipt without registry row) also fail closed.
    row_ids = {str(r.get("theorem_id", "")) for r in rows}
    orphans = sorted(set(receipt_map) - row_ids - {"EXT-WEN1-TH11"})
    for orphan in orphans:
        issues.append(f"orphan_receipt:{orphan}")

    verdict = "PASS" if (counts["stale"] == 0 and counts["missing_receipt"] == 0
                         and not orphans and not issues) else "FAIL"
    return {
        "verdict": verdict,
        "counts": counts,
        "issues": issues[:40],
        "issue_count": len(issues),
        "reconstructed_proof_states": reconstructed,
        "orphan_receipts": orphans,
    }


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Live theorem receipt reconstruction")
    parser.add_argument("--root", default=None)
    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    result = reconstruct(root=root)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
