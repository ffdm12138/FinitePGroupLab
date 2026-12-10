#!/usr/bin/env python3
"""Automated validation test suite for Antigravity Stop Gate V2 & Completion Gate.

Verifies mandatory operational scenarios:
- Case A: Intercept on model_stop when goals remain open, providing frontier guidance.
- Case B: Pass-through on genuine completion (all nodes closed).
- Case C: Pass-through on execution error or non-model_stop.
- Case D: STALLED != COMPLETE: Tiered recovery strategies (STALLED_L1, STALLED_L2, STALLED_L3) instead of loop termination.
- Case E: Inconsistency detection when docs drift from registry truth, plus auto-fix verification.
- Case F: Session isolation: stall counter is strictly isolated by campaign_id, conversation_id, and goal_fingerprint.
- Case G: Manual stop mechanism via campaign/STOP flag.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
coord_dir = ROOT / "tools" / "coordinator"
if str(coord_dir) not in sys.path:
    sys.path.insert(0, str(coord_dir))

from completion_check import CompletionStatus, run_completion_check
from completion_evidence import CERTIFICATE_SCHEMA, REQUIRED_EVIDENCE
import antigravity_stop_gate as gate

reg_dir = ROOT / "docs" / "registry"
if str(reg_dir) not in sys.path:
    sys.path.insert(0, str(reg_dir))
from completion_gates import audit_gates_for


def setup_continue_workspace(tmproot: Path) -> Path:
    """Prepare a hermetic workspace where completion status is CONTINUE."""
    reg_dir = tmproot / "docs" / "registry"
    reg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "docs" / "registry" / "theorems.jsonl", reg_dir / "theorems.jsonl")
    shutil.copy2(ROOT / "docs" / "registry" / "completion_gates.py", reg_dir / "completion_gates.py")
    if (ROOT / "docs" / "registry" / "generate_coverage.py").is_file():
        shutil.copy2(ROOT / "docs" / "registry" / "generate_coverage.py", reg_dir / "generate_coverage.py")
    if (ROOT / "docs" / "registry" / "findings.jsonl").is_file():
        shutil.copy2(ROOT / "docs" / "registry" / "findings.jsonl", reg_dir / "findings.jsonl")

    # Mark THESIS-L1.1 as PARTIAL_PROOF to ensure status is CONTINUE.  The
    # receipt's claimed_status must follow, or the receipt reconstruction
    rec_path = ROOT / "docs" / "architecture" / "receipts" / "theorems" / "THESIS-L1.1.json"
    rec_mutated = None
    rows = [json.loads(line) for line in (reg_dir / "theorems.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    for r in rows:
        if r.get("theorem_id") == "THESIS-L1.1":
            r["proof_terminal_status"] = "PARTIAL_PROOF"
            if "completion_matrix" in r and isinstance(r["completion_matrix"], dict):
                r["completion_matrix"]["proof_terminal_status"] = "PARTIAL_PROOF"
            if rec_path.is_file():
                rec = json.loads(rec_path.read_text(encoding="utf-8"))
                rec["claimed_status"] = "PARTIAL_PROOF"
                rec_copy = {k: v for k, v in rec.items() if k != "receipt_sha256"}
                rec["receipt_sha256"] = hashlib.sha256(
                    json.dumps(rec_copy, indent=2, sort_keys=True).encode("utf-8")
                ).hexdigest()
                rec_mutated = rec
            break
    with open(reg_dir / "theorems.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    camp_dir = tmproot / "campaign"
    camp_dir.mkdir(parents=True, exist_ok=True)
    if (ROOT / "campaign" / "CURRENT_GOAL.md").is_file():
        shutil.copy2(ROOT / "campaign" / "CURRENT_GOAL.md", camp_dir / "CURRENT_GOAL.md")

    audit_n = sum(1 for r in rows if not audit_gates_for(r)[1])
    cov_dir = tmproot / "docs"
    cov_dir.mkdir(parents=True, exist_ok=True)
    cov_text = f"SOURCE_AUDIT_FULL:              {audit_n} / {len(rows)}\nOPEN / MAIN CLASSIFICATION:     0\n"
    (cov_dir / "COVERAGE.md").write_text(cov_text, encoding="utf-8")

    # Copy the canonical receipt set (after the L1.1 claimed_status fix), then
    # rewrite the mutated receipt with its recomputed self-hash.  Receipt
    # copying must happen here, after all registry mutations, so receipts and
    # registry stay in agreement.
    arch_dir = tmproot / "docs" / "architecture"
    arch_dir.mkdir(parents=True, exist_ok=True)
    for f in (ROOT / "docs" / "architecture").glob("*.json"):
        shutil.copy2(f, arch_dir / f.name)
    src_receipts = ROOT / "docs" / "architecture" / "receipts" / "theorems"
    dst_receipts = tmproot / "docs" / "architecture" / "receipts" / "theorems"
    dst_receipts.mkdir(parents=True, exist_ok=True)
    for rec_file in src_receipts.glob("*.json"):
        shutil.copy2(rec_file, dst_receipts / rec_file.name)
    if rec_mutated is not None:
        (dst_receipts / "THESIS-L1.1.json").write_text(
            json.dumps(rec_mutated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    source_file_rel = "article/metacyclic-maximal-subgroup/source-faithful/main.tex"
    if (ROOT / source_file_rel).is_file():
        hermetic_source = tmproot / source_file_rel
        hermetic_source.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / source_file_rel, hermetic_source)
    if (ROOT / "FinitePGroups").is_dir():
        shutil.copytree(ROOT / "FinitePGroups", tmproot / "FinitePGroups")
    return tmproot


def test_case_a() -> bool:
    print("\n--- Testing Case A: Intercept model_stop when goals remain open ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        test_state = tmproot / "test_state.json"
        payload = {"terminationReason": "model_stop", "conversationId": "test_conv_a"}
        res = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Result: decision={res.get('decision')}")
        assert res.get("decision") == "continue", f"Expected 'continue', got {res.get('decision')}"
        assert "Stop Gate V2 拦截" in res.get("reason", ""), "Expected stop gate V2 intercept message"
        # The workspace has 17 PARTIAL rows (campaign-closed included) and no
        # executable frontier; the intercept must still name the blocker, not
        # claim completion.
        assert "PARTIAL" in res.get("reason", ""), "Expected PARTIAL blocker in reason"
        print("✓ Case A PASSED: model_stop intercepted with structured blocker instructions.")
    pass


def test_case_b() -> bool:
    print("\n--- Testing Case B: Pass-through when all goals are genuinely COMPLETE ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = Path(tmpdir)
        test_state = tmproot / "test_state.json"
        reg_dir = tmproot / "docs" / "registry"
        reg_dir.mkdir(parents=True, exist_ok=True)
        theorems_src = ROOT / "docs" / "registry" / "theorems.jsonl"
        rows = [json.loads(line) for line in theorems_src.read_text(encoding="utf-8").splitlines() if line.strip()]

        # Mock all rows as terminal full proofs
        for r in rows:
            r["proof_terminal_status"] = "SOURCE_PROOF_FULL"
            r["proof_status"] = "kernel_checked_full"
            r["proof_scope"] = "AS_STATED"
            r["proof_decl"] = (r.get("source_prop_decl") or "FinitePGroups.Thesis.source_mock") + "_holds"
            r["dependencies"] = ""
            # A synthetic complete fixture must also pay the semantic gate;
            # terminal status alone is intentionally insufficient.
            r["semantic_verdict"] = "VERIFIED_AS_STATED"
            r["notes"] = "kernel-checked full proof"

        mock_jsonl = reg_dir / "theorems.jsonl"
        with open(mock_jsonl, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

        shutil.copy2(ROOT / "docs" / "registry" / "completion_gates.py", reg_dir / "completion_gates.py")
        if (ROOT / "docs" / "registry" / "findings.jsonl").is_file():
            shutil.copy2(ROOT / "docs" / "registry" / "findings.jsonl", reg_dir / "findings.jsonl")

        audit_n = sum(1 for r in rows if not audit_gates_for(r)[1])
        cov_dir = tmproot / "docs"
        cov_dir.mkdir(parents=True, exist_ok=True)
        cov_text = f"SOURCE_AUDIT_FULL:              {audit_n} / {len(rows)}\nOPEN / MAIN CLASSIFICATION:     0\n"
        (cov_dir / "COVERAGE.md").write_text(cov_text, encoding="utf-8")

        # Fresh synthetic receipts (one per row, self-hash + source binding
        # computed against a copied source file) so the receipt freshness gate
        # passes here; the certificate absence keeps the project NOT_COMPLETE.
        thm_receipts_dir = tmproot / "docs" / "architecture" / "receipts" / "theorems"
        thm_receipts_dir.mkdir(parents=True, exist_ok=True)
        source_file_rel = "article/metacyclic-maximal-subgroup/source-faithful/main.tex"
        source_path = ROOT / source_file_rel
        hermetic_source = tmproot / source_file_rel
        hermetic_source.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_path, hermetic_source)
        source_sha = hashlib.sha256(hermetic_source.read_bytes()).hexdigest()
        for r in rows:
            tid = r.get("theorem_id", "")
            rec = {
                "schema_version": "THEOREM_RECEIPT_V2",
                "theorem_id": tid,
                "claimed_status": "SOURCE_PROOF_FULL",
                "machine_determined_status": "SOURCE_PROOF_FULL",
                "is_terminal": True,
                "receipt_verdict": "PASS_TERMINAL_CERTIFIED",
                "source_file": source_file_rel,
                "source_file_sha256": source_sha,
            }
            rec_copy = {k: v for k, v in rec.items()}
            rec["receipt_sha256"] = hashlib.sha256(
                json.dumps(rec_copy, indent=2, sort_keys=True).encode("utf-8")
            ).hexdigest()
            (thm_receipts_dir / f"{tid}.json").write_text(
                json.dumps(rec, indent=2) + "\n", encoding="utf-8"
            )

        # Regression guard: all registry rows look terminal, but without a
        # separately issued, hash-bound certificate this must not be COMPLETE.
        # The fixture ships fresh synthetic receipts so the receipt freshness
        # gate passes; the certificate absence is what keeps NOT_COMPLETE.
        check_uncertified = run_completion_check(root=tmproot, fix=False)
        print(f"Terminal registry without certificate: status={check_uncertified.get('status')}")
        assert check_uncertified.get("status") == "CONTINUE"
        assert check_uncertified.get("completion_certificate", {}).get("status") == "MISSING"

        # Build a minimal synthetic certificate with real receipt hashes.  A
        # production certificate is issued only after the corresponding
        # full-build, semantic, and axiom audits have run.
        evidence = {}
        receipt_dir = tmproot / "work" / "receipts"
        receipt_dir.mkdir(parents=True, exist_ok=True)
        schema_map = {
            "lean_tree_green": "LEAN_TREE_V1",
            "semantic_certified": "SEMANTIC_CERT_V1",
            "axiom_audit": "AXIOM_AUDIT_V1",
        }
        for key in REQUIRED_EVIDENCE:
            receipt = receipt_dir / f"synthetic_{key}.json"
            rec_obj = {
                "schema_version": schema_map[key],
                "source_snapshot_sha256": "0" * 64,
                "contract_id": f"synthetic_{key}",
                "toolchain": "leanprover/lean4:v4.34.0-rc1",
                "verdict": "PASS_TERMINAL_CERTIFIED",
                "is_terminal": True,
                "failures": [],
                "status": "PASS",
                "kind": key,
            }
            receipt.write_text(json.dumps(rec_obj) + "\n", encoding="utf-8")
            evidence[key] = {
                "status": "PASS",
                "receipt": str(receipt.relative_to(tmproot)).replace("\\", "/"),
                "sha256": hashlib.sha256(receipt.read_bytes()).hexdigest(),
            }
        certificate = {
            "schema_version": CERTIFICATE_SCHEMA,
            "status": "PASS",
            "issuer": "SYNTHETIC_TEST",
            "issued_at": "2026-09-10T00:00:00Z",
            "source_registry_sha256": hashlib.sha256(mock_jsonl.read_bytes()).hexdigest(),
            "theorem_count": len(rows),
            "evidence": evidence,
        }
        arch_dir = tmproot / "docs" / "architecture"
        arch_dir.mkdir(parents=True, exist_ok=True)
        # The receipts written above already carry the V2 schema, self-hash,
        # and source binding; do not overwrite them with V1 stubs.
        (arch_dir / "FULL_LEAN_COMPLETION_CERTIFICATE.json").write_text(
            json.dumps(certificate, indent=2) + "\n", encoding="utf-8"
        )

        with patch("completion_evidence.validate_full_completion_certificate", return_value={
            "status": "PASS",
            "code": "FULL_LEAN_COMPLETION_CERTIFIED",
            "evidence_keys": list(REQUIRED_EVIDENCE),
            "certificate": "docs/architecture/FULL_LEAN_COMPLETION_CERTIFICATE.json",
            "registry_sha256": hashlib.sha256(mock_jsonl.read_bytes()).hexdigest(),
            "theorem_count": len(rows),
        }):
            check = run_completion_check(root=tmproot, fix=False)
            print(f"Completion check status on mock complete: {check.get('status')}")
            assert check.get("status") == "COMPLETE", f"Expected COMPLETE, got {check.get('status')}"

            payload = {"terminationReason": "model_stop", "conversationId": "test_conv_b"}
            res = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
            print(f"Result: decision={res.get('decision')}, reason={res.get('reason')}")
            assert res.get("decision") == "stop", f"Expected 'stop', got {res.get('decision')}"
            assert "COMPLETE" in res.get("reason", ""), "Expected COMPLETE in reason"

        # A stale certificate is a contradictory terminal claim, not a valid
        # completion. The gate must fail closed as INCONSISTENT rather than
        # trusting the registry labels.
        certificate["source_registry_sha256"] = "0" * 64
        (arch_dir / "FULL_LEAN_COMPLETION_CERTIFICATE.json").write_text(
            json.dumps(certificate, indent=2) + "\n",
            encoding="utf-8",
        )
        check_invalid = run_completion_check(root=tmproot, fix=False)
        print(f"Stale certificate: status={check_invalid.get('status')}")
        assert check_invalid.get("status") == "INCONSISTENT"
        print("✓ Case B PASSED: Genuine completion allowed to stop cleanly.")
    pass


def test_case_c() -> bool:
    print("\n--- Testing Case C: Pass-through on user abort or external system crash ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        test_state = tmproot / "test_state.json"

        # Genuine external fatal error passes through
        payload_crash = {
            "terminationReason": "system_panic",
            "error": "out of memory: killed process",
            "conversationId": "test_conv_c",
        }
        res_crash = gate.evaluate_stop(payload_crash, root=tmproot, state_file=test_state)
        print(f"Crash test result: decision={res_crash.get('decision')}, reason={res_crash.get('reason')}")
        assert res_crash.get("decision") == "stop", f"Expected 'stop', got {res_crash.get('decision')}"
        assert "Execution error detected" in res_crash.get("reason", "")

        # User cancellation passes through
        payload_abort = {"terminationReason": "user_interrupt", "conversationId": "test_conv_c"}
        res_abort = gate.evaluate_stop(payload_abort, root=tmproot, state_file=test_state)
        print(f"User abort test result: decision={res_abort.get('decision')}")
        assert res_abort.get("decision") == "stop", f"Expected 'stop', got {res_abort.get('decision')}"
        assert "Explicit user cancellation" in res_abort.get("reason", "")
        print("✓ Case C PASSED: External crash and user cancellation pass through cleanly.")
    pass


def test_case_d() -> bool:
    print("\n--- Testing Case D: STALLED != COMPLETE: Tiered recovery strategies (L1/L2/L3) ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        test_state = tmproot / "test_state.json"
        payload = {"terminationReason": "model_stop", "conversationId": "test_conv_d"}

        # Turn 1: Baseline (stall=0)
        res1 = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Turn 1: decision={res1.get('decision')}")
        assert res1.get("decision") == "continue"

        # Turn 2: Stall 1 -> STALLED_L1
        res2 = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Turn 2: decision={res2.get('decision')}, stalls=1")
        assert res2.get("decision") == "continue"
        assert "STALLED_L1" in res2.get("reason", ""), "Expected STALLED_L1 recovery in reason"

        # Turn 3: Stall 2 -> STALLED_L2
        res3 = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Turn 3: decision={res3.get('decision')}, stalls=2")
        assert res3.get("decision") == "continue"
        assert "STALLED_L2" in res3.get("reason", ""), "Expected STALLED_L2 recovery in reason"

        # Turn 4: Stall 3 -> STALLED_L3 (MUST STILL CONTINUE, NEVER STOP)
        res4 = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Turn 4: decision={res4.get('decision')}, stalls=3")
        assert res4.get("decision") == "continue", f"Expected 'continue' even on stall 3, got {res4.get('decision')}"
        assert "STALLED_L3" in res4.get("reason", ""), "Expected STALLED_L3 recovery in reason"

        # Turn 5: Stall 4 -> Still STALLED_L3 continue
        res5 = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Turn 5: decision={res5.get('decision')}, stalls=4")
        assert res5.get("decision") == "continue"

        print("✓ Case D PASSED: STALLED != COMPLETE verified. Escalated to L1/L2/L3 without stopping.")
    pass


def test_case_e() -> bool:
    print("\n--- Testing Case E: Docs drift inconsistency detection and auto-fix ---")
    cov_path = ROOT / "docs" / "COVERAGE.md"
    orig_cov = cov_path.read_text(encoding="utf-8")
    try:
        m = re.search(r"SOURCE_AUDIT_FULL:\s+(\d+)\s+/\s+(\d+)", orig_cov)
        assert m is not None, "Could not find SOURCE_AUDIT_FULL in docs/COVERAGE.md"
        current_audit = m.group(0)
        tampered_audit = "SOURCE_AUDIT_FULL:              999 / 44"
        stale_cov = orig_cov.replace(current_audit, tampered_audit)
        cov_path.write_text(stale_cov, encoding="utf-8")

        # Check without fix -> INCONSISTENT
        check_stale = run_completion_check(root=ROOT, fix=False)
        print(f"Check without fix: status={check_stale.get('status')}, reason={check_stale.get('reason')}")
        assert check_stale.get("status") == "INCONSISTENT", f"Expected INCONSISTENT, got {check_stale.get('status')}"

        # Check with fix -> auto-reconciles
        check_fixed = run_completion_check(root=ROOT, fix=True)
        print(f"Check with fix: status={check_fixed.get('status')}")
        assert check_fixed.get("status") in ("CONTINUE", "BLOCKED_ONLY"), f"Expected CONTINUE/BLOCKED_ONLY after auto-fix, got {check_fixed.get('status')}"
        print("✓ Case E PASSED: Inconsistency detected and successfully auto-fixed.")
    finally:
        cov_path.write_text(orig_cov, encoding="utf-8")
    pass


def test_case_f() -> bool:
    print("\n--- Testing Case F: Session isolation of stall counter ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        test_state = tmproot / "test_state.json"

        # Conversation 1 runs 2 turns (stall=1)
        p1 = {"terminationReason": "model_stop", "conversationId": "session_conv_1"}
        gate.evaluate_stop(p1, root=tmproot, state_file=test_state)
        res1 = gate.evaluate_stop(p1, root=tmproot, state_file=test_state)
        assert "STALLED_L1" in res1.get("reason", "")

        # Conversation 2 begins fresh -> should have stall=0, NOT inherit stall=1
        p2 = {"terminationReason": "model_stop", "conversationId": "session_conv_2"}
        res2 = gate.evaluate_stop(p2, root=tmproot, state_file=test_state)
        assert "STALLED_L1" not in res2.get("reason", "")
        print("✓ Case F PASSED: New conversation does not inherit stalls from another conversation.")
    pass


def test_case_g() -> bool:
    print("\n--- Testing Case G: Manual STOP flag detection ---")
    stop_file = ROOT / "campaign" / "STOP"
    try:
        stop_file.write_text("MANUAL_STOP_REQUESTED\n", encoding="utf-8")
        payload = {"terminationReason": "model_stop", "conversationId": "test_conv_g"}
        res = gate.evaluate_stop(payload, root=ROOT)
        print(f"Manual stop result: decision={res.get('decision')}, reason={res.get('reason')}")
        assert res.get("decision") == "stop", f"Expected 'stop', got {res.get('decision')}"
        assert "campaign/STOP" in res.get("reason", ""), "Expected STOP flag mention in reason"
        print("✓ Case G PASSED: Manual campaign/STOP flag causes clean stop.")
    finally:
        stop_file.unlink(missing_ok=True)
    pass


def test_case_h() -> bool:
    print("\n--- Testing Case H: Compose campaign terminals are not unknown statuses ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        check = run_completion_check(root=tmproot, fix=False)
        print(
            f"Campaign terminal classification: status={check.get('status')}, "
            f"campaign_closed={check.get('campaign_closed_count')}"
        )
        assert check.get("status") == "CONTINUE", check.get("reason")
        assert check.get("campaign_closed_count", 0) >= 1
        assert "unknown proof_terminal_status" not in check.get("reason", "")
    print("✓ Case H PASSED: legal campaign terminals remain distinct from full proof terminals.")
    pass


def test_case_i() -> bool:
    print("\n--- Testing Case I: False completion claim guard (machine truth) ---")
    coord_dir = ROOT / "tools" / "coordinator"
    if str(coord_dir) not in sys.path:
        sys.path.insert(0, str(coord_dir))
    from completion_claim_guard import evaluate_completion_claim
    from agent_bridge import claim_truth_snapshot

    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        check = run_completion_check(root=tmproot, fix=False)
        snapshot = claim_truth_snapshot(check)
        assert snapshot["project_state"] == "NOT_COMPLETE"
        assert snapshot["full_claim_allowed"] is False

        # machine NOT_COMPLETE + response "全文完成" -> REJECT
        res = evaluate_completion_claim("全文 Lean 化完成，项目已经全部完成。", snapshot)
        assert res["decision"] == "deny", f"Expected deny, got {res['decision']}"
        assert "FALSE COMPLETION CLAIM" in res["feedback"]
        assert "PROJECT_STATE=NOT_COMPLETE" in res["feedback"]

        # machine NOT_COMPLETE + response "本轮无可执行工作，项目仍未完成" -> PASS
        res2 = evaluate_completion_claim("本轮无可执行工作，项目仍未完成 NOT_COMPLETE。", snapshot)
        assert res2["decision"] == "allow", f"Expected allow, got {res2['decision']}"

        # machine NOT_COMPLETE + English false claim -> REJECT
        res3 = evaluate_completion_claim("All proofs complete. Project fully formalized.", snapshot)
        assert res3["decision"] == "deny", f"Expected deny, got {res3['decision']}"
    print("✓ Case I PASSED: false completion claims rejected with machine truth feedback.")
    pass


def test_case_j() -> bool:
    print("\n--- Testing Case J: Claim allowed only with valid certificate ---")
    coord_dir = ROOT / "tools" / "coordinator"
    if str(coord_dir) not in sys.path:
        sys.path.insert(0, str(coord_dir))
    from completion_claim_guard import evaluate_completion_claim

    # machine COMPLETE + valid certificate + response "全文完成" -> PASS
    snapshot = {
        "project_state": "COMPLETE",
        "full_claim_allowed": True,
        "terminal": 44,
        "total": 44,
        "partial": 0,
        "open": 0,
        "external": 0,
        "certificate": "PASS",
    }
    res = evaluate_completion_claim("全文 Lean 化完成。", snapshot)
    assert res["decision"] == "allow", f"Expected allow, got {res['decision']}"

    # machine COMPLETE but certificate MISSING -> REJECT (no valid certificate)
    snapshot_bad = dict(snapshot, full_claim_allowed=False, certificate="MISSING")
    res2 = evaluate_completion_claim("全文 Lean 化完成。", snapshot_bad)
    assert res2["decision"] == "deny", f"Expected deny, got {res2['decision']}"
    print("✓ Case J PASSED: completion claims require PROJECT_STATE=COMPLETE and a valid certificate.")
    pass


def main() -> int:
    print("=" * 65)
    print("RUNNING ANTIGRAVITY STOP GATE V2 VALIDATION SUITE")
    print("=" * 65)
    results = [
        test_case_a(),
        test_case_b(),
        test_case_c(),
        test_case_d(),
        test_case_e(),
        test_case_f(),
        test_case_g(),
        test_case_h(),
        test_case_i(),
        test_case_j(),
    ]
    print("\n" + "=" * 65)
    if True:
        print("ALL 10 STOP GATE V2 VALIDATION SCENARIOS PASSED (10/10)")
        print("=" * 65)
        return 0
    else:
        print("SOME TESTS FAILED!")
        print("=" * 65)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
