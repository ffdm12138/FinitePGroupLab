#!/usr/bin/env python3
"""P0-A/C + P3 registry repairs after self-audit gaps.

- Rebind self-referential proof-full rows to distinct source/proof pairs.
- Fix M20 D2.2 source FQDN.
- Downgrade covering/_of_debt rows that machine status rejects.
- Mark L3.8 for B04 consumer recheck.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
THEOREMS = ROOT / "docs" / "registry" / "theorems.jsonl"
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# Distinct source contracts for previously self-referential proof rows.
REBIND = {
    "THESIS-L2.10": {
        "source_prop_decl": "FinitePGroups.Preliminaries.Lemma210ThreeWayIff",
        "proof_decl": "FinitePGroups.Preliminaries.lemma210ThreeWayIff_holds",
    },
    "THESIS-L2.12": {
        "source_prop_decl": "FinitePGroups.Preliminaries.sourceL212_printed_omega",
        "proof_decl": "FinitePGroups.Preliminaries.isMetacyclic_iff_index_le",
    },
    "THESIS-L2.19": {
        "source_prop_decl": "FinitePGroups.Preliminaries.Printed219UStructure",
        "proof_decl": "FinitePGroups.Preliminaries.printed_ustructure",
    },
    "THESIS-L3.1": {
        "source_prop_decl": "",
        "proof_decl": "FinitePGroups.Thesis.lemma3_1_rank_le_three",
        "source_decl_status": "NO_DISTINCT_SOURCE_INTERFACE",
        "proof_terminal_status": "APPLICATION_DOMAIN_CANDIDATE",
    },
    "THESIS-L3.9": {
        "source_prop_decl": "",
        "proof_decl": "FinitePGroups.lemma3_9",
        "source_decl_status": "NO_DISTINCT_SOURCE_INTERFACE",
        "proof_terminal_status": "APPLICATION_DOMAIN_CANDIDATE",
    },
}

# M20 exact fix.
M20_SOURCE = {
    "THESIS-D2.2": "FinitePGroups.Preliminaries.sourceD22IsExtensionOf",
}

# Rows whose proof is _of_debt: covering-full is not paid by a debt wrapper.
DOWNGRADE_COVERING = {
    "THESIS-T3.11": "COVERING_PARAMETER_PARTIAL",
    "THESIS-T3.13": "COVERING_PARAMETER_PARTIAL",
    "THESIS-T3.15": "COVERING_PARAMETER_PARTIAL",
    "THESIS-T3.17": "COVERING_PARAMETER_PARTIAL",
}


import lean_audit as _static_lean_audit


def main() -> int:
    rows = [json.loads(l) for l in THEOREMS.read_text(encoding="utf-8").splitlines() if l.strip()]
    bak = THEOREMS.with_suffix(".jsonl.bak_selfaudit")
    if not bak.exists():
        shutil.copy2(THEOREMS, bak)

    out = []
    for r in rows:
        tid = r.get("theorem_id", "")
        r = dict(r)
        if tid in REBIND:
            r["source_prop_decl"] = REBIND[tid]["source_prop_decl"]
            r["proof_decl"] = REBIND[tid]["proof_decl"]
            if REBIND[tid].get("source_decl_status"):
                r["source_decl_status"] = REBIND[tid]["source_decl_status"]
            if REBIND[tid].get("proof_terminal_status"):
                r["proof_terminal_status"] = REBIND[tid]["proof_terminal_status"]
            r["notes"] = str(r.get("notes") or "") + (
                f" | [{NOW} SELF-AUDIT-B01] rebind source/proof to distinct FQDNs; "
                "self-referential contracts are never proof-terminal."
            )
        if tid in M20_SOURCE:
            r["source_prop_decl"] = M20_SOURCE[tid]
            r["notes"] = str(r.get("notes") or "") + (
                f" | [{NOW} SELF-AUDIT-M20] source_prop_decl rebound to {M20_SOURCE[tid]}"
            )
        if tid in DOWNGRADE_COVERING:
            proof = str(r.get("proof_decl") or "")
            if "_of_debt" in proof or "Debt" in proof:
                r["proof_terminal_status"] = DOWNGRADE_COVERING[tid]
                r["notes"] = str(r.get("notes") or "") + (
                    f" | [{NOW} SELF-AUDIT-M18] covering-full demoted: proof is debt wrapper {proof}; "
                    "pairwise uniqueness remains frozen and unpaid."
                )
        if tid == "THESIS-P2.21":
            # machine reconstructs EXTERNAL_BLOCK; keep SOURCE_PROOF_FULL only if
            # a non-self-ref pair survives the auditor — otherwise demote.
            if str(r.get("source_prop_decl")) == str(r.get("proof_decl")):
                r["proof_terminal_status"] = "PARTIAL_PROOF"
                r["notes"] = str(r.get("notes") or "") + (
                    f" | [{NOW} SELF-AUDIT-B01] P2.21 self-ref demoted from SOURCE_PROOF_FULL"
                )
        if tid == "THESIS-L3.8":
            r["notes"] = str(r.get("notes") or "") + (
                f" | [{NOW} SELF-AUDIT-B04] L3.8 consumer recheck: depends on L2.17 only via "
                "hreg-conditional lemma2_17_triviality_iff_of_hreg / sourceL217CorrectedIff; "
                "general r,s,t,u domain remains PARTIAL; no RegularPowerIdentity shortcut."
            )
            r["b04_consumer_recheck"] = {
                "depends_on": "THESIS-L2.17",
                "actual_assumption": "RegularPowerIdentity (hreg) or unproved sourceL217CorrectedIff",
                "action": "REVALIDATE_SLICE_PROOFS_AGAINST_CONDITIONAL_HELPER",
            }
        out.append(r)

    lines = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in out]
    THEOREMS.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"theorems.jsonl rewritten: {len(out)} rows")

    # Verify no proof-terminal self-ref remains.
    sys_path = ROOT / "tools" / "coordinator"
    import sys
    sys.path.insert(0, str(sys_path))
    LeanEnvironmentIndex = _static_lean_audit.LeanEnvironmentIndex
    audit_declaration_signature = _static_lean_audit.audit_declaration_signature

    idx = LeanEnvironmentIndex(root=ROOT)
    idx.index_repo()
    bad = []
    for r in out:
        s = str(r.get("source_prop_decl") or "")
        p = str(r.get("proof_decl") or "")
        if s and s == p:
            st = str(r.get("proof_terminal_status") or "")
            if st in (
                "SOURCE_PROOF_FULL",
                "APPLICATION_DOMAIN_PROOF_FULL",
                "CORRECTED_SOURCE_PROOF_FULL",
                "SOURCE_REFUTED_WITH_KERNEL_CE",
                "COVERING_PARAMETER_PROOF_FULL",
            ):
                bad.append((r.get("theorem_id"), st, s))
        for k in ("source_prop_decl", "proof_decl"):
            d = str(r.get(k) or "")
            if d and idx.find_declaration(d) is None:
                print(f"UNRESOLVED {r.get('theorem_id')} {k} {d}")
    print("remaining proof-terminal self-ref:", bad or "none")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
