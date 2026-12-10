#!/usr/bin/env python3
"""T04: re-baseline historical terminal rows under the hardened gates.

Does NOT rewrite historical receipts into new certificates.  Emits one row per
claimed terminal with a real layered conclusion:

  PROOF_VALID | CONTRACT_MISMATCH | SOURCE_FIDELITY_REVIEW | ENV_UNAVAILABLE |
  NON_TERMINAL | WITNESS_FAIL | INVALID
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
coord = Path(__file__).resolve().parent
if str(coord) not in sys.path:
    sys.path.insert(0, str(coord))

from lean_audit import (  # noqa: E402
    TERMINAL_PROOF_STATUSES,
    generate_theorem_receipt,
    verify_theorem_receipt,
    LeanEnvironmentIndex,
)

OUT_REL = Path("docs") / "architecture" / "reviews" / "TERMINAL_REBASELINE.jsonl"


def rebaseline(root: Path = ROOT) -> List[Dict[str, Any]]:
    theorems = root / "docs" / "registry" / "theorems.jsonl"
    rows = [
        json.loads(line)
        for line in theorems.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    idx = LeanEnvironmentIndex(root=root)
    idx.index_repo()
    out: List[Dict[str, Any]] = []
    for row in rows:
        claimed = str(row.get("proof_terminal_status") or "")
        if claimed not in TERMINAL_PROOF_STATUSES:
            continue
        tid = str(row.get("theorem_id") or "")
        rec = generate_theorem_receipt(row, index=idx)
        witness = rec.get("contract_witness") or {}
        wstatus = str(witness.get("status") or "")
        verdict = str(rec.get("receipt_verdict") or "")
        failures = list(rec.get("failures") or [])

        if wstatus == "ENV_UNAVAILABLE" or any("ENV_UNAVAILABLE" in f or "lean_or_lake_unavailable" in f for f in failures):
            conclusion = "ENV_UNAVAILABLE"
        elif wstatus == "WITNESS_FAIL":
            conclusion = "WITNESS_FAIL"
        elif any("source_file_missing" in f or "source_fidelity" in f.lower() for f in failures):
            conclusion = "SOURCE_FIDELITY_REVIEW"
        elif any("target_conclusion_mismatch" in f or "contract_witness" in f for f in failures):
            conclusion = "CONTRACT_MISMATCH"
        elif verdict == "PASS_TERMINAL_CERTIFIED" and rec.get("is_terminal"):
            ok, issues = verify_theorem_receipt(rec, root=root)
            conclusion = "PROOF_VALID" if ok else "CONTRACT_MISMATCH"
            if issues and conclusion == "PROOF_VALID":
                conclusion = "CONTRACT_MISMATCH"
                failures.extend(issues)
        elif verdict == "FAIL_TERMINAL_REJECTED":
            conclusion = "CONTRACT_MISMATCH"
        else:
            conclusion = "INVALID" if failures else "NON_TERMINAL"

        out.append(
            {
                "theorem_id": tid,
                "claimed_status": claimed,
                "receipt_verdict": verdict,
                "witness_status": wstatus,
                "witness_kind": witness.get("witness_kind"),
                "conclusion": conclusion,
                "failures": failures[:12],
                "artifact_digest": witness.get("artifact_digest") or rec.get("artifact_binding"),
                "review_independent": False,
                "historical_receipt_preserved": True,
            }
        )
    return out


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Re-baseline terminal rows")
    ap.add_argument("--root", default=None)
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    results = rebaseline(root)
    out_path = root / OUT_REL
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    counts: Dict[str, int] = {}
    for r in results:
        counts[r["conclusion"]] = counts.get(r["conclusion"], 0) + 1
    print(json.dumps({"rows": len(results), "counts": counts, "out": str(OUT_REL)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
