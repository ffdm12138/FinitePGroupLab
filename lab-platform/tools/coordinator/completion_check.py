#!/usr/bin/env python3
"""Unified completion gate machine-readable interface.

Single source of truth for full-text Lean formalization completion,
audit gates, proof gates, frontier determination, and anti-infinite-loop signatures.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from completion_evidence import (
    ROOT, CompletionStatus, collect_completion_evidence,
    finish_completion_evidence, read_completion_evidence,
)


if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def sync_docs(root: Path) -> Tuple[bool, str]:
    """Synchronize registry projections to docs/COVERAGE.md, STATUS.md, and human_check."""
    logs = []
    py_exe = sys.executable

    # 1. generate_coverage.py
    cov_script = root / "docs" / "registry" / "generate_coverage.py"
    if cov_script.is_file():
        try:
            subprocess.check_output(
                [py_exe, str(cov_script)],
                cwd=str(root),
                stderr=subprocess.STDOUT,
            )
            logs.append("generate_coverage: OK")
        except subprocess.CalledProcessError as exc:
            logs.append(f"generate_coverage failed: {exc.output.decode('utf-8', errors='replace')}")
            return False, "\n".join(logs)

    # 2. coord.py snapshot
    coord_script = root / "tools" / "coordinator" / "coord.py"
    if coord_script.is_file():
        try:
            subprocess.check_output(
                [py_exe, str(coord_script), "snapshot"],
                cwd=str(root),
                stderr=subprocess.STDOUT,
            )
            logs.append("coord snapshot: OK")
        except subprocess.CalledProcessError as exc:
            logs.append(f"coord snapshot failed: {exc.output.decode('utf-8', errors='replace')}")
            return False, "\n".join(logs)

    # 3. human_check/update.py
    hc_script = root / "human_check" / "update.py"
    if hc_script.is_file():
        try:
            subprocess.check_output(
                [py_exe, str(hc_script)],
                cwd=str(root),
                stderr=subprocess.STDOUT,
            )
            logs.append("human_check update: OK")
        except subprocess.CalledProcessError as exc:
            logs.append(f"human_check update failed: {exc.output.decode('utf-8', errors='replace')}")
            return False, "\n".join(logs)

    return True, "\n".join(logs)


def run_completion_check(root: Path = ROOT, fix: bool = False) -> Dict[str, Any]:
    """Keep explicit projection repairs in the writer-facing completion entry."""
    if not fix:
        return read_completion_evidence(root)
    evidence = collect_completion_evidence(root)
    if "status" in evidence:
        return evidence
    if evidence["discrepancies"] or evidence["doc_inconsistent"]:
        sync_ok, sync_log = sync_docs(root)
        if sync_ok:
            evidence["doc_inconsistent"] = False
            evidence["doc_reason"] = ""
        else:
            evidence["doc_reason"] = f"sync_docs failed: {sync_log}"
    return finish_completion_evidence(root, evidence)

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Machine-callable completion gate")
    parser.add_argument("--fix", action="store_true", help="Auto-fix doc and projection inconsistencies")
    parser.add_argument("--human", action="store_true", help="Print human-readable output instead of JSON")
    parser.add_argument("--root", default=None, help="Repository root directory")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else ROOT
    result = run_completion_check(root=root, fix=args.fix)

    if args.human:
        print("=" * 65)
        print(f"COMPLETION GATE: {result['status']}")
        print("=" * 65)
        print(f"  Reason:                         {result['reason']}")
        print(f"  Total source nodes:             {result.get('total_source_nodes')}")
        print(f"  SOURCE_AUDIT_FULL:              {result.get('source_audit_full_count')} / 44")
        print(f"  SOURCE_PROOF_FULL:              {result.get('source_proof_full_count')}")
        print(f"  APPLICATION_DOMAIN_PROOF_FULL:  {result.get('application_domain_proof_full_count')}")
        print(f"  SOURCE_REFUTED_WITH_KERNEL_CE:  {result.get('refuted_count')}")
        print(f"  CORRECTED_SOURCE_PROOF_FULL:    {result.get('corrected_source_proof_full_count')}")
        print(f"  PARTIAL_PROOF / SLICE:          {result.get('partial_count')}")
        print(f"  EXTERNAL_BLOCK:                 {result.get('external_block_count')}")
        print(f"  OPEN / MAIN CLASSIFICATION:     {result.get('open_theorems_count')}")
        print(f"  Stall Signature:                {result.get('stall_signature')[:16]}...")
        frontier = result.get("current_executable_frontier", [])
        if frontier:
            print("\n  Top Executable Frontier Items:")
            for item in frontier[:5]:
                print(f"    * [{item['status']}] {item['id']}: {item['suggested_action']}")
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    return 0 if result["status"] in (CompletionStatus.COMPLETE.value, CompletionStatus.CONTINUE.value, CompletionStatus.BLOCKED_ONLY.value) else 1


if __name__ == "__main__":
    raise SystemExit(main())
