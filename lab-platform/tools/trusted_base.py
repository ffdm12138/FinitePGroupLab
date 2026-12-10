#!/usr/bin/env python3
"""Read-only CLI for basis inventory, assurance proposals and successor packets.

All output is stdout; redirect only to a task-owned evidence path when needed.
Exit 0 for a structural check does not mean the base or thesis is certified.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

COORDINATOR = Path(__file__).resolve().parent / "coordinator"
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

from basis_inventory import BasisError
from basis_portfolio import asset_check, assurance_plan, packet, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("command", choices=["summary", "inventory", "plan", "packet", "check", "export-check", "asset-check"])
    parser.add_argument("target", nargs="?")
    parser.add_argument("--role", choices=("integrator", "source", "formal", "judge"),
                        default="integrator", help="Scoped blind semantic-review packet role")
    parser.add_argument("--profile", help="Explicit asset-check assurance profile")
    parser.add_argument("--contract-sha256", help="Exact current asset contract digest")
    parser.add_argument("--scope-sha256", help="Exact accepted-scope canonical digest")
    args = parser.parse_args()
    try:
        if args.command == "asset-check":
            if not all((args.target, args.profile, args.contract_sha256, args.scope_sha256)):
                raise BasisError("ASSET_CHECK_EXPLICIT_TARGET_PROFILE_CONTRACT_SCOPE_REQUIRED")
            out = asset_check(args.root, args.target, profile=args.profile,
                              contract_sha256=args.contract_sha256, scope_sha256=args.scope_sha256)
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0 if out["asset_reuse_ready"] else 2
        if any((args.profile, args.contract_sha256, args.scope_sha256)):
            raise BasisError("ASSET_CHECK_FLAGS_NOT_VALID_FOR_LEGACY_COMMAND")
        r = report(args.root)
        if args.command in {"summary", "check", "export-check"}:
            out = {"schema": r["schema"], "structure_check": "PASS", "assurance_state": r["assurance_state"],
                   "base_export_ready": r["base_export_ready"], "full_thesis_claim_allowed": False,
                   "full_thesis_authority": r["full_thesis_authority"], "counts": r["counts"],
                   "production_modules": r["inventory"]["production_count"],
                   "entrypoint_coverage": r["inventory"]["entrypoint_coverage"],
                   "outside_entrypoints": len(r["inventory"]["outside_entrypoints"]),
                   "assets": [{"asset_id": a["asset_id"], "legacy_core": a["legacy_core"],
                               "evidence": a["current_evidence"]["status"], "export_ready": a["export_ready"]}
                              for a in r["assets"].values()], "limitations": r["limitations"]}
        elif args.command == "inventory":
            out = {"inventory": r["inventory"], "source_rows": r["source_rows"],
                   "assets": r["assets"], "full_thesis_claim_allowed": False}
        elif args.command == "plan":
            out = {"schema": "BASIS_ASSURANCE_PLAN_V1", "status": "PROPOSALS_NOT_DISPATCHED",
                   "proposals": assurance_plan(r), "proof_lane": "Use current coord.py plan and exact thesis packets in parallel where independent."}
        else:
            if not args.target: raise BasisError("PACKET_TARGET_REQUIRED")
            out = packet(args.root, r, args.target, role=args.role)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 2 if args.command == "export-check" and not r["base_export_ready"] else 0
    except (BasisError, OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"structure_check": "ERROR", "base_export_ready": False,
                          "full_thesis_claim_allowed": False, "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    raise SystemExit(main())
