#!/usr/bin/env python3
"""Agent Truth Snapshot generator (state/AGENT_TRUTH_SNAPSHOT.md).

Generates a <=4 KB machine-truth file that every provider reads at agent
startup.  The header is authoritative: PROJECT_STATE and
FULL_LEAN_CLAIM_ALLOWED come from the completion gate, never from documents.
Historical STATUS / human_check / old goal files are reference only and hold
no project-truth authority.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT_RELATIVE = Path("state") / "AGENT_TRUTH_SNAPSHOT.md"
MAX_SNAPSHOT_BYTES = 4096

coord_dir = Path(__file__).resolve().parent
if str(coord_dir) not in sys.path:
    sys.path.insert(0, str(coord_dir))


import program_completion as _static_program_completion

def build_snapshot_markdown(root: Path, completion: Optional[Dict[str, Any]] = None) -> str:
    if completion is None:
        run_scoped_completion = _static_program_completion.run_scoped_completion
        completion = run_scoped_completion(root=root, scope="active", fix=False)

    ps_counts = completion.get("proof_state_counts", {})
    cert = completion.get("completion_certificate", {})
    frontier = completion.get("current_executable_frontier", [])
    non_exec = completion.get("non_executable_frontier", [])
    receipt = completion.get("receipt_reconstruction", {})

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stall_sig = completion.get("stall_signature", "")
    snap_id = stall_sig[:16] if stall_sig else hashlib.sha256(now_iso.encode()).hexdigest()[:16]
    lines = [
        "```text",
        f"PROJECT_STATE={completion.get('project_state', 'NOT_COMPLETE')}",
        f"FULL_LEAN_CLAIM_ALLOWED={str(completion.get('full_claim_allowed', False)).lower()}",
        f"COMPLETION_SCOPE={completion.get('completion_scope', 'THESIS_FULL_LEANIZATION')}",
        f"SCOPE_CLAIM_ALLOWED={str(completion.get('scope_claim_allowed', False)).lower()}",
        "",
        "THIS TURN MAY STOP WITHOUT THE PROJECT BEING COMPLETE.",
        "WORKFLOW CLOSED DOES NOT MEAN THEOREM PROVED.",
        "BUILD GREEN DOES NOT MEAN FULL LEAN COMPLETE.",
        "```",
        "",
        "```text",
        f"snapshot_id={snap_id}",
        f"execution_mode=READ_FROM_CANONICAL_CONFIG",
        f"total_source_nodes={completion.get('total_source_nodes', 0)}",
        f"terminal={ps_counts.get('terminal', 0)}",
        f"partial={ps_counts.get('partial', 0)}",
        f"open={ps_counts.get('open', 0)}",
        f"external={ps_counts.get('external', 0)}",
        f"workflow_closed_nonterminal={ps_counts.get('workflow_closed_nonterminal', 0)}",
        f"certificate={cert.get('status', 'MISSING')}",
        f"receipt_reconstruction={receipt.get('verdict', 'UNKNOWN')}",
        f"turn_action={completion.get('turn_action', 'UNKNOWN')}",
        f"generated_at={now_iso}",
        "```",
        "",
        "## Current executable frontier",
        "",
    ]
    if frontier:
        for item in frontier[:5]:
            if isinstance(item, dict):
                act = item.get("residual_obligation") or item.get("suggested_action", "")
                if len(act) > 140:
                    act = act[:137] + "..."
                lines.append(
                    f"- [{item.get('status')}] {item.get('id')}: {act}"
                )
    else:
        lines.append("- (empty: no executable frontier; external pauses may apply)")
    lines += ["", "## Current blocker summary", ""]
    ext_count = ps_counts.get("external", 0)
    if non_exec:
        for item in non_exec[:5]:
            if isinstance(item, dict):
                lines.append(f"- {item.get('id')}: {item.get('actionability_reason', '')}")
    elif ext_count > 0:
        lines.append(f"- {ext_count} external block(s) tracked in registry (e.g. EXT-WEN1, EXT-XU-LEMMA216, Blackburn 6.1.1).")
    else:
        lines.append("- (none reported)")
    lines += [
        "",
        "Historical STATUS, human_check, and old goal files are reference only:",
        "they hold no project-truth authority.",
        "",
    ]
    return "\n".join(lines)


def write_snapshot(root: Path = ROOT, completion: Optional[Dict[str, Any]] = None) -> Path:
    text = build_snapshot_markdown(root, completion)
    out = root / SNAPSHOT_RELATIVE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return out


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Regenerate AGENT_TRUTH_SNAPSHOT.md")
    parser.add_argument("--root", default=None)
    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    out = write_snapshot(root)
    size = out.stat().st_size
    print(f"wrote {out} ({size} bytes)")
    if size > MAX_SNAPSHOT_BYTES:
        print(f"WARNING: snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
