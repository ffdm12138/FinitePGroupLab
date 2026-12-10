#!/usr/bin/env python3
"""Forensic checker for accidental root-level scratch files.

The canonical work lanes live below ``work/``.  This checker deliberately
does not remove or move anything; cleanup is a separate, receipt-producing
operation performed by the main coordinator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

# Keep the standalone checker on the same allowlist as the coordinator.  This
# prevents the CLI doctor and the forensic checker from disagreeing about what
# a clean root means.
sys.path.insert(0, str(Path(__file__).resolve().parent / "coordinator"))
import core  # noqa: E402


def inventory(root: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for path in core.root_unknown_paths(root):
        if path.is_symlink():
            kind = "UNKNOWN_ROOT_LINK"
            size = 0
            digest = ""
        elif path.is_dir():
            kind = "UNKNOWN_ROOT_DIRECTORY"
            size = 0
            digest = ""
        else:
            kind = "ONE_SHOT_SCRIPT" if path.suffix.lower() == ".py" else "EVIDENCE_DUMP"
            size = path.stat().st_size
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(
            {
                "name": path.name,
                "size": size,
                "sha256": digest,
                "classification": kind,
                "action": "REVIEW_OR_REVERSIBLE_ARCHIVE",
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[1]
    rows = inventory(root)
    if args.as_json:
        print(json.dumps({"root": str(root), "items": rows}, ensure_ascii=False, indent=2))
    else:
        print(f"ROOT={root}")
        print(f"ROOT_UNKNOWN_COUNT={len(core.root_unknown_paths(root))}")
        print(f"ROOT_SCRATCH_COUNT={len(rows)}")
        for row in rows:
            print(
                "ROOT_SCRATCH="
                f"{row['name']}|{row['classification']}|size={row['size']}|sha256={row['sha256']}"
            )
    return 1 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
