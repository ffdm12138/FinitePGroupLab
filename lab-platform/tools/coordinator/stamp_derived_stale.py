#!/usr/bin/env python3
"""N04: stamp derived human-readable materials with revision + STALE watermark.

Historical PASS artifacts must be distinguishable from the current tree state
without opening the SQLite snapshot.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[2]
STALE_MARKER = "<!-- DERIVED_STALE_BY_DEFAULT: verify against live registry/SQLite before citing -->"
GENERATED_DIRS = (
    Path("human_check"),
    Path("docs") / "architecture",
    Path("audit"),
)
HISTORICAL_PASS_HINTS = ("PASS", "CERTIFIED", "GREEN")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _revision(root: Path) -> str:
    for rel in (".git",):
        pass
    # Prefer content hash of theorems registry as the applicable snapshot.
    reg = root / "docs" / "registry" / "theorems.jsonl"
    if reg.is_file():
        import hashlib
        return hashlib.sha256(reg.read_bytes()).hexdigest()[:16]
    return "unknown-revision"


def stamp_file(path: Path, root: Path, force: bool = False) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "DERIVED_STALE_BY_DEFAULT" in text and not force:
        return "already_stamped"
    banner = (
        f"\n\n{STALE_MARKER}\n"
        f"<!-- generated_or_derived_at: {_now()} -->\n"
        f"<!-- applicable_registry_revision: {_revision(root)} -->\n"
        f"<!-- historical PASS does not imply current TREE_GREEN -->\n"
    )
    if path.suffix.lower() in {".md", ".txt", ".html"}:
        path.write_text(text + banner, encoding="utf-8")
        return "stamped"
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            path.write_text(text + banner, encoding="utf-8")
            return "stamped_text"
        if isinstance(data, dict):
            data["_derived_stale"] = True
            data["_derived_at"] = _now()
            data["_applicable_registry_revision"] = _revision(root)
            data["_note"] = "Historical PASS does not imply current TREE_GREEN"
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return "stamped_json"
    return "skipped"


def iter_targets(root: Path) -> List[Path]:
    out: List[Path] = []
    for rel in GENERATED_DIRS:
        d = root / rel
        if not d.is_dir():
            continue
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            if p.suffix.lower() not in {".md", ".txt", ".json", ".html"}:
                continue
            if "receipts" in p.parts:
                continue
            name = p.name.upper()
            if any(h in name for h in ("PASS", "CERTIF", "GREEN", "STALE", "HUMAN", "REPORT", "STATUS", "VIEW")):
                out.append(p)
            elif rel == Path("human_check"):
                out.append(p)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Stamp derived docs as STALE-by-default")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check", action="store_true", help="report only; do not write")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    targets = iter_targets(root)
    changed = 0
    for p in targets:
        if args.check:
            text = p.read_text(encoding="utf-8", errors="replace")
            if "DERIVED_STALE_BY_DEFAULT" not in text and "_derived_stale" not in text:
                print(f"UNSTAMPED={p.relative_to(root).as_posix()}")
                changed += 1
            continue
        status = stamp_file(p, root, force=args.force)
        if status.startswith("stamped"):
            changed += 1
            print(f"{status}={p.relative_to(root).as_posix()}")
    print(f"N04_DONE targets={len(targets)} changed={changed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def is_stale_derived(path: Path) -> bool:
    """N04: true when a derived view carries the STALE watermark."""
    try:
        t = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return True
    return ("DERIVED_STALE_BY_DEFAULT" in t) or ('"_derived_stale"' in t) or ("_derived_stale" in t)


def gate_allow_scheduling(path: Path) -> bool:
    """N04: stale derived views must not drive scheduling or release."""
    return not is_stale_derived(path)
