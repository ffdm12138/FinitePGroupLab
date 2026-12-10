#!/usr/bin/env python3
"""N02: scan for embedded lease tokens, redact them, and invalidate in DB.

Acceptance: packaging scan contains no usable token; old tokens must die.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOKEN_RE = re.compile(r"WLEASE2_[A-Za-z0-9_\-]{8,}")
REDACT = "[REDACTED-N02]"
SKIP_PARTS = {".git", "node_modules", "_audit_pack_2026-09-25", ".lake"}
TEXT_SUFFIXES = {
    ".py", ".md", ".json", ".toml", ".txt", ".log", ".jsonl",
    ".ts", ".sh", ".cmd", ".ps1", ".bbl", ".bib", ".tex",
}


def scan(root: Path) -> list[tuple[Path, int]]:
    hits: list[tuple[Path, int]] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_PARTS for part in p.parts):
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        n = len(TOKEN_RE.findall(text))
        if n:
            hits.append((p, n))
    return hits


def redact(root: Path) -> int:
    changed = 0
    for p, _n in scan(root):
        text = p.read_text(encoding="utf-8", errors="ignore")
        new = TOKEN_RE.sub(REDACT, text)
        if new != text:
            p.write_text(new, encoding="utf-8")
            changed += 1
    return changed


def invalidate_db_tokens(root: Path) -> int:
    db = root / "tools" / "coordinator" / "coordinator.db"
    if not db.is_file():
        return 0
    import sqlite3

    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            "UPDATE worker_leases SET state='INVALIDATED', "
            "invalidation_reason='N02_TOKEN_ROTATION' "
            "WHERE state='ACTIVE' AND lease_token_sha256 != ''"
        )
        # Also drop any plaintext remnants in meta if present.
        conn.execute(
            "UPDATE meta SET value='REDACTED_N02' WHERE key LIKE '%lease_token%' "
            "OR key LIKE '%WLEASE%'"
        )
        conn.commit()
        return 1
    except sqlite3.OperationalError:
        return 0
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="N02 token scrub")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    hits = scan(root)
    print(f"N02_SCAN files_with_tokens={len(hits)}")
    for p, n in hits[:30]:
        print(f"  {p.relative_to(root).as_posix()} x{n}")
    if args.check_only:
        return 1 if hits else 0
    if hits:
        changed = redact(root)
        print(f"N02_REDACTED files={changed}")
    inv = invalidate_db_tokens(root)
    print(f"N02_DB_INVALIDATE={'yes' if inv else 'no-db-or-noop'}")
    leftover = scan(root)
    print(f"N02_RESIDUAL files={len(leftover)}")
    return 1 if leftover else 0


if __name__ == "__main__":
    raise SystemExit(main())
