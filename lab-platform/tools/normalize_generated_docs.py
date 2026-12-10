#!/usr/bin/env python3
"""Check or explicitly normalize projection framing while retaining source evidence.

Default mode is read-only. --write archives the exact pre-change bytes under
history/projections before replacing a file. Generated blocks stay byte-identical.
This is not a theorem/status generator and must not be used to fabricate state.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INTRO = {
    "docs/STATUS.md": (
        "# STATUS — generated current projection\n\n"
        "> **Projection only.** Live runtime truth is SQLite/coordinator state; theorem truth is registry JSONL.\n"
        "> Historical manual STATUS tails were archived under `docs/history/projections/`.\n\n"
    ),
    "docs/COVERAGE.md": (
        "# COVERAGE — generated theorem coverage projection\n\n"
        "> **Projection only.** Do not hand-edit counts or theorem state. Source: `docs/registry/theorems.jsonl`.\n"
        "> Historical manual tails were archived under `docs/history/projections/`.\n\n"
    ),
    "docs/DEPENDENCY_GRAPH.md": (
        "# DEPENDENCY GRAPH — generated dependency projection\n\n"
        "> **Projection only.** Read together with the canonical registries; historical manual graph text is archived.\n\n"
    ),
    "docs/THEOREM_REGISTRY.md": (
        "# THEOREM REGISTRY — generated human-readable theorem projection\n\n"
        "> **Projection only.** Canonical theorem state lives in `docs/registry/theorems.jsonl`.\n\n"
    ),
    "docs/DISPATCH_BOARD.md": (
        "# DISPATCH BOARD — generated runtime projection\n\n"
        "> **Projection only.** Claimability and task state live in SQLite/coordinator state, not in this Markdown.\n\n"
    ),
    "docs/PROOF_FRONTIER.md": (
        "# PROOF FRONTIER — generated registry index\n\n"
        "> **Current navigation surface, not an independent proof ledger.**\n"
        "> The generated block reports registry facts. Historical hand-written frontier narratives were archived under\n"
        "> `docs/history/projections/` because they contained dated 'next move' and freeze language.\n"
        "> For actual completion/frontier decisions, inspect registry rows, findings, campaign direction, and completion-check.\n\n"
    ),
}
BLOCK_RE = re.compile(
    rb"<!-- GENERATED: (?P<name>[^>]+) -->.*?<!-- /GENERATED: (?P=name) -->", re.DOTALL,
)
OPEN_RE = re.compile(rb"<!-- GENERATED: ([^>]+) -->")
CLOSE_RE = re.compile(rb"<!-- /GENERATED: ([^>]+) -->")


def normalized_bytes(original: bytes, intro: str) -> bytes:
    # Decode solely to reject corrupt UTF-8. Regex and reconstruction operate on bytes.
    original.decode("utf-8")
    matches = list(BLOCK_RE.finditer(original))
    names = [match["name"] for match in matches]
    if not matches or OPEN_RE.findall(original) != names or CLOSE_RE.findall(original) != names:
        raise ValueError("Missing, nested, or mismatched generated-block markers")
    if len(names) != len(set(names)):
        raise ValueError("Duplicate generated-block names")
    return intro.encode("utf-8") + b"\n\n".join(match[0] for match in matches) + b"\n"


def normalize(rel: str, *, write: bool = False) -> tuple[bool, Path | None]:
    path = ROOT / rel
    original = path.read_bytes()
    replacement = normalized_bytes(original, INTRO[rel])
    if replacement == original:
        return False, None
    if not write:
        return True, None
    digest = hashlib.sha256(original).hexdigest()
    archive = ROOT / "docs/history/projections" / f"{path.stem}_before_normalize_{digest[:16]}.md"
    archive.parent.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        if archive.read_bytes() != original:
            raise RuntimeError(f"Refusing to overwrite nonmatching archive: {archive}")
    else:
        with archive.open("xb") as stream:
            stream.write(original)
    # Reject a concurrent edit after preflight/backup, rather than silently losing it.
    if path.read_bytes() != original:
        raise RuntimeError(f"Source changed during normalization: {rel}")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".docs-normalize-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(replacement)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return True, archive


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="Check only (the default)")
    modes.add_argument("--write", action="store_true", help="Archive originals and normalize framing")
    args = parser.parse_args()
    try:
        # Validate all marker sets before allowing any writes.
        for rel, intro in INTRO.items():
            normalized_bytes((ROOT / rel).read_bytes(), intro)
        changed = 0
        for rel in INTRO:
            pending, archive = normalize(rel, write=args.write)
            changed += int(pending)
            state = "NORMALIZED" if pending and args.write else "NEEDS_NORMALIZATION" if pending else "UNCHANGED"
            print(f"{state}:{rel}")
            if archive is not None:
                print(f"ARCHIVE:{archive.relative_to(ROOT).as_posix()}")
        print(f"NORMALIZE_MODE={'WRITE' if args.write else 'CHECK'}")
        return int(bool(changed) and not args.write)
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        print(f"NORMALIZE_ERROR:{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
