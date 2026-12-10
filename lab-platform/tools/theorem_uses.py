#!/usr/bin/env python3
"""Read-only Lean symbol-use navigator; lexical references are NOT proof dependencies.

REQ-FPG-054: complements math_asset_index.py --lookup (source/natural proof and
module import reverse navigation) with safe source-line candidate uses.
It never certifies a declaration, constructs a proof graph, writes registries,
runs Lake or mutates source. Obtain actual elaborated references from Lean LSP/
proof-term type/body dependencies before treating a candidate as a real user.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from math_asset_index import strip_lean_comments_and_strings

ROOT = Path(__file__).resolve().parents[1]
FQN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)+\Z")
LEFT = r"(?<![A-Za-z0-9_'.])"
RIGHT = r"(?![A-Za-z0-9_'])"
DECL_RE = re.compile(
    r"^\s*(?:(?:private|protected|noncomputable|partial)\s+)*"
    r"(?:theorem|lemma|def|abbrev|opaque|instance|example)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_']*)\b"
)


class LookupError(ValueError):
    pass


def find_uses(root: Path, fqn: str, *, limit: int = 30) -> dict:
    if not isinstance(fqn, str) or FQN_RE.fullmatch(fqn) is None:
        raise LookupError("FQN_FORMAT_REQUIRED")
    if not isinstance(limit, int) or not (1 <= limit <= 300):
        raise LookupError("LIMIT_OUT_OF_RANGE")
    root = Path(root).resolve()
    tree = root / "FinitePGroups"
    if not tree.is_dir() or tree.is_symlink():
        raise LookupError("PROJECT_LEAN_TREE_MISSING")
    name = fqn.rsplit(".", 1)[-1]
    fq_match = re.compile(LEFT + re.escape(fqn) + RIGHT)
    token_match = re.compile(LEFT + re.escape(name) + RIGHT)
    found = []
    unreadable = []
    scanned = 0
    for path in sorted(tree.rglob("*.lean")):
        if path.is_symlink() or not path.resolve().is_relative_to(tree.resolve()):
            unreadable.append(path.relative_to(root).as_posix())
            continue
        scanned += 1
        try:
            data = path.read_bytes()
            original = data.decode("utf-8-sig")
        except (OSError, UnicodeError):
            unreadable.append(path.relative_to(root).as_posix())
            continue
        masked = strip_lean_comments_and_strings(original).splitlines()
        actual = original.splitlines()
        for line_no, line in enumerate(masked, 1):
            full = bool(fq_match.search(line))
            short = bool(token_match.search(line))
            if not (full or short):
                continue
            kind = "QUALIFIED_LEXICAL_REFERENCE" if full else "UNQUALIFIED_LEXICAL_CANDIDATE"
            decl = DECL_RE.match(line)
            if decl and decl.group("name") == name:
                kind = "DECLARATION_CANDIDATE"  # not a theorem consumer
            found.append({
                "file": path.relative_to(root).as_posix(),
                "line": line_no,
                "kind": kind,
                "snippet": actual[line_no - 1].strip()[:180],
                "source_sha256": hashlib.sha256(data).hexdigest(),
                "confidence": "LEXICAL_NOT_ELABORATED",
            })
    return {
        "schema": "P02_THEOREM_USE_LOOKUP_V1",
        "query_fqn": fqn,
        "source_tree": "FinitePGroups/",
        "read_only": True,
        "does_not_verify_proof": True,
        "requires_lean_lsp_or_kernel_for_actual_uses": True,
        "files_scanned": scanned,
        "unreadable_paths": unreadable,
        "total_matches": len(found),
        "returned": min(limit, len(found)),
        "results": found[:limit],
        "qualification": ("Candidate source locations, not a proof-term dependency DAG "
                          "or a guaranteed semantic match. Same short theorem names "
                          "may belong to different namespaces. Use Lean findReferences "
                          "and approved native kernel/type/body dependency evidence "
                          "before accepting a true consumer."),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--symbol", required=True, help="Actual fully qualified Lean declaration name")
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        report = find_uses(args.root, args.symbol, limit=args.limit)
    except LookupError as exc:
        print(json.dumps({"error": str(exc), "read_only": True}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
