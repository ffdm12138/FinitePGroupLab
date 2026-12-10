"""Pure Markdown tables and CORE object-identity projection checks.

These functions render registry membership; they neither promote objects nor
read/write coordinator state. Snapshot owns all runtime and publication IO.
"""
from __future__ import annotations

import re
from typing import Any, Optional

CORE_GEN_BANNER = "<!-- generated: do not hand-edit -->"
BT_RE = re.compile(r"`([^`]+)`")
CORE_TABLE_HEADING = "## 已入核心（正式行）"


def md_cell(s: str, limit: int = 0) -> str:
    text = str(s).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    if limit and len(text) > limit:
        return text[: limit - 1] + "…"
    return text

def official_core_table_rows(text: str) -> list[list[str]]:
    start = text.find(CORE_TABLE_HEADING)
    if start < 0:
        start = text.find("| object_id |")
        heading_len = 0 if start >= 0 else -1
    else:
        heading_len = len(CORE_TABLE_HEADING)
    if start < 0:
        return []
    rest = text[start + max(heading_len, 0) :]
    nxt = rest.find("\n## ")
    block = rest if nxt < 0 else rest[:nxt]
    rows: list[list[str]] = []
    for ln in block.splitlines():
        if not ln.startswith("|") or ln.startswith("|---"):
            continue
        cells = [c.strip() for c in ln.strip("|").split("|")]
        if not cells or cells[0] in {"对象", "object_id", ""}:
            continue
        rows.append(cells)
    return rows

def _identity_score(rec: dict[str, Any], cells: list[str]) -> int:
    blob = " ".join(cells)
    lean_cell = cells[1] if len(cells) > 1 else ""
    primary = str(rec.get("lean_decl") or "")
    extras = [str(x) for x in (rec.get("lean_decls") or [])]
    bts = set(BT_RE.findall(lean_cell)) | set(BT_RE.findall(cells[0] if cells else ""))
    if primary and primary in blob:
        return 100
    short = primary.rsplit(".", 1)[-1] if primary else ""
    if short and len(short) >= 4 and short in bts:
        return 90
    for extra in extras:
        if extra and extra in blob:
            return 80
        es = extra.rsplit(".", 1)[-1] if extra else ""
        if es and len(es) >= 8 and es in bts:
            return 50
    return 0

def core_identity_match(core: list[dict[str, Any]], official_text: str) -> dict[str, Any]:
    """Same object identities (primary Lean decls), not the same prose columns."""
    official = official_core_table_rows(official_text)
    used: set[int] = set()
    missing: list[str] = []
    assigned: dict[str, int] = {}
    order = sorted(core, key=lambda r: -len(str(r.get("lean_decl") or "")))
    for rec in order:
        best_i, best_s = None, 0
        for i, cells in enumerate(official):
            if i in used:
                continue
            score = _identity_score(rec, cells)
            if score > best_s:
                best_s, best_i = score, i
        oid = str(rec.get("object_id") or "")
        if best_i is None or best_s <= 0:
            missing.append(oid)
            continue
        assigned[oid] = best_i
        used.add(best_i)
    unmatched = [i for i in range(len(official)) if i not in used]
    ok = len(core) == len(official) and not missing and not unmatched
    return {
        "ok": ok,
        "jsonl_n": len(core),
        "official_n": len(official),
        "missing_jsonl": missing,
        "unmatched_official": unmatched,
        "assigned": assigned,
    }

def render_core_generated(
    core: list[dict[str, Any]],
    official_n: int,
    identity: Optional[dict[str, Any]] = None,
) -> str:
    lines: list[str] = []
    a = lines.append
    a(CORE_GEN_BANNER)
    a("# CERTIFIED CORE — generated projection")
    a("")
    a(
        "> Canonical CORE membership = `docs/registry/objects.jsonl` "
        "(`core_status=IN_CORE`). **Do not hand-edit.** Human promotion rules: "
        "[CORE_PROMOTION_POLICY.md](./CORE_PROMOTION_POLICY.md). Pointer: "
        "[CERTIFIED_CORE.md](./CERTIFIED_CORE.md)."
    )
    ident_ok = bool(identity and identity.get("ok"))
    ident_line = (
        "object identities MATCH objects.jsonl (primary Lean decls)"
        if ident_ok
        else "object-identity check did not prove a bijection"
    )
    a(
        f"> This projection has **{len(core)}** IN_CORE rows; objects.jsonl count is "
        f"**{official_n}**. Identity: {ident_line}."
    )
    a("> Q01–Q08 are not CORE. theorems.jsonl stays paper-level.")
    a("")
    a("| object_id | Lean decl | module | source_relation | domain |")
    a("|---|---|---|---|---|")
    for rec in core:
        a(
            f"| `{md_cell(rec['object_id'])}` | `{md_cell(rec['lean_decl'])}` | "
            f"{md_cell(rec.get('module') or '')} | {md_cell(rec.get('source_relation') or '')} | "
            f"{md_cell(rec.get('domain') or '')} |"
        )
    a("")
    a("## Labels / not_safe_for (projection)")
    a("")
    for rec in core:
        a(f"### `{rec['object_id']}` — {rec.get('label') or rec['lean_decl']}")
        a("")
        a(f"- trust: `{rec.get('trust')}`")
        a(f"- object_semantic: `{rec.get('object_semantic')}`")
        ns = rec.get("not_safe_for") or []
        if ns:
            a("- not_safe_for: " + "; ".join(str(x) for x in ns))
        a("")
    return "\n".join(lines).rstrip() + "\n"
