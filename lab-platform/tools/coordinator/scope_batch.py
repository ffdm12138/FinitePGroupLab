"""Conservative conflict-free candidate batches for native-host workers.

This module is policy-independent. It never starts a model, claims a task,
grants a slot, or approves changes to a shared file.
"""
from __future__ import annotations

import json
from typing import Any


def _scope_paths(row: Any, field: str) -> list[str]:
    """Normalize task read/write scopes for conservative batch conflict checks."""
    try:
        raw = row[field]
        values = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(values, list):
            return [""]
        return [str(p).replace("\\", "/").strip("/").removeprefix("./") for p in values]
    except (KeyError, IndexError, TypeError, ValueError):
        return [""]


def _scopes_overlap(a: str, b: str) -> bool:
    # Empty/malformed and glob-based scopes are unknown, hence exclusive.
    if not a or not b or "*" in a or "*" in b:
        return True
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def choose_scope_disjoint_rows(rows: list[Any], limit: int) -> list[Any]:
    """Greedy, priority-ordered batch; exclude W/W, W/R and R/W overlap.

    The returned batch is advisory. Main must still obtain real host/task/slot
    leases and re-check all scopes when authorizing actual workers.
    """
    chosen: list[Any] = []
    for candidate in rows:
        if len(chosen) >= max(0, limit):
            break
        cw = _scope_paths(candidate, "write_set")
        cr = _scope_paths(candidate, "read_set")
        conflict = False
        for prior in chosen:
            pw = _scope_paths(prior, "write_set")
            pr = _scope_paths(prior, "read_set")
            if any(_scopes_overlap(x, y) for x in cw for y in pw + pr):
                conflict = True
                break
            if any(_scopes_overlap(x, y) for x in cr for y in pw):
                conflict = True
                break
        if not conflict:
            chosen.append(candidate)
    return chosen
