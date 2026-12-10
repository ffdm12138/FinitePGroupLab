"""Read-only explicit stop markers and pending operator journal state.

Reads retain the existing fail-closed meanings. No marker is archived or removed,
no operator transaction is executed and no task or execution mode is changed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any

from maintenance_journal import _path

SCHEMA = "STOP_GATE_OPERATOR_TRANSACTION_V1"

MARKER = ".coord/DISABLE_STOP_GATE"

PENDING = ".coord/stop_gate_resume_pending.json"

JOURNALS = "work/transactions/stop-gate"

ENV_FLAGS = ("ANTIGRAVITY_STOP_GATE_DISABLE", "ANTIGRAVITY_STOP_GATE_DISABLED",
             "PROJECT_STOP_GATE_DISABLE")

class StopGateError(ValueError):
    pass

def _enabled(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "y"}

def stop_override(root: Path, *, include_marker: bool = True,
                  include_pending: bool = True) -> str:
    """Pure shared predicate; does not execute or recover a transaction."""
    if (root / "campaign/STOP").exists():
        return "campaign/STOP"
    for key in ENV_FLAGS:
        if _enabled(os.environ.get(key)):
            return "environment:" + key
    if include_pending and (root / PENDING).exists():
        return "pending stop-gate operator transaction"
    if include_marker and (root / MARKER).exists():
        return MARKER
    return ""

def _journal_path(root: Path, txid: str) -> Path:
    if not re.fullmatch(r"STOP-GATE-[A-Za-z0-9][A-Za-z0-9_-]{0,100}", txid):
        raise StopGateError("INVALID_TRANSACTION_ID")
    return _path(root, JOURNALS + "/" + txid + ".json")

def pending_stop_gate(root: Path) -> str:
    path = root / PENDING
    if not path.exists():
        return ""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if value["schema"] != SCHEMA:
            raise ValueError("schema")
        _journal_path(root, value["transaction_id"])
        return value["transaction_id"]
    except (ValueError, OSError, KeyError, TypeError):
        return "CORRUPT_STOP_GATE_PENDING"
