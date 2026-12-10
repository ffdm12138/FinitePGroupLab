"""Exact read-only frontier admission, snapshot codec and authority identities.

This module never selects or changes tasks, schedules work, accepts mathematics,
or imports a Main transaction/authority controller. Existing signed hashes,
receipts, all duplicate findings and scoped read lifetimes retain their meaning.
"""
from __future__ import annotations

from contextvars import ContextVar
from functools import wraps
import hashlib
import json
from pathlib import Path
from typing import Any

from core import transaction_load
from task_admission_identity import _applying_record_hash

SCHEMA = "OPEN_FRONTIER_TASK_V1"

FINDINGS_REL = "docs/registry/findings.jsonl"

TASKS_REL = "docs/dispatch/tasks.jsonl"

AUTHORITY_PATHS = frozenset({
    "THUNDER_GOAL_6PRO_R2_20261106.md", "docs/reference/program-goal-prompt.md",
})

class FrontierError(ValueError):
    pass

_READ_CACHE = ContextVar("open_frontier_read_cache", default=None)

def snapshot_read(function):
    """Cache canonical read snapshots within one operation, never across calls."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        if _READ_CACHE.get() is not None:
            return function(*args, **kwargs)
        token = _READ_CACHE.set({})
        try:
            return function(*args, **kwargs)
        finally:
            _READ_CACHE.reset(token)
    return wrapped

def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":")).encode("utf-8")).hexdigest()

def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def _rows(root: Path, rel: str, key: str) -> dict[str, dict]:
    path = root / rel
    cache = _READ_CACHE.get()
    cache_key = (str(root.resolve()), rel, key)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    if not path.is_file():
        return {}
    out = {}
    for lineno, text in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        try:
            row = json.loads(text)
        except (ValueError, TypeError) as exc:
            raise FrontierError(f"BAD_JSONL:{rel}:{lineno}") from exc
        ident = row.get(key) if isinstance(row, dict) else None
        if not isinstance(ident, str) or not ident:
            raise FrontierError(f"MISSING_ID:{rel}:{lineno}")
        if ident in out:
            if rel != FINDINGS_REL:
                raise FrontierError(f"AMBIGUOUS_ID:{rel}:{lineno}")
            previous = out[ident]
            versions = previous.get("_ambiguous_versions", [previous])
            if row in versions:
                continue
            versions = [*versions, row]
            # Preserve every version; no arbitrary last-writer semantic choice.
            invalid = sorted({route for version in versions
                              for route in version.get("invalidated_routes", [])
                              if isinstance(route, str)})
            out[ident] = {
                "finding_id": ident, "verdict": "AMBIGUOUS_FINDING",
                "_ambiguous_versions": versions, "invalidated_routes": invalid,
                "next_questions": [], "duplicate_of": "",
                "task_id": versions[0].get("task_id", ""),
            }
            continue
        out[ident] = row
    if cache is not None:
        cache[cache_key] = out
    return out

def _raw(row: Any) -> dict:
    if isinstance(row, dict) and "jsonl_raw" not in row:
        return row
    try:
        value = json.loads(row["jsonl_raw"] or "{}")
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise FrontierError("BAD_TASK_RAW") from exc
    if not isinstance(value, dict):
        raise FrontierError("BAD_TASK_RAW")
    return value

def _authority(root: Path, marker: dict) -> None:
    authority = marker.get("authority")
    if not isinstance(authority, dict) or set(authority) != {"path", "sha256"}:
        raise FrontierError("AUTHORITY_REFERENCE_REQUIRED")
    if authority["path"] not in AUTHORITY_PATHS:
        raise FrontierError("AUTHORITY_PATH_NOT_ALLOWED")
    if _file_hash(root / authority["path"]) != authority["sha256"]:
        raise FrontierError("AUTHORITY_SHA_MISMATCH")

def _projection_completion(tx: dict) -> None:
    """Verify terminal-only metadata without treating it as signed APPLYING input."""
    capture = tx["projection_journal_before"]
    result = tx.get("projection_journal_result")
    if (not isinstance(capture, dict) or capture.get("schema") != "SHARED_PROJECTION_WRITE_CAPTURE_V1"
            or capture.get("operation") != "TRANSACTION:" + tx["transaction_id"]
            or not isinstance(capture.get("before"), dict) or type(capture.get("manifest_present")) is not bool
            or tx.get("projection_journal_completed") is not True or not isinstance(result, dict)):
        raise FrontierError("ADMISSION_PROJECTION_COMPLETION_INVALID")
    paths = sorted(set(tx["files_changed"]) & set(capture["before"]))
    common = {"outcome": "COMMITTED", "paths": paths}
    if not capture["manifest_present"]:
        if result != dict(common, status="LEGACY_MANIFEST_ABSENT"):
            raise FrontierError("ADMISSION_PROJECTION_RESULT_MISMATCH")
        return
    # projections.commit_shared_projection uses ASCII-escaped JSON for this hash.
    encoded = json.dumps(capture, sort_keys=True, separators=(",", ":")).encode()
    changed = result.get("changed_entries")
    if (not isinstance(changed, list) or not all(isinstance(p, str) and p in paths for p in changed)
            or changed != sorted(set(changed))
            or result != dict(common, status="EXACT_WRITES_RECONCILED", changed_entries=changed,
                              capture_sha256=hashlib.sha256(encoded).hexdigest())):
        raise FrontierError("ADMISSION_PROJECTION_RESULT_MISMATCH")

def _committed_admission(root: Path, txid: str) -> dict:
    _, tx = transaction_load(root, txid)
    if tx.get("transaction_id") != txid or tx.get("state") != "COMMITTED" or tx.get("actor") != "main":
        raise FrontierError("ADMISSION_TRANSACTION_NOT_MAIN_COMMITTED")
    # transactions.transaction_prepare_journal seals the APPLYING material.
    # The COMMITTED envelope adds fields without resealing that original digest.
    sealed = {k: v for k, v in tx.items() if k not in {
        "record_sha256", "updated_at", "applied_at", "ledger_hash_before",
        "ledger_hash_after", "receipt",
    }}
    if "projection_journal_before" in tx:
        _projection_completion(tx)
        # These two fields are published after COMMITTED; the before-image stays signed.
        del sealed["projection_journal_result"], sealed["projection_journal_completed"]
    sealed.update(state="APPLYING", files_changed=[], operations_applied=[])
    if _applying_record_hash(sealed) != tx.get("record_sha256"):
        raise FrontierError("ADMISSION_RECORD_DIGEST_MISMATCH")
    if digest({k: v for k, v in sealed.items() if k != "journal_sha256"}) != tx.get("journal_sha256"):
        raise FrontierError("ADMISSION_JOURNAL_DIGEST_MISMATCH")
    receipt_rel = tx.get("receipt")
    if receipt_rel != f"work/receipts/{txid}.receipt.json":
        raise FrontierError("ADMISSION_RECEIPT_PATH")
    receipt = json.loads((root / receipt_rel).read_text(encoding="utf-8"))
    if (receipt.get("transaction_id") != txid or receipt.get("state") != "COMMITTED"
        or not tx.get("record_sha256")
        or receipt.get("record_sha256") != tx["record_sha256"]):
        raise FrontierError("ADMISSION_RECEIPT_MISMATCH")
    if "projection_journal_before" in tx and any(
        tx.get(key) != receipt.get(key) for key in (
            "task_id", "files_changed", "operations_applied", "ledger_hash_before", "ledger_hash_after"
        )
    ):
        raise FrontierError("ADMISSION_RECEIPT_MISMATCH")
    return tx

def _questions(finding: dict) -> list[dict]:
    questions = finding.get("next_questions", [])
    invalid = finding.get("invalidated_routes", [])
    if (not isinstance(questions, list) or not all(isinstance(q, str) and q.strip() for q in questions)
        or not isinstance(invalid, list) or not all(isinstance(r, str) and r.strip() for r in invalid)):
        raise FrontierError("FINDING_QUESTIONS_OR_ROUTES_SCHEMA")
    result = [{"kind": "NEXT_QUESTION", "text": q} for q in dict.fromkeys(questions)]
    if not result:
        result = [{"kind": "INVALIDATED_ROUTE_REVIEW",
                   "text": "Reassess the exact invalidated route and its downstream consumers: " + r}
                  for r in dict.fromkeys(invalid)]
    return result
