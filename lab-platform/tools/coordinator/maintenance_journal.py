"""Shared maintenance journal and exact policy-replacement contracts.

Readers authenticate existing journals without importing the command that
publishes them. The canonical connection helper opens an existing database;
only Main command owners call it. This module performs no command, admission,
lease, event, projection or schema write, and imports no scheduler/controller.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tomllib
from typing import Any

import build_resources as resources
from policy import flatten_toml

R126_RESOURCE_TASK = "TASK-FRONTIER-20261122-R122-P02-R126-APPLY-ZERO-DURATION"

SCHEMA = "RESEARCH_POLICY_TRANSACTION_V1"

REQUEST_SCHEMA = "RESEARCH_POLICY_REQUEST_V1"

ALLOWLIST = frozenset({"NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"})

PENDING_REL = Path(".coord/policy_update_pending.json")

JOURNAL_DIR = Path("work/transactions/policy")

PROJECTION_FILES = ("docs/EFFECTIVE_POLICY.md",)

PROJECTION_DIRS = ("human_check/generated", "human_check/original_audit/generated")

class PolicyUpdateError(ValueError):
    pass

def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()

def _json_digest(value: Any) -> str:
    return _digest(json.dumps(value, ensure_ascii=True, sort_keys=True,
                              separators=(",", ":")).encode("utf-8"))

def _path(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    try:
        p.relative_to(root.resolve())
    except ValueError as exc:
        raise PolicyUpdateError("PATH_ESCAPES_ROOT") from exc
    return p

def _journal_path(root: Path, txid: str) -> Path:
    if not re.fullmatch(r"POLICY-[A-Za-z0-9][A-Za-z0-9_-]{0,110}", txid):
        raise PolicyUpdateError("INVALID_TRANSACTION_ID")
    return _path(root, (JOURNAL_DIR / (txid + ".json")).as_posix())

def pending_policy_update(root: Path) -> str:
    """Fail closed on a malformed pending marker; never silently erase it."""
    p = root / PENDING_REL
    if not p.exists():
        return ""
    try:
        value = json.loads(p.read_text(encoding="utf-8"))
        txid = value["transaction_id"]
        if value.get("schema") != SCHEMA or not isinstance(txid, str):
            raise ValueError("schema")
        _journal_path(root, txid)
        return txid
    except (OSError, ValueError, KeyError, TypeError):
        return "CORRUPT_PENDING_MARKER"

def _connection(root: Path, db: Path) -> sqlite3.Connection:
    if db.resolve() != (root / ".coord/state.sqlite").resolve():
        raise PolicyUpdateError("NONCANONICAL_DATABASE")
    if not db.is_file():
        raise PolicyUpdateError("MISSING_CANONICAL_DATABASE")
    conn = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=rw",
                           uri=True, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn

def _covers(paths: list[str], rel: str) -> bool:
    for item in paths:
        p = item.replace("\\", "/").rstrip("/")
        if p in {"", ".", "/"}:
            continue
        if rel == p or rel.startswith(p + "/"):
            return True
    return False

def _task_contract(row: sqlite3.Row) -> dict:
    raw = json.loads(str(row["jsonl_raw"] or "{}"))
    if not isinstance(raw, dict):
        raise PolicyUpdateError("TASK_CONTRACT_NOT_OBJECT")
    # Sync may update runtime bookkeeping without changing the granted contract.
    runtime = {"state", "blocker", "owner_run_id", "owner_role", "claimed_at",
               "heartbeat_at", "updated_at", "last_seen_at", "created_at"}
    fields = ("task_class", "target", "read_set", "write_set", "deliverable",
              "acceptance", "depends_on", "build_depends_on", "lane", "route_id",
              "theorem_id", "hypothesis_slice", "expected_artifact",
              "independent_verification", "value_basis", "value_ref")
    return {"raw": {k: v for k, v in raw.items() if k not in runtime},
            "columns": {k: row[k] for k in fields}}

def _replacement(raw: bytes, request: dict) -> bytes:
    if request.get("task_id") == R126_RESOURCE_TASK:
        if request.get("schema") != resources.POLICY_REQUEST_SCHEMA:
            raise PolicyUpdateError("R126_TYPED_RESOURCE_SCHEMA_REQUIRED")
        previous = request.get("expected_resource_policy")
        new = request.get("resource_policy")
        if (not isinstance(previous, dict) or type(previous.get("MAX_DURATION_SECONDS")) is not int
                or previous["MAX_DURATION_SECONDS"] != 900
                or any(type(previous.get(key)) is not int or previous[key] < minimum for key, minimum in (
                    ("RESERVE_PHYSICAL_BYTES", 3 << 30), ("RESERVE_COMMIT_BYTES", 4 << 30),
                    ("RESERVE_DISK_BYTES", 2 << 30)))
                or _json_digest(new) != _json_digest(dict(previous, MAX_DURATION_SECONDS=0))):
            raise PolicyUpdateError("R126_ONLY_900_TO_ZERO")
    if request.get("schema") == resources.POLICY_REQUEST_SCHEMA:
        try:
            return resources.replace_budget_policy(raw, request)
        except (ValueError, TypeError) as exc:
            raise PolicyUpdateError(str(exc)) from exc
    if request.get("schema") != REQUEST_SCHEMA:
        raise PolicyUpdateError("REQUEST_SCHEMA")
    updates = request.get("updates")
    expected = request.get("expected_values")
    if not isinstance(updates, dict) or not updates or not set(updates) <= ALLOWLIST:
        raise PolicyUpdateError("POLICY_KEY_NOT_ALLOWLISTED")
    if not isinstance(expected, dict) or set(expected) != set(updates):
        raise PolicyUpdateError("EXPECTED_VALUE_KEYS")
    if any(type(v) is not bool for v in [*updates.values(), *expected.values()]):
        raise PolicyUpdateError("POLICY_VALUES_MUST_BE_BOOLEANS")
    if not str(request.get("reason", "")).strip():
        raise PolicyUpdateError("REASON_REQUIRED")
    if _digest(raw) != request.get("expected_policy_sha256"):
        raise PolicyUpdateError("POLICY_SHA_MISMATCH")
    text = raw.decode("utf-8")
    parsed = tomllib.loads(text)
    scheduler = parsed.get("scheduler", {})
    for key, old in expected.items():
        if type(scheduler.get(key)) is not bool or scheduler[key] is not old:
            raise PolicyUpdateError("EXPECTED_POLICY_VALUE_MISMATCH:" + key)
    newtext = text
    for key, val in updates.items():
        # A duplicate spelling anywhere is rejected, even if TOML would flatten it.
        pattern = re.compile(r"(?m)^([ \t]*" + re.escape(key) +
                             r"[ \t]*=[ \t]*)(true|false)([ \t]*(?:#[^\r\n]*)?)(\r?)$")
        if len(list(pattern.finditer(newtext))) != 1:
            raise PolicyUpdateError("AMBIGUOUS_POLICY_ASSIGNMENT:" + key)
        newtext = pattern.sub(lambda m: m[1] + str(val).lower() + m[3] + m[4], newtext)
    new_parsed = tomllib.loads(newtext)
    wanted = json.loads(json.dumps(parsed))
    wanted["scheduler"].update(updates)
    if new_parsed != wanted:
        raise PolicyUpdateError("UNEXPECTED_POLICY_CHANGE")
    oldflat, newflat = flatten_toml(parsed), flatten_toml(new_parsed)
    if {k for k in oldflat if oldflat[k] != newflat.get(k)} - set(updates):
        raise PolicyUpdateError("UNEXPECTED_FLATTENED_POLICY_CHANGE")
    return newtext.encode("utf-8")

def _read_journal(root: Path, txid: str) -> tuple[Path, dict]:
    path = _journal_path(root, txid)
    value = json.loads(path.read_text(encoding="utf-8"))
    if value.get("schema") != SCHEMA or value.get("transaction_id") != txid:
        raise PolicyUpdateError("JOURNAL_ID_OR_SCHEMA")
    bound = {k: value[k] for k in ("request", "owner_binding", "before_base64",
                                   "before_sha256", "after_sha256", "projection_snapshots")}
    if "projection_journal_before" in value:
        bound["projection_journal_before"] = value["projection_journal_before"]
    if value.get("binding_sha256") != _json_digest(bound):
        raise PolicyUpdateError("JOURNAL_BINDING_MISMATCH")
    before = base64.b64decode(value["before_base64"], validate=True)
    if _digest(before) != value["before_sha256"]:
        raise PolicyUpdateError("BEFORE_IMAGE_CORRUPT")
    if _digest(_replacement(before, value["request"])) != value["after_sha256"]:
        raise PolicyUpdateError("AFTER_IMAGE_MISMATCH")
    for rel in value["projection_snapshots"]:
        if rel not in PROJECTION_FILES and not any(
            rel.startswith(d + "/") and "/" not in rel[len(d) + 1:] for d in PROJECTION_DIRS
        ):
            raise PolicyUpdateError("PROJECTION_SNAPSHOT_PATH_NOT_ALLOWED")
    return path, value
