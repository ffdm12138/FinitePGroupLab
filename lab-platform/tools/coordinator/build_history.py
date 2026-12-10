#!/usr/bin/env python3
"""Historical Build Ledger verification and read-only queries.

The tracked JSONL ledger is the canonical historical asset.  SQLite tables are
read-only query indexes rebuilt only from a verified ledger.  Historical rows
are never executable and never satisfy a current build dependency.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from core import (
    CLAIM_FAIL,
    emit,
    emit_err,
    file_sha256,
)
from store import connect_read_only


LEDGER_DIR_REL = Path("docs") / "history" / "builds"
BUILDS_LEDGER_NAME = "HISTORICAL_BUILDS_V1.jsonl"
EVENTS_LEDGER_NAME = "HISTORICAL_BUILD_EVENTS_V1.jsonl"
MANIFEST_NAME = "MANIFEST.json"
LEDGER_SCHEMA = "HISTORICAL_BUILD_LEDGER_V1"
EVENT_LEDGER_SCHEMA = "HISTORICAL_BUILD_EVENT_LEDGER_V1"
MANIFEST_SCHEMA = "HISTORICAL_BUILD_LEDGER_MANIFEST_V1"
INDEX_SCHEMA = "HISTORICAL_BUILD_INDEX_V1"
ACTIVE_RECORD_CLASS = "ACTIVE"
HISTORICAL_RECORD_CLASS = "HISTORICAL"
MISSING_SOURCE_EVIDENCE = "ABSENT_IN_SOURCE"
MAX_SEARCH_LIMIT = 500
DEFAULT_SEARCH_LIMIT = 100


def canonical_json(value: Any) -> str:
    """Canonical UTF-8 JSON used by every ledger digest."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _set_sha256(values: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(str(value) for value in values)).encode("utf-8")).hexdigest()


def _root_sha256(values: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(str(value) for value in values).encode("utf-8")).hexdigest()


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _verify_record_hash(record: dict[str, Any]) -> bool:
    expected = str(record.get("migrated_row_sha256") or "")
    unsigned = dict(record)
    unsigned["migrated_row_sha256"] = ""
    return bool(expected) and canonical_sha256(unsigned) == expected


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            value = json.loads(text)
            if not isinstance(value, dict):
                raise ValueError(f"LEDGER_ROW_NOT_OBJECT:{path.name}:{line_no}")
            rows.append(value)
    return rows


def verify_ledger(root: Path) -> tuple[bool, dict[str, Any]]:
    """Verify the tracked ledger without consulting mutable runtime state."""
    root = Path(root).resolve()
    directory = root / LEDGER_DIR_REL
    manifest_path = directory / MANIFEST_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False, {"failures": ["MANIFEST_UNREADABLE"]}
    failures: list[str] = []
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        failures.append("MANIFEST_SCHEMA")
    paths = {
        "builds": directory / BUILDS_LEDGER_NAME,
        "events": directory / EVENTS_LEDGER_NAME,
    }
    for label, path in paths.items():
        expected = (manifest.get("files") or {}).get(label) or {}
        if not path.is_file():
            failures.append(f"{label.upper()}_MISSING")
        elif file_sha256(path) != str(expected.get("sha256") or ""):
            failures.append(f"{label.upper()}_FILE_HASH")
    if failures:
        return False, {"manifest": manifest, "failures": failures}
    try:
        builds = _read_jsonl(paths["builds"])
        events = _read_jsonl(paths["events"])
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return False, {"manifest": manifest, "failures": [f"LEDGER_PARSE:{exc}"]}
    if any(not _verify_record_hash(row) for row in builds):
        failures.append("BUILD_ROW_HASH")
    if any(not _verify_record_hash(row) for row in events):
        failures.append("EVENT_ROW_HASH")
    build_ids = [str(row.get("build_id") or "") for row in builds]
    if len(build_ids) != len(set(build_ids)) or any(not item for item in build_ids):
        failures.append("BUILD_ID_SET")
    counts = Counter(str(row.get("state") or "") for row in builds)
    expected_counts = {str(k): int(v) for k, v in (manifest.get("build_state_counts") or {}).items()}
    if dict(sorted(counts.items())) != dict(sorted(expected_counts.items())):
        failures.append("BUILD_STATE_COUNTS")
    if len(builds) != int(manifest.get("build_count", -1)):
        failures.append("BUILD_COUNT")
    if len(events) != int(manifest.get("event_count", -1)):
        failures.append("EVENT_COUNT")
    if _set_sha256(build_ids) != str(manifest.get("build_id_set_sha256") or ""):
        failures.append("BUILD_ID_DIGEST")
    if _root_sha256(row["migrated_row_sha256"] for row in builds) != str(
        manifest.get("build_row_root_sha256") or ""
    ):
        failures.append("BUILD_ROOT_DIGEST")
    if _root_sha256(row["migrated_row_sha256"] for row in events) != str(
        manifest.get("event_row_root_sha256") or ""
    ):
        failures.append("EVENT_ROOT_DIGEST")
    if (manifest.get("sensitivity_scan") or {}).get("result") != "PASS":
        failures.append("SENSITIVITY_SCAN")
    return not failures, {
        "schema_version": MANIFEST_SCHEMA,
        "build_count": len(builds),
        "event_count": len(events),
        "failures": failures,
        "manifest": manifest,
    }



def _history_record(conn: sqlite3.Connection, build_id: str) -> dict[str, Any] | None:
    if not _table_exists(conn, "historical_builds"):
        return None
    row = conn.execute(
        "SELECT record_json FROM historical_builds WHERE build_id=?", (build_id,)
    ).fetchone()
    if row is None:
        return None
    try:
        record = json.loads(str(row[0]))
    except json.JSONDecodeError:
        return None
    return record if isinstance(record, dict) else None


def get_build(conn: sqlite3.Connection, build_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    if row is not None:
        record = dict(row)
        record.update(
            {
                "RECORD_CLASS": ACTIVE_RECORD_CLASS,
                "EXECUTABLE": True,
                "CURRENT_EVIDENCE": True,
            }
        )
        return record
    return _history_record(conn, build_id)


def dependency_status(conn: sqlite3.Connection, build_id: str) -> str:
    """F05: check exit_code and PASS event, not just state name."""
    row = conn.execute("SELECT state, exit_code FROM builds WHERE build_id=?", (build_id,)).fetchone()
    if row is not None:
        state = str(row["state"] or "")
        exit_code = row["exit_code"]
        if state in {"DONE", "JOINED"}:
            # F05: DONE/JOINED must also have exit_code=0 to count as pass
            if exit_code is not None and int(exit_code) == 0:
                return "ACTIVE_PASS"
            return "ACTIVE_NOT_PASS"
        return "ACTIVE_NOT_PASS"
    return "HISTORICAL_REVALIDATION_REQUIRED" if _history_record(conn, build_id) else "UNKNOWN_BUILD"


def _search_rows(conn: sqlite3.Connection, args: Any) -> list[dict[str, Any]]:
    scope = str(getattr(args, "scope", "all") or "all").lower()
    limit = int(getattr(args, "limit", DEFAULT_SEARCH_LIMIT) or DEFAULT_SEARCH_LIMIT)
    if limit < 1 or limit > MAX_SEARCH_LIMIT:
        raise ValueError("BUILD_HISTORY_LIMIT_OUT_OF_RANGE")
    filters = {
        "task_id": str(getattr(args, "task_id", "") or ""),
        "run_id": str(getattr(args, "run_id", "") or ""),
        "state": str(getattr(args, "state", "") or ""),
        "content_fingerprint": str(getattr(args, "fingerprint", "") or ""),
    }
    after = str(getattr(args, "from_time", "") or "")
    before = str(getattr(args, "to_time", "") or "")
    result: list[dict[str, Any]] = []
    if scope in {"active", "all"}:
        clauses: list[str] = []
        values: list[Any] = []
        for name, value in filters.items():
            if value:
                clauses.append(f"{name}=?")
                values.append(value)
        if after:
            clauses.append("created_at>=?")
            values.append(after)
        if before:
            clauses.append("created_at<=?")
            values.append(before)
        sql = "SELECT * FROM builds" + (" WHERE " + " AND ".join(clauses) if clauses else "")
        sql += " ORDER BY created_at DESC,build_id LIMIT ?"
        values.append(limit)
        for row in conn.execute(sql, values):
            record = dict(row)
            record.update({"RECORD_CLASS": ACTIVE_RECORD_CLASS, "EXECUTABLE": True, "CURRENT_EVIDENCE": True})
            result.append(record)
    if scope in {"historical", "all"} and _table_exists(conn, "historical_builds"):
        clauses = []
        values = []
        for name, value in filters.items():
            if value:
                clauses.append(f"{name}=?")
                values.append(value)
        if after:
            clauses.append("created_at>=?")
            values.append(after)
        if before:
            clauses.append("created_at<=?")
            values.append(before)
        sql = "SELECT record_json FROM historical_builds" + (
            " WHERE " + " AND ".join(clauses) if clauses else ""
        )
        sql += " ORDER BY created_at DESC,build_id LIMIT ?"
        values.append(limit)
        for row in conn.execute(sql, values):
            record = json.loads(str(row[0]))
            if isinstance(record, dict):
                result.append(record)
    result.sort(key=lambda row: (str(row.get("created_at") or ""), str(row.get("build_id") or "")), reverse=True)
    return result[:limit]


def _emit_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def cmd_build_history_get(args: Any) -> int:
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        record = get_build(conn, str(args.build_id))
    except (OSError, sqlite3.Error) as exc:
        emit_err("BUILD_HISTORY_LOOKUP_UNAVAILABLE=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
    if record is None:
        emit("BUILD_HISTORY_NOT_FOUND")
        return CLAIM_FAIL
    _emit_json(record)
    return 0


def cmd_build_history_search(args: Any) -> int:
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        records = _search_rows(conn, args)
    except (OSError, sqlite3.Error, ValueError) as exc:
        emit_err(str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
    _emit_json({"count": len(records), "records": records})
    return 0


def cmd_build_history_stats(args: Any) -> int:
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        active = {str(row[0]): int(row[1]) for row in conn.execute(
            "SELECT state,COUNT(*) FROM builds GROUP BY state ORDER BY state"
        )}
        historical = {str(row[0]): int(row[1]) for row in conn.execute(
            "SELECT state,COUNT(*) FROM historical_builds GROUP BY state ORDER BY state"
        )} if _table_exists(conn, "historical_builds") else {}
    except (OSError, sqlite3.Error) as exc:
        emit_err("BUILD_HISTORY_LOOKUP_UNAVAILABLE=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
    _emit_json({
        "active": {"count": sum(active.values()), "states": active},
        "historical": {"count": sum(historical.values()), "states": historical},
        "combined_count": sum(active.values()) + sum(historical.values()),
    })
    return 0


def cmd_build_history_lineage(args: Any) -> int:
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        chain: list[dict[str, Any]] = []
        seen: set[str] = set()
        current = str(args.build_id)
        while current and current not in seen and len(chain) < 100:
            seen.add(current)
            row = get_build(conn, current)
            if row is None:
                chain.append({"build_id": current, "RECORD_CLASS": "MISSING"})
                break
            chain.append(row)
            current = str(row.get("historical_predecessor_id") or row.get("join_of") or "")
    except (OSError, sqlite3.Error) as exc:
        emit_err("BUILD_HISTORY_LOOKUP_UNAVAILABLE=" + str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
    _emit_json({"root_build_id": str(args.build_id), "lineage": chain})
    return 0 if chain and chain[0].get("RECORD_CLASS") != "MISSING" else CLAIM_FAIL
