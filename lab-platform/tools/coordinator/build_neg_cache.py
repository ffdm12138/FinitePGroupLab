#!/usr/bin/env python3
"""Content-addressed negative cache for the Lean build broker.

SQLite remains truth. Identical in-flight requests still JOIN on
`make_target_key` (git HEAD + cmd) in coord.py. This module refuses a new
BUILD token when the last attempt FAILED and the content-addressed inputs
are unchanged, so a broken compile cannot re-grab the unique lake token.

Failure classes (efficiency, not a math pass-rate KPI):
  LEAN_PROOF         Lean type / proof failure
  MISSING_DEP        missing import / toolchain / environment
  TIMEOUT_RESOURCE   timeout, SIGKILL, resource exhaustion
  BROKER_TOOL        coordinator / wrapper / non-Lean tool failure
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional, Sequence

from enum import Enum

FAIL_LEAN_PROOF = "LEAN_PROOF"
FAIL_MISSING_DEP = "MISSING_DEP"
FAIL_TIMEOUT_RESOURCE = "TIMEOUT_RESOURCE"
FAIL_BROKER_TOOL = "BROKER_TOOL"
FAIL_ENV_RESOURCE = "ENV_RESOURCE_FAILURE"
FAIL_CLASSES = (
    FAIL_LEAN_PROOF,
    FAIL_MISSING_DEP,
    FAIL_TIMEOUT_RESOURCE,
    FAIL_BROKER_TOOL,
    FAIL_ENV_RESOURCE,
)

class NegCacheFailureKind(str, Enum):
    LEAN_PROOF = FAIL_LEAN_PROOF
    MISSING_DEP = FAIL_MISSING_DEP
    TIMEOUT_RESOURCE = FAIL_TIMEOUT_RESOURCE
    BROKER_TOOL = FAIL_BROKER_TOOL
    ENV_RESOURCE_FAILURE = FAIL_ENV_RESOURCE


METRIC_REFUSED = "neg_cache_refused"
METRIC_UNIQUE = "neg_cache_unique_attempts"

IMPORT_RE = re.compile(
    r"^(?:public\s+)?import\s+([A-Za-z0-9_.]+)",
    re.MULTILINE,
)


def ensure_schema(conn: sqlite3.Connection) -> None:
    # Do not use executescript: it implicit-COMMITs and breaks BEGIN IMMEDIATE.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS build_neg_cache (
          content_key TEXT PRIMARY KEY,
          target_key TEXT NOT NULL DEFAULT '',
          fail_class TEXT NOT NULL DEFAULT '',
          cmd TEXT NOT NULL DEFAULT '[]',
          fingerprint_json TEXT NOT NULL DEFAULT '{}',
          last_failed_at TEXT NOT NULL DEFAULT '',
          last_exit_code INTEGER,
          refuse_count INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS build_neg_metrics (
          key TEXT PRIMARY KEY,
          value INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    for key in (METRIC_REFUSED, METRIC_UNIQUE):
        conn.execute(
            "INSERT INTO build_neg_metrics(key, value) VALUES(?, 0) "
            "ON CONFLICT(key) DO NOTHING",
            (key,),
        )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8", errors="replace"))


def file_content_hash(path: Path) -> str:
    try:
        return _sha256_bytes(path.read_bytes())
    except OSError:
        return f"missing:{path.as_posix()}"


def iter_target_files(root: Path, argv: Sequence[str]) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for raw in argv:
        if not raw or raw in {"--", "-c"}:
            continue
        p = Path(raw)
        if not p.is_absolute():
            p = root / raw
        try:
            p = p.resolve()
        except OSError:
            continue
        if p.is_file():
            key = str(p)
            if key not in seen:
                seen.add(key)
                out.append(p)
            continue
        # Also resolve module target to repo Lean file (A07)
        mod_p = _module_to_repo_lean(root, raw)
        if mod_p and mod_p.is_file():
            key = str(mod_p.resolve())
            if key not in seen:
                seen.add(key)
                out.append(mod_p)
    return out


def _module_to_repo_lean(root: Path, mod: str) -> Optional[Path]:
    if not mod:
        return None
    rel = Path(*mod.split("."))
    candidates = [
        root / f"{mod.replace('.', '/')}.lean",
        root / rel.with_suffix(".lean"),
        root / "work" / rel.with_suffix(".lean"),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def imported_dep_fingerprint(root: Path, targets: Sequence[Path]) -> str:
    """Transitive import closure of repo Lean files (A07: not just 1st level)."""
    deps: list[str] = []
    visited_files: set[str] = set()
    queue = list(targets)

    while queue:
        curr = queue.pop(0)
        curr_key = str(curr.resolve())
        if curr_key in visited_files:
            continue
        visited_files.add(curr_key)

        if curr.suffix.lower() != ".lean":
            continue
        try:
            text = curr.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for mod in IMPORT_RE.findall(text):
            if mod.startswith("Init") or mod.startswith("Std") or mod.startswith("Mathlib"):
                # Lockfile / toolchain already covers the external world.
                continue
            dep = _module_to_repo_lean(root, mod)
            if dep is None:
                token = f"unresolved:{mod}"
                if token not in deps:
                    deps.append(token)
                continue
            dep_res = dep.resolve()
            dep_key = str(dep_res)
            rel_str = dep.relative_to(root).as_posix() if _is_relative(root, dep) else dep.as_posix()
            token = f"{rel_str}:{file_content_hash(dep)}"
            if token not in deps:
                deps.append(token)
            if dep_key not in visited_files and dep.is_file():
                queue.append(dep)

    deps.sort()
    return _sha256_text("\n".join(deps)) if deps else "no-imports"


def _is_relative(root: Path, path: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def toolchain_fingerprint(root: Path) -> str:
    names = (
        "lean-toolchain",
        "lakefile.toml",
        "lakefile.lean",
        "lake-manifest.json",
        "lean-toolchain.txt",
    )
    parts: list[str] = []
    for name in names:
        p = root / name
        if p.is_file():
            parts.append(f"{name}:{file_content_hash(p)}")
    return _sha256_text("\n".join(parts)) if parts else "no-toolchain"


def options_fingerprint(cls: str, argv: Sequence[str], extra: Optional[dict[str, Any]] = None) -> str:
    payload = {
        "class": str(cls or "").upper(),
        "argv": list(argv),
        "extra": extra or {},
    }
    return _sha256_text(json.dumps(payload, ensure_ascii=False, sort_keys=True))


def project_sources_fingerprint(root: Path) -> str:
    """Compute sha256 digest of tracked build configs and production Lean sources."""
    parts: list[str] = []
    for cfg in ("lakefile.toml", "lakefile.lean", "lean-toolchain", "lake-manifest.json", "FinitePGroups.lean"):
        p = root / cfg
        if p.is_file():
            parts.append(f"{cfg}:{file_content_hash(p)}")
    lib_dir = root / "FinitePGroups"
    if lib_dir.is_dir():
        rel_paths = []
        for path in lib_dir.rglob("*.lean"):
            if path.is_file():
                try:
                    rel_paths.append(path.relative_to(root).as_posix())
                except ValueError:
                    rel_paths.append(path.as_posix())
        for rel in sorted(rel_paths):
            p = root / rel
            parts.append(f"{rel}:{file_content_hash(p)}")
    return _sha256_text("\n".join(parts)) if parts else "no-sources"


def fingerprint(
    root: Path,
    cls: str,
    argv: Sequence[str],
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    targets = iter_target_files(root, argv)
    target_map = []
    for p in targets:
        rel = p.as_posix()
        try:
            rel = p.relative_to(root).as_posix()
        except ValueError:
            pass
        target_map.append({"path": rel, "hash": file_content_hash(p)})
    fp = {
        "class": str(cls or "").upper(),
        "cmd": list(argv),
        "targets": target_map,
        "imports": imported_dep_fingerprint(root, targets),
        "toolchain": toolchain_fingerprint(root),
        "options": options_fingerprint(cls, argv, extra),
    }
    if str(cls or "").upper() == "B3" or (len(argv) >= 2 and argv[0] == "lake" and argv[1] == "build" and not targets):
        fp["project_sources_hash"] = project_sources_fingerprint(root)
    return fp


def content_key_from_fingerprint(fp: dict[str, Any]) -> str:
    raw = json.dumps(fp, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def content_key(
    root: Path,
    cls: str,
    argv: Sequence[str],
    extra: Optional[dict[str, Any]] = None,
) -> tuple[str, dict[str, Any]]:
    fp = fingerprint(root, cls, argv, extra)
    return content_key_from_fingerprint(fp), fp


def metric_get(conn: sqlite3.Connection, key: str) -> int:
    ensure_schema(conn)
    row = conn.execute(
        "SELECT value FROM build_neg_metrics WHERE key=?", (key,)
    ).fetchone()
    if row is None:
        return 0
    return int(row["value"] if isinstance(row, sqlite3.Row) else row[0] or 0)


def metric_bump(conn: sqlite3.Connection, key: str, n: int = 1) -> int:
    ensure_schema(conn)
    conn.execute(
        "INSERT INTO build_neg_metrics(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=value + excluded.value",
        (key, int(n)),
    )
    return metric_get(conn, key)


def metrics(conn: sqlite3.Connection) -> dict[str, int]:
    """Pure read: status on a read-only SQLite handle must never run DDL."""
    values = {"NEG_CACHE_REFUSED_TOTAL": 0, "NEG_CACHE_UNIQUE_ATTEMPTS": 0}
    try:
        rows = conn.execute(
            "SELECT key, value FROM build_neg_metrics WHERE key IN (?,?)",
            (METRIC_REFUSED, METRIC_UNIQUE),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return values
        raise
    for row in rows:
        name = row["key"] if isinstance(row, sqlite3.Row) else row[0]
        value = row["value"] if isinstance(row, sqlite3.Row) else row[1]
        if name == METRIC_REFUSED:
            values["NEG_CACHE_REFUSED_TOTAL"] = int(value or 0)
        elif name == METRIC_UNIQUE:
            values["NEG_CACHE_UNIQUE_ATTEMPTS"] = int(value or 0)
    return values


def last_failure(conn: sqlite3.Connection, content_key: str) -> Optional[sqlite3.Row]:
    ensure_schema(conn)
    return conn.execute(
        "SELECT * FROM build_neg_cache WHERE content_key=?",
        (content_key,),
    ).fetchone()


RESOURCE_FAIL_TTL_SECONDS = 300.0  # 5 minutes TTL for timeout/resource/broker failures


def should_refuse(
    conn_or_entry: Any,
    content_key_or_now: Any = None,
    now_epoch: Optional[float] = None,
) -> Any:
    """Return the cached FAILED row/entry when inputs are unchanged and TTL unexpired; else None/False."""
    if isinstance(conn_or_entry, dict):
        entry = conn_or_entry
        cur_epoch = float(content_key_or_now) if isinstance(content_key_or_now, (int, float)) else (now_epoch if now_epoch is not None else 0.0)
        kind = str(entry.get("kind") or entry.get("fail_class") or "")
        ts = entry.get("timestamp")
        if ts is not None and isinstance(ts, (int, float)):
            failed_epoch = float(ts)
        else:
            failed_epoch = cur_epoch
        if kind in (FAIL_TIMEOUT_RESOURCE, FAIL_BROKER_TOOL, FAIL_ENV_RESOURCE):
            if cur_epoch - failed_epoch > RESOURCE_FAIL_TTL_SECONDS:
                return False, ""
            return True, kind
        elif kind in FAIL_CLASSES:
            return True, kind
        return False, ""

    conn = conn_or_entry
    content_key = str(content_key_or_now or "")
    row = last_failure(conn, content_key)
    if row is None:
        return None
    fail_class = str(row["fail_class"] or "")
    if fail_class not in FAIL_CLASSES:
        return None

    # Transient failures (timeout, resource, tool) should expire after TTL (A09)
    if fail_class in (FAIL_TIMEOUT_RESOURCE, FAIL_BROKER_TOOL, FAIL_ENV_RESOURCE):
        last_failed_at = str(row["last_failed_at"] or "")
        if last_failed_at:
            try:
                from datetime import datetime, timezone
                dt = datetime.fromisoformat(last_failed_at.replace("Z", "+00:00"))
                failed_epoch = dt.timestamp()
                cur_epoch = now_epoch if now_epoch is not None else datetime.now(timezone.utc).timestamp()
                if cur_epoch - failed_epoch > RESOURCE_FAIL_TTL_SECONDS:
                    return None
            except Exception:
                pass

    return row



def record_refuse(conn: sqlite3.Connection, content_key: str) -> int:
    ensure_schema(conn)
    conn.execute(
        "UPDATE build_neg_cache SET refuse_count=refuse_count+1 WHERE content_key=?",
        (content_key,),
    )
    return metric_bump(conn, METRIC_REFUSED, 1)


def record_failure(
    conn: sqlite3.Connection,
    *,
    content_key: str,
    target_key: str,
    fail_class: str,
    argv: Sequence[str],
    fingerprint_json: dict[str, Any],
    failed_at: str,
    exit_code: int,
) -> None:
    ensure_schema(conn)
    cls = fail_class if fail_class in FAIL_CLASSES else FAIL_BROKER_TOOL
    conn.execute(
        "INSERT INTO build_neg_cache(content_key, target_key, fail_class, cmd, "
        "fingerprint_json, last_failed_at, last_exit_code, refuse_count) "
        "VALUES(?,?,?,?,?,?,?,0) "
        "ON CONFLICT(content_key) DO UPDATE SET "
        "target_key=excluded.target_key, fail_class=excluded.fail_class, "
        "cmd=excluded.cmd, fingerprint_json=excluded.fingerprint_json, "
        "last_failed_at=excluded.last_failed_at, last_exit_code=excluded.last_exit_code",
        (
            content_key,
            target_key or "",
            cls,
            json.dumps(list(argv), ensure_ascii=False),
            json.dumps(fingerprint_json, ensure_ascii=False, sort_keys=True),
            failed_at,
            int(exit_code),
        ),
    )




# Frozen V1 receipt/source labels consumed by historical read-only validators.
# Administrative mutation lives in build_neg_cache_admin; no reverse import.
RECLASSIFY_SCHEMA = "BUILD_NEG_CACHE_RECLASSIFICATION_REQUEST_V1"
RECLASSIFY_AUTH = "BUILD_NEG_CACHE_RECLASSIFICATION_AUTHORIZED_V1"
RECLASSIFY_RESULT = "BUILD_NEG_CACHE_RECLASSIFICATION_RESULT_V1"
RECLASSIFY_MAIN = "work/session/R11-20261117/main/"
RECLASSIFY_IMPL = frozenset({
    "tools/coordinator/build_neg_cache.py", "tools/coordinator/arch2_acceptance.py",
    "tools/coordinator/main_cli.py", "tools/coordinator/builds.py",
    "tools/coordinator/build_resources.py",
})


class BuildFingerprintError(ValueError):
    """An input observation failed; never substitute a command-only identity."""


def ordinary_content_fingerprint_bound(value: dict) -> bool:
    """The ordinary branch's existing required producer fields, unchanged."""
    if not isinstance(value, dict) or not isinstance(value.get("argv"), list):
        return False
    producer = value.get("neg_cache")
    return (isinstance(producer, dict)
            and all(key in producer for key in
                    ("class", "cmd", "targets", "imports", "toolchain", "options"))
            and producer.get("class") == value.get("class")
            and producer.get("cmd") == value.get("argv"))


def ordinary_content_fingerprint(root: Path, cls: str, argv: Sequence[str], target: str = "") -> tuple[str, str]:
    """Compute the actual ordinary producer bytes, not a dispatch decision."""
    key, producer = content_key(root, cls, argv)
    payload = {"class": str(cls or "").upper(), "target": str(target or ""),
               "argv": list(argv), "neg_cache": producer}
    return key, json.dumps(payload, ensure_ascii=False, sort_keys=True)


def ordinary_job_inputs_current(root: Path, row) -> bool:
    """Recompute exact bytes for a separately validated ordinary B1/B2 row.

    This predicate never changes a build state or selects a replacement job.
    All mismatches refuse current execution; it cannot authorize historical reuse.
    """
    stored_key, stored_fp = str(row["content_key"] or ""), str(row["content_fingerprint"] or "")
    try:
        stored = json.loads(stored_fp)
        if not stored_key or not ordinary_content_fingerprint_bound(stored):
            return False
        argv = json.loads(row["cmd"] or "[]")
        if not isinstance(argv, list):
            return False
        key, raw = ordinary_content_fingerprint(root, str(row["class"] or ""), argv,
                                                 str(stored.get("target") or ""))
        current = json.loads(raw)
        return (isinstance(key, str) and bool(key) and ordinary_content_fingerprint_bound(current)
                and key == stored_key and raw == stored_fp)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        return False
