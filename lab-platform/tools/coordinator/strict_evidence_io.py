"""Strict historical reference bytes and canonical evidence IO.

These are the original ARCH2 codec/path/read primitives, with their exact
exception vocabulary. There is no route, admission, launch or settlement
operation here. The existing DB opener defaults to read-only; its explicit
writable option is used only by the unchanged authorized Main service."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
from typing import Any

MAIN = "work/session/FRONTIER-20261115-R9/main/"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REF_KEYS = {"path", "bytes", "sha256"}


class RouteError(ValueError):
    """Refusal or incomplete evidence; never an invented process outcome."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RouteError("ARCH2_FULL_ROUTE_" + reason)


def exact_keys(value: Any, expected: set[str], reason: str) -> dict:
    require(type(value) is dict and set(value) == expected, reason)
    return value


def exact_json(raw: bytes | str) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def reject(value):
        raise RouteError("ARCH2_FULL_ROUTE_NONFINITE_JSON:" + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def instant(value: Any) -> datetime:
    require(type(value) is str and bool(value), "TIME")
    result = datetime.fromisoformat(value)
    require(result.tzinfo is not None, "TIME_ZONE")
    return result.astimezone(timezone.utc)


def relative_path(value: Any) -> str:
    require(type(value) is str and bool(value) and "\\" not in value and ":" not in value
            and "\0" not in value and not PurePosixPath(value).is_absolute()
            and all(x not in {"", ".", ".."} for x in value.split("/")), "RELATIVE_PATH")
    return value


def _plain(root: Path, relative: str, *, existing: bool = True) -> Path:
    root = root.resolve()
    path = root / relative_path(relative)
    require(path.resolve().is_relative_to(root), "PATH_ESCAPE")
    for parent in [root, *reversed(path.relative_to(root).parents)]:
        candidate = parent if parent.is_absolute() else root / parent
        if candidate.exists():
            value = candidate.lstat()
            require(stat.S_ISDIR(value.st_mode) and not stat.S_ISLNK(value.st_mode)
                    and not (getattr(value, "st_file_attributes", 0) & 0x400), "PARENT_REPARSE")
    if existing:
        value = path.lstat()
        require(stat.S_ISREG(value.st_mode) and not stat.S_ISLNK(value.st_mode)
                and not (getattr(value, "st_file_attributes", 0) & 0x400), "FILE_REPARSE")
    return path


def _stat_key(value) -> tuple:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_bytes(root: Path, relative: str) -> bytes:
    path = _plain(root, relative)
    before = path.stat()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(_stat_key(before) == _stat_key(opened), "FILE_CHANGED_BEFORE_READ")
        raw = stream.read()
        after = os.fstat(stream.fileno())
    require(_stat_key(opened) == _stat_key(after) == _stat_key(path.stat())
            and len(raw) == after.st_size, "FILE_CHANGED_DURING_READ")
    return raw


def reference(root: Path, relative: str) -> dict:
    raw = read_bytes(root, relative)
    return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_ref(root: Path, ref: Any, *, main: bool = False) -> bytes:
    exact_keys(ref, _REF_KEYS, "REFERENCE_FIELDS")
    relative_path(ref["path"])
    require(type(ref["bytes"]) is int and ref["bytes"] > 0
            and type(ref["sha256"]) is str and _SHA.fullmatch(ref["sha256"]) is not None,
            "REFERENCE_VALUE")
    if main:
        require(ref["path"].startswith(MAIN), "PROTECTED_MAIN_REFERENCE")
    raw = read_bytes(root, ref["path"])
    require(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
            "REFERENCE_CHANGED")
    return raw


def _bound(root: Path, ref: Any, *, main: bool = False) -> dict:
    value = exact_json(read_ref(root, ref, main=main))
    require(type(value) is dict, "OBJECT_EXPECTED")
    return value


def _open_db(root: Path, *, writable: bool = False):
    """Existing canonical DB only. No schema/default/PRAGMA recovery."""
    path = _plain(root, ".coord/state.sqlite")
    conn = sqlite3.connect(path.as_uri() + ("?mode=rw" if writable else "?mode=ro"),
                           uri=True, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn
