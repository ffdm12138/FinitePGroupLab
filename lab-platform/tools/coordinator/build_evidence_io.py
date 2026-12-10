"""Bounded native evidence IO shared by Main and its runner.

This module has no scheduler, process launcher, database, or approval surface.
Historical V2 encodings retain their exact bytes and exception vocabulary.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

def _ordinary_lean_need(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError("ORDINARY_LEAN_V2:" + reason)

def _ordinary_lean_json(raw: str):
    def pairs(items):
        result = {}
        for key, value in items:
            _ordinary_lean_need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)

def _ordinary_lean_bytes(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")

def _ordinary_lean_digest(value: dict) -> str:
    return hashlib.sha256(_ordinary_lean_bytes(value)).hexdigest()

def _ordinary_lean_read(root: Path, path: Path, limit: int | None = None) -> tuple[bytes, dict]:
    root, path = root.resolve(), Path(path)
    _ordinary_lean_need(path.is_relative_to(root) and path.resolve() == path
                        and not any(p.is_symlink() for p in (path, *path.parents)), "PLAIN_PATH")
    before = path.stat()
    _ordinary_lean_need(stat.S_ISREG(before.st_mode)
                        and (limit is None or before.st_size <= limit), "REGULAR_FILE_SIZE")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read() if limit is None else stream.read(limit + 1)
        after_open = os.fstat(stream.fileno())
    after = path.stat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    _ordinary_lean_need(identity(before) == identity(opened) == identity(after_open) == identity(after)
                        and len(raw) == after.st_size and (limit is None or len(raw) <= limit),
                        "INPUT_CHANGED_DURING_READ")
    return raw, {"path": path.relative_to(root).as_posix(), "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}

def _ordinary_lean_ref(value, expected=None) -> bool:
    valid = (type(value) is dict and set(value) == {"path", "bytes", "sha256"}
        and type(value["path"]) is str and bool(value["path"])
        and type(value["bytes"]) is int and value["bytes"] >= 0
        and type(value["sha256"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None)
    return bool(valid and (expected is None or value == expected))

def _ordinary_lean_persist(path: Path, payload: bytes, ownership: dict) -> None:
    """Retain complete owned bytes; never overwrite a partial or foreign file."""
    try:
        with path.open("xb") as stream:
            identity = os.fstat(stream.fileno())
            ownership["identity"] = (identity.st_dev, identity.st_ino)
            ownership["created"] = True
            written = stream.write(payload)
            _ordinary_lean_need(type(written) is int and written == len(payload), "SHORT_WRITE")
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        _ordinary_lean_need(ownership.get("created") is True
                            and path.resolve() == path and not path.is_symlink(), "FOREIGN_FILE")
        with path.open("r+b") as stream:
            identity = os.fstat(stream.fileno())
            _ordinary_lean_need((identity.st_dev, identity.st_ino) == ownership.get("identity"),
                                "OWNED_FILE_IDENTITY")
            _ordinary_lean_need(stream.read() == payload, "OWNED_BYTES_DIFFER")
            stream.flush()
            os.fsync(stream.fileno())
    identity = path.stat()
    _ordinary_lean_need((identity.st_dev, identity.st_ino) == ownership.get("identity"),
                        "OWNED_PATH_REPLACED")

def _ordinary_lean_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _main_killed_json_object(raw: str) -> dict[str, Any]:
    """Reject ambiguous recovery evidence; this is not a new authority channel."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate recovery JSON key")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise ValueError("recovery JSON object required")
    return value

def recovery_file_snapshot(path: Path, change_reason: str) -> tuple[bytes, tuple[int, ...]]:
    if path.is_symlink():
        raise ValueError("symlink recovery input")
    before = path.stat()
    data = path.read_bytes()
    after = path.stat()
    key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if key(before) != key(after):
        raise ValueError(change_reason)
    return data, key(after)
