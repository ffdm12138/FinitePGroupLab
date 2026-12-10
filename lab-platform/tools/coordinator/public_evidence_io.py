"""Strict public evidence references and finite JSON values.

The original ordinary semantic-reader primitives live here; they do not
validate a theorem, accept a review or issue an asset. Private-path refusal,
full actual content SHA and original error labels are unchanged."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from basis_inventory import BasisError, inside_file

def need(value: bool, label: str) -> None:
    if not value:
        raise BasisError(label)


def object_value(value: Any, label: str, keys: set[str] | None = None) -> dict[str, Any]:
    need(isinstance(value, dict), label)
    if keys is not None:
        need(set(value) == keys, label + ":FIELDS")
    return value


def text(value: Any, label: str, minimum: int = 1) -> str:
    need(isinstance(value, str) and len(value.strip()) >= minimum, label)
    return value


def names(value: Any, label: str, *, empty: bool = False) -> list[str]:
    need(isinstance(value, list) and all(isinstance(v, str) and v for v in value), label)
    need((empty or bool(value)) and len(value) == len(set(value)), label)
    return value


def is_sha(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def timestamp(value: Any) -> datetime:
    text(value, "REVIEW_TIME_REQUIRED")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BasisError("REVIEW_TIME_MALFORMED") from exc
    need(result.tzinfo is not None, "REVIEW_TIME_ZONE_REQUIRED")
    return result


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        need(key not in out, "DUPLICATE_JSON_KEY:" + key)
        out[key] = value
    return out


def strict_json(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique,
                          parse_constant=lambda v: (_ for _ in ()).throw(BasisError("NONFINITE_JSON:" + v)))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise BasisError("MALFORMED_JSON") from exc


def public_file(root: Path, rel: Any) -> Path:
    text(rel, "EVIDENCE_PATH_REQUIRED")
    pure = PurePosixPath(rel)
    need(not pure.is_absolute() and pure.as_posix() == rel and ".." not in pure.parts
         and "\\" not in rel and ":" not in rel
         and not any(p.upper().startswith(("PRIVATE", "_PRIVATE")) for p in pure.parts),
         "EVIDENCE_PATH_ESCAPE_OR_PRIVATE")
    return inside_file(root, rel)


def read_json_strict(root: Path, rel: str) -> Any:
    return strict_json(public_file(root, rel).read_text(encoding="utf-8-sig"))


def read_rows_strict(root: Path, rel: str, key: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in public_file(root, rel).read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        row = object_value(strict_json(line), "JSONL_RECORD")
        name = text(row.get(key), "JSONL_ID")
        need(name not in out, "DUPLICATE_JSONL_ID:" + name)
        out[name] = row
    return out


def bound_bytes(root: Path, ref: Any) -> bytes:
    ref = object_value(ref, "EVIDENCE_REFERENCE", {"path", "sha256"})
    need(is_sha(ref["sha256"]), "EVIDENCE_SHA256")
    path = public_file(root, ref["path"])
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    need((before.st_size, before.st_mtime_ns, before.st_ino) ==
         (after.st_size, after.st_mtime_ns, after.st_ino), "EVIDENCE_CHANGED_DURING_READ")
    need(bool(raw) and hashlib.sha256(raw).hexdigest() == ref["sha256"],
         "SOURCE_OR_L2_STALE:EVIDENCE_BINDING")
    return raw


def bound_json(root: Path, ref: Any) -> dict[str, Any]:
    return object_value(strict_json(bound_bytes(root, ref).decode("utf-8-sig")), "EVIDENCE_OBJECT")


def ref_key(ref: dict[str, Any]) -> tuple[str, str]:
    return ref["path"], ref["sha256"]
