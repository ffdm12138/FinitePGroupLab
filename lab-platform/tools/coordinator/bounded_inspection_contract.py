"""Pure bounded-inspection wire contracts shared by producers and readers.

Only canonical JSON, its digest and exact positive-integer query limits live
here. This module does not import observation parsers, execution code, ledgers
or qualification gates and grants no native or mathematical authority.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


LIMIT_KEYS = {
    "max_declarations", "max_expression_nodes", "max_type_nodes",
    "max_type_depth", "max_record_bytes", "max_batch_bytes",
    "max_dependencies", "pp_steps", "recursion_depth",
}

class InspectionError(ValueError):
    pass

def need(condition: bool, reason: str) -> None:
    if not condition:
        raise InspectionError(reason)

def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")

def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()

def limits_checked(value: Any) -> dict[str, int]:
    need(type(value) is dict and set(value) == LIMIT_KEYS, "EXPLICIT_LIMITS_REQUIRED")
    need(all(type(x) is int and x > 0 for x in value.values()), "POSITIVE_INTEGER_LIMITS")
    need(value["max_record_bytes"] <= value["max_batch_bytes"], "RECORD_EXCEEDS_BATCH")
    return dict(value)
