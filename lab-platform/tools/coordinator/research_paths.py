"""Shared exact research path and declared-scope validation.

No governance counters, task lifecycle, evidence interpretation or acceptance
belongs here. Callers retain the original ContinuityError class and messages.
"""
from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any

from core import parse_path_list

class ContinuityError(ValueError):
    pass

def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ContinuityError(message)

def _path(root: Path, relative: Any) -> Path:
    _require(isinstance(relative, str) and bool(relative), "RELATIVE_PATH_REQUIRED")
    pure = PurePosixPath(relative)
    _require(not pure.is_absolute() and ".." not in pure.parts
             and "\\" not in relative and ":" not in relative,
             "UNSAFE_RELATIVE_PATH")
    _require(pure.as_posix() == relative, "NONCANONICAL_RELATIVE_PATH")
    path = (root / relative).resolve()
    _require(path.is_relative_to(root.resolve()), "PATH_ESCAPES_ROOT")
    return path

def _covered(relative: str, scopes: Any) -> bool:
    for scope in parse_path_list(scopes):
        scope = str(scope).replace("\\", "/").rstrip("/")
        if scope.endswith("/**"):
            scope = scope[:-3]
        if relative == scope or relative.startswith(scope + "/"):
            return True
    return False
