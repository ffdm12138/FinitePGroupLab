"""The single live L4 read-window binding and its exact owner predicate.

The high-level scope owns creation, retained handles, commit checks and
release. All readers consult this same ContextVar, never a copied window
or a caller-supplied paid flag. No cache is created here."""
from __future__ import annotations

from contextvars import ContextVar
import os
import threading

_ACTIVE = ContextVar("l4_verified_read_window", default=None)


def current(root):
    window = _ACTIVE.get()
    if (window is not None and not window.closed and window.root == root
            and window.owner == (os.getpid(), threading.get_ident())):
        return window
    return None


def _is_artifact(root, path):
    if not path.name.lower().endswith((".olean", ".olean.server", ".olean.private", ".exe", ".dll")):
        return False
    if path.is_relative_to(root / ".lake"):
        return True
    parts = tuple(part.lower() for part in path.parts)
    return any(parts[i:i+2] == (".elan", "toolchains") for i in range(len(parts) - 1))
