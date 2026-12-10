#!/usr/bin/env python3
"""Minimal SQLite metadata primitives shared by policy and store.

This leaf module exists to keep policy evaluation independent from the
state-store lifecycle.  It knows only the two-column ``meta`` table contract;
it does not open databases, migrate schemas, or import coordinator domains.
"""

from __future__ import annotations

import sqlite3


def meta_get(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return str(row["value"]) if row else default


def meta_set(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )
