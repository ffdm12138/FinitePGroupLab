"""SQLite schema for the immutable Historical Build Ledger projection."""

from __future__ import annotations

import sqlite3


HISTORY_TABLES = ("historical_builds", "historical_build_events")


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")}


def _execute_script_transactionally(conn: sqlite3.Connection, script: str) -> None:
    """Execute complete SQLite statements without ``executescript`` auto-COMMIT."""
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            statement = pending.strip()
            pending = ""
            if statement:
                conn.execute(statement)
    if pending.strip():
        raise sqlite3.OperationalError("INCOMPLETE_HISTORY_SCHEMA_STATEMENT")


def _ensure_active_build_columns(conn: sqlite3.Connection) -> None:
    build_columns = _columns(conn, "builds")
    if "historical_predecessor_id" not in build_columns:
        conn.execute(
            "ALTER TABLE builds ADD COLUMN historical_predecessor_id "
            "TEXT NOT NULL DEFAULT ''"
        )
    if "revalidation_reason" not in build_columns:
        conn.execute(
            "ALTER TABLE builds ADD COLUMN revalidation_reason "
            "TEXT NOT NULL DEFAULT ''"
        )


_HISTORY_SCHEMA_DDL = """
        CREATE TABLE IF NOT EXISTS historical_builds (
          build_id TEXT PRIMARY KEY,
          state TEXT NOT NULL,
          task_id TEXT NOT NULL DEFAULT '',
          run_id TEXT NOT NULL DEFAULT '',
          content_fingerprint TEXT NOT NULL DEFAULT '',
          join_of TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT '',
          migration_batch_id TEXT NOT NULL,
          original_row_sha256 TEXT NOT NULL,
          migrated_row_sha256 TEXT NOT NULL,
          record_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_historical_builds_state
          ON historical_builds(state, created_at, build_id);
        CREATE INDEX IF NOT EXISTS idx_historical_builds_task
          ON historical_builds(task_id, created_at, build_id);
        CREATE INDEX IF NOT EXISTS idx_historical_builds_run
          ON historical_builds(run_id, created_at, build_id);
        CREATE INDEX IF NOT EXISTS idx_historical_builds_fingerprint
          ON historical_builds(content_fingerprint, created_at, build_id);

        CREATE TABLE IF NOT EXISTS historical_build_events (
          event_id INTEGER PRIMARY KEY,
          build_id TEXT NOT NULL,
          event_type TEXT NOT NULL,
          ts TEXT NOT NULL,
          migration_batch_id TEXT NOT NULL,
          original_row_sha256 TEXT NOT NULL,
          migrated_row_sha256 TEXT NOT NULL,
          record_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_historical_build_events_build
          ON historical_build_events(build_id, event_id);

        CREATE TABLE IF NOT EXISTS historical_build_migrations (
          migration_batch_id TEXT PRIMARY KEY,
          migrated_at TEXT NOT NULL,
          source_schema_version TEXT NOT NULL,
          source_database_sha256 TEXT NOT NULL,
          build_count INTEGER NOT NULL,
          event_count INTEGER NOT NULL,
          manifest_sha256 TEXT NOT NULL
        );

        CREATE TRIGGER IF NOT EXISTS historical_builds_insert_guard
        BEFORE INSERT ON historical_builds
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILDS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_builds_update_guard
        BEFORE UPDATE ON historical_builds
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILDS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_builds_delete_guard
        BEFORE DELETE ON historical_builds
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILDS_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS historical_build_events_insert_guard
        BEFORE INSERT ON historical_build_events
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_EVENTS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_build_events_update_guard
        BEFORE UPDATE ON historical_build_events
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_EVENTS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_build_events_delete_guard
        BEFORE DELETE ON historical_build_events
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_EVENTS_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS historical_build_migrations_insert_guard
        BEFORE INSERT ON historical_build_migrations
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_MIGRATIONS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_build_migrations_update_guard
        BEFORE UPDATE ON historical_build_migrations
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_MIGRATIONS_IMMUTABLE');
        END;
        CREATE TRIGGER IF NOT EXISTS historical_build_migrations_delete_guard
        BEFORE DELETE ON historical_build_migrations
        WHEN coalesce((SELECT value FROM meta
                       WHERE key='historical_index_write_open'),'0') != '1'
        BEGIN
          SELECT RAISE(ABORT, 'HISTORICAL_BUILD_MIGRATIONS_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS active_builds_v5_insert_guard
        BEFORE INSERT ON builds
        WHEN NEW.command_origin != 'MAIN_CANONICAL_BUILDER'
          OR NEW.build_kind NOT IN ('LEAN_FILE','LAKE_MODULE','LAKE_PROJECT_CHECK','BASIS_REPLAY','LEAN_FRESH_ARTIFACT','LAKE_FRESH_BASELINE','LAKE_GENERATION_RECOVERY')
          OR NEW.command_template_version != 'BUILD_INTENT_V1'
          OR NEW.source_fingerprint = ''
          OR NEW.provenance_status NOT IN (
            'LEASE_AND_SCOPE_VALIDATED',
            'MAIN_STRUCTURED_VALIDATED',
            'MAIN_REVALIDATION_VALIDATED'
          )
          OR (NEW.build_kind='LAKE_PROJECT_CHECK' AND NEW.validated_target!='')
          OR (NEW.build_kind!='LAKE_PROJECT_CHECK' AND NEW.validated_target='')
          OR EXISTS(SELECT 1 FROM historical_builds h WHERE h.build_id=NEW.build_id)
          OR (NEW.historical_predecessor_id!='' AND NOT EXISTS(
                SELECT 1 FROM historical_builds h
                WHERE h.build_id=NEW.historical_predecessor_id
             ))
        BEGIN
          SELECT RAISE(ABORT, 'ACTIVE_BUILD_V5_CONTRACT_REQUIRED');
        END;
        CREATE TRIGGER IF NOT EXISTS active_builds_v5_update_guard
        BEFORE UPDATE ON builds
        WHEN NEW.command_origin != 'MAIN_CANONICAL_BUILDER'
          OR NEW.build_kind NOT IN ('LEAN_FILE','LAKE_MODULE','LAKE_PROJECT_CHECK','BASIS_REPLAY','LEAN_FRESH_ARTIFACT','LAKE_FRESH_BASELINE','LAKE_GENERATION_RECOVERY')
          OR NEW.command_template_version != 'BUILD_INTENT_V1'
          OR NEW.source_fingerprint = ''
          OR NEW.provenance_status NOT IN (
            'LEASE_AND_SCOPE_VALIDATED',
            'MAIN_STRUCTURED_VALIDATED',
            'MAIN_REVALIDATION_VALIDATED'
          )
          OR (NEW.build_kind='LAKE_PROJECT_CHECK' AND NEW.validated_target!='')
          OR (NEW.build_kind!='LAKE_PROJECT_CHECK' AND NEW.validated_target='')
          OR EXISTS(SELECT 1 FROM historical_builds h WHERE h.build_id=NEW.build_id)
          OR (NEW.historical_predecessor_id!='' AND NOT EXISTS(
                SELECT 1 FROM historical_builds h
                WHERE h.build_id=NEW.historical_predecessor_id
             ))
        BEGIN
          SELECT RAISE(ABORT, 'ACTIVE_BUILD_V5_CONTRACT_REQUIRED');
        END;
"""


def _refresh_active_build_guards(conn: sqlite3.Connection) -> None:
    """Replace stale guard definitions; CREATE IF NOT EXISTS cannot migrate them.

    Only the two active-build guards are refreshed. Their canonical predicates
    still enforce every origin, template, target, provenance and history check.
    The enclosing savepoint prevents any externally visible unguarded interval.
    """
    def normalized(sql: str) -> str:
        return " ".join(sql.replace("CREATE TRIGGER IF NOT EXISTS", "CREATE TRIGGER", 1)
                        .strip().rstrip(";").split())

    for name in ("active_builds_v5_insert_guard", "active_builds_v5_update_guard"):
        marker = "CREATE TRIGGER IF NOT EXISTS " + name
        start = _HISTORY_SCHEMA_DDL.index(marker)
        finish = _HISTORY_SCHEMA_DDL.index("        END;", start) + len("        END;")
        desired = _HISTORY_SCHEMA_DDL[start:finish]
        current = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)
        ).fetchone()
        if current is not None and normalized(str(current[0])) != normalized(desired):
            # Names are fixed source constants, not caller-provided SQL.
            conn.execute("DROP TRIGGER " + name)


def ensure_history_schema(conn: sqlite3.Connection) -> None:
    """Create/migrate boundaries atomically, preserving an outer transaction."""
    conn.execute("SAVEPOINT history_schema_guard_refresh")
    try:
        _ensure_active_build_columns(conn)
        _refresh_active_build_guards(conn)
        _execute_script_transactionally(conn, _HISTORY_SCHEMA_DDL)
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT history_schema_guard_refresh")
        conn.execute("RELEASE SAVEPOINT history_schema_guard_refresh")
        raise
    else:
        conn.execute("RELEASE SAVEPOINT history_schema_guard_refresh")
