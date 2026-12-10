"""Finite fresh-kind trigger regressions against complete in-memory SQLite DDL.

Main admits execution of this whole module in a bound short snapshot. These
fixtures do not open a real coordinator database or execute a compiler.
"""
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

COORD = Path(__file__).resolve().parent
sys.path.insert(0, str(COORD))
import history_schema

if Path(history_schema.__file__).resolve().parent != COORD:
    raise RuntimeError("history_schema escaped the admitted whole-module snapshot")

FRESH_KIND = "LEAN_FRESH_ARTIFACT"
FRESH_TARGET = "FinitePGroups/FrontierR4/KernelProjectionRank.lean"
HISTORY_TABLES = ("historical_builds", "historical_build_events", "historical_build_migrations")


class FreshHistoryGuardTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.conn.execute("""CREATE TABLE builds (
            build_id TEXT PRIMARY KEY,
            command_origin TEXT NOT NULL,
            build_kind TEXT NOT NULL,
            command_template_version TEXT NOT NULL,
            source_fingerprint TEXT NOT NULL,
            provenance_status TEXT NOT NULL,
            validated_target TEXT NOT NULL)""")

    def valid(self, build_id, kind=FRESH_KIND, **overrides):
        targets = {
            FRESH_KIND: FRESH_TARGET,
            "LEAN_FILE": FRESH_TARGET,
            "LAKE_MODULE": "FinitePGroups.FrontierR4.KernelProjectionRank",
            "LAKE_PROJECT_CHECK": "",
            "BASIS_REPLAY": "OBJ-paperComm",
        }
        row = dict(build_id=build_id, command_origin="MAIN_CANONICAL_BUILDER",
                   build_kind=kind, command_template_version="BUILD_INTENT_V1",
                   source_fingerprint="a" * 64,
                   provenance_status="MAIN_STRUCTURED_VALIDATED",
                   validated_target=targets.get(kind, FRESH_TARGET))
        row.update(overrides)
        return row

    def insert(self, row):
        keys = list(row)
        self.conn.execute("INSERT INTO builds (" + ",".join(keys) + ") VALUES (" +
                          ",".join("?" for _ in keys) + ")", [row[k] for k in keys])

    def legacy_schema(self):
        history_schema._ensure_active_build_columns(self.conn)
        self.assertEqual(history_schema._HISTORY_SCHEMA_DDL.count(",'LEAN_FRESH_ARTIFACT'"), 2)
        old_ddl = history_schema._HISTORY_SCHEMA_DDL.replace(",'LEAN_FRESH_ARTIFACT'", "")
        history_schema._execute_script_transactionally(self.conn, old_ddl)

    def trigger_sql(self):
        return dict(self.conn.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'"))

    def history_rows(self):
        return {table: list(self.conn.execute("SELECT * FROM " + table + " ORDER BY 1"))
                for table in HISTORY_TABLES}

    def add_history(self):
        self.conn.execute("INSERT INTO meta VALUES ('historical_index_write_open','1')")
        self.conn.execute("""INSERT INTO historical_builds
            (build_id,state,migration_batch_id,original_row_sha256,migrated_row_sha256,record_json)
            VALUES ('historical','DONE','batch','before','after','{}')""")
        self.conn.execute("""INSERT INTO historical_build_events
            (event_id,build_id,event_type,ts,migration_batch_id,
             original_row_sha256,migrated_row_sha256,record_json)
            VALUES (1,'historical','BUILD_PASS','synthetic-time','batch','before','after','{}')""")
        self.conn.execute("""INSERT INTO historical_build_migrations
            (migration_batch_id,migrated_at,source_schema_version,source_database_sha256,
             build_count,event_count,manifest_sha256)
            VALUES ('batch','synthetic-time','5','synthetic-db',1,1,'synthetic-manifest')""")
        self.conn.execute("UPDATE meta SET value='0' WHERE key='historical_index_write_open'")

    def test_four_existing_kinds_remain_valid(self):
        history_schema.ensure_history_schema(self.conn)
        kinds = ("LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK", "BASIS_REPLAY")
        for kind in kinds:
            with self.subTest(kind=kind):
                self.insert(self.valid(kind, kind))
                self.conn.execute("UPDATE builds SET source_fingerprint=? WHERE build_id=?",
                                  ("b" * 64, kind))
        self.assertEqual({row[0] for row in self.conn.execute("SELECT build_kind FROM builds")},
                         set(kinds))

    def test_valid_fresh_insert_and_update_are_admitted(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("fresh"))
        self.insert(self.valid("upgrade", "LEAN_FILE"))
        self.conn.execute("UPDATE builds SET build_kind=? WHERE build_id='upgrade'", (FRESH_KIND,))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds WHERE build_kind=?",
                                          (FRESH_KIND,)).fetchone()[0], 2)
        # Preserve the existing low-level provenance predicate. Main-only ownership
        # remains enforced by the separately reviewed Broker execution guard.
        for status in ("LEASE_AND_SCOPE_VALIDATED", "MAIN_STRUCTURED_VALIDATED",
                       "MAIN_REVALIDATION_VALIDATED"):
            with self.subTest(provenance_status=status):
                self.insert(self.valid("provenance-" + status, provenance_status=status))
                self.conn.execute("UPDATE builds SET provenance_status=? WHERE build_id='fresh'",
                                  (status,))
        for name in ("active_builds_v5_insert_guard", "active_builds_v5_update_guard"):
            self.assertIn("'LEAN_FRESH_ARTIFACT'", self.trigger_sql()[name])

    def test_invalid_fresh_contracts_fail_on_insert_and_update(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("existing", "LEAN_FILE"))
        before = self.conn.execute("SELECT * FROM builds WHERE build_id='existing'").fetchone()
        invalid = [
            {"command_origin": "WORKER"}, {"validated_target": ""},
            {"source_fingerprint": ""}, {"command_template_version": "RAW_ARGV"},
            {"provenance_status": "UNVALIDATED"}, {"build_kind": "UNKNOWN_KIND"},
            {"build_kind": "LEAN_FRESH_ARTIFACT_EXTRA"},
            {"build_kind": "LAKE_PROJECT_CHECK", "validated_target": "not-empty"},
            {"historical_predecessor_id": "nonexistent"},
        ]
        for index, fields in enumerate(invalid):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.insert(self.valid("bad-" + str(index), **fields))
                values = {"build_kind": FRESH_KIND, **fields}
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.conn.execute("UPDATE builds SET " + ",".join(k+"=?" for k in values) +
                                      " WHERE build_id='existing'", list(values.values()))
                self.assertEqual(self.conn.execute("SELECT * FROM builds WHERE build_id='existing'").fetchone(),
                                 before)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 1)

    def test_stale_guards_refresh_without_history_changes_and_are_idempotent(self):
        self.legacy_schema()
        self.add_history()
        self.insert(self.valid("prior-ordinary", "BASIS_REPLAY"))
        prior_row = self.conn.execute("SELECT * FROM builds WHERE build_id='prior-ordinary'").fetchone()
        old = self.trigger_sql()
        history_before = self.history_rows()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("before"))
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("after"))
        migrated = self.trigger_sql()
        for name in old:
            if not name.startswith("active_builds_v5_"):
                self.assertEqual(old[name], migrated[name])
            else:
                self.assertNotEqual(old[name], migrated[name])
                self.assertIn("'LEAN_FRESH_ARTIFACT'", migrated[name])
        self.assertEqual(self.history_rows(), history_before)
        self.assertEqual(self.conn.execute("SELECT * FROM builds WHERE build_id='prior-ordinary'").fetchone(),
                         prior_row)
        first_version = self.conn.execute("PRAGMA schema_version").fetchone()[0]
        history_schema.ensure_history_schema(self.conn)
        self.assertEqual(self.trigger_sql(), migrated)
        self.assertEqual(self.conn.execute("PRAGMA schema_version").fetchone()[0], first_version)
        self.assertEqual(self.history_rows(), history_before)

    def test_failure_after_actual_new_ddl_restores_original_guards(self):
        self.legacy_schema()
        self.add_history()
        old = self.trigger_sql()
        history_before = self.history_rows()
        execute = history_schema._execute_script_transactionally
        completed_new_ddl = []
        def fail_after_actual_ddl(conn, script):
            self.assertIs(conn, self.conn)
            execute(conn, script)
            for name in ("active_builds_v5_insert_guard", "active_builds_v5_update_guard"):
                self.assertIn("'LEAN_FRESH_ARTIFACT'", self.trigger_sql()[name])
            completed_new_ddl.append(True)
            raise sqlite3.OperationalError("injected after actual fresh guard DDL")
        with patch.object(history_schema, "_execute_script_transactionally",
                          side_effect=fail_after_actual_ddl):
            with self.assertRaisesRegex(sqlite3.OperationalError, "injected after actual fresh guard DDL"):
                history_schema.ensure_history_schema(self.conn)
        self.assertEqual(completed_new_ddl, [True])
        self.assertEqual(self.trigger_sql(), old)
        self.assertEqual(self.history_rows(), history_before)
        self.assertFalse(self.conn.in_transaction)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("still-blocked"))
        self.insert(self.valid("old-kind-still-valid", "BASIS_REPLAY"))

    def test_migration_preserves_outer_transaction_and_rollback(self):
        self.legacy_schema()
        old = self.trigger_sql()
        self.conn.execute("BEGIN")
        self.conn.execute("INSERT INTO meta VALUES ('outer-change','1')")
        history_schema.ensure_history_schema(self.conn)
        self.assertTrue(self.conn.in_transaction)
        self.insert(self.valid("within-outer"))
        self.conn.rollback()
        self.assertEqual(self.trigger_sql(), old)
        self.assertIsNone(self.conn.execute("SELECT value FROM meta WHERE key='outer-change'").fetchone())
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 0)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("after-outer-rollback"))

    def test_history_immutability_collision_and_predecessor_guards_remain(self):
        history_schema.ensure_history_schema(self.conn)
        self.add_history()
        history_before = self.history_rows()
        writes = [
            ("HISTORICAL_BUILDS_IMMUTABLE", [
                """INSERT INTO historical_builds
                   (build_id,state,migration_batch_id,original_row_sha256,migrated_row_sha256,record_json)
                   VALUES ('other','DONE','batch','before','after','{}')""",
                "UPDATE historical_builds SET state='BROKEN' WHERE build_id='historical'",
                "DELETE FROM historical_builds WHERE build_id='historical'"]),
            ("HISTORICAL_BUILD_EVENTS_IMMUTABLE", [
                """INSERT INTO historical_build_events
                   (event_id,build_id,event_type,ts,migration_batch_id,
                    original_row_sha256,migrated_row_sha256,record_json)
                   VALUES (2,'historical','BUILD_PASS','synthetic-time','batch','before','after','{}')""",
                "UPDATE historical_build_events SET event_type='BROKEN' WHERE event_id=1",
                "DELETE FROM historical_build_events WHERE event_id=1"]),
            ("HISTORICAL_BUILD_MIGRATIONS_IMMUTABLE", [
                """INSERT INTO historical_build_migrations
                   (migration_batch_id,migrated_at,source_schema_version,source_database_sha256,
                    build_count,event_count,manifest_sha256)
                   VALUES ('other-batch','synthetic-time','5','synthetic-db',1,1,'synthetic-manifest')""",
                "UPDATE historical_build_migrations SET build_count=99 WHERE migration_batch_id='batch'",
                "DELETE FROM historical_build_migrations WHERE migration_batch_id='batch'"]),
        ]
        for message, statements in writes:
            for operation, sql in enumerate(statements):
                with self.subTest(guard=message, operation=operation):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, message):
                        self.conn.execute(sql)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("historical"))
        self.insert(self.valid("revalidated", historical_predecessor_id="historical"))
        before = self.conn.execute("SELECT * FROM builds WHERE build_id='revalidated'").fetchone()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.conn.execute("UPDATE builds SET build_id='historical' WHERE build_id='revalidated'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.conn.execute("UPDATE builds SET historical_predecessor_id='missing' WHERE build_id='revalidated'")
        self.assertEqual(self.conn.execute("SELECT * FROM builds WHERE build_id='revalidated'").fetchone(), before)
        self.assertEqual(self.history_rows(), history_before)


if __name__ == "__main__":
    unittest.main()
