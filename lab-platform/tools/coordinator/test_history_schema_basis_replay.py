"""In-memory trigger migration regressions; no real coordinator DB is touched."""
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import history_schema


class ReplayHistoryGuardTests(unittest.TestCase):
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

    def valid(self, build_id, kind="BASIS_REPLAY", **overrides):
        row = dict(build_id=build_id, command_origin="MAIN_CANONICAL_BUILDER",
                   build_kind=kind, command_template_version="BUILD_INTENT_V1",
                   source_fingerprint="sha256:checked-source",
                   provenance_status="MAIN_STRUCTURED_VALIDATED",
                   validated_target="" if kind == "LAKE_PROJECT_CHECK" else "OBJ-paperComm")
        row.update(overrides)
        return row

    def insert(self, row):
        keys = list(row)
        self.conn.execute("INSERT INTO builds (" + ",".join(keys) + ") VALUES (" +
                          ",".join("?" for _ in keys) + ")", [row[k] for k in keys])

    def legacy_schema(self):
        history_schema._ensure_active_build_columns(self.conn)
        old_ddl = history_schema._HISTORY_SCHEMA_DDL.replace(",'BASIS_REPLAY'", "")
        history_schema._execute_script_transactionally(self.conn, old_ddl)

    def trigger_sql(self):
        return dict(self.conn.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'"))

    def test_three_existing_kinds_remain_valid(self):
        history_schema.ensure_history_schema(self.conn)
        for kind in ("LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK"):
            self.insert(self.valid(kind, kind))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 3)

    def test_valid_replay_insert_and_update_are_admitted(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("replay"))
        self.insert(self.valid("upgrade", "LEAN_FILE"))
        self.conn.execute("UPDATE builds SET build_kind='BASIS_REPLAY' WHERE build_id='upgrade'")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds WHERE build_kind='BASIS_REPLAY'").fetchone()[0], 2)

    def test_invalid_contracts_still_fail_on_insert_and_update(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("existing", "LEAN_FILE"))
        invalid = [{"command_origin": "WORKER"}, {"validated_target": ""},
                   {"source_fingerprint": ""}, {"command_template_version": "RAW_ARGV"},
                   {"provenance_status": "UNVALIDATED"}, {"build_kind": "UNKNOWN_KIND"},
                   {"build_kind": "LAKE_PROJECT_CHECK", "validated_target": "not-empty"},
                   {"historical_predecessor_id": "nonexistent"}]
        for index, fields in enumerate(invalid):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.insert(self.valid("bad-" + str(index), **fields))
                values = {"build_kind": "BASIS_REPLAY", **fields}
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.conn.execute("UPDATE builds SET " + ",".join(k+"=?" for k in values) +
                                      " WHERE build_id='existing'", list(values.values()))
        self.assertEqual(self.conn.execute("SELECT build_kind FROM builds WHERE build_id='existing'").fetchone()[0], "LEAN_FILE")

    def test_existing_trigger_is_migrated_and_repeated_ensure_is_idempotent(self):
        self.legacy_schema()
        old = self.trigger_sql()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("before"))
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("after"))
        migrated = self.trigger_sql()
        for name in old:
            if not name.startswith("active_builds_v5_"):
                self.assertEqual(old[name], migrated[name])
        first_version = self.conn.execute("PRAGMA schema_version").fetchone()[0]
        history_schema.ensure_history_schema(self.conn)
        self.assertEqual(self.trigger_sql(), migrated)
        self.assertEqual(self.conn.execute("PRAGMA schema_version").fetchone()[0], first_version)

    def test_failed_migration_restores_original_guards(self):
        self.legacy_schema()
        old = self.trigger_sql()
        with patch.object(history_schema, "_execute_script_transactionally", side_effect=sqlite3.OperationalError("injected schema failure")):
            with self.assertRaisesRegex(sqlite3.OperationalError, "injected schema failure"):
                history_schema.ensure_history_schema(self.conn)
        self.assertEqual(self.trigger_sql(), old)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("still-blocked"))

    def test_migration_preserves_caller_transaction_and_rollback(self):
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

    def add_history(self):
        self.conn.execute("INSERT INTO meta VALUES ('historical_index_write_open','1')")
        self.conn.execute("""INSERT INTO historical_builds
            (build_id,state,migration_batch_id,original_row_sha256,migrated_row_sha256,record_json)
            VALUES ('historical','DONE','batch','before','after','{}')""")
        self.conn.execute("UPDATE meta SET value='0' WHERE key='historical_index_write_open'")

    def test_history_immutability_collision_and_predecessor_checks_remain(self):
        history_schema.ensure_history_schema(self.conn)
        self.add_history()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "HISTORICAL_BUILDS_IMMUTABLE"):
            self.conn.execute("UPDATE historical_builds SET state='BROKEN' WHERE build_id='historical'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "HISTORICAL_BUILDS_IMMUTABLE"):
            self.conn.execute("DELETE FROM historical_builds WHERE build_id='historical'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("historical"))
        self.insert(self.valid("revalidated", historical_predecessor_id="historical"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.conn.execute("UPDATE builds SET build_id='historical' WHERE build_id='revalidated'")


class RecoveryHistoryGuardTests(unittest.TestCase):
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

    def valid(self, build_id, kind="LAKE_GENERATION_RECOVERY", **overrides):
        row = dict(build_id=build_id, command_origin="MAIN_CANONICAL_BUILDER",
                   build_kind=kind, command_template_version="BUILD_INTENT_V1",
                   source_fingerprint="sha256:checked-source",
                   provenance_status="MAIN_STRUCTURED_VALIDATED",
                   validated_target="" if kind == "LAKE_PROJECT_CHECK" else "OBJ-paperComm")
        row.update(overrides)
        return row

    def insert(self, row):
        keys = list(row)
        self.conn.execute("INSERT INTO builds (" + ",".join(keys) + ") VALUES (" +
                          ",".join("?" for _ in keys) + ")", [row[k] for k in keys])

    def legacy_schema(self):
        history_schema._ensure_active_build_columns(self.conn)
        old_ddl = history_schema._HISTORY_SCHEMA_DDL.replace(",'LAKE_GENERATION_RECOVERY'", "")
        history_schema._execute_script_transactionally(self.conn, old_ddl)

    def trigger_sql(self):
        return dict(self.conn.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'"))

    def test_three_existing_kinds_remain_valid(self):
        history_schema.ensure_history_schema(self.conn)
        for kind in ("LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK", "BASIS_REPLAY", "LEAN_FRESH_ARTIFACT", "LAKE_FRESH_BASELINE"):
            self.insert(self.valid(kind, kind))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds").fetchone()[0], 6)

    def test_valid_recovery_insert_and_update_are_admitted(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("recovery"))
        self.insert(self.valid("upgrade", "LEAN_FILE"))
        self.conn.execute("UPDATE builds SET build_kind='LAKE_GENERATION_RECOVERY' WHERE build_id='upgrade'")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM builds WHERE build_kind='LAKE_GENERATION_RECOVERY'").fetchone()[0], 2)

    def test_invalid_contracts_still_fail_on_insert_and_update(self):
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("existing", "LEAN_FILE"))
        invalid = [{"command_origin": "WORKER"}, {"validated_target": ""},
                   {"source_fingerprint": ""}, {"command_template_version": "RAW_ARGV"},
                   {"provenance_status": "UNVALIDATED"}, {"build_kind": "UNKNOWN_KIND"},
                   {"build_kind": "LAKE_PROJECT_CHECK", "validated_target": "not-empty"},
                   {"historical_predecessor_id": "nonexistent"}]
        for index, fields in enumerate(invalid):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.insert(self.valid("bad-" + str(index), **fields))
                values = {"build_kind": "LAKE_GENERATION_RECOVERY", **fields}
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
                    self.conn.execute("UPDATE builds SET " + ",".join(k+"=?" for k in values) +
                                      " WHERE build_id='existing'", list(values.values()))
        self.assertEqual(self.conn.execute("SELECT build_kind FROM builds WHERE build_id='existing'").fetchone()[0], "LEAN_FILE")

    def test_existing_trigger_is_migrated_and_repeated_ensure_is_idempotent(self):
        self.legacy_schema()
        old = self.trigger_sql()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("before"))
        history_schema.ensure_history_schema(self.conn)
        self.insert(self.valid("after"))
        migrated = self.trigger_sql()
        for name in old:
            if not name.startswith("active_builds_v5_"):
                self.assertEqual(old[name], migrated[name])
        first_version = self.conn.execute("PRAGMA schema_version").fetchone()[0]
        history_schema.ensure_history_schema(self.conn)
        self.assertEqual(self.trigger_sql(), migrated)
        self.assertEqual(self.conn.execute("PRAGMA schema_version").fetchone()[0], first_version)

    def test_failed_migration_restores_original_guards(self):
        self.legacy_schema()
        old = self.trigger_sql()
        actual_install = history_schema._execute_script_transactionally
        def install_then_fail(conn, ddl):
            actual_install(conn, ddl)
            raise sqlite3.OperationalError("injected after actual DDL installation")
        with patch.object(history_schema, "_execute_script_transactionally", side_effect=install_then_fail):
            with self.assertRaisesRegex(sqlite3.OperationalError, "injected after actual DDL installation"):
                history_schema.ensure_history_schema(self.conn)
        self.assertEqual(self.trigger_sql(), old)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("still-blocked"))

    def test_migration_preserves_caller_transaction_and_rollback(self):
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

    def add_history(self):
        self.conn.execute("INSERT INTO meta VALUES ('historical_index_write_open','1')")
        self.conn.execute("""INSERT INTO historical_builds
            (build_id,state,migration_batch_id,original_row_sha256,migrated_row_sha256,record_json)
            VALUES ('historical','DONE','batch','before','after','{}')""")
        self.conn.execute("UPDATE meta SET value='0' WHERE key='historical_index_write_open'")

    def test_history_immutability_collision_and_predecessor_checks_remain(self):
        history_schema.ensure_history_schema(self.conn)
        self.add_history()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "HISTORICAL_BUILDS_IMMUTABLE"):
            self.conn.execute("UPDATE historical_builds SET state='BROKEN' WHERE build_id='historical'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "HISTORICAL_BUILDS_IMMUTABLE"):
            self.conn.execute("DELETE FROM historical_builds WHERE build_id='historical'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.insert(self.valid("historical"))
        self.insert(self.valid("revalidated", historical_predecessor_id="historical"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVE_BUILD_V5_CONTRACT_REQUIRED"):
            self.conn.execute("UPDATE builds SET build_id='historical' WHERE build_id='revalidated'")
    def test_all_three_history_tables_remain_insert_update_delete_immutable(self):
        history_schema.ensure_history_schema(self.conn)
        self.conn.execute("INSERT INTO meta VALUES ('historical_index_write_open','1')")
        records = (
            ("historical_builds", {
                "build_id": "h", "state": "FAILED", "migration_batch_id": "b",
                "original_row_sha256": "before", "migrated_row_sha256": "after", "record_json": "{}"},
             "build_id", "record_json"),
            ("historical_build_events", {
                "event_id": 1, "build_id": "h", "event_type": "BUILD_FAIL", "ts": "t",
                "migration_batch_id": "b", "original_row_sha256": "before",
                "migrated_row_sha256": "after", "record_json": "{}"},
             "event_id", "record_json"),
            ("historical_build_migrations", {
                "migration_batch_id": "b", "migrated_at": "t", "source_schema_version": "old",
                "source_database_sha256": "db", "build_count": 1, "event_count": 1,
                "manifest_sha256": "manifest"},
             "migration_batch_id", "manifest_sha256"),
        )
        for table, values, _, _ in records:
            self.conn.execute("INSERT INTO " + table + "(" + ",".join(values) + ") VALUES(" +
                              ",".join("?" for _ in values) + ")", list(values.values()))
        self.conn.execute("UPDATE meta SET value='0' WHERE key='historical_index_write_open'")
        for table, values, primary, changed in records:
            before = self.conn.execute("SELECT * FROM " + table).fetchall()
            new = {**values, primary: 2 if primary == "event_id" else "new"}
            for operation in ("insert", "update", "delete"):
                with self.subTest(table=table, operation=operation):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "IMMUTABLE"):
                        if operation == "insert":
                            self.conn.execute("INSERT INTO " + table + "(" + ",".join(new) + ") VALUES(" +
                                              ",".join("?" for _ in new) + ")", list(new.values()))
                        elif operation == "update":
                            self.conn.execute("UPDATE " + table + " SET " + changed + "='changed'")
                        else:
                            self.conn.execute("DELETE FROM " + table)
                    self.assertEqual(self.conn.execute("SELECT * FROM " + table).fetchall(), before)


if __name__ == "__main__":
    unittest.main()
