"""Four real small-fixture checks; no production database is opened."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_support import (copy_fixture_database, fixture_database_size_error,
                          synthetic_database, test_io_guard_error)


class FixtureGuardTests(unittest.TestCase):
    def test_memory_sqlite_has_real_transaction_semantics(self):
        with synthetic_database() as conn:
            conn.execute("CREATE TABLE evidence(n INTEGER)")
            conn.execute("INSERT INTO evidence VALUES(7)")
            conn.rollback()
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0)

    def test_size_boundaries_without_allocating_a_large_database(self):
        self.assertEqual(fixture_database_size_error((1 << 20) - 1), "")
        self.assertIn("UNDER_1_MIB", fixture_database_size_error(1 << 20))
        self.assertIn("OVER_10_MIB", fixture_database_size_error((10 << 20) + 1))

    def test_canonical_database_is_never_cloned_even_when_small(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "production"
            root.mkdir()
            source = root / ".coord/state.sqlite"
            source.parent.mkdir()
            source.write_bytes(b"fixture")
            fixtures = Path(directory) / "fixtures"
            fixtures.mkdir()
            output = fixtures / "copy.sqlite"
            with self.assertRaisesRegex(ValueError, "PRODUCTION_DATABASE_CLONE_FORBIDDEN"):
                copy_fixture_database(source, output, fixture_root=fixtures, production_root=root)
            self.assertFalse(output.exists())
            tiny = fixtures / "tiny.sqlite"
            tiny.write_bytes(b"synthetic")
            existing = fixtures / "existing.sqlite"
            existing.write_bytes(b"preserve-existing")
            for destination, message in (
                (source, "PRODUCTION_OR_SHARED_DESTINATION_FORBIDDEN"),
                (root / ".coord/new.sqlite", "PRODUCTION_OR_SHARED_DESTINATION_FORBIDDEN"),
                (Path(directory) / "outside.sqlite", "DESTINATION_OUTSIDE_EXPLICIT_FIXTURE_ROOT"),
                (tiny, "SOURCE_EQUALS_DESTINATION"),
                (existing, "EXISTING_DESTINATION_FORBIDDEN"),
            ):
                with self.subTest(destination=destination.name):
                    with self.assertRaisesRegex(ValueError, message):
                        copy_fixture_database(tiny, destination, fixture_root=fixtures, production_root=root)
            self.assertEqual(source.read_bytes(), b"fixture")
            self.assertEqual(existing.read_bytes(), b"preserve-existing")
            self.assertFalse((root / ".coord/new.sqlite").exists())
            self.assertFalse((Path(directory) / "outside.sqlite").exists())
            for suffix in ("", "-wal", "-shm", "-journal"):
                protected = str(source) + suffix
                self.assertEqual(test_io_guard_error("open", (protected, "rb", 0), root),
                                 "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN")
                self.assertEqual(test_io_guard_error("sqlite3.connect", (Path(protected).as_uri() + "?mode=ro",), root),
                                 "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN")
                self.assertEqual(test_io_guard_error("shutil.copyfile", (tiny, protected), root),
                                 "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN")
            code = ("import sys; sys.path.insert(0, sys.argv[2]); from pathlib import Path; from test_support import install_test_guard; "
                    "root=Path(sys.argv[1]); install_test_guard(root); "
                    "p=root/'.coord/state.sqlite'; "
                    "exec(\"try:\\n p.read_bytes()\\nexcept PermissionError as exc:\\n assert 'PRODUCTION_SQLITE_TEST_IO_FORBIDDEN' in str(exc)\\nelse:\\n raise AssertionError('guard did not block')\")")
            result = subprocess.run([sys.executable, "-B", "-c", code, str(root), str(Path(__file__).resolve().parent)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_small_synthetic_file_can_be_copied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "production"
            root.mkdir()
            fixtures = Path(directory) / "fixtures"
            fixtures.mkdir()
            source, output = fixtures / "tiny.sqlite", fixtures / "copy.sqlite"
            source.write_bytes(b"small synthetic bytes")
            copy_fixture_database(source, output, fixture_root=fixtures, production_root=root)
            self.assertEqual(output.read_bytes(), source.read_bytes())


if __name__ == "__main__":
    unittest.main()
