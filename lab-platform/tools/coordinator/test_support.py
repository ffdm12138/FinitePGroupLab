"""Small synthetic test fixtures; never clone the canonical coordinator DB."""
from __future__ import annotations

from contextlib import contextmanager
import os
import ctypes
from pathlib import Path
import sqlite3
import sys
from urllib.parse import unquote, urlsplit

PRODUCTION_ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_LIMIT = 1 << 20
CLONE_HARD_LIMIT = 10 << 20
_INSTALLED_ROOTS = set()


def short_fixture_parent(path):
    """Use the same private directory through its actual Windows short alias."""
    original = Path(path)
    if os.name != "nt":
        return original
    api = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    api.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    api.restype = ctypes.c_uint32
    needed = api(str(original), None, 0)
    if not needed:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_unicode_buffer(needed)
    written = api(str(original), buffer, len(buffer))
    if not written or written >= len(buffer):
        raise OSError("private fixture short-path lookup failed")
    alias = Path(buffer.value)
    if not alias.is_absolute() or not alias.samefile(original):
        raise AssertionError("private fixture short-path identity mismatch")
    return alias


def _audit_path(value):
    if not isinstance(value, (str, bytes, os.PathLike)):
        return None
    value = os.fsdecode(value)
    if value.startswith("file:"):
        value = unquote(urlsplit(value).path)
        if os.name == "nt" and len(value) > 2 and value[0] == "/" and value[2] == ":":
            value = value[1:]
    return os.path.normcase(str(Path(value).resolve()))


def test_io_guard_error(event, args, production_root=PRODUCTION_ROOT):
    """Audit matching for this test process; no production database is opened."""
    if event not in {"open", "sqlite3.connect", "shutil.copyfile"}:
        return ""
    canonical = Path(production_root).resolve() / ".coord/state.sqlite"
    protected = {_audit_path(str(canonical) + suffix) for suffix in ("", "-wal", "-shm", "-journal")}
    paths = args[:2] if event == "shutil.copyfile" else args[:1]
    if any(_audit_path(path) in protected for path in paths):
        return "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN"
    if event == "shutil.copyfile" and args:
        try:
            if Path(args[0]).stat().st_size > CLONE_HARD_LIMIT:
                return "TEST_COPY_OVER_10_MIB_FORBIDDEN"
        except (OSError, TypeError, ValueError):
            pass  # The original copy reports its own invalid/missing source.
    return ""


def install_test_guard(production_root=PRODUCTION_ROOT):
    """Install once before unittest imports; active only in this Python process.

    Deny all open/connect/copy access to the canonical SQLite and its sidecars,
    and conservatively deny any shutil file copy larger than 10 MiB.
    """
    root = Path(production_root).resolve()
    key = os.path.normcase(str(root))
    if key in _INSTALLED_ROOTS:
        return

    def guard(event, args):
        error = test_io_guard_error(event, args, root)
        if error:
            raise PermissionError(error)

    sys.addaudithook(guard)
    _INSTALLED_ROOTS.add(key)


def fixture_database_size_error(size: int, *, canonical: bool = False) -> str:
    if canonical:
        return "PRODUCTION_DATABASE_CLONE_FORBIDDEN"
    if size > CLONE_HARD_LIMIT:
        return "DATABASE_CLONE_OVER_10_MIB_FORBIDDEN"
    return "SYNTHETIC_DATABASE_MUST_BE_UNDER_1_MIB" if size >= SYNTHETIC_LIMIT else ""


def copy_fixture_database(source: Path, destination: Path, *, fixture_root: Path,
                          production_root: Path = PRODUCTION_ROOT) -> None:
    raw_destination = Path(destination)
    source, destination = Path(source).resolve(), raw_destination.resolve()
    fixture_root, production_root = Path(fixture_root).resolve(), Path(production_root).resolve()
    shared = (production_root / ".coord").resolve()
    if (not fixture_root.is_dir() or fixture_root.is_relative_to(production_root)
            or destination.is_relative_to(production_root)):
        raise ValueError("PRODUCTION_OR_SHARED_DESTINATION_FORBIDDEN")
    if not destination.is_relative_to(fixture_root):
        raise ValueError("DESTINATION_OUTSIDE_EXPLICIT_FIXTURE_ROOT")
    if destination == source:
        raise ValueError("SOURCE_EQUALS_DESTINATION")
    if destination.exists() or raw_destination.is_symlink():
        raise ValueError("EXISTING_DESTINATION_FORBIDDEN")
    canonical_path = shared / "state.sqlite"
    canonical = (source == canonical_path
                 or canonical_path.exists() and source.samefile(canonical_path))
    error = fixture_database_size_error(source.stat().st_size, canonical=canonical)
    if error:
        raise ValueError(error)
    with source.open("rb") as stream:
        data = stream.read(SYNTHETIC_LIMIT)
    error = fixture_database_size_error(len(data))
    if error:
        raise ValueError(error)
    # Exclusive creation also rejects a destination created after the checks.
    with destination.open("xb") as stream:
        stream.write(data)


@contextmanager
def synthetic_database():
    """Real SQLite semantics in memory; enforce the small-fixture ceiling."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        try:
            size = (conn.execute("PRAGMA page_count").fetchone()[0]
                    * conn.execute("PRAGMA page_size").fetchone()[0])
            error = fixture_database_size_error(size)
            if error:
                raise ValueError(error)
        finally:
            conn.close()
