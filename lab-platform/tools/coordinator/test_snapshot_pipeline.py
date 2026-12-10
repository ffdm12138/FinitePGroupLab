"""Snapshot publication contracts over private fixture files and SQLite only."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import release
import snapshot as snap
import snapshot_tables as tables
import store
from test_snapshot_safety import ROOT, lifecycle_rows, snapshot_fixture


def metadata(fixture):
    with closing(sqlite3.connect(fixture.db)) as conn:
        return dict(conn.execute("SELECT key,value FROM meta"))


def object_row(name, status="IN_CORE"):
    return {
        "object_id": "OBJ-" + name, "lean_decl": "Fixture." + name,
        "module": "Fixture", "object_semantic": "OBJECT_SEMANTICALLY_CERTIFIED",
        "source_relation": "INFRASTRUCTURE_ONLY", "core_status": status,
        "trust": "SYNTHETIC_TEST_ONLY", "domain": "private fixture",
        "safe_for": [], "not_safe_for": ["mathematical credit"],
        "evidence": {"probe": "", "handoff": [], "xcheck": ""},
        "updated_at": "2026-11-27T00:00:00Z",
    }


class SnapshotTablesTests(unittest.TestCase):
    def test_identity_requires_unique_matching_rows_not_just_equal_counts(self):
        rows = [object_row("Alpha"), object_row("Beta")]
        original = json.dumps(rows, sort_keys=True)
        rendered = tables.render_core_generated(rows, 2)
        match = tables.core_identity_match(rows, rendered)
        self.assertTrue(match["ok"])
        self.assertEqual(match["assigned"], {"OBJ-Alpha": 0, "OBJ-Beta": 1})
        for bad in (rendered.replace("Fixture.Beta", "Fixture.Other"),
                    tables.render_core_generated([rows[0], rows[0]], 2)):
            with self.subTest(table=bad):
                mismatch = tables.core_identity_match(rows, bad)
                self.assertFalse(mismatch["ok"])
                self.assertEqual(mismatch["missing_jsonl"], ["OBJ-Beta"])
                self.assertEqual(mismatch["unmatched_official"], [1])
        self.assertEqual(json.dumps(rows, sort_keys=True), original)
        self.assertIs(snap.core_identity_match, tables.core_identity_match)
        self.assertIs(snap.render_core_generated, tables.render_core_generated)

    def test_table_parser_stops_at_next_section_and_keeps_cell_format(self):
        table = (tables.CORE_TABLE_HEADING + "\n| object_id | Lean decl |\n"
                 "|---|---|\n| `OBJ-Alpha` | `Fixture.Alpha` |\n"
                 "\n## historical appendix\n| `OBJ-Beta` | `Fixture.Beta` |\n")
        self.assertEqual(tables.official_core_table_rows(table),
                         [["`OBJ-Alpha`", "`Fixture.Alpha`"]])
        self.assertEqual(snap.md_cell("a|b\r\nc"), "a\\|b  c")
        self.assertEqual(snap.md_cell("abcdef", 4), "abc…")


class SnapshotPipelineTests(unittest.TestCase):
    def test_synthetic_copy_preserves_original_order_and_copies_only_the_new_dependency(self):
        class CopyPhaseComplete(Exception):
            pass

        dependencies = ("tools/coordinator/snapshot_tables.py",
                        "tools/coordinator/build_history_revalidation.py")
        original_paths = tuple(release.SYNTHETIC_REPO_COPY_RELS)
        for dependency in dependencies:
            self.assertNotIn(dependency, original_paths)
        for present in (True, False):
            with self.subTest(dependency_present=present), tempfile.TemporaryDirectory() as tmp:
                source, destination = Path(tmp) / "source", Path(tmp) / "destination"
                fixtures = {
                    "config/coordinator.toml": b"original config fixture\r\n",
                    "tools/coordinator/snapshot.py": b"original snapshot fixture\n",
                    ".coord/state.sqlite": b"NEVER COPY THE SOURCE DATABASE",
                    "tools/coordinator/unlisted.py": b"do not widen the copy set",
                }
                if present:
                    for dependency in dependencies:
                        fixtures[dependency] = ("exact dependency bytes:" + dependency + "\r\n").encode()
                for relative, raw in fixtures.items():
                    path = source / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                # Stop at the existing initializer boundary: this test executes
                # the real copy phase, without creating a release or state grant.
                with patch.object(release.shutil, "copy2", wraps=shutil.copy2) as copied, \
                     patch.object(release, "cmd_init", side_effect=CopyPhaseComplete) as init:
                    with self.assertRaises(CopyPhaseComplete):
                        release.build_synthetic_release_repo(destination, source)
                expected = [p for p in original_paths if p in fixtures]
                if present:
                    expected.extend(dependencies)
                self.assertEqual([c.args for c in copied.call_args_list],
                                 [(source / p, destination / p) for p in expected])
                for relative in expected:
                    self.assertEqual((destination / relative).read_bytes(), fixtures[relative])
                for dependency in dependencies:
                    self.assertEqual((destination / dependency).exists(), present)
                self.assertFalse((destination / ".coord/state.sqlite").exists())
                self.assertFalse((destination / "tools/coordinator/unlisted.py").exists())
                init.assert_called_once()
                self.assertEqual(init.call_args.args[0].root, str(destination))
                self.assertEqual(tuple(release.SYNTHETIC_REPO_COPY_RELS), original_paths)

    def assert_runtime_preserved(self, fixture, before):
        self.assertEqual(lifecycle_rows(fixture), before)
        fixture.kill.assert_not_called()

    def run_snapshot(self, fixture, **kwargs):
        logs = []
        with redirect_stdout(io.StringIO()):
            rc = snap.run_snapshot(root=fixture.root, db=fixture.db,
                                   emit=logs.append, **kwargs)
        return rc, logs

    def test_registry_membership_is_projected_without_promoting_candidates(self):
        with snapshot_fixture() as fixture:
            registry = fixture.root / "docs/registry/objects.jsonl"
            rows = [object_row("Alpha"), object_row("Beta", "CANDIDATE")]
            raw = "".join(json.dumps(row) + "\n" for row in rows).encode()
            registry.write_bytes(raw)
            before = lifecycle_rows(fixture)
            rc, logs = self.run_snapshot(fixture)
            self.assertEqual(rc, 0, logs)
            generated = (fixture.root / "docs/CERTIFIED_CORE.generated.md").read_text()
            self.assertIn("| `OBJ-Alpha` | `Fixture.Alpha` |", generated)
            self.assertNotIn("OBJ-Beta", generated)
            self.assertIn("CORE_JSONL=1 CORE_MD=1 OBJECTS=2", logs[0])
            self.assertEqual(registry.read_bytes(), raw)
            self.assert_runtime_preserved(fixture, before)

    def test_forbidden_core_identity_fails_before_opening_runtime_or_writing(self):
        with snapshot_fixture() as fixture:
            registry = fixture.root / "docs/registry/objects.jsonl"
            registry.write_text(json.dumps(object_row("Q01")) + "\n")
            before = lifecycle_rows(fixture)
            before_meta = metadata(fixture)
            with patch.object(snap.store, "connect") as connect:
                with self.assertRaisesRegex(ValueError, "IN_CORE must not be Q01"):
                    self.run_snapshot(fixture)
            connect.assert_not_called()
            self.assertEqual(metadata(fixture), before_meta)
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())
            self.assert_runtime_preserved(fixture, before)

    def test_observer_sees_committed_cursor_and_exact_publication_order(self):
        with snapshot_fixture() as fixture:
            event_time = "2026-11-27T00:00:00Z"
            with closing(sqlite3.connect(fixture.db)) as conn, conn:
                store.meta_set(conn, "last_machine_event", "2000-01-01T00:00:00Z")
                conn.execute(
                    "INSERT INTO events(ts,event_type,task_id,run_id,payload) VALUES(?,?,?,?,?)",
                    (event_time, "PROGRESS", "T", "R", "{}"),
                )
            before = lifecycle_rows(fixture)
            observed = []
            def observer(path, phase):
                current = metadata(fixture)
                self.assertEqual(current["projection_dirty"], "0")
                self.assertEqual(current["last_machine_event"], event_time)
                observed.append((path.relative_to(fixture.root).as_posix(), phase))
            rc, logs = self.run_snapshot(fixture, write_observer=observer)
            self.assertEqual(rc, 0, logs)
            expected = ["docs/STATUS.md", "docs/CERTIFIED_CORE.generated.md", "docs/COVERAGE.md",
                        "docs/THEOREM_REGISTRY.md", "docs/DEPENDENCY_GRAPH.md", "docs/DISPATCH_BOARD.md",
                        "docs/EFFECTIVE_POLICY.md", "docs/architecture/PROGRESS_SNAPSHOT.json"]
            self.assertEqual(observed, [(path, phase) for path in expected for phase in ("before", "after")])
            progress = json.loads((fixture.root / expected[-1]).read_text())
            self.assertEqual(progress["coordinator"]["projection"]["last_machine_event"], event_time)
            registry = (fixture.root / "docs/registry/theorems.jsonl").read_bytes()
            self.assertEqual(progress["theorem_registry"]["sha256"], hashlib.sha256(registry).hexdigest())
            self.assert_runtime_preserved(fixture, before)

    def test_explicit_output_paths_are_forwarded_without_default_side_writes(self):
        with snapshot_fixture() as fixture:
            names = {"status_path": "status", "core_generated_path": "core", "coverage_path": "coverage",
                     "theorem_registry_path": "theorems", "dependency_graph_path": "graph",
                     "dispatch_board_path": "board"}
            paths = {key: fixture.root / "chosen" / (name + ".md") for key, name in names.items()}
            observed = []
            rc, logs = self.run_snapshot(fixture, **paths,
                                         write_observer=lambda path, phase: observed.append((path, phase)))
            self.assertEqual(rc, 0, logs)
            for path in paths.values():
                self.assertTrue(path.is_file())
                self.assertIn((path, "after"), observed)
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())
            self.assertFalse((fixture.root / "docs/CERTIFIED_CORE.generated.md").exists())
            self.assertFalse((fixture.root / "docs/COVERAGE.md").exists())

    def test_stdout_only_never_notifies_writes_or_acknowledges_projection(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            before_meta = metadata(fixture)
            def forbidden(*_args):
                self.fail("stdout-only snapshot attempted a publication")
            rc, _ = self.run_snapshot(fixture, stdout_only=True, write_observer=forbidden)
            self.assertEqual(rc, 0)
            self.assertEqual(metadata(fixture), before_meta)
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())
            self.assert_runtime_preserved(fixture, before)

    def test_runtime_read_failure_closes_transaction_and_prevents_publication(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            before_meta = metadata(fixture)
            original = store.connect
            opened = []
            def connect(*args, **kwargs):
                conn = original(*args, **kwargs)
                opened.append(conn)
                return conn
            with patch.object(snap.store, "connect", side_effect=connect), patch.object(
                snap, "task_counts", side_effect=sqlite3.OperationalError("R14_READ_FAILURE")
            ):
                with self.assertRaisesRegex(sqlite3.OperationalError, "R14_READ_FAILURE"):
                    self.run_snapshot(fixture)
            self.assertTrue(opened)
            for conn in opened:
                with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                    conn.execute("SELECT 1")
            self.assertEqual(metadata(fixture), before_meta)
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())
            self.assert_runtime_preserved(fixture, before)

    def test_partial_metadata_ack_is_rolled_back_on_failure(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            before_meta = metadata(fixture)
            original = store.meta_set
            def write_meta(conn, key, value):
                if key == "projection_force_immediate":
                    raise sqlite3.OperationalError("R14_META_FAILURE")
                return original(conn, key, value)
            with patch.object(snap.store, "meta_set", side_effect=write_meta):
                with self.assertRaisesRegex(sqlite3.OperationalError, "R14_META_FAILURE"):
                    self.run_snapshot(fixture)
            self.assertEqual(metadata(fixture), before_meta)
            self.assertFalse((fixture.root / "docs/STATUS.md").exists())
            self.assert_runtime_preserved(fixture, before)

    def test_document_write_failure_propagates_without_later_publications(self):
        with snapshot_fixture() as fixture:
            before = lifecycle_rows(fixture)
            observed = []
            def observer(path, phase):
                observed.append((path.name, phase))
                if path.name == "COVERAGE.md" and phase == "before":
                    raise OSError("R14_DOCUMENT_FAILURE")
            with self.assertRaisesRegex(OSError, "R14_DOCUMENT_FAILURE"):
                self.run_snapshot(fixture, write_observer=observer)
            self.assertEqual(observed[-1], ("COVERAGE.md", "before"))
            self.assertEqual(len(observed), 5)
            self.assertTrue((fixture.root / "docs/CERTIFIED_CORE.generated.md").is_file())
            self.assertFalse((fixture.root / "docs/THEOREM_REGISTRY.md").exists())
            self.assertFalse((fixture.root / "docs/EFFECTIVE_POLICY.md").exists())
            self.assertEqual(metadata(fixture)["projection_dirty"], "0")
            self.assert_runtime_preserved(fixture, before)

    def test_policy_and_progress_write_failures_keep_the_original_return_two_boundary(self):
        for filename in ("EFFECTIVE_POLICY.md", "PROGRESS_SNAPSHOT.json"):
            with self.subTest(filename=filename), snapshot_fixture() as fixture:
                before = lifecycle_rows(fixture)
                observed = []
                def observer(path, phase):
                    observed.append((path.name, phase))
                    if path.name == filename and phase == "before":
                        raise OSError("R14_POLICY_FAILURE")
                rc, logs = self.run_snapshot(fixture, write_observer=observer)
                self.assertEqual(rc, 2)
                self.assertEqual(logs[-1], "EFFECTIVE_POLICY_ERROR=OSError:R14_POLICY_FAILURE")
                self.assertEqual(observed[-1], (filename, "before"))
                self.assertTrue((fixture.root / "docs/DISPATCH_BOARD.md").is_file())
                self.assertFalse((fixture.root / "docs/architecture/PROGRESS_SNAPSHOT.json").exists())
                self.assert_runtime_preserved(fixture, before)

    def test_existing_status_keeps_crlf_and_historical_text(self):
        with snapshot_fixture() as fixture:
            status = fixture.root / "docs/STATUS.md"
            status.write_bytes("\ufeff# STATUS\r\n\r\nretained handwritten note\r\n".encode())
            rc, logs = self.run_snapshot(fixture)
            self.assertEqual(rc, 0, logs)
            raw = status.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            self.assertIn(b"retained handwritten note\r\n", raw)
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
            self.assertIn(snap.HISTORY_BEGIN.encode(), raw)

    def test_optional_frontier_renderer_keeps_handwritten_section(self):
        with snapshot_fixture() as fixture:
            shutil.copyfile(ROOT / "docs/registry/generate_frontier.py",
                            fixture.root / "docs/registry/generate_frontier.py")
            sys.modules.pop("generate_frontier", None)
            frontier = fixture.root / "docs/PROOF_FRONTIER.md"
            frontier.write_text("# FRONTIER\n\n## 第三章主干\nretained frontier note\n", encoding="utf-8")
            observed = []
            rc, logs = self.run_snapshot(fixture,
                                         write_observer=lambda path, phase: observed.append((path, phase)))
            self.assertEqual(rc, 0, logs)
            self.assertIn((frontier, "after"), observed)
            self.assertIn("retained frontier note", frontier.read_text(encoding="utf-8"))
            self.assertIn("<!-- GENERATED: registry frontier index -->", frontier.read_text(encoding="utf-8"))

    def test_missing_optional_frontier_renderer_preserves_original_file(self):
        with snapshot_fixture() as fixture:
            frontier = fixture.root / "docs/PROOF_FRONTIER.md"
            raw = b"# FRONTIER\nretained original bytes\n"
            frontier.write_bytes(raw)
            observed = []
            with patch.dict(sys.modules, {"generate_frontier": None}):
                rc, logs = self.run_snapshot(fixture,
                                             write_observer=lambda path, phase: observed.append((path, phase)))
            self.assertEqual(rc, 0, logs)
            self.assertIn("FRONTIER_SKIPPED=" + str(frontier), logs)
            self.assertEqual(frontier.read_bytes(), raw)
            self.assertFalse(any(path == frontier for path, _phase in observed))


if __name__ == "__main__":
    unittest.main()
