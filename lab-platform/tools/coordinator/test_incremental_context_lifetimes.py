"""Tiny actual Windows read lifetimes; synthetic math/native seams grant no authority."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import copy_context
from copy import deepcopy
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import planning_input_paths as paths
import theorem_tree_lineage as lineage
import parent_delta_evidence as delta
from test_parent_delta import base_query, encoded, fixture, wire


class CurrentReconstructionLifetimeTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.name, "nt", "These cases require actual Windows file guards.")
        folder = tempfile.TemporaryDirectory(dir=os.environ["FPG_TEST_TMPDIR"])
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.file = self.root / "payload.bin"
        self.file.write_bytes(b"first")
        self.ref = inputs.root_reference(self.root, self.file)
        self.seen = []
        self.body = self.read
        stub = patch.object(lineage, "_reconstruct_in_scope",
                            side_effect=lambda *a, **k: self.body(*a, **k))
        self.addCleanup(stub.stop)
        stub.start()

    def read(self, root, *_args, **_kwargs):
        self.seen.append(paths._current())
        return inputs.read_file(Path(root) / "payload.bin", retain=True)[0]

    def private(self, root=None):
        return lineage._reconstruct_context(root or self.root, {}, {},
                                            registered_environment=None)

    def test_public_is_fresh_and_private_reads_share_only_its_live_original(self):
        with paths._planning_scope() as ambient:
            inputs.read_file(self.file)
            def public_body(root, *_args, **_kwargs):
                owner = paths._current()
                self.assertIsNot(owner, ambient)
                self.body = self.read
                self.assertEqual(self.read(root), self.private(root))
                self.assertEqual(owner.stats["content_hashes"], 1)
                with self.assertRaises(OSError):
                    self.file.write_bytes(b"other")
                with self.assertRaises(OSError):
                    self.file.rename(self.file.with_suffix(".old"))
                return owner
            self.body = public_body
            own = lineage.reconstruct_context(self.root, {}, {})
            self.assertTrue(own.closed)
            self.assertFalse(ambient.closed)
            self.assertIs(paths._current(), ambient)
            self.assertIs(self.seen[0], own)
            self.assertIs(self.seen[1], own)
            self.assertEqual(ambient.stats["content_hashes"], 1)
        self.file.write_bytes(b"other")
        renamed = self.file.rename(self.file.with_suffix(".old"))
        renamed.rename(self.file)

    def test_private_standalone_closes_and_rehashes_same_size_restored_mtime(self):
        stamp = self.file.stat()
        self.assertEqual(self.private(), b"first")
        first = self.seen[-1]
        self.assertTrue(first.closed)
        self.file.write_bytes(b"other")
        os.utime(self.file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertEqual(self.private(), b"other")
        self.assertIsNot(self.seen[-1], first)
        self.assertTrue(self.seen[-1].closed)
        self.assertIsNone(paths._current())

    def test_private_rejects_closed_or_changed_process_owner(self):
        with paths._planning_scope() as closed:
            self.private()
        token = paths._ACTIVE.set(closed)
        try:
            with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
                self.private()
        finally:
            paths._ACTIVE.reset(token)
        with paths._planning_scope() as owner:
            original = owner.owner
            owner.owner = (original[0] + 1, original[1])
            try:
                with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
                    self.private()
            finally:
                owner.owner = original
            self.assertEqual(self.private(), b"first")

    def test_private_rejects_copied_cross_thread_owner_without_closing_it(self):
        errors = []
        with paths._planning_scope() as owner:
            self.private()
            copied = copy_context()
            def worker():
                try:
                    copied.run(self.private)
                except BaseException as exc:
                    errors.append(exc)
            thread = threading.Thread(target=worker)
            thread.start()
            thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIn("PRIVATE_LIVE_CALL_REQUIRED", str(errors[0]))
            self.assertFalse(owner.closed)
            self.assertEqual(self.private(), b"first")

    def test_native_suspend_requires_a_new_private_owner_and_restores_outer(self):
        with paths._planning_scope() as owner:
            self.private()
            with owner._native_interval():
                self.assertIsNone(paths._current())
                self.assertEqual(self.private(), b"first")
                suspended_read = self.seen[-1]
                self.assertIsNot(suspended_read, owner)
                self.assertTrue(suspended_read.closed)
                self.assertIsNone(paths._current())
            self.assertIs(paths._current(), owner)
            self.assertEqual(self.private(), b"first")
            self.assertEqual(owner.stats["content_hashes"], 1)

    def test_absolute_file_keys_separate_different_repository_roots(self):
        other = self.root / "other"
        other.mkdir()
        (other / "payload.bin").write_bytes(b"other")
        with paths._planning_scope() as owner:
            self.assertEqual(self.private(), b"first")
            self.assertEqual(self.private(other), b"other")
            self.assertEqual(owner.stats["content_hashes"], 2)
            self.assertEqual({self.file, other / "payload.bin"},
                             set(owner.content_references))
            self.assertTrue(all(scope is owner for scope in self.seen))

    def test_private_exception_preserves_borrowed_owner_public_exception_closes(self):
        def failure(root, *_args, **_kwargs):
            self.read(root)
            raise RuntimeError("synthetic current gate refused")
        self.body = failure
        with paths._planning_scope() as owner:
            with self.assertRaisesRegex(RuntimeError, "current gate refused"):
                self.private()
            self.assertFalse(owner.closed)
            self.assertIs(paths._current(), owner)
            self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
            with self.assertRaises(OSError):
                self.file.write_bytes(b"other")
        with self.assertRaisesRegex(RuntimeError, "current gate refused"):
            lineage.reconstruct_context(self.root, {}, {})
        self.assertTrue(self.seen[-1].closed)
        self.assertIsNone(paths._current())
        self.file.write_bytes(b"other")

    def test_partial_private_read_never_records_content_and_retry_reads_original(self):
        original_stream = paths._read_stream
        @contextmanager
        def interrupted(path):
            with original_stream(path) as stream:
                class Partial:
                    calls = 0
                    def fileno(self):
                        return stream.fileno()
                    def read(self, count):
                        self.calls += 1
                        if self.calls > 1:
                            raise OSError("synthetic partial read")
                        return stream.read(count)
                yield Partial()
        with paths._planning_scope() as owner:
            with patch.object(paths, "_read_stream", side_effect=interrupted):
                with self.assertRaisesRegex(OSError, "partial read"):
                    self.private()
            self.assertNotIn(self.file, owner.content_references)
            self.assertNotIn(self.file, owner.content_bytes)
            self.assertEqual(owner.stats["content_hashes"], 0)
            self.assertEqual(self.private(), b"first")
            self.assertEqual(owner.stats["content_hashes"], 1)

    def test_borrowed_cached_read_keeps_each_reference_and_size_failure_order(self):
        bad = {**self.ref, "sha256": "0" * 64}
        with paths._planning_scope() as owner:
            self.private()
            self.body = lambda root, *a, **k: inputs.read_bound(root, bad, limit=4)
            with self.assertRaisesRegex(ValueError, "FILE_SIZE"):
                self.private()
            self.body = lambda root, *a, **k: inputs.read_bound(root, bad, limit=5)
            with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                self.private()
            self.assertEqual(owner.stats["content_hashes"], 1)
            self.assertFalse(owner.closed)


class DeltaCurrentReadLifetimeTests(unittest.TestCase):
    """The full delta consumer runs on tiny files; native/ledger seams are explicit."""
    def setUp(self):
        self.assertEqual(os.name, "nt", "These cases require actual Windows file guards.")
        folder = tempfile.TemporaryDirectory(dir=os.environ["FPG_TEST_TMPDIR"])
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.pinned = self.root / "toolchain"
        self.pinned.mkdir()
        query, scope, native_rows, modules = fixture()
        self.selected, self.artifacts, self.sources = [], {}, {}
        for name in modules:
            source = self.write(name + ".lean", ("source " + name).encode())
            artifact = self.write(name + ".olean", ("object " + name).encode())
            self.sources[name], self.artifacts[name] = source, [artifact]
            self.selected.extend({"location": "repository", **ref} for ref in (source, artifact))
            modules[name]["artifacts"] = [{"path": str(self.root / artifact["path"])}]
        scope["kernel"]["modules"] = {name: deepcopy(modules[name]) for name in ("Init", "P")}
        scope["kernel"]["module_sources"] = {name: self.sources[name] for name in ("Init", "P")}
        scope["kernel"]["artifacts_by_module"] = {name: self.artifacts[name] for name in ("Init", "P")}
        base = base_query(["C.root"], "C", list(modules))
        base["import_artifacts"] = [{"module": name,
            "olean_parts": [str(self.root / self.artifacts[name][0]["path"])]}
            for name in sorted(modules)]
        self.query = delta.query.parent_delta_query(base, delta.query.digest(scope),
                                                     scope["kernel"]["declarations"])
        self.scope = scope
        self.scope_ref = self.write("parent-scope.json", inputs.canonical(scope))
        query_ref = self.write("query.json", inputs.canonical(self.query))
        template_path = delta.query.template_path(self.query)
        project = Path(delta.query.__file__).resolve().parents[2]
        template = (project / template_path).read_bytes()
        self.write(template_path, template)
        source_ref = self.write("inspector.lean",
            delta.query.render_target(template.decode(), self.query).encode())
        stdout = self.write("native-fixture.stdout", encoded(wire(self.query, native_rows, modules)))
        self.binding = {"query": query_ref}
        self.package = {"binding": self.binding, "source": source_ref}
        self.observation = {"synthetic": "original observation"}
        self.observed = deepcopy(self.observation)
        self.native = {
            "metadata": {"subject": {},
                         delta.capsule.ANCESTOR_KEYS["observation"]: deepcopy(self.observation)},
            "build_pass_event": {"payload": {}}, "stdout": stdout,
            "row": {"build_id": "synthetic-build", "task_id": "synthetic-task", "run_id": "synthetic-run"},
            "terminal": {"original_wait": {}, "resource_observation": {}, "controller": {}},
            "controller_drift": [],
        }
        self.current = {"artifacts_by_module": self.artifacts, "module_sources": self.sources,
            "root_inputs": [], "toolchain_artifacts": [], "relevant_sha256": "a" * 64, "packages": []}
        self.evidence = {"parent_scope": self.scope_ref}
        self.plan_scope = None
        self.plan_hashes = None
        self.native_gate = self.mock(delta, "_native_package", return_value=(self.package, self.native))
        self.parent_gate = self.mock(delta, "scope_from_parent", return_value=self.scope)
        self.mock(delta, "read_evidence", return_value=(self.evidence, self.scope))
        self.mock(delta.data, "read_phase",
                  return_value=({"parent_scope": self.scope_ref}, self.scope, []))
        self.plan_gate = self.mock(delta.capsule, "_plan", side_effect=self.plan)
        self.join_gate = self.mock(delta.capsule, "ancestor_main_data_join", return_value=None)
        self.mock(delta.capsule, "field", return_value="synthetic-recipe")
        self.mock(delta.capsule, "_observation_summary",
                  side_effect=lambda *a, **k: deepcopy(self.observed))
        self.mock(delta.ancestor, "capture_inputs", side_effect=lambda *a, **k: deepcopy(self.current))
        self.mock(inputs, "toolchain_root", return_value=("synthetic-toolchain", self.pinned))
        self.parse_gate = self.mock(delta.graph, "parse_output", wraps=delta.graph.parse_output)

    def write(self, name, raw):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return inputs.root_reference(self.root, path)

    def mock(self, owner, name, **kwargs):
        item = patch.object(owner, name, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def plan(self, *_args, **_kwargs):
        self.plan_scope = paths._current()
        self.plan_hashes = self.plan_scope.stats["content_hashes"]
        return {"files": deepcopy(self.selected),
                "paths": [self.root / ref["path"] for ref in self.selected]}

    def warm(self):
        for ref in self.selected:
            inputs.read_file(self.root / ref["path"])

    def consume(self):
        return delta.validate_result(self.root, {"synthetic": "evidence"}, {"synthetic": "parent"})

    def test_full_delta_reader_reuses_live_hashes_but_repeats_all_real_comparisons(self):
        with paths._planning_scope() as owner:
            self.warm()
            result = self.consume()
            self.assertIs(self.plan_scope, owner)
            self.assertEqual(owner.stats["content_hashes"], self.plan_hashes)
            self.assertFalse(owner.closed)
            self.assertFalse(result["fresh_kernel_replay"])
            self.assertFalse(result["mathematical_semantics_reviewed"])
            self.assertTrue(result["complete_required_ancestor_acceptance"])
            self.assertEqual(self.native_gate.call_count, 1)
            self.assertEqual(self.parent_gate.call_count, 1)
            self.assertEqual(self.join_gate.call_count, 1)
            self.assertEqual(self.parse_gate.call_count, 1)

    def test_standalone_delta_closes_and_next_call_rejects_changed_artifact(self):
        self.consume()
        first = self.plan_scope
        self.assertTrue(first.closed)
        path = self.root / "P.olean"
        before = path.stat()
        path.write_bytes(b"changed!")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "DELTA_CURRENT_NATIVE_INPUT_CHANGED"):
            self.consume()
        self.assertIsNot(self.plan_scope, first)
        self.assertTrue(self.plan_scope.closed)
        self.assertIsNone(paths._current())

    def test_cached_delta_hash_does_not_authorize_wrong_hash_or_byte_reference(self):
        original = deepcopy(self.selected)
        with paths._planning_scope() as owner:
            self.warm()
            for key, changed in (("sha256", "0" * 64), ("bytes", original[0]["bytes"] + 1)):
                with self.subTest(field=key):
                    self.selected = deepcopy(original)
                    self.selected[0][key] = changed
                    with self.assertRaisesRegex(ValueError, "DELTA_CURRENT_NATIVE_INPUT_CHANGED"):
                        self.consume()
                    self.assertFalse(owner.closed)
            self.assertEqual(self.parse_gate.call_count, 0)

    def test_cached_files_cannot_replace_original_native_gate(self):
        with paths._planning_scope() as owner:
            self.warm()
            self.native_gate.side_effect = ValueError("ORIGINAL_NATIVE_IDENTITY_REFUSED")
            with self.assertRaisesRegex(ValueError, "ORIGINAL_NATIVE_IDENTITY_REFUSED"):
                self.consume()
            self.assertEqual(self.native_gate.call_count, 1)
            self.assertEqual(self.plan_gate.call_count, 0)
            self.assertFalse(owner.closed)

    def test_cached_files_do_not_waive_original_recipe_observation_join(self):
        with paths._planning_scope() as owner:
            self.warm()
            self.observed = {"synthetic": "changed recipe observation"}
            with self.assertRaisesRegex(ValueError, "DELTA_ORIGINAL_INPUT_CUSTODY_CHANGED"):
                self.consume()
            self.assertEqual(self.join_gate.call_count, 1)
            self.assertEqual(self.parse_gate.call_count, 0)
            self.assertFalse(owner.closed)

    def test_actual_graph_and_final_custody_reject_omitted_current_source(self):
        with paths._planning_scope() as owner:
            self.warm()
            self.selected = [ref for ref in self.selected if ref["path"] != "C.lean"]
            with self.assertRaisesRegex(ValueError, "PARENT_CUTOFF_OUTSIDE_CURRENT_NATIVE_CUSTODY"):
                self.consume()
            self.assertEqual(self.parse_gate.call_count, 1)
            self.assertFalse(owner.closed)


if __name__ == "__main__":
    unittest.main()
