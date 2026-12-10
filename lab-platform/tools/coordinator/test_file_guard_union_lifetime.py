"""Independent regression for extended read-owner union exhaustion.

This is a private engineering test. It grants no native or mathematical credit.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import planning_input_paths as planning
import scoped_paid_windows_change_bindings_r12 as paid
import theorem_tree_lineage as lineage


@unittest.skipUnless(os.name == "nt", "actual Windows custody required")
class UnionLifetimeTests(unittest.TestCase):
    def test_union_budget_failure_releases_every_object_and_retry_rehashes(self):
        with tempfile.TemporaryDirectory(prefix="union-lifetime-") as name:
            root = Path(name).resolve()
            first, second, third = (root / x for x in ("first.olean", "second.olean", "third.olean"))
            first.write_bytes(b"original")
            second.write_bytes(b"second")
            third.write_bytes(b"third")
            stamp = first.stat()
            reader = paid.Reader(root)
            owners = []
            original_digest = hashlib.sha256(b"original").hexdigest()

            def reconstruct(*args, **kwargs):
                outer = planning._current()
                owners.append(outer)
                self.assertEqual(reader.read(first)["sha256"], original_digest)
                # The first sub-operation fits. Extending the same live union
                # reaches the cap and must refuse the third input before success.
                with patch.object(planning, "_MAX_PATHS", len(outer.held) + 1):
                    with planning._reading_scope() as borrowed:
                        self.assertIs(borrowed, outer)
                        self.assertEqual(reader.read(second)["bytes"], 6)
                        self.assertIn(first, outer.held)
                        self.assertIn(second, outer.held)
                        reader.read(third)
                self.fail("union exhaustion was accepted")

            with patch.object(lineage, "_reconstruct_in_scope", side_effect=reconstruct):
                with self.assertRaisesRegex(ValueError, "PATH_BUDGET_OR_DUPLICATE"):
                    lineage.reconstruct_context(root, {}, {})
            self.assertEqual(len(owners), 1)
            owner = owners[0]
            self.assertTrue(owner.closed)
            self.assertEqual(owner.held, {})
            self.assertEqual(owner.references, {})
            self.assertEqual(owner.content_references, {})
            self.assertIsNone(planning._current())

            # These actual writes/renames would fail if either retained file
            # or its original directory owner survived the rejected call.
            moved = root / "released.olean"
            second.rename(moved)
            moved.write_bytes(b"released")
            first.write_bytes(b"modified")
            os.utime(first, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            with planning._planning_scope() as fresh:
                result = reader.read(first)
                self.assertEqual(result["bytes"], len(b"original"))
                self.assertEqual(result["sha256"], hashlib.sha256(b"modified").hexdigest())
                self.assertNotEqual(result["sha256"], original_digest)
                self.assertEqual(fresh.stats["content_hashes"], 1)
                self.assertEqual(fresh.stats["content_hits"], 0)
            self.assertTrue(fresh.closed)
            self.assertIsNone(planning._current())
