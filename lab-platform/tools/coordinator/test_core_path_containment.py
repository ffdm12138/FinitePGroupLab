"""Actual Windows containment regressions; every file is in a private temporary tree."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import core


@unittest.skipUnless(os.name == "nt", "Actual Windows path semantics required")
class CorePathContainmentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="core-path-")).resolve()
        self.addCleanup(shutil.rmtree, "\\\\?\\" + str(self.root))

    def test_actual_long_private_file_has_one_relative_identity(self):
        relative = Path("a" * 80) / ("b" * 80) / ("c" * 80) / "evidence.bin"
        plain = self.root / relative
        extended = Path("\\\\?\\" + str(plain))
        extended.parent.mkdir(parents=True)
        extended.write_bytes(b"actual private evidence")
        self.assertGreater(len(str(plain)), 300)
        self.assertEqual(extended.read_bytes(), b"actual private evidence")
        self.assertEqual(core.root_relative_path(self.root, str(plain)), relative.as_posix())
        self.assertEqual(core.root_relative_path(self.root, str(extended)), relative.as_posix())

    def test_actual_sibling_remains_outside_in_all_local_spellings(self):
        inside, outside = self.root / "inside", self.root / "outside"
        inside.mkdir()
        outside.mkdir()
        target = outside / "evidence.bin"
        target.write_bytes(b"outside the selected inner root")
        candidates = (str(target), "\\\\?\\" + str(target),
                      str(inside / ".." / "outside" / "evidence.bin"))
        for candidate in candidates:
            with self.subTest(candidate=candidate), self.assertRaisesRegex(
                    ValueError, "path escapes repository root"):
                core.root_relative_path(inside, candidate)
        self.assertEqual(target.read_bytes(), b"outside the selected inner root")

    def test_extended_only_components_are_not_relabelled_as_plain_paths(self):
        for component in ("trailing-dot.", "trailing-space "):
            with self.subTest(component=component):
                directory = Path("\\\\?\\" + str(self.root / component))
                directory.mkdir()
                target = directory / "evidence.bin"
                target.write_bytes(b"extended name identity")
                self.assertIn(component, target.resolve().parts)
                self.assertEqual(target.read_bytes(), b"extended name identity")
                with self.assertRaisesRegex(ValueError, "path escapes repository root"):
                    core.root_relative_path(self.root, str(target))
