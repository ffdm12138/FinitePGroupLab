"""Regression tests for the portable incremental Lake workflow."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import incremental_lake as tool


class IncrementalLakeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "lakefile.toml").write_text('name = "tiny"\n', encoding="utf-8")
        (self.root / "Tiny").mkdir()

    def source(self, name, data):
        (self.root / "Tiny" / (name + ".lean")).write_text(data, encoding="utf-8")

    def test_real_header_and_change_propagation(self):
        self.source("Base", "/- outer /- nested -/ -/\ndef a := 1")
        self.source("Step", "module\npublic import Tiny.Base\nprivate def s := \"import Fake\"")
        self.source("Use", "import Tiny.Step\nimport Mathlib.Data.Nat.Basic\ndef b := 'a'")
        self.source("Other", "def c := 2")
        graph = tool.local_graph([self.root], ["Tiny"])
        p = tool.plan(graph, "Tiny.Use", ["Tiny.Base", "Tiny.Other"])
        self.assertEqual(p["local_dependencies_first"], ["Tiny.Base", "Tiny.Step", "Tiny.Use"])
        self.assertEqual(p["affected_in_target_cone"], p["local_dependencies_first"])
        self.assertEqual(p["imports_outside_local_inventory"], ["Init", "Mathlib.Data.Nat.Basic"])
        self.assertEqual(tool.plan(graph, "Tiny.Use", ["Tiny.Other"])["affected_in_target_cone"], [])

    def test_cycle_and_invalid_header(self):
        with self.assertRaises(tool.PlanError):
            tool.plan({"Tiny.A": ["Tiny.B"], "Tiny.B": ["Tiny.A"]}, "Tiny.A", [])
        with self.assertRaises(tool.PlanError):
            tool._header("/- unclosed")

    def test_dispatch_target_and_exit_code(self):
        self.source("Use", "def b := 1")
        with patch.object(tool.subprocess, "run") as run:
            run.return_value.returncode = 7
            self.assertEqual(tool.main(["build", "Tiny.Use", "--root", str(self.root)]), 7)
            self.assertEqual(run.call_args.args[0], ["lake", "build", "+Tiny.Use"])
        self.assertFalse((self.root / ".lake" / "incremental-lake.lock").exists())

    def test_lock_and_no_root_fallback(self):
        self.source("Use", "def b := 1")
        (self.root / ".lake" / "incremental-lake.lock").mkdir(parents=True)
        with patch.object(tool.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.main(["build", "Tiny.Use", "--root", str(self.root)]), 2)
            self.assertEqual(tool.main(["build", "Tiny", "--root", str(self.root)]), 2)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
