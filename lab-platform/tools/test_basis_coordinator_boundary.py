"""Adversarial regression for trusted-base coordinator module coverage.

Only shadow copies are mutated; never the live coordinator, DB or Lean tree.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from check_coordinator_boundaries import check


class BasisCoordinatorBoundaryTests(unittest.TestCase):
    def shadow(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        shutil.copytree(ROOT / "tools" / "coordinator", root / "tools" / "coordinator",
                        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc"))
        p = root / "docs" / "architecture" / "V5_FINAL_SEAL_BASELINE.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "docs" / "architecture" / "V5_FINAL_SEAL_BASELINE.json", p)
        # A read-only module check; tests do not need live SQLite/project Lean sources.
        return root

    def test_basis_and_status_modules_in_report(self):
        result = check(ROOT, write_report=False)
        found = {m["module"] for m in result["modules"]}
        self.assertTrue({"basis_inventory", "basis_semantics", "basis_evidence",
                         "basis_portfolio", "status_framing"} <= found)
        self.assertIn("basis_portfolio", result["import_graph"]["transactions"])
        self.assertIn("basis_portfolio", result["import_graph"]["operations"])
        self.assertIn("basis_semantics", result["import_graph"]["basis_evidence"])
        self.assertEqual(result["strict_status"], "PASS")

    def test_missing_basis_module_is_blocking(self):
        root = self.shadow()
        (root / "tools" / "coordinator" / "basis_evidence.py").unlink()
        result = check(root, write_report=False)
        self.assertIn("basis_evidence:MISSING_MODULE_FILE", result["parse_errors"])
        self.assertEqual(result["strict_status"], "FAIL")

    def test_new_basis_cycle_is_detected(self):
        root = self.shadow()
        file = root / "tools" / "coordinator" / "basis_semantics.py"
        with file.open("a", encoding="utf-8") as f:
            f.write("\nfrom basis_portfolio import report\n")
        result = check(root, write_report=False)
        self.assertEqual(result["strict_status"], "FAIL")
        self.assertTrue(any("basis_portfolio" in cycle and "basis_semantics" in cycle
                            for cycle in result["import_cycles"]))


if __name__ == "__main__":
    unittest.main()
