"""Focused tests for the read-only audit documentation evidence checker."""
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from check_thunder_audit_evidence import report_build_table


class BuildClaimExtractionTests(unittest.TestCase):
    def test_success_and_failure_builds(self):
        row1 = "| B-20261019T120031Z-fff55219 | Demo | LAKE_MODULE | DONE / 0 | success |"
        row2 = "| B-20261019T124046Z-d6150f14 | Demo | LEAN_FILE | FAILED / -9 | not accepted |"
        self.assertEqual(report_build_table(row1+"\n"+row2), [
            {"build_id": "B-20261019T120031Z-fff55219",
             "kind": "LAKE_MODULE", "state": "DONE", "exit": 0},
            {"build_id": "B-20261019T124046Z-d6150f14",
             "kind": "LEAN_FILE", "state": "FAILED", "exit": -9},
        ])

    def test_build_without_real_status_refused(self):
        bad="| B-20261019T120031Z-fff55219 | Demo | LAKE_MODULE | 通过 | claimed success |"
        with self.assertRaises(ValueError):
            report_build_table(bad)

    def test_non_build_text_and_header_ignored(self):
        self.assertEqual(report_build_table(
            "| Build ID | target | kind | status | note |\nordinary prose\n"), [])


if __name__ == "__main__":
    unittest.main()
