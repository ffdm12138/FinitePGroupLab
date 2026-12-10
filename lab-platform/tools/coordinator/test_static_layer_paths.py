"""Small synthetic behavior tests for retained stale-view and proof-state boundaries."""
from pathlib import Path
import os
import tempfile
import unittest

import project_state
import stamp_derived_stale as stale


class RetainedBoundaryTests(unittest.TestCase):
    def test_stale_probe_reads_actual_eligibility_without_editing_sources(self):
        with tempfile.TemporaryDirectory(dir=os.environ["FPG_STRUCTURAL_FIXTURE_ROOT"]) as directory:
            root = Path(directory)
            report = root / "docs/architecture/AUDIT_FIX_REPORT_2026-09-25.md"
            source = root / "tools/coordinator/lean_inspector.py"
            report.parent.mkdir(parents=True)
            source.parent.mkdir(parents=True)
            report.write_text(stale.STALE_MARKER, encoding="utf-8")
            source.write_text("def genuine_source(): return 1\n", encoding="utf-8")
            before = {path: path.read_bytes() for path in (report, source)}
            self.assertTrue(stale.is_stale_derived(report))
            self.assertFalse(stale.is_stale_derived(source))
            self.assertFalse(stale.gate_allow_scheduling(report))
            self.assertTrue(stale.gate_allow_scheduling(source))
            report.write_text("unmarked report", encoding="utf-8")
            self.assertTrue(stale.gate_allow_scheduling(report))
            report.unlink()
            self.assertTrue(stale.is_stale_derived(report))
            self.assertFalse(stale.gate_allow_scheduling(report))
            self.assertEqual(source.read_bytes(), before[source])

    def test_workflow_closure_cannot_claim_full_mathematics(self):
        for status in project_state.WORKFLOW_CLOSED_NONTERMINAL_STATUSES:
            with self.subTest(status=status):
                self.assertEqual(project_state.map_proof_state(status), "PARTIAL")
                state = project_state.derive_project_state(
                    open_count=0, partial_count=1, external_count=0,
                    terminal_count=0, total_count=1, inconsistent=False,
                    certificate_status="PASS")
                self.assertEqual(state, "NOT_COMPLETE")
                self.assertFalse(project_state.derive_full_claim_allowed(
                    project_state=state, certificate_status="PASS"))
        self.assertEqual(project_state.map_proof_state("invented success"), "OPEN")
        state = project_state.derive_project_state(
            open_count=0, partial_count=0, external_count=0, terminal_count=1,
            total_count=1, inconsistent=False, certificate_status="PASS")
        self.assertEqual(state, "COMPLETE")
        self.assertTrue(project_state.derive_full_claim_allowed(
            project_state=state, certificate_status="PASS"))
