#!/usr/bin/env python3
"""Focused regression tests for debt-aware frontier planning."""

from __future__ import annotations

import sys
import hashlib
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
COORDINATOR = ROOT / "tools" / "coordinator"
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

from architecture_policy import plan_from_direction, score_frontier_candidates  # noqa: E402
import snapshot as snapshot_mod  # noqa: E402
import operations as operations_mod  # noqa: E402
from test_snapshot_safety import lifecycle_rows, snapshot_fixture  # noqa: E402


def _external_slice() -> dict:
    return {
        "theorem_id": "THESIS-L2.18",
        "proof_status": "kernel_checked_slice",
        "proof_terminal_status": "EXTERNAL_BLOCK",
        "source_status": "EXTERNAL_DEPENDENCY",
        "source_type": "TEXTBOOK_EXTERNAL",
        "lean_decl": "FinitePGroups.Foundations.metaCyc_card_eq_predicted",
        "completion_matrix": {
            "next_minimal_attack": "Omega1 reverse ExactGap; exp/split/non-iso still GAP",
        },
    }


def _actionable_partial() -> dict:
    return {
        "theorem_id": "THESIS-L3.5",
        "proof_status": "kernel_checked_slice",
        "proof_terminal_status": "PARTIAL_PROOF",
        "source_status": "SOURCE_ONLY",
        "source_type": "THESIS_RESULT",
        "lean_decl": "FinitePGroups.Preliminaries.sourceL35",
        "completion_matrix": {
            "next_minimal_attack": "Close T-008 L701 type-token alignment or keep EXTERNAL-class debt",
        },
    }


def test_external_slice_is_not_a_schedulable_frontier() -> None:
    rows = [_external_slice(), _actionable_partial()]
    ranked = score_frontier_candidates(
        theorems=rows,
        findings=[],
        cluster_counts={},
    )
    by_id = {row["id"]: row for row in ranked}
    assert by_id["THESIS-L2.18"]["actionable"] is False
    assert by_id["THESIS-L3.5"]["actionable"] is True
    assert by_id["THESIS-L3.5"]["score"] > by_id["THESIS-L2.18"]["score"]

    plan = plan_from_direction(
        {"MODE": "AUTO", "FOCUS": "", "INTENT": "", "HINT": "", "BOUNDARY": ""},
        theorems=rows,
        findings=[],
        cluster_counts={},
    )
    assert plan["selected_frontier"] == "THESIS-L3.5"
    assert plan["frontier_actionable"] is True


def test_snapshot_policy_projection_is_fail_closed() -> None:
    with snapshot_fixture() as fixture:
        before = lifecycle_rows(fixture)
        logs: list[str] = []
        rc = snapshot_mod.run_snapshot(root=fixture.root, db=fixture.db, emit=logs.append)
        assert rc == 0, logs
        assert any(line.startswith("WROTE_EFFECTIVE_POLICY=") for line in logs)
        assert any(line.startswith("WROTE_PROGRESS_SNAPSHOT=") for line in logs)
        assert not any("EFFECTIVE_POLICY_WARN=" in line or "EFFECTIVE_POLICY_ERROR=" in line for line in logs)
        assert lifecycle_rows(fixture) == before
        fixture.kill.assert_not_called()


def test_snapshot_policy_failure_is_nonzero() -> None:
    with snapshot_fixture() as fixture:
        before = lifecycle_rows(fixture)
        logs: list[str] = []
        with patch.object(
            snapshot_mod._arch,
            "render_effective_policy",
            side_effect=RuntimeError("synthetic policy failure"),
        ):
            rc = snapshot_mod.run_snapshot(root=fixture.root, db=fixture.db, emit=logs.append)
        assert rc != 0
        assert any("EFFECTIVE_POLICY_ERROR=RuntimeError:synthetic policy failure" in line for line in logs)
        assert lifecycle_rows(fixture) == before
        fixture.kill.assert_not_called()


class GovernanceDetailTests(unittest.TestCase):
    """Private file fixtures only; no coordinator database or native process."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="governance-detail-")
        self.root = Path(self.temporary.name)
        self.plan = {
            "schema_version": "THAW_PLAN_V3", "apply_allowed": False,
            "candidate_frontier": {"task_ids": ["T"], "count": 1},
            "candidate_summary": {"final_candidate_count": 1},
            "cards": [{"task_id": "T", "evidence": "x" * 45000}],
            "candidate_semantic_reaudit": {
                "schema_version": "CANDIDATE_SEMANTIC_REAUDIT_V1",
                "audited_task_count": 1, "cards": {"T": {"mathematical_bearing": True}}},
        }

    def tearDown(self):
        self.temporary.cleanup()

    def summary(self):
        return operations_mod._compact_governance_summary(self.root, "THAW_PLAN.json", self.plan)

    def test_thaw_summary_preserves_frontier_and_all_detail(self):
        summary = self.summary()
        self.assertLess(len(json.dumps(summary, indent=2).encode()), 30000)
        self.assertEqual(summary["candidate_frontier"], self.plan["candidate_frontier"])
        self.assertEqual(summary["candidate_summary"], self.plan["candidate_summary"])
        self.assertNotIn("cards", summary)
        self.assertNotIn("cards", summary["candidate_semantic_reaudit"])
        self.assertEqual(operations_mod._thaw_plan_cards(self.root, summary), self.plan["cards"])
        path = self.root / summary["details"]["path"]
        detail = json.loads(path.read_bytes())
        self.assertEqual(detail["semantic_audit_cards"], self.plan["candidate_semantic_reaudit"]["cards"])
        self.assertFalse(path.stat().st_mode & stat.S_IWRITE)

    def test_state_summary_preserves_live_state_and_historical_count(self):
        state = {"schema_version": 3, "tasks": {"READY": 2}, "meta": {"mode": "THUNDER"},
                 "historical_run_metadata": {"normative": False, "count": 1,
                                             "entries": {"old-run": "x" * 45000}}}
        summary = operations_mod._compact_governance_summary(self.root, "STATE_EXPORT.json", state)
        self.assertEqual(summary["tasks"], state["tasks"])
        self.assertEqual(summary["meta"], state["meta"])
        self.assertEqual(summary["historical_run_metadata"], {"normative": False, "count": 1})
        detail = json.loads((self.root / summary["details"]["path"]).read_bytes())
        self.assertEqual(detail["historical_run_entries"], state["historical_run_metadata"]["entries"])
        self.assertLess(len(json.dumps(summary, indent=2).encode()), 30000)

    def test_state_externalizes_exact_40367_byte_receipt_without_relaxing_budget(self):
        key = "r122_main_performance_authority_v1"
        prefix, suffix = '{"receipt":"', '"}'
        receipt = prefix + "x" * (40367 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(len(receipt.encode("utf-8")), 40367)
        state = {"schema_version": 3, "tasks": {"READY": 2}, "meta": {key: receipt, "mode": "THUNDER"},
                 "historical_run_metadata": {"normative": False, "count": 0, "entries": {}}}
        summary = operations_mod._compact_governance_summary(self.root, "STATE_EXPORT.json", state)
        self.assertLess(len(json.dumps(summary, ensure_ascii=False, indent=2).encode("utf-8")), 30000)
        self.assertEqual(summary["meta"][key], {"details_field": "performance_authority_receipt"})
        self.assertEqual(summary["meta"]["mode"], "THUNDER")
        detail = json.loads((self.root / summary["details"]["path"]).read_bytes())
        self.assertEqual(detail["performance_authority_receipt"].encode("utf-8"), receipt.encode("utf-8"))
        self.assertEqual(state["meta"][key], receipt)
        oversized = dict(state, meta={**state["meta"], "current_fact": "y" * 31000})
        with self.assertRaisesRegex(ValueError, "SUMMARY_LIMIT"):
            operations_mod._compact_governance_summary(self.root, "STATE_EXPORT.json", oversized)

    def test_repeated_publication_does_not_rewrite_immutable_object(self):
        first = self.summary()
        path = self.root / first["details"]["path"]
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        second = self.summary()
        self.assertEqual(first, second)
        self.assertEqual(before, (path.read_bytes(), path.stat().st_mtime_ns))

    def test_reference_path_size_hash_and_extra_fields_fail_closed(self):
        summary = self.summary()
        cases = [
            {"path": "../outside.json"}, {"path": "docs/architecture/THAW_PLAN.json"},
            {"bytes": True}, {"bytes": -1}, {"bytes": (16 << 20) + 1},
            {"bytes": summary["details"]["bytes"] + 1},
            {"sha256": "f" * 64}, {"unexpected": True},
        ]
        for change in cases:
            with self.subTest(change=change):
                altered = dict(summary, details={**summary["details"], **change})
                with self.assertRaises((ValueError, OSError)):
                    operations_mod._thaw_plan_cards(self.root, altered)

    def test_changed_or_missing_cold_bytes_are_rejected(self):
        summary = self.summary()
        path = self.root / summary["details"]["path"]
        path.chmod(stat.S_IREAD | stat.S_IWRITE)
        path.write_bytes(b"{}\n")
        with self.assertRaises(ValueError):
            operations_mod._thaw_plan_cards(self.root, summary)
        path.unlink()
        with self.assertRaises(OSError):
            operations_mod._thaw_plan_cards(self.root, summary)

    def test_old_version_and_inline_card_forms_are_not_accepted(self):
        summary = self.summary()
        for altered in [dict(summary, schema_version="THAW_PLAN_V2"),
                        dict(summary, cards=self.plan["cards"])]:
            with self.subTest(schema=altered["schema_version"], inline="cards" in altered):
                with self.assertRaisesRegex(ValueError, "THAW_SCHEMA"):
                    operations_mod._thaw_plan_cards(self.root, altered)

    def test_valid_hash_does_not_hide_foreign_document_or_invalid_cards(self):
        summary = self.summary()
        variants = [
            {"schema_version": "STATE_EXPORT_DETAILS_V1", "cards": [], "semantic_audit_cards": {}},
            {"schema_version": "THAW_PLAN_DETAILS_V1", "cards": {}, "semantic_audit_cards": {}},
            {"schema_version": "THAW_PLAN_DETAILS_V1", "cards": [1], "semantic_audit_cards": {}},
        ]
        for detail in variants:
            raw = (json.dumps(detail, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
            digest = hashlib.sha256(raw).hexdigest()
            relative = "docs/history/governance-objects/thaw_plan-" + digest + ".json"
            (self.root / relative).write_bytes(raw)
            altered = dict(summary, details={"path": relative, "bytes": len(raw), "sha256": digest})
            with self.subTest(schema=detail["schema_version"], cards=type(detail["cards"]).__name__):
                with self.assertRaisesRegex(ValueError, "DETAIL_SHAPE"):
                    operations_mod._thaw_plan_cards(self.root, altered)


        for raw in [
            b'{"cards":[],"cards":[],"schema_version":"THAW_PLAN_DETAILS_V1","semantic_audit_cards":{}}\n',
            b'{"cards":[{"value":NaN}],"schema_version":"THAW_PLAN_DETAILS_V1","semantic_audit_cards":{}}\n',
        ]:
            digest = hashlib.sha256(raw).hexdigest()
            relative = "docs/history/governance-objects/thaw_plan-" + digest + ".json"
            (self.root / relative).write_bytes(raw)
            altered = dict(summary, details={"path": relative, "bytes": len(raw), "sha256": digest})
            with self.assertRaises(ValueError):
                operations_mod._thaw_plan_cards(self.root, altered)

    def test_oversize_current_summary_is_refused_before_any_publication(self):
        path = self.root / "docs/architecture/THAW_PLAN.json"
        path.parent.mkdir(parents=True)
        original = b'{"preserved":true}\n'
        path.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "SUMMARY_LIMIT"):
            operations_mod._compact_governance_summary(
                self.root, "THAW_PLAN.json", dict(self.plan, current_explanation="x" * 31000))
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.root / "docs/history/governance-objects").exists())

    def test_existing_conflicting_immutable_bytes_are_never_overwritten(self):
        detail = {"schema_version": "THAW_PLAN_DETAILS_V1", "cards": self.plan["cards"],
                  "semantic_audit_cards": self.plan["candidate_semantic_reaudit"]["cards"]}
        digest = hashlib.sha256((json.dumps(detail, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")).hexdigest()
        path = self.root / ("docs/history/governance-objects/thaw_plan-" + digest + ".json")
        path.parent.mkdir(parents=True)
        original = b'{"conflicting":true}\n'
        path.write_bytes(original)
        with self.assertRaisesRegex(Exception, "GOVERNANCE_SUMMARY:DETAIL_CHANGED"):
            self.summary()
        self.assertEqual(path.read_bytes(), original)


def main() -> int:
    test_external_slice_is_not_a_schedulable_frontier()
    test_snapshot_policy_projection_is_fail_closed()
    test_snapshot_policy_failure_is_nonzero()
    print("ARCHITECTURE POLICY AND SNAPSHOT REGRESSIONS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
