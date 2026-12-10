"""Focused positive/negative tests; uses temporary files and never invokes Lean."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import check_docs as docs
import normalize_generated_docs as normalize


class DocumentationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.patch_docs = patch.object(docs, "ROOT", self.root)
        self.patch_normalize = patch.object(normalize, "ROOT", self.root)
        self.patch_docs.start()
        self.patch_normalize.start()

    def tearDown(self) -> None:
        self.patch_normalize.stop()
        self.patch_docs.stop()
        self.temp.cleanup()

    def file(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def current(self, router: str, contract: str = "> CURRENT_CANONICAL_ENTRY=R12.12\n") -> list[str]:
        self.file("CURRENT_CANONICAL_ENTRY.md", contract)
        self.file("README.md", router)
        failures: list[str] = []
        docs.check_current_entrypoints(failures, files=(Path("README.md"),))
        return failures

    def test_single_current_entrypoint_is_accepted(self) -> None:
        self.assertEqual(
            self.current("# Root\n\n> CURRENT_CANONICAL_ENTRY=R12.12\nCurrent intent.\n"),
            [],
        )

        self.assertEqual(self.current("> CURRENT_CANONICAL_ENTRY=R15\n",
                                      "> CURRENT_CANONICAL_ENTRY=R15\n"), [])
        duplicate = self.current("> CURRENT_CANONICAL_ENTRY=R15\n" * 2,
                                 "> CURRENT_CANONICAL_ENTRY=R15\n")
        self.assertTrue(any(s.startswith("CURRENT_ENTRYPOINT_DRIFT:") for s in duplicate))

        agents = self.file("AGENTS.md", "# Sole authority\n")
        claude = self.file("CLAUDE.md", "> CURRENT_CANONICAL_ENTRY=R15\n[AGENTS.md](AGENTS.md)\n")
        failures = []
        docs.check_agent_entry_router(agents, claude, failures)
        self.assertEqual(failures, [])
        for text in ("# Missing pointer\n", "[wrong](other.md)\n",
                     "[a](AGENTS.md) [duplicate](AGENTS.md)\n",
                     "[a](AGENTS.md)\n" + "copied policy\n" * 21,
                     agents.read_text(encoding="utf-8")):
            claude.write_text(text, encoding="utf-8")
            failures = []
            docs.check_agent_entry_router(agents, claude, failures)
            with self.subTest(router=text):
                self.assertTrue(failures)

    def test_missing_current_marker_fails_closed(self) -> None:
        failures = self.current("# Root\nOld text only.\n")
        self.assertTrue(any(s.startswith("CURRENT_ENTRYPOINT_DRIFT:") for s in failures))

    def test_duplicate_current_markers_are_rejected(self) -> None:
        failures = self.current(
            "> CURRENT_CANONICAL_ENTRY=R12.12\n"
            "> CURRENT_CANONICAL_ENTRY=R12.12\n"
        )
        self.assertTrue(any(s.startswith("CURRENT_ENTRYPOINT_DRIFT:") for s in failures))

    def test_old_latest_launch_banner_is_rejected(self) -> None:
        failures = self.current(
            "> CURRENT_CANONICAL_ENTRY=R12.12\n"
            "> **最新 R12.11 唯一启动**：历史 READY1 旧任务\n"
        )
        self.assertTrue(any(s.startswith("STALE_LAUNCH_BANNER:") for s in failures))

    def test_wrong_version_and_absent_canonical_spec_fail(self) -> None:
        failures = self.current("> CURRENT_CANONICAL_ENTRY=R12.11\n")
        self.assertTrue(any(s.startswith("CURRENT_ENTRYPOINT_DRIFT:") for s in failures))
        (self.root / "CURRENT_CANONICAL_ENTRY.md").unlink()
        failures = []
        docs.check_current_entrypoints(failures, files=(Path("README.md"),))
        self.assertTrue(any(s.startswith("CURRENT_EXECUTION_SPEC_MISSING:") for s in failures))

    def test_current_goal_pointer_rejects_wrong_hash(self) -> None:
        import hashlib
        goal = self.file("THUNDER_GOAL_6PRO_REUSABLE.md", "actual goal")
        digest = hashlib.sha256(goal.read_bytes()).hexdigest()
        self.file("CURRENT_CANONICAL_ENTRY.md", f"CURRENT_GOAL_FILE=THUNDER_GOAL_6PRO_REUSABLE.md\nGOAL_SHA256={digest}\n")
        failures: list[str] = []
        docs.check_goal_pointer(failures)
        self.assertEqual(failures, [])
        goal.write_text("changed goal", encoding="utf-8")
        docs.check_goal_pointer(failures)
        self.assertIn("CURRENT_GOAL_POINTER_SHA_MISMATCH", failures)

    def test_current_goal_pointer_rejects_multiple_targets(self) -> None:
        self.file("CURRENT_CANONICAL_ENTRY.md", "CURRENT_GOAL_FILE=old.md\nCURRENT_GOAL_FILE=THUNDER_GOAL_6PRO_REUSABLE.md\n")
        failures: list[str] = []
        docs.check_goal_pointer(failures)
        self.assertIn("CURRENT_GOAL_POINTER_INVALID", failures)

    def test_catalog_unknown_document_is_unclassified(self) -> None:
        self.assertIsNone(docs.classify_document("docs/new.md", {"files": {}, "directories": {}}))

    def test_catalog_exact_override(self) -> None:
        catalog = {"files": {"docs/history/README.md": "router"}, "directories": {"docs/history/": "history"}}
        self.assertEqual(docs.classify_document("docs/history/README.md", catalog), "router")

    def test_catalog_longest_directory(self) -> None:
        catalog = {"files": {}, "directories": {"docs/": "reference", "docs/history/": "history"}}
        self.assertEqual(docs.classify_document("docs/history/old.md", catalog), "history")

    def test_existing_percent_encoded_link(self) -> None:
        self.file("docs/a b.md", "# Target\n")
        source = self.file("docs/index.md", "[target](a%20b.md#target)\n")
        failures: list[str] = []
        docs.check_local_links(source, failures)
        self.assertEqual(failures, [])

    def test_existing_angle_delimited_link(self) -> None:
        self.file("docs/a b.md", "# Target\n")
        source = self.file("docs/index.md", "[target](<a b.md>)\n")
        failures: list[str] = []
        docs.check_local_links(source, failures)
        self.assertEqual(failures, [])

    def test_broken_link_is_reported(self) -> None:
        source = self.file("docs/index.md", "[broken](absent.md)\n")
        failures: list[str] = []
        docs.check_local_links(source, failures)
        self.assertTrue(any(item.startswith("BROKEN_LINK:") for item in failures))

    def test_escape_link_is_reported(self) -> None:
        source = self.file("docs/index.md", "[outside](../../outside.md)\n")
        failures: list[str] = []
        docs.check_local_links(source, failures)
        self.assertTrue(any(item.startswith("LINK_ESCAPES_ROOT:") for item in failures))

    def test_examples_and_external_links_are_not_local_files(self) -> None:
        source = self.file("docs/index.md", "[web](https://example.org/)\n```md\n[example](absent.md)\n```\n")
        failures: list[str] = []
        docs.check_local_links(source, failures)
        self.assertEqual(failures, [])

    def test_fence_length_is_respected(self) -> None:
        text = "before\n````md\n```\n[example](missing)\n````\nafter\n"
        self.assertEqual(docs.without_fences(text), "before\nafter")

    def test_valid_projection(self) -> None:
        source = self.file("docs/view.md", "intro\n<!-- GENERATED: A -->\na\n<!-- /GENERATED: A -->\n\n<!-- GENERATED: B -->b<!-- /GENERATED: B -->\n")
        failures: list[str] = []
        docs.check_projection_only(source, failures)
        self.assertEqual(failures, [])

    def test_projection_manual_gap_is_rejected(self) -> None:
        source = self.file("docs/view.md", "<!-- GENERATED: A -->a<!-- /GENERATED: A -->\nmanual\n<!-- GENERATED: B -->b<!-- /GENERATED: B -->\n")
        failures: list[str] = []
        docs.check_projection_only(source, failures)
        self.assertTrue(any(item.startswith("MANUAL_TEXT_BETWEEN_GENERATED_BLOCKS:") for item in failures))

    def test_projection_manual_tail_is_rejected(self) -> None:
        source = self.file("docs/view.md", "<!-- GENERATED: A -->a<!-- /GENERATED: A -->\nmanual\n")
        failures: list[str] = []
        docs.check_projection_only(source, failures)
        self.assertTrue(any(item.startswith("MANUAL_TAIL_AFTER_GENERATED_BLOCK:") for item in failures))

    def test_projection_duplicate_or_unmatched_markers_are_rejected(self) -> None:
        source = self.file("docs/view.md", "<!-- GENERATED: A -->a<!-- /GENERATED: A -->\n<!-- GENERATED: A -->b<!-- /GENERATED: A -->\n")
        failures: list[str] = []
        docs.check_projection_only(source, failures)
        self.assertTrue(any(item.startswith("MALFORMED_GENERATED_BLOCKS:") for item in failures))

    def plan(self, status: str, excluded: str = "", milestone: str = "- [x] Done") -> str:
        return f"# Plan\nStatus: {status}\n\n" + "\n".join(
            f"## {section}\n{milestone if section == 'Milestones' else 'Recorded detail.'}\n"
            for section in docs.PLAN_SECTIONS if section != excluded
        )

    def test_complete_plan_contract(self) -> None:
        source = self.file("docs/plan.md", self.plan("COMPLETE"))
        failures: list[str] = []
        docs.check_plan(source, "COMPLETE", failures)
        self.assertEqual(failures, [])

    def test_plan_missing_resume_context_is_rejected(self) -> None:
        source = self.file("docs/plan.md", self.plan("ACTIVE", excluded="Context"))
        failures: list[str] = []
        docs.check_plan(source, "ACTIVE", failures)
        self.assertTrue(any(item.endswith(":Context") for item in failures))

    def test_completed_plan_cannot_hide_unfinished_milestone(self) -> None:
        source = self.file("docs/plan.md", self.plan("COMPLETE", milestone="- [ ] Pending"))
        failures: list[str] = []
        docs.check_plan(source, "COMPLETE", failures)
        self.assertTrue(any(item.startswith("COMPLETED_PLAN_UNFINISHED_MILESTONE:") for item in failures))

    def test_active_plan_may_have_remaining_work(self) -> None:
        source = self.file("docs/plan.md", self.plan("ACTIVE", milestone="- [ ] Pending"))
        failures: list[str] = []
        docs.check_plan(source, "ACTIVE", failures)
        self.assertEqual(failures, [])

    def test_retired_operational_contract_is_rejected(self) -> None:
        for text in ("cap 50", "target 40", "GREEN=2", "冲突以 jsonl 为准"):
            with self.subTest(text=text):
                source = self.file("docs/contract.md", text)
                failures: list[str] = []
                docs.check_retired_operational_text(source, failures)
                self.assertTrue(any(item.startswith("RETIRED_OPERATIONAL_CONTRACT:") for item in failures))

    def test_current_policy_pointer_is_accepted(self) -> None:
        source = self.file("docs/contract.md", "Capacity comes from config/coordinator.toml; p > 3.")
        failures: list[str] = []
        docs.check_retired_operational_text(source, failures)
        self.assertEqual(failures, [])

    def test_live_capacity_copy_not_mathematical_constants(self) -> None:
        self.assertIsNotNone(docs.LIVE_ASSIGNMENT_RE.search("MAX_ACTIVE_WORKERS = 12"))
        self.assertIsNone(docs.LIVE_ASSIGNMENT_RE.search("p > 3; nilpotency class <= 2"))

    def test_normalizer_preserves_generated_crlf_bytes(self) -> None:
        block = b"<!-- GENERATED: A -->\r\nvalue\r\n<!-- /GENERATED: A -->"
        original = b"old intro\r\n" + block + b"\r\nmanual tail\r\n"
        replacement = normalize.normalized_bytes(original, "new intro\n")
        self.assertEqual(normalize.BLOCK_RE.search(replacement)[0], block)

    def test_normalizer_rejects_missing_or_mismatched_markers(self) -> None:
        for original in (b"no block", b"<!-- GENERATED: A -->x<!-- /GENERATED: B -->"):
            with self.subTest(original=original), self.assertRaises(ValueError):
                normalize.normalized_bytes(original, "intro\n")

    def test_normalizer_default_does_not_write_or_archive(self) -> None:
        original = b"old\n<!-- GENERATED: A -->x<!-- /GENERATED: A -->\ntail\n"
        path = self.file("docs/STATUS.md", "")
        path.write_bytes(original)
        changed, archive = normalize.normalize("docs/STATUS.md")
        self.assertTrue(changed)
        self.assertIsNone(archive)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.root / "docs/history").exists())

    def test_normalizer_archives_original_and_is_idempotent(self) -> None:
        original = b"old\r\n<!-- GENERATED: A -->x<!-- /GENERATED: A -->\r\ntail\r\n"
        path = self.file("docs/STATUS.md", "")
        path.write_bytes(original)
        changed, archive = normalize.normalize("docs/STATUS.md", write=True)
        self.assertTrue(changed)
        self.assertIsNotNone(archive)
        self.assertEqual(archive.read_bytes(), original)
        self.assertEqual(normalize.normalize("docs/STATUS.md", write=True), (False, None))


if __name__ == "__main__":
    unittest.main()
