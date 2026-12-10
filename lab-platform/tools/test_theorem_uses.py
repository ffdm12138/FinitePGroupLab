"""Read-only theorem candidate-use navigator tests; do not invoke Lean."""
from pathlib import Path
import tempfile
import unittest

from theorem_uses import LookupError, find_uses


class TheoremUsesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "FinitePGroups" / "Test").mkdir(parents=True)
        self.definition = self.root / "FinitePGroups" / "Test" / "Source.lean"
        self.consumer = self.root / "FinitePGroups" / "Test" / "Consumer.lean"
        self.definition.write_text(
            "namespace FinitePGroups.Test\n"
            "theorem target : True := True.intro\n"
            "end FinitePGroups.Test\n",
            encoding="utf-8",
        )
        self.consumer.write_text(
            "import FinitePGroups.Test.Source\n"
            "namespace FinitePGroups.Test\n"
            "-- target\n"
            "/- target /- target -/ target -/\n"
            'def note : String := "target"\n'
            "theorem first : True := by exact target\n"
            "theorem second : True := by exact FinitePGroups.Test.target\n"
            "theorem unrelated : True := by exact targetExtra\n"
            "end FinitePGroups.Test\n",
            encoding="utf-8",
        )

    def test_declaration_and_two_lexical_uses(self):
        output = find_uses(self.root, "FinitePGroups.Test.target", limit=10)
        self.assertEqual(output["total_matches"], 3)
        self.assertEqual(
            {x["kind"] for x in output["results"]},
            {"DECLARATION_CANDIDATE", "QUALIFIED_LEXICAL_REFERENCE",
             "UNQUALIFIED_LEXICAL_CANDIDATE"},
        )
        self.assertTrue(output["read_only"])
        self.assertTrue(output["requires_lean_lsp_or_kernel_for_actual_uses"])
        self.assertEqual(output["unreadable_paths"], [])

    def test_nested_comments_strings_and_partial_names_are_excluded(self):
        output = find_uses(self.root, "FinitePGroups.Test.target", limit=10)
        lines = [x["line"] for x in output["results"]
                 if x["file"].endswith("Consumer.lean")]
        self.assertEqual(lines, [6, 7])

    def test_limit_preserves_total_and_sha(self):
        output = find_uses(self.root, "FinitePGroups.Test.target", limit=1)
        self.assertEqual(output["returned"], 1)
        self.assertEqual(output["total_matches"], 3)
        self.assertEqual(len(output["results"][0]["source_sha256"]), 64)

    def test_bad_inputs_fail_closed(self):
        for name in ("target", "Fin..target", "../../target", ""):
            with self.subTest(name=name), self.assertRaises(LookupError):
                find_uses(self.root, name)
        with self.assertRaises(LookupError):
            find_uses(self.root, "FinitePGroups.Test.target", limit=0)

    def test_source_tree_missing_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(LookupError, "PROJECT_LEAN_TREE_MISSING"):
                find_uses(Path(tmp), "FinitePGroups.Test.target")


if __name__ == "__main__":
    unittest.main()
