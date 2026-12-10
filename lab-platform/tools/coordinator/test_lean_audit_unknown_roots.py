"""Focused regression tests: unknown dependency roots must never be clean.

No filesystem mutations, Lean invocation, registry edits, or completion-gate
changes are required. These tests exercise the existing static trace function.
"""
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))

import lean_audit


class UnknownDependencyRootTests(unittest.TestCase):
    def make_index(self, *names):
        index = lean_audit.LeanEnvironmentIndex(ROOT)
        index._indexed = True  # Test is in-memory; don't create disk caches.
        for name in names:
            module, _, short = name.rpartition(".")
            relative = module.replace(".", "/") + ".lean"
            declaration = lean_audit.LeanDeclaration(
                name=name, short_name=short, kind="theorem", file_path=relative,
                module=module, line_number=1, universes="", binders=[],
                target_type="True", body="by trivial", raw_signature=": True")
            index.decls[name] = declaration
            index.short_to_decls.setdefault(short, []).append(declaration)
            index.import_closure[relative] = {module}
        return index

    def test_known_root_retains_static_success(self):
        index = self.make_index("Audit.good")
        clean, issues, visited = lean_audit.trace_lean_declaration_dependencies("Audit.good", index=index)
        self.assertTrue(clean)
        self.assertEqual(issues, [])
        self.assertEqual(visited, {"Audit.good"})

    def test_unknown_root_fails_closed(self):
        index = self.make_index("Audit.good")
        clean, issues, visited = lean_audit.trace_lean_declaration_dependencies("Audit.missing", index=index)
        self.assertFalse(clean)
        self.assertIn("unresolved_declaration_root:Audit.missing", issues)
        self.assertEqual(visited, set())

    def test_empty_root_set_fails_closed(self):
        for query in ("", " ; ", []):
            with self.subTest(query=query):
                clean, issues, visited = lean_audit.trace_lean_declaration_dependencies(query, index=self.make_index())
                self.assertFalse(clean)
                self.assertIn("empty_declaration_root_set", issues)
                self.assertEqual(visited, set())

    def test_mixed_known_unknown_set_cannot_pass(self):
        clean, issues, visited = lean_audit.trace_lean_declaration_dependencies(
            "Audit.good; Audit.missing", index=self.make_index("Audit.good"))
        self.assertFalse(clean)
        self.assertIn("unresolved_declaration_root:Audit.missing", issues)
        self.assertEqual(visited, {"Audit.good"})

    def test_ambiguous_short_name_fails_closed(self):
        clean, issues, visited = lean_audit.trace_lean_declaration_dependencies(
            "result", index=self.make_index("First.result", "Second.result"))
        self.assertFalse(clean)
        self.assertIn("unresolved_declaration_root:result", issues)
        self.assertEqual(visited, set())


if __name__ == "__main__":
    unittest.main()
