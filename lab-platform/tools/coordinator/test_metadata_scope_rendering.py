"""Bounded source-shape and parser regressions; never native/DB evidence."""
from __future__ import annotations

from contextlib import ExitStack
import importlib
import json
from pathlib import Path
import re
import unittest
from unittest.mock import patch


TARGET = "FinitePGroups.FrontierR4.ScopeFixture"
FQN = TARGET + ".result"
RUNTIME_SCOPE = '(FPG.BoundedMetadata.scopeData.splitOn "\\n").toArray.map String.toName'


class MetadataScopeRenderingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guard = ExitStack()
        cls.addClassCleanup(cls.guard.close)
        for name in ("subprocess.Popen", "subprocess.run", "sqlite3.connect", "shutil.copyfile"):
            cls.guard.enter_context(patch(name, side_effect=AssertionError("PURE_RENDERER_TEST_NO_NATIVE_DB_OR_CLONE")))
        cls.metadata = importlib.import_module("bounded_metadata")
        cls.negative = importlib.import_module("certification_negative_inputs")
        cls.existing = importlib.import_module("test_bounded_metadata")
        codec_path = Path(cls.metadata.codec.__file__).with_name("bounded_inspector.lean")
        cls.shared = codec_path.read_text(encoding="utf-8-sig").replace("\r\n", "\n")

    def setUp(self):
        self.q = self.metadata.query(TARGET, [FQN])

    @staticmethod
    def scope(count, target=TARGET):
        return sorted(["Init", "Lean", target,
            *(f"ScopeFixture.M{i:05d}" for i in range(count - 3))])

    def render(self, scope, q=None):
        return self.metadata._render_source(query_value=self.q if q is None else q,
            scope_modules=scope, shared_template=self.shared,
            driver_template=self.metadata.DRIVER_TEMPLATE)

    def decode_scope(self, source):
        literals = re.findall(r"(?m)^def scopeData : String := (.+)$", source)
        self.assertEqual(len(literals), 1)
        return json.loads(literals[0]).split("\n")

    def run_existing(self, name):
        case = self.existing.BoundedMetadataTests(name)
        case.setUp()
        getattr(case, name)()

    def test_scope_4812_exact_roundtrip(self):
        scope = self.scope(4812)
        source = self.render(scope)
        self.assertEqual(self.decode_scope(source), scope)
        self.assertEqual(len(self.decode_scope(source)), 4812)

    def test_negative_2357_four_cases_share_one_exact_scope(self):
        scope = self.scope(2357, "Main")
        shared_path = Path(self.metadata.__file__).with_name("bounded_inspector.lean")
        def read_shared(path, **kwargs):
            self.assertEqual(Path(path), shared_path)
            self.assertEqual(kwargs, {"limit": self.metadata.inputs.MAX_SOURCE_BYTES, "retain": True})
            return self.shared.encode(), {}
        with patch.object(self.metadata.inputs, "read_file", side_effect=read_shared) as read:
            source = self.negative.render_source(query_value=self.negative.query(), scope_modules=scope)
        self.assertEqual(read.call_count, 1)
        self.assertEqual(self.decode_scope(source), scope)
        self.assertEqual(source.count(RUNTIME_SCOPE), 4)
        self.assertEqual(source.count("def scopeData : String :="), 1)
        self.assertIn(self.negative.FIXTURES, source)
        self.assertIn("open Lean Elab Command Meta\n", source)
        self.assertNotRegex(source, r"\bliftIO\b")
        self.assertEqual(source.count("_root_.liftM (m := IO) (n := Lean.Elab.Term.TermElabM)"
            " (Lean.mkModuleData env)"), 4)

    def test_scope_codegen_uses_constant_size_runtime_expression(self):
        source = self.render(self.scope(4812))
        driver = source.split("namespace FPG.BoundedMetadata", 1)[1]
        self.assertIn("let scope : Array Name := " + RUNTIME_SCOPE, driver)
        self.assertEqual(len(re.findall(r'"[^"\n]*"\.toName', driver)), len(self.q["fqns"]) + 1)
        self.assertNotIn("let scope : Array Name := #[", driver)
        self.assertNotIn("IO.FS", driver)

    def test_scope_rejects_duplicates_and_unsorted_values(self):
        scope = self.scope(6)
        for changed in (scope + [scope[-1]], list(reversed(scope))):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "EXACT_MODULE_SCOPE"):
                self.render(changed)

    def test_scope_rejects_newlines_and_nonmodule_tokens(self):
        for token in ("Bad\nModule", "Bad\rModule", 'Bad"Module', "Bad;Module", "Bad..Module"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "EXACT_MODULE_SCOPE"):
                self.render(sorted([*self.scope(3), token]))

    def test_scope_requires_init_lean_and_target(self):
        for absent in ("Init", "Lean", TARGET):
            scope = [name for name in self.scope(3) if name != absent]
            reason = "TARGET_MODULE_SCOPE" if absent == TARGET else "IMPLICIT_INIT_AND_READER_SCOPE"
            with self.subTest(absent=absent), self.assertRaisesRegex(ValueError, reason):
                self.render(scope)

    def test_scope_module_cap_is_not_raised(self):
        self.assertEqual(self.metadata.inputs.MAX_MODULES, 12000)
        with self.assertRaisesRegex(ValueError, "EXACT_MODULE_SCOPE"):
            self.render(self.scope(12001))

    def test_export_array_remains_limited_to_32(self):
        names = [TARGET + f".r{i:02d}" for i in range(32)]
        q = self.metadata.query(TARGET, names)
        source = self.render(self.scope(3), q=q)
        expected = "#[" + ", ".join(json.dumps(name) + ".toName" for name in names) + "]"
        self.assertIn("let exports : Array Name := " + expected, source)
        with self.assertRaisesRegex(ValueError, "EXACT_TARGET_FQNS"):
            self.metadata.query(TARGET, names + [TARGET + ".r32"])

    def test_all_caps_and_print_recursion_options_are_unchanged(self):
        self.assertEqual(self.metadata.CAPS, {
            "max_declarations": 100000, "max_expression_nodes": 500000,
            "max_total_expression_nodes": 16000000, "max_type_nodes": 200000,
            "max_type_depth": 512, "max_record_bytes": 4194304, "max_batch_bytes": 67108864,
            "max_dependencies": 10000, "max_total_dependencies": 2000000,
            "pp_steps": 100000, "recursion_depth": 2048})
        source = self.render(self.scope(3))
        self.assertIn("set_option maxRecDepth 2048", source)
        self.assertIn("set_option pp.maxSteps 100000", source)
        self.assertIn("set_option pp.all false", source)
        self.assertNotIn("set_option pp.all true", source)

    def test_query_digest_wire_and_assurance_are_unchanged(self):
        source = self.render(self.scope(3))
        self.assertIn('let querySha : String := "' + self.metadata.codec.digest(self.q) + '"', source)
        self.assertIn(self.metadata.WIRE_SCHEMA, source)
        self.assertIn(self.metadata.ASSURANCE, source)
        self.assertIn('("type_display_authoritative", toJson false)', source)
        self.run_existing("test_complete_dag_and_recursive_inductive_edges_are_observed_not_certified")

    def test_render_is_deterministic_and_fully_expanded(self):
        scope = self.scope(2357)
        source = self.render(scope)
        self.assertEqual(source, self.render(scope))
        self.assertIsNone(re.search(r"__[A-Z_]+__", source))
        self.assertLessEqual(len(source.encode()), self.metadata.inputs.MAX_SOURCE_BYTES)

    def test_shared_parser_still_rejects_sorry_axiom(self):
        self.run_existing("test_sorry_axiom_is_refused_in_transitive_body")

    def test_shared_parser_still_rejects_custom_axiom(self):
        self.run_existing("test_custom_axiom_is_refused")

    def test_shared_parser_still_rejects_incomplete_batch(self):
        self.run_existing("test_missing_footer_refuses")

    def test_shared_parser_still_rejects_omitted_parent(self):
        self.run_existing("test_omitted_transitive_parent_is_refused")


if __name__ == "__main__":
    unittest.main()
