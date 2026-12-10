"""Synthetic source/loader role fixtures; no DB, native or qualification."""
import unittest
from pathlib import Path
from unittest.mock import patch
import basis_replay as r
import basis_generation as g
from basis_inventory import BasisError

NAME = "FinitePGroups.FrontierR4.PGroupM1Subgroup.trivialH1EquivHom_H1π_apply"

class ReplayNameBoundaryTests(unittest.TestCase):
    def load(self, contract):
        with patch.object(r, "read_json", return_value={"assets":[contract]}), \
             patch.object(r, "inventory", return_value={"modules":{"A":{}}}), \
             patch.object(r, "read_rows", return_value={}), \
             patch.object(r, "asset_snapshot", return_value={"synthetic":True}):
            return r.load_asset(Path("."), "fixture")

    def test_loader_separates_formal_declaration_and_module(self):
        contract={"asset_id":"fixture","modules":["A"],"declarations":[NAME]}
        self.assertEqual(self.load(contract)["contract"], contract)
        for contract in (dict(contract, modules=["A.π"]),
                         dict(contract, declarations=['A.π";import X']),
                         dict(contract, declarations=["A.π","A.π"])):
            with self.assertRaises(BasisError):
                self.load(contract)

    def test_legacy_renderer_emits_literal_utf8_lean_name(self):
        source=r.inspection_source_for_contract({"modules":["A"],"declarations":[NAME]}, ["A"])
        self.assertIn('"'+NAME+'".toName', source)
        self.assertNotIn("\\u03c0", source)
        self.assertTrue(source.startswith("import A\n"))
        self.assertEqual(source.encode("utf-8").decode("utf-8"), source)

    def test_generation_renderer_preserves_all_formal_and_critical_names(self):
        contract={"modules":["A"],"declarations":["A.export"],"critical_declarations":[NAME],"artifact_generation":{}}
        # Descriptor provider is explicitly synthetic; only the actual source-rendering branch is tested.
        with patch.object(g, "descriptor", return_value={}):
            source=r.inspection_source_for_contract(contract, ["A"])
        self.assertIn('"A.export".toName',source)
        self.assertIn('"'+NAME+'".toName',source)
        self.assertNotIn("\\u03c0",source)

    def test_direct_renderer_rejects_wrong_role_or_injected_source(self):
        for modules, declarations, scope in ((["A.π"],[NAME],["A"]),
                (["A"],['A.π";run_cmd'],["A"]),(["A"],[NAME],["A\nimport X"]),
                (["A"],["A/π"],["A"]),(["A"],[NAME],["A.π"])):
            with self.subTest(modules=modules, declarations=declarations, scope=scope), self.assertRaises(BasisError):
                r.inspection_source_for_contract({"modules":modules,"declarations":declarations},scope)

if __name__ == "__main__":
    unittest.main()
