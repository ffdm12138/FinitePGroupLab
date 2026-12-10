"""Pure declaration/module boundary tests; never native proof evidence."""
import unittest
import basis_generation as g
from basis_inventory import BasisError

PI_ROOTS = [
    "FinitePGroups.FrontierR4.PGroupM1Subgroup.trivialH1EquivHom_H1π_apply",
    "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction.evaluationRestriction_H1π_apply",
    "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction.inflation_H1π",
    "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction.restrictionFixed_H1π_apply",
    "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction.restriction_H1π_apply",
]
BAD = ["", ".A", "A.", "A..b", "A.0", "A/π", "A\\\\π", "A:π", 'A."π"',
       "A.π;run_cmd", "A.π\nimport X", "A.π\r", "A.π\t", "A.π\x00",
       "A.π\u2028", "A.π\u202e", "A.π\u200b", "A.π\u0301", "A.λ", "A.«π»", "A."+chr(96)+"π", "A.π--x"]

class GenerationNameTests(unittest.TestCase):
    def test_five_original_names_keep_full_union_and_exact_codepoints(self):
        contract = {"declarations":["A.export"], "critical_declarations":PI_ROOTS}
        self.assertEqual(g.query_names(contract), sorted(["A.export", *PI_ROOTS]))
        self.assertEqual(g.names(["π.π"], declarations=True), ["π.π"])

    def test_module_default_stays_ascii_and_existing_apostrophe_stays_unchanged(self):
        self.assertEqual(g.names(["A.module'"]), ["A.module'"])
        for value in ["A.π", *BAD]:
            with self.subTest(value=value), self.assertRaises(BasisError):
                g.names([value])
        self.assertEqual(g.names(["A.decl'π"], declarations=True), ["A.decl'π"])

    def test_malformed_declarations_refused_without_normalization(self):
        for value in BAD:
            with self.subTest(value=value), self.assertRaises(BasisError):
                g.names([value], declarations=True)

    def test_query_duplicate_empty_type_guards_remain(self):
        for values in ([], ["A.π", "A.π"], ["A.π", 3], "A.π"):
            with self.subTest(values=values), self.assertRaises(BasisError):
                g.names(values, declarations=True)
        self.assertEqual(g.names([], allow_empty=True, declarations=True), [])

if __name__ == "__main__":
    unittest.main()
