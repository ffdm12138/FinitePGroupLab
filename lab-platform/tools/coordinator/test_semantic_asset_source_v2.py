"""Narrow source identity checks. The positive cases use frozen real repository materials."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lineage_evidence as L

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "work/session"
U3 = BASE / "R14-20261210/observe-cyclic-outer-dual-u3-semantic-compact-lossless-v2"
OLD = BASE / "R14-20261202/observe-signed-factor-nonzero-r152-a1-semantic-compact-v1"
U1 = BASE / "R14-20261209/observe-cyclic-outer-dual-u1-semantic-compact-v1"


def obj(p):
    return json.loads(p.read_bytes())


def case(d):
    p = obj(d / "preparation.json")
    return p, obj(ROOT / p["binding"]["query"]["path"]), sorted(obj(ROOT / p["binding"]["basis"]["path"])["modules"])


class ExactExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.u, cls.v, cls.bad_old = map(case, (U3, OLD, U1))

    def check(self, triple):
        return L._require_compact_executed_source(ROOT, *triple)

    def reject(self, triple, error):
        with self.assertRaisesRegex(ValueError, error):
            self.check(triple)

    def modified(self, triple, field, value):
        x = copy.deepcopy(triple)
        x[0][field] = value
        return x

    def compare_false(self, triple, raw):
        # Simulate corruption even after a successful pin read; the final comparison is mandatory.
        with patch.object(L.io, "read_ref", return_value=raw):
            self.reject(triple, "EXACT_EXECUTED_COMPANION_SOURCE")

    def raw(self, triple):
        return (ROOT / triple[0]["source"]["path"]).read_bytes()

    def test01_signed_u3(self):
        self.assertEqual(self.u[0]["source"]["sha256"], "8a8ef097e34d0328bc433a01f587cd272223a9b3904d384b97afd722cf7c1830")
        self.assertIsNone(self.check(self.u))

    def test02_signed_good_v1_unchanged(self):
        self.assertTrue(obj(OLD / "result.json")["native_observation_qualified"])
        with patch.object(L.capsule, "_lossless_v2_owner", side_effect=AssertionError("must not enter V2")):
            self.assertIsNone(self.check(self.v))

    def test03_no_fallback(self):
        with patch.object(L.capsule, "_lossless_v2_owner", side_effect=ValueError("missing owner")):
            self.reject(self.u, "missing owner")

    def test04_u3_with_v1_schema(self):
        self.reject(self.modified(self.u,"schema",self.v[0]["schema"]), "EXPLICIT_QUERY_PACKAGE_VERSION")

    def test05_old_with_u3_schema(self):
        self.reject(self.modified(self.v,"schema",self.u[0]["schema"]), "EXPLICIT_QUERY_PACKAGE_VERSION")

    def test06_unknown_schema(self):
        self.reject(self.modified(self.v,"schema","unknown"), "EXPLICIT_QUERY_PACKAGE_VERSION")

    def test07_different_producer_binding(self):
        x=copy.deepcopy(self.u);x[0]["binding"]["producer"]["sha256"]="1"*64
        self.reject(x, "EXACT_EXECUTED_COMPANION_SOURCE")

    def test08_different_query_directory(self):
        x=copy.deepcopy(self.u);x[0]["binding"]["query"]["path"]=self.v[0]["binding"]["query"]["path"]
        self.reject(x, "LOSSLESS_EXPLICIT_NATIVE_OPT_IN")

    def test09_different_source_directory(self):
        self.reject(self.modified(self.u,"source",self.bad_old[0]["source"]), "LOSSLESS_EXPLICIT_NATIVE_OPT_IN")

    def test10_same_query_legacy_bytes_not_u3(self):
        self.compare_false(self.u,self.raw(self.bad_old))

    def test11_same_query_u3_bytes_not_v1(self):
        self.compare_false(self.bad_old,self.raw(self.u))

    def test12_single_byte_tamper(self):
        x=bytearray(self.raw(self.u));x[-2]^=1;self.compare_false(self.u,bytes(x))

    def test13_truncated(self):
        self.compare_false(self.u,self.raw(self.u)[:-1])

    def test14_appended(self):
        self.compare_false(self.v,self.raw(self.v)+b"\n")

    def test15_wrong_hash_real_reader(self):
        x=copy.deepcopy(self.u);x[0]["source"]["sha256"]="f"*64
        with self.assertRaises(ValueError):
            self.check(x)


if __name__ == "__main__":
    unittest.main(verbosity=2)
