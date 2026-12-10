"""Regression checks for the one signed explicit Mathlib header used by a paid leaf."""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import scoped_parent_setup_r12 as parent


def subject(seed, **changes):
    fields = dict(module=seed["target"], digest=seed["digest"], b1=seed["b1"],
                  parent_module=seed["parent"], parent_build=seed["parent_build"],
                  target=seed["target"].replace(".", "/") + ".lean")
    return SimpleNamespace(**(fields | changes))


class PinnedExplicitImportTests(unittest.TestCase):
    def setUp(self):
        self.reader = parent._mathlib_import_reader()
        self.seed = self.reader.SEED
        self.spec = subject(self.seed)
        self.assertTrue(parent._qualified_external(self.spec))
        self.paths = [["a.olean","a.olean.server","a.olean.private"], ["a.ir.sig","a.ir"]]

    def test_all_subject_coordinates_must_match(self):
        self.assertTrue(self.reader.supported(self.spec))
        for name in ("module","digest","b1","parent_module","parent_build"):
            with self.subTest(name=name):
                self.assertFalse(self.reader.supported(subject(self.seed, **{name:"other"})))

    def test_exact_header_and_existing_first_parent(self):
        existing = self.seed["parent"]
        external = self.seed["external"]
        root = Path.cwd()
        def read(header, spec):
            with patch.object(parent.leaf, "file_bytes",return_value=(header.encode(), {"sha256":spec.digest})):
                return parent._source_header(root,spec)
        self.assertTrue(read(f"import {existing}\nimport {external}\n",self.spec))
        for names in ([external,existing],[existing,external,external],[existing,"Mathlib"],[existing,external,"Other.X"],
                      [existing,"FinitePGroups.FrontierR4.OmegaMho"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                read("".join("import "+n+"\n" for n in names), self.spec)
        older = subject(self.seed,digest="a"*64)
        self.assertTrue(read("import "+existing+"\n",older))
        with self.assertRaises(ValueError):
            read("import "+existing+"\nimport "+external+"\n",older)

    def test_five_facets_match_original_names_order_and_no_alias(self):
        n = self.seed["external"]
        self.reader.validate_table({n:self.paths}, self.paths)
        for value in ({}, {n:self.paths[::-1]}, {n:[self.paths[0][:-1],self.paths[1]]},
                      {n:self.paths, "Other.Module":[[self.paths[0][0]]]},
                      {n:self.paths, n.lower():[["foreign.olean"]]},
                      {n:[["elsewhere.olean",*self.paths[0][1:]],self.paths[1]]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.reader.validate_table(value, self.paths)

    def test_reject_unaccepted_subject_and_wrong_pinned_checkout_before_io(self):
        par=dict(module=self.seed["parent"],build_id=self.seed["parent_build"])
        with self.assertRaisesRegex(ValueError,"SUBJECT_OR_PARENT"):
            self.reader.verify(Path.cwd(),subject(self.seed,b1="other"),par,{"mathlib":self.seed["pin"]})
        with self.assertRaisesRegex(ValueError,"SUBJECT_OR_PARENT"):
            self.reader.verify(Path.cwd(),self.spec,par | {"module":"Other.X"},{"mathlib":self.seed["pin"]})
        with self.assertRaisesRegex(ValueError,"LOCKED_REVISION"):
            self.reader.verify(Path.cwd(),self.spec,par,{"mathlib":"a"*40})

    def test_reject_local_and_other_package_shadows(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            revisions=dict(mathlib=self.seed["pin"],other="a"*40)
            self.reader.reject_shadow(root,revisions)
            for package in (root,root/".lake/packages/other"):
                for name in ("Mathlib/LinearAlgebra/Dual/Lemmas.lean",
                             ".lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.olean.private"):
                    f=package/name
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_bytes(b"test shadow")
                    with self.assertRaisesRegex(ValueError,"IMPORT_SHADOW"):
                        self.reader.reject_shadow(root,revisions)
                    f.unlink()

    def test_registry_requires_an_object_with_an_asset_id_on_every_noncomment_line(self):
        valid = b'{"asset_id":"A"}'
        self.assertEqual(self.reader.registry_rows(b"# registry\n" + valid), [{"asset_id":"A"}])
        for bad in (b"null", b"[]", b"false",b'{}',b'{"asset_id":null}',b'{"asset_id":""}'):
            for raw in (bad, valid + b"\n" + bad):
                with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "MALFORMED_REGISTRY_ROW"):
                    self.reader.registry_rows(raw)

    def test_shape_errors_surface_as_normal_broker_refusals(self):
        for exc in (KeyError("field"), TypeError("shape"), AttributeError("shape"), IndexError("array")):
            def fail(): raise exc
            with self.subTest(exc=exc), self.assertRaisesRegex(ValueError, "MALFORMED_EVIDENCE"):
                parent._read_external_evidence(fail)

    def test_expected_proof_keeps_positive_and_current_facets_distinct(self):
        binding=self.reader.proof()
        self.assertEqual(binding["historical_certificate"], self.seed["refs"]["acceptance"])
        self.assertEqual(binding["registered_environment"],self.seed["refs"]["environment"])
        self.assertEqual([r["path"].split("/")[-1] for r in binding["current_ir"]],["Lemmas.ir.sig","Lemmas.ir"])


if __name__ == "__main__":
    unittest.main()
