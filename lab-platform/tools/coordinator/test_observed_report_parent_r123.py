"""Bounded checks of the original public proposal, including its final independent traversal."""
from contextlib import ExitStack
import os
import unittest
from unittest.mock import patch

import basis_portfolio as portfolio
from basis_inventory import BasisError, canonical_hash
import theorem_tree_lineage as lineage
import test_scoped_same_snapshot_l4_r12 as fixtures


@unittest.skipUnless(os.name == "nt", "requires a live native NTFS read scope")
class ObservedParentTests(unittest.TestCase):
    target = "R12-P02-PRIME-CHARACTER-SHEAR-AND-TRACKED-BINARY"
    edges = {"critical":[], "general":[], "m1":[], "native":[],
             "center":["critical"], "selection":["critical","general","native","center"],
             target:["critical","general","m1","selection"]}

    def setUp(self):
        self.fixture = fixtures.ScopedCertificateTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.rows, self.seen = self.fixture.graph(topology=self.edges)
        contracts = portfolio.validate_portfolio({})
        self.graph_digest = canonical_hash(sorted([c["asset_id"], canonical_hash(c),
                canonical_hash(self.rows[c["asset_id"]])] for c in contracts))
        self.subject = self.rows[self.target]

    def proposal(self, *, eligible=True):
        self.seen.clear()
        with patch.object(lineage, "_OBSERVED_REPORT_GRAPH", self.graph_digest if eligible else "other"):
            with fixtures.GuardedPortfolioTests.active(self):
                errors, binding = portfolio.validated_acceptance_inputs(self.root, self.subject)
        return errors, binding, list(self.seen)

    def test_identical_binding_with_twelve_fewer_duplicate_checks_and_final_full_visit(self):
        old, new = self.proposal(eligible=False), self.proposal()
        self.assertEqual(old[:2], new[:2])
        self.assertEqual(old[0], [])
        self.assertEqual((len(old[2]),len(new[2])),(32,20))
        self.assertEqual(new[2][:10],new[2][10:])
        self.assertEqual(new[2][0], self.target)
        self.assertIsNone(lineage._REPORT_PARENT_SINK.get())

    def test_missing_private_observation_uses_independent_report_reader(self):
        old = self.proposal(eligible=False)
        original = lineage.validate_certificate
        def independent(root, contract, snapshot, row, **kwargs):
            if contract["asset_id"] == "m1":
                with lineage.independent_report_observations():
                    return original(root, contract, snapshot, row, **kwargs)
            return original(root, contract, snapshot, row, **kwargs)
        with patch.object(lineage, "validate_certificate", side_effect=independent):
            new = self.proposal()
        self.assertEqual(old[:2], new[:2])
        self.assertEqual(len(new[2]),21)

    def test_disagreeing_successful_recursive_results_fail_closed(self):
        original = self.fixture.loads.side_effect
        visits = []
        def derive(root, contract, ref):
            observed = original(root, contract, ref)
            if contract["asset_id"] == "critical":
                if visits:
                    observed["environment"]["lineage"]["mathematical_inputs_sha256"] = "9"*64
                visits.append(True)
            return observed
        self.fixture.loads.side_effect = derive
        self.assertIn("REPORT_OBSERVED_PARENT_CHANGED", str(self.proposal()[0]))

    def test_report_enforces_protected_acceptance_even_if_nested_call_has_succeeded(self):
        ref = self.rows["m1"]["acceptance"]
        original = lineage.protected_json
        def protected(root, reference):
            if reference == ref:
                raise BasisError("FIXTURE_PRIVATE_ENVELOPE_REFUSED")
            return original(root, reference)
        with patch.object(lineage, "protected_json", side_effect=protected):
            errors, binding, seen = self.proposal()
        self.assertIn("FIXTURE_PRIVATE_ENVELOPE_REFUSED",str(errors))
        self.assertIsNone(binding)
        self.assertEqual(seen.count("m1"),1)

    def test_final_independent_traversal_rejects_intervening_external_change(self):
        live = [True]
        original_load = self.fixture.loads.side_effect
        def derive(root, contract, ref):
            if contract["asset_id"] == "m1" and not live[0]:
                raise BasisError("CURRENT_EXTERNAL_AUTHORITY_CHANGED")
            return original_load(root, contract, ref)
        self.fixture.loads.side_effect = derive
        original = portfolio._per_asset_report
        def mutate(*args, **kwargs):
            report = original(*args, **kwargs)
            live[0] = False
            return report
        with patch.object(portfolio, "_per_asset_report", side_effect=mutate):
            self.assertIn("CURRENT_EXTERNAL_AUTHORITY_CHANGED",str(self.proposal()[0]))

    def test_nested_proposal_does_not_leak_parent_observations(self):
        with ExitStack() as s:
            outer = lambda *args: self.fail("foreign observation")
            token = lineage._REPORT_PARENT_SINK.set(outer)
            s.callback(lineage._REPORT_PARENT_SINK.reset, token)
            errors, binding, seen = self.proposal()
            self.assertEqual(errors,[])
            self.assertEqual(len(seen),20)
            self.assertIs(lineage._REPORT_PARENT_SINK.get(), outer)

    def test_outside_native_transaction_follows_original_full_graph(self):
        with patch.object(lineage, "_OBSERVED_REPORT_GRAPH", self.graph_digest):
            errors, _ = portfolio.validated_acceptance_inputs(self.root,self.subject)
        self.assertEqual(errors,[])
        self.assertEqual(len(self.seen),32)
