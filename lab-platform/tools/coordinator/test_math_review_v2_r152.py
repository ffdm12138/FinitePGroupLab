"""Twelve synthetic checks for review V2 data capacity only.

The existing tiny real :memory: review/commit fixture is reused. Its two
identity seams remain explicit mocks; these tests are not human review, Lean
execution, L3 evidence, or Main L4 acceptance.
"""
from __future__ import annotations
import copy
import json
import unittest
from unittest.mock import patch

from test_support import install_test_guard
install_test_guard()
import basis_inventory as inventory
import certification_task_contract as contracts
import math_review_intake as subject
import test_math_review_intake as legacy_fixture

V1 = contracts.MATH_REVIEW_SCHEMA_V1
V2 = contracts.MATH_REVIEW_SCHEMA_V2
SCOPE_V3 = inventory.CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA
CAP = 128 * 1024


class MathReviewV2Tests(unittest.TestCase):
    def setUp(self):
        self.f = legacy_fixture.MathReviewIntakeTests(
            "test_06_freeze_is_not_mathematical_qualification")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def tearDown(self):
        pages = self.f.conn.execute("PRAGMA page_count").fetchone()[0]
        size = self.f.conn.execute("PRAGMA page_size").fetchone()[0]
        self.assertLess(pages * size, 1024 * 1024)

    def rebuild(self, *, schema=V2, producer_schema=SCOPE_V3, contract_bytes=None):
        """Rebuild only this private fixture's real hashes, files, and commit."""
        f = self.f
        f.contract["artifact_generation"]["schema"] = producer_schema
        if contract_bytes is not None:
            f.contract["purpose"] = ""
            base = len((json.dumps(f.contract, sort_keys=True) + "\n").encode())
            self.assertGreaterEqual(contract_bytes, base)
            f.contract["purpose"] = "x" * (contract_bytes - base)
        f.contract_ref = f.put("work/review/contract.json", f.contract)
        if contract_bytes is not None:
            self.assertEqual(f.contract_ref["bytes"], contract_bytes)
        f.put(subject.CONTRACTS, {"assets": [f.contract]})
        env_path = f.environment_ref["path"]
        frozen = json.loads((f.root / env_path).read_text())
        digest = inventory.canonical_hash(f.contract)
        for obj in (frozen, frozen["snapshot"], frozen["environment"]):
            obj["contract_sha256"] = digest
        snapshot = frozen["snapshot"]
        subject_keys = ("schema", "asset_id", "contract_sha256", "files",
                        "registry_rows_sha256", "mathematical_inputs_sha256")
        snapshot["snapshot_sha256"] = inventory.canonical_hash(
            {key: snapshot[key] for key in subject_keys})
        frozen["environment"]["snapshot_sha256"] = snapshot["snapshot_sha256"]
        frozen["specification"]["producer_descriptor_sha256"] = inventory.canonical_hash(
            f.contract["artifact_generation"])
        f.environment_ref = f.put(env_path, frozen)
        f.binding.update(schema=schema, contract=f.contract_ref, environment=f.environment_ref,
                         snapshot_sha256=snapshot["snapshot_sha256"])
        f.card["math_review_inputs"] = f.binding
        f.pins = {ref["path"]: ref["sha256"]
                  for ref in (f.contract_ref, f.environment_ref)}
        for obj in (f.dossier, f.acceptance):
            obj["contract_sha256"] = digest
            obj["snapshot_sha256"] = snapshot["snapshot_sha256"]
        f.dossier_ref = f.put("work/review/dossier.json", f.dossier)
        f.acceptance["environment_evidence"] = f.pair(f.environment_ref)
        f.acceptance["semantic_dossier"] = f.pair(f.dossier_ref)
        accepted_ref = f.put("work/review/acceptance.json", f.acceptance)
        f.certificate["acceptance"] = f.pair(accepted_ref)
        f.commit()
        return f

    def review(self):
        return contracts._review(self.f.card, "work/review/", self.f.pins)

    def registered(self):
        return subject._registered_contract(self.f.root, self.f.binding)

    def test_01_fixed_version_bounds_reject_unknown_types_and_caller_values(self):
        for schema, accepted, refused in (
            (V1, (1, 29999), (0, -1, 30000, CAP, True, 1.0, "100")),
            (V2, (1, 30000, CAP), (0, -1, CAP + 1, True, 1.0, "100")),
        ):
            for size in accepted:
                with self.subTest(schema=schema, size=size):
                    self.assertTrue(contracts.math_review_contract_size_ok(schema, size))
            for size in refused:
                with self.subTest(schema=schema, size=size):
                    self.assertFalse(contracts.math_review_contract_size_ok(schema, size))
        self.assertFalse(contracts.math_review_contract_size_ok("CURRENT_MATH_REVIEW_TASK_V3", 1))
        self.assertEqual(contracts.MATH_REVIEW_V2_MAX_CONTRACT_BYTES, CAP)

    def test_02_v1_real_contract_retains_strict_30000_byte_boundary(self):
        self.rebuild(schema=V1, producer_schema=inventory.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA,
                     contract_bytes=29999)
        self.assertEqual(self.review()[0], "NO_NATIVE_BUILD")
        self.assertEqual(self.registered(), self.f.contract)
        self.rebuild(schema=V1, producer_schema=inventory.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA,
                     contract_bytes=30000)
        with self.assertRaisesRegex(ValueError, "MATH_REVIEW_CONTRACT_PATH_OR_SIZE"):
            self.review()
        with self.assertRaisesRegex(ValueError, "CONTRACT_RECEIPT_SIZE"):
            self.registered()

    def test_03_v2_real_exact_128k_contract_uses_v3_and_grants_no_acceptance(self):
        self.rebuild(contract_bytes=CAP)
        value = self.review()
        self.assertEqual(value[:2], ("NO_NATIVE_BUILD", ""))
        self.assertEqual(value[4], "CURRENT_MATH_REVIEW_REQUIRES_COMMITTED_L4")
        self.assertEqual(self.registered(), self.f.contract)
        self.assertIsNone(self.f.admission())

    def test_04_v2_over_limit_is_rejected_before_reading_the_contract(self):
        self.rebuild(contract_bytes=CAP + 1)
        with self.assertRaisesRegex(ValueError, "MATH_REVIEW_CONTRACT_PATH_OR_SIZE"):
            self.review()
        with patch.object(subject.strict, "_bound", side_effect=AssertionError("no oversized read")):
            with self.assertRaisesRegex(ValueError, "CONTRACT_RECEIPT_SIZE"):
                self.registered()

    def test_05_v2_cannot_relabel_a_v1_or_v2_producer_descriptor(self):
        for producer_schema in (inventory.CURRENT_LEAF_DESCRIPTOR_SCHEMA,
                                inventory.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA):
            with self.subTest(producer_schema=producer_schema):
                self.rebuild(producer_schema=producer_schema)
                if producer_schema == inventory.CURRENT_LEAF_DESCRIPTOR_SCHEMA:
                    # V1 legitimately uses the legacy output-reference variant.
                    module = self.f.contract["modules"][0]
                    self.f.contract["artifact_generation"]["producer_modules"][module] = {
                        "build_id": "B-test", "output": {
                            "path": ".coord/build_exit/B-test.module.outputs.json",
                            "bytes": 1, "sha256": "a" * 64}}
                    self.rebuild(producer_schema=producer_schema)
                with self.assertRaisesRegex(ValueError, "V2_REQUIRES_CURRENT_LOCAL_V3"):
                    self.registered()

    def test_06_unknown_or_mixed_protocol_and_free_budget_or_paid_bits_refuse(self):
        self.rebuild()
        base = copy.deepcopy(self.f.card)
        for key, value in (("max_contract_bytes", 9999999), ("mathematical_acceptance", True)):
            card = copy.deepcopy(base)
            card["math_review_inputs"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "MATH_REVIEW_INPUTS"):
                contracts._review(card, "work/review/", self.f.pins)
        card = copy.deepcopy(base)
        card["math_review_inputs"]["schema"] = "CURRENT_MATH_REVIEW_TASK_V3"
        with self.assertRaisesRegex(ValueError, "MATH_REVIEW_INPUTS"):
            contracts._review(card, "work/review/", self.f.pins)
        card = copy.deepcopy(base)
        card["negative_review_inputs"] = {
            "schema": "FIXED_NEGATIVE_REVIEW_TASK_V1", "contract": self.f.contract_ref}
        with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_PROTOCOL"):
            contracts._review(card, "work/review/", self.f.pins)

    def test_07_real_bound_bytes_and_exact_registered_contract_are_still_required(self):
        f = self.rebuild()
        path = f.root / f.contract_ref["path"]
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            self.registered()
        self.rebuild()
        other = copy.deepcopy(f.contract)
        other["accepted_scope"] = "A different synthetic statement"
        f.put(subject.CONTRACTS, {"assets": [other]})
        with self.assertRaisesRegex(ValueError, "EXACT_REGISTERED_CONTRACT"):
            self.registered()

    def test_08_current_sources_and_frozen_snapshot_pins_remain_required(self):
        f = self.rebuild()
        f.binding["snapshot_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "FROZEN_REVIEW_SCOPE"):
            f.admission()
        self.rebuild()
        f.write(f.source, b"Changed source\n")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING"):
            f.admission()

    def test_09_current_reviewer_task_and_run_checks_are_not_relaxed(self):
        f = self.rebuild()
        self.assertEqual(f.accepted_review()["reviewer_run_id"], "RUN-TEST")
        for field in ("task_id", "owner_run_id"):
            old = f.row[field]
            f.row[field] = "WRONG"
            with self.subTest(field=field), self.assertRaisesRegex(
                    ValueError, "EXACT_CURRENT_REVIEW_RUN"):
                f.accepted_review()
            f.row[field] = old

    def test_10_main_commit_and_its_exact_seal_are_still_indispensable(self):
        f = self.rebuild()
        f.conn.execute("DELETE FROM meta")
        with self.assertRaisesRegex(ValueError, "OFFICIAL_SQLITE_COMMIT_DECISION"):
            subject._committed_acceptance(f.root, f.conn, f.txid, "TEST-IF")
        f.commit()
        path = f.root / ("work/transactions/" + f.txid + ".json")
        transaction = json.loads(path.read_text())
        transaction["record_sha256"] = "e" * 64
        f.put(path.relative_to(f.root).as_posix(), transaction)
        with self.assertRaisesRegex(ValueError, "ADMISSION_RECORD_DIGEST_MISMATCH"):
            subject._committed_acceptance(f.root, f.conn, f.txid, "TEST-IF")

    def test_11_changed_dossier_cannot_reuse_the_current_review_identity(self):
        f = self.rebuild()
        self.assertEqual(f.accepted_review()["asset_id"], "TEST-IF")
        changed = copy.deepcopy(f.dossier)
        changed["review"]["completed_at"] = "2026-11-28T11:00:00Z"
        f.put("work/review/dossier.json", changed)
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING"):
            f.accepted_review()

    def test_12_negative_review_and_unqualified_freeze_keep_their_old_authority(self):
        f = self.rebuild()
        f.test_01_negative_protocol_keeps_exact_old_shape()
        self.assertIsNone(f.admission())
        f.card["source_bindings"] = []
        with self.assertRaisesRegex(ValueError, "CURRENT_SNAPSHOT_SOURCE_PINS"):
            f.admission()


if __name__ == "__main__":
    unittest.main()
