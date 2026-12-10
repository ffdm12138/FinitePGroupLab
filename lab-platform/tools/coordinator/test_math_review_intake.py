"""Twelve synthetic checks for the R14 review intake/committed-closeout adapter.

Only TemporaryDirectory and an in-memory SQLite meta table are used. The two
semantic-review identity predicates in the dossier fixture are mocked explicitly;
their own existing official-identity tests remain the authoritative tests.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import certification_task_contract as contracts
import math_review_intake as subject
from basis_inventory import canonical_hash
from frontier_admission_io import digest
from task_admission_identity import _applying_record_hash, _commit_decision_key


class MathReviewIntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
        self.addCleanup(self.conn.close)
        self.source = "work/source.md"
        self.write(self.source, b"Conditional source statement.\n")
        module = "FinitePGroups.Fixture"
        declarations = ["FinitePGroups.Fixture.value", "FinitePGroups.Fixture.apply"]
        critical = ["FinitePGroups.Fixture.Def"]
        names = sorted(declarations + critical)
        origins = {name: module for name in names}
        fake = {"path": "work/session/R11-20261117/main/old.json",
                "bytes": 1, "sha256": "a" * 64}
        descriptor = {
            "schema": "CURRENT_LOCAL_MODULE_PRODUCER_SET_V2",
            "historical_anchor": fake,
            "producer_modules": {module: {"build_id": "B-test", "producer_snapshot": fake}},
            "declaration_origins": origins,
            "query_sha256": canonical_hash(
                {"modules": [module], "declarations": names, "declaration_origins": origins}),
        }
        self.contract = {
            "asset_id": "TEST-IF", "assurance_profile": "CURRENT_MATH_ASSET_V2",
            "contract_revision": "TEST-REV", "accepted_scope": "Exact conditional fixture",
            "author_actor_ids": ["author"], "source_files": [self.source],
            "consumer_theorem_ids": ["EXT-TEST"], "asset_declarations": declarations[:1],
            "critical_declarations": critical, "declarations": declarations,
            "consumer_uses": [{"theorem_id": "EXT-TEST", "declaration": declarations[1],
                              "uses": declarations[:1]}],
            "dependency_asset_ids": [], "dependency_requirements": [],
            "modules": [module], "statement_track": "CONDITIONAL",
            "artifact_generation": descriptor,
        }
        self.contract_ref = self.put("work/review/contract.json", self.contract)
        self.put(subject.CONTRACTS, {"assets": [self.contract]})
        snap = {
            "schema": "BASIS_CURRENT_LEAF_MATHEMATICAL_SNAPSHOT_V1", "asset_id": "TEST-IF",
            "contract_sha256": canonical_hash(self.contract),
            "files": {self.source: self.ref(self.source)["sha256"]},
            "registry_rows_sha256": "b" * 64, "mathematical_inputs_sha256": "c" * 64,
        }
        snap.update(snapshot_sha256=canonical_hash(snap), local_module_closure=[module],
                    lexical_risks=[], external_integrity={})
        env = {
            "schema": "BASIS_CURRENT_LEAF_LINEAGE_ENVIRONMENT_V1",
            "asset_id": "TEST-IF", "contract_sha256": canonical_hash(self.contract),
            "snapshot_sha256": snap["snapshot_sha256"], "declarations": {},
            "axioms_by_declaration": {}, "generation_inputs": {}, "current_local_sources": {},
            "modules": {}, "inspection": {}, "lineage": {}, "dependency_tree": {},
            "assurance_limit": "Synthetic frozen review target; not mathematical evidence",
        }
        evidence = {
            "schema": "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1", "asset_id": "TEST-IF",
            "contract_sha256": canonical_hash(self.contract), "snapshot": snap,
            "environment": env, "specification": {
                "producer_descriptor_sha256": canonical_hash(descriptor), "inspection": {},
                "ancestor_kernel": {}, "dependency_applicability": {},
            },
        }
        self.environment_ref = self.put(
            "work/session/R11-20261117/main/review_environment.json", evidence)
        self.binding = {
            "schema": subject.SCHEMA, "contract": self.contract_ref,
            "environment": self.environment_ref, "snapshot_sha256": snap["snapshot_sha256"],
        }
        self.card = {
            "target": "work/review/contract.json", "lane": "verification",
            "task_class": "INTEGRATION", "build_class": "NONE",
            "requires_proof_route": False, "independent_verification": True,
            "read_set": [subject.CONTRACTS, subject.CERTIFICATES,
                         "docs/registry/theorems.jsonl"],
            "math_review_inputs": self.binding,
            "source_bindings": [{"path": self.source, "sha256": snap["files"][self.source]}],
        }
        self.pins = {ref["path"]: ref["sha256"] for ref in
                     (self.contract_ref, self.environment_ref)}
        self.row = {"task_id": "TASK-TEST", "owner_run_id": "RUN-TEST"}
        scoped = {
            "profile": "CURRENT_MATH_ASSET_V2", "asset_id": "TEST-IF",
            "contract_sha256": canonical_hash(self.contract),
            "snapshot_sha256": snap["snapshot_sha256"], "statement_track": "CONDITIONAL",
            "accepted_scope": self.contract["accepted_scope"],
        }
        self.dossier = dict(
            scoped, schema="MATH_ASSET_BOUNDED_SEMANTIC_DOSSIER_V1",
            identities={"authors": [], "reviewer": {
                "task_id": "TASK-TEST", "run_id": "RUN-TEST"}},
            review={"completed_at": "2026-11-28T12:01:00Z"})
        self.dossier_ref = self.put("work/review/dossier.json", self.dossier)
        main_ref = self.put("work/review/main.json", {
            "main_actor_references": [], "reviewed_at": "2026-11-28T12:02:00Z"})
        self.acceptance = dict(
            scoped, schema="MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1",
            environment_evidence=self.pair(self.environment_ref),
            source_bindings=snap["files"], semantic_dossier=self.pair(self.dossier_ref),
            main_review=self.pair(main_ref))
        acceptance_ref = self.put("work/review/acceptance.json", self.acceptance)
        self.certificate = {
            "schema": "MATH_ASSET_ACCEPTANCE_V2", "profile": "CURRENT_MATH_ASSET_V2",
            "asset_id": "TEST-IF", "acceptance": self.pair(acceptance_ref)}
        self.txid = "TX-TEST-ACCEPT"
        self.commit()

    def write(self, rel, raw):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def ref(self, rel):
        raw = (self.root / rel).read_bytes()
        return {"path": rel, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def put(self, rel, value):
        self.write(rel, (json.dumps(value, sort_keys=True) + "\n").encode())
        return self.ref(rel)

    @staticmethod
    def pair(ref):
        return {key: ref[key] for key in ("path", "sha256")}

    def registry(self, value):
        self.write(subject.CERTIFICATES, (json.dumps(value) + "\n").encode())

    def commit(self):
        applying = {
            "transaction_id": self.txid, "state": "APPLYING", "actor": "main",
            "task_id": "MAIN-TEST", "commit_decision_schema": "SQLITE_COMMIT_RECEIPT_V1",
            "operations": [{"op": "ACCEPT_BASE_ASSET", "record": self.certificate}],
            "files_changed": [], "operations_applied": [],
        }
        applying["journal_sha256"] = digest(applying)
        applying["record_sha256"] = _applying_record_hash(applying)
        receipt_rel = "work/receipts/" + self.txid + ".receipt.json"
        self.receipt = {
            "transaction_id": self.txid, "state": "COMMITTED",
            "record_sha256": applying["record_sha256"],
            "operations_applied": ["ACCEPT_BASE_ASSET"],
            "applied_at": "2026-11-28T12:03:00Z",
        }
        transaction = dict(applying, state="COMMITTED", receipt=receipt_rel)
        self.put("work/transactions/" + self.txid + ".json", transaction)
        self.put(receipt_rel, self.receipt)
        self.conn.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",
                          (_commit_decision_key(self.txid), json.dumps(self.receipt)))
        self.registry(self.certificate)

    def admission(self):
        with patch.object(subject.contracts, "parse_task", return_value={
                "kind": "REVIEW", "input_binding": self.binding}):
            return subject.validate_admission(self.root, self.card)

    def accepted_review(self):
        lower = subject.identity.timestamp("2026-11-28T12:00:00Z")
        with patch.object(subject.identity, "participant", return_value="reviewer"), \
             patch.object(subject.identity, "review_window", return_value=(lower, None)):
            return subject._accepted_review(
                self.root, self.conn, self.row, self.binding,
                self.contract, self.certificate, self.receipt)

    def test_01_negative_protocol_keeps_exact_old_shape(self):
        card = dict(self.card)
        del card["math_review_inputs"]
        card["negative_review_inputs"] = {
            "schema": "FIXED_NEGATIVE_REVIEW_TASK_V1", "contract": self.contract_ref}
        actual = contracts._review(card, "work/review/", self.pins)
        self.assertEqual(actual[0], "NO_NATIVE_BUILD")
        self.assertEqual(actual[4], "FIXED_NEGATIVE_REJECTION_REVIEW_ONLY")
        row = {"task_id": "OLD-NEGATIVE", "jsonl_raw": json.dumps(card)}
        with patch.object(subject, "_committed_admission", side_effect=AssertionError("new IO")):
            self.assertIsNone(subject._review_card(self.root, row))

    def test_02_mixed_review_protocols_are_rejected(self):
        card = dict(self.card, negative_review_inputs={
            "schema": "FIXED_NEGATIVE_REVIEW_TASK_V1", "contract": self.contract_ref})
        with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_PROTOCOL"):
            contracts._review(card, "work/review/", self.pins)

    def test_03_math_task_has_no_native_or_acceptance_authority(self):
        actual = contracts._review(self.card, "work/review/", self.pins)
        self.assertEqual(actual[:2], ("NO_NATIVE_BUILD", ""))
        self.assertEqual(actual[4], "CURRENT_MATH_REVIEW_REQUIRES_COMMITTED_L4")
        with self.assertRaisesRegex(ValueError, "REVIEW_ONLY"):
            subject._review_card(self.root, {"task_id": "NON-REVIEW",
                                            "jsonl_raw": json.dumps(self.card)})
        bad = dict(self.binding, mathematical_acceptance=True)
        with self.assertRaisesRegex(ValueError, "MATH_REVIEW_INPUTS"):
            contracts._review(dict(self.card, math_review_inputs=bad), "work/review/", self.pins)

    def test_04_changed_source_bytes_refuse_admission(self):
        self.write(self.source, b"Changed statement\n")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING"):
            self.admission()

    def test_05_wrong_snapshot_refuses_admission(self):
        self.binding["snapshot_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "FROZEN_REVIEW_SCOPE"):
            self.admission()

    def test_06_freeze_is_not_mathematical_qualification(self):
        # This intentionally tiny target has no proof closure. Admission returns
        # no qualification; the existing L4 validator is still indispensable.
        self.assertIsNone(self.admission())
        self.card["source_bindings"] = []
        with self.assertRaisesRegex(ValueError, "CURRENT_SNAPSHOT_SOURCE_PINS"):
            self.admission()

    def test_07_file_receipt_without_sqlite_commit_is_rejected(self):
        self.conn.execute("DELETE FROM meta")
        with self.assertRaisesRegex(ValueError, "OFFICIAL_SQLITE_COMMIT_DECISION"):
            subject._committed_acceptance(self.root, self.conn, self.txid, "TEST-IF")

    def test_08_forged_transaction_seal_is_rejected(self):
        path = self.root / ("work/transactions/" + self.txid + ".json")
        transaction = json.loads(path.read_text())
        transaction["record_sha256"] = "e" * 64
        self.put(path.relative_to(self.root).as_posix(), transaction)
        with self.assertRaisesRegex(ValueError, "ADMISSION_RECORD_DIGEST_MISMATCH"):
            subject._committed_acceptance(self.root, self.conn, self.txid, "TEST-IF")

    def test_09_real_synthetic_commit_and_row_are_consumed(self):
        certificate, receipt = subject._committed_acceptance(
            self.root, self.conn, self.txid, "TEST-IF")
        self.assertEqual(certificate, self.certificate)
        self.assertEqual(receipt, self.receipt)
        self.put("work/receipts/" + self.txid + ".receipt.json",
                 dict(self.receipt, applied_at="2026-11-28T12:04:00Z"))
        with self.assertRaisesRegex(ValueError, "COMMIT_DECISION_RECEIPT_CHANGED"):
            subject._committed_acceptance(self.root, self.conn, self.txid, "TEST-IF")

    def test_10_changed_registered_row_is_rejected(self):
        self.registry(dict(self.certificate, asset_id="OTHER-ASSET"))
        with self.assertRaisesRegex(ValueError, "CURRENT_REGISTERED_ACCEPTANCE_ROW"):
            subject._committed_acceptance(self.root, self.conn, self.txid, "TEST-IF")

    def test_11_different_reviewer_task_or_run_is_rejected(self):
        for field in ("task_id", "owner_run_id"):
            with self.subTest(field=field):
                old = self.row[field]
                self.row[field] = "WRONG"
                with self.assertRaisesRegex(ValueError, "EXACT_CURRENT_REVIEW_RUN"):
                    self.accepted_review()
                self.row[field] = old

    def test_12_changed_dossier_is_rejected_without_source_requalification(self):
        self.assertEqual(self.accepted_review()["reviewer_run_id"], "RUN-TEST")
        # Post-commit source change does not rewrite what the review accepted.
        self.write(self.source, b"Changed after acceptance\n")
        self.assertEqual(self.accepted_review()["asset_id"], "TEST-IF")
        changed = copy.deepcopy(self.dossier)
        changed["review"]["completed_at"] = "2026-11-28T11:00:00Z"
        self.put("work/review/dossier.json", changed)
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING"):
            self.accepted_review()


    def segmented_closeout(self):
        # Complete top-level shape only; the existing fixture's two identity
        # mocks remain explicit and this creates no mathematical certificate.
        self.dossier.update(
            source_reconstruction={}, formal_interpretation={}, critical_definitions={},
            mathematical_adjudication={}, consumers=[], new_findings=[], challenges=[])
        self.assertEqual(len(self.dossier), 16)
        keys = list(self.dossier)
        refs = [self.pair(self.put("work/review/dossier-part-%d.json" % index, {
            "schema": "MATH_ASSET_SEMANTIC_DOSSIER_PART_V1",
            "sections": {key: self.dossier[key] for key in keys[index::2]}}))
            for index in range(2)]
        self.dossier_ref = self.put("work/review/dossier-parts.json", {
            "schema": "MATH_ASSET_SEMANTIC_DOSSIER_PARTS_V1",
            "canonical_sha256": canonical_hash(self.dossier), "parts": refs})
        self.acceptance["semantic_dossier"] = self.pair(self.dossier_ref)
        accepted = self.put("work/review/acceptance.json", self.acceptance)
        self.certificate["acceptance"] = self.pair(accepted)
        self.commit()
        return refs

    def assert_committed_closeout(self):
        certificate, receipt = subject._committed_acceptance(
            self.root, self.conn, self.txid, "TEST-IF")
        self.assertEqual(certificate, self.certificate)
        self.assertEqual(receipt, self.receipt)
        actual = self.accepted_review()
        self.assertEqual(actual["schema"], "CURRENT_MATH_REVIEW_COMMITTED_L4_V1")
        self.assertEqual(actual["asset_id"], "TEST-IF")
        self.assertEqual(actual["reviewer_task_id"], "TASK-TEST")
        self.assertEqual(actual["reviewer_run_id"], "RUN-TEST")
        self.assertEqual(actual["semantic_dossier"], self.acceptance["semantic_dossier"])
        self.assertEqual(actual["acceptance_transaction_id"], self.txid)
        pages = self.conn.execute("PRAGMA page_count").fetchone()[0]
        page_size = self.conn.execute("PRAGMA page_size").fetchone()[0]
        self.assertLess(pages * page_size, 1 << 20)
        return actual

    def test_13_plain_dossier_still_closes_real_synthetic_committed_acceptance(self):
        self.assertEqual(self.acceptance["semantic_dossier"]["path"], "work/review/dossier.json")
        self.assert_committed_closeout()

    def test_14_segmented_dossier_closes_same_real_synthetic_commit_path(self):
        refs = self.segmented_closeout()
        self.assertEqual(len(refs), 2)
        for reference in refs + [self.pair(self.dossier_ref)]:
            self.assertLess((self.root / reference["path"]).stat().st_size, 30000)
        self.assert_committed_closeout()

    def test_15_missing_or_tampered_segment_cannot_close_committed_acceptance(self):
        for damage in ("missing", "tampered"):
            with self.subTest(damage=damage):
                refs = self.segmented_closeout()
                self.assert_committed_closeout()
                part = self.root / refs[0]["path"]
                if damage == "missing":
                    part.unlink()
                else:
                    part.write_bytes(part.read_bytes() + b" ")
                with self.assertRaises(ValueError):
                    self.accepted_review()



if __name__ == "__main__":
    unittest.main()
