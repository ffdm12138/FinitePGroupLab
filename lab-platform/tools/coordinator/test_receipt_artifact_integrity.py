"""Receipt reconstruction must check the exact, current kernel artifact.

These are hermetic filesystem fixtures, not Lean proofs or production receipts.
No test runs Lean, Lake, coordinator transactions, or the shared registry.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lean_inspector as li
import receipt_reconstruction as rr


class ReceiptArtifactIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(
            prefix="receipt-integrity-", dir=os.environ.get("FPG_RECEIPT_TEST_TMPDIR")
        )
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "FinitePGroups").mkdir()
        self.host_rel = "FinitePGroups/Fixture.lean"
        (self.root / self.host_rel).write_text(
            "namespace Fixture\ntheorem good : True := True.intro\nend Fixture\n",
            encoding="utf-8",
        )
        (self.root / "source.tex").write_text("Fixture source.\n", encoding="utf-8")
        (self.root / "lean-toolchain").write_text("leanprover/lean4:v4.34.0-rc1", encoding="utf-8")
        (self.root / "lakefile.toml").write_text('name = "fixture"\n', encoding="utf-8")
        (self.root / "lake-manifest.json").write_text('{"packages": []}\n', encoding="utf-8")
        self.olean_rel = ".lake/build/lib/lean/FinitePGroups/Fixture.olean"
        self.olean = self.root / self.olean_rel
        self.olean.parent.mkdir(parents=True)
        self.olean.write_bytes(b"test fixture artifact; not a Lean proof")
        self.binding = asdict(li.build_artifact_binding(
            self.root, "FinitePGroups.Fixture", self.host_rel
        ))
        self.assertEqual(self.binding["host_olean"], self.olean_rel)

    def receipt(self, status: str = "SOURCE_REFUTED_WITH_KERNEL_CE") -> dict:
        return self.seal({
            "schema_version": "THEOREM_RECEIPT_V2",
            "theorem_id": "FIXTURE",
            "source_file": "source.tex",
            "source_file_sha256": hashlib.sha256((self.root / "source.tex").read_bytes()).hexdigest(),
            "claimed_status": status,
            "machine_determined_status": status,
            "is_terminal": True,
            "receipt_verdict": "PASS_TERMINAL_CERTIFIED",
            "proof_decl": "Fixture.good",
            "artifact_binding": copy.deepcopy(self.binding),
            "contract_witness": {
                "status": "WITNESS_PASS",
                "binding": copy.deepcopy(self.binding),
                "artifact_digest": li.ArtifactBinding(**self.binding).digest(),
            },
        })

    @staticmethod
    def seal(receipt: dict) -> dict:
        receipt["receipt_sha256"] = rr._recomputed_self_sha(receipt)
        return receipt

    def with_binding(self, binding: object) -> dict:
        receipt = self.receipt()
        receipt["artifact_binding"] = copy.deepcopy(binding)
        receipt["contract_witness"]["binding"] = copy.deepcopy(binding)
        if isinstance(binding, dict):
            receipt["contract_witness"]["artifact_digest"] = li.ArtifactBinding(**binding).digest()
        return self.seal(receipt)

    def assert_stale(self, receipt: dict, fragment: str) -> list[str]:
        fresh, issues = rr.check_receipt_freshness(receipt, self.root)
        self.assertFalse(fresh, issues)
        self.assertTrue(any(fragment in issue for issue in issues), issues)
        return issues

    def test_valid_binding_and_unrelated_edit_stay_fresh(self) -> None:
        receipt = self.receipt()
        self.assertEqual(rr.check_receipt_freshness(receipt, self.root), (True, []))
        (self.root / "unrelated.md").write_text("unrelated", encoding="utf-8")
        self.assertEqual(rr.check_receipt_freshness(receipt, self.root), (True, []))

    def test_missing_exact_olean_is_stale_without_fallback(self) -> None:
        receipt = self.receipt()
        self.olean.unlink()
        other = self.root / ".lake/build/lib/FinitePGroups/Fixture.olean"
        other.parent.mkdir(parents=True)
        other.write_bytes(b"test fixture artifact; not a Lean proof")
        self.assert_stale(receipt, "host_olean_missing")

    def test_mutated_olean_is_stale_and_restored_bytes_recover(self) -> None:
        receipt = self.receipt()
        original = self.olean.read_bytes()
        self.olean.write_bytes(original + b" modified")
        self.assert_stale(receipt, "host_olean")
        self.olean.write_bytes(original)
        self.assertEqual(rr.check_receipt_freshness(receipt, self.root), (True, []))

    def test_binding_field_removal_cannot_bypass_artifact_check(self) -> None:
        for field in ("host_olean", "host_olean_sha256", "host_file", "host_file_sha256",
                      "module_closure_hash", "options_hash", "dependency_lock_hash", "toolchain"):
            with self.subTest(field=field):
                binding = copy.deepcopy(self.binding)
                binding[field] = ""
                self.assert_stale(self.with_binding(binding), field)

    def test_kernel_claim_without_binding_is_stale(self) -> None:
        for status in ("SOURCE_PROOF_FULL", "APPLICATION_DOMAIN_PROOF_FULL",
                       "CORRECTED_SOURCE_PROOF_FULL", "SOURCE_REFUTED_WITH_KERNEL_CE"):
            with self.subTest(status=status):
                receipt = self.receipt(status)
                receipt["artifact_binding"] = None
                receipt["contract_witness"] = {}
                self.assert_stale(self.seal(receipt), "artifact_binding_missing")

    def test_kernel_refuted_alias_requires_binding_without_pass_markers(self) -> None:
        for field in ("claimed_status", "machine_determined_status"):
            with self.subTest(field=field):
                receipt = self.receipt("PARTIAL_PROOF")
                receipt.update(is_terminal=False, receipt_verdict="NON_TERMINAL_HONEST",
                               artifact_binding=None, contract_witness={})
                receipt[field] = "KERNEL_REFUTED"
                self.assert_stale(self.seal(receipt), "artifact_binding_missing")
        # A new canonical kernel terminal must not silently bypass this gate.
        from lean_audit import TERMINAL_PROOF_STATUSES
        self.assertEqual(rr._KERNEL_TERMINAL_STATUSES, TERMINAL_PROOF_STATUSES)

    def test_witness_pass_without_binding_is_stale_even_on_partial_row(self) -> None:
        receipt = self.receipt("PARTIAL_PROOF")
        receipt.update(is_terminal=False, receipt_verdict="NON_TERMINAL_HONEST", artifact_binding=None)
        receipt["contract_witness"] = {"status": "WITNESS_PASS"}
        self.assert_stale(self.seal(receipt), "artifact_binding_missing")

    def test_honest_non_kernel_rows_need_no_fabricated_olean(self) -> None:
        self.olean.unlink()
        for status in ("DEFINITION_INTERFACE_LOCKED", "EXTERNAL_BLOCK",
                       "PARTIAL_PROOF", "SUMMARY_CLOSED_VIA_HOST", "OPEN",
                       "CONDITIONAL_REDUCTION", "EXACT_GAP", "COVERING_PARAMETER_PROOF_FULL"):
            with self.subTest(status=status):
                receipt = self.receipt(status)
                receipt.update(is_terminal=False, receipt_verdict="NON_TERMINAL_HONEST",
                               artifact_binding=None, contract_witness={})
                self.assertEqual(rr.check_receipt_freshness(self.seal(receipt), self.root), (True, []))

    def test_nonterminal_existing_binding_still_checked(self) -> None:
        receipt = self.receipt("PARTIAL_PROOF")
        receipt.update(is_terminal=False, receipt_verdict="NON_TERMINAL_HONEST")
        self.olean.unlink()
        self.assert_stale(self.seal(receipt), "host_olean_missing")

    def test_witness_only_binding_checked(self) -> None:
        receipt = self.receipt()
        receipt["artifact_binding"] = None
        self.seal(receipt)
        self.assertEqual(rr.check_receipt_freshness(receipt, self.root), (True, []))
        self.olean.unlink()
        self.assert_stale(receipt, "host_olean_missing")

    def test_conflicting_bindings_rejected(self) -> None:
        receipt = self.receipt()
        receipt["contract_witness"]["binding"]["host_olean_sha256"] = "f" * 64
        self.assert_stale(self.seal(receipt), "artifact_binding_internal_conflict")

    def test_malformed_binding_or_witness_fails_closed(self) -> None:
        for field, value in (("artifact_binding", []), ("artifact_binding", "invalid"),
                             ("contract_witness", []), ("contract_witness", "invalid")):
            with self.subTest(field=field, value=value):
                receipt = self.receipt()
                receipt[field] = value
                self.assert_stale(self.seal(receipt), "invalid")

    def test_malformed_hash_rejected(self) -> None:
        for value in (None, [], "MISSING", "x" * 64, "0" * 63):
            with self.subTest(value=value):
                binding = copy.deepcopy(self.binding)
                binding["host_olean_sha256"] = value
                self.assert_stale(self.with_binding(binding), "host_olean_sha256")

    def test_unsafe_or_nonartifact_paths_rejected(self) -> None:
        paths = ["../outside.olean", "..\\outside.olean", "/tmp/outside.olean",
                 "C:\\outside.olean", "C:outside.olean", "\\\\server\\share\\x.olean",
                 ".lake/build/lib/lean/x.olean:stream", "bad\x00.olean", "source.tex"]
        for field in ("host_olean", "host_file"):
            for value in paths:
                with self.subTest(field=field, value=value):
                    binding = copy.deepcopy(self.binding)
                    binding[field] = value
                    self.assert_stale(self.with_binding(binding), field)

    def test_directory_is_not_an_olean_file(self) -> None:
        receipt = self.receipt()
        self.olean.unlink()
        self.olean.mkdir()
        self.assert_stale(receipt, "host_olean_missing")

    def test_artifact_read_error_fails_closed(self) -> None:
        receipt = self.receipt()
        original_open = Path.open

        def blocked(path: Path, *args: object, **kwargs: object):
            if path == self.olean:
                raise PermissionError("fixture read denied")
            return original_open(path, *args, **kwargs)

        with patch.object(Path, "open", blocked):
            self.assert_stale(receipt, "artifact_binding")

    def test_toolchain_and_lock_mutations_remain_bound(self) -> None:
        receipt = self.receipt()
        (self.root / "lean-toolchain").write_text("changed", encoding="utf-8")
        self.assert_stale(receipt, "toolchain")
        (self.root / "lean-toolchain").write_text("leanprover/lean4:v4.34.0-rc1", encoding="utf-8")
        (self.root / "lake-manifest.json").write_text('{"packages": ["changed"]}', encoding="utf-8")
        self.assert_stale(receipt, "dependency_lock")

    def test_existing_source_and_closure_integrity_checks_preserved(self) -> None:
        receipt = self.receipt()
        (self.root / self.host_rel).write_text("-- changed proof bytes\n", encoding="utf-8")
        self.assert_stale(receipt, "host_file")
        receipt["receipt_sha256"] = "0" * 64
        self.assert_stale(receipt, "receipt_self_hash_mismatch")

    def test_reconstruct_propagates_missing_artifact_to_live_gate(self) -> None:
        receipt = self.receipt()
        recdir = self.root / "docs/architecture/receipts/theorems"
        recdir.mkdir(parents=True)
        (recdir / "FIXTURE.json").write_text(json.dumps(receipt), encoding="utf-8")
        self.olean.unlink()
        result = rr.reconstruct(self.root, rows=[{
            "theorem_id": "FIXTURE", "proof_terminal_status": "SOURCE_REFUTED_WITH_KERNEL_CE"
        }], check_cert_build=False)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["counts"]["stale"], 1)
        self.assertEqual(result["counts"]["fresh"], 0)
        self.assertTrue(any("host_olean_missing" in x for x in result["issues"]), result)

    def test_reconstruct_handles_invalid_witness_without_crashing(self) -> None:
        receipt = self.receipt()
        receipt["contract_witness"] = "invalid"
        self.seal(receipt)
        recdir = self.root / "docs/architecture/receipts/theorems"
        recdir.mkdir(parents=True)
        (recdir / "FIXTURE.json").write_text(json.dumps(receipt), encoding="utf-8")
        result = rr.reconstruct(self.root, rows=[{
            "theorem_id": "FIXTURE", "proof_terminal_status": "SOURCE_REFUTED_WITH_KERNEL_CE"
        }], check_cert_build=False)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["counts"]["stale"], 1)


if __name__ == "__main__":
    unittest.main()
