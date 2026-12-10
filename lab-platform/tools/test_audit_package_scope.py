"""Synthetic audit-package scope tests; no project proof/certification is issued."""
from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import package


class AuditPackageScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="audit-package-synthetic-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def put(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        return path

    def put_json(self, rel, data):
        return self.put(rel, json.dumps(data))

    def rows(self, rel, data):
        return self.put(rel, "".join(json.dumps(row) + "\n" for row in data))

    def reference(self, rel):
        return {"path": rel, "sha256": hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}

    def basis_fixture(self, legacy=13, assets=15):
        self.put("FinitePGroups.lean", "import FinitePGroups.Foundations.A\n")
        self.put("FinitePGroups/Foundations/A.lean", "namespace FinitePGroups\ndef A : Nat := 1\nend FinitePGroups\n")
        self.put("FinitePGroups/Audit/FullCertification.lean", "import FinitePGroups.Foundations.A\n")
        self.put("article/source.tex", "Synthetic source: A denotes one.\n")
        self.put("lean-toolchain", "leanprover/lean4:test\n")
        self.put("lakefile.toml", 'name="FinitePGroups"\n')
        self.put_json("lake-manifest.json", {"packages": []})
        self.rows("docs/registry/objects.jsonl", [
            {"object_id": f"OBJ-{i}", "core_status": "IN_CORE", "object_semantic": "OBJECT_SEMANTICALLY_CERTIFIED"}
            for i in range(legacy)])
        self.rows("docs/registry/object_gates.jsonl", [])
        self.rows("docs/registry/theorems.jsonl", [{"theorem_id": "THESIS-TEST", "proof_terminal_status": "PARTIAL_PROOF"}])
        self.rows("docs/registry/base_certificates.jsonl", [])
        contracts = []
        for i in range(assets):
            c = {"asset_id": f"OBJ-{i}" if i < legacy else f"BASE-{i}", "family": "synthetic",
                 "purpose": "Synthetic status fixture only", "domain": "Nat", "statement_track": "INFRASTRUCTURE",
                 "claim_status": "CONTRACT_ONLY_NOT_CERTIFIED", "modules": ["FinitePGroups.Foundations.A"],
                 "declarations": ["FinitePGroups.A"], "source_files": ["article/source.tex"],
                 "consumer_theorem_ids": ["THESIS-TEST"], "dependency_asset_ids": [],
                 "counterexample_questions": ["Does A denote one?"]}
            if i < legacy:
                c["legacy_object_id"] = f"OBJ-{i}"
            contracts.append(c)
        self.put_json("docs/registry/base_contracts.json", {"schema": "TRUSTED_BASE_PORTFOLIO_V1", "assets": contracts})

    def summary(self):
        return {"mode": "diagnostic", "failures": [], "LEAN_TREE_GREEN": False, "tree_health": "STALE",
                "legacy_core_semantics": package.legacy_core_semantics(self.root),
                "current_basis": package.current_basis_status(self.root), "source_lean_count": 2,
                "staged_lean_count": 2, "machine_truth_anchors": [],
                "sqlite_snapshot": {"present": False}, "human_check": {"status": "fresh"}}

    def selection(self):
        report = {}
        files, excludes, pruned = package.discover_files(self.root, report)
        return set(files), report

    def test_legacy13_current0_are_separate(self):
        self.basis_fixture()
        cert = package.make_certification(self.summary(), {"pending": False})
        self.assertEqual(cert["schema_version"], 6)
        self.assertNotIn("SEMANTIC_CERTIFIED", cert)
        self.assertTrue(cert["LEGACY_CORE_LABELS_CERTIFIED"])
        self.assertEqual(cert["legacy_core_semantics"]["in_core_count"], 13)
        self.assertEqual(cert["legacy_core_semantics"]["label_certified_count"], 13)
        self.assertFalse(cert["CURRENT_BASIS_EXPORT_READY"])
        self.assertEqual(cert["current_basis"]["counts"]["basis_contracts"], 15)
        self.assertEqual(cert["current_basis"]["counts"]["scoped_export_ready"], 0)
        self.assertEqual(cert["thesis_completion"]["status"], "NOT_COMPLETE")
        self.assertFalse(cert["thesis_completion"]["full_claim_allowed"])
        self.assertFalse(cert["PACKAGE_CERTIFIED"])

    def test_counts_come_from_authority_not_prose(self):
        self.basis_fixture(legacy=2, assets=3)
        cert = package.make_certification(self.summary(), {"pending": False})
        self.assertEqual(cert["legacy_core_semantics"]["in_core_count"], 2)
        self.assertEqual(cert["current_basis"]["counts"]["basis_contracts"], 3)

    def test_unavailable_basis_is_not_fabricated_zero(self):
        status = package.current_basis_status(self.root)
        self.assertEqual(status["structure_check"], "UNAVAILABLE")
        self.assertIsNone(status["counts"])
        self.assertFalse(status["base_export_ready"])

    def test_old_broad_boolean_does_not_promote_current_basis(self):
        self.basis_fixture(legacy=1, assets=1)
        summary = self.summary()
        summary["SEMANTIC_CERTIFIED"] = True
        cert = package.make_certification(summary, {"pending": False})
        self.assertFalse(cert["CURRENT_BASIS_EXPORT_READY"])
        self.assertNotIn("SEMANTIC_CERTIFIED", cert)

    def test_pending_zip_never_certifies(self):
        self.basis_fixture(legacy=1, assets=1)
        summary = self.summary()
        summary["mode"] = "strict"
        cert = package.make_certification(summary, {"pending": True})
        self.assertFalse(cert["PACKAGE_CERTIFIED"])
        self.assertIn("zip post-build verification pending", cert["failures"])

    def test_reviewed_tmp_scratch_host_and_credential_paths_are_excluded(self):
        denied = ["tmp/probe.txt", "scratch/probe.md", "work/tmp/x.json", "work/scratch/x.lean",
                  "campaign/runtime/agent_bridge_audit.jsonl", "campaign/runtime/hook_audit.jsonl",
                  "tools/campaign/runtime/hook_audit.jsonl", "config/.env", "config/credentials.json",
                  "work/receipts/private.pem", "work/logs/rollout-host.jsonl"]
        for rel in denied:
            self.put(rel, "Synthetic unwanted material\n")
        self.put("docs/README.md", "Canonical documentation\n")
        files, report = self.selection()
        self.assertEqual(files, {"docs/README.md"})
        for rel in denied:
            self.assertTrue(package.should_exclude(rel)[0], rel)

    def test_historical_file_census_is_not_current_dependency(self):
        self.put_json("docs/architecture/OLD_CLEANUP.json", {"files": [{"path": "tmp/deleted.py", "sha256": "a" * 64}]})
        files, report = self.selection()
        self.assertIn("docs/architecture/OLD_CLEANUP.json", files)
        self.assertEqual(report["required_reference_failures"], [])

    def test_claims_downloaded_pages_and_raw_databases_are_excluded(self):
        for rel in ["work/session/test/task-claim.txt", "audit/test/external/wen1.raw",
                    "audit/test/external/openai_head.raw", "tools/coordinator/coordinator.db"]:
            self.put(rel, "Synthetic omitted material\n")
            self.assertTrue(package.should_exclude(rel)[0], rel)
        files, report = self.selection()
        self.assertEqual(files, set())

    def test_source_registry_config_resume_and_receipts_are_retained(self):
        wanted = ["FinitePGroups/Fresh.lean", "FinitePGroups/Nested/StillFresh.lean", "article/source.tex",
                  "article/source.png", "article/source.pdf", "docs/README.md", "config/coordinator.toml",
                  "work/receipts/check.json", "work/resume/task.md", "work/handoffs/task.json"]
        for rel in wanted:
            self.put(rel, "Synthetic evidence\n")
        self.rows("docs/registry/theorems.jsonl", [{"theorem_id": "THESIS-TEST"}])
        files, report = self.selection()
        self.assertTrue(set(wanted) | {"docs/registry/theorems.jsonl"} <= files)
        expected, truth = package.enumerate_expected(self.root)
        self.assertEqual(expected, {r for r in wanted if r.startswith("FinitePGroups/")})
        self.assertTrue(expected | truth <= files)

    def test_exact_registry_receipt_reference_recovers_raw_log(self):
        self.put("work/receipts/kernel.log", "SYNTHETIC NOT REAL LEAN VALIDATION\n")
        self.rows("docs/registry/base_certificates.jsonl", [{"raw_evidence": self.reference("work/receipts/kernel.log")}])
        files, report = self.selection()
        self.assertIn("work/receipts/kernel.log", files)
        self.assertEqual(report["evidence_added"]["work/receipts/kernel.log"], ["docs/registry/base_certificates.jsonl"])
        self.assertEqual(report["closure_status"], "REQUIRED_REFERENCES_PRESENT")

    def test_transaction_dependency_is_retained_without_whole_history(self):
        self.put("work/transactions/TX-needed.backup/row.bin", "SYNTHETIC backup evidence\n")
        self.put("work/transactions/TX-unrelated.backup/row.bin", "Unrelated historical backup\n")
        self.rows("docs/registry/findings.jsonl", [{"finding_id": "F-TEST", "backup": self.reference("work/transactions/TX-needed.backup/row.bin")}])
        files, report = self.selection()
        self.assertIn("work/transactions/TX-needed.backup/row.bin", files)
        self.assertNotIn("work/transactions/TX-unrelated.backup/row.bin", files)

    def test_markdown_link_keeps_source_and_receipt_closure(self):
        self.put("work/literature/source.tex", "Synthetic primary source\n")
        self.put("docs/README.md", "[source](../work/literature/source.tex)\n")
        files, report = self.selection()
        self.assertIn("work/literature/source.tex", files)

    def test_missing_bound_receipt_is_explicit(self):
        self.rows("docs/registry/base_certificates.jsonl", [{"kernel": {"path": "work/receipts/missing.log", "sha256": "a" * 64}}])
        files, report = self.selection()
        self.assertEqual(report["closure_status"], "INCOMPLETE")
        self.assertEqual(report["required_reference_failures"][0]["target"], "work/receipts/missing.log")

    def test_reference_does_not_override_credentials_exclusion(self):
        self.put("config/.env", "Synthetic sensitive placeholder\n")
        self.rows("docs/registry/base_certificates.jsonl", [{"evidence": self.reference("config/.env")}])
        files, report = self.selection()
        self.assertNotIn("config/.env", files)
        self.assertEqual(report["closure_status"], "INCOMPLETE")
        self.assertEqual(report["required_reference_failures"][0]["reason"], "private-credentials")

    def test_external_reference_is_never_read(self):
        self.put("docs/README.md", "[outside](../../outside.md)\n")
        self.assertIsNone(package.local_reference(self.root, "docs/README.md", "../../outside.md", True))

    def test_manifest_records_reasons_and_referrers(self):
        self.put("work/transactions/TX-needed.backup/row.bin", "SYNTHETIC\n")
        self.rows("docs/registry/findings.jsonl", [{"finding_id": "F-TEST", "evidence": self.reference("work/transactions/TX-needed.backup/row.bin")}])
        files, report = self.selection()
        with tempfile.TemporaryDirectory(prefix="audit-package-stage-synthetic-") as td:
            entries = package.stage_project_files(self.root, Path(td), sorted(files), report)
        e = next(e for e in entries if e["path"].startswith("work/transactions/"))
        self.assertEqual(e["reason"], "exact-local-evidence-reference")
        self.assertEqual(e["evidence_referenced_by"], ["docs/registry/findings.jsonl"])

    def test_optional_secret_check_never_serializes_match(self):
        value = "WLEASE2_" + "synthetic" * 5
        self.put("project/work/receipts/raw.txt", value)
        report = package.secret_check(self.root)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["findings"][0]["rule"], "lease-token")
        self.assertNotIn(value, json.dumps(report))

    def test_metadata_omits_raw_working_tree_diff(self):
        self.put("project/docs/README.md", "Synthetic frozen file\n")
        with patch.object(package, "run_cmd", return_value=(0, "Synthetic command status\n")) as command:
            package.generate_audit_meta(self.root, self.root, [], {}, [], {"mode": "diagnostic", "selection_scope": {"schema": "TEST"}})
        self.assertFalse(any("--binary" in call.args[0] for call in command.call_args_list))
        self.assertIn("omitted", (self.root / "audit_meta/GIT_DIFF.patch").read_text())
        self.assertEqual(json.loads((self.root / "audit_meta/SELECTION_SCOPE.json").read_text())["schema"], "TEST")

    def test_sqlite_backup_remains_consistent_and_source_unchanged(self):
        db = self.root / ".coord/state.sqlite"
        db.parent.mkdir()
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE synthetic(value TEXT)")
            conn.execute("INSERT INTO synthetic VALUES ('fixture only')")
            conn.commit()
        finally:
            conn.close()
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="audit-package-db-synthetic-") as td:
            entry, snapshot = package.snapshot_coord_db(self.root, Path(td))
            self.assertEqual(entry["path"], package.SNAPSHOT_REL)
            self.assertEqual(package.sqlite_quick_check(snapshot), "ok")
        self.assertEqual(hashlib.sha256(db.read_bytes()).hexdigest(), before)

    def test_historical_schema5_verifier_is_preserved(self):
        self.basis_fixture(legacy=1, assets=1)
        cert = package.make_certification(self.summary(), {"pending": False})
        cert["schema_version"] = 5
        cert["SEMANTIC_CERTIFIED"] = True
        with tempfile.TemporaryDirectory(prefix="audit-package-zip-synthetic-") as td:
            stage = Path(td)
            package.write_text(stage / package.CERT_REL, json.dumps(cert))
            entries = [{"path": package.CERT_REL, "size": (stage / package.CERT_REL).stat().st_size,
                        "sha256": package.sha256_file(stage / package.CERT_REL), "roles": ["AUDIT_METADATA"], "reason": "synthetic-test-only"}]
            info = "audit_meta/PACKAGE_INFO.json"
            package.write_text(stage / info, json.dumps({"schema_version": 5}))
            entries.append({"path": info, "size": (stage / info).stat().st_size,
                            "sha256": package.sha256_file(stage / info), "roles": ["AUDIT_METADATA"], "reason": "synthetic-test-only"})
            package.write_manifest_files(stage, entries)
            zpath = self.root / "synthetic.zip"
            package.build_zip(stage, zpath)
            self.assertEqual(package.verify_zip(zpath, False), [])


if __name__ == "__main__":
    unittest.main()
