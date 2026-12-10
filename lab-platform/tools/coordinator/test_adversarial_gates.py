#!/usr/bin/env python3
"""Adversarial test suite attacking the Lean Completion Gatekeeper.

Verifies that:
1. P -> P (fake identity theorem) is REJECTED as NOT FULL.
2. Debt -> P (fake_of_debt) is REJECTED as NOT FULL.
3. Structure containing Target is REJECTED as NOT FULL.
4. Classification oracle is REJECTED as NOT FULL.
5. Circular dependency chain A -> B -> C -> A is REJECTED.
6. External theorem declared via uncertified axiom is REJECTED.
7. Application domain slice disguised as full theorem is REJECTED.
8. Theorem name valid but type mismatched is REJECTED.
9. Notes declaring NOT VERIFIED / GHOST with FULL claim is REJECTED.
10. Truly closed theorems (e.g. Lemma 2.10) PASS (no false positives).
"""

from __future__ import annotations

import sys
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
coord_dir = ROOT / "tools" / "coordinator"
if str(coord_dir) not in sys.path:
    sys.path.insert(0, str(coord_dir))

from lean_audit import (
    ALLOWED_KERNEL_AXIOMS,
    LeanBinder,
    LeanDeclaration,
    LeanEnvironmentIndex,
    ProofTerminalStatus,
    audit_declaration_kernel_axioms,
    audit_declaration_signature,
    audit_notes_consistency,
    generate_theorem_receipt,
    determine_machine_status,
    kernel_axioms_cache_key,
    trace_lean_declaration_dependencies,
    verify_theorem_receipt,
)


class TestAdversarialGatekeeper(unittest.TestCase):
    _shared_index: LeanEnvironmentIndex | None = None

    @classmethod
    def setUpClass(cls):
        cls._shared_index = LeanEnvironmentIndex(root=ROOT)
        cls._shared_index.index_repo()

    def setUp(self):
        self.index = LeanEnvironmentIndex(root=ROOT)
        self.index.decls = dict(self._shared_index.decls)
        self.index.short_to_decls = {k: list(v) for k, v in self._shared_index.short_to_decls.items()}
        self.index.file_to_mod = dict(self._shared_index.file_to_mod)
        self.index.mod_to_file = dict(self._shared_index.mod_to_file)
        self.index.file_imports = {k: list(v) for k, v in self._shared_index.file_imports.items()}
        self.index.import_closure = {k: set(v) for k, v in self._shared_index.import_closure.items()}
        self.index._indexed = True

    def test_attack_1_p_implies_p(self):
        """Attack 1: theorem fake (h : Target) : Target := h"""
        # Register synthetic declaration in index
        fake_decl = LeanDeclaration(
            name="FinitePGroups.Thesis.fake_p_to_p",
            short_name="fake_p_to_p",
            kind="theorem",
            file_path="FinitePGroups/Thesis/Fake.lean",
            module="FinitePGroups.Thesis.Fake",
            line_number=1,
            universes="",
            binders=[LeanBinder(raw="(h : TargetProp)", names=["h"], type_str="TargetProp", bracket="()", is_hypothesis=True)],
            target_type="TargetProp",
            body="h",
            raw_signature="(h : TargetProp) : TargetProp",
            has_sorry=False,
        )
        self.index.decls[fake_decl.name] = fake_decl
        self.index.short_to_decls.setdefault(fake_decl.short_name, []).append(fake_decl)

        res = audit_declaration_signature(
            source_prop_decl="",
            proof_decl=fake_decl.name,
            proof_scope="AS_STATED",
            index=self.index,
        )
        self.assertFalse(res["is_terminal"], "Attack 1 (P -> P) must be rejected from FULL")
        self.assertEqual(res["determined_status"], ProofTerminalStatus.CONDITIONAL_REDUCTION.value)
        self.assertTrue(any("circular" in f for f in res["failures"]))

    def test_parser_ignores_named_argument_assignment(self):
        """A nested ``(G := H)`` must not truncate a theorem's target type."""
        decl = self.index.find_declaration(
            "FinitePGroups.Preliminaries.sourceL33_of_l216_direct"
        )
        self.assertIsNotNone(decl)
        self.assertEqual(decl.target_type, "sourceL33.{u} p")

        audit = audit_declaration_signature(
            source_prop_decl="FinitePGroups.Preliminaries.sourceL33",
            proof_decl=decl.name,
            proof_scope="APPLICATION_DOMAIN",
            index=self.index,
        )
        self.assertFalse(
            any("target_conclusion_mismatch" in failure for failure in audit["failures"]),
            audit["failures"],
        )

    def test_attack_2_debt_implies_target(self):
        """Attack 2: theorem fake_of_debt (h : TargetDebt) : Target := ..."""
        fake_debt = LeanDeclaration(
            name="FinitePGroups.Thesis.fake_of_debt",
            short_name="fake_of_debt",
            kind="theorem",
            file_path="FinitePGroups/Thesis/Fake.lean",
            module="FinitePGroups.Thesis.Fake",
            line_number=10,
            universes="",
            binders=[LeanBinder(raw="(h : TargetDebt)", names=["h"], type_str="TargetDebt", bracket="()", is_hypothesis=True)],
            target_type="TargetProp",
            body="h.elim",
            raw_signature="(h : TargetDebt) : TargetProp",
            has_sorry=False,
        )
        self.index.decls[fake_debt.name] = fake_debt
        self.index.short_to_decls.setdefault(fake_debt.short_name, []).append(fake_debt)

        res = audit_declaration_signature(
            source_prop_decl="",
            proof_decl=fake_debt.name,
            proof_scope="AS_STATED",
            index=self.index,
        )
        self.assertFalse(res["is_terminal"], "Attack 2 (Debt -> Target) must be rejected from FULL")
        self.assertEqual(res["determined_status"], ProofTerminalStatus.CONDITIONAL_REDUCTION.value)
        self.assertTrue(any("disqualified" in f or "load_bearing" in f for f in res["failures"]))

    def test_attack_3_structure_storing_target(self):
        """Attack 3: Structure directly holding Target passed as hypothesis."""
        fake_wrapper = LeanDeclaration(
            name="FinitePGroups.Thesis.fake_wrapped_debt",
            short_name="fake_wrapped_debt",
            kind="theorem",
            file_path="FinitePGroups/Thesis/Fake.lean",
            module="FinitePGroups.Thesis.Fake",
            line_number=20,
            universes="",
            binders=[LeanBinder(raw="(w : ClassificationDebtHolder)", names=["w"], type_str="ClassificationDebtHolder", bracket="()", is_hypothesis=True)],
            target_type="sourceT317",
            body="w.target",
            raw_signature="(w : ClassificationDebtHolder) : sourceT317",
            has_sorry=False,
        )
        self.index.decls[fake_wrapper.name] = fake_wrapper
        self.index.short_to_decls.setdefault(fake_wrapper.short_name, []).append(fake_wrapper)

        res = audit_declaration_signature(
            source_prop_decl="FinitePGroups.Thesis.sourceT317",
            proof_decl=fake_wrapper.name,
            proof_scope="AS_STATED",
            index=self.index,
        )
        self.assertFalse(res["is_terminal"], "Attack 3 (Wrapped debt) must be rejected from FULL")
        self.assertTrue(any("load_bearing" in f or "extra_unauthorized" in f for f in res["failures"]))

    def test_attack_4_classification_oracle(self):
        """Attack 4: Hypothesis is an external unproved classification oracle."""
        fake_oracle = LeanDeclaration(
            name="FinitePGroups.Thesis.fake_via_oracle",
            short_name="fake_via_oracle",
            kind="theorem",
            file_path="FinitePGroups/Thesis/Fake.lean",
            module="FinitePGroups.Thesis.Fake",
            line_number=30,
            universes="",
            binders=[LeanBinder(raw="(oracle : ClassificationOracle p)", names=["oracle"], type_str="ClassificationOracle p", bracket="()", is_hypothesis=True)],
            target_type="sourceT311InFamily G p r s t",
            body="oracle G",
            raw_signature="(oracle : ClassificationOracle p) : sourceT311InFamily G p r s t",
            has_sorry=False,
        )
        self.index.decls[fake_oracle.name] = fake_oracle
        self.index.short_to_decls.setdefault(fake_oracle.short_name, []).append(fake_oracle)

        res = audit_declaration_signature(
            source_prop_decl="FinitePGroups.Thesis.sourceT311",
            proof_decl=fake_oracle.name,
            proof_scope="AS_STATED",
            index=self.index,
        )
        self.assertFalse(res["is_terminal"], "Attack 4 (Classification oracle) must be rejected from FULL")
        self.assertTrue(any("load_bearing" in f or "extra_unauthorized" in f for f in res["failures"]))

    def test_attack_5_circular_dependency_chain(self):
        """Attack 5: Circular dependency chain A -> B -> C -> A."""
        mod = "FinitePGroups.Thesis.Circular"
        file_path = "FinitePGroups/Thesis/Circular.lean"
        self.index.file_to_mod[file_path] = mod
        self.index.import_closure[file_path] = {mod}

        circA = LeanDeclaration(
            name=f"{mod}.circA", short_name="circA", kind="theorem", file_path=file_path, module=mod,
            line_number=1, universes="", binders=[], target_type="Prop", body="circB", raw_signature=": Prop",
        )
        circB = LeanDeclaration(
            name=f"{mod}.circB", short_name="circB", kind="theorem", file_path=file_path, module=mod,
            line_number=5, universes="", binders=[], target_type="Prop", body="circC", raw_signature=": Prop",
        )
        circC = LeanDeclaration(
            name=f"{mod}.circC", short_name="circC", kind="theorem", file_path=file_path, module=mod,
            line_number=10, universes="", binders=[], target_type="Prop", body="circA", raw_signature=": Prop",
        )
        for c in (circA, circB, circC):
            self.index.decls[c.name] = c
            self.index.short_to_decls.setdefault(c.short_name, []).append(c)

        # Tracing circA traverses the loop without hanging
        ok, issues, visited = trace_lean_declaration_dependencies(circA.name, index=self.index)
        self.assertIn(circA.name, visited)
        self.assertIn(circB.name, visited)
        self.assertIn(circC.name, visited)

    def test_attack_6_external_axiom_placeholder(self):
        """Attack 6: External theorem depending on sorry/debt in dependency."""
        mod = "FinitePGroups.Thesis.AxiomAttack"
        file_path = "FinitePGroups/Thesis/AxiomAttack.lean"
        self.index.file_to_mod[file_path] = mod
        self.index.import_closure[file_path] = {mod}

        unproved = LeanDeclaration(
            name=f"{mod}.unproved_helper", short_name="unproved_helper", kind="theorem",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="sorry", raw_signature=": Prop", has_sorry=True,
        )
        consumer = LeanDeclaration(
            name=f"{mod}.consumer_thm", short_name="consumer_thm", kind="theorem",
            file_path=file_path, module=mod, line_number=5, universes="", binders=[],
            target_type="Prop", body="unproved_helper", raw_signature=": Prop", has_sorry=False,
        )
        self.index.decls[unproved.name] = unproved
        self.index.decls[consumer.name] = consumer
        self.index.short_to_decls.setdefault(unproved.short_name, []).append(unproved)
        self.index.short_to_decls.setdefault(consumer.short_name, []).append(consumer)

        ok, issues, _ = trace_lean_declaration_dependencies(consumer.name, index=self.index)
        self.assertFalse(ok, "Proof depending on sorry must fail dependency check")
        self.assertTrue(any("sorry" in iss for iss in issues))

    def test_attack_7_application_slice_disguised_as_full(self):
        """Attack 7: _of_le_three or slice claiming SOURCE_PROOF_FULL."""
        slice_decl = LeanDeclaration(
            name="FinitePGroups.Thesis.source_of_le_three",
            short_name="source_of_le_three",
            kind="theorem",
            file_path="FinitePGroups/Thesis/Fake.lean",
            module="FinitePGroups.Thesis.Fake",
            line_number=50,
            universes="",
            binders=[LeanBinder(raw="(hle : p ≤ 3)", names=["hle"], type_str="p ≤ 3", bracket="()", is_hypothesis=True)],
            target_type="sourceTarget p",
            body="decide",
            raw_signature="(hle : p ≤ 3) : sourceTarget p",
            has_sorry=False,
        )
        self.index.decls[slice_decl.name] = slice_decl
        self.index.short_to_decls.setdefault(slice_decl.short_name, []).append(slice_decl)

        res = audit_declaration_signature(
            source_prop_decl="FinitePGroups.Thesis.sourceTarget",
            proof_decl=slice_decl.name,
            proof_scope="AS_STATED",
            index=self.index,
        )
        self.assertFalse(res["is_terminal"], "Attack 7 (Slice disguised as full) must be rejected")
        self.assertTrue(any("disqualified" in f for f in res["failures"]))

    def test_attack_8_notes_contradicting_full_claim(self):
        """Attack 8: Notes state NOT VERIFIED or GHOST while status claims SOURCE_PROOF_FULL."""
        row = {
            "theorem_id": "THESIS-FAKE",
            "source_prop_decl": "FinitePGroups.Preliminaries.Lemma210.lemma210_three_way",
            "proof_decl": "FinitePGroups.Preliminaries.Lemma210.lemma210_three_way",
            "proof_scope": "AS_STATED",
            "proof_terminal_status": "SOURCE_PROOF_FULL",
            "notes": "NOT 2.10 VERIFIED; GHOST; do not invent; OPEN",
        }
        receipt = generate_theorem_receipt(row, index=self.index)
        self.assertFalse(receipt["is_terminal"], "Receipt must fail when notes contradict terminal status")
        self.assertEqual(receipt["receipt_verdict"], "FAIL_TERMINAL_REJECTED")

    def test_positive_10_genuine_closed_proofs(self):
        """Positive Test: Truly closed proofs (Lemma 2.10, Lemma 2.12) must PASS without false positive."""
        l210_decl = self.index.find_declaration("FinitePGroups.Preliminaries.lemma210ThreeWayIff_holds")
        self.assertIsNotNone(l210_decl, "lemma210ThreeWayIff_holds must be found in codebase")
        res210 = audit_declaration_signature(
            source_prop_decl="FinitePGroups.Preliminaries.Lemma210ThreeWayIff",
            proof_decl="FinitePGroups.Preliminaries.lemma210ThreeWayIff_holds",
            proof_scope="AS_STATED",
            notes="kernel-checked 3-way equivalence",
            index=self.index,
        )
        self.assertTrue(res210["is_terminal"], f"lemma210ThreeWayIff_holds must pass declaration audit: {res210.get('failures')}")
        self.assertEqual(res210["determined_status"], ProofTerminalStatus.SOURCE_PROOF_FULL.value)

        dep_ok, dep_issues, _ = trace_lean_declaration_dependencies(
            "FinitePGroups.Preliminaries.lemma210ThreeWayIff_holds", index=self.index
        )
        self.assertTrue(dep_ok, f"lemma210ThreeWayIff_holds dependencies must be clean, got issues: {dep_issues}")

    def test_attack_9_custom_axiom_or_opaque(self):
        """Attack 9: Custom axiom or opaque must be rejected both statically and via kernel check."""
        mod = "FinitePGroups.Thesis.AxiomAttack"
        file_path = "FinitePGroups/Thesis/AxiomAttack.lean"
        self.index.file_to_mod[file_path] = mod
        self.index.import_closure[file_path] = {mod}

        evil_ax = LeanDeclaration(
            name=f"{mod}.evil_custom_axiom", short_name="evil_custom_axiom", kind="axiom",
            file_path=file_path, module=mod, line_number=20, universes="", binders=[],
            target_type="TargetProp", body="", raw_signature=": TargetProp", has_sorry=False,
        )
        evil_opaque = LeanDeclaration(
            name=f"{mod}.evil_custom_opaque", short_name="evil_custom_opaque", kind="opaque",
            file_path=file_path, module=mod, line_number=25, universes="", binders=[],
            target_type="TargetProp", body="", raw_signature=": TargetProp", has_sorry=False,
        )
        thm_ax = LeanDeclaration(
            name=f"{mod}.thm_using_axiom", short_name="thm_using_axiom", kind="theorem",
            file_path=file_path, module=mod, line_number=30, universes="", binders=[],
            target_type="TargetProp", body="evil_custom_axiom", raw_signature=": TargetProp", has_sorry=False,
        )
        thm_opaque = LeanDeclaration(
            name=f"{mod}.thm_using_opaque", short_name="thm_using_opaque", kind="theorem",
            file_path=file_path, module=mod, line_number=35, universes="", binders=[],
            target_type="TargetProp", body="evil_custom_opaque", raw_signature=": TargetProp", has_sorry=False,
        )
        for d in (evil_ax, evil_opaque, thm_ax, thm_opaque):
            self.index.decls[d.name] = d
            self.index.short_to_decls.setdefault(d.short_name, []).append(d)

        # 9a: Direct declaration audit of an axiom / opaque
        res_ax = audit_declaration_signature(
            source_prop_decl="TargetProp", proof_decl=evil_ax.name, proof_scope="AS_STATED", index=self.index
        )
        self.assertFalse(res_ax["is_terminal"])
        self.assertTrue(any("proof_decl_is_custom_axiom" in f for f in res_ax["failures"]))

        res_op = audit_declaration_signature(
            source_prop_decl="TargetProp", proof_decl=evil_opaque.name, proof_scope="AS_STATED", index=self.index
        )
        self.assertFalse(res_op["is_terminal"])
        self.assertTrue(any("proof_decl_is_custom_opaque" in f for f in res_op["failures"]))

        # 9b: Tracing dependencies into axiom / opaque
        ok_ax, iss_ax, _ = trace_lean_declaration_dependencies(thm_ax.name, index=self.index)
        self.assertFalse(ok_ax)
        self.assertTrue(any("custom_axiom_in_dependency" in iss for iss in iss_ax))

        ok_op, iss_op, _ = trace_lean_declaration_dependencies(thm_opaque.name, index=self.index)
        self.assertFalse(ok_op)
        self.assertTrue(any("custom_axiom_in_dependency" in iss for iss in iss_op))

        # 9c: Kernel axiom audit rejecting non-standard axiom
        thm_bad_kernel = LeanDeclaration(
            name=f"{mod}.thm_bad_kernel_axiom", short_name="thm_bad_kernel_axiom", kind="theorem",
            file_path=file_path, module=mod, line_number=40, universes="", binders=[],
            target_type="TargetProp", body="decide", raw_signature=": TargetProp", has_sorry=False,
        )
        thm_bad_kernel.kernel_axioms = ["propext", "Classical.choice", "Quot.sound", "Custom.axiom"]
        self.index.decls[thm_bad_kernel.name] = thm_bad_kernel
        self.index.short_to_decls.setdefault(thm_bad_kernel.short_name, []).append(thm_bad_kernel)

        k_ok, k_issues, _ = audit_declaration_kernel_axioms(thm_bad_kernel.name, index=self.index, root=ROOT)
        self.assertFalse(k_ok)
        self.assertIn("disallowed_kernel_axiom:Custom.axiom", k_issues)

    def test_attack_10_source_literal_tampering(self):
        """Attack 10: Modifying source paper literal/excerpt changes hash and fails verification."""
        theorems_path = ROOT / "docs" / "registry" / "theorems.jsonl"
        lines = [json.loads(l) for l in theorems_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        r210 = [r for r in lines if r.get("theorem_id") == "THESIS-L2.10"][0]
        # Source binding is tested without a separate native qualification.
        source_row = dict(r210, proof_terminal_status="OPEN")
        rec1 = generate_theorem_receipt(source_row, index=self.index)
        self.assertEqual(rec1["receipt_verdict"], "NON_TERMINAL_HONEST")
        self.assertIsNone(rec1["kernel_axioms"]["clean"])
        baseline_ok, baseline_issues = verify_theorem_receipt(rec1, root=ROOT)
        self.assertTrue(baseline_ok, baseline_issues)

        # Modifying source literal changes statement hash
        tampered_row = dict(source_row)
        tampered_row["source_literal"] = "article/metacyclic-maximal-subgroup/source-faithful/main.tex:L1-L2"
        rec2 = generate_theorem_receipt(tampered_row, index=self.index)
        self.assertNotEqual(rec1["source_statement_hash"], rec2["source_statement_hash"])
        self.assertNotEqual(rec1["source_excerpt_sha256"], rec2["source_excerpt_sha256"])

        # Modifying the integrity-checked source receipt fails verification
        tampered_rec = dict(rec1)
        tampered_rec["source_statement_hash"] = "0" * 64
        v_ok, v_issues = verify_theorem_receipt(tampered_rec, root=ROOT)
        self.assertFalse(v_ok)
        self.assertTrue(any("source_statement_hash_mismatch" in iss for iss in v_issues))

    def test_attack_11_proof_body_mutation_not_cached(self):
        """Attack 11 (B02): mutating a proof body must invalidate the kernel-axiom verdict.

        Before the fix the in-memory cache was keyed only by declaration name and
        the disk fast path matched only name + type signature, so a verdict
        computed for the original body kept returning clean after the body was
        swapped for an unknown identifier (reproduced as PASS_TERMINAL_CERTIFIED).
        """
        mod = "FinitePGroups.Thesis.BodyMutation"
        file_path = "FinitePGroups/Thesis/BodyMutation.lean"
        self.index.file_to_mod[file_path] = mod
        self.index.mod_to_file[mod] = file_path
        self.index.import_closure[file_path] = {mod}

        decl = LeanDeclaration(
            name=f"{mod}.victim_theorem", short_name="victim_theorem", kind="theorem",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="TargetProp", body="by trivial", raw_signature=": TargetProp",
            has_sorry=False,
        )
        decl.kernel_axioms = list(ALLOWED_KERNEL_AXIOMS)
        self.index.decls[decl.name] = decl
        self.index.short_to_decls.setdefault(decl.short_name, []).append(decl)

        ok, issues, _ = audit_declaration_kernel_axioms(decl.name, index=self.index, root=ROOT)
        self.assertTrue(ok, f"original body audits clean, got {issues}")

        # The content key must move when the proof body moves.
        key_before = kernel_axioms_cache_key(decl.name, decl, self.index, ROOT)
        decl.body = "by exact auditor_missing_proof"
        key_after = kernel_axioms_cache_key(decl.name, decl, self.index, ROOT)
        self.assertNotEqual(key_before, key_after, "proof-body change must change the cache key")

        # Same declaration name, new body: the cached clean verdict must not be reused.
        decl.kernel_axioms = ["Custom.axiom"]
        ok2, issues2, _ = audit_declaration_kernel_axioms(decl.name, index=self.index, root=ROOT)
        self.assertFalse(ok2, "mutated proof body must not reuse the cached clean verdict")
        self.assertTrue(any("Custom.axiom" in i for i in issues2), issues2)

    def test_attack_12_missing_declaration_fails_closed(self):
        """Attack 12 (B02): an unknown declaration must never be reported clean."""
        ok, issues, _ = audit_declaration_kernel_axioms(
            "FinitePGroups.Thesis.definitely_not_a_declaration", index=self.index, root=ROOT
        )
        self.assertFalse(ok, "a missing declaration is not kernel evidence")
        self.assertTrue(any("declaration_not_found" in i for i in issues), issues)

    def test_l36_bare_counterexample_does_not_close_contextual_source(self):
        """Frozen R2 contextual correction; no new kernel or original-domain credit."""
        import hashlib
        fixture = ROOT / (
            "work/session/R14-20261128/req066-p2-full-regression-repair-v1/"
            "counterexample-status-repair01/l36-r2-original-row.json")
        raw = fixture.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "2bfebed03a57f9b2c2adb4cec6493c030dc865f5f1795db2fb7d1241b315814e")
        row = json.loads(raw)
        self.assertEqual(row["proof_terminal_status"], "PARTIAL_PROOF")
        self.assertEqual((row["source_prop_decl"], row["proof_decl"]), ("", ""))
        self.assertEqual(determine_machine_status(row, index=self.index), "PARTIAL_PROOF")
        audit = audit_declaration_signature(
            row["source_prop_decl"], row["proof_decl"],
            proof_scope=row["proof_scope"], notes=row["notes"], index=self.index)
        self.assertFalse(audit["is_terminal"])
        receipt = generate_theorem_receipt(row, index=self.index)
        self.assertFalse(receipt["is_terminal"])
        self.assertEqual(receipt["receipt_verdict"], "NON_TERMINAL_HONEST")
        self.assertEqual(receipt["machine_determined_status"], "PARTIAL_PROOF")
        self.assertIsNone(receipt["kernel_axioms"]["clean"])
        self.assertEqual(receipt["contract_witness"], {})

    def test_counterexample_status_requires_bound_negation_and_clean_context(self):
        """Static bare-fragment classification; never native or contextual proof."""
        from copy import copy
        from unittest.mock import patch
        row = {
            "source_prop_decl": "FinitePGroups.Preliminaries.sourceL36",
            "proof_decl": "FinitePGroups.Preliminaries.t017_not_sourceL36",
            "proof_scope": "COUNTEREXAMPLE", "source_type": "THESIS_RESULT",
            "semantic_verdict": "REJECTED_AS_STATED", "notes": ""}
        self.assertEqual(determine_machine_status(row, index=self.index),
                         ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value)
        for changed in (
            {"source_prop_decl": ""}, {"proof_decl": ""},
            {"proof_decl": "FinitePGroups.Preliminaries.lemma210ThreeWayIff_holds"},
            {"semantic_verdict": "PARTIAL_SUPPORT"}):
            with self.subTest(changed=changed):
                self.assertEqual(determine_machine_status(dict(row, **changed), index=self.index),
                                 "PARTIAL_PROOF")
        proof = self.index.find_declaration(row["proof_decl"])
        self.assertIsNotNone(proof)
        poisoned = copy(proof)
        poisoned.has_sorry = True
        with patch.dict(self.index.decls, {row["proof_decl"]: poisoned}):
            self.assertEqual(determine_machine_status(row, index=self.index), "PARTIAL_PROOF")

    def test_attack_13_weak_disjunction_conclusion(self):
        """Attack 13 (B01): Weak conclusion attack Target ∨ True must be rejected."""
        mod = "FinitePGroups.Thesis.WeakDisjunction"
        file_path = "FinitePGroups/Thesis/WeakDisjunction.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.proofGoal", short_name="proofGoal", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="sourceGoal ∨ True", body="Or.inr trivial", raw_signature=": sourceGoal ∨ True",
            has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl

        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("disjunction weakening" in f for f in res["failures"]), res["failures"])

    def test_attack_14_trivial_true_conclusion(self):
        """Attack 14 (B01): Trivial True conclusion must be rejected when expecting substantive Prop."""
        mod = "FinitePGroups.Thesis.TrivialTrue"
        file_path = "FinitePGroups/Thesis/TrivialTrue.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.proofGoal", short_name="proofGoal", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="True", body="trivial", raw_signature=": True", has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl

        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("trivially True" in f for f in res["failures"]), res["failures"])

    def test_attack_15_unapplied_implication(self):
        """Attack 15 (B01): Unapplied implication P → P must be rejected when expecting P."""
        mod = "FinitePGroups.Thesis.UnappliedImplication"
        file_path = "FinitePGroups/Thesis/UnappliedImplication.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.proofGoal", short_name="proofGoal", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="sourceGoal → sourceGoal", body="fun h => h", raw_signature=": sourceGoal → sourceGoal",
            has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl

        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("unapplied implication" in f for f in res["failures"]), res["failures"])

    def test_attack_16_fact_target_typeclass_attack(self):
        """Attack 16 (B02): Hidden premise via [Fact SourceGoal] must be detected as circular/unauthorized."""
        mod = "FinitePGroups.Thesis.FactAttack"
        file_path = "FinitePGroups/Thesis/FactAttack.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.proofGoal", short_name="proofGoal", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="",
            binders=[LeanBinder(raw="[h : Fact sourceGoal]", names=["h"], type_str="Fact sourceGoal", bracket="[]", is_typeclass=True)],
            target_type="sourceGoal", body="h.out", raw_signature="[h : Fact sourceGoal] : sourceGoal",
            has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl

        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("circular" in f or "unauthorized_typeclass" in f for f in res["failures"]), res["failures"])

    def test_attack_17_missing_source_file_receipt(self):
        """Attack 17 (B05): Receipt citing non-existent source file must be intercepted."""
        fake_receipt = {
            "schema_version": "THEOREM_RECEIPT_V2",
            "theorem_id": "THESIS-TEST-B05",
            "source_literal": "article/non_existent_file.tex:L1-L10",
            "source_file": "article/non_existent_file.tex",
            "source_file_sha256": "0" * 64,
            "source_line_range": "L1-L10",
            "source_excerpt_sha256": "0" * 64,
            "source_statement_hash": "0" * 64,
            "source_prop_decl": "FinitePGroups.Thesis.test",
            "lean_statement_hash": "0" * 64,
            "proof_decl": "FinitePGroups.Thesis.test",
            "proof_type_hash": "0" * 64,
            "proof_scope": "AS_STATED",
            "claimed_status": "SOURCE_PROOF_FULL",
            "machine_determined_status": "SOURCE_PROOF_FULL",
            "is_terminal": True,
            "receipt_verdict": "PASS_TERMINAL_CERTIFIED",
            "kernel_axioms": {"clean": True, "axioms": ["propext"], "issues": []},
            "assumption_delta": {"source_assumptions": [], "proof_assumptions": [], "extra_assumptions": []},
            "dependency_closure": {"clean": True, "dependencies_scanned": 1, "issues": []},
            "notes_consistency": {"clean": True, "flags": []},
            "failures": [],
            "receipt_sha256": "0" * 64,
        }
        v_ok, v_issues = verify_theorem_receipt(fake_receipt, root=ROOT)
        self.assertFalse(v_ok)
        self.assertTrue(any("source_file_missing" in iss for iss in v_issues), v_issues)

    def test_attack_18_negative_cache_ttl_and_posix_keys(self):
        """Attack 18 (A08 / A09): Neg cache TTL backoff for transient errors; POSIX path consistency."""
        from build_neg_cache import NegCacheFailureKind, should_refuse
        import time

        now = time.time()
        # 1. Deterministic LEAN_PROOF failure has no TTL (permanent refusal for identical key)
        perm_entry = {"kind": NegCacheFailureKind.LEAN_PROOF.value, "timestamp": now - 1000}
        refuse_perm, reason_perm = should_refuse(perm_entry, now)
        self.assertTrue(refuse_perm)
        self.assertEqual(reason_perm, NegCacheFailureKind.LEAN_PROOF.value)

        # 2. Transient TIMEOUT_RESOURCE failure expires after 300s TTL
        stale_timeout = {"kind": NegCacheFailureKind.TIMEOUT_RESOURCE.value, "timestamp": now - 350}
        refuse_stale, _ = should_refuse(stale_timeout, now)
        self.assertFalse(refuse_stale, "Stale timeout entry (>300s) must not refuse new builds")

        fresh_timeout = {"kind": NegCacheFailureKind.TIMEOUT_RESOURCE.value, "timestamp": now - 50}
        refuse_fresh, reason_fresh = should_refuse(fresh_timeout, now)
        self.assertTrue(refuse_fresh, "Fresh timeout entry (<300s) should refuse during backoff")
        self.assertEqual(reason_fresh, NegCacheFailureKind.TIMEOUT_RESOURCE.value)

    def test_attack_19_short_name_cross_namespace(self):
        """Attack 19 (T01): same short name in another namespace must not authorize."""
        mod = "FinitePGroups.Thesis.ShortNs"
        file_path = "FinitePGroups/Thesis/ShortNs.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.NS1.Target", short_name="Target", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        other_ns = LeanDeclaration(
            name="Other.NS.Target", short_name="Target", kind="def",
            file_path=file_path, module=mod, line_number=2, universes="", binders=[],
            target_type="Prop", body="False", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.proofOther", short_name="proofOther", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="Other.NS.Target", body="trivial", raw_signature=": Other.NS.Target",
            has_sorry=False,
        )
        for d in (source_decl, other_ns, bad_decl):
            self.index.decls[d.name] = d
            self.index.short_to_decls.setdefault(d.short_name, []).append(d)

        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("target_conclusion_mismatch" in f for f in res["failures"]), res["failures"])

        # Ambiguous bare short name must fail closed in find_declaration
        self.assertIsNone(self.index.find_declaration("Target"))

    def test_attack_20_conjunctive_true_padding(self):
        """Attack 20 (B01): P ∧ True is not an exact fill of P."""
        mod = "FinitePGroups.Thesis.ConjPad"
        file_path = "FinitePGroups/Thesis/ConjPad.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.padded", short_name="padded", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="sourceGoal ∧ True", body="And.intro h trivial",
            raw_signature=": sourceGoal ∧ True", has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl
        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("exact fill" in f or "target_conclusion_mismatch" in f for f in res["failures"]), res["failures"])

    def test_attack_21_outer_pass_inner_nonterminal_receipt(self):
        """Attack 21 (T03): outer PASS with inner nonterminal/failures must be rejected."""
        import hashlib
        import tempfile
        from pathlib import Path as P
        from completion_evidence import _validate_evidence

        with tempfile.TemporaryDirectory() as td:
            root = P(td)
            rec_path = root / "receipt.json"
            rec_path.write_text(json.dumps({
                "schema_version": "AXIOM_AUDIT_V1",
                "source_snapshot_sha256": "0" * 64,
                "contract_id": "test_contract",
                "toolchain": "leanprover/lean4:v4.34.0-rc1",
                "verdict": "PASS_TERMINAL_CERTIFIED",
                "is_terminal": False,
                "failures": ["circular_hypothesis_equals_target"],
                "machine_determined_status": "PARTIAL_PROOF",
            }), encoding="utf-8")
            sha = hashlib.sha256(rec_path.read_bytes()).hexdigest()
            fail = _validate_evidence(root, "axiom_audit", {"status": "PASS", "receipt": str(rec_path), "sha256": sha})
            self.assertIsNotNone(fail)
            self.assertIn(fail["code"], {
                "axiom_audit:RECEIPT_INNER_FAILURES",
                "axiom_audit:RECEIPT_INNER_NONTERMINAL",
            })

            hollow = root / "hollow.json"
            hollow.write_text(json.dumps({
                "schema_version": "LEAN_TREE_V1",
                "source_snapshot_sha256": "0" * 64,
                "contract_id": "test_contract",
                "toolchain": "leanprover/lean4:v4.34.0-rc1",
                "verdict": "PASS",
                "status": "PASS",
            }), encoding="utf-8")
            sha2 = hashlib.sha256(hollow.read_bytes()).hexdigest()
            fail2 = _validate_evidence(root, "lean_tree_green", {"status": "PASS", "receipt": str(hollow), "sha256": sha2})
            self.assertIsNotNone(fail2)
            self.assertEqual(fail2["code"], "lean_tree_green:RECEIPT_HOLLOW_PASS")

    def test_attack_22_shared_namespace_prefix_not_enough(self):
        """Attack 22 (B01): FinitePGroups.* prefix must not match unrelated conclusions."""
        mod = "FinitePGroups.Thesis.PrefixAttack"
        file_path = "FinitePGroups/Thesis/PrefixAttack.lean"
        source_decl = LeanDeclaration(
            name="FinitePGroups.Thesis.sourceGoal", short_name="sourceGoal", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="", binders=[],
            target_type="Prop", body="True", raw_signature=": Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name="FinitePGroups.Other.proofB", short_name="proofB", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="", binders=[],
            target_type="FinitePGroups.Helper.conclusion", body="h",
            raw_signature=": FinitePGroups.Helper.conclusion", has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl
        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"], res["failures"])

    def test_attack_23_multiline_variable_ticket_rejection(self):
        """Attack 23 (FPG5-001): multilineTicket in section variable block must be rejected."""
        mod = "FinitePGroups.Thesis.MultilineAttack"
        file_path = "FinitePGroups/Thesis/MultilineAttack.lean"
        source_decl = LeanDeclaration(
            name=f"{mod}.Source", short_name="Source", kind="def",
            file_path=file_path, module=mod, line_number=1, universes="",
            binders=[LeanBinder(raw="(n : Nat)", names=["n"], type_str="Nat", bracket="()")],
            target_type="Prop", body="n = 0", raw_signature="(n : Nat) : Prop", has_sorry=False,
        )
        bad_decl = LeanDeclaration(
            name=f"{mod}.multilineTicket", short_name="multilineTicket", kind="theorem",
            file_path=file_path, module=mod, line_number=10, universes="",
            binders=[
                LeanBinder(raw="{n : Nat}", names=["n"], type_str="Nat", bracket="{}"),
                LeanBinder(raw="(ticket : Source n)", names=["ticket"], type_str="Source n", bracket="()"),
            ],
            target_type="Source n", body="ticket",
            raw_signature=": Source n", has_sorry=False,
        )
        self.index.decls[source_decl.name] = source_decl
        self.index.decls[bad_decl.name] = bad_decl
        res = audit_declaration_signature(source_decl.name, bad_decl.name, proof_scope="AS_STATED", index=self.index)
        self.assertFalse(res["is_terminal"])
        self.assertTrue(any("circular" in f or "unauthorized" in f for f in res["failures"]), res["failures"])

    def test_positive_24_unused_section_variable_not_pulled_in(self):
        """Positive 24 (FPG5-001): unused section variable must not pollute declaration binders."""
        import tempfile
        probe_source = (
            "namespace Probe\n"
            "def TrueSource (n : Nat) : Prop := n = n\n"
            "section\n"
            "variable {n : Nat} (irrelevantWitness : n = 0)\n"
            "theorem unusedPremise : TrueSource n := rfl\n"
            "end\n"
            "end Probe\n"
        )
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "FinitePGroups").mkdir()
            (r / "FinitePGroups/Probe.lean").write_text(probe_source, encoding="utf-8")
            idx = LeanEnvironmentIndex(root=r)
            idx.index_repo()
            decl = idx.find_declaration("Probe.unusedPremise")
            self.assertIsNotNone(decl)
            self.assertEqual([b.names for b in decl.binders], [["n"]])
            res = audit_declaration_signature("Probe.TrueSource", "Probe.unusedPremise", proof_scope="AS_STATED", index=idx)
            self.assertTrue(res["is_terminal"])
            self.assertEqual(res["failures"], [])


if __name__ == "__main__":
    unittest.main()
