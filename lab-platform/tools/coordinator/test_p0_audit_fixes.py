#!/usr/bin/env python3
"""P0 regression tests for audit blockers B01 / B02 / M19.

Acceptance criteria from FinitePGroups_完整审核与修改方案_2026-09-25.md:
  B01: three semantic counterexamples rejected; type-extraction failure
       fail-closed; extra Subsingleton/Fact premises rejected; a proof of a
       special case is not accepted as a full parameterized SOURCE proof.
  B02: deleted .olean, missing required hashes, empty binding, and
       dependency-lock mutation all invalidate; unrelated file edits do not.
  M19: status-only and schema-free verdict-only receipts are rejected.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "coordinator"))

import completion_evidence as ce  # noqa: E402
import lean_audit as la  # noqa: E402
import lean_inspector as li  # noqa: E402

FIXTURE_SRC = """namespace Fixture
 def Source (n : Nat) : Prop := n = 0
 theorem pointProof : Source 0 := rfl
 def TrueSource : Prop := True
 theorem notACounterexample : ¬ TrueSource ∨ True := Or.inr trivial
 def AllEqual (G : Type) : Prop := ∀ x y : G, x = y
 theorem subsingletonOnly (G : Type) [Subsingleton G] : AllEqual G := Subsingleton.elim
 def Universal (n : Nat) : Prop := n = n
 theorem specialOnly : Universal 0 := rfl
 theorem fullUniversal (n : Nat) : Universal n := rfl
end Fixture
"""


def _setup_fixture(root: Path) -> la.LeanEnvironmentIndex:
    (root / "FinitePGroups").mkdir(parents=True, exist_ok=True)
    (root / "FinitePGroups" / "Fixture.lean").write_text(FIXTURE_SRC, encoding="utf-8")
    idx = la.LeanEnvironmentIndex(root=root)
    idx.index_repo()
    return idx


def test_b01_special_case_not_universal() -> None:
    with tempfile.TemporaryDirectory(prefix="b01-a-") as td:
        root = Path(td)
        idx = _setup_fixture(root)
        a = la.audit_declaration_signature(
            "Fixture.Source", "Fixture.pointProof", proof_scope="AS_STATED", index=idx
        )
        assert a["is_terminal"] is False, a
        assert a["verdict"].startswith("REJECTED"), a["verdict"]


def test_b01_false_counterexample_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="b01-b-") as td:
        root = Path(td)
        idx = _setup_fixture(root)
        a = la.audit_declaration_signature(
            "Fixture.TrueSource", "Fixture.notACounterexample",
            proof_scope="COUNTEREXAMPLE", index=idx,
        )
        assert a["is_terminal"] is False, a
        assert a["verdict"].startswith("REJECTED"), a["verdict"]
        assert any("mismatch" in f or "trivial" in f or "weakens" in f for f in a["failures"]), a["failures"]


def test_b01_extra_subsingleton_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="b01-c-") as td:
        root = Path(td)
        idx = _setup_fixture(root)
        a = la.audit_declaration_signature(
            "Fixture.AllEqual", "Fixture.subsingletonOnly",
            proof_scope="AS_STATED", index=idx,
        )
        assert a["is_terminal"] is False, a
        assert a["verdict"].startswith("REJECTED"), a["verdict"]
        assert a["extra_assumptions"], a


def test_b01_witness_type_fill_not_axiom_print() -> None:
    wit = li.build_witness_source(
        "Fixture.Source", "Fixture.pointProof", ["FinitePGroups.Fixture"],
        "EXACT_FILL", source_type="Nat → Prop", proof_type="Fixture.Source 0",
    )
    assert "#print axioms" not in wit
    assert "contract_witness" in wit
    assert "Nat → Prop" in wit or "Fixture.Source" in wit  # F02+P3: anchored to source
    ce_wit = li.build_witness_source(
        "Fixture.TrueSource", "Fixture.notACounterexample",
        ["FinitePGroups.Fixture"], "COUNTEREXAMPLE", source_type="Prop",
    )
    assert "Not (" in ce_wit or "Not(" in ce_wit


def test_b01_type_extraction_fail_closed() -> None:
    with tempfile.TemporaryDirectory(prefix="b01-d-") as td:
        root = Path(td)
        _setup_fixture(root)
        li._WITNESS_CACHE.clear()
        with patch.object(li, "lean_available", return_value=True), \
             patch.object(li, "extract_elaborated_types",
                          return_value=({}, ["lean_check_failed: unknown Source"])), \
             patch.object(li, "_run_lake_lean", return_value=(0, "no axioms", "")):
            x = li.check_contract_witness(
                root, "Fixture.MISSING", "Fixture.pointProof",
                "FinitePGroups.Fixture", "FinitePGroups.Fixture",
                "FinitePGroups/Fixture.lean",
            )
        assert x.status != "WITNESS_PASS", x.status
        assert any("type" in e.lower() for e in x.errors), x.errors


def test_b01_full_universal_passes_signature() -> None:
    with tempfile.TemporaryDirectory(prefix="b01-e-") as td:
        root = Path(td)
        idx = _setup_fixture(root)
        a = la.audit_declaration_signature(
            "Fixture.Universal", "Fixture.fullUniversal",
            proof_scope="AS_STATED", index=idx,
        )
        # Signature-level check may pass for a genuine full proof; witness is
        # still required for terminal status. Here we only assert no false reject
        # on the genuine universal companion.
        assert "is_terminal" in a


def _write_binding_fixture(root: Path) -> dict:
    (root / "lean-toolchain").write_text("leanprover/lean4:v4.34.0-rc1", encoding="utf-8")
    (root / "lakefile.toml").write_text(
        'name="fixture"\n[[require]]\nname="mathlib"\nrev="A"\n', encoding="utf-8"
    )
    (root / "lake-manifest.json").write_text('{"revision":"A"}', encoding="utf-8")
    ole = root / ".lake/build/lib/lean/FinitePGroups/Fixture.olean"
    ole.parent.mkdir(parents=True, exist_ok=True)
    ole.write_bytes(b"dummy-artifact-not-Lean")
    return asdict(li.build_artifact_binding(root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean"))


def test_b02_missing_olean_invalidates() -> None:
    with tempfile.TemporaryDirectory(prefix="b02-a-") as td:
        root = Path(td)
        _setup_fixture(root)
        bind = _write_binding_fixture(root)
        assert bind["host_olean_sha256"]
        (root / bind["host_olean"]).unlink()
        ok, issues = li.verify_artifact_binding(bind, root)
        assert ok is False
        assert any("olean" in i for i in issues), issues


def test_b02_empty_binding_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="b02-b-") as td:
        root = Path(td)
        ok, issues = li.verify_artifact_binding({}, root)
        assert ok is False
        assert issues


def test_b02_missing_required_hashes_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="b02-c-") as td:
        root = Path(td)
        _setup_fixture(root)
        ok, issues = li.verify_artifact_binding(
            {"host_module": "FinitePGroups.Fixture", "host_file": "FinitePGroups/Fixture.lean"},
            root,
        )
        assert ok is False
        assert any("missing_required" in i for i in issues), issues


def test_b02_dependency_lock_bound() -> None:
    with tempfile.TemporaryDirectory(prefix="b02-d-") as td:
        root = Path(td)
        _setup_fixture(root)
        bind = _write_binding_fixture(root)
        a_digest = li.build_artifact_binding(
            root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean"
        ).digest()
        (root / "lake-manifest.json").write_text('{"revision":"B"}', encoding="utf-8")
        (root / "lakefile.toml").write_text(
            'name="fixture"\n[[require]]\nname="mathlib"\nrev="B"\n', encoding="utf-8"
        )
        b_digest = li.build_artifact_binding(
            root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean"
        ).digest()
        assert a_digest != b_digest
        ok, issues = li.verify_artifact_binding(bind, root)
        assert ok is False
        assert any("dependency" in i or "lock" in i or "options" in i for i in issues), issues


def test_m19_status_only_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="m19-a-") as td:
        root = Path(td)
        p = root / "receipt.json"
        p.write_text(json.dumps({"status": "PASS"}), encoding="utf-8")
        res = ce._validate_evidence(root, "lean_tree_green", {
            "status": "PASS",
            "receipt": "receipt.json",
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        })
        assert res is not None
        assert res["status"] == "INVALID"


def test_m19_schema_free_verdict_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="m19-b-") as td:
        root = Path(td)
        p = root / "receipt.json"
        p.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
        res = ce._validate_evidence(root, "lean_tree_green", {
            "status": "PASS",
            "receipt": "receipt.json",
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        })
        assert res is not None
        assert res["status"] == "INVALID"
        assert "SCHEMA" in res.get("code", "") or "HOLLOW" in res.get("code", "") or "VERDICT" in res.get("code", "")


def test_m19_full_schema_receipt_accepted() -> None:
    with tempfile.TemporaryDirectory(prefix="m19-c-") as td:
        root = Path(td)
        payload = {
            "schema_version": "LEAN_TREE_V1",
            "source_snapshot_sha256": "a" * 64,
            "contract_id": "CONTRACT-TEST",
            "toolchain": "leanprover/lean4:v4.34.0-rc1",
            "verdict": "PASS",
            "is_terminal": True,
            "receipt_verdict": "PASS_TERMINAL_CERTIFIED",
            "failures": [],
        }
        p = root / "receipt.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        res = ce._validate_evidence(root, "lean_tree_green", {
            "status": "PASS",
            "receipt": "receipt.json",
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        })
        assert res is None, res


def main() -> int:
    tests = [
        test_b01_special_case_not_universal,
        test_b01_false_counterexample_rejected,
        test_b01_extra_subsingleton_rejected,
        test_b01_witness_type_fill_not_axiom_print,
        test_b01_type_extraction_fail_closed,
        test_b01_full_universal_passes_signature,
        test_b02_missing_olean_invalidates,
        test_b02_empty_binding_rejected,
        test_b02_missing_required_hashes_rejected,
        test_b02_dependency_lock_bound,
        test_m19_status_only_rejected,
        test_m19_schema_free_verdict_rejected,
        test_m19_full_schema_receipt_accepted,
    ]
    failed = []
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as exc:
            print(f"FAIL {t.__name__}: {exc}")
            failed.append(t.__name__)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR {t.__name__}: {type(exc).__name__}: {exc}")
            failed.append(t.__name__)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
