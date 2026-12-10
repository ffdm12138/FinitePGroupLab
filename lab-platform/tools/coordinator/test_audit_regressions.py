#!/usr/bin/env python3
"""Consolidated audit-fix regression (B01-B04, M01-M20, N01-N04 acceptance).

Run: python tools/coordinator/test_audit_regressions.py
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "coordinator"))

import completion_evidence as ce  # noqa: E402
import lean_audit as la  # noqa: E402
import lean_inspector as li  # noqa: E402
import policy  # noqa: E402
import resume  # noqa: E402
from leases import (  # noqa: E402
    bump_fence,
    current_fence,
    issue_worker_lease,
    validate_worker_lease,
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"PASS {name}")
    else:
        FAILED.append(name)
        print(f"FAIL {name}: {detail}")


def test_b01_family() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "FinitePGroups").mkdir()
        (root / "FinitePGroups" / "Fixture.lean").write_text(
            "namespace Fixture\n"
            " def Source (n : Nat) : Prop := n = 0\n"
            " theorem pointProof : Source 0 := rfl\n"
            " def TrueSource : Prop := True\n"
            " theorem notACounterexample : ¬ TrueSource ∨ True := Or.inr trivial\n"
            " def AllEqual (G : Type) : Prop := ∀ x y : G, x = y\n"
            " theorem subsingletonOnly (G : Type) [Subsingleton G] : AllEqual G := Subsingleton.elim\n"
            "end Fixture\n",
            encoding="utf-8",
        )
        idx = la.LeanEnvironmentIndex(root=root)
        idx.index_repo()
        a = la.audit_declaration_signature("Fixture.Source", "Fixture.pointProof", proof_scope="AS_STATED", index=idx)
        check("B01_special_case_rejected", a["is_terminal"] is False and a["verdict"].startswith("REJECTED"), str(a["verdict"]))
        b = la.audit_declaration_signature("Fixture.TrueSource", "Fixture.notACounterexample", proof_scope="COUNTEREXAMPLE", index=idx)
        check("B01_false_ce_rejected", b["is_terminal"] is False, str(b["verdict"]))
        c = la.audit_declaration_signature("Fixture.AllEqual", "Fixture.subsingletonOnly", proof_scope="AS_STATED", index=idx)
        check("B01_subsingleton_rejected", c["is_terminal"] is False and c["extra_assumptions"], str(c["failures"]))
        wit = li.build_witness_source("Fixture.Source", "Fixture.pointProof", ["FinitePGroups.Fixture"], "EXACT_FILL", source_type="Nat → Prop", proof_type="Fixture.Source 0")
        check("B01_witness_not_axiom_print", "#print axioms" not in wit and "contract_witness" in wit, wit[:80])


def test_b02_family() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "FinitePGroups").mkdir()
        (root / "FinitePGroups" / "Fixture.lean").write_text("def x := 1\n", encoding="utf-8")
        (root / "lean-toolchain").write_text("leanprover/lean4:v4.34.0-rc1", encoding="utf-8")
        (root / "lakefile.toml").write_text('name="f"\n', encoding="utf-8")
        (root / "lake-manifest.json").write_text('{"revision":"A"}', encoding="utf-8")
        ole = root / ".lake/build/lib/lean/FinitePGroups/Fixture.olean"
        ole.parent.mkdir(parents=True)
        ole.write_bytes(b"dummy")
        bind = li.build_artifact_binding(root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean").__dict__
        ole.unlink()
        ok, issues = li.verify_artifact_binding(bind, root)
        check("B02_missing_olean", ok is False and any("olean" in i for i in issues), str(issues))
        ok2, issues2 = li.verify_artifact_binding({}, root)
        check("B02_empty_binding", ok2 is False and issues2, str(issues2))
        d1 = li.build_artifact_binding(root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean").digest()
        (root / "lake-manifest.json").write_text('{"revision":"B"}', encoding="utf-8")
        d2 = li.build_artifact_binding(root, "FinitePGroups.Fixture", "FinitePGroups/Fixture.lean").digest()
        check("B02_lock_bound", d1 != d2)


def test_m01_resume() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        jp = resume.resume_path(root, "TASK-DEMO")
        jp.parent.mkdir(parents=True)
        jp.write_text("OLD\n" + "x" * 14000 + "\nLATEST_STEP", encoding="utf-8")
        fp = root / "FinitePGroups" / "F.lean"
        fp.parent.mkdir(parents=True)
        fp.write_text("BEGIN\n" + "y" * 18000 + "\nACTUAL_FILE_END", encoding="utf-8")
        import argparse
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            resume.cmd_collect(argparse.Namespace(
                root=str(root), task="TASK-DEMO", target="FinitePGroups/F.lean",
                handoffs=False, json=True, journal_limit=12000, target_limit=8000,
            ))
        b = json.loads(buf.getvalue())
        check("M01_latest_journal", "LATEST_STEP" in b["journal"])
        check("M01_true_tail", "ACTUAL_FILE_END" in b["target_file_excerpt"])
        check("M01_slice_meta", b["truncation_notice"]["target_truncated"] is True)


def test_n01_paths() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        try:
            resume.resume_path(root, "TASK-A/B")
            check("N01_slash_rejected", False, "accepted")
        except ValueError:
            check("N01_slash_rejected", True)
        try:
            resume._resolve_inside(root, "../evil")
            check("N01_escape_rejected", False, "accepted")
        except ValueError:
            check("N01_escape_rejected", True)


def test_b03_fencing() -> None:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, owner_run_id TEXT);
        CREATE TABLE leases(path TEXT PRIMARY KEY, task_id TEXT, run_id TEXT, exclusive INT, acquired_at TEXT);
        CREATE TABLE worker_leases(lease_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT, worker_id TEXT,
          lease_token_sha256 TEXT, state TEXT, issued_at TEXT, expires_at TEXT, last_heartbeat TEXT,
          invalidated_at TEXT, invalidation_reason TEXT);
        CREATE TABLE agent_slots(slot_id TEXT PRIMARY KEY, state TEXT, task_id TEXT, holder TEXT, role TEXT);
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        """
    )
    conn.execute("INSERT INTO tasks VALUES('T1','RUNNING','runA')")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        a = issue_worker_lease(conn, root, task_id="T1", run_id="runA", worker_id="wA", attempt_id="ATTEMPT-A")
        ok, reason, _ = validate_worker_lease(conn, task_id="T1", run_id="runA", worker_id="wA", lease_id=a["lease_id"], lease_token=a["lease_token"])
        check("B03_A_valid_first", ok is True, reason)
        conn.execute("UPDATE tasks SET owner_run_id='runB' WHERE task_id='T1'")
        b = issue_worker_lease(conn, root, task_id="T1", run_id="runB", worker_id="wB", attempt_id="ATTEMPT-B", takeover=True)
        okA, reasonA, _ = validate_worker_lease(conn, task_id="T1", run_id="runA", worker_id="wA", lease_id=a["lease_id"], lease_token=a["lease_token"])
        check("B03_A_fenced", okA is False, reasonA)
        okB, reasonB, _ = validate_worker_lease(conn, task_id="T1", run_id="runB", worker_id="wB", lease_id=b["lease_id"], lease_token=b["lease_token"])
        check("B03_B_valid", okB is True, reasonB)
        check("B03_gen_bumped", int(b["fencing_generation"]) > int(a.get("fencing_generation") or 0))


def test_m05_caps() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "config").mkdir()
        (root / "config" / "coordinator.toml").write_text(
            "[scheduler]\nEXECUTION_MODE='THUNDER'\nREPO_WORKER_CAP = 50\nMAX_ACTIVE_WORKERS = 50\n",
            encoding="utf-8",
        )
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY,value TEXT)")
        os.environ["COORD_RUNTIME_WORKER_CAP"] = "1"
        try:
            check("M05_fresh_host_cap", policy.effective_worker_cap(root, conn) == 1)
        finally:
            del os.environ["COORD_RUNTIME_WORKER_CAP"]
        check("M05_unknown_no_lock", policy.effective_worker_cap(root, conn) == 50)
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute("INSERT INTO meta VALUES('runtime_worker_cap', ?)", (f"1@{now}",))
        check("M05_fresh_meta_cap", policy.effective_worker_cap(root, conn) == 1)
        conn.execute("UPDATE meta SET value='2@2020-01-01T00:00:00Z'")
        check("M05_stale_meta_ignored", policy.effective_worker_cap(root, conn) == 50)
        conn.execute("UPDATE meta SET value='2'")
        check("M05_legacy_bare_cap_not_timeless", policy.effective_worker_cap(root, conn) == 50)
        check("M05_legacy_cap_telemetry_visible", policy.runtime_worker_cap(conn) == 2)
        conn.execute("UPDATE meta SET value='2@invalid-time'")
        check("M05_invalid_timestamp_fail_open_to_repo_cap", policy.effective_worker_cap(root, conn) == 50)


def test_m07_roles() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "config").mkdir()
        (root / "config" / "coordinator.toml").write_text(
            "[scheduler]\nEXECUTION_MODE='THUNDER'\nREPO_WORKER_CAP = 50\nMAX_ACTIVE_WORKERS = 50\n",
            encoding="utf-8",
        )
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE agent_slots(slot_id TEXT PRIMARY KEY, state TEXT, task_id TEXT, holder TEXT, role TEXT)")
        ok, reason = policy.role_dispatch_allowed(root, conn, "integrator_auditor", "WRITE_CANDIDATE")
        check("M07_auditor_no_write", ok is False, reason)
        ok2, reason2 = policy.role_dispatch_allowed(root, conn, "not_a_role", "")
        check("M07_unknown_role", ok2 is False, reason2)
        # fill integrator_writer to cap
        cap = policy.role_cap(root, "integrator_writer")
        for i in range(cap):
            conn.execute("INSERT INTO agent_slots VALUES(?,?,?,?,?)", (f"S{i}", "HELD", "T", "h", "integrator_writer"))
        ok3, reason3 = policy.role_dispatch_allowed(root, conn, "integrator_writer", "INTEGRATE")
        check("M07_role_cap_full", ok3 is False and "CAP_FULL" in reason3, reason3)


def test_m19_evidence() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        p = root / "r.json"
        p.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
        res = ce._validate_evidence(root, "x", {"status": "PASS", "receipt": "r.json", "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
        check("M19_verdict_only_rejected", res is not None and res["status"] == "INVALID", str(res))
        payload = {
            "schema_version": "THEOREM_RECEIPT_V3",
            "source_snapshot_sha256": "a" * 64,
            "contract_id": "C",
            "toolchain": "t",
            "verdict": "PASS",
            "is_terminal": True,
            "receipt_verdict": "PASS_TERMINAL_CERTIFIED",
            "failures": [],
        }
        p.write_text(json.dumps(payload), encoding="utf-8")
        res2 = ce._validate_evidence(root, "x", {"status": "PASS", "receipt": "r.json", "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
        check("M19_full_schema_accepted", res2 is None, str(res2))


def test_b04_registry() -> None:
    path = ROOT / "docs" / "registry" / "theorems.jsonl"
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    l217 = next(r for r in rows if r.get("theorem_id") == "THESIS-L2.17")
    check("B04_not_corrected_full", l217.get("proof_terminal_status") != "CORRECTED_SOURCE_PROOF_FULL", l217.get("proof_terminal_status"))
    check("B04_not_self_ref", l217.get("source_prop_decl") != l217.get("proof_decl"), str(l217.get("source_prop_decl")))
    d22 = next(r for r in rows if r.get("theorem_id") == "THESIS-D2.2")
    check("M20_D22_name", "CyclicExtension.IsExtension" in d22.get("proof_decl", ""), d22.get("proof_decl"))
    l28 = next(r for r in rows if r.get("theorem_id") == "THESIS-L2.8")
    check("M20_L28_name", "Lemma28.isMetacyclic_subgroup" not in l28.get("source_prop_decl", ""), l28.get("source_prop_decl"))


def test_n02_no_tokens() -> None:
    bad = []
    for p in (ROOT / "work" / "resume").glob("hb_loop_*.py"):
        text = p.read_text(encoding="utf-8", errors="replace")
        if "WLEASE2_" in text and "FPG_LEASE_TOKEN" not in text.split("WLEASE2_")[0]:
            # token literal present outside env reference
            if "WLEASE2_" in text and "os.environ" not in text:
                bad.append(p.name)
    # retired stubs must not contain live tokens
    for p in (ROOT / "work" / "resume").glob("hb_loop_*.py"):
        text = p.read_text(encoding="utf-8", errors="replace")
        if "WLEASE2_" in text and "RETIRED" not in text:
            bad.append(p.name)
    check("N02_no_embedded_tokens", not bad, str(bad))


def main() -> int:
    for fn in (
        test_b01_family,
        test_b02_family,
        test_m01_resume,
        test_n01_paths,
        test_b03_fencing,
        test_m05_caps,
        test_m07_roles,
        test_m19_evidence,
        test_b04_registry,
        test_n02_no_tokens,
    ):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            FAILED.append(fn.__name__)
            print(f"ERROR {fn.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
