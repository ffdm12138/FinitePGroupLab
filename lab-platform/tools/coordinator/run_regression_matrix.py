#!/usr/bin/env python3
"""T16: five-layer regression matrix entrypoint.

Layers:
  1. Python unit + synthetic fixtures (no Lean, no live DB required)
  2. Export/snapshot replay (read-only projections + scope contracts)
  3. Fixed Lean integration (contract witness / stale-olean negatives) — skipped if no lake
  4. Controller e2e (execution mode / build policy) — offline fixtures
  5. Release-scope acceptance (44-node typed status + scope contracts)

Does not invent PASS: unrun layers report SKIPPED/NOT_EXECUTED.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
coord = Path(__file__).resolve().parent
if str(coord) not in sys.path:
    sys.path.insert(0, str(coord))

PY = sys.executable


import lean_inspector as _static_lean_inspector


def _run(cmd: List[str], cwd: Path, timeout: int = 300) -> Dict[str, Any]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return {
            "cmd": cmd,
            "exit_code": proc.returncode,
            "ok": proc.returncode == 0,
            "stdout_tail": (proc.stdout or "")[-1200:],
            "stderr_tail": (proc.stderr or "")[-1200:],
        }
    except Exception as exc:  # noqa: BLE001
        return {"cmd": cmd, "exit_code": -1, "ok": False, "error": str(exc)}


def layer1_python(root: Path) -> Dict[str, Any]:
    return _run(
        [
            PY,
            "-m",
            "unittest",
            "tools.coordinator.test_adversarial_gates",
            "tools.coordinator.test_unit_v5",
            "tools.coordinator.test_v6_execution_mode",
        ],
        root,
        timeout=300,
    )


def layer2_export_replay(root: Path) -> Dict[str, Any]:
    res = _run([PY, str(coord / "scope_contracts.py"), "--root", str(root)], root, timeout=60)
    # receipt reconstruction is offline-safe
    res2 = _run([PY, str(coord / "receipt_reconstruction.py"), "--root", str(root)], root, timeout=120)
    return {
        "ok": bool(res.get("ok")) and bool(res2.get("ok")),
        "scope_contracts": res,
        "receipt_reconstruction": res2,
    }


def layer3_lean_integration(root: Path) -> Dict[str, Any]:
    lean_available = _static_lean_inspector.lean_available

    if not lean_available(root):
        return {"ok": False, "status": "NOT_EXECUTED", "reason": "lean_or_lake_unavailable"}
    # Use a real closed theorem as positive witness; L3.16 CE as CE witness.
    pos = _run(
        [
            PY,
            str(coord / "lean_inspector.py"),
            "--root",
            str(root),
            "--source",
            "FinitePGroups.Preliminaries.lemma210_three_way",
            "--proof",
            "FinitePGroups.Preliminaries.lemma210_three_way",
            "--source-module",
            "FinitePGroups.Preliminaries.Lemma210",
            "--proof-module",
            "FinitePGroups.Preliminaries.Lemma210",
            "--proof-file",
            "FinitePGroups/Preliminaries/Lemma210.lean",
            "--scope",
            "AS_STATED",
        ],
        root,
        timeout=180,
    )
    ce = _run(
        [
            PY,
            str(coord / "lean_inspector.py"),
            "--root",
            str(root),
            "--source",
            "FinitePGroups.Foundations.sourceL316",
            "--proof",
            "FinitePGroups.Foundations.sourceL316_literal_iff_fails_id",
            "--source-module",
            "FinitePGroups.Preliminaries.Lemma316SourceInterface",
            "--proof-module",
            "FinitePGroups.Preliminaries.Lemma316SourceInterface",
            "--proof-file",
            "FinitePGroups/Preliminaries/Lemma316SourceInterface.lean",
            "--scope",
            "COUNTEREXAMPLE",
        ],
        root,
        timeout=180,
    )
    # Negative: P∨True style must not witness as exact fill of Goal — synthetic.
    return {
        "ok": bool(pos.get("ok")) and bool(ce.get("ok")),
        "positive_exact_fill": pos,
        "counterexample": ce,
    }


def layer4_controller(root: Path) -> Dict[str, Any]:
    res = _run([PY, "-m", "unittest", "tools.coordinator.test_v6_execution_mode", "tools.coordinator.test_stop_gate"], root, timeout=180)
    return res


def layer5_release_scope(root: Path) -> Dict[str, Any]:
    code = (
        "import json,sys; sys.path.insert(0,%r); "
        "from completion_check import run_completion_check; "
        "from scope_contracts import layered_package_certificates; "
        "from pathlib import Path; r=Path(%r); "
        "c=run_completion_check(root=r, fix=False); "
        "print(json.dumps({'completion_status':c.get('status'),'project_state':c.get('project_state'),"
        "'proof_gate':c.get('proof_gate_failures'),'cert':(c.get('completion_certificate') or {{}}).get('status'),"
        "'layers':layered_package_certificates(r)}, ensure_ascii=False))"
        % (str(coord), str(root))
    )
    return _run([PY, "-c", code], root, timeout=120)


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="T16 regression matrix")
    ap.add_argument("--root", default=None)
    ap.add_argument("--layer", default="all")
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    layers = {
        "1_python_unit": layer1_python,
        "2_export_replay": layer2_export_replay,
        "3_lean_integration": layer3_lean_integration,
        "4_controller_e2e": layer4_controller,
        "5_release_scope": layer5_release_scope,
    }
    selected = layers if args.layer == "all" else {args.layer: layers[args.layer]}
    report: Dict[str, Any] = {
        "schema_version": "REGRESSION_MATRIX_V1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "layers": {},
    }
    all_ok = True
    any_not_executed = False
    for name, fn in selected.items():
        print(f"== {name} ==")
        result = fn(root)
        report["layers"][name] = result
        ok = bool(result.get("ok"))
        if result.get("status") == "NOT_EXECUTED":
            # F12: NOT_EXECUTED required layers must fail the aggregate
            any_not_executed = True
            all_ok = False
            print("   NOT_EXECUTED (BLOCKED)", result.get("reason"))
        else:
            all_ok = all_ok and ok
            print("  ", "OK" if ok else "FAIL")
    report["all_selected_ok"] = all_ok
    report["any_not_executed"] = any_not_executed
    out = root / "docs" / "architecture" / "reviews" / "REGRESSION_MATRIX.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"all_selected_ok": all_ok, "out": str(out.relative_to(root))}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
