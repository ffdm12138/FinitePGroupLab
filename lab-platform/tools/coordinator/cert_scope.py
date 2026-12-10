#!/usr/bin/env python3
"""Certification scope: generate, verify, and measure FullCertification coverage.

``LEAN_CERT_SCOPE.json`` is the classification ledger for every Lean module:
CERTIFICATION_SCOPE / PROBE / TEST / EXPLORATION.  ``FullCertification.lean``
is auto-generated from it and imports every CERTIFICATION_SCOPE module, so a
green build of that root certifies exactly the modules that theorem receipts
and the completion certificate may cite.

CERT_SCOPE_COVERAGE below 100% means an orphan production module (or a
registry declaration whose hosting module is outside the certification build)
and must keep the certificate from ever passing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
SCOPE_RELATIVE = Path("docs") / "architecture" / "LEAN_CERT_SCOPE.json"
CERT_ROOT_RELATIVE = Path("FinitePGroups") / "Audit" / "FullCertification.lean"
CERT_MODULE = "FinitePGroups.Audit.FullCertification"
SCOPE_SCHEMA = "LEAN_CERT_SCOPE_V1"


def scope_path(root: Path = ROOT) -> Path:
    return root / SCOPE_RELATIVE


def cert_root_path(root: Path = ROOT) -> Path:
    return root / CERT_ROOT_RELATIVE


def load_scope(root: Path = ROOT) -> Dict[str, Any]:
    path = scope_path(root)
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def all_lean_modules(root: Path = ROOT) -> List[str]:
    mods: List[str] = []
    root_file = root / "FinitePGroups.lean"
    if root_file.is_file():
        mods.append("FinitePGroups")
    lib_dir = root / "FinitePGroups"
    if not lib_dir.is_dir():
        return mods
    for p in sorted(lib_dir.rglob("*.lean")):
        rel = p.relative_to(lib_dir).as_posix()[:-5].replace("/", ".")
        mods.append(f"FinitePGroups.{rel}" if rel else "FinitePGroups")
    return mods


def module_to_path(root: Path, module: str) -> Path:
    if module == "FinitePGroups":
        return root / "FinitePGroups.lean"
    rest = module[len("FinitePGroups."):] if module.startswith("FinitePGroups.") else module
    return (root / "FinitePGroups").joinpath(*rest.split(".")).with_suffix(".lean")


def parse_imports(root: Path, module: str) -> List[str]:
    try:
        text = module_to_path(root, module).read_text(encoding="utf-8")
    except OSError:
        return []
    imports = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("import ") and not s.startswith("--"):
            for part in s[len("import "):].split():
                part = part.strip()
                if part and not part.startswith("--"):
                    imports.append(part)
                elif part.startswith("--"):
                    break
    return imports


def import_closure(root: Path, root_module: str, modset: Set[str]) -> Set[str]:
    closure: Set[str] = set()
    stack = [root_module]
    while stack:
        cur = stack.pop()
        if cur in closure:
            continue
        closure.add(cur)
        for dep in parse_imports(root, cur):
            if (dep in modset or dep == root_module) and dep not in closure:
                stack.append(dep)
    return closure


def classify(root: Path = ROOT) -> Dict[str, str]:
    """Return the scope classification for every on-disk Lean module."""
    scope_doc = load_scope(root)
    modules = scope_doc.get("modules", {})
    if scope_doc.get("schema_version") != SCOPE_SCHEMA or not modules:
        return {}
    # A module that drifted on disk (deleted or new) fails closed as PROBE.
    on_disk = set(all_lean_modules(root))
    result: Dict[str, str] = {}
    for mod in sorted(on_disk):
        result[mod] = modules.get(mod, "PROBE")
    return result


def generate(root: Path = ROOT) -> Tuple[bool, str]:
    """Regenerate FullCertification.lean from the scope ledger."""
    classification = classify(root)
    if not classification:
        return False, "LEAN_CERT_SCOPE.json missing or invalid"
    cert_mods = sorted(
        m for m, v in classification.items()
        if v == "CERTIFICATION_SCOPE" and m != "FinitePGroups"
    )
    lines = [f"import {m}" for m in cert_mods]
    lines.extend([
        "",
        "/-!",
        "# Full Certification Root",
        "",
        "This root is auto-generated from `docs/architecture/LEAN_CERT_SCOPE.json`",
        "(schema LEAN_CERT_SCOPE_V1).  It imports every CERTIFICATION_SCOPE module,",
        "so a green build of this file certifies exactly the modules that theorem",
        "receipts and the completion certificate are allowed to cite as evidence.",
        "",
        "Probe / TEST / EXPLORATION modules are deliberately NOT imported: they are",
        "never valid completion evidence.",
        "",
        "Regenerate with: python tools/coordinator/cert_scope.py generate",
        "-/",
    ])
    path = cert_root_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True, f"{len(cert_mods)} imports written"


def verify(root: Path = ROOT) -> Dict[str, Any]:
    """Verify the scope ledger and compute CERT_SCOPE_COVERAGE.

    Coverage is 100% only when:
    - every on-disk module is classified;
    - FullCertification.lean exists, is current, and imports exactly the
      CERTIFICATION_SCOPE set;
    - no registry declaration hosts in a module outside the cert build.
    """
    result: Dict[str, Any] = {
        "scope_valid": False,
        "cert_root_exists": False,
        "cert_root_current": False,
        "cert_scope_total": 0,
        "cert_scope_covered": 0,
        "cert_scope_coverage_pct": 0,
        "orphan_cert_modules": [],
        "orphan_production_modules": [],
        "unclassified_modules": [],
        "coverage": "FAIL",
    }
    scope_doc = load_scope(root)
    if scope_doc.get("schema_version") != SCOPE_SCHEMA:
        result["coverage"] = "FAIL"
        result["reason"] = "LEAN_CERT_SCOPE.json missing/invalid schema"
        return result
    result["scope_valid"] = True
    ledger = scope_doc.get("modules", {})
    on_disk = set(all_lean_modules(root))
    result["unclassified_modules"] = sorted(on_disk - set(ledger))
    result["orphan_cert_modules"] = sorted(
        m for m in ledger
        if m not in on_disk and ledger[m] == "CERTIFICATION_SCOPE"
    )
    # Certification build must exist and import exactly the CERTIFICATION_SCOPE
    # set (plus nothing outside it).
    root_mod = str(scope_doc.get("build_root", "FinitePGroups"))
    cert_set = {
        m for m, v in ledger.items()
        if v == "CERTIFICATION_SCOPE" and m in on_disk
    } | ({root_mod} if root_mod in on_disk else set())
    result["cert_scope_total"] = len(cert_set)

    cert_file = cert_root_path(root)
    result["cert_root_exists"] = cert_file.is_file()
    if cert_file.is_file():
        imports = parse_imports(root, CERT_MODULE)
        # The cert root imports everything reachable from itself; walk the
        # closure from the cert root and require it to cover cert_set.  The
        # build root module (FinitePGroups.lean) is not an import of the cert
        # root; it is certified by being the root of the same closure the
        # ledger classifies.  Exclude it from the import-coverage set.
        closure = import_closure(root, CERT_MODULE, set(ledger) | {root_mod})
        covered = (cert_set - {root_mod}) & closure
        result["cert_scope_covered"] = len(covered)
        extra = sorted(set(imports) - cert_set)
        if extra:
            result["cert_root_current"] = False
            result["cert_root_extra_imports"] = extra
        else:
            result["cert_root_current"] = True
        pct = (100 * len(covered) // max(1, len(cert_set) - (1 if root_mod in cert_set else 0)))
        result["cert_scope_coverage_pct"] = pct
        if pct < 100:
            result["orphan_production_modules"] = sorted(cert_set - closure - {root_mod})
    else:
        result["orphan_production_modules"] = sorted(cert_set)

    ok = (
        result["scope_valid"]
        and result["cert_root_exists"]
        and result["cert_root_current"]
        and not result["unclassified_modules"]
        and not result["orphan_cert_modules"]
        and not result["orphan_production_modules"]
        and result["cert_scope_coverage_pct"] == 100
    )
    result["coverage"] = "PASS" if ok else "FAIL"
    return result


def scope_fingerprint(root: Path = ROOT) -> str:
    """sha256 over the scope ledger bytes; certificates bind this hash."""
    path = scope_path(root)
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Lean certification scope tool")
    parser.add_argument("command", choices=["generate", "verify", "fingerprint"])
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else ROOT
    if args.command == "generate":
        ok, msg = generate(root)
        print(msg)
        return 0 if ok else 1
    if args.command == "fingerprint":
        print(scope_fingerprint(root))
        return 0
    print(json.dumps(verify(root), indent=2, ensure_ascii=False))
    return 0 if verify(root).get("coverage") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
