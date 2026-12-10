#!/usr/bin/env python3
"""T09 scope contracts: RootContract / CertificationContract / layered package certs.

A single bool must never mean "the whole mathematical project is certified".
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Set

ROOT = Path(__file__).resolve().parents[2]

ROOT_CONTRACT = Path("docs") / "architecture" / "RootContract.json"
CERT_CONTRACT = Path("docs") / "architecture" / "CertificationContract.json"

# Package certificate layers (T09 / plan §4).  Each carries its own snapshot+coverage.
PACKAGE_CERT_LAYERS = (
    "ARCHIVE_INTEGRITY",
    "BUILD_SCOPE_VALID",
    "OBJECT_SCOPE_VALID",
    "SOURCE_CORPUS_RESOLVED",
    "FULL_GOAL_COMPLETE",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _module_files(root: Path) -> List[str]:
    lib = root / "FinitePGroups"
    out: List[str] = []
    if lib.is_dir():
        for p in sorted(lib.rglob("*.lean")):
            if p.is_file():
                out.append(p.relative_to(root).as_posix())
    root_mod = root / "FinitePGroups.lean"
    if root_mod.is_file():
        out.insert(0, "FinitePGroups.lean")
    return out


def import_closure(root: Path, entry: str) -> Set[str]:
    import re as _re

    import_re = _re.compile(r"^\s*import\s+([A-Za-z0-9_.']+)", _re.M)

    def mod_path(mod: str) -> Path | None:
        rel = Path(*mod.split(".")).with_suffix(".lean")
        p = root / rel
        return p if p.is_file() else None

    seen: set[str] = set()
    stack = [entry]
    files: set[str] = set()
    while stack:
        mod = stack.pop()
        if mod in seen:
            continue
        seen.add(mod)
        p = mod_path(mod)
        if p is None:
            if mod == "FinitePGroups" and (root / "FinitePGroups.lean").is_file():
                p = root / "FinitePGroups.lean"
            else:
                continue
        files.add(p.relative_to(root).as_posix())
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for dep in import_re.findall(text):
            if dep.startswith(("Init", "Std", "Mathlib", "Lake")):
                continue
            stack.append(dep)
    return files


def classify_modules(root: Path) -> Dict[str, str]:
    """CERTIFICATION_SCOPE | PROBE | TEST | EXPLORATION | GENERATED | UNKNOWN"""
    labels: Dict[str, str] = {}
    candidates = [
        root / "docs" / "architecture" / "LEAN_CERT_SCOPE.json",
        root / "docs" / "LEAN_CERT_SCOPE.json",
        root / "docs" / "architecture" / "cert_scope.json",
        root / "docs" / "cert_scope.json",
    ]
    scope_path = next((c for c in candidates if c.is_file()), candidates[-1])
    if scope_path.is_file():
        try:
            doc = json.loads(scope_path.read_text(encoding="utf-8"))
            mods = doc.get("modules") or doc.get("ledger") or {}
            if isinstance(mods, dict):
                for k, v in mods.items():
                    val = str(v.get("class") or v.get("label") or "CERTIFICATION_SCOPE") if isinstance(v, dict) else str(v)
                    mod_k = str(k)
                    labels[mod_k] = val
                    rel_p = "FinitePGroups.lean" if mod_k == "FinitePGroups" else (mod_k.replace(".", "/") + ".lean")
                    labels[rel_p] = val
        except Exception:
            pass
    for rel in _module_files(root):
        mod = rel[:-5].replace("/", ".").replace("\\", ".") if rel.endswith(".lean") else rel
        if rel.endswith("FinitePGroups.lean"):
            mod = "FinitePGroups"
        name = rel.lower()
        if mod not in labels:
            if "/test" in name or name.startswith("test") or ".test." in name:
                cls = "TEST"
            elif "/probe" in name or "probe" in Path(rel).name.lower():
                cls = "PROBE"
            elif "generated" in name:
                cls = "GENERATED"
            elif "explor" in name:
                cls = "EXPLORATION"
            else:
                cls = "UNKNOWN"
            labels[mod] = cls
            labels[rel] = cls
    return labels


def build_contracts(root: Path = ROOT) -> Dict[str, Any]:
    labels = classify_modules(root)
    root_closure = import_closure(root, "FinitePGroups")
    cert_closure = import_closure(root, "FinitePGroups.Audit.FullCertification")
    only_root = sorted(root_closure - cert_closure)
    only_cert = sorted(cert_closure - root_closure)
    both = sorted(root_closure & cert_closure)
    neither = sorted(set(_module_files(root)) - root_closure - cert_closure)

    def is_probe(m: str) -> bool:
        return labels.get(m) in {"PROBE", "EXPLORATION", "TEST"} or labels.get(m[:-5].replace("/", ".").replace("\\", ".")) in {"PROBE", "EXPLORATION", "TEST"}

    root_contract = {
        "schema_version": "ROOT_CONTRACT_V1",
        "entry": "FinitePGroups",
        "import_closure_size": len(root_closure),
        "import_closure": sorted(root_closure),
        "coverage": {
            "in_root_only": only_root,
            "in_both": both,
        },
        "probe_residue_in_root": [m for m in sorted(root_closure) if is_probe(m)],
    }
    cert_contract = {
        "schema_version": "CERTIFICATION_CONTRACT_V1",
        "entry": "FinitePGroups.Audit.FullCertification",
        "import_closure_size": len(cert_closure),
        "import_closure": sorted(cert_closure),
        "coverage": {
            "in_cert_only": only_cert,
            "in_both": both,
        },
        "not_covered_by_cert": sorted(set(_module_files(root)) - cert_closure),
        "neither_root_nor_cert": neither,
        "module_classes": labels,
        "disclaimer": (
            "FullCertification success covers only this import closure. "
            "It is NOT a certificate for root-only or uncovered modules."
        ),
    }
    return {
        "root_contract": root_contract,
        "certification_contract": cert_contract,
        "diff": {
            "root_only": only_root,
            "cert_only": only_cert,
            "both": both,
            "neither": neither,
        },
    }


def write_contracts(root: Path = ROOT) -> Dict[str, Any]:
    data = build_contracts(root)
    (root / ROOT_CONTRACT).parent.mkdir(parents=True, exist_ok=True)
    (root / ROOT_CONTRACT).write_text(
        json.dumps(data["root_contract"], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (root / CERT_CONTRACT).write_text(
        json.dumps(data["certification_contract"], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return data


def layered_package_certificates(
    root: Path = ROOT,
    archive_ok: bool | None = None,
    build_scope_ok: bool | None = None,
    object_scope_ok: bool | None = None,
    source_corpus_ok: bool | None = None,
    full_goal_ok: bool | None = None,
) -> Dict[str, Any]:
    """T09: five independent layers, never one bool."""
    contracts = build_contracts(root)
    # F11: scope_topology_hash only captures import structure, not proof content
    scope_topology_hash = _sha256_text(
        json.dumps(
            {
                "root": contracts["root_contract"]["import_closure_size"],
                "cert": contracts["certification_contract"]["import_closure_size"],
                "root_closure": contracts["root_contract"]["import_closure"],
                "cert_closure": contracts["certification_contract"]["import_closure"],
                "diff": {k: len(v) for k, v in contracts["diff"].items()},
            },
            sort_keys=True,
        )
    )[:16]
    # F11: source_content_hash covers actual file bytes for content identity
    import hashlib as _hl
    content_parts = []
    for mod_path in sorted(contracts["certification_contract"].get("import_closure", [])):
        fp = root / mod_path
        if fp.is_file():
            content_parts.append(_hl.sha256(fp.read_bytes()).hexdigest())
    source_content_hash = _sha256_text("|".join(content_parts))[:16] if content_parts else "NO_CONTENT"
    layers = {
        "ARCHIVE_INTEGRITY": {
            "status": "UNKNOWN" if archive_ok is None else ("PASS" if archive_ok else "FAIL"),
            "coverage": "package bytes / manifest",
            "scope_topology_hash": scope_topology_hash,
            "source_content_hash": source_content_hash,
        },
        "BUILD_SCOPE_VALID": {
            "status": "UNKNOWN" if build_scope_ok is None else ("PASS" if build_scope_ok else "FAIL"),
            "coverage": {
                "root_closure": contracts["root_contract"]["import_closure_size"],
                "cert_closure": contracts["certification_contract"]["import_closure_size"],
                "cert_only": len(contracts["diff"]["cert_only"]),
                "root_only": len(contracts["diff"]["root_only"]),
                "neither": len(contracts["diff"]["neither"]),
            },
            "scope_topology_hash": scope_topology_hash,
            "source_content_hash": source_content_hash,
            "disclaimer": contracts["certification_contract"]["disclaimer"],
        },
        "OBJECT_SCOPE_VALID": {
            "status": "UNKNOWN" if object_scope_ok is None else ("PASS" if object_scope_ok else "FAIL"),
            "coverage": "IN_CORE object slices only",
            "scope_topology_hash": scope_topology_hash,
            "source_content_hash": source_content_hash,
        },
        "SOURCE_CORPUS_RESOLVED": {
            "status": "UNKNOWN" if source_corpus_ok is None else ("PASS" if source_corpus_ok else "FAIL"),
            "coverage": "44 source nodes with fidelity evidence",
            "scope_topology_hash": scope_topology_hash,
            "source_content_hash": source_content_hash,
        },
        "FULL_GOAL_COMPLETE": {
            "status": "UNKNOWN" if full_goal_ok is None else ("PASS" if full_goal_ok else "FAIL"),
            "coverage": "FULL_LEAN_COMPLETION_CERTIFICATE_V1",
            "scope_topology_hash": scope_topology_hash,
            "source_content_hash": source_content_hash,
        },
    }
    return {
        "schema_version": "PACKAGE_CERT_LAYERS_V1",
        "layers": layers,
        "any_layer_pass_means_all": False,
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Write root/cert scope contracts")
    ap.add_argument("--root", default=None)
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    data = write_contracts(root)
    print(json.dumps({"wrote": [str(ROOT_CONTRACT), str(CERT_CONTRACT)], "diff_sizes": {k: len(v) for k, v in data["diff"].items()}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
