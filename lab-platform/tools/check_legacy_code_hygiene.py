#!/usr/bin/env python3
"""Fail-closed V5 hygiene gate for retired executable material."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Iterable


SCHEMA = "V5_LEGACY_CODE_HYGIENE_V1"
PURGE_ZONES = (Path("archive"), Path(".coord"))
EXECUTABLE_SUFFIXES = frozenset(
    {
        ".py", ".pyw", ".pyc", ".pyo", ".ps1", ".psm1", ".psd1",
        ".sh", ".bash", ".zsh", ".fish", ".bat", ".cmd", ".exe",
        ".com", ".dll", ".so", ".dylib", ".jar", ".class", ".js",
        ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".pl", ".lua",
        ".lean", ".olean", ".ilean", ".ipynb",
    }
)
NESTED_ARCHIVE_SUFFIXES = frozenset({".zip"})
RETIRED_REGISTRY_MUTATORS = (
    Path("docs/registry/apply_edge_roles.py"),
    Path("docs/registry/apply_four_layer.py"),
    Path("docs/registry/apply_semantic_fsm.py"),
    Path("docs/registry/import_csv.py"),
)
PROTECTED_RESEARCH_ROOTS = (
    Path("FinitePGroups"), Path("work"), Path("Research/Handoffs"),
)
# An isolated synthetic release target never copies the large protected research
# roots, so the presence guard applies only to trees without this marker.  The
# live repository root never carries the marker, so it stays fully guarded.
SYNTHETIC_ROOT_MARKER_REL = Path(".coord") / "THUNDER_SYNTHETIC_ROOT.json"
ACTIVE_CODE_ROOTS = (Path("tools/coordinator"),)
ACTIVE_LEGACY_PATTERNS = {
    "TRUSTED_MAIN_ARGV": re.compile(r"\bTRUSTED_MAIN_ARGV\b"),
    "LEGACY_WORKER_ARGV": re.compile(r"\bLEGACY_WORKER_ARGV\b"),
    "LEGACY_UNKNOWN": re.compile(r"\bLEGACY_UNKNOWN\b"),
    "LEGACY_ARGV_PARAMETER": re.compile(r"\blegacy_argv\b"),
    "CMD_LEAN_HANDLER": re.compile(r"\bdef\s+cmd_lean\s*\("),
    "LEAN_CLI_PARSER": re.compile(r"add_parser\(\s*['\"]lean['\"]"),
    "WAIT_BUILD_MIGRATION": re.compile(r"\bmigrate_(?:legacy_)?research_wait_build"),
    "MAIN_MAINTENANCE_ARGV": re.compile(r"\bMAIN_MAINTENANCE_ARGV\b"),
    "OLD_RUN_V5_MONOLITH": re.compile(r"\bdef\s+run_v5\s*\("),
}
SELF_REL = Path("tools/check_legacy_code_hygiene.py")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(root: Path, base: Path) -> Iterable[Path]:
    path = root / base
    if path.is_dir():
        yield from (item for item in path.rglob("*") if item.is_file())


def scan(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    executable_hits: list[dict[str, Any]] = []
    nested_hits: list[dict[str, str]] = []
    for zone in PURGE_ZONES:
        for path in sorted(_files(root, zone), key=lambda item: item.as_posix().casefold()):
            rel = path.relative_to(root).as_posix()
            suffix = path.suffix.lower()
            if suffix in EXECUTABLE_SUFFIXES:
                executable_hits.append(
                    {"path": rel, "suffix": suffix, "size": path.stat().st_size, "sha256": _sha256(path)}
                )
            if suffix in NESTED_ARCHIVE_SUFFIXES:
                try:
                    with zipfile.ZipFile(path) as archive:
                        for name in archive.namelist():
                            if Path(name).suffix.lower() in EXECUTABLE_SUFFIXES:
                                nested_hits.append({"path": rel, "member": name})
                                if len(nested_hits) >= 100:
                                    break
                except (OSError, zipfile.BadZipFile):
                    nested_hits.append({"path": rel, "member": "UNREADABLE_ARCHIVE"})
    active_hits: list[dict[str, Any]] = []
    for code_root in ACTIVE_CODE_ROOTS:
        for path in sorted(_files(root, code_root), key=lambda item: item.as_posix().casefold()):
            if path.suffix.lower() != ".py":
                continue
            rel_path = path.relative_to(root)
            if rel_path == SELF_REL or "__pycache__" in rel_path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for marker, pattern in ACTIVE_LEGACY_PATTERNS.items():
                for match in pattern.finditer(text):
                    line = text.count("\n", 0, match.start()) + 1
                    active_hits.append({"path": rel_path.as_posix(), "line": line, "marker": marker})
    retired_mutators_present = [
        path.as_posix() for path in RETIRED_REGISTRY_MUTATORS if (root / path).is_file()
    ]
    synthetic_target = (root / SYNTHETIC_ROOT_MARKER_REL).is_file()
    protected_missing = [] if synthetic_target else [
        path.as_posix() for path in PROTECTED_RESEARCH_ROOTS if not (root / path).exists()
    ]
    failures = []
    if executable_hits:
        failures.append("PURGE_ZONE_EXECUTABLES_PRESENT")
    if nested_hits:
        failures.append("PURGE_ZONE_NESTED_CODE_PRESENT")
    if active_hits:
        failures.append("ACTIVE_LEGACY_EXECUTION_PATH_PRESENT")
    if retired_mutators_present:
        failures.append("RETIRED_REGISTRY_MUTATORS_PRESENT")
    if protected_missing:
        failures.append("PROTECTED_RESEARCH_ROOT_MISSING")
    return {
        "schema_version": SCHEMA,
        "result": "PASS" if not failures else "FAIL",
        "fail_closed": True,
        "purge_zones": [path.as_posix() for path in PURGE_ZONES],
        "executable_count": len(executable_hits),
        "executable_hits": executable_hits,
        "nested_code_count": len(nested_hits),
        "nested_code_hits": nested_hits,
        "active_legacy_reference_count": len(active_hits),
        "active_legacy_hits": active_hits,
        "retired_registry_mutators_present": retired_mutators_present,
        "protected_research_roots_missing": protected_missing,
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="verify V5 legacy-code hygiene")
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", dest="json_path", default="")
    args = parser.parse_args()
    payload = scan(Path(args.root))
    if args.json_path:
        path = Path(args.json_path)
        if not path.is_absolute():
            path = Path(args.root).resolve() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("LEGACY_CODE_HYGIENE=" + payload["result"])
    print("PURGE_ZONE_EXECUTABLE_COUNT=" + str(payload["executable_count"]))
    print("PURGE_ZONE_NESTED_CODE_COUNT=" + str(payload["nested_code_count"]))
    print("ACTIVE_LEGACY_EXECUTION_REFERENCE_COUNT=" + str(payload["active_legacy_reference_count"]))
    for failure in payload["failures"]:
        print("HYGIENE_FAILURE=" + failure)
    return 0 if payload["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
