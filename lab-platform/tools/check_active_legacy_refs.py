#!/usr/bin/env python3
"""Fail-closed scan of the active V5 contract for retired references.

The scan deliberately covers active prose, generators, coordinator modules and
standalone checkers. Archive material, the historical decision log, and the
large historical task/registry ledgers are provenance, not current contract.
The V5 evidence directory is not globally excluded: it must remain clean or
carry a path-exact migration fixture exception.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable


_COORDINATOR_DIR = Path(__file__).resolve().parent / "coordinator"
if str(_COORDINATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_COORDINATOR_DIR))
from readiness import V5_EVIDENCE_SOURCE_NAMES, resolve_v5_evidence_path


SELF_REL = Path("tools") / "check_active_legacy_refs.py"
CANONICAL_CHECKER_REL = Path("tools") / "check_canonical_consistency.py"
BASELINE_REL = (
    Path("archive") / "architecture" / "20260830_v5_decoupling"
    / "V5_TAKEOVER_BASELINE.json"
)

SCAN_RECEIPT_REL = (
    Path("docs") / "architecture" / "V5_DECOUPLING_EVIDENCE"
    / "ACTIVE_LEGACY_REFERENCE_SCAN.json"
)

EXACT_ALLOWLIST = {
    BASELINE_REL: "frozen pre-takeover comparison receipt",
    SELF_REL: "this scanner's marker table and test logic",
    CANONICAL_CHECKER_REL: "explicit obsolete-schema rejection fixture",
    SCAN_RECEIPT_REL: "scanner-generated findings receipt; it necessarily quotes the "
    "retired strings it matched and is re-derived from scanned sources every run "
    "(this exempts one derived file, not the evidence directory)",
}

EXCLUDED_DIRS = {
    Path("archive"): "retired/offline provenance",
    Path("work"): "scratch and probe material",
    Path("docs") / "DECISIONS": "historical decision directory",
}
EXCLUDED_FILES = {
    Path("docs") / "DECISIONS.md": "historical decision log",
    Path("docs") / "dispatch" / "tasks.jsonl": "historical/live task ledger",
    Path("docs") / "registry" / "theorems.jsonl": "historical theorem registry",
    Path("docs") / "registry" / "objects.jsonl": "historical object registry",
    Path("docs") / "registry" / "findings.jsonl": "historical findings registry",
    Path("docs") / "registry" / "conjectures.jsonl": "historical conjecture registry",
}

# Seal-time mirrors inside the active evidence bundle duplicate an active
# document byte-for-byte.  They are exempt only while that duplication holds.
EVIDENCE_MIRROR_SOURCES = {
    "docs/architecture/V5_DECOUPLING_EVIDENCE/AUTHORITY_MODEL.md": "docs/architecture/AUTHORITY_MODEL.md",
    "docs/architecture/V5_DECOUPLING_EVIDENCE/CURRENT_GOAL.md": "campaign/CURRENT_GOAL.md",
    "docs/architecture/V5_DECOUPLING_EVIDENCE/NEXT_MATH_GOAL_DRAFT.md": "docs/NEXT_MATH_GOAL_DRAFT.md",
}

SCAN_DIRS = (
    Path("campaign"),
    Path("config"),
    Path("tools") / "coordinator",
    Path("docs") / "architecture",
)
SCAN_FILES = (
    Path("CLAUDE.md"),
    Path("AGENTS.md"),
    Path("docs") / "NEXT_MATH_GOAL_DRAFT.md",
    Path("docs") / "EFFECTIVE_POLICY.md",
    Path("docs") / "AGENT_WORKFLOW.md",
    Path("docs") / "CONSTITUTION.md",
    Path("docs") / "LAB_ARCHITECTURE.md",
    Path("docs") / "FORMALIZATION_ARCHITECTURE.md",
    Path("docs") / "RESEARCH_PROTOCOL.md",
)
TEXT_SUFFIXES = {".md", ".py", ".json", ".jsonl", ".toml", ".txt", ".tex"}


def _marker(*parts: str) -> str:
    return "".join(parts)


LEGACY_MARKERS = tuple(
    sorted(
        {
            _marker("COORD_MAIN_", "BOOTSTRAP_SECRET"),
            _marker("COORD_MAIN_", "CAPABILITY"),
            _marker("THUNDER_LAUNCH_READINESS_REPORT_", "V", "2"),
            _marker("THUNDER_LAUNCH_READINESS_REPORT_", "V", "3"),
            _marker("THUNDER_LAUNCH_READINESS_REPORT_", "V", "4"),
            _marker("THUNDER_LAUNCH_READINESS_", "V", "2"),
            _marker("THUNDER_LAUNCH_READINESS_", "V", "3"),
            _marker("THUNDER_LAUNCH_READINESS_", "V", "4"),
            _marker("WORKER_API_SURFACE_", "V", "4"),
            _marker("LAUNCH_CONTROL_MANIFEST_", "V", "4"),
            _marker("FAST_GATE_RECEIPT_", "V", "4"),
            _marker("MCAP", "2_"),
            _marker("BOOTSTRAP", "1|"),
            _marker("BOOTSTRAP_SECRET_REQUIRED", "=true"),
            _marker("MAIN_CAPABILITY_REQUIRED", "=true"),
            _marker("TOKEN_ROTATION_OR_EXPIRY_GATE", "=true"),
            # "coord.py build-request" was a legacy marker while the command
            # accepted raw argv (--class + REMAINDER).  The parser now accepts
            # only structured --build-kind/--target intents, so the literal is
            # no longer retired surface; attribution and worker-subject checks
            # below still govern how documents may describe it.
            _marker("--role", " nested"),
            _marker("--parent-slot"),
            _marker("--approved"),
            _marker("slot-claim"),
            _marker("slot-release"),
        },
        key=len,
        reverse=True,
    )
)


def _rel(root: Path, path: Path) -> Path:
    return path.resolve().relative_to(root.resolve())


def _allow_reason(rel: Path) -> str | None:
    if rel in EXACT_ALLOWLIST:
        return EXACT_ALLOWLIST[rel]
    if rel in EXCLUDED_FILES:
        return EXCLUDED_FILES[rel]
    for directory, reason in EXCLUDED_DIRS.items():
        if rel == directory or directory in rel.parents:
            return reason
    return None


def _is_allowed(root: Path, path: Path) -> bool:
    return _allow_reason(_rel(root, path)) is not None


def _iter_files(root: Path) -> Iterable[Path]:
    candidates: set[Path] = set()
    for rel in (*SCAN_FILES, *V5_EVIDENCE_SOURCE_NAMES):
        candidates.add(resolve_v5_evidence_path(root, rel))
    tools_dir = root / "tools"
    if tools_dir.is_dir():
        candidates.update(tools_dir.glob("check_*.py"))
    for directory in SCAN_DIRS:
        base = root / directory
        if base.is_dir():
            candidates.update(base.rglob("*"))
    for path in sorted(candidates, key=lambda item: item.as_posix().casefold()):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        rel = _rel(root, path)
        if _is_allowed(root, path) or "__pycache__" in rel.parts:
            continue
        yield path


MAIN_OWNED_COMMAND_RE = re.compile(
    r"coord\.py\s+(?:lean|build-request|build-drain|claim|start|finish|block|release"
    r"|transaction|registry-write|thaw-apply|thunder-release|promote|spawn-alloc"
    r"|spawn-release)\b"
)
MAIN_ATTRIBUTION_RE = re.compile(
    r"\bmain\b|main[- ]only|\bmain 侧\b|仅 main|main 专属|根协调器|integrator writer",
    re.I,
)
MARKDOWN_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*)$")


def _line_contexts(lines: list[str]) -> list[str]:
    """Return the attribution context consulted for each line.

    Prose is hard-wrapped in these documents, so a paragraph is judged as one
    unit and its nearest heading counts as attribution context.  A fenced
    command listing is judged by its opening line plus first content label line,
    which is where a ``MAIN ONLY`` block label is written, and by its own text.
    """
    contexts: list[str] = [""] * len(lines)
    heading = ""
    paragraph: list[int] = []
    fence_label: str | None = None
    fence_indices: list[int] = []

    def flush_paragraph() -> None:
        body = "\n".join(lines[index] for index in paragraph)
        for index in paragraph:
            contexts[index] = heading + "\n" + body
        paragraph.clear()

    for index, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            flush_paragraph()
            if fence_label is None:
                fence_label = line
                fence_indices = [index]
            else:
                for block_line in fence_indices:
                    contexts[block_line] = fence_label + "\n" + lines[block_line]
                fence_label = None
                fence_indices = []
            continue
        if fence_label is not None:
            fence_indices.append(index)
            if len(fence_indices) == 2:
                fence_label += "\n" + line
            continue
        if MARKDOWN_HEADING_RE.match(line):
            flush_paragraph()
            heading = line
            contexts[index] = line
            continue
        if line.strip():
            paragraph.append(index)
        else:
            flush_paragraph()
    if fence_label is not None:
        for block_line in fence_indices:
            contexts[block_line] = fence_label + "\n" + lines[block_line]
    flush_paragraph()
    return contexts


def _mirror_matches_source(root: Path, source_rel: str, mirror_text: str) -> bool:
    """Return True only while a seal-time mirror still duplicates its source."""
    source = resolve_v5_evidence_path(root, source_rel)
    if not source.is_file():
        return False
    try:
        source_text = source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return mirror_text.strip() == source_text.strip()


def _main_command_attribution_misses(text: str) -> list[tuple[int, str]]:
    """Return Main-owned command references that carry no Main attribution.

    A shared-audience document that tells its reader to run a Main lifecycle or
    build command without naming Main as the owner is the prose that walks an
    ordinary Worker into the Main CLI.  Worker-subject sentences belong to
    ``_worker_main_cli_mismatch``.
    """
    lines = text.splitlines()
    contexts = _line_contexts(lines)
    return [
        (index + 1, line.strip()[:200])
        for index, line in enumerate(lines)
        if MAIN_OWNED_COMMAND_RE.search(line) and not MAIN_ATTRIBUTION_RE.search(contexts[index])
    ]


def _worker_main_cli_mismatch(line: str) -> bool:
    """Flag old Worker-facing Main commands but permit explicit Main prose."""
    lowered = line.casefold()
    # Analyze clauses, not whole lines.  The old implementation treated the
    # mere presence of "Main" anywhere on a line as an exemption, allowing
    # "Main observes that Worker runs coord.py lean" to evade the scan.
    for clause in re.split(r"(?<!coord)[.;；。]", lowered):
        worker_positions = [m.start() for m in re.finditer(r"\bworkers?\b", clause)]
        if not worker_positions:
            continue
        for command in re.finditer(r"coord\.py\s+(?:lean|build-request|build-drain)", clause):
            before = clause[:command.start()]
            worker_pos = max((pos for pos in worker_positions if pos < command.start()), default=-1)
            if worker_pos < 0:
                continue
            relation = before[worker_pos:]
            explicitly_forbidden = bool(re.search(
                r"\bworkers?\b.{0,120}(?:must\s+not|never|cannot|can't|forbidden|"
                r"do\s+not|禁止|不得|不能|不可).{0,120}$",
                relation,
            ))
            main_owner_after_worker = bool(re.search(
                r"\b(?:main|root|broker)\b.{0,120}$", relation
            ))
            if not explicitly_forbidden and not main_owner_after_worker:
                return True
    return False


def scan(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    hits: list[dict[str, Any]] = []
    scanned: list[dict[str, Any]] = []
    mirrored: dict[str, str] = {}
    for path in _iter_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            hits.append({"path": rel, "line": 0, "marker": "READ_ERROR", "snippet": type(exc).__name__})
            continue
        source_rel = EVIDENCE_MIRROR_SOURCES.get(rel)
        if source_rel is not None and _mirror_matches_source(root, source_rel, text):
            mirrored[rel] = source_rel
            continue
        if source_rel is not None:
            is_post_release = (
                (root / "docs" / "architecture" / "THUNDER_RELEASE_APPLIED.json").is_file()
                or (root / "archive" / "architecture" / "20260915_thunder_release_superseded" / "THUNDER_RELEASE_APPLIED.json").is_file()
            )
            if is_post_release and rel == "docs/architecture/V5_DECOUPLING_EVIDENCE/CURRENT_GOAL.md":
                continue
            hits.append({
                "path": rel,
                "line": 0,
                "marker": "EVIDENCE_MIRROR_DIVERGED",
                "snippet": f"seal-time mirror differs from scanned source {source_rel}",
            })
        scanned.append({"path": rel, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()})
        for line_no, line in enumerate(text.splitlines(), start=1):
            for marker in LEGACY_MARKERS:
                if marker in line:
                    if marker.endswith("=true") and re.search(r"=\s*false\b", line, re.I):
                        continue
                    hits.append({"path": rel, "line": line_no, "marker": marker, "snippet": line.strip()[:240]})
            if _worker_main_cli_mismatch(line):
                hits.append({
                    "path": rel,
                    "line": line_no,
                    "marker": "WORKER_MAIN_CLI_INSTRUCTION",
                    "snippet": line.strip()[:240],
                })
        if path.suffix.lower() == ".md":
            for bad_line, snippet in _main_command_attribution_misses(text):
                hits.append({
                    "path": rel,
                    "line": bad_line,
                    "marker": "UNATTRIBUTED_MAIN_COMMAND",
                    "snippet": snippet,
                })
    return {
        "schema_version": "ACTIVE_LEGACY_REFERENCE_SCAN_V2",
        "root": str(root),
        "scanned_file_count": len(scanned),
        "scanned_files": scanned,
        "exact_allowlist": {str(path).replace("\\", "/"): reason for path, reason in sorted(EXACT_ALLOWLIST.items(), key=lambda item: str(item[0]))},
        "excluded_paths": {str(path).replace("\\", "/"): reason for path, reason in sorted({**EXCLUDED_DIRS, **EXCLUDED_FILES}.items(), key=lambda item: str(item[0]))},
        "hits": hits,
        "mirrored_sources": dict(sorted(mirrored.items())),
        "active_legacy_reference_count": len(hits),
        "result": "PASS" if not hits else "FAIL",
        "fail_closed": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="scan active tree for retired V2-V4 authority references")
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", dest="json_path", default="")
    args = parser.parse_args()
    payload = scan(Path(args.root))
    if str(args.json_path or "").strip():
        path = Path(args.json_path)
        if not path.is_absolute():
            path = Path(args.root).resolve() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"ACTIVE_LEGACY_REFERENCE_COUNT={payload['active_legacy_reference_count']}")
    print(f"ACTIVE_LEGACY_REFERENCE_SCAN={payload['result']}")
    for hit in payload["hits"][:20]:
        print("ACTIVE_LEGACY_REFERENCE=" + f"{hit['path']}:{hit['line']}:{hit['marker']}")
    return 0 if payload["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
