#!/usr/bin/env python3
"""Check documentation coverage, maintained links, plan contracts and projections.

The catalog classifies documentation only. This checker neither certifies mathematics
nor rewrites files, historical evidence, registries, runtime state, or generated views.
"""
from __future__ import annotations

import json
import hashlib
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
CATALOG = Path("docs/reference/document-catalog.json")
REQUIRED = tuple(map(Path, (
    "AGENTS.md", "CLAUDE.md", "README.md", "docs/AGENTS.md",
    "FinitePGroups/AGENTS.md", "tools/AGENTS.md", "docs/README.md",
    "docs/ARCHITECTURE.md", "docs/reference/document-status.md",
    "docs/reference/document-catalog.json", "docs/reference/validation-map.md",
    "docs/design-docs/index.md", "docs/design-docs/core-beliefs.md",
    "docs/design-docs/knowledge-system.md", "docs/design-docs/formalization-model.md",
    "docs/design-docs/execution-model.md", "docs/design-docs/continuation-and-completion.md",
    "docs/exec-plans/README.md", "docs/exec-plans/PLANS.md",
    "docs/exec-plans/active/README.md", "docs/exec-plans/completed/README.md",
    "docs/exec-plans/tech-debt-tracker.md", "docs/generated/README.md",
    "docs/reference/README.md", "docs/research/README.md", "docs/history/README.md",
    "docs/history/projections/README.md", "tools/normalize_generated_docs.py",
)))
ROUTER_MAX_LINES = 120
FORBIDDEN_ROUTER_SNIPPETS = (
    "首次进入项目读", "before every edit, read", "read the full repo",
)
CANONICAL_CURRENT_DOCS = tuple(map(Path, (
    "docs/CONSTITUTION.md", "docs/AGENT_WORKFLOW.md", "docs/CORE_PROMOTION_POLICY.md",
    "docs/LITERATURE_GATE.md", "docs/MATHEMATICAL_CONVENTIONS.md",
    "docs/SEMANTIC_REGRESSION.md", "docs/RESEARCH_PROTOCOL.md",
    "docs/design-docs/core-beliefs.md", "docs/design-docs/knowledge-system.md",
    "docs/design-docs/formalization-model.md", "docs/design-docs/execution-model.md",
    "docs/design-docs/continuation-and-completion.md",
    "campaign/CURRENT_GOAL.md", "campaign/CURRENT_DIRECTION.md",
)))
STALE_LIVE_MARKERS = (
    "本波", "下一刀", "日常目标", "TARGET 45", "BAND 40", "硬上限 50",
    "inclusive 人数帽", "SEMANTICALLY_CERTIFIED = 0", "当前：无",
)
LIVE_ASSIGNMENT_RE = re.compile(
    r"\b(?:MAX_ACTIVE_WORKERS|MAX_ACTIVE_SUBAGENTS|REPO_WORKER_CAP|"
    r"LAKE_MAX_CAPACITY|LAKE_DEFAULT_CAPACITY|TARGET_ACTIVE_WORKERS)\s*[:=]\s*\d+",
    re.IGNORECASE,
)
RETIRED_OPERATIONAL_RE = re.compile(
    r"\bcap\s*50\b|\btarget\s*40\b|\bGREEN\s*(?:=|→|⇒)\s*2\b|冲突以\s*jsonl\s*为准",
    re.IGNORECASE,
)


def check_retired_operational_text(path: Path, failures: list[str]) -> None:
    for match in RETIRED_OPERATIONAL_RE.finditer(path.read_text(encoding="utf-8")):
        failures.append(f"RETIRED_OPERATIONAL_CONTRACT:{rel(path)}:{match[0]}")


PROJECTION_ONLY = tuple(map(Path, (
    "docs/STATUS.md", "docs/COVERAGE.md", "docs/DEPENDENCY_GRAPH.md",
    "docs/THEOREM_REGISTRY.md", "docs/DISPATCH_BOARD.md", "docs/PROOF_FRONTIER.md",
)))
PLAN_SECTIONS = (
    "Goal", "Context", "Constraints", "Acceptance", "Milestones", "Progress",
    "Decisions", "Validation", "Restart note",
)
# This deliberately checks ordinary inline Markdown links, not source-code examples
# or every dialect of Markdown. Evidence paths in backticks are not live hyperlinks.
LINK_RE = re.compile(r"(?<!!)\[[^\]\n]+\]\(\s*(<[^>\n]+>|[^\s)]+)(?:\s+[\"'][^\n]*?[\"'])?\s*\)")
GENERATED_RE = re.compile(
    r"<!-- GENERATED: (?P<name>[^>]+) -->.*?<!-- /GENERATED: (?P=name) -->", re.DOTALL,
)
GENERATED_OPEN_RE = re.compile(r"<!-- GENERATED: ([^>]+) -->")
GENERATED_CLOSE_RE = re.compile(r"<!-- /GENERATED: ([^>]+) -->")


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def without_fences(text: str) -> str:
    """Remove fenced examples without swallowing ordinary text after the fence."""
    result: list[str] = []
    fence_char = ""
    fence_length = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        match = re.match(r"(`{3,}|~{3,})", stripped)
        if not fence_char:
            if match:
                fence_char, fence_length = match[1][0], len(match[1])
            else:
                result.append(line)
        elif match and match[1][0] == fence_char and len(match[1]) >= fence_length:
            if not stripped[len(match[1]):].strip():
                fence_char, fence_length = "", 0
    return "\n".join(result)


def check_local_links(path: Path, failures: list[str]) -> None:
    for raw in LINK_RE.findall(without_fences(path.read_text(encoding="utf-8"))):
        target = raw.strip("<>")
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        candidate = (path.parent / unquote(parsed.path)).resolve()
        try:
            candidate.relative_to(ROOT.resolve())
        except ValueError:
            failures.append(f"LINK_ESCAPES_ROOT:{rel(path)}:{raw}")
            continue
        if not candidate.exists():
            failures.append(f"BROKEN_LINK:{rel(path)}:{raw}")


def check_projection_only(path: Path, failures: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    matches = list(GENERATED_RE.finditer(text))
    if not matches:
        failures.append(f"PROJECTION_WITHOUT_GENERATED_BLOCK:{rel(path)}")
        return
    opens = GENERATED_OPEN_RE.findall(text)
    closes = GENERATED_CLOSE_RE.findall(text)
    names = [match["name"] for match in matches]
    if opens != names or closes != names or len(set(names)) != len(names):
        failures.append(f"MALFORMED_GENERATED_BLOCKS:{rel(path)}")
    # An introduction is allowed; hand-authored history between/after blocks is not.
    for first, second in zip(matches, matches[1:]):
        if text[first.end():second.start()].strip():
            failures.append(f"MANUAL_TEXT_BETWEEN_GENERATED_BLOCKS:{rel(path)}")
    if text[matches[-1].end():].strip():
        failures.append(f"MANUAL_TAIL_AFTER_GENERATED_BLOCK:{rel(path)}")


def classify_document(name: str, catalog: dict) -> str | None:
    explicit = catalog["files"].get(name)
    if explicit is not None:
        return explicit
    matches = [prefix for prefix in catalog["directories"] if name.startswith(prefix)]
    return catalog["directories"][max(matches, key=len)] if matches else None


def check_agent_entry_router(agents: Path, claude: Path, failures: list[str]) -> None:
    """Keep the secondary entry a short pointer to the single AGENTS authority."""
    body = claude.read_text(encoding="utf-8")
    targets = LINK_RE.findall(without_fences(body))
    if targets.count("AGENTS.md") != 1:
        failures.append("ROOT_AGENT_ROUTER_POINTER_INVALID")
    if len(body.splitlines()) > 20 or body == agents.read_text(encoding="utf-8"):
        failures.append("ROOT_AGENT_ROUTER_NOT_THIN")


def load_catalog(failures: list[str]) -> dict | None:
    try:
        catalog = json.loads((ROOT / CATALOG).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        failures.append(f"INVALID_DOC_CATALOG:{exc}")
        return None
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 1:
        failures.append("INVALID_DOC_CATALOG_SCHEMA")
        return None
    if any(not isinstance(catalog.get(key), dict) for key in ("roles", "files", "directories")):
        failures.append("INVALID_DOC_CATALOG_MAPS")
        return None
    for name, spec in catalog["roles"].items():
        if not isinstance(spec, dict) or not isinstance(spec.get("check_links"), bool) or not spec.get("meaning"):
            failures.append(f"INVALID_DOC_ROLE:{name}")
    for mapping in ("files", "directories"):
        for name, role in catalog[mapping].items():
            if role not in catalog["roles"]:
                failures.append(f"UNKNOWN_DOC_ROLE:{name}:{role}")
            if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                failures.append(f"INVALID_DOC_CATALOG_PATH:{name}")
            if mapping == "directories" and not name.endswith("/"):
                failures.append(f"DOC_CATALOG_DIRECTORY_SLASH:{name}")
    return catalog


def check_plan(path: Path, expected: str, failures: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    if not re.search(rf"^Status:\s*{expected}\s*$", text, re.MULTILINE):
        failures.append(f"PLAN_STATUS:{rel(path)}:{expected}")
    headings = re.findall(r"^##\s+(.+?)\s*$", text, re.MULTILINE)
    for section in PLAN_SECTIONS:
        if section not in headings:
            failures.append(f"PLAN_MISSING_SECTION:{rel(path)}:{section}")
    if expected == "COMPLETE" and re.search(r"^\s*- \[ \]", without_fences(text), re.MULTILINE):
        failures.append(f"COMPLETED_PLAN_UNFINISHED_MILESTONE:{rel(path)}")


# Single current entrypoint: historical version headings must never become
# another "latest" launch instruction by accidental append-only editing.
CURRENT_CONTRACT = Path("CURRENT_CANONICAL_ENTRY.md")
CURRENT_ROUTERS = tuple(map(Path, (
    "AGENTS.md", "CLAUDE.md", "README.md", "GOALS.md", "PLANS.md", "PROMPTS.md", "harness/continuation.md",
    "THUNDER_GOAL_6PRO_REUSABLE.md", "campaign/CURRENT_GOAL.md",
    "campaign/CURRENT_DIRECTION.md", "docs/README.md",
    "docs/exec-plans/active/README.md",
)))
CURRENT_ENTRY_RE = re.compile(
    r"(?m)^\s*>\s*CURRENT_CANONICAL_ENTRY=(R[0-9]+(?:\.[0-9]+)*)\s*$"
)
SUPERSEDED_LAUNCH_RE = re.compile(
    r"(?im)^\s*>\s*\*\*[^\n]{0,160}(?:最新\s*R[0-9]|"
    r"R[0-9]+(?:\.[0-9]+)+[^\n]{0,100}(?:当前唯一|最新))"
)


def check_current_entrypoints(
    failures: list[str], *, files: tuple[Path, ...] = CURRENT_ROUTERS,
    contract: Path = CURRENT_CONTRACT,
) -> None:
    """One current marker per maintained router, bound to the single canonical spec.

    This is documentation-only: it never claims a Main task or mathematical
    certificate, and intentionally leaves historical dated plans unchanged.
    """
    source = ROOT / contract
    if not source.is_file():
        failures.append(f"CURRENT_EXECUTION_SPEC_MISSING:{contract.as_posix()}")
        return
    expected = CURRENT_ENTRY_RE.findall(source.read_text(encoding="utf-8"))
    if len(expected) != 1:
        failures.append("CURRENT_EXECUTION_SPEC_MARKER_INVALID")
        return
    for item in files:
        path = ROOT / item
        if not path.is_file():
            failures.append(f"CURRENT_ROUTER_MISSING:{item.as_posix()}")
            continue
        body = path.read_text(encoding="utf-8")
        marks = CURRENT_ENTRY_RE.findall(body)
        if len(marks) != 1 or marks[0] != expected[0]:
            failures.append(
                f"CURRENT_ENTRYPOINT_DRIFT:{item.as_posix()}:"
                f"expected={expected[0]} actual={','.join(marks) or 'NONE'}"
            )
        elif body.splitlines().index(next(
            line for line in body.splitlines()
            if CURRENT_ENTRY_RE.fullmatch(line)
        )) > 16:
            failures.append(f"CURRENT_ENTRYPOINT_NOT_UP_FRONT:{item.as_posix()}")
        if SUPERSEDED_LAUNCH_RE.search(body):
            failures.append(f"STALE_LAUNCH_BANNER:{item.as_posix()}")


def check_goal_pointer(failures: list[str]) -> None:
    source = ROOT / CURRENT_CONTRACT
    if not source.is_file():
        return
    body = source.read_text(encoding="utf-8")
    names = re.findall(r"(?m)^CURRENT_GOAL_FILE=([^\n]+)$", body)
    digests = re.findall(r"(?m)^GOAL_SHA256=([a-f0-9]{64})$", body)
    if names != ["THUNDER_GOAL_6PRO_REUSABLE.md"] or len(digests) != 1:
        failures.append("CURRENT_GOAL_POINTER_INVALID")
        return
    goal = ROOT / names[0]
    if not goal.is_file() or hashlib.sha256(goal.read_bytes()).hexdigest() != digests[0]:
        failures.append("CURRENT_GOAL_POINTER_SHA_MISMATCH")


def main() -> int:
    failures: list[str] = []
    check_current_entrypoints(failures)
    check_goal_pointer(failures)
    for item in REQUIRED:
        if not (ROOT / item).is_file():
            failures.append(f"MISSING:{item.as_posix()}")
    agents, claude = ROOT / "AGENTS.md", ROOT / "CLAUDE.md"
    if agents.is_file() and claude.is_file():
        check_agent_entry_router(agents, claude, failures)
        router = agents.read_text(encoding="utf-8")
        if len(router.splitlines()) > ROUTER_MAX_LINES:
            failures.append(f"AGENTS_TOO_LONG:{len(router.splitlines())}>{ROUTER_MAX_LINES}")
        for snippet in FORBIDDEN_ROUTER_SNIPPETS:
            if snippet.lower() in router.lower():
                failures.append(f"BOOT_CONTEXT_ANTIPATTERN:{snippet}")
    for item in CANONICAL_CURRENT_DOCS:
        path = ROOT / item
        if not path.is_file():
            failures.append(f"MISSING_CANONICAL_DOC:{item.as_posix()}")
            continue
        text = path.read_text(encoding="utf-8")
        for marker in STALE_LIVE_MARKERS:
            if marker in text:
                failures.append(f"STALE_LIVE_MARKER:{item.as_posix()}:{marker}")
        for match in LIVE_ASSIGNMENT_RE.finditer(text):
            failures.append(f"COPIED_LIVE_POLICY:{item.as_posix()}:{match[0]}")
    for item in PROJECTION_ONLY:
        path = ROOT / item
        if path.is_file():
            check_projection_only(path, failures)
        else:
            failures.append(f"MISSING_PROJECTION:{item.as_posix()}")
    catalog = load_catalog(failures)
    roles: Counter[str] = Counter()
    checked = 0
    paths = set((ROOT / "docs").rglob("*.md"))
    if catalog is not None:
        for name, role in catalog["files"].items():
            path = ROOT / name
            if path.is_file():
                paths.add(path)
            elif role != "generated":
                failures.append(f"CATALOG_PATH_MISSING:{name}")
        for path in sorted(paths):
            role = classify_document(rel(path), catalog)
            if role is None:
                failures.append(f"UNCLASSIFIED_DOCUMENT:{rel(path)}")
                continue
            roles[role] += 1
            spec = catalog["roles"].get(role, {})
            if spec.get("check_links") is True:
                check_local_links(path, failures)
                if role not in ("active-plan", "completed-plan"):
                    check_retired_operational_text(path, failures)
                checked += 1
            if role in ("active-plan", "completed-plan"):
                check_plan(path, "ACTIVE" if role == "active-plan" else "COMPLETE", failures)
    print("DOCS_CHECK=" + ("FAIL" if failures else "PASS"))
    print(f"CATALOG_DOCUMENTS={len(paths)}")
    print(f"CLASSIFIED_DOCUMENTS={sum(roles.values())}")
    print(f"CHECKED_LINK_DOCS={checked}")
    print("DOCUMENT_ROLES=" + json.dumps(dict(sorted(roles.items())), sort_keys=True))
    print(f"PROJECTION_ONLY_COUNT={len(PROJECTION_ONLY)}")
    print(f"CANONICAL_CURRENT_DOCS={len(CANONICAL_CURRENT_DOCS)}")
    if agents.is_file():
        print(f"AGENTS_LINES={len(agents.read_text(encoding='utf-8').splitlines())}")
    for failure in failures:
        print(f"- {failure}")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
