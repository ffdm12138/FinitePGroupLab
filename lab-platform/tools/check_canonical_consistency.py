#!/usr/bin/env python3
"""Check that active documents and root projections describe one V5 model."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any


CONTRACT_DOCS = (
    Path("campaign") / "CURRENT_GOAL.md",
    Path("campaign") / "CURRENT_DIRECTION.md",
    Path("CLAUDE.md"),
    Path("AGENTS.md"),
    Path("docs") / "architecture" / "AUTHORITY_MODEL.md",
    Path("docs") / "architecture" / "THUNDER_RELEASE_PROTOCOL.md",
    Path("docs") / "NEXT_MATH_GOAL_DRAFT.md",
    Path("docs") / "EFFECTIVE_POLICY.md",
)
OPERATIONAL_DOCS = (
    Path("docs") / "AGENT_WORKFLOW.md",
    Path("docs") / "CONSTITUTION.md",
    Path("docs") / "LAB_ARCHITECTURE.md",
)
COMMANDS = {"heartbeat-submit", "handoff-submit", "build-intent-submit"}
OBSOLETE_MARKERS = (
    "THUNDER_LAUNCH_READINESS_REPORT_V2",
    "THUNDER_LAUNCH_READINESS_REPORT_V3",
    "THUNDER_LAUNCH_READINESS_REPORT_V4",
    "THUNDER_LAUNCH_READINESS_V2",
    "THUNDER_LAUNCH_READINESS_V3",
    "THUNDER_LAUNCH_READINESS_V4",
    "WORKER_API_SURFACE_V4",
    "LAUNCH_CONTROL_MANIFEST_V4",
    "FAST_GATE_RECEIPT_V4",
    "THUNDER_READINESS",
    "test_coord.py",
)

# V6: the historical repair campaign is retired prose in every active
# contract/operational document.  Historical evidence (seals, archived
# receipts, THAW_PLAN) is provenance and stays out of this scan by design.
RETIRED_POLICY_MARKERS = ("ARCHITECTURE_REPAIR",)

_COORDINATOR_DIR = Path(__file__).resolve().parent / "coordinator"
if str(_COORDINATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_COORDINATOR_DIR))

try:
    from policy import (  # type: ignore
        DERIVED_EXECUTION_KEYS,
        execution_mode,
        load_policy,
        math_policy_sha256,
        policy_sha256,
    )
except Exception:  # pragma: no cover - the checker fails closed without it
    _POLICY_IMPORT_OK = False
else:
    _POLICY_IMPORT_OK = True

from readiness import resolve_v5_evidence_path


def _generated_hash(doc: str, key: str) -> str:
    match = re.search(r"<!--\s*" + key + r":\s*([0-9a-f]{64})\s*-->", doc)
    return match.group(1) if match else ""


def _policy_freshness(root: Path) -> tuple[bool, list[str]]:
    """Generated policy must match the live TOML byte-for-byte via hashes."""
    failures: list[str] = []
    if not _POLICY_IMPORT_OK:
        return False, ["POLICY_MODULE_IMPORT_FAILED"]
    pol = load_policy(root)
    if not pol:
        return False, ["POLICY_LOAD_EMPTY"]
    mode = execution_mode(pol)
    if mode not in {"SINGLE", "THUNDER"}:
        failures.append("EXECUTION_MODE_INVALID")
    derived_present = sorted(DERIVED_EXECUTION_KEYS & set(pol.keys()))
    if derived_present:
        failures.append("DERIVED_FIELDS_IN_TOML:" + ",".join(derived_present))
    doc = _read(root, Path("docs") / "EFFECTIVE_POLICY.md")
    if not doc:
        failures.append("EFFECTIVE_POLICY_MISSING")
        return False, failures
    doc_policy_hash = _generated_hash(doc, "POLICY_SHA256")
    doc_math_hash = _generated_hash(doc, "MATH_POLICY_SHA256")
    if doc_policy_hash != policy_sha256(root):
        failures.append("EFFECTIVE_POLICY_STALE_POLICY_SHA256")
    if doc_math_hash != math_policy_sha256(pol):
        failures.append("EFFECTIVE_POLICY_STALE_MATH_POLICY_SHA256")
    if mode and f"EXECUTION_MODE={mode}" not in doc:
        failures.append("EFFECTIVE_POLICY_MODE_MISMATCH")
    return not failures, failures


def _retired_policy_prose(root: Path) -> tuple[bool, list[str]]:
    failures: list[str] = []
    for rel in CONTRACT_DOCS + OPERATIONAL_DOCS:
        text = _read(root, rel)
        if not text:
            continue
        hits = [marker for marker in RETIRED_POLICY_MARKERS if marker in text]
        if hits:
            failures.append("RETIRED_POLICY_PROSE:" + rel.as_posix())
    return not failures, failures


def _read(root: Path, rel: Path) -> str:
    path = resolve_v5_evidence_path(root, rel)
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def _agents_claude_pointer_contract(root: Path) -> bool:
    """Use the same thin secondary-entry contract as the current docs checker."""
    from check_docs import check_agent_entry_router
    claude, agents = root / "CLAUDE.md", root / "AGENTS.md"
    if not claude.is_file() or not agents.is_file():
        return False
    failures = []
    try:
        check_agent_entry_router(agents, claude, failures)
    except (OSError, UnicodeError):
        return False
    return not failures


def _json(root: Path, rel: Path) -> dict[str, Any]:
    try:
        value = json.loads(_read(root, rel))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _readiness_mutation_counts(root: Path) -> dict[str, int]:
    """Count the mutation classes a pure verifier must never perform."""
    source = _read(root, Path("tools") / "coordinator" / "readiness.py")
    if not source:
        return {"db": -1, "file": -1, "issue": -1}
    db_writes = len(re.findall(
        r"\b(?:UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM|CREATE\s+TABLE|ALTER\s+TABLE)\b",
        source, re.I,
    )) + len(re.findall(r"\bconnect(?:_read_only)?\s*\(", source))
    file_mutations = len(re.findall(
        r"\b\w*(?:write_|atomic_write|_to_disk|mkdir|rmtree|unlink|rename)\w*\s*\(", source
    ))
    issue_mutations = len(re.findall(r"\b\w*(?:resolve_impact|close_issue|settle)\w*\s*\(", source, re.I))
    return {"db": db_writes, "file": file_mutations, "issue": issue_mutations}


def _readiness_is_pure(root: Path) -> bool:
    source = _read(root, Path("tools") / "coordinator" / "readiness.py")
    if not source:
        return False
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    forbidden_imports = {"store", "coord", "closeout", "release", "subprocess"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name.split(".", 1)[0] in forbidden_imports for alias in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".", 1)[0] in forbidden_imports:
                return False
        elif isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else (
                node.func.attr if isinstance(node.func, ast.Attribute) else ""
            )
            if re.search(r"(?:write|insert|delete|settle|resolve_impact|subprocess)", name, re.I):
                return False
    return True


def _no_staging_readiness_pass(root: Path) -> bool:
    source = _read(root, Path("tools") / "coordinator" / "closeout.py")
    first_test = source.find("subprocess.run(")
    report_writes = [
        match.start()
        for match in re.finditer(r"write_json\(root\s*/\s*CANONICAL_REPORT_REL", source)
    ]
    return first_test >= 0 and bool(report_writes) and min(report_writes) > first_test


def _worker_imports_main_absent(root: Path) -> bool:
    forbidden = {"coord", "main_cli", "release", "readiness", "closeout", "builds", "tasks", "projections", "operations"}
    for rel in (
        Path("tools") / "coordinator" / "worker.py",
        Path("tools") / "coordinator" / "worker_protocol.py",
    ):
        source = _read(root, rel)
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name.split(".", 1)[0] in forbidden for alias in node.names):
                    return False
            elif isinstance(node, ast.ImportFrom):
                if (node.module or "").split(".", 1)[0] in forbidden:
                    return False
    return True


def check(root: Path, *, require_report: bool | None = None, post_release: bool | None = None) -> dict[str, Any]:
    root = Path(root).resolve()
    if post_release is None:
        post_release = (
            (root / "docs" / "architecture" / "THUNDER_RELEASE_APPLIED.json").is_file()
            or (root / "archive" / "architecture" / "20260915_thunder_release_superseded"
                / "THUNDER_RELEASE_APPLIED.json").is_file()
        )
    if require_report is None:
        require_report = not post_release
    failures: list[str] = []
    doc_results: dict[str, bool] = {}
    agents_claude_pointer = _agents_claude_pointer_contract(root)
    if not agents_claude_pointer:
        failures.append("AGENTS_CLAUDE_POINTER_CONTRACT")
    required_doc_lines = (
        "AUTHORITY_MODEL=MAIN_CONTROL_PLANE",
        "LAUNCH_GATE=THUNDER_LAUNCH_READINESS_V5",
        "LAUNCH_REPORT_SCHEMA=THUNDER_LAUNCH_READINESS_REPORT_V5",
        "WORKER_SURFACE_SCHEMA=WORKER_API_SURFACE_V5",
        "LAUNCH_CONTROL_MANIFEST_SCHEMA=LAUNCH_CONTROL_MANIFEST_V5",
        "BOOTSTRAP_SECRET_REQUIRED=false",
        "MAIN_CAPABILITY_REQUIRED=false",
        "TOKEN_ROTATION_OR_EXPIRY_GATE=false",
    )
    for rel in CONTRACT_DOCS:
        text = _read(root, rel)
        obsolete = [marker for marker in OBSOLETE_MARKERS if marker in text]
        if rel in {Path("AGENTS.md"), Path("CLAUDE.md")}:
            ok = (bool(text) and agents_claude_pointer and not obsolete
                  and "CURRENT_CANONICAL_ENTRY=R15" in text
                  and "USER_REQUIREMENT=REQ-FPG-067" in text)
        elif post_release and rel == Path("campaign") / "CURRENT_GOAL.md":
            ok = bool(text) and ("SINGLE" in text or "THUNDER" in text or "CURRENT_GOAL" in text) and not obsolete
        elif post_release and rel == Path("campaign") / "CURRENT_DIRECTION.md":
            ok = bool(text) and ("post Thunder Release" in text or "NORMAL" in text) and not obsolete
        else:
            ok = bool(text) and all(item in text for item in required_doc_lines) and not obsolete
        doc_results[rel.as_posix()] = ok
        if not ok:
            failures.append("DOC_CONTRACT:" + rel.as_posix())
    for rel in OPERATIONAL_DOCS:
        text = _read(root, rel)
        obsolete = [marker for marker in OBSOLETE_MARKERS if marker in text]
        worker_surface = all(
            item in text
            for item in (
                "worker.py heartbeat-submit",
                "worker.py handoff-submit",
                "worker.py build-intent-submit",
            )
        )
        old_worker_build = "Workers submit `coord.py build-request`" in text or "工人 `build-request`" in text
        ok = bool(text) and worker_surface and not obsolete and not old_worker_build
        doc_results[rel.as_posix()] = ok
        if not ok:
            failures.append("OPERATIONAL_WORKER_CONTRACT:" + rel.as_posix())

    worker = _json(root, Path("docs") / "architecture" / "WORKER_API_SURFACE.json")
    worker_commands = {
        str(item.get("command") or "")
        for item in worker.get("allowed_commands") or []
        if isinstance(item, dict)
    }
    worker_ok = (
        worker.get("schema_version") == "WORKER_API_SURFACE_V5"
        and worker.get("authority_model") == "MAIN_CONTROL_PLANE"
        and worker_commands == COMMANDS
        and worker.get("main_mutation_commands") == []
        and worker.get("bootstrap_secret_required") is False
        and worker.get("main_capability_required") is False
        and worker.get("MAIN_PROCESS_ISOLATION") == "HARNESS_ENFORCED"
        and worker.get("WORKER_PARSER_CONTROL_API_ABSENT") is True
        and worker.get("WORKER_MODULE_MAIN_IMPORT_ABSENT") is True
    )
    if not worker_ok:
        failures.append("WORKER_SURFACE_CONTRACT")

    manifest = _json(root, Path("docs") / "architecture" / "LAUNCH_CONTROL_MANIFEST.json")
    manifest_ok = (
        manifest.get("schema_version") == "LAUNCH_CONTROL_MANIFEST_V5"
        and manifest.get("authority_model") == "MAIN_CONTROL_PLANE"
        and manifest.get("bootstrap_secret_required") is False
        and manifest.get("main_capability_required") is False
        and manifest.get("token_rotation_or_expiry_gate") is False
        and not manifest.get("missing_files")
        and bool(str(manifest.get("manifest_sha256") or ""))
    )
    if not manifest_ok:
        failures.append("LAUNCH_MANIFEST_CONTRACT")

    report = _json(root, Path("docs") / "architecture" / "THUNDER_LAUNCH_READINESS_REPORT.json")
    report_ok = (
        report.get("schema_version") == "THUNDER_LAUNCH_READINESS_REPORT_V5"
        and report.get("authority_model") == "MAIN_CONTROL_PLANE"
        and report.get("bootstrap_secret_required") is False
        and report.get("main_capability_required") is False
    )
    if require_report:
        report_ok = report_ok and report.get("thunder_launch_readiness") == "PASS"
    if not report_ok:
        failures.append("READINESS_REPORT_CONTRACT")

    next_goal_v5 = doc_results.get("docs/NEXT_MATH_GOAL_DRAFT.md", False)
    mutation_counts = _readiness_mutation_counts(root)
    readiness_pure = _readiness_is_pure(root) and all(count == 0 for count in mutation_counts.values())
    no_staging_pass = _no_staging_readiness_pass(root)
    full_suite_required = (
        "V5_TEST_SUMMARY_FULL_SUITE_REQUIRED" in _read(root, Path("tools") / "coordinator" / "readiness.py")
        and "component_suites" in _read(root, Path("tools") / "coordinator" / "readiness.py")
        and "test_unit_v5.py" in _read(root, Path("tools") / "coordinator" / "closeout.py")
        and "test_synthetic_release_v5.py" in _read(root, Path("tools") / "coordinator" / "closeout.py")
        and "test_live_state_v5.py" in _read(root, Path("tools") / "coordinator" / "closeout.py")
    )
    worker_imports_main_absent = _worker_imports_main_absent(root)
    release_text = _read(root, Path("tools") / "coordinator" / "release.py")
    release_consumer_single = (
        "from readiness import require_canonical_v5_readiness" in release_text
        and "def require_canonical_v5_readiness" not in release_text
        and "def run_canonical_launch_readiness_v5" not in release_text
    )
    policy_fresh_ok, policy_fresh_failures = _policy_freshness(root)
    retired_prose_ok, retired_prose_failures = _retired_policy_prose(root)
    if not next_goal_v5:
        failures.append("NEXT_MATH_GOAL_V5_CONSISTENT")
    if not readiness_pure:
        failures.append("READINESS_PURE")
    if not no_staging_pass:
        failures.append("NO_STAGING_READINESS_PASS")
    if not full_suite_required:
        failures.append("FULL_SUITE_REQUIRED")
    if not worker_imports_main_absent:
        failures.append("WORKER_MODULE_MAIN_IMPORT_ABSENT")
    if not release_consumer_single:
        failures.append("RELEASE_SINGLE_READINESS_CONSUMER")
    if not policy_fresh_ok:
        failures.extend(policy_fresh_failures)
    if not retired_prose_ok:
        failures.extend(retired_prose_failures)

    payload = {
        "schema_version": "CANONICAL_OPERATIONAL_CONSISTENCY_V2",
        "root": str(root),
        "documents": doc_results,
        "agents_claude_pointer_contract": agents_claude_pointer,
        "worker_surface": worker_ok,
        "launch_manifest": manifest_ok,
        "readiness_report": report_ok,
        "NEXT_MATH_GOAL_V5_CONSISTENT": next_goal_v5,
        "READINESS_PURE": readiness_pure,
        "READINESS_DB_WRITES": mutation_counts["db"],
        "READINESS_FILE_MUTATIONS": mutation_counts["file"],
        "READINESS_ISSUE_MUTATIONS": mutation_counts["issue"],
        "NO_STAGING_READINESS_PASS": no_staging_pass,
        "FULL_SUITE_REQUIRED": full_suite_required,
        "WORKER_MODULE_MAIN_IMPORT_ABSENT": worker_imports_main_absent,
        "RELEASE_SINGLE_READINESS_CONSUMER": release_consumer_single,
        "POLICY_FRESHNESS": policy_fresh_ok,
        "RETIRED_POLICY_PROSE": retired_prose_ok,
        "CANONICAL_OPERATIONAL_CONSISTENCY": "PASS" if not failures else "FAIL",
        "require_report": require_report,
        "failures": failures,
        "result": "PASS" if not failures else "FAIL",
        "fail_closed": True,
    }
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="check active V5 operational consistency")
    parser.add_argument("--root", default=".")
    parser.add_argument("--allow-missing-report", action="store_true")
    parser.add_argument("--json", dest="json_path", default="")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    # Keep the command-line entry point aligned with ``check``'s live-state
    # semantics: before release, a readiness report must be PASS; after a
    # release receipt exists, the report is historical evidence and its FAIL
    # value must not invalidate the post-release consistency check.  The
    # explicit flag remains as a pre-release diagnostic override.
    payload = check(
        root,
        require_report=False if args.allow_missing_report else None,
    )
    if str(args.json_path or "").strip():
        path = Path(args.json_path)
        if not path.is_absolute():
            path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("CANONICAL_OPERATIONAL_CONSISTENCY=" + payload["result"])
    for key in (
        "NEXT_MATH_GOAL_V5_CONSISTENT",
        "READINESS_PURE",
        "NO_STAGING_READINESS_PASS",
        "FULL_SUITE_REQUIRED",
        "WORKER_MODULE_MAIN_IMPORT_ABSENT",
        "POLICY_FRESHNESS",
        "RETIRED_POLICY_PROSE",
    ):
        print(key + "=" + ("PASS" if payload[key] else "FAIL"))
    for failure in payload["failures"]:
        print("CANONICAL_OPERATIONAL_FAILURE=" + failure)
    return 0 if payload["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
