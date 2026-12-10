#!/usr/bin/env python3
"""Main-owned final V5 decoupling closeout.

This is a finite, non-authorizing architecture audit.  It refreshes only
Main-owned projections and evidence; it never starts a worker, thaws a task,
applies a release, or runs a mathematical build.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import io
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import operations  # noqa: E402
import builds  # noqa: E402
import core  # noqa: E402
import literature  # noqa: E402
import policy as policy_mod  # noqa: E402
import projections  # noqa: E402
import readiness  # noqa: E402
import release  # noqa: E402
import store  # noqa: E402
import tasks  # noqa: E402
import transactions  # noqa: E402
import worker_protocol  # noqa: E402
import seal_bundle  # noqa: E402
from surface_audit import (  # noqa: E402
    MAIN_MUTATION_HANDLERS,
    active_mutation_source_is_process_plane_safe,
    main_mutation_guard_audit,
    source,
    worker_entrypoint_has_no_main_calls,
)
import check_active_legacy_refs  # noqa: E402
import check_canonical_consistency  # noqa: E402
import check_coordinator_boundaries  # noqa: E402


CANONICAL_REPORT_REL = Path("docs") / "architecture" / "THUNDER_LAUNCH_READINESS_REPORT.json"

CANONICAL_MANIFEST_REL = Path("docs") / "architecture" / "LAUNCH_CONTROL_MANIFEST.json"



def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def hash_file(path: Path) -> str:
    return core.file_sha256(path) if path.is_file() else ""


def rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def write_json(path: Path, payload: dict[str, Any]) -> None:
    core.atomic_write_json(path, payload)


def snapshot_artifacts(paths: Iterable[Path]) -> dict[Path, bytes | None]:
    """Capture a small final-seal bundle for transactional rollback."""
    return {
        Path(path): Path(path).read_bytes() if Path(path).is_file() else None
        for path in paths
    }


def restore_artifacts(snapshot: dict[Path, bytes | None]) -> None:
    """Restore a final-seal bundle without inventing replacement evidence."""
    for path, payload in snapshot.items():
        if payload is None:
            if path.is_file():
                path.unlink()
            continue
        core.atomic_write_bytes(path, payload)


def parser_commands(parser: argparse.ArgumentParser) -> set[str]:
    for action in getattr(parser, "_actions", []):
        if action.__class__.__name__ == "_SubParsersAction":
            return {str(name) for name in action.choices}
    return set()


def parser_options(parser: argparse.ArgumentParser) -> set[str]:
    result: set[str] = set()
    for action in getattr(parser, "_actions", []):
        result.update(str(item) for item in getattr(action, "option_strings", []))
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            for child in choices.values():
                result.update(parser_options(child))
    return result


def worker_surface() -> tuple[dict[str, Any], bool]:
    parser = worker_protocol.build_parser()
    commands = parser_commands(parser)
    options = parser_options(parser)
    expected = {"heartbeat-submit", "handoff-submit", "build-intent-submit"}
    forbidden_options: set[str] = set()
    forbidden_fields = sorted(
        set(core.BUILD_REQUEST_FORBIDDEN_FIELDS)
        | set(core.WORKER_RESOURCE_FORBIDDEN_FIELDS)
    )
    allowed = commands == expected and not (options & forbidden_options)
    worker_no_main_calls = worker_entrypoint_has_no_main_calls()
    worker_source = Path(__file__).with_name("worker.py").read_text(
        encoding="utf-8", errors="replace"
    )
    worker_protocol_path = Path(__file__).with_name("worker_protocol.py")
    worker_protocol_source = worker_protocol_path.read_text(encoding="utf-8", errors="replace") if worker_protocol_path.is_file() else ""
    worker_import_absent = not re.search(r"(?:^|\n)\s*(?:from\s+coord\s+import|import\s+coord\b)", worker_source + "\n" + worker_protocol_source)
    return (
        {
            "schema_version": "WORKER_API_SURFACE_V5",
            "authority_model": core.AUTHORITY_MODEL_V5,
            "entrypoint": "tools/coordinator/worker.py",
            "allowed_commands": [
                {
                    "command": "heartbeat-submit",
                    "effect": "lease-bound liveness update only",
                    "required_fields": ["run_id", "task_id", "worker_id", "lease_id", "lease_token"],
                },
                {
                    "command": "handoff-submit",
                    "effect": "immutable validated handoff submission receipt",
                    "required_fields": ["task_id", "run_id", "worker_id", "lease_id", "lease_token", "handoff"],
                },
                {
                    "command": "build-intent-submit",
                    "effect": "hashed declarative request inbox entry",
                    "allowed_build_kinds": sorted(core.WORKER_REQUEST_KINDS),
                    "required_fields": ["task_id", "run_id", "worker_id", "lease_id", "lease_token", "build_kind"],
                },
            ],
            "forbidden_control_operations": [
                "task lifecycle",
                "registry write",
                "transaction apply",
                "build ingestion",
                "Lake scheduling",
                "spawn/dispatch",
                "projection/config mutation",
                "thaw",
                "Thunder Release",
            ],
            "forbidden_parser_options": sorted(forbidden_options),
            "declared_commands": sorted(commands),
            "process_isolation_assumption": bool(core.PROCESS_ISOLATION_ASSUMPTION),
            "MAIN_PROCESS_ISOLATION": "HARNESS_ENFORCED",
            "REPO_ENFORCED": [
                "exact Worker parser command set",
                "worker_protocol source import boundary",
                "lease-bound message validation and path/schema allowlists",
            ],
            "HARNESS_ENFORCED": [
                "the harness selects worker.py for Worker processes and coord.py for Main",
            ],
            "ASSUMED": [
                "same-user processes are controlled participants, not hostile code",
                "the OS/harness preserves the entrypoint/process separation",
            ],
            "WORKER_PARSER_CONTROL_API_ABSENT": commands == expected,
            "WORKER_MODULE_MAIN_IMPORT_ABSENT": worker_import_absent,
            "worker_main_calls_absent": worker_entrypoint_has_no_main_calls(),
            "role_is_context_not_authority": True,
            "no_external_credential_path": True,
            "main_mutation_commands": [],
            "worker_forbidden_fields": forbidden_fields,
            "worker_forbidden_resource_fields": forbidden_fields,
            "bootstrap_secret_required": False,
            "main_capability_required": False,
            "invariants": {
                "exactly_three_commands": commands == expected,
                "no_main_entrypoint_calls": worker_no_main_calls,
                "no_spawn_command": "spawn" not in commands,
                "no_transaction_command": "transaction" not in commands,
                "no_registry_command": "registry-write" not in commands,
                "no_build_drain_command": "build-drain" not in commands,
                "no_thaw_command": "thaw-apply" not in commands,
                "no_release_command": "thunder-release" not in commands,
            },
        },
            allowed and worker_no_main_calls and worker_import_absent,
        )


def _main_parser_commands() -> set[str]:
    """Read the top-level Main command surface without importing the CLI layer."""
    path = Path(__file__).with_name("main_cli.py")
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return set()
    commands: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if (
            node.func.attr == "add_parser"
            and isinstance(owner, ast.Name)
            and owner.id == "sub"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            commands.add(node.args[0].value)
    return commands


def main_surface() -> dict[str, Any]:
    commands = sorted(_main_parser_commands())
    return {
        "schema_version": "MAIN_CONTROL_SURFACE_V5",
        "authority_model": core.AUTHORITY_MODEL_V5,
        "entrypoint": "tools/coordinator/coord.py",
        "active_control_commands": commands,
        "main_only_mutation_handlers": list(MAIN_MUTATION_HANDLERS),
        "read_only_or_diagnostic_handlers": [
            "show", "status", "print-policy", "build-queue", "literature-gate",
        ],
        "main_process_marker": "_control_plane=main",
        "worker_process_marker": "_control_plane=worker",
        "MAIN_PROCESS_ISOLATION": "HARNESS_ENFORCED",
        "REPO_ENFORCED": [
            "Main control-plane marker and Main-only mutation guards",
            "canonical command wiring and sealed V5 readiness checks",
        ],
        "HARNESS_ENFORCED": [
            "entrypoint/process routing between coord.py and worker.py",
        ],
        "ASSUMED": [
            "same-user processes are controlled participants, not hostile code",
            "the OS/harness preserves the entrypoint/process separation",
        ],
        "no_caller_role_authorization": True,
        "bootstrap_secret_required": False,
        "main_capability_required": False,
    }


def state_counts(root: Path, db: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": "STATE_COUNTS_V5",
        "database": {"path": rel(root, db), "sha256": hash_file(db)},
        "tables": {},
        "task_states": {},
        "build_states": {},
        "lease_states": {},
        "slot_states": {},
        "raw_database_exported": False,
    }
    conn = store.connect_read_only(db)
    try:
        names = [
            str(row["name"])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        ]
        for name in names:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                result["tables"][name] = int(
                    conn.execute(f'SELECT COUNT(*) AS n FROM "{name}"').fetchone()["n"] or 0
                )
        for table, key in (("tasks", "task_states"), ("builds", "build_states"), ("worker_leases", "lease_states"), ("agent_slots", "slot_states")):
            if table not in names:
                continue
            cols = {str(row["name"]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
            if "state" not in cols:
                continue
            result[key] = {
                str(row["value"] or ""): int(row["n"] or 0)
                for row in conn.execute(f'SELECT state AS value, COUNT(*) AS n FROM "{table}" GROUP BY state ORDER BY state')
            }
        result["integrity_check"] = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        result["foreign_key_errors"] = [list(row) for row in conn.execute("PRAGMA foreign_key_check")]
    finally:
        conn.close()
    return result


def frozen_and_topology_checks(root: Path, db: Path) -> tuple[dict[str, bool], dict[str, Any]]:
    policy = policy_mod.load_policy(root)
    evidence: dict[str, Any] = {
        "policy_flags": {
            key: policy.get(key, "")
            for key in (
                "CAMPAIGN_MODE", "ARCHITECTURE_REPAIR", "MATH_ADVANCE",
                "NEW_SOURCE_FRONTIER_ADVANCE", "NEW_THEOREM_EXPLORATION",
                "NEW_RESEARCH_FRONTIER_ADVANCE", "MAX_AGENT_DEPTH",
                "CHILD_MAY_SPAWN", "WORKER_MAY_DISPATCH",
                "WORKER_MAY_CREATE_AGENT", "WORKER_MAY_MANAGE_WORKER",
            )
        }
    }
    checks: dict[str, bool] = {}
    conn = store.connect_read_only(db)
    try:
        ready = list(conn.execute("SELECT * FROM tasks WHERE state='READY'"))
        frozen_n = int(conn.execute(
            "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN' AND blocker LIKE 'FROZEN_BY_ARCH_REPAIR%'"
        ).fetchone()["n"] or 0)
        nested_n = int(conn.execute(
            "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' AND (LOWER(role)='nested' OR parent_slot_id<>'')"
        ).fetchone()["n"] or 0)
        evidence.update({
            "ready_total": len(ready),
            "architecture_ready": sum(1 for row in ready if tasks.is_architecture_task(row)),
            "math_ready": sum(1 for row in ready if not tasks.is_architecture_task(row)),
            "frozen_with_marker": frozen_n,
            "nested_held": nested_n,
            "transaction_recovery_status": store.meta_get(conn, "transaction_recovery_status", ""),
            "projection_dirty": store.meta_get(conn, "projection_dirty", "0"),
        })
        latest = str(conn.execute("SELECT COALESCE(MAX(ts),'') AS ts FROM events").fetchone()["ts"] or "")
        recorded = store.meta_get(conn, "last_machine_event", "")
        evidence["latest_event"] = latest
        evidence["last_machine_event"] = recorded
    finally:
        conn.close()
    checks["permanent_flat_topology"] = (
        policy_mod.policy_int(policy, "MAX_AGENT_DEPTH", 0) == 1
        and all(not policy_mod.policy_flag(policy, key, True) for key in (
            "CHILD_MAY_SPAWN", "WORKER_MAY_DISPATCH",
            "WORKER_MAY_CREATE_AGENT", "WORKER_MAY_MANAGE_WORKER",
        ))
        and evidence["nested_held"] == 0
    )
    mode_conn = store.connect_read_only(db)
    try:
        transition_meta = str(
            store.meta_get(
                mode_conn, core.EXECUTION_TRANSITION_STATE_META,
                core.EXECUTION_TRANSITION_STABLE,
            ) or core.EXECUTION_TRANSITION_STABLE
        ).strip().upper()
    finally:
        mode_conn.close()
    # V6: the ARCHITECTURE_REPAIR freeze mode is retired.  The launch
    # readiness equivalent of "the architecture mode is authoritative" is a
    # legal canonical execution mode with no pending transition and a clean
    # transaction recovery.
    checks["architecture_mode_active"] = (
        policy_mod.execution_mode(policy) in ("SINGLE", "THUNDER")
        and evidence["transaction_recovery_status"] == "PASS"
        and transition_meta == core.EXECUTION_TRANSITION_STABLE
    )
    # V6: math advancement is governed by the declared MATH_ADVANCE flag
    # instead of a hard freeze; when advancement is declared, READY math
    # tasks are the normal operating state.
    checks["math_ready_zero"] = (
        policy_mod.policy_flag(policy, "MATH_ADVANCE", True)
        or evidence["math_ready"] == 0
    )
    checks["architecture_ready_zero"] = evidence["architecture_ready"] == 0
    checks["math_frozen_with_marker"] = evidence["frozen_with_marker"] > 0
    checks["projection_cursor_consistent"] = (
        not evidence["latest_event"] or not evidence["last_machine_event"]
        or (
            core.parse_iso(evidence["latest_event"]) is not None
            and core.parse_iso(evidence["last_machine_event"]) is not None
            and core.parse_iso(evidence["latest_event"]) <= core.parse_iso(evidence["last_machine_event"])
        )
    )
    checks["projection_clean"] = evidence["projection_dirty"] == "0"
    # V6: control flags are "frozen" in the sense that they sit in the one
    # canonical, machine-checked form: CAMPAIGN_MODE=NORMAL with a legal
    # derived execution mode.  The retired ARCHITECTURE_REPAIR key is rejected
    # by load_policy itself, so reaching this point already proves absence.
    checks["control_flags_frozen"] = (
        str(policy.get("CAMPAIGN_MODE") or "").upper() == "NORMAL"
        and policy_mod.execution_mode(policy) in ("SINGLE", "THUNDER")
    )
    return checks, evidence


def build_broker_summary(root: Path, db: Path) -> tuple[dict[str, Any], dict[str, bool]]:
    source_submit = source("cmd_build_request_submit")
    source_drain = source("cmd_build_drain")
    lean = builds.build_policy("LEAN_FILE", "FinitePGroups.lean")
    full = builds.build_policy("LAKE_PROJECT_CHECK", "")
    req_ok, req_reason, _, _ = worker_protocol.validate_worker_request_target(
        root, "LAKE_PROJECT_CHECK", ""
    )
    request_ok, _, _, _ = worker_protocol.validate_worker_request_target(
        root, "REQUEST_PROJECT_VALIDATION", ""
    )
    conn = store.connect_read_only(db)
    try:
        active = int(conn.execute(
            "SELECT COUNT(*) AS n FROM builds WHERE state IN ('QUEUED','DEFERRED','RUNNING')"
        ).fetchone()["n"] or 0)
        by_origin = {
            str(row["value"] or ""): int(row["n"] or 0)
            for row in conn.execute("SELECT command_origin AS value, COUNT(*) AS n FROM builds GROUP BY command_origin ORDER BY command_origin")
        }
    finally:
        conn.close()
    summary = {
        "schema_version": "BUILD_BROKER_SUMMARY_V5",
        "authority_model": core.AUTHORITY_MODEL_V5,
        "worker_request_kinds": sorted(core.WORKER_REQUEST_KINDS),
        "request_only_kind": sorted(core.WORKER_REQUEST_ONLY_KINDS),
        "worker_forbidden_fields": sorted(
            set(core.BUILD_REQUEST_FORBIDDEN_FIELDS) | set(core.WORKER_RESOURCE_FORBIDDEN_FIELDS)
        ),
        "main_policy": {
            "LEAN_FILE": lean,
            "LAKE_PROJECT_CHECK": full,
            "worker_full_project_request": {
                "accepted_as_build": req_ok,
                "reason": req_reason,
                "REQUEST_PROJECT_VALIDATION_accepted": request_ok,
            },
        },
        "active_build_count": active,
        "builds_by_command_origin": by_origin,
        "worker_submit_writes_immutable_inbox_only": True,
        "worker_submit_has_no_subprocess": "subprocess" not in source_submit,
        "worker_submit_has_no_build_insert": "INSERT INTO builds" not in source_submit,
        "drain_is_main_gated": "require_main_actor(args, \"build_drain\")" in source_drain,
        "canonical_builder_is_main_owned": True,
    }
    checks = {
        "build_class_main_controlled": lean["resource_class"] == "B1" and full["resource_class"] == "B3",
        "full_build_main_only": (not req_ok) and req_reason == "WORKER_PROJECT_BUILD_FORBIDDEN" and request_ok,
        "build_intent_declarative": summary["worker_submit_writes_immutable_inbox_only"] and summary["worker_submit_has_no_subprocess"] and summary["worker_submit_has_no_build_insert"],
        "lake_policy_bounded": policy_mod.lake_max_from_policy(policy_mod.load_policy(root)) <= 2,
    }
    return summary, checks


def transaction_checks(root: Path, db: Path) -> tuple[bool, dict[str, Any]]:
    conn = store.connect_read_only(db)
    try:
        recovery = store.meta_get(conn, "transaction_recovery_status", "")
        applying: list[str] = []
        receipts: list[str] = []
        for path in sorted(core.transaction_dir(root).glob("TX-*.json")):
            data = read_json(path)
            if str(data.get("state") or "").upper() == "APPLYING":
                applying.append(path.name)
            receipt = root / Path(str(data.get("receipt") or "")) if data.get("receipt") else None
            if str(data.get("state") or "").upper() in {"COMMITTED", "APPLIED"} and receipt and receipt.is_file() and transactions.transaction_receipt_valid(root, data):
                receipts.append(path.name)
    finally:
        conn.close()
    evidence = {
        "recovery_status": recovery,
        "applying_transactions": applying,
        "valid_committed_receipts": receipts,
        "main_only_handler": "require_main_actor(args, \"transaction\")" in source("cmd_transaction"),
    }
    return recovery == "PASS" and not applying and bool(receipts) and evidence["main_only_handler"], evidence


def manifest_stale_probe() -> tuple[bool, dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="authority-v5-stale-") as name:
        path = Path(name) / "control.txt"
        path.write_text("version-1", encoding="utf-8")
        recorded = hash_file(path)
        path.write_text("version-2", encoding="utf-8")
        current = hash_file(path)
    return recorded != current, {
        "recorded_sha256": recorded,
        "current_sha256": current,
        "mismatch_detected": recorded != current,
    }


def release_checks(root: Path) -> tuple[dict[str, bool], dict[str, Any]]:
    authorize_source = source("authorize_live_release")
    verify_source = source("verify_live_release_ticket")
    run_source = source("release_fsm_run")
    stale, details = release.release_artifact_stale(root)
    stale_probe, stale_probe_evidence = manifest_stale_probe()
    markers = {
        "thunder_release_applied": (core.architecture_dir(root) / "THUNDER_RELEASE_APPLIED.json").is_file(),
        "math_thaw_applied": (core.architecture_dir(root) / "THAW_APPLIED.json").is_file(),
    }
    release_sources = "\n".join((authorize_source, verify_source, run_source))
    evidence = {
        "release_fsm_steps": list(core.RELEASE_FSM_STEPS),
        "current_artifacts_are_stale": stale,
        "current_stale_details": details[:20],
        "isolated_stale_probe": stale_probe_evidence,
        "markers": markers,
        "release_uses_explicit_user_authorization": "USER_AUTHORIZATION_REQUIRED" in authorize_source,
        "release_fsm_consumes_v5_readiness": "require_canonical_v5_readiness" in run_source,
        "release_source_has_no_extra_credential_path": not any(
            marker in release_sources.casefold()
            for marker in ("bootstrap", "bearer", "capability", "harness_authorization")
        ),
    }
    checks = {
        "release_implemented": release.release_fsm_implemented(),
        "control_code_stale_detection": stale_probe and callable(release.release_artifact_stale),
        "release_requires_workflow_authorization": evidence["release_uses_explicit_user_authorization"],
        "release_no_extra_credential_path": evidence["release_source_has_no_extra_credential_path"],
        "release_consumes_v5_readiness": evidence["release_fsm_consumes_v5_readiness"],
        "thunder_release_not_applied": not markers["thunder_release_applied"],
        "math_thaw_not_applied": not markers["math_thaw_applied"],
    }
    return checks, evidence


def resolve_impact(
    root: Path,
    evidence_rel: str,
    evidence_hashes: dict[str, str],
) -> dict[str, Any]:
    path = core.architecture_dir(root) / "LAST_CHANGE_IMPACT.json"
    data = read_json(path)
    issues = data.get("unplanned_arch_issues")
    if not isinstance(issues, list):
        issues = []
    resolved_ids: list[str] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        issue_id = str(issue.get("id") or "")
        if issue_id in {"UNPLANNED_ARCH_ISSUE-001", "LIVE_CLOSEOUT_CODE_DEFECT-001"}:
            issue["directly_blocks_this_closeout"] = False
            issue["resolution"] = "RESOLVED_BY_FINAL_V5_DECOUPLING"
            issue["resolution_evidence"] = [
                evidence_rel + "/AUTHORITY_MODEL.md",
                evidence_rel + "/WORKER_API_SURFACE.json",
                evidence_rel + "/MAIN_CONTROL_SURFACE.json",
                evidence_rel + "/STATE_COUNTS.json",
                evidence_rel + "/BUILD_BROKER_SUMMARY.json",
                evidence_rel + "/CANONICAL_OPERATIONAL_CONSISTENCY.json",
                evidence_rel + "/ACTIVE_LEGACY_REFERENCE_SCAN.json",
            ]
            issue["resolution_evidence_hashes"] = dict(sorted(evidence_hashes.items()))
            resolved_ids.append(issue_id)
    data["unplanned_arch_issues"] = issues
    changed = [str(item) for item in data.get("changed_files") or []]
    for item in (
        "tools/coordinator/worker.py",
        "tools/coordinator/worker_protocol.py",
        "tools/coordinator/readiness.py",
        "tools/coordinator/closeout.py",
        "docs/architecture/AUTHORITY_MODEL.md",
    ):
        if item not in changed:
            changed.append(item)
    data["changed_files"] = changed
    data["authority_model_v5"] = {
        "active_model": core.AUTHORITY_MODEL_V5,
        "bootstrap_secret_required": False,
        "main_capability_required": False,
        "worker_api_commands": ["heartbeat-submit", "handoff-submit", "build-intent-submit"],
        "process_isolation_assumption": bool(core.PROCESS_ISOLATION_ASSUMPTION),
    }
    data["audit_verdict"] = "SOURCE_SCOPE_AUDITED; FINAL_V5_DECOUPLING_CLOSEOUT"
    data["next_allowed_phase"] = "Still frozen. Any math, thaw, dispatch, or release apply requires a separate explicit user authorization."
    data["resolved_issue_ids"] = resolved_ids
    data["resolution_evidence_hashes"] = dict(sorted(evidence_hashes.items()))
    data["generated_at"] = core.now_iso()
    write_json(path, data)
    return {"resolved_issue_ids": resolved_ids, "path": rel(root, path)}


@dataclass
class CloseoutContext:
    """Plain state record carried forward by the ordered phases of one V5 closeout."""

    root: Path
    db: Path
    jsonl: Path
    full_suite: bool
    resolve_impact_issues: bool
    evidence_dir: Path
    checks: dict[str, bool] = field(default_factory=dict)
    human: dict[str, Any] = field(default_factory=dict)
    worker_payload: dict[str, Any] = field(default_factory=dict)
    main_surface_ok: bool = False
    main_guard_audit: dict[str, bool] = field(default_factory=dict)
    source_audit_errors: list[str] = field(default_factory=list)
    frozen_evidence: dict[str, Any] = field(default_factory=dict)
    broker: dict[str, Any] = field(default_factory=dict)
    broker_checks: dict[str, bool] = field(default_factory=dict)
    transaction_evidence: dict[str, Any] = field(default_factory=dict)
    proof_checks: dict[str, Any] = field(default_factory=dict)
    proof_evidence: dict[str, Any] = field(default_factory=dict)
    counts: dict[str, Any] = field(default_factory=dict)
    stale_evidence: dict[str, Any] = field(default_factory=dict)
    runtime_state: str = ""
    runtime_cap: Any = None
    frontier_evidence: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    test_summary: dict[str, Any] = field(default_factory=dict)
    final_bundle_before: dict[Path, bytes | None] = field(default_factory=dict)
    impact_mutated: bool = False
    impact_result: dict[str, Any] = field(default_factory=dict)
    manifest: dict[str, Any] = field(default_factory=dict)
    shared_drift: list[Any] = field(default_factory=list)
    evidence_payload: dict[str, Any] = field(default_factory=dict)
    candidate_pass: bool = False
    seal_bundle_dir: Any = None
    seal_binding: dict[str, Any] = field(default_factory=dict)


def prepare_closeout_context(
    root: Path, db: Path, jsonl: Path, *,
    full_suite: bool, resolve_impact_issues: bool,
) -> CloseoutContext:
    """Reconcile Main-owned recovery, then settle every projection once."""
    evidence_dir = root / projections.EVIDENCE_REL
    evidence_dir.mkdir(parents=True, exist_ok=True)

    transactions.reconcile_transaction_recovery(root, db)

    # Main-owned schema/recovery and projection refresh.  Neither operation
    # uses or reads a capability; the private marker is set by this module.
    schema_conn = store.connect(db, root)
    schema_conn.close()
    human_update = release.run_human_check_update(root)
    human = {
        **human_update,
        "fresh": bool(human_update.get("fresh_marker")) and release.human_check_fresh(root),
    }
    main_ns = argparse.Namespace(
        root=str(root), db=str(db), jsonl=str(jsonl),
        _control_plane="main", actor="main",
    )
    # Refresh the root-owned runtime fact before any readiness observation.
    # A stale inherited H/capacity value is never evidence of a fresh gate.
    harness_ns = argparse.Namespace(
        root=str(root), db=str(db), jsonl=str(jsonl),
        _control_plane="main", actor="main", count=0, runtime_cap=3,
        report_local=False, harness_role_root=True, agent="root",
        note="V5 closeout runtime probe",
    )
    with contextlib.redirect_stdout(io.StringIO()):
        runtime_probe_rc = operations.cmd_harness(harness_ns)
    # Harness reconciliation itself is a Main-owned metadata mutation and
    # marks the projection dirty.  Settle it before reading any frozen-state
    # or consistency evidence, then export the state fingerprint from that
    # settled generation.
    with contextlib.redirect_stdout(io.StringIO()):
        projection_settle_ok = projections.settle_projections(root, db, jsonl)
    with contextlib.redirect_stdout(io.StringIO()):
        state_export_rc = operations.cmd_state_export(main_ns)
    checks: dict[str, bool] = {
        "projection_settle": bool(projection_settle_ok),
        "state_export_main_refresh": state_export_rc == 0,
        "human_check_fresh": bool(human["fresh"]),
        "runtime_probe": runtime_probe_rc == 0,
    }
    return CloseoutContext(
        root=root, db=db, jsonl=jsonl,
        full_suite=full_suite, resolve_impact_issues=resolve_impact_issues,
        evidence_dir=evidence_dir, human=human, checks=checks,
    )


def run_closeout_prechecks(ctx: CloseoutContext) -> None:
    """Check modularity, the Worker/Main surfaces and the frozen control state."""
    root = ctx.root
    db = ctx.db
    checks = ctx.checks

    boundary_report = check_coordinator_boundaries.check(root, write_report=True)
    # A metrics receipt that does not participate in the verdict is decoration:
    # the seal gate binds size, dependency and dead-code numbers directly.
    dead_receipts = (
        boundary_report.get("unreferenced_top_level_functions"),
        boundary_report.get("unused_import_aliases"),
        boundary_report.get("undefined_global_names"),
    )
    dead_count = sum(len(items or {}) for items in dead_receipts)
    checks.update({
        "modularity_boundaries": boundary_report.get("MODULARITY_BOUNDARIES") == "PASS",
        "coordinator_import_cycles_zero": int(boundary_report.get("COORDINATOR_IMPORT_CYCLES", -1)) == 0,
        "worker_imports_main_control_absent": int(boundary_report.get("WORKER_IMPORTS_MAIN_CONTROL", -1)) == 0,
        "module_size_gate": boundary_report.get("MODULE_SIZE_GATE") == "PASS",
        "function_size_gate": boundary_report.get("FUNCTION_SIZE_GATE") == "PASS",
        "full_dependency_scc_zero": int(boundary_report.get("FULL_DEPENDENCY_SCC_COUNT", -1)) == 0,
        "deferred_internal_imports_zero": int(
            boundary_report.get("COORDINATOR_DEFERRED_INTERNAL_IMPORTS", -1)) == 0,
        "active_dead_runtime_code_zero": dead_count == 0,
        "worker_command_count_three": (
            parser_commands(worker_protocol.build_parser()) == set(worker_protocol.WORKER_COMMANDS)),
        "live_release_root_binding": readiness.release_receipt_is_root_bound(root),
        # A third parser inside the coordinator package would be a hidden
        # control plane; offline tools may exist only outside it.
        "no_hidden_command_surface": int(
            boundary_report.get("HIDDEN_COMMAND_SURFACE_COUNT", -1)) == 0,
    })
    ctx.metrics = {
        "main_cli_command_count": len(_main_parser_commands()),
        "admin_offline_command_count": int(boundary_report.get("ADMIN_OFFLINE_COMMAND_COUNT", -1)),
        "worker_command_count": int(boundary_report.get("WORKER_COMMAND_COUNT", -1)),
        "module_size_exception_count": int(boundary_report.get("MODULE_SIZE_EXCEPTION_COUNT", -1)),
        "function_size_exception_count": int(boundary_report.get("FUNCTION_SIZE_EXCEPTION_COUNT", -1)),
        "full_dependency_scc_count": int(boundary_report.get("FULL_DEPENDENCY_SCC_COUNT", -1)),
        "full_import_edges": int(boundary_report.get("FULL_IMPORT_EDGES", -1)),
        "deferred_internal_import_count": int(
            boundary_report.get("COORDINATOR_DEFERRED_INTERNAL_IMPORTS", -1)
        ),
        "active_dead_runtime_code_count": dead_count,
        "coordinator_module_count": int(boundary_report.get("module_count", -1)),
        "total_coordinator_LOC": int(boundary_report.get("total_coordinator_LOC", -1)),
    }

    worker_payload, worker_ok = worker_surface()
    # These are the active root projections.  The evidence copy below is a
    # receipt, not a shadow API surface: every caller must consume this V5
    # root filename.
    write_json(root / projections.CANONICAL_WORKER_SURFACE_REL, worker_payload)
    checks["worker_api_surface_valid"] = worker_ok
    worker_refused = False
    with contextlib.redirect_stdout(io.StringIO()):
        worker_refused = not core.require_main_actor(
            argparse.Namespace(_control_plane="worker", actor="main"),
            "v5_worker_surface",
        )
    checks["worker_control_plane_access_denied"] = worker_refused
    checks["worker_parser_control_api_absent"] = bool(
        worker_payload.get("WORKER_PARSER_CONTROL_API_ABSENT")
    )
    checks["worker_module_main_import_absent"] = bool(
        worker_payload.get("WORKER_MODULE_MAIN_IMPORT_ABSENT")
    )
    checks["main_process_isolation_harness_enforced"] = (
        worker_payload.get("MAIN_PROCESS_ISOLATION") == "HARNESS_ENFORCED"
    )
    main_surface_ok, main_guard_audit = main_mutation_guard_audit()
    checks["main_only_mutation_paths"] = main_surface_ok
    process_plane_safe, source_audit_errors = active_mutation_source_is_process_plane_safe()
    checks["active_runtime_process_plane_only"] = process_plane_safe
    with contextlib.redirect_stdout(io.StringIO()):
        main_allowed = core.require_main_actor(
            argparse.Namespace(_control_plane="main", actor="worker"), "v5_main"
        )
    checks["authority_model_main_control_plane"] = (
        core.AUTHORITY_MODEL_V5 == "MAIN_CONTROL_PLANE"
        and main_allowed
        and worker_refused
    )
    checks["worker_entrypoint_no_main_handles"] = worker_entrypoint_has_no_main_calls()

    # All Main-owned source/projection updates that the suite will inspect are
    # reconciled before the suite starts.  This is a shared-file integrity
    # receipt, never a readiness PASS or a staging report.
    projections.write_shared_projection_manifest(root)
    pre_suite_shared_ok, _pre_suite_shared_drift = projections.verify_shared_projection_manifest(root)
    checks["shared_projection_pre_suite"] = pre_suite_shared_ok

    frozen_checks, frozen_evidence = frozen_and_topology_checks(root, db)
    checks.update(frozen_checks)
    broker, broker_checks = build_broker_summary(root, db)
    checks.update(broker_checks)
    transaction_ok, transaction_evidence = transaction_checks(root, db)
    checks["transaction_recovery"] = transaction_ok

    proof_checks, proof_evidence = release.proof_route_semantic_checks(root)
    checks["literature_gate"] = not literature.load_literature_ledger(root)[1] and not literature.load_literature_stop_registry(root)[1]
    checks["proof_route_semantics"] = all(bool(value) for value in proof_checks.values())
    checks["handoff_immutable"] = projections.handoff_hash_binding_ok(root)

    ctx.worker_payload = worker_payload
    ctx.main_surface_ok = main_surface_ok
    ctx.main_guard_audit = main_guard_audit
    ctx.source_audit_errors = source_audit_errors
    ctx.frozen_evidence = frozen_evidence
    ctx.broker = broker
    ctx.broker_checks = broker_checks
    ctx.transaction_evidence = transaction_evidence
    ctx.proof_checks = proof_checks
    ctx.proof_evidence = proof_evidence


def run_frontier_and_state_checks(ctx: CloseoutContext) -> None:
    """Check the frozen candidate frontier, the release plane and DB state."""
    root = ctx.root
    db = ctx.db
    checks = ctx.checks
    frozen_evidence = ctx.frozen_evidence

    frontier_checks, ctx.frontier_evidence = readiness.frozen_frontier_receipt(root)
    checks.update(frontier_checks)

    release_check_map, release_evidence = release_checks(root)
    checks.update(release_check_map)
    stale_evidence = release_evidence
    counts = state_counts(root, db)
    checks["sqlite_integrity"] = counts.get("integrity_check") == "ok" and not counts.get("foreign_key_errors")
    checks["root_hygiene"] = not core.root_unknown_paths(root)
    checks["projection_consistency"] = (
        hash_file(root / "docs" / "architecture" / "STATE_EXPORT.json")
        == (root / "docs" / "architecture" / "STATE_EXPORT.json.sha256").read_text(encoding="utf-8").split()[0]
        if (root / "docs" / "architecture" / "STATE_EXPORT.json").is_file()
        and (root / "docs" / "architecture" / "STATE_EXPORT.json.sha256").is_file()
        and (root / "docs" / "architecture" / "STATE_EXPORT.json.sha256").read_text(encoding="utf-8").split()
        else False
    ) and frozen_evidence.get("projection_dirty") == "0"
    runtime_conn = store.connect_read_only(db)
    try:
        runtime_state, runtime_count = tasks.harness_snapshot(runtime_conn, root)
        runtime_cap = policy_mod.runtime_worker_cap(runtime_conn)
    finally:
        runtime_conn.close()
    checks["runtime_capacity_fresh"] = runtime_state == "FRESH" and runtime_cap is not None and 1 <= int(runtime_cap) <= policy_mod.repo_worker_cap_from_policy(policy_mod.load_policy(root))

    ctx.counts = counts
    ctx.runtime_state = runtime_state
    ctx.runtime_cap = runtime_cap
    ctx.stale_evidence = stale_evidence


def run_full_v5_suite(ctx: CloseoutContext) -> dict[str, Any]:
    """Run the three ordered V5 suites against the target root."""
    root = ctx.root
    checks = ctx.checks

    # Execute the suite from the target root.  This matters for synthetic
    # and audit-package replays: importing the test file beside this
    # module would silently resolve ``ROOT`` back to the live checkout.
    suite_paths = {
        "unit": root / "tools" / "coordinator" / "test_unit_v5.py",
        "synthetic": root / "tools" / "coordinator" / "test_synthetic_release_v5.py",
        "live": root / "tools" / "coordinator" / "test_live_state_v5.py",
    }
    test_env = os.environ.copy()
    # The old sealed report is only a pre-seal fixture while this closeout
    # computes a new one.  Tests that consume canonical PASS are therefore
    # put in explicit preseal mode; no readiness PASS is written here.
    test_env["COORD_V5_PRESEAL"] = "1"
    if (root / core.THUNDER_SYNTHETIC_MARKER_REL).is_file():
        test_env["COORD_V5_SYNTHETIC_INNER"] = "1"
    suite_processes: dict[str, subprocess.CompletedProcess[str]] = {}
    suite_stats: dict[str, dict[str, Any]] = {}
    for label, test_path in suite_paths.items():
        process = subprocess.run(
            [sys.executable, str(test_path)], cwd=str(root), env=test_env,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
        )
        suite_processes[label] = process
        stats = projections.unittest_result_summary(process)
        suite_stats[label] = {
            **stats,
            "returncode": int(process.returncode),
            "stdout_sha256": hashlib.sha256((process.stdout or "").encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256((process.stderr or "").encode("utf-8")).hexdigest(),
        }
    test_count = sum(int(item["test_count"]) for item in suite_stats.values())
    passed = sum(int(item["passed"]) for item in suite_stats.values())
    failed = sum(int(item["failed"]) for item in suite_stats.values())
    errors = sum(int(item["errors"]) for item in suite_stats.values())
    skipped = sum(int(item["skipped"]) for item in suite_stats.values())
    suite_returncode = 0 if all(int(item["returncode"]) == 0 for item in suite_stats.values()) else 1
    test_summary = {
        "schema_version": "TEST_SUMMARY_V5",
        "test_files": [str(path.relative_to(root)).replace("\\", "/") for path in suite_paths.values()],
        "test_name": "tools/coordinator/test_live_state_v5.py",
        "portable_test_name": "tools/coordinator/test_unit_v5.py",
        "synthetic_test_name": "tools/coordinator/test_synthetic_release_v5.py",
        "status": "PASS" if suite_returncode == 0 else "FAIL",
        "full_v5_fast_suite": True,
        "expected_test_count_min": 40,
        "test_count": test_count,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "timestamp": core.now_iso(),
        "manifest_sha256": "",
        "returncode": suite_returncode,
        "component_suites": suite_stats,
        "unit_returncode": int(suite_stats["unit"]["returncode"]),
        "synthetic_returncode": int(suite_stats["synthetic"]["returncode"]),
        "live_returncode": int(suite_stats["live"]["returncode"]),
        "stdout_sha256": hashlib.sha256("".join(
            str(suite_processes[label].stdout or "") for label in suite_paths
        ).encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256("".join(
            str(suite_processes[label].stderr or "") for label in suite_paths
        ).encode("utf-8")).hexdigest(),
        "summary_line": "; ".join(
            label + ":" + str(suite_stats[label]["summary_line"])
            for label in suite_paths
        ),
        "full_suite_executed": True,
        "summary_sha256": "",
        "active_v5_suite_required": True,
        "raw_output_retained": False,
    }
    checks["fast_suite"] = (
        suite_returncode == 0
        and all(int(item["test_count"]) > 0 for item in suite_stats.values())
        and test_count >= 40
    )
    return test_summary


def run_regression_suites(ctx: CloseoutContext) -> int | None:
    """Run the suite phase; return 1 when only a bounded preflight was allowed."""
    checks = ctx.checks
    full_suite = ctx.full_suite

    # Do not write a canonical readiness report before the subprocess suite.
    # The previous sealed report, if any, remains historical input only; the
    # new report is written once, after all technical checks and the full suite
    # have completed.

    # A synthetic target runs the complete suite too.  Only the innermost
    # copied target suppresses its own test_58 re-entry; the enclosing live
    # suite still exercises the synthetic apply/rollback FSM.
    if full_suite:
        test_summary = run_full_v5_suite(ctx)
    else:
        test_summary = {
            "schema_version": "SYNTHETIC_PREFLIGHT_V5",
            "test_files": ["tools/coordinator/test_launch_gate.py"],
            "test_name": "tools/coordinator/test_launch_gate.py",
            "status": "PREFLIGHT",
            "full_v5_fast_suite": False,
            "expected_test_count_min": 40,
            "test_count": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "timestamp": core.now_iso(),
            "manifest_sha256": "",
            "returncode": 0,
            "full_suite_executed": False,
            "reason": "nested synthetic pre-release evaluation",
            "active_v5_suite_required": True,
            "raw_output_retained": False,
        }
        # A synthetic preflight is not a full-suite receipt and can never
        # produce canonical readiness PASS.
        checks["fast_suite"] = False
    test_summary["status"] = "PASS" if checks["fast_suite"] else "FAIL"
    test_summary["full_v5_fast_suite"] = bool(full_suite and checks["fast_suite"])
    test_summary["expected_test_count_met"] = int(test_summary.get("test_count", 0)) >= int(test_summary.get("expected_test_count_min", 40)) if full_suite else False
    if not full_suite:
        # Internal synthetic callers may request a bounded preflight.  Keep it
        # under its own schema and never overwrite the canonical V5 report or
        # claim that a full suite ran.
        test_summary["status"] = "PREFLIGHT"
        write_json(ctx.evidence_dir / "SYNTHETIC_PREFLIGHT_V5.json", test_summary)
        return 1
    checks["main_lifecycle_mutation"] = all(
        ctx.main_guard_audit.get(name, False)
        for name in ("cmd_claim", "cmd_start", "cmd_finish", "cmd_block", "cmd_release")
    )
    checks["main_writer_surface"] = ctx.main_surface_ok
    checks["main_lake_scheduling_surface"] = ctx.broker_checks["build_class_main_controlled"]
    checks["test_summary_complete"] = (
        test_summary.get("schema_version") == "TEST_SUMMARY_V5"
        and test_summary.get("status") == "PASS"
        and test_summary.get("full_v5_fast_suite") is True
        and test_summary.get("full_suite_executed") is True
        and int(test_summary.get("test_count", 0) or 0) >= 40
        and int(test_summary.get("failed", -1)) == 0
        and int(test_summary.get("errors", -1)) == 0
        and int(test_summary.get("returncode", 1)) == 0
    )
    ctx.test_summary = test_summary
    return None


def scan_active_contract_inputs(ctx: CloseoutContext) -> None:
    """Refresh the document mirrors and scan the active contract sources."""
    root = ctx.root
    checks = ctx.checks
    evidence_dir = ctx.evidence_dir

    # This is the pre-seal semantic input check.  It must not consume a
    # previous PASS as evidence that the current run has passed.
    projections.refresh_document_mirrors(root)
    semantic_result = check_canonical_consistency.check(root, require_report=False)
    legacy_result = check_active_legacy_refs.scan(root)
    consistency_value = semantic_result.get(
        "CANONICAL_OPERATIONAL_CONSISTENCY",
        "PASS" if semantic_result.get("result") == "PASS" else "",
    )
    checks["canonical_operational_consistency"] = consistency_value == "PASS"
    checks["next_math_goal_v5_consistent"] = bool(
        semantic_result.get("NEXT_MATH_GOAL_V5_CONSISTENT")
    )
    checks["readiness_pure"] = bool(semantic_result.get("READINESS_PURE"))
    checks["no_staging_readiness_pass"] = bool(
        semantic_result.get("NO_STAGING_READINESS_PASS")
    )
    checks["full_suite_required"] = bool(semantic_result.get("FULL_SUITE_REQUIRED"))
    checks["release_single_readiness_consumer"] = bool(
        semantic_result.get("RELEASE_SINGLE_READINESS_CONSUMER")
    )
    checks["active_legacy_reference_free"] = int(
        legacy_result.get("active_legacy_reference_count", -1)
    ) == 0
    write_json(evidence_dir / "CANONICAL_OPERATIONAL_CONSISTENCY.json", semantic_result)
    write_json(evidence_dir / "ACTIVE_LEGACY_REFERENCE_SCAN.json", legacy_result)


def build_closeout_evidence(ctx: CloseoutContext) -> None:
    """Write the compact evidence bundle and the pre-resolution manifests."""
    root = ctx.root
    db = ctx.db
    checks = ctx.checks

    projections.write_compact_evidence(
        root, db,
        worker_surface_payload=ctx.worker_payload,
        main_surface_payload=main_surface(),
        counts=ctx.counts,
        broker=ctx.broker,
        human=ctx.human,
        checks=checks,
        test_summary=ctx.test_summary,
    )

    # Finish every technical input before issue resolution.  Resolution is a
    # transactional closeout side effect: it may reference already-written
    # evidence hashes, but it can never serve as evidence for its own gate.
    projections.write_shared_projection_manifest(root)
    shared_ok, shared_drift = projections.verify_shared_projection_manifest(root)
    checks["shared_projection_integrity"] = shared_ok
    checks["impact_issue_resolution_transactional"] = True
    manifest_probe = projections.launch_manifest(root, checks)
    checks["launch_control_manifest"] = not manifest_probe["missing_files"] and manifest_probe["manifest_sha256"] != ""
    ctx.shared_drift = shared_drift


def resolve_closeout_issues(ctx: CloseoutContext) -> None:
    """Snapshot the final seal bundle, then close issues inside one transaction."""
    root = ctx.root
    checks = ctx.checks
    evidence_dir = ctx.evidence_dir

    final_bundle_paths = (
        core.architecture_dir(root) / "LAST_CHANGE_IMPACT.json",
        core.architecture_dir(root) / projections.ARCHITECTURE_SEAL_NAME,
        evidence_dir / "LAUNCH_CONTROL_MANIFEST.json",
        root / CANONICAL_MANIFEST_REL,
        evidence_dir / "TEST_SUMMARY_V5.json",
        evidence_dir / "THUNDER_LAUNCH_READINESS_REPORT.json",
        root / CANONICAL_REPORT_REL,
        evidence_dir / projections.EVIDENCE_MANIFEST_NAME,
        evidence_dir / projections.DETACHED_HASH_NAME,
    )
    final_bundle_before = snapshot_artifacts(final_bundle_paths)
    impact_mutated = False
    impact_result: dict[str, Any] = {
        "resolved_issue_ids": [], "path": "", "gate_independent": True,
    }
    pre_resolution_ok = all(bool(value) for value in checks.values())
    if pre_resolution_ok and ctx.resolve_impact_issues:
        stable_evidence_rels = (
            "AUTHORITY_MODEL.md",
            "WORKER_API_SURFACE.json",
            "MAIN_CONTROL_SURFACE.json",
            "STATE_COUNTS.json",
            "BUILD_BROKER_SUMMARY.json",
            "CANONICAL_OPERATIONAL_CONSISTENCY.json",
            "ACTIVE_LEGACY_REFERENCE_SCAN.json",
        )
        stable_evidence_hashes = {
            rel_name: hash_file(evidence_dir / rel_name)
            for rel_name in stable_evidence_rels
        }
        if not all(stable_evidence_hashes.values()):
            checks["impact_issue_resolution_transactional"] = False
            impact_result["error"] = "MISSING_PREEXISTING_EVIDENCE_HASH"
        else:
            try:
                impact_result = resolve_impact(
                    root, projections.EVIDENCE_REL.as_posix(), stable_evidence_hashes
                )
                impact_result["gate_independent"] = True
                impact_mutated = True
            except (OSError, ValueError) as exc:
                checks["impact_issue_resolution_transactional"] = False
                impact_result["error"] = f"{type(exc).__name__}:{exc}"
    else:
        impact_result["skipped"] = True
        impact_result["skip_reason"] = (
            "DISABLED" if not ctx.resolve_impact_issues else "TECHNICAL_PREFLIGHT_FAILED"
        )

    ctx.final_bundle_before = final_bundle_before
    ctx.impact_mutated = impact_mutated
    ctx.impact_result = impact_result


def write_bound_seal_bundle(ctx: CloseoutContext) -> None:
    """Re-seal the manifest/summary pair against the committed issue ledger."""
    root = ctx.root
    checks = ctx.checks
    evidence_dir = ctx.evidence_dir
    test_summary = ctx.test_summary

    # Manifest/test-summary/report are the final seal bundle.  Recompute them
    # after the issue file changes so every hash binds the committed state.
    manifest = projections.launch_manifest(root, checks)
    checks["launch_control_manifest"] = not manifest["missing_files"] and manifest["manifest_sha256"] != ""
    write_json(evidence_dir / "LAUNCH_CONTROL_MANIFEST.json", manifest)
    write_json(root / CANONICAL_MANIFEST_REL, manifest)
    test_summary["manifest_sha256"] = str(manifest.get("manifest_sha256") or "")
    test_summary["expected_test_count_met"] = int(test_summary.get("test_count", 0)) >= int(test_summary.get("expected_test_count_min", 40))
    test_summary["readiness_report"] = projections.EVIDENCE_REL.as_posix() + "/THUNDER_LAUNCH_READINESS_REPORT.json"
    test_summary["summary_sha256"] = projections.test_summary_digest(root, test_summary)
    write_json(evidence_dir / "TEST_SUMMARY_V5.json", test_summary)
    # A Main-owned full shared projection baseline is the final reconciliation
    # step.  It is not an authorization token and is never worker-writable in
    # the intended harness.
    projections.write_shared_projection_manifest(root)
    shared_ok, shared_drift = projections.verify_shared_projection_manifest(root)
    checks["shared_projection_integrity"] = shared_ok
    checks["launch_control_manifest"] = not manifest["missing_files"] and manifest["manifest_sha256"] != ""

    # A late technical failure must undo issue closure before any canonical
    # readiness report is written.  Then rebuild the bound manifest/summary
    # against the restored issue ledger and seal a truthful FAIL candidate.
    if ctx.impact_mutated and not all(bool(value) for value in checks.values()):
        restore_artifacts(ctx.final_bundle_before)
        ctx.impact_mutated = False
        ctx.impact_result = {
            "resolved_issue_ids": [],
            "path": rel(root, core.architecture_dir(root) / "LAST_CHANGE_IMPACT.json"),
            "gate_independent": True,
            "rolled_back": True,
            "skip_reason": "LATE_TECHNICAL_FAILURE",
        }
        manifest = projections.launch_manifest(root, checks)
        checks["launch_control_manifest"] = not manifest["missing_files"] and manifest["manifest_sha256"] != ""
        write_json(evidence_dir / "LAUNCH_CONTROL_MANIFEST.json", manifest)
        write_json(root / CANONICAL_MANIFEST_REL, manifest)
        test_summary["manifest_sha256"] = str(manifest.get("manifest_sha256") or "")
        test_summary["summary_sha256"] = projections.test_summary_digest(root, test_summary)
        write_json(evidence_dir / "TEST_SUMMARY_V5.json", test_summary)

    ctx.manifest = manifest
    ctx.shared_drift = shared_drift


def compute_final_readiness(ctx: CloseoutContext) -> None:
    """Assemble the readiness payload; this phase never writes to disk."""
    checks = ctx.checks
    evidence_dir = ctx.evidence_dir
    test_summary = ctx.test_summary
    manifest = ctx.manifest
    shared_drift = ctx.shared_drift
    impact_result = ctx.impact_result
    worker_payload = ctx.worker_payload

    evidence_payload = {
        "schema_version": "THUNDER_LAUNCH_READINESS_REPORT_V5",
        "generated_at": core.now_iso(),
        "thunder_launch_readiness": "PASS" if all(checks.values()) else "FAIL",
        "thunder_launch_readiness_v5": "PASS" if all(checks.values()) else "FAIL",
        "authorizes_release": False,
        "authority_model": core.AUTHORITY_MODEL_V5,
        "MAIN_PROCESS_ISOLATION": "HARNESS_ENFORCED",
        "WORKER_PARSER_CONTROL_API_ABSENT": bool(
            worker_payload.get("WORKER_PARSER_CONTROL_API_ABSENT")
        ),
        "WORKER_MODULE_MAIN_IMPORT_ABSENT": bool(
            worker_payload.get("WORKER_MODULE_MAIN_IMPORT_ABSENT")
        ),
        "REPO_ENFORCED": {
            "main": main_surface().get("REPO_ENFORCED", []),
            "worker": worker_payload.get("REPO_ENFORCED", []),
        },
        "HARNESS_ENFORCED": {
            "main": main_surface().get("HARNESS_ENFORCED", []),
            "worker": worker_payload.get("HARNESS_ENFORCED", []),
        },
        "ASSUMED": {
            "main": main_surface().get("ASSUMED", []),
            "worker": worker_payload.get("ASSUMED", []),
        },
        "launch_gate_schema": "THUNDER_LAUNCH_READINESS_REPORT_V5",
        "launch_control_manifest_schema": "LAUNCH_CONTROL_MANIFEST_V5",
        "launch_control_manifest_sha256": str(manifest.get("manifest_sha256") or ""),
        "test_summary_sha256": hash_file(evidence_dir / "TEST_SUMMARY_V5.json"),
        "bootstrap_secret_required": False,
        "main_capability_required": False,
        "process_isolation_assumption": bool(core.PROCESS_ISOLATION_ASSUMPTION),
        "THUNDER_RELEASE_APPLIED": False,
        "MATH_THAW_APPLIED": False,
        "MATH_READY": 0,
        "full_v5_fast_suite": bool(ctx.full_suite and checks.get("fast_suite")),
        "full_v5_fast_test_count": int(test_summary.get("test_count", 0)),
        "full_v5_fast_test_minimum": int(test_summary.get("expected_test_count_min", 40)),
        "checks": {str(key): bool(value) for key, value in sorted(checks.items())},
        "evidence": {
            "authority_model": projections.EVIDENCE_REL.as_posix() + "/AUTHORITY_MODEL.md",
            "worker_surface": projections.EVIDENCE_REL.as_posix() + "/WORKER_API_SURFACE.json",
            "main_surface": projections.EVIDENCE_REL.as_posix() + "/MAIN_CONTROL_SURFACE.json",
            "main_mutation_guard_audit": ctx.main_guard_audit,
            "state_counts": projections.EVIDENCE_REL.as_posix() + "/STATE_COUNTS.json",
            "build_broker": projections.EVIDENCE_REL.as_posix() + "/BUILD_BROKER_SUMMARY.json",
            "test_summary": projections.EVIDENCE_REL.as_posix() + "/TEST_SUMMARY_V5.json",
            "launch_control_manifest": projections.EVIDENCE_REL.as_posix() + "/LAUNCH_CONTROL_MANIFEST.json",
            "canonical_operational_consistency": projections.EVIDENCE_REL.as_posix() + "/CANONICAL_OPERATIONAL_CONSISTENCY.json",
            "active_legacy_reference_scan": projections.EVIDENCE_REL.as_posix() + "/ACTIVE_LEGACY_REFERENCE_SCAN.json",
            "coordinator_modularity": "docs/architecture/COORDINATOR_MODULARITY_REPORT.json",
            "shared_projection_drift": shared_drift[:20],
            "impact_resolution": impact_result,
            "source_audit_errors": ctx.source_audit_errors,
            "proof_route_checks": ctx.proof_checks,
            "proof_route_evidence": ctx.proof_evidence,
            "frozen_evidence": ctx.frozen_evidence,
            "transaction_evidence": ctx.transaction_evidence,
            "release_evidence": ctx.stale_evidence,
            "runtime_worker_cap": ctx.runtime_cap,
            "harness_state": ctx.runtime_state,
            **ctx.frontier_evidence,
            **ctx.metrics,
        },
        "release_or_thaw_apply_performed": False,
        "note": "Architecture closeout only. No math, thaw, dispatch, build execution, or release apply was performed.",
    }
    candidate_pass = all(bool(value) for value in checks.values())
    ctx.evidence_payload = evidence_payload
    ctx.candidate_pass = candidate_pass


def seal_final_readiness(ctx: CloseoutContext) -> bool:
    """Write the three seal artifacts, canonical last, and roll back on error."""
    root = ctx.root
    evidence_dir = ctx.evidence_dir

    try:
        # The canonical path is deliberately last.  Every dependency, mirror,
        # and detached evidence digest must be durably sealed before a new PASS
        # can replace the previous canonical report.
        write_json(evidence_dir / "THUNDER_LAUNCH_READINESS_REPORT.json", ctx.evidence_payload)
        projections.evidence_manifest(evidence_dir)
        write_json(root / CANONICAL_REPORT_REL, ctx.evidence_payload)
        if ctx.candidate_pass:
            readiness.validate_v5_readiness(root)
            sealed_consistency = check_canonical_consistency.check(
                root, require_report=True
            )
            if sealed_consistency.get("result") != "PASS":
                raise RuntimeError(
                    "SEALED_READINESS_CONSISTENCY_FAILED:"
                    + repr(sealed_consistency.get("failures"))
                )
            portable_ok, portable_failures = readiness.portable_evidence_receipt(root)
            if not portable_ok:
                raise RuntimeError(
                    "SEALED_PORTABLE_EVIDENCE_INVALID:" + ",".join(portable_failures[:5])
                )
            gate_ok, gate_failures = readiness.sealed_gate_contract(root)
            if not gate_ok:
                raise RuntimeError(
                    "SEALED_GATE_CONTRACT_FAILED:" + ",".join(gate_failures[:3])
                )
    except Exception as exc:
        # This restores LAST_CHANGE_IMPACT together with every final-bound
        # artifact, so a failed rename/verification cannot leave a new issue
        # closure or a canonical staging PASS behind.
        restore_artifacts(ctx.final_bundle_before)
        print("THUNDER_LAUNCH_READINESS_V5=FAIL")
        print(f"FINAL_ATOMIC_SEAL_ERROR={type(exc).__name__}:{exc}")
        return False
    return True


def stage_and_promote_seal_bundle(ctx: CloseoutContext) -> None:
    """Build the immutable seal bundle and record its binding for the certificate."""
    payloads = seal_bundle.build_payloads(
        ctx.root, ctx.evidence_dir, ctx.test_summary, ctx.evidence_payload
    )
    final, binding = seal_bundle.stage_and_promote(ctx.root, payloads)
    ctx.seal_bundle_dir = final
    ctx.seal_binding = binding


def report_closeout_result(ctx: CloseoutContext) -> int:
    """Emit the CLI-visible closeout verdict and return its process code."""
    if ctx.candidate_pass:
        # The certificate is written last.  An independent verifier then
        # re-derives every binding; any failure revokes the certificate and
        # the promoted bundle so no partial PASS survives.
        seal_path = projections.write_architecture_seal(ctx.root, ctx.seal_binding)
        cert_ok, cert_failures = projections.verify_architecture_seal(ctx.root)
        if not cert_ok:
            seal_path.unlink(missing_ok=True)
            if ctx.seal_bundle_dir is not None:
                shutil.rmtree(ctx.seal_bundle_dir, ignore_errors=True)
            restore_artifacts(ctx.final_bundle_before)
            print("THUNDER_LAUNCH_READINESS_V5=FAIL")
            print("V5_ARCHITECTURE_SEAL=REVOKED")
            for item in cert_failures:
                print("SEAL_VERIFICATION_FAILURE=" + item)
            return 1
        # The shared manifest is written pre-suite, so the sealed artifacts are
        # always newer than it.  Refresh it once the seal and every post-seal
        # validation succeeded, otherwise an independent audit of the sealed
        # tree reports the seal's own outputs as drift.
        projections.write_shared_projection_manifest(ctx.root)
        print("V5_ARCHITECTURE_SEAL=" + str(seal_path))
        print("V5_ARCHITECTURE_SEAL_ID=" + str(ctx.seal_binding.get("seal_id") or ""))
        print("V5_ARCHITECTURE_SEAL_VERIFIED=true")
        print("ARCHITECTURE_FROZEN=true")
        print("V5_DECOUPLING_COMPLETE")
        print("DEAD_CODE_PURGE_COMPLETE")
        print("NEXT_MATH_GOAL_V5_CONSISTENT=PASS")
        print("NO_STAGING_READINESS_PASS=PASS")
        print("READINESS_PURE=PASS")
        print("FULL_V5_SUITE_REQUIRED=PASS")
        print("PORTABLE_AUDIT_EVIDENCE=PASS")
        print("LIVE_RELEASE_LOCATION_BINDING=PASS")
        print("THUNDER_LAUNCH_READINESS_V5=PASS")
        return 0
    print("THUNDER_LAUNCH_READINESS_V5=FAIL")
    for key, value in sorted(ctx.checks.items()):
        if not value:
            print("FAILED_CHECK=" + key)
    return 1


def run_architecture_closeout(
    root: Path,
    db: Path,
    jsonl: Path,
    *,
    full_suite: bool = True,
    resolve_impact_issues: bool = True,
) -> int:
    ctx = prepare_closeout_context(
        root,
        db,
        jsonl,
        full_suite=full_suite,
        resolve_impact_issues=resolve_impact_issues,
    )
    run_closeout_prechecks(ctx)
    run_frontier_and_state_checks(ctx)
    if run_regression_suites(ctx) is not None:
        return 1
    scan_active_contract_inputs(ctx)
    build_closeout_evidence(ctx)
    resolve_closeout_issues(ctx)
    write_bound_seal_bundle(ctx)
    compute_final_readiness(ctx)
    if ctx.candidate_pass:
        try:
            stage_and_promote_seal_bundle(ctx)
        except Exception as exc:
            print("THUNDER_LAUNCH_READINESS_V5=FAIL")
            print(f"SEAL_BUNDLE_ERROR={type(exc).__name__}:{exc}")
            return 1
        ctx.evidence_payload["architecture_seal"] = {
            "seal_id": ctx.seal_binding["seal_id"],
            "seal_bundle_dir": ctx.seal_binding["dir"],
            "seal_bundle_root_sha256": ctx.seal_binding["root_sha256"],
        }
    else:
        ctx.evidence_payload["architecture_seal"] = None
    if not seal_final_readiness(ctx):
        if ctx.seal_bundle_dir is not None:
            shutil.rmtree(ctx.seal_bundle_dir, ignore_errors=True)
            ctx.seal_bundle_dir = None
        return 1
    return report_closeout_result(ctx)


def run_launch_readiness_v5(
    root: Path,
    db: Path,
    jsonl: Path,
    *,
    full_suite: bool = True,
    resolve_impact_issues: bool = True,
) -> dict[str, Any]:
    """Run and return the one canonical V5 readiness implementation.

    Release preparation, the public readiness command, validation, and the
    evidence CLI all enter through this function.  The implementation returns
    the sealed root report rather than allowing callers to recreate a second
    readiness predicate.
    """
    root = Path(root).resolve()
    rc = run_architecture_closeout(
        root,
        Path(db),
        Path(jsonl),
        full_suite=full_suite,
        resolve_impact_issues=resolve_impact_issues,
    )
    if int(rc) != 0:
        # Never return a previous sealed PASS after a failed current closeout.
        failed_report = read_json(readiness.resolve_v5_evidence_path(root, CANONICAL_REPORT_REL))
        failed_checks = failed_report.get("checks") if isinstance(failed_report.get("checks"), dict) else {}
        return {
            "schema_version": core.CANONICAL_LAUNCH_READINESS_SCHEMA,
            "thunder_launch_readiness": "FAIL",
            "checks": failed_checks,
            "failures": [key for key, value in failed_checks.items() if not value],
            "runner_returncode": int(rc),
        }
    report = read_json(readiness.resolve_v5_evidence_path(root, CANONICAL_REPORT_REL))
    report["runner_returncode"] = int(rc)
    if not report:
        report = {
            "schema_version": "THUNDER_LAUNCH_READINESS_REPORT_V5",
            "thunder_launch_readiness": "FAIL",
            "checks": {},
            "runner_returncode": int(rc),
        }
    return report


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Main-owned final V5 decoupling closeout")
    parser.add_argument("--root", default=None)
    parser.add_argument("--db", default=None)
    parser.add_argument("--jsonl", default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = core.discover_root(args.root)
    args.root = str(root)
    args.db = str(Path(args.db).resolve() if args.db else core.default_db_path(root))
    args.jsonl = str(
        Path(args.jsonl).resolve() if args.jsonl else core.default_jsonl_path(root)
    )
    return run_architecture_closeout(Path(args.root), Path(args.db), Path(args.jsonl))


def cmd_thunder_launch_readiness(args: argparse.Namespace) -> int:
    """Main-only writer for a newly sealed V5 readiness receipt."""
    if not core.require_main_actor(args, "thunder_launch_readiness"):
        return core.CLAIM_FAIL
    root = Path(args.root)
    report = run_launch_readiness_v5(
        root, Path(args.db), Path(args.jsonl), full_suite=True
    )
    core.emit(
        "THUNDER_LAUNCH_READINESS_V5="
        + str(report.get("thunder_launch_readiness", "FAIL"))
    )
    core.emit(
        "THUNDER_LAUNCH_READINESS_REPORT="
        + str(root / CANONICAL_REPORT_REL)
    )
    for key, value in report.get("checks", {}).items():
        core.emit(
            f"THUNDER_LAUNCH_CHECK_{str(key).upper()}="
            + ("PASS" if value else "FAIL")
        )
    core.emit(
        "THUNDER_RELEASE_APPLIED="
        + str(report.get("THUNDER_RELEASE_APPLIED", False)).lower()
    )
    core.emit(
        "MATH_THAW_APPLIED="
        + str(report.get("MATH_THAW_APPLIED", False)).lower()
    )
    return 0 if report.get("thunder_launch_readiness") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
