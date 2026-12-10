#!/usr/bin/env python3
"""Main/Worker control-surface audits used by the V5 closeout.

OWNED: the declared Main mutation-handler ledger, credential-term source scan,
       require_main_actor guard audit, and the Worker entrypoint isolation scan.
FORBIDDEN: verdict assembly, evidence writing, CLI wiring.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path


import builds
import build_dispatch
import operations
import projections
import release
import tasks
import transactions
import worker_protocol


MAIN_MUTATION_HANDLERS = (
    "cmd_init",
    "cmd_sync",
    "cmd_claim",
    "cmd_start",
    "cmd_finish",
    "cmd_block",
    "cmd_release",
    "cmd_transaction",
    "cmd_build_request",
    "cmd_build_drain",
    "cmd_thaw_apply",
    "cmd_state_export",
    "cmd_candidate_reaudit",
    "cmd_thunder_release",
    "cmd_shared_integrity",
)

MAIN_V5_SUPPORT_FUNCTIONS = (
    "proof_route_semantic_checks",
    "handoff_binding_probe",
    "run_synthetic_release_fsm",
)


def source(name: str) -> str:
    for module in (tasks, transactions, builds, build_dispatch, operations, release, projections, worker_protocol):
        candidate = getattr(module, name, None)
        if candidate is not None:
            return inspect.getsource(candidate)
    raise AttributeError(name)


def active_mutation_source_is_process_plane_safe() -> tuple[bool, list[str]]:
    forbidden = ("bootstrap", "bearer", "capability")
    errors: list[str] = []
    for name in MAIN_MUTATION_HANDLERS + MAIN_V5_SUPPORT_FUNCTIONS:
        try:
            text = source(name)
        except (AttributeError, OSError, TypeError) as exc:
            errors.append(f"MISSING_HANDLER:{name}:{type(exc).__name__}")
            continue
        if any(token in text.casefold() for token in forbidden):
            errors.append(f"UNEXPECTED_CREDENTIAL_TERM:{name}")
    return not errors, errors


def main_mutation_guard_audit() -> tuple[bool, dict[str, bool]]:
    """Require every declared Main mutation handler to check its process plane."""
    guarded: dict[str, bool] = {}
    for name in MAIN_MUTATION_HANDLERS:
        try:
            guarded[name] = "require_main_actor(args" in source(name)
        except (AttributeError, OSError, TypeError):
            guarded[name] = False
    return all(guarded.values()), guarded


def worker_entrypoint_has_no_main_calls() -> bool:
    text = Path(__file__).with_name("worker.py").read_text(
        encoding="utf-8", errors="replace"
    )
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            if fn.value.id == "coord" and fn.attr in {"main", "build_parser"}:
                return False
    return True
