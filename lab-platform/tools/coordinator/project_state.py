#!/usr/bin/env python3
"""Derive mathematical project state and the permitted continuation action.

Legacy workflow-only closures remain PARTIAL on the proof axis.  A completed
workflow cannot establish a proven theorem or authorize a full Lean claim;
those decisions require the actual terminal registry and completion certificate.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple


# ---------------------------------------------------------------------------
# proof_state: mathematical truth of one source node.
# ---------------------------------------------------------------------------
class ProofState(str, Enum):
    OPEN = "OPEN"
    PARTIAL = "PARTIAL"
    SOURCE_PROOF_FULL = "SOURCE_PROOF_FULL"
    APPLICATION_DOMAIN_PROOF_FULL = "APPLICATION_DOMAIN_PROOF_FULL"
    CORRECTED_SOURCE_PROOF_FULL = "CORRECTED_SOURCE_PROOF_FULL"
    SOURCE_REFUTED_WITH_KERNEL_CE = "SOURCE_REFUTED_WITH_KERNEL_CE"
    EXTERNAL_BLOCK = "EXTERNAL_BLOCK"


MATH_TERMINAL_PROOF_STATES: FrozenSet[str] = frozenset({
    ProofState.SOURCE_PROOF_FULL.value,
    ProofState.APPLICATION_DOMAIN_PROOF_FULL.value,
    ProofState.CORRECTED_SOURCE_PROOF_FULL.value,
    ProofState.SOURCE_REFUTED_WITH_KERNEL_CE.value,
})


# ---------------------------------------------------------------------------
# workflow_state: campaign/bookkeeping state of one source node.
# ---------------------------------------------------------------------------


# Legacy mixed statuses.  These are workflow closures, NEVER proof terminals.
LEGACY_SUMMARY_CLOSED_VIA_HOST = "SUMMARY_CLOSED_VIA_HOST"
LEGACY_DEFINITION_INTERFACE_LOCKED = "DEFINITION_INTERFACE_LOCKED"
LEGACY_COVERING_PARAMETER_PROOF_FULL = "COVERING_PARAMETER_PROOF_FULL"
WORKFLOW_CLOSED_NONTERMINAL_STATUSES: FrozenSet[str] = frozenset({
    LEGACY_SUMMARY_CLOSED_VIA_HOST,
    LEGACY_DEFINITION_INTERFACE_LOCKED,
    LEGACY_COVERING_PARAMETER_PROOF_FULL,
})


def map_proof_state(legacy_status: str) -> str:
    """Map one legacy ``proof_terminal_status`` onto the proof axis only."""
    status = str(legacy_status or "OPEN")
    if status == "SOURCE_PROOF_FULL":
        return ProofState.SOURCE_PROOF_FULL.value
    if status == "APPLICATION_DOMAIN_PROOF_FULL":
        return ProofState.APPLICATION_DOMAIN_PROOF_FULL.value
    if status == "CORRECTED_SOURCE_PROOF_FULL":
        return ProofState.CORRECTED_SOURCE_PROOF_FULL.value
    if status == "SOURCE_REFUTED_WITH_KERNEL_CE":
        return ProofState.SOURCE_REFUTED_WITH_KERNEL_CE.value
    if status == "EXTERNAL_BLOCK":
        return ProofState.EXTERNAL_BLOCK.value
    if status == "PARTIAL_PROOF":
        return ProofState.PARTIAL.value
    if status == "OPEN":
        return ProofState.OPEN.value
    if status in WORKFLOW_CLOSED_NONTERMINAL_STATUSES:
        # A closed workflow is mathematically unfinished until the theorem
        # receipt proves otherwise.  Campaign-closed PARTIAL theorems must
        # stay visible; they may never hide behind the workflow closure.
        return ProofState.PARTIAL.value
    # Unknown statuses fail closed on the math axis.
    return ProofState.OPEN.value








# ---------------------------------------------------------------------------
# PROJECT_STATE and TURN_ACTION
# ---------------------------------------------------------------------------
class ProjectState(str, Enum):
    NOT_COMPLETE = "NOT_COMPLETE"
    COMPLETE = "COMPLETE"
    INCONSISTENT = "INCONSISTENT"


class TurnAction(str, Enum):
    CONTINUE = "CONTINUE"
    PAUSE_WAIT_EXTERNAL = "PAUSE_WAIT_EXTERNAL"
    ALLOW_STOP_NO_EXECUTABLE_WORK = "ALLOW_STOP_NO_EXECUTABLE_WORK"
    FAIL_CLOSED = "FAIL_CLOSED"


def external_only_blocked(
    *,
    open_count: int,
    partial_count: int,
    external_count: int,
    inconsistent: bool,
) -> bool:
    """True only when every unproven node is a genuine external boundary.

    Campaign-closed rows are PARTIAL on the proof axis, so a hidden PARTIAL
    theorem behind a closed workflow keeps this False.
    """
    if inconsistent:
        return False
    return open_count == 0 and partial_count == 0 and external_count > 0


def derive_project_state(
    *,
    open_count: int,
    partial_count: int,
    external_count: int,
    terminal_count: int,
    total_count: int,
    inconsistent: bool,
    certificate_status: str,
) -> str:
    """Derive PROJECT_STATE.  This is a derivation, not a stored field."""
    if inconsistent:
        return ProjectState.INCONSISTENT.value
    if open_count == 0 and partial_count == 0:
        if (
            external_count == 0
            and terminal_count == total_count
            and total_count > 0
            and str(certificate_status).upper() == "PASS"
        ):
            return ProjectState.COMPLETE.value
        return ProjectState.NOT_COMPLETE.value
    return ProjectState.NOT_COMPLETE.value


def derive_turn_action(
    *,
    project_state: str,
    has_executable_frontier: bool,
    external_only: bool,
    certificate_status: str,
    completion_error: bool,
) -> str:
    """Derive TURN_ACTION.  Stopping is never a proof of completion."""
    if completion_error:
        return TurnAction.FAIL_CLOSED.value
    if project_state == ProjectState.INCONSISTENT.value:
        return TurnAction.FAIL_CLOSED.value
    if project_state == ProjectState.COMPLETE.value:
        return TurnAction.ALLOW_STOP_NO_EXECUTABLE_WORK.value
    if external_only:
        return TurnAction.PAUSE_WAIT_EXTERNAL.value
    if has_executable_frontier:
        return TurnAction.CONTINUE.value
    return TurnAction.PAUSE_WAIT_EXTERNAL.value


def derive_full_claim_allowed(
    *,
    project_state: str,
    certificate_status: str,
) -> bool:
    """FULL_LEAN_CLAIM_ALLOWED is only derivable from a valid certificate."""
    return (
        project_state == ProjectState.COMPLETE.value
        and str(certificate_status).upper() == "PASS"
    )


def summarize(rows: List[Mapping[str, Any]]) -> Dict[str, int]:
    """Count proof-axis states for a list of registry rows."""
    counts: Dict[str, int] = {
        "open": 0,
        "partial": 0,
        "terminal": 0,
        "external": 0,
        "workflow_closed_nonterminal": 0,
    }
    for row in rows:
        state = map_proof_state(row.get("proof_terminal_status"))
        if state == ProofState.OPEN.value:
            counts["open"] += 1
        elif state == ProofState.PARTIAL.value:
            counts["partial"] += 1
        elif state == ProofState.EXTERNAL_BLOCK.value:
            counts["external"] += 1
        elif state in MATH_TERMINAL_PROOF_STATES:
            counts["terminal"] += 1
        if str(row.get("proof_terminal_status") or "") in WORKFLOW_CLOSED_NONTERMINAL_STATUSES:
            counts["workflow_closed_nonterminal"] += 1
    counts["total"] = len(rows)
    return counts
