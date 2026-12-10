#!/usr/bin/env python3
"""Shared constants, pure helpers, IO primitives, and safety predicates.

All control-plane domains depend on this module.  It contains no CLI parser
and no model/worker spawning path.
"""

from __future__ import annotations

import argparse

import contextlib

import gc

import hashlib

import hmac

import io

import json

import os

import re

import secrets

import signal

import shutil

import sqlite3

import subprocess

import sys

import tempfile

import threading

import time

import tomllib

import unicodedata

import uuid

from dataclasses import dataclass

from datetime import datetime, timezone

from pathlib import Path

from typing import Any, Callable, Iterable, Optional, Sequence

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"

PROTECTED_RUNTIME_STATES = frozenset({
    "CLAIMED", "RUNNING", "DONE",
    "WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK",
})

WAIT_REVIEW_EQUIV = frozenset({"WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK"})

READY_MUST_NOT_CLOBBER = PROTECTED_RUNTIME_STATES | frozenset({
    "BLOCKED", "FROZEN", "DEAD", "STALE", "PARKED",
})

JSONL_WRITEBACK_STATES = frozenset({
    "DONE", "RUNNING", "CLAIMED",
    "WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK",
    "BLOCKED", "FROZEN", "PARKED",
})

JSONL_NON_AUTHORITATIVE_STATES = frozenset({"CLAIMED", "RUNNING"})

ROUTE_KEY_BLOCKS_NEW_READY = frozenset({
    "DONE", "RUNNING", "CLAIMED", "READY",
})

OBJECT_DISPATCH_LANES = frozenset({"math", "xcheck"})

LITERATURE_GATED_LANES = frozenset({"discovery"})

PROOF_ROUTE_REQUIRED_CLASSES = frozenset({
    "SOURCE", "SEMANTIC", "PROOF", "PROOF_RECONSTRUCTION", "CLASSIFICATION",
    "STRUCTURE", "REGULARITY", "AUTOMORPHISM", "SUBGROUP_COUNTING",
    "CONGRUENCE_LIFTING", "EXTENSION_STRUCTURE", "LITERATURE_FORMALIZATION",
})

CLAIMABLE_BY_ID_STATES = frozenset({"READY"}) | WAIT_REVIEW_EQUIV

IGNORE_DIR_LOCK_PREFIXES = (
    "work/",
    "Research/Handoffs/",
)

SHARED_LEDGER_FILES = (
    "docs/STATUS.md",
    "docs/COVERAGE.md",
    "docs/THEOREM_REGISTRY.md",
    "docs/DEPENDENCY_GRAPH.md",
    "docs/DISPATCH_BOARD.md",
    "docs/PROMOTION_QUEUE.md",
    "docs/PROMOTION_LEDGER.md",
    "docs/LEDGER_FREEZE.md",
    "docs/PROBE_INDEX.md",
    "docs/ThesisIssues.md",
    "docs/PROOF_FRONTIER.md",
    "docs/SEMANTIC_CERTIFICATION.md",
    "docs/CERTIFIED_CORE.md",
    "docs/CERTIFIED_CORE.generated.md",
    "docs/CORE_PROMOTION_POLICY.md",
    "docs/LITERATURE_LEDGER.jsonl",
    "docs/dispatch/tasks.jsonl",
    "FinitePGroups.lean",
)

SHARED_LEDGER_PREFIXES = ("docs/registry/",)

LEADING_INT_RE = re.compile(r"^[+-]?\d+")

DEFAULT_CAPACITY = 2

LAKE_HARD_MAX = 2

DEFAULT_MAX_ACTIVE = 50

DEFAULT_ROOT_RESERVE = 2

DEFAULT_REFILL_THRESHOLD = 42

DEFAULT_SCOUT_FRACTION = 0.18

DEFAULT_LIT_UNKNOWN_SCOUT_LIMIT = 2

DEFAULT_TARGET_ACTIVE = 45

DEFAULT_BAND_LO = 40

DEFAULT_BAND_HI = 50

DEFAULT_STALE_SECONDS = 900

DEFAULT_HARNESS_FRESH_SECONDS = 900

DEFAULT_GREEN_AVAILABLE_PCT = 35

DEFAULT_AMBER_AVAILABLE_PCT = 20

DEFAULT_CRITICAL_AVAILABLE_PCT = 8

EXECUTION_MODES = frozenset({"SINGLE", "THUNDER"})

EXECUTION_MODE_META = "execution_mode"
EXECUTION_TRANSITION_STATE_META = "execution_transition_state"
EXECUTION_TRANSITION_TARGET_META = "execution_transition_target"
EXECUTION_POLICY_SHA256_META = "policy_sha256"
EXECUTION_MATH_POLICY_SHA256_META = "math_policy_sha256"
TREE_HEALTH_META = "tree_health"

EXECUTION_TRANSITION_STABLE = "STABLE"
EXECUTION_TRANSITION_QUIESCE_PENDING = "QUIESCE_PENDING"
EXECUTION_TRANSITION_CHECKPOINT_PENDING = "CHECKPOINT_PENDING"
EXECUTION_TRANSITION_COMMITTING = "COMMITTING"

MODE_TRANSITION_EVENT = "EXECUTION_MODE_TRANSITION"

BUILD_TRIGGER_TYPES = frozenset({
    "UNIT_BATCH",
    "MERGE_BATCH",
    "MODE_CHECKPOINT",
    "RELEASE_PACKAGE",
    "REGRESSION_SUSPECT",
})

VALUE_GATE_BASIS = frozenset({
    "COMPLETION_GATE",
    "ASSUMPTION_DELTA",
    "EXACT_GAP",
    "INFRA_REUSE",
    "COUNTEREXAMPLE_BOUNDARY",
})

CERTIFICATION_STATUS_KEYS = (
    "PACKAGE_CERTIFIED",
    "LEAN_TREE_GREEN",
    "CORE_OBJECT_SEMANTICS_CERTIFIED",
)

ARCH_FREEZE_VERSION = "2.2"

ARCHITECTURE_TASK_CLASSES = frozenset({
    "ARCHITECTURE",
    "ARCHITECTURE_AUDIT",
    "ARCHITECTURE_CLEANUP",
    "ARCHITECTURE_VALIDATION",
    "AUDIT",
    "CLEANUP",
    "VALIDATION",
})

ARCHITECTURE_MODE_META = "architecture_mode"

ARCHITECTURE_SPAWN_ATTEMPTS_META = "architecture_spawn_attempts"

RUNTIME_WORKER_CAP_META = "runtime_worker_cap"

CAMPAIGN_MODE_META = "campaign_mode"

MAIN_ACTOR_UNKNOWN = "unknown"

AUTHORITY_MODEL_V5 = "MAIN_CONTROL_PLANE"

WORKER_ENTRYPOINT_REL = Path("tools") / "coordinator" / "worker.py"

PROCESS_ISOLATION_ASSUMPTION = True

SHARED_PROJECTION_PROTECTED_PREFIXES = (
    "campaign",
    "config",
    "docs/registry",
    "docs/architecture",
)

SHARED_PROJECTION_PROTECTED_FILES = (
    "docs/LITERATURE_LEDGER.jsonl",
    "docs/dispatch/tasks.jsonl",
    "docs/STATUS.md",
    "docs/NEXT_MATH_GOAL_DRAFT.md",
    "docs/architecture/THAW_PLAN.json",
)

SHARED_PROJECTION_MANIFEST_REL = Path(".coord") / "shared_projection_manifest.json"

MEMORY_LABELS = frozenset({"GREEN", "AMBER", "RED", "CRITICAL"})

BUILD_INTENT_KINDS = frozenset({"LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK", "BASIS_REPLAY", "LEAN_FRESH_ARTIFACT", "LAKE_FRESH_BASELINE", "LAKE_GENERATION_RECOVERY"})

WORKER_BUILD_INTENT_KINDS = frozenset({"LEAN_FILE", "LAKE_MODULE"})

WORKER_REQUEST_ONLY_KINDS = frozenset({"REQUEST_PROJECT_VALIDATION"})

WORKER_REQUEST_KINDS = WORKER_BUILD_INTENT_KINDS | WORKER_REQUEST_ONLY_KINDS

BUILD_COMMAND_ORIGINS = frozenset({"MAIN_CANONICAL_BUILDER"})

BUILD_COMMAND_TEMPLATE_VERSION = "BUILD_INTENT_V1"

BUILD_POLICY_VERSION = "BUILD_POLICY_V1"

BUILD_REUSE_WINDOW_S = 86400 * 30  # 30 days: content_key already cryptographically binds source tree

BUILD_REQUEST_SCHEMA_VERSION = "BUILD_REQUEST_V1"

BUILD_REQUEST_ID_RE = re.compile(r"^BR-[A-Za-z0-9][A-Za-z0-9_-]{3,79}$")

BUILD_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

BUILD_ALLOWED_ROOT_DIRS = ("FinitePGroups", "work")

WORKER_BUILD_INBOX_REL = Path("work") / "build_requests" / "inbox"

WORKER_BUILD_RECEIPT_DIR_REL = Path("work") / "receipts"

BUILD_REQUEST_SCHEMA_REL = Path("tools") / "coordinator" / "build_request_schema.json"

BUILD_REQUEST_FORBIDDEN_FIELDS = frozenset({
    "argv", "command", "shell", "executable", "cwd", "env", "stdin",
    "python", "powershell", "bash", "cmd",
})

WORKER_RESOURCE_FORBIDDEN_FIELDS = frozenset({
    "build_class", "resource_class", "heavy", "exclusive", "full",
    "cost", "tokens", "lake_capacity",
})

LEAN_POLL_S = 0.5

LEAN_HEARTBEAT_S = 60.0

EVENT_TYPES = frozenset({
    "CLAIM",
    "PROGRESS",
    "BUILD_REQUEST",
    "BUILD_GRANTED",
    "BUILD_PASS",
    "BUILD_FAIL",
    "TASK_DONE",
    "OBJECT_UPSERT",
    "HARNESS_LIVE",
    "BREAKTHROUGH",
    "SUBTASK_PROPOSAL",
    "SLOT_CLAIM",
    "SLOT_RELEASE",
    "SPAWN_OUTBOX_RECONCILE",
    "ARCHITECTURE_FREEZE",
    "ARCHITECTURE_TRANSACTION",
    MODE_TRANSITION_EVENT,
    "BUILD_ADMISSION",
    "BUILD_REFUSED",
})

PROMOTION_GATES = (
    "source_check",
    "semantic_check",
    "counterexample_check",
    "kernel",
    "dependency_closed",
    "provenance",
)

BREAKTHROUGH_FANOUT = (
    ("hand", "hand proof reconstruction", "xcheck"),
    ("ce", "counterexample / adversarial", "scout"),
    ("lean", "kernel-ready Lean patch", "math"),
    ("hyp-weaken", "hypothesis weakening", "scout"),
    ("notation", "notation / statement fidelity", "source"),
    ("downstream", "downstream dependency", "dep"),
)

DISPATCH_VALUES = frozenset({"HIGH", "MEDIUM", "LOW"})

NOVELTY_BLOCKING_STATES = frozenset({
    "CLAIMED", "RUNNING", "WAIT_REVIEW",
    "WAIT_PROMOTION", "WAIT_XCHECK", "DONE",
})

HEAVY_CLASSES = frozenset({"B2", "B3"})

TASK_EXTRA_COLS = (
    ("theorem_id", "TEXT NOT NULL DEFAULT ''"),
    ("route_id", "TEXT NOT NULL DEFAULT ''"),
    ("hypothesis_slice", "TEXT NOT NULL DEFAULT ''"),
    ("task_class", "TEXT NOT NULL DEFAULT ''"),
    ("expected_artifact", "TEXT NOT NULL DEFAULT ''"),
    ("novelty_key", "TEXT NOT NULL DEFAULT ''"),
    ("downstream_bearing", "TEXT NOT NULL DEFAULT ''"),
    ("independent_verification", "INTEGER NOT NULL DEFAULT 0"),
    ("dispatch_value", "TEXT NOT NULL DEFAULT ''"),
    ("build_depends_on", "TEXT NOT NULL DEFAULT '[]'"),
    ("literature_claim_id", "TEXT NOT NULL DEFAULT ''"),
    ("literature_action", "TEXT NOT NULL DEFAULT ''"),
    ("literature_route_ids", "TEXT NOT NULL DEFAULT '[]'"),
    ("requires_proof_route", "INTEGER NOT NULL DEFAULT -1"),
    ("owner_role", "TEXT NOT NULL DEFAULT ''"),
    ("value_basis", "TEXT NOT NULL DEFAULT ''"),
    ("value_ref", "TEXT NOT NULL DEFAULT ''"),
)

INBOX_EVENT_TYPES = frozenset({"OBJECT_UPSERT", "TASK_DONE", "BUILD_PASS"})

PROJECTION_DIRTY_EVENTS = frozenset({
    "CLAIM",
    "PROGRESS",
    "TASK_DONE",
    "BUILD_PASS",
    "BUILD_FAIL",
    "OBJECT_UPSERT",
    "HARNESS_LIVE",
    "SLOT_CLAIM",
    "SLOT_RELEASE",
})

BATCH_DONE_IMMEDIATE = 3

DEFAULT_PROJECTION_DEBOUNCE_S = 45.0

DEFAULT_PROJECTION_STALE_S = 120

SKIP_AUTO_REFRESH_CMDS = frozenset({
    "execution-mode",
    "policy-regenerate",
    "print-policy",
    "projection-refresh",
    "doctor",
    "spawn-alloc",
    "spawn-release",
    "refill",
    "tick",
    "compact",
    "promote",
    "build-queue",
    "build-request",
    "build-history",
    "build-drain",
    "build-plan",
    "direction",
    "plan",
    "refill-matrix",
    "literature-gate",
    "transaction",
    "architecture-snapshot",
    "thaw-plan",
    "proof-route-registry",
    "candidate-reaudit",
    "shared-integrity",
    "thunder-launch-readiness",
    "thunder-release",
    "completion-check",
    "sync-docs",
    "reconcile",
})

FRONTIER_META_FIELDS = (
    "novelty_key",
    "dispatch_value",
    "task_class",
    "expected_artifact",
    "downstream_bearing",
    "hypothesis_slice",
)

LITERATURE_LEDGER_REL = Path("docs") / "LITERATURE_LEDGER.jsonl"

LITERATURE_STOP_REGISTRY_REL = Path("docs") / "registry" / "LITERATURE_STOP.jsonl"

PROOF_ROUTE_REGISTRY_REL = Path("docs") / "registry" / "PROOF_ROUTE_REGISTRY.jsonl"

PROOF_ROUTE_SEEDS_REL = Path("docs") / "registry" / "PROOF_ROUTE_SEEDS.json"

LITERATURE_STATUSES = frozenset({
    "UNKNOWN",
    "EXACT_KNOWN",
    "COROLLARY_OF_KNOWN",
    "FRAMEWORK_KNOWN",
    "ADJACENT",
    "SEARCHED_NO_MATCH",
    "POSSIBLY_NEW",
})

LITERATURE_NOVELTY_STATUSES = frozenset({
    "NOT_ASSESSED",
    "KNOWN_NO_NOVELTY",
    "KNOWN_FRAMEWORK_PROJECT_RESIDUAL",
    "ADJACENT_RESIDUAL",
    "SCOPED_NO_MATCH",
    "POSSIBLY_NEW",
})

LITERATURE_PROVENANCE_STAGES = frozenset({
    "SOURCE_FOUND",
    "STATEMENT_VERIFIED",
    "HYPOTHESES_MAPPED",
    "FORMALIZED",
})

LITERATURE_STATUS_NOVELTY = {
    "UNKNOWN": frozenset({"NOT_ASSESSED"}),
    "EXACT_KNOWN": frozenset({"KNOWN_NO_NOVELTY"}),
    "COROLLARY_OF_KNOWN": frozenset({"KNOWN_NO_NOVELTY"}),
    "FRAMEWORK_KNOWN": frozenset({
        "KNOWN_NO_NOVELTY",
        "KNOWN_FRAMEWORK_PROJECT_RESIDUAL",
    }),
    "ADJACENT": frozenset({"ADJACENT_RESIDUAL"}),
    "SEARCHED_NO_MATCH": frozenset({"SCOPED_NO_MATCH"}),
    "POSSIBLY_NEW": frozenset({"POSSIBLY_NEW"}),
}

LITERATURE_ACTIONS = frozenset({
    "LITERATURE_SCOUT",
    "PARAMETER_TRANSLATION",
    "PROOF_EXTRACTION",
    "FORMALIZE",
    "SOURCE_INTAKE",
    "LITERATURE_XCHECK",
    "DIFFERENCE_EXPLORATION",
})

KNOWN_ONLY_ACTIONS = frozenset({
    "PARAMETER_TRANSLATION",
    "PROOF_EXTRACTION",
    "FORMALIZE",
    "SOURCE_INTAKE",
    "LITERATURE_XCHECK",
})

SPAWN_CONTRACT = (
    "ALLOCATE_SLOT→SPAWN→HEARTBEAT→CHILD_COMPLETE→RELEASE_SLOT"
)

SEED_WATCHES = (
    ("WATCH-AUTM2", "MetaCyc.Aut"),
    ("WATCH-LEMMA38", "Lemma38"),
    ("WATCH-Q07", "Q07"),
)

SAFE_RUN_RE = re.compile(r"[^A-Za-z0-9._-]+")

CLAIM_FAIL = 2

TIMEOUT_FAIL = 124

DEFAULT_BUILD_TIMEOUT_S = 3600

BAND_RE = re.compile(r"(\d+)\s*(?:\.\.|-|–|—)\s*(\d+)")

AUTM2_FIBRE_RE = re.compile(r"^TASK-AUTM2-(XP|YP)-", re.I)

BUILD_ID_RE = re.compile(r"\bB-20\d{6}T\d{6}Z-[0-9a-fA-F]+\b")

POLICY_BLOCKER_RE = re.compile(
    r"BANKED|HOLD_WRITE|wait\b.*B1|drain first|Integrator must accept",
    re.I | re.S,
)

BUILD_SUCCESS_STATES = frozenset({"DONE", "JOINED"})

TRUTHY_FLAGS = frozenset({"TRUE", "YES", "ON", "1"})

FALSY_FLAGS = frozenset({"FALSE", "NO", "OFF", "0"})

OBJECT_GATES_JSONL_REL = Path("docs") / "registry" / "object_gates.jsonl"

ROOT_ALLOWED_FILES = frozenset({
    # Original metadata/source captures protected in place; no execution authority.
    "55157", "55281", "55282", "55309",
    "55348", "55354", "55380", "55395",
    "55434", "55473", "55585", "55645",
    "55669", "55923", "56033", "56042",
    "56067", "56085", "56106", "56163",
    "56166", "56223", "56250", "56530",
    "extract_line_a.py", "tmp_check.lean", "$(Test-Path", "65329",
    "66610", "66750", "67946",
    # Historical authority, continuity, and recorded task inputs; not launch routers.
    "THUNDER_GOAL_6PRO_R11_1_FULL_REFACTOR_NONSTOP_20261117.md",
    "THUNDER_GOAL_6PRO_R12_20261119.md",
    "THUNDER_GOAL_6PRO_R12_7_本机原生续跑实修_性能到P02_20261123.md",
    "THUNDER_GOAL_6PRO_R2_20261106.md",
    "THUNDER_GOAL_6PRO_R6_20261113.md",
    "THUNDER_GOAL_6PRO_R9_20261115.md",
    # Current project entry, goals, plans, and scenario routers.
    "CURRENT_CANONICAL_ENTRY.md",
    "GOALS.md",
    "PLANS.md",
    "PROMPTS.md",
    "THUNDER_GOAL_6PRO_REUSABLE.md",
    ".cursorignore",
    ".gitattributes",
    ".gitignore",
    "AGENTS.md",
    "CLAUDE.md",
    "FinitePGroups-audit.zip",
    "FinitePGroups.lean",
    "README.md",
    "SmokeTest.lean",
    "lake-manifest.json",
    "lakefile.toml",
    "lean-toolchain",
    "package.py",
    "run_campaign.cmd",
    "stop_campaign.cmd",
})
ROOT_ALLOWED_DIRS = frozenset({
    # Protected sensitive historical container; ownership is not qualification.
    "undefined",
    # Protected project service and current research/governance workspaces.
    ".serena",
    "harness",
    "opensource",
    ".agents", ".claude", ".codex", ".gemini", ".mimocode",
    ".coord",
    ".cursor",
    # Assistant working-memory directory (project-scoped notes).  Data, not
    # scratch; deleting it is forbidden.
    ".workbuddy",
    ".codebuddy",
    ".pytest_cache",
    ".tmp.driveupload",
    ".git",
    ".github",
    ".lake",
    "_audit_pack_2026-09-25",
    "archive",
    "article",
    "audit",
    "campaign",
    "config",
    "docs",
    "FinitePGroups",
    "human_check",
    "output",
    "Research",
    "scratch",
    "tmp",
    "tools",
    "work",
    "__pycache__",
    "audit_meta",
    "runtime_snapshot",
    # Generated agent truth snapshot (state/AGENT_TRUTH_SNAPSHOT.md).
    "state",
    # Audit packages and inspection deliverables.
    "md",
})

HANDOFF_SCHEMA_REL = Path("tools") / "coordinator" / "handoff_schema.json"

HANDOFF_DIR_REL = Path("work") / "handoffs"

COORD_LIVE_ROOT = Path(__file__).resolve().parent.parent.parent

SHARED_PROJECTION_VOLATILE_RELS = frozenset({
    ".coord/state.sqlite",
    ".coord/state.sqlite-wal",
    ".coord/state.sqlite-shm",
    ".coord/shared_projection_manifest.json",
    ".coord/build_exit", "campaign/runtime/agent_bridge_audit.jsonl", "campaign/runtime/hook_audit.jsonl",
})

SHARED_PROJECTION_VOLATILE_PREFIXES = (".coord/events", "campaign/runtime")

SHARED_PROJECTION_TRANSIENT_SUFFIXES = (".sqlite-wal", ".sqlite-shm", ".tmp")

UPSERT_COLS = [
    "task_id", "parent_id", "lane", "target", "state", "priority", "route_key",
    "depends_on", "blocker", "reopen_token", "read_set", "write_set",
    "deliverable", "acceptance", "owner_run_id", "claimed_at", "heartbeat",
    "build_class", "promotion_candidate", "next_on_success", "next_on_failure",
    "session_label", "jsonl_raw",
    "theorem_id", "route_id", "hypothesis_slice", "task_class", "expected_artifact",
    "novelty_key", "downstream_bearing", "independent_verification", "dispatch_value",
    "build_depends_on", "literature_claim_id", "literature_action", "literature_route_ids",
    "requires_proof_route", "owner_role", "value_basis", "value_ref",
]

TRANSACTION_OPERATION_PATHS = {
    "APPEND_FINDING": "docs/registry/findings.jsonl",
    "UPDATE_THEOREM": "docs/registry/theorems.jsonl",
    "UPDATE_CONJECTURE": "docs/registry/conjectures.jsonl",
    "ADD_LITERATURE_ROUTE": "docs/registry/LITERATURE_STOP.jsonl",
    "ADD_PROOF_ROUTE": "docs/registry/PROOF_ROUTE_SEEDS.json",
    "ACCEPT_BASE_ASSET": "docs/registry/base_certificates.jsonl",
    "INDEX_COMMITTED_MATH_ASSET": "docs/registry/objects.jsonl",
    "CREATE_FOLLOWUP_TASK": "docs/dispatch/tasks.jsonl",
    "REVISE_PROGRAM_TASK": "docs/dispatch/tasks.jsonl",
    "REBIND_FRONTIER_AUTHORITY": "docs/dispatch/tasks.jsonl",
    "TASK_STATUS_UPDATE": "docs/dispatch/tasks.jsonl",
    "SET_REPRODUCTION_PROGRAM": "docs/registry/reproduction_program.json",
    "UPSERT_LITERATURE_CLAIM": "docs/LITERATURE_LEDGER.jsonl",
    "UPSERT_BASE_CONTRACT": "docs/registry/base_contracts.json",
}

TRANSACTION_OPERATION_KEYS = {
    "APPEND_FINDING": "finding_id",
    "UPDATE_THEOREM": "theorem_id",
    "UPDATE_CONJECTURE": "conjecture_id",
    "ADD_LITERATURE_ROUTE": "stop_id",
    "ADD_PROOF_ROUTE": "route_id",
    "ACCEPT_BASE_ASSET": "asset_id",
    "INDEX_COMMITTED_MATH_ASSET": "asset_id",
    "CREATE_FOLLOWUP_TASK": "task_id",
    "REVISE_PROGRAM_TASK": "task_id",
    "REBIND_FRONTIER_AUTHORITY": "task_id",
    "SET_REPRODUCTION_PROGRAM": "program_id",
    "UPSERT_LITERATURE_CLAIM": "claim_id",
    "UPSERT_BASE_CONTRACT": "asset_id",
}

TRANSACTION_ALLOWED_OPS = frozenset(
    set(TRANSACTION_OPERATION_PATHS) | {"TASK_STATUS_UPDATE"}
)

HISTORICAL_RUN_META_RE = re.compile(r"^run:[^:]+:[A-Za-z_][A-Za-z0-9_]*$")

PROOF_ROUTE_REQUIRED_FIELDS = (
    "route_id", "scope", "hypotheses", "conclusion",
    "proof_ingredients", "parameter_map", "applicable_task_classes",
    "covered_nodes", "not_covered", "status", "source_locator",
    # Semantic taxonomy.  ID/claim/stop existence alone cannot detect a
    # Hall-regular card routed to a Lazard congruence source; topic and
    # domain compatibility can.
    "topics", "supported_domains", "excluded_domains",
    "conclusion_strength", "source_version",
)

PROOF_ROUTE_TOPICS = frozenset({
    "HALL_REGULAR_PGROUP",
    "HALL_COLLECTION",
    "OMEGA_MHO",
    "REGULARITY_CRITERION",
    "P_ADIC_CONGRUENCE",
    "CONGRUENCE_FILTRATION",
    "DVR_LIFTING",
    "CP_INTEGRAL_REP",
    "CYCLOTOMIC_LATTICE",
    "METACYC_AUT",
    "METACYC_SPLIT_STRUCTURE",
    "METACYC_NONSPLIT_STRUCTURE",
    "EXTENSION",
    "LINEAR_ALGEBRA_CHARP",
    "FINITE_PGROUP_STRUCTURE",
    "CLASSIFICATION_CENSUS",
    "GENERATOR_ORBIT",
})

PROOF_ROUTE_DOMAINS = frozenset({
    "FINITE_P_GROUPS",
    "REGULAR_P_GROUPS",
    "METACYCLIC_P_GROUPS",
    "P_ADIC_ANALYTIC_GROUPS",
    "INTEGRAL_REPRESENTATION",
    "MATRIX_RINGS",
    "GROUP_EXTENSIONS",
    "AUTOMORPHISM_GROUPS",
    "CLASSIFICATION",
})

PROOF_ROUTE_CONCLUSION_STRENGTHS = frozenset({
    "EXACT_THEOREM",
    "COROLLARY",
    "FRAMEWORK",
    "ADJACENT",
    "STOP_ONLY",
    "RESIDUAL_ONLY",
    "SEARCHED_NO_MATCH",
    "INTERNAL_ELEMENTARY",
})

PROOF_ROUTE_EXCLUDED_TOPIC_FIREWALL = {
    "HALL_REGULAR_PGROUP": frozenset({
        "P_ADIC_CONGRUENCE", "CONGRUENCE_FILTRATION", "DVR_LIFTING",
        "CP_INTEGRAL_REP",
    }),
    "HALL_COLLECTION": frozenset({"P_ADIC_CONGRUENCE", "DVR_LIFTING"}),
    "P_ADIC_CONGRUENCE": frozenset({
        "HALL_REGULAR_PGROUP", "HALL_COLLECTION", "OMEGA_MHO",
    }),
    "CONGRUENCE_FILTRATION": frozenset({"HALL_REGULAR_PGROUP", "HALL_COLLECTION"}),
    "DVR_LIFTING": frozenset({"HALL_REGULAR_PGROUP", "HALL_COLLECTION"}),
    "CP_INTEGRAL_REP": frozenset({
        "P_ADIC_CONGRUENCE", "CONGRUENCE_FILTRATION", "DVR_LIFTING",
    }),
    "LINEAR_ALGEBRA_CHARP": frozenset({"CP_INTEGRAL_REP", "P_ADIC_CONGRUENCE"}),
}

_REJECTED_THEOREM_IDS: tuple[frozenset[str], str] | None = None

REJECTED_LITERAL_MARKERS = (
    "source_literal",
    "as stated",
    "as-stated",
    "printed statement",
    "literal statement",
    "prove the literal",
    "prove the printed",
    "prove source literal",
)

ALLOWED_REJECTED_MARKERS = (
    "counterexample",
    "semantic regression",
    "regression",
    "source audit",
    "reconstruct",
    "corrected",
    "bypass",
    "ce ",
    "leftover",
)

WAIT_TIMEOUT_WIN = 0x00000102

STILL_ACTIVE_WIN = 259

HUMAN_CHECK_INPUTS = (
    "docs/registry/theorems.jsonl",
    "docs/registry/objects.jsonl",
    "docs/registry/findings.jsonl",
    "docs/registry/conjectures.jsonl",
    "docs/ThesisIssues.md",
    "docs/TranscriptionIssues.md",
)

THAW_MERGE_TARGETS = {
    "TASK-S837-SYN-HALL-TELESCOPE": "TASK-S837-L33-P5TIGHT",
    "TASK-S837-SYN-PREG518-MERGE": "TASK-S837-HALL-C5P9EXACT",
    "TASK-S837-SYN-T313-MERGE": "TASK-S837-T313-CHAINWEAK",
    "TASK-S838-SYN-COR312-CONSUME": "TASK-S837-SYN-PREG518-MERGE",
}

NON_MATH_TASK_TYPES = frozenset({
    "IMPORT_REPAIR",
    "NAMESPACE_REPAIR",
    "NOTATION_REPAIR",
    "API_BRIDGE",
    "DECLARATION_WIRING",
    "COMPILE_RECHECK",
    "COMPILE_REPAIR",
    "BUILD_RECORD_REPAIR",
    "BUILD_QUEUE_AUDIT",
    "AXIOM_AUDIT_COMPILE",
    "LEDGER_BOOKKEEPING",
})

EXEMPT_MATH_TASK_TYPES = frozenset({
    "ELEMENTARY_DEFINITIONAL_XV",
    "XV_STRUCTURAL",
    "XV_PARAMETER_EQUIVALENCE",
    "KERNEL_ELABORATION_REAUDIT",
    "SOURCE_READING_ADJUDICATION",
    "OBJECT_SEMANTIC_GATE",
    "LEDGER_SUBSUMPTION_ADJUDICATION",
})

UNRESOLVED_ROUTE_KINDS = frozenset({"UNRESOLVED"})

CANDIDATE_SEMANTIC_AUDIT: dict[str, dict[str, Any]] = {
    "TASK-S837-DISC-WEIGHT4": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_COLLECTION_IDENTITY",
        "proof_route_ids": ["PROOF-HALL-REGULAR-POWER"],
        "required_topics": ["HALL_COLLECTION"],
        "route_kind": "LITERATURE",
        "rationale": (
            "The target is a pair-local weight-4 collection formula with explicit "
            "exponents; that is Hall-Petresco collection theory, not glue."
        ),
    },
    "TASK-S837-T313-EXTPROD": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "DECLARATION_WIRING",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Production-interface sketch only: module shape and dependency list, no "
            "FinitePGroups write and no theorem is proved."
        ),
        "rationale": "Interface/declaration wiring.",
    },
    "TASK-S837-XC-C5P7-FIBRE": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_EXISTENCE_CENSUS",
        "proof_route_ids": [],
        "required_topics": ["CLASSIFICATION_CENSUS"],
        "route_kind": "UNRESOLVED",
        "rationale": (
            "Asks whether the p^7 / class-5 / rank-2 fibre with these mho and centre "
            "conditions is nonempty. That is an existence-and-classification question, "
            "not an audit. No registry route covers this census."
        ),
        "block_reason": "PROOF_ROUTE_UNRESOLVED_PENDING_SCOPED_SEARCH",
    },
    "TASK-S837-XC-HALL-C4REG-CLASS": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_REGULARITY_ARGUMENT",
        "proof_route_ids": ["PROOF-HALL-REGULAR-POWER"],
        "required_topics": ["HALL_REGULAR_PGROUP", "REGULARITY_CRITERION"],
        "route_kind": "LITERATURE",
        "rationale": (
            "The residual turns on 'class < p implies regular', i.e. Hall's regularity "
            "criterion applied to Q/center Q. Unambiguously the Hall route."
        ),
    },
    "TASK-S838-D26-OMEGAE-XV": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "ELEMENTARY_DEFINITIONAL_XV",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "exp G = p^e implies omega G p e = top is the definition of the project's "
            "Omega predicate together with the exponent bound; unfolding the definitions "
            "is the whole proof and no external theorem is load-bearing. The obligation "
            "is an independent re-derivation, not a literature import."
        ),
        "rationale": "Mathematical but definitional; XV obligation is re-derivation.",
    },
    "TASK-S838-GL2-ORDP-UNIP": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_ELEMENTARY_LEMMA",
        "proof_route_ids": ["PROOF-CHARP-UNIPOTENT-LINEAR-ALGEBRA"],
        "required_topics": ["LINEAR_ALGEBRA_CHARP"],
        "route_kind": "INTERNAL",
        "rationale": (
            "A^p=1 in M_2(F_p) implies trace(A-1)=det(A-1)=0 by the char-p Frobenius "
            "route. Elementary linear algebra; the Diederichsen/Heller-Reiner integral "
            "representation route is the wrong instrument and must not cover it."
        ),
    },
    "TASK-S838-L218-SPLITIFF-KERNEL": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "BUILD_RECORD_REPAIR",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Fingerprint/byte-stability check plus one fresh build request; no statement "
            "is proved on this card."
        ),
        "rationale": "Kernel-record and build-receipt repair.",
    },
    "TASK-S838-L38-DRIFT-EXACT-LAW": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_CONGRUENCE_VALUATION",
        "proof_route_ids": ["PROOF-LAZARD-PRINCIPAL-CONGRUENCE"],
        "required_topics": ["P_ADIC_CONGRUENCE", "CONGRUENCE_FILTRATION"],
        "route_kind": "LITERATURE",
        "rationale": (
            "The drift law D = p*A + p^2*Z over ZMod(p^N) is the finite-ring shadow of "
            "how the p-power map moves the congruence filtration. Route: Lazard / "
            "principal congruence, never Hall. The Lean proof itself is elementary "
            "binomial arithmetic; the route is proof-planning only."
        ),
    },
    "TASK-S838-LASTLAYER-DVR": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_DVR_LIFTING",
        "proof_route_ids": ["PROOF-LAZARD-PRINCIPAL-CONGRUENCE"],
        "required_topics": ["P_ADIC_CONGRUENCE", "DVR_LIFTING"],
        "route_kind": "LITERATURE",
        "rationale": (
            "Ports LastLayerPTorsion from ZMod(p^N) to O/m^N for a DVR with uniformizer "
            "p. This is Lazard/principal-congruence territory; routing it to Hall was "
            "the defect this round repairs."
        ),
    },
    "TASK-S838-LEDGER-NML-ABSREG-SWEEP": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "LEDGER_SUBSUMPTION_ADJUDICATION",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Classifies existing ledger rows as subsumed or independent. The only "
            "mathematical check is the elementary inclusion p=3 in {2<p}; no new "
            "statement is proved and no external literature is load-bearing."
        ),
        "rationale": "Ledger subsumption bookkeeping with one elementary parameter check.",
    },
    "TASK-S838-MIXFOR-UNIV": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "COMPILE_REPAIR",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Universe pinning on an existing probe; explicitly no new math claim."
        ),
        "rationale": "Universe/compilation repair.",
    },
    "TASK-S838-MULTIPLICATIVE-NS-SWEEP": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "NAMESPACE_REPAIR",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Root-versus-Multiplicative namespace sweep; the deliverable is a "
            "file:line report and a repair of failing files, not a theorem."
        ),
        "rationale": "Namespace/notation hazard sweep.",
    },
    "TASK-S838-PRELIM-LCS-DESCENT": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_STRUCTURAL_LEMMA",
        "proof_route_ids": [],
        "required_topics": ["FINITE_PGROUP_STRUCTURE"],
        "route_kind": "UNRESOLVED",
        "rationale": (
            "Adds the strict-descent lemma gamma_{n+1} < gamma_n for nontrivial gamma_n "
            "in a finite p-group. This is a real new lemma (finite-p-group nilpotency), "
            "not preparation glue. No registry route currently covers it: it is neither "
            "Hall regular-power theory nor a metacyclic/classification census."
        ),
        "block_reason": "PROOF_ROUTE_UNRESOLVED_PENDING_SCOPED_SEARCH",
    },
    "TASK-S838-Q22-H1AUT-VS-INN": {
        "mathematical_bearing": True,
        "requires_proof_route": True,
        "semantic_task_type": "MATHEMATICAL_AUTOMORPHISM_QUESTION",
        "proof_route_ids": ["PROOF-CHEN-METACYC-AUT", "PROOF-CURRAN-NONSPLIT-AUT"],
        "required_topics": ["METACYC_AUT"],
        "route_kind": "LITERATURE",
        "rationale": (
            "Compares the H^1/automorphism picture against the inner automorphisms on "
            "the wall. That is a metacyclic automorphism question. Chen-Xiong-Zhu is the "
            "general umbrella; Curran covers the nonsplit branch because the project "
            "MetaCyc family does not guarantee u=0. If the split predicate is later "
            "settled as u=0, prefer the corrected Bidwell-Curran or Alias route as the "
            "shortest skeleton."
        ),
    },
    "TASK-S838-Q22-H1TPOS-XV": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "XV_STRUCTURAL",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Independent re-derivation of two project-internal structural facts "
            "(Z(M_t) <= <b^p> and o(b)=p^(t+2)) plus an off-by-one audit. The obligation "
            "is an alternative derivation inside the project's own metacyclic "
            "presentation; no external theorem is imported."
        ),
        "rationale": "XV re-derivation of project-internal structure.",
    },
    "TASK-S838-Q22-STAR-IFF-XV": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "XV_PARAMETER_EQUIVALENCE",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "XV of the M2 <-> Height1StarParams equivalence. Both sides are project "
            "definitions and the verification route is internal (Omega_1 rank plus a "
            "non-LTE mod p^2 collapse), so no external literature is load-bearing."
        ),
        "rationale": "XV of an internal parameter equivalence.",
    },
    "TASK-S838-SYN-TPOS-AXIOMS": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "AXIOM_AUDIT_COMPILE",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Captures #print axioms output and reports the axiom set; an audit of a "
            "frozen file, not a proof."
        ),
        "rationale": "Axiom-set audit.",
    },
    "TASK-S838-T313-PARTDRAIN": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "BUILD_QUEUE_AUDIT",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Byte-stability and drain-order audit; explicitly no mathematics, no "
            "production write and no build execution."
        ),
        "rationale": "Admission/build-queue audit.",
    },
    "TASK-S838-T315-RU-SOURCE": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "SOURCE_READING_ADJUDICATION",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Decides, by reading the project's own main.tex with line citations, whether "
            "the L2009->L2018 rewrite is ever applied on the r=u fibre. The adjudication "
            "is source fidelity, not a literature import."
        ),
        "rationale": "Source-reading adjudication bearing on a mathematical claim.",
    },
    "TASK-S838-XC-RUALL-REAUDIT": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "KERNEL_ELABORATION_REAUDIT",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Re-audits whether the registered PARTIAL verdict has kernel backing after "
            "repair. The deliverable is per-declaration elaboration status of existing "
            "project code; no external theorem is imported."
        ),
        "rationale": "Kernel-backing re-audit of an existing project claim.",
    },
    "TASK-S839-CASEIAB-SEMGATE": {
        "mathematical_bearing": True,
        "requires_proof_route": False,
        "semantic_task_type": "OBJECT_SEMANTIC_GATE",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Compares registered Lean declarations against the paper's Case I "
            "abelianization target. This is source-fidelity object semantics, not an "
            "external theorem import."
        ),
        "rationale": "Object semantic gate against the project source.",
    },
    "TASK-S839-T37-P5LOCK-RECOMPILE": {
        "mathematical_bearing": False,
        "requires_proof_route": False,
        "semantic_task_type": "COMPILE_RECHECK",
        "proof_route_ids": [],
        "required_topics": [],
        "route_kind": "NONE",
        "proof_route_exemption_reason": (
            "Re-runs one probe when Lake frees and reports the first error; purely a "
            "compilation check."
        ),
        "rationale": "Compilation recheck.",
    },
}

THUNDER_SYNTHETIC_MARKER_REL = Path(".coord") / "THUNDER_SYNTHETIC_ROOT.json"

THUNDER_SYNTHETIC_MARKER_SCHEMA = "THUNDER_SYNTHETIC_ROOT_V1"

CANONICAL_LAUNCH_READINESS_REL = Path("docs") / "architecture" / "THUNDER_LAUNCH_READINESS_REPORT.json"

CANONICAL_LAUNCH_READINESS_SCHEMA = "THUNDER_LAUNCH_READINESS_REPORT_V5"

CANONICAL_LAUNCH_MANIFEST_REL = Path("docs") / "architecture" / "LAUNCH_CONTROL_MANIFEST.json"

CANONICAL_LAUNCH_MANIFEST_SCHEMA = "LAUNCH_CONTROL_MANIFEST_V5"

RELEASE_SNAPSHOT_REL = Path("docs") / "architecture" / "THUNDER_RELEASE_SNAPSHOT.json"

RELEASE_SNAPSHOT_SCHEMA = "THUNDER_RELEASE_SNAPSHOT_V1"

RELEASE_LOCK_REL = Path(".coord") / "THUNDER_RELEASE.lock"

RELEASE_TICKET_REL = Path("docs") / "architecture" / "THUNDER_RELEASE_TICKET.json"

RELEASE_TICKET_SCHEMA = "THUNDER_RELEASE_TICKET_V1"

RELEASE_PREPARE_SCHEMA = "THUNDER_RELEASE_PREPARE_V5"

V5_TEST_SUMMARY_REL = (
    Path("docs") / "architecture" / "V5_DECOUPLING_EVIDENCE" / "TEST_SUMMARY_V5.json"
)


RELEASE_PRESTATE_HASH_KEYS = (
    "state_export_sha256",
    "thaw_plan_sha256",
    "proof_route_registry_sha256",
    "literature_ledger_sha256",
    "config_sha256",
    "goal_sha256",
    "direction_sha256",
    "test_summary_sha256",
    "launch_readiness_report_sha256",
    "launch_control_manifest_sha256",
)

RELEASE_TICKET_HASH_KEYS = RELEASE_PRESTATE_HASH_KEYS + ("release_snapshot_sha256",)

RELEASE_NORMAL_POLICY_FLAGS = {
    "MATH_ADVANCE": "true",
    "NEW_THEOREM_EXPLORATION": "false",
    "NEW_SOURCE_FRONTIER_ADVANCE": "true",
    "NEW_RESEARCH_FRONTIER_ADVANCE": "false",
}

RELEASE_FSM_STEPS: tuple[str, ...] = (
    "runtime_probe",
    "state_export",
    "launch_readiness",
    "hash_bound_projection",
    "authorization",
    "freeze_transition",
    "policy_transition",
    "selective_thaw",
    "approved_build_activation",
    "goal_transition",
    "projection_rebuild",
    "release_receipt",
)

SYNTHETIC_REPO_COPY_RELS: tuple[str, ...] = (
    "config/coordinator.toml",
    "docs/LITERATURE_LEDGER.jsonl",
    "docs/NEXT_MATH_GOAL_DRAFT.md",
    "docs/registry/theorems.jsonl",
    "docs/registry/objects.jsonl",
    "docs/registry/conjectures.jsonl",
    "docs/registry/LITERATURE_STOP.jsonl",
    "docs/registry/PROOF_ROUTE_REGISTRY.jsonl",
    "docs/registry/PROOF_ROUTE_SEEDS.json",
    "docs/dispatch/tasks.jsonl",
    "campaign/CURRENT_GOAL.md",
    "campaign/CURRENT_DIRECTION.md",
    # Coordinator sources are copied so the synthetic gate validates the same
    # handoff schema and snapshot semantics as the live repository.
    "tools/coordinator/handoff_schema.json",
    "tools/coordinator/build_request_schema.json",
    "tools/coordinator/build_neg_cache.py",
    "tools/coordinator/architecture_policy.py",
    "tools/coordinator/coord.py",
    "tools/coordinator/worker.py",
    "tools/coordinator/main_cli.py",
    "tools/coordinator/worker_protocol.py",
    "tools/coordinator/core.py",
    "tools/coordinator/handoff_validate.py",
    "tools/coordinator/project_state.py",
    "tools/coordinator/receipt_reconstruction.py",
    "tools/coordinator/completion_claim_guard.py",
    "tools/coordinator/cert_scope.py",
    "tools/coordinator/truth_snapshot.py",
    "tools/coordinator/completion_check.py",
    "tools/coordinator/completion_evidence.py",
    "tools/coordinator/policy.py",
    "tools/coordinator/execution_mode.py",
    "tools/coordinator/db_meta.py",
    "tools/coordinator/store.py",
    "tools/coordinator/tasks.py",
    "tools/coordinator/leases.py",
    "tools/coordinator/task_state.py",
    "tools/coordinator/transactions.py",
    "tools/coordinator/builds.py",
    "tools/coordinator/literature.py",
    "tools/coordinator/projections.py",
    "tools/coordinator/operations.py",
    "tools/coordinator/release.py",
    "tools/coordinator/readiness.py",
    "tools/coordinator/closeout.py",
    "tools/coordinator/test_unit_v5.py",
    "tools/coordinator/test_synthetic_release_v5.py",
    "tools/coordinator/test_live_state_v5.py",
    "tools/coordinator/build_runner.py",
    "tools/coordinator/schema.sql",
    "tools/coordinator/snapshot.py",
    "tools/coordinator/test_launch_gate.py",
    "tools/coordinator/build_history.py",
    "tools/coordinator/history_schema.py",
    "tools/coordinator/seal_bundle.py",
    "tools/coordinator/surface_audit.py",
    "tools/check_active_legacy_refs.py",
    "tools/check_canonical_consistency.py",
    "tools/check_coordinator_boundaries.py",
    "tools/check_legacy_code_hygiene.py",
    # The Historical Build Ledger is a tracked, hash-bound fixture; the synthetic
    # closeout must verify the same ledger bytes, never a regenerated copy.
    "docs/history/builds/HISTORICAL_BUILDS_V1.jsonl",
    "docs/history/builds/HISTORICAL_BUILD_EVENTS_V1.jsonl",
    "docs/history/builds/MANIFEST.json",
    "CLAUDE.md",
    "AGENTS.md",
    "docs/EFFECTIVE_POLICY.md",
    "docs/AGENT_WORKFLOW.md",
    "docs/CONSTITUTION.md",
    "docs/LAB_ARCHITECTURE.md",
    "human_check/update.py",
    "human_check/generated/architecture_health.tex",
    "docs/architecture/WORKER_API_SURFACE.json",
    "archive/goals/CURRENT_GOAL_20260828_LEGACY.md",
    # The frozen frontier contract files: the synthetic closeout must verify
    # the same baseline ids as the live repository.
    "docs/architecture/DECOUPLING_BASELINE.json",
    "docs/architecture/V5_FINAL_SEAL_BASELINE.json",
    "docs/architecture/CANDIDATE_FRONTIER_REAUDIT.json",
    "docs/architecture/THAW_PLAN.json",
    "archive/aut_m2_fibres_20260828/MANIFEST.json",
    "archive/architecture/20260915_thunder_release_superseded/THUNDER_RELEASE_APPLIED.json",
    "archive/architecture/20260915_thunder_release_superseded/THAW_APPLIED.json",
    "archive/watch_inbox_20260828/MANIFEST.json",
    "archive/coordinator_one_shots_20260828/MANIFEST.json",
)

PROBE_MINIMAL_CONFIG = (
    "[scheduler]\nEXECUTION_MODE='SINGLE'\nCAMPAIGN_MODE='NORMAL'\n"
    "MATH_ADVANCE=true\nNEW_THEOREM_EXPLORATION=false\n"
    "NEW_SOURCE_FRONTIER_ADVANCE=true\nNEW_RESEARCH_FRONTIER_ADVANCE=false\n"
    "MAX_AGENT_DEPTH=1\nCHILD_MAY_SPAWN=false\nWORKER_MAY_DISPATCH=false\n"
    "WORKER_MAY_CREATE_AGENT=false\nWORKER_MAY_MANAGE_WORKER=false\n"
    "MAX_ACTIVE_WORKERS={workers}\nROOT_RESERVE_SLOTS=0\n"
    "REFILL_THRESHOLD=1\nSCOUT_BUDGET_FRACTION=0.1\nLOW_NEVER_FILL=true\n"
    "[telemetry]\nTARGET_ACTIVE_WORKERS={workers}\nPREFERRED_ACTIVE_BAND='1..{workers}'\n"
    "[lake]\nLAKE_MAX_CAPACITY=2\nLAKE_DEFAULT_CAPACITY=2\nLAKE_ADAPTIVE_BACKOFF=true\n"
    "[stale]\nSTALE_SECONDS=900\nMAX_STATE_STALENESS=900\n"
    "[memory]\nGREEN_AVAILABLE_PCT=35\nAMBER_AVAILABLE_PCT=20\nCRITICAL_AVAILABLE_PCT=8\n"
    "[harness]\nHARNESS_FRESH_SECONDS=900\n[literature]\nLIT_GATE_ENABLED=true\n"
    "LIT_UNKNOWN_SCOUT_LIMIT=2\n"
)

class PolicyError(RuntimeError):
    """Conflicting or stale EFFECTIVE_POLICY assignments. Refuse last-wins."""

@dataclass(frozen=True)
class Preflight:
    """Read-only claim gate result. ok means this row would succeed claim --task."""

    ok: bool
    code: str
    reason: str

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def parse_iso(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

def age_seconds(iso: str) -> float:
    dt = parse_iso(iso)
    if dt is None:
        return 1e12
    return (datetime.now(timezone.utc) - dt).total_seconds()

def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is None:
            continue
        try:
            reconf(encoding="utf-8", errors="replace")
        except Exception:
            pass

def emit(msg: str) -> None:
    try:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()
    except UnicodeEncodeError:
        sys.stdout.buffer.write((msg + "\n").encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()

def emit_err(msg: str) -> None:
    try:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()
    except UnicodeEncodeError:
        sys.stderr.buffer.write((msg + "\n").encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()

def discover_root(explicit: Optional[str] = None) -> Path:
    env = os.environ.get("COORD_ROOT")
    if explicit:
        return Path(explicit).resolve()
    if env:
        return Path(env).resolve()
    here = Path(__file__).resolve()
    cand = here.parent.parent.parent

    def _is_root(p: Path) -> bool:
        return (
            (p / "config" / "coordinator.toml").is_file()
            or (p / "docs" / "CONSTITUTION.md").is_file()
            or (p / "docs" / "EFFECTIVE_POLICY.md").is_file()
        )

    if _is_root(cand):
        return cand
    cur = Path.cwd().resolve()
    for p in [cur, *cur.parents]:
        if _is_root(p):
            return p
    return cand

def default_db_path(root: Path) -> Path:
    env = os.environ.get("COORD_DB")
    if env:
        return Path(env).resolve()
    return (root / ".coord" / "state.sqlite").resolve()

def default_jsonl_path(root: Path) -> Path:
    env = os.environ.get("COORD_JSONL")
    if env:
        return Path(env).resolve()
    return root / "docs" / "dispatch" / "tasks.jsonl"

def is_root_allowed_file(p: Path) -> bool:
    if p.name in ROOT_ALLOWED_FILES:
        return True
    if p.name.startswith("FinitePGroups") and p.name.endswith(".zip"):
        return True
    return False

def root_unknown_paths(root: Path) -> list[Path]:
    """Return every root object not covered by the checked-in allowlist."""
    if not root.is_dir():
        return []
    return sorted(
        (
            p for p in root.iterdir()
            if p.is_symlink()
            or (p.is_dir() and p.name not in ROOT_ALLOWED_DIRS)
            or (p.is_file() and not is_root_allowed_file(p))
            or (not p.is_dir() and not p.is_file())
        ),
        key=lambda p: p.name.casefold(),
    )

def root_scratch_paths(root: Path) -> list[Path]:
    """Compatibility view: unknown root files are all scratch until reviewed."""
    return [p for p in root_unknown_paths(root) if p.is_file()]

def architecture_dir(root: Path) -> Path:
    return root / "docs" / "architecture"

def canonical_repo_identity_v1(root: Any) -> dict[str, str]:
    """Normalize a repository root into one stable identity.

    Equivalent spellings of the same checkout (``\\\\?\\`` prefixes, separator
    and drive-letter case, trailing separators, NFC/NFD unicode) collapse to
    the same identity hash; a different checkout path never does.
    """

    def _normalize(text: str) -> str:
        if text.startswith("\\\\?\\"):
            text = text[4:]
        text = unicodedata.normalize("NFC", text)
        text = text.replace("\\", "/")
        while "//" in text:
            text = text.replace("//", "/")
        text = text.rstrip("/") or "/"
        if len(text) >= 2 and text[1] == ":":
            text = text[0].upper() + text[1:]
        return text

    resolved = Path(_normalize(str(Path(root)))).resolve()
    display = str(resolved)
    text = _normalize(display)
    return {
        "schema_version": "CANONICAL_REPO_IDENTITY_V1",
        "display_root": display,
        "canonical_root": text,
        "identity_sha256": hashlib.sha256(text.casefold().encode("utf-8")).hexdigest(),
    }

def transaction_dir(root: Path) -> Path:
    return root / "work" / "transactions"

def transaction_path(root: Path, transaction_id: str) -> Path:
    tid = str(transaction_id or "").strip()
    if not re.fullmatch(r"TX-[A-Za-z0-9_-]{4,80}", tid):
        raise ValueError("transaction id must match TX-<stable-id>")
    return transaction_dir(root) / f"{tid}.json"

def read_json_object(path: Path) -> dict[str, Any]:
    """Read one UTF-8 JSON object, or {} when absent, unreadable, or not an object."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}

def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    material = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    atomic_write_bytes(path, material)

def atomic_write_bytes(path: Path, payload: bytes, *, overwrite: bool = True) -> None:
    """Durably publish one file; overwrite=False refuses an existing destination."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(str(tmp), str(path))
        else:
            os.link(str(tmp), str(path))
        # POSIX needs the directory entry flushed as well.  Opening directory
        # handles this way is not portable to Windows.
        if os.name != "nt":
            directory_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        if tmp.exists():
            tmp.unlink()

def write_text_file(path: Path, text: str) -> None:
    """Durably replace one UTF-8 text file through the atomic byte writer."""
    atomic_write_bytes(path, str(text).encode("utf-8"))

def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def text_sha256(text: str) -> str:
    """Return the lowercase SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()

def set_sha256(items: Iterable[str]) -> str:
    """Order-independent digest of an id collection (sorted, newline-joined)."""
    return text_sha256("\n".join(sorted(str(x) for x in items)))

def git_head_or_fingerprint(root: Path) -> str:
    """Return a stable repository fingerprint without depending on build code."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=8,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    digest = hashlib.sha256()
    for name in ("lakefile.toml", "lean-toolchain", "CLAUDE.md"):
        path = root / name
        if path.is_file():
            stat = path.stat()
            digest.update(f"{name}:{stat.st_mtime_ns}:{stat.st_size}".encode())
    return digest.hexdigest()[:16] or "nogit"


def root_relative_path(root: Path, raw: str) -> str:
    token = str(raw or "").strip()
    if not token:
        return ""
    candidate = Path(token)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    root_resolved = root.resolve()
    if os.name == "nt":
        def comparison_path(path: Path) -> Path:
            spelling = str(path)
            if not (len(spelling) >= 7 and spelling.startswith("\\\\?\\")
                    and spelling[4] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    and spelling[5:7] == ":\\"):
                return path
            for part in path.parts[1:]:
                if (part.endswith((" ", ".")) or Path(part).is_reserved()
                        or any(ord(char) < 32 or char in '<>:"/\\|?*' for char in part)):
                    return path
            return Path(spelling[4:])
        # Resolve real targets first; do not reinterpret extended-only component names.
        resolved = comparison_path(resolved)
        root_resolved = comparison_path(root_resolved)
    try:
        rel = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"path escapes repository root: {token}") from exc
    return rel.as_posix()

def parse_json_list_arg(raw: str, label: str) -> list[str]:
    token = str(raw or "").strip()
    if not token:
        return []
    try:
        obj = json.loads(token)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} must be a JSON list") from exc
    if not isinstance(obj, list) or not all(isinstance(x, str) for x in obj):
        raise ValueError(f"{label} must be a JSON list of strings")
    return [str(x) for x in obj]

def transaction_load(root: Path, transaction_id: str) -> tuple[Path, dict[str, Any]]:
    path = transaction_path(root, transaction_id)
    if not path.is_file():
        raise FileNotFoundError(f"transaction not found: {transaction_id}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"transaction record is not an object: {path}")
    return path, raw

class ControlPlaneError(RuntimeError):
    """Raised when a control-plane operation lacks required authority."""

def transaction_actor(args: argparse.Namespace) -> str:
    """Caller-supplied role label only.

    This is untrusted metadata.  It never defaults to ``main``: an absent or
    empty role resolves to ``unknown``.  Main-only operations additionally
    require the process-plane marker checked by ``require_main_actor``.
    """
    raw = getattr(args, "actor", None)
    if raw is None or not str(raw).strip():
        raw = os.environ.get("COORD_ACTOR_ROLE", "")
    actor = str(raw or "").strip().lower()
    return actor if actor else MAIN_ACTOR_UNKNOWN

def require_main_actor(args: argparse.Namespace, operation: str) -> bool:
    """Allow mutations only from the Main process plane.

    The caller role is descriptive metadata.  The process marker is the only
    authority input used by production handlers.
    """
    if str(getattr(args, "_control_plane", "") or "").strip().lower() == "main":
        return True
    emit(f"{str(operation).upper()}_REFUSED=MAIN_CONTROL_PLANE_ONLY")
    return False

def is_live_repo_root(root: Path) -> bool:
    """True only for the repository that owns this coordinator source file."""
    try:
        return Path(root).resolve() == COORD_LIVE_ROOT
    except OSError:
        return False

def norm_path(p: str) -> str:
    s = str(p).strip().replace("\\", "/")
    while "//" in s:
        s = s.replace("//", "/")
    if s.startswith("./"):
        s = s[2:]
    return s.strip()

def parse_path_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [norm_path(x) for x in value if str(x).strip()]
    text = str(value).strip()
    if not text:
        return []
    try:
        loaded = json.loads(text)
        if isinstance(loaded, list):
            return [norm_path(x) for x in loaded if str(x).strip()]
    except json.JSONDecodeError:
        pass
    parts: list[str] = []
    for chunk in text.replace(";", "\n").splitlines():
        chunk = chunk.strip()
        if chunk:
            parts.append(norm_path(chunk))
    return parts

def dumps_list(xs: Sequence[str]) -> str:
    return json.dumps(list(xs), ensure_ascii=False)

def _as_id_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    return [x for x in parse_path_list(value) if x]

def looks_like_dir(path: str) -> bool:
    p = norm_path(path)
    if not p:
        return False
    if p.endswith("/") or p.endswith("/**"):
        return True
    name = p.rsplit("/", 1)[-1]
    return "." not in name

def dir_prefix(path: str) -> str:
    p = norm_path(path).rstrip("/")
    if p.endswith("/**"):
        p = p[: -3]
    return p + "/"

def is_ignored_dir_lock(path: str) -> bool:
    pref = dir_prefix(path)
    for ig in IGNORE_DIR_LOCK_PREFIXES:
        if pref == ig or pref.startswith(ig):
            return True
    return False

def is_shared_ledger_path(path: str) -> bool:
    p = norm_path(path)
    if p in SHARED_LEDGER_FILES:
        return True
    for pref in SHARED_LEDGER_PREFIXES:
        if p == pref.rstrip("/") or p.startswith(pref):
            return True
    return False

def is_human_check_path(path: str) -> bool:
    """human_check/** is Curator-only. Ordinary agents never write there.

    v2.3 Human-Check projection: machine-truth -> human_check auto-projection
    -> minimal human math explanation. A hand-written 'project status' would
    drift; only the single Curator / Integrator Writer runs update.py.
    """
    p = norm_path(path)
    return p == "human_check" or p.startswith("human_check/")

def is_work_or_handoff(path: str) -> bool:
    p = norm_path(path)
    pref = dir_prefix(p) if looks_like_dir(p) else (p if p.endswith("/") else "")
    if p == "work" or p.startswith("work/"):
        return True
    if p == "Research/Handoffs" or p.startswith("Research/Handoffs/"):
        return True
    if pref in IGNORE_DIR_LOCK_PREFIXES:
        return True
    return False

def is_production_lease_path(path: str) -> bool:
    """Shared ledger or production .lean. work/ and handoffs do not count."""
    p = norm_path(path)
    if is_work_or_handoff(p):
        return False
    if is_shared_ledger_path(p):
        return True
    if p == "FinitePGroups.lean":
        return True
    if p.startswith("FinitePGroups/") and p.endswith(".lean"):
        return True
    if p.startswith("FinitePGroups/") and looks_like_dir(p):
        return True
    return False

def shared_ledger_under(dir_path: str) -> list[str]:
    pref = dir_prefix(dir_path)
    out: list[str] = []
    for f in SHARED_LEDGER_FILES:
        if f.startswith(pref) or pref.startswith(dir_prefix(f)):
            if f not in out:
                out.append(f)
    if pref.startswith("docs/registry/") or pref == "docs/registry/":
        if "docs/registry/" not in out:
            out.append("docs/registry/")
    for sp in SHARED_LEDGER_PREFIXES:
        if pref == sp or pref.startswith(sp) or sp.startswith(pref):
            if sp not in out:
                out.append(sp)
    return out

def exclusive_lock_paths(write_set: Sequence[str]) -> list[str]:
    """Concrete files exclusive; ignore work/ and Handoffs/ dirs; dir lock = ledger only."""
    seen: list[str] = []

    def add(p: str) -> None:
        p = norm_path(p)
        if p and p not in seen:
            seen.append(p)

    for raw in write_set:
        p = norm_path(raw)
        if not p:
            continue
        if looks_like_dir(p):
            if is_ignored_dir_lock(p):
                continue
            if is_shared_ledger_path(p) or any(
                f.startswith(dir_prefix(p)) for f in SHARED_LEDGER_FILES
            ) or dir_prefix(p) in {"docs/", "docs/dispatch/"}:
                for item in shared_ledger_under(p):
                    add(item)
            continue
        add(p)
    return seen

def paths_conflict(a: Iterable[str], b: Iterable[str]) -> bool:
    la = [norm_path(x) for x in a]
    lb = [norm_path(x) for x in b]
    for x in la:
        for y in lb:
            if x == y:
                return True
            if x.startswith(y.rstrip("/") + "/") or y.startswith(x.rstrip("/") + "/"):
                return True
            if x.endswith("/") and (y == x.rstrip("/") or y.startswith(x)):
                return True
            if y.endswith("/") and (x == y.rstrip("/") or x.startswith(y)):
                return True
    return False

def safe_run_filename(run_id: str) -> str:
    s = SAFE_RUN_RE.sub("_", run_id or "").strip("._")
    return (s or "unnamed")[:160]

def parse_dep_tokens(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [t.strip() for t in str(raw).replace(";", ",").split(",") if t.strip()]


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}

def _file_hash_if_present(path: Path) -> str:
    return file_sha256(path) if path.is_file() else ""
