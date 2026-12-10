#!/usr/bin/env python3
"""Main CLI composition layer; domain behavior lives in sibling modules."""

from __future__ import annotations

import cProfile
import marshal
import sys
import performance_native_records as _perf_records
import strict_evidence_io as _profile_io
from _frozen_importlib_external import SourceFileLoader
from types import CodeType
import build_input_manifest as _profile_sources
from performance_acceptance_r122 import cmd_current_performance_measure

from typing import Any
from types import FunctionType

import builds as build_broker
import worker_protocol as worker_requests
import stage_policy as active_stage_policy
import build_task_scope as native_task_scope

import completion_check as _completion_check
from program_completion import resolve_completion_scope, run_scoped_completion

from program_completion import cmd_program_completion

from program_completion import cmd_program

from program import program_snapshot_read

from core import (
    DEFAULT_BUILD_TIMEOUT_S,
    Optional,
    Path,
    PolicyError,
    SKIP_AUTO_REFRESH_CMDS,
    Sequence,
    argparse,
    configure_stdio,
    default_db_path,
    default_jsonl_path,
    discover_root,
    emit_err,
)

from operations import (
    cmd_candidate_reaudit,
    cmd_direction,
    cmd_doctor,
    cmd_harness,
    cmd_inbox,
    cmd_plan,
    cmd_policy_check,
    cmd_print_policy,
    cmd_refill_matrix,
    cmd_state_export,
    cmd_thaw_apply,
    cmd_thaw_plan,
    cmd_tick,
    cmd_watch,
    cmd_policy_regenerate,
)
from execution_mode import (
    ExecutionModeLockBusy,
    cmd_execution_mode,
    maybe_finalize_transition,
    recover_transition,
)
from build_dispatch import cmd_build_drain
from build_records import cmd_build_queue
from builds import (
    cmd_build_inbox,
    cmd_build_request,
    cmd_recover,
)
from ordinary_incomplete_resource_recovery import cmd_recover_incomplete_ordinary_resources
from build_history import (
    cmd_build_history_get,
    cmd_build_history_lineage,
    cmd_build_history_search,
    cmd_build_history_stats,
)
from build_history_revalidation import cmd_build_history_revalidate, cmd_build_history_revalidate_plan
from literature import cmd_literature_gate, cmd_proof_route_registry
from projections import (
    cmd_architecture_snapshot,
    cmd_projection_refresh,
    cmd_shared_integrity,
    cmd_snapshot,
    finalize_projection,
)
from closeout import cmd_thunder_launch_readiness
from arch2_acceptance import cmd_arch2_acceptance
from arch2_incremental_coverage import cmd_arch2_incremental
from arch7_acceptance import cmd_arch7_acceptance
from build_neg_cache_admin import cmd_reclassify_oom
from certification_negative import cmd_certify_leaf
from release import cmd_thunder_release
from tasks import (
    cmd_block,
    cmd_claim,
    cmd_compact,
    cmd_event,
    cmd_finish,
    cmd_heartbeat_ingest,
    cmd_init,
    cmd_promote,
    cmd_release,
    cmd_show,
    cmd_start,
    cmd_status,
    cmd_refill,
    cmd_spawn_alloc,
    cmd_spawn_ack,
    cmd_spawn_release,
    cmd_spawn_outbox_reconcile,
    cmd_sync,
)
from transactions import cmd_transaction, reconcile_transaction_recovery
from policy_update import cmd_policy_update, pending_policy_update
from stop_gate_control import cmd_stop_gate_control, pending_stop_gate

import coefficient_resource_failure_recovery_r131 as _static_coefficient_resource_failure_recovery_r131
import full_build_guard_r12 as _static_full_build_guard_r12
import late_native_publication_r12 as _static_late_native_publication_r12
import native_recovery_commands as _static_native_recovery_commands
import native_supervisor_failure_recovery_r131 as _static_native_supervisor_failure_recovery_r131
import prejob_refusal_recovery_r152 as _static_prejob_refusal_recovery_r152
import prejob_refusal_large_r152 as _static_prejob_refusal_large_r152
import prejob_refusal_carrier_v3_r152 as _static_prejob_refusal_carrier_v3_r152
import prejob_refusal_carrier_v3_02_r152 as _static_prejob_refusal_carrier_v3_02_r152
import ordinary_controller_loss_recovery as _static_ordinary_controller_loss_recovery
import post_boot_failure_recovery as _static_post_boot_failure_recovery
import prelaunch_native_recovery_r12 as _static_prelaunch_native_recovery_r12


def register_policy_update_command(sub: Any) -> None:
    parser = sub.add_parser("policy-update", help="Main-only audited research policy transaction")
    parser.add_argument("--actor", default=None)
    actions = parser.add_subparsers(dest="policy_action", required=True)
    prepare = actions.add_parser("prepare")
    prepare.add_argument("--request-file", required=True)
    prepare.add_argument("--request-sha256", required=True)
    for action in ("apply", "rollback", "recover"):
        item = actions.add_parser(action)
        item.add_argument("--transaction-id", required=True)
        item.add_argument("--expected-sha256", required=True)
        if action == "recover":
            item.add_argument("--orphan-lock-sha256",
                              help="Explicit CAS for a recorded lock whose process is proven dead")
    parser.set_defaults(func=cmd_policy_update)


def register_stop_gate_control_command(sub: Any) -> None:
    p = sub.add_parser("stop-gate-control", help="Main-only audited resume of a bound historical stop override")
    p.add_argument("--actor", default=None)
    actions = p.add_subparsers(dest="stop_gate_action", required=True)
    actions.add_parser("status")
    item = actions.add_parser("prepare")
    item.add_argument("--request-file", required=True)
    item.add_argument("--request-sha256", required=True)
    for name in ("resume", "rollback"):
        item = actions.add_parser(name)
        item.add_argument("--transaction-id", required=True)
        item.add_argument("--expected-binding-sha256", required=True)
    p.set_defaults(func=cmd_stop_gate_control)



def register_control_commands(sub) -> None:
    register_policy_update_command(sub)
    register_stop_gate_control_command(sub)
    s = sub.add_parser(
        "execution-mode",
        help="atomically choose the canonical SINGLE or THUNDER execution mode",
    )
    s.add_argument("mode", choices=["single", "thunder"])
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_execution_mode)

    s = sub.add_parser(
        "policy-regenerate",
        help="regenerate generated policy and human-check projections from canonical state",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_policy_regenerate)

    s = sub.add_parser(
        "shared-integrity",
        help="write/audit the shared-projection integrity manifest (worker mutation audit)",
    )
    s.add_argument("--actor", default=None)
    s.add_argument(
        "integrity_action",
        nargs="?",
        choices=["write", "audit"],
        default="audit",
    )
    s.set_defaults(func=cmd_shared_integrity)

    s = sub.add_parser("init", help="create db and upsert tasks.jsonl")
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_init)

    s = sub.add_parser(
        "sync",
        help="ingest jsonl into sqlite (no READY clobber); write sqlite terminal states back to jsonl PKs",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_sync)

    s = sub.add_parser(
        "architecture-snapshot",
        help="write the canonical architecture health/capacity snapshot JSON",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_architecture_snapshot)

    s = sub.add_parser(
        "thaw-plan",
        help="write a plan-only rebase of FROZEN_BY_ARCH_REPAIR cards",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_thaw_plan)

    s = sub.add_parser(
        "thaw-apply",
        help="explicit thaw endpoint; refuses while architecture repair is active",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--confirm", action="store_true")
    s.set_defaults(func=cmd_thaw_apply)

    s = sub.add_parser(
        "state-export",
        help="export canonical SQLite state fingerprints and consistency facts",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_state_export)

    s = sub.add_parser(
        "policy-check",
        help="validate the canonical policy and permanent flat-topology contract",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_policy_check)

    s = sub.add_parser(
        "thunder-launch-readiness",
        help="evaluate the complete Pre-Thunder launch closeout without thawing or dispatching",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_thunder_launch_readiness)

    s = sub.add_parser(
        "thunder-release",
        help="real release FSM: prepare / validate / build-synthetic / apply",
    )
    s.add_argument("--actor", default=None)
    rel = s.add_subparsers(dest="release_action", required=True)
    for action in ("prepare", "validate"):
        c = rel.add_parser(action)
        c.set_defaults(func=cmd_thunder_release)
    c = rel.add_parser(
        "build-synthetic",
        help="copy an isolated synthetic release target out of the live repo",
    )
    c.add_argument("--synthetic-repo", dest="synthetic_repo", required=True)
    c.set_defaults(func=cmd_thunder_release)
    c = rel.add_parser(
        "apply",
        help="run the real FSM; synthetic-root by default, --live remains explicitly gated",
        epilog=(
            "LIVE gate: --live + --confirm + a fresh hash-bound ticket "
            "(thunder-release prepare) + authorize-live with the explicit user "
            "workflow authorization. No live apply has "
            "ever been run."
        ),
    )
    c.add_argument("--confirm", action="store_true")
    c.add_argument("--live", action="store_true", help="open the implemented-but-gated live path")
    c.add_argument(
        "--synthetic-repo",
        dest="synthetic_repo",
        default="",
        help="isolated root built by 'thunder-release build-synthetic'",
    )
    c.add_argument(
        "--release-ticket",
        dest="release_ticket",
        default="",
        help="hash-bound THUNDER_RELEASE_TICKET.json (fresh) for the live path",
    )
    c.add_argument(
        "--authorization",
        dest="authorization",
        default="",
        help="explicit user workflow authorization text; not a secret or bearer token",
    )
    c.add_argument("--runtime-cap", dest="runtime_cap", type=int, default=0)
    c.set_defaults(func=cmd_thunder_release)
    c = rel.add_parser(
        "authorize-live",
        help="record the explicit user authorization on a fresh ticket; does NOT release",
    )
    c.add_argument("--confirm", action="store_true")
    c.add_argument(
        "--user-authorization",
        dest="user_authorization",
        default="",
        help="the explicit user workflow authorization phrase; no extra secret is required",
    )
    c.set_defaults(func=cmd_thunder_release)


def register_task_commands(sub) -> None:
    s = sub.add_parser(
        "claim",
        help="claim by --task jsonl PK; WAIT_PROMOTION/WAIT_REVIEW/WAIT_XCHECK need --task; math/xcheck forbid lane lottery",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--lane", default=None)
    s.add_argument("--task", default=None)
    s.add_argument("--run-id", dest="run_id", default=None)
    s.add_argument("--agent", default=None)
    s.add_argument(
        "--owner-role",
        dest="owner_role",
        choices=["MAIN_INLINE", "CHILD_WORKER"],
        default="",
        help="Main-side ownership projection; derived from EXECUTION_MODE when omitted",
    )
    s.set_defaults(func=cmd_claim)

    s = sub.add_parser("start", help="CLAIMED → RUNNING")
    s.add_argument("--actor", default=None)
    s.add_argument("task_id")
    s.add_argument("--run-id", dest="run_id", default=None)
    s.set_defaults(func=cmd_start)

    s = sub.add_parser("heartbeat-ingest", help="Main consumes one authentic Worker liveness message")
    s.add_argument("--actor", default=None)
    s.add_argument("--submission", required=True, help="exact immutable Worker message reference")
    s.add_argument("--lease-token", required=True, help="original private claim credential; never capture or log")
    s.set_defaults(func=cmd_heartbeat_ingest)

    s = sub.add_parser("show")
    s.add_argument("task_id")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("finish")
    s.add_argument("--actor", default=None)
    s.add_argument("task_id")
    s.add_argument("--run-id", dest="run_id", default=None)
    s.set_defaults(func=cmd_finish)

    s = sub.add_parser("block")
    s.add_argument("--actor", default=None)
    s.add_argument("task_id")
    s.add_argument("--reason", required=True)
    s.set_defaults(func=cmd_block)

    s = sub.add_parser("release")
    s.add_argument("--actor", default=None)
    s.add_argument("task_id")
    s.add_argument("--run-id", dest="run_id", default=None)
    s.set_defaults(func=cmd_release)

    s = sub.add_parser("status", help="read-only runtime snapshot; maintenance is explicit")
    s.add_argument("--actor", default=None)
    s.add_argument("--sweep-stale", action="store_true",
                   help="explicitly reclaim stale runs/leases (mutates runtime state)")
    s.set_defaults(func=cmd_status)


def register_transaction_commands(sub) -> None:
    s = sub.add_parser(
        "transaction",
        help="main-only atomic/idempotent transaction journal for worker handoffs",
    )
    s.add_argument("--actor", default=None, help="main (default) or worker; workers are refused")
    tx = s.add_subparsers(dest="transaction_action", required=True)
    t = tx.add_parser("create")
    t.add_argument("--transaction-id", dest="transaction_id", default=None)
    t.add_argument("--task-id", dest="task_id", required=True)
    t.add_argument("--handoff", default="")
    t.add_argument("--expected-writes", default="[]")
    t.add_argument("--preconditions", default="[]")
    t.add_argument("--postconditions", default="[]")
    payload = t.add_mutually_exclusive_group()
    payload.add_argument("--operations", default="[]", help="JSON list of named main-coordinator operations")
    payload.add_argument("--operations-file", default="", help="Root-relative UTF-8 JSON list under work/; avoids shell length limits")
    t.add_argument("--note", default="")
    t.add_argument("--for-validate-apply", action="store_true",
                   help="prepare a bound L4 envelope; validate-apply checks full math before publication")
    t.set_defaults(func=cmd_transaction)
    for action in ("validate", "apply", "validate-apply", "receipt"):
        t = tx.add_parser(action)
        t.add_argument("--transaction-id", dest="transaction_id", required=True)
        if action == "validate-apply":
            t.add_argument("--performance-profile", default="", help="Exact authorized current measurement output")
        t.set_defaults(func=cmd_transaction)
    t = tx.add_parser("rollback")
    t.add_argument("--transaction-id", dest="transaction_id", required=True)
    t.add_argument("--reason", default="main rollback")
    t.set_defaults(func=cmd_transaction)


def register_runtime_policy_commands(sub) -> None:
    s = sub.add_parser("print-policy", help="print toml policy numbers (no sqlite); TARGET/BAND telemetry-only")
    s.set_defaults(func=cmd_print_policy)

    s = sub.add_parser(
        "harness",
        help=(
            "read tree-wide H, or persist it (root-only) into sqlite meta + HARNESS_LIVE. "
            "Leaves must not write global H. Not TRACKED_TASK_RUNS. "
            "harness --root is persist authorization; it is not coord.py --root PATH."
        ),
    )
    s.add_argument(
        "--count",
        type=int,
        default=None,
        help="tree-wide live Cursor children (root excluded). Writes only if authorized.",
    )
    s.add_argument(
        "--runtime-cap",
        dest="runtime_cap",
        type=int,
        default=None,
        help="root-observed runtime worker capacity; persisted as telemetry, never guessed",
    )
    s.add_argument(
        "--root",
        dest="harness_role_root",
        action="store_true",
        default=False,
        help="authorize persist of tree-wide H (root coordinator). Not the repo path.",
    )
    s.add_argument(
        "--report-local",
        dest="report_local",
        action="store_true",
        default=False,
        help="read current H from env/sqlite; never write.",
    )
    s.add_argument(
        "--note",
        default="",
        help="optional HARNESS_LIVE event note (root persist only)",
    )
    s.add_argument("--agent", default="root")
    s.set_defaults(func=cmd_harness)

    s = sub.add_parser("recover")
    s.add_argument("--actor", default=None)
    s.add_argument("--requeue", action="store_true", help="STALE → READY (not FROZEN)")
    s.set_defaults(func=cmd_recover)


def register_projection_runtime_commands(sub) -> None:
    s = sub.add_parser(
        "snapshot",
        help="rebuild Markdown projections from sqlite+objects+theorems (no lake)",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--stdout", action="store_true", help="print STATUS block; do not write files")
    s.add_argument("--status", default=None, help="STATUS.md path")
    s.add_argument("--core-generated", dest="core_generated", default=None)
    s.add_argument("--objects", default=None, help="objects.jsonl path")
    s.add_argument("--theorems", default=None, help="theorems.jsonl path")
    s.add_argument("--coverage", default=None, help="COVERAGE.md path")
    s.add_argument("--theorem-registry", dest="theorem_registry", default=None)
    s.add_argument("--dependency-graph", dest="dependency_graph", default=None)
    s.add_argument("--dispatch-board", dest="dispatch_board", default=None)
    s.add_argument("--frontier", dest="frontier", default=None, help="PROOF_FRONTIER.md path")
    s.set_defaults(func=cmd_snapshot)

    s = sub.add_parser(
        "projection-refresh",
        help="debounced auto-snapshot waiter (internal; sqlite remains truth)",
    )
    s.add_argument("--delay", type=float, default=0.0, help="sleep seconds before refresh")
    s.set_defaults(func=cmd_projection_refresh)

    s = sub.add_parser("event", help="append a coordinator event (PROGRESS / BREAKTHROUGH / OBJECT_UPSERT / …)")
    s.add_argument("--actor", default=None)
    s.add_argument("--type", dest="event_type", required=True)
    s.add_argument("--task", dest="task_id", default="")
    s.add_argument("--run-id", dest="run_id", default="")
    s.add_argument("--build-id", dest="build_id", default="")
    s.add_argument("--agent", default="")
    s.add_argument("--object-id", dest="object_id", default="")
    s.add_argument("--payload", default="{}", help="JSON object string")
    s.set_defaults(func=cmd_event)

    s = sub.add_parser("watch", help="subscribe a run/task to a watch tag")
    s.add_argument("--actor", default=None)
    s.add_argument("--tag", required=True)
    s.add_argument("--task", dest="task_id", default="")
    s.add_argument("--run-id", dest="run_id", default="")
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("inbox", help="list new watched events since last ack")
    s.add_argument("--actor", default=None)
    s.add_argument("--run", dest="run_id", default="")
    s.add_argument("--task", dest="task_id", default="")
    s.add_argument("--ack", action="store_true", help="mark listed rows acked")
    s.set_defaults(func=cmd_inbox)

    s = sub.add_parser(
        "spawn-alloc",
        help="ALLOCATE SLOT then spawn: claims a lease and prints SLOT_ID/HOLDER. Required before Task().",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--slot-id", dest="slot_id", default=None)
    s.add_argument("--holder", default="")
    s.add_argument("--task", default="")
    s.add_argument("--note", default="")
    s.add_argument("--use-reserve", action="store_true")
    s.set_defaults(func=cmd_spawn_alloc)

    s = sub.add_parser(
        "spawn-ack",
        help="M06: host ACK/REJECT a spawn outbox row (--outbox-id, --ok/--no-ok, --host-actor-id)",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--outbox-id", dest="outbox_id", required=True)
    s.add_argument("--host-actor-id", dest="host_actor_id", default="")
    s.add_argument("--no-ok", dest="ok", action="store_false", default=True)
    s.add_argument("--error", default="")
    s.set_defaults(func=cmd_spawn_ack)

    s = sub.add_parser(
        "spawn-release",
        help="RELEASE SLOT on child complete (--slot-id / --holder)",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--slot-id", dest="slot_id", default="")
    s.add_argument("--holder", default="")
    s.add_argument("--count", type=int, default=None, help="fresh H after release (default previous H-1)")
    s.set_defaults(func=cmd_spawn_release)

    s = sub.add_parser(
        "spawn-outbox-reconcile",
        help="FPG-017: reconcile dangling PENDING spawn outbox entries to CANCELLED or STALE",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_spawn_outbox_reconcile)

    s = sub.add_parser(
        "refill",
        help="CHILD COMPLETE pump: reconcile H, drop ghost HARNESS-REC slots, emit REFILL_N",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--count", type=int, default=None, help="current live Cursor children (root excluded)")
    s.add_argument("--agent", default="root")
    s.set_defaults(func=cmd_refill)


def register_diagnostic_commands(sub) -> None:
    s = sub.add_parser("tick", help="sample RAM, update sqlite memory label and Lake hysteresis")
    s.set_defaults(func=cmd_tick)

    s = sub.add_parser("doctor", help="check OS invariants (slots, lake, DAG, drift)")
    s.add_argument("--actor", default=None)
    s.add_argument("--theorems", default=None, help="theorems.jsonl path (tests may pass a synthetic file)")
    s.add_argument("--objects", default=None, help="objects.jsonl path (tests may pass a synthetic file)")
    s.add_argument("--skip-scan", action="store_true", help="skip FinitePGroups sorry/Prop:=False/work-import scan")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("promote", help="read a historical gate record; promotion is retired and this query does not certify")
    s.add_argument("--actor", default=None)
    s.add_argument("--object-id", dest="object_id", required=True)
    s.add_argument("--payload", default="{}", help="Historical compatibility payload; ignored without changing gate records")
    s.set_defaults(func=cmd_promote)

    s = sub.add_parser("compact", help="cluster findings.jsonl by novelty_key / duplicate_of")
    s.add_argument("--actor", default=None)
    s.add_argument("--findings", default=None)
    s.set_defaults(func=cmd_compact)


def _cmd_science_native_register(args):
    science_registration_api = _static_full_build_guard_r12.science_registration_api
    return science_registration_api().cmd_register(args)


def register_science_native_command(sub):
    s = sub.add_parser("science-native-register",
        help="verify/register a committed R128 B2 leaf's paid two/three-parent subject; no build")
    s.add_argument("--actor", default=None)
    s.add_argument("--task", dest="task_id", required=True)
    s.add_argument("--run-id", default="")
    s.add_argument("--b1", required=True)
    s.add_argument("--parent-build", dest="parent_builds", action="append", required=True)
    s.add_argument("--inputs-only", action="store_true",
                   help="read-only card/paid-input inspection; grants no registration authority")
    s.add_argument("--apply", action="store_true", help="Main-only append of the fully checked registration")
    s.set_defaults(func=_cmd_science_native_register)


def register_build_inbox_command(sub) -> None:
    s = sub.add_parser("build-inbox", help="Main-only bounded request ingestion or archival; never executes builds")
    s.add_argument("--actor", default=None)
    action = s.add_mutually_exclusive_group(required=True)
    action.add_argument("--archive-consumed", action="store_true", help="archive already-ingested requests without changing the ledger")
    action.add_argument("--ingest-only", action="store_true", help="consume pending requests without draining the build queue")
    s.add_argument("--limit", type=int, default=8)
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_build_inbox)


def _register_build_request_command(sub):
    s = sub.add_parser("build-request", help="Main-only structured BUILD_REQUEST")
    s.add_argument("--actor", default=None)
    s.add_argument(
        "--build-kind", dest="build_kind", required=True,
        choices=["LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK", "BASIS_REPLAY", "LEAN_FRESH_ARTIFACT", "LAKE_FRESH_BASELINE", "LAKE_GENERATION_RECOVERY"],
    )
    s.add_argument("--task", default="")
    s.add_argument("--run-id", dest="run_id", default="")
    s.add_argument("--target", default="", help="fixed R7_FAILED_TREE_2094DA65_RECOVERY_V1 or R9_FAILED_TREE_2094DA65_RECOVERY_V1 for LAKE_GENERATION_RECOVERY; fixed R7_CURRENT_TREE_653_V1 for LAKE_FRESH_BASELINE; asset_id for BASIS_REPLAY; empty only for LAKE_PROJECT_CHECK")
    s.add_argument("--request-id", dest="request_id", default="")
    s.add_argument("--force-revalidate", action="store_true",
                   help="Main-only fresh build for this request; bypass eligible previous success")
    s.add_argument(
        "--trigger",
        choices=["UNIT_BATCH", "MERGE_BATCH", "MODE_CHECKPOINT", "RELEASE_PACKAGE", "REGRESSION_SUSPECT"],
        default="",
        help="required allowlisted trigger for Main B3 project/fresh-tree builds",
    )
    s.add_argument(
        "--checkpoint-ref",
        dest="checkpoint_ref",
        default="",
        help="immutable natural-unit/checkpoint reference for B3 admission",
    )
    s.set_defaults(func=cmd_build_request)


def _register_build_history_commands(sub):
    history = sub.add_parser("build-history", help="query immutable build history or plan explicit revalidation")
    history_sub = history.add_subparsers(dest="history_action", required=True)

    s = history_sub.add_parser("get")
    s.add_argument("build_id")
    s.set_defaults(func=cmd_build_history_get)

    s = history_sub.add_parser("search")
    s.add_argument("--scope", choices=["active", "historical", "all"], default="all")
    s.add_argument("--task-id", dest="task_id", default="")
    s.add_argument("--run-id", dest="run_id", default="")
    s.add_argument("--state", default="")
    s.add_argument("--fingerprint", default="")
    s.add_argument("--from", dest="from_time", default="")
    s.add_argument("--to", dest="to_time", default="")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(func=cmd_build_history_search)

    s = history_sub.add_parser("stats")
    s.set_defaults(func=cmd_build_history_stats)

    s = history_sub.add_parser("lineage")
    s.add_argument("build_id")
    s.set_defaults(func=cmd_build_history_lineage)

    for action, handler in (
        ("revalidate-plan", cmd_build_history_revalidate_plan),
        ("revalidate", cmd_build_history_revalidate),
    ):
        s = history_sub.add_parser(action)
        s.add_argument("build_id")
        s.add_argument(
            "--build-kind", dest="build_kind", required=True,
            choices=["LEAN_FILE", "LAKE_MODULE", "LAKE_PROJECT_CHECK"],
        )
        s.add_argument("--target", default="", help="empty only for LAKE_PROJECT_CHECK")
        if action == "revalidate":
            s.add_argument("--actor", default=None)
            s.add_argument("--task-id", dest="task_id", required=True)
            s.add_argument("--reason", required=True)
            s.add_argument("--confirm-id", dest="confirm_id", required=True)
        s.set_defaults(func=handler)


def register_build_commands(sub) -> None:
    register_build_inbox_command(sub)
    register_science_native_command(sub)
    register_certification_command(sub)
    s = sub.add_parser("build-queue", help="list pending lake jobs or explicitly cancel one never-started request")
    s.add_argument("--actor", default=None)
    s.add_argument("--cancel-unstarted", dest="cancel_unstarted", default="", help="Main-only exact build ID; never starts or kills a process")
    s.add_argument("--expected-build-sha256", dest="expected_build_sha256", default="", help="exact whole-row CAS from current build-queue output")
    s.add_argument("--cancel-reason", dest="cancel_reason", default="", help="required reason for explicit unstarted cancellation")
    s.set_defaults(func=cmd_build_queue)

    _register_build_request_command(sub)

    _register_build_history_commands(sub)

    s = sub.add_parser(
        "build-drain",
        help="run standalone owned B1/B2 jobs with --wait; --dry-run is admission-only",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--dry-run", action="store_true", help="admission view only; never mark RUNNING or exec")
    s.add_argument(
        "--reap-only",
        action="store_true",
        help="reconcile existing RUNNING jobs only; never admit or start queued work",
    )
    s.add_argument(
        "--wait",
        action="store_true",
        help="required for native execution; --dry-run and --reap-only start no process",
    )
    s.add_argument("--limit", type=int, default=8)
    s.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_BUILD_TIMEOUT_S,
        help="compatibility duration value; resource-only policy has no wall-clock cutoff",
    )
    s.add_argument("--paid-batch-build-id", action="append", default=[],
                   help="retired legacy native batch selector; refused before admission")
    s.add_argument("--observation-build-id", default=None,
                   help="retired V1 process observer selector; typed mathematical OBSERVE uses a B1 request")
    s.add_argument("--observation-spec-sha256", default=None,
                   help="exact SHA256 of that build ID fixed observation specification")
    s.add_argument("--owned-job-fault-spec", default=None,
                   help="exact signed post-GO engineering B1 fault specification")
    s.add_argument("--owned-job-fault-sha256", default=None,
                   help="exact full SHA256 of the signed engineering fault specification")
    s.add_argument("--owned-job-cold-observer", action="store_true",
                   help="foreground query/wait observer for this exact Main-loss case")
    s.add_argument("--owned-job-fault-recover", action="store_true",
                   help="Main failure-only recovery of this exact original Main-loss build")
    s.add_argument("--owned-preack-revocation-spec", default=None,
                   help="Main exact engineering B1 selection; suspended leaf may never receive GO")
    s.add_argument("--owned-preack-revocation-sha256", default=None,
                   help="exact SHA256 of the selected engineering pre-ACK revocation specification")
    s.set_defaults(func=cmd_build_drain, dry_run=False)

    s = sub.add_parser(
        "build-recover-incomplete-resource",
        help="Main exact-authorized failure-only ordinary B2 recovery; original terminal evidence stays unqualified",
    )
    s.add_argument("--actor", default=None)
    s.add_argument("--request", required=True)
    s.add_argument("--authorization-event", type=int, required=True)
    s.set_defaults(func=cmd_recover_incomplete_ordinary_resources)

    s = sub.add_parser("build-recover-native-supervisor-r131",
                       help="Main exact-authorized failure-only settlement of the sealed R131 supervisor")
    s.add_argument("--actor", default=None)
    s.add_argument("--request", required=True)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    s.add_argument("--preparation-event", type=int)
    def recover_supervisor_r131(args):
        cmd_recover_native_supervisor = _static_native_supervisor_failure_recovery_r131.cmd_recover_native_supervisor
        return cmd_recover_native_supervisor(args)
    s.set_defaults(func=recover_supervisor_r131)

    s = sub.add_parser("build-recover-prejob-refusal-r152",
                       help="Main exact-incident failure-only V3 pre-Job refusal settlement")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    s.set_defaults(func=_static_prejob_refusal_recovery_r152.cmd_recover_prejob_refusal)

    s = sub.add_parser('build-recover-prejob-large-r152',
                       help='Exact Large pre-Job failure settlement')
    s.add_argument('--actor', default=None)
    s.add_argument('--phase', choices=['inspect', 'prepare', 'settle'], required=True)
    s.add_argument('--seal-sha256')
    s.add_argument('--authorization-event', type=int)
    s.set_defaults(func=_static_prejob_refusal_large_r152.cmd_recover_prejob_refusal)

    s = sub.add_parser("build-recover-prejob-carrier-v3-r152",
                       help="Exact CarrierV3 B2 pre-Job resource failure settlement")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    s.set_defaults(func=_static_prejob_refusal_carrier_v3_r152.cmd_recover_prejob_refusal)

    s = sub.add_parser("build-recover-prejob-carrier-v3-02-r152",
                       help="Exact second CarrierV3 B2 pre-Job resource failure settlement")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    s.set_defaults(func=_static_prejob_refusal_carrier_v3_02_r152.cmd_recover_prejob_refusal)

    s = sub.add_parser("build-recover-coefficient-resource-r131",
                       help="Main exact-sealed Coefficient resource failure accounting and original-inode retirement")
    s.add_argument("--actor", default=None)
    s.add_argument("--request", required=True)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    s.add_argument("--preparation-event", type=int)
    def recover_coefficient_r131(args):
        cmd_recover_coefficient_resources = _static_coefficient_resource_failure_recovery_r131.cmd_recover_coefficient_resources
        return cmd_recover_coefficient_resources(args)
    s.set_defaults(func=recover_coefficient_r131)

    s = sub.add_parser("build-reconcile-post-boot-failure",
                       help="Main generic failure-only reconciliation after a verified full kernel epoch change")
    s.add_argument("--actor", default=None)
    s.add_argument("--request", required=True)
    s.add_argument("--phase", choices=["inspect", "prepare", "settle"], required=True)
    s.add_argument("--repair-task", required=True)
    s.add_argument("--repair-run", required=True)
    s.add_argument("--admission-transaction-id", required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--preparation-event", type=int)
    def reconcile_post_boot_failure(args):
        cmd_reconcile_post_boot = _static_post_boot_failure_recovery.cmd_reconcile_post_boot
        return cmd_reconcile_post_boot(args)
    s.set_defaults(func=reconcile_post_boot_failure)

    s = sub.add_parser("build-recover-native-prelaunch", help="Main settlement of the sealed prelaunch failure")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", choices=["inspect","prepare","settle"], required=True)
    s.add_argument("--seal-sha256")
    s.add_argument("--authorization-event", type=int)
    def recover_prelaunch(args):
        cmd_recover_prelaunch = _static_prelaunch_native_recovery_r12.cmd_recover_prelaunch
        return cmd_recover_prelaunch(args)
    s.set_defaults(func=recover_prelaunch)

    s = sub.add_parser("build-receive-refused-native",
                       help="Main receipt for the identified previously refused staged original artifact")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", choices=["inspect","prepare","publish"], required=True)
    s.add_argument("--build",required=True)
    s.add_argument("--authorization-event",type=int)
    def receive_refused_native(args):
        cmd_receive = _static_native_recovery_commands.cmd_receive
        return cmd_receive(args)
    s.set_defaults(func=receive_refused_native)

    s = sub.add_parser("build-adopt-completed-native",
                       help="Main adoption of an already completed, originally authorized scoped native output")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", required=True, choices=["inspect","prepare","settle"])
    s.add_argument("--build", required=True)
    s.add_argument("--authorization-event", type=int)
    def adopt_completed_native(args):
        cmd_adopt_completed_native = _static_native_recovery_commands.cmd_adopt_completed_native
        return cmd_adopt_completed_native(args)
    s.set_defaults(func=adopt_completed_native)

    s = sub.add_parser("build-recover-swept-ordinary",
                       help="R12 original-receipt-only recovery of the swept ordinary consumer")
    s.add_argument("--actor", default=None)
    s.add_argument("--phase", required=True, choices=["inspect", "prepare", "settle"])
    s.add_argument("--authorization-event", type=int)
    cmd_recover_swept_ordinary = _static_ordinary_controller_loss_recovery.cmd_recover_swept_ordinary
    s.set_defaults(func=cmd_recover_swept_ordinary)



def _cmd_certify_leaf_source_scope(args):
    parent_fields = [getattr(args, field, "") for field in
                     ("parent_asset_id", "parent_module", "parent_transaction_id")]
    if any(parent_fields) and args.phase not in {"prepare-parent-leaf", "prepare-parent-delta"}:
        emit_err("CERTIFY_LEAF_REFUSED=PARENT_COMPOSITION_PHASE")
        return 1
    if args.phase == "prepare-parent-leaf" and not all(parent_fields):
        emit_err("CERTIFY_LEAF_REFUSED=EXACT_PARENT_COMPOSITION_IDENTITY_REQUIRED")
        return 1
    if args.phase == "prepare-parent-delta" and (
            not parent_fields[0] or not parent_fields[2] or parent_fields[1]):
        emit_err("CERTIFY_LEAF_REFUSED=EXACT_PARENT_DELTA_IDENTITY_REQUIRED")
        return 1
    if (getattr(args, "root_observer_package", "") or getattr(args, "root_observer_build_id", "")) and args.phase != "prepare-ancestor-discover":
        emit_err("CERTIFY_LEAF_REFUSED=ANCESTOR_ROOT_OBSERVER_PHASE")
        return 1
    if getattr(args, "publication_mode", "") and args.phase != "prepare-leaf":
        emit_err("CERTIFY_LEAF_REFUSED=PUBLICATION_MODE_PHASE")
        return 1
    if getattr(args, "prior_source_snapshot", "") and args.phase != "prepare-leaf":
        emit_err("CERTIFY_LEAF_REFUSED=PRIOR_SOURCE_SNAPSHOT_PHASE")
        return 1
    if getattr(args, "producer_snapshot", "") and args.phase not in {"prepare-observe", "prepare-ancestor-discover", "prepare-parent-delta", "qualify-negative-stale-olean"}:
        emit_err("CERTIFY_LEAF_REFUSED=PRODUCER_SNAPSHOT_PHASE")
        return 1
    return cmd_certify_leaf(args)


def register_certification_command(sub) -> None:
    s = sub.add_parser("certify-leaf", help="Main shared single-leaf preparation and original native header qualification")
    s.add_argument("phase", choices=["prepare-header", "qualify-header", "prepare-leaf", "prepare-parent-leaf", "prepare-observe", "qualify-observe",
                                    "prepare-negative", "qualify-negative", "mutate-negative-source", "qualify-negative-hash",
                                    "qualify-negative-stale-olean", "prepare-negative-review", "settle-negative-review",
                                    "prepare-ancestor-discover", "qualify-ancestor-discover",
                                    "prepare-ancestor-replay", "qualify-ancestor-replay",
                                    "prepare-parent-delta", "qualify-parent-delta"])
    s.add_argument("--actor", default=None)
    s.add_argument("--task", dest="task_id", default="")
    s.add_argument("--module", default="")
    s.add_argument("--setup", dest="setup_paths", action="append", default=[])
    s.add_argument("--basis-snapshot", default="", help="reuse a frozen data selection; native SHA verification is still mandatory")
    s.add_argument("--reader-toolchain-snapshot", default="", help="reuse a pinned reader inventory; grants no native or mathematical acceptance")
    s.add_argument("--ancestor-limits", default="", help="prepare-ancestor-discover: explicit original eight query budgets, bound in the immutable query")
    s.add_argument("--root-observer-package", default="", help="prepare-ancestor-discover: revalidate a real companion observation and bind its exact exported roots; no caller root JSON")
    s.add_argument("--root-observer-build-id", default="", help="prepare-ancestor-discover: actual successful observer build for --root-observer-package")
    s.add_argument("--producer-snapshot", default="", help="prepare-observe / prepare-ancestor-discover / qualify-negative-stale-olean: reauthenticate a frozen Main producer against actual ledger, publication and bound evidence; grants no mathematical acceptance")
    s.add_argument("--prior-source-snapshot", default="", help="prepare-leaf only: exact old source snapshot; identical raw header; native currentness requires the independent native guards")
    s.add_argument("--publication-mode", default="", choices=["FRESH_RECOMPILE_MATCH_EXISTING_BYTES"],
                   help="prepare-leaf only: pin existing canonical bytes, require fresh native stage and exact comparison without replacing old files")
    s.add_argument("--package", dest="package_path", default="")
    s.add_argument("--build-id", default="")
    s.add_argument("--request-id", default="")
    s.add_argument("--negative-purpose", choices=["COLLECT", "HASH_MISMATCH"], default="COLLECT")
    s.add_argument("--review-request", default="", help="prepare-negative-review: bounded actual authors and stale-evidence references")
    s.add_argument("--review-contract", default="", help="settle-negative-review: Main-prepared, officially admitted fixed-negative contract")
    s.add_argument("--review-report", default="", help="settle-negative-review: actual independent report from its real Worker window")
    s.add_argument("--main-review", default="", help="settle-negative-review: substantive Main review and committed Worker handoff")
    s.add_argument("--basis-event", type=int, default=0)
    s.add_argument("--basis-event-sha256", default="")
    s.add_argument("--parent-asset-id", default="", help="prepare-parent-leaf: exact registered accepted parent")
    s.add_argument("--parent-module", default="", help="prepare-parent-leaf: source-bound published parent module")
    s.add_argument("--parent-acceptance-transaction", dest="parent_transaction_id", default="",
                   help="prepare-parent-leaf: real committed ACCEPT_BASE_ASSET transaction")
    s.add_argument("--asset-id", default="")
    s.add_argument("--fqn", dest="fqns", action="append", default=[])
    s.add_argument("--statement", dest="statement_path", default="")
    s.add_argument("--source-grade", choices=["SOURCE_THEOREM", "FINAL_UNIVERSAL", "HIGH_RISK_STRUCTURE", "TECHNICAL_HELPER"], default="")
    s.add_argument("--proof-route", dest="route_ids", action="append", default=[])
    s.set_defaults(func=_cmd_certify_leaf_source_scope)


def register_planning_commands(sub) -> None:
    s = sub.add_parser("build-neg-cache-reclassify", help="Main exact-CAS historical OOM cache repair; raw evidence unchanged")
    s.add_argument("--request", required=True)
    s.add_argument("--authorization-event", type=int, required=True)
    s.set_defaults(func=cmd_reclassify_oom)

    s = sub.add_parser("arch2-incremental-acceptance", help="Main exact current bounded ancestor/asset ARCH2 acceptance")
    s.add_argument("--request", required=True)
    s.add_argument("--authorization-event", type=int, required=True)
    s.set_defaults(func=cmd_arch2_incremental)

    s = sub.add_parser("arch7-acceptance", help="Main actual ARCH2-7 engineering acceptance; Stage B P02 only")
    s.add_argument("--request", required=True)
    s.add_argument("--authorization-event", type=int, required=True)
    s.set_defaults(func=cmd_arch7_acceptance)

    s = sub.add_parser("arch2-acceptance", help="Main current-evidence ARCH2 decision; preserves unpaid scope")
    s.add_argument("--request", required=True)
    s.add_argument("--authorization-event", type=int, required=True)
    s.set_defaults(func=cmd_arch2_acceptance)

    s = sub.add_parser(
        "candidate-reaudit",
        help="emit/validate the per-candidate mathematical-semantics reaudit",
    )
    s.add_argument("--actor", default=None)
    s.set_defaults(func=cmd_candidate_reaudit)

    s = sub.add_parser("proof-route-registry", help="write/validate the canonical proof-route registry")
    s.add_argument("--actor", default=None)
    s.add_argument("registry_action", nargs="?", choices=["write", "validate"], default="write")
    s.set_defaults(func=cmd_proof_route_registry)

    s = sub.add_parser("build-plan", help="admission view of the build queue; does not mark RUNNING or exec")
    s.add_argument("--limit", type=int, default=8)
    s.set_defaults(func=cmd_build_drain, dry_run=True)

    s = sub.add_parser("direction", help="read/write campaign/CURRENT_DIRECTION.md (steering wheel; not the engine)")
    s.add_argument("--focus", default=None)
    s.add_argument("--intent", default=None)
    s.add_argument("--hint", default=None)
    s.add_argument("--boundary", default=None)
    s.add_argument("--auto", action="store_true", help="reset to AUTO (empty FOCUS)")
    s.set_defaults(func=cmd_direction)

    s = sub.add_parser("plan", help="expand CURRENT_DIRECTION into orthogonal work channels (no grids)")
    s.add_argument("--findings", default=None)
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser(
        "literature-gate",
        help="audit Literature Ledger and show READY tasks blocked before exploration",
    )
    s.set_defaults(func=cmd_literature_gate)

    s = sub.add_parser("refill-matrix", help="dry-run H×READY refill plan (no spawn)")
    s.set_defaults(func=cmd_refill_matrix)


def cmd_completion_check(args) -> int:
    import json
    CompletionStatus = _completion_check.CompletionStatus
    root = Path(args.root).resolve()
    scope = getattr(args, "scope", "active")
    fix = bool(getattr(args, "fix", False))
    if fix:
        selected = resolve_completion_scope(root, scope=scope)
        if selected == "thesis":
            result = _completion_check.run_completion_check(root=root, fix=True)
            res = dict(result, completion_scope="THESIS_FULL_LEANIZATION",
                       scope_claim_allowed=result.get("full_claim_allowed", False))
        else:
            res = run_scoped_completion(root=root, scope=selected, fix=True)
    else:
        res = run_scoped_completion(root=root, scope=scope, fix=False)
    if getattr(args, "human", False):
        print("=" * 65)
        print(f"COMPLETION GATE: {res['status']} SCOPE={res.get('completion_scope', 'THESIS_FULL_LEANIZATION')}")
        print("=" * 65)
        print(f"  Reason:                         {res['reason']}")
        print(f"  Total source nodes:             {res.get('total_source_nodes')}")
        print(f"  CERTIFIED/SOURCE_AUDIT_FULL:    {res.get('certified_count', res.get('source_audit_full_count'))} / {res.get('total_source_nodes')}")
        print(f"  SOURCE_PROOF_FULL:              {res.get('source_proof_full_count')}")
        print(f"  APPLICATION_DOMAIN_PROOF_FULL:  {res.get('application_domain_proof_full_count')}")
        print(f"  SOURCE_REFUTED_WITH_KERNEL_CE:  {res.get('refuted_count')}")
        print(f"  PARTIAL_PROOF / SLICE:          {res.get('partial_count')}")
        print(f"  EXTERNAL_BLOCK:                 {res.get('external_block_count')}")
        print(f"  OPEN / MAIN CLASSIFICATION:     {res.get('open_theorems_count')}")
        print(f"  Stall Signature:                {str(res.get('stall_signature', ''))[:16]}...")
        frontier = res.get("current_executable_frontier", [])
        if frontier:
            print("\n  Top Executable Frontier Items:")
            for item in frontier[:5]:
                print(f"    * [{item['status']}] {item['id']}: {item['suggested_action']}")
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["status"] in (CompletionStatus.COMPLETE.value, CompletionStatus.CONTINUE.value, CompletionStatus.BLOCKED_ONLY.value) else 1


def cmd_sync_docs(args) -> int:
    sync_docs = _completion_check.sync_docs
    root = Path(args.root).resolve()
    ok, log = sync_docs(root)
    print(log)
    return 0 if ok else 1


def cmd_reconcile(args) -> int:
    run_completion_check = _completion_check.run_completion_check
    CompletionStatus = _completion_check.CompletionStatus
    root = Path(args.root).resolve()
    fix = bool(getattr(args, "fix", False))
    res = run_completion_check(root=root, fix=fix)
    status = res.get("status")
    if status == CompletionStatus.INCONSISTENT.value:
        print(f"RECONCILE_FAILED: docs/registry inconsistent: {res.get('reason')}")
        return 1
    elif status == CompletionStatus.ERROR.value:
        print(f"RECONCILE_ERROR: {res.get('reason')}")
        return 1
    else:
        print(f"RECONCILE_OK: status={status}, open_theorems={res.get('open_theorems_count')}")
        return 0


def register_completion_commands(sub) -> None:
    s = sub.add_parser("completion-check", help="evaluate full-text Lean formalization completion gate")
    s.add_argument("--fix", action="store_true", help="auto-fix thesis doc and projection inconsistencies; program gate stays read-only")
    s.add_argument("--scope", default="active", choices=("active", "thesis", "program", "LIT-FOLLOWUP-v1"), help="active follows CURRENT_GOAL; thesis preserves the original gate")
    s.add_argument("--human", action="store_true", help="human-readable format")
    s.set_defaults(func=cmd_completion_check)

    s = sub.add_parser("sync-docs", help="synchronize all registry projections (COVERAGE, STATUS, human_check)")
    s.set_defaults(func=cmd_sync_docs)

    s = sub.add_parser("reconcile", help="audit and reconcile registry vs doc projections")
    s.add_argument("--fix", action="store_true", help="auto-fix discrepancies")
    s.set_defaults(func=cmd_reconcile)


def register_program_commands(sub) -> None:
    parser = sub.add_parser("program", help="versioned literature scope, task packets and Main admission")
    parser.add_argument("--actor", default=None)
    actions = parser.add_subparsers(dest="program_action", required=True)
    for name in ("check", "plan"):
        p = actions.add_parser(name)
        p.set_defaults(func=cmd_program)
    p = actions.add_parser("completion")
    p.set_defaults(func=cmd_program_completion)
    p = actions.add_parser("packet")
    p.add_argument("task_id")
    p.set_defaults(func=cmd_program)
    p = actions.add_parser("admit")
    p.add_argument("--task", action="append", default=[])
    p.add_argument("--apply", action="store_true", help="Main transaction only; otherwise proposals")
    p.add_argument("--owner-task", default="")
    p.set_defaults(func=cmd_program)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coord.py", description="Task / lease / Lean broker (no model spawn)"
    )
    parser.add_argument("--db", default=None, help="sqlite path (default .coord/state.sqlite)")
    parser.add_argument("--root", default=None, help="repo root")
    parser.add_argument("--jsonl", default=None, help="tasks.jsonl path")
    sub = parser.add_subparsers(dest="cmd", required=True)
    register_control_commands(sub)
    register_task_commands(sub)
    register_transaction_commands(sub)
    register_current_performance_command(sub)
    register_runtime_policy_commands(sub)
    register_projection_runtime_commands(sub)
    register_diagnostic_commands(sub)
    register_build_commands(sub)
    register_planning_commands(sub)
    register_completion_commands(sub)
    register_program_commands(sub)
    return parser

def resolve_paths(args: argparse.Namespace) -> argparse.Namespace:
    root = discover_root(args.root)
    args.root = str(root)
    args.db = str(Path(args.db).resolve() if args.db else default_db_path(root))
    args.jsonl = str(Path(args.jsonl).resolve() if args.jsonl else default_jsonl_path(root))
    return args

def passive_main_observation(args) -> bool:
    """Commands whose observation must not recover or finalize shared state."""
    cmd = str(getattr(args, "cmd", "") or "")
    return (
        (cmd == "build-drain" and bool(getattr(args, "owned_job_cold_observer", False)))
        or (cmd == "status" and not bool(getattr(args, "sweep_stale", False)))
        or (cmd == "build-inbox" and (bool(getattr(args, "dry_run", False))
                                     or bool(getattr(args, "archive_consumed", False))))
        or (cmd == "science-native-register" and not bool(getattr(args, "apply", False)))
        or (cmd == "certify-leaf" and getattr(args, "phase", "") in {
            "prepare-header", "prepare-leaf", "prepare-observe", "prepare-negative",
            "prepare-ancestor-discover", "prepare-ancestor-replay"})
        or (cmd == "stop-gate-control" and getattr(args, "stop_gate_action", "") == "status")
        or (cmd in {"build-receive-refused-native","build-recover-native-prelaunch","build-recover-native-supervisor-r131","build-recover-coefficient-resource-r131","build-reconcile-post-boot-failure"} and getattr(args,"phase","")=="inspect")
        or (cmd == "build-recover-prejob-carrier-v3-r152"
            and getattr(args, "phase", "") == "inspect")
        or (cmd == "build-recover-prejob-carrier-v3-02-r152"
            and getattr(args, "phase", "") == "inspect")
        or cmd in {"promote", "plan"}
        or (
            cmd == "build-history"
            and getattr(args, "history_action", "") in {
                "get", "search", "stats", "lineage", "revalidate-plan",
            }
        )
    )


def _require_native_composition(root):
    """Check the actual installed Main actors before recovery, dispatch or mutation.

    This is an installation check, not an authority token or callback registry.
    The broker still executes its original selection and no-GO barriers itself.
    """
    folder = Path(root).resolve() / "tools/coordinator"
    for name, module in (("builds", build_broker), ("worker_protocol", worker_requests),
                         ("stage_policy", active_stage_policy), ("build_task_scope", native_task_scope)):
        if (Path(module.__file__).resolve() != folder / (name + ".py")
                or module.__spec__ is None
                or Path(module.__spec__.origin).resolve() != folder / (name + ".py")):
            raise PolicyError("MAIN_NATIVE_COMPOSITION_MODULE_ORIGIN:" + name)
    scope = native_task_scope.science_build_scope
    if (active_stage_policy.science_build_scope is not scope
            or build_broker.r128_science_build_scope is not scope
            or worker_requests.task_scope_allows_build is not native_task_scope.task_scope_allows_build
            or build_broker.task_scope_allows_build is not native_task_scope.task_scope_allows_build
            or native_task_scope.task_scope_allows_build.__globals__.get("science_build_scope") is not scope):
        raise PolicyError("R128_EXACT_NATIVE_SCOPE_NOT_INSTALLED")
    if build_broker._OWNED_ENGINEERING_SPEC_SCHEMA != "OWNED_JOB_PREACK_REVOCATION_SPEC_V1":
        raise PolicyError("MAIN_NATIVE_ENGINEERING_SCHEMA_NOT_INSTALLED")
    for name in ("_owned_engineering_selection", "_owned_engineering_preack_barrier"):
        gate = getattr(build_broker, name, None)
        if (type(gate) is not FunctionType or gate.__globals__ is not vars(build_broker)
                or gate.__module__ != build_broker.__name__
                or Path(gate.__code__.co_filename).resolve() != folder / "builds.py"):
            raise PolicyError("MAIN_NATIVE_ENGINEERING_GATE_NOT_INSTALLED:" + name)



def register_current_performance_command(sub):
    command = sub.add_parser("performance-measure", help="Main-only original current L4 measurement")
    command.add_argument("--actor", default=None)
    command.add_argument("--authorization-event", type=int, required=True)
    command.add_argument("--request-file", required=True)
    command.add_argument("--request-sha256", required=True)
    command.set_defaults(func=cmd_current_performance_measure)


def _profile_current_transaction(args):
    root = Path(args.root).resolve()
    profile_path = str(args.performance_profile)
    _perf_records.need(args.func is cmd_transaction and args.transaction_action == "validate-apply",
                       "CURRENT_PROFILE_EXACT_HANDLER")
    profile = _profile_io._plain(root, profile_path, existing=False)
    folder = profile.parent.relative_to(root).as_posix()
    _perf_records.need(profile.name == "transaction.prof" and folder.startswith("work/session/")
                       and not profile.exists(), "CURRENT_PROFILE_PRIVATE_EXCLUSIVE_PATH")
    intent = _profile_io.exact_json(_profile_io.read_bytes(root, folder + "/intent.json"))
    specification = intent["specification"]
    _perf_records.need(specification["output"] == folder
                       and specification["transaction_id"] == args.transaction_id
                       and intent["producer"] == _perf_records.CURRENT_OBSERVATION_SCHEMA
                       and Path(sys.pycache_prefix).resolve() == profile.parent / "empty-cache"
                       and not (profile.parent / "empty-cache").exists(),
                       "CURRENT_PROFILE_ORIGINAL_COMMAND")
    vector = _profile_io.exact_json(_profile_io.read_bytes(root, folder + "/sources.json"))
    before = _current_child_provenance(root, vector)
    before_ref = _perf_records.current_observation_file(root, folder, "child-before.json", before)
    profiler = cProfile.Profile()
    result = None
    try:
        result = int(profiler.runcall(args.func, args) or 0)
        return result
    finally:
        profiler.create_stats()
        with profile.open("xb") as output:
            marshal.dump(profiler.stats, output)
        after = _current_child_provenance(root, vector)
        after_ref = _perf_records.current_observation_file(root, folder, "child-after.json", after)
        _perf_records.current_observation_file(root, folder, "child-result.json",
            {"schema": "R141_CURRENT_L4_HANDLER_RESULT_V1", "returncode": result,
             "before": before_ref, "after": after_ref, "same_provenance": before == after})
        _perf_records.need(before == after, "CURRENT_CHILD_CODE_CHANGED")


@program_snapshot_read
def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_stdio()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    resolve_paths(args)
    try:
        _require_native_composition(args.root)
    except (PolicyError, OSError, AttributeError, TypeError) as exc:
        emit_err(str(exc)); return 1
    # This file is the Main control-plane entrypoint.  Worker processes use
    # tools/coordinator/worker.py, whose parser never registers Main commands.
    args._control_plane = "main"
    cmd = str(getattr(args, "cmd", "") or "")
    if (cmd in {"build-receive-refused-native","build-recover-native-prelaunch","build-recover-native-supervisor-r131","build-recover-coefficient-resource-r131","build-reconcile-post-boot-failure"}
            or cmd == "build-recover-prejob-carrier-v3-r152"
            or cmd == "build-recover-prejob-carrier-v3-02-r152"):
        canonical_database = _static_late_native_publication_r12.canonical_database
        try:
            canonical_database(Path(args.root).resolve(),args.db)
        except (OSError,ValueError) as exc:
            emit_err(str(exc)); return 1
    managed_stop = cmd == "stop-gate-control"
    passive_observation = passive_main_observation(args)
    bounded_heartbeat = cmd == "heartbeat-ingest"
    pending_stop = pending_stop_gate(Path(args.root))
    if pending_stop and not managed_stop and not passive_observation and cmd != "print-policy":
        emit_err("STOP_GATE_CONTROL_PENDING=" + pending_stop + "; use stop-gate-control rollback")
        return 1
    pending_policy = pending_policy_update(Path(args.root))
    if pending_policy and cmd != "policy-update" and not passive_observation and cmd != "print-policy":
        emit_err("POLICY_UPDATE_PENDING=" + pending_policy + "; use policy-update recover")
        return 1
    try:
        # A passive observation must not recover transactions, finalize a mode
        # transition, or refresh generated files as an undocumented side effect.
        if Path(args.db).is_file() and not passive_observation and not managed_stop and not bounded_heartbeat:
            reconcile_transaction_recovery(Path(args.root), Path(args.db))
            recover_transition(Path(args.root), Path(args.db))
        rc = (_profile_current_transaction(args) if getattr(args, "performance_profile", "")
              else int(args.func(args) or 0))
        if Path(args.db).is_file() and not passive_observation and not managed_stop and not bounded_heartbeat:
            try:
                finalize_rc = maybe_finalize_transition(Path(args.root), Path(args.db))
            except ExecutionModeLockBusy:
                # The command already ran. Leave optional finalization to a
                # later caller without misreporting or replaying its result.
                emit_err("EXECUTION_MODE_FINALIZE=DEFERRED "
                         f"REASON=TRANSITION_LOCK_BUSY COMMAND_RC={rc}")
            else:
                if rc == 0 and finalize_rc != 0:
                    rc = finalize_rc
    except PolicyError as exc:
        emit_err(str(exc))
        return 1
    if cmd not in SKIP_AUTO_REFRESH_CMDS and cmd not in {"policy-update", "stop-gate-control", "heartbeat-ingest"} and not passive_observation:
        try:
            finalize_projection(Path(args.root), Path(args.db), Path(args.jsonl))
        except Exception as exc:
            emit_err(f"PROJECTION_REFRESH_WARN={exc}")
    return rc


def _current_child_provenance(root, vector):
    """Bind the real fresh-loader child and the actual transaction entry code."""
    _perf_records.check_current_source_vector(root, vector)
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        origin = getattr(module, "__file__", None)
        if not origin:
            continue
        path = Path(origin).resolve()
        if not path.is_relative_to(root / "tools") or path.suffix != ".py":
            continue
        rel = path.relative_to(root / "tools").as_posix()
        table = vector["code"] if rel.startswith("coordinator/") else vector["tools"]
        key = rel.removeprefix("coordinator/")
        _perf_records.need("/" not in key and key in table, "CURRENT_CHILD_UNDECLARED_SOURCE:" + rel)
        spec = getattr(module, "__spec__", None)
        if name == "__main__" and path == root / _perf_records.CURRENT_COORD / "coord.py":
            _perf_records.need(spec is None and Path(sys.argv[0]).resolve() == path
                 and isinstance(getattr(module, "__loader__", None), SourceFileLoader),
                 "CURRENT_CHILD_CANONICAL_MAIN")
        else:
            _perf_records.need(spec is not None and spec.origin and Path(spec.origin).resolve() == path
                 and isinstance(spec.loader, SourceFileLoader),
                 "CURRENT_CHILD_SOURCE_LOADER:" + name)
        raw, observed = _profile_sources.read_file(path, limit=2 * 1024**2, retain=True)
        _perf_records.need(observed["sha256"] == table[key], "CURRENT_CHILD_SOURCE_CHANGED:" + rel)
        loaded[name] = rel
    critical = {
        "transactions": ("cmd_transaction", "apply_transaction_operations", "_l4_verify_window"),
        "transaction_validation": ("_checked_acceptance_operation", "_validate_record_inputs"),
        "basis_portfolio": ("validated_acceptance_inputs", "_validate_acceptance_proposal"),
        "main_cli": ("_profile_current_transaction",),
    }
    codes = {}
    for name, names in critical.items():
        module = sys.modules.get(name)
        _perf_records.need(module is not None and loaded.get(name) == "coordinator/" + name + ".py",
             "CURRENT_CHILD_ENTRY_OWNER:" + name)
        path = root / _perf_records.CURRENT_COORD / (name + ".py")
        raw, _ = _profile_sources.read_file(path, limit=2 * 1024**2, retain=True)
        compiled = compile(raw, str(path), "exec", dont_inherit=True)
        expected = {c.co_name: c for c in compiled.co_consts if isinstance(c, CodeType)}
        for attribute in names:
            function = getattr(module, attribute, None)
            _perf_records.need(isinstance(function, FunctionType) and function.__globals__ is vars(module)
                 and function.__module__ == name and function.__code__ == expected.get(attribute),
                 "CURRENT_CHILD_LOADED_CODE:" + name + "." + attribute)
            codes[name + "." + attribute] = _perf_records.digest(marshal.dumps(function.__code__, 2))
    _perf_records.need(loaded and len(loaded) <= 512, "CURRENT_CHILD_SOURCE_COUNT")
    return {"schema": "R141_CURRENT_L4_CHILD_PROVENANCE_V1", "loaded": loaded, "code": codes}
