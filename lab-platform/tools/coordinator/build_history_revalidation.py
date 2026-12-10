#!/usr/bin/env python3
"""Main's explicit revalidation commands for non-executable historical builds.

The ledger reader never imports the build producer. This command layer validates
a fresh target and source fingerprint, then enqueues a new canonical request;
it neither executes the historical command nor rewrites task dependencies.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from build_history import HISTORICAL_RECORD_CLASS, _emit_json, _history_record, canonical_sha256
from builds import enqueue_build_job
from core import BUILD_COMMAND_TEMPLATE_VERSION, BUILD_POLICY_VERSION, CLAIM_FAIL, emit_err, require_main_actor
from store import begin_immediate, connect, connect_read_only, rollback
from build_intent_policy import (
    build_policy,
)
from build_records import (
    canonical_build_intent_key,
)
from build_request_protocol import (
    source_fingerprint_for_intent,
    validate_build_target,
)


def _revalidation_plan(conn: sqlite3.Connection, root: Path, args: Any) -> dict[str, Any]:
    old_id = str(args.build_id)
    old = _history_record(conn, old_id)
    if old is None:
        raise ValueError("HISTORICAL_BUILD_NOT_FOUND")
    kind = str(args.build_kind or "").strip().upper()
    target = str(args.target or "").strip()
    valid, reason, canonical_target, _path = validate_build_target(root, kind, target)
    if not valid:
        raise ValueError("REVALIDATION_TARGET_REFUSED:" + reason)
    policy = build_policy(kind, canonical_target)
    current_fingerprint = source_fingerprint_for_intent(root, kind, canonical_target)
    old_fingerprint = str(old.get("source_fingerprint") or old.get("content_fingerprint") or "")
    return {
        "schema_version": "BUILD_HISTORY_REVALIDATION_PLAN_V1",
        "historical_build_id": old_id,
        "historical_record_class": HISTORICAL_RECORD_CLASS,
        "historical_command_ignored": True,
        "build_kind": kind,
        "validated_target": canonical_target,
        "canonical_command": list(policy["command"]),
        "resource_class": policy["resource_class"],
        "old_fingerprint": old_fingerprint,
        "current_fingerprint": current_fingerprint,
        "fingerprint_changed": not old_fingerprint or old_fingerprint.lower() != current_fingerprint.lower(),
        "creates_new_build": True,
        "rewrites_task_dependencies": False,
        "executes_build": False,
    }


def cmd_build_history_revalidate_plan(args: Any) -> int:
    root = Path(args.root)
    conn = None
    try:
        conn = connect_read_only(Path(args.db))
        plan = _revalidation_plan(conn, root, args)
    except (OSError, sqlite3.Error, ValueError) as exc:
        emit_err(str(exc))
        return CLAIM_FAIL
    finally:
        if conn is not None:
            conn.close()
    _emit_json(plan)
    return 0


def cmd_build_history_revalidate(args: Any) -> int:
    if not require_main_actor(args, "build_history_revalidate"):
        return CLAIM_FAIL
    old_id = str(args.build_id)
    if str(args.confirm_id or "") != old_id:
        emit_err("HISTORICAL_REVALIDATION_CONFIRMATION_MISMATCH")
        return CLAIM_FAIL
    reason = str(args.reason or "").strip()
    if not reason:
        emit_err("HISTORICAL_REVALIDATION_REASON_REQUIRED")
        return CLAIM_FAIL
    root = Path(args.root)
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        plan = _revalidation_plan(conn, root, args)
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (str(args.task_id),)).fetchone()
        if task is None:
            raise ValueError("REVALIDATION_TASK_NOT_FOUND")
        if str(task["state"] or "") not in {"CLAIMED", "RUNNING"}:
            raise ValueError("REVALIDATION_TASK_NOT_ACTIVE")
        source_fp = str(plan["current_fingerprint"])
        request_id = "REVALIDATE-" + old_id
        request_sha = canonical_sha256({
            "historical_build_id": old_id,
            "task_id": str(args.task_id),
            "build_kind": plan["build_kind"],
            "validated_target": plan["validated_target"],
            "reason": reason,
        })
        job = enqueue_build_job(
            conn,
            root=root,
            cls=str(plan["resource_class"]),
            argv=list(plan["canonical_command"]),
            task_id=str(args.task_id),
            run_id=str(task["owner_run_id"] or ""),
            target=str(plan["validated_target"]),
            command_origin="MAIN_CANONICAL_BUILDER",
            build_kind=str(plan["build_kind"]),
            validated_target=str(plan["validated_target"]),
            command_template_version=BUILD_COMMAND_TEMPLATE_VERSION,
            source_request_id=request_id,
            source_request_sha256=request_sha,
            source_fingerprint=source_fp,
            provenance_status="MAIN_REVALIDATION_VALIDATED",
            resource_class=str(plan["resource_class"]),
            policy_version=BUILD_POLICY_VERSION,
            scheduling_policy=(
                "MAIN_EXCLUSIVE_FULL_PROJECT"
                if plan["build_kind"] == "LAKE_PROJECT_CHECK"
                else "MAIN_MODULE_CLUSTER_HEAVY"
                if plan["build_kind"] == "LAKE_MODULE"
                else "MAIN_LIGHT_VALIDATION"
            ),
            intent_key=canonical_build_intent_key(
                str(args.task_id), str(plan["build_kind"]),
                str(plan["validated_target"]), source_fp,
            ),
            historical_predecessor_id=old_id,
            revalidation_reason=reason,
            trigger_type=(
                "REGRESSION_SUSPECT"
                if str(plan["resource_class"]).upper() == "B3"
                else ""
            ),
            checkpoint_ref=(old_id if str(plan["resource_class"]).upper() == "B3" else ""),
        )
        conn.execute("COMMIT")
    except (sqlite3.Error, ValueError) as exc:
        rollback(conn)
        emit_err(str(exc))
        return CLAIM_FAIL
    finally:
        conn.close()
    _emit_json({**plan, "new_build_id": job["build_id"], "new_build_state": job["state"]})
    return 0
