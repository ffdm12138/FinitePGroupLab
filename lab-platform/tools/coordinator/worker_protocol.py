#!/usr/bin/env python3
"""Isolated Worker message plane.

This module owns exactly three lease-bound submissions. It imports only the
shared primitives, read-only SQLite observations, and lease validation needed to
accept those messages; it never loads the Main parser, build executor, release
FSM, readiness, or task-control domains.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence


sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_intent_policy
import build_request_queue as request_queue
from build_request_protocol import build_request_digest, build_request_inbox, build_request_receipt_path, build_request_schema_errors, read_build_request_file, source_fingerprint_for_intent, validate_build_target
import certification_scope as leaf_scope
import certification_task_contract as certification_tasks

from handoff_validate import validate_handoff_record
from build_task_scope import task_scope_allows_build
from core import Any, BUILD_REQUEST_ID_RE, BUILD_REQUEST_SCHEMA_VERSION, CLAIM_FAIL, ControlPlaneError, PolicyError, WORKER_BUILD_INTENT_KINDS, WORKER_REQUEST_KINDS, atomic_write_json, default_db_path, default_jsonl_path, discover_root, emit, emit_err, hashlib, hmac, json, now_iso, re, root_relative_path, safe_run_filename, text_sha256, uuid
from leases import (
    validate_worker_lease,
)
from policy import load_policy, policy_flag
from store import connect_read_only


WORKER_COMMANDS = frozenset({
    "heartbeat-submit",
    "handoff-submit",
    "build-intent-submit",
})


HEARTBEAT_SCHEMA = "WORKER_HEARTBEAT_SUBMISSION_V1"
HEARTBEAT_FIELDS = frozenset({
    "schema_version", "submission_id", "task_id", "run_id", "worker_id",
    "lease_id", "attempt_id", "fencing_generation", "created_at", "valid_until",
    "progress_watermark", "scope", "payload_hmac_sha256",
})
HEARTBEAT_ID_RE = re.compile(r"HB-[A-Za-z0-9_-]{1,96}\Z")


def heartbeat_submission_path(root: Path, submission_id: str) -> Path:
    if not HEARTBEAT_ID_RE.fullmatch(str(submission_id)):
        raise ValueError("HEARTBEAT_SUBMISSION_ID_INVALID")
    return Path(root) / "work" / "receipts" / (submission_id + ".submit.json")


def heartbeat_payload_bytes(payload: dict[str, Any]) -> bytes:
    """Canonical signed body; no self-reported validation bit is accepted."""
    return json.dumps({k: v for k, v in payload.items() if k != "payload_hmac_sha256"},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def heartbeat_payload_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(heartbeat_payload_bytes(payload)).hexdigest()


def heartbeat_authentication(payload: dict[str, Any], lease_token: str) -> str:
    return hmac.new(str(lease_token).encode("utf-8"),
                    HEARTBEAT_SCHEMA.encode("ascii") + b"\0" + heartbeat_payload_bytes(payload),
                    hashlib.sha256).hexdigest()


def validate_heartbeat_payload(payload: dict[str, Any], lease_token: str) -> None:
    if (not isinstance(payload, dict) or set(payload) != HEARTBEAT_FIELDS
            or payload.get("schema_version") != HEARTBEAT_SCHEMA
            or payload.get("scope") != "WORKER_LIVENESS_ONLY"):
        raise ValueError("HEARTBEAT_MESSAGE_SHAPE_INVALID")
    heartbeat_submission_path(Path("."), payload["submission_id"])
    for key in ("task_id", "run_id", "worker_id", "lease_id", "attempt_id"):
        value = payload[key]
        if (not isinstance(value, str) or not value or value != value.strip()
                or len(value) > 500 or any(ord(c) < 32 for c in value)):
            raise ValueError("HEARTBEAT_IDENTITY_INVALID:" + key)
    if type(payload["fencing_generation"]) is not int or payload["fencing_generation"] < 0:
        raise ValueError("HEARTBEAT_GENERATION_INVALID")
    watermark = payload["progress_watermark"]
    if (not isinstance(watermark, str) or len(watermark) > 1024
            or watermark != watermark.strip() or any(ord(c) < 32 for c in watermark)):
        raise ValueError("HEARTBEAT_WATERMARK_INVALID")
    for key in ("created_at", "valid_until"):
        if not isinstance(payload[key], str) or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", payload[key]):
            raise ValueError("HEARTBEAT_TIMESTAMP_INVALID:" + key)
    supplied = payload["payload_hmac_sha256"]
    if (not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied)
            or not lease_token or not hmac.compare_digest(supplied, heartbeat_authentication(payload, lease_token))):
        raise ValueError("HEARTBEAT_MESSAGE_AUTHENTICATION_FAILED")


def read_heartbeat_submission(root: Path, submission: str, lease_token: str) -> dict[str, Any]:
    """Read one exact immutable message, never scan the receipts history."""
    relative = str(submission)
    parts = relative.split("/")
    if (len(parts) != 3 or parts[:2] != ["work", "receipts"]
            or not parts[2].endswith(".submit.json") or "\\" in relative):
        raise ValueError("HEARTBEAT_SUBMISSION_PATH_INVALID")
    identifier = parts[2][:-len(".submit.json")]
    path = heartbeat_submission_path(Path(root), identifier)
    # Use the queue's existing bounded, identity-checked single snapshot;
    # a separate stat followed by its larger default reader would race.
    payload = request_queue._json_object(request_queue._read_bytes(path, 65536))
    validate_heartbeat_payload(payload, lease_token)
    if payload["submission_id"] != identifier:
        raise ValueError("HEARTBEAT_SUBMISSION_FILENAME_MISMATCH")
    return payload


def cmd_heartbeat(args: argparse.Namespace) -> int:
    """Submit authentic liveness evidence; only Main may consume and renew it."""
    names = ("task_id", "run_id", "worker_id", "lease_id", "lease_token")
    fields = {key: str(getattr(args, key, "") or "").strip() for key in names}
    if not all(fields.values()):
        emit("HEARTBEAT_REFUSED=LEASE_FIELDS_MISSING")
        return CLAIM_FAIL
    root = Path(args.root)
    if str(load_policy(root).get("EXECUTION_MODE", "SINGLE")).upper() != "THUNDER":
        emit("HEARTBEAT_REFUSED=SINGLE_CHILD_WORKERS_DISABLED")
        return CLAIM_FAIL
    conn = connect_read_only(Path(args.db))
    try:
        ok, reason, lease = validate_worker_lease(conn, **fields)
        if not ok:
            emit("HEARTBEAT_LEASE_INVALID=" + reason)
            return CLAIM_FAIL
        identifier = str(getattr(args, "submission_id", "") or "HB-" + uuid.uuid4().hex)
        path = heartbeat_submission_path(root, identifier)
        payload = {key: fields[key] for key in names if key != "lease_token"}
        payload.update(schema_version=HEARTBEAT_SCHEMA, submission_id=identifier,
                       attempt_id=str(lease["attempt_id"]), fencing_generation=int(lease["fencing_generation"]),
                       created_at=now_iso(), valid_until=str(lease["expires_at"]),
                       progress_watermark=str(getattr(args, "progress_watermark", "") or "").strip(),
                       scope="WORKER_LIVENESS_ONLY")
        if path.exists():
            previous = read_heartbeat_submission(root, path.relative_to(root).as_posix(), fields["lease_token"])
            for key in payload.keys() - {"created_at", "valid_until"}:
                if type(previous[key]) is not type(payload[key]) or previous[key] != payload[key]:
                    raise ValueError("HEARTBEAT_SUBMISSION_CONFLICT")
            payload = previous
        payload["payload_hmac_sha256"] = heartbeat_authentication(payload, fields["lease_token"])
        validate_heartbeat_payload(payload, fields["lease_token"])
        request_queue.immutable_write_json(path, payload)
        emit("HEARTBEAT_SUBMITTED=MAIN_CONSUMPTION_REQUIRED")
        emit("HEARTBEAT_SUBMISSION=" + path.relative_to(root).as_posix())
        emit("HEARTBEAT_PAYLOAD_SHA256=" + heartbeat_payload_sha256(payload))
        return 0
    except (OSError, ValueError, request_queue.QueueError) as exc:
        emit("HEARTBEAT_REFUSED=" + str(exc))
        return CLAIM_FAIL
    finally:
        conn.close()








def validate_worker_request_target(
    root: Path, request_kind: str, target: str, *, card=None, recipe=None
) -> tuple[bool, str, str, Optional[Path]]:
    """Validate a worker request, including the non-build project request."""
    kind = str(request_kind or "").strip().upper()
    if kind == "REQUEST_PROJECT_VALIDATION" or kind == "LAKE_PROJECT_CHECK":
        return False, build_intent_policy.refused(kind), "", None
    if kind in WORKER_BUILD_INTENT_KINDS:
        reason = leaf_scope.intent_reason(root, kind, str(target or "").strip(), card=card, recipe=recipe)
        if reason:
            return False, reason, "", None
    if kind not in WORKER_BUILD_INTENT_KINDS:
        if kind == "BASIS_REPLAY":
            return False, "WORKER_BASIS_REPLAY_FORBIDDEN", "", None
        return False, "WORKER_BUILD_KIND_FORBIDDEN", "", None
    return validate_build_target(root, kind, target)






def _persist_build_intent(root, conn, payload, lease_token):
    """Reserve immutable submission evidence before making an intent visible."""
    request_id = payload["request_id"]
    path = build_request_inbox(root) / (request_id + ".json")
    receipt = build_request_receipt_path(root, request_id, "submit")
    try:
        existing = {}
        try:
            request_queue.resolve_request_path(root, path)
        except FileNotFoundError:
            # An ingestion is canonical even during a crash between archival
            # publication and its locator. Never recreate a consumed identity.
            row = conn.execute(
                "SELECT 1 FROM build_request_ingestions WHERE request_id=?",
                (request_id,),
            ).fetchone()
            if row is not None:
                raise request_queue.QueueError("REQUEST_HISTORY_PENDING")
        else:
            existing, _old_id, errors = read_build_request_file(root, path)
            if errors:
                raise request_queue.QueueError("REQUEST_EXISTING_INVALID:" + ",".join(errors))
        prior = {}
        if receipt.exists():
            if receipt.resolve() != receipt.absolute():
                raise request_queue.QueueError("SUBMISSION_RECEIPT_ALIAS")
            prior = request_queue.read_json(receipt)
            if not isinstance(prior, dict):
                raise request_queue.QueueError("SUBMISSION_RECEIPT_INVALID")
        created = existing.get("created_at") or prior.get("request_created_at")
        if prior and not created:
            raise request_queue.QueueError("SUBMISSION_RECOVERY_TIMESTAMP_MISSING")
        payload["created_at"] = str(created or payload["created_at"])
        payload["request_sha256"] = build_request_digest(payload)
        errors = build_request_schema_errors(payload, root)
        if errors:
            raise request_queue.QueueError("REQUEST_SCHEMA_INVALID:" + ",".join(errors))
        if existing and existing.get("request_sha256") != payload["request_sha256"]:
            raise request_queue.QueueError("BUILD_REQUEST_MUTATED_AFTER_VALIDATION")
        expected = {
            key: payload[key] for key in
            ("request_id", "request_sha256", "task_id", "run_id", "worker_id", "lease_id")
        }
        expected["lease_token_sha256"] = text_sha256(lease_token)
        if prior and any(prior.get(key) != value for key, value in expected.items()):
            raise request_queue.QueueError("SUBMISSION_RECEIPT_BINDING_MISMATCH")
        if existing:
            if not prior:
                raise request_queue.QueueError("SUBMISSION_RECEIPT_MISSING")
            status = "ALREADY_SUBMITTED"
        else:
            submission = prior or dict(
                expected, schema_version="BUILD_REQUEST_SUBMISSION_V1",
                submitted_at=now_iso(), request_created_at=payload["created_at"],
                status="SUBMITTED", main_ingestion_required=True,
            )
            request_queue.immutable_write_json(receipt, submission)
            # Publishing the request last prevents Main from observing an
            # authenticated request without its submission reservation.
            created_file = request_queue.immutable_write_json(path, payload)
            status = "PASS" if created_file else "ALREADY_SUBMITTED"
        emit("BUILD_REQUEST_SUBMIT=" + status)
        emit("BUILD_REQUEST_ID=" + request_id)
        emit("BUILD_REQUEST_SHA256=" + payload["request_sha256"])
        emit("BUILD_REQUEST_PATH=" + str(path))
        emit("BUILD_REQUEST_SUBMISSION_RECEIPT=" + str(receipt))
        return 0
    except (OSError, ValueError, UnicodeError) as exc:
        emit("BUILD_REQUEST_SUBMIT=REFUSED")
        emit("BUILD_REQUEST_ERROR=" + str(exc))
        return CLAIM_FAIL


def cmd_build_request_submit(args: argparse.Namespace) -> int:
    """Worker-safe build channel: write only a hashed declarative inbox file."""
    root = Path(args.root)
    if str(load_policy(root).get("EXECUTION_MODE", "SINGLE")).upper() != "THUNDER":
        emit("BUILD_REQUEST_SUBMIT=REFUSED")
        emit("BUILD_REQUEST_POLICY_FORBIDDEN=SINGLE_CHILD_WORKERS_DISABLED")
        return CLAIM_FAIL
    forbidden: list[str] = []
    for attr, field in (
        ("forbidden_argv", "argv"),
        ("forbidden_command", "command"),
        ("forbidden_shell", "shell"),
        ("forbidden_executable", "executable"),
        ("forbidden_cwd", "cwd"),
        ("forbidden_env", "env"),
        ("forbidden_stdin", "stdin"),
    ):
        value = getattr(args, attr, None)
        if value not in (None, "", False, []):
            forbidden.append(field)
    if forbidden:
        emit("WORKER_BUILD_COMMAND_FORBIDDEN")
        for field in sorted(set(forbidden)):
            emit(f"WORKER_BUILD_FORBIDDEN_FIELD={field}")
        emit("BUILD_REQUEST_SUBMIT=REFUSED")
        return CLAIM_FAIL

    resource_forbidden: list[str] = []
    for attr, field in (
        ("forbidden_build_class", "build_class"),
        ("forbidden_resource_class", "resource_class"),
        ("forbidden_heavy", "heavy"),
        ("forbidden_exclusive", "exclusive"),
        ("forbidden_full", "full"),
        ("forbidden_cost", "cost"),
        ("forbidden_tokens", "tokens"),
        ("forbidden_lake_capacity", "lake_capacity"),
    ):
        value = getattr(args, attr, None)
        if value not in (None, "", False, []):
            resource_forbidden.append(field)
    if resource_forbidden:
        emit("WORKER_RESOURCE_CLASS_FORBIDDEN")
        for field in sorted(set(resource_forbidden)):
            emit(f"WORKER_RESOURCE_FORBIDDEN_FIELD={field}")
        emit("BUILD_REQUEST_SUBMIT=REFUSED")
        return CLAIM_FAIL

    task_id = str(
        getattr(args, "task_id", None) or getattr(args, "task", None) or ""
    ).strip()
    run_id = str(getattr(args, "run_id", None) or "").strip()
    worker_id = str(getattr(args, "worker_id", None) or "").strip()
    lease_id = str(getattr(args, "lease_id", None) or "").strip()
    lease_token = str(getattr(args, "lease_token", None) or "").strip()
    if not task_id or not run_id or not worker_id or not lease_id or not lease_token:
        emit("BUILD_REQUEST_OWNERSHIP_INVALID=LEASE_FIELDS_MISSING")
        return CLAIM_FAIL
    kind = str(getattr(args, "build_kind", None) or "").strip().upper()
    target = str(getattr(args, "target", None) or "").strip()
    # R14's full source check needs its real task and lease. This first check
    # is syntax/path only; the contextual full guard below precedes persistence.
    validator = validate_build_target if certification_tasks.is_task_id(task_id) else validate_worker_request_target
    valid, target_reason, validated_target, _target_path = validator(root, kind, target)
    if not valid:
        emit(f"BUILD_REQUEST_TARGET_REFUSED={target_reason}")
        return CLAIM_FAIL
    try:
        priority = int(getattr(args, "priority", 5) or 5)
    except (TypeError, ValueError):
        priority = -1
    if not 0 <= priority <= 9:
        emit("BUILD_REQUEST_SCHEMA_INVALID=PRIORITY_INVALID")
        return CLAIM_FAIL

    conn = connect_read_only(Path(args.db))
    try:
        task = conn.execute(
            "SELECT * FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if task is None:
            emit("BUILD_REQUEST_OWNERSHIP_INVALID=TASK_MISSING")
            return CLAIM_FAIL
        ok, lease_reason, lease_row = validate_worker_lease(
            conn,
            task_id=task_id,
            run_id=run_id,
            worker_id=worker_id,
            lease_id=lease_id,
            lease_token=lease_token,
        )
        if not ok:
            emit("BUILD_REQUEST_OWNERSHIP_INVALID=" + lease_reason)
            if lease_reason == "STALE_LEASE_REFUSED":
                emit("STALE_LEASE_REFUSED")
            return CLAIM_FAIL
        if certification_tasks.is_task_id(task_id):
            try:
                scoped = leaf_scope.task_context(task)
                valid, target_reason, canonical, _target_path = validate_worker_request_target(
                    root, kind, target, **scoped)
            except (ValueError, TypeError, KeyError) as exc:
                valid, target_reason, canonical = False, str(exc), ""
            if not valid or canonical != validated_target:
                emit(f"BUILD_REQUEST_TARGET_REFUSED={target_reason}")
                return CLAIM_FAIL
        if not task_scope_allows_build(task, validated_target, kind):
            emit("BUILD_REQUEST_OWNERSHIP_INVALID=TASK_SCOPE_FORBIDDEN")
            return CLAIM_FAIL
        policy = load_policy(root)
        if str(task["lane"] or "").lower() == "math" and not policy_flag(
            policy, "MATH_ADVANCE", False
        ):
            emit("BUILD_REQUEST_POLICY_FORBIDDEN=MATH_ADVANCE_DISABLED")
            return CLAIM_FAIL
        actual_fp = source_fingerprint_for_intent(root, kind, validated_target)
        supplied_fp = str(getattr(args, "source_fingerprint", None) or "").strip().lower()
        if supplied_fp and supplied_fp != actual_fp.lower():
            emit("BUILD_REQUEST_SOURCE_FINGERPRINT_MISMATCH")
            return CLAIM_FAIL
        request_id = str(getattr(args, "request_id", None) or "").strip()
        if not request_id:
            request_id = "BR-" + uuid.uuid4().hex
        if not BUILD_REQUEST_ID_RE.fullmatch(request_id):
            emit("BUILD_REQUEST_SCHEMA_INVALID=REQUEST_ID_INVALID")
            return CLAIM_FAIL
        payload: dict[str, Any] = {
            "schema_version": BUILD_REQUEST_SCHEMA_VERSION,
            "request_id": request_id,
            "task_id": task_id,
            "run_id": run_id,
            "worker_id": worker_id,
            "lease_id": lease_id,
            "build_kind": kind,
            "target": target,
            "reason": str(getattr(args, "reason", None) or "").strip(),
            "priority": priority,
            "source_fingerprint": actual_fp,
            "expected_artifact": str(
                getattr(args, "expected_artifact", None) or ""
            ).strip(),
            "created_at": now_iso(),
        }
        return _persist_build_intent(root, conn, payload, lease_token)
    finally:
        conn.close()


def _find_existing_submission(
    root: Path, receipt_dir: Path, legacy_receipt: Path, task_id: str, attempt: str
) -> list[tuple[Path, dict[str, Any]]]:
    """Find existing handoff submissions matching task_id and attempt."""
    existing: list[tuple[Path, dict[str, Any]]] = []
    if receipt_dir.is_dir():
        pattern = f"HANDOFF-{safe_run_filename(task_id)}__{safe_run_filename(attempt)}__*.submit.json"
        for p in receipt_dir.glob(pattern):
            try:
                prev_p = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(prev_p, dict) and prev_p.get("task_id") == task_id:
                    if not prev_p.get("attempt_id") or prev_p.get("attempt_id") == attempt:
                        existing.append((p, prev_p))
            except Exception:
                pass

    if not existing and legacy_receipt.is_file():
        try:
            leg_data = json.loads(legacy_receipt.read_text(encoding="utf-8"))
            if isinstance(leg_data, dict):
                if leg_data.get("schema_version") == "HANDOFF_SUBMISSION_POINTER_V1":
                    ptr = root / str(leg_data.get("latest_submission") or "")
                    if ptr.is_file():
                        ptr_data = json.loads(ptr.read_text(encoding="utf-8"))
                        if isinstance(ptr_data, dict) and ptr_data.get("task_id") == task_id:
                            if not ptr_data.get("attempt_id") or ptr_data.get("attempt_id") == attempt:
                                existing.append((ptr, ptr_data))
                elif leg_data.get("task_id") == task_id:
                    if not leg_data.get("attempt_id") or leg_data.get("attempt_id") == attempt:
                        existing.append((legacy_receipt, leg_data))
        except Exception:
            pass
    return existing


def cmd_handoff_submit(args: argparse.Namespace) -> int:
    """Lease-bound worker handoff submission; it never mutates task state."""
    root = Path(args.root)
    if str(load_policy(root).get("EXECUTION_MODE", "SINGLE")).upper() != "THUNDER":
        emit("HANDOFF_SUBMIT=REFUSED")
        emit("HANDOFF_POLICY_FORBIDDEN=SINGLE_CHILD_WORKERS_DISABLED")
        return CLAIM_FAIL
    task_id = str(getattr(args, "task_id", "") or "").strip()
    handoff_rel = str(getattr(args, "handoff", "") or "").strip()
    run_id = str(getattr(args, "run_id", "") or "").strip()
    worker_id = str(getattr(args, "worker_id", "") or "").strip()
    lease_id = str(getattr(args, "lease_id", "") or "").strip()
    lease_token = str(getattr(args, "lease_token", "") or "").strip()
    if not task_id or not handoff_rel or not run_id or not worker_id or not lease_id or not lease_token:
        emit("HANDOFF_SUBMIT=REFUSED")
        emit("STALE_LEASE_REFUSED=LEASE_FIELDS_MISSING")
        return 1
    conn = connect_read_only(Path(args.db))
    try:
        ok, lease_reason, _lease = validate_worker_lease(
            conn,
            task_id=task_id,
            run_id=run_id,
            worker_id=worker_id,
            lease_id=lease_id,
            lease_token=lease_token,
        )
        if not ok:
            emit("HANDOFF_SUBMIT=REFUSED")
            emit("STALE_LEASE_REFUSED=" + lease_reason)
            return CLAIM_FAIL
        data, digest, errors = validate_handoff_record(
            root, conn, task_id, handoff_rel, lease_id=lease_id
        )
        if str(data.get("worker_id") or "").strip() != worker_id:
            errors.append("handoff_worker_id_lease_mismatch")
        if errors:
            emit("HANDOFF_SUBMIT=REFUSED")
            for error in errors:
                emit("HANDOFF_ERROR=" + error)
            return CLAIM_FAIL
        # Use the authenticated lease's attempt/fence, never caller-invented
        # identity or schema-repair writes on this read-only connection.
        fence_gen = int(_lease["fencing_generation"] or 0)
        lease_attempt = str(_lease["attempt_id"] or "").strip() or f"ATTEMPT-{run_id}"
        attempt = str(getattr(args, "attempt_id", "") or "").strip() or lease_attempt
        if attempt != lease_attempt:
            emit("HANDOFF_SUBMIT=REFUSED")
            emit("HANDOFF_ERROR=handoff_attempt_id_lease_mismatch")
            return CLAIM_FAIL
        # M04: attempt/generation-scoped immutable submission. Same attempt +
        # same content is idempotent; a new attempt gets a new immutable file.
        submission_id = str(getattr(args, "submission_id", "") or "").strip()
        if not submission_id:
            submission_id = digest[:16]
        receipt_dir = root / "work" / "receipts"
        receipt_dir.mkdir(parents=True, exist_ok=True)
        # Keep a legacy path for older consumers, but the authoritative key is
        # task/attempt/generation/submission-id.
        legacy_receipt = receipt_dir / ("HANDOFF-" + safe_run_filename(task_id) + ".submit.json")
        receipt = receipt_dir / (
            "HANDOFF-"
            + safe_run_filename(task_id)
            + f"__{safe_run_filename(attempt)}"
            + f"__g{int(fence_gen)}"
            + f"__{safe_run_filename(submission_id)}"
            + ".submit.json"
        )
        payload = {
            "schema_version": "HANDOFF_SUBMISSION_V2",
            "task_id": task_id,
            "attempt_id": attempt,
            "fencing_generation": int(fence_gen),
            "submission_id": submission_id,
            "handoff": root_relative_path(root, handoff_rel),
            "handoff_sha256": digest,
            "worker_id": str(data.get("worker_id") or ""),
            "run_id": run_id,
            "lease_id": lease_id,
            "submitted_at": now_iso(),
            "status": "SUBMITTED",
            "main_apply_required": True,
        }
        existing_for_attempt = _find_existing_submission(
            root, receipt_dir, legacy_receipt, task_id, attempt
        )

        if existing_for_attempt:
            for ex_path, previous in existing_for_attempt:
                if str(previous.get("handoff_sha256") or "").lower() == digest.lower():
                    emit("HANDOFF_SUBMIT=ALREADY_SUBMITTED")
                    emit(f"HANDOFF_SHA256={digest}")
                    emit(f"HANDOFF_SUBMISSION_RECEIPT={ex_path}")
                    return 0
            emit("HANDOFF_SUBMIT=REFUSED")
            emit("HANDOFF_MUTATED_AFTER_SUBMISSION")
            return CLAIM_FAIL

        if receipt.is_file():
            try:
                previous = json.loads(receipt.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                previous = {}
            immutable_keys = (
                "schema_version", "task_id", "attempt_id", "fencing_generation",
                "submission_id", "handoff", "handoff_sha256",
                "worker_id", "run_id", "lease_id", "status",
                "main_apply_required",
            )
            if isinstance(previous, dict) and all(
                previous.get(key) == payload.get(key) for key in immutable_keys
            ):
                emit("HANDOFF_SUBMIT=ALREADY_SUBMITTED")
                emit(f"HANDOFF_SHA256={digest}")
                emit(f"HANDOFF_SUBMISSION_RECEIPT={receipt}")
                return 0
            emit("HANDOFF_SUBMIT=REFUSED")
            emit("HANDOFF_MUTATED_AFTER_SUBMISSION")
            return CLAIM_FAIL
        atomic_write_json(receipt, payload)
        # M04: never overwrite a prior attempt's evidence; legacy path only
        # records a pointer to the authoritative submission.
        if not legacy_receipt.is_file():
            atomic_write_json(
                legacy_receipt,
                {
                    "schema_version": "HANDOFF_SUBMISSION_POINTER_V1",
                    "task_id": task_id,
                    "latest_submission": str(receipt.relative_to(root).as_posix()),
                    "note": "authoritative receipts are attempt/generation scoped",
                },
            )
        emit("HANDOFF_SUBMIT=PASS")
        emit(f"HANDOFF_SHA256={digest}")
        emit(f"HANDOFF_SUBMISSION_RECEIPT={receipt}")
        emit(f"HANDOFF_ATTEMPT={attempt}")
        emit(f"HANDOFF_FENCING_GENERATION={fence_gen}")
        emit("NOTE=worker submission is not a task/registry mutation; Main transaction apply remains required")
        return 0
    finally:
        conn.close()

def _resolve_worker_paths(args: argparse.Namespace) -> argparse.Namespace:
    root = discover_root(getattr(args, "root", None))
    args.root = str(root)
    args.db = str(Path(args.db).resolve() if getattr(args, "db", None) else default_db_path(root))
    args.jsonl = str(Path(args.jsonl).resolve() if getattr(args, "jsonl", None) else default_jsonl_path(root))
    return args


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="worker.py",
        description="Worker message plane: heartbeat, handoff, and declarative build intent only",
    )
    parser.add_argument("--root", default=None, help="repository root")
    parser.add_argument("--db", default=None, help="SQLite path")
    parser.add_argument("--jsonl", default=None, help="tasks.jsonl path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    heartbeat = sub.add_parser("heartbeat-submit", help="submit one lease-bound liveness message")
    for name in ("run_id", "task_id", "worker_id", "lease_id", "lease_token"):
        heartbeat.add_argument("--" + name.replace("_", "-"), dest=name, required=True)
    heartbeat.add_argument(
        "--progress-watermark",
        dest="progress_watermark",
        default="",
        help="M03: advance marker; resets independent-renewal budget",
    )
    heartbeat.add_argument("--submission-id", default="", help="immutable retry identity; generated when absent")
    heartbeat.set_defaults(func=cmd_heartbeat)

    handoff_parser = sub.add_parser("handoff-submit", help="submit one validated handoff message")
    for name in ("task_id", "run_id", "worker_id", "lease_id", "lease_token"):
        handoff_parser.add_argument("--" + name.replace("_", "-"), dest=name, required=True)
    handoff_parser.add_argument("--handoff", required=True)
    handoff_parser.set_defaults(func=cmd_handoff_submit)

    intent = sub.add_parser("build-intent-submit", help="submit one declarative build intent")
    for name in ("task_id", "run_id", "worker_id", "lease_id", "lease_token"):
        intent.add_argument("--" + name.replace("_", "-"), dest=name, required=True)
    intent.add_argument("--request-id", dest="request_id", default="")
    intent.add_argument("--build-kind", dest="build_kind", required=True, choices=sorted(WORKER_REQUEST_KINDS))
    intent.add_argument("--target", default="")
    intent.add_argument("--reason", default="")
    intent.add_argument("--priority", type=int, default=5)
    intent.add_argument("--source-fingerprint", dest="source_fingerprint", default="")
    intent.add_argument("--expected-artifact", dest="expected_artifact", default="")
    intent.set_defaults(func=cmd_build_request_submit)
    registered = set(sub.choices or {})
    if registered != set(WORKER_COMMANDS):
        raise ControlPlaneError(
            "WORKER_COMMAND_SURFACE_DRIFT:" + ",".join(sorted(registered ^ set(WORKER_COMMANDS)))
        )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    _resolve_worker_paths(args)
    args._control_plane = "worker"
    args.actor = "worker"
    try:
        return int(args.func(args) or 0)
    except PolicyError as exc:
        emit_err(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
