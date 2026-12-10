"""Main Build record identity, immutable request provenance and queue management.

Worker imports only build_request_protocol. This module owns Main ledger writes
and the existing queue/cancel command handlers, with no CLI registration, native
execution, terminal settlement, scheduling or mathematical authority. Ingestion
helpers use their caller's transaction; none open or commit a separate write.
"""
from __future__ import annotations
import frontier_authority

from typing import Optional

from core import (
    CLAIM_FAIL,
    Path,
    Sequence,
    TREE_HEALTH_META,
    _read_json_object,
    argparse,
    datetime,
    emit,
    emit_err,
    git_head_or_fingerprint,
    hashlib,
    hmac,
    json,
    now_iso,
    os,
    parse_iso,
    re,
    require_main_actor,
    root_relative_path,
    sqlite3,
    timezone,
    uuid,
)
from store import (
    begin_immediate,
    connect_read_only,
    emit_event,
    get_capacity,
    heavy_running_count,
    meta_set,
    rollback,
    tokens_used,
)
from build_request_protocol import build_request_receipt_path, read_build_request_file
from owned_native_records import parse_build_argv


def refresh_full_waiting(conn: sqlite3.Connection) -> None:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM builds WHERE class='B3' AND state IN ('QUEUED','RUNNING')"
    ).fetchone()
    meta_set(conn, "full_waiting", "1" if row["n"] else "0")


def make_target_key(cls: str, root: Path, argv: Sequence[str]) -> str:
    raw = json.dumps(
        {"class": cls.upper(), "head": git_head_or_fingerprint(root), "cmd": list(argv)},
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def new_build_id() -> str:
    return f"B-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


def canonical_build_intent_key(
    task_id: str,
    build_kind: str,
    validated_target: str,
    source_fingerprint: str,
) -> str:
    """Hash the exact immutable intent identity used for build coalescing."""
    payload = {
        "task_id": str(task_id or ""),
        "build_kind": str(build_kind or "").strip().upper(),
        "validated_target": str(validated_target or ""),
        "source_fingerprint": str(source_fingerprint or "").strip().lower(),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()




def stored_build_target(row: sqlite3.Row) -> str:
    try:
        fp = json.loads(row["content_fingerprint"] or "{}")
    except (TypeError, json.JSONDecodeError, KeyError, IndexError):
        return ""
    if isinstance(fp, dict):
        return str(fp.get("target") or "")
    return ""


def newer_successor_build(conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
    task_id = str(row["task_id"] or "")
    target_key = str(row["target_key"] or "")
    created = str(row["created_at"] or "")
    stored_key = str(row["content_key"] or "")
    found = conn.execute(
        "SELECT 1 FROM builds WHERE build_id!=? AND created_at>? "
        "AND content_key!=? AND content_key!='' "
        "AND state IN ('QUEUED','DEFERRED','RUNNING','DONE') "
        "AND ((task_id!='' AND task_id=?) OR (target_key!='' AND target_key=?)) "
        "LIMIT 1",
        (row["build_id"], created, stored_key, task_id, target_key),
    ).fetchone()
    return found is not None


def record_build_admission(
    conn: sqlite3.Connection,
    root: Path,
    *,
    build_id: str = "",
    trigger_type: str,
    checkpoint_ref: str,
    status: str,
    reason: str = "",
    content_key: str = "",
) -> None:
    emit_event(
        conn,
        "BUILD_REFUSED" if status == "REFUSED" else "BUILD_ADMISSION",
        build_id=build_id,
        payload={
            "trigger_type": str(trigger_type or "").upper(),
            "checkpoint_ref": str(checkpoint_ref or ""),
            "admission_status": status,
            "refusal_reason": str(reason or ""),
            "content_key": content_key,
        },
        root=root,
    )


def allocate_unique_build_id(conn: sqlite3.Connection) -> str:
    """Keep active/history identifier uniqueness within the Main transaction."""
    for _ in range(8):
        bid = new_build_id()
        if conn.execute(
            "SELECT 1 FROM builds WHERE build_id=? UNION ALL "
            "SELECT 1 FROM historical_builds WHERE build_id=? LIMIT 1",
            (bid, bid),
        ).fetchone() is None:
            return bid
    raise ValueError("BUILD_ID_COLLISION_EXHAUSTED")


def build_cancel_binding(row) -> str:
    """Exact current row binding, including the original request and content key."""
    return hashlib.sha256(json.dumps(dict(row), ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def cmd_build_cancel_unstarted(args: argparse.Namespace) -> int:
    """Main rescinds one never-started request; no native exit is invented."""
    if not require_main_actor(args, "build_queue_cancel"):
        return CLAIM_FAIL
    if str(getattr(args, "actor", "") or "").strip().lower() != "main":
        emit_err("BUILD_CANCEL_REFUSED=EXPLICIT_MAIN_ACTOR_REQUIRED")
        return CLAIM_FAIL
    bid = str(getattr(args, "cancel_unstarted", "") or "")
    expected = str(getattr(args, "expected_build_sha256", "") or "")
    reason = str(getattr(args, "cancel_reason", "") or "")
    if re.fullmatch(r"B-[A-Za-z0-9][A-Za-z0-9_-]{3,79}", bid) is None:
        emit_err("BUILD_CANCEL_REFUSED=EXACT_BUILD_ID_REQUIRED")
        return CLAIM_FAIL
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None or not reason.strip() or len(reason.encode("utf-8")) > 1024:
        emit_err("BUILD_CANCEL_REFUSED=EXACT_BINDING_AND_REASON_REQUIRED")
        return CLAIM_FAIL
    root = Path(args.root).resolve()
    db = Path(args.db).resolve()
    if db != root / ".coord/state.sqlite" or not db.is_file():
        emit_err("BUILD_CANCEL_REFUSED=EXISTING_CANONICAL_DATABASE_REQUIRED")
        return CLAIM_FAIL
    conn = sqlite3.connect(str(db), timeout=60.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=60000")
    try:
        begin_immediate(conn)
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        if row is None:
            raise ValueError("BUILD_NOT_FOUND")
        before = dict(row)
        if build_cancel_binding(before) != expected:
            raise ValueError("EXPECTED_BUILD_BINDING_CHANGED")
        if before["state"] not in {"QUEUED", "DEFERRED"}:
            raise ValueError("BUILD_NOT_UNSTARTED_QUEUE_STATE")
        if type(before["tokens"]) is not int or before["tokens"] != 0:
            raise ValueError("BUILD_HAS_TOKENS")
        if before["pid"] is not None or before["started_at"] not in (None, ""):
            raise ValueError("BUILD_HAS_NATIVE_START_IDENTITY")
        if before["finished_at"] not in (None, "") or before["exit_code"] is not None:
            raise ValueError("BUILD_HAS_TERMINAL_EVIDENCE")
        if conn.execute("SELECT 1 FROM events WHERE build_id=? "
                        "AND event_type IN ('BUILD_GRANTED','BUILD_PASS','BUILD_FAIL') LIMIT 1", (bid,)).fetchone():
            raise ValueError("BUILD_HAS_EXECUTION_EVENT")
        exit_dir = root / ".coord/build_exit"
        if exit_dir.resolve() != exit_dir:
            raise ValueError("BUILD_EVIDENCE_DIRECTORY_ALIAS")
        if os.path.lexists(exit_dir / bid) or any(exit_dir.glob(bid + ".*")):
            raise ValueError("BUILD_HAS_NATIVE_SIDECAR")
        finished = now_iso()
        changed = conn.execute("UPDATE builds SET state='CANCELLED', finished_at=? "
                               "WHERE build_id=? AND state=? AND tokens=0 AND pid IS NULL AND exit_code IS NULL",
                               (finished, bid, before["state"]))
        if changed.rowcount != 1:
            raise ValueError("BUILD_CANCEL_CAS_FAILED")
        after = dict(conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone())
        if after != dict(before, state="CANCELLED", finished_at=finished):
            raise ValueError("BUILD_CANCEL_UNEXPECTED_ROW_CHANGE")
        event_id = emit_event(conn, "PROGRESS", task_id=str(before["task_id"] or ""),
            run_id=str(before["run_id"] or ""), build_id=bid, agent="main",
            payload={"kind":"BUILD_UNSTARTED_CANCELLED", "decision":"CANCELLED",
                "evidence_mode":"NOT_EXECUTED", "execution_observed":False,
                "actual_process_exit_code":None, "before_build_sha256":expected,
                "after_build_sha256":build_cancel_binding(after), "previous_state":before["state"],
                "content_key":before["content_key"], "source_fingerprint":before["source_fingerprint"],
                "source_request_id":before["source_request_id"],
                "source_request_sha256":before["source_request_sha256"],
                "request_path":before["request_path"], "reason":reason,
                "original_request_preserved":True, "native_exit_record_created":False}, root=root)
        conn.execute("COMMIT")
        emit("BUILD_CANCELLED=" + bid)
        emit("BUILD_EVIDENCE_MODE=NOT_EXECUTED")
        emit("BUILD_EXECUTED_THIS_RUN=FALSE")
        emit("BUILD_ORIGINAL_EXIT=NONE")
        emit("BUILD_CANCEL_EVENT=" + str(event_id))
        return 0
    except (sqlite3.Error, ValueError, OSError) as exc:
        rollback(conn)
        emit_err("BUILD_CANCEL_REFUSED=" + str(exc))
        return CLAIM_FAIL
    finally:
        conn.close()


def cmd_build_queue(args: argparse.Namespace) -> int:
    if any(getattr(args, key, "") for key in ("cancel_unstarted", "expected_build_sha256", "cancel_reason")):
        return cmd_build_cancel_unstarted(args)
    root = Path(args.root)
    conn = connect_read_only(Path(args.db))
    try:
        cap = get_capacity(conn, root)
        used = tokens_used(conn)
        heavy = heavy_running_count(conn)
        rows = list(
            conn.execute(
                "SELECT * FROM builds "
                "WHERE state IN ('QUEUED','DEFERRED','RUNNING') ORDER BY created_at ASC"
            )
        )
        emit(f"LAKE_EFFECTIVE_CAPACITY={cap}")
        emit(f"BUILD_TOKENS_USED={used}")
        emit(f"HEAVY_RUNNING={heavy}")
        emit("MIX=two_B1_ok,one_heavy_plus_B1_ok,two_heavy_forbid")
        emit(f"QUEUE_N={len(rows)}")
        emit(f"DEFERRED_N={sum(1 for r in rows if r['state'] == 'DEFERRED')}")
        for r in rows:
            extra = ""
            try:
                extra = f" CONTENT_KEY={r['content_key'] or ''}"
                if r["state"] in {"QUEUED", "DEFERRED"}:
                    extra += " CANCEL_BINDING_SHA256=" + build_cancel_binding(r)
            except (KeyError, IndexError):
                extra = ""
            emit(
                f"BUILD={r['build_id']} CLASS={r['class']} STATE={r['state']} "
                f"TASK={r['task_id'] or ''}{extra}"
            )
        return 0
    finally:
        conn.close()


def _execution_guard_request_provenance(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row
) -> str:
    """Request-file, request-hash, and ingestion checks per provenance class."""
    provenance = str(row["provenance_status"] or "").strip().upper()
    task_id = str(row["task_id"] or "")
    kind = str(row["build_kind"] or "").strip().upper()
    validated_target = str(row["validated_target"] or "").strip()
    source_fp = str(row["source_fingerprint"] or "")
    request_id = str(row["source_request_id"] or "")
    request_hash = str(row["source_request_sha256"] or "").lower()
    request_path = str(row["request_path"] or "")
    if not request_id or not request_hash:
        return "BUILD_EXECUTION_POLICY_REFUSED:REQUEST_PROVENANCE_MISSING"
    if provenance == "LEASE_AND_SCOPE_VALIDATED":
        if not request_path:
            return "BUILD_EXECUTION_POLICY_REFUSED:REQUEST_PROVENANCE_MISSING"
        req, req_id, req_errors = read_build_request_file(root, root / Path(request_path))
        if req_errors or req_id != request_id or str(req.get("request_sha256") or "").lower() != request_hash:
            return "BUILD_EXECUTION_POLICY_REFUSED:BUILD_REQUEST_MUTATED_AFTER_VALIDATION"
        if (
            str(req.get("task_id") or "") != task_id
            or str(req.get("run_id") or "") != str(row["run_id"] or "")
            or str(req.get("worker_id") or "") != str(row["worker_id"] or "")
            or str(req.get("lease_id") or "") != str(row["lease_id"] or "")
            or str(req.get("build_kind") or "").upper() != kind
        ):
            return "BUILD_EXECUTION_POLICY_REFUSED:REQUEST_PROVENANCE_MISMATCH"
        ingestion = conn.execute(
            "SELECT 1 FROM build_request_ingestions WHERE request_id=? "
            "AND request_sha256=? AND build_id=? AND status IN ('INGESTED','ALREADY_INGESTED')",
            (request_id, request_hash, str(row["build_id"])),
        ).fetchone()
        if ingestion is None:
            return "BUILD_EXECUTION_POLICY_REFUSED:INGESTION_PROVENANCE_MISSING"
    elif provenance == "MAIN_STRUCTURED_VALIDATED":
        if request_path or str(row["worker_id"] or "") or str(row["lease_id"] or ""):
            return "BUILD_EXECUTION_POLICY_REFUSED:MAIN_REQUEST_PROVENANCE_INVALID"
        payload = {
            "schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
            "request_id": request_id,
            "task_id": task_id,
            "run_id": str(row["run_id"] or ""),
            "build_kind": kind,
            "validated_target": validated_target,
            "source_fingerprint": source_fp,
        }
        expected_hash = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if expected_hash != request_hash:
            return "BUILD_EXECUTION_POLICY_REFUSED:MAIN_REQUEST_HASH_MISMATCH"
    else:
        predecessor = str(row["historical_predecessor_id"] or "")
        reason = str(row["revalidation_reason"] or "")
        if not predecessor or not reason or request_id != "REVALIDATE-" + predecessor:
            return "BUILD_EXECUTION_POLICY_REFUSED:REVALIDATION_PROVENANCE_MISSING"
        if conn.execute(
            "SELECT 1 FROM historical_builds WHERE build_id=?", (predecessor,)
        ).fetchone() is None:
            return "BUILD_EXECUTION_POLICY_REFUSED:HISTORICAL_PREDECESSOR_MISSING"
        expected_hash = hashlib.sha256(
            json.dumps(
                {
                    "historical_build_id": predecessor,
                    "task_id": task_id,
                    "build_kind": kind,
                    "validated_target": validated_target,
                    "reason": reason,
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        if expected_hash != request_hash:
            return "BUILD_EXECUTION_POLICY_REFUSED:REVALIDATION_HASH_MISMATCH"
    return ""


def mark_build_execution_refused(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row, reason: str
) -> None:
    bid = str(row["build_id"])
    conn.execute(
        "UPDATE builds SET state='PARKED', tokens=0, finished_at=?, exit_code=? WHERE build_id=?",
        (now_iso(), CLAIM_FAIL, bid),
    )
    emit_event(
        conn,
        "PROGRESS",
        task_id=str(row["task_id"] or ""),
        run_id=str(row["run_id"] or ""),
        build_id=bid,
        payload={"reason": reason, "command_origin": str(row["command_origin"] or "")},
        root=root,
    )


def inspect_build_request_record(conn: sqlite3.Connection, root: Path, path: Path):
    """Read real records; return payload/id/digest/task or the existing result.

    No caller-provided observation is accepted. Target, task scope, policy,
    source SHA, resource admission and enqueue remain in the Main broker.
    """
    payload, request_id, schema_errors = read_build_request_file(root, Path(path))
    if schema_errors:
        if any(error.startswith("WORKER_RESOURCE_CLASS_FORBIDDEN") for error in schema_errors):
            reason = "WORKER_RESOURCE_CLASS_FORBIDDEN"
        elif any(error.startswith("WORKER_BUILD_COMMAND_FORBIDDEN") for error in schema_errors):
            reason = "WORKER_BUILD_COMMAND_FORBIDDEN"
        elif "BUILD_REQUEST_MUTATED_AFTER_VALIDATION" in schema_errors:
            reason = "BUILD_REQUEST_MUTATED_AFTER_VALIDATION"
        else:
            reason = "BUILD_REQUEST_SCHEMA_INVALID"
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": reason,
            "errors": schema_errors,
            "path": str(path),
        }
    request_hash = str(payload.get("request_sha256") or "").lower()
    existing = conn.execute(
        "SELECT * FROM build_request_ingestions WHERE request_id=?", (request_id,)
    ).fetchone()
    if existing is not None:
        if not hmac.compare_digest(
            str(existing["request_sha256"] or "").lower(), request_hash
        ):
            return None, "", "", None, {
                "request_id": request_id,
                "status": "REFUSED",
                "reason": "BUILD_REQUEST_MUTATED_AFTER_VALIDATION",
                "errors": ["BUILD_REQUEST_MUTATED_AFTER_VALIDATION"],
                "path": str(path),
            }
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REQUEST_ONLY" if existing["status"] == "PROJECT_VALIDATION_REQUEST" else "ALREADY_INGESTED",
            "reason": "",
            "build_id": str(existing["build_id"]),
            "request_sha256": request_hash,
            "path": str(path),
        }
    # This preserves the legacy token-hash receipt join. It is not a new
    # payload-MAC authentication scheme or a substitute for Main's later gates.
    receipt_path = build_request_receipt_path(root, request_id, "submit")
    submit_receipt = _read_json_object(receipt_path)
    if not submit_receipt:
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:SUBMISSION_RECEIPT_MISSING",
            "errors": ["SUBMISSION_RECEIPT_MISSING"],
            "path": str(path),
        }
    if str(submit_receipt.get("request_sha256") or "").lower() != request_hash:
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_MUTATED_AFTER_VALIDATION",
            "errors": ["BUILD_REQUEST_MUTATED_AFTER_VALIDATION"],
            "path": str(path),
        }
    # The submission receipt intentionally records only a token hash.  The
    # lease row is the authoritative ownership binding; no bearer is needed
    # for this second Main-side validation.
    task_id = str(payload.get("task_id") or "")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None or str(task["owner_run_id"] or "") != str(payload.get("run_id") or ""):
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID",
            "errors": ["TASK_RUN_OWNER_MISMATCH"],
            "path": str(path),
        }
    lease_row = conn.execute(
        "SELECT * FROM worker_leases WHERE lease_id=? AND task_id=? AND run_id=? "
        "AND worker_id=? AND state='ACTIVE'",
        (
            str(payload.get("lease_id") or ""),
            task_id,
            str(payload.get("run_id") or ""),
            str(payload.get("worker_id") or ""),
        ),
    ).fetchone()
    if lease_row is None:
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:STALE_LEASE_REFUSED",
            "errors": ["STALE_LEASE_REFUSED"],
            "path": str(path),
        }
    lease_expires = parse_iso(str(lease_row["expires_at"] or ""))
    if lease_expires is None or lease_expires <= datetime.now(timezone.utc):
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:STALE_LEASE_REFUSED",
            "errors": ["STALE_LEASE_REFUSED"],
            "path": str(path),
        }
    if any(
        str(submit_receipt.get(key) or "") != str(payload.get(key) or "")
        for key in ("task_id", "run_id", "worker_id", "lease_id")
    ):
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:SUBMISSION_RECEIPT_BINDING_MISMATCH",
            "errors": ["SUBMISSION_RECEIPT_BINDING_MISMATCH"],
            "path": str(path),
        }
    if not hmac.compare_digest(
        str(submit_receipt.get("lease_token_sha256") or "").lower(),
        str(lease_row["lease_token_sha256"] or "").lower(),
    ):
        return None, "", "", None, {
            "request_id": request_id,
            "status": "REFUSED",
            "reason": "BUILD_REQUEST_OWNERSHIP_INVALID:LEASE_PROOF_MISMATCH",
            "errors": ["LEASE_PROOF_MISMATCH"],
            "path": str(path),
        }
    return payload, request_id, request_hash, task, None


def record_project_validation_request(conn, root, path, request_id, request_hash):
    """Record only the pre-existing request-only decision in the Main transaction."""
    conn.execute(
        "INSERT INTO build_request_ingestions(request_id, request_sha256, request_path, "
        "build_id, ingested_at, status) VALUES(?,?,?,?,?,?)",
        (
            request_id, request_hash, root_relative_path(root, str(path)),
            "", now_iso(), "PROJECT_VALIDATION_REQUEST",
        ),
    )
    return {
        "request_id": request_id,
        "status": "REQUEST_ONLY",
        "reason": "MAIN_DECISION_REQUIRED",
        "build_id": "",
        "request_sha256": request_hash,
        "path": str(path),
    }


def coalesced_build_request(conn, root, path, request_id, request_hash, intent_key):
    """Join one active intent and record its request without constructing a Build."""
    existing_intent = conn.execute(
        "SELECT * FROM builds WHERE intent_key=? AND state IN "
        "('QUEUED','DEFERRED','RUNNING') ORDER BY created_at ASC LIMIT 1",
        (intent_key,),
    ).fetchone()
    if existing_intent is not None:
        existing_id = str(existing_intent["build_id"] or "")
        conn.execute(
            "INSERT INTO build_request_ingestions(request_id, request_sha256, request_path, "
            "build_id, ingested_at, status) VALUES(?,?,?,?,?,?)",
            (
                request_id, request_hash, root_relative_path(root, str(path)),
                existing_id, now_iso(), "COALESCED",
            ),
        )
        return {
            "request_id": request_id,
            "status": "COALESCED",
            "reason": "COALESCED_EXISTING_BUILD",
            "build_id": existing_id,
            "request_sha256": request_hash,
            "path": str(path),
        }
    return None



def record_ingested_build_request(conn, root, path, request_id, request_hash, job):
    """Preserve the canonical new/reused result in the caller's Main transaction."""
    reused = job["state"] == "REUSED_CURRENT"
    conn.execute(
        "INSERT INTO build_request_ingestions(request_id, request_sha256, request_path, "
        "build_id, ingested_at, status) VALUES(?,?,?,?,?,?)",
        (
            request_id, request_hash, root_relative_path(root, str(path)),
            job["build_id"], now_iso(),
            "REUSED_BUILD_EVIDENCE" if reused else "INGESTED",
        ),
    )
    return {
        "request_id": request_id,
        "status": "REUSED" if reused else "INGESTED",
        "reason": "REUSED_CURRENT_VERIFIED" if reused else "",
        "build_id": job["build_id"],
        "evidence_mode": "REUSED_CURRENT" if reused else "NOT_EXECUTED",
        "request_sha256": request_hash,
        "path": str(path),
    }


def build_exit_path(db: Path, build_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(build_id))
    return Path(db).resolve().parent / "build_exit" / f"{safe}.rc"

def read_build_exit_file(path: Path) -> Optional[int]:
    try:
        if not path.is_file():
            return None
        raw = path.read_text(encoding="utf-8").strip()
        return int(raw)
    except (OSError, ValueError, TypeError):
        return None

def mark_ghost_running_build(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row
) -> None:
    conn.execute(
        "UPDATE builds SET state='FAILED', tokens=0, finished_at=?, exit_code=? "
        "WHERE build_id=?",
        (now_iso(), -9, row["build_id"]),
    )
    if str(row["class"] or "").upper() == "B3":
        meta_set(conn, TREE_HEALTH_META, "TREE_RED")
        refresh_full_waiting(conn)
    emit_event(
        conn,
        "BUILD_FAIL",
        task_id=row["task_id"] or "",
        run_id=row["run_id"] or "",
        build_id=row["build_id"],
        payload={"reason": "GHOST_RUNNING", "class": row["class"], "exit_code": -9},
        root=root,
    )

def build_event_rows(conn, bid):
    return [dict(row) for row in conn.execute(
        "SELECT * FROM events WHERE build_id=? ORDER BY event_id", (bid,))]


def _r128_current_owner(root, conn, task_id, run_id, provenance, worker_id, lease_id):
    owner = frontier_authority.current_owner_binding(root, conn, task_id, run_id, "")
    if provenance == "LEASE_AND_SCOPE_VALIDATED":
        if (not worker_id or not lease_id or (worker_id, lease_id) != (owner["worker_id"], owner["lease_id"])):
            raise ValueError("R128_WORKER_LEASE_CHANGED")
    elif provenance not in {"MAIN_STRUCTURED_VALIDATED", "MAIN_REVALIDATION_VALIDATED"} or worker_id or lease_id:
        raise ValueError("R128_STRUCTURED_ORIGIN_REQUIRED")
    return {key: owner[key] for key in ("run_id", "fencing_generation", "attempt_id", "worker_id", "lease_id")}
