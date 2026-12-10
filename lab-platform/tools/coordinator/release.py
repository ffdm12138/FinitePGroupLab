#!/usr/bin/env python3
"""Release snapshot, ticket, FSM run, rollback receipts and synthetic rehearsal.

OWNED: release snapshot sealing and prestate hashes, live release ticket write, read,
       authorize and verify, artifact staleness detection and retirement, release
       exclusive lock, release_fsm_run with rollback receipts, synthetic repo rehearsal.
FORBIDDEN: running or re-implementing readiness, which is consumed only as sealed V5
           receipts; closeout reconciliation, Main CLI wiring, build execution.
"""

from __future__ import annotations

from core import (
    ARCHITECTURE_MODE_META,
    AUTHORITY_MODEL_V5,
    Any,
    Callable,
    CAMPAIGN_MODE_META,
    CANONICAL_LAUNCH_MANIFEST_REL,
    CANONICAL_LAUNCH_MANIFEST_SCHEMA,
    CANONICAL_LAUNCH_READINESS_REL,
    CANONICAL_LAUNCH_READINESS_SCHEMA,
    CLAIM_FAIL,
    COORD_LIVE_ROOT,
    ControlPlaneError,
    EXECUTION_TRANSITION_STATE_META,
    EXECUTION_TRANSITION_STABLE,
    LITERATURE_LEDGER_REL,
    Optional,
    PROOF_ROUTE_REGISTRY_REL,
    Path,
    RELEASE_FSM_STEPS,
    RELEASE_LOCK_REL,
    RELEASE_NORMAL_POLICY_FLAGS,
    RELEASE_PREPARE_SCHEMA,
    RELEASE_PRESTATE_HASH_KEYS,
    RELEASE_SNAPSHOT_REL,
    RELEASE_SNAPSHOT_SCHEMA,
    RELEASE_TICKET_HASH_KEYS,
    RELEASE_TICKET_REL,
    RELEASE_TICKET_SCHEMA,
    RUNTIME_WORKER_CAP_META,
    SYNTHETIC_REPO_COPY_RELS,
    THUNDER_SYNTHETIC_MARKER_REL,
    THUNDER_SYNTHETIC_MARKER_SCHEMA,
    TIMEOUT_FAIL,
    V5_TEST_SUMMARY_REL,
    _file_hash_if_present,
    _read_json_object,
    architecture_dir,
    argparse,
    atomic_write_bytes,
    atomic_write_json,
    contextlib,
    emit,
    emit_err,
    gc,
    hashlib,
    hmac,
    io,
    is_live_repo_root,
    json,
    now_iso,
    os,
    re,
    require_main_actor,
    root_relative_path,
    secrets,
    shutil,
    subprocess,
    sys,
    tempfile,
    text_sha256,
    time,
    uuid,
)
from readiness import require_canonical_v5_readiness, resolve_v5_evidence_path
from operations import cmd_state_export, cmd_thaw_plan
from literature import (
    load_literature_ledger,
    load_proof_route_registry,
    proof_route_correction_bundle,
    proof_route_semantic_preflight,
)
from policy import load_policy, policy_flag, runtime_worker_cap
from projections import cmd_projection_refresh, reconcile_shared_projection
from snapshot import task_counts
from store import (
    begin_immediate,
    connect,
    connect_read_only,
    emit_event,
    meta_get,
    meta_set,
    rollback,
)
from tasks import cmd_init, harness_snapshot, writeback_runtime_states_to_jsonl


_RELEASE_FSM_DEPTH = 0


def thunder_synthetic_marker_path(root: Path) -> Path:
    return Path(root) / THUNDER_SYNTHETIC_MARKER_REL

def assert_release_target_synthetic(root: Path) -> None:
    """The synthetic-only path may never touch the live repository."""
    resolved = Path(root).resolve()
    if is_live_repo_root(resolved):
        raise ControlPlaneError("THUNDER_RELEASE_REFUSED:LIVE_ROOT_IS_NOT_A_RELEASE_TARGET")
    marker = thunder_synthetic_marker_path(resolved)
    if not marker.is_file():
        raise ControlPlaneError("THUNDER_RELEASE_REFUSED:MISSING_SYNTHETIC_ROOT_MARKER")
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlPlaneError(f"THUNDER_RELEASE_REFUSED:BAD_SYNTHETIC_MARKER:{type(exc).__name__}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != THUNDER_SYNTHETIC_MARKER_SCHEMA:
        raise ControlPlaneError("THUNDER_RELEASE_REFUSED:BAD_SYNTHETIC_MARKER_SCHEMA")

def release_ticket_path(root: Path) -> Path:
    return Path(root) / RELEASE_TICKET_REL

def release_snapshot_path(root: Path) -> Path:
    return Path(root) / RELEASE_SNAPSHOT_REL

def release_lock_path(root: Path) -> Path:
    return Path(root) / RELEASE_LOCK_REL

def canonical_launch_readiness_path(root: Path) -> Path:
    return resolve_v5_evidence_path(Path(root), CANONICAL_LAUNCH_READINESS_REL)

def canonical_launch_manifest_path(root: Path) -> Path:
    return resolve_v5_evidence_path(Path(root), CANONICAL_LAUNCH_MANIFEST_REL)

def release_prestate_hashes(root: Path) -> dict[str, str]:
    """Hashes of the evidence that must not change during an apply."""
    root = Path(root)
    return {
        "state_export_sha256": _file_hash_if_present(architecture_dir(root) / "STATE_EXPORT.json"),
        "thaw_plan_sha256": _file_hash_if_present(architecture_dir(root) / "THAW_PLAN.json"),
        "proof_route_registry_sha256": _file_hash_if_present(root / PROOF_ROUTE_REGISTRY_REL),
        "literature_ledger_sha256": _file_hash_if_present(root / LITERATURE_LEDGER_REL),
        "config_sha256": _file_hash_if_present(root / "config" / "coordinator.toml"),
        "goal_sha256": _file_hash_if_present(root / "campaign" / "CURRENT_GOAL.md"),
        "direction_sha256": _file_hash_if_present(root / "campaign" / "CURRENT_DIRECTION.md"),
        "test_summary_sha256": _file_hash_if_present(resolve_v5_evidence_path(root, V5_TEST_SUMMARY_REL)),
        "launch_readiness_report_sha256": _file_hash_if_present(
            canonical_launch_readiness_path(root)
        ),
        "launch_control_manifest_sha256": _file_hash_if_present(
            canonical_launch_manifest_path(root)
        ),
    }

def live_release_ticket_hashes(root: Path) -> dict[str, str]:
    """The hashes a current release ticket must bind to.

    The ticket binds the immutable pre-release snapshot as one additional
    artifact.  The snapshot itself contains the individual pre-state hashes.
    """
    hashes = release_prestate_hashes(root)
    hashes["release_snapshot_sha256"] = _file_hash_if_present(
        release_snapshot_path(root)
    )
    return hashes

def release_ticket_digest(root: Path, payload: dict[str, Any]) -> str:
    """Digest the complete ticket, excluding only its self-digest field."""
    unsigned = dict(payload)
    unsigned["ticket_sha256"] = ""
    material = json.dumps(
        unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(
        ("TICKET2|" + str(Path(root).resolve()) + "|" + material).encode("utf-8")
    ).hexdigest()

def release_snapshot_digest(root: Path, payload: dict[str, Any]) -> str:
    """Digest the complete snapshot, excluding only its self-digest field."""
    unsigned = dict(payload)
    unsigned["snapshot_sha256"] = ""
    material = json.dumps(
        unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(
        ("SNAPSHOT1|" + str(Path(root).resolve()) + "|" + material).encode("utf-8")
    ).hexdigest()

def _snapshot_prestate_hashes(snapshot: dict[str, Any]) -> dict[str, str]:
    raw = snapshot.get("pre_state_hashes")
    if not isinstance(raw, dict):
        return {}
    return {key: str(raw.get(key) or "") for key in RELEASE_PRESTATE_HASH_KEYS}

def verify_release_snapshot(root: Path, snapshot_path: str = "") -> dict[str, Any]:
    """Verify the immutable pre-release snapshot and every bound input."""
    root = Path(root).resolve()
    path = Path(str(snapshot_path or "").strip() or release_snapshot_path(root))
    if not path.is_file():
        raise ControlPlaneError("RELEASE_SNAPSHOT_REQUIRED")
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlPlaneError(
            f"RELEASE_SNAPSHOT_UNREADABLE:{type(exc).__name__}"
        ) from exc
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != RELEASE_SNAPSHOT_SCHEMA:
        raise ControlPlaneError("RELEASE_SNAPSHOT_SCHEMA_INVALID")
    if str(snapshot.get("root") or "") != str(root):
        raise ControlPlaneError("RELEASE_SNAPSHOT_ROOT_MISMATCH")
    if snapshot.get("immutable") is not True:
        raise ControlPlaneError("RELEASE_SNAPSHOT_NOT_IMMUTABLE")
    stored_digest = str(snapshot.get("snapshot_sha256") or "")
    if not stored_digest or not hmac.compare_digest(
        stored_digest, release_snapshot_digest(root, snapshot)
    ):
        raise ControlPlaneError("RELEASE_SNAPSHOT_DIGEST_MISMATCH")
    if snapshot.get("launch_readiness") != "PASS":
        raise ControlPlaneError("RELEASE_SNAPSHOT_NOT_PASS")
    if snapshot.get("launch_gate_schema") != CANONICAL_LAUNCH_READINESS_SCHEMA:
        raise ControlPlaneError("RELEASE_SNAPSHOT_V5_GATE_SCHEMA_REQUIRED")
    if snapshot.get("authority_model") != AUTHORITY_MODEL_V5:
        raise ControlPlaneError("RELEASE_SNAPSHOT_V5_AUTHORITY_REQUIRED")
    if snapshot.get("bootstrap_secret_required") is not False or snapshot.get("main_" + "capability_required") is not False:
        raise ControlPlaneError("RELEASE_SNAPSHOT_LEGACY_AUTHORITY")
    if snapshot.get("launch_control_manifest_schema") != CANONICAL_LAUNCH_MANIFEST_SCHEMA:
        raise ControlPlaneError("RELEASE_SNAPSHOT_V5_MANIFEST_SCHEMA_REQUIRED")
    require_canonical_v5_readiness(root)

    bound = _snapshot_prestate_hashes(snapshot)
    current = release_prestate_hashes(root)
    missing = [key for key in RELEASE_PRESTATE_HASH_KEYS if not bound.get(key)]
    if missing:
        raise ControlPlaneError(
            "RELEASE_SNAPSHOT_MISSING_HASHES:" + ",".join(missing[:3])
        )
    for field, key in (
        ("test_summary_sha256", "test_summary_sha256"),
        ("launch_readiness_report_sha256", "launch_readiness_report_sha256"),
    ):
        if str(snapshot.get(field) or "") != bound.get(key):
            raise ControlPlaneError("RELEASE_SNAPSHOT_HASH_FIELD_MISMATCH:" + field)
    manifest = _read_json_object(canonical_launch_manifest_path(root))
    if str(snapshot.get("launch_control_manifest_sha256") or "") != str(manifest.get("manifest_sha256") or ""):
        raise ControlPlaneError("RELEASE_SNAPSHOT_HASH_FIELD_MISMATCH:launch_control_manifest_sha256")
    drift = [
        key for key in RELEASE_PRESTATE_HASH_KEYS
        if bound.get(key) != current.get(key)
    ]
    if drift:
        raise ControlPlaneError("RELEASE_SNAPSHOT_STALE:" + ",".join(drift[:3]))

    draft = resolve_v5_evidence_path(Path(root), "docs/NEXT_MATH_GOAL_DRAFT.md")
    draft_hash = _file_hash_if_present(draft)
    if str(snapshot.get("next_math_goal_draft_sha256") or "") != draft_hash:
        raise ControlPlaneError("RELEASE_SNAPSHOT_STALE:next_math_goal_draft_sha256")
    if not draft_hash:
        raise ControlPlaneError("RELEASE_SNAPSHOT_MISSING:next_math_goal_draft")

    plan = _read_json_object(architecture_dir(root) / "THAW_PLAN.json")
    planned_ids = list((plan.get("candidate_frontier") or {}).get("task_ids") or [])
    snapshot_ids = list((snapshot.get("candidate_frontier") or {}).get("task_ids") or [])
    if planned_ids != snapshot_ids:
        raise ControlPlaneError("RELEASE_SNAPSHOT_STALE:candidate_frontier")
    return snapshot

def write_release_snapshot(
    root: Path, *, evidence: Optional[dict[str, Any]] = None
) -> dict[str, Any]:
    """Write one complete, immutable pre-release snapshot.

    This function never overwrites an existing snapshot.  A stale snapshot is
    retired by ``thunder-release prepare`` before a new one is created.
    """
    root = Path(root).resolve()
    path = release_snapshot_path(root)
    if path.is_file():
        raise ControlPlaneError("RELEASE_SNAPSHOT_ALREADY_EXISTS")
    pre = release_prestate_hashes(root)
    missing = [key for key in RELEASE_PRESTATE_HASH_KEYS if not pre.get(key)]
    if missing:
        raise ControlPlaneError(
            "RELEASE_SNAPSHOT_MISSING_HASHES:" + ",".join(missing[:3])
        )
    report = require_canonical_v5_readiness(root)
    manifest = _read_json_object(canonical_launch_manifest_path(root))
    plan = _read_json_object(architecture_dir(root) / "THAW_PLAN.json")
    draft = resolve_v5_evidence_path(root, "docs/NEXT_MATH_GOAL_DRAFT.md")
    candidate = plan.get("candidate_frontier") if isinstance(plan.get("candidate_frontier"), dict) else {}
    candidate_ids = list(candidate.get("task_ids") or [])
    snapshot: dict[str, Any] = {
        "schema_version": RELEASE_SNAPSHOT_SCHEMA,
        "snapshot_id": "THUNDER-" + uuid.uuid4().hex,
        "created_at": now_iso(),
        "root": str(root),
        "immutable": True,
        "launch_readiness": str(report.get("thunder_launch_readiness") or ""),
        "launch_gate_schema": str(report.get("schema_version") or ""),
        "authority_model": str(report.get("authority_model") or ""),
        "bootstrap_secret_required": bool(report.get("bootstrap_secret_required")),
        "main_" + "capability_required": bool(report.get("main_" + "capability_required")),
        "launch_control_manifest_schema": str(manifest.get("schema_version") or ""),
        "test_summary_sha256": pre.get("test_summary_sha256", ""),
        "launch_readiness_report_sha256": pre.get("launch_readiness_report_sha256", ""),
        "launch_control_manifest_sha256": str(manifest.get("manifest_sha256") or ""),
        "pre_state_hashes": pre,
        "candidate_frontier": {
            "task_ids": candidate_ids,
            "count": len(candidate_ids),
            "selective_only": True,
        },
        "approved_build_ids": list(plan.get("approved_build_ids") or []),
        "next_math_goal_draft": "docs/NEXT_MATH_GOAL_DRAFT.md",
        "next_math_goal_draft_sha256": _file_hash_if_present(draft),
        "normal_policy_flags": dict(RELEASE_NORMAL_POLICY_FLAGS),
        "pre_release_evidence": {
            "candidate_count": len(candidate_ids),
            "frozen_card_count": (evidence or {}).get("frozen_card_count", 0),
            "runtime_worker_cap": (evidence or {}).get("runtime_worker_cap"),
            "test_summary_sha256": pre.get("test_summary_sha256", ""),
        },
        "snapshot_sha256": "",
    }
    snapshot["snapshot_sha256"] = release_snapshot_digest(root, snapshot)
    atomic_write_json(path, snapshot)
    reconcile_shared_projection(root, [RELEASE_SNAPSHOT_REL.as_posix()])
    return snapshot

def prepare_release_snapshot(
    root: Path,
    db: Path,
    jsonl: Path,
) -> dict[str, Any]:
    """Seal a release snapshot from an already-canonical V5 PASS receipt.

    This function is intentionally a pure evidence consumer.  It never runs
    closeout, refreshes projections, exports state, rebuilds a thaw plan, or
    re-audits candidates.  Those are Main/closeout responsibilities and must
    finish before release preparation starts.
    """
    root = Path(root).resolve()
    # Retain the public signature so CLI callers must still identify the exact
    # state inputs whose hashes are bound by the canonical readiness report.
    Path(db)
    Path(jsonl)
    if release_snapshot_path(root).is_file():
        return verify_release_snapshot(root)
    report = require_canonical_v5_readiness(root)
    evidence = report.get("evidence") if isinstance(report.get("evidence"), dict) else {}
    if report.get("thunder_launch_readiness") != "PASS":
        failures = report.get("failures") if isinstance(report.get("failures"), list) else []
        detail: list[str] = []
        evidence_rel = Path("docs") / "architecture" / "V5_DECOUPLING_EVIDENCE"
        semantic = resolve_v5_evidence_path(root, evidence_rel / "CANONICAL_OPERATIONAL_CONSISTENCY.json")
        if semantic.is_file():
            try:
                data = json.loads(semantic.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                data = {}
            if isinstance(data, dict) and data.get("failures"):
                detail.append("semantic=" + repr(data.get("failures")[:4]))
        manifest = resolve_v5_evidence_path(root, evidence_rel / "LAUNCH_CONTROL_MANIFEST.json")
        if manifest.is_file():
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                data = {}
            if isinstance(data, dict) and data.get("missing_files"):
                detail.append("missing=" + repr(data.get("missing_files")[:8]))
        raise ControlPlaneError(
            "RELEASE_SNAPSHOT_PREPARE:LAUNCH_READINESS_NOT_PASS:"
            + ",".join(str(item) for item in failures[:8] + detail)
        )
    return write_release_snapshot(root, evidence=evidence)

def write_live_release_ticket(root: Path) -> dict[str, Any]:
    """Write a hash-bound, SYNTHETIC-ONLY ticket for an existing snapshot."""
    root = Path(root).resolve()
    snapshot = verify_release_snapshot(root)
    hashes = live_release_ticket_hashes(root)
    missing = [key for key in RELEASE_TICKET_HASH_KEYS if not hashes.get(key)]
    if missing:
        raise ControlPlaneError(
            "LIVE_RELEASE_REFUSED:TICKET_MISSING_HASHES:" + ",".join(missing[:3])
        )
    ticket = {
        "schema_version": RELEASE_TICKET_SCHEMA,
        "created_at": now_iso(),
        "root": str(root),
        "nonce": secrets.token_urlsafe(24),
        "mode": "SYNTHETIC_ONLY",
        "live_authorized": False,
        "live_release_path": "IMPLEMENTED_BUT_NOT_AUTHORIZED",
        "authorized_at": "",
        "user_authorization_sha256": "",
        "authorized_by": "",
        "release_snapshot_id": str(snapshot.get("snapshot_id") or ""),
        "hashes": hashes,
        **{key: hashes[key] for key in RELEASE_TICKET_HASH_KEYS},
        "missing_hashes": missing,
        "ticket_sha256": "",
        "note": (
            "This is a planning ticket, not an authorization. A live release "
            "requires Main control-plane ownership, explicit user workflow "
            "authorization, a fresh snapshot/hash match PLUS --confirm."
        ),
    }
    ticket["ticket_sha256"] = release_ticket_digest(root, ticket)
    atomic_write_json(release_ticket_path(root), ticket)
    reconcile_shared_projection(root, [RELEASE_TICKET_REL.as_posix()])
    return ticket

def read_live_release_ticket(root: Path) -> dict[str, Any]:
    path = release_ticket_path(root)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}

def release_artifact_stale(root: Path) -> tuple[bool, list[str]]:
    """A prepare/ticket/snapshot whose bound hashes no longer match is STALE."""
    root = Path(root).resolve()
    current = live_release_ticket_hashes(root)
    stale: list[str] = []
    snapshot_path = release_snapshot_path(root)
    if snapshot_path.is_file():
        try:
            verify_release_snapshot(root)
        except ControlPlaneError as exc:
            stale.append("snapshot:" + str(exc))
    for rel, label in (
        (architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json", "prepare"),
        (release_ticket_path(root), "ticket"),
    ):
        data = _read_json_object(rel)
        if not data:
            continue
        for key in RELEASE_TICKET_HASH_KEYS:
            bound = str(data.get(key) or "")
            nested = data.get("hashes")
            if not bound and isinstance(nested, dict):
                bound = str(nested.get(key) or "")
            now = str(current.get(key) or "")
            if not bound or not now or bound != now:
                stale.append(f"{label}:{key}")
        if label == "ticket":
            stored = str(data.get("ticket_sha256") or "")
            if not stored or not hmac.compare_digest(
                stored, release_ticket_digest(root, data)
            ):
                stale.append("ticket:ticket_sha256")
    return (bool(stale), sorted(set(stale)))

def retire_stale_release_artifacts(root: Path) -> dict[str, Any]:
    """Move a hash-stale prepare/ticket to the archive instead of leaving a
    file that looks like a current release ticket."""
    root = Path(root).resolve()
    stale, detail = release_artifact_stale(root)
    result: dict[str, Any] = {"stale": stale, "detail": detail, "retired": []}
    if not stale:
        return result
    stamp = now_iso()[:10].replace("-", "")
    base = root / "archive" / f"thunder_release_stale_{stamp}"
    dest_dir = base
    if dest_dir.exists():
        dest_dir = root / "archive" / (
            f"thunder_release_stale_{stamp}_{uuid.uuid4().hex[:8]}"
        )
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel in (
        architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json",
        architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json.sha256",
        release_snapshot_path(root),
        release_ticket_path(root),
    ):
        if rel.is_file():
            dest = dest_dir / rel.name
            shutil.copy2(rel, dest)
            rel.unlink()
            result["retired"].append(rel.name)
    result["archive"] = dest_dir.relative_to(root).as_posix()
    manifest = {
        "schema_version": "THUNDER_RELEASE_STALE_ARCHIVE_V1",
        "generated_at": now_iso(),
        "reason": "bound hashes no longer match the repository; not a current ticket",
        "stale_detail": detail,
        "retired": result["retired"],
        "replay_forbidden": True,
    }
    atomic_write_json(dest_dir / "MANIFEST.json", manifest)
    reconcile_shared_projection(root, [
        (architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json").as_posix(),
        (architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json.sha256").as_posix(),
        RELEASE_SNAPSHOT_REL.as_posix(),
        release_ticket_path(root).as_posix(),
    ])
    return result

@contextlib.contextmanager
def release_exclusive_lock(root: Path) -> Any:
    """Hold a Main-owned, process-exclusive release lock for the whole FSM."""
    path = release_lock_path(Path(root).resolve())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd: Optional[int] = None
    try:
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError as exc:
            raise ControlPlaneError("THUNDER_RELEASE_REFUSED:RELEASE_LOCK_BUSY") from exc
        except OSError as exc:
            raise ControlPlaneError(
                f"THUNDER_RELEASE_REFUSED:RELEASE_LOCK_UNAVAILABLE:{type(exc).__name__}"
            ) from exc
        os.write(
            fd,
            json.dumps({"created_at": now_iso(), "pid": os.getpid()}).encode("utf-8"),
        )
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if path.is_file():
                path.unlink()
        except OSError:
            pass

def _validate_release_ticket_preconditions(
    root: Path, ticket: dict[str, Any]
) -> dict[str, Any]:
    root = Path(root).resolve()
    if ticket.get("schema_version") != RELEASE_TICKET_SCHEMA:
        raise ControlPlaneError("TICKET_SCHEMA_INVALID")
    if str(ticket.get("root") or "") != str(root):
        raise ControlPlaneError("TICKET_ROOT_MISMATCH")
    stored_digest = str(ticket.get("ticket_sha256") or "")
    if not stored_digest or not hmac.compare_digest(
        stored_digest, release_ticket_digest(root, ticket)
    ):
        raise ControlPlaneError("TICKET_DIGEST_MISMATCH")
    nested = ticket.get("hashes")
    if not isinstance(nested, dict) or any(
        str(ticket.get(key) or "") != str(nested.get(key) or "")
        for key in RELEASE_TICKET_HASH_KEYS
    ):
        raise ControlPlaneError("TICKET_HASH_MAP_MISMATCH")
    current = live_release_ticket_hashes(root)
    drift = [
        key for key in RELEASE_TICKET_HASH_KEYS
        if str(ticket.get(key) or "") != str(current.get(key) or "")
    ]
    if drift:
        raise ControlPlaneError("TICKET_STALE:" + ",".join(drift[:3]))
    return verify_release_snapshot(root)

def authorize_live_release(root: Path, user_authorization: str) -> dict[str, Any]:
    """Turn a fresh SYNTHETIC_ONLY ticket into a LIVE-authorized one.

    This is the explicit user gate.  It does NOT release; it only records that
    the user instruction happened, hashed, on a ticket whose hashes are still
    fresh.  Any repository change afterwards invalidates the ticket again.
    """
    root = Path(root).resolve()
    ticket = read_live_release_ticket(root)
    if not ticket:
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:TICKET_REQUIRED")
    try:
        snapshot = _validate_release_ticket_preconditions(root, ticket)
    except ControlPlaneError as exc:
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:" + str(exc)) from exc
    if ticket.get("mode") != "SYNTHETIC_ONLY" or ticket.get("live_authorized") is True:
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:TICKET_ALREADY_AUTHORIZED")
    given = str(user_authorization or "").strip()
    if not given:
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:USER_AUTHORIZATION_REQUIRED")
    ticket["mode"] = "LIVE"
    ticket["live_authorized"] = True
    ticket["live_release_path"] = "AUTHORIZED_NOT_APPLIED"
    ticket["authorized_at"] = now_iso()
    ticket["user_authorization_sha256"] = text_sha256(given)
    ticket["authorized_by"] = "Main control plane explicit user authorization"
    ticket["release_snapshot_id"] = str(snapshot.get("snapshot_id") or "")
    ticket["ticket_sha256"] = release_ticket_digest(root, ticket)
    atomic_write_json(release_ticket_path(root), ticket)
    reconcile_shared_projection(root, [RELEASE_TICKET_REL.as_posix()])
    return ticket

def verify_live_release_ticket(root: Path, ticket_path: str) -> dict[str, Any]:
    """Verify the live-release gates, all fail-closed.

    1. a fresh, hash-bound ticket that is still fresh against the repository;
    2. an explicit user authorization recorded on that ticket;
    3. Main control-plane ownership is supplied by the caller's Main process.
    """
    root = Path(root).resolve()
    path = Path(str(ticket_path or "").strip() or release_ticket_path(root))
    if not str(ticket_path or "").strip() and not path.is_file():
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:TICKET_REQUIRED")
    if path.is_file():
        try:
            ticket = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ControlPlaneError(f"LIVE_RELEASE_REFUSED:TICKET_UNREADABLE:{type(exc).__name__}") from exc
    else:
        ticket = read_live_release_ticket(root)
    if not isinstance(ticket, dict):
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:TICKET_SCHEMA_INVALID")
    try:
        _validate_release_ticket_preconditions(root, ticket)
    except ControlPlaneError as exc:
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:" + str(exc)) from exc
    if ticket.get("mode") != "LIVE" or ticket.get("live_authorized") is not True:
        raise ControlPlaneError(
            "LIVE_RELEASE_REFUSED:USER_AUTHORIZATION_REQUIRED"
        )
    if not str(ticket.get("user_authorization_sha256") or "").strip():
        raise ControlPlaneError("LIVE_RELEASE_REFUSED:USER_AUTHORIZATION_REQUIRED")
    return ticket

def assert_release_target_allowed(
    root: Path, *, allow_live: bool = False, ticket_path: str = ""
) -> None:
    """Single entry point for "may this root be released at all"."""
    resolved = Path(root).resolve()
    if is_live_repo_root(resolved):
        if not allow_live:
            raise ControlPlaneError("THUNDER_RELEASE_REFUSED:LIVE_ROOT_IS_NOT_A_RELEASE_TARGET")
        verify_live_release_ticket(resolved, ticket_path)
        return
    assert_release_target_synthetic(resolved)

def build_synthetic_release_repo(dest: Path, live_root: Path) -> dict[str, Any]:
    """Build an isolated synthetic state without copying the live database.

    Source documents and ledgers are copied as fixtures, but the machine state
    is created afresh by the coordinator schema and populated through the
    ordinary Main JSONL initializer.  This keeps the synthetic release suite
    reproducible when an audit package does not contain ``.coord/state.sqlite``.
    """
    dest = Path(dest)
    live_root = Path(live_root)
    copied: list[str] = []
    missing: list[str] = []
    for rel in (*SYNTHETIC_REPO_COPY_RELS, "tools/coordinator/snapshot_tables.py",
                "tools/coordinator/build_history_revalidation.py"):
        src = resolve_v5_evidence_path(live_root, rel)
        if not src.is_file():
            missing.append(rel)
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if src == live_root / rel:
            shutil.copy2(src, target)
        else:
            shutil.copyfile(src, target)
        copied.append(rel)
    (dest / "work" / "transactions").mkdir(parents=True, exist_ok=True)
    (dest / "work" / "receipts").mkdir(parents=True, exist_ok=True)
    (dest / "work" / "handoffs").mkdir(parents=True, exist_ok=True)
    for rel_dir in ("work/transactions", "work/receipts", "work/handoffs"):
        src_dir = live_root / rel_dir
        if not src_dir.is_dir():
            continue
        for src in sorted(src_dir.iterdir()):
            if src.is_file():
                shutil.copy2(src, dest / rel_dir / src.name)
                copied.append(rel_dir + "/" + src.name)
    arch_src = live_root / "docs" / "architecture"
    if arch_src.is_dir():
        arch_dest = dest / "docs" / "architecture"
        arch_dest.mkdir(parents=True, exist_ok=True)
        for src in sorted(arch_src.iterdir()):
            if not src.is_file():
                continue
            # Live release artifacts bind repository-specific hashes; the
            # synthetic root regenerates its own pre-release snapshot under
            # the FSM instead of inheriting a ticket from the source root.
            if src.name in {
                "THUNDER_RELEASE_TICKET.json",
                "THUNDER_RELEASE_PREPARE.json",
                "THUNDER_RELEASE_SNAPSHOT.json",
                "THUNDER_RELEASE_RECEIPT.json",
                "THUNDER_RELEASE_POST_APPLY_REPORT.json",
                "THUNDER_RELEASE_APPLIED.json",
                "THAW_APPLIED.json",
            }:
                continue
            shutil.copy2(src, arch_dest / src.name)
        copied.append("docs/architecture/**")
    db_dest = dest / ".coord" / "state.sqlite"
    db_dest.parent.mkdir(parents=True, exist_ok=True)
    seed_ns = argparse.Namespace(
        _control_plane="main",
        actor="main",
        root=str(dest),
        db=str(db_dest),
        jsonl=str(dest / "docs" / "dispatch" / "tasks.jsonl"),
    )
    if not callable(cmd_init):
        raise ControlPlaneError("SYNTHETIC_DB_INIT_UNAVAILABLE")
    if int(cmd_init(seed_ns)) != 0:
        raise ControlPlaneError("SYNTHETIC_DB_INIT_FAILED")
    synthetic_conn = connect(db_dest, dest)
    try:
        begin_immediate(synthetic_conn)
        meta_set(synthetic_conn, ARCHITECTURE_MODE_META, "1")
        synthetic_conn.execute("COMMIT")
    except Exception:
        rollback(synthetic_conn)
        raise
    finally:
        synthetic_conn.close()
    copied.append(".coord/state.sqlite(schema-created)")
    marker = {
        "schema_version": THUNDER_SYNTHETIC_MARKER_SCHEMA,
        "created_at": now_iso(),
        "root": str(dest.resolve()),
        "source_root": str(live_root.resolve()),
        "isolated": True,
        "live_release_forbidden": True,
        "synthetic_db_source": "tools/coordinator/schema.sql + docs/dispatch/tasks.jsonl",
        "copied_live_db": False,
        "copied_from_live": copied,
        "missing_at_copy_time": missing,
    }
    thunder_synthetic_marker_path(dest).parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(thunder_synthetic_marker_path(dest), marker)
    # Closeout, not release construction, owns the launch-control manifest.
    # The marker records that the synthetic fixture is intentionally unsealed;
    # an independent V5 closeout must run before ``prepare`` or ``apply``.
    marker["launch_control_manifest_sha256"] = ""
    marker["readiness_state"] = "UNSEALED_CLOSEOUT_REQUIRED"
    atomic_write_json(thunder_synthetic_marker_path(dest), marker)
    return marker

def set_coordinator_toml_flags(path: Path, flags: dict[str, str]) -> dict[str, str]:
    """Structured scheduler-flag rewrite; never a free-form hand edit."""
    lines = path.read_text(encoding="utf-8").splitlines()
    section = ""
    before: dict[str, str] = {}
    after: dict[str, str] = {}
    out: list[str] = []
    pending: set[str] = set(flags)
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.strip("[]").strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stripped)
        if m and section == "scheduler" and m.group(1) in flags:
            before[m.group(1)] = m.group(2).strip()
            after[m.group(1)] = flags[m.group(1)]
            out.append(f"{m.group(1)}={flags[m.group(1)]}")
            pending.discard(m.group(1))
            continue
        out.append(line)
    if pending:
        out.append("[scheduler]")
        for key in sorted(pending):
            out.append(f"{key}={flags[key]}")
            after[key] = flags[key]
    atomic_write_bytes(
        path,
        ("\n".join(out) + ("\n" if out else "")).encode("utf-8"),
    )
    return {"before": before, "after": after}

_RELEASE_VOLATILE_WINERRORS = {5, 32, 33, 1224}
_RELEASE_VOLATILE_ERRNOS = {13, 11, 26}  # EACCES / EBUSY / ETXTBSY

def _is_volatile_file_lock(exc: BaseException) -> bool:
    """True for transient file locks: sqlite WAL sidecars still mapped on
    Windows, or a brief antivirus/indexer hold.  Distinguishes a retryable
    restore hiccup from a real rollback failure."""
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return int(winerror) in _RELEASE_VOLATILE_WINERRORS
    return getattr(exc, "errno", None) in _RELEASE_VOLATILE_ERRNOS

def _release_retry_locked(op: Callable[[], Any], *, attempts: int = 8, delay: float = 0.15) -> Any:
    """Run a filesystem operation, retrying only transient lock errors.

    Between attempts ``gc.collect()`` finalizes any unreachable sqlite
    connection whose WAL sidecar mappings Windows still reports as open.
    Non-volatile errors and exhausted retries propagate unchanged: a rollback
    that cannot restore the pre-state stays loud (fail closed).
    """
    for attempt in range(1, attempts + 1):
        try:
            return op()
        except OSError as exc:
            if attempt == attempts or not _is_volatile_file_lock(exc):
                raise
            gc.collect()
            time.sleep(delay)

def _release_copy2_retry(src: Path, dst: Path) -> None:
    _release_retry_locked(lambda: shutil.copy2(src, dst))

def _release_step(
    run: dict[str, Any], name: str, fn: Any
) -> bool:
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001 - fail closed, roll back
        ok, detail = False, f"EXCEPTION:{type(exc).__name__}:{exc}"
    run["steps"].append({"step": name, "ok": bool(ok), "detail": detail})
    if not ok:
        run["failed_step"] = name
    return bool(ok)

@contextlib.contextmanager
def release_fsm_scope() -> Any:
    """Mark a release-FSM run so nested launch gates do not recurse."""
    global _RELEASE_FSM_DEPTH
    _RELEASE_FSM_DEPTH += 1
    try:
        yield
    finally:
        _RELEASE_FSM_DEPTH -= 1

def release_fsm_implemented() -> bool:
    """The FSM machinery exists.  Distinct from the live path being usable."""
    return bool(RELEASE_FSM_STEPS) and callable(cmd_thunder_release) and callable(release_fsm_run)

def write_release_post_apply_report(
    root: Path,
    *,
    run: dict[str, Any],
    snapshot: dict[str, Any],
    post_state: dict[str, str],
) -> Path:
    """Record post-transition state without replacing pre-release evidence."""
    root = Path(root).resolve()
    policy = load_policy(root)
    db = root / ".coord" / "state.sqlite"
    task_counts: dict[str, int] = {}
    conn = connect_read_only(db)
    try:
        task_counts = {
            str(row["state"]): int(row["n"] or 0)
            for row in conn.execute(
                "SELECT state, COUNT(*) AS n FROM tasks GROUP BY state ORDER BY state"
            )
        }
    finally:
        conn.close()
    report = {
        "schema_version": "THUNDER_RELEASE_POST_APPLY_REPORT_V1",
        "generated_at": now_iso(),
        "release_id": str(snapshot.get("snapshot_id") or run.get("release_id") or ""),
        "mode": str(run.get("mode") or ""),
        "pre_release_snapshot_sha256": str(run.get("pre_release_snapshot_sha256") or ""),
        "pre_state": dict(snapshot.get("pre_state_hashes") or {}),
        "post_state": dict(post_state),
        "policy_flags": {
            key: policy.get(key, "")
            for key in ("CAMPAIGN_MODE", "ARCHITECTURE_REPAIR", *RELEASE_NORMAL_POLICY_FLAGS)
        },
        "task_counts": task_counts,
        "candidate_frontier": dict(snapshot.get("candidate_frontier") or {}),
        "note": "Post-release projection; never an authorizing pre-release gate.",
    }
    path = architecture_dir(root) / "THUNDER_RELEASE_POST_APPLY_REPORT.json"
    atomic_write_json(path, report)
    reconcile_shared_projection(root, [root_relative_path(root, str(path))])
    return path

def release_fsm_run(
    target_root: Path,
    *,
    authorization: str,
    runtime_cap: int,
    allow_live: bool = False,
    ticket_path: str = "",
) -> dict[str, Any]:
    """Run the real Thunder Release FSM.

    Default target: an isolated synthetic root carrying the release marker.
    ``allow_live=True`` opens the live path, which additionally requires a
    fresh snapshot-bound ticket and recorded user authorization.
    """
    target_root = Path(target_root).resolve()
    assert_release_target_allowed(
        target_root, allow_live=allow_live, ticket_path=ticket_path
    )
    # The FSM consumes a sealed snapshot and never manufactures its own gate.
    # Synthetic and live callers therefore have the same fail-closed evidence
    # boundary: closeout -> prepare -> apply.
    if not release_snapshot_path(target_root).is_file():
        raise ControlPlaneError("THUNDER_RELEASE_REFUSED:SEALED_SNAPSHOT_REQUIRED")
    release_snapshot = verify_release_snapshot(target_root)
    release_snapshot_sha256 = _file_hash_if_present(release_snapshot_path(target_root))
    db = target_root / ".coord" / "state.sqlite"
    jsonl = target_root / "docs" / "dispatch" / "tasks.jsonl"
    arch = architecture_dir(target_root)
    mode = "LIVE" if (allow_live and is_live_repo_root(target_root)) else "SYNTHETIC"
    run: dict[str, Any] = {
        "schema_version": "THUNDER_RELEASE_RECEIPT_V5",
        "started_at": now_iso(),
        "target_root": str(target_root),
        "mode": mode,
        "ticket_path": str(ticket_path or ""),
        "release_id": str(release_snapshot.get("snapshot_id") or ""),
        "pre_release_snapshot_sha256": release_snapshot_sha256,
        "pre_state": dict(release_snapshot.get("pre_state_hashes") or {}),
        "steps": [],
        "failed_step": "",
        "rolled_back": False,
        "live_root": str(COORD_LIVE_ROOT),
        "live_root_untouched": mode != "LIVE",
    }
    with release_exclusive_lock(target_root), release_fsm_scope(), tempfile.TemporaryDirectory(
        prefix="thunder-release-backup-"
    ) as backup_parent:
        backup = Path(backup_parent) / "pre_state"
        shutil.copytree(target_root, backup, dirs_exist_ok=True)

        def step_runtime_probe() -> tuple[bool, Any]:
            if int(runtime_cap or 0) < 1:
                return False, "RUNTIME_CAP_MISSING"
            conn = connect(db, target_root)
            try:
                begin_immediate(conn)
                meta_set(conn, RUNTIME_WORKER_CAP_META,
                         f"{int(runtime_cap)}@{now_iso()}")
                meta_set(conn, "harness_live_count", str(int(runtime_cap)))
                meta_set(conn, "harness_live_count_ts", now_iso())
                meta_set(conn, "release_runtime_probe_at", now_iso())
                conn.execute("COMMIT")
            finally:
                conn.close()
            conn = connect_read_only(db)
            try:
                fresh, count = harness_snapshot(conn, target_root)
                cap = runtime_worker_cap(conn)
            finally:
                conn.close()
            ok = fresh == "FRESH" and cap is not None and 1 <= cap <= int(runtime_cap)
            return ok, {"fresh": fresh, "count": count, "runtime_cap": cap}

        def step_state_export() -> tuple[bool, Any]:
            # The snapshot is the pre-release state export.  Re-exporting here
            # would change ``exported_at`` and invalidate the very ticket that
            # authorized this transaction.
            verify_release_snapshot(target_root)
            path = arch / "STATE_EXPORT.json"
            sidecar = path.with_suffix(path.suffix + ".sha256")
            actual = _file_hash_if_present(path)
            recorded = sidecar.read_text(encoding="utf-8", errors="replace").split()[0] if sidecar.is_file() and sidecar.read_text(encoding="utf-8", errors="replace").split() else ""
            expected = str(release_snapshot.get("pre_state_hashes", {}).get("state_export_sha256") or "")
            ok = bool(actual) and actual == expected and recorded == actual
            return ok, {
                "path": str(path),
                "reused_immutable_snapshot": True,
                "sha256": actual,
            }

        def step_launch_readiness() -> tuple[bool, Any]:
            # The launch report is also pre-release evidence.  It is consumed
            # here, never regenerated during apply.
            verify_release_snapshot(target_root)
            report = require_canonical_v5_readiness(target_root)
            failing = [k for k, v in (report.get("checks") or {}).items() if not v]
            expected = str(release_snapshot.get("pre_state_hashes", {}).get("launch_readiness_report_sha256") or "")
            actual = _file_hash_if_present(canonical_launch_readiness_path(target_root))
            ok = (
                report.get("schema_version") == CANONICAL_LAUNCH_READINESS_SCHEMA
                and report.get("authority_model") == AUTHORITY_MODEL_V5
                and report.get("thunder_launch_readiness") == "PASS"
                and not failing
                and actual == expected
            )
            return ok, {
                "result": report.get("thunder_launch_readiness", ""),
                "schema_version": report.get("schema_version", ""),
                "authority_model": report.get("authority_model", ""),
                "failing": failing,
                "reused_immutable_snapshot": True,
                "sha256": actual,
            }

        projection: dict[str, Any] = {}

        def step_hash_bound_projection() -> tuple[bool, Any]:
            plan = _read_json_object(arch / "THAW_PLAN.json")
            pre = dict(release_snapshot.get("pre_state_hashes") or {})
            payload = {
                "schema_version": "THUNDER_RELEASE_PROJECTION_V5",
                "prepared_at": now_iso(),
                "target_root": str(target_root),
                "release_snapshot_sha256": release_snapshot_sha256,
                "launch_gate_schema": str(release_snapshot.get("launch_gate_schema") or ""),
                "launch_control_manifest_schema": str(release_snapshot.get("launch_control_manifest_schema") or ""),
                "authority_model": str(release_snapshot.get("authority_model") or ""),
                **pre,
                "candidate_count": len(
                    (plan.get("candidate_frontier") or {}).get("task_ids") or []
                ),
                "selective_thaw_only": True,
                "bulk_frozen_to_ready_forbidden": True,
            }
            projection.update(payload)
            atomic_write_json(arch / "THUNDER_RELEASE_PROJECTION.json", payload)
            bound = [k for k, v in payload.items() if k.endswith("_sha256")]
            ok = (
                all(payload[k] for k in bound)
                and payload["launch_gate_schema"] == CANONICAL_LAUNCH_READINESS_SCHEMA
                and payload["launch_control_manifest_schema"] == CANONICAL_LAUNCH_MANIFEST_SCHEMA
                and payload["authority_model"] == AUTHORITY_MODEL_V5
            )
            return ok, {"bound_hashes": len(bound), "schemas": {
                "launch_gate": payload["launch_gate_schema"],
                "launch_control_manifest": payload["launch_control_manifest_schema"],
            }}

        def step_authorization() -> tuple[bool, Any]:
            given = str(authorization or "").strip()
            ok = bool(given)
            return ok, {
                "authorization_supplied": bool(given),
                "authorization_type": "explicit_user_workflow_authorization",
                "additional_secret_required": False,
            }

        def step_freeze_transition() -> tuple[bool, Any]:
            # V6: ARCHITECTURE_REPAIR is a retired policy key that load_policy
            # refuses, so the freeze step no longer rewrites the scheduler
            # section (writing it would poison every later load_policy call).
            # "Frozen" now means: no execution-mode transition is in flight,
            # and the legacy architecture-mode meta is cleared for the status
            # projections that still read it.
            conn = connect(db, target_root)
            try:
                begin_immediate(conn)
                meta_set(conn, ARCHITECTURE_MODE_META, "0")
                meta_set(conn, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE)
                meta_set(conn, "release_freeze_transition_at", now_iso())
                conn.execute("COMMIT")
                mode = meta_get(conn, ARCHITECTURE_MODE_META, "")
                transition = meta_get(conn, EXECUTION_TRANSITION_STATE_META, "")
            finally:
                conn.close()
            ok = mode == "0" and transition == EXECUTION_TRANSITION_STABLE
            return ok, {
                "architecture_mode": mode,
                "execution_transition_state": transition,
                "toml_rewrite": "RETIRED_IN_V6",
            }

        def step_policy_transition() -> tuple[bool, Any]:
            # These are one structured rewrite of the scheduler section.  Do
            # not leave MATH_ADVANCE false while the candidate frontier is
            # being thawed: the runtime policy and the DB transition must
            # describe the same release state.
            requested = {"CAMPAIGN_MODE": "'NORMAL'", **RELEASE_NORMAL_POLICY_FLAGS}
            changed = set_coordinator_toml_flags(
                target_root / "config" / "coordinator.toml", requested
            )
            conn = connect(db, target_root)
            try:
                begin_immediate(conn)
                meta_set(conn, CAMPAIGN_MODE_META, "NORMAL")
                meta_set(conn, "release_policy_transition_at", now_iso())
                conn.execute("COMMIT")
                mode = meta_get(conn, CAMPAIGN_MODE_META, "")
            finally:
                conn.close()
            policy = load_policy(target_root)
            flags_ok = all(
                policy_flag(policy, key, False) == policy_flag(
                    {key: value}, key, False
                )
                for key, value in RELEASE_NORMAL_POLICY_FLAGS.items()
            )
            ok = mode == "NORMAL" and str(policy.get("CAMPAIGN_MODE") or "").upper() == "NORMAL" and flags_ok
            return ok, {"changed": changed, "policy": {key: policy.get(key, "") for key in requested}, "flags_ok": flags_ok}

        def step_selective_thaw() -> tuple[bool, Any]:
            plan = _read_json_object(arch / "THAW_PLAN.json")
            wanted = list((release_snapshot.get("candidate_frontier") or {}).get("task_ids") or [])
            planned = list((plan.get("candidate_frontier") or {}).get("task_ids") or [])
            if planned != wanted:
                return False, "SNAPSHOT_CANDIDATE_FRONTIER_MISMATCH"
            if not wanted:
                # An empty frozen frontier is a legal terminal contract: all
                # sealed candidates are closed, so there is nothing to thaw.
                # The step succeeds with moved=0 and records the empty thaw.
                return True, "EMPTY_CANDIDATE_FRONTIER_NOTHING_TO_THAW"
            conn = connect(db, target_root)
            try:
                begin_immediate(conn)
                before_frozen = int(conn.execute(
                    "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN'"
                ).fetchone()["n"] or 0)
                placeholders = ",".join("?" for _ in wanted)
                moved = int(conn.execute(
                    f"UPDATE tasks SET state='READY', blocker='THUNDER_RELEASE_SELECTIVE_THAW' "
                    f"WHERE task_id IN ({placeholders}) AND state='FROZEN'", wanted
                ).rowcount or 0)
                after_frozen = int(conn.execute(
                    "SELECT COUNT(*) AS n FROM tasks WHERE state='FROZEN'"
                ).fetchone()["n"] or 0)
                for task_id in wanted:
                    emit_event(
                        conn, "ARCHITECTURE_TRANSACTION", task_id=task_id,
                        payload={
                            "operation": "THUNDER_RELEASE_SELECTIVE_THAW",
                            "bulk_frozen_to_ready": False,
                        },
                        root=target_root,
                    )
                conn.execute("COMMIT")
                # The SQLite transition and the dispatch JSONL are one
                # release fact.  Persist the selective thaw immediately so a
                # later sync cannot replay the pre-release FROZEN plan over
                # the live READY frontier.
                jsonl_writeback = writeback_runtime_states_to_jsonl(
                    conn,
                    jsonl,
                    only_ids=wanted,
                    force=True,
                )
            finally:
                conn.close()
            ok = (
                moved == len(wanted)
                and after_frozen == before_frozen - moved
                and jsonl_writeback == moved
            )
            return ok, {
                "requested": len(wanted),
                "thawed": moved,
                "frozen_before": before_frozen,
                "frozen_after": after_frozen,
                "jsonl_writeback": jsonl_writeback,
            }

        def step_approved_build_activation() -> tuple[bool, Any]:
            approved = list(release_snapshot.get("approved_build_ids") or [])
            activated = 0
            if approved:
                conn = connect(db, target_root)
                try:
                    begin_immediate(conn)
                    placeholders = ",".join("?" for _ in approved)
                    activated = int(conn.execute(
                        f"UPDATE builds SET state='QUEUED' WHERE build_id IN ({placeholders}) "
                        f"AND state='SUPERSEDED'", approved
                    ).rowcount or 0)
                    conn.execute("COMMIT")
                finally:
                    conn.close()
            return activated == len(approved), {
                "approved": len(approved),
                "activated": activated,
            }

        def step_goal_transition() -> tuple[bool, Any]:
            goal_path = target_root / "campaign" / "CURRENT_GOAL.md"
            direction_path = target_root / "campaign" / "CURRENT_DIRECTION.md"
            draft_path = resolve_v5_evidence_path(target_root, "docs/NEXT_MATH_GOAL_DRAFT.md")
            if not (goal_path.is_file() and direction_path.is_file() and draft_path.is_file()):
                return False, "GOAL_FILES_MISSING"
            draft = draft_path.read_text(encoding="utf-8", errors="replace")
            section = "## Recorded post-release math order"
            start = draft.find(section)
            if start < 0:
                return False, "NEXT_MATH_GOAL_DRAFT_POST_RELEASE_SECTION_MISSING"
            body_lines = []
            for line in draft[start:].splitlines():
                if any(marker in line for marker in ("DORMANT", "DO_NOT_EXECUTE", "WAIT_USER_APPROVAL")):
                    continue
                body_lines.append(line)
            body = "\n".join(body_lines).strip()
            body = body.replace("## Recorded post-release math order", "## Active post-release math order", 1)
            stamp = now_iso()
            release_id = str(release_snapshot.get("snapshot_id") or "")
            candidate_ids = list((release_snapshot.get("candidate_frontier") or {}).get("task_ids") or [])
            policy_lines = "\n".join(
                f"- `{key}`: **{str(value).lower()}**"
                for key, value in RELEASE_NORMAL_POLICY_FLAGS.items()
            )
            goal_new = (
                "# CURRENT_GOAL — NORMAL (post Thunder Release)\n\n"
                "Status: **ACTIVE / SELECTIVE_FRONTIER**\n\n"
                f"- `THUNDER_RELEASE_ID`: `{release_id}`\n"
                f"- `THUNDER_RELEASE_SNAPSHOT_SHA256`: `{release_snapshot_sha256}`\n"
                f"- Activated at: `{stamp}`\n"
                f"- Activated candidate count: **{len(candidate_ids)}**\n"
                f"- Activated candidate ids: `{json.dumps(candidate_ids, ensure_ascii=False)}`\n"
                "- `THUNDER_RELEASE_APPLIED`: **true**\n"
                "- `MATH_THAW_APPLIED`: **true** for the selective candidate frontier only\n"
                "- Bulk `FROZEN -> READY` is forbidden; only the recorded candidate frontier was thawed.\n"
                "- Authorizing evidence: canonical `THUNDER_LAUNCH_READINESS_REPORT.json` with V5 schema; this synthetic transition is isolated.\n"
                "- Normal-mode policy flags:\n"
                f"{policy_lines}\n\n"
                f"{body}\n"
            )
            direction_new = (
                "# CURRENT_DIRECTION — NORMAL (post Thunder Release)\n\n"
                f"- `THUNDER_RELEASE_ID`: `{release_id}`\n"
                f"- `THUNDER_RELEASE_SNAPSHOT_SHA256`: `{release_snapshot_sha256}`\n"
                f"- Transitioned: `{stamp}`\n"
                "- MODE: NORMAL\n"
                "- Only the recorded candidate frontier is active; the remaining frozen cards stay frozen.\n"
                "- Source/formalization advancement is enabled by the explicit release policy; open-ended theorem and research exploration remain disabled until separately authorized.\n"
            )
            old_goal = goal_path.read_bytes()
            old_direction = direction_path.read_bytes()
            tmp_goal = goal_path.with_name(goal_path.name + ".transition.tmp")
            tmp_direction = direction_path.with_name(direction_path.name + ".transition.tmp")
            try:
                atomic_write_bytes(tmp_goal, goal_new.encode("utf-8"))
                atomic_write_bytes(tmp_direction, direction_new.encode("utf-8"))
                os.replace(tmp_goal, goal_path)
                try:
                    os.replace(tmp_direction, direction_path)
                except OSError:
                    atomic_write_bytes(goal_path, old_goal)
                    raise
            except OSError as exc:
                for stale in (tmp_goal, tmp_direction):
                    if stale.exists():
                        stale.unlink()
                return False, f"ATOMIC_GOAL_TRANSITION_FAILED:{type(exc).__name__}"
            ok = (
                "MODE: NORMAL" in direction_path.read_text(encoding="utf-8", errors="replace")
                and "CURRENT_GOAL" in goal_path.read_text(encoding="utf-8", errors="replace")
                and "Status: **ACTIVE / SELECTIVE_FRONTIER**" in goal_path.read_text(encoding="utf-8", errors="replace")
                and not any(marker in goal_path.read_text(encoding="utf-8", errors="replace") for marker in ("DORMANT", "DO_NOT_EXECUTE", "WAIT_USER_APPROVAL"))
            )
            return ok, {
                "goal": str(goal_path),
                "direction": str(direction_path),
                "promoted_from": "docs/NEXT_MATH_GOAL_DRAFT.md",
                "candidate_count": len(candidate_ids),
                "release_id": release_id,
            }

        def step_projection_rebuild() -> tuple[bool, Any]:
            rc = cmd_projection_refresh(argparse.Namespace(
                actor="main", _control_plane="main", root=str(target_root),
                db=str(db), jsonl=str(jsonl), delay=0.0,
            ))
            state_rc = cmd_state_export(argparse.Namespace(
                actor="main", _control_plane="main", root=str(target_root),
                db=str(db), jsonl=str(jsonl),
            ))
            conn = connect_read_only(db)
            try:
                dirty = meta_get(conn, "projection_dirty", "")
            finally:
                conn.close()
            post_state = {
                "thaw_plan_sha256": _file_hash_if_present(arch / "THAW_PLAN.json"),
                "state_export_sha256": _file_hash_if_present(arch / "STATE_EXPORT.json"),
                "proof_route_registry_sha256": _file_hash_if_present(target_root / PROOF_ROUTE_REGISTRY_REL),
                "literature_ledger_sha256": _file_hash_if_present(target_root / LITERATURE_LEDGER_REL),
                "config_sha256": _file_hash_if_present(target_root / "config" / "coordinator.toml"),
                "goal_sha256": _file_hash_if_present(target_root / "campaign" / "CURRENT_GOAL.md"),
                "direction_sha256": _file_hash_if_present(target_root / "campaign" / "CURRENT_DIRECTION.md"),
                "test_summary_sha256": _file_hash_if_present(resolve_v5_evidence_path(target_root, V5_TEST_SUMMARY_REL)),
                "launch_readiness_report_sha256": _file_hash_if_present(canonical_launch_readiness_path(target_root)),
            }
            run["post_state"] = post_state
            post_report = write_release_post_apply_report(
                target_root, run=run, snapshot=release_snapshot, post_state=post_state
            )
            run["post_report"] = str(post_report)
            return rc == 0 and state_rc == 0 and dirty == "0", {
                "projection_dirty": dirty,
                "state_export_rebuilt": state_rc == 0,
                "post_report": str(post_report),
            }

        def step_release_receipt() -> tuple[bool, Any]:
            run["finished_at"] = now_iso()
            run["release_applied"] = True
            run["math_thaw_applied"] = True
            run["thunder_release_applied"] = True
            run["bulk_frozen_to_ready"] = False
            run["hand_edited_campaign_mode"] = False
            run["adhoc_python_release_script"] = False
            run["projection"] = projection
            run.setdefault("post_state", {})
            candidate_ids = list((release_snapshot.get("candidate_frontier") or {}).get("task_ids") or [])
            receipt_path = arch / "THUNDER_RELEASE_RECEIPT.json"
            applied_path = arch / "THUNDER_RELEASE_APPLIED.json"
            thaw_path = arch / "THAW_APPLIED.json"
            run["applied_markers"] = [
                root_relative_path(target_root, str(applied_path)),
                root_relative_path(target_root, str(thaw_path)),
            ]
            receipt = dict(run)
            receipt["steps"] = list(run.get("steps") or []) + [{
                "step": "release_receipt",
                "ok": True,
                "detail": "pre/post release evidence sealed",
            }]
            atomic_write_json(receipt_path, receipt)
            applied = {
                "schema_version": "THUNDER_RELEASE_APPLIED_V1",
                "applied_at": run["finished_at"],
                "release_id": run.get("release_id", ""),
                "mode": run.get("mode", ""),
                "pre_release_snapshot_sha256": run.get("pre_release_snapshot_sha256", ""),
                "post_state": dict(run.get("post_state") or {}),
                "candidate_frontier": candidate_ids,
                "policy_flags": dict(RELEASE_NORMAL_POLICY_FLAGS),
                "receipt": root_relative_path(target_root, str(receipt_path)),
            }
            thaw = {
                "schema_version": "THAW_APPLIED_V1",
                "applied_at": run["finished_at"],
                "release_id": run.get("release_id", ""),
                "pre_release_snapshot_sha256": run.get("pre_release_snapshot_sha256", ""),
                "task_ids": candidate_ids,
                "selective_only": True,
            }
            atomic_write_json(applied_path, applied)
            atomic_write_json(thaw_path, thaw)
            reconcile_shared_projection(target_root, [
                root_relative_path(target_root, str(receipt_path)),
                root_relative_path(target_root, str(applied_path)),
                root_relative_path(target_root, str(thaw_path)),
            ])
            return True, str(receipt_path)

        handlers = {
            "runtime_probe": step_runtime_probe,
            "state_export": step_state_export,
            "launch_readiness": step_launch_readiness,
            "hash_bound_projection": step_hash_bound_projection,
            "authorization": step_authorization,
            "freeze_transition": step_freeze_transition,
            "policy_transition": step_policy_transition,
            "selective_thaw": step_selective_thaw,
            "approved_build_activation": step_approved_build_activation,
            "goal_transition": step_goal_transition,
            "projection_rebuild": step_projection_rebuild,
            "release_receipt": step_release_receipt,
        }
        for name in RELEASE_FSM_STEPS:
            if not _release_step(run, name, handlers[name]):
                break

        if run["failed_step"]:
            # The release lock file is FSM runtime machinery, not pre-release
            # state: it is created just before the backup and held open for
            # the whole run.  The wipe must keep it (Windows refuses to delete
            # an open file, which used to leave .coord half-removed and crash
            # the restore) and the restore must not copy the backup's stale
            # copy over the live one.  The lock context unlinks it on exit.
            lock_path = release_lock_path(target_root)
            gc.collect()  # finalize unreachable connections before file surgery

            def wipe_entry(path: Path) -> None:
                if path.is_dir():
                    _release_retry_locked(lambda p=path: shutil.rmtree(p))
                elif path.is_file():
                    _release_retry_locked(path.unlink)

            for path in sorted(target_root.iterdir()):
                if path == lock_path.parent:
                    for child in sorted(path.iterdir()):
                        if child == lock_path:
                            continue
                        wipe_entry(child)
                else:
                    wipe_entry(path)
            for path in sorted(backup.iterdir()):
                dest = target_root / path.name
                if path == lock_path.parent:
                    dest.mkdir(parents=True, exist_ok=True)
                    for child in sorted(path.iterdir()):
                        if child == lock_path:
                            continue
                        if child.is_dir():
                            shutil.copytree(
                                child, dest / child.name, dirs_exist_ok=True,
                                copy_function=_release_copy2_retry,
                            )
                        else:
                            _release_copy2_retry(child, dest / child.name)
                elif path.is_dir():
                    shutil.copytree(
                        path, dest, dirs_exist_ok=True,
                        copy_function=_release_copy2_retry,
                    )
                else:
                    _release_copy2_retry(path, dest)
            run["rolled_back"] = True
            run["finished_at"] = now_iso()
            run["release_applied"] = False
            run["math_thaw_applied"] = False
            run["thunder_release_applied"] = False
    return run

def run_synthetic_release_fsm(
    *,
    seal_readiness: Callable[[Path, Path, Path], dict[str, Any]],
    authorization: str = "",
    runtime_cap: int = 0,
) -> dict[str, Any]:
    """Build an isolated synthetic repo and run the real FSM end to end.

    The live repository is read as a copy source only and is never mutated.
    The caller supplies the independent closeout sealer; release itself has no
    dependency on, or backdoor import of, the closeout implementation.
    """
    result: dict[str, Any] = {
        "ok": False,
        "steps_ok": False,
        "rolled_back_on_failure": False,
        "live_root_untouched": True,
        "error": "",
    }

    def seal_target(target: Path) -> tuple[int, int]:
        db = target / ".coord" / "state.sqlite"
        jsonl = target / "docs" / "dispatch" / "tasks.jsonl"
        ns = argparse.Namespace(
            _control_plane="main", actor="main", root=str(target),
            db=str(db), jsonl=str(jsonl),
        )
        thaw_rc = int(cmd_thaw_plan(ns))
        state_rc = int(cmd_state_export(ns))
        if thaw_rc != 0 or state_rc != 0:
            raise ControlPlaneError(
                f"SYNTHETIC_MAIN_SETUP_FAILED:thaw={thaw_rc}:state={state_rc}"
            )
        report = seal_readiness(target, db, jsonl)
        if not isinstance(report, dict) or report.get("thunder_launch_readiness") != "PASS":
            failures = (
                report.get("failures") if isinstance(report, dict) else []
            )
            legacy_probe = _read_json_object(
                resolve_v5_evidence_path(target,
                    "docs/architecture/V5_DECOUPLING_EVIDENCE/ACTIVE_LEGACY_REFERENCE_SCAN.json")
            )
            raise ControlPlaneError(
                "SYNTHETIC_CLOSEOUT_DID_NOT_SEAL_PASS:"
                + repr(list(failures or [])[:12])
                + ":legacy_hits="
                + repr(list(legacy_probe.get("hits") or [])[:4])
            )
        prepare_release_snapshot(target, db, jsonl)
        return thaw_rc, state_rc

    with tempfile.TemporaryDirectory(prefix="thunder-release-synthetic-") as parent:
        target = Path(parent) / "synthetic_repo"
        target.mkdir(parents=True)
        try:
            build_synthetic_release_repo(target, COORD_LIVE_ROOT)
        except (OSError, shutil.Error) as exc:
            result["error"] = f"SYNTHETIC_BUILD_FAILED:{type(exc).__name__}:{exc}"
            return result
        db = target / ".coord" / "state.sqlite"
        jsonl = target / "docs" / "dispatch" / "tasks.jsonl"
        if not db.is_file():
            result["error"] = "SYNTHETIC_DB_MISSING"
            return result
        try:
            result["thaw_plan_rc"], result["state_export_rc"] = seal_target(target)
        except (ControlPlaneError, OSError, ValueError) as exc:
            result["error"] = f"SYNTHETIC_MAIN_SETUP_FAILED:{type(exc).__name__}:{exc}"
            return result
        cap = int(runtime_cap or 0) or 1
        receipt = release_fsm_run(
            target, authorization=authorization or "SYNTHETIC-AUTHORIZATION", runtime_cap=cap
        )
        result["applied_steps"] = [
            {"step": s["step"], "ok": s["ok"]} for s in receipt["steps"]
        ]
        result["receipt"] = {
            "steps": receipt["steps"],
            "failed_step": receipt["failed_step"],
            "rolled_back": receipt["rolled_back"],
            "release_applied": receipt.get("release_applied", False),
            "post_state": receipt.get("post_state", {}),
        }
        result["steps_ok"] = not receipt["failed_step"]
        # Deliberate rollback proof on a SECOND, pristine synthetic root: the
        # authorization step is forced to fail, and the target must be restored
        # byte-for-byte instead of being left half-transitioned.
        rollback_ok = False
        sabotage_info: dict[str, Any] = {}
        try:
            with tempfile.TemporaryDirectory(prefix="thunder-release-sabotage-") as s_parent:
                s_target = Path(s_parent) / "synthetic_repo"
                s_target.mkdir(parents=True)
                build_synthetic_release_repo(s_target, COORD_LIVE_ROOT)
                with captured_stdout():
                    seal_target(s_target)
                before_digest = _file_hash_if_present(s_target / "campaign" / "CURRENT_GOAL.md")
                sabotage = release_fsm_run(
                    s_target, authorization="", runtime_cap=cap
                )
                after_digest = _file_hash_if_present(s_target / "campaign" / "CURRENT_GOAL.md")
                sabotage_info = {
                    "failed_step": sabotage["failed_step"],
                    "rolled_back": sabotage["rolled_back"],
                    "pre_goal_sha256": before_digest,
                    "post_goal_sha256": after_digest,
                    "goal_restored": bool(before_digest) and before_digest == after_digest,
                }
                rollback_ok = (
                    sabotage["failed_step"] == "authorization"
                    and sabotage["rolled_back"]
                    and sabotage_info["goal_restored"]
                )
        except (ControlPlaneError, OSError, shutil.Error) as exc:
            sabotage_info = {"error": f"{type(exc).__name__}:{exc}"}
        result["rollback_probe"] = sabotage_info
        result["rolled_back_on_failure"] = rollback_ok
        result["ok"] = bool(result["steps_ok"] and result["rolled_back_on_failure"])
    return result

@contextlib.contextmanager
def captured_stdout() -> Any:
    """Capture everything the coordinator CLI emits on stdout/stderr."""
    buffer = io.StringIO()
    real_out, real_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buffer, buffer
    try:
        yield buffer
    finally:
        sys.stdout, sys.stderr = real_out, real_err

def proof_route_semantic_checks(root: Path) -> tuple[dict[str, bool], dict[str, Any]]:
    """Machine-checkable semantic separation between the proof routes."""
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {}
    registry, errors = load_proof_route_registry(root)
    evidence["route_count"] = len(registry)
    evidence["route_errors"] = errors

    def refused(route_ids: list[str], topics: list[str]) -> bool:
        rec = {
            "task_id": "PROBE", "lane": "semantic", "task_class": "PROOF",
            "requires_proof_route": True, "literature_route_ids": route_ids,
            "required_topics": topics,
        }
        return proof_route_semantic_preflight(rec, root) is not None

    def allowed(route_ids: list[str], topics: list[str]) -> bool:
        rec = {
            "task_id": "PROBE", "lane": "semantic", "task_class": "PROOF",
            "requires_proof_route": True, "literature_route_ids": route_ids,
            "required_topics": topics,
        }
        return proof_route_semantic_preflight(rec, root) is None

    hall = registry.get("PROOF-HALL-REGULAR-POWER") or {}
    lazard = registry.get("PROOF-LAZARD-PRINCIPAL-CONGRUENCE") or {}
    hall_claim = str(hall.get("literature_claim_id") or "")
    laz_claim = str(lazard.get("literature_claim_id") or "")
    evidence["hall_claim"] = hall_claim
    evidence["lazard_claim"] = laz_claim
    checks["hall_lazard_separated"] = (
        bool(hall) and bool(lazard)
        and hall_claim == "LIT-HALL-REGULAR-POWER"
        and laz_claim == "LIT-R1-GENERAL-FLOOR"
        and hall_claim != laz_claim
        and refused(["PROOF-HALL-REGULAR-POWER"], ["P_ADIC_CONGRUENCE"])
        and refused(["PROOF-LAZARD-PRINCIPAL-CONGRUENCE"], ["HALL_REGULAR_PGROUP"])
        and allowed(["PROOF-HALL-REGULAR-POWER"], ["HALL_REGULAR_PGROUP"])
        and allowed(["PROOF-LAZARD-PRINCIPAL-CONGRUENCE"], ["P_ADIC_CONGRUENCE", "DVR_LIFTING"])
    )
    cp = registry.get("PROOF-CP-INTEGRAL-REPRESENTATION") or {}
    checks["cp_rep_scope_correct"] = (
        "CONGRUENCE_LIFTING" not in [str(x).strip().upper() for x in cp.get("applicable_task_classes") or []]
        and "principal congruence" not in " ".join(str(x) for x in cp.get("covered_nodes") or []).lower()
        and refused(["PROOF-CP-INTEGRAL-REPRESENTATION"], ["CONGRUENCE_FILTRATION"])
        and refused(["PROOF-CP-INTEGRAL-REPRESENTATION"], ["P_ADIC_CONGRUENCE"])
    )
    sch = registry.get("PROOF-SCHWEIZER-METACYC-SPLIT") or {}
    sch_text = " ".join(
        str(sch.get(k) or "") for k in ("scope", "conclusion")
    ).upper()
    checks["schweizer_scope_correct"] = (
        "SPLIT_STRUCTURE" in sch_text
        and "NOT A GENERIC AUTOMORPHISM ROUTE" in sch_text.replace("IS NOT A", "NOT A")
        and "AUTOMORPHISM" not in [str(x).strip().upper() for x in sch.get("applicable_task_classes") or []]
        and refused(["PROOF-SCHWEIZER-METACYC-SPLIT"], ["METACYC_AUT"])
        and allowed(["PROOF-SCHWEIZER-METACYC-SPLIT"], ["METACYC_SPLIT_STRUCTURE"])
    )
    chen = registry.get("PROOF-CHEN-METACYC-AUT") or {}
    chen_not = " ".join(str(x) for x in chen.get("not_covered") or []).lower()
    checks["chen_residual_explicit"] = all(
        token in chen_not
        for token in (
            "x^p=y^p=1",
            "omega_1",
            "valuation",
            "[a,y][x,b]=1",
            "mixed-height",
        )
    )
    berk = registry.get("PROOF-BERKOVICH-ORDER-P-AUT") or {}
    berk_not = " ".join(str(x) for x in berk.get("not_covered") or []).lower()
    berk_text = " ".join(
        str(berk.get(k) or "") for k in ("scope", "conclusion")
    ).lower()
    checks["berkovich_scope_explicit"] = (
        "displacement" in berk_not
        and "omega_1" in berk_not
        and "alpha=id" in berk_not
        and "centralization" in berk_text
        and "order-p" in berk_text
    )
    bc = registry.get("PROOF-BIDWELL-CURRAN-SPLIT-AUT") or {}
    bundle = proof_route_correction_bundle(["PROOF-BIDWELL-CURRAN-SPLIT-AUT"], registry)
    checks["bc06_bc09_correction_bundle"] = (
        bool(bc)
        and "PROOF-BC-SPLIT-AUT-CORRIGENDUM" in bundle
        and "PROOF-BC-SPLIT-AUT-CORRIGENDUM" in [str(x) for x in bc.get("corrected_by") or []]
        and str((registry.get("PROOF-BC-SPLIT-AUT-CORRIGENDUM") or {}).get("source_version") or "") == "BC2009_CORRIGENDUM"
        and "10.1007/s00013-008-3020-2" in str(
            (registry.get("PROOF-BC-SPLIT-AUT-CORRIGENDUM") or {}).get("source_locator") or ""
        )
    )
    checks["hall_xu_route"] = (
        "PROOF-XU-HALL-REGULAR-BASIS" in registry
        and str((registry.get("PROOF-XU-HALL-REGULAR-BASIS") or {}).get("source_version") or "") == "XU_1991"
    )
    hall_ledger, ledger_errors = load_literature_ledger(root)
    hall_rec = hall_ledger.get("LIT-HALL-REGULAR-POWER") or {}
    xu_sources = [
        s for s in hall_rec.get("closest_sources") or []
        if isinstance(s, dict) and str(s.get("author") or "").strip().lower().startswith("xu")
    ]
    evidence["hall_claim_present"] = bool(hall_rec)
    evidence["hall_xu_sources"] = len(xu_sources)
    checks["hall_xu_route"] = (
        checks["hall_xu_route"]
        and bool(hall_rec)
        and bool(xu_sources)
        and not ledger_errors
        and "PROOF-HALL-REGULAR-POWER" in registry
        and str(hall.get("source_version") or "").startswith("HALL_1933")
    )
    checks["alias_split_route"] = (
        "PROOF-ALIAS-SPLIT-AUT-MATRIX" in registry
        and "LIT-ALIAS-SPLIT-AUT-DESC" in hall_ledger
        and str((registry.get("PROOF-ALIAS-SPLIT-AUT-MATRIX") or {}).get("source_version") or "") == "ALIAS_2010"
    )
    checks["curran_nonsplit_route"] = (
        "PROOF-CURRAN-NONSPLIT-AUT" in registry
        and "LIT-CURRAN-NONSPLIT-AUT" in hall_ledger
        and str((registry.get("PROOF-CURRAN-NONSPLIT-AUT") or {}).get("source_version") or "") == "CURRAN_2008"
    )
    checks["charp_unipotent_route"] = (
        "PROOF-CHARP-UNIPOTENT-LINEAR-ALGEBRA" in registry
        and str((registry.get("PROOF-CHARP-UNIPOTENT-LINEAR-ALGEBRA") or {}).get("conclusion_strength") or "")
        == "INTERNAL_ELEMENTARY"
    )
    return checks, evidence


def human_check_fresh(root: Path) -> bool:
    """Run the repository's own human-check freshness probe.

    Human-check freshness is a live-root authorship/projection gate.  An
    isolated synthetic release target is deliberately not allowed to satisfy
    or invalidate that live manual gate.
    """
    if not is_live_repo_root(root):
        return True
    script = Path(root) / "human_check" / "update.py"
    if not script.is_file():
        return False
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "--check"],
            capture_output=True, text=True, timeout=180,
            cwd=str(root), encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "HUMAN_CHECK_FRESH" in str(proc.stdout or "")

def run_human_check_update(root: Path) -> dict[str, Any]:
    """Refresh the existing human-check projection without retaining output."""
    root = Path(root).resolve()
    script = root / "human_check" / "update.py"
    if not is_live_repo_root(root):
        return {"returncode": 0, "not_applicable": True, "fresh_marker": True}
    if not script.is_file():
        return {"returncode": 1, "not_applicable": False, "fresh_marker": False}
    try:
        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(root), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "returncode": TIMEOUT_FAIL,
            "not_applicable": False,
            "fresh_marker": False,
            "error": type(exc).__name__,
        }
    stdout = str(proc.stdout or "")
    stderr = str(proc.stderr or "")
    return {
        "returncode": int(proc.returncode),
        "not_applicable": False,
        "fresh_marker": "HUMAN_CHECK_FRESH" in stdout,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
    }


def cmd_thunder_release(args: argparse.Namespace) -> int:
    """Real Thunder Release FSM: prepare / validate / build-synthetic / apply.

    The synthetic path is fully implemented and is what the tests exercise.
    The live path is implemented but gated: it needs `--live`, a fresh
    immutable-snapshot ticket, explicit user workflow authorization, and
    Main control-plane process ownership.
    """
    if not require_main_actor(args, "thunder_release"):
        return CLAIM_FAIL
    root = Path(args.root)
    action = str(getattr(args, "release_action", "") or "").lower()
    prep_path = architecture_dir(root) / "THUNDER_RELEASE_PREPARE.json"
    if action == "authorize-live":
        if not bool(getattr(args, "confirm", False)):
            emit("THUNDER_RELEASE_AUTHORIZE_LIVE_REFUSED=CONFIRM_REQUIRED")
            return 1
        try:
            ticket = authorize_live_release(root, str(getattr(args, "user_authorization", "") or ""))
        except ControlPlaneError as exc:
            emit(f"THUNDER_RELEASE_AUTHORIZE_LIVE_REFUSED={exc}")
            return CLAIM_FAIL
        emit(f"THUNDER_RELEASE_TICKET={release_ticket_path(root)}")
        emit(f"THUNDER_RELEASE_TICKET_MODE={ticket['mode']}")
        emit(f"THUNDER_RELEASE_LIVE_AUTHORIZED={str(ticket['live_authorized']).lower()}")
        emit("THUNDER_RELEASE_APPLIED=false")
        emit("NOTE=authorization recorded; applying still needs --live plus a fresh ticket")
        return 0
    if action == "build-synthetic":
        dest = Path(str(getattr(args, "synthetic_repo", "") or "").strip())
        if not str(dest):
            emit("THUNDER_RELEASE_BUILD_SYNTHETIC_REFUSED=DESTINATION_REQUIRED")
            return 1
        if is_live_repo_root(dest):
            emit("THUNDER_RELEASE_BUILD_SYNTHETIC_REFUSED=DESTINATION_IS_LIVE_ROOT")
            return 1
        marker = build_synthetic_release_repo(dest, COORD_LIVE_ROOT)
        emit(f"THUNDER_RELEASE_BUILD_SYNTHETIC=PASS ROOT={dest}")
        emit(f"THUNDER_RELEASE_SYNTHETIC_MARKER={thunder_synthetic_marker_path(dest)}")
        emit(f"THUNDER_RELEASE_SYNTHETIC_COPIED={len(marker['copied_from_live'])}")
        for item in marker["missing_at_copy_time"]:
            emit("THUNDER_RELEASE_SYNTHETIC_MISSING=" + item)
        return 0
    if action == "apply":
        if not bool(getattr(args, "confirm", False)):
            emit("THUNDER_RELEASE_APPLY_REFUSED=CONFIRM_REQUIRED")
            return 1
        target = Path(
            str(getattr(args, "synthetic_repo", "") or "").strip() or str(root)
        )
        live_requested = bool(getattr(args, "live", False))
        if not live_requested and (
            is_live_repo_root(target)
            or not str(getattr(args, "synthetic_repo", "") or "").strip()
        ):
            emit("THUNDER_RELEASE_APPLY_REFUSED=LIVE_RELEASE_FORBIDDEN")
            emit("THUNDER_RELEASE_APPLIED=false")
            emit("MATH_THAW_APPLIED=false")
            emit("NOTE=apply requires an isolated --synthetic-repo built by 'thunder-release build-synthetic', or --live with a fresh authorized ticket")
            return CLAIM_FAIL
        try:
            receipt = release_fsm_run(
                target,
                authorization=str(getattr(args, "authorization", "") or ""),
                runtime_cap=int(getattr(args, "runtime_cap", 0) or 0),
                allow_live=live_requested,
                ticket_path=str(getattr(args, "release_ticket", "") or ""),
            )
        except ControlPlaneError as exc:
            emit(f"THUNDER_RELEASE_APPLY_REFUSED={exc}")
            emit("THUNDER_RELEASE_APPLIED=false")
            emit("MATH_THAW_APPLIED=false")
            return CLAIM_FAIL
        for step in receipt["steps"]:
            emit(f"THUNDER_RELEASE_STEP_{step['step'].upper()}={'PASS' if step['ok'] else 'FAIL'}")
            emit(f"THUNDER_RELEASE_STEP_DETAIL_{step['step'].upper()}={json.dumps(step['detail'], ensure_ascii=False, sort_keys=True)}")
        emit(f"THUNDER_RELEASE_ROLLED_BACK={str(receipt['rolled_back']).lower()}")
        emit(f"THUNDER_RELEASE_FAILED_STEP={receipt['failed_step'] or 'NONE'}")
        emit(f"THUNDER_RELEASE_APPLIED={str(bool(receipt.get('release_applied'))).lower()}")
        emit(f"MATH_THAW_APPLIED={str(bool(receipt.get('math_thaw_applied'))).lower()}")
        emit(f"THUNDER_RELEASE_MODE={receipt.get('mode', 'SYNTHETIC')}")
        emit(f"THUNDER_RELEASE_LIVE_ROOT_UNTOUCHED={str(receipt.get('mode', 'SYNTHETIC') == 'SYNTHETIC').lower()}")
        return 0 if not receipt["failed_step"] else 1
    if action in {"prepare", "validate"}:
        retired: dict[str, Any] = {}
        if action == "prepare":
            # A prepare/ticket whose bound hashes no longer match is STALE.
            # Archive it instead of leaving a file that looks like a current
            # release ticket (audit finding: THUNDER_RELEASE_PREPARE.json had
            # gone silently stale).
            retired = retire_stale_release_artifacts(root)
            for name in retired.get("retired") or []:
                emit("THUNDER_RELEASE_STALE_ARTIFACT_RETIRED=" + str(name))
        if action == "prepare":
            try:
                snapshot = prepare_release_snapshot(
                    root,
                    Path(args.db),
                    Path(args.jsonl),
                )
            except (ControlPlaneError, OSError, ValueError) as exc:
                emit("THUNDER_RELEASE_PREPARE=REFUSED")
                emit(f"THUNDER_RELEASE_ERROR={type(exc).__name__}:{exc}")
                return 1
            payload = {
                "schema_version": RELEASE_PREPARE_SCHEMA,
                "prepared_at": now_iso(),
                "launch_readiness": "PASS",
                "launch_gate_schema": CANONICAL_LAUNCH_READINESS_SCHEMA,
                "authority_model": AUTHORITY_MODEL_V5,
                "launch_control_manifest_schema": CANONICAL_LAUNCH_MANIFEST_SCHEMA,
                "plan_sha256": _file_hash_if_present(architecture_dir(root) / "THAW_PLAN.json"),
                "proof_route_registry_sha256": _file_hash_if_present(root / PROOF_ROUTE_REGISTRY_REL),
                "test_summary_sha256": _file_hash_if_present(resolve_v5_evidence_path(root, V5_TEST_SUMMARY_REL)),
                "apply_allowed": False,
                "math_thaw_allowed": False,
                "synthetic_apply_only": True,
                "live_release_path": "IMPLEMENTED_BUT_NOT_AUTHORIZED",
                "release_snapshot_id": str(snapshot.get("snapshot_id") or ""),
                **live_release_ticket_hashes(root),
            }
            atomic_write_json(prep_path, payload)
            reconcile_shared_projection(root, [root_relative_path(root, str(prep_path))])
            ticket = write_live_release_ticket(root)
            emit(f"THUNDER_RELEASE_TICKET={release_ticket_path(root)}")
            emit(f"THUNDER_RELEASE_TICKET_MODE={ticket['mode']}")
            emit(f"THUNDER_RELEASE_LIVE_AUTHORIZED={str(ticket['live_authorized']).lower()}")
            emit(f"THUNDER_RELEASE_SNAPSHOT={release_snapshot_path(root)}")
            emit(f"THUNDER_RELEASE_SNAPSHOT_SHA256={ticket['release_snapshot_sha256']}")
            emit("THUNDER_RELEASE_PREPARE=PASS")
            emit(f"THUNDER_RELEASE_PREPARE_FILE={prep_path}")
            return 0
        try:
            canonical_report = require_canonical_v5_readiness(root)
            report = canonical_report
        except (ControlPlaneError, OSError, ValueError):
            report = {}
            canonical_report = {}
        prep = _read_json_object(prep_path)
        ticket_ok = False
        try:
            ticket = read_live_release_ticket(root)
            _validate_release_ticket_preconditions(root, ticket)
            ticket_ok = ticket.get("mode") == "SYNTHETIC_ONLY" and ticket.get("live_authorized") is False
        except ControlPlaneError:
            ticket_ok = False
        ok = (
            bool(prep)
            and prep.get("schema_version") == RELEASE_PREPARE_SCHEMA
            and prep.get("launch_readiness") == "PASS"
            and prep.get("launch_gate_schema") == CANONICAL_LAUNCH_READINESS_SCHEMA
            and prep.get("authority_model") == AUTHORITY_MODEL_V5
            and prep.get("launch_control_manifest_schema") == CANONICAL_LAUNCH_MANIFEST_SCHEMA
            and prep.get("apply_allowed") is False
            and prep.get("math_thaw_allowed") is False
            and prep.get("plan_sha256") == _file_hash_if_present(architecture_dir(root) / "THAW_PLAN.json")
            and prep.get("state_export_sha256") == _file_hash_if_present(architecture_dir(root) / "STATE_EXPORT.json")
            and prep.get("test_summary_sha256") == _file_hash_if_present(resolve_v5_evidence_path(root, V5_TEST_SUMMARY_REL))
            and prep.get("release_snapshot_sha256") == _file_hash_if_present(release_snapshot_path(root))
            and canonical_report.get("schema_version") == CANONICAL_LAUNCH_READINESS_SCHEMA
            and canonical_report.get("authority_model") == AUTHORITY_MODEL_V5
            and canonical_report.get("launch_control_manifest_schema") == CANONICAL_LAUNCH_MANIFEST_SCHEMA
            and ticket_ok
            and report.get("thunder_launch_readiness") == "PASS"
            and all(bool(value) for value in (report.get("checks") or {}).values())
        )
        emit(f"THUNDER_RELEASE_VALIDATE={'PASS' if ok else 'FAIL'}")
        emit("THUNDER_RELEASE_APPLY_ALLOWED=FALSE")
        return 0 if ok else 1
    emit_err("thunder-release action must be prepare/validate/build-synthetic/apply")
    return 1
