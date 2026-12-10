#!/usr/bin/env python3
"""Provider-neutral continuation bridge for the finite-p-groups project.

The project owns the *decision*, while an agent shell owns only the wire
format.  This keeps Gemini/Claude/Cursor/Codex/Copilot/MiMo hooks thin and
avoids having multiple subtly different copies of the completion policy.

The bridge is deliberately read-only with respect to the coordinator state:
it reads the completion gate and SQLite in read-only mode, and writes only
hook telemetry/state under ``.coord`` and ``campaign/runtime``.  It never
claims a task, edits a registry, thaws a card, or launches Lean.

Canonical decisions:

``CONTINUE``
    The project still has an actionable frontier and the current shell may
    request one more model turn.
``WAIT_EXTERNAL``
    The project is not complete, but this hook cannot create the missing
    authority/evidence/task.  The shell is allowed to stop and the reason is
    recorded for the next session.
``STOP``
    Completion, explicit cancellation, manual stop, or a terminal external
    error allows the shell to stop.
``FAIL_CLOSED``
    The bridge could not establish a trustworthy project state.  It fails
    closed as a *stop decision* (never as a continuation), so a broken hook
    cannot manufacture progress.

This module has no third-party dependencies and is callable directly from a
hook command with one JSON object on stdin and one JSON object on stdout.
"""

from __future__ import annotations
from frontier_planning import continuation_snapshot, continuation_instructions
from stop_gate_state import stop_override

import argparse
import datetime as _datetime
import hashlib
import json
import os
import sqlite3
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = "AGENT_BRIDGE_EVENT_V1"
STATE_SCHEMA_VERSION = "AGENT_BRIDGE_STATE_V1"
DEFAULT_MAX_STALL_CONTINUES = 3
DEFAULT_HOST_LOOP_LIMIT = 8


import completion_claim_guard as _static_completion_claim_guard
import program_completion as _static_program_completion

class BridgeDecision(str, Enum):
    CONTINUE = "CONTINUE"
    WAIT_EXTERNAL = "WAIT_EXTERNAL"
    STOP = "STOP"
    FAIL_CLOSED = "FAIL_CLOSED"
    CONTEXT_ONLY = "CONTEXT_ONLY"


_EVENT_ALIASES = {
    "stop": "STOP",
    "modelstop": "STOP",
    "agentstop": "STOP",
    "afteragent": "STOP",
    "subagentstop": "SUBAGENT_STOP",
    "sessionstart": "SESSION_START",
    "sessionend": "SESSION_END",
    "sessionpre": "SESSION_START",
    "sessionpost": "SESSION_END",
    "sessionuserquerypre": "PROMPT",
    "sessionuserquerypost": "CONTEXT",
    "actorprestop": "STOP",
    "actorpoststop": "SUBAGENT_STOP",
    "beforeagent": "PROMPT",
    "userpromptsubmit": "PROMPT",
    "userpromptsubmitted": "PROMPT",
    "beforesubmitprompt": "PROMPT",
    "precompact": "CONTEXT",
    "postcompact": "CONTEXT",
    "context": "CONTEXT",
}

_USER_ABORT_REASONS = {
    "abort",
    "aborted",
    "cancelled",
    "canceled",
    "cancel",
    "canceled_by_host",
    "cancelled_by_host",
    "parent_cancelled",
    "parent_canceled",
    "parent_abort",
    "parent_stop",
    "session_cancelled",
    "session_canceled",
    "turn_cancelled",
    "turn_canceled",
    "cancelled_by_user",
    "canceled_by_user",
    "user_cancelled",
    "user_canceled",
    "user_close",
    "user_exit",
    "user_interrupt",
    "user_stop",
    "sigint",
    "sigterm",
    "interrupt",
}

# Hang/timeout telemetry from worker kill sweeps. These are not a user abort
# of the goal plane; only an explicit user_abort / true cancellation stops it.
_HANG_TELEMETRY_REASONS = {
    "killed",
    "kill",
    "timeout",
    "timeout_resource",
    "timed_out",
    "sigkill",
    "etimedout",
    "epipe",
    "econnreset",
    "aborterror",
}

# Natural / acceptable terminal reasons.  Host subagent delivery uses
# agent_done / success / partial; these must NOT be treated as runtime errors.
_NORMAL_STOP_REASONS = {
    "",
    "completed",
    "complete",
    "completd",  # historical typo tolerance
    "end_turn",
    "model_stop",
    "no_tool_call",
    "no_tool_calls",
    "max_steps_exceeded",
    "agent_done",
    "actor_done",
    "subagent_done",
    "done",
    "success",
    "partial",
    "failure",
    "failed",
    "error",
    "stopped",
    "stop",
    "idle",
    "finished",
    "delivered",
    "handoff",
    "handoff_written",
}

# Payload outcome/status tokens that mean the host cancelled this actor.
_CANCELLED_OUTCOMES = {
    "cancelled",
    "canceled",
    "cancel",
    "aborted",
    "abort",
    "killed",
    "interrupted",
    "interrupt",
}

_SUBAGENT_AGENT_TYPES = {
    "general",
    "explore",
    "build",
    "worker",
    "child",
}

_MAIN_AGENT_TYPES = {"", "main", "compaction", "summary", "title", "checkpoint-writer", "dream", "distill"}

_LIVE_TASK_STATES = (
    "CLAIMED",
    "RUNNING",
    "WAIT_REVIEW",
    "WAIT_PROMOTION",
    "WAIT_XCHECK",
)

_BUILD_QUEUE_STATES = ("QUEUED", "DEFERRED", "RUNNING")


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is None:
            continue
        try:
            reconf(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _now() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).isoformat()


def _token(value: Any) -> str:
    return "".join(ch for ch in str(value or "").strip().lower() if ch.isalnum())


def _first(payload: Mapping[str, Any], keys: Iterable[str], default: str = "") -> str:
    for key in keys:
        value = payload.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return default


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_provider(provider: str) -> str:
    value = _token(provider)
    aliases = {
        "antigravity": "antigravity",
        "gemini": "gemini",
        "geminicli": "gemini",
        "claude": "claude",
        "claudecode": "claude",
        "cursor": "cursor",
        "codex": "codex",
        "copilot": "copilot",
        "githubcopilot": "copilot",
        "mimo": "mimo",
        "mimocode": "mimo",
        "mimodesktop": "mimo",
        "xiaomimimo": "mimo",
    }
    return aliases.get(value, value or "generic")


def normalize_event(provider: str, payload: Mapping[str, Any], forced_event: str = "") -> Dict[str, Any]:
    """Normalize the small common subset needed by the decision engine.

    Transcript paths and full model responses are intentionally not copied to
    the normalized record.  Host transcript formats are not a project API and
    hook audit files should not become a second transcript store.
    """

    provider = normalize_provider(provider)
    host_event = _first(
        payload,
        ("hook_event_name", "hookEventName", "event", "event_name"),
        forced_event,
    )
    if not host_event and payload.get("terminationReason") is not None:
        host_event = "Stop"
    if not host_event and payload.get("stopReason") is not None:
        host_event = "AfterAgent" if provider == "gemini" else "Stop"
    canonical_event = _EVENT_ALIASES.get(_token(host_event), "STOP" if not host_event else "OTHER")

    session_id = _first(
        payload,
        ("session_id", "sessionId", "sessionID", "conversation_id", "conversationId"),
        "default-session",
    )
    conversation_id = _first(
        payload,
        ("conversation_id", "conversationId", "session_id", "sessionId"),
        session_id,
    )
    agent_id = _first(payload, ("agent_id", "agentId", "subagent_id", "subagentId"))
    turn_id = _first(
        payload,
        ("turn_id", "turnId", "generation_id", "generationId", "tool_call_id", "toolCallId"),
    )
    termination_reason = _first(
        payload,
        ("terminationReason", "stopReason", "stop_reason", "reason", "outcome", "status"),
    )
    termination_norm = termination_reason.lower().strip()
    status = _first(payload, ("status", "final_status", "finalStatus", "outcome")).lower()
    outcome = _first(payload, ("outcome", "status", "final_status", "finalStatus")).lower()
    hang_telemetry = (
        termination_norm in _HANG_TELEMETRY_REASONS
        or status in _HANG_TELEMETRY_REASONS
        or outcome in _HANG_TELEMETRY_REASONS
    )
    raw_cancelled = outcome in _CANCELLED_OUTCOMES or termination_norm in _CANCELLED_OUTCOMES or status in _CANCELLED_OUTCOMES
    # Hang/kill sweeps are not a real cancellation of the goal plane.
    cancelled = raw_cancelled and not hang_telemetry
    explicit_user_abort = _as_bool(payload.get("user_abort")) or _as_bool(payload.get("cancelled_by_user"))
    user_abort = explicit_user_abort or (raw_cancelled and not hang_telemetry) or (
        termination_norm in _USER_ABORT_REASONS and not hang_telemetry
    )

    error = payload.get("error", "")
    if isinstance(error, Mapping):
        error_text = _first(error, ("message", "name"))
    else:
        error_text = str(error or "").strip()

    agent_type = _first(
        payload,
        ("agentType", "agent_type", "agentKind", "agent_kind", "subagent_type", "subagentType"),
    ).lower()
    mode = _first(payload, ("mode", "actorMode", "actor_mode")).lower()
    agent_id_norm = (agent_id or "").strip().lower()
    explicit_subagent = _as_bool(payload.get("subagent")) or mode == "subagent"
    is_subagent = bool(
        explicit_subagent
        or (agent_type and agent_type not in _MAIN_AGENT_TYPES)
        or (agent_id_norm and agent_id_norm not in {"", "main"} and not agent_id_norm.startswith("main"))
    )
    # THUNDER child workers and Recovery hops must stop after delivery unless
    # the host/policy explicitly opts into force-continue.
    allow_force_continue = _as_bool(
        payload.get("allow_force_continue")
        or payload.get("force_subagent_continue")
        or payload.get("forceContinue")
    )
    model_id = _first(payload, ("model_id", "modelId", "model", "model_name", "modelName"))
    if not model_id and provider == "gemini":
        model_id = "gemini-3.8-flash"
    hook_version = _first(payload, ("hook_version", "hookVersion", "version")) or "AGENT_BRIDGE_HOOK_V2"
    nonce = _first(payload, ("nonce", "request_id", "requestId", "event_id", "eventId"))
    if not nonce:
        nonce = hashlib.sha256(f"{_now()}:{session_id}:{agent_id}:{turn_id}".encode("utf-8")).hexdigest()[:16]

    return {
        "schema_version": SCHEMA_VERSION,
        "provider": provider,
        "model_id": model_id or "generic-model",
        "hook_version": hook_version,
        "nonce": nonce,
        "host_event": host_event or "Stop",
        "event": canonical_event,
        "session_id": session_id,
        "conversation_id": conversation_id,
        "agent_id": agent_id,
        "agent_type": agent_type,
        "mode": mode,
        "is_subagent": is_subagent,
        "allow_force_continue": allow_force_continue,
        "turn_id": turn_id,
        "cwd": _first(payload, ("cwd", "working_directory", "workspaceRoot")),
        "termination_reason": termination_reason,
        "termination_reason_normalized": termination_norm,
        "status": status,
        "outcome": outcome,
        "cancelled": cancelled,
        "user_abort": user_abort,
        "explicit_user_abort": explicit_user_abort,
        "hang_telemetry": hang_telemetry,
        "error": error_text,
        "stop_hook_active": _as_bool(payload.get("stop_hook_active")) or (
            provider == "antigravity" and _as_int(_first(payload, ("executionNum", "execution_num"), 0)) > 1
        ),
        "loop_count": _as_int(
            _first(
                payload,
                (
                    "loop_count",
                    "loopCount",
                    "continuation_count",
                    "executionNum",
                    "execution_num",
                    "invocationNum",
                    "invocation_num",
                ),
                0,
            )
        ),
        "execution_num": _as_int(_first(payload, ("executionNum", "execution_num"), 0)),
        "source": _first(payload, ("source", "trigger")),
        "host_can_spawn": _as_bool(payload.get("host_can_spawn", allow_force_continue)),
        "host_can_schedule": _as_bool(payload.get("host_can_schedule")),
        "host_can_wakeup": _as_bool(payload.get("host_can_wakeup", allow_force_continue)),
        "quota_scope": str(payload.get("quota_scope") or "unknown"),
    }


def _candidate_paths(payload: Mapping[str, Any], explicit_root: Optional[str]) -> List[Path]:
    values: List[str] = []
    if explicit_root:
        values.append(explicit_root)
    for key in ("cwd", "workspaceRoot", "workspace_root", "project_dir", "projectDir"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            values.append(value)
    for key in ("workspacePaths", "workspace_roots", "workspaceRoots"):
        value = payload.get(key)
        if isinstance(value, list):
            values.extend(str(item) for item in value if str(item).strip())
    for key in ("CURSOR_PROJECT_DIR", "CLAUDE_PROJECT_DIR", "GITHUB_WORKSPACE"):
        value = os.environ.get(key)
        if value:
            values.append(value)
    values.append(str(Path.cwd()))

    paths: List[Path] = []
    seen: set[str] = set()
    for raw in values:
        try:
            path = Path(raw).expanduser().resolve()
        except (OSError, RuntimeError, TypeError):
            continue
        for candidate in (path, *path.parents):
            key = str(candidate).casefold()
            if key not in seen:
                seen.add(key)
                paths.append(candidate)
    return paths


def discover_bridge_root(payload: Mapping[str, Any], explicit_root: Optional[str] = None) -> Path:
    """Resolve only a directory carrying the project's canonical markers."""

    for candidate in _candidate_paths(payload, explicit_root):
        if (
            (candidate / "tools" / "coordinator" / "agent_bridge.py").is_file()
            and (candidate / "campaign" / "CURRENT_GOAL.md").is_file()
        ):
            return candidate
    return ROOT


def _read_only_counts(root: Path) -> Dict[str, Any]:
    """Read scheduler/build counts without creating or migrating SQLite."""

    empty: Dict[str, Any] = {
        "db_status": "MISSING",
        "execution_mode": "UNKNOWN",
        "task_counts": {},
        "build_counts": {},
        "live_tasks": 0,
        "ready_tasks": 0,
        "queued_builds": 0,
        "held_slots": 0,
        "last_event_id": 0,
        "last_event_ts": "",
    }
    db_path = root / ".coord" / "state.sqlite"
    if not db_path.is_file():
        return empty

    conn: Optional[sqlite3.Connection] = None
    try:
        # The URI form is read-only; unlike the coordinator's normal connect,
        # this cannot mkdir, apply schema, update meta, or switch WAL mode.
        uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=2000")

        tables = {
            str(row[0])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "tasks" in tables:
            task_counts = {
                str(row["state"] or ""): int(row["n"] or 0)
                for row in conn.execute("SELECT state, COUNT(*) AS n FROM tasks GROUP BY state")
            }
        else:
            task_counts = {}
        if "builds" in tables:
            build_counts = {
                str(row["state"] or ""): int(row["n"] or 0)
                for row in conn.execute("SELECT state, COUNT(*) AS n FROM builds GROUP BY state")
            }
        else:
            build_counts = {}

        meta: Dict[str, str] = {}
        if "meta" in tables:
            meta = {
                str(row["key"]): str(row["value"] or "")
                for row in conn.execute(
                    "SELECT key, value FROM meta WHERE key IN ('execution_mode', 'EXECUTION_MODE')"
                )
            }
        held_slots = 0
        if "agent_slots" in tables:
            held_slots = int(
                conn.execute("SELECT COUNT(*) FROM agent_slots WHERE state='HELD'").fetchone()[0]
            )
        last_event_id = 0
        last_event_ts = ""
        if "events" in tables:
            row = conn.execute("SELECT event_id, ts FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
            if row is not None:
                last_event_id = int(row[0] or 0)
                last_event_ts = str(row[1] or "")

        return {
            "db_status": "OK",
            "execution_mode": meta.get("execution_mode") or meta.get("EXECUTION_MODE") or "UNKNOWN",
            "task_counts": task_counts,
            "build_counts": build_counts,
            "live_tasks": sum(task_counts.get(state, 0) for state in _LIVE_TASK_STATES),
            "ready_tasks": task_counts.get("READY", 0),
            "queued_builds": sum(build_counts.get(state, 0) for state in _BUILD_QUEUE_STATES),
            "held_slots": held_slots,
            "last_event_id": last_event_id,
            "last_event_ts": last_event_ts,
        }
    except Exception as exc:
        return {**empty, "db_status": "READ_ERROR", "error": str(exc)[:240]}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _completion_check(root: Path) -> Dict[str, Any]:
    coord_dir = root / "tools" / "coordinator"
    if str(coord_dir) not in sys.path:
        sys.path.insert(0, str(coord_dir))
    try:
        run_scoped_completion = _static_program_completion.run_scoped_completion

        result = run_scoped_completion(root=root, scope="active", fix=False)
        if not isinstance(result, dict):
            return {"status": "ERROR", "reason": "completion_check returned a non-object"}
        return result
    except Exception as exc:
        return {"status": "ERROR", "reason": f"completion_check failed: {exc}"}


def claim_truth_snapshot(completion: Mapping[str, Any]) -> Dict[str, Any]:
    """Compact machine-truth snapshot for the false-completion-claim guard.

    Only counts and statuses, never response text.
    """
    ps_counts = completion.get("proof_state_counts", {})
    cert = completion.get("completion_certificate", {})
    return {
        "project_state": str(completion.get("project_state", "NOT_COMPLETE")),
        "full_claim_allowed": bool(completion.get("full_claim_allowed", False)),
        "terminal": _as_int(ps_counts.get("terminal")),
        "total": _as_int(completion.get("total_source_nodes")),
        "partial": _as_int(ps_counts.get("partial")),
        "open": _as_int(ps_counts.get("open")),
        "external": _as_int(ps_counts.get("external")),
        "certificate": str(cert.get("status", "MISSING")),
    }


def evaluate_completion_claim_guard(
    completion: Mapping[str, Any],
    final_response: str,
) -> Optional[Dict[str, Any]]:
    """Provider-neutral false-completion-claim interception.

    Returns a deny result when the machine says NOT_COMPLETE/INCONSISTENT but
    the final model response claims full Leanization; None otherwise.
    """
    coord_dir = Path(__file__).resolve().parent
    if str(coord_dir) not in sys.path:
        sys.path.insert(0, str(coord_dir))
    try:
        evaluate_completion_claim = _static_completion_claim_guard.evaluate_completion_claim
    except Exception as exc:
        return {
            "decision": "deny",
            "claim_detected": True,
            "matched_claim": f"GUARD_IMPORT_ERROR:{exc}",
            "feedback": f"FALSE COMPLETION CLAIM\n\nGuard unavailable: {exc}\nFailing closed.",
        }
    project_state = str(completion.get("project_state", "NOT_COMPLETE"))
    is_program = str(completion.get("completion_scope", "")).startswith("LIT-FOLLOWUP")
    if str(completion.get("status", "")) == "COMPLETE" and project_state == "COMPLETE" and not is_program:
        return None
    if not str(final_response or "").strip():
        return None
    truth = claim_truth_snapshot(completion)
    if is_program:
        # Program success never authorizes an original-thesis/global claim.
        contains_only_scoped_claim = _static_completion_claim_guard.contains_only_scoped_claim
        truth["full_claim_allowed"] = False
        truth["scope_claim_allowed"] = bool(completion.get("scope_claim_allowed")) and contains_only_scoped_claim(final_response, str(completion.get("completion_scope", "")))
        truth["completion_scope"] = completion.get("completion_scope")
        truth["scope_contract_sha256"] = completion.get("scope_contract_sha256", "")
        cert = completion.get("completion_certificate", {})
        truth["scope_certificate"] = cert.get("status", "MISSING") if isinstance(cert, dict) else "MISSING"
    return evaluate_completion_claim(final_response, truth)


def _actionable_frontier(completion: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Keep only frontier entries that name an executable next action."""
    raw = completion.get("current_executable_frontier", [])
    if not isinstance(raw, list):
        return []
    return [
        item for item in raw
        if isinstance(item, dict) and item.get("actionable", True)
    ]


def build_snapshot(root: Path, completion: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    completion = completion if completion is not None else _completion_check(root)
    runtime = _read_only_counts(root)
    research_continuation = continuation_snapshot(root)
    frontier = _actionable_frontier(completion)
    non_executable = completion.get("non_executable_frontier", [])
    if not isinstance(non_executable, list):
        non_executable = []
    # M16: split orchestration liveness from mathematical progress.
    # Creating/ending empty tasks must NOT reset the mathematical stall budget.
    math_progress_material = {
        "completion_evidence_signature": str(
            completion.get("evidence_signature")
            or completion.get("stall_signature", "")
        ),
        "completion_status": str(completion.get("status", "")),
        "open": _as_int(completion.get("open_theorems_count")),
        "partial": _as_int(completion.get("partial_count")),
        "external": _as_int(completion.get("external_block_count")),
        "frontier_ids": [str(item.get("id", "")) for item in frontier[:12] if isinstance(item, dict)],
        "non_executable_frontier_ids": [
            str(item.get("id", ""))
            for item in non_executable[:12]
            if isinstance(item, dict)
        ],
        # Only knowledge-layer facts: certified counts / DAG residual.
        "certified_count": _as_int(completion.get("certified_count")),
        "refuted_count": _as_int(completion.get("refuted_count")),
        "dag_residual": str(completion.get("dag_residual", "")),
    }
    if str(completion.get("completion_scope", "")).startswith("LIT-FOLLOWUP"):
        # Moving administrative cards must not manufacture mathematical progress.
        math_progress_material["frontier_ids"] = completion.get("mathematical_frontier_ids", [])
        math_progress_material["non_executable_frontier_ids"] = []
    math_progress_material["research_evidence_signature"] = research_continuation.get("evidence_signature", "")
    orchestration_material = {
        "runtime": runtime,
        "math_progress_signature": hashlib.sha256(
            json.dumps(math_progress_material, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
    }
    # Stall detector uses the math-only signature (M16).
    progress_signature = hashlib.sha256(
        json.dumps(math_progress_material, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    orchestration_signature = hashlib.sha256(
        json.dumps(orchestration_material, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {
        "completion": completion,
        "runtime": runtime,
        "research_continuation": research_continuation,
        "frontier": frontier,
        "frontier_count": len(frontier),
        "non_executable_frontier": non_executable,
        "non_executable_frontier_count": len(non_executable),
        "progress_signature": progress_signature,
        "orchestration_signature": orchestration_signature,
        "actionable": bool(
            frontier
            or research_continuation.get("actionable")
            or runtime.get("ready_tasks", 0)
            or runtime.get("live_tasks", 0)
            or runtime.get("queued_builds", 0)
            or completion.get("status") == "INCONSISTENT"
        ),
    }


def _goal_fingerprint(root: Path) -> str:
    path = root / "campaign" / "CURRENT_GOAL.md"
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path.is_file() else "no-goal"
    except OSError:
        return "goal-unreadable"


def _session_key(root: Path, event: Mapping[str, Any]) -> str:
    parts = [
        str(event.get("provider", "generic")),
        str(event.get("conversation_id") or event.get("session_id") or "default-session"),
        str(event.get("agent_id") or "main"),
        _goal_fingerprint(root),
    ]
    return "::".join(parts)


def _load_json(path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else default.copy()
    except (OSError, ValueError, TypeError):
        return default.copy()


def _write_json_atomic(path: Path, value: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        sys.stderr.write(f"WARNING: agent bridge state write failed: {exc}\n")


def _append_jsonl(path: Path, value: Dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")
    except OSError as exc:
        sys.stderr.write(f"WARNING: agent bridge audit write failed: {exc}\n")


def _audit(root: Path, record: Dict[str, Any]) -> None:
    for path in (
        root / ".coord" / "agent_bridge_audit.jsonl",
        root / "campaign" / "runtime" / "agent_bridge_audit.jsonl",
    ):
        _append_jsonl(path, record)


def _frontier_lines(frontier: List[Any]) -> List[str]:
    lines: List[str] = []
    for item in frontier[:3]:
        if not isinstance(item, dict):
            continue
        ident = str(item.get("id", "unknown"))
        target = str(item.get("target", ""))
        action = str(item.get("suggested_action", "work the frontier"))
        lines.append(f"- {ident}: {action}" + (f" ({target})" if target else ""))
    return lines


def build_context(snapshot: Dict[str, Any]) -> str:
    completion = snapshot.get("completion", {})
    runtime = snapshot.get("runtime", {})
    status = str(completion.get("status", "UNKNOWN"))
    frontier = snapshot.get("frontier", [])
    lines = [
        "[finite-p-groups agent bridge]",
        f"completion={status}; frontier={len(frontier)}; "
        f"READY={runtime.get('ready_tasks', 0)}; live={runtime.get('live_tasks', 0)}; "
        f"build_queue={runtime.get('queued_builds', 0)}; "
        f"mode={runtime.get('execution_mode', 'UNKNOWN')}",
        "This is a progress context, not a completion claim.",
        "completion_scope=" + str(completion.get("completion_scope", "THESIS_FULL_LEANIZATION")),
    ]
    research = snapshot.get("research_continuation", {})
    if research.get("actionable"):
        lines.extend(continuation_instructions(research))
        lines.append("Local COMPLETE/BLOCKED_ONLY applies only to its named scope; continue the authorized research obligation.")
    frontier_lines = _frontier_lines(frontier)
    turn_action = str(completion.get("turn_action", "") or "")
    if frontier_lines:
        lines.append("Current executable frontier:")
        lines.extend(frontier_lines)
        if status == "CONTINUE":
            lines.append(
                "DO NOT END THE AGENT TURN after one card. While completion=CONTINUE and "
                "executable frontier items are present, open the next executable frontier item "
                "and keep working while the global authorized frontier has an executable action. Lean still goes through "
                "the canonical Build Broker; leave an auditable project artifact or "
                "coordinator event for each real advance."
            )
        else:
            lines.append(
                "Leave an auditable project artifact or coordinator event for each real advance; "
                "Lean still goes through the canonical Build Broker."
            )
    else:
        if runtime.get("ready_tasks", 0) and snapshot.get("actionable"):
            lines.append(
                "The scope-specific completion frontier may be blocked, but the global "
                f"Main task ledger still has READY={runtime['ready_tasks']}. "
                "Run 'python tools/coordinator/coord.py plan' for the read-only "
                "global claim-preflight successor. Then use official Main "
                "claim/start; do not infer global completion or synthesize a worker."
            )
        elif turn_action == "PAUSE_WAIT_EXTERNAL" or not snapshot.get("actionable"):
            lines.append(
                f"No executable frontier/live task/build queue is visible (turn_action={turn_action or 'PAUSE_WAIT_EXTERNAL'}); "
                "pause and wait for explicit task, evidence, or authorization rather than inventing synthetic work. "
                "Stopping the turn at this boundary is normal and does not claim full Lean completion."
            )
        elif status == "CONTINUE":
            lines.append(
                "While completion=CONTINUE, leave an auditable project artifact or coordinator event "
                "for each real advance; Lean still goes through the canonical Build Broker."
            )
        else:
            lines.append(
                "Leave an auditable project artifact or coordinator event for each real advance; "
                "Lean still goes through the canonical Build Broker."
            )
    return "\n".join(lines)


def build_continue_reason(snapshot: Dict[str, Any], stall_count: int) -> str:
    completion = snapshot.get("completion", {})
    runtime = snapshot.get("runtime", {})
    status = str(completion.get("status", "UNKNOWN"))
    frontier = snapshot.get("frontier", [])
    lines = [
        "[AGENT_BRIDGE CONTINUE]",
        f"Project completion gate is {status}; this is not COMPLETE.",
        f"READY={runtime.get('ready_tasks', 0)}, live={runtime.get('live_tasks', 0)}, "
        f"build_queue={runtime.get('queued_builds', 0)}, frontier={len(frontier)}.",
    ]
    research = snapshot.get("research_continuation", {})
    if research.get("actionable"):
        lines.extend(continuation_instructions(research))
    if status == "INCONSISTENT":
        lines.append("First reconcile the canonical registry/projection state and verify the result.")
    frontier_lines = _frontier_lines(frontier)
    if frontier_lines:
        lines.append("Work one concrete frontier item now:")
        lines.extend(frontier_lines)
    elif runtime.get("live_tasks") or runtime.get("queued_builds"):
        lines.append("Follow the live task/build queue and record the next state transition.")
    else:
        lines.append("Perform one bounded, evidence-producing project action; do not only summarize.")

    if stall_count == 1:
        lines.append("Recovery L1: re-read CURRENT_GOAL and switch to the next independent route if the last route is stuck.")
    elif stall_count == 2:
        lines.append("Recovery L2: audit dependencies, leases, and the canonical coordinator state before retrying.")
    lines.append("Do not claim full Leanization until the project completion gate and semantic gates actually pass.")
    return "\n".join(lines)


def _terminal_reason(snapshot: Dict[str, Any]) -> str:
    completion = snapshot.get("completion", {})
    status = str(completion.get("status", "UNKNOWN"))
    if status == "COMPLETE":
        return "Completion gate is COMPLETE; stopping is allowed."
    if status == "BLOCKED_ONLY":
        return (
            "Completion gate is BLOCKED_ONLY: remaining source nodes have no executable frontier "
            "under the current external-mathematics boundary; stopping is allowed."
        )
    return f"Agent bridge allows stop: completion status={status}."


def _apply_runtime_observation(snapshot, runtime):
    """Bind caller-supplied runtime metadata to the same completion observation."""
    snapshot["runtime"] = runtime
    material = {
        "completion": snapshot.get("completion", {}).get("stall_signature", ""),
        "runtime": runtime,
        "frontier": [str(item.get("id", "")) for item in snapshot.get("frontier", [])[:12] if isinstance(item, dict)],
    }
    snapshot["progress_signature"] = hashlib.sha256(
        json.dumps(material, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    snapshot["actionable"] = bool(
        _actionable_frontier(snapshot.get("completion", {}))
        or snapshot.get("research_continuation", {}).get("actionable")
        or runtime.get("ready_tasks", 0)
        or runtime.get("live_tasks", 0)
        or runtime.get("queued_builds", 0)
        or snapshot.get("completion", {}).get("status") == "INCONSISTENT"
    )


def _host_event_decision(root, event, snapshot, session_key, session):
    """Honor cancellation and classify host delivery before project continuation."""
    canonical_event = str(event.get("event", "STOP"))
    is_stop_event = canonical_event in {"STOP", "SUBAGENT_STOP"}
    # Explicit user action and the repository STOP file always outrank the
    # continuation policy.  A hook must never make cancellation impossible.
    # These checks run BEFORE observation-only short-circuits so a cancelled
    # actor.postStop cannot be silently reclassified as CONTEXT_ONLY.
    stop_flag = root / "campaign" / "STOP"
    if stop_flag.is_file():
        decision = BridgeDecision.STOP.value
        reason = "campaign/STOP is present; explicit campaign stop wins."
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result, False
    override = stop_override(root)
    if override:
        decision = BridgeDecision.STOP.value
        reason = "Stop gate is explicitly disabled via an operator override: " + override + "."
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result, False
    if event.get("user_abort") or event.get("cancelled"):
        decision = BridgeDecision.STOP.value
        kind = event.get("termination_reason") or event.get("outcome") or event.get("status") or "cancelled"
        actor = event.get("agent_id") or "actor"
        reason = (
            f"Host cancellation '{kind}' for {actor}: never force-continue a cancelled actor. "
            "Parent/turn cancel and user abort outrank project continuation policy."
        )
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result, False

    # MiMo's actor.postStop fires after delivery.  Keep its native event
    # identity for audit, but treat a *successful/failed natural* postStop as
    # observation so it cannot consume the stop-stall budget.  Cancelled
    # postStop is handled above and must stay STOP.
    is_mimo_actor_post_stop_observation = (
        event.get("provider") == "mimo"
        and canonical_event == "SUBAGENT_STOP"
        and _token(event.get("host_event")) == "actorpoststop"
        and not event.get("user_abort")
        and not event.get("cancelled")
    )
    # MiMo often ends the main agent via SessionEnd without calling
    # actor.preStop.  Evaluate SessionEnd through the same stop policy so
    # CONTINUE is visible and auditable even though the host may not honor
    # continuation on that event.
    is_mimo_session_end = (
        event.get("provider") == "mimo"
        and canonical_event == "SESSION_END"
        # host_event may be "SessionEnd", "session.post", or "session.post".
        and _token(event.get("host_event")) in {"sessionend", "sessionpost"}
    )
    if (
        (not is_stop_event and not is_mimo_session_end)
        or is_mimo_actor_post_stop_observation
    ):
        decision = BridgeDecision.CONTEXT_ONLY.value
        reason = build_context(snapshot)
        result = {
            "decision": decision,
            "reason": reason,
            "event": event,
            "snapshot": snapshot,
            "stall_count": _as_int(session.get("same_signature_count")),
            "session_key": session_key,
        }
        _audit(root, _audit_record(result))
        return result, False
    if is_mimo_session_end and not is_stop_event:
        # Fall through to the stop policy below, but keep the host_event
        # identity for audit/provenance.
        pass
    if event.get("error") and str(event.get("termination_reason_normalized", "")) not in _NORMAL_STOP_REASONS:
        # A non-empty error on a non-normal stop is a real runtime fault.
        # Normal terminal outcomes (including agent_done / failure handoffs)
        # must not be classified as external errors.
        # Hang/timeout telemetry on the goal plane is recoverable: do not kill
        # the goal process just because a worker was swept or a fetch aborted.
        if event.get("hang_telemetry") and not event.get("explicit_user_abort") and not event.get("is_subagent"):
            decision = BridgeDecision.CONTINUE.value
            reason = (
                "Goal keep-alive after hang telemetry ("
                + str(event.get("termination_reason") or event.get("error") or "hang")
                + "): this is not a user abort. Reclaim stale cards via recover/status, "
                "RENEW_CRON_LOOP, and resume the next frontier item."
            )
            result = _result(event, snapshot, session_key, decision, reason, 0)
            _audit(root, _audit_record(result))
            return result, False
        decision = BridgeDecision.STOP.value
        reason = f"External agent/runtime error: {event.get('error')}."
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result, False
    return None, is_mimo_session_end


def _completion_event_decision(root, event, snapshot, session_key):
    """Apply current completion, research and host retry limits before state writes."""
    completion_status = str(snapshot.get("completion", {}).get("status", "ERROR"))
    research = snapshot.get("research_continuation", {})
    if research.get("errors"):
        result = _result(event, snapshot, session_key, BridgeDecision.FAIL_CLOSED.value,
                         "Research continuation validation failed: " + "; ".join(research["errors"]), 0)
        _audit(root, _audit_record(result))
        return result
    # Completion belongs to its declared scope (often the legacy
    # LIT-FOLLOWUP program), not to the full mathematical laboratory.
    # READY/active tasks outside that scope are still a legal reason to
    # continue; the bridge must not turn scoped BLOCKED_ONLY into global STOP.
    if (completion_status in {"COMPLETE", "BLOCKED_ONLY"}
            and not research.get("actionable")
            and not snapshot.get("actionable")):
        decision = (BridgeDecision.WAIT_EXTERNAL.value if research.get("unresolved")
                    else BridgeDecision.STOP.value)
        reason = ("Authorized research obligations remain blocked; Main must resolve their exact "
                  "blockers. Empty READY does not establish mathematical completion."
                  if research.get("unresolved") else _terminal_reason(snapshot))
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result
    if completion_status == "ERROR":
        decision = BridgeDecision.FAIL_CLOSED.value
        reason = f"Completion gate ERROR: {snapshot.get('completion', {}).get('reason', 'unknown error')}"
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result

    # Native hosts tell us when a previous hook already forced this turn to
    # continue.  Respect that signal; otherwise one bad model response can
    # consume the host's entire runaway-loop allowance.
    if event.get("stop_hook_active"):
        decision = BridgeDecision.WAIT_EXTERNAL.value
        reason = "The host already forced a continuation for this turn; stop now and await a fresh turn."
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result
    if event.get("loop_count", 0) >= DEFAULT_HOST_LOOP_LIMIT:
        decision = BridgeDecision.WAIT_EXTERNAL.value
        reason = f"Host loop_count reached {DEFAULT_HOST_LOOP_LIMIT}; stop to avoid an unbounded retry loop."
        result = _result(event, snapshot, session_key, decision, reason, 0)
        _audit(root, _audit_record(result))
        return result
    return None


def evaluate_event(
    provider: str,
    payload: Mapping[str, Any],
    root: Path = ROOT,
    state_file: Optional[Path] = None,
    completion: Optional[Dict[str, Any]] = None,
    runtime: Optional[Dict[str, Any]] = None,
    max_stall_continues: int = DEFAULT_MAX_STALL_CONTINUES,
    parse_error: str = "",
) -> Dict[str, Any]:
    """Evaluate one host event and return an internal, provider-neutral record."""

    event = normalize_event(provider, payload)
    if state_file is None:
        state_file = root / ".coord" / "agent_bridge_state.json"

    if parse_error:
        result = {
            "decision": BridgeDecision.FAIL_CLOSED.value,
            "reason": f"Agent bridge could not parse hook input: {parse_error}",
            "event": event,
            "snapshot": {"completion": {}, "runtime": {}, "frontier": [], "actionable": False},
            "stall_count": 0,
            "session_key": _session_key(root, event),
        }
        _audit(root, _audit_record(result))
        return result

    snapshot = build_snapshot(root, completion=completion)
    if runtime is not None:
        _apply_runtime_observation(snapshot, runtime)

    session_key = _session_key(root, event)
    state = _load_json(state_file, {"schema_version": STATE_SCHEMA_VERSION, "sessions": {}})
    state.setdefault("schema_version", STATE_SCHEMA_VERSION)
    sessions = state.setdefault("sessions", {})
    session = sessions.setdefault(session_key, {})

    decision, is_mimo_session_end = _host_event_decision(root, event, snapshot, session_key, session)
    if decision is not None:
        return decision

    decision = _completion_event_decision(root, event, snapshot, session_key)
    if decision is not None:
        return decision

    progress_signature = str(snapshot.get("progress_signature", ""))
    last_signature = str(session.get("last_progress_signature", ""))
    old_stalls = _as_int(session.get("same_signature_count"))
    stall_count = old_stalls + 1 if progress_signature and progress_signature == last_signature else 0

    session.update(
        {
            "provider": event.get("provider"),
            "conversation_id": event.get("conversation_id"),
            "agent_id": event.get("agent_id"),
            "goal_fingerprint": _goal_fingerprint(root),
            "last_progress_signature": progress_signature,
            "same_signature_count": stall_count,
            "last_event_at": _now(),
        }
    )

    effective_max_stall = 1 if event.get("provider") == "antigravity" else max(0, max_stall_continues)
    if event.get("is_subagent") and not event.get("allow_force_continue"):
        # Subagent delivery is complete (preStop = about to deliver finalText).
        # THUNDER / Recovery children must stop so Main can reclaim the card,
        # grade the handoff, and redispatch.  Global project CONTINUE must not
        # trap each child in a Recovery L1 loop until the host cancels it.
        decision = BridgeDecision.WAIT_EXTERNAL.value
        reason = (
            "Subagent delivery accepted: stop and release the actor. "
            "Main reclaims READY/RUNNING cards, grades handoffs, and redispatches. "
            "This is not COMPLETE; it is child-scope WAIT_EXTERNAL. "
            "Set allow_force_continue=true only for an intentional child Recovery hop."
        )
    elif not snapshot.get("actionable"):
        decision = BridgeDecision.WAIT_EXTERNAL.value
        reason = (
            "Project completion is not terminal, but no executable frontier, live task, or build queue "
            "is visible. This is WAIT_EXTERNAL, not COMPLETE; add the authorized next task/evidence "
            "before resuming."
        )
    elif stall_count >= effective_max_stall:
        decision = BridgeDecision.WAIT_EXTERNAL.value
        reason = (
            f"The same project progress signature persisted for {stall_count} stop checks. "
            "Pause automatic retries and require a route/evidence change before continuing."
        )
    else:
        decision = BridgeDecision.CONTINUE.value
        reason = build_continue_reason(snapshot, stall_count)
        if is_mimo_session_end:
            reason = (
                reason
                + "\nMiMo SessionEnd does not host-force continue; the next turn "
                "must resume the frontier automatically without waiting for the user."
            )
        session["continuations"] = _as_int(session.get("continuations")) + 1

    state["schema_version"] = STATE_SCHEMA_VERSION
    _write_json_atomic(state_file, state)
    result = _result(event, snapshot, session_key, decision, reason, stall_count)
    _audit(root, _audit_record(result))
    return result


def classify_stop_reason(event: Dict[str, Any], decision: str, stall_count: int) -> str:
    """M17: four distinct exits; explicit cancel never auto-resumes."""
    if event.get("cancelled") or event.get("user_abort"):
        return "USER_CANCEL"
    outcome = str(event.get("outcome") or event.get("terminationReason") or "").lower()
    if any(k in outcome for k in ("quota", "budget", "credit", "rate_limit", "exceeded")):
        return "SHARED_QUOTA_EXHAUSTED"
    if any(k in outcome for k in ("cancel", "abort", "stop_by_user", "user_stop")):
        return "USER_CANCEL"
    if any(k in outcome for k in ("crash", "timeout", "killed", "panic", "error", "oom")):
        return "ACTOR_CRASH"
    if decision == "WAIT_EXTERNAL" and stall_count >= 1:
        return "POLICY_STALLED"
    if decision == "WAIT_EXTERNAL":
        return "NO_EXECUTABLE_FRONTIER"
    return "ACTOR_TURN_END"


def host_capabilities(event: Dict[str, Any]) -> Dict[str, Any]:
    """M17: record what the host can actually do; never invent wakeup power."""
    return {
        "host_can_spawn": bool(event.get("host_can_spawn", event.get("allow_force_continue", False))),
        "host_can_schedule": bool(event.get("host_can_schedule", False)),
        "host_can_wakeup": bool(event.get("host_can_wakeup", event.get("allow_force_continue", False))),
        "quota_scope": str(event.get("quota_scope") or "unknown"),
        "provider": str(event.get("provider") or "generic"),
    }


def _result(
    event: Dict[str, Any],
    snapshot: Dict[str, Any],
    session_key: str,
    decision: str,
    reason: str,
    stall_count: int,
) -> Dict[str, Any]:
    # M17: CONTINUE text is not host execution ability.  Persist capabilities
    # and a precise stop_reason so resume can distinguish the four exits.
    stop_reason = classify_stop_reason(event, decision, stall_count)
    caps = host_capabilities(event)
    host_event = str(event.get("host_event") or "")
    is_session_end = host_event in {"SessionEnd", "session.end", "sessionEnd"}
    if (
        decision == "CONTINUE"
        and is_session_end
        and not caps.get("host_can_wakeup")
        and not caps.get("host_can_schedule")
    ):
        decision = "WAIT_EXTERNAL"
        reason = (
            reason
            + "\n[M17] SessionEnd without host wakeup/schedule capability; "
            "honest WAIT_EXTERNAL instead of claiming the host will continue."
        )
        stop_reason = "NO_HOST_WAKEUP"
    return {
        "decision": decision,
        "reason": reason,
        "event": event,
        "snapshot": snapshot,
        "stall_count": stall_count,
        "session_key": session_key,
        "stop_reason": stop_reason,
        "host_capabilities": caps,
        "retry_at": str(event.get("retry_at") or ""),
    }


def _audit_record(result: Dict[str, Any]) -> Dict[str, Any]:
    event = result.get("event", {})
    snapshot = result.get("snapshot", {})
    completion = snapshot.get("completion", {})
    runtime = snapshot.get("runtime", {})
    model_id = str(event.get("model_id") or ("gemini-3.8-flash" if event.get("provider") == "gemini" else "generic-model"))
    hook_version = str(event.get("hook_version") or "AGENT_BRIDGE_HOOK_V2")
    nonce = str(event.get("nonce") or "")
    if not nonce:
        nonce = hashlib.sha256(f"{_now()}:{event.get('session_id')}:{result.get('decision')}".encode("utf-8")).hexdigest()[:16]
    snap_json = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
    snapshot_hash = hashlib.sha256(snap_json.encode("utf-8")).hexdigest()

    rec = {
        "timestamp": _now(),
        "schema_version": SCHEMA_VERSION,
        "provider": event.get("provider", "generic"),
        "model_id": model_id,
        "hook_version": hook_version,
        "snapshot_hash": snapshot_hash,
        "nonce": nonce,
        "host_event": event.get("host_event", ""),
        "event": event.get("event", ""),
        "agent_id": event.get("agent_id", ""),
        "agent_type": event.get("agent_type", ""),
        "is_subagent": bool(event.get("is_subagent")),
        "allow_force_continue": bool(event.get("allow_force_continue")),
        "outcome": event.get("outcome", ""),
        "cancelled": bool(event.get("cancelled")),
        "user_abort": bool(event.get("user_abort")),
        "session_key": result.get("session_key", ""),
        "decision": result.get("decision", ""),
        "stall_count": result.get("stall_count", 0),
        "completion_status": completion.get("status", ""),
        "completion_reason": str(completion.get("reason", ""))[:300],
        "frontier_count": snapshot.get("frontier_count", 0),
        "ready_tasks": runtime.get("ready_tasks", 0),
        "live_tasks": runtime.get("live_tasks", 0),
        "queued_builds": runtime.get("queued_builds", 0),
        "progress_signature": str(snapshot.get("progress_signature", ""))[:24],
        "reason": str(result.get("reason", ""))[:500],
    }
    if result.get("false_completion_claim_detected"):
        rec["false_completion_claim_detected"] = True
        rec["claim_replaced_with"] = "NOT_COMPLETE"
    return rec


def _hook_context_output(provider: str, event: Mapping[str, Any], context: str) -> Dict[str, Any]:
    host_event = str(event.get("host_event") or "")
    if provider == "cursor":
        return {"additional_context": context}
    if provider == "copilot":
        return {"additionalContext": context}
    if provider == "antigravity":
        return {"injectSteps": [{"ephemeralMessage": context}]}
    hook_event_name = host_event or {
        "gemini": "BeforeAgent",
        "claude": "SessionStart",
        "codex": "SessionStart",
    }.get(provider, "SessionStart")
    return {
        "hookSpecificOutput": {
            "hookEventName": hook_event_name,
            "additionalContext": context,
        }
    }


def render_provider_response(result: Dict[str, Any]) -> Dict[str, Any]:
    """Map the internal decision to one host's documented JSON contract."""

    event = result.get("event", {})
    provider = normalize_provider(str(event.get("provider", "generic")))
    decision = str(result.get("decision", BridgeDecision.FAIL_CLOSED.value))
    reason = str(result.get("reason", "Agent bridge did not produce a decision."))
    if decision == BridgeDecision.CONTEXT_ONLY.value:
        if provider == "mimo":
            # MiMoCode hooks are in-process and consume the same compact
            # decision/reason object for both context and stop events.
            return {"decision": decision, "reason": reason}
        return _hook_context_output(provider, event, reason)

    if decision == BridgeDecision.CONTINUE.value:
        if provider == "mimo":
            # Explicit continue flag lets the plugin map to output.continue=true
            # only for non-cancelled, non-subagent-default cases.
            return {"decision": decision, "reason": reason, "continue": True}
        if provider == "gemini":
            return {"decision": "deny", "reason": reason}
        if provider == "cursor":
            return {"followup_message": reason}
        if provider == "antigravity":
            return {"decision": "continue", "reason": reason}
        # Claude, Codex, and Copilot all use the same block/reason shape for
        # a continuation at their stop event.
        return {"decision": "block", "reason": reason}

    # STOP, WAIT_EXTERNAL, and FAIL_CLOSED all allow the native host to end
    # the turn.  Only use fields that are valid for that host's stop event.
    if provider == "mimo":
        return {"decision": decision, "reason": reason, "continue": False}
    if provider == "gemini":
        return {"continue": False, "stopReason": reason, "systemMessage": reason}
    if provider == "claude":
        return {"systemMessage": reason}
    if provider == "codex":
        return {"systemMessage": reason}
    if provider == "copilot":
        return {"decision": "allow"}
    if provider == "antigravity":
        return {"decision": "stop", "reason": reason}
    # Cursor's stop contract only defines followup_message; an empty object is
    # the documented no-follow-up path and is safest for unknown shells too.
    return {}


def _read_stdin() -> Tuple[Dict[str, Any], str]:
    try:
        raw = sys.stdin.read().strip()
    except Exception as exc:
        return {}, str(exc)
    if not raw:
        return {}, ""
    try:
        value = json.loads(raw)
        if not isinstance(value, dict):
            return {}, "hook input must be a JSON object"
        return value, ""
    except Exception as exc:
        return {}, str(exc)


def main(argv: Optional[List[str]] = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Provider-neutral project continuation bridge")
    parser.add_argument(
        "--provider",
        default="generic",
        choices=["generic", "antigravity", "gemini", "claude", "cursor", "codex", "copilot", "mimo"],
    )
    parser.add_argument("--root", default=None, help="repository root; otherwise infer from hook payload/cwd")
    parser.add_argument("--event", default="", help="fallback host event for synthetic/manual invocation")
    parser.add_argument("--state-file", default=None, help="test-only or isolated state path")
    parser.add_argument(
        "--max-stall-continues",
        type=int,
        default=DEFAULT_MAX_STALL_CONTINUES,
        help="same-signature automatic continuation budget before WAIT_EXTERNAL",
    )
    args = parser.parse_args(argv)
    payload, parse_error = _read_stdin()
    if args.event and not payload.get("hook_event_name"):
        payload["hook_event_name"] = args.event
    root = discover_bridge_root(payload, args.root)
    state_file = Path(args.state_file).resolve() if args.state_file else None
    result = evaluate_event(
        args.provider,
        payload,
        root=root,
        state_file=state_file,
        max_stall_continues=args.max_stall_continues,
        parse_error=parse_error,
    )

    # False-completion-claim interceptor.  The final model response is read in
    # memory only; it is never persisted to telemetry.  When the machine says
    # NOT_COMPLETE/INCONSISTENT but the response claims full Leanization, the
    # decision is flipped to a deny so the provider retries/rewrites.
    final_response = str(
        payload.get("prompt_response")
        or payload.get("final_response")
        or payload.get("response")
        or ""
    )
    guard = evaluate_completion_claim_guard(
        result.get("snapshot", {}).get("completion", {}),
        final_response,
    )
    if guard is not None and guard.get("decision") == "deny":
        feedback = guard.get("feedback", "FALSE COMPLETION CLAIM")
        reason = f"INTERCEPTED_FALSE_COMPLETION_CLAIM: PROJECT_STATE=NOT_COMPLETE\n{feedback}"
        result = {
            **result,
            "decision": BridgeDecision.STOP.value,
            "project_state": "NOT_COMPLETE",
            "reason": reason,
            "false_completion_claim_detected": True,
            "claim_replaced_with": "NOT_COMPLETE",
        }
        _audit(root, _audit_record({**result, "event": result.get("event", {})}))
        provider = normalize_provider(str(result.get("event", {}).get("provider", "generic")))
        if provider == "gemini":
            output = {
                "continue": False,
                "decision": "stop",
                "project_state": "NOT_COMPLETE",
                "stopReason": reason,
                "systemMessage": reason,
                "false_completion_claim_detected": True,
            }
        elif provider in {"claude", "codex", "copilot"}:
            output = {"decision": "allow", "project_state": "NOT_COMPLETE", "systemMessage": reason}
        elif provider == "mimo":
            output = {"decision": "STOP", "project_state": "NOT_COMPLETE", "reason": reason, "continue": False}
        elif provider == "antigravity":
            output = {"decision": "stop", "project_state": "NOT_COMPLETE", "reason": reason}
        else:
            output = {"decision": "stop", "project_state": "NOT_COMPLETE", "reason": reason}
        print(json.dumps(output, ensure_ascii=False, separators=(",", ":")))
        return 0

    output = render_provider_response(result)
    # Hook protocols parse stdout as JSON.  Never print diagnostics there.
    print(json.dumps(output, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
