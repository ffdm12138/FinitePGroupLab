#!/usr/bin/env python3
"""Antigravity Stop Hook / Stop Gate V2.

Enforces macro project goals during long-running agent execution.
Intercepts model_stop when theorems and formalization tasks remain open.
STALLED != COMPLETE: Stalls trigger hierarchical recovery strategies (L1/L2/L3)
instead of allowing premature loop exit.

Stall tracking is strictly isolated by:
- campaign_id
- conversation_id
- current_goal_fingerprint
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Ensure tools/coordinator is in sys.path
coord_dir = ROOT / "tools" / "coordinator"
if str(coord_dir) not in sys.path:
    sys.path.insert(0, str(coord_dir))

from completion_evidence import CompletionStatus
from frontier_planning import continuation_snapshot, continuation_instructions
from stop_gate_state import stop_override
from program_completion import run_scoped_completion as run_completion_check

STATE_FILE = ROOT / ".coord" / "stop_gate_state.json"
HOOK_AUDIT_FILE = ROOT / ".coord" / "hook_audit.jsonl"
CAMPAIGN_AUDIT_FILE = ROOT / "campaign" / "runtime" / "hook_audit.jsonl"


import agent_bridge as _static_agent_bridge

def get_goal_fingerprint(root: Path) -> str:
    """Compute sha256 fingerprint of campaign/CURRENT_GOAL.md."""
    goal_file = root / "campaign" / "CURRENT_GOAL.md"
    if goal_file.is_file():
        try:
            content = goal_file.read_text(encoding="utf-8")
            return hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        except Exception:
            pass
    return "default_goal"


def get_active_campaign_id(root: Path) -> str:
    """Read active campaign ID from environment or runtime file."""
    env_id = os.environ.get("CAMPAIGN_ID")
    if env_id:
        return env_id.strip()
    active_camp_file = root / "campaign" / "runtime" / "active_campaign.json"
    if active_camp_file.is_file():
        try:
            data = json.loads(active_camp_file.read_text(encoding="utf-8"))
            cid = data.get("campaign_id")
            if cid:
                return cid
        except Exception:
            pass
    return "default_campaign"


def get_session_key(root: Path, conversation_id: str) -> Tuple[str, str, str]:
    """Compute isolated session key: (campaign_id, conversation_id, goal_fp)."""
    camp_id = get_active_campaign_id(root)
    conv_id = conversation_id or "default_conv"
    goal_fp = get_goal_fingerprint(root)
    session_id = f"{camp_id}::{conv_id}::{goal_fp}"
    return session_id, camp_id, goal_fp


def load_state(state_file: Path = STATE_FILE) -> Dict[str, Any]:
    """Load persistent stop gate state with session support."""
    if state_file.is_file():
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
            if "sessions" in data:
                return data
            # Migrate legacy v1 format
            return {
                "sessions": {
                    "legacy": {
                        "consecutive_stalls": data.get("consecutive_stalls", 0),
                        "last_signature": data.get("last_signature", ""),
                        "history": data.get("history", []),
                    }
                }
            }
        except Exception:
            pass
    return {"sessions": {}}


def save_state(state: Dict[str, Any], state_file: Path = STATE_FILE) -> None:
    """Save persistent stop gate state."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        state_file.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        sys.stderr.write(f"WARNING: failed to write stop gate state: {exc}\n")


def log_hook_audit(entry: Dict[str, Any], root: Path) -> None:
    """Append hook invocation audit log."""
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    for audit_path in [root / ".coord" / "hook_audit.jsonl", root / "campaign" / "runtime" / "hook_audit.jsonl"]:
        try:
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass


def build_continue_message(
    check: Dict[str, Any],
    consecutive_stalls: int,
    session_id: str,
) -> str:
    """Format structured instruction for continuing the execution loop with tiered recovery."""
    open_count = check.get("open_theorems_count", 0)
    partial_count = check.get("partial_count", 0)
    proof_full = check.get("source_proof_full_count", 0)
    appl_full = check.get("application_domain_proof_full_count", 0)

    frontier = check.get("current_executable_frontier", [])
    top_items = []
    # If stalled, rotate frontier selection to avoid looping on item 0
    slice_start = min(consecutive_stalls, max(0, len(frontier) - 3)) if consecutive_stalls > 0 else 0
    for item in frontier[slice_start : slice_start + 3]:
        top_items.append(
            f"- [{item.get('status')}] {item.get('id')}: {item.get('suggested_action')} (Target: {item.get('target')})"
        )
    frontier_str = "\n".join(top_items) if top_items else "- 无具体单点，建议全面审计待闭合切片"

    # Tiered recovery strategy
    recovery_guidance = ""
    if consecutive_stalls == 1:
        recovery_guidance = (
            "\n【STALLED_L1 恢复策略】：检测到上一轮无实质数学推进。\n"
            "- 强制重新读取 campaign/CURRENT_GOAL.md\n"
            "- 重新评估当前最高优先级 frontier，放弃卡住的原路线，切换到下一个独立子任务。\n"
        )
    elif consecutive_stalls == 2:
        recovery_guidance = (
            "\n【STALLED_L2 深度自愈策略】：检测到连续空转 2 轮。\n"
            "- 自动执行 reconcile registry/runtime/docs\n"
            "- 检查 READY/RUNNING 任务卡，清理并回收 stale task 悬挂状态\n"
            "- 从 docs/PROOF_FRONTIER.md 重新拉取新分支进行 Lean 突破。\n"
        )
    elif consecutive_stalls >= 3:
        recovery_guidance = (
            f"\n【STALLED_L3 跨工作流强制切换】（连续空转 {consecutive_stalls} 轮）：\n"
            "- 严禁继续重复总结或重试当前失败路线！STALLED != COMPLETE。\n"
            "- 必须在 proof / source-interface / classification / exact-gap 工作流间彻底切换；\n"
            "- 若具体引理证明受阻，立即转向提取 source-interface 定义或闭合下层技术债。\n"
        )

    stall_badge = f" [STALL_LEVEL_{min(consecutive_stalls, 3)}: {consecutive_stalls}]" if consecutive_stalls > 0 else ""

    return (
        f"【Stop Gate V2 拦截】{stall_badge}：当前全文真实 Lean 形式化目标尚未完成。\n"
        f"现状：已完成完整证明 {proof_full} 篇，应用域闭合 {appl_full} 篇；仍有 {open_count} 个主定理处于 OPEN，{partial_count} 个命题处于 PARTIAL_PROOF。\n"
        f"{recovery_guidance}\n"
        f"【推荐下一步执行前沿 (Frontier)】：\n"
        f"{frontier_str}\n\n"
        f"【执行指令】：严禁宣布全文完成，严禁空转或机械重复已通过的门禁。请直接针对上述具体 Lean 声明编写有效证明并推进状态机。"
    )


def _operator_stop_decision(root, now_iso, term_reason, error, conv_id):
    """Keep explicit stop, cancellation and runtime-error priority unchanged."""
    # Check manual STOP flag first — it outranks the claim guard.
    stop_flag = root / "campaign" / "STOP"
    if stop_flag.is_file():
        decision = {
            "decision": "stop",
            "reason": "Campaign manually stopped via campaign/STOP flag.",
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "terminationReason": term_reason,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision

    # 1. Normalize termination reason:
    # Antigravity CLI and various runtimes emit 'NO_TOOL_CALL', 'model_stop', 'end_turn', 'max_steps_exceeded'.
    # All of these are normal turn completions where the agent would stop unless intercepted.
    term_reason_norm = str(term_reason).strip().lower()
    user_abort_reasons = {"cancelled_by_user", "user_interrupt", "sigint", "killed", "user_cancelled"}
    if term_reason_norm in user_abort_reasons:
        decision = {
            "decision": "stop",
            "reason": f"Explicit user cancellation '{term_reason}'. Stop allowed.",
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "terminationReason": term_reason,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision

    # Historical/new disable and an interrupted operator transition are
    # authoritative in both supported stop adapters. They never mean COMPLETE.
    override = stop_override(root)
    if override:
        decision = {"decision": "stop", "reason": "Stop gate operator override: " + override}
        log_hook_audit({"timestamp": now_iso, "conversationId": conv_id,
                        "terminationReason": term_reason, **decision}, root)
        return decision

    # 2. Fatal/runtime error passes through to Supervisor if genuine external error
    normal_turn_endings = {"model_stop", "no_tool_call", "no_tool_calls", "end_turn", "max_steps_exceeded", ""}
    if error and term_reason_norm not in normal_turn_endings:
        decision = {
            "decision": "stop",
            "reason": f"Execution error detected: '{error}'. Stop allowed.",
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "terminationReason": term_reason,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision
    return None


def _completion_claim_decision(payload, root, now_iso, term_reason, conv_id):
    """Read the response in memory and fail closed on an unverified completion claim."""
    # 3. False-completion-claim interceptor.  The final model response is
    # read in memory only and never persisted.  When the machine says
    # NOT_COMPLETE / INCONSISTENT but the response claims full Leanization,
    # the decision is a deny so the provider retries/rewrites with the
    # machine-truth feedback.
    final_response = str(
        payload.get("prompt_response")
        or payload.get("final_response")
        or payload.get("response")
        or ""
    )
    check: Optional[Dict[str, Any]] = None
    if str(final_response).strip():
        coord_dir = ROOT / "tools" / "coordinator"
        if str(coord_dir) not in sys.path:
            sys.path.insert(0, str(coord_dir))
        try:
            evaluate_completion_claim_guard = _static_agent_bridge.evaluate_completion_claim_guard
            check = run_completion_check(root=root, fix=False)
            if str(check.get("status")) != "COMPLETE" or str(check.get("completion_scope", "")).startswith("LIT-FOLLOWUP") :
                guard = evaluate_completion_claim_guard(check, final_response)
                if guard is not None and guard.get("decision") == "deny":
                    decision = {
                        "decision": "deny",
                        "reason": guard.get("feedback", "FALSE COMPLETION CLAIM"),
                        "false_completion_claim_detected": True,
                    }
                    log_hook_audit(
                        {
                            "timestamp": now_iso,
                            "pid": os.getpid(),
                            "conversationId": conv_id,
                            "terminationReason": term_reason,
                            "decision": decision["decision"],
                            "false_completion_claim_detected": True,
                        },
                        root,
                    )
                    return decision, check
        except Exception as exc:
            decision = {
                "decision": "deny",
                "reason": f"FALSE COMPLETION CLAIM\n\nGuard error: {exc}\nFailing closed.",
                "false_completion_claim_detected": True,
            }
            log_hook_audit(
                {
                    "timestamp": now_iso,
                    "pid": os.getpid(),
                    "conversationId": conv_id,
                    "terminationReason": term_reason,
                    "decision": decision["decision"],
                    "false_completion_claim_detected": True,
                },
                root,
            )
            return decision, check
    return None, check


def _completion_boundary_decision(check, status, research, root, now_iso, conv_id):
    """Distinguish scoped completion and blocked research before stall recovery."""
    if research.get("errors"):
        decision = {"decision": "stop", "reason": "Research continuation validation failed closed: "
                    + "; ".join(research["errors"]), "main_continuation": research}
        log_hook_audit({"timestamp": now_iso, "conversationId": conv_id,
                        "status": status, **decision}, root)
        return decision
    if status in {CompletionStatus.COMPLETE.value, CompletionStatus.BLOCKED_ONLY.value} and research.get("unresolved"):
        decision = {
            "decision": "continue" if research.get("actionable") else "stop",
            "reason": ("Local scope=" + str(check.get("completion_scope", "UNKNOWN")) +
                       " is " + str(status) + "; authorized research remains open. " +
                       " ".join(continuation_instructions(research))),
            "continuation_state": "CONTINUE" if research.get("actionable") else "WAIT_EXTERNAL",
            "main_continuation": research,
        }
        log_hook_audit({"timestamp": now_iso, "conversationId": conv_id,
                        "status": status, **decision}, root)
        return decision

    if status == CompletionStatus.COMPLETE.value:
        decision = {
            "decision": "stop",
            "reason": "Verified completion scope=" + str(check.get("completion_scope", "THESIS_FULL_LEANIZATION")) + "; stopping allowed for that scope only.",
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "status": status,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision

    if status == CompletionStatus.BLOCKED_ONLY.value:
        decision = {
            "decision": "stop",
            "reason": (
                "Named completion scope=" + str(check.get("completion_scope", "THESIS_FULL_LEANIZATION"))
                + " is BLOCKED_ONLY and no additional authorized executable research action is visible. "
                "This is a blocked boundary, not full mathematical completion."
            ),
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "status": status,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision

    if status == CompletionStatus.ERROR.value:
        decision = {
            "decision": "stop",
            "reason": f"Completion check returned ERROR: {check.get('reason')}. Stop allowed.",
        }
        log_hook_audit(
            {
                "timestamp": now_iso,
                "pid": os.getpid(),
                "conversationId": conv_id,
                "status": status,
                "decision": decision["decision"],
                "reason": decision["reason"],
            },
            root,
        )
        return decision
    return None


def evaluate_stop(
    payload: Dict[str, Any],
    root: Path = ROOT,
    state_file: Path = STATE_FILE,
) -> Dict[str, str]:
    """Core decision function for the Stop Hook V2."""
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    term_reason = payload.get("terminationReason", "model_stop")
    error = payload.get("error", "")
    conv_id = payload.get("conversationId", "")

    decision = _operator_stop_decision(root, now_iso, term_reason, error, conv_id)
    if decision is not None:
        return decision

    decision, check = _completion_claim_decision(payload, root, now_iso, term_reason, conv_id)
    if decision is not None:
        return decision

    # 4. Check completion gate
    if check is None:
        check = run_completion_check(root=root, fix=False)
    status = check.get("status")
    research = continuation_snapshot(root)
    decision = _completion_boundary_decision(check, status, research, root, now_iso, conv_id)
    if decision is not None:
        return decision

    # 4. Handle CONTINUE or INCONSISTENT
    # STALLED != COMPLETE: Never exit on stall! Use tiered recovery instead.
    session_key, camp_id, goal_fp = get_session_key(root, conv_id)
    state = load_state(state_file)
    sessions = state.setdefault("sessions", {})
    sess_data = sessions.setdefault(
        session_key,
        {
            "campaign_id": camp_id,
            "conversation_id": conv_id,
            "goal_fingerprint": goal_fp,
            "consecutive_stalls": 0,
            "last_signature": "",
            "history": [],
        },
    )

    current_sig = check.get("stall_signature", "")
    last_sig = sess_data.get("last_signature", "")
    stalls = sess_data.get("consecutive_stalls", 0)

    if current_sig == last_sig and current_sig != "":
        stalls += 1
    else:
        stalls = 0

    sess_data["consecutive_stalls"] = stalls
    sess_data["last_signature"] = current_sig
    sess_data.setdefault("history", []).append(
        {
            "timestamp": now_iso,
            "signature": current_sig[:16],
            "stalls": stalls,
        }
    )
    # Keep history bounded
    if len(sess_data["history"]) > 20:
        sess_data["history"] = sess_data["history"][-20:]

    save_state(state, state_file)

    msg = build_continue_message(check, stalls, session_key)
    decision = {
        "decision": "continue",
        "reason": msg,
    }

    log_hook_audit(
        {
            "timestamp": now_iso,
            "pid": os.getpid(),
            "session": session_key,
            "conversationId": conv_id,
            "status": status,
            "stalls": stalls,
            "decision": "continue",
            "reasonSnippet": msg[:120],
        },
        root,
    )
    return decision


def main() -> int:
    payload: Dict[str, Any] = {}
    if not sys.stdin.isatty():
        try:
            raw = sys.stdin.read().strip()
            if raw:
                payload = json.loads(raw)
        except Exception as exc:
            sys.stderr.write(f"WARNING: failed to parse stdin JSON: {exc}\n")

    ws_paths = payload.get("workspacePaths", [])
    root = Path(ws_paths[0]).resolve() if ws_paths else ROOT

    decision = evaluate_stop(payload, root=root)
    print(json.dumps(decision, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
