#!/usr/bin/env python3
"""Hermetic tests for the provider-neutral agent bridge.

The bridge is intentionally tested with injected completion/runtime snapshots:
the provider adapters must be deterministic without touching the live SQLite
state, while the real CLI is covered separately by the project smoke command.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COORDINATOR = ROOT / "tools" / "coordinator"
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))

from agent_bridge import (  # noqa: E402
    BridgeDecision,
    build_context,
    evaluate_event,
    normalize_event,
    normalize_provider,
    render_provider_response,
)


def completion_snapshot(
    *,
    status: str = "CONTINUE",
    signature: str = "stable-frontier",
    frontier: bool = True,
    frontier_actionable: bool = True,
) -> dict:
    return {
        "status": status,
        "reason": "synthetic bridge test",
        "stall_signature": signature,
        "open_theorems_count": 0,
        "partial_count": 1,
        "external_block_count": 0,
        "current_executable_frontier": (
            [
                {
                    "id": "TEST-FRONTIER",
                    "target": "FinitePGroups.Test.goal",
                    "suggested_action": "produce one bounded evidence artifact",
                    "actionable": frontier_actionable,
                }
            ]
            if frontier
            else []
        ),
    }


def runtime_snapshot(**overrides: int | str) -> dict:
    result: dict = {
        "db_status": "INJECTED",
        "execution_mode": "SINGLE",
        "ready_tasks": 0,
        "live_tasks": 0,
        "queued_builds": 0,
        "held_slots": 0,
        "task_counts": {},
        "build_counts": {},
    }
    result.update(overrides)
    return result


def test_provider_and_event_normalization() -> None:
    assert normalize_provider("gemini-cli") == "gemini"
    assert normalize_provider("GitHub_Copilot") == "copilot"
    assert normalize_provider("MiMo Desktop") == "mimo"
    cases = [
        ("gemini", {"hook_event_name": "AfterAgent"}, "STOP"),
        ("claude", {"hook_event_name": "SubagentStop"}, "SUBAGENT_STOP"),
        ("cursor", {"hook_event_name": "stop"}, "STOP"),
        ("codex", {"hook_event_name": "SessionStart"}, "SESSION_START"),
        ("copilot", {"hook_event_name": "agentStop"}, "STOP"),
        ("antigravity", {"terminationReason": "model_stop"}, "STOP"),
        ("mimo", {"hook_event_name": "session.post"}, "SESSION_END"),
        ("mimo", {"hook_event_name": "actor.preStop"}, "STOP"),
        ("mimo", {"hook_event_name": "actor.postStop"}, "SUBAGENT_STOP"),
    ]
    for provider, payload, expected in cases:
            assert normalize_event(provider, payload)["event"] == expected


def test_mimo_actor_post_stop_is_observation() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "mimo",
            {"hook_event_name": "actor.postStop", "session_id": "post-stop-session"},
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert result["event"]["event"] == "SUBAGENT_STOP"
        assert result["decision"] == BridgeDecision.CONTEXT_ONLY.value
        assert not (root / "bridge_state.json").exists()


def test_stall_budget_and_progress_reset() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        state_file = root / "bridge_state.json"
        payload = {"hook_event_name": "AfterAgent", "session_id": "stall-session"}
        results = [
            evaluate_event(
                "gemini",
                payload,
                root=root,
                state_file=state_file,
                completion=completion_snapshot(),
                runtime=runtime_snapshot(),
            )
            for _ in range(4)
        ]
        assert [item["decision"] for item in results] == [
            BridgeDecision.CONTINUE.value,
            BridgeDecision.CONTINUE.value,
            BridgeDecision.CONTINUE.value,
            BridgeDecision.WAIT_EXTERNAL.value,
        ]
        assert [item["stall_count"] for item in results] == [0, 1, 2, 3]

        changed = evaluate_event(
            "gemini",
            payload,
            root=root,
            state_file=state_file,
            completion=completion_snapshot(signature="new-frontier-state"),
            runtime=runtime_snapshot(),
        )
        assert changed["decision"] == BridgeDecision.CONTINUE.value
        assert changed["stall_count"] == 0


def test_no_frontier_is_wait_external() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "codex",
            {"hook_event_name": "Stop", "session_id": "empty-session"},
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(frontier=False),
            runtime=runtime_snapshot(),
        )
        assert result["decision"] == BridgeDecision.WAIT_EXTERNAL.value
        assert "not COMPLETE" in result["reason"]


def test_non_executable_frontier_is_wait_external() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "codex",
            {"hook_event_name": "Stop", "session_id": "non-executable-session"},
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(frontier=True, frontier_actionable=False),
            runtime=runtime_snapshot(),
        )
        assert result["decision"] == BridgeDecision.WAIT_EXTERNAL.value
        assert result["snapshot"]["frontier_count"] == 0
        assert result["snapshot"]["actionable"] is False


def test_scoped_blocked_only_does_not_hide_global_ready() -> None:
    """Regression: legacy LIT scope blocked while Main has 27 claimable cards."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text(
            "/goal current finite-p-group open frontier\n", encoding="utf-8"
        )
        completion = completion_snapshot(status="BLOCKED_ONLY", frontier=False)
        completion["completion_scope"] = "LIT-FOLLOWUP-v1"
        result = evaluate_event(
            "gemini",
            {"hook_event_name": "AfterAgent", "session_id": "scoped-blocked"},
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion,
            runtime=runtime_snapshot(ready_tasks=27),
        )
        assert result["snapshot"]["actionable"] is True
        assert result["decision"] == BridgeDecision.CONTINUE.value
        assert "not COMPLETE" in result["reason"]
        context = build_context(result["snapshot"])
        assert "global Main task ledger still has READY=27" in context
        assert "No executable frontier/live task/build queue" not in context


def test_native_loop_guards_and_manual_abort() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        base = {
            "hook_event_name": "Stop",
            "session_id": "guard-session",
        }
        for payload in (
            {**base, "stop_hook_active": True},
            {**base, "loop_count": 8},
            {**base, "terminationReason": "user_interrupt"},
        ):
            result = evaluate_event(
                "claude",
                payload,
                root=root,
                state_file=root / "bridge_state.json",
                completion=completion_snapshot(),
                runtime=runtime_snapshot(),
            )
            expected = (
                BridgeDecision.STOP.value
                if payload.get("terminationReason")
                else BridgeDecision.WAIT_EXTERNAL.value
            )
            assert result["decision"] == expected

        (root / "campaign" / "STOP").write_text("manual\n", encoding="utf-8")
        result = evaluate_event(
            "cursor",
            base,
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert result["decision"] == BridgeDecision.STOP.value


def test_terminal_and_provider_wire_contracts() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "codex",
            {"hook_event_name": "Stop", "session_id": "terminal-session"},
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(status="COMPLETE", frontier=False),
            runtime=runtime_snapshot(),
        )
        assert result["decision"] == BridgeDecision.STOP.value
        assert "COMPLETE" in result["reason"]

        continuation = dict(result, decision=BridgeDecision.CONTINUE.value, reason="continue reason")
        expected_continue = {
            "gemini": {"decision": "deny", "reason": "continue reason"},
            "claude": {"decision": "block", "reason": "continue reason"},
            "codex": {"decision": "block", "reason": "continue reason"},
            "copilot": {"decision": "block", "reason": "continue reason"},
            "cursor": {"followup_message": "continue reason"},
            "antigravity": {"decision": "continue", "reason": "continue reason"},
            "mimo": {"decision": "CONTINUE", "reason": "continue reason", "continue": True},
        }
        for provider, expected in expected_continue.items():
            continuation["event"] = {"provider": provider, "host_event": "Stop"}
            assert render_provider_response(continuation) == expected

        context = dict(result, decision=BridgeDecision.CONTEXT_ONLY.value, reason="context")
        context["event"] = {"provider": "codex", "host_event": "SessionStart"}
        rendered_context = render_provider_response(context)
        assert rendered_context["hookSpecificOutput"]["additionalContext"] == "context"

        context["event"] = {"provider": "mimo", "host_event": "session.pre"}
        assert render_provider_response(context) == {"decision": "CONTEXT_ONLY", "reason": "context"}

        context["event"] = {"provider": "antigravity", "host_event": "PreInvocation"}
        assert render_provider_response(context) == {"injectSteps": [{"ephemeralMessage": "context"}]}

        terminal = dict(result, decision=BridgeDecision.STOP.value, reason="stop reason")
        terminal["event"] = {"provider": "mimo", "host_event": "session.post"}
        assert render_provider_response(terminal) == {
            "decision": "STOP",
            "reason": "stop reason",
            "continue": False,
        }

        parsed_error = evaluate_event(
            "gemini",
            {},
            root=root,
            state_file=root / "parse_state.json",
            parse_error="invalid JSON",
        )
        assert parsed_error["decision"] == BridgeDecision.FAIL_CLOSED.value
        assert render_provider_response(parsed_error)["continue"] is False


def test_cancelled_actor_never_continues() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        for payload in (
            {
                "hook_event_name": "actor.postStop",
                "session_id": "cancel-1",
                "agent_id": "general-13",
                "agentType": "general",
                "mode": "subagent",
                "outcome": "cancelled",
            },
            {
                "hook_event_name": "SubagentStop",
                "session_id": "cancel-2",
                "agent_id": "general-14",
                "status": "cancelled",
            },
            {
                "hook_event_name": "actor.preStop",
                "session_id": "cancel-3",
                "agent_id": "general-15",
                "agentType": "general",
                "user_abort": True,
            },
        ):
            result = evaluate_event(
                "mimo",
                payload,
                root=root,
                state_file=root / "bridge_state.json",
                completion=completion_snapshot(),
                runtime=runtime_snapshot(ready_tasks=10, live_tasks=5, queued_builds=1),
            )
            assert result["decision"] == BridgeDecision.STOP.value, payload
            assert result["event"]["user_abort"] is True
            rendered = render_provider_response(result)
            assert rendered["continue"] is False
            assert "never force-continue" in rendered["reason"] or "cancellation" in rendered["reason"].lower()


def test_subagent_delivery_stops_without_force_continue() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "mimo",
            {
                "hook_event_name": "actor.preStop",
                "session_id": "subagent-stop",
                "agent_id": "general-17",
                "agentType": "general",
                "mode": "subagent",
                "status": "completed",
                "terminationReason": "agent_done",
            },
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(),
            runtime=runtime_snapshot(ready_tasks=8, live_tasks=4, queued_builds=1),
        )
        assert result["decision"] == BridgeDecision.WAIT_EXTERNAL.value
        assert result["event"]["is_subagent"] is True
        rendered = render_provider_response(result)
        assert rendered["continue"] is False
        assert "Subagent delivery accepted" in rendered["reason"]

        forced = evaluate_event(
            "mimo",
            {
                "hook_event_name": "actor.preStop",
                "session_id": "subagent-stop",
                "agent_id": "general-17",
                "agentType": "general",
                "mode": "subagent",
                "status": "completed",
                "terminationReason": "agent_done",
                "allow_force_continue": True,
            },
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(signature="forced-child-hop"),
            runtime=runtime_snapshot(ready_tasks=8, live_tasks=4, queued_builds=1),
        )
        assert forced["decision"] == BridgeDecision.CONTINUE.value
        assert render_provider_response(forced)["continue"] is True


def test_agent_done_is_normal_stop_not_error() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "mimo",
            {
                "hook_event_name": "actor.preStop",
                "session_id": "agent-done",
                "agent_id": "general-18",
                "agentType": "general",
                "mode": "subagent",
                "status": "completed",
                "terminationReason": "agent_done",
                "error": "handoff already on disk",
            },
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert result["decision"] != BridgeDecision.STOP.value or "External agent/runtime error" not in result["reason"]
        assert result["decision"] == BridgeDecision.WAIT_EXTERNAL.value


def test_main_agent_still_can_continue() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        result = evaluate_event(
            "mimo",
            {
                "hook_event_name": "session.post",
                "session_id": "main-continue",
                "agent_id": "main",
                "agentType": "main",
                "status": "completed",
                "terminationReason": "completed",
            },
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(),
            runtime=runtime_snapshot(ready_tasks=3, live_tasks=2, queued_builds=1),
        )
        assert result["event"]["is_subagent"] is False
        assert result["decision"] == BridgeDecision.CONTINUE.value
        assert render_provider_response(result)["continue"] is True


def test_goal_survives_hang_telemetry() -> None:
    """A hang/kill sweep must not be promoted to a user abort of the goal."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        for payload in (
            {
                "hook_event_name": "session.post",
                "session_id": "hang-keepalive",
                "agent_id": "main",
                "agentType": "main",
                "mode": "session",
                "status": "killed",
                "terminationReason": "timeout_resource",
                "error": "bridge timed out after 30000ms",
                "user_abort": False,
            },
            {
                "hook_event_name": "SessionEnd",
                "session_id": "hang-keepalive-2",
                "agent_id": "main",
                "agentType": "main",
                "mode": "session",
                "terminationReason": "killed",
                "error": "AbortError",
                "user_abort": False,
                "host_can_wakeup": True,
            },
        ):
            result = evaluate_event(
                "mimo",
                payload,
                root=root,
                state_file=root / "bridge_state.json",
                completion=completion_snapshot(signature=f"hang-{payload['session_id']}"),
                runtime=runtime_snapshot(ready_tasks=4, live_tasks=1, queued_builds=0),
            )
            assert result["event"]["explicit_user_abort"] is False, payload
            assert result["event"]["user_abort"] is False, payload
            assert result["event"]["hang_telemetry"] is True, payload
            assert result["decision"] == BridgeDecision.CONTINUE.value, (payload, result["decision"], result["reason"])
            assert "keep-alive" in result["reason"].lower() or "not a user abort" in result["reason"].lower()
            assert render_provider_response(result)["continue"] is True

        # An explicit user abort must still stop the goal.
        explicit = evaluate_event(
            "mimo",
            {
                "hook_event_name": "session.post",
                "session_id": "hang-keepalive-explicit",
                "agent_id": "main",
                "agentType": "main",
                "mode": "session",
                "terminationReason": "killed",
                "user_abort": True,
            },
            root=root,
            state_file=root / "bridge_state.json",
            completion=completion_snapshot(signature="hang-explicit"),
            runtime=runtime_snapshot(ready_tasks=4),
        )
        assert explicit["decision"] == BridgeDecision.STOP.value
        assert explicit["event"]["user_abort"] is True


def test_antigravity_loop_guard_and_disable_switch() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "campaign").mkdir()
        (root / "campaign" / "CURRENT_GOAL.md").write_text("/goal synthetic\n", encoding="utf-8")
        state_file = root / "bridge_state.json"

        # Turn 1: executionNum=1 with frontier -> CONTINUE
        payload_t1 = {
            "executionNum": 1,
            "terminationReason": "model_stop",
            "error": "",
            "fullyIdle": True,
            "conversationId": "ag-conv-1",
        }
        res_t1 = evaluate_event(
            "antigravity",
            payload_t1,
            root=root,
            state_file=state_file,
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert res_t1["decision"] == BridgeDecision.CONTINUE.value
        assert render_provider_response(res_t1) == {"decision": "continue", "reason": res_t1["reason"]}

        # Turn 2: executionNum=2 (host re-entered) -> Recognized as stop_hook_active -> WAIT_EXTERNAL (stop)
        payload_t2 = {
            "executionNum": 2,
            "terminationReason": "model_stop",
            "error": "",
            "fullyIdle": True,
            "conversationId": "ag-conv-1",
        }
        res_t2 = evaluate_event(
            "antigravity",
            payload_t2,
            root=root,
            state_file=state_file,
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert res_t2["decision"] == BridgeDecision.WAIT_EXTERNAL.value
        assert render_provider_response(res_t2) == {"decision": "stop", "reason": res_t2["reason"]}

        # Turn 3: Even without executionNum, Antigravity stall cap is 1 (not 3)
        state_file_stall = root / "bridge_state_stall.json"
        payload_stall = {
            "executionNum": 1,
            "terminationReason": "model_stop",
            "conversationId": "ag-conv-stall",
        }
        res_s0 = evaluate_event(
            "antigravity",
            payload_stall,
            root=root,
            state_file=state_file_stall,
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        assert res_s0["decision"] == BridgeDecision.CONTINUE.value
        res_s1 = evaluate_event(
            "antigravity",
            payload_stall,
            root=root,
            state_file=state_file_stall,
            completion=completion_snapshot(),
            runtime=runtime_snapshot(),
        )
        # 2nd call with same signature immediately triggers WAIT_EXTERNAL under Antigravity
        assert res_s1["decision"] == BridgeDecision.WAIT_EXTERNAL.value
        assert render_provider_response(res_s1)["decision"] == "stop"

        # Disable switch via env var
        os.environ["ANTIGRAVITY_STOP_GATE_DISABLE"] = "1"
        try:
            res_disabled = evaluate_event(
                "antigravity",
                payload_t1,
                root=root,
                state_file=state_file,
                completion=completion_snapshot(),
                runtime=runtime_snapshot(),
            )
            assert res_disabled["decision"] == BridgeDecision.STOP.value
            assert render_provider_response(res_disabled)["decision"] == "stop"
        finally:
            del os.environ["ANTIGRAVITY_STOP_GATE_DISABLE"]


def main() -> int:
    tests = [
        test_provider_and_event_normalization,
        test_mimo_actor_post_stop_is_observation,
        test_stall_budget_and_progress_reset,
        test_no_frontier_is_wait_external,
        test_non_executable_frontier_is_wait_external,
        test_scoped_blocked_only_does_not_hide_global_ready,
        test_native_loop_guards_and_manual_abort,
        test_terminal_and_provider_wire_contracts,
        test_cancelled_actor_never_continues,
        test_subagent_delivery_stops_without_force_continue,
        test_agent_done_is_normal_stop_not_error,
        test_main_agent_still_can_continue,
        test_goal_survives_hang_telemetry,
        test_antigravity_loop_guard_and_disable_switch,
    ]
    for test in tests:
        test()
    print(f"ALL {len(tests)} AGENT BRIDGE VALIDATION SCENARIOS PASSED ({len(tests)}/{len(tests)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
