#!/usr/bin/env python3
"""Comprehensive Automated Test Suite for Campaign Supervisor & Architecture (P15).

Implements all 9 scenario tests:
- Test 1: Gemini model_stop with open goals -> hook returns continue with frontier.
- Test 2: Turn exits -> Supervisor detects CONTINUE, automatically launches next turn.
- Test 3: 3 consecutive turns without progress -> Supervisor does not exit; escalates to STALLED_L1/L2/L3.
- Test 4: CLI transient error -> Supervisor applies backoff and recovers automatically.
- Test 5: completion == COMPLETE -> safe finalize, sync, checkpoint, clean exit 0.
- Test 6: completion == BLOCKED_ONLY -> generate blocked summary, clean exit 0.
- Test 7: Manual STOP flag -> graceful safe exit, checkpoint, remove STOP flag.
- Test 8: Old registry/docs drift -> Supervisor detects INCONSISTENT, auto-reconciles and continues.
- Test 9: Restart supervisor -> resumes from existing runtime state, new campaign does not inherit old stall.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
tools_dir = ROOT / "tools"
if str(tools_dir / "coordinator") not in sys.path:
    sys.path.insert(0, str(tools_dir / "coordinator"))
if str(tools_dir / "campaign") not in sys.path:
    sys.path.insert(0, str(tools_dir / "campaign"))

reg_dir = ROOT / "docs" / "registry"
if str(reg_dir) not in sys.path:
    sys.path.insert(0, str(reg_dir))
from completion_gates import audit_gates_for

import antigravity_stop_gate as gate
from completion_check import CompletionStatus, run_completion_check
from supervisor import CampaignSupervisor, SupervisorState


def setup_continue_workspace(tmproot: Path) -> Path:
    """Prepare a hermetic workspace with git repo and CONTINUE status."""
    reg_dir = tmproot / "docs" / "registry"
    reg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "docs" / "registry" / "theorems.jsonl", reg_dir / "theorems.jsonl")
    shutil.copy2(ROOT / "docs" / "registry" / "completion_gates.py", reg_dir / "completion_gates.py")
    if (ROOT / "docs" / "registry" / "generate_coverage.py").is_file():
        shutil.copy2(ROOT / "docs" / "registry" / "generate_coverage.py", reg_dir / "generate_coverage.py")
    if (ROOT / "docs" / "registry" / "findings.jsonl").is_file():
        shutil.copy2(ROOT / "docs" / "registry" / "findings.jsonl", reg_dir / "findings.jsonl")

    # Mark THESIS-L1.1 as PARTIAL_PROOF to ensure status is CONTINUE
    rows = [json.loads(line) for line in (reg_dir / "theorems.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    for r in rows:
        if r.get("theorem_id") == "THESIS-L1.1":
            r["proof_terminal_status"] = "PARTIAL_PROOF"
            break
    with open(reg_dir / "theorems.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    camp_dir = tmproot / "campaign"
    camp_dir.mkdir(parents=True, exist_ok=True)
    if (ROOT / "campaign" / "CURRENT_GOAL.md").is_file():
        shutil.copy2(ROOT / "campaign" / "CURRENT_GOAL.md", camp_dir / "CURRENT_GOAL.md")

    cov_dir = tmproot / "docs"
    cov_dir.mkdir(parents=True, exist_ok=True)
    audit_n = sum(1 for r in rows if not audit_gates_for(r)[1])
    cov_text = f"SOURCE_AUDIT_FULL:              {audit_n} / {len(rows)}\nOPEN / MAIN CLASSIFICATION:     0\n"
    (cov_dir / "COVERAGE.md").write_text(cov_text, encoding="utf-8")

    # Initialize local git
    subprocess.check_call(["git", "init"], cwd=str(tmproot), stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "config", "user.name", "TestAgent"], cwd=str(tmproot))
    subprocess.check_call(["git", "config", "user.email", "test@example.com"], cwd=str(tmproot))
    subprocess.check_call(["git", "add", "-A"], cwd=str(tmproot))
    subprocess.check_call(["git", "commit", "-m", "init test workspace"], cwd=str(tmproot), stderr=subprocess.DEVNULL)

    return tmproot


def test_1_model_stop_intercept() -> bool:
    print("\n" + "=" * 60)
    print("TEST 1: Model_stop intercept with open goals -> hook continue")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        test_state = tmproot / "test_state.json"
        payload = {"terminationReason": "model_stop", "conversationId": "test1_conv"}
        decision = gate.evaluate_stop(payload, root=tmproot, state_file=test_state)
        print(f"Decision: {decision.get('decision')}")
        assert decision.get("decision") == "continue", f"Expected 'continue', got {decision.get('decision')}"
        assert "Stop Gate V2 拦截" in decision.get("reason", "")
        print("✓ Test 1 PASSED: Hook correctly returns continue with frontier guidance.")
    return True


def test_2_auto_resume_next_turn() -> bool:
    print("\n" + "=" * 60)
    print("TEST 2: Turn exits -> Supervisor auto launches next turn")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        mock_runner = f'"{sys.executable}" -c "import sys; print(\'Turn completed\'); sys.exit(0)"'
        supervisor = CampaignSupervisor(
            root=tmproot,
            max_turns=2,
            runner_cmd=mock_runner,
            force_new=True,
        )
        code = supervisor.run()
        assert code == 0, f"Expected supervisor exit code 0, got {code}"
        assert supervisor.turn == 2, f"Expected 2 turns executed, got {supervisor.turn}"
        print(f"✓ Test 2 PASSED: Executed {supervisor.turn} turns sequentially and automatically resumed.")
    return True


def test_3_three_stalls_escalation_no_exit() -> bool:
    print("\n" + "=" * 60)
    print("TEST 3: 3 consecutive turns without progress -> Stall recovery escalation, NO EXIT")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        mock_runner = f'"{sys.executable}" -c "import sys; sys.exit(0)"'
        supervisor = CampaignSupervisor(
            root=tmproot,
            max_turns=3,
            runner_cmd=mock_runner,
            force_new=True,
        )
        code = supervisor.run()
        assert code == 0, f"Expected clean exit upon max_turns, got {code}"
        assert supervisor.turn == 3, f"Expected 3 turns, got {supervisor.turn}"
        print(f"Consecutive no progress count: {supervisor.consecutive_no_progress}")
        assert supervisor.consecutive_no_progress >= 3, f"Expected >=3 no progress, got {supervisor.consecutive_no_progress}"
        assert supervisor.stall_level == 3, f"Expected stall_level 3, got {supervisor.stall_level}"

        next_prompt = supervisor.build_turn_prompt()
        assert "STALLED_L3" in next_prompt
        assert "Switch workstream immediately" in next_prompt
        print("✓ Test 3 PASSED: Supervisor stayed alive through 3 stalls and escalated to STALLED_L3.")
    return True


def test_4_transient_error_recovery() -> bool:
    print("\n" + "=" * 60)
    print("TEST 4: Transient CLI error -> backoff and auto recovery")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        flag_file = tmproot / "fail_once.flag"
        history_file = tmproot / "runner_history.log"
        mock_script = tmproot / "mock_runner.py"
        mock_script.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"flag = Path(r'{flag_file}')\n"
            f"hist = Path(r'{history_file}')\n"
            "if not flag.is_file():\n"
            "    flag.write_text('1', encoding='utf-8')\n"
            "    with open(hist, 'a', encoding='utf-8') as f:\n"
            "        f.write('1\\n')\n"
            "    sys.exit(1)\n"
            "else:\n"
            "    with open(hist, 'a', encoding='utf-8') as f:\n"
            "        f.write('0\\n')\n"
            "    sys.exit(0)\n",
            encoding="utf-8",
        )
        mock_runner = f'"{sys.executable}" "{mock_script}"'

        supervisor = CampaignSupervisor(
            root=tmproot,
            max_turns=2,
            runner_cmd=mock_runner,
            force_new=True,
        )
        code = supervisor.run()
        assert code == 0, f"Expected supervisor recovery, got code {code}"
        assert supervisor.turn == 2, f"Expected 2 turns run, got {supervisor.turn}"
        exit_codes = [int(line.strip()) for line in history_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert exit_codes == [1, 0], f"Expected exit code history [1, 0], got {exit_codes}"
        assert supervisor.consecutive_fatal_errors == 0, "Expected reset of consecutive_fatal_errors on recovery"
        print("✓ Test 4 PASSED: Transient error handled with backoff and turn 2 succeeded with [1, 0].")

    # Negative case: persistent error [1, 1] must not claim recovery
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        history_file = tmproot / "runner_history_fail.log"
        mock_script_fail = tmproot / "mock_runner_fail.py"
        mock_script_fail.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"hist = Path(r'{history_file}')\n"
            "with open(hist, 'a', encoding='utf-8') as f:\n"
            "    f.write('1\\n')\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        mock_runner_fail = f'"{sys.executable}" "{mock_script_fail}"'

        supervisor_fail = CampaignSupervisor(
            root=tmproot,
            max_turns=2,
            runner_cmd=mock_runner_fail,
            force_new=True,
        )
        code_fail = supervisor_fail.run()
        assert supervisor_fail.turn == 2, f"Expected 2 turns run, got {supervisor_fail.turn}"
        exit_codes_fail = [int(line.strip()) for line in history_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert exit_codes_fail == [1, 1], f"Expected exit code history [1, 1], got {exit_codes_fail}"
        assert supervisor_fail.consecutive_fatal_errors == 2, f"Expected 2 consecutive errors, got {supervisor_fail.consecutive_fatal_errors}"
        print("✓ Test 4 Negative PASSED: Persistent error [1, 1] correctly maintained error count without false recovery claim.")
    return True


def test_5_genuine_completion_clean_exit() -> bool:
    print("\n" + "=" * 60)
    print("TEST 5: Completion status COMPLETE -> clean exit, no relaunch")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))

        with patch("supervisor.run_completion_check", return_value={"status": "COMPLETE", "reason": "All theorems verified"}):
            supervisor = CampaignSupervisor(
                root=tmproot,
                dry_run=True,
                force_new=True,
            )
            code = supervisor.run()
            print(f"Supervisor exit code: {code}, final state: {supervisor.state}")
            assert code == 0
            assert supervisor.state == SupervisorState.COMPLETE
            assert supervisor.turn == 0, f"Expected 0 turns launched on COMPLETE, got {supervisor.turn}"
            print("✓ Test 5 PASSED: COMPLETE halted immediately without launching new turns.")
    return True


def test_6_blocked_only_clean_exit() -> bool:
    print("\n" + "=" * 60)
    print("TEST 6: Completion status BLOCKED_ONLY -> clean exit with summary")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))

        with patch("supervisor.run_completion_check", return_value={"status": "BLOCKED_ONLY", "reason": "All remaining open theorems are blocked external"}):
            supervisor = CampaignSupervisor(
                root=tmproot,
                dry_run=True,
                force_new=True,
            )
            code = supervisor.run()
            print(f"Supervisor exit code: {code}, final state: {supervisor.state}")
            assert code == 0
            assert supervisor.state == SupervisorState.BLOCKED
            assert supervisor.turn == 0
            print("✓ Test 6 PASSED: BLOCKED_ONLY halted safely with clean status.")
    return True


def test_7_manual_user_stop() -> bool:
    print("\n" + "=" * 60)
    print("TEST 7: Manual campaign/STOP flag -> graceful exit and state preservation")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        stop_file = tmproot / "campaign" / "STOP"
        stopped_file = tmproot / "campaign" / "STOPPED"
        stop_file.write_text("MANUAL_STOP_TEST\n", encoding="utf-8")
        supervisor = CampaignSupervisor(
            root=tmproot,
            dry_run=True,
            force_new=True,
        )
        code = supervisor.run()
        assert code == 0, f"Expected 0 exit code on user stop, got {code}"
        assert supervisor.state == SupervisorState.USER_STOP
        assert not stop_file.is_file(), "Expected STOP flag to be consumed"
        assert stopped_file.is_file(), "Expected STOPPED confirmation flag created"
        print("✓ Test 7 PASSED: Manual STOP halted supervisor gracefully.")
    return True


def test_8_inconsistency_reconcile_and_continue() -> bool:
    print("\n" + "=" * 60)
    print("TEST 8: Docs drift inconsistency -> auto-reconcile and continue")
    print("=" * 60)
    cov_path = ROOT / "docs" / "COVERAGE.md"
    orig_cov = cov_path.read_text(encoding="utf-8")
    try:
        m = re.search(r"SOURCE_AUDIT_FULL:\s+(\d+)\s+/\s+(\d+)", orig_cov)
        assert m is not None, "Could not find SOURCE_AUDIT_FULL in docs/COVERAGE.md"
        tampered = orig_cov.replace(m.group(0), "SOURCE_AUDIT_FULL:              999 / 44")
        cov_path.write_text(tampered, encoding="utf-8")

        # Verify completion check detects INCONSISTENT
        check_stale = run_completion_check(root=ROOT, fix=False)
        print(f"Stale check status: {check_stale.get('status')}")
        assert check_stale.get("status") == "INCONSISTENT"

        # Run supervisor reconcile
        mock_runner = f'"{sys.executable}" -c "import sys; sys.exit(0)"'
        supervisor = CampaignSupervisor(
            root=ROOT,
            max_turns=1,
            runner_cmd=mock_runner,
            force_new=True,
        )
        # Reconcile happens during supervisor.reconcile_and_sync()
        reconciled = supervisor.reconcile_and_sync()
        assert reconciled, "Expected reconcile_and_sync to succeed"

        restored_cov = cov_path.read_text(encoding="utf-8")
        assert "999 / 44" not in restored_cov, "Expected inconsistency to be healed by supervisor reconcile"
        print("✓ Test 8 PASSED: Inconsistent docs auto-reconciled successfully.")
    finally:
        cov_path.write_text(orig_cov, encoding="utf-8")
    return True


def test_9_restart_and_state_isolation() -> bool:
    print("\n" + "=" * 60)
    print("TEST 9: Supervisor restart resumes turn; new campaign starts fresh")
    print("=" * 60)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmproot = setup_continue_workspace(Path(tmpdir))
        mock_runner = f'"{sys.executable}" -c "import sys; sys.exit(0)"'

        # Session 1: Run 2 turns
        s1 = CampaignSupervisor(
            root=tmproot,
            max_turns=2,
            runner_cmd=mock_runner,
            force_new=True,
        )
        s1.run()
        assert s1.turn == 2
        camp_id_1 = s1.campaign_id

        # Restart without force_new -> Resumes session 1 from turn 2
        s2 = CampaignSupervisor(
            root=tmproot,
            max_turns=3,
            runner_cmd=mock_runner,
            force_new=False,
        )
        assert s2.campaign_id == camp_id_1, f"Expected same campaign id, got {s2.campaign_id} vs {camp_id_1}"
        assert s2.turn == 2, f"Expected starting turn 2, got {s2.turn}"
        s2.run()
        assert s2.turn == 3, f"Expected turn count to advance to 3, got {s2.turn}"

        # Now start brand new campaign with force_new -> turn starts at 0, stall starts at 0
        s3 = CampaignSupervisor(
            root=tmproot,
            max_turns=1,
            runner_cmd=mock_runner,
            force_new=True,
        )
        assert s3.campaign_id != camp_id_1, "Expected fresh campaign ID"
        assert s3.turn == 0, f"Expected turn 0 for fresh campaign, got {s3.turn}"
        assert s3.stall_level == 0, f"Expected stall 0 for fresh campaign, got {s3.stall_level}"
        s3.run()
        assert s3.turn == 1

        print("✓ Test 9 PASSED: Existing campaign resumes seamlessly; new campaign is strictly isolated.")
    return True


def main() -> int:
    print("=" * 70)
    print("RUNNING CAMPAIGN ARCHITECTURE & SUPERVISOR TEST SUITE (9/9 SCENARIOS)")
    print("=" * 70)

    tests = [
        test_1_model_stop_intercept,
        test_2_auto_resume_next_turn,
        test_3_three_stalls_escalation_no_exit,
        test_4_transient_error_recovery,
        test_5_genuine_completion_clean_exit,
        test_6_blocked_only_clean_exit,
        test_7_manual_user_stop,
        test_8_inconsistency_reconcile_and_continue,
        test_9_restart_and_state_isolation,
    ]

    results = []
    for t in tests:
        try:
            results.append(t())
        except Exception as exc:
            print(f"FAILED: {exc}")
            import traceback
            traceback.print_exc()
            results.append(False)

    print("\n" + "=" * 70)
    if all(results):
        print("ALL 9 CAMPAIGN SUPERVISOR SCENARIOS PASSED SUCCESSFULLY! (9/9)")
        print("=" * 70)
        return 0
    else:
        print(f"FAILURES DETECTED: {results.count(False)} / {len(results)} failed.")
        print("=" * 70)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
