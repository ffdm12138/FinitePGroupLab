#!/usr/bin/env python3
"""Campaign Supervisor — Autonomous Long-Running Lifecycle Controller.

Oversees overnight/unattended formalization campaigns:
- Ensures single agent execution turns can exit while macro campaign persists.
- Manages state machine: INIT -> CHECKING -> RUNNING -> TURN_EXITED -> RESUMING -> BACKOFF -> COMPLETE / BLOCKED / USER_STOP / FATAL.
- STALLED != COMPLETE: Employs hierarchical recovery strategies (STALLED_L1, STALLED_L2, STALLED_L3).
- Progress detector tracks genuine math and proof advances.
- Generates periodic heartbeat.json and append-only supervisor.jsonl audit trail.
- Performs automated local git checkpoints on progress.
- Does NOT participate in mathematical proof generation; solely manages execution lifecycle.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Ensure tools/coordinator is available
coord_dir = ROOT / "tools" / "coordinator"
if str(coord_dir) not in sys.path:
    sys.path.insert(0, str(coord_dir))

try:
    from completion_check import CompletionStatus, run_completion_check
except ImportError:
    CompletionStatus = None
    run_completion_check = None


class SupervisorState(str, Enum):
    INIT = "INIT"
    CHECKING = "CHECKING"
    RUNNING = "RUNNING"
    TURN_EXITED = "TURN_EXITED"
    RESUMING = "RESUMING"
    BACKOFF = "BACKOFF"
    COMPLETE = "COMPLETE"
    BLOCKED = "BLOCKED"
    FATAL = "FATAL"
    USER_STOP = "USER_STOP"


ALLOWED_CHECKPOINT_DIRS = (
    "FinitePGroups/",
    "docs/registry/",
    "docs/dispatch/",
    "docs/literature/",
    "campaign/",
    "work/",
    "Research/",
    "article/",
)

ALLOWED_CHECKPOINT_ROOT_FILES = {
    "FinitePGroups.lean",
    "FullCertification.lean",
    "lakefile.toml",
    "lean-toolchain",
    "package.py",
    "docs/LITERATURE_LEDGER.jsonl",
}


def find_agy_binary() -> Optional[str]:
    """Locate Antigravity CLI executable."""
    env_agy = os.environ.get("AGY_BIN")
    if env_agy and Path(env_agy).is_file():
        return env_agy

    # Canonical Windows installation
    local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    candidate = local_app / "agy" / "bin" / "agy.exe"
    if candidate.is_file():
        return str(candidate)

    which = shutil.which("agy")
    if which:
        return which
    return None


def find_python_binary() -> str:
    """Reuse the interpreter that actually started this process; never guess another installation."""
    if not sys.executable:
        raise RuntimeError("CAMPAIGN_CURRENT_PYTHON_UNAVAILABLE")
    return sys.executable


class CampaignSupervisor:
    """Core autonomous campaign controller."""

    def __init__(
        self,
        root: Path = ROOT,
        max_turns: Optional[int] = None,
        dry_run: bool = False,
        runner_cmd: Optional[str] = None,
        force_new: bool = False,
    ):
        self.root = root.resolve()
        self.max_turns = max_turns
        self.dry_run = dry_run
        self.runner_cmd = runner_cmd
        self.force_new = force_new

        self.runtime_dir = self.root / "campaign" / "runtime"
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.active_file = self.runtime_dir / "active_campaign.json"
        self.heartbeat_file = self.runtime_dir / "heartbeat.json"
        self.log_file = self.runtime_dir / "supervisor.jsonl"
        self.last_action_file = self.runtime_dir / "last_action.json"
        self.stop_file = self.root / "campaign" / "STOP"
        self.stopped_file = self.root / "campaign" / "STOPPED"
        self.goal_file = self.root / "campaign" / "CURRENT_GOAL.md"

        self.python_bin = find_python_binary()
        self.agy_bin = find_agy_binary()

        self.campaign_id = ""
        self.turn = 0
        self.consecutive_no_progress = 0
        self.consecutive_fatal_errors = 0
        self.stall_level = 0
        self.last_progress_time = ""
        self.last_fingerprint: Dict[str, Any] = {}
        self.state = SupervisorState.INIT

        self._init_campaign()

    def _init_campaign(self) -> None:
        """Initialize or resume campaign session."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if not self.force_new and self.active_file.is_file():
            try:
                data = json.loads(self.active_file.read_text(encoding="utf-8"))
                self.campaign_id = data.get("campaign_id", "")
                self.turn = data.get("current_turn", 0)
                self.consecutive_no_progress = data.get("consecutive_no_progress", 0)
                self.stall_level = data.get("stall_level", 0)
                self.last_progress_time = data.get("last_successful_progress", now_iso)
                self._log_event("CAMPAIGN_RESUMED", {"campaign_id": self.campaign_id, "turn": self.turn})
                return
            except Exception as exc:
                sys.stderr.write(f"Warning: Failed to resume existing campaign: {exc}\n")

        # Start brand new campaign
        cid = f"CAMP-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        self.campaign_id = cid
        self.turn = 0
        self.consecutive_no_progress = 0
        self.stall_level = 0
        self.last_progress_time = now_iso
        self._save_active_campaign()
        self._log_event("CAMPAIGN_INITIALIZED", {"campaign_id": self.campaign_id})

    def _save_active_campaign(self) -> None:
        """Persist active campaign metadata."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        data = {
            "campaign_id": self.campaign_id,
            "current_turn": self.turn,
            "consecutive_no_progress": self.consecutive_no_progress,
            "stall_level": self.stall_level,
            "last_successful_progress": self.last_progress_time,
            "last_updated": now_iso,
        }
        try:
            self.active_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:
            sys.stderr.write(f"Warning: Failed to write active_campaign.json: {exc}\n")

    def _log_event(self, event: str, details: Dict[str, Any]) -> None:
        """Write append-only event to supervisor.jsonl."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        entry = {
            "timestamp": now_iso,
            "campaign_id": self.campaign_id,
            "turn": self.turn,
            "state": self.state.value if isinstance(self.state, SupervisorState) else str(self.state),
            "event": event,
            "details": details,
        }
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def update_heartbeat(self) -> None:
        """Update heartbeat.json for external monitoring and watchdog."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        git_head = self._get_git_head()
        data = {
            "campaign_id": self.campaign_id,
            "supervisor_pid": os.getpid(),
            "current_turn": self.turn,
            "current_state": self.state.value if isinstance(self.state, SupervisorState) else str(self.state),
            "last_successful_progress": self.last_progress_time,
            "current_git_head": git_head,
            "consecutive_no_progress": self.consecutive_no_progress,
            "stall_level": self.stall_level,
            "heartbeat_at": now_iso,
        }
        try:
            self.heartbeat_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def _get_git_head(self) -> str:
        """Get current git commit HEAD sha."""
        try:
            res = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(self.root), stderr=subprocess.DEVNULL)
            return res.decode("utf-8").strip()
        except Exception:
            return "unknown_head"

    def compute_progress_fingerprint(self) -> Dict[str, Any]:
        """Compute multidimensional progress fingerprint."""
        git_head = self._get_git_head()
        git_diff_stat = ""
        try:
            res = subprocess.check_output(
                ["git", "diff", "--stat", "--", ".", ":(exclude)campaign/runtime", ":(exclude).coord"],
                cwd=str(self.root),
                stderr=subprocess.DEVNULL,
            )
            git_diff_stat = res.decode("utf-8", errors="replace").strip()
        except Exception:
            pass

        theorems_file = self.root / "docs" / "registry" / "theorems.jsonl"
        theorems_hash = ""
        if theorems_file.is_file():
            try:
                theorems_hash = hashlib.sha256(theorems_file.read_bytes()).hexdigest()
            except Exception:
                pass

        completion_stats = {}
        if run_completion_check is not None:
            try:
                check = run_completion_check(root=self.root, fix=False)
                completion_stats = {
                    "status": check.get("status"),
                    "open_count": check.get("open_theorems_count"),
                    "proof_full_count": check.get("source_proof_full_count"),
                    "appl_full_count": check.get("application_domain_proof_full_count"),
                    "partial_count": check.get("partial_count"),
                    "refuted_count": check.get("refuted_count"),
                    "blocked_count": check.get("external_block_count"),
                    "frontier_len": len(check.get("current_executable_frontier", [])),
                    "frontier_head": (
                        check.get("current_executable_frontier", [])[0].get("id")
                        if check.get("current_executable_frontier")
                        else ""
                    ),
                }
            except Exception:
                pass

        return {
            "git_head": git_head,
            "git_diff_stat": git_diff_stat,
            "theorems_hash": theorems_hash,
            "completion_stats": completion_stats,
        }

    def detect_progress(
        self,
        before_fp: Dict[str, Any],
        after_fp: Dict[str, Any],
    ) -> Tuple[bool, str]:
        """Detect whether meaningful mathematical progress occurred.

        Only verified mathematical semantic events count:
        - Full proofs increased
        - Application domain proofs increased
        - Open theorems decreased
        - Counterexample refutations verified
        - Campaign completion status improved

        Pure git commits, working tree edits, or text changes alone do NOT count.
        """
        bs = before_fp.get("completion_stats", {})
        as_ = after_fp.get("completion_stats", {})
        if as_ and bs:
            if as_.get("proof_full_count", 0) > bs.get("proof_full_count", 0):
                return True, f"Full proofs increased: {bs.get('proof_full_count')} -> {as_.get('proof_full_count')}"
            if as_.get("appl_full_count", 0) > bs.get("appl_full_count", 0):
                return True, f"Application domain proofs increased: {bs.get('appl_full_count')} -> {as_.get('appl_full_count')}"
            if as_.get("open_count", 0) < bs.get("open_count", 0):
                return True, f"Open theorems decreased: {bs.get('open_count')} -> {as_.get('open_count')}"
            if as_.get("refuted_count", 0) > bs.get("refuted_count", 0):
                return True, f"Refutations verified: {bs.get('refuted_count')} -> {as_.get('refuted_count')}"
            if bs.get("status") != as_.get("status") and as_.get("status") in ("COMPLETE", "BLOCKED_ONLY"):
                return True, f"Campaign status improved to {as_.get('status')}"

        return False, "No verified mathematical progress detected"

    def build_turn_prompt(self) -> str:
        """Build concise turn resume prompt avoiding context window pollution."""
        base_prompt = (
            "Continue the active campaign defined in campaign/CURRENT_GOAL.md.\n"
            "Read the project state, coordinator, theorem registry, and existing work.\n"
            "Resume from the highest-priority executable frontier.\n"
            "Do not treat this turn as complete unless project completion-check says COMPLETE or BLOCKED_ONLY."
        )

        if self.stall_level == 1:
            base_prompt += (
                "\n\n[SUPERVISOR DIRECTIVE - STALLED_L1]: Previous turn yielded no progress. "
                "Re-read campaign/CURRENT_GOAL.md, recompute frontier, and switch to an alternative independent lemma."
            )
        elif self.stall_level == 2:
            base_prompt += (
                "\n\n[SUPERVISOR DIRECTIVE - STALLED_L2]: Persistent idle detected. "
                "Run reconcile on registry/docs, inspect READY/RUNNING cards, reclaim stale tasks, and branch into fresh frontier."
            )
        elif self.stall_level >= 3:
            base_prompt += (
                "\n\n[SUPERVISOR DIRECTIVE - STALLED_L3]: Multiple turns without progress! STALLED != COMPLETE. "
                "Forbidden to summarize previous failed route. Switch workstream immediately: "
                "pivot across proof / source-interface / classification / exact-gap."
            )

        return base_prompt

    def create_git_checkpoint(self, message_suffix: str) -> Optional[str]:
        """Perform local git checkpoint without pushing, staging only whitelisted paths."""
        try:
            # Check porcelain status
            status_output = subprocess.check_output(
                ["git", "status", "--porcelain", "--", ".", ":(exclude)campaign/runtime", ":(exclude).coord"],
                cwd=str(self.root),
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="replace")

            if not status_output.strip():
                return None

            staged_paths: List[str] = []
            for line in status_output.splitlines():
                if not line or len(line) < 4:
                    continue
                path_part = line[3:].strip()
                if " -> " in path_part:
                    path_part = path_part.split(" -> ")[1].strip()

                norm_path = path_part.replace("\\", "/")
                is_allowed = (
                    norm_path in ALLOWED_CHECKPOINT_ROOT_FILES
                    or any(norm_path.startswith(prefix) for prefix in ALLOWED_CHECKPOINT_DIRS)
                )
                if is_allowed and not norm_path.startswith("campaign/runtime") and not norm_path.startswith(".coord"):
                    staged_paths.append(path_part)

            if not staged_paths:
                return None

            subprocess.check_call(
                ["git", "add", "--"] + staged_paths,
                cwd=str(self.root),
                stderr=subprocess.DEVNULL,
            )
            commit_msg = f"checkpoint(campaign): {message_suffix}"
            subprocess.check_call(
                ["git", "commit", "-m", commit_msg],
                cwd=str(self.root),
                stderr=subprocess.DEVNULL,
            )
            head = self._get_git_head()
            self._log_event("GIT_CHECKPOINT", {"commit": head, "message": commit_msg, "files_staged": len(staged_paths)})
            return head
        except Exception as exc:
            self._log_event("GIT_CHECKPOINT_FAILED", {"error": str(exc)})
            return None

    def reconcile_and_sync(self) -> bool:
        """Run completion check with auto-fix to keep registry and docs aligned."""
        if run_completion_check is not None:
            try:
                res = run_completion_check(root=self.root, fix=True)
                self._log_event("DOCS_RECONCILED", {"status": res.get("status"), "reason": res.get("reason")})
                return res.get("status") in (
                    CompletionStatus.COMPLETE.value,
                    CompletionStatus.CONTINUE.value,
                    CompletionStatus.BLOCKED_ONLY.value,
                )
            except Exception as exc:
                self._log_event("RECONCILE_FAILED", {"error": str(exc)})
                return False
        return True

    def check_user_stop(self) -> bool:
        """Check if campaign/STOP flag has been placed by user."""
        if self.stop_file.is_file():
            self.state = SupervisorState.USER_STOP
            print(f"\n[Supervisor] User STOP detected at {self.stop_file}.")
            self._log_event("USER_STOP_DETECTED", {})
            self.reconcile_and_sync()
            self.create_git_checkpoint(f"preserve work on manual stop (turn {self.turn:02d})")
            # Move STOP to STOPPED
            try:
                self.stop_file.unlink()
                self.stopped_file.write_text(
                    f"Campaign {self.campaign_id} stopped at {datetime.datetime.now().isoformat()}\n",
                    encoding="utf-8",
                )
            except Exception:
                pass
            self.update_heartbeat()
            return True
        return False

    def _terminate_process_tree(self, proc: subprocess.Popen) -> None:
        """Forcefully terminate process and all child processes."""
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def launch_agent_turn(self, prompt: str) -> Tuple[int, str, str]:
        """Launch Antigravity turn process with STOP polling and tree termination."""
        self.state = SupervisorState.RUNNING
        self.update_heartbeat()
        start_time = datetime.datetime.now(datetime.timezone.utc).isoformat()

        env = os.environ.copy()
        env["CAMPAIGN_ID"] = self.campaign_id
        env["PYTHONIOENCODING"] = "utf-8"
        env["CAMPAIGN_PYTHON"] = self.python_bin

        if self.runner_cmd:
            cmd = self.runner_cmd
            shell = True
        elif self.dry_run:
            print(f"[Supervisor DRY RUN] Turn {self.turn} simulated execution.")
            return 0, "[dry_run] model_stop simulated", ""
        else:
            if not self.agy_bin or not Path(self.agy_bin).is_file():
                return 127, "", "Antigravity binary (agy.exe) not found on system."
            cmd = [
                self.agy_bin,
                "-p",
                prompt,
                "--print-timeout",
                "15m",
            ]
            shell = False

        self._log_event("TURN_LAUNCHED", {"turn": self.turn, "prompt_snippet": prompt[:120]})

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=env,
                shell=shell,
            )
            poll_interval = 1.0
            deadline = time.time() + 1800  # 30 min turn cap

            while True:
                # Check user STOP file during active turn execution
                if self.stop_file.is_file():
                    print(f"\n[Supervisor] User STOP detected during active turn {self.turn}. Terminating child process tree.")
                    self._terminate_process_tree(proc)
                    self._log_event("USER_STOP_ABORTED_TURN", {"turn": self.turn, "pid": proc.pid})
                    exit_code = 130
                    stdout_str = ""
                    stderr_str = "Turn aborted due to user STOP signal."
                    break

                ret = proc.poll()
                if ret is not None:
                    stdout_raw, stderr_raw = proc.communicate()
                    exit_code = ret
                    stdout_str = stdout_raw.decode("utf-8", errors="replace")
                    stderr_str = stderr_raw.decode("utf-8", errors="replace")
                    break

                if time.time() > deadline:
                    self._terminate_process_tree(proc)
                    exit_code = 124
                    stdout_str = ""
                    stderr_str = "Turn execution timed out after 30 minutes."
                    break

                time.sleep(poll_interval)
        except Exception as exc:
            exit_code = 1
            stdout_str = ""
            stderr_str = f"Process launch failed: {exc}"

        end_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.state = SupervisorState.TURN_EXITED

        # Record last action details
        last_action = {
            "turn": self.turn,
            "started_at": start_time,
            "finished_at": end_time,
            "exit_code": exit_code,
            "stdout_tail": stdout_str[-500:],
            "stderr_tail": stderr_str[-500:],
        }
        try:
            self.last_action_file.write_text(
                json.dumps(last_action, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception:
            pass

        self._log_event(
            "TURN_EXITED",
            {
                "turn": self.turn,
                "exit_code": exit_code,
                "stdout_tail": stdout_str[-200:],
                "stderr_tail": stderr_str[-200:],
            },
        )
        return exit_code, stdout_str, stderr_str

    def run(self) -> int:
        """Main supervisor control loop."""
        print("=" * 65)
        print("CAMPAIGN SUPERVISOR: AUTONOMOUS LIFECYCLE ENGINE")
        print(f"  Campaign ID:    {self.campaign_id}")
        print(f"  Root:           {self.root}")
        print(f"  Python:         {self.python_bin}")
        print(f"  Antigravity:    {self.agy_bin or '(custom runner/dry-run)'}")
        print(f"  Starting Turn:  {self.turn}")
        print("=" * 65)

        backoff_delay = 5.0
        max_backoff = 60.0

        while True:
            # 1. Check user manual STOP flag
            if self.check_user_stop():
                print(f"[Supervisor] Stopped gracefully upon user request. Turn {self.turn}.")
                return 0

            # 2. Check max turns limit (if configured)
            if self.max_turns is not None and self.turn >= self.max_turns:
                print(f"[Supervisor] Max turns reached ({self.turn}/{self.max_turns}).")
                self.reconcile_and_sync()
                self.update_heartbeat()
                return 0

            # 3. Check macro completion status
            self.state = SupervisorState.CHECKING
            self.update_heartbeat()
            check = run_completion_check(root=self.root, fix=False) if run_completion_check else {"status": "CONTINUE"}
            status = check.get("status", "CONTINUE")

            if status == CompletionStatus.COMPLETE.value:
                self.state = SupervisorState.COMPLETE
                print("\n[Supervisor] ★ ALL THEOREM FORMALIZATION GOALS ARE COMPLETE! ★")
                self.reconcile_and_sync()
                self.create_git_checkpoint(f"FINAL COMPLETION — all theorems proven (turn {self.turn})")
                self.update_heartbeat()
                self._log_event("CAMPAIGN_COMPLETE", {"turn": self.turn, "reason": check.get("reason")})
                return 0

            if status == CompletionStatus.BLOCKED_ONLY.value:
                self.state = SupervisorState.BLOCKED
                print("\n[Supervisor] All remaining open theorems are BLOCKED_ONLY by external mathematics.")
                self.reconcile_and_sync()
                self.create_git_checkpoint(f"BLOCKED_ONLY milestone reached (turn {self.turn})")
                self.update_heartbeat()
                self._log_event("CAMPAIGN_BLOCKED_ONLY", {"turn": self.turn, "reason": check.get("reason")})
                return 0

            if status == CompletionStatus.INCONSISTENT.value:
                print(f"[Supervisor] Inconsistency detected: {check.get('reason')}. Auto-reconciling...")
                self.reconcile_and_sync()

            # 4. Prepare for next turn
            self.turn += 1
            print(f"\n>>> Starting Campaign Turn {self.turn:02d} [Stall Level {self.stall_level}] <<<")
            self._save_active_campaign()

            before_fp = self.compute_progress_fingerprint()
            prompt = self.build_turn_prompt()

            # 5. Launch turn
            exit_code, stdout_str, stderr_str = self.launch_agent_turn(prompt)

            # 6. Check user stop immediately after turn exit
            if self.check_user_stop():
                return 0

            # 7. Progress Detection
            self.state = SupervisorState.RESUMING
            after_fp = self.compute_progress_fingerprint()
            has_prog, prog_desc = self.detect_progress(before_fp, after_fp)

            if has_prog:
                now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                self.last_progress_time = now_iso
                self.consecutive_no_progress = 0
                self.stall_level = 0
                self.consecutive_fatal_errors = 0
                backoff_delay = 5.0
                print(f"[Supervisor PROGRESS] ✓ {prog_desc}")
                self._log_event("PROGRESS_DETECTED", {"turn": self.turn, "desc": prog_desc})
                # Checkpoint on progress
                self.create_git_checkpoint(f"preserve progress turn {self.turn:02d} ({prog_desc[:40]})")
            else:
                self.consecutive_no_progress += 1
                if self.consecutive_no_progress >= 3:
                    self.stall_level = 3
                elif self.consecutive_no_progress == 2:
                    self.stall_level = 2
                elif self.consecutive_no_progress == 1:
                    self.stall_level = 1
                print(
                    f"[Supervisor NO_PROGRESS] Turn {self.turn} had no math progress. "
                    f"Consecutive: {self.consecutive_no_progress}, Escalated to STALLED_L{self.stall_level}."
                )
                self._log_event(
                    "NO_PROGRESS_DETECTED",
                    {
                        "turn": self.turn,
                        "consecutive": self.consecutive_no_progress,
                        "stall_level": self.stall_level,
                    },
                )

            self._save_active_campaign()
            self.update_heartbeat()

            # 8. Handle abnormal exit / transient errors with backoff
            if exit_code != 0:
                self.consecutive_fatal_errors += 1
                print(
                    f"[Supervisor] Turn {self.turn} exited with code {exit_code}. "
                    f"Consecutive errors: {self.consecutive_fatal_errors}."
                )
                if self.consecutive_fatal_errors >= 10:
                    self.state = SupervisorState.FATAL
                    print("[Supervisor FATAL] Exceeded maximum consecutive fatal crashes. Halting.")
                    self._log_event("FATAL_ABORT", {"consecutive_fatal": self.consecutive_fatal_errors})
                    return 1

                self.state = SupervisorState.BACKOFF
                self.update_heartbeat()
                print(f"[Supervisor BACKOFF] Waiting {backoff_delay:.1f}s before resuming next turn...")
                time.sleep(backoff_delay)
                backoff_delay = min(backoff_delay * 1.5, max_backoff)
            else:
                self.consecutive_fatal_errors = 0
                # Brief pause between turns
                time.sleep(1.0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Autonomous Campaign Supervisor")
    parser.add_argument("--root", default=None, help="Repository root directory")
    parser.add_argument("--max-turns", type=int, default=None, help="Limit number of execution turns")
    parser.add_argument("--dry-run", action="store_true", help="Simulate execution without calling CLI")
    parser.add_argument("--runner-cmd", default=None, help="Custom runner command line for testing")
    parser.add_argument("--new", action="store_true", help="Force initialize a brand new campaign session")
    parser.add_argument("--status", action="store_true", help="Show current campaign status and exit")
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else ROOT

    if args.status:
        active_file = root / "campaign" / "runtime" / "active_campaign.json"
        hb_file = root / "campaign" / "runtime" / "heartbeat.json"
        print("=" * 65)
        print("CAMPAIGN STATUS SNAPSHOT")
        print("=" * 65)
        if active_file.is_file():
            print(f"Active Session:\n{active_file.read_text(encoding='utf-8')}\n")
        else:
            print("No active campaign recorded.")
        if hb_file.is_file():
            print(f"Latest Heartbeat:\n{hb_file.read_text(encoding='utf-8')}\n")
        return 0

    # Retired, thesis-only supervisor: never auto-run external model CLI for
    # the active literature reproduction program or without explicit opt-in.
    if os.environ.get("ALLOW_LEGACY_SUPERVISOR", "") != "1":
        print("LEGACY_SUPERVISOR_DISABLED: use the native-host dynamic-pool Goal; no runner started")
        return 2
    goal = (root / "campaign" / "CURRENT_GOAL.md")
    if goal.is_file() and "LITERATURE_REPRODUCTION" in goal.read_text(encoding="utf-8"):
        print("LEGACY_SUPERVISOR_SCOPE_MISMATCH: active literature program cannot use thesis supervisor")
        return 2

    supervisor = CampaignSupervisor(
        root=root,
        max_turns=args.max_turns,
        dry_run=args.dry_run,
        runner_cmd=args.runner_cmd,
        force_new=args.new,
    )
    return supervisor.run()


if __name__ == "__main__":
    raise SystemExit(main())
