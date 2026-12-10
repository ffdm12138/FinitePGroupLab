"""REQ-FPG-041 admission for native work and heavyweight Main certificate transactions."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import sqlite3
import threading

import build_resources
from core import COORD_LIVE_ROOT, is_live_repo_root
import lean_resource_lock
import stage_policy


class ResourceDeferred(ValueError):
    """Transient or unverified ownership; no heavy operation has been admitted."""


def _check_database_root(root: Path, conn: sqlite3.Connection) -> None:
    main_db = next((r[2] for r in conn.execute("PRAGMA database_list") if r[1] == "main"), "")
    owns_ledger = bool(main_db) and Path(main_db).resolve() == (COORD_LIVE_ROOT / ".coord/state.sqlite").resolve()
    if is_live_repo_root(root) != owns_ledger:
        raise ResourceDeferred("PRODUCTION_LEDGER_ROOT_MISMATCH")


def build_refusal(conn: sqlite3.Connection, root: Path, task_id: str) -> str:
    if getattr(_ACTIVE_LOCAL, "current", None) is not None:
        return "HEAVY_VERIFICATION_RELEASE_REQUIRED_BEFORE_BUILD"
    try:
        _check_database_root(root, conn)
        # Legacy standalone ledgers have no project stage contract. The live
        # project always checks authority, including when its policy file is missing.
        if not is_live_repo_root(root) and not any(
                (root / path).exists() for path in (stage_policy.CONTRACT, stage_policy.REQUIREMENTS)):
            return ""
        stage = stage_policy.current_stage(conn, root)
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        unpaid = stage.stage == stage_policy.STAGE_B and stage.performance_gate != "PERF_ACCEPTED"
        if task is None or not stage_policy.dispatch_allowed(stage, root, task):
            return (stage_policy.PERF_UNPAID + ":MATHEMATICAL_BUILD_GATED" if unpaid
                    else stage.stage + ":BUILD_TASK_OUTSIDE_ACTIVE_STAGE")
        science = stage_policy.SCIENCE_TASK.fullmatch(task_id)
        if science:
            if science[1] == "RESEARCH":
                return "R128_RESEARCH_HAS_NO_NATIVE_SCOPE"
            # Exact installed dispatch ownership is checked at the Main entrypoint.
        if unpaid and str(task["build_class"]).upper() not in {"B1", "B2"}:
            return stage_policy.PERF_UNPAID + ":MAINTENANCE_HAS_NO_NATIVE_SCOPE"
        return ""
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        return "PERFORMANCE_BUILD_AUTHORITY_UNAVAILABLE:" + str(exc)


class _MemoryWatch:
    """Latch an observed resource violation until the current transaction releases its slot."""
    def __init__(self, root: Path, operation: str = "L4"):
        self.root = root
        self.operation = operation
        policy_root = root if is_live_repo_root(root) or (root / "config/coordinator.toml").exists() else COORD_LIVE_ROOT
        self.budget = build_resources.load_budget(policy_root)
        if not self.budget or self.budget["RESERVE_PHYSICAL_BYTES"] < 3 * 1024**3:
            raise ResourceDeferred(operation + "_RESOURCE_POLICY_MISSING_OR_BELOW_3_GIB")
        self.native = build_resources.WindowsNative()
        self.stop = threading.Event()
        self.reason = ""

    def check(self):
        if not self.reason:
            try:
                sample = self.native.host(self.root)
                reason = build_resources.budget_reason(self.budget, sample)
                if reason:
                    self.reason = self.operation + "_RESOURCE_DEFERRED:" + reason
            except (OSError, TypeError, KeyError, build_resources.ResourceError) as exc:
                self.reason = self.operation + "_RESOURCE_OBSERVATION_UNAVAILABLE:" + str(exc)
        if self.reason:
            raise ResourceDeferred(self.reason)

    def monitor(self):
        interval = self.budget["SAMPLE_INTERVAL_MS"] / 1000
        while not self.stop.wait(interval):
            try:
                self.check()
            except ResourceDeferred:
                break


_ACTIVE_LOCAL = threading.local()


@contextmanager
def heavy_verification(root: Path, conn: sqlite3.Connection, *, operation: str, transaction_id: str = ""):
    """Own the broker's native mutex across heavy verification, journal and commit.

    PAID_SCAN covers one standalone read phase. Its caller must leave this
    context before requesting any constituent native build or another scan.
    A build leaves its independently identified durable lock until its normal
    terminal settlement. A terminated L4 process leaves no extra lock inode.
    Neither acquisition nor a busy decision waits with an SQLite writer held.
    """
    root = Path(root).resolve()
    if operation not in {"L4", "PAID_SCAN"}:
        raise ResourceDeferred("UNSUPPORTED_HEAVY_VERIFICATION_KIND")
    if conn.in_transaction:
        raise ResourceDeferred(operation + "_RESOURCE_ACQUIRE_INSIDE_SQLITE_TRANSACTION")
    _check_database_root(root, conn)
    identity = (root, operation, transaction_id)
    active = getattr(_ACTIVE_LOCAL, "current", None)
    if active is not None:
        # An idempotent re-entry of this very L4 journal may borrow its
        # existing observer. Distinct transactions and paid scans cannot nest.
        if operation == "L4" and transaction_id and active[0] == identity:
            active[1]()
            yield active[1]
            return
        raise ResourceDeferred(operation + "_RESOURCE_DEFERRED:NESTED_HEAVY_VERIFICATION")
    path = root / "tools/coordinator/.lean_resource.lock"
    with ExitStack() as slot:
        try:
            slot.enter_context(lean_resource_lock.heavy_verification_slot(path))
            try:
                os.lstat(path)
            except FileNotFoundError:
                pass
            else:
                raise ResourceDeferred(operation + "_RESOURCE_DEFERRED:EXISTING_LEAN_LOCK")
            live = conn.execute("SELECT build_id FROM builds WHERE state='RUNNING' OR tokens>0 LIMIT 1").fetchone()
            if live:
                raise ResourceDeferred(operation + "_RESOURCE_DEFERRED:UNSETTLED_BUILD:" + str(live[0]))
            watch = _MemoryWatch(root, operation)
            watch.check()
        except lean_resource_lock.TransitionBusy as exc:
            raise ResourceDeferred(operation + "_RESOURCE_DEFERRED:HOST_BUSY") from exc
        except (OSError, TypeError, KeyError, build_resources.ResourceError) as exc:
            raise ResourceDeferred(operation + "_RESOURCE_UNVERIFIED:" + str(exc)) from exc
        thread = threading.Thread(target=watch.monitor, name=operation + "-memory-observer", daemon=True)
        thread.start()
        _ACTIVE_LOCAL.current = (identity, watch.check)
        try:
            yield watch.check
        finally:
            del _ACTIVE_LOCAL.current
            watch.stop.set()
            thread.join()


def heavy_l4(root: Path, conn: sqlite3.Connection, transaction_id: str = ""):
    return heavy_verification(root, conn, operation="L4", transaction_id=transaction_id)
