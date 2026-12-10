#!/usr/bin/env python3
"""Portable synthetic release suite (B).

The synthetic target copies source fixtures only.  Its SQLite state is created
from ``schema.sql`` and populated from the copied task ledger, so this suite
does not require or copy the live ``.coord/state.sqlite``.

Beyond the builder/FSM fixtures, this module owns the two seal-safety
properties of the final V5 architecture seal:

* Phase 13 — killing the seal process while the full V5 suite is still running
  may not leave a newly minted canonical readiness PASS behind.
* Phase 14 — a release ticket, its pre-release snapshot, and the sealed V5
  readiness receipt are bound to the checkout that produced them; relocating
  the tree must make every consumer refuse, never silently pass.

Both tests work exclusively inside ``tempfile`` trees and never touch the live
repository's release or readiness artifacts.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path


HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))

import closeout  # noqa: E402
import core  # noqa: E402
import projections  # noqa: E402
import readiness  # noqa: E402
import release  # noqa: E402


# Wall-clock bounds for the Phase 13 interruption rehearsal.  Building the
# synthetic target and reaching the suite phase costs a few seconds; the rest
# is slack for a loaded machine.
SUITE_ENTRY_DEADLINE_S = 60.0
SUITE_POLL_INTERVAL_S = 0.05
REAP_TIMEOUT_S = 15.0

CANONICAL_EVIDENCE_REPORT_NAME = "THUNDER_LAUNCH_READINESS_REPORT.json"


def _quiet() -> contextlib.ExitStack:
    """Silence the coordinator CLI emitters for the duration of one block."""
    stack = contextlib.ExitStack()
    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
    return stack


def _file_digest(path: Path) -> str:
    """Return the sha256 of a file's bytes, or ``''`` when it is absent."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _read_object(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _seal_phase_signals(target: Path, launched_at: float) -> dict[str, bool]:
    """Observable proof that a seal process reached the full-suite phase.

    ``closeout.run_full_v5_suite`` runs every component through
    ``subprocess.run(..., capture_output=True)``, so the seal process itself
    writes nothing to its own stdout before ``report_closeout_result`` emits the
    verdict.  The suite phase is therefore recognised by its filesystem effects:
    the two pre-suite root projections are rewritten, and the first component
    test process starts importing the *target's* copy of the coordinator
    modules, which materialises ``__pycache__`` inside the target only.
    """
    pre_suite = {
        "pre_suite_modularity_report": target / "docs" / "architecture" / "COORDINATOR_MODULARITY_REPORT.json",
        "pre_suite_worker_surface": target / "docs" / "architecture" / "WORKER_API_SURFACE.json",
    }
    signals = {
        label: bool(path.is_file() and path.stat().st_mtime >= launched_at)
        for label, path in pre_suite.items()
    }
    started = False
    tools = target / "tools"
    if tools.is_dir():
        for cache in tools.rglob("__pycache__"):
            if any(cache.glob("*.pyc")):
                started = True
                break
    signals["target_suite_child_started"] = started
    return signals


def _drain_output(stream: "io.TextIOWrapper", sink: list[str]) -> None:
    """Keep the child pipe drained so a blocked stdout cannot fake a hang."""
    for line in stream:
        sink.append(str(line).rstrip())


def _terminate_process_tree(proc: "subprocess.Popen[str]") -> int:
    """Kill the seal process and every suite child it created, then reap it.

    ``closeout.run_full_v5_suite`` spawns its components as children, and
    ``projections.spawn_projection_waiter`` detaches a refresher whose working
    directory is the target.  Killing only the parent would orphan processes into
    the temporary tree this test has to delete, so the whole tree is terminated
    and reaped before any assertion is made.
    """
    if proc.poll() is None:
        if os.name == "nt":
            for _ in range(3):
                if proc.poll() is not None:
                    break
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        capture_output=True, text=True, timeout=20,
                    )
                time.sleep(0.2)
        else:
            with contextlib.suppress(OSError):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()
    try:
        return int(proc.wait(timeout=REAP_TIMEOUT_S))
    except subprocess.TimeoutExpired:
        proc.kill()
        return int(proc.wait(timeout=REAP_TIMEOUT_S))


def _remove_tree(path: Path, attempts: int = 24) -> None:
    """Best-effort removal that still leaves nothing behind after a late child."""
    for _ in range(attempts):
        if not path.exists():
            return
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return
        time.sleep(0.25)


def _sealed_receipt_is_consumable(root: Path) -> bool:
    """True only when ``root`` holds a V5 receipt its consumers would accept.

    This is the question both seal-safety tests answer: an interrupted seal and a
    relocated checkout must never leave behind a PASS that ``release``/readiness
    would consume.
    """
    try:
        readiness.validate_v5_readiness(root)
    except core.ControlPlaneError:
        return False
    return True


class SyntheticReleaseV5Tests(unittest.TestCase):
    LIVE_PROTECTED_RELS = (
        closeout.CANONICAL_REPORT_REL,
        closeout.CANONICAL_MANIFEST_REL,
    )

    def setUp(self):
        if os.environ.get("COORD_V5_SYNTHETIC_INNER") == "1":
            self.skipTest("synthetic suite does not recursively build another target")
        # Every rehearsal in this class is isolated.  Guard that promise for all
        # tests: the live root's sealed readiness receipt and launch control
        # manifest must be byte-identical when the test finishes.
        self.live_before = {
            rel: _file_digest(ROOT / rel) for rel in self.LIVE_PROTECTED_RELS
        }
        self.addCleanup(self._assert_live_root_untouched)

    def _assert_live_root_untouched(self) -> None:
        changed = [
            rel.as_posix()
            for rel, digest in self.live_before.items()
            if _file_digest(ROOT / rel) != digest
        ]
        self.assertEqual(
            changed, [],
            "synthetic rehearsal wrote into the live checkout: " + ", ".join(changed),
        )

    def test_builder_creates_schema_database_without_live_copy(self):
        with tempfile.TemporaryDirectory(prefix="v5-synthetic-db-") as name:
            target = Path(name) / "synthetic_repo"
            target.mkdir()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                marker = release.build_synthetic_release_repo(target, ROOT)
            self.assertFalse(marker.get("copied_live_db"))
            self.assertIn("schema.sql", str(marker.get("synthetic_db_source")))
            self.assertTrue((target / ".coord" / "state.sqlite").is_file())
            conn = sqlite3.connect(str(target / ".coord" / "state.sqlite"))
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            task_count = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
            conn.close()
            self.assertIn("tasks", tables)
            self.assertIn("worker_leases", tables)
            self.assertGreater(task_count, 0)
            self.assertNotIn(".coord/state.sqlite", marker.get("copied_from_live", []))

    def test_real_synthetic_fsm_applies_and_rolls_back_in_isolation(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = release.run_synthetic_release_fsm(
                seal_readiness=lambda root, db, jsonl: closeout.run_launch_readiness_v5(
                    root, db, jsonl, full_suite=True
                ),
                authorization="V5-SYNTHETIC-AUTHORIZATION",
                runtime_cap=1,
            )
        self.assertTrue(result.get("ok"), result)
        self.assertTrue(result.get("steps_ok"), result)
        self.assertTrue(result.get("rolled_back_on_failure"), result)
        self.assertTrue(result.get("live_root_untouched"), result)
        receipt = result.get("receipt") or {}
        self.assertTrue(receipt.get("release_applied"))
        self.assertEqual(
            {str(item.get("step")) for item in receipt.get("steps") or []},
            set(core.RELEASE_FSM_STEPS),
        )

    def test_interrupt_seal_during_full_suite_leaves_no_new_canonical_pass(self):
        """Phase 13: an interrupted seal may never leave a half-sealed PASS.

        The interruption is a real process kill, issued once the full V5 suite
        has demonstrably started (a component test importing the target's own
        coordinator modules) and demonstrably not finished.
        """
        parent = Path(tempfile.mkdtemp(prefix="v5-seal-interrupt-"))
        try:
            target = parent / "synthetic_repo"
            target.mkdir()
            with _quiet():
                marker = release.build_synthetic_release_repo(target, ROOT)
            self.assertEqual(str(marker.get("root")), str(Path(target).resolve()))

            canonical = target / closeout.CANONICAL_REPORT_REL
            evidence_dir = target / projections.EVIDENCE_REL
            evidence_report = evidence_dir / CANONICAL_EVIDENCE_REPORT_NAME
            evidence_manifest = evidence_dir / projections.EVIDENCE_MANIFEST_NAME
            # ``build_synthetic_release_repo`` copies ``docs/architecture`` from
            # the source checkout, so the target legitimately starts out holding
            # the *previous* sealed receipt.  "No half PASS" therefore has to
            # mean: unchanged bytes, and still not consumable here.
            canonical_before = _file_digest(canonical)
            evidence_manifest_before = _file_digest(evidence_manifest)
            self.assertFalse(
                _sealed_receipt_is_consumable(target),
                "the copied source receipt must be inert in a foreign checkout "
                "before the interruption is even attempted",
            )

            launched_at = time.time()
            popen_kwargs: dict[str, object] = {}
            if os.name == "nt":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                popen_kwargs["start_new_session"] = True
            # The suite-entry signal is the materialised __pycache__ inside the
            # target.  A host that exports PYTHONDONTWRITEBYTECODE suppresses
            # exactly that observable, so the seal subprocess tree runs with
            # bytecode writing restored; nothing else about the seal changes.
            seal_env = os.environ.copy()
            seal_env.pop("PYTHONDONTWRITEBYTECODE", None)
            popen_kwargs["env"] = seal_env
            proc = subprocess.Popen(
                [
                    sys.executable, str(HERE.parent / "coord.py"),
                    "--root", str(target), "thunder-launch-readiness",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                encoding="utf-8", errors="replace", bufsize=1, cwd=str(ROOT),
                **popen_kwargs,
            )
            output: list[str] = []
            reader: threading.Thread | None = None
            if proc.stdout is not None:
                reader = threading.Thread(
                    target=_drain_output, args=(proc.stdout, output), daemon=True,
                )
                reader.start()

            signals: dict[str, bool] = {}
            deadline = time.monotonic() + SUITE_ENTRY_DEADLINE_S
            try:
                while time.monotonic() < deadline:
                    signals = _seal_phase_signals(target, launched_at)
                    if all(signals.values()) or proc.poll() is not None:
                        break
                    time.sleep(SUITE_POLL_INTERVAL_S)
                diagnostics = (
                    " signals=" + repr(signals)
                    + " returncode=" + repr(proc.poll())
                    + " output_tail=" + repr(output[-25:])
                )
                if proc.poll() is not None and not signals.get("target_suite_child_started"):
                    self.fail(
                        "the seal process exited with rc=" + repr(proc.poll())
                        + " before the full V5 suite started, so no interruption was"
                        " possible: thunder-launch-readiness cannot currently reach"
                        " its own suite phase (fail closed; do not weaken this)"
                        + diagnostics,
                    )
                self.assertTrue(
                    signals.get("pre_suite_modularity_report")
                    and signals.get("pre_suite_worker_surface"),
                    "the seal never got past the pre-suite projections, so the suite"
                    " phase was never reached;" + diagnostics,
                )
                self.assertTrue(
                    signals.get("target_suite_child_started"),
                    "no target-root component test started, so the full V5 suite was"
                    " never entered;" + diagnostics,
                )
                self.assertIsNone(
                    proc.poll(),
                    "the seal completed before it could be interrupted, so this run"
                    " proved nothing about mid-suite interruption;" + diagnostics,
                )
            finally:
                _terminate_process_tree(proc)
                if reader is not None:
                    reader.join(timeout=5.0)
                if proc.stdout is not None:
                    with contextlib.suppress(OSError, ValueError):
                        proc.stdout.close()

            self.assertEqual(
                canonical_before, _file_digest(canonical),
                "interrupting the seal rewrote the canonical readiness receipt",
            )
            self.assertEqual(
                evidence_manifest_before, _file_digest(evidence_manifest),
                "interrupting the seal rewrote the evidence manifest",
            )
            self.assertFalse(
                _sealed_receipt_is_consumable(target),
                "an interrupted synthetic target ended up holding a consumable PASS",
            )
            if evidence_report.is_file():
                self.assertEqual(
                    _file_digest(evidence_report), _file_digest(canonical),
                    "the evidence copy of the readiness report contradicts the"
                    " canonical receipt left on disk",
                )
            entries = _read_object(evidence_manifest).get("files")
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, dict):
                    continue
                rel_path = str(entry.get("path") or "")
                self.assertEqual(
                    _file_digest(evidence_dir / rel_path), str(entry.get("sha256") or ""),
                    "evidence manifest root_sha256 pairs with a file that does not"
                    " carry the recorded digest: " + rel_path,
                )
            architecture = core.architecture_dir(target)
            self.assertFalse((architecture / "THUNDER_RELEASE_APPLIED.json").is_file())
            self.assertFalse((architecture / "THAW_APPLIED.json").is_file())
        finally:
            _remove_tree(parent)

    def _seal_synthetic_receipt(self, target: Path) -> dict[str, bool]:
        """Write the minimal target-bound receipt bundle a ticket needs.

        ``write_release_snapshot`` refuses unless the root already carries a
        sealed V5 PASS whose manifest and test summary digests verify.  Re-running
        a minutes-long closeout to obtain one is not what the root-binding
        property is about, so the three artifacts are produced here through the
        same public digest functions the seal uses
        (``projections.launch_manifest`` / ``projections.test_summary_digest``).
        Everything stays inside ``target``, a temporary directory.
        """
        checks = {"phase14_root_binding_fixture": True}
        manifest = projections.launch_manifest(target, checks)
        self.assertEqual(
            manifest["missing_files"], [],
            "synthetic fixture cannot bind a launch control manifest",
        )
        core.atomic_write_json(target / closeout.CANONICAL_MANIFEST_REL, manifest)
        summary_path = target / core.V5_TEST_SUMMARY_REL
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary: dict[str, object] = {
            "schema_version": "TEST_SUMMARY_V5",
            "status": "PASS",
            "full_v5_fast_suite": True,
            "full_suite_executed": True,
            "expected_test_count_min": 40,
            "test_count": 41,
            "passed": 41,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "returncode": 0,
            "component_suites": {
                label: {
                    "test_count": 14, "passed": 14, "failed": 0, "errors": 0,
                    "returncode": 0,
                }
                for label in ("unit", "synthetic", "live")
            },
            "manifest_sha256": str(manifest["manifest_sha256"]),
            "summary_sha256": "",
        }
        summary["summary_sha256"] = projections.test_summary_digest(target, summary)
        core.atomic_write_json(summary_path, summary)
        report: dict[str, object] = {
            "schema_version": core.CANONICAL_LAUNCH_READINESS_SCHEMA,
            "launch_gate_schema": core.CANONICAL_LAUNCH_READINESS_SCHEMA,
            "thunder_launch_readiness": "PASS",
            "authority_model": core.AUTHORITY_MODEL_V5,
            "bootstrap_secret_required": False,
            "main_" + "capability_required": False,
            "release_or_thaw_apply_performed": False,
            "full_v5_fast_suite": True,
            "full_v5_fast_test_count": 41,
            "full_v5_fast_test_minimum": 40,
            "launch_control_manifest_schema": core.CANONICAL_LAUNCH_MANIFEST_SCHEMA,
            "launch_control_manifest_sha256": str(manifest["manifest_sha256"]),
            "test_summary_sha256": _file_digest(summary_path),
            "checks": checks,
        }
        core.atomic_write_json(target / closeout.CANONICAL_REPORT_REL, report)
        return checks

    def test_release_ticket_and_sealed_receipt_refuse_a_relocated_checkout(self):
        """Phase 14: release evidence is only consumable in its own checkout."""
        with tempfile.TemporaryDirectory(prefix="v5-ticket-root-binding-") as name:
            parent = Path(name)
            target = parent / "repo"
            target.mkdir()
            with _quiet():
                release.build_synthetic_release_repo(target, ROOT)
                self._seal_synthetic_receipt(target)
                self.assertTrue(_sealed_receipt_is_consumable(target))
                snapshot = release.write_release_snapshot(target)
                ticket = release.write_live_release_ticket(target)
                authorized = release.authorize_live_release(
                    target, "PHASE-14-RELOCATION-CONTROL",
                )
                consumed = release.verify_live_release_ticket(target, "")

            original_root = str(Path(target).resolve())
            self.assertEqual(str(snapshot.get("root")), original_root)
            self.assertEqual(str(ticket.get("root")), original_root)
            self.assertEqual(str(authorized.get("mode")), "LIVE")
            self.assertEqual(str(consumed.get("mode")), "LIVE")
            self.assertTrue(consumed.get("live_authorized") is True)
            self.assertEqual(str(consumed.get("release_snapshot_id")), str(snapshot.get("snapshot_id")))
            self.assertFalse(release.release_artifact_stale(target)[0])

            moved = parent / "relocated-checkout"
            os.replace(str(target), str(moved))
            self.assertFalse(target.exists())

            with self.assertRaises(core.ControlPlaneError) as ticket_refused:
                release.verify_live_release_ticket(moved, "")
            message = str(ticket_refused.exception)
            self.assertIn("LIVE_RELEASE_REFUSED", message)
            # The relocation must be refused *as a relocation*, never merely as
            # an unfinished authorization, and never as a silent pass.
            self.assertNotIn("USER_AUTHORIZATION_REQUIRED", message)
            self.assertTrue(
                "TICKET_ROOT_MISMATCH" in message or "TICKET_DIGEST_MISMATCH" in message,
                "unexpected ticket refusal after relocation: " + message,
            )

            with self.assertRaises(core.ControlPlaneError) as snapshot_refused:
                release.verify_release_snapshot(moved)
            self.assertIn("RELEASE_SNAPSHOT_ROOT_MISMATCH", str(snapshot_refused.exception))

            with self.assertRaises(core.ControlPlaneError) as fsm_refused:
                release.release_fsm_run(moved, authorization="PHASE-14", runtime_cap=1)
            self.assertIn("RELEASE_SNAPSHOT", str(fsm_refused.exception))
            architecture = core.architecture_dir(moved)
            self.assertFalse((architecture / "THUNDER_RELEASE_APPLIED.json").is_file())
            self.assertFalse((architecture / "THAW_APPLIED.json").is_file())
            self.assertFalse(release.release_lock_path(moved).is_file())

            with self.assertRaises(core.ControlPlaneError) as receipt_refused:
                readiness.validate_v5_readiness(moved)
            self.assertIn("V5_LAUNCH_MANIFEST_DIGEST_MISMATCH", str(receipt_refused.exception))
            self.assertTrue(release.release_artifact_stale(moved)[0])

            # The binding is a digest over the root, not a string field that a
            # ``sed`` on the moved tree can repair.
            for rel in (core.RELEASE_TICKET_REL, core.RELEASE_SNAPSHOT_REL):
                path = moved / rel
                payload = _read_object(path)
                self.assertTrue(payload, "missing fixture artifact: " + rel.as_posix())
                payload["root"] = str(Path(moved).resolve())
                core.atomic_write_json(path, dict(payload))
            with self.assertRaises(core.ControlPlaneError) as forged_ticket:
                release.verify_live_release_ticket(moved, "")
            self.assertIn("TICKET_DIGEST_MISMATCH", str(forged_ticket.exception))
            with self.assertRaises(core.ControlPlaneError) as forged_snapshot:
                release.verify_release_snapshot(moved)
            self.assertIn("RELEASE_SNAPSHOT_DIGEST_MISMATCH", str(forged_snapshot.exception))

            self.assertNotEqual(
                release.release_ticket_digest(Path(original_root), consumed),
                release.release_ticket_digest(moved, consumed),
                "release_ticket_digest is not keyed on the checkout root",
            )
            self.assertNotEqual(
                release.release_snapshot_digest(Path(original_root), snapshot),
                release.release_snapshot_digest(moved, snapshot),
                "release_snapshot_digest is not keyed on the checkout root",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
