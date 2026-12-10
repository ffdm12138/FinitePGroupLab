"""R6 resource-boundary tests: own retained fixtures; never execute Lean.

Execution requires Main's exact per-phase admission through the own runner.
Synthetic subprocess results are unit fixtures, not kernel/proof evidence.
"""
from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import lean_resource_lock as lock
import lean_inspector as inspector
import lean_audit as audit

PROJECT = Path(__file__).resolve().parents[2]
OWN = PROJECT / "work/session/FRONTIER-20261113-R6/arch2-verify-resource-implementation"
CHILD = OWN / "short_lock_child_01.py"
FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
NATIVE_TESTS = (
    "NativeResourceTests.test_native_owned_lifecycle_and_legacy_holder",
    "NativeResourceTests.test_pin_blocks_path_replace_and_delete",
    "NativeResourceTests.test_short_python_child_exclusion",
)
FOCUSED_TESTS = (
    "ResourceFailureTests.test_old_and_unknown_holders_are_preserved",
    "ResourceFailureTests.test_replaced_file_cannot_be_released_by_old_receipt",
    "ResourceFailureTests.test_full_body_and_identity_both_must_match",
    "ResourceFailureTests.test_invalid_receipt_is_rejected_before_pin",
    "ResourceFailureTests.test_acquire_io_failures_never_admit_or_delete",
    "ResourceFailureTests.test_partial_writes_complete_before_admission",
    "ResourceFailureTests.test_acquire_close_failure_is_not_retried",
    "ResourceFailureTests.test_disposition_failure_preserves_file",
    "ResourceFailureTests.test_close_failure_is_not_reported_as_success",
    "ResourceFailureTests.test_unsupported_platform_rejects_before_create",
    "ResourceFailureTests.test_snapshot_receipt_keeps_recovery_origin_and_exact_integers",
    "InspectorBoundaryTests.test_busy_or_oserror_never_starts_subprocess",
    "InspectorBoundaryTests.test_owned_lock_spans_child_and_preserves_child_failure",
    "InspectorBoundaryTests.test_timeout_releases_after_run_terminal_signal",
    "InspectorBoundaryTests.test_mapped_errors_do_not_invent_child_returncode",
    "InspectorBoundaryTests.test_unknown_child_state_retains_lock",
    "InspectorBoundaryTests.test_failed_release_preserves_diagnostics_and_rejects_success",
    "AxiomBoundaryTests.test_resource_denial_never_runs_or_caches",
    "AxiomBoundaryTests.test_owned_lock_spans_axiom_call_and_cache_requires_release",
    "AxiomBoundaryTests.test_release_failure_never_caches_clean",
    "AxiomBoundaryTests.test_completed_child_failure_keeps_rc_and_streams",
    "AxiomBoundaryTests.test_unknown_child_state_retains_lock_without_cache",
    "AxiomBoundaryTests.test_prewarm_refusal_leaves_missing_key_for_individual_check",
    "AxiomBoundaryTests.test_prewarm_release_failure_leaves_cache_empty",
    "AxiomBoundaryTests.test_prewarm_incomplete_output_checks_missing_item",
)


def stamp():
    return datetime.now(timezone.utc).isoformat()


def stat_identity(path):
    value = path.stat()
    return dict(zip(FIELDS, (value.st_dev, value.st_ino, value.st_size,
                             value.st_mtime_ns, value.st_ctime_ns)))


def decode_stream(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else (value or "")


SCOPED_CHECK = ("import Fixture\nset_option pp.deepTerms true in\n"
                "set_option pp.universes true in\n#check @Fixture.test\n")


def scoped_input(root):
    (root / "lakefile.toml").write_text("# isolated input\n", encoding="utf-8")
    (root / "lean-toolchain").write_text("leanprover/lean4:vFixture", encoding="utf-8")
    (root / "Fixture.lean").write_text("-- isolated input\n", encoding="utf-8")
    olean = root / ".lake/build/lib/lean/Fixture.olean"
    olean.parent.mkdir(parents=True, exist_ok=True)
    olean.write_bytes(b"fixture bytes; the compiler is mocked")


class RetainedFixture(unittest.TestCase):
    def setUp(self):
        raw = os.environ.get("FPG_VERIFY_TEST_ROOT")
        if not raw:
            raise RuntimeError("Main-admitted FPG_VERIFY_TEST_ROOT is required")
        base = Path(raw).resolve()
        parent = os.environ.get("FPG_VERIFY_TEST_PARENT")
        if (not parent or base.parent != Path(parent).resolve(strict=True)
                or not base.name.startswith("fixtures_")):
            raise RuntimeError("Fixture root must be an exact Main-granted fixtures_* child")
        if not base.is_dir():
            raise RuntimeError("Runner must create the fixture root first")
        self.case = Path(tempfile.mkdtemp(prefix="lr-", dir=base))
        self.lock_path = self.case / "tools/coordinator/.lean_resource.lock"
        self.lock_path.parent.mkdir(parents=True)
        self.addCleanup(audit._KERNEL_AXIOMS_CACHE.clear)
        audit._KERNEL_AXIOMS_CACHE.clear()

    def evidence(self, name, data):
        path = self.case / name
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write("\n")

    def scoped_toolchain(self):
        home = self.case / "fixture-elan"
        binary = home / "toolchains/leanprover--lean4---vFixture/bin"
        binary.mkdir(parents=True)
        suffix = ".exe" if os.name == "nt" else ""
        for name in ("lake", "lean"):
            (binary / (name + suffix)).write_bytes(b"test fixture only")
        env = patch.dict(os.environ, {"ELAN_HOME": str(home), "ELAN_TOOLCHAIN": "",
                         "LEAN_PATH": "", "LEAN_SRC_PATH": "", "LEAN_SYSROOT": ""})
        self.addCleanup(env.stop)
        env.start()
        scoped_input(self.case)

    def make_axiom_fixture(self):
        (self.case / "lakefile.toml").write_text(
            "# Synthetic unit fixture; never passed to Lean.\n", encoding="utf-8")
        (self.case / "Fixture.lean").write_text(
            "-- Synthetic unit fixture; not a proof artifact.\n", encoding="utf-8")
        declaration = SimpleNamespace(
            module="Fixture", file_path="Fixture.lean", raw_signature=": True")
        index = SimpleNamespace(index_repo=Mock(), find_declaration=Mock(return_value=declaration))
        key = patch.object(audit, "kernel_axioms_cache_key", side_effect=lambda name, *_: "fixture:" + name)
        key.start()
        self.addCleanup(key.stop)
        return index

    @staticmethod
    def synthetic_process(rc=0, stdout="'Fixture.test' depends on axioms: [propext]\n", stderr=""):
        return subprocess.CompletedProcess(["UNIT_FIXTURE_NO_LEAN"], rc, stdout, stderr)


class NativeResourceTests(RetainedFixture):
    def test_native_owned_lifecycle_and_legacy_holder(self):
        receipt = lock.acquire(self.lock_path, "BUILD:native-fixture:B1")
        self.assertIsNotNone(receipt)
        observed = stat_identity(self.lock_path)
        self.evidence("native_receipt.json", {
            "at_utc": stamp(), "actual_pid": os.getpid(), "receipt": receipt,
            "observed_path_identity": observed,
            "claim": "Windows file-resource unit fixture only",
        })
        self.assertEqual(receipt["schema"], lock.SCHEMA)
        self.assertEqual(receipt["evidence_kind"], "ACQUIRED_HANDLE")
        self.assertEqual(receipt["identity"], observed)
        self.assertEqual(self.lock_path.read_bytes(), b"BUILD:native-fixture:B1")
        self.assertIsNone(lock.acquire(self.lock_path, "other"))
        self.assertTrue(lock.release(self.lock_path, receipt))
        self.assertFalse(self.lock_path.exists())

    def test_pin_blocks_path_replace_and_delete(self):
        receipt = lock.acquire(self.lock_path, "BUILD:pin-fixture:B2")
        replacement = self.case / "replacement.lock"
        replacement.write_bytes(b"FOREIGN")
        fd = lock._pin(self.lock_path)
        errors = []
        try:
            self.assertEqual(lock._identity(fd), receipt["identity"])
            for operation in (
                lambda: os.unlink(self.lock_path),
                lambda: os.replace(replacement, self.lock_path),
            ):
                with self.assertRaises(OSError) as caught:
                    operation()
                errors.append({"class": type(caught.exception).__name__,
                               "errno": caught.exception.errno,
                               "winerror": getattr(caught.exception, "winerror", None)})
        finally:
            os.close(fd)
        self.evidence("pin_blocking.json", {"at_utc": stamp(), "errors": errors})
        self.assertEqual(self.lock_path.read_bytes(), b"BUILD:pin-fixture:B2")
        self.assertEqual(replacement.read_bytes(), b"FOREIGN")
        self.assertTrue(lock.release(self.lock_path, receipt))

    def test_short_python_child_exclusion(self):
        command = [sys.executable, "-B", "-X", "utf8", str(CHILD), str(self.case)]
        started = stamp()
        proc = subprocess.Popen(command, cwd=str(self.case), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=os.environ.copy())
        observed_ready = False
        overlap_denied = False
        timed_out = False
        stdout = stderr = b""
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if (self.case / "ready.json").is_file():
                    observed_ready = True
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
            if observed_ready:
                ready = json.loads((self.case / "ready.json").read_text(encoding="utf-8"))
                self.assertEqual(ready["pid"], proc.pid)
                overlap_denied = lock.acquire(self.lock_path, "PARENT_CONTENDER") is None
                self.assertTrue(overlap_denied)
            (self.case / "release.signal").write_bytes(b"release-own-fixture\n")
            try:
                stdout, stderr = proc.communicate(timeout=10.0)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()  # Only this explicitly created fixture child.
                stdout, stderr = proc.communicate(timeout=5.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                stdout, stderr = proc.communicate(timeout=5.0)
            (self.case / "child.stdout.bin").write_bytes(stdout)
            (self.case / "child.stderr.bin").write_bytes(stderr)
            self.evidence("child.process.json", {
                "command": command, "actual_child_pid": proc.pid,
                "started_at_utc": started, "finished_at_utc": stamp(),
                "actual_returncode": proc.returncode,
                "observation_bracket": "before Popen to after communicate",
                "ready_observed": observed_ready, "overlap_denied": overlap_denied,
                "timeout": timed_out, "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
            })
        self.assertTrue(observed_ready, decode_stream(stderr))
        self.assertFalse(timed_out)
        self.assertEqual(proc.returncode, 0, decode_stream(stderr))
        result = json.loads(decode_stream(stdout))
        self.assertTrue(result["released"])
        self.assertFalse(self.lock_path.exists())


class ResourceFailureTests(RetainedFixture):
    def test_old_and_unknown_holders_are_preserved(self):
        for number, holder in enumerate((b"999999999:VERIFY", b"unparseable-holder", b"BUILD:legacy:B3")):
            path = self.case / str(number) / ".lean_resource.lock"
            path.parent.mkdir()
            path.write_bytes(holder)
            os.utime(path, (1, 1))
            before = stat_identity(path)
            self.assertIsNone(lock.acquire(path, "new"))
            self.assertEqual(path.read_bytes(), holder)
            self.assertEqual(stat_identity(path), before)

    def test_replaced_file_cannot_be_released_by_old_receipt(self):
        receipt = lock.acquire(self.lock_path, "OWN:VERIFY")
        saved = self.case / "original-preserved.lock"
        os.replace(self.lock_path, saved)
        self.lock_path.write_bytes(b"FOREIGN:BUILD")
        before = stat_identity(self.lock_path)
        self.assertFalse(lock.release(self.lock_path, receipt))
        self.assertEqual(self.lock_path.read_bytes(), b"FOREIGN:BUILD")
        self.assertEqual(stat_identity(self.lock_path), before)
        self.assertEqual(saved.read_bytes(), b"OWN:VERIFY")

    def test_full_body_and_identity_both_must_match(self):
        receipt = lock.acquire(self.lock_path, "owner")
        self.lock_path.write_bytes(b"other")
        forged = copy.deepcopy(receipt)
        forged["identity"] = stat_identity(self.lock_path)
        self.assertFalse(lock.release(self.lock_path, forged))
        self.assertEqual(self.lock_path.read_bytes(), b"other")
        stale = copy.deepcopy(forged)
        stale["holder"] = "other"
        stale["identity"]["ino"] += 1
        self.assertFalse(lock.release(self.lock_path, stale))

    def test_invalid_receipt_is_rejected_before_pin(self):
        receipt = lock.acquire(self.lock_path, "owner")
        wrong = copy.deepcopy(receipt)
        wrong["identity"]["ino"] = float(wrong["identity"]["ino"])
        with patch.object(lock, "_pin") as pin:
            self.assertFalse(lock.release(self.lock_path, wrong))
            self.assertFalse(lock.release(self.lock_path, {}))
            pin.assert_not_called()
        self.assertEqual(self.lock_path.read_bytes(), b"owner")
        self.assertTrue(lock.release(self.lock_path, receipt))

    def test_acquire_io_failures_never_admit_or_delete(self):
        for step in ("mkdir", "open", "write", "fsync", "identity", "pin"):
            with self.subTest(step=step):
                path = self.case / step / ".lean_resource.lock"
                path.parent.mkdir()
                if step == "mkdir":
                    guard = patch.object(Path, "mkdir", side_effect=OSError("fixture mkdir denied"))
                elif step == "identity":
                    guard = patch.object(lock, "_identity", side_effect=OSError("fixture identity unavailable"))
                elif step == "pin":
                    guard = patch.object(lock, "_pin", side_effect=OSError("fixture pin denied"))
                else:
                    name = "open" if step == "open" else step
                    guard = patch.object(lock.os, name, side_effect=OSError("fixture " + step + " denied"))
                with guard:
                    with self.assertRaises(lock.LockError):
                        lock.acquire(path, "owner")
                if step in ("mkdir", "open"):
                    self.assertFalse(path.exists())
                else:
                    self.assertTrue(path.exists(), "Uncertain created fixture must be retained")

    def test_partial_writes_complete_before_admission(self):
        real_write = os.write
        with patch.object(lock.os, "write", side_effect=lambda fd, data: real_write(fd, data[:2])):
            receipt = lock.acquire(self.lock_path, "BUILD:partial-write:B1")
        self.assertEqual(self.lock_path.read_bytes(), b"BUILD:partial-write:B1")
        self.assertTrue(lock.release(self.lock_path, receipt))
        zero = self.case / "zero" / ".lean_resource.lock"
        zero.parent.mkdir()
        with patch.object(lock.os, "write", return_value=0):
            with self.assertRaisesRegex(lock.LockError, "WRITE_INCOMPLETE"):
                lock.acquire(zero, "owner")
        self.assertTrue(zero.exists())

    def test_acquire_close_failure_is_not_retried(self):
        real_close = os.close
        calls = []
        def close_then_error(fd):
            calls.append(fd)
            real_close(fd)
            raise OSError("fixture close result uncertain")
        with patch.object(lock.os, "close", side_effect=close_then_error):
            with self.assertRaises(lock.LockError):
                lock.acquire(self.lock_path, "owner")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.lock_path.read_bytes(), b"owner")

    def test_disposition_failure_preserves_file(self):
        receipt = lock.acquire(self.lock_path, "owner")
        with patch.object(lock, "_mark_delete", side_effect=OSError("fixture disposition denied")):
            self.assertFalse(lock.release(self.lock_path, receipt))
        self.assertEqual(self.lock_path.read_bytes(), b"owner")
        self.assertTrue(lock.release(self.lock_path, receipt))

    def test_close_failure_is_not_reported_as_success(self):
        receipt = lock.acquire(self.lock_path, "owner")
        real_close = os.close
        calls = []
        def close_then_error(fd):
            calls.append(fd)
            real_close(fd)
            raise OSError("fixture close status uncertain")
        with patch.object(lock.os, "close", side_effect=close_then_error):
            self.assertFalse(lock.release(self.lock_path, receipt))
        self.assertEqual(len(calls), 1)
        self.evidence("close_uncertainty.json", {
            "reported_success": False, "path_exists_after_real_close": self.lock_path.exists(),
            "explanation": "Test closed actual fd then injected uncertainty; no success claim",
        })

    def test_unsupported_platform_rejects_before_create(self):
        with patch.object(lock.os, "name", "posix"), patch.object(lock.os, "open") as opened:
            with self.assertRaisesRegex(lock.LockError, "PLATFORM_UNSUPPORTED"):
                lock.acquire(self.lock_path, "owner")
            opened.assert_not_called()
        self.assertFalse(self.lock_path.exists())

    def test_snapshot_receipt_keeps_recovery_origin_and_exact_integers(self):
        receipt = lock.acquire(self.lock_path, "BUILD:recovery-fixture:B3")
        identity = stat_identity(self.lock_path)
        snapshot = lock.receipt_from_snapshot(self.lock_path.read_bytes(), tuple(identity[k] for k in FIELDS))
        self.assertEqual(snapshot["evidence_kind"], "RECOVERY_SNAPSHOT")
        self.assertEqual(snapshot["identity"], receipt["identity"])
        self.assertTrue(all(type(value) is int for value in snapshot["identity"].values()))
        with self.assertRaises(ValueError):
            lock.receipt_from_snapshot(b"holder", (1, 2, 999, 4, 5))
        self.assertTrue(lock.release(self.lock_path, snapshot))


class InspectorBoundaryTests(RetainedFixture):
    def setUp(self):
        super().setUp()
        self.scoped_toolchain()

    def test_busy_or_oserror_never_starts_subprocess(self):
        self.lock_path.write_bytes(b"BUILD:foreign:B1")
        original_gate = inspector._verify_resource_gate
        with patch.object(inspector, "_verify_resource_gate",
                          side_effect=lambda root: original_gate(root, timeout=0)), \
             patch.object(inspector.query_runner, "_run_validated") as run:
            rc, out, err = inspector._run_lake_lean(self.case, SCOPED_CHECK)
        self.assertNotEqual(rc, 0)
        self.assertIn("BUSY", err)
        run.assert_not_called()
        self.assertEqual(self.lock_path.read_bytes(), b"BUILD:foreign:B1")
        with patch.object(lock, "acquire", side_effect=OSError("fixture access denied")), \
             patch.object(inspector.query_runner, "_run_validated") as run:
            rc, out, err = inspector._run_lake_lean(self.case, SCOPED_CHECK)
        self.assertNotEqual(rc, 0)
        self.assertIn("RESOURCE_ERROR", err)
        run.assert_not_called()

    def test_owned_lock_spans_child_and_preserves_child_failure(self):
        def fake_run(command, **kwargs):
            self.assertEqual(command, inspector.full_build_guard_r12.stdin_command(self.case))
            self.assertTrue(Path(command[0]).is_absolute())
            self.assertTrue(Path(command[-2]).is_absolute())
            self.assertEqual(kwargs["cwd"], str(self.case))
            self.assertTrue(self.lock_path.exists())
            self.assertIsNone(lock.acquire(self.lock_path, "concurrent"))
            return self.synthetic_process(17, "child stdout\n", "child stderr\n")
        with patch.object(inspector.query_runner, "_run_validated", side_effect=fake_run) as run:
            result = inspector._run_lake_lean(self.case, SCOPED_CHECK)
        self.assertEqual(result, (17, "child stdout\n", "child stderr\n"))
        run.assert_called_once()
        self.assertFalse(self.lock_path.exists())

    def test_timeout_releases_after_run_terminal_signal(self):
        failure = inspector.query_runner.QueryTimeout(["UNIT_FIXTURE"], 1, 17, b"partial stdout", b"partial stderr")
        with patch.object(inspector.query_runner, "_run_validated", side_effect=failure):
            rc, out, err = inspector._run_lake_lean(self.case, SCOPED_CHECK, timeout=1)
        self.assertEqual(rc, 124)
        self.assertIn("timeout", err)
        self.assertEqual(out, "partial stdout")
        self.assertIn("partial stderr", err)
        self.assertFalse(self.lock_path.exists())

    def test_mapped_errors_do_not_invent_child_returncode(self):
        cases = (
            (inspector.query_runner.MissingExecutable("fixture executable absent"), 127, "NOT_STARTED"),
            (subprocess.TimeoutExpired(["UNIT_FIXTURE"], 1, output=b"partial out", stderr=b"partial err"),
             124, "UNKNOWN"),
        )
        for number, (failure, expected_wrapper, expected_child) in enumerate(cases):
            with self.subTest(kind=type(failure).__name__):
                case = self.case / str(number)
                case.mkdir()
                scoped_input(case)
                with patch.object(inspector.query_runner, "_run_validated", side_effect=failure), \
                     patch.object(lock, "release", return_value=False):
                    rc, out, err = inspector._run_lake_lean(case, SCOPED_CHECK, timeout=1)
                self.assertEqual(rc, expected_wrapper)
                self.assertIn("wrapper_returncode=" + str(expected_wrapper), err)
                self.assertIn("actual_child_returncode=" + expected_child, err)
                self.assertNotIn("actual_child_returncode=" + str(expected_wrapper), err)
                self.assertTrue((case / "tools/coordinator/.lean_resource.lock").exists())
                if expected_wrapper == 124:
                    self.assertEqual(out, "partial out")
                    self.assertIn("partial err", err)

    def test_unknown_child_state_retains_lock(self):
        with patch.object(inspector.query_runner, "_run_validated", side_effect=OSError("fixture wait state unknown")):
            rc, out, err = inspector._run_lake_lean(self.case, SCOPED_CHECK)
        self.assertNotEqual(rc, 0)
        self.assertIn("child_quiescence_unknown", err)
        self.assertIn("actual_child_returncode=UNKNOWN", err)
        self.assertTrue(self.lock_path.exists())

    def test_failed_release_preserves_diagnostics_and_rejects_success(self):
        for number, rc in enumerate((0, 23)):
            case = self.case / str(number)
            case.mkdir()
            scoped_input(case)
            with patch.object(inspector.query_runner, "_run_validated",
                              return_value=self.synthetic_process(rc, "original out", "original err")), \
                 patch.object(lock, "release", return_value=False):
                result = inspector._run_lake_lean(case, SCOPED_CHECK)
            self.assertEqual(result[0], rc if rc else 1)
            self.assertEqual(result[1], "original out")
            self.assertIn("original err", result[2])
            self.assertIn("actual_child_returncode=" + str(rc), result[2])
            self.assertTrue((case / "tools/coordinator/.lean_resource.lock").exists())


class AxiomBoundaryTests(RetainedFixture):
    def setUp(self):
        super().setUp()
        self.scoped_toolchain()

    def test_resource_denial_never_runs_or_caches(self):
        index = self.make_axiom_fixture()
        for failure in (None, OSError("fixture acquire denied")):
            with self.subTest(failure=str(failure)):
                guard = (patch.object(lock, "acquire", return_value=None) if failure is None
                         else patch.object(lock, "acquire", side_effect=failure))
                with guard, patch.object(audit.query_runner, "_run_validated") as run:
                    ok, issues, axioms = audit.audit_declaration_kernel_axioms(
                        "Fixture.test", index=index, root=self.case)
                self.assertFalse(ok)
                self.assertTrue(issues)
                self.assertEqual(axioms, [])
                run.assert_not_called()
                self.assertNotIn("fixture:Fixture.test", audit._KERNEL_AXIOMS_CACHE)

    def test_owned_lock_spans_axiom_call_and_cache_requires_release(self):
        index = self.make_axiom_fixture()
        def fake_run(command, **kwargs):
            self.assertEqual(command, inspector.full_build_guard_r12.stdin_command(self.case))
            self.assertTrue(Path(command[0]).is_absolute())
            self.assertTrue(Path(command[-2]).is_absolute())
            self.assertEqual(kwargs["cwd"], str(self.case))
            self.assertIsNone(lock.acquire(self.lock_path, "concurrent"))
            self.assertEqual(audit._KERNEL_AXIOMS_CACHE, {})
            return self.synthetic_process()
        with patch.object(audit.query_runner, "_run_validated", side_effect=fake_run) as run:
            result = audit.audit_declaration_kernel_axioms("Fixture.test", index=index, root=self.case)
        self.assertEqual(result, (True, [], ["propext"]))
        run.assert_called_once()
        self.assertFalse(self.lock_path.exists())
        self.assertEqual(audit._KERNEL_AXIOMS_CACHE["fixture:Fixture.test"], result)

    def test_release_failure_never_caches_clean(self):
        index = self.make_axiom_fixture()
        for name, rc in (("Fixture.test", 0), ("Fixture.other", 29)):
            with self.subTest(rc=rc):
                current_root = self.case / name
                current_root.mkdir()
                scoped_input(current_root)
                (current_root / "lakefile.toml").write_text("# fixture\n", encoding="utf-8")
                (current_root / "Fixture.lean").write_text("-- fixture\n", encoding="utf-8")
                with patch.object(audit.query_runner, "_run_validated",
                                  return_value=self.synthetic_process(rc, "original out", "original err")), \
                     patch.object(lock, "release", return_value=False):
                    ok, issues, axioms = audit.audit_declaration_kernel_axioms(
                        name, index=index, root=current_root)
                self.assertFalse(ok)
                self.assertIn("actual_child_returncode=" + str(rc), str(issues))
                self.assertIn("original out", str(issues))
                self.assertIn("original err", str(issues))
                self.assertNotIn("fixture:" + name, audit._KERNEL_AXIOMS_CACHE)
                self.assertTrue((current_root / "tools/coordinator/.lean_resource.lock").exists())

    def test_completed_child_failure_keeps_rc_and_streams(self):
        index = self.make_axiom_fixture()
        with patch.object(audit.query_runner, "_run_validated",
                          return_value=self.synthetic_process(31, "complete child output", "complete child error")):
            ok, issues, axioms = audit.audit_declaration_kernel_axioms(
                "Fixture.test", index=index, root=self.case)
        self.assertFalse(ok)
        self.assertIn("actual_child_returncode=31", str(issues))
        self.assertIn("complete child output", str(issues))
        self.assertIn("complete child error", str(issues))
        self.assertFalse(self.lock_path.exists())
        self.assertFalse(audit._KERNEL_AXIOMS_CACHE["fixture:Fixture.test"][0])

    def test_unknown_child_state_retains_lock_without_cache(self):
        index = self.make_axiom_fixture()
        with patch.object(audit.query_runner, "_run_validated", side_effect=OSError("fixture wait status unknown")):
            ok, issues, axioms = audit.audit_declaration_kernel_axioms(
                "Fixture.test", index=index, root=self.case)
        self.assertFalse(ok)
        self.assertIn("child_quiescence_unknown", str(issues))
        self.assertTrue(self.lock_path.exists())
        self.assertNotIn("fixture:Fixture.test", audit._KERNEL_AXIOMS_CACHE)

    def test_prewarm_refusal_leaves_missing_key_for_individual_check(self):
        index = self.make_axiom_fixture()
        rows = [{"proof_decl": "Fixture.test", "proof_terminal_status": "SOURCE_PROOF_FULL"}]
        output = io.StringIO()
        with patch.object(lock, "acquire", return_value=None), \
             patch.object(audit.query_runner, "_run_validated") as run, contextlib.redirect_stderr(output):
            audit.prewarm_kernel_axioms_cache(rows, index=index, root=self.case)
        run.assert_not_called()
        self.assertEqual(audit._KERNEL_AXIOMS_CACHE, {})
        self.assertIn("SKIPPED", output.getvalue())
        with patch.object(audit.query_runner, "_run_validated", return_value=self.synthetic_process()) as run:
            result = audit.audit_declaration_kernel_axioms("Fixture.test", index=index, root=self.case)
        run.assert_called_once()
        self.assertEqual(result, (True, [], ["propext"]))

    def test_prewarm_release_failure_leaves_cache_empty(self):
        index = self.make_axiom_fixture()
        rows = [{"proof_decl": "Fixture.test", "proof_terminal_status": "SOURCE_PROOF_FULL"}]
        output = io.StringIO()
        with patch.object(audit.query_runner, "_run_validated", return_value=self.synthetic_process()), \
             patch.object(lock, "release", return_value=False), contextlib.redirect_stderr(output):
            audit.prewarm_kernel_axioms_cache(rows, index=index, root=self.case)
        self.assertEqual(audit._KERNEL_AXIOMS_CACHE, {})
        self.assertIn("RELEASE_FAILED", output.getvalue())
        self.assertTrue(self.lock_path.exists())

    def test_prewarm_incomplete_output_checks_missing_item(self):
        index = self.make_axiom_fixture()
        rows = [{"proof_decl": name, "proof_terminal_status": "SOURCE_PROOF_FULL"}
                for name in ("Fixture.test", "Fixture.other")]
        with patch.object(audit.query_runner, "_run_validated", return_value=self.synthetic_process()) as run:
            audit.prewarm_kernel_axioms_cache(rows, index=index, root=self.case)
        run.assert_called_once()
        self.assertIn("fixture:Fixture.test", audit._KERNEL_AXIOMS_CACHE)
        self.assertNotIn("fixture:Fixture.other", audit._KERNEL_AXIOMS_CACHE)
        with patch.object(audit.query_runner, "_run_validated", return_value=self.synthetic_process(
                stdout="'Fixture.other' does not depend on any axioms\n")) as run:
            result = audit.audit_declaration_kernel_axioms("Fixture.other", index=index, root=self.case)
        run.assert_called_once()
        self.assertEqual(result, (True, [], []))


if __name__ == "__main__":
    raise SystemExit("Use the exact Main-admitted own runner; no unbounded test discovery.")
