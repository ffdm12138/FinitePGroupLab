"""Exact-profile regression evidence; all native handles and DB rows are synthetic.

The runner admits this module only in an isolated, hash-bound coordinator
snapshot. No fixture opens production SQLite or executes Lean/Lake.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
from types import MappingProxyType
import hashlib
import generation_recovery_policy as recovery_policy
from datetime import datetime, timedelta, timezone
import copy
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import test_generation_recovery as legacy
from test_generation_recovery import (
    recovery, ft, core, tree, fresh, runner, builds, RecoveryFixture,
)
import interrupted_generation_recovery as interrupted

COORD = legacy.COORD
for module in (legacy, recovery, ft, core, tree, fresh, runner, builds, interrupted):
    if Path(module.__file__).resolve().parent != COORD:
        raise RuntimeError("Profile test import escaped admitted snapshot: " + module.__name__)


def synthetic_identity(proc):
    """Declared synthetic Popen handles; never an OS identity or runtime claim."""
    return {
        "schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
        "pid": proc.pid, "creation_filetime_100ns": proc.creation_filetime,
        "image_path": proc.image_path, "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "basis": "ORIGINAL_POPEN_HANDLE",
    }


class ProfileFixture(RecoveryFixture):
    """Original failed1 plus explicit new-profile admission in memory only."""
    def __init__(self, test):
        super().__init__(test)
        self.r7_fingerprint = self.fp
        self.r7_manifest = copy.deepcopy(self.manifest)
        self.target = recovery.R9_RECOVERY_TARGET
        original_profile = recovery.get_recovery_profile(self.target)
        private_policy = recovery.get_recovery_profile(recovery.RECOVERY_TARGET).source_policy
        profile = replace(original_profile, source_policy=private_policy)
        # Only this fixture's source policy changes. R9 identity and all real
        # validators remain selected through the actual immutable registry.
        test.assertEqual(profile.binding(), original_profile.binding())
        test.assertEqual(profile.input_paths, original_profile.input_paths)
        test.assertTrue(profile.native_identity_required)
        self.stack.enter_context(patch.object(recovery_policy, "_RECOVERY_PROFILES",
            MappingProxyType({**recovery_policy._RECOVERY_PROFILES, self.target: profile})))
        test.assertIs(recovery.get_recovery_profile(self.target), profile)
        self.vput("tools/coordinator/interrupted_generation_recovery.py",
                  b"# SYNTHETIC CURRENT INTERRUPTED-RECOVERY CONTROLLER\n")
        self.current_files = [self.bind_virtual(path) for path in profile.input_paths]
        tests_path = "history/r9_test_acceptance.json"
        self.vput(tests_path, self.dump({
            "schema": "LOCAL_TREE_RECOVERY_SYNTHETIC_TEST_ACCEPTANCE_V1",
            "actual_return_code": 0, "all_tests_passed": True,
            "current_implementation_inputs": self.current_files, "profile": profile.binding(),
            "actual_evidence": [self.bind_virtual("history/actual_test_raw.txt")],
        }))
        self.vput(profile.acceptance_path, self.dump({
            "schema": "LOCAL_TREE_RECOVERY_IMPLEMENTATION_ACCEPTANCE_V1",
            "decision": "SOURCE_AND_SYNTHETIC_ACCEPTED",
            "current_implementation_inputs": self.current_files, "profile": profile.binding(),
            "source_review": self.bind_virtual("history/implementation_review.json"),
            "synthetic_test_result": self.bind_virtual(tests_path), "scope": recovery._SCOPE,
        }))
        self.manifest.update(
            target=self.target, request_id=profile.request_id,
            current_implementation_inputs=self.current_files,
            implementation_acceptance=self.bind_virtual(profile.acceptance_path))
        self.save_manifest()
        self.ckey, self.fp = recovery.recovery_fingerprint(self.root, self.target)
        row = dict(self.row())
        updates = {
            "validated_target": self.target, "cmd": json.dumps([recovery.RECOVERY_TAG, self.target]),
            "content_key": self.ckey, "content_fingerprint": self.fp,
            "source_request_id": profile.request_id,
            "intent_key": builds.canonical_build_intent_key(
                row["task_id"], recovery.RECOVERY_KIND, self.target, self.source_sha),
        }
        updates["source_request_sha256"] = recovery.canonical_hash({
            "schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1", "request_id": profile.request_id,
            "task_id": row["task_id"], "run_id": row["run_id"], "build_kind": recovery.RECOVERY_KIND,
            "validated_target": self.target, "source_fingerprint": self.source_sha,
        })
        self.conn.execute("UPDATE builds SET " + ",".join(key + "=?" for key in updates)
                          + " WHERE build_id=?", [*updates.values(), self.bid])

    def save_manifest(self):
        profile = recovery.get_recovery_profile(getattr(self, "target", recovery.RECOVERY_TARGET))
        self.vput(profile.manifest_path, self.dump(self.manifest))

    def make_supervisor_launch(self, launch_mutator=None):
        fixture = self
        supervisor_pid = os.getpid()
        argv = [sys.executable, str(self.root / "tools/coordinator/build_runner.py"),
                str(self.exit), json.dumps([recovery.RECOVERY_TAG, self.target], ensure_ascii=True),
                "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"]
        def popen(command, **kwargs):
            fixture.test.assertEqual(command, argv)
            kwargs["stdout"].write(b"SYNTHETIC SUPERVISOR STDOUT\n")
            kwargs["stderr"].write(b"SYNTHETIC SUPERVISOR STDERR\n")
            class Supervisor:
                pid = supervisor_pid
                image_path = sys.executable
                creation_filetime = recovery._filetime_ticks(datetime.now(timezone.utc))
            return Supervisor()
        with patch.object(interrupted, "native_process_identity", side_effect=synthetic_identity), \
             patch.object(interrupted.os, "getpid", return_value=supervisor_pid + 10000):
            proc = interrupted.launch_with_raw_logs(
                popen, argv, {"cwd": str(self.root), "shell": False}, self.root, self.exit)
        self.test.assertEqual(proc.pid, supervisor_pid)
        if launch_mutator:
            path = self.exit.with_suffix(".supervisor.launch.json")
            value = recovery._loads(path.read_bytes())
            launch_mutator(value)
            path.write_bytes(self.dump(value))

    def run(self, codes=(0, 0), missing=(), on_wait=None, wait_error_phase=None,
            identity_mutator=None, launch_mutator=None, write_launch=True):
        # Current CLI intentionally cannot launch historical recovery builds.
        # Exercise real historical readers with declared synthetic wire data.
        if write_launch:
            self.make_supervisor_launch(launch_mutator)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return ft.synthetic_history_run(self, recovery, codes, missing, on_wait,
                target=self.target, identity_mutator=identity_mutator,
                wait_error_phase=wait_error_phase)


class ProfileSelectionTests(unittest.TestCase):
    def test_registered_profiles_are_immutable_and_unknown_target_refuses(self):
        self.assertEqual(recovery.RECOVERY_TARGET, "R7_FAILED_TREE_2094DA65_RECOVERY_V1")
        self.assertEqual(recovery.REQUEST_ID, "BR-R7-INCREMENTAL-RECOVERY-01")
        self.assertEqual(recovery.R9_REQUEST_ID, "BR-R9-INCREMENTAL-RECOVERY-01")
        self.assertEqual(recovery.RECOVERY_TARGETS,
                         (recovery.RECOVERY_TARGET, recovery.R9_RECOVERY_TARGET,
                          recovery.R9_REPAIRED_RECOVERY_TARGET, recovery.R9_NATIVE_ERROR_RECOVERY_TARGET,
                          recovery.R9_NATIVE_RESIDUAL_RECOVERY_TARGET, recovery.R9_L219_RECOVERY_TARGET,
                          recovery.R9_CURRENT_CONTROLLER_RECOVERY_TARGET))
        profile = recovery.get_recovery_profile(recovery.R9_RECOVERY_TARGET)
        with self.assertRaises(FrozenInstanceError):
            profile.target = recovery.RECOVERY_TARGET
        with self.assertRaises(TypeError):
            recovery._RECOVERY_PROFILES["other"] = profile
        for target in ("", "other", recovery.R9_RECOVERY_TARGET + "/../x", None, [], True):
            with self.subTest(target=target):
                self.assertFalse(recovery.is_recovery_target(target))
                with self.assertRaisesRegex(ValueError, "FIXED_TARGET_REQUIRED"):
                    recovery.get_recovery_profile(target)

    def test_frozen_historical_r7_fingerprint_still_recognized_without_current_loader(self):
        raw = Path(os.environ["FPG_GR_HISTORICAL_R7_FINGERPRINT"]).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         os.environ["FPG_GR_HISTORICAL_R7_FINGERPRINT_SHA256"])
        packet = json.loads(raw)
        self.assertEqual(packet["origin"], "work/r7fr/a141ec70de6df17e/prepared.json")
        payload = json.loads(packet["content_fingerprint"])
        with patch.object(recovery, "load_recovery_manifest", side_effect=AssertionError("current loader forbidden")):
            self.assertTrue(recovery.recovery_fingerprint_is_bound(payload))
        self.assertEqual(recovery.canonical_hash(payload), packet["content_key"])
        self.assertNotIn("profile", payload["recovery_inputs"])
        self.assertEqual(payload["recovery_inputs"]["manifest"]["path"], recovery.MANIFEST_PATH)
        self.assertEqual(payload["recovery_inputs"]["implementation_acceptance"]["path"], recovery.ACCEPTANCE_PATH)

    def test_r9_manifest_rejects_cross_profile_target_request_vector_and_acceptance(self):
        f = ProfileFixture(self)
        self.assertEqual(recovery.load_recovery_manifest(f.root, f.target)["manifest"], f.manifest)
        mutations = (
            lambda: f.manifest.update(target=recovery.RECOVERY_TARGET),
            lambda: f.manifest.update(request_id=recovery.REQUEST_ID),
            lambda: f.manifest.update(current_implementation_inputs=f.current_files[:-1]),
            lambda: f.manifest.update(implementation_acceptance=f.r7_manifest["implementation_acceptance"]),
        )
        for mutate in mutations:
            saved = copy.deepcopy(f.manifest)
            try:
                mutate()
                f.save_manifest()
                with self.assertRaises(ValueError):
                    recovery.load_recovery_manifest(f.root, f.target)
            finally:
                f.manifest = saved
                f.save_manifest()

    def test_r9_acceptance_and_test_acceptance_require_same_explicit_profile(self):
        f = ProfileFixture(self)
        profile = recovery.get_recovery_profile(f.target)
        for kind in ("acceptance", "tests"):
            with self.subTest(kind=kind):
                saved_virtual = dict(f.virtual)
                saved_manifest = copy.deepcopy(f.manifest)
                try:
                    acceptance = recovery._loads(f.virtual[f.root / profile.acceptance_path])
                    if kind == "acceptance":
                        acceptance["profile"] = recovery.get_recovery_profile(recovery.RECOVERY_TARGET).binding()
                    else:
                        tests_path = acceptance["synthetic_test_result"]["path"]
                        tests = recovery._loads(f.virtual[f.root / tests_path])
                        tests["profile"] = recovery.get_recovery_profile(recovery.RECOVERY_TARGET).binding()
                        f.vput(tests_path, f.dump(tests))
                        acceptance["synthetic_test_result"] = f.bind_virtual(tests_path)
                    f.vput(profile.acceptance_path, f.dump(acceptance))
                    f.manifest["implementation_acceptance"] = f.bind_virtual(profile.acceptance_path)
                    f.save_manifest()
                    with self.assertRaisesRegex(ValueError, "PROFILE"):
                        recovery.load_recovery_manifest(f.root, f.target)
                finally:
                    f.virtual = saved_virtual
                    f.manifest = saved_manifest

    def test_fingerprint_and_row_reject_cross_profile_bindings(self):
        f = ProfileFixture(self)
        payload = json.loads(f.fp)
        self.assertTrue(recovery.recovery_fingerprint_is_bound(payload))
        self.assertTrue(recovery.recovery_fingerprint_is_bound(json.loads(f.r7_fingerprint)))
        mixed_r7 = json.loads(f.r7_fingerprint)
        mixed_r7["recovery_inputs"]["profile"] = recovery.get_recovery_profile(f.target).binding()
        self.assertFalse(recovery.recovery_fingerprint_is_bound(mixed_r7))
        mutations = (
            lambda x: x.update(target=recovery.RECOVERY_TARGET),
            lambda x: x["recovery_inputs"]["manifest"].update(path=recovery.MANIFEST_PATH),
            lambda x: x["recovery_inputs"]["implementation_acceptance"].update(path=recovery.ACCEPTANCE_PATH),
            lambda x: x["recovery_inputs"].update(files=x["recovery_inputs"]["files"][:-1]),
            lambda x: x["recovery_inputs"]["profile"].update(request_id=recovery.REQUEST_ID),
        )
        for mutate in mutations:
            bad = copy.deepcopy(payload)
            mutate(bad)
            self.assertFalse(recovery.recovery_fingerprint_is_bound(bad))
        row = dict(f.row())
        recovery._row_contract(row, f.target, running=True)
        for update in ({"validated_target": recovery.RECOVERY_TARGET},
                       {"source_request_id": recovery.REQUEST_ID},
                       {"cmd": json.dumps([recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET])}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                recovery._row_contract({**row, **update}, f.target, running=True)

    def test_new_controller_is_bound_and_old_failed_history_stays_immutable(self):
        f = ProfileFixture(self)
        self.assertEqual(recovery.checked_recovery_job(f.root, f.target, f.bid)["validated_target"], f.target)
        f.vput("tools/coordinator/interrupted_generation_recovery.py", b"UNREVIEWED HELPER DRIFT\n")
        with self.assertRaisesRegex(ValueError, "CURRENT_CONTROLLER_BYTES_CHANGED"):
            recovery.recovery_input_snapshot(f.root, f.target)
        f.immutable_unchanged()


class NativeIdentityTests(unittest.TestCase):
    def test_native_interval_schema_basis_pid_image_and_observation_guards(self):
        before = datetime(2026, 11, 15, 12, 0, 0, tzinfo=timezone.utc)
        after = before + timedelta(seconds=1)
        identity = {
            "schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
            "pid": 1234, "creation_filetime_100ns": recovery._filetime_ticks(before + timedelta(milliseconds=500)),
            "image_path": sys.executable, "observed_at_utc": after.isoformat(),
            "basis": "ORIGINAL_POPEN_HANDLE",
        }
        recovery._native_identity(identity, 1234, sys.executable, before, after, after)
        for update in (
            {"schema": "other"}, {"status": "UNAVAILABLE"}, {"basis": "REOPENED_PID"},
            {"pid": True}, {"pid": 0}, {"pid": 1235}, {"creation_filetime_100ns": True},
            {"creation_filetime_100ns": 0},
            {"creation_filetime_100ns": recovery._filetime_ticks(before) - 1},
            {"creation_filetime_100ns": recovery._filetime_ticks(after) + 1},
            {"image_path": str(Path(sys.executable).with_name("wrong.exe"))},
            {"observed_at_utc": before.isoformat()},
        ):
            with self.subTest(update=update), self.assertRaises(ValueError):
                recovery._native_identity({**identity, **update}, 1234, sys.executable, before, after, after)

    def test_two_actual_r9_phases_and_done_consumer_keep_scope_unqualified(self):
        f = ProfileFixture(self)
        self.assertEqual(f.run(), 0)
        self.assertEqual(f.calls, 2)
        self.assertEqual(f.metadata()["command"], [recovery.RECOVERY_TAG, f.target])
        result = f.result()
        prepared = result["prepared"]
        self.assertNotIn("supervisor_launch", prepared)
        self.assertTrue(result["full_local_output_coverage_verified"])
        evidence = recovery.validate_recovery_result(f.root, f.row())
        self.assertEqual(evidence["profile"], recovery.get_recovery_profile(f.target).binding())
        self.assertEqual(len(evidence["native_creation_evidence"]), 2)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("DONE", 0, "BUILD_PASS"))
        again = recovery.validate_recovery_result(f.root, row)
        self.assertEqual(again, evidence)
        for value in (result, evidence, payload):
            self.assertFalse(value["runtime_qualified"])
            self.assertFalse(value["baseline_qualified"])
            self.assertEqual(value["proof_kind"], "NONE")
        self.assertEqual(f.release_calls, 1)
        f.immutable_unchanged()

    def test_unavailable_child_identity_refuses_gate_but_retains_actual_zero(self):
        f = ProfileFixture(self)
        def unavailable(identity, phase):
            identity["status"] = "UNAVAILABLE"
        self.assertEqual(f.run(identity_mutator=unavailable), 0)
        self.assertEqual(f.calls, 1)
        self.assertFalse(f.phase_result(1)["phase_gate_passed"])
        terminal = recovery.recovery_terminal_observation(f.root, f.row(), 0)
        self.assertTrue(terminal["terminal"])
        self.assertEqual(terminal["child_returncode"], 0)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertTrue(payload["resource_lock_released"])

    def test_missing_launch_keeps_actual_nonzero_and_does_not_run_second_phase(self):
        f = ProfileFixture(self)
        self.assertEqual(f.run(codes=(17, 0), write_launch=False), 17)
        self.assertEqual(f.calls, 1)
        terminal = recovery.recovery_terminal_observation(f.root, f.row(), 17)
        self.assertTrue(terminal["terminal"])
        self.assertEqual(terminal["child_returncode"], 17)
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 17, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 17)
        self.assertTrue(payload["resource_lock_released"])

    def test_launch_cross_binding_and_child_identity_replay_refuse(self):
        f = ProfileFixture(self)
        self.assertEqual(f.run(), 0)
        prepared = f.result()["prepared"]
        paths = recovery.recovery_phase_paths(f.root, f.bid, 1)
        meta = recovery._loads(paths["metadata.json"].read_bytes())
        launch_path = f.exit.with_suffix(".supervisor.launch.json")
        original = launch_path.read_bytes()
        launch = recovery._loads(original)
        def supervisor_created_after_child_before(value):
            # Windows wall-clock samples can be equal; make this attack strictly later.
            late = recovery._identity_time(meta["child_start_observed_before_utc"], "TEST_TIME") + timedelta(microseconds=1)
            value["popen_after_utc"] = late.isoformat()
            value["native_identity"].update(
                creation_filetime_100ns=recovery._filetime_ticks(late),
                observed_at_utc=late.isoformat())
        mutations = (
            supervisor_created_after_child_before,
            lambda x: x.update(build_id="B-WRONG"),
            lambda x: x.update(supervisor_pid=x["supervisor_pid"] + 1),
            lambda x: x.update(cwd=str(f.root.parent)),
            lambda x: x["command"].__setitem__(2, str(f.exit.with_name("B-WRONG.rc"))),
            lambda x: x["command"].__setitem__(3, json.dumps([recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET])),
            lambda x: x.update(stdout_path=".coord/build_exit/B-WRONG.supervisor.stdout"),
            lambda x: x["native_identity"].update(status="UNAVAILABLE"),
        )
        for index, mutate in enumerate(mutations):
            value = copy.deepcopy(launch)
            mutate(value)
            launch_path.write_bytes(f.dump(value))
            try:
                with self.subTest(mutation=index), self.assertRaises(ValueError):
                    recovery.validate_recovery_native_identity(f.root, prepared, 1, meta)
            finally:
                launch_path.write_bytes(original)
        bad_meta = copy.deepcopy(meta)
        bad_meta["child_creation_identity"]["pid"] += 1
        with self.assertRaises(ValueError):
            recovery.validate_recovery_native_identity(f.root, prepared, 1, bad_meta)
        second = recovery._loads(recovery.recovery_phase_paths(f.root, f.bid, 2)["metadata.json"].read_bytes())
        duplicate = copy.deepcopy(meta)
        duplicate.update(command=second["command"], stdout_path=second["stdout_path"], stderr_path=second["stderr_path"])
        with self.assertRaisesRegex(ValueError, "NATIVE_PHASE_INSTANCE_REUSED"):
            recovery.validate_recovery_native_identity(f.root, prepared, 2, duplicate)
        bad_prepared = copy.deepcopy(prepared)
        bad_prepared["broker_job"]["validated_target"] = recovery.RECOVERY_TARGET
        with self.assertRaisesRegex(ValueError, "PREPARED_PROFILE_BINDING"):
            recovery.validate_recovery_native_identity(f.root, bad_prepared, 1, meta)

    def test_final_raw_and_launch_drift_fail_closed(self):
        f = ProfileFixture(self)
        self.assertEqual(f.run(), 0)
        for suffix in (".supervisor.stdout", ".supervisor.stderr", ".supervisor.launch.json"):
            path = f.exit.with_suffix(suffix)
            original = path.read_bytes()
            try:
                path.write_bytes(original + b"changed")
                with self.assertRaises(ValueError):
                    recovery.validate_recovery_result(f.root, f.row())
            finally:
                path.write_bytes(original)

    def test_unknown_wait_stays_unknown_with_lock_retained(self):
        f = ProfileFixture(self)
        self.assertNotEqual(f.run(wait_error_phase=1), 0)
        terminal = recovery.recovery_terminal_observation(f.root, f.row(), 1)
        self.assertFalse(terminal["terminal"])
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 1, "PROGRESS"))
        self.assertEqual(payload["kind"], "BUILD_RESULT_UNQUALIFIED")
        self.assertIsNone(payload["actual_process_exit_code"])
        self.assertFalse(payload["resource_lock_released"])
        self.assertEqual(f.release_calls, 0)


if __name__ == "__main__":
    unittest.main()
