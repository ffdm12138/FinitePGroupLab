"""Pure extraction regressions; no native handles, live DB, or child workloads."""
from __future__ import annotations

from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import build_resource_native as native
import build_resources as resources


BUDGET = {
    "SCHEMA": resources.SCHEMA, "ENABLED": True,
    "RESERVE_PHYSICAL_BYTES": 3 << 30,
    "RESERVE_COMMIT_BYTES": 4 << 30,
    "RESERVE_DISK_BYTES": 2 << 30,
    "MAX_PROCESS_PRIVATE_BYTES": 8 << 30,
    "MAX_JOB_PRIVATE_BYTES": 10 << 30,
    "MAX_OUTPUT_BYTES": 16 << 20,
    "MAX_DURATION_SECONDS": 0,
    "SAMPLE_INTERVAL_MS": 1000, "MAX_SAMPLES": 64, "MAX_PROCESSES": 32,
    "MAX_EVIDENCE_RETRIES": 3, "MAX_TERMINATE_PASSES": 4,
}


@contextmanager
def isolated_backend_type():
    """Load real class definitions against empty temporary root markers.

    Neither class is initialized. No SQLite connection, authority check,
    Windows API, process creation, Job operation, or termination occurs.
    """
    with tempfile.TemporaryDirectory(prefix="resource-class-import-") as name:
        root = Path(name)
        coordinator = root / "tools/coordinator"
        coordinator.mkdir(parents=True)
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_text("", encoding="utf-8")
        (root / ".coord").mkdir()
        (root / ".coord/state.sqlite").touch()
        source = Path(__file__).resolve().parent
        for module in ("owned_job_controller", "owned_job_production_backend"):
            shutil.copyfile(source / (module + ".py"), coordinator / (module + ".py"))
        with mock.patch.object(sys, "path", list(sys.path)), mock.patch.dict(sys.modules):
            for module in ("owned_job_controller", "owned_job_production_backend"):
                spec = importlib.util.spec_from_file_location(module, coordinator / (module + ".py"))
                loaded = importlib.util.module_from_spec(spec)
                sys.modules[module] = loaded
                spec.loader.exec_module(loaded)
            yield sys.modules["owned_job_production_backend"].ProductionNamedJob


def uninitialized_backend(cls):
    backend = object.__new__(cls)
    backend.job = 37  # An inert test identity; never passed to any native API.
    backend.observer = SimpleNamespace(job=37)
    backend.production_budget = dict(BUDGET)
    backend.name = "Local\\FPG.resource-contract-fixture"
    backend.production_owner = {
        "controller_in_own_job": False, "job_name": backend.name,
        "handle_inherited": False, "kill_on_close": True,
        "breakaway_allowed": False, "limit_flags": 0x2308,
        "active_limit": BUDGET["MAX_PROCESSES"],
        "process_memory_limit": BUDGET["MAX_PROCESS_PRIVATE_BYTES"],
        "job_memory_limit": BUDGET["MAX_JOB_PRIVATE_BYTES"],
    }
    return backend


class NativeExtractionContracts(unittest.TestCase):
    def test_public_resource_bindings_share_exact_primitives(self):
        for name in ("WindowsNative", "ResourceError", "hidden_process_options",
                     "validate_budget", "load_budget", "budget_reason", "INTEGER_RANGES"):
            with self.subTest(name=name):
                self.assertIs(getattr(resources, name), getattr(native, name))

    def test_historical_resource_vectors_keep_exact_order(self):
        self.assertEqual(resources.INPUTS, (
            "tools/coordinator/build_resources.py", "config/coordinator.toml"))
        self.assertEqual(resources.LEGACY_RUNNER_INPUTS, (
            "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
            "tools/coordinator/interrupted_generation_recovery.py"))
        self.assertEqual(resources.RUNNER_INPUTS, (
            "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
            "tools/coordinator/build_resources.py", "config/coordinator.toml",
            "tools/coordinator/interrupted_generation_recovery.py"))

    def test_policy_load_keeps_type_guards_and_zero_wallclock_contract(self):
        raw = b"[scheduler]\nEXECUTION_MODE='SINGLE'\n"
        policy = resources.replace_budget_policy(raw, {
            "schema": resources.POLICY_REQUEST_SCHEMA, "reason": "isolated regression",
            "expected_policy_sha256": resources.digest(raw),
            "expected_resource_policy": None, "resource_policy": BUDGET,
        })
        with tempfile.TemporaryDirectory(prefix="resource-budget-") as name:
            root = Path(name)
            (root / "config").mkdir()
            path = root / "config/coordinator.toml"
            path.write_bytes(policy)
            self.assertEqual(native.load_budget(root), BUDGET)
            path.write_bytes(policy.replace(b"MAX_PROCESSES = 32", b"MAX_PROCESSES = true"))
            with self.assertRaisesRegex(resources.ResourceError, "RESOURCE_POLICY_RANGE:MAX_PROCESSES"):
                native.load_budget(root)

    def test_no_wallclock_limit_and_memory_reserves_are_independent(self):
        sample = {
            "physical_available_bytes": 3 << 30, "commit_limit_bytes": 8 << 30,
            "committed_bytes": 4 << 30, "disk_free_bytes": 2 << 30,
            "job_private_bytes": 0,
        }
        self.assertIsNone(native.budget_reason(BUDGET, sample, elapsed=10 ** 9))
        self.assertEqual(native.budget_reason(BUDGET,
                         dict(sample, physical_available_bytes=(3 << 30) - 1)), "PHYSICAL_RESERVE")
        self.assertEqual(native.budget_reason(BUDGET,
                         dict(sample, committed_bytes=(4 << 30) + 1)), "COMMIT_RESERVE")
        self.assertEqual(native.budget_reason(BUDGET,
                         dict(sample, job_private_bytes=10 << 30)), "JOB_MEMORY")
        # Historical timed fixture policies remain readable; production sets 0.
        self.assertEqual(native.budget_reason(dict(BUDGET, MAX_DURATION_SECONDS=3),
                                             sample, elapsed=4), "TIME_BUDGET")

    def test_unsupported_native_platform_refuses_before_loading_any_api(self):
        with mock.patch.object(native.os, "name", "posix"), \
             mock.patch.object(native.c, "WinDLL", create=True,
                               side_effect=AssertionError("native API must not be loaded")):
            with self.assertRaisesRegex(resources.ResourceError, "RESOURCE_WINDOWS_X64_REQUIRED"):
                native.WindowsNative()

    def test_exact_backend_type_and_handle_identity_remain_required(self):
        with isolated_backend_type() as cls:
            backend = uninitialized_backend(cls)
            owner = resources.owned_resource_ownership(backend, BUDGET)
            self.assertEqual(owner["job_name"], backend.name)
            self.assertEqual(owner["supervisor_pid"], os.getpid())
            self.assertFalse(owner["controller_in_own_job"])
            self.assertFalse(owner["breakaway_allowed"])
            self.assertTrue(owner["kill_on_close"])
            self.assertEqual(owner["process_memory_limit_bytes"], 8 << 30)
            self.assertEqual(owner["job_memory_limit_bytes"], 10 << 30)
            class Derived(cls):
                pass
            for wrong in (uninitialized_backend(Derived), SimpleNamespace(**backend.__dict__)):
                with self.subTest(type=type(wrong).__name__), \
                     self.assertRaisesRegex(resources.ResourceError, "ORIGINAL_BACKEND_REQUIRED"):
                    resources.owned_resource_ownership(wrong, BUDGET)
            backend.observer.job = 38
            with self.assertRaisesRegex(resources.ResourceError, "ORIGINAL_BACKEND_REQUIRED"):
                resources.owned_resource_ownership(backend, BUDGET)

    def test_changed_custody_or_limits_remain_rejected(self):
        with isolated_backend_type() as cls:
            for key, wrong in (("kill_on_close", False), ("breakaway_allowed", True),
                               ("controller_in_own_job", True), ("handle_inherited", True),
                               ("limit_flags", 0x308), ("active_limit", 1),
                               ("process_memory_limit", 1), ("job_memory_limit", 1)):
                with self.subTest(field=key):
                    backend = uninitialized_backend(cls)
                    backend.production_owner[key] = wrong
                    with self.assertRaisesRegex(resources.ResourceError, "LIMIT_OR_CUSTODY"):
                        resources.owned_resource_ownership(backend, BUDGET)


if __name__ == "__main__":
    unittest.main()
