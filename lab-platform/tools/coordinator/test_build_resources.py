"""Focused resource contracts; no Lean, no live database, no live credentials.

Run with RESOURCE_TEST_ROOT set to an isolated, authorized temporary directory.
The native helper controls only descendants of its fresh unnamed Windows Job.
"""
from __future__ import annotations
import contextlib
import copy
import ctypes as c
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import build_resources as r

BASE_BUDGET = {
    "SCHEMA": r.SCHEMA, "ENABLED": True,
    "RESERVE_PHYSICAL_BYTES": 0, "RESERVE_COMMIT_BYTES": 0, "RESERVE_DISK_BYTES": 0,
    "MAX_PROCESS_PRIVATE_BYTES": 512 << 20, "MAX_JOB_PRIVATE_BYTES": 768 << 20,
    "MAX_OUTPUT_BYTES": 8192, "MAX_DURATION_SECONDS": 3,
    "SAMPLE_INTERVAL_MS": 50, "MAX_SAMPLES": 8, "MAX_PROCESSES": 8,
    "MAX_EVIDENCE_RETRIES": 2, "MAX_TERMINATE_PASSES": 6,
}
PROPOSED_BUDGET = dict(BASE_BUDGET, RESERVE_PHYSICAL_BYTES=3 << 30,
    RESERVE_COMMIT_BYTES=4 << 30, RESERVE_DISK_BYTES=2 << 30,
    MAX_PROCESS_PRIVATE_BYTES=8 << 30, MAX_JOB_PRIVATE_BYTES=10 << 30,
    MAX_OUTPUT_BYTES=16 << 20, MAX_DURATION_SECONDS=900,
    SAMPLE_INTERVAL_MS=1000, MAX_SAMPLES=64, MAX_PROCESSES=32,
    MAX_EVIDENCE_RETRIES=3, MAX_TERMINATE_PASSES=4)


def policy_bytes(budget, raw=b"[scheduler]\nEXECUTION_MODE='SINGLE'\n"):
    return r.replace_budget_policy(raw, {"schema": r.POLICY_REQUEST_SCHEMA,
        "reason": "isolated resource fixture", "expected_policy_sha256": r.digest(raw),
        "expected_resource_policy": None, "resource_policy": budget})


def initialize(root, budget):
    (root / "config").mkdir(parents=True)
    (root / "config/coordinator.toml").write_bytes(policy_bytes(budget))
    helper = root / r.INPUTS[0]
    helper.parent.mkdir(parents=True)
    helper.write_bytes(Path(r.__file__).read_bytes())
    (root / ".coord/build_exit").mkdir(parents=True)


def native_case(mode, root):
    budget = dict(BASE_BUDGET)
    if mode == "memory":
        budget.update(MAX_PROCESS_PRIVATE_BYTES=128 << 20, MAX_JOB_PRIVATE_BYTES=384 << 20)
    initialize(root, budget)
    exit_path = root / ".coord/build_exit/NATIVE.rc"
    job = {"build_id": "NATIVE", "source_fingerprint": "f" * 64}
    with exit_path.with_suffix(".stdout").open("wb") as out, exit_path.with_suffix(".stderr").open("wb") as err:
        monitor = r.ResourceMonitor(root, exit_path, job, "a" * 64)
        if mode == "normal":
            code = "import sys; print('native stdout'); print('native stderr',file=sys.stderr); sys.exit(7)"
        elif mode == "timeout":
            code = ("import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)']); "
                    "print(p.pid,flush=True); time.sleep(20)")
        elif mode == "output":
            code = "import sys,time; sys.stdout.write('x'*9000); sys.stdout.flush(); time.sleep(20)"
        elif mode == "memory":
            code = ("import sys\ntry:\n x=bytearray(256*1024*1024)\nexcept MemoryError:\n"
                    " print('kernel process limit rejected bounded allocation',flush=True); sys.exit(17)\nsys.exit(0)")
        else:
            raise ValueError(mode)
        child = subprocess.Popen([sys.executable, "-B", "-c", code], stdout=out, stderr=err,
                                 stdin=subprocess.DEVNULL, cwd=root)
        monitor.observe()
        while True:
            try:
                actual = child.wait(timeout=budget["SAMPLE_INTERVAL_MS"] / 1000)
                break
            except subprocess.TimeoutExpired:
                monitor.observe()
        # Retain original wait before any resource closure; fixture represents no Lean proof.
        (root / "actual-wait.json").write_text(json.dumps({"pid": child.pid, "actual": actual,
            "basis": "ORIGINAL_POPEN_WAIT", "fixture": "PYTHON_NOT_LEAN"}), encoding="utf-8")
        # Wrong Job membership must reject even a genuine live native handle.
        other = r.WindowsNative()
        other.job = int(other.k.CreateJobObjectW(None, None))
        rejected = False
        try:
            other._member(other.k.GetCurrentProcess(), os.getpid())
        except r.ResourceError:
            rejected = True
        finally:
            other.close()
        out.flush(); err.flush()
    binding = monitor.finish(actual)
    refs = [r.file_ref(root, root / path) for path in r.INPUTS]
    row = dict(job, pid=os.getpid())
    result = r.validate_receipt(root, row, "a" * 64, actual, refs)
    (root / "native-result.json").write_text(json.dumps({"mode": mode, "actual": actual,
        "child_pid": child.pid, "supervisor_pid": os.getpid(), "wrong_job_rejected": rejected,
        "observation": result, "binding": binding, "inputs": refs}, indent=2), encoding="utf-8")
    print(json.dumps({"mode": mode, "actual": actual, "reason": result["reason"],
        "quiescent": result["owned_descendants_quiescent"], "wrong_job_rejected": rejected}))


class DiagnosticContracts(unittest.TestCase):
    def test_original_stdout_module_path_failure_is_engineering(self):
        with tempfile.TemporaryDirectory() as directory:
            exit_path = Path(directory) / "actual.rc"
            exit_path.with_suffix(".stderr").write_bytes(b"")
            # Exercise bounded tail reading after a large wire record.
            diagnostic = ("C:\\work\\群论样例\\bounded_inspector.lean:332:0: error: "
                          "unknown module prefix 'FinitePGroups'\r\n").encode("utf-8")
            exit_path.with_suffix(".stdout").write_bytes(b"FPG_METADATA_" + b"x" * 70000 + b"\n" + diagnostic)
            self.assertEqual(r.failure_from_files(exit_path, 1), "BROKER_TOOL")

    def test_source_mentions_and_actual_goals_remain_distinct(self):
        diagnostic = "x.lean:332:0: error: unknown module prefix 'FinitePGroups'"
        self.assertEqual(r.failure_kind(1, diagnostic), "BROKER_TOOL")
        wire = json.dumps({"source": diagnostic}).encode("utf-8")
        self.assertEqual(r.failure_kind(1, b"error: unsolved goals\n", stdout_tail=wire), "LEAN_PROOF")
        self.assertEqual(r.failure_kind(1, b"unknown module prefix 'FinitePGroups'\n"), "LEAN_PROOF")

    def test_success_and_resource_evidence_take_precedence(self):
        diagnostic = b"x.lean:332:0: error: unknown module prefix 'FinitePGroups'\n"
        self.assertIsNone(r.failure_kind(0, stdout_tail=diagnostic))
        self.assertEqual(r.failure_kind(1, resource_reason="PHYSICAL_RESERVE", stdout_tail=diagnostic), r.FAILURE_CLASS)
        self.assertEqual(r.failure_kind(1, stdout_tail=b"INTERNAL PANIC: out of memory\n"), r.FAILURE_CLASS)

    def test_missing_original_stream_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            exit_path = Path(directory) / "actual.rc"
            exit_path.with_suffix(".stderr").write_bytes(b"")
            with self.assertRaises(OSError):
                r.failure_from_files(exit_path, 1)


class ResourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(os.environ["RESOURCE_TEST_ROOT"]).resolve()
        cls.base.mkdir(parents=True, exist_ok=True)
        cls.old_temp = tempfile.tempdir
        tempfile.tempdir = str(cls.base)

    @classmethod
    def tearDownClass(cls):
        tempfile.tempdir = cls.old_temp

    def fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix="resource-", dir=self.base)
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name).resolve()

    def test_policy_types_cas_and_other_section_preservation(self):
        raw = b"[scheduler]\nEXECUTION_MODE='SINGLE'\nNEW_THEOREM_EXPLORATION=false\n"
        result = policy_bytes(BASE_BUDGET, raw)
        import tomllib
        self.assertEqual(tomllib.loads(result.decode())["scheduler"],
                         tomllib.loads(raw.decode())["scheduler"])
        for mutation in ({"MAX_SAMPLES": True}, {"MAX_PROCESSES": 129},
                         {"ENABLED": False}, {"SECRET_DEFAULT": 1}):
            with self.subTest(mutation=mutation), self.assertRaises(r.ResourceError):
                r.validate_budget(dict(BASE_BUDGET, **mutation))
        with self.assertRaises(r.ResourceError):
            r.replace_budget_policy(raw, {"schema": r.POLICY_REQUEST_SCHEMA,
                "reason": "CAS", "expected_policy_sha256": "0" * 64,
                "resource_policy": BASE_BUDGET, "expected_resource_policy": None})

    def test_missing_policy_defers_before_native_observation(self):
        root = self.fixture()
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_bytes(b"[scheduler]\nEXECUTION_MODE='SINGLE'\n")
        with mock.patch.object(r, "WindowsNative", side_effect=AssertionError("must not start native work")):
            result = r.preflight(root)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reason"], "RESOURCE_POLICY_REQUIRED")

    def test_preflight_native_failure_is_unknown_and_deferred(self):
        root = self.fixture(); initialize(root, BASE_BUDGET)
        with mock.patch.object(r, "WindowsNative", side_effect=OSError("unavailable")):
            result = r.preflight(root)
        self.assertFalse(result["allowed"]); self.assertFalse(result["qualified"])

    def test_budget_boundaries(self):
        sample = {"physical_available_bytes": 100, "commit_limit_bytes": 200,
                  "committed_bytes": 100, "disk_free_bytes": 100, "job_private_bytes": 0}
        self.assertIsNone(r.budget_reason(BASE_BUDGET, sample))
        for key, reason in (("RESERVE_PHYSICAL_BYTES", "PHYSICAL_RESERVE"),
                            ("RESERVE_COMMIT_BYTES", "COMMIT_RESERVE"), ("RESERVE_DISK_BYTES", "DISK_RESERVE")):
            self.assertEqual(r.budget_reason(dict(BASE_BUDGET, **{key:101}), sample), reason)
        self.assertEqual(r.budget_reason(BASE_BUDGET, sample, 4), "TIME_BUDGET")
        self.assertEqual(r.budget_reason(BASE_BUDGET, sample, output_bytes=8193), "OUTPUT_BUDGET")

    def test_actual_nonzero_and_oom_diagnostic_classification(self):
        # This is a synthetic diagnostic from an actual exit-1 Python process, not an induced OOM.
        got = subprocess.run([sys.executable, "-B", "-c",
            "import sys; sys.stderr.write('INTERNAL PANIC: out of memory\\n'); sys.exit(1)"],
            capture_output=True, timeout=10)
        self.assertEqual(got.returncode, 1)
        self.assertEqual(r.failure_kind(got.returncode, got.stderr), r.FAILURE_CLASS)
        self.assertEqual(r.failure_kind(1, b"error: unsolved goals\n"), "LEAN_PROOF")
        self.assertEqual(r.failure_kind(1, b'#check "out of memory"\n'), "LEAN_PROOF")
        self.assertIsNone(r.failure_kind(0, got.stderr))
        self.assertEqual(r.failure_kind(7, b"", "TIME_BUDGET"), r.FAILURE_CLASS)
        self.assertEqual(r.failure_kind(2, b"", broker_error=True), "BROKER_TOOL")

    def test_real_host_measurement(self):
        sample = r.WindowsNative().host(self.base)
        self.assertGreater(sample["physical_total_bytes"], 0)
        self.assertLessEqual(sample["physical_available_bytes"], sample["physical_total_bytes"])
        self.assertLessEqual(sample["committed_bytes"], sample["commit_limit_bytes"])
        self.assertLessEqual(sample["pagefile_in_use_bytes"], sample["pagefile_allocated_bytes"])

    def run_native(self, mode):
        root = self.fixture()
        result = subprocess.run([sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()),
            "--native", mode, str(root)], capture_output=True, text=True, encoding="utf-8", timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads((root / "native-result.json").read_text(encoding="utf-8"))
        evidence = self.base.parent / "native-evidence" / mode
        shutil.copytree(root, evidence, dirs_exist_ok=True)
        print("NATIVE_CASE " + result.stdout.strip())
        self.assertTrue(data["wrong_job_rejected"])
        self.assertTrue(data["observation"]["owned_descendants_quiescent"])
        self.assertEqual(json.loads((root / "actual-wait.json").read_text())["actual"], data["actual"])
        return root, data

    def test_native_normal_nonzero_outputs_and_receipt_tampering(self):
        root, data = self.run_native("normal")
        self.assertEqual(data["actual"], 7)
        self.assertIn(b"native stdout", (root / ".coord/build_exit/NATIVE.stdout").read_bytes())
        self.assertIn(b"native stderr", (root / ".coord/build_exit/NATIVE.stderr").read_bytes())
        path = root / ".coord/build_exit/NATIVE.resources.json"
        original = json.loads(path.read_text(encoding="utf-8"))
        row = {"build_id": "NATIVE", "source_fingerprint": "f" * 64, "pid": data["supervisor_pid"]}
        mutations = [
            lambda x: x.update(subject_sha256="b" * 64),
            lambda x: x["ownership"].update(supervisor_pid=data["supervisor_pid"] + 1),
            lambda x: x["ownership"].update(breakaway_allowed=True),
            lambda x: x["budget"].update(MAX_DURATION_SECONDS=123),
            lambda x: x["recent_samples"]["rows"][-1].__setitem__(
                r.SAMPLE_COLUMNS.index("job_private_bytes"), True),
            lambda x: x.update(actual_child_exit_code=True),
            lambda x: x.update(terminated_member_pids=[data["supervisor_pid"]]),
            lambda x: x.update(policy_raw_utf8=x["policy_raw_utf8"] + "\n# drift"),
        ]
        for index, mutate in enumerate(mutations):
            value = copy.deepcopy(original); mutate(value)
            path.write_text(json.dumps(value), encoding="utf-8")
            with self.subTest(tamper=index), self.assertRaises((r.ResourceError, ValueError, TypeError)):
                r.validate_receipt(root, row, "a" * 64, 7, data["inputs"])
        path.write_text('{"schema":"x","schema":"y"}', encoding="utf-8")
        with self.assertRaises(r.ResourceError):
            r.validate_receipt(root, row, "a" * 64, 7, data["inputs"])

    def test_native_timeout_only_owned_descendants(self):
        root, data = self.run_native("timeout")
        self.assertEqual(data["actual"], r.RESOURCE_STOP_EXIT)
        self.assertEqual(data["observation"]["reason"], "TIME_BUDGET")
        value = json.loads((root / ".coord/build_exit/NATIVE.resources.json").read_text())
        grandchild = int((root / ".coord/build_exit/NATIVE.stdout").read_text().strip())
        self.assertIn(data["child_pid"], value["terminated_member_pids"])
        self.assertIn(grandchild, value["terminated_member_pids"])
        self.assertNotIn(data["supervisor_pid"], value["terminated_member_pids"])
        self.assertLessEqual(len(value["recent_samples"]["rows"]), BASE_BUDGET["MAX_SAMPLES"])

    def test_native_output_limit(self):
        root, data = self.run_native("output")
        self.assertEqual(data["actual"], r.RESOURCE_STOP_EXIT)
        self.assertEqual(data["observation"]["reason"], "OUTPUT_BUDGET")
        self.assertEqual((root / ".coord/build_exit/NATIVE.stdout").stat().st_size, 9000)

    def test_native_process_memory_limit_without_host_oom(self):
        root, data = self.run_native("memory")
        self.assertEqual(data["actual"], 17)
        self.assertIsNone(data["observation"]["reason"])
        self.assertIn("kernel process limit", (root / ".coord/build_exit/NATIVE.stdout").read_text())

    def policy_fixture(self):
        import test_policy_update as old
        fixture = old.ResearchPolicyTransactionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.request.pop("updates"); fixture.request.pop("expected_values")
        fixture.request.update(schema=r.POLICY_REQUEST_SCHEMA,
            expected_resource_policy=None, resource_policy=BASE_BUDGET,
            reason="Synthetic resource policy fixture; no real authorization reused")
        return fixture, old

    def test_resource_policy_actual_prepare_apply_rollback(self):
        fixture, old = self.policy_fixture()
        fixture.prepare()
        self.assertEqual(fixture.call("apply"), 0, fixture.output)
        self.assertEqual(r.load_budget(fixture.root), BASE_BUDGET)
        receipt = json.loads((fixture.root / "work/receipts/POLICY-TEST.receipt.json").read_text())
        self.assertEqual(receipt["updates"], {r.SECTION: BASE_BUDGET})
        self.assertEqual(fixture.call("apply"), 0, fixture.output)
        self.assertIn("IDEMPOTENT=TRUE", fixture.output)
        self.assertEqual(fixture.call("rollback"), 0, fixture.output)
        self.assertEqual(fixture.policy.read_bytes(), old.CONFIG)

    def test_resource_policy_actual_recovery_after_interrupted_apply(self):
        fixture, old = self.policy_fixture()
        fixture.prepare()
        with mock.patch.object(old.pu, "_regenerate", side_effect=SystemExit("isolated interruption")):
            with self.assertRaises(SystemExit):
                fixture.call("apply")
        self.assertEqual(fixture.journal()["state"], "APPLYING")
        self.assertEqual(fixture.call("recover"), 0, fixture.output)
        self.assertEqual(fixture.policy.read_bytes(), old.CONFIG)
        self.assertFalse(old.pu.pending_policy_update(fixture.root))

    def test_resource_policy_requires_main_current_owner_and_fence(self):
        fixture, old = self.policy_fixture()
        fixture.assert_refused(main=False, contains="MAIN_CONTROL_PLANE_ONLY")
        fixture.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        fixture.assert_refused(contains="CURRENT_WORKER_LEASE_REQUIRED")

    def test_old_boolean_policy_contract_still_works(self):
        import test_policy_update as old
        fixture = old.ResearchPolicyTransactionTest()
        fixture.setUp(); self.addCleanup(fixture.doCleanups)
        fixture.prepare()
        self.assertEqual(fixture.call("apply"), 0, fixture.output)
        self.assertEqual(fixture.journal()["state"], "COMMITTED")
        self.assertIsNone(r.load_budget(fixture.root))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--native":
        native_case(sys.argv[2], Path(sys.argv[3]).resolve())
    else:
        unittest.main()
