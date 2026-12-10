"""Native controller/runner seam fixtures, explicitly Python rather than Lean.

The fake executable is a private hard link to Python. It runs a private 'env'
script and no Lean code. These tests assert evidence plumbing, never math PASS.
"""
from __future__ import annotations
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import build_resources as r
from test_build_resources import BASE_BUDGET, policy_bytes


def helper(root, actual, fault=None):
    import builds
    from store import connect
    from core import now_iso
    target = "FinitePGroups/Fixture.lean"
    command = ["lake", "env", "lean", target]
    db = root / ".coord/state.sqlite"
    conn = connect(db, root)
    columns = {
        "build_id": "SEAM", "class": "B1", "cost": 1, "state": "RUNNING",
        "target_key": "fixture", "cmd": json.dumps(command), "created_at": now_iso(),
        "tokens": 0, "command_origin": "MAIN_CANONICAL_BUILDER", "build_kind": "LEAN_FILE",
        "command_template_version": "BUILD_INTENT_V1",
        "source_fingerprint": hashlib.sha256((root / target).read_bytes()).hexdigest(),
        "provenance_status": "MAIN_STRUCTURED_VALIDATED", "validated_target": target,
         "content_key": "isolated-fixture-key", "content_fingerprint": json.dumps({
            "class": "B1", "argv": command, "neg_cache": {"class": "B1", "cmd": command,
            "targets": [], "imports": "fixture", "toolchain": "fixture", "options": "fixture"}}),
        "task_id": "SYNTHETIC-TASK", "run_id": "SYNTHETIC-RUN", "worker_id": "",
        "lease_id": "", "source_request_id": "SYNTHETIC-REQUEST",
        "source_request_sha256": "d" * 64,
    }
    conn.execute("INSERT INTO builds(" + ",".join(columns) + ") VALUES("
                 + ",".join("?" for _ in columns) + ")", tuple(columns.values()))
    row = conn.execute("SELECT * FROM builds WHERE build_id='SEAM'").fetchone()
    conn.close()
    outcome = builds._ordinary_lean_controller(root, db, row, command, wait_sync=True)
    conn = connect(db, root)
    row = dict(conn.execute("SELECT * FROM builds WHERE build_id='SEAM'").fetchone())
    conn.close()
    observed = builds._ordinary_lean_terminal_observation(root, row, outcome["actual_supervisor_exit_code"])
    result = {"fixture": "PYTHON_NOT_LEAN_NO_MATH_QUALIFICATION", "requested_exit": actual,
        "outcome": outcome, "observation": observed, "row": row}
    if actual == 1 and not fault:
        # Only the external lock receipt boundary is substituted inside this isolated DB.
        # The actual runner, wait, parser, classifier, finalizer and negative cache execute.
        conn = connect(db, root)
        with mock.patch.object(builds, "_original_build_lock_receipt", return_value={"fixture": True}), \
             mock.patch.object(builds, "release_lean_resource_lock", return_value=True):
            builds.finalize_executed_build(conn, root, row, 1, row["content_key"], row["content_fingerprint"])
        result["fixture_accounting"] = {
            "build": dict(conn.execute("SELECT state,exit_code FROM builds WHERE build_id='SEAM'").fetchone()),
            "cache": dict(conn.execute("SELECT fail_class,last_exit_code FROM build_neg_cache").fetchone()),
            "events": [dict(x) for x in conn.execute("SELECT * FROM events WHERE build_id='SEAM'")]}
        conn.close()
    (root / "seam-result.json").write_text(json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({"fixture": result["fixture"], "actual_supervisor_exit":
        outcome["actual_supervisor_exit_code"], "observation": observed}))
    if fault:
        wait = json.loads((root / ".coord/build_exit/SEAM.ordinary.wait.json").read_text())
        expected = actual if actual else 2
        if (outcome["actual_supervisor_exit_code"] != expected or observed["terminal"]
                or wait["actual_child_exit_code"] != actual):
            raise SystemExit(1)
    elif (outcome["actual_supervisor_exit_code"] != actual or not observed["terminal"]
            or observed["child_returncode"] != actual or not observed["resource_quiescence_qualified"]):
        raise SystemExit(1)


class OrdinaryLeanRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(os.environ["RESOURCE_TEST_ROOT"]).resolve()
        cls.base.mkdir(exist_ok=True, parents=True)
        cls.origin = Path(os.environ["RESOURCE_SOURCE_ROOT"]).resolve()
        cls.candidate = Path(__file__).resolve().parent

    def fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix="ordinary-", dir=self.base)
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name).resolve()

    def stage_native(self, actual, fault=None):
        root = self.fixture()
        tools = root / "tools/coordinator"; tools.mkdir(parents=True)
        files = list((self.origin / "tools/coordinator").glob("*.py"))
        self.assertLess(len(files), 512)
        self.assertLess(sum(p.stat().st_size for p in files), 32 << 20)
        for source in files:
            shutil.copy2(source, tools / source.name)
        shutil.copy2(self.origin / "tools/coordinator/schema.sql", tools / "schema.sql")
        for name in ("builds.py", "build_runner.py", "build_resources.py", "build_neg_cache.py"):
            shutil.copy2(self.candidate / name, tools / name)
        (root / "config").mkdir()
        (root / "config/coordinator.toml").write_bytes(policy_bytes(
            dict(BASE_BUDGET, MAX_DURATION_SECONDS=10, MAX_PROCESS_PRIVATE_BYTES=1 << 30,
                 MAX_JOB_PRIVATE_BYTES=2 << 30)))
        (root / "FinitePGroups").mkdir()
        (root / "FinitePGroups/Fixture.lean").write_text("-- Deliberately never executed by Lean.\n")
        # A private executable alias executes Python's real Popen/wait/native identity path.
        (root / "bin").mkdir()
        os.link(sys.executable, root / "bin/lake.exe")
        (root / "env").write_text("import sys\nprint('PYTHON_FIXTURE_NO_LEAN')\n"
            "print(" + repr("INTERNAL PANIC: out of memory" if actual == 1 else "fixture stderr")
            + ", file=sys.stderr)\nsys.exit(" + str(actual) + ")\n", encoding="utf-8")
        shutil.copy2(Path(__file__), tools / "test_ordinary_lean_recovery.py")
        shutil.copy2(self.candidate / "test_build_resources.py", tools / "test_build_resources.py")
        env = os.environ.copy()
        env["PYTHONHOME"] = sys.base_prefix
        env["PYTHONPATH"] = str(root) + os.pathsep + str(tools)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PATH"] = str(root / "bin") + os.pathsep + str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        if fault:
            # Deterministic fault injection after the actual child wait, in the supervisor only.
            (root / "sitecustomize.py").write_text(
                "import sys\nif sys.argv and sys.argv[0].endswith('build_runner.py'):\n"
                " import build_resources\n _close=build_resources.WindowsNative.close\n"
                " def failing_close(self):\n  _close(self)\n  raise OSError('isolated close fault')\n"
                " build_resources.WindowsNative.close=failing_close\n", encoding="utf-8")
        got = subprocess.run([sys.executable, "-B", "-X", "utf8",
            str(tools / "test_ordinary_lean_recovery.py"), "--seam", str(root), str(actual), fault or ""],
            cwd=root, env=env, capture_output=True, text=True, encoding="utf-8", timeout=25)
        if (root / "seam-result.json").exists():
            evidence = self.base.parent / "native-evidence" / ("seam-" + str(actual) + ("-" + fault if fault else ""))
            evidence.mkdir(parents=True, exist_ok=True)
            shutil.copytree(root / ".coord/build_exit", evidence / "build_exit", dirs_exist_ok=True)
            shutil.copy2(root / "seam-result.json", evidence / "seam-result.json")
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        value = json.loads((root / "seam-result.json").read_text(encoding="utf-8"))
        print("NATIVE_SEAM " + json.dumps({"actual": actual,
            "terminal": value["observation"]["terminal"],
            "resource_quiescence": value["observation"].get("resource_quiescence_qualified"), "fault": fault}))
        return root, value

    def parser(self, root, row, rc):
        import builds, build_runner, legacy_native_evidence
        # This parent-side re-read uses the actual copied private interval; the
        # fresh subprocess above already checked the installed source origin.
        with mock.patch.object(builds, "_ordinary_lean_api", return_value=build_runner), \
                mock.patch.object(legacy_native_evidence, "check_source_origin", return_value=None):
            return builds._ordinary_lean_terminal_observation(root, row, rc)

    def test_actual_zero_new_six_ref_controller_runner_consumer(self):
        root, value = self.stage_native(0)
        metadata = json.loads((root / ".coord/build_exit/SEAM.metadata.json").read_text())
        self.assertEqual([x["path"] for x in metadata["subject"]["inputs_before"]],
                         [*r.RUNNER_INPUTS, "FinitePGroups/Fixture.lean"])
        self.assertEqual(value["observation"]["child_returncode"], 0)
        self.assertTrue(value["observation"]["resource_quiescence_qualified"])
        self.assertFalse(metadata["runtime_qualified"])
        self.assertFalse(metadata["baseline_qualified"])

    def test_actual_nonzero_new_vector_unknown_missing_wait_and_wrong_owner(self):
        root, value = self.stage_native(7)
        row = value["row"]
        self.assertEqual(value["observation"]["child_returncode"], 7)
        bad = dict(row, pid=row["pid"] + 1)
        self.assertFalse(self.parser(root, bad, 7)["terminal"])
        wait = root / ".coord/build_exit/SEAM.ordinary.wait.json"
        raw = wait.read_bytes(); wait.unlink()
        self.assertFalse(self.parser(root, row, 7)["terminal"])
        wait.write_bytes(raw)
        resource = root / ".coord/build_exit/SEAM.resources.json"
        raw = resource.read_bytes(); resource.unlink()
        self.assertFalse(self.parser(root, row, 7)["terminal"])
        resource.write_bytes(raw)
        # Only resolver drift: original wait remains terminal; input qualification is lost.
        import build_runner
        with mock.patch.object(build_runner.shutil, "which", return_value=None):
            got = self.parser(root, row, 7)
        self.assertTrue(got["terminal"]); self.assertFalse(got["inputs_current"])
        # Contradict the native identity while maintaining the surrounding exact receipt refs.
        metadata_path = root / ".coord/build_exit/SEAM.metadata.json"
        md = json.loads(metadata_path.read_text())
        md["child_creation_identity"]["image_path"] = str(root / "unrelated.exe")
        metadata_path.write_text(json.dumps(md))
        self.assertFalse(self.parser(root, row, 7)["terminal"])

    def test_actual_nonzero_oom_diagnostic_finalizes_as_transient_environment_failure(self):
        root, value = self.stage_native(1)
        account = value["fixture_accounting"]
        self.assertEqual(account["build"], {"state": "FAILED", "exit_code": 1})
        self.assertEqual(account["cache"], {"fail_class": "ENV_RESOURCE_FAILURE", "last_exit_code": 1})
        event_text = json.dumps(account["events"])
        self.assertIn("ENV_RESOURCE_FAILURE", event_text)
        self.assertIn("DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS", event_text)

    def test_actual_wait_survives_monitor_finish_failure(self):
        for actual in (0, 7):
            with self.subTest(actual=actual):
                root, value = self.stage_native(actual, "close")
                wait = json.loads((root / ".coord/build_exit/SEAM.ordinary.wait.json").read_text())
                md = json.loads((root / ".coord/build_exit/SEAM.metadata.json").read_text())
                self.assertEqual(wait["actual_child_exit_code"], actual)
                self.assertEqual(md["child_returncode"], actual)
                self.assertEqual(md["returncode"], actual if actual else 2)
                self.assertFalse(value["observation"]["terminal"])
                self.assertTrue(md["errors"])

    def test_historical_four_ref_recorded_python_read_only(self):
        import builds, build_runner
        root = self.origin
        bid = os.environ.get("RESOURCE_HISTORICAL_BUILD_ID", "B-20261117T120746Z-51e9a786")
        metadata_path = root / ".coord/build_exit" / (bid + ".metadata.json")
        if not metadata_path.exists():
            self.skipTest("Optional unchanged historical receipt unavailable")
        connection = sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        finally:
            connection.close()
        before = r.digest(metadata_path.read_bytes())
        md = json.loads(metadata_path.read_text(encoding="utf-8"))
        self.assertEqual(len(md["subject"]["inputs_before"]), 4)
        self.assertEqual(md["child_returncode"], 1)
        with mock.patch.object(builds, "_ordinary_lean_api", return_value=build_runner), \
             mock.patch.object(builds.sys, "executable", str(root / "different-python/python.exe")):
            got = builds._ordinary_lean_terminal_observation(root, row, 1)
        self.assertTrue(got["terminal"], got)
        self.assertEqual(got["child_returncode"], 1)
        self.assertFalse(got["resource_quiescence_qualified"])
        self.assertEqual(before, r.digest(metadata_path.read_bytes()))
        print("HISTORICAL_READ " + json.dumps({"build_id": bid,
            "metadata_sha256": before, "actual": got["child_returncode"],
            "terminal": got["terminal"], "old_vector_items": 4}))

    def test_environment_failure_cache_expires_and_preserves_exit(self):
        import build_neg_cache as cache
        from datetime import datetime, timezone
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        self.addCleanup(connection.close)
        when = "2026-11-17T00:00:00+00:00"
        cache.record_failure(connection, content_key="resource", target_key="x",
            fail_class=cache.FAIL_ENV_RESOURCE, argv=["fixture"], fingerprint_json={},
            failed_at=when, exit_code=1)
        epoch = datetime.fromisoformat(when).timestamp()
        self.assertEqual(cache.should_refuse(connection, "resource", epoch + 10)["last_exit_code"], 1)
        self.assertIsNone(cache.should_refuse(connection, "resource", epoch + 301))
        cache.record_failure(connection, content_key="proof", target_key="x",
            fail_class=cache.FAIL_LEAN_PROOF, argv=["fixture"], fingerprint_json={},
            failed_at=when, exit_code=1)
        self.assertIsNotNone(cache.should_refuse(connection, "proof", epoch + 1000))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--seam":
        helper(Path(sys.argv[2]).resolve(), int(sys.argv[3]), sys.argv[4] or None)
    else:
        unittest.main()
