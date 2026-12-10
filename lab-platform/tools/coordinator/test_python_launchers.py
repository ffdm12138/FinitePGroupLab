"""Interpreter-selection regressions; private bridge stubs never run Main or Lean."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
VERIFIED_PYTHON = Path(os.environ.get("FPG_PYTHON", sys.executable))
SUPERVISOR = ROOT / "tools/campaign/supervisor.py"
BRIDGE_STUB = '''import argparse, json, os, sys
from pathlib import Path
parser = argparse.ArgumentParser()
parser.add_argument("--provider", default="generic")
parser.add_argument("--root", default="")
args = parser.parse_args()
value = {"scope": "PRIVATE_BRIDGE_STUB_ONLY", "executable": sys.executable,
         "version": list(sys.version_info[:2]), "dont_write_bytecode": sys.dont_write_bytecode,
         "utf8_mode": sys.flags.utf8_mode, "arguments": vars(args)}
Path(os.environ["R14_LAUNCHER_TEST_RECORD"]).write_text(
    json.dumps(value, ensure_ascii=False), encoding="utf-8")
print("PRIVATE_BRIDGE_STUB_ONLY")
raise SystemExit(37 if args.provider == "exit-37" else 0)
'''


class SupervisorInterpreterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("_r14_supervisor_selector_tests", SUPERVISOR)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_current_interpreter_ignores_present_environment_candidates_without_probing_them(self):
        with tempfile.TemporaryDirectory(prefix="r14-selector-") as name:
            wrong = Path(name) / "python.exe"
            wrong.write_bytes(b"This fixture is never an executable.")
            with patch.dict(os.environ, {"CAMPAIGN_PYTHON": str(wrong), "CONDA_PREFIX": name,
                    "PATH": name}), patch.object(Path, "is_file", side_effect=AssertionError("candidate probe")):
                self.assertEqual(self.module.find_python_binary(), sys.executable)

    def test_missing_current_interpreter_refuses_instead_of_guessing_a_fallback(self):
        with patch.object(sys, "executable", ""), patch.dict(os.environ, {"CAMPAIGN_PYTHON": "python"}):
            with self.assertRaisesRegex(RuntimeError, "^CAMPAIGN_CURRENT_PYTHON_UNAVAILABLE$"):
                self.module.find_python_binary()

    def test_legacy_supervisor_remains_disabled_before_any_controller_is_created(self):
        with tempfile.TemporaryDirectory(prefix="r14-selector-disabled-") as name:
            environment = dict(os.environ)
            environment.pop("ALLOW_LEGACY_SUPERVISOR", None)
            with patch.dict(os.environ, environment, clear=True), patch.object(sys, "argv",
                    [str(SUPERVISOR), "--root", name, "--dry-run", "--max-turns", "1"]), \
                    patch.object(self.module, "CampaignSupervisor", side_effect=AssertionError("controller created")), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(self.module.main(), 2)
            self.assertIn("LEGACY_SUPERVISOR_DISABLED", output.getvalue())
            self.assertFalse((Path(name) / "campaign/runtime").exists())


@unittest.skipUnless(os.name == "nt", "actual Windows cmd/PowerShell launchers required")
class WindowsBridgeLauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="r14-launcher-", suffix=" 空 格")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scripts = self.root / "scripts 空 格"
        self.scripts.mkdir()
        for suffix in ("cmd", "ps1"):
            shutil.copyfile(ROOT / ("tools/coordinator/agent_bridge." + suffix),
                            self.scripts / ("agent_bridge." + suffix))
        (self.scripts / "agent_bridge.py").write_text(BRIDGE_STUB, encoding="utf-8")
        self.record = self.root / "child-record.json"
        wrong = self.root / "wrong interpreter.exe"
        wrong.write_bytes(b"This fixture must never be executed.")
        self.environment = {**os.environ, "CAMPAIGN_PYTHON": str(wrong),
            "CONDA_PREFIX": str(self.root), "LOCALAPPDATA": str(self.root),
            "R14_LAUNCHER_TEST_RECORD": str(self.record)}
        self.cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
        self.powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        self.assertTrue(VERIFIED_PYTHON.is_file(), "the user-verified Python 3.11 must be present")

    def invoke(self, shell, *, provider="provider 空 格", target=None):
        target = str(self.root / "目标 空 格") if target is None else target
        if shell == "cmd":
            argv = [str(self.scripts / "agent_bridge.cmd"), "--provider", provider]
            if target:
                argv.extend(["--root", target])
            # cmd /s /c needs its outer command quotation in addition to each
            # argument's Windows quoting. These fixture values contain no shell code.
            command = subprocess.list2cmdline([str(self.cmd), "/d", "/s", "/c"])
            command += ' "' + subprocess.list2cmdline(argv) + '"'
            executable = str(self.cmd)
        else:
            self.assertTrue(self.powershell.is_file(), "Windows PowerShell is required for this real branch")
            command = [str(self.powershell), "-NoProfile", "-NonInteractive", "-File",
                       str(self.scripts / "agent_bridge.ps1"), "-Provider", provider]
            if target:
                command.extend(["-Root", target])
            executable = None
        result = subprocess.run(command, executable=executable, cwd=self.root, env=self.environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", shell=False)
        self.assertTrue(self.record.is_file(), (result.returncode, result.stdout, result.stderr))
        record = json.loads(self.record.read_text(encoding="utf-8"))
        self.assertEqual(record["scope"], "PRIVATE_BRIDGE_STUB_ONLY")
        self.assertEqual(os.path.normcase(record["executable"]), os.path.normcase(str(VERIFIED_PYTHON)))
        self.assertEqual(record["version"], [3, 11])
        self.assertIs(record["dont_write_bytecode"], True)
        self.assertEqual(record["utf8_mode"], 1)
        self.assertEqual(record["arguments"], {"provider": provider, "root": target})
        self.assertFalse((self.scripts / "__pycache__").exists())
        return result

    def test_cmd_uses_verified_interpreter_and_preserves_unicode_arguments(self):
        result = self.invoke("cmd")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))

    def test_powershell_uses_verified_interpreter_and_preserves_unicode_arguments(self):
        result = self.invoke("powershell")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))

    def test_cmd_preserves_child_failure_without_fallback(self):
        self.assertEqual(self.invoke("cmd", provider="exit-37", target="").returncode, 37)

    def test_powershell_preserves_child_failure_without_fallback(self):
        self.assertEqual(self.invoke("powershell", provider="exit-37", target="").returncode, 37)


if __name__ == "__main__":
    unittest.main()
