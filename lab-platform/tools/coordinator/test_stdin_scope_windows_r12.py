"""Isolated query scopes and process options. Never starts Lean or Lake."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_resources as resources
import full_build_guard_r12 as guard
import lean_audit as audit
import lean_inspector as inspector


class QueryScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.configure_budget()
        self.a = "FinitePGroups.A"
        self.b = "FinitePGroups.B"
        self.module(self.a)
        self.module(self.b)
        (self.root / "FinitePGroups.lean").write_text("import FinitePGroups.A FinitePGroups.B\n", encoding="utf-8")
        (self.root / "lakefile.toml").write_text("# isolated package\n", encoding="utf-8")
        pin = "leanprover/lean4:vFixture"
        (self.root / "lean-toolchain").write_text(pin, encoding="utf-8")
        self.bin = self.root / "elan/toolchains/leanprover--lean4---vFixture/bin"
        self.bin.mkdir(parents=True)
        suffix = ".exe" if os.name == "nt" else ""
        self.executables = [self.bin / (s + suffix) for s in ("lake","lean")]
        for p in self.executables:
            p.write_bytes(b"never executed by tests")
        env = patch.dict(os.environ, {"ELAN_HOME": str(self.root / "elan"), "ELAN_TOOLCHAIN":"",
                         "LEAN_SYSROOT":"", "LEAN_PATH":"", "LEAN_SRC_PATH":""})
        env.start()
        self.addCleanup(env.stop)

    def configure_budget(self):
        budget = {key: value[0] for key, value in resources.INTEGER_RANGES.items()}
        budget.update(MAX_PROCESS_PRIVATE_BYTES=128 << 20, MAX_JOB_PRIVATE_BYTES=512 << 20,
                      MAX_DURATION_SECONDS=15, MAX_PROCESSES=8, MAX_OUTPUT_BYTES=1 << 20)
        values = ['[build_resources]', 'ENABLED = true', f'SCHEMA = "{resources.SCHEMA}"']
        values.extend(f"{key} = {value}" for key, value in budget.items())
        (self.root / "config").mkdir()
        (self.root / "config/coordinator.toml").write_text("\n".join(values), encoding="utf-8")

    def module(self, name, src="-- fixture\n"):
        rel = guard.module_path(name)
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(src, encoding="utf-8")
        olean = self.root / ".lake/build/lib/lean" / rel.with_suffix(".olean")
        olean.parent.mkdir(parents=True, exist_ok=True)
        olean.write_bytes(b"pre-existing fixture marker")

    def query(self, module=None, *names):
        return "import " + (module or self.a) + "\n" + "".join(
            guard._QUERY_PREFIX + n + "\n" for n in (names or ("Fixture.π",)))

    def test_finite_type_and_axiom_grammars(self):
        self.assertEqual(guard.stdin_scope_reason(self.root, self.query(), "check"), "")
        ax = f"import {self.a}\n#print axioms Example.a\n#print axioms Example.b\n"
        self.assertEqual(guard.stdin_scope_reason(self.root, ax, "axioms"), "")

    def test_root_alias_and_virtual_umbrella_rejected_before_resource(self):
        self.module("FinitePGroups.RootAlias", "import FinitePGroups\n")
        for src in (self.query("FinitePGroups"), self.query("FinitePGroups.RootAlias"),
                    f"import {self.a}\n" + self.query(self.b)):
            with self.subTest(src=src), patch.object(inspector, "_verify_resource_gate") as gate, \
                 patch.object(inspector.query_runner, "_run_validated") as run:
                rc, _, reason = inspector._run_lake_lean(self.root, src)
                self.assertNotEqual(rc, 0)
                self.assertIn(guard.ERROR, reason)
                gate.assert_not_called()
                run.assert_not_called()

    def test_raw_code_and_malformed_identifier_rejected(self):
        for src in ("unknown\n", self.query() + "#print axioms Other\n",
                    self.query(self.a, "Good\nset_option pp.all true"), self.query(self.a, "bad name")):
            with self.subTest(src=src):
                self.assertIn(guard.ERROR, guard.stdin_scope_reason(self.root, src, "check"))
        with patch.object(audit._resource_lock, "acquire") as lock, patch.object(audit.query_runner, "_run_validated") as run:
            with self.assertRaisesRegex(audit._resource_lock.LockError, guard.ERROR):
                audit._run_axiom_subprocess(self.root, f"import {self.a}\n#print axioms X\n#check Y\n")
            lock.assert_not_called()
            run.assert_not_called()

    def test_prebuilt_transitive_input_required(self):
        self.module(self.a, f"import {self.b}\n")
        # Keep both inputs below the aggregate threshold for this fixture.
        (self.root / "FinitePGroups.lean").write_text("import FinitePGroups.More\n", encoding="utf-8")
        self.assertEqual(guard.stdin_scope_reason(self.root, self.query(), "check"), "")
        (self.root/".lake/build/lib/lean/FinitePGroups/B.olean").unlink()
        self.assertIn("PREBUILT_LOCAL_MODULE_REQUIRED", guard.stdin_scope_reason(self.root, self.query(), "check"))

    def test_unbounded_query_and_diagnostics_refused(self):
        self.assertIn(guard.ERROR,guard.stdin_scope_reason(self.root,self.query(self.a,*(["X"]*65)), "check"))
        self.assertIn(guard.ERROR,guard.stdin_scope_reason(self.root,self.query().replace(
            "pp.universes true","pp.all true"), "check"))
        self.assertIn(guard.ERROR,guard.stdin_scope_reason(self.root, " " * 131073, "axioms"))

    def test_source_bound_contract_witness_and_canonical_hidden_options(self):
        names = ("Fixture.Source","Fixture.proof")
        imports = [self.a]
        src = inspector.build_witness_source(*names, imports, "EXACT_FILL",source_type="Prop",proof_type="Fixture.Source")
        witness=(names,imports,"EXACT_FILL","Prop","Fixture.Source")
        with patch.object(inspector,"_verify_resource_gate",return_value=({"receipt":True},"")), \
             patch.object(inspector,"_verify_resource_release",return_value=True), \
             patch.object(inspector.query_runner,"_run_validated",return_value=subprocess.CompletedProcess([],0,"ok","")) as run:
            self.assertEqual(inspector._run_lake_lean(self.root,src,witness=witness), (0,"ok",""))
            cmd=run.call_args.args[0]
            self.assertEqual(cmd,[str(self.executables[0]),"-d",str(self.root),"-f",str(self.root/"lakefile.toml"),
                                  "env",str(self.executables[1]),"--stdin"])
            self.assertEqual(run.call_args.kwargs["input"],src)
            run.reset_mock()
            self.assertNotEqual(inspector._run_lake_lean(self.root,src)[0],0)
            self.assertNotEqual(inspector._run_lake_lean(self.root,src+"#check X\n",witness=witness)[0],0)
            run.assert_not_called()

    def test_witness_rejects_unfamiliar_executable_term(self):
        goal="Fixture.Source (by run_tac pure ())"
        src=f"import {self.a}\n\ntheorem contract_witness : {goal} :=\n  Fixture.proof\n#check contract_witness\n"
        self.assertIn("REQUIRES_BROKER",guard.stdin_scope_reason(self.root,src,"check",
                                                               witness=("Fixture.Source","Fixture.proof")))

    def test_pin_or_unresolved_search_path_refuses_before_spawn(self):
        with patch.dict(os.environ, {"LEAN_PATH": "ambient"}), patch.object(inspector,"_verify_resource_gate") as lock:
            self.assertIn("SEARCH_PATH_OVERRIDE",inspector._run_lake_lean(self.root,self.query())[2])
            lock.assert_not_called()
        self.executables[0].unlink()
        with self.assertRaisesRegex(ValueError,"PINNED_EXECUTABLE_REQUIRED"):
            guard.stdin_command(self.root)

    @unittest.skipUnless(os.name == "nt", "Windows console and owned file lock")
    def test_real_harmless_query_child_preserves_pipes_exit_and_has_no_console(self):
        import json
        import sys
        program = (
            "import ctypes,json,os,sys; k=ctypes.WinDLL('kernel32');"
            "k.GetConsoleWindow.restype=ctypes.c_void_p;"
            "print(json.dumps({'pid':os.getpid(),'console':k.GetConsoleWindow(),"
            "'input':sys.stdin.read()}));print('original stderr',file=sys.stderr);sys.exit(17)"
        )
        command = [sys.executable, "-I", "-S", "-X", "utf8", "-c", program]
        for kind, source in (("check",self.query()), ("axioms",f"import {self.a}\n#print axioms Fixture.a\n")):
            with self.subTest(kind=kind), patch.object(guard, "stdin_command", return_value=command):
                if kind == "check":
                    rc, out, err = inspector._run_lake_lean(self.root, source)
                else:
                    result = audit._run_axiom_subprocess(self.root, source)
                    rc, out, err = result.returncode, result.stdout, result.stderr
                observed = json.loads(out)
                self.assertEqual(rc, 17)
                self.assertIsNone(observed["console"])
                self.assertNotEqual(observed["pid"], os.getpid())
                self.assertEqual(observed["input"], source)
                self.assertEqual(err.strip(), "original stderr")
                self.assertFalse((self.root/"tools/coordinator/.lean_resource.lock").exists())


    def test_scope_changed_during_wait_is_refused_with_owned_release(self):
        olean = self.root / ".lake/build/lib/lean/FinitePGroups/A.olean"
        def acquire(root):
            olean.unlink()
            return {"owned":True}, ""
        with patch.object(inspector, "_verify_resource_gate", side_effect=acquire), \
             patch.object(inspector, "_verify_resource_release", return_value=True) as release, \
             patch.object(inspector.query_runner, "_run_validated") as run:
            rc, _, reason = inspector._run_lake_lean(self.root, self.query())
            self.assertNotEqual(rc, 0)
            self.assertIn("PREBUILT_LOCAL_MODULE_REQUIRED", reason)
            release.assert_called_once_with(self.root, {"owned":True})
            run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows Job timeout and retained native handles")
    def test_timeout_and_descendant_after_head_exit_quiesce_before_unlock(self):
        import _winapi
        import sys
        # Both original handles are opened while children are blocked on a real file barrier.
        pid_path, go = self.root / "members", self.root / "go"
        program = (
            "import os,pathlib,subprocess,sys,time; "
            "c=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(30)']); "
            "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())+' '+str(c.pid)); "
            "print('before-stop',flush=True);print('error-stream',file=sys.stderr,flush=True);"
            "exec('while not pathlib.Path(sys.argv[2]).exists(): time.sleep(.01)');"
            "time.sleep(float(sys.argv[3]))"
        )
        import threading
        for sleep, code, diag in ((30, 124, "timeout"), (0, 1, "DESCENDANTS_AFTER_HEAD_EXIT")):
            with self.subTest(diag=diag):
                for p in (pid_path, go):
                    p.unlink(missing_ok=True)
                cmd = [sys.executable, "-I", "-S", "-X", "utf8", "-c", program,
                       str(pid_path), str(go), str(sleep)]
                observed, errors = [], []
                def capture():
                    try:
                        import time
                        deadline = time.monotonic() + 2
                        while time.monotonic() < deadline:
                            if pid_path.exists() and len(pid_path.read_text().split()) == 2:
                                break
                            time.sleep(.01)
                        for token in pid_path.read_text().split():
                            observed.append(_winapi.OpenProcess(0x100000, False, int(token)))
                        go.touch()
                    except Exception as exc:
                        errors.append(str(exc))
                worker = threading.Thread(target=capture)
                worker.start()
                try:
                    with patch.object(guard, "stdin_command", return_value=cmd):
                        rc, out, err = inspector._run_lake_lean(self.root, self.query(), timeout=3)
                    worker.join(4)
                    self.assertFalse(errors)
                    self.assertEqual(len(observed), 2)
                    self.assertEqual(rc, code)
                    self.assertIn(diag, err)
                    self.assertIn("error-stream", err)
                    self.assertIn("before-stop", out)
                    self.assertIn("actual_child_returncode=" +
                                  str(resources.RESOURCE_STOP_EXIT if sleep else 0), err)
                    for h in observed:
                        self.assertEqual(_winapi.WaitForSingleObject(h, 0), 0)
                    self.assertFalse((self.root/"tools/coordinator/.lean_resource.lock").exists())
                finally:
                    worker.join(4)
                    for h in observed:
                        _winapi.CloseHandle(h)

    def test_unknown_external_timeout_retains_owned_resource(self):
        with patch.object(inspector, "_verify_resource_gate", return_value=({"owned": True}, "")), \
             patch.object(inspector, "_verify_resource_release") as release, \
             patch.object(inspector.query_runner, "_run_validated",
                          side_effect=subprocess.TimeoutExpired("fixture", 1)):
            rc, _, reason = inspector._run_lake_lean(self.root, self.query())
            self.assertEqual(rc, 124)
            self.assertIn("child_quiescence_unknown", reason)
            self.assertIn("actual_child_returncode=UNKNOWN", reason)
            release.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows kill-on-close and controller-loss quarantine")
    def test_native_controller_loss_kills_job_and_leaves_admission_owned(self):
        import _winapi
        import sys
        import time
        pid_file = self.root / "owned-pids"
        child = (
            "import os,pathlib,subprocess,sys,time; "
            "c=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(20)']); "
            "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())+' '+str(c.pid));time.sleep(20)"
        )
        cmd = [sys.executable, "-I", "-S", "-X", "utf8", "-c", child, str(pid_file)]
        loader = (
            "import sys;from pathlib import Path;"
            f"sys.path[:0]={[str(Path(inspector.__file__).parent),str(Path(resources.__file__).parent)]!r};"
            "import lean_inspector as li;"
            f"li.full_build_guard_r12.stdin_command=lambda root:{cmd!r};"
            f"li._run_lake_lean(Path({str(self.root)!r}),{self.query()!r},timeout=10)"
        )
        with subprocess.Popen([sys.executable, "-I", "-S", "-X", "utf8", "-c", loader],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              **resources.hidden_process_options()) as controller:
            deadline = time.monotonic() + 5
            observed = []
            try:
                while time.monotonic() < deadline and controller.poll() is None:
                    if pid_file.exists() and len(pid_file.read_text().split()) == 2:
                        break
                    time.sleep(.01)
                for pid in pid_file.read_text().split():
                    observed.append(_winapi.OpenProcess(0x100000, False, int(pid)))
                self.assertEqual(len(observed), 2)
                controller.kill()
                controller.wait(5)
                for handle in observed:
                    self.assertEqual(_winapi.WaitForSingleObject(handle, 5000), 0)
                lock_path = self.root / "tools/coordinator/.lean_resource.lock"
                self.assertTrue(lock_path.is_file())
                self.assertIsNone(inspector._resource_lock.acquire(lock_path, "VERIFY:test-second-owner"))
            finally:
                if controller.poll() is None:
                    controller.kill()
                for handle in observed:
                    _winapi.CloseHandle(handle)
