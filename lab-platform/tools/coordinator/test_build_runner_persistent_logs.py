"""Detached runner diagnostics regressions; mocks never invoke Lean or Lake."""
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import build_runner


class PersistentBuildLogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fpg_runner_logs_")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "repo"
        self.root.mkdir()
        self.exit_path = self.root / ".coord/build_exit/B-test.rc"
        self.cwd = patch.object(build_runner.Path, "cwd", return_value=self.root)
        self.cwd.start()
        self.addCleanup(self.cwd.stop)













    def test_owned_finish_outputs_binds_real_private_files(self):
        """Real file durability only; no child process or qualification."""
        from contextlib import ExitStack
        import hashlib
        runner = build_runner
        self.exit_path.parent.mkdir(parents=True, exist_ok=True)
        paths = {name: self.exit_path.with_suffix("." + name)
                 for name in ("stdout", "stderr")}
        stdin_path = self.exit_path.with_suffix(".stdin")
        stdin_path.write_bytes(b"")
        expected = {"stdout": b"UNIT_SYNTHETIC_ONLY stdout\n",
                    "stderr": b"UNIT_SYNTHETIC_ONLY diagnostic\n"}
        record = {"UNIT_SYNTHETIC_ONLY": True, "runtime_qualified": False, "errors": []}
        with ExitStack() as stack:
            stdin = stack.enter_context(stdin_path.open("rb"))
            stdout = stack.enter_context(paths["stdout"].open("xb"))
            stderr = stack.enter_context(paths["stderr"].open("xb"))
            stdout.write(expected["stdout"])
            stderr.write(expected["stderr"])
            self.assertTrue(runner._owned_lean_finish_outputs(
                self.root, paths, record, 0, stdin, stdout, stderr))
            self.assertTrue(all(stream.closed for stream in (stdin, stdout, stderr)))
        self.assertEqual(record["errors"], [])
        self.assertIs(record["runtime_qualified"], False)
        for name, raw in expected.items():
            with self.subTest(stream=name):
                self.assertEqual(paths[name].read_bytes(), raw)
                self.assertEqual(record[name], {
                    "path": paths[name].relative_to(self.root).as_posix(),
                    "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})

    def test_owned_metadata_preserves_given_compiler_returncode(self):
        """Real metadata writer given exit/resource premises; no native run."""
        runner = build_runner
        self.exit_path.parent.mkdir(parents=True, exist_ok=True)
        for actual in (0, 7):
            with self.subTest(actual=actual):
                metadata = self.exit_path.with_name("B-code" + str(actual) + ".metadata.json")
                record = {"schema": runner.OWNED_LEAN_CURRENT_METADATA_SCHEMA,
                          "UNIT_SYNTHETIC_ONLY": True, "runtime_qualified": False,
                          "errors": [], "resource_quiescence_qualified": True}
                sink = []
                rc = runner._owned_lean_store_metadata(
                    self.root, {"metadata": metadata}, record, actual, None, None, sink)
                self.assertEqual(rc, actual)
                self.assertEqual(record["returncode"], actual)
                self.assertIs(record["runtime_qualified"], False)
                self.assertEqual(sink, [])
                self.assertEqual(metadata.read_bytes(), runner._owned_lean_metadata_bytes(record))

    def test_owned_metadata_save_failure_keeps_nonzero_and_refuses_zero(self):
        """Only metadata-save failure is injected; absent evidence cannot pass."""
        runner = build_runner
        self.exit_path.parent.mkdir(parents=True, exist_ok=True)
        for actual, expected in ((7, 7), (0, 2)):
            with self.subTest(actual=actual):
                metadata = self.exit_path.with_name("B-save-failed" + str(actual) + ".metadata.json")
                record = {"schema": runner.OWNED_LEAN_CURRENT_METADATA_SCHEMA,
                          "UNIT_SYNTHETIC_ONLY": True, "runtime_qualified": False,
                          "errors": [], "resource_quiescence_qualified": True}
                sink, diagnostic = [], io.StringIO()
                self.assertFalse(metadata.exists())
                with redirect_stderr(diagnostic), patch.object(
                    runner, "_owned_lean_save",
                    side_effect=OSError("UNIT_SYNTHETIC_ONLY_METADATA_SAVE_FAILURE")) as save:
                    rc = runner._owned_lean_store_metadata(
                        self.root, {"metadata": metadata}, record, actual, None, None, sink)
                save.assert_called_once()
                self.assertEqual(rc, expected)
                self.assertFalse(metadata.exists())
                self.assertEqual(sink, [])
                self.assertIs(record["runtime_qualified"], False)
                self.assertIn("OWNED_LEAN_METADATA_EXCEPTION", diagnostic.getvalue())
                self.assertIn("ENGINEERING_ERROR", diagnostic.getvalue())

    def test_owned_main_persists_reads_and_links_given_nonzero_exit(self):
        """Given body exit7; real pending readback/hard link, no compiler."""
        runner = build_runner
        self.exit_path.parent.mkdir(parents=True, exist_ok=True)
        self.assertFalse(self.exit_path.exists())
        original_read, original_link = runner._ordinary_lean_read, runner.os.link
        events = []
        def observe_read(*args, **kwargs):
            value = original_read(*args, **kwargs)
            events.append(("read", Path(args[1]).resolve(), value[0]))
            return value
        def observe_link(src, dst, *args, **kwargs):
            result = original_link(src, dst, *args, **kwargs)
            events.append(("link", Path(src).resolve(), Path(dst).resolve(),
                           runner.os.path.samefile(src, dst),
                           Path(src).read_bytes(), Path(dst).read_bytes()))
            return result
        with patch.object(runner, "_owned_lean_with_logs_body", return_value=7) as body, \
             patch.object(runner, "_ordinary_lean_read", side_effect=observe_read), \
             patch.object(runner.os, "link", side_effect=observe_link):
            rc = runner._owned_lean_main(
                ["UNIT_SYNTHETIC_ONLY_NO_COMMAND_EXECUTION"], {}, self.root,
                self.exit_path, {"UNIT_SYNTHETIC_ONLY": True, "runtime_qualified": False})
        body.assert_called_once()
        self.assertEqual(rc, 7)
        links = [(i, x) for i, x in enumerate(events) if x[0] == "link"]
        self.assertEqual(len(links), 1)
        position, linked = links[0]
        self.assertEqual(linked[2], self.exit_path.resolve())
        self.assertTrue(linked[3])
        self.assertEqual(linked[4], linked[5])
        reads = [x for x in events[:position] if x[0] == "read" and x[1] == linked[1]]
        self.assertTrue(reads)
        self.assertEqual(reads[-1][2], linked[4])
        self.assertEqual(self.exit_path.read_bytes(), b"7")

    def invoke(self, command=None, exit_path=None, origin="MAIN_CANONICAL_BUILDER"):
        selected = ["lake", "build", "FinitePGroups.TestLeaf"] if command is None else command
        return build_runner.main([str(exit_path or self.exit_path), json.dumps(selected),
            origin, build_runner.OWNED_LEAN_MODE, json.dumps({"UNIT_SYNTHETIC_ONLY": True})])

    def _shared_given_launch_inputs(self):
        """Synthetic prerequisites; actual record construction and private paths."""
        from types import SimpleNamespace
        import hashlib
        self.exit_path.parent.mkdir(parents=True, exist_ok=True)
        paths = {k: self.exit_path.with_name(self.exit_path.name + "." + suffix)
                 for k, suffix in (("stdout", "stdout"), ("stderr", "stderr"),
                     ("metadata", "metadata.json"), ("launch", "ordinary.launch.json"),
                     ("wait", "ordinary.wait.json"))}
        sidecars = {k: self.exit_path.with_name(self.exit_path.name + "." + k + ".json")
                    for k in ("job_offer", "main_job_held", "launch_offer",
                              "main_ack", "go_intent", "go_return")}
        protocol = SimpleNamespace(digest=lambda v: hashlib.sha256(
            json.dumps(v, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")).hexdigest())
        command = ["UNIT_SYNTHETIC_ONLY_NO_EXECUTION"]
        job, before = {"UNIT_SYNTHETIC_ONLY": True}, []
        supervisor, chain, record = build_runner._owned_lean_make_record(
            command, command, self.root, self.exit_path, job, paths, before, False,
            None, None, None, None, None, None, protocol)
        record["UNIT_SYNTHETIC_ONLY"] = True
        return SimpleNamespace(paths=paths, sidecars=sidecars, protocol=protocol,
            command=command, env={"LEAN_NUM_THREADS": "1"}, job=job, inputs=before,
            supervisor=supervisor, chain=chain, record=record, monitor=SimpleNamespace(reason=None))

    def test_owned_launch_records_running_only_after_go_return(self):
        """Given peer/identity premises; actual sidecars and producer ordering."""
        from contextlib import ExitStack, contextmanager
        from types import SimpleNamespace
        import hashlib
        c = self._shared_given_launch_inputs()
        r, p, s = c.record, c.paths, c.sidecars
        events, identity = [], {"pid": 600001, "UNIT_SYNTHETIC_ONLY": True}
        offer, go = {"UNIT_SYNTHETIC_ONLY": True}, {"UNIT_SYNTHETIC_ONLY": True}
        ack = {"ack": {"UNIT_SYNTHETIC_ONLY": True,
                      "authority": {"original_lock": {"UNIT_SYNTHETIC_ONLY": True}}}}
        def launch(*_):
            self.assertEqual([call.args[1] for call in saves.call_args_list],
                             [s["job_offer"], s["main_job_held"]])
            self.assertEqual(r["state"], "START_OUTCOME_UNCONFIRMED")
            return identity
        def offer_launch(_backend, **kwargs):
            self.assertEqual(saves.call_args_list[-1].args[1], p["launch"])
            self.assertEqual(kwargs["launch_reference"], r["launch"])
            return offer
        def await_ack(_backend, verify, **_):
            ack["reference"] = build_runner._owned_lean_save(self.root, s["main_ack"], ack["ack"])
            verify(ack, offer)
            return ack
        @contextmanager
        def given_guard(*_, **__):
            events.append("guard_enter")
            try: yield
            finally: events.append("guard_exit")
        def resume(_backend, _verify, intent, returned):
            self.assertEqual(events, ["guard_enter"])
            self.assertEqual(r["state"], "START_OUTCOME_UNCONFIRMED")
            self.assertEqual(c.chain["main_ack"], ack["reference"])
            intent(ack, identity); returned(go)
            events.append("resume_return")
            return go
        def post_go(*_):
            self.assertEqual(r["state"], "RUNNING")
            self.assertEqual(events, ["guard_enter", "resume_return"])
            events.append("post_go")
        backend = SimpleNamespace(launch_production_suspended=launch)
        channel = SimpleNamespace(nonce="f" * 64,
            offer_job=lambda _: {"UNIT_SYNTHETIC_ONLY": "JOB_OFFER"},
            await_job_held=lambda _, **kw: {"UNIT_SYNTHETIC_ONLY": "JOB_HELD"},
            offer_launch=offer_launch, await_ack=await_ack, resume=resume)
        with ExitStack() as held, \
                patch.object(build_runner, "_owned_lean_save", wraps=build_runner._owned_lean_save) as saves, \
                patch.object(build_runner, "_owned_lean_native_identity", return_value=None) as native, \
                patch.object(build_runner.build_authority, "_owned_lean_verify_ack", return_value=None) as authority, \
                patch.object(build_runner.input_guards, "_owned_lean_input_guard", side_effect=given_guard) as guard, \
                patch.object(build_runner.cold_custody, "runner_post_go", side_effect=post_go):
            build_runner._owned_lean_launch_and_go(
                self.root, c.job, c.env, c.command, c.inputs, p, s, c.supervisor,
                r, c.chain, backend, channel, c.monitor, held, c.protocol)
            native.assert_called_once_with(identity, c.supervisor, c.command[0],
                r["child_start_observed_before_utc"], r["child_start_observed_after_utc"])
            authority.assert_called_once_with(self.root, c.job, ack, offer)
            guard.assert_called_once_with(self.root, c.inputs, lock_receipt=ack["ack"]["authority"]["original_lock"])
            self.assertEqual(events, ["guard_enter", "resume_return", "post_go"])
        self.assertEqual(events, ["guard_enter", "resume_return", "post_go", "guard_exit"])
        self.assertEqual((r["child_pid"], r["child_creation_identity"]), (identity["pid"], identity))
        self.assertTrue(all(r[k] is None for k in ("child_returncode", "original_wait")))
        self.assertFalse(r["runtime_qualified"] or r["resource_quiescence_qualified"])
        self.assertIsNone(c.chain["native_wait"])
        self.assertFalse(p["wait"].exists() or p["metadata"].exists())
        pairs = [(p["launch"], r["launch"])] + [(s[k], c.chain[k]) for k in (
            "job_offer", "main_job_held", "launch_offer", "main_ack", "go_intent", "go_return")]
        for path, ref in pairs:
            self.assertEqual(ref["path"], path.relative_to(self.root).as_posix())
            raw = path.read_bytes()
            self.assertEqual((ref["bytes"], ref["sha256"]), (len(raw), hashlib.sha256(raw).hexdigest()))

    def test_owned_launch_failure_does_not_invent_child_or_wait(self):
        """Launch-boundary failure only; no native or cleanup-chain credit."""
        from contextlib import ExitStack
        from types import SimpleNamespace
        import hashlib
        c = self._shared_given_launch_inputs()
        r, p, s, later = c.record, c.paths, c.sidecars, []
        def forbidden(*_, **__):
            later.append("unexpected")
            raise AssertionError("post-launch callback reached")
        def fail_launch(*_):
            self.assertEqual([call.args[1] for call in saves.call_args_list],
                             [s["job_offer"], s["main_job_held"]])
            self.assertEqual(r["state"], "START_OUTCOME_UNCONFIRMED")
            raise FileNotFoundError("UNIT_SYNTHETIC_ONLY_LAUNCH_FAILURE")
        backend = SimpleNamespace(launch_production_suspended=fail_launch)
        channel = SimpleNamespace(nonce="f" * 64,
            offer_job=lambda _: {"UNIT_SYNTHETIC_ONLY": "JOB_OFFER"},
            await_job_held=lambda _, **kw: {"UNIT_SYNTHETIC_ONLY": "JOB_HELD"},
            offer_launch=forbidden, await_ack=forbidden, resume=forbidden)
        with ExitStack() as held, \
                patch.object(build_runner, "_owned_lean_save", wraps=build_runner._owned_lean_save) as saves, \
                patch.object(build_runner, "_owned_lean_native_identity", side_effect=forbidden) as native, \
                patch.object(build_runner.build_authority, "_owned_lean_verify_ack", side_effect=forbidden) as authority, \
                patch.object(build_runner.input_guards, "_owned_lean_input_guard", side_effect=forbidden) as guard, \
                patch.object(build_runner.cold_custody, "runner_post_go", side_effect=forbidden) as post:
            with self.assertRaisesRegex(FileNotFoundError, "UNIT_SYNTHETIC_ONLY_LAUNCH_FAILURE"):
                build_runner._owned_lean_launch_and_go(
                    self.root, c.job, c.env, c.command, c.inputs, p, s, c.supervisor,
                    r, c.chain, backend, channel, c.monitor, held, c.protocol)
            for check in (native, authority, guard, post): check.assert_not_called()
        self.assertEqual(later, [])
        self.assertEqual(r["state"], "START_OUTCOME_UNCONFIRMED")
        self.assertTrue(all(r[k] is None for k in (
            "child_pid", "child_creation_identity", "child_returncode", "original_wait", "launch")))
        self.assertTrue(all(c.chain[k] is None for k in (
            "launch_offer", "main_ack", "go_intent", "go_return", "native_wait")))
        self.assertFalse(r["runtime_qualified"])
        self.assertFalse(any(path.exists() for path in p.values()))
        for key in ("job_offer", "main_job_held"):
            ref, path = c.chain[key], s[key]
            self.assertEqual(ref["path"], path.relative_to(self.root).as_posix())
            raw = path.read_bytes()
            self.assertEqual((ref["bytes"], ref["sha256"]), (len(raw), hashlib.sha256(raw).hexdigest()))

    def test_exit_path_outside_repository_is_rejected_without_execution(self):
        outside = self.base / "outside.rc"
        with patch.object(build_runner, "_canonical_exit_path",
                          wraps=build_runner._canonical_exit_path) as checked, \
                patch.object(build_runner, "_ordinary_lean_job_input") as job, \
                patch.object(build_runner, "_owned_lean_main") as body:
            self.assertEqual(self.invoke(exit_path=outside), 2)
        checked.assert_called_once_with(outside, self.root)
        job.assert_not_called(); body.assert_not_called()
        self.assertFalse(outside.exists())

    def test_owned_sidecar_symlink_cannot_truncate_outside_file(self):
        self.exit_path.parent.mkdir(parents=True)
        outside = self.base / "precious.txt"
        outside.write_text("preserve me", encoding="utf-8")
        path = self.exit_path.with_suffix(".stdout")
        try: path.symlink_to(outside)
        except OSError as exc: self.skipTest("Symlinks unavailable: " + str(exc))
        with self.assertRaises(OSError):
            build_runner._owned_lean_save(self.root, path, {"UNIT_SYNTHETIC_ONLY": True})
        self.assertEqual(outside.read_text(encoding="utf-8"), "preserve me")

    def test_symlinked_exit_directory_is_rejected(self):
        (self.root / ".coord").mkdir()
        outside = self.base / "outside"; outside.mkdir()
        try: self.exit_path.parent.symlink_to(outside, target_is_directory=True)
        except OSError as exc: self.skipTest("Symlinks unavailable: " + str(exc))
        with patch.object(build_runner, "_canonical_exit_path",
                          wraps=build_runner._canonical_exit_path) as checked, \
                patch.object(build_runner, "_ordinary_lean_job_input") as job, \
                patch.object(build_runner, "_owned_lean_main") as body:
            self.assertEqual(self.invoke(), 2)
        checked.assert_called_once_with(self.exit_path, self.root)
        job.assert_not_called(); body.assert_not_called()
        self.assertFalse((outside / "B-test.rc").exists())

    def test_command_and_origin_whitelist_remains_enforced(self):
        for command, origin in [(["python", "-c", "pass"], "MAIN_CANONICAL_BUILDER"),
                                (["lake", "env", "lean", "../Outside.lean"], "MAIN_CANONICAL_BUILDER"),
                                (["lake", "build", "FinitePGroups.TestLeaf"], "WORKER")]:
            with self.subTest(command=command, origin=origin), \
                    patch.object(build_runner, "_canonical_lake_command",
                                 wraps=build_runner._canonical_lake_command) as checked, \
                    patch.object(build_runner, "_canonical_exit_path") as path, \
                    patch.object(build_runner, "_owned_lean_main") as body:
                self.assertEqual(self.invoke(command=command, origin=origin), 2)
                if origin == "MAIN_CANONICAL_BUILDER": checked.assert_called_once_with(command)
                else: checked.assert_not_called()
                path.assert_not_called(); body.assert_not_called()
        self.assertFalse(self.exit_path.exists())

    def test_current_runner_refuses_legacy_replay_without_changing_existing_exit(self):
        self.exit_path.parent.mkdir(parents=True)
        self.exit_path.write_bytes(b"9")
        command = [build_runner.REPLAY_TAG, "KNOWN-ASSET"]
        self.assertIs(build_runner._canonical_lake_command(command), False)
        with patch.object(build_runner, "_canonical_lake_command",
                          wraps=build_runner._canonical_lake_command) as checked, \
                patch.object(build_runner, "_owned_lean_main") as body:
            self.assertEqual(self.invoke(command), 2)
        checked.assert_called_once_with(command); body.assert_not_called()
        self.assertEqual(self.exit_path.read_bytes(), b"9")

    def test_removed_four_argument_runner_mode_stays_closed(self):
        with patch.object(build_runner, "_canonical_lake_command") as checked, \
                patch.object(build_runner, "_owned_lean_main") as body:
            rc = build_runner.main([str(self.exit_path), json.dumps(["lake", "build"]),
                                    "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"])
        self.assertEqual(rc, 2)
        checked.assert_not_called(); body.assert_not_called()



if __name__ == "__main__":
    unittest.main()
