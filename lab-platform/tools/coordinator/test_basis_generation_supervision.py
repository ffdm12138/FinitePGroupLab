"""Focused recorder/validator faults; execution requires a separate Main grant.

Synthetic commands use one retained fake Popen object. Only the final method
starts one harmless Python child through the real new recorder. No Lean/Lake,
database, source-tree census or environment qualification is performed.
"""
from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import basis_generation as generation
import interrupted_generation_recovery as native_helper

INPUT_SHA = "a" * 64


class CommandFixture:
    def __init__(self, case: unittest.TestCase, *, code=0, waits=None, fault=None, retained=False):
        parent = Path(os.environ["FPG_BASIS_SUPERVISION_FIXTURE_ROOT"]).resolve()
        if not parent.is_dir():
            raise RuntimeError("Exact isolated fixture root must already exist")
        if retained:
            self.temp = None
            self.root = parent / "real-command"
            self.root.mkdir(exist_ok=False)
        else:
            self.temp = tempfile.TemporaryDirectory(prefix="command-", dir=parent)
            case.addCleanup(self.temp.cleanup)
            self.root = Path(self.temp.name).resolve()
        helper = self.root / generation.COMMAND_IDENTITY_HELPER
        helper.parent.mkdir(parents=True)
        helper.write_bytes(Path(native_helper.__file__).read_bytes())
        self.log_path = self.root / "inspection.log"
        self.spec = {"role": "inspection", "argv": [str(Path(sys.executable).resolve()),
                     "-I", "-B", "-c", "pass"], "path": self.log_path}
        self.env = dict(os.environ)
        self.env["LEAN_NUM_THREADS"] = "1"
        self.code = code
        self.waits = list(waits if waits is not None else [code])
        self.fault = fault
        self.events = []
        self.calls = 0
        self.clock_calls = 0
        self.now = datetime(2026, 11, 15, 12, tzinfo=timezone.utc)
        self.child = None
        self.popen_calls = 0
        self.wait_durable = False
        self.persist_calls = 0
        self.fsync_calls = 0
        self.original_open = Path.open
        self.original_binding = generation.fresh._binding
        self.original_persist = generation._command_persist_wait
        self.original_fsync = os.fsync

    def clock(self):
        self.clock_calls += 1
        self.now += timedelta(milliseconds=1)
        if self.fault == "post_start_clock" and self.clock_calls == 2:
            raise RuntimeError("post-Popen clock failed")
        if self.fault == "post_wait_clock" and self.clock_calls == 3:
            assert self.wait_durable
            raise RuntimeError("post-wait clock failed")
        return self.now.isoformat()

    def identity(self, child):
        assert child is self.child
        if self.fault == "native_keyboard_interrupt":
            raise KeyboardInterrupt("identity collection interrupted")
        return {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
                "pid": child._pid, "creation_filetime_100ns": child.creation,
                "image_path": self.spec["argv"][0],
                "observed_at_utc": (self.now + timedelta(microseconds=1)).isoformat(),
                "basis": "ORIGINAL_POPEN_HANDLE"}

    def popen(self, argv, **kwargs):
        assert argv == self.spec["argv"] and kwargs["cwd"] == str(self.root)
        assert kwargs["env"]["LEAN_NUM_THREADS"] == "1"
        assert kwargs["shell"] is False
        self.popen_calls += 1
        assert self.popen_calls == 1
        fixture = self

        class Child:
            _pid = os.getpid() + 1000
            creation = generation._command_filetime(fixture.now + timedelta(microseconds=500))
            wait_calls = 0

            @property
            def pid(self):
                if fixture.fault == "pid_observation":
                    raise RuntimeError("pid observation failed after Popen")
                return self._pid

            def wait(self, timeout):
                assert timeout == 10
                assert not kwargs["stdout"].closed
                self.wait_calls += 1
                fixture.events.append(("wait", self.wait_calls))
                value = fixture.waits.pop(0) if fixture.waits else fixture.code
                if isinstance(value, BaseException):
                    raise value
                return value

        self.child = Child()
        kwargs["stdout"].write(b"synthetic recorder fixture output\n")
        return self.child

    def log_open(self, path, *args, **kwargs):
        stream = self.original_open(path, *args, **kwargs)
        if Path(path).resolve() != self.log_path or not args or args[0] != "xb":
            return stream
        fixture = self

        class Log:
            def __getattr__(self, name):
                return getattr(stream, name)

            def write(self, raw):
                if raw.startswith(generation.LOG_FOOTER.encode()):
                    assert fixture.wait_durable
                    fixture.events.append(("footer",))
                    if fixture.fault == "footer":
                        raise OSError("footer failed")
                return stream.write(raw)

            def flush(self):
                if fixture.child is not None:
                    assert fixture.wait_durable
                    fixture.events.append(("flush",))
                    if fixture.fault == "flush":
                        raise OSError("flush failed")
                return stream.flush()

            def close(self):
                if fixture.child is not None:
                    assert fixture.wait_durable
                fixture.events.append(("close",))
                stream.close()
                if fixture.fault == "close":
                    raise OSError("close failed after underlying close")

        return Log()

    def persist(self, path, payload, ownership):
        self.persist_calls += 1
        self.events.append(("persist", self.persist_calls))
        self.original_persist(path, payload, ownership)
        self.wait_durable = True
        self.events.append(("durable",))

    def fsync(self, fd):
        self.fsync_calls += 1
        if self.fault == "first_wait_fsync" and self.fsync_calls == 1:
            raise OSError("complete write, first fsync interrupted")
        return self.original_fsync(fd)

    def binding(self, root, path, **kwargs):
        if self.fault == "raw_binding" and Path(path).resolve() == self.log_path:
            assert self.wait_durable
            raise OSError("raw log binding failed")
        return self.original_binding(root, path, **kwargs)

    def after(self):
        assert self.wait_durable
        self.events.append(("after",))
        if self.fault == "after":
            raise KeyboardInterrupt("post-wait input observation interrupted")
        return INPUT_SHA

    def run(self, *, diagnostic_failure=False, metadata_failure=False):
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(generation.subprocess, "Popen", self.popen))
            stack.enter_context(mock.patch.object(generation, "_utc", self.clock))
            stack.enter_context(mock.patch.object(native_helper, "native_process_identity", self.identity))
            def open_proxy(path, *args, **kwargs):
                return self.log_open(path, *args, **kwargs)
            stack.enter_context(mock.patch.object(Path, "open", open_proxy))
            stack.enter_context(mock.patch.object(generation, "_command_persist_wait", self.persist))
            stack.enter_context(mock.patch.object(generation.fresh, "_binding", self.binding))
            stack.enter_context(mock.patch.object(generation.os, "fsync", self.fsync))
            if diagnostic_failure:
                stack.enter_context(mock.patch.object(generation, "_error",
                                    side_effect=KeyboardInterrupt("diagnostic formatting failed")))
            if metadata_failure:
                stack.enter_context(mock.patch.object(generation, "_write_json_exclusive",
                                    side_effect=OSError("metadata write failed")))
            result = generation.record_command(self.root, self.spec, self.env, INPUT_SHA, self.after)
        assert self.popen_calls == 1 and self.wait_durable
        return result

    def wait_value(self):
        return json.loads(self.log_path.with_suffix(".wait.json").read_bytes())

    def metadata(self):
        return json.loads(self.log_path.with_suffix(".process.json").read_bytes())

    def rebind(self, result, meta, wait):
        wait_path = self.log_path.with_suffix(".wait.json")
        meta_path = self.log_path.with_suffix(".process.json")
        wait_path.write_text(json.dumps(wait, sort_keys=True), encoding="utf-8")
        meta["original_wait"] = self.original_binding(self.root, wait_path, nonempty=True)
        meta_path.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        reference = copy.deepcopy(result["reference"])
        reference["metadata"] = self.original_binding(self.root, meta_path, nonempty=True)
        return reference


class BasisGenerationSupervisionTests(unittest.TestCase):
    def assert_native_truth(self, f, result, expected):
        self.assertEqual(f.wait_value()["actual_child_exit_code"], expected)
        self.assertEqual(result["record"]["actual_child_exit_code"], expected)
        self.assertEqual(result["record"]["returncode_kind"], "ACTUAL_CHILD_EXIT")
        self.assertEqual(f.popen_calls, 1)
        durable = next(i for i, e in enumerate(f.events) if e[0] == "durable")
        for i, event in enumerate(f.events):
            if event[0] in {"footer", "close", "after"}:
                self.assertGreater(i, durable)

    def test_post_wait_timestamp_preserves_zero_and_nonzero(self):
        for actual in (0, 9):
            with self.subTest(actual=actual):
                f = CommandFixture(self, code=actual, fault="post_wait_clock")
                result = f.run()
                self.assert_native_truth(f, result, actual)
                self.assertEqual(f.child.wait_calls, 1)
                self.assertEqual(result["adapter_exit_code"], 2 if actual == 0 else actual)
                self.assertIn("WAIT_TIMESTAMP", {x["stage"] for x in result["record"]["errors"]})

    def test_post_popen_exception_and_keyboardinterrupt_keep_handle(self):
        for fault in ("post_start_clock", "pid_observation", "native_keyboard_interrupt"):
            with self.subTest(fault=fault):
                f = CommandFixture(self, code=7, fault=fault)
                result = f.run()
                self.assert_native_truth(f, result, 7)
                self.assertEqual(f.child.wait_calls, 1)
                self.assertEqual(result["adapter_exit_code"], 7)
                self.assertTrue(result["record"]["errors"])

    def test_unknown_waits_and_broken_diagnostics_never_release_early(self):
        waits = [subprocess.TimeoutExpired(["fixture"], 10), None,
                 KeyboardInterrupt("wait interrupted"), RuntimeError("wait failure"), 5]
        f = CommandFixture(self, code=5, waits=waits)
        result = f.run(diagnostic_failure=True)
        self.assert_native_truth(f, result, 5)
        self.assertEqual(f.child.wait_calls, 5)
        self.assertEqual(result["record"]["wait_timeout_count"], 1)
        self.assertEqual(result["adapter_exit_code"], 5)
        self.assertTrue(result["record"]["errors"])
        self.assertEqual([x[0] for x in f.events[:5]], ["wait"] * 5)

    def test_durability_and_postprocessing_faults_preserve_integer(self):
        f = CommandFixture(self, code=0, fault="first_wait_fsync")
        result = f.run()
        self.assert_native_truth(f, result, 0)
        self.assertEqual(f.child.wait_calls, 1)
        self.assertGreaterEqual(f.persist_calls, 2)
        self.assertEqual(result["adapter_exit_code"], 2)
        for fault in ("footer", "flush", "close", "after", "raw_binding", "metadata"):
            with self.subTest(fault=fault):
                f = CommandFixture(self, code=11, fault=fault)
                result = f.run(metadata_failure=fault == "metadata")
                self.assert_native_truth(f, result, 11)
                self.assertEqual(result["adapter_exit_code"], 11)
                if fault in {"raw_binding", "metadata"}:
                    self.assertIsNone(result["reference"])
        f = CommandFixture(self)
        short = f.root / "short.wait.json"
        original_open = Path.open
        payload = b'{"complete":1}\n'
        class ShortWrite:
            def __init__(self, stream): self.stream = stream
            def __enter__(self): return self
            def __exit__(self, *args): return self.stream.__exit__(*args)
            def write(self, data): return self.stream.write(data[:3])
            def __getattr__(self, name): return getattr(self.stream, name)
        def short_open(path, *args, **kwargs):
            stream = original_open(path, *args, **kwargs)
            return ShortWrite(stream) if Path(path) == short and args and args[0] == "xb" else stream
        with mock.patch.object(Path, "open", short_open):
            with self.assertRaisesRegex(generation.BasisError, "COMMAND_WAIT_SHORT_WRITE"):
                generation._command_persist_wait(short, payload, {"created": False})
        self.assertEqual(short.read_bytes(), payload[:3])
        partial = f.root / "partial.wait.json"
        partial.write_bytes(b'{"partial":')
        with self.assertRaisesRegex(generation.BasisError, "COMMAND_WAIT_EXISTING_BYTES"):
            generation._command_persist_wait(partial, b'{"complete":1}\n', {"created": True})
        self.assertEqual(partial.read_bytes(), b'{"partial":')
        foreign = f.root / "foreign.wait.json"
        foreign.write_bytes(b'{"complete":1}\n')
        with self.assertRaisesRegex(generation.BasisError, "COMMAND_WAIT_FOREIGN_FILE"):
            generation._command_persist_wait(foreign, b'{"complete":1}\n', {"created": False})
        self.assertEqual(foreign.read_bytes(), b'{"complete":1}\n')

    def test_rehashed_identity_and_wait_semantic_tampering_is_rejected(self):
        mutations = [
            ("pid", lambda m, w: m["child_creation_identity"].update(pid=m["child_pid"] + 1), "COMMAND_NATIVE_IDENTITY"),
            ("bool_pid", lambda m, w: m["child_creation_identity"].update(pid=True), "COMMAND_NATIVE_IDENTITY"),
            ("bool_ticks", lambda m, w: m["child_creation_identity"].update(creation_filetime_100ns=True), "COMMAND_NATIVE_IDENTITY"),
            ("image", lambda m, w: m["child_creation_identity"].update(image_path=str(Path(m["argv"][0]).with_name("other.exe"))), "COMMAND_NATIVE_IMAGE"),
            ("creation_window", lambda m, w: m["child_creation_identity"].update(creation_filetime_100ns=1), "COMMAND_NATIVE_TIME_ORDER"),
            ("basis", lambda m, w: m["child_creation_identity"].update(basis="REOPENED_PID"), "COMMAND_NATIVE_IDENTITY"),
            ("role", lambda m, w: m.update(role="replay:Foreign"), "COMMAND_ACTUAL_OUTCOME_OR_INPUT"),
            ("argv", lambda m, w: m.update(argv=m["argv"] + ["foreign"]), "COMMAND_ACTUAL_OUTCOME_OR_INPUT"),
            ("cwd", lambda m, w: m.update(cwd=m["cwd"] + "-foreign"), "COMMAND_ACTUAL_OUTCOME_OR_INPUT"),
            ("wait_pid", lambda m, w: w.update(child_pid=w["child_pid"] + 1), "COMMAND_WAIT_OUTCOME_OR_IDENTITY"),
            ("wait_outcome", lambda m, w: w.update(actual_child_exit_code=3), "COMMAND_WAIT_OUTCOME_OR_IDENTITY"),
            ("wait_subject", lambda m, w: w.update(command_sha256="f" * 64), "COMMAND_WAIT_OUTCOME_OR_IDENTITY"),
        ]
        for label, mutate, error in mutations:
            with self.subTest(attack=label):
                f = CommandFixture(self)
                result = f.run()
                self.assertEqual(result["adapter_exit_code"], 0)
                generation.validate_command(f.root, f.spec, result["reference"], INPUT_SHA)
                meta, wait = f.metadata(), f.wait_value()
                mutate(meta, wait)
                reference = f.rebind(result, meta, wait)
                self.assertEqual(reference["metadata"],
                    generation.fresh._binding(f.root, f.log_path.with_suffix(".process.json"), nonempty=True))
                with self.assertRaisesRegex(generation.BasisError, error):
                    generation.validate_command(f.root, f.spec, reference, INPUT_SHA)
        first, second = CommandFixture(self), CommandFixture(self)
        a, b = first.run(), second.run()
        reference = first.rebind(a, first.metadata(), second.wait_value())
        with self.assertRaisesRegex(generation.BasisError, "COMMAND_WAIT_OUTCOME_OR_IDENTITY"):
            generation.validate_command(first.root, first.spec, reference, INPUT_SHA)

    def test_current_execution_cannot_downgrade_to_legacy_v1(self):
        f = CommandFixture(self)
        result = f.run()
        generation.validate_command(f.root, f.spec, result["reference"], INPUT_SHA)
        meta = f.metadata()
        meta["schema"] = generation.LEGACY_COMMAND_SCHEMA
        reference = f.rebind(result, meta, f.wait_value())
        with self.assertRaisesRegex(generation.BasisError, "COMMAND_SCHEMA_CURRENT_V2_REQUIRED"):
            generation.validate_command(f.root, f.spec, reference, INPUT_SHA)
        for name in ("command_subject", "command_sha256", "child_creation_identity",
                     "native_identity_helper", "original_wait", "native_identity_scope", "wait_timeout_count"):
            meta.pop(name)
        reference = f.rebind(result, meta, f.wait_value())
        # rebind adds original_wait solely to bind the tampered bytes; remove it
        # again to make a genuine legacy field shape, then update outer metadata.
        meta.pop("original_wait")
        path = f.log_path.with_suffix(".process.json")
        path.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        reference["metadata"] = generation.fresh._binding(f.root, path, nonempty=True)
        before = path.read_bytes()
        self.assertEqual(generation.fresh._json_file(path)["schema"], "BASIS_GENERATION_COMMAND_V1")
        with self.assertRaisesRegex(generation.BasisError, "COMMAND_V2_FIELDS"):
            generation.validate_command(f.root, f.spec, reference, INPUT_SHA)
        self.assertEqual(path.read_bytes(), before)

    def test_one_real_harmless_child_recorder_and_validator_roundtrip(self):
        self.assertEqual(os.name, "nt")
        f = CommandFixture(self, retained=True)
        # Preserve this one real fixture and its three raw receipts for review.
        # This sole real process is the recorder integration test, not Lean/Lake.
        # Do not call the native helper as an independent paid-probe repeat.
        def actual_after():
            value = json.loads(f.log_path.with_suffix(".wait.json").read_bytes())
            self.assertEqual(value["actual_child_exit_code"], 0)
            return INPUT_SHA
        result = generation.record_command(f.root, f.spec, f.env, INPUT_SHA, actual_after)
        self.assertEqual(result["adapter_exit_code"], 0)
        self.assertEqual(result["record"]["actual_child_exit_code"], 0)
        self.assertEqual(result["record"]["errors"], [])
        generation.validate_command(f.root, f.spec, result["reference"], INPUT_SHA)
        identity = result["record"]["child_creation_identity"]
        self.assertEqual(identity["basis"], "ORIGINAL_POPEN_HANDLE")
        self.assertEqual(identity["status"], "OBSERVED")
        self.assertEqual(identity["pid"], result["record"]["child_pid"])
        self.assertEqual(type(identity["creation_filetime_100ns"]), int)
        self.assertEqual(f.wait_value()["creation_filetime_100ns"], identity["creation_filetime_100ns"])
        print(json.dumps({"kind": "REAL_RECORDER_INTEGRATION_ONLY", "retained_fixture_root": str(f.root),
                          "native_identity": identity,
                          "actual_original_wait": f.wait_value(),
                          "metadata": result["reference"]["metadata"],
                          "not_Lean_or_environment_qualification": True}, ensure_ascii=False), flush=True)


TEST_METHODS = [
    "test_post_wait_timestamp_preserves_zero_and_nonzero",
    "test_post_popen_exception_and_keyboardinterrupt_keep_handle",
    "test_unknown_waits_and_broken_diagnostics_never_release_early",
    "test_durability_and_postprocessing_faults_preserve_integer",
    "test_rehashed_identity_and_wait_semantic_tampering_is_rejected",
    "test_current_execution_cannot_downgrade_to_legacy_v1",
    "test_one_real_harmless_child_recorder_and_validator_roundtrip",
]
