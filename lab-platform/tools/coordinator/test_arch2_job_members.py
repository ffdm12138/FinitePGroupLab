"""Finite MEMBER-only contract tests. SOURCE ONLY until a separate Main grant.

Every process/job API is replaced by FakeOwner. The only real effects of these
tests are fixture file IO below ARCH2_JOB_MEMBER_TEST_ROOT. No native process,
job, SQLite, resource-lock, production source or old paid suite is executed.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import arch2_job_members as members


def ref(path):
    raw = Path(path).read_bytes()
    return {"path": str(Path(path).absolute()), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def raw_query(job, active, total, *, flags=0):
    now = members.utc()
    return {"schema": members.QUERY_SCHEMA, "basis": "ORIGINAL_CREATEJOB_HANDLE",
        "job_handle": job, "pointer_bytes": 8, "accounting_class": 1,
        "accounting_returned_bytes": 48,
        "accounting_hex": struct.pack("<qqqqIIII", 0, 0, 0, 0, 0, total, active, 0).hex(),
        "limits_class": 2, "limits_returned_bytes": 64,
        "limits_hex": struct.pack("<qqI4xQQI4xQII", 0, 0, flags, 0, 0, 0, 0, 0, 5).hex(),
        "observed_before_utc": now, "observed_after_utc": now}


class FakeOwner:
    """Synthetic owner, deliberately not a Windows/Popen proof."""
    def __init__(self, fixture, *, exits=None, queries=None, launch_fault=None, drift=False):
        self.f = fixture
        self.events = []
        self.h = 0
        self.j = 65537
        self.pid = 37001
        self.exits = list(exits if exits is not None else [0])
        self.queries = list(queries if queries is not None else [0])
        self.launch_fault = launch_fault
        self.drift = drift
        self.entered = False
        self.created = None
        self.head_closed = False
        self.last_exit = None
        self.launch_count = 0

    def prepare(self, fd):
        self.events.append("prepare")
        return {"job_handle": self.j, "job_name": None, "job_handle_inherited": False,
            "attribute_keys": [members.JOB_LIST, members.HANDLE_LIST],
            "creation_flags": members.CREATION_FLAGS,
            "startup_flags": members.STARTF_USESTDHANDLES, "attribute_count": 2,
            "pointer_bytes": 8, "stdio_handle_list": [101, 102],
            "process_handle_basis": members.WAIT_BASIS}

    def launch(self, argv, cwd, environment):
        self.launch_count += 1
        self.events.append("create")
        self.entered = True
        assert (self.f.attempt / "CREATE_INTENT.json").is_file()
        if self.launch_fault == "before_handle":
            raise OSError("synthetic CreateProcessW failure before returned handle")
        self.h = 9001
        self.created = members.utc()
        if self.launch_fault == "after_handle":
            raise KeyboardInterrupt("synthetic exception after native output handles")

    def process_handle(self):
        return self.h

    def process_id(self):
        return self.pid

    def job_handle(self):
        return self.j

    def identity(self):
        self.events.append("identity")
        return {"basis": members.WAIT_BASIS, "pid": self.pid, "process_handle": self.h,
            "thread_id": 37002, "creation_filetime_100ns": members._filetime(self.created),
            "image_path": str(self.f.exe), "observed_at_utc": members.utc(),
            "is_process_in_this_job": True, "job_handle": self.j}

    def wait_once(self):
        self.events.append("wait")
        value = self.exits.pop(0) if self.exits else 0
        if isinstance(value, BaseException):
            raise value
        if type(value) is int:
            self.last_exit = value
        if self.drift and type(value) is int:
            self.f.exe.write_bytes(b"changed fixture executable")
        return value

    def query(self):
        self.events.append("query")
        if not self.entered or self.created is None:
            return raw_query(self.j, 0, 0)
        assert self.head_closed, "member completion query must follow durable head wait/close"
        value = self.queries.pop(0) if self.queries else 0
        if isinstance(value, BaseException):
            raise value
        return raw_query(self.j, value, 2)

    def close_heads(self):
        self.events.append("close_heads")
        actual = json.loads((self.f.attempt / "WAIT.json").read_bytes())
        assert actual["actual_exit_dword"] == self.last_exit
        self.head_closed = True
        old, self.h = self.h, 0
        return [{"role": "hThread", "handle": 9002, "entered": True, "returned": True},
                {"role": "hProcess", "handle": old, "entered": True, "returned": True}]

    def close_after_zero(self):
        self.events.append("close_job")
        value = json.loads((self.f.attempt / "MEMBERS.json").read_bytes())
        assert members.decode_query(value["query"])["accounting"]["ActiveProcesses"] == 0
        self.j = 0
        return []


class Fixture:
    def __init__(self):
        base = Path(os.environ["ARCH2_JOB_MEMBER_TEST_ROOT"]).absolute()
        assert base.is_dir()
        self.temp = tempfile.TemporaryDirectory(prefix="job-members-", dir=base)
        self.root = Path(self.temp.name)
        self.exe = self.root / "pinned-fixture.exe"
        self.exe.write_bytes(b"NOT A REAL EXECUTABLE; FAKE NATIVE OWNER ONLY\n")
        self.binding = {"build_id": "B-SYNTHETIC-JOB-MEMBERS", "content_key": "a" * 64,
            "inputs_sha256": "b" * 64, "executable": ref(self.exe),
            "implementation": ref(members.__file__)}
        self.spec = {"role": "synthetic:job-members", "argv": [str(self.exe), "--fixed"]}
        self.env = {"LEAN_NUM_THREADS": "1", "SYNTHETIC_MEMBER_CASE": "1"}
        self.attempt = self.root / ".coord/job_members" / self.binding["build_id"]

    def run(self, **kwargs):
        self.owner = FakeOwner(self, **kwargs)
        with patch.object(members, "_native_owner", return_value=self.owner), \
             patch.object(members, "_pause", return_value=None):
            self.output = members.record_job_members(self.root, self.spec, self.env, self.binding)
        self.subject = json.loads((self.attempt / "SUBJECT.json").read_bytes())
        return self.output

    def validate(self):
        return members.validate_job_member_record(self.root, self.output["reference"], self.subject)

    def rebind(self, role, mutate):
        result_path = self.attempt / "RESULT.json"
        result = json.loads(result_path.read_bytes())
        path = Path(result[role]["path"])
        value = json.loads(path.read_bytes())
        mutate(value)
        path.write_bytes(members._payload(value))
        result[role] = ref(path)
        result_path.write_bytes(members._payload(result))
        self.output["reference"] = ref(result_path)

    def close(self):
        self.temp.cleanup()  # Original synthetic fixture semantics, not outer evidence cleanup.


@contextmanager
def fixture():
    f = Fixture()
    try:
        yield f
    finally:
        f.close()


class JobMembersTests(unittest.TestCase):
    def test_prospective_member_zero_and_late_member_are_not_complete_domain(self):
        with fixture() as f:
            out = f.run(queries=[1, 0])
            checked = f.validate()
            self.assertEqual(out["result"]["member_query_count"], 2)
            self.assertEqual(checked["actual_exit_dword"], 0)
            self.assertEqual(checked["claims"], members.CLAIMS)
            self.assertFalse(checked["claims"]["resource_release_permitted"])
            self.assertGreater(len(checked["debts"]), 0)
            self.assertEqual(f.owner.launch_count, 1)
            self.assertLess(f.owner.events.index("close_heads"),
                            len(f.owner.events) - 1 - f.owner.events[::-1].index("query"))

    def test_nonzero_and_still_active_value_are_actual_native_dwords(self):
        for code in (1, 259, 0xFFFFFFFF):
            with self.subTest(code=code), fixture() as f:
                f.run(exits=[code])
                self.assertEqual(f.validate()["actual_exit_dword"], code)
                self.assertEqual(f.output["result"]["actual_exit_dword"], code)
                self.assertEqual(f.owner.launch_count, 1)

    def test_exception_after_native_output_retains_wait_and_member_owner(self):
        with fixture() as f:
            out = f.run(launch_fault="after_handle", exits=[7], queries=[1, 0])
            self.assertEqual(out["result"]["actual_exit_dword"], 7)
            self.assertIsNotNone(out["result"]["original_wait"])
            self.assertIsNotNone(out["result"]["members"])
            self.assertFalse(out["result"]["member_observation_qualified"])
            self.assertEqual(out["result"]["status"], "UNKNOWN_OR_UNQUALIFIED")
            self.assertEqual(f.owner.launch_count, 1)
            with self.assertRaises(members.MemberError):
                f.validate()

    def test_failure_before_native_handle_never_invents_zero(self):
        with fixture() as f:
            out = f.run(launch_fault="before_handle")
            self.assertIsNone(out["result"]["actual_exit_dword"])
            self.assertIsNone(out["result"]["original_wait"])
            self.assertNotIn("wait", f.owner.events)
            self.assertFalse(out["result"]["member_observation_qualified"])
            self.assertTrue((f.attempt / "CREATE_INTENT.json").is_file())

    def test_baseexception_wait_and_durability_failure_never_relaunch(self):
        with fixture() as f:
            original = members._persist
            failed = {"value": False}
            def once(path, raw, ownership):
                if Path(path).name == "WAIT.json" and not failed["value"]:
                    failed["value"] = True
                    raise OSError("synthetic durability fault before any write")
                return original(path, raw, ownership)
            with patch.object(members, "_persist", side_effect=once):
                out = f.run(exits=[KeyboardInterrupt("synthetic wait fault"), None, True, 3])
            self.assertEqual(out["result"]["actual_exit_dword"], 3)
            self.assertEqual(out["result"]["wait_timeout_count"], 1)
            self.assertEqual(f.owner.launch_count, 1)
            wait = json.loads((f.attempt / "WAIT.json").read_bytes())
            self.assertEqual(wait["actual_exit_dword"], 3)
            self.assertFalse(out["result"]["member_observation_qualified"])

        with fixture() as f:
            original = members._persist
            def reject_result(path, raw, ownership):
                if Path(path).name == "RESULT.json":
                    raise OSError("synthetic result durability failure after wait")
                return original(path, raw, ownership)
            with patch.object(members, "_persist", side_effect=reject_result):
                out = f.run(exits=[0])
            self.assertIsNone(out["reference"])
            self.assertEqual(out["result"]["actual_exit_dword"], 0)
            self.assertFalse(out["result"]["member_observation_qualified"])
            self.assertEqual(out["result"]["status"], "UNKNOWN_OR_UNQUALIFIED")
            self.assertEqual(json.loads((f.attempt / "WAIT.json").read_bytes())["actual_exit_dword"], 0)
            self.assertEqual(f.owner.launch_count, 1)

    def test_short_and_foreign_receipts_are_preserved_without_overwrite(self):
        with fixture() as f:
            p = f.root / "partial.json"
            original_open = Path.open
            class Short:
                def __init__(self, real):
                    self.real = real
                def fileno(self):
                    return self.real.fileno()
                def write(self, data):
                    return self.real.write(data[:2])
                def close(self):
                    return self.real.close()
            def opened(path, mode="r", *args, **kwargs):
                real = original_open(path, mode, *args, **kwargs)
                return Short(real) if path == p and mode == "x+b" else real
            ownership = {}
            with patch.object(Path, "open", opened), self.assertRaises(members.MemberError):
                members._persist(p, b"abcdef", ownership)
            self.assertEqual(p.read_bytes(), b"ab")
            with self.assertRaises(members.MemberError):
                members._persist(p, b"abcdef", ownership)
            self.assertEqual(p.read_bytes(), b"ab")
            foreign = f.root / "foreign.json"
            foreign.write_bytes(b"abcdef")
            with self.assertRaises(members.MemberError):
                members._persist(foreign, b"abcdef", {})
            self.assertEqual(foreign.read_bytes(), b"abcdef")

    def test_query_error_is_unknown_and_cannot_be_converted_to_empty(self):
        with fixture() as f:
            out = f.run(queries=[OSError("synthetic query denial"), 1, 0])
            self.assertEqual(out["result"]["actual_exit_dword"], 0)
            self.assertTrue(out["result"]["job_member_zero_observed"])
            self.assertFalse(out["result"]["member_observation_qualified"])
            self.assertGreater(out["result"]["diagnostics"]["count"], 0)
            self.assertEqual(f.owner.launch_count, 1)
            with self.assertRaises(members.MemberError):
                f.validate()

    def test_rebound_nonzero_or_boolean_accounting_is_rejected(self):
        for mode in ("active", "returned_length"):
            with self.subTest(mode=mode), fixture() as f:
                f.run()
                def mutate(value):
                    query = value["query"]
                    if mode == "active":
                        query["accounting_hex"] = struct.pack(
                            "<qqqqIIII", 0, 0, 0, 0, 0, 2, 1, 0).hex()
                    else:
                        query["accounting_returned_bytes"] = True
                f.rebind("members", mutate)
                with self.assertRaises(members.MemberError):
                    f.validate()

    def test_rebound_completion_claim_never_pays_complete_resource_debt(self):
        for value in (True, 0):
            with self.subTest(value=value), fixture() as f:
                f.run()
                path = f.attempt / "RESULT.json"
                result = json.loads(path.read_bytes())
                result["claims"]["complete_resource_domain_qualified"] = value
                path.write_bytes(members._payload(result))
                f.output["reference"] = ref(path)
                with self.assertRaises(members.MemberError):
                    f.validate()

    def test_rebound_identity_or_wait_bool_cannot_replace_original_handle(self):
        for mode in ("handle", "creation", "membership", "bool_exit"):
            with self.subTest(mode=mode), fixture() as f:
                f.run()
                def bad_launch(value):
                    identity = value["identity"]
                    if mode == "handle":
                        identity["process_handle"] += 1
                    elif mode == "creation":
                        identity["creation_filetime_100ns"] = 1
                    elif mode == "membership":
                        identity["is_process_in_this_job"] = False
                if mode == "bool_exit":
                    f.rebind("original_wait", lambda value: value.update(actual_exit_dword=True))
                else:
                    f.rebind("launch", bad_launch)
                with self.assertRaises(members.MemberError):
                    f.validate()

        with self.subTest(mode="subject_nested_bool_int"), fixture() as f:
            # Rebind the complete actual chain honestly; only external expected
            # subject retains integer 1. Python equality alone accepts True.
            f.exe.write_bytes(b"x")
            f.binding["executable"] = ref(f.exe)
            f.run()
            rebound = copy.deepcopy(f.subject)
            self.assertIs(type(rebound["binding"]["executable"]["bytes"]), int)
            self.assertEqual(rebound["binding"]["executable"]["bytes"], 1)
            rebound["binding"]["executable"]["bytes"] = True
            self.assertEqual(rebound, f.subject)
            self.assertNotEqual(members.canonical(rebound), members.canonical(f.subject))
            result_path = f.attempt / "RESULT.json"
            result = json.loads(result_path.read_bytes())
            subject_path = f.attempt / "SUBJECT.json"
            subject_path.write_bytes(members._payload(rebound))
            result["subject"] = ref(subject_path)
            changed_sha = members.digest(rebound)
            result["subject_sha256"] = changed_sha
            for role in ("ready", "create_intent", "launch", "original_wait", "members"):
                path = Path(result[role]["path"])
                value = json.loads(path.read_bytes())
                value["subject_sha256"] = changed_sha
                if role == "create_intent":
                    value["ready"] = result["ready"]
                path.write_bytes(members._payload(value))
                result[role] = ref(path)
            result_path.write_bytes(members._payload(result))
            f.output["reference"] = ref(result_path)
            with self.assertRaises(members.MemberError):
                f.validate()

    def test_current_executable_drift_preserves_observed_integer(self):
        with fixture() as f:
            out = f.run(exits=[9], drift=True)
            self.assertEqual(out["result"]["actual_exit_dword"], 9)
            self.assertFalse(out["result"]["inputs_current"])
            self.assertFalse(out["result"]["member_observation_qualified"])
            self.assertEqual(f.owner.launch_count, 1)
            self.assertEqual(json.loads((f.attempt / "WAIT.json").read_bytes())["actual_exit_dword"], 9)

    def test_existing_attempt_or_missing_wait_has_no_fallback(self):
        with fixture() as f:
            f.run()
            original_wait = (f.attempt / "WAIT.json").read_bytes()
            with patch.object(members, "_native_owner") as factory:
                with self.assertRaises(FileExistsError):
                    members.record_job_members(f.root, f.spec, f.env, f.binding)
                factory.assert_not_called()
            self.assertEqual((f.attempt / "WAIT.json").read_bytes(), original_wait)
            (f.attempt / "WAIT.json").unlink()  # Synthetic absent-evidence case only.
            with self.assertRaises(FileNotFoundError):
                f.validate()
            self.assertFalse(f.output["result"]["claims"]["complete_resource_domain_qualified"])
