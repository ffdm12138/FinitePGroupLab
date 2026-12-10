"""Isolated Main-killed recovery regressions; never live state or real processes."""
from __future__ import annotations
import build_resources
import build_recovery

from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/coordinator"))
import builds
import build_fingerprint
import build_resource_native


def process_inventory(runner_pid=424242):
    return {
        "schema": "MAIN_KILLED_PROCESS_INVENTORY_V1", "probe_pid": 900001,
        "processes": [
            {"ProcessId": os.getpid(), "ParentProcessId": 0, "Name": "python.exe",
             "ExecutablePath": r"C:\Python\python.exe", "CommandLine": "python fixture.py"},
            {"ProcessId": 900001, "ParentProcessId": os.getpid(), "Name": "powershell.exe",
             "ExecutablePath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "CommandLine": "powershell -NoProfile -NonInteractive -Command fixture"},
            {"ProcessId": 900002, "ParentProcessId": 0, "Name": "lean.exe",
             "ExecutablePath": r"C:\elan\bin\lean.exe",
             "CommandLine": r"C:\elan\bin\lean.EXE  --server"},
            {"ProcessId": 900003, "ParentProcessId": 900002, "Name": "lean.EXE",
             "ExecutablePath": r"C:\toolchain with space\bin\lean.EXE",
             "CommandLine": '"C:\\toolchain with space\\bin\\lean.EXE" --server'},
        ],
    }


class MainKilledBuildLockRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fpg_main_killed_lock_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.assertNotEqual(self.root, ROOT.resolve())
        self.db = self.root / ".coord/state.sqlite"
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.isolation_level = None
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.target = "work/session/Fixture/Inspector.lean"
        self.source = self.root / self.target
        self.source.parent.mkdir(parents=True)
        self.source.write_text("#check True\n", encoding="utf-8")
        self.source_sha = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.bid = "B-20261108T000100Z-mainfixture"
        self.holder = "BUILD:" + self.bid + ":B1"
        self.task = "TASK-MAIN-KILLED-FIXTURE"
        self.run = "RUN-HISTORICALLY-KILLED"
        self.conn.execute(
            "INSERT INTO tasks(task_id,state,read_set,write_set,owner_run_id,build_class) "
            "VALUES(?,?,?,?,?,?)",
            (self.task, "RUNNING", "[]", json.dumps(["work/session/Fixture"]),
             "RUN-CURRENT-DIFFERENT", "B1"))
        policy = builds.build_policy("LEAN_FILE", self.target)
        self.command = ["lake", "env", "lean", self.target]
        self.row = {
            "build_id": self.bid, "class": "B1", "cost": 1, "state": "FAILED",
            "target_key": "fixture-target", "cmd": json.dumps(self.command),
            "run_id": self.run, "task_id": self.task, "tokens": 0,
            "created_at": "2026-11-08T00:00:00Z",
            "started_at": "2026-11-08T00:01:00Z", "finished_at": "2026-11-08T00:10:00Z",
            "pid": 424242, "exit_code": -9, "plane": "BUILD",
            "command_origin": "MAIN_CANONICAL_BUILDER",
            "build_kind": "LEAN_FILE", "validated_target": self.target,
            "source_request_id": "BR-MAIN-FIXTURE-20261108",
            "source_fingerprint": self.source_sha,
            "worker_id": "", "lease_id": "", "request_path": "",
            "provenance_status": "MAIN_STRUCTURED_VALIDATED",
            "content_key": "1" * 32, "content_fingerprint": "{}",
            "resource_class": policy["resource_class"], "policy_version": policy["policy_version"],
            "scheduling_policy": policy["scheduling_policy"],
            "exclusive": int(bool(policy["exclusive"])),
            "command_template_version": builds.BUILD_COMMAND_TEMPLATE_VERSION,
            "intent_key": builds.canonical_build_intent_key(
                self.task, "LEAN_FILE", self.target, self.source_sha),
        }
        payload = {
            "schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
            "request_id": self.row["source_request_id"], "task_id": self.task, "run_id": self.run,
            "build_kind": "LEAN_FILE", "validated_target": self.target,
            "source_fingerprint": self.source_sha,
        }
        self.row["source_request_sha256"] = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")).encode()).hexdigest()
        self.insert_build(self.row)
        self.insert_event("BUILD_REQUEST", "2026-11-08T00:00:00Z", {
            "class": "B1", "state": "QUEUED", "content_key": self.row["content_key"],
            "target": self.target, "command_origin": "MAIN_CANONICAL_BUILDER",
            "build_kind": "LEAN_FILE", "validated_target": self.target,
            "intent_key": self.row["intent_key"]}, self.task, self.run)
        self.insert_event("BUILD_ADMISSION", "2026-11-08T00:00:00Z", {
            "admission_status": "ACCEPTED", "refusal_reason": "",
            "content_key": self.row["content_key"]})
        self.insert_event("BUILD_GRANTED", "2026-11-08T00:01:00Z",
                          {"class": "B1", "tokens": 1, "drain": True}, self.task, self.run)
        self.exit_path = builds.build_exit_path(self.db, self.bid)
        self.exit_path.parent.mkdir(parents=True)
        self.metadata_path = self.exit_path.with_suffix(".metadata.json")
        self.metadata = {
            "schema": "BUILD_RUNNER_LOG_V1", "state": "RUNNING", "command": self.command,
            "command_origin": "MAIN_CANONICAL_BUILDER", "cwd": str(self.root),
            "runner_pid": self.row["pid"], "started_at_utc": "2026-11-08T00:01:00.100000+00:00",
            "finished_at_utc": None, "duration_seconds": None, "returncode": None,
            "stdout_path": self.exit_path.with_suffix(".stdout").relative_to(self.root).as_posix(),
            "stderr_path": self.exit_path.with_suffix(".stderr").relative_to(self.root).as_posix(),
            "runner_error": None, "lean_num_threads": "1",
        }
        self.write_json(self.metadata_path, self.metadata)
        self.exit_path.with_suffix(".stdout").write_bytes(b"partial original stdout")
        self.exit_path.with_suffix(".stderr").write_bytes(b"partial original stderr")
        self.partial = self.source.parent / "graph-attempt-01.jsonl"
        self.partial.write_bytes(b'{"record":"partial"}\n')
        (self.root / "tools/coordinator").mkdir(parents=True)
        self.lock = builds.lean_resource_lock_path(self.root)
        self.lock.write_text(self.holder, encoding="utf-8")

    @staticmethod
    def write_json(path, data):
        path.write_text(json.dumps(data), encoding="utf-8")

    def insert_build(self, row):
        self.conn.execute("INSERT INTO builds(" + ",".join(row) + ") VALUES(" +
                          ",".join("?" for _ in row) + ")", list(row.values()))

    def insert_event(self, kind, ts, payload, task="", run=""):
        self.conn.execute(
            "INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) "
            "VALUES(?,?,?,?,?,?,?,?)", (ts, kind, task, run, self.bid, "", "", json.dumps(payload)))

    def rows(self):
        return [dict(x) for x in self.conn.execute("SELECT * FROM builds ORDER BY build_id")]

    def events(self):
        return [dict(x) for x in self.conn.execute("SELECT * FROM events ORDER BY event_id")]

    def invoke(self, inventory=None, pid_state="not_running", check_rows=True):
        before = self.rows()
        supplied = process_inventory() if inventory is None else inventory
        with ExitStack() as stack:
            probe = stack.enter_context(patch.object(build_resources, "_main_killed_windows_process_inventory",
                side_effect=supplied if callable(supplied) else None,
                return_value=supplied if not callable(supplied) else None))
            stack.enter_context(patch.object(build_resources, '_terminal_lock_pid_state',
                side_effect=pid_state if callable(pid_state) else None,
                return_value=pid_state if not callable(pid_state) else None))
            stack.enter_context(patch.object(build_resource_native, 'poll_pid_exit', return_value=("running", None)))
            stack.enter_context(patch.object(build_recovery, 'running_build_past_ttl', return_value=False))
            stack.enter_context(patch.object(build_fingerprint, 'current_job_fingerprint',
                side_effect=lambda root, row: (str(row["content_key"]), str(row["content_fingerprint"]))))
            for owner, method in ((builds, "popen_drain_job"),
                                  (build_resource_native, "kill_pid")):
                stack.enter_context(patch.object(owner, method,
                    side_effect=AssertionError("No real child/kill may run in regressions")))
            stack.enter_context(patch.object(builds.subprocess, "run",
                side_effect=AssertionError("No real process query may run in these fixtures")))
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                result = build_recovery.reap_finished_and_sweep_ghosts(
                    self.conn, self.root, self.db, timeout_s=3600)
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
        if check_rows:
            self.assertEqual(self.rows(), before)
        return result, probe.call_count

    def assert_refused(self, **kwargs):
        lock = self.lock.read_bytes()
        events = self.events()
        self.invoke(**kwargs)
        self.assertEqual(self.lock.read_bytes(), lock)
        self.assertEqual(self.events(), events)

    def test_exact_controller_case_recovers_once_without_target_settlement(self):
        paths = (self.source, self.metadata_path, self.exit_path.with_suffix(".stdout"),
                 self.exit_path.with_suffix(".stderr"), self.partial)
        frozen = {p: p.read_bytes() for p in paths}
        events = self.events()
        self.assertEqual(self.invoke(), ((0, 0, 0), 2))
        self.assertFalse(self.lock.exists())
        self.assertFalse(self.exit_path.exists())
        self.assertEqual({p: p.read_bytes() for p in paths}, frozen)
        self.assertEqual(self.events()[:3], events)
        self.assertEqual(len(self.events()), 4)
        payload = json.loads(self.events()[-1]["payload"])
        self.assertEqual(payload["kind"], "MAIN_KILLED_BUILD_RESOURCE_RECOVERY")
        self.assertEqual(payload["historical_exit_code"], -9)
        self.assertIsNone(payload["actual_target_exit"])
        self.assertEqual(payload["runner_metadata_state"], "RUNNING")
        self.assertTrue(payload["resource_only"])
        self.assertEqual(len(payload["process_absence_observations"]), 2)
        self.assertEqual(self.invoke(), ((0, 0, 0), 0))
        self.assertEqual(len(self.events()), 4)

    def test_live_or_unknown_parent_refuses(self):
        for state in ("running", "unknown", "query_failed"):
            with self.subTest(state=state):
                self.assert_refused(pid_state=state)

    def test_live_or_unknown_workload_and_orphan_refuse(self):
        cases = [
            {"ProcessId": 424242, "ParentProcessId": 0, "Name": "python.exe",
             "ExecutablePath": "C:\\Python\\python.exe", "CommandLine": "python runner.py"},
            {"ProcessId": 900010, "ParentProcessId": 424242, "Name": "worker.exe",
             "ExecutablePath": None, "CommandLine": None},
            {"ProcessId": 900011, "ParentProcessId": 777777, "Name": "lean.exe",
             "ExecutablePath": "C:\\lean.exe", "CommandLine": "C:\\lean.exe Other.lean"},
            {"ProcessId": 900012, "ParentProcessId": 777777, "Name": "lake.exe",
             "ExecutablePath": None, "CommandLine": None},
            {"ProcessId": 900013, "ParentProcessId": 0, "Name": "python.exe",
             "ExecutablePath": None, "CommandLine": None},
            {"ProcessId": 900014, "ParentProcessId": 0, "Name": "python.exe",
             "ExecutablePath": "C:\\Python\\python.exe", "CommandLine": "python build_runner.py old"},
            {"ProcessId": 900015, "ParentProcessId": 0, "Name": "other.exe",
             "ExecutablePath": "C:\\other.exe", "CommandLine": "other " + self.target},
            {"ProcessId": 900016, "ParentProcessId": 0, "Name": "leanc.exe",
             "ExecutablePath": None, "CommandLine": None},
        ]
        for process in cases:
            with self.subTest(process=process):
                inventory = process_inventory()
                inventory["processes"].append(process)
                self.assert_refused(inventory=inventory)

    def test_exact_server_only_not_substring_or_unreadable_image(self):
        for command, executable in [
                ('"C:\\elan\\bin\\lean.exe" --server --run bad.lean', r"C:\elan\bin\lean.exe"),
                ("lean.exe --server", r"C:\elan\bin\lean.exe"),
                (r"C:\elan\bin\lean.exe --worker", r"C:\elan\bin\lean.exe"),
                (r"C:\elan\bin\lean.exe --server", None),
                (None, r"C:\elan\bin\lean.exe"),
                (r"C:\elan\bin\lean.exe --server", r"C:\other\lean.exe")]:
            with self.subTest(command=command, executable=executable):
                inventory = process_inventory()
                inventory["processes"][2].update(CommandLine=command, ExecutablePath=executable)
                self.assert_refused(inventory=inventory)

    def test_unknown_malformed_or_incomplete_inventory_refuses(self):
        bad = [False, {}, {"schema": "wrong"}, {"schema": "MAIN_KILLED_PROCESS_INVENTORY_V1",
                 "probe_pid": 900001, "processes": []}]
        for inventory in bad:
            with self.subTest(inventory=inventory):
                self.assert_refused(inventory=inventory)
        for change in ("missing_main", "missing_probe", "duplicate_pid", "bad_parent", "missing_name"):
            inventory = process_inventory()
            if change == "missing_main": inventory["processes"].pop(0)
            elif change == "missing_probe": inventory["processes"].pop(1)
            elif change == "duplicate_pid": inventory["processes"].append(dict(inventory["processes"][0]))
            elif change == "bad_parent": inventory["processes"][0]["ParentProcessId"] = True
            else: inventory["processes"][0]["Name"] = ""
            with self.subTest(change=change):
                self.assert_refused(inventory=inventory)

    def test_controller_minus9_is_required_and_running_job_blocks(self):
        for state, rc in (("DONE", 0), ("FAILED", 1), ("FAILED", None), ("QUEUED", None)):
            self.conn.execute("UPDATE builds SET state=?,exit_code=? WHERE build_id=?", (state, rc, self.bid))
            self.assert_refused()
        self.conn.execute("UPDATE builds SET state='FAILED',exit_code=-9 WHERE build_id=?", (self.bid,))
        other = dict(self.row, build_id="B-other-running", state="RUNNING", exit_code=None, pid=424243)
        self.insert_build(other)
        self.assert_refused()

    def test_ghost_or_other_terminal_event_is_never_controller_evidence(self):
        for kind, payload in (("BUILD_FAIL", {"reason": "GHOST_RUNNING", "exit_code": -9}),
                              ("BUILD_FAIL", {"exit_code": -9}), ("BUILD_DONE", {"exit_code": 0})):
            self.insert_event(kind, "2026-11-08T00:10:00Z", payload, self.task, self.run)
            self.assert_refused()
            self.conn.execute("DELETE FROM events WHERE event_type=?", (kind,))

    def test_malformed_missing_or_changed_lifecycle_event_refuses(self):
        original = self.events()[0]
        for field, value in (("payload", "{"), ("payload", json.dumps({"class": "B1"})),
                             ("task_id", "TASK-other"), ("run_id", "RUN-other"),
                             ("ts", "2026-11-09T00:00:00Z")):
            self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=?", (value, original["event_id"]))
            self.assert_refused()
            self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=?", (original[field], original["event_id"]))
        self.conn.execute("DELETE FROM events WHERE event_type='BUILD_ADMISSION'")
        self.assert_refused()

    def test_wrong_holder_source_policy_or_main_request_refuses(self):
        for holder in ("VERIFY", "BUILD:B-other:B1", "BUILD:" + self.bid + ":B2", self.holder + "\n"):
            self.lock.write_text(holder, encoding="utf-8")
            self.assert_refused()
        self.lock.write_text(self.holder, encoding="utf-8")
        changes = [
            ("class", "B2"), ("plane", "VERIFY"), ("provenance_status", "LEASE_AND_SCOPE_VALIDATED"),
            ("command_origin", "WORKER"), ("worker_id", "worker"), ("lease_id", "lease"),
            ("request_path", "work/request.json"), ("source_request_sha256", "0" * 64),
            ("source_request_id", "BR-other"), ("source_fingerprint", "0" * 64),
            ("cmd", json.dumps(["lake", "build"])), ("policy_version", "other"),
            ("command_template_version", "other"), ("intent_key", "0" * 64),
            ("exclusive", 1), ("tokens", 1), ("pid", None),
        ]
        for field, value in changes:
            with self.subTest(field=field):
                self.conn.execute("UPDATE builds SET " + field + "=? WHERE build_id=?", (value, self.bid))
                self.assert_refused()
                self.conn.execute("UPDATE builds SET " + field + "=? WHERE build_id=?", (self.row.get(field), self.bid))
        self.source.write_text("#check False\n", encoding="utf-8")
        self.assert_refused()

    def test_missing_or_malformed_sidecar_and_any_rc_refuse(self):
        for path in (self.source, self.metadata_path, self.exit_path.with_suffix(".stdout"),
                     self.exit_path.with_suffix(".stderr")):
            data = path.read_bytes()
            path.unlink()
            self.assert_refused()
            path.write_bytes(data)
        for field, value in (("schema", "wrong"), ("state", "FINISHED"), ("returncode", 0),
                             ("runner_pid", 424243), ("command", ["lake", "build"]),
                             ("cwd", str(self.root / "other")), ("runner_error", "failure"),
                             ("started_at_utc", "invalid"), ("stdout_path", "../wrong")):
            self.write_json(self.metadata_path, dict(self.metadata, **{field: value}))
            self.assert_refused()
        self.write_json(self.metadata_path, self.metadata)
        missing = dict(self.metadata); missing.pop("returncode")
        self.write_json(self.metadata_path, missing); self.assert_refused()
        self.metadata_path.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
        self.assert_refused()
        self.write_json(self.metadata_path, self.metadata)
        for raw in (b"", b"0", b"-9", b"malformed"):
            self.exit_path.write_bytes(raw); self.assert_refused(); self.exit_path.unlink()

    def test_double_check_detects_file_lock_and_database_changes(self):
        for item in ("source", "metadata", "stdout", "stderr", "lock", "row", "task", "event", "rc"):
            with self.subTest(item=item):
                self.setUp()
                count = 0
                def inventory():
                    nonlocal count
                    count += 1
                    if count == 2:
                        if item == "source": self.source.write_bytes(b"changed")
                        elif item == "metadata": self.metadata_path.write_bytes(b"{}")
                        elif item in ("stdout", "stderr"): self.exit_path.with_suffix("." + item).write_bytes(b"changed")
                        elif item == "lock": self.lock.write_bytes(b"BUILD:B-competing:B1")
                        elif item == "row": self.conn.execute("UPDATE builds SET content_key='changed' WHERE build_id=?", (self.bid,))
                        elif item == "task": self.conn.execute("UPDATE tasks SET owner_run_id='changed' WHERE task_id=?", (self.task,))
                        elif item == "event": self.conn.execute("UPDATE events SET agent='changed' WHERE event_type='BUILD_GRANTED'")
                        else: self.exit_path.write_bytes(b"0")
                    return process_inventory()
                self.invoke(inventory=inventory, check_rows=False)
                self.assertTrue(self.lock.exists())
                self.assertEqual(len(self.events()), 3)

    def test_process_appearing_between_scans_refuses(self):
        good = process_inventory()
        bad = copy.deepcopy(good)
        bad["processes"].append({"ProcessId": 900020, "ParentProcessId": 0,
                                 "Name": "lake.exe", "ExecutablePath": None, "CommandLine": None})
        values = iter((good, bad))
        self.assert_refused(inventory=lambda: next(values))


class NativeInventoryFailureTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows-native inventory backend")
    def test_query_error_access_denial_and_bad_json_are_unknown(self):
        for completed in (
                SimpleNamespace(returncode=1, stdout="", stderr="Access denied"),
                SimpleNamespace(returncode=0, stdout="{}", stderr="partial query warning"),
                SimpleNamespace(returncode=0, stdout="{", stderr=""),
                SimpleNamespace(returncode=0, stdout='{"schema":"a","schema":"b"}', stderr="")):
            with self.subTest(completed=completed), patch.object(builds.subprocess, "run", return_value=completed):
                self.assertIsNone(build_resources._main_killed_windows_process_inventory())
        with patch.object(builds.subprocess, "run", side_effect=PermissionError("fixture")):
            self.assertIsNone(build_resources._main_killed_windows_process_inventory())


if __name__ == "__main__":
    unittest.main(verbosity=2)
