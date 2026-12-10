"""Thirty-two bounded tests. Only synthetic files and :memory: SQLite are used."""
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
import copy
import hashlib
import tempfile
from contextlib import ExitStack
import json
import sqlite3
import sys
import unittest

import prejob_refusal_large_r152 as r


def fixture():
    root = Path.cwd().resolve()
    job = {"build_id": r.BID, "target": "synthetic"}
    identity = {
        "schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
        "basis": "ORIGINAL_POPEN_HANDLE", "pid": 22040,
        "creation_filetime_100ns": 134409156391790083,
        "image_path": str(Path(sys.executable).resolve()),
        "observed_at_utc": "2026-12-05T03:40:39.185272+00:00"}
    launch = {
        "schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3", "supervisor_pid": 22040,
        "native_identity": identity,
        "context_sha256": r.REFS[".ordinary.context.json"]["sha256"],
        "popen_before_utc": "2026-12-05T03:40:39.176085+00:00",
        "popen_after_utc": "2026-12-05T03:40:39.185272+00:00"}
    wait = {
        "schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3",
        "returncode_kind": "ACTUAL_SUPERVISOR_EXIT",
        "context_sha256": r.REFS[".ordinary.context.json"]["sha256"],
        "supervisor_pid": 22040, "creation_filetime_100ns": 134409156391790083,
        "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT"}
    owned = dict.fromkeys((
        "go", "job_offer_sha256", "launch_offer_sha256", "main_ack",
        "main_custody", "main_empty_custody", "main_job_held",
        "main_job_offer", "main_leaf_wait", "runner_terminal"))
    owned.update(phase="WAITING_JOB", peer_closed=True,
                 main_closure=r.REFS[".owned.main.closure.json"])
    context = {
        "schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": job,
        "wait_sync": True, "cwd": str(root), "inputs_before": [],
        "supervisor_command": [sys.executable]}
    controller = {
        "schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": job,
        "state": "WAITED", "popen_entered": True, "pid_committed": True,
        "supervisor_pid": 22040, "actual_supervisor_exit_code": 2,
        "inputs_after": [], "resource_terminal": None, "build_observation": None,
        "runtime_qualified": False, "resource_quiescence_qualified": False,
        "baseline_qualified": False,
        "errors": [{"exception": "ValueError",
                    "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
                    "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}],
        "context": r.REFS[".ordinary.context.json"],
        "launch": r.REFS[".ordinary.supervisor.launch.json"],
        "original_wait": r.REFS[".ordinary.controller.wait.json"],
        "supervisor_creation_identity": identity, "owned_job": owned}
    data = {
        ".ordinary.context.json": context, ".ordinary.controller.json": controller,
        ".ordinary.supervisor.launch.json": launch, ".ordinary.controller.wait.json": wait,
        ".owned.main.closure.json": {
            "schema": "OWNED_JOB_MAIN_CLOSURE_V1", "actual_supervisor_exit_code": 2,
            "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "verified_empty": False}}
    raw = {
        ".rc": b"2", ".ordinary.pending-rc": b"2", ".supervisor.stdout": b"",
        ".supervisor.stderr": b"OWNED_LEAN_SUPERVISOR_EXCEPTION=" + json.dumps({
            "exception": "ValueError",
            "message": "EXPLICIT_LEAF_EVIDENCE:PUBLISHED_TARGET_ALREADY_EXISTS",
            "stage": "OWNED_LEAN_SUPERVISOR"}).encode()}
    return root, data, raw, copy.deepcopy(r.REFS), job


def memory_row():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE builds(build_id TEXT PRIMARY KEY,state TEXT,tokens INTEGER,"
                 "exit_code INTEGER,finished_at TEXT,pid INTEGER)")
    conn.execute("INSERT INTO builds VALUES(?, 'RUNNING', 1, NULL, '', 22040)", (r.BID,))
    conn.commit()
    return conn, dict(conn.execute("SELECT * FROM builds").fetchone())


class PrejobRefusalTests(TestCase):
    def check(self, values):
        return r.semantic(*values)

    def test_01_valid_original_semantics(self):
        self.check(fixture())

    def test_02_foreign_job_rejected(self):
        v = list(fixture())
        v[-1] = {"build_id": "different"}
        with self.assertRaises(ValueError):
            self.check(v)

    def test_03_supervisor_identity_mutations_rejected(self):
        for field, value in (("supervisor_pid", 22041), ("actual_supervisor_exit_code", 0)):
            with self.subTest(field=field):
                v = fixture()
                v[1][".ordinary.controller.json"][field] = value
                with self.assertRaises(ValueError):
                    self.check(v)

    def test_04_non_integer_exit_rejected(self):
        v = fixture()
        v[1][".ordinary.controller.json"]["actual_supervisor_exit_code"] = "2"
        with self.assertRaises(ValueError):
            self.check(v)

    def test_05_changed_original_inputs_rejected(self):
        v = fixture()
        v[1][".ordinary.controller.json"]["inputs_after"] = [{"changed": True}]
        with self.assertRaises(ValueError):
            self.check(v)

    def test_06_wait_creation_mismatch_rejected(self):
        v = fixture()
        v[1][".ordinary.controller.wait.json"]["creation_filetime_100ns"] += 1
        with self.assertRaises(ValueError):
            self.check(v)

    def test_07_any_workload_transition_rejected(self):
        for key, value in (("go", {}), ("main_job_offer", {}), ("main_custody", {}),
                           ("phase", "TERMINAL_REPORTED")):
            with self.subTest(key=key):
                v = fixture()
                v[1][".ordinary.controller.json"]["owned_job"][key] = value
                with self.assertRaises(ValueError):
                    self.check(v)

    def test_08_historical_false_cannot_be_upgraded(self):
        v = fixture()
        v[1][".owned.main.closure.json"]["verified_empty"] = True
        with self.assertRaises(ValueError):
            self.check(v)

    def test_09_other_supervisor_exception_rejected(self):
        v = fixture()
        v[2][".supervisor.stderr"] = b"some other failure"
        with self.assertRaises(ValueError):
            self.check(v)

    def test_10_fake_child_exit_rejected(self):
        v = fixture()
        v[2][".rc"] = b"0"
        with self.assertRaises(ValueError):
            self.check(v)

    def test_11_guard_after_job_is_rejected(self):
        runner = """def _owned_lean_held_logs(
backend = owned_backend.ProductionNamedJob()
module_prepared = explicit_leaf.prepare(
supervisor, chain, record = _owned_lean_make_record(
channel = protocol.RunnerChannel.from_environment(
backend.prepare_production(
_owned_lean_launch_and_go(
def _owned_lean_main(
"""
        leaf = 'def prepare(\n"PUBLISHED_TARGET_ALREADY_EXISTS"\nsnapshot = persist(\ndef finish(\n'
        with self.assertRaises(ValueError):
            r.check_order(runner, leaf)

    def auth(self):
        expected = {"kind": r.AUTH, "scope": r.SCOPE}
        return {"event_type": "PROGRESS", "agent": "main", "build_id": r.BID,
                "task_id": r.TASK, "run_id": r.RUN,
                "payload": json.dumps(expected)}, expected

    def test_12_non_main_authorization_rejected(self):
        e, expected = self.auth()
        e["agent"] = "worker"
        with self.assertRaises(ValueError):
            r.check_authorization(e, expected)

    def test_13_authorization_mutation_rejected(self):
        e, expected = self.auth()
        e["payload"] = json.dumps(dict(expected, scope="PASS"))
        with self.assertRaises(ValueError):
            r.check_authorization(e, expected)

    def test_14_other_incident_authorization_rejected(self):
        e, expected = self.auth()
        e["build_id"] = "B-other"
        with self.assertRaises(ValueError):
            r.check_authorization(e, expected)

    def test_15_unknown_supervisor_state_is_not_absence(self):
        with patch.object(r.resources, "_terminal_lock_pid_state", return_value="unknown"):
            with self.assertRaises(ValueError):
                r.absence(Path.cwd(), {"pid": 22040})

    def test_16_missing_inventory_is_not_absence(self):
        with patch.object(r.resources, "_terminal_lock_pid_state", return_value="not_running"), \
             patch.object(r.resources, "_main_killed_workload_absence", return_value=None):
            with self.assertRaises(ValueError):
                r.absence(Path.cwd(), {"pid": 22040})

    def test_17_failure_keeps_child_exit_null(self):
        conn, original = memory_row()
        try:
            r.cas_failed(conn, original, "2026-12-02T08:00:00Z")
            actual = dict(conn.execute("SELECT * FROM builds").fetchone())
            self.assertEqual(actual, r.failed_row(original, "2026-12-02T08:00:00Z"))
            self.assertIsNone(actual["exit_code"])
        finally:
            conn.close()

    def test_18_row_drift_rejected(self):
        conn, original = memory_row()
        try:
            conn.execute("UPDATE builds SET pid=999")
            with self.assertRaises(ValueError):
                r.cas_failed(conn, original, "2026-12-02T08:00:00Z")
        finally:
            conn.close()

    def test_19_failed_transaction_rolls_back(self):
        conn, original = memory_row()
        try:
            r.cas_failed(conn, original, "2026-12-02T08:00:00Z")
            conn.rollback()
            self.assertEqual(dict(conn.execute("SELECT * FROM builds").fetchone()), original)
        finally:
            conn.close()

    def test_20_non_main_entry_cannot_open_database(self):
        with patch.object(r, "require_main_actor", return_value=False), \
             patch.object(r, "connect") as connect:
            self.assertEqual(r.cmd_recover_prejob_refusal(SimpleNamespace()), 1)
            connect.assert_not_called()


    def test_21_missing_done_is_not_settled(self):
        with patch.object(r, "one_event", side_effect=lambda conn, kind:
                          ({"event_id": 2}, {}) if kind == r.PREP else None):
            self.assertIsNone(r.settled_evidence(None, Path.cwd(), {"build_id": r.BID}))

    def test_22_invalid_retired_identity_or_bytes_not_settled(self):
        expected = {"kind": r.AUTH, "scope": r.SCOPE}
        auth = {"event_id": 1, "event_type": "PROGRESS", "agent": "main",
                "build_id": r.BID, "task_id": r.TASK, "run_id": r.RUN,
                "payload": json.dumps(expected)}
        original = {"synthetic_original": True}
        receipt = {"synthetic_receipt": True}
        pe = {"event_id": 2, "event_type": "PROGRESS"}
        pv = {"authorization_event": 1, "authorization_sha256": r.digest(auth),
              "original_row": original, "original_lock": receipt,
              "original_refs_sha256": r.digest(r.REFS), "scope": r.SCOPE,
              **r.FALSE_FACTS}
        fe = {"event_id": 3, "event_type": "BUILD_FAIL"}
        fv = {"preparation_event": 2, **r.FALSE_FACTS}
        de = {"event_id": 4, "event_type": "PROGRESS"}
        dv = {"preparation_event": 2, "preparation_sha256": r.digest(pe),
              "scope": r.SCOPE, "resource_lock_retired": True,
              "retired_receipt": {"path": "expected", "bytes": 36, "sha256": "a" * 64},
              **r.FALSE_FACTS}
        events = {r.PREP: (pe, pv), r.FAIL: (fe, fv), r.DONE: (de, dv)}
        current = {key: None for key in r.READINESS_FIELDS}
        current.update(build_id=r.BID, state="FAILED", tokens=0)
        conn = SimpleNamespace(execute=lambda *args:
                               SimpleNamespace(fetchone=lambda: auth))
        for error in (OSError("wrong original inode"), None):
            with self.subTest(error=type(error).__name__):
                with ExitStack() as held:
                    held.enter_context(patch.object(r, "one_event",
                        side_effect=lambda conn, kind: events.get(kind)))
                    held.enter_context(patch.object(r, "row_state",
                        return_value=(current, original)))
                    held.enter_context(patch.object(r, "historical_authorization_payload",
                        return_value=expected))
                    held.enter_context(patch.object(r, "original_receipt", return_value=receipt))
                    held.enter_context(patch.object(r, "originals", return_value={}))
                    held.enter_context(patch.object(r.records, "ordinary_job_context", return_value={}))
                    checked = held.enter_context(patch.object(
                        r.locks, "verify_retired_build_receipt", side_effect=error,
                        return_value=Path("unused-synthetic-receipt")))
                    held.enter_context(patch.object(r.api, "_ordinary_lean_read",
                        return_value=(b"wrong", {"path": "different", "bytes": 5, "sha256": "b" * 64})))
                    self.assertIsNone(r.settled_evidence(conn, Path.cwd(), current))
                    checked.assert_called_once()

    def history_fixture(self, root):
        implementations, snapshots = [], []
        for name in r.IMPLEMENTATIONS:
            raw = ("original synthetic source: " + name).encode()
            ref = {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            snapshot = r.snapshot_reference(ref)
            path = root / snapshot["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            implementations.append(ref)
            snapshots.append({"implementation": ref, "snapshot": snapshot})
        payload = r.authorization_fields(implementations)
        return ({}, {"implementation_snapshots": snapshots}), {"payload": json.dumps(payload)}, payload

    def test_23_legitimate_later_cli_change_keeps_history_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            prepared, auth, expected = self.history_fixture(root)
            later = root / "tools/coordinator/main_cli.py"
            later.parent.mkdir(parents=True, exist_ok=True)
            later.write_text("legitimate later CLI revision", encoding="utf-8")
            with patch.object(r, "authorization_payload",
                              side_effect=AssertionError("current CLI must not be consulted")):
                self.assertEqual(r.historical_authorization_payload(root, prepared, auth), expected)

    def test_24_missing_or_changed_archived_source_is_rejected(self):
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                prepared, auth, _ = self.history_fixture(root)
                path = root / prepared[1]["implementation_snapshots"][0]["snapshot"]["path"]
                if missing:
                    path.unlink()
                else:
                    path.write_bytes(b"changed synthetic source")
                with self.assertRaises((OSError, ValueError)):
                    r.historical_authorization_payload(root, prepared, auth)

    def test_25_supplied_readiness_projection_must_match_current(self):
        current = {key: None for key in r.READINESS_FIELDS}
        current.update(build_id=r.BID, pid=22040, state="FAILED", tokens=0)
        full = dict(current, an_additional_database_column="preserved")
        r.check_observed_row(current, full)
        changed = dict(current, pid=999)
        with self.assertRaises(ValueError):
            r.check_observed_row(changed, full)
        incomplete = dict(current)
        incomplete.pop("finished_at")
        with self.assertRaises(ValueError):
            r.check_observed_row(incomplete, full)



class LargePrejobWiringTests(TestCase):
    def test_26_new_command_uses_exact_new_handler(self):
        import main_cli
        args = main_cli.build_parser().parse_args([
            'build-recover-prejob-large-r152', '--actor', 'main', '--phase', 'inspect'])
        self.assertIs(args.func, r.cmd_recover_prejob_refusal)
        self.assertEqual(args.phase, 'inspect')

    def test_27_old_incident_handler_is_unchanged(self):
        import main_cli
        import prejob_refusal_recovery_r152 as old
        args = main_cli.build_parser().parse_args([
            'build-recover-prejob-refusal-r152', '--actor', 'main', '--phase', 'inspect'])
        self.assertIs(args.func, old.cmd_recover_prejob_refusal)
        self.assertNotEqual(old.BID, r.BID)

    def inventory_fixture(self, bid):
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        conn.execute('CREATE TABLE builds(build_id TEXT, task_id TEXT, run_id TEXT, '
                     'lease_id TEXT, worker_id TEXT, state TEXT, tokens INTEGER, '
                     'pid INTEGER, exit_code INTEGER, started_at TEXT, finished_at TEXT)')
        conn.execute('INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                     (bid, r.TASK, r.RUN, 'synthetic-lease', 'synthetic-worker',
                      'FAILED', 0, 22040, None, '2026-12-05T03:40:04Z',
                      '2026-12-05T04:00:00Z'))
        return conn

    def test_28_readiness_accepts_only_verified_new_settlement(self):
        import resume_readiness
        conn = self.inventory_fixture(r.BID)
        evidence = {'build_id': r.BID, 'mathematical_pass': False}
        settled = []
        try:
            with patch.object(r, 'settled_evidence', return_value=evidence) as check:
                outstanding, inactive, counts = resume_readiness._inventory_outstanding_builds(
                    conn, {}, {}, [], root=Path.cwd(), settled=settled)
            self.assertEqual(outstanding, [])
            self.assertEqual(settled, [evidence])
            check.assert_called_once()
        finally:
            conn.close()

    def test_29_unverified_new_failure_remains_outstanding(self):
        import resume_readiness
        conn = self.inventory_fixture(r.BID)
        try:
            with patch.object(r, 'settled_evidence', return_value=None):
                outstanding, inactive, counts = resume_readiness._inventory_outstanding_builds(
                    conn, {}, {}, [], root=Path.cwd(), settled=[])
            self.assertEqual([v['build_id'] for v in outstanding], [r.BID])
        finally:
            conn.close()

    def test_30_foreign_failure_cannot_use_new_exception(self):
        import resume_readiness
        conn = self.inventory_fixture('B-synthetic-other')
        try:
            with patch.object(r, 'settled_evidence') as check:
                outstanding, inactive, counts = resume_readiness._inventory_outstanding_builds(
                    conn, {}, {}, [], root=Path.cwd(), settled=[])
            check.assert_not_called()
            self.assertEqual(len(outstanding), 1)
        finally:
            conn.close()

    def test_31_late_native_sidecar_rejects_before_content_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            folder = root / '.coord/build_exit'
            folder.mkdir(parents=True)
            for suffix in r.REFS:
                (folder / (r.BID + suffix)).write_bytes(b'')
            (folder / (r.BID + '.metadata.json')).write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'LATE_OR_MISSING_SIDECAR'):
                r.originals(root, {}, current_inputs=False)

    def test_32_current_absence_requires_two_real_observations(self):
        with patch.object(r.resources, '_terminal_lock_pid_state',
                          return_value='not_running') as state, \
             patch.object(r.resources, '_main_killed_workload_absence',
                          return_value={'descendant_roots': [22040]}) as observe:
            observations = r.absence(Path.cwd(), {'pid': 22040})
        self.assertEqual(len(observations), 2)
        self.assertEqual(state.call_count, 2)
        self.assertEqual(observe.call_count, 2)


if __name__ == "__main__":
    unittest.main()
