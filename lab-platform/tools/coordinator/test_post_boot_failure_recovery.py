"""Focused pure evidence and crash/replay tests. Win32 retirement is tested separately.

Set FPG_POST_BOOT_FIXTURES to the immutable fixture directory when installed.
The three real fixtures contain copied observations, never mutable live state.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import json
import os
import sqlite3
import sys
import tempfile
import unittest

import post_boot_failure_recovery as recovery
import binary_selection_evidence as binary
import coefficient_resource_failure_recovery_r131 as coefficient

FIXTURES = Path(os.environ.get("FPG_POST_BOOT_FIXTURES", str(Path(__file__).parent)))


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def fixtures():
    failure = load("real_failure_fixture.json")
    pre, post = load("real_pre_boot_fixture.json"), load("real_post_boot_fixture.json")
    receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
               "holder": "BUILD:" + failure["original"]["build_id"] + ":B2",
               "identity": {"dev": pre["lock_file_identity"]["st_dev"],
                            "ino": pre["lock_file_identity"]["st_ino"]}}
    return failure, pre, post, receipt


def updated_raw(observation):
    observation["wmi_stdout"] = json.dumps(observation["wmi"], ensure_ascii=False)
    return observation


def advanced(observation, seconds=5):
    result = deepcopy(observation)
    for field in ("before", "after"):
        point = result[field]
        point["utc"] = (recovery.instant(point["utc"]) + timedelta(seconds=seconds)).isoformat()
        point["GetTickCount64_ms"] += seconds * 1000
    return result


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.failure, self.pre, self.post, self.receipt = fixtures()

    def validate_failure(self):
        f = self.failure
        return recovery.validate_failure_payload(f["original"], f["data"],
                  {k: v.encode("ascii") for k, v in f["raw"].items()}, f["refs"])

    def validate_epoch(self):
        return recovery.validate_epoch(self.pre, self.post, self.failure["original"], self.receipt, self.post["project_root"])

    def test_real_failure_remains_unsigned_resource_failure(self):
        value = self.validate_failure()
        self.assertEqual(value["actual_head_exit_code"], 3758096385)
        self.assertEqual(value["actual_supervisor_exit_code"], 4294967295)
        self.assertFalse(value["historical_owned_descendants_quiescent"])
        self.assertIsNone(value["original_lean_exit_code"])

    def test_real_pre_post_plus_fresh_observation_pass(self):
        value = self.validate_epoch()
        recovery.validate_fresh_epoch(value, advanced(self.post))
        self.assertEqual(value["kernel_events"]["BootEvents"]["record_id"], 8590)

    def test_disagreeing_unsigned_rc_refused(self):
        self.failure["raw"][".rc"] = "0"
        with self.assertRaisesRegex(recovery.Refused, "ORIGINAL_RC_BYTES"):
            self.validate_failure()

    def test_compact_hash_cannot_replace_legacy_subject_hash(self):
        meta = self.failure["data"][".metadata.json"]
        meta["subject_sha256"] = recovery.digest(meta["subject"])
        with self.assertRaisesRegex(recovery.Refused, "ORIGINAL_SUBJECT_CHAIN"):
            self.validate_failure()

    def test_unknown_sidecar_schema_refused(self):
        self.failure["data"][".ordinary.wait.json"]["schema"] += "-unknown"
        with self.assertRaisesRegex(recovery.Refused, "SIDECAR_SCHEMAS"):
            self.validate_failure()

    def test_changed_supervisor_creation_refused(self):
        self.failure["data"][".ordinary.controller.wait.json"]["creation_filetime_100ns"] += 1
        with self.assertRaisesRegex(recovery.Refused, "SUPERVISOR_IDENTITY_CHAIN"):
            self.validate_failure()

    def test_job_lease_mismatch_refused(self):
        self.failure["original"]["lease_id"] = "LEASE-another"
        with self.assertRaisesRegex(recovery.Refused, "ORIGINAL_JOB_BINDING"):
            self.validate_failure()

    def test_old_closure_not_upgraded(self):
        self.failure["data"][".resources.json"]["owned_descendants_quiescent"] = True
        with self.assertRaisesRegex(recovery.Refused, "RESOURCE_FAILURE_SCOPE"):
            self.validate_failure()

    def test_wmi_change_without_tick_reset_refused(self):
        for field in ("before", "after"):
            self.post[field]["GetTickCount64_ms"] += self.pre["before"]["GetTickCount64_ms"]
        with self.assertRaises(recovery.Refused):
            self.validate_epoch()

    def test_unchanged_boot_epoch_refused(self):
        self.post["wmi"]["LastBootUpTimeUTC"] = self.pre["wmi"]["LastBootUpTimeUTC"]
        updated_raw(self.post)
        with self.assertRaises(recovery.Refused):
            self.validate_epoch()

    def test_fast_startup_event_refused(self):
        self.post["wmi"]["BootKindEvents"][0]["XML"] = self.post["wmi"]["BootKindEvents"][0]["XML"].replace("Name='BootType'>0", "Name='BootType'>1")
        updated_raw(self.post)
        with self.assertRaisesRegex(recovery.Refused, "FAST_STARTUP"):
            self.validate_epoch()

    def test_kernel_event_flattening_mismatch_refused(self):
        self.post["wmi"]["BootEvents"][0]["RecordId"] += 1
        updated_raw(self.post)
        with self.assertRaisesRegex(recovery.Refused, "KERNEL_EVENT_XML_BINDING"):
            self.validate_epoch()

    def test_pre_boot_wrong_inode_refused(self):
        self.pre["lock_file_identity"]["st_ino"] += 1
        with self.assertRaisesRegex(recovery.Refused, "LOCK_IDENTITY"):
            self.validate_epoch()

    def test_changed_project_root_refused(self):
        self.pre["project_root"] = "C:\\another-project"
        with self.assertRaisesRegex(recovery.Refused, "PROJECT_ROOT"):
            self.validate_epoch()

    def test_fresh_observation_cannot_replay_older_sample(self):
        epoch = self.validate_epoch()
        with self.assertRaisesRegex(recovery.Refused, "REPLAY_OR_CLOCK"):
            recovery.validate_fresh_epoch(epoch, self.post)

    def test_unrelated_adb_or_remote_job_does_not_block(self):
        self.post["wmi"]["TargetedProcesses"].extend([
            {"Name": "adb.exe", "IsProcessInJob": True},
            {"Name": "GameViewer.exe", "IsProcessInJob": True}])
        result = recovery.check_current_writers(self.post, Path("."), self.failure["original"])
        self.assertEqual(len(result["verified_lean_server_pids"]), 2)

    def test_active_compiler_candidate_holds(self):
        self.post["wmi"]["TargetedProcesses"].append({"Name": "lake.exe", "ProcessId": 55,
            "ExecutablePath": "C:\\toolchain\\lake.exe", "CommandLine": "lake build FinitePGroups.SomeLeaf"})
        with self.assertRaisesRegex(recovery.Refused, "CURRENT_NATIVE_COMPILER"):
            recovery.check_current_writers(self.post, Path("."), self.failure["original"])


class CrashReplayTests(unittest.TestCase):
    """Real SQLite commits/rollbacks with private filesystem rename fault injection."""
    def setUp(self):
        failure, pre, post, receipt = fixtures()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.canonical = self.root / "canonical.lock"
        self.retired = self.root / "retired.receipt"
        self.original_lock = b"owned-lock-identity"
        self.canonical.write_bytes(self.original_lock)
        self.original = failure["original"]
        self.bid = self.original["build_id"]
        self.owner = {"task_id": "repair", "run_id": "new-run", "fencing_generation": 1}
        self.request = {"build_id": self.bid, "recovery_directory": "work/recovery"}
        ref = {"path": "work/recovery/request.json", "bytes": 10, "sha256": "a" * 64}
        facts = {"epoch": recovery.validate_epoch(pre, post, self.original, receipt, post["project_root"]),
                 "original_lock": receipt, "failure": recovery.validate_failure_payload(self.original, failure["data"],
                   {k: v.encode("ascii") for k, v in failure["raw"].items()}, failure["refs"])}
        self.context = {"request": self.request, "request_ref": ref, "original_row": self.original,
                        "facts": facts, "seal_sha256": recovery.digest(facts)}
        self.args = SimpleNamespace(request="request.json", phase="inspect", repair_task="repair", repair_run="new-run",
                                    admission_transaction_id="tx", seal_sha256=None, preparation_event=None)
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        columns = [f'"{k}" '+("INTEGER" if type(v) is int or k == "exit_code" else "TEXT") for k, v in self.original.items()]
        self.db.execute("CREATE TABLE builds (" + ",".join(columns) + ")")
        self.db.execute("INSERT INTO builds VALUES (" + ",".join("?" for _ in self.original) + ")", tuple(self.original.values()))
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,agent TEXT,task_id TEXT,run_id TEXT,build_id TEXT,payload TEXT)")
        self.db.commit()
        self.probe = mock.Mock(return_value=advanced(post))
        self.failure_kind = None

        def emit(db, event_type, *, task_id, run_id, build_id, agent, payload, root):
            if payload["kind"] == self.failure_kind:
                raise RuntimeError("injected event/COMMIT boundary failure")
            return db.execute("INSERT INTO events(event_type,agent,task_id,run_id,build_id,payload) VALUES (?,?,?,?,?,?)",
                   (event_type, agent, task_id, run_id, build_id, json.dumps(payload, ensure_ascii=False))).lastrowid
        self.emit = emit
        def check(*_):
            recovery.need(self.canonical.exists() and self.canonical.read_bytes() == self.original_lock, "SIMULATED_WRONG_INODE")
        def retired(*_):
            if not self.retired.exists():
                return False
            recovery.need(self.retired.read_bytes() == self.original_lock, "SIMULATED_WRONG_RETIRED_INODE")
            return True
        def rename(*_):
            check()
            recovery.need(not self.retired.exists(), "SIMULATED_DESTINATION_EXISTS")
            self.canonical.rename(self.retired)
        for patcher in (
            mock.patch.object(recovery, "load_context", side_effect=lambda *_: deepcopy(self.context)),
            mock.patch.object(recovery, "current_owner", side_effect=lambda *_: deepcopy(self.owner)),
            mock.patch.object(recovery, "probe_current", self.probe),
            mock.patch.object(recovery, "check_original_lock", side_effect=check),
            mock.patch.object(recovery, "retired_receipt", side_effect=retired),
            mock.patch.object(recovery, "retire_original_lock", side_effect=rename),
            mock.patch.object(recovery._static_store, "emit_event", side_effect=emit),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, phase, *, commit=True):
        self.args.phase = phase
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result = recovery.transition(self.root, self.db, self.args)
            self.db.commit() if commit else self.db.rollback()
            return result
        except BaseException:
            self.db.rollback()
            raise

    def prepare(self):
        self.args.seal_sha256 = self.invoke("inspect")["seal_sha256"]
        result = self.invoke("prepare")
        self.args.preparation_event = result["event_id"]
        return result

    def row(self):
        return dict(self.db.execute("SELECT * FROM builds WHERE build_id=?", (self.bid,)).fetchone())

    def new_writer(self):
        row = dict(self.original, build_id="B-20261125T000000Z-12345678", run_id="later")
        self.db.execute("INSERT INTO builds VALUES (" + ",".join("?" for _ in row) + ")", tuple(row.values()))
        self.db.commit()
        self.canonical.write_bytes(b"NEW-LEGITIMATE-OWNER")
        return row

    def test_normal_prepare_retire_and_idempotent_replay(self):
        self.prepare()
        self.assertTrue(self.canonical.exists())
        self.assertEqual((self.row()["state"], self.row()["tokens"]), ("FAILED", 0))
        self.assertEqual(self.invoke("settle")["phase"], "SETTLED")
        self.assertEqual(self.invoke("settle")["phase"], "ALREADY_SETTLED")
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 2)

    def test_prepare_rollback_preserves_running_row_and_lock(self):
        self.args.seal_sha256 = self.context["seal_sha256"]
        self.failure_kind = recovery.PREP
        with self.assertRaises(RuntimeError):
            self.invoke("prepare")
        self.assertEqual(self.row(), self.original)
        self.assertEqual(self.canonical.read_bytes(), self.original_lock)
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 0)

    def test_committed_prepare_replays_without_second_token_release(self):
        first = self.prepare()
        second = self.invoke("prepare")
        self.assertEqual(second["phase"], "ALREADY_PREPARED")
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(self.row()["tokens"], 0)
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    def test_rename_then_event_failure_replays_with_new_writer_and_new_boot(self):
        self.prepare()
        self.failure_kind = recovery.DONE
        with self.assertRaises(RuntimeError):
            self.invoke("settle")
        self.assertTrue(self.retired.exists())
        self.assertFalse(self.canonical.exists())
        later = self.new_writer()
        self.failure_kind = None
        self.probe.side_effect = RuntimeError("a later boot must not obstruct retired-only accounting")
        self.assertEqual(self.invoke("settle")["phase"], "SETTLED")
        self.assertEqual(self.canonical.read_bytes(), b"NEW-LEGITIMATE-OWNER")
        actual = dict(self.db.execute("SELECT * FROM builds WHERE build_id=?", (later["build_id"],)).fetchone())
        self.assertEqual(actual, later)
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 2)

    def test_settled_replay_ignores_new_writer(self):
        self.prepare(); self.invoke("settle"); later = self.new_writer()
        self.assertEqual(self.invoke("settle")["phase"], "ALREADY_SETTLED")
        self.assertEqual(self.canonical.read_bytes(), b"NEW-LEGITIMATE-OWNER")
        self.assertEqual(self.db.execute("SELECT tokens FROM builds WHERE build_id=?", (later["build_id"],)).fetchone()[0], 1)

    def test_new_lawful_repair_owner_can_finish_preparation(self):
        self.prepare()
        self.owner.update(run_id="successor-run", fencing_generation=2)
        self.args.repair_run = "successor-run"
        self.assertEqual(self.invoke("settle")["phase"], "SETTLED")
        payload = json.loads(self.db.execute("SELECT payload FROM events ORDER BY event_id DESC LIMIT 1").fetchone()[0])
        self.assertEqual(payload["repair_owner"]["fencing_generation"], 2)

    def test_current_owner_rejection_cannot_release(self):
        with mock.patch.object(recovery, "current_owner", side_effect=recovery.Refused("expired current owner")):
            with self.assertRaises(recovery.Refused):
                self.invoke("inspect")
        self.assertEqual(self.row(), self.original)
        self.assertTrue(self.canonical.exists())

    def test_competing_build_refuses_before_accounting(self):
        other = dict(self.original, build_id="B-20261125T000000Z-12345678")
        self.db.execute("INSERT INTO builds VALUES (" + ",".join("?" for _ in other) + ")", tuple(other.values()))
        self.db.commit()
        with self.assertRaisesRegex(recovery.Refused, "OTHER_CURRENT_BUILD"):
            self.invoke("inspect")
        self.assertEqual(self.row(), self.original)

    def test_original_row_drift_refused(self):
        self.db.execute("UPDATE builds SET pid=123 WHERE build_id=?", (self.bid,)); self.db.commit()
        with self.assertRaisesRegex(recovery.Refused, "ROW_CAS"):
            self.invoke("inspect")
        self.assertTrue(self.canonical.exists())

    def test_incorrect_main_seal_refused(self):
        self.args.seal_sha256 = "0" * 64
        with self.assertRaisesRegex(recovery.Refused, "EXPLICIT_MAIN_SEAL"):
            self.invoke("prepare")
        self.assertEqual(self.row(), self.original)

    def test_wrong_preparation_event_refused(self):
        self.prepare(); self.args.preparation_event += 1
        with self.assertRaisesRegex(recovery.Refused, "PREPARATION_EVENT_MISMATCH"):
            self.invoke("settle")
        self.assertTrue(self.canonical.exists())

    def test_tampered_committed_recovery_scope_refused(self):
        self.prepare()
        payload = json.loads(self.db.execute("SELECT payload FROM events").fetchone()[0])
        payload["proof_kind"] = "PASS"
        self.db.execute("UPDATE events SET payload=?", (json.dumps(payload),)); self.db.commit()
        with self.assertRaisesRegex(recovery.Refused, "EVENT_CHAIN_CHANGED"):
            self.invoke("settle")
        self.assertTrue(self.canonical.exists())




class RecoveryOwnerCallerTests(unittest.TestCase):
    """Small real caller/owner checks, without live leases or database files."""

    def test_binary_probe_rejects_unproved_request_via_record_owner(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE builds(build_id TEXT, provenance_status TEXT, task_id TEXT, "
                   "build_kind TEXT, validated_target TEXT, source_fingerprint TEXT, "
                   "source_request_id TEXT, source_request_sha256 TEXT, request_path TEXT)")
        db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?)",
                   (binary.OBSERVER, "", "", "", "", "", "", "", ""))
        with tempfile.TemporaryDirectory(prefix="binary-request-owner-") as temporary:
            with mock.patch.object(binary.lineage_reads.io, "_open_db", return_value=db):
                with mock.patch.object(binary.lineage_reads.io, "read_ref",
                                       side_effect=AssertionError("no archive reads")):
                    with self.assertRaisesRegex(ValueError, "ORIGINAL_AUTHORIZED_PROBE"):
                        binary.decode(Path(temporary),
                                      {"build_id": binary.OBSERVER, "stdout": binary.O_OUT},
                                      {"values": binary.VALUES})
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")

    def test_repair_clock_order_uses_actual_input_owner_after_local_alias(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE tasks(task_id TEXT, owner_run_id TEXT, jsonl_raw TEXT)")
        db.execute("CREATE TABLE events(event_id INTEGER, event_type TEXT, task_id TEXT, "
                   "run_id TEXT, agent TEXT, payload TEXT, ts TEXT)")
        admitted = {"write_set": ["work/synthetic"]}
        db.execute("INSERT INTO tasks VALUES(?,?,?)",
                   (coefficient.REPAIR, coefficient.RUN, json.dumps(admitted)))
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?)", [
            (1, "CLAIM", coefficient.REPAIR, coefficient.RUN, coefficient.WORKER, "{}",
             "2026-11-29T00:00:01+00:00"),
            (3, "PROGRESS", coefficient.REPAIR, coefficient.RUN, "", '{"state":"RUNNING"}',
             "2026-11-29T00:00:03+00:00"),
        ])
        owner = {
            "worker_id": coefficient.WORKER, "lease_id": coefficient.LEASE,
            "slot_id": coefficient.SLOT, "outbox_id": coefficient.OUTBOX,
            "fencing_generation": 0, "attempt_id": "ATTEMPT-" + coefficient.RUN,
            "write_paths": ["work/synthetic"], "slot_claim": {"event_id": 2},
            "issued_at": "2026-11-29T00:00:00+00:00",
            "acked_at": "2026-11-29T00:00:02+00:00",
            "expires_at_at_registration": "2026-11-29T00:01:00+00:00",
        }
        # Lease authentication is outside this fixture. Contract equality, SQL,
        # event order and the actual input-owner time parser all remain real.
        with mock.patch.object(coefficient.registration, "live_owner", return_value=owner):
            result = coefficient.current_repair_owner(Path("."), db, admitted)
            self.assertEqual(result, {k: v for k, v in owner.items()
                                      if k != "expires_at_at_registration"})
            owner["acked_at"] = "2026-11-29T00:00:02"
            with self.assertRaisesRegex(ValueError, "TIME_ZONE"):
                coefficient.current_repair_owner(Path("."), db, admitted)


if __name__ == "__main__":
    unittest.main(verbosity=2)
