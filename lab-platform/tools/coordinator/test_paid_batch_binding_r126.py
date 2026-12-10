"""Retired Main batch selection and immutable historical source readers.

All former native producer tests are preserved in the exact preimage. Current
tests reject that selector before any owner/database/process and retain source
generation checks. No native process, Job or production database is used.
"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import os
import json
import sqlite3
from contextlib import closing
import tempfile
import threading
import unittest

import build_runner
import builds
import build_dispatch

IDS = ("B-20261122T000001Z-aabbcc01", "B-20261122T000002Z-aabbcc02")
TARGET = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"


class GroupFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.code = Path(build_runner.__file__).resolve().parent
        self.group = build_runner._r126_broker_binding()

    def test_legacy_paid_selector_refused_before_owner_database_or_process(self):
        for ids in (IDS, (IDS[0],), (IDS[0], IDS[0])):
            with self.subTest(ids=ids):
                args = SimpleNamespace(root=self.root, db=self.db, actor="main",
                    _control_plane="main", paid_batch_build_id=ids, wait=True)
                with patch.object(builds, "connect") as conn, \
                     patch.object(builds, "ingest_pending_build_requests") as ingest, \
                     patch.object(build_runner, "_r126_broker_binding") as owner, \
                     patch.object(build_dispatch, "_build_drain") as drain, \
                     patch.object(builds.subprocess, "Popen") as child, \
                     patch.object(builds, "emit_err") as diagnostic:
                    self.assertEqual(build_dispatch.cmd_build_drain(args), builds.CLAIM_FAIL)
                conn.assert_not_called()
                ingest.assert_not_called()
                owner.assert_not_called()
                drain.assert_not_called()
                child.assert_not_called()
                diagnostic.assert_called_once_with(
                    "BUILD_DRAIN_REFUSED=OWNED_STANDALONE_REQUIRED:LEGACY_PAID_BATCH")

    def test_frozen_kernel_context_is_shared_without_producer_to_binder_import(self):
        kernel = self.group.producer()._paid_batch_provider()
        self.assertEqual(Path(kernel.__file__).name, "bounded_paid_input_batch_r126.py")
        self.assertIs(kernel, self.group.base)
        for name in ("ACTIVE", "READER", "CLIENT", "SharedMaps", "process_created", "original_descriptor"):
            self.assertIs(getattr(kernel, name), getattr(self.group, name))

    def test_current_sources_bind_recorded_generation(self):
        import scoped_native_runtime as runtime
        recorded = self.group.sources()
        root = self.code.parents[1]
        generation = [self.group.leaf.file_bytes(root, root / name)[1]
                      for name in runtime.CURRENT_INPUTS]
        self.assertEqual(self.group.recorded_sources(recorded + generation), recorded)
        # The four-file current subset cannot claim an historical generation.
        with self.assertRaises(ValueError):
            self.group.recorded_sources(recorded)
        changed = [dict(ref) for ref in recorded + generation]
        changed[0]["sha256"] = build_runner._R126_MODULES["scoped_leaf_producer_r126"]
        with self.assertRaises(ValueError):
            self.group.recorded_sources(changed)

    def test_legacy_vector_is_retained_and_new_vector_distinct(self):
        old=build_runner._active_ordinary_lean_inputs("LEAN_FRESH_ARTIFACT",TARGET)
        new=build_runner._active_ordinary_lean_inputs("LEAN_FRESH_ARTIFACT",TARGET,named_r126=True)
        self.assertNotIn(self.group.INPUTS[1],old)
        self.assertTrue(set(self.group.INPUTS)<=set(new))
        self.assertEqual(old[-1],new[-1])
        import scoped_native_runtime as runtime
        current = runtime.broker_modules()
        self.assertEqual([r["sha256"] for r in self.group.sources()],
                         [current["scoped_leaf_producer_r126"],
                          current["paid_batch_binding_r126"],
                          current["bounded_paid_input_batch_r126"],
                          current["science_native_grant_r131"]])
        self.assertEqual(self.group.PROVIDER_SHA,
                         "d6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf")
        self.assertNotEqual(current["bounded_paid_input_batch_r126"], self.group.PROVIDER_SHA)




class R126ExecutionOwnership(unittest.TestCase):
    def test_original_grant_state_reaches_real_lock_owner_and_rejects_changed_identity(self):
        import hashlib
        from datetime import datetime, timedelta, timezone
        import lean_resource_lock as lock_owner
        import native_grant_evidence as grant_owner
        import owned_native_records as records
        import paid_batch_binding_r126 as binding
        producer = binding.producer()
        self.assertIs(producer.check_lock, grant_owner.check_lock)
        sources = binding.sources()
        for named_broker in (True, False):
            with self.subTest(named_broker=named_broker), tempfile.TemporaryDirectory(
                    prefix="original-grant-lock-") as folder:
                root = Path(folder).resolve()
                path = root / ".coord/state.sqlite"
                path.parent.mkdir()
                bid, task, run = IDS[0], "TASK-LOCK-SYNTHETIC", "RUN-LOCK-SYNTHETIC"
                worker, lease = "WORKER-LOCK-SYNTHETIC", "LEASE-LOCK-SYNTHETIC"
                fingerprint = json.dumps({"direct_inputs": []})
                row = dict(build_id=bid, build_kind="LEAN_FRESH_ARTIFACT",
                    validated_target=TARGET, command_origin="MAIN_CANONICAL_BUILDER",
                    content_key=binding.digest(json.loads(fingerprint)),
                    source_fingerprint="a" * 64, task_id=task, run_id=run,
                    worker_id="" if named_broker else worker,
                    lease_id="" if named_broker else lease,
                    source_request_id="REQUEST-LOCK-SYNTHETIC",
                    provenance_status="MAIN_STRUCTURED_VALIDATED" if named_broker
                        else "LEASE_AND_SCOPE_VALIDATED",
                    content_fingerprint=fingerprint, request_path="",
                    cmd=json.dumps(["SCOPED_NATIVE_LEAF_V1", TARGET]),
                    pid=os.getpid(), state="RUNNING", tokens=1, resource_class="B2",
                    **{"class": "B2"})
                request = dict(schema_version="MAIN_STRUCTURED_BUILD_REQUEST_V1",
                    request_id=row["source_request_id"], task_id=task, run_id=run,
                    build_kind=row["build_kind"], validated_target=TARGET,
                    source_fingerprint=row["source_fingerprint"])
                row["source_request_sha256"] = hashlib.sha256(json.dumps(
                    request, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":")).encode("utf-8")).hexdigest()
                lock = root / "tools/coordinator/.lean_resource.lock"
                lock.parent.mkdir(parents=True)
                holder = "BUILD:" + bid + ":B2"
                lock.write_bytes(holder.encode("utf-8"))
                st = lock.stat()
                # Synthetic archived grant data; no production acquisition is claimed.
                receipt = dict(lock_owner.receipt_from_snapshot(holder.encode("utf-8"),
                    (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)),
                    evidence_kind="ACQUIRED_HANDLE")
                with closing(sqlite3.connect(path)) as db, db:
                    db.row_factory = sqlite3.Row
                    db.execute("CREATE TABLE builds(" + ",".join('"' + key + '" ' +
                        ("INTEGER" if type(value) is int else "TEXT")
                        for key, value in row.items()) + ")")
                    db.execute("INSERT INTO builds VALUES(" +
                        ",".join("?" for _ in row) + ")", tuple(row.values()))
                    db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,build_id TEXT,"
                        "task_id TEXT,run_id TEXT,agent TEXT,event_type TEXT,payload TEXT)")
                    db.execute("CREATE TABLE tasks(task_id TEXT,state TEXT,owner_run_id TEXT,owner_role TEXT)")
                    db.execute("INSERT INTO tasks VALUES(?,?,?,?)", (task, "RUNNING", run, "CHILD_WORKER"))
                    db.execute("CREATE TABLE worker_leases(task_id TEXT,run_id TEXT,worker_id TEXT,"
                        "lease_id TEXT,attempt_id TEXT,fencing_generation INTEGER,state TEXT,"
                        "expires_at TEXT,invalidated_at TEXT)")
                    db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?)",
                        (task, run, worker, lease, "ATTEMPT-LOCK-SYNTHETIC", 1, "ACTIVE",
                         (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), None))
                    db.execute("CREATE TABLE task_fencing(task_id TEXT,current_attempt_id TEXT,"
                        "fencing_generation INTEGER)")
                    db.execute("INSERT INTO task_fencing VALUES(?,?,?)",
                        (task, "ATTEMPT-LOCK-SYNTHETIC", 1))
                    db.execute("CREATE TABLE agent_slots(task_id TEXT,slot_id TEXT,holder TEXT,state TEXT)")
                    db.execute("INSERT INTO agent_slots VALUES(?,?,?,?)", (task, "SLOT-SYNTHETIC", worker, "HELD"))
                    db.execute("CREATE TABLE spawn_outbox(task_id TEXT,slot_id TEXT,outbox_id TEXT,"
                        "host_actor_id TEXT,state TEXT)")
                    db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?)",
                        (task, "SLOT-SYNTHETIC", "OUT-SYNTHETIC", worker, "ACKED"))
                    request_payload = {key: row[key] for key in (
                        "content_key", "build_kind", "validated_target", "command_origin")}
                    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",
                        (1, bid, task, run, "", "BUILD_REQUEST", json.dumps(request_payload)))
                    live = binding.live_owner(db, task, run)
                    authority = SimpleNamespace(check=Mock(), current_source=Mock(return_value=sources[0]),
                        producer_source=sources[0], binding=live, _failure=None, pid=os.getpid(), _lock=threading.Lock())
                    witness = (binding.request_witness(db, root, row) if named_broker
                        else binding.base.fence(db, row))
                    descriptor = dict(schema=binding.SCHEMA, broker_sources=sources,
                        producer_source=sources[0], authority=live, owner=witness,
                        requests={bid: witness})
                    payload = dict(paid_input_batch=descriptor, resource_lock_receipt=receipt,
                        drain=True, **{"class": "B2"})
                    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",
                        (2, bid, task, run, "", "BUILD_GRANTED", json.dumps(payload)))
                job = records.ordinary_job_context(row)
                reader = binding.grant_state if named_broker else binding.base.grant_state
                self.assertEqual(reader(root, job, descriptor, row["pid"], authority), (2, []))
                # The actual original-grant reader passes this changed receipt to
                # the actual check_lock owner, which must reject the identity.
                changed = json.loads(json.dumps(payload))
                changed["resource_lock_receipt"]["identity"]["ino"] ^= 1
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE events SET payload=? WHERE event_id=2", (json.dumps(changed),))
                with self.assertRaisesRegex(ValueError, "ORIGINAL_LOCK_IDENTITY"):
                    reader(root, job, descriptor, row["pid"], authority)
                self.assertLess(path.stat().st_size, 1 << 20)

if __name__ == "__main__":
    unittest.main()
