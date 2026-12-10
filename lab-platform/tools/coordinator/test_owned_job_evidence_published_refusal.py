"""Private synthetic early-refusal regressions; no production DB or native launch.

The public evidence reader, grant/authority validation, source checks and file
identity checks are real. Only the canonical installation-root assertion is
redirected to this private fixture. All process/Job records are explicitly
synthetic and confer no native, resource, compilation or mathematical credit.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import core
import leaf_command_profile as commands
import lean_resource_lock as locks
import owned_job_evidence as evidence
import owned_job_production_protocol as protocol
import owned_native_inputs as native_inputs
import owned_native_records as records
import test_build_input_manifest as manifest_tests


@unittest.skipUnless(os.name == "nt", "private original-file identity fixture uses Windows")
class PublishedPreJobRefusalTests(unittest.TestCase):
    def setUp(self):
        self.files = manifest_tests.ManifestTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        _basis, _manifest, args = self.files.prepare()
        self.binding = inputs.task_binding({
            "schema": inputs.TASK_SCHEMA, "manifest": args["manifest_reference"],
            "basis": args["basis_reference"], "setup": args["setup_reference"],
            "basis_authority": {"event_id": 1, "event_sha256": "d" * 64}})
        self.row = {
            "build_id": "B-20261124T180000Z-01234567", "build_kind": "LAKE_MODULE", "class": "B2",
            "validated_target": self.files.target, "command_origin": "MAIN_CANONICAL_BUILDER",
            "content_key": "synthetic-published-refusal", "content_fingerprint": '{"synthetic":"early-refusal"}',
            "source_fingerprint": inputs.root_reference(self.root, self.files.source)["sha256"],
            "task_id": "TASK-PUBLISHED-PRIVATE", "run_id": "RUN-PUBLISHED-PRIVATE",
            "worker_id": "WORKER-PUBLISHED-PRIVATE", "lease_id": "LEASE-PUBLISHED-PRIVATE",
            "source_request_id": "BR-PUBLISHED-PRIVATE", "source_request_sha256": "a" * 64,
            "provenance_status": "LEASE_AND_SCOPE_VALIDATED", "state": "RUNNING",
            "tokens": 1, "exit_code": None, "pid": 1001,
            "cmd": json.dumps(["lake", "build", self.files.target])}
        self.job = records.job_context(self.row)
        self.paths = records._owned_lean_paths(self.root, self.job["build_id"])
        self.paths["metadata"].parent.mkdir(parents=True)
        self.profile = commands.canonical_leaf_command(
            self.root, build_id=self.job["build_id"], build_kind="LAKE_MODULE",
            target=self.files.target, source=inputs.root_reference(self.root, self.files.source),
            setup=self.binding["setup"], is_module=False)
        self.canonical = self.root / self.profile["published_paths"]["olean"]
        self.files.write(self.canonical, b"private preexisting artifact; not a Lean certificate")
        self.files.write(self.root / "config/coordinator.toml",
                         core.PROBE_MINIMAL_CONFIG.format(workers=1).encode("utf-8"))
        relatives = native_inputs._owned_lean_inputs(
            "LAKE_MODULE", self.files.target, certification=self.binding)
        self.causal = tuple(evidence._PUBLISHED_REFUSAL_CAUSAL_SOURCES)
        for relative in relatives:
            path = self.root / relative
            if relative in self.causal:
                self.files.write(path, (Path(__file__).parent / path.name).read_bytes())
            elif not path.exists():
                self.files.write(path, ("private inert input: " + relative + "\n").encode("utf-8"))
        refs = [inputs.root_reference(self.root, self.root / relative) for relative in relatives]
        owner = {key: self.job[key] for key in ("task_id", "run_id", "worker_id", "lease_id")}
        owner.update(fencing_generation=0, attempt_id="ATTEMPT-PUBLISHED-PRIVATE",
                     owner_role="CHILD_WORKER", admission_transaction_id="TX-PUBLISHED-PRIVATE",
                     task_contract_sha256="d" * 64)
        self.canonical_lock = locks.build_lock_path(self.root)
        self.canonical_lock.parent.mkdir(parents=True, exist_ok=True)
        # A newly synthesized empty 8 KiB ledger serves only the real lock guard.
        # Original grant evidence below remains in a separate :memory: database.
        private_db = self.root / ".coord/state.sqlite"
        with sqlite3.connect(private_db) as private_conn:
            private_conn.execute("CREATE TABLE builds(build_id TEXT,state TEXT,tokens INTEGER,build_kind TEXT)")
        self.assertLess(private_db.stat().st_size, 1 << 20)
        lock = locks.acquire(self.canonical_lock, "BUILD:" + self.job["build_id"] + ":B2")
        self.assertIsNotNone(lock)
        lease = {key: owner[key] for key in
                 ("task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation")}
        lease.update(state="ACTIVE", invalidated_at=None, issued_at="2026-11-24T18:00:00+00:00",
            expires_at="2026-11-24T19:00:00+00:00",
            host_slot={"outbox_id": "OUT-PRIVATE", "slot_id": "SLOT-PRIVATE",
                "attempt_id": owner["attempt_id"], "host_actor_id": owner["worker_id"],
                "outbox_state": "ACKED", "task_id": owner["task_id"],
                "holder": owner["run_id"], "slot_state": "HELD"})
        authority = {"owner": owner, "fence_record": None, "lease": lease,
            "build": dict(self.row, pid=None), "original_lock": lock, "inputs": refs,
            "policy": next(ref for ref in refs if ref["path"] == "config/coordinator.toml")}
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts TEXT,event_type TEXT,"
                          "task_id TEXT,run_id TEXT,build_id TEXT,agent TEXT,payload TEXT)")
        payload = {"ordinary_execution_protocol": protocol.SCHEMA,
            "ordinary_runner_mode": records.OWNED_LEAN_MODE, "class": "B2",
            "tokens": 1, "drain": True, "resource_lock_receipt": lock}
        self.conn.execute("INSERT INTO events VALUES(1,?,'BUILD_GRANTED',?,?,?,'main',?)",
            ("2026-11-24T18:00:00+00:00", owner["task_id"], owner["run_id"],
             self.job["build_id"], json.dumps(payload)))
        grant = dict(self.conn.execute("SELECT * FROM events").fetchone())
        before = {"schema": "OWNED_JOB_MAIN_PRELAUNCH_AUTHORITY_V1", "job": self.job,
            "authority": authority, "grant": grant,
            "resource_budget": {"RESERVE_PHYSICAL_BYTES": 3 << 30, "RESERVE_COMMIT_BYTES": 4 << 30,
                                "RESERVE_DISK_BYTES": 2 << 30},
            "observed_at_utc": "2026-11-24T18:00:01+00:00"}
        executable = str(Path(sys.executable).resolve())
        command = [executable, "-B", "-X", "utf8", str(self.root / "tools/coordinator/build_runner.py"),
            str(self.paths["rc"]), json.dumps(self.job["command"], ensure_ascii=True),
            "MAIN_CANONICAL_BUILDER", records.OWNED_LEAN_MODE,
            json.dumps(self.job, ensure_ascii=True, sort_keys=True)]
        nonce = "c" * 32
        context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": self.job,
            "cwd": str(self.root), "supervisor_command": command, "controller_pid": 1000,
            "wait_sync": True, "observation_grant_sha256": None, "inputs_before": refs,
            "owner": owner, "original_lock": lock, "prelaunch_authority": None, "nonce": nonce,
            "job_name": "Local\\FPG.production." + protocol.digest(self.job)[:16] + "." + nonce,
            "native_identity_scope": "ORIGINAL_POPEN_SUPERVISOR_AND_RETAINED_NAMED_WORKLOAD_JOB",
            "input_profile": native_inputs.OWNED_LEAN_INPUT_PROFILE,
            "certification_inputs": self.binding, "command_profile": self.profile}
        created = core.datetime(2026, 11, 24, 18, 0, 2, 500000, tzinfo=core.timezone.utc)
        delta = created - core.datetime(1601, 1, 1, tzinfo=core.timezone.utc)
        ticks = ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 10
        identity = {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
            "pid": 1001, "creation_filetime_100ns": ticks, "image_path": executable,
            "observed_at_utc": "2026-11-24T18:00:03+00:00", "basis": "ORIGINAL_POPEN_HANDLE"}
        launch = {"schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3", "context_sha256": None,
            "supervisor_pid": 1001, "native_identity": identity,
            "popen_before_utc": "2026-11-24T18:00:02+00:00",
            "popen_after_utc": "2026-11-24T18:00:03+00:00"}
        chain = {"schema": "ORDINARY_LEAN_MAIN_OWNED_JOB_CHAIN_V1",
            "protocol_schema": protocol.SCHEMA, "nonce": nonce, "job_name": context["job_name"],
            "phase": "WAITING_JOB", "peer_closed": True, "main_closure": None,
            **{key: None for key in ("go", "job_offer_sha256", "launch_offer_sha256", "main_ack",
                "main_custody", "main_empty_custody", "main_job_held", "main_job_offer",
                "main_leaf_wait", "runner_terminal")}}
        controller = {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": self.job,
            "state": "WAITED", "context": None, "launch": None, "handoff": None, "original_wait": None,
            "supervisor_pid": 1001, "supervisor_creation_identity": identity,
            "popen_after_utc": launch["popen_after_utc"], "finished_at_utc": "2026-11-24T18:00:05+00:00",
            "actual_supervisor_exit_code": 2, "popen_entered": True, "pid_committed": True,
            "errors": [{"exception": "ValueError",
                "message": "ORDINARY_LEAN_V2:V3_RESOURCE_ONLY_ORIGINAL_CUSTODY_REQUIRED",
                "stage": "MAIN_RESOURCE_TERMINAL_DURABILITY"}],
            "wait_timeout_count": 0, "build_observation": None, "inputs_after": refs,
            "owned_job": chain, "native_identity_scope": context["native_identity_scope"],
            "resource_quiescence_qualified": False, "runtime_qualified": False, "baseline_qualified": False,
            "resource_terminal": None, "leaf_publication": None,
            "teardown": {"job_handles_closed": True, "input_guard_closed": True}}
        values = {"prelaunch_authority": before, "context": context, "supervisor_launch": launch,
            "controller": controller,
            "controller_wait": {"schema": "ORDINARY_LEAN_CONTROLLER_WAIT_V3",
                "context_sha256": None, "supervisor_pid": 1001, "creation_filetime_100ns": ticks,
                "actual_supervisor_exit_code": 2, "basis": "ORIGINAL_POPEN_WAIT",
                "returncode_kind": "ACTUAL_SUPERVISOR_EXIT"},
            "main_closure": {"schema": "OWNED_JOB_MAIN_CLOSURE_V1", "actual_supervisor_exit_code": 2,
                "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY", "verified_empty": False}}
        self.docs = {key: copy.deepcopy(value) for key, value in values.items()}
        self.paths["supervisor_stdout"].write_bytes(b"")
        self.paths["supervisor_stderr"].write_bytes(b"OWNED_LEAN_SUPERVISOR_EXCEPTION=" +
            inputs.canonical({"exception": "ValueError",
                "message": "EXPLICIT_LEAF_EVIDENCE:PUBLISHED_TARGET_ALREADY_EXISTS",
                "stage": "OWNED_LEAN_SUPERVISOR"}))
        self.paths["pending_rc"].write_bytes(b"2")
        os.link(self.paths["pending_rc"], self.paths["rc"])
        self._seal()
        self.baseline = copy.deepcopy(self.docs)
        origin = patch.object(records, "check_source_origin",
            side_effect=lambda root: self.assertEqual(Path(root), self.root))
        origin.start()
        self.addCleanup(origin.stop)

    def _write(self, key):
        self.paths[key].write_bytes(inputs.canonical(self.docs[key]))
        return inputs.root_reference(self.root, self.paths[key])

    def _seal(self):
        docs = self.docs
        docs["context"]["prelaunch_authority"] = self._write("prelaunch_authority")
        context = self._write("context")
        docs["supervisor_launch"]["context_sha256"] = context["sha256"]
        launch = self._write("supervisor_launch")
        docs["controller_wait"]["context_sha256"] = context["sha256"]
        wait = self._write("controller_wait")
        closure = self._write("main_closure")
        docs["controller"].update(context=context, launch=launch, original_wait=wait)
        docs["controller"]["owned_job"]["main_closure"] = closure
        self._write("controller")

    def _read(self, *, row=None, supervisor_rc=2):
        return evidence.read_resource_interval(self.root, self.row if row is None else row,
                                              supervisor_rc, conn=self.conn)

    def _refused(self):
        result = self._read()
        self.assertFalse(result["resource_terminal"], result)
        self.assertIsNone(result["child_pid"])
        self.assertIsNone(result["child_returncode"])

    def _mutations(self, cases):
        for record, keys, value in cases:
            with self.subTest(record=record, keys=keys):
                self.docs = copy.deepcopy(self.baseline)
                node = self.docs[record]
                for key in keys[:-1]:
                    node = node[key]
                node[keys[-1]] = value
                self._seal()
                self._refused()
        self.docs = copy.deepcopy(self.baseline)
        self._seal()

    def test_public_reader_accepts_only_failure_and_writes_nothing(self):
        before = {p.name: p.read_bytes() for p in self.paths["rc"].parent.iterdir()}
        changes = self.conn.total_changes
        old = self.canonical.read_bytes()
        result = self._read()
        self.assertTrue(result["resource_terminal"], result)
        self.assertEqual(result["actual_supervisor_exit_code"], 2)
        self.assertIsNone(result["child_pid"])
        self.assertIsNone(result["child_returncode"])
        self.assertEqual(result["proof_kind"], "NONE")
        for key in ("historical_verified_empty", "resource_quiescence_qualified",
                    "mathematical_pass", "runtime_qualified", "baseline_qualified"):
            self.assertIs(result[key], False)
        self.assertEqual(result["terminal_reference"], inputs.root_reference(self.root, self.paths["controller_wait"]))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.paths["rc"].parent.iterdir()})
        self.assertEqual(old, self.canonical.read_bytes())
        self.assertEqual(changes, self.conn.total_changes)

    def test_failed_accounting_replay_needs_no_current_task_or_lease(self):
        first = self._read()
        self.assertTrue(first["resource_terminal"], first)
        failed = dict(self.row, state="FAILED", tokens=0, exit_code=None, finished_at="2026-11-24T18:01:00+00:00")
        self.assertEqual(self._read(row=failed), first)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_other_build_class_or_unbound_profile_is_rejected(self):
        self.assertFalse(self._read(row=dict(self.row, **{"class": "B1"}))["resource_terminal"])
        self._mutations([("context", ("command_profile", "build_id"), "B-foreign"),
                         ("context", ("command_profile", "schema"), commands.RECOMPILE_SCHEMA)])

    def test_missing_profile_is_rejected(self):
        del self.docs["context"]["certification_inputs"]
        del self.docs["context"]["command_profile"]
        self._seal()
        self._refused()

    def test_exact_supervisor_exception_is_required(self):
        original = self.paths["supervisor_stderr"].read_bytes()
        for raw in (b"", original.replace(b"PUBLISHED_TARGET_ALREADY_EXISTS", b"PREEXISTING_EVIDENCE"),
                    original.replace(b"OWNED_LEAN_SUPERVISOR", b"AFTER_NATIVE_GO"),
                    b"unrelated prefix " + original):
            with self.subTest(raw=raw[:50]):
                self.paths["supervisor_stderr"].write_bytes(raw)
                self._refused()

    def test_supervisor_rc_is_never_a_child_result(self):
        for rc in (0, 1, True, -9):
            with self.subTest(rc=rc):
                self.assertFalse(self._read(supervisor_rc=rc)["resource_terminal"])
        self.paths["pending_rc"].write_bytes(b"0")
        self._refused()

    def test_atomic_rc_requires_the_same_original_inode(self):
        self.paths["rc"].unlink()
        self.paths["rc"].write_bytes(b"2")
        self._refused()

    def test_nonempty_supervisor_stdout_is_rejected(self):
        self.paths["supervisor_stdout"].write_bytes(b"unexpected launch output")
        self._refused()

    def test_original_wait_and_pid_creation_identity_are_bound(self):
        self._mutations([
            ("supervisor_launch", ("native_identity", "creation_filetime_100ns"), 1),
            ("supervisor_launch", ("native_identity", "pid"), 1002),
            ("controller_wait", ("creation_filetime_100ns",), 1),
            ("controller_wait", ("supervisor_pid",), 1002),
            ("controller_wait", ("basis",), "CURRENT_PID_POLL"),
            ("controller_wait", ("actual_supervisor_exit_code",), 2.0)])

    def test_original_grant_author_is_required(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=1")
        self._refused()

    def test_original_owner_host_slot_and_lock_are_bound(self):
        self._mutations([
            ("prelaunch_authority", ("authority", "owner", "worker_id"), "FOREIGN"),
            ("prelaunch_authority", ("authority", "lease", "host_slot", "holder"), "FOREIGN"),
            ("prelaunch_authority", ("authority", "build", "pid"), 1001),
            ("context", ("original_lock", "identity", "ino"), 999)])

    def test_controller_after_vector_and_launch_ref_are_bound(self):
        self._mutations([
            ("controller", ("inputs_after", -1, "sha256"), "0" * 64),
            ("controller", ("supervisor_creation_identity", "creation_filetime_100ns"), 1),
            ("controller", ("popen_after_utc",), "2026-11-24T18:00:01+00:00"),
            ("controller", ("pid_committed",), False)])

    def test_no_job_or_go_or_leaf_can_be_claimed(self):
        self._mutations([
            ("controller", ("owned_job", "go"), {"resumed": True}),
            ("controller", ("owned_job", "main_job_offer"), {"created": True}),
            ("controller", ("owned_job", "main_leaf_wait"), {"returncode": 0}),
            ("controller", ("owned_job", "phase"), "RUNNING"),
            ("controller", ("owned_job", "peer_closed"), False)])

    def test_empty_job_publication_and_qualification_cannot_be_invented(self):
        self._mutations([
            ("main_closure", ("verified_empty",), True),
            ("controller", ("leaf_publication",), {"published": True}),
            ("controller", ("resource_quiescence_qualified",), True),
            ("controller", ("runtime_qualified",), True),
            ("controller", ("baseline_qualified",), True),
            ("controller", ("build_observation",), {"accepted": True})])

    def test_all_native_and_explicit_sidecars_are_rejected(self):
        forbidden = set(self.paths) - set(evidence._PUBLISHED_REFUSAL_FILES) - {"retired_lock"}
        candidates = [self.paths[key] for key in sorted(forbidden)]
        candidates += [Path(str(self.paths["rc"])[:-3] + suffix) for suffix in
                       (".explicit.before.json", ".explicit.source.lean", ".explicit.outputs.json",
                        ".explicit.publication.json", ".unexpected.json")]
        for path in candidates:
            with self.subTest(path=path.name):
                path.write_bytes(b"")
                try:
                    self._refused()
                finally:
                    path.unlink()

    def test_staged_output_is_rejected(self):
        staged = self.root / self.profile["output_paths"]["olean"]
        self.files.write(staged, b"unexpected native result")
        self._refused()

    def test_each_original_causal_source_is_rechecked(self):
        for relative in self.causal:
            with self.subTest(source=relative):
                path = self.root / relative
                raw, stamp = path.read_bytes(), path.stat()
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                try:
                    self._refused()
                finally:
                    path.write_bytes(raw)
                    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))

    def test_guard_order_rejects_job_before_publication_check(self):
        runner = (self.root / "tools/coordinator/build_runner.py").read_text(encoding="utf-8")
        leaf = (self.root / "tools/coordinator/leaf_compilation_evidence.py").read_text(encoding="utf-8")
        left, right = "module_prepared = explicit_leaf.prepare(", "backend = owned_backend.ProductionNamedJob()"
        runner = runner.replace(left, "TEMP-MARKER").replace(right, left).replace("TEMP-MARKER", right)
        with self.assertRaises(ValueError):
            evidence._published_refusal_source_order(runner, leaf)

    def test_guard_order_rejects_snapshot_before_publication_check(self):
        runner = (self.root / "tools/coordinator/build_runner.py").read_text(encoding="utf-8")
        leaf = (self.root / "tools/coordinator/leaf_compilation_evidence.py").read_text(encoding="utf-8")
        left, right = '"PUBLISHED_TARGET_ALREADY_EXISTS"', "snapshot = persist("
        leaf = leaf.replace(left, "TEMP-MARKER").replace(right, left).replace("TEMP-MARKER", right)
        with self.assertRaises(ValueError):
            evidence._published_refusal_source_order(runner, leaf)

    def test_observation_time_and_controller_shape_are_strict(self):
        self._mutations([
            ("controller", ("finished_at_utc",), "2026-11-24T17:00:00+00:00"),
            ("controller", ("wait_timeout_count",), True),
            ("controller", ("errors",), []),
            ("controller", ("teardown", "input_guard_closed"), False)])

    def test_late_sidecar_is_rejected_on_final_recheck(self):
        original = evidence.evidence_io._ordinary_lean_read
        count = 0
        def read(root, path, *args, **kwargs):
            nonlocal count
            value = original(root, path, *args, **kwargs)
            if Path(path) == self.paths["controller"]:
                count += 1
                if count == 2:
                    self.paths["launch"].write_bytes(b"late conflicting launch")
            return value
        with patch.object(evidence.evidence_io, "_ordinary_lean_read", side_effect=read):
            self._refused()

    def test_evidence_content_drift_during_recheck_is_rejected(self):
        original = evidence.evidence_io._ordinary_lean_read
        count = 0
        def read(root, path, *args, **kwargs):
            nonlocal count
            if Path(path) == self.paths["controller"]:
                count += 1
                if count == 2:
                    self.paths["controller"].write_bytes(self.paths["controller"].read_bytes() + b" ")
            return original(root, path, *args, **kwargs)
        with patch.object(evidence.evidence_io, "_ordinary_lean_read", side_effect=read):
            self._refused()

    def test_real_original_inode_retirement_replays_only_failed_row(self):
        first = self._read()
        self.assertTrue(first["resource_terminal"], first)
        os.rename(self.canonical_lock, self.paths["retired_lock"])
        self._refused()
        failed = dict(self.row, state="FAILED", tokens=0, exit_code=None, finished_at="2026-11-24T18:01:00+00:00")
        self.assertEqual(self._read(row=failed), first)

    def test_replacement_retired_inode_is_rejected(self):
        raw = self.canonical_lock.read_bytes()
        self.paths["retired_lock"].write_bytes(raw)
        failed = dict(self.row, state="FAILED", tokens=0, exit_code=None, finished_at="2026-11-24T18:01:00+00:00")
        self.assertFalse(self._read(row=failed)["resource_terminal"])


if __name__ == "__main__":
    unittest.main()
