"""Original V2 guards on private files and a tiny SQLite ledger; no Lean execution.

The process identities below are schema fixtures, not observations of a real
Windows process. No test grants mathematical or native-execution credit.
"""
from __future__ import annotations

import ast
import copy
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import build_evidence_io as io
import build_resources as resources
import legacy_native_evidence as evidence
import legacy_native_protocol as wire
import owned_native_records as records


class OriginalFixture:
    def __init__(self, root):
        self.root = root.resolve()
        self.bid = "B-20261128T000000Z-12345678"
        self.target = "work/session/private-v2-fixture/probe.lean"
        self.paths = records._ordinary_lean_paths(self.root, self.bid)
        for p in (*resources.LEGACY_RUNNER_INPUTS, self.target):
            self.write(p, ("fixture:" + p + "\n").encode())
        self.inputs = [self.ref(p) for p in (*resources.LEGACY_RUNNER_INPUTS, self.target)]
        self.command = ["lake", "env", "lean", self.target]
        self.exe = str(self.root / "fake-lake.exe")
        self.row = dict(build_id=self.bid, build_kind="LEAN_FILE", validated_target=self.target,
            command_origin="MAIN_CANONICAL_BUILDER", **{"class": "B1"}, content_key="c" * 64,
            source_fingerprint=self.inputs[-1]["sha256"], task_id="TASK-PRIVATE-FIXTURE", run_id="RUN-PRIVATE",
            worker_id="", lease_id="", source_request_id="", source_request_sha256="",
            provenance_status="MAIN_STRUCTURED_VALIDATED", content_fingerprint="{}",
            cmd=json.dumps(self.command), pid=1101)
        self.job = wire.job_context(self.row)
        self.subject = dict(schema=wire.ORDINARY_LEAN_SUBJECT_SCHEMA, mode=wire.ORDINARY_LEAN_MODE,
            job=self.job, canonical_command=self.command, actual_command=[self.exe, *self.command[1:]],
            cwd=str(self.root), supervisor_pid=1101, lean_num_threads="1",
            exit_path=self.rel("rc"), paths={k: self.rel(k) for k in ("stdout", "stderr", "metadata", "launch", "wait")},
            inputs_before=self.inputs)
        self.subject_sha = io._ordinary_lean_digest(self.subject)
        self.child_identity = self.identity(1102, self.exe, 3, 4)
        self.wait = dict(schema=wire.ORDINARY_LEAN_WAIT_SCHEMA, subject_sha256=self.subject_sha,
            supervisor_pid=1101, child_pid=1102, creation_filetime_100ns=self.child_identity["creation_filetime_100ns"],
            actual_child_exit_code=0, returncode_kind="ACTUAL_CHILD_EXIT", basis="ORIGINAL_POPEN_WAIT")
        self.launch = dict(schema=wire.ORDINARY_LEAN_LAUNCH_SCHEMA, subject_sha256=self.subject_sha,
            supervisor_pid=1101, child_pid=1102, child_creation_identity=self.child_identity,
            popen_before_utc=self.ts(3), popen_after_utc=self.ts(4))
        wait_ref, launch_ref = self.save("wait", self.wait), self.save("launch", self.launch)
        self.write(self.rel("stdout"), b"synthetic fixture; no Lean process\n")
        self.write(self.rel("stderr"), b"")
        self.metadata = dict(schema=wire.ORDINARY_LEAN_METADATA_SCHEMA, state="FINISHED", subject=self.subject,
            subject_sha256=self.subject_sha, child_pid=1102, child_creation_identity=self.child_identity,
            child_returncode=0, returncode_kind="ACTUAL_CHILD_EXIT", returncode=0, original_wait=wait_ref,
            launch=launch_ref, stdout=self.ref(self.rel("stdout")), stderr=self.ref(self.rel("stderr")),
            inputs_after=self.inputs, child_start_observed_before_utc=self.ts(3),
            child_start_observed_after_utc=self.ts(4), child_exit_observed_after_utc=self.ts(5),
            finished_at_utc=self.ts(6), wait_timeout_count=0, errors=[], build_observation=None,
            native_identity_scope="ORIGINAL_POPEN_HEAD_ONLY", resource_quiescence_qualified=False,
            runtime_qualified=False, baseline_qualified=False)
        python = str(Path(sys.executable).resolve())
        self.context = dict(schema="ORDINARY_LEAN_CONTROLLER_CONTEXT_V2", job=self.job, cwd=str(self.root),
            supervisor_command=[python, str(self.root / "tools/coordinator/build_runner.py"), str(self.paths["rc"]),
                json.dumps(self.command, ensure_ascii=True), "MAIN_CANONICAL_BUILDER", wire.ORDINARY_LEAN_MODE,
                json.dumps(self.job, ensure_ascii=True, sort_keys=True)], controller_pid=1100, wait_sync=True,
            observation_grant_sha256=None, inputs_before=self.inputs[:-1], native_identity_scope="ORIGINAL_POPEN_HEAD_ONLY")
        context_ref = self.save("context", self.context)
        supervisor_identity = self.identity(1101, python, 1, 2)
        self.supervisor_launch = dict(schema="ORDINARY_LEAN_SUPERVISOR_LAUNCH_V2", context_sha256=context_ref["sha256"],
            supervisor_pid=1101, native_identity=supervisor_identity, popen_before_utc=self.ts(1), popen_after_utc=self.ts(2))
        supervisor_launch_ref = self.save("supervisor_launch", self.supervisor_launch)
        self.controller_wait = dict(schema="ORDINARY_LEAN_CONTROLLER_WAIT_V2", context_sha256=context_ref["sha256"],
            supervisor_pid=1101, creation_filetime_100ns=supervisor_identity["creation_filetime_100ns"],
            actual_supervisor_exit_code=0, basis="ORIGINAL_POPEN_WAIT", returncode_kind="ACTUAL_SUPERVISOR_EXIT")
        self.controller = dict(schema="ORDINARY_LEAN_CONTROLLER_RESULT_V2", job=self.job, state="WAITED",
            context=context_ref, launch=supervisor_launch_ref, handoff=None,
            original_wait=self.save("controller_wait", self.controller_wait), supervisor_pid=1101,
            supervisor_creation_identity=supervisor_identity, popen_after_utc=self.ts(2), finished_at_utc=self.ts(7),
            actual_supervisor_exit_code=0, popen_entered=True, pid_committed=True, errors=[], wait_timeout_count=0,
            build_observation=None, inputs_after=self.inputs[:-1], native_identity_scope="ORIGINAL_POPEN_HEAD_ONLY",
            resource_quiescence_qualified=False, runtime_qualified=False, baseline_qualified=False)
        self.save("metadata", self.metadata)
        self.save("controller", self.controller)
        self.write(self.rel("pending_rc"), b"0")
        os.link(self.paths["pending_rc"], self.paths["rc"])
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
            conn.execute("CREATE TABLE events(event_id INTEGER,event_type TEXT,build_id TEXT,payload TEXT)")
            conn.execute("INSERT INTO events VALUES(1,'BUILD_GRANTED',?,'{}')", (self.bid,))

    @staticmethod
    def ts(second):
        return "2026-11-28T00:00:%02d+00:00" % second

    def identity(self, pid, image, before, after):
        delta = datetime.fromisoformat(self.ts(before)) - datetime(1601, 1, 1, tzinfo=timezone.utc)
        ticks = ((delta.days * 86400 + delta.seconds) * 1000000 + 500000) * 10
        return dict(schema="WINDOWS_PROCESS_HANDLE_IDENTITY_V1", status="OBSERVED", pid=pid,
            creation_filetime_100ns=ticks, image_path=image, observed_at_utc=self.ts(after), basis="ORIGINAL_POPEN_HANDLE")

    def rel(self, key):
        return self.paths[key].relative_to(self.root).as_posix()

    def write(self, path, raw):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)

    def ref(self, path):
        return io._ordinary_lean_read(self.root, self.root / path)[1]

    def save(self, key, value):
        self.write(self.rel(key), io._ordinary_lean_bytes(value))
        return self.ref(self.rel(key))

    def grant(self, value):
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
            conn.execute("UPDATE events SET payload=?", (json.dumps(value),))


class LegacyIntervalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="legacy-native-private-")
        self.addCleanup(tmp.cleanup)
        self.f = OriginalFixture(Path(tmp.name))
        seam = patch.object(evidence, "check_source_origin", return_value=None)
        seam.start(); self.addCleanup(seam.stop)

    def read(self):
        return evidence.read_original_interval(self.f.root, self.f.row, 0)

    def observe(self):
        with patch.object(evidence.shutil, "which", return_value=self.f.exe):
            return evidence.observe_standard_terminal(self.f.root, self.f.row, 0)

    def assert_rejected(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.read()
        self.assertFalse(self.observe()["terminal"])

    def test_complete_private_original_chain_has_no_current_or_math_authority(self):
        value = self.read()
        self.assertTrue(value["original_interval_verified"])
        self.assertFalse(value["inputs_current"])
        self.assertFalse(value["mathematical_acceptance"])
        self.assertNotIn("terminal", value)
        self.assertEqual(value["controller"], self.f.controller)
        self.assertEqual(value["controller_ref"], self.f.ref(self.f.rel("controller")))
        self.assertLess((self.f.root / ".coord/state.sqlite").stat().st_size, 1 << 20)
        current = self.observe()
        self.assertTrue(current["terminal"])
        self.assertTrue(current["inputs_current"])
        self.assertFalse(current["resource_quiescence_qualified"])

    def test_current_producer_drift_preserves_actual_wait_but_loses_current(self):
        old = self.read()["wait_ref"]
        name = self.f.inputs[0]["path"]
        self.f.write(name, b"current control plane changed\n")
        self.assertEqual(self.read()["wait_ref"], old)
        result = self.observe()
        self.assertTrue(result["terminal"])
        self.assertFalse(result["inputs_current"])
        self.assertEqual(result["child_returncode"], 0)
        self.assertNotEqual(result["current_input_observations"][0]["binding"], self.f.inputs[0])

    def test_raw_stdout_and_stderr_changes_fail_closed(self):
        for key in ("stdout", "stderr"):
            old = self.f.paths[key].read_bytes()
            self.f.write(self.f.rel(key), old + b"tampered")
            self.assert_rejected("RAW_OUTPUT_BINDING")
            self.f.write(self.f.rel(key), old)

    def test_actual_child_wait_and_identity_cannot_be_substituted(self):
        for key, bad in (("actual_child_exit_code", False), ("creation_filetime_100ns", 1), ("basis", "POLL")):
            changed = dict(self.f.wait, **{key: bad})
            new_ref = self.f.save("wait", changed)
            self.f.metadata["original_wait"] = new_ref
            self.f.save("metadata", self.f.metadata)
            self.assert_rejected("ORIGINAL_WAIT_BINDING")
            self.f.metadata["original_wait"] = self.f.save("wait", self.f.wait)
            self.f.save("metadata", self.f.metadata)

    def test_controller_wait_requires_original_process_identity_and_exact_integer(self):
        value = dict(self.f.controller_wait, actual_supervisor_exit_code=False)
        self.f.controller["original_wait"] = self.f.save("controller_wait", value)
        self.f.save("controller", self.f.controller)
        self.assert_rejected("CONTROLLER_ORIGINAL_WAIT")

    def test_rc_publication_requires_same_original_inode_not_equal_bytes(self):
        self.f.paths["rc"].unlink()
        self.f.paths["rc"].write_bytes(b"0")
        self.assert_rejected("ATOMIC_RC_PUBLICATION_IDENTITY")

    def test_duplicate_json_keys_and_unknown_fields_are_rejected(self):
        raw = self.f.paths["metadata"].read_bytes()
        self.f.paths["metadata"].write_bytes(raw.replace(b'{', b'{"schema":"spoof",', 1))
        self.assert_rejected("DUPLICATE_JSON_KEY")
        self.f.save("metadata", dict(self.f.metadata, extra=True))
        self.assert_rejected("STRICT_V2_REQUIRED")

    def test_v3_grant_cannot_be_downgraded_to_v2_sidecars(self):
        self.f.grant({"ordinary_execution_protocol": "OWNED_JOB_PRODUCTION_PROTOCOL_V1",
                      "ordinary_runner_mode": "BUILD_RUNNER_ORDINARY_LEAN_V3"})
        self.assert_rejected("GRANTED_PROTOCOL_DOWNGRADE_REFUSED")

    def test_input_after_and_exact_source_vector_cannot_be_shortened(self):
        self.f.metadata["inputs_after"] = self.f.inputs[:-1]
        self.f.save("metadata", self.f.metadata)
        self.assert_rejected("RECORDED_SUBJECT_INPUT_BINDING")
        self.f.metadata["inputs_after"] = self.f.inputs
        self.f.subject["inputs_before"] = self.f.inputs[:-1]
        self.f.metadata["subject_sha256"] = io._ordinary_lean_digest(self.f.subject)
        self.f.save("metadata", self.f.metadata)
        self.assert_rejected("EXACT_INPUT_PATHS")

    def test_source_fingerprint_binds_the_last_real_input(self):
        self.f.row["source_fingerprint"] = "a" * 64
        self.assert_rejected("RECORDED_SUBJECT_INPUT_BINDING")

    def test_async_handoff_is_not_a_controller_wait(self):
        self.f.controller["state"] = "HANDED_OFF"
        self.f.save("controller", self.f.controller)
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.read()
        self.assertFalse(self.observe()["terminal"])

    def test_supervisor_image_and_temporal_window_are_exact(self):
        value = copy.deepcopy(self.f.supervisor_launch)
        value["native_identity"]["image_path"] = str(self.f.root / "other-python.exe")
        self.f.controller["launch"] = self.f.save("supervisor_launch", value)
        self.f.controller["supervisor_creation_identity"] = value["native_identity"]
        self.f.save("controller", self.f.controller)
        self.assert_rejected("NATIVE_IMAGE")

    def test_current_executable_resolution_drift_does_not_invent_a_failed_wait(self):
        with patch.object(evidence.shutil, "which", return_value=str(self.f.root / "other-lake.exe")):
            value = evidence.observe_standard_terminal(self.f.root, self.f.row, 0)
        self.assertTrue(value["terminal"])
        self.assertFalse(value["inputs_current"])
        self.assertEqual(value["original_wait"], self.f.ref(self.f.rel("wait")))

    def test_evidence_replacement_between_initial_read_and_return_is_rejected(self):
        original_read = io._ordinary_lean_read
        hits = 0
        def read(root, path, limit=None):
            nonlocal hits
            if Path(path) == self.f.paths["metadata"]:
                hits += 1
                if hits == 2:
                    data = dict(self.f.metadata, wait_timeout_count=1)
                    self.f.save("metadata", data)
            return original_read(root, path, limit)
        with patch.object(io, "_ordinary_lean_read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "TERMINAL_EVIDENCE_CHANGED_BEFORE_RETURN"):
                self.read()


    def test_original_observer_phase_status_and_bound_journal_are_exact(self):
        reference = self.f.ref(self.f.rel("stdout"))
        evidence.observe_phase({"persisted": True, "status": "OBSERVED_LIMITED_PHASE_I"}, "launch")
        evidence.observe_phase({"persisted": True, "status": "ACTUAL_WAIT_RETURN"}, "outcome")
        evidence.observe_phase({"capture_complete": True, "errors": [], "journal": reference}, "journal")
        for stage, bad in (("launch", {"persisted": True, "status": "ACTUAL_WAIT_RETURN"}),
                ("outcome", {"persisted": False, "status": "ACTUAL_WAIT_RETURN"}),
                ("journal", {"capture_complete": True, "errors": [], "journal": {**reference, "bytes": True}})):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                evidence.observe_phase(bad, stage)

    def test_original_observer_journals_are_hashed_and_rechecked(self):
        f = self.f
        f.context["observation_grant_sha256"] = "e" * 64
        f.context["supervisor_command"].append("e" * 64)
        f.controller["context"] = f.save("context", f.context)
        f.supervisor_launch["context_sha256"] = f.controller["context"]["sha256"]
        f.controller["launch"] = f.save("supervisor_launch", f.supervisor_launch)
        f.controller_wait["context_sha256"] = f.controller["context"]["sha256"]
        f.controller["original_wait"] = f.save("controller_wait", f.controller_wait)
        journals = []
        for value, suffix in ((f.metadata, ".lake-child.jsonl"), (f.controller, ".supervisor.jsonl")):
            path = ".coord/build_observations/" + f.bid + suffix
            f.write(path, b"original bounded observer journal\n")
            journals.append(path)
            value["build_observation"] = {
                "launch": {"persisted": True, "status": "OBSERVED_LIMITED_PHASE_I"},
                "outcome": {"persisted": True, "status": "ACTUAL_WAIT_RETURN"},
                "journal": {"capture_complete": True, "errors": [], "journal": f.ref(path)}}
        f.controller["build_observation"]["terminal_raw"] = {"fixture": "original raw observation"}
        f.save("metadata", f.metadata); f.save("controller", f.controller)
        value = self.read()
        self.assertTrue(value["original_interval_verified"])
        self.assertEqual(sum(r["path"] in journals for r in value["checked_refs"]), 2)
        f.write(journals[1], b"changed observer journal\n")
        self.assert_rejected("OBSERVER_JOURNAL_BYTES")


class LegacyReaderBoundaryTests(unittest.TestCase):
    def test_original_reader_has_no_main_runner_or_legacy_producer_callback(self):
        for module in (evidence, wire):
            source = Path(module.__file__).read_text()
            tree = ast.parse(source)
            imports = {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
            imports.update(a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names)
            self.assertTrue(imports.isdisjoint({"builds", "build_runner", "stage_policy", "worker_protocol",
                "scoped_leaf_producer_r12", "scoped_leaf_producer_r126", "scoped_parent_setup_r12"}))
            self.assertNotIn("sys.modules", source)
            self.assertNotIn("import_module(", source)

    def test_standard_entry_rejects_direct_native_rows_before_read(self):
        with patch.object(evidence, "read_original_interval") as native:
            value = evidence.observe_standard_terminal(Path.cwd(), {"class": "B2", "build_kind": "LEAN_FRESH_ARTIFACT"}, 0)
        self.assertFalse(value["terminal"])
        native.assert_not_called()

    def test_source_origin_is_required_by_the_actual_reader(self):
        with self.assertRaisesRegex(ValueError, "VERSIONED_LEGACY_EVIDENCE_READER_REQUIRED"):
            evidence.check_source_origin(Path(tempfile.gettempdir()) / "foreign-repo")

    def test_math_consumers_import_the_actual_read_owners(self):
        root = Path(__file__).resolve().parent
        for name in ("ancestor_kernel", "theorem_tree_lineage", "asset_math_io", "asset_cumulative_context_r12",
                     "asset_extension_context_r12", "asset_original_frontier_r12"):
            source = (root / (name + ".py")).read_text()
            tree = ast.parse(source)
            imports = {a.name for node in ast.walk(tree) if isinstance(node, ast.Import) for a in node.names}
            imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
            self.assertNotIn("builds", imports)
            self.assertNotIn("worker_protocol", imports)
            self.assertIn("legacy_native_evidence", imports)

# Digests captured from the installed, unmodified stage7 runner's actual vector
# functions before this refactor. The R126 loader's fixed INPUTS tuple was read
# as data only; no historical producer was executed to compute these fixtures.
VECTOR_GOLDEN = (
    ("LEAN_FILE", "work/private.lean", False, {}, 5, "a4eec8dabb6dae14d81fc940c770fbfec33bd6a3b4aeb1bd7a78c524f4d49aaf"),
    ("LEAN_FILE", "work/private.lean", True, {}, 7, "de7f619557d65be2b68d16e8fb3c58861155028cc55f895b5d97f68bc0b8602f"),
    ("LAKE_MODULE", "FinitePGroups.Example", False, {}, 11, "47b9e8614c398492bf393cbcfc43d80837d8f08cfce21d83e5156e46afc7bef4"),
    ("LAKE_MODULE", "FinitePGroups.Example", True, {}, 13, "e5b1b270d0a2a6baabc7e6538ea51de575fa7d2c3c720e3ba7c6aaafe0ff16dd"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean", False, {}, 13, "7868b57b50489cd712ec8437b5c10b07dd566235b345527ed1395f49a341e07c"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean", True, {}, 15, "68449d671602c4bacddd334d9a99a946af77419e9b832fa7fa8b396e41d17cf5"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/PGroupSelfPositiveRealizer.lean", False, {}, 14, "2658885c13445bfa3d0585621cb59ac4bd7a37045b22c3c21f135b7ea552c459"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/PGroupSelfPositiveRealizer.lean", True, {}, 16, "ef8c02b3523bb106d9c3c21caf0dc42b53052684a599f2ba758b0b6eefdd4561"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean", True, {"named_r126": True}, 20, "d96d741fd8dfbbdca11870c92e178818547782671365e39e5580a41f9e43a880"),
    ("LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/SelfZeroSquareZeroActualFactorClass.lean", True, {"modern_self0": True}, 18, "901751ca3f4a91a86eab129a4c96bf9303f69704ed58e89d64d25bb1311ae03f"),
)


class LegacyWireTests(unittest.TestCase):
    def test_all_ten_original_vectors_keep_exact_membership_and_order(self):
        for kind, target, active, flags, count, expected in VECTOR_GOLDEN:
            with self.subTest(kind=kind, target=target, active=active, flags=flags):
                value = (wire.recorded_active_inputs(kind, target, **flags) if active
                         else wire.recorded_inputs(kind, target))
                self.assertEqual(len(value), count)
                self.assertEqual(hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest(), expected)
                self.assertEqual(value[-1], resources.RUNNER_INPUTS[-1])

    def test_each_r126_original_generation_is_exact_and_mixing_is_rejected(self):
        rows = []
        for profile in (wire._R126_MODULES, wire._R126_ACTIVE_MODULES):
            values = [profile["scoped_leaf_producer_r126"], profile["paid_batch_binding_r126"],
                      wire.R126_PROVIDER_SHA, profile["science_native_grant_r131"]]
            selected = [dict(path=path, bytes=1, sha256=sha) for path, sha in zip(wire.R126_INPUTS, values)]
            self.assertEqual(wire.recorded_r126_sources(selected), selected)
            rows.append(selected)
        mixed = copy.deepcopy(rows[0]); mixed[0] = rows[1][0]
        with self.assertRaisesRegex(ValueError, "BROKER_RECORDED_SOURCE_GENERATION"):
            wire.recorded_r126_sources(mixed)
        with self.assertRaisesRegex(ValueError, "BROKER_RECORDED_SOURCE_REFS"):
            wire.recorded_r126_sources(rows[0][::-1])

    def test_native_profile_combinations_cannot_forge_a_self0_or_named_r126_scope(self):
        for kind, target, flags in (("LEAN_FILE", "work/private.lean", {"named_r126": True}),
                ("LEAN_FRESH_ARTIFACT", wire.NATIVE_PILOT, {"modern_self0": True}),
                ("LEAN_FRESH_ARTIFACT", wire._SELF0_TARGET, {"modern_self0": True, "named_r126": True})):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                wire.recorded_active_inputs(kind, target, **flags)

    def test_pure_postrun_consumers_are_absent_from_every_owned_producer_identity(self):
        import metadata_observer_inputs as capsule
        import owned_native_inputs as owned
        for profile in (None, *capsule.PRODUCER_INPUT_PROFILES):
            for kind, target in (("LEAN_FILE", "work/private.lean"), ("LAKE_MODULE", "FinitePGroups.Example")):
                value = owned._owned_lean_inputs(kind, target, input_profile=profile)
                self.assertNotIn("tools/coordinator/legacy_native_protocol.py", value)
                self.assertNotIn("tools/coordinator/legacy_native_evidence.py", value)

    def test_main_grant_ambiguity_or_missing_unique_paid_grant_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="v2-grant-private-") as tmp:
            f = OriginalFixture(Path(tmp))
            with closing(sqlite3.connect(f.root / ".coord/state.sqlite")) as conn, conn:
                conn.execute("INSERT INTO events VALUES(2,'BUILD_GRANTED',?,'{}')", (f.bid,))
            with self.assertRaisesRegex(ValueError, "BATCH_UNIQUE_ORIGINAL_GRANT"):
                wire.original_grant(f.root, f.bid, unique=True)
            with closing(sqlite3.connect(f.root / ".coord/state.sqlite")) as conn, conn:
                conn.execute("UPDATE events SET payload=? WHERE event_id=2", ('{"x":1,"x":2}',))
            with self.assertRaisesRegex(ValueError, "duplicate recovery JSON key"):
                wire.original_grant(f.root, f.bid)


class MainCompositionTests(unittest.TestCase):
    setUp = LegacyIntervalTests.setUp
    read = LegacyIntervalTests.read
    def test_main_and_independent_standard_reader_return_identical_actual_fields(self):
        import build_runner
        import builds
        with patch.object(builds, "_ordinary_lean_api", return_value=build_runner), \
                patch.object(evidence.shutil, "which", return_value=self.f.exe):
            actual = builds._ordinary_lean_terminal_observation_v2(self.f.root, self.f.row, 0)
            standard = evidence.observe_standard_terminal(self.f.root, self.f.row, 0)
        self.assertEqual(actual, standard)
        self.assertTrue(actual["terminal"])
        self.assertEqual(actual["original_wait"], self.f.ref(self.f.rel("wait")))

    def test_main_never_restores_a_positive_terminal_after_raw_evidence_refusal(self):
        import build_runner
        import builds
        self.f.paths["stdout"].write_bytes(b"not the original stdout")
        with patch.object(builds, "_ordinary_lean_api", return_value=build_runner):
            actual = builds._ordinary_lean_terminal_observation_v2(self.f.root, self.f.row, 0)
        self.assertFalse(actual["terminal"])
        self.assertIsNone(actual["child_returncode"])

    def test_main_raw_factoring_keeps_the_canonical_actual_command_check(self):
        import build_runner
        import builds
        raw = self.read()
        raw["subject"]["actual_command"] = [self.f.exe, "env", "lean", "work/other.lean"]
        with patch.object(builds, "_ordinary_lean_api", return_value=build_runner), \
                patch.object(evidence, "read_original_interval", return_value=raw), \
                patch.object(evidence.shutil, "which", return_value=self.f.exe):
            value = builds._ordinary_lean_terminal_observation_v2(self.f.root, self.f.row, 0)
        self.assertFalse(value["terminal"])


if __name__ == "__main__":
    unittest.main()
