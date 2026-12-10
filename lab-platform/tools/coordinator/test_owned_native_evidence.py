"""Native reader ownership and Main joins on private immutable evidence only.

The Main-join tests explicitly replace the already-verified original interval,
not the SQL/raw-file checks. They never assert that a synthetic fixture is native
Windows execution or mathematical certification. Full original-chain preservation
is checked separately by extraction comparison and real Windows consumption.
"""
from __future__ import annotations
import owned_native_records as native_records

import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import owned_native_inputs as vectors
import owned_native_records as records
import owned_native_evidence as evidence
import test_native_evidence_history as history

HERE = Path(__file__).resolve().parent
# Golden complete vectors captured from the unmodified Windows runner bytes
# d764ccb64c7830401763dfed1e01285ec23a1cf12de595f002d6ff9e7bf3e149.
GOLDEN = [{'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': None, 'sha256': '24dd5f099a0b03a1536552a456c6671bd4b65c38e4452cc198f5794cc102426a', 'count': 29}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_HEADER_DATA_INPUTS_V1', 'sha256': 'fd1c3239a0bdcc3ad1d9e1a6c868a43827eaf4013f8c70da69ed090b9a726071', 'count': 36}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_METADATA_DATA_INPUTS_V1', 'sha256': '720eaf9447467bf28244c0b954b1a5276e9b2bc6293b30d80e989bcbd8534c4d', 'count': 42}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1', 'sha256': '11854ce4e690e5c973b658a789ad23cdb68a51d58120203b7552adb7cc1c5ae6', 'count': 44}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_BUILD_RECORD_INPUTS_V1', 'sha256': '46ea291bcb444229adba117a51434e34118b06b2bb31a2715c96255701f07847', 'count': 46}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V2', 'sha256': 'f3f017a0ca956e71efdaf7ca34978b3b0f3afd21dd2905c1161b5a2d42210bf4', 'count': 46}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V3', 'sha256': '39cac6499bbd9ee456e1b5b5d29e287b3d669a77678be3fe3515fe83fc4b3775', 'count': 47}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': None, 'sha256': 'cb0f33484dffb2c99e44265e8a0fd35660f357bf193ba4234fbb35b3a966c904', 'count': 32}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_HEADER_DATA_INPUTS_V1', 'sha256': '573ca9fb5afcd7d9a673684087a7b56328523d53ae3c9751a6d62182f9960afb', 'count': 39}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_METADATA_DATA_INPUTS_V1', 'sha256': '55a1cbeac1e586e8b531f3e3fcf83c664da55dbfe7cdf096aa5c01b6213044e9', 'count': 45}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1', 'sha256': '49ef457e40df2f328a5fd9e54cb73fe242e485f54aca05847914e171776e15c9', 'count': 47}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_BUILD_RECORD_INPUTS_V1', 'sha256': '2964409c84297f306f65de265054084755cebab49922b644c728d5bed526596a', 'count': 49}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V2', 'sha256': 'c48a83d74837ed83650572f76c097e46e8cb02d971c991658ab224341cd06a24', 'count': 49}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V3', 'sha256': '292928895f7ed2f2489369bfad31c1e45b1d745c485f021a64590100833e456e', 'count': 50}]


class NativeReaderMainJoinTests(unittest.TestCase):
    def setUp(self):
        fixture = history.NativeHistoryTests("test_consumer_source_change_preserves_recorded_native_identity")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.root, self.conn, self.row = fixture.root, fixture.conn, fixture.row
        self.raw = copy.deepcopy(fixture.evidence)
        native = patch.object(evidence, "read_original_interval", side_effect=lambda root, row, rc: copy.deepcopy(self.raw))
        self.interval = native.start()
        self.addCleanup(native.stop)

    def consume(self):
        return evidence.read_main_interval(self.root, self.conn, self.row["build_id"], "B1", "LEAN_FILE")

    def test_real_main_rows_and_raw_metadata_join_without_mathematical_credit(self):
        row, observed, event, raw = self.consume()
        self.assertEqual(row, self.row)
        self.assertEqual(event["event_id"], 1)
        self.assertEqual(observed["metadata"], raw)
        self.assertEqual(observed["controller"], self.raw["controller"])
        self.assertEqual(observed["controller_ref"], self.raw["controller_ref"])
        self.assertFalse(observed["inputs_current"])
        self.assertFalse(observed["mathematical_acceptance"])
        self.assertNotIn("mathematical_sources_current", observed)
        self.assertNotIn("module_artifact_observation", observed)
        self.assertTrue(observed["historical_native_interval_verified"])
        self.assertEqual(observed["evidence_scope"], "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL")
        self.interval.assert_called_once()

    def test_current_control_plane_bytes_cannot_rewrite_original_interval_identity(self):
        before = self.consume()
        self.fixture.write("tools/coordinator/builds.py", b"current liveness change\n")
        self.fixture.write("tools/coordinator/certification_observe.py", b"current consumer change\n")
        self.assertEqual(self.consume(), before)
        self.assertFalse(before[1]["mathematical_acceptance"])

    def test_wrong_build_state_class_or_exit_code_refuses_before_native_reader(self):
        for column, bad, good in (("state", "RUNNING", "DONE"), ("class", "B3", "B1"),
                                  ("build_kind", "LAKE_PROJECT_CHECK", "LEAN_FILE"), ("exit_code", 1, 0)):
            self.conn.execute("UPDATE builds SET " + column + "=?", (bad,))
            with self.subTest(column=column), self.assertRaisesRegex(ValueError, "REAL_BUILD_REQUIRED"):
                self.consume()
            self.conn.execute("UPDATE builds SET " + column + "=?", (good,))
        self.interval.assert_not_called()

    def test_main_actor_and_exact_original_task_run_are_required(self):
        for column, bad, good in (("agent", "worker", "main"), ("task_id", "other", self.row["task_id"]),
                                  ("run_id", "other", self.row["run_id"])):
            self.conn.execute("UPDATE events SET " + column + "=?", (bad,))
            with self.subTest(column=column), self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
                self.consume()
            self.conn.execute("UPDATE events SET " + column + "=?", (good,))
        self.interval.assert_not_called()

    def test_newer_failed_or_unqualified_execution_supersedes_old_pass(self):
        for event_type, payload in (("BUILD_FAIL", {}), ("PROGRESS", {"kind": "BUILD_RESULT_UNQUALIFIED"})):
            self.conn.execute("INSERT INTO events VALUES(2,?,'main',?,?,?,?)", (
                event_type, self.row["build_id"], json.dumps(payload), self.row["task_id"], self.row["run_id"]))
            with self.subTest(event_type=event_type), self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
                self.consume()
            self.conn.execute("DELETE FROM events WHERE event_id=2")
        self.interval.assert_not_called()

    def test_unrelated_progress_preserves_pass_but_ambiguous_json_fails_closed(self):
        self.conn.execute("INSERT INTO events VALUES(2,'PROGRESS','main',?,?,?,?)", (
            self.row["build_id"], '{"kind":"OTHER_PROGRESS"}', self.row["task_id"], self.row["run_id"]))
        self.assertTrue(self.consume()[1]["historical_native_interval_verified"])
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=2", ('{"kind":"OTHER","kind":"OTHER"}',))
        with self.assertRaises(ValueError):
            self.consume()

    def test_original_main_execution_flags_codes_keys_and_fingerprints_are_exact(self):
        for key, bad in (("strict_inputs_current", False), ("resource_quiescence_qualified", False),
                         ("actual_process_exit_code", 1), ("supervisor_exit_code", False),
                         ("admission_content_key", "other"), ("recomputed_content_fingerprint", "other"),
                         ("resource_lock_released", False), ("fingerprint_error", "old error")):
            original = copy.deepcopy(self.fixture.payload)
            self.fixture.update_payload(**{key: bad})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
                self.consume()
            self.fixture.payload = original
            self.fixture.update_payload()
        self.interval.assert_not_called()

    def test_main_raw_metadata_stdout_and_resource_references_cannot_be_substituted(self):
        for key in ("verified_metadata", "verified_stdout", "resource_observation"):
            original = copy.deepcopy(self.fixture.payload)
            self.fixture.update_payload(**{key: {"replaced": True}})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "EXACT_VERIFIED_NATIVE_RAW"):
                self.consume()
            self.fixture.payload = original
            self.fixture.update_payload()

    def test_every_original_wait_controller_ack_and_closure_join_is_retained(self):
        for key in ("ordinary_lean_original_wait", "ordinary_lean_controller", "owned_job_main_ack", "owned_job_main_closure"):
            original = copy.deepcopy(self.fixture.payload)
            self.fixture.update_payload(**{key: {"replaced": True}})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "HISTORICAL_NATIVE_REF_JOIN"):
                self.consume()
            self.fixture.payload = original
            self.fixture.update_payload()

    def test_metadata_changed_after_native_interval_read_is_rejected_by_final_real_read(self):
        self.fixture.write(self.raw["metadata_ref"]["path"], b"{}\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_original_interval_failure_cannot_be_promoted_by_main_row_alone(self):
        self.interval.side_effect = ValueError("V3_BOUND_NATIVE_WAIT_WRAPPER")
        with self.assertRaisesRegex(ValueError, "V3_BOUND_NATIVE_WAIT_WRAPPER"):
            self.consume()

    def test_controller_errors_resource_failure_or_nonzero_child_remain_fail_closed(self):
        for area, key, bad in (("controller", "errors", ["original failure"]),
                               ("resource_observation", "reason", "RESOURCE_FAILED"),
                               ("metadata", "child_returncode", 1)):
            original = copy.deepcopy(self.raw)
            self.raw[area][key] = bad
            with self.subTest(area=area), self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
                self.consume()
            self.raw = original


class NativeReaderContractTests(unittest.TestCase):
    def check_vectors(self, kind):
        for row in GOLDEN:
            if row["kind"] != kind:
                continue
            result = vectors._owned_lean_inputs(kind, row["target"], input_profile=row["profile"])
            actual = hashlib.sha256(json.dumps(result, separators=(",", ":")).encode()).hexdigest()
            with self.subTest(kind=kind, profile=row["profile"]):
                self.assertEqual(len(result), row["count"])
                self.assertEqual(len(set(result)), len(result))
                self.assertEqual(actual, row["sha256"])

    def test_complete_b1_historical_vectors_keep_exact_membership_and_order(self):
        self.check_vectors("LEAN_FILE")

    def test_complete_b2_historical_vectors_keep_exact_membership_and_order(self):
        self.check_vectors("LAKE_MODULE")

    def test_observer_bound_refs_and_actual_target_are_added_once(self):
        target = "work/session/native-evidence-fixture/observer.lean"
        base = vectors._owned_lean_inputs("LEAN_FILE", target, input_profile="OWNED_LEAN_PRODUCER_INPUTS_V3")
        binding = {"schema": capsule.TASK_SCHEMA, **{key: {"path": "work/session/native-evidence-fixture/" + key + ".json",
            "bytes": 1, "sha256": "a" * 64} for key in capsule.REFERENCE_FIELDS}}
        result = vectors._owned_lean_inputs("LEAN_FILE", target, header_data=binding,
                                            input_profile="OWNED_LEAN_PRODUCER_INPUTS_V3")
        self.assertEqual(result, (*base[:-1], *(binding[key]["path"] for key in capsule.REFERENCE_FIELDS), target))
        self.assertEqual(len(result), len(set(result)))
        self.assertEqual(result[-1], target)

    def test_unknown_profiles_and_nonowned_execution_kinds_are_rejected(self):
        for profile in ("", True, "OWNED_LEAN_PRODUCER_INPUTS_V999"):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                vectors._owned_lean_inputs("LEAN_FILE", "work/source.lean", input_profile=profile)
        for kind in ("LAKE_PROJECT_CHECK", "LEAN_FRESH_ARTIFACT", "UNKNOWN"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "SUPPORTED_OWNED_BUILD_KIND"):
                vectors._owned_lean_inputs(kind, "work/source.lean")

    def row(self, kind="LEAN_FILE", target="work/source.lean", cls="B1"):
        command = ["lake", "env", "lean", target] if kind == "LEAN_FILE" else ["lake", "build", target]
        return {"build_id": "B-private", "build_kind": kind, "validated_target": target, "class": cls,
            "command_origin": "MAIN_CANONICAL_BUILDER", "cmd": json.dumps(command), "content_key": "key",
            "source_fingerprint": "a" * 64, "task_id": "TASK-private", "run_id": "RUN-private",
            "worker_id": "worker-private", "lease_id": "LEASE-private", "source_request_id": "BR-private",
            "source_request_sha256": "b" * 64, "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
            "content_fingerprint": '{"original":true}'}

    def test_original_job_context_retains_exact_command_and_fingerprint_identity(self):
        for row in (self.row(), self.row("LAKE_MODULE", "FinitePGroups.Example", "B2")):
            job = records.job_context(row)
            self.assertEqual(job["command"], json.loads(row["cmd"]))
            self.assertEqual(job["content_fingerprint_sha256"], hashlib.sha256(row["content_fingerprint"].encode()).hexdigest())
            for key in set(job) - {"schema", "command", "content_fingerprint_sha256"}:
                self.assertEqual(job[key], row[key])
            with self.assertRaisesRegex(records.PolicyError, "ACTUAL_CANONICAL_ROW_REQUIRED"):
                records.job_context(row, ["foreign", "command"])

    def test_root_b3_wrong_class_origin_and_forged_command_cannot_be_relabelled_b1_b2(self):
        bad_rows = [self.row("LAKE_MODULE", target, "B2") for target in records.ROOT_MODULE_TARGETS]
        for changes in ({"class": "B3"}, {"command_origin": "worker"}, {"cmd": '["lake","build"]'},
                        {"build_kind": "UNKNOWN"}, {"validated_target": ""}):
            bad_rows.append({**self.row(), **changes})
        for row in bad_rows:
            with self.subTest(row=row), self.assertRaisesRegex(records.PolicyError, "ACTUAL_CANONICAL_ROW_REQUIRED"):
                records.job_context(row)

    def test_historical_v2_root_refusal_keeps_its_existing_scope_and_error(self):
        import builds
        row = self.row("LAKE_MODULE", "FinitePGroups", "B3")
        with self.assertRaisesRegex(records.resources.ResourceError, "RESOURCE_MONITOR_UNSUPPORTED_MODULE_TARGET"):
            native_records.ordinary_job_context(row)
        with self.assertRaisesRegex(records.PolicyError, "ACTUAL_CANONICAL_ROW_REQUIRED"):
            records.job_context(row)

    def test_original_native_job_buffer_decoding_rejects_false_emptiness_and_handle_basis(self):
        accounting = (0, 0, 0, 0, 0, 1, 0, 1)
        limits = (0, 0, 0x2308, 0, 0, 8, 0, 0, 0)
        raw = {"schema": "OWNED_NAMED_JOB_QUERY_V1", "basis": "DUPLICATE_OF_ORIGINAL_CREATEJOB_HANDLE",
            "job_handle": 23, "pointer_bytes": 8, "accounting_class": 1, "accounting_returned_bytes": 48,
            "accounting_hex": struct.pack("<qqqqIIII", *accounting).hex(), "limits_class": 2,
            "limits_returned_bytes": 64, "limits_hex": struct.pack("<qqI4xQQI4xQII", *limits).hex(),
            "observed_before_utc": "2026-11-28T00:00:00+00:00", "observed_after_utc": "2026-11-28T00:00:01+00:00"}
        value = {"raw_query": raw, "accounting": dict(zip(records.native.ACCOUNTING_FIELDS, accounting)),
                 "limits": dict(zip(records.native.LIMIT_FIELDS, limits)), "member_pids": [], "empty": True}
        self.assertEqual(records._owned_lean_decode_state(value, job_handle=23, duplicated=True, empty=True), value)
        for change in ({"empty": False}, {"member_pids": [123]},
                       {"raw_query": {**raw, "basis": "ORIGINAL_CREATEJOB_HANDLE"}},
                       {"raw_query": {**raw, "job_handle": 24}}):
            with self.subTest(change=change), self.assertRaises(records.protocol.Refused):
                records._owned_lean_decode_state({**value, **change}, job_handle=23, duplicated=True, empty=True)

    def test_original_lock_reads_exact_original_main_grant_without_writes(self):
        conn = sqlite3.connect(":memory:"); self.addCleanup(conn.close); conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,build_id,task_id,run_id,payload)")
        row = self.row()
        lock = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                "holder": "BUILD:B-private:B1", "identity": {"old": True}}
        payload = {"class": "B1", "drain": True, "resource_lock_receipt": lock}
        conn.execute("INSERT INTO events VALUES(1,'BUILD_GRANTED',?,?,?,?)", (
            row["build_id"], row["task_id"], row["run_id"], json.dumps(payload)))
        before = conn.total_changes
        self.assertEqual(records._original_build_lock_receipt(conn, row), lock)
        self.assertEqual(conn.total_changes, before)
        conn.execute("UPDATE events SET run_id='other'")
        self.assertIsNone(records._original_build_lock_receipt(conn, row))
        with self.assertRaisesRegex(ValueError, "duplicate recovery JSON key"):
            records._main_killed_json_object('{"x":1,"x":1}')

    def test_mismatched_loaded_source_origin_fails_before_any_evidence_read(self):
        records.check_source_origin(HERE.parents[1])
        with self.assertRaisesRegex(records.PolicyError, "VERSIONED_EVIDENCE_READER_REQUIRED"):
            evidence.read_original_interval(HERE / "foreign", self.row())

    def test_importing_actual_reader_loads_no_main_dispatch_or_execution_modules(self):
        code = "import sys,owned_native_evidence; forbidden={'builds','build_runner','certification_observe','certification_service','tasks','transactions'}; assert not forbidden.intersection(sys.modules); print('LOWER_READER_ONLY')"
        result = subprocess.run([sys.executable, "-B", "-c", code], cwd=HERE, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "LOWER_READER_ONLY")


if __name__ == "__main__":
    unittest.main()
