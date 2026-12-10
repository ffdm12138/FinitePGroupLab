"""Lossless resource receipts with strict byte limits; no native jobs or database."""
from __future__ import annotations

from collections import deque
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import build_resources as r


class CompactResourceReceiptTests(unittest.TestCase):
    def fixture(self, *, owned=True, historical=False):
        temporary = tempfile.TemporaryDirectory(prefix="resource-wire-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / ".coord/build_exit/FIXTURE.resources.json"
        self.path.parent.mkdir(parents=True)
        self.owned = owned
        budget = {"SCHEMA": r.SCHEMA, "ENABLED": True,
            "RESERVE_PHYSICAL_BYTES": 3 << 30, "RESERVE_COMMIT_BYTES": 4 << 30,
            "RESERVE_DISK_BYTES": 2 << 30, "MAX_PROCESS_PRIVATE_BYTES": 9 << 30,
            "MAX_JOB_PRIVATE_BYTES": 10 << 30, "MAX_OUTPUT_BYTES": 16 << 20,
            "MAX_DURATION_SECONDS": 0, "SAMPLE_INTERVAL_MS": 1000,
            "MAX_SAMPLES": 64, "MAX_PROCESSES": 32,
            "MAX_EVIDENCE_RETRIES": 3, "MAX_TERMINATE_PASSES": 4}
        policy = r.replace_budget_policy(b"[scheduler]\nEXECUTION_MODE='SINGLE'\n", {
            "schema": r.POLICY_REQUEST_SCHEMA, "reason": "synthetic compact receipt",
            "expected_policy_sha256": r.digest(b"[scheduler]\nEXECUTION_MODE='SINGLE'\n"),
            "expected_resource_policy": None, "resource_policy": budget})
        implementation = self.root / r.INPUTS[0]
        implementation.parent.mkdir(parents=True)
        implementation.write_bytes(b"# Historical implementation fixture.\n" if historical
                                   else Path(r.__file__).read_bytes())
        policy_path = self.root / r.INPUTS[1]
        policy_path.parent.mkdir(parents=True)
        policy_path.write_bytes(policy)
        self.refs = [r.file_ref(self.root, self.root / p) for p in r.INPUTS]
        self.row = {"build_id": "FIXTURE", "source_fingerprint": "f" * 64, "pid": 12345}
        self.owner = {"job_handle_inherited": False, "job_name": None,
            "scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
            "supervisor_pid": 12345, "limit_flags": 0x308,
            "process_memory_limit_bytes": budget["MAX_PROCESS_PRIVATE_BYTES"],
            "job_memory_limit_bytes": budget["MAX_JOB_PRIVATE_BYTES"],
            "active_process_limit": budget["MAX_PROCESSES"],
            "kill_on_close": False, "breakaway_allowed": False}
        if owned:
            self.owner.update(schema="ORIGINAL_NAMED_WORKLOAD_JOB_RESOURCE_OWNER_V1",
                job_name="Local\\FPG.synthetic", scope="WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES",
                controller_in_own_job=False, limit_flags=0x2308, kill_on_close=True)
        start = datetime(2026, 11, 27, 19, tzinfo=timezone.utc)
        def sample(index):
            return {"at_utc": (start + timedelta(milliseconds=index * 200)).isoformat(),
                "physical_total_bytes": 16 << 30, "physical_available_bytes": 8 << 30,
                "committed_bytes": (7 << 30) + index, "commit_limit_bytes": 24 << 30,
                "system_commit_historical_peak_bytes": 10 << 30,
                "pagefile_allocated_bytes": 8 << 30, "pagefile_in_use_bytes": 1 << 30,
                "pagefile_historical_peak_bytes": 2 << 30, "disk_free_bytes": 478 << 30,
                "job_member_count": 1, "job_private_bytes": (20 << 20) + index,
                "job_working_set_bytes": 24 << 20, "largest_process_peak_commit_bytes": 24 << 20,
                "job_peak_commit_bytes": 26 << 20, "job_peak_process_commit_bytes": 26 << 20,
                "job_member_pids": [98765 if owned else 12345], "elapsed_seconds": index / 5,
                "output_bytes": index * 4, "sample_index": index}
        recent = [sample(i) for i in range(25, 89)]
        peaks = {key: max(s[key] for s in recent) for key in (
            "committed_bytes", "pagefile_in_use_bytes", "job_private_bytes",
            "job_working_set_bytes", "job_peak_commit_bytes", "output_bytes")}
        schema = (r.HISTORICAL_OWNED_SCHEMA if owned else r.SCHEMA) if historical else (
            r.OWNED_SCHEMA if owned else r.RECEIPT_SCHEMA)
        self.value = {"schema": schema, **{k: self.row[k] for k in ("build_id", "source_fingerprint")},
            "subject_sha256": "a" * 64, "supervisor_pid": 12345,
            "started_at_utc": start.isoformat(), "finished_at_utc": recent[-1]["at_utc"],
            "budget": budget, "policy": copy.deepcopy(self.refs[1]), "policy_raw_utf8": policy.decode(),
            "implementation": copy.deepcopy(self.refs[0]), "ownership": copy.deepcopy(self.owner),
            "actual_child_exit_code": 0, "reason": None, "failure_class": None,
            "sample_count": 88, "first_sample": sample(1), "trigger_sample": None,
            "recent_samples": recent, "observed_peaks": peaks,
            "terminated_member_pids": [], "remaining_descendant_pids": [],
            "owned_descendants_quiescent": True, "errors": [], "scope_limit": "resource only"}
        return self.value

    def write_wire(self, value=None):
        self.path.write_bytes(r.encode_receipt(self.value if value is None else value))

    def validate(self, *, actual=0):
        return r.validate_receipt(self.root, self.row, "a" * 64, actual, self.refs,
                                  owned_ownership=self.owner if self.owned else None)

    def malformed(self, mutate, error=None):
        wire = json.loads(r.encode_receipt(self.value))
        mutate(wire)
        self.path.write_text(json.dumps(wire, separators=(",", ":")), encoding="utf-8")
        context = self.assertRaisesRegex(r.ResourceError, error) if error else self.assertRaises(r.ResourceError)
        with context:
            self.validate()

    def monitor(self):
        monitor = r.ResourceMonitor.__new__(r.ResourceMonitor)
        monitor.root, monitor.path = self.root, self.path
        monitor.record = copy.deepcopy(self.value)
        monitor.budget = self.value["budget"]
        monitor.owned_job = object() if self.owned else None
        monitor.native = mock.Mock(supervisor_pid=12345)
        monitor.native.members.return_value = [] if self.owned else [12345]
        monitor.observe = mock.Mock()
        monitor.closed = False
        monitor.count = self.value["sample_count"]
        monitor.samples = deque(copy.deepcopy(self.value["recent_samples"]), maxlen=64)
        monitor.first = self.value["first_sample"]
        monitor.trigger_sample = self.value["trigger_sample"]
        monitor.peaks = self.value["observed_peaks"]
        monitor.reason = self.value["reason"]
        monitor.terminated, monitor.errors = [], []
        return monitor

    def test_writer_keeps_all_64_samples_and_indices(self):
        value = self.fixture()
        original = copy.deepcopy(value)
        raw = r.encode_receipt(value)
        self.assertLess(len(raw), 30000)
        self.assertEqual(raw[-1:], b"\n")
        wire = json.loads(raw)
        self.assertEqual(wire["recent_samples"]["columns"], list(r.SAMPLE_COLUMNS))
        self.assertEqual(len(wire["recent_samples"]["rows"]), 64)
        decoded = r._decode_receipt(raw, owned=True, implementation=self.refs[0])
        self.assertEqual(decoded, original)
        self.assertEqual(value, original)
        self.assertEqual([s["sample_index"] for s in decoded["recent_samples"]], list(range(25, 89)))
        self.write_wire(); self.assertTrue(self.validate()["owned_descendants_quiescent"])

    def test_unnamed_new_schema_preserves_existing_owner_checks(self):
        self.fixture(owned=False)
        self.write_wire()
        self.assertEqual(json.loads(self.path.read_bytes())["schema"], r.RECEIPT_SCHEMA)
        self.assertIsNone(self.validate()["reason"])
        self.malformed(lambda v: v["ownership"].update(breakaway_allowed=True), "OWNERSHIP")

    def test_first_trigger_and_peak_observations_are_lossless(self):
        value = self.fixture()
        trigger = copy.deepcopy(value["recent_samples"][-1]); trigger["physical_available_bytes"] = 0
        value.update(reason="PHYSICAL_RESERVE", failure_class=r.FAILURE_CLASS,
            actual_child_exit_code=r.RESOURCE_STOP_EXIT, trigger_sample=trigger)
        decoded = r._decode_receipt(r.encode_receipt(value), owned=True, implementation=self.refs[0])
        for key in ("first_sample", "trigger_sample", "observed_peaks", "policy_raw_utf8"):
            self.assertEqual(decoded[key], value[key])
        self.write_wire()
        self.assertEqual(self.validate(actual=r.RESOURCE_STOP_EXIT)["reason"], "PHYSICAL_RESERVE")

    def test_historical_schemas_remain_fully_validated(self):
        for owned in (False, True):
            with self.subTest(owned=owned):
                self.fixture(owned=owned, historical=True)
                self.path.write_text(json.dumps(self.value), encoding="utf-8")
                self.assertIsNone(self.validate()["reason"])
                self.value["recent_samples"][-1]["job_private_bytes"] = True
                self.path.write_text(json.dumps(self.value), encoding="utf-8")
                with self.assertRaisesRegex(r.ResourceError, "SAMPLE_FIELDS"):
                    self.validate()

    def test_historical_large_receipt_is_not_rewritten(self):
        self.fixture(historical=True)
        raw = (json.dumps(self.value, indent=2) + "\n").encode()
        self.assertGreater(len(raw), 30000)
        self.path.write_bytes(raw); self.validate()
        self.assertEqual(self.path.read_bytes(), raw)

    def test_new_schema_rejects_historical_sample_list(self):
        self.fixture()
        self.malformed(lambda v: v.update(recent_samples=self.value["recent_samples"][:2]), "COLUMNS")

    def test_historical_schema_cannot_claim_current_implementation(self):
        self.fixture()
        self.value["schema"] = r.HISTORICAL_OWNED_SCHEMA
        self.path.write_text(json.dumps(self.value), encoding="utf-8")
        with self.assertRaisesRegex(r.ResourceError, "SCHEMA_DOWNGRADE"):
            self.validate()
        self.value["implementation"]["sha256"] = "0" * 64
        self.path.write_text(json.dumps(self.value), encoding="utf-8")
        with self.assertRaisesRegex(r.ResourceError, "SCHEMA_DOWNGRADE"):
            self.validate()

    def test_historical_schema_cannot_wrap_columns(self):
        self.fixture(historical=True)
        value = copy.deepcopy(self.value); value["schema"] = r.OWNED_SCHEMA
        wire = json.loads(r.encode_receipt(value)); wire["schema"] = r.HISTORICAL_OWNED_SCHEMA
        self.path.write_text(json.dumps(wire), encoding="utf-8")
        with self.assertRaisesRegex(r.ResourceError, "RECEIPT_BINDING"):
            self.validate()

    def test_columns_must_be_complete_unique_and_in_exact_order(self):
        self.fixture()
        columns = list(r.SAMPLE_COLUMNS)
        variants = [columns[::-1], columns[:-1], columns + ["unknown"],
                    [columns[0], *columns[:-1]]]
        for variant in variants:
            with self.subTest(columns=variant):
                self.malformed(lambda v: v["recent_samples"].update(columns=variant), "COLUMNS")

    def test_row_shape_and_nonempty_recent_window_are_checked(self):
        self.fixture()
        for rows in ([[]], [None], [{}], [[0] * 21]):
            with self.subTest(rows=rows):
                self.malformed(lambda v: v["recent_samples"].update(rows=rows), "COLUMNS")
        self.malformed(lambda v: v["recent_samples"].update(rows=[]), "RECEIPT_BINDING")

    def test_scalar_types_and_member_pids_use_original_validation(self):
        self.fixture()
        for name, bad in (("job_private_bytes", True), ("sample_index", 1.5),
                          ("physical_available_bytes", -1), ("job_member_pids", [True]),
                          ("elapsed_seconds", "1.0")):
            with self.subTest(name=name, bad=bad):
                self.malformed(lambda v: v["recent_samples"]["rows"][-1].__setitem__(
                    r.SAMPLE_COLUMNS.index(name), bad), "SAMPLE_FIELDS")

    def test_sample_count_indices_and_order_cannot_be_shortened(self):
        self.fixture()
        mutations = [lambda v: v.update(sample_count=89),
            lambda v: v["recent_samples"]["rows"].pop(0),
            lambda v: v["recent_samples"]["rows"].reverse(),
            lambda v: v["first_sample"].update(sample_index=2)]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.malformed(mutation, "SAMPLE_ORDER")

    def test_original_identity_exit_and_owner_bindings_remain_required(self):
        self.fixture()
        mutations = [lambda v: v.update(source_fingerprint="0" * 64),
            lambda v: v.update(actual_child_exit_code=True),
            lambda v: v.update(subject_sha256="0" * 64),
            lambda v: v["ownership"].update(job_name="Local\\FPG.other"),
            lambda v: v["ownership"].update(kill_on_close=False)]
        for mutation in mutations:
            with self.subTest(mutation=mutation): self.malformed(mutation)

    def test_peaks_policy_and_failure_trigger_are_not_weakened(self):
        self.fixture()
        mutations = [lambda v: v["observed_peaks"].update(output_bytes=0),
            lambda v: v.update(policy_raw_utf8=v["policy_raw_utf8"] + "\n# drift"),
            lambda v: v.update(reason="PHYSICAL_RESERVE", failure_class=r.FAILURE_CLASS,
                               trigger_sample=v["first_sample"]),
            lambda v: v.update(errors=["native close failed"])]
        for mutation in mutations:
            with self.subTest(mutation=mutation): self.malformed(mutation)

    def test_duplicate_keys_wrong_encoding_and_unknown_schema_fail_closed(self):
        self.fixture(); raw = r.encode_receipt(self.value)
        for invalid in (b'{"schema":"extra",' + raw[1:], b"\xef\xbb\xbf" + raw,
                        raw.decode().encode("utf-16")):
            with self.subTest(prefix=invalid[:10]):
                self.path.write_bytes(invalid)
                with self.assertRaises((ValueError, UnicodeError)): self.validate()
        for schema in ("BOUNDED_OWNED_JOB_RESOURCES_V999", [], {}, True, None):
            with self.subTest(schema=schema):
                self.malformed(lambda v: v.update(schema=schema), "BINDING")

    def test_strict_byte_limit_includes_terminal_lf(self):
        self.fixture(); self.value["scope_limit"] = ""
        size = len(r.encode_receipt(self.value))
        self.value["scope_limit"] = "x" * (29999 - size)
        accepted = r.encode_receipt(self.value)
        self.assertEqual(len(accepted), 29999)
        self.path.write_bytes(accepted); self.validate()
        self.value["scope_limit"] += "x"
        with self.assertRaisesRegex(r.ResourceError, "ENGINEERING_ERROR:RESOURCE_RECEIPT_OVERSIZE"):
            r.encode_receipt(self.value)
        self.path.write_bytes(accepted[:-1] + b" \n")
        with self.assertRaisesRegex(r.ResourceError, "RESOURCE_RECEIPT_OVERSIZE"):
            self.validate()

    def test_limit_counts_utf8_bytes_not_unicode_characters(self):
        self.fixture(); self.value["scope_limit"] = ""
        size = len(r.encode_receipt(self.value))
        self.value["scope_limit"] = "群" * ((30000 - size) // 3 + 1)
        wire = dict(self.value, recent_samples={"columns": list(r.SAMPLE_COLUMNS),
            "rows": [[s[k] for k in r.SAMPLE_COLUMNS] for s in self.value["recent_samples"]]})
        text = json.dumps(wire, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        self.assertLess(len(text), 30000); self.assertGreaterEqual(len(text.encode()), 30000)
        with self.assertRaisesRegex(r.ResourceError, "OVERSIZE"): r.encode_receipt(self.value)

    def test_writer_rejects_nonfinite_numbers_and_legacy_schema(self):
        self.fixture(); self.value["recent_samples"][0]["elapsed_seconds"] = float("nan")
        with self.assertRaisesRegex(r.ResourceError, "ENGINEERING_ERROR:RESOURCE_RECEIPT_ENCODING"):
            r.encode_receipt(self.value)
        self.value["schema"] = r.HISTORICAL_OWNED_SCHEMA
        with self.assertRaisesRegex(r.ResourceError, "WRITER_SCHEMA"): r.encode_receipt(self.value)

    def test_finish_refuses_oversize_before_opening_receipt(self):
        self.fixture(); monitor = self.monitor(); monitor.record["diagnostic"] = "x" * 30000
        with self.assertRaisesRegex(r.ResourceError, "ENGINEERING_ERROR:RESOURCE_RECEIPT_OVERSIZE"):
            monitor.finish(0)
        self.assertFalse(self.path.exists()); self.assertTrue(monitor.closed)
        monitor.native.close.assert_called_once_with()

    def test_finish_writes_new_schema_once_and_returns_bound_digest(self):
        self.fixture(); monitor = self.monitor()
        ref = monitor.finish(0)
        self.assertLess(ref["bytes"], 30000)
        self.assertEqual(json.loads(self.path.read_bytes())["schema"], r.OWNED_SCHEMA)
        self.assertEqual(ref, self.validate()["binding"])
        original = self.path.read_bytes()
        with self.assertRaisesRegex(r.ResourceError, "ALREADY_CLOSED"): monitor.finish(0)
        self.assertEqual(self.path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
