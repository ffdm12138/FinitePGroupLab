"""Static private capture tests: no retired dispatcher, native Job, Lean or SQLite."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import measured_original_l4_r123 as subject


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def reference(root, relative):
    raw = (root / relative).read_bytes()
    return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def tree_snapshot(root):
    return {path.relative_to(root).as_posix(): (path.stat().st_mtime_ns, path.read_bytes())
            for path in root.rglob("*") if path.is_file()}


class Capture:
    """Build small inert JSON evidence; never execute the producer text."""
    def __init__(self, root, version="04", mode="live", name=None):
        self.root, self.mode = root, mode
        self.schema, self.config = next((key, value) for key, value in subject.VERSIONS.items()
                                       if value["version"] == version)
        name = name or ("production_l4_" + version if mode == "live" else "fixture_exit_private")
        self.scope = subject.SESSION + self.config["family"] + "/" + name
        self.directory = root / self.scope
        self.directory.mkdir(parents=True)
        producer = root / subject.PRODUCER
        producer.parent.mkdir(parents=True, exist_ok=True)
        producer.write_bytes(b"# inert historical test producer; never execute\n")
        other = root / "tools/coordinator/captured_dependency.py"
        other.write_bytes(b"# inert captured source dependency\n")
        sources = [reference(root, subject.PRODUCER), reference(root, other.relative_to(root).as_posix())]
        self.transaction_id = subject.PREFIX + version
        self.previous = "work/transactions/" + subject.PREFIX + self.config["previous"] + ".json"
        accepted = {"asset_id": "STATIC_TEST_ASSET", "accepted": "captured-data-only"}
        captured_subject = {"actor": "main", "task_id": "STATIC_CAPTURE", "attempt_id": "ATTEMPT-1",
            "fencing_generation": 1, "expected_writes": ["docs/registry/base_certificates.jsonl"],
            "operations": [{"op": "ACCEPT_BASE_ASSET", "record": accepted}],
            "handoff": None, "preconditions": [], "postconditions": []}
        self.write(self.previous, {"transaction_id": subject.PREFIX + self.config["previous"],
                                 "state": "ROLLED_BACK", **captured_subject})
        command = (["transaction", "--actor", "main", "validate-apply", "--transaction-id", self.transaction_id]
                   if mode == "live" else ["fixture_exit_23"])
        spec = {"command": command, "sources": sources}
        if mode == "live":
            spec.update(subject=captured_subject, old_failures={"old": reference(root, self.previous)["sha256"]})
        child, supervisor = {"pid": 42, "creation_filetime": 200}, {"pid": 41, "creation_filetime": 100}
        counters = {key: 0 for key in subject.COUNTERS}
        initial = {**counters, "active": 1, "total": 1}
        final = {**counters, "total": 2, "terminated": 2, "read_bytes": 12}
        rc = 125 if mode == "live" else 23
        reason = "TIME_BOUND" if mode == "live" else None
        self.documents = {
            "intent.json": {"mode": mode, "spec": spec, "utc_ns": 1, "supervisor_source": sources[0]},
            "dispatch.json": {"identity": supervisor},
            "launch.json": {"identity": child, "supervisor": supervisor, "creationflags": 0x08000000,
                            "kill_on_close": True, "job_initial": initial},
            "original_wait.json": {"identity": child, "rc": rc, "native_rc": rc, "reason": reason,
                                   "basis": "ORIGINAL_POPEN_WAIT", "utc_ns": 3}}
        self.samples = [
            {**initial, "elapsed": 0.0, "utc_ns": 1, "available": 9 << 30,
             "interval_min_available": 8 << 30, "interval_peak_active": 2},
            {**final, "elapsed": 1.0, "utc_ns": 2, "available": 8 << 30,
             "interval_min_available": 7 << 30, "interval_peak_active": 1}]
        self.raw = {"stdout.log": b"static output\n"}
        if version == "03":
            self.raw["stacks.log"] = b"captured stack text only\n"
        if mode == "live":
            self.documents.update({"source-after.json": copy.deepcopy(sources),
                "terminal.json": {"transaction_id": self.transaction_id, "state": "PREPARED", **captured_subject},
                "decision.json": None, "receipt.json": None})
            self.raw["registry-at-exit.jsonl"] = b"# captured registry\n"
        self.result = {"schema": self.schema, "mode": mode,
            "outcome": "NO_COMMIT_OBSERVED_PREPARED" if mode == "live" else "FIXTURE_EXIT_23",
            "source_stable": True, "identity": child, "stop_reason": reason, "native_exit": rc,
            "quiescent": True, "final_job": final, "sampled_peak_active": 2,
            "min_physical_available": 7 << 30, "elapsed_s": 1.25, "window_mechanism": "CREATE_NO_WINDOW"}
        if version == "04":
            self.result["observer"] = "EXTERNAL_WINDOWS_JOB_ONLY"
        self.flush()

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded(value))

    def flush(self):
        self.write(self.scope + "/intent.json", self.documents["intent.json"])
        intent_ref = reference(self.root, self.scope + "/intent.json")
        for name in ("dispatch.json", "launch.json"):
            self.documents[name]["intent"] = intent_ref
        for name, value in self.documents.items():
            self.write(self.scope + "/" + name, value)
        for name, raw in self.raw.items():
            (self.directory / name).write_bytes(raw)
        (self.directory / "samples.jsonl").write_bytes(b"".join(encoded(row) for row in self.samples))
        self.refresh_evidence()

    def refresh_evidence(self):
        names = set(self.documents) | set(self.raw) | {"samples.jsonl"}
        self.result["evidence"] = {name: reference(self.root, self.scope + "/" + name) for name in names}
        self.write(self.scope + "/measurement.json", self.result)

    def save_measurement(self):
        self.write(self.scope + "/measurement.json", self.result)

    def commit(self, *, rc=125, reason="TIME_BOUND"):
        self.result.update(native_exit=rc, stop_reason=reason,
            outcome="COMMITTED_MEASURED" if rc == 0 and reason is None else "COMMITTED_AFTER_NONZERO_OR_BOUND")
        self.documents["original_wait.json"].update(rc=rc, native_rc=rc, reason=reason)
        terminal = self.documents["terminal.json"]
        terminal.update(state="COMMITTED", record_sha256="e" * 64, projection_journal_completed=True)
        accepted = self.documents["intent.json"]["spec"]["subject"]["operations"][0]["record"]
        self.raw["registry-at-exit.jsonl"] = b"# captured registry\n" + encoded(accepted)
        decision = {"transaction_id": self.transaction_id, "record_sha256": terminal["record_sha256"],
                    "state": "COMMITTED", "operations_applied": ["ACCEPT_BASE_ASSET"],
                    "ledger_hash_after": {"docs/registry/base_certificates.jsonl":
                        hashlib.sha256(self.raw["registry-at-exit.jsonl"]).hexdigest()}}
        self.documents["decision.json"] = decision
        self.documents["receipt.json"] = copy.deepcopy(decision)
        self.flush()

    def read(self):
        return subject.read_capture(self.root, self.scope, mode=self.mode)


class ReadOnlyHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fpg-measured-history-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def assert_refused(self, capture, reason):
        with self.assertRaisesRegex(ValueError, reason):
            capture.read()

    def test_both_versions_preserve_complete_negative_history_without_authority(self):
        for version, count in (("03", 12), ("04", 11)):
            with self.subTest(version=version):
                capture = Capture(self.root / version, version)
                result = capture.read()
                self.assertEqual(result["recorded_outcome"], "NO_COMMIT_OBSERVED_PREPARED")
                self.assertEqual(len(result["declared_evidence"]), count)
                self.assertEqual(result["stop_reason"], "TIME_BOUND")
                self.assertEqual(result["scope"], "CAPTURED_HISTORY_ONLY")
                self.assertFalse(result["original_capture_identity_pinned"])
                for key in ("current_execution_authority", "current_main_qualification", "native_reexecuted",
                            "mathematical_acceptance", "current_l2", "current_l3", "current_l4"):
                    self.assertIs(result[key], False)

    def test_fixture_exit_and_bound_and_external_official_are_only_static_classifications(self):
        for version, kind in (("03", "exit"), ("04", "exit"), ("03", "bound"), ("04", "official")):
            with self.subTest(version=version, kind=kind):
                capture = Capture(self.root / (version + kind), version, "fixture", "fixture_" + kind + "_static")
                if kind != "exit":
                    rc, reason, command, outcome = ((125, "TIME_BOUND", ["fixture_bound_tree"], "FIXTURE_BOUNDED_TREE_125")
                        if kind == "bound" else (0, None, ["transaction", "--help"], "FIXTURE_OFFICIAL_STARTUP"))
                    capture.documents["intent.json"]["spec"]["command"] = command
                    capture.documents["original_wait.json"].update(rc=rc, native_rc=rc, reason=reason)
                    capture.result.update(native_exit=rc, stop_reason=reason, outcome=outcome)
                    capture.flush()
                self.assertEqual(capture.read()["recorded_outcome"], capture.result["outcome"])

    def test_read_twice_changes_no_file_or_mtime(self):
        capture = Capture(self.root)
        before = tree_snapshot(self.root)
        first, second = capture.read(), capture.read()
        self.assertEqual(first, second)
        self.assertEqual(before, tree_snapshot(self.root))

    def test_today_dependency_changes_do_not_rewrite_captured_source_stability(self):
        capture = Capture(self.root)
        path = self.root / "tools/coordinator/captured_dependency.py"
        path.write_bytes(b"# today's later refactor, unrelated to captured interval\n")
        self.assertTrue(capture.read()["captured_source_stable"])

    def test_missing_or_extra_declared_evidence_rejected(self):
        for extra in (False, True):
            with self.subTest(extra=extra):
                capture = Capture(self.root / str(extra))
                if extra:
                    capture.result["evidence"]["unexpected.log"] = capture.result["evidence"]["stdout.log"]
                else:
                    del capture.result["evidence"]["stdout.log"]
                capture.save_measurement()
                self.assert_refused(capture, "INCOMPLETE_OR_EXTRA_EVIDENCE")

    def test_missing_actual_file_rejected(self):
        capture = Capture(self.root)
        (capture.directory / "stdout.log").unlink()
        with self.assertRaises(FileNotFoundError):
            capture.read()

    def test_schema_and_mode_fail_closed(self):
        for key, value in (("schema", "V3"), ("schema", []), ("mode", "fixture")):
            with self.subTest(key=key, value=value):
                capture = Capture(self.root / str(len(list(self.root.iterdir()))))
                capture.result[key] = value
                capture.save_measurement()
                self.assert_refused(capture, "WRONG_MEASUREMENT_SCHEMA_OR_MODE")

    def test_relative_scope_and_bound_reference_paths(self):
        capture = Capture(self.root)
        for path in ("/absolute", "../escape", "C:/escape", "a\\b", "a//b", "a/./b", "a/b.", "NUL/x", "a/?"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                subject.read_capture(self.root, path, mode="live")
        capture.result["evidence"]["stdout.log"]["path"] = "tools/coordinator/captured_dependency.py"
        capture.save_measurement()
        self.assert_refused(capture, "EVIDENCE_PATH_BINDING")

    def test_identity_and_creation_mismatches_rejected(self):
        for key in ("pid", "creation_filetime"):
            with self.subTest(key=key):
                capture = Capture(self.root / key)
                capture.documents["original_wait.json"]["identity"] = {"pid": 42, "creation_filetime": 200, **{key: 99}}
                capture.flush()
                self.assert_refused(capture, "ORIGINAL_JOB_IDENTITY_MISMATCH")

    def test_original_wait_basis_native_exit_and_boolean_identity_rejected(self):
        for key, value in (("basis", "REOPENED_PID"), ("native_rc", 0), ("rc", True)):
            with self.subTest(key=key):
                capture = Capture(self.root / key)
                capture.documents["original_wait.json"][key] = value
                capture.flush()
                self.assert_refused(capture, "ORIGINAL_WAIT_MISMATCH")

    def test_original_intent_binding_cannot_be_replaced(self):
        capture = Capture(self.root)
        dispatch = copy.deepcopy(capture.documents["dispatch.json"])
        dispatch["intent"] = {**dispatch["intent"], "sha256": "a" * 64}
        capture.write(capture.scope + "/dispatch.json", dispatch)
        capture.refresh_evidence()
        self.assert_refused(capture, "ORIGINAL_JOB_IDENTITY_MISMATCH")

    def test_source_vector_and_subject_joins_fail_closed(self):
        for kind in ("source", "terminal", "predecessor", "command", "source_alias"):
            with self.subTest(kind=kind):
                capture = Capture(self.root / kind)
                if kind == "source":
                    capture.documents["source-after.json"][1]["sha256"] = "0" * 64
                elif kind == "terminal":
                    capture.documents["terminal.json"]["task_id"] = "DIFFERENT"
                elif kind == "predecessor":
                    capture.write(capture.previous, {"state": "ROLLED_BACK"})
                elif kind == "command":
                    capture.documents["intent.json"]["spec"]["command"] = ["transaction", "--help"]
                else:
                    refs = capture.documents["intent.json"]["spec"]["sources"]
                    refs.append({**refs[0], "path": refs[0]["path"].upper()})
                capture.flush()
                self.assert_refused(capture, "SOURCE|SUBJECT")

    def test_counter_quiescence_and_stop_reason_mismatch_rejected(self):
        for kind in ("counter", "quiescence", "reason", "time"):
            with self.subTest(kind=kind):
                capture = Capture(self.root / kind)
                if kind == "counter":
                    capture.result["min_physical_available"] = 1
                elif kind == "quiescence":
                    capture.result["quiescent"] = False
                elif kind == "reason":
                    capture.result["stop_reason"] = "OTHER"
                else:
                    capture.result["elapsed_s"] = 0.1
                capture.save_measurement()
                self.assert_refused(capture, "COUNTERS|IDENTITY|STOP_REASON|ELAPSED")

    def test_nonzero_commit_requires_full_captured_decision_chain(self):
        capture = Capture(self.root)
        capture.commit()
        result = capture.read()
        self.assertEqual(result["recorded_outcome"], "COMMITTED_AFTER_NONZERO_OR_BOUND")
        self.assertEqual(result["native_exit"], 125)
        self.assertFalse(result["current_l4"])

    def test_zero_commit_is_still_history_only(self):
        capture = Capture(self.root)
        capture.commit(rc=0, reason=None)
        self.assertEqual(capture.read()["recorded_outcome"], "COMMITTED_MEASURED")
        self.assertFalse(capture.read()["current_main_qualification"])

    def test_nonzero_commit_conflicting_receipt_record_and_registry_fail_closed(self):
        for kind in ("receipt", "record", "projection", "registry", "duplicates"):
            with self.subTest(kind=kind):
                capture = Capture(self.root / kind)
                capture.commit()
                if kind == "receipt":
                    capture.documents["receipt.json"]["transaction_id"] = "OTHER"
                elif kind == "record":
                    capture.documents["terminal.json"]["record_sha256"] = "f" * 64
                elif kind == "projection":
                    capture.documents["terminal.json"]["projection_journal_completed"] = False
                elif kind == "registry":
                    capture.raw["registry-at-exit.jsonl"] = b"{}\n"
                else:
                    capture.raw["registry-at-exit.jsonl"] *= 2
                capture.flush()
                self.assert_refused(capture, "COMMIT_PROVENANCE|REGISTRY_COMMIT")

    def test_pending_and_rolled_back_remain_distinct(self):
        for kind in ("pending", "rolled"):
            capture = Capture(self.root / kind)
            if kind == "pending":
                capture.documents["decision.json"] = {"state": "COMMITTED"}
                outcome = "COMMIT_DECISION_OR_RECEIPT_PENDING_RECONCILIATION"
            else:
                capture.documents["terminal.json"].update(state="ROLLED_BACK", projection_journal_completed=True)
                outcome = "ROLLED_BACK"
            capture.result["outcome"] = outcome
            capture.flush()
            self.assertEqual(capture.read()["recorded_outcome"], outcome)

    def test_declared_success_cannot_override_actual_classification(self):
        capture = Capture(self.root)
        capture.result["outcome"] = "COMMITTED_MEASURED"
        capture.save_measurement()
        self.assert_refused(capture, "UNSUBSTANTIATED_OUTCOME")

    def test_same_size_tamper_with_restored_mtime_rejected(self):
        capture = Capture(self.root)
        output = capture.directory / "stdout.log"
        before = output.stat()
        output.write_bytes(b"STATIC output\n")
        os.utime(output, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(output.stat().st_size, before.st_size)
        self.assert_refused(capture, "ALTERED_EVIDENCE")

    def test_duplicate_keys_and_nonfinite_numbers_rejected(self):
        for raw, reason in ((b'{"schema":1,"schema":2}', "DUPLICATE_JSON_KEY"), (b'{"x":NaN}', "NONFINITE_JSON_NUMBER")):
            with self.subTest(reason=reason):
                capture = Capture(self.root / reason)
                (capture.directory / "measurement.json").write_bytes(raw)
                self.assert_refused(capture, reason)

    def test_file_total_count_json_sample_and_registry_budgets(self):
        capture = Capture(self.root)
        for key, value, reason in (("MAX_FILE_BYTES", 1, "BYTE_BUDGET"), ("MAX_TOTAL_BYTES", 1, "BYTE_BUDGET"),
                                  ("MAX_FILES", 1, "FILE_BUDGET"), ("MAX_JSON_BYTES", 1, "BYTE_BUDGET"),
                                  ("MAX_SAMPLES", 1, "JSON_LINE_BUDGET")):
            with self.subTest(key=key), patch.object(subject, key, value):
                self.assert_refused(capture, reason)
        capture.commit()
        with patch.object(subject, "MAX_REGISTRY_ROWS", 0):
            self.assert_refused(capture, "JSON_LINE_BUDGET")

    def test_symlink_evidence_rejected(self):
        capture = Capture(self.root)
        output = capture.directory / "stdout.log"
        target = self.root / "alias-target.log"
        target.write_bytes(output.read_bytes())
        output.unlink()
        try:
            output.symlink_to(target)
        except OSError as exc:
            self.skipTest("Platform symlink privilege unavailable: " + str(exc))
        self.assert_refused(capture, "SYMLINK_OR_REPARSE_PATH")

    def test_reparse_attribute_refuses_before_read(self):
        capture = Capture(self.root)
        original = Path.lstat
        def lstat(path, *args, **kwargs):
            status = original(path, *args, **kwargs)
            if path.name == "stdout.log":
                return SimpleNamespace(st_mode=status.st_mode, st_file_attributes=0x400)
            return status
        with patch.object(Path, "lstat", lstat):
            self.assert_refused(capture, "SYMLINK_OR_REPARSE_PATH")

    def test_hardlink_and_case_aliases_rejected(self):
        capture = Capture(self.root)
        output, wait = capture.directory / "stdout.log", capture.directory / "original_wait.json"
        output.unlink()
        os.link(wait, output)
        capture.refresh_evidence()
        self.assert_refused(capture, "HARDLINK_PATH_ALIAS")
        reader = subject._Reader(self.root)
        reader.read(capture.scope + "/measurement.json")
        with self.assertRaisesRegex(ValueError, "CASE_PATH_ALIAS"):
            reader.read((capture.scope + "/measurement.json").upper())

    def test_external_schema_refuses_legacy_inprocess_stack_evidence(self):
        capture = Capture(self.root)
        (capture.directory / "stacks.log").write_bytes(b"unexpected\n")
        self.assert_refused(capture, "UNEXPECTED_IN_PROCESS_OBSERVER")

    def test_only_fixed_original_identity_can_get_original_label(self):
        capture = Capture(self.root)
        with self.assertRaisesRegex(ValueError, "FIXED_ORIGINAL_IDENTITY"):
            subject.read_original(capture.root, "04")
        with self.assertRaisesRegex(ValueError, "ORIGINAL_VERSION"):
            subject.read_original(capture.root, "05")

    def test_hash_and_parse_use_one_cached_file_snapshot(self):
        capture = Capture(self.root)
        opens = []
        original = Path.open
        def recording_open(path, *args, **kwargs):
            opens.append(path)
            return original(path, *args, **kwargs)
        with patch.object(Path, "open", recording_open):
            capture.read()
        self.assertEqual(len(opens), len(set(opens)))
        self.assertEqual(opens.count(capture.directory / "intent.json"), 1)

    def test_live_module_has_no_retired_execution_or_database_surface(self):
        tree = ast.parse(Path(subject.__file__).read_text(encoding="utf-8"))
        banned = {"subprocess", "ctypes", "sqlite3", "runpy", "argparse", "build_resources", "transactions"}
        imports = {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports |= {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertFalse(imports & banned)
        functions = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertEqual({name for name in functions if not name.startswith("_")}, {"read_capture", "read_original"})
        self.assertFalse(any(isinstance(node, ast.Name) and node.id in {"exec", "eval", "compile", "__name__"}
                             for node in ast.walk(tree)))
        self.assertFalse(any(isinstance(node, ast.Attribute) and node.attr in {"write_bytes", "write_text", "unlink", "mkdir"}
                             for node in ast.walk(tree)))
