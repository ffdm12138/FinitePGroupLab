"""Private files/SQLite test historical consumption, not actual native execution.

The original Windows Job/wait/ACK verifier remains the production source body;
these tests explicitly seam its already-verified in-process output. They exercise
the new boundary with actual file hashes and SQLite rows, without a live Job,
Lean, production SQLite, or a caller-authored production PASS.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import tempfile
import unittest

import build_input_manifest as inputs
import native_data_contracts as data_contracts
from functools import partial

HERE = Path(__file__).resolve().parent
NEGATIVE_SCHEMA = "LEAN_FIXED_NEGATIVE_TASK_INPUTS_V1"
REF_FIELDS = ("query", "statement", "reader_toolchain", "reader_setup")


def extract(filename, name, env):
    tree = ast.parse((HERE / filename).read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(HERE / filename), "exec"), env)
    return env[name]


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


class NativeHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="native-history-private-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.target = "work/session/history-fixture/bounded_inspector.lean"
        refs = [self.write(name, content) for name, content in (
            ("lean-toolchain", b"pinned fixture\n"), ("lake-manifest.json", b"{}\n"),
            ("lakefile.toml", b"name = 'fixture'\n"),
            ("tools/coordinator/certification_negative.py", b"old consumer\n"),
            (self.target, b"theorem fixture : True := by trivial\n"))]
        binding = {"schema": NEGATIVE_SCHEMA, **{key: self.write(
            "work/session/history-fixture/" + key + ".json", inputs.canonical({"fixture": key}))
            for key in REF_FIELDS}}
        recipe = {"schema": "EXPLICIT_UNEXECUTED_NATIVE_TEST_SEAM", "build_id": "B-fixture"}
        marker = self.write(".coord/negative_bootstrap/B-fixture/.owner.json", inputs.canonical(
            {"schema": "OWNED_NEGATIVE_WORKSPACE_V1", "recipe": recipe}))
        stdout = self.write(".coord/build_exit/B-fixture.stdout", b"private raw observation\n")
        data = {"binding": binding, "source": refs[-1], "current": True,
            "native_input_interval_qualified": False, "mathematical_acceptance": False,
            "asset_settlement_allowed": False,
            "reader_tcb_observation": {"current": True, "native_input_interval_qualified": False,
                                       "mathematical_acceptance": False, "recipe": recipe}}
        subject = {"inputs_before": refs, "artifact_negative_inputs": binding,
                   "negative_recipe": recipe, "negative_workspace": marker}
        self.metadata = {"subject": subject, "child_returncode": 0, "child_pid": 17,
                         "stdout": stdout, "negative_data_observation": data}
        self.controller = {"errors": [], "negative_data_observation": copy.deepcopy(data)}
        metadata_ref = self.write(".coord/build_exit/B-fixture.metadata.json", inputs.canonical(self.metadata))
        controller_ref = self.write(".coord/build_exit/B-fixture.controller.json", inputs.canonical(self.controller))
        self.evidence = {"metadata": self.metadata, "controller": self.controller,
            "header_data": binding, "resource_observation": {"reason": None},
            "metadata_ref": metadata_ref, "controller_ref": controller_ref,
            **{key: self.write(".coord/build_exit/B-fixture." + key + ".json", inputs.canonical({"fixture": key}))
               for key in ("wait_ref", "closure_ref", "ack_ref")}}
        self.evidence["checked"] = [metadata_ref, controller_ref, stdout,
                                    *(self.evidence[k] for k in ("wait_ref", "closure_ref", "ack_ref"))]
        self.row = {"build_id": "B-fixture", "task_id": "TASK-fixture", "run_id": "RUN-fixture",
            "state": "DONE", "class": "B1", "build_kind": "LEAN_FILE", "exit_code": 0,
            "validated_target": self.target, "source_fingerprint": refs[-1]["sha256"],
            "content_key": "private-key", "content_fingerprint": "private-fingerprint"}
        negative = SimpleNamespace(TASK_SCHEMA=NEGATIVE_SCHEMA, REFERENCE_FIELDS=REF_FIELDS)
        adapter = SimpleNamespace(negative_inputs=negative,
            record_keys=lambda _value: {"observation": "negative_data_observation"},
            field=lambda record, _value, key: record["negative_" + key],
            workspace_marker=lambda _value, recipe: {"schema": "OWNED_NEGATIVE_WORKSPACE_V1", "recipe": recipe})
        def read(root, path, limit=16 << 20):
            raw, ref = inputs.read_file(path, limit=limit, retain=True)
            return raw, {"path": path.relative_to(root).as_posix(), **ref}
        api = SimpleNamespace(_ordinary_lean_need=need, _ordinary_lean_read=read)
        self.native = extract("build_terminal.py", "_owned_lean_recorded_interval", {
            "Path": Path, "owned_runtime": lambda _root: (api, None),
            "data_contracts": data_contracts, "input_manifest": inputs})
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        columns = ",".join('"' + key + '" ' + ("INTEGER" if key == "exit_code" else "TEXT") for key in self.row)
        self.conn.execute("CREATE TABLE builds(" + columns + ")")
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")", tuple(self.row.values()))
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,agent,build_id,payload,task_id,run_id)")
        observed = self.native(self.root, self.row, self.evidence)
        payload = {"kind": "BUILD_RESULT", "class": "B1", "stale_input": False,
            "actual_process_kind": "LAKE_CHILD", "child_termination_reason": "",
            **{key: True for key in ("strict_inputs_current", "resource_quiescence_qualified", "execution_observed",
                "supervisor_exit_observed", "process_started", "resource_lock_receipt_present", "resource_lock_released")},
            **{key: 0 for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code")},
            **{key: self.row["content_key"] for key in ("content_key", "admission_content_key", "recomputed_content_key")},
            **{key: self.row["content_fingerprint"] for key in ("content_fingerprint", "recomputed_content_fingerprint")},
            **{key: observed[key] for key in ("verified_metadata", "verified_stdout", "resource_observation")}}
        for key, field in (("original_wait", "ordinary_lean_original_wait"), ("controller", "ordinary_lean_controller"),
                           ("main_ack", "owned_job_main_ack"), ("main_job_closure", "owned_job_main_closure")):
            payload[field] = observed[key]
        self.payload = payload
        self.conn.execute("INSERT INTO events VALUES(1,'BUILD_PASS','main',?,?,?,?)", (
            self.row["build_id"], inputs.canonical(payload).decode(), self.row["task_id"], self.row["run_id"]))
        self.consumer = extract("certification_observe.py", "_recorded_native_pass", {
            "inputs": inputs, "need": need,
            "build_terminal": SimpleNamespace(historical_observation=lambda root, row, rc:
                self.native(root, row, self.evidence))})

    def write(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return inputs.root_reference(self.root, path)

    def consume(self):
        return self.consumer(self.root, self.conn, self.row["build_id"], "B1", "LEAN_FILE")

    def update_payload(self, **changes):
        self.payload.update(changes)
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=1", (inputs.canonical(self.payload).decode(),))

    def test_consumer_source_change_preserves_recorded_native_identity(self):
        before = self.consume()
        self.write("tools/coordinator/certification_negative.py", b"new formatting consumer\n")
        after = self.consume()
        self.assertEqual(before, after)
        self.assertFalse(after[1]["inputs_current"])
        self.assertTrue(after[1]["historical_native_interval_verified"])

    def test_source_change_same_size_and_mtime_refuses(self):
        path = self.root / self.target
        info, raw = path.stat(), path.read_bytes()
        path.write_bytes(raw.replace(b"True", b"Fake"))
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "HISTORICAL_MATHEMATICAL_INPUT_CHANGED"):
            self.consume()

    def test_lock_change_refuses(self):
        self.write("lean-toolchain", b"other toolchain\n")
        with self.assertRaisesRegex(ValueError, "HISTORICAL_MATHEMATICAL_INPUT_CHANGED"):
            self.consume()

    def test_frozen_query_change_refuses(self):
        self.write(self.evidence["header_data"]["query"]["path"], b"{}\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_stdout_change_refuses(self):
        self.write(self.metadata["stdout"]["path"], b"forged observation\n")
        with self.assertRaisesRegex(ValueError, "HISTORICAL_EVIDENCE_CHANGED"):
            self.consume()

    def test_workspace_change_refuses(self):
        self.write(self.metadata["subject"]["negative_workspace"]["path"], b"{}\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_controller_data_disagreement_refuses(self):
        self.controller["negative_data_observation"]["current"] = False
        with self.assertRaisesRegex(ValueError, "HISTORICAL_RECORDED_DATA_JOIN"):
            self.consume()

    def test_non_done_or_b2_result_cannot_use_fixed_negative_history(self):
        for changes in ({"state": "RUNNING"}, {"class": "B2", "build_kind": "LAKE_MODULE"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "HISTORICAL_FIXED_NEGATIVE_ONLY"):
                self.native(self.root, {**self.row, **changes}, self.evidence)

    def test_forged_main_actor_refuses(self):
        self.conn.execute("UPDATE events SET agent='worker'")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
            self.consume()

    def test_wrong_main_task_or_run_refuses(self):
        for column in ("task_id", "run_id"):
            self.conn.execute("UPDATE events SET " + column + "='other'")
            with self.subTest(column=column), self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
                self.consume()
            self.conn.execute("UPDATE events SET " + column + "=?", (self.row[column],))

    def test_later_unqualified_event_supersedes_old_pass(self):
        self.conn.execute("INSERT INTO events VALUES(2,'PROGRESS','main',?,?,?,?)", (
            self.row["build_id"], '{"kind":"BUILD_RESULT_UNQUALIFIED"}', self.row["task_id"], self.row["run_id"]))
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
            self.consume()

    def test_later_fail_supersedes_old_pass(self):
        self.conn.execute("INSERT INTO events VALUES(2,'BUILD_FAIL','main',?,?,?,?)", (
            self.row["build_id"], '{}', self.row["task_id"], self.row["run_id"]))
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
            self.consume()

    def test_pass_cannot_claim_unpaid_or_nonzero_execution(self):
        for key, value in (("strict_inputs_current", False), ("actual_process_exit_code", 1),
                           ("actual_process_exit_code", False), ("resource_quiescence_qualified", False)):
            original = self.payload[key]
            self.update_payload(**{key: value})
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
                self.consume()
            self.update_payload(**{key: original})

    def test_main_raw_reference_cannot_be_swapped(self):
        self.update_payload(verified_stdout=self.write("other.stdout", b"other\n"))
        with self.assertRaisesRegex(ValueError, "EXACT_VERIFIED_NATIVE_RAW"):
            self.consume()

    def test_main_wait_reference_cannot_be_swapped(self):
        self.update_payload(ordinary_lean_original_wait=self.write("other.wait", b"other\n"))
        with self.assertRaisesRegex(ValueError, "HISTORICAL_NATIVE_REF_JOIN"):
            self.consume()

    def test_unrelated_progress_does_not_erase_latest_pass(self):
        self.conn.execute("INSERT INTO events VALUES(2,'PROGRESS','main',?,?,?,?)", (
            self.row["build_id"], '{"kind":"OTHER_PROGRESS"}', self.row["task_id"], self.row["run_id"]))
        self.assertTrue(self.consume()[1]["historical_native_interval_verified"])


class ProducerProfileTests(unittest.TestCase):
    def setUp(self):
        self.profiles = ("OWNED_LEAN_HEADER_DATA_INPUTS_V1", "OWNED_LEAN_METADATA_DATA_INPUTS_V1",
            "OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1", "OWNED_LEAN_BUILD_RECORD_INPUTS_V1",
            "OWNED_LEAN_PRODUCER_INPUTS_V2", "OWNED_LEAN_PRODUCER_INPUTS_V3")
        # The unchanged lower-level vector is an explicit seam; these golden
        # hashes freeze this function's five historical additions and ordering.
        env = {"_owned_lean_need": need,
            "data_contracts": data_contracts,
            "_ordinary_lean_source_relative": lambda _kind, target: target,
            "_active_ordinary_lean_inputs": lambda _kind, _target:
                ("tools/coordinator/build_runner.py", "tools/coordinator/builds.py"),
            "LEGACY_HEADER_INPUT_PROFILE": self.profiles[0], "LEGACY_METADATA_INPUT_PROFILE": self.profiles[1],
            "LEGACY_NEGATIVE_INPUT_PROFILE": self.profiles[2], "LEGACY_RECORD_INPUT_PROFILE": self.profiles[3],
            "OWNED_LEAN_INPUT_PROFILE": self.profiles[5], "JOURNAL_PRODUCER_INPUT_PROFILE": self.profiles[5]}
        self.inputs = partial(extract("owned_native_inputs.py", "_historical_owned_lean_inputs", env),
                              input_profile=self.profiles[5])
        self.target = "work/session/profile/bounded_inspector.lean"

    def test_all_five_old_vectors_preserve_exact_order_and_identity(self):
        golden = ("3827f3b0c74e55993c6910dcb85cb48909512be39e323d660eebb0ff72eb6f1f",
            "bfcf1c3dbe76fd7e74e3b84db5c3497966be06c11ac0302210bf5dbc2558e8ae",
            "143cac37723399a49710ea59d337ee8b0c1dd4378862a9bf6ebe507cc1b80fc5",
            "3648805bb9bc728c68dcbdf246ba9833e508ac3d65d957dc5c092641b66a51f3",
            "8debc7805ea1277264ce00a9eda60df6c217d767a38ac38f45d520473f113795")
        for profile, expected in zip((None, *self.profiles[:4]), golden, strict=True):
            value = self.inputs("LEAN_FILE", self.target, input_profile=profile)
            actual = hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()
            with self.subTest(profile=profile):
                self.assertEqual(actual, expected)

    def test_new_profile_separates_only_consumers_and_explicit_producer_modules(self):
        old = self.inputs("LEAN_FILE", self.target, input_profile=self.profiles[3])
        current = self.inputs("LEAN_FILE", self.target)
        consumers = {"tools/coordinator/" + name for name in
                     ("certification_observe.py", "certification_service.py", "certification_negative.py")}
        producer_modules = {"tools/coordinator/" + name for name in
                           ("build_input_guards.py", "build_evidence_io.py", "windows_file_identity.py", "maintenance_journal.py")}
        self.assertTrue(consumers <= set(old))
        self.assertFalse(consumers.intersection(current))
        self.assertTrue(set(current) - set(old) <= producer_modules)
        self.assertEqual(tuple(x for x in current if x not in producer_modules),
                         tuple(x for x in old if x not in consumers))
        self.assertEqual(current[-1], self.target)
        self.assertEqual(len(current), len(set(current)))

    def test_installed_producer_v2_preserves_exact_vector(self):
        vector = self.inputs("LEAN_FILE", self.target, input_profile=self.profiles[4])
        actual = hashlib.sha256(json.dumps(vector, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(actual, "141027ae17cf0576b6b5d26a4f331a589d8a8b0356fd1e7d9021db5e4bf21ac8")

    def test_v3_only_adds_the_actual_shared_journal(self):
        old = self.inputs("LEAN_FILE", self.target, input_profile=self.profiles[4])
        current = self.inputs("LEAN_FILE", self.target, input_profile=self.profiles[5])
        added = "tools/coordinator/maintenance_journal.py"
        self.assertNotIn(added, old)
        self.assertEqual(current.count(added), 1)
        self.assertEqual(tuple(path for path in current if path != added), old)
        self.assertEqual(current[-1], self.target)

    def test_unknown_profile_never_selects_new_identity_by_default(self):
        for profile in ("OWNED_LEAN_BUILD_RECORD_INPUTS_V2", "", True):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                self.inputs("LEAN_FILE", self.target, input_profile=profile)


if __name__ == "__main__":
    unittest.main()
