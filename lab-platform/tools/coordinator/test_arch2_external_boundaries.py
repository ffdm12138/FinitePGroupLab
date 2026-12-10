"""Real private-file/SQLite refusals for the ARCH2 execution boundary.

All rows and wires below are explicitly synthetic unit data. These tests never
launch Lean/Lake, connect to the project's state.sqlite, or grant Main/science
credit. The tiny disposable database exercises the actual read-only predicates.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import arch2_collector as collector
import arch2_direct_coverage as direct
import arch2_external_inputs as inputs
import arch2_external_production as production
import arch2_external_evidence as evidence
import build_intent_policy


LEGACY_VECTOR = (
    "tools/coordinator/arch2_direct_coverage.py", "tools/coordinator/basis_replay.py",
    "tools/coordinator/basis_generation.py", "tools/coordinator/basis_inventory.py",
    "tools/coordinator/basis_environment.py", "tools/coordinator/build_runner.py",
    "tools/coordinator/builds.py", "tools/coordinator/fresh_artifact.py",
    "tools/coordinator/fresh_full_tree.py", "tools/coordinator/interrupted_generation_recovery.py",
    "tools/coordinator/lean_resource_lock.py", "tools/coordinator/arch2_external_frontend.lean",
)


def declared_ref(path, tag="a"):
    return {"path": path, "bytes": 17, "sha256": tag * 64}


def import_row(name):
    return {"module": name, "importAll": True, "isExported": False, "isMeta": False}


def finite_plan():
    return {"schema": inputs.EXTERNAL_PLAN_SCHEMA, "method": inputs.EXTERNAL_METHOD,
        "requested_modules": ["Private.Unit"],
        "modules": [{"module": "Private.Unit", "is_module": False,
                     "imports": [import_row("Init")], "source": declared_ref("Private/Unit.lean")}],
        "bootstrap_modules": [{"module": "Init", "is_module": False, "imports": [],
            "parts": [{"role": "olean", "reference": declared_ref("sdk/Init.olean")}],
            "trust_basis": declared_ref(inputs.EXTERNAL_MAIN + "unit-bootstrap.json")}],
        "toolchain": {"compiler": declared_ref("sdk/bin/lean.exe"),
            "pinned_toolchain": declared_ref("lean-toolchain"),
            "configuration_refs": [declared_ref("lake-manifest.json")],
            "implementation_refs": [declared_ref(path) for path in inputs.CURRENT_EXTERNAL_REQUIRED_IMPLEMENTATIONS]}}


class ExternalContractTests(unittest.TestCase):
    def test_v1_vector_and_finite_codec_keep_exact_historical_meaning(self):
        self.assertEqual(inputs.EXTERNAL_REQUIRED_IMPLEMENTATIONS, LEGACY_VECTOR)
        self.assertEqual(direct.EXTERNAL_REQUIRED_IMPLEMENTATIONS, LEGACY_VECTOR)
        value = finite_plan()
        value["toolchain"]["implementation_refs"] = [declared_ref(path) for path in LEGACY_VECTOR]
        before = copy.deepcopy(value)
        checked = inputs._external_plan(value)
        self.assertEqual(value, before)
        self.assertEqual(checked["plan"], before)
        self.assertEqual(checked["plan_sha256"], inputs._sha(before))
        self.assertFalse(checked["authority_validated"])
        self.assertFalse(checked["causal_credit"])
        # Parsing historical finite data is not authority for the new producer.
        with self.assertRaisesRegex(ValueError, "PRODUCER_IMPLEMENTATION_CLOSURE"):
            inputs._current_implementation_refs(value["toolchain"]["implementation_refs"])

    def test_v2_binds_actual_producer_and_refuses_consumer_back_pins(self):
        refs = [declared_ref(path) for path in inputs.CURRENT_EXTERNAL_REQUIRED_IMPLEMENTATIONS]
        inputs._current_implementation_refs(refs)
        for path in (inputs.INPUTS_PATH, inputs.PRODUCTION_PATH, "tools/coordinator/build_intent_policy.py"):
            with self.subTest(missing=path), self.assertRaisesRegex(ValueError, "IMPLEMENTATION_CLOSURE"):
                inputs._current_implementation_refs([r for r in refs if r["path"] != path])
        for path in inputs.EXTERNAL_CONSUMER_PATHS:
            with self.subTest(consumer=path), self.assertRaisesRegex(ValueError, "CONSUMER_IDENTITY"):
                inputs._current_implementation_refs([*refs, declared_ref(path)])
        with self.assertRaisesRegex(ValueError, "IMPLEMENTATION_CLOSURE"):
            inputs._current_implementation_refs([*refs, refs[0]])

    def test_ordered_duplicate_imports_stay_real_while_graph_is_closed(self):
        value = finite_plan()
        value["modules"][0]["imports"].append({**import_row("Init"), "isMeta": True})
        before = copy.deepcopy(value)
        checked = inputs._producer_plan(value)
        self.assertEqual(value, before)
        self.assertEqual(checked["plan"]["modules"][0]["imports"], before["modules"][0]["imports"])
        self.assertEqual(checked["plan_sha256"], inputs._sha(before))
        value["modules"][0]["imports"].append(import_row("Unpaid.Missing"))
        with self.assertRaisesRegex(ValueError, "EXTERNAL_UNDECLARED_DEPENDENCY"):
            inputs._producer_plan(value)
        value = finite_plan()
        value["bootstrap_modules"][0]["imports"] = [import_row("Init")]
        with self.assertRaisesRegex(ValueError, "EXTERNAL_IMPORT_CYCLE"):
            inputs._producer_plan(value)

    def test_real_canonical_policy_still_checks_all_persisted_axes(self):
        policy = build_intent_policy.build_policy("BASIS_REPLAY", inputs.EXTERNAL_TARGET)
        row = {"build_kind": "BASIS_REPLAY", "validated_target": inputs.EXTERNAL_TARGET,
            "weight": "LIGHT", "class": policy["build_class"], "resource_class": policy["resource_class"],
            "exclusive": int(policy["exclusive"]), "policy_version": policy["policy_version"],
            "scheduling_policy": policy["scheduling_policy"], "cmd": json.dumps(policy["command"])}
        before = copy.deepcopy(row)
        self.assertTrue(inputs.canonical_replay_row_policy(row, inputs.EXTERNAL_TARGET))
        self.assertIs(collector.canonical_replay_row_policy, inputs.canonical_replay_row_policy)
        self.assertEqual(row, before)
        changes = [{"weight": "HEAVY"}, {"exclusive": False}, {"resource_class": "B1"},
                   {"cmd": '["BASIS_REPLAY_V1","WRONG"]'}, {"policy_version": "OLD"},
                   {"resource_tier": "LIGHT"}, {"verification_scope": "ROOT"}]
        for change in changes:
            with self.subTest(change=change):
                self.assertFalse(inputs.canonical_replay_row_policy({**row, **change}, inputs.EXTERNAL_TARGET))


class _PrivateRoot(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="arch2-external-unit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class PrivateFiles(_PrivateRoot):
    def test_consumer_edit_keeps_native_selection_but_producer_edit_is_rejected(self):
        refs = [self.write(path, ("private producer unit " + path).encode())
                for path in inputs.CURRENT_EXTERNAL_REQUIRED_IMPLEMENTATIONS]
        for path in inputs.EXTERNAL_CONSUMER_PATHS:
            self.write(path, b"private consumer version A")
        checked = {"input_refs": refs, "plan_sha256": "a" * 64}
        snapshot = inputs._external_snapshot(self.root, checked)
        for path in inputs.EXTERNAL_CONSUMER_PATHS:
            self.write(path, b"private consumer version B")
        self.assertEqual(inputs._external_snapshot(self.root, checked), snapshot)
        producer = self.root / inputs.PRODUCTION_PATH
        raw, before = producer.read_bytes(), producer.stat()
        producer.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(producer, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "EXTERNAL_CURRENT_INPUT_CHANGED"):
            inputs._external_snapshot(self.root, checked)

    def test_same_size_source_change_and_reparse_alias_are_not_accepted(self):
        ref = self.write("Private/Source.lean", b"theorem fixture : True := by trivial\n")
        path = self.root / ref["path"]
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(raw.replace(b"True", b"Fals", 1))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "EXTERNAL_CURRENT_INPUT_CHANGED"):
            inputs._external_file(self.root, ref)
        for alias in ("Private/../Private/Source.lean", "Private/Source.lean:stream", "Private/Source.lean."):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "EXTERNAL_PATH_SEGMENTS"):
                inputs._external_ref({**ref, "path": alias})

    def test_new_execution_cannot_run_from_an_unbound_implementation_origin(self):
        with patch.object(production.generation, "record_command", side_effect=AssertionError("must not launch")):
            with self.assertRaisesRegex(ValueError, "PRODUCER_ACTUAL_EXECUTION_ORIGIN"):
                production.execute_external_production(self.root, inputs.EXTERNAL_TARGET, "B-private-unit")
        self.assertFalse((self.root / ".coord").exists())


class MainEventPredicates(_PrivateRoot):
    def setUp(self):
        super().setUp()
        db_path = self.root / ".coord/state.sqlite"
        db_path.parent.mkdir()
        self.db = sqlite3.connect(db_path)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY, event_type, build_id, task_id, run_id, agent, payload)")
        self.job = {"build_id": "B-private-unit", "task_id": "TASK-PRIVATE-UNIT", "run_id": "RUN-PRIVATE-UNIT",
                    "content_key": "a" * 64, "content_fingerprint": "private current fingerprint"}
        self.result = declared_ref(".coord/arch2_external/B-private-unit/result.json")
        self.payload = {"kind": "BUILD_RESULT", "actual_process_kind": "VALIDATED_REPLAY_SUPERVISOR",
            "class": "B2", "drain": True, "fingerprint_error": "", "stale_input": False,
            **{k: 0 for k in ("exit_code", "actual_process_exit_code", "supervisor_exit_code")},
            **{k: True for k in ("supervisor_exit_observed", "process_started", "execution_observed",
                                  "resource_lock_receipt_present", "resource_lock_released")},
            **{k: self.job["content_key"] for k in ("content_key", "admission_content_key", "recomputed_content_key")},
            **{k: self.job["content_fingerprint"] for k in ("content_fingerprint", "recomputed_content_fingerprint")},
            "basis_environment_evidence": {k: self.result[k] for k in ("path", "sha256")}}
        self.install(self.payload)

    def install(self, payload, **changes):
        self.db.execute("DELETE FROM events")
        row = {"event_id": 1, "event_type": "BUILD_PASS", "build_id": self.job["build_id"],
               "task_id": self.job["task_id"], "run_id": self.job["run_id"], "agent": "main",
               "payload": json.dumps(payload, sort_keys=True)}
        row.update(changes)
        self.db.execute("INSERT INTO events VALUES (:event_id,:event_type,:build_id,:task_id,:run_id,:agent,:payload)", row)
        self.db.commit()
        self.acceptance = {"event": {"event_id": 1, "row_sha256": inputs._sha(row)}}

    def call(self):
        return evidence._producer_pass_event(self.root, {"job": self.job, "result": self.result}, self.acceptance)

    def test_exact_actual_row_lookup_is_read_only_and_does_not_create_credit(self):
        path = self.root / ".coord/state.sqlite"
        before = path.read_bytes()
        value = self.call()
        self.assertEqual(value["task_id"], self.job["task_id"])
        self.assertEqual(path.read_bytes(), before)
        self.assertLess(len(before), 1024 * 1024)
        self.assertNotIn("mathematical_acceptance", value)

    def test_rehashed_wrong_owner_or_native_flags_remain_refused(self):
        for field in ("task_id", "run_id"):
            self.install(self.payload, **{field: "FOREIGN"})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "PASS_EVENT_JOB"):
                self.call()
        for field, wrong in (("actual_process_exit_code", False), ("resource_lock_released", False),
                             ("stale_input", True), ("recomputed_content_key", "b" * 64)):
            self.install({**self.payload, field: wrong})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call()

    def test_duplicate_missing_or_unbound_pass_is_refused(self):
        self.db.execute("INSERT INTO events SELECT 2,event_type,build_id,task_id,run_id,agent,payload FROM events")
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "UNIQUE_REAL_PASS"):
            self.call()
        self.db.execute("DELETE FROM events")
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "UNIQUE_REAL_PASS"):
            self.call()
        self.install(self.payload)
        self.acceptance["event"]["row_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "PASS_EVENT_IDENTITY"):
            self.call()


class ActualDependencyTests(unittest.TestCase):
    def test_new_owners_do_not_import_high_coverage_or_any_main_dispatcher(self):
        prohibited = {"arch2_collector", "arch2_direct_coverage", "basis_replay", "build_runner", "builds",
                      "stage_policy", "tasks", "operations", "transactions", "snapshot"}
        for module in (inputs, production, evidence):
            tree = ast.parse(Path(module.__file__).read_bytes().decode("utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.add((node.module or "").split(".")[0])
            with self.subTest(module=module.__name__):
                self.assertFalse(prohibited & imported)
        self.assertIs(direct._producer_validate_result, evidence._producer_validate_result)
        self.assertIs(direct.execute_external_production, production.execute_external_production)


if __name__ == "__main__":
    unittest.main()
