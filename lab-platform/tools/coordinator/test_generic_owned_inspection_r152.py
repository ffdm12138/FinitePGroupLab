"""Small synthetic tests for the generic owned-inspection adapter.

The database is :memory: and files are tiny, unexecuted fixtures. Rendering,
native interval authentication and metadata parsing are explicit unit seams;
their production validation remains separately covered by existing tests.
These tests provide no Lean, replay or mathematical certification evidence.
"""
from contextlib import closing
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import unittest

import build_input_manifest as inputs
import lineage_evidence as lineage_owner
from test_current_native_asset_adapters import PrivateFiles, extract, exact, need, digest, MODULE, EXPORTS


class GenericOwnedInspectionAdapterTests(PrivateFiles):
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.expected = b"exact unexecuted generic inspector fixture\n"
        self.source = self.write("work/session/fixture/generic.lean", self.expected)
        self.stdout = self.write(".coord/build_exit/B-inspector.stdout", b"unexecuted inspected fixture\n")
        self.template = self.write("tools/coordinator/bounded_inspector.lean", b"fixture template\n")
        self.renderer = self.write("tools/coordinator/theorem_tree.py", b"fixture renderer\n")
        self.contract = {"declarations": EXPORTS, "critical_declarations": []}
        self.spec = {"build_id": "B-inspector", "exports": EXPORTS, "scope": [MODULE],
            "limits": {"fixture": 1}, "rendering_limit_order": ["fixture"],
            "template": self.template, "renderer": self.renderer}
        self.row = {"build_id": "B-inspector", "task_id": "TASK", "run_id": "RUN",
            "class": "B1", "build_kind": "LEAN_FILE", "state": "DONE", "exit_code": 0, "tokens": 0,
            "command_origin": "MAIN_CANONICAL_BUILDER", "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
            "validated_target": self.source["path"], "source_fingerprint": self.source["sha256"],
            "content_key": "fixture-content"}
        self.conn.execute("CREATE TABLE builds(" + ",".join(
            k + (" INTEGER" if k in {"exit_code", "tokens"} else " TEXT") for k in self.row) + ")")
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")",
                          tuple(self.row.values()))
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,build_id,agent,task_id,run_id,payload)")
        self.conn.execute("INSERT INTO events VALUES(1,'BUILD_PASS','B-inspector','main','TASK','RUN','{}')")
        self.terminal = {"terminal": True, "child_returncode": 0, "resource_quiescence_qualified": True,
            "original_wait": {"path": "fixture.wait", "sha256": "1" * 64},
            "resource_observation": {"fixture": "original"}}
        self.owned = {"terminal": copy.deepcopy(self.terminal), "stdout": self.stdout,
                      "build_pass_event": {"event_id": 1}}
        self.observation = {"modules": {MODULE: {
            "olean_path": str(self.root / ".lake/build/lib/lean/FinitePGroups/Fixture.olean")}},
            "declarations": {}}
        self.owned_calls, self.legacy_calls, self.parse_calls = [], [], []
        def owned(root, conn, row, target):
            self.owned_calls.append((root, row, target))
            return self.owned
        def legacy(root, row, expected):
            self.legacy_calls.append((row, expected))
            return self.terminal
        def parse(raw, **kwargs):
            self.parse_calls.append((raw, kwargs))
            return self.observation
        database = SimpleNamespace(execute=self.conn.execute, close=lambda: None)
        self.io = SimpleNamespace(exact_keys=exact, exact_json=json.loads, read_ref=inputs.read_bound,
            read_bytes=lambda root, path: (root / path).read_bytes(),
            _open_db=lambda root: database, digest=digest)
        self.native = SimpleNamespace(_recorded_owned_native_build=owned)
        self.env = extract("lineage_evidence.py", ["actual_inspection"], {
            "Path": Path, "closing": closing, "hashlib": hashlib, "need": need, "io": self.io,
            "COMPANION_INSPECTION_SCHEMA": "CURRENT_BOUND_METADATA_COMPANION_INSPECTION_V1",
            "COMPACT_SEMANTIC_INSPECTION_SCHEMA": lineage_owner.COMPACT_SEMANTIC_INSPECTION_SCHEMA,
            "CROSS_MODULE_COMPANION_INSPECTION_SCHEMA": lineage_owner.CROSS_MODULE_COMPANION_INSPECTION_SCHEMA,
            "_render_inspection_source": lambda *args: self.expected.decode(),
            "stream_ref": lambda root, path: inputs.root_reference(root, path),
            "_static_ancestor_kernel": self.native,
            "legacy_evidence": SimpleNamespace(observe_standard_terminal=legacy),
            "_static_theorem_tree": SimpleNamespace(parse_output=parse)})
        self.conn.commit()

    def consume(self, **kwargs):
        return self.env["actual_inspection"](self.root, self.contract, self.spec,
                                             {"scope": [MODULE]}, **kwargs)

    def legacy_payload(self):
        return {"kind": "BUILD_RESULT", "actual_process_exit_code": 0,
            "content_key": self.row["content_key"], "resource_lock_released": True,
            "resource_quiescence_qualified": True,
            "ordinary_lean_original_wait": self.terminal["original_wait"],
            "resource_observation": self.terminal["resource_observation"]}

    def test_modern_interval_is_bound_and_grants_inspection_only(self):
        result = self.consume()
        self.assertEqual(self.owned_calls, [(self.root, self.row, self.source)])
        self.assertEqual(self.legacy_calls, [])
        self.assertEqual(result["stdout"], self.stdout)
        self.assertIs(result["terminal"], self.owned["terminal"])
        self.assertIs(result["observation"], self.observation)
        self.assertTrue(result["inspection_only_not_fresh_replay"])
        self.assertNotIn("mathematical_acceptance", result)
        self.assertNotIn("fresh_kernel_replay", result)
        self.assertEqual(self.parse_calls[0][1]["expected_exports"], EXPORTS)
        self.assertEqual(self.parse_calls[0][1]["expected_scope"], [MODULE])

    def test_modern_refusal_has_no_legacy_fallback(self):
        def refuse(*args):
            raise ValueError("ORIGINAL_OWNED_NATIVE_REQUIRED")
        self.native._recorded_owned_native_build = refuse
        with self.assertRaisesRegex(ValueError, "ORIGINAL_OWNED_NATIVE_REQUIRED"):
            self.consume()
        self.assertEqual(self.legacy_calls, [])
        self.assertEqual(self.parse_calls, [])

    def test_modern_stdout_is_rebound_before_parsing(self):
        def mutate(root, conn, row, target):
            self.write(self.stdout["path"], b"changed after original interval verification\n")
            return self.owned
        self.native._recorded_owned_native_build = mutate
        with self.assertRaisesRegex(ValueError, "INSPECTOR_OWNED_STDOUT_BINDING"):
            self.consume()
        self.assertEqual(self.parse_calls, [])
        self.assertEqual(self.legacy_calls, [])

    def test_unique_task_run_owner_and_owned_event_are_required(self):
        self.conn.execute("INSERT INTO events VALUES(2,'BUILD_PASS','B-inspector','main','TASK','RUN','{}')")
        with self.assertRaisesRegex(ValueError, "UNIQUE_OFFICIAL_INSPECTOR_PASS"):
            self.consume()
        self.conn.execute("DELETE FROM events WHERE event_id=2")
        for field, bad in [("task_id", "OTHER"), ("run_id", "OTHER"),
                           ("agent", "worker"), ("agent", "MAIN")]:
            with self.subTest(field=field, bad=bad):
                original = {"task_id": "TASK", "run_id": "RUN", "agent": "main"}[field]
                self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=1", (bad,))
                try:
                    with self.assertRaisesRegex(ValueError, "UNIQUE_OFFICIAL_INSPECTOR_PASS"):
                        self.consume()
                finally:
                    self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=1", (original,))
        for provenance in ("MAIN_STRUCTURED_VALIDATED", "UNKNOWN", None):
            with self.subTest(modern_provenance=provenance):
                self.conn.execute("UPDATE builds SET provenance_status=?", (provenance,))
                with self.assertRaisesRegex(ValueError, "OWNED_INSPECTOR_WORKER_PROVENANCE"):
                    self.consume()
        self.conn.execute("UPDATE builds SET provenance_status=?", ("LEASE_AND_SCOPE_VALIDATED",))
        self.owned["build_pass_event"]["event_id"] = 2
        with self.assertRaisesRegex(ValueError, "OWNED_INSPECTOR_PASS_IDENTITY"):
            self.consume()
        self.assertEqual(self.legacy_calls, [])
        self.assertEqual(self.parse_calls, [])

    def test_exact_executed_source_and_fingerprint_remain_required(self):
        self.write(self.source["path"], b"another inspector source\n")
        with self.assertRaisesRegex(ValueError, "EXACT_EXECUTED_INSPECTOR_SOURCE"):
            self.consume()
        self.write(self.source["path"], self.expected)
        self.conn.execute("UPDATE builds SET source_fingerprint=?", ("0" * 64,))
        with self.assertRaisesRegex(ValueError, "EXACT_EXECUTED_INSPECTOR_SOURCE"):
            self.consume()
        self.assertEqual(self.owned_calls, [])
        self.assertEqual(self.legacy_calls, [])
        self.assertEqual(self.parse_calls, [])

    def test_legacy_original_wait_and_every_pass_binding_are_preserved(self):
        original = self.legacy_payload()
        def set_payload(payload):
            self.conn.execute("UPDATE events SET agent='',payload=? WHERE event_id=1",
                              (json.dumps(payload),))
        set_payload(original)
        for provenance in ("LEASE_AND_SCOPE_VALIDATED", "UNKNOWN", None):
            with self.subTest(legacy_provenance=provenance):
                self.conn.execute("UPDATE builds SET provenance_status=?", (provenance,))
                with self.assertRaisesRegex(ValueError, "LEGACY_INSPECTOR_MAIN_PROVENANCE"):
                    self.consume()
        self.conn.execute("UPDATE builds SET provenance_status=?", ("MAIN_STRUCTURED_VALIDATED",))
        result = self.consume()
        self.assertIs(result["terminal"], self.terminal)
        self.assertEqual(self.owned_calls, [])
        for key, bad in [
            ("kind", "OTHER"), ("actual_process_exit_code", 1), ("content_key", "OTHER"),
            ("resource_lock_released", False), ("resource_quiescence_qualified", False),
            ("ordinary_lean_original_wait", {"changed": True}), ("resource_observation", {"changed": True})]:
            with self.subTest(binding=key):
                value = copy.deepcopy(original); value[key] = bad; set_payload(value)
                with self.assertRaisesRegex(ValueError, "INSPECTOR_OFFICIAL_PASS_BINDING"):
                    self.consume()
        set_payload(original)
        for key, bad in [("terminal", False), ("child_returncode", 1),
                          ("resource_quiescence_qualified", False)]:
            with self.subTest(terminal=key):
                prior = self.terminal[key]; self.terminal[key] = bad
                try:
                    with self.assertRaisesRegex(ValueError, "INSPECTOR_ORIGINAL_WAIT_AND_RESOURCES"):
                        self.consume()
                finally:
                    self.terminal[key] = prior
        self.assertEqual(self.owned_calls, [])

    def test_companion_keeps_its_early_return_and_registered_check(self):
        calls = []
        marker = {"inspection_only_not_fresh_replay": True}
        self.env["_companion_inspection"] = lambda *args: calls.append("companion") or marker
        self.env["_registered_inspection"] = lambda *args: calls.append("registered")
        self.spec = {"schema": self.env["COMPANION_INSPECTION_SCHEMA"]}
        self.assertIs(self.consume(), marker)
        self.assertEqual(calls, ["companion"])
        self.assertIs(self.consume(registered_environment={"bound": True}), marker)
        self.assertEqual(calls, ["companion", "registered", "companion"])
        self.assertEqual(self.owned_calls, [])
        self.assertEqual(self.legacy_calls, [])
        self.assertEqual(self.parse_calls, [])


if __name__ == "__main__":
    unittest.main()
