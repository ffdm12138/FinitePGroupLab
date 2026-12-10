"""Finite replay boundary regressions; synthetic temp fixtures never become project evidence."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "coordinator"))

import basis_replay as replay
from basis_inventory import BasisError
from builds import (acquire_lean_resource_lock, build_policy, can_grant_build,
                    content_fingerprint_for_build, main_build_target, main_task_scope,
                    release_lean_resource_lock)
from build_runner import _allowed_command
from worker_protocol import WORKER_COMMANDS, validate_worker_request_target


class BasisReplayTests(unittest.TestCase):
    def fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        files = {"FinitePGroups.lean": "import FinitePGroups.A\n",
                 "FinitePGroups/A.lean": "import FinitePGroups.B\ndef A : Nat := B\n",
                 "FinitePGroups/B.lean": "def B : Nat := 0\n",
                 "lean-toolchain": "leanprover/lean4:v4.34.0-rc1\n",
                 "lakefile.toml": "name = 'Fixture'\n", "lake-manifest.json": "{}",
                 "article/main.tex": "Synthetic source fixture, no evidence.\n",
                 "docs/registry/objects.jsonl": "", "docs/registry/object_gates.jsonl": "",
                 "tools/coordinator/basis_replay.py": "# fixture adapter\n",
                 "tools/coordinator/build_runner.py": "# fixture runner\n"}
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        contract = {"asset_id": "BASE-A", "modules": ["FinitePGroups.A"],
                    "declarations": ["A"], "source_files": ["article/main.tex"]}
        path = root / replay.PORTFOLIO
        path.write_text(json.dumps({"schema": "TRUSTED_BASE_PORTFOLIO_V1", "assets": [contract]}))
        return root

    def machine_line(self, value="0", *, kind="definition", status="PRESENT", name="A"):
        row = {"name": name, "declaration_kind": kind, "elaborated_type": "Nat",
               "type_expr": "Expr.const Nat []", "definition": value,
               "definition_expr": "Expr.lit " + value if value else "", "body_status": status,
               "dependencies": ["Nat"], "axioms": []}
        return replay.ENV_PREFIX + json.dumps(row)

    def identity(self, root):
        return {"pinned": "leanprover/lean4:v4.34.0-rc1", "tools": {
            name: {"path": str(root / name), "sha256": "0" * 64}
            for name in ("lake", "lean", "leanchecker")}}

    def test_asset_target_traversal_and_unknown_fail_closed(self):
        root = self.fixture()
        for target in ("../BASE-A", "BASE-A/x", "C:/BASE-A", "BASE-A\\x", "UNKNOWN", ""):
            with self.subTest(target=target):
                self.assertFalse(main_build_target(root, replay.REPLAY_KIND, target)[0])
        self.assertEqual(main_build_target(root, replay.REPLAY_KIND, "BASE-A")[2], "BASE-A")

    def test_worker_surface_refuses_replay(self):
        root = self.fixture()
        self.assertEqual(WORKER_COMMANDS, {"heartbeat-submit", "handoff-submit", "build-intent-submit"})
        result = validate_worker_request_target(root, replay.REPLAY_KIND, "BASE-A")
        self.assertFalse(result[0])
        self.assertEqual(result[1], "WORKER_BASIS_REPLAY_FORBIDDEN")

    def test_fixed_replay_command_is_main_only(self):
        root = self.fixture()
        policy = build_policy(replay.REPLAY_KIND, "BASE-A")
        self.assertEqual(policy["command"], [replay.REPLAY_TAG, "BASE-A"])
        self.assertEqual(policy["resource_class"], "B2")
        with patch("build_runner.Path.cwd", return_value=root):
            self.assertTrue(_allowed_command(policy["command"], "MAIN_CANONICAL_BUILDER"))
            self.assertFalse(_allowed_command(policy["command"], "WORKER"))
            self.assertFalse(_allowed_command([replay.REPLAY_TAG, "BASE-A", "sh"], "MAIN_CANONICAL_BUILDER"))
            self.assertFalse(_allowed_command([replay.REPLAY_TAG, "../BASE-A"], "MAIN_CANONICAL_BUILDER"))

    def test_scope_requires_all_contracted_modules(self):
        root = self.fixture()
        task = {"write_set": "tools/", "read_set": "FinitePGroups/A.lean", "target": "audit"}
        self.assertTrue(main_task_scope(root, task, "BASE-A", replay.REPLAY_KIND))
        task["read_set"] = "FinitePGroups/B.lean"
        self.assertFalse(main_task_scope(root, task, "BASE-A", replay.REPLAY_KIND))

    def test_replay_shares_capacity_and_single_lean_lock(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
        conn.execute("CREATE TABLE builds(state TEXT,class TEXT,tokens INTEGER,exclusive INTEGER)")
        conn.execute("INSERT INTO builds VALUES('RUNNING','B1',1,0)")
        self.assertFalse(can_grant_build(conn, "B2", 1))
        conn.execute("UPDATE builds SET class='B2'")
        self.assertFalse(can_grant_build(conn, "B2", 2))
        root = self.fixture()
        self.assertTrue(acquire_lean_resource_lock(root, "BUILD:B-fixture:B2"))
        self.assertFalse(acquire_lean_resource_lock(root, "BUILD:B-second:B1"))
        release_lean_resource_lock(root)
        self.assertTrue(acquire_lean_resource_lock(root, "BUILD:B-second:B1"))
        release_lean_resource_lock(root)

    def test_transitive_source_change_invalidates_fingerprint(self):
        root = self.fixture()
        with patch.object(replay, "toolchain_identity", return_value=self.identity(root)):
            before = content_fingerprint_for_build(root, "B2", [replay.REPLAY_TAG, "BASE-A"], "BASE-A")
            (root / "FinitePGroups/B.lean").write_text("def B : Nat := 1\n")
            after = content_fingerprint_for_build(root, "B2", [replay.REPLAY_TAG, "BASE-A"], "BASE-A")
        self.assertNotEqual(before, after)

    def test_exact_definition_and_expr_bindings_change(self):
        zero, axs = replay.parse_inspection(self.machine_line("0"), ["A"])
        one, _ = replay.parse_inspection(self.machine_line("1"), ["A"])
        self.assertEqual(zero["A"]["elaborated_type"], "Nat")
        self.assertEqual(zero["A"]["definition"], "0")
        self.assertNotEqual(zero["A"]["definition_sha256"], one["A"]["definition_sha256"])
        self.assertNotEqual(zero["A"]["definition_expr_sha256"], one["A"]["definition_expr_sha256"])
        self.assertEqual(axs, {"A": []})

    def test_opaque_body_requires_actual_value(self):
        opaque, _ = replay.parse_inspection(self.machine_line("0", kind="opaque"), ["A"])
        self.assertEqual(opaque["A"]["body_status"], "PRESENT")
        with self.assertRaises(BasisError):
            replay.parse_inspection(self.machine_line("", kind="opaque", status="NO_BODY"), ["A"])
        axiom, _ = replay.parse_inspection(self.machine_line("", kind="axiom", status="NO_BODY"), ["A"])
        self.assertEqual(axiom["A"]["body_status"], "NO_BODY")

    def test_malformed_duplicate_and_missing_exports_rejected(self):
        for text in ("PASS", replay.ENV_PREFIX + "{", self.machine_line() + "\n" + self.machine_line(),
                     self.machine_line(name="B"), self.machine_line("", status="PRESENT")):
            with self.subTest(text=text):
                with self.assertRaises(BasisError):
                    replay.parse_inspection(text, ["A"])

    def test_generated_inspection_contains_actual_bodies_and_fixed_scope(self):
        context = replay.load_asset(self.fixture(), "BASE-A")
        source = replay.inspection_source_for_contract(context["contract"], context["snapshot"]["local_module_closure"])
        self.assertTrue(source.startswith("import "))
        self.assertIn("env.checked.get.find? name", source)
        self.assertIn("import FinitePGroups.A", source)
        self.assertIn("ci.value? (allowOpaque := true)", source)
        self.assertIn("reprStr ci.type", source)
        self.assertIn("collectAxioms name", source)
        self.assertIn('"FinitePGroups.B".toName', source)
        self.assertNotIn("__EXPORTS__", source)

    def test_no_missing_checker_fallback(self):
        root = self.fixture()
        with patch.dict("os.environ", {"ELAN_HOME": str(root / "missing-elan")}):
            with self.assertRaisesRegex(BasisError, "PINNED_TOOL_MISSING"):
                replay.toolchain_identity(root)

    def test_unexecuted_manifest_and_absent_job_are_rejected(self):
        root = self.fixture()
        output = replay.replay_output_dir(root, "B-fixture")
        output.mkdir(parents=True)
        (output / "environment.json").write_text(json.dumps({"schema": replay.ENV_SCHEMA,
                "execution_status": "NOT_RUN", "exit_code": 0, "status": "PASS"}))
        with self.assertRaisesRegex(BasisError, "NOT_EXECUTED"):
            replay.validate_replay_result(root, {"validated_target": "BASE-A", "build_id": "B-fixture"})
        with self.assertRaises(BasisError):
            replay.checked_job(root, "BASE-A", "B-fixture")


if __name__ == "__main__":
    unittest.main()
