"""Exercise Program finish against real reuse validation and synthetic native data.

The fixture's byte artifacts and observer are explicitly synthetic. No compiler,
native process or production authority is created by these tests.
"""
from __future__ import annotations

import copy
import hashlib
import json
import unittest

import program as pg
import test_build_reuse as reuse_fixture
import test_program as program_fixture


class ProgramBuildObserverTests(unittest.TestCase):
    def setUp(self):
        self.fixture = reuse_fixture.TestBuildReuse(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.db = self.fixture.root, self.fixture.db
        self.manifest = program_fixture.manifest_fixture()
        statement = copy.deepcopy(self.manifest["tasks"][0])
        statement.update(task_id="TASK-LF-SPEC", target_id="LF00", kind="STATEMENT")
        proof = copy.deepcopy(statement)
        proof.update(task_id="TASK-LF-PROOF", kind="PROOF", depends_on=[statement["task_id"]],
                     specification_task=statement["task_id"])
        self.manifest["tasks"].extend([statement, proof])
        self.write(pg.PROGRAM_PATH, self.manifest)
        self.write("campaign/CURRENT_GOAL.md", "Goal: LITERATURE_REPRODUCTION\nScope version: LIT-FOLLOWUP-v1\n")
        self.write("docs/dispatch/tasks.jsonl", "")
        signature = {"declarations": ["FinitePGroups.Test.fixture"],
                     "modules": [reuse_fixture.MOD], "types": {"FinitePGroups.Test.fixture": "True"},
                     "source_map": "synthetic fixture only"}
        spec = {"schema": "PROGRAM_STATEMENT_CONTRACT_V1", "target_id": "LF00",
                "target_contract_sha256": pg.digest(pg.target_contract(self.manifest["targets"][0])),
                "task_signatures": {proof["task_id"]: signature}}
        self.write("work/signature.json", spec)
        self.write(pg.result_path(statement["task_id"]), {"schema": "PROGRAM_TASK_RESULT_V1",
                   "task_id": statement["task_id"], "task_sha256": pg.digest(statement),
                   "outcome": "PASS", "specification": self.ref("work/signature.json")})
        raw = pg.task_record(self.manifest, proof)
        self.row = {"task_id": proof["task_id"], "owner_run_id": "RUN-PROGRAM", "state": "RUNNING",
                    "jsonl_raw": json.dumps(raw)}
        self.write("work/evidence.txt", "synthetic Program integration evidence")
        self.result = {"schema": "PROGRAM_TASK_RESULT_V1", "task_id": proof["task_id"],
                       "run_id": "RUN-PROGRAM", "task_sha256": raw["program_task_sha256"],
                       "outcome": "PASS", "limitations": ["synthetic only"],
                       "evidence": [self.ref("work/evidence.txt")],
                       "build_ids": [reuse_fixture.OLD], "lean_declarations": signature["declarations"]}
        self.observation, self.observer = self.fixture.owned_fixture()

    def write(self, path, value):
        self.fixture.put(path, (value if isinstance(value, str) else json.dumps(value)).encode())

    def ref(self, path):
        return {"path": path, "sha256": hashlib.sha256((self.root / path).read_bytes()).hexdigest()}

    def finish(self, mode, observer):
        self.result["build_evidence_mode"] = mode
        self.write(pg.result_path(self.row["task_id"]), self.result)
        if mode == "EXECUTED_THIS_RUN":
            for table in ("builds", "events"):
                self.db.execute("UPDATE " + table + " SET task_id=?,run_id=? WHERE build_id=?",
                                (self.row["task_id"], self.row["owner_run_id"], reuse_fixture.OLD))
        return pg.validate_task_finish(self.root, self.db, self.row,
            fingerprint=lambda root, build: (self.fixture.ckey, self.fixture.fp),
            terminal_observer=observer)

    def test_executed_v3_requires_main_observer(self):
        self.assertEqual(self.finish("EXECUTED_THIS_RUN", None), "RESULT_BUILD_NOT_QUALIFIED")

    def test_executed_v3_uses_observed_terminal(self):
        self.assertEqual(self.finish("EXECUTED_THIS_RUN", self.observer), "")
        self.assertEqual(self.observer.call_args.args[2], 0)

    def test_executed_v3_rejects_nonterminal(self):
        self.observation["terminal"] = False
        self.assertEqual(self.finish("EXECUTED_THIS_RUN", self.observer), "RESULT_BUILD_NOT_QUALIFIED")

    def test_reused_v3_validates_current_complete_evidence(self):
        self.assertEqual(self.finish("REUSED_CURRENT", self.observer), "")
        self.assertEqual(self.observer.call_count, 1)

    def test_reused_v3_without_observer_is_refused(self):
        self.assertEqual(self.finish("REUSED_CURRENT", None), "RESULT_REUSED_OUTPUT_NOT_CURRENT")

    def test_reused_v3_incomplete_dependency_manifest_is_refused(self):
        self.observation.pop("dependency_manifest")
        self.assertEqual(self.finish("REUSED_CURRENT", self.observer), "RESULT_REUSED_OUTPUT_NOT_CURRENT")

    def test_reused_v3_changed_output_is_refused(self):
        self.fixture.olean.write_bytes(b"different artifact")
        self.assertEqual(self.finish("REUSED_CURRENT", self.observer), "RESULT_REUSED_OUTPUT_NOT_CURRENT")

    def test_observer_exception_cannot_finish_program(self):
        self.observer.side_effect = ValueError("native observation unavailable")
        self.assertEqual(self.finish("EXECUTED_THIS_RUN", self.observer), "RESULT_BUILD_NOT_QUALIFIED")


if __name__ == "__main__":
    unittest.main()
