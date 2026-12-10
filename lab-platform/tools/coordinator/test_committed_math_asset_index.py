"""Five synthetic adapter tests; no native build, live DB, or mathematical qualification."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

import transaction_validation as validation
import transactions


class CommittedMathAssetIndexTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.executescript("CREATE TABLE tasks(task_id,state,owner_run_id,jsonl_raw);"
                              "CREATE TABLE events(event_id,ts,event_type,task_id,run_id,payload);"
                              "CREATE TABLE meta(key,value);")
        self.db.execute("INSERT INTO meta VALUES(?,?)", ("science_counters", "131/68"))
        self.contract = {
            "asset_id": "SYNTHETIC-DQ", "purpose": "Same specified character descent",
            "domain": "Arbitrary original G; actual normal W <= N; piW(N) <= Phi(G/W).",
            "accepted_scope": "The same character and constraint on the actual quotients; no finiteness assumption.",
            "statement_track": "CONDITIONAL", "modules": ["Synthetic.Descent"],
            "declarations": ["Synthetic.Descent.interface" + str(i) for i in range(11)],
            "asset_declarations": ["Synthetic.Descent.interface1"],
            "source_files": ["work/frozen-statement.md"],
            "not_safe_for": ["Nonzero-character existence", "All-prime P02 S_total"],
            "artifact_generation": {"declaration_origins": {"Synthetic.Descent.interface1": "Synthetic.Descent"}},
        }
        self.committed = {
            "schema": "CURRENT_MATH_REVIEW_COMMITTED_L4_V1", "asset_id": "SYNTHETIC-DQ",
            "reviewer_task_id": "REVIEW", "reviewer_run_id": "RUN",
            "snapshot_sha256": "a" * 64, "acceptance_transaction_id": "TX-SYNTHETIC-L4",
            "acceptance": {"path": "work/acceptance.json", "sha256": "b" * 64},
            "semantic_dossier": {"path": "work/semantic-dossier.json", "sha256": "c" * 64},
        }
        self.payload = {"asset_id": "SYNTHETIC-DQ", "review_task_id": "REVIEW", "done_event_id": 7,
                        "snapshot_sha256": "a" * 64, "acceptance_transaction_id": "TX-SYNTHETIC-L4"}
        card = {"math_review_inputs": {"contract": {"path": "work/contract.json"}}}
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)", ("REVIEW", "DONE", "", json.dumps(card)))
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)",
                        (7, "2026-12-01T00:00:00Z", "TASK_DONE", "REVIEW", "RUN",
                         json.dumps({"math_review_committed_l4": self.committed})))
        self.path = self.root / "docs/registry/objects.jsonl"
        self.path.parent.mkdir(parents=True)
        self.original = b"".join((json.dumps({"object_id": "OBJ-OLD-" + str(i),
            "core_status": "IN_CORE"}, separators=(", ", ": ")) + "\r\n").encode() for i in range(13))
        self.path.write_bytes(self.original)
        intake = validation.math_review_intake
        self.finish = self.stack.enter_context(patch.object(intake, "validate_finish", return_value=self.committed))
        self.admission = self.stack.enter_context(patch.object(intake, "validate_admission", return_value=None))
        self.stack.enter_context(patch.object(intake.strict, "_bound", return_value=self.contract))
        self.stack.enter_context(patch.object(validation, "followup_task_retirement_errors", return_value=[]))
        self.stack.enter_context(patch.object(validation, "followup_task_stage_errors", return_value=[]))

    def apply(self, payload=None):
        return transactions.apply_transaction_operations(self.db, self.root, {
            "transaction_id": "TX-SYNTHETIC-INDEX", "task_id": "",
            "operations": [{"op": "INDEX_COMMITTED_MATH_ASSET", "record": payload or self.payload}]})

    def rows(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def test_exact_scope_appends_once_and_preserves_all_historical_bytes(self):
        changed, applied = self.apply()
        self.assertEqual(changed, ["docs/registry/objects.jsonl"])
        self.assertEqual(applied, ["INDEX_COMMITTED_MATH_ASSET"])
        self.assertTrue(self.path.read_bytes().startswith(self.original))
        self.assertEqual(len(self.rows()), 14)
        row = self.rows()[-1]
        for field in ("domain", "accepted_scope", "statement_track", "not_safe_for"):
            self.assertEqual(row[field], self.contract[field])
        self.assertEqual(row["lean_decls"], self.contract["declarations"])
        self.assertEqual(row["evidence"]["committed_l4"], self.committed)
        self.assertTrue(row["catalog_only"])
        self.assertFalse(row["scientific_credit"])
        self.admission.assert_called_once()
        self.assertEqual(self.finish.call_args.args[2]["owner_run_id"], "RUN")

    def test_uncommitted_or_forged_l4_never_writes(self):
        for change, restore in (
            ("UPDATE tasks SET state='RUNNING'", "UPDATE tasks SET state='DONE'"),
            ("UPDATE events SET task_id='OTHER'", "UPDATE events SET task_id='REVIEW'"),
            ("UPDATE events SET event_type='PROGRESS'", "UPDATE events SET event_type='TASK_DONE'"),
        ):
            self.db.execute(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "REAL_DONE_REQUIRED"):
                self.apply()
            self.assertEqual(self.path.read_bytes(), self.original)
            self.db.execute(restore)
        for result in (None, {**self.committed, "asset_id": "FORGED"}):
            with self.subTest(result=result):
                self.finish.return_value = result
                with self.assertRaisesRegex(ValueError, "EXACT_COMMITTED_L4"):
                    self.apply()
                self.assertEqual(self.path.read_bytes(), self.original)
        self.finish.side_effect = ValueError("MATH_REVIEW:DISTINCT_ACTUAL_AUTHOR")
        with self.assertRaisesRegex(ValueError, "DISTINCT_ACTUAL_AUTHOR"):
            self.apply()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_source_drift_or_scope_injection_never_writes(self):
        for payload in ({**self.payload, "snapshot_sha256": "f" * 64},
                        {**self.payload, "accepted_scope": "All finite p-groups"}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.apply(payload)
            self.assertEqual(self.path.read_bytes(), self.original)
        self.admission.side_effect = ValueError("MATH_REVIEW:CURRENT_SNAPSHOT_SOURCE_PINS")
        with self.assertRaisesRegex(ValueError, "CURRENT_SNAPSHOT_SOURCE_PINS"):
            self.apply()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_identical_replay_is_noop_without_science_credit(self):
        self.apply()
        original = self.path.read_bytes()
        changed, _ = self.apply()
        self.assertEqual(changed, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(len(self.rows()), 14)
        self.assertEqual(self.db.execute("SELECT value FROM meta").fetchone()[0], "131/68")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_existing_object_or_same_asset_cannot_be_overwritten_or_reminted(self):
        for collision in ({"object_id": "OBJ-CURRENT-MATH-SYNTHETIC-DQ", "core_status": "CANDIDATE"},
                          {"object_id": "OBJ-OTHER", "asset_id": "SYNTHETIC-DQ", "core_status": "IN_CORE"},
                          {"object_id": "OBJ-OLD-DECL", "lean_decls": ["Synthetic.Descent.interface1"]}):
            before = self.original + (json.dumps(collision) + "\n").encode()
            self.path.write_bytes(before)
            with self.subTest(collision=collision), self.assertRaisesRegex(ValueError, "EXISTING_OBJECT_IMMUTABLE"):
                self.apply()
            self.assertEqual(self.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
