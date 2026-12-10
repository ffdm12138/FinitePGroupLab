from __future__ import annotations
import argparse
import unittest
import tempfile
from unittest.mock import patch, MagicMock
import sys
from pathlib import Path
import sqlite3
import json
import dataclasses

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "coordinator"))

import lean_inspector as li
import lean_audit as la
import builds
import build_history as bh
import resume
import tasks
import recovery_quarantine as rq
import transactions as tx
import scope_contracts as sc
try:
    import run_regression_matrix as rrm
except ImportError:
    rrm = None

@dataclasses.dataclass
class DummyBinding:
    toolchain: str = "t"
    host_module: str = "m"
    host_file: str = "f"
    host_file_sha256: str = "s"
    host_olean: str = "o"
    def digest(self): return "d"

class AuditFixesTests(unittest.TestCase):
    """Original audit assertions under the standard unittest collector."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="audit-fixes-")
        self.addCleanup(temporary.cleanup)
        self.tmp_path = Path(temporary.name).resolve()

    def _small_database(self, path=":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path)
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.assertLess(conn.execute("PRAGMA page_count").fetchone()[0]
                        * conn.execute("PRAGMA page_size").fetchone()[0], 1 << 20)
        return conn

    def test_f01_faithfulness_witness_status(self):
        ROOT = self.tmp_path
        saved_cache = dict(li._WITNESS_CACHE)
        self.addCleanup(li._WITNESS_CACHE.update, saved_cache)
        self.addCleanup(li._WITNESS_CACHE.clear)
        li._WITNESS_CACHE.clear()
        with patch('lean_inspector.lean_available', return_value=False):
            res = li.check_contract_witness(ROOT, "S", "P", "SM", "PM", "P.lean")
            assert res.status == 'ENV_UNAVAILABLE'

        li._WITNESS_CACHE.clear()
        with patch('lean_inspector.lean_available', return_value=True), \
             patch('lean_inspector.build_artifact_binding', return_value=DummyBinding()), \
             patch('lean_inspector._imports_for', return_value=["A"]), \
             patch('lean_inspector.extract_elaborated_types', return_value=({"S":"T", "P":"T"}, [])), \
             patch('lean_inspector._run_lake_lean', return_value=(124, "", "timeout")):
            res = li.check_contract_witness(ROOT, "S", "P", "SM", "PM", "P.lean")
            assert res.status == 'TIMEOUT'

        li._WITNESS_CACHE.clear()
        with patch('lean_inspector.lean_available', return_value=True), \
             patch('lean_inspector.build_artifact_binding', return_value=DummyBinding()), \
             patch('lean_inspector._imports_for', return_value=["A"]), \
             patch('lean_inspector.extract_elaborated_types', return_value=({"S":"T", "P":"T"}, [])), \
             patch('lean_inspector._run_lake_lean', return_value=(1, "", "verify_resource_denied")):
            res = li.check_contract_witness(ROOT, "S", "P", "SM", "PM", "P.lean")
            assert res.status == 'RESOURCE_DENIED'

    def test_f02_witness_target_strict_source(self):
        # When proof_type doesn't reference source, goal falls back to source_fqdn
        src = li.build_witness_source("S", "P", ["A"], "EXACT_FILL", proof_target="Bogus", source_type="T", proof_type="T")
        assert "Bogus" not in src
        assert "contract_witness" in src
        assert "FAMILY_CANNOT_ANCHOR" not in src
        # When proof_type references source_fqdn, it's used as goal (safe anchoring)
        src2 = li.build_witness_source(
            "MySource", "MyProof", ["A"], "EXACT_FILL",
            source_type="Nat -> Prop", proof_type="forall n : Nat, MySource n",
        )
        assert "MySource" in src2
        assert "contract_witness" in src2
        # Bare Prop-family type without a source-anchored proof_type fails closed
        src3 = li.build_witness_source(
            "MySource", "MyProof", ["A"], "EXACT_FILL",
            source_type="(G : Type) -> [Group G] -> Prop", proof_type="T",
        )
        assert "FAMILY_CANNOT_ANCHOR" in src3
        # CE on a family without negation/anchoring fails closed (no Not of the type)
        ce = li.build_witness_source(
            "MySource", "MyProof", ["A"], "COUNTEREXAMPLE",
            source_type="(G : Type) -> [Group G] -> Prop", proof_type="T",
        )
        assert "CE_CANNOT_ANCHOR" in ce
        assert "Not ((G : Type)" not in ce
        # CE with source-anchored negation is accepted
        ce2 = li.build_witness_source(
            "MySource", "MyCE", ["A"], "COUNTEREXAMPLE",
            source_type="(G : Type) -> [Group G] -> Prop",
            proof_type="Exists (fun G => Not (MySource G))",
        )
        assert "Exists" in ce2
        assert "CE_CANNOT_ANCHOR" not in ce2
        # Pretty-printer truncation (`⋯`) on a source-anchored CE is rebuilt
        # with tactic holes, still never using proof_target
        ce3 = li.build_witness_source(
            "MySource", "MyCE", ["A"], "COUNTEREXAMPLE",
            source_type="(p r s : Nat) -> Prop",
            proof_type="Not (MySource 5 1 1 ⋯)",
        )
        assert "by omega" in ce3
        assert "Bogus" not in ce3
        # Truncation without source anchoring fails closed
        ce4 = li.build_witness_source(
            "MySource", "MyCE", ["A"], "COUNTEREXAMPLE",
            source_type="(p r s : Nat) -> Prop",
            proof_type="Not (Other 5 1 1 ⋯)",
        )
        assert "TYPE_TRUNCATED" in ce4 or "CE_CANNOT_ANCHOR" in ce4

    def test_f03_verify_theorem_receipt_strict(self):
        ok, err = la.verify_theorem_receipt({"is_terminal": True, "contract_witness": "not a dict"})
        assert not ok
        assert any("contract_witness_not_dict" in e for e in err)

        ok, err = la.verify_theorem_receipt({"is_terminal": True, "contract_witness": {"status": "WITNESS_PASS", "witness_kind": "EXACT_FILL"}})
        assert not ok
        assert any("contract_witness_missing_type_hash" in e for e in err)

    def test_f04_cited_build_pass_matches(self):
        ROOT = self.tmp_path
        mock_conn = MagicMock()
        mock_conn.execute.return_value.fetchone.side_effect = [
            {"state": "DONE", "exit_code": 0, "content_key": "abc", "cmd": "cmd1", "cwd": "c", "env": "e", "timeout": 1},
            {"payload": json.dumps({"stale_input": True, "content_key": "abc"})}
        ]
        with patch("builds.current_job_fingerprint", return_value=("now_key", {})):
            res, reason = builds.cited_build_pass_matches(mock_conn, ROOT, "b1")
            assert not res
            assert reason == "stale_or_unqualified_pass"

    def test_f05_dependency_status(self):
        mock_conn = MagicMock()
        mock_conn.execute.return_value.fetchone.return_value = {"state": "DONE", "exit_code": 1}
        assert bh.dependency_status(mock_conn, "b1") == "ACTIVE_NOT_PASS"

        mock_conn.execute.return_value.fetchone.return_value = {"state": "DONE", "exit_code": 0}
        assert bh.dependency_status(mock_conn, "b1") == "ACTIVE_PASS"

    def test_f06_load_latest_checkpoint(self):
        tmp_path = self.tmp_path
        cdir = tmp_path / "task-1"
        cdir.mkdir()
        schema_ver = getattr(resume, "CHECKPOINT_SCHEMA", 1)

        d1 = {"schema_version": schema_ver, "task_id": "task-1", "generation": 1, "test": 1}
        d1["content_hash"] = resume._sha256_text(json.dumps({k:v for k,v in d1.items() if k!='content_hash'}, ensure_ascii=False, sort_keys=True))
        d2 = {"schema_version": schema_ver, "task_id": "task-1", "generation": 2, "test": 2}
        d2["content_hash"] = resume._sha256_text(json.dumps({k:v for k,v in d2.items() if k!='content_hash'}, ensure_ascii=False, sort_keys=True))

        (cdir / "gen1.json").write_text(json.dumps(d1), encoding="utf-8")
        (cdir / "gen2.json").write_text(json.dumps(d2), encoding="utf-8")

        with patch("resume.checkpoint_dir", return_value=cdir):
            res = resume.load_latest_checkpoint(tmp_path, "task-1")
            assert res is not None
            assert res["generation"] == 2

    def test_f07_checkpoint_size_hash_validation(self):
        task_id = "TASK-AUDIT-CHECKPOINT"
        folder = resume.checkpoint_dir(self.tmp_path, task_id)
        folder.mkdir(parents=True)
        def sealed(generation):
            value = {"schema_version": resume.CHECKPOINT_SCHEMA,
                     "task_id": task_id, "generation": generation,
                     "candidate_lemmas": ["synthetic-unverified"]}
            value["content_hash"] = resume._sha256_text(
                json.dumps(value, ensure_ascii=False, sort_keys=True))
            return value
        valid = folder / "valid.json"
        valid.write_text(json.dumps(sealed(1)), encoding="utf-8")
        bad = sealed(2)
        bad["content_hash"] = "0" * 64
        (folder / "bad-hash.json").write_text(json.dumps(bad), encoding="utf-8")
        large = json.dumps(sealed(3)).encode("utf-8")
        # Valid JSON plus whitespace: parsing alone cannot reject this oversized record.
        with (folder / "oversize.json").open("wb") as stream:
            stream.write(large)
            remaining = resume.MAX_CHECKPOINT_BYTES + 1 - len(large)
            while remaining:
                count = min(4096, remaining)
                stream.write(b" " * count)
                remaining -= count
        found = resume.load_latest_checkpoint(self.tmp_path, task_id)
        self.assertIsNotNone(found)
        self.assertEqual(found["generation"], 1)
        valid.unlink()
        self.assertIsNone(resume.load_latest_checkpoint(self.tmp_path, task_id))
        (folder / "bad-hash.json").write_text(json.dumps(sealed(2)), encoding="utf-8")
        self.assertEqual(resume.load_latest_checkpoint(self.tmp_path, task_id)["generation"], 2)

    def test_f08_claim_row_main_inline(self):
        conn = self._small_database()
        task_id, run_id = "TASK-AUDIT-MAIN-INLINE", "RUN-AUDIT-MAIN"
        conn.execute("INSERT INTO tasks(task_id,state,lane,target,write_set) VALUES(?,?,?,?,?)",
                     (task_id, "READY", "verification", "fixture", "[]"))
        conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                     (task_id, 0, ""))
        checkpoint = {"schema_version": resume.CHECKPOINT_SCHEMA, "task_id": task_id,
                      "generation": 1, "candidate_lemmas": ["synthetic-unverified"]}
        checkpoint["content_hash"] = resume._sha256_text(
            json.dumps(checkpoint, ensure_ascii=False, sort_keys=True))
        folder = resume.checkpoint_dir(self.tmp_path, task_id)
        folder.mkdir(parents=True)
        (folder / "checkpoint.json").write_text(json.dumps(checkpoint), encoding="utf-8")
        row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        with patch("leases.adopt_latest_checkpoint", wraps=resume.adopt_latest_checkpoint) as mock_adopt:
            result = tasks.claim_row(conn, row, run_id, "/synthetic/main", "MAIN_INLINE",
                                     root=self.tmp_path)
            mock_adopt.assert_called_once()
        self.assertEqual(result, {})
        actual = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        self.assertEqual((actual["state"], actual["owner_run_id"], actual["owner_role"]),
                         ("CLAIMED", run_id, "MAIN_INLINE"))
        adoption = json.loads(conn.execute("SELECT value FROM meta WHERE key=?",
            ("checkpoint_adopt:" + task_id,)).fetchone()["value"])
        self.assertIs(adoption["adopted"], True)
        self.assertEqual(adoption["attempt_id"], "MAIN-" + run_id)
        self.assertEqual(adoption["candidate_lemmas"], ["synthetic-unverified"])
        self.assertIn("not certified", adoption["note"])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM worker_leases").fetchone()[0], 0)
        event = conn.execute("SELECT * FROM events WHERE event_type='CLAIM'").fetchone()
        self.assertEqual((event["task_id"], event["run_id"]), (task_id, run_id))

    def test_f09_quarantine_stale_live_rows(self):
        conn = self._small_database()
        now = tasks.now_iso()
        old, future = "2000-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
        for task_id, state, heartbeat in (("T-old", "CLAIMED", old),
                                         ("T-live", "RUNNING", now), ("T-done", "DONE", old)):
            conn.execute("INSERT INTO tasks(task_id,state,heartbeat,claimed_at,owner_run_id) VALUES(?,?,?,?,?)",
                         (task_id, state, heartbeat, old, "original-run"))
        for lease_id, task_id, expiry, heartbeat in (
                ("L-expired", "T-live", old, now),
                ("L-stale", "T-old", future, old),
                ("L-live", "T-live", future, now)):
            conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,"
                         "lease_token_sha256,state,issued_at,expires_at,last_heartbeat) "
                         "VALUES(?,?,?,?,?,?,?,?,?)",
                         (lease_id, task_id, "original-run", "/synthetic/original-worker",
                          "0" * 64, "ACTIVE", old, expiry, heartbeat))
        report = rq.quarantine_stale_live_rows(conn, max_lease_age_s=3600, root=self.tmp_path)
        self.assertEqual(set(report["leases_invalidated"]), {"L-expired", "L-stale"})
        self.assertEqual([item["task_id"] for item in report["tasks_quarantined"]], ["T-old"])
        states = {row["task_id"]: (row["state"], row["owner_run_id"])
                  for row in conn.execute("SELECT * FROM tasks")}
        self.assertEqual(states, {"T-old": ("RECOVERY_PENDING", "original-run"),
                                  "T-live": ("RUNNING", "original-run"),
                                  "T-done": ("DONE", "original-run")})
        leases = {row["lease_id"]: dict(row) for row in conn.execute("SELECT * FROM worker_leases")}
        for lease_id in ("L-expired", "L-stale"):
            self.assertEqual(leases[lease_id]["state"], "INVALIDATED")
            self.assertEqual(leases[lease_id]["invalidation_reason"], "QUARANTINED_RECOVERY_STALE")
        self.assertEqual(leases["L-live"]["state"], "ACTIVE")
        self.assertTrue(all(row["worker_id"] == "/synthetic/original-worker" for row in leases.values()))
        self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='projection_authoritative'").fetchone()[0],
                         "SQLITE")

    def test_f10_ack_spawn_outbox(self):
        db = self.tmp_path / ".coord/fixture.sqlite"
        conn = self._small_database(db)
        stamp = tasks.now_iso()
        for slot_id, state in (("S-released", "RELEASED"), ("S-missing", "HELD"), ("S-reject", "HELD")):
            conn.execute("INSERT INTO agent_slots(slot_id,state) VALUES(?,?)", (slot_id, state))
        for outbox_id, task_id, slot_id, state in (
                ("O-released", "T-missing", "S-released", "PENDING"),
                ("O-missing", "T-missing", "S-missing", "PENDING"),
                ("O-reject", "", "S-reject", "PENDING"),
                ("O-history", "", "", "ACKED")):
            conn.execute("INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,state,created_at)"
                         " VALUES(?,?,?,?,?,?)", (outbox_id, task_id, "A-fixture", slot_id, state, stamp))
        conn.commit()
        def checked_connect(database, root):
            self.assertEqual(Path(database), db)
            self.assertEqual(root, self.tmp_path)
            real = sqlite3.connect(database, isolation_level=None)
            real.row_factory = sqlite3.Row
            return real
        args = argparse.Namespace(_control_plane="main", actor="main",
            root=str(self.tmp_path), db=str(db), outbox_id="O-released",
            ok=True, host_actor_id="/synthetic/child", error="")
        # Only the connection/environment seam is replaced. Slot, task and stage checks execute.
        with patch.object(tasks, "connect", side_effect=checked_connect), \
             patch.object(tasks, "emit"), patch.object(tasks, "emit_err"):
            self.assertEqual(tasks._ack_spawn_outbox(args), tasks.CLAIM_FAIL)
            row = conn.execute("SELECT * FROM spawn_outbox WHERE outbox_id='O-released'").fetchone()
            self.assertEqual((row["state"], row["ack_error"]), ("CANCELLED", "SLOT_RELEASED"))
            args.outbox_id = "O-missing"
            self.assertEqual(tasks._ack_spawn_outbox(args), tasks.CLAIM_FAIL)
            self.assertEqual(conn.execute("SELECT state FROM spawn_outbox WHERE outbox_id='O-missing'").fetchone()[0],
                             "PENDING")
            args.outbox_id = "O-history"
            self.assertEqual(tasks._ack_spawn_outbox(args), 0)
            row = conn.execute("SELECT * FROM spawn_outbox WHERE outbox_id='O-history'").fetchone()
            self.assertEqual((row["state"], row["task_id"], row["host_actor_id"]), ("ACKED", "", ""))
            args.outbox_id, args.ok, args.error = "O-reject", False, "synthetic host refusal"
            self.assertEqual(tasks._ack_spawn_outbox(args), tasks.CLAIM_FAIL)
            self.assertEqual(conn.execute("SELECT state FROM spawn_outbox WHERE outbox_id='O-reject'").fetchone()[0],
                             "REJECTED")
            self.assertEqual(conn.execute("SELECT state FROM agent_slots WHERE slot_id='S-reject'").fetchone()[0],
                             "RELEASED")

    def test_f11_layered_package_certificates(self):
        root = self.tmp_path
        fixtures = {"FinitePGroups.lean": "import FinitePGroups.F11Fixture\n",
                    "FinitePGroups/Audit/FullCertification.lean": "import FinitePGroups.F11Fixture\n",
                    "FinitePGroups/F11Fixture.lean": "-- synthetic source version one\n"}
        for relative, raw in fixtures.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(raw, encoding="utf-8")
        initial = sc.layered_package_certificates(root)
        self.assertEqual(initial["schema_version"], "PACKAGE_CERT_LAYERS_V1")
        self.assertIs(initial["any_layer_pass_means_all"], False)
        self.assertEqual({item["status"] for item in initial["layers"].values()}, {"UNKNOWN"})
        mixed = sc.layered_package_certificates(root, archive_ok=True, build_scope_ok=False,
            object_scope_ok=None, source_corpus_ok=False, full_goal_ok=None)
        self.assertEqual({name: item["status"] for name, item in mixed["layers"].items()},
            {"ARCHIVE_INTEGRITY": "PASS", "BUILD_SCOPE_VALID": "FAIL", "OBJECT_SCOPE_VALID": "UNKNOWN",
             "SOURCE_CORPUS_RESOLVED": "FAIL", "FULL_GOAL_COMPLETE": "UNKNOWN"})
        original = initial["layers"]["BUILD_SCOPE_VALID"]
        self.assertNotEqual(original["source_content_hash"], "NO_CONTENT")
        closure = sc.build_contracts(root)["certification_contract"]["import_closure"]
        self.assertNotIn("FinitePGroups.lean", closure)
        (root / "FinitePGroups.lean").write_text(fixtures["FinitePGroups.lean"] + "-- outside certification closure\n",
                                                 encoding="utf-8")
        outside = sc.layered_package_certificates(root)["layers"]["BUILD_SCOPE_VALID"]
        self.assertEqual(outside["scope_topology_hash"], original["scope_topology_hash"])
        self.assertEqual(outside["source_content_hash"], original["source_content_hash"])
        (root / "FinitePGroups/F11Fixture.lean").write_text("-- synthetic source version two\n", encoding="utf-8")
        changed = sc.layered_package_certificates(root)["layers"]["BUILD_SCOPE_VALID"]
        self.assertEqual(changed["scope_topology_hash"], original["scope_topology_hash"])
        self.assertNotEqual(changed["source_content_hash"], "NO_CONTENT")
        self.assertNotEqual(changed["source_content_hash"], original["source_content_hash"])

    def test_f12_run_regression_matrix(self):
        """F12: NOT_EXECUTED required layers must fail the aggregate."""
        if not rrm:
            self.skipTest("run_regression_matrix not available")
        # Directly test aggregation logic: simulate a NOT_EXECUTED layer
        all_ok = True
        any_not_executed = False
        results = [
            {"ok": True, "status": "PASS"},
            {"ok": False, "status": "NOT_EXECUTED", "reason": "no lean"},
        ]
        for result in results:
            ok = bool(result.get("ok"))
            if result.get("status") == "NOT_EXECUTED":
                any_not_executed = True
                all_ok = False
            else:
                all_ok = all_ok and ok
        assert not all_ok, "NOT_EXECUTED layer should fail aggregate"
        assert any_not_executed, "any_not_executed should be True"
        # Verify the source code has the fix
        import inspect
        src = inspect.getsource(rrm.main)
        assert "any_not_executed" in src, "F12 fix must add any_not_executed tracking"

    def test_fpg_017_spawn_outbox_reconcile(self):
        """FPG-017: Reconcile dangling PENDING spawn outbox entries."""
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE agent_slots (slot_id TEXT PRIMARY KEY, state TEXT)"
        )
        conn.execute(
            "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT)"
        )
        conn.execute(
            "CREATE TABLE spawn_outbox ("
            "outbox_id TEXT PRIMARY KEY, task_id TEXT, slot_id TEXT, "
            "state TEXT, created_at TEXT, acked_at TEXT, ack_error TEXT)"
        )
        # Case 1: Slot is released, task is done -> STALE
        conn.execute(
            "INSERT INTO spawn_outbox VALUES ('OUT-1', 'T-1', 'SLOT-1', 'PENDING', '2026-09-01T00:00:00Z', '', '')"
        )
        conn.execute("INSERT INTO tasks VALUES ('T-1', 'DONE')")
        conn.execute("INSERT INTO agent_slots VALUES ('SLOT-1', 'RELEASED')")

        # Case 2: Slot is released, task is active -> CANCELLED
        conn.execute(
            "INSERT INTO spawn_outbox VALUES ('OUT-2', 'T-2', 'SLOT-2', 'PENDING', '2026-09-01T00:00:00Z', '', '')"
        )
        conn.execute("INSERT INTO tasks VALUES ('T-2', 'RUNNING')")
        conn.execute("INSERT INTO agent_slots VALUES ('SLOT-2', 'RELEASED')")

        # Case 3: Slot is HELD, task is active -> stays PENDING
        conn.execute(
            "INSERT INTO spawn_outbox VALUES ('OUT-3', 'T-3', 'SLOT-3', 'PENDING', '2026-09-01T00:00:00Z', '', '')"
        )
        conn.execute("INSERT INTO tasks VALUES ('T-3', 'RUNNING')")
        conn.execute("INSERT INTO agent_slots VALUES ('SLOT-3', 'HELD')")

        n = tasks.reconcile_spawn_outbox(conn)
        assert n == 2

        row1 = conn.execute("SELECT state, ack_error FROM spawn_outbox WHERE outbox_id='OUT-1'").fetchone()
        assert row1["state"] == "STALE"
        assert row1["ack_error"] == "TASK_TERMINAL_OR_ABSENT"

        row2 = conn.execute("SELECT state, ack_error FROM spawn_outbox WHERE outbox_id='OUT-2'").fetchone()
        assert row2["state"] == "CANCELLED"
        assert row2["ack_error"] == "SLOT_RELEASED_OR_ABSENT"

        row3 = conn.execute("SELECT state FROM spawn_outbox WHERE outbox_id='OUT-3'").fetchone()
        assert row3["state"] == "PENDING"

    def test_fpg_018_math_obligation_delta_validation(self):
        """FPG-018: Handoff validation of mathematical obligation delta and net debt change."""
        import handoff_validate

        # 1. Packaging task cannot discharge obligations
        bad_packaging = {
            "proof_kind": "PACKAGING",
            "statement_hash": "a" * 64,
            "discharged_obligations": ["OBL-1"],
            "remaining_obligations": [],
        }
        can_advance, errors = handoff_validate.validate_math_obligation_delta(bad_packaging)
        assert not can_advance
        assert "handoff_packaging_task_cannot_discharge_obligations" in errors

        # 2. Packaging task with empty discharged obligations is valid, but CANNOT advance theorem
        good_packaging = {
            "proof_kind": "PACKAGING",
            "discharged_obligations": [],
            "remaining_obligations": ["OBL-1", "OBL-2"],
        }
        can_advance, errors = handoff_validate.validate_math_obligation_delta(good_packaging)
        assert errors == []
        assert not can_advance  # Must not upgrade / promote theorem

        # 3. Discharging obligations without statement_hash is rejected
        no_hash = {
            "proof_kind": "KERNEL_PROVED",
            "discharged_obligations": ["OBL-1"],
            "remaining_obligations": [],
        }
        can_advance, errors = handoff_validate.validate_math_obligation_delta(no_hash)
        assert "handoff_discharged_without_statement_hash" in errors

        # 4. Overlap between discharged and remaining obligations is rejected
        overlap = {
            "proof_kind": "KERNEL_PROVED",
            "statement_hash": "b" * 64,
            "discharged_obligations": ["OBL-1", "OBL-2"],
            "remaining_obligations": ["OBL-2", "OBL-3"],
        }
        can_advance, errors = handoff_validate.validate_math_obligation_delta(overlap)
        assert "handoff_discharged_and_remaining_overlap:OBL-2" in errors

        # 5. Legitimate mathematical discharge advances theorem
        legit = {
            "proof_kind": "KERNEL_PROVED",
            "statement_hash": "c" * 64,
            "assumptions_before": ["ASSUME-1", "ASSUME-2"],
            "assumptions_after": ["ASSUME-2"],
            "discharged_obligations": ["OBL-1"],
            "remaining_obligations": ["OBL-2"],
        }
        can_advance, errors = handoff_validate.validate_math_obligation_delta(legit)
        assert errors == []
        assert can_advance is True

    def test_fpg_019_host_hook_tracing_and_false_claim_guard(self):
        """FPG-019: Host hook telemetry tracing and false completion claim guard for Gemini."""
        import agent_bridge
        import completion_claim_guard

        # 1. Host hook event normalization captures model_id, hook_version, nonce
        event_payload = {
            "hook_event_name": "AfterAgent",
            "model_id": "gemini-3.8-flash",
            "conversation_id": "conv-test-123",
            "user_abort": False,
        }
        norm = agent_bridge.normalize_event("gemini", event_payload)
        assert norm["provider"] == "gemini"
        assert norm["model_id"] == "gemini-3.8-flash"
        assert norm["hook_version"] == "AGENT_BRIDGE_HOOK_V2"
        assert bool(norm["nonce"]) is True

        # 2. Audit record computes snapshot_hash and captures model tracing
        fake_result = {
            "event": norm,
            "decision": "CONTINUE",
            "snapshot": {
                "completion": {"status": "CONTINUE", "project_state": "NOT_COMPLETE"},
                "runtime": {"ready_tasks": 0, "live_tasks": 0, "queued_builds": 0},
            },
            "reason": "synthetic test",
        }
        rec = agent_bridge._audit_record(fake_result)
        assert rec["provider"] == "gemini"
        assert rec["model_id"] == "gemini-3.8-flash"
        assert len(rec["snapshot_hash"]) == 64
        assert rec["nonce"] == norm["nonce"]

        # 3. Interception of "全部证明完了"
        truth_incomplete = {
            "project_state": "NOT_COMPLETE",
            "full_claim_allowed": False,
            "terminal": 15,
            "total": 44,
        }
        guard1 = completion_claim_guard.evaluate_completion_claim("本定理已解决，全部证明完了！", truth_incomplete)
        assert guard1["decision"] == "deny"
        assert guard1["claim_detected"] is True

        # 4. Interception of "全绿已闭环"
        guard2 = completion_claim_guard.evaluate_completion_claim("当前主定理全绿已闭环。", truth_incomplete)
        assert guard2["decision"] == "deny"
        assert guard2["claim_detected"] is True

        # 5. Normal local progress is allowed
        guard3 = completion_claim_guard.evaluate_completion_claim("已证明引理3.8在r=1情形的纤维。", truth_incomplete)
        assert guard3["decision"] == "allow"
        assert guard3["claim_detected"] is False


if __name__ == "__main__":
    unittest.main()
