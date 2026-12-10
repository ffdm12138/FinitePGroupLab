"""V4.3 negative/transition tests with real tiny in-memory SQLite only.

Fixture acceptance is a consumer-unit test, never production science evidence.
"""
from datetime import datetime, timedelta, timezone
import ast
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import research_continuity as policy
from test_support import synthetic_database


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.context = synthetic_database()
        self.conn = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        self.conn.executescript("""
            CREATE TABLE tasks(task_id TEXT PRIMARY KEY,state TEXT,owner_run_id TEXT,
              target TEXT,build_class TEXT,jsonl_raw TEXT);
            CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,event_type TEXT,
              agent TEXT,payload TEXT,object_id TEXT,task_id TEXT,run_id TEXT DEFAULT '',build_id TEXT DEFAULT '');
        """)
        self.task("G5", "tools/coordinator/main_turn_gate.py", ["REQ-FPG-064", "REQ-FPG-065"])
        self.record("INIT")

    def task(self, tid, target, requirements=()):
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?)",
            (tid, "RUNNING", "run-" + tid, target, "NONE", json.dumps({"requirement_ids": list(requirements)})))

    def append(self, payload, tid="G5"):
        return self.conn.execute("INSERT INTO events(event_type,agent,payload,object_id,task_id,run_id) VALUES(?,?,?,?,?,?)",
            ("PROGRESS", "main", json.dumps(payload), policy.GOVERNANCE_KIND, tid, "run-" + tid)).lastrowid

    def record(self, action, tid="G5", **fields):
        value = policy.prepare_governance_event(self.conn,
            {"kind": policy.GOVERNANCE_KIND, "action": action, **fields}, tid, "run-" + tid)
        self.append(value, tid)
        return value

    def complete(self, tid):
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
        self.conn.execute("UPDATE tasks SET state='DONE' WHERE task_id=?", (tid,))
        eid = self.conn.execute("INSERT INTO events(event_type,agent,payload,object_id,task_id) VALUES(?,?,?,?,?)",
            ("TASK_DONE", "", "{}", "", tid)).lastrowid
        value = policy.governance_completed_act(self.conn, row, eid)
        self.append(value, tid)
        return value

    def state(self):
        return policy.governance_last(self.conn)[1]

    def two_acts(self, suffix=""):
        for name in ("A" + suffix, "B" + suffix):
            self.task(name, "tools/coordinator/" + name + ".py")
            self.complete(name)

    def test_initialization_is_single_and_does_not_assert_old_science(self):
        state = self.state()
        self.assertEqual(state["baseline_history"], "UNKNOWN_BEFORE_ACTIVATION")
        self.assertEqual(state["maintenance_exemptions_used"], 1)
        with self.assertRaisesRegex(ValueError, "ALREADY_INITIALIZED"):
            self.record("INIT")

    def test_caller_cannot_supply_or_clear_counters(self):
        with self.assertRaisesRegex(ValueError, "FIELDS_INVALID"):
            self.record("ATTEMPT", consecutive_zero_science_acts=0)

    def test_initial_g5_exemption_does_not_extend_to_another_task(self):
        self.complete("G5")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 0)
        self.task("NEW", "tools/coordinator/new.py", ["REQ-FPG-065"])
        with self.assertRaisesRegex(ValueError, "EXEMPTION_BUDGET"):
            self.record("MAINTENANCE_EXEMPTION", "NEW")
        self.complete("NEW")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 1)

    def test_two_harness_completions_trigger_without_fake_scientific_reset(self):
        self.two_acts()
        observation = policy.governance_observation(self.conn)
        self.assertEqual(observation["state"]["consecutive_harness_only_acts"], 2)
        self.assertEqual(policy.governance_decision(observation), "STOP_LOSS_REORIENT")
        self.assertFalse(observation["mathematical_acceptance"])

    def test_attempt_threshold_is_strictly_greater_than_three(self):
        self.record("ATTEMPT")
        self.record("ATTEMPT")
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.record("ATTEMPT")
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "STOP_LOSS_REORIENT")

    def test_elapsed_threshold_is_strictly_greater_than_two_hours(self):
        observation = policy.governance_observation(self.conn)
        start = datetime.fromisoformat(observation["state"]["local"]["started_at"])
        self.assertEqual(policy.governance_decision(observation, start + timedelta(hours=2)), "")
        self.assertEqual(policy.governance_decision(observation, start + timedelta(hours=2, microseconds=1)), "STOP_LOSS_REORIENT")

    def test_reorient_without_a_trigger_is_refused(self):
        with self.assertRaisesRegex(ValueError, "NO_REORIENT_TRIGGER"):
            self.record("REORIENT", reason="change", next_route="route-b")

    def test_reorientation_preserves_anti_cheat_totals_and_cannot_be_replayed(self):
        self.two_acts()
        self.record("REORIENT", reason="two unproductive acts", next_route="route-b")
        state = self.state()
        self.assertEqual(state["consecutive_zero_science_acts"], 2)
        self.assertEqual(state["consecutive_reorient_triggers"], 1)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        with self.assertRaisesRegex(ValueError, "NO_REORIENT_TRIGGER"):
            self.record("REORIENT", reason="repeat", next_route="route-c")

    def test_two_evidenced_reorientations_require_user_decision(self):
        self.two_acts()
        self.record("REORIENT", reason="first failed route", next_route="route-b")
        self.two_acts("2")
        self.record("REORIENT", reason="second failed route", next_route="route-c")
        observation = policy.governance_observation(self.conn)
        self.assertEqual(observation["state"]["consecutive_zero_science_acts"], 4)
        self.assertEqual(policy.governance_decision(observation), "WAIT_USER_DECISION")

    def test_unverified_performance_boolean_and_raw_build_pass_cannot_reset(self):
        self.two_acts()
        eid = self.conn.execute("INSERT INTO events(event_type,agent,payload,object_id,task_id) VALUES(?,?,?,?,?)",
            ("BUILD_PASS", "main", "{}", "", "A")).lastrowid
        for candidate in (None, True, {"event_id": eid, "evidence_sha256": "a" * 64}):
            with self.assertRaises(ValueError):
                policy.prepare_governance_event(self.conn,
                    {"kind": policy.GOVERNANCE_KIND, "action": "VERIFIED_PERFORMANCE", "acceptance_event_id": eid},
                    "", "", verified_performance=candidate)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)

    def test_current_verified_performance_reference_resets_once(self):
        self.two_acts()
        digest = "a" * 64
        eid = self.conn.execute("INSERT INTO events(event_type,agent,payload,object_id,task_id) VALUES(?,?,?,?,?)",
            ("PERF_ACCEPTED", "main", json.dumps({"evidence_sha256": digest}), "", "")).lastrowid
        request = {"kind": policy.GOVERNANCE_KIND, "action": "VERIFIED_PERFORMANCE", "acceptance_event_id": eid}
        accepted = {"event_id": eid, "evidence_sha256": digest}
        value = policy.prepare_governance_event(self.conn, request, "", "", verified_performance=accepted)
        self.append(value)
        self.assertTrue(all(self.state()[k] == 0 for k in policy.GOVERNANCE_COUNTERS))
        with self.assertRaisesRegex(ValueError, "OLD_OR_REPLAYED"):
            policy.prepare_governance_event(self.conn, request, "", "", verified_performance=accepted)

    def test_wrong_owner_cannot_register_an_attempt(self):
        with self.assertRaisesRegex(ValueError, "LIVE_OWNER_REQUIRED"):
            policy.prepare_governance_event(self.conn, {"kind": policy.GOVERNANCE_KIND, "action": "ATTEMPT"}, "G5", "wrong")

    def test_corrupt_receipt_is_error_not_user_wait(self):
        self.conn.execute("UPDATE events SET payload='{}' WHERE event_id=(SELECT MAX(event_id) FROM events)")
        with self.assertRaisesRegex(ValueError, "PRODUCER_INVALID"):
            policy.governance_observation(self.conn)

    def test_receipt_limit_counts_utf8_bytes(self):
        with self.assertRaisesRegex(ValueError, "RECEIPT_TOO_LARGE"):
            policy._governance_receipt(1, self.state(), "TEST", note="雨" * 10_000)

    def test_gate_rc15_is_reorientation_and_cannot_accept_fake_wait(self):
        import main_turn_gate as gate
        from test_main_turn_gate import report, plan
        self.two_acts()
        result = gate.assess(report(governance=policy.governance_observation(self.conn)), plan())
        self.assertEqual(result["gate_final_exit_code"], 15)
        self.assertTrue(result["voluntary_main_exit_forbidden"])
        self.assertFalse(result["proof_or_performance_accepted_by_this_gate"])
        self.assertEqual(gate.normalize_decision({"decision": "WAIT_USER_DECISION"})["gate_final_exit_code"], 30)
        _, encoded = gate.bounded_gate_json({"decision": "CONTINUE_REQUIRED", "reason": "雨" * 10_000})
        self.assertLess(len(encoded.encode("utf-8")), 30_000)
        self.assertEqual(json.loads(encoded)["gate_final_exit_code"], 30)
        boundary = {"decision": "CONTINUE_REQUIRED", "reason": ""}
        overhead = len(json.dumps(boundary, ensure_ascii=False, indent=2).encode("utf-8"))
        boundary["reason"] = "x" * (29999 - overhead)
        refused, encoded = gate.bounded_gate_json(boundary)
        self.assertEqual(refused["gate_final_exit_code"], 30)
        self.assertEqual(refused["observed_receipt_bytes"], 30000)
        self.assertLess(len(encoded.encode("utf-8")) + 1, 30000)
        boundary["reason"] = boundary["reason"][:-1]
        accepted, encoded = gate.bounded_gate_json(boundary)
        self.assertEqual(accepted["decision"], "CONTINUE_REQUIRED")
        self.assertEqual(len(encoded.encode("utf-8")) + 1, 29999)

    def test_governance_change_invalidates_double_snapshot(self):
        import main_turn_gate as gate
        from test_main_turn_gate import report, plan
        from pathlib import Path
        first = report(governance=policy.governance_observation(self.conn))
        self.record("ATTEMPT")
        second = report(governance=policy.governance_observation(self.conn))
        with patch.object(gate, "inspect", side_effect=[first, second]), patch.object(gate, "read_main_plan", return_value=plan()):
            self.assertEqual(gate.audit(Path.cwd())["gate_final_exit_code"], 30)

    def test_event_envelope_is_bounded_before_any_database_write(self):
        import store
        before = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        with self.assertRaisesRegex(ValueError, "LESS_THAN_30000_BYTES"):
            store.emit_event(self.conn, "PROGRESS", task_id="雨" * 1500,
                             payload={"pad": "雨" * 9000})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], before)

    def test_event_json_boundary_rejects_equal_limit(self):
        import store
        overhead = len(json.dumps({"pad": ""}, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(len(store.bounded_event_json({"pad": "x" * (29999 - overhead)}).encode("utf-8")), 29999)
        with self.assertRaisesRegex(ValueError, "LESS_THAN_30000_BYTES"):
            store.bounded_event_json({"pad": "x" * (30000 - overhead)})

    def executed_block(self, tid="IF", *, executed=True, child_rc=0, supervisor_rc=0):
        temporary = tempfile.TemporaryDirectory(prefix="arc-governance-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.task(tid, "FinitePGroups/" + tid + ".lean")
        self.record("ATTEMPT", tid)
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone()
        bid, run = "B-TEST-" + tid, "run-" + tid
        self.conn.execute("CREATE TABLE IF NOT EXISTS builds(build_id TEXT,state TEXT,task_id TEXT,"
                          "run_id TEXT,started_at TEXT,pid INTEGER)")
        self.conn.execute("INSERT INTO builds VALUES(?,?,?,?,?,?)",
            (bid, ("FAILED" if child_rc or supervisor_rc else "DONE") if executed else "CANCELLED",
             tid, run, "2026-01-01T00:00:00Z" if executed else "", 123))
        def write(suffix, value):
            rel = ".coord/build_exit/" + bid + suffix
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = (json.dumps(value) + "\n").encode()
            path.write_bytes(raw)
            return {"path": rel, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if executed:
            native = write(".owned.native.wait.json", {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
                "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "returncode_kind": "ACTUAL_CHILD_EXIT",
                "pid": 456, "creation_filetime_100ns": 987654321, "actual_child_exit_code": child_rc})
            wait = write(".ordinary.wait.json", {"schema": "ORDINARY_LEAN_ORIGINAL_WAIT_V3",
                "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "returncode_kind": "ACTUAL_CHILD_EXIT",
                "child_pid": 456, "creation_filetime_100ns": 987654321, "actual_child_exit_code": child_rc,
                "supervisor_pid": 123, "native_wait": native})
            metadata = write(".metadata.json", {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3",
                "state": "FINISHED", "returncode_kind": "ACTUAL_CHILD_EXIT", "child_pid": 456,
                "child_returncode": child_rc})
            payload = {"kind": "BUILD_RESULT", "process_started": True, "execution_observed": True,
                       "actual_process_exit_code": supervisor_rc, "actual_process_kind": "VALIDATED_REPLAY_SUPERVISOR",
                       "canonical_runner_returncode": supervisor_rc,
                       "ordinary_lean_original_wait": wait, "verified_metadata": metadata}
            event_type = "BUILD_FAIL" if child_rc or supervisor_rc else "BUILD_PASS"
        else:
            payload, event_type = {"kind": "BUILD_UNSTARTED_CANCELLED", "execution_observed": False}, "PROGRESS"
        execution = self.conn.execute("INSERT INTO events(event_type,agent,payload,task_id,run_id,build_id) VALUES(?,?,?,?,?,?)",
            (event_type, "main", json.dumps(payload), tid, run, bid)).lastrowid
        terminal = self.conn.execute("INSERT INTO events(event_type,agent,payload,task_id,run_id) VALUES(?,?,?,?,?)",
            ("PROGRESS", "", json.dumps({"state": "BLOCKED", "reason": "ENGINEERING_ERROR"}), tid, run)).lastrowid
        self.conn.execute("UPDATE tasks SET state='BLOCKED',owner_run_id='' WHERE task_id=?", (tid,))
        return row, terminal, execution

    def reconcile_block(self, tid, terminal):
        value = policy.prepare_governance_event(self.conn,
            {"kind": policy.GOVERNANCE_KIND, "action": "RECONCILE_ACT", "terminal_event_id": terminal},
            tid, "run-" + tid, root=self.root)
        self.append(value, tid)
        return value

    def test_executed_block_counts_zero_science_without_claiming_harness_or_progress(self):
        row, terminal, execution = self.executed_block()
        value = policy.governance_completed_act(self.conn, row, terminal, root=self.root)
        self.append(value, "IF")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 1)
        self.assertEqual(self.state()["consecutive_harness_only_acts"], 0)
        self.assertEqual(value["execution_event_id"], execution)
        self.assertFalse(value["scientific_progress_verified"])
        for index, (child_rc, supervisor_rc) in enumerate(((7, 0), (7, 2), (0, 9))):
            with self.subTest(child_rc=child_rc, supervisor_rc=supervisor_rc):
                row, terminal, _ = self.executed_block("EXIT" + str(index), child_rc=child_rc, supervisor_rc=supervisor_rc)
                value = policy.governance_completed_act(self.conn, row, terminal, root=self.root, strict_execution=True)
                self.assertEqual(value["execution_evidence_status"], "VERIFIED")
                self.assertFalse(value["scientific_progress_verified"])

    def test_cancelled_unstarted_queue_is_not_a_separate_act(self):
        row, terminal, _ = self.executed_block(executed=False)
        self.assertIsNone(policy.governance_completed_act(self.conn, row, terminal, root=self.root))
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 0)
        with self.assertRaisesRegex(ValueError, "NO_EXECUTED_ACT"):
            self.reconcile_block("IF", terminal)

    def test_reconcile_missing_block_is_append_only_and_exactly_once(self):
        row, terminal, _ = self.executed_block()
        prior = list(self.conn.execute("SELECT event_id,payload FROM events ORDER BY event_id"))
        value = self.reconcile_block("IF", terminal)
        self.assertEqual(value["action"], "ACT_RECONCILED")
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 1)
        self.assertEqual(prior, list(self.conn.execute("SELECT event_id,payload FROM events WHERE event_id<=? ORDER BY event_id", (terminal,))))
        with self.assertRaisesRegex(ValueError, "ACT_REPLAY"):
            self.reconcile_block("IF", terminal)
        with self.assertRaisesRegex(ValueError, "TERMINAL_OWNER_INVALID"):
            policy.prepare_governance_event(self.conn,
                {"kind": policy.GOVERNANCE_KIND, "action": "RECONCILE_ACT", "terminal_event_id": terminal},
                "wrong-task", "wrong-run", root=self.root)
        _, late, _ = self.executed_block("LATE")
        self.two_acts()
        self.record("REORIENT", reason="genuine previous trigger", next_route="late-reconcile-route")
        before = self.state()["consecutive_zero_science_acts"]
        self.reconcile_block("LATE", late)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], before + 1)
        self.assertEqual(self.state()["zero_at_reorient"], before + 1)
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")

    def test_one_native_execution_cannot_pay_two_block_events(self):
        row, terminal, _ = self.executed_block()
        self.reconcile_block("IF", terminal)
        again = self.conn.execute("INSERT INTO events(event_type,agent,payload,task_id,run_id) VALUES(?,?,?,?,?)",
            ("PROGRESS", "", '{"state":"BLOCKED"}', "IF", "run-IF")).lastrowid
        with self.assertRaisesRegex(ValueError, "EXECUTION_ALREADY_ACCOUNTED"):
            policy.governance_completed_act(self.conn, row, again, root=self.root)

    def test_block_execution_requires_bound_original_wait_and_matching_ledger(self):
        row, terminal, _ = self.executed_block()
        self.conn.execute("UPDATE builds SET run_id='foreign'")
        with self.assertRaisesRegex(ValueError, "EXECUTION_LEDGER_INVALID"):
            policy.governance_completed_act(self.conn, row, terminal, root=self.root, strict_execution=True)
        conservative = policy.governance_completed_act(self.conn, row, terminal, root=self.root)
        self.assertEqual(conservative["execution_evidence_status"], "UNKNOWN")
        self.conn.execute("UPDATE builds SET run_id='run-IF'")
        path = self.root / ".coord/build_exit/B-TEST-IF.owned.native.wait.json"
        original = path.read_bytes()
        for mode in ("missing", "corrupt"):
            with self.subTest(mode=mode):
                if mode == "missing":
                    path.unlink()
                else:
                    path.write_bytes(original + b" ")
                with self.assertRaises((OSError, ValueError)):
                    policy.governance_completed_act(self.conn, row, terminal, root=self.root, strict_execution=True)
                conservative = policy.governance_completed_act(self.conn, row, terminal, root=self.root)
                self.assertEqual(conservative["execution_evidence_status"], "UNKNOWN")
                self.assertEqual(conservative["state"]["consecutive_zero_science_acts"], 1)
                self.assertFalse(conservative["scientific_progress_verified"])
                self.assertEqual(conservative["accounting_basis"], "MAIN_EXECUTION_EVENT_ONLY_CONSERVATIVE")
        self.append(conservative, "IF")
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "")
        self.task("SECOND", "tools/coordinator/second.py"); self.complete("SECOND")
        self.assertEqual(policy.governance_decision(policy.governance_observation(self.conn)), "STOP_LOSS_REORIENT")
        # Exercise the production cmd_block body with a real tiny SQLite transaction:
        # even broken governance must not roll back the necessary BLOCKED transition.
        self.conn.execute("UPDATE tasks SET state='RUNNING',owner_run_id='run-IF' WHERE task_id='IF'")
        self.conn.execute("UPDATE events SET payload='{}' WHERE event_id=(SELECT MAX(event_id) FROM events)")
        output = []
        connection = SimpleNamespace(execute=self.conn.execute, close=lambda: None)
        def emit_event(conn, kind, **kw):
            return conn.execute("INSERT INTO events(event_type,agent,payload,task_id,run_id,object_id) VALUES(?,?,?,?,?,?)",
                (kind, kw.get("agent", ""), json.dumps(kw["payload"]), kw.get("task_id", ""),
                 kw.get("run_id", ""), kw.get("object_id", ""))).lastrowid
        ns = {"argparse": __import__("argparse"), "Path": Path, "research_continuity": policy,
              "CLAIM_FAIL": 2, "require_main_actor": lambda *a: True, "connect": lambda *a: connection,
              "begin_immediate": lambda c: c.execute("BEGIN IMMEDIATE"),
              "get_task": lambda c, tid: c.execute("SELECT * FROM tasks WHERE task_id=?", (tid,)).fetchone(),
              "clear_runtime": lambda c, tid, state, reason, **kw: c.execute(
                  "UPDATE tasks SET state=?,owner_run_id='' WHERE task_id=?", (state, tid)),
              "emit_event": emit_event, "emit": output.append, "emit_err": output.append,
              "rollback": lambda c: c.execute("ROLLBACK")}
        source = Path(policy.__file__).with_name("tasks.py")
        body = next(node for node in ast.parse(source.read_text()).body
                    if isinstance(node, ast.FunctionDef) and node.name == "cmd_block")
        exec(compile(ast.Module(body=[body], type_ignores=[]), str(source), "exec"), ns)
        self.conn.commit()
        rc = ns["cmd_block"](SimpleNamespace(actor="main", db=self.root / "unit.sqlite", root=self.root,
                              task_id="IF", run_id="run-IF", reason="ENGINEERING_ERROR"))
        self.assertEqual(rc, 0)
        self.assertFalse(self.conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT state FROM tasks WHERE task_id='IF'").fetchone()[0], "BLOCKED")
        audit = json.loads(self.conn.execute("SELECT payload FROM events ORDER BY event_id DESC LIMIT 1").fetchone()[0])
        self.assertEqual(audit["kind"], "ARC_GOVERNANCE_ACT_UNKNOWN")
        self.assertEqual(audit["status"], "UNKNOWN")
        self.assertFalse(audit["mathematical_acceptance"])
        self.assertTrue(any(line.startswith("GOVERNANCE_ACCOUNTING=UNKNOWN") for line in output))

    def test_old_native_result_does_not_count_a_later_unexecuted_attempt(self):
        row, _, _ = self.executed_block()
        self.conn.execute("UPDATE tasks SET state='RUNNING',owner_run_id='run-IF' WHERE task_id='IF'")
        self.record("ATTEMPT", "IF")
        terminal = self.conn.execute("INSERT INTO events(event_type,agent,payload,task_id,run_id) VALUES(?,?,?,?,?)",
            ("PROGRESS", "", '{"state":"BLOCKED"}', "IF", "run-IF")).lastrowid
        self.assertIsNone(policy.governance_completed_act(self.conn, row, terminal, root=self.root))

    def test_a_b_a_preserves_target_attempts_and_original_start(self):
        self.task("A", "FinitePGroups/A.lean"); self.task("B", "FinitePGroups/B.lean")
        self.record("ATTEMPT", "A")
        started = self.state()["local"]["started_at"]
        self.record("ATTEMPT", "B"); self.record("ATTEMPT", "A")
        self.assertEqual(self.state()["local"]["attempts"], 2)
        self.assertEqual(self.state()["local"]["started_at"], started)

    def test_replacement_task_same_stable_target_preserves_local_attempt(self):
        _, terminal, _ = self.executed_block("MIGRATE")
        self.task("OLD", "tools/coordinator/build_resources.py")
        self.record("ATTEMPT", "OLD")
        started = self.state()["local"]["started_at"]
        self.task("REPLACEMENT", "tools/coordinator/build_resources.py")
        self.record("ATTEMPT", "REPLACEMENT")
        self.assertEqual(self.state()["local"]["attempts"], 2)
        self.assertEqual(self.state()["local"]["started_at"], started)
        latest = self.conn.execute("SELECT event_id,payload FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
        old_record = json.loads(latest["payload"])
        old_record["state"]["local"].update(attempts=1, started_at=datetime.now(timezone.utc).isoformat())
        old_record["state_sha256"] = policy._digest(old_record["state"])
        raw = json.dumps(old_record)
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (raw, latest["event_id"]))
        attempts_before = self.conn.execute("SELECT COUNT(*) FROM events WHERE json_extract(payload,'$.action')='ATTEMPT'").fetchone()[0]
        self.reconcile_block("MIGRATE", terminal)
        self.assertEqual(self.state()["local"]["attempts"], 2)
        self.assertEqual(self.state()["local"]["started_at"], started)
        self.assertEqual(self.state()["local"]["task_id"], "REPLACEMENT")
        self.assertEqual(self.conn.execute("SELECT payload FROM events WHERE event_id=?", (latest["event_id"],)).fetchone()[0], raw)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE json_extract(payload,'$.action')='ATTEMPT'").fetchone()[0], attempts_before)

    def test_genuine_reorientation_begins_new_local_budget_without_clearing_totals(self):
        self.task("X", "FinitePGroups/X.lean")
        self.record("ATTEMPT", "X")
        self.two_acts()
        self.record("REORIENT", reason="two completed acts without progress", next_route="actual-new-route")
        self.record("ATTEMPT", "X")
        self.assertEqual(self.state()["local"]["attempts"], 1)
        self.assertEqual(self.state()["consecutive_zero_science_acts"], 2)
        self.assertEqual(self.state()["consecutive_reorient_triggers"], 1)


if __name__ == "__main__":
    unittest.main()
