"""Eight bounded synthetic tests; no real process, build or production DB changes."""
import copy
import hashlib
import json
import unittest
from unittest.mock import patch

import main_turn_gate as gate
import owned_native_records
import research_continuity as policy
import test_req067_governance as prior
from test_main_turn_gate import report, plan


class PrecheckReconciliationTests(unittest.TestCase):
    task = prior.Req067Tests.task
    append = prior.Req067Tests.append
    complete = prior.Req067Tests.complete
    state = prior.Req067Tests.state
    two_acts = prior.Req067Tests.two_acts
    request = prior.Req067Tests.request
    record = prior.Req067Tests.record
    event = prior.Req067Tests.event
    authorize = prior.Req067Tests.authorize
    authorization = prior.Req067Tests.authorization

    def setUp(self):
        prior.Req067Tests.setUp(self)
        self.authorize()
        self.bid = "B-20261201T003055Z-b069e3de"
        self.row = {
            "build_id": self.bid, "task_id": "SYNTHETIC-PRECHECK", "run_id": "SYNTHETIC-RUN",
            "worker_id": "synthetic-worker", "lease_id": "synthetic-lease", "state": "FAILED",
            "tokens": 0, "pid": 23508, "exit_code": None,
            "started_at": "2026-12-01T00:30:00Z", "finished_at": "2026-12-01T00:40:00Z",
            "class": "B1", "build_kind": "LEAN_FILE", "validated_target": "FinitePGroups/Synthetic.lean",
            "command_origin": "MAIN_CANONICAL_BUILDER",
            "cmd": json.dumps(["lake", "env", "lean", "FinitePGroups/Synthetic.lean"]),
            "content_key": "synthetic-content", "content_fingerprint": "synthetic-only",
            "source_fingerprint": "synthetic-source", "source_request_id": "synthetic-request",
            "source_request_sha256": "a" * 64, "provenance_status": "LEASE_AND_SCOPE_VALIDATED",
        }
        integers = {"tokens", "pid", "exit_code"}
        self.conn.execute("CREATE TABLE builds(" + ",".join(
            key + (" INTEGER" if key in integers else " TEXT") for key in self.row) + ")")
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")", tuple(self.row.values()))
        self.base = self.root / ".coord/build_exit"
        self.base.mkdir(parents=True)
        job = owned_native_records.job_context(self.row)
        self.context = {"schema": "ORDINARY_LEAN_CONTROLLER_CONTEXT_V3", "job": job}
        self.terminal = {
            "schema": "OWNED_LEAN_RUNNER_TERMINAL_V1", "job": job,
            "errors": [{"exception": "Refused", "message": "PRODUCTION_RESOURCE_PRECHECK",
                        "stage": "OWNED_START_ACK_GO_OR_WAIT"}],
            "verified_empty": False, "head_handles_closed": [],
            "actual_child_exit_code": None, "owner": None, "resource_ownership": None,
            "original_wait": None, "final_job_state": None,
            "chain": {"schema": "ORDINARY_LEAN_OWNED_JOB_CHAIN_V1",
                      **{key: None for key in ("go_intent", "go_return", "head_close", "job_offer",
                          "launch_offer", "main_ack", "main_head_closed", "main_job_held", "native_wait", "resources")}},
        }
        self.closure = {"actual_supervisor_exit_code": 2, "reason": "NO_VERIFIED_ORIGINAL_JOB_CUSTODY",
                        "schema": "OWNED_JOB_MAIN_CLOSURE_V1", "verified_empty": False}
        context_raw = json.dumps(self.context).encode()
        self.launch = {
            "schema": "ORDINARY_LEAN_SUPERVISOR_LAUNCH_V3", "supervisor_pid": self.row["pid"],
            "context_sha256": hashlib.sha256(context_raw).hexdigest(),
            "native_identity": {"schema": "WINDOWS_PROCESS_HANDLE_IDENTITY_V1", "status": "OBSERVED",
                "basis": "ORIGINAL_POPEN_HANDLE", "pid": self.row["pid"],
                "creation_filetime_100ns": 134405591572711640, "image_path": "C:\\synthetic\\python.exe"},
        }
        content = {"terminal": json.dumps(self.terminal).encode(), "closure": json.dumps(self.closure).encode(),
                   "launch": json.dumps(self.launch).encode(), "context": context_raw,
                   "rc": b"2", "stdout": b"", "stderr": b""}
        for key, raw in content.items():
            self.path(key).write_bytes(raw)
        self.pin = {"pid": self.row["pid"], "creation_filetime_100ns": 134405591572711640,
                    "row_sha256": policy._digest(self.row),
                    "sha256": {key: hashlib.sha256(raw).hexdigest() for key, raw in content.items()}}
        pins = patch.dict(policy._REQ067_PRECHECKS, {self.bid: self.pin}, clear=True)
        pins.start()
        self.addCleanup(pins.stop)
        probe = patch("build_resources._terminal_lock_pid_state", return_value="not_running")
        self.probe = probe.start()
        self.addCleanup(probe.stop)

    def path(self, key):
        return self.base / (self.bid + policy._PRECHECK_SUFFIXES[key])

    def replace_fixture(self, key, value):
        """Explicit synthetic pins permit semantic negatives past byte checking."""
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.path(key).write_bytes(raw)
        self.pin["sha256"][key] = hashlib.sha256(raw).hexdigest()

    def reconcile(self):
        return self.record("RECONCILE_PRECHECK_FAILURE", build_id=self.bid)

    def gate_result(self):
        governance = policy.governance_observation(self.conn, root=self.root)
        item = {key: self.row[key] for key in policy._PRECHECK_SNAPSHOT_FIELDS}
        item.update(owner_lease_current=False, native_activity_recorded=True,
                    classification="TERMINAL_NATIVE_IDENTITY_NEEDS_RECONCILIATION")
        return gate.assess(report(governance=governance, outstanding_builds=[item]), plan())

    def test_disposition_preserves_failure_child_null_and_counters_and_rejects_replay(self):
        self.two_acts()
        counters = {key: self.state()[key] for key in policy.GOVERNANCE_COUNTERS}
        before = dict(self.conn.execute("SELECT * FROM builds").fetchone())
        value = self.reconcile()
        self.assertEqual(before, dict(self.conn.execute("SELECT * FROM builds").fetchone()))
        self.assertEqual(counters, {key: self.state()[key] for key in policy.GOVERNANCE_COUNTERS})
        evidence = value["state"]["reconciled_precheck_failures"][self.bid]["evidence"]
        self.assertIsNone(evidence["actual_child_exit_code"])
        self.assertEqual(evidence["actual_supervisor_exit_code"], 2)
        self.assertFalse(evidence["mathematical_pass"])
        result = self.gate_result()
        self.assertFalse(result["recovery_required"])
        self.assertEqual(result["reconciled_precheck_build_ids"], [self.bid])
        self.assertEqual(result["raw_outstanding_build_ids"], [self.bid])
        with self.assertRaisesRegex(ValueError, "ALREADY_RECORDED"):
            self.reconcile()

    def test_changed_original_sidecar_reactivates_fail_closed_recovery(self):
        self.reconcile()
        self.path("stdout").write_bytes(b"unbound changed bytes")
        result = self.gate_result()
        self.assertEqual(result["decision"], "FAIL_CLOSED_STATE_CONFLICT")
        self.assertTrue(result["recovery_required"])
        self.assertEqual(result["reconciled_precheck_build_ids"], [])

    def test_other_build_id_is_not_authorized(self):
        with self.assertRaisesRegex(ValueError, "BUILD_NOT_AUTHORIZED"):
            self.request("RECONCILE_PRECHECK_FAILURE", build_id="B-OTHER")

    def test_nonfailed_held_token_or_child_exit_value_is_refused(self):
        for key, value in (("state", "RUNNING"), ("tokens", 1), ("exit_code", 0)):
            with self.subTest(key=key):
                self.conn.execute("UPDATE builds SET " + key + "=?", (value,))
                with self.assertRaisesRegex(ValueError, "ORIGINAL_FAILURE_STATE"):
                    self.reconcile()
                self.conn.execute("UPDATE builds SET " + key + "=?", (self.row[key],))

    def test_child_or_go_evidence_and_unexpected_launch_sidecar_are_refused(self):
        child = copy.deepcopy(self.terminal)
        child["actual_child_exit_code"] = 2
        self.replace_fixture("terminal", child)
        with self.assertRaisesRegex(ValueError, "NO_CHILD_FACTS"):
            self.reconcile()
        go = copy.deepcopy(self.terminal)
        go["chain"]["go_intent"] = {"exists": True}
        self.replace_fixture("terminal", go)
        with self.assertRaisesRegex(ValueError, "NO_START_ACK_GO_WAIT"):
            self.reconcile()
        self.replace_fixture("terminal", self.terminal)
        (self.base / (self.bid + ".ordinary.launch.json")).write_text("{}")
        with self.assertRaisesRegex(ValueError, "NATIVE_CHILD_SIDECAR_PRESENT"):
            self.reconcile()

    def test_wrong_supervisor_rc_never_becomes_a_child_result(self):
        self.replace_fixture("rc", b"0")
        with self.assertRaisesRegex(ValueError, "SUPERVISOR_ONLY_EXIT"):
            self.reconcile()
        self.replace_fixture("rc", b"2")
        self.replace_fixture("closure", {**self.closure, "actual_supervisor_exit_code": 0})
        with self.assertRaisesRegex(ValueError, "SUPERVISOR_ONLY_EXIT"):
            self.reconcile()

    def test_running_or_unknown_native_process_is_never_absence(self):
        for state in ("running", "unknown"):
            with self.subTest(state=state):
                self.probe.return_value = state
                with self.assertRaisesRegex(ValueError, "SUPERVISOR_LIVE_OR_UNKNOWN"):
                    self.reconcile()

    def test_existing_resource_lock_is_preserved_and_refuses_disposition(self):
        lock = self.root / "tools/coordinator/.lean_resource.lock"
        lock.parent.mkdir(parents=True)
        lock.write_bytes(b"synthetic lock must remain")
        with self.assertRaisesRegex(ValueError, "RESOURCE_LOCK_PRESENT"):
            self.reconcile()
        self.assertEqual(lock.read_bytes(), b"synthetic lock must remain")


if __name__ == "__main__":
    unittest.main()
