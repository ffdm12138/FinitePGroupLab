"""Authority recovery regressions. All mutation is confined to temporary roots."""
from __future__ import annotations

import argparse
import contextlib
import copy
import difflib
import io
import json
import os
import unittest
from unittest import mock
from pathlib import Path

import frontier_authority as fa
import frontier_continuation as fc
import policy_update as pu
import transactions
from core import now_iso
from main_cli import build_parser
from test_open_frontier import FrontierFixture


class AuthorityRecoveryFixture(FrontierFixture):
    MODE = "SINGLE"

    def setUp(self):
        import test_open_frontier as fixtures
        config = fixtures.CONFIG.replace("EXECUTION_MODE=\'SINGLE\'", "EXECUTION_MODE=\'" + self.MODE + "\'")
        with mock.patch.object(fixtures, "CONFIG", config):
            super().setUp()
        self.findings(self.finding(verdict="PASS"))
        finding = self.finding(verdict="PASS")
        self.cards = []
        for name in ("SOURCE", "SECOND"):
            card = self.card(name)
            card["custom_frozen_extension"] = {"proof_obligation": "unchanged"}
            if name == "SOURCE":
                card["open_frontier"]["finding"] = {
                    "finding_id": finding["finding_id"], "finding_sha256": fc.digest(finding),
                    "question_sha256": fc.digest(fc._questions(finding)[0]),
                }
            self.cards.append(self.admit(card))
        self.before = copy.deepcopy(self.cards[0]["open_frontier"]["authority"])
        before_text = (self.root / self.before["path"]).read_text(encoding="utf-8")
        self.old_policy = self.policy("POLICY-OLD", self.before)
        self.write("work/recovery/before.md", before_text)
        after_text = before_text + "\nContinue the exact existing obligations.\n"
        self.write(self.before["path"], after_text)
        self.after = {"path": self.before["path"], "sha256": fc._file_hash(self.root / self.before["path"])}
        self.write("work/recovery/after.md", after_text)
        self.write("work/recovery/authority.diff", "".join(difflib.unified_diff(
            before_text.splitlines(True), after_text.splitlines(True))))
        self.evidence = {
            key: {"path": path, "sha256": fc._file_hash(self.root / path)}
            for key, path in {"before": "work/recovery/before.md", "after": "work/recovery/after.md",
                              "diff": "work/recovery/authority.diff"}.items()
        }
        self.new_policy = self.policy("POLICY-NEW", self.after)
        self.owner = self.card("RECOVERY-OWNER")
        self.owner.pop("open_frontier")
        self.owner.update(task_class="ARCHITECTURE", lane="process", session_label="R3",
                          write_set=[fc.TASKS_REL], target="Explicit authority recovery",
                          frontier_authority_recovery={
                              "schema": fa.AUTHORIZATION_SCHEMA, "scope_id": fa.SCOPE,
                              "tasks": {c["task_id"]: fc.digest(fa.frozen_contract(c)) for c in self.cards},
                              "previous_authority": self.before, "authority": self.after,
                              "authority_evidence": self.evidence, "previous_policy": self.old_policy,
                              "policy_activation_transaction_id": self.new_policy["transaction_id"],
                          })
        self.owner_tx = "TX-RECOVERY-OWNER-ADMISSION"
        self.command(["transaction", "--actor", "main", "create", "--transaction-id", self.owner_tx,
                      "--task-id", "MAIN-TEST", "--expected-writes", json.dumps([fc.TASKS_REL]),
                      "--operations", json.dumps([{"op": "CREATE_FOLLOWUP_TASK", "record": self.owner}])])
        for action in ("validate", "apply"):
            self.command(["transaction", "--actor", "main", action, "--transaction-id", self.owner_tx])
        self.sync()
        self.claim_control(self.owner["task_id"], "RUN-RECOVER")
        binding = fa.current_owner_binding(self.root, self.conn, self.owner["task_id"],
                                           "RUN-RECOVER", self.owner_tx)
        self.operations = [{
            "op": fa.OP, "record": {
                "schema": fa.SCHEMA, "task_id": card["task_id"], "expected_state": "READY",
                "previous_authority": self.before, "authority": self.after,
                "predecessor": fa.admission_reference(
                    self.root, card["open_frontier"]["admission_transaction_id"]),
                "previous_contract_sha256": fc.digest(fa.task_contract(card)),
                "frozen_contract_sha256": fc.digest(fa.frozen_contract(card)),
                "authority_evidence": self.evidence, "previous_policy": self.old_policy,
                "policy_activation": self.new_policy, "authorization": binding,
                "reason": "Main reviewed the exact continuation-only diff.",
            },
        } for card in self.cards]
        self.payload = self.operations[0]["record"]
        self.txid = "TX-RECOVERY"

    def claim_control(self, task_id, run_id):
        role = "CHILD_WORKER" if self.MODE == "THUNDER" else "MAIN_INLINE"
        self.command(["claim", "--actor", "main", "--task", task_id, "--run-id", run_id,
                      "--owner-role", role, "--agent", "fixture-worker"])
        self.command(["start", task_id, "--actor", "main", "--run-id", run_id])

    def policy(self, txid, authority):
        card = self.card(txid)
        card.pop("open_frontier")
        card.update(task_class="ARCHITECTURE", lane="process", session_label="R3",
                    write_set=[pu.POLICY_REL], target="Synthetic formal policy authorization")
        tid, run = card["task_id"], "RUN-" + txid
        admission = "TX-" + txid + "-OWNER"
        self.command(["transaction", "--actor", "main", "create", "--transaction-id", admission,
                      "--task-id", "MAIN-TEST", "--expected-writes", json.dumps([fc.TASKS_REL]),
                      "--operations", json.dumps([{"op": "CREATE_FOLLOWUP_TASK", "record": card}])])
        for action in ("validate", "apply"):
            self.command(["transaction", "--actor", "main", action, "--transaction-id", admission])
        self.sync()
        self.claim_control(tid, run)
        req = {
            "schema": pu.REQUEST_SCHEMA, "transaction_id": txid, "task_id": tid,
            "run_id": run, "expected_policy_sha256": pu.policy_sha256(self.root),
            "expected_values": {"NEW_THEOREM_EXPLORATION": True, "NEW_RESEARCH_FRONTIER_ADVANCE": True},
            "updates": {"NEW_THEOREM_EXPLORATION": True, "NEW_RESEARCH_FRONTIER_ADVANCE": True},
            "reason": "Synthetic authorized no-op reactivation", "authority": authority,
        }
        path = self.write("work/" + txid + ".request.json", req)
        # Policy's SQLite URI and canonical-DB check use one ordinary private spelling.
        uri_root = Path(self.tmp.name)
        self.assertTrue(uri_root.samefile(self.root))
        args = argparse.Namespace(root=str(uri_root), db=str(uri_root / ".coord/state.sqlite"), actor="main",
                                  _control_plane="main", transaction_id=txid,
                                  request_file=path.relative_to(self.root).as_posix(),
                                  request_sha256=fc._file_hash(path),
                                  expected_sha256=pu.policy_sha256(self.root))
        # Projection rendering is outside this operation's scope. Real policy
        # ownership, validation, journal, application and receipt all execute.
        for action in ("prepare", "apply"):
            args.policy_action = action
            buf = io.StringIO()
            with mock.patch.object(pu, "_regenerate", return_value=""), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = pu.cmd_policy_update(args)
            self.assertEqual(rc, 0, buf.getvalue())
        self.command(["release", tid, "--actor", "main", "--run-id", run])
        return fa.policy_reference(self.root, txid)

    def call(self, action="create", *, actor="main", plane="main"):
        argv = ["transaction", "--actor", actor, action, "--transaction-id", self.txid]
        if action == "create":
            argv += ["--task-id", self.owner["task_id"], "--expected-writes", json.dumps([fc.TASKS_REL]),
                     "--operations", json.dumps(self.operations)]
        args = build_parser().parse_args(argv)
        args.root, args.db, args.jsonl = str(self.root), str(self.db), str(self.root / fc.TASKS_REL)
        args._control_plane = plane
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = args.func(args)
        self.output = buf.getvalue()
        return rc

    def prepare(self):
        self.assertEqual(self.call(), 0, self.output)
        self.assertEqual(self.call("validate"), 0, self.output)

    def refuse(self, text, action="create", **kwargs):
        before = (self.root / fc.TASKS_REL).read_bytes()
        self.assertNotEqual(self.call(action, **kwargs), 0, self.output)
        self.assertIn(text, self.output)
        self.assertEqual((self.root / fc.TASKS_REL).read_bytes(), before)


class AuthorityRecoveryTests(AuthorityRecoveryFixture):
    def test_reproduces_old_sha_rejection_without_rewriting_history(self):
        for card in self.cards:
            self.assertIn("AUTHORITY_SHA_MISMATCH", fc.preflight_error(self.root, self.row(card["task_id"])))

    def test_real_main_batch_keeps_contracts_history_state_and_guards(self):
        historical = {p: p.read_bytes() for p in (self.root / "work/transactions").rglob("*.json")}
        historical.update({p: p.read_bytes() for p in (self.root / "work/receipts").rglob("*.json")})
        policy_before = (self.root / pu.POLICY_REL).read_bytes()
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        self.assertEqual(self.call("apply"), 0, self.output)
        self.assertEqual(self.call("validate"), 0, self.output)
        self.sync()
        for card in self.cards:
            current = fc._raw(self.row(card["task_id"]))
            self.assertEqual(fa.frozen_contract(current), fa.frozen_contract(card))
            self.assertEqual(current["open_frontier"]["authority"], self.after)
            self.assertEqual(fc.validate_marker(self.root, current), current["open_frontier"])
            self.assertEqual(self.row(card["task_id"])["state"], "READY")
            self.assertFalse(self.row(card["task_id"])["owner_run_id"])
        for path, data in historical.items():
            self.assertEqual(path.read_bytes(), data, str(path))
        self.assertEqual((self.root / pu.POLICY_REL).read_bytes(), policy_before)
        self.write(self.after["path"], "Unreviewed future authority edit")
        self.assertIn("AUTHORITY_SHA_MISMATCH", fc.preflight_error(self.root, self.row("TASK-SOURCE")))

    def test_requires_real_main_plane(self):
        self.refuse("MAIN_CONTROL_PLANE_ONLY", plane="worker")
        self.refuse("MAIN_ENVELOPE_BINDING", actor="worker")

    def test_owner_role_run_state_and_fence_are_current(self):
        tid = self.owner["task_id"]
        for column, value in (("owner_role", "CHILD_WORKER"), ("owner_run_id", "OTHER"), ("state", "DONE")):
            old = self.row(tid)[column]
            self.conn.execute("UPDATE tasks SET " + column + "=? WHERE task_id=?", (value, tid))
            self.refuse("EXECUTION_MODE_OWNER_MISMATCH" if column == "owner_role" else "CURRENT_OWNER_RUNNING_REQUIRED")
            self.conn.execute("UPDATE tasks SET " + column + "=? WHERE task_id=?", (old, tid))
        self.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,1,'NEW')",
                          (tid,))
        self.refuse("MAIN_ENVELOPE_BINDING")

    def test_stale_main_heartbeat_refused(self):
        self.conn.execute("UPDATE tasks SET heartbeat=\'2000-01-01T00:00:00Z\' WHERE task_id=?",
                          (self.owner["task_id"],))
        self.refuse("CURRENT_OWNER_HEARTBEAT_REQUIRED")

    def test_execution_transition_pending_refused(self):
        from core import EXECUTION_TRANSITION_STATE_META
        from store import meta_set
        meta_set(self.conn, EXECUTION_TRANSITION_STATE_META, "DRAINING")
        self.refuse("MODE_TRANSITION_PENDING")

    def test_missing_or_conflicting_registry_lease_refused(self):
        self.conn.execute("DELETE FROM leases WHERE task_id=?", (self.owner["task_id"],))
        self.refuse("CURRENT_REGISTRY_LEASE_REQUIRED")
        self.conn.execute("INSERT INTO leases VALUES(?,?,?,?,?)",
                          (fc.TASKS_REL, self.owner["task_id"], "RUN-RECOVER", 1, now_iso()))
        self.conn.execute("INSERT INTO leases VALUES(?,?,?,?,?)",
                          ("docs/dispatch", "OTHER", "OTHER", 1, now_iso()))
        self.refuse("CONFLICTING_REGISTRY_LEASE")

    def test_inactive_pending_only_no_direct_parked_recovery(self):
        for state in ("CLAIMED", "RUNNING", "DONE", "FROZEN", "RECOVERY_PENDING", "PARKED"):
            self.conn.execute("UPDATE tasks SET state=? WHERE task_id='TASK-SOURCE'", (state,))
            self.payload["expected_state"] = state
            self.refuse("TARGET_MUST_BE_INACTIVE_PENDING")
        self.conn.execute("UPDATE tasks SET state='BLOCKED',blocker='MATHEMATICAL_GAP' WHERE task_id='TASK-SOURCE'")
        self.payload["expected_state"] = "BLOCKED"
        self.refuse("EXPLICIT_TARGET_BLOCK")

    def test_target_owner_and_lease_refused_even_if_state_ready(self):
        self.conn.execute("UPDATE tasks SET owner_run_id='OLD' WHERE task_id='TASK-SOURCE'")
        self.refuse("TARGET_MUST_BE_INACTIVE_PENDING")
        self.conn.execute("UPDATE tasks SET owner_run_id='' WHERE task_id='TASK-SOURCE'")
        self.conn.execute("INSERT INTO leases VALUES('work/old','TASK-SOURCE','OLD',1,?)", (now_iso(),))
        self.refuse("TARGET_LEASE_PRESENT")

    def test_expired_but_not_officially_revoked_worker_lease_refused(self):
        self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
                          "state,issued_at,expires_at,fencing_generation,attempt_id) "
                          "VALUES('L','TASK-SOURCE','OLD','old','not-a-token','ACTIVE',"
                          "'2000-01-01T00:00:00Z','2000-01-01T00:00:01Z',0,'OLD')")
        self.refuse("TARGET_LEASE_PRESENT")

    def test_busy_build_queue_and_tokens_refused(self):
        self.conn.execute("INSERT INTO builds(build_id,class,cost,state,target_key,cmd,created_at,tokens,"
                          "command_origin,build_kind,command_template_version,source_fingerprint,"
                          "provenance_status,validated_target) VALUES('B1','B1',1,'RUNNING','target','[]',?,1,"
                          "'MAIN_CANONICAL_BUILDER','LEAN_FILE','BUILD_INTENT_V1','fixture',"
                          "'MAIN_STRUCTURED_VALIDATED','FinitePGroups/Test.lean')", (now_iso(),))
        for state, tokens in (("RUNNING", 1), ("QUEUED", 0), ("DEFERRED", 0), ("SUCCEEDED", 1)):
            self.conn.execute("UPDATE builds SET state=?,tokens=?", (state, tokens))
            self.refuse("BUILD_QUEUE_OR_TOKEN_BUSY")

    def test_stop_and_pending_guards_remain_effective(self):
        for path in ("campaign/STOP", ".coord/DISABLE_STOP_GATE", ".coord/stop_gate_resume_pending.json"):
            self.write(path, "stop")
            self.refuse("USER_STOP_OR_STOP_GATE_PENDING")
            (self.root / path).unlink()
        with mock.patch.dict(os.environ, {"PROJECT_STOP_GATE_DISABLE": "true"}):
            self.refuse("USER_STOP_OR_STOP_GATE_PENDING")
        self.write(str(pu.PENDING_REL).replace("\\", "/"), "malformed pending")
        self.refuse("POLICY_TRANSACTION_PENDING")

    def test_predecessor_journal_receipt_and_policy_tampering_refused(self):
        for rel, needle in (
            ("work/transactions/TX-TEST-SOURCE.json", "ADMISSION_RECORD_DIGEST_MISMATCH"),
            ("work/receipts/TX-TEST-SOURCE.receipt.json", "ADMISSION_RECEIPT_MISMATCH"),
            ("work/receipts/POLICY-OLD.receipt.json", "POLICY_REFERENCE_CHANGED"),
        ):
            path = self.root / rel
            data = path.read_bytes()
            obj = json.loads(data)
            if "transactions/" in rel:
                obj["operations"][0]["record"]["target"] = "forged"
            else:
                obj["record_sha256"] = "0" * 64
            self.write(rel, obj)
            self.refuse(needle)
            path.write_bytes(data)

    def test_archived_authority_and_diff_must_remain_exact(self):
        for ref in self.evidence.values():
            path = self.root / ref["path"]
            data = path.read_bytes()
            path.write_bytes(data + b"tamper")
            self.refuse("EVIDENCE_SHA_MISMATCH")
            path.write_bytes(data)

    def test_arbitrary_math_scope_acceptance_and_unknown_fields_cannot_change(self):
        rows = fc._rows(self.root, fc.TASKS_REL, "task_id")
        original = copy.deepcopy(rows["TASK-SOURCE"])
        for field, value in (
            ("target", "weaker theorem"), ("write_set", ["FinitePGroups"]),
            ("acceptance_condition", "automatic pass"), ("custom_frozen_extension", {"proof_obligation": "removed"}),
            ("open_frontier", {**original["open_frontier"], "statement_track": "APPLICATION_DOMAIN"}),
        ):
            rows["TASK-SOURCE"] = copy.deepcopy(original)
            rows["TASK-SOURCE"][field] = value
            self.write(fc.TASKS_REL, "\n".join(json.dumps(x) for x in rows.values()) + "\n")
            self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id='TASK-SOURCE'",
                              (json.dumps(rows["TASK-SOURCE"]),))
            self.refuse("CURRENT_TASK_CONTRACT_CHANGED")

    def test_finding_changes_cannot_be_laundered_by_new_authority(self):
        finding = self.finding(verdict="PASS")
        finding["assumptions"].append("new premise")
        self.findings(finding)
        self.refuse("FINDING_CHANGED")

    def test_unreviewed_replacement_unknown_fields_mixed_or_duplicate_batch_refused(self):
        self.payload["replacement"] = self.cards[0]
        self.refuse("OPERATION_SCHEMA")
        self.payload.pop("replacement")
        self.operations.append({"op": "TASK_STATUS_UPDATE", "task_id": "TASK-SOURCE",
                                "expected_state": "READY", "new_state": "DONE"})
        self.refuse("EXACT_AUTHORIZED_BATCH_REQUIRED")
        self.operations.pop()
        self.operations.append(copy.deepcopy(self.operations[0]))
        self.refuse("EXACT_AUTHORIZED_BATCH_REQUIRED")

    def test_stale_authority_after_validate_refused_before_write(self):
        self.prepare()
        self.write(self.after["path"], "a later unreviewed edit")
        self.refuse("AUTHORITY_SHA_MISMATCH", "apply")

    def test_owner_fence_changed_after_validate_refused(self):
        self.prepare()
        self.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,1,'NEW')",
                          (self.owner["task_id"],))
        self.refuse("OWNER_FENCED", "apply")

    def test_rechecks_live_state_inside_apply_and_rolls_back(self):
        self.prepare()
        original_prepare = transactions.transaction_prepare_journal
        def race(*args, **kwargs):
            original_prepare(*args, **kwargs)
            self.conn.execute("UPDATE tasks SET state='RUNNING' WHERE task_id='TASK-SECOND'")
        with mock.patch.object(transactions, "transaction_prepare_journal", race):
            self.refuse("TARGET_MUST_BE_INACTIVE_PENDING", "apply")
        tx = json.loads((self.root / "work/transactions/TX-RECOVERY.json").read_text())
        self.assertEqual(tx["state"], "ROLLED_BACK")
        self.assertFalse((self.root / "work/receipts/TX-RECOVERY.receipt.json").exists())

    def test_interruption_uses_existing_transaction_recovery(self):
        self.prepare()
        before = (self.root / fc.TASKS_REL).read_bytes()
        original_upsert = transactions.transaction_upsert_jsonl_many
        def crash(*args, **kwargs):
            original_upsert(*args, **kwargs)
            raise SystemExit("simulated interruption after canonical write")
        with mock.patch.object(transactions, "transaction_upsert_jsonl_many", crash):
            with self.assertRaises(SystemExit):
                self.call("apply")
        self.assertFalse((self.root / "work/receipts/TX-RECOVERY.receipt.json").exists())
        with contextlib.redirect_stdout(io.StringIO()):
            transactions.recover_transactions(self.conn, self.root)
        self.assertEqual((self.root / fc.TASKS_REL).read_bytes(), before)
        self.assertIn("AUTHORITY_SHA_MISMATCH", fc.preflight_error(self.root, self.row("TASK-SOURCE")))


class ThunderAuthorityRecoveryTests(AuthorityRecoveryFixture):
    MODE = "THUNDER"

    def test_real_thunder_claim_start_and_main_apply(self):
        owner = self.row(self.owner["task_id"])
        self.assertEqual(owner["state"], "RUNNING")
        self.assertEqual(owner["owner_role"], "CHILD_WORKER")
        binding = self.payload["authorization"]
        self.assertEqual(binding["worker_id"], "fixture-worker")
        self.assertTrue(binding["lease_id"])
        self.assertTrue(binding["attempt_id"])
        self.prepare()
        self.assertEqual(self.call("apply"), 0, self.output)
        self.sync()
        for card in self.cards:
            current = fc._raw(self.row(card["task_id"]))
            self.assertEqual(fa.frozen_contract(current), fa.frozen_contract(card))
            self.assertEqual(fc.validate_marker(self.root, current), current["open_frontier"])

    def test_child_cannot_call_main_transaction(self):
        self.refuse("MAIN_CONTROL_PLANE_ONLY", plane="worker")
        self.refuse("MAIN_ENVELOPE_BINDING", actor="worker")

    def test_expired_revoked_and_replaced_child_lease_refused(self):
        self.prepare()
        lease_id = self.payload["authorization"]["lease_id"]
        for column, changed, expected in (
            ("expires_at", "2000-01-01T00:00:00Z", "CURRENT_WORKER_LEASE_REQUIRED"),
            ("state", "REVOKED", "CURRENT_WORKER_LEASE_REQUIRED"),
            ("worker_id", "different-worker", "CURRENT_OWNER_BINDING_CHANGED"),
            ("attempt_id", "different-attempt", "OWNER_FENCED"),
            ("lease_id", "different-lease", "CURRENT_OWNER_BINDING_CHANGED"),
        ):
            row = self.conn.execute("SELECT * FROM worker_leases WHERE lease_id=?", (lease_id,)).fetchone()
            self.conn.execute("UPDATE worker_leases SET " + column + "=? WHERE lease_id=?", (changed, lease_id))
            self.refuse(expected, "apply")
            lookup = changed if column == "lease_id" else lease_id
            self.conn.execute("UPDATE worker_leases SET " + column + "=? WHERE lease_id=?", (row[column], lookup))

    def test_main_inline_cannot_be_injected_into_thunder(self):
        self.conn.execute("UPDATE tasks SET owner_role='MAIN_INLINE' WHERE task_id=?", (self.owner["task_id"],))
        self.refuse("EXECUTION_MODE_OWNER_MISMATCH")


if __name__ == "__main__":
    unittest.main()
