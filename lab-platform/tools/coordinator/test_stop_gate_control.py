"""Focused stop-override transition tests. Every mutation targets a TemporaryDirectory.

Positive commands enter through the actual Main CLI. No test helper fabricates
a Main process-plane marker, and no test writes the live coordinator database.
"""
from __future__ import annotations
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

import main_cli
import stop_gate_control as sg
import policy_update as pu
from core import now_iso, exclusive_lock_paths
from store import connect
from test_policy_update import CONFIG, TARGET


class StopGateControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fpg-stop-gate-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "config").mkdir()
        (self.root / "work").mkdir()
        authority = self.root / "THUNDER_GOAL_6PRO_R2_20261106.md"
        authority.write_text("Synthetic fixture: explicit current R2 resume authorization.", encoding="utf-8")
        authority_ref = {"path": authority.name, "sha256": pu._digest(authority.read_bytes())}
        policy_request = {"schema": pu.REQUEST_SCHEMA, "transaction_id": "POLICY-FIXTURE",
            "task_id": "POLICY-FIXTURE-TASK", "run_id": "POLICY-FIXTURE-RUN",
            "expected_policy_sha256": pu._digest(CONFIG),
            "expected_values": {k: False for k in TARGET}, "updates": TARGET,
            "reason": "Synthetic isolated policy fixture", "authority": authority_ref}
        after = pu._replacement(CONFIG, policy_request)
        (self.root / pu.POLICY_REL).write_bytes(after)
        record = {"schema": pu.SCHEMA, "transaction_id": "POLICY-FIXTURE", "state": "COMMITTED",
            "request": policy_request, "owner_binding": {"synthetic_fixture": True},
            "before_base64": base64.b64encode(CONFIG).decode(),
            "before_sha256": pu._digest(CONFIG), "after_sha256": pu._digest(after),
            "projection_snapshots": {}, "event_id": 7,
            "request_file_sha256": pu._digest(json.dumps(policy_request).encode())}
        record["binding_sha256"] = pu._json_digest({k: record[k] for k in
            ("request", "owner_binding", "before_base64", "before_sha256", "after_sha256", "projection_snapshots")})
        jdir = self.root / "work/transactions/policy"; jdir.mkdir(parents=True)
        (jdir / "POLICY-FIXTURE.json").write_text(json.dumps(record), encoding="utf-8")
        rdir = self.root / "work/receipts"; rdir.mkdir()
        (rdir / "POLICY-FIXTURE.receipt.json").write_text(json.dumps({
            "state": "COMMITTED", "transaction_id": "POLICY-FIXTURE",
            "binding_sha256": record["binding_sha256"], "request_sha256": record["request_file_sha256"],
            "after_sha256": record["after_sha256"], "event_id": 7}), encoding="utf-8")
        self.txid = "STOP-GATE-FIXTURE"
        self.db = self.root / ".coord/state.sqlite"
        self.paths = sg._scope_paths(self.txid)
        conn = connect(self.db, self.root)
        conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,task_class,write_set,read_set,"
                     "owner_role,jsonl_raw,target) VALUES(?,?,?,?,?,?,?,?,?)",
            ("TASK-STOP", "RUNNING", "RUN-STOP", "ARCHITECTURE_STOP_GATE",
             json.dumps(self.paths), "[]", "MAIN_INLINE",
             '{"target":"resume exact historical fixture marker"}', "resume exact historical fixture marker"))
        for rel in exclusive_lock_paths(self.paths):
            conn.execute("INSERT INTO leases VALUES(?,?,?,?,?)",
                         (rel, "TASK-STOP", "RUN-STOP", 1, now_iso()))
        conn.close()
        self.marker = self.root / sg.MARKER
        self.marker.write_bytes(b"historical fixture\n")
        self.request = {"schema": sg.REQUEST_SCHEMA, "transaction_id": self.txid,
            "scope_id": "FRONTIER-20261106-R2", "task_id": "TASK-STOP", "run_id": "RUN-STOP",
            "expected_policy_sha256": pu._digest(after), "authority": authority_ref,
            "policy_activation": {"activation_transaction_id": "POLICY-FIXTURE",
                                  "activation_binding_sha256": record["binding_sha256"]},
            "expected_marker": sg.marker_identity(self.marker),
            "reason": "Synthetic operator resumes one exact historical disable marker."}
        self.env_patch = mock.patch.dict(os.environ, {k: "" for k in sg.ENV_FLAGS})
        self.env_patch.start(); self.addCleanup(self.env_patch.stop)

    def sql(self, query, params=()):
        conn = sqlite3.connect(self.db)
        try:
            result = conn.execute(query, params).fetchall()
            conn.commit()
            return result
        finally:
            conn.close()

    def call(self, action, *, actor="main", extra=None):
        args = ["--root", str(self.root), "--db", str(self.db),
                "stop-gate-control", "--actor", actor, action]
        if action == "prepare":
            path = self.root / "work/request.json"
            path.write_text(json.dumps(self.request), encoding="utf-8")
            args += ["--request-file", "work/request.json", "--request-sha256", pu._digest(path.read_bytes())]
        elif action != "status":
            args += ["--transaction-id", self.txid, "--expected-binding-sha256", self.journal()["binding_sha256"]]
        if extra: args += extra
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            result = main_cli.main(args)
        self.output = stream.getvalue()
        return result

    def journal(self):
        return json.loads(sg._journal_path(self.root, self.txid).read_text(encoding="utf-8"))

    def prepare(self):
        self.assertEqual(self.call("prepare"), 0, self.output)

    def resume(self):
        self.prepare()
        self.assertEqual(self.call("resume"), 0, self.output)

    def refused(self, action, contains):
        self.assertNotEqual(self.call(action), 0, self.output)
        self.assertIn(contains, self.output)

    def test_real_cli_registered_and_status_passive(self):
        before = self.marker.read_bytes()
        self.assertEqual(self.call("status"), 0, self.output)
        self.assertIn("mathematical_completion_claimed", self.output)
        self.assertEqual(self.marker.read_bytes(), before)
        self.assertFalse(sg._journal_path(self.root, self.txid).exists())

    def test_worker_plane_and_worker_label_rejected(self):
        args = argparse.Namespace(root=str(self.root), db=str(self.db), actor="main", stop_gate_action="status")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(sg.cmd_stop_gate_control(args), 0)
        self.assertNotEqual(self.call("prepare", actor="worker"), 0)

    def test_commit_archive_audit_receipt_and_idempotency(self):
        old = self.marker.read_bytes()
        self.resume()
        j = self.journal()
        self.assertEqual(j["state"], "COMMITTED")
        self.assertFalse(self.marker.exists())
        self.assertEqual((self.root / j["archive_path"]).read_bytes(), old)
        self.assertTrue(sg._receipt_path(self.root, self.txid).is_file())
        self.assertFalse((self.root / sg.PENDING).exists())
        self.assertEqual(self.call("resume"), 0, self.output)
        self.assertEqual(self.call("prepare"), 0, self.output)
        self.assertEqual(self.sql("SELECT count(*) FROM events WHERE event_type='ARCHITECTURE_TRANSACTION'")[0][0], 3)

    def test_bytes_cas(self):
        self.marker.write_bytes(b"new override")
        self.refused("prepare", "MARKER_CAS_MISMATCH")

    def test_mtime_cas(self):
        st = self.marker.stat()
        os.utime(self.marker, ns=(st.st_atime_ns, st.st_mtime_ns + 1000000000))
        self.refused("prepare", "MARKER_CAS_MISMATCH")

    def test_identical_bytes_replaced_file_cas(self):
        old = self.marker.read_bytes(); oldstat = self.marker.stat()
        self.marker.rename(self.marker.with_suffix(".old"))
        self.marker.write_bytes(old)
        os.utime(self.marker, ns=(oldstat.st_atime_ns, oldstat.st_mtime_ns))
        self.refused("prepare", "MARKER_CAS_MISMATCH")

    def test_after_prepare_new_marker_refused(self):
        self.prepare(); self.marker.write_bytes(b"new user override")
        self.refused("resume", "MARKER_CAS_MISMATCH")
        self.assertEqual(self.marker.read_bytes(), b"new user override")

    def test_all_environment_disables_refused(self):
        for key in sg.ENV_FLAGS:
            with mock.patch.dict(os.environ, {key: "true"}):
                self.refused("prepare", "EXPLICIT_STOP_OVERRIDE:environment:" + key)

    def test_campaign_stop_refused(self):
        (self.root / "campaign").mkdir()
        (self.root / "campaign/STOP").write_bytes(b"user stop")
        self.refused("prepare", "EXPLICIT_STOP_OVERRIDE:campaign/STOP")

    def test_policy_or_authority_drift_refused(self):
        self.request["policy_activation"]["activation_binding_sha256"] = "0" * 64
        self.refused("prepare", "POLICY_ACTIVATION_BINDING_MISMATCH")
        (self.root / "THUNDER_GOAL_6PRO_R2_20261106.md").write_text("changed", encoding="utf-8")
        self.refused("prepare", "CURRENT_R2_POLICY_AUTHORITY_REQUIRED")

    def test_policy_hash_drift_refused(self):
        self.request["expected_policy_sha256"] = "0" * 64
        self.refused("prepare", "POLICY_SHA_MISMATCH")

    def test_task_scope_class_and_lease(self):
        self.sql("UPDATE tasks SET task_class='PROOF'")
        self.refused("prepare", "ARCHITECTURE_TASK_REQUIRED")
        self.sql("UPDATE tasks SET task_class='ARCHITECTURE'")
        self.sql("UPDATE tasks SET write_set='[]'")
        self.refused("prepare", "STOP_GATE_WRITE_SCOPE_REQUIRED")
        self.sql("UPDATE tasks SET write_set=?", (json.dumps(self.paths),))
        self.sql("DELETE FROM leases")
        self.refused("prepare", "CURRENT_STOP_GATE_WRITE_LEASE_REQUIRED")

    def held(self):
        return {x[0] for x in self.sql("SELECT path FROM leases WHERE task_id='TASK-STOP' AND run_id='RUN-STOP'")}

    def test_real_claim_filter_exact_two_missing_scopes_acquired_once(self):
        expected = {sg.MARKER, sg.JOURNALS}
        self.assertEqual(set(self.paths) - self.held(), expected)
        self.assertEqual(exclusive_lock_paths(sorted(expected)), [])
        self.prepare()
        self.assertEqual(self.held(), set(self.paths))
        events = self.sql("SELECT payload FROM events WHERE event_type='ARCHITECTURE_TRANSACTION'")
        acquired = [json.loads(x[0]) for x in events if json.loads(x[0]).get("operation") == "ACQUIRE_STOP_GATE_SCOPES"]
        self.assertEqual(len(acquired), 1)
        self.assertEqual(set(acquired[0]["acquired_paths"]), expected)
        self.prepare()
        self.assertEqual(len(self.sql("SELECT 1 FROM events WHERE payload LIKE '%ACQUIRE_STOP_GATE_SCOPES%'")), 1)

    def test_failed_cas_never_acquires_omitted_scopes(self):
        before = self.held()
        self.marker.write_bytes(b"future user stop")
        self.refused("prepare", "MARKER_CAS_MISMATCH")
        self.assertEqual(self.held(), before)
        self.assertEqual(self.sql("SELECT count(*) FROM events")[0][0], 0)

    def test_actual_active_scope_conflict_even_when_other_lease_omitted(self):
        before = self.held()
        self.sql("INSERT INTO tasks(task_id,state,owner_run_id,write_set) VALUES(?,?,?,?)",
                 ("OTHER", "RUNNING", "OTHER-RUN", json.dumps([sg.JOURNALS])))
        self.refused("prepare", "ACTIVE_TASK_STOP_GATE_SCOPE_CONFLICT:OTHER")
        self.assertEqual(self.held(), before)
        self.assertFalse(sg._journal_path(self.root,self.txid).exists())

    def test_other_lease_conflict_refused_before_scope_acquisition(self):
        before = self.held()
        self.sql("INSERT INTO leases VALUES(?,?,?,?,?)",
                 (sg.MARKER,"OTHER","OTHER-RUN",1,now_iso()))
        self.refused("prepare","CONFLICTING_STOP_GATE_LEASE")
        self.assertEqual(self.held(),before)

    def test_failed_acquisition_audit_rolls_back_both_leases(self):
        before = self.held()
        real_event = sg.emit_event
        def event(conn,event_type,**kwargs):
            if kwargs.get("payload",{}).get("operation") == "ACQUIRE_STOP_GATE_SCOPES":
                raise OSError("injected scope audit failure")
            return real_event(conn,event_type,**kwargs)
        with mock.patch.object(sg,"emit_event",side_effect=event):
            self.refused("prepare","injected scope audit failure")
        self.assertEqual(self.held(),before)
        self.assertEqual(self.sql("SELECT count(*) FROM events")[0][0],0)

    def test_expired_child_cannot_acquire_missing_scopes(self):
        before = self.held()
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        self.sql("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,state,"
                 "issued_at,expires_at,fencing_generation,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 ("OLD","TASK-STOP","RUN-STOP","fixture","not-a-bearer","ACTIVE",now_iso(),
                  "2000-01-01T00:00:00Z",0,"OLD-ATTEMPT"))
        self.refused("prepare","CURRENT_WORKER_LEASE_REQUIRED")
        self.assertEqual(self.held(),before)

    def test_outside_task_scope_never_acquired(self):
        before = self.held()
        self.sql("UPDATE tasks SET write_set=?",(json.dumps([p for p in self.paths if p != sg.MARKER]),))
        self.refused("prepare","STOP_GATE_WRITE_SCOPE_REQUIRED")
        self.assertEqual(self.held(),before)

    def test_missing_normally_claimed_scope_not_repaired(self):
        self.sql("DELETE FROM leases WHERE path=?",(sg.PENDING,))
        before=self.held()
        self.refused("prepare","CURRENT_STOP_GATE_WRITE_LEASE_REQUIRED")
        self.assertEqual(self.held(),before)

    def test_worker_fencing_and_expiry(self):
        self.sql("UPDATE tasks SET owner_role='CHILD_WORKER'")
        self.refused("prepare", "CURRENT_WORKER_LEASE_REQUIRED")
        self.sql("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,state,"
                 "issued_at,expires_at,fencing_generation,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 ("L", "TASK-STOP", "RUN-STOP", "fixture", "not-a-bearer", "ACTIVE", now_iso(),
                  "2099-01-01T00:00:00Z", 0, "ATTEMPT-RUN-STOP"))
        self.prepare()
        self.sql("INSERT INTO task_fencing VALUES('TASK-STOP',1,'new',?,'fixture')", (now_iso(),))
        self.refused("resume", "CURRENT_WORKER_LEASE_REQUIRED")

    def test_prepared_rollback_does_not_overwrite_later_flag(self):
        self.prepare(); self.marker.write_bytes(b"new current cancel")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.marker.read_bytes(), b"new current cancel")
        self.assertFalse(self.journal()["restoration"]["marker_mutated"])

    def test_committed_rollback_preserves_archive_and_separate_receipt(self):
        original = self.marker.read_bytes()
        self.resume()
        commit = sg._receipt_path(self.root, self.txid).read_bytes()
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.marker.read_bytes(), original)
        self.assertEqual(sg._receipt_path(self.root, self.txid).read_bytes(), commit)
        self.assertTrue(sg._receipt_path(self.root, self.txid, undo=True).is_file())
        self.assertEqual(self.journal()["state"], "ROLLED_BACK")
        self.assertEqual(self.call("rollback"), 0, self.output)

    def test_rollback_never_overwrites_new_flag(self):
        self.resume(); self.marker.write_bytes(b"future user stop")
        self.refused("rollback", "NEW_DISABLE_MARKER_ROLLBACK_NO_OVERWRITE")
        self.assertEqual(self.marker.read_bytes(), b"future user stop")
        self.refused("resume", "NEW_DISABLE_MARKER_PRESENT")

    def test_interrupt_before_archive_and_expired_worker_rollback(self):
        self.prepare()
        with mock.patch.object(sg.os, "rename", side_effect=OSError("injected before archive")):
            self.refused("resume", "injected before archive")
        self.assertTrue((self.root / sg.PENDING).exists())
        self.sql("UPDATE tasks SET state='DONE',owner_run_id=''")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertTrue(self.marker.exists())
        self.assertFalse((self.root / sg.PENDING).exists())

    def test_interrupt_after_archive_recovery(self):
        self.prepare()
        real_event = sg._event
        def event(conn, record, phase):
            if phase == "COMMITTED": raise OSError("injected after archive")
            return real_event(conn, record, phase)
        with mock.patch.object(sg, "_event", side_effect=event):
            self.refused("resume", "injected after archive")
        self.assertFalse(self.marker.exists())
        self.assertTrue((self.root / sg.PENDING).exists())
        self.sql("UPDATE tasks SET state='DONE',owner_run_id=''")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.marker.read_bytes(), b"historical fixture\n")

    def test_archive_race_preserves_new_override_via_pending_and_rollback(self):
        self.prepare()
        real_rename = sg.os.rename
        def race(src, dst):
            Path(src).write_bytes(b"new user stop raced archive")
            real_rename(src, dst)
        with mock.patch.object(sg.os, "rename", side_effect=race):
            self.refused("resume", "MARKER_REPLACED_DURING_ARCHIVE")
        self.assertEqual(sg.stop_override(self.root), "pending stop-gate operator transaction")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.marker.read_bytes(), b"new user stop raced archive")
        self.assertFalse(self.journal()["restoration"]["historical_identity_matches"])

    def test_rollback_create_race_is_no_overwrite(self):
        self.resume()
        real_link = sg.os.link
        def race(src, dst):
            Path(dst).write_bytes(b"new stop just before restore")
            return real_link(src, dst)
        with mock.patch.object(sg.os, "link", side_effect=race):
            self.assertNotEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.marker.read_bytes(), b"new stop just before restore")
        self.assertTrue((self.root / sg.PENDING).exists())

    def test_commit_receipt_failure_recovers_expired_executor(self):
        self.prepare()
        with mock.patch.object(sg, "_write_receipt", side_effect=OSError("injected receipt failure")):
            self.refused("resume", "injected receipt failure")
        self.assertEqual(self.journal()["state"], "COMMITTED")
        self.assertTrue((self.root / sg.PENDING).exists())
        self.sql("UPDATE tasks SET state='DONE',owner_run_id=''")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertTrue(self.marker.exists())

    def test_rollback_interruption_after_link_finishes_exact_same_inode(self):
        self.resume()
        real_event = sg._event
        def event(conn, record, phase):
            if phase == "ROLLED_BACK": raise OSError("injected after hardlink")
            return real_event(conn, record, phase)
        with mock.patch.object(sg, "_event", side_effect=event):
            self.refused("rollback", "injected after hardlink")
        self.assertEqual(self.journal()["state"], "ROLLING_BACK")
        archive = self.root / self.journal()["archive_path"]
        self.assertTrue(os.path.samefile(archive, self.marker))
        self.sql("UPDATE tasks SET state='DONE',owner_run_id=''")
        real_identity = sg.marker_identity
        def unix_ctime(path):
            identity = real_identity(path)
            if Path(path).stat().st_nlink > 1:
                identity["ctime_ns"] += 1000  # emulate POSIX link-count ctime update
            return identity
        with mock.patch.object(sg, "marker_identity", side_effect=unix_ctime):
            self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertEqual(self.journal()["restoration"]["method"], "already_linked_archive")
        self.assertFalse((self.root / sg.PENDING).exists())

    def test_rollback_receipt_write_interruption_is_recoverable(self):
        self.resume()
        real_receipt = sg._write_receipt
        def receipt(root, record, *, undo=False):
            if undo: raise OSError("injected rollback receipt")
            return real_receipt(root, record, undo=undo)
        with mock.patch.object(sg, "_write_receipt", side_effect=receipt):
            self.refused("rollback", "injected rollback receipt")
        self.assertEqual(self.journal()["state"], "ROLLED_BACK")
        self.assertTrue((self.root / sg.PENDING).exists())
        self.sql("UPDATE tasks SET state='DONE',owner_run_id=''")
        self.assertEqual(self.call("rollback"), 0, self.output)
        self.assertTrue(sg._receipt_path(self.root,self.txid,undo=True).is_file())
        self.assertFalse((self.root / sg.PENDING).exists())

    def test_rolled_back_receipt_drift_and_missing_terminal_audit_refused(self):
        self.resume()
        self.assertEqual(self.call("rollback"), 0, self.output)
        receipt = sg._receipt_path(self.root,self.txid,undo=True)
        value = json.loads(receipt.read_text(encoding="utf-8"))
        value["binding_sha256"] = "0" * 64
        receipt.write_text(json.dumps(value),encoding="utf-8")
        self.refused("rollback", "RECEIPT_ALREADY_EXISTS_DIFFERENT")
        self.sql("DELETE FROM events WHERE event_id=?", (self.journal()["event_id"],))
        self.refused("rollback", "TERMINAL_AUDIT_EVENT_MISSING")

    def test_every_committed_receipt_field_is_bound(self):
        self.resume()
        path = sg._receipt_path(self.root,self.txid)
        original = path.read_bytes()
        for key,value in [("authority",{"path":"forged","sha256":"0"*64}),
                          ("before_identity",{}),("request_sha256","0"*64),
                          ("transaction_id","STOP-GATE-OTHER"),("archive_path","other"),
                          ("updated_at","2099-01-01T00:00:00Z"),("unbound_extra",True)]:
            with self.subTest(key=key):
                record=json.loads(original);record[key]=value
                path.write_text(json.dumps(record),encoding="utf-8")
                self.refused("resume","RECEIPT_ALREADY_EXISTS_DIFFERENT")
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))[key],value)
                path.write_bytes(original)

    def test_missing_commit_receipt_only_repaired_for_matching_pending(self):
        self.prepare()
        with mock.patch.object(sg,"_write_receipt",side_effect=OSError("receipt interrupted")):
            self.refused("resume","receipt interrupted")
        self.assertTrue((self.root/sg.PENDING).exists())
        self.assertEqual(self.call("resume"),0,self.output)
        self.assertFalse((self.root/sg.PENDING).exists())
        sg._receipt_path(self.root,self.txid).unlink()
        self.refused("resume","COMMIT_RECEIPT_MISSING_NO_PENDING_RECOVERY")

    def test_journal_tamper_refused(self):
        self.prepare()
        path = sg._journal_path(self.root, self.txid)
        j = self.journal(); j["request"]["reason"] = "tampered"
        path.write_text(json.dumps(j), encoding="utf-8")
        self.refused("resume", "JOURNAL_BINDING_MISMATCH")

    def test_pending_guard_does_not_mutate_unrelated_main_state(self):
        self.prepare()
        with mock.patch.object(sg.os, "rename", side_effect=OSError("injected")):
            self.assertNotEqual(self.call("resume"), 0)
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream), contextlib.redirect_stdout(stream):
            rc = main_cli.main(["--root", str(self.root), "--db", str(self.db), "sync"])
        self.assertNotEqual(rc, 0)
        self.assertIn("STOP_GATE_CONTROL_PENDING", stream.getvalue())
        self.assertEqual(self.call("status"), 0, self.output)

    def test_both_adapters_respect_disable_pending_and_user_cancel(self):
        import agent_bridge as bridge
        import antigravity_stop_gate as gate
        snapshot = {"completion":{"status":"BLOCKED_ONLY"}, "runtime":{}, "frontier":[],
            "actionable":True, "research_continuation":{"actionable":True,"unresolved":True}, "progress_signature":"fixture"}
        for pending in (False,True):
            if pending:
                self.marker.unlink()
                (self.root / sg.PENDING).write_text("corrupt pending still stops", encoding="utf-8")
            with mock.patch.object(bridge, "build_snapshot", return_value=snapshot):
                b=bridge.evaluate_event("generic",{"event":"Stop","session_id":"isolated-unit-fixture"},
                    root=self.root,state_file=self.root/"bridge-state.json")
            g=gate.evaluate_stop({"terminationReason":"model_stop","conversationId":"isolated-unit-fixture"},
                root=self.root,state_file=self.root/"gate-state.json")
            self.assertEqual(b["decision"],"STOP")
            self.assertEqual(g["decision"],"stop")
        (self.root / sg.PENDING).unlink()
        with mock.patch.object(bridge, "build_snapshot", return_value=snapshot):
            b=bridge.evaluate_event("generic",{"event":"Stop","user_abort":True},root=self.root,
                                    state_file=self.root/"bridge-cancel.json")
        g=gate.evaluate_stop({"terminationReason":"cancelled_by_user"},root=self.root,
                             state_file=self.root/"gate-cancel.json")
        self.assertEqual(b["decision"],"STOP")
        self.assertEqual(g["decision"],"stop")


if __name__ == "__main__":
    unittest.main()
