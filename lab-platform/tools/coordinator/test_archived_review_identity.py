"""Actual review predicates over bounded private data; no mathematical evidence."""
from __future__ import annotations

import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import archived_review_identity as identity
from basis_inventory import BasisError


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ArchivedReviewIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE events(event_id INTEGER PRIMARY KEY, ts TEXT, event_type TEXT,
                task_id TEXT, run_id TEXT, agent TEXT, payload TEXT);
            CREATE TABLE worker_leases(lease_id TEXT, task_id TEXT, run_id TEXT, worker_id TEXT,
                issued_at TEXT, last_heartbeat TEXT, expires_at TEXT, invalidated_at TEXT,
                state TEXT, attempt_id TEXT, fencing_generation INTEGER);
            CREATE TABLE task_fencing(task_id TEXT, current_attempt_id TEXT,
                fencing_generation INTEGER, updated_at TEXT);
            CREATE TABLE agent_slots(slot_id TEXT, task_id TEXT, role TEXT, holder TEXT,
                claimed_at TEXT);
            CREATE TABLE spawn_outbox(outbox_id TEXT, task_id TEXT, role TEXT, state TEXT,
                attempt_id TEXT, slot_id TEXT, host_actor_id TEXT, created_at TEXT,
                acked_at TEXT, ack_error TEXT);
        """)
        self.record = dict(task_id="TASK", run_id="RUN", worker_id="WORKER", actor_id="/fixture/reviewer",
                           claim_event_id=1, lease_id="LEASE", outbox_id="OUT", owner_role="CHILD_WORKER")
        self.acceptance = dict(asset_id="ASSET", main_event_id=100,
                               semantic_dossier={"path": "work/session/fixture/semantic.json", "sha256": "e" * 64})
        self.event(1, "10:00:01", "CLAIM", {"owner_role": "CHILD_WORKER"})
        self.event(2, "10:00:02", "PROGRESS", {"state": "RUNNING"})
        self.event(3, "10:00:03", "SLOT_CLAIM",
                   {"slot_id": "SLOT", "role": "root_child", "identity_bound": True, "held": 1})
        self.event(100, "10:12:00", "PROGRESS", {"asset_id": "ASSET", "decision": "ACCEPT_EXACT_SCOPE",
                   "semantic_dossier": self.acceptance["semantic_dossier"]}, agent="MAIN", run="MAIN-RUN")
        self.db.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?,?,?)", (
            "LEASE", "TASK", "RUN", "WORKER", self.at("10:00:00"), self.at("10:10:00"),
            self.at("10:30:00"), self.at("10:15:00"), "INVALIDATED", "ATTEMPT-RUN", 0))
        self.db.execute("INSERT INTO agent_slots VALUES(?,?,?,?,?)",
                        ("SLOT", "TASK", "root_child", "RUN", self.at("10:00:03")))
        self.db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?,?)", (
            "OUT", "TASK", "root_child", "ACKED", "ATTEMPT-RUN", "SLOT", "/fixture/reviewer",
            self.at("10:00:04"), self.at("10:00:05"), ""))
        self.main = dict(self.db.execute("SELECT * FROM events WHERE event_id=100").fetchone())
        self.main["payload"] = json.loads(self.main["payload"])
        self.actions = [self.at("10:06:00")]
        self.write_registry()

    @staticmethod
    def at(clock):
        return "2026-11-28T" + clock + "Z"

    def event(self, number, clock, kind, payload, *, agent="WORKER", run="RUN", task="TASK"):
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",
                        (number, self.at(clock), kind, task, run, agent, encoded(payload).decode()))

    def write_registry(self, *, profile=None, asset=None):
        raw = encoded(self.acceptance)
        path = self.root / "work/session/fixture/acceptance.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        reference = {"path": path.relative_to(self.root).as_posix(), "sha256": hashlib.sha256(raw).hexdigest()}
        row = dict(asset_id=asset or "ASSET", schema=identity.ACCEPTANCE_SCHEMA,
                   profile=profile or identity.PROFILE, acceptance=reference)
        registry = self.root / "docs/registry/base_certificates.jsonl"
        registry.parent.mkdir(parents=True, exist_ok=True)
        registry.write_bytes(encoded(row) + b"\n")

    def check(self, *, record=None, acceptance=None, main=None, actions=None):
        return identity.check(self.root, self.db, self.record if record is None else record,
                              self.acceptance if acceptance is None else acceptance,
                              self.main if main is None else main,
                              self.actions if actions is None else actions)

    def _governance_payload(self):
        state = {
            "consecutive_zero_science_acts": 34, "consecutive_harness_only_acts": 0,
            "consecutive_reorient_triggers": 0, "maintenance_exemptions_used": 1,
            "local": {"task_id": "TASK", "run_id": "RUN", "focus": "群论样例",
                      "state": {"nested_only": "DONE"}, "attempts": 1},
        }
        return dict(kind="ARC_GOVERNANCE_V43", validated_by="MAIN_ARC_GOVERNANCE_V43",
                    action="ATTEMPT", previous_event_id=1, state=state,
                    state_sha256=hashlib.sha256(json.dumps(
                        state, sort_keys=True, ensure_ascii=False, separators=(",", ":")
                    ).encode("utf-8")).hexdigest())

    def test_registered_structured_governance_keeps_both_original_review_orders(self):
        self.event(31, "10:00:06", "PROGRESS", self._governance_payload(), agent="main")
        self.assertIsNone(self.check(actions=[self.at("10:06:00"), self.at("10:10:00")]))
        self._slot_before_start()
        self.db.execute("UPDATE events SET ts=? WHERE event_id=31", (self.at("10:00:05"),))
        self.assertIsNone(self.check(actions=[self.at("10:06:00"), self.at("10:10:00")]))

    def test_unknown_or_forged_structured_state_is_not_governance_progress(self):
        for field, value in (
            ("kind", "UNKNOWN"), ("validated_by", "unvalidated"), ("agent", "WORKER"),
            ("state_sha256", "0" * 64), ("action", ""), ("previous_event_id", True),
            ("previous_event_id", -1), ("state", ["DONE"]),
        ):
            data = self._governance_payload()
            agent = value if field == "agent" else "main"
            if field != "agent":
                data[field] = value
            if field == "state":
                data["state_sha256"] = hashlib.sha256(json.dumps(
                    value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")).hexdigest()
            self.event(31, "10:00:06", "PROGRESS", data, agent=agent)
            try:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                        BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                    self.check()
            finally:
                self.db.execute("DELETE FROM events WHERE event_id=31")

    def test_governance_labels_do_not_hide_true_state_or_foreign_running(self):
        for state, run in (("DONE", "RUN"), ("BLOCKED", "RUN"), ("READY", "RUN"),
                           ("RUNNING", "FOREIGN")):
            data = self._governance_payload()
            data["state"] = state
            data["state_sha256"] = hashlib.sha256(json.dumps(
                state, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")).hexdigest()
            self.event(31, "10:00:06", "PROGRESS", data, agent="main", run=run)
            try:
                with self.subTest(state=state, run=run), self.assertRaisesRegex(
                        BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                    self.check()
            finally:
                self.db.execute("DELETE FROM events WHERE event_id=31")
        self.event(31, "10:00:06", "PROGRESS", {"state": "RUNNING", "note": "same run"})
        self.assertIsNone(self.check())

    def test_governance_cannot_mask_or_reverse_actual_release_and_disown(self):
        for kind in ("TASK_DONE", "TASK_BLOCKED", "CLAIM", "SLOT_RELEASE"):
            data = self._governance_payload()
            if kind == "SLOT_RELEASE":
                data["slot_id"] = "SLOT"
            self.event(31, "10:00:06", kind, data, agent="main")
            self.event(32, "10:00:07", "PROGRESS", self._governance_payload(), agent="main")
            try:
                with self.subTest(kind=kind), self.assertRaisesRegex(
                        BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                    self.check()
            finally:
                self.db.execute("DELETE FROM events WHERE event_id IN (31,32)")

    def test_governance_does_not_extend_original_heartbeat_or_fencing_authority(self):
        self.event(31, "10:00:06", "PROGRESS", self._governance_payload(), agent="main")
        self.db.execute("UPDATE worker_leases SET last_heartbeat=?", (self.at("10:00:05"),))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
            self.check()
        self.db.execute("UPDATE worker_leases SET last_heartbeat=?,fencing_generation=1",
                        (self.at("10:10:00"),))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_FENCE_PREDECESSORS"):
            self.check()

    def _slot_before_start(self, *, ack="10:00:04"):
        self.db.execute("DELETE FROM events WHERE event_id IN (0,2,3,20,30,40)")
        self.event(20, "10:00:02", "SLOT_CLAIM",
                   {"slot_id": "SLOT", "role": "root_child", "identity_bound": True, "held": 1})
        self.event(30, "10:00:05", "PROGRESS", {"state": "RUNNING"})
        self.db.execute("UPDATE agent_slots SET claimed_at=?", (self.at("10:00:02"),))
        self.db.execute("UPDATE spawn_outbox SET created_at=?,acked_at=?",
                        (self.at("10:00:03"), self.at(ack)))

    def test_claim_slot_ack_start_order_accepts_start_and_same_second_boundaries(self):
        self._slot_before_start()
        self.assertIsNone(self.check(actions=[self.at("10:00:05"), self.at("10:10:00")]))
        tick = self.at("10:00:01")
        self.db.execute("UPDATE events SET ts=? WHERE event_id IN (20,30)", (tick,))
        self.db.execute("UPDATE agent_slots SET claimed_at=?", (tick,))
        self.db.execute("UPDATE spawn_outbox SET created_at=?,acked_at=?", (tick, tick))
        self.assertIsNone(self.check(actions=[tick]))

    def test_ack_before_start_does_not_authorize_pre_start_actions(self):
        self._slot_before_start()
        for tick in ("10:00:04", "10:00:04.999999"):
            with self.subTest(tick=tick), self.assertRaisesRegex(
                    BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                self.check(actions=[self.at(tick)])

    def test_slot_before_start_with_later_ack_uses_ack_boundary(self):
        self._slot_before_start(ack="10:00:06")
        self.assertIsNone(self.check(actions=[self.at("10:00:06")]))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
            self.check(actions=[self.at("10:00:05")])

    def test_preclaim_slot_or_ack_is_not_original_review_authority(self):
        self._slot_before_start()
        tick = self.at("10:00:00")
        self.db.execute("UPDATE events SET ts=? WHERE event_id=20", (tick,))
        self.db.execute("UPDATE agent_slots SET claimed_at=?", (tick,))
        self.db.execute("UPDATE spawn_outbox SET created_at=?,acked_at=?", (tick, tick))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACK"):
            self.check()
        self._slot_before_start()
        self.db.execute("UPDATE spawn_outbox SET acked_at=?", (tick,))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACK"):
            self.check()

    def test_slot_event_must_follow_claim_and_agree_with_start_time_order(self):
        cases = (
            ("UPDATE events SET event_id=0 WHERE event_id=20", ()),
            ("UPDATE events SET event_id=40 WHERE event_id=20", ()),
            ("UPDATE events SET ts=? WHERE event_id=30", (self.at("10:00:01.500000"),)),
            ("UPDATE events SET run_id='foreign' WHERE event_id=20", ()),
            ("UPDATE events SET payload=? WHERE event_id=20",
             (encoded({"slot_id": "SLOT", "role": "root_child", "identity_bound": False}).decode(),)),
        )
        for sql, params in cases:
            self._slot_before_start()
            self.db.execute(sql, params)
            with self.subTest(sql=sql), self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_SLOT_CLAIM"):
                self.check()

    def test_pre_start_release_or_disown_ends_original_slot_interval(self):
        for kind, payload, clock in (
            ("SLOT_RELEASE", {"slot_id": "SLOT"}, "10:00:04"),
            ("TASK_BLOCKED", {}, "10:00:04"),
            ("TASK_DONE", {}, "10:00:05"),
        ):
            self._slot_before_start()
            self.event(25, clock, kind, payload)
            try:
                for tick in ("10:00:05", "10:06:00"):
                    with self.subTest(kind=kind, tick=tick), self.assertRaisesRegex(
                            BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                        self.check(actions=[self.at(tick)])
            finally:
                self.db.execute("DELETE FROM events WHERE event_id=25")

    def test_early_ack_still_binds_original_actor_attempt_holder_and_main_anchor(self):
        self._slot_before_start()
        original = dict(self.db.execute("SELECT * FROM spawn_outbox").fetchone())
        for field, value in (("host_actor_id", "foreign"), ("attempt_id", "foreign"),
                             ("slot_id", "foreign")):
            self.db.execute("UPDATE spawn_outbox SET " + field + "=?", (value,))
            try:
                with self.subTest(field=field), self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACK"):
                    self.check()
            finally:
                self.db.execute("UPDATE spawn_outbox SET " + field + "=?", (original[field],))
        self.db.execute("UPDATE agent_slots SET holder='foreign'")
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACK"):
            self.check()
        self.db.execute("UPDATE agent_slots SET holder='RUN'")
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_MAIN_ANCHOR"):
            self.check(main={**self.main, "agent": "WORKER"})

    def test_actual_registry_main_lease_and_ack_interval_accept_only_original_identity(self):
        self.assertTrue(identity.registered_closed_review(self.root, self.db, self.record, self.acceptance))
        self.assertIsNone(self.check())
        self.assertIsNone(self.check(actions=[self.at("10:00:05"), self.at("10:10:00")]))
        self.assertLess(self.db.execute("PRAGMA page_count").fetchone()[0] *
                        self.db.execute("PRAGMA page_size").fetchone()[0], 1 << 20)

    def test_legacy_public_names_are_actual_lower_owner_aliases(self):
        import archived_review_authority as archive
        import asset_semantics_v2 as semantics
        for name in ("_registered", "registered_closed_review", "check", "_slot_sources",
                     "_replayed_filler_release", "_count_release_preserves_slot"):
            with self.subTest(name=name):
                self.assertIs(getattr(archive, name), getattr(identity, name))
        self.assertIs(semantics.authority, identity)
        self.assertEqual((semantics.PROFILE, semantics.ACCEPTANCE_SCHEMA),
                         (identity.PROFILE, identity.ACCEPTANCE_SCHEMA))

    def test_registered_bytes_asset_and_profile_are_not_caller_flags(self):
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_NOT_REGISTERED"):
            self.check(acceptance={**self.acceptance, "main_event_id": 99})
        self.write_registry(profile="unpaid")
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_REGISTRY_PROFILE"):
            self.check()
        self.write_registry()
        path = self.root / "work/session/fixture/acceptance.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(BasisError):
            self.check()

    def test_missing_or_live_lease_does_not_claim_registered_closed_review(self):
        absent = dict(self.record, lease_id="missing")
        self.assertFalse(identity.registered_closed_review(self.root, self.db, absent, self.acceptance))
        self.db.execute("UPDATE worker_leases SET state='ACTIVE'")
        self.assertFalse(identity.registered_closed_review(self.root, self.db, self.record, self.acceptance))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_LEASE"):
            self.check()

    def test_wrong_claim_lease_or_main_anchor_remains_refused(self):
        for values, reason in ((dict(run_id="other"), "ARCHIVED_REVIEW_CLAIM"),
                               (dict(lease_id="other"), "ARCHIVED_REVIEW_LEASE"),
                               (dict(worker_id="other"), "ARCHIVED_REVIEW_CLAIM")):
            with self.subTest(values=values), self.assertRaisesRegex(BasisError, reason):
                self.check(record={**self.record, **values})
        for values in (dict(event_id=99), dict(agent="WORKER"), dict(event_type="BUILD_PASS"),
                       dict(payload={**self.main["payload"], "decision": "pretend"})):
            with self.subTest(values=values), self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_MAIN_ANCHOR"):
                self.check(main={**self.main, **values})

    def test_lease_clocks_attempt_and_fence_sequence_still_bind_original_run(self):
        original = dict(self.db.execute("SELECT * FROM worker_leases").fetchone())
        for field, value, reason in (
            ("attempt_id", "other", "ARCHIVED_REVIEW_LEASE"),
            ("last_heartbeat", self.at("09:59:59"), "ARCHIVED_REVIEW_LEASE_CLOCK"),
            ("invalidated_at", self.at("10:09:59"), "ARCHIVED_REVIEW_LEASE_CLOCK"),
            ("fencing_generation", 1, "ARCHIVED_REVIEW_FENCE_PREDECESSORS"),
        ):
            self.db.execute("UPDATE worker_leases SET " + field + "=?", (value,))
            try:
                with self.subTest(field=field), self.assertRaisesRegex(BasisError, reason):
                    self.check()
            finally:
                self.db.execute("UPDATE worker_leases SET " + field + "=?", (original[field],))
        self.db.execute("INSERT INTO task_fencing VALUES(?,?,?,?)", ("TASK", "foreign", 0, self.at("10:00:00")))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_FENCING"):
            self.check()

    def test_start_and_slot_claim_must_be_unique_and_time_bound(self):
        self.event(4, "10:00:06", "PROGRESS", {"state": "RUNNING"})
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_START"):
            self.check()
        self.db.execute("DELETE FROM events WHERE event_id=4")
        self.event(4, "10:00:06", "SLOT_CLAIM", {"slot_id": "SLOT", "identity_bound": True, "role": "root_child"})
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_SLOT_CLAIM"):
            self.check()

    def test_actual_outbox_actor_ack_and_attempt_are_required(self):
        original = dict(self.db.execute("SELECT * FROM spawn_outbox").fetchone())
        for field, value in (("host_actor_id", "foreign"), ("attempt_id", "foreign"),
                             ("state", "PENDING"), ("ack_error", "failed"), ("acked_at", "")):
            self.db.execute("UPDATE spawn_outbox SET " + field + "=?", (value,))
            try:
                with self.subTest(field=field), self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACK"):
                    self.check()
            finally:
                self.db.execute("UPDATE spawn_outbox SET " + field + "=?", (original[field],))

    def test_actions_outside_ack_heartbeat_or_exact_disown_endpoint_refuse(self):
        for tick in ("10:00:04", "10:10:01"):
            with self.subTest(tick=tick), self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
                self.check(actions=[self.at(tick)])
        self.event(4, "10:06:00", "TASK_DONE", {})
        self.assertIsNone(self.check(actions=[self.at("10:05:59")]))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
            self.check()

    def test_global_count_only_release_requires_real_preservation_evidence(self):
        self.event(4, "10:05:00", "SLOT_RELEASE", {"reconcile": True, "released": 0}, task="", run="")
        self.assertIsNone(self.check())
        self.db.execute("UPDATE events SET payload=? WHERE event_id=4",
                        (encoded({"reconcile": True, "released": 1}).decode(),))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"):
            self.check()

    def test_competing_actor_needs_actual_disjoint_slot_release(self):
        self.db.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?,?)", (
            "OTHER-OUT", "TASK", "root_child", "ACKED", "ATTEMPT-RUN", "OTHER-SLOT", "/fixture/other",
            self.at("10:01:00"), self.at("10:02:00"), ""))
        with self.assertRaisesRegex(BasisError, "ARCHIVED_REVIEW_COMPETING_ACTOR"):
            self.check()
        self.event(4, "10:04:00", "SLOT_RELEASE", {"slot_id": "OTHER-SLOT"})
        self.assertIsNone(self.check())

    def test_filler_replay_requires_complete_ordered_slots_and_exact_victim(self):
        def event(number, clock, kind, payload, *, task="", run=""):
            return dict(event_id=number, ts=self.at(clock), event_type=kind,
                        task_id=task, run_id=run, payload=encoded(payload).decode())
        slots = [dict(slot_id="SLOT-REC-A", role="harness_reconcile", holder="HARNESS-REC-A", task_id="", claimed_at=self.at("10:00:00")),
                 dict(slot_id="SLOT", role="root_child", holder="RUN", task_id="TASK", claimed_at=self.at("10:00:01"))]
        events = [event(1, "10:00:00", "SLOT_CLAIM", {"reconcile": True, "want": 1, "held": 1, "created": 1, "released": 0}),
                  event(2, "10:00:01", "SLOT_CLAIM", {"slot_id": "SLOT", "role": "root_child", "identity_bound": True, "held": 2}, task="TASK", run="RUN"),
                  event(3, "10:00:02", "SLOT_RELEASE", {"reconcile": True, "want": 1, "held": 1, "created": 0, "released": 1})]
        self.assertTrue(identity._replayed_filler_release(events, slots, 3, "SLOT"))
        self.assertFalse(identity._replayed_filler_release(events, slots, 3, "SLOT-REC-A"))
        self.assertFalse(identity._replayed_filler_release(events[1:], slots, 3, "SLOT"))
        self.assertFalse(identity._replayed_filler_release(events, slots[1:], 3, "SLOT"))
        self.assertFalse(identity._replayed_filler_release(events, slots, 2, "SLOT"))
        altered = deepcopy(events)
        altered[-1]["ts"] = self.at("09:59:59")
        self.assertFalse(identity._replayed_filler_release(altered, slots, 3, "SLOT"))

    def test_lower_owner_has_no_kernel_producer_or_semantic_validator_import(self):
        source = Path(identity.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imports = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module.split(".")[0] for node in ast.walk(tree)
                       if isinstance(node, ast.ImportFrom) and node.module)
        self.assertEqual(imports - {"__future__", "collections", "hashlib", "json", "pathlib", "sqlite3"},
                         {"public_evidence_io", "review_run_identity"})
        self.assertFalse(hasattr(identity, "kernel_result"))
        self.assertFalse(hasattr(identity, "registered_environment"))


if __name__ == "__main__":
    unittest.main()
