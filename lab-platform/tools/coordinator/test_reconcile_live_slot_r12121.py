"""Exercise owner-bound slot intervals across a real finish and count-only refills."""
import json
import unittest

import tasks
from test_stage_policy import StageFixture


class ReconcileLiveSlotTests(StageFixture):
    def setUp(self):
        super().setUp()
        self.thunder()
        self.cards = {key: "TASK-ARCHITECTURE-RECONCILE-" + key for key in ("A", "B", "C")}
        cards = [{"op": "CREATE_FOLLOWUP_TASK", "record": self.card(task)} for task in self.cards.values()]
        tx = "TX-RECONCILE-FIXTURE"
        self.main("transaction", "create", "--transaction-id", tx, "--task-id", "MAIN-TEST",
                  "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"]),
                  "--operations", json.dumps(cards))
        self.main("transaction", "validate", "--transaction-id", tx)
        settled = self.main("transaction", "apply", "--transaction-id", tx)
        self.assertEqual(settled["TRANSACTION_STATE"], "COMMITTED")
        tasks.sync_jsonl(self.conn, self.root / "docs/dispatch/tasks.jsonl")

    def main(self, command, *args):
        code, out = self.command([command, "--actor", "main", *args])
        self.assertEqual(code, 0, out)
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def worker(self, key, *, ack=False, run_holder=False):
        task = self.cards[key]
        run, actor = self.claim_child(task, "run-" + key, "worker-" + key)
        self.main("start", task, "--run-id", run)
        box = self.main("spawn-alloc", "--task", task, "--holder", run if run_holder else actor,
                        "--slot-id", "slot-" + key)["OUTBOX_ID"]
        if ack:
            self.main("spawn-ack", "--outbox-id", box, "--host-actor-id", actor)
        return box

    def slot(self, slot):
        return self.conn.execute("SELECT state FROM agent_slots WHERE slot_id=?", (slot,)).fetchone()[0]

    def box(self, box):
        return self.conn.execute("SELECT state FROM spawn_outbox WHERE outbox_id=?", (box,)).fetchone()[0]

    def interval_closures(self, after, key):
        # These are the three disjuncts used by the shipped grant provenance readers.
        rows = self.conn.execute(
            "SELECT task_id,payload FROM events WHERE event_id>? AND event_type IN "
            "('SLOT_RELEASE','CLAIM','TASK_BLOCKED','TASK_DONE') AND (task_id='' OR task_id=?)",
            (after, self.cards[key]))
        closed = []
        for task, payload in rows:
            data = json.loads(payload)
            if (task == self.cards[key] or data.get("slot_id") == "slot-" + key
                    or (data.get("reconcile") is True and data.get("released") != 0)):
                closed.append(data)
        return closed

    def watermark(self):
        return self.conn.execute("SELECT max(event_id) FROM events").fetchone()[0]

    def test_finish_with_stale_sample_and_unrelated_authenticated_slots(self):
        a = self.worker("A", ack=True)
        b = self.worker("B", run_holder=True)
        self.worker("C", ack=True)
        self.main("refill", "--count", "5")
        fillers = {r[0] for r in self.conn.execute(
            "SELECT slot_id FROM agent_slots WHERE role='harness_reconcile'")}
        self.assertEqual(len(fillers), 2)
        # Only the isolated fixture clock/sample is rewound. Ownership always
        # comes from the public claim, start, allocation and ACK paths.
        old = "2000-01-01T00:00:00Z"
        tasks.meta_set(self.conn, "harness_live_count", "1")
        tasks.meta_set(self.conn, "harness_live_count_ts", old)
        cutoff = self.watermark()
        plan = self.main("finish", self.cards["C"], "--run-id", "run-C")
        self.assertEqual(self.row(self.cards["C"])["state"], "DONE")
        self.assertEqual(self.slot("slot-C"), "RELEASED")
        self.assertEqual((self.slot("slot-A"), self.slot("slot-B")), ("HELD", "HELD"))
        self.assertEqual((self.box(a), self.box(b)), ("ACKED", "PENDING"))
        self.assertEqual((plan["HARNESS_LIVE_CHILD_COUNT"], plan["SLOT_HELD"]), ("1", "2"))
        self.assertEqual(int(plan["FREE_WORKER_SLOTS"]), int(plan["HARD_CAP"]) - 2)
        self.assertEqual(tasks.meta_get(self.conn, "harness_live_count_ts", ""), old)
        self.assertTrue(all(self.slot(slot) == "RELEASED" for slot in fillers))
        self.assertFalse(self.interval_closures(cutoff, "A"))
        self.assertFalse(self.interval_closures(cutoff, "B"))
        self.assertTrue(self.interval_closures(cutoff, "C"))
        released = [json.loads(r[0]) for r in self.conn.execute(
            "SELECT payload FROM events WHERE event_id>? AND event_type='SLOT_RELEASE' AND task_id=''", (cutoff,))]
        self.assertEqual({r["slot_id"] for r in released}, fillers)
        self.assertEqual(len(released), len(fillers))
        self.main("spawn-ack", "--outbox-id", b, "--host-actor-id", "worker-B")
        self.main("spawn-release", "--slot-id", "slot-A", "--holder", "worker-A")
        self.assertTrue(self.interval_closures(cutoff, "A"))
        self.assertFalse(self.interval_closures(cutoff, "B"))

    def test_expired_and_fenced_reservations_retire(self):
        self.worker("A", ack=True)
        b = self.worker("B")
        c = self.worker("C")
        self.conn.execute("UPDATE worker_leases SET expires_at=issued_at WHERE task_id=?", (self.cards["B"],))
        self.conn.execute("UPDATE worker_leases SET fencing_generation=fencing_generation+1 WHERE task_id=?",
                          (self.cards["C"],))
        cutoff = self.watermark()
        plan = self.main("refill", "--count", "0")
        self.assertEqual((self.slot("slot-A"), self.slot("slot-B"), self.slot("slot-C")),
                         ("HELD", "RELEASED", "RELEASED"))
        self.assertEqual((self.box(b), self.box(c)), ("CANCELLED", "CANCELLED"))
        self.assertEqual((plan["HARNESS_LIVE_CHILD_COUNT"], plan["SLOT_HELD"]), ("0", "1"))
        self.assertFalse(self.interval_closures(cutoff, "A"))
        self.assertTrue(self.interval_closures(cutoff, "B"))
        self.assertTrue(self.interval_closures(cutoff, "C"))

    def test_legacy_first_ack_and_blank_pending_and_wrong_attempt(self):
        a = self.worker("A", ack=True)
        b = self.worker("B")
        c = self.worker("C", ack=True)
        self.conn.execute("UPDATE spawn_outbox SET attempt_id='' WHERE outbox_id IN (?,?)", (a, b))
        self.conn.execute("UPDATE spawn_outbox SET attempt_id='stale' WHERE outbox_id=?", (c,))
        self.main("refill", "--count", "0")
        self.assertEqual((self.slot("slot-A"), self.slot("slot-B"), self.slot("slot-C")),
                         ("HELD", "RELEASED", "RELEASED"))
        self.assertEqual(self.box(b), "CANCELLED")
        self.main("spawn-ack", "--outbox-id", a, "--host-actor-id", "worker-A")

    def test_orphaned_and_ambiguous_origins_cannot_keep_a_worker_slot(self):
        self.worker("A", ack=True)
        self.worker("B", ack=True)
        c = self.worker("C")
        self.conn.execute("DELETE FROM events WHERE event_type='SLOT_CLAIM' AND task_id=?", (self.cards["B"],))
        self.conn.execute("INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,host_actor_id,role,"
                          "state,created_at) SELECT 'duplicate',task_id,attempt_id,slot_id,host_actor_id,role,"
                          "state,created_at FROM spawn_outbox WHERE outbox_id=?", (c,))
        self.main("refill", "--count", "0")
        self.assertEqual((self.slot("slot-A"), self.slot("slot-B"), self.slot("slot-C")),
                         ("HELD", "RELEASED", "RELEASED"))
        self.assertEqual((self.box(c), self.box("duplicate")), ("CANCELLED", "CANCELLED"))

    def test_lowered_capacity_honors_active_reservations(self):
        self.worker("A", ack=True)
        self.worker("B")
        policy = self.root / "config/coordinator.toml"
        policy.write_text(policy.read_text(encoding="utf-8").replace("WORKERS=10", "WORKERS=1")
                          .replace("WORKER_CAP=10", "WORKER_CAP=1"), encoding="utf-8")
        plan = self.main("refill", "--count", "0")
        self.assertEqual((plan["HARD_CAP"], plan["SLOT_HELD"], plan["FREE_WORKER_SLOTS"]), ("1", "2", "0"))
        self.assertEqual(plan["REFILL_ACTION"], "HARD_STOP")
        self.assertEqual(self.slot("slot-A"), "HELD")
        self.assertEqual(self.slot("slot-B"), "HELD")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM spawn_outbox").fetchone()[0], 2)

    def test_archived_closure_semantics_in_both_unchanged_readers(self):
        import asset_math_io
        import test_scoped_atomic_claim_lease_r12 as atomic

        original = atomic.OriginalAtomicClaim()
        original.setUp()
        self.addCleanup(original.doCleanups)
        db = original.db
        db.execute("UPDATE events SET event_id=7 WHERE event_id=6")
        db.execute("UPDATE worker_leases SET issued_at=?", (original.ts(3),))
        lease = db.execute("SELECT * FROM worker_leases").fetchone()
        grant = db.execute("SELECT * FROM events WHERE event_id=7").fetchone()
        slot_input = dict(original.row, worker_id=original.actor)
        def ordinary():
            return asset_math_io._worker_claim_and_slot(
                original.root, db, slot_input, original.module, {}, lease,
                asset_math_io.lineage.io.instant(original.ts(10)), original.ts(11), grant)
        # Existing unscoped nonzero releases remain fatal. Future per-slot
        # closures affect only the released grant in BOTH shipped readers.
        for payload, closes in (({"reconcile": True, "released": 2}, True),
                                ({"reconcile": True, "released": 0}, False),
                                ({"slot_id": "other", "holder": "another"}, False),
                                ({"slot_id": "slot", "holder": original.actor}, True)):
            with self.subTest(payload=payload):
                original.event(6, "SLOT_RELEASE", "", "", 11, "", payload)
                db.execute("UPDATE events SET task_id='' WHERE event_id=6")
                if closes:
                    with self.assertRaisesRegex(ValueError, "ENDED_SLOT_AUTHORITY"):
                        original.owner()
                    with self.assertRaisesRegex(ValueError, "WORKER_SLOT_RELEASED_OR_AMBIGUOUS"):
                        ordinary()
                else:
                    original.owner()
                    ordinary()
                db.execute("DELETE FROM events WHERE event_id=6")


if __name__ == "__main__":
    unittest.main()
