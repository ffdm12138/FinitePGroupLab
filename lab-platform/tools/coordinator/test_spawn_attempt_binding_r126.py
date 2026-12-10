"""Main spawn allocation and ACK against real isolated claims and signed R126 LiveAuthority."""
import os
import unittest

import build_runner
from test_build_resources import PROPOSED_BUDGET, policy_bytes
from test_stage_policy import StageFixture


class SpawnAttemptTests(StageFixture):
    def setUp(self):
        super().setUp()
        self.task = self.add(self.card("TASK-ARCHITECTURE-SPAWN-R126"))
        self.worker = "worker/native"
        self.run = "worker-A01"
        self.start_run(self.run)

    def start_run(self, run):
        self.claim_child(self.task, run, self.worker)
        self.normal(["start", self.task, "--run-id", run])
        config = self.root / "config/coordinator.toml"
        config.write_bytes(policy_bytes(dict(PROPOSED_BUDGET, MAX_DURATION_SECONDS=0),
                                        config.read_bytes()))

    def normal(self, argv, good=True):
        code, out = self.command([argv[0], "--actor", "main", *argv[1:]])
        self.assertEqual(code == 0, good, out)
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def alloc(self, slot, holder=None, good=True):
        return self.normal(["spawn-alloc", "--task", self.task, "--holder",
                            holder or self.worker, "--slot-id", slot], good)

    def ack(self, outbox, good=True, actor=None):
        return self.normal(["spawn-ack", "--outbox-id", outbox,
                            "--host-actor-id", actor or self.worker], good)

    def box(self, outbox):
        return self.conn.execute("SELECT * FROM spawn_outbox WHERE outbox_id=?", (outbox,)).fetchone()

    def lease(self, run):
        return self.conn.execute("SELECT * FROM worker_leases WHERE task_id=? AND run_id=?",
                                 (self.task, run)).fetchone()

    def provider(self, run, slot, box):
        group = build_runner._r126_broker_binding()
        group.producer()
        lease = self.lease(run)
        binding = dict(task_id=self.task, run_id=run, worker_id=self.worker, lease_id=lease["lease_id"],
                       attempt=lease["attempt_id"], generation=lease["fencing_generation"],
                       slot_id=slot, outbox_id=box)
        return group.LiveAuthority(self.root, binding, group.PROVIDER_SHA,
                                   producer_source=group.sources()[0])

    @unittest.skipUnless(os.name == "nt", "requires Win32 process and memory identity")
    def test_official_release_reclaim_and_signed_windows_provider(self):
        first = self.alloc("first")["OUTBOX_ID"]
        self.assertEqual(self.box(first)["attempt_id"], self.lease(self.run)["attempt_id"])
        self.ack(first)
        old = self.provider(self.run, "first", first)
        self.normal(["spawn-release", "--slot-id", "first", "--holder", self.worker])
        self.normal(["release", self.task, "--run-id", self.run])
        new = "worker-A02"
        self.start_run(new)
        second = self.alloc("second")["OUTBOX_ID"]
        with self.assertRaisesRegex(ValueError, "FENCE_CHANGED"):
            old.check(force=True)
        self.assertGreater(self.lease(new)["fencing_generation"], self.lease(self.run)["fencing_generation"])
        self.assertEqual(self.box(second)["attempt_id"], self.lease(new)["attempt_id"])
        self.assertNotEqual(self.box(first)["attempt_id"], self.box(second)["attempt_id"])
        self.ack(first, False)
        self.ack(second)
        self.ack(second)
        self.provider(new, "second", second).check(force=True)
        print("R126_FIXTURE_MAIN_RECLAIM", self.box(first)["attempt_id"], self.box(second)["attempt_id"],
              self.lease(new)["fencing_generation"])

    def test_wrong_actor_duplicate_and_fenced_pending(self):
        out = self.alloc("pending", holder=self.run)["OUTBOX_ID"]
        self.ack(out, False, "wrong-worker")
        self.assertEqual(self.box(out)["state"], "PENDING")
        self.conn.execute("UPDATE worker_leases SET fencing_generation=3 WHERE task_id=?", (self.task,))
        self.ack(out, False)
        self.alloc("no-fenced-slot", good=False)
        self.assertEqual(self.box(out)["state"], "PENDING")

    def test_duplicate_active_lease_blocks_allocation_and_ack(self):
        import leases
        out = self.alloc("once")["OUTBOX_ID"]
        leases.issue_worker_lease(self.conn, self.root, task_id=self.task, run_id=self.run,
                                  worker_id=self.worker)
        self.alloc("ambiguous", good=False)
        self.ack(out, False)
        self.assertEqual(self.box(out)["state"], "PENDING")

    def test_persisted_attempt_or_slot_holder_drift_refused(self):
        out = self.alloc("once")["OUTBOX_ID"]
        self.conn.execute("UPDATE spawn_outbox SET attempt_id='wrong' WHERE outbox_id=?", (out,))
        self.ack(out, False)
        self.conn.execute("UPDATE spawn_outbox SET attempt_id=? WHERE outbox_id=?",
                          (self.lease(self.run)["attempt_id"], out))
        self.conn.execute("UPDATE agent_slots SET holder='different' WHERE slot_id='once'")
        self.ack(out, False)

    def test_pre_upgrade_ack_only_if_first_and_held(self):
        out = self.alloc("old")["OUTBOX_ID"]
        self.ack(out)
        self.conn.execute("UPDATE spawn_outbox SET attempt_id='' WHERE outbox_id=?", (out,))
        self.ack(out)
        self.assertEqual(self.box(out)["attempt_id"], "")
        self.ack(out, False, "other")
        self.normal(["spawn-release", "--slot-id", "old", "--holder", self.worker])
        self.ack(out, False)
        self.assertEqual(self.box(out)["state"], "ACKED")

    def test_reclaimed_blank_outbox_cannot_ack_or_enter_provider(self):
        self.normal(["release", self.task, "--run-id", self.run])
        new = "worker-A02"
        self.start_run(new)
        out = self.alloc("new")["OUTBOX_ID"]
        self.conn.execute("UPDATE spawn_outbox SET attempt_id='' WHERE outbox_id=?", (out,))
        self.ack(out, False)
        self.assertEqual(self.box(out)["state"], "PENDING")
        if os.name == "nt":
            # Reproduce the exact historical malformed ACK on an isolated database.
            self.conn.execute("UPDATE spawn_outbox SET state='ACKED',acked_at=created_at WHERE outbox_id=?", (out,))
            with self.assertRaisesRegex(ValueError, "SLOT_CHANGED"):
                self.provider(new, "new", out)
            self.ack(out, False)

    def test_legacy_taskless_acked_replay_is_observational(self):
        self.conn.execute(
            "INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,host_actor_id,role,state,"
            "created_at,acked_at) VALUES('historical','','','released','guest','root_child','ACKED','old','old')")
        before = tuple(self.box("historical"))
        self.assertEqual(self.ack("historical")["SPAWN_ACK"], "ALREADY_ACKED")
        self.assertEqual(tuple(self.box("historical")), before)
        self.assertIsNone(self.conn.execute("SELECT 1 FROM agent_slots WHERE slot_id='released'").fetchone())

    def test_unclaimed_and_generic_never_mint_task_authority(self):
        self.normal(["spawn-alloc", "--holder", self.worker], False)
        self.normal(["release", self.task, "--run-id", self.run])
        self.alloc("unclaimed", good=False)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM spawn_outbox").fetchone()[0], 0)

    def test_ack_error_is_not_an_authority(self):
        """Contradictory historical ACKs stay non-authoritative on actual command replay."""
        import sqlite3
        from pathlib import Path
        from test_support import install_test_guard

        production_root = Path(__file__).resolve().parents[2]
        install_test_guard(production_root)
        with self.assertRaisesRegex(PermissionError, "PRODUCTION_SQLITE_TEST_IO_FORBIDDEN"):
            sqlite3.connect(str(production_root / ".coord/state.sqlite"))
        self.assertLess(
            self.conn.execute("PRAGMA page_count").fetchone()[0]
            * self.conn.execute("PRAGMA page_size").fetchone()[0],
            1024 ** 2,
        )
        out = self.alloc("contradictory-ack")["OUTBOX_ID"]
        first = self.normal([
            "spawn-ack", "--outbox-id", out, "--host-actor-id", self.worker,
            "--error", "historical-parameter-error",
        ])
        self.assertEqual(first["SPAWN_ACK"], "ACKED")
        self.assertEqual(self.box(out)["ack_error"], "historical-parameter-error")
        replay = self.ack(out, good=False)
        self.assertEqual(
            replay["SPAWN_ACK"],
            "STAGE_POLICY:STAGE_SPAWN_ATTEMPT_OR_SLOT_MISMATCH",
        )
        self.assertEqual(self.box(out)["state"], "ACKED")
        slot = self.conn.execute(
            "SELECT * FROM agent_slots WHERE slot_id=?", ("contradictory-ack",)
        ).fetchone()
        self.assertFalse(leases._slot_has_current_spawn(self.conn, slot))
        self.conn.execute("UPDATE spawn_outbox SET ack_error='' WHERE outbox_id=?", (out,))
        self.assertEqual(self.ack(out)["SPAWN_ACK"], "ALREADY_ACKED")
        self.assertLess(
            self.conn.execute("PRAGMA page_count").fetchone()[0]
            * self.conn.execute("PRAGMA page_size").fetchone()[0],
            1024 ** 2,
        )



import task_state
import leases
import projection_journal
import transactions
import core
import store
from test_task_status_persistence import state_owner_fixture, state_owner_row


def _spawn_attempt_fixture(root, conn):
    tid = 'TASK-SYNTH-SPAWN'
    ts = core.now_iso()
    task_state.insert_task_row(conn, state_owner_row(tid, 'RUNNING', owner_run_id='RUN-A', owner_role='CHILD_WORKER', heartbeat=ts))
    issued = leases.issue_worker_lease(conn, root, task_id=tid, run_id='RUN-A', worker_id='ACTOR-A')
    conn.execute('INSERT INTO agent_slots(slot_id,holder,parent_slot_id,role,task_id,state,claimed_at,heartbeat,note) VALUES(?,?,?,?,?,?,?,?,?)', ('SLOT-A', 'RUN-A', '', 'root_child', tid, 'HELD', ts, ts, ''))
    conn.execute('INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,host_actor_id,role,state,created_at) VALUES(?,?,?,?,?,?,?,?)', ('OUT-A', tid, issued['attempt_id'], 'SLOT-A', 'RUN-A', 'root_child', 'PENDING', ts))
    store.emit_event(conn, 'SLOT_CLAIM', task_id=tid, run_id='RUN-A', payload={'slot_id': 'SLOT-A', 'identity_bound': True, 'role': 'root_child'})
    task = task_state.get_task(conn, tid)
    lease = conn.execute('SELECT * FROM worker_leases WHERE lease_id=?', (issued['lease_id'],)).fetchone()
    slot = conn.execute('SELECT * FROM agent_slots WHERE slot_id=?', ('SLOT-A',)).fetchone()
    box = conn.execute('SELECT * FROM spawn_outbox WHERE outbox_id=?', ('OUT-A',)).fetchone()
    return (task, lease, slot, box)


class SpawnOwnerIdentityTests(unittest.TestCase):
    def test_spawn_changed_fence_refused(self):
        with state_owner_fixture() as (root, conn):
            task, lease, slot, box = _spawn_attempt_fixture(root, conn)
            conn.execute('INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)', (task['task_id'], 1, 'ATTEMPT-NEW'))
            assert leases._stage_spawn_lease(conn, task, 'RUN-A')[1] == 'STAGE_SPAWN_OWNER_OR_LEASE_MISMATCH'
            assert not leases._slot_has_current_spawn(conn, slot)
