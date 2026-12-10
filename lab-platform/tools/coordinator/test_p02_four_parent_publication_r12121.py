"""Exercise the named SELF0 preflight without creating any production state."""
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import copy
import hashlib
import json
import sqlite3
import unittest
from unittest.mock import patch

import p02_four_parent_publication_r12121 as pub


class CurrentPublicationOwner(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.enterContext(patch.object(pub.authority, "load_policy", return_value={"EXECUTION_MODE": "THUNDER"}))
        self.db.executescript("""
            CREATE TABLE tasks(task_id,state,owner_run_id,owner_role,jsonl_raw);
            CREATE TABLE task_fencing(task_id,fencing_generation,current_attempt_id);
            CREATE TABLE worker_leases(lease_id,task_id,run_id,worker_id,issued_at,last_heartbeat,
                                      expires_at,fencing_generation,attempt_id,state,invalidated_at);
            CREATE TABLE agent_slots(slot_id,holder,role,task_id,state,claimed_at);
            CREATE TABLE spawn_outbox(outbox_id,slot_id,role,task_id,attempt_id,state,
                                      host_actor_id,created_at,acked_at,ack_error);
            CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts,event_type,task_id,run_id,agent,build_id,payload);
        """)
        moment = datetime.now(timezone.utc).replace(microsecond=0)
        self.at = lambda seconds: (moment + timedelta(seconds=seconds)).isoformat()
        self.task, self.run = pub.PUBLISH_TASK, "RUN-FIXTURE-01"
        self.actor, self.attempt = "real-child", "ATTEMPT-" + self.run
        self.admission = {"transaction_id": "TX-FIXTURE"}
        raw = json.dumps({"task_id": self.task, "owner_role": "CHILD_WORKER"})
        self.db.execute("INSERT INTO tasks VALUES (?,?,?,?,?)",
                        (self.task, "RUNNING", self.run, "CHILD_WORKER", raw))
        self.db.execute("INSERT INTO worker_leases VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("lease", self.task, self.run, self.actor, self.at(-12), self.at(-3), self.at(100), 0,
             self.attempt, "ACTIVE", ""))
        self.db.execute("INSERT INTO agent_slots VALUES (?,?,?,?,?,?)",
                        ("slot", self.actor, "root_child", self.task, "HELD", self.at(-8)))
        self.db.execute("INSERT INTO spawn_outbox VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("out", "slot", "root_child", self.task, self.attempt, "ACKED", self.actor,
             self.at(-7), self.at(-4), ""))
        self.event("CLAIM", self.at(-12), self.run, self.actor,
                   {"lane":"proof", "target":pub.TARGET, "owner_role":"CHILD_WORKER"})
        self.event("PROGRESS", self.at(-10), self.run, "", {"state":"RUNNING"})
        self.event("SLOT_CLAIM", self.at(-8), self.actor, "", {"slot_id":"slot", "role":"root_child",
                                                                "identity_bound":True})
        self.db.commit()

    def event(self, kind, at, run, actor, payload):
        self.db.execute("INSERT INTO events(ts,event_type,task_id,run_id,agent,build_id,payload) "
                        "VALUES (?,?,?,?,?,?,?)", (at,kind,self.task,run,actor,"",json.dumps(payload)))

    def live(self, run=None):
        return pub._live_slot(self.root, self.db, self.task, run or self.run, self.admission)

    def test_current_owner_and_exact_ack(self):
        result = self.live()
        self.assertEqual((result["slot_event"], result["outbox_id"], result["fencing_generation"],
                          result["lease_id"], result["attempt_id"]), (3, "out", 0, "lease", self.attempt))

    def test_wrong_owner_or_expired_lease(self):
        with self.assertRaisesRegex(ValueError, "CURRENT_OWNER_RUNNING_REQUIRED"):
            self.live("different-run")
        self.db.execute("UPDATE worker_leases SET expires_at=?", (self.at(-1),))
        with self.assertRaisesRegex(ValueError, "CURRENT_WORKER_LEASE_REQUIRED"):
            self.live()

    def test_wrong_fence(self):
        self.db.execute("INSERT INTO task_fencing VALUES (?,?,?)", (self.task, 1, "another-attempt"))
        with self.assertRaisesRegex(ValueError, "CURRENT_WORKER_LEASE_REQUIRED"):
            self.live()

    def test_foreign_future_and_duplicate_ack_and_later_release(self):
        for statement, values, reason in [
            ("UPDATE spawn_outbox SET host_actor_id=?", ("stranger",), "ACKNOWLEDGED_OWNER"),
            ("UPDATE spawn_outbox SET acked_at=?", (self.at(300),), "SLOT_WINDOW"),
            ("UPDATE spawn_outbox SET attempt_id=?", ("earlier-attempt",), "UNIQUE_ATTEMPT_OUTBOX"),
            ("INSERT INTO spawn_outbox SELECT * FROM spawn_outbox", (), "UNIQUE_ATTEMPT_OUTBOX"),
            ("UPDATE worker_leases SET issued_at=?", (self.at(-1),), "SLOT_LEASE_WINDOW"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.db.execute(statement, values)
                try:
                    self.live()
                finally:
                    self.db.rollback()
        self.event("SLOT_RELEASE", self.at(-2), self.actor, "", {"slot_id":"slot"})
        with self.assertRaisesRegex(ValueError, "CLOSED_SLOT_WINDOW"):
            self.live()


class SourceAndConsumers(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        dbpath = self.root / ".coord/state.sqlite"
        dbpath.parent.mkdir()
        self.db = sqlite3.connect(dbpath)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE events(event_type,task_id,run_id);
            CREATE TABLE tasks(task_id,target,build_class,jsonl_raw);
            CREATE TABLE builds(build_id,build_kind,validated_target,state,exit_code,tokens,class,
                                resource_class,command_origin,source_fingerprint,finished_at);
        """)

    def test_signed_card_source_scope_and_actual_hash(self):
        name = "source.md"
        path = self.root / name
        path.write_bytes(b"frozen source")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        card = {"owner_role":"CHILD_WORKER", "read_set":[name], "source_bindings":[{"path":name,"sha256":digest}]}
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)", (pub.SOURCE_TASK,pub.TARGET,"B1",json.dumps(card)))
        tx = {"record_sha256":pub.RECORD_SHA[pub.SOURCE_TASK]}
        stage = SimpleNamespace(stage=pub.stage_policy.STAGE_B)
        with patch.object(pub.stage_policy,"dispatch_allowed",return_value=True), \
             patch.object(pub.authority,"admission_reference",return_value=tx):
            self.assertEqual(pub._signed_card(self.root,self.db,pub.SOURCE_TASK,stage)[1], card)
            with self.assertRaisesRegex(ValueError, "SOURCE_DRIFT"):
                path.write_bytes(b"modified source")
                pub._signed_card(self.root,self.db,pub.SOURCE_TASK,stage)
            path.write_bytes(b"frozen source")
            self.db.execute("UPDATE tasks SET target='other.lean'")
            with self.assertRaisesRegex(ValueError, "SIGNED_LEAF_SCOPE"):
                pub._signed_card(self.root,self.db,pub.SOURCE_TASK,stage)

    def test_different_main_receipt_is_rejected(self):
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)", (pub.SOURCE_TASK,pub.TARGET,"B1","{}"))
        with patch.object(pub.stage_policy,"dispatch_allowed",return_value=True), \
             patch.object(pub.authority,"admission_reference",return_value={"record_sha256":"0"*64}):
            with self.assertRaisesRegex(ValueError,"ORIGINAL_ADMISSION_CHANGED"):
                pub._signed_card(self.root,self.db,pub.SOURCE_TASK,SimpleNamespace(stage=pub.stage_policy.STAGE_B))

    def test_parent_build_scope_digest_and_time_must_agree(self):
        rel = "FinitePGroups/FrontierR4/Toy.lean"
        module = rel[:-5].replace("/",".")
        digest = "a"*64
        ref = {"build":"build1", "source":{"path":rel, "sha256":digest}}
        self.db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("build1","LAKE_MODULE",module,
            "DONE",0,0,"B2","B2","MAIN_CANONICAL_BUILDER",digest,"2026-11-23T09:00:00Z"))
        self.db.commit()
        b1 = {"started_at":"2026-11-23T09:00:01Z"}
        self.assertEqual(pub._parent_subjects(self.db,[ref],b1)[0].parent_module,module)
        for col,value,reason in [("validated_target","different","PAID_PARENT_TARGET"),
                                 ("source_fingerprint","b"*64,"PAID_PARENT_IDENTITY"),
                                 ("finished_at","2026-11-23T10:00:00Z","PAID_PARENT_IDENTITY"),
                                 ("state","RUNNING","PAID_PARENT_IDENTITY")]:
            with self.subTest(column=col), self.assertRaisesRegex(ValueError,reason):
                self.db.execute("UPDATE builds SET "+col+"=?", (value,))
                try:
                    pub._parent_subjects(self.db,[ref],b1)
                finally:
                    self.db.rollback()

    def test_exact_request_only_and_accepted_ledger_only(self):
        with self.assertRaisesRegex(ValueError,"EXACT_PUBLICATION_TASK"):
            pub.inspect(self.root,self.db,"other","run")
        with self.assertRaisesRegex(ValueError,"WRONG_LEDGER"):
            pub.inspect(self.root.parent,self.db,pub.PUBLISH_TASK,"run")

    def test_v4_recipe_requires_full_verification_and_stable_owner(self):
        initial = {"source":{"sha256":pub.SOURCE}, "publication_admission":{"id":"publisher"},
                   "source_admission":{"id":"producer"}, "publisher":{"outbox_id":"ack"},
                   "parents":[{"name":"verified"}], "original_b1":{"build_id":"B1"},
                   "derived_setup":{"sha256":"bound"}, "original_b1_done":123}
        verified = {"schema":pub.parent.FOUR_SCHEMA,"b1":initial["original_b1"],"parents":initial["parents"],
                    "source_sha256":pub.SOURCE,"derived_setup":initial["derived_setup"]}
        with patch.object(pub,"_check_inputs",return_value=("spec",initial)) as quick, \
             patch.object(pub.scheduling,"heavy_verification",return_value=nullcontext(lambda:None)) as guard, \
             patch.object(pub.parent,"publication_read",return_value=nullcontext()), \
             patch.object(pub.parent,"trusted_inputs",return_value=verified) as full:
            self.assertFalse(pub.inspect(self.root,self.db,pub.PUBLISH_TASK,"run")["registration"])
            guard.assert_not_called()
            full.assert_not_called()
            recipe=pub.registration_recipe(self.root,self.db,pub.PUBLISH_TASK,"run")
            self.assertEqual(recipe["kind"],pub.REGISTRATION_KIND)
            full.assert_called_once_with(self.root,"spec")
            guard.assert_called_once()
            self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0],0)
            changed=copy.deepcopy(initial)
            changed["publisher"]["outbox_id"]="new-ack"
            quick.side_effect=[("spec",initial),("spec",changed)]
            with self.assertRaisesRegex(ValueError, "FULL_INPUTS_OR_OWNER_CHANGED"):
                pub.registration_recipe(self.root,self.db,pub.PUBLISH_TASK,"run")

    def test_late_registration_fails_before_heavy_work(self):
        self.db.execute("INSERT INTO events VALUES('BUILD_REQUEST',?,?)", (pub.PUBLISH_TASK,"run"))
        with patch.object(pub,"inspect") as inspect:
            with self.assertRaisesRegex(ValueError,"REGISTRATION_MUST_PRECEDE_REQUEST"):
                pub.registration_recipe(self.root,self.db,pub.PUBLISH_TASK,"run")
            inspect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
