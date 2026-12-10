"""Focused contract tests for the existing-CLI Main relay, not scientific acceptance."""
import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import main_relay as relay

class MainRelayTests(unittest.TestCase):
    def test_exact_one_unclaimed_card(self):
        card={"task_id":"T1","state":"READY","owner_run_id":""}
        op={"op":"CREATE_FOLLOWUP_TASK","record":card}
        self.assertEqual(relay.validate_ops([op],"T1"),card)
        for ops,task in (([],"T1"),([op,op],"T1"),([op],"T2"),
                        ([{"op":"UPDATE_TASK","record":card}],"T1")):
            with self.assertRaises(ValueError):
                relay.validate_ops(ops,task)

    def test_reject_claimed_successor(self):
        with self.assertRaisesRegex(ValueError,"UNCLAIMED_SUCCESSOR"):
            relay.validate_ops([{"op":"CREATE_FOLLOWUP_TASK",
              "record":{"task_id":"T","state":"CLAIMED","owner_run_id":"run"}}],"T")

    def test_transaction_restart_states_and_drift(self):
        ops=[{"op":"CREATE_FOLLOWUP_TASK","record":{"task_id":"T","state":"READY"}}]
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"transaction.json"
            self.assertEqual(relay.tx_status(p,"TX","T",ops),"ABSENT")
            for state in ("PREPARED","VALIDATED","COMMITTED"):
                p.write_text(json.dumps(dict(transaction_id="TX",task_id="T",
                          operations=ops,state=state)),encoding="utf8")
                self.assertEqual(relay.tx_status(p,"TX","T",ops),state)
            with self.assertRaisesRegex(ValueError,"OPERATIONS_DRIFT"):
                relay.tx_status(p,"TX","T",[])
            with self.assertRaisesRegex(ValueError,"IDENTITY_MISMATCH"):
                relay.tx_status(p,"TX","OTHER",ops)
            p.write_text(json.dumps(dict(transaction_id="TX",task_id="T",
                      operations=ops,state="APPLYING")),encoding="utf8")
            with self.assertRaisesRegex(ValueError,"EXACT_MAIN_RECOVERY"):
                relay.tx_status(p,"TX","T",ops)

    def test_path_containment(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp).resolve()
            self.assertEqual(relay.within(r,"work/card.json"),r/"work/card.json")
            with self.assertRaisesRegex(ValueError,"PATH_OUTSIDE_PROJECT"):
                relay.within(r,"../other.json")

    def test_brief_preserves_current_conflicts(self):
        source={"inactive_admission_builds":[{"i":i} for i in range(200)],
                "outstanding_builds":[{"build_id":"B","tokens":1}],
                "inflight_tasks":[{"task_id":"T","state":"RUNNING"}],
                "active_lease_audit":[{"lease_id":"L"}],
                "authority_conflicts":["conflict"],
                "resource_lock":{"present":True}}
        result=relay.brief_report(source)
        self.assertNotIn("inactive_admission_builds",result)
        self.assertEqual(result["inactive_historical_admission_count"],200)
        for key in ("outstanding_builds","inflight_tasks","active_lease_audit",
                    "authority_conflicts","resource_lock"):
            self.assertEqual(result[key],source[key])
        self.assertEqual(result["production_writes"],0)

    def test_brief_cannot_be_combined_with_writes(self):
        self.assertEqual(relay.main(["--brief","--task-id","T"]),2)
        self.assertEqual(relay.main([]),2)

    def test_done_event_requires_exact_original_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/".coord").mkdir()
            with closing(sqlite3.connect(root/".coord/state.sqlite")) as d, d:
                d.execute("create table events(event_id integer,event_type text,task_id text,run_id text)")
                d.execute("insert into events values (1,'TASK_DONE','T','R')")
            self.assertEqual(relay.done_event(root,"T","R"),(1,))
            self.assertIsNone(relay.done_event(root,"T","wrong"))
            self.assertIsNone(relay.done_event(root,"other","R"))

if __name__=="__main__":
    unittest.main()
