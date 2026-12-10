"""Production entry-point tests against temporary Stage B ledgers only."""
import transaction_validation
import copy
import hashlib
import json
import unittest

import p02_formal_gate_r1212 as gate
import transactions
import test_p02_science_r128 as science_fixture


class FormalGateTests(unittest.TestCase):
    def setUp(self):
        self.fx = science_fixture.ScienceAdmissionTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.fx.add(self.fx.card(gate.ROLLOUT, lane="verification", cls="INTEGRATION"))
        self.fx.conn.execute("INSERT INTO events(ts,event_type,task_id,payload) VALUES(?,'CLAIM',?,'{}')",
                             ("2026-11-23T00:00:00Z", gate.ROLLOUT))
        self.tid = self.fx.tid
        self.run = "RUN-R1212-SOURCE"
        self.lean = "FinitePGroups/FrontierR4/Fixture.lean"
        self.fx.write(self.lean, "theorem fixture (a : Nat) : a = a := rfl\n")
        self.parent = "FinitePGroups/FrontierR4/FixtureParent.lean"
        self.consumer = "work/session/fixture/consumer.md"
        self.fx.write(self.parent, "theorem parent : True := trivial")
        self.fx.write(self.consumer, "Consumer proof requires the fixture.")
        self.fx.card_data["read_set"].extend([self.lean, self.parent, self.consumer])
        self.card = self.fx.card_data
        self.link = self.card["formal_link"] = {
            "schema": gate.SCHEMA, "asset_id": "S-FIXTURE", "original": self.ref(self.fx.ref),
            "lean": self.ref(self.lean), "parents": [self.ref(self.parent)],
            "consumer": self.ref(self.consumer), "formal_goal": "a = a", "minimal_act": "Compare variables"
        }

    def ref(self, name):
        data = (self.fx.root / name).read_bytes()
        return {"path": name, "sha256": hashlib.sha256(data).hexdigest(), "lines": [1,1]}

    def propose(self, card):
        return self.fx.command(["transaction", "--actor", "main", "create", "--transaction-id", self.fx.txid,
            "--task-id", self.fx.tid, "--expected-writes", json.dumps(["docs/dispatch/tasks.jsonl"]),
            "--operations", json.dumps(self.fx.tx(card)["operations"])])

    def start(self):
        self.fx.commit()
        self.fx.claim_child(self.tid, self.run)
        code, output = self.fx.command(["start", self.tid, "--actor", "main", "--run-id", self.run])
        self.assertEqual(code, 0, output)

    def record(self):
        report_path = self.fx.dir + "audit.md"
        review = {"kind": "SOURCE_COMPARISON", "original_quote": "Conditional finite p-group lemma",
                  "lean_quote": "theorem fixture (a : Nat)", "quantifiers": "The target binds a natural number.",
                  "hypotheses": "The finite p-group hypothesis is missing.", "conclusion": "Reflexivity alone is insufficient.",
                  "verdict": "GAP_REMAINS"}
        report = self.fx.write(report_path, "\n".join(review.values()))
        return {"schema": gate.RESULT, "task_id": self.tid, "run_id": self.run, "review": review,
                "artifact": {"path": report_path, "sha256": hashlib.sha256(report.read_bytes()).hexdigest()},
                "next_action": "Bind the original finite p-group."}

    def finish(self, record):
        self.fx.write(self.fx.dir + "result.json", record)
        return self.fx.command(["finish", self.tid, "--actor", "main", "--run-id", self.run])

    def test_actual_create_refuses_unlinked_and_partial_new_hand(self):
        for missing in (None, "parents", "consumer", "formal_goal", "minimal_act"):
            card = copy.deepcopy(self.card)
            if missing:
                del card["formal_link"][missing]
            else:
                del card["formal_link"]
            rc, output = self.propose(card)
            self.assertNotEqual(rc, 0, output)
            self.assertIn("R1212_NEW_HAND_FORMAL_CONTRACT_REQUIRED", output)
            self.assertIsNone(self.fx.row(self.tid))

    def test_pinned_origin_and_scope_and_nonempty_interval(self):
        for change, reason in (({"sha256": "0"*64}, "SHA_MISMATCH"), ({"lines":[1,2]}, "ANCHOR_LINES"),
                               ({"path":"config/coordinator.toml"}, "OUT_OF_SCOPE")):
            card = copy.deepcopy(self.card)
            card["formal_link"]["original"].update(change)
            rc, output = self.propose(card)
            self.assertNotEqual(rc, 0, output)
            self.assertIn(reason, output)

    def test_source_comparison_keeps_debt_and_preserves_actual_scope(self):
        self.start()
        rc, output = self.finish(self.record())
        self.assertEqual(rc, 0, output)
        payload = json.loads(self.fx.conn.execute(
            "SELECT payload FROM events WHERE task_id=? AND event_type='TASK_DONE'", (self.tid,)).fetchone()[0])
        result = payload["pcr_formal_link"]
        self.assertFalse(result["certifies_lean"])
        self.assertEqual(result["formal_status"], "FORMAL_UNPAID")
        self.assertEqual(result["verdict"], "GAP_REMAINS")
        self.assertTrue(result["owner"]["attempt_id"])

    def test_actual_finish_rejects_forged_evidence_drift_and_stale_lease(self):
        self.start()
        record = self.record()
        bad = copy.deepcopy(record)
        bad["build_id"] = "FAKE"
        bad["axioms"] = []
        self.assertIn("RESULT_FIELDS", self.finish(bad)[1])
        bad = copy.deepcopy(record)
        bad["review"]["lean_quote"] = "theorem invented"
        self.assertIn("QUOTE_NOT_BOUND", self.finish(bad)[1])
        bad = copy.deepcopy(record)
        bad["artifact"]["sha256"] = "0"*64
        self.assertIn("REPORT_SHA", self.finish(bad)[1])
        self.fx.write(self.lean, "theorem drift : True := trivial")
        self.assertIn("ANCHOR_SHA_MISMATCH", self.finish(record)[1])
        self.fx.conn.execute("UPDATE worker_leases SET expires_at='2001-01-01T00:00:00Z' WHERE task_id=?", (self.tid,))
        self.assertIn("CURRENT_WORKER_LEASE_REQUIRED", self.finish(record)[1])
        self.assertEqual(self.fx.row(self.tid)["state"], "RUNNING")

    def test_status_transaction_cannot_substitute_for_new_finish(self):
        self.start()
        operation = {"op":"TASK_STATUS_UPDATE", "task_id":self.tid, "expected_state":"RUNNING", "new_state":"DONE"}
        transaction = {"task_id": self.tid, "expected_writes":["docs/dispatch/tasks.jsonl"],
                       "operations":[operation], "preconditions":[], "postconditions":[]}
        errors, _ = transaction_validation.transaction_validate_record(self.fx.root, self.fx.conn, transaction)
        self.assertIn("R1212_USE_EVIDENCE_CHECKED_FINISH", errors)
        with self.assertRaisesRegex(ValueError, "USE_EVIDENCE_CHECKED_FINISH"):
            transactions.apply_transaction_operations(self.fx.conn, self.fx.root, transaction)
        self.assertEqual(self.fx.row(self.tid)["state"], "RUNNING")

    def test_claim_revalidates_sources_after_transaction(self):
        self.fx.commit()
        self.fx.write(self.lean, "theorem changed : True := trivial")
        rc, output = self.fx.command(["claim", "--actor", "main", "--task", self.tid])
        self.assertNotEqual(rc, 0, output)
        self.assertIn("R1212_ANCHOR_SHA_MISMATCH", output)
        self.assertEqual(self.fx.row(self.tid)["state"], "READY")

    def test_self_consumer_circular_parent_and_duplicate_parent_refused(self):
        for name, value, reason in (("consumer", self.link["lean"], "SELF_CONSUMER"),
                                    ("parents", [self.link["lean"]], "SELF_PARENT"),
                                    ("parents", self.link["parents"]*2, "DUPLICATE")):
            card = copy.deepcopy(self.card)
            card["formal_link"][name] = value
            rc, output = self.propose(card)
            self.assertNotEqual(rc, 0, output)
            self.assertIn(reason, output)

    def test_prior_debt_blocks_unrelated_hand_and_duplicates_without_a_ready_leaf(self):
        self.start()
        rc, output = self.finish(self.record())
        self.assertEqual(rc, 0, output)
        event = self.fx.conn.execute("SELECT event_id FROM events WHERE task_id=? AND event_type='TASK_DONE'",
                                     (self.tid,)).fetchone()[0]
        # New cards with different IDs still consume the signed task and evidence.
        card = copy.deepcopy(self.card)
        card["task_id"] += "-NEXT"
        self.assertIn("DUPLICATE_FORMAL_ACT", gate.admission_error(self.fx.root, self.fx.conn, card))
        path = "work/session/fixture/unrelated.md"
        self.fx.write(path, "Different proposition.")
        card["read_set"].append(path)
        card["formal_link"]["original"] = self.ref(path)
        self.assertIn("ADDRESS_UNPAID_EVENT", gate.admission_error(self.fx.root, self.fx.conn, card))
        card["formal_link"]["original"] = self.link["consumer"]
        card["formal_link"]["consumer"] = self.ref(path)
        card["resolves_formal_event"] = event
        self.assertEqual(gate.admission_error(self.fx.root, self.fx.conn, card), "")
        card["resolves_formal_event"] = event+1000
        self.assertIn("UNPAID_EVENT_REQUIRED", gate.admission_error(self.fx.root, self.fx.conn, card))
        card["resolves_formal_event"] = event
        self.fx.write(self.fx.dir+"result.json", "replaced")
        self.assertIn("UNPAID_EVIDENCE_DRIFT", gate.admission_error(self.fx.root, self.fx.conn, card))

    def test_explicit_older_unpaid_event_is_available_alongside_latest(self):
        self.start()
        rc, output = self.finish(self.record())
        self.assertEqual(rc, 0, output)
        first_event = self.fx.conn.execute("SELECT max(event_id) FROM events WHERE event_type='TASK_DONE'").fetchone()[0]
        first = copy.deepcopy(self.card)
        new_original = self.consumer
        next_consumer = "work/session/fixture/second-consumer.md"
        self.fx.write(next_consumer, "Third proof uses the second statement.")
        fx = self.fx
        fx.tid = self.tid = self.tid.replace("ADMISSION", "CONSUMER")
        fx.txid = fx.txid.replace("ADMISSION", "CONSUMER")
        fx.dir = "work/session/R12-20261119/r128-consumer/"
        self.run += "-SECOND"
        fx.card_data = copy.deepcopy(first)
        fx.card_data.update(task_id=self.tid, route_key=self.tid, novelty_key=self.tid,
            write_set=[fx.dir, "work/resume/"+self.tid+".md"], expected_artifact=fx.dir+"result.json")
        fx.card_data["read_set"].append(next_consumer)
        fx.card_data["formal_link"].update(original=self.ref(new_original), consumer=self.ref(next_consumer),
                                          formal_goal="Use the prior comparison", asset_id="S-CONSUMER")
        self.start()
        record = self.record()
        record["review"]["original_quote"] = "Consumer proof requires"
        report = fx.write(fx.dir+"audit.md", "\n".join(record["review"].values()))
        record["artifact"]["sha256"] = hashlib.sha256(report.read_bytes()).hexdigest()
        self.assertEqual(self.finish(record)[0], 0)
        first["formal_link"]["minimal_act"] = "Check the first goal's implicit binder."
        self.assertIn("ADDRESS_UNPAID_EVENT", gate.admission_error(fx.root, fx.conn, first))
        first["resolves_formal_event"] = first_event
        self.assertEqual(gate.admission_error(fx.root, fx.conn, first), "")

    def test_live_lean_leaf_has_priority_for_plan_and_explicit_claim(self):
        original = self.fx.card_data
        fx = self.fx
        fx.card_data = copy.deepcopy(original)
        del fx.card_data["formal_link"]
        fx.tid = self.tid.replace("RESEARCH-ADMISSION", "LEAN-LEAF-FIXTURE")
        fx.txid = fx.txid.replace("RESEARCH-ADMISSION", "LEAN-LEAF-FIXTURE")
        directory = "work/session/R12-20261119/r128-fixture/"
        fx.card_data.update(task_id=fx.tid, target=self.lean, build_class="B1", owner_role="CHILD_WORKER",
            expected_artifact=directory+"result.json", route_key=fx.tid, novelty_key=fx.tid,
            write_set=[directory, "work/resume/"+fx.tid+".md", self.lean, self.lean[:-5]+".proof.md"])
        fx.commit()
        leaf = fx.tid
        fx.tid, fx.txid, fx.card_data = self.tid, "TX-R122-P02-R128-RESEARCH-ADMISSION-01", original
        fx.commit()
        self.assertIn("SELECTED_FRONTIER="+leaf, fx.command(["plan"])[1])
        rc, output = fx.command(["claim", "--actor", "main", "--task", self.tid])
        self.assertNotEqual(rc, 0, output)
        self.assertIn("R1212_ACTIONABLE_FORMAL_LEAF:"+leaf, output)
        fx.conn.execute("UPDATE tasks SET state='BLOCKED' WHERE task_id=?", (leaf,))
        self.assertIn("SELECTED_FRONTIER="+self.tid, fx.command(["plan"])[1])
