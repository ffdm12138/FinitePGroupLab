"""Synthetic identities/files only: none are native or mathematical evidence.

One tiny in-memory database, local transaction fixtures, and the existing private
source/artifact fixture exercise adversarial joins without cloning any database.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import certification_negative_inputs as negative
import certification_stale_olean as stale
import certification_task_contract as contracts
import negative_review_acceptance as review
from task_admission_identity import _applying_record_hash, canonical_admission_transaction_id
import test_certification_stale_olean as stale_fixtures
from test_support import synthetic_database


def at(second):
    return "2000-01-01T00:00:" + str(second).zfill(2) + "+00:00"


class NegativeReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fixed-negative-review-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.conn = self.enterContext(synthetic_database())
        self.conn.isolation_level = None
        self.conn.executescript("""
            CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts,event_type,task_id,run_id,agent,object_id,payload,build_id);
            CREATE TABLE meta(key PRIMARY KEY,value);
            CREATE TABLE tasks(task_id PRIMARY KEY,state,owner_run_id,owner_role,jsonl_raw,target,lane,task_class,build_class,write_set);
            CREATE TABLE worker_leases(lease_id PRIMARY KEY,task_id,run_id,worker_id,issued_at,attempt_id,fencing_generation,state,expires_at);
            CREATE TABLE task_fencing(task_id PRIMARY KEY,fencing_generation,current_attempt_id);
            CREATE TABLE spawn_outbox(outbox_id PRIMARY KEY,task_id,attempt_id,slot_id,host_actor_id,state,created_at,acked_at,ack_error);
            CREATE TABLE agent_slots(slot_id PRIMARY KEY,task_id,holder);
        """)
        self.task_id = "TASK-FRONTIER-20261128-R122-P02-R140-REVIEW-UNIT"
        self.own = "work/session/R14-20261128/review-unit/"
        self.author = {"actor_id": "MAIN", "task_id": "synthetic-author-task", "run_id": "synthetic-author-run",
                       "owner_role": "MAIN_CONTROL_PLANE"}
        self.reviewer = {"actor_id": "fixture-reviewer", "task_id": self.task_id, "run_id": "fixture-run",
            "owner_role": "CHILD_WORKER", "claim_event_id": 2, "worker_id": "fixture-worker",
            "lease_id": "fixture-lease", "outbox_id": "fixture-outbox"}
        source = self.document("work/fixture/source.lean", negative.FIXTURES.encode())
        stale_ref = self.document("work/fixture/stale.json", {"fixture_only": True})
        self.subject = {"source": source, "preparation": stale_ref, "build_id": "B-unexecuted-fixture",
            "case_bindings": {name: {"type_digest": hashlib.sha256(name.encode()).hexdigest()} for name in negative.CASE_ORDER},
            "stale": {"receipt": stale_ref, "scope": "synthetic-unexecuted-join"},
            "engineering_unpaid": [{"reason": "HISTORICAL_PRODUCER_RESOURCE_RECEIPT_OVERSIZE", "status": "UNPAID"}]}
        self.contract = {"schema": review.CONTRACT_SCHEMA, "task_id": self.task_id, "prepared_at": at(0),
            "subject": self.subject, "required_reads": [source, stale_ref], "authors": [self.author],
            "main_actor_references": [self.author], "authorship_basis": "Synthetic fixture authors only; no real authorship assertion.",
            "mathematical_acceptance": False}
        self.contract_ref = self.document(self.own + "contract.json", self.contract)
        refs = [self.contract_ref, source, stale_ref]
        self.card = {"task_id": self.task_id, "state": "READY", "target": self.own + "contract.json",
            "lane": "verification", "task_class": "INTEGRATION", "build_class": "NONE", "owner_role": "CHILD_WORKER",
            "authorization_ref": contracts.PLAN, "value_ref": contracts.PLAN,
            "route_key": "R140_CERTIFICATION:REQ-FPG-064:REVIEW:UNIT", "promotion_candidate": "NO",
            "requires_proof_route": False, "independent_verification": True,
            "requirement_ids": ["REQ-FPG-063", "REQ-FPG-064", "REQ-FPG-066"], "literature_route_ids": [],
            "expected_artifact": self.own + "result.json", "write_set": [self.own, "work/resume/" + self.task_id + ".md",
                "work/handoffs/" + self.task_id + ".json"],
            "read_set": [contracts.ENTRY, contracts.PLAN, contracts.REQUIREMENTS, contracts.MINIMAL_CONTRACT, *[r["path"] for r in refs]],
            "source_bindings": [{"path": r["path"], "sha256": r["sha256"]} for r in refs],
            "negative_review_inputs": {"schema": "FIXED_NEGATIVE_REVIEW_TASK_V1", "contract": self.contract_ref}}
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?)", (self.task_id, "RUNNING", "fixture-run",
            "CHILD_WORKER", json.dumps(self.card), self.card["target"], "verification", "INTEGRATION", "NONE", json.dumps(self.card["write_set"])))
        self.conn.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?,?,?)",
            ("fixture-lease", self.task_id, "fixture-run", "fixture-worker", at(1), "fixture-attempt", 1, "ACTIVE", "2099-01-01T00:00:00+00:00"))
        self.conn.execute("INSERT INTO task_fencing VALUES(?,?,?)", (self.task_id, 1, "fixture-attempt"))
        self.conn.execute("INSERT INTO spawn_outbox VALUES(?,?,?,?,?,?,?,?,?)",
            ("fixture-outbox", self.task_id, "fixture-attempt", "fixture-slot", "fixture-reviewer", "ACKED", at(2), at(3), ""))
        self.conn.execute("INSERT INTO agent_slots VALUES(?,?,?)", ("fixture-slot", self.task_id, "fixture-worker"))
        self.event(1, at(1), "PROGRESS", "main", review.PREPARATION_KIND,
            {"kind": review.PREPARATION_KIND, "contract": self.contract_ref,
             "subject_sha256": review.digest(self.subject), "mathematical_acceptance": False})
        self.event(2, at(2), "CLAIM", "fixture-worker", "", {"owner_role": "CHILD_WORKER"})
        self.transaction(canonical_admission_transaction_id(self.task_id),
                         [{"op": "CREATE_FOLLOWUP_TASK", "record": self.card}])
        argument = "Synthetic consumer fixture: exact evidence is bound and the specified negative must be rejected."
        excerpts = {"SORRY": "theorem bySorry : False := by sorry", "CUSTOM_AXIOM": "axiom fixtureAxiom : False",
            "EXTRA_PREMISE": "theorem premiseDrift (impossible : False) : False := impossible",
            "EXACT_ORDER": "theorem exactOrderDrift : power ident 2 = ident := rfl"}
        self.report = {"schema": review.REVIEW_SCHEMA, "contract": self.contract_ref, "reviewer": self.reviewer,
            "disclosure": {"shared_host": True, "blindness": "DISCLOSED_NONBLIND", "host_enforced_access": "NOT_ASSERTED",
                "authored_mathematical_fixture": False, "authored_frozen_statement": False,
                "authored_engineering_consumer_changes": True, "prior_exposure": ["Prior synthetic note was visible."],
                "transcript_exposure": "Synthetic shared context; no blindness or real review is asserted."},
            "started_at": at(4), "completed_at": at(6),
            "reads": [{"sequence": i, "at": at(5), "reference": r, "mode": "FULL_TEXT",
                "human_scope": "Synthetic small test file, read in full inside the fixture only.", "returned_complete": True}
                for i, r in enumerate(refs, 1)],
            "cases": {name: {"binding": self.subject["case_bindings"][name], "verdict": "REJECT", "argument": argument,
                             "source_excerpts": [excerpts[name]]} for name in negative.CASE_ORDER},
            "open_obligations": [], "mathematical_acceptance": False}
        self.report["cases"]["STALE_OLEAN"] = {"binding": self.subject["stale"], "verdict": "REJECT", "argument": argument}
        self.report_ref = self.document(self.own + "review.json", self.report)
        handoff = {"task_id": self.task_id, "worker_id": "fixture-worker", "attempt_id": "fixture-attempt",
            "result_status": "PASS", "proof_kind": "INFRASTRUCTURE", "blockers": [], "started_at": at(4), "finished_at": at(7),
            "lean": {"declarations": [], "build_requests": [], "build_results": []},
            "files_changed": [self.report_ref["path"]], "suggested_followups": [],
            "source_impact": "Synthetic only", "literature_impact": "None", "novelty_impact": "None",
            "notes": "This is a synthetic fixture, not real independent review.",
            "findings": ["FIXED_NEGATIVE_REVIEW_REF:" + inputs.canonical(self.report_ref).decode().strip()]}
        handoff_ref = self.document("work/handoffs/" + self.task_id + ".json", handoff)
        self.submission = {"schema_version": "HANDOFF_SUBMISSION_V2", "task_id": self.task_id, "run_id": "fixture-run",
            "worker_id": "fixture-worker", "lease_id": "fixture-lease", "attempt_id": "fixture-attempt",
            "fencing_generation": 1, "status": "SUBMITTED", "main_apply_required": True,
            "handoff": handoff_ref["path"], "handoff_sha256": handoff_ref["sha256"],
            "submission_id": handoff_ref["sha256"][:16], "submitted_at": at(8)}
        submission_ref = self.document("work/receipts/HANDOFF-fixture.submit.json", self.submission)
        self.transaction("TX-fixture-review-handoff", [], handoff=handoff_ref)
        self.main = {"schema": review.MAIN_SCHEMA, "contract": self.contract_ref, "review": self.report_ref,
            "reviewed_at": at(10), "decision": "ACCEPT_FOUR_CLASS_REJECTION_ONLY",
            "assessments": {name: argument for name in self.report["cases"]},
            "read_references": [*refs, self.report_ref], "open_obligations": [], "mathematical_acceptance": False,
            "handoff_transaction_id": "TX-fixture-review-handoff", "handoff_submission": submission_ref}
        self.main_ref = self.document(self.own + "main-review.json", self.main)

    def document(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def event(self, eid, timestamp, kind, agent, object_id, payload):
        self.conn.execute("INSERT INTO events(event_id,ts,event_type,task_id,run_id,agent,object_id,payload) VALUES(?,?,?,?,?,?,?,?)",
            (eid, timestamp, kind, self.task_id, "fixture-run", agent, object_id, json.dumps(payload)))

    def transaction(self, txid, operations, handoff=None, *, generation=1, attempt_id="fixture-attempt"):
        value = {"transaction_id": txid, "actor": "main", "task_id": self.task_id, "state": "APPLYING",
            "operations": operations, "files_changed": [], "operations_applied": [], "expected_writes": [],
            "attempt_id": attempt_id, "fencing_generation": generation,
            "handoff": handoff["path"] if handoff else "", "handoff_sha256": handoff["sha256"] if handoff else ""}
        value["journal_sha256"] = hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        value["record_sha256"] = _applying_record_hash(value)
        receipt = "work/receipts/" + txid + ".receipt.json"
        self.document(receipt, {"transaction_id": txid, "state": "COMMITTED", "record_sha256": value["record_sha256"],
                               "applied_at": at(9), "handoff_sha256": value["handoff_sha256"]})
        self.document("work/transactions/" + txid + ".json", {**value, "state": "COMMITTED", "receipt": receipt, "applied_at": at(9)})

    def check(self, report=None, main=None, subject=None):
        report_ref = self.report_ref if report is None else self.document(self.own + "review.json", report)
        main_ref = self.main_ref if main is None else self.document(self.own + "main-review.json", main)
        return review.validate(self.root, self.conn, contract_ref=self.contract_ref,
            subject=self.subject if subject is None else subject, review_ref=report_ref, main_ref=main_ref)

    def test_full_fresh_join_pays_only_rejection_classes_and_preserves_engineering_debt(self):
        from handoff_validate import validate_handoff_record
        checked, _sha, errors = validate_handoff_record(self.root, self.conn, self.task_id,
            "work/handoffs/" + self.task_id + ".json", lease_id="fixture-lease")
        self.assertEqual(errors, [])
        self.assertFalse(checked["can_advance_theorem"])
        result = self.check()
        self.assertTrue(result["all_four_classes_paid"])
        self.assertEqual(len(result["classes"]), 4)
        self.assertEqual(result["classes"]["SEMANTIC_OR_EXACT_ORDER_DRIFT"], ["EXTRA_PREMISE", "EXACT_ORDER"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertFalse(result["asset_settlement_allowed"])
        self.assertFalse(result["p1_fully_closed"])
        self.assertEqual(result["engineering_unpaid"], self.subject["engineering_unpaid"])
        # Explicit unexecuted native seam, as in the existing negative tests:
        # exercise the real receipt writer + SQLite Main event + replay boundary.
        import certification_negative as service
        source = self.root / "tools/coordinator/certification_negative.py"
        source.parent.mkdir(parents=True)
        source.write_bytes(Path(service.__file__).read_bytes())
        with patch.object(service, "_negative_review_subject", return_value=(self.subject, self.contract["required_reads"])), \
             patch.object(service, "__file__", str(source)):
            accepted = service.settle_negative_review(self.root, self.conn, contract_path=self.contract_ref["path"],
                review_path=self.report_ref["path"], main_path=self.main_ref["path"])
            repeated = service.settle_negative_review(self.root, self.conn, contract_path=self.contract_ref["path"],
                review_path=self.report_ref["path"], main_path=self.main_ref["path"])
        self.assertEqual(accepted["event_id"], repeated["event_id"])
        self.assertTrue(repeated["replayed"])
        official = self.conn.execute("SELECT * FROM events WHERE event_id=?", (accepted["event_id"],)).fetchone()
        self.assertEqual((official["agent"], official["object_id"]), ("main", review.ACCEPTANCE_KIND))
        self.assertLess(accepted["receipt"]["bytes"], 30000)
        self.assertFalse(accepted["mathematical_acceptance"])

    def test_arbitrary_paid_flags_or_rebound_subject_cannot_replace_current_evidence(self):
        for change in ({"all_four_classes_paid": True}, {"source": {**self.subject["source"], "sha256": "0" * 64}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "CURRENT_AUTHENTIC_SUBJECT_MISMATCH"):
                self.check(subject={**self.subject, **change})

    def test_preparation_requires_actual_main_before_the_new_claim(self):
        for field, value in (("agent", "worker"), ("ts", at(5)), ("event_type", "TASK_DONE")):
            old = self.conn.execute("SELECT " + field + " FROM events WHERE event_id=1").fetchone()[0]
            self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=1", (value,))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "REAL_PREPARATION_BEFORE_NEW_CLAIM|REVIEW_RUN_DONE_CONTRADICTION"):
                self.check()
            self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=1", (old,))

    def test_actual_actor_ack_attempt_and_role_are_required(self):
        for field, value in (("host_actor_id", "invented-alias"), ("attempt_id", "other-attempt"), ("state", "PENDING")):
            old = self.conn.execute("SELECT " + field + " FROM spawn_outbox").fetchone()[0]
            self.conn.execute("UPDATE spawn_outbox SET " + field + "=?", (value,))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "REVIEW_IDENTITY_OR_SCOPE_MISMATCH"):
                self.check()
            self.conn.execute("UPDATE spawn_outbox SET " + field + "=?", (old,))
        changed = copy.deepcopy(self.report)
        changed["disclosure"]["authored_mathematical_fixture"] = True
        with self.assertRaisesRegex(ValueError, "REAL_DISCLOSED_INDEPENDENCE"):
            self.check(report=changed)

    def test_old_or_closed_window_cannot_receive_new_read_actions(self):
        changed = copy.deepcopy(self.report)
        changed["started_at"] = at(0)
        with self.assertRaisesRegex(ValueError, "ACTUAL_NEW_REVIEW_WINDOW"):
            self.check(report=changed)
        self.document(self.own + "review.json", self.report)
        self.event(3, at(5), "TASK_DONE", "main", "", {})
        self.conn.execute("UPDATE tasks SET state='DONE',owner_run_id=''")
        with self.assertRaisesRegex(ValueError, "ACTUAL_NEW_REVIEW_WINDOW"):
            self.check()

    def test_missing_partial_and_out_of_window_reads_do_not_pay_coverage(self):
        for key, value in (("mode", "PARTIAL_OR_TRUNCATED"), ("returned_complete", False), ("at", at(3))):
            changed = copy.deepcopy(self.report)
            changed["reads"][1][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "REQUIRED_EVIDENCE_NOT_ACTUALLY_READ|READ_OUTSIDE_REAL_WINDOW"):
                self.check(report=changed)

    def test_semantic_binding_cannot_be_replaced_by_names_or_changed_expressions(self):
        for name in ("EXTRA_PREMISE", "EXACT_ORDER"):
            changed = copy.deepcopy(self.report)
            changed["cases"][name]["binding"] = {"actual_fqn": negative.CASES[name]["actual"]}
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, "ACTUAL_CASE_BINDING"):
                self.check(report=changed)
        changed = copy.deepcopy(self.report)
        changed["cases"]["EXACT_ORDER"]["source_excerpts"] = ["an unbound replacement definition"]
        with self.assertRaisesRegex(ValueError, "CASE_SOURCE_EXCERPTS_NOT_BOUND"):
            self.check(report=changed)

    def test_hash_mismatch_cannot_substitute_for_the_real_stale_class(self):
        changed = copy.deepcopy(self.report)
        changed["cases"]["HASH_MISMATCH"] = changed["cases"].pop("STALE_OLEAN")
        with self.assertRaisesRegex(ValueError, "ALL_NEGATIVE_CASES_REQUIRED"):
            self.check(report=changed)

    def test_main_must_review_every_case_and_exact_report_and_remain_nonmathematical(self):
        variants = []
        for key, value in (("mathematical_acceptance", True), ("open_obligations", ["unresolved"]),
                           ("read_references", []), ("review", self.contract_ref)):
            variants.append({**self.main, key: value})
        variants.append({**self.main, "assessments": {}})
        for changed in variants:
            with self.subTest(change=changed), self.assertRaises(ValueError):
                self.check(main=changed)

    def test_main_commit_and_worker_handoff_hash_are_both_mandatory(self):
        path = self.root / "work/transactions/TX-fixture-review-handoff.json"
        original = path.read_bytes()
        for field, value in (("actor", "worker"), ("record_sha256", "0" * 64)):
            changed = json.loads(original)
            changed[field] = value
            path.write_bytes(inputs.canonical(changed))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ADMISSION_"):
                self.check()
        path.write_bytes(original)
        (self.root / ("work/handoffs/" + self.task_id + ".json")).write_bytes(b"changed after Main committed")
        with self.assertRaisesRegex(ValueError, "HANDOFF_BYTES_CHANGED"):
            self.check()

    def test_admitted_card_and_owner_cannot_change_after_the_real_main_commit(self):
        changed = {**self.card, "deliverable": "uncommitted expansion"}
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(changed),))
        with self.assertRaisesRegex(ValueError, "COMMITTED_REVIEW_CARD_CHANGED"):
            self.check()
        self.conn.execute("UPDATE tasks SET jsonl_raw=?,owner_role='MAIN_INLINE'", (json.dumps(self.card),))
        with self.assertRaisesRegex(ValueError, "REAL_CHILD_REVIEW_TASK"):
            self.check()

    def test_review_none_contract_cannot_launch_any_native_kind_or_gain_an_asset_subject(self):
        self.assertEqual(contracts.parse_task(self.card)["kind"], "REVIEW")
        for kind in ("LEAN_FILE", "LAKE_MODULE", "NO_NATIVE_BUILD", "NONE"):
            self.assertFalse(contracts.build_scope(self.card, self.card["target"], kind))
            self.assertFalse(contracts.build_scope(self.card, "", kind))
        for changed in ({**self.card, "build_class": "B1"}, {**self.card, "independent_verification": False},
                        {**self.card, "certification_subject": {}}):
            with self.assertRaises(ValueError):
                contracts.parse_task(changed)

    def test_generic_main_event_cannot_forge_preparation_or_acceptance(self):
        import tasks
        for kind in (review.PREPARATION_KIND, review.ACCEPTANCE_KIND):
            for payload, object_id in (({"kind": kind}, ""), ({}, kind)):
                args = SimpleNamespace(event_type="PROGRESS", actor="main", _control_plane="main",
                    payload=json.dumps(payload), object_id=object_id)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertNotEqual(tasks.cmd_event(args), 0)


class TransactionEpochTests(unittest.TestCase):
    def fixture(self):
        from leases import current_fence
        case = NegativeReviewTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.conn.execute("DELETE FROM task_fencing")
        case.conn.execute("UPDATE worker_leases SET fencing_generation=0")
        generation, attempt = current_fence(case.conn, case.task_id)
        self.assertEqual((generation, attempt), (0, ""))
        case.submission["fencing_generation"] = generation
        case.main["handoff_submission"] = case.document("work/receipts/HANDOFF-fixture.submit.json", case.submission)
        case.main_ref = case.document(case.own + "main-review.json", case.main)
        handoff = inputs.root_reference(case.root, case.root / case.submission["handoff"])
        case.transaction("TX-fixture-review-handoff", [], handoff=handoff,
                         generation=generation, attempt_id=attempt)
        return case, handoff

    def test_real_unfenced_task_epoch_binds_nonempty_worker_attempt_through_committed_bytes(self):
        from handoff_validate import validate_handoff_record
        case, _ = self.fixture()
        checked, digest, errors = validate_handoff_record(case.root, case.conn, case.task_id,
            case.submission["handoff"], lease_id="fixture-lease")
        self.assertEqual(errors, [])
        self.assertEqual(checked["attempt_id"], "fixture-attempt")
        self.assertEqual(digest, case.submission["handoff_sha256"])
        result = case.check()
        self.assertTrue(result["all_four_classes_paid"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertFalse(result["p1_fully_closed"])

    def test_zero_epoch_rejects_wrong_nonempty_attempt_and_invalid_generations(self):
        for generation, attempt in ((0, "another-attempt"), (1, ""), (True, ""), (None, ""), ("0", "")):
            with self.subTest(generation=generation, attempt=attempt):
                case, handoff = self.fixture()
                case.transaction("TX-fixture-review-handoff", [], handoff=handoff,
                                 generation=generation, attempt_id=attempt)
                with self.assertRaisesRegex(ValueError, "MAIN_HANDOFF_COMMIT_BINDING"):
                    case.check()

    def test_nonzero_epoch_never_accepts_empty_transaction_attempt(self):
        case = NegativeReviewTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        handoff = inputs.root_reference(case.root, case.root / case.submission["handoff"])
        case.transaction("TX-fixture-review-handoff", [], handoff=handoff, generation=1, attempt_id="")
        with self.assertRaisesRegex(ValueError, "MAIN_HANDOFF_COMMIT_BINDING"):
            case.check()

    def test_zero_epoch_keeps_submission_attempt_lease_and_handoff_bytes_mandatory(self):
        for change in ("submission_attempt", "submission_lease", "handoff_attempt"):
            with self.subTest(change=change):
                case, _ = self.fixture()
                if change == "handoff_attempt":
                    handoff = review.bound_json(case.root, inputs.root_reference(case.root,
                        case.root / case.submission["handoff"]))
                    handoff["attempt_id"] = "another-attempt"
                    case.document(case.submission["handoff"], handoff)
                    expected = "HANDOFF_BYTES_CHANGED"
                else:
                    field = "attempt_id" if change == "submission_attempt" else "lease_id"
                    case.submission[field] = "another-identity"
                    case.main["handoff_submission"] = case.document("work/receipts/HANDOFF-fixture.submit.json", case.submission)
                    case.main_ref = case.document(case.own + "main-review.json", case.main)
                    expected = "ACTUAL_HANDOFF_SUBMISSION_BINDING"
                with self.assertRaisesRegex(ValueError, expected):
                    case.check()


class PreparationTimePrecisionTests(unittest.TestCase):
    def fixture(self, prepared_at, event_at):
        original_at = at
        case = NegativeReviewTests()
        self.addCleanup(case.doCleanups)
        with patch(__name__ + ".at", side_effect=lambda second:
                   prepared_at if second == 0 else original_at(second)):
            case.setUp()
        case.conn.execute("UPDATE events SET ts=? WHERE event_id=1", (event_at,))
        return case

    def test_actual_seconds_wire_accepts_preparation_within_its_second_only(self):
        case = self.fixture("2000-01-01T00:00:00.571462+00:00", "2000-01-01T00:00:00Z")
        accepted = case.check()
        self.assertTrue(accepted["all_four_classes_paid"])
        self.assertFalse(accepted["mathematical_acceptance"])
        self.assertFalse(accepted["p1_fully_closed"])

    def test_seconds_wire_rejects_cross_second_reversal_including_exact_boundary(self):
        for prepared in ("2000-01-01T00:00:01.000000+00:00", "2000-01-01T00:00:01.000001+00:00"):
            with self.subTest(prepared=prepared):
                case = self.fixture(prepared, "2000-01-01T00:00:00Z")
                with self.assertRaisesRegex(ValueError, "REAL_PREPARATION_BEFORE_NEW_CLAIM"):
                    case.check()

    def test_explicit_fractional_event_keeps_exact_microsecond_order(self):
        for prepared, event in (("2000-01-01T00:00:00.000001+00:00", "2000-01-01T00:00:00.000000Z"),
                                ("2000-01-01T00:00:00.571462+00:00", "2000-01-01T00:00:00.571461+00:00")):
            with self.subTest(event=event):
                case = self.fixture(prepared, event)
                with self.assertRaisesRegex(ValueError, "REAL_PREPARATION_BEFORE_NEW_CLAIM"):
                    case.check()
        case = self.fixture("2000-01-01T00:00:00.571462+00:00", "2000-01-01T00:00:00.571462Z")
        self.assertFalse(case.check()["mathematical_acceptance"])

    def test_seconds_bucket_does_not_relax_claim_ack_event_or_payload_bindings(self):
        for change in ("claim_time", "claim_task", "ack_time", "event_id", "payload"):
            with self.subTest(change=change):
                case = self.fixture("2000-01-01T00:00:00.571462+00:00", "2000-01-01T00:00:00Z")
                if change == "claim_time":
                    case.conn.execute("UPDATE worker_leases SET issued_at=?", (at(0),))
                    case.conn.execute("UPDATE events SET ts=? WHERE event_id=2", (at(0),))
                elif change == "claim_task":
                    case.conn.execute("UPDATE events SET task_id='different-task' WHERE event_id=2")
                elif change == "ack_time":
                    case.conn.execute("UPDATE spawn_outbox SET acked_at=?", (at(5),))
                elif change == "event_id":
                    case.conn.execute("UPDATE events SET event_id=3 WHERE event_id=1")
                else:
                    payload = {"kind": review.PREPARATION_KIND, "contract": case.contract_ref,
                               "subject_sha256": "0" * 64, "mathematical_acceptance": False}
                    case.conn.execute("UPDATE events SET payload=? WHERE event_id=1", (json.dumps(payload),))
                with self.assertRaisesRegex(ValueError,
                    "ACTUAL_NEW_REVIEW_WINDOW|REVIEW_IDENTITY_OR_SCOPE_MISMATCH|REAL_PREPARATION_BEFORE_NEW_CLAIM"):
                    case.check()


class RecordedStaleReviewTests(unittest.TestCase):
    def setUp(self):
        self.case = stale_fixtures.StaleOleanFixtureTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.experiment = self.case.run_fixture()

    def test_readonly_recheck_binds_actual_a_b_bytes_without_mutation_or_new_sequence(self):
        root = self.case.root
        before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
        result = stale.verify_recorded_experiment(root, producer=self.case.producer, experiment=self.experiment)
        self.assertTrue(result["source_a_current"])
        self.assertFalse(result["source_b_current"])
        self.assertFalse(result["historical_a_b_a_reexecuted"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(before, {path: path.read_bytes() for path in before})

    def test_claimed_stale_success_cannot_hide_changed_source_or_private_olean(self):
        root = self.case.root
        for ref in (self.experiment["source_b"], self.experiment["fixture_outputs"]["olean"]):
            path = root / ref["path"]
            original = path.read_bytes()
            path.write_bytes(original + b"corrupt")
            with self.subTest(path=ref["path"]), self.assertRaises(ValueError):
                stale.verify_recorded_experiment(root, producer=self.case.producer, experiment=self.experiment)
            path.write_bytes(original)
        changed = {**self.experiment, "preserved_original_file_count": 999}
        with self.assertRaisesRegex(ValueError, "RECORDED_EXPERIMENT_EXACT_BINDING"):
            stale.verify_recorded_experiment(root, producer=self.case.producer, experiment=changed)


if __name__ == "__main__":
    unittest.main()
