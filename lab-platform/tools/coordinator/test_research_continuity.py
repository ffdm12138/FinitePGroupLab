"""PCR continuity regressions: disposable roots/DBs, no Lean or production state."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from unittest import mock

import builds
import frontier_continuation as fc
import research_continuity as rc
import tasks
from main_cli import build_parser
from test_open_frontier import FrontierFixture
import test_proof_route_admission as route_fixtures


class ResearchContinuityTests(FrontierFixture):
    def setUp(self):
        super().setUp()
        for rel in rc.DOCUMENT_PATHS:
            self.write(rel, "Synthetic authoritative document: " + rel)
        self.write(rc.ACTIVE_PLANS + "/selected.md", "Synthetic active plan")
        self.write("lean-toolchain", "leanprover/lean4:v4.23.0")
        self.write("lake-manifest.json", '{"packages":[]}')
        self.write("lakefile.lean", "-- synthetic, no execution")
        self.source = self.write("work/session/R1/manual-proof.md", "Frozen mathematical S.")
        self.source_ref = {
            "path": "work/session/R1/manual-proof.md",
            "sha256": hashlib.sha256(self.source.read_bytes()).hexdigest(),
        }

    def invoke(self, argv, *, control_plane="main"):
        args = build_parser().parse_args(argv)
        args.root, args.db = str(self.root), str(self.db)
        args.jsonl = str(self.root / fc.TASKS_REL)
        args._control_plane = control_plane
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = args.func(args)
        return code, output.getvalue()

    def ack(self, *, decision="ADOPTED", snapshot=None, control_plane="main"):
        observation = rc.document_observation(self.root, self.conn)
        payload = {
            "kind": rc.DOCUMENT_KIND,
            "snapshot_sha256": snapshot or observation["snapshot_sha256"],
            "decision": decision,
            "impact": "Select the admitted P02 parent; retain independent P05 work.",
            "next_act": "Claim the exact formally admitted parent task.",
        }
        return self.invoke(["event", "--actor", "main", "--type", "PROGRESS",
                            "--task", "MAIN-TEST", "--payload", json.dumps(payload)],
                           control_plane=control_plane)

    def count_ack(self):
        return self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE payload LIKE ?",
            ("%" + rc.DOCUMENT_KIND + "%",),
        ).fetchone()[0]

    def test_initial_observation_is_read_only_and_real_refill_exposes_it(self):
        before = self.conn.total_changes
        observation = rc.document_observation(self.root, self.conn)
        self.assertEqual(observation["status"], "INITIAL_UNREVIEWED")
        self.assertTrue(observation["pending_review"])
        self.assertEqual(self.conn.total_changes, before)
        code, output = self.invoke(["refill", "--actor", "main"])
        self.assertEqual(code, 0, output)
        self.assertIn("DOCUMENT_POLICY_STATUS=INITIAL_UNREVIEWED", output)
        self.assertEqual(self.count_ack(), 0)

    def test_real_main_ack_tracks_exact_versions_and_deferred_remains_visible(self):
        code, output = self.ack()
        self.assertEqual(code, 0, output)
        observation = rc.document_observation(self.root, self.conn)
        self.assertEqual(observation["status"], "UNCHANGED")
        self.assertFalse(observation["pending_review"])
        self.assertEqual(self.count_ack(), 1)
        event = json.loads(self.conn.execute(
            "SELECT payload FROM events WHERE payload LIKE ? ORDER BY event_id DESC LIMIT 1",
            ("%" + rc.DOCUMENT_KIND + "%",),
        ).fetchone()[0])
        self.assertEqual(event["documents"], observation["documents"])
        self.assertEqual(event["validated_by"], rc.DOCUMENT_VALIDATOR)
        code, output = self.ack(decision="DEFERRED")
        self.assertEqual(code, 0, output)
        self.assertTrue(rc.document_observation(self.root, self.conn)["pending_review"])

    def test_stale_and_nonmain_ack_refuse_without_record(self):
        old = rc.document_observation(self.root, self.conn)["snapshot_sha256"]
        self.write("GOALS.md", "A real user changed priorities.")
        code, output = self.ack(snapshot=old)
        self.assertNotEqual(code, 0)
        self.assertIn("DOCUMENT_ACK_STALE_SNAPSHOT", output)
        self.assertEqual(self.count_ack(), 0)
        code, output = self.ack(control_plane="worker")
        self.assertNotEqual(code, 0)
        self.assertEqual(self.count_ack(), 0)

    def test_changes_reach_actual_claim_without_changing_queue_or_build_identity(self):
        self.admit(self.card("SELECT"))
        self.assertEqual(self.ack()[0], 0)
        before = [r["task_id"] for r in tasks.dispatchable_hm_rows(self.conn, self.root)]
        argv = ["lake", "build", "FinitePGroups.Source"]
        fingerprint = builds.content_fingerprint_for_build(
            self.root, "B2", argv, "FinitePGroups.Source")
        policy = (self.root / "config/coordinator.toml").read_bytes()
        authority = (self.root / "THUNDER_GOAL_6PRO_R2_20261106.md").read_bytes()
        self.write("docs/requirements/USER_REQUIREMENTS.md", "P02 highest, P05 still active.")
        self.write(rc.ACTIVE_PLANS + "/selected.md", "Concrete new minimal leaf.")
        observation = rc.document_observation(self.root, self.conn)
        self.assertEqual(observation["status"], "CHANGED")
        self.assertIn("docs/requirements/USER_REQUIREMENTS.md", observation["changed_paths"])
        self.assertIn(rc.ACTIVE_PLANS + "/selected.md", observation["changed_paths"])
        self.assertEqual(before, [r["task_id"] for r in tasks.dispatchable_hm_rows(self.conn, self.root)])
        self.assertEqual(fingerprint, builds.content_fingerprint_for_build(
            self.root, "B2", argv, "FinitePGroups.Source"))
        self.assertEqual(policy, (self.root / "config/coordinator.toml").read_bytes())
        self.assertEqual(authority, (self.root / "THUNDER_GOAL_6PRO_R2_20261106.md").read_bytes())
        code, output = self.invoke(["claim", "--actor", "main", "--task", "TASK-SELECT",
                                    "--run-id", "RUN-SELECT", "--owner-role", "MAIN_INLINE"])
        self.assertEqual(code, 0, output)
        self.assertIn("DOCUMENT_POLICY_STATUS=CHANGED", output)
        self.assertEqual(self.row("TASK-SELECT")["state"], "CLAIMED")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_removed_plan_and_missing_document_are_not_silently_ignored(self):
        self.assertEqual(self.ack()[0], 0)
        (self.root / (rc.ACTIVE_PLANS + "/selected.md")).unlink()
        (self.root / "PLANS.md").unlink()
        observation = rc.document_observation(self.root, self.conn)
        self.assertIn(rc.ACTIVE_PLANS + "/selected.md", observation["changed_paths"])
        self.assertIn("PLANS.md", observation["changed_paths"])
        self.assertEqual(observation["documents"]["PLANS.md"], "MISSING")

    def producer(self, *, self_consumer=False, outside_evidence=False):
        self.admit(self.card("CONSUMER"))
        card = self.card("HAND", track="SEMANTIC_AUDIT")
        card["read_set"].append(self.source_ref["path"])
        if outside_evidence:
            card["expected_artifact"] = "work/session/unowned/result.json"
        card["acceptance"] = {
            "schema": rc.FORMAL_SCHEMA,
            "evidence_path": card["expected_artifact"],
            "source": self.source_ref,
            "formal_goal": "Prove the exact frozen S in Lean without extra assumptions.",
            "consumer_task_ids": [card["task_id"] if self_consumer else "TASK-CONSUMER"],
        }
        return self.admit(card)

    def result(self, producer, *, status="BLOCKED"):
        return {
            "schema": rc.FORMAL_RESULT_SCHEMA,
            "task_id": producer["task_id"],
            "source": producer["acceptance"]["source"],
            "formal_goal": producer["acceptance"]["formal_goal"],
            "consumer_task_ids": ["TASK-CONSUMER"],
            "formal_status": status,
            "successor_task_ids": [],
            "remaining_goal": "Need an exact-order constructor before the outer exclusion.",
            "next_action": "Formalize the named exact-order parent in the next admitted task.",
            "blocker": "The required exact-order parent has no current kernel proof.",
        }

    def activate(self, ident):
        self.command(["claim", "--actor", "main", "--task", ident,
                      "--run-id", "RUN-" + ident, "--owner-role", "MAIN_INLINE"])
        self.command(["start", ident, "--actor", "main", "--run-id", "RUN-" + ident])

    def finish(self, ident):
        return self.invoke(["finish", ident, "--actor", "main", "--run-id", "RUN-" + ident])

    def test_optin_missing_evidence_rejected_by_actual_finish_legacy_unchanged(self):
        producer = self.producer()
        self.activate(producer["task_id"])
        code, output = self.finish(producer["task_id"])
        self.assertNotEqual(code, 0)
        self.assertIn("TASK_FINISH_REFUSED=PCR_FORMAL_LINK:", output)
        self.assertEqual(self.row(producer["task_id"])["state"], "RUNNING")
        legacy = self.admit(self.card("LEGACY"))
        self.activate(legacy["task_id"])
        code, output = self.finish(legacy["task_id"])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.row(legacy["task_id"])["state"], "DONE")

    def test_honest_blocked_debt_finishes_hand_and_records_evidence_sha_not_lean(self):
        producer = self.producer()
        self.write(producer["expected_artifact"], self.result(producer))
        self.activate(producer["task_id"])
        code, output = self.finish(producer["task_id"])
        self.assertEqual(code, 0, output)
        event = json.loads(self.conn.execute(
            "SELECT payload FROM events WHERE event_type='TASK_DONE' AND task_id=?",
            (producer["task_id"],),
        ).fetchone()[0])
        link = event["pcr_formal_link"]
        self.assertEqual(link["formal_status"], "BLOCKED")
        self.assertFalse(link["certifies_lean"])
        self.assertEqual(link["evidence_sha256"], hashlib.sha256(
            (self.root / producer["expected_artifact"]).read_bytes()).hexdigest())
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 0)

    def test_source_drift_and_paid_shortcut_are_rejected(self):
        producer = self.producer()
        result = self.result(producer)
        self.write(producer["expected_artifact"], result)
        self.source.write_text("Different S", encoding="utf-8")
        error, link = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("SOURCE_SHA_MISMATCH", error)
        self.assertEqual(link, {})
        self.source.write_text("Frozen mathematical S.", encoding="utf-8")
        result["formal_status"] = "L2_PASS"
        self.write(producer["expected_artifact"], result)
        error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("FORMAL_STATUS_NOT_UNPAID", error)

    def test_blocked_requires_exact_remaining_goal_and_next_action(self):
        producer = self.producer()
        for field in ("remaining_goal", "next_action", "blocker"):
            with self.subTest(field=field):
                result = self.result(producer)
                result[field] = ""
                self.write(producer["expected_artifact"], result)
                error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
                self.assertTrue(error)

    def test_fake_successor_never_pays_continuity(self):
        producer = self.producer()
        result = self.result(producer, status="FORMAL_UNPAID")
        result["successor_task_ids"] = ["TASK-NOT-ADMITTED"]
        self.write(producer["expected_artifact"], result)
        error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("SUCCESSOR_MISSING", error)

    def install_formal_successor(self, producer, *, mismatch=False):
        self.write("docs/LITERATURE_LEDGER.jsonl", "")
        self.write("docs/registry/literature_ledger.jsonl", "")
        self.write("docs/registry/LITERATURE_STOP.jsonl", "")
        self.write("docs/registry/PROOF_ROUTE_SEEDS.json", "[]")
        self.write("docs/registry/PROOF_ROUTE_REGISTRY.jsonl", "")
        route = route_fixtures.ProofRouteAdmissionTests.make_route(self, "PROOF-PCR-PARENT")
        operations = [{"op": "ADD_PROOF_ROUTE", "record": route}]
        prefix = ["transaction", "--actor", "main"]
        self.command(prefix + ["create", "--transaction-id", "TX-PCR-ROUTE",
                               "--task-id", "MAIN-TEST", "--expected-writes",
                               json.dumps(["docs/registry/PROOF_ROUTE_SEEDS.json",
                                           "docs/registry/PROOF_ROUTE_REGISTRY.jsonl"]),
                               "--operations", json.dumps(operations)])
        self.command(prefix + ["validate", "--transaction-id", "TX-PCR-ROUTE"])
        self.command(prefix + ["apply", "--transaction-id", "TX-PCR-ROUTE"])
        card = self.card("FORMAL", track="RESEARCH_PROOF")
        card.update(parent_id=producer["task_id"], lane="lemma", task_class="PROOF",
                    requires_proof_route=True, route_id=route["route_id"],
                    literature_route_ids=[route["route_id"]])
        card["acceptance"] = {
            "schema": rc.SUCCESSOR_SCHEMA,
            "source": producer["acceptance"]["source"],
            "formal_goal": ("Different stronger problem." if mismatch
                            else producer["acceptance"]["formal_goal"]),
            "consumer_task_ids": ["TASK-CONSUMER"],
        }
        return self.admit(card)

    def test_actual_admitted_successor_reused_no_duplicate_or_proof_promotion(self):
        producer = self.producer()
        successor = self.install_formal_successor(producer)
        result = self.result(producer, status="FORMAL_UNPAID")
        result["successor_task_ids"] = [successor["task_id"]]
        self.write(producer["expected_artifact"], result)
        before = self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        for _ in range(2):
            error, link = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
            self.assertEqual(error, "")
            self.assertFalse(link["certifies_lean"])
            self.assertEqual(link["formal_status"], "FORMAL_UNPAID")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], before)
        self.activate(producer["task_id"])
        code, output = self.finish(producer["task_id"])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.row(successor["task_id"])["state"], "READY")

    def test_admitted_but_wrong_goal_successor_is_rejected(self):
        producer = self.producer()
        successor = self.install_formal_successor(producer, mismatch=True)
        result = self.result(producer, status="FORMAL_UNPAID")
        result["successor_task_ids"] = [successor["task_id"]]
        self.write(producer["expected_artifact"], result)
        error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("SUCCESSOR_SOURCE_OR_GOAL_MISMATCH", error)

    def test_undeclared_result_path_is_rejected(self):
        producer = self.producer(outside_evidence=True)
        self.write(producer["expected_artifact"], self.result(producer))
        error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("EVIDENCE_OUTSIDE_WRITE_SCOPE", error)

    def test_self_consumer_cannot_fake_downstream_use(self):
        producer = self.producer(self_consumer=True)
        self.write(producer["expected_artifact"], self.result(producer))
        error, _ = rc.formal_link_check(self.root, self.conn, self.row(producer["task_id"]))
        self.assertIn("CONSUMER_SELF_REFERENCE", error)
