"""Production review-reuse regression using finite, isolated, synthetic SQLite data.

Standalone after installation:
  python -B -X utf8 tools/coordinator/test_paid_review_reuse.py --fixture-dir <new-owned-directory>

Unittest discovery after installation:
  python -B -X utf8 -m unittest discover -s tools/coordinator -p test_paid_review_reuse.py

Discovery may set FPG_PAID_REVIEW_TEST_DIR to a new owned directory to retain
evidence. Otherwise a test-owned TemporaryDirectory is cleaned after the suite.
The thirty paid a01 vectors and their fixture bodies are unchanged. This test
loads the actual adjacent production implementation; it does not certify Lean
mathematics or access the production coordinator database.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COORDINATOR = ROOT / "tools/coordinator"
PRODUCTION_MODULE = COORDINATOR / "asset_semantics_v2.py"
OUT = None
OBSERVATIONS = []
SERIAL = 0
sem = None
_REQUESTED_DIRECTORY = None
_TEMPORARY_DIRECTORY = None
_LOADED_IMPLEMENTATION = None
_SCHEMA_BINDING = None


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Fixture:
    def __init__(self, label, same_actor=False, challenge=True):
        global SERIAL
        SERIAL += 1
        self.root = OUT / "fx" / ("%02d_" % SERIAL + label)
        self.root.mkdir(parents=True, exist_ok=False)
        (self.root / ".coord").mkdir()
        self.db = self.root / ".coord/state.sqlite"
        with sqlite3.connect(self.db) as conn:
            conn.executescript((ROOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.author1 = self.actor("author1", "/fixture/author-one", 10, "2026-11-12T21:00:00Z", "2026-11-12T22:00:00Z")
        self.author2 = self.actor("author2", "/fixture/author-two", 12, "2026-11-12T21:00:00Z", "2026-11-12T22:00:00Z")
        self.historical = self.actor("historical", "/fixture/old-reviewer", 20, "2026-11-13T12:00:00Z", "2026-11-13T13:00:00Z")
        current_actor = self.historical["actor_id"] if same_actor else "/fixture/current-reviewer"
        self.current = self.actor("current", current_actor, 30, "2026-11-17T10:00:00Z", "2026-11-17T11:00:00Z")
        self.source_ref = self.put("source.md", "Synthetic natural-source bytes for review-gate regression only.\n")
        self.parent_ref = self.put("F/Parent.lean", "-- Synthetic source binding; never compiled.\n")
        self.consumer_ref = self.put("F/Consumer.lean", "-- Synthetic consumer binding; never compiled.\n")
        self.environment_ref = self.put("environment.json", {"fixture": "new environment bytes; not Lean evidence"})
        self.dependency_ref = self.put("dependency.json", {"fixture": "not a dependency certificate"})
        self.excerpt = "The recorded old review found no conflict for the exact original finite source and both named declarations."
        self.old_review_ref = self.put("historical_review.md", self.excerpt + "\n")
        self.contract = {
            "asset_id": "FIXTURE-KPR", "assurance_profile": sem.PROFILE,
            "contract_revision": "fixture-only", "statement_track": "CONDITIONAL",
            "accepted_scope": "Exact synthetic gate fixture scope, not a mathematical qualification.",
            "modules": ["F.Parent", "F.Consumer"],
            "declarations": ["F.Parent.theorem", "F.Consumer.theorem"],
            "asset_declarations": ["F.Parent.theorem"],
            "critical_declarations": ["F.Consumer.map"],
            "source_files": ["source.md"],
            "consumer_theorem_ids": ["EXT-FIXTURE-CONSUMER"],
            "consumer_uses": [{"theorem_id": "EXT-FIXTURE-CONSUMER", "declaration": "F.Consumer.theorem", "uses": ["F.Parent.theorem"]}],
            "author_actor_ids": [self.author1["actor_id"], self.author2["actor_id"]],
            "dependency_asset_ids": [], "dependency_requirements": [],
            "counterexample_questions": ["Does the exact original finite fixture preserve its stated scope?"],
            "claim_status": "CONTRACT_ONLY_NOT_CERTIFIED",
        }
        self.snapshot = {
            "snapshot_sha256": digest(b"synthetic snapshot"),
            "files": {x["path"]: x["sha256"] for x in [self.source_ref, self.parent_ref, self.consumer_ref]},
        }
        self.scope = {
            "profile": sem.PROFILE, "asset_id": self.contract["asset_id"],
            "contract_sha256": sem.canonical_hash(self.contract),
            "snapshot_sha256": self.snapshot["snapshot_sha256"],
            "statement_track": self.contract["statement_track"], "accepted_scope": self.contract["accepted_scope"],
        }
        self.resolution = {
            "mode": "PAID_REVIEW_CASE", "evidence": self.old_review_ref,
            "locator": "Historical fixture review, complete paragraph.",
            "exact_excerpt": self.excerpt,
            "reviewer_actor_id": self.historical["actor_id"],
            "reviewer_task_id": self.historical["task_id"],
            "reviewer_run_id": self.historical["run_id"],
            "original_at": "2026-11-13T12:30:00Z",
            "original_disposition": "NO_CONFLICT_FOUND",
            "original_scope": "The exact original source and both synthetic declared modules were reviewed.",
            "original_declarations": list(self.contract["declarations"]),
            "reviewed_source_bindings": dict(self.snapshot["files"]),
            "current_scope_reconciliation": "The original source and both module bytes are unchanged; the current reviewer reads the actual old case and separately binds the new environment.",
            "historical_reviewer": copy.deepcopy(self.historical),
        }
        self.case = {
            "question": self.contract["counterexample_questions"][0],
            "declarations": list(self.contract["declarations"]),
            "mathematical_finding": "Synthetic no-conflict case tests protocol validation only, not a Lean result.",
            "disposition": "NO_CONFLICT_FOUND", "resolution": self.resolution,
        }
        self.argument = "Current synthetic reviewer explicitly reconciles the exact old source and challenge with the new formal bytes; no mathematical certification is issued."
        artifact = self.put("current_review.md", self.argument + "\n")
        self.dossier = {
            "identities": {"authors": [self.author1, self.author2], "reviewer": self.current},
            "mathematical_adjudication": {"reasoned_comparison": self.argument, "adversarial_cases": [self.case]},
            "review": {
                "artifact": artifact, "read_ledger": {},
                "shared_host": True, "blindness": "DISCLOSED_NONBLIND",
                "host_enforced_access": "NOT_ASSERTED", "proof_authorship_changed": False,
                "read_order": [], "prior_exposure": ["Old same-source review is explicitly disclosed."],
                "transcript_exposure": "Synthetic current fixture disclosure, not a claim of historical attention.",
                "completed_at": "2026-11-17T10:20:00Z",
            },
            "new_findings": [], "challenges": [],
        }
        self.entries = [
            self.entry(self.source_ref, "SOURCE", "FULL_TEXT", "2026-11-17T10:15:00Z"),
            self.entry(self.environment_ref, "FORMAL", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE", "2026-11-17T10:16:00Z"),
        ]
        if challenge:
            self.entries.append(self.entry(self.old_review_ref, "CHALLENGE", "FULL_TEXT", "2026-11-17T10:17:00Z"))
        self.omit_main_old_review = False
        self.main_old_mode = "FULL_TEXT"
        self.bad_main_event = False
        self.refresh()

    def put(self, path, value):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8") if isinstance(value, dict) else value.encode("utf-8")
        target.write_bytes(raw)
        return {"path": path, "sha256": digest(raw)}

    def sql(self, command, parameters=()):
        with sqlite3.connect(self.db) as conn:
            conn.execute(command, parameters)

    def actor(self, tag, actor, claim_id, claimed, done):
        tid, run, worker, lease, outbox, slot = ("T-" + tag, "R-" + tag, "W-" + tag, "LEASE-" + tag, "OUT-" + tag, "SLOT-" + tag)
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT INTO tasks(task_id,state,owner_role) VALUES(?,?,?)", (tid, "DONE", "CHILD_WORKER"))
            conn.execute("INSERT INTO events(event_id,ts,event_type,task_id,run_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
                         (claim_id, claimed, "CLAIM", tid, run, worker, json.dumps({"owner_role": "CHILD_WORKER"})))
            conn.execute("INSERT INTO events(event_id,ts,event_type,task_id,run_id,payload) VALUES(?,?,?,?,?,?)",
                         (claim_id + 1, done, "TASK_DONE", tid, run, "{}"))
            conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,state,issued_at,expires_at,attempt_id) VALUES(?,?,?,?,?,?,?,?,?)",
                         (lease, tid, run, worker, "0" * 64, "INVALIDATED", claimed, done, "A-" + tag))
            conn.execute("INSERT INTO agent_slots(slot_id,holder,task_id,state) VALUES(?,?,?,?)", (slot, actor, tid, "RELEASED"))
            conn.execute("INSERT INTO spawn_outbox(outbox_id,task_id,attempt_id,slot_id,host_actor_id,state,created_at,acked_at) VALUES(?,?,?,?,?,?,?,?)",
                         (outbox, tid, "", slot, actor, "ACKED", claimed, claimed))
        return {"actor_id": actor, "task_id": tid, "run_id": run, "owner_role": "CHILD_WORKER",
                "claim_event_id": claim_id, "worker_id": worker, "lease_id": lease, "outbox_id": outbox}

    def entry(self, ref, phase, mode, at):
        return {"sequence": 0, "at": at, "reference": copy.deepcopy(ref), "mode": mode, "phase": phase,
                "human_scope": "Synthetic complete reading record used only to exercise the real validator.",
                "returned_complete": True}

    def use_historical(self, participant):
        self.resolution["historical_reviewer"] = copy.deepcopy(participant)
        for key in ("actor_id", "task_id", "run_id"):
            self.resolution["reviewer_" + key] = participant[key]

    def refresh(self):
        phases = []
        for i, entry in enumerate(self.entries, 1):
            entry["sequence"] = i
            if entry["phase"] not in phases:
                phases.append(entry["phase"])
        self.dossier["review"]["read_order"] = phases
        ledger = {"schema": "MATH_ASSET_READ_LEDGER_V2", "reviewer": self.dossier["identities"]["reviewer"], "entries": self.entries}
        self.dossier["review"]["read_ledger"] = self.put("ledger.json", ledger)
        dossier_ref = self.put("dossier.json", self.dossier)
        self.acceptance = dict(self.scope, source_bindings={"source.md": self.source_ref["sha256"]},
                               environment_evidence=self.environment_ref, semantic_dossier=dossier_ref,
                               dependency_evidence=self.dependency_ref, main_event_id=100)
        refs = [dossier_ref, self.environment_ref, self.dependency_ref, self.dossier["review"]["artifact"],
                self.dossier["review"]["read_ledger"], self.source_ref]
        if not self.omit_main_old_review:
            refs.append(self.old_review_ref)
        self.main = dict(self.scope, schema="MATH_ASSET_MAIN_REVIEW_V2",
                         semantic_dossier=dossier_ref, environment_evidence=self.environment_ref,
                         dependency_evidence=self.dependency_ref, decision="ACCEPT_EXACT_SCOPE", open_obligations=[],
                         mathematical_assessment="Synthetic Main assessment tests the existing L4 checks only.",
                         source_formal_delta="No invented source/formal delta is used in this finite protocol fixture.",
                         consumer_assessment="Synthetic consumer scope is declared solely for byte and identity checks.",
                         relationship_to_authors_and_reviewer="Two distinct authors, a real fixture historical reviewer and a current fixture reviewer.",
                         main_actor_references=[], main_task_id="MAIN-FIXTURE", main_run_id="MAIN-FIXTURE-RUN",
                         reviewed_at="2026-11-17T10:30:00Z",
                         reviewed_artifacts=[{"reference": x, "mode": self.main_old_mode if x == self.old_review_ref else "FULL_TEXT",
                                              "human_scope": "Synthetic actual-bound full text scope for the unchanged Main validator."} for x in refs])
        self.acceptance["main_review"] = self.put("main_review.json", self.main)
        payload = {
            "kind": "MATH_ASSET_MAIN_REVIEW_V2", "asset_id": self.contract["asset_id"], "profile": sem.PROFILE,
            "contract_sha256": self.scope["contract_sha256"], "snapshot_sha256": self.scope["snapshot_sha256"],
            "semantic_dossier": dossier_ref, "environment_evidence": self.environment_ref,
            "main_review": self.acceptance["main_review"], "decision": "ACCEPT_EXACT_SCOPE",
        }
        if self.bad_main_event:
            payload["decision"] = "FORGED_DECISION"
        self.sql("INSERT OR REPLACE INTO events(event_id,ts,event_type,task_id,run_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
                 (100, "2026-11-17T10:31:00Z", "PROGRESS", "MAIN-FIXTURE", "MAIN-FIXTURE-RUN", "MAIN", json.dumps(payload)))

    def check(self, skip_case=False):
        self.refresh()
        if not skip_case:
            sem._historical_case(self.root, self.resolution, self.case, self.dossier, self.contract, self.snapshot)
        context = sem._read_ledger(self.root, self.dossier, self.contract, self.acceptance)
        sem._official_review(self.root, self.acceptance, self.dossier, self.main, self.contract, self.snapshot, context)

    def legacy_entry(self):
        """Actual accepted R7 field shapes, kept separate from PAID_REVIEW_CASE."""
        reading = {"path": "source.md", "claim": "Actual full text displayed and read in this run; not inherited historical reading."}
        provenance = {
            "schema": "R7_ACTUAL_PHASE1_READING_PROVENANCE_V1", "actual_reviewer": self.historical["actor_id"],
            "phase2_exposure": False, "full_actual_readings": [reading],
            "bounded_partial_actual_readings": [], "not_read_in_phase1": [], "display_recoveries": [],
        }
        pref = self.put("r7_provenance.json", provenance)
        manifest = {
            "schema": "R7_P05_PHASE1_PUBLIC_FREEZE_V1", "phase": 1,
            **{k: self.historical[k] for k in ("task_id", "run_id", "worker_id")},
            "author_proof_exposure": False, "freeze_utc": "2026-11-13T12:30:00Z",
            "public_artifact_bindings": [dict(pref, bytes=(self.root / pref["path"]).stat().st_size)],
            "mathematical_source_bindings": [dict(self.source_ref, bytes=(self.root / "source.md").stat().st_size,
                                                expected_sha256=self.source_ref["sha256"])],
        }
        mref = self.put("r7_manifest.json", manifest)
        reconciliation = dict(self.scope, schema="MATH_ASSET_LEGACY_READ_RECONCILIATION_V2",
                              adapter="R7_PHASE1_PAIRED_READ_V1", reviewer=self.current,
                              provenance=pref, manifest=mref, reference=self.source_ref,
                              historical_reviewer=self.historical, recorded_no_later_than=manifest["freeze_utc"],
                              time_semantics="FREEZE_UPPER_BOUND_NOT_EXACT_READ_TIME",
                              full_reading=reading, display_recovery=None,
                              scope_explanation="Synthetic R7 source-only record preserves same-actor reading and never attributes old reading to a new actor.")
        rref = self.put("r7_reconciliation.json", reconciliation)
        entry = self.entry(self.source_ref, "SOURCE", "REUSED_SAME_BYTES", "2026-11-17T10:15:00Z")
        entry["original_observation"] = {"adapter": "R7_PHASE1_PAIRED_READ_V1", "provenance": pref, "manifest": mref, "reconciliation": rref}
        return entry


class PaidReviewReuseTests(unittest.TestCase):
    def accepted(self, label, action):
        action()
        OBSERVATIONS.append({"case": label, "expected": "ACCEPT", "observed": "ACCEPT"})

    def refused(self, label, reason, action):
        try:
            action()
        except sem.BasisError as exc:
            observed = str(exc)
            OBSERVATIONS.append({"case": label, "expected": reason, "observed": observed})
            self.assertIn(reason, observed)
        else:
            OBSERVATIONS.append({"case": label, "expected": reason, "observed": "UNEXPECTED_ACCEPT"})
            self.fail(label + ": unexpectedly accepted")

    def test_01_cross_actor_with_current_full_case_read(self):
        fx = Fixture("cross_ok")
        self.accepted("cross_actor_real_sqlite_history_and_current_full_read", fx.check)

    def test_02_existing_same_actor_case_still_reuses(self):
        fx = Fixture("same_ok", same_actor=True, challenge=False)
        self.accepted("same_actor_existing_case_no_new_challenge_read", fx.check)

    def test_03_both_authors_excluded_at_case_and_official_layers(self):
        for which in ("author1", "author2"):
            with self.subTest(author=which):
                fx = Fixture("author_" + which)
                fx.use_historical(getattr(fx, which))
                fx.resolution["original_at"] = "2026-11-12T21:30:00Z"
                self.refused("old_reviewer_is_" + which, "HISTORICAL_REVIEWER_IS_AUTHOR", fx.check)
                self.refused("official_layer_old_reviewer_is_" + which, "HISTORICAL_REVIEWER_IS_AUTHOR", lambda: fx.check(skip_case=True))

    def test_04_forged_historical_and_current_identities_refuse(self):
        for variant in ("old_actor", "old_run", "old_lease", "cancelled_ack", "current_actor"):
            with self.subTest(variant=variant):
                fx = Fixture("identity_" + variant)
                historical = copy.deepcopy(fx.historical)
                if variant == "old_actor":
                    historical["actor_id"] = "/fixture/forged-old"
                    fx.use_historical(historical)
                elif variant == "old_run":
                    historical["run_id"] = "R-forged"
                    fx.use_historical(historical)
                elif variant == "old_lease":
                    historical["lease_id"] = fx.author1["lease_id"]
                    fx.use_historical(historical)
                elif variant == "cancelled_ack":
                    fx.sql("UPDATE spawn_outbox SET state='CANCELLED' WHERE outbox_id=?", (fx.historical["outbox_id"],))
                else:
                    fx.current["actor_id"] = "/fixture/forged-current"
                self.refused(variant, "REVIEW_IDENTITY_OR_SCOPE_MISMATCH", fx.check)

    def test_05_both_real_run_windows_still_apply(self):
        for value in ("2026-11-13T11:59:59Z", "2026-11-13T13:00:01Z"):
            fx = Fixture("old_time")
            fx.resolution["original_at"] = value
            self.refused("old_record_outside_" + value, "HISTORICAL_REVIEW_RECORD_OUTSIDE_RUN", fx.check)
        fx = Fixture("current_time")
        fx.dossier["review"]["completed_at"] = "2026-11-17T11:00:01Z"
        self.refused("current_completion_after_real_done", "CURRENT_REVIEW_ACTION_OUTSIDE_RUN", fx.check)

    def test_06_exact_old_bytes_excerpt_and_scope_remain_required(self):
        variants = ("evidence_bytes", "source_bytes", "excerpt", "declaration_scope", "module_scope")
        for variant in variants:
            with self.subTest(variant=variant):
                fx = Fixture("scope_" + variant)
                if variant == "evidence_bytes":
                    (fx.root / "historical_review.md").write_text("Changed old evidence bytes.\n", encoding="utf-8")
                    reason = "SOURCE_OR_L2_STALE:EVIDENCE_BINDING"
                elif variant == "source_bytes":
                    (fx.root / "F/Parent.lean").write_text("-- changed source\n", encoding="utf-8")
                    reason = "SOURCE_OR_L2_STALE:EVIDENCE_BINDING"
                elif variant == "excerpt":
                    fx.resolution["exact_excerpt"] = "This invented excerpt did not occur in the bound old review."
                    reason = "PAID_REVIEW_CASE_EXCERPT_NOT_ACTUAL"
                elif variant == "declaration_scope":
                    fx.resolution["original_declarations"] = ["F.Parent.theorem"]
                    reason = "PAID_REVIEW_CASE_SCOPE"
                else:
                    del fx.resolution["reviewed_source_bindings"]["F/Parent.lean"]
                    reason = "PAID_REVIEW_CASE_SOURCE_SCOPE"
                self.refused(variant, reason, fx.check)

    def test_07_cross_actor_current_challenge_full_text_required(self):
        for variant in ("missing", "wrong_phase", "bytes_only", "truncated", "incomplete"):
            with self.subTest(variant=variant):
                fx = Fixture("read_" + variant)
                if variant == "missing":
                    fx.entries.pop()
                elif variant == "wrong_phase":
                    fx.entries[-1]["phase"] = "FORMAL"
                elif variant == "bytes_only":
                    fx.entries[-1]["mode"] = "FULL_BYTES_DISCLOSED_HUMAN_SCOPE"
                elif variant == "truncated":
                    fx.entries[-1]["mode"] = "PARTIAL_OR_TRUNCATED"
                else:
                    fx.entries[-1]["returned_complete"] = False
                self.refused(variant, "CURRENT_HISTORICAL_CASE_READ_INCOMPLETE", fx.check)

    def test_08_r7_source_reuse_remains_same_actor(self):
        same = Fixture("r7_same", same_actor=True)
        same_entry = same.legacy_entry()
        self.accepted("r7_source_same_actor_existing_adapter",
                      lambda: sem._legacy_read_observation(same.root, same_entry, same.dossier, same.contract, same.acceptance))
        cross = Fixture("r7_cross")
        cross_entry = cross.legacy_entry()
        self.refused("r7_source_cross_actor_still_refuses", "REUSE_ACTOR",
                     lambda: sem._legacy_read_observation(cross.root, cross_entry, cross.dossier, cross.contract, cross.acceptance))
        cross.refresh()
        context = sem._read_ledger(cross.root, cross.dossier, cross.contract, cross.acceptance)
        context["historical_observations"] = [{"identity": cross.historical, "recorded_no_later_than": "2026-11-13T12:30:00Z",
                                               "kind": "SOURCE_READ_FREEZE_UPPER_BOUND"}]
        self.refused("official_source_observation_same_actor_rule", "HISTORICAL_ACTOR",
                     lambda: sem._official_review(cross.root, cross.acceptance, cross.dossier, cross.main, cross.contract, cross.snapshot, context))

    def test_09_main_l4_event_and_full_historical_read_unchanged(self):
        for variant in ("main_event", "missing_main_old_read", "main_old_bytes_only"):
            with self.subTest(variant=variant):
                fx = Fixture("main_" + variant)
                if variant == "main_event":
                    fx.bad_main_event = True
                    reason = "OFFICIAL_MAIN_EVENT"
                elif variant == "missing_main_old_read":
                    fx.omit_main_old_review = True
                    reason = "MAIN_ACTUAL_READ_COVERAGE_INCOMPLETE"
                else:
                    fx.main_old_mode = "FULL_BYTES_DISCLOSED_HUMAN_SCOPE"
                    reason = "MAIN_FULL_MATHEMATICAL_REVIEW_REQUIRED"
                self.refused(variant, reason, fx.check)



def setUpModule():
    global OUT, SERIAL, sem, _TEMPORARY_DIRECTORY, _LOADED_IMPLEMENTATION, _SCHEMA_BINDING
    names = ("OUT", "SERIAL", "sem", "_TEMPORARY_DIRECTORY",
             "_LOADED_IMPLEMENTATION", "_SCHEMA_BINDING")
    previous = {name: globals()[name] for name in names}
    observations, contents = OBSERVATIONS, list(OBSERVATIONS)
    search_path, search_contents = sys.path, list(sys.path)

    def restore_module_state():
        globals().update(previous)
        globals()["OBSERVATIONS"] = observations
        observations[:] = contents
        sys.path = search_path
        search_path[:] = search_contents

    # Module cleanups also run if setup or teardown raises. The exact temporary
    # object, when created below, is cleaned before this state restoration.
    unittest.addModuleCleanup(restore_module_state)
    if Path(__file__).resolve().parent != COORDINATOR:
        raise RuntimeError("Install this test under tools/coordinator before execution.")
    implementation_bytes = PRODUCTION_MODULE.read_bytes()
    schema_bytes = (COORDINATOR / "schema.sql").read_bytes()
    sys.path.insert(0, str(COORDINATOR))
    spec = importlib.util.spec_from_file_location("paid_review_reuse_production_module", PRODUCTION_MODULE)
    sem = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sem)
    if Path(sem.__file__).resolve() != PRODUCTION_MODULE.resolve():
        raise RuntimeError("Regression did not load the exact production module path.")
    if PRODUCTION_MODULE.read_bytes() != implementation_bytes:
        raise RuntimeError("Production implementation changed during import.")
    _LOADED_IMPLEMENTATION = {
        "path": PRODUCTION_MODULE.relative_to(ROOT).as_posix(),
        "loaded_module_file": str(Path(sem.__file__).resolve()),
        "bytes": len(implementation_bytes), "sha256": digest(implementation_bytes),
    }
    _SCHEMA_BINDING = {
        "path": "tools/coordinator/schema.sql",
        "bytes": len(schema_bytes), "sha256": digest(schema_bytes),
    }
    requested = _REQUESTED_DIRECTORY or os.environ.get("FPG_PAID_REVIEW_TEST_DIR")
    if requested:
        OUT = Path(requested).resolve()
        OUT.mkdir(parents=True, exist_ok=False)
    else:
        _TEMPORARY_DIRECTORY = tempfile.TemporaryDirectory(prefix="fpg-paid-review-reuse-")
        unittest.addModuleCleanup(_TEMPORARY_DIRECTORY.cleanup)
        OUT = Path(_TEMPORARY_DIRECTORY.name)
    SERIAL = 0
    OBSERVATIONS.clear()


def tearDownModule():
    global _TEMPORARY_DIRECTORY
    record = {
        "synthetic_protocol_regression_only": True,
        "no_lean_execution": True, "no_real_asset_qualification": True,
        "production_implementation": _LOADED_IMPLEMENTATION,
        "schema": _SCHEMA_BINDING, "fixture_count": SERIAL,
        "observations": OBSERVATIONS,
    }
    try:
        with (OUT / "observations.json").open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(record, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
        if _TEMPORARY_DIRECTORY is None:
            print("PAID_REVIEW_REUSE_OBSERVATIONS=" + str(OUT / "observations.json"), flush=True)
    finally:
        if _TEMPORARY_DIRECTORY is not None:
            _TEMPORARY_DIRECTORY.cleanup()
            _TEMPORARY_DIRECTORY = None


def main():
    global _REQUESTED_DIRECTORY
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument("--fixture-dir", type=Path)
    options, remaining = parser.parse_known_args()
    _REQUESTED_DIRECTORY = options.fixture_dir
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)


if __name__ == "__main__":
    main()
