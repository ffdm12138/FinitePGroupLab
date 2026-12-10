"""Private semantic-contract regression; synthetic data only, no Lean or live DB.

The existing paid-review fixture supplies real tiny SQLite participant/event rows.
FPG_CURRENT_SEMANTIC_TEST_DIR selects an owned temporary-fixture parent.
"""
from __future__ import annotations

import copy
from contextlib import closing
import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

import asset_semantics_v2 as sem
import test_paid_review_reuse as paid


class CurrentFixture(paid.Fixture):
    def __init__(self, label):
        super().__init__(label, challenge=False)
        self.contract.update(bounded_inspection={"fixture": True}, critical_declarations=[])
        self.contract["counterexample_questions"] = [
            "Does this synthetic case preserve the original object?",
            "Does this synthetic case preserve the same element for all inputs?",
            "Does this synthetic case preserve the entire central intersection?",
            "Does this synthetic case avoid an added quotient commutativity premise?",
            "Does this synthetic case avoid a nonzero or outer conclusion?",
        ]
        self.scope["contract_sha256"] = sem.canonical_hash(self.contract)
        declarations = {}
        for index, name in enumerate(self.contract["declarations"]):
            length = (881, 966)[index]
            typ = (("Synthetic complete type for " + name + ". ") * length)[:length]
            expr = {"fixture": "actual complete type Expr identity", "name": name}
            declarations[name] = {
                "name": name, "elaborated_type": typ, "declaration_kind": "theorem",
                "body_status": "PRESENT",
                "type_sha256": hashlib.sha256(typ.encode()).hexdigest(),
                "type_expr_sha256": sem.canonical_hash(expr), "type_expr": expr,
                "declaration_binding_sha256": sem.canonical_hash({"name": name, "type": typ}),
                "definition_expr_sha256": None,
                "body_artifact_identity": {
                    "proof_expression_hash": False, "fresh_kernel_replay": False,
                    "subject": {"fqn": name}, "sha256": sem.canonical_hash({"body": name})},
            }
        self.environment = {
            "schema": "BASIS_CURRENT_LEAF_LINEAGE_ENVIRONMENT_V1",
            "asset_id": self.contract["asset_id"],
            "contract_sha256": self.scope["contract_sha256"],
            "snapshot_sha256": self.snapshot["snapshot_sha256"],
            "declarations": declarations,
        }
        self.environment_ref = self.put("environment.json", self.environment)
        self.entries[1]["reference"] = self.environment_ref
        self.entries += [
            self.entry(self.parent_ref, "DEFINITIONS", "FULL_TEXT", "2026-11-17T10:17:00Z"),
            self.entry(self.consumer_ref, "CONSUMER", "FULL_TEXT", "2026-11-17T10:18:00Z"),
        ]
        premise = "The exact synthetic domain in the frozen source is supplied."
        formal = {}
        for name, actual in declarations.items():
            formal[name] = {
                "schema": "MATH_ASSET_BOUNDED_FORMAL_BINDING_V1", **sem._bounded_actual_binding(actual),
                "elaborated_type": actual["elaborated_type"],
                "declaration_kind": actual["declaration_kind"], "body_status": actual["body_status"],
                "quantifiers": ["All objects and inputs in the stated synthetic domain."],
                "hypotheses": [premise], "typeclass_instances": ["The exact synthetic structure instance."],
                "conclusion": "The precise synthetic conclusion under the retained premise.",
                "source_correspondence": "The current full type and frozen source retain the same quantifiers and scope.",
                "body_read_scope": "Full actual type, body identity and source application; no proof AST audit.",
            }
        self.cases = []
        for question in self.contract["counterexample_questions"]:
            finding = "The current independent synthetic answer preserves this exact boundary: " + question
            self.cases.append({
                "question": question, "declarations": list(self.contract["declarations"]),
                "mathematical_finding": finding, "disposition": "NO_CONFLICT_FOUND",
                "resolution": {
                    "mode": "CURRENT_REVIEW_CASE", "reviewer": copy.deepcopy(self.current),
                    "reviewed_at": "2026-11-17T10:19:00Z",
                    "snapshot_sha256": self.snapshot["snapshot_sha256"],
                    "environment_evidence": self.environment_ref,
                    "reviewed_source_bindings": dict(self.snapshot["files"]),
                },
            })
        decision = {
            "statement_track": "CONDITIONAL", "reasoned_comparison": self.argument,
            "accepted_scope": self.contract["accepted_scope"], "relation": "CONDITIONAL_ONLY",
            "added_hypotheses": [], "omitted_hypotheses": [], "weakened_conclusions": [],
            "restricted_domains": [], "definition_mismatches": [], "open_questions": [],
            "adversarial_cases": self.cases, "all_declared_consumers_checked": True,
            "premise_origin": {
                "mode": "SOURCE_CONDITIONAL", "retained": [{
                    "source_hypothesis": premise, "citation_index": 0,
                    "formal_hypotheses": {name: [premise] for name in formal}}],
                "added": [], "wider_source_context": [],
                "scope_explanation": "The exact synthetic source premise is retained and no mathematical result is certified.",
            },
        }
        self.dossier.update(
            **self.scope, schema=sem.BOUNDED_DOSSIER_SCHEMA,
            formal_interpretation=formal, critical_definitions={},
            source_reconstruction={"hypotheses": [premise], "citations": [self.source_ref]},
            mathematical_adjudication=decision)
        self.dossier["review"]["artifact"] = self.put(
            "current_review.md", self.argument + "\n" + "\n".join(
                case["question"] + "\n" + case["mathematical_finding"] for case in self.cases))
        self.refresh()

    def refresh(self):
        super().refresh()
        for reference in (self.parent_ref, self.consumer_ref):
            self.main["reviewed_artifacts"].append({
                "reference": reference, "mode": "FULL_TEXT",
                "human_scope": "Complete synthetic current source, matched to the case and formal environment."})
        self.acceptance["main_review"] = self.put("main_review.json", self.main)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            payload = json.loads(conn.execute(
                "SELECT payload FROM events WHERE event_id=100").fetchone()[0])
            payload["main_review"] = self.acceptance["main_review"]
            conn.execute("UPDATE events SET payload=? WHERE event_id=100", (json.dumps(payload),))

    def check_current(self):
        self.refresh()
        sem._bounded_formal(self.dossier, self.contract, self.environment)
        sem._challenges(self.root, self.dossier, self.contract, self.snapshot)
        context = sem._read_ledger(self.root, self.dossier, self.contract, self.acceptance)
        sem._official_review(self.root, self.acceptance, self.dossier, self.main,
                             self.contract, self.snapshot, context)
        return context


class CurrentSemanticContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parent = os.environ.get("FPG_CURRENT_SEMANTIC_TEST_DIR")
        cls.temporary = tempfile.TemporaryDirectory(dir=parent, prefix="semantic-fixture-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.addClassCleanup(setattr, paid, "OUT", paid.OUT)
        cls.addClassCleanup(setattr, paid, "sem", paid.sem)
        paid.OUT = Path(cls.temporary.name)
        paid.sem = sem

    @classmethod
    def tearDownClass(cls):
        gc.collect()  # Existing fixture uses transaction contexts; close unreachable SQLite handles.
        # Class cleanups restore shared globals before deleting the temporary tree.

    def fixture(self):
        return CurrentFixture(self._testMethodName)

    def test_01_current_cases_and_existing_types_reach_real_official_review(self):
        fx = self.fixture()
        context = fx.check_current()
        self.assertIn("2026-11-17T10:19:00Z", context["current_action_times"])
        self.assertFalse(any(case["resolution"]["mode"] == "NEW_FINDING" for case in fx.cases))

        # This historical literal shape is tested in memory, never rewritten as a new large receipt.

    def test_03_historical_paid_case_cannot_be_relabelled_after_source_change(self):
        fx = paid.Fixture(self._testMethodName)
        fx.snapshot["files"]["F/Parent.lean"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "SOURCE_OR_L2_STALE:PAID_REVIEW_CASE"):
            sem._historical_case(fx.root, fx.resolution, fx.case, fx.dossier, fx.contract, fx.snapshot)

    def test_04_fake_current_run_is_rejected_by_actual_official_participant(self):
        fx = self.fixture()
        fx.current["run_id"] = "R-INVENTED"
        for case in fx.cases:
            case["resolution"]["reviewer"] = copy.deepcopy(fx.current)
        with self.assertRaisesRegex(ValueError, "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:CLAIM"):
            fx.check_current()

    def test_05_actual_claim_window_rejects_earlier_current_reads(self):
        fx = self.fixture()
        fx.sql("UPDATE events SET ts=? WHERE event_id=?",
               ("2026-11-17T10:18:30Z", fx.current["claim_event_id"]))
        with self.assertRaisesRegex(ValueError, "CURRENT_REVIEW_ACTION_OUTSIDE_RUN"):
            fx.check_current()

    def test_06_missing_required_question_is_rejected(self):
        fx = self.fixture()
        fx.cases.pop()
        with self.assertRaisesRegex(ValueError, "COUNTERCHALLENGE_SCOPE"):
            fx.check_current()

    def test_07_duplicate_or_unrelated_question_is_rejected(self):
        for label in ("duplicate", "unrelated"):
            with self.subTest(label=label):
                fx = self.fixture()
                fx.cases[-1]["question"] = fx.cases[0]["question"] if label == "duplicate" else "Unrelated question"
                with self.assertRaisesRegex(ValueError, "COUNTERCHALLENGE_MISSING_DUPLICATE_OR_UNRELATED"):
                    fx.check_current()

    def test_08_current_no_conflict_does_not_close_a_real_finding(self):
        for required in (None, True):
            with self.subTest(required=required):
                fx = self.fixture()
                fx.dossier["new_findings"] = [{
                    "id": "REAL-OPEN", "question": "A genuinely raised separate mathematical issue.",
                    "required_question": fx.cases[0]["question"] if required else None,
                    "declarations": list(fx.contract["declarations"]),
                    "finding": "This synthetic actionable issue has no actual response or closure.",
                    "raised_at": "2026-11-17T10:18:30Z", "response_required": True}]
                with self.assertRaisesRegex(ValueError, "NEW_FINDING_REQUIRED_COVERAGE_INCOMPLETE|NEW_FINDING_RESPONSE_OR_CLOSURE_MISSING"):
                    fx.check_current()

    def test_09_unknown_disposition_or_unbound_answer_is_rejected(self):
        for label in ("unknown", "unbound"):
            with self.subTest(label=label):
                fx = self.fixture()
                if label == "unknown":
                    fx.cases[0]["disposition"] = "UNKNOWN"
                else:
                    fx.cases[0]["mathematical_finding"] = "A newly substituted answer never written in the actual review artifact."
                with self.assertRaisesRegex(ValueError, "SEMANTIC_COUNTEREXAMPLE_OR_UNKNOWN|CURRENT_CASE_ACTUAL_ARGUMENT"):
                    fx.check_current()

    def test_10_current_case_source_or_environment_drift_is_rejected(self):
        for label in ("source", "environment", "snapshot", "actual_source"):
            with self.subTest(label=label):
                fx = self.fixture()
                resolution = fx.cases[0]["resolution"]
                if label == "source":
                    resolution["reviewed_source_bindings"]["F/Parent.lean"] = "f" * 64
                elif label == "environment":
                    resolution["environment_evidence"] = dict(fx.environment_ref, path="different.json")
                elif label == "snapshot":
                    resolution["snapshot_sha256"] = "f" * 64
                else:
                    (fx.root / "F/Parent.lean").write_text("Changed actual source", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "SOURCE_OR_L2_STALE:CURRENT_CASE|EVIDENCE_BINDING"):
                    fx.check_current()

    def test_11_missing_or_partial_current_source_read_is_rejected(self):
        for label in ("missing", "partial"):
            with self.subTest(label=label):
                fx = self.fixture()
                if label == "missing":
                    fx.entries.pop()
                else:
                    fx.entries[-1]["returned_complete"] = False
                with self.assertRaisesRegex(ValueError, "CURRENT_CASE_READ_COVERAGE_OR_ORDER"):
                    fx.check_current()

    def test_12_case_cannot_precede_its_actual_complete_type_read(self):
        fx = self.fixture()
        fx.cases[0]["resolution"]["reviewed_at"] = "2026-11-17T10:15:30Z"
        with self.assertRaisesRegex(ValueError, "CURRENT_CASE_READ_COVERAGE_OR_ORDER"):
            fx.check_current()






    def test_18_existing_v1_types_and_current_case_audit_remain_bounded(self):
        fx = self.fixture()
        fx.check_current()
        dossier = (fx.root / "dossier.json").read_bytes()
        self.assertLess(len(dossier), 30000)
        for name, actual in fx.environment["declarations"].items():
            record = fx.dossier["formal_interpretation"][name]
            self.assertEqual(record["schema"], "MATH_ASSET_BOUNDED_FORMAL_BINDING_V1")
            self.assertEqual(record["elaborated_type"], actual["elaborated_type"])
            self.assertEqual(record["type_sha256"], actual["type_sha256"])
            self.assertNotIn("type_reference", record)



class SemanticDossierPartsTests(unittest.TestCase):
    """Lossless wire partitioning, with the existing real synthetic L4 fixture."""

    MANIFEST = "MATH_ASSET_SEMANTIC_DOSSIER_PARTS_V1"
    PART = "MATH_ASSET_SEMANTIC_DOSSIER_PART_V1"

    @classmethod
    def setUpClass(cls):
        CurrentSemanticContractTests.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        gc.collect()

    def setUp(self):
        self.root = Path(self.temporary.name) / self._testMethodName
        self.root.mkdir()

    def put(self, path, value):
        raw = value if isinstance(value, bytes) else (
            json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        return {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}

    def complete(self, schema=None):
        return {
            "schema": schema or sem.BOUNDED_DOSSIER_SCHEMA,
            "profile": sem.PROFILE, "asset_id": "SYNTHETIC-PARTS",
            "contract_sha256": "a" * 64, "snapshot_sha256": "b" * 64,
            "statement_track": "CONDITIONAL", "accepted_scope": "Same original G; p includes 2.",
            "identities": {"authors": ["fixture-author"], "reviewer": "fixture-reviewer"},
            "review": {"prior_exposure": ["Explicit synthetic exposure"], "shared_host": True},
            "source_reconstruction": {"conclusion": "同一原群，所有素数。", "hypotheses": ["H"]},
            "formal_interpretation": {"F.main": {"elaborated_type": "∀ x, P x", "optional": None}},
            "critical_definitions": {"W": {"same_object": True}},
            "mathematical_adjudication": {"adversarial_cases": [
                {"question": "Boundary %d" % i, "resolution": {"mode": "CURRENT_REVIEW_CASE"}}
                for i in range(8)]},
            "consumers": [{"declaration": "F.consumer", "uses": ["F.main"]}],
            "new_findings": [], "challenges": [],
        }

    def split(self, dossier=None, count=2):
        dossier = copy.deepcopy(self.complete() if dossier is None else dossier)
        keys = list(dossier)
        refs = [self.put("wire/part-%d.json" % i, {
            "schema": self.PART, "sections": {key: dossier[key] for key in keys[i::count]}})
            for i in range(count)]
        return dossier, {"schema": self.MANIFEST,
                         "canonical_sha256": sem.canonical_hash(dossier), "parts": refs}

    def read(self, manifest):
        ref = self.put("wire/manifest.json", manifest)
        return sem._read_semantic_dossier(self.root, ref)

    def part(self, manifest, index=0):
        return json.loads((self.root / manifest["parts"][index]["path"]).read_text(encoding="utf-8"))

    def replace_part(self, manifest, value, index=0):
        manifest["parts"][index] = self.put(manifest["parts"][index]["path"], value)

    def rejected(self, manifest, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.read(manifest)

    def test_01_legacy_plain_preserves_both_schema_objects(self):
        for schema in (sem.DOSSIER_SCHEMA, sem.BOUNDED_DOSSIER_SCHEMA):
            with self.subTest(schema=schema):
                dossier = self.complete(schema)
                ref = self.put("plain.json", dossier)
                actual, refs = sem._read_semantic_dossier(self.root, ref)
                self.assertEqual(actual, dossier)
                self.assertEqual(refs, [])
                self.assertEqual(sem._semantic_dossier(self.root, ref), dossier)

    def test_02_historical_plain_over_30000_bytes_keeps_old_route(self):
        dossier = self.complete()
        dossier["source_reconstruction"]["conclusion"] = "h" * 31000
        ref = self.put("historical.json", dossier)
        self.assertGreater((self.root / ref["path"]).stat().st_size, 30000)
        self.assertEqual(sem._read_semantic_dossier(self.root, ref), (dossier, []))

    def test_03_two_and_eight_parts_restore_large_unicode_payload_exactly(self):
        for schema in (sem.DOSSIER_SCHEMA, sem.BOUNDED_DOSSIER_SCHEMA):
            for count in (2, 8):
                with self.subTest(schema=schema, count=count):
                    dossier = self.complete(schema)
                    dossier["source_reconstruction"]["conclusion"] = "原群：" + "s" * 17000
                    dossier["formal_interpretation"]["F.main"]["elaborated_type"] = "∀ x, " + "t" * 17000
                    self.assertGreater(len(json.dumps(dossier).encode()), 30000)
                    expected, manifest = self.split(dossier, count)
                    frozen = copy.deepcopy(manifest)
                    actual, refs = self.read(manifest)
                    self.assertEqual(actual, expected)
                    self.assertEqual(refs, manifest["parts"])
                    self.assertEqual(manifest, frozen)
                    self.assertEqual(sem.canonical_hash(actual), sem.canonical_hash(expected))
                    self.assertTrue(all((self.root / r["path"]).stat().st_size < 30000 for r in refs))
                    self.assertEqual(sem._semantic_dossier(
                        self.root, self.put("wire/manifest.json", manifest)), expected)

    def test_04_canonical_digest_mismatch_cannot_rebind_changed_content(self):
        _, manifest = self.split()
        manifest["canonical_sha256"] = "f" * 64
        self.rejected(manifest, "SEMANTIC_PARTS_CONTENT_CHANGED")
        manifest["canonical_sha256"] = "not-a-sha256"
        self.rejected(manifest, "SEMANTIC_PARTS_CANONICAL_SHA")

    def test_05_manifest_and_part_tampering_are_bound_to_actual_bytes(self):
        for target in ("manifest", "part"):
            with self.subTest(target=target):
                _, manifest = self.split()
                ref = self.put("wire/manifest.json", manifest)
                path = self.root / (ref["path"] if target == "manifest" else manifest["parts"][0]["path"])
                path.write_bytes(path.read_bytes() + b" ")
                with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING"):
                    sem._read_semantic_dossier(self.root, ref)

    def test_06_repeated_top_level_section_is_rejected_even_when_equal(self):
        _, manifest = self.split()
        first, second = self.part(manifest), self.part(manifest, 1)
        key = next(iter(first["sections"]))
        second["sections"][key] = copy.deepcopy(first["sections"][key])
        self.replace_part(manifest, second, 1)
        self.rejected(manifest, "SEMANTIC_PART_FIELD_SCOPE_OR_DUPLICATE")

    def test_07_every_original_top_level_field_is_required(self):
        for key in self.complete():
            with self.subTest(missing=key):
                _, manifest = self.split()
                for index in range(2):
                    part = self.part(manifest, index)
                    if key in part["sections"]:
                        del part["sections"][key]
                        self.replace_part(manifest, part, index)
                self.rejected(manifest, "SEMANTIC_PARTS_INCOMPLETE")

    def test_08_unrecognized_top_level_field_is_not_silently_dropped(self):
        _, manifest = self.split()
        part = self.part(manifest)
        part["sections"]["invented_extra_scope"] = {"trusted": True}
        self.replace_part(manifest, part)
        self.rejected(manifest, "SEMANTIC_PART_FIELD_SCOPE_OR_DUPLICATE")

    def test_09_empty_or_nonobject_part_sections_are_rejected(self):
        for value in ({}, [], None):
            with self.subTest(value=value):
                _, manifest = self.split()
                part = self.part(manifest)
                part["sections"] = value
                self.replace_part(manifest, part)
                self.rejected(manifest, "SEMANTIC_PART_FIELD_SCOPE_OR_DUPLICATE|SEMANTIC_PART_SECTIONS")

    def test_10_duplicate_part_path_is_rejected(self):
        _, manifest = self.split()
        manifest["parts"].append(copy.deepcopy(manifest["parts"][0]))
        self.rejected(manifest, "SEMANTIC_PART_PATH_SCOPE_OR_DUPLICATE")

    def test_11_nested_manifest_is_not_recursively_expanded(self):
        _, manifest = self.split()
        nested = copy.deepcopy(manifest)
        manifest["parts"][0] = self.put("wire/nested.json", nested)
        self.rejected(manifest, "SEMANTIC_PART_FIELDS|SEMANTIC_PART_SCHEMA")

    def test_12_parts_must_be_files_in_the_same_directory(self):
        for path in ("other/part.json", "wire/child/part.json", "part.json", "wire/directory"):
            with self.subTest(path=path):
                _, manifest = self.split()
                value = self.part(manifest)
                if path.endswith("/directory"):
                    (self.root / path).mkdir(exist_ok=True)
                    reference = {"path": path, "sha256": "c" * 64}
                else:
                    reference = self.put(path, value)
                manifest["parts"][0] = reference
                with self.assertRaises(ValueError):
                    self.read(manifest)

    def test_13_reference_cannot_escape_the_owned_root(self):
        _, manifest = self.split()
        outside = self.root.parent / (self._testMethodName + "-outside.json")
        raw = (json.dumps(manifest) + "\n").encode()
        outside.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        for path in ("../" + outside.name, str(outside.resolve())):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    sem._read_semantic_dossier(self.root, {"path": path, "sha256": digest})
        for path in ("../" + outside.name, str(outside.resolve())):
            with self.subTest(part_path=path):
                _, manifest = self.split()
                manifest["parts"][0] = {"path": path, "sha256": digest}
                with self.assertRaises(ValueError):
                    self.read(manifest)

    def test_14_envelope_fields_and_payload_schema_are_strict(self):
        for target in ("manifest_extra", "manifest_missing", "part_extra", "part_missing",
                       "reference_extra", "reference_missing", "part_schema", "payload_schema"):
            with self.subTest(target=target):
                dossier, manifest = self.split()
                if target == "manifest_extra":
                    manifest["trusted"] = True
                elif target == "manifest_missing":
                    del manifest["canonical_sha256"]
                elif target.startswith("reference_"):
                    ref = manifest["parts"][0]
                    if target.endswith("extra"):
                        ref["optional"] = True
                    else:
                        del ref["sha256"]
                elif target == "payload_schema":
                    dossier["schema"] = "INVENTED-PAYLOAD-SCHEMA"
                    _, manifest = self.split(dossier)
                else:
                    part = self.part(manifest)
                    if target == "part_extra":
                        part["optional"] = True
                    elif target == "part_missing":
                        del part["sections"]
                    else:
                        part["schema"] = self.MANIFEST
                    self.replace_part(manifest, part)
                self.rejected(manifest, "SEMANTIC_PART")

    def test_15_part_count_is_two_through_eight(self):
        for count in (0, 1, 9):
            with self.subTest(count=count):
                _, manifest = self.split()
                manifest["parts"] = (manifest["parts"] * 5)[:count]
                self.rejected(manifest, "SEMANTIC_PARTS_COUNT")
        _, manifest = self.split()
        manifest["parts"] = {"not": "a list"}
        self.rejected(manifest, "SEMANTIC_PARTS_COUNT")

    def test_16_manifest_and_parts_require_utf8_without_bom_or_crlf(self):
        for target in ("manifest", "part"):
            for form in ("bom", "crlf", "invalid_utf8"):
                with self.subTest(target=target, form=form):
                    _, manifest = self.split()
                    ref = self.put("wire/manifest.json", manifest)
                    path = ref["path"] if target == "manifest" else manifest["parts"][0]["path"]
                    raw = (self.root / path).read_bytes()
                    raw = b"\xef\xbb\xbf" + raw if form == "bom" else (
                        raw.replace(b"\n", b"\r\n") if form == "crlf" else raw + b"\xff")
                    changed = self.put(path, raw)
                    if target == "manifest":
                        ref = changed
                    else:
                        manifest["parts"][0] = changed
                        ref = self.put("wire/manifest.json", manifest)
                    with self.assertRaises(ValueError):
                        sem._read_semantic_dossier(self.root, ref)

    def test_17_wire_budget_accepts_29999_and_rejects_30000_bytes(self):
        for target in ("manifest", "part"):
            for size in (29999, 30000):
                with self.subTest(target=target, bytes=size):
                    dossier, manifest = self.split()
                    ref = self.put("wire/manifest.json", manifest)
                    path = ref["path"] if target == "manifest" else manifest["parts"][0]["path"]
                    raw = (self.root / path).read_bytes()
                    changed = self.put(path, raw + b" " * (size - len(raw)))
                    self.assertEqual((self.root / path).stat().st_size, size)
                    if target == "manifest":
                        ref = changed
                    else:
                        manifest["parts"][0] = changed
                        ref = self.put("wire/manifest.json", manifest)
                    if size == 29999:
                        self.assertEqual(sem._read_semantic_dossier(self.root, ref)[0], dossier)
                    else:
                        with self.assertRaisesRegex(ValueError, "SEMANTIC_PART.*WIRE"):
                            sem._read_semantic_dossier(self.root, ref)

    def test_18_duplicate_json_keys_cannot_hide_alternate_content(self):
        for target in ("manifest", "part"):
            with self.subTest(target=target):
                _, manifest = self.split()
                ref = self.put("wire/manifest.json", manifest)
                path = ref["path"] if target == "manifest" else manifest["parts"][0]["path"]
                raw = (self.root / path).read_bytes()
                changed = self.put(path, raw.replace(
                    b'{"schema":', b'{"schema":"DUPLICATE-KEY","schema":', 1))
                if target == "manifest":
                    ref = changed
                else:
                    manifest["parts"][0] = changed
                    ref = self.put("wire/manifest.json", manifest)
                with self.assertRaises(ValueError):
                    sem._read_semantic_dossier(self.root, ref)

    def official_fixture(self, mode):
        fx = CurrentFixture(self._testMethodName)
        fx.dossier["consumers"] = []
        fx.refresh()
        self.root = fx.root
        sem._bounded_formal(fx.dossier, fx.contract, fx.environment)
        sem._challenges(fx.root, fx.dossier, fx.contract, fx.snapshot)
        context = sem._read_ledger(fx.root, fx.dossier, fx.contract, fx.acceptance)
        _, manifest = self.split(fx.dossier)
        reference = self.put("wire/manifest.json", manifest)
        previous = fx.acceptance["semantic_dossier"]
        fx.acceptance["semantic_dossier"] = reference
        fx.main["semantic_dossier"] = reference
        for item in fx.main["reviewed_artifacts"]:
            if item["reference"] == previous:
                item["reference"] = reference
        refs = manifest["parts"][:-1] if mode == "MISSING" else manifest["parts"]
        for ref in refs:
            fx.main["reviewed_artifacts"].append({
                "reference": ref,
                "mode": "FULL_BYTES_DISCLOSED_HUMAN_SCOPE" if mode == "BYTES" else "FULL_TEXT",
                "human_scope": "Complete synthetic segment, with its original mathematical content."})
        fx.acceptance["main_review"] = fx.put("main_review.json", fx.main)
        with closing(sqlite3.connect(fx.db)) as conn, conn:
            payload = json.loads(conn.execute("SELECT payload FROM events WHERE event_id=100").fetchone()[0])
            payload["semantic_dossier"] = reference
            payload["main_review"] = fx.acceptance["main_review"]
            conn.execute("UPDATE events SET payload=? WHERE event_id=100", (json.dumps(payload),))
        self.assertLess(fx.db.stat().st_size, 1 << 20)
        return fx, context

    def official_check(self, fx, context):
        dossier = sem._semantic_dossier(fx.root, fx.acceptance["semantic_dossier"])
        self.assertEqual(dossier, fx.dossier)
        return sem._official_review(fx.root, fx.acceptance, dossier, fx.main,
                                    fx.contract, fx.snapshot, context)

    def test_19_main_missing_one_part_is_rejected(self):
        fx, context = self.official_fixture("MISSING")
        with self.assertRaisesRegex(ValueError, "MAIN_ACTUAL_READ_COVERAGE_INCOMPLETE"):
            self.official_check(fx, context)

    def test_20_main_bytes_only_part_read_is_rejected(self):
        fx, context = self.official_fixture("BYTES")
        with self.assertRaisesRegex(ValueError, "MAIN_FULL_MATHEMATICAL_REVIEW_REQUIRED"):
            self.official_check(fx, context)

    def test_21_main_full_text_reads_of_all_parts_pass_actual_review_gate(self):
        fx, context = self.official_fixture("FULL_TEXT")
        self.assertIsNone(self.official_check(fx, context))

if __name__ == "__main__":
    unittest.main()
