"""Registered selection tests with real private registry and SQLite Main anchors.

The old adapter fixture makes original native execution an explicit unit seam.
Registration, reference hashes, protected paths, exact selection and current
source/artifact reads below use production functions. No theorem is certified.
"""
from __future__ import annotations

from contextlib import closing
import copy
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import archived_review_authority as archive
import build_input_manifest as inputs
import lineage_evidence as lineage
import theorem_tree_lineage as lineage_public
import test_ancestor_kernel as kernel_fixtures
from test_current_native_asset_adapters import CompanionAdapterTests


class RegisteredCompanionTests(unittest.TestCase):
    def setUp(self):
        self.base = CompanionAdapterTests()
        self.base.setUp()
        self.base.env["_static_archived_review_authority"] = archive
        self.addCleanup(self.base.doCleanups)
        self.root = self.base.root
        self.prefix = "work/session/R11-20261117/main/fixture/"
        self.environment_ref = self.register()

    def register(self, inspection=None, *, ancestor_kernel=None):
        """Actual private files and Main event, not a mocked registered verdict."""
        b = self.base
        def semantic_reference(name, value):
            return {k: v for k, v in b.write(self.prefix + name, value).items()
                    if k in {"path", "sha256"}}
        inspection = copy.deepcopy(b.spec if inspection is None else inspection)
        self.envelope = {"schema": "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1",
            "asset_id": b.contract["asset_id"],
            "contract_sha256": archive.s.canonical_hash(b.contract),
            "specification": {"inspection": inspection},
            "environment": {"inspection": {"cached_paid": True,
                "observation": {"cannot_substitute_for_native": True}}}}
        if ancestor_kernel is not None:
            self.envelope["specification"]["ancestor_kernel"] = ancestor_kernel
        environment_ref = semantic_reference("environment.json", self.envelope)
        main = {"main_task_id": "TASK-SYNTHETIC-MAIN", "main_run_id": "RUN-SYNTHETIC-MAIN"}
        main_ref = semantic_reference("review.json", main)
        dossier_ref = semantic_reference("dossier.json", {"fixture_only": True})
        acceptance = {"schema": "MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1",
            "asset_id": b.contract["asset_id"],
            "contract_sha256": archive.s.canonical_hash(b.contract),
            "snapshot_sha256": "d" * 64, "main_event_id": 37,
            "main_review": main_ref, "semantic_dossier": dossier_ref,
            "environment_evidence": environment_ref}
        acceptance_ref = semantic_reference("acceptance.json", acceptance)
        registry = {"schema": archive.s.ACCEPTANCE_SCHEMA, "profile": archive.s.PROFILE,
            "asset_id": b.contract["asset_id"], "acceptance": acceptance_ref}
        b.write("docs/registry/base_certificates.jsonl", inputs.canonical(registry) + b"\n")
        anchor = {"kind": "MATH_ASSET_MAIN_REVIEW_V2", "asset_id": b.contract["asset_id"],
            "profile": archive.s.PROFILE, "contract_sha256": acceptance["contract_sha256"],
            "snapshot_sha256": acceptance["snapshot_sha256"], "semantic_dossier": dossier_ref,
            "environment_evidence": environment_ref, "main_review": main_ref,
            "decision": "ACCEPT_EXACT_SCOPE"}
        path = self.root / ".coord/state.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS events(event_id INTEGER PRIMARY KEY,ts TEXT,"
                         "event_type TEXT,task_id TEXT,run_id TEXT,agent TEXT,payload TEXT)")
            conn.execute("DELETE FROM events")
            conn.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)", (37,
                "2026-11-28T00:00:00+00:00", "PROGRESS", main["main_task_id"],
                main["main_run_id"], "MAIN", inputs.canonical(anchor).decode()))
            conn.commit()
        self.assertLess(path.stat().st_size, 1024 * 1024)
        self.environment_ref = environment_ref
        return environment_ref

    def consume(self):
        return self.base.consume(registered_environment=self.environment_ref)

    def test_real_anchor_rechecks_native_and_ignores_persisted_observation(self):
        self.assertTrue(archive.registered_environment(self.root, self.base.contract, self.environment_ref))
        result = self.consume()
        self.assertIs(result["observation"], self.base.observation)
        self.assertNotEqual(result["observation"], self.envelope["environment"]["inspection"]["observation"])
        self.assertEqual(len(self.base.calls), 1)
        self.assertTrue(result["inspection_only_not_fresh_replay"])

    def test_forged_reference_contract_or_main_anchor_fails_before_native(self):
        original = self.environment_ref
        self.environment_ref = dict(original, sha256="f" * 64)
        with self.assertRaisesRegex(ValueError, "SIGNED_INSPECTION_REQUIRED"):
            self.consume()
        self.environment_ref = original
        self.base.contract["unaccepted_change"] = True
        with self.assertRaisesRegex(ValueError, "ARCHIVED_KERNEL_REGISTERED_CONTRACT"):
            self.consume()
        del self.base.contract["unaccepted_change"]
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn:
            conn.execute("UPDATE events SET agent='WORKER' WHERE event_id=37")
            conn.commit()
        with self.assertRaisesRegex(ValueError, "ARCHIVED_KERNEL_OFFICIAL_MAIN_ANCHOR"):
            self.consume()
        self.assertEqual(self.base.calls, [])

    def test_another_signed_inspection_or_changed_envelope_is_rejected(self):
        changed = dict(self.base.spec, build_id="B-other-observer")
        self.register(changed)
        with self.assertRaisesRegex(ValueError, "SIGNED_INSPECTION_SUBSTITUTION"):
            self.consume()
        self.register()
        self.base.write(self.environment_ref["path"], {"changed_after_registration": True})
        with self.assertRaises(ValueError):
            self.consume()
        self.assertEqual(self.base.calls, [])

    def test_registered_binding_cannot_bypass_changed_source_or_current_artifact(self):
        self.base.write(self.base.source["path"], b"changed composite source\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()
        self.base.write(self.base.source["path"], b"exact composite source\n")
        artifact = self.base.write(".lake/build/lib/lean/FinitePGroups/Fixture.olean", b"original artifact")
        original_native = self.base.env["qualified_observe_context"]
        def check_current_artifact(*args, **kwargs):
            inputs.read_bound(self.root, artifact)
            return original_native(*args, **kwargs)
        self.base.env["qualified_observe_context"] = check_current_artifact
        self.base.write(artifact["path"], b"changed current artifact")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_native_gate_failure_survives_valid_registration(self):
        attempted = []
        def refuse(*args, **kwargs):
            attempted.append(True)
            raise ValueError("ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED")
        self.base.env["qualified_observe_context"] = refuse
        with self.assertRaisesRegex(ValueError, "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED"):
            self.consume()
        self.assertEqual(attempted, [True])

    def test_legacy_renderer_keeps_same_signed_selection_check(self):
        self.assertIs(lineage_public.actual_inspection, lineage.actual_inspection)
        limits = {name: 8 for name in sorted(lineage.inspection_contract.LIMIT_KEYS)}
        renderer = self.base.write("tools/coordinator/theorem_tree.py",
            Path(lineage._static_theorem_tree.__file__).read_bytes())
        specification = {"renderer": renderer, "limits": limits,
                         "rendering_limit_order": list(limits)}
        self.register(specification)
        template = "__IMPORTS__\n__EXPORTS__\n__SCOPE__\n__MAX_DECLARATIONS__\n"
        rendered = lineage._render_inspection_source(
            self.root, self.base.contract, specification, self.environment_ref,
            template, ["A.foo"], ["A"])
        self.assertEqual(rendered, 'import A\n#["A.foo".toName]\n#["A".toName]\n8\n')
        with self.assertRaisesRegex(ValueError, "SIGNED_INSPECTION_SUBSTITUTION"):
            lineage._render_inspection_source(
                self.root, self.base.contract,
                dict(specification, renderer=self.base.implementations["renderer"]),
                self.environment_ref, template, ["A.foo"], ["A"])
        self.assertEqual(self.base.calls, [])


class RegisteredKernelDispatchTests(unittest.TestCase):
    """Exercise real registered dispatch and current parser; native/input providers are unit seams."""

    def setUp(self):
        self.registration = RegisteredCompanionTests()
        self.registration.setUp()
        self.addCleanup(self.registration.doCleanups)
        self.base = self.registration.base
        self.root = self.registration.root
        self.kernel = archive.k
        self.prefix = self.registration.prefix + "kernel-"
        for path in self.kernel.IMPLEMENTATION_PATHS[1:]:
            self.base.write(path, (Path(self.kernel.__file__).parent / Path(path).name).read_bytes())
        query, self.modules, self.rows = kernel_fixtures.make_replay(
            *kernel_fixtures.fixture(self.kernel.query_with_chunked_encoding(kernel_fixtures.query())))
        self.query = self.kernel.query_with_compact_wire(query)
        self.before = {"schema": self.kernel.SNAPSHOT_SCHEMA_V2,
            "implementation": [self.kernel.file_ref(self.root, self.root / p)
                               for p in self.kernel.IMPLEMENTATION_PATHS[1:]]}
        self.current = {"artifacts_by_module": {}, "root_inputs": [], "module_sources": {},
            "toolchain_artifacts": [], "relevant_sha256": "c" * 64, "packages": {}}
        self.prepare()

    def prepare(self, before=None, after=None, query=None):
        before = copy.deepcopy(self.before if before is None else before)
        after = copy.deepcopy(before if after is None else after)
        before_ref = self.base.write(self.prefix + "before.json", before)
        after_ref = self.base.write(self.prefix + "after.json", after)
        render_query = dict(self.query, before_snapshot_sha256=before_ref["sha256"])
        query = copy.deepcopy(render_query if query is None else query)
        query["before_snapshot_sha256"] = before_ref["sha256"]
        query_ref = self.base.write(self.prefix + "query.json", query)
        template = (self.root / self.kernel.template_path(render_query)).read_text(encoding="utf-8")
        target = self.base.write(self.prefix + "replay.lean",
            self.kernel.render_target(template, render_query).encode())
        stdout = self.base.write(self.prefix + "stdout",
            kernel_fixtures.CompactWireTests().encoded(render_query, self.modules, self.rows))
        self.evidence_ref = self.base.write(self.prefix + "evidence.json", {
            "schema": self.kernel.EVIDENCE_SCHEMA, "query": query_ref, "target": target,
            "before": before_ref, "after": after_ref, "build_id": "B-fixture-modern"})
        self.environment_ref = self.registration.register(ancestor_kernel=self.evidence_ref)
        self.native = {"stdout": stdout, "metadata": {},
            "row": {"build_id": "B-fixture-modern", "task_id": "FIXTURE", "run_id": "FIXTURE"},
            "terminal": {"original_wait": {"fixture": True}, "resource_observation": {}, "controller": {}},
            "build_pass_event": {"fixture": True}, "controller_drift": []}

    def consume(self):
        return archive.kernel_result(self.root, self.base.contract,
            self.registration.envelope["specification"], self.environment_ref)

    def test_v3_template_snapshot_calls_real_current_validator(self):
        k = self.kernel
        with patch.object(k, "validate_native_build", return_value=self.native) as native, \
                patch.object(k, "validate_input_snapshots", return_value=self.current) as current, \
                patch.object(k, "validate_result", wraps=k.validate_result) as validator, \
                patch.object(archive, "_implementation",
                             side_effect=AssertionError("modern protocol entered legacy renderer")):
            result = self.consume()
        validator.assert_called_once_with(self.root, self.evidence_ref)
        native.assert_called_once()
        current.assert_called_once()
        self.assertEqual(len(result["declarations"]), 3)
        self.assertEqual(result["actual_build"]["build_id"], "B-fixture-modern")
        self.assertIs(result["current_inputs"]["module_sources"], self.current["module_sources"])
        self.assertTrue(result["fresh_kernel_replay"])
        self.assertNotIn("archived_implementation", result)
        self.assertNotIn("cached_paid", result)

    def test_modern_vector_or_authority_changes_never_fall_back(self):
        k = self.kernel
        variants = []
        for key, value in (("path", k.IMPLEMENTATION_PATHS[0]),
                           ("sha256", "f" * 64), ("bytes", 1)):
            altered = copy.deepcopy(self.before)
            altered["implementation"][0][key] = value
            variants.append((key, altered, copy.deepcopy(altered), None))
        altered = copy.deepcopy(self.before)
        altered["implementation"].reverse()
        variants.append(("order", altered, copy.deepcopy(altered), None))
        after = copy.deepcopy(self.before)
        after["implementation"][1]["sha256"] = "e" * 64
        variants.append(("before-after", self.before, after, None))
        after = dict(self.before, schema=k.SNAPSHOT_SCHEMA)
        variants.append(("mixed-snapshot-schema", self.before, after, None))
        query = dict(self.query, schema=k.QUERY_SCHEMA_V2)
        del query["wire_encoding"]
        variants.append(("query-version", self.before, self.before, query))
        for label, before, after, query in variants:
            with self.subTest(mutation=label):
                self.prepare(before, after, query)
                with patch.object(k, "validate_result", wraps=k.validate_result) as validator, \
                        patch.object(archive, "_implementation",
                                     side_effect=AssertionError("invalid modern vector used legacy fallback")):
                    with self.assertRaisesRegex(k.AncestorKernelError,
                                                "ARCHIVED_KERNEL_CURRENT_TEMPLATE_VECTOR"):
                        self.consume()
                    validator.assert_not_called()
        self.prepare()
        self.environment_ref = dict(self.environment_ref, sha256="f" * 64)
        with patch.object(k, "validate_result", wraps=k.validate_result) as validator:
            self.assertIsNone(self.consume())
            validator.assert_not_called()
        self.prepare()
        with patch.object(k, "validate_native_build",
                          side_effect=k.AncestorKernelError("ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED")), \
                patch.object(k, "validate_result", wraps=k.validate_result) as validator, \
                patch.object(archive, "_implementation",
                             side_effect=AssertionError("native refusal used legacy fallback")):
            with self.assertRaisesRegex(k.AncestorKernelError, "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED"):
                self.consume()
            validator.assert_called_once_with(self.root, self.evidence_ref)
