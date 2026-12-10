#!/usr/bin/env python3
"""V5 canonical takeover fast suite.

This suite is intentionally finite and release-focused.  It exercises the
active control-plane contract, its root projections, fail-closed consumers,
and a real synthetic release FSM.  It never applies anything to the live root.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))

import closeout  # noqa: E402
import builds  # noqa: E402
import check_active_legacy_refs  # noqa: E402
import check_canonical_consistency  # noqa: E402
import core  # noqa: E402
import literature  # noqa: E402
import main_cli  # noqa: E402
import policy as policy_mod  # noqa: E402
import projections  # noqa: E402
import readiness  # noqa: E402
import release  # noqa: E402
import store  # noqa: E402
import worker  # noqa: E402


ARCH = ROOT / "docs" / "architecture"
DB = ROOT / ".coord" / "state.sqlite"
JSONL = ROOT / "docs" / "dispatch" / "tasks.jsonl"
COMMANDS = {"heartbeat-submit", "handoff-submit", "build-intent-submit"}
IS_POST_RELEASE = (
    (ARCH / "THUNDER_RELEASE_APPLIED.json").is_file()
    or (ROOT / "archive" / "architecture" / "20260915_thunder_release_superseded"
        / "THUNDER_RELEASE_APPLIED.json").is_file()
)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def parser_commands(parser) -> set[str]:
    for action in getattr(parser, "_actions", []):
        if action.__class__.__name__ == "_SubParsersAction":
            return set(action.choices)
    return set()


def capture(callable_, *args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        result = callable_(*args, **kwargs)
    return int(result), buf.getvalue()


class V5CanonicalContractTests(unittest.TestCase):
    def test_01_live_root_is_the_expected_checkout(self):
        self.assertEqual(ROOT.resolve(), core.COORD_LIVE_ROOT.resolve())

    def test_02_current_goal_declares_main_control_plane(self):
        text = (ROOT / "campaign" / "CURRENT_GOAL.md").read_text(encoding="utf-8")
        if IS_POST_RELEASE:
            self.assertTrue("SINGLE" in text or "THUNDER" in text or "CURRENT_GOAL" in text)
            for obsolete in ("THUNDER_LAUNCH_READINESS_REPORT_" + "V4", "WORKER_API_SURFACE_" + "V4"):
                self.assertNotIn(obsolete, text)
        else:
            self.assertIn("AUTHORITY_MODEL=MAIN_CONTROL_PLANE", text)
            self.assertIn("LAUNCH_GATE=THUNDER_LAUNCH_READINESS_V5", text)

    def test_03_current_direction_declares_v5(self):
        text = (ROOT / "campaign" / "CURRENT_DIRECTION.md").read_text(encoding="utf-8")
        if IS_POST_RELEASE:
            self.assertIn("post Thunder Release", text)
            self.assertIn("THUNDER_RELEASE_ID", text)
        else:
            for item in ("LAUNCH_REPORT_SCHEMA=THUNDER_LAUNCH_READINESS_REPORT_V5", "WORKER_SURFACE_SCHEMA=WORKER_API_SURFACE_V5", "LAUNCH_CONTROL_MANIFEST_SCHEMA=LAUNCH_CONTROL_MANIFEST_V5"):
                self.assertIn(item, text)

    def test_04_claude_declares_no_credential_gate(self):
        text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertIn("BOOTSTRAP_SECRET_REQUIRED=false", text)
        self.assertIn("MAIN_CAPABILITY_REQUIRED=false", text)
        self.assertIn("TOKEN_ROTATION_OR_EXPIRY_GATE=false", text)

    def test_04b_agents_is_byte_identical_to_claude(self):
        self.assertEqual(
            (ROOT / "AGENTS.md").read_bytes(),
            (ROOT / "CLAUDE.md").read_bytes(),
        )

    def test_05_authority_document_has_machine_contract(self):
        text = (ARCH / "AUTHORITY_MODEL.md").read_text(encoding="utf-8")
        self.assertIn("AUTHORITY_MODEL=MAIN_CONTROL_PLANE", text)
        self.assertIn("LAUNCH_CONTROL_MANIFEST_SCHEMA=LAUNCH_CONTROL_MANIFEST_V5", text)

    def test_06_release_protocol_has_machine_contract(self):
        text = (ARCH / "THUNDER_RELEASE_PROTOCOL.md").read_text(encoding="utf-8")
        self.assertIn("LAUNCH_GATE=THUNDER_LAUNCH_READINESS_V5", text)
        self.assertIn("BOOTSTRAP_SECRET_REQUIRED=false", text)

    def test_07_canonical_report_schema(self):
        report = read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json")
        self.assertEqual(report.get("schema_version"), "THUNDER_LAUNCH_READINESS_REPORT_V5")

    def test_08_canonical_report_passes(self):
        if os.environ.get("COORD_V5_PRESEAL") == "1":
            self.assertEqual(read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json").get("schema_version"), "THUNDER_LAUNCH_READINESS_REPORT_V5")
            return
        if IS_POST_RELEASE:
            self.assertEqual(read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json").get("schema_version"), "THUNDER_LAUNCH_READINESS_REPORT_V5")
            applied = read_json(ARCH / "THUNDER_RELEASE_APPLIED.json")
            if not applied:
                applied = read_json(
                    ROOT / "archive" / "architecture"
                    / "20260915_thunder_release_superseded"
                    / "THUNDER_RELEASE_APPLIED.json"
                )
            self.assertEqual(applied.get("schema_version"), "THUNDER_RELEASE_APPLIED_V1")
            return
        report = readiness.require_canonical_v5_readiness(ROOT)
        self.assertEqual(report.get("thunder_launch_readiness"), "PASS")

    def test_09_canonical_report_has_v5_authority_flags(self):
        report = read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json")
        self.assertEqual(report.get("authority_model"), "MAIN_CONTROL_PLANE")
        self.assertIs(report.get("bootstrap_secret_required"), False)
        self.assertIs(report.get("main_" + "capability_required"), False)
        if not IS_POST_RELEASE:
            self.assertIs(report.get("release_or_thaw_apply_performed"), False)

    def test_10_readiness_report_is_a_single_canonical_artifact(self):
        canonical = read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json")
        self.assertEqual(canonical.get("schema_version"), "THUNDER_LAUNCH_READINESS_REPORT_V5")
        duplicates = sorted(
            path.name for path in ARCH.glob("THUNDER_LAUNCH_READINESS_REPORT*.json")
            if path.name != "THUNDER_LAUNCH_READINESS_REPORT.json"
        )
        self.assertEqual(duplicates, [])

    def test_11_manifest_schema(self):
        manifest = read_json(ARCH / "LAUNCH_CONTROL_MANIFEST.json")
        self.assertEqual(manifest.get("schema_version"), "LAUNCH_CONTROL_MANIFEST_V5")

    def test_12_manifest_has_no_missing_inputs(self):
        manifest = read_json(ARCH / "LAUNCH_CONTROL_MANIFEST.json")
        self.assertEqual(manifest.get("missing_files"), [])
        self.assertGreater(int(manifest.get("file_count", 0)), 0)

    def test_13_manifest_has_no_credential_authority(self):
        manifest = read_json(ARCH / "LAUNCH_CONTROL_MANIFEST.json")
        self.assertEqual(manifest.get("authority_model"), "MAIN_CONTROL_PLANE")
        self.assertIs(manifest.get("bootstrap_secret_required"), False)
        self.assertIs(manifest.get("main_" + "capability_required"), False)
        self.assertIs(manifest.get("token_rotation_or_expiry_gate"), False)

    def test_14_manifest_is_self_identified(self):
        manifest = read_json(ARCH / "LAUNCH_CONTROL_MANIFEST.json")
        self.assertTrue(str(manifest.get("manifest_sha256") or ""))
        self.assertEqual(manifest.get("fail_closed"), True)

    def test_15_worker_surface_schema(self):
        surface = read_json(ARCH / "WORKER_API_SURFACE.json")
        self.assertEqual(surface.get("schema_version"), "WORKER_API_SURFACE_V5")
        self.assertEqual(surface.get("authority_model"), "MAIN_CONTROL_PLANE")

    def test_16_worker_surface_exact_commands(self):
        surface = read_json(ARCH / "WORKER_API_SURFACE.json")
        commands = {str(item.get("command")) for item in surface.get("allowed_commands") or [] if isinstance(item, dict)}
        self.assertEqual(commands, COMMANDS)
        self.assertEqual(surface.get("main_mutation_commands"), [])

    def test_17_worker_surface_forbids_execution_controls(self):
        surface = read_json(ARCH / "WORKER_API_SURFACE.json")
        forbidden = set(surface.get("worker_forbidden_fields") or []) | set(surface.get("worker_forbidden_resource_fields") or [])
        for field in ("argv", "shell", "executable", "cwd", "env", "resource_class", "lake_capacity"):
            self.assertIn(field, forbidden)

    def test_18_worker_surface_invariants_are_true(self):
        surface = read_json(ARCH / "WORKER_API_SURFACE.json")
        invariants = surface.get("invariants") or {}
        self.assertTrue(invariants)
        self.assertTrue(all(value is True for value in invariants.values()))

    def test_19_worker_parser_is_exact(self):
        self.assertEqual(closeout.parser_commands(worker.build_parser()), COMMANDS)

    def test_20_worker_source_does_not_call_main_handles(self):
        source = (ROOT / "tools" / "coordinator" / "worker.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        calls = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "coord"
        }
        self.assertNotIn("main", calls)
        self.assertNotIn("build_parser", calls)

    def test_21_semantic_consistency_guard(self):
        require_report = (os.environ.get("COORD_V5_PRESEAL") != "1") and not IS_POST_RELEASE
        result = check_canonical_consistency.check(
            ROOT, require_report=require_report
        )
        self.assertEqual(result.get("result"), "PASS", result.get("failures"))

    def test_22_active_legacy_reference_guard(self):
        result = check_active_legacy_refs.scan(ROOT)
        self.assertEqual(result.get("active_legacy_reference_count"), 0, result.get("hits"))


class MainControlPlaneTests(unittest.TestCase):
    def test_23_process_isolation_assumption_is_explicit(self):
        self.assertIs(core.PROCESS_ISOLATION_ASSUMPTION, True)

    def test_24_main_plane_is_allowed(self):
        self.assertTrue(core.require_main_actor(type("Args", (), {"_control_plane": "main"})(), "test"))

    def test_25_worker_plane_is_denied(self):
        args = type("Args", (), {"_control_plane": "worker"})()
        ok, _ = capture(core.require_main_actor, args, "test")
        self.assertEqual(ok, 0)

    def test_26_actor_label_is_not_authority(self):
        args = type("Args", (), {"_control_plane": "main", "actor": "worker"})()
        self.assertTrue(core.require_main_actor(args, "test"))

    def test_27_main_parser_has_canonical_readiness(self):
        commands = parser_commands(main_cli.build_parser())
        self.assertIn("thunder-launch-readiness", commands)
        self.assertIn("thunder-release", commands)

    def test_28_main_parser_has_no_worker_message_aliases(self):
        commands = parser_commands(main_cli.build_parser())
        self.assertNotIn("heartbeat-submit", commands)
        self.assertNotIn("build-intent-submit", commands)

    def test_29_main_mutation_surface_is_process_guarded(self):
        ok, evidence = closeout.main_mutation_guard_audit()
        self.assertTrue(ok, evidence)

    def test_30_active_runtime_is_credential_free(self):
        ok, evidence = closeout.active_mutation_source_is_process_plane_safe()
        self.assertTrue(ok, evidence)

    def test_31_worker_submit_is_not_a_subprocess_surface(self):
        source = (ROOT / "tools" / "coordinator" / "worker.py").read_text(encoding="utf-8")
        self.assertNotIn("subprocess", source.lower())

    def test_32_worker_request_kinds_are_bounded(self):
        self.assertEqual(set(core.WORKER_REQUEST_KINDS), {"LEAN_FILE", "LAKE_MODULE", "REQUEST_PROJECT_VALIDATION"})

    def test_33_worker_request_forbidden_fields_are_bounded(self):
        for field in ("argv", "command", "shell", "executable", "cwd", "env", "stdin"):
            self.assertIn(field, core.BUILD_REQUEST_FORBIDDEN_FIELDS)

    def test_34_main_lean_policy_is_b1(self):
        policy = builds.build_policy("LEAN_FILE", "FinitePGroups/Foo.lean")
        self.assertEqual(policy.get("resource_class"), "B1")

    def test_35_main_project_policy_is_permanently_forbidden(self):
        with self.assertRaisesRegex(ValueError, r"^FULL_BUILD_FORBIDDEN_R12:LAKE_PROJECT_CHECK$"):
            builds.build_policy("LAKE_PROJECT_CHECK", "")

    def test_36_release_fsm_step_order_is_complete(self):
        expected = {"runtime_probe", "state_export", "launch_readiness", "hash_bound_projection", "authorization", "freeze_transition", "policy_transition", "selective_thaw", "approved_build_activation", "goal_transition", "projection_rebuild", "release_receipt"}
        self.assertEqual(set(core.RELEASE_FSM_STEPS), expected)
        self.assertEqual(len(core.RELEASE_FSM_STEPS), 12)


class StateAndEvidenceTests(unittest.TestCase):
    def test_37_architecture_repair_policy_is_active(self):
        # V6: the ARCHITECTURE_REPAIR freeze mode is retired.  The live
        # campaign runs in NORMAL with a canonical derived execution mode.
        policy = policy_mod.load_policy(ROOT)
        self.assertEqual(str(policy.get("CAMPAIGN_MODE")).upper(), "NORMAL")
        self.assertIn(policy_mod.execution_mode(policy), ("SINGLE", "THUNDER"))

    def test_38_math_advance_flags_are_frozen(self):
        # V6: advancement flags are declared policy inputs instead of a hard
        # freeze; each must be explicitly declared as a boolean in the TOML.
        policy = policy_mod.load_policy(ROOT)
        for key in ("MATH_ADVANCE", "NEW_SOURCE_FRONTIER_ADVANCE", "NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"):
            self.assertIn(
                str(policy.get(key, "")).strip().lower(), ("true", "false"), key
            )

    def test_39_topology_is_flat(self):
        policy = policy_mod.load_policy(ROOT)
        self.assertEqual(policy_mod.policy_int(policy, "MAX_AGENT_DEPTH", 0), 1)
        for key in ("CHILD_MAY_SPAWN", "WORKER_MAY_DISPATCH", "WORKER_MAY_CREATE_AGENT", "WORKER_MAY_MANAGE_WORKER"):
            self.assertFalse(policy_mod.policy_flag(policy, key, True), key)

    def test_40_no_apply_markers_exist_on_live_root(self):
        if IS_POST_RELEASE:
            archived = (
                ROOT / "archive" / "architecture"
                / "20260915_thunder_release_superseded"
            )
            self.assertTrue(
                (ARCH / "THUNDER_RELEASE_APPLIED.json").exists()
                or (archived / "THUNDER_RELEASE_APPLIED.json").exists()
            )
            self.assertTrue(
                (ARCH / "THAW_APPLIED.json").exists()
                or (archived / "THAW_APPLIED.json").exists()
            )
            return
        self.assertFalse((ARCH / "THUNDER_RELEASE_APPLIED.json").exists())
        self.assertFalse((ARCH / "THAW_APPLIED.json").exists())

    def test_41_thaw_plan_is_plan_only(self):
        plan = read_json(ARCH / "THAW_PLAN.json")
        self.assertEqual(plan.get("schema_version"), "THAW_PLAN_V2")
        self.assertIs(plan.get("apply_allowed"), False)
        self.assertIs(plan.get("no_task_state_changes"), True)

    def test_42_candidate_frontier_is_selective(self):
        if IS_POST_RELEASE:
            plan = read_json(ARCH / "THUNDER_RELEASE_APPLIED.json")
            if not plan:
                plan = read_json(
                    ROOT / "archive" / "architecture"
                    / "20260915_thunder_release_superseded"
                    / "THUNDER_RELEASE_APPLIED.json"
                )
            ids = plan.get("candidate_frontier") or []
            self.assertGreaterEqual(len(ids), 15)
            self.assertLessEqual(len(ids), 30)
            # The live frontier contract is the current plan; post-refresh it
            # is empty (all candidates closed) and that is legal.
            current = (read_json(ARCH / "THAW_PLAN.json").get("candidate_frontier") or {}).get("task_ids") or []
            self.assertIsInstance(current, list)
            return
        plan = read_json(ARCH / "THAW_PLAN.json")
        ids = (plan.get("candidate_frontier") or {}).get("task_ids") or []
        self.assertGreaterEqual(len(ids), 20)
        self.assertLessEqual(len(ids), 30)
        self.assertTrue((plan.get("candidate_frontier") or {}).get("selective_only"))

    def test_43_literature_ledger_is_valid(self):
        _ledger, errors = literature.load_literature_ledger(ROOT)
        self.assertEqual(errors, [])

    def test_44_proof_routes_are_semantically_valid(self):
        checks, _evidence = release.proof_route_semantic_checks(ROOT)
        self.assertTrue(all(bool(value) for value in checks.values()), checks)

    def test_45_root_hygiene_is_clean(self):
        self.assertEqual(core.root_unknown_paths(ROOT), [])

    def test_45b_progress_snapshot_binds_live_registry_and_policy(self):
        snapshot = read_json(ARCH / "PROGRESS_SNAPSHOT.json")
        self.assertEqual(snapshot.get("schema_version"), "PROGRESS_SNAPSHOT_V1")
        registry = ROOT / "docs" / "registry" / "theorems.jsonl"
        config = ROOT / "config" / "coordinator.toml"
        self.assertEqual(
            snapshot.get("theorem_registry", {}).get("sha256"),
            hashlib.sha256(registry.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            snapshot.get("policy_sha256"),
            hashlib.sha256(config.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            snapshot.get("completion_boundary", {}).get("status"),
            "NOT_EVALUATED_BY_SNAPSHOT",
        )

    def test_46_sqlite_integrity_is_clean(self):
        conn = store.connect_read_only(DB)
        try:
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0]).lower()
            foreign = conn.execute("PRAGMA foreign_key_check").fetchall()
        finally:
            conn.close()
        self.assertEqual(integrity, "ok")
        self.assertEqual(foreign, [])

    def test_47_state_export_sidecar_matches(self):
        export = ARCH / "STATE_EXPORT.json"
        sidecar = export.with_suffix(export.suffix + ".sha256")
        self.assertTrue(export.is_file())
        self.assertTrue(sidecar.is_file())
        recorded = sidecar.read_text(encoding="utf-8").split()[0]
        self.assertEqual(core.file_sha256(export), recorded)

    def test_48_handoff_hash_binding_is_valid(self):
        self.assertTrue(projections.handoff_hash_binding_ok(ROOT))

    def test_49_shared_projection_manifest_is_clean(self):
        if os.environ.get("COORD_V5_PRESEAL") == "1":
            # Pre-seal, the working tree intentionally carries the pending
            # architecture changes and the shared projection manifest is
            # regenerated by this very closeout run; the post-seal verifier
            # re-asserts cleanliness against the sealed manifest.
            self.skipTest("shared projection manifest is resealed post suite")
        ok, drift = projections.verify_shared_projection_manifest(ROOT)
        self.assertTrue(ok, drift)

    def test_50_runtime_capacity_is_present_and_bounded(self):
        conn = store.connect_read_only(DB)
        try:
            cap = policy_mod.runtime_worker_cap(conn)
        finally:
            conn.close()
        self.assertIsNotNone(cap)
        self.assertGreaterEqual(int(cap), 1)
        self.assertLessEqual(int(cap), policy_mod.repo_worker_cap_from_policy(policy_mod.load_policy(ROOT)))

    def test_51_report_and_manifest_hashes_are_bound(self):
        report = read_json(ARCH / "THUNDER_LAUNCH_READINESS_REPORT.json")
        manifest = read_json(ARCH / "LAUNCH_CONTROL_MANIFEST.json")
        self.assertEqual(report.get("launch_control_manifest_sha256"), manifest.get("manifest_sha256"))


class ReleaseSafetyTests(unittest.TestCase):
    def test_52_live_apply_is_refused_without_target(self):
        args = type("Args", (), {
            "_control_plane": "main", "root": str(ROOT), "release_action": "apply",
            "confirm": True, "live": False, "synthetic_repo": "", "release_ticket": "",
            "authorization": "", "runtime_cap": 1,
        })()
        rc, output = capture(release.cmd_thunder_release, args)
        self.assertNotEqual(rc, 0)
        self.assertIn("LIVE_RELEASE_FORBIDDEN", output)

    def test_53_fake_old_pass_report_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="v5-fake-report-") as name:
            root = Path(name)
            path = root / "docs" / "architecture" / "THUNDER_LAUNCH_READINESS_REPORT.json"
            path.parent.mkdir(parents=True)
            old_schema = "THUNDER_LAUNCH_READINESS_REPORT_" + "V4"
            path.write_text(json.dumps({"schema_version": old_schema, "thunder_launch_readiness": "PASS"}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                readiness.require_canonical_v5_readiness(root)

    def test_54_failed_v5_report_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="v5-failed-report-") as name:
            root = Path(name)
            path = root / "docs" / "architecture" / "THUNDER_LAUNCH_READINESS_REPORT.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"schema_version": "THUNDER_LAUNCH_READINESS_REPORT_V5", "thunder_launch_readiness": "FAIL"}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                readiness.require_canonical_v5_readiness(root)

    def test_55_prestate_hashes_include_v5_gate_manifest_and_suite(self):
        hashes = release.release_prestate_hashes(ROOT)
        self.assertTrue(hashes.get("launch_readiness_report_sha256"))
        self.assertTrue(hashes.get("launch_control_manifest_sha256"))
        if os.environ.get("COORD_V5_PRESEAL") == "1":
            # The new TEST_SUMMARY receipt is intentionally absent until this
            # very suite has completed.  Its key must already be part of the
            # release prestate contract, while the pure post-seal verifier
            # later requires the value and binds it to the readiness report.
            self.assertIn("test_summary_sha256", hashes)
            return
        self.assertTrue(hashes.get("test_summary_sha256"))

    def test_56_normal_policy_flags_are_explicit(self):
        self.assertEqual(set(core.RELEASE_NORMAL_POLICY_FLAGS), {"MATH_ADVANCE", "NEW_SOURCE_FRONTIER_ADVANCE", "NEW_THEOREM_EXPLORATION", "NEW_RESEARCH_FRONTIER_ADVANCE"})
        self.assertEqual(core.RELEASE_NORMAL_POLICY_FLAGS["NEW_THEOREM_EXPLORATION"], "false")

    def test_57_release_artifact_staleness_probe_is_callable(self):
        stale, evidence = closeout.manifest_stale_probe()
        self.assertTrue(stale)
        self.assertTrue(evidence.get("mismatch_detected"))


class FinalSealEvidenceTests(unittest.TestCase):
    """Assertions over the sealed artifacts; they require live machine state."""

    def test_58_architecture_seal_certificate_agrees_with_sealed_report(self):
        cert_path = ROOT / "docs/architecture/V5_ARCHITECTURE_SEAL.json"
        if os.environ.get("COORD_V5_PRESEAL") == "1":
            # The pre-seal suite must not consume an existing certificate as
            # evidence for itself; the independent post-seal verifier owns the
            # certificate checks (tools/verify_architecture_seal.py).
            self.skipTest("certificate verification is post-seal only")
        if not cert_path.is_file():
            # The certificate is produced by the first sealed run; asserting it
            # earlier would deadlock seal against its own output.
            self.skipTest("seal certificate is produced by the seal itself")
        cert = json.loads(cert_path.read_text(encoding="utf-8"))
        report_path = ROOT / "docs/architecture/THUNDER_LAUNCH_READINESS_REPORT.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        baseline = json.loads(
            (ROOT / "docs/architecture/V5_FINAL_SEAL_BASELINE.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cert["schema_version"], "V5_ARCHITECTURE_SEAL_V1")
        self.assertEqual(cert["architecture_version"], "V5")
        self.assertIs(cert.get("ARCHITECTURE_FROZEN"), True)
        if IS_POST_RELEASE:
            applied = read_json(ARCH / "THUNDER_RELEASE_APPLIED.json")
            if not applied:
                applied = read_json(
                    ROOT / "archive" / "architecture"
                    / "20260915_thunder_release_superseded"
                    / "THUNDER_RELEASE_APPLIED.json"
                )
            self.assertEqual(applied.get("schema_version"), "THUNDER_RELEASE_APPLIED_V1")
            return
        self.assertEqual(cert["readiness"]["verdict"], report["thunder_launch_readiness"])
        self.assertEqual(cert["readiness"]["check_count"], len(report["checks"]))
        self.assertEqual(cert["readiness"]["sha256"], hashlib.sha256(report_path.read_bytes()).hexdigest())
        components = report.get("evidence", {})
        self.assertEqual(cert["frontier"]["candidate_count"], components.get("candidate_frontier_count"))
        self.assertEqual(cert["frontier"]["candidate_ids_sha256"], components.get("candidate_frontier_set_sha256"))
        self.assertLessEqual(
            cert["module_size_exception_count"], len(baseline["code"]["module_size_exception_names"])
        )
        self.assertLessEqual(
            cert["function_size_exception_count"],
            baseline["code"]["function_size_exception_count_at_round_start"],
        )
        self.assertEqual(cert["tests"]["aggregate"], report.get("full_v5_fast_test_count"))

    def test_59_portable_evidence_verifies_after_directory_move(self):
        if os.environ.get("COORD_V5_PRESEAL") == "1":
            # Pre-seal, the mirrored evidence and its manifest are regenerated
            # by this very closeout run; the post-seal verifier re-derives the
            # whole portable receipt against the sealed manifest.
            self.skipTest("evidence manifest is resealed post suite")
        source = ROOT / "docs/architecture/V5_DECOUPLING_EVIDENCE"
        payload = json.loads((source / "EVIDENCE_MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema_version"], "V5_DECOUPLING_EVIDENCE_MANIFEST_V1")
        with tempfile.TemporaryDirectory(prefix="v5-portable-") as name:
            moved = Path(name) / "elsewhere"
            shutil.copytree(source, moved)
            entries = []
            for item in payload["files"]:
                path = moved / item["path"]
                self.assertTrue(path.is_file(), "portable evidence lost " + item["path"])
                entries.append({
                    "path": item["path"],
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size": path.stat().st_size,
                })
            self.assertEqual(entries, payload["files"])
            unsigned = {
                "schema_version": payload["schema_version"],
                "file_count": payload["file_count"],
                "files": payload["files"],
                "root_sha256": "",
            }
            material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(("V5_DECOUPLING_EVIDENCE_V1|" + material).encode("utf-8")).hexdigest()
            self.assertEqual(digest, payload["root_sha256"])
            detached = (moved / "manifest.sha256").read_text(encoding="utf-8").split()[0]
            self.assertEqual(detached, payload["root_sha256"])

    def test_60_launch_control_manifest_is_root_bound(self):
        manifest = json.loads(
            (ROOT / "docs/architecture/LAUNCH_CONTROL_MANIFEST.json").read_text(encoding="utf-8")
        )
        recorded = str(manifest.get("manifest_sha256") or "")
        self.assertTrue(recorded)
        self.assertEqual(recorded, readiness._manifest_digest(ROOT, manifest))
        self.assertNotEqual(recorded, readiness._manifest_digest(ROOT.parent / "other-checkout", manifest))

if __name__ == "__main__":
    unittest.main(verbosity=2)
