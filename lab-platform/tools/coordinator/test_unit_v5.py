#!/usr/bin/env python3
"""Portable V5 unit suite (A).

These tests use only source modules, temporary files, and an in-memory SQLite
database.  They never require the live ``.coord`` database, task ledger, or a
copied repository.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))

import check_coordinator_boundaries  # noqa: E402
import check_active_legacy_refs  # noqa: E402
import closeout  # noqa: E402
import core  # noqa: E402
import literature  # noqa: E402
import main_cli  # noqa: E402
import policy  # noqa: E402
import projections  # noqa: E402
import seal_bundle  # noqa: E402
import readiness  # noqa: E402
import seal_ci  # noqa: E402
import stage_policy  # noqa: E402
import tasks  # noqa: E402
import worker_protocol  # noqa: E402


def parser_commands(parser) -> set[str]:
    for action in getattr(parser, "_actions", []):
        if action.__class__.__name__ == "_SubParsersAction":
            return set(action.choices)
    return set()


def parser_options(parser) -> set[str]:
    result: set[str] = set()
    for action in getattr(parser, "_actions", []):
        result.update(str(item) for item in getattr(action, "option_strings", []))
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            for child in choices.values():
                result.update(parser_options(child))
    return result


def capture_call(callable_, *args, **kwargs) -> tuple[int, str]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        result = callable_(*args, **kwargs)
    return int(result or 0), buffer.getvalue()


def output_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields


@contextlib.contextmanager
def claimed_probe_root():
    """Yield a synthetic root with one child-claimed task (V6 THUNDER).

    The worker-lease contract under characterization (ACTIVE -> INVALIDATED,
    heartbeat/handoff/build-intent carrying lease credentials) only exists on
    the CHILD_WORKER claim path, so the probe root runs in THUNDER mode.
    """
    with tempfile.TemporaryDirectory(prefix="v5-characterization-") as name:
        root = Path(name)
        (root / "config").mkdir(parents=True)
        (root / "config" / "coordinator.toml").write_text(
            core.PROBE_MINIMAL_CONFIG.format(workers=3).replace(
                "EXECUTION_MODE='SINGLE'", "EXECUTION_MODE='THUNDER'"
            ),
            encoding="utf-8",
        )
        for contract in (stage_policy.CONTRACT, stage_policy.REQUIREMENTS):
            path = root / contract
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("REQ-FPG-034: private Stage A engineering fixture.\n", encoding="utf-8")
        registry = root / "docs" / "registry"
        registry.mkdir(parents=True, exist_ok=True)
        (registry / "base_contracts.json").write_text('{"assets":[]}', encoding="utf-8")
        (registry / "base_certificates.jsonl").write_text("# empty private certificate fixture\n", encoding="utf-8")
        schema_dir = root / "tools" / "coordinator"
        schema_dir.mkdir(parents=True)
        for filename in ("handoff_schema.json", "build_request_schema.json"):
            (schema_dir / filename).write_bytes((HERE.parent / filename).read_bytes())
        source = root / "FinitePGroups" / "Characterization.lean"
        source.parent.mkdir(parents=True)
        source.write_text("-- characterization fixture\n", encoding="utf-8")
        jsonl = root / "docs" / "dispatch" / "tasks.jsonl"
        jsonl.parent.mkdir(parents=True)
        task_id = "TASK-ARCHITECTURE-V5-CHARACTERIZATION"
        record = {
            "task_id": task_id,
            "state": "READY",
            "lane": "architecture",
            "task_class": "ARCHITECTURE_VALIDATION",
            "priority": 2,
            "route_key": "v5-characterization",
            "write_set": [
                "FinitePGroups/Characterization.lean",
                "work/handoffs/characterization.json",
            ],
            "read_set": [],
            "depends_on": [],
            "build_depends_on": [],
            "target": "synthetic V5 behavior characterization",
            "acceptance": "lifecycle and worker messages preserve the V5 contract",
            "deliverable": "probe only",
            "promotion_candidate": "NO",
        }
        jsonl.write_text(
            json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        db = root / ".coord" / "state.sqlite"
        base = {
            "_control_plane": "main",
            "actor": "main",
            "root": str(root),
            "db": str(db),
            "jsonl": str(jsonl),
        }
        rc_init, init_output = capture_call(
            tasks.cmd_init, argparse.Namespace(**base)
        )
        if rc_init != 0:
            raise RuntimeError("characterization init failed: " + init_output)
        run_id = "RUN-V5-CHARACTERIZATION"
        worker_id = run_id + "/worker"
        rc_claim, claim_output = capture_call(
            tasks.cmd_claim,
            argparse.Namespace(
                **base,
                task=task_id,
                lane="architecture",
                run_id=run_id,
                agent=worker_id,
            ),
        )
        if rc_claim != 0:
            raise RuntimeError("characterization claim failed: " + claim_output)
        fields = output_fields(claim_output)
        yield {
            **base,
            "task_id": task_id,
            "run_id": run_id,
            "worker_id": worker_id,
            "lease_id": fields["LEASE_ID"],
            "lease_token": fields["LEASE_TOKEN"],
            "root_path": root,
            "db_path": db,
            "jsonl_path": jsonl,
        }


class PortableV5UnitTests(unittest.TestCase):
    def test_policy_parse_characterization(self):
        with tempfile.TemporaryDirectory(prefix="v5-policy-characterization-") as name:
            root = Path(name)
            (root / "config").mkdir(parents=True)
            (root / "config" / "coordinator.toml").write_text(
                core.PROBE_MINIMAL_CONFIG.format(workers=7), encoding="utf-8"
            )
            parsed = policy.load_policy(root)
        self.assertEqual(parsed["CAMPAIGN_MODE"], "NORMAL")
        self.assertEqual(parsed["EXECUTION_MODE"], "SINGLE")
        self.assertEqual(parsed["MAX_ACTIVE_WORKERS"], "7")
        self.assertEqual(policy.max_active_from_policy(parsed), 7)
        self.assertEqual(policy.lake_max_from_policy(parsed), 2)

    def test_main_plane_and_mutation_source_characterization(self):
        main = type("Args", (), {"_control_plane": "main", "actor": "worker"})()
        worker = type("Args", (), {"_control_plane": "worker", "actor": "main"})()
        self.assertTrue(core.require_main_actor(main, "characterization"))
        rc, output = capture_call(core.require_main_actor, worker, "characterization")
        self.assertEqual(rc, 0)
        self.assertIn("MAIN_CONTROL_PLANE_ONLY", output)
        ok, evidence = closeout.active_mutation_source_is_process_plane_safe()
        self.assertTrue(ok, evidence)
        self.assertTrue(closeout.worker_entrypoint_has_no_main_calls())

    def test_claim_start_heartbeat_finish_and_lease_characterization(self):
        with claimed_probe_root() as probe:
            conn = sqlite3.connect(str(probe["db_path"]))
            conn.row_factory = sqlite3.Row
            claimed = conn.execute(
                "SELECT state, owner_run_id FROM tasks WHERE task_id=?",
                (probe["task_id"],),
            ).fetchone()
            lease = conn.execute(
                "SELECT state, lease_token_sha256 FROM worker_leases WHERE lease_id=?",
                (probe["lease_id"],),
            ).fetchone()
            conn.close()
            self.assertEqual((claimed["state"], claimed["owner_run_id"]), ("CLAIMED", probe["run_id"]))
            self.assertEqual(lease["state"], "ACTIVE")
            self.assertNotEqual(lease["lease_token_sha256"], probe["lease_token"])

            rc_start, start_output = capture_call(
                tasks.cmd_start,
                argparse.Namespace(
                    **{key: probe[key] for key in ("_control_plane", "actor", "root", "db", "jsonl")},
                    task_id=probe["task_id"],
                    run_id=probe["run_id"],
                ),
            )
            self.assertEqual(rc_start, 0, start_output)
            rc_heartbeat, heartbeat_output = capture_call(
                worker_protocol.main,
                [
                    "--root", probe["root"], "--db", probe["db"],
                    "heartbeat-submit",
                    "--run-id", probe["run_id"], "--task-id", probe["task_id"],
                    "--worker-id", probe["worker_id"], "--lease-id", probe["lease_id"],
                    "--lease-token", probe["lease_token"],
                ],
            )
            self.assertEqual(rc_heartbeat, 0, heartbeat_output)
            self.assertIn("HEARTBEAT_SUBMITTED=MAIN_CONSUMPTION_REQUIRED", heartbeat_output)
            submission = output_fields(heartbeat_output)["HEARTBEAT_SUBMISSION"]
            rc_ingest, ingest_output = capture_call(tasks.cmd_heartbeat_ingest,
                argparse.Namespace(**{key: probe[key] for key in ("_control_plane", "actor", "root", "db", "jsonl")},
                                   submission=submission, lease_token=probe["lease_token"]))
            self.assertEqual(rc_ingest, 0, ingest_output)
            self.assertIn("HEARTBEAT_INGEST=APPLIED", ingest_output)
            self.assertNotIn(probe["lease_token"], heartbeat_output + ingest_output)

            rc_finish, finish_output = capture_call(
                tasks.cmd_finish,
                argparse.Namespace(
                    **{key: probe[key] for key in ("_control_plane", "actor", "root", "db", "jsonl")},
                    task_id=probe["task_id"],
                    run_id=probe["run_id"],
                ),
            )
            self.assertEqual(rc_finish, 0, finish_output)
            conn = sqlite3.connect(str(probe["db_path"]))
            conn.row_factory = sqlite3.Row
            finished = conn.execute(
                "SELECT state, owner_run_id FROM tasks WHERE task_id=?",
                (probe["task_id"],),
            ).fetchone()
            lease_after = conn.execute(
                "SELECT state FROM worker_leases WHERE lease_id=?",
                (probe["lease_id"],),
            ).fetchone()
            conn.close()
            self.assertEqual((finished["state"], finished["owner_run_id"]), ("DONE", ""))
            self.assertEqual(lease_after["state"], "INVALIDATED")
            jsonl_record = json.loads(probe["jsonl_path"].read_text(encoding="utf-8"))
            self.assertEqual(jsonl_record["state"], "DONE")
            rc_stale, stale_output = capture_call(
                worker_protocol.main,
                [
                    "--root", probe["root"], "--db", probe["db"],
                    "heartbeat-submit",
                    "--run-id", probe["run_id"], "--task-id", probe["task_id"],
                    "--worker-id", probe["worker_id"], "--lease-id", probe["lease_id"],
                    "--lease-token", probe["lease_token"],
                ],
            )
            self.assertNotEqual(rc_stale, 0)
            self.assertIn("STALE_LEASE_REFUSED", stale_output)

    def test_handoff_submission_is_immutable_characterization(self):
        with claimed_probe_root() as probe:
            handoff = probe["root_path"] / "work" / "handoffs" / "characterization.json"
            handoff.parent.mkdir(parents=True)
            payload = {
                "task_id": probe["task_id"],
                "worker_id": probe["worker_id"],
                "started_at": core.now_iso(),
                "finished_at": core.now_iso(),
                "result_status": "PASS",
                "files_changed": ["work/handoffs/characterization.json"],
                "lean": {"declarations": [], "build_requests": [], "build_results": []},
                "findings": [], "blockers": [], "suggested_followups": [],
                "source_impact": "none", "literature_impact": "none",
                "novelty_impact": "none", "notes": "characterization",
            }
            core.atomic_write_json(handoff, payload)
            argv = [
                "--root", probe["root"], "--db", probe["db"],
                "handoff-submit", "--task-id", probe["task_id"],
                "--run-id", probe["run_id"], "--worker-id", probe["worker_id"],
                "--lease-id", probe["lease_id"], "--lease-token", probe["lease_token"],
                "--handoff", "work/handoffs/characterization.json",
            ]
            rc_first, first_output = capture_call(worker_protocol.main, argv)
            self.assertEqual(rc_first, 0, first_output)
            self.assertIn("HANDOFF_SUBMIT=PASS", first_output)
            receipt = probe["root_path"] / "work" / "receipts" / "HANDOFF-TASK-ARCHITECTURE-V5-CHARACTERIZATION.submit.json"
            first_receipt = receipt.read_bytes()
            rc_same, same_output = capture_call(worker_protocol.main, argv)
            self.assertEqual(rc_same, 0, same_output)
            self.assertIn("HANDOFF_SUBMIT=ALREADY_SUBMITTED", same_output)
            payload["notes"] = "mutated"
            core.atomic_write_json(handoff, payload)
            rc_mutated, mutated_output = capture_call(worker_protocol.main, argv)
            self.assertNotEqual(rc_mutated, 0)
            self.assertIn("HANDOFF_MUTATED_AFTER_SUBMISSION", mutated_output)
            self.assertEqual(receipt.read_bytes(), first_receipt)

    def test_build_intent_is_declarative_idempotent_and_main_ingested(self):
        with claimed_probe_root() as probe:
            argv = [
                "--root", probe["root"], "--db", probe["db"],
                "build-intent-submit", "--task-id", probe["task_id"],
                "--run-id", probe["run_id"], "--worker-id", probe["worker_id"],
                "--lease-id", probe["lease_id"], "--lease-token", probe["lease_token"],
                "--request-id", "BR-CHAR-001", "--build-kind", "LEAN_FILE",
                "--target", "FinitePGroups/Characterization.lean",
                "--reason", "characterization", "--priority", "4",
            ]
            rc_first, first_output = capture_call(worker_protocol.main, argv)
            self.assertEqual(rc_first, 0, first_output)
            self.assertIn("BUILD_REQUEST_SUBMIT=PASS", first_output)
            request = probe["root_path"] / "work" / "build_requests" / "inbox" / "BR-CHAR-001.json"
            receipt = probe["root_path"] / "work" / "receipts" / "BUILD_REQUEST-BR-CHAR-001.submit.json"
            request_payload = json.loads(request.read_text(encoding="utf-8"))
            receipt_payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertNotIn(probe["lease_token"], request.read_text(encoding="utf-8"))
            self.assertNotIn(probe["lease_token"], receipt.read_text(encoding="utf-8"))
            self.assertEqual(receipt_payload["main_ingestion_required"], True)
            rc_same, same_output = capture_call(worker_protocol.main, argv)
            self.assertEqual(rc_same, 0, same_output)
            self.assertIn("BUILD_REQUEST_SUBMIT=ALREADY_SUBMITTED", same_output)
            changed = list(argv)
            changed[changed.index("characterization")] = "changed characterization"
            rc_changed, changed_output = capture_call(worker_protocol.main, changed)
            self.assertNotEqual(rc_changed, 0)
            self.assertIn("BUILD_REQUEST_MUTATED_AFTER_VALIDATION", changed_output)
            self.assertEqual(
                json.loads(request.read_text(encoding="utf-8"))["request_sha256"],
                request_payload["request_sha256"],
            )
            conn = sqlite3.connect(str(probe["db_path"]))
            build_count = int(conn.execute("SELECT COUNT(*) FROM builds").fetchone()[0])
            task_state = conn.execute(
                "SELECT state FROM tasks WHERE task_id=?", (probe["task_id"],)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(build_count, 0)
            self.assertEqual(task_state, "CLAIMED")

    def test_worker_parser_is_exactly_three_commands(self):
        self.assertEqual(
            parser_commands(worker_protocol.build_parser()),
            {"heartbeat-submit", "handoff-submit", "build-intent-submit"},
        )

    def test_worker_source_has_no_main_import(self):
        for rel in ("tools/coordinator/worker.py", "tools/coordinator/worker_protocol.py"):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".", 1)[0])
            self.assertNotIn("coord", imports)
            self.assertNotIn("main_cli", imports)

    def test_main_parser_has_no_retired_one_shot_or_compat_options(self):
        commands = parser_commands(main_cli.build_parser())
        retired = {
            "build-rebase", "coordinator-history-cleanup", "frontier-migrate",
            "gates-migrate", "architecture-close", "freeze-math", "park-unready",
            "slot-" + "claim", "slot-" + "release", "registry-write",
        }
        self.assertFalse(commands & retired)
        retired_options = {"-" + "-role", "-" + "-parent-slot", "-" + "-approved"}
        self.assertFalse(parser_options(main_cli.build_parser()) & retired_options)

    def test_readiness_rejects_missing_receipt_without_writing(self):
        with tempfile.TemporaryDirectory(prefix="v5-unit-readiness-") as name:
            root = Path(name)
            with self.assertRaises(RuntimeError):
                readiness.require_canonical_v5_readiness(root)
            self.assertEqual(list(root.rglob("*")), [])

    def test_boundary_checker_is_read_only_and_green(self):
        report = check_coordinator_boundaries.check(ROOT, write_report=False)
        self.assertEqual(report["COORDINATOR_IMPORT_CYCLES"], 0)
        self.assertEqual(report["WORKER_IMPORTS_MAIN_CONTROL"], 0)
        self.assertEqual(report["deferred_import_edges"], {})
        self.assertEqual(report["directional_import_violations"], {})
        self.assertEqual(report["MODULARITY_BOUNDARIES"], "PASS")

    def test_boundary_checker_detects_cross_surface_cycle(self):
        module_level = {"a": ["b"], "b": []}
        deferred = {"a": [], "b": ["a"]}
        effective = {
            name: sorted(set(module_level[name]) | set(deferred[name]))
            for name in module_level
        }
        self.assertEqual(check_coordinator_boundaries.cycles(module_level), [])
        self.assertEqual(check_coordinator_boundaries.cycles(deferred), [])
        self.assertEqual(check_coordinator_boundaries.cycles(effective), [["a", "b"]])

    def test_boundary_checker_detects_runtime_undefined_global(self):
        source = "def run():\n    global missing_depth\n    missing_depth += 1\n"
        self.assertEqual(
            check_coordinator_boundaries.undefined_global_names(source, "probe.py"),
            ["missing_depth"],
        )

    def test_legacy_scan_does_not_accept_unrelated_main_word(self):
        self.assertTrue(check_active_legacy_refs._worker_main_cli_mismatch(
            "Main observes that Worker runs " + "coord.py " + "lean on the file"
        ))
        self.assertFalse(check_active_legacy_refs._worker_main_cli_mismatch(
            "Worker must not invoke " + "coord.py " + "lean; Main owns the broker"
        ))
        self.assertFalse(check_active_legacy_refs._worker_main_cli_mismatch(
            "Workers submit worker.py build-intent-submit; Main broker runs "
            + "coord.py " + "build-drain"
        ))

    def test_proof_route_seeds_are_external_data(self):
        records = literature.proof_route_seed_records()
        self.assertGreaterEqual(len(records), 20)
        self.assertTrue(all(isinstance(item, dict) for item in records))
        source = (ROOT / "tools/coordinator/literature.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        fn = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "proof_route_seed_records")
        self.assertLessEqual(int(fn.end_lineno) - int(fn.lineno) + 1, 80)

    def test_release_imports_the_single_readiness_consumer(self):
        source = (ROOT / "tools/coordinator/release.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        definitions = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertNotIn("require_canonical_v5_readiness", definitions)
        self.assertNotIn("run_canonical_launch_readiness_v5", definitions)
        self.assertIn("from readiness import require_canonical_v5_readiness", source)

    def test_schema_can_create_a_clean_synthetic_database(self):
        schema = (HERE.parent / "schema.sql").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="v5-unit-schema-") as name:
            db = Path(name) / "state.sqlite"
            conn = sqlite3.connect(str(db))
            conn.executescript(schema)
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            conn.close()
        self.assertIn("tasks", tables)
        self.assertIn("worker_leases", tables)
        self.assertIn("builds", tables)

    def test_readiness_module_has_no_mutation_dependencies(self):
        source = (ROOT / "tools/coordinator/readiness.py").read_text(encoding="utf-8")
        self.assertNotIn("import subprocess", source)
        self.assertNotIn("from store", source)
        self.assertNotIn("from closeout", source)
        self.assertNotIn("from release", source)

    def test_atomic_seal_keeps_previous_report_on_rename_failure(self):
        with tempfile.TemporaryDirectory(prefix="v5-atomic-seal-") as name:
            path = Path(name) / "THUNDER_LAUNCH_READINESS_REPORT.json"
            core.atomic_write_json(path, {"thunder_launch_readiness": "OLD_PASS"})
            with mock.patch.object(core.os, "replace", side_effect=OSError("probe")):
                with self.assertRaises(OSError):
                    core.atomic_write_json(path, {"thunder_launch_readiness": "NEW_PASS"})
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8"))["thunder_launch_readiness"],
                "OLD_PASS",
            )
            self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_worker_command_surface_fails_closed_on_drift(self):
        self.assertEqual(
            closeout.parser_commands(worker_protocol.build_parser()),
            set(worker_protocol.WORKER_COMMANDS),
        )
        original = worker_protocol.WORKER_COMMANDS
        worker_protocol.WORKER_COMMANDS = frozenset(set(original) | {"fourth-command"})
        try:
            with self.assertRaises(worker_protocol.ControlPlaneError) as caught:
                worker_protocol.build_parser()
            self.assertIn("WORKER_COMMAND_SURFACE_DRIFT:fourth-command", str(caught.exception))
        finally:
            worker_protocol.WORKER_COMMANDS = original

    def _archived_seal_fixture(self, root: Path):
        seal_id = "V5-SEAL-20261003-cc8aa13cc38c"
        logical = "docs/architecture/seals/" + seal_id
        bundle = root / "docs/history/v5/seals" / seal_id
        bundle.mkdir(parents=True)
        raw = b'{"checks":{"synthetic":true}}\n'
        (bundle / "READINESS_AT_SEAL.json").write_bytes(raw)
        entries = [{"path": "READINESS_AT_SEAL.json",
                    "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}]
        digest = projections.seal_bundle_root_digest(entries)
        manifest = {"schema_version": projections.SEAL_BUNDLE_SCHEMA,
                    "seal_id": seal_id, "file_count": 1, "files": entries,
                    "root_sha256": digest}
        manifest_raw = (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8")
        (bundle / projections.SEAL_BUNDLE_MANIFEST_NAME).write_bytes(manifest_raw)
        cert = {"schema_version": "V5_ARCHITECTURE_SEAL_V1",
                "ARCHITECTURE_FROZEN": True, "seal_id": seal_id,
                "canonical_repo_identity": core.canonical_repo_identity_v1(root),
                "seal_bundle": {"dir": logical,
                                "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
                                "root_sha256": digest,
                                "readiness_at_seal_sha256": entries[0]["sha256"]}}
        cert_path = root / "docs/architecture" / projections.ARCHITECTURE_SEAL_NAME
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        cert_raw = (json.dumps(cert, sort_keys=True) + "\n").encode("utf-8")
        cert_path.write_bytes(cert_raw)
        return bundle, cert_path, cert_raw

    def test_archived_seal_preserves_signed_ids_and_bytes(self):
        with tempfile.TemporaryDirectory(prefix="v5-cold-seal-") as name:
            root = Path(name)
            bundle, cert_path, cert_raw = self._archived_seal_fixture(root)
            for seal_id in projections.FROZEN_V5_SEAL_IDS:
                self.assertEqual(
                    projections.seal_bundle_read_dir(root, "docs/architecture/seals/" + seal_id),
                    root / "docs/history/v5/seals" / seal_id,
                )
            self.assertEqual(projections.verify_architecture_seal(root), (True, []))
            self.assertEqual(cert_path.read_bytes(), cert_raw)
            self.assertFalse((root / "docs/architecture/seals").exists())
            self.assertTrue((bundle / projections.SEAL_BUNDLE_MANIFEST_NAME).is_file())

    def test_archived_seal_refuses_missing_and_changed_bytes(self):
        cases = (
            ("missing_with_live_copy", "SEAL_BUNDLE_MISSING"),
            ("manifest", "SEAL_BUNDLE_MANIFEST_HASH"),
            ("member", "SEAL_BUNDLE_HASH:READINESS_AT_SEAL.json"),
            ("root_identity", "CERT_ROOT_IDENTITY_DRIFT"),
        )
        for fault, expected in cases:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(prefix="v5-cold-refusal-") as name:
                root = Path(name)
                bundle, cert_path, cert_raw = self._archived_seal_fixture(root)
                if fault == "missing_with_live_copy":
                    live = root / json.loads(cert_raw)["seal_bundle"]["dir"]
                    shutil.copytree(bundle, live)
                    shutil.rmtree(bundle)
                elif fault == "manifest":
                    manifest = bundle / projections.SEAL_BUNDLE_MANIFEST_NAME
                    manifest.write_bytes(manifest.read_bytes() + b" ")
                elif fault == "member":
                    (bundle / "READINESS_AT_SEAL.json").write_bytes(b"changed")
                else:
                    cert = json.loads(cert_raw)
                    cert["canonical_repo_identity"]["identity_sha256"] = "0" * 64
                    cert_path.write_text(json.dumps(cert), encoding="utf-8")
                ok, failures = projections.verify_architecture_seal(root)
                self.assertFalse(ok)
                self.assertIn(expected, failures)

    def test_seal_writer_keeps_live_destination_and_rejects_archived_collision(self):
        with tempfile.TemporaryDirectory(prefix="v5-cold-writer-") as name:
            root = Path(name)
            payloads = {
                seal_bundle.SEAL_SOURCE_INVENTORY_NAME: {"files": []},
                seal_bundle.SEAL_READINESS_NAME: {"checks": {}},
            }
            final, binding = seal_bundle.stage_and_promote(root, payloads)
            self.assertEqual(final.parent, root / "docs/architecture/seals")
            self.assertEqual(projections.seal_bundle_read_dir(root, binding["dir"]), final)
            bundle, cert_path, cert_raw = self._archived_seal_fixture(root)
            with mock.patch.object(seal_bundle, "datetime") as clock, mock.patch.object(
                seal_bundle, "seal_bundle_root_digest", return_value="cc8aa13cc38c" + "0" * 52
            ):
                clock.now.return_value.strftime.return_value = "20261003"
                with self.assertRaisesRegex(RuntimeError, "SEAL_ID_COLLISION"):
                    seal_bundle.stage_and_promote(root, payloads)
            self.assertTrue(bundle.is_dir())
            self.assertEqual(cert_path.read_bytes(), cert_raw)
            self.assertFalse((root / "docs/architecture/seals" / bundle.name).exists())
            self.assertEqual(list(final.parent.glob(".staging-*")), [])

    def _frozen_evidence_fixture(self, root: Path) -> Path:
        source = ROOT / readiness.FROZEN_V5_EVIDENCE_REL
        if not source.is_dir():
            source = ROOT / projections.EVIDENCE_REL
        destination = root / readiness.FROZEN_V5_EVIDENCE_REL
        destination.mkdir(parents=True)
        for path in source.iterdir():
            if path.is_file():
                (destination / path.name).write_bytes(path.read_bytes())
        return destination

    def test_frozen_evidence_members_and_deduplicated_sources_keep_exact_bytes(self):
        with tempfile.TemporaryDirectory(prefix="v5-evidence-frozen-") as name:
            root = Path(name)
            frozen = self._frozen_evidence_fixture(root)
            self.assertEqual(readiness.portable_evidence_receipt(root, frozen=True), (True, []))
            for logical, member in readiness.V5_EVIDENCE_SOURCE_NAMES.items():
                with self.subTest(logical=logical):
                    self.assertEqual(readiness.resolve_v5_evidence_path(root, logical), frozen / member)
                    self.assertFalse((root / logical).exists())
            self.assertEqual(
                readiness.resolve_v5_evidence_path(root, "docs/architecture/THAW_PLAN.json"),
                root / "docs/architecture/THAW_PLAN.json",
            )

    def test_current_evidence_is_complete_and_independent_of_frozen_members(self):
        with tempfile.TemporaryDirectory(prefix="v5-evidence-current-") as name:
            root = Path(name)
            frozen = self._frozen_evidence_fixture(root)
            current = root / projections.EVIDENCE_REL
            current.mkdir(parents=True)
            member = "TEST_SUMMARY_V5.json"
            (current / member).write_bytes((frozen / member).read_bytes())
            with self.assertRaisesRegex(core.ControlPlaneError, "V5_EVIDENCE_CURRENT_INCOMPLETE"):
                readiness.resolve_v5_evidence_path(root, projections.EVIDENCE_REL / member)
            self.assertEqual(readiness.resolve_v5_evidence_path(
                root, projections.EVIDENCE_REL / member, frozen=True), frozen / member)
            for path in frozen.iterdir():
                (current / path.name).write_bytes(path.read_bytes())
            (current / "STATE_COUNTS.json").write_bytes(b'{"current":true}\n')
            projections.evidence_manifest(current)
            self.assertEqual(readiness.resolve_v5_evidence_path(
                root, projections.EVIDENCE_REL / "STATE_COUNTS.json"), current / "STATE_COUNTS.json")
            self.assertEqual(readiness.portable_evidence_receipt(root), (True, []))
            self.assertEqual(readiness.portable_evidence_receipt(root, frozen=True), (True, []))
            self.assertNotEqual((current / "STATE_COUNTS.json").read_bytes(),
                                (frozen / "STATE_COUNTS.json").read_bytes())

    def test_frozen_evidence_tampering_never_falls_back_to_live_members(self):
        for member in ("EVIDENCE_MANIFEST.json", "AUTHORITY_MODEL.md", "manifest.sha256"):
            with self.subTest(member=member), tempfile.TemporaryDirectory(prefix="v5-evidence-refuse-") as name:
                root = Path(name)
                frozen = self._frozen_evidence_fixture(root)
                current = root / projections.EVIDENCE_REL
                shutil.copytree(frozen, current)
                (frozen / member).write_bytes(b"changed")
                with self.assertRaisesRegex(core.ControlPlaneError, "V5_EVIDENCE_FROZEN_INVALID"):
                    readiness.resolve_v5_evidence_path(root, projections.EVIDENCE_REL, frozen=True)
                self.assertEqual(readiness.portable_evidence_receipt(root), (True, []))

    def test_current_source_writer_does_not_modify_frozen_source(self):
        with tempfile.TemporaryDirectory(prefix="v5-evidence-writer-") as name:
            root = Path(name)
            frozen = self._frozen_evidence_fixture(root)
            for logical, member in readiness.V5_EVIDENCE_SOURCE_NAMES.items():
                original = (frozen / member).read_bytes()
                core.atomic_write_bytes(root / logical, b"new current version\n")
                self.assertEqual(readiness.resolve_v5_evidence_path(root, logical), root / logical)
                self.assertEqual((frozen / member).read_bytes(), original)
                self.assertEqual(readiness.resolve_v5_evidence_path(root, logical, frozen=True), frozen / member)
            self.assertEqual(readiness.portable_evidence_receipt(root, frozen=True), (True, []))

    def test_seal_ci_uses_committed_cold_bytes_and_rejects_partial_current_tree(self):
        with tempfile.TemporaryDirectory(prefix="v5-evidence-git-") as name:
            root = Path(name)
            frozen = self._frozen_evidence_fixture(root)
            commands = [
                ["git", "init", "--quiet"],
                ["git", "-c", "core.autocrlf=false", "add", "docs/history/v5/V5_DECOUPLING_EVIDENCE"],
                ["git", "-c", "user.name=Private test", "-c", "user.email=private@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Frozen fixture"],
            ]
            for command in commands:
                proc = core.subprocess.run(command, cwd=root, capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            before = seal_ci.stage_a(root, "HEAD")
            self.assertEqual(before["verdict"], "PASS", before)
            (frozen / "AUTHORITY_MODEL.md").write_bytes(b"worktree changed")
            self.assertEqual(seal_ci.stage_a(root, "HEAD")["verdict"], "PASS")
            current = root / projections.EVIDENCE_REL
            current.mkdir(parents=True)
            (current / "TEST_SUMMARY_V5.json").write_bytes(b"partial")
            for command in (
                ["git", "-c", "core.autocrlf=false", "add", "docs/architecture/V5_DECOUPLING_EVIDENCE"],
                ["git", "-c", "user.name=Private test", "-c", "user.email=private@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Partial current fixture"],
            ):
                proc = core.subprocess.run(command, cwd=root, capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            after = seal_ci.stage_a(root, "HEAD")
            self.assertEqual(after["verdict"], "FAIL")
            self.assertEqual(after["reason"], "PORTABLE_MANIFEST_MISSING")
            self.assertEqual(after["evidence_location"], projections.EVIDENCE_REL.as_posix())


if __name__ == "__main__":
    unittest.main(verbosity=2)
