"""Finite isolated engineering tests. Synthetic positive validators are explicit.

No Lean/Lake is run. A synthetic positive tests issuer composition only; it is
never evidence that a production mathematical asset or ARCH2 passed.
The current issuer consumes byte-exact historical Broker inputs with synthetic
ledger/collector premises. The private old Runner is a hash input, not executed.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import arch2_acceptance as installed
import arch2_coverage as coverage
import arch2_direct_coverage as direct
import core

SNAPSHOT = Path(__file__).resolve().parents[2]
FROZEN_RUN = SNAPSHOT / "work/session/R10-20261117/acceptance/run02"
INPUTS = FROZEN_RUN / "inputs"


class Arch2AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for relative in installed.IMPLEMENTATIONS:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            # The old Runner is a bound historical source input, never imported.
            source = (FROZEN_RUN / "snapshot" / relative
                      if relative == "tools/coordinator/build_runner.py" else SNAPSHOT / relative)
            shutil.copyfile(source, path)
        manifest_path = INPUTS / "main/acceptance_inputs/broker_manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        import hashlib
        self.assertEqual(hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                         "49e5d8ab2c4270e3100b3531c6ac23b197d820770a8639191134b943e96f4b82")
        selected = {"broker_main_acceptance.json", "acceptance_inputs/broker_manifest.json",
                    "acceptance_inputs/canonical_scope.json"}
        for item in manifest["files"]:
            reference = item["snapshot"]
            self.assertTrue(reference["path"].startswith(installed.MAIN))
            selected.add(reference["path"][len(installed.MAIN):])
        for relative in sorted(selected):
            path = self.root / installed.MAIN / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(INPUTS / "main" / relative, path)
        spec = importlib.util.spec_from_file_location("isolated_arch2_issuer",
                                                      self.root / installed.MODULE)
        self.gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.gate)
        (self.root / ".coord").mkdir()
        (self.root / "work/session/R10-20261117/acceptance").mkdir(parents=True)
        self.conn = sqlite3.connect(self.root / ".coord/state.sqlite")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript((SNAPSHOT / "tools/coordinator/schema.sql").read_text(encoding="utf-8"))
        self.now = datetime.now(timezone.utc)
        self.identity = {"task_id": "TASK-SYNTHETIC", "run_id": "RUN-SYNTHETIC",
                         "worker_id": "/synthetic/worker", "lease_id": "LEASE-SYNTHETIC",
                         "fencing_generation": 0, "attempt_id": "ATTEMPT-SYNTHETIC"}
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,heartbeat,write_set) VALUES(?,?,?,?,?)",
            (self.identity["task_id"], "RUNNING", self.identity["run_id"], self.now.isoformat(),
             json.dumps(["work/session/R10-20261117/acceptance/"])))
        self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
            "state,issued_at,expires_at,last_heartbeat,fencing_generation,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (self.identity["lease_id"], self.identity["task_id"], self.identity["run_id"],
             self.identity["worker_id"], "0" * 64, "ACTIVE",
             (self.now - timedelta(minutes=1)).isoformat(),
             (self.now + timedelta(minutes=15)).isoformat(), self.now.isoformat(), 0, "ATTEMPT-SYNTHETIC"))
        self.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                          (self.identity["task_id"], 0, "ATTEMPT-SYNTHETIC"))
        for key, value in ((core.EXECUTION_TRANSITION_STATE_META, "STABLE"),
                           (core.EXECUTION_TRANSITION_TARGET_META, "")):
            self.conn.execute("INSERT INTO meta(key,value) VALUES(?,?)", (key, value))
        self.conn.commit()
        self.root_id = coverage._name_id(coverage._simple_name("Fixture.root"))
        self.consumer_id = coverage._name_id(coverage._simple_name("Fixture.consumer"))
        self.contracts = [
            {"asset_id": "QUAL", "modules": ["Fixture"], "declarations": ["Fixture.root"],
             "asset_declarations": ["Fixture.root"],
             "dependency_asset_ids": [], "assurance_profile": "CURRENT_MATH_ASSET_V2",
             "accepted_scope": {"scope": "synthetic conditional proposition"}},
            {"asset_id": "UNPAID", "modules": ["Unpaid"], "declarations": ["Unpaid.claim"],
             "dependency_asset_ids": [], "claim_status": "CONTRACT_ONLY_NOT_CERTIFIED"},
        ]
        self.write(installed.REGISTRY, {"schema": "TRUSTED_BASE_PORTFOLIO_V1", "assets": self.contracts})
        certs = self.root / "docs/registry/base_certificates.jsonl"
        certs.write_text("# synthetic fixture; no current certificates\n", encoding="utf-8")
        scope = {"schema": "R10_CANONICAL_SCOPE_MANIFEST_V1",
            "denominator": {"registry_ref": self.ref(installed.REGISTRY),
                            "asset_ids": ["QUAL", "UNPAID"], "asset_count": 2},
            "partition": {"QUALIFIED": ["QUAL"], "EXCLUDED_WITH_REASON": [], "FORMAL_UNPAID": ["UNPAID"]},
            "assets": [{"asset_id": c["asset_id"], "contract": c,
                        "contract_ref": {"path": installed.REGISTRY, "json_pointer": "/assets/" + str(i),
                                         "record_sha256": self.gate.io.digest(c)},
                        "modules": c["modules"], "declarations": c["declarations"],
                        "proof_roots": [self.root_id] if i == 0 else [],
                        "reason_codes": [] if i == 0 else ["SYNTHETIC_UNPAID"]} for i, c in enumerate(self.contracts)]}
        self.scope_path = installed.MAIN + "fixture_scope.json"
        self.write(self.scope_path, scope)
        self.value = {"schema": installed.SCHEMA,
            "issued_at": (self.now - timedelta(minutes=1)).isoformat(),
            "expires_at": (self.now + timedelta(minutes=10)).isoformat(),
            "execution_context": self.identity,
            "output": "work/session/R10-20261117/acceptance/fixture_decision.json",
            "implementation_refs": [self.ref(p) for p in sorted(installed.IMPLEMENTATIONS)],
            "policy": self.write(installed.MAIN + "fixture_policy.json", {"synthetic": True}),
            "evidence": self.write(installed.MAIN + "fixture_evidence.json", {"synthetic": True}),
            "scope": self.ref(self.scope_path),
            "broker_manifest": self.ref(installed.MAIN + "acceptance_inputs/broker_manifest.json"),
            "broker_acceptance": self.ref(installed.MAIN + "broker_main_acceptance.json")}
        self.bind_broker_event()
        self.freeze()
        self.checked = {
            "schema": "ARCH2_DIRECT_COVERAGE_RESULT_V1", "same_request_currentness_revalidated": True,
            "inventory": {"declarations": {self.root_id: {}, self.consumer_id: {}},
                          "edges": {self.root_id: {"body": []}, self.consumer_id: {"body": [self.root_id]}}},
            "obligations": {"proof_roots": [self.root_id, self.consumer_id],
                            "contract_eligible_roots": [self.root_id, self.consumer_id]},
        }
        for key in ("policy", "Main_approval_index", "execution_acceptance", "evidence",
                    "collector_result", "collector_event", "companion_implementation",
                    "current_subject_sha256", "static_inputs_sha256", "scope_sha256"):
            self.checked[key] = {"SYNTHETIC_COMPOSITION_ONLY": key}
        self.checked.update(native_identity_scope="ORIGINAL_POPEN_IMAGE_NOT_DESCENDANTS",
            runtime_qualified=False, baseline_qualified=False, semantic_status="UNPAID_SEPARATE_ORIGINAL_S_REVIEW",
            ordinary_trust=["SYNTHETIC_TEST_ONLY"], source_binary_equivalence_proved=False,
            all_runtime_inputs_bound=False, complete_trace_contract_satisfied=False)

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.gate.io.canonical(value) + b"\n")
        return self.ref(relative)

    def ref(self, relative):
        return self.gate.io.reference(self.root, relative)

    def read(self, relative):
        return json.loads((self.root / relative).read_text(encoding="utf-8"))

    def bind_broker_event(self):
        receipt = self.read(installed.MAIN + "broker_main_acceptance.json")
        payload = {"kind": "R10_BROKER_ENGINEERING_ACCEPTANCE",
                   "receipt": self.value["broker_acceptance"]["path"],
                   "sha256": self.value["broker_acceptance"]["sha256"]}
        self.conn.execute("INSERT OR REPLACE INTO events(event_id,ts,event_type,task_id,run_id,agent,payload)"
            " VALUES(?,?,?,?,?,?,?)", (200, self.now.isoformat(), "PROGRESS",
                receipt["task_id"], receipt["run_id"], "main", json.dumps(payload)))
        self.conn.commit()
        event = dict(self.conn.execute("SELECT * FROM events WHERE event_id=200").fetchone())
        self.value["broker_acceptance_event"] = {"event_id": 200, "row_sha256": self.gate.io.digest(event)}

    def freeze(self):
        self.request = self.write(installed.MAIN + "fixture_request.json", self.value)
        payload = {"kind": installed.AUTH, "request": self.request, "execution_context": self.identity}
        self.conn.execute("INSERT OR REPLACE INTO events(event_id,ts,event_type,task_id,run_id,agent,payload)"
            " VALUES(?,?,?,?,?,?,?)", (100, self.now.isoformat(), "PROGRESS",
                self.identity["task_id"], self.identity["run_id"], "main", json.dumps(payload)))
        self.conn.commit()

    def refresh_regression_manifest(self):
        path = installed.MAIN + "acceptance_inputs/broker_manifest.json"
        manifest = self.read(path)
        receipt_path = installed.MAIN + "broker_main_acceptance.json"
        receipt = self.read(receipt_path)
        for row in manifest["files"]:
            row["snapshot"] = self.ref(row["snapshot"]["path"])
            row["source"].update({k: row["snapshot"][k] for k in ("bytes", "sha256")})
            if row["snapshot"]["path"].endswith("/p01.parent.json"):
                receipt["p01_parent_sha256"] = row["snapshot"]["sha256"]
            if row["snapshot"]["path"].endswith("/fx/p01/suite_result.json"):
                receipt["p01_suite_sha256"] = row["snapshot"]["sha256"]
        self.value["broker_acceptance"] = self.write(receipt_path, receipt)
        manifest["accepted_by"] = self.value["broker_acceptance"]
        self.value["broker_manifest"] = self.write(path, manifest)
        self.bind_broker_event()
        self.freeze()

    def asset_result(self, root, key, **kwargs):
        return {"asset_reuse_ready": True, "blockers": [],
                "current_asset_evidence": {"status": "ASSET_EVIDENCE_VALID_V2",
                                           "SYNTHETIC_COMPOSITION_ONLY": True},
                "accepted_scope": self.contracts[0]["accepted_scope"]}

    @contextmanager
    def paid(self, checked=None, asset=None):
        with patch.object(self.gate, "validate_direct_coverage",
                          return_value=deepcopy(self.checked if checked is None else checked)), \
             patch.object(self.gate, "asset_check", side_effect=asset or self.asset_result):
            yield

    def issue(self):
        return self.gate.issue(self.root, self.request, 100)

    def test_synthetic_composition_issues_exact_subset_and_keeps_limits(self):
        with self.paid():
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_FINAL_ACCEPTED")
        self.assertEqual(result["components"]["canonical_scope"]["partition"]["FORMAL_UNPAID"], ["UNPAID"])
        self.assertFalse(result["components"]["direct_coverage"]["baseline_qualified"])
        self.assertFalse(result["ARCH7_FINAL_ACCEPTED"])
        self.assertEqual(result["stage_transition"], "NONE")
        self.assertEqual(result["components"]["broker_regressions"]["permanent_wait_failure"], "UNKNOWN_PRESERVED")
        self.assertEqual(result["components"]["broker_regressions"]["production_sha256"],
                         "3afa4d1ad09df44e4d45d4cae07963e196f6efa812572347ef86dfc3dd5a9a21")
        row = self.conn.execute("SELECT * FROM events WHERE event_id=?", (result["event_id"],)).fetchone()
        self.assertEqual(row["agent"], "main")
        self.assertEqual(json.loads(row["payload"])["receipt"], result["receipt"])

    def test_real_twenty_asset_scope_refuses_without_discarding_evidence(self):
        shutil.copyfile(INPUTS / "registry/base_contracts.json", self.root / installed.REGISTRY)
        self.value["scope"] = self.ref(installed.MAIN + "acceptance_inputs/canonical_scope.json")
        self.value["policy"] = self.value["evidence"] = None
        self.freeze()
        result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        scope = result["components"]["canonical_scope"]
        self.assertEqual(len(scope["unpaid_assets"]), 20)
        self.assertEqual(scope["qualified_assets"], [])
        self.assertIn("CURRENT_PRODUCER_COLLECTOR_UNPAID", {d["code"] for d in result["unpaid"]})

    def test_actual_direct_public_validator_refuses_missing_approval_index(self):
        self.assertFalse((self.root / coverage.INDEX_PATH).exists())
        spec = importlib.util.spec_from_file_location("isolated_arch2_direct_negative",
                                                     self.root / direct.SELF_PATH)
        actual = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(actual)
        self.assertEqual(Path(actual.__file__).resolve(), (self.root / direct.SELF_PATH).resolve())
        with self.assertRaises((OSError, ValueError)) as caught:
            actual.validate_direct_coverage(self.root, self.value["policy"], self.value["evidence"])
        self.assertIn("ARCH2_COVERAGE_APPROVAL_INDEX", str(caught.exception))

    def test_arbitrary_flags_are_not_request_authority(self):
        self.value["ARCH2_FINAL_ACCEPTED"] = True
        self.freeze()
        with self.assertRaises(ValueError):
            self.issue()
        self.assertFalse((self.root / self.value["output"]).exists())

    def test_forged_event_and_worker_marker_refuse(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=100")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "MAIN_AUTHORIZATION_EVENT"):
            self.issue()
        from argparse import Namespace
        rc = self.gate.cmd_arch2_acceptance(Namespace(_control_plane="worker", actor="main"))
        self.assertEqual(rc, 1)
        self.assertFalse((self.root / self.value["output"]).exists())

    def test_expired_lease_and_stale_fence_refuse(self):
        self.conn.execute("UPDATE worker_leases SET expires_at=?",
                          ((self.now - timedelta(seconds=1)).isoformat(),))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LIVE_IDENTITY_STALE"):
            self.issue()
        self.conn.execute("UPDATE worker_leases SET expires_at=?",
                          ((self.now + timedelta(minutes=15)).isoformat(),))
        self.conn.execute("UPDATE task_fencing SET fencing_generation=1")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LIVE_IDENTITY_OR_FENCE"):
            self.issue()

    def test_changed_current_implementation_refuses(self):
        path = self.root / "tools/coordinator/build_runner.py"
        path.write_bytes(path.read_bytes() + b"\n# synthetic changed source\n")
        with self.assertRaisesRegex(ValueError, "REFERENCE_CHANGED"):
            self.issue()
        self.value["implementation_refs"] = [self.ref(p) for p in sorted(installed.IMPLEMENTATIONS)]
        self.freeze()
        with self.paid():
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("REGRESSION_CURRENT_BROKER_SHA" in d["detail"] for d in result["unpaid"]))

    def test_original_parent_unknown_nonzero_and_bool_cannot_be_exit_zero(self):
        path = installed.MAIN + "acceptance_inputs/broker/p01.parent.json"
        original = self.read(path)
        for actual in (None, 7, False):
            with self.subTest(actual=actual):
                parent = {**original, "actual_test_wait_return": actual}
                self.write(path, parent)
                self.refresh_regression_manifest()
                with self.assertRaisesRegex(ValueError, "REGRESSION_PARENT_WAIT"):
                    self.gate.regressions(self.root, self.conn, self.value)

    def test_expected_permanent_wait_failure_cannot_be_upgraded(self):
        path = installed.MAIN + "acceptance_inputs/broker/fx/p01/wait_forever/.coord/build_exit/B-fixture.metadata.json"
        meta = self.read(path)
        meta["child_returncode"] = meta["returncode"] = 0
        self.write(path, meta)
        self.refresh_regression_manifest()
        with self.assertRaisesRegex(ValueError, "REGRESSION_UNKNOWN_PROMOTED"):
            self.gate.regressions(self.root, self.conn, self.value)

    def test_public_producer_failure_cannot_be_replaced_by_flags(self):
        with patch.object(self.gate, "validate_direct_coverage",
                          side_effect=ValueError("CURRENT_PRODUCER_OR_ORIGINAL_WAIT_UNPAID")):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("CURRENT_PRODUCER_OR_ORIGINAL_WAIT_UNPAID" in d["detail"] for d in result["unpaid"]))

    def test_scope_denominator_omission_refuses(self):
        scope = self.read(self.scope_path)
        scope["partition"]["FORMAL_UNPAID"] = []
        self.value["scope"] = self.write(self.scope_path, scope)
        self.freeze()
        with self.paid():
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("SCOPE_PARTITION_OMISSION_OR_OVERLAP" in d["detail"] for d in result["unpaid"]))

    def test_real_consumer_edge_is_required(self):
        checked = deepcopy(self.checked)
        checked["inventory"]["edges"][self.consumer_id]["body"] = []
        with self.paid(checked):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("REAL_DOWNSTREAM_PROOF_BODY_CONSUMER_ABSENT" in d["detail"] for d in result["unpaid"]))

    def test_current_asset_certificate_is_required_beside_kernel_roots(self):
        def unpaid(*args, **kwargs):
            return {"asset_reuse_ready": False, "blockers": ["ACTUAL_L3_UNPAID"],
                    "current_asset_evidence": {"status": "INVALID_OR_STALE",
                                               "reasons": ["CURRENT_CERTIFICATE_ABSENT"]}}
        with self.paid(asset=unpaid):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("CURRENT_CERTIFICATE_ABSENT" in d["detail"] for d in result["unpaid"]))

    def test_paths_cannot_escape_or_cross_task_write_scope(self):
        for output in ("../escape.json", "work/session/R10-20261117/other_worker/decision.json"):
            with self.subTest(output=output):
                self.value["output"] = output
                self.freeze()
                with self.assertRaises(ValueError):
                    self.issue()

    def test_live_resource_lock_blocks_issuance(self):
        (self.root / "tools/coordinator/.lean_resource.lock").write_bytes(b"BUILD:synthetic:B1")
        with self.assertRaisesRegex(ValueError, "LEAN_RESOURCE_LOCK_PRESENT"):
            self.issue()

    def test_replay_never_overwrites_receipt_or_appends_second_result(self):
        with self.paid():
            first = self.issue()
            raw = (self.root / self.value["output"]).read_bytes()
            with self.assertRaises(FileExistsError):
                self.issue()
        self.assertEqual((self.root / self.value["output"]).read_bytes(), raw)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM events WHERE event_id>200").fetchone()[0], 1)
        self.assertGreater(first["event_id"], 200)

    def test_actual_first_issue_without_fence_row_is_accepted(self):
        import leases
        self.conn.execute("DELETE FROM task_fencing")
        self.conn.execute("DELETE FROM worker_leases")
        # Only the unrelated policy TTL is fixed. Real production issuance,
        # schema and first-attempt fence behavior run against the isolated DB.
        with patch.object(leases, "get_stale_seconds", return_value=600):
            minted = leases.issue_worker_lease(self.conn, self.root,
                task_id=self.identity["task_id"], run_id=self.identity["run_id"],
                worker_id=self.identity["worker_id"])
        minted.pop("lease_token")
        self.conn.commit()
        self.assertIsNone(self.conn.execute("SELECT * FROM task_fencing").fetchone())
        self.identity.update(lease_id=minted["lease_id"], attempt_id=minted["attempt_id"],
                             fencing_generation=int(minted["fencing_generation"]))
        self.freeze()
        with self.paid():
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_FINAL_ACCEPTED")
        self.assertEqual(result["execution_context"]["attempt_id"], minted["attempt_id"])
        self.assertIsNone(self.conn.execute("SELECT * FROM task_fencing").fetchone())

    def test_initial_fence_zero_rejects_ambiguous_live_leases(self):
        self.conn.execute("DELETE FROM task_fencing")
        row = dict(self.conn.execute("SELECT * FROM worker_leases").fetchone())
        row["lease_id"] = "LEASE-AMBIGUOUS"
        columns = ",".join(row)
        marks = ",".join("?" for _ in row)
        self.conn.execute("INSERT INTO worker_leases(" + columns + ") VALUES(" + marks + ")", tuple(row.values()))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "UNIQUE_CURRENT_WORKER_LEASE_REQUIRED"):
            self.issue()
        self.assertIsNone(self.conn.execute("SELECT * FROM task_fencing").fetchone())

    def test_wrong_declared_or_existing_fence_attempt_is_rejected(self):
        self.conn.execute("DELETE FROM task_fencing")
        self.conn.commit()
        self.identity["attempt_id"] = "ATTEMPT-WRONG"
        self.freeze()
        with self.assertRaisesRegex(ValueError, "LIVE_IDENTITY_OR_FENCE"):
            self.issue()
        self.identity["attempt_id"] = "ATTEMPT-SYNTHETIC"
        self.freeze()
        self.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                          (self.identity["task_id"], 0, "ATTEMPT-OTHER"))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LIVE_IDENTITY_OR_FENCE"):
            self.issue()

    def test_main_cli_registration_preserves_passive_plan(self):
        import main_cli
        parser = main_cli.build_parser()
        plan = parser.parse_args(["plan"])
        self.assertTrue(main_cli.passive_main_observation(plan))
        command = parser.parse_args(["arch2-acceptance", "--request", "main/request.json",
                                     "--authorization-event", "100"])
        self.assertEqual(command.func.__name__, "cmd_arch2_acceptance")


    def export_consumer(self):
        # Synthetic composition fixture: exports include the real consumer role.
        contract = self.contracts[0]
        contract["declarations"] = ["Fixture.root", "Fixture.consumer"]
        registry = self.write(installed.REGISTRY,
                              {"schema": "TRUSTED_BASE_PORTFOLIO_V1", "assets": self.contracts})
        scope = self.read(self.scope_path)
        scope["denominator"]["registry_ref"] = registry
        row = scope["assets"][0]
        row["contract"] = deepcopy(contract)
        row["declarations"] = list(contract["declarations"])
        row["contract_ref"]["record_sha256"] = self.gate.io.digest(contract)
        self.value["scope"] = self.write(self.scope_path, scope)
        self.freeze()

    def test_exported_consumer_is_not_an_asset_proof_root(self):
        self.export_consumer()
        with self.paid():
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_FINAL_ACCEPTED")
        qualified = result["components"]["canonical_scope"]["qualified_assets"]
        self.assertEqual(len(qualified), 1)
        self.assertEqual(qualified[0]["proof_roots"], [self.root_id])
        self.assertEqual(qualified[0]["consumer_edges"],
                         [{"consumer": self.consumer_id, "used_roots": [self.root_id]}])
        self.assertTrue(qualified[0]["current_asset_evidence"]["SYNTHETIC_COMPOSITION_ONLY"])

    def test_exported_consumer_proof_cannot_replace_missing_asset_proof(self):
        self.export_consumer()
        checked = deepcopy(self.checked)
        checked["obligations"]["proof_roots"] = [self.consumer_id]
        checked["obligations"]["contract_eligible_roots"] = [self.consumer_id]
        with self.paid(checked):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("CURRENT_QUALIFIED_PROOF_ROOTS" in d["detail"] for d in result["unpaid"]))

    def test_exported_consumer_must_be_eligible(self):
        self.export_consumer()
        checked = deepcopy(self.checked)
        checked["obligations"]["contract_eligible_roots"] = [self.root_id]
        with self.paid(checked):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("REAL_DOWNSTREAM_PROOF_BODY_CONSUMER_ABSENT" in d["detail"]
                            for d in result["unpaid"]))

    def test_exported_consumer_type_edge_cannot_replace_body_edge(self):
        self.export_consumer()
        checked = deepcopy(self.checked)
        checked["inventory"]["edges"][self.consumer_id] = {"body": [], "type": [self.root_id]}
        with self.paid(checked):
            result = self.issue()
        self.assertEqual(result["decision"], "ARCH2_REFUSED")
        self.assertTrue(any("REAL_DOWNSTREAM_PROOF_BODY_CONSUMER_ABSENT" in d["detail"]
                            for d in result["unpaid"]))


if __name__ == "__main__":
    unittest.main()
