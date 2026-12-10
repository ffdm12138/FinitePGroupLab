"""Ordinary history owner and loaded-source boundary regressions.

All evidence is synthetic and local. No production SQLite, native process,
Lean invocation, or historical receipt is modified.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import re
import sys
import tempfile
from types import FunctionType, SimpleNamespace
import unittest
from unittest.mock import patch

import build_neg_cache
import builds
import native_parent_catalog as catalog
import native_task_evidence as scope
import science_ordinary_history_r131 as history
import scoped_native_runtime as runtime
import strict_evidence_io as evidence


class OrdinaryHistoryBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.history_path = Path(history.__file__).resolve()
        cls.history_raw = cls.history_path.read_bytes()

    def check_history(self):
        runtime.require_current_reader(history, self.history_path, self.history_raw)

    def test_current_static_reader_and_historical_constants(self):
        self.assertIs(catalog.ordinary_history_reader(), history)
        self.assertEqual(history.SCOPE_SHA, "c52323e98ac97937365333ba9c640a4658e16bccca59f4c9648e5842c817e90b")
        self.assertEqual(history.REGISTRATION_SHA, "bf79cbb2eb92ab0151b60ddfbec5d5ed9336d0e31380e05d0f75351ffac0e5c5")
        self.assertEqual(catalog._ORDINARY_HISTORY_READER_SHA,
                         "c02b9d1f50898b6253255c0e36a33c58033596b04f1848c65bc2572eb5412e2b")

    def test_actual_scope_owner_has_current_loaded_source(self):
        path = Path(scope.__file__).resolve()
        runtime.require_current_reader(scope, path, path.read_bytes())
        self.assertEqual(runtime.pin(path.name), hashlib.sha256(path.read_bytes()).hexdigest())

    def test_wrong_module_or_spec_origin_rejected(self):
        bad = self.history_path.with_name("unrelated.py")
        with patch.object(history, "__file__", str(bad)):
            with self.assertRaisesRegex(ValueError, "READER_ORIGIN"):
                self.check_history()
        with patch.object(history, "__spec__", SimpleNamespace(origin=str(bad))):
            with self.assertRaisesRegex(ValueError, "READER_ORIGIN"):
                self.check_history()

    def test_changed_source_bytes_rejected(self):
        with self.assertRaisesRegex(ValueError, "READER_SOURCE"):
            runtime.require_current_reader(history, self.history_path, self.history_raw + b"\n# changed\n")

    def test_stale_loaded_body_rejected_despite_current_file(self):
        replacement = FunctionType((lambda: None).__code__, vars(history), "grant_owner")
        replacement.__module__ = history.__name__
        with patch.object(history, "grant_owner", replacement):
            with self.assertRaisesRegex(ValueError, "READER_LOADED_CODE"):
                self.check_history()

    def test_rebound_function_globals_rejected(self):
        original = history.grant_owner
        replacement = FunctionType(original.__code__, dict(vars(history)), "grant_owner")
        replacement.__module__ = history.__name__
        with patch.object(history, "grant_owner", replacement):
            with self.assertRaisesRegex(ValueError, "READER_LOADED_CODE"):
                self.check_history()

    def test_changed_scope_default_rejected(self):
        path = Path(scope.__file__).resolve()
        with patch.object(scope._worker_scope, "__kwdefaults__", {"direct_output": True}):
            with self.assertRaisesRegex(ValueError, "READER_DEFAULTS:_worker_scope"):
                runtime.require_current_reader(scope, path, path.read_bytes())

    def test_changed_historical_literal_rejected(self):
        with patch.object(history, "SCOPE_SHA", "0" * 64):
            with self.assertRaisesRegex(ValueError, "READER_CONSTANT:SCOPE_SHA"):
                self.check_history()

    def test_changed_task_regex_rejected(self):
        with patch.object(history, "TASK_RE", re.compile(".*")):
            with self.assertRaisesRegex(ValueError, "READER_CONSTANT:TASK_RE"):
                self.check_history()

    def test_catalog_current_pin_is_enforced(self):
        with patch.dict(runtime.CURRENT_PINS, {self.history_path.name: "0" * 64}):
            with self.assertRaisesRegex(ValueError, "ORDINARY_HISTORY_READER_SOURCE"):
                catalog.ordinary_history_reader()

    def test_ordinary_fingerprint_branch_equivalence(self):
        command = ["lake", "env", "lean", "FinitePGroups/FrontierR4/Synthetic.lean"]
        producer = {"class": "B1", "cmd": command,
                    "targets": [{"path": command[-1], "hash": "1" * 64}],
                    "imports": "2" * 64, "toolchain": "3" * 64, "options": "4" * 64}
        valid = {"argv": command, "class": "B1", "neg_cache": producer, "target": command[-1]}
        cases = [valid]
        for key in producer:
            value = copy.deepcopy(valid)
            del value["neg_cache"][key]
            cases.append(value)
        for key, value in (("class", "B2"), ("cmd", ["lake", "build", "Other"])):
            item = copy.deepcopy(valid)
            item["neg_cache"][key] = value
            cases.append(item)
        for value in cases:
            with self.subTest(value=value):
                self.assertEqual(
                    builds._content_fingerprint_is_bound(json.dumps(value)),
                    build_neg_cache.ordinary_content_fingerprint_bound(value))
        self.assertTrue(build_neg_cache.ordinary_content_fingerprint_bound(valid))
        self.assertIs(builds.canonical_build_intent_key, history.build_evidence.canonical_build_intent_key)
        self.assertIs(builds._execution_guard_request_provenance,
                      history.build_evidence._execution_guard_request_provenance)
        self.assertIs(builds._original_build_lock_receipt, history.native_records._original_build_lock_receipt)

    def test_actual_full_import_graph_remains_acyclic(self):
        tools = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(tools))
        try:
            import check_coordinator_boundaries as checker
        finally:
            sys.path.remove(str(tools))
        folder = Path(__file__).resolve().parent
        files = [path for path in folder.glob("*.py") if not path.name.startswith("test_")]
        names = {path.stem for path in files}
        graph = {}
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            graph[path.stem] = sorted(checker.imports_from(tree, names)
                                      | checker.deferred_imports_from(tree, names))
        self.assertEqual(checker.cycles(graph), [])
        self.assertIn("science_ordinary_history_r131", graph["native_parent_catalog"])
        self.assertFalse({"builds", "asset_math_io", "full_build_guard_r12"}
                         & set(graph["science_ordinary_history_r131"]))

    def fixture(self, root, *, write_permission=True, broken_journal=False,
                task_id="TASK-SYNTHETIC-SOURCE-OWNER", txid="TX-SYNTHETIC-SOURCE-OWNER"):
        module = "FinitePGroups.FrontierR4.Synthetic"
        source = module.replace(".", "/") + ".lean"
        card = {"task_id": task_id, "owner_role": "CHILD_WORKER", "lane": "verification",
                "target": source, "write_set": [source] if write_permission else [], "requires_proof_route": True}
        tx = {"transaction_id": txid, "task_id": task_id, "actor": "main", "state": "COMMITTED",
              "receipt": "work/receipts/" + txid + ".receipt.json",
              "applied_at": "2026-11-28T00:00:00Z", "expected_writes": ["docs/dispatch/tasks.jsonl"],
              "files_changed": ["docs/dispatch/tasks.jsonl"], "operations_applied": ["CREATE_FOLLOWUP_TASK"],
              "handoff_sha256": "", "ledger_hash_before": "5" * 64, "ledger_hash_after": "6" * 64,
              "operations": [{"op": "CREATE_FOLLOWUP_TASK", "record": card}]}
        ignored = {"record_sha256", "updated_at", "applied_at", "ledger_hash_before",
                   "ledger_hash_after", "receipt", "projection_journal_completed", "projection_journal_result"}
        sealed = {key: value for key, value in tx.items() if key not in ignored}
        sealed.update(state="APPLYING", files_changed=[], operations_applied=[])
        tx["journal_sha256"] = evidence.digest(sealed)
        sealed["journal_sha256"] = tx["journal_sha256"]
        tx["record_sha256"] = evidence.digest(sealed)
        if broken_journal:
            tx["record_sha256"] = "0" * 64
        receipt_keys = ("transaction_id", "task_id", "state", "applied_at", "record_sha256",
                        "expected_writes", "files_changed", "operations_applied", "handoff_sha256",
                        "ledger_hash_before", "ledger_hash_after")
        receipt = {key: tx[key] for key in receipt_keys}
        for relative, value in (("work/transactions/" + txid + ".json", tx),
                                (tx["receipt"], receipt)):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value), encoding="utf-8")
        claim = {"ts": "2026-11-28T00:00:01Z", "payload": json.dumps({
            "lane": card["lane"], "target": source, "owner_role": "CHILD_WORKER"})}
        row = {"task_id": task_id, "run_id": "RUN-SYNTHETIC-01"}
        return row, module, {"task_admission_transaction": txid}, claim

    def test_real_source_permission_reader_accepts_exact_original_journal(self):
        with tempfile.TemporaryDirectory(prefix="ordinary-scope-") as name:
            root = Path(name)
            row, module, expected, claim = self.fixture(root)
            scope._worker_scope(root, row, module, expected, claim, direct_output=False)

    def test_real_source_permission_reader_rejects_missing_write_scope(self):
        with tempfile.TemporaryDirectory(prefix="ordinary-scope-") as name:
            root = Path(name)
            row, module, expected, claim = self.fixture(root, write_permission=False)
            with self.assertRaisesRegex(ValueError, "WORKER_ORIGINAL_EXACT_SOURCE_SCOPE"):
                scope._worker_scope(root, row, module, expected, claim, direct_output=False)

    def test_real_source_permission_reader_rejects_mutated_journal(self):
        with tempfile.TemporaryDirectory(prefix="ordinary-scope-") as name:
            root = Path(name)
            row, module, expected, claim = self.fixture(root, broken_journal=True)
            with self.assertRaisesRegex(ValueError, "TASK_ADMISSION_JOURNAL_DIGEST"):
                scope._worker_scope(root, row, module, expected, claim, direct_output=False)

    def test_real_source_permission_reader_rejects_changed_original_claim(self):
        with tempfile.TemporaryDirectory(prefix="ordinary-scope-") as name:
            root = Path(name)
            row, module, expected, claim = self.fixture(root)
            claim["payload"] = json.dumps({"lane": "other", "target": module, "owner_role": "CHILD_WORKER"})
            with self.assertRaisesRegex(ValueError, "WORKER_ORIGINAL_EXACT_SOURCE_SCOPE"):
                scope._worker_scope(root, row, module, expected, claim, direct_output=False)

    def identity_fixture(self):
        project = Path(__file__).resolve().parents[2]
        original_path = project / ".coord/build_exit/B-20261124T090236Z-b17a6d95.module.before.json"
        current_path = project / "work/session/R14-20261128/req066-if-parents-and-module-plans-v2/square-current-trusted-inputs.json"
        old_raw, current_raw = original_path.read_bytes(), current_path.read_bytes()
        self.assertEqual(hashlib.sha256(old_raw).hexdigest(),
                         "3e22c3315e733492688285b0de58b1b5047d509ead12419bfe7fddceda70aa68")
        self.assertEqual(hashlib.sha256(current_raw).hexdigest(),
                         "2460be89d5d6ddba64ebe0b360e540fdbeb28b78cea3f64e248a6c5bcf824374")
        original, current = json.loads(old_raw)["inputs"], json.loads(current_raw)
        current = copy.deepcopy(current)
        witness = current["b1"]["source_owner"]["ordinary_history"]
        # This is a private data fixture, not a rerun of trusted_inputs or a
        # current mathematical qualification. Only the proposed output shape
        # and the actual current implementation identity are substituted.
        scope_path = Path(scope.__file__).resolve()
        self.assertEqual(witness["admission"].pop("current_worker_scope_reader"),
                         {"bytes": 4967, "path": "native_task_evidence.py",
                          "sha256": "e48b236fb1142589136cdf934e0b1e047872bfa4cd5af3e14dc5ae717a5a1997"})
        # Preserve the exact original snapshot identity above; independently
        # verify the now-installed scope reader instead of relabeling that
        # historical snapshot as output from the current implementation.
        runtime.require_current_reader(scope, scope_path, scope_path.read_bytes())
        _reader, witness["implementation"] = catalog._ordinary_history_reader()
        return original, current

    def test_original_input_object_joins_current_reader_without_mutation(self):
        original, current = self.identity_fixture()
        original_copy, current_copy = copy.deepcopy(original), copy.deepcopy(current)
        self.assertTrue(catalog.recorded_inputs_current(original, current))
        self.assertTrue(catalog.recorded_inputs_current(current, current))
        self.assertEqual((original, current), (original_copy, current_copy))

    def test_unknown_historical_implementation_and_reference_shape_are_refused(self):
        original, current = self.identity_fixture()
        for field, value in (("path", "tools/coordinator/other.py"), ("bytes", 21457),
                             ("bytes", 21456.0), ("sha256", "0" * 64), ("extra", True)):
            changed = copy.deepcopy(original)
            changed["b1"]["source_owner"]["ordinary_history"]["implementation"][field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(catalog.recorded_inputs_current(changed, current))
        unknown = copy.deepcopy(current)
        unknown["b1"]["source_owner"]["ordinary_history"]["implementation"]["sha256"] = "0" * 64
        self.assertFalse(catalog.recorded_inputs_current(unknown, unknown))

    def test_current_identity_comes_from_actual_guarded_reader(self):
        original, current = self.identity_fixture()
        for field, value in (("path", "tools/coordinator/other.py"), ("bytes", 1),
                             ("bytes", float(current["b1"]["source_owner"]["ordinary_history"]["implementation"]["bytes"])),
                             ("sha256", catalog._ORDINARY_HISTORY_READER_SHA)):
            changed = copy.deepcopy(current)
            changed["b1"]["source_owner"]["ordinary_history"]["implementation"][field] = value
            with self.subTest(field=field):
                self.assertFalse(catalog.recorded_inputs_current(original, changed))
        replacement = FunctionType((lambda: None).__code__, vars(history), "grant_owner")
        replacement.__module__ = history.__name__
        with patch.object(history, "grant_owner", replacement):
            with self.assertRaisesRegex(ValueError, "READER_LOADED_CODE"):
                catalog.recorded_inputs_current(original, current)

    def test_math_and_every_ordinary_history_fact_still_compare_exactly(self):
        original, current = self.identity_fixture()
        witness_prefix = ("b1", "source_owner", "ordinary_history")
        paths = [("source_sha256",), ("derived_setup", "sha256"),
                 ("parents", 0, "source", "sha256"), ("parents", 0, "olean", "sha256"),
                 ("toolchain", "tools", "lean", "sha256"),
                 ("configs", "lake-manifest.json", "sha256"), ("package_revisions", "mathlib"),
                 ("b1", "original_wait", "sha256"), ("b1", "source_owner", "task_id")]
        paths += [(*witness_prefix, *tail) for tail in (
            ("worker_source", "sha256"), ("lease", "lease_id"), ("ack", "acked_at"),
            ("events", "claim", "sha256"), ("admission", "journal_sha256"),
            ("admission", "record_sha256"), ("admission", "contract_sha256"),
            ("admission", "transaction", "sha256"), ("admission", "receipt", "sha256"),
            ("frozen_worker_scope_sha256",), ("frozen_registration_sha256",))]
        for path in paths:
            changed = copy.deepcopy(current)
            node = changed
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] += "-changed"
            with self.subTest(path=path):
                self.assertFalse(catalog.recorded_inputs_current(original, changed))
        changed = copy.deepcopy(current)
        changed["b1"]["source_owner"]["ordinary_history"]["unreviewed_success"] = True
        self.assertFalse(catalog.recorded_inputs_current(original, changed))

    def test_other_layouts_and_runtime_generations_keep_strict_rules(self):
        self.assertTrue(catalog.recorded_inputs_current({"legacy": [1, 2]}, {"legacy": [1, 2]}))
        self.assertFalse(catalog.recorded_inputs_current({"legacy": [1, 2]}, {"legacy": [1, 3]}))
        self.assertFalse(catalog.recorded_inputs_current(None, None))
        self.assertIsNone(runtime.recorded_generation([{"path": "old-only.py"}]))
        self.assertEqual(runtime.recorded_generation([{"path": p} for p in runtime.V2_INPUTS]),
                         runtime.HISTORICAL_GENERATION)
        self.assertEqual(runtime.recorded_generation([{"path": p} for p in runtime.CURRENT_INPUTS]),
                         runtime.GENERATION)
        extra = next(p for p in runtime.CURRENT_INPUTS if p not in runtime.V2_INPUTS)
        with self.assertRaisesRegex(ValueError, "MIXED_GENERATION"):
            runtime.recorded_generation([{"path": p} for p in (*runtime.V2_INPUTS, extra)])
        with self.assertRaisesRegex(ValueError, "UNKNOWN_GENERATION"):
            runtime.pin("native_parent_catalog.py", generation="invented")

    def recorded_consumer_case(self, api, case):
        # The external native-head and registration prerequisites are isolated.
        # The actual consumer, private source/setup/stage/hardlink byte reads,
        # precise input join and loaded-reader guard all execute unchanged.
        with tempfile.TemporaryDirectory(prefix="recorded-identity-") as folder:
            root = Path(folder).resolve()
            target = "FinitePGroups/FrontierR4/NonselfResidualSquareImplementer.lean"
            module, bid = target.removesuffix(".lean").replace("/", "."), "B-identity-fixture"
            job = {"build_id": bid, "validated_target": target}
            paths, _outputs = api.leaf.paths(root, bid, module)
            def write(path, raw):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                return api.leaf.file_bytes(root, path)[1]
            def document(path, value):
                return write(path, json.dumps(value, sort_keys=True).encode())
            source_raw = b"import Init\n"
            source = write(root / target, source_raw)
            source_snapshot = write(paths["source"], source_raw)
            setup_snapshot = document(paths["setup"], {})
            recorded, current = self.identity_fixture()
            for inputs in (recorded, current):
                inputs["source_sha256"] = source["sha256"]
                inputs["derived_setup"]["sha256"] = setup_snapshot["sha256"]
            if case == "inputs":
                current["source_sha256"] = "0" * 64
            elif case == "setup":
                current["derived_setup"]["sha256"] = "0" * 64
            elif case == "permission":
                current["b1"]["source_owner"]["ordinary_history"]["admission"]["journal_sha256"] = "0" * 64
            elif case == "unknown":
                recorded["b1"]["source_owner"]["ordinary_history"]["implementation"]["sha256"] = "0" * 64
            toolchain = {"tools": {"lean": {"path": str(root / "bin/lean.exe")}}}
            before = {"schema": "SCOPED_LEAF_BEFORE_V1", "job": job, "source": source,
                      "source_snapshot": source_snapshot, "setup_snapshot": setup_snapshot,
                      "inputs": recorded, "toolchain": toolchain,
                      "actual_command": api.command(root, bid, toolchain, target),
                      "single_native_head": {"fixture": True}, "artifact_map": {"fixture": True},
                      "grant": {"fixture": True}}
            before_ref = document(paths["before"], before)
            wait_ref = document(root / ".coord/build_exit/fixture.wait.json", {"supervisor_pid": 123})
            stage, dst = api._stage(root, bid, target), api._output(root, module)
            stage_ref = write(stage, b"private synthetic native output")
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.link(stage, dst)
            output = {"schema": "SCOPED_LEAF_NATIVE_OUTPUT_V1", "before": before_ref,
                      "subject_sha256": "fixture-subject", "build_id": bid, "module": module,
                      "original_wait": wait_ref, "source": source, "source_snapshot": source_snapshot,
                      "setup_snapshot": setup_snapshot, "output": dict(stage_ref, path=dst.relative_to(root).as_posix()),
                      "stage": stage_ref, "artifact_map_before_and_after": before["artifact_map"], "grant": before["grant"]}
            output_ref = document(paths["output"], output)
            if case in {"source", "artifact"}:
                path = root / target if case == "source" else stage
                stamp, raw = path.stat(), path.read_bytes()
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            saved = copy.deepcopy((recorded, current))
            with patch.object(api, "source_digest", return_value=source["sha256"]), \
                    patch.object(api, "verify_single_head", return_value=None), \
                    patch.object(api, "trusted_inputs", return_value=current):
                answer = api.validate_recorded(root, job, before_ref, output_ref,
                    "fixture-subject", wait_ref, 0, require_output=True)
            self.assertIs(answer["current"], case == "valid")
            self.assertFalse(answer["fresh_kernel_replay"])
            self.assertFalse(answer["mathematical_acceptance"])
            self.assertEqual((recorded, current), saved)

    def test_r12_actual_consumer_keeps_source_setup_artifact_and_permission_refusals(self):
        import scoped_leaf_producer_r12 as api
        for case in ("valid", "inputs", "setup", "permission", "unknown", "source", "artifact"):
            with self.subTest(case=case):
                self.recorded_consumer_case(api, case)

    def test_r126_actual_consumer_keeps_source_setup_artifact_and_permission_refusals(self):
        import scoped_leaf_producer_r126 as api
        for case in ("valid", "inputs", "setup", "permission", "unknown", "source", "artifact"):
            with self.subTest(case=case):
                self.recorded_consumer_case(api, case)

    def test_admission_omits_redundant_reader_field_but_keeps_real_scope_guard(self):
        with tempfile.TemporaryDirectory(prefix="admission-identity-") as folder:
            root = Path(folder)
            task_id = "TASK-FRONTIER-20261124-R122-P02-R128-LEAN-LEAF-FIXTURE"
            txid = "TX-" + task_id.split("-", 3)[3] + "-01"
            row, module, expected, claim = self.fixture(root, task_id=task_id, txid=txid)
            row["validated_target"] = module.replace(".", "/") + ".lean"
            tx_path = root / "work/transactions" / (txid + ".json")
            tx = json.loads(tx_path.read_text(encoding="utf-8"))
            card = tx["operations"][0]["record"]
            def read_json(project, relative):
                raw, ref = catalog.leaf.file_bytes(project, project / relative, retain=True)
                return json.loads(raw), ref
            api = SimpleNamespace(strict_json=json.loads, _read_json=read_json, digest=evidence.digest)
            with sqlite3.connect(":memory:") as db:
                db.row_factory = sqlite3.Row
                db.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,jsonl_raw TEXT)")
                db.execute("INSERT INTO tasks VALUES(?,?)", (task_id, json.dumps(card)))
                with patch.object(history.stage, "science_build_scope", return_value=True), \
                        patch.object(history.stage, "_committed_maintenance", return_value=True):
                    admission = history._admission(api, root, db, row, module, claim)
                    self.assertNotIn("current_worker_scope_reader", admission)
                    self.assertEqual(admission["journal_sha256"], tx["journal_sha256"])
                    claim["payload"] = json.dumps({"lane": "other", "target": row["validated_target"],
                                                   "owner_role": "CHILD_WORKER"})
                    with self.assertRaisesRegex(ValueError, "WORKER_ORIGINAL_EXACT_SOURCE_SCOPE"):
                        history._admission(api, root, db, row, module, claim)


if __name__ == "__main__":
    unittest.main()
