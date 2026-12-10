"""Historical observation issuance on actual private files, never Lean proof.

The original native OS/Job reader is an explicit seam. Original producer
publication, its Main SQLite join, task contract, complete synthetic stdout
parser, file SHA checks and receipt writer use their actual production bodies.
No current mathematical closure, native execution, L2/L3/L4, or cache credit is
claimed by these fixtures. SQLite is a fresh in-memory database.
"""
from __future__ import annotations

import copy
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import certification_observe as observe
import metadata_observer_inputs as capsule
import lineage_evidence as lineage
import test_bounded_metadata as wire
from test_metadata_observer_inputs import ObserverFixture


class RecordedObserveIssuanceTests(ObserverFixture):
    def setUp(self):
        super().setUp()
        # This fixture has no real resource/custody interval. It is explicitly
        # a consumer fixture, not a substitute for the native-chain tests.
        with patch.object(observe, "_producer_engineering_unpaid", return_value=[]):
            preparation = observe.prepare_observe(self.root, self.conn,
                task_id=self.observe_id, producer_build_id=self.row["build_id"],
                producer_snapshot=self.producer_ref["path"],
                reader_toolchain_snapshot=self.reader_ref["path"])
        self.package_ref = preparation["package"]
        self.package = inputs.strict_json(inputs.read_bound(self.root, self.package_ref))
        card = inputs.strict_json(inputs.read_bound(self.root, preparation["admission"]))[0]["record"]
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.observe_id, inputs.canonical(card).decode()))
        self.signed_card = card
        self.binding = self.package["binding"]
        self.source_ref = self.package["source"]
        self.q = inputs.strict_json(inputs.read_bound(self.root, self.binding["query"]))
        self.basis = inputs.strict_json(inputs.read_bound(self.root, self.binding["basis"]))
        self.build_id = "B-observation-fixture"
        self.native_row = {"build_id": self.build_id, "task_id": self.observe_id,
            "validated_target": self.source_ref["path"], "source_fingerprint": self.source_ref["sha256"]}
        selection = capsule.plan(self.root, binding_value=self.binding, build_kind="LEAN_FILE",
            target=self.source_ref["path"], source_fingerprint=self.source_ref["sha256"])
        recipe = capsule.execution_recipe(self.root, selection, build_id=self.build_id)
        self.data = capsule._observation_summary(self.root, selection, recipe=recipe)
        marker = self.write(".coord/metadata_bootstrap/" + self.build_id + "/.owner.json",
                            capsule.workspace_marker(self.binding, recipe))
        before = [inputs.root_reference(self.root, self.root / name)
                  for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml")]
        before += [self.binding[key] for key in capsule.REFERENCE_FIELDS]
        before.append(self.source_ref)
        subject = {"inputs_before": before, **capsule.subject_fields(self.binding, recipe, marker)}
        self.raw_native = {"subject": subject, "metadata_data_observation": copy.deepcopy(self.data),
                           "fixture": "not a real native metadata record"}
        self.rows = self.records()
        stdout = self.write(".coord/build_exit/" + self.build_id + ".stdout", wire.wire(self.rows).encode())
        self.evidence = {"metadata": self.raw_native, "header_data": self.binding,
            "controller": {"metadata_data_observation": copy.deepcopy(self.data)},
            "terminal": True, "child_returncode": 0, "inputs_current": False,
            "historical_native_interval_verified": True,
            "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
            "mathematical_acceptance": False, "resource_quiescence_qualified": True,
            "resource_observation": {"fixture": "no native OS claim"}, "verified_stdout": stdout,
            **{key: self.write(".coord/build_exit/" + self.build_id + "." + key + ".json", {"fixture": key})
               for key in ("verified_metadata", "original_wait", "main_ack", "main_job_closure", "controller_ref")}}
        self.sidecar = self.write(".coord/build_exit/" + self.build_id + ".owned.inputs.after.json",
                                 {"fixture": "final-rehash object; V4 protocol tested separately"})
        self.evidence["checked"] = [self.evidence["verified_metadata"], stdout, self.sidecar]
        qualified = {**self.data, "native_input_interval_qualified": True,
            "reader_tcb_observation": {**self.data["reader_tcb_observation"],
                                       "native_input_interval_qualified": True}}
        self.native_pass = {"event_id": 3, "event_type": "BUILD_PASS", "agent": "main",
            "build_id": self.build_id,
            "payload": inputs.canonical({"metadata_data_observation": qualified}).decode()}

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def records(self):
        module, name = self.q["target_module"], self.q["fqns"][0]
        rows = wire.base_records(self.q)
        rows[0][1]["target_module"] = module
        rows = [item for item in rows if item[0] == "header"]
        rows += [("module", {"module": mod, "has_data": True, "is_module": True,
                  "imports": [{"module": dep, "import_all": False, "exported": True, "meta": False}
                              for dep in rec["imports"]]}) for mod, rec in sorted(self.basis["modules"].items())]
        rows += [("declaration", wire.declaration(name, "theorem", module,
                    type_deps=["True"], body_deps=["True.intro"])),
                 ("target", {"name": name, "declaring_module": module, "level_parameters": [],
                    "type_expr": wire.expression(), "type_display": "True", "type_display_authoritative": False,
                    "axioms": []}),
                 ("declaration", wire.declaration("True", "inductive", "Init.Prelude",
                    structural=["True", "True.intro"])),
                 ("declaration", wire.declaration("True.intro", "constructor", "Init.Prelude",
                    type_deps=["True"], structural=["True"]))]
        return rows

    def seams(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(lineage.native_evidence, "read_main_interval",
            return_value=(self.native_row, self.evidence, self.native_pass, self.raw_native)))
        stack.enter_context(patch.object(capsule, "producer_engineering_unpaid", return_value=[]))
        return stack

    def consume(self):
        with self.seams():
            return lineage.recorded_observe_context(self.root, self.conn,
                package_path=self.package_ref["path"], build_id=self.build_id)

    def issue(self):
        with self.seams():
            return observe.qualify_observe(self.root, self.conn,
                package_path=self.package_ref["path"], build_id=self.build_id)

    def test_historical_issuance_parses_bound_output_without_current_replanning(self):
        with patch.object(capsule, "plan", side_effect=AssertionError("current replan")), \
             patch.object(capsule, "verify_recorded_metadata_inputs", side_effect=AssertionError("current math")), \
             patch.object(observe, "_native_pass", side_effect=AssertionError("current terminal")):
            result = self.consume()
        self.assertEqual(set(result["metadata"]["declarations"]), {self.q["fqns"][0], "True", "True.intro"})
        self.assertFalse(result["observed"]["inputs_current"])
        self.assertFalse(result["observed"]["mathematical_sources_current"])
        self.assertFalse(result["observed"]["mathematical_acceptance"])
        self.assertTrue(result["observed"]["metadata_data_observation"]["native_input_interval_qualified"])
        self.assertFalse(self.data["native_input_interval_qualified"])

    def test_original_source_locks_and_small_manifest_bytes_remain_binding(self):
        refs = [self.source_ref, *(self.binding[k] for k in capsule.REFERENCE_FIELDS),
                self.subject["frozen_statement"],
                *(inputs.root_reference(self.root, self.root / name)
                  for name in ("lean-toolchain", "lakefile.toml", "lake-manifest.json"))]
        for ref in refs:
            path = self.root / ref["path"]
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b" ")
                with self.subTest(path=ref["path"]), self.assertRaises(ValueError):
                    self.consume()
            finally:
                path.write_bytes(raw)

    def test_no_current_or_unverified_interval_can_enter_historical_issuance(self):
        for key, value in (("inputs_current", True), ("historical_native_interval_verified", False),
                           ("mathematical_acceptance", True), ("evidence_scope", "CURRENT_CACHE")):
            previous = self.evidence[key]
            try:
                self.evidence[key] = value
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED"):
                    self.consume()
            finally:
                self.evidence[key] = previous

    def test_original_controller_reader_and_main_data_joins_are_exact(self):
        controller = self.evidence["controller"]["metadata_data_observation"]
        controller["mathematical_acceptance"] = True
        with self.assertRaisesRegex(ValueError, "ORIGINAL_RECORDED_METADATA_OBSERVATION"):
            self.consume()
        self.evidence["controller"]["metadata_data_observation"] = copy.deepcopy(self.data)
        self.data = self.raw_native["metadata_data_observation"]
        reader = self.data["reader_tcb_observation"]
        old = reader["schema"]
        reader["schema"] = "FAKE_READER"
        self.evidence["controller"]["metadata_data_observation"] = copy.deepcopy(self.data)
        with self.assertRaisesRegex(ValueError, "ORIGINAL_RECORDED_READER_OBSERVATION"):
            self.consume()
        reader["schema"] = old
        self.evidence["controller"]["metadata_data_observation"] = copy.deepcopy(self.data)
        self.native_pass["payload"] = "{}"
        with self.assertRaisesRegex(ValueError, "MAIN_METADATA_DATA_JOIN"):
            self.consume()

    def test_missing_or_aliased_original_reference_cannot_be_borrowed(self):
        before = self.raw_native["subject"]["inputs_before"]
        original = list(before)
        before.append(before[0])
        with self.assertRaisesRegex(ValueError, "ORIGINAL_OBSERVER_MATHEMATICAL_BINDINGS"):
            self.consume()
        before[:] = [r for r in original if r != self.binding["reader_setup"]]
        with self.assertRaisesRegex(ValueError, "ORIGINAL_OBSERVER_SIGNED_REFERENCE"):
            self.consume()

    def test_actual_producer_main_ledger_and_signed_observer_task_are_required(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.consume()
        self.conn.execute("UPDATE events SET agent='main' WHERE event_id=2")
        card = copy.deepcopy(self.signed_card)
        card["certification_subject"]["asset_id"] = "CHANGED-SUBJECT"
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?",
                          (inputs.canonical(card).decode(), self.observe_id))
        with self.assertRaisesRegex(ValueError, "SIGNED_OBSERVER_PACKAGE"):
            self.consume()

    def test_final_reread_refuses_sidecar_source_package_or_statement_changed_during_parse(self):
        parser = lineage.metadata.parse_output
        refs = [self.sidecar, self.source_ref, self.package_ref, self.subject["frozen_statement"]]
        for ref in refs:
            path = self.root / ref["path"]
            raw = path.read_bytes()
            def changed(*args, **kwargs):
                result = parser(*args, **kwargs)
                path.write_bytes(raw + b" ")
                return result
            try:
                with self.subTest(path=ref["path"]), \
                     patch.object(lineage.metadata, "parse_output", side_effect=changed), \
                     self.assertRaises(ValueError):
                    self.consume()
            finally:
                path.write_bytes(raw)

    def test_receipt_writer_rejects_forged_current_scope_before_any_write(self):
        context = self.consume()
        for key, value in (("evidence_scope", "CURRENT_CACHE"), ("inputs_current", True),
                           ("mathematical_sources_current", True)):
            forged = copy.deepcopy(context)
            forged["observed"][key] = value
            with self.subTest(key=key), \
                 patch.object(lineage, "recorded_observe_context", return_value=forged), \
                 patch.object(observe, "_write_receipt") as writer, \
                 self.assertRaisesRegex(ValueError, "RECORDED_OBSERVATION_SCOPE"):
                observe.qualify_observe(self.root, self.conn,
                    package_path=self.package_ref["path"], build_id=self.build_id)
            writer.assert_not_called()

    def test_receipt_preserves_old_partial_and_keeps_current_math_and_cache_unpaid(self):
        directory = self.package_ref["path"].removesuffix("preparation.json")
        previous = b'{"fixture":"prior current-terminal partial must remain unchanged"}\n'
        old = self.write(directory + "native_observation.json", previous)
        old_pass = self.write(directory + "observer_main_pass.json", self.native_pass)
        result = self.issue()
        self.assertEqual((self.root / old["path"]).read_bytes(), previous)
        self.assertEqual(inputs.root_reference(self.root, self.root / old_pass["path"]), old_pass)
        receipt = inputs.strict_json(inputs.read_bound(self.root, result["receipt"]))
        self.assertEqual(receipt["native_observation"]["path"], directory + "native_observation-historical-v1.json")
        for field in ("current_mathematical_inputs_rechecked", "current_build_reuse_qualified", "mathematical_acceptance"):
            self.assertIs(receipt[field], False)
            self.assertIs(result[field], False)
        self.assertEqual(receipt["native_evidence_scope"], "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL")
        self.assertEqual((receipt["l2"], receipt["l3"], receipt["l4"]),
                         ("UNPAID_TRUSTED_PARENT_PROVENANCE", "PENDING_INDEPENDENT_REVIEW", "NOT_SETTLED"))
        self.assertLess(result["receipt"]["bytes"], 30000)

    def test_actual_parser_refuses_incomplete_output_even_with_a_new_raw_reference(self):
        self.evidence["verified_stdout"] = self.write(self.evidence["verified_stdout"]["path"],
            wire.wire(self.rows, footer=False).encode())
        with self.assertRaisesRegex(ValueError, "INCOMPLETE|FOOTER"):
            self.consume()


if __name__ == "__main__":
    unittest.main()
