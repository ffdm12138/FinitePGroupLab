"""Ancestor consumption regressions for the actual V4/V7 failure shape.

Main 66925's immutable metadata is 24570 bytes, SHA-256
1cf4eadfa35d89b1a1220b9f33aa00b8c54fcadedbb2a46a47e4a29019b54fff.
It records V4 metadata, producer inputs V7, and ancestor task inputs V2.
These fixtures use those literal versions, real private files, the actual compact
wire parser/renderer and Main ledger joins. Package/native authentication seams
are explicitly synthetic; no fixture claims an actual native interval or proof.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ancestor_kernel as ancestor
import build_input_manifest as inputs
import certification_observe as observe
import metadata_observer_inputs as capsule
import test_ancestor_kernel as wire_tests
import test_ancestor_companion_roots as roots_tests


class AncestorNativeGenerationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ancestor-generation-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.serial = 0

    def put(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def case(self, *, profile="OWNED_LEAN_PRODUCER_INPUTS_V7", version=4, four_roots=True):
        self.serial += 1
        directory = "work/session/private-ancestor-generation/case-" + str(self.serial) + "/"
        bid = "B-PRIVATE-ANCESTOR-GENERATION-" + str(self.serial)
        task = "TASK-PRIVATE-ANCESTOR-" + str(self.serial)
        q, modules, _rows = wire_tests.fixture()
        q["requested_roots"] = (["A.CharacterSpace", "A.Implements"] if four_roots else []) + [
            "A.functional", "A.functional_apply"]
        q = ancestor.query_with_compact_wire(ancestor.query_with_chunked_encoding(q))
        rows = [wire_tests.declaration(0, "propext", 0, "axiom", [], []),
            wire_tests.declaration(1, "A.CharacterSpace", 1, "definition", [0], [0], [1]),
            wire_tests.declaration(2, "A.Implements", 1, "definition", [0], [0], [2]),
            wire_tests.declaration(3, "A.functional", 1, "theorem", [0, 1, 2], [0], [3]),
            wire_tests.declaration(4, "A.functional_apply", 1, "theorem", [0, 1, 2], [3], [4])]
        query_ref = self.put(directory + "query.json", q)
        template = (Path(__file__).parent / Path(ancestor.template_path(q)).name).read_bytes()
        self.put(ancestor.template_path(q), template)
        source = self.put(directory + "bounded_inspector.lean",
            ancestor.render_target(template.decode("utf-8"), q).encode("utf-8"))
        binding = {"schema": ("LEAN_ANCESTOR_DATA_TASK_INPUTS_V2" if four_roots
                              else "LEAN_ANCESTOR_DATA_TASK_INPUTS_V1"), "query": query_ref}
        for field in capsule.ANCESTOR_REFERENCE_FIELDS:
            if field != "query":
                binding[field] = self.put(directory + field + ".json", {"private_fixture": field})
        if four_roots:
            binding["root_scope"] = self.put(directory + "root_scope.json", {"private_fixture": "four roots"})
        capsule.ancestor_binding(binding)
        phase = {"schema": capsule.ANCESTOR_PHASE_SCHEMA, "mode": "DISCOVER"}
        package = {"schema": observe.ANCESTOR_PACKAGE_SCHEMA, "task_id": task, "mode": "DISCOVER",
            "binding": binding, "source": source, "subject": {"private_fixture": True},
            "producer_build_id": "B-PRIVATE-PRODUCER", "mathematical_acceptance": False}
        package_ref = self.put(directory + "preparation.json", package)
        wire = wire_tests.CompactWireTests().encoded(q, modules, rows)
        stdout = self.put(".coord/build_exit/" + bid + ".stdout", wire)
        schema = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V" + str(version)
        subject = {"schema": "ORDINARY_LEAN_COMMAND_SUBJECT_V3", "input_profile": profile,
            "artifact_ancestor_inputs": binding, "ancestor_recipe": {}, "ancestor_workspace": {}}
        raw_data = {"schema": capsule.ANCESTOR_OBSERVATION_SCHEMA, "scope": capsule.ANCESTOR_SCOPE,
            "current": True, "source": source, "binding": binding, "query_sha256": ancestor.digest(q),
            "native_input_interval_qualified": False, "mathematical_acceptance": False,
            "compilation_closure_qualified": False, "parent_l2_qualified": False,
            "reader_tcb_observation": {"schema": "LEAN_ANCESTOR_READER_TCB_OBSERVATION_V1",
                "current": True, "native_input_interval_qualified": False, "mathematical_acceptance": False}}
        raw = {"schema": schema, "subject": subject, "stdout": stdout,
               "ancestor_data_observation": raw_data}
        if version == 4:
            subject["metadata_schema"] = schema
            raw["inputs_after_ref"] = self.put(".coord/build_exit/" + bid + ".owned.inputs.after.json",
                {"private_fixture": "native authentication is the explicit seam"})
        else:
            raw["inputs_after"] = []
        # Round trip the exact V4/V7 shape through the real strict JSON codec.
        raw_ref = self.put(".coord/build_exit/" + bid + ".metadata.json", raw)
        raw = inputs.strict_json(inputs.read_bound(self.root, raw_ref))
        qualified = {**raw_data, "native_input_interval_qualified": True,
            "reader_tcb_observation": {**raw_data["reader_tcb_observation"],
                                       "native_input_interval_qualified": True}}
        native = {"row": {"task_id": task}, "metadata": raw, "stdout": stdout,
            "build_pass_event": {"event_id": 17, "payload": {"ancestor_data_observation": qualified}}}
        return {"package_tuple": (package_ref, package, directory, q, phase, {"private_fixture": True}),
                "package": package, "native": native, "build_id": bid, "query": q, "wire": wire}

    @contextmanager
    def original_authority_seams(self, case):
        # Do not replace _ancestor_context, the checked selector, data join,
        # exact source rendering, bounded reads, parser, or receipt writer.
        with patch.object(observe, "_read_ancestor_package", return_value=case["package_tuple"]), \
             patch.object(ancestor, "validate_native_build", return_value=case["native"]) as native:
            yield native

    def consume(self, case, *, mode="DISCOVER"):
        with self.original_authority_seams(case) as native:
            result = observe._ancestor_context(self.root, None,
                package_path=case["package_tuple"][0]["path"], build_id=case["build_id"], mode=mode)
            native.assert_called_once_with(self.root, case["build_id"],
                target=case["package"]["source"], strict_issuance=True)
        return result

    def test_actual_v4_v7_four_root_shape_reaches_complete_compact_parser(self):
        case = self.case()
        self.assertEqual(case["native"]["metadata"]["schema"], "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4")
        self.assertNotIn("inputs_after", case["native"]["metadata"])
        result = self.consume(case)
        self.assertEqual(result["parsed"]["requested_roots"], case["query"]["requested_roots"])
        self.assertEqual(len(result["parsed"]["declarations"]), 5)
        self.assertEqual(result["parsed"]["declarations"]["A.functional_apply"]["body_dependencies"], ["A.functional"])
        self.assertFalse(result["parsed"]["fresh_kernel_replay"])
        self.assertFalse(result["parsed"]["complete_required_ancestor_acceptance"])

    def test_historical_v3_v6_two_root_binding_remains_accepted_without_relabelling(self):
        case = self.case(profile="OWNED_LEAN_PRODUCER_INPUTS_V6", version=3, four_roots=False)
        original = inputs.canonical(case["native"]["metadata"])
        result = self.consume(case)
        self.assertEqual(inputs.canonical(result["native"]["metadata"]), original)
        self.assertNotIn("root_scope", result["package"]["binding"])
        self.assertNotIn("inputs_after_ref", result["native"]["metadata"])

    def test_unknown_incompatible_profiles_and_other_typed_binding_are_rejected(self):
        for profile in (None, True, "OWNED_LEAN_PRODUCER_INPUTS_V5", "OWNED_LEAN_PRODUCER_INPUTS_V999",
                        "OWNED_LEAN_METADATA_DATA_INPUTS_V1", "LEAN_ANCESTOR_DATA_TASK_INPUTS_V2"):
            case = self.case(profile=profile)
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "ANCESTOR_ORIGINAL_NATIVE_BINDING"):
                self.consume(case)
        case = self.case()
        subject = case["native"]["metadata"]["subject"]
        subject["artifact_ancestor_inputs"] = {**case["package"]["binding"], "schema": capsule.TASK_SCHEMA}
        with self.assertRaisesRegex(ValueError, "OBSERVER_SCHEMA_FIELD_MISMATCH|TASK_BINDING_FIELDS"):
            self.consume(case)

    def test_exact_query_source_main_binding_and_unpaid_fields_are_not_weakened(self):
        for changed in ("query", "source", "main", "paid"):
            case = self.case()
            raw = case["native"]["metadata"]
            if changed == "query":
                raw["subject"]["artifact_ancestor_inputs"]["query"]["sha256"] = "f" * 64
                reason = "ANCESTOR_ORIGINAL_NATIVE_BINDING"
            elif changed == "source":
                path = self.root / case["package"]["source"]["path"]
                path.write_bytes(path.read_bytes() + b"\n-- private changed source\n")
                reason = "BOUND_INPUT_CHANGED"
            elif changed == "main":
                case["native"]["build_pass_event"]["payload"]["ancestor_data_observation"]["query_sha256"] = "e" * 64
                reason = "ANCESTOR_MAIN_DATA_JOIN"
            else:
                raw["ancestor_data_observation"]["mathematical_acceptance"] = True
                reason = "ANCESTOR_RAW_DATA_OBSERVATION"
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, reason):
                self.consume(case)

    def test_discovery_cannot_pay_replay_or_bypass_producer_debt(self):
        case = self.case()
        with self.assertRaisesRegex(ValueError, "ANCESTOR_PHASE_MODE"):
            self.consume(case, mode="REPLAY")
        debt = [{"receipt": {"path": ".coord/build_exit/old-unpaid.resources.json"}}]
        kwargs = {"package_path": case["package_tuple"][0]["path"], "build_id": case["build_id"]}
        with self.original_authority_seams(case), patch.object(observe, "_producer_engineering_unpaid", return_value=debt):
            with self.assertRaisesRegex(ValueError, "PRODUCER_ENGINEERING_UNPAID"):
                observe.qualify_ancestor_discover(self.root, None, **kwargs)
        self.assertFalse((self.root / (case["package_tuple"][2] + "result.json")).exists())
        with self.original_authority_seams(case), patch.object(observe, "_producer_engineering_unpaid", return_value=[]):
            result = observe.qualify_ancestor_discover(self.root, None, **kwargs)
        receipt = inputs.strict_json(inputs.read_bound(self.root, result["receipt"]))
        self.assertEqual((receipt["l2"], receipt["l3"], receipt["l4"]),
                         ("UNPAID_REPLAY", "PENDING_INDEPENDENT_REVIEW", "NOT_SETTLED"))
        for field in ("ancestor_kernel_qualified", "fresh_kernel_replay", "mathematical_acceptance"):
            self.assertIs(receipt[field], False)


class AncestorPhaseGenerationTests(unittest.TestCase):
    def setUp(self):
        # Existing root fixture provides actual private references, task contracts,
        # renderer and an in-memory Main ledger. It asserts no native execution.
        self.fixture = roots_tests.CompanionRootTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.discover, _answer, self.replay, _parsed = self.fixture.replay_prepared()
        row = self.fixture.db.execute("SELECT payload FROM events WHERE event_id=20").fetchone()
        self.payload = json.loads(row["payload"])
        self.raw = inputs.strict_json(inputs.read_bound(self.fixture.root, self.payload["verified_metadata"]))
        self.raw["schema"] = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V4"
        self.raw["subject"]["metadata_schema"] = self.raw["schema"]
        self.raw["subject"]["input_profile"] = "OWNED_LEAN_PRODUCER_INPUTS_V7"
        self.revision = 0
        self.save()

    def save(self):
        self.revision += 1
        self.payload["verified_metadata"] = self.fixture.document("private-v7-discovery-" + str(self.revision) + ".json", self.raw)
        self.fixture.db.execute("UPDATE events SET payload=? WHERE event_id=20", (json.dumps(self.payload),))

    def consume(self):
        capsule.validate_ancestor_phase_ledger(self.fixture.db, self.fixture.root, self.replay["binding"])

    def test_v4_v7_discovery_remains_consumable_by_v2_replay_ledger(self):
        self.assertEqual(self.replay["binding"]["schema"], "LEAN_ANCESTOR_DATA_TASK_INPUTS_V2")
        self.consume()
        self.raw["subject"].pop("metadata_schema")
        self.raw["schema"] = "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3"
        self.raw["subject"]["input_profile"] = "OWNED_LEAN_PRODUCER_INPUTS_V6"
        self.save()
        self.consume()

    def test_replay_rejects_unknown_profile_and_original_query_change(self):
        original = copy.deepcopy(self.raw)
        for profile in (None, "OWNED_LEAN_PRODUCER_INPUTS_V5", "OWNED_LEAN_PRODUCER_INPUTS_V999"):
            self.raw = copy.deepcopy(original)
            self.raw["subject"]["input_profile"] = profile
            self.save()
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "ANCESTOR_DISCOVERY_NATIVE_DATA_BINDING"):
                self.consume()
        self.raw = copy.deepcopy(original)
        self.raw["subject"]["artifact_ancestor_inputs"]["query"]["sha256"] = "a" * 64
        self.save()
        with self.assertRaisesRegex(ValueError, "ANCESTOR_DISCOVERY_NATIVE_DATA_BINDING"):
            self.consume()

    def test_replay_keeps_actual_main_owner_latest_failure_and_data_join_gates(self):
        self.fixture.db.execute("UPDATE events SET agent='worker' WHERE event_id=20")
        with self.assertRaisesRegex(ValueError, "ANCESTOR_REAL_DISCOVERY_MAIN_PASS"):
            self.consume()
        self.fixture.db.execute("UPDATE events SET agent='main' WHERE event_id=20")
        self.payload["ancestor_data_observation"]["mathematical_acceptance"] = True
        self.save()
        with self.assertRaisesRegex(ValueError, "ANCESTOR_MAIN_DATA_JOIN"):
            self.consume()
        self.payload["ancestor_data_observation"]["mathematical_acceptance"] = False
        self.save()
        self.fixture.db.execute("INSERT INTO events SELECT 21,'BUILD_FAIL',agent,build_id,task_id,run_id,payload "
                                "FROM events WHERE event_id=20")
        with self.assertRaisesRegex(ValueError, "ANCESTOR_REAL_DISCOVERY_MAIN_PASS"):
            self.consume()


if __name__ == "__main__":
    unittest.main()
