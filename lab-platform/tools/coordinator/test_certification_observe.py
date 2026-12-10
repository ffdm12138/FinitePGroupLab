"""Main OBSERVE joins on private SQLite/files; native callbacks are test seams only."""
from __future__ import annotations

import owned_native_evidence as native_evidence
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bounded_metadata as metadata
import build_input_manifest as inputs
import certification_observe as observe
import certification_task_contract as contracts
import metadata_observer_inputs as capsule
import test_bounded_metadata as wire_tests
import test_metadata_observer_inputs as fixtures
import test_ancestor_kernel as ancestor_fixtures
import test_ancestor_companion_roots as root_fixtures
import test_parent_delta as delta_fixtures


class ObserveServiceTests(fixtures.ObserverFixture):
    def setUp(self):
        super().setUp()
        directory = observe.service._directory(self.leaf_id, "LEAF")
        refs = [self.module["source"], *(self.cert[k] for k in ("manifest", "basis", "setup")),
                self.subject["frozen_statement"]]
        card = observe.service._card(self.leaf_id, "LEAF", self.module["source"]["path"], directory, refs)
        card.update(certification_inputs=self.cert, certification_subject=self.subject,
                    literature_route_ids=["PROOF-FIXTURE-P02-SOURCE"])
        card["read_set"].append(contracts.REGISTRY)
        card["write_set"] += [card["target"], card["target"][:-5] + ".proof.md"]
        contracts.parse_task(card)
        self.leaf_card = card
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?", (json.dumps(card), self.leaf_id))
        # Upgrade only this private fixture before any producer snapshot is signed.
        self.conn.execute("ALTER TABLE events ADD COLUMN task_id TEXT NOT NULL DEFAULT ''")
        self.conn.execute("ALTER TABLE events ADD COLUMN run_id TEXT NOT NULL DEFAULT ''")
        self.conn.execute("UPDATE events SET task_id=?,run_id=? WHERE event_id=2",
                          (self.row["task_id"], self.row["run_id"]))
        for record in (self.authority_row, self.passed):
            actual = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?",
                                            (record["event_id"],)).fetchone())
            record.clear()
            record.update(actual)
        # The complete private event schema changed before this fixture issues a package.
        self.cert["basis_authority"]["event_sha256"] = inputs.authority_event_digest(self.authority_row)
        contracts.parse_task(self.leaf_card)
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?",
                          (json.dumps(self.leaf_card), self.leaf_id))
        self.producer_resource_fixture()
        self.capsule_ready_fixture()
        stored_producer = inputs.strict_json(inputs.read_bound(self.root, self.producer_ref))
        self.assertEqual(stored_producer, self.producer)
        capsule.validate_producer_ledger(self.conn, self.root, stored_producer)

    def producer_resource_fixture(self, padding=0):
        """Only tiny private files and the existing :memory: ledger; not a native pass."""
        path = self.root / ".coord/build_exit" / (self.row["build_id"] + ".resources.json")
        self.files.write(path, inputs.canonical({"fixture_only": True, "padding": "x" * padding}))
        resource = {"binding": inputs.root_reference(self.root, path), "reason": None}
        prior_metadata = self.observed["verified_metadata"]
        raw_metadata = self.document("producer.metadata.json", {
            "stdout": self.observed["verified_stdout"], "owned_job": {"resources": resource["binding"]}})
        self.observed.update(verified_metadata=raw_metadata, resource_observation=resource)
        payload = inputs.strict_json(self.passed["payload"].encode())
        payload.update(verified_metadata=raw_metadata, resource_observation=resource)
        self.passed["payload"] = inputs.canonical(payload).decode()
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=2", (self.passed["payload"],))
        self.producer["evidence_refs"] = [raw_metadata if ref == prior_metadata else ref
                                          for ref in self.producer["evidence_refs"]]
        self.producer_ref = self.document("producer.json", self.producer)

    def snapshot_prepare(self, reference=None, **changes):
        arguments = dict(task_id=self.observe_id, producer_build_id=self.row["build_id"],
            reader_toolchain_snapshot=self.reader_ref["path"],
            producer_snapshot=(reference or self.producer_ref)["path"])
        arguments.update(changes)
        with patch.object(observe, "_native_pass", side_effect=AssertionError("must use bound historical evidence")):
            return observe.prepare_observe(self.root, self.conn, **arguments)

    def native_seam(self, observed, qualified=True):
        """Observe the real rows while replacing only the unrun native authority seam."""
        def check(conn, root, row, key, fingerprint, *, terminal_observer):
            self.assertIs(conn, self.conn)
            self.assertEqual(root, self.root)
            self.assertEqual(key, row["content_key"])
            self.assertEqual(fingerprint, row["content_fingerprint"])
            self.assertIs(terminal_observer(root, row, 0), observed)
            return qualified
        return (patch.object(observe.build_terminal, "terminal_observation", return_value=observed),
                patch.object(observe.build_reuse, "qualified_build_pass", side_effect=check))

    def prepare(self):
        native, qualified = self.native_seam(self.observed)
        with native, qualified:
            result = observe.prepare_observe(self.root, self.conn, task_id=self.observe_id,
                producer_build_id=self.row["build_id"], reader_toolchain_snapshot=self.reader_ref["path"])
        package = inputs.strict_json(inputs.read_bound(self.root, result["package"]))
        proposal = inputs.strict_json(inputs.read_bound(self.root, result["admission"]))
        return result, package, proposal[0]["record"]

    def raw_wire(self, q, basis):
        module, fqn = q["target_module"], q["fqns"][0]
        rows = [("header", {"schema": metadata.WIRE_SCHEMA, "query_sha256": metadata.codec.digest(q),
            "limits": q["limits"], "exports": q["fqns"], "target_module": module,
            "type_codec": metadata.codec.TYPE_CODEC, "name_codec": metadata.NAME_CODEC,
            "dependency_mode": metadata.MODE, "assurance": metadata.ASSURANCE})]
        for name, value in sorted(basis["modules"].items()):
            rows.append(("module", {"module": name, "has_data": True,
                "is_module": len(value["artifacts"]) == len(inputs.PARTS), "imports": [
                    {"module": dep, "import_all": False, "exported": True, "meta": False}
                    for dep in value["imports"]]}))
        rows += [("declaration", wire_tests.declaration(fqn, "theorem", module,
                     type_deps=["True"], body_deps=["True.intro"])),
                 ("target", {"name": fqn, "declaring_module": module, "level_parameters": [],
                     "type_expr": wire_tests.expression(), "type_display": "True",
                     "type_display_authoritative": False, "axioms": []}),
                 ("declaration", wire_tests.declaration("True", "inductive", "Init.Prelude",
                     structural=["True", "True.intro"])),
                 ("declaration", wire_tests.declaration("True.intro", "constructor", "Init.Prelude",
                     type_deps=["True"], structural=["True"]))]
        return wire_tests.wire(rows).encode()

    def executed_observer_fixture(self):
        """Real private files/Main rows; only the original native reader is unexecuted."""
        result, package, card = self.prepare()
        build_id = "B-observe-service-fixture"
        row = {**self.row, "build_id": build_id, "task_id": self.observe_id, "class": "B1",
            "build_kind": "LEAN_FILE", "validated_target": package["source"]["path"],
            "source_fingerprint": package["source"]["sha256"]}
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.observe_id, json.dumps(card)))
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in row) + ")", tuple(row.values()))
        binding = package["binding"]
        selected = capsule.plan(self.root, binding_value=binding, build_kind="LEAN_FILE",
            target=row["validated_target"], source_fingerprint=row["source_fingerprint"], environment={})
        recipe = capsule.execution_recipe(self.root, selected, build_id=build_id)
        data = capsule.verify_files(self.root, selected, recipe=recipe)
        self.assertFalse(data["native_input_interval_qualified"])
        self.assertFalse(data["reader_tcb_observation"]["native_input_interval_qualified"])
        original_refs = [inputs.root_reference(self.root, self.root / path) for path in
            ("lean-toolchain", "lake-manifest.json", "lakefile.toml", row["validated_target"])]
        original_refs.extend(binding[key] for key in capsule.REFERENCE_FIELDS)
        by_path = {}
        for reference in original_refs:
            if reference["path"] in by_path:
                self.assertEqual(by_path[reference["path"]], reference)
            by_path[reference["path"]] = reference
        workspace = self.document("observer.workspace.json", capsule.workspace_marker(binding, recipe))
        subject = {"inputs_before": [by_path[path] for path in sorted(by_path)],
            **capsule.subject_fields(binding, recipe, workspace)}
        query = inputs.strict_json(inputs.read_bound(self.root, binding["query"]))
        basis = inputs.strict_json(inputs.read_bound(self.root, binding["basis"]))
        stdout = self.document("observer.stdout", self.raw_wire(query, basis))
        key = capsule.record_keys(binding)["observation"]
        raw_metadata = {"subject": subject, "child_returncode": 0, "child_pid": 17,
            "stdout": stdout, key: copy.deepcopy(data)}
        controller = {"errors": [], key: copy.deepcopy(data)}
        interval = {"metadata": raw_metadata, "controller": controller,
            "header_data": binding, "resource_observation": {"reason": None},
            "metadata_ref": self.document("observer.metadata.json", raw_metadata),
            "controller_ref": self.document("observer.controller.json", controller),
            "verified_stdout": stdout}
        for field in ("wait_ref", "ack_ref", "closure_ref"):
            interval[field] = self.document("observer." + field + ".json",
                {"schema": "EXPLICIT_UNEXECUTED_NATIVE_TEST_SEAM", "field": field, "proof_kind": "NONE"})
        interval["checked"] = [interval["metadata_ref"], interval["controller_ref"], stdout,
            *(interval[field] for field in ("wait_ref", "ack_ref", "closure_ref"))]
        lifted = copy.deepcopy(data)
        lifted["native_input_interval_qualified"] = True
        lifted["reader_tcb_observation"]["native_input_interval_qualified"] = True
        payload = {"kind": "BUILD_RESULT", "class": "B1", "stale_input": False,
            "actual_process_kind": "LAKE_CHILD", "child_termination_reason": "",
            **{field: True for field in ("strict_inputs_current", "resource_quiescence_qualified",
                "execution_observed", "supervisor_exit_observed", "process_started",
                "resource_lock_receipt_present", "resource_lock_released")},
            **{field: 0 for field in ("exit_code", "actual_process_exit_code", "supervisor_exit_code")},
            **{field: row["content_key"] for field in
                ("content_key", "admission_content_key", "recomputed_content_key")},
            **{field: row["content_fingerprint"] for field in
                ("content_fingerprint", "recomputed_content_fingerprint")},
            "verified_metadata": interval["metadata_ref"], "verified_stdout": stdout,
            "resource_observation": interval["resource_observation"],
            "metadata_data_observation": lifted}
        for field, target in (("wait_ref", "ordinary_lean_original_wait"),
                ("controller_ref", "ordinary_lean_controller"), ("ack_ref", "owned_job_main_ack"),
                ("closure_ref", "owned_job_main_closure")):
            payload[target] = interval[field]
        passed = {"event_id": 3, "event_type": "BUILD_PASS", "agent": "main", "build_id": build_id,
            "payload": inputs.canonical(payload).decode(), "task_id": row["task_id"], "run_id": row["run_id"]}
        self.conn.execute("INSERT INTO events(event_id,event_type,agent,build_id,payload,task_id,run_id)"
            " VALUES(?,?,?,?,?,?,?)", tuple(passed.values()))
        return result, package, card, row, interval, passed

    def rewrite_observer_interval(self, original, *, data, label):
        """Write consistent bad private originals so semantic negatives reach their intended gate."""
        changed = copy.deepcopy(original)
        key = capsule.record_keys(changed["header_data"])["observation"]
        changed["metadata"][key] = copy.deepcopy(data)
        changed["controller"][key] = copy.deepcopy(data)
        old_metadata, old_controller = changed["metadata_ref"], changed["controller_ref"]
        changed["metadata_ref"] = self.document("observer-" + label + ".metadata.json", changed["metadata"])
        changed["controller_ref"] = self.document("observer-" + label + ".controller.json", changed["controller"])
        changed["checked"] = [
            changed["metadata_ref"] if reference == old_metadata else
            changed["controller_ref"] if reference == old_controller else reference
            for reference in changed["checked"]]
        payload = inputs.strict_json(self.conn.execute(
            "SELECT payload FROM events WHERE event_id=3").fetchone()[0].encode())
        payload["verified_metadata"] = changed["metadata_ref"]
        payload["ordinary_lean_controller"] = changed["controller_ref"]
        lifted = copy.deepcopy(data)
        lifted["native_input_interval_qualified"] = True
        lifted["reader_tcb_observation"]["native_input_interval_qualified"] = True
        payload["metadata_data_observation"] = lifted
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=3", (inputs.canonical(payload).decode(),))
        return changed

    def qualify(self, result, row, observed, *, qualified=True):
        """Keep both real historical consumers; replace only the unexecuted native interval."""
        def read(root, actual_row, rc):
            self.assertEqual(root, self.root)
            self.assertEqual(actual_row["build_id"], row["build_id"])
            self.assertEqual(actual_row["task_id"], row["task_id"])
            self.assertEqual(actual_row["run_id"], row["run_id"])
            self.assertEqual(rc, 0)
            if not qualified:
                raise ValueError("SYNTHETIC_NATIVE_INTERVAL_REFUSED")
            return copy.deepcopy(observed)
        with patch.object(native_evidence, "read_original_interval", side_effect=read):
            return observe.qualify_observe(self.root, self.conn, package_path=result["package"]["path"],
                build_id=row["build_id"])

    def test_prepare_uses_real_published_build_and_produces_only_typed_metadata_proposal(self):
        before = self.conn.total_changes
        result, package, card = self.prepare()
        self.assertEqual(self.conn.total_changes, before)
        parsed = contracts.parse_task(card)
        self.assertEqual(parsed["kind"], "OBSERVE")
        self.assertEqual(parsed["subject"], self.subject)
        self.assertEqual(parsed["semantic_review"], "METADATA_ONLY_INDEPENDENT_REVIEW_UNPAID")
        self.assertFalse(result["native_execution"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(package["producer_build_id"], self.row["build_id"])
        self.assertNotIn("artifact_header_inputs", card)
        self.assertNotIn("certification_inputs", card)
        self.assertEqual(card["write_set"], [parsed["directory"], "work/resume/" + self.observe_id + ".md"])

    def test_no_build_row_cannot_be_replaced_with_user_observation_dictionary(self):
        with self.assertRaisesRegex(ValueError, "REAL_BUILD_REQUIRED"):
            observe.prepare_observe(self.root, self.conn, task_id=self.observe_id,
                producer_build_id="B-missing", reader_toolchain_snapshot=self.reader_ref["path"])
        with self.assertRaises(TypeError):
            observe.qualify_observe(self.root, self.conn, package_path="unknown", build_id="B-missing",
                                    observed={"qualified": True})

    def test_native_qualification_false_stops_before_proposal(self):
        native, qualified = self.native_seam(self.observed, False)
        with native, qualified, self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
            observe.prepare_observe(self.root, self.conn, task_id=self.observe_id,
                producer_build_id=self.row["build_id"], reader_toolchain_snapshot=self.reader_ref["path"])
        directory = observe.service._directory(self.observe_id, "OBSERVE")
        self.assertFalse((self.root / directory / "admission.json").exists())

    def test_qualify_compact_receipt_keeps_parent_l2_independent_l3_and_main_l4_unpaid(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        before = self.conn.total_changes
        answer = self.qualify(result, row, observed)
        self.assertEqual(self.conn.total_changes, before)
        receipt = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        self.assertTrue(receipt["native_observation_qualified"])
        self.assertEqual(receipt["native_evidence_scope"], "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL")
        self.assertFalse(receipt["current_mathematical_inputs_rechecked"])
        self.assertFalse(receipt["current_build_reuse_qualified"])
        self.assertFalse(receipt["mathematical_acceptance"])
        self.assertFalse(receipt["parent_l2_qualified"])
        self.assertEqual(receipt["l2"], "UNPAID_TRUSTED_PARENT_PROVENANCE")
        self.assertEqual(receipt["l3"], "PENDING_INDEPENDENT_REVIEW")
        self.assertEqual(receipt["semantic_review_requirement"], "INDEPENDENT_DEEP_S_L")
        self.assertEqual(receipt["l4"], "NOT_SETTLED")
        self.assertEqual(receipt["metadata"]["complete_graph_location"], "BOUND_STDOUT_ROWS")
        target = receipt["metadata"]["targets"][self.subject["fqns"][0]]
        self.assertEqual(receipt["metadata"]["schema"], metadata.SUMMARY_SCHEMA_V2)
        self.assertEqual(target["complete_record_location"], "BOUND_STDOUT_TARGET_RECORD_BY_NAME")
        self.assertNotIn("type_expr", target)
        self.assertNotIn("type_display", target)
        query = inputs.strict_json(inputs.read_bound(self.root, _package["binding"]["query"]))
        basis = inputs.strict_json(inputs.read_bound(self.root, _package["binding"]["basis"]))
        complete = metadata.parse_output(
            inputs.read_bound(self.root, receipt["metadata"]["stdout"]).decode("utf-8"),
            query_value=query, expected_imports={name: item["imports"] for name, item in basis["modules"].items()})
        original_target = complete["targets"][self.subject["fqns"][0]]
        self.assertEqual(original_target["type_expr"], wire_tests.expression())
        self.assertEqual(target["type_expr_sha256"], original_target["type_expr_sha256"])
        self.assertEqual(target["type_binder_inventory"], original_target["type_binder_inventory"])
        self.assertEqual(receipt["metadata"]["stdout"], observed["verified_stdout"])
        self.assertEqual(target["closure_axioms"], [])
        self.assertFalse(receipt["metadata"]["native_execution_qualified"])
        self.assertLess(answer["receipt"]["bytes"], 20000)

    def test_signed_technical_helper_requires_lightweight_alignment_without_self_acceptance(self):
        self.subject["source_grade"] = "TECHNICAL_HELPER"
        self.leaf_card["certification_subject"] = self.subject
        self.leaf_card["independent_verification"] = False
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?", (json.dumps(self.leaf_card), self.leaf_id))
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        answer = self.qualify(result, row, observed)
        receipt = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        self.assertEqual(receipt["semantic_review_requirement"], "LIGHTWEIGHT_TYPE_USE_CONSUMER")
        self.assertFalse(receipt["mathematical_acceptance"])
        self.assertEqual(receipt["l4"], "NOT_SETTLED")

    def test_qualifier_requires_true_reader_interval_and_main_exact_data_join(self):
        result, _package, _card, row, observed, passed = self.executed_observer_fixture()
        key = capsule.record_keys(observed["header_data"])["observation"]
        data = copy.deepcopy(observed["metadata"][key])
        data["reader_tcb_observation"]["native_input_interval_qualified"] = True
        changed = self.rewrite_observer_interval(observed, data=data, label="reader-self-qualified")
        with self.assertRaisesRegex(ValueError, "ORIGINAL_RECORDED_READER_OBSERVATION"):
            self.qualify(result, row, changed)
        # Restore the exact normal Main claim; only this second claim is then forged.
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=3", (passed["payload"],))
        payload = inputs.strict_json(passed["payload"].encode())
        payload["metadata_data_observation"]["file_count"] += 1
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=3", (inputs.canonical(payload).decode(),))
        with self.assertRaisesRegex(ValueError, "MAIN_METADATA_DATA_JOIN"):
            self.qualify(result, row, observed)

    def test_qualifier_refuses_flags_that_self_pay_parent_mathematical_acceptance(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        observation_key = capsule.record_keys(observed["header_data"])["observation"]
        for key in ("mathematical_acceptance", "parent_l2_qualified", "compilation_closure_qualified"):
            data = copy.deepcopy(observed["metadata"][observation_key])
            data[key] = True
            changed = self.rewrite_observer_interval(observed, data=data, label="self-" + key)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "ORIGINAL_RECORDED_METADATA_OBSERVATION"):
                self.qualify(result, row, changed)

    def test_qualifier_refuses_main_payload_missing_verified_stdout(self):
        result, _package, _card, row, observed, passed = self.executed_observer_fixture()
        payload = inputs.strict_json(passed["payload"].encode())
        del payload["verified_stdout"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=3", (inputs.canonical(payload).decode(),))
        with self.assertRaisesRegex(ValueError, "EXACT_VERIFIED_NATIVE_RAW"):
            self.qualify(result, row, observed)

    def test_verified_stdout_bytes_cannot_be_replaced_after_native_ref_check(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        (self.root / observed["verified_stdout"]["path"]).write_bytes(b"different output\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.qualify(result, row, observed)

    def test_observer_source_fingerprint_and_signed_subject_are_exact(self):
        result, _package, card, row, observed, _passed = self.executed_observer_fixture()
        self.conn.execute("UPDATE builds SET source_fingerprint=? WHERE build_id=?", ("a" * 64, row["build_id"]))
        with self.assertRaisesRegex(ValueError, "ORIGINAL_OBSERVER_MATHEMATICAL_BINDINGS"):
            self.qualify(result, row, observed)
        self.conn.execute("UPDATE builds SET source_fingerprint=? WHERE build_id=?", (row["source_fingerprint"], row["build_id"]))
        changed = copy.deepcopy(card)
        changed["certification_subject"]["source_grade"] = "TECHNICAL_HELPER"
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?", (json.dumps(changed), self.observe_id))
        with self.assertRaisesRegex(ValueError, "SIGNED_OBSERVER_PACKAGE"):
            self.qualify(result, row, observed)

    def test_producer_revocation_after_preparation_refuses_qualification(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        self.conn.execute("INSERT INTO events(event_id,event_type,agent,build_id,payload,task_id,run_id)"
                          " VALUES(4,'BUILD_FAIL','main',?,'{}',?,?)",
                          (self.row["build_id"], self.row["task_id"], self.row["run_id"]))
        with self.assertRaisesRegex(ValueError, "SUPERSEDED_PRODUCER_PASS"):
            self.qualify(result, row, observed)

    def test_actual_worker_pass_is_not_main_authority_even_if_seam_returns_true(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=3")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
            self.qualify(result, row, observed)

    def test_cli_delegates_old_phases_and_rejects_non_main_before_io(self):
        args = SimpleNamespace(phase="prepare-header")
        with patch.object(observe.service, "cmd_certify_leaf", return_value=17) as old:
            self.assertEqual(observe.cmd_certify_leaf(args), 17)
            old.assert_called_once_with(args)
        args = SimpleNamespace(phase="prepare-observe")
        with patch.object(observe, "require_main_actor", return_value=False):
            self.assertEqual(observe.cmd_certify_leaf(args), 1)

    def test_qualify_native_failure_does_not_emit_result(self):
        result, _package, _card, row, observed, _passed = self.executed_observer_fixture()
        with self.assertRaisesRegex(ValueError, "SYNTHETIC_NATIVE_INTERVAL_REFUSED"):
            self.qualify(result, row, observed, qualified=False)
        directory = observe.service._directory(self.observe_id, "OBSERVE")
        self.assertFalse((self.root / directory / "result.json").exists())

    def test_snapshot_compacts_only_duplicate_vector_and_preserves_original_evidence(self):
        self.observed["current_input_observations"] = [{"fixture_only": "x" * 700} for _ in range(48)]
        self.producer_ref = self.document("large-producer.json", self.producer)
        original = (self.root / self.producer_ref["path"]).read_bytes()
        self.assertGreater(len(original), 30000)
        before = self.conn.total_changes
        result = self.snapshot_prepare()
        self.assertEqual(self.conn.total_changes, before)
        package = inputs.strict_json(inputs.read_bound(self.root, result["package"]))
        compact = capsule.producer_value(self.root, package["binding"]["producer"])
        self.assertLess(package["binding"]["producer"]["bytes"], 30000)
        expected = copy.deepcopy(self.producer)
        del expected["observation"]["current_input_observations"]
        self.assertEqual(compact, expected)
        self.assertEqual((self.root / self.producer_ref["path"]).read_bytes(), original)
        self.assertEqual(result["producer_snapshot"], self.producer_ref)
        self.assertFalse(result["native_execution"])
        self.assertFalse(result["mathematical_acceptance"])

    def test_snapshot_refuses_wrong_build_and_forged_main_event(self):
        with self.assertRaisesRegex(ValueError, "PRODUCER_SNAPSHOT_BUILD_ID"):
            self.snapshot_prepare(producer_build_id="B-other")
        forged = copy.deepcopy(self.producer); forged["main_pass"]["event_id"] = 999
        reference = self.document("forged-event.json", forged)
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.snapshot_prepare(reference)
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.snapshot_prepare()

    def test_snapshot_cannot_replace_raw_sha_or_published_artifact(self):
        changed = copy.deepcopy(self.producer)
        old = changed["observation"]["verified_metadata"]
        replacement = self.document("replacement-metadata.json", {"stdout": self.observed["verified_stdout"]})
        changed["observation"].update(verified_metadata=replacement, metadata_path=replacement["path"])
        changed["evidence_refs"] = [replacement if ref == old else ref for ref in changed["evidence_refs"]]
        with self.assertRaisesRegex(ValueError, "VERIFIED_PRODUCER_RAW_REFERENCE"):
            self.snapshot_prepare(self.document("rehashed-snapshot.json", changed))
        output = self.root / self.module["outputs"]["olean"]["binding"]["path"]
        output.write_bytes(b"substituted artifact")
        with self.assertRaises(ValueError):
            self.snapshot_prepare()

    def test_receipt_limit_counts_all_canonical_bytes_before_write(self):
        value = {"padding": ""}
        value["padding"] = "x" * (29999 - len(inputs.canonical(value)))
        good = observe._write_receipt(self.root, "work/session/metadata-fixture/limit-ok.json", value)
        self.assertEqual(good["bytes"], 29999)
        value["padding"] += "x"
        path = "work/session/metadata-fixture/limit-refused.json"
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT"):
            observe._write_receipt(self.root, path, value)
        self.assertFalse((self.root / path).exists())

    def test_qualify_keeps_actual_historical_resource_size_unpaid(self):
        """Current preparation refuses the old oversized object; this does not cover a later issuer branch."""
        self.producer_resource_fixture(padding=31000)
        reference = self.observed["resource_observation"]["binding"]
        original = (self.root / reference["path"]).read_bytes()
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID"):
            self.prepare()
        debt = capsule.producer_engineering_unpaid(self.root, self.producer)
        self.assertEqual(len(debt), 1)
        self.assertEqual(debt[0]["receipt"], reference)
        self.assertGreaterEqual(reference["bytes"], 30000)
        self.assertEqual(debt[0]["status"], "UNPAID")
        self.assertEqual(debt[0]["kind"], "ENGINEERING_ERROR")
        self.assertEqual(debt[0]["reason"], "HISTORICAL_PRODUCER_RESOURCE_RECEIPT_OVERSIZE")
        self.assertEqual(debt[0]["limit_bytes_exclusive"], 30000)
        self.assertEqual((self.root / reference["path"]).read_bytes(), original)
        self.assertEqual(inputs.root_reference(self.root, self.root / reference["path"]), reference)
        directory = observe.service._directory(self.observe_id, "OBSERVE")
        for name in ("admission.json", "preparation.json", "result.json"):
            self.assertFalse((self.root / directory / name).exists())

    def test_snapshot_cannot_self_pay_gates_and_is_prepare_only(self):
        forged = copy.deepcopy(self.producer); forged["mathematical_acceptance"] = True
        with self.assertRaisesRegex(ValueError, "PRODUCER_SCHEMA"):
            self.snapshot_prepare(self.document("self-certified-snapshot.json", forged))
        payload = inputs.strict_json(self.passed["payload"].encode())
        payload["strict_inputs_current"] = False
        self.passed["payload"] = inputs.canonical(payload).decode()
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=2", (self.passed["payload"],))
        self.producer_ref = self.document("producer.json", self.producer)
        with self.assertRaisesRegex(ValueError, "MAIN_PRODUCER_NATIVE_JOIN"):
            self.snapshot_prepare()
        for phase in ("prepare-leaf", "qualify-observe", "qualify-negative"):
            with self.subTest(phase=phase), patch.object(observe.service, "cmd_certify_leaf") as delegate:
                self.assertEqual(observe.cmd_certify_leaf(SimpleNamespace(phase=phase, producer_snapshot="x")), 1)
                delegate.assert_not_called()


    def capsule_ready_fixture(self, *, large=False):
        """Tiny original governance chain; this is not a native execution."""
        bid = self.row["build_id"]
        prefix = ".coord/build_exit/" + bid
        job = {key: self.row.get(key) for key in
               ("build_id", "task_id", "run_id", "worker_id", "lease_id", "source_fingerprint")}
        common = {"job": job, "context": {"fixture_only": True}, "inputs_after": []}
        terminal = observe.service._write(self.root, prefix + ".owned.main.resource.terminal.json",
            {"schema": "OWNED_JOB_MAIN_RESOURCE_TERMINAL_V1", **common,
             "proof_kind": "NONE", "mathematical_pass": False})
        controller = observe.service._write(self.root, prefix + ".ordinary.controller.json",
            {"schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", **common, "resource_terminal": terminal})
        self.observed["controller"] = controller
        if controller not in self.producer["evidence_refs"]:
            self.producer["evidence_refs"].append(controller)
        payload = inputs.strict_json(self.passed["payload"].encode())
        payload["ordinary_lean_controller"] = controller
        if large:
            payload["fixture_padding"] = ""
            self.passed["payload"] = inputs.canonical(payload).decode()
            payload["fixture_padding"] = "x" * (29900 - len(inputs.canonical(self.passed)))
        self.passed["payload"] = inputs.canonical(payload).decode()
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=2", (self.passed["payload"],))
        self.producer_ref = self.document("producer-ready-v1.json", self.producer)
        if large:
            self.assertEqual(len(inputs.canonical(self.passed)), 29900)
            self.assertGreater(self.producer_ref["bytes"], 30000)
        self.assertEqual(capsule.producer_engineering_unpaid(self.root, self.producer), [])

    def test_compact_prepare_preserves_large_actual_rows_and_small_receipts(self):
        self.capsule_ready_fixture(large=True)
        original = (self.root / self.producer_ref["path"]).read_bytes()
        changes = self.conn.total_changes
        answer, package, card = self.prepare()
        self.assertEqual(self.conn.total_changes, changes)
        receipt = inputs.strict_json(inputs.read_bound(self.root, package["binding"]["producer"]))
        self.assertEqual(receipt["schema"], capsule.PRODUCER_RECEIPT_SCHEMA)
        data_ref = receipt["producer_data"]
        self.assertGreater(data_ref["bytes"], 30000)
        for ref in (package["binding"]["producer"], answer["package"], answer["admission"]):
            self.assertLess(ref["bytes"], 30000)
        self.assertIn(data_ref["path"], card["read_set"])
        self.assertIn({key: data_ref[key] for key in ("path", "sha256")}, card["source_bindings"])
        decoded, _ = capsule.read_producer_snapshot(self.root, self.conn,
            package["binding"]["producer"]["path"], self.row["build_id"])
        self.assertEqual(decoded["main_pass"], dict(self.conn.execute(
            "SELECT * FROM events WHERE event_id=2").fetchone()))
        self.assertEqual(decoded["basis_authority_event"], self.authority_row)
        self.assertEqual(decoded["build"], self.row)
        self.assertEqual((self.root / self.producer_ref["path"]).read_bytes(), original)
        self.assertFalse(answer["native_execution"])
        self.assertFalse(answer["mathematical_acceptance"])

    def test_compact_snapshot_reuses_v1_and_v2_without_native_reexecution(self):
        self.capsule_ready_fixture(large=True)
        old = (self.root / self.producer_ref["path"]).read_bytes()
        first = self.snapshot_prepare()
        package = inputs.strict_json(inputs.read_bound(self.root, first["package"]))
        v2 = package["binding"]["producer"]
        original_v2 = (self.root / v2["path"]).read_bytes()
        second = self.snapshot_prepare(v2, task_id=self.observe_id + "-REUSE")
        next_package = inputs.strict_json(inputs.read_bound(self.root, second["package"]))
        self.assertEqual(capsule.producer_value(self.root, next_package["binding"]["producer"]),
                         capsule.producer_value(self.root, v2))
        self.assertEqual(second["producer_snapshot"], v2)
        self.assertEqual((self.root / self.producer_ref["path"]).read_bytes(), old)
        self.assertEqual((self.root / v2["path"]).read_bytes(), original_v2)
        self.assertFalse(second["native_execution"])


    def test_compact_writer_is_byte_idempotent_and_refuses_data_collision(self):
        directory = self.folder.relative_to(self.root).as_posix() + "/writer/"
        observe.service._folder(self.root, directory)
        first = observe._write_producer(self.root, directory, self.producer)
        original = [(self.root / ref["path"]).read_bytes() for ref in first]
        self.assertEqual(observe._write_producer(self.root, directory, self.producer), first)
        forged = copy.deepcopy(self.producer)
        forged["main_pass"]["payload"] += " changed"
        with self.assertRaisesRegex(ValueError, "EXISTING_OUTPUT_CONFLICT"):
            observe._write_producer(self.root, directory, forged)
        self.assertEqual([(self.root / ref["path"]).read_bytes() for ref in first], original)

    def test_compact_data_cannot_hide_original_oversized_governance(self):
        self.capsule_ready_fixture()
        self.producer_resource_fixture(padding=30000)
        with self.assertRaisesRegex(ValueError, "PRODUCER_ENGINEERING_UNPAID"):
            self.snapshot_prepare()
        directory = observe.service._directory(self.observe_id, "OBSERVE")
        for name in ("producer.json", "producer-evidence.json", "admission.json", "preparation.json"):
            self.assertFalse((self.root / directory / name).exists())
        debt = capsule.producer_engineering_unpaid(self.root, self.producer)
        self.assertEqual(len(debt), 1)
        self.assertEqual(debt[0]["receipt"], self.observed["resource_observation"]["binding"])
        self.assertEqual(debt[0]["limit_bytes_exclusive"], 30000)

    def test_delta_prepare_uses_same_large_data_writer_and_real_custody_plan(self):
        self.capsule_ready_fixture(large=True)
        for rel in (*observe.ancestor_query.LEAN_TEMPLATE_PATHS,
                    observe.ancestor_query.PARENT_DELTA_TEMPLATE, observe.delta_inputs.SOURCE_PATH):
            self.files.write(self.root / rel, (Path(__file__).parent / Path(rel).name).read_bytes())
        directory = "work/session/R14-20261127/main/producer-capsule-parent/"
        observe.service._folder(self.root, directory)
        cert = observe.service._write(self.root, directory + "certificate.json", {"fixture_only": True})
        environment = observe.service._write(self.root, directory + "environment.json", {"fixture_only": True})
        module = self.basis["modules"]["Mathlib.Basic"]
        by_path = {str(inputs.resolve_file(self.root, self.files.pinned, ref)): ref
                   for ref in module["artifacts"]}
        parts = [{key: by_path[path][key] for key in ("path", "bytes", "sha256")}
                 for path in self.setup["importArts"]["Mathlib.Basic"][0]]
        source = {key: module["source"][key] for key in ("path", "bytes", "sha256")}
        name = "Mathlib.Basic.parent"
        kernel = {"complete_required_ancestor_acceptance": True, "fresh_kernel_replay": True,
            "requested_roots": [name], "declarations": {name: delta_fixtures.row(name, "Mathlib.Basic")},
            "artifacts_by_module": {"Mathlib.Basic": parts}, "module_imports": {"Mathlib.Basic": []},
            "current_inputs": {"module_sources": {"Mathlib.Basic": source}, "root_inputs": []}}
        # Only the registered mathematical-parent authority seam is synthetic.
        parent = {"context": {"required_kernel": kernel,
            "environment": {"dependency_tree": {"whole_environment_qualified": False}},
            "snapshot": {"snapshot_sha256": "b" * 64}},
            "certificate": {"acceptance": cert}, "acceptance": {
                "environment_evidence": environment, "contract_sha256": "c" * 64},
            "contract": {"asset_id": "FIXTURE-PARENT"}, "transaction_id": "TX-FIXTURE-PARENT"}
        limits = self.document("delta-limits.json", ancestor_fixtures.LIMITS)
        task = self.observe_id.replace("-OBSERVE-", "-ANCESTOR-") + "-DELTA"
        with patch.object(observe.current_lineage, "registered_parent_context", return_value=parent) as current, \
                patch.object(observe, "_native_pass", side_effect=AssertionError("no native rerun")):
            answer = observe.prepare_parent_delta(self.root, self.conn, task_id=task,
                producer_build_id=self.row["build_id"], reader_toolchain_snapshot=self.reader_ref["path"],
                limits_path=limits["path"], parent_asset_id="FIXTURE-PARENT",
                parent_transaction_id="TX-FIXTURE-PARENT", producer_snapshot=self.producer_ref["path"])
        current.assert_called_once_with(self.root, "FIXTURE-PARENT", "TX-FIXTURE-PARENT")
        package = inputs.strict_json(inputs.read_bound(self.root, answer["package"]))
        card = inputs.strict_json(inputs.read_bound(self.root, answer["admission"]))[0]["record"]
        receipt = inputs.strict_json(inputs.read_bound(self.root, package["binding"]["producer"]))
        data_ref = receipt["producer_data"]
        self.assertGreater(data_ref["bytes"], 30000)
        self.assertEqual(package["mode"], "DELTA")
        for ref in (answer["package"], answer["admission"], package["binding"]["producer"]):
            self.assertLess(ref["bytes"], 30000)
        self.assertIn(data_ref["path"], card["read_set"])
        self.assertIn({key: data_ref[key] for key in ("path", "sha256")}, card["source_bindings"])
        selected = capsule.plan(self.root, binding_value=package["binding"], build_kind="LEAN_FILE",
            target=package["source"]["path"], source_fingerprint=package["source"]["sha256"], environment={})
        self.assertIn({"location": "repository", **data_ref}, selected["files"])
        self.assertFalse(answer["native_execution"])
        self.assertFalse(answer["mathematical_acceptance"])


class ProducerCapsuleBorrowTests(unittest.TestCase):
    """Existing root/replay fixtures keep their explicit native-only seams."""
    def borrowed(self, *, v2, replay):
        fixture = root_fixtures.CompanionRootTests()
        self.addCleanup(fixture.doCleanups)
        if v2:
            original_document = fixture.document
            count = 0
            def document(name, value):
                nonlocal count
                if name != "producer.json":
                    return original_document(name, value)
                count += 1
                directory = fixture.folder.relative_to(fixture.root).as_posix() + "/capsule-" + str(count) + "/"
                observe.service._folder(fixture.root, directory)
                return observe._write_producer(fixture.root, directory, value)[0]
            fixture.document = document
        fixture.setUp()
        original_ref = fixture.producer_ref
        original = (fixture.root / original_ref["path"]).read_bytes()
        if replay:
            discovered, answer, package, _parsed = fixture.replay_prepared()
            self.assertEqual(discovered["binding"]["producer"], original_ref)
        else:
            answer, package, _card = fixture.prepared()
        card = inputs.strict_json(inputs.read_bound(fixture.root, answer["admission"]))[0]["record"]
        self.assertEqual(package["binding"]["producer"], original_ref)
        self.assertEqual((fixture.root / original_ref["path"]).read_bytes(), original)
        selected = capsule.plan(fixture.root, binding_value=package["binding"], build_kind="LEAN_FILE",
            target=package["source"]["path"], source_fingerprint=package["source"]["sha256"], environment={})
        raw = inputs.strict_json(original)
        if v2:
            self.assertEqual(raw["schema"], capsule.PRODUCER_RECEIPT_SCHEMA)
            data_ref = raw["producer_data"]
            self.assertIn(data_ref["path"], card["read_set"])
            self.assertIn({key: data_ref[key] for key in ("path", "sha256")}, card["source_bindings"])
            self.assertIn({"location": "repository", **data_ref}, selected["files"])
            self.assertIn(fixture.root / data_ref["path"], selected["paths"])
        else:
            self.assertEqual(raw["schema"], capsule.PRODUCER_SCHEMA)
            self.assertFalse(any(ref["path"].endswith("/producer-evidence.json") for ref in selected["files"]))
        directory = observe.service._directory(package["task_id"], "ANCESTOR")
        self.assertFalse((fixture.root / directory / "producer-evidence.json").exists())
        for ref in (answer["package"], answer["admission"]):
            self.assertLess(ref["bytes"], 30000)
        self.assertFalse(answer["native_execution"])
        self.assertFalse(answer["mathematical_acceptance"])

    def test_root_scope_borrows_original_v1_without_extra_data(self):
        self.borrowed(v2=False, replay=False)

    def test_root_scope_borrows_v2_with_explicit_data_pins_and_custody(self):
        self.borrowed(v2=True, replay=False)

    def test_discovery_replay_borrows_original_v1_without_extra_data(self):
        self.borrowed(v2=False, replay=True)

    def test_discovery_replay_borrows_v2_with_explicit_data_pins_and_custody(self):
        self.borrowed(v2=True, replay=True)


if __name__ == "__main__":
    unittest.main()
