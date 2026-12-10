"""Real private files/SQLite, explicit unexecuted native and Broker seams only."""
from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import certification_negative as service
import certification_negative_inputs as negative
import negative_source_inputs
import certification_task_contract as contracts
import metadata_observer_inputs as adapter
import test_certification_negative_inputs as fixtures


class NegativeServiceTests(fixtures.NegativeFixture):
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,jsonl_raw,state,owner_run_id)")
        self.conn.execute("CREATE TABLE builds(build_id TEXT PRIMARY KEY,task_id,source_request_id,class,build_kind,"
                          "validated_target,source_fingerprint,content_key,content_fingerprint,state,exit_code,run_id)")
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,agent,build_id,payload,task_id,run_id)")
        self.conn.execute("CREATE TABLE build_request_ingestions(request_id,status)")
        self.conn.execute("CREATE TABLE worker_leases(lease_id PRIMARY KEY,task_id,run_id,worker_id,state,expires_at,lease_token_sha256)")

    def prepare(self, purpose="COLLECT"):
        task_id = "TASK-FRONTIER-20261127-R122-P02-R140-NEGATIVE-SERVICE-" + purpose.replace("_", "-")
        result = service.prepare_negative(self.root, task_id=task_id,
            reader_toolchain_snapshot=self.reader_ref["path"], purpose=purpose)
        package = inputs.strict_json(inputs.read_bound(self.root, result["package"]))
        proposal = inputs.strict_json(inputs.read_bound(self.root, result["admission"]))
        card = proposal[0]["record"]
        self.conn.execute("INSERT INTO tasks VALUES(?,?,?,?)", (task_id, json.dumps(card), "RUNNING", "fixture-run"))
        return result, package, card

    def native_fixture(self):
        result, package, card = self.prepare()
        row = {"build_id": "B-negative-collection", "task_id": package["task_id"], "source_request_id": "BR-NEGATIVE-COLLECT",
            "class": "B1", "build_kind": "LEAN_FILE", "validated_target": package["source"]["path"],
            "source_fingerprint": package["source"]["sha256"], "content_key": "private-fixture",
            "content_fingerprint": "private-fixture", "state": "DONE", "exit_code": 0, "run_id": "fixture-run"}
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in row) + ")", tuple(row.values()))
        selected = negative.plan(self.root, binding_value=package["binding"], build_kind="LEAN_FILE",
            target=row["validated_target"], source_fingerprint=row["source_fingerprint"], environment={})
        recipe = negative.execution_recipe(self.root, selected, build_id=row["build_id"])
        data = negative.verify_files(self.root, selected, recipe=recipe)
        # Explicit unrun native test seam: these are never production evidence.
        data["native_input_interval_qualified"] = True
        data["reader_tcb_observation"]["native_input_interval_qualified"] = True
        stdout = self.document("negative.stdout", fixtures.batch().encode())
        raw_metadata = self.document("negative.metadata.json", {"stdout": stdout})
        observed = {"metadata_path": raw_metadata["path"], "verified_metadata": raw_metadata,
                    "verified_stdout": stdout, "negative_data_observation": data,
                    "terminal": True, "child_returncode": 0, "historical_native_interval_verified": True,
                    "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
                    "mathematical_sources_current": True, "inputs_current": False,
                    "resource_quiescence_qualified": True,
                    "resource_observation": {"fixture_only": True}}
        for key in ("original_wait", "controller", "main_ack", "main_job_closure"):
            observed[key] = self.document(key + ".json", {"fixture_only": key})
        payload = {"negative_data_observation": data, "verified_metadata": raw_metadata,
            "verified_stdout": stdout, "resource_observation": observed["resource_observation"],
            "kind": "BUILD_RESULT", "class": "B1", "stale_input": False,
            "actual_process_kind": "LAKE_CHILD", "child_termination_reason": ""}
        for key in ("strict_inputs_current", "resource_quiescence_qualified", "execution_observed",
                    "supervisor_exit_observed", "process_started", "resource_lock_receipt_present", "resource_lock_released"):
            payload[key] = True
        for key in ("exit_code", "actual_process_exit_code", "supervisor_exit_code"):
            payload[key] = 0
        for key in ("content_key", "admission_content_key", "recomputed_content_key"):
            payload[key] = row["content_key"]
        for key in ("content_fingerprint", "recomputed_content_fingerprint"):
            payload[key] = row["content_fingerprint"]
        for key, field in (("original_wait", "ordinary_lean_original_wait"),
                           ("controller", "ordinary_lean_controller"), ("main_ack", "owned_job_main_ack"),
                           ("main_job_closure", "owned_job_main_closure")):
            payload[field] = observed[key]
        event = {"event_id": 1, "event_type": "BUILD_PASS", "agent": "main", "build_id": row["build_id"],
            "payload": inputs.canonical(payload).decode(), "task_id": row["task_id"], "run_id": row["run_id"]}
        self.conn.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)", tuple(event.values()))
        return result, package, card, row, observed

    def native_seam(self, observed, qualified=True):
        value = observed if qualified else {**observed, "historical_native_interval_verified": False}
        return patch.object(service.observe.build_terminal, "historical_observation", return_value=value)

    def qualify(self, result, row, observed, qualified=True):
        with self.native_seam(observed, qualified):
            return service.qualify_negative(self.root, self.conn, package_path=result["package"]["path"],
                                              build_id=row["build_id"])

    def request_fixture(self, package):
        payload = {"request_id": "BR-NEGATIVE-HASH", "task_id": package["task_id"], "build_kind": "LEAN_FILE",
            "target": package["source"]["path"], "source_fingerprint": package["source"]["sha256"],
            "run_id": "fixture-run", "worker_id": "fixture-worker", "lease_id": "fixture-lease",
            "request_sha256": "a" * 64}
        path = self.root / "work/build_requests/inbox" / (payload["request_id"] + ".json")
        service.queue.immutable_write_json(path, payload)
        submit_path = service.builds.build_request_receipt_path(self.root, payload["request_id"], "submit")
        submit = {key: payload[key] for key in ("request_id", "request_sha256", "task_id", "run_id", "worker_id", "lease_id")}
        submit["lease_token_sha256"] = "b" * 64
        service.queue.immutable_write_json(submit_path, submit)
        self.conn.execute("INSERT INTO worker_leases VALUES(?,?,?,?,?,?,?)", (payload["lease_id"], package["task_id"],
            payload["run_id"], payload["worker_id"], "ACTIVE", "2099-01-01T00:00:00+00:00", "b" * 64))
        parser = patch.object(service.builds, "read_build_request_file", return_value=(payload, payload["request_id"], []))
        return payload, path, parser

    def synthetic_refusal(self, payload, path, *, reason=service.HASH_REASON):
        # A fixture exercises the consumer joins only; no real Broker test is claimed.
        value = {"schema_version": "BUILD_REQUEST_INGESTION_V1", "request_id": payload["request_id"],
            "request_sha256": "", "build_id": "", "status": "REFUSED", "reason": reason,
            "ingested_at": "2026-11-27T00:00:00+00:00", "main_canonical_builder": False,
            "raw_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        output = service.builds.build_request_receipt_path(self.root, payload["request_id"], "ingest")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(inputs.canonical(value))
        return output

    def test_preparation_is_only_fixed_work_fixture_with_no_production_write_or_native_claim(self):
        before = self.conn.total_changes
        result, package, card = self.prepare()
        self.assertEqual(self.conn.total_changes, before + 1)  # only this fixture's explicit INSERT
        parsed = contracts.parse_task(card)
        self.assertEqual(parsed["kind"], "NEGATIVE")
        self.assertEqual(parsed["semantic_review"], "FIXED_NEGATIVE_NEVER_MATHEMATICAL_ACCEPTANCE")
        self.assertIsNone(parsed["subject"])
        self.assertFalse(result["native_execution"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(card["write_set"], [parsed["directory"], "work/resume/" + package["task_id"] + ".md"])
        self.assertNotIn("certification_inputs", card)
        self.assertNotIn("artifact_header_inputs", card)

    def test_negative_contract_cannot_gain_proof_or_semantic_acceptance(self):
        _result, _package, card = self.prepare()
        for key, value in (("independent_verification", True), ("requires_proof_route", True),
                           ("certification_subject", {}), ("build_class", "B2"), ("target", "FinitePGroups/Leaf.lean")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                contracts.parse_task({**card, key: value})

    def test_typed_adapter_keeps_negative_records_distinct_from_header_and_metadata(self):
        _result, package, _card = self.prepare()
        value = package["binding"]
        self.assertIs(adapter.data_api(value), negative_source_inputs)
        self.assertEqual(adapter.record_keys(value), negative.RECORD_KEYS)
        self.assertEqual(adapter.workspace_marker(value, {})["schema"], "OWNED_NEGATIVE_WORKSPACE_V1")
        record = adapter.subject_fields(value, {}, {})
        self.assertEqual(adapter.recorded_binding(record), value)
        with self.assertRaisesRegex(ValueError, "MIXED_TYPED_OBSERVER_RECORD"):
            adapter.recorded_binding({**record, "artifact_metadata_inputs": {}})

    def test_no_row_or_caller_boolean_can_substitute_for_actual_native_main_pass(self):
        result, _package, _card = self.prepare()
        with self.assertRaisesRegex(ValueError, "REAL_BUILD_REQUIRED"):
            service.qualify_negative(self.root, self.conn, package_path=result["package"]["path"], build_id="B-missing")
        with self.assertRaises(TypeError):
            service.qualify_negative(self.root, self.conn, package_path=result["package"]["path"],
                                     build_id="B-missing", native_qualified=True)

    def test_native_qualified_collection_still_does_not_pay_semantics_hash_or_asset_l4(self):
        result, _package, _card, row, observed = self.native_fixture()
        before = self.conn.total_changes
        answer = self.qualify(result, row, observed)
        self.assertEqual(self.conn.total_changes, before)
        value = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        self.assertTrue(value["specific_axiom_refusals_observed"])
        for key in ("independent_semantics_paid", "hash_mismatch_paid", "all_four_classes_paid",
                    "mathematical_acceptance", "asset_settlement_allowed"):
            self.assertFalse(value[key])
        self.assertEqual(value["l3"], "PENDING_INDEPENDENT_S_L")
        self.assertEqual(value["l4"], "NO_MATHEMATICAL_ASSET_SETTLEMENT")

    def test_recorded_native_graph_qualification_never_rescans_current_reader(self):
        result, _package, _card, row, observed = self.native_fixture()
        with patch.object(negative, "reader_scope", side_effect=AssertionError("current reader rescan")):
            answer = self.qualify(result, row, observed)
        receipt = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        scope = receipt["module_scope_evidence"]
        self.assertEqual(scope["main_event_id"], 1)
        self.assertEqual(scope["module_count"], len(fixtures.IMPORTS))
        self.assertEqual(scope["module_imports_sha256"], negative.headers._digest(fixtures.IMPORTS))
        self.assertFalse(scope["current_reader_tree_scanned"])
        self.assertFalse(receipt["mathematical_acceptance"])

    def test_recorded_graph_digest_must_equal_verified_main_native_data(self):
        result, package, _card, row, observed = self.native_fixture()
        observed["negative_data_observation"]["module_imports_sha256"] = "0" * 64
        payload = json.loads(self.conn.execute("SELECT payload FROM events WHERE event_id=1").fetchone()[0])
        payload["negative_data_observation"] = observed["negative_data_observation"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=1", (inputs.canonical(payload).decode(),))
        with patch.object(negative, "inspect_output", wraps=negative.inspect_output) as inspect:
            with self.assertRaisesRegex(ValueError, "EXACT_NATIVE_MODULE_SCOPE"):
                self.qualify(result, row, observed)
            inspect.assert_not_called()
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        self.assertFalse((directory / "result-native-graph-v1.json").exists())

    def test_new_graph_receipt_preserves_existing_historical_result_bytes(self):
        result, package, _card, row, observed = self.native_fixture()
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        original = b'{"historical_result":"immutable fixture"}\n'
        (directory / "result.json").write_bytes(original)
        before = self.conn.total_changes
        answer = self.qualify(result, row, observed)
        self.assertTrue(answer["receipt"]["path"].endswith("/result-native-graph-v1.json"))
        self.assertEqual((directory / "result.json").read_bytes(), original)
        self.assertEqual(self.conn.total_changes, before)

    def test_modified_bound_stdout_cannot_supply_a_historical_graph(self):
        result, _package, _card, row, observed = self.native_fixture()
        stdout = self.root / observed["verified_stdout"]["path"]
        stdout.write_bytes(stdout.read_bytes() + b"changed\n")
        with patch.object(service, "_recorded_module_scope", wraps=service._recorded_module_scope) as scope:
            with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                self.qualify(result, row, observed)
            scope.assert_not_called()

    def test_false_native_or_mismatching_pass_join_is_refused(self):
        result, _package, _card, row, observed = self.native_fixture()
        with self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
            self.qualify(result, row, observed, False)
        changed = copy.deepcopy(observed)
        changed["negative_data_observation"]["bytes"] += 1
        with self.assertRaisesRegex(ValueError, "MAIN_NEGATIVE_DATA_JOIN"):
            self.qualify(result, row, changed)

    def test_native_receipt_compacts_only_duplicate_inputs_after_real_joins(self):
        result, _package, _card, row, observed = self.native_fixture()
        observed["current_input_observations"] = [{"path": "fixture", "detail": "x" * 30000}]
        before = copy.deepcopy(observed)
        changes = self.conn.total_changes
        answer = self.qualify(result, row, observed)
        receipt = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        native = inputs.strict_json(inputs.read_bound(self.root, receipt["native_observation"]))
        self.assertEqual(observed, before)
        self.assertEqual(native, {k: v for k, v in before.items()
                                  if k != "current_input_observations"})
        self.assertEqual(self.conn.total_changes, changes)
        for ref in (answer["receipt"], receipt["native_observation"], receipt["main_pass"]):
            self.assertLess(ref["bytes"], 30000)
            self.assertEqual(ref["bytes"], len(inputs.read_bound(self.root, ref)))
        for key in ("independent_semantics_paid", "hash_mismatch_paid", "all_four_classes_paid",
                    "mathematical_acceptance", "asset_settlement_allowed"):
            self.assertFalse(receipt[key])

    def test_native_receipt_remaining_oversize_is_rejected_before_its_write(self):
        result, package, _card, row, observed = self.native_fixture()
        observed["receipt_test_padding"] = "x" * 30000
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:.*native_observation.json"):
            self.qualify(result, row, observed)
        for name in ("native_observation.json", "main_pass.json", "result-native-graph-v1.json"):
            self.assertFalse((directory / name).exists())

    def test_main_pass_receipt_oversize_keeps_original_event_and_refuses_result(self):
        result, package, _card, row, observed = self.native_fixture()
        payload = json.loads(self.conn.execute("SELECT payload FROM events WHERE event_id=1").fetchone()[0])
        payload["receipt_test_padding"] = "x" * 30000
        original = inputs.canonical(payload).decode()
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=1", (original,))
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:.*main_pass.json"):
            self.qualify(result, row, observed)
        self.assertEqual(self.conn.execute("SELECT payload FROM events WHERE event_id=1").fetchone()[0], original)
        self.assertLess((directory / "native_observation.json").stat().st_size, 30000)
        for name in ("main_pass.json", "result-native-graph-v1.json"):
            self.assertFalse((directory / name).exists())

    def test_result_receipt_oversize_refuses_after_bounded_evidence_writes(self):
        result, package, _card, row, observed = self.native_fixture()
        real_inspect = negative.inspect_output
        def oversized(*args, **kwargs):
            return {**real_inspect(*args, **kwargs), "receipt_test_padding": "x" * 30000}
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        with patch.object(negative, "inspect_output", side_effect=oversized):
            with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:.*result-native-graph-v1.json"):
                self.qualify(result, row, observed)
        for name in ("native_observation.json", "main_pass.json"):
            self.assertLess((directory / name).stat().st_size, 30000)
        self.assertFalse((directory / "result-native-graph-v1.json").exists())

    def test_native_receipt_boundary_uses_utf8_bytes_and_final_lf(self):
        result, _package, _card, row, observed = self.native_fixture()
        observed["receipt_test_padding"] = ""
        baseline = len(inputs.canonical(observed))
        remaining = 29999 - baseline
        self.assertGreater(remaining, 0)
        observed["receipt_test_padding"] = "群" * (remaining // 3) + "x" * (remaining % 3)
        expected = inputs.canonical(observed)
        self.assertEqual(len(expected), 29999)
        self.assertLess(len(expected.decode("utf-8")), 29999)
        self.assertTrue(expected.endswith(b"\n"))
        answer = self.qualify(result, row, observed)
        receipt = inputs.strict_json(inputs.read_bound(self.root, answer["receipt"]))
        self.assertEqual(inputs.read_bound(self.root, receipt["native_observation"]), expected)
        observed["receipt_test_padding"] += "x"
        with self.assertRaisesRegex(ValueError, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:.*native_observation.json"):
            self.qualify(result, row, observed)
        self.assertEqual(inputs.read_bound(self.root, receipt["native_observation"]), expected)

    def test_unpaid_native_or_forged_main_event_cannot_reach_compaction(self):
        result, package, _card, row, observed = self.native_fixture()
        with patch.object(service.observe, "_compact_observation", wraps=service.observe._compact_observation) as compact:
            with self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
                self.qualify(result, row, observed, False)
            self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=1")
            with self.assertRaisesRegex(ValueError, "REAL_MAIN_PASS_REQUIRED"):
                self.qualify(result, row, observed)
            compact.assert_not_called()
        directory = self.root / service.service._directory(package["task_id"], "NEGATIVE")
        for name in ("native_observation.json", "main_pass.json", "result-native-graph-v1.json"):
            self.assertFalse((directory / name).exists())

    def test_hash_mutation_is_exact_signed_source_and_specific_refusal_restores_it(self):
        result, package, _card = self.prepare("HASH_MISMATCH")
        payload, path, parser = self.request_fixture(package)
        with parser:
            mutation = service.mutate_negative_source(self.root, self.conn,
                package_path=result["package"]["path"], request_id=payload["request_id"])
            self.assertFalse(mutation["hash_mismatch_paid"])
            changed = inputs.root_reference(self.root, self.root / package["source"]["path"])
            self.assertEqual(changed["bytes"], package["source"]["bytes"])
            self.assertNotEqual(changed["sha256"], package["source"]["sha256"])
            self.synthetic_refusal(payload, path)
            answer = service.qualify_negative_hash(self.root, self.conn,
                package_path=result["package"]["path"], request_id=payload["request_id"])
        self.assertTrue(answer["hash_mismatch_paid"])
        self.assertFalse(answer["all_four_classes_paid"])
        self.assertFalse(answer["mathematical_acceptance"])
        self.assertEqual(inputs.root_reference(self.root, self.root / package["source"]["path"]), package["source"])

    def test_scope_refusal_cannot_be_reported_as_source_hash_regression(self):
        result, package, _card = self.prepare("HASH_MISMATCH")
        payload, path, parser = self.request_fixture(package)
        with parser:
            service.mutate_negative_source(self.root, self.conn, package_path=result["package"]["path"], request_id=payload["request_id"])
            self.synthetic_refusal(payload, path, reason="TASK_SCOPE_FORBIDDEN")
            with self.assertRaisesRegex(ValueError, "REAL_SPECIFIC_BROKER_SHA_REFUSAL"):
                service.qualify_negative_hash(self.root, self.conn, package_path=result["package"]["path"], request_id=payload["request_id"])

    def test_started_build_or_stale_lease_stops_mutation(self):
        result, package, _card = self.prepare("HASH_MISMATCH")
        payload, _path, parser = self.request_fixture(package)
        with parser:
            self.conn.execute("UPDATE worker_leases SET state='CLOSED'")
            with self.assertRaisesRegex(ValueError, "LIVE_NEGATIVE_LEASE_REQUIRED"):
                service.mutate_negative_source(self.root, self.conn, package_path=result["package"]["path"], request_id=payload["request_id"])
            self.conn.execute("UPDATE worker_leases SET state='ACTIVE'")
            self.conn.execute("INSERT INTO builds(build_id,task_id) VALUES('B-already',?)", (package["task_id"],))
            with self.assertRaisesRegex(ValueError, "HASH_FIXTURE_MUST_NEVER_REACH_BUILD_OR_GO"):
                service.mutate_negative_source(self.root, self.conn, package_path=result["package"]["path"], request_id=payload["request_id"])
        self.assertEqual(inputs.root_reference(self.root, self.root / package["source"]["path"]), package["source"])


class HistoricalNegativeScopeTests(unittest.TestCase):
    """Pure synthetic wire tests; only the Main service can qualify a native run."""

    def setUp(self):
        self.query = negative.query()
        self.rows = {case: fixtures.case_records(case, self.query["cases"][case])
                     for case in negative.CASE_ORDER}

    def module(self, case, name="Lean"):
        return next(row for kind, row in self.rows[case] if kind == "module" and row["module"] == name)

    def scope(self):
        return service._recorded_module_scope(fixtures.batch(self.query, rows=self.rows), self.query)

    def test_four_actual_graphs_preserve_raw_repeated_imports(self):
        for case in negative.CASE_ORDER:
            row = self.module(case)
            row["imports"].append(copy.deepcopy(row["imports"][0]))
        before = copy.deepcopy(self.rows)
        with patch.object(negative, "reader_scope", side_effect=AssertionError("no files")):
            self.assertEqual(self.scope(), fixtures.IMPORTS)
        self.assertEqual(self.rows, before)

    def test_one_case_changed_flags_or_import_multiplicity_refuses(self):
        original = copy.deepcopy(self.rows)
        for change in ("flags", "multiplicity"):
            self.rows = copy.deepcopy(original)
            row = self.module("CUSTOM_AXIOM")
            if change == "flags":
                row["imports"][0]["meta"] = True
            else:
                row["imports"].append(copy.deepcopy(row["imports"][0]))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "RECORDED_FOUR_MODULE_GRAPHS_DIFFER"):
                self.scope()

    def test_each_case_needs_complete_module_coverage(self):
        original = copy.deepcopy(self.rows)
        for case in negative.CASE_ORDER:
            self.rows = copy.deepcopy(original)
            self.rows[case] = [(kind, row) for kind, row in self.rows[case]
                               if kind != "module" or row["module"] != "Lean"]
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "RECORDED_FIXED_MODULE_ROOTS"):
                self.scope()

    def test_duplicate_or_late_modules_refuse_before_axiom_short_circuit(self):
        original = copy.deepcopy(self.rows)
        for late in (False, True):
            self.rows = copy.deepcopy(original)
            duplicate = ("module", copy.deepcopy(self.module("SORRY")))
            index = len(self.rows["SORRY"]) if late else 1
            self.rows["SORRY"].insert(index, duplicate)
            reason = "RECORDED_MODULE_ORDER" if late else "RECORDED_MODULE_NAME_OR_DUPLICATE"
            with self.subTest(late=late), self.assertRaisesRegex(ValueError, reason):
                self.scope()

    def test_all_module_and_import_fields_remain_strict(self):
        original = copy.deepcopy(self.rows)
        changes = (lambda row: row.update(extra=1), lambda row: row.update(has_data=False),
                   lambda row: row.update(is_module=1), lambda row: row.update(module="Bad\nModule"),
                   lambda row: row["imports"][0].update(meta=1),
                   lambda row: row["imports"][0].update(extra=False))
        for change in changes:
            self.rows = copy.deepcopy(original)
            change(self.module("SORRY"))
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.scope()

    def test_unknown_parent_and_disconnected_modules_refuse(self):
        for case in negative.CASE_ORDER:
            self.module(case)["imports"][0]["module"] = "Missing.Parent"
        with self.assertRaisesRegex(ValueError, "IMPORT_BINDING"):
            self.scope()
        self.setUp()
        for case in negative.CASE_ORDER:
            self.rows[case].insert(1, ("module", {"module": "Unused", "has_data": True,
                                                  "is_module": True, "imports": []}))
        with self.assertRaisesRegex(ValueError, "RECORDED_MODULE_CLOSURE"):
            self.scope()

    def test_case_order_and_missing_whole_case_refuse(self):
        raw = fixtures.batch(self.query, rows=self.rows)
        _statements, segments = negative.split_output(raw, self.query)
        preamble = raw[:raw.index(negative.metadata.PREFIXES["header"])]
        for order in (negative.CASE_ORDER[:-1], tuple(reversed(negative.CASE_ORDER))):
            bad = preamble + "".join(segments[case] for case in order)
            with self.subTest(order=order), self.assertRaises(ValueError):
                service._recorded_module_scope(bad, self.query)

    def test_hash_mismatch_fixture_cannot_use_recorded_scope(self):
        with self.assertRaisesRegex(ValueError, "RECORDED_SCOPE_COLLECT_ONLY"):
            service._recorded_module_scope(fixtures.batch(), negative.query("HASH_MISMATCH"))

    def test_recorded_module_count_is_bounded(self):
        with patch.object(inputs, "MAX_MODULES", 3):
            with self.assertRaisesRegex(ValueError, "RECORDED_MODULE_NAME_OR_DUPLICATE"):
                self.scope()


if __name__ == "__main__":
    unittest.main()
