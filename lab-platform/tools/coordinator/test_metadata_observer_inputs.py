"""Private-file/SQLite metadata capsule regressions; never native or Lean proof."""
from __future__ import annotations

import copy
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import artifact_header_inputs as headers
import bounded_metadata as metadata
import build_input_manifest as inputs
import owned_native_inputs as native_inputs
import build_terminal
import certification_observe as observe
import certification_task_contract as contracts
import metadata_observer_inputs as capsule
import lineage_evidence as lineage
import ancestor_kernel as ancestor
import test_leaf_compilation_evidence as publication_tests

if os.name == "nt":
    import builds
    import build_input_guards as input_guards
    import build_runner
    import owned_job_production_protocol as protocol


class ObserverFixture(unittest.TestCase):
    def setUp(self):
        self.publication = publication_tests.ExplicitEvidenceTests()
        self.addCleanup(self.publication.doCleanups)
        self.publication.setUp()
        self.files, self.root = self.publication.files, self.publication.root
        self.files.module("Lean", "module\npublic import Init\n", core=True)
        self.files.module("Lean.Unrelated", "module\npublic import Init\n", core=True)
        self.folder = self.root / "work/session/metadata-fixture"
        self.folder.mkdir()
        before, output = self.publication.produced()
        self.publication.publish(before, output)
        self.module = self.publication.validate(before, output)
        self.reader = headers.capture_reader_toolchain(self.root)
        self.reader_ref = self.document("reader.json", self.reader)
        self.leaf_id = "TASK-FRONTIER-20261127-R122-P02-R140-LEAF-FIXTURE"
        self.observe_id = self.leaf_id.replace("-LEAF-", "-OBSERVE-")
        authority = self.publication.arguments["authority"]
        self.authority_row = {"event_id": 1, "event_type": "PROGRESS", "agent": "main", "build_id": "",
                              "payload": inputs.canonical(authority["payload"]).decode()}
        self.cert = {"schema": inputs.TASK_SCHEMA, "basis_authority": authority["binding"],
            **{key: self.publication.arguments[key + "_reference"] for key in ("basis", "manifest", "setup")}}
        self.subject = {"schema": contracts.SUBJECT_SCHEMA, "asset_id": "FIXTURE-P02-OBSERVATION",
            "fqns": [self.files.target + ".example"], "source_grade": "HIGH_RISK_STRUCTURE",
            "frozen_statement": self.document("statement.md", b"Fixture statement; no proof or semantic qualification.\n")}
        self.row = {**self.publication.job, "task_id": self.leaf_id, "class": "B2", "state": "DONE", "exit_code": 0,
                    "content_key": "fixture-key", "content_fingerprint": "{}", "run_id": "RUN-FIXTURE"}
        stdout = self.document("producer.stdout", b"fixture only; no Lean execution\n")
        raw_metadata = self.document("producer.metadata.json", {"stdout": stdout})
        self.observed = {"terminal": True, "inputs_current": True, "child_returncode": 0,
            "module_artifact_observation": self.module, "dependency_manifest": {"fixture_only": True},
            "metadata_path": raw_metadata["path"], "verified_metadata": raw_metadata, "verified_stdout": stdout,
            "original_wait": self.publication.wait, "controller": self.publication.authority["controller_wait"],
            "main_ack": self.publication.authority["main_ack"],
            "main_job_closure": self.publication.authority["main_closure"]}
        payload = {"ordinary_module_artifact_observation": self.module,
            "dependency_manifest": self.observed["dependency_manifest"], "strict_inputs_current": True,
            "resource_quiescence_qualified": True, "verified_metadata": raw_metadata, "verified_stdout": stdout,
            "ordinary_lean_original_wait": self.observed["original_wait"],
            "ordinary_lean_controller": self.observed["controller"], "owned_job_main_ack": self.observed["main_ack"],
            "owned_job_main_closure": self.observed["main_job_closure"]}
        self.passed = {"event_id": 2, "event_type": "BUILD_PASS", "agent": "main",
            "build_id": self.row["build_id"], "payload": inputs.canonical(payload).decode()}
        produced = inputs.strict_json(inputs.read_bound(self.root, self.module["binding"]))
        parent_refs = inputs.validate_authority(self.root, authority, build_kind="LAKE_MODULE",
            target=self.files.target, basis_reference=self.cert["basis"])
        refs = [*(self.observed[k] for k in ("original_wait", "controller", "main_ack", "main_job_closure",
            "verified_metadata", "verified_stdout")), *(self.module[k] for k in (
            "source", "before", "binding", "publication", "setup_snapshot")), produced["source_snapshot"],
            *produced["outputs"].values(), *(part["binding"] for part in self.module["outputs"].values()),
            *(self.cert[k] for k in ("manifest", "basis", "setup")), *parent_refs, self.subject["frozen_statement"]]
        distinct = {ref["path"]: ref for ref in refs}
        self.producer = {"schema": capsule.PRODUCER_SCHEMA, "build": self.row, "main_pass": self.passed,
            "observation": self.observed, "subject": self.subject, "certification_inputs": self.cert,
            "basis_authority_event": self.authority_row, "evidence_refs": [distinct[p] for p in sorted(distinct)],
            "mathematical_acceptance": False}
        self.producer_ref = self.document("producer.json", self.producer)
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        columns = ",".join('"' + key + '" ' + ("INTEGER" if key == "exit_code" else "TEXT") for key in self.row)
        self.conn.execute("CREATE TABLE builds(" + columns + ")")
        self.conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,jsonl_raw TEXT)")
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,agent TEXT,build_id TEXT,payload TEXT)")
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")", tuple(self.row.values()))
        self.leaf_card = {"certification_inputs": self.cert, "certification_subject": self.subject}
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.leaf_id, json.dumps(self.leaf_card)))
        for event in (self.authority_row, self.passed):
            self.conn.execute("INSERT INTO events VALUES(?,?,?,?,?)", tuple(event.values()))
        self.basis = capsule.derive_basis(self.root, producer_reference=self.producer_ref,
                                         reader_toolchain_reference=self.reader_ref)
        self.basis_ref = self.document("basis.json", self.basis)
        self.q = metadata.query(self.files.target, self.subject["fqns"])
        self.query_ref = self.document("query.json", self.q)
        self.setup = capsule.reader_setup(self.root, basis_reference=self.basis_ref,
                                           reader_toolchain_reference=self.reader_ref)
        self.setup_ref = self.document("setup.json", self.setup)
        source = metadata.render_source(query_value=self.q, scope_modules=sorted(self.basis["modules"]))
        self.source_ref = self.document("bounded_inspector.lean", source.encode())
        self.binding = {"schema": capsule.TASK_SCHEMA, "basis": self.basis_ref, "query": self.query_ref,
            "reader_toolchain": self.reader_ref, "reader_setup": self.setup_ref, "producer": self.producer_ref}
        refs = [self.source_ref, *(self.binding[k] for k in capsule.REFERENCE_FIELDS)]
        self.card = {"artifact_metadata_inputs": self.binding, "read_set": [r["path"] for r in refs],
                     "source_bindings": [{k: r[k] for k in ("path", "sha256")} for r in refs]}
        self.arguments = {"build_kind": "LEAN_FILE", "target": self.source_ref["path"],
                          "source_fingerprint": self.source_ref["sha256"]}

    def document(self, name, value):
        path = self.folder / name
        self.files.write(path, value if type(value) is bytes else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def plan(self):
        selected = capsule.task_binding(self.card, **self.arguments)
        return capsule.plan(self.root, binding_value=selected, **self.arguments, environment={})

    def replace_binding(self, key, value):
        self.binding[key] = self.document(key + ".json", value)
        refs = [self.source_ref, *(self.binding[k] for k in capsule.REFERENCE_FIELDS)]
        self.card["source_bindings"] = [{k: r[k] for k in ("path", "sha256")} for r in refs]
        self.card["read_set"] = [r["path"] for r in refs]



def compact_producer_fixture(case):
    """Create actual bound V2 bytes in the existing private fixture."""
    directory = case.folder.relative_to(case.root).as_posix() + "/capsule/"
    observe.service._folder(case.root, directory)
    reference, data_ref = observe._write_producer(case.root, directory, case.producer)
    case.binding["producer"] = reference
    refs = [case.source_ref, *(case.binding[key] for key in capsule.REFERENCE_FIELDS), data_ref]
    case.card["read_set"] = [ref["path"] for ref in refs]
    case.card["source_bindings"] = [{key: ref[key] for key in ("path", "sha256")} for ref in refs]
    return reference, data_ref


def changed_producer_data(case, receipt, data, name):
    value = inputs.strict_json(inputs.read_bound(case.root, receipt))
    value["producer_data"] = case.document(name + "-data.json", data)
    return case.document(name + "-receipt.json", value)


class MetadataInputTests(ObserverFixture):
    def test_one_plan_shares_module_paths_and_avoids_a_second_frozen_basis_read(self):
        expected = self.plan()
        with patch.object(headers, "_module_data", wraps=headers._module_data) as modules, \
                patch.object(headers, "_basis", wraps=headers._basis) as basis, \
                patch.object(capsule, "_reader_setup_from_context", wraps=capsule._reader_setup_from_context) as setup:
            selected = self.plan()
        self.assertEqual(selected, expected)
        self.assertEqual((modules.call_count, basis.call_count, setup.call_count), (1, 2, 1))
        module_paths = setup.call_args.kwargs["module_paths"]
        self.assertEqual(set(module_paths), set(self.basis["modules"]))
        selected_paths = set(selected["paths"])
        self.assertTrue(all(path in selected_paths for paths in module_paths.values() for path in paths))
        self.assertFalse(selected["parent_l2_qualified"])
        self.assertFalse(selected["mathematical_acceptance"])

    def test_reader_context_cannot_escape_its_private_planning_call(self):
        with inputs.planning_paths._planning_scope():
            context = headers._reader_context(self.root, self.reader_ref)
            headers._reader_context_values(self.root, self.reader_ref, context)
        with inputs.planning_paths._planning_scope():
            with self.assertRaisesRegex(ValueError, "READER_CONTEXT_BINDING"):
                headers._reader_context_values(self.root, self.reader_ref, context)

    def test_private_plan_cannot_run_without_live_planning_scope(self):
        with self.assertRaisesRegex(ValueError, "PRIVATE_METADATA_PLAN_SCOPE"):
            capsule._plan(self.root, binding_value=self.binding, **self.arguments, environment={})

    def test_prepare_uses_one_reader_context_basis_and_setup(self):
        # This publication fixture has no real resource receipt. Only that
        # reporting seam is stubbed; real private files and ledger joins run.
        with patch.object(observe, "_producer_engineering_unpaid", return_value=[]), \
                patch.object(headers, "_reader_context", wraps=headers._reader_context) as reader, \
                patch.object(capsule, "_derive_basis", wraps=capsule._derive_basis) as derive, \
                patch.object(capsule, "_reader_setup_from_context", wraps=capsule._reader_setup_from_context) as setup, \
                patch.object(capsule, "_publication", wraps=capsule._publication) as publication:
            answer = observe.prepare_observe(self.root, self.conn, task_id=self.observe_id,
                producer_build_id=self.row["build_id"], producer_snapshot=self.producer_ref["path"],
                reader_toolchain_snapshot=self.reader_ref["path"])
        self.assertEqual((reader.call_count, derive.call_count, setup.call_count), (1, 1, 1))
        self.assertEqual(publication.call_count, 1)
        self.assertFalse(answer["native_execution"])
        self.assertFalse(answer["mathematical_acceptance"])
        self.assertIsNone(inputs.planning_paths._current())

    def test_public_producer_reader_still_pays_publication_and_real_main_join(self):
        with patch.object(capsule, "_publication", wraps=capsule._publication) as publication:
            producer, reference = capsule.read_producer_snapshot(self.root, self.conn,
                self.producer_ref["path"], self.row["build_id"])
        self.assertEqual((producer, reference), (self.producer, self.producer_ref))
        self.assertEqual(publication.call_count, 1)
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            capsule.read_producer_snapshot(self.root, self.conn,
                self.producer_ref["path"], self.row["build_id"])

    def test_prepare_cannot_issue_admission_if_its_real_publication_check_fails(self):
        with patch.object(observe, "_producer_engineering_unpaid", return_value=[]), \
                patch.object(capsule, "_publication", side_effect=ValueError("publication refused")) as publication, \
                patch.object(observe.service, "_proposal", wraps=observe.service._proposal) as proposal:
            with self.assertRaisesRegex(ValueError, "publication refused"):
                observe.prepare_observe(self.root, self.conn, task_id=self.observe_id,
                    producer_build_id=self.row["build_id"], producer_snapshot=self.producer_ref["path"],
                    reader_toolchain_snapshot=self.reader_ref["path"])
        self.assertEqual(publication.call_count, 1)
        proposal.assert_not_called()
        directory = observe.service._directory(self.observe_id, "OBSERVE")
        self.assertFalse((self.root / directory / "preparation.json").exists())
        self.assertIsNone(inputs.planning_paths._current())

    def test_one_plan_checks_reader_layout_once_without_changing_selection(self):
        expected = self.plan()
        with patch.object(headers, "_reader_plan", wraps=headers._reader_plan) as reader:
            selected = self.plan()
        self.assertEqual(reader.call_count, 1)
        self.assertEqual(selected, expected)
        self.assertFalse(selected["mathematical_acceptance"])
        self.assertFalse(selected["parent_l2_qualified"])

    def test_later_plan_rechecks_reader_layout_instead_of_reusing_context(self):
        self.plan()
        self.files.module("Lean.AddedAfterPlan", "module\npublic import Init\n", core=True)
        with self.assertRaisesRegex(ValueError, "READER_INPUT_SET_INCOMPLETE_OR_CHANGED"):
            self.plan()

    def test_public_plan_rejects_caller_supplied_reader_context(self):
        for key in ("context", "reader_context", "already_validated", "module_paths", "module_observations"):
            with self.subTest(key=key), self.assertRaises(TypeError):
                capsule.plan(self.root, binding_value=self.binding, **self.arguments,
                             **{key: object()})

    def test_guard_selection_derives_once_and_retains_the_exact_public_selection(self):
        expected = self.plan()
        with patch.object(capsule, "_plan", wraps=capsule._plan) as derive:
            selected, entries = capsule.guard_selection(self.root, binding_value=self.binding,
                                                       **self.arguments, environment={})
        self.assertEqual(derive.call_count, 1)
        self.assertEqual(selected, expected)
        self.assertEqual(entries, list(zip(expected["paths"], expected["files"], strict=True)))
        self.assertFalse(selected["compilation_closure_qualified"])
        self.assertFalse(selected["parent_l2_qualified"])
        with self.assertRaises(TypeError):
            capsule.guard_selection(self.root, binding_value=self.binding, **self.arguments,
                                    already_validated=expected)

    def test_retained_summary_matches_strict_read_without_granting_interval_authority(self):
        selected = self.plan()
        recipe = capsule.execution_recipe(self.root, selected, build_id="B-summary-fixture")
        strict = capsule.verify_files(self.root, selected, recipe=recipe)
        summary = capsule.data_api(self.binding)._observation_summary(self.root, selected, recipe=recipe)
        self.assertEqual(summary, strict)
        self.assertFalse(summary["native_input_interval_qualified"])
        self.assertFalse(summary["reader_tcb_observation"]["native_input_interval_qualified"])
        self.assertFalse(summary["parent_l2_qualified"])
        self.assertFalse(summary["mathematical_acceptance"])

    def test_data_selection_includes_real_publication_and_every_reader_file_without_l2_claim(self):
        capsule.validate_producer_ledger(self.conn, self.root, self.producer)
        selected = self.plan()
        recipe = capsule.execution_recipe(self.root, selected, build_id="B-observe-fixture")
        observed = capsule.verify_files(self.root, selected, recipe=recipe)
        self.assertEqual(observed["scope"], capsule.SCOPE)
        for key in ("compilation_closure_qualified", "parent_l2_qualified", "mathematical_acceptance",
                    "native_input_interval_qualified"):
            self.assertIs(observed[key], False)
        self.assertFalse(observed["reader_tcb_observation"]["native_input_interval_qualified"])
        self.assertNotIn("dependency_manifest", observed)
        paths = set(selected["paths"])
        self.assertIn(self.root / self.module["source"]["path"], paths)
        self.assertIn(self.root / self.module["outputs"]["olean"]["binding"]["path"], paths)
        for ref in self.producer["evidence_refs"]:
            self.assertIn(self.root / ref["path"], paths)
        for ref in self.reader["files"]:
            self.assertIn(inputs.resolve_file(self.root, self.files.pinned, ref), paths)
        self.assertEqual(capsule.guard_entries(self.root, selected), list(zip(selected["paths"], selected["files"])))

    def test_setup_covers_data_modules_and_all_pinned_reader_modules_without_options(self):
        self.assertEqual(set(self.setup["importArts"]), set(self.reader["modules"]) | set(self.basis["modules"]))
        self.assertEqual(self.setup["plugins"], [])
        self.assertEqual(self.setup["dynlibs"], [])
        self.assertEqual(self.setup["options"], {})
        self.assertEqual(self.setup["name"], "Main")
        self.assertFalse(self.setup["isModule"])

    def test_same_bytes_copied_canonical_output_is_current_without_inode_authority(self):
        path = self.root / self.module["outputs"]["olean"]["binding"]["path"]
        raw = path.read_bytes()
        path.unlink()
        path.write_bytes(raw)
        self.plan()

    def test_changed_output_even_with_restored_mtime_fails(self):
        path = self.root / self.module["outputs"]["olean"]["binding"]["path"]
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_published_source_is_not_observable_as_old_b2(self):
        self.files.source.write_bytes(self.files.source.read_bytes() + b"-- changed\n")
        with self.assertRaises(ValueError):
            self.plan()

    def test_old_parent_cannot_be_dropped_by_rehashing_data_basis(self):
        value = copy.deepcopy(self.basis)
        value["modules"].pop("Mathlib.Basic")
        self.replace_binding("basis", value)
        with self.assertRaisesRegex(ValueError, "EXACT_DERIVED_METADATA_BASIS"):
            self.plan()

    def test_fixed_renderer_and_target_fqns_cannot_be_replaced(self):
        self.replace_binding("query", metadata.query(self.files.target, [self.files.target + ".wrong"]))
        with self.assertRaisesRegex(ValueError, "PRODUCER_QUERY_BINDING"):
            self.plan()

    def test_fixed_renderer_bytes_cannot_be_replaced_even_when_pin_is_updated(self):
        raw = (self.root / self.source_ref["path"]).read_bytes() + b"\n#check True\n"
        self.source_ref = self.document("bounded_inspector.lean", raw)
        self.arguments["source_fingerprint"] = self.source_ref["sha256"]
        self.card["source_bindings"][0]["sha256"] = self.source_ref["sha256"]
        with self.assertRaisesRegex(ValueError, "FIXED_METADATA_SOURCE"):
            self.plan()

    def test_reader_setup_import_override_and_plugin_are_refused(self):
        for key, value in (("plugins", ["untrusted.dll"]), ("imports", ["Other"])):
            changed = {**self.setup, key: value}
            self.replace_binding("reader_setup", changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "EXPLICIT_METADATA_SETUP"):
                self.plan()

    def test_every_signed_input_and_source_is_required(self):
        for key in ("read_set", "source_bindings"):
            for index in range(6):
                card = copy.deepcopy(self.card)
                card[key].pop(index)
                with self.subTest(key=key, index=index), self.assertRaisesRegex(ValueError, "EXACT_SIGNED_INPUTS"):
                    capsule.task_binding(card, **self.arguments)

    def test_data_schema_is_exclusive_and_cannot_supply_argv_or_success(self):
        for key in ("artifact_header_inputs", "certification_inputs"):
            card = {**self.card, key: {}}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "EXCLUSIVE_TYPED_CONTRACT"):
                capsule.task_binding(card, **self.arguments)
        for key in ("actual_command", "qualified", "basis_authority"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "TASK_BINDING_FIELDS"):
                capsule.binding({**self.binding, key: True})

    def test_native_record_adapter_keeps_header_and_metadata_keys_distinct(self):
        recipe = capsule.execution_recipe(self.root, self.plan(), build_id="B-observe-fixture")
        record = capsule.subject_fields(self.binding, recipe, {"fixture": True})
        self.assertEqual(capsule.recorded_binding(record), self.binding)
        self.assertEqual(capsule.field(record, self.binding, "recipe"), recipe)
        self.assertEqual(recipe["schema"], capsule.RECIPE_SCHEMA)
        self.assertEqual(recipe["workspace"], ".coord/metadata_bootstrap/B-observe-fixture")
        self.assertEqual(recipe["actual_command"][1:4], ["--dir", str(self.root / recipe["workspace"]), "env"])
        with self.assertRaisesRegex(ValueError, "MIXED_TYPED_OBSERVER_RECORD"):
            capsule.recorded_binding({**record, "artifact_header_inputs": {}})
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_OBSERVER_RECORD"):
            capsule.recorded_binding({"artifact_metadata_inputs": self.binding})

    def test_guard_cannot_drop_evidence_by_updating_local_selection_digest(self):
        selected = self.plan()
        selected["files"].pop()
        selected["paths"].pop()
        selected["file_count"] -= 1
        with self.assertRaisesRegex(ValueError, "DERIVED_SELECTION_CHANGED"):
            capsule.guard_entries(self.root, selected)

    def test_reader_or_parent_artifact_same_size_change_is_rejected_by_real_content_guard(self):
        selected = self.plan()
        path = self.files.pinned / "lib/lean/Lean/Unrelated.olean"
        raw, before = path.read_bytes(), path.stat()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "INPUT_CONTENT_CHANGED"):
            capsule.verify_files(self.root, selected)

    def test_actual_sqlite_producer_join_rejects_missing_build_or_changed_task(self):
        self.conn.execute("DELETE FROM builds")
        with self.assertRaisesRegex(ValueError, "REAL_PRODUCER_BUILD_CHANGED"):
            capsule.validate_producer_ledger(self.conn, self.root, self.producer)

    def test_actual_sqlite_subject_cannot_be_replaced_by_snapshot(self):
        changed = copy.deepcopy(self.leaf_card)
        changed["certification_subject"]["fqns"] = [self.files.target + ".different"]
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(changed),))
        with self.assertRaisesRegex(ValueError, "REAL_LEAF_SUBJECT_AND_INPUTS"):
            capsule.validate_producer_ledger(self.conn, self.root, self.producer)

    def test_main_pass_must_be_actual_main_row_and_latest_result(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            capsule.validate_producer_ledger(self.conn, self.root, self.producer)

    def test_later_unqualified_or_fail_event_supersedes_snapshot(self):
        self.conn.execute("INSERT INTO events VALUES(3,'PROGRESS','main',?,?)",
            (self.row["build_id"], inputs.canonical({"kind": "BUILD_RESULT_UNQUALIFIED"}).decode()))
        with self.assertRaisesRegex(ValueError, "SUPERSEDED_PRODUCER_PASS"):
            capsule.validate_producer_ledger(self.conn, self.root, self.producer)

    def test_main_basis_event_cannot_be_rewritten_and_rehashed_in_producer(self):
        altered = copy.deepcopy(self.producer)
        altered["basis_authority_event"]["agent"] = "worker"
        altered["certification_inputs"]["basis_authority"]["event_sha256"] = inputs.authority_event_digest(altered["basis_authority_event"])
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps({"certification_inputs": altered["certification_inputs"],
            "certification_subject": self.subject}),))
        with self.assertRaisesRegex(ValueError, "REAL_PARENT_BASIS_EVENT"):
            capsule.validate_producer_ledger(self.conn, self.root, altered)

    def test_omitted_publication_and_raw_receipts_are_refused(self):
        value = copy.deepcopy(self.producer)
        value["evidence_refs"].remove(self.module["binding"])
        self.replace_binding("producer", value)
        with self.assertRaisesRegex(ValueError, "PUBLICATION_EVIDENCE_NOT_HELD"):
            self.plan()
        value = copy.deepcopy(self.producer)
        value["evidence_refs"].remove(self.observed["verified_stdout"])
        with self.assertRaisesRegex(ValueError, "VERIFIED_PRODUCER_RAW_REFERENCE"):
            capsule.validate_producer_ledger(self.conn, self.root, value)


    def read_capsule(self, reference):
        return capsule.read_producer_snapshot(self.root, self.conn, reference["path"], self.row["build_id"])

    def test_compact_public_reader_reconstructs_exact_v1_and_real_authority(self):
        old_ref = self.producer_ref
        old = (self.root / old_ref["path"]).read_bytes()
        reference, _data = compact_producer_fixture(self)
        changes = self.conn.total_changes
        with patch.object(capsule, "_publication", wraps=capsule._publication) as publication:
            value, actual_ref = self.read_capsule(reference)
        self.assertEqual(publication.call_count, 1)
        self.assertEqual((value, actual_ref), (self.producer, reference))
        self.assertEqual(self.read_capsule(old_ref), (self.producer, old_ref))
        self.assertEqual((self.root / old_ref["path"]).read_bytes(), old)
        self.assertEqual(self.conn.total_changes, changes)
        self.assertFalse(value["mathematical_acceptance"])

    def test_compact_receipt_rejects_extra_flags_wrong_identity_and_alias(self):
        reference, data_ref = compact_producer_fixture(self)
        receipt = inputs.strict_json(inputs.read_bound(self.root, reference))
        variants = [("extra", {"qualified": True}, "PRODUCER_RECEIPT_SCHEMA"),
                    ("paid", {"mathematical_acceptance": True}, "PRODUCER_RECEIPT_SCHEMA"),
                    ("schema", {"schema": "unknown-v2"}, "PRODUCER_SCHEMA"),
                    ("build", {"producer_build_id": "B-other"}, "PRODUCER_DATA_IDENTITY"),
                    ("task", {"producer_task_id": 7}, "PRODUCER_DATA_IDENTITY")]
        for name, edit, reason in variants:
            changed = self.document("capsule-" + name + ".json", {**receipt, **edit})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, reason):
                self.read_capsule(changed)
        path = (self.folder / "capsule-alias.json").relative_to(self.root).as_posix()
        changed = self.document("capsule-alias.json",
            {**receipt, "producer_data": {**data_ref, "path": path}})
        with self.assertRaisesRegex(ValueError, "PRODUCER_DATA_ALIAS"):
            self.read_capsule(changed)

    def test_compact_data_missing_and_same_size_tampering_fail_bound_read(self):
        reference, data_ref = compact_producer_fixture(self)
        path = self.root / data_ref["path"]
        original = path.read_bytes()
        path.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.read_capsule(reference)
        path.write_bytes(b"[" + original[1:])
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.read_capsule(reference)
        path.write_bytes(original)
        self.assertEqual(self.read_capsule(reference)[0], self.producer)


    def test_compact_receipt_and_detached_data_keep_their_exact_bounds(self):
        reference, data_ref = compact_producer_fixture(self)
        receipt = inputs.strict_json(inputs.read_bound(self.root, reference))
        changed = self.document("oversize-data-reference.json",
            {**receipt, "producer_data": {**data_ref, "bytes": inputs.MAX_MANIFEST_BYTES + 1}})
        with patch.object(inputs, "read_bound", wraps=inputs.read_bound) as reader:
            with self.assertRaisesRegex(ValueError, "PRODUCER_DATA_SIZE"):
                self.read_capsule(changed)
        self.assertEqual(reader.call_count, 1)  # No detached data read after the bound refusal.
        receipt["subject"]["asset_id"] = "x" * 30000
        changed = self.document("oversize-capsule-receipt.json", receipt)
        with self.assertRaisesRegex(ValueError, "PRODUCER_RECEIPT_SIZE"):
            self.read_capsule(changed)

    def test_compact_data_schema_cannot_smuggle_acceptance_or_drop_records(self):
        reference, data_ref = compact_producer_fixture(self)
        data = inputs.strict_json(inputs.read_bound(self.root, data_ref))
        missing = dict(data)
        del missing["main_pass"]
        for name, value in [("list", []), ("paid", {**data, "mathematical_acceptance": True}),
                            ("schema", {**data, "schema": capsule.PRODUCER_SCHEMA}), ("missing", missing)]:
            changed = changed_producer_data(self, reference, value, "bad-data-" + name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "PRODUCER_DATA_SCHEMA"):
                self.read_capsule(changed)

    def test_rehashed_data_cannot_forge_actual_build_or_main_rows(self):
        reference, data_ref = compact_producer_fixture(self)
        original = inputs.strict_json(inputs.read_bound(self.root, data_ref))
        for name, section, field, value, reason in [
                ("build", "build", "run_id", "RUN-FORGED", "REAL_PRODUCER_BUILD_CHANGED"),
                ("event", "main_pass", "event_id", 999, "REAL_MAIN_PRODUCER_PASS"),
                ("agent", "main_pass", "agent", "worker", "REAL_MAIN_PRODUCER_PASS")]:
            data = copy.deepcopy(original)
            data[section][field] = value
            changed = changed_producer_data(self, reference, data, "forged-" + name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, reason):
                self.read_capsule(changed)

    def test_compact_reader_rejoins_current_task_and_latest_main_result(self):
        reference, _data = compact_producer_fixture(self)
        self.assertEqual(self.read_capsule(reference)[0], self.producer)
        card = copy.deepcopy(self.leaf_card)
        card["certification_subject"]["asset_id"] = "FORGED-SUBJECT"
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(card),))
        with self.assertRaisesRegex(ValueError, "REAL_LEAF_SUBJECT_AND_INPUTS"):
            self.read_capsule(reference)
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(self.leaf_card),))
        self.conn.execute("INSERT INTO events VALUES(3,'BUILD_FAIL','main',?,'{}')",
                          (self.row["build_id"],))
        with self.assertRaisesRegex(ValueError, "SUPERSEDED_PRODUCER_PASS"):
            self.read_capsule(reference)

    def test_compact_data_cannot_replace_parent_authority_or_omit_its_refs(self):
        reference, data_ref = compact_producer_fixture(self)
        original = inputs.strict_json(inputs.read_bound(self.root, data_ref))
        data = copy.deepcopy(original)
        data["basis_authority_event"]["agent"] = "worker"
        changed = changed_producer_data(self, reference, data, "forged-parent")
        with self.assertRaisesRegex(ValueError, "REAL_PARENT_BASIS_EVENT"):
            self.read_capsule(changed)
        authority = self.publication.arguments["authority"]
        refs = inputs.validate_authority(self.root, authority, build_kind="LAKE_MODULE",
            target=self.files.target, basis_reference=self.cert["basis"])
        self.assertTrue(refs)
        data = copy.deepcopy(original)
        data["evidence_refs"].remove(refs[0])
        changed = changed_producer_data(self, reference, data, "omitted-parent")
        with self.assertRaisesRegex(ValueError, "PARENT_AUTHORITY_INPUT_OMISSION"):
            self.read_capsule(changed)


    def test_compact_snapshot_still_rejects_changed_source_output_and_raw_stdout(self):
        reference, _data = compact_producer_fixture(self)
        refs = [self.module["source"], self.module["outputs"]["olean"]["binding"],
                self.observed["verified_stdout"]]
        for ref in refs:
            path = self.root / ref["path"]
            old = path.read_bytes()
            path.write_bytes(b"changed after frozen producer")
            try:
                with self.subTest(path=ref["path"]), self.assertRaises(ValueError):
                    self.read_capsule(reference)
            finally:
                path.write_bytes(old)
        self.assertEqual(self.read_capsule(reference)[0], self.producer)

    def test_compact_selection_holds_data_and_rejects_omission_even_with_new_digest(self):
        _reference, data_ref = compact_producer_fixture(self)
        selected = self.plan()
        self.assertIn({"location": "repository", **data_ref}, selected["files"])
        self.assertIn(self.root / data_ref["path"], selected["paths"])
        for ref in self.producer["evidence_refs"]:
            self.assertIn({"location": "repository", **ref}, selected["files"])
        changed = copy.deepcopy(selected)
        index = changed["files"].index({"location": "repository", **data_ref})
        del changed["files"][index]
        del changed["paths"][index]
        changed["file_count"] -= 1
        changed["bytes"] -= data_ref["bytes"]
        changed["selection_sha256"] = headers._digest(
            {key: value for key, value in changed.items() if key not in {"paths", "selection_sha256"}})
        with self.assertRaisesRegex(ValueError, "DERIVED_SELECTION_CHANGED"):
            capsule.guard_entries(self.root, changed)
        for key in ("parent_l2_qualified", "compilation_closure_qualified", "mathematical_acceptance"):
            self.assertFalse(selected[key])


@unittest.skipUnless(os.name == "nt", "actual Windows retained handle semantics required")
class OwnedMetadataTests(ObserverFixture):
    def setUp(self):
        super().setUp()
        self.job = {"build_id": "B-metadata-private-fixture", "build_kind": "LEAN_FILE",
            "validated_target": self.source_ref["path"], "source_fingerprint": self.source_ref["sha256"],
            "task_id": self.observe_id}
        self.selected = self.plan()
        self.recipe = capsule.execution_recipe(self.root, self.selected, build_id=self.job["build_id"])
        self.api = patch.object(builds, "_owned_lean_api", return_value=(build_runner, protocol))
        self.api.start()
        self.addCleanup(self.api.stop)
        guard_api = patch.object(input_guards, "_guard_protocol", return_value=(build_runner, protocol))
        guard_api.start()
        self.addCleanup(guard_api.stop)

    def guard(self, references=None):
        references = references if references is not None else [self.source_ref,
            *(self.binding[key] for key in capsule.REFERENCE_FIELDS)]
        return builds._owned_lean_input_guard(self.root, references,
            header_data=self.binding, environment={}, job=self.job)

    def test_real_windows_guards_retain_target_source_output_old_parent_and_reader_tcb(self):
        paths = [self.root / self.module["source"]["path"],
            self.root / self.module["outputs"]["olean"]["binding"]["path"],
            Path(self.files.groups("Mathlib.Basic", package=True)[0][0]),
            self.files.pinned / "lib/lean/Lean/Unrelated.olean.private",
            self.root / self.producer_ref["path"]]
        with self.guard() as selected:
            self.assertEqual(selected["scope"], capsule.SCOPE)
            for path in paths:
                self.assertIn(path, selected["paths"])
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden mutation")
                with self.subTest(delete=path), self.assertRaises(OSError):
                    path.unlink()
        for path in paths:
            path.write_bytes(path.read_bytes())

    def test_every_metadata_input_ref_is_required_before_go(self):
        refs = [self.source_ref, *(self.binding[key] for key in capsule.REFERENCE_FIELDS)]
        for key in capsule.REFERENCE_FIELDS:
            without = [ref for ref in refs if ref != self.binding[key]]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "V3_HEADER_REFERENCE_REQUIRED"):
                with self.guard(without):
                    self.fail("missing signed metadata reference reached the native interval")

    def test_terminal_preparation_retains_typed_workspace_and_observer_inputs(self):
        # Isolated retain method only: no constructor/ledger/native result is forged.
        row = {key: "" for key in ("run_id", "worker_id", "lease_id", "source_request_id",
                                   "source_request_sha256", "provenance_status")}
        row.update(self.job, **{"class": "B1", "command_origin": "MAIN_CANONICAL_BUILDER",
            "content_key": "private-input-only", "content_fingerprint": "{}",
            "cmd": json.dumps(["lake", "env", "lean", self.job["validated_target"]])})
        with builds._owned_lean_header_workspace(self.root, self.job, self.binding, self.recipe, create=True) as marker:
            pass
        references = [self.source_ref, *(self.binding[key] for key in capsule.REFERENCE_FIELDS)]
        subject = {"input_profile": capsule.INPUT_PROFILE, "inputs_before": references,
                   **capsule.subject_fields(self.binding, self.recipe, marker)}
        paths = builds._owned_lean_paths(self.root, self.job["build_id"])
        paths["metadata"].write_bytes(inputs.canonical({"schema": build_runner.OWNED_LEAN_METADATA_SCHEMA,
            "subject": subject, "test_scope": "RETAIN_ONLY_NO_NATIVE_OR_MAIN_PASS"}))
        prepared = build_terminal._BuildTerminalPreparation.__new__(build_terminal._BuildTerminalPreparation)
        prepared.root, prepared.row, prepared.process_started, prepared.rc = self.root, row, True, 0
        prepared.retained_inputs = None  # Same default as the production constructor.
        with patch.object(build_terminal, "ordinary_runtime", return_value=build_runner), ExitStack() as held:
            prepared.retain(held)
            self.assertTrue(prepared.evidence_current and prepared.guard_current)
            self.assertEqual(prepared.header_data, self.binding)
            self.assertEqual(prepared.selection, self.selected)
            for path in (self.root / marker["path"], paths["metadata"],
                         self.root / self.module["outputs"]["olean"]["binding"]["path"]):
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(path.read_bytes())
        (self.root / marker["path"]).write_bytes((self.root / marker["path"]).read_bytes())

    def test_native_guard_uses_single_private_selection_without_rederiving_public_plan(self):
        with patch.object(capsule, "_plan", wraps=capsule._plan) as derive, \
             patch.object(capsule, "guard_entries", side_effect=AssertionError("must retain returned entries")):
            with self.guard() as selected:
                self.assertEqual(selected, self.selected)
        self.assertEqual(derive.call_count, 1)

    def test_metadata_workspace_and_historical_record_are_separate_from_header(self):
        with builds._owned_lean_header_workspace(self.root, self.job, self.binding, self.recipe, create=True) as marker:
            folder = self.root / self.recipe["workspace"]
            record = {"input_profile": capsule.INPUT_PROFILE,
                      **capsule.subject_fields(self.binding, self.recipe, marker)}
            with self.assertRaises(OSError):
                folder.rename(folder.with_name(folder.name + "-moved"))
            with builds._owned_lean_header_workspace(self.root, self.job, self.binding, self.recipe) as second:
                self.assertEqual(second, marker)
        (self.root / self.source_ref["path"]).write_bytes(b"changed after the recorded interval")
        self.assertEqual(native_inputs._owned_lean_recorded_header(self.root, self.job, record), self.binding)
        with self.assertRaises((ValueError, builds.PolicyError)):
            native_inputs._owned_lean_recorded_header(self.root, self.job, {**record, "input_profile": headers.INPUT_PROFILE})

    def test_real_task_and_producer_ledger_are_required_for_metadata_admission(self):
        card = {**self.card, "certification_subject": self.subject}
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.observe_id, json.dumps(card)))
        self.assertEqual(builds._owned_lean_header_binding(self.root, self.job, self.conn), self.binding)
        self.conn.execute("DELETE FROM events WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            builds._owned_lean_header_binding(self.root, self.job, self.conn)

    def test_versioned_input_vectors_keep_historical_none_and_header_then_add_metadata_sources(self):
        kind, target = self.job["build_kind"], self.job["validated_target"]
        legacy = build_runner._owned_lean_inputs(kind, target, input_profile=None)
        header = build_runner._owned_lean_inputs(kind, target, input_profile=headers.INPUT_PROFILE)
        current = build_runner._owned_lean_inputs(kind, target, input_profile=capsule.INPUT_PROFILE)
        previous = ("artifact_header_inputs.py", "artifact_import_graph.py", "arch7_history.py",
                    "certification_task_contract.py", "literature.py", "certification_scope.py", "build_dispatch.py")
        new = ("metadata_observer_inputs.py", "bounded_metadata.py",
               "bounded_inspector.lean", "theorem_tree.py", "certification_observe.py", "certification_service.py")
        self.assertEqual(header, (*legacy[:-1], *("tools/coordinator/" + p for p in previous), legacy[-1]))
        self.assertEqual(current, (*header[:-1], *("tools/coordinator/" + p for p in new), header[-1]))
        selected = build_runner._owned_lean_inputs(kind, target, header_data=self.binding, input_profile=capsule.INPUT_PROFILE)
        self.assertEqual(selected, (*current[:-1], *(self.binding[k]["path"] for k in capsule.REFERENCE_FIELDS), current[-1]))
        for profile in (None, headers.INPUT_PROFILE):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                build_runner._owned_lean_inputs(kind, target, input_profile=profile, header_data=self.binding)


    def test_compact_native_guard_holds_data_then_rechecks_replacement_after_close(self):
        reference, data_ref = compact_producer_fixture(self)
        paths = [self.root / reference["path"], self.root / data_ref["path"]]
        with self.guard() as selected:
            for path in paths:
                self.assertIn(path, selected["paths"])
                with self.subTest(write=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden write")
                with self.subTest(delete=path), self.assertRaises(OSError):
                    path.unlink()
        for path in paths:
            path.write_bytes(path.read_bytes())
        old = paths[1].read_bytes()
        paths[1].write_bytes(b"[" + old[1:])
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            capsule.read_producer_snapshot(self.root, self.conn, reference["path"], self.row["build_id"])

    def test_compact_native_guard_rejects_conflicting_actual_data_identity(self):
        _reference, data_ref = compact_producer_fixture(self)
        refs = [self.source_ref, *(self.binding[key] for key in capsule.REFERENCE_FIELDS),
                {**data_ref, "sha256": "0" * 64}]
        with self.assertRaisesRegex(ValueError, "V3_GUARDED_INPUT_CHANGED"):
            with self.guard(refs):
                self.fail("forged detached DATA identity entered original native guard")



class CurrentCompanionInputsTests(ObserverFixture):
    """Fresh required bytes joined to a recorded companion, never a certificate."""

    def setUp(self):
        super().setUp()
        self.required = {"FinitePGroups.Parent", self.files.target}
        current = headers._required_module_data(self.root, self.files.pinned, self.basis, self.required)
        self.kernel = {"artifacts_by_module": {name: value["artifacts"] for name, value in current.items()},
            "current_inputs": {"module_sources": {name: value["source"] for name, value in current.items()},
                "root_inputs": [{key: ref[key] for key in ("path", "bytes", "sha256")}
                                for ref in self.basis["root_inputs"] if ref["path"] in ancestor.ROOT_INPUTS],
                "toolchain_artifacts": [{"path": str(self.files.pinned / ref["path"]),
                    "bytes": ref["bytes"], "sha256": ref["sha256"]} for ref in self.basis["toolchain_files"]]}}
        source = current[self.files.target]["source"]
        self.local = {"scope": [self.files.target],
            "artifacts": {self.files.target: current[self.files.target]["artifacts"]},
            "modules": {self.files.target: {"path": source["path"], "sha256": source["sha256"]}}}
        preparation = self.document("companion-preparation.json",
                                    {"source": self.source_ref, "binding": self.binding})
        self.specification = {"preparation": preparation, "build_id": "B-companion-unit"}
        self.inspection = {"source": self.source_ref, "build_id": "B-companion-unit",
                           "terminal": {"mathematical_sources_current": False}}

    def consume_required(self):
        return lineage._companion_required_inputs(
            self.root, self.specification, self.inspection, self.local, self.kernel)

    def test_companion_required_source_olean_and_domain_must_match_real_bytes(self):
        self.assertIsNone(self.consume_required())
        original = copy.deepcopy(self.kernel)
        self.kernel["current_inputs"]["module_sources"]["FinitePGroups.Parent"]["sha256"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "COMPANION_KERNEL_SOURCE_OR_OLEAN"):
            self.consume_required()
        self.kernel = copy.deepcopy(original)
        self.kernel["artifacts_by_module"]["FinitePGroups.Parent"][0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "COMPANION_KERNEL_SOURCE_OR_OLEAN"):
            self.consume_required()
        self.kernel = copy.deepcopy(original)
        self.kernel["artifacts_by_module"]["Absent.Required"] = []
        with self.assertRaisesRegex(ValueError, "REQUIRED_MODULE_DOMAIN"):
            self.consume_required()
        self.kernel = original
        self.assertIsNone(self.consume_required())
        self.assertFalse(self.inspection["terminal"]["mathematical_sources_current"])

    def test_companion_root_toolchain_and_native_source_bindings_are_independent(self):
        original = copy.deepcopy(self.kernel)
        self.kernel["current_inputs"]["root_inputs"][0]["sha256"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "COMPANION_ROOT_BINDING"):
            self.consume_required()
        self.kernel = copy.deepcopy(original)
        self.kernel["current_inputs"]["toolchain_artifacts"][0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "COMPANION_KERNEL_TOOLCHAIN_BINDING"):
            self.consume_required()
        self.kernel = original
        self.inspection["source"] = {**self.source_ref, "sha256": "c" * 64}
        with self.assertRaisesRegex(ValueError, "COMPANION_SOURCE_JOIN"):
            self.consume_required()

    def test_historical_companion_false_never_substitutes_current_kernel_acceptance(self):
        roots = self.subject["fqns"]
        unpaid = {"schema": "BOUNDED_ANCESTOR_KERNEL_VALIDATED_V1", "requested_roots": roots,
            "fresh_kernel_replay": True, "complete_required_ancestor_acceptance": False,
            "scope": "EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE", "imported_extras_paid": False}
        contract = {"declarations": roots, "critical_declarations": []}
        specification = {"ancestor_kernel": self.source_ref,
                         "inspection": {"schema": lineage.COMPANION_INSPECTION_SCHEMA}}
        with patch.object(ancestor, "validate_result", return_value=unpaid) as current:
            with self.assertRaisesRegex(ValueError, "REAL_EXACT_ANCESTOR_KERNEL_RESULT"):
                lineage._current_kernel(self.root, contract, specification, {}, {},
                                        self.inspection)
        current.assert_called_once_with(self.root, self.source_ref)
        self.assertFalse(self.inspection["terminal"]["mathematical_sources_current"])


if __name__ == "__main__":
    unittest.main()
