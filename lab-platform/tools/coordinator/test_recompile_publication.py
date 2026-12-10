"""Private-file fresh recompilation contracts; no executed Lean or proof credit.

The unit producer records deliberately contain labelled non-native waits. They
exercise the existing publication layer, whose real Main caller independently
owns Job/ACK/dual-wait authority. The Windows cases retain actual file handles
and hash actual fixture bytes; only the ledger fixture and installed-file origin
check are substituted. No production database or existing artifact is opened.
"""
from __future__ import annotations

import ast
import copy
import os
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_evidence_io as evidence_io
import build_input_guards as guards
import build_input_manifest as inputs
import build_reuse
import builds
import build_task_scope
import certification_scope
import certification_service as service
import certification_task_contract as contracts
import leaf_command_profile as commands
import leaf_compilation_evidence as evidence
import metadata_observer_inputs
import owned_job_production_protocol as protocol
import owned_native_inputs as native_inputs
import test_build_input_manifest as manifest_tests
import test_certification_task_contract as contract_tests


HERE = Path(__file__).resolve().parent


class FreshFiles(unittest.TestCase):
    def setUp(self):
        self.files = manifest_tests.ManifestTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        for name in ("lean", "lake"):
            self.files.write(self.files.pinned / "bin" / name, ("fixture:" + name).encode())
        self.build_id = "B-fresh-recompile-private-fixture"
        self.subject_sha = "a" * 64
        (self.root / ".coord/build_exit").mkdir(parents=True)
        self.wait = self.record(".ordinary.wait.json", {"fixture": "not an original native wait"})
        self.authority = {key: self.record(suffix, {"fixture": "not Main authority: " + key})
            for key, suffix in (("main_ack", ".owned.main.ack.json"),
                                ("main_closure", ".owned.main.closure.json"),
                                ("controller_wait", ".ordinary.controller.wait.json"))}
        self.old_receipt = self.root / ".coord/build_exit/B-old.resources.json"
        self.files.write(self.old_receipt, b'{"fixture":"old unpaid receipt remains untouched"}\n')
        self.configure()

    def record(self, suffix, value):
        path = self.root / ".coord/build_exit" / (self.build_id + suffix)
        self.files.write(path, inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def configure(self, *, is_module=False):
        if is_module:
            self.files.source.write_bytes(b"module\npublic import FinitePGroups.Parent\n-- unit fixture\n")
        _basis, _manifest, self.arguments = self.files.prepare()
        self.original = {}
        parts = inputs.PARTS if is_module else ("olean",)
        for part in parts:
            relative = ".lake/build/lib/lean/FinitePGroups/Leaf." + part
            raw = ("old real bytes of non-Lean unit fixture:" + part).encode()
            self.files.write(self.root / relative, raw)
            self.original[relative] = raw
        policy = {"schema": commands.PUBLICATION_SCHEMA, "mode": commands.RECOMPILE_MODE,
                  "outputs": {part: inputs.root_reference(self.root,
                    self.root / (".lake/build/lib/lean/FinitePGroups/Leaf." + part)) for part in parts}}
        self.profile = commands.canonical_leaf_command(self.root, build_id=self.build_id,
            build_kind="LAKE_MODULE", target=self.files.target,
            source=inputs.root_reference(self.root, self.files.source),
            setup=self.arguments["setup_reference"], is_module=is_module, publication=policy)
        self.job = {"build_id": self.build_id, "build_kind": "LAKE_MODULE",
            "validated_target": self.files.target, "source_fingerprint": self.profile["source"]["sha256"]}
        self.binding = {"schema": inputs.RECOMPILE_TASK_SCHEMA,
            "manifest": self.arguments["manifest_reference"],
            "basis": self.arguments["basis_reference"], "setup": self.arguments["setup_reference"],
            "basis_authority": self.arguments["authority"]["binding"], "publication_policy": policy}

    def prepare(self):
        for relative in self.profile["output_paths"].values():
            (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
        return evidence.prepare(self.root, self.job, self.profile)

    def produce(self, *, changed_part=None):
        prepared = self.prepare()
        for part, relative in self.profile["output_paths"].items():
            raw = self.original[self.profile["published_paths"][part]]
            if part == changed_part:
                raw = bytes([raw[0] ^ 1]) + raw[1:]
            self.files.write(self.root / relative, raw)
        output = evidence.finish(self.root, self.job, prepared, self.subject_sha, self.wait, 0)
        return prepared, output

    def publish(self, prepared, output):
        return evidence.publish(self.root, self.job, prepared["reference"], output,
                                self.subject_sha, self.wait, self.authority)

    def validate(self, prepared, output):
        return evidence.validate_recorded(self.root, self.job, prepared["reference"], output,
            self.subject_sha, self.wait, 0, authority=self.authority)

    def assert_original_bytes(self):
        for relative, raw in self.original.items():
            self.assertEqual((self.root / relative).read_bytes(), raw)
        self.assertEqual(self.old_receipt.read_bytes(), b'{"fixture":"old unpaid receipt remains untouched"}\n')


class FreshPublicationTests(FreshFiles):
    def test_fresh_stage_matching_existing_bytes_creates_only_new_evidence(self):
        old_ids = {path: (self.root / path).stat().st_ino for path in self.original}
        prepared, output = self.produce()
        before = evidence.read_record(self.root, prepared["reference"])
        self.assertEqual(before["schema"], evidence.RECOMPILE_BEFORE_SCHEMA)
        self.assertEqual(before["published_before"], {part: {"state": "PRESENT", "binding": ref}
            for part, ref in self.profile["publication_policy"]["outputs"].items()})
        with patch.object(evidence.os, "link", side_effect=AssertionError("must not write canonical")), \
             patch.object(evidence.os, "replace", side_effect=AssertionError("must not replace canonical")):
            published = self.publish(prepared, output)
        self.assertEqual({path: (self.root / path).stat().st_ino for path in self.original}, old_ids)
        for part, relative in self.profile["published_paths"].items():
            self.assertFalse(os.path.samefile(self.root / relative,
                                             self.root / self.profile["output_paths"][part]))
        self.assert_original_bytes()
        self.assertLess(published["bytes"], 30000)
        observed = self.validate(prepared, output)
        self.assertEqual(observed["recipe"], commands.RECOMPILE_SCHEMA)
        self.assertEqual(observed["origin_observation"], evidence.RECIPE_ORIGINS[commands.RECOMPILE_SCHEMA])
        self.assertTrue(observed["current"])
        self.assertFalse(observed["fresh_kernel_replay"])
        self.assertFalse(observed["mathematical_acceptance"])

    def test_existing_target_does_not_excuse_a_preexisting_stage(self):
        path = self.root / self.profile["output_paths"]["olean"]
        self.files.write(path, b"untrusted old stage cannot become a fresh compilation")
        with self.assertRaisesRegex(ValueError, "PREEXISTING_LEAF_OUTPUT"):
            commands.require_fresh_leaf_outputs(self.root, self.profile)
        with self.assertRaisesRegex(ValueError, "STAGED_OUTPUT_ALREADY_EXISTS"):
            evidence.prepare(self.root, self.job, self.profile)
        self.assertFalse(evidence.paths(self.root, self.build_id)["before"].exists())
        self.assert_original_bytes()

    def test_missing_fresh_output_and_nonzero_exit_cannot_publish(self):
        prepared = self.prepare()
        with self.assertRaisesRegex(ValueError, "SUCCESSFUL_ORIGINAL_WAIT_REQUIRED"):
            evidence.finish(self.root, self.job, prepared, self.subject_sha, self.wait, 1)
        with self.assertRaisesRegex(ValueError, "RECOMPILE_EXACT_FRESH_STAGE_PARTS"):
            evidence.finish(self.root, self.job, prepared, self.subject_sha, self.wait, 0)
        self.assertFalse(evidence.paths(self.root, self.build_id)["outputs"].exists())
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())
        self.assert_original_bytes()

    def test_changed_canonical_before_native_is_detected_by_content_with_old_mtime(self):
        path = self.root / self.profile["published_paths"]["olean"]
        raw, old = path.read_bytes(), path.stat()
        changed = bytes([raw[0] ^ 1]) + raw[1:]
        path.write_bytes(changed)
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "INPUT_HASH_MISMATCH"):
            self.prepare()
        self.assertEqual(path.read_bytes(), changed)
        self.assertFalse(evidence.paths(self.root, self.build_id)["before"].exists())

    def test_actual_new_different_bytes_are_refused_even_with_valid_output_record(self):
        prepared, output = self.produce(changed_part="olean")
        record = evidence.read_record(self.root, output)
        self.assertNotEqual(record["outputs"]["olean"]["sha256"],
                            self.profile["publication_policy"]["outputs"]["olean"]["sha256"])
        with self.assertRaisesRegex(ValueError, "RECOMPILE_EXISTING_BYTES_DIFFER_FROM_FRESH_STAGE"):
            self.publish(prepared, output)
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())
        self.assert_original_bytes()

    def test_every_module_part_must_match_before_one_publication_receipt_exists(self):
        self.configure(is_module=True)
        prepared, output = self.produce(changed_part="ir")
        self.assertEqual(set(evidence.read_record(self.root, output)["outputs"]), set(inputs.PARTS))
        old_ids = {path: (self.root / path).stat().st_ino for path in self.original}
        with self.assertRaisesRegex(ValueError, "RECOMPILE_EXISTING_BYTES_DIFFER_FROM_FRESH_STAGE"):
            self.publish(prepared, output)
        self.assertEqual({path: (self.root / path).stat().st_ino for path in self.original}, old_ids)
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())
        self.assert_original_bytes()

    def test_extra_private_stage_file_is_not_silently_ignored(self):
        prepared = self.prepare()
        for part, relative in self.profile["output_paths"].items():
            self.files.write(self.root / relative, self.original[self.profile["published_paths"][part]])
        self.files.write(self.root / ".coord/leaf_artifacts" / self.build_id / "unrequested.olean", b"extra")
        with self.assertRaisesRegex(ValueError, "RECOMPILE_EXACT_FRESH_STAGE_PARTS"):
            evidence.finish(self.root, self.job, prepared, self.subject_sha, self.wait, 0)
        self.assertFalse(evidence.paths(self.root, self.build_id)["outputs"].exists())
        self.assert_original_bytes()

    def test_changed_stage_after_finish_is_rehashed_before_matching_canonical(self):
        prepared, output = self.produce()
        path = self.root / self.profile["output_paths"]["olean"]
        raw, old = path.read_bytes(), path.stat()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "STAGED_OUTPUT_CHANGED"):
            self.publish(prepared, output)
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())
        self.assert_original_bytes()

    def test_current_source_drift_cannot_be_paid_by_an_unchanged_canonical_artifact(self):
        prepared, output = self.produce()
        receipt = self.publish(prepared, output)
        before = (self.root / receipt["path"]).read_bytes()
        self.files.source.write_bytes(b"import Init\n-- different source after original fixture interval\n")
        self.assertFalse(self.validate(prepared, output)["current"])
        self.assertEqual((self.root / receipt["path"]).read_bytes(), before)
        self.assert_original_bytes()

    def test_other_wait_and_authority_build_cannot_bind_this_fresh_publication(self):
        prepared, output = self.produce()
        with self.assertRaisesRegex(ValueError, "OUTPUT_FIELDS"):
            evidence.publish(self.root, self.job, prepared["reference"], output,
                self.subject_sha, {**self.wait, "sha256": "b" * 64}, self.authority)
        authority = copy.deepcopy(self.authority)
        authority["main_ack"]["path"] = ".coord/build_exit/B-other.owned.main.ack.json"
        with self.assertRaisesRegex(ValueError, "MAIN_AUTHORITY_PATH"):
            evidence.publish(self.root, self.job, prepared["reference"], output,
                self.subject_sha, self.wait, authority)
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())
        self.assert_original_bytes()

    def test_v1_recipe_still_requires_absence_and_rejects_allow_existing_shortcuts(self):
        original = copy.deepcopy(self.profile)
        original["schema"] = commands.SCHEMA
        del original["publication_policy"]
        commands.validate_leaf_command_profile(self.root, original)
        with self.assertRaisesRegex(ValueError, "PREEXISTING_LEAF_OUTPUT"):
            commands.require_fresh_leaf_outputs(self.root, original)
        original["allow_existing"] = True
        with self.assertRaisesRegex(ValueError, "PROFILE_FIELDS"):
            commands.validate_leaf_command_profile(self.root, original)
        self.assert_original_bytes()

    def test_all_new_governance_json_is_strictly_below_30000_bytes_before_open(self):
        writers = (lambda path, value: evidence.persist(self.root, path, value),
                   lambda path, value: service._write_receipt(self.root, path.relative_to(self.root).as_posix(), value))
        for index, writer in enumerate(writers):
            for size, accepted in ((29999, True), (30000, False)):
                with self.subTest(writer=index, bytes=size):
                    path = self.root / ".coord/build_exit" / ("size-" + str(index) + "-" + str(size) + ".json")
                    value = {"value": "x" * (size - len(inputs.canonical({"value": ""})))}
                    self.assertEqual(len(inputs.canonical(value)), size)
                    if accepted:
                        self.assertEqual(writer(path, value)["bytes"], size)
                    else:
                        with self.assertRaisesRegex(ValueError, "EVIDENCE_BUDGET|RECEIPT_SIZE_LIMIT"):
                            writer(path, value)
                        self.assertFalse(path.exists())


class RecompileContractTests(unittest.TestCase):
    def card(self):
        card = contract_tests.CertificationTaskTests().card("LEAF")
        module = card["target"][:-5].replace("/", ".")
        ref = contract_tests.reference(".lake/build/lib/lean/" + module.replace(".", "/") + ".olean")
        card["certification_inputs"].update(schema=inputs.RECOMPILE_TASK_SCHEMA,
            publication_policy={"schema": commands.PUBLICATION_SCHEMA, "mode": commands.RECOMPILE_MODE,
                                "outputs": {"olean": ref}})
        card["read_set"].append(ref["path"])
        card["source_bindings"].append({key: ref[key] for key in ("path", "sha256")})
        return card

    def test_explicit_signed_policy_selects_only_v2_and_keeps_mathematics_unpaid(self):
        card = self.card()
        parsed = contracts.parse_task(card)
        self.assertEqual(build_task_scope.selected_recipe(card), commands.RECOMPILE_SCHEMA)
        self.assertEqual(parsed["semantic_review"], "INDEPENDENT_DEEP")
        self.assertIs(parsed["mathematical_acceptance"], False)
        self.assertEqual(certification_scope._leaf(card, "LAKE_MODULE", parsed["build_target"],
                                                  commands.RECOMPILE_SCHEMA), parsed)
        with self.assertRaisesRegex(ValueError, "EXPLICIT_RECIPE_REQUIRED"):
            certification_scope._leaf(card, "LAKE_MODULE", parsed["build_target"], commands.SCHEMA)

    def test_missing_pin_or_missing_read_or_foreign_canonical_is_rejected(self):
        for mutation in ("pin", "read", "foreign"):
            with self.subTest(mutation=mutation):
                card = self.card()
                ref = card["certification_inputs"]["publication_policy"]["outputs"]["olean"]
                if mutation == "pin":
                    card["source_bindings"] = [pin for pin in card["source_bindings"] if pin["path"] != ref["path"]]
                elif mutation == "read":
                    card["read_set"].remove(ref["path"])
                else:
                    old = ref["path"]
                    ref["path"] = old.replace("OriginalBinaryImplementerFunctional", "DifferentLeaf")
                    card["read_set"][card["read_set"].index(old)] = ref["path"]
                    next(pin for pin in card["source_bindings"] if pin["path"] == old)["path"] = ref["path"]
                with self.assertRaises(ValueError):
                    contracts.parse_task(card)

    def test_boolean_shortcut_partial_parts_and_v1_policy_smuggling_are_rejected(self):
        for mutation in ("boolean", "partial", "v1"):
            with self.subTest(mutation=mutation):
                card = self.card()
                binding = card["certification_inputs"]
                policy = binding["publication_policy"]
                if mutation == "boolean":
                    policy["allow_existing"] = True
                elif mutation == "partial":
                    policy["outputs"]["ir"] = contract_tests.reference(".lake/build/lib/lean/FinitePGroups/Leaf.ir")
                else:
                    binding["schema"] = inputs.TASK_SCHEMA
                with self.assertRaises(ValueError):
                    contracts.parse_task(card)

    def test_historical_profiles_cannot_execute_new_recompile_task_and_v6_pins_canonical(self):
        card = self.card()
        parsed = contracts.parse_task(card)
        binding = parsed["input_binding"]
        for version in (2, 3, 4, 5):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "REQUIRES_V6_PRODUCER"):
                native_inputs._owned_lean_inputs("LAKE_MODULE", parsed["build_target"], certification=binding,
                    input_profile="OWNED_LEAN_PRODUCER_INPUTS_V" + str(version))
        paths = native_inputs._owned_lean_inputs("LAKE_MODULE", parsed["build_target"], certification=binding)
        self.assertEqual(paths[-1], card["target"])
        canonical = binding["publication_policy"]["outputs"]["olean"]["path"]
        self.assertIn(canonical, paths)
        self.assertEqual(paths.count(canonical), 1)
        copied = inputs.publication_references(binding)
        copied[0]["sha256"] = "0" * 64
        self.assertNotEqual(copied[0], binding["publication_policy"]["outputs"]["olean"])

    def test_signed_recompile_cannot_exit_enqueue_as_a_cached_module_receipt(self):
        card = self.card()
        calls = []
        class AllocateFresh(Exception):
            pass
        def reuse(_conn, _root, **kwargs):
            calls.append(kwargs)
            if not kwargs["force"]:
                return {"build_id": "B-existing", "state": "REUSED_CURRENT"}
            self.assertIsNone(build_reuse.strict_reusable_module_build(None, self.root_placeholder,
                cls="B2", kind="LAKE_MODULE", argv=[], target="", content_key="", content_fingerprint="",
                source_fingerprint="", force_revalidate=True))
            return None
        self.root_placeholder = Path("/no-fixture-database-is-opened")
        def allocate(_conn):
            raise AllocateFresh()
        env = {"SCIENCE_TASK": re.compile(r"never-matches"),
            "_r14_task_scope_context": lambda *_a: {"card": card, "recipe": build_task_scope.selected_recipe(card)},
            "_scoped_command_reason": lambda *_a, **_k: None,
            "perf_resources": SimpleNamespace(build_refusal=lambda *_a: None),
            "memory_state": lambda *_a: "fixture", "content_fingerprint_for_build": lambda *_a: ("key", "fingerprint"),
            "can_admit_new_compile": lambda *_a, **_k: True, "make_target_key": lambda *_a: "target",
            "now_iso": lambda: "fixture-time", "class_cost": lambda *_a: 1, "get_capacity": lambda *_a: 1,
            "BUILD_COMMAND_ORIGINS": {"MAIN_CANONICAL_BUILDER"}, "BUILD_POLICY_VERSION": "fixture",
            "BUILD_TRIGGER_TYPES": set(), "BUILD_INTENT_KINDS": {"LAKE_MODULE"},
            "canonical_build_intent_key": lambda *_a: "intent", "_reused_module_receipt": reuse,
            "allocate_unique_build_id": allocate, "leaf_commands": commands}
        with patch.multiple(builds, **env), self.assertRaises(AllocateFresh):
            builds.enqueue_build_job(None, root=self.root_placeholder, cls="B2", argv=["lake", "build", "FinitePGroups.Leaf"],
                task_id=card["task_id"], run_id="RUN-private-fixture", build_kind="LAKE_MODULE",
                validated_target="FinitePGroups.Leaf")
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0]["force"], True)


@unittest.skipUnless(os.name == "nt", "actual Windows handles required")
class WindowsRecompileGuards(FreshFiles):
    def guard(self, retained=None):
        refs = [self.profile["source"], *(self.binding[k] for k in ("manifest", "basis", "setup")),
                *inputs.publication_references(self.binding)]
        return refs, guards._owned_lean_input_guard(self.root, refs, certification=self.binding,
                                                   environment={}, job=self.job, retained=retained)

    def test_existing_canonical_stays_read_only_through_actual_duplicate_and_private_commit(self):
        retained, continuation = [], None
        with patch.object(guards, "_guard_protocol", return_value=(evidence_io, protocol)), \
             patch.object(guards, "_owned_lean_basis_authority", return_value=self.arguments["authority"]):
            refs, context = self.guard(retained)
            path = self.root / self.profile["published_paths"]["olean"]
            try:
                with context as selected:
                    self.assertIn(path, {p for _h, p, directory in retained[0].handles if not directory})
                    with self.assertRaises(OSError):
                        path.write_bytes(b"blocked original write")
                    with self.assertRaises(OSError):
                        path.rename(path.with_suffix(".renamed"))
                    continuation = retained[0].duplicate()
                conn = sqlite3.connect(":memory:")
                try:
                    conn.execute("CREATE TABLE fixture(value)")
                    conn.execute("BEGIN")
                    self.assertIs(continuation.claim(self.root, self.job, refs, self.binding), selected)
                    with self.assertRaises(OSError):
                        path.write_bytes(b"blocked pre-commit write")
                    conn.execute("INSERT INTO fixture VALUES('held original')")
                    conn.execute("COMMIT")
                    with self.assertRaises(OSError):
                        path.write_bytes(b"blocked until retention released")
                finally:
                    conn.close()
                continuation.close()
                self.assert_original_bytes()
                path.write_bytes(path.read_bytes())
            finally:
                if continuation is not None:
                    continuation.close()

    def test_native_guard_cannot_omit_the_signed_canonical_comparison_input(self):
        with patch.object(guards, "_guard_protocol", return_value=(evidence_io, protocol)), \
             patch.object(guards, "_owned_lean_basis_authority", return_value=self.arguments["authority"]):
            refs = [self.profile["source"], *(self.binding[k] for k in ("manifest", "basis", "setup"))]
            with self.assertRaisesRegex(ValueError, "V3_MANIFEST_REFERENCE_REQUIRED"):
                with guards._owned_lean_input_guard(self.root, refs, certification=self.binding,
                                                    environment={}, job=self.job):
                    self.fail("missing signed canonical reached the native interval")
            self.assert_original_bytes()




class RecompilePreparationTests(FreshFiles):
    """Actual preparation on private files; its in-memory event is not native proof."""
    def setUp(self):
        super().setUp()
        self.source_a = b"import FinitePGroups.Parent\n\nnamespace Fixture\ndef version := 1\nend Fixture\n"
        self.source_b = self.source_a.replace(b"version := 1", b"version := 2")
        self.files.source.write_bytes(self.source_a)
        _basis, _manifest, self.arguments = self.files.prepare()
        self.snapshot_path = "work/session/fixture/source-a.txt"
        self.files.write(self.root / self.snapshot_path, self.source_a)
        self.header_task = "TASK-FRONTIER-20261128-R122-P02-R140-HEADER-PREPARE-UNIT"
        directory = service._directory(self.header_task, "HEADER")
        service._folder(self.root, directory)
        reader = service._write(self.root, directory + "bounded_inspector.lean",
            b"-- Private fixture only: no native execution.\n", raw=True)
        bound = {key: service._write(self.root, directory + key + ".json", {"fixture": key})
            for key in ("query", "reader_toolchain", "reader_setup")}
        bound.update(schema=service.headers.TASK_SCHEMA, basis=self.arguments["basis_reference"])
        admission = service._write_receipt(self.root, directory + "admission.json", {"fixture": "no task admission"})
        package = {"schema": service.HEADER_PACKAGE_SCHEMA, "header_task_id": self.header_task,
            "subject": {"build_kind": "LAKE_MODULE", "target": self.files.target,
                        "source": inputs.root_reference(self.root, self.files.source)},
            "binding": bound, "reader_source": reader, "admission": admission,
            "native_qualification": False, "mathematical_acceptance": False}
        self.package = service._write_receipt(self.root, directory + "preparation.json", package)
        payload = copy.deepcopy(self.arguments["authority"]["payload"])
        payload["qualified_evidence_refs"].append(self.package)
        self.event = {"event_id": 1, "event_type": "PROGRESS", "agent": "main", "build_id": "",
                      "payload": inputs.canonical(payload).decode()}
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE events(event_id, event_type, agent, build_id, payload)")
        self.install_event()
        self.files.source.write_bytes(self.source_b)
        self.statement_path = "work/session/fixture/statement.md"
        self.files.write(self.root / self.statement_path, b"Private frozen-statement fixture, not an accepted result.\n")
        self.route_ref = service._write(self.root, "work/session/fixture/route.json", {"fixture": "route source"})
        self.route_id = "PROOF-R4C-P02-ORIGINAL-R3-REVIEW"
        registry = {self.route_id: {"route_id": self.route_id,
            "applicable_task_classes": ["PROOF", "PROOF_RECONSTRUCTION"],
            "supported_domains": ["FINITE_P_GROUPS"],
            "source_artifacts": [{key: self.route_ref[key] for key in ("path", "sha256")}]}}
        mocked = patch.object(service, "load_proof_route_registry", return_value=(registry, []))
        mocked.start()
        self.addCleanup(mocked.stop)
        self.task_id = "TASK-FRONTIER-20261128-R122-P02-R140-LEAF-PREPARE-UNIT"

    def install_event(self):
        self.event_ref = {"event_id": 1, "event_sha256": inputs.authority_event_digest(self.event)}
        self.conn.execute("DELETE FROM events")
        self.conn.execute("INSERT INTO events VALUES (:event_id,:event_type,:agent,:build_id,:payload)", self.event)
        self.conn.commit()

    def prepare_leaf(self, *, mode=commands.RECOMPILE_MODE):
        return service.prepare_leaf(self.root, self.conn, task_id=self.task_id,
            package_path=self.package["path"], basis_authority=self.event_ref,
            asset_id="R135-P02-PREPARE-PRIVATE-UNIT", fqns=[self.files.target + ".version"],
            statement_path=self.statement_path, source_grade="HIGH_RISK_STRUCTURE",
            route_ids=[self.route_id], prior_source_snapshot=self.snapshot_path, publication_mode=mode)

    def read(self, ref):
        return inputs.strict_json(inputs.read_bound(self.root, ref))

    def selection_arguments(self, result):
        package = self.read(result["package"])
        bound = package["inputs"]
        return {"build_kind": "LAKE_MODULE", "target": self.files.target,
            "manifest_reference": bound["manifest"], "basis_reference": bound["basis"],
            "setup_reference": bound["setup"], "authority": service._authority(self.conn, self.event_ref)}

    def assert_no_admission(self):
        self.assertFalse((self.root / service._directory(self.task_id, "LEAF") / "admission.json").exists())

    def test_v2_derives_once_and_records_unpaid_native_inputs_without_full_artifact_hash(self):
        with patch.object(inputs, "_expected_inputs", wraps=inputs._expected_inputs) as derive, \
             patch.object(inputs, "validate_authority", wraps=inputs.validate_authority) as authority, \
             patch.object(inputs, "verify_files", side_effect=AssertionError("preparation must not pay native SHA")), \
             patch.object(inputs, "read_file", wraps=inputs.read_file) as reader:
            result = self.prepare_leaf()
        self.assertEqual(derive.call_count, 1)
        self.assertEqual(authority.call_count, 1)
        # Source/header bytes are checked; parent artifacts and runtimes wait for
        # the actual native guard. Canonical comparison output remains hashed.
        forbidden = [Path(self.files.groups("FinitePGroups.Parent")[0][0]),
                     self.files.pinned / "bin/runtime.dll"]
        self.assertTrue(set(forbidden).isdisjoint(call.args[0] for call in reader.call_args_list))
        rebound = self.read(result["source_rebinding"])
        self.assertEqual(rebound["schema"], service.PREPARED_REBINDING_SCHEMA)
        self.assertNotIn("current_input_verification", rebound)
        self.assertEqual(rebound["native_input_verification"]["status"], "UNPAID")
        self.assertIs(rebound["native_input_verification"]["all_content_sha256_checked"], False)
        self.assertEqual(rebound["native_input_verification"]["required_independent_guards"], ["MAIN", "RUNNER"])
        self.assertIs(rebound["native_execution"], False)
        self.assertIs(rebound["mathematical_acceptance"], False)
        self.assertEqual(inputs.read_bound(self.root, rebound["previous_source_snapshot"]), self.source_a)
        self.assertEqual(inputs.read_bound(self.root, rebound["current_source"]), self.source_b)
        self.assertLess(result["source_rebinding"]["bytes"], 30000)
        selection = inputs.plan(self.root, **self.selection_arguments(result))
        self.assertEqual(rebound["prepared_input_selection"]["selected_file_count"], selection["file_count"])
        self.assertEqual(rebound["prepared_input_selection"]["selected_bytes"], selection["bytes"])
        self.assertEqual(rebound["prepared_input_selection"]["closure_sha256"], selection["closure_sha256"])
        inputs.verify_files(selection)

    def test_old_v1_keeps_its_full_current_verification_and_three_independent_derivations(self):
        with patch.object(inputs, "_expected_inputs", wraps=inputs._expected_inputs) as derive, \
             patch.object(inputs, "validate_authority", wraps=inputs.validate_authority) as authority, \
             patch.object(inputs, "verify_files", wraps=inputs.verify_files) as verify:
            result = self.prepare_leaf(mode="")
        self.assertEqual((derive.call_count, authority.call_count, verify.call_count), (3, 3, 1))
        rebound = self.read(result["source_rebinding"])
        self.assertEqual(rebound["schema"], service.SOURCE_REBINDING_SCHEMA)
        self.assertIn("current_input_verification", rebound)
        self.assertNotIn("native_input_verification", rebound)
        self.assertEqual(self.read(result["package"])["inputs"]["schema"], inputs.TASK_SCHEMA)

    def test_unchanged_preparation_is_byte_idempotent_without_authority_from_its_receipt(self):
        first = self.prepare_leaf()
        original = {key: inputs.read_bound(self.root, first[key])
                    for key in ("package", "admission", "source_rebinding")}
        second = self.prepare_leaf()
        self.assertEqual(first, second)
        self.assertEqual(original, {key: inputs.read_bound(self.root, second[key]) for key in original})

    def test_same_size_old_source_snapshot_drift_is_still_refused(self):
        path = self.root / self.snapshot_path
        before = path.stat()
        path.write_bytes(self.source_b)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "REBINDING_OLD_SOURCE_SHA"):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_actual_header_prefix_change_is_still_refused(self):
        self.files.source.write_bytes(self.source_b.replace(b"import FinitePGroups.Parent", b"import Mathlib.Basic"))
        with self.assertRaisesRegex(ValueError, "REBINDING_HEADER_BYTES_CHANGED"):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_dependency_source_drift_with_original_mtime_is_still_refused(self):
        path = self.root / "FinitePGroups/Parent.lean"
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(raw.replace(b"Basic", b"Basix"))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "BASIS_SOURCE_CHANGED:FinitePGroups.Parent"):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_changed_lock_pin_is_still_refused_before_admission(self):
        path = self.root / "lean-toolchain"
        path.write_bytes((self.files.pin + "-changed\n").encode())
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_forged_main_authority_cannot_issue_even_unpaid_preparation(self):
        self.event["agent"] = "worker"
        self.install_event()
        with self.assertRaisesRegex(ValueError, "MAIN_BASIS_AUTHORITY_EVENT"):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_changed_header_evidence_still_receives_its_first_full_sha(self):
        payload = inputs.strict_json(self.event["payload"].encode())
        path = self.root / payload["qualified_evidence_refs"][0]["path"]
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "QUALIFIED_EVIDENCE_CHANGED"):
            self.prepare_leaf()
        self.assert_no_admission()

    def test_unpaid_rebinding_cannot_be_used_as_a_positive_producer_snapshot(self):
        result = self.prepare_leaf()
        with self.assertRaisesRegex(ValueError, "PRODUCER_SCHEMA"):
            metadata_observer_inputs.producer_value(self.root, result["source_rebinding"])

    def test_tampered_dependency_is_unpaid_at_prepare_and_fails_the_native_full_sha(self):
        path = Path(self.files.groups("FinitePGroups.Parent")[0][0])
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        result = self.prepare_leaf()
        self.assertEqual(self.read(result["source_rebinding"])["native_input_verification"]["status"], "UNPAID")
        with self.assertRaisesRegex(ValueError, "INPUT_CONTENT_CHANGED:"):
            inputs.verify_files(inputs.plan(self.root, **self.selection_arguments(result)))
        self.assertFalse((self.root / ".coord/leaf_artifacts" / self.build_id).exists())

    @unittest.skipUnless(os.name == "nt", "actual Windows handles required")
    def test_unpaid_preparation_cannot_cross_actual_native_guard_with_changed_parent(self):
        result = self.prepare_leaf()
        bound = self.read(result["package"])["inputs"]
        authority = service._authority(self.conn, self.event_ref)
        manifest = self.read(bound["manifest"])
        source = {key: manifest["source"][key] for key in ("path", "bytes", "sha256")}
        job = {**self.job, "source_fingerprint": source["sha256"]}
        path = Path(self.files.groups("FinitePGroups.Parent")[0][0])
        raw, before = path.read_bytes(), path.stat()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        refs = [source, *(bound[key] for key in ("manifest", "basis", "setup")),
                *inputs.publication_references(bound)]
        with patch.object(guards, "_guard_protocol", return_value=(evidence_io, protocol)), \
             patch.object(guards, "_owned_lean_basis_authority", return_value=authority):
            with self.assertRaisesRegex(ValueError, "V3_GUARDED_INPUT_CHANGED"):
                with guards._owned_lean_input_guard(self.root, refs, certification=bound,
                                                    environment={}, job=job):
                    self.fail("unpaid preparation reached an executable native interval")


if __name__ == "__main__":
    unittest.main()
