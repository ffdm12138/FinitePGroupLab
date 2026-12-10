"""Twenty-four synthetic checks for explicit V3 complete-local scope.

No Lean/native process, production DB, certificate or mathematical qualification.
Named-source parsing uses real temporary files. Native producer/parent readers
are explicit unit seams only when exercising the unchanged current-local join.
"""
from __future__ import annotations
import copy
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_support import install_test_guard
install_test_guard()
import basis_inventory as inv
import basis_generation as generation
import basis_replay as replay
import asset_math_io as current
import asset_semantics_v2 as semantics

V1 = inv.CURRENT_LEAF_DESCRIPTOR_SCHEMA
V2 = inv.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMA
V3 = inv.CURRENT_LEAF_V3_DESCRIPTOR_SCHEMA
LIMIT = 4 * 1024 * 1024
LIMITS = dict(max_declarations=64, max_expression_nodes=2000000,
    max_type_nodes=100000, max_type_depth=256, max_record_bytes=1048576,
    max_batch_bytes=8388608, max_dependencies=20000, pp_steps=200000,
    recursion_depth=1024)


class CurrentLocalV3Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="current-local-v3-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def write(self, module, raw=b"import Lean\n"):
        path = self.root / (module.replace(".", "/") + ".lean")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def chain(self, count, prefix="FinitePGroups.Scope"):
        modules = [prefix + ".M" + str(i) for i in range(count)]
        for i, module in enumerate(modules):
            raw = (("import " + modules[i + 1] + "\n") if i + 1 < count
                   else "import Lean\n").encode()
            self.write(module, raw)
        return modules

    @staticmethod
    def ref(path, sha="a"):
        return {"path": path, "bytes": 1, "sha256": sha * 64}

    def contract(self, roots, schema=V3, *, published=False):
        declarations = [roots[0] + ".value"]
        origins = {declarations[0]: roots[0]}
        producers = {}
        for i, module in enumerate(roots):
            bid = "B-fixture-" + str(i)
            producers[module] = {"build_id": bid}
            if published:
                producers[module]["producer_snapshot"] = self.ref(
                    "work/session/synthetic/producer-" + str(i) + ".json")
            else:
                producers[module]["output"] = self.ref(
                    ".coord/build_exit/" + bid + ".module.outputs.json")
        descriptor = {"schema": schema,
            "historical_anchor": self.ref(inv.CURRENT_LEAF_HISTORICAL_MAIN + "fixture.json"),
            "producer_modules": producers, "declaration_origins": origins,
            "query_sha256": inv.canonical_hash({
                "modules": roots, "declarations": declarations, "declaration_origins": origins})}
        return {"asset_id": "SYNTHETIC-V3", "assurance_profile": "CURRENT_MATH_ASSET_V2",
            "modules": roots, "declarations": declarations, "critical_declarations": [],
            "artifact_generation": descriptor,
            "bounded_inspection": {"schema": inv.BOUNDED_POLICY_SCHEMA, "limits": dict(LIMITS)}}

    def inventory(self, contract):
        return inv.current_leaf_source_inventory(self.root, contract)

    @staticmethod
    def comment(size):
        assert size >= 3
        return b"--" + b"x" * (size - 3) + b"\n"

    def test_01_v1_v2_still_accept_exactly_64_modules(self):
        modules = self.chain(64)
        for schema in (V1, V2):
            with self.subTest(schema=schema):
                value = self.inventory(self.contract(modules[:1], schema))
                self.assertEqual(set(value["modules"]), set(modules))
        self.assertEqual(inv.CURRENT_LEAF_MAX_LOCAL_MODULES, 64)

    def test_02_v1_v2_still_reject_65_modules(self):
        modules = self.chain(65)
        for schema in (V1, V2):
            with self.subTest(schema=schema), self.assertRaisesRegex(
                    inv.BasisError, "LOCAL_IMPORT_SCOPE_LIMIT"):
                self.inventory(self.contract(modules[:1], schema))

    def test_03_v3_complete_96_and_246_scopes_use_real_dynamic_imports(self):
        for count in (96, 246):
            with self.subTest(count=count):
                modules = self.chain(count, "FinitePGroups.N" + str(count))
                value = self.inventory(self.contract([modules[0], modules[-1]]))
                self.assertEqual(set(value["modules"]), set(modules))
                self.assertEqual(len(value["modules"]), count)

    def test_04_v3_accepts_256_and_refuses_257_without_truncation(self):
        for count in (256, 257):
            modules = self.chain(count, "FinitePGroups.N" + str(count))
            with self.subTest(count=count):
                if count == 256:
                    self.assertEqual(len(self.inventory(self.contract(modules[:1]))["modules"]), 256)
                else:
                    with self.assertRaisesRegex(inv.BasisError, "LOCAL_IMPORT_SCOPE_LIMIT"):
                        self.inventory(self.contract(modules[:1]))

    def test_05_exact_four_mib_raw_source_is_allowed(self):
        module = "FinitePGroups.ExactBytes"
        self.write(module, self.comment(LIMIT))
        value = self.inventory(self.contract([module]))
        self.assertEqual(set(value["modules"]), {module})

    def test_06_oversized_named_source_fails_before_the_parser_reads_it(self):
        module = "FinitePGroups.OverBytes"
        self.write(module, self.comment(LIMIT + 1))
        with patch.object(inv, "_named_module_record", side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(inv.BasisError, "LOCAL_SOURCE_BYTES_LIMIT"):
                self.inventory(self.contract([module]))

    def test_07_cumulative_raw_budget_is_checked_and_duplicate_imports_count_once(self):
        child, parent = "FinitePGroups.ByteChild", "FinitePGroups.ByteParent"
        header = ("import " + parent + "\nimport " + parent + "\n").encode()
        self.write(child, header)
        path = self.write(parent, self.comment(LIMIT - len(header)))
        contract = self.contract([child, parent])
        self.assertEqual(set(self.inventory(contract)["modules"]), {child, parent})
        path.write_bytes(self.comment(LIMIT - len(header) + 1))
        with self.assertRaisesRegex(inv.BasisError, "LOCAL_SOURCE_BYTES_LIMIT"):
            self.inventory(contract)

    def test_08_utf8_bom_and_crlf_are_counted_as_raw_bytes(self):
        module = "FinitePGroups.RawBytes"
        payloads = (
            b"--" + "\u03c0".encode("utf-8") * (LIMIT // 2) + b"\n",
            b"\xef\xbb\xbf" + self.comment(LIMIT - 2),
            b"--x\r\n" * (LIMIT // 5 + 1),
        )
        for raw in payloads:
            with self.subTest(size=len(raw)):
                self.assertGreater(len(raw), LIMIT)
                self.write(module, raw)
                with self.assertRaisesRegex(inv.BasisError, "LOCAL_SOURCE_BYTES_LIMIT"):
                    self.inventory(self.contract([module]))

    def test_09_post_stat_actual_read_count_also_enforces_the_budget(self):
        module = "FinitePGroups.ChangedAfterStat"
        path = self.write(module)
        reader = inv._named_module_record
        def changed(root, relative):
            path.write_bytes(self.comment(LIMIT + 1))
            return reader(root, relative)
        with patch.object(inv, "_named_module_record", side_effect=changed):
            with self.assertRaisesRegex(inv.BasisError, "LOCAL_SOURCE_BYTES_LIMIT"):
                self.inventory(self.contract([module]))

    def test_10_original_lexical_and_lab_import_refusals_remain(self):
        module = "FinitePGroups.TrustBoundary"
        for raw, expected in (
            (b"theorem bad : True := by sorry\n", "LOCAL_LEXICAL_TRUST_FLAGS"),
            (b"axiom bad : True\n", "LOCAL_LEXICAL_TRUST_FLAGS"),
            (b"theorem bad : True := by native_decide\n", "LOCAL_LEXICAL_TRUST_FLAGS"),
            (b"import work.Private\n", "LAB_IMPORT_IN_PRODUCTION"),
            (b"import Research.Private\n", "LAB_IMPORT_IN_PRODUCTION"),
        ):
            with self.subTest(source=raw):
                self.write(module, raw)
                with self.assertRaisesRegex(inv.BasisError, expected):
                    self.inventory(self.contract([module]))

    def test_11_missing_ancestors_refuse_and_unrelated_files_are_not_enumerated(self):
        module = "FinitePGroups.Named"
        self.write(module)
        self.write("FinitePGroups.Unselected", b"import work.Invalid\n")
        self.assertEqual(set(self.inventory(self.contract([module]))["modules"]), {module})
        self.write(module, b"import FinitePGroups.Missing\n")
        with self.assertRaisesRegex(inv.BasisError, "MISSING_OR_OUTSIDE_FILE"):
            self.inventory(self.contract([module]))

    def test_12_schema_and_caller_budget_or_paid_fields_are_strict(self):
        module = "FinitePGroups.Strict"
        base = self.contract([module])
        for key, value in (("max_modules", 999), ("max_source_bytes", 999999999),
                           ("mathematical_acceptance", True)):
            changed = copy.deepcopy(base)
            changed["artifact_generation"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(inv.BasisError, "DESCRIPTOR_FIELDS"):
                inv.current_leaf_descriptor(changed)
        changed = copy.deepcopy(base)
        changed["artifact_generation"]["schema"] = "CURRENT_LOCAL_MODULE_PRODUCER_SET_V4"
        with self.assertRaisesRegex(inv.BasisError, "EXPLICIT_DESCRIPTOR_REQUIRED"):
            inv.current_leaf_descriptor(changed)

    def test_13_published_producer_types_are_versioned_and_exact(self):
        module = "FinitePGroups.Published"
        for schema in (V1, V2, V3):
            contract = self.contract([module], schema, published=True)
            with self.subTest(schema=schema):
                if schema == V1:
                    with self.assertRaisesRegex(inv.BasisError, "MODULE_PRODUCER_REFERENCE"):
                        inv.current_leaf_descriptor(contract)
                else:
                    self.assertEqual(inv.current_leaf_descriptor(contract),
                                     contract["artifact_generation"])
                    contract["artifact_generation"]["producer_modules"][module]["paid"] = True
                    with self.assertRaisesRegex(inv.BasisError, "PUBLISHED_MODULE_PRODUCER_REFERENCE"):
                        inv.current_leaf_descriptor(contract)

    def test_14_original_output_query_root_and_reference_bindings_remain_required(self):
        module = "FinitePGroups.Output"
        base = self.contract([module])
        self.assertEqual(inv.current_leaf_descriptor(base), base["artifact_generation"])
        changes = (
            lambda d: d["producer_modules"][module]["output"].update(
                path=".coord/build_exit/B-other.module.outputs.json"),
            lambda d: d.update(query_sha256="0" * 64),
            lambda d: d.update(producer_modules={}),
            lambda d: d["producer_modules"][module]["output"].update(bytes=True),
        )
        for mutate in changes:
            contract = copy.deepcopy(base)
            mutate(contract["artifact_generation"])
            with self.subTest(mutate=mutate), self.assertRaises(inv.BasisError):
                inv.current_leaf_descriptor(contract)

    def test_15_declared_producer_or_origin_outside_real_closure_is_rejected(self):
        module, other = "FinitePGroups.InScope", "FinitePGroups.OutOfScope"
        self.write(module)
        contract = self.contract([module])
        contract["artifact_generation"]["producer_modules"][other] = copy.deepcopy(
            contract["artifact_generation"]["producer_modules"][module])
        with self.assertRaisesRegex(inv.BasisError, "PRODUCER_OR_DECLARATION_OUTSIDE_LOCAL_SCOPE"):
            self.inventory(contract)

    def test_16_generation_dispatch_uses_current_local_for_all_three_versions(self):
        module = "FinitePGroups.Dispatch"
        marker = {"modules": {"synthetic": {}}}
        for schema in (V1, V2, V3):
            contract = self.contract([module], schema)
            with self.subTest(schema=schema), \
                 patch.object(generation, "current_leaf_source_inventory", return_value=marker) as local, \
                 patch.object(generation, "accepted_recovery_producer",
                              side_effect=AssertionError("no 653 recovery")):
                self.assertIs(generation.current_generation_inventory(self.root, contract), marker)
                local.assert_called_once_with(self.root, contract)

    def test_17_historical_generation_replay_remains_forbidden_for_v3(self):
        module = "FinitePGroups.ReplayBoundary"
        for schema in (V1, V2, V3):
            contract = self.contract([module], schema)
            context = {"asset_id": contract["asset_id"], "contract": contract,
                       "snapshot": {"local_module_closure": [module]}}
            with self.subTest(schema=schema), patch.object(replay, "load_asset", return_value=context), \
                 patch.object(generation, "accepted_producer",
                              side_effect=AssertionError("must not reach historical producer")):
                with self.assertRaisesRegex(inv.BasisError,
                        "CURRENT_LEAF_REQUIRES_EXPLICIT_BOUNDED_LINEAGE"):
                    replay.generation_inputs(self.root, context)

    def current_fixture(self, count=2):
        modules = self.chain(count, "FinitePGroups.Join")
        contract = self.contract(modules[:1])
        roots = {}
        for name in current.ROOT_INPUTS:
            path = self.root / name
            path.write_bytes(b"synthetic configuration\n")
            roots[name] = current.math_records.stream_ref(self.root, path)
        toolchain = {"pinned": "synthetic", "tools": {"lean": {"path": "synthetic-lean", "sha256": "e"*64}}}
        history = {"inputs": {"files": list(roots.values()), "toolchain": copy.deepcopy(toolchain)}}
        source = current.math_records.stream_ref(
            self.root, self.root / (modules[0].replace(".", "/") + ".lean"))
        producer = {"before": {"source": source, "configs": roots, "toolchain": toolchain},
            "artifacts": [], "summary": {"synthetic": True}, "controller_inputs_current": True}
        return modules, contract, history, producer

    def test_18_current_local_still_calls_real_producer_and_parent_authority_boundaries(self):
        modules, contract, history, producer = self.current_fixture()
        with patch.object(current, "historical_parents",
                          side_effect=ValueError("SYNTHETIC_OLD_PARENT_REJECT")):
            with self.assertRaisesRegex(ValueError, "SYNTHETIC_OLD_PARENT_REJECT"):
                current.current_local(self.root, contract, history)
        with patch.object(current, "historical_parents", return_value=({}, [])), \
             patch.object(current, "module_producer",
                          side_effect=ValueError("SYNTHETIC_NATIVE_PRODUCER_REJECT")):
            with self.assertRaisesRegex(ValueError, "SYNTHETIC_NATIVE_PRODUCER_REJECT"):
                current.current_local(self.root, contract, history)

    def test_19_current_local_keeps_source_config_and_toolchain_equality_checks(self):
        modules, contract, history, producer = self.current_fixture()
        changes = (
            ("NEW_SOURCE_RECORD_MISMATCH",
             lambda p: p["before"]["source"].update(sha256="f"*64)),
            ("NEW_PRODUCER_ROOT_INPUT_MISMATCH",
             lambda p: p["before"]["configs"]["lakefile.toml"].update(sha256="f"*64)),
            ("NEW_PRODUCER_TOOLCHAIN_PIN_MISMATCH",
             lambda p: p["before"]["toolchain"].update(pinned="changed")),
        )
        for message, mutate in changes:
            bad = copy.deepcopy(producer)
            mutate(bad)
            with self.subTest(message=message), \
                 patch.object(current, "historical_parents", return_value=({}, [])), \
                 patch.object(current, "module_producer", return_value=bad):
                with self.assertRaisesRegex(ValueError, message):
                    current.current_local(self.root, contract, history)

    def test_20_current_local_receives_every_dynamic_ancestor_without_parent_clipping(self):
        modules, contract, history, producer = self.current_fixture(96)
        with patch.object(current, "historical_parents", return_value=({}, [])) as parent, \
             patch.object(current, "module_producer", return_value=producer):
            value = current.current_local(self.root, contract, history)
        self.assertEqual(value["scope"], sorted(modules))
        self.assertEqual(set(parent.call_args.args[2]), set(modules))
        self.assertEqual(parent.call_args.args[3], sorted(modules[1:]))

    def test_21_v3_helper_retains_exact_single_fqn_and_published_subject_obligations(self):
        module = "FinitePGroups.Helper"
        contract = self.contract([module], published=True)
        name = contract["declarations"][0]
        statement = self.ref("work/session/synthetic/statement.md")
        subject = {"schema": "LEAN_CERTIFICATION_SUBJECT_V1", "asset_id": contract["asset_id"],
                   "fqns": [name], "source_grade": "TECHNICAL_HELPER", "frozen_statement": statement}
        contract.update(certification_subject=subject, asset_declarations=[name],
                        source_files=[statement["path"]])
        self.assertEqual(semantics._helper_subject(contract), subject)
        bad = copy.deepcopy(contract)
        bad["certification_subject"]["fqns"].append(name + "_other")
        with self.assertRaisesRegex(ValueError, "HELPER_SINGLE_FQN"):
            semantics._helper_subject(bad)
        bad = copy.deepcopy(contract)
        bad["artifact_generation"]["producer_modules"][module] = self.contract([module])[
            "artifact_generation"]["producer_modules"][module]
        with self.assertRaisesRegex(ValueError, "HELPER_MAIN_PUBLISHED_LEAF_REQUIRED"):
            semantics._helper_subject(bad)

    def test_22_observer_limits_are_still_exact_and_not_scaled_with_v3(self):
        module = "FinitePGroups.ObserverLimits"
        contract = self.contract([module])
        self.assertEqual(inv.bounded_policy(contract)["limits"], LIMITS)
        bad = copy.deepcopy(contract)
        bad["bounded_inspection"]["limits"]["max_expression_nodes"] = True
        with self.assertRaises(ValueError):
            inv.bounded_policy(bad)
        del contract["bounded_inspection"]
        self.write(module)
        with self.assertRaisesRegex(inv.BasisError, "BOUNDED_POLICY_SCHEMA"):
            self.inventory(contract)

    def test_23_current_reader_aliases_still_use_the_shared_descriptor_owner(self):
        self.assertIs(current.selected, inv.current_leaf_selected)
        self.assertIs(current.descriptor, inv.current_leaf_descriptor)
        self.assertIs(current.source_inventory, inv.current_leaf_source_inventory)
        self.assertIs(generation.CURRENT_LEAF_DESCRIPTOR_SCHEMAS, inv.CURRENT_LEAF_DESCRIPTOR_SCHEMAS)
        self.assertEqual(inv.CURRENT_LEAF_V3_MAX_LOCAL_MODULES, 256)
        self.assertEqual(inv.CURRENT_LEAF_V3_MAX_SOURCE_BYTES, LIMIT)

    def test_24_v3_inventory_and_current_join_grant_no_mathematical_credit(self):
        modules, contract, history, producer = self.current_fixture()
        value = self.inventory(contract)
        self.assertEqual(set(value), {"modules"})
        with patch.object(current, "historical_parents", return_value=({}, [])), \
             patch.object(current, "module_producer", return_value=producer):
            joined = current.current_local(self.root, contract, history)
        for name in ("mathematical_acceptance", "semantics_certified", "baseline_qualified",
                     "p02_full_domain_certified", "IN_CORE"):
            self.assertNotIn(name, joined)


if __name__ == "__main__":
    unittest.main()
