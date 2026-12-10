"""Finite scope compatibility tests. All evidence and producer stubs are unit fixtures.

No Lean/Lake, child, production DB, lock, auth, or actual acceptance is used.
FPG_ARCH2_COLLECTION_SCOPE_FIXTURE_ROOT must identify an isolated writable directory.
"""
from __future__ import annotations

from contextlib import ExitStack
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import arch2_coverage as coverage
import arch2_collector as collector
import arch2_direct_coverage as direct
import arch2_replay_settlement as settlement
import strict_evidence_io
import basis_generation as generation
import basis_inventory as replay
import test_arch2_direct_coverage as direct_fixture

ROOT_MODULE = "FinitePGroups"
KERNEL = "FinitePGroups.FrontierR4.KernelProjectionRank"
SCALAR = "FinitePGroups.FrontierR4.ScalarRadicalProjection"
UNRELATED = "FinitePGroups.UnitUnrelated"


def reference(path, data=b"explicit synthetic fixture"):
    return {"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def metadata(*, full=False, graph_ref=None):
    # The larger branch has the existing paid cardinalities solely to test wiring.
    # Its names, files, and producer are explicitly synthetic, never V6 evidence.
    extras = ["FinitePGroups.Unit%04d" % i for i in range(650)] if full else [UNRELATED]
    modules = sorted([ROOT_MODULE, KERNEL, SCALAR] + extras)
    imports = {module: [] for module in modules}
    imports[KERNEL] = ["Mathlib.LinearAlgebra.FiniteDimensional.Lemmas"]
    imports[SCALAR] = [KERNEL, "Mathlib.LinearAlgebra.Dual.Lemmas"]
    imports[ROOT_MODULE] = [SCALAR] + (extras[:351] if full else [])
    remaining = extras[351:] if full else extras
    targets = [ROOT_MODULE] + (remaining[:163] if full else remaining)
    if full:
        imports[remaining[0]] = remaining[163:]
    def closure(target):
        found, todo = set(), [target]
        while todo:
            current = todo.pop()
            if current not in found:
                found.add(current)
                todo.extend(x for x in imports[current] if x in imports)
        return sorted(found)
    graph = {
        "covered_modules": modules, "root_modules": closure(ROOT_MODULE),
        "targets": targets, "graph_vector": [{"module": m, "imports": imports[m]} for m in modules],
        "target_closures": [{"target": t, "local_dependency_closure_including_target": closure(t)}
                            for t in targets],
    }
    profile = {"target": "SYNTHETIC_SCOPE_PROFILE_NOT_A_PRODUCER",
               "approved_graph": {"graph_evidence": graph_ref or reference("unit/graph.json")}}
    sources = [{"module": m, **reference(m.replace(".", "/") + ".lean")} for m in modules]
    return coverage._make_scope(profile, sources, graph["root_modules"], targets, graph), graph


def policy(scope, *, selected=True):
    value = {
        "schema": coverage.SELECTED_POLICY_SCHEMA if selected else coverage.POLICY_SCHEMA,
        "policy_id": "SYNTHETIC_SCOPE_POLICY", "target": scope["profile"]["target"],
        "module_scope_sha256": scope["scope_sha256"],
        "generation": {
            "schema": "BASIS_GENERATION_DESCRIPTOR_V2", "producer_kind": "LAKE_GENERATION_RECOVERY",
            "origin_generation_build_id": "SYNTHETIC_NOT_A_BUILD",
            "producer_build_id": "SYNTHETIC_NOT_A_BUILD", "producer_content_key": "a" * 64,
            "producer_result": reference("unit/not-a-producer.json"),
            "producer_event": {"event_id": 1, "payload_sha256": "b" * 64},
            "derived_config_sha256": "c" * 64,
        },
        "collector_approval": reference(coverage.MAIN_PREFIX + "SYNTHETIC_APPROVAL.json"),
        "accepted_axioms": sorted(coverage.STANDARD_AXIOM_NAMES), "kernel_primitives": [],
        "dispositions": [], "ordinary_trust": sorted(coverage.TRUST_ASSUMPTIONS),
        "require_complete_trace": False,
    }
    if selected:
        value["collection_targets"] = [SCALAR]
    return value


class Fixture:
    """Actual temporary reference IO; only the expensive producer/toolchain are stubs."""
    def __init__(self, *, full=False):
        allowed = Path(os.environ["FPG_ARCH2_COLLECTION_SCOPE_FIXTURE_ROOT"]).resolve()
        if not allowed.is_dir():
            raise AssertionError("The isolated fixture parent must already exist")
        self.stack = ExitStack()
        temp = tempfile.TemporaryDirectory(prefix="scope-", dir=allowed)
        self.stack.callback(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.modules = {}
        for original in (strict_evidence_io, coverage, collector, direct, settlement):
            relative = "tools/coordinator/" + Path(original.__file__).name
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Path(original.__file__).read_bytes())
            module_name = "isolated_scope_" + path.stem + "_" + self.root.name.replace("-", "_")
            spec = importlib.util.spec_from_file_location(module_name, path)
            isolated = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(isolated)
            self.modules[path.stem] = isolated
        self.collector = self.modules["arch2_collector"]
        # Bind the actual copied lower module; never forge its source-origin attribute.
        self.collector.strict_evidence_io = self.modules["strict_evidence_io"]
        self.direct = self.modules["arch2_direct_coverage"]
        self.route = self.modules["arch2_replay_settlement"]
        _, graph = metadata(full=full)
        self.graph_ref = self.write(coverage.MAIN_PREFIX + "SYNTHETIC_GRAPH.json", graph)
        self.full, self.graph = metadata(full=full, graph_ref=self.graph_ref)
        self.selected = coverage._selected_collection_scope(self.full, self.graph, [SCALAR])
        self.policy = policy(self.full)
        required = set(generation.IMPLEMENTATIONS) | {
            collector.ADAPTER, collector.PROGRAM, direct.SELF_PATH,
            "tools/coordinator/arch2_coverage.py", "tools/coordinator/generation_recovery.py",
            "tools/coordinator/interrupted_generation_recovery.py",
            "tools/coordinator/lean_resource_lock.py", settlement.MODULE_PATH,
            "tools/coordinator/strict_evidence_io.py",
        }
        implementations = []
        for relative in sorted(required):
            path = self.root / relative
            if not path.exists():
                self.write_bytes(relative, b"nonexecuted implementation marker")
            implementations.append(self.binding(relative))
        api_source = self.write_bytes("unit/pinned-api.txt", b"nonexecuted API fixture")
        api = self.write(coverage.MAIN_PREFIX + "SYNTHETIC_API.json", {
            "schema": "ARCH2_DIRECT_UNION_PINNED_API_REVIEW_V1", "backend": collector.BACKEND,
            "source_refs": [api_source],
            "source_binary_boundary": "PINNED_TOOLCHAIN_TRUST_NOT_SOURCE_BINARY_CERTIFICATE",
        })
        self.tools = {"synthetic_toolchain_never_executed": True}
        approval = {
            "schema": "ARCH2_DIRECT_UNION_COLLECTOR_APPROVAL_V1",
            "decision": "EXACT_COLLECTOR_IMPLEMENTATION_APPROVED",
            "purpose": collector.PURPOSE, "mode": collector.MODE,
            "scope_sha256": self.selected["scope_sha256"], "implementation_refs": implementations,
            "inspection_program": next(r for r in implementations if r["path"] == collector.PROGRAM),
            "toolchain": self.tools, "api_review": api, "external_parts": [], "external_roots": [],
            "data_policy": [], "command_contract": generation.COMMAND_SCHEMA,
            "environment": {"LEAN_NUM_THREADS": "1"}, "tooling_inputs": [],
        }
        self.policy["collector_approval"] = self.write(
            coverage.MAIN_PREFIX + "SYNTHETIC_APPROVAL.json", approval)
        self.policy_ref = self.write(coverage.MAIN_PREFIX + "SYNTHETIC_POLICY.json", self.policy)
        self.write(coverage.INDEX_PATH, {"schema": "ARCH2_MAIN_APPROVAL_INDEX_V1", "policies": [{
            "policy_id": self.policy["policy_id"], "policy": self.policy_ref,
            "collector_approval": self.policy["collector_approval"],
            "executions": [], "dependencies": [], "trace_acceptances": [],
        }]})
        self.write(settlement.ROUTE_INDEX, {
            "schema": "ARCH2_FULL_PURPOSE_ROUTE_INDEX_V1", "target": settlement.TARGET,
            "purpose": settlement.PURPOSE, "policy": self.policy_ref,
        })
        groups = {}
        for module in self.full["module_order"]:
            relative = "unit/parts/" + module + ".olean"
            data = ("synthetic selected artifact " + module).encode("utf-8")
            artifact = reference(relative, data)
            if module in self.selected["module_order"]:
                self.write_bytes(relative, data)
            groups[module] = {
                "status": "OBSERVED_BOUND_OUTPUT_GROUP", "setup": {"isModule": False},
                "outputs": {"olean": {"status": "OBSERVED", "binding": artifact},
                            **{role: {"status": "ABSENT"} for role in
                               ("olean.server", "olean.private", "ir.sig", "ir")}},
            }
        self.producer = {
            "anchor": {"profile": self.full["profile"]},
            "current_inputs": {"sources": copy.deepcopy(self.full["source_vector"]),
                               "source_vector_sha256": self.full["source_vector_sha256"]},
            "last": {"output_observation": {"errors": [], "modules": groups}},
            "derived_config": self.write("unit/derived.json", {"synthetic": True}),
        }
        self.stack.enter_context(mock.patch.object(coverage, "derive_module_scope", return_value=self.full))
        self.stack.enter_context(mock.patch.object(replay, "toolchain_identity", return_value=self.tools))
        self.producer_call = self.stack.enter_context(mock.patch.object(
            generation, "accepted_recovery_producer", return_value=self.producer))
        # Copying the adapter gives it its true isolated __file__; no origin attribute is forged.
        self.stack.enter_context(mock.patch.object(collector, "_load_current",
                                                   side_effect=self.collector._load_current))

    def write_bytes(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return reference(relative, raw)

    def write(self, relative, value):
        return self.write_bytes(relative, (json.dumps(value, sort_keys=True) + "\n").encode("utf-8"))

    def binding(self, relative):
        return reference(relative, (self.root / relative).read_bytes())

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return self.stack.__exit__(*args)


class CollectionScopeTests(unittest.TestCase):
    def test_v1_scope_is_unchanged_and_reads_no_selector_graph(self):
        full, _ = metadata()
        before = copy.deepcopy(full)
        with mock.patch.object(coverage, "_bound_json", side_effect=AssertionError("unexpected graph read")):
            actual = coverage._collection_scope(Path("unused"), policy(full, selected=False), full)
        self.assertIs(actual, full)
        self.assertEqual(actual, before)
        self.assertNotIn("producer_scope_sha256", actual)

    def test_scalar_closure_contains_kernel_without_unrelated_modules(self):
        full, graph = metadata()
        before = copy.deepcopy((full, graph))
        selected = coverage._selected_collection_scope(full, graph, [SCALAR])
        self.assertNotIn(SCALAR, full["ordered_targets"])
        self.assertEqual(selected["module_order"], [KERNEL, SCALAR])
        self.assertEqual(selected["ordered_targets"], [SCALAR])
        self.assertEqual(selected["root_modules"], [KERNEL, SCALAR])
        self.assertEqual(selected["unreached_modules"], [])
        self.assertEqual(selected["source_vector"], [r for r in full["source_vector"]
                                                     if r["module"] in {KERNEL, SCALAR}])
        expected_graph = [r for r in graph["graph_vector"] if r["module"] in {KERNEL, SCALAR}]
        self.assertEqual(selected["import_graph_sha256"], coverage.canonical_hash(expected_graph))
        self.assertEqual(selected["producer_scope_sha256"], full["scope_sha256"])
        self.assertNotEqual(selected["scope_sha256"], full["scope_sha256"])
        self.assertEqual((full, graph), before)
        self.assertFalse(selected["runtime_qualified"])
        self.assertFalse(selected["baseline_qualified"])

    def test_empty_unknown_duplicate_and_nonlist_targets_are_rejected(self):
        full, _ = metadata()
        for targets in ([], ["Unknown.Module"], [SCALAR, SCALAR], SCALAR, None, [True]):
            with self.subTest(targets=targets):
                value = policy(full)
                value["collection_targets"] = targets
                with self.assertRaisesRegex(coverage.CoverageError, "COLLECTION_TARGETS"):
                    coverage._policy_shape(value, full)

    def test_callers_cannot_supply_scope_rows_or_hide_v2_in_v1(self):
        full, _ = metadata()
        for extra in ("source_vector", "local_modules", "graph_vector", "prequalified"):
            value = policy(full)
            value[extra] = []
            with self.subTest(extra=extra), self.assertRaisesRegex(coverage.CoverageError, "POLICY_FIELDS"):
                coverage._policy_shape(value, full)
        value = policy(full)
        value["schema"] = coverage.POLICY_SCHEMA
        with self.assertRaisesRegex(coverage.CoverageError, "POLICY_FIELDS"):
            coverage._policy_shape(value, full)
        value = policy(full)
        del value["collection_targets"]
        with self.assertRaisesRegex(coverage.CoverageError, "POLICY_FIELDS"):
            coverage._policy_shape(value, full)

    def test_omitted_import_changed_graph_and_source_binding_are_rejected(self):
        full, graph = metadata()
        changed = copy.deepcopy(graph)
        next(r for r in changed["graph_vector"] if r["module"] == SCALAR)["imports"].remove(KERNEL)
        with self.assertRaises(coverage.CoverageError):
            coverage._selected_collection_scope(full, changed, [SCALAR])
        changed = copy.deepcopy(graph)
        next(r for r in changed["graph_vector"] if r["module"] == KERNEL)["imports"].append("Mathlib.Forged")
        with self.assertRaisesRegex(coverage.CoverageError, "COLLECTION_PARENT_GRAPH"):
            coverage._selected_collection_scope(full, changed, [SCALAR])
        changed_full = copy.deepcopy(full)
        changed_full["source_vector"][0]["sha256"] = "f" * 64
        with self.assertRaisesRegex(coverage.CoverageError, "COLLECTION_PARENT_GRAPH"):
            coverage._selected_collection_scope(changed_full, graph, [SCALAR])

    def test_public_derivation_reloads_bound_graph_bytes(self):
        with Fixture() as f:
            self.assertEqual(coverage.derive_collection_scope(f.root, f.policy), f.selected)
            path = f.root / f.graph_ref["path"]
            path.write_bytes(path.read_bytes() + b" ")
            with self.assertRaises(coverage.CoverageError):
                coverage.derive_collection_scope(f.root, f.policy)

    def test_policy_scope_binding_still_names_complete_producer(self):
        full, graph = metadata()
        selected = coverage._selected_collection_scope(full, graph, [SCALAR])
        value = policy(full)
        value["module_scope_sha256"] = selected["scope_sha256"]
        with self.assertRaisesRegex(coverage.CoverageError, "POLICY_CURRENT_SCOPE"):
            coverage._policy_shape(value, full)

    def test_parts_require_complete_producer_then_select_exact_sources(self):
        with Fixture() as f:
            plans, registry, external = f.collector._module_parts(
                f.root, f.producer, f.selected, [], [], producer_scope=f.full)
            self.assertEqual([p["module"] for p in plans], [collector.module_name(KERNEL),
                                                            collector.module_name(SCALAR)])
            self.assertEqual(len(registry), 2)
            self.assertEqual(external, [])
            bad = copy.deepcopy(f.producer)
            del bad["last"]["output_observation"]["modules"][UNRELATED]
            with self.assertRaisesRegex(f.collector.CollectorError, "ALL_PRODUCER_MODULE_OUTPUTS"):
                f.collector._module_parts(f.root, bad, f.selected, [], [], producer_scope=f.full)
            bad_scope = copy.deepcopy(f.selected)
            bad_scope["source_vector"][0]["sha256"] = "f" * 64
            with self.assertRaisesRegex(f.collector.CollectorError, "SELECTED_PRODUCER_SOURCE_VECTOR"):
                f.collector._module_parts(f.root, f.producer, bad_scope, [], [], producer_scope=f.full)

    def test_collector_direct_and_broker_share_selected_scope(self):
        with Fixture(full=True) as f:
            context = f.collector._load_current(f.root, f.policy_ref)
            self.assertEqual(context["scope"], f.selected)
            self.assertEqual(context["producer"]["current_inputs"]["sources"], f.full["source_vector"])
            request = f.collector._request(context, {"explicit_unit_subject": True})
            self.assertEqual(request["ordered_targets"], [collector.module_name(SCALAR)])
            self.assertEqual(request["local_modules"], [collector.module_name(KERNEL),
                                                         collector.module_name(SCALAR)])
            checked = f.direct._current(f.root, f.policy_ref)
            self.assertEqual(checked["scope"], context["scope"])
            self.assertEqual(checked["static"]["scope_sha256"], context["static"]["scope_sha256"])
            broker = f.route.load_broker_context(f.root, f.route.TARGET)
            self.assertEqual(broker["contract"]["modules"], [SCALAR])
            self.assertEqual(broker["snapshot"]["modules"], [SCALAR])
            self.assertEqual(f.policy["module_scope_sha256"], f.full["scope_sha256"])
            self.assertGreaterEqual(f.producer_call.call_count, 3)

    def test_unselected_producer_source_change_is_not_ignored(self):
        with Fixture(full=True) as f:
            changed = f.producer["current_inputs"]["sources"][-1]
            self.assertNotIn(changed["module"], f.selected["module_order"])
            changed["sha256"] = "f" * 64
            with self.assertRaisesRegex(f.collector.CollectorError, "CURRENT_PRODUCER_SCOPE"):
                f.collector._load_current(f.root, f.policy_ref)

    def test_direct_rejects_missing_extra_target_or_wrong_scope_sha(self):
        with Fixture(full=True) as f:
            actual = collector.collector_input_snapshot(f.root, f.policy_ref)
            for targets in ([], [SCALAR, KERNEL], [ROOT_MODULE]):
                bad = copy.deepcopy(actual)
                bad["modules"] = targets
                with self.subTest(targets=targets), mock.patch.object(
                        collector, "collector_input_snapshot", return_value=bad):
                    with self.assertRaisesRegex(f.direct.DirectCoverageError, "REAL_DIRECT_SNAPSHOT"):
                        f.direct._current(f.root, f.policy_ref)
            bad = copy.deepcopy(actual)
            bad["static_inputs"]["scope_sha256"] = f.full["scope_sha256"]
            bad["snapshot_sha256"] = collector.sha(bad["static_inputs"])
            with mock.patch.object(collector, "collector_input_snapshot", return_value=bad):
                with self.assertRaisesRegex(f.direct.DirectCoverageError, "CURRENT_STATIC_SCOPE"):
                    f.direct._current(f.root, f.policy_ref)

    def test_legacy_coverage_cannot_ignore_selected_policy(self):
        with Fixture() as f:
            with self.assertRaisesRegex(coverage.CoverageError, "LEGACY_FULL_POLICY_REQUIRED"):
                coverage._current_context(f.root, f.policy_ref)
            f.producer_call.assert_not_called()

    def test_each_actual_dependency_edge_keeps_causal_debt(self):
        value = direct_fixture.fixture()
        scope, _, inventory, value_policy, ids = value
        mapping = direct_fixture.mapped(value)
        for group in ("type", "body", "structure"):
            changed = copy.deepcopy(inventory)
            changed["edges"][ids[0]] = {"type": [], "body": [], "structure": []}
            changed["edges"][ids[0]][group] = [ids[4]]
            result = direct._reduce(scope, value_policy, changed, mapping, set(ids[:4]), False)
            with self.subTest(group=group):
                self.assertNotIn(ids[0], result["contract_eligible_roots"])
                self.assertIn("CURRENT_SOURCE_ARTIFACT_LINEAGE:" + ids[4],
                              direct_fixture.reachable_reasons(result, ids[0]))
        unrelated = copy.deepcopy(inventory)
        unrelated["edges"][ids[0]]["body"] = []
        result = direct._reduce(scope, value_policy, unrelated, mapping, set(ids[:4]), False)
        self.assertIn(ids[0], result["contract_eligible_roots"])
        self.assertTrue(any(r["id"] == ids[4] for r in result["dependency_frontier"]))


if __name__ == "__main__":
    unittest.main()
