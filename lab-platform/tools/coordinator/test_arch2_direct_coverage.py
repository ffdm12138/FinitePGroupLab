"""Direct-row reducers and a private-filesystem refusal; no Main/native credit.

Fixtures are explicitly synthetic. The acceptance-index refusal uses only its
own temporary root. No test launches a compiler or mutates production state.
"""
from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest

import arch2_direct_coverage as direct

ROOT = Path("C:/synthetic-direct-coverage")
CODEC = "PINNED_EXPR_REPR_NOT_SOURCE_RECONSTRUCTION"


def name(text):
    return [["str", part] for part in text.split(".")]


def ref(path, tag="a"):
    return {"path": path, "bytes": 37, "sha256": tag * 64}


def expression(text):
    return {"text": text, "expr": "SYNTHETIC_EXPR:" + text, "codec": CODEC}


def declaration(n, module, index, *, kind="definition", proof=False, returns_prop=False, data=False):
    return {"record": "DECLARATION", "name": n, "display": "synthetic display is not identity",
            "origin": {"index": index, "module": name(module)}, "kind": kind,
            "level_parameters": [], "type": expression("synthetic type"),
            "body": expression("synthetic original body") if kind in direct.BODY_KINDS else None,
            "safety": {"is_unsafe": False, "is_partial": False,
                       "definition_safety": "safe" if kind == "definition" else None},
            "structure": {"tag": kind, "all": [n]} if kind in direct.BODY_KINDS else {"tag": kind},
            "checks": {"stage": "AFTER_EMPTY_KERNEL_REPLAY_CHECK_ORIGINAL_EXPRESSIONS",
                       "type_checked": True, "body_checked": True if kind in direct.BODY_KINDS else None,
                       "type_is_proof": proof, "type_returns_prop": returns_prop,
                       "type_is_data": data,
                       "data_policy": "EXPLICIT_NAME_AND_KERNEL_STRING_TYPE" if data else None,
                       "errors": []}}


def fixture(*, unimported=False):
    """Small schema-shaped objects, not fabricated process or Main success evidence."""
    local_modules = ["FinitePGroups.Proofs", "FinitePGroups.Empty"]
    if unimported:
        local_modules.append("FinitePGroups.NotImported")
    sources = [{"module": m, **ref(m.replace(".", "/") + ".lean", "b")} for m in local_modules]
    scope = {"module_order": local_modules, "source_vector": sources,
             "ordered_targets": local_modules[:2], "root_modules": local_modules[:1]}
    imported = ["FinitePGroups.Proofs", "FinitePGroups.Empty", "External.Module"]
    names = [name("FinitePGroups.Proofs.p"),
             [["str", "FinitePGroups"], ["str", "Proofs"], ["str", "辅助.名"], ["num", 2**63 + 17]],
             name("FinitePGroups.Proofs.statement"), name("FinitePGroups.Proofs.data"),
             name("External.Module.support")]
    rows = [declaration(names[0], imported[0], 0, kind="theorem", proof=True),
            declaration(names[1], imported[0], 0),
            declaration(names[2], imported[0], 0, returns_prop=True),
            declaration(names[3], imported[0], 0, data=True),
            declaration(names[4], imported[2], 2)]
    ids = [direct._name_id(n) for n in names]
    declarations = dict(zip(ids, rows))
    edges = {key: {"type": [], "body": [], "structure": []} for key in ids}
    edges[ids[0]]["body"] = [ids[4]]
    headers, plans, observations = [], [], []
    for index, module in enumerate(imported):
        ns = [r["name"] for r in rows if r["origin"]["module"] == name(module)]
        headers.append({"record": "HEADER_MODULE", "index": index, "name": name(module),
            "import": {"name": name(module), "import_all": True, "exported": False, "meta": False},
            "has_data": True, "ir_phases": "synthetic", "is_module": False,
            "imports": [], "data_names": ns, "extra_names": []})
        for group, suffix in (("olean_parts", ".olean"), ("ir_parts", ".ir")):
            reference = ref("parts/" + module + suffix, "c" if module.startswith("External") else "d")
            plans.append({"module": name(module), "group": group, "index": 0,
                          "reference": reference, "local": not module.startswith("External")})
            absolute = str(ROOT / reference["path"])
            observations.append({"actual": {"record": "REGION", "index": len(observations),
                "path": absolute, "mapped_bytes": 37, "is_memory_mapped": True,
                "basis": "COMPACTED_REGION_RETURNED_BY_ACTUAL_READ"},
                "expected_binding": {"module": name(module), "group": group, "index": 0, "path": absolute}})
    local_rows = []
    for module in local_modules:
        ns = [r["name"] for r in rows if r["origin"]["module"] == name(module)]
        status = "NOT_IMPORTED_UNPAID" if module.endswith("NotImported") else (
            "IMPORTED_NONEMPTY" if ns else "IMPORTED_ZERO")
        local_rows.append({"record": "LOCAL_MODULE", "name": name(module),
                           "names": ns, "count": len(ns), "observation": status})
    ext = {"receipt": ref("external/finite-input.json", "e"), "module": "External.Module",
           "source_refs": [ref("external/source.lean", "f")],
           "causal_evidence": ref("external/causal.json", "e"), "causal_evidence_validated": False}
    static = {"parts": plans, "external_receipts": [ext]}
    inventory = {"schema": "ARCH2_DIRECT_DECODED_INVENTORY_V1", "subject_sha256": "0" * 64,
                 "all_names": dict(zip(ids, names)), "local_ids": sorted(ids[:4]),
                 "declarations": declarations, "edges": edges,
                 "recursive_axioms": {key: [] for key in ids}, "modules": local_rows,
                 "header_modules": headers, "selection": {"observations": observations},
                 "unimported_local_modules": [name(local_modules[-1])] if unimported else [],
                 "full_local_population_observed": not unimported}
    policy = {"accepted_axioms": ["Classical.choice", "Quot.sound", "propext"],
              "kernel_primitives": [], "dispositions": [], "require_complete_trace": False}
    return scope, static, inventory, policy, ids


def mapped(value):
    scope, static, inventory, _, _ = value
    return direct._project_inventory(ROOT, scope, static, inventory)


def reachable_reasons(result, root_id):
    """Expand the documented DAG debt rule, not the implementation's witness shortcut."""
    graph = result["obligation_graph"]
    start = graph["node_component"][root_id]
    visited, todo, reasons = set(), [start], set()
    while todo:
        number = todo.pop()
        if number in visited:
            continue
        visited.add(number)
        row = graph["components"][number]
        for item in row["own_reasons"]:
            reasons.update(item["reasons"])
        todo.extend(row["dependencies"])
    return reasons


class DirectCoveragePureTests(unittest.TestCase):
    def test_lossless_population_selection_and_unimported_zero_distinction(self):
        value = fixture(unimported=True)
        before = copy.deepcopy(value[2])
        mapping = mapped(value)
        self.assertEqual(value[2], before)
        self.assertEqual(set(mapping["nodes"]), set(value[2]["all_names"]))
        self.assertEqual(mapping["nodes"][value[4][1]]["declaration_sha256"],
                         direct._sha(before["declarations"][value[4][1]]))
        self.assertEqual(mapping["observed_zero_modules"], [name("FinitePGroups.Empty")])
        self.assertEqual(mapping["unimported_modules"], [name("FinitePGroups.NotImported")])
        self.assertFalse(mapping["all_local_module_population_observed"])
        mid = direct._name_id(name("FinitePGroups.Proofs"))
        self.assertEqual({x["group"] for x in mapping["modules"][mid]["actual_parts"]},
                         {"olean_parts", "ir_parts"})
        self.assertFalse(mapping["constructor_self_edges_synthesized"])
        self.assertEqual(before["all_names"][value[4][1]][-1][1], 2**63 + 17)

    def test_proof_prop_data_partition_and_original_policy_body_hash(self):
        value = fixture()
        scope, _, inventory, policy, ids = value
        mapping = mapped(value)
        source = {k: scope["source_vector"][0][k] for k in ("path", "bytes", "sha256")}
        for identifier, role in ((ids[2], "STATEMENT_ONLY"), (ids[3], "DATA_ONLY")):
            policy["dispositions"].append({"id": identifier, "role": role, "source": source,
                "body_sha256": direct._sha({k: inventory["declarations"][identifier]["body"][k]
                                           for k in ("text", "expr")})})
        result = direct._classify(policy, inventory, mapping)
        roles = {r["id"]: r["role"] for r in result["partition"]}
        self.assertEqual(roles[ids[0]], "PROOF_CANDIDATE")
        self.assertEqual(roles[ids[2]], "STATEMENT_ONLY")
        self.assertEqual(roles[ids[3]], "DATA_ONLY")
        self.assertEqual(result["proof_roots"], [ids[0]])
        bad = copy.deepcopy(inventory)
        bad["declarations"][ids[3]]["checks"]["type_is_data"] = False
        with self.assertRaises(direct.DirectCoverageError):
            direct._classify(policy, bad, mapping)
        bad = copy.deepcopy(inventory)
        bad["declarations"][ids[2]]["body"]["expr"] += "changed"
        with self.assertRaises(direct.DirectCoverageError):
            direct._classify(policy, bad, mapping)

    def test_external_enumeration_and_replay_do_not_pay_causal_debt(self):
        value = fixture()
        scope, _, inventory, policy, ids = value
        mapping = mapped(value)
        result = direct._reduce(scope, policy, inventory, mapping, set(ids[:4]), False)
        self.assertNotIn(ids[0], result["contract_eligible_roots"])
        self.assertIn("CURRENT_SOURCE_ARTIFACT_LINEAGE:" + ids[4],
                      reachable_reasons(result, ids[0]))
        paid_synthetic_input = direct._reduce(scope, policy, inventory, mapping, set(ids), False)
        self.assertIn(ids[0], paid_synthetic_input["contract_eligible_roots"])
        # Pure assumed verified ids are NOT public Main authorization; every qualifier stays false.
        for field in ("runtime_qualified", "baseline_qualified", "ARCH2"):
            self.assertIs(paid_synthetic_input[field], False)

    def test_scc_legal_cycles_keep_every_missing_and_axiom_obligation(self):
        value = fixture()
        scope, _, inventory, policy, ids = value
        inventory["edges"][ids[0]]["body"] = [ids[1]]
        inventory["edges"][ids[1]]["body"] = [ids[0]]
        mapping = mapped(value)
        clean = direct._reduce(scope, policy, inventory, mapping, set(ids), False)
        self.assertIn(ids[0], clean["contract_eligible_roots"])
        graph = clean["obligation_graph"]
        self.assertEqual(graph["node_component"][ids[0]], graph["node_component"][ids[1]])
        missing = direct._name_id(name("External.Missing"))
        unapproved = direct._name_id(name("sorryAx"))
        inventory["edges"][ids[1]]["body"] = sorted([ids[0], missing])
        inventory["recursive_axioms"][ids[1]] = [unapproved]
        bad = direct._reduce(scope, policy, inventory, mapped(value), set(ids), False)
        reasons = reachable_reasons(bad, ids[0])
        self.assertIn("MISSING_CONSTANT:" + missing, reasons)
        self.assertIn("UNAPPROVED_RECURSIVE_AXIOM:" + unapproved, reasons)
        self.assertFalse(bad["obligation_graph"]["witness_is_exhaustive_debt_list"])
        self.assertFalse(bad["obligation_graph"]["cycles_rejected"])

    def test_present_dependency_rehash_cannot_rebind_nodes_parts_or_causal_role(self):
        value = fixture()
        inventory, ids = value[2], value[4]
        module = mapped(value)["modules"][direct._name_id(name("External.Module"))]
        nodes = [direct._node_signature(ids[4], inventory)]
        receipt = {"schema": direct.DEPENDENCY_SCHEMA,
            "decision": "CURRENT_DIRECT_CHECKED_NODE_SUBSET_ACCEPTED", "module": "External.Module",
            "source_refs": module["source_refs"],
            "artifact_refs": [r["reference"] for r in module["planned_parts"]],
            "selected_parts": direct._selected_part_bindings(module),
            "checked_nodes": nodes, "checked_nodes_sha256": direct._sha(nodes),
            "admission": {"synthetic": True}, "event": {"synthetic": True},
            "source_artifact_causal_evidence": module["external_input_receipt"]["causal_evidence"]}
        self.assertEqual(direct._dependency_shape(receipt, module, inventory), {ids[4]})
        for field in ("node", "part", "causal", "source"):
            with self.subTest(field=field):
                bad = copy.deepcopy(receipt)
                if field == "node":
                    bad["checked_nodes"][0]["body"]["expr"] += "rebound"
                    bad["checked_nodes_sha256"] = direct._sha(bad["checked_nodes"])
                elif field == "part":
                    bad["selected_parts"][0]["reference"]["sha256"] = "1" * 64
                elif field == "causal":
                    bad["source_artifact_causal_evidence"] = ref("external/other.json", "2")
                else:
                    bad["source_refs"][0]["path"] = "external/other-source.lean"
                with self.assertRaises(direct.DirectCoverageError):
                    direct._dependency_shape(bad, module, inventory)

    def test_actual_selection_and_unsafe_unknown_are_not_normalized_to_success(self):
        value = fixture()
        bad = copy.deepcopy(value)
        bad[2]["selection"]["observations"][0]["actual"]["path"] = "C:/other/rebound.olean"
        with self.assertRaises(direct.DirectCoverageError):
            mapped(bad)
        bad = copy.deepcopy(value)
        bad[2]["selection"]["observations"][0]["actual"]["mapped_bytes"] = True
        with self.assertRaises(direct.DirectCoverageError):
            mapped(bad)
        scope, _, inventory, policy, ids = value
        for state in ("unsafe", "partial", "unknown"):
            with self.subTest(state=state):
                changed = copy.deepcopy(inventory)
                row = changed["declarations"][ids[1]]
                changed["edges"][ids[0]]["body"] = [ids[1]]
                if state == "unsafe":
                    row["safety"]["is_unsafe"] = True
                elif state == "partial":
                    row["safety"]["is_partial"] = True
                else:
                    row["checks"]["type_is_proof"] = None
                    row["checks"]["type_checked"] = None
                result = direct._reduce(scope, policy, changed,
                    direct._project_inventory(ROOT, scope, value[1], changed), set(ids), False)
                self.assertNotIn(ids[0], result["contract_eligible_roots"])
                self.assertTrue(reachable_reasons(result, ids[0]))

    def test_return_comparison_detects_same_count_rebinding_and_exact_types(self):
        value = fixture()
        before = {"inventory": value[2], "trace": {"satisfied": False},
                  "observed": 0, "parts": value[1]["parts"]}
        direct._same(before, copy.deepcopy(before), "UNCHANGED")
        for mutation in ("body", "part", "int_bool"):
            with self.subTest(mutation=mutation):
                after = copy.deepcopy(before)
                if mutation == "body":
                    after["inventory"]["declarations"][value[4][0]]["body"]["expr"] += "changed"
                elif mutation == "part":
                    after["parts"][0]["reference"]["sha256"] = "9" * 64
                else:
                    after["observed"] = False
                with self.assertRaises(direct.DirectCoverageError):
                    direct._same(before, after, "CURRENT_INPUT_CHANGED")


    def test_current_causal_producer_requires_real_acceptance_index(self):
        value = fixture()
        inventory, ids = value[2], value[4]
        module = mapped(value)["modules"][direct._name_id(name("External.Module"))]
        nodes = [direct._node_signature(ids[4], inventory)]
        plausible = {"schema": direct.DEPENDENCY_SCHEMA,
            "decision": "CURRENT_DIRECT_CHECKED_NODE_SUBSET_ACCEPTED", "module": "External.Module",
            "source_refs": module["source_refs"],
            "artifact_refs": [p["reference"] for p in module["planned_parts"]],
            "selected_parts": direct._selected_part_bindings(module),
            "checked_nodes": nodes, "checked_nodes_sha256": direct._sha(nodes),
            "admission": {"synthetic": True}, "event": {"synthetic": True},
            "source_artifact_causal_evidence": module["external_input_receipt"]["causal_evidence"]}
        # Structural plausibility is intentionally NOT source-to-artifact production.
        self.assertEqual(direct._dependency_shape(plausible, module, inventory), {ids[4]})
        with tempfile.TemporaryDirectory(prefix="arch2-no-acceptance-") as directory:
            root = Path(directory).resolve()
            missing = root / direct.EXTERNAL_ACCEPTANCE_INDEX
            for forged_credit in (False, True):
                receipt = copy.deepcopy(plausible)
                if forged_credit:
                    receipt.update(causal_credit=True, authority_validated=True)
                with self.subTest(forged_credit=forged_credit):
                    with self.assertRaises(FileNotFoundError) as refused:
                        direct._causality(root, {"synthetic": True}, receipt)
                    self.assertEqual(Path(refused.exception.filename), missing)
                    self.assertEqual(list(root.iterdir()), [])
            with self.assertRaisesRegex(TypeError, "not subscriptable"):
                direct._causality(root, {}, object())
            self.assertEqual(list(root.iterdir()), [])

    def test_trace_payment_refuses_before_io_and_missing_optional_debt_is_preserved(self):
        absent = {"evidence": {"trace_receipt": None}}
        self.assertEqual(direct._trace(object(), object(), absent),
                         {"satisfied": False, "receipt": None})
        for supplied in (ref("main/synthetic-trace.json"), {},
                         {"decision": "EXPLICIT_COMPLETE_DIRECT_TRACE_CONTRACT_ACCEPTED",
                          "window_complete": True, "descendants_complete": True},
                         False, 0):
            with self.subTest(supplied=supplied):
                with self.assertRaisesRegex(direct.DirectCoverageError,
                        "COMPLETE_TRACE_PRODUCER_VERIFIER_UNIMPLEMENTED$"):
                    direct._trace(object(), object(), {"evidence": {"trace_receipt": supplied}})
        value = fixture()
        scope, _, inventory, policy, ids = value
        mapping = mapped(value)
        ordinary = direct._reduce(scope, policy, inventory, mapping, set(ids), False)
        self.assertIn(ids[0], ordinary["contract_eligible_roots"])
        policy["require_complete_trace"] = True
        stronger = direct._reduce(scope, policy, inventory, mapping, set(ids), False)
        self.assertNotIn(ids[0], stronger["contract_eligible_roots"])
        row = next(r for r in stronger["proof_debts"] if r["root_id"] == ids[0])
        self.assertEqual(row["global_reasons"], ["REQUIRED_COMPLETE_TRACE_UNPAID"])
        self.assertIs(stronger["trusted_trace_contract_satisfied"], False)


if __name__ == "__main__":
    unittest.main()
