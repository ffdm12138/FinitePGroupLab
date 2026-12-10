"""Small synthetic transport/custody tests. These fixtures certify no mathematics."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import tempfile
import os
import hashlib
import unittest

import ancestor_query_contract as query
import parent_delta_graph as graph
import parent_delta_inputs as data
import build_input_manifest as inputs


LIMITS = {"max_declarations": 100, "max_edges": 200, "max_expression_nodes": 50,
    "max_total_expression_nodes": 1000, "max_record_bytes": 6000, "max_batch_bytes": 100000,
    "max_import_modules": 20, "max_regions": 30}


def row(name, module, dependencies=(), *, axiom=False, qualification=graph.EMPTY_PROOF):
    return {"name_components": name.split("."), "declaring_module": module,
        "kind": "axiom" if axiom else "theorem", "type_dependencies": [],
        "body_dependencies": list(dependencies), "structural_dependencies": [], "mutual_group": [],
        "constructors": [], "inductive": None, "rule_constructors": [],
        "body_status": "NO_BODY" if axiom else "PRESENT", "scan_nodes": 1 if axiom else 2,
        "type_checked": True, "body_checked": None if axiom else True, "structural_checked": True,
        "qualification": qualification}


def base_query(roots, target, modules):
    value = {"schema": query.QUERY_SCHEMA, "mode": "DISCOVER", "requested_roots": roots,
        "target_modules": [target], "limits": dict(LIMITS),
        "import_artifacts": [{"module": name, "olean_parts": ["/fixture/" + name + ".olean"]}
                             for name in sorted(modules)],
        "expected_closure_sha256": None, "before_snapshot_sha256": None}
    return query.query_with_compact_wire(query.query_with_chunked_encoding(value))


def module(name, imports=()):
    return {"artifacts": [{"path": "/fixture/" + name + ".olean"}],
        "imports": [{"module": dep, "import_all": False, "exported": True, "meta": False} for dep in imports]}


def fixture():
    parent = {"propext": row("propext", "Init", axiom=True),
        "P.old": row("P.old", "P", ["propext"]), "P.unused": row("P.unused", "P", ["propext"])}
    scope = {"schema": data.SCOPE_SCHEMA, "asset_id": "fixture-parent",
        "transaction_id": "fixture-transaction", "certificate": {}, "environment": {},
        "snapshot_sha256": "a" * 64, "contract_sha256": "b" * 64,
        "kernel": {"requested_roots": ["P.old", "P.unused"], "declarations": parent,
            "modules": {"Init": module("Init"), "P": module("P", ["Init"])},
            "artifacts_by_module": {}, "module_sources": {}, "root_inputs": []}}
    q = query.parent_delta_query(base_query(["C.root"], "C", ["Init", "P", "C"]), query.digest(scope), parent)
    native = [
        {"name": "C.root", "module": "C", "deps": ["P.helper", "P.old"]},
        {"name": "P.helper", "module": "P", "deps": ["propext"]},
        {"name": "P.old", "module": "P", "cut": True},
        {"name": "propext", "module": "Init", "cut": True}]
    modules = {"C": module("C", ["P"]), "Init": module("Init"), "P": module("P", ["Init"])}
    return q, scope, native, modules


def wire(q, native, modules):
    records = [{"record": "header", "schema": graph.WIRE_SCHEMA, "query_sha256": query.digest(q),
        "mode": "DELTA", "requested_roots": q["requested_roots"], "limits": q["limits"],
        "trust_level": 0, "scope": "EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE",
        "proof_expression_serialized": False},
        {"record": "phase", "phase": "IMPORT_FINISHED", "imported_module_count": len(modules),
         "mapped_region_count": len(modules)}]
    indices = {r["name"]: i for i, r in enumerate(native)}
    module_ids = {name: i for i, name in enumerate(modules)}
    emitted, edges, expressions, new = [], 0, 0, 0
    for i, item in enumerate(native):
        if item.get("cut"):
            cut = next(r for r in q["parent_cutoffs"] if r["name"] == item["name"])
            emitted.append({"record": "cut", "id": i, "name": item["name"],
                "name_components": cut["name_components"], "module": module_ids[item["module"]],
                "kind": cut["kind"]})
        else:
            deps = sorted(indices[n] for n in item["deps"])
            values = [i, item["name"], item["name"].split("."), module_ids[item["module"]],
                "theorem", [], deps, [], [], [], None, [], True, 2, True, True, True]
            emitted.append({"record": "declaration", "values": values})
            edges += len(deps)
            expressions += 2
            new += 1
    records += [{"record": "phase", "phase": "CLOSURE_FINISHED", "declaration_count": len(native),
        "edge_count": edges, "expression_nodes": expressions, "required_module_count": len(modules)},
        {"record": "phase", "phase": "LOADED_KERNEL_DELTA_STARTED"},
        {"record": "phase", "phase": "LOADED_KERNEL_DELTA_FINISHED"}]
    for name, item in modules.items():
        records.append({"record": "module", "id": module_ids[name], "module": name,
            "artifacts": [{"path": p["path"], "mapped_bytes": 64, "is_memory_mapped": True}
                          for p in item["artifacts"]], "imports": item["imports"]})
    records += emitted
    records.append({"record": "footer", "schema": graph.WIRE_SCHEMA, "complete": True,
        "fresh_kernel_replay": False, "loaded_kernel_checked_delta": new,
        "parent_cut_count": len(native) - new,
        "invalid_value_control": "UNKNOWN_CONSTANT_REJECTED_FOR_EACH_NEW_VALUE",
        "declaration_count": len(native), "module_count": len(modules), "edge_count": edges,
        "expression_nodes": expressions, "required_roots": [indices[n] for n in q["requested_roots"]],
        "imported_extras_paid": False, "replay_backend": graph.BACKEND,
        "structural_cycle_policy": graph.CYCLE_POLICY})
    return records


def encoded(records):
    return b"".join(query.PARENT_DELTA_PREFIX.encode() + query.canonical(r) + b"\n" for r in records)


class DeltaGraphTests(unittest.TestCase):
    def setUp(self):
        self.q, self.scope, self.native, self.modules = fixture()
        self.records = wire(self.q, self.native, self.modules)

    def consume(self):
        return graph.parse_output(encoded(self.records), query=self.q, parent_scope=self.scope)

    def decl(self, name="C.root"):
        return next(r["values"] for r in self.records if r.get("record") == "declaration" and r["values"][1] == name)

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.consume()

    def test_exact_reachable_parent_subset_and_same_module_unpaid_value(self):
        result = self.consume()
        self.assertEqual(set(result["declarations"]), {"C.root", "P.helper", "P.old", "propext"})
        self.assertEqual(result["counts"]["new_checked"], 2)
        self.assertEqual(result["counts"]["parent_reused"], 2)
        self.assertFalse(result["fresh_kernel_replay"])
        self.assertFalse(result["complete_required_ancestor_acceptance"])

    def test_result_can_become_next_parent_without_rechecking_its_values(self):
        first = self.consume()
        scope = deepcopy(self.scope)
        scope["kernel"].update(declarations=first["declarations"], modules=first["modules"],
                               requested_roots=first["requested_roots"])
        q = query.parent_delta_query(base_query(["D.next"], "D", ["Init", "P", "C", "D"]),
                                     query.digest(scope), first["declarations"])
        native = [{"name": "D.next", "module": "D", "deps": ["C.root"]},
                  {"name": "C.root", "module": "C", "cut": True}]
        modules = {"C": module("C", ["P"]), "D": module("D", ["C"])}
        second = graph.parse_output(encoded(wire(q, native, modules)), query=q, parent_scope=scope)
        self.assertEqual(second["counts"]["new_checked"], 1)
        self.assertEqual(second["counts"]["parent_reused"], 4)
        self.assertEqual(second["assurance_partition"], {graph.EMPTY_PROOF: 2, graph.DELTA_PROOF: 3})

    def test_changed_parent_scope_rejected(self):
        self.scope["snapshot_sha256"] = "c" * 64
        self.reject("PARENT_SCOPE_DIGEST")

    def test_wrong_cut_origin_rejected(self):
        next(r for r in self.records if r.get("record") == "cut")["module"] = 0
        self.reject("FALSE_PARENT_CUT")

    def test_numeric_and_string_name_components_never_collide(self):
        cut = next(r for r in self.records if r.get("record") == "cut")
        cut["name_components"] = ["P", 1]
        self.reject("FALSE_PARENT_CUT")

    def test_new_value_cannot_impersonate_unemitted_parent_name(self):
        self.decl("P.helper")[2] = ["P", "unused"]
        self.reject("UNPAID_STRUCTURE_OR_AXIOM")

    def test_unchecked_body_rejected(self):
        self.decl()[15] = False
        self.reject("ORIGINAL_VALUE_NOT_CHECKED")

    def test_missing_dependency_record_rejected(self):
        self.decl()[6] = [99]
        self.reject("DELTA_EDGE")

    def test_loaded_value_cycle_rejected(self):
        self.decl("P.helper")[6] = [0]
        self.records[2]["edge_count"] = 3
        self.records[-1]["edge_count"] = 3
        self.reject("CYCLIC_TYPE_OR_BODY_JUSTIFICATION")

    def test_self_justifying_value_rejected(self):
        self.decl()[6] = [0]
        self.reject("SELF_JUSTIFICATION")

    def test_extra_unreachable_native_value_rejected(self):
        self.native.append({"name": "C.extra", "module": "C", "deps": []})
        self.records = wire(self.q, self.native, self.modules)
        self.reject("UNREACHABLE_NATIVE_RECORD")

    def test_new_structure_is_hold_not_paid(self):
        self.decl()[4] = "recursor"
        self.reject("UNPAID_STRUCTURE_OR_AXIOM")

    def test_new_axiom_is_never_promoted(self):
        self.decl()[4] = "axiom"
        self.reject("UNPAID_STRUCTURE_OR_AXIOM")

    def test_mutual_block_is_hold(self):
        self.decl()[8] = [0, 1]
        self.reject("UNPAID_MUTUAL_OR_STRUCTURE")

    def test_false_fresh_replay_footer_rejected(self):
        self.records[-1]["fresh_kernel_replay"] = True
        self.reject("COMPLETE_FOOTER")

    def test_parent_module_actual_import_change_rejected(self):
        next(r for r in self.records if r.get("record") == "module" and r["module"] == "P")["imports"] = []
        self.reject("PARENT_MODULE_CHANGED")

    def test_parent_module_actual_mapping_change_rejected(self):
        next(r for r in self.records if r.get("record") == "module" and r["module"] == "P")["artifacts"][0]["path"] = "/other/P.olean"
        self.reject("MAPPED_ARTIFACT")

    def test_parent_cut_domain_omission_rejected(self):
        self.q["parent_cutoffs"].pop()
        with self.assertRaisesRegex(ValueError, "EXACT_PARENT_CUT_DOMAIN"):
            graph.parse_output(encoded(self.records), query=self.q, parent_scope=self.scope)

    def test_root_already_parent_rejected(self):
        base = base_query(["P.old"], "P", ["Init", "P"])
        with self.assertRaisesRegex(ValueError, "ROOT_ALREADY_PAID"):
            query.parent_delta_query(base, query.digest(self.scope), self.scope["kernel"]["declarations"])


    def test_current_module_mapping_separator_representation(self):
        self.scope["kernel"]["modules"]["P"]["artifacts"][0]["path"] = "\\fixture\\P.olean"
        self.q = query.parent_delta_query(base_query(["C.root"], "C", ["Init", "P", "C"]),
            query.digest(self.scope), self.scope["kernel"]["declarations"])
        self.records = wire(self.q, self.native, self.modules)
        self.assertEqual(self.consume()["counts"]["new_checked"], 2)

    def test_compact_historical_query_render_bytes_unchanged(self):
        original = base_query(["C.root"], "C", ["Init", "P", "C"])
        template = Path(__file__).resolve().with_name("bounded_ancestor_kernel_compact.lean").read_text(encoding="utf-8")
        actual = hashlib.sha256(query.render_target(template, original).encode()).hexdigest()
        self.assertEqual(actual, "2ddf45491b596ecc45ee365e0a2d5154369f70f9ee47226e302f3b71a6d182a7")



class DeltaCustodyTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=Path(os.environ["FPG_TEST_TMPDIR"]))
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name) / "root"
        self.pinned = Path(self.folder.name) / "toolchain"
        self.root.mkdir()
        self.pinned.mkdir()
        for path, content in [(self.root / "P.lean", b"source"), (self.root / "P.olean", b"object"),
                              (self.pinned / "src/lean/Init.lean", b"core"),
                              (self.pinned / "lib/lean/Init.olean", b"coreobj")]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        ref = lambda path: inputs.root_reference(
            self.pinned if path.is_relative_to(self.pinned) else self.root, path)
        psrc, pobj = ref(self.root / "P.lean"), ref(self.root / "P.olean")
        csrc, cobj = ref(self.pinned / "src/lean/Init.lean"), ref(self.pinned / "lib/lean/Init.olean")
        self.selected = [{"location": "repository", **r} for r in (psrc, pobj)] + [
                         {"location": "toolchain", **r} for r in (csrc, cobj)]
        absolute = lambda r: {**r, "path": str(self.pinned / r["path"])}
        self.scope = {"kernel": {"declarations": {"P.old": row("P.old", "P"),
            "propext": row("propext", "Init", axiom=True)},
            "modules": {"P": {}, "Init": {}}, "root_inputs": [],
            "artifacts_by_module": {"P": [pobj], "Init": [absolute(cobj)]},
            "module_sources": {"P": psrc, "Init": absolute(csrc)}}}
        self.q = {"import_artifacts": [{"module": "P", "olean_parts": [str(self.root / "P.olean")]},
            {"module": "Init", "olean_parts": [str(self.pinned / "lib/lean/Init.olean")]}]}

    def check(self):
        data.assert_custody(self.root, self.pinned, self.scope, self.selected, self.q)

    def test_repository_and_pinned_toolchain_references_join_actual_guard(self):
        self.check()

    def test_changed_parent_source_digest_rejected(self):
        self.scope["kernel"]["module_sources"]["P"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "OUTSIDE_CURRENT_NATIVE_CUSTODY"):
            self.check()

    def test_changed_original_artifact_path_rejected(self):
        self.q["import_artifacts"][0]["olean_parts"] = [str(self.root / "Other.olean")]
        with self.assertRaisesRegex(ValueError, "EXPLICIT_ARTIFACT_IDENTITY"):
            self.check()

    def test_missing_current_toolchain_guard_entry_rejected(self):
        self.selected.pop()
        with self.assertRaisesRegex(ValueError, "OUTSIDE_CURRENT_NATIVE_CUSTODY"):
            self.check()


if __name__ == "__main__":
    unittest.main()
