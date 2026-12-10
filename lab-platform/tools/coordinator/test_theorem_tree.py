"""Focused synthetic validator tests; these are not native Lean evidence."""
import copy
import json
import unittest
import theorem_tree as t

LIMITS = dict(max_declarations=64, max_expression_nodes=2000000,
              max_type_nodes=100000, max_type_depth=256,
              max_record_bytes=1048576, max_batch_bytes=8388608,
              max_dependencies=20000, pp_steps=200000, recursion_depth=1024)
PARENT = "FPG.Parent.theorem"
CHILD = "FPG.Child.consumer"
MODULES = ["FPG.Parent", "FPG.Child"]
S = lambda text: [["s", x] for x in text.split(".")]


def DAG(tree):
    """Synthetic deterministic encoder; no Lean execution or proof claim."""
    nodes, levels, node_ids, level_ids = [], [], {}, {}
    def intern(table, ids, row):
        key = json.dumps(row, sort_keys=True, separators=(",", ":"))
        if key not in ids:
            ids[key] = len(table)
            table.append(row)
        return ids[key]
    def level(node):
        tag = node[0]
        row = [tag, *[level(x) for x in node[1:]]] if tag in {"succ", "max", "imax"} else node
        return intern(levels, level_ids, row)
    def expr(node):
        tag = node[0]
        if tag == "sort":
            row = [tag, level(node[1])]
        elif tag == "const":
            row = [tag, node[1], [level(x) for x in node[2]]]
        elif tag == "app":
            row = [tag, expr(node[1]), expr(node[2])]
        elif tag in {"lam", "forall"}:
            row = node[:3] + [expr(node[3]), expr(node[4])]
        elif tag == "let":
            row = node[:3] + [expr(x) for x in node[3:]]
        elif tag == "proj":
            row = node[:3] + [expr(node[3])]
        else:
            row = node
        return intern(nodes, node_ids, row)
    root = expr(tree)
    return {"codec": t.TYPE_CODEC, "root": root, "nodes": nodes, "levels": levels}

def wire():
    header = {"schema": t.SCHEMA, "exports": [CHILD], "scope_modules": MODULES,
              "limits": LIMITS, "type_codec": t.TYPE_CODEC,
              "body_identity_codec": t.BODY_CODEC,
              "type_display_mode": "NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN",
              "assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"}
    def module(name, parents):
        return {"module": name, "olean_path": "/qualified/" + name + ".olean", "has_data": True,
                "imports": [{"module": p, "import_all": True, "exported": True, "meta": False}
                            for p in parents]}
    def decl(name, module, body_parents):
        type_deps = ["True"]
        deps = sorted(set(type_deps + body_parents))
        return {"name": name, "name_components": S(name), "level_parameters": [],
                "declaration_kind": "theorem", "declaring_module": module,
                "elaborated_type": "True", "type_expr": DAG(["const", S("True"), []]),
                "type_display_authoritative": False,
                "definition_expr": None, "body_status": "PRESENT",
                "body_representation": t.BODY_CODEC, "type_dependencies": type_deps,
                "body_dependencies": body_parents, "dependencies": deps,
                "dependency_origins": [[p, "FPG.Parent" if p == PARENT else "Init.Prelude"] for p in deps],
                "axioms": [], "type_scan_nodes": 1, "body_scan_nodes": 1}
    return [("header", header), ("module", module(MODULES[0], ["Init.Prelude"])),
            ("module", module(MODULES[1], [MODULES[0]])),
            ("declaration", decl(CHILD, MODULES[1], [PARENT])),
            ("declaration", decl(PARENT, MODULES[0], [])),
            ("footer", {"schema": "FPG_BOUNDED_INSPECTION_COMPLETE_V2",
                        "declarations": sorted([PARENT, CHILD]), "count": 2, "complete": True})]

def raw(rows):
    return "\n".join(t.PREFIXES[k] + json.dumps(v, separators=(",", ":")) for k, v in rows) + "\n"

def parse(rows):
    return t.parse_output(raw(rows), expected_exports=[CHILD], expected_scope=MODULES, limits=LIMITS)

class BoundedObservationTests(unittest.TestCase):
    def test_complete_stream_separates_body_use_and_module_imports(self):
        data = parse(wire())
        dag = t.declaration_dag(data, {"True": "Init.Prelude"})
        self.assertEqual(dag[CHILD]["body_parents"], [PARENT])
        self.assertNotIn(PARENT, dag[CHILD]["type_parents"])
        self.assertEqual(t.module_dag(data, ["Init.Prelude"])[MODULES[1]], [MODULES[0]])
        self.assertEqual(data["assurance"], "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY")

    def test_meta_and_ordinary_import_records_preserved_but_graph_edge_unique(self):
        rows = wire()
        ordinary = rows[1][1]["imports"][0]
        rows[1][1]["imports"].append(dict(ordinary, meta=True))
        observation = parse(rows)
        self.assertEqual(len(observation["modules"][MODULES[0]]["imports"]), 2)
        self.assertEqual(t.module_dag(observation, ["Init.Prelude"])[MODULES[0]], ["Init.Prelude"])
        rows[1][1]["imports"].append(dict(ordinary))
        with self.assertRaisesRegex(t.InspectionError, "DUPLICATE_IMPORT_RECORD"):
            parse(rows)

    def test_partial_duplicate_or_mixed_stream_is_rejected(self):
        for rows in (wire()[:-1], wire()[:4] + [wire()[3]] + wire()[4:]):
            with self.assertRaises(t.InspectionError):
                parse(rows)
        with self.assertRaises(t.InspectionError):
            t.parse_output(raw(wire()) + 'FPG_ENV_GENERATION_V1 {}\n',
                           expected_exports=[CHILD], expected_scope=MODULES, limits=LIMITS)

    def test_local_parent_must_be_observed_and_external_parent_paid(self):
        rows = wire()
        rows.pop(4)
        rows[-1][1].update(declarations=[CHILD], count=1)
        with self.assertRaisesRegex(t.InspectionError, "LOCAL_PARENT_NOT_INSPECTED"):
            parse(rows)
        with self.assertRaisesRegex(t.InspectionError, "UNPAID_EXTERNAL_PARENT"):
            t.declaration_dag(parse(wire()), {})

    def test_actual_type_preserves_instance_and_quantifier_binders(self):
        type_expr = ["forall", S("G"), "implicit", ["sort", ["succ", ["zero"]]],
                     ["forall", S("inst"), "instance_implicit",
                      ["app", ["const", S("Group"), [["zero"]]], ["bvar", 0]],
                      ["app", ["const", S("P"), []], ["bvar", 1]]]]
        graph = DAG(type_expr)
        t.validate_expr(graph, LIMITS)
        inventory = t.type_binder_inventory(graph, [])
        self.assertEqual([x["display_name"] for x in inventory["binders"]], ["G", "inst"])
        self.assertEqual([x["binder_info"] for x in inventory["binders"]],
                         ["implicit", "instance_implicit"])
        self.assertEqual(graph["nodes"][inventory["binders"][1]["domain_node"]][0], "app")
        self.assertEqual(graph["nodes"][inventory["conclusion_node"]][0], "app")
        self.assertFalse(inventory["alias_unfolding_performed"])
        for bad in (["bvar", 0], ["mvar", "x"], ["sort", ["mvar", "u"]]):
            with self.assertRaises(t.InspectionError):
                t.validate_expr(DAG(bad), LIMITS)

    def test_limits_and_fake_proof_text_fail_closed(self):
        rows = wire()
        rows[3][1]["definition_expr"] = ["const", S("fakeProof"), []]
        with self.assertRaisesRegex(t.InspectionError, "UNREQUESTED_PROOF_TEXT"):
            parse(rows)
        low = dict(LIMITS, max_type_nodes=1)
        with self.assertRaisesRegex(t.InspectionError, "TYPE_NODE_BUDGET"):
            t.validate_expr(DAG(["app", ["const", S("P"), []], ["nat", 1]]), low)
        with self.assertRaises(t.InspectionError):
            t.strict_json('{"a": 1, "a": 2}')

    def test_structural_identity_and_dependency_metadata_cannot_drift(self):
        cases = [
            ("name_components", S("FPG.Impostor"), "DECLARATION_NAME_COMPONENTS"),
            ("type_expr", DAG(["const", S("False"), []]), "TYPE_EXPRESSION_DEPENDENCIES"),
            ("body_scan_nodes", 0, "SCAN_COMPLETENESS"),
            ("level_parameters", [S("u"), S("u")], "DUPLICATE_LEVEL_PARAMETER"),
            ("type_expr", DAG(["sort", ["param", S("u")]]), "UNDECLARED_TYPE_UNIVERSE"),
        ]
        for key, value, error in cases:
            rows = wire()
            rows[3][1][key] = value
            with self.subTest(key=key, error=error), self.assertRaisesRegex(t.InspectionError, error):
                parse(rows)

    def test_projection_dependency_and_declared_universe_are_complete(self):
        expr = ["forall", S("x"), "explicit", ["sort", ["param", S("u")]],
                ["proj", S("Prod"), 0, ["bvar", 0]]]
        info = t.validate_expr(DAG(expr), LIMITS)
        self.assertEqual(info["constants"], ["Prod"])
        self.assertEqual(info["universes"], {t.canonical(S("u"))})

    def test_shared_bvar_checked_in_every_reachable_binder_context(self):
        variable = ["bvar", 0]
        bound = ["lam", S("x"), "explicit", ["const", S("T"), []], variable]
        for tree in (["app", bound, variable], ["app", variable, bound]):
            with self.assertRaisesRegex(t.InspectionError, "LOOSE_BOUND_VARIABLE"):
                t.validate_expr(DAG(tree), LIMITS)
        valid = ["app", bound, ["lam", S("y"), "explicit", ["const", S("T"), []], bound]]
        t.validate_expr(DAG(valid), LIMITS)

    def test_dag_rejects_forward_cycle_bad_root_unreachable_or_duplicate_nodes(self):
        valid = DAG(["app", ["const", S("P"), []], ["nat", 1]])
        candidates = []
        bad = copy.deepcopy(valid)
        bad["nodes"][-1][1] = bad["root"]
        candidates.append((bad, "EXPR_FORWARD_OR_CYCLIC_REFERENCE"))
        bad = copy.deepcopy(valid)
        bad["root"] = 0
        candidates.append((bad, "EXPR_DAG_ROOT"))
        bad = copy.deepcopy(valid)
        bad["nodes"].append(["const", S("unreachable_previous_root"), []])
        bad["root"] += 1
        candidates.append((bad, "UNREACHABLE_EXPR_NODE"))
        bad = DAG(["nat", 1])
        bad["levels"] = [["zero"]]
        candidates.append((bad, "UNREACHABLE_LEVEL_NODE"))
        bad = {"codec": t.TYPE_CODEC, "root": 2, "levels": [],
               "nodes": [["nat", 1], ["nat", 1], ["app", 0, 1]]}
        candidates.append((bad, "NONCANONICAL_DUPLICATE_EXPR_NODE"))
        bad = {"codec": t.TYPE_CODEC, "root": 0, "levels": [["succ", 0]], "nodes": [["sort", 0]]}
        candidates.append((bad, "LEVEL_FORWARD_OR_CYCLIC_REFERENCE"))
        for bad, error in candidates:
            with self.subTest(error=error), self.assertRaisesRegex(t.InspectionError, error):
                t.validate_expr(bad, LIMITS)

    def test_deep_shared_dag_is_bounded_without_tree_expansion(self):
        nodes = [["const", S("P"), []]]
        for i in range(1, 100):
            nodes.append(["app", i-1, i-1])
        graph = {"codec": t.TYPE_CODEC, "root": 99, "nodes": nodes, "levels": []}
        self.assertEqual(t.validate_expr(graph, LIMITS)["nodes"], 100)
        with self.assertRaisesRegex(t.InspectionError, "TYPE_DEPTH_BUDGET"):
            t.validate_expr(graph, dict(LIMITS, max_type_depth=98))

    def test_body_artifact_binding_is_explicitly_not_a_proof_hash(self):
        d = parse(wire())["declarations"][CHILD]
        body = t.bind_body_identity(d, [{"path": ".lake/FPG/Child.olean", "sha256": "a"*64, "bytes": 100}])
        self.assertFalse(body["proof_expression_hash"])
        self.assertFalse(body["fresh_kernel_replay"])
        self.assertEqual(body["subject"]["fqn"], CHILD)
        changed = t.bind_body_identity(d, [{"path": ".lake/FPG/Child.olean", "sha256": "b"*64, "bytes": 100}])
        self.assertNotEqual(body["sha256"], changed["sha256"])

class IncrementalDAGTests(unittest.TestCase):
    def setUp(self):
        self.parents = {"root": [], "parent": ["root"], "consumer": ["parent"],
                        "unrelated": ["root"]}
        self.modules = {n: n for n in self.parents}
        self.bindings = {n: {k: "a"*64 for k in
                           ("source_sha256", "artifacts_sha256", "import_closure_sha256",
                            "dirty_dependencies_sha256")} for n in self.parents}
        self.tools = {k: "c"*64 for k in
                      ("lean_toolchain_sha256", "lake_manifest_sha256", "compiler_sha256")}

    def key(self, name="consumer"):
        return t.cache_key(fqn=name, declaration_parents=self.parents,
                           declaration_modules=self.modules, module_fingerprints=self.bindings,
                           toolchain_fingerprint=self.tools)

    def test_parent_change_invalidates_only_affected_subtree(self):
        self.assertEqual(t.affected_subtree(self.parents, ["parent"]), {"parent", "consumer"})
        before, independent = self.key(), self.key("unrelated")
        self.bindings["parent"]["source_sha256"] = "b"*64
        self.assertNotEqual(before, self.key())
        self.assertEqual(independent, self.key("unrelated"))

    def test_relevant_dirty_dependency_and_toolchain_mismatch_invalidate(self):
        before = self.key()
        self.bindings["root"]["dirty_dependencies_sha256"] = "d"*64
        self.assertNotEqual(before, self.key())
        before = self.key()
        self.tools["compiler_sha256"] = "e"*64
        self.assertNotEqual(before, self.key())

    def test_unrelated_module_change_and_new_consumer_preserve_old_parent(self):
        before = self.key("parent")
        self.bindings["unrelated"]["artifacts_sha256"] = "b"*64
        self.parents["new_consumer"] = ["parent"]
        self.modules["new_consumer"] = "new_consumer"
        self.bindings["new_consumer"] = dict(self.bindings["parent"])
        self.assertEqual(before, self.key("parent"))

    def test_cycle_missing_parent_or_lineage_rejected(self):
        for graph in ({"a": ["b"], "b": ["a"]}, {"a": ["missing"]}):
            with self.assertRaises(t.InspectionError):
                t.topological_order(graph)
        self.bindings["parent"].pop("dirty_dependencies_sha256")
        with self.assertRaisesRegex(t.InspectionError, "CACHE_INCOMPLETE_MODULE_LINEAGE"):
            self.key()

    def test_cache_requires_real_main_qualification_and_records_reuse(self):
        key = self.key()
        receipt = {"schema": "FPG_APPLICABLE_DECLARATION_CACHE_V1", "cache_key": key,
                   "raw_exit_code": 0, "kernel_evidence_status": "VERIFIED_SCOPED", "build_id": "B-test"}
        self.assertEqual(t.reuse_decision(receipt, key, main_receipt_validated=True), "CACHED_REUSED")
        for candidate, current, valid in ((dict(receipt, raw_exit_code=1), key, True),
                                         (receipt, "f"*64, True), (receipt, key, False)):
            with self.assertRaises(t.InspectionError):
                t.reuse_decision(candidate, current, main_receipt_validated=valid)


class DeclarationNameBoundaryTests(unittest.TestCase):
    TEMPLATE = "__IMPORTS__\n__EXPORTS__\n__SCOPE__\n__POLICY_JSON__\n"
    def test_exact_pi_exports_keep_utf8_and_ascii_imports(self):
        names=["A.trivialH1EquivHom_H1π_apply","A.inflation_H1π"]
        source=t.render_inspector(self.TEMPLATE,exports=names,scope=["A"],limits=LIMITS)
        for name in names:
            self.assertIn('"'+name+'".toName',source)
        self.assertNotIn("\\u03c0",source)
        self.assertTrue(source.startswith("import A\n"))

    def test_scope_stays_ascii_and_public_names_stay_plain(self):
        for bad in ["A.π", "A.module'"]:
            with self.subTest(scope=bad),self.assertRaises(t.InspectionError):
                t.render_inspector(self.TEMPLATE,exports=["A.π"],scope=[bad],limits=LIMITS)
        for bad in ["A.0","A..π","A.π'","A.λ","A.π\u0301","A.π\u202e","A.π\u200b",
                    "A.π\u2028","A.π\nimport X",'A.π"', "A\\\\π","A/π","A:π","A.«π»","A.π;foo",3]:
            with self.subTest(export=bad),self.assertRaises(t.InspectionError):
                t.render_inspector(self.TEMPLATE,exports=[bad],scope=["A"],limits=LIMITS)

    def test_observed_name_codec_preserves_numeric_string_and_unicode_identity(self):
        string_parts=[["s","A"],["s","π"],["s","1"]]
        numeric_parts=[["s","A"],["s","π"],["n",1]]
        t.name_parts(string_parts);t.name_parts(numeric_parts)
        self.assertEqual(t.name_text(string_parts),t.name_text(numeric_parts))
        self.assertNotEqual(t.digest(string_parts),t.digest(numeric_parts))
        self.assertNotEqual(t.digest([["s","π"]]),t.digest([["s","π\u0301"]]))


if __name__ == "__main__":
    unittest.main()
