import copy
import json
import unittest
from unittest.mock import patch

from basis_inventory import BasisError
import asset_original_frontier_r12 as frontier
import theorem_tree_lineage as lineage


class NativeOriginalValues(unittest.TestCase):
    def setUp(self):
        self.original = []
        self.checked = []
        for i in range(11):
            name = "Project.root" + str(i)
            kind = "definition" if i == 0 else "theorem"
            edge = ["Lib.required", "Lib.Basic", True, False]
            self.checked.append({"name": name, "module": "Project", "kind": kind, "status": "ORIGINAL_VALUE_KERNEL_CHECKED",
                                 "wrong_value_decl_type_mismatch": True, "type_nodes": 11, "body_nodes": 5, "edges": [edge]})
            self.original.append({"name": name, "declaring_module": "Project", "declaration_kind": kind, "type_scan_nodes": 11,
                                  "body_scan_nodes": 5, "type_dependencies": [edge[0]], "body_dependencies": [],
                                  "dependency_origins": [edge[:2]]})
        self.raw = {"roots": [r["name"] for r in self.original], "all_roots_seen": True, "unresolved": [],
                    "empty_kernel_replay": False, "loaded_kernel_trust_level": 1025,
                    "historical_cutoffs_require_separate_authentication": True, "original_safe_definition_dag_matched": True,
                    "reference_sha256": frontier.REFERENCE["sha256"], "candidate_cutoffs_sha256": frontier.INDEX["sha256"],
                    "checked_or_open": self.checked}
        self.candidates = {"Lib.required\tLib.Basic"}

    def check(self):
        return frontier.native_graph(self.raw, self.original, self.candidates)

    def test_realized_and_cutoff_partition(self):
        rows, cut = self.check()
        self.assertEqual(set(rows), set(self.raw["roots"]))
        self.assertEqual(cut, {("Lib.required", "Lib.Basic")})

    def test_false_control_and_loaded_trust(self):
        for field, invalid in (("empty_kernel_replay", True), ("loaded_kernel_trust_level", 0),
                               ("original_safe_definition_dag_matched", False), ("unresolved", ["unpaid"])):
            with self.subTest(field=field), patch.dict(self.raw, {field: invalid}), self.assertRaises(BasisError):
                self.check()
        for row in self.checked:
            with self.subTest(name=row["name"]), patch.dict(row, {"wrong_value_decl_type_mismatch": False}), self.assertRaises(BasisError):
                self.check()

    def test_wrong_origin_or_occurrence(self):
        for edge in (["Lib.required", "Other.File", True, False], ["Lib.required", "Lib.Basic", False, True],
                     ["Lib.required", "Lib.Basic", 1, False], ["Lib.required", "Lib.Basic", False, False]):
            with self.subTest(edge=edge), patch.dict(self.checked[0], {"edges": [edge]}), self.assertRaises(BasisError):
                self.check()

    def test_missing_cutoff_duplicated_root_and_extra_checked_row(self):
        with self.assertRaises(BasisError):
            frontier.native_graph(self.raw, self.original, set())
        with patch.dict(self.raw, {"checked_or_open": self.checked + [self.checked[0]]}), self.assertRaises(BasisError):
            self.check()
        extra = dict(self.checked[0], name="Extra.node")
        with patch.dict(self.raw, {"checked_or_open": self.checked + [extra]}), self.assertRaises(BasisError):
            self.check()

    def test_cycle_even_when_all_original_occurrences_agree(self):
        for i, j in [(0, 1), (1, 0)]:
            other = self.original[j]["name"]
            self.original[i].update(type_dependencies=[other], dependency_origins=[[other, "Project"]])
            self.checked[i]["edges"] = [[other, "Project", True, False]]
        with self.assertRaisesRegex(BasisError, "CYCLIC"):
            self.check()


class HistoricalBoundary(unittest.TestCase):
    def setUp(self):
        self.a = ("A.anchor", "A")
        self.b = ("B.anchor", "B")
        self.shared = ("Common", "Std.Shared")
        self.graphs = {"one": ({7: (self.a, [10]), 10: (self.shared, [])}, {self.a: 7, self.shared: 10}),
                       "two": ({9: (self.b, [3]), 3: (self.shared, [])}, {self.b: 9, self.shared: 3})}

    def resolve(self, direct=None, new=None):
        return frontier.reconstruct_cutoffs({self.a, self.b} if direct is None else direct, self.graphs, set() if new is None else new)

    def test_original_row_numbers_and_shared_ancestors(self):
        paid, cuts, selected = self.resolve()
        self.assertEqual(paid, {self.a, self.b, self.shared})
        self.assertEqual([r["row"] for r in cuts], [7, 9])
        self.assertEqual(selected["one"], {self.a, self.shared})

    def test_cutoff_with_wrong_module_is_unpaid(self):
        with self.assertRaisesRegex(BasisError, "UNPAID"):
            self.resolve(direct={("A.anchor", "Incorrect"), self.b})

    def test_unnecessary_parent_and_native_overlap(self):
        with self.assertRaisesRegex(BasisError, "UNNECESSARY"):
            self.resolve(direct={self.a})
        with self.assertRaisesRegex(BasisError, "COLLISION"):
            self.resolve(new={self.shared})
        with self.assertRaisesRegex(BasisError, "CONFLICTING_GLOBAL"):
            self.resolve(new={("Common", "Other")})

    def test_conflicting_signed_ancestry(self):
        self.graphs["two"][0][3] = (self.shared, [9])
        with self.assertRaisesRegex(BasisError, "ARCHIVE_EDGE_CONFLICT"):
            self.resolve()


class PublicAccess(unittest.TestCase):
    def test_immovable_reference_and_native_program(self):
        with self.assertRaisesRegex(BasisError, "PROTECTED"):
            frontier.load_context(None, {}, {"path": "work/session/R12-20261119/reviewer/result.json"})
        wrong = dict(frontier.PROBE, sha256="0"*64)
        with self.assertRaisesRegex(BasisError, "UNREVIEWED"):
            frontier.actual_values(None, {"source": wrong, "build_id": frontier.PROBE_BUILD})

    def test_saved_envelope_compared_to_independent_reconstruction(self):
        contract = {"asset_id": "example"}
        value = {"schema": frontier.protected.EVIDENCE_SCHEMA, "asset_id": "example",
                 "contract_sha256": frontier.canonical_hash(contract), "specification": {"schema": frontier.SPEC_SCHEMA},
                 "snapshot": {}, "environment": {"roots": ["actual"]}}
        changed = copy.deepcopy(value)
        changed["environment"]["roots"] = ["changed"]
        ref = {"path": frontier.PROTECTED_PREFIX+"actual.json"}
        with patch.object(frontier.protected, "read_project_evidence", return_value=changed), \
             patch.object(lineage, "build_original_frontier_context", return_value={"evidence_value": value}), self.assertRaisesRegex(BasisError, "CHANGED"):
            frontier.load_context(None, contract, ref)


class OriginalCenterControl(unittest.TestCase):
    def setUp(self):
        self.old = "signed.item"
        self.lib = "Mathlib.Algebra.Group.Conj"
        self.new = "conjugatesOf"
        self.original = []
        self.rows = []
        for n in ["Project.first","Project.second"]:
            self.original.append(dict(name=n, declaring_module="Project", declaration_kind="theorem", type_scan_nodes=9,
                                      body_scan_nodes=2, type_dependencies=[self.new], body_dependencies=[],
                                      dependency_origins=[[self.new,self.lib]]))
            self.rows.append(dict(name=n,module="Project",kind="theorem",status="ORIGINAL_VALUE_KERNEL_CHECKED",
                                  wrong_value_decl_type_mismatch=True,type_nodes=9,body_nodes=2,edges=[[self.new,self.lib,True,False]]))
        self.rows.append(dict(name=self.new,module=self.lib,kind="definition",status="ORIGINAL_VALUE_KERNEL_CHECKED",
                              wrong_value_decl_type_mismatch=True,type_nodes=11,body_nodes=3,edges=[[self.old,"Paid",False,True]]))
        self.raw = dict(roots=[r["name"] for r in self.original],checked_or_open=self.rows,all_roots_seen=True,unresolved=[],
                        deferred_external_frontier=[],empty_kernel_replay=False,loaded_kernel_trust_level=1025,
                        historical_cutoffs_require_separate_authentication=True,original_safe_definition_dags_matched=True,
                        reference_sha256=frontier.R0.reference["sha256"],candidate_cutoffs_sha256=frontier.R0.index["sha256"])
    def check(self):
        return frontier.native_graph(self.raw,self.original,{self.old+"\tPaid"}, frontier.R0)
    def test_allowed_real_definition_and_only_authenticated_edge(self):
        rows,cut=self.check()
        self.assertEqual(len(rows),3)
        self.assertEqual(cut,{(self.old,"Paid")})
    def test_unknown_deferred_unpaid_or_modified_wire(self):
        for field, bad in [("deferred_external_frontier",[["owed","Test"]]),("original_safe_definition_dags_matched",False),
                           ("reference_sha256",frontier.SECTION8.reference["sha256"]),("unresolved",["unpaid"])]:
            with self.subTest(field=field),patch.dict(self.raw,{field:bad}),self.assertRaises(BasisError):
                self.check()
    def test_unobserved_definition_or_false_control(self):
        with patch.dict(self.rows[2],wrong_value_decl_type_mismatch=False),self.assertRaises(BasisError):
            self.check()
        for row in self.rows[:2]:
            row["edges"][0][0]="unknown"
        for row in self.original:
            row["type_dependencies"][0]="unknown"
            row["dependency_origins"][0][0]="unknown"
        with patch.dict(self.rows[2],name="unknown"),self.assertRaises(BasisError):
            self.check()
    def test_safe_definition_cannot_be_relabelled_as_theorem(self):
        with patch.dict(self.rows[2], kind="theorem"), self.assertRaisesRegex(BasisError, "UNCHECKED_VALUE"):
            self.check()

    def test_program_receipts_do_not_cross_assets(self):
        for build, source in [(frontier.R0.build, frontier.SECTION8.probe), (frontier.SECTION8.build, frontier.R0.probe)]:
            with self.subTest(build=build), self.assertRaisesRegex(BasisError, "UNREVIEWED"):
                frontier.actual_values(None, {"build_id": build, "source": source}, frontier.R0)

    def test_center_reference_keeps_null_definition_witness(self):
        profile = frontier.R0
        observed = {"build_id": profile.observer, "stdout": profile.observer_stdout}
        row = {k: None for k in frontier.archive.FIELDS}
        row.update(name="G.root", declaration_kind="theorem", definition_expr=None)
        raw = b"FPG_BOUNDED_DECL_V2 " + json.dumps(row).encode()
        index = "\n".join(str(i) for i in range(37084)).encode()
        with patch.object(frontier.lineage_reads.io, "read_ref", side_effect=[raw, json.dumps([row]).encode(), index]):
            original, _ = frontier.original_rows(None, observed, profile)
        self.assertEqual(original, [row])
        for changed in [{k: v for k, v in row.items() if k != "definition_expr"}, dict(row, definition_expr={})]:
            with self.subTest(changed=changed), patch.object(frontier.lineage_reads.io, "read_ref",
                    side_effect=[raw, json.dumps([changed]).encode()]), self.assertRaisesRegex(BasisError, "ORDERED_REFERENCE"):
                frontier.original_rows(None, observed, profile)

    def test_profile_mismatch_rejects_prior_to_db_access(self):
        with self.assertRaises(BasisError):
            frontier.actual_values(None,{"source":frontier.SECTION8.probe,"build_id":frontier.R0.build},frontier.R0)


if __name__ == "__main__":
    unittest.main()
