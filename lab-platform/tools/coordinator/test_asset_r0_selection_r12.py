"""Actual R0 inputs, scoped negatives, and previously registered original-frontier dispatch."""
from copy import deepcopy
from pathlib import Path
import builtins
import json
import unittest
from unittest.mock import patch

import asset_original_frontier_r12 as front
import asset_r0_selection_r12 as selection
import theorem_tree_lineage as lineage
from basis_inventory import canonical_hash

ROOT=Path.cwd().resolve()
BASE=ROOT/"work/session/R12-20261119"
PACKAGE=BASE/"r0-original-selection-current-package"
PROPOSAL=BASE/"main/r0_noncyl_original_selection_contract01"
PRIOR=BASE/"r0-original-selection-root-kernel"
def read(p):
    return json.loads(Path(p).read_bytes())

def retained_fixture():
    raw=(PACKAGE/"current_package_environment02.json").read_bytes()
    import hashlib
    assert hashlib.sha256(raw).hexdigest()=="7fdf644b891532916f4193104328641849f3740e0d6cb8c36ea0b98c5626088b"
    env=json.loads(raw)
    assert canonical_hash(env["subject"])==env["private_mathematical_subject_sha256"]=="7f8a95ac2b98fd0f99eec0540f9f13eb6a5c707347f755794b9707968cac0c4e"
    return env["subject"]

def public_spec(c,prospective):
    return {"schema":front.SPEC_SCHEMA,"producer_descriptor_sha256":prospective["descriptor_sha256"],
            "inspection":prospective["inspection"],"values":deepcopy(selection.VALUES)}

def retained_local(root,contract,subject,envelopes):
    """For targeted tests only. No invocation of full-map producer in a unit test."""
    modules=front.producer.source_inventory(root,contract)["modules"]
    producers={}
    for env in envelopes.values():
        for name,r in env["environment"]["lineage"]["current_local_producers"].items():
            if name in modules:
                assert producers.setdefault(name,r)==r
    producers.update({m:r["summary"] for m,r in subject["current_original_publications"].items()})
    artifacts={m:[v["olean"]] for m,v in subject["effective_local_modules"].items()}
    return {"modules":modules,"scope":sorted(modules),"current_producers":producers,"artifacts":artifacts,
            "historical_local_scope":sorted(set(modules)-set(producers))}

def raw_record(binding,prefix):
    # Exact retained bytes plus the production bounded parser, no native receipt.
    lineage.io.read_ref(ROOT,binding)
    rows=list(front.wire.record_list(ROOT/binding["path"],prefix,524288,524288,binding["sha256"]))
    assert len(rows)==1
    return rows[0]

@unittest.skipUnless((PACKAGE/"current_package_environment02.json").is_file(),"original case unavailable")
class OriginalSelectionTests(unittest.TestCase):
    _RAW_DATA_METHODS=frozenset({
        "test_noncanonical_new_contract_descriptor_and_selector",
        "test_ordinary_wrong_value_missing_or_unpaid_deferral",
        "test_root_type_body_edge_cannot_be_swapped",
        "test_structural_ordinary_reclassification",
        "test_each_generated_dag_and_wrong_constructor_receipt",
        "test_owning_module_and_selected_history",
        "test_equal_merged_edge_union_with_different_type_or_body_is_rejected",
        "test_original_internal_owner_cannot_be_substituted",
        "test_two_existential_binders_cannot_be_collapsed",
    })
    _INTEGRATION_METHODS=frozenset({
        "test_real_originals_and_partition",
        "test_true_section2_public_readback_and_refused_approval",
        "test_unregistered_contract_before_any_current_input_scan",
        "test_no_selection_import_on_older_public_branches",
        "test_real_intermediate_binary_imports_and_source",
        "test_protected_envelope_cannot_replace_current_subject",
    })

    @classmethod
    def setUpClass(cls):
        cls._integration_inputs=None
        methods={name for name in cls.__dict__ if name.startswith("test_")}
        assert cls._RAW_DATA_METHODS.isdisjoint(cls._INTEGRATION_METHODS)
        assert cls._RAW_DATA_METHODS|cls._INTEGRATION_METHODS==methods
        assert (len(cls._RAW_DATA_METHODS),len(cls._INTEGRATION_METHODS))==(9,6)
        cls.subject=retained_fixture()
        cls.contract=read(PROPOSAL/"contract01.json")
        cls.spec=public_spec(cls.contract,read(PROPOSAL/"specification01.json"))
        cls.settings=cls.spec["inspection"]
        selection.exact_scope(cls.contract,cls.spec)
        cls.wire=front.wire.parse(lineage.io.read_ref(ROOT,selection.WIRE))
        roots=[front.wire.parse(line.partition(b" ")[2])
               for line in lineage.io.read_ref(ROOT,selection.O_OUT).splitlines()
               if line.startswith(b"FPG_BOUNDED_DECL_V2 ")]
        fields=[*selection.archive.FIELDS,"definition_expr"]
        assert len(roots)==3 and cls.wire==[{key:row[key] for key in fields} for row in roots]
        assert all(row["declaration_kind"]=="theorem" and row["definition_expr"] is None for row in cls.wire)
        assert {row["name"] for row in cls.wire}==set(cls.contract["declarations"])
        cls.raw_root_types={row["name"]:row["type_expr"] for row in roots}
        assert len(cls.raw_root_types)==3
        index=set(lineage.io.read_ref(ROOT,selection.INDEX).decode("utf8").splitlines())
        assert len(index)==37136
        cls.raw=raw_record(selection.A_OUT,selection.ORDINARY_PROGRAM.prefix)
        cls.shape=raw_record(selection.S_OUT,selection.SINGLETON_PROGRAM.prefix)
        cls.rows=selection.ordinary_rows(cls.raw,cls.wire)
        group,_original=selection.singleton_rows(cls.shape,cls.settings["limits"])
        assert not set(cls.rows)&set(group)
        cls.rows.update(group)
        got,cls.direct=selection.reachable([row["name"] for row in cls.wire],cls.rows)
        assert got==set(cls.rows) and len(got)==11 and len(cls.direct)==182
        assert all(name+"\t"+module in index for name,module in cls.direct)
        cls.parents=cls.subject["signed_parents"]
        cls.envelopes={a:(front.protected.read_project_evidence(ROOT,v["environment"])
            if a==selection.SECTION2 else lineage.protected_json(ROOT,v["environment"]))
            for a,v in cls.parents.items()}
        cls.graphs,cls.bindings=front.signed_archives(ROOT,cls.parents,
            {a:cls.envelopes[a] for a in selection.ARCHIVES},typed_reader=selection.typed_archive)
        cls.empty,cls.cuts,cls.by,cls.all_loaded,cls.inherited=selection.reconcile(
            cls.rows,cls.direct,cls.graphs,cls.envelopes[selection.SECTION2])
        assert (len(cls.empty),len(cls.all_loaded),len(cls.cuts),
                len(cls.inherited["signed_section2_values"]))==(30224,34,182,23)
        assert len(cls.empty|cls.all_loaded)==30258
        assert (selection.FAMILY+".rec",selection.ORIGIN) not in cls.all_loaded
        final=selection.NS+"NoncyclicCriticalSelection.original_outer_or_selected"
        witness=selection.distinct_witnesses(cls.raw_root_types[final])
        assert witness["selected_subgroup_bvar"]==0 and witness["self_centralizing_subgroup_bvar"]==1
        assert witness["subgroups_proved_unequal"] is False
        # Raw preparation creates no obs/probes/current-local qualification shape.

    def setUp(self):
        if self._testMethodName in self._RAW_DATA_METHODS:
            return
        if self._testMethodName not in self._INTEGRATION_METHODS:
            self.fail("Unclassified R0 test fixture requirement: "+self._testMethodName)
        # These six integration obligations remain OPEN. This path grants no
        # permission to production SQL; a lawful exact private input is still due.
        cls=type(self)
        if cls._integration_inputs is None:
            obs=lineage.actual_inspection(ROOT,cls.contract,cls.settings,{"scope":cls.settings["scope"]})
            rows,direct,probes=selection.decode(ROOT,obs,cls.spec)
            self.assertEqual(rows,cls.rows)
            self.assertEqual(direct,cls.direct)
            self.assertEqual({n:v["type_expr"] for n,v in obs["observation"]["declarations"].items()},
                             cls.raw_root_types)
            prepared={
                "obs":obs,"rows":rows,"direct":direct,"probes":probes,
                "local":retained_local(ROOT,cls.contract,cls.subject,cls.envelopes),
                "reg":front.read_rows(ROOT,"docs/registry/base_certificates.jsonl","asset_id"),
                "contracts":{v["asset_id"]:v for v in front.read_json(ROOT,"docs/registry/base_contracts.json")["assets"]},
                "requirements":{v["asset_id"]:v for v in cls.contract["dependency_requirements"]},
            }
            cls._integration_inputs=prepared
        self.__dict__.update(cls._integration_inputs)

    def test_real_originals_and_partition(self):
        selection.exact_scope(self.contract,self.spec)
        self.assertEqual({r["name"] for r in self.wire},set(self.contract["declarations"]))
        self.assertEqual((len(self.empty),len(self.all_loaded),len(self.cuts),len(self.inherited["signed_section2_values"])),(30224,34,182,23))
        self.assertEqual(len(self.empty|self.all_loaded),30258)
        self.assertNotIn((selection.FAMILY+".rec",selection.ORIGIN),self.all_loaded)
        source,modules,rows,extra,proof=selection.local_rows(ROOT,self.contract,self.spec,self.envelopes,self.local,self.obs,self.rows,self.empty,self.all_loaded)
        self.assertEqual((len(source),len(modules),len(rows),extra),(20,20,3,[]))
        self.assertEqual(proof["original_subgroup_binders"]["selected_subgroup_bvar"],0)
        self.assertEqual(proof["original_subgroup_binders"]["self_centralizing_subgroup_bvar"],1)
        self.assertFalse(proof["original_subgroup_binders"]["subgroups_proved_unequal"])
        self.assertEqual({m:r["type_expr"] for m,r in rows.items()},self.subject["original_root_type_dags"])
    def test_true_section2_public_readback_and_refused_approval(self):
        path=BASE/"main/r0_center_original_production_tx01/registered_public_result.json"
        binding=read(PRIOR/"before01.json")["signed_parent"]["public_reuse"]
        self.assertEqual(path.resolve(),(ROOT/binding["path"]).resolve())
        retained=json.loads(lineage.io.read_ref(ROOT,binding))
        self.assertIs(retained["asset_reuse_ready"],True)
        actual=retained["current_asset_evidence"]
        # Exercise the new adapter using the actual existing public receipt, not an invented acceptance.
        with patch.object(lineage,"validate_certificate",return_value=actual) as validate:
            parent,env=selection.section2_parent(ROOT,self.contracts,self.reg,self.requirements)
            self.assertEqual(parent,self.parents[selection.SECTION2]);validate.assert_called_once()
            self.assertEqual(env["snapshot"]["snapshot_sha256"],actual["snapshot_sha256"])
        with patch.object(lineage,"validate_certificate",return_value=dict(actual,snapshot_sha256="0"*64)),self.assertRaises(ValueError):
            selection.section2_parent(ROOT,self.contracts,self.reg,self.requirements)
    def test_unregistered_contract_before_any_current_input_scan(self):
        if selection.ASSET in self.contracts:self.skipTest("asset now registered")
        with patch.object(front.producer,"current_local",side_effect=AssertionError("unapproved scope read")),self.assertRaisesRegex(ValueError,"REGISTERED_PROSPECTIVE_CONTRACT"):
            lineage.reconstruct_context(ROOT,self.contract,self.spec)
    def test_no_selection_import_on_older_public_branches(self):
        original=builtins.__import__
        def poison(name,*args,**kwargs):
            if name=="binary_selection_evidence":raise AssertionError("old branch imported selection")
            return original(name,*args,**kwargs)
        with patch("builtins.__import__",side_effect=poison):
            for asset in (selection.SECTION2,"R12-P02-SELF-QUOTIENT-COMPLEMENT","R12-P02-SELF-UPPER-RESTRICTION"):
                if asset not in self.contracts:continue
                with self.subTest(asset=asset),self.assertRaisesRegex(ValueError,"ORIGINAL_FRONTIER_SPECIFICATION"):
                    front.build_context(ROOT,self.contracts[asset],{})
    def test_noncanonical_new_contract_descriptor_and_selector(self):
        for c,s in ((dict(self.contract,accepted_scope="all groups"),self.spec),
                    (self.contract,dict(self.spec,producer_descriptor_sha256="f"*64)),
                    (self.contract,dict(self.spec,values={"ordinary":selection.VALUES["singleton"],"singleton":selection.VALUES["ordinary"]}))):
            with self.assertRaises(ValueError):selection.exact_scope(c,s)
    def test_ordinary_wrong_value_missing_or_unpaid_deferral(self):
        raw=deepcopy(self.raw)
        next(r for r in raw["checked_or_open"] if r["status"]=="ORIGINAL_VALUE_KERNEL_CHECKED")["wrong_value_decl_type_mismatch"]=False
        with self.assertRaises(ValueError):selection.ordinary_rows(raw,self.wire)
        with self.assertRaises(ValueError):selection.ordinary_rows(dict(self.raw,deferred_external_frontier=[["x","m"]]),self.wire)
    def test_root_type_body_edge_cannot_be_swapped(self):
        raw=deepcopy(self.raw);r=next(r for r in raw["checked_or_open"] if r["name"]==self.wire[0]["name"])
        edge=next(e for e in r["edges"] if e[2]!=e[3]);edge[2],edge[3]=edge[3],edge[2]
        with self.assertRaisesRegex(ValueError,"ORIGINAL_ROOT_WIRE"):selection.ordinary_rows(raw,self.wire)
    def test_structural_ordinary_reclassification(self):
        raw=deepcopy(self.raw);r=next(x for x in raw["checked_or_open"] if x["name"]==selection.FAMILY);r["name"]=selection.FAMILY+".rec"
        with self.assertRaises(ValueError):selection.ordinary_rows(raw,self.wire)
    def test_each_generated_dag_and_wrong_constructor_receipt(self):
        for key in selection.DAGS:
            raw=deepcopy(self.shape);raw["row"][key]["nodes"].pop()
            with self.subTest(key=key),self.assertRaises(ValueError):selection.singleton_rows(raw,self.settings["limits"])
        raw=deepcopy(self.shape);raw["row"]["wrong_constructor_error"]="different error"
        with self.assertRaises(ValueError):selection.singleton_rows(raw,self.settings["limits"])
        raw=deepcopy(self.shape);raw["previous_checked_ordinary_expressions_repeated"]=9
        with self.assertRaises(ValueError):selection.singleton_rows(raw,self.settings["limits"])
    def test_owning_module_and_selected_history(self):
        bad=dict(self.graphs);bad.pop(selection.GENERAL)
        with self.assertRaises(ValueError):selection.reconcile(self.rows,self.direct,bad,self.envelopes[selection.SECTION2])
        direct=self.direct-{selection.PRIOR_ROOT}
        with self.assertRaises(ValueError):selection.reconcile(self.rows,direct,self.graphs,self.envelopes[selection.SECTION2])
        copy=deepcopy(self.envelopes[selection.SECTION2])
        copy["environment"]["lineage"]["graph_subject"]["cutoffs"][0]["row"]=-1
        with self.assertRaisesRegex(ValueError,"INHERITED_SECTION2_ROW"):selection.reconcile(self.rows,self.direct,self.graphs,copy)
    def test_equal_merged_edge_union_with_different_type_or_body_is_rejected(self):
        first,second=selection.ARCHIVES[:2]
        nodes,indices=self.graphs[second]
        n0,i0=self.graphs[first]
        key=next(p for p in sorted(self.by[first]&self.by[second]) if nodes[indices[p]][2][-1][0]!=nodes[indices[p]][2][-1][1])
        i=indices[key];qualified,deps,shape=nodes[i];columns=shape[-1]
        changed=(*shape[:-1],(columns[1],columns[0],columns[2]))
        altered=dict(nodes);altered[i]=(qualified,deps,changed)
        graphs=dict(self.graphs);graphs[second]=(altered,indices)
        with self.assertRaisesRegex(ValueError,"SELECTED_ORIGINAL_EDGE_CONFLICT"):
            selection.reconcile(self.rows,self.direct,graphs,self.envelopes[selection.SECTION2])
    def test_original_internal_owner_cannot_be_substituted(self):
        rows=deepcopy(self.rows);rows[selection.FAMILY]["module"]="Foreign.module"
        with self.assertRaises(ValueError):selection.reachable(self.settings["exports"],rows)
    def test_two_existential_binders_cannot_be_collapsed(self):
        final=selection.NS+"NoncyclicCriticalSelection.original_outer_or_selected"
        dag=deepcopy(self.raw_root_types[final])
        witness=selection.distinct_witnesses(dag)
        self.assertEqual(witness["selected_subgroup_bvar"],0)
        self.assertEqual(witness["self_centralizing_subgroup_bvar"],1)
        self.assertIs(witness["subgroups_proved_unequal"],False)
        var=next(i for i,r in enumerate(dag["nodes"]) if r==["bvar",1])
        k=next(i for i,r in enumerate(dag["nodes"]) if r[0]=="const" and r[1][-1]==["s","SelectedData"])
        for _ in range(4):
            k=next(i for i,r in enumerate(dag["nodes"]) if r[0]=="app" and r[1]==k)
        dag["nodes"][k][2]=var
        with self.assertRaisesRegex(ValueError,"SELF_CENTRALIZING_A_AND_SELECTED_N"):selection.distinct_witnesses(dag)
    def test_real_intermediate_binary_imports_and_source(self):
        bad=deepcopy(self.local);bad["modules"][selection.CENTRAL_LINES]["imports"]=list(reversed(bad["modules"][selection.CENTRAL_LINES]["imports"]))+["FinitePGroups.Unpaid"]
        with self.assertRaisesRegex(ValueError,"CURRENT_LOCAL_IMPORT_ORDER"):
            selection.local_rows(ROOT,self.contract,self.spec,self.envelopes,bad,self.obs,self.rows,self.empty,self.all_loaded)
    def test_protected_envelope_cannot_replace_current_subject(self):
        # Isolate the dispatcher. Neither this fixture nor its mock claims a public certificate.
        v={"schema":front.protected.EVIDENCE_SCHEMA,"asset_id":selection.ASSET,"contract_sha256":canonical_hash(self.contract),
           "specification":self.spec,"snapshot":{},"environment":{}}
        rr={"path":front.PROTECTED_PREFIX+"invalid-test-only.json","sha256":"a"*64}
        with patch.object(front.protected,"read_project_evidence",return_value=v),patch.object(lineage,"build_original_frontier_context",return_value={"evidence_value":dict(v,snapshot={"other":1})}),self.assertRaisesRegex(ValueError,"REGISTERED_ORIGINAL_FRONTIER_CONTEXT_CHANGED"):
            lineage.load_asset_context(ROOT,self.contract,rr)

if __name__=="__main__":
    unittest.main()
