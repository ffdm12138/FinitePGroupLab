"""Checks on the actual nine paid programs, plus narrowly perturbed copies of their inputs."""
import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import theorem_tree_lineage as lineage

import asset_original_frontier_r12 as front
import asset_prime_shear_original_r12 as shear
from basis_inventory import BasisError, canonical_hash
from arch2_replay_settlement import RouteError
from contextlib import closing
import scoped_leaf_producer_r12 as native

ROOT = Path.cwd().resolve()
MAIN = ROOT / front.DIR / "main/prime_shear_actual_scope_contract01"


def spec_for(contract):
    original=front.wire.parse(front.lineage.io.read_ref(ROOT,shear.JOBS[0]["settings_ref"]))
    return {"schema":front.SPEC_SCHEMA,"producer_descriptor_sha256":canonical_hash(front.producer.descriptor(contract)),
            "inspection":{**{k:original[k] for k in ("limits","template","renderer")},
                          "exports":sorted(contract["declarations"]),"scope":sorted(contract["modules"]),
                          "original_streams":[v["build"] for v in shear.JOBS[:4]]},
            "values":{v["build"]:v["source"] for v in shear.JOBS[4:]}}


def record(job,tag):
    rows=front.lineage.io.read_ref(ROOT,job["stdout"]).splitlines()
    assert len(rows)==1 and rows[0].startswith(tag)
    return front.wire.parse(rows[0][len(tag):])


def registered(asset):
    cert=front.read_rows(ROOT,"docs/registry/base_certificates.jsonl","asset_id")[asset]
    acc=front.lineage.protected_json(ROOT,cert["acceptance"]);binding=acc["environment_evidence"]
    env=(front.protected.read_project_evidence if asset==shear.R0 else front.lineage.protected_json)(ROOT,binding)
    assert acc["asset_id"]==env["asset_id"]==asset and acc["snapshot_sha256"]==env["snapshot"]["snapshot_sha256"]
    return {"acceptance":cert["acceptance"],"environment":binding,"contract_sha256":acc["contract_sha256"],
            "snapshot_sha256":acc["snapshot_sha256"],"main_event_id":acc["main_event_id"]},env


@unittest.skipUnless(MAIN.is_dir(),"original project evidence unavailable")
class ShearOriginalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cs=front.read_json(ROOT,"docs/registry/base_contracts.json")["assets"]
        cls.contract=next(c for c in cs if c["asset_id"]==shear.ASSET)
        cls.spec=spec_for(cls.contract)
        cls.obs=shear.inspect_originals(ROOT,cls.contract,cls.spec)
        cls.checked,cls.tips,cls.receipt=shear.decode(ROOT,cls.obs)
        cls.original=cls.obs["original_rows"]
        cls.parents={};cls.envs={}
        for a in shear.ARCHIVES:cls.parents[a],cls.envs[a]=registered(a)
        cls.graphs,cls.bindings=front.signed_archives(ROOT,cls.parents,cls.envs,typed_reader=shear.typed_archive)
        cls.pairs={(n,v["module"]) for n,v in cls.checked.items()}
        cls.paid,cls.choices,cls.by=shear.reconcile(cls.tips,cls.graphs,cls.pairs)
        cls.group=record(shear.JOBS[8],shear.TAGS[4]);cls.external=record(shear.JOBS[7],shear.TAGS[3])
        cls.index={tuple(x.split("\t")) for x in front.lineage.io.read_ref(ROOT,shear.INDEX).decode().splitlines()}
        cells={n:shear.typed_row(r) for n,r in cls.original.items()}
        _,cls.initial=shear.prior.reachable(shear.ROOTS,cells)
        cls.r0,cls.r0env=registered(shear.R0)

        scope=front.producer.source_inventory(ROOT,cls.contract)["modules"]
        old=cls.r0env["environment"]["lineage"]
        prod={m:r for m,r in old["current_local_producers"].items() if m in scope}
        with closing(front.lineage.io._open_db(ROOT)) as db:
            for m in cls.contract["modules"]:
                claim=cls.contract["artifact_generation"]["producer_modules"][m]
                row=db.execute("SELECT * FROM builds WHERE build_id=?",(claim["build_id"],)).fetchone()
                prod[m]=native.recorded_native_publication(ROOT,db,row,m,claim)["summary"]
        fallback=sorted(set(scope)-set(prod))
        facets=[r for r in old["local_artifact_reuse"] if r["module"] in fallback]
        artifacts={}
        for m in scope:
            path=ROOT/".lake/build/lib/lean"/(m.replace(".","/")+".olean")
            artifacts[m]=[front.lineage.stream_ref(ROOT,path)]
        cls.local={"modules":scope,"scope":sorted(scope),"current_producers":prod,"artifacts":artifacts,
                   "historical_local_scope":fallback,"artifact_reuse":facets}

    def test_current_module_headers_and_original_binary_consumer(self):
        result=shear.local_rows(ROOT,self.contract,self.local,self.obs,self.checked,self.r0env)
        self.assertEqual(len(result[1]),17)
        self.assertEqual(len(result[2]),84)
        self.assertEqual(result[4]["real_body_edges"],sorted(shear.ROOTS[:2]))
        self.assertEqual(len(result[4]["signed_project_headers"]),15)
        self.assertTrue(all(set(s["terminal"])=={"original_wait","resource_observation"} for s in self.obs["streams"]))

    def test_damaged_signed_historical_component(self):
        local=dict(self.local);facets=deepcopy(local["artifact_reuse"]);facets[0]["current"]=None
        if facets[0]==local["artifact_reuse"][0]:facets[0]["historical"]=False
        local["artifact_reuse"]=facets
        with self.assertRaisesRegex(BasisError,"HISTORICAL_FACETS"):shear.local_rows(ROOT,self.contract,local,self.obs,self.checked,self.r0env)

    def test_damaged_source_or_olean_is_not_a_signed_header(self):
        env=self.r0env["environment"];sources=dict(env["current_local_sources"])
        module=self.local["historical_local_scope"][0];sources[module]=dict(sources[module],sha256="0"*64)
        x=dict(self.r0env,environment=dict(env,current_local_sources=sources))
        with self.assertRaisesRegex(BasisError,"SIGNED_IMPORT_HEADER"):shear.local_rows(ROOT,self.contract,self.local,self.obs,self.checked,x)
        local=dict(self.local);art=dict(local["artifacts"]);art[module]=[dict(art[module][0],sha256="0"*64)]
        with self.assertRaises((BasisError,RouteError)):shear.local_rows(ROOT,self.contract,dict(local,artifacts=art),self.obs,self.checked,self.r0env)

    def test_consumer_import_cannot_replace_both_real_proof_edges(self):
        ob=dict(self.obs);projected=dict(ob["observation"]);ds=dict(projected["declarations"]);name=shear.ROOTS[2]
        row=dict(ds[name]);row["body_dependencies"]=[n for n in row["body_dependencies"] if n!=shear.ROOTS[0]]
        ds[name]=row;projected["declarations"]=ds;ob["observation"]=projected
        with self.assertRaises(BasisError):shear.local_rows(ROOT,self.contract,self.local,ob,self.checked,self.r0env)

    def test_registered_contract_covered_by_nine_original_programs(self):
        shear.exact_scope(self.contract,self.spec)
        self.assertEqual([s["build_id"] for s in self.receipt["four_actual_observers"]],[v["build"] for v in shear.JOBS[:4]])
        self.assertEqual([c["event"]["event_id"] for c in self.receipt["ordinary_checks"]],[60164,60192,60202])
        self.assertEqual(self.receipt["external_check"]["event"]["event_id"],60214)
        self.assertEqual(self.receipt["original_regenerated_structure"]["event"]["event_id"],60240)

    def test_graph_and_exact_partitions(self):
        self.assertEqual((len(self.original),len(self.checked),len(self.tips),len(self.paid)),(84,97,459,4948))
        self.assertEqual(len(self.paid|self.pairs),5045)
        self.assertEqual([len(self.by[a]) for a in shear.ARCHIVES],[4932,1922,652])
        self.assertEqual(len({m for _,m in self.paid}),189)
        self.assertEqual(self.receipt["typed_edge_counts"],[3728,1695,3444])
        self.assertEqual(self.receipt["per_root"][shear.ROOTS[2]]["signed_cutoffs"],459)
        self.assertNotIn(shear.FAMILY+".rec",self.checked)
        self.assertEqual(set(shear.ROOTS[:2])&set(self.original[shear.ROOTS[2]]["body_dependencies"]),set(shear.ROOTS[:2]))

    def test_reject_cross_build_specification(self):
        s=deepcopy(self.spec);jobs=s["inspection"]["original_streams"];jobs[2],jobs[3]=jobs[3],jobs[2]
        with self.assertRaises(BasisError):shear.exact_scope(self.contract,s)

    def test_reject_missing_export_or_added_parent(self):
        for change in ("root","parent"):
            with self.subTest(change=change):
                c=deepcopy(self.contract);c["declarations" if change=="root" else "dependency_asset_ids"].pop()
                with self.assertRaises(BasisError):shear.exact_scope(c,self.spec)

    def test_reject_correct_source_with_cross_build_stdout(self):
        job=dict(shear.JOBS[4],stdout=shear.JOBS[5]["stdout"])
        with self.assertRaises(BasisError):shear.read_program(ROOT,job,shear.TAGS[0],job["wire_reference"])

    def test_reject_damaged_original_source(self):
        j=shear.JOBS[4];wrong=dict(j,source=dict(j["source"],sha256="0"*64))
        with self.assertRaises((BasisError,RouteError)):shear.read_program(ROOT,wrong,shear.TAGS[0],j["wire_reference"])

    def test_reject_wrong_renderer_output_or_swapped_observation(self):
        orig=front.lineage.actual_inspection
        def wrong(*args,**kwargs):
            v=orig(*args,**kwargs);return dict(v,build_id=shear.JOBS[1]["build"])
        with patch.object(front.lineage_reads,"actual_inspection",wrong):
            with self.assertRaises(BasisError):shear.inspect_originals(ROOT,self.contract,self.spec)

    def test_reject_unauthenticated_original_request(self):
        with patch.object(front.build_records,"_execution_guard_request_provenance",return_value="WRONG_AUTHORITY"):
            with self.assertRaises(BasisError):shear.assert_provenance(ROOT)

    def test_reject_invented_empty_kernel_or_trust_level(self):
        for o in [dict(self.group,empty_kernel_replay=True),dict(self.group,empty_kernel_replay=0),
                  dict(self.group,kernel_trust_level=0),dict(self.external,kernel_trust_level=True)]:
            with self.subTest(value=o["kernel_trust_level"]):
                with self.assertRaises(BasisError):shear.loaded(o)

    def test_reject_wrong_ordinary_value_order_type_and_negative(self):
        j=shear.JOBS[4];v=record(j,shear.TAGS[0]);r=j["wire_reference"];wire=front.wire.parse(front.lineage.io.read_ref(ROOT,r))
        for key,value in [("names",list(reversed(v["names"]))),("wrong_value_control","timeout"),("checked_count",0)]:
            with self.subTest(field=key):
                with self.assertRaises(BasisError):shear.ordinary(dict(v,**{key:value}),self.original,wire,17,r["sha256"])
        modified=deepcopy(wire);modified[0]["type_expr"]=modified[1]["type_expr"]
        with self.assertRaises(BasisError):shear.ordinary(v,self.original,modified,17,r["sha256"])

    def test_reject_wrong_constructor_original_type_and_counterfeit_rhs(self):
        for k,x in [("original_group_accepted",False),("constructor",shear.FAMILY+".other"),("constructor_fields",10),
                    ("parameters",True),("recursor_header_match",False),("generated_recursor",shear.FAMILY+".mk"),
                    ("wrong_target_diagnostic","timeout"),("wrong_target_rejected",False)]:
            with self.subTest(k=k):
                with self.assertRaises(BasisError):shear.structural(dict(self.group,**{k:x}),self.original)
        for flag in (False,1):
            bad=deepcopy(self.group);bad["rules"][0]["rhs_exact_after_renaming"]=flag
            with self.assertRaises(BasisError):shear.structural(bad,self.original)
        bad=dict(self.original);bad[shear.FAMILY]=dict(bad[shear.FAMILY],declaration_kind="theorem")
        with self.assertRaises(BasisError):shear.structural(self.group,bad)

    def test_reject_open_unknown_or_cross_module_external_node(self):
        for key,value in [("deferred",["x"]),("roots",self.external["roots"][:-1]),("index_sha256","0"*64)]:
            with self.subTest(key=key):
                with self.assertRaises(BasisError):shear.external(dict(self.external,**{key:value}),self.initial,self.index)
        for field,value in [("module","Mathlib.Wrong"),("wrong_value_decl_type_mismatch",False),("status","OPEN")]:
            v=deepcopy(self.external);v["checked_or_open"][0][field]=value
            with self.assertRaises(BasisError):shear.external(v,self.initial,self.index)
        v=deepcopy(self.external);v["candidate_signed_cutoffs"].pop()
        with self.assertRaises(BasisError):shear.external(v,self.initial,self.index)

    def test_missing_cutoff_unpaid_same_name_or_import_parent(self):
        for key in (("unpaid","Init.Prelude"),(next(iter(self.tips))[0],"Wrong.Owner")):
            tips=set(self.tips);tips.remove(next(iter(self.tips)));tips.add(key)
            with self.assertRaises(BasisError):shear.reconcile(tips,self.graphs,self.pairs)
        extra=dict(self.graphs);extra[shear.R0]=next(iter(self.graphs.values()))
        with self.assertRaises(BasisError):shear.reconcile(self.tips,extra,self.pairs)

    def test_no_repayment_and_genuine_historical_row_fingerprint(self):
        self.assertTrue(all(v["row_sha256"]==self.graphs[v["asset"]][0][v["row"]][3] for v in self.choices))
        with self.assertRaises(BasisError):shear.reconcile(self.tips,self.graphs,self.pairs|{next(iter(self.paid))})
        sample=shear.ARCHIVES[0];bind=deepcopy(self.bindings[sample]);bind["original_kernel_stdout"]["sha256"]="0"*64
        with self.assertRaises(BasisError):shear.typed_archive(ROOT,sample,bind)

    def test_olean_reference_and_exact_consumer_module(self):
        m=self.contract["modules"][0];p=ROOT/".lake/build/lib/lean"/(m.replace(".","/")+".olean")
        ref=front.lineage.stream_ref(ROOT,p);self.assertTrue(shear.binary_imports(ROOT,m,ref))
        with self.assertRaises((BasisError,RouteError)):shear.binary_imports(ROOT,m,dict(ref,sha256="0"*64))
        with self.assertRaises(BasisError):shear.current_external(ROOT,{"current_producers":{shear.NS+"PGroupBinaryTrackedSquare":{"build_id":shear.JOBS[0]["build"]}}},{},[],{})

    def test_reject_unbound_external_source_and_private_olean(self):
        base = Path("Mathlib/Tactic/Group.olean")
        source = Path("Mathlib/Tactic/Group.lean")
        parts = [base, Path(str(base)+".server"), Path(str(base)+".private")]
        selection = set(parts) | {source}
        shear.signed_external_interface(source, parts, selection)
        for missing in (source, parts[1], parts[2]):
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(BasisError, "SIGNED_EXTERNAL_INTERFACE"):
                    shear.signed_external_interface(source, parts, selection - {missing})
        with self.assertRaisesRegex(BasisError, "SIGNED_EXTERNAL_INTERFACE"):
            shear.signed_external_interface(source, parts[:2], selection)

    def test_signed_import_parent_cannot_supply_proof_edges(self):
        c=front.read_rows(ROOT,"docs/registry/base_certificates.jsonl","asset_id")
        contracts={r["asset_id"]:r for r in front.read_json(ROOT,"docs/registry/base_contracts.json")["assets"]}
        req={r["asset_id"]:r for r in self.contract["dependency_requirements"]}
        with patch.object(lineage,"validate_certificate",return_value={"status":"UNSIGNED"}):
            with self.assertRaises(BasisError):shear.import_parent(ROOT,contracts,c,req)
        wrong=dict(req);wrong[shear.R0]=dict(wrong[shear.R0],contract_sha256="0"*64)
        with self.assertRaises(BasisError):shear.import_parent(ROOT,contracts,c,wrong)

    def test_only_exact_asset_dispatches_to_new_module(self):
        import builtins
        orig=builtins.__import__
        def poison(name,*args,**kwargs):
            if name=="prime_shear_evidence":raise AssertionError("old dispatch imported the shear adapter")
            return orig(name,*args,**kwargs)
        with patch.object(builtins,"__import__",poison):
            for asset in ("R12-P02-SELF-QUOTIENT-COMPLEMENT","R12-P02-R0-CENTER-OUTSIDE-FRATTINI"):
                with self.assertRaisesRegex(RouteError,"ORIGINAL_FRONTIER_SPECIFICATION"):front.build_context(ROOT,{"asset_id":asset},{})
