"""Bounded compatibility and tamper cases. No Lean executable or build controller."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import asset_original_frontier_r12 as front
import theorem_tree_lineage as lineage
import asset_section9_history_r12 as hist
import asset_section9_native_r12 as native
import asset_section9_owners_r12 as owners
from basis_inventory import BasisError, canonical_hash


def ordinary():
    return {'checked':[{'name':'t','module':'M','kind':'theorem','type_nodes':1,'body_nodes':1,
            'wrong_value_decl_type_mismatch':True,'edges':[[0,False,True]]}],'edges_dictionary':[['p','P']]}


def toy_archive(module):
    def row(i,name,paths):
        return [i,name,[['s',name]],0,'theorem',[],paths,[],[i],[],None,[],True,1,True,True,True]
    table={1:row(1,'parent',[2]),2:row(2,'Function.onFun.eq_1',[])}
    mods={0:'M',1:module};table[2][3]=1
    return mods,table,{('parent','M'):1,('Function.onFun.eq_1',module):2},{1:'one',2:'two'},{}


class BoundaryTests(unittest.TestCase):
    def test_original_public_schema_remains(self):
        self.assertEqual(front.SPEC_SCHEMA,'CURRENT_ORIGINAL_FRONTIER_SPECIFICATION_V1')
        self.assertEqual(set(front.PROGRAMS),{'R12-P02-SELF-QUOTIENT-COMPLEMENT','R12-P02-R0-CENTER-OUTSIDE-FRATTINI'})

    def test_compact_incidence(self):
        self.assertEqual(native.ordinary(ordinary(),True)['t']['edges'],[['p','P',False,True]])

    def test_wrong_proof_type_mismatch_is_required_per_row(self):
        x=ordinary();x['checked'][0]['wrong_value_decl_type_mismatch']=False
        with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_false_body_presence_is_rejected(self):
        x=ordinary();x['checked'][0]['edges']=[[0,False,False]]
        with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_index_bool_is_not_an_integer_position(self):
        x=ordinary();x['checked'][0]['edges']=[[False,False,True]]
        with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_recursor_cannot_enter_as_a_theorem_or_definition(self):
        x=ordinary();x['checked'][0]['kind']='recursor'
        with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_outside_declared_dictionary(self):
        x=ordinary();x['checked'][0]['edges']=[[1,True,False]]
        with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_unused_or_duplicated_origin(self):
        for p in (['extra','E'],['p','P']):
            x=ordinary();x['edges_dictionary'].append(p)
            with self.assertRaises(BasisError):native.ordinary(x,True)

    def test_false_original_status(self):
        x=ordinary()['checked'][0];x['status']='OPEN';x['edges']=[['p','P',False,True]]
        with self.assertRaises(BasisError):native.ordinary({'checked_or_open':[x]},False)

    def test_require_two_actual_owner_lookups(self):
        with self.assertRaises(BasisError): hist.actual_cutoffs(set(),dict.fromkeys(hist.PARENTS,{}),set(),{})

    def test_compare_but_do_not_synthesize_an_owner_edge(self):
        w=hist.OWNERS['Function.onFun.eq_1'][0]
        a=toy_archive(w);b=toy_archive('Mathlib.Algebra.BigOperators.Group.Finset.Basic')
        sa,original_a=hist.record_signatures(a,1,hist.OWNERS)
        sb,original_b=hist.record_signatures(b,1,hist.OWNERS)
        self.assertEqual(sa,sb);self.assertNotEqual(original_a,original_b)

    def test_unrelated_third_owner_cannot_be_normalized(self):
        a=toy_archive('Mathlib.Unwitnessed.Body')
        with self.assertRaises(BasisError):hist.record_signatures(a,1,hist.OWNERS)

    def test_different_typed_edge_rejects_across_origins(self):
        a=toy_archive(hist.OWNERS['Function.onFun.eq_1'][0]);b=copy.deepcopy(a)
        b[1][1][5],b[1][1][6]=b[1][1][6],[]
        self.assertNotEqual(hist.record_signatures(a,1,hist.OWNERS)[0],hist.record_signatures(b,1,hist.OWNERS)[0])

    def test_inductive_metadata_cannot_be_lost(self):
        a=toy_archive(hist.OWNERS['Function.onFun.eq_1'][0]);b=copy.deepcopy(a)
        b[1][1][8]=[]
        self.assertNotEqual(hist.record_signatures(a,1,hist.OWNERS)[0],hist.record_signatures(b,1,hist.OWNERS)[0])

    def test_new_schema_with_bad_stage_is_rejected_before_io(self):
        with self.assertRaises(BasisError):
            native.current_graph(Path('.'),{'original_ordinary_and_structural_stages':[]},None,{})

    def test_checked_generator_cannot_be_a_self_reported_declaration(self):
        x={'declared_group_count':5,'rows':[{}]*5,'signed_generator_manifest_sha256':'0'*64}
        with self.assertRaises(BasisError):native.checked_groups(x,{})

    def test_bad_object_region_outside_all_facets(self):
        with self.assertRaises((ValueError,BasisError)):
            owners.module_object([(0x10000,0x10008,b'12345678',0x10000)],'t',imports=True)

    def test_unchanged_protected_dispatch_rejects_unregistered_s9_identifier(self):
        source=Path(lineage.__file__).read_text('utf8')
        self.assertIn('contract["asset_id"] == "R12-P02-SELF-UPPER-RESTRICTION"',source)
        with self.assertRaises(BasisError):
            front.load_context(Path('.'),{'asset_id':hist.ASSET},{'path':'unprotected.json'})

    def test_competing_theorem_origins_have_distinct_current_winners(self):
        self.assertEqual(set(owners.FAMILIES),set(hist.OWNERS))
        for name,(module,index) in hist.OWNERS.items():
            self.assertIn(module,owners.FAMILIES[name]);self.assertIs(type(index),int)
            self.assertEqual(len(owners.FAMILIES[name]),2)


class OriginalWireCases(unittest.TestCase):
    """Read-only targeted cases use the actual bound archives and one existing structural stdout."""
    @classmethod
    def setUpClass(cls):
        cls.root=Path.cwd()
        from basis_inventory import read_rows
        rows=read_rows(cls.root,'docs/registry/base_certificates.jsonl','asset_id')
        cls.graphs={}
        for asset in hist.PARENTS:
            ref=rows[asset]['acceptance']
            acc=front.lineage_reads.protected_json(cls.root,ref)
            env=front.lineage_reads.protected_json(cls.root,acc['environment_evidence'])['environment']
            deps=front.lineage_reads.protected_json(cls.root,acc['dependency_evidence'])
            path='.coord/build_exit/'+env['lineage']['kernel_build']['build_id']+'.stdout'
            raw=next(r for r in deps['raw_evidence'] if r['path']==path)
            cls.graphs[asset]=hist.archive_rows(cls.root,asset,raw)
            if asset==hist.R7:cls.r7=raw
        cls.groups=json.loads((cls.root/'.coord/build_exit/B-20261119T151316Z-f24bcd92.stdout').read_bytes().partition(b' ')[2])

    def test_r7_long_wire_is_required_and_authenticated(self):
        from tempfile import TemporaryDirectory
        src=(self.root/self.r7['path']).read_bytes().splitlines()[0]
        self.assertTrue(src.startswith(b'FPG_ANCESTOR_V1 '))
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/'r7.stdout';p.write_bytes(src.replace(b'FPG_ANCESTOR_V1 ',b'FPG_ANCESTOR_COMPACT_V1 ',1)+b'\n')
            with self.assertRaises(BasisError):hist.archive_rows(Path(tmp),hist.R7,dict(self.r7,path=p.name))
        with self.assertRaises(BasisError):hist.archive_rows(self.root,hist.R7,dict(self.r7,sha256='0'*64))

    def test_every_actual_recursor_rejects_a_bad_counter_or_negative_control(self):
        original=native.checked_groups(self.groups,self.graphs)
        self.assertEqual(len(original),5)
        for index,group in enumerate(self.groups['rows']):
            for modify in ('K','rule_fields','wrong_constructor_error','rule_ctor','rule_rhs'):
                with self.subTest(family=group['family'],case=modify):
                    value=copy.deepcopy(self.groups)
                    row=value['rows'][index]
                    if modify=='K':row[modify]=True
                    elif modify=='rule_fields':row[modify]+=1
                    elif modify=='rule_rhs':row[modify]=row['inductive_type']
                    else:row[modify]='wrong'
                    with self.assertRaises(BasisError):native.checked_groups(value,self.graphs)

    def test_five_concrete_joins_require_the_winning_original_row(self):
        m1='R11-P02-M1-KERNEL-CYCLIC'
        cases=[('Finset.pairwiseDisjoint_map_sigmaMk','Mathlib.Data.Finset.Sigma',a) for a in (m1,hist.R7)]
        for n,m in [('_private.Mathlib.Data.Finsupp.Single.0.Finsupp.update_self._proof_1_1','Mathlib.Data.Finsupp.Single'),
                     ('_private.Mathlib.Logic.Equiv.Defs.0.Equiv.eq_symm_apply._proof_1_2','Mathlib.Logic.Equiv.Defs'),
                     ('_private.Mathlib.Logic.Equiv.Defs.0.Equiv.symm_apply_eq._proof_1_2','Mathlib.Logic.Equiv.Defs')]:
            cases.append((n,m,hist.R7))
        for n,m,loser in cases:
            with self.subTest(name=n,source=loser):
                opts={a:(g[2][n,m],hist.immediate(g,g[2][n,m])) for a,g in self.graphs.items() if (n,m) in g[2]}
                sizes={a:len(g[2]) for a,g in self.graphs.items()}
                self.assertEqual(hist.current_compatible_archive(opts,hist.OWNERS,sizes),hist.UPPER)
                with self.assertRaises(BasisError):
                    hist.current_compatible_archive({loser:opts[loser]},hist.OWNERS,sizes)

    def test_actual_R6_module_and_changed_olean_rejected(self):
        module='FinitePGroups.FrontierR4.PGroupNativeInflationRestriction'
        ref={'path':'.lake/build/lib/lean/'+module.replace('.','/')+'.olean','bytes':1271880,
             'sha256':'54399baa933a818dbd2fb5540fb67a2075527d7797aeafc49275e0f189e672ef'}
        imports=owners.binary_imports(self.root,module,ref)
        self.assertEqual([x['module'] for x in imports],['Init','Init','FinitePGroups.FrontierR4.PGroupM1Subgroup',
                         'Mathlib.RepresentationTheory.Homological.GroupCohomology.Functoriality','Mathlib.GroupTheory.QuotientGroup.Finite'])
        self.assertEqual([x['meta'] for x in imports],[False,True,False,False,False])
        self.assertTrue(all(x['exported'] and not x['import_all'] for x in imports))
        with self.assertRaises((BasisError,ValueError)):owners.binary_imports(self.root,module,dict(ref,sha256='f'*64))

if __name__=='__main__':
    unittest.main()
