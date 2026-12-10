"""Private V2 root-selection fixtures; no native run or mathematical certificate.

Only the existing native qualification seam is synthetic. Real query rendering,
signed contracts, bounded references, planning and SQLite joins run unchanged.
"""
from __future__ import annotations

import argparse
import copy
import json
import sqlite3
import unittest
from unittest.mock import patch

import ancestor_kernel as ancestor
import bounded_metadata as metadata
import build_input_manifest as inputs
import certification_observe as observe
import certification_task_contract as contracts
import main_cli
import metadata_observer_inputs as capsule
import theorem_tree_lineage as lineage
from test_ancestor_task_inputs import AncestorFixture


class CompanionRootTests(AncestorFixture):
    def setUp(self):
        super().setUp()
        self.ancestor_id += '-ROOTS'
        self.main_dir = self.root / observe._ancestor_main_directory(self.ancestor_id)
        self.main_dir.mkdir(parents=True)
        self.scope_edits = 0
        module = self.files.target
        self.primary = sorted([module + '.example', module + '.value'])
        self.roots = sorted(self.primary + [module + '.CharacterSpace', module + '.Implements'])
        self.subject['fqns'] = self.primary
        self.producer_ref = self.document('producer.json', self.producer)
        self.observer_id = 'B-observer-root-fixture'
        directory = observe.service._directory(self.observe_id, 'OBSERVE')
        observe.service._folder(self.root, directory)
        self.observer_query = metadata.query_with_companion(metadata.query(module, self.primary),
            exports=self.roots, scope_modules=metadata.local_module_scope(module,
                {name: row['imports'] for name, row in self.basis['modules'].items()}), loaded_regions=True)
        qref = observe.service._write(self.root, directory+'query.json', self.observer_query)
        source = metadata.render_source(query_value=self.observer_query,
            scope_modules=sorted(self.basis['modules'])).encode()
        source_ref = observe.service._write(self.root, directory+'bounded_inspector.lean', source, raw=True)
        binding = {**self.binding, 'query': qref, 'producer': self.producer_ref}
        refs = [source_ref, *(binding[k] for k in capsule.REFERENCE_FIELDS), self.subject['frozen_statement']]
        card = observe.service._card(self.observe_id, 'OBSERVE', source_ref['path'], directory, refs)
        card.update(lane='verification', task_class='INTEGRATION', build_class='B1',
            artifact_metadata_inputs=binding, certification_subject=self.subject,
            requires_proof_route=False, independent_verification=False)
        admission = observe.service._proposal(self.root, directory, card)
        package = {'schema': observe.PACKAGE_SCHEMA, 'task_id': self.observe_id, 'binding': binding,
            'source': source_ref, 'subject': self.subject, 'producer_build_id': self.row['build_id'],
            'admission': admission, 'mathematical_acceptance': False}
        package_ref = observe.service._write(self.root, directory+'preparation.json', package)
        stdout = observe.service._write(self.root, '.coord/build_exit/'+self.observer_id+'.stdout',
            b'fixture only; no native interval is asserted\n', raw=True)
        native = observe.service._write(self.root, '.coord/build_exit/'+self.observer_id+'.metadata.json',
            {'fixture_only': True})
        self.db = sqlite3.connect(':memory:', isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.executescript('CREATE TABLE builds(build_id TEXT,class TEXT,build_kind TEXT,state TEXT,'
            'exit_code INTEGER,validated_target TEXT,source_fingerprint TEXT,task_id TEXT,run_id TEXT);'
            'CREATE TABLE tasks(task_id TEXT,jsonl_raw TEXT);'
            'CREATE TABLE events(event_id INTEGER,event_type TEXT,agent TEXT,build_id TEXT,'
            'task_id TEXT,run_id TEXT,payload TEXT);')
        row = {'build_id':self.observer_id, 'class':'B1', 'build_kind':'LEAN_FILE', 'state':'DONE',
            'exit_code':0, 'validated_target':source_ref['path'], 'source_fingerprint':source_ref['sha256'],
            'task_id':self.observe_id, 'run_id':'RUN-OBSERVER-ROOT-FIXTURE'}
        self.db.execute('INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?)', tuple(row.values()))
        self.db.execute('INSERT INTO tasks VALUES(?,?)', (self.observe_id, json.dumps(card)))
        data = {'schema':capsule.OBSERVATION_SCHEMA, 'current':True, 'native_input_interval_qualified':True,
            'mathematical_acceptance':False, 'parent_l2_qualified':False, 'compilation_closure_qualified':False,
            'binding':binding, 'source':source_ref}
        self.payload = {'kind':'BUILD_RESULT','strict_inputs_current':True,'resource_quiescence_qualified':True,
            'verified_stdout':stdout,'verified_metadata':native,'metadata_data_observation':data}
        passed = {'event_id':10,'event_type':'BUILD_PASS','agent':'main','build_id':self.observer_id,
            'task_id':self.observe_id,'run_id':row['run_id'],'payload':inputs.canonical(self.payload).decode()}
        self.db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',tuple(passed.values()))
        actual = {'header':{'exports':self.roots},'raw_sha256':'b'*64,
            'declarations':{name:{'declaring_module':module} for name in self.roots}}
        self.context = {'producer':self.producer,'package_ref':package_ref,'package':package,
            'engineering_unpaid':[],'query':self.observer_query,'row':row,'passed':passed,
            'observed':{'verified_stdout':stdout,'verified_metadata':native},
            'metadata':{'semantic_inspection':actual,'declarations':{name:{} for name in self.roots},
                        'declaration_graph_sha256':'c'*64}}

    def prepared(self, *, root_context=None):
        limits = self.document('limits.json', self.aq['limits'])
        with patch.object(observe, '_producer', return_value=self.producer), \
             patch.object(observe, '_producer_engineering_unpaid', return_value=[]), \
             patch.object(observe, 'qualified_observe_context', return_value=root_context or self.context) as checked:
            answer = observe.prepare_ancestor_discover(self.root, self.db, task_id=self.ancestor_id,
                producer_build_id=self.row['build_id'], reader_toolchain_snapshot=self.reader_ref['path'],
                limits_path=limits['path'], root_observer_package=self.context['package_ref']['path'],
                root_observer_build_id=self.observer_id)
        checked.assert_called_once_with(self.root, self.db,
            package_path=self.context['package_ref']['path'], build_id=self.observer_id)
        package = inputs.strict_json(inputs.read_bound(self.root, answer['package']))
        card = inputs.strict_json(inputs.read_bound(self.root, answer['admission']))[0]['record']
        self.db.execute('INSERT INTO tasks VALUES(?,?)', (self.ancestor_id,json.dumps(card)))
        return answer, package, card

    def read_scope(self, package):
        return inputs.strict_json(inputs.read_bound(self.root, package['binding']['root_scope']))

    def change_scope(self, package, value):
        self.scope_edits += 1
        package['binding']['root_scope'] = observe.service._write(self.root,
            observe._ancestor_main_directory(self.ancestor_id)+'changed_root_scope_'+str(self.scope_edits)+'.json',value)

    def ledger(self, package):
        capsule.validate_ancestor_phase_ledger(self.db,self.root,package['binding'])

    def replay_prepared(self):
        answer, package, _ = self.prepared()
        query = ancestor.query_checked(inputs.strict_json(inputs.read_bound(self.root,package['binding']['query'])))
        bid, run = 'B-root-discover-fixture', 'RUN-ROOT-DISCOVER'
        self.db.execute('INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?)',
            (bid,'B1','LEAN_FILE','DONE',0,package['source']['path'],package['source']['sha256'],self.ancestor_id,run))
        stdout = observe.service._write(self.root,'.coord/build_exit/'+bid+'.stdout',b'fixture only\n',raw=True)
        data = {'schema':capsule.ANCESTOR_OBSERVATION_SCHEMA,'scope':capsule.ANCESTOR_SCOPE,'current':True,
            'binding':package['binding'],'native_input_interval_qualified':False,'mathematical_acceptance':False,
            'compilation_closure_qualified':False,'parent_l2_qualified':False,
            'reader_tcb_observation':{'schema':'LEAN_ANCESTOR_READER_TCB_OBSERVATION_V1',
                'current':True,'native_input_interval_qualified':False,'mathematical_acceptance':False}}
        raw = {'subject':{'input_profile':capsule.ANCESTOR_PROFILE,'artifact_ancestor_inputs':package['binding'],
            'ancestor_recipe':{},'ancestor_workspace':{}},'stdout':stdout,'ancestor_data_observation':data}
        native = observe.service._write(self.root,'.coord/build_exit/'+bid+'.metadata.json',raw)
        qualified={**data,'native_input_interval_qualified':True,
            'reader_tcb_observation':{**data['reader_tcb_observation'],'native_input_interval_qualified':True}}
        payload={'kind':'BUILD_RESULT','strict_inputs_current':True,'resource_quiescence_qualified':True,
            'verified_stdout':stdout,'verified_metadata':native,'ancestor_data_observation':qualified}
        self.db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',
            (20,'BUILD_PASS','main',bid,self.ancestor_id,run,json.dumps(payload)))
        parsed={'closure_sha256':'b'*64,'counts':{'declarations':4}}
        discovery={'package':package,'producer':self.producer,'query':query,'parsed':parsed,
                   'native':{'row':{'build_id':bid},'stdout':stdout}}
        snapshot={'schema':ancestor.SNAPSHOT_SCHEMA_V2,'closure_sha256':'b'*64}
        with patch.object(observe,'_ancestor_context',return_value=discovery) as actual_discovery, \
             patch.object(ancestor,'capture_inputs',return_value=snapshot), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]):
            replay = observe.prepare_ancestor_replay(self.root,self.db,task_id=self.ancestor_id+'-REPLAY',
                discovery_package=answer['package']['path'],discovery_build_id=bid)
        actual_discovery.assert_called_once_with(self.root,self.db,
            package_path=answer['package']['path'],build_id=bid,mode='DISCOVER')
        replay_package=inputs.strict_json(inputs.read_bound(self.root,replay['package']))
        return package,replay,replay_package,parsed

    def test_real_main_entry_plan_and_recipe_keep_four_roots_and_two_primary_subjects(self):
        answer,p,card = self.prepared()
        parsed = contracts.parse_task(card)
        self.assertEqual(parsed['input_binding']['schema'],capsule.ANCESTOR_ROOT_TASK_SCHEMA)
        self.assertEqual(p['subject']['fqns'],self.primary)
        query = inputs.strict_json(inputs.read_bound(self.root,p['binding']['query']))
        self.assertEqual(query['requested_roots'],self.roots)
        selected = capsule.plan(self.root,binding_value=p['binding'],build_kind='LEAN_FILE',
            target=p['source']['path'],source_fingerprint=p['source']['sha256'],environment={})
        recipe = capsule.data_api(p['binding']).execution_recipe(self.root,selected,build_id='B-roots-fixture')
        self.assertEqual(recipe['actual_command'][-3],str(self.root/p['source']['path']))
        self.assertEqual(capsule.data_api(p['binding']).REFERENCE_FIELDS,capsule.ANCESTOR_ROOT_REFERENCE_FIELDS)
        for ref in (answer['package'],answer['admission'],p['binding']['root_scope']):self.assertLess(ref['bytes'],30000)
        self.assertFalse(answer['mathematical_acceptance'])

    def test_all_root_source_raw_references_are_retained_by_actual_plan(self):
        _,p,_=self.prepared();scope=self.read_scope(p)
        selected=capsule.plan(self.root,binding_value=p['binding'],build_kind='LEAN_FILE',
            target=p['source']['path'],source_fingerprint=p['source']['sha256'],environment={})
        refs={r['path']:r['sha256'] for r in selected['files']}
        for field in ('observer_package','observer_query','observer_source','observer_stdout','observer_metadata'):
            self.assertEqual(refs[scope[field]['path']],scope[field]['sha256'])
        self.assertEqual(refs[p['binding']['root_scope']['path']],p['binding']['root_scope']['sha256'])

    def test_old_v1_keeps_primary_roots_and_exact_old_fields(self):
        with inputs.planning_paths._planning_scope():
            context=capsule.headers._reader_context(self.root,self.reader_ref)
            q=capsule.ancestor_query_from_context(self.root,producer=self.producer,setup=self.setup,
                reader_reference=self.reader_ref,context=context,limits=self.aq['limits'])
        self.assertEqual(q['requested_roots'],self.primary)
        self.assertNotIn('root_scope',self.abinding)
        self.assertEqual(capsule.ancestor_reference_fields(self.abinding),capsule.ANCESTOR_REFERENCE_FIELDS)
        self.assertIs(capsule.data_api(self.abinding),capsule.ANCESTOR_API)

    def test_cli_accepts_only_observer_pair_and_rejects_arbitrary_root_json_or_other_phase(self):
        parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command')
        main_cli.register_certification_command(sub)
        args=parser.parse_args(['certify-leaf','prepare-ancestor-discover','--root-observer-package','p.json',
                               '--root-observer-build-id','B-real'])
        self.assertEqual((args.root_observer_package,args.root_observer_build_id),('p.json','B-real'))
        with self.assertRaises(SystemExit),patch('sys.stderr'):
            parser.parse_args(['certify-leaf','prepare-ancestor-discover','--root-scope','fake.json'])
        args.phase='qualify-observe'
        with patch.object(observe,'connect_read_only') as db:
            self.assertEqual(observe.cmd_certify_leaf(args),1);db.assert_not_called()

    def test_missing_observer_pair_and_worker_actor_do_not_reach_qualification(self):
        limits=self.document('limits.json',self.aq['limits'])
        with patch.object(observe,'_producer',return_value=self.producer), \
             patch.object(observe,'qualified_observe_context') as real:
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_OBSERVER_PAIR'):
                observe.prepare_ancestor_discover(self.root,self.db,task_id=self.ancestor_id,
                    producer_build_id=self.row['build_id'],reader_toolchain_snapshot=self.reader_ref['path'],
                    limits_path=limits['path'],root_observer_package='fake.json')
            real.assert_not_called()
        args=argparse.Namespace(phase='prepare-ancestor-discover',actor='worker',_control_plane='worker',
            root_observer_package='p.json',root_observer_build_id='B-real')
        with patch.object(observe,'connect_read_only') as db:
            self.assertEqual(observe.cmd_certify_leaf(args),1);db.assert_not_called()

    def test_failed_native_or_incomplete_raw_cannot_create_a_root_package(self):
        limits=self.document('limits.json',self.aq['limits'])
        for reason in ('LATEST_MAIN_BUILD_FAILED','METADATA_FILE_MISSING','INCOMPLETE_INSPECTION'):
            with patch.object(observe,'_producer',return_value=self.producer), \
                 patch.object(observe,'qualified_observe_context',side_effect=ValueError(reason)) as real:
                with self.assertRaisesRegex(ValueError,reason):
                    observe.prepare_ancestor_discover(self.root,self.db,task_id=self.ancestor_id,
                        producer_build_id=self.row['build_id'],reader_toolchain_snapshot=self.reader_ref['path'],
                        limits_path=limits['path'],root_observer_package=self.context['package_ref']['path'],
                        root_observer_build_id=self.observer_id)
                real.assert_called_once()
        self.assertFalse((self.root/observe.service._directory(self.ancestor_id,'ANCESTOR')/'preparation.json').exists())

    def test_cross_b2_or_changed_frozen_subject_is_rejected_before_writes(self):
        for change in ('build','frozen','asset'):
            context=copy.deepcopy(self.context)
            if change=='build':context['producer']['build']['build_id']='B-different'
            elif change=='frozen':context['producer']['subject']['frozen_statement']['sha256']='f'*64
            else:context['producer']['subject']['asset_id']='DIFFERENT-ASSET'
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_SAME_PRODUCER'):
                self.prepared(root_context=context)

    def test_actual_companion_exports_origins_and_declaration_presence_are_required(self):
        for change in ('exports','module','missing','no_companion'):
            context=copy.deepcopy(self.context)
            actual=context['metadata']['semantic_inspection']
            if change=='exports':actual['header']['exports']=self.primary
            elif change=='module':actual['declarations'][self.roots[0]]['declaring_module']='Other.Module'
            elif change=='missing':actual['declarations'].pop(self.roots[0])
            else:context['metadata'].pop('semantic_inspection')
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_ACTUAL_EXPORT'):
                self.prepared(root_context=context)

    def test_producer_engineering_debt_is_not_hidden_by_a_successful_companion(self):
        context=copy.deepcopy(self.context);context['engineering_unpaid']=[{'receipt':{'path':'unpaid.json'}}]
        with self.assertRaisesRegex(ValueError,'ENGINEERING_ERROR:PRODUCER_ENGINEERING_UNPAID'):
            self.prepared(root_context=context)

    def test_wrong_main_actor_task_run_and_event_type_fail_real_ledger_join(self):
        _,p,_=self.prepared();self.ledger(p);original=self.read_scope(p)
        for field,bad in [('agent','worker'),('task_id','OTHER'),('run_id','OTHER'),('event_type','BUILD_FAIL')]:
            saved=self.db.execute('SELECT '+field+' FROM events WHERE event_id=10').fetchone()[0]
            self.db.execute('UPDATE events SET '+field+'=? WHERE event_id=10',(bad,))
            changed=copy.deepcopy(original)
            row=dict(self.db.execute('SELECT * FROM events WHERE event_id=10').fetchone())
            changed['observer_main_pass']['row_sha256']=metadata.codec.digest(row)
            self.change_scope(p,changed)
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_REAL_MAIN_PASS'):self.ledger(p)
            self.db.execute('UPDATE events SET '+field+'=? WHERE event_id=10',(saved,))

    def test_later_fail_and_unqualified_supersede_old_main_pass(self):
        _,p,_=self.prepared()
        for kind,payload in [('BUILD_FAIL',{'kind':'BUILD_RESULT'}),('PROGRESS',{'kind':'BUILD_RESULT_UNQUALIFIED'})]:
            self.db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',
                (11,kind,'main',self.observer_id,self.observe_id,self.context['row']['run_id'],json.dumps(payload)))
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_REAL_MAIN_PASS'):self.ledger(p)
            self.db.execute('DELETE FROM events WHERE event_id=11')

    def test_exit_zero_but_failed_build_and_missing_metadata_remain_rejected(self):
        _,p,_=self.prepared()
        self.db.execute("UPDATE builds SET state='FAILED',exit_code=0")
        with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_REAL_BUILD'):self.ledger(p)
        self.db.execute("UPDATE builds SET state='DONE'")
        (self.root/self.context['observed']['verified_metadata']['path']).unlink()
        with self.assertRaises((ValueError,OSError)):
            capsule.plan(self.root,binding_value=p['binding'],build_kind='LEAN_FILE',
                target=p['source']['path'],source_fingerprint=p['source']['sha256'],environment={})

    def test_missing_critical_extra_root_and_root_order_edits_fail_exact_exports(self):
        _,p,_=self.prepared();original=self.read_scope(p)
        for roots in (self.primary,self.roots+[self.files.target+'.unobserved'],list(reversed(self.roots))):
            changed={**original,'roots':roots};self.change_scope(p,changed)
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_EXACT_EXPORTS'):
                capsule.ancestor_requested_roots(self.root,p['binding'],self.producer)

    def test_forged_paid_fields_and_caller_root_scope_location_are_rejected(self):
        _,p,_=self.prepared();scope=self.read_scope(p)
        self.change_scope(p,{**scope,'qualified':True})
        with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_SCOPE_FIELDS'):self.ledger(p)
        p['binding']['root_scope']=self.document('caller_roots.json',scope)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_MAIN_PROTECTED_REFERENCE'):self.ledger(p)

    def test_signed_contract_must_pin_root_scope_and_v1_cannot_carry_v2_field(self):
        _,p,card=self.prepared();path=p['binding']['root_scope']['path']
        for field in ('read_set','source_bindings'):
            bad=copy.deepcopy(card)
            bad[field]=[x for x in bad[field] if (x if type(x) is str else x['path'])!=path]
            reason = 'SOURCE_PIN_READ_OR_DUPLICATE' if field == 'read_set' else 'EXACT_SIGNED_INPUTS'
            with self.assertRaisesRegex(ValueError,reason):contracts.parse_task(bad)
        bad={**p['binding'],'schema':capsule.ANCESTOR_TASK_SCHEMA}
        with self.assertRaisesRegex(ValueError,'ANCESTOR_BINDING_FIELDS'):capsule.ancestor_binding(bad)

    def test_package_consumption_requalifies_real_observer_and_compares_all_root_data(self):
        answer,p,_=self.prepared()
        with patch.object(capsule,'validate_producer_ledger',return_value=self.producer), \
             patch.object(observe,'qualified_observe_context',return_value=self.context) as real:
            observe._read_ancestor_package(self.root,self.db,answer['package']['path'])
            real.assert_called_once()
        changed=copy.deepcopy(self.context);changed['metadata']['declaration_graph_sha256']='e'*64
        with patch.object(capsule,'validate_producer_ledger',return_value=self.producer), \
             patch.object(observe,'qualified_observe_context',return_value=changed):
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_QUALIFIED_SOURCE_CHANGED'):
                observe._read_ancestor_package(self.root,self.db,answer['package']['path'])

    def test_main_raw_binding_and_actual_task_pins_cannot_be_substituted(self):
        _,p,_=self.prepared();scope=self.read_scope(p)
        for field in ('observer_stdout','observer_metadata'):
            changed=copy.deepcopy(scope);changed[field]['sha256']='d'*64;self.change_scope(p,changed)
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_REAL_MAIN_PASS'):self.ledger(p)
        self.change_scope(p,scope)
        card=json.loads(self.db.execute('SELECT jsonl_raw FROM tasks WHERE task_id=?',(self.observe_id,)).fetchone()[0])
        card['source_bindings']=card['source_bindings'][:-1]
        self.db.execute('UPDATE tasks SET jsonl_raw=? WHERE task_id=?',(json.dumps(card),self.observe_id))
        with self.assertRaisesRegex(ValueError,'ANCESTOR_ROOT_ACTUAL_FROZEN_PIN'):self.ledger(p)

    def test_query_root_edits_cannot_bypass_complete_planner_reconstruction(self):
        _,p,_=self.prepared()
        q=inputs.strict_json(inputs.read_bound(self.root,p['binding']['query']))
        q['requested_roots']=self.primary
        p['binding']['query']=observe.service._write(self.root,
            observe._ancestor_main_directory(self.ancestor_id)+'changed_query.json',q)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_COMPLETE_PRODUCER_QUERY'):
            capsule.plan(self.root,binding_value=p['binding'],build_kind='LEAN_FILE',
                target=p['source']['path'],source_fingerprint=p['source']['sha256'],environment={})

    def test_replay_domain_cannot_shrink_roots_even_with_a_new_before_reference(self):
        _,p,_=self.prepared();binding=p['binding']
        q=inputs.strict_json(inputs.read_bound(self.root,binding['query']))
        before=self.main_document('root_before.json',{'schema':ancestor.SNAPSHOT_SCHEMA_V2,'closure_sha256':'b'*64})
        phase={'schema':capsule.ANCESTOR_PHASE_SCHEMA,'mode':'REPLAY','discovery_build_id':'B-root-discover',
            'discovery_query':binding['query'],'discovery_target':p['source'],
            'discovery_stdout':{'path':'.coord/build_exit/B-root-discover.stdout','bytes':1,'sha256':'a'*64},'before':before}
        binding['phase_context']=self.main_document('root_replay_phase.json',phase)
        replay={**q,'mode':'REPLAY','expected_closure_sha256':'b'*64,'before_snapshot_sha256':before['sha256']}
        capsule.ancestor_phase_context(self.root,binding,replay)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_REPLAY_DOMAIN_CHANGED'):
            capsule.ancestor_phase_context(self.root,binding,{**replay,'requested_roots':self.primary})

    def test_final_asset_exact_root_guard_does_not_accept_a_subset_closure_claim(self):
        contract={'declarations':self.primary,'critical_declarations':sorted(set(self.roots)-set(self.primary))}
        result={'schema':'BOUNDED_ANCESTOR_KERNEL_VALIDATED_V1','requested_roots':self.primary,
            'fresh_kernel_replay':True,'complete_required_ancestor_acceptance':True,
            'scope':'EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE','imported_extras_paid':False}
        with patch.object(ancestor,'validate_result',return_value=result):
            with self.assertRaisesRegex(ValueError,'REAL_EXACT_ANCESTOR_KERNEL_RESULT'):
                lineage._current_kernel(self.root,contract,{'ancestor_kernel':{}},{},{},{})

    def test_real_replay_preparation_inherits_exact_root_scope_and_complete_query(self):
        original,answer,package,_=self.replay_prepared()
        self.assertEqual(package['binding']['root_scope'],original['binding']['root_scope'])
        self.assertEqual(package['binding']['schema'],capsule.ANCESTOR_ROOT_TASK_SCHEMA)
        query=inputs.strict_json(inputs.read_bound(self.root,package['binding']['query']))
        self.assertEqual(query['requested_roots'],self.roots)
        self.assertEqual(query['mode'],'REPLAY')
        self.assertFalse(answer['ancestor_kernel_qualified'])
        self.ledger(package)

    def test_replay_rejects_new_root_scope_reference_even_when_content_is_equal(self):
        _,_,package,_=self.replay_prepared()
        scope=self.read_scope(package)
        self.change_scope(package,scope)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_DISCOVERY_PRODUCER_CHANGED'):
            self.ledger(package)

    def test_replay_issuance_uses_original_validator_and_requires_all_four_roots(self):
        _,answer,package,parsed=self.replay_prepared()
        phase=inputs.strict_json(inputs.read_bound(self.root,package['binding']['phase_context']))
        directory=observe.service._directory(package['task_id'],'ANCESTOR')
        context={'package':package,'producer':self.producer,'phase':phase,'parsed':parsed,
            'reference':answer['package'],'directory':directory,
            'native':{'stdout':phase['discovery_stdout'],'build_pass_event':{'event_id':25}}}
        snapshot={'schema':ancestor.SNAPSHOT_SCHEMA_V2,'closure_sha256':'b'*64}
        rejected={'fresh_kernel_replay':True,'complete_required_ancestor_acceptance':True,
            'requested_roots':self.primary,'closure_sha256':'b'*64}
        with patch.object(observe,'_ancestor_context',return_value=context), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]), \
             patch.object(ancestor,'capture_inputs',return_value=snapshot), \
             patch.object(ancestor,'validate_result',return_value=rejected) as validator:
            with self.assertRaisesRegex(ValueError,'ANCESTOR_ORIGINAL_FINAL_VALIDATOR'):
                observe.qualify_ancestor_replay(self.root,self.db,package_path=answer['package']['path'],build_id='B-replay')
            self.assertTrue(validator.call_args.kwargs['strict_issuance'])
        self.assertFalse((self.root/directory/'result.json').exists())
        with patch.object(observe,'_ancestor_context',return_value=context), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]), \
             patch.object(ancestor,'capture_inputs') as capture, \
             patch.object(ancestor,'validate_result',return_value={**rejected,'requested_roots':self.roots}):
            result=observe.qualify_ancestor_replay(self.root,self.db,package_path=answer['package']['path'],build_id='B-replay')
            capture.assert_not_called()
        self.assertTrue(result['ancestor_kernel_qualified'])
        self.assertFalse(result['mathematical_acceptance'])


if __name__ == '__main__':
    unittest.main()
