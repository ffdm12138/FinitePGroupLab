"""Finite synthetic authority fixtures, never mathematical or deletion evidence."""
from pathlib import Path
from datetime import datetime,timezone,timedelta
from unittest import mock
import argparse,contextlib,io as textio,json,sqlite3,tempfile,unittest
import arch7_acceptance as gate
import arch7_history as history
import stage_policy as stage
from store import connect


class Fixture:
    def __init__(self,root,*,accepted=True,legacy=False):
        self.root=root;self.db=root/'.coord/state.sqlite';self.conn=connect(self.db,root)
        self.conn.row_factory=sqlite3.Row
        self.base=datetime.now(timezone.utc)-timedelta(minutes=2)
        self.identity={'task_id':'TASK-ARCHITECTURE-SYNTHETIC','run_id':'RUN-SYNTHETIC','worker_id':'SYNTHETIC',
                       'lease_id':'SYNTHETIC-NOT-A-CREDENTIAL','fencing_generation':0,'attempt_id':'SYNTHETIC-ATTEMPT'}
        for rel in (stage.CONTRACT,stage.REQUIREMENTS):self.write(rel,b'REQ-FPG-034 synthetic contract')
        self.bindings={};self.data={};self.calls=0
        self.phase('arch2',2,{'unpaid':[],'whole_environment_qualified':False})
        self.phase('arch3',3,{})
        source=self.write('work/synthetic_library/item.py',b'# synthetic cache source; never executed\n')
        self.preserved={'source':[source]}
        organization={'schema':'MATHEMATICAL_DOCUMENTATION_COVERAGE_V1','status':'PASS','module_denominator':1,
            'module_inventory':[{'module':'Synthetic.Only','path':'FinitePGroups/Synthetic.lean','mathematical_debt':['UNPAID']}],
            'unorganized_items':[],'discharged_mathematical_obligations':[]}
        self.organization=organization
        install=self.ref('synthetic_install.json',{'schema':'SYNTHETIC_INSTALL','note':'unit fixture only'})
        self.phase('arch4',4,{'current_documentation_validation':self.ref('documentation.json',organization),
            'migration_batches':[{'installation':install,'checks':install}], 'organization_unpaid':[],
            'protected_sources':[source]})
        commands={n:self.command(n,5,6) for n in ('doctor','resume','docs','journal_tests','stage_tests')}
        self.phase('arch5',8,{'commands':commands})
        candidate={'path':'work/synthetic_library/__pycache__/item.cpython-311.pyc','bytes':3,'sha256':gate.io.hashlib.sha256(b'pyc').hexdigest(),'source':source}
        self.candidate=candidate
        reproduction=self.ref('reproduction.json',{'schema':'R11_MAIN_BYTECODE_REPRODUCIBILITY_PREPARATION_V2','actor':'main','files_deleted':0,
            'summary':{'candidate_count':1,'exactly_reproducible':1},'entries':[{**candidate,'compile_only_no_code_execution':True,
                'exact_byte_reproducible':True,'exact_regenerated_sha256':candidate['sha256']}]})
        reference=self.ref('references.json',{'schema':'R11_MAIN_CACHE_REFERENCE_PREPARATION_V1','candidate_reproducibility':reproduction,
            'references':[],'racy_documents':[],'current_git_tracked_candidates':[]})
        manifest=self.ref('manifest.json',{'schema':'R11_MAIN_EXACT_REGENERABLE_DELETE_MANIFEST_V1','actor':'main',
            'candidate_count':1,'allowed_historical_library_prefixes':['work/synthetic_library/'],
            'entries':[candidate],'reproducibility':reproduction,'bounded_reference_check':reference})
        dry=self.ref('dry.json',{'schema':'R11_MAIN_ARCH6_DRY_RUN_V1','decision':'DRY_RUN_PASS','exact_manifest':manifest,
            'reference_check':reference,'failures':[],'checked_paths':[candidate['path']],'finished_at_utc':self.t(8.2)})
        activity=self.ref('activity.json',{'schema':'R11_MAIN_ARCH6_ACTIVITY_CHECK_V1','decision':'PASS','selected_prefixes':['work/synthetic_library/'],
            'active_uses':[],'running_builds':[],'observed_at_utc':self.t(8.5)})
        authorization=self.event('PROGRESS',9,{'kind':'R11_ARCH6_DELETION_AUTHORIZATION_V1','manifest':manifest,'dry_run':dry,'execution_context':self.identity})
        self.phase('deletion',12,{'exact_manifest':manifest,'dry_run':dry,'activity_check':activity,
            'authorization_event':authorization,'started_at_utc':self.t(10),'finished_at_utc':self.t(11),
            'results':[{'path':candidate['path'],'before_sha256':candidate['sha256'],'bytes':3,'source_ref':source,'actual_deleted':True,'absence_verified':True}],
            'counts':{'deleted':1,'held':0,'failed':0},'preserved_inputs':self.preserved,
            'hold_inputs':[{'path':'work/sensitive-never-read','category':'UNKNOWN_METADATA_ONLY'}],
            'actual_commands':[self.command('delete',10,11)]})
        wait=self.write('.coord/build_exit/B-SYNTHETIC.ordinary.wait.json',json.dumps({'schema':'ORDINARY_LEAN_ORIGINAL_WAIT_V2',
            'actual_child_exit_code':0,'basis':'ORIGINAL_POPEN_WAIT','returncode_kind':'ACTUAL_CHILD_EXIT'}).encode())
        resource=self.write('.coord/build_exit/B-SYNTHETIC.resources.json',b'{"schema":"SYNTHETIC_FIXTURE_NOT_NATIVE"}')
        resource_observation={'binding':resource,'reason':None,'owned_descendants_quiescent':True}
        stdout=self.write('.coord/build_exit/B-SYNTHETIC.stdout',b'SYNTHETIC_NO_NATIVE_EXECUTION')
        native_payload={'kind':'BUILD_RESULT','actual_process_exit_code':0,'resource_lock_released':True,
                        'resource_quiescence_qualified':True,'ordinary_lean_original_wait':wait,'resource_observation':resource_observation}
        native_event=self.event('BUILD_PASS',15,native_payload,agent='',build_id='B-SYNTHETIC')
        self.conn.execute("INSERT INTO builds(build_id,class,cost,state,target_key,cmd,created_at,tokens,exit_code,build_kind,task_id,run_id,started_at,finished_at,command_origin,command_template_version,source_fingerprint,provenance_status,validated_target) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ('B-SYNTHETIC','B1',1,'DONE','SYNTHETIC','[]',self.t(13),0,0,'LEAN_FILE',self.identity['task_id'],self.identity['run_id'],self.t(13),self.t(14),
             'MAIN_CANONICAL_BUILDER','BUILD_INTENT_V1','synthetic-not-a-proof','MAIN_STRUCTURED_VALIDATED','work/synthetic.lean'))
        asset={'schema':'CURRENT_MATH_ASSET_CHECK_V2','asset_id':'SYNTHETIC-UNPAID-IN-PRODUCTION','profile':'CURRENT_MATH_ASSET_V2',
            'contract_sha256':'a'*64,'scope_sha256':'b'*64,'asset_reuse_ready':True,'blockers':[],
            'full_thesis_claim_allowed':False,'current_asset_evidence':{'complete_required_ancestor_acceptance':True}}
        selected={k:asset[k] for k in ('asset_id','profile','contract_sha256','scope_sha256')}
        self.paid={'asset_check':asset,'native_build_id':'B-SYNTHETIC','native_event':native_event,'original_wait':wait,
            'resource_observation':resource_observation,'stdout':stdout,'local_declaration_count':2,
            'actual_consumer_dependencies':[{'actual_body_dependency_path':['Synthetic.Consumer','Synthetic.Parent']}],
            'new_ancestor_replay_performed':False,'controller_drift':[]}
        self.phase('post_delete',17,{'commands':{n:self.command(n,15.2,16) for n in ('doctor','resume','docs')},
            'inspection':{'build_id':'B-SYNTHETIC'},'selected_asset':selected,'preserved_inputs':self.preserved})
        schema = history.LEGACY_SCHEMA if legacy else gate.SCHEMA
        self.authorization_kind = history.LEGACY_AUTH if legacy else gate.AUTH
        implementations = history.LEGACY_IMPLEMENTATIONS if legacy else gate.IMPLEMENTATIONS
        self.request={'schema':schema,'issued_at':self.t(18),'expires_at':self.t(3600),
            'execution_context':self.identity,'output':gate.OUTPUT,
            'implementation_refs':[{'path':p,'bytes':0,'sha256':'0'*64} for p in sorted(implementations)],
            'predecessors':{k:self.bindings[k] for k in ('arch2','arch3','arch4','arch5')},
            'deletion':self.bindings['deletion'],'post_delete':self.bindings['post_delete']}
        self.request_ref=self.ref('request.json',self.request)
        self.auth_id=self.event('PROGRESS',19,{'kind':self.authorization_kind,'request':self.request_ref,'execution_context':self.identity})
        self.auth={'event_id':self.auth_id,'row_sha256':gate.io.digest(gate.event(self.conn,self.auth_id))}
        chain=gate.phase_chain(self.root,self.conn,self.request)
        after4=gate.io.instant(chain['arch4']['event']['ts']);after=gate.io.instant(self.t(11))
        self.verification={'schema':gate.VERIFICATION,'organization':organization,
            'structure':{'doctor':gate.doctor(root,commands['doctor'],after=after4),'resume':gate.resume(root,commands['resume'],after=after4)},
            'deletion':gate.deletion(root,self.conn,chain['deletion']),
            'post_delete':{'doctor':gate.doctor(root,self.data['post_delete']['commands']['doctor'],after=after),
                           'resume':gate.resume(root,self.data['post_delete']['commands']['resume'],after=after)},
            'current_math_at_issuance':self.paid,'historical_engineering_only':True,
            'all_registry_mathematics_qualified':False,'later_mathematical_consumption_requires_current_certificate':True}
        self.receipt={'schema':gate.RESULT,'decision':'ARCH7_FINAL_ACCEPTED','scope_kind':gate.SCOPE,'stage_transition':gate.TRANSITION,
            'issued_at_utc':self.t(20),'request':self.request_ref,'authorization':self.auth,'execution_context':self.identity,
            'implementation_refs':self.request['implementation_refs'],'verification':self.verification,'P02_FULLY_CERTIFIED':False,'stage_c_authorized':False}
        if accepted:self.accept()
        self.conn.commit()

    def t(self,n):return (self.base+timedelta(seconds=n)).isoformat()
    def write(self,path,raw):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);return gate.io.reference(self.root,path)
    def ref(self,name,value):return self.write(gate.MAIN+name,json.dumps(value,sort_keys=True).encode())
    def event(self,kind,n,payload,*,agent='main',build_id=''):
        cursor=self.conn.execute('INSERT INTO events(ts,event_type,task_id,run_id,agent,build_id,payload) VALUES(?,?,?,?,?,?,?)',
            (self.t(n),kind,self.identity['task_id'],self.identity['run_id'],agent,build_id,json.dumps(payload,sort_keys=True)))
        return cursor.lastrowid
    def phase(self,name,n,extra):
        schema,decision,kind,filename=gate.PHASES[name]
        value={'schema':schema,'decision':decision,'actor':'main','issued_at_utc':self.t(n),'execution_context':self.identity,**extra}
        payload={'kind':kind,'decision':decision,'stage_transition':'NONE'}
        if self.bindings:
            previous=list(self.bindings)[-1];value['predecessor']={**self.bindings[previous],'decision':gate.PHASES[previous][1]}
            payload['predecessor_event']=self.bindings[previous]['event_id']
        reference=self.ref(filename,value);payload['receipt']=reference
        self.bindings[name]={'receipt':reference,'event_id':self.event('PROGRESS',n,payload)};self.data[name]=value
    def command(self,label,start,end):
        if label=='doctor':
            argv=['python','coord.py','doctor'];body='\n'.join(k+'='+v for k,v in {'DOCTOR':'OK','DOCTOR_FAIL':'0','SHARED_INTEGRITY':'PASS',
                'LAKE_MAX_CAPACITY':'1','LAKE_EFFECTIVE_CAPACITY':'1','BUILD_TOKENS_USED':'0','GHOST_RUNNING_BUILDS':'0',
                'STALE_LIVE_TASKS':'0','WORKER_MESSAGE_PLANE_ENTRYPOINT':'PASS','CORE_GATES_ROLE':'LEGACY_NON_CERTIFYING'}.items())
        elif label=='resume':
            argv=['python','tools/coordinator/resume_readiness.py','--json'];body=json.dumps({'schema':'FINITE_P_GROUP_SAFE_RESUME_GATE_V1',
                'observed_at_utc':self.t(end),'read_only':True,'production_writes':0,'stale_running_task_ids':[],'expired_active_lease_task_ids':[],
                'resource_lock':{'present':False},'no_build_or_lease_changes_performed':True,'active_stage':stage.STAGE_A,'valid_lease_count_not_cloud_agents':1})
        else:
            argv=['python',{'docs':'tools/check_docs.py','journal_tests':'test_projection_journal','stage_tests':'test_arch7_acceptance','delete':'synthetic_deletion.py'}[label]]
            body='SYNTHETIC_ENGINEERING_FIXTURE_ONLY\n'
        tag=label+str(start).replace('.','_')
        return {'argv':argv,'actual_exit':0,'started_at_utc':self.t(start),'finished_at_utc':self.t(end),
            'stdout':self.write(gate.MAIN+tag+'.stdout',body.encode()),'stderr':self.write(gate.MAIN+tag+'.stderr',b'')}
    def accept(self):
        reference=self.ref('arch7_final_acceptance.json',self.receipt)
        self.accept_id=self.event('PROGRESS',20,{'kind':gate.RESULT,'decision':'ARCH7_FINAL_ACCEPTED','receipt':reference,
            'request':self.request_ref,'authorization':self.auth,'scope_kind':gate.SCOPE,'stage_transition':gate.TRANSITION})


class Arch7Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='arch7-fixture-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.f=Fixture.__new__(Fixture)
        self.addCleanup(lambda: self.f.conn.close() if hasattr(self.f,'conn') else None)
        Fixture.__init__(self.f,self.root)

    def test_complete_typed_official_chain_admits_only_p02(self):
        result=stage.current_stage(self.f.conn,self.root)
        self.assertEqual(result.stage,stage.STAGE_B)
        self.assertTrue(result.acceptance_producer_implemented)
        self.assertTrue(stage.task_allowed(result.stage,{'task_id':'TASK-P02-GLOBAL','lane':'proof'}))
        self.assertFalse(stage.task_allowed(result.stage,{'task_id':'TASK-P05-OTHER','lane':'proof'}))
        self.f.event('STAGE_GATE_ACCEPTED',21,{'P02_FULLY_CERTIFIED':True})
        self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_B)

    def test_resume_reports_actual_b_without_claiming_p02_or_c(self):
        import resume_readiness
        report=resume_readiness.inspect(self.root)
        self.assertEqual(report['active_stage'],stage.STAGE_B)
        self.assertTrue(report['stage_acceptance_producer_implemented'])
        self.assertFalse(report['p02_full_domain_certified']);self.assertFalse(report['stage_c_authorized'])
        self.assertIn('P02',report['ordered_next_actions'][-1])

    def test_completed_subject_without_live_lease_keeps_historical_authority(self):
        self.assertEqual(self.f.conn.execute("SELECT COUNT(*) FROM worker_leases WHERE state='ACTIVE'").fetchone()[0],0)
        self.f.conn.execute("INSERT INTO tasks(task_id,state,lane,task_class) VALUES(?,?,?,?)",
            (self.f.identity['task_id'],'DONE','architecture','ARCHITECTURE'))
        self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_B)

    def test_bare_flags_and_arch2_history_never_advance(self):
        self.f.conn.execute('DELETE FROM events WHERE event_id=?',(self.f.accept_id,))
        self.f.event('STAGE_GATE_ACCEPTED',21,{'ARCH7_FINAL_ACCEPTED':True})
        self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_A)
        self.f.event('PROGRESS',22,{'kind':gate.RESULT,'decision':'ARCH7_FINAL_ACCEPTED'})
        with self.assertRaises(stage.StagePolicyError):stage.current_stage(self.f.conn,self.root)

    def test_unrelated_future_tasks_logs_assets_controller_do_not_revoke_history(self):
        self.f.conn.execute("INSERT INTO tasks(task_id,state,lane,task_class) VALUES('TASK-P02-NEW','READY','proof','PROOF')")
        self.f.event('PROGRESS',23,{'kind':'P02_CURRENT_WORK'})
        self.f.write('docs/registry/new_unrelated_asset.json',b'{"unpaid":true}')
        self.f.write('tools/coordinator/main_cli.py',b'# later reviewed engineering revision')
        self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_B)

    def test_empty_material_binding(self):
        empty=self.f.write('work/retained_empty.py',b'')
        self.assertEqual(gate._material_bytes(self.root,empty),b'')
        self.assertEqual(gate._read_preserved(self.root,{'original_source':[empty]}),[empty])
        with self.assertRaises(ValueError):gate.io.read_ref(self.root,empty)
        for wrong in ({**empty,'sha256':'0'*64},{**empty,'bytes':False},{**empty,'extra':'unbound'},
                      {**empty,'path':'../outside.py'}):
            with self.subTest(reference=wrong):
                with self.assertRaises(ValueError):gate._material_bytes(self.root,wrong)
        (self.root/empty['path']).write_bytes(b'changed')
        with self.assertRaisesRegex(gate.Arch7Error,'MATERIAL_REFERENCE_CHANGED'):
            gate._material_bytes(self.root,empty)

    def test_current_math_wrapper(self):
        import copy,ancestor_kernel,basis_portfolio,basis_generation,theorem_tree_lineage
        asset=copy.deepcopy(self.f.paid['asset_check']);snap='e'*64;asset['snapshot_sha256']=snap
        selection={k:asset[k] for k in ('asset_id','profile','contract_sha256','scope_sha256')}
        names=['Synthetic.Consumer','Synthetic.Parent']
        rows={name:{'declaring_module':'Synthetic','declaration_kind':'theorem','name_components':[['s',x] for x in name.split('.')],
            'type_expr_sha256':'c'*64,'declaration_binding_sha256':'d'*64,'body_status':'PRESENT',
            'type_dependencies':[],'body_dependencies':[names[1]] if name==names[0] else [],'axioms':[]} for name in names}
        environment={'schema':'BASIS_BOUNDED_LINEAGE_ENVIRONMENT_V1','asset_id':selection['asset_id'],
            'contract_sha256':selection['contract_sha256'],'snapshot_sha256':snap,'current_local_sources':{'Synthetic':{}},'declarations':rows}
        wrapper={'schema':'BASIS_BOUNDED_LINEAGE_EVIDENCE_V1','asset_id':selection['asset_id'],
            'contract_sha256':selection['contract_sha256'],'environment':environment,'snapshot':{'snapshot_sha256':snap}}
        asset['current_asset_evidence']['environment_evidence']=self.f.ref('wrapped_environment.json',wrapper)
        asset['current_asset_evidence']['actual_consumer_dependencies']=self.f.paid['actual_consumer_dependencies']
        source=self.f.write('work/synthetic.lean',b'-- synthetic protocol fixture; never run\n')
        observation={'observation':{'declarations':copy.deepcopy(rows)},'source':source,'stdout':self.f.paid['stdout']}
        native={'row':{'started_at':self.f.t(13)},'terminal':{k:self.f.paid[k] for k in ('original_wait','resource_observation')},
            'build_pass_event':{'event_id':self.f.paid['native_event']},'controller_drift':[]}
        post={'selected_asset':selection,'inspection':{'build_id':'B-SYNTHETIC','limits':{}}}
        with mock.patch.object(basis_portfolio,'asset_check',return_value=asset) as check, \
             mock.patch.object(basis_portfolio,'read_json_strict',return_value={}), \
             mock.patch.object(basis_portfolio,'validate_portfolio',return_value=[{'asset_id':selection['asset_id']}]), \
             mock.patch.object(basis_generation,'bounded_policy',return_value={'limits':{}}), \
             mock.patch.object(theorem_tree_lineage,'actual_inspection',return_value=observation) as inspection, \
             mock.patch.object(ancestor_kernel,'validate_native_build',return_value=native) as validate:
            result=gate.current_math(self.root,post,after=gate.io.instant(self.f.t(12)))
            self.assertEqual(result['local_declaration_count'],2)
            check.assert_called_once_with(self.root,**selection)
            self.assertEqual(inspection.call_args.args[3],{'scope':['Synthetic']})
            validate.assert_called_once_with(self.root,'B-SYNTHETIC',target=source,strict_issuance=True)
            wrong=copy.deepcopy(wrapper);wrong['asset_id']='OTHER'
            with mock.patch.object(gate,'bound',return_value=wrong):
                with self.assertRaisesRegex(gate.Arch7Error,'ENVIRONMENT_EVIDENCE_BINDING'):
                    gate.current_math(self.root,post,after=gate.io.instant(self.f.t(12)))
            wrong=copy.deepcopy(wrapper);wrong['environment']['snapshot_sha256']='f'*64
            with mock.patch.object(gate,'bound',return_value=wrong):
                with self.assertRaisesRegex(gate.Arch7Error,'ENVIRONMENT_SNAPSHOT_BINDING'):
                    gate.current_math(self.root,post,after=gate.io.instant(self.f.t(12)))
            observation['observation']['declarations'][names[0]]['declaration_kind']='axiom'
            with self.assertRaisesRegex(gate.Arch7Error,'POST_DELETE_DECLARATION_CHANGED'):
                gate.current_math(self.root,post,after=gate.io.instant(self.f.t(12)))

    def test_evaluator_consumes_real_schema_components_once(self):
        with mock.patch.object(gate,'documentation',return_value=self.f.organization),mock.patch.object(gate,'current_math',return_value=self.f.paid) as paid:
            result=gate.evaluate(self.root,self.f.conn,self.f.request)
        self.assertEqual(result,self.f.verification);paid.assert_called_once()

    def test_wrong_official_owner_is_rejected(self):
        self.f.conn.execute("UPDATE events SET run_id='OTHER' WHERE event_id=?",(self.f.accept_id,))
        with self.assertRaisesRegex(stage.StagePolicyError,'EVENT_OWNER'):stage.current_stage(self.f.conn,self.root)

    def test_missing_arch4_refuses_before_current_math(self):
        self.f.conn.execute('DELETE FROM events WHERE event_id=?',(self.f.bindings['arch4']['event_id'],))
        with mock.patch.object(gate,'current_math') as paid:
            with self.assertRaisesRegex(gate.Arch7Error,'EVENT_MISSING'):gate.evaluate(self.root,self.f.conn,self.f.request)
            paid.assert_not_called()

    def test_actual_nonzero_native_record_never_admits(self):
        self.f.conn.execute("UPDATE builds SET exit_code=7,state='FAILED' WHERE build_id='B-SYNTHETIC'")
        with self.assertRaisesRegex(stage.StagePolicyError,'NATIVE_BINDING'):stage.current_stage(self.f.conn,self.root)

    def test_lease_authorization_time_and_exact_request_binding(self):
        self.f.conn.execute("UPDATE events SET payload='{}' WHERE event_id=?",(self.f.auth_id,))
        with self.assertRaisesRegex(stage.StagePolicyError,'OFFICIAL_AUTHORIZATION'):stage.current_stage(self.f.conn,self.root)

    def test_old_pass_cannot_be_relabelled_post_delete(self):
        data=dict(self.f.data['post_delete']['commands']['doctor']);data['started_at_utc']=self.f.t(1)
        with self.assertRaisesRegex(gate.Arch7Error,'NOT_AFTER'):gate.doctor(self.root,data,after=gate.io.instant(self.f.t(11)))
        data=dict(self.f.data['arch5']['commands']['doctor']);data['actual_exit']=1
        with self.assertRaisesRegex(gate.Arch7Error,'COMMAND_FAILED'):gate.doctor(self.root,data,after=gate.io.instant(self.f.t(4)))

    def test_physical_deletion_and_preserved_source_are_current_checks(self):
        item=gate.phase_chain(self.root,self.f.conn,self.f.request)['deletion']
        self.f.write(self.f.candidate['path'],b'pyc')
        with self.assertRaisesRegex(gate.Arch7Error,'NOT_ACTUALLY_ABSENT'):gate.deletion(self.root,self.f.conn,item)
        (self.root/self.f.candidate['path']).unlink()
        self.f.write(self.f.candidate['source']['path'],b'changed-source')
        with self.assertRaises(ValueError):gate.deletion(self.root,self.f.conn,item)

    def test_orphan_receipt_without_main_event_is_not_authority(self):
        self.f.conn.execute('DELETE FROM events WHERE event_id=?',(self.f.accept_id,))
        self.assertTrue((self.root/gate.OUTPUT).is_file())
        self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_A)

    def test_worker_entry_cannot_issue(self):
        args=argparse.Namespace(root=str(self.root),db=str(self.f.db),_control_plane='worker',actor='main')
        with mock.patch.object(gate,'issue') as issuer,contextlib.redirect_stdout(textio.StringIO()),contextlib.redirect_stderr(textio.StringIO()):
            self.assertEqual(gate.cmd_arch7_acceptance(args),1);issuer.assert_not_called()

    def test_issuer_validates_once_outside_short_sqlite_write_transaction(self):
        self.f.conn.close();self.f=Fixture(self.root/'second',accepted=False);self.addCleanup(self.f.conn.close)
        original=gate.request_value
        def request(root,ref,*,current=False):return original(root,ref,current=False)
        def evaluate(root,conn,value):
            self.assertFalse(conn.in_transaction);self.f.calls+=1;return self.f.verification
        self.f.conn.commit()
        with mock.patch.object(gate,'request_value',side_effect=request),mock.patch.object(gate,'evaluate',side_effect=evaluate), \
             mock.patch.object(gate.authority_api,'authority',return_value=self.f.auth):
            result=gate.issue(self.f.root,self.f.request_ref,self.f.auth_id)
        self.assertEqual(result['decision'],'ARCH7_FINAL_ACCEPTED');self.assertEqual(self.f.calls,1)
        self.assertEqual(stage.current_stage(self.f.conn,self.f.root).stage,stage.STAGE_B)


    def legacy_fixture(self):
        fixture = Fixture(self.root / 'legacy', legacy=True)
        self.addCleanup(fixture.conn.close)
        return fixture

    def refresh_request(self, fixture):
        """Rebind only this synthetic fixture's exact request and official events."""
        fixture.request_ref = fixture.ref('request.json', fixture.request)
        fixture.conn.execute('UPDATE events SET payload=? WHERE event_id=?',
            (json.dumps({'kind':fixture.authorization_kind,'request':fixture.request_ref,
                         'execution_context':fixture.identity},sort_keys=True), fixture.auth_id))
        fixture.auth = {'event_id':fixture.auth_id,
                       'row_sha256':gate.io.digest(gate.event(fixture.conn,fixture.auth_id))}
        fixture.receipt.update(request=fixture.request_ref, authorization=fixture.auth,
                               implementation_refs=fixture.request['implementation_refs'])
        fixture.accept()
        fixture.conn.commit()

    def test_history_v1_preserves_exact_legacy_contract(self):
        fixture = self.legacy_fixture()
        result = history.validated_stage_authority(fixture.root, fixture.conn)
        self.assertEqual(result['event_id'], fixture.accept_id)
        self.assertEqual(result['mathematical_assurance'], 'CURRENT_VALIDATION_REQUIRED_AT_EACH_CONSUMPTION')
        self.assertEqual(fixture.request['schema'], 'ARCH7_ACCEPTANCE_REQUEST_V1')
        self.assertEqual(fixture.authorization_kind, 'ARCH7_ACCEPTANCE_AUTHORIZED_V1')
        self.assertNotIn(history.READER_MODULE, {r['path'] for r in fixture.request['implementation_refs']})
        fixture.write('tools/coordinator/arch7_acceptance.py', b'# later issuer bytes')
        fixture.write(history.READER_MODULE, b'# later reader bytes; never executed')
        self.assertEqual(stage.current_stage(fixture.conn,fixture.root).stage,stage.STAGE_B)

    def test_v1_history_cannot_authorize_current_issuer(self):
        fixture = self.legacy_fixture()
        with self.assertRaisesRegex(gate.Arch7Error,'CURRENT_ISSUER_REQUEST_VERSION'):
            gate.request_value(fixture.root,fixture.request_ref,current=True)

    def test_v2_requires_new_reader_and_direct_issuer_sources(self):
        self.assertEqual(self.f.request['schema'],'ARCH7_ACCEPTANCE_REQUEST_V2')
        self.assertEqual(self.f.authorization_kind,'ARCH7_ACCEPTANCE_AUTHORIZED_V2')
        self.assertEqual(gate.IMPLEMENTATIONS-history.LEGACY_IMPLEMENTATIONS, {
            history.READER_MODULE, 'tools/coordinator/arch2_acceptance.py',
            'tools/coordinator/arch2_replay_settlement.py', 'tools/coordinator/core.py'})
        self.f.request['implementation_refs'] = [r for r in self.f.request['implementation_refs']
                                                 if r['path'] in history.LEGACY_IMPLEMENTATIONS]
        self.refresh_request(self.f)
        with self.assertRaisesRegex(stage.StagePolicyError,'IMPLEMENTATION_SET'):
            stage.current_stage(self.f.conn,self.root)

    def test_v2_cannot_relabel_a_legacy_authorization(self):
        self.f.authorization_kind = history.LEGACY_AUTH
        self.refresh_request(self.f)
        with self.assertRaisesRegex(stage.StagePolicyError,'OFFICIAL_AUTHORIZATION'):
            stage.current_stage(self.f.conn,self.root)

    def test_issuer_origin_stays_in_actual_writer(self):
        with self.assertRaisesRegex(gate.Arch7Error,'ISSUER_ORIGIN'):
            gate.request_value(self.root,self.f.request_ref,current=True)

    def test_current_issuer_refuses_changed_reader_after_exact_source_binding(self):
        import importlib.util
        import shutil
        source_root = Path(gate.__file__).resolve().parents[2]
        installed_root = Path(connect.__code__.co_filename).resolve().parents[2]
        for relative in gate.IMPLEMENTATIONS:
            origin = source_root / relative
            if not origin.is_file():
                origin = installed_root / relative
            destination = self.root / relative
            destination.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(origin,destination)
        self.f.request['implementation_refs'] = [gate.io.reference(self.root,p)
                                                  for p in sorted(gate.IMPLEMENTATIONS)]
        self.refresh_request(self.f)
        spec = importlib.util.spec_from_file_location('isolated_arch7_issuer',self.root/gate.MODULE)
        issuer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(issuer)
        with self.assertRaisesRegex(ValueError,'READER_ORIGIN'):
            issuer.request_value(self.root,self.f.request_ref,current=True)
        reader_spec = importlib.util.spec_from_file_location('arch7_history',self.root/history.READER_MODULE)
        installed_reader = importlib.util.module_from_spec(reader_spec)
        reader_spec.loader.exec_module(installed_reader)
        # Model a real isolated installation: both modules load from its bound source tree.
        import sys
        with mock.patch.dict(sys.modules,{'arch7_history':installed_reader}):
            issuer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(issuer)
        self.assertEqual(issuer.request_value(self.root,self.f.request_ref,current=True),self.f.request)
        (self.root/history.READER_MODULE).write_bytes(b'# source drift')
        with self.assertRaisesRegex(ValueError,'REFERENCE_CHANGED'):
            issuer.request_value(self.root,self.f.request_ref,current=True)
        self.assertEqual(history.validated_stage_authority(self.root,self.f.conn)['event_id'],self.f.accept_id)

    def test_stage_does_not_enter_mutable_issuer_module(self):
        self.assertIs(gate.validated_stage_authority,history.validated_stage_authority)
        with mock.patch.object(gate,'validated_stage_authority',side_effect=AssertionError('ISSUER_REACHED')):
            self.assertEqual(stage.current_stage(self.f.conn,self.root).stage,stage.STAGE_B)

    def test_private_reference_wire_keeps_duplicate_and_nonfinite_rejections(self):
        for raw in (b'{"key":1,"key":2}', b'{"value":NaN}', b'{"value":Infinity}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as old:
                    gate.io.exact_json(raw)
                with self.assertRaises(ValueError) as new:
                    history._exact_json(raw)
                self.assertEqual(str(old.exception),str(new.exception))
        self.assertEqual(gate.io.digest({'b':2,'a':1}),history._digest({'a':1,'b':2}))

    def test_private_reference_wire_keeps_exact_sha_path_and_integer_checks(self):
        ref = self.f.write('work/read_only_reference.bin',b'bound evidence')
        self.assertEqual(history._reference(self.root,ref['path']),ref)
        self.assertEqual(history._read_ref(self.root,ref),gate.io.read_ref(self.root,ref))
        for changed in ({**ref,'bytes':True},{**ref,'sha256':'0'*64},
                        {**ref,'path':'../escape.bin'},{**ref,'extra':'unbound'}):
            with self.subTest(reference=changed):
                with self.assertRaises(ValueError) as old:
                    gate.io.read_ref(self.root,changed)
                with self.assertRaises(ValueError) as new:
                    history._read_ref(self.root,changed)
                self.assertEqual(str(old.exception),str(new.exception))


if __name__=='__main__':unittest.main()
