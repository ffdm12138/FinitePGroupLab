"""Main ARCH7 V2 issuance; historical stage authority lives in arch7_history.

Native jobs are paid beforehand by the sole Broker. This module never launches
Lean, deletes a file, or treats engineering acceptance as eternal math validity.
"""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import json, sqlite3, sys

import ancestor_kernel
import arch2_acceptance as authority_api
import arch2_replay_settlement as io
import arch7_history as history
import basis_inventory
import basis_portfolio
import theorem_tree_lineage
from core import require_main_actor, emit, emit_err
from arch7_history import (
    Arch7Error, need, bound, event, phase_chain, command, doctor, resume,
    _material_bytes, _read_preserved, deletion, historical_components,
    _historical_authority, validated_stage_authority,
    RESULT, VERIFICATION, MAIN, OUTPUT, TRANSITION, SCOPE, PHASES,
    ISSUER_MODULE as MODULE, CURRENT_SCHEMA as SCHEMA, CURRENT_AUTH as AUTH,
    CURRENT_IMPLEMENTATIONS as IMPLEMENTATIONS,
)

ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error, ImportError)



def request_value(root, reference, *, current=False):
    value = history.request_value(root, reference)
    if current:
        need(value['schema'] == SCHEMA, 'ARCH7_CURRENT_ISSUER_REQUEST_VERSION')
        need(Path(__file__).resolve() == (root / MODULE).resolve(), 'ARCH7_ISSUER_ORIGIN')
        need(Path(history.__file__).resolve() == (root / 'tools/coordinator/arch7_history.py').resolve(),
             'ARCH7_READER_ORIGIN')
        for ref in value['implementation_refs']:
            io.read_ref(root, ref)
    return value


def documentation(root):
    # Main installs the separately reviewed full ARCH4 implementation first.
    tools_dir=str(root/'tools')
    if tools_dir not in sys.path: sys.path.insert(0,tools_dir)
    import math_asset_migration as migration
    need(Path(migration.__file__).resolve()==(root/'tools/math_asset_migration.py').resolve(), 'ORGANIZATION_VALIDATOR_ORIGIN')
    callback=getattr(migration,'validate_current_documentation',None)
    need(callable(callback), 'FULL_ARCH4_VALIDATOR_NOT_INSTALLED')
    result=callback(root)
    need(result['schema']=='MATHEMATICAL_DOCUMENTATION_COVERAGE_V1' and result['status']=='PASS'
         and result['unorganized_items']==[] and result['discharged_mathematical_obligations']==[], 'ARCH4_ORGANIZATION_UNPAID_OR_INFLATED')
    rows=result['module_inventory']; names=[x['module'] for x in rows]
    need(type(rows) is list and result['module_denominator']==len(rows)>0
         and len(names)==len(set(names)), 'COMPLETE_ORGANIZATION_DENOMINATOR')
    return result


def current_math(root, post, *, after):
    selection=post['selected_asset']
    io.exact_keys(selection, {'asset_id','profile','contract_sha256','scope_sha256'}, 'POST_DELETE_ASSET_SELECTION')
    checked=basis_portfolio.asset_check(root,**selection)
    need(checked['asset_reuse_ready'] is True and checked['blockers']==[]
         and checked['full_thesis_claim_allowed'] is False, 'POST_DELETE_CURRENT_ASSET_UNPAID')
    qualified=checked['current_asset_evidence']
    evidence=bound(root,qualified['environment_evidence'])
    need(evidence['schema']=='BASIS_BOUNDED_LINEAGE_EVIDENCE_V1'
         and all(evidence[k]==selection[k] for k in ('asset_id','contract_sha256')), 'POST_DELETE_ENVIRONMENT_EVIDENCE_BINDING')
    environment=evidence['environment']
    need(environment['schema']=='BASIS_BOUNDED_LINEAGE_ENVIRONMENT_V1'
         and all(environment[k]==selection[k] for k in ('asset_id','contract_sha256'))
         and environment['snapshot_sha256']==checked['snapshot_sha256']==evidence['snapshot']['snapshot_sha256'],
         'POST_DELETE_ENVIRONMENT_SNAPSHOT_BINDING')
    contracts=basis_portfolio.validate_portfolio(basis_portfolio.read_json_strict(root,basis_portfolio.PORTFOLIO))
    contract=next(c for c in contracts if c['asset_id']==selection['asset_id'])
    spec=post['inspection']
    need(spec['limits']==basis_inventory.bounded_policy(contract)['limits'], 'POST_DELETE_INSPECTION_LIMITS')
    local={'scope':sorted(environment['current_local_sources'])}
    observation=theorem_tree_lineage.actual_inspection(root,contract,spec,local)
    native=ancestor_kernel.validate_native_build(root,spec['build_id'],target=observation['source'],strict_issuance=True)
    need(io.instant(native['row']['started_at'])>=after, 'NATIVE_NOT_POST_DELETE')
    fresh=observation['observation']['declarations']; old=environment['declarations']
    need(set(fresh)==set(old) and bool(fresh), 'POST_DELETE_LOCAL_DECLARATION_DENOMINATOR')
    for name,row in fresh.items():
        previous=old[name]
        need(all(row[k]==previous[k] for k in ('declaring_module','declaration_kind','name_components','type_expr_sha256','declaration_binding_sha256','body_status'))
             and set(row['type_dependencies'])==set(previous['type_dependencies'])
             and set(row['body_dependencies'])==set(previous['body_dependencies'])
             and row['axioms']==previous['axioms'], 'POST_DELETE_DECLARATION_CHANGED:' + name)
    consumers=qualified['actual_consumer_dependencies']
    need(bool(consumers), 'ACTUAL_BODY_CONSUMER_REQUIRED')
    for edge in consumers:
        path=edge['actual_body_dependency_path']; need(len(path)>=2, 'BODY_CONSUMER_PATH')
        need(all(a in fresh and b in fresh[a]['body_dependencies'] for a,b in zip(path,path[1:])), 'POST_DELETE_BODY_CONSUMER_MISSING')
    return {'asset_check':checked,'native_build_id':spec['build_id'],'native_event':native['build_pass_event']['event_id'],
            'original_wait':native['terminal']['original_wait'],'resource_observation':native['terminal']['resource_observation'],
            'stdout':observation['stdout'],'local_declaration_count':len(fresh),'actual_consumer_dependencies':consumers,
            'new_ancestor_replay_performed':False,'paid_ancestor_reuse':'CURRENT_EXACT_CERTIFICATE_VALIDATED',
            'controller_drift':native['controller_drift']}


def evaluate(root,conn,value):
    chain=phase_chain(root,conn,value)
    a4,a5,post=(chain[k]['receipt'] for k in ('arch4','arch5','post_delete'))
    organization=documentation(root)
    recorded=bound(root,a4['current_documentation_validation'],main=True)
    need(recorded==organization, 'ARCH4_CURRENT_DOCUMENTATION_MISMATCH')
    need(type(a4['migration_batches']) is list and bool(a4['migration_batches']) and a4['organization_unpaid']==[], 'ACTUAL_MIGRATIONS_REQUIRED')
    for batch in a4['migration_batches']:
        bound(root,batch['installation'],main=True);bound(root,batch['checks'],main=True)
    protected=a4['protected_sources']
    if type(protected) is list:
        for ref in protected: io.read_ref(root,ref)
    else:
        need(protected['source_count']>0 and protected['evidence_source_count']>0 and protected['unchanged'] is True, 'ARCH4_PROTECTED_SOURCE_ACCOUNTING')
        bound(root,protected['manifest'])
    after4=io.instant(chain['arch4']['event']['ts'])
    checks5=a5['commands']; io.exact_keys(checks5,{'doctor','resume','docs','journal_tests','stage_tests'},'ARCH5_COMMANDS')
    structure={'doctor':doctor(root,checks5['doctor'],after=after4),'resume':resume(root,checks5['resume'],after=after4)}
    for name in ('docs','journal_tests','stage_tests'):
        text=command(root,checks5[name],after=after4,label=name)
        expected={'docs':'check_docs.py','journal_tests':'test_projection_journal','stage_tests':'test_arch7_acceptance'}[name]
        need(any(expected in x for x in checks5[name]['argv']) and bool(text.strip()), 'STRUCTURAL_REGRESSION_COMMAND:' + name)
    removed=deletion(root,conn,chain['deletion']); after=io.instant(removed['finished_at_utc'])
    checks=post['commands'];io.exact_keys(checks,{'doctor','resume','docs'},'POST_DELETE_COMMANDS')
    regression={'doctor':doctor(root,checks['doctor'],after=after),'resume':resume(root,checks['resume'],after=after)}
    command(root,checks['docs'],after=after,label='post_delete_docs')
    need(any('check_docs.py' in x for x in checks['docs']['argv']), 'POST_DELETE_DOCS_COMMAND')
    _read_preserved(root,post['preserved_inputs'])
    need(post['preserved_inputs']==chain['deletion']['receipt']['preserved_inputs'], 'POST_DELETE_PRESERVED_INPUTS_CHANGED')
    paid=current_math(root,post,after=after)
    return {'schema':VERIFICATION,'organization':organization,'structure':structure,'deletion':removed,
            'post_delete':regression,'current_math_at_issuance':paid,
            'historical_engineering_only':True,'all_registry_mathematics_qualified':False,
            'later_mathematical_consumption_requires_current_certificate':True}


def issue(root,reference,authorization_id):
    root=Path(root).resolve();value=request_value(root,reference,current=True)
    # Expensive read-only current validation precedes the short issuing transaction.
    # Native execution itself is never started here, inside or outside a transaction.
    with closing(io._open_db(root)) as conn:
        auth=authority_api.authority(root,conn,value,reference,authorization_id,datetime.now(timezone.utc),authorization_kind=AUTH)
        verification=evaluate(root,conn,value)
    with closing(io._open_db(root,writable=True)) as conn:
        conn.execute('BEGIN IMMEDIATE')
        try:
            need(request_value(root,reference,current=True)==value,'ARCH7_REQUEST_OR_IMPLEMENTATION_CHANGED')
            need(authority_api.authority(root,conn,value,reference,authorization_id,datetime.now(timezone.utc),authorization_kind=AUTH)==auth,'ARCH7_AUTHORITY_CHANGED')
            phase_chain(root,conn,value)
            receipt={'schema':RESULT,'decision':'ARCH7_FINAL_ACCEPTED','scope_kind':SCOPE,'stage_transition':TRANSITION,
                'issued_at_utc':datetime.now(timezone.utc).isoformat(),'request':reference,'authorization':auth,
                'execution_context':value['execution_context'],'implementation_refs':value['implementation_refs'],
                'verification':verification,'P02_FULLY_CERTIFIED':False,'stage_c_authorized':False}
            written=io._write_new(root,value['output'],receipt)
            payload={'kind':RESULT,'decision':receipt['decision'],'receipt':written,'request':reference,
                     'authorization':auth,'scope_kind':SCOPE,'stage_transition':TRANSITION}
            identity=value['execution_context']
            cursor=conn.execute('INSERT INTO events(ts,event_type,task_id,run_id,agent,payload) VALUES(?,?,?,?,?,?)',
                (receipt['issued_at_utc'],'PROGRESS',identity['task_id'],identity['run_id'],'main',json.dumps(payload,sort_keys=True)))
            conn.commit()
        except Exception:conn.rollback();raise
    return {'decision':receipt['decision'],'receipt':written,'event_id':cursor.lastrowid,'stage_transition':TRANSITION}


def cmd_arch7_acceptance(args):
    if not require_main_actor(args,'ARCH7_ACCEPTANCE'):return 1
    try:
        root=Path(args.root).resolve()
        need(Path(args.db).resolve()==root/'.coord/state.sqlite','CANONICAL_DB_REQUIRED')
        result=issue(root,io.reference(root,args.request),args.authorization_event)
        emit(json.dumps(result,ensure_ascii=False,sort_keys=True));return 0
    except ERRORS as exc:
        emit_err('ARCH7_ACCEPTANCE_REFUSED='+str(exc));return 1
