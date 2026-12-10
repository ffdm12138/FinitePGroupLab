"""Read the five separately admitted, bounded original section 9 operations."""
from graphlib import CycleError, TopologicalSorter

import original_frontier_evidence as front
import asset_section9_history_r12 as history
import cumulative_kernel_r12 as wire
import theorem_tree as bounded
import lineage_evidence as lineage_reads
from basis_inventory import BasisError, canonical_hash
from asset_section9_owners_r12 import binary_imports
import asset_math_io as producer
import ancestor_kernel as kernel

need=front.need
SPEC_SCHEMA='SECTION9_ORIGINAL_RESTRICTION_FRONTIER_SPECIFICATION_V1'
STAGES='fe74005305414ea4a42b207d6b972c2ece1cde33e4b1a0c62352f18e950c858f'
DIR=front.DIR
BASE=DIR+'section9-original-kernel-delta/'
STRUCT=DIR+'section9-recursor-and-homology-boundary/'
OBSERVER='B-20261119T114952Z-3454af71'
OBSERVER_SHA='4a837aef8eac7b5ce312a440fa8ec2f2bf4f9d1fa20b7236886a35fe7c21bf55'
PREFIXES=('FPG_SECTION9_ORIGINAL_DELTA_V1','FPG_SECTION9_ORIGINAL_FRONTIER_SUPPLEMENT_V1',
          'FPG_SECTION9_RESIDUAL_ORIGINAL_AND_OWNERS_V1','FPG_SECTION9_HOMOLOGY_BOUNDARY_V1',
          'FPG_SECTION9_REGENERATED_RECURSORS_V1')
DEFS={'upperRestriction':'f16be1c53394483d0b243b81c22c7605456db7e7a2f9e14ffcb826cd9c7af3ea',
      'innerClass':'e6baddf4c04cf9e053383a97b96eec6344370d31367bfd2e78c49e6a813365fd'}
FAMILIES={'DistribMulAction':(4,3),'Module':(4,3),'MulAction':(3,2),'SMul':(2,1),'SemigroupAction':(3,2)}
EXPORTS={'upperImage_trivial','upperImage_normal','innerClass','upperRestriction','exists_innerClass_detected','positive_restriction_and_strict_quotientH1'}
NAMESPACE='FinitePGroups.FrontierR4.SelfUpperRestriction.'


def ref(path,size,sha):
    return {'path':path,'bytes':size,'sha256':sha}


REFERENCE=ref(BASE+'eight_original_wire02.json',211470,'6c08055842ac54dbe803e9bfcb772a7e8e21ade0910dbc1251e9e75164cedbbe')
INDEX=ref(BASE+'signed_empty_and_loaded_candidates01.tsv',2467748,'bfa6024b6b58fb10715cf17a2a5b1aa28e58528a0c580a80df08bdd6509e9cd5')
SUPPLEMENT=ref(BASE+'supplement_prior_cutoffs01.tsv',2479180,'30c90f701a58e8f40b89259db44a038ad7c49cf0ef0a47ec452bfdd08a58364e')
ADDITIONAL=ref(DIR+'main/section9_residual_original_owners01/prior_42_original_pairs.tsv',4706,'e4dcb5b6656aff1473416103e54bd423298536da7ce242c9b370e24ceed1e925')
PREVIOUS=ref(STRUCT+'prior_67_checked_pairs.tsv',5899,'60adaa6a8fd03300d17fc09a192258a4d4481d5632934904119b2471d12f6bed')
GEN=ref(STRUCT+'signed_generator_prototypes01.json',76118,'41f31e55546d2eec6508050d3e99cf0cf62d08f6391fce414cf920b00b69a125')


def external_index(root,r):
    rows=[tuple(s.split('\t')) for s in lineage_reads.io.read_ref(root,r).decode('utf8').splitlines()]
    need(all(len(s)==2 and all(s) for s in rows) and len(set(rows))==len(rows),'CANDIDATE_LOCATOR_ENCODING')
    return set(rows)


def ordinary(raw,compact):
    dictionary=[tuple(x) for x in raw.get('edges_dictionary',[])]
    need(len(set(dictionary))==len(dictionary) and all(len(x)==2 for x in dictionary),'INCOMPLETE_EDGE_DICTIONARY')
    selected={}
    used=set()
    for row in raw['checked' if compact else 'checked_or_open']:
        n,m=row['name'],row['module']
        need(isinstance(n,str) and n and isinstance(m,str) and m and n not in selected
             and row['kind'] in ('theorem','definition') and row['wrong_value_decl_type_mismatch'] is True
             and (compact or row['status']=='ORIGINAL_VALUE_KERNEL_CHECKED')
             and all(type(row[x]) is int and 0<row[x]<=65536 for x in ('type_nodes','body_nodes')),'BAD_ORDINARY_OR_CONTROL:'+n)
        edges=[]
        for edge in row['edges']:
            if compact:
                need(len(edge)==3 and type(edge[0]) is int and 0<=edge[0]<len(dictionary),'INVALID_EDGE_INDEX')
                i,t,b=edge
                used.add(i)
                child,owner=dictionary[i]
            else:
                need(len(edge)==4,'ORIGINAL_EDGE_LAYOUT')
                child,owner,t,b=edge
            need(all(isinstance(x,str) and x for x in (child,owner)) and child!=n and type(t) is type(b) is bool
                 and (t or b),'EDGE_PRESENCE_OR_ORIGIN')
            edges.append([child,owner,t,b])
        need(len({e[0] for e in edges})==len(edges)<=512,'REPEATED_OR_UNBOUNDED_EDGE')
        selected[n]=dict(row,edges=edges)
    need(used==set(range(len(dictionary))),'UNUSED_DICTIONARY_ENTRIES')
    return selected


def checked_groups(raw,graphs):
    need(raw['declared_group_count']==len(raw['rows'])==5 and raw['signed_generator_manifest_sha256']==GEN['sha256'],
         'UNREVIEWED_GENERATORS')
    groups={};g=graphs[history.UPPER]
    for row in raw['rows']:
        fam=row['family'];ctor=row['constructor'];n=row['recursor'];m=row['origin']
        need(fam in FAMILIES and n==fam+'.rec' and n not in groups and row['temporary_family']=='FPG.SectionNineRecursorTemporary.'+fam
             and row['wrong_constructor_error']=="invalid return type for '"+row['temporary_family']+".mk'"
             and row['group']==row['recursor_group']==[fam] and ctor==row['rule_ctor']==fam+'.mk','GENERATED_GROUP_OR_CONTROL')
        params,fields=FAMILIES[fam]
        scalar={'K':False,'unsafe':False,'recursive':False,'reflexive':False,'nested':0,'inductive_indices':0,
                'recursor_indices':0,'constructor_index':0,'motives':1,'minors':1,'constructor_fields':fields,
                'rule_fields':fields,'inductive_params':params,'constructor_params':params,'recursor_params':params}
        need(all(type(row[k]) is type(v) and row[k]==v for k,v in scalar.items()),'GENERATED_RECURSOR_RULE')
        need(row['recursor_parameters'][1:]==row['inductive_parameters'] and len(row['inductive_parameters'])==2,'REC_UNIVERSES')
        ids=[g[2].get((x,m)) for x in (fam,ctor)]
        need(all(i is not None for i in ids),'UNSIGNED_GENERATOR_OR_CONSTRUCTOR')
        iv,cv=(g[1][i] for i in ids)
        need(iv[4]=='inductive' and iv[8]==[ids[0]] and iv[9]==[ids[1]] and cv[4]=='constructor'
             and cv[10]==ids[0] and not iv[12] and not cv[12],'HISTORICAL_GENERATOR_SHAPE')
        dags={s:bounded.validate_expr(row[s],{'max_type_nodes':8192,'max_type_depth':256})
              for s in ('inductive_type','constructor_type','recursor_type','rule_rhs')}
        for fld,i in zip(('inductive_type','constructor_type'),ids):
            need(set(dags[fld]['constants'])=={history.key(g,j)[0] for j in g[1][i][5]},'ORIGINAL_GENERATOR_TYPE')
        edges=row['typed_rule_edges']
        need(all(len(z)==4 and type(z[2]) is type(z[3]) is bool and (z[2] or z[3]) for z in edges)
             and len({z[0] for z in edges})==len(edges)<=512
             and {e[0] for e in edges if e[2]}==set(dags['recursor_type']['constants'])
             and {e[0] for e in edges if e[3]}==set(dags['rule_rhs']['constants']),'ORIGINAL_REC_TYPE_OR_RULE_RHS')
        structural={(fam,m),(ctor,m)}
        for f in ('recursor_type','rule_rhs'):
            for node in row[f]['nodes']:
                if node[0] in ('nat','string'):
                    intrinsic={'nat':'Nat','string':'String'}[node[0]]
                    matches=[p for p in g[2] if p[0]==intrinsic]
                    need(len(matches)==1,'REC_LITERAL_INTRINSIC')
                    structural.add(matches[0])
        groups[n]={'name':n,'module':m,'kind':'recursor','regenerated_from':{'asset':history.UPPER,'inductive_row':ids[0],
                   'constructor_row':ids[1],'inductive_row_sha256':g[3][ids[0]],'constructor_row_sha256':g[3][ids[1]]},
                   'original_structure':row,'edges':edges,'structural_and_literal_edges':[list(x) for x in sorted(structural)]}
    need({r['original_structure']['family'] for r in groups.values()}==set(FAMILIES),'MISSING_GENERATED_FAMILY')
    return groups


def original_roots(root,observation,exports):
    need(observation['build_id']==OBSERVER and observation['stdout']['sha256']==OBSERVER_SHA
         and set(exports)=={NAMESPACE+n for n in EXPORTS},'SECTION9_ORIGINAL_OBSERVER_OR_ROOTS')
    original=[wire.parse(line.partition(b' ')[2]) for line in lineage_reads.io.read_ref(root,observation['stdout']).splitlines()
              if line.startswith(b'FPG_BOUNDED_DECL_V2 ')]
    ordered=wire.parse(lineage_reads.io.read_ref(root,REFERENCE))
    fields=[*front.archive.FIELDS,'definition_expr']
    need(ordered==[{k:r[k] for k in fields} for r in original] and len(ordered)==8,'ORIGINAL_ORDERED_REFERENCE')
    seen={}
    for r in original:
        if r['declaration_kind']=='definition':
            seen[r['name'].removeprefix(NAMESPACE)]=canonical_hash(r['definition_expr'])
        else:
            need(r['declaration_kind']=='theorem' and r['definition_expr'] is None,'EXPORTED_THEOREM_BODY')
    need(seen==DEFS,'SAFE_DEFINITION_DAG_CHANGED')
    return original


def current_graph(root,spec,observation,graphs):
    stages=spec['original_ordinary_and_structural_stages']
    need(canonical_hash(stages)==STAGES and len(stages)==5,'UNREVIEWED_SOURCE_BUILD_STDOUT_OR_PASS_EVENT')
    original=original_roots(root,observation,spec['inspection']['exports'])
    streams=[];receipts=[]
    for stage,tag in zip(stages,PREFIXES):
        program=front.OriginalProgram(stage['source'],stage['build_id'],REFERENCE,INDEX,OBSERVER,observation['stdout'],
                   stage['stdout'],(tag+' ').encode(),0,0,None,frozenset())
        rec,paid=front.actual_values(root,{'source':stage['source'],'build_id':stage['build_id']},program)
        need(paid['event']['event_id']==stage['pass_event'] and rec['empty_kernel_replay'] is False
             and rec['loaded_kernel_trust_level']==1025,'WRONG_ORIGINAL_CHECKING_ASSURANCE')
        streams.append(rec)
        receipts.append({k:v for k,v in paid.items() if k not in ('wire_reference','candidate_cutoffs')})
    a,b,c,d,e=streams
    need(a['roots']==[x['name'] for x in original] and a['all_roots_seen'] is True and a['unresolved']==[]
         and a['historical_cutoffs_require_separate_authentication'] is True and a['original_safe_definition_dags_matched'] is True
         and a['reference_sha256']==REFERENCE['sha256'] and a['candidate_cutoffs_sha256']==INDEX['sha256'],'UNBOUND_FIRST_STAGE')
    need(b['cutoff_sha256']==c['cutoff_sha256']==SUPPLEMENT['sha256'] and b['predecessor_stdout_sha256']==stages[0]['stdout']['sha256']
         and c['predecessor_stdout_sha256']==stages[1]['stdout']['sha256'] and c['additional_prior_pairs_sha256']==ADDITIONAL['sha256']
         and d['previous_native_stdout_sha256']==stages[2]['stdout']['sha256'] and d['previous_67_index_sha256']==PREVIOUS['sha256'],
         'STAGE_PREDECESSOR_OR_CUTOFF')
    candidates=external_index(root,INDEX)
    sets=[ordinary(x,i>0) for i,x in enumerate(streams[:4])]
    def pairs(rows):
        return {(n,r['module']) for n,r in rows.items()}
    need(len(candidates)==37113 and [len(x) for x in sets]==[96,42,67,13]
         and external_index(root,SUPPLEMENT)==candidates|pairs(sets[0])
         and external_index(root,ADDITIONAL)==pairs(sets[1]) and external_index(root,PREVIOUS)==pairs(sets[2]),'IMPRECISE_PRIOR_FRONTIER')
    lineage_reads.io.read_ref(root,GEN)
    groups=checked_groups(e,graphs)
    for i,(left,right) in enumerate(((a['deferred_external_frontier'],b),(b['deferred'],c),(c['deferred'],d))):
        seeds={tuple(p) for p in left}
        need(len(seeds)==len(left)==(36,39,10)[i] and {n for n,m in seeds}==set(right['roots'])
             and len(right['roots'])==len(seeds) and seeds<=pairs(sets[i+1]),'ACTUAL_STAGE_FRONTIER')
    need(b['open']==d['open']==d['deferred']==[] and len(c['open'])==5
         and {(v['name'],v['module']) for v in c['open'] if v['status']=='OPEN'}==pairs(groups),'UNCLOSED_ORIGINAL_KIND')
    lookup={n:(m,i) for n,m,i in c['live_owner_reads']}
    need(lookup==history.OWNERS and len(c['live_owner_reads'])==len(lookup),'STRICT_IMPORT_OWNER')
    checked={}
    for stage_rows in [*sets,groups]:
        need(not checked.keys() & stage_rows.keys() and not candidates & pairs(stage_rows),'DUPLICATE_OR_REPLAYED_VALUE')
        checked.update(stage_rows)
    for row in original:
        n=row['name'];v=checked[n];es=v['edges']
        need([v[k] for k in ('module','kind','type_nodes','body_nodes')]==
             [row[k] for k in ('declaring_module','declaration_kind','type_scan_nodes','body_scan_nodes')]
             and {x[0] for x in es if x[2]}==set(row['type_dependencies']) and {x[0] for x in es if x[3]}==set(row['body_dependencies'])
             and {tuple(x[:2]) for x in es}=={tuple(x) for x in row['dependency_origins']},'NATIVE_ROOT_WIRE:'+n)
    direct=set();internal={};owners={n:v['module'] for n,v in checked.items()}
    for n,v in checked.items():
        edges={tuple(x[:2]) for x in v['edges']}|{tuple(x) for x in v.get('structural_and_literal_edges',[])}
        for child,mod in edges:
            need(owners.setdefault(child,mod)==mod,'INCONSISTENT_CURRENT_OWNER:'+child)
        internal[n]={p for p,m in edges if p in checked}
        direct.update((p,m) for p,m in edges if p not in checked)
    try:
        list(TopologicalSorter(internal).static_order())
    except CycleError as exc:
        raise BasisError('SECTION9_CYCLIC_CURRENT_VALUES') from exc
    reached=set();todo=list(spec['inspection']['exports'])
    while todo:
        n=todo.pop()
        if n not in reached:
            reached.add(n);todo.extend(internal[n])
    need(reached==set(checked) and len(checked)==223 and len(direct)==797 and direct<=candidates,'SIX_ROOTS_NOT_CLOSED')
    return checked,direct,lookup,{'stages':receipts,'ordered_original_wire':REFERENCE,'candidate_indices':[INDEX,SUPPLEMENT,ADDITIONAL,PREVIOUS],
                  'generator_source_manifest':GEN,'ordinary_negative_control':'218 kernel declTypeMismatch rejections',
                  'structural_negative_control':'5 kernel invalid-constructor-return-type rejections'}


def section9_local(root,contract,spec,envelopes,local,obs,checked,paid):
    R6='FinitePGroups.FrontierR4.PGroupNativeInflationRestriction'
    projected=obs['observation']
    scope=set(local['scope'])
    now=set(spec['inspection']['scope'])
    need(len(scope)==14 and set(projected['modules'])==now and (scope - now)>={R6},'LOCAL_BASE_SCOPE')
    sources={m:dict(module=m,**lineage_reads.stream_ref(root,root/v['path'])) for m,v in local['modules'].items()}
    modules={}
    for env in envelopes.values():
        older=env['environment']
        for m in set(older['modules']) & (scope-now):
            need(m!=R6 and older['current_local_sources'][m]==sources[m]
                 and modules.setdefault(m,older['modules'][m])==older['modules'][m],'HISTORICAL_TYPED_MODULE_CONFLICT:'+m)
            previous=older['lineage'].get('current_local_producers',{}).get(m)
            if previous is not None:
                need(local['current_producers'].get(m)==previous,'OLD_LOCAL_PRODUCER_CHANGED:'+m)
    need(set(modules)==scope-now-{R6},'HISTORICAL_MODULE_INVENTORY')
    modules.update(projected['modules'])
    def olean(module):
        rr=[r for r in local['artifacts'][module] if r['path'].endswith('.olean')]
        need(len(rr)==1,'LOCAL_OLEAN_IDENTITY:'+module)
        return rr[0]
    for m in sorted(now):
        need(binary_imports(root,m,olean(m))==projected['modules'][m]['imports'],'ORIGINAL_IMPORT_TABLE_CALIBRATION')
    r6dir='work/session/FRONTIER-20261113-R6/p02-native-inflation/'
    manifest_ref=ref(r6dir+'FINAL_MANIFEST_01.json',31858,'e9b1983af79c1e275012996c7182fc018eec1b85ea52c09e5c45bf74026ebfc6')
    original=ref(r6dir+'MODULE02_PROCESS_AND_ARTIFACT_01.json',2905,'c92829f0349e9871223b80ca3484658ab83505ca4c18e1bbfd912a0faf3b284e')
    entries={x['path']:x for x in wire.parse(lineage_reads.io.read_ref(root,manifest_ref))['entries']}
    need(entries[original['path']]==original,'R6_ORIGINAL_MANIFEST')
    packet=wire.parse(lineage_reads.io.read_ref(root,original))
    process=packet['actual_process'];native_id=packet['build_id']
    source=packet['source'];art=packet['artifact'];current=olean(R6)
    need(native_id=='B-20261113T091630Z-84d0d3a7' and process['schema']=='BUILD_RUNNER_LOG_V1'
         and process['state']=='FINISHED' and type(process['returncode']) is int and process['returncode']==0
         and process['command_origin']=='MAIN_CANONICAL_BUILDER' and process['command']==['lake','build',R6]
         and sources[R6]==dict(module=R6,**source) and entries[source['path']]==source
         and {k:art[k] for k in current}==current,'R6_V1_PROCESS_OR_ARTIFACT')
    old_art=dict(current,path=art['snapshot'])
    need(entries[old_art['path']]==old_art and lineage_reads.stream_ref(root,root/old_art['path'])==old_art,'ORIGINAL_R6_OLEAN')
    logs={}
    for r in packet['raw_log_bindings']:
        spec_ref={k:r[k] for k in ('path','bytes','sha256')}
        snap=dict(spec_ref,path=r['snapshot'])
        need(entries[snap['path']]==snap and lineage_reads.io.read_ref(root,spec_ref)==lineage_reads.io.read_ref(root,snap),'OLD_R6_PRODUCER_LOG')
        logs[spec_ref['path']]=spec_ref
    metadata='.coord/build_exit/'+native_id+'.metadata.json'
    need(wire.parse(lineage_reads.io.read_ref(root,logs[metadata]))==process,'R6_ORIGINAL_PROCESS_METADATA')
    r6imports=binary_imports(root,R6,current)
    need([x['module'] for x in r6imports if x['module']!='Init']==local['modules'][R6]['imports'],'R6_IMPORT_SOURCE_AGREEMENT')
    modules[R6]={'module':R6,'has_data':True,'olean_path':str((root/current['path']).resolve()),'imports':r6imports}
    rows={}
    for n,row in projected['declarations'].items():
        need(row['body_status']=='PRESENT' and row['declaring_module'] in now and n in checked
             and set(row['axioms'])<=front.semantics.STANDARD_AXIOMS,'CURRENT_BOUND_DECLARATION:'+n)
        rows[n]=dict(row,body_artifact_identity=bounded.bind_body_identity(row,local['artifacts'][row['declaring_module']]))
    expected=producer.descriptor(contract)['declaration_origins']
    need(set(expected)==set(spec['inspection']['exports']) and all(rows[n]['declaring_module']==m for n,m in expected.items())
         and len(rows)==8,'ROOT_ORIGIN_BINDING')
    current_local={(n,r['module']) for n,r in checked.items() if r['module'] in scope}
    historical_local={p for p in paid if p[1] in scope}
    need(len(current_local)==79 and {n for n,m in current_local if m in now}==set(rows)
         and len([p for p in current_local if p[1]==R6])==68,'LOCAL_ORIGINAL_VALUE_SCOPE')
    retained={'original_R6_producer':{'build_id':native_id,'original_manifest':manifest_ref,'original_packet':original,
              'original_logs':logs,'original_module_artifact':old_art,'current_source':source,'current_olean':current,
              'imports_read_from_original_olean':r6imports},'observed_complete_type_rows':sorted(rows),
              'local_loaded_original_values':sorted([n,m] for n,m in current_local),
              'signed_historical_local_values':sorted([n,m] for n,m in historical_local)}
    return sources,modules,rows,[],retained


def current_external(root,local,checked,files,app):
    """The public producer rehashes its whole native importArts map before this local read."""
    from pathlib import Path
    mod='FinitePGroups.FrontierR4.PGroupSelfUpperRestrictionConsumer'
    producer=local['current_producers'][mod]
    need(producer['build_id']=='B-20261119T111313Z-9314b899','WRONG_NATIVE_CONSUMER')
    before=wire.parse(lineage_reads.io.read_ref(root,producer['before']))
    need(before['setup_snapshot']==producer['setup_snapshot'],'AS_RUN_IMPORT_MAP')
    setup=wire.parse(lineage_reads.io.read_ref(root,producer['setup_snapshot']))['importArts']
    tool=Path(before['toolchain']['tools']['lean']['path']).parent.parent
    old={(root/r['path']).resolve():r for r in files};result={};source_paths=set()
    for m in sorted({v['module'] for v in checked.values()}-set(local['scope'])):
        if m in setup:
            paths=[Path(p).resolve() for grp in setup[m] for p in grp]
        else:
            need(m.split('.')[0] in {'Init','Std','Lean'},'MISSING_NATIVE_IMPORTED_OWNER:'+m)
            base=str(tool/'lib/lean'/m.replace('.','/'))
            paths=[Path(base+ext) for ext in ('.olean','.olean.server','.olean.private') if Path(base+ext).is_file()]
        ol=[p for p in paths if p.suffix=='.olean'];need(len(ol)==1,'MISSING_NATIVE_IMPORTED_OLEAN:'+m)
        src=kernel._module_source(root,tool,m,str(ol[0])).resolve()
        def current(p):
            return old[p] if p in old else lineage_reads.stream_ref(root,p)
        r=current(src); source_paths.add(r['path'])
        result[m]={'source':r,'scope_selected_artifacts':[current(p) for p in paths]}
    applicable=lineage_reads.dependency_applicability(root,app['observation'],{p for p in source_paths if not Path(p).is_absolute()})
    for pkg,v in applicable['packages'].items():
        need(pkg in before['inputs']['package_revisions'] and v['head']==v['lock']['rev']==before['inputs']['package_revisions'][pkg],
             'SCOPED_EXTERNAL_IMPORT_HEAD:'+pkg)
    return {'actual_consumer_setup':producer['setup_snapshot'],'full_native_producer_map':before['artifact_map'],
            'source_and_artifact_fingerprints':result,'package_applicability':applicable}
