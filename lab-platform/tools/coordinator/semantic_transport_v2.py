"""Opt-in exact native/consumer dispatch for lossless V2. Original V1 source, parser and referenced producers stay untouched."""
from pathlib import Path
import hashlib,json,re,sys
import bounded_metadata as m
import metadata_source as original
import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import semantic_native_v2 as native,semantic_renderer_v2 as renderer,semantic_stream_v2 as reader,semantic_wire_v2 as wire
TAG='-SEMANTIC-COMPACT-LOSSLESS-V2'; PACKAGE='LEAN_COMPACT_SEMANTIC_OBSERVER_PREPARATION_LOSSLESS_V2'
V=list(sorted(['semantic_native_v2','semantic_renderer_v2','semantic_stream_v2','semantic_wire_v2','semantic_transport_v2']))
def mode(task_id):return isinstance(task_id,str) and task_id.endswith(TAG)
def pathmode(target):
 relative=inputs.relative(target);p=Path(relative)
 return len(p.parts)==5 and p.parts[0:2]==('work','session') and p.name=='bounded_inspector.lean' and p.parent.name.endswith(TAG.lower())
def sha(b):return hashlib.sha256(b).hexdigest()
def digest_id(binding):
 refs={k:binding[k]['sha256'] for k in capsule.REFERENCE_FIELDS}
 return sha(inputs.canonical({'protocol':renderer.HARD,'actual_input_refs':refs,'semantic_declaration_codec':'CANONICAL_V1_RECONSTRUCTION_REQUIRED','native_deflate':'PURE_LEAN_FIXED_HUFFMAN_V1'}))
def held_refs(root):
 refs=[inputs.root_reference(root,Path(root)/'tools/coordinator'/(n+'.py')) for n in V]
 for b,h in [('bounded_semantic_compact.py','db043c7f3ef4be4c83f25daac1107fa16a9b27112db1bdbf288a27229583d066'),('bounded_metadata.py',None),('metadata_source.py',None),('bounded_inspector.lean',None)]:
  r=inputs.root_reference(root,Path(root)/'tools/coordinator'/b);m.need(h is None or r['sha256']==h,'LOSSLESS_ORIGINAL_SEMANTIC_READER_HASH');refs.append(r)
 return refs
def check_location(target,binding,q):
 m.need(pathmode(target) and q['schema']==m.SEMANTIC_OBSERVER_QUERY_SCHEMA and Path(binding['query']['path']).parent==Path(target).parent and Path(binding['producer']['path']).parent==Path(target).parent,'LOSSLESS_EXPLICIT_NATIVE_OPT_IN')
def render(v1,bind):return renderer.render_from_v1(v1,digest_id(bind),native.LEAN)
def read(raw,q,basis,binding,verified):
 m._checked_compact_decoder(); checked=m.checked_query(q);m.need(q==checked and q['schema']==m.SEMANTIC_OBSERVER_QUERY_SCHEMA and len(raw.encode())<=wire.WIRE,'LOSSLESS_QUERY_AND_WIRE_BUDGET')
 sc=m.full_local_import_scope_v3(q['target_module'],basis);m.need(sc==q['scope_modules'],'LOSSLESS_COMPLETE_SCOPE')
 physical=raw.encode('ascii','strict');m.need(len(physical)==verified['bytes'] and sha(physical)==verified['sha256'],'LOSSLESS_NATIVE_STDOUT_SHA')
 key=digest_id(binding);actual=reader.parse_v2_stream(physical.splitlines(keepends=True),query_sha=key.encode(),expected_exports=q['exports'],expected_scope=q['scope_modules'],limits=q['limits'])
 for mod,row in actual['modules'].items():m.need({a['module'] for a in row['imports']}==set(basis[mod]),'LOSSLESS_MODULE_IMPORTS:'+mod)
 for n,row in actual['declarations'].items():m.need(set(row['axioms'])<=m.STANDARD_AXIOMS,'LOSSLESS_UNAPPROVED_AXIOM:'+n)
 m.need(all(actual['declarations'][x]['declaring_module']==q['target_module'] for x in q['fqns']) and all(actual['declarations'][x]['declaring_module'] in sc for x in q['exports']),'LOSSLESS_DECLARING_MODULE')
 return {'schema':m.SEMANTIC_OBSERVER_OBSERVATION_SCHEMA,'query':q,'semantic_inspection':actual,'raw_sha256':actual['raw_sha256'],'raw_bytes':actual['transport']['raw_bytes'],'physical_stdout':verified,'wire_binding':key,'outer_transport':wire.V,'complete_dependency_graph_observed':False,'fresh_kernel_replay':False,'mathematical_acceptance':False}
def summary(obs,stdout,input_binding):
 m._checked_compact_decoder();m.need(obs['outer_transport']==wire.V and obs['physical_stdout']==stdout and obs['wire_binding']==digest_id(input_binding['data_binding']) and not any(obs[k] for k in ['mathematical_acceptance','complete_dependency_graph_observed','fresh_kernel_replay']),'LOSSLESS_REAL_NATIVE_BINDING')
 q=m.checked_query(obs['query']);a=obs['semantic_inspection'];m.need(input_binding.get('schema')==m.SEMANTIC_DATA_JOIN_SCHEMA and all(input_binding[k] is False for k in ['current_files_verified','native_execution_qualified','mathematical_acceptance','complete_dependency_graph_observed','fresh_kernel_replay']),'LOSSLESS_DATA_SCOPE')
 queryref=input_binding['data_binding']['query'];m.need(sha(inputs.canonical(q))==queryref['sha256'] and len(inputs.canonical(q))==queryref['bytes'],'LOSSLESS_QUERY_BINDING')
 roots={}
 for f in q['exports']:
  x=a['declarations'][f];m.need(x['type_expr_sha256']==m.codec.digest({'codec':m.codec.TYPE_CODEC,'level_parameters':x['level_parameters'],'expression':x['type_expr']}),'LOSSLESS_TYPE_CHANGED')
  m.need(x['type_binder_inventory']==m.codec.type_binder_inventory(x['type_expr'],x['level_parameters']),'LOSSLESS_BINDERS')
  roots[f]={k:x[k] for k in ['declaring_module','declaration_kind','body_status','type_expr_sha256','type_display_authoritative','axioms']};roots[f].update(type_binder_inventory_sha256=m.codec.digest(x['type_binder_inventory']),complete_record_location='BOUND_V2_STDOUT_LOSSLESS_V1_RECONSTRUCTION_BY_TYPED_SYMBOL')
 return {'schema':'LEAN_COMPACT_SEMANTIC_LOSSLESS_V2_SUMMARY','query':queryref,'stdout':stdout,'targets':roots,'wire':{'schema':wire.V,'snapshot_binding_sha256':obs['wire_binding'],'codec_eof':True,'decoded_original_bytes':obs['raw_bytes'],'decoded_original_sha256':obs['raw_sha256'],'physical_stdout_sha256':stdout['sha256']},'scope_module_count':len(sc:=q['scope_modules']),'scope_modules_sha256':m.codec.digest(sc),'source_bytes':q['source_bytes'],'semantic_declaration_count':len(a['declarations']),'semantic_declarations_sha256':m.compact_semantic.streaming_digest(a['declarations']),'inputs':{'schema':m.SEMANTIC_DATA_JOIN_SCHEMA,'basis':input_binding['basis'],'data_binding':input_binding['data_binding'],'complete_binding_sha256':m.codec.digest(input_binding),'complete_binding_location':'BOUND_BASIS_AND_NATIVE_DATA_OBSERVATION'},'complete_records_location':'BOUND_V2_STDOUT_LOSSLESS_V1_RECONSTRUCTION','native_execution_qualified':False,'mathematical_acceptance':False,'complete_dependency_graph_observed':False,'fresh_kernel_replay':False,'semantic_review':'PENDING_INDEPENDENT_REVIEW','main_settlement':'NOT_SETTLED'}
