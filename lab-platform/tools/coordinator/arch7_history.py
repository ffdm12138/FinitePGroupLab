"""Read-only ARCH7 historical authority, independent of Main issuance.

This module validates immutable engineering history only. It never opens SQLite,
mutates state, launches native work, or grants current mathematical acceptance.
The V1 request/source contract stays frozen; only V2 issuance binds this reader.
Its private reference parser preserves the historical ARCH2 wire semantics, but
imports none of that producer's mutable control plane or write capabilities.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import re
import stat
from typing import Any



LEGACY_SCHEMA = 'ARCH7_ACCEPTANCE_REQUEST_V1'
LEGACY_AUTH = 'ARCH7_ACCEPTANCE_AUTHORIZED_V1'
RESULT = 'ARCH7_ACCEPTANCE_DECISION_V1'
VERIFICATION = 'ARCH7_VERIFIED_ENGINEERING_COMPONENTS_V1'
ISSUER_MODULE = 'tools/coordinator/arch7_acceptance.py'
MAIN = 'work/session/R11-20261117/main/'
OUTPUT = MAIN + 'arch7_final_acceptance.json'
TRANSITION = 'STAGE_A_TO_STAGE_B_P02_EXCLUSIVE'
SCOPE = 'COMPLETED_ARCH2_7_ENGINEERING_WITH_EXPLICIT_MATHEMATICAL_DEBT'
LEGACY_IMPLEMENTATIONS = frozenset(ISSUER_MODULE.rsplit('/',1)[0] + '/' + n for n in (
    'arch7_acceptance.py','stage_policy.py','resume_readiness.py','main_cli.py',
    'projections.py','transactions.py','policy_update.py','tasks.py','snapshot.py',
    'ancestor_kernel.py','theorem_tree_lineage.py','theorem_tree.py',
    'bounded_inspector.lean','basis_portfolio.py','builds.py','build_runner.py','build_resources.py',
)) | frozenset({'tools/math_asset_migration.py','tools/math_asset_index.py'})
PHASES = {
 'arch2': ('ARCH2_INCREMENTAL_ACCEPTANCE_DECISION_V1','ARCH2_FINAL_ACCEPTED','ARCH2_INCREMENTAL_ACCEPTANCE_DECISION_V1','arch2_final_acceptance.json'),
 'arch3': ('R11_MAIN_ARCH3_FINAL_ACCEPTANCE_V1','ARCH3_FINAL_ACCEPTED','R11_ARCH3_FINAL_ACCEPTANCE_DECISION_V1','arch3_final_acceptance.json'),
 'arch4': ('R11_MAIN_ARCH4_FINAL_ACCEPTANCE_V1','ARCH4_FINAL_ACCEPTED','R11_ARCH4_FINAL_ACCEPTANCE_DECISION_V1','arch4_final_acceptance.json'),
 'arch5': ('R11_MAIN_ARCH5_FINAL_ACCEPTANCE_V1','ARCH5_FINAL_ACCEPTED','R11_ARCH5_FINAL_ACCEPTANCE_DECISION_V1','arch5_final_acceptance.json'),
 'deletion': ('R11_MAIN_ARCH6_ACTUAL_DELETION_V1','DELETE_REGENERABLE_EXECUTED','R11_ARCH6_ACTUAL_DELETION_DECISION_V1','arch6_deletion_receipt01.json'),
 'post_delete': ('R11_MAIN_ARCH7_POST_DELETE_REGRESSION_V1','PASS','R11_ARCH7_POST_DELETE_REGRESSION_DECISION_V1','arch7_post_delete_regression01.json'),
}
READER_MODULE = 'tools/coordinator/arch7_history.py'
CURRENT_SCHEMA = 'ARCH7_ACCEPTANCE_REQUEST_V2'
CURRENT_AUTH = 'ARCH7_ACCEPTANCE_AUTHORIZED_V2'
CURRENT_IMPLEMENTATIONS = LEGACY_IMPLEMENTATIONS | frozenset({
    READER_MODULE, 'tools/coordinator/arch2_acceptance.py',
    'tools/coordinator/arch2_replay_settlement.py', 'tools/coordinator/core.py',
})
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_REF_KEYS = {'path', 'bytes', 'sha256'}


class _ReferenceError(ValueError):
    """Refusal or incomplete evidence; never an invented process outcome."""


def _require_reference(condition: bool, reason: str) -> None:
    if not condition:
        raise _ReferenceError("ARCH2_FULL_ROUTE_" + reason)


def _exact_keys(value: Any, expected: set[str], reason: str) -> dict:
    _require_reference(type(value) is dict and set(value) == expected, reason)
    return value


def _exact_json(raw: bytes | str) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            _require_reference(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def reject(value):
        raise _ReferenceError("ARCH2_FULL_ROUTE_NONFINITE_JSON:" + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _instant(value: Any) -> datetime:
    _require_reference(type(value) is str and bool(value), "TIME")
    result = datetime.fromisoformat(value)
    _require_reference(result.tzinfo is not None, "TIME_ZONE")
    return result.astimezone(timezone.utc)


def _relative_path(value: Any) -> str:
    _require_reference(type(value) is str and bool(value) and "\\" not in value and ":" not in value
            and "\0" not in value and not PurePosixPath(value).is_absolute()
            and all(x not in {"", ".", ".."} for x in value.split("/")), "RELATIVE_PATH")
    return value


def _plain(root: Path, relative: str, *, existing: bool = True) -> Path:
    root = root.resolve()
    path = root / _relative_path(relative)
    _require_reference(path.resolve().is_relative_to(root), "PATH_ESCAPE")
    for parent in [root, *reversed(path.relative_to(root).parents)]:
        candidate = parent if parent.is_absolute() else root / parent
        if candidate.exists():
            value = candidate.lstat()
            _require_reference(stat.S_ISDIR(value.st_mode) and not stat.S_ISLNK(value.st_mode)
                    and not (getattr(value, "st_file_attributes", 0) & 0x400), "PARENT_REPARSE")
    if existing:
        value = path.lstat()
        _require_reference(stat.S_ISREG(value.st_mode) and not stat.S_ISLNK(value.st_mode)
                and not (getattr(value, "st_file_attributes", 0) & 0x400), "FILE_REPARSE")
    return path


def _stat_key(value) -> tuple:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _read_bytes(root: Path, relative: str) -> bytes:
    path = _plain(root, relative)
    before = path.stat()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        _require_reference(_stat_key(before) == _stat_key(opened), "FILE_CHANGED_BEFORE_READ")
        raw = stream.read()
        after = os.fstat(stream.fileno())
    _require_reference(_stat_key(opened) == _stat_key(after) == _stat_key(path.stat())
            and len(raw) == after.st_size, "FILE_CHANGED_DURING_READ")
    return raw


def _reference(root: Path, relative: str) -> dict:
    raw = _read_bytes(root, relative)
    return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _read_ref(root: Path, ref: Any) -> bytes:
    _exact_keys(ref, _REF_KEYS, "REFERENCE_FIELDS")
    _relative_path(ref["path"])
    _require_reference(type(ref["bytes"]) is int and ref["bytes"] > 0
            and type(ref["sha256"]) is str and _SHA.fullmatch(ref["sha256"]) is not None,
            "REFERENCE_VALUE")
    raw = _read_bytes(root, ref["path"])
    _require_reference(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
            "REFERENCE_CHANGED")
    return raw


def _request_contract(schema):
    if schema == LEGACY_SCHEMA:
        return LEGACY_AUTH, LEGACY_IMPLEMENTATIONS
    need(schema == CURRENT_SCHEMA, 'ARCH7_REQUEST_SCHEMA_OR_OUTPUT')
    return CURRENT_AUTH, CURRENT_IMPLEMENTATIONS


class Arch7Error(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Arch7Error(reason)


def bound(root, ref, *, main=False):
    need(type(ref) is dict and set(ref) in ({'path','sha256'},{'path','sha256','bytes'}), 'EXACT_REFERENCE')
    need(not main or str(ref['path']).startswith(MAIN), 'PROTECTED_MAIN_REFERENCE')
    full = _reference(root, ref['path'])
    need(all(full[k] == v for k,v in ref.items()), 'REFERENCE_CHANGED:' + ref['path'])
    return _exact_json(_read_ref(root, full))


def event(conn, event_id):
    need(type(event_id) is int and event_id > 0, 'OFFICIAL_EVENT_ID')
    row = conn.execute('SELECT * FROM events WHERE event_id=?',(event_id,)).fetchone()
    need(row is not None, 'OFFICIAL_EVENT_MISSING')
    return dict(row)


def request_value(root, reference):
    value = bound(root, reference, main=True)
    _exact_keys(value, {'schema','issued_at','expires_at','execution_context','output',
                         'implementation_refs','predecessors','deletion','post_delete'}, 'ARCH7_REQUEST_FIELDS')
    _authorization, implementations = _request_contract(value['schema'])
    need(value['output'] == OUTPUT, 'ARCH7_REQUEST_SCHEMA_OR_OUTPUT')
    identity = value['execution_context']
    _exact_keys(identity, {'task_id','run_id','worker_id','lease_id','fencing_generation','attempt_id'}, 'ARCH7_IDENTITY')
    need(all(type(identity[k]) is str and bool(identity[k]) for k in identity if k!='fencing_generation')
         and type(identity['fencing_generation']) is int and identity['fencing_generation'] >= 0, 'ARCH7_IDENTITY_VALUES')
    _exact_keys(value['predecessors'], {'arch2','arch3','arch4','arch5'}, 'ARCH7_PREDECESSORS')
    refs = value['implementation_refs']
    need(type(refs) is list and len(refs)==len(implementations)
         and {r['path'] for r in refs}==implementations, 'ARCH7_IMPLEMENTATION_SET')
    return value


def phase_chain(root, conn, value):
    """Historical executed versions stay historical; no current CLI-byte demand."""
    result={}; previous=None
    for phase, (schema,decision,kind,filename) in PHASES.items():
        binding=value['predecessors'][phase] if phase.startswith('arch') else value[phase]
        _exact_keys(binding, {'receipt','event_id'}, 'ARCH7_PHASE_BINDING')
        need(binding['receipt']['path']==MAIN+filename, 'ARCH7_PHASE_PATH:' + phase)
        data=bound(root,binding['receipt'],main=True); row=event(conn,binding['event_id']); payload=_exact_json(row['payload'])
        identity=data['execution_context']
        need(data['schema']==schema and data['decision']==decision, 'PHASE_UNPAID:' + phase)
        need(row['event_type']=='PROGRESS' and row['agent']=='main' and not row.get('build_id')
             and row['task_id']==identity['task_id'] and row['run_id']==identity['run_id']
             and payload.get('kind')==kind and payload.get('decision')==decision
             and payload.get('receipt')==binding['receipt'] and payload.get('stage_transition')=='NONE',
             'PHASE_MAIN_EVENT:' + phase)
        if phase!='arch2': need(data.get('actor')=='main', 'PHASE_MAIN_ACTOR:' + phase)
        issued=_instant(data['issued_at_utc']); observed=_instant(row['ts'])
        need(issued<=observed+timedelta(seconds=1), 'PHASE_EVENT_BEFORE_ISSUANCE:' + phase)
        if previous is not None:
            prev_binding=result[previous]['binding']; prev_row=result[previous]['event']
            need(binding['event_id']>prev_binding['event_id'] and observed>=_instant(prev_row['ts']), 'PHASE_ORDER:' + phase)
            predecessor=data['predecessor']
            need(predecessor['event_id']==prev_binding['event_id'] and predecessor['receipt']==prev_binding['receipt']
                 and payload.get('predecessor_event')==prev_binding['event_id'], 'PHASE_PREDECESSOR:' + phase)
        result[phase]={'binding':binding,'receipt':data,'event':row}; previous=phase
    need(result['arch2']['receipt'].get('unpaid')==[]
         and result['arch2']['receipt'].get('whole_environment_qualified') is False,
         'ARCH2_SELECTED_SCOPE_NOT_PAID_OR_INFLATED')
    return result


def command(root, data, *, after, label):
    """Bind actual command output and time, not a caller's standalone PASS flag."""
    _exact_keys(data, {'argv','actual_exit','started_at_utc','finished_at_utc','stdout','stderr'}, 'COMMAND_OBSERVATION_FIELDS')
    need(type(data['argv']) is list and bool(data['argv']) and all(type(x) is str and x for x in data['argv']), 'COMMAND_ARGV:' + label)
    need(type(data['actual_exit']) is int and data['actual_exit']==0, 'COMMAND_FAILED:' + label)
    start=_instant(data['started_at_utc']); end=_instant(data['finished_at_utc'])
    need(start>=after and end>=start, 'COMMAND_NOT_AFTER_REQUIRED_PHASE:' + label)
    raw=[]
    for name in ('stdout','stderr'):
        need(data[name]['path'].startswith(MAIN), 'COMMAND_OUTPUT_NOT_MAIN')
        ref=data[name];_exact_keys(ref,{'path','bytes','sha256'},'COMMAND_STREAM_REFERENCE')
        need(type(ref['bytes']) is int and ref['bytes']>=0, 'COMMAND_STREAM_SIZE')
        content=_read_bytes(root,ref['path'])
        need(len(content)==ref['bytes'] and hashlib.sha256(content).hexdigest()==ref['sha256'], 'COMMAND_STREAM_CHANGED')
        raw.append(content.decode('utf-8-sig'))
    return '\n'.join(raw)


def doctor(root, data, *, after):
    text=command(root,data,after=after,label='doctor')
    need('doctor' in data['argv'], 'ACTUAL_DOCTOR_ARGV')
    fields=dict(line.split('=',1) for line in text.splitlines() if '=' in line)
    required={'DOCTOR':'OK','DOCTOR_FAIL':'0','SHARED_INTEGRITY':'PASS',
              'LAKE_MAX_CAPACITY':'1','LAKE_EFFECTIVE_CAPACITY':'1','BUILD_TOKENS_USED':'0',
              'GHOST_RUNNING_BUILDS':'0','STALE_LIVE_TASKS':'0','WORKER_MESSAGE_PLANE_ENTRYPOINT':'PASS',
              'CORE_GATES_ROLE':'LEGACY_NON_CERTIFYING'}
    need(all(fields.get(k)==v for k,v in required.items()) and not any(x.startswith('FAIL=') for x in text.splitlines()), 'GLOBAL_DOCTOR_NOT_PASS')
    return {k:fields[k] for k in required}


def resume(root, data, *, after):
    text=command(root,data,after=after,label='resume')
    need(any('resume_readiness.py' in x for x in data['argv']) and '--json' in data['argv'], 'ACTUAL_RESUME_ARGV')
    value=_exact_json(text.strip())
    need(value['schema']=='FINITE_P_GROUP_SAFE_RESUME_GATE_V1' and value['read_only'] is True
         and value['production_writes']==0 and value['stale_running_task_ids']==[]
         and value['expired_active_lease_task_ids']==[] and value['resource_lock']['present'] is False
         and value['no_build_or_lease_changes_performed'] is True, 'CURRENT_RECOVERY_NOT_CLEAN')
    need(value['active_stage']=='STAGE_A_PROJECT_CLEANUP', 'PREISSUANCE_STAGE_NOT_A')
    return {'observed_at_utc':value['observed_at_utc'],'active_stage':value['active_stage'],
            'valid_lease_count_not_cloud_agents':value['valid_lease_count_not_cloud_agents']}


def _material_bytes(root, ref):
    """Exact preserved material may be empty; mathematical evidence stays strict."""
    _exact_keys(ref, {'path','bytes','sha256'}, 'MATERIAL_REFERENCE_FIELDS')
    _relative_path(ref['path'])
    need(type(ref['bytes']) is int and ref['bytes']>=0
         and type(ref['sha256']) is str and re.fullmatch(r'[0-9a-f]{64}',ref['sha256']) is not None,
         'MATERIAL_REFERENCE_VALUE')
    raw=_read_bytes(root,ref['path'])
    need(len(raw)==ref['bytes'] and hashlib.sha256(raw).hexdigest()==ref['sha256'], 'MATERIAL_REFERENCE_CHANGED')
    return raw


def _read_preserved(root, groups, *, current=True):
    need(type(groups) is dict and bool(groups), 'GROUPED_PRESERVED_VECTOR_REQUIRED')
    refs=[]
    for name,items in groups.items():
        need(type(name) is str and bool(name) and type(items) is list, 'PRESERVED_GROUP')
        refs.extend(items)
    need(bool(refs), 'EMPTY_PRESERVED_VECTOR')
    for ref in refs:
        _relative_path(ref['path'])
        if current: _material_bytes(root,ref)
    return refs


def deletion(root, conn, item, *, current=True):
    data=item['receipt'];manifest=bound(root,data['exact_manifest'],main=True)
    dry=bound(root,data['dry_run'],main=True);activity=bound(root,data['activity_check'],main=True)
    need(manifest['schema']=='R11_MAIN_EXACT_REGENERABLE_DELETE_MANIFEST_V1' and manifest['actor']=='main', 'EXACT_DELETION_MANIFEST')
    reproducibility=bound(root,manifest['reproducibility'],main=True)
    need(reproducibility['schema']=='R11_MAIN_BYTECODE_REPRODUCIBILITY_PREPARATION_V2'
         and reproducibility['actor']=='main' and reproducibility['files_deleted']==0, 'ORIGINAL_REPRODUCIBILITY_PREPARATION_REQUIRED')
    need(dry['schema']=='R11_MAIN_ARCH6_DRY_RUN_V1' and dry['decision']=='DRY_RUN_PASS'
         and dry['exact_manifest']==data['exact_manifest'] and dry['failures']==[], 'EXACT_DELETE_DRY_RUN_REQUIRED')
    references=bound(root,dry['reference_check'],main=True)
    need(references['schema']=='R11_MAIN_CACHE_REFERENCE_PREPARATION_V1'
         and references['candidate_reproducibility']==manifest['reproducibility']
         and references['references']==[] and references['racy_documents']==[]
         and references['current_git_tracked_candidates']==[], 'DELETE_REFERENCE_HOLD')
    entries=manifest['entries'];results=data['results'];paths=[x['path'] for x in entries]
    need(bool(entries) and len(paths)==len(set(paths)) and dry['checked_paths']==paths
         and [x['path'] for x in results]==paths, 'DELETE_EXACT_ENUMERATION')
    need(manifest['candidate_count']==len(entries) and reproducibility['summary']['candidate_count']==len(entries)
         and reproducibility['summary']['exactly_reproducible']==len(entries)
         and [r['path'] for r in reproducibility['entries']]==paths, 'DELETE_REPRODUCIBILITY_DENOMINATOR')
    need(activity['schema']=='R11_MAIN_ARCH6_ACTIVITY_CHECK_V1' and activity['decision']=='PASS'
         and activity['selected_prefixes']==manifest['allowed_historical_library_prefixes']
         and activity['active_uses']==[] and activity['running_builds']==[], 'DELETE_ACTIVITY_HOLD')
    auth=event(conn,data['authorization_event']);payload=_exact_json(auth['payload'])
    need(auth['event_type']=='PROGRESS' and auth['agent']=='main' and not auth.get('build_id')
         and payload=={'kind':'R11_ARCH6_DELETION_AUTHORIZATION_V1','manifest':data['exact_manifest'],
                       'dry_run':data['dry_run'],'execution_context':data['execution_context']}, 'DELETE_AUTHORIZATION')
    need(auth['task_id']==data['execution_context']['task_id'] and auth['run_id']==data['execution_context']['run_id'], 'DELETE_AUTHORITY_OWNER')
    started=_instant(data['started_at_utc']);finished=_instant(data['finished_at_utc'])
    need(_instant(dry['finished_at_utc'])<=_instant(auth['ts'])<=started<=finished
         and _instant(activity['observed_at_utc'])<=started
         and data['predecessor']['event_id']<data['authorization_event']<item['binding']['event_id']
         and _instant(dry['finished_at_utc'])>=_instant(event(conn,data['predecessor']['event_id'])['ts']), 'DELETE_TIME_ORDER')
    need(data['counts']['deleted']==len(entries) and data['counts']['held']==0 and data['counts']['failed']==0,
         'DELETE_NOT_COMPLETELY_EXECUTED')
    for original,result,reproduced in zip(entries,results,reproducibility['entries']):
        rel=_relative_path(original['path'])
        need(rel.endswith('.pyc') and any(rel.startswith(p) for p in manifest['allowed_historical_library_prefixes']),
             'DELETE_OUTSIDE_EXACT_HISTORICAL_CACHE_SCOPE')
        need(reproduced['compile_only_no_code_execution'] is True and reproduced['exact_byte_reproducible'] is True
             and reproduced['exact_regenerated_sha256']==original['sha256']==reproduced['sha256']
             and reproduced['source']==original['source']
             and result['before_sha256']==original['sha256'] and result['bytes']==original['bytes']
             and result['source_ref']==original['source'] and result['actual_deleted'] is True
             and result['absence_verified'] is True, 'DELETE_RESULT_OR_REGENERATION_MISMATCH')
        if current:
            _material_bytes(root,original['source'])
            need(not (root/rel).exists(), 'DELETE_NOT_ACTUALLY_ABSENT:' + rel)
    preserved=_read_preserved(root,data['preserved_inputs'],current=current)
    holds=data['hold_inputs'];need(type(holds) is list,'HOLD_METADATA_LIST')
    protected={x['path'] for x in preserved}
    for held in holds:
        need(type(held) is dict and type(held.get('path')) is str and bool(held.get('category')), 'HOLD_PATH_CATEGORY')
        protected.add(held['path'])
        # Unknown/sensitive HOLD metadata is deliberately not read or hashed.
        if current and set(held)=={'path','category','sha256','bytes'}:
            _material_bytes(root,{k:held[k] for k in ('path','sha256','bytes')})
    need(not protected & set(paths), 'DELETE_PROTECTED_OR_HOLD')
    need(type(data['actual_commands']) is list and bool(data['actual_commands']), 'DELETE_ACTUAL_COMMAND_REQUIRED')
    for observed in data['actual_commands']:
        command(root,observed,after=_instant(auth['ts']),label='actual_delete')
    return {'manifest':data['exact_manifest'],'dry_run':data['dry_run'],'deleted_count':len(entries),
            'deleted_bytes':sum(x['bytes'] for x in entries),'finished_at_utc':data['finished_at_utc'],
            'preserved_count':len(protected),'authorization_event':data['authorization_event']}


def historical_components(root,conn,chain,checks):
    """Recheck immutable measured evidence without current math re-execution."""
    a4=chain['arch4']['receipt'];a5=chain['arch5']['receipt'];post=chain['post_delete']['receipt']
    organized=bound(root,a4['current_documentation_validation'],main=True)
    need(organized==checks['organization'] and organized['schema']=='MATHEMATICAL_DOCUMENTATION_COVERAGE_V1'
         and organized['status']=='PASS' and organized['unorganized_items']==[]
         and organized['discharged_mathematical_obligations']==[], 'ARCH7_HISTORICAL_ORGANIZATION')
    after4=_instant(chain['arch4']['event']['ts'])
    structure={'doctor':doctor(root,a5['commands']['doctor'],after=after4),
               'resume':resume(root,a5['commands']['resume'],after=after4)}
    need(structure==checks['structure'], 'ARCH7_HISTORICAL_STRUCTURE')
    for name,expected in (('docs','check_docs.py'),('journal_tests','test_projection_journal'),('stage_tests','test_arch7_acceptance')):
        raw=command(root,a5['commands'][name],after=after4,label=name)
        need(bool(raw.strip()) and any(expected in x for x in a5['commands'][name]['argv']), 'ARCH7_HISTORICAL_TEST_COMMAND')
    removed=deletion(root,conn,chain['deletion'],current=False)
    need(removed==checks['deletion'], 'ARCH7_HISTORICAL_DELETION')
    after=_instant(removed['finished_at_utc'])
    observed={'doctor':doctor(root,post['commands']['doctor'],after=after),
              'resume':resume(root,post['commands']['resume'],after=after)}
    command(root,post['commands']['docs'],after=after,label='post_delete_docs')
    need(observed==checks['post_delete'] and post['preserved_inputs']==chain['deletion']['receipt']['preserved_inputs'],
         'ARCH7_HISTORICAL_POST_DELETE')
    paid=checks['current_math_at_issuance'];asset=paid['asset_check'];native=event(conn,paid['native_event'])
    payload=_exact_json(native['payload'])
    build=conn.execute('SELECT * FROM builds WHERE build_id=?',(paid['native_build_id'],)).fetchone()
    need(build is not None and build['state']=='DONE' and type(build['exit_code']) is int and build['exit_code']==0
         and build['build_kind']=='LEAN_FILE' and build['tokens']==0
         and native['event_type']=='BUILD_PASS' and native['agent']==''
         and native['build_id']==paid['native_build_id']==post['inspection']['build_id']
         and native['task_id']==build['task_id'] and native['run_id']==build['run_id']
         and payload.get('actual_process_exit_code')==0 and payload.get('resource_lock_released') is True
         and payload.get('resource_quiescence_qualified') is True
         and payload.get('ordinary_lean_original_wait')==paid['original_wait']
         and payload.get('resource_observation')==paid['resource_observation']
         and _instant(build['started_at'])>=after, 'ARCH7_HISTORICAL_NATIVE_BINDING')
    wait=bound(root,paid['original_wait']);resources=bound(root,paid['resource_observation']['binding'])
    _read_ref(root,paid['stdout'])
    need(wait['schema']=='ORDINARY_LEAN_ORIGINAL_WAIT_V2' and wait['actual_child_exit_code']==0
         and wait['basis']=='ORIGINAL_POPEN_WAIT' and wait['returncode_kind']=='ACTUAL_CHILD_EXIT'
         and paid['resource_observation']['reason'] is None
         and paid['resource_observation']['owned_descendants_quiescent'] is True,
         'ARCH7_ORIGINAL_WAIT_NOT_PAID')
    need(asset['schema']=='CURRENT_MATH_ASSET_CHECK_V2' and asset['asset_reuse_ready'] is True
         and asset['blockers']==[] and asset['full_thesis_claim_allowed'] is False
         and all(asset[k]==v for k,v in post['selected_asset'].items())
         and asset['current_asset_evidence']['complete_required_ancestor_acceptance'] is True
         and bool(paid['actual_consumer_dependencies']) and paid['controller_drift']==[]
         and paid['new_ancestor_replay_performed'] is False, 'ARCH7_PAID_MATH_SCOPE_OR_NATIVE')


def _historical_authority(conn,value,reference,authorization,issued):
    authorization_kind, _implementations = _request_contract(value['schema'])
    row=event(conn,authorization['event_id']); identity=value['execution_context']
    need(_digest(row)==authorization['row_sha256'] and row['event_type']=='PROGRESS' and row['agent']=='main'
         and row['task_id']==identity['task_id'] and row['run_id']==identity['run_id'] and not row.get('build_id')
         and _exact_json(row['payload'])=={'kind':authorization_kind,'request':reference,'execution_context':identity}, 'ARCH7_OFFICIAL_AUTHORIZATION')
    need(_instant(value['issued_at'])<=_instant(row['ts'])<=issued<_instant(value['expires_at']), 'ARCH7_ISSUANCE_AUTHORITY_WINDOW')


def validated_stage_authority(root,conn):
    """Fast immutable engineering authority; unrelated new work cannot revoke it.

    Current math remains the responsibility of the existing consumer validators.
    No native execution or whole-registry/current inventory hashing occurs here.
    """
    for row in conn.execute("SELECT * FROM events WHERE event_type='PROGRESS' AND agent='main' ORDER BY event_id DESC"):
        official=dict(row)
        try: payload=_exact_json(official['payload'])
        except (ValueError,TypeError): continue
        if payload.get('kind')!=RESULT or payload.get('decision')!='ARCH7_FINAL_ACCEPTED':continue
        receipt=bound(root,payload['receipt'],main=True); value=request_value(root,receipt['request'])
        need(receipt['schema']==RESULT and receipt['decision']=='ARCH7_FINAL_ACCEPTED'
             and receipt['scope_kind']==SCOPE and receipt['stage_transition']==TRANSITION
             and receipt['P02_FULLY_CERTIFIED'] is False and receipt['stage_c_authorized'] is False,
             'ARCH7_RECEIPT_ASSURANCE')
        need(payload=={'kind':RESULT,'decision':'ARCH7_FINAL_ACCEPTED','receipt':payload['receipt'],
                       'request':receipt['request'],'authorization':receipt['authorization'],
                       'scope_kind':SCOPE,'stage_transition':TRANSITION}, 'ARCH7_EVENT_PAYLOAD')
        need(payload['receipt']['path']==value['output'] and receipt['execution_context']==value['execution_context']
             and receipt['implementation_refs']==value['implementation_refs']
             and official['task_id']==value['execution_context']['task_id']
             and official['run_id']==value['execution_context']['run_id'] and not official.get('build_id'), 'ARCH7_EVENT_OWNER_OR_SUBJECT')
        issued=_instant(receipt['issued_at_utc']);_historical_authority(conn,value,receipt['request'],receipt['authorization'],issued)
        chain=phase_chain(root,conn,value)
        need(official['event_id']>chain['post_delete']['binding']['event_id']
             and _instant(official['ts'])>=issued, 'ARCH7_OFFICIAL_EVENT_ORDER')
        checks=receipt['verification']
        need(checks['schema']==VERIFICATION and checks['organization']['unorganized_items']==[]
             and checks['organization']['module_denominator']==len(checks['organization']['module_inventory'])>0
             and checks['deletion']['deleted_count']>0
             and checks['current_math_at_issuance']['asset_check']['asset_reuse_ready'] is True
             and checks['current_math_at_issuance']['local_declaration_count']>0
             and checks['historical_engineering_only'] is True
             and checks['all_registry_mathematics_qualified'] is False
             and checks['later_mathematical_consumption_requires_current_certificate'] is True,
             'ARCH7_TYPED_COMPONENTS_REQUIRED')
        historical_components(root,conn,chain,checks)
        return {'event_id':official['event_id'],'receipt':payload['receipt'],'stage_transition':TRANSITION,
                'mathematical_assurance':'CURRENT_VALIDATION_REQUIRED_AT_EACH_CONSUMPTION'}
    return None
