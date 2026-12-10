"""Reconstruct one cumulative mathematical context from genuine native and archive evidence.

The legacy empty-kernel issuance path has a separate schema. This adapter does not
issue a certificate, interpret a previous review, or launch a proof process.
"""
from protected_math_records import (cumulative_need as need, project_evidence_reference,
                                    valid_path, valid_sha, _read_project_record,
                                    read_project_evidence, read_project_acceptance,
                                    PROTECTED_MAIN, EVIDENCE_SCHEMA)
from pathlib import Path

import asset_math_io as producer
import basis_inventory as generation
from basis_inventory import BasisError, canonical_hash, read_rows
import cumulative_kernel_r12 as kernel
import theorem_tree as bounded
import lineage_evidence as lineage_reads


import legacy_native_evidence as legacy_evidence

SPEC_SCHEMA = 'CURRENT_CUMULATIVE_KERNEL_SPECIFICATION_V1'
ENV_SCHEMA = 'BASIS_CUMULATIVE_KERNEL_ENVIRONMENT_V1'
SNAPSHOT_SCHEMA = 'BASIS_CUMULATIVE_KERNEL_SNAPSHOT_V1'
TREE_SCHEMA = 'BASIS_CUMULATIVE_REQUIRED_CLOSURE_V1'
PROFILE_SHA = 'badb896a2ff42dc1c9656e7e106213adea0a106179be4697e1dd623100270d58'


import asset_semantics_v2 as _static_asset_semantics_v2


def selected(specification):
    return isinstance(specification, dict) and specification.get('schema') == SPEC_SCHEMA


def read_profile(root, reference):
    need(producer.reference(reference) and reference['sha256'] == PROFILE_SHA, 'UNREVIEWED_DELTA_PROFILE')
    raw = lineage_reads.io.read_ref(root, reference)
    return kernel.parse(raw)


def real_local_context(root, contract, specification):
    descriptor = producer.descriptor(contract)
    need(canonical_hash(descriptor) == specification['producer_descriptor_sha256'], 'WRONG_PRODUCER_DESCRIPTOR')
    policy = generation.bounded_policy(contract)
    need(specification['inspection']['limits'] == policy['limits'], 'INSPECTION_LIMITS')
    anchor = lineage_reads.protected_json(root, descriptor['historical_anchor'])
    history = lineage_reads.historical_producer(root, anchor)
    local = producer.current_local(root, contract, history)
    inspection = lineage_reads.actual_inspection(root, contract, specification['inspection'], local)
    rows = inspection['observation']['declarations']
    for name, module in descriptor['declaration_origins'].items():
        need(rows[name]['declaring_module'] == module, 'WRONG_EXPORTED_ORIGIN:' + name)
    declarations = {}
    for name, row in rows.items():
        module = row['declaring_module']
        body = None
        if row['body_status'] == 'PRESENT':
            body = bounded.bind_body_identity(row, local['artifacts'][module])
        declarations[name] = dict(row, body_artifact_identity=body)
    return history, local, inspection, declarations


def compare_observations(evidence, profile, inspection, declarations):
    """The edited proof inspector and the independent full-scope inspector retain distinct roles."""
    roots = profile['roots']
    need(set(inspection['observation']['header']['exports']) == set(roots), 'UNEXPECTED_ROOTS')
    labels = profile['local_modules']
    old = evidence.probe('observer')
    raw = old.read_bytes()
    need(kernel.sha_bytes(raw) == profile['probes']['observer']['files']['.stdout']['sha256'],
         'TWO_MODULE_OBSERVER_CHANGED')
    header = kernel.parse(raw.partition(b'\n')[0].partition(b' ')[2])
    previous = bounded.parse_output(raw.decode('utf-8'), expected_exports=sorted(roots),
                                    expected_scope=sorted(labels), limits=header['limits'])
    for name in roots:
        observed = dict(declarations[name])
        observed.pop('body_artifact_identity')
        need(previous['declarations'][name] == observed, 'CHANGED_TYPED_ORIGINAL:' + name)
        checked = evidence.nodes[name]
        need(checked['module'] == observed['declaring_module'] and checked['kind_assurance'] == observed['declaration_kind'],
             'ROOT_KERNEL_IDENTITY:' + name)
        typed, body = [], []
        for parent, edge in checked['direct'].items():
            if edge['in_type']:
                typed.append(parent)
            if edge['in_body']:
                body.append(parent)
        need(sorted(typed) == observed['type_dependencies'] and sorted(body) == observed['body_dependencies']
             and sorted([[key, row['module']] for key, row in checked['direct'].items()]) == observed['dependency_origins'],
             'ROOT_KERNEL_OCCURRENCES:' + name)


def verify_join(root, contract, specification, local, inspection, declarations):
    profile = read_profile(root, specification['delta_profile'])
    roots = sorted(set(contract['declarations']) | set(contract['critical_declarations']))
    need(sorted(profile['roots']) == roots, 'PROFILE_ROOTS')
    for module, build in profile['local_modules'].items():
        need(local['current_producers'][module]['build_id'] == build, 'PROBE_ORIGINAL_PRODUCER')
    required = lineage_reads._required_local_names(inspection['observation'], roots)

    evidence = kernel.Evidence(root, profile)
    try:
        for job in profile['probes'].values():
            row = dict(evidence.build(job['build']))
            terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
            event_row, payload = evidence.event(job['event'], 'BUILD_PASS', job['build'])
            need(terminal['terminal'] is True and terminal['child_returncode'] == 0
                 and terminal['resource_quiescence_qualified'] is True and row['tokens'] == 0
                 and event_row['agent'] == '' and event_row['task_id'] == row['task_id']
                 and event_row['run_id'] == row['run_id']
                 and payload['kind'] == 'BUILD_RESULT' and payload['content_key'] == row['content_key']
                 and payload['actual_process_exit_code'] == 0 and payload['resource_lock_released'] is True
                 and payload['ordinary_lean_original_wait'] == terminal['original_wait']
                 and payload['resource_observation'] == terminal['resource_observation'],
                 'ACTUAL_DELTA_TERMINAL:' + job['build'])
        evidence.current_project_rows = {name: declarations[name] for name in required}
        checked = kernel.verify(evidence, live=True)
        compare_observations(evidence, profile, inspection, declarations)
        old = set(required) - set(roots)
        need(set(evidence.historical_project_evidence) == old and set(evidence.witnesses) == old,
             'UNPAID_OR_UNREQUESTED_HISTORICAL_LOCAL_DECLARATION')
        plan = evidence.obj(profile['prior']['required'])
        for module in sorted({declarations[name]['declaring_module'] for name in old}):
            source = local['modules'][module]
            references = [lineage_reads.stream_ref(root, root / source['path']), *local['artifacts'][module]]
            for ref in references:
                path = str((root / ref['path']).resolve())
                need(plan['files'].get(path) == [ref['sha256'], ref['bytes']], 'OLD_LOCAL_INPUT_CHANGED:' + module)
        return checked, required, evidence, profile
    finally:
        evidence.db.close()


def build_context(root, contract, specification):
    """This entry point obtains its own producers, observer, kernel receipts and current byte check."""
    semantics = _static_asset_semantics_v2

    root = Path(root).resolve()
    lineage_reads.io.exact_keys(specification, {'schema', 'producer_descriptor_sha256', 'inspection', 'delta_profile'},
                          'CUMULATIVE_SPECIFICATION_FIELDS')
    need(selected(specification) and producer.selected(contract), 'EXPLICIT_CUMULATIVE_DESCRIPTOR_REQUIRED')
    semantics.validate_profile_contract(contract)
    history, local, inspection, declarations = real_local_context(root, contract, specification)
    checked, required, evidence, profile = verify_join(root, contract, specification, local, inspection, declarations)
    old_evidence = evidence.qualified_historical_inputs
    # All six archives were signed on this exact protected applicability witness.
    applicability_refs = {canonical_hash(row['package_applicability']): row['package_applicability']
                          for row in old_evidence.values()}
    need(len(applicability_refs) == 1, 'INCONSISTENT_HISTORICAL_PACKAGE_WITNESSES')
    original_applicability = next(iter(applicability_refs.values()))
    plan = evidence.obj(profile['prior']['required'])
    required_sources = {Path(path).relative_to(root).as_posix() for path in plan['files']
                        if Path(path).is_relative_to(root) and path.endswith('.lean')}
    applicability = lineage_reads.dependency_applicability(root, original_applicability, required_sources)
    current_sources = {}
    for module, item in local['modules'].items():
        current_sources[module] = dict(module=module, **lineage_reads.stream_ref(root, root / item['path']))
    files = {ref['path']: ref['sha256'] for ref in [*current_sources.values(), *local['root_inputs']]}
    for name in contract['source_files']:
        files[name] = lineage_reads.stream_ref(root, root / name)['sha256']
    object_id = contract.get('legacy_object_id')
    registry = {
        'object': read_rows(root, 'docs/registry/objects.jsonl', 'object_id').get(object_id, {}),
        'gate': read_rows(root, 'docs/registry/object_gates.jsonl', 'object_id').get(object_id, {}),
    }
    declared_origins = {name: declarations[name]['declaring_module'] for name in required}
    # Include the signed archives, their exact anchor selection, and the entire
    # qualified current delta. Older declarations remain archive/module-qualified.
    graph_subject = {
        'reviewed_profile_sha256': PROFILE_SHA,
        'delta': checked['new_declarations'],
        'historical_archives': old_evidence,
        'historical_inputs': profile['prior']['required'],
        'old_local_native_rows': evidence.witnesses,
        'old_local_typed_rows': evidence.historical_project_evidence,
        'current_full_inspection': inspection['stdout'],
        'full_current_declaration_origins': declared_origins,
    }
    graph_hash = canonical_hash(graph_subject)
    math_subject = {
        'graph_sha256': graph_hash, 'modules': local['artifacts'], 'roots': local['root_inputs'],
        'source': current_sources, 'local_producer_artifacts': local['current_producers'],
        'inspector_template': specification['inspection']['template'],
        'inspector_renderer': specification['inspection']['renderer'],
        'dependency_heads': {n: {'head': row['head'], 'lock': row['lock']} for n, row in applicability['packages'].items()},
        'current_type_bindings': {n: declarations[n]['declaration_binding_sha256'] for n in required},
    }
    math_sha = canonical_hash(math_subject)
    snap_subject = {
        'schema': SNAPSHOT_SCHEMA, 'asset_id': contract['asset_id'], 'contract_sha256': canonical_hash(contract),
        'files': dict(sorted(files.items())), 'registry_rows_sha256': canonical_hash(registry),
        'mathematical_inputs_sha256': math_sha,
    }
    snapshot = {
        **snap_subject, 'snapshot_sha256': canonical_hash(snap_subject), 'local_module_closure': local['scope'],
        'lexical_risks': [], 'external_integrity': {'status': 'CUMULATIVE_REQUIRED_ANCESTORS_CHECKED',
                                                  'whole_environment_qualified': False},
    }
    modules = sorted(set(checked['historical_defining_modules']) |
                     {value['module'] for value in checked['new_declarations'].values()})
    tree = {
        'schema': TREE_SCHEMA, 'requested_roots': profile['roots'], 'paid_local_declarations': required,
        'required_declaration_count': checked['historical_nodes'] + len(checked['new_declarations']),
        'required_declarations_sha256': graph_hash, 'required_modules': modules,
        'historical_empty_kernel_ancestors': checked['historical_nodes'], 'loaded_kernel_checked_delta': len(checked['new_declarations']),
        'old_cutoffs': checked['cutoff_count'], 'old_files_checked_live': checked['historical_file_count'],
        'old_bytes_checked_live': checked['historical_bytes'], 'fresh_kernel_replay': False,
        'complete_required_ancestor_acceptance': True, 'whole_environment_qualified': False,
        'cumulative_assurance': checked['assurance'], 'loaded_kernel_trust_level': checked['trust_level_of_loaded_kernel'],
        'disambiguated_historical_names': checked['disambiguated_historical_names'],
        'unpaid_observed_declarations_outside_root_closure': sorted(set(declarations) - set(required)),
        'unpaid_imported_modules_outside_root_closure': sorted({edge['module'] for row in inspection['observation']['modules'].values()
                for edge in row['imports']} - set(modules)),
    }
    environment = {
        'schema': ENV_SCHEMA, 'asset_id': contract['asset_id'], 'contract_sha256': snap_subject['contract_sha256'],
        'snapshot_sha256': snapshot['snapshot_sha256'], 'declarations': declarations,
        'axioms_by_declaration': {n: d['axioms'] for n, d in declarations.items()},
        'generation_inputs': {'schema': 'CURRENT_LOCAL_SOURCE_VECTOR_V1', 'current_local_sources': current_sources},
        'current_local_sources': current_sources, 'modules': inspection['observation']['modules'],
        'inspection': {k: inspection[k] for k in ('build_id', 'source', 'stdout', 'event')},
        'lineage': {'historical_producer': history['historical'], 'producer_event': history['event'],
            'historical_producer_anchor': contract['artifact_generation']['historical_anchor'],
            'current_local_producers': local['current_producers'], 'historical_local_scope': local['historical_local_scope'],
            'local_artifact_reuse': local['artifact_reuse'], 'mathematical_inputs_sha256': math_sha,
            'dependency_applicability': applicability, 'graph_subject': graph_subject},
        'dependency_tree': tree,
        'assurance_limit': 'Conditional loaded-kernel checks joined to six historical zero-trust replays over the exact current byte vector. Current semantic review and acceptance remain separate.',
    }
    environment['inspection'].update(
        original_wait=inspection['terminal']['original_wait'], resource_observation=inspection['terminal']['resource_observation'],
        assurance='LOADED_STRUCTURAL_OBSERVATION_NOT_FRESH_REPLAY')
    evidence_value = {'schema': EVIDENCE_SCHEMA, 'asset_id': contract['asset_id'],
                      'contract_sha256': snap_subject['contract_sha256'], 'specification': specification,
                      'snapshot': snapshot, 'environment': environment}
    return {'contract': contract, 'snapshot': snapshot, 'environment': environment, 'evidence_value': evidence_value,
            'current_engineering_observations': {'current_module_producers': local['engineering']}}


def load_context(root, contract, evidence_ref):
    """Only the separately protected cumulative envelope can enter this branch."""
    value = read_project_evidence(root, evidence_ref)
    lineage_reads.io.exact_keys(value, {'schema', 'asset_id', 'contract_sha256', 'specification', 'snapshot', 'environment'},
                          'CUMULATIVE_ENVELOPE_FIELDS')
    need(selected(value['specification']) and value['asset_id'] == contract['asset_id']
         and value['contract_sha256'] == canonical_hash(contract), 'CUMULATIVE_ENVELOPE_SCOPE')
    current = build_context(root, contract, value['specification'])
    need(current['evidence_value'] == value, 'CUMULATIVE_CURRENT_CONTEXT_CHANGED')
    current['evidence_ref'] = evidence_ref
    return current
