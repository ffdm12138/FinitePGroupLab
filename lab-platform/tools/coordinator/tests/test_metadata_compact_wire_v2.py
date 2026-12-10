"""Portable, bounded tests of selected actual source; no Lean/DB/native custody.

Defaults work from tools/coordinator/tests, tools/coordinator or this local proposal directory.
FPG_OBSERVER_IMPLEMENTATION_DIR, FPG_OBSERVER_BASELINE_DIR and
FPG_OBSERVER_SUPPORT_DIR explicitly override locations and fail closed if wrong.
Only build/file collaborators are small test doubles; query, wire, expression,
name, scan, graph and companion validators execute actual selected source.
"""
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock
import ast
import copy
import hashlib
import json
import os
import platform
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
DEFAULT_IMPL = (HERE if (HERE / 'metadata_source.py').is_file() else
                HERE.parent if (HERE.parent / 'metadata_source.py').is_file() else
                HERE / 'candidate')
IMPL = Path(os.environ.get('FPG_OBSERVER_IMPLEMENTATION_DIR', str(DEFAULT_IMPL))).resolve()
DEFAULT_BASE = HERE / 'testdata' if (HERE / 'testdata/metadata_source_before_compact_wire_v2.txt').is_file() else HERE / 'original'
BASE = Path(os.environ.get('FPG_OBSERVER_BASELINE_DIR', str(DEFAULT_BASE))).resolve()
DEFAULT_SUPPORT = IMPL if (IMPL / 'theorem_tree.py').is_file() else HERE / 'test_support'
SUPPORT = Path(os.environ.get('FPG_OBSERVER_SUPPORT_DIR', str(DEFAULT_SUPPORT))).resolve()
NAMES = ('metadata_source.py', 'bounded_metadata.py', 'certification_observe.py')
RAW = {n: (IMPL / n).read_bytes() for n in NAMES}
OLD = {}
for n, expected in [('metadata_source.py', 'ad2b18a81c1d4f78749106c8af1baeb07dc21b027094e3888faa66826cd59222'),
                    ('bounded_metadata.py', 'f3f5feb98f7a12aebe3cccdac588298d6fb23791a68c91493ffbc0d04d61aec7')]:
    p = BASE / (n.removesuffix('.py') + '_before_compact_wire_v2.txt')
    if not p.is_file():
        p = BASE / n
    OLD[n] = p.read_bytes()
    if hashlib.sha256(OLD[n]).hexdigest() != expected:
        raise RuntimeError('EXACT_V1_BASELINE_REQUIRED:' + n)
SUPPORT_RAW = {n: (SUPPORT / n).read_bytes() for n in
               ('bounded_inspection_contract.py', 'theorem_tree.py', 'bounded_inspector.lean')}
SHARED_TEMPLATE = SUPPORT_RAW['bounded_inspector.lean'].decode('utf-8-sig').replace('\r\n', '\n')

def module(name, raw):
    obj = ModuleType(name)
    obj.__file__ = str(IMPL / (name + '.py'))
    exec(compile(raw, obj.__file__, 'exec'), obj.__dict__)
    return obj

inputs = ModuleType('build_input_manifest')
inputs.MAX_MODULES, inputs.MAX_SOURCE_BYTES = 10000, 16 << 20
inputs.plain = Path
inputs.read_file = lambda p, **kw: (SUPPORT_RAW['bounded_inspector.lean'], {})
render_stub = ModuleType('bounded_inspection_source')
def unused_render(*a, **kw):
    raise AssertionError('UNUSED_COLLABORATOR_WAS_CALLED')
render_stub.render_inspector = unused_render
with mock.patch.dict(sys.modules, {'build_input_manifest': inputs, 'bounded_inspection_source': render_stub}):
    contract_codec = module('bounded_inspection_contract', SUPPORT_RAW['bounded_inspection_contract.py'])
    with mock.patch.dict(sys.modules, {'bounded_inspection_contract': contract_codec}):
        tree = module('theorem_tree', SUPPORT_RAW['theorem_tree.py'])
        src = module('metadata_source', RAW['metadata_source.py'])
        oldsrc = module('metadata_source_baseline', OLD['metadata_source.py'])
        with mock.patch.dict(sys.modules, {'metadata_source': src, 'theorem_tree': tree}):
            wire = module('bounded_metadata', RAW['bounded_metadata.py'])
        with mock.patch.dict(sys.modules, {'metadata_source': oldsrc, 'theorem_tree': tree}):
            oldwire = module('bounded_metadata_baseline', OLD['bounded_metadata.py'])

MOD, ROOT = 'FinitePGroups.Fixture', 'FinitePGroups.Fixture.root'
IMPORTS = {'FinitePGroups.Fixture': ['Init'], 'Init': [], 'Lean': ['Init']}
TYPE = {'codec': tree.TYPE_CODEC, 'root': 0, 'nodes': [['const', [['s', 'propext']], []]], 'levels': []}

def imp(name, flag=0):
    return {'module': name, 'import_all': bool(flag & 1), 'exported': bool(flag & 2), 'meta': bool(flag & 4)}

def declaration(name=ROOT, *, theorem=True):
    return {'name': name, 'name_components': [['s', x] for x in name.split('.')],
            'declaration_kind': 'theorem' if theorem else 'axiom',
            'declaring_module': MOD if theorem else 'Init', 'unsafe': False, 'partial': False,
            'body_status': 'PRESENT' if theorem else 'NO_BODY',
            'type_dependencies': ['propext'] if theorem else [],
            'body_dependencies': ['propext'] if theorem else [], 'structural_dependencies': [],
            'dependencies': ['propext'] if theorem else [],
            'type_scan_nodes': 1, 'body_scan_nodes': int(theorem), 'rule_scan_nodes': 0}

def query(compact=False, companion=False):
    q = src.query(MOD, [ROOT])
    if companion:
        q = src.query_with_companion(q, exports=[ROOT], scope_modules=[MOD], loaded_regions=True)
    return src.query_with_compact_wire(q) if compact else q

def records(q):
    compact = src.compact_wire_selected(q)
    header = {'schema': src.COMPACT_WIRE_SCHEMA if compact else wire.WIRE_SCHEMA,
              'query_sha256': tree.digest(q), 'limits': q['limits'], 'exports': q['fqns'],
              'target_module': MOD, 'type_codec': tree.TYPE_CODEC, 'name_codec': wire.NAME_CODEC,
              'dependency_mode': wire.MODE, 'assurance': wire.ASSURANCE}
    if compact:
        header['wire_encoding'] = q['wire_encoding']
    rows = [('header', header)]
    rows.extend(('module', {'module': m, 'has_data': True, 'is_module': True,
                           'imports': [imp(n) for n in IMPORTS[m]]}) for m in sorted(IMPORTS))
    for d in (declaration(), declaration('propext', theorem=False)):
        rows.append(('declaration', wire.encode_declaration_wire_v2(d) if compact else d))
    rows.append(('target', {'name': ROOT, 'declaring_module': MOD, 'level_parameters': [],
                           'type_expr': copy.deepcopy(TYPE), 'type_display': 'synthetic exact type',
                           'type_display_authoritative': False, 'axioms': ['propext']}))
    rows.append(('footer', {'schema': 'LEAN_BOUNDED_METADATA_COMPLETE_V2' if compact else 'LEAN_BOUNDED_METADATA_COMPLETE_V1',
                           'declarations': sorted([ROOT, 'propext']), 'count': 2,
                           'expression_nodes': 3, 'dependency_edges': 1, 'complete': True}))
    return rows

def serialize(q, rows):
    prefixes = wire.metadata_prefixes(q)
    return ''.join(prefixes[k] + tree.canonical(v).decode() + '\n' for k, v in rows)

def companion(q):
    item = q['semantic_inspection']
    h = {'schema': tree.SCHEMA, 'exports': [ROOT], 'scope_modules': [MOD], 'limits': item['limits'],
         'type_codec': tree.TYPE_CODEC, 'body_identity_codec': tree.BODY_CODEC,
         'type_display_mode': 'NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN',
         'assurance': 'LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY'}
    d = {k: v for k, v in declaration().items() if k not in {'unsafe', 'partial', 'structural_dependencies', 'rule_scan_nodes'}}
    d.update(level_parameters=[], elaborated_type='synthetic exact type', type_expr=copy.deepcopy(TYPE),
             definition_expr=None, type_display_authoritative=False, body_representation=tree.BODY_CODEC,
             dependency_origins=[['propext', 'Init']], axioms=['propext'])
    rows = [('header', h), ('module', {'module': MOD, 'olean_path': 'C:/fixture.olean',
             'imports': [imp('Init')], 'has_data': True}), ('declaration', d),
            ('footer', {'schema': 'FPG_BOUNDED_INSPECTION_COMPLETE_V2', 'declarations': [ROOT], 'count': 1, 'complete': True})]
    return ''.join(tree.PREFIXES[k] + tree.canonical(v).decode() + '\n' for k, v in rows)

def parsed(q, rows=None):
    raw = serialize(q, records(q) if rows is None else rows)
    if q['schema'] in src.COMPANION_QUERY_SCHEMAS:
        raw += companion(q)
    return wire.parse_output(raw, query_value=q, expected_imports=IMPORTS)

def func_text(raw, name):
    n = next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(raw.decode(), n)

class World:
    def __init__(self):
        self.saved, self.plans = {}, []
        self.producer = {'build': {'validated_target': MOD}, 'subject': {'fqns': [ROOT],
            'asset_id': 'FIXTURE-ASSET', 'source_grade': 'SOURCE_THEOREM',
            'frozen_statement': self.ref('frozen.md', b'frozen')}, 'observation': {}}
    @staticmethod
    def ref(path, raw):
        return {'path': path, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    def write(self, root, path, value, raw=False):
        b = value if raw else tree.canonical(value)
        self.saved[path] = b
        return self.ref(path, b)
    def run(self, task):
        service = SimpleNamespace(_directory=lambda t, k: 'work/session/test/observe/',
            _current_ref=lambda *a: self.ref('reader.json', b'reader'), _folder=lambda *a: None,
            _write=self.write, _card=lambda t, k, target, directory, refs: {'task_id': t, 'target': target},
            _proposal=lambda root, directory, card: self.write(root, directory + 'admission.json', card))
        capsule = SimpleNamespace(headers=SimpleNamespace(_reader_context=lambda *a: {}),
            _derive_basis=lambda *a, **kw: {'modules': {n: {'imports': v} for n, v in IMPORTS.items()}},
            _reader_setup_from_context=lambda *a, **kw: {}, TASK_SCHEMA='TEST_METADATA',
            REFERENCE_FIELDS=('basis', 'query', 'reader_toolchain', 'reader_setup', 'producer'),
            _plan=lambda *a, **kw: self.plans.append(kw))
        env = {'inputs': inputs, 'service': service, 'capsule': capsule, 'metadata': wire,
               'PACKAGE_SCHEMA': 'LEAN_METADATA_OBSERVER_PREPARATION_V1', 'need': src.need,
               '_producer': lambda *a: copy.deepcopy(self.producer),
               '_producer_engineering_unpaid': lambda *a: [], '_compact_observation': lambda x: x,
               '_write_producer': lambda *a: (self.ref('producer.json', b'p'), self.ref('data.json', b'd')),
               '_write_receipt': lambda root, path, v: self.write(root, path, v)}
        exec(compile(func_text(RAW['certification_observe.py'], '_prepare_observe'), 'actual_prepare', 'exec'), env)
        result = env['_prepare_observe']('.', None, task_id=task, producer_build_id='B-fixture',
                 reader_toolchain_snapshot='reader.json', semantic_fqns=[ROOT])
        return result, json.loads(self.saved['work/session/test/observe/query.json']), json.loads(self.saved['work/session/test/observe/admission.json'])

class MetadataCompactWireTests(unittest.TestCase):
    def rejected(self, q, rows):
        with self.assertRaises(ValueError):
            parsed(q, rows)

    def test_legacy_driver_and_validation_functions_unchanged(self):
        self.assertEqual(src.DRIVER_TEMPLATE, oldsrc.DRIVER_TEMPLATE)
        for name in ('_declaration', '_target', '_complete', '_module', '_reachable'):
            self.assertEqual(func_text(RAW['bounded_metadata.py'], name), func_text(OLD['bounded_metadata.py'], name))
        self.assertIn('"COMPANION_TARGET_ORIGIN"', func_text(RAW['bounded_metadata.py'], '_parse_companion_output'))

    def test_legacy_render_bytes_all_query_variants(self):
        for loaded in (None, False, True):
            q = query()
            if loaded is not None:
                q = src.query_with_companion(q, exports=[ROOT], scope_modules=[MOD], loaded_regions=loaded)
            kwargs = dict(query_value=q, scope_modules=sorted(IMPORTS), shared_template=SHARED_TEMPLATE)
            self.assertEqual(src._render_source(**kwargs, driver_template=src.DRIVER_TEMPLATE),
                             oldsrc._render_source(**kwargs, driver_template=oldsrc.DRIVER_TEMPLATE))

    def test_v2_renderer_binding_and_native_array_equality(self):
        q = query(True, True)
        out = src._render_source(query_value=q, scope_modules=sorted(IMPORTS),
            shared_template=SHARED_TEMPLATE, driver_template=src.DRIVER_TEMPLATE)
        self.assertIn(tree.digest(q), out)
        self.assertIn('if values == deps then toJson (0 : Nat)', out)
        self.assertIn('FPG_METADATA_DECL_V2 ', out)
        self.assertNotIn('FPG_METADATA_DECL_V1 ', out)
        for token in ('scanConstants ci.type maxExpr', 'scanConstants value maxExpr', 'structuralEdges ci maxExpr',
                      'FPG_METADATA_LIMIT:TOTAL_SCAN', 'FPG_METADATA_TARGET_ORIGIN', 'FPG_METADATA_UNSAFE_DECLARATION'):
            self.assertIn(token, out)

    def test_encoding_shape_and_version_rejections(self):
        q = query(True)
        changes = [('schema', 'unknown'), ('dependency_reference', False), ('dependency_reference', 1),
                   ('declaration_fields', list(reversed(src.DECLARATION_WIRE_FIELDS)))]
        for key, value in changes:
            bad = copy.deepcopy(q); bad['wire_encoding'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError): src.checked_query(bad)
        for where in ('wire_encoding', 'root'):
            bad = copy.deepcopy(q); (bad['wire_encoding'] if where == 'wire_encoding' else bad)['unknown'] = 0
            with self.assertRaises(ValueError): src.checked_query(bad)

    def test_exact_equal_edge_slots_roundtrip(self):
        d = declaration(); d['structural_dependencies'] = d['dependencies'][:]
        row = wire.encode_declaration_wire_v2(d)
        self.assertEqual(row[7:10], [0, 0, 0])
        restored = wire.decode_declaration_wire_v2(row)
        self.assertEqual(restored, d)
        restored['body_dependencies'].append('not-an-alias')
        self.assertEqual(restored['dependencies'], d['dependencies'])

    def test_order_different_edges_are_never_referenced(self):
        d = declaration(); d['dependencies'] = ['A', 'B']; d['type_dependencies'] = ['B', 'A']
        d['body_dependencies'], d['structural_dependencies'] = [], ['A']
        row = wire.encode_declaration_wire_v2(d)
        self.assertEqual(row[7:10], [['B', 'A'], [], ['A']])
        self.assertEqual(wire.decode_declaration_wire_v2(row), d)

    def test_reference_rejects_bool_other_int_float_or_null(self):
        row = wire.encode_declaration_wire_v2(declaration())
        for slot in (7, 8, 9):
            for value in (False, True, -1, 1, 0.0, None, {}):
                bad = copy.deepcopy(row); bad[slot] = value
                with self.subTest(slot=slot, value=value), self.assertRaises(ValueError): wire.decode_declaration_wire_v2(bad)

    def test_dependencies_base_cannot_be_reference(self):
        for value in (0, False, {}, None):
            bad = wire.encode_declaration_wire_v2(declaration()); bad[10] = value
            with self.assertRaises(ValueError): wire.decode_declaration_wire_v2(bad)

    def test_wrong_slot_count_and_object_rejected(self):
        row = wire.encode_declaration_wire_v2(declaration())
        for bad in (row[:-1], row + [0], declaration(), tuple(row)):
            with self.assertRaises(ValueError): wire.decode_declaration_wire_v2(bad)

    def test_encoder_unknown_or_missing_fields_rejected(self):
        for operation in ('extra', 'missing'):
            d = declaration()
            if operation == 'extra': d['unknown'] = 0
            else: del d['rule_scan_nodes']
            with self.assertRaises(ValueError): wire.encode_declaration_wire_v2(d)

    def test_full_graph_digest_and_all_metadata_equal(self):
        oldq, newq = query(), query(True)
        before = oldwire.parse_output(serialize(oldq, records(oldq)), query_value=oldq, expected_imports=IMPORTS)
        after = parsed(newq)
        for key in ('declarations', 'targets', 'modules', 'footer', 'declaration_graph_sha256'):
            self.assertEqual(before[key], after[key])
        self.assertFalse(after['mathematical_acceptance'])

    def test_missing_scan_or_bad_counts_rejected_after_decode(self):
        q = query(True)
        for field, value in [('type_scan_nodes', 0), ('body_scan_nodes', 0), ('body_scan_nodes', True), ('rule_scan_nodes', 1)]:
            rows = records(q); rows[4][1][src.DECLARATION_WIRE_FIELDS.index(field)] = value
            self.rejected(q, rows)

    def test_unsafe_or_forged_origin_rejected_after_decode(self):
        q = query(True)
        for field, value in [('unsafe', True), ('partial', True), ('declaring_module', 'NotLoaded')]:
            rows = records(q); rows[4][1][src.DECLARATION_WIRE_FIELDS.index(field)] = value
            self.rejected(q, rows)

    def test_dependency_union_and_missing_transitive_node_rejected(self):
        q = query(True); rows = records(q); rows[4][1][10] = []
        rows[4][1][7], rows[4][1][8] = ['propext'], ['propext']
        self.rejected(q, rows)
        rows = records(q); del rows[5]
        rows[-1][1].update(declarations=[ROOT], count=1, expression_nodes=2)
        self.rejected(q, rows)

    def test_missing_module_and_wrong_totals_rejected(self):
        q = query(True); rows = records(q); del rows[1]
        self.rejected(q, rows)
        for key in ('expression_nodes', 'dependency_edges', 'count'):
            rows = records(q); rows[-1][1][key] += 1
            self.rejected(q, rows)

    def test_mixed_wire_prefix_or_header_schema_rejected(self):
        q = query(True); raw = serialize(q, records(q))
        for kind in ('header', 'module', 'declaration', 'target', 'footer'):
            bad = raw.replace(wire.metadata_prefixes(q)[kind], wire.PREFIXES[kind], 1)
            with self.assertRaises(ValueError): wire.parse_output(bad, query_value=q, expected_imports=IMPORTS)
        rows = records(q); rows[0][1]['schema'] = wire.WIRE_SCHEMA
        self.rejected(q, rows)

    def test_v1_array_and_v2_object_are_rejected(self):
        q = query(); rows = records(q); rows[4] = ('declaration', wire.encode_declaration_wire_v2(declaration()))
        self.rejected(q, rows)
        q = query(True); rows = records(q); rows[4] = ('declaration', declaration())
        self.rejected(q, rows)

    def test_footer_schema_missing_or_trailing_wire_rejected(self):
        q = query(True); rows = records(q); rows[-1][1]['schema'] = 'LEAN_BOUNDED_METADATA_COMPLETE_V1'
        self.rejected(q, rows)
        self.rejected(q, records(q)[:-1])
        self.rejected(q, records(q) + [('declaration', wire.encode_declaration_wire_v2(declaration()))])

    def test_companion_segment_unchanged_and_join_valid(self):
        oldq, newq = query(False, True), query(True, True)
        self.assertEqual(companion(oldq), companion(newq))
        before, after = parsed(oldq), parsed(newq)
        self.assertEqual(before['declarations'], after['declarations'])
        self.assertEqual(before['semantic_inspection'], after['semantic_inspection'])

    def test_companion_graph_mismatch_still_rejected(self):
        q = query(True, True); rows = records(q)
        rows[4][1][8] = []; rows[4][1][12] = 1
        self.rejected(q, rows)

    def test_module_import_flags_all_preserved(self):
        q = query(True); rows = records(q)
        rows[1][1]['imports'] = [imp('Init', n) for n in range(8)]
        observed = parsed(q, rows)
        self.assertEqual(observed['modules'][MOD]['imports'], rows[1][1]['imports'])

    def test_actual_prepare_requires_explicit_new_task_suffix(self):
        before, q1, card1 = World().run('TASK-FRONTIER-20261201-OBSERVE-FIXTURE-V1')
        after, q2, card2 = World().run('TASK-FRONTIER-20261201-OBSERVE-FIXTURE-COMPACT-WIRE-V2')
        self.assertNotIn('wire_encoding', q1)
        self.assertIn('wire_encoding', q2)
        self.assertEqual({k: v for k, v in q2.items() if k != 'wire_encoding'}, q1)
        self.assertEqual(card1['certification_subject'], card2['certification_subject'])
        self.assertFalse(before['native_execution']); self.assertFalse(after['mathematical_acceptance'])

    def test_v2_rejects_alternate_driver_and_query_drift(self):
        q = query(True)
        with self.assertRaises(ValueError):
            src._render_source(query_value=q, scope_modules=sorted(IMPORTS),
                shared_template=SHARED_TEMPLATE, driver_template=src.DRIVER_TEMPLATE + '\n')
        rows = records(q); rows[0][1]['query_sha256'] = '0' * 64
        self.rejected(q, rows)

    def test_fixed_caps_and_companion_origin_gate_are_unchanged(self):
        self.assertEqual(src.CAPS, oldsrc.CAPS)
        q = query(True); bad = copy.deepcopy(q); bad['limits']['max_batch_bytes'] += 1
        with self.assertRaises(ValueError): src.checked_query(bad)
        original = func_text(OLD['bounded_metadata.py'], '_parse_companion_output')
        selected = func_text(RAW['bounded_metadata.py'], '_parse_companion_output')
        tail = '    need(all(actual["declarations"][n]["declaring_module"] == query_value["target_module"]'
        self.assertEqual(original[original.index(tail):], selected[selected.index(tail):])

    def test_read_only_stream_audit_complete_small_fixture(self):
        audit_source = (HERE / 'audit_observer_wire_roundtrip.py').read_bytes()
        audit_env = {'__name__': 'wire_stream_fixture', '__file__': str(HERE / 'audit_observer_wire_roundtrip.py')}
        exec(compile(audit_source, audit_env['__file__'], 'exec'), audit_env)
        q = query(False, True); qr = tree.canonical(q)
        raw = (serialize(q, records(q)) + companion(q)).encode()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory); stdout = directory / 'original.stdout'; qp = directory / 'query.json'
            stdout.write_bytes(raw); qp.write_bytes(qr)
            args = SimpleNamespace(implementation_dir=IMPL, support_dir=SUPPORT, stdout=stdout, query=qp,
                expected_stdout_sha=hashlib.sha256(raw).hexdigest(), expected_stdout_bytes=len(raw),
                expected_query_sha=hashlib.sha256(qr).hexdigest())
            result = audit_env['audit'](args)
            self.assertEqual(result['original_declaration_graph_sha256'], result['decoded_declaration_graph_sha256'])
            self.assertEqual(result['original_declaration_graph_sha256'], parsed(q)['declaration_graph_sha256'])
            self.assertEqual(result['original_semantic_graph_sha256'], result['decoded_semantic_graph_sha256'])
            self.assertTrue(result['complete_closure']); self.assertTrue(result['footer_roundtrip'])
            self.assertFalse(result['certificate_created']); self.assertFalse(result['mathematical_acceptance'])
            self.assertEqual({p.name for p in directory.iterdir()}, {'original.stdout', 'query.json'})
            self.assertEqual(stdout.read_bytes(), raw)

if __name__ == '__main__':
    print(json.dumps({'python': platform.python_version(), 'implementation_dir': str(IMPL),
        'implementation_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in RAW.items()},
        'support_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in SUPPORT_RAW.items()},
        'native_execution': False, 'synthetic_only': True}, ensure_ascii=False), flush=True)
    unittest.main(verbosity=2)
