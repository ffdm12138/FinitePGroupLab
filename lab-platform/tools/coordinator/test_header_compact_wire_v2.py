"""Bounded synthetic checks of actual selected source bytes; no Lean/DB/processes.

Portable overrides:
  FPG_HEADER_IMPLEMENTATION_DIR=<actual tools/coordinator or candidate directory>
  FPG_HEADER_BASELINE_FILE=<exact original artifact_import_graph.py>
The input/service entry functions are extracted unchanged from the selected source
AST. Their filesystem, toolchain and writer collaborators use small in-memory data.
This is not a native Lean, Windows custody, L2, L3 or L4 test.
"""
from pathlib import Path, PureWindowsPath
from types import ModuleType, SimpleNamespace
from unittest import mock
from contextlib import ExitStack
import ast
import copy
import hashlib
import json
import os
import platform
import sys
import unittest

HERE = Path(__file__).resolve().parent
DEFAULT_IMPLEMENTATION = HERE if (HERE / 'artifact_import_graph.py').is_file() else HERE / 'candidate'
DEFAULT_BASELINE = HERE / 'testdata/artifact_import_graph_before_compact_v2.txt'
if not DEFAULT_BASELINE.is_file():
    DEFAULT_BASELINE = HERE / 'original/artifact_import_graph.py'
IMPLEMENTATION = Path(os.environ.get('FPG_HEADER_IMPLEMENTATION_DIR', str(DEFAULT_IMPLEMENTATION))).resolve()
BASELINE = Path(os.environ.get('FPG_HEADER_BASELINE_FILE', str(DEFAULT_BASELINE))).resolve()
NAMES = ('artifact_import_graph.py', 'artifact_header_inputs.py', 'certification_service.py')
SOURCES = {name: (IMPLEMENTATION / name).read_bytes() for name in NAMES}
BASE_RAW = BASELINE.read_bytes()
BASE_SHA = '6419c110e34018ca8899a764fe0b5af6a13c02d54f36ae5491d3ada7d5d5e706'
if hashlib.sha256(BASE_RAW).hexdigest() != BASE_SHA:
    raise RuntimeError('EXACT_V1_BASELINE_REQUIRED')

def module(name, raw):
    result = ModuleType(name)
    exec(compile(raw, name, 'exec'), result.__dict__)
    return result

g = module('selected_artifact_import_graph', SOURCES[NAMES[0]])
old = module('baseline_artifact_import_graph', BASE_RAW)

def subset(raw, names, environment):
    tree = ast.parse(raw)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    if {n.name for n in nodes} != set(names):
        raise RuntimeError('FUNCTION_SELECTION_CHANGED')
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'actual_selected_functions', 'exec'), environment)
    return SimpleNamespace(**environment)

def reference(path, raw, **extra):
    return {'path': path, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), **extra}

def base_query():
    modules = []
    for name in ('Fixture.A', 'Fixture.B', 'Fixture.C'):
        path = 'C:\\work\\群论样例\\.lake\\build\\lib\\lean\\' + name.replace('.', '\\') + '.olean'
        modules.append({'module': name, 'olean_parts': [path] if name.endswith('.C') else
            [path, path + '.server', path + '.private'], 'ir_parts': [] if name.endswith('.C') else
            [path[:-6] + '.ir.sig', path[:-6] + '.ir']})
    return {'schema': g.QUERY_SCHEMA, 'toolchain': 'leanprover/lean4:v4.34.0-rc1',
        'basis': reference('work/session/test/basis.json', b'basis'),
        'roots': [x['module'] for x in modules], 'modules': modules}

def imp(name, flags):
    return {'module': name, 'import_all': bool(flags & 1), 'exported': bool(flags & 2), 'meta': bool(flags & 4)}

def parts(query):
    result = []
    for selection in query['modules']:
        name = selection['module']
        for group in ('olean', 'ir'):
            for i, path in enumerate(selection[group + '_parts']):
                imports = []
                if name.endswith('.A'):
                    imports = ([imp('Fixture.C', f) for f in range(8)] + [imp('Fixture.B', 2)] if group == 'olean' and i == 0 else
                        [imp('Fixture.B', (i + 1) % 8), imp('Fixture.C', (i + 4) % 8)])
                elif name.endswith('.B'):
                    imports = [imp('Fixture.C', (i + 2) % 8)]
                mode = not name.endswith('.C')
                if group == 'ir' and i == 0:
                    imports, mode = [], False
                result.append({'record': 'part', 'requested_module': name, 'group': group,
                    'loaded_path': path, 'mapped_bytes': 100 + i + 10 * (group == 'ir'),
                    'is_memory_mapped': i != 1, 'is_module': mode, 'imports': imports})
    return result

def frozen_basis(query, observed):
    modules = {}
    for selected in query['modules']:
        name = selected['module']
        rows = [x for x in observed if x['requested_module'] == name]
        suffixes = g.PARTS if len(rows) == 5 else ('olean',)
        by_path = {x['loaded_path']: x for x in rows}
        base = selected['olean_parts'][0][:-6]
        artifacts = []
        for suffix in suffixes:
            p = base + '.' + suffix
            artifacts.append({'location': 'repository', 'path': '.lake/build/lib/lean/' + name.replace('.', '/') + '.' + suffix,
                              'bytes': by_path[p]['mapped_bytes'], 'sha256': 'c' * 64})
        modules[name] = {'source': {'location': 'repository', 'path': name.replace('.', '/') + '.lean',
                                  'bytes': 3, 'sha256': 'b' * 64},
                         'imports': sorted({x['module'] for row in rows for x in row['imports']}), 'artifacts': artifacts}
    return {'schema': 'LEAN_FROZEN_INPUT_BASIS_V1', 'scope': 'FROZEN_INPUT_SELECTION_NOT_A_MATHEMATICAL_CERTIFICATE',
        'toolchain': query['toolchain'], 'root_inputs': [], 'toolchain_files': [], 'setup_snapshots': [], 'modules': modules}

def encoded(query, row):
    names = [x['module'] for x in query['modules']]
    m = names.index(row['requested_module'])
    group = ('olean', 'ir').index(row['group'])
    path_index = query['modules'][m][row['group'] + '_parts'].index(row['loaded_path'])
    return {'record': 'part', 'data': [m, group, path_index, row['mapped_bytes'], row['is_memory_mapped'], row['is_module'],
        [[names.index(x['module']), int(x['import_all']) + 2 * int(x['exported']) + 4 * int(x['meta'])] for x in row['imports']]]}

def wire(query, rows=None, *, compact=None, footer=None, header=None):
    compact = query['schema'] == g.QUERY_SCHEMA_V2 if compact is None else compact
    prefix = g.PREFIX_V2 if compact else g.PREFIX
    schema = g.WIRE_SCHEMA_V2 if compact else g.WIRE_SCHEMA
    cap = g.MAX_OUTPUT_BYTES_V2 if compact else g.MAX_OUTPUT_BYTES
    h = {'record': 'header', 'schema': schema, 'query_sha256': g.digest(query), 'roots': query['roots'],
         'max_modules': g.MAX_MODULES, 'max_output_bytes': cap}
    if header is not None:
        h.update(header)
    body = parts(query) if rows is None else rows
    body = [encoded(query, row) if compact and row.get('record') == 'part' and 'data' not in row else row for row in body]
    f = {'record': 'footer', 'visited_modules': len(query['modules']), 'input_graph_closed': True, 'mathematical_acceptance': False}
    if footer is not None:
        f.update(footer)
    return b''.join(prefix.encode() + g.canonical(x) for x in [h, *body, f])

class World:
    """No disk: original content readers and write targets are typed test doubles."""
    def __init__(self, compact=False):
        self.root = PureWindowsPath('C:/work/群论样例')
        self.query = base_query()
        self.basis = frozen_basis(self.query, parts(self.query))
        self.files = {}
        self.basis_ref = self.put('work/session/test/basis.json', g.canonical(self.basis))
        self.query['basis'] = self.basis_ref
        if compact:
            self.query['schema'] = g.QUERY_SCHEMA_V2
        self.query_ref = self.put('work/session/test/query.json', g.canonical(self.query))
        self.reader_ref = self.put('work/session/test/reader_toolchain.json', b'{}\n')
        self.setup_ref = self.put('work/session/test/reader_setup.json', b'{}\n')
        self.target = 'work/session/test/bounded_inspector.lean'
        source = g.render_source(self.query, query_file=str(self.root / self.query_ref['path']) if compact else None).encode()
        self.source_ref = self.put(self.target, source)
        self.binding = {'schema': 'LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1', 'basis': self.basis_ref,
            'query': self.query_ref, 'reader_toolchain': self.reader_ref, 'reader_setup': self.setup_ref}
        self.inputs = SimpleNamespace(plain=lambda x: x, toolchain_root=lambda root: (self.query['toolchain'], PureWindowsPath('C:/Lean')),
            strict_json=g.strict_json, read_bound=self.bound, canonical=g.canonical,
            source_path=lambda root, kind, target: root / (target if kind == 'LEAN_FILE' else target.replace('.', '/') + '.lean'),
            read_file=self.read_file, resolve_file=self.resolve_file, _ordered=lambda refs: list({x['path']:x for x in refs}.values()),
            MODULE=g.MODULE, MAX_MODULES=g.MAX_MODULES, BASIS_SCHEMA=self.basis['schema'], BASIS_SCOPE=self.basis['scope'])
        env = {'graph':g, 'inputs':self.inputs, 'hashlib':hashlib, 'os':os, 'HeaderInputError':ValueError,
            'MAX_QUERY_BYTES':g.MAX_READER_BYTES, 'SELECTION_SCHEMA':'LEAN_ARTIFACT_HEADER_DATA_SELECTION_V1',
            'SCOPE':'HEADER_DATA_ONLY_NOT_COMPILATION_CLOSURE',
            'REFERENCE_FIELDS':('basis','query','reader_toolchain','reader_setup'), '_target':lambda *x:None,
            'binding':lambda x:x, 'verify_reader_environment':lambda *x:None,
            '_reader_refs':lambda *x:([], PureWindowsPath('C:/Lean')), '_control_refs':lambda *x:[],
            '_data_refs':lambda root,pinned,value,basis,source:env['_fixed_data_refs'](root,pinned,value,basis,source)}
        self.headers = subset(SOURCES[NAMES[1]], ['need','_basis','_query_binding','_fixed_data_refs','_description','_digest','plan','guard_selection'], env)

    def put(self, path, raw):
        self.files[path] = raw
        return reference(path, raw)

    def bound(self, root, ref, limit=None):
        raw = self.files[ref['path']]
        if reference(ref['path'], raw) != ref or (limit is not None and len(raw) > limit):
            raise ValueError('SYNTHETIC_BOUND_CONTENT_CHANGED')
        return raw

    def read_file(self, path, **kwargs):
        key = path.relative_to(self.root).as_posix()
        raw = self.files[key]
        return raw, {k:v for k,v in reference(key, raw).items() if k != 'path'}

    def resolve_file(self, root, pinned, ref):
        return (root if ref.get('location', 'repository') == 'repository' else pinned) / ref['path']

    def context(self, graph=g, basis=None):
        basis = self.basis if basis is None else basis
        maps = {x['module']:x for x in self.query['modules']}
        def observed(root, pinned, name, record):
            row = maps[name]
            paths = row['olean_parts'] + row['ir_parts']
            keys = ('olean','olean.server','olean.private','ir.sig','ir') if len(paths) == 5 else ('olean',)
            return dict(zip(keys, paths))
        stack = ExitStack()
        stack.enter_context(mock.patch.object(graph, '_context', return_value=(self.root, PureWindowsPath('C:/Lean'), basis)))
        stack.enter_context(mock.patch.object(graph, '_module_files', side_effect=observed))
        return stack

    def plan(self, guard=False, source_sha=None):
        with self.context():
            function = self.headers.guard_selection if guard else self.headers.plan
            return function(self.root, binding_value=self.binding, build_kind='LEAN_FILE', target=self.target,
                source_fingerprint=self.source_ref['sha256'] if source_sha is None else source_sha, environment={})

    def service(self):
        def write(root, path, value, raw=False):
            data = value if raw else g.canonical(value)
            if path in self.files and self.files[path] != data:
                raise ValueError('EXCLUSIVE_OUTPUT_CONFLICT')
            return self.put(path, data)
        self.inputs.root_reference = lambda root,path:reference(path.relative_to(root).as_posix(), self.files[path.relative_to(root).as_posix()])
        self.inputs.capture_basis = lambda *a,**k:self.basis
        self.inputs._expected_inputs = lambda *a,**k:None
        env = {'inputs':self.inputs, 'graph':g, 'headers':SimpleNamespace(TASK_SCHEMA=self.binding['schema'],
            capture_reader_toolchain=lambda root:{}, reader_setup=lambda *a,**k:{}),
            'need':self.headers.need, 'HEADER_PACKAGE_SCHEMA':'LEAN_HEADER_PREPARATION_V1',
            '_directory':lambda task,kind:'work/session/test/' + task + '/',
            'scope_guard':SimpleNamespace(static_intent_reason=lambda *x:''),
            '_current_ref':lambda root,path:reference(path,self.files[path]), '_folder':lambda *x:None,
            '_write':write, '_write_receipt':write,
            '_card':lambda task,kind,target,directory,refs:{'task_id':task,'refs':refs},
            '_proposal':lambda root,directory,card:write(root,directory+'admission.json',card)}
        return subset(SOURCES[NAMES[2]], ['prepare_header'], env)


class HeaderCompactWireV2Tests(unittest.TestCase):
    def test_01_v1_renderer_exact_bytes_unicode_and_original_template(self):
        self.assertEqual(g._READER_TEMPLATE, old._READER_TEMPLATE)
        for q in (base_query(), {**base_query(), 'roots':['Fixture.A']}):
            self.assertEqual(g.render_source(q).encode(), old.render_source(q).encode())

    def test_02_v1_large_literal_fallback_keeps_original_bytes(self):
        q = base_query()
        for row in q['modules']:
            for key in ('olean_parts','ir_parts'):
                row[key] = [x.replace('C:\\work', 'C:\\' + '\\'.join(['longsegment'] * 180)) for x in row[key]]
        payload = g.canonical(q).decode()
        raw_source = old._READER_TEMPLATE.replace('__QUERY_SHA256__', old.digest(q)).replace('"__MAIN_FROZEN_QUERY_JSON__"', 'r#"' + payload + '"#')
        cap = len(raw_source.encode())
        with mock.patch.object(g, 'MAX_READER_BYTES', cap), mock.patch.object(old, 'MAX_READER_BYTES', cap):
            self.assertEqual(g.render_source(q), old.render_source(q))
            self.assertIn('r#"', g.render_source(q))

    def test_03_v1_parser_matches_original_full_result(self):
        w = World()
        raw = wire(w.query)
        with w.context(), w.context(old):
            self.assertEqual(g.parse_headers(w.root,raw,w.query), old.parse_headers(w.root,raw,w.query))

    def test_04_v1_malformed_records_keep_original_rejections(self):
        q = base_query(); rows = parts(q)
        variants = [wire(q)[:-1], wire(q,header={'query_sha256':'0'*64}), wire(q,rows+rows[:1]),
                    wire(q,footer={'mathematical_acceptance':True}), wire(q).replace(g.PREFIX.encode(),g.PREFIX_V2.encode(),1)]
        for raw in variants:
            failures = []
            for api in (old,g):
                try:
                    records, footer = api._wire_records(raw,q)
                    api._parse_parts(records,q)
                except ValueError as e:
                    failures.append(str(e))
            self.assertEqual(len(failures),2)
            self.assertEqual(*failures)

    def test_05_v2_decodes_identical_parts_all_flags_duplicates_and_modes(self):
        q = {**base_query(),'schema':g.QUERY_SCHEMA_V2}
        rows = parts(q)
        actual,_ = g._wire_records(wire(q,rows),q)
        self.assertEqual(actual,rows)
        self.assertEqual(actual[0]['imports'][:8],[imp('Fixture.C',x) for x in range(8)])
        self.assertEqual(actual[3]['imports'],[])
        self.assertNotEqual(actual[0]['imports'],actual[1]['imports'])

    def test_06_v2_and_v1_join_same_exact_graph_no_math_credit(self):
        w = World()
        q2 = {**w.query,'schema':g.QUERY_SCHEMA_V2}
        with w.context():
            a = g.parse_headers(w.root,wire(w.query),w.query)
            b = g.parse_headers(w.root,wire(q2),q2)
        self.assertEqual(a['graph'],b['graph'])
        for key in ('native_evidence_validated','source_artifact_lineage_validated','mathematical_acceptance'):
            self.assertIs(b['observation'][key],False)
        self.assertLess(len(wire(q2)),len(wire(w.query)) / 2)

    def test_07_v2_rejects_wrong_shape_module_group_and_part_indexes(self):
        q = {**base_query(),'schema':g.QUERY_SCHEMA_V2}
        good = encoded(q,parts(q)[0])
        variants = [{**good,'extra':1}, {'record':'part','data':good['data'][:-1]}]
        for index,bad in ((0,True),(0,-1),(0,3),(1,True),(1,2),(2,-1),(2,3),(2,'0')):
            row = copy.deepcopy(good); row['data'][index]=bad; variants.append(row)
        for row in variants:
            with self.subTest(row=row),self.assertRaises(ValueError):
                g._wire_records(wire(q,[row]),q)

    def test_08_v2_rejects_import_aliases_flags_and_unknown_indexes(self):
        q = {**base_query(),'schema':g.QUERY_SCHEMA_V2}
        for bad in ([True,0],[-1,0],[3,0],[0,True],[0,-1],[0,8],[0,1.0],[0],{'module':0}):
            row = encoded(q,parts(q)[0]); row['data'][6] = [bad]
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,'COMPACT_IMPORT_INDEX_FLAGS'):
                g._wire_records(wire(q,[row]),q)

    def test_09_v2_keeps_missing_actual_import_failure_details(self):
        q = {**base_query(),'schema':g.QUERY_SCHEMA_V2}
        missing = {'record':'missing','requested_module':'Fixture.A','import':'Missing.Parent'}
        with self.assertRaises(g.ArtifactGraphError) as caught:
            g._wire_records(wire(q,[missing]),q)
        self.assertEqual(caught.exception.details,{'missing_imports':[{'from_module':'Fixture.A','module':'Missing.Parent'}]})

    def test_10_v2_full_checks_reject_duplicate_missing_size_and_mode_drift(self):
        w=World(True); q=w.query; rows=parts(q)
        cases=[(rows+rows[:1],'DUPLICATE_PART'),(rows[1:],'MISSING_MODULE_PART')]
        for key,value,reason in (('mapped_bytes',1,'MAPPED_PART_SIZE'),('is_module',False,'ACTUAL_MODULE_MODE'),
                                 ('is_memory_mapped',1,'OBSERVED_PART_TYPES')):
            changed=copy.deepcopy(rows); changed[0][key]=value; cases.append((changed,reason))
        for changed,reason in cases:
            with self.subTest(reason=reason),w.context(),self.assertRaisesRegex(ValueError,reason):
                g.parse_headers(w.root,wire(q,changed),q)

    def test_11_v2_full_closure_checks_cycles_missing_and_unreachable(self):
        q={**base_query(),'schema':g.QUERY_SCHEMA_V2}; rows=parts(q)
        cycle=copy.deepcopy(rows); cycle[-1]['imports']=[imp('Fixture.A',0)]
        missing=rows[:-1]
        isolated=copy.deepcopy(rows)
        for row in isolated:
            row['imports']=[]
        for query,changed,reason in ((q,cycle,'ACTUAL_IMPORT_CYCLE'),(q,missing,'MISSING_MODULE_HEADER'),
                                     ({**q,'roots':['Fixture.A']},isolated,'EXTRA_UNREACHABLE_MODULE')):
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                records,_=g._wire_records(wire(query,changed),query)
                _,imports=g._parse_parts(records,query)
                g._closed_modules(query,imports)

    def test_12_v2_does_not_fill_missing_source_imports_or_part_observations(self):
        w=World(True); changed=copy.deepcopy(w.basis)
        changed['modules']['Fixture.A']['imports']=['Fixture.B']
        with w.context(basis=changed),self.assertRaisesRegex(ValueError,'ARTIFACT_SOURCE_IMPORT_DRIFT'):
            g.parse_headers(w.root,wire(w.query),w.query)
        rows=parts(w.query); rows[3]['imports']=[imp('Fixture.B',0)]
        with w.context(),self.assertRaisesRegex(ValueError,'INVALID_EMPTY_IR_SIGNATURE_HEADER'):
            g.parse_headers(w.root,wire(w.query,rows),w.query)

    def test_13_v2_version_digest_header_and_footer_fail_closed(self):
        q={**base_query(),'schema':g.QUERY_SCHEMA_V2}
        variants=[wire(q,compact=False),wire(q,header={'schema':g.WIRE_SCHEMA}),wire(q,header={'max_output_bytes':g.MAX_OUTPUT_BYTES}),
                  wire(q,header={'query_sha256':'0'*64}),wire(q,footer={'input_graph_closed':False}),
                  wire(q,footer={'visited_modules':True}),wire(q,footer={'extra':1}),wire(q)[:-1]]
        for raw in variants:
            with self.subTest(prefix=raw[:40]),self.assertRaises(ValueError):
                g._wire_records(raw,q)

    def test_14_v2_size_and_line_bounds_no_policy_increase(self):
        q={**base_query(),'schema':g.QUERY_SCHEMA_V2}; raw=wire(q)
        self.assertEqual(g.MAX_OUTPUT_BYTES,old.MAX_OUTPUT_BYTES)
        self.assertEqual(g.MAX_OUTPUT_BYTES_V2,16<<20)
        with mock.patch.object(g,'MAX_OUTPUT_BYTES_V2',len(raw)-1),self.assertRaisesRegex(ValueError,'OUTPUT_BOUND_OR_TRUNCATED'):
            g._wire_records(raw,q)
        with mock.patch.object(g,'MAX_RECORD_BYTES',20),self.assertRaisesRegex(ValueError,'WIRE_PREFIX_OR_LINE_LIMIT'):
            g._wire_records(raw,q)

    def test_15_v2_file_renderer_requires_exact_absolute_path_and_lf_size(self):
        q={**base_query(),'schema':g.QUERY_SCHEMA_V2}
        for path in (None,'relative/query.json','C:\\work\\..\\query.json','C:\\work\\query.json\n'):
            with self.subTest(path=path),self.assertRaises(ValueError):
                g.render_source(q,query_file=path)
        source=g.render_source(q,query_file='C:\\work\\群论样例\\query.json')
        self.assertIn('IO.FS.readBinFile "C:\\\\work\\\\群论样例\\\\query.json"',source)
        self.assertIn('raw.size != '+str(len(g.canonical(q))),source)
        self.assertIn('raw[raw.size - 1]! != 10',source)
        self.assertIn(g.digest(q),source)
        self.assertNotIn('__',source)
        self.assertNotIn('"olean_parts"',source.split('#eval do',1)[1])
        with self.assertRaisesRegex(ValueError,'V1_QUERY_FILE_FORBIDDEN'):
            g.render_source(base_query(),query_file='C:\\query.json')

    def test_16_v2_reader_checks_observed_names_paths_before_index_encoding(self):
        source=g.render_source({**base_query(),'schema':g.QUERY_SCHEMA_V2},query_file='C:\\query.json')
        describe=source[source.index('@[noinline] def describeGroup'):source.index('unsafe def inspect')]
        self.assertLess(describe.index('paths[i]!.toString == region.filePath.toString'),describe.index('toJson observedPartIndex'))
        self.assertLess(describe.index('labels[dependency]? != some item.module.toString'),describe.index('imports := imports.push'))
        self.assertIn('for item in data.imports do',describe)
        self.assertIn('toJson region.size.toNat, toJson region.isMemoryMapped, toJson data.isModule',describe)
        self.assertIn('return (loaded.map (·.2), next, missing)',describe)
        self.assertIn('for region in regions.reverse do region.free',source)

    def test_17_real_plan_and_guard_v1_v2_select_same_frozen_inputs(self):
        for compact in (False,True):
            w=World(compact)
            planned=w.plan(); guarded,entries=w.plan(True)
            self.assertEqual(planned,guarded)
            self.assertEqual(entries,list(zip(planned['paths'],planned['files'])))
            self.assertIn(w.query_ref['path'],[x['path'] for x in planned['files']])
            self.assertFalse(planned['mathematical_acceptance'])
            self.assertFalse(planned['compilation_closure_qualified'])

    def test_18_real_plan_rejects_query_lf_source_and_bound_path_substitution(self):
        for changed in ('lf','source','path'):
            w=World(True)
            if changed=='lf':
                w.binding['query']=w.put(w.query_ref['path'],g.canonical(w.query).replace(b'\n',b'\r\n'))
            elif changed=='source':
                w.source_ref=w.put(w.target,w.files[w.target]+b'-- altered\n')
            else:
                w.binding['query']=w.put('work/session/other/query.json',g.canonical(w.query))
            for guard in (False,True):
                with self.subTest(changed=changed,guard=guard),self.assertRaises(ValueError):
                    w.plan(guard)

    def test_19_real_guard_rejects_query_basis_path_and_schema_drift(self):
        for mutation in ('module_path','roots','schema'):
            w=World(True); q=copy.deepcopy(w.query)
            if mutation=='module_path':
                q['modules'][2]['olean_parts'][0]=q['modules'][2]['olean_parts'][0].replace('C:\\work','D:\\work')
            elif mutation=='roots': q['roots']=['Fixture.A']
            else: q['schema']='LEAN_ARTIFACT_HEADER_QUERY_V3'
            w.binding['query']=w.put(w.query_ref['path'],g.canonical(q))
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                w.plan(True)

    def test_20_real_preparer_only_explicit_task_suffix_activates_v2(self):
        for suffix,compact in (('V1',False),('V2',False),('COMPACT-WIRE-V2',True)):
            w=World(); module_name='Fixture.Target'
            w.put('Fixture/Target.lean',b'import Fixture.A\n')
            w.put('existing.setup.json',b'{}\n')
            task='TASK-FRONTIER-20261201-HEADER-TEST-'+suffix
            with w.context():
                result=w.service().prepare_header(w.root,task_id=task,module=module_name,setup_paths=['existing.setup.json'])
            package=json.loads(w.files[result['package']['path']])
            query=json.loads(w.files[package['binding']['query']['path']])
            self.assertEqual(query['schema'],g.QUERY_SCHEMA_V2 if compact else g.QUERY_SCHEMA)
            reader=w.files[package['reader_source']['path']]
            self.assertEqual(reader,g.render_source(query,query_file=str(w.root/package['binding']['query']['path']) if compact else None).encode())
            self.assertFalse(result['native_execution'])
            self.assertFalse(result['mathematical_acceptance'])

    def test_21_real_preparer_preserves_exclusive_publication_and_existing_basis(self):
        w=World(); w.put('Fixture/Target.lean',b'import Fixture.A\n'); setup=w.put('existing.setup.json',b'{}\n')
        w.basis['setup_snapshots']=[setup]
        reused=w.put('frozen/basis.json',g.canonical(w.basis))
        w.query['basis']=reused
        task='TASK-FRONTIER-20261201-HEADER-TEST-COMPACT-WIRE-V2'
        with w.context():
            svc=w.service()
            first=svc.prepare_header(w.root,task_id=task,module='Fixture.Target',setup_paths=['existing.setup.json'],basis_snapshot=reused['path'])
            second=svc.prepare_header(w.root,task_id=task,module='Fixture.Target',setup_paths=['existing.setup.json'],basis_snapshot=reused['path'])
            self.assertEqual(first,second)
            package=json.loads(w.files[first['package']['path']])
            self.assertEqual(package['binding']['basis'],reused)
            w.files[package['reader_source']['path']]=b'not-the-renderer'
            with self.assertRaisesRegex(ValueError,'EXCLUSIVE_OUTPUT_CONFLICT'):
                svc.prepare_header(w.root,task_id=task,module='Fixture.Target',setup_paths=['existing.setup.json'],basis_snapshot=reused['path'])

    def test_22_unchanged_full_graph_trust_checks_and_invalid_schema(self):
        names=('_context','_module_files','_expected_query','_parse_parts','_closed_modules','_join_parts','_reject_missing_imports')
        def functions(raw):
            return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)}
        a,b=functions(BASE_RAW),functions(SOURCES[NAMES[0]])
        for name in names:
            self.assertEqual(a[name],b[name],name)
        for schema in ('LEAN_ARTIFACT_HEADER_QUERY_V3',None,True,[]):
            with self.subTest(schema=schema),self.assertRaises(ValueError):
                g._query_shape({**base_query(),'schema':schema})


if __name__=='__main__':
    print(json.dumps({'python':platform.python_version(),'implementation_dir':str(IMPLEMENTATION),
        'loaded_source_bytes':[{'path':str(IMPLEMENTATION/name),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()} for name,raw in SOURCES.items()],
        'baseline':{'path':str(BASELINE),'bytes':len(BASE_RAW),'sha256':hashlib.sha256(BASE_RAW).hexdigest()},
        'native_executed':False,'external_processes':False,'database_created':False},ensure_ascii=False),flush=True)
    unittest.main(verbosity=2)
