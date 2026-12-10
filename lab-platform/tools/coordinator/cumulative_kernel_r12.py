"""Verify existing conditional kernel checks. Never executes Lean, Lake or proof code.

Supply the externally reviewed SHA-256 of the profile. A snapshot result refers
to the historical byte check at its recorded instant. Use --live for a renewed
read of every selected transitive source, binary, package and tool input.
"""
import argparse
import graphlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3

class Reject(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Reject(message)

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate JSON key: {key}')
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)

def digest(path):
    def stamp(st):
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    before = stamp(path.stat())
    with path.open('rb') as stream:
        handle = stamp(os.fstat(stream.fileno()))
        require(handle[:4] == before[:4], 'input changed before read')
        value = hashlib.file_digest(stream, 'sha256').hexdigest()
        require(stamp(os.fstat(stream.fileno())) == handle, 'input changed during read')
    require(stamp(path.stat()) == before, 'input changed after read')
    return value

def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()

def wire_digest(value):
    return sha_bytes((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode())

def record_list(path, token, limit, per_line, expected_sha=None):
    require(path.stat().st_size <= limit, 'output byte cap')
    data = path.read_bytes()
    require(len(data) <= limit, "output grew beyond cap")
    require(expected_sha is None or sha_bytes(data) == expected_sha, "output changed before decode")
    for b in data.splitlines():
        require(len(b) <= per_line, 'output line cap')
        if not b:
            continue
        require(b.startswith(token), f'unexpected output in {path.name}')
        yield parse(b[len(token):])
RECIPES = {
    'observer': ('6f21cf1ffbdd310171181dae8640b2209316d84c1c9bf18d4b6181fe9a9919cd', 1048576),
    'two': ('019b1d1992638caab4d99368abc27ce2ea5f64b63b9b5e0cdce35cd8fe2fb72f', 4096),
    'cyclic': ('a98a6540e0a493c586529a348831335755a04ca1f4620237c45c0c52a3ad4d8f', 24576),
    'frontier': ('8fd15f4d8fdc871805117bf9b84042b94e7a0e69990497d5fb51a6b036674670', 49152),
}
CYCLIC_MODULE = 'Mathlib.GroupTheory.SpecificGroups.Cyclic.Basic'
SUPPORT_MODULE = 'Mathlib.Algebra.Group.Subgroup.Ker'
CYCLIC_ROOTS = {'isCyclic_of_injective', 'isCyclic_of_surjective'}
LEVELS = {'propext', 'Classical.choice', 'Quot.sound'}

class Evidence:

    def __init__(self, root, spec):
        self.root = root.resolve()
        self.spec = spec
        self.db = sqlite3.connect((self.root / '.coord/state.sqlite').as_uri() + '?mode=ro', uri=True)
        self.db.row_factory = sqlite3.Row
        self.nodes = {}
        self.origins = {}
        self.current_project_rows = {}
        self.historical_project_evidence = {}
        self.witnesses = {}
        self.qualified_historical_inputs = {}


    def checked(self, binding, limit=None):
        path = self.root / binding['path']
        size = path.stat().st_size
        expect = binding.get('bytes', binding.get('size'))
        require(expect is None or size == expect, f'byte count mismatch: {path}')
        require(limit is None or size <= limit, f'input too large: {path}')
        require(digest(path) == binding['sha256'], f'SHA mismatch: {path}')
        return path

    def obj(self, binding, limit=64 * 1024 * 1024):
        raw = self.checked(binding, limit).read_bytes()
        require(sha_bytes(raw) == binding['sha256'] and len(raw) <= limit, "input changed during decode")
        return parse(raw)

    def build(self, build_id):
        row = self.db.execute('select * from builds where build_id=?', (build_id,)).fetchone()
        require(row and row['state'] == 'DONE' and (row['exit_code'] == 0), 'missing DB DONE/0')
        return row

    def event(self, event_id, kind, build_id=None):
        row = self.db.execute('select * from events where event_id=?', (event_id,)).fetchone()
        require(row and row['event_type'] == kind, f'missing event {event_id}/{kind}')
        require(build_id is None or row['build_id'] == build_id, 'event build mismatch')
        return (row, parse(row['payload']))

    def probe(self, role):
        job = self.spec['probes'][role]
        build = job['build']
        row = self.build(build)
        source = job['source']
        require(
            row['build_kind'] == 'LEAN_FILE'
            and row['provenance_status'] == 'MAIN_STRUCTURED_VALIDATED'
            and row['admission_status'] == 'ACCEPTED'
            and row['command_origin'] == 'MAIN_CANONICAL_BUILDER',
            'probe admission',
        )
        require(
            row['source_fingerprint'] == source['sha256'] == RECIPES[role][0]
            and row['validated_target'] == source['path'],
            'unknown program version or target',
        )
        self.checked(source, 65536)
        fs = job['files']
        require(
            set(fs) == {'.metadata.json', '.ordinary.launch.json', '.ordinary.wait.json', '.resources.json', '.rc', '.stdout', '.stderr'},
            'incomplete original records',
        )
        for suffix, b in fs.items():
            require(b['path'] == f'.coord/build_exit/{build}{suffix}', 'cross-build file')
            self.checked(b, 2 * 1024 * 1024)
        meta = self.obj(fs['.metadata.json'])
        wait = self.obj(fs['.ordinary.wait.json'])
        launch = self.obj(fs['.ordinary.launch.json'])
        res = self.obj(fs['.resources.json'])
        sub = meta['subject']
        _, ev = self.event(job['event'], 'BUILD_PASS', build)
        require(
            ev['resource_observation']['binding']['sha256'] == fs['.resources.json']['sha256'],
            'unbound resource receipt',
        )
        require(
            meta['stdout']['sha256'] == fs['.stdout']['sha256']
            and meta['stderr']['sha256'] == fs['.stderr']['sha256']
            and meta['original_wait']['sha256'] == fs['.ordinary.wait.json']['sha256'],
            'mixed native records',
        )
        require(
            (self.root / fs['.rc']['path']).read_text().strip() == '0'
            and meta['state'] == 'FINISHED'
            and meta['child_returncode'] == meta['returncode'] == wait['actual_child_exit_code'] == res['actual_child_exit_code'] == 0,
            'nonzero native return',
        )
        require(
            meta['returncode_kind'] == wait['returncode_kind'] == 'ACTUAL_CHILD_EXIT'
            and wait['basis'] == 'ORIGINAL_POPEN_WAIT',
            'not original process exit',
        )
        require(
            wire_digest(sub) == meta['subject_sha256'] == res['subject_sha256'] == wait['subject_sha256'] == launch['subject_sha256'],
            'mixed native subject',
        )
        require(
            meta['child_pid'] == wait['child_pid'] == launch['child_pid']
            and wait['supervisor_pid'] == launch['supervisor_pid'] == sub['supervisor_pid']
            and wait['creation_filetime_100ns'] == meta['child_creation_identity']['creation_filetime_100ns'] == launch['child_creation_identity']['creation_filetime_100ns'],
            'process identity mismatch',
        )
        require(
            not res['remaining_descendant_pids']
            and res['owned_descendants_quiescent'] is True
            and not res['errors']
            and not res['failure_class'],
            'resource/supervisor mismatch',
        )
        require(
            sub['canonical_command'] == ['lake', 'env', 'lean', source['path']]
            and sub['actual_command'][1:] == sub['canonical_command'][1:]
            and Path(sub['actual_command'][0]).name.lower() == 'lake.exe',
            'wrong command',
        )
        require(
            sub['job']['build_id'] == build
            and sub['job']['source_fingerprint'] == source['sha256']
            and sub['job']['source_request_sha256'] == row['source_request_sha256'],
            'unbound request',
        )
        for bindings in (sub['inputs_before'], meta['inputs_after']):
            matches = [v for v in bindings if v['path'] == source['path']]
            require(
                len(matches) == 1
                and matches[0]['sha256'] == source['sha256'],
                'probe source changed',
            )
        return self.root / fs['.stdout']['path']

    def single(self, role, token):
        rows = list(record_list(self.probe(role), token, RECIPES[role][1], RECIPES[role][1], self.spec['probes'][role]['files']['.stdout']['sha256']))
        require(len(rows) == 1, 'single-record probe produced other output')
        return rows[0]

    def add(self, name, module, edges, kind, source):
        require(
            type(name) is str
            and type(module) is str
            and name not in self.nodes,
            'duplicate or malformed checked node',
        )
        require(len(edges) <= 160, 'node edge cap')
        out = {}
        for n, m, t, b in edges:
            require(
                type(n) is str
                and type(m) is str
                and type(t) is bool
                and type(b) is bool
                and (t or b)
                and n != name
                and n not in out,
                'invalid direct edge',
            )
            require(self.origins.setdefault(n, m) == m, 'conflicting declaration origin')
            out[n] = {'module': m, 'in_type': t, 'in_body': b}
        require(self.origins.setdefault(name, module) == module, 'root origin conflict')
        self.nodes[name] = {'module': module, 'kind_assurance': kind, 'direct': out, 'evidence_role': source}

def index_unique(rows, key):
    out = {row[key]: row for row in rows}
    require(len(out) == len(rows), 'duplicate declared root')
    return out

def local_nodes(e):
    ref = e.obj(e.spec['prior']['reference'])
    roots = e.spec['roots']
    require(len(roots) == len(set(roots)) == 2, 'local request size')
    refs = index_unique(ref, 'name')
    require(set(refs) == set(roots), 'reference roots')
    raw = e.probe('observer').read_bytes()
    require(sha_bytes(raw) == e.spec['probes']['observer']['files']['.stdout']['sha256'], "observer changed before decode")
    lines = raw.splitlines()
    require(len(lines) == 6 and all((len(l) <= 1048576 for l in lines)), 'local observer budget')
    tags = [line.partition(b' ')[0] for line in lines]
    require(
        tags == [b'FPG_BOUNDED_HEADER_V2', b'FPG_BOUNDED_MODULE_V2', b'FPG_BOUNDED_MODULE_V2', b'FPG_BOUNDED_DECL_V2', b'FPG_BOUNDED_DECL_V2', b'FPG_BOUNDED_FOOTER_V2'],
        'local observer wire',
    )
    header, mod1, mod2, one, two, footer = [parse(line.partition(b' ')[2]) for line in lines]
    require(
        set(header['exports']) == set(roots)
        and set(footer['declarations']) == set(roots)
        and footer['count'] == 2
        and footer['complete'] is True,
        'observer incomplete',
    )
    native = e.single('two', b'FPG_FINAL_LOCAL_DELTA_V1 ')
    require(
        native['complete'] is True
        and native['ancestors_rechecked'] == 0
        and native['root_count'] == 2
        and native['matches_native_inspector'] == e.spec['probes']['observer']['build']
        and native['frozen_reference_sha256'] == e.spec['prior']['reference']['sha256'],
        'wrong local comparison reference',
    )
    tested = index_unique(native['roots'], 'name')
    require(set(tested) == set(roots), 'local check roots')
    observed = index_unique([one, two], 'name')
    require(set(observed) == set(roots), 'observer roots')
    producers = e.obj(e.spec['prior']['producers'])['current_producers']
    modules = index_unique([mod1, mod2], 'module')
    require(set(modules) == set(e.spec['local_modules']), 'unexpected local module')
    for m, build in e.spec['local_modules'].items():
        row = e.build(build)
        auth = producers[m]
        require(
            auth['build_id'] == build
            and row['build_kind'] == 'LAKE_MODULE'
            and row['validated_target'] == m,
            'wrong original B2',
        )
        e.event(auth['event']['event_id'], 'BUILD_PASS', build)
        out = e.obj(auth['output'])
        wait = e.obj(auth['original_wait'])
        require(
            out['build_id'] == build
            and out['module'] == m
            and out['origin_observation'] == 'NEW_TARGET_OUTPUT'
            and wait['actual_child_exit_code'] == out['actual_child_exit_code'] == 0
            and wait['basis'] == 'ORIGINAL_POPEN_WAIT',
            'B2 native binding',
        )
        e.checked(out['source'])
        ole = out['outputs']['olean']['binding']
        file = e.checked(ole)
        require(
            file.resolve() == Path(modules[m]['olean_path']).resolve(),
            'observer resolved another olean',
        )
    for name in roots:
        o = observed[name]
        t = tested[name]
        prev = refs[name]
        module = o['declaring_module']
        require(
            {k: o[k] for k in prev} == prev,
            'original type DAG or immediate expressions differ',
        )
        require(
            o['declaration_kind'] == t['kind'] == 'theorem'
            and o['body_status'] == 'PRESENT'
            and set(o['axioms']) == LEVELS,
            'local type or axioms',
        )
        require(
            not o['level_parameters']
            and t['level_parameters'] == o['level_parameters']
            and module == t['declaring_module'],
            'local level or module change',
        )
        require(
            t['original_value_kernel_check'] is True
            and t['wrong_value_decl_type_mismatch'] is True,
            'both local controls required',
        )
        ts = o['type_dependencies']
        bs = o['body_dependencies']
        orig = o['dependency_origins']
        require(
            len(ts) == len(set(ts)) == t['type_edge_count']
            and len(bs) == len(set(bs)) == t['body_edge_count']
            and len(orig) == t['distinct_immediate_edges'],
            'local edge counts',
        )
        require(set(ts) | set(bs) == set((x[0] for x in orig)), 'local origin cutoff')
        require(
            t['type_nodes'] == o['type_scan_nodes']
            and 0 < t['type_nodes'] <= 4096
            and t['body_nodes'] == o['body_scan_nodes']
            and 0 < t['body_nodes'] <= 4096,
            'local expression budget',
        )
        e.add(name, module, [(n, m, n in ts, n in bs) for n, m in orig], 'theorem', 'two+observer')
    return native['loaded_kernel_trust_level']

def external_nodes(e, trust):
    j = e.single('cyclic', b'FPG_CYCLIC_DELTA_V1 ')
    require(
        j['complete'] is True
        and j['recursive_ancestor_replay'] is False
        and j['exact_root_count'] == 2
        and j['loaded_environment_trust_level'] == trust,
        'cyclic assurance',
    )
    selected = index_unique(j['roots'], 'name')
    require(set(selected) == CYCLIC_ROOTS, 'cyclic root names')
    for n, r in selected.items():
        require(
            r['module'] == CYCLIC_MODULE
            and r['kernel_rechecked_original_value_in_loaded_environment'] is True
            and r['mismatched_proof_rejected'] is True,
            'cyclic original or control absent',
        )
        edges = r['edges_fqn_module_in_type_in_body']
        require(
            0 < r['type_nodes'] <= 12000
            and 0 < r['body_nodes'] <= 12000
            and len(edges) <= 128,
            'cyclic limits',
        )
        e.add(n, r['module'], edges, 'theorem', 'cyclic')
    require(
        'isCyclic_of_surjective' in e.nodes['isCyclic_of_injective']['direct'],
        'missing original surjection edge',
    )
    e.checked(e.spec['prior']['cutoffs'], 3 * 1024 * 1024)
    j = e.single('frontier', b'FPG_CYCLIC_DELTA_FRONTIER_V1 ')
    require(
        j['requested_roots'] == ['MonoidHom.ofInjective']
        and j['unresolved'] == []
        and j['negative_control_decl_type_mismatch'] is True
        and j['all_reached_internal_nodes_checked'] is True
        and j['recursive_empty_kernel_replay'] is False
        and j['boundary_validation_pending'] is True
        and j['loaded_environment_trust_level'] == trust,
        'frontier controls or unresolved nodes',
    )
    rows = index_unique(j['rows'], 'fqn')
    require(0 < len(rows) <= 12, 'support count')
    for n, r in rows.items():
        require(
            r['status'] == 'KERNEL_CHECKED_IN_LOADED_ENVIRONMENT'
            and r['origin'] == SUPPORT_MODULE
            and 0 < r['type_nodes'] <= 12000
            and 0 < r['body_nodes'] <= 12000,
            'unchecked support',
        )
        edges = r['edges_fqn_module_in_type_in_body']
        require(len(edges) <= 128, 'support edges')
        e.add(n, r['origin'], edges, 'audited singleton theorem or safe definition; exact variant unreported', 'frontier')
    reached = set()
    todo = ['MonoidHom.ofInjective']
    while todo:
        n = todo.pop()
        if n in reached:
            continue
        require(n in rows, 'requested support root is missing')
        reached.add(n)
        todo.extend(set(e.nodes[n]['direct']) & set(rows))
    require(reached == set(rows), 'unreachable rows in frontier')
    modules = e.obj(e.spec['prior']['modules'])['candidate_modules']
    for module in (CYCLIC_MODULE, SUPPORT_MODULE):
        m = modules[module]
        source = e.root / '.lake/packages/mathlib' / m['source']
        require(digest(source) == m['source_bytes_sha256'], 'external theorem source changed')
        require(len(m['prior_applicable_parts']) == 3, 'external artifact set')
        for b in m['prior_applicable_parts']:
            e.checked({'path': b['path'], 'bytes': b['bytes'], 'sha256': b['sha256_before_after_current']})

def _append_historical_declaration(e, r, nodes, local_rows):
    v = r['values']
    require(
        len(v) == 17
        and v[0] not in nodes
        and len(nodes) < 100000,
        'old row format or cap',
    )
    require(
        v[14] is True
        and v[16] is True
        and (v[12] is True and v[15] is True or (v[12] is False and v[15] is None)),
        'old unverified row',
    )
    require(
        v[4] in {'definition', 'theorem', 'opaque', 'axiom', 'inductive', 'constructor', 'recursor', 'quotient'},
        'unknown declaration kind',
    )
    nodes[v[0]] = (v[1], v[3], v[5] + v[6] + v[7])
    if v[1] in e.current_project_rows:
        local_rows[v[0]] = v


def old_graph(e, asset, signed, entry, cert, anchors):
    build = entry['build']
    e.build(build)
    _, ev = e.event(signed['build_pass_event'], 'BUILD_PASS', build)
    require(
        ev['resource_observation']['binding']['sha256'] == entry['resource']['binding']['sha256'],
        'historical resource hash',
    )
    res = e.obj(entry['resource']['binding'])
    w = e.obj(entry['original_wait'])
    require(
        res['owned_descendants_quiescent'] is True
        and w['actual_child_exit_code'] == 0
        and w['basis'] == 'ORIGINAL_POPEN_WAIT',
        'historical original wait or resource',
    )
    _, rev = e.event(signed['main_review_event'], 'PROGRESS')
    require(
        rev['asset_id'] == asset
        and signed['main_review_event'] == entry['original_main_review_event'],
        'historical approval',
    )
    acc = e.obj(cert['acceptance'])
    environment = e.obj(acc['environment_evidence'])
    dep = e.obj(acc['dependency_evidence'])
    require(
        rev['environment_evidence']['sha256'] == acc['environment_evidence']['sha256']
        and rev['main_review']['sha256'] == acc['main_review']['sha256'],
        'historical approval files',
    )
    e.checked(acc['main_review'])
    require(
        environment['environment']['dependency_tree']['required_declarations_sha256'] == signed['original_signed_graph'],
        'signed historical graph',
    )
    require(
        any((b['path'] == entry['stdout']['path'] and b['sha256'] == entry['stdout']['sha256'] for b in dep['raw_evidence'])),
        'raw historical replay not accepted',
    )
    path = e.checked(entry['stdout'], 32 * 1024 * 1024)
    mods = {}
    nodes = {}
    local_rows = {}
    historical_typed = environment['environment']['declarations']
    for name, actual in e.current_project_rows.items():
        if name in historical_typed:
            require(historical_typed[name] == actual, "current typed declaration differs from accepted record: " + name)
            e.historical_project_evidence.setdefault(name, []).append({
                "asset_id": asset, "acceptance": cert['acceptance'], "environment": acc['environment_evidence'],
                "declaration_binding_sha256": actual['declaration_binding_sha256'],
            })
    footer = None
    header = None
    for r in record_list(path, b'FPG_ANCESTOR_COMPACT_V1 ', 32 * 1024 * 1024, 2 * 1024 * 1024, entry['stdout']['sha256']):
        k = r['record']
        require(footer is None, 'trailing historical output')
        if k == 'header':
            require(header is None and (not nodes) and (not mods), 'duplicate historical header')
            header = r
        elif k == 'module':
            require(header is not None and r['id'] not in mods, 'historical module ID')
            mods[r['id']] = r['module']
        elif k == 'declaration':
            _append_historical_declaration(e, r, nodes, local_rows)
        elif k == 'footer':
            footer = r
        elif k != 'phase':
            raise Reject(f'unknown historical record: {k}')
    require(
        header
        and header['trust_level'] == 0
        and header['mode'] == 'REPLAY'
        and footer
        and footer['complete'] is True
        and footer['fresh_kernel_replay'] is True,
        'historical kernel assurance',
    )
    require(
        len(nodes) == footer['declaration_count'] == signed['archive_rows']
        and len(mods) == footer['module_count'],
        'historical archive count',
    )
    seen = set()
    todo = []
    for name, (a, b, num, mod) in anchors.items():
        if a != asset:
            continue
        require(
            b == build
            and nodes[num][:2] == (name, next((ix for ix, m in mods.items() if m == mod), None)),
            'wrong historical cutoff declaration',
        )
        todo.append(num)
    require(
        len(todo) == signed['required_cutoffs_identified'] == entry['boundary'],
        'historical boundary count',
    )
    while todo:
        ix = todo.pop()
        if ix in seen:
            continue
        require(ix in nodes, 'missing historical ancestor')
        seen.add(ix)
        todo.extend(nodes[ix][2])
    pairs = {(nodes[i][0], mods[nodes[i][1]]) for i in seen}
    require(
        len(pairs) == entry['transitive_declarations']
        and len({m for _, m in pairs}) == entry['transitive_modules'],
        'historical closure count',
    )
    for i in sorted(seen & local_rows.keys()):
        row = local_rows[i]
        name = row[1]
        current = e.current_project_rows[name]
        typed_name = [['n' if type(c) is int else 's', c] for c in row[2]]
        require(
            mods[row[3]] == current['declaring_module'] and typed_name == current['name_components']
            and row[4] == current['declaration_kind']
            and row[12] is (current['body_status'] == 'PRESENT')
            and sorted(nodes[j][0] for j in row[5]) == current['type_dependencies']
            and sorted(nodes[j][0] for j in row[6]) == current['body_dependencies'],
            'current declaration differs from signed empty-kernel replay: ' + name)
        origins = sorted([[nodes[j][0], mods[nodes[j][1]]] for j in set(row[5] + row[6])])
        require(origins == current['dependency_origins'], 'different old dependency origin: ' + name)
        e.witnesses.setdefault(name, []).append({'archive': asset, 'build_id': build,
            'row': i, 'module': mods[row[3]], 'stdout_sha256': entry['stdout']['sha256']})
    e.qualified_historical_inputs[asset] = {
        'acceptance': cert['acceptance'], 'environment': acc['environment_evidence'],
        'dependency_evidence': acc['dependency_evidence'], 'original_kernel_stdout': entry['stdout'],
        'package_applicability': environment['environment']['lineage']['dependency_applicability']['observation'],
        'original_wait': entry['original_wait'], 'build_id': build,
        'registered_graph_sha256': signed['original_signed_graph'],
        'build_pass_event': signed['build_pass_event'], 'main_review_event': signed['main_review_event'],
    }
    return pairs

def resolve_graph(nodes, roots, node_count):
    """Compose reviewed immediate edges into a deterministic, bounded directed graph."""
    require(
        type(node_count) is int
        and 0 < node_count <= 128
        and len(nodes) == node_count,
        'current closure budget',
    )
    require(
        roots
        and len(roots) == len(set(roots))
        and set(roots) <= set(nodes),
        'missing or duplicate requested root',
    )
    graph = {}
    boundary = set()
    for name in sorted(nodes):
        parents = []
        for parent, row in nodes[name]['direct'].items():
            if parent in nodes:
                require(row['module'] == nodes[parent]['module'], 'substituted current parent')
                parents.append(parent)
            else:
                boundary.add((parent, row['module']))
        graph[name] = sorted(parents)
    try:
        order = list(graphlib.TopologicalSorter(graph).static_order())
    except graphlib.CycleError as exc:
        raise Reject('new dependency cycle') from exc
    reached = set()
    todo = list(roots)
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo.extend(graph[name])
    require(reached == set(nodes), 'unreachable current declaration')
    return (order, boundary)

def check_cutoffs(boundary, anchors, required_count):
    require(
        len(boundary) == required_count
        and boundary == {(n, a[3]) for n, a in anchors.items()},
        'disconnected or substituted old cutoff',
    )

def verify(e, live=False):
    require(
        e.spec['schema'] == 'FPG_CONDITIONAL_DELTA_PROFILE_V1'
        and set(e.spec['probes']) == set(RECIPES),
        'unsupported recipe',
    )
    trust = local_nodes(e)
    external_nodes(e, trust)
    order, boundary = resolve_graph(e.nodes, e.spec['roots'], 8)
    req = e.spec['prior']['required']
    plan = e.obj(req)
    receipt = e.obj(e.spec['prior']['checked'])
    signed = e.obj(e.spec['prior']['graphs'])
    require(
        receipt['bound_plan_sha256'] == req['sha256']
        and not plan['source_missing']
        and not receipt['mismatches'],
        'historical byte receipt',
    )
    require(
        len(plan['files']) == receipt['checked_files'] == receipt['exact_current_files']
        and sum((x[1] for x in plan['files'].values())) == plan['total_bytes'] == receipt['bytes_read'],
        'historical byte counts',
    )
    check_cutoffs(boundary, plan['anchors'], 180)
    require(
        len(signed) == 6
        and set(signed) == set(plan['selected']),
        'wrong historical certificate set',
    )
    registry = e.root / 'docs/registry/base_certificates.jsonl'
    historical = {}
    for l in registry.read_bytes().splitlines():
        if not l.startswith(b'{'):
            continue
        rec = parse(l)
        key = rec['asset_id']
        if key in signed:
            require(key not in historical, 'duplicate official asset')
            historical[key] = rec
    require(set(historical) == set(signed), 'missing historical acceptance')
    old = set()
    for a, s in signed.items():
        old.update(old_graph(e, a, s, plan['selected'][a], historical[a], plan['anchors']))
    require(
        len(old) == plan['distinct_declarations'] == receipt['historical_declarations']
        and len({m for _, m in old}) == plan['distinct_modules'] == receipt['math_modules'],
        'historical union size',
    )
    oldorigins = {}
    for n, m in old:
        oldorigins.setdefault(n, set()).add(m)
    require(
        not set(e.nodes) & set(oldorigins)
        and boundary <= old,
        'historical and current identity collision',
    )
    same_name_different_module = {n: sorted(ms) for n, ms in oldorigins.items() if len(ms) > 1}
    # The same auxiliary spelling may occur independently in two old modules.
    # Old archives retain their defining-module and declaration-row identity.
    if live:
        for path, (sha, size) in plan['files'].items():
            e.checked({'path': path, 'sha256': sha, 'bytes': size})
    return {
        'assurance': 'ORIGINAL_VALUES_CHECKED_IN_LOADED_KERNEL_CONDITIONAL_ON_AUTHENTICATED_HISTORICAL_CUTOFFS',
        'fresh_empty_kernel_replay': False,
        'admission': 'NO_CURRENT_L3_OR_L4_DECISION',
        'trust_level_of_loaded_kernel': trust,
        'old_byte_check_date': receipt['complete_utc'],
        'old_bytes_rehashed_on_this_run': live,
        'cutoff_count': len(boundary),
        'historical_nodes': len(old),
        'historical_defining_modules': sorted({m for _, m in old}),
        'historical_modules': len({m for _, m in old}),
        'disambiguated_historical_names': same_name_different_module,
        'historical_file_count': len(plan['files']),
        'historical_bytes': plan['total_bytes'],
        'new_nodes_parent_first': order,
        'new_declarations': e.nodes,
    }

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', required=True, type=Path)
    ap.add_argument('--profile', required=True, type=Path)
    ap.add_argument('--profile-sha256', required=True, help='separately authenticated profile hash')
    ap.add_argument('--live', action='store_true', help='cryptographically check all 5,035 current files')
    args = ap.parse_args()
    require(digest(args.profile) == args.profile_sha256, 'profile lacks matching external digest')
    e = Evidence(args.root, parse(args.profile.read_bytes()))
    try:
        result = verify(e, args.live)
        print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    finally:
        e.db.close()
if __name__ == '__main__':
    main()
