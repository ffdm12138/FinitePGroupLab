"""Read-only streaming codec audit. No output clone, DB, certificate or native run.

Reads selected actual implementation bytes once and executes only their pure
query/record validators. The real stdout stays in place; a small name/offset
index permits exact canonical graph hashing and closure checks by rereading
individual records. Companion data is bounded by 1 MiB for this exact audit.
This is a diagnostic, not Windows guarded-handle custody or build qualification.
"""
from pathlib import Path
from types import SimpleNamespace
import argparse
import ast
import copy
import hashlib
import json
import platform
import re
import time

HERE = Path(__file__).resolve().parent
FILES = ('metadata_source.py', 'bounded_metadata.py', 'certification_observe.py')
STDOUT_SHA = '711034106a24d9df1359ad06fa16043c2fb8bb697735bc2a8bfa6715fb9355da'
QUERY_SHA = '8180cf8e566eee0ee69b5e65f44a8cf4433ce599b665aaca170062fb6adabef5'

def need(value, reason):
    if not value:
        raise ValueError(reason)

def selected(raw, names, environment):
    nodes, found = [], set()
    for node in ast.parse(raw).body:
        identifiers = ({node.name} if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else
            {x.id for x in node.targets if isinstance(x, ast.Name)} if isinstance(node, ast.Assign) else set())
        if identifiers & names:
            need(identifiers <= names, 'PARTIAL_ASSIGNMENT_SELECTION')
            nodes.append(node); found.update(identifiers)
    need(found == names, 'PURE_SOURCE_SELECTION_MISMATCH:' + repr(sorted(names - found)))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual-selected-source>', 'exec'), environment)
    return SimpleNamespace(**environment)

def readers(implementation, support):
    raw = {name: (implementation / name).read_bytes() for name in FILES}
    contract_raw = (support / 'bounded_inspection_contract.py').read_bytes()
    codec_env = {}; exec(compile(contract_raw, '<actual-pure-contract>', 'exec'), codec_env)
    codec = SimpleNamespace(**codec_env)
    tree_raw = (support / 'theorem_tree.py').read_bytes()
    tree_ast = ast.parse(tree_raw)
    tree_ast.body = [n for n in tree_ast.body if not (isinstance(n, ast.ImportFrom) and
        n.module in {'bounded_inspection_source', 'bounded_inspection_contract'})]
    tree_env = {k: codec_env[k] for k in ('InspectionError', 'LIMIT_KEYS', 'canonical', 'digest', 'limits_checked', 'need')}
    exec(compile(tree_ast, '<actual-pure-tree-reader>', 'exec'), tree_env)
    tree = SimpleNamespace(**tree_env)
    source_names = {'MetadataError', 'need', 'COMPACT_WIRE_SCHEMA', 'COMPACT_ENCODING_SCHEMA',
        'DECLARATION_WIRE_FIELDS', 'CAPS', 'QUERY_SCHEMA', 'COMPANION_QUERY_SCHEMA',
        'REGION_COMPANION_QUERY_SCHEMA', 'COMPANION_QUERY_SCHEMAS', 'COMPANION_SCHEMA',
        'COMPANION_ENCODING', 'MODULE', 'FQN', 'compact_wire_selected', '_compact_encoding',
        '_data_query', 'query', 'checked_query', '_checked_data_query', 'query_with_compact_wire'}
    source = selected(raw['metadata_source.py'], source_names, {'json': json, 're': re, 'codec': codec})
    wire_names = {'WIRE_SCHEMA', 'ASSURANCE', 'MODE', 'NAME_CODEC', 'STANDARD_AXIOMS',
        'PREFIXES', 'EDGE_FIELDS', 'COUNTS', 'DECL_FIELDS', 'TARGET_FIELDS',
        'metadata_prefixes', 'encode_declaration_wire_v2', 'decode_declaration_wire_v2',
        '_names', '_header', '_module', '_declaration', '_target'}
    wire = selected(raw['bounded_metadata.py'], wire_names, {'codec': tree,
        'need': source.need, 'COMPACT_WIRE_SCHEMA': source.COMPACT_WIRE_SCHEMA,
        'DECLARATION_WIRE_FIELDS': source.DECLARATION_WIRE_FIELDS,
        'compact_wire_selected': source.compact_wire_selected})
    hashes = {n: hashlib.sha256(b).hexdigest() for n, b in raw.items()}
    hashes.update({'support/' + n: hashlib.sha256(b).hexdigest() for n, b in
        [('bounded_inspection_contract.py', contract_raw), ('theorem_tree.py', tree_raw)]})
    return source, wire, tree, hashes

def identity(stat):
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)

def audit(args):
    started = time.monotonic()
    source, wire, codec, hashes = readers(args.implementation_dir, args.support_dir)
    qraw = args.query.read_bytes()
    need(len(qraw) <= 30000 and hashlib.sha256(qraw).hexdigest() == args.expected_query_sha, 'EXACT_QUERY_BYTES')
    q = source.checked_query(codec.strict_json(qraw.decode('utf-8-sig')))
    need(not source.compact_wire_selected(q), 'ORIGINAL_V1_QUERY_REQUIRED')
    newq = source.query_with_compact_wire(q)
    oldprefix, newprefix = wire.PREFIXES, wire.metadata_prefixes(newq)
    need(args.stdout.stat().st_size == args.expected_stdout_bytes, 'EXACT_STDOUT_SIZE')
    old_hash, new_hash = hashlib.sha256(), hashlib.sha256()
    modules, index, root_rows, targets, statistics = {}, {}, {}, {}, {}
    footer, header, expression_nodes, dependency_edges = None, None, 0, 0
    semantic, semantic_after = bytearray(), bytearray()
    semantic_old, semantic_new = hashlib.sha256(), hashlib.sha256()
    projected_bytes, original_bytes, metadata_done = 0, 0, False
    equal_slots = {k: 0 for k in wire.EDGE_FIELDS}
    with args.stdout.open('rb') as handle:
        import os
        before = identity(os.fstat(handle.fileno()))
        while True:
            offset = handle.tell()
            line = handle.readline(q['limits']['max_record_bytes'] + 1)
            if not line:
                break
            need(len(line) <= q['limits']['max_record_bytes'] and line.endswith(b'\n'), 'RECORD_BOUND_OR_TRUNCATED')
            old_hash.update(line); original_bytes += len(line)
            hit = next(((k, p.encode()) for k, p in oldprefix.items() if line.startswith(p.encode())), None)
            if hit is None:
                need(metadata_done and any(line.startswith(p.encode()) for p in codec.PREFIXES.values()), 'UNKNOWN_OR_MIXED_PREFIX')
                need(2 * (len(semantic) + len(line)) <= 1 << 20, 'BOUNDED_COMPANION_AUDIT_SIZE')
                semantic.extend(line); converted = line; semantic_after.extend(converted)
                semantic_old.update(line); semantic_new.update(converted)
                kind = 'semantic'
            else:
                kind, prefix = hit
                need(not metadata_done, 'TRAILING_METADATA')
                row = codec.strict_json(line[len(prefix):].decode())
                need(type(row) is dict, 'ORIGINAL_WIRE_OBJECT')
                ending = b'\r\n' if line.endswith(b'\r\n') else b'\n'
                payload = None
                if kind == 'header':
                    need(header is None and not modules and not index, 'HEADER_ORDER')
                    wire._header(row, q); header = row
                    payload = {**row, 'schema': source.COMPACT_WIRE_SCHEMA,
                               'query_sha256': codec.digest(newq), 'wire_encoding': newq['wire_encoding']}
                    wire._header(payload, newq)
                    restored = {k: v for k, v in payload.items() if k != 'wire_encoding'}
                    restored.update(schema=wire.WIRE_SCHEMA, query_sha256=codec.digest(q))
                    need(restored == row, 'HEADER_ROUNDTRIP')
                else:
                    need(header is not None, 'HEADER_MISSING')
                if kind == 'module':
                    need(not index and type(row.get('module')) is str and row['module'] not in modules, 'MODULE_ORDER_OR_DUPLICATE')
                    modules[row['module']] = row
                elif kind == 'declaration':
                    normalized = copy.deepcopy(row); name = wire._declaration(normalized, modules, q['limits'])
                    need(name not in index and len(index) < q['limits']['max_declarations'], 'DECLARATION_DUPLICATE_OR_BUDGET')
                    payload = wire.encode_declaration_wire_v2(row)
                    restored = wire.decode_declaration_wire_v2(payload)
                    need(restored == row and codec.canonical(restored) == codec.canonical(row), 'ALL_14_FIELDS_ROUNDTRIP')
                    wire._declaration(restored, modules, q['limits'])
                    need(codec.canonical(normalized) == codec.canonical(restored), 'NORMALIZED_DECLARATION_ROUNDTRIP')
                    index[name] = (offset, len(line), hashlib.sha256(line).hexdigest())
                    if name in q['fqns']: root_rows[name] = normalized
                    expression_nodes += sum(normalized[k] for k in wire.COUNTS)
                    dependency_edges += len(normalized['dependencies'])
                    for field in wire.EDGE_FIELDS:
                        equal_slots[field] += int(type(payload[source.DECLARATION_WIRE_FIELDS.index(field)]) is int)
                elif kind == 'target':
                    normalized = copy.deepcopy(row); name = wire._target(normalized, root_rows, q)
                    need(name not in targets, 'DUPLICATE_TARGET'); targets[name] = normalized
                elif kind == 'footer':
                    need(set(row) == {'schema', 'declarations', 'count', 'expression_nodes', 'dependency_edges', 'complete'}
                         and row['schema'] == 'LEAN_BOUNDED_METADATA_COMPLETE_V1' and row['complete'] is True, 'FOOTER_FIELDS')
                    need(type(row['count']) is int and row['count'] == len(index)
                         and wire._names(row['declarations'], 'FOOTER_NAMES') == sorted(index), 'FOOTER_COVERAGE')
                    need(type(row['expression_nodes']) is int and row['expression_nodes'] == expression_nodes <= q['limits']['max_total_expression_nodes']
                         and type(row['dependency_edges']) is int and row['dependency_edges'] == dependency_edges <= q['limits']['max_total_dependencies'], 'TOTAL_SCAN_COUNTS')
                    footer = row; metadata_done = True
                    payload = {**row, 'schema': 'LEAN_BOUNDED_METADATA_COMPLETE_V2'}
                    need({**payload, 'schema': row['schema']} == row, 'FOOTER_ROUNDTRIP')
                converted = (newprefix[kind].encode() + codec.canonical(payload) + ending if payload is not None
                             else newprefix[kind].encode() + line[len(prefix):])
            new_hash.update(converted); projected_bytes += len(converted)
            entry = statistics.setdefault(kind, {'records': 0, 'original_bytes': 0, 'projected_bytes': 0})
            entry['records'] += 1; entry['original_bytes'] += len(line); entry['projected_bytes'] += len(converted)
        need(old_hash.hexdigest() == args.expected_stdout_sha and original_bytes == args.expected_stdout_bytes, 'ORIGINAL_STDOUT_SHA_OR_SIZE')
        need(header is not None and footer is not None and set(targets) == set(q['fqns']), 'MISSING_HEADER_FOOTER_OR_TARGET')
        imports = {m: sorted({x['module'] for x in row['imports']}) for m, row in modules.items()}
        for row in modules.values(): wire._module(row, imports)
        item = q.get('semantic_inspection')
        need(bool(semantic) == (item is not None), 'SEMANTIC_SEGMENT_PRESENCE')
        observed_semantic = (codec.parse_output(semantic.decode(), expected_exports=item['exports'],
            expected_scope=item['scope_modules'], limits=item['limits']) if item is not None else None)
        semantic_names = set() if observed_semantic is None else set(observed_semantic['declarations'])
        graph_before, graph_after = hashlib.sha256(), hashlib.sha256()
        graph_before.update(b'{'); graph_after.update(b'{'); relevant = {}; all_names = set(index)
        def reread(name):
            need(name in index, 'MISSING_TRANSITIVE_DECLARATION:' + name)
            offset, size, sha = index[name]; handle.seek(offset); raw = handle.read(size)
            need(hashlib.sha256(raw).hexdigest() == sha, 'DECLARATION_CHANGED_DURING_AUDIT')
            value = codec.strict_json(raw[len(oldprefix['declaration']):].decode())
            return value
        for number, name in enumerate(sorted(index)):
            old = reread(name); new = wire.decode_declaration_wire_v2(wire.encode_declaration_wire_v2(old))
            wire._declaration(old, modules, q['limits']); wire._declaration(new, modules, q['limits'])
            need(set(old['dependencies']) <= all_names, 'MISSING_DEPENDENCY')
            key = (b',' if number else b'') + codec.canonical(name) + b':'
            graph_before.update(key + codec.canonical(old)); graph_after.update(key + codec.canonical(new))
            if name in semantic_names: relevant[name] = old
        graph_before.update(b'}'); graph_after.update(b'}')
        need(graph_before.digest() == graph_after.digest(), 'FULL_DECLARATION_GRAPH_DIGEST')
        def reachable(starts):
            seen, pending, axioms = set(), list(starts), set()
            while pending:
                name = pending.pop()
                if name in seen: continue
                row = reread(name); seen.add(name); pending.extend(row['dependencies'])
                if row['declaration_kind'] == 'axiom': axioms.add(name)
            return seen, axioms
        closed, all_axioms = reachable(q['fqns']); need(closed == all_names, 'UNRELATED_OR_INCOMPLETE_CLOSURE')
        for name, target in targets.items():
            axioms = all_axioms if len(targets) == 1 else reachable([name])[1]
            need(set(target['axioms']) <= axioms <= wire.STANDARD_AXIOMS, 'AXIOM_GRAPH_MISMATCH')
        semantic_graph = decoded_semantic_graph = None
        if observed_semantic is not None:
            need(semantic_old.digest() == semantic_new.digest(), 'COMPANION_BYTES_CHANGED')
            for m, row in observed_semantic['modules'].items(): need(row['imports'] == modules[m]['imports'], 'COMPANION_IMPORT_DRIFT')
            for name, row in observed_semantic['declarations'].items():
                need(name in relevant and all(row[k] == relevant[name][k] for k in
                     ('name_components', 'declaring_module', 'declaration_kind', 'body_status',
                      'type_dependencies', 'body_dependencies', 'type_scan_nodes', 'body_scan_nodes')), 'COMPANION_GRAPH_DRIFT')
                need(set(row['axioms']) <= wire.STANDARD_AXIOMS, 'COMPANION_AXIOMS')
                if name in targets: need(all(row[k] == targets[name][k] for k in ('type_expr', 'level_parameters', 'axioms')), 'COMPANION_TARGET_DRIFT')
            need(all(observed_semantic['declarations'][n]['declaring_module'] == q['target_module'] for n in item['exports']), 'COMPANION_TARGET_ORIGIN')
            semantic_graph = codec.digest(observed_semantic['declarations'])
            decoded_semantic = codec.parse_output(semantic_after.decode(), expected_exports=item['exports'],
                expected_scope=item['scope_modules'], limits=item['limits'])
            decoded_semantic_graph = codec.digest(decoded_semantic['declarations'])
            need(observed_semantic == decoded_semantic and semantic_graph == decoded_semantic_graph, 'FULL_SEMANTIC_GRAPH_ROUNDTRIP')
        need(identity(os.fstat(handle.fileno())) == before == identity(args.stdout.stat()), 'STDOUT_IDENTITY_OR_STAT_CHANGED')
    return {'schema': 'READ_ONLY_METADATA_WIRE_ROUNDTRIP_DIAGNOSTIC_V1', 'python': platform.python_version(),
        'implementation_dir': str(args.implementation_dir), 'loaded_source_sha256': hashes,
        'stdout_path': str(args.stdout), 'original_stdout_bytes': original_bytes, 'original_stdout_sha256': old_hash.hexdigest(),
        'original_query_sha256': hashlib.sha256(qraw).hexdigest(), 'projected_query_digest': codec.digest(newq),
        'projected_wire_bytes': projected_bytes, 'projected_wire_sha256': new_hash.hexdigest(),
        'existing_output_cap_bytes': 16777216, 'within_existing_output_cap': projected_bytes <= 16777216,
        'margin_bytes': 16777216 - projected_bytes, 'records': statistics, 'equal_dependency_references': equal_slots,
        'original_declaration_graph_sha256': graph_before.hexdigest(), 'decoded_declaration_graph_sha256': graph_after.hexdigest(),
        'closure_names_sha256': codec.digest(sorted(closed)), 'complete_closure': True, 'footer_roundtrip': True,
        'original_semantic_bytes_sha256': semantic_old.hexdigest(), 'projected_semantic_bytes_sha256': semantic_new.hexdigest(),
        'original_semantic_graph_sha256': semantic_graph, 'decoded_semantic_graph_sha256': decoded_semantic_graph,
        'wall_seconds': time.monotonic() - started, 'native_execution': False, 'certificate_created': False,
        'original_failed_build_changed': False, 'mathematical_acceptance': False,
        'qualification': 'CODEC_DIAGNOSTIC_ONLY_NOT_NATIVE_OR_WINDOWS_CUSTODY'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default_impl = HERE if (HERE / 'metadata_source.py').is_file() else HERE / 'candidate'
    parser.add_argument('--implementation-dir', type=Path, default=default_impl)
    parser.add_argument('--support-dir', type=Path)
    parser.add_argument('--stdout', type=Path, required=True)
    parser.add_argument('--query', type=Path, required=True)
    parser.add_argument('--expected-stdout-sha', default=STDOUT_SHA)
    parser.add_argument('--expected-stdout-bytes', type=int, default=22392980)
    parser.add_argument('--expected-query-sha', default=QUERY_SHA)
    args = parser.parse_args(); args.implementation_dir = args.implementation_dir.resolve()
    args.support_dir = (args.support_dir or (args.implementation_dir if (args.implementation_dir / 'theorem_tree.py').is_file() else HERE / 'test_support')).resolve()
    try:
        result = audit(args)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AssertionError) as exc:
        print(json.dumps({'diagnostic_status': 'REFUSED', 'error': str(exc), 'certificate_created': False}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result['within_existing_output_cap'] else 2

if __name__ == '__main__':
    raise SystemExit(main())
