"""Original signed archives for the six section 9 roots, preserving every edge's historical owner."""
from protected_math_records import original_need as need, protected_json
import hashlib
from pathlib import Path

import cumulative_kernel_r12 as wire
from basis_inventory import canonical_hash

ASSET = 'R12-P02-SELF-UPPER-RESTRICTION'
UPPER = 'R11-P02-UPPER-INNER-COCYCLE'
R7 = 'R7-KERNEL-PROJECTION-RANK'
PARENTS = {UPPER, R7, 'R11-P02-M1-KERNEL-CYCLIC', 'R11-P02-WHOLE-D-CARRIERS'}
FIELDS = ('id','name','name_components','module','kind','type','body','structural','mutual','constructors','inductive','rule_constructors','has_body','scan_nodes','type_checked','body_checked','structural_checked')
OWNERS = {'Function.onFun.eq_1': ('Mathlib.Data.Finset.Sigma',2916),
          'DFunLike.coe.hcongr_6': ('Mathlib.Logic.Equiv.Defs',1904)}
DUPLICATE_MODULES = {
    'Function.onFun.eq_1': {'Mathlib.Data.Finset.Sigma','Mathlib.Algebra.BigOperators.Group.Finset.Basic'},
    'DFunLike.coe.hcongr_6': {'Mathlib.Logic.Equiv.Defs','Mathlib.Algebra.Group.Hom.Defs'},
}


def archive_rows(root, asset, raw_ref):
    tag = b'FPG_ANCESTOR_V1 ' if asset == R7 else b'FPG_ANCESTOR_COMPACT_V1 '
    mods, rows, index, row_hash = {}, {}, {}, {}
    header = footer = None
    path = root / raw_ref['path']
    need(path.stat().st_size <= 64 << 20, 'HISTORICAL_BYTES')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for line in stream:
            digest.update(line)
            line = line.rstrip(b'\r\n')
            need(len(line) <= 2 << 20 and line.startswith(tag) and footer is None, 'HISTORICAL_FRAME:'+asset)
            obj = wire.parse(line[len(tag):])
            kind = obj['record']
            if kind == 'header':
                need(header is None and not rows and not mods, 'DUPLICATE_ARCHIVE_HEADER')
                header = obj
            elif kind == 'module':
                need(header and obj['id'] not in mods, 'ARCHIVE_MODULE_ID')
                mods[obj['id']] = obj['module']
            elif kind == 'declaration':
                v = [obj[x] for x in FIELDS] if asset == R7 else obj['values']
                need(len(v) == 17 and len(rows)<100000 and v[0] not in rows and v[3] in mods
                     and v[14] is True and v[16] is True and type(v[12]) is bool
                     and v[15] is (True if v[12] else None), 'ARCHIVE_CHECKED_ROW:'+asset)
                pair = (v[1],mods[v[3]])
                need(pair not in index, 'ARCHIVE_DUPLICATE_ORIGIN')
                index[pair] = v[0]
                rows[v[0]] = v
                row_hash[v[0]] = hashlib.sha256(line).hexdigest()
            elif kind == 'footer':
                footer = obj
            else:
                need(kind == 'phase', 'ARCHIVE_RECORD')
    need(digest.hexdigest()==raw_ref['sha256'] and header and header['trust_level']==0 and header['mode']=='REPLAY'
         and footer and footer['complete'] is True and footer['fresh_kernel_replay'] is True
         and footer['declaration_count']==len(rows) and footer['module_count']==len(mods), 'ARCHIVE_AUTHENTICATED_REPLAY:'+asset)
    return mods, rows, index, row_hash, footer


def key(graph, i):
    v=graph[1][i]
    return v[1], graph[0][v[3]]


def immediate(graph, i):
    v=graph[1][i]
    return tuple(frozenset(key(graph,j) for j in col) for col in v[5:8])


def closure(graph, seeds):
    todo=list(seeds)
    seen=set()
    while todo:
        i=todo.pop()
        if i not in seen:
            seen.add(i)
            for group in graph[1][i][5:8]:
                todo.extend(group)
    return {key(graph,i) for i in seen}


def actual_cutoffs(direct, graphs, current, owners):
    """Prefer a single authentic full subtree. Never splice an edge from a losing archive."""
    need(set(graphs)==PARENTS and owners==OWNERS, 'ARCHIVE_SET_OR_CURRENT_MODULE_LOOKUP')
    sizes={a:len(g[2]) for a,g in graphs.items()}
    seen_exclusive=set()
    # Propagate the two losing owners through each archive separately, including cycles
    # in inductive structural edges, by reversing the original edges.
    safe={}
    from collections import defaultdict
    for a,g in graphs.items():
        back=defaultdict(list)
        for i,v in g[1].items():
            for col in v[5:8]:
                for j in col:
                    back[j].append(i)
        todo=[i for (n,m),i in g[2].items() if n in owners and m!=owners[n][0]]
        bad=set(todo)
        while todo:
            for p in back[todo.pop()]:
                if p not in bad:
                    bad.add(p)
                    todo.append(p)
        safe[a]=set(g[1])-bad
    picks=[];selected={a:[] for a in graphs};unresolved=[]
    for pair in sorted(direct):
        rawhits=[(sizes[a],a,g[2][pair]) for a,g in graphs.items() if pair in g[2]]
        need(rawhits,'ARCHIVE_DIRECT_MISSING:'+str(pair))
        if len(rawhits)==1:
            seen_exclusive.add(rawhits[0][1])
        valid=sorted(x for x in rawhits if x[2] in safe[x[1]])
        if not valid:
            unresolved.append([*pair,[x[1] for x in sorted(rawhits)]])
            continue
        _,a,i=valid[0]
        selected[a].append(i)
        picks.append({'name':pair[0],'module':pair[1],'asset':a,'row':i,'row_sha256':graphs[a][3][i]})
    return picks, selected, unresolved, seen_exclusive


def record_signatures(g, i, owners):
    """Compare name components, kind, inductive metadata and every typed edge separately."""
    v=g[1][i]
    columns=immediate(g,i)
    def norm(pair):
        n,m=pair
        if n in owners:
            need(m in DUPLICATE_MODULES[n], 'UNWITNESSED_DUPLICATE_THEOREM_OWNER:'+n)
            return n,owners[n][0]
        return pair
    mapped=tuple(frozenset(norm(p) for p in col) for col in columns)
    family=tuple(tuple(norm(key(g,j)) for j in v[k]) for k in (8,9,11))
    parent=norm(key(g,v[10])) if v[10] is not None else None
    return (v[2],v[4],v[12:17],family,parent,mapped),columns


def current_compatible_archive(variants, owners, sizes):
    """A witness must be an entire actual signed row with the current import's own edges."""
    valid=[a for a,(_,cols) in variants.items()
           if all(n not in owners or owners[n][0]==m for col in cols for n,m in col)]
    need(valid,'NO_ORIGINAL_ROW_WITH_ACTUAL_IMPORT_OWNERS')
    return min(valid,key=lambda a:(a!=UPPER,sizes[a],a))


def reconcile(direct, graphs, current, owners):
    pure,selected,unresolved,exclusive=actual_cutoffs(direct,graphs,current,owners)
    need(exclusive==PARENTS,'EXACT_FOUR_ARCHIVES_REQUIRED')
    sizes={a:len(g[2]) for a,g in graphs.items()}
    pending=[]
    picks=list(pure)
    for n,m,eligible in unresolved:
        a=min(eligible,key=lambda k:(sizes[k],k));i=graphs[a][2][n,m]
        selected[a].append(i)
        picks.append({'name':n,'module':m,'asset':a,'row':i,'row_sha256':graphs[a][3][i]})
    for a,seeds in selected.items():
        pending.extend((a,i) for i in seeds)
    origins={}; seen=set(); by_asset={a:set() for a in graphs}; switched={}; compared={}
    while pending:
        a,i=pending.pop()
        if (a,i) in seen:
            continue
        seen.add((a,i))
        g=graphs[a]; pair=key(g,i); n,m=pair
        need(n not in owners or m==owners[n][0], 'WRONG_ACTUAL_ARCHIVE_OWNER:'+n)
        need(origins.setdefault(n,m)==m and pair not in current,'HISTORICAL_ORIGIN_COLLISION:'+n)
        if pair not in compared:
            variants={}
            baseline=None
            for cand,h in graphs.items():
                if pair not in h[2]:
                    continue
                row_id=h[2][pair]
                sig,orig=record_signatures(h,row_id,owners)
                need(baseline is None or baseline==sig,'ARCHIVED_ORIGINAL_METADATA_CONFLICT:'+n)
                baseline=sig
                variants[cand]=(row_id,orig)
            compared[pair]=variants
        variants=compared[pair]
        def valid(cand):
            return all(y not in owners or owners[y][0]==origin
                       for col in variants[cand][1] for y,origin in col)
        if not valid(a):
            chosen=current_compatible_archive(variants,owners,sizes)
            j=variants[chosen][0]
            switch={'source_asset':a,'source_row':i,'original_sha256':g[3][i],
                    'current_compatible_asset':chosen,'current_compatible_row':j,
                    'current_compatible_sha256':graphs[chosen][3][j],
                    'original_edges':[[list(p) for p in sorted(col)] for col in variants[a][1]],
                    'current_compatible_edges':[[list(p) for p in sorted(col)] for col in variants[chosen][1]]}
            switched[(n,m,a)]=switch
            # Retain the original source module and row even when following the same
            # declaration in another signed replay for its actual owner-qualified edges.
            by_asset[a].add(pair)
            pending.append((chosen,j))
            continue
        by_asset[a].add(pair)
        for col in g[1][i][5:8]:
            pending.extend((a,j) for j in col)
    paid=set().union(*by_asset.values())
    need(not paid.intersection(current) and direct<=paid,'HISTORICAL_CLOSURE_OVERLAP_OR_HOLE')
    conflict_records=[]
    for pair,variants in sorted(compared.items()):
        if len({v[1] for v in variants.values()})>1:
            conflict_records.append({'name':pair[0],'module':pair[1],
                'each_signed_row':[{'asset':a,'id':i,'sha256':graphs[a][3][i],
                    'typed_value_structural_edges':[[list(p) for p in sorted(col)] for col in cols]}
                    for a,(i,cols) in sorted(variants.items())]})
    detail={'pure_whole_subtrees':len(pure), 'requires_individual_origin_selection':unresolved,
            'adjacent_original_variants':conflict_records,
            'joins_between_authenticated_rows':[{'name':k[0],'module':k[1],**v} for k,v in sorted(switched.items())],
            'actual_native_origin_reads':{n:list(v) for n,v in sorted(owners.items())},
            'selected_source_rows_sha256_by_archive':{a:canonical_hash(sorted(graphs[a][2][p] for p in val)) for a,val in by_asset.items()}}
    return paid,sorted(picks,key=lambda v:(v['name'],v['module'])),by_asset,detail


def read_registered(root,parents,envelopes):
    graphs,bindings={},{}
    need(set(parents)==set(envelopes)==PARENTS,'SECTION9_SIGNED_PARENT_SET')
    for a,e in envelopes.items():
        env=e['environment'];tree=env['dependency_tree'];subject=env['lineage']
        acceptance=protected_json(root,parents[a]['acceptance'])
        dep=protected_json(root,acceptance['dependency_evidence'])
        need(dep['asset_id']==a and dep['environment_evidence']==parents[a]['environment']
             and dep['snapshot_sha256']==parents[a]['snapshot_sha256'],'SIGNED_DEPENDENCY_IDENTITY')
        result=protected_json(root,subject['kernel_result'])
        build=result['build_id']
        need(build==subject['kernel_build']['build_id'] and result['after']==subject['kernel_input_observation'],
             'HISTORICAL_KERNEL_PRODUCER')
        refs=[x for x in dep['raw_evidence'] if x['path']=='.coord/build_exit/'+build+'.stdout']
        need(len(refs)==1,'SIGNED_ORIGINAL_RAW:'+a)
        g=archive_rows(root,a,refs[0]);graphs[a]=g
        roots={(n,env['declarations'][n]['declaring_module']) for n in tree['requested_roots']}
        need({key(g,i) for i in g[4]['required_roots']}==roots
             and closure(g,g[4]['required_roots'])==set(g[2]) and len(g[2])==tree['required_declaration_count'],
             'SIGNED_REQUIRED_CLOSURE:'+a)
        bindings[a]={'original_kernel_stdout':refs[0],'build_id':build,'kernel_result':subject['kernel_result'],
                     'before':result['before'],'after':result['after'],'dependency_evidence':acceptance['dependency_evidence'],
                     'registered_graph_sha256':tree['required_declarations_sha256']}
    return graphs,bindings
