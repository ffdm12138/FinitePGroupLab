"""R0 noncyclic original-group selection, paid native values and signed ancestor partition."""
from contextlib import closing
from graphlib import TopologicalSorter
from pathlib import Path

import original_frontier_evidence as front
import build_records
import extension_graph_evidence as archive
import asset_math_io as producer
import theorem_tree as bounded
import lineage_evidence as lineage_reads
from asset_section9_owners_r12 import binary_imports
from basis_inventory import canonical_hash

need = front.need
ASSET = "R12-P02-R0-NONCYCLIC-ORIGINAL-SELECTION"
SECTION2 = "R12-P02-R0-CENTER-OUTSIDE-FRATTINI"
CRITICAL = "R11-P02-CRITICAL-FAMILY"
GENERAL = "R11-P02-GENERAL-I-BRIDGE"
INVARIANT = "R11-P02-NATIVE-INVARIANT-SUPPORT"
ARCHIVES = (CRITICAL, GENERAL, INVARIANT)
REQUIRED_PARENTS = {SECTION2, *ARCHIVES}
CONTRACT = "4197d8fa794d8734f2aa62dcbea7fa429adf2965a4c7194f618b7a919f7a7a27"
DESCRIPTOR = "f91861ffeb2048b9279ac8188fc47fe012588c5b43c76dbc0ea77473f17a6bcd"
NS = "FinitePGroups.FrontierR4."
FAMILY = NS + "ComplementaryFrattini.CentralDisplacer"
ORIGIN = NS + "PGroupFrattiniDisplacingImplementer"
CENTRAL_LINES = NS + "PGroupFrattiniCentralLines"
PRIOR_ROOT = (NS + "CenterOutsideFrattini.center_le_frattini_of_no_outer", NS + "PGroupCenterOutsideFrattiniConsumer")
ORIGINAL = "work/session/R12-20261119/r0-original-selection-root-kernel/"
MAIN = "work/session/R12-20261119/main/r0_original_selection_delta01/"
OBSERVER = "B-20261119T153859Z-25d818fd"
ORDINARY = "B-20261119T171749Z-14b437e8"
SINGLETON = "B-20261119T172432Z-4981969e"
import asset_section9_history_r12 as _static_asset_section9_history_r12


def ref(path, size, sha):
    return {"path":path, "bytes":size, "sha256":sha}

def stdout(bid, size, sha):
    return ref(".coord/build_exit/" + bid + ".stdout", size, sha)

O_OUT = stdout(OBSERVER,38163,"1aed20c303fcb4cc1cb9710cf56078a0e80ec9d385e1f4f9eca39241b503dd5d")
A_OUT = stdout(ORDINARY,34698,"219c2f174c079e4ef3333e0cb2850f83c155aac2a774ebdf298287d420f5c083")
S_OUT = stdout(SINGLETON,29549,"a249738e0319d27c0d9f96353fe3a578f71030c5ad1e3cccc84dfdfd38ead099")
WIRE = ref(MAIN+"original_three_wire01.json",29195,"61fc8c8626e59534777af2aa17489eb7d9162b78156fcb77355e95d8b35b3fb7")
INDEX = ref(MAIN+"signed_old_and_section_two_candidates01.tsv",2469592,"c689c95fa7f64a257d35eb9a84442492063b4287469496e4331800b1d36b2b3a")
A_SRC = ref(ORIGINAL+"r0_three_original_values01.lean",14214,"f4847eb58d5e1a20955eda390c2221af7fdb1a93f15172111bccb87ab715e8f9")
S_SRC = ref(ORIGINAL+"r0_displacer_original_structure01.lean",15766,"cddc83247f0dae05eda8a548032e2b4b15222d072ebe8b9618beff66dbbad8ad")
ORDINARY_PROGRAM = front.OriginalProgram(A_SRC,ORDINARY,WIRE,INDEX,OBSERVER,O_OUT,A_OUT,
    b"FPG_R0_NONCYCLIC_SELECTION_ORIGINAL_DELTA_V1 ",3,56,None,frozenset())
SINGLETON_PROGRAM = front.OriginalProgram(S_SRC,SINGLETON,A_OUT,None,OBSERVER,O_OUT,S_OUT,
    b"FPG_R0_CENTRAL_DISPLACER_SINGLETON_ORIGINAL_V1 ",1,1,None,frozenset())
VALUES = {"ordinary":{"build_id":ORDINARY,"source":A_SRC},"singleton":{"build_id":SINGLETON,"source":S_SRC}}
DAGS = {"inductive_type":"1bcb8477917ae54b4f412ec2c98c75e588ba6d8cd2117fd91966a02dfd3410ba",
        "constructor_type":"6fd59232308dea9791291b1d6516c57f1978ffa895f009c09b31c69f780602a8",
        "recursor_type":"39b0c78d24c3e579150866fbb7fc4d33217e44cecb8644f4ae3e93ae9233a723",
        "rule_rhs":"01b99da258ff5967a4f4b989429709896562be03a9be9e97ad83395ed1b32ab7"}

def exact_scope(contract,spec):
    need(canonical_hash(contract)==CONTRACT and contract["asset_id"]==ASSET
         and set(contract["dependency_asset_ids"])==REQUIRED_PARENTS
         and canonical_hash(producer.descriptor(contract))==spec["producer_descriptor_sha256"]==DESCRIPTOR
         and spec["values"]==VALUES,"SELECTION_PROSPECTIVE_SCOPE")


def qualified_edges(edges):
    seen={}
    need(isinstance(edges,list) and len(edges)<=512,"SELECTION_EDGE_LIMIT")
    for item in edges:
        need(type(item) is list and len(item)==4,"SELECTION_EDGE_LAYOUT")
        n,m,t,b=item
        need(type(n) is str and n and type(m) is str and m and n not in seen
             and type(t) is bool and type(b) is bool and (t or b),"SELECTION_TYPED_EDGE")
        seen[n]=(m,t,b)
    return seen

def ordinary_rows(raw,wire):
    need(raw["all_roots_seen"] is True and raw["empty_kernel_replay"] is False
         and raw["loaded_kernel_trust_level"]==1025 and raw["historical_cutoffs_require_separate_authentication"] is True
         and raw["original_safe_definition_dags_matched"] is True and raw["candidate_cutoffs_sha256"]==INDEX["sha256"]
         and raw["reference_sha256"]==WIRE["sha256"] and raw["deferred_external_frontier"]==[]
         and raw["roots"]==[r["name"] for r in wire],"SELECTION_ORDINARY_SCOPE")
    rows={}
    opens={}
    for row in raw["checked_or_open"]:
        n=row["name"]
        need(n not in rows and n not in opens,"DUPLICATE_ORIGINAL_VALUE")
        if row["status"]=="OPEN":
            need(row=={"name":n,"module":ORIGIN,"status":"OPEN","reason":"unsupported original declaration kind"},"UNSUPPORTED_OPEN_KIND")
            opens[n]=row
        else:
            need(row["status"]=="ORIGINAL_VALUE_KERNEL_CHECKED" and row["kind"]=="theorem"
                 and row["wrong_value_decl_type_mismatch"] is True and all(type(row[k]) is int and 0<row[k]<=65536 for k in ("type_nodes","body_nodes")),"UNQUALIFIED_ORIGINAL_THEOREM")
            qualified_edges(row["edges"])
            rows[n]=row
    need(len(rows)==9 and set(opens)==set(raw["unresolved"])=={FAMILY,FAMILY+".mk"}
         and len(raw["unresolved"])==2 and len(raw["checked_or_open"])==11,"SELECTION_FRONTIER")
    for original in wire:
        name=original["name"]
        row=rows[name]
        deps=qualified_edges(row["edges"])
        need((row["module"],row["kind"],row["type_nodes"],row["body_nodes"])==
             (original["declaring_module"],original["declaration_kind"],original["type_scan_nodes"],original["body_scan_nodes"])
             and {n for n,(_,t,b) in deps.items() if t}==set(original["type_dependencies"])
             and {n for n,(_,t,b) in deps.items() if b}==set(original["body_dependencies"])
             and {(n,m) for n,(m,_,_) in deps.items()}==set(map(tuple,original["dependency_origins"])),"ORIGINAL_ROOT_WIRE:"+name)
    return rows

def singleton_rows(raw,limits):
    header={k:v for k,v in raw.items() if k!="row"}
    need(header=={"declared_group_count":1,"empty_kernel_replay":False,"loaded_kernel_trust_level":1025,
        "observed_generated_recursor_additional":True,"original_frontier_count":2,"original_frontier_kinds":["inductive","constructor"],
        "previous_checked_ordinary_expressions_repeated":0,"previous_kernel_stdout_sha256":A_OUT["sha256"]},"SINGLETON_STAGE")
    row=raw["row"]
    need(row["family"]==FAMILY and row["constructor"]==row["rule_ctor"]==FAMILY+".mk" and row["origin"]==ORIGIN
         and row["group"]==row["recursor_group"]==[FAMILY] and row["recursor"]==FAMILY+".rec"
         and row["temporary_family"]=="FPG.R0CentralDisplacerTemporary.«"+FAMILY+"»"
         and row["wrong_constructor_error"]=="invalid return type for 'FPG.R0CentralDisplacerTemporary."+FAMILY+".mk'","ORIGINAL_SINGLETON_AND_ILLTYPED_CTOR")
    need([row[k] for k in ("inductive_params","constructor_params","recursor_params","motives","minors","constructor_fields","rule_fields")]==[5,5,5,1,1,4,4]
         and all(type(row[k]) is int and row[k]==0 for k in ("nested","inductive_indices","constructor_index","recursor_indices"))
         and all(row[k] is False for k in ("recursive","reflexive","unsafe","K")),"SINGLETON_KERNEL_GENERATED_SHAPE")
    constants={}
    for field,expected in DAGS.items():
        dag=row[field]
        need(canonical_hash(dag)==expected and len(dag["nodes"])+len(dag["levels"])<=8192,"SINGLETON_ORIGINAL_DAG:"+field)
        constants[field]=set(bounded.validate_expr(dag,limits)["constants"])
    values={}
    for name,kind in ((FAMILY,"inductive"),(FAMILY+".mk","constructor")):
        field=kind+"_type"
        edge_record=row["original_"+field+"_edges"]
        pairs=edge_record["dependencies"]
        need(edge_record["count"]==len(row[field]["nodes"]) and len(pairs)==len(set(map(tuple,pairs)))
             and {n for n,m in pairs}==constants[field],"SINGLETON_DECLARED_TYPE_EDGES")
        edges=[[n,m,True,False] for n,m in pairs]
        qualified_edges(edges)
        values[name]={"name":name,"module":ORIGIN,"kind":kind,"status":"ORIGINAL_INDUCTIVE_GROUP_REGENERATED",
                      "type_expr":row[field],"edges":edges,"wrong_constructor_result_rejected":True}
    edge=qualified_edges(row["typed_rule_edges"])
    need({n for n,(_,t,b) in edge.items() if t}==constants["recursor_type"]
         and {n for n,(_,t,b) in edge.items() if b}==constants["rule_rhs"],"GENERATED_RECURSOR_TYPE_AND_RULE")
    return values,row

def reachable(roots,rows):
    owners={n:v["module"] for n,v in rows.items()}
    dag={};edges={}
    for n,r in rows.items():
        q=qualified_edges(r["edges"])
        need(all(child not in owners or owners[child]==m for child,(m,_,_) in q.items()),"LOCAL_EDGE_ORIGIN")
        edges[n]={(child,m) for child,(m,_,_) in q.items()}
        dag[n]=set(q)&set(owners)
    list(TopologicalSorter(dag).static_order())
    visited=set();external=set();todo=list(roots)
    while todo:
        n=todo.pop()
        if n in visited:continue
        need(n in rows,"UNPAID_CURRENT_ROOT")
        visited.add(n)
        for child,m in edges[n]:
            if child in rows:todo.append(child)
            else:external.add((child,m))
    return visited,external

def decode(root,observation,spec):
    need(observation["build_id"]==OBSERVER and observation["stdout"]==O_OUT and spec["values"]==VALUES,"ORIGINAL_OBSERVATION")
    with closing(lineage_reads.io._open_db(root)) as db:
        for bid in (OBSERVER,ORDINARY,SINGLETON):
            r=db.execute("SELECT * FROM builds WHERE build_id=?",(bid,)).fetchone()
            need(r is not None and not build_records._execution_guard_request_provenance(db,root,r),"ORIGINAL_AUTHORIZED_PROBE")
    ordered=front.wire.parse(lineage_reads.io.read_ref(root,WIRE))
    raw=[front.wire.parse(line.partition(b" ")[2]) for line in lineage_reads.io.read_ref(root,O_OUT).splitlines() if line.startswith(b"FPG_BOUNDED_DECL_V2 ")]
    fields=[*archive.FIELDS,"definition_expr"]
    need(len(raw)==3 and ordered==[{k:r[k] for k in fields} for r in raw]
         and all(v["declaration_kind"]=="theorem" and v["definition_expr"] is None for v in ordered),"ORIGINAL_ORDERED_THREE_TYPES")
    index=set(lineage_reads.io.read_ref(root,INDEX).decode("utf8").splitlines())
    need(len(index)==37136,"SCOPED_CANDIDATE_INDEX")
    ordinary,orec=front.actual_values(root,VALUES["ordinary"],ORDINARY_PROGRAM)
    structure,srec=front.actual_values(root,VALUES["singleton"],SINGLETON_PROGRAM)
    rows=ordinary_rows(ordinary,ordered)
    group,original=singleton_rows(structure,spec["inspection"]["limits"])
    need(not set(rows)&set(group),"SINGLETON_AND_ORDINARY_OVERLAP")
    rows.update(group)
    got,direct=reachable([r["name"] for r in ordered],rows)
    need(got==set(rows) and len(got)==11 and len(direct)==182
         and all(n+"\t"+m in index for n,m in direct),"UNREACHED_OR_OPEN_ORIGINAL")
    return rows,direct,{"ordinary":orec,"singleton":srec,"original_group_and_extra_generated_rec":original}

def typed_archive(root, asset, binding):
    """Preserve separate type, body and structural columns and inductive-family metadata."""
    archive_rows = _static_asset_section9_history_r12.archive_rows
    key = _static_asset_section9_history_r12.key
    record_signatures = _static_asset_section9_history_r12.record_signatures
    need(asset in ARCHIVES,"UNREVIEWED_COMPACT_ARCHIVE")
    original=archive_rows(root,asset,binding["original_kernel_stdout"])
    nodes={}
    for ident,v in original[1].items():
        shape,_=record_signatures(original,ident,{})
        nodes[ident]=(key(original,ident),v[5]+v[6]+v[7],shape)
    return nodes,original[2]

def reconcile(rows,direct,graphs,prior):
    need(set(graphs)==set(ARCHIVES),"EXACT_SIGNED_EMPTY_GRAPH_SET")
    old=prior["environment"]["lineage"]["graph_subject"]
    prior_rows=old["original_values"]
    old_pairs={(n,r["module"]) for n,r in prior_rows.items()}
    need(old_pairs & direct == {PRIOR_ROOT},"SELECTION_SECTION2_CUTOFF")
    got,old_tips=reachable([PRIOR_ROOT[0]],prior_rows)
    need(len(got)==23 and set(prior_rows)==got and len(old_tips)==196,"EXACT_SECTION2_REACH")
    native={(n,r["module"]) for n,r in rows.items()}
    need(not native&old_pairs,"CURRENT_AND_PRIOR_LOADED_COLLISION")
    history=direct-old_pairs
    picks=[];starts={a:set() for a in ARCHIVES};exclusive=set()
    for key in sorted(history):
        possible=[a for a in ARCHIVES if key in graphs[a][1]]
        need(possible,"UNPAID_HISTORICAL_PAIR:"+key[0])
        a=possible[0];rid=graphs[a][1][key];starts[a].add(rid)
        picks.append({"name":key[0],"module":key[1],"asset":a,"row":rid})
        if len(possible)==1:exclusive.add(a)
    need(exclusive==set(ARCHIVES),"UNNECESSARY_EMPTY_ARCHIVE")
    inherited={(v["name"],v["module"]):v for v in old["cutoffs"]}
    need(set(inherited)==old_tips,"INHERITED_SCOPE_MISMATCH")
    for key in old_tips:
        v=inherited[key]
        need(v["asset"]==CRITICAL and graphs[CRITICAL][1].get(key)==v["row"],"INHERITED_SECTION2_ROW")
        starts[CRITICAL].add(v["row"])
    by={a:archive.closure(graphs[a][0],ids) for a,ids in starts.items()}
    need([len(by[a]) for a in ARCHIVES]==[30174,7134,11413],"SEPARATE_SIGNED_REACHABILITY")
    overlap={}
    for a,pairs in by.items():
        nodes,idx=graphs[a]
        for key in pairs:
            deps=frozenset(nodes[i][0] for i in nodes[idx[key]][1])
            shape=nodes[idx[key]][2]
            need(deps<=pairs and overlap.setdefault(key,shape)==shape,"SELECTED_ORIGINAL_EDGE_CONFLICT:"+key[0])
    paid=set(overlap)
    need(len(paid)==30224 and canonical_hash(archive.qualified_pair_rows(paid))=="fa9bdfc1368995c790ed0958a68fc418b72073df4c984c4e8ffc8d54480fcaea"
         and not paid&(native|old_pairs) and len(paid|native|old_pairs)==30258,"R0_QUALIFIED_PARTITION")
    owners={}
    for n,m in paid|native|old_pairs:
        need(owners.setdefault(n,m)==m,"INCOMPATIBLE_CURRENT_OR_HISTORICAL_OWNER:"+n)
    picks.append({"name":PRIOR_ROOT[0],"module":PRIOR_ROOT[1],"asset":SECTION2,"scope":"SIGNED_LOADED_ORIGINAL"})
    extra={"signed_section2_values":prior_rows,"signed_section2_historical_cuts":old["cutoffs"],
           "new_direct_predecessors":len(direct),"per_selected_empty_archive":{a:len(p) for a,p in by.items()}}
    return paid,picks,by,native|old_pairs,extra

def distinct_witnesses(dag):
    """Walk the original elaborated disjunction. A and N are two binders; no inequality is asserted."""
    nodes=dag["nodes"]
    def application(i):
        args=[]
        while nodes[i][0]=="app":
            _,i,arg=nodes[i];args.append(arg)
        atom=nodes[i]
        name=".".join(str(x[1]) for x in atom[1]) if atom[0]=="const" else ""
        return name,list(reversed(args))
    def args(i,head):
        name,values=application(i)
        need(head==name and values,"ORIGINAL_WITNESS_APPLICATION:"+head)
        return values
    def binder(i,label):
        domain,body=args(i,"Exists")
        node=nodes[body]
        need(node[0]=="lam" and node[1]==[["s",label]] and node[2]=="explicit"
             and node[3]==domain and application(domain)[0]=="Subgroup","DISTINCT_SUBGROUP_BINDER:"+label)
        return node[4]
    i=dag["root"]
    while nodes[i][0]=="forall":i=nodes[i][4]
    outer,critical=args(i,"Or")
    args(outer,"Exists")
    right=args(args(critical,"And")[-1],"And")[-1]
    i=binder(binder(right,"A"),"N")
    conditions=[]
    for head in ("Ne","Subgroup.Normal","IsMulCommutative","LE.le","LE.le","Eq"):
        left,i=args(i,"And")
        conditions.append(args(left,head))
    sel=args(i,NS+"AbelianSelectionFamily.SelectedData")
    need(nodes[conditions[0][-2]]==nodes[conditions[1][-1]]==nodes[conditions[3][-1]]==
         nodes[conditions[4][-2]]==nodes[conditions[5][-1]]==["bvar",1]
         and nodes[sel[-1]]==["bvar",0]
         and application(conditions[5][-2])[0]=="Subgroup.centralizer","SELF_CENTRALIZING_A_AND_SELECTED_N")
    return {"self_centralizing_subgroup_bvar":1,"selected_subgroup_bvar":0,"subgroups_proved_unequal":False}

def local_rows(root,contract,spec,envelopes,local,obs,checked,paid,native_nodes):
    projected=obs["observation"];scope=set(local["scope"]);terminal=set(projected["modules"])
    middle={ORIGIN,CENTRAL_LINES}
    need(len(scope)==20 and len(terminal)==2 and terminal==set(contract["modules"]) and middle<=scope-terminal
         and len(local["current_producers"])==16 and len(local["historical_local_scope"])==4,"20_AUTHENTIC_MODULES")
    sources={m:dict(module=m,**lineage_reads.stream_ref(root,root/v["path"])) for m,v in local["modules"].items()}
    old={}
    for parent in envelopes.values():
        env=parent["environment"]
        for m in set(env["modules"])&scope:
            need(m not in terminal|middle and env["current_local_sources"][m]==sources[m]
                 and old.setdefault(m,env["modules"][m])==env["modules"][m],"SIGNED_LOCAL_HEADER:"+m)
            rec=env["lineage"]["current_local_producers"].get(m)
            if rec is not None:need(rec==local["current_producers"].get(m),"SIGNED_LOCAL_PRODUCER:"+m)
    need(set(old)==scope-terminal-middle,"INHERITED_SIXTEEN_INTERFACES")
    modules={}
    for m in sorted(scope):
        artifacts=[r for r in local["artifacts"][m] if r["path"].endswith(".olean")]
        need(len(artifacts)==1,"ONE_OLEAN:"+m)
        imports=binary_imports(root,m,artifacts[0])
        need([r["module"] for r in imports if r["module"].startswith("FinitePGroups.")]==
             [n for n in local["modules"][m]["imports"] if n.startswith("FinitePGroups.")],"CURRENT_LOCAL_IMPORT_ORDER:"+m)
        header={"module":m,"has_data":True,"olean_path":str((root/artifacts[0]["path"]).resolve()),"imports":imports}
        if m in old:need(header==old[m],"OLD_BINARY_HEADER:"+m)
        if m in terminal:need(header==projected["modules"][m],"TERMINAL_BINARY_HEADER:"+m)
        modules[m]=header
    rows={}
    for n,r in projected["declarations"].items():
        m=r["declaring_module"]
        need(n in checked and r["body_status"]=="PRESENT" and set(r["axioms"])==front.semantics.STANDARD_AXIOMS,"PAID_TERMINAL_THEOREM:"+n)
        rows[n]=dict(r,body_artifact_identity=bounded.bind_body_identity(r,local["artifacts"][m]))
    expected=producer.descriptor(contract)["declaration_origins"]
    need(set(rows)==set(spec["inspection"]["exports"])==set(expected)
         and all(rows[n]["declaring_module"]==m for n,m in expected.items()),"ROOT_TYPE_INVENTORY")
    final=NS+"NoncyclicCriticalSelection.original_outer_or_selected"
    converse=NS+"NoncyclicCriticalSelection.critical_of_noncyclic_no_outer"
    complementary=NS+"ComplementaryFrattini.exists_outer_of_complementary_of_noncyclic_center"
    need({converse,NS+"FrattiniCriticalEntranceConsumer.originalCriticalSelection"}<=set(rows[final]["body_dependencies"])
         and complementary in rows[converse]["body_dependencies"],"ACTUAL_CONSUMPTION_CHAIN")
    witness=distinct_witnesses(rows[final]["type_expr"])
    receipt={"full_original_type_dags":sorted(rows),"all_physical_module_headers":sorted(modules),
             "intermediate_producer_headers":{m:modules[m] for m in sorted(middle)},
             "original_subgroup_binders":witness}
    return sources,modules,rows,[],receipt
