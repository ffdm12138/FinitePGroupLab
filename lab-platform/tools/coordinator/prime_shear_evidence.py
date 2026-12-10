"""Evidence for the three original prime-character shear and binary-square exports."""
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import build_records
import original_frontier_evidence as front
import extension_graph_evidence as archive
import binary_selection_evidence as prior
import asset_section9_history_r12 as history
import theorem_tree as bounded
import lineage_evidence as lineage_reads
from asset_section9_owners_r12 import binary_imports
from basis_inventory import canonical_hash

need = front.need
ASSET = "R12-P02-PRIME-CHARACTER-SHEAR-AND-TRACKED-BINARY"
R0 = "R12-P02-R0-NONCYCLIC-ORIGINAL-SELECTION"
ARCHIVES = ("R11-P02-GENERAL-I-BRIDGE", "R11-P02-M1-KERNEL-CYCLIC", "R11-P02-CRITICAL-FAMILY")
NS = "FinitePGroups.FrontierR4."
FAMILY = NS + "PrimeCharacterShear.Data"
ROOTS = (NS+"PrimeCharacterShear.coset_power_two", FAMILY+".exists_outer",
         NS+"BinaryTrackedSquare.outer_of_tracked_commutator")
TAGS = (b"FPG_ORIGINAL_PRIME_SHEAR_VALUE_CHECK_V1 ",)*3 + (
    b"FPG_ORIGINAL_PRIME_SHEAR_EXTERNAL_V1 ", b"FPG_ORIGINAL_SHEAR_STRUCTURE_CHECK_V1 ")
CONTRACT = '60b8650b8538bc17077edf4caa4c45965d3244ab94be81d7d305f09713a0c8ab'
DESCRIPTOR = '9463871cf779ab62d6b532cb5223f9a2918d6517c9332fba68adc45d4ea68931'
JOBS = ({'build': 'B-20261120T081114Z-318ed630',
  'source': {'bytes': 13150,
             'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/coset_power_two/inspect01.lean',
             'sha256': '0f18feb7baf64b6322a0655775e3adc99bf6de3717941a6f8072f1ac35053f14'},
  'stdout': {'bytes': 114090,
             'path': '.coord/build_exit/B-20261120T081114Z-318ed630.stdout',
             'sha256': '7218a9d85f6ea882ad53f2cf3ad9b56547c5fde500955b7797cb3bc4dfa5215d'},
  'event': 60051,
  'settings_ref': {'bytes': 1062,
                   'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/coset_power_two/specification01.json',
                   'sha256': '0c0b853fbc58ba65d07c07540c5c6c0b9d431ea35c198c7dae4fc1690342ac60'}},
 {'build': 'B-20261120T081525Z-89f65ebb',
  'source': {'bytes': 13152,
             'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/data_exists_outer/inspect01.lean',
             'sha256': '128f373453008b47706db8df40e2016f3e087294afec769d5a40e38f5ba67a93'},
  'stdout': {'bytes': 514863,
             'path': '.coord/build_exit/B-20261120T081525Z-89f65ebb.stdout',
             'sha256': 'a27357170bd8f6550e84d174118b28d18c52f3b169c313e573d71b4bcab136e4'},
  'event': 60067,
  'settings_ref': {'bytes': 1064,
                   'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/data_exists_outer/specification01.json',
                   'sha256': '05963cd5d0c402d0377d58f35375f57a2e82ad70cdcc718da2684349a67f340c'}},
 {'build': 'B-20261120T081604Z-9899e367',
  'source': {'bytes': 13162,
             'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/binary_tracked_commutator/inspect01.lean',
             'sha256': '25846d5f11c0e824e897f63311f1718c4fb7b26e7fcb4922dbb5f655f679b3b4'},
  'stdout': {'bytes': 133802,
             'path': '.coord/build_exit/B-20261120T081604Z-9899e367.stdout',
             'sha256': '70980aa9302b002c527284efb10e1ac182ba3c8661a639c7a16913fb8bab801c'},
  'event': 60071,
  'settings_ref': {'bytes': 1074,
                   'path': 'work/session/R12-20261119/shear-and-binary-separate-root-kernel/inspection02/binary_tracked_commutator/specification01.json',
                   'sha256': '2ce618ecbd0871cc317edeabc5754ba4d858d3d244bfece191dbdb000384037f'}},
 {'build': 'B-20261120T084913Z-981ea07f',
  'source': {'bytes': 13140,
             'path': 'work/session/R12-20261119/original-shear-data-constructor-closure/inspection01/inspect01.lean',
             'sha256': '5e9ed1fddac6a7e227d4c24c9a02dbe0f867d0e6202730e9dcb9c268f7406798'},
  'stdout': {'bytes': 25409,
             'path': '.coord/build_exit/B-20261120T084913Z-981ea07f.stdout',
             'sha256': '671784d0052742a3f5f28189ddb2161c685021bdb4f9f650396568e70e21e7b0'},
  'event': 60124,
  'settings_ref': {'bytes': 1033,
                   'path': 'work/session/R12-20261119/original-shear-data-constructor-closure/inspection01/specification01.json',
                   'sha256': '9ad538d1b461dcc4666c007bf5505b0c04c409d42c912ef179756354956844d0'}},
 {'build': 'B-20261120T092331Z-7f1b38e7',
  'source': {'bytes': 15450,
             'path': 'work/session/R12-20261119/shear-original-values-and-signed-cutoffs/coset_power_two/check_original_values01.lean',
             'sha256': '726e1fc02f7d6d3298d7ba8bcb86c211137d3690abcada64ff743cd4a8550156'},
  'stdout': {'bytes': 2034,
             'path': '.coord/build_exit/B-20261120T092331Z-7f1b38e7.stdout',
             'sha256': '317d5b6420cdd018b5213fefd794d866bb3c13088c97cb39b0ce4928ee2b8c3f'},
  'event': 60164,
  'wire_reference': {'bytes': 89467,
                     'path': 'work/session/R12-20261119/main/prime_shear_original_value_checks01/coset_power_two/original_value_refs01.json',
                     'sha256': '8fa233d1147feb3444c360c02a3f74a183a39705ff16f3524e16d41cc54b5ef5'}},
 {'build': 'B-20261120T092745Z-f9f89e1a',
  'source': {'bytes': 23988,
             'path': 'work/session/R12-20261119/shear-original-values-and-signed-cutoffs/data_exists_outer/check_original_values01.lean',
             'sha256': 'ebef19e85b4fdbe33cc10e1e59231c9978252620386241301d688909dfa3f13a'},
  'stdout': {'bytes': 5831,
             'path': '.coord/build_exit/B-20261120T092745Z-f9f89e1a.stdout',
             'sha256': 'e74bcaafb2cac968268176f1399261bc9345d19e36fa6f44a7692afc480bf99c'},
  'event': 60192,
  'wire_reference': {'bytes': 357487,
                     'path': 'work/session/R12-20261119/main/prime_shear_original_value_checks01/data_exists_outer/original_value_refs01.json',
                     'sha256': '116352f368f3b141890ae0960f4e9c92a240899205ce96fd50b6a711e78db8ef'}},
 {'build': 'B-20261120T093845Z-080e0c13',
  'source': {'bytes': 14778,
             'path': 'work/session/R12-20261119/shear-original-values-and-signed-cutoffs/binary_tracked_commutator/check_original_values01.lean',
             'sha256': 'c32e16cc8f479f9e898df86a565fb6dad36afaef5ad3c8faa13e38a99bb140c7'},
  'stdout': {'bytes': 1696,
             'path': '.coord/build_exit/B-20261120T093845Z-080e0c13.stdout',
             'sha256': '3114ce6dcb53026bcf37ee59c747d53cb4591dbce198ac605651b46a63a44e23'},
  'event': 60202,
  'wire_reference': {'bytes': 106380,
                     'path': 'work/session/R12-20261119/main/prime_shear_original_value_checks01/binary_tracked_commutator/original_value_refs01.json',
                     'sha256': 'bc6cbab51540292cb30dd29227f9a8c08a6ccc4a59200ac18140d53149ead7c2'}},
 {'build': 'B-20261120T095330Z-4c050532',
  'source': {'bytes': 14570,
             'path': 'work/session/R12-20261119/shear-original-values-and-signed-cutoffs/external_frontier/check_current_values01.lean',
             'sha256': 'b8a4041e49bf60c1cb19ee73ac915e640e012f2ed9fc67652710dd51d051a4a4'},
  'stdout': {'bytes': 21792,
             'path': '.coord/build_exit/B-20261120T095330Z-4c050532.stdout',
             'sha256': '0d699c5f8e6df9bf9299d0d3f6a087e48b916340da56bf3b5e14ce6f180ef9ba'},
  'event': 60214},
 {'build': 'B-20261120T101213Z-3dc08222',
  'source': {'bytes': 7321,
             'path': 'work/session/R12-20261119/shear-original-data-structure-kernel/check_structure02.lean',
             'sha256': '853468f0c5155eec163b8c1e6696acba958bcb4696472e6657c2d73092a3ee32'},
  'stdout': {'bytes': 871,
             'path': '.coord/build_exit/B-20261120T101213Z-3dc08222.stdout',
             'sha256': '17b348438fe7fef70ddabfbefd2539cc6701b16008101950ea57da93884c56f9'},
  'event': 60240})
INDEX = {'bytes': 2405907, 'path': 'work/session/R12-20261119/main/prime_shear_original_value_checks01/exact_three_signed_declaration_pairs01.tsv', 'sha256': 'c2ca166de3c9ecdce3e28aca4418f9d4c6a5261e84d178e15f739a6f7f9fd890'}
STRUCTURE_SPEC = {'bytes': 1787, 'path': 'work/session/R12-20261119/main/prime_shear_original_value_checks01/structural_group/specification03.json', 'sha256': '666d75cded2464e2503c3a0ab594091a0e988ceb6c48d7d1e9f2f6bd2fe6e314'}


import ancestor_kernel as _static_ancestor_kernel


def exact_scope(contract, spec):
    need(contract["asset_id"] == ASSET and canonical_hash(contract) == CONTRACT
         and canonical_hash(front.producer.descriptor(contract)) == spec["producer_descriptor_sha256"] == DESCRIPTOR
         and set(contract["dependency_asset_ids"]) == {*ARCHIVES, R0}, "SHEAR_CONTRACT_OR_REGISTERED_PARENTS")
    s = spec["inspection"]
    lineage_reads.io.exact_keys(s, {"exports","scope","limits","template","renderer","original_streams"}, "SHEAR_INSPECTION_FIELDS")
    need(s["exports"] == sorted(ROOTS) and s["scope"] == sorted(contract["modules"])
         and s["original_streams"] == [x["build"] for x in JOBS[:4]]
         and spec["values"] == {x["build"]:x["source"] for x in JOBS[4:]}, "SHEAR_EXACT_PAID_SUBJECTS")


def inspect_originals(root, contract, spec):
    all_rows, raw_rows, modules, streams = {}, {}, {}, []
    for job, name in zip(JOBS[:4], (*ROOTS, FAMILY+".mk")):
        settings = dict(front.wire.parse(lineage_reads.io.read_ref(root,job["settings_ref"])),build_id=job["build"])
        need(settings["exports"] == [name] and settings["template"] == spec["inspection"]["template"]
             and settings["renderer"] == spec["inspection"]["renderer"] and len(settings["scope"]) == 1
             and settings["scope"][0] in contract["modules"], "SHEAR_OBSERVER_SUBJECT")
        # Each bounded observation really requested one root. Bind its original limits, then
        # take the union of the four results only after all four official validations.
        for k,v in settings["limits"].items():
            need(type(v) is int and 0 < v <= spec["inspection"]["limits"][k], "SHEAR_OBSERVER_LIMIT")
        scoped = dict(contract,declarations=[name],critical_declarations=[])
        obs = lineage_reads.actual_inspection(root,scoped,settings,{"scope":settings["scope"]})
        need(obs["build_id"] == job["build"] and obs["source"] == job["source"] and obs["stdout"] == job["stdout"]
             and obs["event"]["event_id"] == job["event"], "SHEAR_OBSERVER_BUILD_OR_BYTES")
        for m,v in obs["observation"]["modules"].items():
            need(modules.setdefault(m,v)==v,"SHEAR_OBSERVER_HEADER_CONFLICT")
        for n,v in obs["observation"]["declarations"].items():
            need(all_rows.setdefault(n,v)==v,"SHEAR_OBSERVER_DECLARATION_CONFLICT:"+n)
        for ln in lineage_reads.io.read_ref(root,job["stdout"]).splitlines():
            if ln.startswith(b"FPG_BOUNDED_DECL_V2 "):
                v=front.wire.parse(ln.partition(b" ")[2]); n=v["name"]
                part={k:v[k] for k in (*archive.FIELDS,"definition_expr")}
                need(raw_rows.setdefault(n,part)==part,"SHEAR_ORIGINAL_WIRE_CONFLICT:"+n)
        receipt={k:obs[k] for k in ("build_id","event","source","stdout")}
        receipt["terminal"]={k:obs["terminal"][k] for k in ("original_wait","resource_observation")}
        streams.append(receipt)
    need(set(modules)==set(contract["modules"]) and set(all_rows)==set(raw_rows) and len(raw_rows)==84,
         "SHEAR_FOUR_OBSERVERS_INCOMPLETE")
    return dict(streams[2], observation={"modules":modules,"declarations":all_rows},
                streams=streams, original_rows=raw_rows)


def assert_provenance(root):
    with closing(lineage_reads.io._open_db(root)) as db:
        for job in JOBS:
            row=db.execute("SELECT * FROM builds WHERE build_id=?",(job["build"],)).fetchone()
            need(row is not None and not build_records._execution_guard_request_provenance(db,root,row),
                 "SHEAR_UNAUTHENTICATED_ORIGINAL_REQUEST_OR_GRANT")


def read_program(root, job, tag, reference):
    program=SimpleNamespace(build=job["build"],probe=job["source"],stdout=job["stdout"],
                            prefix=tag,reference=reference,index=INDEX,definition_digest=None)
    raw,receipt=front.actual_values(root,{"build_id":job["build"],"source":job["source"]},program)
    need(receipt["event"]["event_id"]==job["event"],"SHEAR_PAYMENT_EVENT")
    return raw,receipt


def loaded(raw):
    need(type(raw["kernel_trust_level"]) is int and raw["kernel_trust_level"]==1025
         and raw["empty_kernel_replay"] is False,"SHEAR_LOADED_KERNEL_BOUNDARY")


def ordinary(raw, original, reference, expected_count, digest):
    loaded(raw)
    names=raw["names"]
    need(raw["status"]=="ORIGINAL_VALUES_ACCEPTED_AND_WRONG_VALUES_REJECTED"
         and raw["wrong_value_control"]=="declTypeMismatch" and raw["reference_sha256"]==digest
         and type(raw["checked_count"]) is int and raw["checked_count"]==len(names)==len(set(names))==expected_count
         and all(n in original and original[n]["declaration_kind"] in {"theorem","definition","opaque"}
                 for n in names) and reference==[original[n] for n in names],"SHEAR_ORDERED_ORIGINAL_VALUE_AND_WRONG_BODY")
    return names


def structural(raw,original):
    loaded(raw)
    need(raw["inductive"]==FAMILY and raw["constructor"]==FAMILY+".mk" and raw["generated_recursor"]==FAMILY+".rec"
         and all(raw[k] is True for k in ("original_group_accepted","recursor_and_rules_match","recursor_header_match",
                 "constructor_fields_match","inductive_fields_match","wrong_target_rejected"))
         and raw["wrong_target_diagnostic"]=="invalid return type for 'FPG.ShearStructureReplay.Wrong.mk'"
         and all(type(raw[k]) is int for k in ("parameters","constructor_fields","reduction_rules"))
         and [raw[k] for k in ("parameters","constructor_fields","reduction_rules")]==[3,11,1]
         and len(raw["rules"])==1 and raw["rules"][0]["rhs_exact_after_renaming"] is True
         and raw["rules"]==[{"original_constructor":FAMILY+".mk","original_fields":11,
              "regenerated_constructor":"FPG.ShearStructureReplay.Original.Data.mk","regenerated_fields":11,
              "rhs_exact_after_renaming":True}] and original[FAMILY]["declaration_kind"]=="inductive"
         and original[FAMILY+".mk"]["declaration_kind"]=="constructor","SHEAR_REGENERATED_STRUCTURE_OR_NEGATIVE")


def typed_row(v):
    types,bodies=set(v["type_dependencies"]),set(v["body_dependencies"])
    origins=dict(v["dependency_origins"])
    need(len(origins)==len(v["dependency_origins"]) and set(origins)==types|bodies,"SHEAR_ORIGINAL_EDGE_OWNERS")
    return {"name":v["name"],"module":v["declaring_module"],"kind":v["declaration_kind"],
            "type_expr":v["type_expr"],"original_definition_expr":v["definition_expr"],
            "edges":[[n,origins[n],n in types,n in bodies] for n in sorted(origins)],
            "type_nodes":v["type_scan_nodes"],"body_nodes":v["body_scan_nodes"]}


def external(raw, initial, candidates):
    loaded(raw)
    missing=initial-candidates
    need(raw["deferred"]==[] and len(missing)==9 and set(raw["roots"])=={n for n,_ in missing}
         and len(raw["roots"])==len(missing) and len(raw["checked_or_open"])==13
         and raw["index_sha256"]==INDEX["sha256"],"SHEAR_NINE_REAL_EXTERNAL_FRONTIERS")
    rows={}
    for v in raw["checked_or_open"]:
        n,m=v["name"],v["module"]
        need(n not in rows and not m.startswith("FinitePGroups.") and v["status"]=="ORIGINAL_VALUE_KERNEL_CHECKED"
             and v["wrong_value_decl_type_mismatch"] is True and v["type_nodes"]>0 and v["body_nodes"]>0
             and v["kind"] in {"theorem","definition","opaque"},"SHEAR_EXTERNAL_VALUE_OR_CONTROL")
        prior.qualified_edges(v["edges"]);rows[n]=v
    need(all(rows[n]["module"]==m for n,m in missing) and len(rows)==13,"SHEAR_EXTERNAL_ROOT_OWNER")
    got,tips=prior.reachable(raw["roots"],rows)
    need(got==set(rows) and {tuple(p) for p in raw["candidate_signed_cutoffs"]}==tips
         and tips<=candidates and len(tips)==132,"SHEAR_EXTERNAL_REACHABILITY")
    return rows


def decode(root, obs):
    assert_provenance(root)
    original=obs["original_rows"]
    index=lineage_reads.io.read_ref(root,INDEX).decode("utf8").splitlines()
    candidates={tuple(l.split("\t")) for l in index}
    need(len(candidates)==len(index)==36540 and all(len(p)==2 for p in candidates),"SHEAR_SIGNED_LOCATOR")
    statuses,checks={},[]
    for j,expected in zip(JOBS[4:7],(17,52,13)):
        ref=j["wire_reference"]
        raw,rec=read_program(root,j,TAGS[0],ref)
        names=ordinary(raw,original,front.wire.parse(lineage_reads.io.read_ref(root,ref)),expected,ref["sha256"])
        need(not set(statuses)&set(names),"SHEAR_DUPLICATE_PAYMENT")
        statuses.update(dict.fromkeys(names,"ORIGINAL_VALUE_KERNEL_CHECKED"));checks.append(rec)
    spec=front.wire.parse(lineage_reads.io.read_ref(root,STRUCTURE_SPEC))
    need(spec["paid_request_target"]==JOBS[8]["source"]["path"] and spec["probe"]["sha256"]==JOBS[8]["source"]["sha256"]
         and spec["original_observation"]=={"build":JOBS[3]["build"],"event":JOBS[3]["event"],"stdout":JOBS[3]["stdout"]["sha256"]},
         "SHEAR_STRUCTURE_SOURCE_ORIGINAL")
    lineage_reads.check_ref(root,spec["probe"])
    raw,struct=read_program(root,JOBS[8],TAGS[4],STRUCTURE_SPEC)
    structural(raw,original)
    need(len(statuses)==82 and set(original)-set(statuses)=={FAMILY,FAMILY+".mk"},"SHEAR_ORIGINAL_COVER")
    for n in (FAMILY,FAMILY+".mk"):statuses[n]="ORIGINAL_SINGLETON_STRUCTURAL_KERNEL"
    rows={n:dict(typed_row(v),status=statuses[n]) for n,v in original.items()}
    reached,initial=prior.reachable(ROOTS,rows)
    need(reached==set(rows) and len(initial)==426,"SHEAR_PROJECT_REACH")
    ex,erc=read_program(root,JOBS[7],TAGS[3],INDEX)
    rows.update(external(ex,initial,candidates));reached,tips=prior.reachable(ROOTS,rows)
    need(reached==set(rows) and len(rows)==97 and len(tips)==459 and tips<=candidates,"SHEAR_REQUIRED_GRAPH_CLOSURE")
    counts=[sum(1 for v in rows.values() for e in v["edges"] if f(e)) for f in (lambda e:True,lambda e:e[2],lambda e:e[3])]
    need(counts==[3728,1695,3444],"SHEAR_DIRECT_EDGE_ROLES")
    per_root={}
    for root_name,expected in zip(ROOTS,((17,6,201),(63,10,372),(84,13,459))):
        vertices,frontier=prior.reachable([root_name],rows)
        local_count=len(vertices & set(original))
        actual=(local_count,len(vertices)-local_count,len(frontier))
        need(actual==expected,"SHEAR_INDIVIDUAL_ROOT_CLOSURE:"+root_name)
        per_root[root_name]={"project_values":actual[0],"new_external_values":actual[1],"signed_cutoffs":actual[2]}
    return rows,tips,{"per_root":per_root,"four_actual_observers":obs["streams"],"ordinary_checks":checks,"external_check":erc,
        "original_regenerated_structure":struct,"generated_recursor_control":raw,"typed_edge_counts":counts}




def typed_archive(root, asset, binding):
    need(asset in ARCHIVES,"SHEAR_UNKNOWN_ARCHIVE")
    g=history.archive_rows(root,asset,binding["original_kernel_stdout"])
    nodes={}
    for i,v in g[1].items():
        shape,_=history.record_signatures(g,i,{})
        nodes[i]=(history.key(g,i),v[5]+v[6]+v[7],shape,g[3][i])
    return nodes,g[2]


def reconcile(direct,graphs,loaded_pairs):
    need(set(graphs)==set(ARCHIVES) and len(direct)==459,"SHEAR_EXACT_HISTORICAL_FRONTIER")
    starts={a:set() for a in ARCHIVES};choices=[];exclusive=set()
    for n,m in sorted(direct):
        matches=[a for a in ARCHIVES if (n,m) in graphs[a][1]]
        need(matches,"SHEAR_MISSING_ARCHIVED_ORIGINAL:"+n)
        a=matches[0];i=graphs[a][1][n,m];starts[a].add(i)
        choices.append({"name":n,"module":m,"asset":a,"row":i,"row_sha256":graphs[a][0][i][3]})
        if len(matches)==1:exclusive.add(a)
    need(exclusive==set(ARCHIVES),"SHEAR_REDUNDANT_OR_MISSING_SIGNED_PARENT")
    by={a:archive.closure(graphs[a][0],v) for a,v in starts.items()}
    shapes={};owners={}
    for a,pairs in by.items():
        nodes,index=graphs[a]
        for pair in pairs:
            row=nodes[index[pair]]
            need(shapes.setdefault(pair,row[2])==row[2] and {nodes[i][0] for i in row[1]}<=pairs,
                 "SHEAR_ARCHIVE_TYPED_OR_STRUCTURE_CONFLICT:"+pair[0])
    paid=set(shapes)
    need(not paid&loaded_pairs,"SHEAR_PAID_TWICE")
    need([len(by[a]) for a in ARCHIVES]==[4932,1922,652] and len(paid)==4948
         and len({m for _,m in paid})==189 and canonical_hash(archive.qualified_pair_rows(paid))==
         "d9783906c58d194d0d9d347e279e85a0a3d9ac61ed3e27b3cec5a9424e9949c1","SHEAR_ARCHIVED_BOUNDARY")
    for n,m in paid|loaded_pairs:need(owners.setdefault(n,m)==m,"SHEAR_CONFLICTING_ORIGINAL_OWNER:"+n)
    return paid,choices,by


def local_rows(root,contract,local,obs,checked,prior_env):
    projected=obs["observation"];terminal=set(contract["modules"]);scope=set(local["scope"]);inherited=scope-terminal
    need(len(scope)==17 and len(inherited)==15 and len(local["current_producers"])==14
         and len(local["historical_local_scope"])==3 and set(projected["modules"])==terminal,"SHEAR_LOCAL_SCOPE")
    prior_e=prior_env["environment"];sources={m:dict(module=m,**lineage_reads.stream_ref(root,root/v["path"]))
                                            for m,v in local["modules"].items()}
    historical=set(local["historical_local_scope"])
    current_fallback={(r["module"],r["part"]):r for r in local["artifact_reuse"] if r["module"] in historical}
    inherited_fallback={(r["module"],r["part"]):r for r in prior_e["lineage"]["local_artifact_reuse"]
                        if r["module"] in historical}
    need(historical<=inherited and current_fallback==inherited_fallback and
         set(current_fallback)=={(m,part) for m in historical for part in front.producer.PARTS},
         "SHEAR_SIGNED_HISTORICAL_FACETS")
    modules={}
    for m in sorted(scope):
        refs=[v for v in local["artifacts"][m] if v["path"].endswith(".olean")]
        need(len(refs)==1,"SHEAR_ONE_BINARY:"+m)
        o=refs[0];imports=binary_imports(root,m,o)
        current={"module":m,"has_data":True,"olean_path":str((root/o["path"]).resolve()),"imports":imports}
        need([r["module"] for r in imports if r["module"].startswith("FinitePGroups.")]==
             [n for n in local["modules"][m]["imports"] if n.startswith("FinitePGroups.")],"SHEAR_SOURCE_BINARY_IMPORT_ORDER:"+m)
        if m in inherited:
            need(current==prior_e["modules"][m] and sources[m]==prior_e["current_local_sources"][m],"SHEAR_SIGNED_IMPORT_HEADER:"+m)
            old=prior_e["lineage"]["current_local_producers"].get(m)
            need(old==local["current_producers"].get(m),"SHEAR_SIGNED_MODULE_PRODUCER:"+m)
        else:need(current==projected["modules"][m],"SHEAR_CURRENT_OBSERVED_IMPORT:"+m)
        modules[m]=current
    declarations={}
    for n,v in projected["declarations"].items():
        m=v["declaring_module"]
        need(n in checked and m in terminal and v["type_expr"]==checked[n]["type_expr"]
             and set(v["axioms"])<=front.semantics.STANDARD_AXIOMS,"SHEAR_ORIGINAL_LOCAL_DECLARATION:"+n)
        if v["body_status"]=="PRESENT":
            declarations[n]=dict(v,body_artifact_identity=bounded.bind_body_identity(v,local["artifacts"][m]))
        else:
            need(n in {FAMILY,FAMILY+".mk"} and v["body_status"]=="NO_BODY","SHEAR_MISSING_BODY:"+n)
            declarations[n]=v
    uses=set(declarations[ROOTS[2]]["body_dependencies"])
    need(set(ROOTS[:2])<=uses and len(declarations)==84 and set(ROOTS)==set(contract["declarations"])
         and {n:declarations[n]["declaring_module"] for n in ROOTS}==front.producer.descriptor(contract)["declaration_origins"],
         "SHEAR_ACTUAL_BINARY_CONSUMER_OR_ROOTS")
    return sources,modules,declarations,[],{"signed_import_parent":R0,"signed_project_headers":sorted(inherited),
        "consumer":ROOTS[2],"real_body_edges":sorted(set(ROOTS[:2])&uses),"separate_registered_imports_and_term_edges":True}


def signed_external_interface(source, paths, archived):
    """These seven defining modules have a signed source and all three original olean parts."""
    oleans = [p for p in paths if p.suffix == ".olean"]
    need(len(oleans) == 1, "SHEAR_EXTERNAL_INTERFACE_COUNT")
    base = str(oleans[0])
    required = {Path(base + ext) for ext in ("", ".server", ".private")}
    need(required <= set(paths) and required | {source} <= set(archived),
         "SHEAR_UNBOUND_SIGNED_EXTERNAL_INTERFACE")


def current_external(root, local, rows, files, applicability):
    kernel = _static_ancestor_kernel
    module=NS+"PGroupBinaryTrackedSquare"
    prod=local["current_producers"][module]
    need(prod["build_id"]=="B-20261120T071046Z-048a6d58","SHEAR_ACTUAL_BINARY_PRODUCER")
    before=front.wire.parse(lineage_reads.io.read_ref(root,prod["before"]))
    need(before["setup_snapshot"]==prod["setup_snapshot"],"SHEAR_ORIGINAL_IMPORT_MAP")
    setup=front.wire.parse(lineage_reads.io.read_ref(root,prod["setup_snapshot"]))["importArts"]
    tool=Path(before["toolchain"]["tools"]["lean"]["path"]).parent.parent
    old={(root/r["path"]).resolve():r for r in files}
    modules={}
    for m in sorted({v["module"] for v in rows.values()}-set(local["scope"])):
        if m in setup:
            paths=[Path(p).resolve() for group in setup[m] for p in group]
        else:
            need(m.split(".")[0] in {"Init","Std","Lean"},"SHEAR_UNKNOWN_NATIVE_OWNER:"+m)
            base=str(tool/"lib/lean"/m.replace(".","/"))
            paths=[Path(base+x) for x in (".olean",".olean.server",".olean.private") if Path(base+x).is_file()]
        ol=[p for p in paths if p.suffix==".olean"];need(len(ol)==1,"SHEAR_EXACT_NATIVE_OLEAN:"+m)
        source=kernel._module_source(root,tool,m,str(ol[0])).resolve()
        signed_external_interface(source,paths,old)
        def current(path):
            return old[path] if path in old else lineage_reads.stream_ref(root,path)
        modules[m]={"source":current(source),"components":[current(p) for p in paths]}
    sources={r["source"]["path"] for r in modules.values() if not Path(r["source"]["path"]).is_absolute()}
    app=lineage_reads.dependency_applicability(root,applicability["observation"],sources)
    for pkg,v in app["packages"].items():
        need(v["head"]==v["lock"]["rev"]==before["inputs"]["package_revisions"][pkg],"SHEAR_SCOPED_EXTERNAL_PACKAGE:"+pkg)
    return {"actual_consumer_setup":prod["setup_snapshot"],"actual_producer_map":before["artifact_map"],
            "loaded_external_module_bindings":modules,"applicability":app}
