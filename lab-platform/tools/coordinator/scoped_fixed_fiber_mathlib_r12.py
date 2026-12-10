"""Exact parent-free fixed-fiber native with a checked projection of paid Mathlib input bytes."""
from pathlib import Path
import hashlib
import os

import theorem_tree_leaf as leaf
import scoped_parent_union_r12 as union

MODULE = "FinitePGroups.FrontierR4.PGroupOriginalFixedCosetObstruction"
TARGET = MODULE.replace(".", "/") + ".lean"
SOURCE = "918ea9182fb48ee39205c377ecb9fbbf8a18b028dad9f38e1feb1955bb063439"
B1 = "B-20261120T235335Z-5d53478b"
ROOTS = ("Mathlib.RepresentationTheory.Homological.GroupCohomology.LowDegree", "Mathlib.Tactic.Abel")
SCHEMA = "LOCKED_LIBRARY_ONLY_FIXED_FIBER_V1"
DERIVATION = "FIXED_FIBER_TWO_MATHLIB_IMPORT_CLOSURE_V1"
WITNESS = "B-20261120T015656Z-677f67c6"
WITNESS_MODULE = "FinitePGroups.FrontierR4.PGroupBalancedRegularSquare"
SYSROOT_ROWS = {"PINNED_SYSROOT","PINNED_LEAN_RUNTIME_LIBRARY"}
FACETS = (".olean",".olean.server",".olean.private",".ir.sig",".ir")
EVIDENCE = {"path":"work/session/R12-20261119/fixed-fiber-locked-mathlib-native-provenance/calibrated_inputs01.json",
            "bytes":5264,"sha256":"51577b974e44e4f2e65c5e386b451515fc6db18a12b3d7b29ff4edd6b1873be6"}
GRAPH = {"path":"work/session/R12-20261119/fixed-fiber-locked-mathlib-native-provenance/locked_graph_source_audit01.json",
         "bytes":2382445,"sha256":"0577107c6cb562b3615c8303546406bcb7bb8786a4632579cdcd7ad6694b96dc"}
PREPARED = {"derivation":DERIVATION,"bytes":1590457,
            "sha256":"8a478e5623889b1811c0715aa3aea0cdef4066402683c9eb73dfe3fe71df9373"}
RUNTIME = "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6"
B1_DIGEST = "5764b67fe3adb7ebe68ef06db47c1c07424f7d82f652a0370f2fa7798a489145"


def need(ok, reason):
    if not ok:
        raise ValueError("FIXED_FIBER_LIBRARY:" + reason)


def obj(root, ref):
    return leaf.strict_json(leaf.bound(root,ref,retain=True,limit=leaf.MAX_JSON_BYTES))


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def claim(spec):
    need((spec.module,spec.digest,spec.b1,tuple(spec.library_imports))==(MODULE,SOURCE,B1,ROOTS)
         and type(spec.registration) is int and spec.registration>61040,"EXACT_REGISTERED_SUBJECT")


def origin(sealed):
    return {"historical_membership":sealed["history"],"source_graph":GRAPH,"source_evidence":EVIDENCE,
            "library_imports":list(ROOTS)}


def check_source_context(root, sealed):
    # Bind the original consumer and source witness without freezing future consumer repairs.
    spec = obj(root, sealed["spec"])
    checkpoint = obj(root, sealed["source_checkpoint"])
    edges = checkpoint["true_consumer_edges"]
    need(spec["producer_source_check"] == sealed["source_checkpoint"] and
         spec["subject"] == checkpoint["actual_source"] and spec["subject"]["sha256"] == SOURCE and
         spec["consumer"] == checkpoint["consumer_source"] == sealed["consumer"] and
         checkpoint["official_b1"] == sealed["b1"] and sealed["b1"]["event"] == 61040 and
         spec["pinned_imports"] == sealed["direct_roots"] and
         len(edges) == 2 and edges[0][0] == 32 and ".liftCocycle " in edges[0][1] and
         edges[1][0] == 36 and ".class_zero_iff_fixed_lift" in edges[1][1], "ORIGINAL_CONSUMER_SCOPE")


def bound(root, spec, inputs):
    claim(spec)
    need(set(inputs)=={"schema","source_sha256","b1","derived_setup","toolchain","configs",
                       "package_revisions","locked_libraries","library_reader"},"FIELDS")
    sealed=obj(root,EVIDENCE)
    check_source_context(root, sealed)
    need(sealed["source_audit"]==GRAPH and inputs["locked_libraries"]==origin(sealed) and
         inputs["schema"]==SCHEMA and inputs["source_sha256"]==SOURCE and inputs["derived_setup"]==PREPARED,
         "AUTHENTIC_LIBRARY_ORIGIN")
    need(digest(inputs["b1"])==B1_DIGEST==sealed["b1_digest"],"B1_AUTHORITY")
    need(digest({k:inputs[k] for k in ("toolchain","configs","package_revisions")})==RUNTIME==sealed["runtime_digest"],
         "LOCKED_RUNTIME")
    return sealed


def historical(root, db, sealed):
    h=sealed["history"];r=db.execute("SELECT * FROM builds WHERE build_id=?",(WITNESS,)).fetchone()
    e=db.execute("SELECT * FROM events WHERE event_id=59769").fetchone()
    need(r is not None and (r["class"],r["state"],r["exit_code"],r["tokens"],r["build_kind"],r["command_origin"])==
         ("B2","DONE",0,0,"LEAN_FRESH_ARTIFACT","MAIN_CANONICAL_BUILDER") and
         r["validated_target"]==WITNESS_MODULE.replace(".","/")+".lean","WITNESS_JOB")
    need(e is not None and e["build_id"]==h["id"]==WITNESS and e["event_type"]=="BUILD_PASS" and
         (e["task_id"],e["run_id"])==(r["task_id"],r["run_id"]) and not e["agent"] and
         hashlib.sha256(e["payload"].encode()).hexdigest()==h["raw_event_payload_sha256"],"WITNESS_EVENT")
    p=leaf.strict_json(e["payload"].encode());out=obj(root,h["output"]);before=obj(root,h["before"]);wait=obj(root,h["original_wait"])
    mark=p["ordinary_module_artifact_observation"]
    need(p["actual_process_exit_code"]==p["exit_code"]==0 and p["strict_inputs_current"] is True and p["stale_input"] is False
         and p["resource_lock_released"] is True and p["resource_quiescence_qualified"] is True
         and p["content_key"]==r["content_key"] and p["content_fingerprint"]==r["content_fingerprint"]
         and mark["current"] is True and mark["origin_observation"]=="NEW_NATIVE_LEAF_OUTPUT" and mark["binding"]==h["output"]
         and mark["before"]==out["before"]==h["before"] and out["build_id"]==before["job"]["build_id"]==WITNESS
         and out["module"]==WITNESS_MODULE and out["setup_snapshot"]==before["setup_snapshot"]==h["setup"]
         and p["ordinary_lean_original_wait"]==out["original_wait"]==h["original_wait"]
         and wait["basis"]=="ORIGINAL_POPEN_WAIT" and wait["actual_child_exit_code"]==0 and wait["subject_sha256"]==out["subject_sha256"]
         and before["artifact_map"]==out["artifact_map_before_and_after"]==h["map"],"WITNESS_NATIVE_BYTES")
    return h


def graph(root, runtime):
    g=obj(root,GRAPH);mods=g["modules"];core=set(g["core"]);pending=list(ROOTS);seen=set();boundary=set()
    need(not g["changed_git_blobs"] and not g["header_differences"] and g["roots"]==list(ROOTS) and
         g["packages"]==runtime["package_revisions"] and len(mods)==2373 and len(core)==185,"LOCKED_GRAPH")
    while pending:
        name=pending.pop()
        if name in core:
            boundary.add(name)
        elif name not in seen:
            need(name in mods and name not in SYSROOT_ROWS and not name.startswith("FinitePGroups."),"UNQUALIFIED_MODULE")
            seen.add(name);pending.extend(x[0] for x in mods[name]["imports"])
    need(seen==set(mods) and boundary==core,"CLOSURE")
    return g


def direct_files(root, runtime, sealed):
    need([r["module"] for r in sealed["direct_roots"]]==list(ROOTS),"ROOTS")
    for record in sealed["direct_roots"]:
        name=record["module"];rel=name.replace(".","/")
        for key in ("source","native"):
            leaf.bound(root,record[key])
        for package in [root]+[root/".lake/packages"/n for n in runtime["package_revisions"] if n!="mathlib"]:
            candidates=[package/(rel+".lean")]+[package/".lake/build/lib/lean"/(rel+ext) for ext in FACETS]
            need(not any(os.path.lexists(path) for path in candidates),"SHADOW:"+name)


def check_files(root,g,pinned):
    # Immutable original Git blob checks and parsed-header equality are recorded in GRAPH.
    # Current equality to each audited source and .ilean is rechecked on both native passes.
    for name,row in g["modules"].items():
        pkg=row["package"];part=name.replace(".","/")
        need(pkg in g["packages"] and row["source"]["path"]==".lake/packages/"+pkg+"/"+part+".lean" and
             row["ilean"]["path"]==".lake/packages/"+pkg+"/.lake/build/lib/lean/"+part+".ilean","PACKAGE_MODULE_PATH")
        leaf.bound(root,row["source"]);leaf.bound(root,row["ilean"])
    for name in g["core"]:
        path=pinned/"lib/lean"/(name.replace(".","/")+".olean")
        need(path.is_file(),"MISSING_PINNED_CORE:"+name)


def setup(root, sealed, g):
    h=sealed["history"];raw=leaf.bound(root,h["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
    prefix,suffix,parts=union.table_fragments(raw,WITNESS_MODULE,MODULE)
    entries=leaf.strict_json(raw)["importArts"];mods=g["modules"];names=sorted(mods,reverse=True)
    need(len(parts)==2391 and len(names)==2373,"HISTORICAL_SELECTION_COUNT")
    for name in names:
        row=mods[name];rel=name.replace(".","/");base=root/".lake/packages"/row["package"]/".lake/build/lib/lean"/rel
        files=[str(Path(str(base)+ext)) for ext in FACETS]
        need(entries.get(name)==[files[:3],files[3:]],"HISTORICAL_MODULE_FACETS:"+name)
    result=prefix+b',\n  '.join(parts[name] for name in names)+suffix
    need(len(result)==PREPARED["bytes"] and hashlib.sha256(result).hexdigest()==PREPARED["sha256"],"DERIVED_ORIGINAL_SETUP")
    return result


def verify(root, db, spec, b1, runtime, binding):
    claim(spec);sealed=obj(root,EVIDENCE);check_source_context(root,sealed);historical(root,db,sealed)
    need(sealed["source_audit"]==GRAPH and digest(b1)==B1_DIGEST and
         digest(runtime)==RUNTIME,"INPUT_AUTHORITY")
    direct_files(root,runtime,sealed)
    g=graph(root,runtime);setup(root,sealed,g)
    # The producer retains the subtree role of 59769 and gives the child no project parent.
    return {**runtime,"schema":SCHEMA,"source_sha256":SOURCE,"b1":b1,"derived_setup":dict(PREPARED),
            "locked_libraries":origin(sealed),"library_reader":dict(binding)}


class Projection:
    def __init__(self,names):
        self.names=set(names)
        self.count=0
        self.total=0
        self.rows=hashlib.sha256()
        self.result=None

    def update(self,name,serialized,size):
        if name in self.names or name in SYSROOT_ROWS:
            self.rows.update(serialized);self.count+=1;self.total+=size

    def verify(self,core,runtime):
        need((core,runtime)==(12592,9) and self.count==11865+core+runtime,"PROJECTED_STREAM_COVERAGE")
        self.result={"files":self.count,"bytes":self.total,"sha256":self.rows.hexdigest(),
                     "pinned_core_files":core,"pinned_runtime_libraries":runtime}


def map_inputs(root, spec, inputs, snapshot, pinned):
    sealed=bound(root,spec,inputs);g=graph(root,inputs);check_files(root,g,pinned)
    need(snapshot["sha256"]==PREPARED["sha256"] and snapshot["bytes"]==PREPARED["bytes"],"SETUP_SNAPSHOT")
    # Bind the private native setup even on the initial pass, which streams its paid carrier.
    leaf.bound(root,snapshot)
    return sealed, g
