"""Authenticate the two original multiplier and lower-quotient native inputs."""
import build_records
from datetime import datetime
import hashlib
import os
from pathlib import Path

import theorem_tree_leaf as leaf
from basis_inventory import native_local_imports
import scoped_parent_union_r12 as union
import native_publication_state as publication_inputs

PREFIX = "FinitePGroups.FrontierR4."
POWER = PREFIX + "PGroupOriginalMultiplierPowerSection"
LOWER = PREFIX + "PGroupSelectedLowerQuotientBalance"
LIBRARY = "Mathlib.GroupTheory.PGroup"
OLD = PREFIX + "PGroupNativeInflationRestriction"
OLD_BUILD = "B-20261113T091630Z-84d0d3a7"
WITNESS = PREFIX + "PGroupOriginalZeroCoefficientCentralizer"
TARGETS = {name.replace(".", "/") + ".lean" for name in (POWER, LOWER)}
SCOPE = {'path': 'work/session/R12-20261119/main/selected_original_fixed_layer_normalizer14/original_two_exact_native_input_admissions23.json', 'bytes': 6450, 'sha256': '97b27ddad09a7e4b8548af3bba04f3ce529093f0cc9705af75bfa559a6895ac9'}
GRAPH = {'path': 'work/session/R12-20261119/original-two-needed-native-input-admissions/read_original_pgroup_delta01.out', 'bytes': 331633, 'sha256': '1142709ffd4e4fa627ff279010a76d8c968ed2b5d8fe47ab3f56a756ebbf9859'}
CALIBRATION = {'path': 'work/session/R12-20261119/original-two-needed-native-input-admissions/actual_calibrated_input_authority01.out', 'bytes': 10150, 'sha256': 'fa43430a218aeb43118d8adfd4cebda7b3baf7ee12ce4aec78b4aac630acfc28'}
WITNESS_REPLAY = {'path': 'work/session/R12-20261119/original-two-needed-native-input-admissions/actual_60736_selected_facet_replay01.out', 'bytes': 910, 'sha256': '20ae720005772c17d304ad35ecf5a8aa4bfaaac5dd3c5891e15fc18d90042326'}
FACETS = (".olean", ".olean.server", ".olean.private", ".ir.sig", ".ir")
SCHEMAS = {POWER: "ONE_PAID_PARENT_AND_LOCKED_PGROUP_DELTA_V1",
           LOWER: "TWO_PAID_NATIVE_PARENTS_AND_ORIGINAL_54503_V1"}
DERIVATIONS = {POWER: "PAID_PARENT_AND_PGROUP_DELTA_V1", LOWER: "PAID_PARENT_UNION_WITH_ORIGINAL_54503_V1"}


def require(ok, name):
    if not ok:
        raise ValueError("ORIGINAL_MARKED_INPUT:" + name)


def obj(root, reference):
    return leaf.strict_json(leaf.bound(root, reference, retain=True, limit=leaf.MAX_JSON_BYTES))


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def subject(spec, calibration, scope):
    name = spec.module
    require(name in SCHEMAS and type(spec.registration) is int and
            spec.registration > calibration[name]["b1"]["event"], "REGISTERED_SUBJECT")
    records = calibration[name]["modern_parents"]
    origin = scope["evidence"][0 if name == POWER else 5]
    require((spec.target,spec.digest,spec.b1) ==
            (origin["path"],origin["sha256"],calibration[name]["b1"]["build_id"]), "SOURCE_AND_B1")
    if name == POWER:
        require((spec.parent_module,spec.parent_build) ==
                (records[0]["module"],records[0]["build_id"]), "SINGLE_PARENT")
    else:
        expected = [(v["module"],v["build_id"],"LEAN_FRESH_ARTIFACT") for v in records]
        expected.append((OLD,OLD_BUILD,"LAKE_MODULE"))
        require([(p.parent_module,p.parent_build,p.kind) for p in spec.parents] == expected, "ORDERED_PARENTS")


def legacy_descriptor(scope, cal):
    old = scope["old_ordinary_parent"]
    return {"module":OLD,"build_id":OLD_BUILD,"pass_event":old["pass_event"],"source":old["source"],
            "olean":old["current_product"],"runner_metadata":old["metadata"],"compiler_stdout":old["stdout"],
            "original_packet":cal["old"]["packet"],"original_manifest":cal["old"]["manifest"],
            "signed_acceptance":cal["old"]["registry"],"later_paid_selection":old["later_selection"],
            "historical_complete_map":None}


def proof(name):
    base={"scope":SCOPE,"authority":CALIBRATION,"paid_witness":60736}
    if name == POWER:
        return dict(base,locked_graph=GRAPH,paid_selected_facet_replay=WITNESS_REPLAY)
    return base


def prepared(name, calibration):
    return dict(calibration[name]["prepared"],derivation=DERIVATIONS[name])


def bound(root, spec, inputs, reader_ref):
    cal,scope=obj(root,CALIBRATION),obj(root,SCOPE)
    subject(spec,cal,scope)
    name=spec.module
    parents=cal[name]["modern_parents"]
    key="parent" if name == POWER else "parents"
    require(set(inputs)=={"schema","source_sha256","b1","derived_setup","toolchain","configs","package_revisions",
                          "original_marked_reader","admitted_evidence",key}, "EXACT_FIELDS")
    require(inputs["original_marked_reader"]==reader_ref and inputs["admitted_evidence"]==proof(name) and
            inputs["schema"]==SCHEMAS[name] and inputs["source_sha256"]==spec.digest and
            inputs["b1"]==cal[name]["b1"] and inputs["derived_setup"]==prepared(name,cal), "BOUND_INPUTS")
    expected = parents[0] if name == POWER else parents+[legacy_descriptor(scope,cal)]
    require(inputs[key]==expected, "PARENT_FINGERPRINT")
    require(digest({k:inputs[k] for k in ("configs","toolchain","package_revisions")})==cal["runtime"],
            "RUNTIME_FINGERPRINT")


def checked_legacy(root, db, cal, scope):
    old=scope["old_ordinary_parent"]
    authority=cal["old"]
    row=db.execute("SELECT * FROM builds WHERE build_id=?",(OLD_BUILD,)).fetchone()
    require(row is not None and {k:row[k] for k in authority["row_fields"]}==authority["row_fields"] and
            not build_records._execution_guard_request_provenance(db,root,row), "HISTORICAL_REQUEST")
    leaf.bound(root,authority["request"])
    rows=db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",(OLD_BUILD,)).fetchall()
    require([digest(dict(e)) for e in rows]==authority["events"] and rows[-1]["event_id"]==54503, "HISTORICAL_EVENTS")
    manifest=obj(root,authority["manifest"])
    entries={v["path"]:v for v in manifest["entries"]}
    packet=obj(root,authority["packet"])
    require(entries.get(authority["packet"]["path"])==authority["packet"] and packet["build_id"]==OLD_BUILD and
            packet["source"]==entries.get(old["source"]["path"])==old["source"],"HISTORICAL_MANIFEST")
    leaf.bound(root,old["source"])
    artifact=dict(packet["artifact"])
    snapshot=artifact.pop("snapshot")
    require(artifact==old["current_product"] and entries.get(snapshot)==dict(artifact,path=snapshot),"ARCHIVE_BINDING")
    leaf.bound(root,artifact)
    leaf.bound(root,dict(artifact,path=snapshot))
    for binding in packet["raw_log_bindings"]:
        live=dict(binding)
        archive=live.pop("snapshot")
        archived=dict(live,path=archive)
        require(entries.get(archive)==archived,"ORIGINAL_LOG_ARCHIVE")
        leaf.bound(root,live)
        leaf.bound(root,archived)
    meta=obj(root,old["metadata"])
    require(meta==packet["actual_process"] and meta["state"]=="FINISHED" and meta["returncode"]==0 and
            meta["command"]==["lake","build",OLD] and Path(meta["cwd"])==root,"RECORDED_PROCESS")
    times=[datetime.fromisoformat(t) for t in (row["started_at"],meta["started_at_utc"],
                                              meta["finished_at_utc"],row["finished_at"])]
    require(all(t.utcoffset() is not None for t in times) and times==sorted(times),"ORIGINAL_TIMELINE")
    for ext in (".ordinary.wait.json",".module.outputs.json"):
        require(not os.path.lexists(root/(".coord/build_exit/"+OLD_BUILD+ext)),"UNRECORDED_MODERN_RECEIPT")
    raw,_=leaf.file_bytes(root,root/"docs/registry/base_certificates.jsonl",retain=True,limit=4<<20)
    rows=[leaf.strict_json(line) for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    active=authority["registry"]
    require([r for r in rows if r["asset_id"]==active["asset_id"]]==[active],"ACTIVE_SIGNED_SOURCE")
    acc=obj(root,authority["acceptance"]); env=obj(root,authority["environment"])["environment"]
    deps=obj(root,authority["deps"])
    decision=db.execute("SELECT * FROM events WHERE event_id=?",(acc["main_event_id"],)).fetchone()
    require(decision is not None and digest(dict(decision))==authority["decision_event"] and
            acc["snapshot_sha256"]==env["snapshot_sha256"]==deps["snapshot_sha256"],"SIGNED_DECISION")
    require(env["current_local_sources"][OLD]==dict(old["source"],module=OLD),"SIGNED_SOURCE")
    selected=[v for v in env["lineage"]["local_artifact_reuse"] if v["module"]==OLD and v["part"]=="olean"]
    require(len(selected)==1 and selected[0]["current"]==artifact and
            selected[0]["historical"]["sha256"]==artifact["sha256"],"SIGNED_BINARY")
    leaf.bound(root,selected[0]["historical"])
    return legacy_descriptor(scope,cal)


def check_graph(root, graph, runtime):
    require(graph["revision"]==runtime["package_revisions"] and graph["root"]==LIBRARY,"LIBRARY_REVISION")
    for module,row in graph["rows"].items():
        raw=leaf.bound(root,row["source"],retain=True,limit=leaf.MAX_SOURCE_BYTES)
        header=obj(root,row["ilean"])
        blob=raw.replace(b"\r\n",b"\n")
        require(hashlib.sha1(b"blob "+str(len(blob)).encode()+b"\0"+blob).hexdigest()==row["git_blob"] and
                native_local_imports(raw.decode("utf-8-sig"))==row["imports"] and header["module"]==module and
                [v[0] for v in header["directImports"]]==row["imports"],"LOCKED_GRAPH:"+module)
        relative=Path(*module.split("."))
        for other in [root]+[root/".lake/packages"/p for p in graph["revision"] if p!=row["package"]]:
            source=other/relative
            binary=other/".lake/build/lib/lean"/relative
            require(not os.path.lexists(source.with_suffix(".lean")) and
                    not any(os.path.lexists(str(binary)+s) for s in FACETS),"LIBRARY_SHADOW:"+module)
        for facet in row["facets"]:
            leaf.bound(root,facet)


def setup(root, spec, inputs):
    cal,scope=obj(root,CALIBRATION),obj(root,SCOPE)
    if spec.module==LOWER:
        one,two,original=inputs["parents"]
        require(original==legacy_descriptor(scope,cal),"HISTORICAL_DESCRIPTOR")
        old=original["olean"]
        expected=[[str(root/old["path"])]]
        require(obj(root,original["later_paid_selection"])["importArts"].get(OLD)==expected and
                obj(root,two["setup"])["importArts"].get(OLD)==expected,"TWO_PAID_SELECTIONS")
        leaf.bound(root,old)
        out=publication_inputs.assemble(root,spec.module,[one,two])
        require(leaf.strict_json(out)["importArts"].get(OLD)==expected,"MERGED_HISTORICAL_INPUT")
    else:
        graph=obj(root,GRAPH); parent=inputs["parent"]
        inherited=leaf.bound(root,parent["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
        sample=leaf.bound(root,graph["donor_setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
        left,right,pieces=union.table_fragments(inherited,parent["module"],spec.module)
        l2,r2,donor=union.table_fragments(sample,WITNESS,spec.module)
        require((left,right)==(l2,r2) and all(pieces[k]==donor[k] for k in graph["frontier"]),"PARENT_FRONTIER")
        for name,row in graph["rows"].items():
            require(name not in pieces and name in donor,"DELTA_DOMAIN")
            pieces[name]=donor[name]
        p=parent["module"]
        require(p not in pieces,"PROJECT_PARENT_CYCLE")
        leaf.bound(root,parent["olean"])
        pieces[p]=union.quote(p)+b':\n  [['+union.quote(str(root/parent["olean"]["path"]))+b']]'
        out=left+b',\n  '.join(pieces[k] for k in sorted(pieces,reverse=True))+right
    expected=prepared(spec.module,cal)
    require(len(out)==expected["bytes"] and hashlib.sha256(out).hexdigest()==expected["sha256"],"FULL_SETUP")
    return out




class SelectedStream:
    """Bind each extra input from the actual bytes hashed in the runner's map traversal."""
    def __init__(self, rows):
        self.rows=rows
        self.positions={}
    def update(self, module, serialized, size):
        if module not in self.rows:
            return
        i=self.positions.get(module,0)
        require(i<len(self.rows[module]),"EXTRA_FACET")
        expected=self.rows[module][i]
        require(serialized==leaf.canonical([module,expected]) and size==expected["bytes"],"MAP_FACET:"+module)
        self.positions[module]=i+1
    def verify(self, core_count, library_count):
        require(self.positions=={k:len(r) for k,r in self.rows.items()} and
                (core_count,library_count)==(12592,9),"INCOMPLETE_MAP")


def map_inputs(root, spec, inputs, reader_ref):
    bound(root,spec,inputs,reader_ref)
    if spec.module==POWER:
        parents=[inputs["parent"]]
        rows={k:r["facets"] for k,r in obj(root,GRAPH)["rows"].items()}
    else:
        parents=inputs["parents"][:2]
        rows={OLD:[inputs["parents"][2]["olean"]]}
    return parents, SelectedStream(rows)
