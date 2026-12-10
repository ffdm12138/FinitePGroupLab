"""Authenticate the original R6 parent and the three exact single-import consumers."""
import build_records
from datetime import datetime
from pathlib import Path
import hashlib
import json
import os

import theorem_tree_leaf as leaf

PREFIX = "FinitePGroups.FrontierR4."
PARENT = PREFIX + "DerivationInnerH1"
PARENT_BUILD = "B-20261113T060918Z-05e31eff"
PART = PARENT.replace(".", "/")
CURRENT = ".lake/build/"
ARCHIVE = "work/r7fb/4762301fdc5c7d83/b/"
ASSET = "R11-P02-ORIGINAL-CORE-R6"
ACCEPT = "work/session/R11-20261117/main/p02_original_core_r6_acceptance01/acceptance_record01.json"
ACCEPT_SHA = "54f8a771a55503b0c173bb72e0ed1f6dc68071b9a50933d7d613e5f656733e3c"
SOURCESHA = "4487143399b00ccef3d062b44dea6b222f4f8661bb9b099ae6d72ba58d748986"
OLEANSHA = "f297590f7d55a00524a426310cec21243f2b121c057acf45e6f52ff195cdd5d2"
SETUPSHA = "057c6643f7ba4dc7096e05421cdfe8c0fb236aab89cf274f6ee91d2502891b58"
SCHEMA = "SIGNED_ORIGINAL_R6_WITH_THREE_HISTORICAL_SETUP_SUBMAPS_V1"
RUNTIME_DIGEST = "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6"
PARENT_DIGEST = "b7d84391d95160296ef16029b922a46cea7d8b855b5baf31d71d59d535b23bf2"
OLD_FILES = {"metadata.json": "4b99d57e2d60773891c994539a0d8799016b7fb13412c7610d301642947bcd4b",
             "stdout": "3c22459b6952638895cdd1c08454831fc5e32a31397b9b3a865f78dc7ad67b22",
             "stderr": "748e108972f0f71bfec74b454210444b6f5cb840d9fe30ef5ab0ee7cef03b5b8"}
OLD_EVENTS = ["8c16ff63b28627c90398ac0df8e3880989f1845a8206286b2e6d8fc440631fcc",
              "5e38a423643066d7652c171c79e1ce87834cd1e4350552ea6502b79614604105",
              "3f0c9f88d5e0a2d31e0dfb227965a284e68edf8fa90c1118e02c70e32ecf2b95",
              "893aaa892c7a2be8792b549dd328ec3a13d9e9eb839ce90a22776c6c2dffda30"]
# name -> source, original B1, original B1 ownership/receipt hash, serialized setup.
CHILDREN = {
    "PGroupOriginalFactorAutomorphism": ("4063296a13ba008c869c97becd1026988e0ed4770f53b817599a6436b0dc11bf", "B-20261120T083401Z-4a14d96e", "97883c822387dbe702307ff7cd08fc1f3f4711ea86cd01aa2b4f8ddbcb002e8e", 2183251, "b0d6688a20c5b5bcc1436bf0aaa480dc8810b38437f3873c1227313ef7cdb00e"),
    "PGroupOriginalCocycleCommonKernel": ("ba92f39d4578a8fd98c64f23bb107541d51322153aa4ed99e2530bef0d536e08", "B-20261120T150546Z-1c59783d", "a8f18df02cfc5bdf10e2b5dc7851ef09cb3fce2df8da42b504d20ae060ca0823", 2183252, "981e43e67b55693c0f62714e5a209a65699b05fb474e171909f8acbb32a631be"),
    "PGroupOriginalCrossedDisplacementAutomorphism": ("455d74886956c9e1cdd4be1e9b3fea526eb778177572d557dc8bf68fec1990b6", "B-20261120T213150Z-8ee5b23c", "5c3539a46fed68c883d019a989377560633f2f1d9d76282508ee5f389db2dfa3", 2183264, "a2fb407a244f2abf6e77346077fb270b5f417fe41950d6e65654837612117e94"),
}
# These are historical setup observations, not three modern producers of R6.
WITNESSES = (
    (57981, "B-20261118T050603Z-2ae406e2", PREFIX+"PCentralPowerLowerAssembly", "0df211598322d51f76c6fc8c1400058a401148c15fab67e512b4921f96fab4ce"),
    (58022, "B-20261118T060150Z-f21f73c2", PREFIX+"PCentralPowerLowerAssembly", "7bcca3133f15ab682d79d213d9b30c71d58e8e87fc7ba6d2c62debd8772b3282"),
    (58096, "B-20261118T084958Z-93fb1804", PREFIX+"GeneralAbelianUpperBridge", "1f9f85ed7e4b319b220aaa1254b59b6317a266405a68342bab722ec01cbca2d2"),
)


def require(condition, reason):
    if not condition:
        raise ValueError("SCOPED_R6_PARENT:" + reason)


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def pinned(root, path, expected):
    raw, ref = leaf.file_bytes(root, root/path, retain=True, limit=leaf.MAX_JSON_BYTES)
    require(ref["sha256"] == expected, "ORIGINAL_BYTES:" + path)
    return raw, ref


def bound_json(root, ref):
    return leaf.strict_json(leaf.bound(root, ref, retain=True, limit=leaf.MAX_JSON_BYTES))


def event_payload(db, number, kind, build, expected, actor=""):
    row = db.execute("SELECT * FROM events WHERE event_id=?", (number,)).fetchone()
    require(row is not None and row["event_type"] == kind and row["build_id"] == build
            and row["agent"] == actor and hashlib.sha256(row["payload"].encode()).hexdigest() == expected,
            "EVENT_IDENTITY:" + str(number))
    return row, leaf.strict_json(row["payload"].encode())


def original_run(root, db):
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (PARENT_BUILD,)).fetchone()
    command = ["lake", "build", PARENT]
    require(row is not None and row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == PARENT
            and row["state"] == "DONE" and row["exit_code"] == row["tokens"] == 0
            and row["class"] == row["resource_class"] == "B2" and json.loads(row["cmd"]) == command
            and row["source_fingerprint"] == SOURCESHA and row["worker_id"] == "p02_h1_review"
            and row["source_request_sha256"] == "fbf76a757c8b3f7ea0ba07a0ef6316c77ce08881437caac181b441ebfb3e0279"
            and row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
            and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
            and not build_records._execution_guard_request_provenance(db, root, row), "ORIGINAL_REQUEST")
    events = db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (PARENT_BUILD,)).fetchall()
    require([digest(dict(e)) for e in events] == OLD_EVENTS and events[-1]["event_id"] == 54427,
            "ORIGINAL_EVENTS")
    request, admission, grant, final = events
    require(request["ts"] == row["created_at"] and grant["ts"] == row["started_at"]
            and final["ts"] == row["finished_at"], "ORIGINAL_ROW_TIMES")
    logs = {k: pinned(root, ".coord/build_exit/" + PARENT_BUILD + "." + k, v) for k,v in OLD_FILES.items()}
    meta = leaf.strict_json(logs["metadata.json"][0])
    require(meta["command"] == command and Path(meta["cwd"]) == root and meta["state"] == "FINISHED"
            and meta["returncode"] == 0 and meta["schema"] == "BUILD_RUNNER_LOG_V1"
            and any("Built " + PARENT + " (11s)" in line for line in logs["stdout"][0].decode().splitlines()),
            "ORIGINAL_LOG")
    timeline = [request["ts"], admission["ts"], grant["ts"],
                meta["started_at_utc"], meta["finished_at_utc"], final["ts"]]
    times = [datetime.fromisoformat(value) for value in timeline]
    require(all(value.utcoffset() is not None for value in times) and times == sorted(times),
            "ORIGINAL_RUNNER_CHRONOLOGY")
    for suffix in (".ordinary.wait.json", ".module.outputs.json"):
        require(not os.path.lexists(root/(".coord/build_exit/" + PARENT_BUILD + suffix)), "UNRECORDED_MODERN_RECEIPT")
    return {"build_id": PARENT_BUILD, "pass_event": 54427, "events_sha256": OLD_EVENTS,
            "files": {name: item[1] for name,item in logs.items()}, "original_wait_bound": False}


def signed_rows(raw):
    rows = [leaf.strict_json(line) for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith(b"#")]
    require(all(isinstance(row, dict) and isinstance(row.get("asset_id"), str) and row["asset_id"]
                for row in rows), "REGISTRY_STRUCTURE")
    expected = {"asset_id": ASSET, "profile": "CURRENT_MATH_ASSET_V2", "schema": "MATH_ASSET_ACCEPTANCE_V2",
                "acceptance": {"path": ACCEPT, "sha256": ACCEPT_SHA}}
    require([row for row in rows if row["asset_id"] == ASSET] == [expected], "REGISTERED_CERTIFICATE")


def signed_parent(root, db, source, current, archived):
    registry, _ = leaf.file_bytes(root, root/"docs/registry/base_certificates.jsonl", retain=True, limit=4<<20)
    signed_rows(registry)
    raw, acceptance = pinned(root, ACCEPT, ACCEPT_SHA)
    accepted = leaf.strict_json(raw)
    env = accepted["environment_evidence"]
    env_raw, env_ref = pinned(root, env["path"], env["sha256"])
    dep = accepted["dependency_evidence"]
    dep_raw, dep_ref = pinned(root, dep["path"], dep["sha256"])
    env, deps = leaf.strict_json(env_raw), leaf.strict_json(dep_raw)
    inner = env["environment"]
    require(env["asset_id"] == deps["asset_id"] == accepted["asset_id"] == ASSET
            and env["contract_sha256"] == deps["contract_sha256"] == accepted["contract_sha256"]
            and inner["snapshot_sha256"] == deps["snapshot_sha256"] == accepted["snapshot_sha256"]
            and PARENT in deps["local_module_closure"] and inner["current_local_sources"][PARENT] == dict(source,module=PARENT),
            "SIGNED_SOURCE_AND_SCOPE")
    lineage = inner["lineage"]
    observed = [a for a in lineage["local_artifact_reuse"] if a["module"] == PARENT and a["part"] == "olean"]
    require(observed == [dict(module=PARENT,part="olean",current=current,historical=archived)], "SIGNED_OLEAN")
    require(accepted["main_event_id"] == 58353, "SIGNED_DECISION")
    _, main = event_payload(db, 58353, "PROGRESS", "", "9d84e42b1b63763f28668380243da61b22b39a1431489a724593cb53409d00f0", actor="MAIN")
    require(main["decision"]=="ACCEPT_EXACT_SCOPE" and main["asset_id"]==ASSET and main["snapshot_sha256"]==accepted["snapshot_sha256"] and
            main["environment_evidence"]==accepted["environment_evidence"], "SIGNED_DECISION")
    kernel=lineage["kernel_build"]
    original=kernel["build_pass_event"]
    require(original["event_id"]==58292,"KERNEL_EVENT")
    _, payload=event_payload(db,58292,"BUILD_PASS",kernel["build_id"],"07fa32a43af51e91d714b5963f709705c71cf2ee34d9e04137e9f3a698a4171f")
    require(hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == original["payload_sha256"] and payload==original["payload"] and payload["ordinary_lean_original_wait"]==kernel["original_wait"]
            and bound_json(root,kernel["original_wait"])["actual_child_exit_code"]==0, "KERNEL_ORIGINAL_WAIT")
    h=lineage["historical_producer"]["historical_evidence"]
    locator=lineage["producer_event"]
    require(locator["event_id"]==57321 and env["specification"]["historical_producer_build_id"]==h["build_id"], "PRODUCER_EVENT")
    _, producer=event_payload(db,57321,"BUILD_PASS",h["build_id"],locator["payload_sha256"])
    prepared, result=bound_json(root,h["prepared"]),bound_json(root,h["result"])
    require(producer["actual_process_exit_code"]==0 and prepared["broker_job"]==result["broker_job"]
            and prepared["broker_job"]["build_id"]==h["build_id"] and result["prepared_reference"]==h["prepared"]
            and result["origin_generation_build_id"]==prepared["origin_generation_build_id"]==h["origin_generation_build_id"]
            and [s for s in prepared["inputs_before"]["sources"] if s["module"]==PARENT]==[dict(source,module=PARENT)],
            "ORIGINAL_HISTORICAL_INPUTS")
    phases=[dict(phase=p["phase"],pid=p["actual_child_pid"],actual_exit_code=p["actual_child_exit_code"])
            for p in result["phases"]]
    require(phases==h["actual_phases"] and [p["actual_exit_code"] for p in phases]==[0,0],
            "ORIGINAL_HISTORICAL_PHASES")
    phase=result["phases"][1]["result"]
    p2=bound_json(root,phase)
    require(p2["build_id"]==h["build_id"] and p2["phase"]==2 and p2["actual_child_exit_code"]==0 and
            p2["output_observation"]["modules"][PARENT]["outputs"]["olean"]=={"status":"OBSERVED","binding":archived},
            "ORIGINAL_ARCHIVE_OLEAN")
    return {"acceptance":acceptance,"environment":env_ref,"dependencies":dep_ref,"main_event":58353,
            "kernel_event":58292,"historical_producer_event":locator,"prepared":h["prepared"],"result":h["result"],"phase2":phase}


def check_table(root, old, witness, name):
    context=lambda x:{k:v for k,v in x.items() if k not in ("name","importArts")}
    require(old["name"]==PARENT and witness["name"]==name and context(old)==context(witness),"SETUP_CONTEXT")
    selected, paid=old["importArts"],witness["importArts"]
    require(len(selected)==3232 and list(selected)==sorted(selected,reverse=True) and PARENT not in selected
            and [k for k in paid if k in selected]==list(selected) and all(paid[k]==v for k,v in selected.items())
            and paid.get(PARENT)==[[str(root/(CURRENT+"lib/lean/"+PART+".olean"))]],"WITNESS_SUBMAP")


def historical_witness(root,db,original,name,bid,number,payload_hash,configs,tool):
    row=db.execute("SELECT * FROM builds WHERE build_id=?",(bid,)).fetchone()
    require(row is not None and row["state"]=="DONE" and row["tokens"]==row["exit_code"]==0
            and row["build_kind"]=="LAKE_MODULE" and row["class"]==row["resource_class"]=="B2"
            and row["validated_target"]==name and json.loads(row["cmd"])==["lake","build",name]
            and not build_records._execution_guard_request_provenance(db,root,row),"WITNESS_REQUEST")
    e,p=event_payload(db,number,"BUILD_PASS",bid,payload_hash)
    ob=p["ordinary_module_artifact_observation"]
    require(e["run_id"]==row["run_id"] and e["task_id"]==row["task_id"] and p["resource_lock_released"] is True
            and p["strict_inputs_current"] is True and p["stale_input"] is False and p["actual_process_exit_code"]==0
            and p["content_key"]==row["content_key"] and ob["current"] is True and ob["origin_observation"]=="NEW_TARGET_OUTPUT",
            "WITNESS_PASS")
    out=bound_json(root,ob["binding"])
    before=bound_json(root,ob["before"])
    wait=bound_json(root,p["ordinary_lean_original_wait"])
    require(out["build_id"]==bid and out["module"]==name and out["before"]==ob["before"] and
            out["original_wait"]==p["ordinary_lean_original_wait"] and wait["basis"]=="ORIGINAL_POPEN_WAIT"
            and wait["actual_child_exit_code"]==0 and wait["child_pid"]==p["child_pid"]
            and wait["subject_sha256"]==out["subject_sha256"] and out["outputs"]==ob["outputs"]
            and len(out["outputs"])==22 and before["configs"]==out["configs_after"]==configs
            and before["toolchain"]==out["toolchain_after"]==tool,"WITNESS_ORIGINAL_OUTPUT")
    setup=out["setup_snapshot"]
    facet=out["outputs"]["setup.json"]["binding"]
    require(setup==ob["setup_snapshot"] and setup["path"]==".coord/build_exit/"+bid+".module.setup.json"
            and facet==dict(setup,path=CURRENT+"ir/"+name.replace(".","/")+".setup.json"), "WITNESS_SETUP_ORIGIN")
    check_table(root,original,bound_json(root,setup),name)
    return {"module":name,"build_id":bid,"pass_event":number,"payload_sha256":payload_hash,
            "output":ob["binding"],"before":ob["before"],"original_wait":out["original_wait"],"setup":setup}


def subject(spec,b1):
    item=CHILDREN.get(spec.name)
    require(item is not None and spec.module==PREFIX+spec.name and
            (spec.digest,spec.b1)==item[:2] and b1["build_id"]==spec.b1 and digest(b1)==item[2]
            and spec.parent_module==PARENT and spec.parent_build==PARENT_BUILD,"SUBJECT")
    return item


def parent_input(root,db,spec,b1,configs,tool):
    subject(spec,b1)
    root=Path(root).resolve()
    _,source=pinned(root,PART+".lean",SOURCESHA)
    _,current=pinned(root,CURRENT+"lib/lean/"+PART+".olean",OLEANSHA)
    _,history=pinned(root,ARCHIVE+"lib/lean/"+PART+".olean",OLEANSHA)
    old=original_run(root,db)
    signed=signed_parent(root,db,source,current,history)
    raw,setup=pinned(root,CURRENT+"ir/"+PART+".setup.json",SETUPSHA)
    archive,archive_setup=pinned(root,ARCHIVE+"ir/"+PART+".setup.json",SETUPSHA)
    require(raw==archive,"ARCHIVE_SETUP")
    original=leaf.strict_json(raw)
    witnesses=[historical_witness(root,db,original,name,bid,number,payload_hash,configs,tool)
               for number,bid,name,payload_hash in WITNESSES]
    return {"module":PARENT,"build_id":PARENT_BUILD,"source":source,"olean":current,"setup":setup,
            "old_native":old,"signed_reuse":signed,"archive_olean":history,"archive_setup":archive_setup,
            "historical_setup_witnesses":witnesses,"historical_complete_map":None}


def bound_result(spec,b1,entry,prepared,runtime):
    item=subject(spec,b1)
    require(type(spec.registration) is int and spec.registration>b1["event"], "REGISTERED_SUCCESSOR")
    require(prepared=={"derivation":"AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1","bytes":item[3],"sha256":item[4]}
            and digest(entry)==PARENT_DIGEST,"FINGERPRINT_EVIDENCE")
    require(digest({k:runtime[k] for k in ("toolchain","configs","package_revisions")})==RUNTIME_DIGEST,
            "FINGERPRINT_RUNTIME")
