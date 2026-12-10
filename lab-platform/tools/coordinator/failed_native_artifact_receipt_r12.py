"""Receive one broker-refused, genuinely completed artifact. Never creates a build or changes its terminal row."""
from pathlib import Path
import native_module_contract as native
import theorem_tree_leaf as leaf
import fresh_artifact as fresh
import owned_native_records as native_records
import scoped_native_runtime as runtime_sources
import hashlib
import ast
from types import CodeType
import json
import os
import sqlite3
import sys
import legacy_native_evidence as legacy_evidence

from late_native_execution_r12 import SUFFIXES, digest, instant, require
from native_grant_evidence import seal_original_execution as seal
import late_native_publication_r12 as previous
import native_subject_registry as subjects
from native_subject_registry import refused_receipt_applicable as applicable, refused_receipt_precedes as receipt_precedes
from native_subject_registry import (
    REFUSED_AUTH as AUTH,
    REFUSED_BID as BID,
    REFUSED_FAIL as FAIL,
    REFUSED_FAIL_HASH as FAIL_HASH,
    REFUSED_GRANT as GRANT,
    REFUSED_GRANT_HASH as GRANT_HASH,
    REFUSED_MODULE as MODULE,
    REFUSED_PREP as PREP,
    REFUSED_RECEIVED as RECEIVED,
    REFUSED_ROW_HASH as ROW_HASH,
    REFUSED_SIDECARS_HASH as SIDECARS_HASH,
    REFUSED_STAGE_SHA as STAGE_SHA,
    REFUSED_TARGET as TARGET,
    REFUSED_WITNESS as WITNESS,
)



# Original authorization is an immutable Main event, not today's executor.
_ORIGINAL_AUTH_EVENT = 59900
_ORIGINAL_AUTH_ROW_SHA = "0f428276467b54561eae4d8bb55f4c893f11b0fe92b26a40f0bd07ffea300c8c"
_ORIGINAL_AUTH_IMPLEMENTATION = "1f2d27b616af19f4fddde3286114cbc18d7617b10bc55783b88fc08983fb033a"
_CURRENT_LEGACY_READER_SHA = "08ccc1bc194d2062d3d5c3a3f82653f075323b02ab47e6a234bcdb9e5df281b6"


import late_native_execution_r12 as _static_late_native_execution_r12

def _registry_receipt_reader(path, raw, execution):
    """Bind the five direct receipt functions; grant metadata keeps its own owner."""
    spec = getattr(subjects, "__spec__", None)
    require(Path(subjects.__file__).resolve() == path.resolve() and spec is not None
            and spec.origin and Path(spec.origin).resolve() == path.resolve(), "REGISTRY_RECEIPT_ORIGIN")
    names = {"checked_native_event", "unique_native_event", "refused_receipt_event",
             "refused_receipt_applicable", "refused_receipt_precedes"}
    constants = {"REFUSED_BID", "REFUSED_ROW_HASH", "REFUSED_RECEIVED", "REFUSED_FAIL",
                 "REFUSED_FAIL_HASH", "REFUSED_STAGE_SHA"}
    body = ast.parse(raw, filename=str(path)).body
    compiled = compile(raw, str(path), "exec", dont_inherit=True)
    codes = {value.co_name: value for value in compiled.co_consts if isinstance(value, CodeType)}
    found, values = set(), {}
    for node in body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            function = runtime_sources._reader_function(getattr(subjects, node.name), node, codes[node.name],
                                                        vars(subjects), None)
            runtime_sources._reader_defaults(function, node, {})
            found.add(node.name)
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        targets = target.elts if isinstance(target, ast.Tuple) else [target]
        if not any(isinstance(item, ast.Name) and item.id in constants for item in targets):
            continue
        literal = ast.literal_eval(node.value)
        literals = literal if isinstance(target, ast.Tuple) else [literal]
        for item, value in zip(targets, literals):
            if isinstance(item, ast.Name) and item.id in constants:
                actual = getattr(subjects, item.id)
                require(type(actual) is type(value) and actual == value, "REGISTRY_RECEIPT_CONSTANT")
                values[item.id] = value
    require(found == names and set(values) == constants, "REGISTRY_RECEIPT_DEFINITIONS")
    require(subjects._receipt_need is execution.require and subjects._receipt_digest is execution.digest
            and subjects._receipt_instant is execution.instant and subjects.leaf is leaf
            and applicable is subjects.refused_receipt_applicable
            and receipt_precedes is subjects.refused_receipt_precedes, "REGISTRY_RECEIPT_OWNERS")


def _grant_receipt_reader(module, path, raw, execution):
    """Bind the eight seal functions and their one imported default value."""
    spec = getattr(module, "__spec__", None)
    require(Path(module.__file__).resolve() == path.resolve() and spec is not None
            and spec.origin and Path(spec.origin).resolve() == path.resolve(), "GRANT_RECEIPT_ORIGIN")
    contract_path = path.with_name("native_module_contract.py")
    contract_raw, contract_ref = leaf.file_bytes(path.parent, contract_path, retain=True, limit=leaf.MAX_SOURCE_BYTES)
    contract_spec = getattr(native, "__spec__", None)
    require(contract_ref["sha256"] == runtime_sources.pin(contract_path.name)
            and Path(native.__file__).resolve() == contract_path.resolve()
            and contract_spec is not None and contract_spec.origin
            and Path(contract_spec.origin).resolve() == contract_path.resolve(), "GRANT_DEFAULT_OWNER")
    defaults = [ast.literal_eval(node.value) for node in ast.parse(contract_raw).body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "MODULE"]
    require(len(defaults) == 1 and type(defaults[0]) is str and native.MODULE == defaults[0]
            and module.MODULE is native.MODULE and module.KIND is native.KIND
            and module._module is native._module and module.selected is native.selected
            and module.need is native.need, "GRANT_DEFAULT_AND_CONTRACT_BINDINGS")
    require(module.guard is subjects and module.leaf is leaf and module.fresh is fresh
            and module.requests is sys.modules["build_records"]
            and module.request_protocol is sys.modules["build_request_protocol"]
            and module.strict_io is sys.modules["strict_evidence_io"]
            and module.task_evidence is sys.modules["native_task_evidence"]
            and module.require is execution.require and module.instant is execution.instant
            and module.check_execution is execution.check_execution and module.SUFFIXES is execution.SUFFIXES,
            "GRANT_RECEIPT_DEPENDENCY_OWNERS")
    names = {"_recovered_task_ledger", "_creates_native_task", "_other_task_creator",
             "_native_task_admission", "_atomic_claim_evidence", "grant_owner", "_grant_owner",
             "seal_original_execution"}
    body = ast.parse(raw, filename=str(path)).body
    compiled = compile(raw, str(path), "exec", dont_inherit=True)
    codes = {value.co_name: value for value in compiled.co_consts if isinstance(value, CodeType)}
    found = set()
    for node in body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            function = runtime_sources._reader_function(getattr(module, node.name), node, codes[node.name],
                                                        vars(module), None)
            runtime_sources._reader_defaults(function, node, {"MODULE": defaults[0]})
            found.add(node.name)
    require(found == names, "GRANT_RECEIPT_DEFINITIONS")


def implementation(root):
    """Bind current checker bytes separately from the original authorization."""
    root = Path(root).resolve()
    execution = _static_late_native_execution_r12
    directory = root / "tools/coordinator"
    owners = [sys.modules[__name__], previous, execution]
    files = [Path(module.__file__) for module in owners]
    require(all(path.resolve().parent == directory for path in files), "REAL_RECEIPT_IMPLEMENTATION")
    files.extend(directory/name for name in (
        "native_grant_evidence.py", "native_subject_registry.py",
        "legacy_native_evidence.py", "native_recovery_commands.py"))
    owners.extend((sys.modules["native_grant_evidence"], subjects, legacy_evidence,
                   sys.modules.get("native_recovery_commands")))
    require(seal is owners[3].seal_original_execution, "CURRENT_ORIGINAL_SEAL")
    identities = []
    for path, module in zip(files, owners):
        raw, ref = leaf.file_bytes(root, path, retain=True, limit=leaf.MAX_SOURCE_BYTES)
        expected = (_CURRENT_LEGACY_READER_SHA if path.name == "legacy_native_evidence.py"
                    else runtime_sources.pin(path.name))
        require(ref["sha256"] == expected, "ORIGINAL_CHECKERS")
        # A controller which is not loaded has no executing code to qualify.
        # Do not import native_recovery_commands back into its evidence reader.
        if module is subjects:
            _registry_receipt_reader(path, raw, execution)
        elif module is owners[3]:
            _grant_receipt_reader(module, path, raw, execution)
        elif module is not None:
            runtime_sources.require_reader_implementation(module, path, raw, expected)
        identities.append(ref["sha256"])
    return digest(identities)



def failed_origin(row, failure, grant, witness):
    require(digest(dict(row)) == ROW_HASH and digest(dict(failure)) == FAIL_HASH and
            digest(dict(grant)) == GRANT_HASH, "EXACT_ORIGINAL_ROWS")
    require(row["build_id"] == BID and row["validated_target"] == TARGET and row["state"] == "FAILED"
            and type(row["exit_code"]) is int and row["exit_code"] == 2 and row["tokens"] == 0
            and failure["event_id"] == FAIL and failure["event_type"] == "BUILD_FAIL"
            and not failure["agent"] and failure["ts"] == row["finished_at"] and
            grant["event_id"] == GRANT and grant["event_type"] == "BUILD_GRANTED", "TERMINAL_FAILURE")
    for event in (failure, grant):
        require(all(event[k] == row[k] for k in ("build_id","task_id","run_id")), "HISTORICAL_IDENTITY")
    p = json.loads(failure["payload"])
    require(p["kind"] == "BUILD_RESULT" and p["failure_class"] == "BROKER_TOOL" and p["exit_code"] == 2
            and type(p["actual_process_exit_code"]) is int and p["actual_process_exit_code"] == 0
            and p["actual_process_kind"] == "ORIGINAL_NATIVE_LEAN_HEAD" and p["process_started"] is True
            and p["execution_observed"] is True and p["resource_lock_receipt_present"] is True
            and p["resource_lock_released"] is True and p["strict_inputs_current"] is True
            and p["resource_quiescence_qualified"] is True and p["stale_input"] is False
            and p["canonical_runner_returncode"] == 0 and not p["fingerprint_error"]
            and p["content_key"] == p["recomputed_content_key"] == p["admission_content_key"] == row["content_key"]
            and p["content_fingerprint"] == p["recomputed_content_fingerprint"] == row["content_fingerprint"]
            and "scoped_native_publication" not in p, "ORIGINAL_BROKER_AND_NATIVE_RESULTS")
    require(witness["stderr_tail"] == "DIRECT_LEAF_PUBLICATION:DIRECT_LEAF:GRANT_LEASE_WINDOW\r\n"
            and "REAPED_N=1\r\n" in witness["stdout_tail"] and "ADMITTED_N=0\r\n" in witness["stdout_tail"]
            and witness["returncode"] == 0,"SEPARATE_REAP_WITNESS")
    return p


def check_recorded_sidecars(refs,terminal,payload):
    require(set(refs)==set(SUFFIXES) and len(refs)==16 and digest(refs)==SIDECARS_HASH,
            "ALL_SIXTEEN_ORIGINAL_SIDECARS")
    require(terminal["controller"]==payload["ordinary_lean_controller"]==refs[".ordinary.controller.json"]
            and terminal["metadata_path"]==refs[".metadata.json"]["path"],
            "ORIGINAL_CONTROLLER_AND_METADATA")


def original(root, db, row):
    terminals = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type IN ('BUILD_FAIL','BUILD_PASS')",(BID,)))
    grants = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'",(BID,)))
    require(len(terminals)==len(grants)==1, "UNIQUE_ORIGINAL_EVENTS")
    witness = leaf.strict_json(leaf.bound(root,WITNESS,retain=True))
    p = failed_origin(row,terminals[0],grants[0],witness)
    interval = legacy_evidence.read_original_interval(root, row, 0)
    observed = p["ordinary_module_artifact_observation"]
    require(type(observed) is dict and observed["binding"] == interval["metadata"]["module_artifacts"]
            and observed["before"] == interval["subject"]["module_before"], "ORIGINAL_RECORDED_OUTPUT")
    t = legacy_evidence.original_observation(interval, module_observation=observed)
    ex = seal(root, db, row, t)
    directory=root/".coord/build_exit"
    refs={suffix:leaf.file_bytes(root,directory/(BID+suffix),limit=32 << 20)[1] for suffix in SUFFIXES}
    check_recorded_sidecars(refs,t,p)
    require(p["ordinary_lean_original_wait"]==t["original_wait"] and p["resource_observation"]==t["resource_observation"]
            and p["ordinary_module_artifact_observation"]==t["module_artifact_observation"] and
            t["child_pid"]==p["child_pid"] and ex["stage"]["sha256"]==ex["destination"]["sha256"]==STAGE_SHA and
            ex["stage"]["bytes"]==ex["destination"]["bytes"]==536808 and ex["grant_event"]==GRANT, "SAME_FINISHED_NATIVE_ARTIFACT")
    receipt=native_records._original_build_lock_receipt(db,row)
    require(receipt is not None and receipt["evidence_kind"]=="ACQUIRED_HANDLE" and
            receipt["holder"]=="BUILD:"+BID+":B2","RELEASED_ORIGINAL_LOCK_RECEIPT")
    return ex,t,receipt,interval


def scope(ex,receipt):
    return {"original_row":ROW_HASH,"original_grant":GRANT_HASH,"original_failure":FAIL_HASH,
            "complete_native_sidecars_sha256":SIDECARS_HASH,
            "failure_event":FAIL,"separate_reap":WITNESS,"completion":digest(ex),
            "old_released_lock":digest(receipt),"destination":ex["destination"]}


def event_body(db,kind):
    return subjects.unique_native_event(db,BID,kind)


def authorize(root,conn,row,event_id,execution,receipt,through,live,*,before_event=None):
    event,data=subjects.checked_native_event(conn,event_id,AUTH,BID)
    current_implementation = implementation(root)
    expected_implementation = current_implementation
    if not live and event["event_id"] == _ORIGINAL_AUTH_EVENT:
        require(fresh.canonical_hash(dict(event)) == _ORIGINAL_AUTH_ROW_SHA,
                "ORIGINAL_AUTHORIZATION_ROW")
        expected_implementation = _ORIGINAL_AUTH_IMPLEMENTATION
    fields={"kind","scope","attempt","generation","implementation_sha256"}
    require(set(data) in (fields,fields|{"supersedes"})
            and data["scope"]==scope(execution,receipt) and data["implementation_sha256"]==expected_implementation,
            "ARTIFACT_AUTHORIZATION")
    if "supersedes" in data:
        prep=event_body(conn,PREP)
        require(prep is not None and prep[0]["event_id"]<event_id and
                data["supersedes"]=={"preparation":prep[0]["event_id"],"authorization":prep[1]["authorization"]},
                "EXACT_PREDECESSOR_PREPARATION")
    task,run=event["task_id"],event["run_id"]
    require(task and run and run!=row["run_id"] and event_id>FAIL and
            instant(row["finished_at"])<=instant(event["ts"])<=instant(through),"NEW_AFTER_FAILURE")
    leases = list(conn.execute("SELECT * FROM worker_leases WHERE task_id=? AND run_id=?", (task, run)))
    require(len(leases) == 1, "NEW_SINGLE_LEASE")
    lease = leases[0]
    issued,at,end=(instant(lease["issued_at"]),instant(through),instant(lease["expires_at"]))
    invalidated=instant(lease["invalidated_at"]) if lease["invalidated_at"] else None
    named_later_close=False
    if not live and before_event and invalidated is not None and at==invalidated:
        named_later_close=any(instant(e["ts"])==at for e in conn.execute(
                "SELECT ts FROM events WHERE event_id>? AND task_id=? AND run_id=? "
                "AND event_type IN ('TASK_DONE','TASK_BLOCKED','RELEASE')",(before_event,task,run)))
    require(lease["attempt_id"] == data["attempt"] and type(data["generation"]) is int
            and lease["fencing_generation"] == data["generation"] and
            issued<=instant(event["ts"])<=at<end and
            (invalidated is None or at<invalidated or named_later_close), "NEW_AUTHORITY_WINDOW")
    card = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task,)).fetchone()
    claims = list(conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'", (task, run)))
    starts = [e for e in conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (task,run))
              if leaf.strict_json(e["payload"].encode()) == {"state":"RUNNING"}]
    paths={execution["destination"]["path"]}
    require(card is not None and len(claims) == len(starts) == 1
            and claims[0]["agent"] == lease["worker_id"] and not starts[0]["agent"]
            and claims[0]["event_id"] < starts[0]["event_id"] < event_id
            and paths.issubset(leaf.strict_json(card["write_set"].encode())),
            "NEW_CARD_OUTPUT_SCOPE")
    slots=[]
    for s in conn.execute("SELECT * FROM spawn_outbox WHERE task_id=? AND role='root_child' AND state='ACKED'", (task,)):
        if s["attempt_id"] and s["attempt_id"]!=data["attempt"]:
            continue
        if instant(s["created_at"])<instant(starts[0]["ts"]):
            continue
        if not s["acked_at"] or instant(s["acked_at"])>instant(event["ts"]):
            continue
        require(s["host_actor_id"]==lease["worker_id"] and not s["ack_error"]
                and instant(s["created_at"])<=instant(s["acked_at"]), "NEW_OUTBOX_BINDING")
        hits=[e for e in conn.execute("SELECT * FROM events WHERE event_type='SLOT_CLAIM' AND task_id=? "
              "AND run_id=? AND event_id>? AND event_id<?",(task,lease["worker_id"],starts[0]["event_id"],event_id))
              if leaf.strict_json(e["payload"].encode()).get("slot_id")==s["slot_id"]]
        require(len(hits)==1 and leaf.strict_json(hits[0]["payload"].encode()).get("identity_bound") is True
                and instant(hits[0]["ts"])<=instant(s["created_at"]), "NEW_SLOT_CLAIM")
        for close in conn.execute("SELECT * FROM events WHERE event_id>? AND event_id<? AND (task_id='' OR task_id=?) "
                                  "AND event_type IN ('CLAIM','TASK_BLOCKED','TASK_DONE','SLOT_RELEASE')",
                                  (hits[0]["event_id"],before_event or 2**63-1,task)):
            if instant(close["ts"]).replace(microsecond=0)>instant(through).replace(microsecond=0):
                continue
            payload=leaf.strict_json(close["payload"].encode())
            require(not (close["task_id"]==task or payload.get("slot_id")==s["slot_id"] or
                    (payload.get("reconcile") is True and payload.get("released")!=0)),"NEW_SLOT_ENDED")
        slots.append(s)
    require(len(slots)==1,"UNIQUE_NEW_SLOT")
    if live:
        fence = conn.execute("SELECT * FROM task_fencing WHERE task_id=?", (task,)).fetchone()
        require(card["state"] == "RUNNING" and card["owner_run_id"] == run and lease["state"] == "ACTIVE"
                and not lease["invalidated_at"] and
                ((fence is None and data["generation"] == 0) or (fence is not None and
                 fence["fencing_generation"] == data["generation"] and fence["current_attempt_id"] == data["attempt"])),
                "CURRENT_MAIN_RECOVERY_CARD")
        slot=conn.execute("SELECT * FROM agent_slots WHERE slot_id=?",(slots[0]["slot_id"],)).fetchone()
        require(slot is not None and slot["task_id"]==task and slot["state"]=="HELD","CURRENT_NEW_HELD_SLOT")
    return event, data


def exact_preparation(root,db,row,ex,receipt):
    prep=event_body(db,PREP)
    require(prep is not None,"NO_COMMITTED_ABSENT_DESTINATION")
    pe,pd=prep
    ae,_=authorize(root,db,row,pd["authorization"],ex,receipt,pe["ts"],False,before_event=pe["event_id"])
    require(pe["event_id"]>ae["event_id"] and (pe["task_id"],pe["run_id"])==(ae["task_id"],ae["run_id"])
            and pd=={"kind":PREP,"authorization":ae["event_id"],"scope":scope(ex,receipt),
                     "canonical_pieces_absent":22,"stage_inode":pd["stage_inode"]},"PREPARATION_AUTHORITY")
    return pe,pd,ae


def file_identity(path):
    stat=path.stat()
    require(stat.st_ino>0,"STAGE_IDENTITY")
    return [stat.st_dev,stat.st_ino]


def write_link(stage,destination,resuming,expected_identity):
    require(file_identity(stage)==expected_identity,"ORIGINAL_PREPARED_INODE")
    if not os.path.lexists(destination):
        os.link(stage,destination)  # Creation only. The source inode remains permanently at its original path.
    else:
        require(resuming and os.path.samefile(stage,destination),"FOREIGN_DESTINATION")
    require(file_identity(destination)==expected_identity and os.path.samefile(stage,destination),"LINKED_ORIGINAL_INODE")


def event_packet(pe,pd,authorization,ex,receipt):
    return {"kind":RECEIVED,"scope":scope(ex,receipt),"prepare":pe["event_id"],
            "prepare_authorization":pd["authorization"],"authorization":authorization,
            "original_grant":GRANT,"original_failure":FAIL,"original_broker_state":"FAILED",
            "original_broker_exit_code":2,"original_canonical_runner_exit_code":0,
            "original_native_child_exit_code":0,"stage_inode":pd["stage_inode"],"stage":ex["stage"],
            "complete_map":ex["map"],"native_finished_at":ex["native_finished_at"],
            "source_owner":ex["producer"],"original_wait":ex["original_wait"]}


def prior_ended(db,prior_event,now):
    leases=list(db.execute("SELECT state,expires_at,invalidated_at FROM worker_leases WHERE run_id=? AND task_id=?",
                           (prior_event["run_id"],prior_event["task_id"])))
    return len(leases)==1 and (instant(leases[0]["expires_at"])<=instant(now) or
        bool(leases[0]["invalidated_at"] and instant(leases[0]["invalidated_at"])<instant(now)))


def may_complete(db,prepared,prior,current):
    data=json.loads(current["payload"])
    if current["event_id"]==prior["event_id"]:
        return "supersedes" not in data
    return (prepared["event_id"]<current["event_id"]
            and data.get("supersedes")=={"preparation":prepared["event_id"],"authorization":prior["event_id"]}
            and prior_ended(db,prior,current["ts"]))






def admissible_before(root,db,row,source_b1):
    receipt_precedes(db,row,source_b1)
    _,out=leaf.file_bytes(root,leaf.paths(root,BID,MODULE)[0]["output"])
    read(root,db,row,MODULE,{"build_id":BID,"output":out})


def read(root,db,row,module,expected):
    previous.canonical_database(root,root/".coord/state.sqlite",db)
    require(module==MODULE and type(expected) is dict and set(expected)=={"build_id","output"} and
            expected["build_id"]==BID,"REQUESTED_ACTUAL_ARTIFACT")
    ex,t,receipt,interval=original(root,db,row)
    final=event_body(db,RECEIVED)
    require(final is not None,"NO_COMPLETED_ARTIFACT_RECEIPT")
    fe,fd=final
    pe,pd,prior=exact_preparation(root,db,row,ex,receipt)
    ae,_=authorize(root,db,row,fd["authorization"],ex,receipt,fe["ts"],False,before_event=fe["event_id"])
    require(FAIL<pe["event_id"]<fe["event_id"] and ae["event_id"]<fe["event_id"] and
            (fe["task_id"],fe["run_id"])==(ae["task_id"],ae["run_id"]) and
            may_complete(db,pe,prior,ae)
            and fd==event_packet(pe,pd,ae["event_id"],ex,receipt),"COMPLETE_SEPARATE_RECEIPT")
    stage=native._stage(root,BID,TARGET)
    dst=native._output(root,MODULE)
    fresh._plain_path(dst)
    require(file_identity(stage)==pd["stage_inode"] and os.path.samefile(stage,dst) and
            leaf.file_bytes(root,dst)[1]==ex["destination"] and expected["output"]==ex["output_record"],
            "CONSUMED_EXACT_ORIGINAL_INODE")
    old=leaf.strict_json(leaf.bound(root,ex["before"],retain=True))
    obs=t["module_artifact_observation"]
    summary={"module":module,"build_id":BID,"kind":"SCOPED_NATIVE_REFUSED_ORIGINAL_ARTIFACT_V1",
             "output":ex["output_record"],"source":old["source"],"source_snapshot":old["source_snapshot"],
             "before":ex["before"],"original_wait":ex["original_wait"],"setup_snapshot":ex["setup"],
             "resource_observation":t["resource_observation"],"source_owner":ex["producer"],
             "event":{"event_id":fe["event_id"],"row_sha256":fresh.canonical_hash(dict(fe))},
             "original_failure_event":FAIL,"original_broker_exit_code":2,"original_native_child_exit_code":0,
             "origin_observation":obs["origin_observation"],"source_artifact_assurance":obs["source_artifact_assurance"],
             "fresh_kernel_replay":False,"mathematical_acceptance":False}
    return {"summary":summary,"artifacts":[ex["destination"]],"before":old,"controller_inputs_current":False,
            "original_interval":interval,"recorded_terminal":t}


def ensure_idle(root,db):
    require(not os.path.lexists(root/"tools/coordinator/.lean_resource.lock"),"PHYSICAL_LANE_BUSY")
    require(not db.execute("SELECT 1 FROM builds WHERE tokens<>0 OR state IN ('QUEUED','RUNNING','GRANTED') LIMIT 1").fetchone(),
            "BROKER_LANE_BUSY")
    require(not db.execute("SELECT 1 FROM builds WHERE build_id<>? AND state='DONE' AND exit_code=0 AND "
                           "((build_kind='LAKE_MODULE' AND validated_target=?) OR "
                           "(build_kind='LEAN_FRESH_ARTIFACT' AND validated_target=?)) LIMIT 1",
                           (BID,MODULE,TARGET)).fetchone(),"OTHER_PRODUCER")
