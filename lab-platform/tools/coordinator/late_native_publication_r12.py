"""Main-only adoption of an already-completed scoped native artifact. No process launch."""
from datetime import datetime, timezone
from pathlib import Path
import native_module_contract as native
import theorem_tree_leaf as leaf
import fresh_artifact as fresh
import owned_native_records as native_records
import scoped_native_runtime as runtime_sources
import hashlib
import os
import re
import sqlite3
import tempfile

from late_native_execution_r12 import digest, instant, require
from native_grant_evidence import seal_original_execution as seal, check_lock
import native_subject_registry as subjects

AUTH = "MAIN_AUTHORIZE_COMPLETED_NATIVE_ADOPTION_V1"
PREP = "MAIN_PREPARED_COMPLETED_NATIVE_ADOPTION_V1"
TRANSFER = "MAIN_TRANSFER_PREPARED_COMPLETED_NATIVE_V1"
PUB = "SCOPED_NATIVE_LATE_MAIN_PUBLICATION_V1"
REVIEW = "ORIGINAL_FINISHED_OUTPUT_OBSERVED_AND_REVALIDATED"
BID = re.compile(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}")




import late_native_execution_r12 as _static_late_native_execution_r12
import lean_resource_lock as _static_lean_resource_lock

def authorization(conn, row, event_id, execution, through, live, *, before_event=None):
    """Both the original operator and the new publication operator are retained."""
    require(type(event_id) is int and event_id>0, "AUTHORIZATION_EVENT_ID")
    event, data = subjects.checked_native_event(conn, event_id, AUTH, row["build_id"])
    require(set(data)-{"supersedes"} == {"kind", "seal_sha256", "original_row_sha256", "destination", "review",
                          "attempt", "generation", "implementation_sha256"}
            and data["seal_sha256"] == digest(execution) and data["destination"] == execution["destination"]
            and data["review"] == REVIEW and type(data["implementation_sha256"]) is str
            and re.fullmatch(r"[a-f0-9]{64}",data["implementation_sha256"]) is not None
            and (not live or data["implementation_sha256"] == implementation_hash()),
            "MAIN_EXACT_SCOPE")
    task, run = event["task_id"], event["run_id"]
    require(task and run and run != row["run_id"] and event["event_id"] > execution["grant_event"]
            and instant(execution["native_finished_at"]) <= instant(event["ts"]) <= instant(through),
            "FRESH_PUBLICATION_AUTHORITY")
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
    prefix=".coord/fresh_artifacts/"+row["build_id"]+"/"
    paths={execution["destination"]["path"],prefix+"publication.json",prefix+"retired-resource.receipt",
           "tools/coordinator/.lean_resource.lock"}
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


def implementation_hash():
    verifier_file = _static_late_native_execution_r12.__file__
    lean_resource_lock = _static_lean_resource_lock
    directory=Path(__file__).resolve().parent
    files=(Path(__file__),Path(verifier_file),Path(lean_resource_lock.__file__),directory/"main_cli.py",
           directory/"native_grant_evidence.py", directory/"native_subject_registry.py",
           directory/"native_recovery_commands.py")
    require(all(f.resolve().parent==directory for f in files),"INSTALLED_IMPLEMENTATION_ORIGIN")
    return digest([hashlib.sha256(f.read_bytes()).hexdigest() for f in files])






def checked_destination(root, row, execution, resumed):
    target=row["validated_target"]; module=native._module(target)
    paths = leaf.paths(root,"CHECK",module)[1]
    require(len(paths)==22 and paths["olean"] == root/execution["destination"]["path"], "ONE_NATIVE_DESTINATION")
    stage=native._stage(root,row["build_id"],target)
    require(leaf.file_bytes(root,stage)[1]==execution["stage"], "EXACT_STAGED_BYTES")
    for name,path in paths.items():
        fresh._plain_path(path)
        if name == "olean" and resumed and os.path.lexists(path):
            require(os.path.samefile(stage,path) and leaf.file_bytes(root,path)[1]==execution["destination"],
                    "FOREIGN_DESTINATION")
        else:
            require(not os.path.lexists(path), "UNEXPECTED_OUTPUT:"+name)
    return stage,paths["olean"]


def check_pending_lock(root,conn,row,receipt,execution,auth):
    lean_resource_lock = _static_lean_resource_lock
    live=root/"tools/coordinator/.lean_resource.lock"
    archived=lean_resource_lock._retired_path(root,row["build_id"])
    if os.path.lexists(live):
        require(not os.path.lexists(archived),"FOREIGN_RETIREMENT_RECORD")
        check_lock(root,row["build_id"],receipt)
        return
    previous=unique_preparation(conn,row["build_id"])
    require(previous is not None and previous[1]["seal_sha256"]==digest(execution) and
            previous[1]["original_lock"]==receipt,"NO_DURABLE_EXACT_PREPARE")
    lean_resource_lock.verify_retired_build_receipt(root,row["build_id"],receipt)
    require(stored_publication(root,row).is_file() and os.path.samefile(root/execution["stage"]["path"],
            root/execution["destination"]["path"]),"RETIREMENT_WITHOUT_PUBLICATION")


def stored_publication(root, row):
    return fresh.fresh_output_dir(root,row["build_id"])/"publication.json"


def make_record(execution, lock, terminal, auth, prepared, full_map):
    return {"schema":PUB,"build_id":execution["build_id"],"original_wait":execution["original_wait"],
            "resource_observation":terminal["resource_observation"],"lock":lock,"output":execution["output_record"],
            "stage":execution["stage"],"destination":execution["destination"], "authorization_event":auth,
            "prepared_event":prepared,"seal":execution,"full_map_revalidation":full_map}


def preparation_chain(conn,row,execution,lock,auth_event,auth,previous,*,allow_transfer=False):
    if previous is None:
        require("supersedes" not in auth,"NO_PRIOR_PREPARATION")
        return None
    prep,body=previous
    begin_id=body["authorization_event"]
    prior,first=authorization(conn,row,begin_id,execution,prep["ts"],False,before_event=prep["event_id"])
    require(begin_id<prep["event_id"] and prior["task_id"]==prep["task_id"] and prior["run_id"]==prep["run_id"]
            and "supersedes" not in first and body=={"kind":PREP,"seal_sha256":digest(execution),
            "original_row_sha256":first["original_row_sha256"],"authorization_event":begin_id,
            "destination":execution["destination"],"original_lock":lock,"expected_map":execution["map"]}
            and first["original_row_sha256"]==auth["original_row_sha256"],"PREPARE_BINDING")
    transfer=unique_preparation(conn,row["build_id"],TRANSFER)
    if auth_event["event_id"]==begin_id:
        require(transfer is None,"SUPERSEDED_PREPARATION")
        return None
    require(auth.get("supersedes")=={"authorization_event":begin_id,"prepared_event":prep["event_id"]}
            and prior["run_id"]!=auth_event["run_id"] and auth_event["event_id"]>prep["event_id"]
            and (prior["task_id"]!=auth_event["task_id"] or auth["generation"]>first["generation"]),
            "EXPLICIT_SUCCESSOR_REQUIRED")
    old=conn.execute("SELECT * FROM worker_leases WHERE task_id=? AND run_id=?",
                     (prior["task_id"],prior["run_id"])).fetchone()
    ended=instant(old["expires_at"])
    if old["invalidated_at"]:
        ended=min(ended,instant(old["invalidated_at"]))
    require(instant(prep["ts"])<=ended<instant(auth_event["ts"]),"PREDECESSOR_AUTHORITY_STILL_LIVE")
    data={"kind":TRANSFER,"previous_authorization_event":begin_id,"prepared_event":prep["event_id"],
          "authorization_event":auth_event["event_id"],"seal_sha256":digest(execution),
          "original_row_sha256":first["original_row_sha256"],"original_lock":lock,
          "destination":execution["destination"],"expected_map":execution["map"]}
    if transfer:
        ev,record=transfer
        require(record==data and ev["task_id"]==auth_event["task_id"] and ev["run_id"]==auth_event["run_id"]
                and ev["event_id"]>auth_event["event_id"] and instant(ev["ts"])>=instant(auth_event["ts"]),
                "COMPETING_PREPARED_SUCCESSOR")
        return ev["event_id"]
    require(allow_transfer,"COMMITTED_TRANSFER_REQUIRED")
    return data


def check_record(root,row,ex,lock,terminal,auth_id,prep):
    path=stored_publication(root,row)
    candidates={auth_id,prep[1]["authorization_event"]}
    for issuer in candidates:
        record=make_record(ex,lock,terminal,issuer,prep[0]["event_id"],ex["map"])
        if os.path.lexists(path):
            if leaf.file_bytes(root,path,retain=True,limit=65536)[0]==leaf.canonical(record):
                return record,True
        elif issuer==auth_id:
            return record,False
    raise ValueError("FOREIGN_PUBLICATION_INTENT")


def publish_intent(root,conn,authority,path,raw):
    """Write only in the current card's private directory until all bytes are durable."""
    card=conn.execute("SELECT write_set FROM tasks WHERE task_id=?",(authority["task_id"],)).fetchone()
    directories=[s for s in leaf.strict_json(card["write_set"].encode())
                 if isinstance(s,str) and re.fullmatch(r"work/session/[A-Za-z0-9_-]+/[a-z0-9-]+/",s)]
    require(len(directories)==1,"ONE_AUTHORIZED_PRIVATE_STAGING_DIRECTORY")
    directory=root/directories[0]
    fresh._plain_path(directory)
    require(directory.is_dir() and directory.stat().st_dev==path.parent.stat().st_dev,"SAME_VOLUME_PRIVATE_DIRECTORY")
    fd,name=tempfile.mkstemp(prefix="publication-",suffix=".pending",dir=directory)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(raw);out.flush();os.fsync(out.fileno())
        os.link(name,path)
    finally:
        Path(name).unlink(missing_ok=True)


def check_original_row(conn, row):
    require(row["state"] == "RUNNING" and row["tokens"] == 1 and row["exit_code"] is None,
            "UNSETTLED_ORIGINAL_ROW")
    active=list(conn.execute("SELECT build_id FROM builds WHERE tokens>0 OR state IN ('GRANTED','RUNNING')"))
    require(len(active)==1 and active[0]["build_id"]==row["build_id"],"ONE_ORIGINAL_TOKEN")
    require(not conn.execute("SELECT 1 FROM events WHERE build_id=? AND event_type IN ('BUILD_PASS','BUILD_FAIL')",
                             (row["build_id"],)).fetchone(),"NO_PREVIOUS_TERMINAL")
    require(not conn.execute("SELECT 1 FROM builds WHERE state='DONE' AND exit_code=0 AND "
                             "((build_kind='LAKE_MODULE' AND validated_target=?) OR (build_kind=? AND validated_target=?))",
                (row["validated_target"][:-5].replace("/","."),row["build_kind"],row["validated_target"])).fetchone(),
            "NO_OTHER_PAID_PRODUCER")


def canonical_database(root, path, conn=None):
    expected=root/".coord/state.sqlite"
    require(Path(path).absolute()==expected,"CANONICAL_DATABASE_PATH")
    for part in (expected,*expected.parents):
        info=part.lstat()
        require(not part.is_symlink() and not getattr(info,"st_file_attributes",0)&0x400,"CANONICAL_DATABASE_REPARSE")
    require(expected.is_file() and expected.stat().st_ino>0,"CANONICAL_DATABASE_IDENTITY")
    if conn is not None:
        main=[r[2] for r in conn.execute("PRAGMA database_list") if r[1]=="main"]
        require(len(main)==1 and Path(main[0]).absolute()==expected and os.path.samefile(main[0],expected),
                "OPENED_MAIN_DATABASE_IDENTITY")
    st=expected.stat()
    return st.st_dev,st.st_ino




def json_dump(x):
    import json
    return json.dumps(x,ensure_ascii=False,sort_keys=True)


def build_result(row,t,pub,authorization_event):
    return dict(kind="BUILD_RESULT",exit_code=0,actual_process_exit_code=0,
                actual_process_kind="ORIGINAL_NATIVE_LEAN_HEAD",process_started=True,execution_observed=True,
                child_pid=t["child_pid"],child_termination_reason=t["reason"],stale_input=False,
                original_source_worker_did_not_publish=True,strict_inputs_current=True,resource_lock_receipt_present=True,
                resource_lock_released=True,resource_quiescence_qualified=True,resource_observation=t["resource_observation"],
                ordinary_lean_original_wait=t["original_wait"],ordinary_lean_controller=t.get("controller"),
                ordinary_module_artifact_observation=t["module_artifact_observation"],scoped_native_publication=pub,
                late_native_authorization_event=authorization_event,content_key=row["content_key"],
                admission_content_key=row["content_key"],recomputed_content_key=row["content_key"],
                content_fingerprint=row["content_fingerprint"],recomputed_content_fingerprint=row["content_fingerprint"],
                fingerprint_error="",failure_class=None,tree_health="TREE_UNCHANGED",
                supervisor_exit_observed=t.get("controller_wait_observed",False),
                supervisor_exit_code=0 if t.get("controller_wait_observed") is True else None,
                effective_input_qualification="PARTIAL_NOT_BASELINE_ACCEPTANCE",**{"class":"B2"})


def verify_reader(root,conn,row,pass_event,publication,terminal):
    canonical_database(root,root/".coord/state.sqlite",conn)
    require(pass_event["event_type"]=="BUILD_PASS" and not pass_event["agent"] and
            pass_event["build_id"]==row["build_id"] and pass_event["task_id"]==row["task_id"] and
            pass_event["run_id"]==row["run_id"] and row["state"]=="DONE" and
            type(row["exit_code"]) is int and row["exit_code"]==row["tokens"]==0, "EXACT_PAID_ROW")
    record=leaf.strict_json(pass_event["payload"].encode())
    require(record.get("kind")=="BUILD_RESULT" and record.get("actual_process_kind")=="ORIGINAL_NATIVE_LEAN_HEAD"
            and record.get("resource_lock_released") is True and record.get("strict_inputs_current") is True
            and record.get("stale_input") is False and record.get("ordinary_lean_original_wait")==terminal["original_wait"]
            and record.get("ordinary_module_artifact_observation")==terminal["module_artifact_observation"]
            and record.get("content_key")==row["content_key"] and record.get("content_fingerprint")==row["content_fingerprint"]
            and record.get("resource_observation")==terminal["resource_observation"] and record.get("resource_quiescence_qualified") is True
            and type(record.get("actual_process_exit_code")) is int and type(record.get("exit_code")) is int
            and record.get("actual_process_exit_code")==record.get("exit_code")==0 and
            record.get("late_native_started_authorization_event")==publication.get("authorization_event"), "EXACT_ADOPTED_RESULT")
    ex=seal(root,conn,row,terminal)
    ae,auth=authorization(conn,row,record["late_native_authorization_event"],ex,row["finished_at"],False,before_event=pass_event["event_id"])
    previous=unique_preparation(conn,row["build_id"])
    require(previous is not None and publication["prepared_event"]==previous[0]["event_id"],"PREPARED_EVENT")
    prep,data=previous
    original_row=dict(row);original_row.update(state="RUNNING",tokens=1,exit_code=None,finished_at="")
    require(digest(original_row)==auth["original_row_sha256"] and ae["event_id"]<pass_event["event_id"] and
            prep["event_id"]<pass_event["event_id"] and instant(prep["ts"])<=instant(row["finished_at"])<=instant(pass_event["ts"]),
            "SETTLEMENT_ORDER_AND_ORIGINAL_ROW")
    lock=native_records._original_build_lock_receipt(conn,row)
    transfer=preparation_chain(conn,row,ex,lock,ae,auth,previous)
    require(transfer==record["late_native_transfer_event"] and (transfer is None or transfer<pass_event["event_id"])
            and publication["authorization_event"] in (data["authorization_event"],ae["event_id"]),
            "FINAL_TRANSFER_CHAIN")
    # The immutable authorization and terminal event retain the implementation hash issued then.
    # A later unrelated Main CLI edit is not a reason to rewrite an historical result.
    require(record.get("late_native_implementation_sha256")==auth["implementation_sha256"],"ISSUED_IMPLEMENTATION")
    require(publication==make_record(ex,lock,terminal,publication["authorization_event"],prep["event_id"],ex["map"]),"EXACT_PUBLICATION")
    lean_resource_lock = _static_lean_resource_lock
    lean_resource_lock.verify_retired_build_receipt(root,row["build_id"],lock)
    target=root/ex["destination"]["path"];stage=root/ex["stage"]["path"]
    require(os.path.samefile(stage,target) and leaf.file_bytes(root,target)[1]==ex["destination"],"ORIGINAL_OUTPUT_INODE")
    return ex["producer"]


def unique_preparation(conn, bid, kind=PREP):
    return subjects.unique_native_event(conn, bid, kind)
