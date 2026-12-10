import build_resource_native as resource_native
import build_records
import owned_native_records as native_records
"""Failure-only accounting for one scoped native supervisor that returned before producing a head record."""
import json
import ntpath
import os
from pathlib import Path
import re
import sqlite3
import subprocess

import build_runner as api
import lean_resource_lock as locks
import ordinary_controller_loss_recovery as census
import scoped_leaf_producer_r12 as native
from core import now_iso, require_main_actor
from late_native_publication_r12 import canonical_database
from store import begin_immediate, connect, emit_event, rollback

BID = "B-20261120T194535Z-348b8b80"
REPAIR = "TASK-FRONTIER-20261119-R12-P02-NATIVE-PRELAUNCH-HANDOFF-RECOVERY"
SPEC = "work/session/R12-20261119/main/original_native_prelaunch_recovery01/actual_prelaunch_failure_and_repair_scope01.json"
SPEC_SHA = "296c5826caef67b4581bbfa8ab96cd291821a80ca7d59f9ca73f32e9f3d3c799"
ROW_SHA = "fe1a418d08c81a9f908df49dc96b4a44437dbfded58f8038ebfcb105e2b88173"
GRANT_SHA = "93bada2f9a65cc5323f06556f3de904a15cbd0496d8d4b63a5d799c53aab4b5a"
PREP = "MAIN_PREPARED_NATIVE_PRELAUNCH_FAILURE_V1"
REAUTH = "MAIN_REAUTHORIZED_NATIVE_PRELAUNCH_RETIREMENT_V1"
DONE = "MAIN_RETIRED_NATIVE_PRELAUNCH_FAILURE_V1"
WATCHER = "work/session/R12-20261119/main/native_build_window_completion01/window_until_native_finish.py"
MARK = "work/session/R12-20261119/main/windows-original-three-schreier-automorphism-first-native01.started.json"
LABEL = "original-three-schreier-automorphism-first-native01"
DIGEST = api._ordinary_lean_digest
require = census.require

def bound(root, reference):
    raw, actual = api._ordinary_lean_read(root, root / reference["path"])
    require(actual == reference, "MODIFIED:" + reference["path"])
    return raw

def pinned(root, path, sha):
    raw, ref = api._ordinary_lean_read(root, root / path)
    require(ref["sha256"] == sha, "WRONG_BYTES:" + path)
    return raw, ref

def observer_files(root):
    script = pinned(root, WATCHER, "8e9f406455c4e96515dd841720672da333487fa4e27334d986c294dcfdfe8139")[1]
    marker, ref = pinned(root, MARK, "69be33aa5b62939050e1bf213b05573b09c55990eae593371dc062d8c9b605ff")
    require(json.loads(marker) == {"observer_pid":14692, "mode":"drain", "label":LABEL,
            "started_unix_ns":1795203936149329000}, "ORIGINAL_WATCHER_MARK")
    return [script, ref]

def check_original_row(row, preparation=None):
    value = dict(row)
    if preparation:
        require(value["state"] == "FAILED" and value["tokens"] == 0 and
                value["exit_code"] == 2 and value["finished_at"] == preparation["settled_at"], "TERMINAL_ROW_CAS")
        value.update(state="RUNNING", tokens=1, exit_code=None, finished_at="")
    require(DIGEST(value) == ROW_SHA, "ORIGINAL_ROW_CAS")

def sealed_files(root, conn, row):
    raw, spec_ref = pinned(root, SPEC, SPEC_SHA)
    spec = json.loads(raw)
    logdir = root / ".coord/build_exit"
    lookup = {Path(v["path"]).name[len(BID):]: v for v in spec["bindings"]}
    actual = {p.name[len(BID):] for p in logdir.glob(BID + ".*")}
    require(set(lookup) == actual and len(actual) == 8, "LATE_OR_MISSING_SIDECAR")
    data = {s:bound(root, v) for s,v in lookup.items()}
    ctx, ctl, sup, hand = (json.loads(data[s]) for s in
            (".ordinary.context.json", ".ordinary.controller.json", ".ordinary.supervisor.launch.json", ".ordinary.handoff.json"))
    require(ctl["job"] == ctx["job"] == native_records.ordinary_job_context(row) and
            ctx["cwd"] == str(root) and ctl["inputs_after"] == ctx["inputs_before"] and
            len(ctx["inputs_before"]) == 16, "SEALED_ORIGINAL_JOB")
    require(ctl["state"] == "HANDED_OFF" and ctl["pid_committed"] is True and ctl["errors"] == []
            and ctl["original_wait"] is None and ctl["actual_supervisor_exit_code"] is None
            and hand["ownership"] == "RUNNER_OWNS_NATIVE_LEAN_HEAD" and hand["pid_commit"] == "COMMITTED"
            and hand["supervisor_exit_observed"] is False, "ASYNC_HANDOFF")
    require(ctl["context"] == lookup[".ordinary.context.json"] and ctl["launch"] == hand["supervisor_launch"]
            == lookup[".ordinary.supervisor.launch.json"] and ctl["handoff"] == lookup[".ordinary.handoff.json"]
            and hand["context_sha256"] == sup["context_sha256"] == ctl["context"]["sha256"]
            and row["pid"] == ctl["supervisor_pid"] == sup["supervisor_pid"] == hand["supervisor_pid"] == 3960
            and ctl["supervisor_creation_identity"] == sup["native_identity"], "ORIGINAL_SUPERVISOR")
    api._ordinary_lean_native(sup["native_identity"], 3960, ctx["supervisor_command"][0],
                              sup["popen_before_utc"],sup["popen_after_utc"])
    require(data[".rc"] == data[".ordinary.pending-rc"] == b"2" and
            os.path.samefile(root / lookup[".rc"]["path"], root / lookup[".ordinary.pending-rc"]["path"]),
            "SUPERVISOR_RC_PUBLICATION")
    for ref in [*ctx["inputs_before"], *spec["worker_evidence"]]:
        bound(root, ref)
    target = row["validated_target"]
    require(api._ordinary_lean_read(root, root / target)[1]["sha256"] == row["source_fingerprint"]
            and not build_records._execution_guard_request_provenance(conn,root,row), "ORIGINAL_SOURCE_PROVENANCE")
    grants = list(conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'", (BID,)))
    require(len(grants)==1 and grants[0]["event_id"] == 60800 and DIGEST(dict(grants[0])) == GRANT_SHA,
            "ORIGINAL_GRANT")
    owner = native.grant_owner(root, conn, row, direct_output=True, module=native._module(target))
    receipt = native_records._original_build_lock_receipt(conn,row)
    require(receipt and receipt.get("evidence_kind")=="ACQUIRED_HANDLE" and receipt["holder"]=="BUILD:"+BID+":B2",
            "ORIGINAL_ACQUIRED_LOCK")
    require(not conn.execute("SELECT 1 FROM events WHERE build_id=? AND event_type IN ('BUILD_PASS','BUILD_FAIL')",
                             (BID,)).fetchone(), "PRIOR_BUILD_RESULT")
    outputs = native.outputs_absent(root, target)
    staged, _ = native.leaf.paths(root,BID,native._module(target))
    for path in [native._stage(root,BID,target), *staged.values()]:
        require(not os.path.lexists(path),"UNEXPECTED_STAGED_INPUT_OR_OUTPUT:"+str(path.name))
    implementation = [api._ordinary_lean_read(root,root/"tools/coordinator"/name)[1]
                      for name in ("prelaunch_native_recovery_r12.py","main_cli.py")]
    return {"scope":spec_ref,"row_sha256":ROW_SHA,"original_grant":60800,"grant_sha256":GRANT_SHA,
            "source_owner":owner,"lock":receipt,"original_sidecars":spec["bindings"],"original_inputs":ctx["inputs_before"],
            "current_absent_outputs":outputs,"supervisor_identity":sup["native_identity"],"watcher":observer_files(root),
            "supervisor_reported_rc":2,"original_lean_head_wait":None,"original_lean_exit":None,
            "proof_qualified":False,"negative_cache_changed":False,"implementation":implementation}

# Include creation, parent, executable and command in the SAME inventory. Retain every PID for ancestry.
CIM = """
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$a=@(Get-CimInstance Win32_Process | ForEach-Object {
 $t=$null
 if($_.CreationDate){$t=$_.CreationDate.ToUniversalTime().ToFileTimeUtc().ToString()}
 [PSCustomObject]@{p=$_.ProcessId;q=$_.ParentProcessId;t=$t;n=$_.Name;e=$_.ExecutablePath;c=$_.CommandLine}
})
[PSCustomObject]@{probe=$PID;processes=$a} | ConvertTo-Json -Depth 4 -Compress
"""

def validate_inventory(root, inventory):
    rows = inventory["processes"]
    ancestry = census.prove_ancestry(rows,134396775476578050,{3960,13716})
    table = {r["p"]:r for r in rows}
    require(os.getpid() in table and table[inventory["probe"]]["n"].lower() == "powershell.exe"
            and table[inventory["probe"]]["q"] == os.getpid(), "CENSUS_ORIGIN")
    watchers, servers = [], []
    builds_names = {"lake","leanc","clang","gcc","cc","cc1","ld","lld","cl","link"}
    launchers = {"python","pythonw","cmd","powershell","pwsh","bash","sh"}
    for r in rows:
        name = r["n"].casefold().removesuffix(".exe")
        cmd, exe = r["c"], r["e"]
        require(name and (cmd is None or isinstance(cmd,str)) and (exe is None or isinstance(exe,str)),
                "UNKNOWN_PROCESS")
        image = ntpath.basename(exe or "").casefold().removesuffix(".exe")
        require(name not in builds_names and image not in builds_names, "ACTIVE_COMPILER")
        if name in launchers or re.fullmatch(r"python[w0-9.]*",name):
            require(cmd and cmd.strip(), "UNINSPECTABLE_LAUNCHER")
        if name == "lean" or image == "lean":
            m = re.fullmatch(r'\s*(?:"([^"\r\n]+)"|([^\s"\r\n]+))\s+--server\s*', cmd or "")
            require(name == image == "lean" and m and ntpath.isabs(exe) and
                    ntpath.normcase(ntpath.normpath(m.group(1) or m.group(2))) == ntpath.normcase(ntpath.normpath(exe)),
                    "ACTIVE_OR_UNVERIFIED_LEAN")
            servers.append(r["p"])
        markers = [s for s in (BID.lower(),"finitepgroups/frontierr4/pgrouporiginalschreierautomorphism.lean",
                               "build_runner.py") if s in (cmd or "").lower().replace(chr(92),"/")]
        if r["p"] == 14692:
            # The pinned watcher executable spawns its drain once, then only observes disk.
            # The original drain and supervisor are absent; no current child of this identity remains.
            binary=r"C:\ProgramData\miniconda3\python.exe"
            expected=" ".join([binary,"-B","-X","utf8",str(root/WATCHER),LABEL,"drain","--build-id",BID,"--duration","4"])
            require(name=="python" and exe==binary and cmd==expected and r["q"]==15204 and
                    r["t"]=="134396775360779450" and markers==[BID.lower()], "WATCHER_IDENTITY")
            children=[child for child in rows if child["q"]==14692]
            for child in children:
                system=r"C:\Windows\system32\conhost.exe"
                require(child=={"p":16448,"q":14692,"t":"134396775360846370","n":"conhost.exe","e":system,
                        "c":chr(92)+"??"+chr(92)+system+" 0x4"} and not any(x["q"]==16448 for x in rows),
                        "WATCHER_HAS_UNEXPLAINED_DESCENDANT")
            watchers.append({"pid":14692,"creation_filetime_cim":r["t"],"command_sha256":DIGEST(cmd)})
        else:
            require(not markers,"ACTIVE_TARGET_OR_RUNNER_REFERENCE")
    return dict(ancestry,probe_pid=inventory["probe"],watcher=watchers,servers=servers)

def observe(root):
    ps = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    result = []
    for _ in range(2):
        p = subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",CIM],
                capture_output=True,text=True,encoding="utf-8-sig",timeout=30,check=True,**resource_native.hidden_process_options())
        require(not p.stderr.strip(),"INCOMPLETE_CIM")
        result.append(dict(validate_inventory(root,json.loads(p.stdout)),observed_at=api._ordinary_lean_now()))
    return result

def current_owner(db):
    rows=list(db.execute("""SELECT w.lease_id,w.run_id,w.worker_id,w.attempt_id,w.fencing_generation,
        w.issued_at,w.last_heartbeat,w.expires_at,o.outbox_id,o.acked_at,o.slot_id
        FROM tasks t JOIN worker_leases w ON w.task_id=t.task_id AND w.run_id=t.owner_run_id
        LEFT JOIN task_fencing f ON f.task_id=t.task_id
        JOIN spawn_outbox o ON o.task_id=t.task_id AND (o.attempt_id=w.attempt_id OR COALESCE(o.attempt_id,'')='') AND o.host_actor_id=w.worker_id
        JOIN agent_slots s ON s.slot_id=o.slot_id AND s.task_id=t.task_id AND s.holder=w.worker_id
        WHERE t.task_id=? AND t.state='RUNNING' AND w.worker_id='/root/recovery' AND w.state='ACTIVE'
          AND COALESCE(w.invalidated_at,'')='' AND w.issued_at<=w.last_heartbeat AND w.last_heartbeat<=?
          AND ((f.fencing_generation=w.fencing_generation AND f.current_attempt_id=w.attempt_id)
               OR (f.task_id IS NULL AND w.fencing_generation=0 AND
                   (SELECT count(*) FROM worker_leases q WHERE q.task_id=t.task_id)=1))
          AND w.expires_at>? AND o.role='root_child' AND o.state='ACKED' AND COALESCE(o.ack_error,'')=''
          AND o.acked_at>=w.issued_at AND o.acked_at<=? AND s.state='HELD'""",
          (REPAIR,now_iso(),now_iso(),now_iso())))
    require(len(rows)==1,"CURRENT_REPAIR_LEASE_FENCE_SLOT")
    owner=dict(rows[0])
    claims=list(db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                           (REPAIR,owner["run_id"])))
    starts=[r for r in db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'",
                                 (REPAIR,owner["run_id"])) if json.loads(r["payload"])=={"state":"RUNNING"}]
    require(len(claims)==len(starts)==1 and claims[0]["agent"]==owner["worker_id"]
            and claims[0]["event_id"]<starts[0]["event_id"] and claims[0]["ts"]<=owner["issued_at"]<=starts[0]["ts"]
            <=owner["acked_at"] and owner["attempt_id"]=="ATTEMPT-"+owner["run_id"],"CURRENT_REPAIR_CLAIM_START")
    slot_claims=[e for e in db.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='SLOT_CLAIM' AND event_id>?",
                  (REPAIR,owner["worker_id"],starts[0]["event_id"])) if json.loads(e["payload"]).get("slot_id")==owner["slot_id"]]
    require(len(slot_claims)==1 and json.loads(slot_claims[0]["payload"]).get("identity_bound") is True
            and slot_claims[0]["ts"]<=owner["acked_at"],"ORIGINAL_REPAIR_SLOT_CLAIM")
    for event in db.execute("SELECT * FROM events WHERE event_id>? AND event_type IN ('SLOT_RELEASE','CLAIM','TASK_BLOCKED','TASK_DONE') "
                            "AND (task_id='' OR task_id=?)",(slot_claims[0]["event_id"],REPAIR)):
        data=json.loads(event["payload"])
        require(event["task_id"]!=REPAIR and data.get("slot_id")!=owner["slot_id"] and
                not (data.get("reconcile") is True and data.get("released")!=0),"REPAIR_SLOT_RELEASED")
    owner.update(claim=claims[0]["event_id"],start=starts[0]["event_id"],slot_claim=slot_claims[0]["event_id"])
    return {k:v for k,v in owner.items() if k not in ("last_heartbeat","expires_at")}

def record(db,root,kind,owner,body):
    return emit_event(db,"PROGRESS",task_id=REPAIR,run_id=owner["run_id"],build_id=BID,agent="main",
                      payload=dict(body,kind=kind,repair_owner=owner),root=root)

def history(db):
    chain=[]
    for e in db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",(BID,)):
        b=json.loads(e["payload"])
        if b.get("kind") not in (PREP,REAUTH,DONE):
            continue
        require(e["event_type"]=="PROGRESS" and e["agent"]=="main" and e["task_id"]==REPAIR
                and e["run_id"]==b["repair_owner"]["run_id"],"MAIN_EVENT_PROVENANCE")
        if not chain:
            require(b["kind"]==PREP and b["facts"]["row_sha256"]==ROW_SHA and b["facts"]["grant_sha256"]==GRANT_SHA
                    and b["seal_sha256"]==DIGEST(b["facts"]) and b["facts"]["scope"]["sha256"]==SPEC_SHA and
                    b["facts"]["supervisor_reported_rc"]==2 and b["facts"]["original_lean_exit"] is None
                    and len(b["observations"])==2,"INVALID_PREPARATION")
        else:
            p, first=chain[0]; prev,last=chain[-1]
            require(last["kind"]!=DONE and b["kind"] in (REAUTH,DONE) and b["preparation"]==p
                    and b["authorization"]==prev and b["seal_sha256"]==first["seal_sha256"],"BROKEN_PREPARATION_CHAIN")
            if b["kind"]==REAUTH:
                require(b["repair_owner"]["fencing_generation"]>last["repair_owner"]["fencing_generation"],"FENCE_REGRESSION")
            else:
                require(b["repair_owner"]==last["repair_owner"] and b["resource_lock_retired"] is True,
                        "FINAL_AUTHORITY")
        chain.append((e["event_id"],b))
    return chain

def idle(db, original_running):
    rows=[(r["build_id"],r["state"],r["tokens"]) for r in db.execute(
        "SELECT build_id,state,tokens FROM builds WHERE state IN ('QUEUED','RUNNING') OR tokens>0")]
    require(rows==([(BID,"RUNNING",1)] if original_running else []),"OTHER_BUILD_OR_TOKEN")

def authorize_successor(db,old,new):
    require(new["fencing_generation"]>old["fencing_generation"] and new["issued_at"]>=old["issued_at"],
            "UNRELATED_REPAIR_OWNER")
    before=db.execute("SELECT state,invalidated_at,expires_at FROM worker_leases WHERE lease_id=? AND run_id=? AND task_id=?",
                      (old["lease_id"],old["run_id"],REPAIR)).fetchone()
    require(before and (before["expires_at"]<=new["issued_at"] or (before["state"]=="INVALIDATED" and
            before["invalidated_at"] and before["invalidated_at"]<new["issued_at"])),"FORMER_AUTHORITY_STILL_LIVE")

def retired_if_present(root,receipt):
    path=locks._retired_path(root,BID)
    if not os.path.lexists(path):
        return False
    locks.verify_retired_build_receipt(root,BID,receipt)
    return True

def prelaunch_transition(root,db,phase,seal,authorization):
    chain=history(db)
    row=db.execute("SELECT * FROM builds WHERE build_id=?",(BID,)).fetchone()
    require(row is not None,"INCIDENT_ROW_MISSING")
    first=chain[0][1] if chain else None
    check_original_row(row,first)
    if chain and chain[-1][1]["kind"]==DONE:
        require((seal is None or seal==first["seal_sha256"]) and
                (authorization is None or authorization==chain[-1][1]["authorization"])
                and retired_if_present(root,first["facts"]["lock"]),"FINAL_RECEIPT_MISMATCH")
        return {"phase":"ALREADY_SETTLED","event_id":chain[-1][0],"seal":first["seal_sha256"]}
    owner=current_owner(db)
    retired=bool(first and retired_if_present(root,first["facts"]["lock"]))
    if retired:
        # A new official slot owner may already exist after a crash following the atomic rename.
        # Never touch its inode or require the historical target still to be unpublished.
        facts=first["facts"]
    else:
        idle(db,not chain)
        facts=sealed_files(root,db,row)
        native.check_lock(root,BID,facts["lock"])
        require(not retired_if_present(root,facts["lock"]),"PREMATURE_RETIREMENT")
    checksum=DIGEST(facts)
    require(not first or checksum==first["seal_sha256"],"PREPARED_FACTS_CHANGED")
    if phase=="inspect":
        return {"phase":"INSPECT","seal":checksum,"repair_owner":owner,"authorization":chain[-1][0] if chain else None,
                "original_lean_exit":None,"supervisor_reported_rc":2,"retired":retired,
                "observations":None if retired else observe(root)}
    require(phase in ("prepare","settle") and seal==checksum,"EXPLICIT_MAIN_SEAL")
    if not chain:
        require(phase=="prepare" and authorization is None,"MISSING_PREPARATION")
        scans=observe(root)
        require(sealed_files(root,db,row)==facts and current_owner(db)==owner,"PREPARE_RECHECK")
        native.check_lock(root,BID,facts["lock"])
        at=now_iso()
        changed=db.execute("UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=2 WHERE build_id=? "
            "AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=3960",(at,BID)).rowcount
        require(changed==1,"FAILURE_CAS")
        event=record(db,root,PREP,owner,{"facts":facts,"seal_sha256":checksum,"settled_at":at,"observations":scans,
                    "accounting":"PRELAUNCH_SUPERVISOR_FAILURE","historical_descendant_completeness":False})
        # The caller must commit this event and terminal accounting before any physical lock handoff.
        return {"phase":"PREPARED","event_id":event,"seal":checksum}
    last_id,last=chain[-1]
    if owner!=last["repair_owner"]:
        require(phase=="prepare" and authorization==last_id,"NEW_OWNER_MUST_ADOPT_EXACT_PREPARATION")
        authorize_successor(db,last["repair_owner"],owner)
        event=record(db,root,REAUTH,owner,{"preparation":chain[0][0],"authorization":last_id,"seal_sha256":checksum})
        return {"phase":"REAUTHORIZED","event_id":event,"seal":checksum}
    if phase=="prepare":
        require(authorization is None or authorization==last_id,"WRONG_PREPARATION_EVENT")
        return {"phase":"ALREADY_PREPARED","event_id":last_id,"seal":checksum}
    require(authorization==last_id,"EXACT_AUTHORIZATION_EVENT")
    receipt=facts["lock"]
    if not retired:
        scans=observe(root)
        require(sealed_files(root,db,row)==facts and current_owner(db)==owner,"RETIREMENT_RECHECK")
        native.check_lock(root,BID,receipt)
        path=locks._retired_path(root,BID)
        locks._check_parents(path)
        path.parent.mkdir(parents=False,exist_ok=True)
        locks._check_parents(path)
        with locks._native_slot_transition(locks.build_lock_path(root)):
            locks.retire_build_for_main_adoption(root,BID,receipt)
    else:
        scans=None
    require(retired_if_present(root,receipt),"NO_DURABLE_ORIGINAL_INODE")
    event=record(db,root,DONE,owner,{"preparation":chain[0][0],"authorization":last_id,"seal_sha256":checksum,
                 "resource_lock_retired":True,"previously_retired":retired,"retirement_observations":scans,
                 "original_lean_exit":None,"supervisor_reported_rc":2,"proof_qualified":False,
                 "original_lock":receipt,"outcome":"FAILED_PRELAUNCH"})
    return {"phase":"SETTLED","event_id":event,"seal":checksum}

def cmd_recover_prelaunch(args):
    if not require_main_actor(args,"recover_native_prelaunch"):
        return 1
    root=Path(args.root).resolve()
    require(Path(__file__).resolve()==root/"tools/coordinator/prelaunch_native_recovery_r12.py","INSTALLED_COMMAND_ORIGIN")
    db=None
    try:
        canonical_database(root,args.db)
        if args.phase=="inspect":
            db=sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)
            db.row_factory=sqlite3.Row
            db.execute("BEGIN")
        else:
            db=connect(Path(args.db),root)
            begin_immediate(db)
        canonical_database(root,args.db,db)
        result=prelaunch_transition(root,db,args.phase,args.seal_sha256,args.authorization_event)
        db.execute("ROLLBACK" if args.phase=="inspect" else "COMMIT")
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,sqlite3.Error,subprocess.SubprocessError) as exc:
        if db is not None:
            rollback(db)
        print("PRELAUNCH_RECOVERY_REFUSED="+str(exc))
        return 1
    finally:
        if db is not None:
            db.close()
