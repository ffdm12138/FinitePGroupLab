#!/usr/bin/env python3
"""Short, restartable Main relay using existing official control-plane commands.

No scheduler, no direct SQLite writes, no proof acceptance, no lease creation,
no native launch. Main supplies the reviewed scientific card and, optionally,
the already independently accepted result and original run to finish. The
successor is admitted before finish so interruption cannot discard its intent.
"""
from __future__ import annotations
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SAFE_ID = re.compile(r"[A-Za-z0-9_.-]+")
TERMINAL = {"COMMITTED"}

import resume_readiness as _static_resume_readiness


def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def within(root, relative):
    path = (root / relative).resolve()
    require(path.is_relative_to(root), "PATH_OUTSIDE_PROJECT")
    return path

def run_cli(root, *args):
    command = [sys.executable, "-B", "-X", "utf8",
               str(root / "tools/coordinator/coord.py"), *args]
    # This is only a short control-plane transaction, never native compute.
    # A tool interruption is ambiguous; restart re-reads the durable transaction.
    p = subprocess.run(command, cwd=root, capture_output=True,
                       encoding="utf-8", errors="replace")
    print("RELAY_STEP=" + args[0] + ":" + (args[3] if args[0]=="transaction" else ""),
          "RC=" + str(p.returncode), flush=True)
    if p.returncode:
        print((p.stdout + "\n" + p.stderr)[-2400:], flush=True)
        raise ValueError("OFFICIAL_COMMAND_REFUSED:" + args[0])
    return p.stdout

def validate_ops(ops, task):
    require(isinstance(ops,list) and len(ops)==1, "ONE_REAL_SUCCESSOR_REQUIRED")
    op=ops[0]
    require(isinstance(op,dict) and op.get("op")=="CREATE_FOLLOWUP_TASK", "SUCCESSOR_OP_REQUIRED")
    card=op.get("record")
    require(isinstance(card,dict) and card.get("task_id")==task, "SUCCESSOR_TASK_MISMATCH")
    require(card.get("state")=="READY" and card.get("owner_run_id","")=="",
            "UNCLAIMED_SUCCESSOR_REQUIRED")
    return card

def tx_status(path, tx, task, ops):
    if not path.is_file():
        return "ABSENT"
    record=read_json(path)
    require(record.get("transaction_id")==tx and record.get("task_id")==task,
            "TRANSACTION_IDENTITY_MISMATCH")
    require(record.get("operations")==ops, "TRANSACTION_OPERATIONS_DRIFT")
    state=record.get("state")
    require(state in {"PREPARED","VALIDATED","COMMITTED"},
            "TRANSACTION_REQUIRES_EXACT_MAIN_RECOVERY:"+str(state))
    return state

def task_record(root, task):
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as d:
        d.row_factory=sqlite3.Row
        row=d.execute("select task_id,state,owner_run_id,expected_artifact from tasks where task_id=?",(task,)).fetchone()
        return dict(row) if row else None

def done_event(root, task, run):
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as d:
        return d.execute("select event_id from events where event_type='TASK_DONE' and task_id=? and run_id=? order by event_id desc limit 1",(task,run)).fetchone()

def relay(args):
    root=ROOT.resolve()
    require((root/".coord/state.sqlite").is_file() and root.resolve()==Path(__file__).resolve().parents[2], "PROJECT_IDENTITY_MISMATCH")
    for ident in (args.task_id,args.transaction_id,args.finish_task,args.finish_run):
        require(not ident or SAFE_ID.fullmatch(ident), "UNSAFE_ID")
    ops_path=within(root,args.operations_file)
    ops=read_json(ops_path)
    card=validate_ops(ops,args.task_id)
    finish=bool(args.finish_task)
    require(finish==bool(args.finish_run)==bool(args.accepted_result_sha256),
            "FINISH_NEEDS_EXACT_RUN_AND_INDEPENDENTLY_ACCEPTED_RESULT_SHA")
    if finish:
        # Never infer acceptance from exit 0 or a filename. An authorized Main
        # independently accepted this result and explicitly supplies its SHA.
        row=task_record(root,args.finish_task)
        require(row is not None,"FINISH_TASK_MISSING")
        result=within(root,row["expected_artifact"])
        require(result.is_file() and digest(result)==args.accepted_result_sha256,
                "ACCEPTED_RESULT_CHANGED_OR_MISSING")
        require(row["state"] in {"CLAIMED","RUNNING","DONE"},"FINISH_STATE_REQUIRES_RECOVERY")
        if row["state"]=="DONE":
            require(done_event(root,args.finish_task,args.finish_run),"DONE_RUN_NOT_PROVEN")
        else:
            require(row["owner_run_id"]==args.finish_run,"FINISH_OWNER_CHANGED")
        require(args.finish_task in card.get("depends_on",[]),"SUCCESSOR_MUST_DEPEND_ON_FINISHED_TASK")
    tx_path=within(root,"work/transactions/"+args.transaction_id+".json")
    tx=lambda *a: run_cli(root,"transaction","--actor","main",*a)
    state=tx_status(tx_path,args.transaction_id,args.task_id,ops)
    if state=="ABSENT":
        tx("create","--transaction-id",args.transaction_id,"--task-id",args.task_id,
           "--expected-writes",json.dumps(["docs/dispatch/tasks.jsonl"]),
           "--operations-file",ops_path.relative_to(root).as_posix(),
           "--note","Main reviewed evidence-backed successor; restartable relay")
        state=tx_status(tx_path,args.transaction_id,args.task_id,ops)
    if state in {"PREPARED","VALIDATED"}:
        tx("validate","--transaction-id",args.transaction_id)
        tx("apply","--transaction-id",args.transaction_id)
    require(tx_status(tx_path,args.transaction_id,args.task_id,ops)=="COMMITTED","SUCCESSOR_NOT_COMMITTED")
    run_cli(root,"sync","--actor","main")
    if finish:
        row=task_record(root,args.finish_task)
        require(row is not None,"FINISH_TASK_DISAPPEARED")
        result=within(root,row["expected_artifact"])
        require(digest(result)==args.accepted_result_sha256,"ACCEPTED_RESULT_CHANGED")
        if row["state"]!="DONE":
            require(row["owner_run_id"]==args.finish_run,"FINISH_OWNER_CHANGED")
            run_cli(root,"finish","--actor","main","--run-id",args.finish_run,args.finish_task)
        require(done_event(root,args.finish_task,args.finish_run),"FINISH_EVENT_NOT_PROVEN")
    row=task_record(root,args.task_id)
    require(row is not None,"SUCCESSOR_MISSING_AFTER_SYNC")
    print("RELAY_SUCCESSOR="+args.task_id,flush=True)
    print("RELAY_STATE="+row["state"],flush=True)
    print(run_cli(root,"plan").strip(),flush=True)

def brief_report(report):
    # Do not serialize every historical inactive admission. All currently
    # outstanding identities/conflicts/locks remain visible; full audit is
    # still available through the existing resume_readiness --json.
    fields = ("schema","observed_at_utc","active_stage","performance_gate",
              "p02_full_domain_certified","stage_c_authorized","main_last_event",
              "task_counts","ready_total","ready_preview_not_claimability",
              "inflight_tasks","active_lease_audit","outstanding_builds",
              "build_state_counts","resource_lock","authority_snapshot_complete",
              "authority_conflicts","authority_schema_missing",
              "outstanding_build_scan_complete","alerts","ordered_next_actions")
    result = {key:report[key] for key in fields if key in report}
    result.update(read_only=True, production_writes=0,
                  inactive_historical_admission_count=len(report.get("inactive_admission_builds",[])),
                  full_audit="tools/coordinator/resume_readiness.py --json")
    return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--brief",action="store_true",help="compact read-only resume; omit only historical admission rows")
    p.add_argument("--task-id",default="")
    p.add_argument("--transaction-id",default="")
    p.add_argument("--operations-file",default="")
    p.add_argument("--finish-task",default="")
    p.add_argument("--finish-run",default="")
    p.add_argument("--accepted-result-sha256",default="")
    args=p.parse_args(argv)
    try:
        if args.brief:
            require(not any((args.task_id,args.transaction_id,args.operations_file,
                            args.finish_task,args.finish_run,args.accepted_result_sha256)),
                    "BRIEF_IS_READ_ONLY")
            inspect = _static_resume_readiness.inspect
            print(json.dumps(brief_report(inspect(ROOT.resolve())),ensure_ascii=False))
        else:
            require(all((args.task_id,args.transaction_id,args.operations_file)),
                    "TASK_TRANSACTION_AND_OPERATIONS_REQUIRED")
            relay(args)
    except (ValueError, OSError, sqlite3.Error) as e:
        print("RELAY_REFUSED="+str(e))
        return 2
    return 0

if __name__=="__main__":
    raise SystemExit(main())
