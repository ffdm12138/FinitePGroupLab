"""Release only the original resource of the recorded R12 swept B2.

The existing failed accounting is immutable. No target exit or build evidence is
issued. The durable prepared event is also the restart anchor for the file CAS.
"""
import build_resource_native as resource_native
import owned_native_records
import lean_resource_lock

import build_resources
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess

import build_runner as api
from core import require_main_actor
from store import begin_immediate, connect, emit_event, rollback

BID = "B-20261119T054847Z-116ff09d"
TARGET = "FinitePGroups.FrontierR4.PGroupSelfLowerKernelCenterConsumer"
REPAIR = "TASK-FRONTIER-20261119-R12-P02-CONSUMER-CONTROLLER-RECOVERY"
FROZEN = (".module.before.json", ".module.source.lean", ".ordinary.context.json",
          ".ordinary.controller.json", ".ordinary.handoff.json", ".ordinary.launch.json",
          ".ordinary.supervisor.launch.json", ".stderr", ".stdout", ".supervisor.stderr",
          ".supervisor.stdout")
ARM = "R12_SWEPT_ORDINARY_B2_RELEASE_PREPARED"
DONE = "R12_SWEPT_ORDINARY_B2_RECEIPT_RELEASED"
CENSUS = """
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$a=@(Get-CimInstance Win32_Process | ForEach-Object {
 $t=$null
 if($_.CreationDate){$t=$_.CreationDate.ToUniversalTime().ToFileTimeUtc().ToString()}
 [PSCustomObject]@{p=$_.ProcessId;q=$_.ParentProcessId;t=$t}
})
ConvertTo-Json -InputObject $a -Depth 3 -Compress
"""

def require(ok, why):
    if not ok:
        raise ValueError(why)


def prove_ancestry(rows, cutoff, roots):
    """Every current process born after cutoff has a complete older ancestry."""
    require(isinstance(rows, list) and rows, "EMPTY_CENSUS")
    table = {}
    for item in rows:
        p, q, time = item["p"], item["q"], item["t"]
        require(type(p) is int and type(q) is int and min(p, q) >= 0
                and p not in table and isinstance(time, str) and time.isdecimal()
                and int(time) > 0, "UNKNOWN_OR_DUPLICATE_IDENTITY")
        table[p] = (q, int(time))
    require(not roots.intersection(table), "ORIGINAL_PID_STILL_PRESENT_OR_REUSED")
    count = 0
    for pid, (parent, born) in table.items():
        if born < cutoff:
            continue
        count += 1
        while born >= cutoff:
            require(parent not in roots and parent in table, "UNRESOLVED_ANCESTRY")
            parent, earlier = table[parent]
            require(earlier < born, "PARENT_REUSE_OR_CYCLE")
            born = earlier
    return {"total_processes": len(table), "after_cutoff_traced_to_older_parent": count,
            "census_sha256": api._ordinary_lean_digest(rows)}


def observe(root, row, cutoff, roots):
    results = []
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    for _ in range(2):
        ip = build_resources._main_killed_workload_absence(root, row, additional_roots=tuple(sorted(roots)))
        require(ip and ip["descendant_roots"] == sorted(roots), "WORKLOAD_STILL_PRESENT_OR_UNKNOWN")
        native = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", CENSUS],
                                **resource_native.hidden_process_options(), capture_output=True,
                                text=True, encoding="utf-8-sig", timeout=20, check=True)
        require(not native.stderr.strip(), "INCOMPLETE_CENSUS")
        verified = prove_ancestry(json.loads(native.stdout), cutoff, roots)
        results.append(dict(verified, inventory_sha256=ip["inventory_sha256"],
                            at_utc=datetime.now(timezone.utc).isoformat()))
    return results


def checked_files(root, row, req):
    prefix = ".coord/build_exit/" + BID
    sidecars = req["original_refs"]
    require(set(sidecars) == set(FROZEN), "INCIDENT_FILE_SET")
    actual_names = {p.name[len(BID):] for p in (root / ".coord/build_exit").glob(BID + ".*")}
    require(actual_names == set(FROZEN), "LATE_NATIVE_EVIDENCE_OR_MISSING_INPUT")
    data = {}
    for suf in FROZEN:
        raw, ref = api._ordinary_lean_read(root, root / (prefix + suf), 2 << 20)
        require(ref == sidecars[suf], "CHANGED_" + suf)
        if suf.endswith(".json"):
            data[suf] = api._ordinary_lean_json(raw.decode("utf-8"))
    ctx, ctl, head, sup, h, before = [data[s] for s in (
        ".ordinary.context.json", ".ordinary.controller.json", ".ordinary.launch.json",
        ".ordinary.supervisor.launch.json", ".ordinary.handoff.json", ".module.before.json")]
    cmd = ["lake", "build", TARGET]
    job = ctx["job"]
    require(ctl["job"] == job == before["job"] and json.loads(row["cmd"]) == cmd and
            all(job[k] == row[k] for k in ("build_id","class","build_kind","run_id","task_id",
                "source_request_id","source_request_sha256","worker_id","lease_id",
                "validated_target","source_fingerprint","content_key")), "JOB_BINDING")
    require(ctx["inputs_before"] == ctl["inputs_after"] and ctx["cwd"] == str(root)
            and ctx["wait_sync"] is False and ctl["state"] == "HANDED_OFF"
            and ctl["pid_committed"] is True and ctl["actual_supervisor_exit_code"] is None
            and ctl["original_wait"] is None and ctl["errors"] == [], "CONTROLLER_HANDOFF")
    for k, suf in [("context", ".ordinary.context.json"), ("launch", ".ordinary.supervisor.launch.json"),
                   ("handoff", ".ordinary.handoff.json")]:
        require(ctl[k] == sidecars[suf], "CROSS_BINDING_" + k)
    require(h["context_sha256"] == sup["context_sha256"] == sidecars[".ordinary.context.json"]["sha256"]
            and h["supervisor_launch"] == ctl["launch"] and h["ownership"] == "RUNNER_OWNS_LAKE_HEAD"
            and h["pid_commit"] == "COMMITTED" and not h["supervisor_exit_observed"], "HANDOFF_BINDING")
    pid = row["pid"]
    require(pid == ctl["supervisor_pid"] == sup["supervisor_pid"] == h["supervisor_pid"]
            == head["supervisor_pid"] and head["child_pid"] != pid
            and ctl["supervisor_creation_identity"] == sup["native_identity"], "PID_BINDING")
    api._ordinary_lean_native(sup["native_identity"], pid, ctx["supervisor_command"][0],
                              sup["popen_before_utc"], sup["popen_after_utc"])
    api._ordinary_lean_native(head["child_creation_identity"], head["child_pid"], before["actual_command"][0],
                              head["popen_before_utc"], head["popen_after_utc"])
    source = before["source"]
    require(before["actual_command"][1:] == cmd[1:] and source["sha256"] == row["source_fingerprint"]
            == sidecars[".module.source.lean"]["sha256"] and before["source_snapshot"] == sidecars[".module.source.lean"],
            "SOURCE_BINDING")
    for binding in [*ctx["inputs_before"], source]:
        require(api._ordinary_lean_read(root, root / binding["path"])[1] == binding, "INPUT_CHANGED")
    exit_path = prefix + ".rc"
    subject = {"schema":api.ORDINARY_LEAN_SUBJECT_SCHEMA, "mode":api.ORDINARY_LEAN_MODE, "job":job,
               "canonical_command":cmd,"actual_command":before["actual_command"],"cwd":str(root),
               "supervisor_pid":pid,"lean_num_threads":"1","exit_path":exit_path,
               "paths":{k:prefix+v for k,v in (("stdout",".stdout"),("stderr",".stderr"),
                   ("metadata",".metadata.json"),("launch",".ordinary.launch.json"),("wait",".ordinary.wait.json"))},
               "module_before":sidecars[".module.before.json"],"inputs_before":[*ctx["inputs_before"],source]}
    require(api._ordinary_lean_digest(subject) == head["subject_sha256"], "NATIVE_SUBJECT_SHA")
    require(before["outputs"] and all(v["state"] == "ABSENT" and not os.path.lexists(root / v["path"])
                for v in before["outputs"].values()), "OUTPUT_EXISTS_OR_NOT_ABSENT_AT_START")
    # CIM times have microsecond resolution. Round down, including the last microsecond.
    created = datetime.fromisoformat(row["created_at"].replace("Z","+00:00"))
    delta = created - datetime(1601,1,1,tzinfo=timezone.utc)
    requested = (delta.days * 86400 + delta.seconds) * 10000000
    cutoff = min(requested, sup["native_identity"]["creation_filetime_100ns"] // 10 * 10)
    return cutoff, {pid, head["child_pid"]}


def cmd_recover_swept_ordinary(args):
    if not require_main_actor(args, "recover_swept_ordinary"):
        return 1
    root = Path(args.root).resolve()
    conn = connect(Path(args.db), root)
    try:
        begin_immediate(conn)
        require(Path(args.db).resolve() == root / ".coord/state.sqlite", "WRONG_DB")
        raw, request = api._ordinary_lean_read(root, root / "work/session/R12-20261119/main/swept_consumer_recovery.json")
        req = api._ordinary_lean_json(raw.decode("utf-8"))
        require(req["build_id"] == BID and req["scope"] == "ORIGINAL_RECEIPT_ONLY_TARGET_EXIT_UNKNOWN",
                "WRONG_SCOPE")
        for name in ("ordinary_controller_loss_recovery.py","main_cli.py"):
            if args.phase != "inspect" or (root / "tools/coordinator" / name).is_file():
                binding = api._ordinary_lean_read(root, root / "tools/coordinator" / name)[1]
                require(binding == req["implementation"][name], "IMPLEMENTATION_CHANGED")
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (BID,)).fetchone()
        require(api._ordinary_lean_digest(dict(row)) == req["row_sha256"] and row["state"] == "FAILED"
                and row["exit_code"] == -9 and row["tokens"] == 0 and row["class"] == "B2"
                and row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == TARGET
                and row["command_origin"] == "MAIN_CANONICAL_BUILDER", "CHANGED_OR_WRONG_ROW")
        events = list(conn.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (BID,)))
        prior = [e for e in events if json.loads(e["payload"]).get("kind") == DONE]
        if prior:
            require(len(prior) == 1 and json.loads(prior[0]["payload"])["request"] == request, "RESULT_MISMATCH")
            print("ALREADY_RELEASED_EVENT=" + str(prior[0]["event_id"]))
            rollback(conn)
            return 0
        active = conn.execute("SELECT t.owner_run_id FROM tasks t JOIN worker_leases w ON "
            "w.task_id=t.task_id AND w.run_id=t.owner_run_id WHERE t.task_id=? AND t.state='RUNNING' "
            "AND w.state='ACTIVE' AND w.expires_at>strftime('%Y-%m-%dT%H:%M:%SZ','now')", (REPAIR,)).fetchall()
        require(len(active) == 1 and not conn.execute("SELECT 1 FROM builds WHERE state='RUNNING' OR tokens>0").fetchone(),
                "MAINTENANCE_AUTHORITY_OR_LAKE_BUSY")
        lease = conn.execute("SELECT * FROM worker_leases WHERE lease_id=?", (row["lease_id"],)).fetchone()
        require(lease and lease["state"] == "INVALIDATED" and lease["invalidation_reason"] == "task_not_live"
                and lease["run_id"] == row["run_id"] and lease["task_id"] == row["task_id"]
                and lease["invalidated_at"] == row["finished_at"], "OLD_LEASE_NOT_SWEPT")
        sweeps = conn.execute("SELECT payload FROM events WHERE task_id=? AND run_id=? AND ts=? AND event_type='SLOT_RELEASE'",
            (row["task_id"],row["run_id"],row["finished_at"])).fetchall()
        require(any(json.loads(e["payload"]).get("reason") == "sweep_stale" for e in sweeps), "NO_ORIGINAL_SWEEP")
        grants = [e for e in events if e["event_type"] == "BUILD_GRANTED"]
        require(len(grants) == 1 and not any(e["event_type"] in ("BUILD_PASS","BUILD_FAIL") for e in events),
                "GRANT_OR_NATIVE_EVENT")
        receipt = owned_native_records._original_build_lock_receipt(conn, row)
        require(receipt and receipt == req["original_grant_receipt"] and grants[0]["event_id"] == req["grant_event_id"],
                "GRANT_CAS")
        cutoff, roots = checked_files(root, row, req)
        observations = observe(root, row, cutoff, roots)
        checked_files(root, row, req)
        prepared = [e for e in events if json.loads(e["payload"]).get("kind") == ARM]
        require(len(prepared) <= 1, "AMBIGUOUS_PREPARATION")
        payload = {"request":request,"resource_lock_receipt":receipt,"observations":observations,
                   "controller_accounting":-9,"original_child_exit":None,"original_child_wait":"UNKNOWN",
                   "build_pass_issued":False,"original_row_unchanged":True}
        path = lean_resource_lock.build_lock_path(root)
        if args.phase == "inspect":
            print("EVIDENCE_VALID", json.dumps(observations))
            rollback(conn)
            return 0
        if args.phase == "prepare":
            require(not prepared and os.path.lexists(path), "ALREADY_PREPARED_OR_LOCK_MISSING")
            raw_lock, _ = api._ordinary_lean_read(root, path, 256)
            st = path.stat()
            require(raw_lock.decode("ascii") == receipt["holder"] and receipt["identity"] ==
                dict(dev=st.st_dev,ino=st.st_ino,size=st.st_size,mtime_ns=st.st_mtime_ns,ctime_ns=st.st_ctime_ns),
                "LOCK_RECEIPT_CHANGED")
            payload["kind"] = ARM
        else:
            require(len(prepared) == 1 and prepared[0]["event_id"] == args.authorization_event
                    and prepared[0]["agent"] == "main" and json.loads(prepared[0]["payload"])["request"] == request,
                    "EXACT_PREPARATION_REQUIRED")
            require(not conn.execute("SELECT 1 FROM events WHERE event_type='BUILD_GRANTED' AND event_id>?",
                                     (prepared[0]["event_id"],)).fetchone(), "INTERVENING_GRANT")
            if os.path.lexists(path):
                require(build_resources.release_lean_resource_lock(root, receipt), "EXACT_RECEIPT_RELEASE_REFUSED")
                payload["release_observation"] = "CAS_SUCCEEDED"
            else:
                payload["release_observation"] = "ABSENT_AFTER_DURABLE_PREPARATION"
            require(not os.path.lexists(path), "RESOURCE_STILL_HELD")
            payload.update(kind=DONE, authorization_event=args.authorization_event)
        emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"], build_id=BID,
                   agent="main", payload=payload, root=root)
        eid = conn.execute("SELECT max(event_id) FROM events WHERE build_id=?", (BID,)).fetchone()[0]
        conn.execute("COMMIT")
        print("EVENT_ID=" + str(eid), "PHASE=" + args.phase)
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        rollback(conn)
        print("RECOVERY_REFUSED=" + str(exc))
        return 1
    finally:
        conn.close()
