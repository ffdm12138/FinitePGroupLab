"""Read-only qualification for a registered, unpublished original native B2 failure."""
import build_records
from datetime import datetime, timezone
import os
import scoped_leaf_producer_r12 as native

def need(ok, reason):
    if not ok:
        raise ValueError("SCOPED_FAILURE_RECOVERY:" + reason)

def command(row):
    target = row["validated_target"]
    need(native.selected(row["build_kind"], target), "SCOPED_SOURCE_KIND")
    return [native.TAG, target]

def check_unpublished(root, row, before):
    bid, target = row["build_id"], row["validated_target"]
    outputs = native.outputs_absent(root, target)
    need(before["absent"] == outputs and len(outputs) == 22, "EXACT_ABSENT_OUTPUTS")
    evidence, _ = native.leaf.paths(root, bid, native._module(target))
    native.fresh._plain_path(evidence["output"])
    need(not os.path.lexists(evidence["output"]), "EXISTING_OUTPUT_RECEIPT")
    staged = native._stage(root, bid, target)
    directory = native.fresh.fresh_output_dir(root, bid)
    native.fresh._plain_path(staged)
    need(not os.path.lexists(staged), "STAGED_OR_PARTIAL_OUTPUT")
    expected = {p for p in staged.parents if p != directory and p.is_relative_to(directory)}
    need(directory.is_dir() and expected == set(directory.rglob("*"))
         and all(p.is_dir() for p in expected), "UNEXPECTED_STAGING_ENTRY")

def failure_parents(inputs):
    schema = inputs["schema"]
    if schema == "DERIVED_NATIVE_MULTIPLE_INPUTS_V2":
        need("parent" not in inputs and isinstance(inputs.get("parents"), list)
             and len(inputs["parents"]) >= 2, "SEALED_SCOPED_BEFORE")
        return inputs["parents"]
    # The singleton settlement covers the registered native-parent profile only.
    # Its input map is authenticated intact, without converting it into a V2 map.
    need(schema == "DERIVED_NATIVE_LEAF_INPUTS_V1" and
         set(inputs) == {"schema", "source_sha256", "b1", "parent", "derived_setup",
                         "toolchain", "configs", "package_revisions", "historical_external_bytes_qualified"}
         and inputs["historical_external_bytes_qualified"] is True
         and isinstance(inputs["parent"], dict)
         and isinstance(inputs["parent"].get("historical_complete_map"), dict), "SEALED_SCOPED_BEFORE")
    return [inputs["parent"]]

def check_before(root, row, job, data, refs, actual):
    before = data[".module.before.json"]
    target, bid = row["validated_target"],row["build_id"]
    inputs=before["inputs"]
    need(before["schema"]=="SCOPED_LEAF_BEFORE_V1" and before["job"]==job, "SEALED_SCOPED_BEFORE")
    failure_parents(inputs)
    fingerprint={"class":"B2","target":target,"argv":command(row),"direct_inputs":inputs}
    need(native.leaf.strict_json(row["content_fingerprint"].encode())==fingerprint
         and native.fresh.canonical_hash(fingerprint)==row["content_key"],"EXACT_REQUEST_INPUTS")
    need(before["toolchain"]==inputs["toolchain"] and before["configs"]==inputs["configs"]
         and before["actual_command"]==actual==native.command(root,bid,inputs["toolchain"],target),"EXACT_PINNED_COMMAND")
    need(before["source"]==dict(refs[".module.source.lean"],path=target)
         and before["source"]["sha256"]==row["source_fingerprint"]==inputs["source_sha256"]
         and before["source_snapshot"]==refs[".module.source.lean"] and before["setup_snapshot"]==refs[".module.setup.json"]
         and all(inputs["derived_setup"][k]==before["setup_snapshot"][k] for k in ("bytes","sha256")),"SOURCE_AND_SETUP")
    native._setup_map(data[".module.setup.json"],native._module(target))
    res,m=data[".resources.json"],data[".metadata.json"]
    expected_owner=dict(res["ownership"],active_process_limit=2,limit_flags=0x2308,kill_on_close=True)
    need(before["single_native_head"]=={"schema":"DIRECT_LEAF_SINGLE_HEAD_JOB_V1","limit":2,"flags":0x2308,
         "initial_members":[row["pid"]],"owner":expected_owner},"SINGLE_NATIVE_HEAD")
    need(res["remaining_descendant_pids"]==[] and res["owned_descendants_quiescent"] is True
         and res["errors"]==[] and res["terminated_member_pids"]==[]
         and res["trigger_sample"] in res["recent_samples"],"MEASURED_RESOURCE_RESULT")
    times=[res["started_at_utc"],m["child_start_observed_before_utc"],m["child_start_observed_after_utc"],
           res["trigger_sample"]["at_utc"],m["child_exit_observed_after_utc"],res["finished_at_utc"],m["finished_at_utc"]]
    instants=[datetime.fromisoformat(v) for v in times]
    need(all(t.utcoffset() is not None for t in instants) and instants==sorted(instants),"ORIGINAL_TIMELINE")
    check_unpublished(root,row,before)

def authority(root, db, row, data, grant, events):
    """Authenticate the request, original grant and the still-current source fence."""
    target,bid=row["validated_target"],row["build_id"]
    need(not build_records._execution_guard_request_provenance(db,root,row),"ORIGINAL_STRUCTURED_REQUEST")
    stream=[]
    for kind in ("BUILD_REQUEST","BUILD_ADMISSION","BUILD_GRANTED"):
        matches=[e for e in events if e["event_type"]==kind]
        expected_scope=("", "") if kind=="BUILD_ADMISSION" else (row["task_id"],row["run_id"])
        need(len(matches)==1 and matches[0]["agent"]=="" and matches[0]["build_id"]==bid and
             (matches[0]["task_id"],matches[0]["run_id"])==expected_scope,"ORIGINAL_EVENT_"+kind)
        stream.append(matches[0])
    request,admission,original=stream
    need(request["event_id"]<admission["event_id"]<grant["event_id"]==original["event_id"] and
         request["ts"]<=admission["ts"]<=grant["ts"]==row["started_at"],"ORIGINAL_EVENT_SEQUENCE")
    requested=native.leaf.strict_json(request["payload"].encode())
    admitted=native.leaf.strict_json(admission["payload"].encode())
    need(requested["content_key"]==admitted["content_key"]==row["content_key"]
         and requested["target"]==target and admitted["admission_status"]==row["admission_status"]=="ACCEPTED"
         and admitted["refusal_reason"]=="","ORIGINAL_ADMISSION")
    now=datetime.now(timezone.utc).isoformat()
    owner=native.grant_owner(root,db,row,direct_output=True,through=now,module=native._module(target))
    before=data[".module.before.json"]
    need(owner==before["grant"] and owner["grant_event"]==grant["event_id"],"ORIGINAL_SCOPE_FENCE")
    if before["inputs"]["schema"] == "DERIVED_NATIVE_LEAF_INPUTS_V1":
        registration = owner.get("subject_registration")
        need(isinstance(registration, dict) and type(registration.get("event_id")) is int
             and registration["event_id"] < request["event_id"], "ORIGINAL_SINGLE_REGISTRATION")
    leases=db.execute("SELECT * FROM worker_leases WHERE task_id=? AND run_id=?",(row["task_id"],row["run_id"])).fetchall()
    task=db.execute("SELECT state,owner_run_id FROM tasks WHERE task_id=?",(row["task_id"],)).fetchone()
    need(len(leases)==1 and leases[0]["state"]=="ACTIVE" and not leases[0]["invalidated_at"]
         and leases[0]["worker_id"]==owner["actor"] and leases[0]["fencing_generation"]==owner["generation"]
         and task is not None and task["state"]=="RUNNING" and task["owner_run_id"]==row["run_id"],"CURRENT_SOURCE_LEASE")
    inputs=native.trusted_inputs(root,target)
    need(inputs==before["inputs"],"CURRENT_REGISTERED_SOURCE_CONFIG_PARENT_SETUP")
    prior=db.execute("SELECT 1 FROM builds WHERE state='DONE' AND exit_code=0 AND "
                     "((build_kind='LAKE_MODULE' AND validated_target=?) OR (build_kind=? AND validated_target=?)) LIMIT 1",
                     (native._module(target),native.KIND,target)).fetchone()
    need(prior is None,"PRIOR_SUCCESS")
    return {"request_event":request["event_id"],"admission_event":admission["event_id"],
            "grant_event":grant["event_id"],"original_owner":owner,"original_lease":leases[0]["lease_id"],
            "current_checked_before_settlement":now,"all_canonical_outputs_absent":len(before["absent"]),"original_setup":before["setup_snapshot"],
            "parents":[{k:v[k] for k in ("module","build_id","output","event","olean")} for v in failure_parents(inputs)]}
