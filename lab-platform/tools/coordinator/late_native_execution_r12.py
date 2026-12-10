"""Read-only native completion seal. Only a separately authorized Main can publish it."""
from datetime import datetime
from pathlib import Path
import hashlib
import json


def require(ok, reason):
    if not ok:
        raise ValueError("LATE_NATIVE:" + reason)


def instant(value):
    require(isinstance(value, str), "TIME_TYPE")
    value = datetime.fromisoformat(value)
    require(value.utcoffset() is not None, "TIME_ZONE")
    return value


def digest(value):
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    return hashlib.sha256(raw).hexdigest()


def check_execution(row, records, refs, grant, lease, terminal):
    """Verify original runner facts before validating historical authority with grant_owner."""
    m = records[".metadata.json"]
    before, out = records[".module.before.json"], records[".module.outputs.json"]
    res, wait = records["resource"], records[".ordinary.wait.json"]
    launch, supervisor = records[".ordinary.launch.json"], records[".ordinary.supervisor.launch.json"]
    subject = m["subject"]
    bid, pid = row["build_id"], row["pid"]
    require(type(pid) is int and pid > 0, "SUPERVISOR_PID")
    require(terminal["terminal"] is True and terminal["child_returncode"] == 0
            and type(terminal["child_returncode"]) is int and terminal["resource_quiescence_qualified"] is True,
            "NATIVE_TERMINAL")
    obs = terminal["module_artifact_observation"]
    require(obs["origin_observation"] == "NEW_NATIVE_LEAF_OUTPUT" and obs["current"] is True
            and obs["binding"] == refs[".module.outputs.json"] == m["module_artifacts"]
            and obs["before"] == refs[".module.before.json"] == subject["module_before"] == out["before"],
            "OUTPUT_AND_BEFORE")
    require(m["schema"] == "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2" and m["state"] == "FINISHED"
            and m["errors"] == [] and all(type(v) is int and v == 0 for v in
                (m["returncode"], m["child_returncode"], wait["actual_child_exit_code"], res["actual_child_exit_code"]))
            and m["returncode_kind"] == wait["returncode_kind"] == "ACTUAL_CHILD_EXIT"
            and wait["basis"] == "ORIGINAL_POPEN_WAIT" and wait["schema"] == "ORDINARY_LEAN_ORIGINAL_WAIT_V2",
            "ORIGINAL_ZERO_WAIT")
    require(m["subject_sha256"] == digest(subject) == res["subject_sha256"]
            == launch["subject_sha256"] == wait["subject_sha256"] == out["subject_sha256"],
            "SAME_SUBJECT")
    job = subject["job"]
    require(job == before["job"] and job["build_id"] == out["build_id"] == res["build_id"] == bid
            and row["source_fingerprint"] == job["source_fingerprint"] == before["source"]["sha256"]
            and row["content_key"] == job["content_key"] and job["task_id"] == row["task_id"]
            and job["run_id"] == row["run_id"] and job["validated_target"] == row["validated_target"]
            and subject["actual_command"] == before["actual_command"] and before["source"] == out["source"]
            and refs[".module.source.lean"] == out["source_snapshot"] == before["source_snapshot"]
            and refs[".module.setup.json"] == out["setup_snapshot"] == before["setup_snapshot"]
            and m["inputs_after"] == subject["inputs_before"], "INPUTS")
    require(out["artifact_map_before_and_after"] == before["artifact_map"]
            and out["grant"] == before["grant"] and out["grant"]["grant_event"] == grant["event_id"]
            and out["stage"]["sha256"] == out["output"]["sha256"] and
            type(out["stage"]["bytes"]) is int and out["stage"]["bytes"] == out["output"]["bytes"] > 0,
            "ORIGINAL_ARTIFACT")
    require(terminal["original_wait"] == refs[".ordinary.wait.json"] == m["original_wait"] == out["original_wait"]
            and m["launch"] == refs[".ordinary.launch.json"] and m["stdout"] == refs[".stdout"]
            and m["stderr"] == refs[".stderr"] and terminal["resource_observation"]["binding"] == refs[".resources.json"]
            and refs[".rc"]["bytes"] == refs[".ordinary.pending-rc"]["bytes"] == 1
            and refs[".rc"]["sha256"] == refs[".ordinary.pending-rc"]["sha256"] == hashlib.sha256(b"0").hexdigest(),
            "NATIVE_SIDECARS")
    child = m["child_creation_identity"]
    require(child == launch["child_creation_identity"] and child["status"] == "OBSERVED"
            and child["basis"] == "ORIGINAL_POPEN_HANDLE" and child["pid"] == m["child_pid"] == launch["child_pid"]
            == wait["child_pid"] and child["creation_filetime_100ns"] == wait["creation_filetime_100ns"]
            and child["image_path"] == subject["actual_command"][0] and pid != child["pid"]
            and supervisor["native_identity"]["basis"] == "ORIGINAL_POPEN_HANDLE"
            and supervisor["native_identity"]["status"] == "OBSERVED" and
            supervisor["native_identity"]["pid"] == supervisor["supervisor_pid"] == pid
            == subject["supervisor_pid"] == res["supervisor_pid"] == wait["supervisor_pid"] == launch["supervisor_pid"],
            "ORIGINAL_PROCESS_IDENTITIES")
    require(res["owned_descendants_quiescent"] is True and res["remaining_descendant_pids"] == []
            and res["terminated_member_pids"] == [] and res["errors"] == []
            and res["reason"] is None and res["failure_class"] is None, "NATIVE_JOB_QUIESCENCE")
    t = [row["started_at"], supervisor["popen_before_utc"], supervisor["popen_after_utc"],
         res["started_at_utc"], launch["popen_before_utc"], launch["popen_after_utc"],
         m["child_exit_observed_after_utc"], res["finished_at_utc"], m["finished_at_utc"]]
    times = list(map(instant, t))
    require(grant["when"] == row["started_at"] and m["child_start_observed_before_utc"] == t[4]
            and m["child_start_observed_after_utc"] == t[5] and times == sorted(times)
            and instant(lease["issued_at"]) <= times[0] and times[-1] < instant(lease["expires_at"]),
            "FINISHED_WITHIN_ORIGINAL_LEASE")
    return {"build_id": bid, "source_sha256": row["source_fingerprint"], "content_key": row["content_key"],
            "producer": before["grant"], "subject_sha256": m["subject_sha256"],
            "native_finished_at": m["finished_at_utc"], "source": before["source"],
            "setup": before["setup_snapshot"], "metadata": refs[".metadata.json"], "before": refs[".module.before.json"],
            "output_record": refs[".module.outputs.json"], "original_wait": terminal["original_wait"],
            "resource": refs[".resources.json"], "grant_event": grant["event_id"], "stage": out["stage"],
            "destination": out["output"], "map": before["artifact_map"]}


SUFFIXES = (".metadata.json", ".module.before.json", ".module.outputs.json", ".ordinary.wait.json",
            ".module.setup.json", ".module.source.lean", ".ordinary.launch.json", ".ordinary.supervisor.launch.json",
            ".ordinary.context.json", ".ordinary.handoff.json", ".ordinary.controller.json", ".ordinary.pending-rc",
            ".rc", ".resources.json", ".stdout", ".stderr")
