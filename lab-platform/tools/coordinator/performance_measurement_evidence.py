"""Archived driver/source/stream/residual/retained/L4 performance evidence constraints.

Original evidence literals and rejection logic are preserved; no native work runs on import.
"""

from __future__ import annotations

from native_subject_registry import ORIGINAL_MARKED_TARGETS
from pathlib import Path
from task_admission_identity import _applying_record_hash
from task_admission_identity import _commit_decision_key
from fresh_artifact import canonical_hash
import strict_evidence_io as io
import json
import performance_native_records as current_records
import build_resource_native as _current_native
import sys
import os
import re
from performance_native_records import (
    APPEND03,
    APPEND05,
    APPEND06,
    APPEND07,
    APPEND08,
    APPEND09,
    APPEND_OBSERVERS03,
    CASE_GROUPS,
    CASE_OBSERVERS,
    COLD_WAITS,
    CONTRACTS,
    CROSS,
    DRIVERS,
    FINAL_APPEND,
    FROZEN_CONTRACTS,
    GRANT_APPEND,
    HANDLE_APPEND,
    L4_SOURCES,
    L4_SOURCES03,
    L4_SOURCES04,
    LARGE_CASE,
    MAIN,
    MEASURE03,
    MEASURE05,
    MEASURE06,
    MEASURE07,
    NATIVE_RESOURCE_OBSERVER,
    OBSERVERS03,
    ORDINARY_INPUTS,
    PARENT_INPUTS,
    PROBED_APPEND,
    PROVIDER_ROOT,
    REGISTRY,
    RESERVE,
    RESIDUAL02,
    SOURCES03,
    SQL_BUILD_INDEX,
    SQL_PAID_PASSES,
    STREAM08,
    STREAM09,
    STREAM10,
    STREAM11,
    STREAM12,
    STREAMS,
    TX,
    WAVE,
    WAVE_APPEND,
    calibrated_native_resources,
    digest,
    measured_native_resources,
    measured_phases,
    native_observation,
    need,
    original_entry,
    original_finish_proof,
    paid_membership_costs,
    residual_rows,
    retained_input_rows,
    retained_occurrences,
    retained_sql_accounting,
    reviewed_native_source,
    unsigned,
    verify_namespace_journal,
    verify_native_hot_work,
    verify_stream_rows,
    versions,
)



def observed_driver(inputs, binding, name):
    prefix = CROSS.rsplit("/",1)[0]+"/"
    need(binding["path"] == prefix+name and binding["sha256"] == DRIVERS[name], "SOURCE_QUALIFIED_OBSERVER_PAIR")
    try:
        raw = io.read_bytes(inputs.root,binding["path"])
    except FileNotFoundError:
        raw = b""
    if len(raw) == binding["bytes"] and digest(raw) == binding["sha256"]:
        inputs.raw(binding["path"],binding)
        return
    captured = prefix+"observed_sources/"+binding["sha256"]+"/"+name
    inputs.raw(captured,dict(binding,path=captured))


def needs_callback(before):
    # Same explicit source routes as the installed scoped producer. Two old
    # schemas pass a parent list; their per-input callbacks must be replayed.
    target = before["job"]["validated_target"] if "validated_target" in before["job"] else before["source"]["path"]
    return target in ORIGINAL_MARKED_TARGETS or target in {
        "FinitePGroups/FrontierR4/PGroupOriginalFixedCosetObstruction.lean",
        "FinitePGroups/FrontierR4/PGroupActualCyclicFactorRestriction.lean",
        "FinitePGroups/FrontierR4/PGroupRegularDegreeTwoBound.lean",
    } or before["inputs"]["schema"] in ("DERIVED_NATIVE_MULTIPLE_INPUTS_V2","DERIVED_NATIVE_FOUR_INPUTS_V3")


def measured_sources(inputs,observation,folder):
    src = observation["provider_sources"]
    mf = observation["source_manifest"]
    need(mf["path"] == folder+"production_sources.json" and inputs.bound(mf) ==
         {n:r["sha256"] for n,r in src.items()} and src == observation["provider_sources_after"]
         and all(r["path"]=="tools/coordinator/"+n for n,r in src.items()),"SAME_MEASURED_PROVIDER_VERSIONS")
    versions(inputs,list(src.values()), ["tools/coordinator/"+m+".py" for m in SOURCES03])


def release_sources(inputs,folder,sources):
    expected={name+".py" for name in SOURCES03} | {Path(PARENT_INPUTS).name,"scoped_ordinary_record_inputs_r122.py"}
    final=folder in (MEASURE05,STREAM09,APPEND07)
    handles=folder in (MEASURE06,STREAM11,APPEND08)
    grant_release=folder in (MEASURE07,STREAM12,APPEND09)
    need(grant_release or handles or final or folder in (WAVE,STREAM08,APPEND05),"REVIEWED_MEASUREMENT_RELEASE_FOLDER")
    manifest_sha=("62a181a6afee577e8a29824ddb5f45c9431b6ff417bb0211cdf0bdc66570c264" if grant_release else
                  "58809e081d1d4d340d15b20c9f8dc2c08b34b9ab728ce1c269c67ec865e17fc2" if handles else
                  "6add9623ce936f98644e43d0e206825a16beefc8bb2be9481aae6c40ac2fc4d7" if final else
                  "5e50e4cd01d299907073483728d64cdc0f8820783eea124c606e10db1be987e5")
    release=inputs.value(folder+"measurement_release.json")
    need(set(sources)==expected==set(release["sources"]) and release["manifest_version"]==(7 if grant_release else 6 if handles else 5 if final else 4) and
         release["source_manifest"]["path"]==folder+"production_sources.json" and
         release["source_manifest"]["sha256"]==manifest_sha and
         inputs.bound(release["source_manifest"])=={n:r["sha256"] for n,r in sources.items()},
         "COMPLETE_33_SOURCE_RELEASE")
    for name,r in sources.items():
        saved=release["sources"][name]
        need(saved["path"]==PROVIDER_ROOT+"observed_sources/"+r["sha256"]+"/"+name and saved["sha256"]==r["sha256"]
             and saved["bytes"]==r["bytes"],"MEASURED_RELEASE_PREIMAGE")
        inputs.raw(saved["path"],saved)
    if grant_release:
        original={MEASURE07:"714e195ae210fb8e231df75eea68c88d40d847d10444592e25fb5c73a1f86708",
                  STREAM12:"dbfe2f7bbb4b68fcc357a3aa3f9601458000259840b08fce7fda1e934e0242cd",
                  APPEND09:"65afd50fe23c8c866dfef09b2e89131c1caaa60f22e1b48eafa6908c920039e1"}
        need(inputs.files[folder+"measurement_release.json"]["sha256"]==original[folder],"VERIFIED_GRANT_AND_MEMORY_RELEASE")
        for field,path in (("previous_cohort","result_final06.json"),("ordinary_grant_qualification","actorproof01/actual_owner01.wait.json"),
                           ("resource_calibration","nativeaccounting02/native_job_calibration02.wait.json")):
            inputs.raw(PROVIDER_ROOT+path,release[field])
        reviewed_native_source(inputs,folder,"native_job_resources_v7.py",NATIVE_RESOURCE_OBSERVER,release["resource_sampler"])
        install,tests,previous="actorfirstcut01/final_done.json","actorfirsttests01/final.txt","measure05/"
        publisher,sha="measure06/publish_v7_sources.py","f5fc599bdfc8b193395cdae69d4163fe95dbf27ee769a4dd3769174258c1038d"
    elif handles:
        base=MEASURE06+"measurement_release.json"
        released=inputs.value(base,{"path":base,"sha256":"2b0364b0c4478dc97e20aee35912934aa2703c035415966caf09cb4310eb8260"})
        expected_manifest=dict(released["source_manifest"],path=folder+"production_sources.json")
        need(release==dict(released,source_manifest=expected_manifest),"EXACT_RELEASE_AND_RETAINED_FILE_GUARD_SOURCE")
        install,tests,previous="fileobjectcutover01/done.json","independentguardstage01/private.txt","measure04/"
        publisher,sha="measure05/publish_v6_sources.py","dd8c0b53585935812f90b0f1ba072610e3f72c193aaea0dc69a6b4a9cde1e6a9"
    elif final:
        receipt_sha={MEASURE05:"325f384156cecf605cf8b4bf98df8bb1bc576e5e26fc55b5f43e7fa12fccfd8a",
                    STREAM09:"d4b7049bc38ac8eb5ebbcd8539d49b9e1931827bce64c56c5437652e620b30f5",
                    APPEND07:"61590bf2f8d3adf5d8ec93cd2e54ed5030896df33fb86185392b6ecee4035765"}
        need(inputs.files[folder+"measurement_release.json"]["sha256"]==receipt_sha[folder],"ORIGINAL_FINAL_RELEASE")
        install,tests,previous="combinedcutover02/final_done.json","transitiontests01/final.txt","measure03/"
        publisher,sha="actualmeta02/publish_v5_sources.py","44571567e554a329129fcee19bc548ce6580c96acacd250fbb1214105e6af852"
    else:
        install,tests,previous="cutover01/installed.json","cutover01/post.txt","measure02/"
        publisher,sha="waverelease01/release_wave.py","3b8f1dbf147abdf3d4eb6106d2de04c8668385fee5dc346531135781cd2d1a96"
    for field,path in (("install",install),("integration_tests",tests),("before_source_manifest",previous+"production_sources.json"),
                       ("original_rejected_cold","measure02/pair_large_cold03.wait.json")):
        inputs.raw(PROVIDER_ROOT+path,release[field])
    p=PROVIDER_ROOT+publisher
    inputs.raw(p,{"path":p,"sha256":sha})


def benchmark_folder(path):
    folder=path.rsplit("/",1)[0]+"/"
    return folder if folder in CASE_GROUPS else None


def original_measurement(inputs,wait_ref):
    path=wait_ref["path"]
    directory=path.rsplit("/",1)[0]+"/"
    folder=directory if directory in STREAMS else benchmark_folder(path) or CROSS.rsplit("/",1)[0]+"/"
    prefix,wait,start,intent,measurement=native_observation(inputs,wait_ref,folder)
    mode="INDEPENDENT_STREAMED_FULL_CONTENT_COLD" if folder in STREAMS else "ARCHIVED_ONLY"
    need(measurement["physical_limit_bytes"]==RESERVE and measurement["shared_owner_closed"] is True
         and measurement["schema"]=="BOUNDED_SHARED_PAID_ARCHIVED_MAP_OBSERVATION_V1" and measurement["mode"]==mode
         and measurement["new_native_lean_or_lake_heads"]==measurement["parent_recompilations"]==0,"BOUNDED_NATIVE_ARCHIVE_SCOPE")
    if folder in STREAMS:
        name,case,hot_folder,originals,worker,worker_sha,supervisor,supervisor_sha=STREAMS[folder]
        need(prefix==folder+name and intent["case"]==case and intent["deadline_s"]==850,
             "ORIGINAL_REVIEWED_STREAM_CASE")
        dispatch=inputs.value(prefix+".dispatch.json")
        need(dispatch["pid"]==start["supervisor"] and dispatch["creation_filetime"]==start["supervisor_creation"]
             and start["worker"]==measurement["observer"] and intent["supervisor"]==measurement["supervisor"],
             "STREAM_ORIGINAL_DISPATCH")
        for filename,sha,field in (
            (worker,worker_sha,"observer"),(supervisor,supervisor_sha,"supervisor"),
            ("authority02.py",OBSERVERS03["authority02.py"],"authority_gate"),
            ("native_counters.py",OBSERVERS03["native_counters.py"],"counter_code")):
            reviewed_native_source(inputs,folder,filename,sha,measurement[field])
        drivers=CASE_OBSERVERS[hot_folder][0]
        reviewed_native_source(inputs,hot_folder,originals,drivers[originals],measurement["originals_reader"])
        measured_sources(inputs,measurement,hot_folder)
        if folder==STREAM10:
            release_sources(inputs,hot_folder,measurement["provider_sources"])
            manifest=inputs.value(folder+"production_sources.json")
            need(manifest==inputs.bound(measurement["source_manifest"]),"INDEPENDENT_COLD_RELEASE_MANIFEST")
        elif folder in (STREAM08,STREAM09,STREAM11,STREAM12):
            release_sources(inputs,folder,measurement["provider_sources"])
    elif benchmark_folder(path):
        role = prefix[len(folder):]
        cases=CASE_GROUPS[folder]
        need(role in cases and intent["case"]==cases[role] and intent["deadline_s"]==850,
             "EXACT_REVIEWED_NATIVE_CASE")
        dispatch = inputs.value(prefix+".dispatch.json")
        need(dispatch["pid"] == start["supervisor"] and dispatch["creation_filetime"] == start["supervisor_creation"]
             and measurement["observer"] == start["worker"] and measurement["supervisor"] == intent["supervisor"]
             and measurement["authority_gate"]["path"] == folder+"authority02.py", "REAL_SUPERVISOR_DISPATCH")
        drivers,worker,supervisor,observer=CASE_OBSERVERS[folder]
        for name,sha in drivers.items():
            path = folder+name
            inputs.raw(path,{"path":path,"sha256":sha})
        for n,binding in ((worker,measurement["observer"]),(supervisor,measurement["supervisor"]),
                          ("authority02.py",measurement["authority_gate"])):
            need(binding == inputs.files[folder+n],"REVIEWED_CASE_SOURCE_IDENTITY")
        measured_sources(inputs,measurement,folder)
        if observer:
            need(measurement["formal_observer"]==inputs.files[folder+observer],"ACTUAL_RETAINED_OBSERVER_SOURCE")
            release_sources(inputs,folder,measurement["provider_sources"])
        physical = measurement["production_sql"]
        schema, = inputs.query(SQL_BUILD_INDEX,("idx_events_build",))
        need(schema["sql"] == "CREATE INDEX idx_events_build ON events(build_id)" and
             any(r["name"]=="idx_events_build" and r["partial"]==0 for r in physical["indexes"]) and
             any(r["detail"]=="SEARCH events USING INDEX idx_events_build (build_id=?)" for r in physical["pass_query_plan"]),
             "REAL_BUILD_EVENT_INDEX_AND_PLAN")
    else:
        observed_driver(inputs,start["worker"],"bench_final.py")
        observed_driver(inputs,intent["supervisor"],"finite_final.py")
        versions(inputs,list(measurement["provider_sources"].values()), [
            "tools/coordinator/"+name+".py" for name in ("bounded_paid_input_batch_r122","builds","scoped_leaf_producer_r12",
                "scoped_paid_windows_change_bindings_r12","performance_resource_scheduling_r122")])
    if folder in (MEASURE07,STREAM12):
        measured_native_resources(inputs,prefix,wait,start)
    return prefix,wait,start,measurement


def archived_measurement(inputs, wait_ref, baselines, cold_ref=None, *, parent_membership=None):
    prefix,wait,start,measurement = original_measurement(inputs,wait_ref)
    parent, child, consumer = measurement["originals"]
    first, second, simple = [original_entry(inputs,r) for r in (parent,child,consumer)]
    # The paid consumer may be an ordinary LEAN_FILE with no module.before.
    need(first and second and simple is None and parent["pass"] < consumer["grant"] < consumer["pass"] < child["grant"]
         and second["inputs"]["parent"]["build_id"] == parent["id"] and second["inputs"]["b1"]["build_id"] == consumer["id"],
         "CANONICAL_PARENT_CONSUMER_NEXT_GRANT")
    consumer_source = inputs.raw(consumer["target"]).decode("utf-8-sig")
    need("import "+parent["target"][:-5].replace("/",".") in [s.strip() for s in consumer_source.splitlines()],
         "DIRECT_ACTUAL_CONSUMER_SOURCE")
    def members(before):
        setup = inputs.bound(before["setup_snapshot"])
        return {str(Path(x)) for groups in setup["importArts"].values() for group in groups for x in group}
    a,b = members(first),members(second)
    delta = measurement["signed_setup_difference"]
    need(set(delta["added"]) == b-a and set(delta["removed"]) == a-b and delta["unchanged"] == len(a&b),
         "SIGNED_SETUP_DELTA")
    phases = measured_phases(inputs,prefix,wait,start,measurement,parent,child,first,second)
    cold = phases["prepare",parent["id"]]
    prepare = phases["prepare",child["id"]]
    finish = phases["finish",child["id"]]
    formal = phases["formal_consumer",parent["id"]]
    checked = formal["counts"]
    need(checked["origin"] == "NEW_NATIVE_LEAF_OUTPUT" and checked["recorded_wait"] == parent["original_native_wait"]
         and checked["non_building_consumer"] is True, "FORMAL_PUBLISHED_CONSUMER_VALIDATION")
    pr,fi,old = prepare["counts"],finish["counts"],cold["counts"]
    root_arg = first["actual_command"][first["actual_command"].index("--setup")+1]
    setup_file = Path(root_arg)
    setup_ref = Path(first["setup_snapshot"]["path"])
    need(setup_file.is_absolute() and tuple(setup_file.parts[-len(setup_ref.parts):]) == setup_ref.parts,
         "ORIGINAL_CANONICAL_SETUP_ROOT")
    original_project = setup_file.parents[len(setup_ref.parts)-1]
    changed = sorted(Path(p).relative_to(original_project).as_posix() for p in b-a)
    diff = pr["changed_path_differential"]
    need(diff["expected"] == diff["actual"] == pr["artifact_opens"] == len(changed) and
         diff["unchanged_opened"] == diff["missing"] == 0 and diff["expected_set_sha256"] ==
         diff["actual_set_sha256"] == canonical_hash(changed), "EXACT_CHANGED_PATH_IDENTITY_SET")
    if pr["physical_new_paths"] is not None:
        need(sorted(pr["physical_new_paths"]) == changed, "PHYSICAL_OPENED_PATHS")
    need(checked["artifact_opens"] == 0 and checked["replayed_callback"] is needs_callback(first)
         and (checked["held_row_hits"] >= first["artifact_map"]["files"] if checked["replayed_callback"] else checked["held_row_hits"] == 0)
         and fi["whole_map_hits"] == (0 if needs_callback(second) else 1), "FORMAL_CONSUMER_CALLBACK_AND_PHYSICAL_WORK")
    for counter in (pr,fi):
        need(counter["old_directory_rebind_visits"] == counter["core_directory_scans"] == 0
             and 0 < counter["root_anchor_checks"] < second["artifact_map"]["files"]
             and counter["initial_epoch"] == counter["journal_epoch"] and counter["initial_usn"] <= counter["ending_usn"],
             "ORDINARY_NAMESPACE_COMPLEXITY_OR_JOURNAL_DRIFT")
    need(old["artifact_opens"] == first["artifact_map"]["files"] and pr["complete_map"] == fi["complete_map"] == second["artifact_map"]
         and pr["journal_epoch"] == fi["journal_epoch"] == old["journal_epoch"] and old["ending_usn"] <= pr["ending_usn"] <= fi["ending_usn"]
         and pr["artifact_opens"] <= len(b-a) and fi["artifact_opens"] == 0
         and pr["physical_new_path_count"] == pr["artifact_opens"] and fi["physical_new_path_count"] == 0
         and pr["held_row_hits"] + pr["whole_map_hits"] > 0 and fi["held_row_hits"] + fi["whole_map_hits"] > 0
         and pr["namespace_rebound_file_handles"] <= len(b-a) and fi["namespace_rebound_file_handles"] == 0
         and pr["artifact_hashed_bytes"] < second["artifact_map"]["bytes"] and fi["artifact_hashed_bytes"] == 0,
         "HOT_PATH_REOPENED_REBOUND_OR_HASHED_FULL_GRAPH")
    if benchmark_folder(wait_ref["path"]) in (MEASURE06,MEASURE07):
        for (phase,bid),item in phases.items():
            expected_opens=(len(changed) if phase=="prepare" and bid==child["id"] else
                            item["canonical"]["files"] if phase in ("prepare","independent_cold_baseline") else 0)
            verify_separate_file_guards(item["counts"],expected_opens,with_contents=True)
    comparator = phases.get(("independent_cold_baseline",child["id"]))
    folder=benchmark_folder(wait_ref["path"])
    if folder:
        if prefix==folder+LARGE_CASE[folder]:
            paths=COLD_WAITS[folder]
            need(comparator is None and cold_ref and cold_ref["path"] in paths,
                 "SEPARATE_ORIGINAL_LARGE_COLD_WAIT_REQUIRED")
            cp,cw,cs,cr = original_measurement(inputs,cold_ref)
            need(cr["originals"]==measurement["originals"] and cr["provider_sources"]==measurement["provider_sources"]
                 and cr["production_sql"]==measurement["production_sql"]
                 and cw["supervisor_creation"]>wait["supervisor_creation"] and cs["creation_filetime"]>start["creation_filetime"]
                 and cs["utc_ns"]>start["utc_ns"],"UNRELATED_OR_OVERLAPPING_COLD_JOB")
            cold_phases=measured_phases(inputs,cp,cw,cs,cr,parent,child,first,second)
            need(set(cold_phases)=={("independent_cold_baseline",child["id"])},"WHOLE_SEPARATE_COLD_STEP_ONLY")
            comparator=cold_phases["independent_cold_baseline",child["id"]]
            if cp.rsplit("/",1)[0]+"/" in STREAMS:
                if folder in (MEASURE06,MEASURE07):
                    verify_separate_file_guards(comparator["counts"],second["artifact_map"]["files"],with_contents=False)
                if parent_membership is not None:
                    need(folder in (MEASURE06,MEASURE07) and not (a-b),"ORIGINAL_PARENT_MAP_RECONSTRUCTION_SCOPE")
                    parent_membership.update(signed=first["artifact_map"],added=b-a)
                streamed_cold(inputs,cp,cr,cs,wait_ref,comparator,original_project,second,parent_membership=parent_membership)
            else:
                need(cr["signed_setup_difference"]==measurement["signed_setup_difference"],"UNRELATED_COLD_SETUP")
            need(measurement["after_all_close"]["wall_ns"] < comparator["before"]["wall_ns"],"COLD_STARTED_BEFORE_HOT_RELEASE")
        else:
            need(cold_ref is None and comparator is not None,"INDEPENDENT_SAME_TARGET_COLD_BASELINE_REQUIRED")
    if comparator is not None:
        count = comparator["counts"]
        need(count["complete_map"] == comparator["canonical"] == second["artifact_map"] and comparator["setup"]==second["setup_snapshot"]
             and count["artifact_opens"] == second["artifact_map"]["files"]
             and (count["original_full_hash_observations"] if cold_ref and cold_ref["path"].rsplit("/",1)[0]+"/" in STREAMS
                  else count["physical_new_path_count"]) == count["artifact_opens"]
             and comparator["io"][3] >= count["artifact_hashed_bytes"] == second["artifact_map"]["bytes"] and count["held_row_hits"] == count["whole_map_hits"] == 0,
             "COLD_COMPARATOR_COVERAGE")
        baseline_wall = comparator["wall_s"]
    else:
        base = baselines.get(child["id"])
        need(base is not None, "MEASURED_SAME_TARGET_BASELINE_REQUIRED")
        baseline_wall = next(p["wall_seconds"] for p in base["baseline"]["phases"] if p["name"] == "prepare")
    need(prepare["wall_s"] + finish["wall_s"] + formal["wall_s"] < baseline_wall
         and pr["artifact_opens"] < second["artifact_map"]["files"]/2, "NO_AGGREGATE_MEASURED_HOT_IMPROVEMENT")
    verify_native_hot_work(comparator or cold,(prepare,finish,formal))
    return parent["id"],consumer["id"],child["id"]


def verify_separate_file_guards(counts,content_opens,*,with_contents):
    """Authenticate both native FILE_OBJECT openings, including the held object's path."""
    guards=content_opens if with_contents else 0
    fields=("file_guard_opens","file_guard_open_attempts","artifact_opens","content_and_file_guard_opens")
    need(all(unsigned(counts[key]) for key in fields) and
         counts["artifact_opens"]==content_opens and counts["file_guard_open_attempts"]==counts["file_guard_opens"]==guards and
         counts["content_and_file_guard_opens"]==content_opens+guards,"PHYSICAL_CONTENT_AND_GUARD_OPENS")
    paths=counts["file_guard_open_paths"]
    path_digest=counts["file_guard_open_paths_sha256"]
    if guards:
        need(counts["physical_new_path_count"]==guards and paths==counts["physical_new_paths"] and
             path_digest==counts["physical_new_paths_sha256"] and re.fullmatch("[0-9a-f]{64}",path_digest),
             "GUARD_AND_CONTENT_PATH_IDENTITIES")
    if guards<=128:
        need(type(paths) is list and len(paths)==len(set(paths))==guards and canonical_hash(paths)==path_digest,
             "ORIGINAL_GUARDED_PATH_DIFFERENTIAL")
    else:
        need(paths is None,"ORIGINAL_FULL_GUARD_SET_HASH")


def streamed_cold(inputs,prefix,doc,start,hot_ref,phase,project,second,*,parent_membership=None):
    count=phase["counts"]
    metrics=count["reader_metrics"]
    failed=doc["retained_reader_failed_wait"]
    if prefix==STREAM10+"pair_large_stream10":
        retired=doc["retired_hot_attempt_wait"]
        hot_path=MEASURE05+"pair_large05"
        need(retired["path"]==hot_path+".wait.json" and
             retired["sha256"]=="9bc65d811e08197dc8379ddd114fcba5f6f5614c13173dc239cf00d836fb728d" and
             "paired_hot_wait" not in doc,"AUTHENTIC_PRIOR_RETIRED_HOT_ATTEMPT")
        past=inputs.bound(retired)
        result=inputs.bound(past["result"])
        original=inputs.bound(past["original_wait"])
        launch=inputs.bound(original["original_start"])
        need(past["owned_job_quiescent"] is True and past["job_quiescence_status"]=="VERIFIED" and
             past["native_exit_code"]==past["actual_child_exit_code"]==original["actual_child_exit_code"]==result["rc"]==2 and
             not result["phases"] and result["error"].endswith("PAID_SCAN_RESOURCE_DEFERRED:PHYSICAL_RESERVE\n") and
             all(past[k]==original[k]==launch[k] for k in ("pid","creation_filetime","supervisor","supervisor_creation")) and
             launch["utc_ns"]<start["utc_ns"] and original["creation_filetime"]<start["supervisor_creation"] and
             result["source_manifest"]==doc["source_manifest"] and result["provider_sources"]==doc["provider_sources"] and
             result["originals"]==doc["originals"],"UNSETTLED_OR_UNRELATED_RETIRED_HOT_ATTEMPT")
    else:
        need(doc["paired_hot_wait"]==hot_ref,"ORIGINAL_PAIRED_HOT_WAIT")
    need(failed["path"]==MEASURE03+"pair_large_cold03.wait.json"
         and failed["sha256"]=="67683b26ec066fa6a4f5fa0570a54cad97c869dc629ad646f05b7a289edd9724",
         "ORIGINAL_FAILED_RETAINED_COLD_REQUIRED")
    fw=inputs.bound(failed)
    fo=inputs.bound(fw["original_wait"])
    fs=inputs.bound(fo["original_start"])
    need(fw["native_exit_code"]==fo["actual_child_exit_code"]==fw["actual_child_exit_code"]==1 and fw["result"] is None
         and fw["stop_reason"]=="PHYSICAL_RESERVE" and fw["owned_job_quiescent"] is True and fw["minimum_physical_available"]<RESERVE
         and all(fw[k]==fo[k]==fs[k] for k in ("pid","creation_filetime","supervisor","supervisor_creation"))
         and max(fs["creation_filetime"],fs["supervisor_creation"])<start["supervisor_creation"]<start["creation_filetime"],
         "UNVERIFIED_COLD_FAILURE_OR_OVERLAPPING_JOBS")
    previous=PROVIDER_ROOT+"stream05/pair_large_stream05.wait.json"
    stopped=inputs.value(previous,{"path":previous,"sha256":"442d9553b3d23f0dac87fef02e25bf1e78e002f3448a5feccb4343271f9af74a"})
    need(stopped["native_exit_code"]==stopped["actual_child_exit_code"]==2 and stopped["owned_job_quiescent"] is True
         and stopped["creation_filetime"]<start["supervisor_creation"],"UNSETTLED_FAILED_STREAM_PREFLIGHT")
    selected=doc["original_selected_profile"]
    captured=doc["redirected_optional_profile"]
    need(selected=={"build_id":phase["bid"],"target":second["job"]["validated_target"],"phase":"consumer","setup":phase["setup"]}
         and captured["scope"]==selected and captured["map"]==second["artifact_map"] and captured["reader"]==metrics
         and captured["source"]==doc["provider_sources"]["scoped_paid_windows_change_bindings_r12.py"]
         and count["held_row_hits"]==count["whole_map_hits"]==count["retained_inputs"]==metrics["verified_close_hits"]==metrics["unsealable"]==0
         and metrics["open_count"]==count["artifact_opens"]==second["artifact_map"]["files"]
         and metrics["hashed_bytes"]==count["artifact_hashed_bytes"]==second["artifact_map"]["bytes"],"STREAM_MUST_FULLY_HASH_COLD")
    ref=count["full_rows"]
    need(ref["path"]==prefix+".full_rows.jsonl.gz","ORIGINAL_COLD_ROW_ATTACHMENT")
    verify_stream_rows(inputs.raw(ref["path"],ref),second["artifact_map"],count,project,parent_membership=parent_membership)


def paid_residual_bindings(inputs,*,all_original_outputs=None):
    # Immutable baseline subjects, including old ordinary output formats. Only
    # original successful native grants establish ownership of a particular ref.
    path=PROVIDER_ROOT+"residual_paid_output_breakdown.json"
    baseline=inputs.value(path,{"path":path,"sha256":"10ee077b4ac75efa7faeba36bcbc37897073afdc551dad19805ea94a8498cb50"})
    old=inputs.bound(baseline["raw"])
    paid=set()
    for bid,record in baseline["original_pass_bindings"].items():
        need(inputs.query(SQL_PAID_PASSES,(bid,))==[{"event_id":record["pass_event"]}],"UNIQUE_ORIGINAL_PAID_PASS_REQUIRED")
        row,ack=inputs.event(record["pass_event"],"BUILD_PASS")
        output=inputs.bound(record["binding"])
        wait=inputs.bound(record["original_native_wait"])
        need(row["build_id"]==output["build_id"]==bid and ack["ordinary_module_artifact_observation"]["binding"]==record["binding"]
             and ack["ordinary_lean_original_wait"]==output["original_wait"]==record["original_native_wait"]
             and wait["basis"]=="ORIGINAL_POPEN_WAIT" and wait["actual_child_exit_code"]==0,"UNPAID_PARENT_OUTPUT_IDENTITY")
        refs=[output[k] for k in ("setup_snapshot","stage","output") if k in output]
        refs.extend(x["binding"] for x in output.get("outputs",{}).values() if x["state"]=="PRESENT")
        if all_original_outputs is not None:
            all_original_outputs.update((r["path"],r["bytes"],r["sha256"]) for r in refs)
        paid.update((r["path"],r["bytes"],r["sha256"]) for r in refs if r["path"].endswith(("setup.json",".olean")))
    observed={(r["path"],r["bytes"],r["sha256"]):r for r in old["successful_original_file_reads"]}
    subject=paid.intersection(observed)
    first=sum(x[1] for x in subject)
    repeated=sum(observed[x]["repeated_read_bytes"] for x in subject)
    need(first>0 and repeated==2947278119 and old["target"]=="B-20261121T083236Z-b52b8d3d","ORIGINAL_PAID_REPETITION_BASELINE")
    return paid,first,repeated


def verify_residual(inputs,ref,hot):
    path=ref["path"]
    need(re.fullmatch(r"work/session/R12-20261119/[a-z0-9-]+/finalprofile[0-9]+/provenance_residual[0-9]+\.wait\.json",path),
         "SOURCE_BOUND_NATIVE_METADATA_AUDIT_REQUIRED")
    folder=path.rsplit("/",1)[0]+"/"
    prefix,wait,start,intent,doc=native_observation(inputs,ref,folder)
    dispatch=inputs.value(prefix+".dispatch.json")
    need(dispatch["pid"]==start["supervisor"] and dispatch["creation_filetime"]==start["supervisor_creation"]
         and doc["observer"]==start["worker"] and doc["supervisor"]==intent["supervisor"]
         and intent["case"]==1 and intent["deadline_s"]==300,"ORIGINAL_RESIDUAL_SUPERVISOR")
    for name,h,r in (("residual_final.py","3510b4873871fef3185f36fa6c56ef6bb801c34fe8b5ce3f0ca0e7740b7d655c",doc["observer"]),
                     ("finite_residual.py","866ed461905d816dfdc3ccb127d759e4dd97925da44078b3ed29c0808c0636dd",doc["supervisor"]),
                     ("native_counters.py",OBSERVERS03["native_counters.py"],doc["counter_code"])):
        reviewed_native_source(inputs,folder,name,h,r)
    inputs.raw(folder+"authority02.py",{"path":folder+"authority02.py","sha256":OBSERVERS03["authority02.py"]})
    parent=hot["originals"][0]
    before=original_entry(inputs,parent)
    source=doc["source_before"]
    need(doc["schema"]=="PAID_PUBLICATION_METADATA_ATTRIBUTION_V1" and doc["target"]==parent["id"]
         and doc["native_builds"]==doc["native_map_invocations"]==0 and doc["returned_original_map"]==before["artifact_map"]
         and doc["original"]=={"pass_event":parent["pass"],"expected":{"build_id":parent["id"],"output":parent["output"]},
                               "wait":parent["original_native_wait"],"before":parent["before"],"publication":parent["publication"]}
         and source==doc["source_after"]==hot["provider_sources"]==hot["provider_sources_after"]
         and inputs.value(folder+"production_sources.json")=={n:r["sha256"] for n,r in source.items()},"RESIDUAL_WORKLOAD_OR_VERSION")
    versions(inputs,list(source.values()),["tools/coordinator/"+n+".py" for n in SOURCES03])
    inputs.raw(prefix+".pstats",doc["pstats"])
    a,b=doc["start"],doc["finish"]
    need(doc["wall_s"]==(b["wall_ns"]-a["wall_ns"])/1e9>0 and doc["cpu_s"]==(b["cpu_ns"]-a["cpu_ns"])/1e9>0
         and len(a["io"])==len(b["io"])==len(doc["io"])==len(wait["native"]["io"])==6
         and doc["io"]==[y-x for x,y in zip(a["io"],b["io"])]
         and all(0<=x<=y<=z for x,y,z in zip(a["io"],b["io"],wait["native"]["io"]))
         and b["cpu_ns"]<=(wait["native"]["kernel_cpu_s"]+wait["native"]["user_cpu_s"])*1e9
         and min(a["physical_available"],b["physical_available"])>=RESERVE
         and doc["target"] in doc["exclusive_by_node"] and doc["registered_read_scopes"] and doc["setup_read_checks"],
         "ORIGINAL_NATIVE_METADATA_TIMING_OR_COVERAGE")
    paid,unique_bytes,old_repeat=paid_residual_bindings(inputs)
    groups=residual_rows(doc,paid)
    repeated=sum(v[1] for v in groups.values())
    # The baseline establishes the bytes in one complete pass over these
    # distinct paid subjects. Limited dynamic rechecks fit below one pass.
    need(repeated<unique_bytes<old_repeat,"REPEATED_SAME_VERSION_PAID_PARENT_CONTENT:"+json.dumps(
        {"paid_repeated_bytes":repeated,"one_distinct_paid_pass_bytes":unique_bytes,"groups":groups},sort_keys=True))
    return {"target":doc["target"],"paid_repeat_observed":repeated,"unique_paid_bytes":unique_bytes}


def retained_formal(inputs,hot,hot_ref,trace_ref,*,parent_membership=None):
    measured=benchmark_folder(hot_ref["path"])
    need(measured in (WAVE,MEASURE05,MEASURE06,MEASURE07),"REVIEWED_RETAINED_FORMAL_FOLDER")
    folder=measured+LARGE_CASE[measured]
    need(hot_ref["path"]==folder+".wait.json","ORIGINAL_RETAINED_LARGE_WAIT")
    need(trace_ref==hot["separate_formal_input_diagnostic"] and trace_ref["path"]==folder+".formal_diagnostic.complete.json",
         "ORIGINAL_OWNER_RETAINED_FORMAL_CAPTURE")
    trace=inputs.bound(trace_ref)
    acquire=inputs.value(folder+".formal_diagnostic.acquired.json")
    wait=inputs.bound(hot_ref)
    parent=hot["originals"][0]
    first=original_entry(inputs,parent)
    formal,=[p for p in hot["phases"] if p["phase"]=="formal_consumer" and p["bid"]==parent["id"]]
    next_prepare,=[p for p in hot["phases"] if p["phase"]=="prepare" and p["bid"]==hot["originals"][1]["id"]]
    counts=formal["counts"]
    owned=acquire["guard"]
    need(trace["schema"]=="FINITE_OWNER_FORMAL_INPUT_READS_V1" and trace["source"]==hot["formal_observer"]
         and trace["build_id"]==acquire["bid"]==parent["id"] and trace["original"]==acquire["original"]==parent
         and trace["original_wait"]==counts["recorded_wait"]==parent["original_native_wait"]
         and trace["canonical"]==formal["canonical"]==first["artifact_map"] and counts["observer_hooks"] is False
         and counts["artifact_opens"]==0 and trace["ordinary_production_formal"]==formal
         and owned==counts["guard_on_return"]==trace["guard_on_entry"] and trace["guard_on_return"]["files"]==owned["files"]
         and re.fullmatch("[0-9a-f]{48}",trace["batch_group"])
         and trace["pid"]==acquire["pid"]==wait["pid"]==owned["pid"] and
         trace["creation_filetime"]==acquire["creation_filetime"]==wait["creation_filetime"] and
         owned["files"]>=first["artifact_map"]["files"] and owned["journal_epoch"]>0,
         "SAME_ORIGINAL_GUARD_AND_AUTHENTIC_FORMAL_CONSUMER")
    for state in (counts["guard_on_entry"],trace["guard_on_return"]):
        need(all(state[k]==owned[k] for k in ("pid","files","journal_epoch","cold_opens")) and state["cursor"]>=0,
             "RETAINED_OWNER_LOST_BETWEEN_FORMAL_CALLS")
    a,b=trace["native_before"],trace["native_after"]
    need(acquire["start"]==a and formal["after"]["wall_ns"]<=a["wall_ns"]<b["wall_ns"]<=next_prepare["before"]["wall_ns"]
         and trace["wall_s"]==(b["wall_ns"]-a["wall_ns"])/1e9 and trace["cpu_s"]==(b["cpu_ns"]-a["cpu_ns"])/1e9
         and min(a["physical_available"],b["physical_available"])>=RESERVE
         and len(a["io"])==len(b["io"])==len(trace["io"])==6
         and trace["io"]==[y-x for x,y in zip(a["io"],b["io"])]
         and formal["after"]["cpu_ns"]<=a["cpu_ns"]<=b["cpu_ns"]<=next_prepare["before"]["cpu_ns"]
         and all(m<=x<=y<=n for m,x,y,n in zip(formal["after"]["io"],a["io"],b["io"],next_prepare["before"]["io"]))
         and all(0<=x<=s<=t<=y<=z for x,s,t,y,z in zip(a["io"],trace["pre"],trace["post"],b["io"],wait["native"]["io"])),
         "ORIGINAL_SEPARATE_NATIVE_MACHINE_INTERVAL")
    normal=counts["publication_input_scopes"]
    active=trace["active_inputs"]
    need(normal and len(active)>len(normal) and active[:len(normal)]==normal,"FORMAL_AND_RETAINED_ORDINARY_PROOF_SCOPES")
    measured_ordinary=trace["ordinary_original_invocations"]
    for scope in (normal[-1],active[-1]):
        checks=scope["ordinary_record_reads"]
        borrowed=[scope[k] for k in ("borrowed_paths","borrowed_hits","borrowed_bytes")]
        guard=scope["inputs"]
        need(scope["original_build_id"]==parent["id"] and all(unsigned(n) for n in borrowed)
             and (borrowed[0]>0 or borrowed[1:]==[0,0]) and guard["verify_calls"]>0 and
             all(hot["provider_sources"][name]["sha256"]==sha for name,sha in guard["sources"].items())
             and checks["calls"]==checks["cold"]+checks["hits"] and checks["hits"]>0 and checks["final_checks"]>0,
             "CLOSED_ORDINARY_PROOFS_AND_MEASURED_PARENT_READS")
    if measured==MEASURE07:
        proof=original_finish_proof(inputs,parent,first)
        for scope in (normal[-1],active[-1]):
            need(scope["non_simple_finish_proof"]==proof and
                 0<scope["borrowed_paths"]<=scope["borrowed_hits"] and scope["borrowed_bytes"]>0,
                 "MEASURED_GENUINE_PRIOR_FINISH_PROOF_AND_PARENT_FILE_LOANS")
    archived=inputs.value(RESIDUAL02+"provenance_residual02.json",{"path":RESIDUAL02+"provenance_residual02.json",
        "sha256":"88eb74146cc82e4e4d93d5cf37fad32887c7eff166b679c13f098fa0b839ee13"})
    old_visits={Path(row["path"]).name.split(".")[0]:row["calls"] for row in archived["original_file_call_sites"]
                if row["source"]=="theorem_tree_leaf.py.validate_recorded" and row["path"].endswith(".module.before.json")}
    need(measured_ordinary and set(measured_ordinary)<=set(old_visits)
         and all(unsigned(n) and 0<n<=old_visits[bid] for bid,n in measured_ordinary.items())
         and sum(measured_ordinary.values())==active[-1]["ordinary_record_reads"]["cold"],"OBSERVED_ORIGINAL_ORDINARY_INVOCATIONS")
    all_outputs=set() if parent_membership is not None else None
    paid,unique,baseline=paid_residual_bindings(inputs,all_original_outputs=all_outputs)
    repeated,unknown=retained_input_rows(trace,paid)
    # Every unassigned read is conservatively included in the upper bound,
    # also covering setup/teardown activity outside the profile hooks.
    outside=(b["io"][3]-a["io"][3])-(trace["post"][3]-trace["pre"][3])
    sql_reads=0
    if measured in (MEASURE05,MEASURE06,MEASURE07):
        retained_occurrences(trace)
        sql_reads=retained_sql_accounting(trace)
        unknown-=sql_reads
    accounting={"confirmed_repeated_read_bytes":repeated,"unassigned_read_bytes":unknown+outside,
                "one_distinct_paid_pass_bytes":unique,"qualified_disjoint_sql_read_bytes":sql_reads}
    if parent_membership is not None:
        classes,facets=paid_membership_costs(trace,all_outputs,parent_membership["members"])
        accounting["signed_output_and_held_map_classes"]=classes
        accounting["signed_output_file_types"]=facets
        accounting["preceding_guarded_map"]=parent_membership["signed"]
        accounting["signed_original_output_bindings"]=len(all_outputs)
        accounting["observed_distinct_held_bindings"]=len(parent_membership["members"])
    need(repeated<unique<baseline,"MEASURED_REPEATED_PAID_PARENT_CONTENT:"+json.dumps(accounting))
    need(repeated+unknown+outside<unique,"INCOMPLETE_RETAINED_READER_ATTRIBUTION:"+json.dumps(accounting))
    return accounting


def bounded_formal_reads(hot, unique_paid_bytes):
    # The older attribution hook cannot observe independent readers such as
    # fresh_artifact._read_regular. Native phase counters cover them all.
    parent=hot["originals"][0]["id"]
    phase,=[p for p in hot["phases"] if p["phase"]=="formal_consumer" and p["bid"]==parent]
    need(phase["io"][3]<unique_paid_bytes,"FULL_RETAINED_CONSUMER_READER_ATTRIBUTION_REQUIRED")


def cross_grants(inputs, request, pairs):
    ref = request["evidence"]
    need(ref["path"] == MAIN+"cross_grant_observations01.json", "MAIN_CROSS_GRANT_SCOPE")
    report = inputs.commitment(request["event_id"], "R122_MEASURED_CROSS_GRANT_INPUTS", ref)
    observed=verify_cross_report(inputs,report,pairs)
    if observed is not None:
        need(report["original_paid_input_classes"]==observed,"MAIN_ATTESTED_CURRENT_PAID_INPUT_CLASSES")


def verify_cross_report(inputs,report,pairs):
    need(report["schema"] == "R122_CROSS_GRANT_ORIGINAL_OBSERVATIONS_V1", "CROSS_GRANT_SCHEMA")
    waits = report["waits"]
    need(len(waits)==3 and isinstance(waits[0],dict),"THREE_SOURCE_BOUND_BENCHMARKS")
    folder=benchmark_folder(waits[0]["path"])
    need(folder,"SOURCE_QUALIFIED_MEASUREMENT_FOLDER")
    cases=CASE_GROUPS[folder]
    large=LARGE_CASE[folder]
    expected = {folder+n+".wait.json" for n in cases if n!="pair_large_cold03"}
    need(len(waits)==3 and {r["path"] for r in waits}==expected, "CURRENT_THREE_SOURCE_BOUND_BENCHMARKS_REQUIRED")
    membership=None
    large_path=folder+large
    if folder in (MEASURE06,MEASURE07):
        if folder==MEASURE07:
            calibrated_native_resources(inputs)
            record,prior=inputs.event(61949,"PROGRESS")
            need(record["agent"]=="main" and prior["kind"]=="R122_CHECKED_COLD_HANDLE_MEMORY_AND_RETAINED_PAID_INPUTS_V6" and
                 prior["status"]=="PERF_UNPAID" and prior["main_observation"]["path"]==MAIN+"checked_retained_paid_inputs_v6.json" and
                 prior["main_observation"]["sha256"]=="4abb637565030f55bc9c1a567a8865678c5cf16a62e2d169f6ab8f3a42001573",
                 "ORIGINAL_MAIN_PRIOR_PAID_INPUT_REVIEW")
            for key in ("main_observation","independent_observation","job_memory_scope","unaltered_result","provider"):
                inputs.bound(prior[key])
        ref=report["formal_diagnostic"]
        need(ref["path"]==large_path+".formal_diagnostic.complete.json","ORIGINAL_OWNER_RETAINED_FORMAL_CAPTURE")
        trace=inputs.bound(ref)
        need(0<len(trace["rows"])<=32768,"BOUNDED_FORMAL_INPUT_SUBJECTS")
        membership={"candidates":{(r["path"],r["bytes"],r["sha256"]) for r in trace["rows"]}}
    samples=[]
    for w in waits:
        large_wait=w["path"]==large_path+".wait.json"
        samples.append(archived_measurement(inputs,w,pairs,report["independent_cold"] if large_wait else None,
                       parent_membership=membership if large_wait else None))
    need(len(samples) >= 3 and len(set(samples)) == len(samples) and len({x[0] for x in samples}) >= 3 and len({x[2] for x in samples}) >= 3
         and len({x[1] for x in samples}) >= 3, "THREE_DISTINCT_NECESSARY_CROSS_GRANT_SCENARIOS")
    namespace_sources=publication_delta(inputs,report["namespace_publication"],require_current=True)
    hot=inputs.value(folder+large+".json")
    if folder in (WAVE,MEASURE05,MEASURE06,MEASURE07):
        hot_ref=next(r for r in waits if r["path"]==folder+large+".wait.json")
        accounting=retained_formal(inputs,hot,hot_ref,report["formal_diagnostic"],parent_membership=membership)
    else:
        residual=verify_residual(inputs,report["residual_wait"],hot)
        bounded_formal_reads(hot,residual["unique_paid_bytes"])
    provider=hot["provider_sources"]
    need({PARENT_INPUTS,ORDINARY_INPUTS}<={r["path"] for r in provider.values()} and namespace_sources==provider
         and all(inputs.value(r["path"][:-len(".wait.json")]+".json")["provider_sources"]==provider for r in waits),
         "COMPLETE_SAME_SOURCE_PROVIDER_FOR_ALL_SCENARIOS")
    if folder==MEASURE07:
        scope=[r["path"] for r in waits]+[report["independent_cold"]["path"]]
        accounting["native_job_and_process_resources"]={path:inputs.native_resources[path] for path in scope}
    return accounting if membership is not None else None


def publication_delta(inputs, item, *, require_current=False):
    # The historical pair uses two already-present outputs; this separately
    # witnessed NTFS fixture covers the previously absent published name.
    ref = item["evidence"]
    need(ref["path"].startswith(MAIN), "MAIN_PUBLICATION_PROBE")
    observed = inputs.commitment(item["event_id"], "R122_CHECKED_PUBLICATION_NAMESPACE", ref)
    return verify_namespace_wait(inputs,observed,require_current=require_current)


def probed_namespace(inputs,run):
    release_sources(inputs,WAVE,run["provider_sources"])
    pin=APPEND06+"freeze_append06.py"
    inputs.raw(pin,{"path":pin,"sha256":"227e1242bcad546c6e6a2e73e483ce0cb47c6c51752391b8047d38ac1c6c9579"})
    refs=inputs.value(APPEND06+"measurement_release.json")
    need(refs["manifest"]==run["source_manifest"] and refs["worker"]==run["observer"] and refs["supervisor"]==run["supervisor"]
         and refs["original"]==inputs.files[WAVE+"measurement_release.json"] and refs["prior_refusal"]==run["prior_refusal"]
         and run["prior_refusal"]["path"]==APPEND05+"append_fixture04.wait.json" and
         run["prior_refusal"]["sha256"]=="f92d700d26ad9b5589f138807a5e30bb40a80a065cb5f76ccb6ed1350e1fd279",
         "ORIGINAL_NAMESPACE_QUIET_REPLAY_SOURCE")
    verify_namespace_journal(inputs,run)


def verify_namespace_wait(inputs,observed,*,require_current):
    need(observed["schema"] == "R122_NORMAL_PUBLICATION_NAMESPACE_V1", "NAMESPACE_PROBE_SCHEMA")
    path = observed["wait"]["path"]
    folder = CROSS.rsplit("/",1)[0]+"/"
    directory=path.rsplit("/",1)[0]+"/"
    latest=path==APPEND09+"append_fixture08.wait.json"
    handles=path==APPEND08+"append_fixture07.wait.json"
    final=path==APPEND07+"append_fixture06.wait.json"
    probed=path==APPEND06+"append_fixture05.wait.json"
    wave=path==APPEND05+"append_fixture04.wait.json"
    current=wave or probed or latest or handles or final or path==APPEND03+"append_fixture03.wait.json"
    need(current or (not require_current and re.fullmatch(re.escape(folder)+r"append_fixture[0-9]+\.wait\.json",path)),
         "CURRENT_NAMESPACE_SUPERVISOR_WAIT")
    base = path[:-len(".wait.json")]
    wait = inputs.bound(observed["wait"])
    orig = inputs.value(base+".original_wait.json",wait["original_wait"])
    need(wait["native_exit_code"]==wait["actual_child_exit_code"]==orig["actual_child_exit_code"]==0 and wait["stop_reason"] is None,
         "FAILED_OR_INCOMPLETE_NAMESPACE_ORIGINAL_WAIT")
    run = inputs.value(base+".json",wait["result"])
    launch = inputs.value(base+".start.json",orig["original_start"])
    intent = inputs.value(base+".intent.json")
    if current:
        if latest:
            drivers,worker,supervisor=GRANT_APPEND,"append_v7.py","finite_append_v7.py"
        elif handles:
            drivers,worker,supervisor=HANDLE_APPEND,"append_v6.py","finite_append_v6.py"
        elif final:
            drivers,worker,supervisor=FINAL_APPEND,"append_v5.py","finite_append_v5.py"
        elif probed:
            drivers,worker,supervisor=PROBED_APPEND,"append_probed.py","finite_append_new.py"
        elif wave:
            drivers,worker,supervisor=WAVE_APPEND,"append_wave.py","finite_append_wave.py"
        else:
            drivers,worker,supervisor=APPEND_OBSERVERS03,"append_fixture03.py","finite_append03.py"
        for name,sha in drivers.items():
            path = directory+name
            inputs.raw(path,{"path":path,"sha256":sha})
        dispatch = inputs.value(base+".dispatch.json")
        need(intent["case"]==(8 if latest else 7 if handles else 6 if final else 5 if probed else 4) and intent["deadline_s"]==680 and
             run["observer"] == intent["worker"] == inputs.files[directory+worker] and
             run["supervisor"] == intent["supervisor"] == inputs.files[directory+supervisor] and
             dispatch["pid"]==launch["supervisor"] and dispatch["creation_filetime"]==launch["supervisor_creation"],
             "ORIGINAL_FINAL_NAMESPACE_OBSERVER")
        measured_sources(inputs,run,directory)
        if latest:
            measured_native_resources(inputs,base,wait,launch)
        if final or handles or latest:
            release_sources(inputs,directory,run["provider_sources"])
            verify_namespace_journal(inputs,run)
        elif probed:
            probed_namespace(inputs,run)
        elif wave:
            release_sources(inputs,directory,run["provider_sources"])
        policy = "config/coordinator.toml"
        inputs.raw(policy,run["exact_live_resource_policy"])
    else:
        observed_driver(inputs,intent["worker"],"append_fixture02.py")
        observed_driver(inputs,intent["supervisor"],"finite_append02.py")
    for ref in (wait["stdout"],wait["stderr"]):
        inputs.raw(ref["path"],ref)
    need(launch["worker"] == intent["worker"] and launch["single_head"]["limit"] == 2
         and wait["basis"] == orig["basis"] == "ORIGINAL_POPEN_WAIT" and wait["owned_job_quiescent"] is True
         and wait["job_quiescence_status"] == "VERIFIED" and wait["job_member_samples"][-1] == [launch["supervisor"]]
         and wait["stop_reason"] is None and wait["actual_child_exit_code"] == orig["actual_child_exit_code"] == run["rc"] == 0
         and wait["native_exit_code"] == 0 and wait["native"]["creation_filetime"] == launch["creation_filetime"]
         and all(wait[k] == orig[k] == launch[k] for k in ("pid","creation_filetime","supervisor","supervisor_creation"))
         and wait["minimum_physical_available"] >= RESERVE, "NAMESPACE_ORIGINAL_MEASURED_WAIT")
    versions(inputs,list(run["provider_sources"].values()), ["tools/coordinator/"+n+".py" for n in
             ("scoped_leaf_producer_r12","bounded_paid_input_batch_r122","scoped_paid_windows_change_bindings_r12")])
    record = run["raw_publication"]
    phase = {p["phase"]:p for p in run["metrics"]}
    initial = phase["first_prepare"]["counts"]
    changed = phase["next_prepare"]["counts"]
    final = phase["next_finish"]["counts"]
    if handles or latest:
        for name,opens in (("first_prepare",run["expected_old_unchanged"]),("first_finish",0),("next_prepare",1),("next_finish",0)):
            verify_separate_file_guards(phase[name]["counts"],opens,with_contents=True)
    raw = json.dumps(record,indent=2).replace("\n",os.linesep).encode()
    publication = run["fixture_publication_ref"]
    need(run["fixture"] is True and run["before_absent"] is True and run["linked_same_file"] is True and run["closed"] is True
         and record["stage"]["path"] == run["stage"] and record["destination"]["path"] == run["destination"]
         and record["stage"]["sha256"] == record["destination"]["sha256"] and record["schema"] == "ISOLATED_NORMAL_HARDLINK_FIXTURE"
         and publication["sha256"] == digest(raw) and publication["bytes"] == len(raw)
         and run["fixture_commit_event"]["scoped_native_publication"] == publication and
         initial["artifact_opens"] == run["expected_old_unchanged"] >= 1000
         and changed["held_row_hits"] == initial["artifact_opens"] and changed["artifact_opens"] == 1
         and changed["proved_expected_appends"] == 1 and changed["namespace_rebound_file_handles"] == 0
         and changed["old_directory_rebind_visits"] == 0 and changed["core_directory_scans"] == 0
         and 0 < changed["root_anchor_checks"] < initial["artifact_opens"]
         and changed["journal_epoch"] == changed["initial_epoch"] == run["old_epoch"]
         and run["old_floor"] <= run["old_end"] <= changed["ending_usn"] and
         final["artifact_opens"] == final["namespace_rebound_file_handles"] == final["core_directory_scans"] == 0,
         "ORDINARY_PUBLICATION_STILL_VISITS_OLD_GRAPH")
    return run["provider_sources"]


def original_validate(inputs):
    path = MAIN + "verified_complete_l4_validate_baseline01.json"
    signed = inputs.value(path, {"path":path,"sha256":"a94f556d16b4f3f7d23099179eb99c64e79fe6c85c5f6a9a84d9184464295ed8"})
    refs = signed["raw"]
    for ref in (*refs.values(), signed["instrument"]):
        inputs.raw(ref["path"],ref)
    old = inputs.bound(refs["wait.json"])
    elapsed = (io.instant(old["end"]) - io.instant(old["started"])).total_seconds()
    need(old["basis"] == "ORIGINAL_POPEN_WAIT" and old["phase"] == "validate" and old["pre_state"] == "PREPARED"
         and old["state"] == signed["state_after"] == "VALIDATED" and old["transaction"] == signed["transaction"] == TX+"02"
         and old["rc"] == signed["original_native_wait_rc"] == 0 and old["end"] == signed["ended"]
         and old["started"] == signed["started"] and 0 < elapsed == signed["wall_s"] and
         refs["stdout"]["sha256"] == old["stdout_sha256"] and refs["stderr"]["sha256"] == old["stderr_sha256"],
         "COMPLETE_HISTORICAL_VALIDATE_WAIT")
    partial = inputs.value("work/session/R12-20261119/original-l4-same-snapshot-context-reuse/original_validate02_cost_observe02.json")
    need(partial["pid"] == old["pid"] and partial["start"] == old["started"] and partial["observed_original_wait"] is None
         and io.instant(old["started"]) < io.instant(partial["utc"]) < io.instant(old["end"])
         and partial["process_io_counters"]["read_bytes"] == 131925026488
         and partial["process_io_counters"]["read_operations"] == 5256904, "HISTORICAL_MIDRUN_IO_LOWER_BOUND")
    return signed


def l4_closure(inputs, request):
    ref = request["evidence"]
    need(re.fullmatch(re.escape(MAIN) + r"[a-z0-9_]+/measurement\.json", ref["path"]), "MAIN_L4_MEASUREMENT_PATH")
    result = inputs.commitment(request["event_id"], "R122_MEASURED_ORIGINAL_L4", ref)
    return verify_l4_measurement(inputs,ref,result)


def _original_calibration(inputs,folder,sha,sources):
    folder=MAIN+folder+"/"
    path = folder+"measurement.json"
    report = inputs.value(path,{"path":path,"sha256":sha})
    intent = inputs.value(folder+"intent.json")
    launch = inputs.value(folder+"launch.json")
    wait = inputs.value(folder+"original_wait.json",report["original_wait"])
    inputs.raw(folder+"output.log",report["stdout"])
    need(intent["mode"]=="fixture" and intent["command"]==["fixture_exit_23"]
         and report["identity"]==launch["identity"]==wait["identity"] and wait["basis"]=="ORIGINAL_POPEN_WAIT"
         and wait["rc"]==report["native_exit"]==23 and wait["reason"] is None and report["stop_reason"] is None
         and report["quiescent"] is True and report["final_job"]["active"]==0 and report["measured_sources_stable"] is True
         and report["certificate_receipt"] is None and report["min_physical_available"]>=RESERVE
         and len(intent["inputs"])==len(sources) and set(sources)=={r["path"] for r in intent["inputs"]}
         and intent["reserve"]==RESERVE and intent["max_seconds"]==10 and intent["max_job_read_bytes"]==256*1024**2,
         "ORIGINAL_NATIVE_EXIT_CALIBRATION")
    for ref in intent["inputs"]:
        if ref["path"].startswith(MAIN+"measured_l4_command"):
            inputs.raw(ref["path"],ref)


def original_v03_calibration(inputs):
    _original_calibration(inputs,"l4_measured_owner_fixture03","1636b1d777d1d4b18b317b4fbf837d296ac00c6c34b87f79be45504ad4811551",L4_SOURCES03)


def original_v04_calibration(inputs):
    _original_calibration(inputs,"l4_fixture_native04","ce20cd04fb6bf1431714b55fd071dba458af686298c4a870e69663cb91b5898f",L4_SOURCES04)


def original_v05_calibration(inputs):
    _original_calibration(inputs,"l4_fixture_native05","0a5413279909d2b56028575f855947f509818e2e706a6953545724d5999f366f",L4_SOURCES)


def verify_l4_measurement(inputs,ref,result):
    original_v03_calibration(inputs)
    original_v04_calibration(inputs)
    original_v05_calibration(inputs)
    need(re.fullmatch(re.escape(MAIN) + r"[a-z0-9_]+/measurement\.json", ref["path"]), "MAIN_L4_MEASUREMENT_PATH")
    folder = ref["path"].rsplit("/", 1)[0] + "/"
    intent = inputs.value(folder + "intent.json")
    launch = inputs.value(folder + "launch.json")
    wait = inputs.value(folder + "original_wait.json", result["original_wait"])
    trace = [io.exact_json(s) for s in inputs.raw(folder + "samples.jsonl").splitlines() if s.strip()]
    log = inputs.raw(folder + "output.log", result["stdout"]).decode("utf-8-sig")
    txid = TX + "02"
    need(intent["mode"] == "apply" and intent["command"] == ["transaction","--actor","main","apply","--transaction-id",txid]
         and intent["reserve"] == RESERVE and wait["basis"] == "ORIGINAL_POPEN_WAIT" and wait["reason"] is None
         and result["quiescent"] is True and result["measured_sources_stable"] is True
         and result["native_exit"] == wait["rc"] == 0 and result["stop_reason"] is None
         and result["identity"] == launch["identity"] == wait["identity"] and wait["identity"]["pid"] > 0
         and wait["identity"]["creation_filetime"] > 0 and result["min_physical_available"] >= RESERVE
         and trace and all(s["available"] >= RESERVE for s in trace) and "COMMITTED" in log and txid in log,
         "REAL_MAIN_L4_APPLY_WAIT")
    monitor = next((r for r in intent["inputs"] if r["path"]==MAIN+"measured_l4_command05.py"),{})
    need(monitor.get("sha256")=="64bdfbccdffa287afb0cda528b62213742352143a076059b3b9ee6c9c5c70932"
         and any(r["path"]==MAIN+"measured_l4_command04.py" and r["sha256"]==
                 "631697253a73b0bda173a3915007779364403e13c26a06c2e01023633fa6ce0f" for r in intent["inputs"])
         and any(r["path"]==MAIN+"measured_l4_command03.py" and r["sha256"]==
                 "cebb28bf457095f7df8dee2dbe74e59b2e033144f96455f5e4495a2f8796b3b0" for r in intent["inputs"])
         and any(r["path"] == MAIN+"measured_l4_command02.py" and r["sha256"] ==
                 "062c5a29e2499d94bcb22e6f60575990a3987bc9e1884a794a79eb7208ef7788" for r in intent["inputs"])
         and intent["max_seconds"] == 1200 and intent["max_job_read_bytes"] == 48*1024**3,
         "OBSERVED_ORIGINAL_L4_V05_BOUNDED_MONITOR")
    versions(inputs,intent["inputs"],L4_SOURCES)
    prior = inputs.value("work/session/R12-20261119/main/performance_current_readonly24/original_l4_validate02_function_and_os24.json")
    scope = inputs.value("work/session/R12-20261119/main/performance_current_readonly24/original_l4_same_snapshot_measured_scope24.json")
    need(scope["actual_transaction"] == txid and scope["actual_phase"]["sha256"] == prior["original_start"]
         and prior["os_process"]["creation"] == prior["kernel_observed_creation"], "ORIGINAL_L4_MEASURED_BASELINE")
    inputs.bound(scope["actual_phase"])
    original = original_validate(inputs)
    job, limit = result["final_job"], prior["os_process"]
    need(job["active"] == 0 and job["total_processes"] >= 1 and job["peak_job_private"] > 0
         and job["read_bytes"] <= intent["max_job_read_bytes"] and result["elapsed_s"] <= intent["max_seconds"]
         and 0 < job["read_bytes"] < limit["io_read_bytes"] and 0 < job["reads"] < limit["io_reads"]
         and 0 < job["user_s"] + job["kernel_s"] < limit["user_s"] + limit["kernel_s"]
         and 0 < result["elapsed_s"] < original["wall_s"] and
         all(s["read_bytes"] <= job["read_bytes"] and s["reads"] <= job["reads"] for s in trace),
         "BOUNDED_L4_SAME_SNAPSHOT_REUSE")
    frozen_path = MAIN + "prime_shear_l4_02_original_validated.json"
    frozen = inputs.value(frozen_path)
    frozen_ref = dict(inputs.files[frozen_path], path="work/transactions/" + txid + ".json")
    need(frozen_ref == intent["transaction_before"] and frozen["state"] == "VALIDATED"
         and frozen["transaction_id"] == txid, "SAME_ORIGINAL_VALIDATED_INPUT")
    tx = inputs.value("work/transactions/" + txid + ".json", result["transaction_after"])
    for key in ("operations","preconditions","task_id","actor","expected_writes","validated_at","fencing_generation","attempt_id"):
        need(tx[key] == frozen[key], "L4_SIGNED_INPUT_CHANGED:" + key)
    for condition in frozen["preconditions"]:
        name, sha = condition.removeprefix("PATH_SHA256:").rsplit("=",1)
        if name == CONTRACTS:
            inputs.raw(FROZEN_CONTRACTS, {"path":FROZEN_CONTRACTS,"sha256":sha})
        elif name == REGISTRY:
            need(tx["ledger_hash_before"][REGISTRY] == sha, "L4_PREVIOUS_REGISTRY")
        else:
            inputs.raw(name, {"path":name,"sha256":sha})
    receipt = inputs.value("work/receipts/" + txid + ".receipt.json", result["certificate_receipt"])
    op, = tx["operations"]
    need(tx["actor"] == "main" and tx["state"] == receipt["state"] == "COMMITTED"
         and tx["transaction_id"] == receipt["transaction_id"] == txid and tx["record_sha256"] == receipt["record_sha256"]
         and tx["expected_writes"] == receipt["files_changed"] == [REGISTRY]
         and tx["operations_applied"] == receipt["operations_applied"] == ["ACCEPT_BASE_ASSET"]
         and op["op"] == "ACCEPT_BASE_ASSET" and tx["projection_journal_completed"] is True
         and tx["projection_journal_result"]["outcome"] == "COMMITTED"
         and tx["ledger_hash_before"] == receipt["ledger_hash_before"] and tx["ledger_hash_after"] == receipt["ledger_hash_after"],
         "TERMINAL_ATOMIC_CERTIFICATE_RECEIPT")
    # Stage 13's writer decision is independent of the editable filesystem pair.
    decision, = inputs.query("SELECT value FROM meta WHERE key=?", (_commit_decision_key(txid),))
    applied = {k:v for k,v in tx.items() if k not in ("applied_at","ledger_hash_before","ledger_hash_after",
               "receipt","projection_journal_result","projection_journal_completed")}
    applied.update(state="APPLYING",operations_applied=[],files_changed=[],handoff_sha256=frozen.get("handoff_sha256",""))
    need(tx.get("commit_decision_schema") == "SQLITE_COMMIT_RECEIPT_V1" and io.exact_json(decision["value"]) == receipt
         and receipt["record_sha256"] == _applying_record_hash(applied)
         and tx["receipt"] == result["certificate_receipt"]["path"] and tx["task_id"] == receipt["task_id"],
         "L4_SQLITE_COMMIT_DECISION_AND_ORIGINAL_RECORD")
    certificate = op["record"]
    registered = [io.exact_json(line) for line in io.read_bytes(inputs.root, REGISTRY).splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    need(certificate in registered, "CONDITIONAL_CERTIFICATE_NOT_REGISTERED")
    signed = inputs.bound(certificate["acceptance"])
    review = inputs.bound(signed["main_review"])
    semantic = inputs.bound(signed["semantic_dossier"])
    event, body = inputs.event(signed["main_event_id"], "PROGRESS")
    shared = ("asset_id","contract_sha256","snapshot_sha256","statement_track")
    need(all(signed[k] == review[k] == semantic[k] for k in shared) and signed["statement_track"] == "CONDITIONAL"
         and certificate["asset_id"] == signed["asset_id"] == body["asset_id"]
         and event["agent"].lower() == "main" and body["kind"] == "MATH_ASSET_MAIN_REVIEW_V2"
         and body["snapshot_sha256"] == signed["snapshot_sha256"] and body["semantic_dossier"] == signed["semantic_dossier"]
         and review["decision"] == "ACCEPT_EXACT_SCOPE" and review["open_obligations"] == [], "INDEPENDENT_L4_AUTHORITY")
    reviewer = semantic["identities"]["reviewer"]
    authors = semantic["identities"]["authors"]
    claim, _ = inputs.event(reviewer["claim_event_id"], "CLAIM")
    need(authors and reviewer["actor_id"] not in {a["actor_id"] for a in authors}
         and reviewer["actor_id"] == claim["agent"] and reviewer["run_id"] == claim["run_id"] and reviewer["task_id"] == claim["task_id"], "DISTINCT_REVIEWER")
    for name in ("dependency_evidence", "environment_evidence"):
        inputs.bound(signed[name])
    for path, sha in signed["source_bindings"].items():
        inputs.raw(path, {"path":path, "sha256":sha})
    return certificate


# Explicit current engineering route. The transaction alone owns mathematical currentness.
CURRENT_ISSUE_SCHEMA = "R141_CURRENT_ENGINEERING_PERFORMANCE_ISSUE_V1"
CURRENT_PROFILE = "CURRENT_ENGINEERING_V1"
CURRENT_MEASURE_AUTH = "R141_CURRENT_L4_MEASUREMENT_AUTHORIZED"
CURRENT_OBSERVATION_KIND = "R141_MEASURED_CURRENT_L4"
CURRENT_ISSUE_AUTH = "R141_CURRENT_PERFORMANCE_ISSUE_AUTHORIZED"


def current_reference(inputs, path):
    inputs.raw(path)
    return inputs.files[path]


def current_transaction(inputs, reference):
    tx = inputs.bound(reference)
    txid = tx["transaction_id"]
    need(re.fullmatch(r"TX-[A-Za-z0-9._-]+", txid)
         and reference["path"] == "work/transactions/" + txid + ".json", "CURRENT_TRANSACTION_PATH")
    receipt = inputs.value("work/receipts/" + txid + ".receipt.json")
    op, = tx["operations"]
    need(tx["actor"] == "main" and tx["state"] == receipt["state"] == "COMMITTED"
         and tx["transaction_id"] == receipt["transaction_id"]
         and tx["task_id"] == receipt["task_id"]
         and tx["record_sha256"] == receipt["record_sha256"]
         and tx["expected_writes"] == [REGISTRY]
         and tx["operations_applied"] == receipt["operations_applied"] == ["ACCEPT_BASE_ASSET"]
         and op["op"] == "ACCEPT_BASE_ASSET"
         and op["record"]["schema"] == "MATH_ASSET_ACCEPTANCE_V2"
         and op["record"]["profile"] == "CURRENT_MATH_ASSET_V2"
         and tx["projection_journal_completed"] is True
         and tx["projection_journal_result"]["outcome"] == "COMMITTED"
         and tx["ledger_hash_before"] == receipt["ledger_hash_before"]
         and tx["ledger_hash_after"] == receipt["ledger_hash_after"], "CURRENT_COMMITTED_L4_RECEIPT")
    decision, = inputs.query("SELECT value FROM meta WHERE key=?", (_commit_decision_key(txid),))
    need(tx["commit_decision_schema"] == "SQLITE_COMMIT_RECEIPT_V1"
         and io.exact_json(decision["value"]) == receipt
         and tx["receipt"] == "work/receipts/" + txid + ".receipt.json", "CURRENT_SQLITE_DECISION")
    inputs.bound(op["record"]["acceptance"])
    return tx, receipt


def current_measurement_request(inputs, payload):
    current_records.exact(payload, {"authorization_event", "request"}, "CURRENT_MEASURE_AUTHORIZATION")
    request = inputs.commitment(payload["authorization_event"], CURRENT_MEASURE_AUTH, payload["request"])
    current_records.exact(request, {"schema", "original_transaction", "prepared_transaction", "output"},
                          "CURRENT_MEASURE_REQUEST")
    need(request["schema"] == current_records.CURRENT_MEASURE_SCHEMA, "CURRENT_MEASURE_SCHEMA")
    original, _receipt = current_transaction(inputs, request["original_transaction"])
    prepared = inputs.bound(request["prepared_transaction"])
    need(prepared["state"] == "PREPARED" and prepared["actor"] == "main"
         and prepared["transaction_id"] != original["transaction_id"]
         and request["prepared_transaction"]["path"] ==
             "work/transactions/" + prepared["transaction_id"] + ".json"
         and prepared["operations"] == original["operations"]
         and prepared["expected_writes"] == [REGISTRY]
         and not prepared.get("l4_checked_inputs")
         and not prepared.get("operations_applied")
         and not prepared.get("receipt"), "CURRENT_FRESH_SAME_L4_REQUIRED")
    registry = inputs.raw(REGISTRY)
    certificate = prepared["operations"][0]["record"]
    rows = [io.exact_json(x) for x in registry.splitlines() if x.strip() and not x.lstrip().startswith(b"#")]
    need([x for x in rows if x.get("asset_id") == certificate["asset_id"]] == [certificate],
         "CURRENT_IDEMPOTENT_CERTIFICATE_REQUIRED")
    preservation = [request["original_transaction"], inputs.files[REGISTRY], inputs.files[certificate["acceptance"]["path"]]]
    predicates = {"PATH_SHA256:" + x["path"] + "=" + x["sha256"] for x in preservation}
    need(predicates <= set(prepared["preconditions"]) and predicates <= set(prepared["postconditions"]),
         "CURRENT_ORIGINAL_AND_REGISTRY_PRESERVATION")
    authorization, _ = inputs.event(payload["authorization_event"], "PROGRESS")
    task = inputs.conn.execute("SELECT * FROM tasks WHERE task_id=?", (prepared["task_id"],)).fetchone()
    need(task is not None, "CURRENT_MEASUREMENT_TASK")
    task = dict(task)
    card = io.exact_json(task["jsonl_raw"])
    folder = request["output"]
    need(type(folder) is str and re.fullmatch(r"work/session/[A-Za-z0-9._/-]+", folder)
         and ".." not in folder.split("/") and not folder.endswith("/")
         and task["state"] == "RUNNING" and authorization["task_id"] == prepared["task_id"]
         and authorization["run_id"] == task["owner_run_id"] and authorization["run_id"]
         and any(folder.startswith(scope.rstrip("/") + "/") for scope in card["write_set"] if scope.endswith("/")),
         "CURRENT_AUTHORIZED_TASK_OUTPUT")
    io._plain(inputs.root, folder, existing=False)
    need(not (inputs.root / folder).exists(), "CURRENT_MEASUREMENT_ALREADY_EXISTS")
    return dict(request, transaction_id=prepared["transaction_id"], authorization=payload,
                registry_before=inputs.files[REGISTRY]), prepared


def produce_current_measurement(root, conn, payload):
    inputs = current_records.Inputs(root, conn)
    specification, _prepared = current_measurement_request(inputs, payload)
    # The sole Main publisher owns the actual retained source interval.
    sources = current_records.current_source_vector(root)
    observed = current_records.observe_current_transaction(root, specification, sources)
    need(observed["failure"] is None and observed["actual_exit"] == 0, "CURRENT_MEASUREMENT_CHILD_FAILED")
    check = current_records.Inputs(root, conn)
    request = check.commitment(payload["authorization_event"], CURRENT_MEASURE_AUTH, payload["request"])
    original, _ = current_transaction(check, request["original_transaction"])
    tx_path = "work/transactions/" + specification["transaction_id"] + ".json"
    tx_ref = current_reference(check, tx_path)
    tx, _ = current_transaction(check, tx_ref)
    folder = specification["output"]
    files = {name: current_reference(check, folder + "/" + name) for name in
             ("intent.json", "sources.json", "prepared.json", "registry-before.jsonl", "original_wait.json", "child-before.json",
              "child-after.json", "child-result.json", "transaction.prof", "stdout.txt", "stderr.txt") +
             (("policy-before.toml",) if sources["schema"] == current_records.CURRENT_SOURCE_SCHEMA else ())}
    need(tx["operations"] == original["operations"] and tx["l4_checked_inputs"] == original["l4_checked_inputs"]
         and tx["ledger_hash_before"] == tx["ledger_hash_after"]
         and tx["files_changed"] == [], "CURRENT_IDEMPOTENT_SUBMISSION_CHANGED")
    check.raw(REGISTRY, inputs.files[REGISTRY])
    body = {"schema": current_records.CURRENT_OBSERVATION_SCHEMA, "authorization": payload,
            "original_transaction": request["original_transaction"], "transaction": tx_ref, "files": files,
            "registry": files["registry-before.jsonl"], "source_handles_closed": False,
            "scope": "Complete validation and idempotent writer commit; registry bytes unchanged",
            "mathematical_authority": False}
    return body


def current_original_wait(report):
    before, after = report["identity_before"], report["identity_after"]
    need(report["schema"] == current_records.CURRENT_OBSERVATION_SCHEMA and report["failure"] is None
         and report["actual_exit"] == 0 and report["terminated_member_pids"] == []
         and report["mathematical_authority"] is False, "CURRENT_WAIT_FAILED")
    pid = before["pid_before"]
    try:
        _current_native.validate_current_terminal_identity(before, after, report["retained_interval"],
                                                           pid=pid, returncode=0, image=sys.executable)
    except _current_native.ResourceError:
        need(False, "CURRENT_ORIGINAL_PROCESS_IDENTITY")
    process = report["process"]
    need(process["creation_filetime"] == after["creation_filetime_before"]
         and process["exit_filetime"] >= process["creation_filetime"]
         and all(unsigned(process[k]) for k in ("kernel_100ns", "user_100ns", "peak_working_set_bytes", "peak_commit_bytes"))
         and process["peak_working_set_bytes"] > 0 and process["peak_commit_bytes"] > 0
         and all(unsigned(v) for v in process["io"].values())
         and process["io"]["reads"] > 0 and process["io"]["read_bytes"] > 0, "CURRENT_ORIGINAL_PROCESS_COUNTERS")
    started = io.instant(report["started_at"]).timestamp()
    finished = io.instant(report["finished_at"]).timestamp()
    created = (process["creation_filetime"] - 116444736000000000) / 10**7
    exited = (process["exit_filetime"] - 116444736000000000) / 10**7
    need(type(report["elapsed_seconds"]) in (int, float) and 0 < report["elapsed_seconds"] < float("inf")
         and started <= created <= exited <= finished and finished > started, "CURRENT_MEASURED_INTERVAL")
    job = report["job"]
    need(job["scope"] == "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS"
         and job["job_handle_inherited"] is False and job["breakaway_allowed"] is False
         and job["kill_on_close"] is False and job["job_name"] is None
         and job["supervisor_pid"] != pid
         and job["limit_flags"] == 0x308 and job["active_process_limit"] > 1
         and report["final_job"]["job_member_pids"] == [job["supervisor_pid"]]
         and report["final_job"]["job_peak_commit_bytes"] > 0, "CURRENT_ORIGINAL_JOB_CLOSURE")
    need(type(report["sample_count"]) is int and report["sample_count"] > 0
         and 0 < report["sample_interval_ms"] <= 1000
         and report["min_physical_available"] >= RESERVE
         and report["min_commit_available"] >= 4 * 1024**3
         and report["min_disk_free"] >= 2 * 1024**3
         and report["sampled_peak_volume_used_bytes"] ==
             report["disk_total_bytes"] - report["min_disk_free"], "CURRENT_MEASURED_RESOURCE_FLOORS")
    return {"wall_seconds": report["elapsed_seconds"],
            "python_cpu_seconds": (process["kernel_100ns"] + process["user_100ns"]) / 10**7,
            "process_io": process["io"], "peak_memory_bytes": process["peak_working_set_bytes"],
            "job_peak_commit_bytes": report["final_job"]["job_peak_commit_bytes"],
            "sampled_volume_peak_bytes": report["sampled_peak_volume_used_bytes"],
            "disk_scope": report["disk_scope"], "sample_interval_ms": report["sample_interval_ms"]}


def current_l4_evidence(inputs, phase):
    current_records.exact(phase, {"event_id", "evidence"}, "CURRENT_OBSERVATION_BINDING")
    data = inputs.commitment(phase["event_id"], CURRENT_OBSERVATION_KIND, phase["evidence"])
    need(data["schema"] == current_records.CURRENT_OBSERVATION_SCHEMA
         and data["source_handles_closed"] is True and data["mathematical_authority"] is False,
         "CURRENT_OBSERVATION_SCOPE")
    request = inputs.commitment(data["authorization"]["authorization_event"], CURRENT_MEASURE_AUTH,
                                data["authorization"]["request"])
    need(data["authorization"]["authorization_event"] < phase["event_id"], "CURRENT_OBSERVATION_AUTHORITY_ORDER")
    original, _ = current_transaction(inputs, data["original_transaction"])
    tx, receipt = current_transaction(inputs, data["transaction"])
    folder = request["output"]
    need(phase["evidence"]["path"] == folder + "/measurement.json"
         and data["original_transaction"] == request["original_transaction"]
         and tx["transaction_id"] != original["transaction_id"]
         and tx["operations"] == original["operations"]
         and tx["l4_checked_inputs"] == original["l4_checked_inputs"]
         and tx["files_changed"] == receipt["files_changed"] == []
         and tx["ledger_hash_before"] == tx["ledger_hash_after"], "CURRENT_FULL_IDEMPOTENT_WINDOW")
    files = data["files"]
    names = {"intent.json", "sources.json", "prepared.json", "registry-before.jsonl", "original_wait.json", "child-before.json",
             "child-after.json", "child-result.json", "transaction.prof", "stdout.txt", "stderr.txt"}
    if "policy-before.toml" in files:
        names.add("policy-before.toml")
    need(set(files) == names and all(ref["path"] == folder + "/" + name for name, ref in files.items()),
         "CURRENT_OBSERVER_FILE_SET")
    frozen = inputs.bound(files["prepared.json"])
    need(files["prepared.json"]["sha256"] == request["prepared_transaction"]["sha256"]
         and frozen["state"] == "PREPARED" and not frozen.get("l4_checked_inputs")
         and all(tx[k] == frozen[k] for k in ("operations", "preconditions", "postconditions", "task_id",
                                             "actor", "expected_writes", "fencing_generation", "attempt_id")),
         "CURRENT_FRESH_PREPARED_SOURCE")
    applied = {k: v for k, v in tx.items() if k not in ("applied_at", "ledger_hash_before", "ledger_hash_after",
               "receipt", "projection_journal_result", "projection_journal_completed")}
    applied.update(state="APPLYING", operations_applied=[], files_changed=[], handoff_sha256=frozen.get("handoff_sha256", ""))
    need(receipt["record_sha256"] == _applying_record_hash(applied), "CURRENT_APPLYING_RECORD")
    need(data["registry"] == files["registry-before.jsonl"], "CURRENT_IMMUTABLE_REGISTRY_COPY")
    inputs.raw(data["registry"]["path"], data["registry"])
    need(tx["ledger_hash_after"] == {REGISTRY: data["registry"]["sha256"]}, "CURRENT_UNCHANGED_REGISTRY")
    intent = inputs.bound(files["intent.json"])
    vector = inputs.bound(files["sources.json"])
    mode_bound = vector["schema"] == current_records.CURRENT_SOURCE_SCHEMA
    need(("policy-before.toml" in files) == mode_bound, "CURRENT_POLICY_ARCHIVE_REQUIRED")
    policy_before = inputs.raw(files["policy-before.toml"]["path"], files["policy-before.toml"]) if mode_bound else None
    current_records.check_current_source_vector(inputs.root, vector, policy_before=policy_before)
    expected = current_records.current_measure_command(inputs.root, tx["transaction_id"], folder)
    wait = inputs.bound(files["original_wait.json"])
    need(intent["producer"] == current_records.CURRENT_OBSERVATION_SCHEMA
         and intent["specification"] == dict(request, transaction_id=tx["transaction_id"], authorization=data["authorization"],
                                               registry_before=dict(data["registry"], path=REGISTRY))
         and intent["command"] == wait["command"] == expected, "CURRENT_FIXED_PRODUCER_COMMAND")
    before, after = inputs.bound(files["child-before.json"]), inputs.bound(files["child-after.json"])
    result = inputs.bound(files["child-result.json"])
    need(before == after and before["schema"] == "R141_CURRENT_L4_CHILD_PROVENANCE_V1"
         and before["loaded"] and len(before["code"]) == 8
         and result == {"schema": "R141_CURRENT_L4_HANDLER_RESULT_V1", "returncode": 0,
                        "before": files["child-before.json"], "after": files["child-after.json"], "same_provenance": True},
         "CURRENT_ACTUAL_CHILD_SOURCE")
    metrics = current_original_wait(wait)
    profile = current_records.current_profile_metrics(inputs.raw(files["transaction.prof"]["path"], files["transaction.prof"]), inputs.root)
    stages = {"cmd_transaction": "transactions.py", "apply_transaction_operations": "transactions.py",
              "_l4_verify_window": "transactions.py", "_checked_acceptance_operation": "transaction_validation.py"}
    need(all(any(x["name"] == name and x["calls"] >= 1
                 and Path(x["file"]).resolve() == inputs.root / "tools/coordinator" / owner
                 for x in profile["selected"]) for name, owner in stages.items()),
         "CURRENT_COMPLETE_VALIDATE_APPLY_PROFILE")
    stdout = inputs.raw(files["stdout.txt"]["path"], files["stdout.txt"]).decode("utf-8-sig")
    inputs.raw(files["stderr.txt"]["path"], files["stderr.txt"])
    need("COMMITTED" in stdout and tx["transaction_id"] in stdout and "NOOP" not in stdout, "CURRENT_ACTUAL_TRANSACTION_OUTPUT")
    return tx, files["sources.json"], metrics, profile


CURRENT_FULL_BASE = "work/session/R14-20261128/req066-if-kernel-current-asset-l4/l4-validation-attempt02/"
CURRENT_FULL_RESULT = {"path": CURRENT_FULL_BASE + "command-result.json", "bytes": 10588,
                       "sha256": "4bcbbb8861388002f965483e71b1aff9af2e8cd528a7deed33123b3a4e691a5b"}
CURRENT_FULL_PROFILE = {"path": CURRENT_FULL_BASE + "l4-validation.prof", "bytes": 584844,
                        "sha256": "6e998f14c4e8b7a4db55cd65568bfbee6e113cd16bd01dc4f0c1c2ad0e673e59"}


def current_full_comparison(inputs, original_tx, after, profile):
    # This finite original record is a historical calibration, never current authority.
    before = inputs.bound(CURRENT_FULL_RESULT)
    raw = inputs.raw(CURRENT_FULL_PROFILE["path"], CURRENT_FULL_PROFILE)
    prior = current_records.current_profile_metrics(raw, inputs.root)
    need(before["transaction_id"] == original_tx["transaction_id"]
         and before["returncode"] == 0 and before["error"] is None
         and before["new_native_execution"] is False
         and before["original_pid"] == 11780
         and before["elapsed_seconds"] > 0 and before["python_cpu_seconds"] > 0, "CURRENT_ORIGINAL_FULL_CALIBRATION")
    need(after["wall_seconds"] < before["elapsed_seconds"]
         and after["python_cpu_seconds"] < before["python_cpu_seconds"], "CURRENT_REAL_L4_IMPROVEMENT_REQUIRED")
    need(len(profile["top_two_self"]) == 2 and prior["selected"] and profile["selected"],
         "CURRENT_READ_HASH_AND_BOTTLENECKS")
    return {"scope": "Actual full validate/apply of the same operation and permission; after registry content is idempotent",
            "before": {"wall_seconds": before["elapsed_seconds"], "python_cpu_seconds": before["python_cpu_seconds"],
                       "os_read_bytes": None, "sampled_disk_peak_bytes": None, "profile": prior},
            "after": dict(after, profile=profile),
            "limitations": ["Original full baseline did not save OS read bytes or continuous disk samples",
                            "Native build below is the same previously paid build, not added to either timed L4 interval",
                            "Disk is sampled whole-volume occupancy, not exact command-attributed allocation",
                            "cProfile self time includes OS waits; nested cumulative times are not additive"]}


def current_native_cost(inputs, contract, certificate):
    signed = inputs.bound(certificate["acceptance"])
    environment = inputs.bound(signed["environment_evidence"])
    origins = contract["artifact_generation"]["declaration_origins"]
    modules = set(origins.values())
    need(len(modules) == 1, "CURRENT_SINGLE_LEAF_NATIVE_SCOPE")
    module, = modules
    selected = contract["artifact_generation"]["producer_modules"][module]
    producer = environment["environment"]["lineage"]["current_local_producers"][module]
    need(producer["module"] == module and producer["build_id"] == selected["build_id"]
         and producer["producer_snapshot"] == selected["producer_snapshot"], "CURRENT_ORIGINAL_NATIVE_SOURCE")
    archive = inputs.bound(producer["producer_snapshot"])
    source = inputs.bound(archive["producer_data"])
    metadata = inputs.bound(source["observation"]["verified_metadata"])
    wait = inputs.bound(producer["original_wait"])
    native = inputs.bound(wait["native_wait"])
    terminal = inputs.bound(metadata["owned_job"]["terminal"])
    resources = inputs.bound(producer["resource_observation"]["binding"])
    event, _ = inputs.event(producer["event"]["event_id"], "BUILD_PASS")
    need(digest(current_records.canonical(event)) == producer["event"]["row_sha256"]
         and event["build_id"] == producer["build_id"]
         and source["build"]["build_id"] == archive["producer_build_id"] == producer["build_id"]
         and source["build"]["exit_code"] == 0 and source["build"]["state"] == "DONE"
         and metadata["original_wait"] == producer["original_wait"] == terminal["original_wait"]
         and metadata["child_pid"] == wait["child_pid"] == native["pid"]
         and metadata["child_creation_identity"]["creation_filetime_100ns"] ==
             wait["creation_filetime_100ns"] == native["creation_filetime_100ns"]
         and metadata["child_returncode"] == wait["actual_child_exit_code"] ==
             native["actual_child_exit_code"] == terminal["actual_child_exit_code"] == 0
         and wait["basis"] == native["basis"] == "ORIGINAL_CREATEPROCESS_HANDLE_WAIT"
         and terminal["verified_empty"] is True
         and terminal["final_job_state"]["empty"] is True
         and terminal["final_job_state"]["member_pids"] == []
         and resources["sample_count"] > 0
         and producer["resource_observation"]["owned_descendants_quiescent"] is True,
         "CURRENT_PAID_NATIVE_ORIGINAL_WAIT")
    accounting = terminal["final_job_state"]["accounting"]
    creation = (native["creation_filetime_100ns"] - 116444736000000000) / 10**7
    elapsed = io.instant(metadata["child_exit_observed_after_utc"]).timestamp() - creation
    need(elapsed > 0 and accounting["ActiveProcesses"] == accounting["TotalTerminatedProcesses"] == 0
         and all(unsigned(accounting[k]) for k in ("TotalKernelTime", "TotalUserTime")),
         "CURRENT_PAID_NATIVE_TIMES")
    return {"build_id": producer["build_id"], "module": module, "new_native_execution": False,
            "observed_original_process_interval_seconds": elapsed,
            "original_job_cpu_seconds": (accounting["TotalKernelTime"] + accounting["TotalUserTime"]) / 10**7,
            "job_peak_commit_bytes": producer["resource_observation"]["peaks"]["job_peak_commit_bytes"],
            "scope": "Same paid original Lake process and its Job; includes launcher/wait observation, not Lean-only CPU",
            "preserved_runtime_qualified": metadata["runtime_qualified"],
            "preserved_baseline_qualified": metadata["baseline_qualified"]}



CURRENT_GUARD_SOURCE_SHA256 = '7dcdeeecaedf7715bcadd955db24cfe42aca988e27e551ccffdf9fe38e83026e'
CURRENT_GUARD_ARCHIVE = 'work/session/R14-20261128/req066-p2-performance-mode-final-integration/guard-bindingfix01/canonical-command-source.json'


def render_current_guards(inputs, output):
    """Render only the authorized output parameter of the frozen guard algorithms."""
    need(type(output) is str and re.fullmatch(r"work/session/[A-Za-z0-9._/-]+", output)
         and all(part not in {"", ".", ".."} and not part.endswith(".") and not Path(part).is_reserved()
                 for part in output.split("/")), "CURRENT_GUARD_OUTPUT_PATH")
    io._plain(inputs.root, output, existing=False)
    templates = []
    for path, size, sha in (
        (CURRENT_GUARD_ARCHIVE, 12681, "7761a4a5f867f959bde1023997d1a56daac393aae4278489f581ee833a1c08e5"),
        (CURRENT_GUARD_OBSERVER_ARCHIVE, 8662, CURRENT_GUARD_OBSERVER_SHA256),
    ):
        templates.append(io.exact_json(inputs.raw(path, {"path": path, "bytes": size, "sha256": sha})))
    source, observer = [item["source"] for item in templates]
    need(digest(source.encode("utf-8")) == CURRENT_GUARD_SOURCE_SHA256
         and digest(observer.encode("utf-8")) == CURRENT_GUARD_OBSERVER_CODE_SHA256,
         "CURRENT_GUARD_TEMPLATE_CODE")
    def replace_once(text, old, new):
        need(text.count(old) == 1, "CURRENT_GUARD_TEMPLATE_MARKER")
        return text.replace(old, new, 1)
    old = 's=r/' + json.dumps(CURRENT_GUARD_ARCHIVE.rsplit("/", 1)[0])
    new = 's=r/' + json.dumps(output)
    source = replace_once(source, old, new)
    observer = replace_once(observer, old, new)
    observer = replace_once(observer, CURRENT_GUARD_SOURCE_SHA256, digest(source.encode("utf-8")))
    observer = replace_once(observer, 'assert approved["schema"]=="R141_CURRENT_GUARD_INTENT_V1"',
                            'assert approved["schema"]=="R141_CURRENT_GUARD_INTENT_V2"\n'
                            'assert approved["output"]==s.relative_to(r).as_posix()')
    observer = replace_once(observer, "installation=ref(s/installation_name)",
                            'installation=ref(s/installation_name)\nassert installation==approved["installation"]')
    documents = []
    for schema, program in (("MAIN_CANONICAL_TEST_COMMAND_SOURCE_V1", source),
                            ("MAIN_CANONICAL_ORIGINAL_WAIT_COMMAND_SOURCE_V1", observer)):
        value = {"schema": schema, "scope": "Frozen canonical guard algorithm with one authorized output parameter.",
                 "source": program}
        raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        need(len(raw) < 30000, "CURRENT_GUARD_PROGRAM_SIZE")
        documents.append(raw)
    return tuple(documents)


def current_guard_launch_scope(inputs, authorization, approved, attempt):
    """Check mutable ownership only before launch; it is not a lasting certificate input."""
    row, _ = inputs.event(authorization["event_id"], "PROGRESS")
    tasks = inputs.query("SELECT task_id,state,owner_run_id,owner_role,jsonl_raw FROM tasks WHERE task_id=?", (row["task_id"],))
    need(len(tasks) == 1, "CURRENT_GUARD_TASK")
    task = tasks[0]
    card = io.exact_json(task["jsonl_raw"])
    folder = approved["output"]
    need(task["task_id"] == row["task_id"] == card.get("task_id")
         and task["state"] == "RUNNING" and row["run_id"] and task["owner_run_id"] == row["run_id"]
         and task["owner_role"] == card.get("owner_role") == "MAIN_INLINE"
         and type(card.get("write_set")) is list
         and any(type(scope) is str and scope.endswith("/") and folder.startswith(scope)
                 for scope in card["write_set"]), "CURRENT_GUARD_TASK_OUTPUT")
    names = ["testtmp" + attempt] + ["canonical" + attempt + suffix for suffix in
             (".stdout", ".stderr", "-original.stdout", "-original.stderr", "-original-wait.json",
              "-source-origins.json", "-resources.json", "-result.json", "-import.stderr")]
    need(all(not (inputs.root / folder / name).exists() for name in names), "CURRENT_GUARD_ATTEMPT_EXISTS")


def current_guard_plan(inputs, authorization, attempt, *, launching=False):
    need(type(attempt) is str and re.fullmatch(r"[0-9]{2}", attempt) and int(attempt) > 0,
         "CURRENT_CANONICAL_ORIGINAL_COMMAND")
    approved = inputs.commitment(authorization["event_id"], "R141_CURRENT_GUARDS_AUTHORIZED", authorization["evidence"])
    legacy = approved.get("schema") == "R141_CURRENT_GUARD_INTENT_V1"
    fields = {"schema", "source", "observer", "selection"}
    current_records.exact(approved, fields if legacy else fields | {"output", "installation"}, "CURRENT_GUARD_APPROVED_SOURCE")
    if legacy:
        need(not launching, "CURRENT_NEW_GUARD_OUTPUT_REQUIRED")
        source = inputs.bound(approved["source"])
        source_sha, observer_sha, observer_code = (
            CURRENT_GUARD_SOURCE_SHA256, CURRENT_GUARD_OBSERVER_SHA256, CURRENT_GUARD_OBSERVER_CODE_SHA256)
        folder = None
    else:
        need(approved["schema"] == "R141_CURRENT_GUARD_INTENT_V2", "CURRENT_GUARD_APPROVED_SOURCE")
        folder = approved["output"]
        need(type(folder) is str, "CURRENT_GUARD_OUTPUT_PATH")
        selection = "canonical-selection-current.json" if attempt == "01" else "canonical-selection-retry" + attempt + ".json"
        installation = "installation.json" if attempt == "01" else "installation-retry" + attempt + ".json"
        for ref, name in ((approved["source"], "canonical-command-source.json"),
                          (approved["observer"], "canonical-original-wait-command-v3.json"),
                          (approved["selection"], selection), (approved["installation"], installation),
                          (authorization["evidence"], "canonical-intent" + attempt + ".json")):
            need(ref["path"] == folder + "/" + name, "CURRENT_GUARD_INPUT_LOCATION")
        source_raw, observer_raw = render_current_guards(inputs, folder)
        need(inputs.raw(approved["source"]["path"], approved["source"]) == source_raw
             and inputs.raw(approved["observer"]["path"], approved["observer"]) == observer_raw,
             "CURRENT_RENDERED_GUARD_PROGRAM")
        source = io.exact_json(source_raw)
        source_sha = digest(source["source"].encode("utf-8"))
        observer_sha = digest(observer_raw)
        observer_code = digest(io.exact_json(observer_raw)["source"].encode("utf-8"))
        if launching:
            current_guard_launch_scope(inputs, authorization, approved, attempt)
            inputs.bound(approved["installation"])
    need(source["schema"] == "MAIN_CANONICAL_TEST_COMMAND_SOURCE_V1"
         and digest(source["source"].encode("utf-8")) == source_sha, "CURRENT_FROZEN_CANONICAL_PRODUCER")
    return {"approved": approved, "source": source, "source_sha256": source_sha,
            "observer_sha256": observer_sha, "observer_code_sha256": observer_code, "output": folder}

def current_guard_locations(inputs, reference, command, authorization, folder, installation_ref):
    attempt = command["attempt"]
    tag = "canonical" + attempt
    need(reference["path"] == folder + "/" + tag + "-original-wait.json", "CURRENT_GUARD_WAIT_LOCATION")
    need(command["installation"] == installation_ref, "CURRENT_GUARD_INSTALLATION_BINDING")
    need(command.get("authorization") == authorization
         and inputs.value(folder + "/canonical-authorization" + attempt + ".json") == authorization,
         "CURRENT_GUARD_AUTHORIZATION_FILE")
    installation = "installation.json" if attempt == "01" else "installation-retry" + attempt + ".json"
    names = {"installation": installation, "result": tag + "-result.json", "origins": tag + "-source-origins.json",
             "resources": tag + "-resources.json", "stdout": tag + "-original.stdout", "stderr": tag + "-original.stderr"}
    for field, name in names.items():
        need(command[field]["path"] == folder + "/" + name, "CURRENT_GUARD_OUTPUT_LOCATION:" + field)







def current_selected_assets(inputs, tx):
    portfolio_raw = io.read_bytes(inputs.root, CONTRACTS)
    portfolio = io.exact_json(portfolio_raw)
    contracts = {row["asset_id"]: row for row in portfolio["assets"]}
    need(len(contracts) == len(portfolio["assets"]), "CURRENT_DUPLICATE_CONTRACT")
    registered = [io.exact_json(line) for line in io.read_bytes(inputs.root, REGISTRY).splitlines()
                  if line.strip() and not line.lstrip().startswith(b"#")]
    certificates = {row["asset_id"]: row for row in registered}
    need(len(certificates) == len(registered), "CURRENT_DUPLICATE_CERTIFICATE")
    certificate = tx["operations"][0]["record"]
    observed = tx["l4_checked_inputs"]["0"]
    need(observed["operation_sha256"] == digest(current_records.canonical(tx["operations"][0]))
         and observed["binding"]["schema"] == "L4_CHECKED_ACCEPTANCE_INPUTS_R12_V1",
         "CURRENT_MEASURED_OPERATION_BINDING")
    bound = {row["asset_id"]: row for row in observed["binding"]["assets"]}
    need(len(bound) == len(observed["binding"]["assets"]), "CURRENT_DUPLICATE_OBSERVED_ASSET")
    pending, selected = [certificate["asset_id"]], {}
    while pending:
        key = pending.pop()
        if key in selected:
            continue
        contract, record = contracts[key], certificates[key]
        signed = inputs.bound(record["acceptance"])
        contract_sha, certificate_sha = digest(current_records.canonical(contract)), digest(current_records.canonical(record))
        need(signed["asset_id"] == key and signed["contract_sha256"] == contract_sha
             and bound[key]["contract_sha256"] == contract_sha and bound[key]["certificate_sha256"] == certificate_sha,
             "CURRENT_ENGINEERING_SCOPE_CHANGED:" + key)
        selected[key] = {"contract": contract_sha, "certificate": certificate_sha}
        pending.extend(contract["dependency_asset_ids"])
    need(set(selected) == set(bound) and certificates[certificate["asset_id"]] == certificate,
         "CURRENT_MEASURED_DEPENDENCY_SCOPE")
    return ({"rows": selected, "schema": portfolio["schema"],
             "portfolio": {"path": CONTRACTS, "bytes": len(portfolio_raw), "sha256": digest(portfolio_raw)}},
            contracts[certificate["asset_id"]], certificate)


CURRENT_GUARD_OBSERVER_SHA256 = '0012a7d3104a60f5b7adb89484c08bfe62582fc253039b2ab75be9ba9fdf1291'
CURRENT_GUARD_OBSERVER_CODE_SHA256 = '2cf8f22b673b9dc7a14a67063f2987fed83d1f28393977bf389e706549b44d71'
CURRENT_GUARD_OBSERVER_ARCHIVE = 'work/session/R14-20261128/req066-p2-performance-mode-final-integration/guard-bindingfix01/canonical-original-wait-command-v3.json'


def current_guard_observer(inputs, command, approved, vector, plan):
    observer = inputs.bound(approved["observer"])
    need(command["observer_source"] == approved["observer"]
         and approved["observer"]["sha256"] == plan["observer_sha256"]
         and observer["schema"] == "MAIN_CANONICAL_ORIGINAL_WAIT_COMMAND_SOURCE_V1"
         and digest(observer["source"].encode("utf-8")) ==
             command["observer_source_sha256"] == plan["observer_code_sha256"]
         and command["failure"] is None, "CURRENT_CANONICAL_OBSERVER_FAILED")
    try:
        _current_native.validate_current_terminal_identity(command["identity_before"], command["identity_after"], command["retained_interval"],
            pid=command["pid"], returncode=command["returncode"], image=sys.executable)
    except _current_native.ResourceError:
        need(False, "CURRENT_CANONICAL_ORIGINAL_WAIT")
    resources = inputs.bound(command["resources"])
    need(resources["schema"] == "MAIN_CANONICAL_RESOURCES_V1" and resources["failure"] is None
         and resources["post_verification_complete"] is True and resources["wall_kill_limit"] is None
         and type(resources["sample_count"]) is int and resources["sample_count"] > 0,
         "CURRENT_CANONICAL_RESOURCES_UNOBSERVED")
    for key, floor in (("physical_available", RESERVE), ("commit_available", 4 * 1024**3),
                       ("disk_free", 2 * 1024**3)):
        need(unsigned(resources["minimum"][key]) and resources["first"][key] >= resources["minimum"][key] >= floor,
             "CURRENT_CANONICAL_RESOURCE_FLOOR:" + key)
    original = resources["original_observer"]
    need(original["path"] == "tools/coordinator/runtime_observation.py"
         and original["sha256"] == vector["code"]["runtime_observation.py"], "CURRENT_CANONICAL_ORIGINAL_OBSERVER")
    inputs.raw(original["path"], original)
    terminal = resources["terminal_observer"]
    need(terminal["path"] == "tools/coordinator/build_resource_native.py"
         and terminal["sha256"] == vector["code"]["build_resource_native.py"], "CURRENT_CANONICAL_TERMINAL_OBSERVER")
    inputs.raw(terminal["path"], terminal)
