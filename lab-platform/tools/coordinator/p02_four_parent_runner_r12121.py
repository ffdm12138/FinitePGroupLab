import owned_native_records as native_records
import legacy_native_evidence as original_evidence
"""Main's exact R128 SELF0 publication input register and native-input reader."""
from contextlib import closing
from pathlib import Path
import sys
import sqlite3

import core
import scoped_native_execution as native_execution
import build_records as requests
import owned_native_records as native_records
import fresh_artifact as fresh
import p02_four_parent_publication_r12121 as pub
import scoped_parent_setup_r12 as parent
import native_parent_catalog as parent_readers
import store
import theorem_tree_leaf as leaf

import scoped_native_runtime as runtime_sources
import scoped_leaf_producer_r12 as native_reader
import native_artifact_map as artifact_maps
import frontier_authority
import performance_resource_scheduling_r122
import stage_policy
import scoped_four_parent_r12
import asset_math_io

KIND = "LEAN_FRESH_ARTIFACT"
TAG = "P02_SELF0_NATIVE_FOUR_PARENT_V4"
RECORD = "P02_R128_SELF0_FOUR_PARENT_INPUT_REGISTRATION_V4"
PINS = {
    "p02_four_parent_publication_r12121": "01c4b9de23c21c6619b0e461bdfb271c438fb748c6fd5456e8aef0122bca32c1",
    "scoped_parent_setup_r12": "4a34eecd4f3c9f49c7cb86770c547f73363ad6c6ba6fe8af65e73936ada855cc",
    "scoped_leaf_producer_r12": "7b36f1baf08961f6016491020aff0bce6128df81eaae399d47788c1aa9b411c6",
    "frontier_authority": "c72bcd0bd54bf514060a9a4cc639661f47c1233b657407d26c93671ec45f46d6",
    "theorem_tree_leaf": "d7e37b5939df79aff1df4b4d095806cdd4c8e414a110e7afcb73f457cc6c2651",
    "performance_resource_scheduling_r122": "519dcc3920475e312d7dcc097c2c24ca03e73fb3b5d10e28e27791fa6a24e231",
    "stage_policy": "e45b9b04f75495e8ba062fd2b13c3dc0cb090ee842076a5b5fee907fcbed47e3",
    "scoped_four_parent_r12": "fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80",
    "asset_math_io": "c52323e98ac97937365333ba9c640a4658e16bccca59f4c9648e5842c817e90b",
    "fresh_artifact": "8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168",
}
CONTROLLERS = ("p02_four_parent_runner_r12121", "builds", "build_runner")


_IMPLEMENTATION_OWNERS = {
    "p02_four_parent_publication_r12121": pub,
    "scoped_parent_setup_r12": parent,
    "scoped_leaf_producer_r12": native_reader,
    "frontier_authority": frontier_authority,
    "theorem_tree_leaf": leaf,
    "performance_resource_scheduling_r122": performance_resource_scheduling_r122,
    "stage_policy": stage_policy,
    "scoped_four_parent_r12": scoped_four_parent_r12,
    "asset_math_io": asset_math_io,
    "fresh_artifact": fresh,
}


# These complete Main rows preserve the original 13-source registration tuple.
_ORIGINAL_REGISTRATION_ROWS = {
    63918: "25399f2816fac566b4d8a6fff44905298a79ec3e10b277b1d7965074e1dab33f",
    64270: "bbdda1283ceaa9b0ddf3b54afc3f06133aaf18700a53e7554edf11993fe755ea",
}
_ORIGINAL_IMPLEMENTATION_SHA = "fbf866da1becb698c3ea5f4c185802e328f6a89bb41a6287366e21a4dcf12eef"


import build_resources as _static_build_resources
import build_scope_validation as _static_build_scope_validation

def _self0_api(root):
    """Verify the actual static provider; historical vectors are data only."""
    path = Path(root).resolve() / "tools/coordinator/p02_four_parent_runner_r12121.py"
    if path != Path(__file__).resolve():
        raise ValueError("SELF0_V4:RUNNER_ORIGIN")
    raw, ref = leaf.file_bytes(root, path, retain=True, limit=200000)
    if ref["sha256"] != runtime_sources.pin(path.name):
        raise ValueError("SELF0_V4:RUNNER_DIGEST")
    module = sys.modules[__name__]
    runtime_sources.require_current_reader(module, path, raw)
    return module


def implementation(root):
    root = Path(root).resolve()
    coordinate = Path(__file__).resolve().parent
    pub.need(coordinate == root/"tools/coordinator", "IMPLEMENTATION_ROOT")
    pub.need(tuple(_IMPLEMENTATION_OWNERS) == tuple(PINS), "IMPLEMENTATION_OWNER_SET")
    refs = {}
    for name in (*PINS, *CONTROLLERS):
        path = coordinate / (name + ".py")
        module = _IMPLEMENTATION_OWNERS.get(name) if name in PINS else sys.modules.get(name)
        # Controllers are callers, not dependencies of this reader. Their exact
        # installed bytes remain bound even when no controller is executing here.
        if module is not None:
            spec = getattr(module, "__spec__", None)
            pub.need(Path(module.__file__).resolve() == path and spec is not None
                     and spec.origin and Path(spec.origin).resolve() == path,
                     "IMPLEMENTATION_ORIGIN:" + name)
        ref = leaf.file_bytes(root, path)[1]
        if name in PINS:
            pub.need(ref["sha256"] == runtime_sources.pin(name), "IMPLEMENTATION_DRIFT:" + name)
        refs[name] = ref
    pub.need(refs[CONTROLLERS[0]]["sha256"] == runtime_sources.pin(CONTROLLERS[0]),
             "MAIN_RUNNER_PIN")
    return refs


def _registration_rows(db, task, run):
    return list(db.execute(
        "SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS' "
        "AND json_extract(payload,'$.kind')=? ORDER BY event_id LIMIT 2", (task, run, pub.REGISTRATION_KIND)))


def _first_request(db, task, run):
    row = db.execute("SELECT MIN(event_id) FROM events WHERE task_id=? AND run_id=? AND event_type='BUILD_REQUEST'",
                     (task, run)).fetchone()
    return row[0]


def _body(recipe, implementations, task, run):
    pub.need(recipe["kind"] == pub.REGISTRATION_KIND and recipe["module"] == pub.MODULE
             and recipe["source"]["sha256"] == pub.SOURCE and task == pub.PUBLISH_TASK
             and recipe["publisher"]["run_id"] == run and recipe["publisher"]["task_id"] == task,
             "REGISTRATION_SUBJECT")
    return {"kind": pub.REGISTRATION_KIND, "schema": RECORD, "target": pub.TARGET, "task": task, "run": run,
            "implementation": implementations, "recipe": recipe, "recipe_sha256": fresh.canonical_hash(recipe)}


def _verify_event(row, expected, first_request):
    pub.need(row["task_id"] == expected["task"] and row["run_id"] == expected["run"]
             and row["event_type"] == "PROGRESS" and row["agent"] == "main" and not row["build_id"]
             and not row["object_id"] and leaf.strict_json(row["payload"].encode()) == expected,
             "REGISTRATION_EVENT")
    owner = expected["recipe"]["publisher"]
    pub.need(owner["slot_event"] < row["event_id"] and pub.instant(owner["acked_at"]) <= pub.instant(row["ts"])
             and (first_request is None or row["event_id"] < first_request), "REGISTRATION_CHRONOLOGY")
    return {"event_id": row["event_id"], "row_sha256": fresh.canonical_hash(dict(row))}


def _live_inputs(root, db, task, run, recipe):
    spec, quick = pub._check_inputs(root, db, task, run)
    inputs = recipe["inputs"]
    pub.need(all(quick[k] == recipe[k] for k in ("source", "source_admission", "publication_admission",
             "publisher", "original_b1_done")) and quick["original_b1"] == inputs["b1"]
             and quick["parents"] == inputs["parents"] and quick["derived_setup"] == inputs["derived_setup"]
             and inputs["schema"] == parent.FOUR_SCHEMA and inputs["source_sha256"] == pub.SOURCE
             and inputs["union_reader"] == parent_readers.CURRENT_PARENT_READERS["union_reader"] and inputs["four_parent_reader"] == parent_readers.CURRENT_FOUR_READER,
             "CURRENT_INPUTS_CHANGED")
    pub.need(leaf.toolchain(root) == inputs["toolchain"], "CURRENT_TOOLCHAIN")
    configs = {name: leaf.file_bytes(root, root / name)[1] for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml")}
    pub.need(configs == inputs["configs"], "CURRENT_CONFIGS")
    manifest = leaf.strict_json(leaf.bound(root, configs["lake-manifest.json"], retain=True, limit=1 << 20))
    packages = {p["name"]: p["rev"] for p in manifest["packages"]}
    pub.need(packages == inputs["package_revisions"], "CURRENT_PACKAGE_SET")
    for name, rev in packages.items():
        raw = fresh._read_regular(root / ".lake/packages" / name / ".git/HEAD", nonempty=True)
        pub.need(raw.decode("ascii").strip() == rev, "CURRENT_PACKAGE_REVISION:" + name)
    return spec


def _commit_guarded(root, db, task, run, recipe, initial_sources, check):
    """The caller owns PAID_SCAN; fail fast on another writer. Never leave a partial event."""
    previous_timeout = int(db.execute("PRAGMA busy_timeout").fetchone()[0])
    db.execute("PRAGMA busy_timeout=0")
    try:
        db.execute("BEGIN IMMEDIATE")
        try:
            check()
            sources = implementation(root)
            pub.need(sources == initial_sources, "IMPLEMENTATION_CHANGED_DURING_SCAN")
            _live_inputs(root, db, task, run, recipe)
            body = _body(recipe, sources, task, run)
            rows = _registration_rows(db, task, run)
            first = _first_request(db, task, run)
            if not rows:
                pub.need(first is None, "REGISTRATION_MUST_PRECEDE_REQUEST")
                store.emit_event(db, "PROGRESS", task_id=task, run_id=run, agent="main", payload=body)
                rows = _registration_rows(db, task, run)
            row = pub.one(rows, "UNIQUE_REGISTRATION")
            evidence = _verify_event(row, body, first)
            check()
            # Recheck the current lease timestamp immediately before publication of the SQLite transaction.
            pub.need(pub._live_slot(root, db, task, run, recipe["publication_admission"]) == recipe["publisher"],
                     "FINAL_OWNER_FENCE")
            db.commit()
            return evidence
        except BaseException:
            db.rollback()
            raise
    finally:
        db.execute("PRAGMA busy_timeout=" + str(previous_timeout))


def register(args, root, db, task, run):
    root = Path(root).resolve()
    pub.need(core.require_main_actor(args, "self0_register"), "MAIN_PROCESS_PLANE")
    pub.need(task == pub.PUBLISH_TASK and bool(run), "EXACT_REQUEST_SCOPE")
    pub._ledger(root, db)
    pub.need(not db.in_transaction, "FRESH_LEDGER_VIEW_REQUIRED")
    implementations = implementation(root)
    with pub.guarded_recipe(root, db, task, run) as (recipe, check):
        return _commit_guarded(root, db, task, run, recipe, implementations, check)


def input_material(root, db, task, run):
    """Consume a current Main registration for exactly this task, run, source and native setup."""
    root = Path(root).resolve()
    pub._ledger(root, db)
    pub.need(task == pub.PUBLISH_TASK and bool(run), "EXACT_REQUEST_SCOPE")
    event, recipe = _current_inputs(root, db, task, run)
    spec = _live_inputs(root, db, task, run, recipe)
    raw, derived = parent.multiple_setup(root, spec, recipe["inputs"]["parents"])
    pub.need(derived == recipe["inputs"]["derived_setup"], "CONSUMER_SETUP")
    return event, recipe, raw


def _ro(root):
    db = sqlite3.connect((Path(root).resolve() / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return closing(db)


def _active_run(db):
    row = db.execute("SELECT owner_run_id,state FROM tasks WHERE task_id=?", (pub.PUBLISH_TASK,)).fetchone()
    pub.need(row is not None and row["state"] == "RUNNING" and bool(row["owner_run_id"]), "ACTIVE_B2_RUN")
    return row["owner_run_id"]


def _current_inputs(root, db, task, run):
    """New registration consumers retain an exact current implementation tuple."""
    row = pub.one(_registration_rows(db, task, run), "UNIQUE_REGISTRATION")
    body = leaf.strict_json(row["payload"].encode())
    recipe = body["recipe"]
    ref = _verify_event(row, _body(recipe, implementation(root), task, run), _first_request(db, task, run))
    return ref, recipe

def _original_inputs(root, db, task, run):
    """Read the original execution identity, then qualify today's reader."""
    _self0_api(root)
    current = implementation(root)
    row = pub.one(_registration_rows(db, task, run), "UNIQUE_REGISTRATION")
    body = leaf.strict_json(row["payload"].encode())
    recipe = body["recipe"]
    implementations = current
    anchor = _ORIGINAL_REGISTRATION_ROWS.get(row["event_id"])
    if anchor is not None:
        pub.need(fresh.canonical_hash(dict(row)) == anchor, "ORIGINAL_REGISTRATION_ROW")
        implementations = body["implementation"]
        pub.need(tuple(implementations) == (*PINS, *CONTROLLERS)
                 and fresh.canonical_hash(implementations) == _ORIGINAL_IMPLEMENTATION_SHA,
                 "ORIGINAL_IMPLEMENTATION_VECTOR")
    ref = _verify_event(row, _body(recipe, implementations, task, run), _first_request(db, task, run))
    return ref, recipe


def _fingerprint(ref, recipe):
    return {"class":"B2", "target":pub.TARGET, "argv":[TAG, pub.TARGET], "registration":ref,
            "task":pub.PUBLISH_TASK, "run":recipe["publisher"]["run_id"], "direct_inputs":recipe["inputs"]}


def fingerprint(root, target):
    import json
    pub.need(target == pub.TARGET, "EXACT_TARGET")
    root = Path(root).resolve()
    with _ro(root) as db:
        ref, recipe, _ = input_material(root, db, pub.PUBLISH_TASK, _active_run(db))
    payload = _fingerprint(ref, recipe)
    return fresh.canonical_hash(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)


def fingerprint_bound(payload, root):
    try:
        root = Path(root).resolve()
        with _ro(root) as db:
            ref, recipe = _original_inputs(root, db, payload["task"], payload["run"])
        return payload == _fingerprint(ref, recipe)
    except (KeyError, ValueError, OSError, TypeError, sqlite3.Error):
        return False


def admission(root, target):
    scope = _static_build_scope_validation
    root = Path(root).resolve()
    pub.need(target == pub.TARGET, "EXACT_TARGET")
    reason = scope.intent_reason(root, KIND, target)
    pub.need(not reason, reason)
    pub.direct.outputs_absent(root, target)
    with _ro(root) as db:
        ref, recipe = _current_inputs(root, db, pub.PUBLISH_TASK, _active_run(db))
        pub.need(pub._live_slot(root, db, pub.PUBLISH_TASK, recipe["publisher"]["run_id"], recipe["publication_admission"])
                 == recipe["publisher"], "ADMISSION_FENCE")
        paid = db.execute("SELECT 1 FROM builds WHERE state='DONE' AND exit_code=0 AND "
                          "((build_kind=? AND validated_target=?) OR (build_kind='LAKE_MODULE' AND validated_target=?))",
                          (KIND, target, pub.MODULE)).fetchone()
        pub.need(paid is None and leaf.file_bytes(root, root / target)[1] == recipe["source"], "SOURCE_OR_ALREADY_PAID")


def target_check(root, target):
    try:
        admission(root, target)
        return True, "", target, Path(root).resolve() / target
    except (KeyError, ValueError, TypeError, OSError, sqlite3.Error) as exc:
        return False, str(exc), "", None


def command_reason(root, argv):
    if argv != [TAG, pub.TARGET]:
        return "SELF0_V4:EXACT_COMMAND"
    return target_check(root, pub.TARGET)[1]


def preflight(root, kind, target):
    build_resources = _static_build_resources
    pub.need(kind == KIND and target == pub.TARGET, "EXACT_TARGET")
    good, reason, _, _ = target_check(root, target)
    if not good:
        return {"allowed":False, "reason":reason}
    return dict(build_resources.preflight(root, "LEAN_FILE", target), build_kind=kind, recipe=TAG)


def _granted(root, db, row, *, prospective=False):
    import json
    task, run, bid = row["task_id"], row["run_id"], row["build_id"]
    ref, recipe = _current_inputs(root, db, task, run)
    pub.need(pub._live_slot(root,db,task,run,recipe["publication_admission"]) == recipe["publisher"],
             "GRANT_FENCE")
    fp = _fingerprint(ref, recipe)
    pub.need(task == pub.PUBLISH_TASK and row["build_kind"] == KIND and row["validated_target"] == pub.TARGET
             and row["class"] == row["resource_class"] == "B2" and row["source_fingerprint"] == pub.SOURCE
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER" and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
             and not requests._execution_guard_request_provenance(db, root, row)
             and native_records.parse_build_argv(row) == [TAG,pub.TARGET] and json.loads(row["content_fingerprint"]) == fp
             and fresh.canonical_hash(fp) == row["content_key"], "B2_MAIN_ROW")
    events = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type IN ('BUILD_REQUEST','BUILD_GRANTED') "
                             "ORDER BY event_id", (bid,)))
    kinds = ["BUILD_REQUEST"] if prospective else ["BUILD_REQUEST","BUILD_GRANTED"]
    pub.need([r["event_type"] for r in events] == kinds and all(r["task_id"] == task and r["run_id"] == run
             and not r["agent"] and not r["object_id"] for r in events), "MAIN_REQUEST_GRANT")
    first = events[0]
    payload = leaf.strict_json(first["payload"].encode())
    pub.need(ref["event_id"] < first["event_id"] and payload["class"] == "B2" and payload["state"] in {"QUEUED","DEFERRED"}
             and payload["content_key"] == row["content_key"] and payload["validated_target"] == payload["target"] == pub.TARGET
             and payload["build_kind"] == KIND and payload["command_origin"] == row["command_origin"]
             and payload["intent_key"] == row["intent_key"] and not payload["trigger_type"] and not payload["checkpoint_ref"],
             "ORIGINAL_B2_REQUEST")
    evidence = {"publisher":recipe["publisher"],"registration":ref,"request_event":first["event_id"]}
    if not prospective:
        grant = events[1]
        body = leaf.strict_json(grant["payload"].encode())
        lock = native_records._original_build_lock_receipt(db,row)
        pub.need(row["state"] == "RUNNING" and row["tokens"] == 1 and grant["ts"] == row["started_at"]
                 and first["event_id"] < grant["event_id"] and pub.instant(first["ts"]) <= pub.instant(grant["ts"])
                 and body["tokens"] == 1 and body["class"] == "B2" and body["drain"] is True
                 and body["resource_lock_receipt"] == lock and lock is not None, "GRANT_AND_ORIGINAL_LOCK")
        pub.direct.check_lock(root,bid,lock)
        evidence.update(grant_event=grant["event_id"], lock=lock)
    return evidence


def grant_owner(root, db, row, *, direct_output, through, prospective, module):
    pub.need(direct_output is True and prospective is True and module == pub.MODULE, "PROSPECTIVE_B2_ONLY")
    return _granted(root,db,row,prospective=True)


def _sealed(root, job):
    pub.need(job["command"] == [TAG,pub.TARGET] and job["task_id"] == pub.PUBLISH_TASK, "EXACT_NATIVE_JOB")
    with _ro(root) as db:
        def read():
            return db.execute("SELECT * FROM builds WHERE build_id=?",(job["build_id"],)).fetchone()
        row = read()
        pub.need(row is not None, "MISSING_BUILD")
        row = native_execution._controller_gate(root,job,row,read,core.DEFAULT_BUILD_TIMEOUT_S)
        pub.need(pub.native_records.ordinary_job_context(row) == job, "ORIGINAL_SUPERVISOR_JOB")
        native_execution.supervisor_identity(root,job,row)
        grant = _granted(root,db,row)
        ref, recipe, setup = input_material(root, db, job["task_id"], job["run_id"])
        pub.need(ref == grant["registration"], "SEALED_REGISTRATION")
        return grant, recipe, setup


command = pub.direct.command
release_single_head = native_execution.release_single_head


def _map(root, inputs, setup_ref, phase):
    # Hash cold inputs with the original reader under the already-owned build lock.
    # No released file-change journal or R126 batch token can stand in for current bytes.
    import os
    pub.need(not any(os.environ.get(k) for k in ("FPG_PAID_INPUT_CHANNEL_R122","FPG_PAID_INPUT_CHANNEL_R126"))
             and artifact_maps.R12.reader.get() is None, "STANDALONE_NATIVE_INPUTS")
    tool = Path(inputs["toolchain"]["tools"]["lean"]["path"]).parent.parent
    watch = pub.scheduling._MemoryWatch(root, "SELF0_NATIVE_" + phase.upper())
    watch.check()
    pub.need(pub.direct is native_reader and native_reader.artifact_maps is artifact_maps
             and pub.direct._paid_independent_budget is artifact_maps.R12.budget,
             "STANDALONE_MAP_CONTEXT_SPLIT")
    token = pub.direct._paid_independent_budget.set(watch.check)
    try:
        value = pub.direct._current_map(root, pub.TARGET, inputs, setup_ref, tool, initial=phase == "prepare", phase=phase)
        watch.check()
        return value
    finally:
        pub.direct._paid_independent_budget.reset(token)


def prepare(root, job, env):
    import os
    root = Path(root).resolve()
    grant, recipe, setup = _sealed(root, job)
    inputs, bid = recipe["inputs"], job["build_id"]
    tool = inputs["toolchain"]
    native_execution._native_environment(env, tool["pinned"])
    missing = pub.direct.outputs_absent(root, pub.TARGET)
    paths, _ = leaf.paths(root,bid,pub.MODULE)
    stage_dir = fresh.fresh_output_dir(root,bid)
    pub.need(not any(os.path.lexists(p) for p in (*paths.values(),stage_dir)), "PRIOR_NATIVE_EVIDENCE")
    raw, source = leaf.file_bytes(root,root/pub.TARGET,retain=True,limit=leaf.MAX_SOURCE_BYTES)
    pub.need(source == recipe["source"], "SNAPSHOT_SOURCE")
    src = leaf.persist(root,paths["source"],raw)
    config = leaf.persist(root,paths["setup"],setup)
    pub.need(config["sha256"] == inputs["derived_setup"]["sha256"], "SNAPSHOT_SETUP")
    digest = _map(root,inputs,config,"prepare")
    cap, limit = native_execution.single_head_owner(root)
    try:
        before = {"schema":"P02_SELF0_NATIVE_BEFORE_V4","job":job,"actual_command":command(root,bid,tool,pub.TARGET),
                  "source":source,"source_snapshot":src,"setup_snapshot":config,"toolchain":tool,"configs":inputs["configs"],
                  "inputs":inputs,"artifact_map":digest,"grant":grant,"absent":missing,"single_native_head":limit}
        ref = leaf.persist(root,paths["before"],leaf.canonical(before))
        stage_dir.parent.mkdir(exist_ok=True)
        stage_dir.mkdir(exist_ok=False)
        pub.direct._stage(root,bid,pub.TARGET).parent.mkdir(parents=True,exist_ok=False)
        return {"value":before,"reference":ref,"cap":cap}
    except BaseException:
        release_single_head(cap)
        raise


def _output_value(root,job,before,before_ref,subject,wait,stage):
    dst = pub.direct._output(root,pub.MODULE)
    return {"schema":"P02_SELF0_NATIVE_OUTPUT_V4","build_id":job["build_id"],"module":pub.MODULE,
            "before":before_ref,"subject_sha256":subject,"original_wait":wait,"source":before["source"],
            "source_snapshot":before["source_snapshot"],"setup_snapshot":before["setup_snapshot"],"stage":stage,
            "output":dict(stage,path=dst.relative_to(root).as_posix()),"grant":before["grant"],
            "artifact_map_before_and_after":before["artifact_map"]}


def finish(root, job, prepared, subject, wait, rc):
    import os
    pub.need(type(rc) is int and rc == 0 and prepared["cap"].members(2) == [os.getpid()], "ORIGINAL_NATIVE_ZERO")
    root, bid = Path(root).resolve(), job["build_id"]
    grant, recipe, setup = _sealed(root,job)
    before = leaf.strict_json(leaf.bound(root,prepared["reference"],retain=True,limit=leaf.MAX_JSON_BYTES))
    pub.direct.verify_single_head(before["single_native_head"],os.getpid())
    pub.need(before == prepared["value"] and before["job"] == job and before["inputs"] == recipe["inputs"]
             and before["grant"] == grant and leaf.bound(root,before["setup_snapshot"],retain=True,limit=leaf.MAX_JSON_BYTES) == setup
             and leaf.file_bytes(root,root/pub.TARGET)[1] == before["source"], "ORIGINAL_NATIVE_INPUTS")
    leaf.bound(root,before["source_snapshot"])
    pub.need(_map(root,recipe["inputs"],before["setup_snapshot"],"finish") == before["artifact_map"], "NATIVE_MAP_CHANGED")
    stage_path = pub.direct._stage(root,bid,pub.TARGET)
    pub.need([p for p in fresh.fresh_output_dir(root,bid).rglob("*") if p.is_file()] == [stage_path], "ONE_STAGED_OLEAN")
    stage = leaf.file_bytes(root,stage_path)[1]
    actual = leaf.strict_json(leaf.bound(root,wait,retain=True,limit=65536))
    resource = leaf.strict_json(leaf.file_bytes(root,root/".coord/build_exit"/(bid+".resources.json"),retain=True,limit=2<<20)[0])
    pub.need(stage["bytes"] > 0 and actual["subject_sha256"] == resource["subject_sha256"] == subject
             and type(actual["actual_child_exit_code"]) is int and actual["actual_child_exit_code"] == 0
             and actual["basis"] == "ORIGINAL_POPEN_WAIT" and resource["actual_child_exit_code"] == 0
             and resource["owned_descendants_quiescent"] is True and resource["remaining_descendant_pids"] == []
             and resource["errors"] == [] and resource["reason"] is None,"NATIVE_WAIT_AND_RESOURCE")
    pub.direct.outputs_absent(root,pub.TARGET)
    value = _output_value(root,job,before,prepared["reference"],subject,wait,stage)
    return leaf.persist(root,leaf.paths(root,bid,pub.MODULE)[0]["output"],leaf.canonical(value))


def _recorded_grant(root, db, job, before):
    ref, recipe = _original_inputs(root,db,job["task_id"],job["run_id"])
    rows = list(db.execute("SELECT * FROM events WHERE build_id=? AND event_type IN ('BUILD_REQUEST','BUILD_GRANTED') "
                           "ORDER BY event_id", (job["build_id"],)))
    pub.need(len(rows) == 2 and [r["event_type"] for r in rows] == ["BUILD_REQUEST","BUILD_GRANTED"]
             and all(r["task_id"] == job["task_id"] and r["run_id"] == job["run_id"] and not r["agent"]
                     for r in rows) and ref["event_id"] < rows[0]["event_id"] < rows[1]["event_id"],
             "RECORDED_GRANT_WINDOW")
    request, grant = [leaf.strict_json(r["payload"].encode()) for r in rows]
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
    pub.need(row is not None and pub.native_records.ordinary_job_context(row) == job
             and not requests._execution_guard_request_provenance(db,root,row)
             and request["class"] == grant["class"] == "B2" and request["content_key"] == row["content_key"]
             and request["build_kind"] == KIND and request["target"] == request["validated_target"] == pub.TARGET
             and grant["tokens"] == 1 and grant["drain"] is True and rows[1]["ts"] == row["started_at"]
             and pub.instant(rows[0]["ts"]) <= pub.instant(rows[1]["ts"])
             and grant["resource_lock_receipt"] == native_records._original_build_lock_receipt(db,row),
             "RECORDED_MAIN_BUILD")
    owner = recipe["publisher"]
    expected = {"publisher":owner,"registration":ref,"request_event":rows[0]["event_id"],"grant_event":rows[1]["event_id"],
                "lock":grant["resource_lock_receipt"]}
    pub.need(before["grant"] == expected and before["inputs"] == recipe["inputs"]
             and job["content_key"] == fresh.canonical_hash(_fingerprint(ref,recipe)), "RECORDED_NATIVE_INPUTS")
    return row, recipe


def validate_recorded(root, job, before_ref, output_ref, subject, wait, actual, *, require_output):
    import os
    root = Path(root).resolve()
    paths, _ = leaf.paths(root,job["build_id"],pub.MODULE)
    pub.need(job["validated_target"] == pub.TARGET and job["command"] == [TAG,pub.TARGET]
             and before_ref["path"] == paths["before"].relative_to(root).as_posix(), "BEFORE_PATH")
    before = leaf.strict_json(leaf.bound(root,before_ref,retain=True,limit=leaf.MAX_JSON_BYTES))
    with _ro(root) as db:
        row, recipe = _recorded_grant(root,db,job,before)
    pub.need(before["schema"] == "P02_SELF0_NATIVE_BEFORE_V4" and before["job"] == job and before["source"] == recipe["source"]
             and before["source_snapshot"]["path"] == paths["source"].relative_to(root).as_posix()
             and before["source_snapshot"]["sha256"] == pub.SOURCE and before["setup_snapshot"]["path"] ==
             paths["setup"].relative_to(root).as_posix() and before["setup_snapshot"]["sha256"] == recipe["inputs"]["derived_setup"]["sha256"]
             and before["configs"] == recipe["inputs"]["configs"] and before["toolchain"] == recipe["inputs"]["toolchain"]
             and before["actual_command"] == command(root,job["build_id"],before["toolchain"],pub.TARGET), "ORIGINAL_NATIVE_BEFORE")
    leaf.bound(root,before["source_snapshot"])
    leaf.bound(root,before["setup_snapshot"])
    actual_wait = leaf.strict_json(leaf.bound(root,wait,retain=True,limit=65536))
    pub.need(actual_wait["basis"] == "ORIGINAL_POPEN_WAIT" and actual_wait["subject_sha256"] == subject
             and type(actual) is int and actual_wait["actual_child_exit_code"] == actual, "ORIGINAL_NATIVE_WAIT")
    pub.direct.verify_single_head(before["single_native_head"],actual_wait["supervisor_pid"])
    if not require_output:
        pub.need(output_ref is None, "UNEXPECTED_FAILURE_OUTPUT")
        return {"binding":None,"current":False}
    pub.need(actual == 0 and output_ref["path"] == paths["output"].relative_to(root).as_posix(), "SUCCESS_OUTPUT_PATH")
    out = leaf.strict_json(leaf.bound(root,output_ref,retain=True,limit=leaf.MAX_JSON_BYTES))
    stage = pub.direct._stage(root,job["build_id"],pub.TARGET)
    dst = pub.direct._output(root,pub.MODULE)
    pub.need(out["stage"]["path"] == stage.relative_to(root).as_posix() and type(out["stage"]["bytes"]) is int
             and out["stage"]["bytes"] > 0 and out == _output_value(root,job,before,before_ref,subject,wait,out["stage"]),
             "RECORDED_NATIVE_OUTPUT")
    try:
        current = (leaf.file_bytes(root,root/pub.TARGET)[1] == before["source"]
                   and leaf.file_bytes(root,stage)[1] == out["stage"]
                   and (not os.path.lexists(dst) or (os.path.samefile(stage,dst) and leaf.file_bytes(root,dst)[1] == out["output"])))
        if row["state"] == "RUNNING":
            with _ro(root) as db:
                _live_inputs(root,db,job["task_id"],job["run_id"],recipe)
        else:
            # An archived build has a separate complete four-parent consumer below.
            current = False
    except (KeyError, ValueError, TypeError, OSError, sqlite3.Error):
        current = False
    return {"binding":output_ref,"before":before_ref,"current":current,"origin_observation":"NEW_NATIVE_LEAF_OUTPUT",
            "source_artifact_assurance":"NEW_OUTPUT_OF_SCOPED_NATIVE_LEAN","fresh_kernel_replay":False,
            "mathematical_acceptance":False}


def publish(root,row,terminal,lock_receipt):
    import os
    root = Path(root).resolve()
    bid = row["build_id"]
    pub.need(row["state"] == "RUNNING" and row["tokens"] == 1 and terminal["terminal"] is True
             and terminal["inputs_current"] is True and terminal["resource_quiescence_qualified"] is True
             and type(terminal["child_returncode"]) is int and terminal["child_returncode"] == 0, "QUALIFIED_SETTLEMENT")
    pub.direct.check_lock(root,bid,lock_receipt)
    with _ro(root) as db:
        grant = _granted(root,db,row)
    obs = terminal["module_artifact_observation"]
    paths,_ = leaf.paths(root,bid,pub.MODULE)
    pub.need(obs["current"] is True and obs["binding"]["path"] == paths["output"].relative_to(root).as_posix(), "STAGED_OUTPUT")
    out = leaf.strict_json(leaf.bound(root,obs["binding"],retain=True,limit=leaf.MAX_JSON_BYTES))
    stage, dst = pub.direct._stage(root,bid,pub.TARGET), pub.direct._output(root,pub.MODULE)
    pub.need(out["grant"] == grant and grant["lock"] == lock_receipt and out["original_wait"] == terminal["original_wait"]
             and out["stage"] == leaf.file_bytes(root,stage)[1] and out["output"] == dict(out["stage"],path=dst.relative_to(root).as_posix()),
             "PUBLICATION_SOURCE")
    path = fresh.fresh_output_dir(root,bid) / "publication.json"
    raw = leaf.canonical({"schema":"P02_SELF0_NATIVE_PUBLICATION_V4","build_id":bid,"grant":grant,
                          "original_wait":terminal["original_wait"],"resource_observation":terminal["resource_observation"],
                          "lock":lock_receipt,"output":obs["binding"],"stage":out["stage"],"destination":out["output"]})
    if os.path.lexists(path):
        pub.need(leaf.file_bytes(root,path,retain=True,limit=65536)[0] == raw, "FOREIGN_PUBLICATION_INTENT")
    else:
        pub.direct.outputs_absent(root,pub.TARGET)
        leaf.persist(root,path,raw)
    if not os.path.lexists(dst):
        os.link(stage,dst)
    fresh._plain_path(dst)
    pub.need(stage.samefile(dst) and leaf.file_bytes(root,dst)[1] == out["output"], "PUBLISHED_HARDLINK")
    return leaf.file_bytes(root,path)[1]


def _settled_owner(db, job, grant, passed):
    owner = grant["publisher"]
    lease = pub.one(db.execute("SELECT * FROM worker_leases WHERE lease_id=? AND task_id=? AND run_id=?",
                               (owner["lease_id"],job["task_id"],job["run_id"])), "PUBLICATION_LEASE")
    pub.need(lease["worker_id"] == owner["worker_id"] and lease["attempt_id"] == owner["attempt_id"]
             and lease["fencing_generation"] == owner["fencing_generation"]
             and pub.instant(lease["issued_at"]) <= pub.instant(owner["acked_at"]) <= pub.instant(passed["ts"])
             < pub.instant(lease["expires_at"]) and (not lease["invalidated_at"]
             or pub.instant(passed["ts"]) <= pub.instant(lease["invalidated_at"])), "ORIGINAL_PUBLICATION_LEASE")
    ack = pub.one(db.execute("SELECT * FROM spawn_outbox WHERE task_id=? AND attempt_id=? AND role='root_child'",
                             (job["task_id"],owner["attempt_id"])), "PUBLICATION_ACK")
    pub.need(ack["outbox_id"] == owner["outbox_id"] and ack["slot_id"] == owner["slot_id"] and ack["state"] == "ACKED"
             and not ack["ack_error"] and ack["host_actor_id"] == owner["worker_id"] and ack["acked_at"] == owner["acked_at"],
             "ORIGINAL_PUBLICATION_ACK")
    events = list(db.execute("SELECT * FROM events WHERE event_id IN (?,?,?) ORDER BY event_id",
                             (owner["claim_event"],owner["start_event"],owner["slot_event"])))
    pub.need([e["event_type"] for e in events] == ["CLAIM","PROGRESS","SLOT_CLAIM"] and all(e["task_id"] == job["task_id"]
             for e in events) and events[0]["agent"] == events[2]["run_id"] == owner["worker_id"]
             and events[0]["run_id"] == events[1]["run_id"] == job["run_id"]
             and leaf.strict_json(events[1]["payload"].encode()) == {"state":"RUNNING"}
             and leaf.strict_json(events[2]["payload"].encode())["slot_id"] == owner["slot_id"]
             and owner["slot_event"] < grant["registration"]["event_id"] < grant["request_event"] < grant["grant_event"]
             < passed["event_id"], "ORIGINAL_PUBLICATION_CLAIM")
    for e in db.execute("SELECT task_id,payload FROM events WHERE event_id>? AND event_id<? AND task_id IN ('',?) "
                        "AND event_type IN ('CLAIM','TASK_BLOCKED','TASK_DONE','SLOT_RELEASE')",
                        (owner["slot_event"],passed["event_id"],job["task_id"])):
        body = leaf.strict_json(e["payload"].encode())
        pub.need(e["task_id"] != job["task_id"] and body.get("slot_id") != owner["slot_id"]
                 and not (body.get("reconcile") is True and body.get("released") != 0), "HISTORICAL_FENCE_ENDED")


def _current_publication_terminal(root, row):
    """Read the original SELF0 interval, then perform this provider's domain checks."""
    _self0_api(root)
    interval = original_evidence.read_original_interval(root, row, 0)
    pub.need(interval["is_direct"] is True and interval["modern_self0"] is True
             and interval["named_r126"] is False, "EXACT_SELF0_BROKER_INPUTS")
    fp = leaf.strict_json(row["content_fingerprint"].encode())
    pub.need(fingerprint_bound(fp, root) and fresh.canonical_hash(fp) == row["content_key"],
             "DIRECT_REQUEST_INPUT")
    actual = command(root, row["build_id"], fp["direct_inputs"]["toolchain"], row["validated_target"])
    pub.need(interval["actual_command"] == actual, "RECORDED_DIRECT_NATIVE_COMMAND")
    try:
        resolver_current = leaf.toolchain(root) == fp["direct_inputs"]["toolchain"]
    except (OSError, ValueError, KeyError, TypeError):
        resolver_current = False
    obs = validate_recorded(root, interval["job"], interval["subject"]["module_before"],
        interval["metadata"]["module_artifacts"], interval["metadata"]["subject_sha256"],
        interval["wait_ref"], interval["actual"],
        require_output=interval["actual"] == 0 and not interval["metadata"]["errors"] and not interval["resource_reason"])
    return original_evidence._current_observation(interval, resolver_current=resolver_current,
                                                  module_observation=obs)


def recorded_native_publication(root, db, bid):
    """Read one completed V4 publication, including original authority, current parents, and the published inode.

    This standalone PAID_SCAN entry point releases its mutex before any downstream native job.
    """
    root = Path(root).resolve()
    pub._ledger(root,db)
    with pub.scheduling.heavy_verification(root,db,operation="PAID_SCAN",transaction_id=bid) as check:
        check()
        row = db.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        pub.need(row is not None and row["task_id"] == pub.PUBLISH_TASK and row["validated_target"] == pub.TARGET
                 and row["build_kind"] == KIND and row["state"] == "DONE" and type(row["exit_code"]) is int
                 and row["exit_code"] == 0 and row["tokens"] == 0, "EXACT_PUBLISHED_V4_BUILD")
        passed = pub.one(db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(bid,)), "PUBLICATION_PASS")
        payload = leaf.strict_json(passed["payload"].encode())
        job = pub.native_records.ordinary_job_context(row)
        pub.need(passed["task_id"] == job["task_id"] and passed["run_id"] == job["run_id"] and not passed["agent"]
                 and not passed["object_id"] and payload["execution_observed"] is True and payload["resource_lock_released"] is True
                 and payload["strict_inputs_current"] is True and payload["resource_quiescence_qualified"] is True
                 and payload["actual_process_exit_code"] == 0 and payload["stale_input"] is False, "ORIGINAL_V4_PASS")
        term = _current_publication_terminal(root, row)
        obs = payload["ordinary_module_artifact_observation"]
        pub.need(term["terminal"] is True and term["child_returncode"] == 0 and term["resource_quiescence_qualified"] is True
                 and term["original_wait"] == payload["ordinary_lean_original_wait"] and obs["current"] is True
                 and term["module_artifact_observation"]["current"] is True
                 and term["module_artifact_observation"]["binding"] == obs["binding"]
                 and term["module_artifact_observation"]["before"] == obs["before"], "ORIGINAL_V4_NATIVE_WAIT")
        before = leaf.strict_json(leaf.bound(root,obs["before"],retain=True,limit=leaf.MAX_JSON_BYTES))
        _, recipe = _recorded_grant(root,db,job,before)
        _settled_owner(db,job,before["grant"],passed)
        admissions = ((pub.SOURCE_TASK,recipe["source_admission"]), (pub.PUBLISH_TASK,recipe["publication_admission"]))
        signed = {}
        for task, old in admissions:
            rec = pub.authority.admission_reference(root,old["transaction_id"])
            pub.need(rec == old and rec["record_sha256"] == pub.RECORD_SHA[task], "ORIGINAL_SIGNED_CARDS")
            current = db.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?",(task,)).fetchone()
            signed[task] = leaf.strict_json(current[0].encode())
            for source in signed[task]["source_bindings"]:
                pub.need(leaf.file_bytes(root,root/source["path"])[1]["sha256"] == source["sha256"], "SIGNED_DEPENDENCY_CHANGED")
        original = db.execute("SELECT * FROM builds WHERE build_id=?", (pub.B1,)).fetchone()
        parents = pub._parent_subjects(db,pub._parent_list(root,signed[pub.PUBLISH_TASK]),original)
        spec = parent.FourParentSubject(pub.MODULE,pub.SOURCE,pub.B1,parents,before["grant"]["registration"]["event_id"])
        with parent.publication_read(root,integrated_inputs=True):
            inputs = parent.trusted_inputs(root,spec)
        pub.need(parent_readers.recorded_inputs_current(recipe["inputs"], inputs) and leaf.file_bytes(root,root/pub.TARGET)[1] == recipe["source"], "CURRENT_FOUR_PARENTS")
        out = leaf.strict_json(leaf.bound(root,obs["binding"],retain=True,limit=leaf.MAX_JSON_BYTES))
        receipt = payload["scoped_native_publication"]
        pub.need(receipt["path"] == (fresh.fresh_output_dir(root,bid)/"publication.json").relative_to(root).as_posix(), "PUBLICATION_PATH")
        publish = leaf.strict_json(leaf.bound(root,receipt,retain=True,limit=65536))
        stage, dst = pub.direct._stage(root,bid,pub.TARGET), pub.direct._output(root,pub.MODULE)
        pub.need(publish == {"schema":"P02_SELF0_NATIVE_PUBLICATION_V4","build_id":bid,"grant":before["grant"],
                 "original_wait":term["original_wait"],"resource_observation":term["resource_observation"],"lock":before["grant"]["lock"],
                 "output":obs["binding"],"stage":out["stage"],"destination":out["output"]} and stage.samefile(dst)
                 and leaf.file_bytes(root,stage)[1] == out["stage"] and leaf.file_bytes(root,dst)[1] == out["output"],
                 "CURRENT_PUBLISHED_V4_OLEAN")
        check()
        return {"module":pub.MODULE,"build_id":bid,"olean":out["output"],"source":recipe["source"],"setup":before["setup_snapshot"],
                "before":obs["before"],"output":obs["binding"],"original_wait":term["original_wait"],"publication":receipt,
                "event":{"event_id":passed["event_id"],"row_sha256":fresh.canonical_hash(dict(passed))},
                "historical_complete_map":before["artifact_map"]}
